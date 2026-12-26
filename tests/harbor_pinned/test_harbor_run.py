"""The hosted Harbor runner, with its claims, against the fake API.

Terminus-2 is the only allowed agent in production; these tests drive the same code with
Harbor's oracle agent through the test-only ``allowed_agents`` override (the gate and the
TrialConfig for Terminus-2 are tested separately).
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner.gate import ModelGate
from chutes_sandboxes_runner.harbor_run import (
    HarborTrialSpec,
    build_timeout_multiplier,
    lifetime_seconds,
    rewrite_network,
    run_harbor_trial,
)
from chutes_sandboxes_runner.results import PATCH_TRANSFER_LABEL, SHARED_LABEL
from harbor.models.task.config import TaskConfig

from chutes_sandboxes import plans
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.credentials import HOLDER
from tests.fakes.executor import BwrapExecutor
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_task
from tests.fakes.runner_td import KEY, RUNNER_SID, gate_run

pytestmark = pytest.mark.anyio
ORACLE = frozenset({"oracle"})
TB_SET = {
    "set_id": "terminal-bench-2",
    "harness": "harbor",
    "harness_version": "0.24.0",
    "grading": {"mode": "shared", "label": SHARED_LABEL},
}
SWE_SET = {
    "set_id": "swebench-verified",
    "harness": "harbor",
    "harness_version": "0.24.0",
    "grading": {"mode": "patch_transfer", "label": PATCH_TRANSFER_LABEL},
}
R = lambda h, p=(443,): {"host": h, "ports": list(p)}  # noqa: E731
AGENT_SHA = "a" * 64  # the task's agent_ready build record sha
GRADER_SHA = "b" * 64
IMAGES = {"agent": ("build_ref", AGENT_SHA), "grader": ("build_ref", GRADER_SHA)}


# --------------------------------------------------------------------------- the rewrite


async def test_a_fractional_timeout_is_task_unsupported_before_any_create(
    runner_env, tmp_path
) -> None:
    """The runner reads a task's timeouts with ``budgets.harbor_timeouts``, the
    function the runner build record's tasks[] come from; a value the record cannot carry
    (900.5 s) starts nothing."""
    task = make_task(tmp_path / "tasks", name="fractional")
    toml = task / "task.toml"
    toml.write_text(
        toml.read_text().replace("[agent]\ntimeout_sec = 120.0", "[agent]\ntimeout_sec = 900.5")
    )
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    message = out.result["detail"][0]["message"]
    assert message.startswith("task_unsupported") and "whole seconds" in message
    assert runner_env.sandboxes == {}


ORIGINAL = """schema_version = "1.4"
# a comment that must survive

[environment]
docker_image = "python:3.12-slim"
network_mode = "allowlist"
allowed_hosts = [
  "pypi.org",
  "github.com",
]
allow_internet = true
build_timeout_sec = 1800.0

[environment.env]
FOO = "bar"

[agent]
timeout_sec = 3000.0
network_mode = "allowlist"
allowed_hosts = ["a.example.com"]

[verifier]
timeout_sec = 3000.0
allowed_hosts = ["b.example.com"]
network_mode = "allowlist"
"""


@pytest.mark.parametrize(
    "run_allow",
    [[], [R("pypi.org"), R("*.github.com")], [R("*")]],
    ids=["empty", "concrete", "star"],
)
def test_rewrite_changes_only_network_fields(run_allow) -> None:
    out = rewrite_network(ORIGINAL, run_allow)
    config = TaskConfig.model_validate_toml(out)
    assert config.environment.network_mode.value == "no-network"
    assert config.verifier.network_mode.value == "no-network"
    star = any(r["host"] == "*" for r in run_allow)
    assert config.agent.network_mode.value == ("public" if star else "allowlist")
    if not star:
        assert config.agent.allowed_hosts == [r["host"] for r in run_allow]
    changed = [
        line
        for line in difflib.ndiff(ORIGINAL.splitlines(), out.splitlines())
        if line.startswith(("- ", "+ "))
    ]
    for line in changed:
        body = line[2:].strip()
        assert (
            body.startswith(("network_mode", "allowed_hosts", "allow_internet"))
            or body.strip('",') in ("pypi.org", "github.com")
            or body == "]"
        ), line
    assert "# a comment that must survive" in out and 'FOO = "bar"' in out


def test_rewrite_adds_missing_sections() -> None:
    out = rewrite_network('schema_version = "1.4"\n', [R("pypi.org")])
    config = TaskConfig.model_validate_toml(out)
    assert config.agent.allowed_hosts == ["pypi.org"]


def test_lifetime_and_start_budget() -> None:
    assert (
        lifetime_seconds(
            build_timeout_sec=1800, agent_timeout_sec=3000, verifier_timeout_sec=3000 + 600
        )
        == 9660
    )
    assert (
        lifetime_seconds(build_timeout_sec=1800, agent_timeout_sec=90000, verifier_timeout_sec=3600)
        == 86400
    )
    assert build_timeout_multiplier(600) == 2.0
    assert build_timeout_multiplier(1800) == 1.0


# ---------------------------------------------------------------------------- trials


@pytest.fixture
def runner_env(chutes_env, monkeypatch):
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    HOLDER.set_token(RUNNER_TOKEN)
    HOLDER.register_secret(KEY)
    yield chutes_env
    HOLDER.clear()


async def _gate(tmp_path: Path, upstream_calls: list) -> ModelGate:
    """The runner TD's gate (records on the fake socket, bodies in a fake store)."""

    def handler(request: httpx.Request) -> httpx.Response:
        upstream_calls.append(request)
        return httpx.Response(200, json={"choices": [], "usage": {"total_tokens": 1}})

    return (await gate_run(handler, trial=None)).gate


def _spec(task: Path, tmp_path: Path, set_doc: dict, run_allow, **kw) -> HarborTrialSpec:
    kw.setdefault("images", dict(IMAGES))
    return HarborTrialSpec(
        run_id="run-1",
        trial_id=kw.pop("trial_id", "trial-0001"),
        task_id=task.name,
        set_doc=set_doc,
        task_dir=task,
        run_allow=run_allow,
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        agent_name="oracle",
        **kw,
    )


async def _client(stack) -> SandboxClient:
    return SandboxClient("https://sandbox.test", holder=HOLDER, transport=stack.transport())


@pytest.mark.parametrize(
    "run_allow", [[], [R("pypi.org")], [R("*", (80, 443))]], ids=["empty", "concrete", "star"]
)
async def test_hosted_shared_trial_completes(runner_env, tmp_path, run_allow) -> None:
    task = make_task(tmp_path / "tasks", name="hello-world")
    gate = await _gate(tmp_path, [])
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, run_allow),
        client=await _client(runner_env),
        gate=gate,
        allowed_agents=ORACLE,
    )
    result = out.result
    assert result["class"] == "completed", result["detail"]
    assert result["reward_micros"] == 1_000_000
    assert result["verdict"]["binding"]["path"] == "/logs/verifier/reward.txt"
    assert result["grading"] == TB_SET["grading"]
    (sbx,) = runner_env.sandboxes.values()
    assert sbx.owner == {
        "kind": "run",
        "run_id": "run-1",
        "trial_id": "trial-0001",
        "role": "agent",
    }
    assert sbx.create_body["build_ref"] == AGENT_SHA and "image" not in sbx.create_body
    assert sbx.create_body["lifetime_seconds"] >= 1200
    assert "set_hosts" not in json.dumps(sbx.plan)
    first_agent = next(r for r in sbx.records if r["op"] == "exec" and r["egress_phase"] == "agent")
    assert first_agent["candidate_started"] is True
    assert sbx.deleted


@pytest.mark.parametrize(
    "cause, message",
    [
        (None, "the model gate latched"),
        ("upstream 429 after 6", "the model gate latched: upstream 429 after 6"),
        ("upstream 502 after 3", "the model gate latched: upstream 502 after 3"),
        ("upstream 503 after 12", "the model gate latched: upstream 503 after 12"),
        ("upstream 504 after 1", "the model gate latched: upstream 504 after 1"),
        ("upstream 529 after 6", "the model gate latched: upstream 529 after 6"),
        (
            "instance failure: no reply by the call's deadline",
            "the model gate latched: instance failure: no reply by the call's deadline",
        ),
        (
            "instance failure: the connection ended before a reply",
            "the model gate latched: instance failure: the connection ended before a reply",
        ),
        ("upstream 500", "the model gate latched"),
        ("the trial ended before the call was sent", "the model gate latched"),
        ("ConnectError", "the model gate latched"),
    ],
    ids=[
        "no-cause",
        "429",
        "502",
        "503",
        "504",
        "529",
        "instance-failure",
        "connection-ended",
        "plaintext-500",
        "sealed-before-send",
        "connect-error",
    ],
)
async def test_latched_gate_turns_a_positive_reward_into_failed(
    runner_env, tmp_path, cause, message
) -> None:
    """A latched gate fails the trial with ``model_provider_error``; when Chutes' 529 gave the
    latch, the detail's message names it, and so does an instance failure and a 429, 502, 503 or 504
    the call still stood on, all through ``GateState.named_cause``; no other cause is named."""
    task = make_task(tmp_path / "tasks", name="hello-world")
    gate = await _gate(tmp_path, [])
    original = gate.start_trial

    def start_and_latch(trial_id: str, attempt: int = 1) -> None:
        original(trial_id, attempt)
        gate.state.latched = True
        gate.state.latch_detail = "model_provider_error"
        gate.state.latch_cause = cause

    gate.start_trial = start_and_latch  # type: ignore[method-assign]
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=gate,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "failed"
    (item,) = [d for d in out.result["detail"] if d["code"] == "model_provider_error"]
    assert item["source"] == "runner" and item["message"] == message


async def test_refusals_happen_before_any_create(runner_env, tmp_path) -> None:
    client = await _client(runner_env)
    multi = make_task(tmp_path / "a", name="multi", extra='[[steps]]\nname = "one"\n')
    sep = make_task(tmp_path / "b", name="sep", verifier='environment_mode = "separate"\n')
    plain = make_task(tmp_path / "c", name="plain")
    for task, agents, name in (
        (multi, ORACLE, "oracle"),
        (sep, ORACLE, "oracle"),
        (plain, frozenset({"terminus-2"}), "claude-code"),
    ):
        spec = _spec(task, tmp_path, TB_SET, [])
        spec.agent_name = name
        out = await run_harbor_trial(spec, client=client, gate=None, allowed_agents=agents)
        assert out.result["class"] == "platform_fault"
        assert out.result["detail"][0]["code"] == "harness_error"
    assert runner_env.sandboxes == {}


async def test_barrier_failure_is_failed_with_harness_error_n7(
    runner_env, tmp_path, monkeypatch
) -> None:
    import chutes_sandboxes.harbor as ch

    monkeypatch.setattr(ch, "FINALIZE_POLL_SEC", 0.2)
    runner_env.faults.close_transcript = "incomplete"
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "failed"
    assert out.result["detail"][0]["code"] == "harness_error"
    assert "DownloadVerifierDirError" in out.result["detail"][0]["message"]


async def test_agent_failing_before_start_is_platform_fault(runner_env, tmp_path) -> None:
    runner_env.faults.start_failure = "attestation_failed"
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    # Its claim names the failure's class and code (a client without bindings has no admission
    # record), never the view's message.
    assert [(d["source"], d["code"], d["message"]) for d in out.result["detail"]] == [
        (
            "runner",
            "harness_error",
            "agent sandbox created, candidate never started: ChutesPlatformFault "
            "attestation_failed",
        )
    ]


def _spy_failures(monkeypatch) -> list[tuple[str, str, type]]:
    """Every failure Harbor's ``ChutesEnvironment._fail`` makes: (role, code, class)."""
    from chutes_sandboxes.harbor import ChutesEnvironment

    made: list[tuple[str, str, type]] = []
    original = ChutesEnvironment._fail

    def spy(self, code, message, request_id=None, *, record=True):
        err = original(self, code, message, request_id, record=record)
        made.append((self.role, code, type(err)))
        return err

    monkeypatch.setattr(ChutesEnvironment, "_fail", spy)
    return made


def _never_re_run(result: dict) -> None:
    from chutes_sandboxes import batch_rules

    trial = {"id": "t", "attempt": 1, "state": "finished", "result": result, "sandboxes": []}
    for rule in (batch_rules.RERUN_ONE, batch_rules.RERUN_TWO):
        for records in (None, []):
            assert batch_rules.rerun_decision(trial, records, rule)[:2] == (False, None)
    assert batch_rules.fault_kind(trial) is None


@pytest.mark.parametrize("reason", ["container_exited", "monitor_lost"])
async def test_an_agent_sandbox_closed_by_itself_mid_trial_is_failed_and_never_re_run(
    runner_env, tmp_path, monkeypatch, reason
) -> None:
    """Shared module revision 4: sandboxd closes a sandbox whose container's main process ended by
    itself (for example killed for memory) ``container_exited``, and the API fails it as it fails a
    ``monitor_lost`` close: the view ``failed`` with the close reason, every later operation 409
    ``sandbox_not_running``. After the candidate started that is the workload's failure, as for
    ``monitor_lost``: Harbor raises ``ChutesScoredFailure``, the trial is
    ``failed``, not a platform fault, and neither ``one_rerun_v1`` nor ``one_rerun_v2`` runs it
    again."""
    from chutes_sandboxes.errors import ChutesScoredFailure
    from tests.fakes.executor import ExecOutcome

    made = _spy_failures(monkeypatch)

    closed: list[bool] = []

    async def hook(sbx, argv, cwd, env, timeout):
        if sbx.owner.get("role") == "agent" and any("/solution/solve.sh" in a for a in argv):
            closed.append(sbx.candidate_started)
            sbx.state = "failed"
            sbx.error = {
                "error_code": "transcript_unavailable",
                "message": "the sandbox exited",
                "retryable": False,
                "request_id": None,
                "details": {"reason": "sandbox_exited", "close_reason": reason},
            }
            sbx.transcript_state = "complete"
            return ExecOutcome(137, None, False, b"", b"Killed\n", 1)
        return None

    runner_env.exec_hook = hook
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert closed == [True]
    assert out.result["class"] == "failed", out.result["detail"]
    assert any("sandbox_not_running" in (d["message"] or "") for d in out.result["detail"])
    agent = [(code, kind) for role, code, kind in made if role == "agent"]
    assert ("sandbox_not_running", ChutesScoredFailure) in agent
    assert {kind for _code, kind in agent} == {ChutesScoredFailure}
    _never_re_run(out.result)


def _after_test_sh(change):
    """An exec hook: every exec runs, and the verifier's (``tests/test.sh``), which has written its
    reward by then, answers with ``change`` of its outcome."""

    async def hook(sbx, argv, cwd, env, timeout):
        outcome = await BwrapExecutor().run(sbx.root, argv, cwd=cwd, env=env, timeout=timeout)
        if any("test.sh" in a and "chmod" not in a for a in argv):
            return change(outcome)
        return outcome

    return hook


@pytest.mark.parametrize(
    ("profile", "exit_code", "signal", "reward"),
    [
        (ss.TRACEME_PROFILE, 0, None, 1_000_000),
        (ss.TRACEME_PROFILE, 1, None, 1_000_000),  # Harbor reads the reward, not the status
        (ss.TRACEME_PROFILE, None, 9, None),
        (ss.CHROOT_PROFILE, None, 9, 1_000_000),
        (None, None, 9, 1_000_000),
    ],
)
async def test_a_verifier_that_outlived_its_reported_end_gives_no_reward(
    runner_env, tmp_path, profile, exit_code, signal, reward
) -> None:
    """In ``traceme-v1`` sandboxd kills a process that is still there after its reported end and
    answers signal 9. The verifier's own exec ending so gives no reward, though the reward file is
    there; in every other sandbox a signal changes nothing."""
    runner_env.exec_hook = _after_test_sh(
        lambda outcome: replace(outcome, exit_code=exit_code, signal=signal)
    )
    out = await run_harbor_trial(
        _spec(
            make_task(tmp_path / "t"),
            tmp_path,
            TB_SET,
            [],
            **({} if profile is None else {"security_profile": profile}),
        ),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["reward_micros"] == reward, out.result["detail"]
    if reward is None:
        assert out.result["class"] == "failed" and out.result["verdict"] is None
        assert {d["code"] for d in out.result["detail"]} == {"harness_error"}
        _never_re_run(out.result)
    else:
        assert out.result["class"] == "completed"


@pytest.mark.parametrize("profile", [None, ss.TRACEME_PROFILE])
async def test_a_verifier_whose_outcome_is_unknown_gives_no_reward(
    runner_env, tmp_path, profile
) -> None:
    """sandboxd settled the exec ``outcome_unknown``: the API answers 502 and the trial fails, in
    every sandbox."""
    runner_env.exec_hook = _after_test_sh(lambda outcome: replace(outcome, unknown=True))
    out = await run_harbor_trial(
        _spec(
            make_task(tmp_path / "t"),
            tmp_path,
            TB_SET,
            [],
            **({} if profile is None else {"security_profile": profile}),
        ),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "failed" and out.result["reward_micros"] is None
    assert out.result["verdict"] is None


@pytest.mark.parametrize("when", ["before_the_start", "after_the_start"])
async def test_a_transcript_full_refusal_is_failed_after_the_start_and_a_platform_fault_before(
    runner_env, tmp_path, monkeypatch, when
) -> None:
    """Shared module revision 4: sandboxd refuses an operation its transcript has no
    room for with 409 ``transcript_full``, not retryable, so the client sends it once. Once the
    candidate started Harbor raises ``ChutesScoredFailure``, the trial is ``failed`` and neither
    rule re-runs it. Before the start (here Harbor's first exec, its ``/logs`` setup) it is
    ``ChutesPlatformFault``, the trial a platform fault, which ``one_rerun_v1`` and
    ``one_rerun_v2`` run again (once: a task gets at most one re-run)."""
    from chutes_sandboxes import batch_rules
    from chutes_sandboxes.errors import ChutesPlatformFault, ChutesScoredFailure

    made = _spy_failures(monkeypatch)
    exec_route = ("POST", "/v1/sandboxes/{id}/exec")
    refusal = [(409, "transcript_full", False, {})]
    started: list[bool] = []
    if when == "before_the_start":
        runner_env.faults.status_once[exec_route] = list(refusal)
    else:

        async def hook(sbx, argv, cwd, env, timeout):
            if sbx.owner.get("role") == "agent" and any("/solution/solve.sh" in a for a in argv):
                started.append(sbx.candidate_started)
                runner_env.faults.status_once[exec_route] = list(refusal)  # the next exec
            return None

        runner_env.exec_hook = hook
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert runner_env.faults.status_once[exec_route] == []
    refused = [kind for role, code, kind in made if (role, code) == ("agent", "transcript_full")]
    if when == "after_the_start":
        assert started == [True]
        assert refused == [ChutesScoredFailure]
        assert out.result["class"] == "failed", out.result["detail"]
        _never_re_run(out.result)
    else:
        assert refused == [ChutesPlatformFault]
        assert out.result["class"] == "platform_fault"
        trial = {"id": "t", "attempt": 1, "state": "finished", "result": out.result}
        for rule in (batch_rules.RERUN_ONE, batch_rules.RERUN_TWO):
            assert batch_rules.rerun_decision(trial, None, rule)[:2] == (True, "platform_fault")


async def test_no_key_or_token_in_config_or_trial_dir(runner_env, tmp_path) -> None:
    gate = await _gate(tmp_path, [])
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=gate,
        allowed_agents=ORACLE,
    )
    assert out.trial_dir is not None
    for path in Path(tmp_path / "trials").rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert KEY.encode() not in data and RUNNER_TOKEN.encode() not in data, path
    assert KEY not in json.dumps(out.result)
    bodies = b"".join(r["body"] for r in runner_env.requests)
    assert KEY.encode() not in bodies and RUNNER_TOKEN.encode() not in bodies


# --------------------------------------------------------------------------- patch transfer

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


def _seed(root: Path) -> None:
    repo = root / "testbed"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "calc.py").write_text("def f():\n    return 1\n")
    env = dict(os.environ, **GIT_ENV)
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-q", "-m", "b"]):
        subprocess.run(cmd, cwd=repo, env=env, check=True)


async def test_swebench_patch_transfer_trial(runner_env, tmp_path) -> None:
    runner_env.on_create = _seed
    probe = tmp_path / "probe"
    _seed(probe)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=probe / "testbed",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    test_sh = (
        "#!/bin/bash\nmkdir -p /logs/verifier\ncd /testbed\n"
        "if grep -q 'return 2' calc.py; then echo 1; else echo 0; fi "
        "> /logs/verifier/reward.txt\n"
    )
    task = make_task(
        tmp_path / "tasks",
        name="django__django-1",
        test_sh=test_sh,
        solve_sh="#!/bin/bash\nsed -i 's/return 1/return 2/' /testbed/calc.py\n",
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )
    seen: list[tuple[Any, str, Any]] = []

    async def hook(sbx, argv, cwd, env, timeout):
        seen.append((sbx.owner.get("role"), argv[-1], sbx.candidate_started))
        return None

    runner_env.exec_hook = hook
    out = await run_harbor_trial(
        _spec(task, tmp_path, SWE_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    result = out.result
    assert result["class"] == "completed", result["detail"]
    # The agent's /testbed baseline is recorded once, before the candidate started.
    assert [(r, s) for r, c, s in seen if "git write-tree" in c] == [("agent", False)]
    assert {s["role"] for s in result["sandboxes"]} == {"agent", "grader"}
    assert result["patch"]["sha256"] and result["patch"]["grader_file_put_seq"] is not None
    grader = next(s for s in runner_env.sandboxes.values() if s.owner["role"] == "grader")
    assert grader.plan == {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": []},
        "grading": None,
    }
    assert grader.create_body["build_ref"] == GRADER_SHA and "image" not in grader.create_body
    agent = next(s for s in runner_env.sandboxes.values() if s.owner["role"] == "agent")
    assert agent.create_body["build_ref"] == AGENT_SHA
    assert result["verdict"]["binding"]["sandbox_id"] == grader.id


# Online grading: the grader create sends the signed spec's grader plan.
ONLINE = [R("httpbin.org", (80, 443)), R("www.google.com")]
# The task's grading_network object; its hosts are the grader plan's one phase.
NETWORK = {"label": "online_grading", "hosts": ONLINE, "reason": "the tests call httpbin.org"}


async def test_a_patch_transfer_grader_is_created_with_the_specs_grader_plan(
    runner_env, tmp_path
) -> None:
    """A task's grading network reaches its grader exactly: the create's plan is the spec's
    ``egress.plans.grader`` (``plans.grader_plan``'s shape), not a recomputed ``none`` plan, and the
    run's allowlist (here []: the agent's network) does not bound it. The agent's plan is
    unchanged."""
    runner_env.on_create = _seed
    task = make_task(tmp_path / "tasks", name="psf__requests-1724")
    plan = plans.grader_plan({plans.GRADING_NETWORK: NETWORK})
    out = await run_harbor_trial(
        _spec(task, tmp_path, SWE_SET, [], grader_plan=plan),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    grader = next(s for s in runner_env.sandboxes.values() if s.owner["role"] == "grader")
    assert (
        grader.plan
        == plan
        == {
            "schema": "chutes.sandbox-egress-plan.v1",
            "setup": None,
            "agent": {"allow": ONLINE},
            "grading": None,
        }
    )
    assert grader.create_body["egress"] == plan
    agent = next(s for s in runner_env.sandboxes.values() if s.owner["role"] == "agent")
    assert agent.plan == plans.hosted_plan("harbor", "agent", "patch_transfer", [])
    assert {s["role"] for s in out.result["sandboxes"]} == {"agent", "grader"}


@pytest.mark.parametrize(
    "plan",
    [
        None,
        "none",
        plans.make_plan([], ONLINE, None),
        plans.make_plan(None, ONLINE, ONLINE),
        plans.make_plan(None, [R("*.example.com")], None),
        plans.make_plan(None, list(reversed(ONLINE)), None),
        plans.make_plan(None, [{"host": "httpbin.org"}], None),
    ],
    ids=[
        "null",
        "shorthand",
        "setup-phase",
        "grading-phase",
        "suffix-rule",
        "unsorted",
        "no-ports",
    ],
)
async def test_a_spec_grader_plan_of_another_shape_is_refused_before_any_create(
    runner_env, tmp_path, plan
) -> None:
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, SWE_SET, [], grader_plan=plan),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    (item,) = out.result["detail"]
    assert item["code"] == "harness_error" and "grader plan is refused" in item["message"]
    assert runner_env.sandboxes == {}


@pytest.mark.parametrize("online", [True, False], ids=["online", "offline"])
async def test_the_runner_td_gives_a_trial_the_specs_grader_plan(tmp_path, monkeypatch, online):
    """``child.default_runner``: a patch-transfer trial's spec carries the signed run spec's
    ``egress.plans.grader`` as its grader plan, online or the ``none`` plan alike."""
    import types

    from chutes_sandboxes_runner import child, harbor_run

    seen: dict[str, Any] = {}

    async def fake_run(spec, *, client, gate, allowed_agents):
        seen.update(spec=spec)
        return types.SimpleNamespace(result={"class": "completed"})

    monkeypatch.setattr(harbor_run, "run_harbor_trial", fake_run)
    grader = plans.grader_plan({plans.GRADING_NETWORK: NETWORK} if online else {})
    agent = plans.hosted_plan("harbor", "agent", "patch_transfer", [])
    ctx = child.TrialContext(
        run_id="run-1",
        trial_id="trial-1",
        task_id="task-a",
        attempt=1,
        set_doc=SWE_SET,
        spec={
            "agent": "oracle",
            "egress": {"allow": [], "plans": {"agent": agent, "grader": grader}},
        },
        client=None,  # type: ignore[arg-type]
        gate=None,
        config={},
    )
    runner = child.default_runner(
        {
            "tasks_root": str(tmp_path),
            "api_url": "https://sandbox.test",
            "trials_dir": str(tmp_path),
        }
    )
    assert await runner(ctx) == {"class": "completed"}
    assert seen["spec"].grader_plan == grader and seen["spec"].egress_plan is None


async def test_grader_allocation_failure_is_platform_fault(runner_env, tmp_path) -> None:
    runner_env.faults.grader_never_running = True
    import chutes_sandboxes_runner.harbor_run as hr

    hr.START_BUDGET_SEC_SAVED = hr.START_BUDGET_SEC
    hr.START_BUDGET_SEC = 1
    try:
        out = await run_harbor_trial(
            _spec(make_task(tmp_path / "t"), tmp_path, SWE_SET, []),
            client=await _client(runner_env),
            gate=None,
            allowed_agents=ORACLE,
        )
    finally:
        hr.START_BUDGET_SEC = hr.START_BUDGET_SEC_SAVED
    assert out.result["class"] == "platform_fault"
    assert all(s.owner["role"] == "grader" for s in runner_env.sandboxes.values())


async def test_template_canary_puts_no_secret_in_any_create(runner_env, tmp_path) -> None:
    env = '[environment.env]\nA = "${CHUTES_SANDBOX_TOKEN}"\nB = "${OPENROUTER_API_KEY}"\n'
    task = make_task(tmp_path / "tasks", name="canary", environment=env)
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=await _gate(tmp_path, []),
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    bodies = runner_env.sandbox_bodies()
    assert bodies == [] or all(
        KEY not in json.dumps(b) and RUNNER_TOKEN not in json.dumps(b) for b in bodies
    )


# ----------------------------------------------------------------- artifacts and grader creates


async def _fast_client(stack) -> SandboxClient:
    async def no_sleep(_seconds: float) -> None:
        return None

    return SandboxClient(
        "https://sandbox.test", holder=HOLDER, transport=stack.transport(), sleep=no_sleep
    )


@dataclass
class ChildRun:
    """The runner TD's trial loop for one task: the sandbox API's trial routes in memory, the run's
    records on the fake socket; ``post_at`` is how many sandbox-api requests were sent when each
    result was posted, so a DELETE's index shows it came after the post."""

    context: Any
    routes: Any
    post_at: list[int]

    async def run(self, runner) -> Any:
        from chutes_sandboxes_runner import child as child_mod

        return await asyncio.wait_for(child_mod.run_trials(self.context, runner), 60)

    def deletes(self, stack) -> list[int]:
        order = [(r["method"], r["route"]) for r in stack.requests]
        return [i for i, step in enumerate(order) if step == ("DELETE", "/v1/sandboxes/{id}")]


async def _child_run(stack, set_doc: dict, client: SandboxClient) -> ChildRun:
    from chutes_sandboxes_runner import records as rec
    from chutes_sandboxes_runner.child import Deadline, MonotonicClock, RunContext

    from tests.fakes.runner_td import Routes, SyntheticSandboxd, opened

    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await opened(sink, recorder)
    spec = {
        "run_id": "run-1",
        "set": {
            "set_id": set_doc["set_id"],
            "harness": "harbor",
            "grading_mode": set_doc["grading"]["mode"],
        },
        "agent": "oracle",
        "parallel_trials": 1,
        "tasks": [
            {
                "task_id": "fix-git",
                "order": 0,
                "attempts_allowed": 2,
                "budget": {"attempt_seconds": 3600, "failed_attempt_seconds": 60},
                "images": {"agent": None, "grader": None},
            }
        ],
        "limits": {"run_deadline_seconds": 3600},
    }
    clock = MonotonicClock()
    now = clock.mono_ns()
    routes = Routes()
    post_at: list[int] = []
    routes.on_post = lambda result: post_at.append(len(stack.requests))
    context = RunContext(
        spec=spec,
        set_doc=set_doc,
        recorder=recorder,
        client=client,
        routes=routes,
        gate=None,
        config={},
        deadline=Deadline(
            clock, claim_sent_ns=now, claim_received_ns=now, run_deadline_seconds=3600
        ),
    )
    return ChildRun(context, routes, post_at)


def _oracle_runner(task: Path, tmp_path: Path):
    async def runner(ctx):
        spec = _spec(task, tmp_path, ctx.set_doc, [], trial_id=ctx.trial_id, cancel=ctx.cancel)
        spec.run_id = ctx.run_id
        return (
            await run_harbor_trial(spec, client=ctx.client, gate=None, allowed_agents=ORACLE)
        ).result

    return runner


async def test_missing_optional_artifact_keeps_the_reward(runner_env, tmp_path) -> None:
    """Harbor downloads artifacts best-effort; a missing one is a request-scoped
    file_not_found, never recorded, so the barrier keeps the reward (Docker parity)."""
    task = make_task(tmp_path / "tasks", name="with-artifact")
    toml = task / "task.toml"
    toml.write_text(
        toml.read_text().replace(
            'schema_version = "1.4"\n',
            'schema_version = "1.4"\nartifacts = ["/app/missing.txt"]\n',
            1,
        )
    )
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    assert out.result["reward_micros"] == 1_000_000
    assert any(r["route"] == "/v1/sandboxes/{id}/files" for r in runner_env.calls("GET"))


async def test_grader_poll_failure_deletes_the_grader(runner_env, tmp_path) -> None:
    """The grader is tracked as soon as the create names it, so a failed
    wait_running still deletes it before the platform_fault result."""
    runner_env.faults.connect_error_once[("GET", "/v1/sandboxes/{id}")] = 5
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, SWE_SET, []),
        client=await _fast_client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    (grader,) = runner_env.sandboxes.values()
    assert grader.owner["role"] == "grader" and grader.deleted
    assert out.result["sandboxes"] == [{"sandbox_id": grader.id, "role": "grader"}]


async def test_lost_grader_create_reply_is_replayed_and_deleted(runner_env, tmp_path) -> None:
    """An unknown grader create outcome gets the same-key replay; the grader it names
    is deleted."""
    runner_env.faults.edge_status_after_once[("POST", "/v1/sandboxes")] = [
        (504, "edge_upstream_timeout")
    ]
    client = await _fast_client(runner_env)
    client.max_attempts = 1
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, SWE_SET, []),
        client=client,
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    (grader,) = runner_env.sandboxes.values()
    assert grader.deleted
    creates = runner_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and creates[0]["idempotency_key"] == creates[1]["idempotency_key"]


async def test_lost_grader_create_then_connect_error_is_replayed_and_deleted(
    runner_env, tmp_path
) -> None:
    """For the grader: the first create committed and lost its reply, the resend failed to connect;
    the grader is still replayed, tracked and deleted."""
    runner_env.faults.sequence[("POST", "/v1/sandboxes")] = ["lost", "connect"]
    client = await _fast_client(runner_env)
    client.max_attempts = 2
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, SWE_SET, []),
        client=client,
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"  # no agent sandbox was ever created
    (grader,) = runner_env.sandboxes.values()
    assert grader.deleted
    assert [s["sandbox_id"] for s in out.sandboxes] == [grader.id]


async def test_unresolved_agent_create_is_failed_not_platform_fault(runner_env, tmp_path) -> None:
    """A create whose outcome stays unknown never establishes pre-start."""
    import chutes_sandboxes.harbor as ch

    original = ch.SandboxClient.create_sandbox
    calls = {"n": 0}

    async def lost(self, body, *, idempotency_key, **_):  # every create's reply is lost
        calls["n"] += 1
        from chutes_sandboxes.client import TransportFailure

        raise TransportFailure("reply lost: ReadError", sent=True)

    ch.SandboxClient.create_sandbox = lost  # type: ignore[method-assign]
    try:
        out = await run_harbor_trial(
            _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
            client=await _client(runner_env),
            gate=None,
            allowed_agents=ORACLE,
        )
    finally:
        ch.SandboxClient.create_sandbox = original  # type: ignore[method-assign]
    assert calls["n"] == 2  # the create and one same-key replay
    assert out.result["class"] == "failed"


# -------------------------------------------------- links, timeouts, the barrier and rewards


async def test_task_symlink_to_a_host_file_is_refused_before_any_create(
    runner_env, tmp_path
) -> None:
    """No runner-host file reaches a TD through a task link."""
    host = tmp_path / "runner-token"
    host.write_text("RUNNER-HOST-SECRET-CONTENT")
    task = make_task(tmp_path / "tasks", name="linked")
    (task / "tests" / "x").symlink_to(host)
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    assert "outside the task tree" in out.result["detail"][0]["message"]
    assert runner_env.sandboxes == {}
    assert b"RUNNER-HOST-SECRET-CONTENT" not in b"".join(r["body"] for r in runner_env.requests)


async def test_inside_task_links_are_copied_as_links(runner_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks", name="inner-link")
    (task / "tests" / "alias.sh").symlink_to("test.sh")
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    copied = tmp_path / "trials" / "task-trial-0001" / "tests" / "alias.sh"
    assert copied.is_symlink()


async def test_agent_timeout_with_a_graded_reward_keeps_harbors_score(runner_env, tmp_path) -> None:
    """Harbor records AgentTimeoutError, still verifies, and counts the reward; the
    claim follows Harbor's own scoring."""
    task = make_task(
        tmp_path / "tasks",
        name="slow-oracle",
        solve_sh="#!/bin/bash\necho 42 > /app/answer.txt\nsleep 30\n",
    )
    toml = task / "task.toml"
    toml.write_text(
        toml.read_text().replace("[agent]\ntimeout_sec = 120.0", "[agent]\ntimeout_sec = 2.0")
    )
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    result_json = json.loads((out.trial_dir / "result.json").read_text())
    assert result_json["exception_info"]["exception_type"] == "AgentTimeoutError"
    assert out.result["class"] == "completed", out.result["detail"]
    assert out.result["reward_micros"] == 1_000_000


async def test_task_without_agent_timeout_gets_the_lifetime_value(
    runner_env, tmp_path, monkeypatch
) -> None:
    """Harbor would apply no agent timeout; the runner applies the 3600 s the
    lifetime counts."""
    from harbor.trial.trial import Trial

    seen = {}
    original = Trial.create.__func__

    async def capture(cls, config, *a, **kw):
        seen["config"] = config
        return await original(cls, config, *a, **kw)

    monkeypatch.setattr(Trial, "create", classmethod(capture))
    task = make_task(tmp_path / "tasks", name="no-agent-timeout")
    toml = task / "task.toml"
    toml.write_text(toml.read_text().replace("[agent]\ntimeout_sec = 120.0\n", "[agent]\n"))
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    assert seen["config"].agent.override_timeout_sec == 3600.0
    (sbx,) = runner_env.sandboxes.values()
    assert sbx.create_body["lifetime_seconds"] == lifetime_seconds(
        build_timeout_sec=600, agent_timeout_sec=3600, verifier_timeout_sec=120 + 600
    )


@pytest.mark.parametrize("own", [True, False], ids=["task-timeout", "no-task-timeout"])
async def test_the_runs_agent_timeout_is_harbors_override_for_every_task(
    runner_env, tmp_path, monkeypatch, own
) -> None:
    """The spec's ``limits.agent_timeout_seconds`` (``HarborTrialSpec.agent_timeout_sec``) is
    Harbor's ``override_timeout_sec`` whether or not the task sets its own, and the agent timeout
    the sandbox lifetime counts."""
    from harbor.trial.trial import Trial

    seen = {}
    original = Trial.create.__func__

    async def capture(cls, config, *a, **kw):
        seen["config"] = config
        return await original(cls, config, *a, **kw)

    monkeypatch.setattr(Trial, "create", classmethod(capture))
    task = make_task(tmp_path / "tasks", name="run-agent-timeout")
    if not own:
        toml = task / "task.toml"
        toml.write_text(toml.read_text().replace("[agent]\ntimeout_sec = 120.0\n", "[agent]\n"))
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, [], agent_timeout_sec=14_400),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    assert seen["config"].agent.override_timeout_sec == 14_400.0
    (sbx,) = runner_env.sandboxes.values()
    assert sbx.create_body["lifetime_seconds"] == lifetime_seconds(
        build_timeout_sec=600, agent_timeout_sec=14_400, verifier_timeout_sec=120 + 600
    )


async def test_a_task_timeout_is_kept_without_the_runs_agent_timeout(
    runner_env, tmp_path, monkeypatch
) -> None:
    """Without the spec's agent timeout a task's own stays Harbor's (no override)."""
    from harbor.trial.trial import Trial

    seen = {}
    original = Trial.create.__func__

    async def capture(cls, config, *a, **kw):
        seen["config"] = config
        return await original(cls, config, *a, **kw)

    monkeypatch.setattr(Trial, "create", classmethod(capture))
    task = make_task(tmp_path / "tasks", name="own-agent-timeout")
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    assert seen["config"].agent.override_timeout_sec is None
    (sbx,) = runner_env.sandboxes.values()
    assert sbx.create_body["lifetime_seconds"] == lifetime_seconds(
        build_timeout_sec=600, agent_timeout_sec=120, verifier_timeout_sec=120 + 600
    )


async def test_missing_record_seq_posts_failed_instead_of_crashing(runner_env, tmp_path) -> None:
    """The sandbox API omits X-Sandbox-Record-Seq; the barrier fails and a valid `failed` result
    is still built."""
    runner_env.faults.omit_record_seq = True
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "failed"
    assert out.result["verdict"] is None


async def test_huge_numeric_reward_posts_failed(runner_env, tmp_path) -> None:
    """An out-of-range reward is a failed claim, never a crash."""
    test_sh = "#!/bin/bash\nmkdir -p /logs/verifier\necho 1e1000 > /logs/verifier/reward.txt\n"
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "tasks", name="huge", test_sh=test_sh), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "failed"
    assert out.result["reward_micros"] is None


async def test_barrier_deadline_bounds_a_hanging_close_poll(
    runner_env, tmp_path, monkeypatch
) -> None:
    """The barrier's 120 s budget (scaled) is a real deadline: a hanging GET after
    the DELETE ends in no verifier_result, well inside the deadline plus slack."""
    import time

    import chutes_sandboxes.harbor as ch

    monkeypatch.setattr(ch, "FINALIZE_POLL_SEC", 0.5)
    runner_env.faults.get_delay_after_delete = 30.0
    started = time.monotonic()
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "failed"
    assert any("DownloadVerifierDirError" in (d["message"] or "") for d in out.result["detail"])
    assert time.monotonic() - started < 25.0  # the 30 s GET was cut at the deadline


# ------------------------------------------------------------------------ the task layout


def _git_repo_with_nested_task(root: Path, task_src: Path) -> tuple[str, str]:
    """A local upstream repository holding the task at datasets/demo/<task>, as Harbor's
    dataset repositories do; returns (file:// URL, commit)."""
    import shutil as _shutil

    repo = root / "upstream"
    nested = repo / "datasets" / "demo" / task_src.name
    _shutil.copytree(task_src, nested)
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "tasks"],
    ):
        subprocess.run(cmd, cwd=repo, env=env, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()
    return f"file://{repo}", commit


async def test_materialized_task_runs_from_the_consumer_path(runner_env, tmp_path) -> None:
    """materialize.py publishes each task at <tasks-root>/<set>/<task>, the path the
    runner's default trial reads, so a nested upstream layout needs no manual relocation."""
    import importlib.util

    from tests.conftest import REPO_ROOT

    spec = importlib.util.spec_from_file_location(
        "materialize", REPO_ROOT / "catalog/materialize.py"
    )
    materialize = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(materialize)

    source_task = make_task(tmp_path / "authoring", name="fix-git")
    url, commit = _git_repo_with_nested_task(tmp_path, source_task)
    set_doc = dict(
        TB_SET,
        source={"kind": "git", "name": url, "pin": commit, "path": "datasets/demo"},
        tasks=[{"task_id": "fix-git", "image": None, "grader_image": None, "evidence": None}],
    )
    tasks_root = tmp_path / "tasks-root"
    rows = materialize.materialize_harbor(set_doc, tasks_root)
    assert rows[0]["kind"] == "ok" and rows[0]["upstream_references"] == ["python:3.12-slim"]
    consumer = tasks_root / TB_SET["set_id"] / "fix-git"  # child.default_runner's path
    assert (consumer / "task.toml").is_file() and not (consumer / ".git").exists()
    out = await run_harbor_trial(
        _spec(consumer, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]


# ------------------------------------------------------------- the finalization allowance


def _near_limit_swe_task(tmp_path: Path) -> Path:
    probe = tmp_path / "probe"
    _seed(probe)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=probe / "testbed", capture_output=True, text=True
    ).stdout.strip()
    test_sh = (
        "#!/bin/bash\nsleep 2\nmkdir -p /logs/verifier\ncd /testbed\n"
        "if grep -q 'return 2' calc.py; then echo 1; else echo 0; fi > /logs/verifier/reward.txt\n"
    )
    task = make_task(
        tmp_path / "tasks",
        name="django__django-2",
        test_sh=test_sh,
        solve_sh="#!/bin/bash\nsed -i 's/return 1/return 2/' /testbed/calc.py\n",
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )
    toml = task / "task.toml"
    toml.write_text(
        toml.read_text().replace("[verifier]\ntimeout_sec = 120.0", "[verifier]\ntimeout_sec = 3.0")
    )
    return task


@pytest.mark.parametrize(("allowance", "expected"), [(12, "completed"), (0.5, "failed")])
async def test_swebench_chain_near_its_limit(
    runner_env, tmp_path, monkeypatch, allowance, expected
) -> None:
    """Scaled: test.sh ends about 1 s before the task's 3 s limit, and the patch
    steps plus a slow close push the whole verification past 3 s. Inside the finalization
    allowance the reward stands; with too small an allowance Harbor's VerifierTimeoutError
    leaves no reward (the allowance is what keeps the pass)."""
    import chutes_sandboxes_runner.harbor_run as hr

    monkeypatch.setattr(hr, "FINALIZE_ALLOWANCE_SEC", allowance)
    runner_env.on_create = _seed
    runner_env.faults.close_polls_open = 2  # each close takes another 2 s poll
    out = await run_harbor_trial(
        _spec(_near_limit_swe_task(tmp_path), tmp_path, SWE_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == expected, out.result["detail"]
    if expected == "completed":
        assert out.result["reward_micros"] == 1_000_000
    else:
        assert any("VerifierTimeoutError" in (d["message"] or "") for d in out.result["detail"])


# --------------------------------------------------------------------------- cancel order


@pytest.mark.parametrize("set_doc", [TB_SET, SWE_SET], ids=["shared", "patch_transfer"])
async def test_cancel_through_pinned_harbor_posts_before_any_delete(
    runner_env, tmp_path, set_doc
) -> None:
    """Cancel arrives while the agent runs; Harbor's own cleanup stops the work
    but leaves the DELETE to the child, which posts `cancelled` first and then deletes every
    sandbox of the trial, in both grading modes."""
    runner_env.on_create = _seed  # a patch-transfer agent records its /testbed baseline
    task = make_task(tmp_path / "tasks", name="fix-git")
    child = await _child_run(runner_env, set_doc, await _client(runner_env))
    cancel = child.context.cancel

    async def hook(sbx, argv, cwd, env, timeout):
        if sbx.owner.get("role") == "agent" and any("/solution/solve.sh" in a for a in argv):
            cancel.set()
            await asyncio.sleep(100)
        return None

    runner_env.exec_hook = hook
    report = await child.run(_oracle_runner(task, tmp_path))
    assert report.cancelled and not report.abandoned
    assert child.context.stop.cause == "cancelled"
    (posted,) = child.routes.posts
    assert posted["class"] == "cancelled"
    (post_index,) = child.post_at
    deletes = child.deletes(runner_env)
    assert deletes and min(deletes) >= post_index  # post, then delete
    assert all(s.deleted for s in runner_env.sandboxes.values())
    roles = sorted(s["role"] for s in posted["sandboxes"])
    assert roles == (["agent", "grader"] if set_doc is SWE_SET else ["agent"])


# ------------------------------------------------------------------------- per-trial totals


async def _gate_with_a_previous_trial(tmp_path: Path) -> ModelGate:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
            },
        )

    return (await gate_run(handler, trial=None)).gate


async def test_refused_trial_never_reports_the_previous_trials_calls(runner_env, tmp_path) -> None:
    """Trial 1 made a model call; trial 2 is refused before any create. Its result carries no model
    calls (the previous trial's are not reported again). In the runner TD ``model_calls`` comes from
    the chain's records (J7), so the client shares the gate's recorder."""
    from chutes_sandboxes_runner.binding import Bindings, RunnerClient

    gate = await _gate_with_a_previous_trial(tmp_path)
    gate.start_trial("trial-1")
    await gate.chat([{"role": "user", "content": "hi"}])
    task = make_task(tmp_path / "t", extra="[[steps]]\nname = 'a'\n")
    client = RunnerClient(
        "https://sandbox.test",
        holder=HOLDER,
        transport=runner_env.transport(),
        recorder=gate.recorder,
        bindings=Bindings(spec={}, runner_sandbox_id=RUNNER_SID),
    )
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, [], trial_id="trial-2"),
        client=client,
        gate=gate,
        allowed_agents=ORACLE,
    )
    calls = out.result["model_calls"]
    assert out.result["class"] == "platform_fault"
    assert (calls["calls"], calls["prompt_tokens"], calls["completion_tokens"]) == (0, 0, 0)
    assert gate.model_calls("trial-1")["calls"] == 1  # the chain keeps trial 1's call
    assert gate.state.run_requests == 1  # run accounting untouched
    await gate.aclose()


# ----------------------------------------------------------------------------------- links


def _root_hop(task: Path, depth: int = 30) -> str:
    deep = "/".join(f"d{i}" for i in range(depth))
    (task / deep).mkdir(parents=True)
    os.symlink("/".join([".."] * depth), task / deep / "sl")
    return f"{deep}/sl"


@pytest.mark.parametrize("name", ["instruction.md", "task.toml"])
async def test_chained_link_to_a_host_file_is_refused_before_any_read(
    runner_env, tmp_path, name
) -> None:
    """A chain of in-tree links resolving to a runner-host file is refused before
    Harbor reads instruction.md or the runner reads and rewrites task.toml."""
    host = tmp_path / "host" / "runner-token"
    host.parent.mkdir()
    host.write_text("RUNNER-HOST-SECRET-CONTENT")
    task = make_task(tmp_path / "tasks", name="chained")
    hop = _root_hop(task)
    (task / name).unlink()
    os.symlink(f"{hop}/" + "/".join([".."] * 30) + str(host), task / name)
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    assert "task_unsupported" in out.result["detail"][0]["message"]
    assert runner_env.sandboxes == {}
    assert host.read_text() == "RUNNER-HOST-SECRET-CONTENT"  # never rewritten
    assert b"RUNNER-HOST-SECRET-CONTENT" not in b"".join(r["body"] for r in runner_env.requests)


async def test_link_that_escapes_only_in_the_copy_is_refused(runner_env, tmp_path) -> None:
    """A chain that leaves the task and re-enters it by its directory name resolves
    inside the source but not inside the trial copy; the copy is checked where it is read."""
    task = make_task(tmp_path / "tasks", name="reenter")
    hop = _root_hop(task)
    (task / "instruction.md").rename(task / "real-instruction.md")
    os.symlink(f"{hop}/../reenter/real-instruction.md", task / "instruction.md")
    from chutes_sandboxes.archives import check_tree_links

    check_tree_links(task)  # inside the source tree
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    assert runner_env.sandboxes == {}
    assert not (tmp_path / "trials" / "task-trial-0001").exists()


# ------------------------------------------------------------------------- an unusable success


async def test_unusable_grader_create_success_is_replayed_and_deleted(runner_env, tmp_path) -> None:
    """The grader create committed and its 2xx body is undecodable.
    The same-key replay names it, it is tracked and deleted, and no agent sandbox exists."""
    runner_env.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed"]
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, SWE_SET, []),
        client=await _fast_client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    (grader,) = runner_env.sandboxes.values()
    assert grader.deleted and [s["sandbox_id"] for s in out.sandboxes] == [grader.id]
    creates = runner_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and creates[0]["idempotency_key"] == creates[1]["idempotency_key"]


async def test_unusable_agent_create_successes_are_failed_not_platform_fault(
    runner_env, tmp_path
) -> None:
    """Hosted, the agent's create: every create answer is unusable; the outcome is unresolved, so
    the claim is failed (scored), never a free retry."""
    runner_env.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed", "malformed"]
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "failed"


# ------------------------------------------------------------- cancel order during a create


@pytest.mark.parametrize(
    ("set_doc", "steps", "held"),
    [
        (TB_SET, ["hold"], "agent"),
        (SWE_SET, ["hold"], "grader"),
        (SWE_SET, ["pass", "hold"], "agent"),
    ],
    ids=["shared-agent", "patch_transfer-grader", "patch_transfer-agent"],
)
async def test_cancel_during_a_create_posts_before_any_delete(
    runner_env, tmp_path, set_doc, steps, held
) -> None:
    """The cancel lands while a create (the agent's, or the preallocated grader's) has committed but
    its reply has not arrived. The same-key replay only names the sandbox; the child posts
    `cancelled` with it, then deletes."""
    task = make_task(tmp_path / "tasks", name="fix-git")
    child = await _child_run(runner_env, set_doc, await _client(runner_env))
    cancel = child.context.cancel
    runner_env.faults.sequence[("POST", "/v1/sandboxes")] = list(steps)

    async def cancel_when_held() -> None:
        while len(runner_env.calls("POST", "/v1/sandboxes")) < len(steps):
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        cancel.set()

    watcher = asyncio.ensure_future(cancel_when_held())
    report = await child.run(_oracle_runner(task, tmp_path))
    await watcher
    assert report.cancelled and not report.abandoned
    assert child.context.stop.cause == "cancelled"
    (posted,) = child.routes.posts
    assert posted["class"] == "cancelled"
    (post_index,) = child.post_at
    deletes = child.deletes(runner_env)
    assert deletes and min(deletes) >= post_index  # post, then delete
    creates = runner_env.calls("POST", "/v1/sandboxes")
    assert creates[-1]["idempotency_key"] == creates[-2]["idempotency_key"]  # the replay
    assert all(s.deleted for s in runner_env.sandboxes.values())
    held_ids = {s.id for s in runner_env.sandboxes.values() if s.owner.get("role") == held}
    assert held_ids and held_ids <= {s["sandbox_id"] for s in posted["sandboxes"]}


async def test_create_replay_outside_a_cancel_still_deletes(runner_env, tmp_path) -> None:
    """Negative: with no cancel, an unknown grader create is replayed and deleted at once, as
    before (no deferral without the child's cancel event)."""
    import asyncio

    runner_env.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed"]
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, SWE_SET, [], cancel=asyncio.Event()),
        client=await _fast_client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    (grader,) = runner_env.sandboxes.values()
    assert grader.deleted
    order = [(r["method"], r["route"]) for r in runner_env.requests]
    first_delete = order.index(("DELETE", "/v1/sandboxes/{id}"))
    assert order[:first_delete].count(("POST", "/v1/sandboxes")) == 2


# --------------------------------------------------------------------- an undecodable reply


async def test_undecodable_grader_create_replies_are_replayed_and_deleted(
    runner_env, tmp_path
) -> None:
    """Every attempt of the grader create commits but its reply cannot be decoded
    (``DecodingError``, which the runner's recovery handles). The same-key replay names the grader;
    it is tracked and deleted, and no agent sandbox exists."""
    client = await _fast_client(runner_env)
    runner_env.faults.sequence[("POST", "/v1/sandboxes")] = ["badgzip"] * client.max_attempts
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, SWE_SET, []),
        client=client,
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    (grader,) = runner_env.sandboxes.values()
    assert grader.deleted and [s["sandbox_id"] for s in out.sandboxes] == [grader.id]
    creates = runner_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == client.max_attempts + 1
    assert len({c["idempotency_key"] for c in creates}) == 1


async def test_an_undecodable_agent_create_reply_is_resent_and_the_trial_runs(
    runner_env, tmp_path
) -> None:
    """Hosted: the agent create commits and its reply cannot be decoded. The same-key resend
    names the sandbox, so the trial runs to `completed` and the sandbox is recorded and
    deleted."""
    runner_env.faults.sequence[("POST", "/v1/sandboxes")] = ["badgzip"]
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t", name="hello-world"), tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    (sbx,) = runner_env.sandboxes.values()
    assert sbx.deleted and [s["sandbox_id"] for s in out.sandboxes] == [sbx.id]


# ----------------------------------------------------------------- a cancel during a replay


@pytest.mark.parametrize(
    ("set_doc", "steps", "edge_500", "replayed"),
    [
        (TB_SET, ["malformed"], False, "agent"),
        (SWE_SET, [], True, "grader"),
        (SWE_SET, ["malformed"], False, "grader"),
        (SWE_SET, ["pass", "malformed"], False, "agent"),
    ],
    ids=["shared-agent", "grader-unknown-5xx", "grader-unusable", "patch_transfer-agent"],
)
async def test_a_cancel_during_an_already_running_replay_still_posts_first(
    runner_env, tmp_path, monkeypatch, set_doc, steps, edge_500, replayed
) -> None:
    """A create's outcome is unknown (an unusable reply, or a 5xx after the origin committed), so
    its same-key replay starts while nothing is cancelled. The hosted cancel lands while that replay
    is in flight. The replay's DELETE is decided once it returns, so it is left to the child: the
    child posts `cancelled` naming the sandbox, then deletes; the replay's DELETE never comes
    first."""
    from tests.fakes import fake_api

    task = make_task(tmp_path / "tasks", name="fix-git")
    child = await _child_run(runner_env, set_doc, await _fast_client(runner_env))
    cancel = child.context.cancel
    runner_env.faults.sequence[("POST", "/v1/sandboxes")] = list(steps)
    if edge_500:
        runner_env.faults.edge_status_after_once[("POST", "/v1/sandboxes")] = [
            (500, "internal_error")
        ]
    replay_index = len(steps) + 1 if steps else 2
    seen = {"creates": 0}
    original = fake_api.FaultTransport.handle_async_request

    async def cancel_inside_the_replay(self, request):
        if request.method == "POST" and request.url.path == "/v1/sandboxes":
            seen["creates"] += 1
            if seen["creates"] == replay_index:
                cancel.set()  # the replay is already running
                await asyncio.sleep(0.2)
        return await original(self, request)

    monkeypatch.setattr(fake_api.FaultTransport, "handle_async_request", cancel_inside_the_replay)
    report = await child.run(_oracle_runner(task, tmp_path))
    assert seen["creates"] == replay_index
    assert report.cancelled and not report.abandoned
    assert child.context.stop.cause == "cancelled"
    (posted,) = child.routes.posts
    assert posted["class"] == "cancelled"
    (post_index,) = child.post_at
    deletes = child.deletes(runner_env)
    assert deletes and min(deletes) >= post_index  # post, then delete
    creates = runner_env.calls("POST", "/v1/sandboxes")
    assert creates[-1]["idempotency_key"] == creates[-2]["idempotency_key"]  # the replay
    assert all(s.deleted for s in runner_env.sandboxes.values())
    ids = {s.id for s in runner_env.sandboxes.values() if s.owner.get("role") == replayed}
    assert ids and ids <= {s["sandbox_id"] for s in posted["sandboxes"]}


@pytest.mark.parametrize("cancelled", [True, False])
async def test_grader_failure_cleanup_leaves_deletes_to_the_child_under_a_cancel(
    chutes_env, cancelled
) -> None:
    """The grader-failure cleanup asks for the deferral when it runs. Under a
    hosted cancel it sends no DELETE (the child posts `cancelled`, then deletes); otherwise it
    deletes (negative)."""
    import asyncio

    from chutes_sandboxes_runner.harbor_run import _delete_all

    from chutes_sandboxes.harbor import DEFER_DELETE

    client = await _fast_client(chutes_env)
    view = await client.create_sandbox(
        {"image": "python:3.12-slim", "workdir": "/app"}, idempotency_key="k-grader-cleanup"
    )
    event = asyncio.Event()
    if cancelled:
        event.set()
    token = DEFER_DELETE.set(event)
    try:
        all_deleted = await _delete_all(client, [{"sandbox_id": view["id"], "role": "grader"}])
    finally:
        DEFER_DELETE.reset(token)
    deletes = chutes_env.calls("DELETE", "/v1/sandboxes/{id}")
    (sbx,) = chutes_env.sandboxes.values()
    if cancelled:
        assert not all_deleted and not deletes and not sbx.deleted
    else:
        assert all_deleted and len(deletes) == 1 and sbx.deleted


# ------------------------------------------------ a cancel at a grader-allocation failure


@pytest.mark.parametrize("failure", ["grader-poll-failed", "grader-create-refused"])
async def test_a_cancel_landing_with_the_grader_failure_return_posts_cancelled_and_deletes(
    runner_env, tmp_path, monkeypatch, failure
) -> None:
    """The hosted cancel lands in the same event-loop step in which the grader-allocation failure
    path returns. Under the cancel that path deletes nothing, so the trial task and the cancel wait
    finish together; the child posts `cancelled`, then deletes every sandbox the trial created
    (never platform_fault with the grader left to the sandbox API's 60 s sweep)."""
    from chutes_sandboxes.client import ApiError

    task = make_task(tmp_path / "tasks", name="fix-git")
    child = await _child_run(runner_env, SWE_SET, await _fast_client(runner_env))
    cancel = child.context.cancel
    if failure == "grader-poll-failed":

        async def wait_running(self, sandbox_id, *, budget_seconds):
            cancel.set()  # the cancel arrives as the grader's running poll answers `failed`
            return {"id": sandbox_id, "state": "failed"}

        monkeypatch.setattr(SandboxClient, "wait_running", wait_running)
    else:

        async def create_sandbox(self, body, *, idempotency_key):
            cancel.set()  # the cancel arrives as the grader's create is refused
            raise ApiError(400, "image_build_required", "no grader image")

        monkeypatch.setattr(SandboxClient, "create_sandbox", create_sandbox)

    report = await child.run(_oracle_runner(task, tmp_path))
    assert report.cancelled and not report.abandoned
    assert child.context.stop.cause == "cancelled"
    (posted,) = child.routes.posts  # the cancelled post only: no platform_fault
    assert posted["class"] == "cancelled"
    (post_index,) = child.post_at
    deletes = child.deletes(runner_env)
    assert all(s.deleted for s in runner_env.sandboxes.values())
    if failure == "grader-poll-failed":
        (grader,) = runner_env.sandboxes.values()
        assert [s["sandbox_id"] for s in posted["sandboxes"]] == [grader.id]
        assert deletes and min(deletes) >= post_index  # post, then delete
    else:
        assert not runner_env.sandboxes and not deletes and posted["sandboxes"] == []


# ------------------------------------------------------------------- views that do not decode


@pytest.mark.parametrize("after_delete", [False, True], ids=["running", "terminal"])
@pytest.mark.parametrize(
    "kind", ["list", "null", "string", "number", "egress", "flag", "transcript"]
)
async def test_an_unusable_view_is_failed_never_platform_fault(
    runner_env, tmp_path, kind, after_delete
) -> None:
    """Hosted Harbor: every view of the agent sandbox, from the running poll on or only after its
    delete (the barrier and the runner's own final read), decodes as no usable view. The flag is
    never known false from it, so the claim is `failed`, never `platform_fault`, and the sandbox is
    deleted; the runner's final read raises no AttributeError out of run_harbor_trial."""
    runner_env.faults.unusable_view = kind
    runner_env.faults.unusable_view_after_delete = after_delete
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, TB_SET, []),
        client=await _fast_client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "failed", out.result["detail"]
    (sbx,) = runner_env.sandboxes.values()
    assert sbx.deleted and runner_env.calls("DELETE", "/v1/sandboxes/{id}")


# ------------------------------------------------------------- exact image identities (hosted)


def _installed_catalog() -> dict:
    from chutes_sandboxes.catalog import load_catalog

    return load_catalog()


def _listed_tb2_builds() -> list[tuple[str, str]]:
    tb2 = next(s for s in _installed_catalog()["sets"] if s["set_id"] == "terminal-bench-2")
    return [
        (t["task_id"], t["image"]["build_record_sha256"])
        for t in tb2["tasks"]
        if t["image"] and t["image"]["build_record_sha256"]
    ]


@pytest.mark.parametrize(("task_id", "sha"), _listed_tb2_builds())
async def test_every_listed_tb2_build_is_created_by_its_record_sha(
    runner_env, tmp_path, task_id, sha
) -> None:
    """For every listed build entry the create carries exactly that entry's record sha, filled
    by the VM child from its installed catalog; a newer registration of the same {set, task,
    variant} does not change the body (the dict form would resolve to it)."""
    from chutes_sandboxes_runner.child import catalog_images

    tb2 = next(s for s in _installed_catalog()["sets"] if s["set_id"] == "terminal-bench-2")
    runner_env.registrations += [
        {"sha": sha, "set_id": "terminal-bench-2", "task_id": task_id, "variant": "agent_ready"},
        {
            "sha": "e" * 64,
            "set_id": "terminal-bench-2",
            "task_id": task_id,
            "variant": "agent_ready",
        },
    ]
    task = make_task(tmp_path / "tasks", name=task_id)
    out = await run_harbor_trial(
        _spec(
            task,
            tmp_path,
            dict(TB_SET, tasks=tb2["tasks"]),
            [],
            images=catalog_images(tb2, task_id),
        ),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    (sbx,) = runner_env.sandboxes.values()
    assert sbx.create_body["build_ref"] == sha and "image" not in sbx.create_body
    assert sbx.image["build_record_sha256"] == sha  # not the newer "e" * 64


async def test_the_listed_swe_build_creates_agent_and_grader_by_record_sha(
    runner_env, tmp_path
) -> None:
    from chutes_sandboxes_runner.child import catalog_images

    swe = next(s for s in _installed_catalog()["sets"] if s["set_id"] == "swebench-verified")
    entry = next(t for t in swe["tasks"] if t["task_id"] == "pytest-dev__pytest-5809")
    runner_env.on_create = _seed
    probe = tmp_path / "probe"
    _seed(probe)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=probe / "testbed",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    task = make_task(
        tmp_path / "tasks",
        name="pytest-dev__pytest-5809",
        test_sh="#!/bin/bash\nmkdir -p /logs/verifier\ncd /testbed\n"
        "if grep -q 'return 2' calc.py; then echo 1; else echo 0; fi > /logs/verifier/reward.txt\n",
        solve_sh="#!/bin/bash\nsed -i 's/return 1/return 2/' /testbed/calc.py\n",
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )
    out = await run_harbor_trial(
        _spec(task, tmp_path, SWE_SET, [], images=catalog_images(swe, entry["task_id"])),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    by_role = {s.owner["role"]: s.create_body for s in runner_env.sandboxes.values()}
    assert by_role["agent"]["build_ref"] == entry["image"]["build_record_sha256"]
    assert by_role["grader"]["build_ref"] == entry["grader_image"]["build_record_sha256"]


@pytest.mark.parametrize(
    ("set_doc", "images", "missing"),
    [
        (TB_SET, {"agent": None, "grader": None}, "agent"),
        (SWE_SET, {"agent": ("build_ref", AGENT_SHA), "grader": None}, "grader"),
    ],
    ids=["tb2-no-agent", "swe-no-grader"],
)
async def test_a_trial_without_its_identities_is_refused_before_any_create(
    runner_env, tmp_path, set_doc, images, missing
) -> None:
    """The runner never falls back to the dict form: a missing identity refuses the trial
    before any create (pre-start)."""
    out = await run_harbor_trial(
        _spec(make_task(tmp_path / "t"), tmp_path, set_doc, [], images=images),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault"
    assert any(f"no {missing}" in (d.get("message") or "") for d in out.result["detail"])
    assert runner_env.calls("POST", "/v1/sandboxes") == []


async def test_the_child_refuses_a_task_its_catalog_does_not_list(runner_env, tmp_path) -> None:
    from chutes_sandboxes_runner.child import catalog_images

    from tests.conftest import EARLIER_TASK_LIST

    tb2 = next(s for s in _installed_catalog()["sets"] if s["set_id"] == "terminal-bench-2")
    assert catalog_images(tb2, "not-listed") == {"agent": None, "grader": None}
    x0 = json.loads(EARLIER_TASK_LIST.read_text())
    x0_tb2 = next(s for s in x0["sets"] if s["set_id"] == "terminal-bench-2")
    assert catalog_images(x0_tb2, "fix-git") == {"agent": None, "grader": None}  # image null in x0


# ------------------------------------------------------- the grader install evidence

CONDA_ACTIVATE = "conda() { export PATH=/opt/miniconda3/envs/testbed/bin:$PATH; }\n"
INSTALL_LINE = "python -m pip install -e ."


def _seed_testbed(root: Path) -> None:
    """The SWE-bench testbed's shape: the repository, conda's activation and the testbed
    interpreter, whose offline `pip install -e .` succeeds."""
    _seed(root)
    activate = root / "opt/miniconda3/bin/activate"
    activate.parent.mkdir(parents=True, exist_ok=True)
    activate.write_text(CONDA_ACTIVATE)
    python = root / "opt/miniconda3/envs/testbed/bin/python"
    python.parent.mkdir(parents=True, exist_ok=True)
    python.write_text("#!/bin/sh\nexit 0\n")
    python.chmod(0o755)


def _install_task(tmp_path: Path, *, verifier: str | None = "timeout_sec = 120.0") -> Path:
    """A patch-transfer task whose test.sh installs before grading, like the pinned SWE-bench
    Verified scripts (setup, then the install line, then the tests)."""
    probe = tmp_path / "probe"
    _seed(probe)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=probe / "testbed", capture_output=True, text=True
    ).stdout.strip()
    test_sh = (
        "#!/bin/bash\nset -uo pipefail -x\ncd /testbed\n"
        "source /opt/miniconda3/bin/activate\nconda activate testbed\n"
        f"export LANG=en_US.UTF-8\n{INSTALL_LINE}\n"
        "mkdir -p /logs/verifier\n"
        "if grep -q 'return 2' calc.py; then echo 1; else echo 0; fi > /logs/verifier/reward.txt\n"
    )
    task = make_task(
        tmp_path / "tasks",
        name="django__django-3",
        test_sh=test_sh,
        solve_sh="#!/bin/bash\nsed -i 's/return 1/return 2/' /testbed/calc.py\n",
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )
    toml = task / "task.toml"
    replacement = f"[verifier]\n{verifier}" if verifier else "[verifier]"
    toml.write_text(toml.read_text().replace("[verifier]\ntimeout_sec = 120.0", replacement))
    return task


def _install_argv(task: Path) -> list[str]:
    from chutes_sandboxes.harbor_install import install_step

    step = install_step((task / "tests/test.sh").read_bytes())
    assert step is not None and step.install_line == INSTALL_LINE
    return step.argv()


def _watch(runner_env, task: Path, respond=None) -> list[tuple[str, list[str], float]]:
    """Record every exec (sandbox, argv, timeout); ``respond`` may answer the install exec."""
    seen: list[tuple[str, list[str], float]] = []
    install = _install_argv(task)

    async def hook(sbx, argv, cwd, env, timeout):
        seen.append((sbx.id, list(argv), timeout))
        if respond is not None and list(argv) == install:
            return await respond(sbx, cwd, env, timeout)
        return None

    runner_env.exec_hook = hook
    return seen


async def _install_trial(runner_env, tmp_path, task: Path, agent: str = "oracle"):
    runner_env.on_create = _seed_testbed
    spec = _spec(task, tmp_path, SWE_SET, [])
    spec.agent_name = agent
    return await run_harbor_trial(
        spec, client=await _client(runner_env), gate=None, allowed_agents=frozenset({agent})
    )


def _grader(runner_env):
    return next(s for s in runner_env.sandboxes.values() if s.owner["role"] == "grader")


def _override(out) -> float:
    config = json.loads((out.trial_dir / "config.json").read_text())
    return config["verifier"]["override_timeout_sec"]


async def test_the_oracle_grader_runs_the_install_exec_after_the_apply(runner_env, tmp_path):
    """After the patch applies and before Harbor's
    Verifier runs test.sh, one recorded exec runs test.sh's prefix in the grader under the
    task's verifier timeout; its record is kept beside the unchanged result; the verifier
    override is 2 x T + 600 and the grader's lifetime follows it."""
    from chutes_sandboxes_runner.harbor_run import FINALIZE_ALLOWANCE_SEC

    from chutes_sandboxes import plans
    from chutes_sandboxes.canonical import canonical_sha256
    from chutes_sandboxes.harbor_install import install_supports

    task = _install_task(tmp_path)
    seen = _watch(runner_env, task)
    out = await _install_trial(runner_env, tmp_path, task)
    assert out.result["class"] == "completed", out.result["detail"]
    assert out.result["reward_micros"] == 1_000_000
    install = _install_argv(task)
    grader = _grader(runner_env)
    on_grader = [(argv, timeout) for sbx, argv, timeout in seen if sbx == grader.id]
    order = [argv[-1] for argv, _ in on_grader]
    apply_at = next(i for i, c in enumerate(order) if "git apply --verbose" in c)
    install_at = [i for i, (argv, _) in enumerate(on_grader) if argv == install]
    tests_at = next(i for i, c in enumerate(order) if "/tests/test.sh" in c)
    assert install_at == [apply_at + 1] and install_at[0] < tests_at
    assert on_grader[install_at[0]][1] == 120.0  # the task's verifier timeout, not 60
    assert not [s for s, argv, _ in seen if argv == install and s != grader.id]
    record = out.install_record
    assert record["prefix_sha256"] == hashlib.sha256(install[2].encode()).hexdigest()
    assert record["argv_sha256"] == canonical_sha256(install)
    assert record["exit_code"] == 0 and record["timed_out"] is False
    assert isinstance(record["outcome_seq"], int)
    assert install_supports(record, has_install_step=True)
    assert "install_record" not in out.result and "install" not in json.dumps(out.result)
    # the grader's plan stays `none`
    assert plans.plan_sha256(grader.plan) == plans.plan_sha256(plans.NONE_PLAN)
    # the override and the grader's lifetime include one more verifier timeout
    assert _override(out) == 2 * 120.0 + FINALIZE_ALLOWANCE_SEC
    assert grader.create_body["lifetime_seconds"] == lifetime_seconds(
        build_timeout_sec=600.0, agent_timeout_sec=120.0, verifier_timeout_sec=2 * 120.0 + 600
    )


async def test_without_the_oracle_there_is_no_install_exec(runner_env, tmp_path) -> None:
    """Hosted model runs are unchanged: no install exec, the override and lifetime as before."""
    task = _install_task(tmp_path)
    seen = _watch(runner_env, task)
    out = await _install_trial(runner_env, tmp_path, task, agent="nop")
    assert out.install_record is None
    assert not [argv for _, argv, _ in seen if argv == _install_argv(task)]
    assert _override(out) == 120.0 + 600
    assert _grader(runner_env).create_body["lifetime_seconds"] == lifetime_seconds(
        build_timeout_sec=600.0, agent_timeout_sec=120.0, verifier_timeout_sec=120.0 + 600
    )


async def test_an_install_exec_exit_1_is_not_support_whatever_the_reward(runner_env, tmp_path):
    """Negative: the install exec exits 1 and the reward file then says 1."""
    from chutes_sandboxes.harbor_install import install_supports
    from tests.fakes.executor import ExecOutcome

    async def fails(sbx, cwd, env, timeout):
        return ExecOutcome(1, None, False, b"", b"offline install failed", 5)

    task = _install_task(tmp_path)
    _watch(runner_env, task, fails)
    out = await _install_trial(runner_env, tmp_path, task)
    assert out.result["class"] == "completed" and out.result["reward_micros"] == 1_000_000
    assert out.install_record["exit_code"] == 1 and out.install_record["timed_out"] is False
    assert not install_supports(out.install_record, has_install_step=True)


async def test_a_slow_install_is_cut_at_the_verifier_timeout(runner_env, tmp_path) -> None:
    """A stub install sleeping past the task's 2 s verifier timeout is cut there,
    records timed_out, and is not support; test.sh still runs."""
    from chutes_sandboxes.harbor_install import install_supports

    bounds: list[float] = []

    async def sleeps(sbx, cwd, env, timeout):
        bounds.append(timeout)
        return await runner_env.executor.run(
            sbx.root, ["bash", "-c", "sleep 5"], cwd=cwd, env=env, timeout=timeout
        )

    task = _install_task(tmp_path, verifier="timeout_sec = 2.0")
    _watch(runner_env, task, sleeps)
    out = await _install_trial(runner_env, tmp_path, task)
    assert bounds == [2.0]
    assert out.install_record["timed_out"] is True and out.install_record["exit_code"] is None
    assert not install_supports(out.install_record, has_install_step=True)
    assert out.result["class"] == "completed", out.result["detail"]  # test.sh still ran


async def test_a_90_s_install_completes_under_the_default_600_s_timeout(runner_env, tmp_path):
    """Patched clock: a 90 s install under Harbor's default 600 s verifier timeout completes with
    exit 0 (a 60 s step bound would cut it)."""
    from chutes_sandboxes_runner.harbor_run import FINALIZE_ALLOWANCE_SEC

    from chutes_sandboxes.harbor import PATCH_STEP_TIMEOUT
    from tests.fakes.executor import ExecOutcome

    install_seconds = 90

    async def clock(sbx, cwd, env, timeout):
        if install_seconds > timeout:
            return ExecOutcome(None, 9, True, b"", b"", int(timeout * 1000))
        return ExecOutcome(0, None, False, b"installed\n", b"", install_seconds * 1000)

    task = _install_task(tmp_path, verifier=None)  # no [verifier] timeout_sec: 600 s
    seen = _watch(runner_env, task, clock)
    out = await _install_trial(runner_env, tmp_path, task)
    (bound,) = [t for _, argv, t in seen if argv == _install_argv(task)]
    assert bound == 600.0 and install_seconds > PATCH_STEP_TIMEOUT
    assert out.install_record["exit_code"] == 0 and out.install_record["timed_out"] is False
    assert _override(out) == 2 * 600.0 + FINALIZE_ALLOWANCE_SEC


# --------------------------------------------- the runner TD's client through pinned Harbor

GT01_SESSION = next(
    iter(
        json.loads(
            (
                Path(__file__).resolve().parents[1]
                / "fixtures/shared/sandbox_runner_v3/golden/GT-01.json"
            ).read_text()
        )["view"]["sandboxes"].values()
    )
)["session"]


def _identity(role: str, sha: str) -> dict:
    return {
        "kind": "build",
        "repository": f"sandbox/tasks/terminal-bench-2/fix-git/{role}_ready",
        "manifest_digest": "sha256:" + sha[:1] * 64,
        "build_record_sha256": sha,
    }


def _td_build(role: str) -> dict:
    """A task image's build record as the runner image bakes it (an image under 4 GiB: tmpfs,
    GT-01's runtime), named by its canonical sha256."""
    return {
        "image": {
            "repository": f"sandbox/tasks/terminal-bench-2/fix-git/{role}_ready",
            "uncompressed_bytes": 1 << 30,
        }
    }


TD_BUILDS = {canonical_sha256(_td_build(role)): _td_build(role) for role in ("agent", "grader")}
TD_AGENT_SHA, TD_GRADER_SHA = TD_BUILDS
TD_IMAGES = {"agent": ("build_ref", TD_AGENT_SHA), "grader": ("build_ref", TD_GRADER_SHA)}
TD_TASK = {
    "images": {
        "agent": _identity("agent", TD_AGENT_SHA),
        "grader": _identity("grader", TD_GRADER_SHA),
    }
}


def _verified_session(sbx, swap: dict | None = None) -> dict:
    """The session the sandbox API verified for a sandbox: GT-01's, bound to this create (its run
    binding, plan, process, lifetime) and to the spec's identity for its role; ``swap`` replaces
    fields."""
    from chutes_sandboxes_runner import sandbox_session as ss

    params = ss.create_view(sbx.create_body)
    run = params["run"]
    identity = TD_TASK["images"][run["role"]]
    session = json.loads(json.dumps(GT01_SESSION))
    session.update(
        sandbox_id=sbx.id,
        caller_kind="runner",
        role=run["role"],
        run_id=run["run_id"],
        trial_id=run["trial_id"],
        lifetime_max_seconds=params["lifetime_seconds"],
    )
    session["egress"] = dict(
        session["egress"], plan=sbx.create_body["egress"], plan_sha256=params["plan_sha256"]
    )
    session["process"] = dict(session["process"], requested=params["process"])
    session["task_image"] = dict(
        session["task_image"],
        repository=identity["repository"],
        manifest_digest=identity["manifest_digest"],
        build_record_sha256=identity["build_record_sha256"],
        upstream_reference=None,
    )
    session.update(swap or {})
    return session


async def _td_client(stack, set_doc: dict, *, swap: dict | None = None):
    """The runner TD's recording client on the fake API: uuid sandbox ids,
    a verified session per sandbox, and the run's records on the fake socket."""
    from chutes_sandboxes_runner import records as rec
    from chutes_sandboxes_runner.binding import Bindings, RunnerClient

    from chutes_sandboxes import plans
    from tests.fakes.runner_td import CREDENTIAL, SyntheticSandboxd, opened

    mode = set_doc["grading"]["mode"]
    spec = {
        "run_id": "run-1",
        "egress": {
            "plans": {
                "agent": plans.hosted_plan("harbor", "agent", mode, []),
                "grader": plans.hosted_plan("harbor", "grader", "patch_transfer", [])
                if mode == "patch_transfer"
                else None,
            }
        },
    }
    stack.uuid_ids = True
    stack.session_document = lambda sbx: _verified_session(sbx, swap)
    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await opened(sink, recorder)
    bindings = Bindings(
        spec=spec,
        runner_sandbox_id=RUNNER_SID,
        secrets=(KEY.encode(), CREDENTIAL.encode()),
        builds=TD_BUILDS,
    )
    bindings.open_trial("trial-0001", TD_TASK)
    client = RunnerClient(
        "https://sandbox.test",
        holder=HOLDER,
        transport=stack.transport(),
        recorder=recorder,
        bindings=bindings,
    )
    return client, sink


def _swe_task_for(stack, tmp_path: Path) -> Path:
    stack.on_create = _seed
    probe = tmp_path / "probe"
    _seed(probe)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=probe / "testbed", capture_output=True, text=True
    ).stdout.strip()
    return make_task(
        tmp_path / "tasks",
        name="django__django-1",
        test_sh=(
            "#!/bin/bash\nmkdir -p /logs/verifier\ncd /testbed\n"
            "if grep -q 'return 2' calc.py; then echo 1; else echo 0; fi "
            "> /logs/verifier/reward.txt\n"
        ),
        solve_sh="#!/bin/bash\nsed -i 's/return 1/return 2/' /testbed/calc.py\n",
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )


def _task_for(stack, tmp_path: Path, set_doc: dict) -> Path:
    if set_doc is SWE_SET:
        return _swe_task_for(stack, tmp_path)
    return make_task(tmp_path / "tasks", name="hello-world")


def _created(sink) -> dict[str, str]:
    """``{sandbox_id: role}`` of the trial's creates, from their outcomes."""
    accepts = {
        r["data"]["call_id"]: r["data"]["params"]["run"]["role"]
        for r in sink.records
        if r["op"] == "sandbox_call" and r["stage"] == "accept" and r["data"]["op"] == "create"
    }
    return {
        r["data"]["sandbox_id"]: accepts[r["data"]["call_id"]]
        for r in sink.records
        if r["op"] == "sandbox_call"
        and r["stage"] == "outcome"
        and r["data"]["call_id"] in accepts
        and r["data"].get("sandbox_id")
    }


def _accepts(sink, sandbox_id: str) -> list[dict]:
    return [
        r
        for r in sink.records
        if r["op"] == "sandbox_call"
        and r["stage"] == "accept"
        and r["data"].get("sandbox_id") == sandbox_id
    ]


@pytest.mark.parametrize("set_doc", [TB_SET, SWE_SET], ids=["shared", "patch_transfer"])
async def test_the_runner_tds_client_binds_each_sandbox_before_its_first_operation(
    runner_env, tmp_path, set_doc
) -> None:
    """Through pinned Harbor with the runner TD's recording client: each sandbox the trial creates
    is bound (``sandbox_bound`` for the session the sandbox API verified, its role) after its
    running wait and before its first operation; each egress advance's accept names the phase it
    leaves, the one the previous advance entered (consumed views); every sandbox is deleted; the
    claim's ``model_calls`` comes from the chain."""
    from chutes_sandboxes_runner import sandbox_session as ss

    client, sink = await _td_client(runner_env, set_doc)
    out = await run_harbor_trial(
        _spec(_task_for(runner_env, tmp_path, set_doc), tmp_path, set_doc, [], images=TD_IMAGES),
        client=client,
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    created = _created(sink)
    assert sorted(created.values()) == (["agent", "grader"] if set_doc is SWE_SET else ["agent"])
    bound = {r["data"]["sandbox_id"]: r for r in sink.records if r["op"] == "sandbox_bound"}
    assert set(bound) == set(created)
    assert not [r for r in sink.records if r["op"] in ("sandbox_unadmitted", "trial_latch")]
    for sandbox_id, role in created.items():
        record = bound[sandbox_id]
        session = _verified_session(runner_env.sandboxes[sandbox_id])
        assert record["data"]["role"] == role and record["data"]["caller_kind"] == "runner"
        assert record["data"]["session_sha256"] == ss.session_sha256(session)
        operations = [r for r in _accepts(sink, sandbox_id) if r["data"]["op"] != "delete"]
        assert operations and record["seq"] < min(r["seq"] for r in operations)
        advances = [r["data"]["params"] for r in operations if r["data"]["op"] == "egress_advance"]
        phase = "setup"
        for params in advances:
            assert params["from"] == phase
            phase = params["to"]
        deletes = [r for r in _accepts(sink, sandbox_id) if r["data"]["op"] == "delete"]
        assert deletes and runner_env.sandboxes[sandbox_id].deleted
    agent = next(sid for sid, role in created.items() if role == "agent")
    agent_advances = [
        (r["data"]["params"]["from"], r["data"]["params"]["to"])
        for r in _accepts(sink, agent)
        if r["data"]["op"] == "egress_advance"
    ]
    assert agent_advances == [("setup", "agent"), ("agent", "grading")]
    assert out.result["model_calls"] == ss.model_calls_aggregate(sink.records, "trial-0001")


@pytest.mark.parametrize("set_doc", [TB_SET, SWE_SET], ids=["shared", "patch_transfer"])
async def test_an_owner_kind_swap_is_refused_pre_start_and_the_sandbox_deleted(
    runner_env, tmp_path, set_doc
) -> None:
    """The sandbox API verifies a session whose owner kind is ``password`` for a
    runner-created sandbox. The pre-use check refuses it (``binding_mismatch``) before any
    operation: ``trial_latch`` then ``sandbox_unadmitted``, no exec or upload, the sandbox
    deleted, and the claim is pre-start (``platform_fault``)."""
    client, sink = await _td_client(runner_env, set_doc, swap={"caller_kind": "password"})
    out = await run_harbor_trial(
        _spec(_task_for(runner_env, tmp_path, set_doc), tmp_path, set_doc, [], images=TD_IMAGES),
        client=client,
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "platform_fault", out.result["detail"]
    created = _created(sink)
    (refused,) = created  # the first create is refused; nothing else is created
    latches = [r["data"] for r in sink.records if r["op"] == "trial_latch"]
    unadmitted = [r["data"] for r in sink.records if r["op"] == "sandbox_unadmitted"]
    assert [(d["reason"], d["sandbox_id"]) for d in latches] == [("binding_mismatch", refused)]
    assert [(d["reason"], d["sandbox_id"]) for d in unadmitted] == [("binding_mismatch", refused)]
    assert not [r for r in sink.records if r["op"] == "sandbox_bound"]
    assert [r["data"]["op"] for r in _accepts(sink, refused)] == ["delete"] * len(
        _accepts(sink, refused)
    )
    assert runner_env.sandboxes[refused].deleted
    assert not runner_env.calls("POST", "/v1/sandboxes/{id}/exec")


# ------------------------------------------------------------- the verifier's per-test reports

from urllib.parse import unquote  # noqa: E402

CTRF = json.dumps({"results": {"tests": [{"name": "test_answer", "status": "passed"}]}})
REPORT = json.dumps({"django__django-1": {"resolved": True, "tests_status": {}}})


def _reports_task(stack, tmp_path: Path, set_doc: dict, *, big: bool = False) -> Path:
    """A task whose test.sh also writes the verifier's per-test report (Terminal-Bench's CTRF
    file, the SWE-bench harness's report.json), over the runner's 1 MiB bound when ``big``."""
    name = "ctrf.json" if set_doc is TB_SET else "report.json"
    content = CTRF if set_doc is TB_SET else REPORT
    write = f"printf '%s' '{content}' > /logs/verifier/{name}\n"
    if big:
        write = f"head -c 800000 /dev/urandom | base64 -w0 > /logs/verifier/{name}\n"
    task = _task_for(stack, tmp_path, set_doc)
    test_sh = task / "tests/test.sh"
    test_sh.write_text(test_sh.read_text() + "mkdir -p /logs/verifier\n" + write)
    return task


def _file_gets(sink) -> list[str]:
    """The verifier directory's file_get paths, in order."""
    return [
        r["data"]["params"]["path"]
        for r in sink.records
        if r["op"] == "sandbox_call"
        and r["stage"] == "accept"
        and r["data"]["op"] == "file_get"
        and r["data"]["params"]["path"].startswith("/logs/verifier/")
    ]


@pytest.mark.parametrize("set_doc", [TB_SET, SWE_SET], ids=["shared", "patch_transfer"])
async def test_the_runner_reads_the_verifiers_per_test_report(
    runner_env, tmp_path, set_doc
) -> None:
    """After the reward file, the runner TD reads the verifier's per-test report by file_get (the
    grader's, for patch transfer), so the sandbox API stores it for the run view's Grading tab; the
    verdict stays the reward file's."""
    client, sink = await _td_client(runner_env, set_doc)
    task = _reports_task(runner_env, tmp_path, set_doc)
    out = await run_harbor_trial(
        _spec(task, tmp_path, set_doc, [], images=TD_IMAGES),
        client=client,
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    assert out.result["verdict"]["binding"]["path"] == "/logs/verifier/reward.txt"
    name = "ctrf.json" if set_doc is TB_SET else "report.json"
    paths = _file_gets(sink)
    assert paths == ["/logs/verifier/reward.txt", f"/logs/verifier/{name}"]
    content = (CTRF if set_doc is TB_SET else REPORT).encode()
    served = [
        call
        for call in runner_env.calls("GET", "/v1/sandboxes/{id}/files")
        if f"/logs/verifier/{name}" in unquote(call["query"])
    ]
    assert len(served) == 1
    reading = next(
        r["data"]
        for r in sink.records
        if r["op"] == "sandbox_call"
        and r["stage"] == "outcome"
        and r["data"]["call_id"]
        == next(
            a["data"]["call_id"]
            for a in sink.records
            if a["op"] == "sandbox_call"
            and a["stage"] == "accept"
            and a["data"]["op"] == "file_get"
            and a["data"]["params"]["path"] == f"/logs/verifier/{name}"
        )
    )
    assert reading["status"] == "completed"
    assert reading["result_sha256"] == ss_outcome_digest(f"/logs/verifier/{name}", content)


def ss_outcome_digest(path: str, content: bytes) -> str:
    from chutes_sandboxes_runner import sandbox_session as ss

    return ss.outcome_digest(
        "file_get",
        {"path": path, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()},
    )


async def test_a_per_test_report_over_the_bound_is_not_read(runner_env, tmp_path) -> None:
    client, sink = await _td_client(runner_env, TB_SET)
    task = _reports_task(runner_env, tmp_path, TB_SET, big=True)
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, [], images=TD_IMAGES),
        client=client,
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    assert _file_gets(sink) == ["/logs/verifier/reward.txt"]


async def test_direct_use_reads_no_per_test_report(runner_env, tmp_path) -> None:
    """Outside the runner TD (a plain client: ``ChutesEnvironment``) nothing more is read."""
    task = _reports_task(runner_env, tmp_path, TB_SET)
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, []),
        client=await _client(runner_env),
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    queries = [unquote(c["query"]) for c in runner_env.calls("GET", "/v1/sandboxes/{id}/files")]
    assert queries and not [q for q in queries if "ctrf.json" in q]


@pytest.mark.parametrize("fails", ["stat", "file_get", "transport"])
async def test_a_per_test_report_that_cannot_be_read_is_skipped_and_the_trial_keeps_its_grade(
    runner_env, tmp_path, monkeypatch, caplog, fails
) -> None:
    """The per-test reports decide nothing, so their read is best effort. The report's ``stat`` or
    ``file_get`` answered 500 by the edge (a recorded failed call), or a transport failure before it
    is sent: the report is skipped and logged by its code, and the trial keeps the reward file's
    verdict instead of becoming an API failure."""
    import logging

    from chutes_sandboxes.client import SandboxClient, TransportFailure

    client, sink = await _td_client(runner_env, TB_SET)
    task = _reports_task(runner_env, tmp_path, TB_SET)
    report = "/logs/verifier/ctrf.json"
    real_stat, real_get = SandboxClient.stat, SandboxClient.get_file

    async def stat(self, sandbox_id: str, path: str):
        if fails == "stat" and path == report:
            runner_env.faults.sequence[("GET", "/v1/sandboxes/{id}/stat")] = ["500:internal_error"]
        return await real_stat(self, sandbox_id, path)

    async def get_file(self, sandbox_id: str, path: str):
        if path == report and fails == "transport":
            raise TransportFailure("fake connect error", sent=False)
        if path == report and fails == "file_get":
            runner_env.faults.sequence[("GET", "/v1/sandboxes/{id}/files")] = ["500:internal_error"]
        return await real_get(self, sandbox_id, path)

    monkeypatch.setattr(SandboxClient, "stat", stat)
    monkeypatch.setattr(SandboxClient, "get_file", get_file)
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes.harbor")
    out = await run_harbor_trial(
        _spec(task, tmp_path, TB_SET, [], images=TD_IMAGES),
        client=client,
        gate=None,
        allowed_agents=ORACLE,
    )
    assert out.result["class"] == "completed", out.result["detail"]
    assert out.result["verdict"]["binding"]["path"] == "/logs/verifier/reward.txt"
    # The code as the loop receives it (the recording client may state an error envelope as
    # transcript_unavailable); never a body.
    (line,) = [r.getMessage() for r in caplog.records if r.name == "chutes_sandboxes.harbor"]
    match = re.fullmatch(r"per-test report ctrf\.json not read \((\w+)\); skipped", line)
    assert match is not None, line
    if fails == "transport":
        assert match.group(1) == "transport_error"
    else:
        assert match.group(1) in ("internal_error", "transcript_unavailable")
    reads = [
        r["data"]
        for r in sink.records
        if r["op"] == "sandbox_call"
        and r["stage"] == "accept"
        and r["data"]["op"] in ("stat", "file_get")
        and r["data"]["params"]["path"] == report
    ]
    assert [r["op"] for r in reads] == {
        "stat": ["stat"],
        "file_get": ["stat", "file_get"],
        "transport": ["stat"],
    }[fails]
    assert _file_gets(sink) == (
        ["/logs/verifier/reward.txt", report]
        if fails == "file_get"
        else ["/logs/verifier/reward.txt"]
    )
