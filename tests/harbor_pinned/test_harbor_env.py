"""ChutesEnvironment with the installed Harbor against the fake API.

Covers the environment's case table, Bash parity, safe archives on all three download paths, the
reward binding, the finalization barrier, the restore-after-barrier rule, the grading budget, the
orphaned-create replay and the direct canaries.
"""

from __future__ import annotations

import datetime
import gzip
import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path
from urllib.parse import parse_qs

import pytest
from harbor.models.job.result import JobStats
from harbor.models.trial.config import (
    AgentConfig,
    EnvironmentConfig,
    TaskConfig,
    TrialConfig,
    VerifierConfig,
)
from harbor.trial.trial import Trial

import chutes_sandboxes.harbor as ch
from chutes_sandboxes import credentials
from chutes_sandboxes import plans as plans_mod
from chutes_sandboxes.errors import ChutesRequestError, ChutesSandboxError
from chutes_sandboxes.plans import PUBLIC_RULE, hosted_plan
from tests.fakes.fake_api import PASSWORD, RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_multi_step_task, make_task

pytestmark = pytest.mark.anyio
IMPORT = "chutes_sandboxes.harbor:ChutesEnvironment"
RULE = lambda h: {"host": h, "ports": [80, 443]}  # noqa: E731


def _config(task: Path, tmp_path: Path, *, kwargs=None, verifier=None, **extra) -> TrialConfig:
    return TrialConfig(
        task=TaskConfig(path=task),
        trials_dir=tmp_path / "trials",
        agent=AgentConfig(name="oracle"),
        environment=EnvironmentConfig(import_path=IMPORT, kwargs=kwargs or {}),
        verifier=verifier or VerifierConfig(),
        **extra,
    )


async def _run(task: Path, tmp_path: Path, **kw):
    trial = await Trial.create(_config(task, tmp_path, **kw))
    result = await trial.run()
    return trial, result


def _sandbox(stack):
    (sbx,) = stack.sandboxes.values()
    return sbx


def _phases(sbx) -> list[str]:
    return [r["egress_phase"] for r in sbx.records if r["op"] == "exec" and r["stage"] == "accept"]


# ------------------------------------------------------------------------- the basic trial


async def test_oracle_trial_reward_binding_and_single_delete(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks")
    trial, result = await _run(task, tmp_path)
    assert result.exception_info is None
    assert result.verifier_result.rewards == {"reward": 1.0}
    env = trial.agent_environment
    assert env.reward_binding["path"] == "/logs/verifier/reward.txt"
    host = trial.paths.reward_text_path.read_bytes()
    assert host == env.bound_bytes == b"1\n"
    assert env.reward_binding["sha256"] == __import__("hashlib").sha256(host).hexdigest()
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1
    plan = _sandbox(chutes_env).plan
    assert plan["agent"]["allow"] == [PUBLIC_RULE] and plan["setup"] is None
    assert env.capabilities.dynamic_network_policy and not env.capabilities.docker_compose
    assert type(env).type() == "chutes"


async def test_bash_parity(chutes_env, tmp_path) -> None:
    solve = (
        "#!/bin/bash\nset -o pipefail\nsource /etc/hostname 2>/dev/null || true\n"
        "if [[ 1 -eq 1 ]]; then false | true; echo $? > /app/pipe.txt; fi\n"
        "echo 42 > /app/answer.txt\n"
    )
    trial, result = await _run(make_task(tmp_path / "tasks", solve_sh=solve), tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert chutes_env.read_file(trial.agent_environment.sandbox_id, "/app/pipe.txt") == b"1\n"
    bodies = [r for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")]
    assert all(b'"bash", "-c"' in r["body"] or b'"bash","-c"' in r["body"] for r in bodies)


# ------------------------------------------------------------------------ the case table


def _net(mode: str, hosts: list[str] | None = None) -> str:
    line = f'network_mode = "{mode}"\n'
    if hosts is not None:
        line += "allowed_hosts = [" + ", ".join(f'"{h}"' for h in hosts) + "]\n"
    return line


async def test_case_b_subset_a_v_equals_b(chutes_env, tmp_path) -> None:
    task = make_task(
        tmp_path / "tasks",
        environment=_net("allowlist", ["pypi.org"]),
        agent=_net("allowlist", ["pypi.org", "github.com"]),
    )
    trial, result = await _run(task, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    sbx = _sandbox(chutes_env)
    assert sbx.plan["setup"] == {"allow": [RULE("pypi.org")]}
    assert sbx.plan["grading"] == {"allow": [RULE("pypi.org")]}
    advances = [
        r["to"] for r in sbx.records if r["op"] == "egress_advance" and r["stage"] == "outcome"
    ]
    assert advances == ["agent", "grading"]
    phases = _phases(sbx)
    assert phases[0] == "setup" and "agent" in phases and phases[-1] == "grading"


async def test_case_b_superset_a_restore_held_then_grading(chutes_env, tmp_path) -> None:
    task = make_task(
        tmp_path / "tasks",
        environment=_net("allowlist", ["pypi.org", "github.com"]),
        agent=_net("allowlist", ["pypi.org"]),
        verifier=_net("no-network"),
    )
    trial, result = await _run(task, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    sbx = _sandbox(chutes_env)
    advances = [
        r["to"] for r in sbx.records if r["op"] == "egress_advance" and r["stage"] == "outcome"
    ]
    assert advances == ["agent", "grading"]
    noops = [c for c in trial.agent_environment.call_log() if c["op"] == "policy_noop"]
    assert noops and not noops[0].get("after_barrier")


async def test_case_a_equals_b_no_setup(chutes_env, tmp_path) -> None:
    task = make_task(
        tmp_path / "tasks",
        environment=_net("allowlist", ["pypi.org"]),
        agent=_net("allowlist", ["pypi.org"]),
        verifier=_net("no-network"),
    )
    _, result = await _run(task, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    sbx = _sandbox(chutes_env)
    assert sbx.plan["setup"] is None and sbx.plan["grading"] == {"allow": []}


async def test_case_two_narrowings_refused_before_create(chutes_env, tmp_path) -> None:
    task = make_task(
        tmp_path / "tasks",
        environment=_net("allowlist", ["pypi.org"]),
        agent=_net("allowlist", ["pypi.org", "github.com"]),
        verifier=_net("allowlist", ["github.com"]),
    )
    with pytest.raises(ChutesRequestError) as info:
        await Trial.create(_config(task, tmp_path))
    assert info.value.error_code == "harbor_policy_unsupported"
    assert not chutes_env.calls("POST", "/v1/sandboxes")


async def test_case_v_not_within_a_refused(chutes_env, tmp_path) -> None:
    task = make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        agent=_net("allowlist", ["pypi.org"]),
        verifier=_net("allowlist", ["evil.example.com"]),
    )
    with pytest.raises(ChutesRequestError) as info:
        await Trial.create(_config(task, tmp_path))
    assert info.value.details.get("reason") == "grading_not_contained"
    assert not chutes_env.calls("POST", "/v1/sandboxes")


async def test_case_public_with_explicit_allowlist(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks")
    _, result = await _run(task, tmp_path, kwargs={"egress_allow": ["pypi.org"]})
    assert _sandbox(chutes_env).plan["agent"] == {"allow": [RULE("pypi.org")]}
    assert result.verifier_result is not None


async def test_a_mistyped_ek_is_refused_before_any_request(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks")
    with pytest.raises(ChutesRequestError) as info:
        await _run(task, tmp_path, kwargs={"egres_allow": "pypi.org", "tea": "tdx"})
    assert (
        str(info.value) == "invalid_request: unknown --ek for ChutesEnvironment: egres_allow, tea"
    )
    assert not chutes_env.requests


async def test_an_ek_that_harbor_overwrites_is_refused_before_any_request(
    chutes_env, tmp_path
) -> None:
    """Harbor gives each sandbox the task's network policy, whatever ``--ek`` says."""
    task = make_task(tmp_path / "tasks")
    _, result = await _run(task, tmp_path, kwargs={"network_policy": "no-network"})
    assert result.exception_info.exception_message == (
        "invalid_request: --ek does not set network_policy: Harbor sets it itself"
    )
    assert not chutes_env.requests


async def test_an_ek_that_harbor_takes_without_effect_runs(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks")
    _, result = await _run(task, tmp_path, kwargs={"suppress_override_warnings": True})
    assert result.verifier_result.rewards == {"reward": 1.0}


async def test_case_other_harbor_version_has_no_setup(chutes_env, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(ch.harbor, "__version__", "0.23.9")
    task = make_task(
        tmp_path / "tasks",
        environment=_net("allowlist", ["pypi.org"]),
        agent=_net("allowlist", ["pypi.org", "github.com"]),
    )
    _, result = await _run(task, tmp_path)
    assert _sandbox(chutes_env).plan["setup"] is None
    assert result.verifier_result.rewards == {"reward": 1.0}


@pytest.mark.parametrize(
    "run_allow", [[], [RULE("pypi.org")], [dict(PUBLIC_RULE)]], ids=["empty", "concrete", "star"]
)
async def test_hosted_positional_calls(chutes_env, tmp_path, monkeypatch, run_allow) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    agent = (
        _net("public")
        if any(r["host"] == "*" for r in run_allow)
        else _net("allowlist", [r["host"] for r in run_allow])
    )
    task = make_task(
        tmp_path / "tasks", environment=_net("no-network"), agent=agent, verifier=_net("no-network")
    )
    plan = hosted_plan("harbor", "agent", "shared", run_allow)
    kwargs = {"egress_plan": plan, "run": {"run_id": "run-1", "trial_id": "t-1", "role": "agent"}}
    trial, result = await _run(task, tmp_path, kwargs=kwargs)
    assert result.exception_info is None, result.exception_info
    sbx = _sandbox(chutes_env)
    assert sbx.plan == plan and sbx.owner["role"] == "agent"
    advances = [
        r["to"] for r in sbx.records if r["op"] == "egress_advance" and r["stage"] == "outcome"
    ]
    assert advances == ["agent", "grading"]
    phases = _phases(sbx)
    assert phases[0] == "setup" and phases[-1] == "grading"
    # The runner names the image: nothing is looked up.
    assert sbx.image["reference"] == "python:3.12-slim"
    assert not chutes_env.calls("GET", "/v1/images")
    # candidate_started is true before the agent's first command
    first_agent_exec = next(
        r for r in sbx.records if r["op"] == "exec" and r["egress_phase"] == "agent"
    )
    assert first_agent_exec["candidate_started"] is True


async def test_a_hosted_plan_without_setup_starts_in_the_agent_phase(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """An OpenShell variant's agent plan (run spec v7's ``egress.plans.agent``: ``setup`` null),
    given with its signed spec's variant identity and posted as signed: the environment compiles
    it, the create carries it unchanged, the sandbox starts in the agent phase (Harbor's set(A)
    sends nothing) and only the restore advances, into grading."""
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    task = make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        agent=_net("allowlist", ["pypi.org"]),
        verifier=_net("no-network"),
    )
    plan = {**hosted_plan("harbor", "agent", "shared", [RULE("pypi.org")]), "setup": None}
    kwargs = {
        "egress_plan": plan,
        "run": {"run_id": "run-1", "trial_id": "t-1", "role": "agent"},
        "openshell_variant": _variant(plan),
    }
    # Not the oracle: it logs to /logs/agent, which this sandbox has only after the handoff.
    agent = AgentConfig(import_path="tests.harbor_pinned.test_harbor_separate:StepAgent")
    config = _config(task, tmp_path, kwargs=kwargs).model_copy(update={"agent": agent})
    trial = await Trial.create(config)
    result = await trial.run()
    assert result.exception_info is None, result.exception_info
    sbx = _sandbox(chutes_env)
    assert sbx.plan == plan and sbx.owner["role"] == "agent"
    advances = [
        r["to"] for r in sbx.records if r["op"] == "egress_advance" and r["stage"] == "outcome"
    ]
    assert advances == ["grading"]
    phases = _phases(sbx)
    assert "setup" not in phases and phases[0] == "agent" and phases[-1] == "grading"
    assert {"op": "policy_noop"}.items() <= next(
        c for c in trial.agent_environment.call_log() if c["op"] == "policy_noop"
    ).items()


def _variant(plan: dict, **edits) -> dict:
    """The runner's ``openshell_variant`` for ``plan``: a signed run spec v7's variant identity and
    the digest of its agent plan (dummy policy and relay-profile digests)."""
    from chutes_sandboxes.canonical import canonical_sha256

    variant = {
        "sandbox_variant": "openshell",
        "openshell": {"policy_template_sha256": "a" * 64, "run_relay_profile_sha256": "b" * 64},
        "agent_plan_sha256": canonical_sha256(plan),
    }
    variant.update(edits)
    return variant


def _refusal_task(tmp_path):
    return make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        agent=_net("allowlist", ["pypi.org"]),
        verifier=_net("no-network"),
    )


RUN = {"run_id": "run-1", "trial_id": "t-1", "role": "agent"}
SETUP_LESS = {**hosted_plan("harbor", "agent", "shared", [RULE("pypi.org")]), "setup": None}


@pytest.mark.parametrize(
    "kwargs",
    [
        {"egress_plan": SETUP_LESS, "run": RUN},
        {"egress_plan": SETUP_LESS, "run": RUN, "openshell_variant": None},
        {
            "egress_plan": SETUP_LESS,
            "run": RUN,
            "openshell_variant": _variant({**SETUP_LESS, "agent": {"allow": [RULE("github.com")]}}),
        },
        {
            "egress_plan": SETUP_LESS,
            "run": RUN,
            "openshell_variant": _variant(SETUP_LESS, sandbox_variant="standard"),
        },
        {
            "egress_plan": SETUP_LESS,
            "run": RUN,
            "openshell_variant": _variant(
                SETUP_LESS, openshell={"policy_template_sha256": "a" * 64}
            ),
        },
        {
            "egress_plan": SETUP_LESS,
            "run": {**RUN, "role": "grader"},
            "openshell_variant": _variant(SETUP_LESS),
        },
    ],
    ids=["standard", "none", "other-plan", "not-openshell", "no-relay-digest", "not-the-agent"],
)
async def test_a_setup_less_hosted_plan_without_its_signed_variant_is_refused(
    chutes_env, tmp_path, monkeypatch, kwargs
) -> None:
    """Only an OpenShell variant's agent plan, given with its signed run spec's variant identity and
    that plan's digest, compiles without a setup phase: a standard hosted plan without setup, a
    variant identity for another plan, another variant or no relay digest, or a role other than the
    agent's are refused before any create (negative)."""
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    with pytest.raises(ChutesRequestError, match="need setup and grading"):
        await Trial.create(_config(_refusal_task(tmp_path), tmp_path, kwargs=kwargs))
    assert chutes_env.sandboxes == {}


@pytest.mark.parametrize(
    "plan",
    [SETUP_LESS, hosted_plan("harbor", "agent", "shared", [RULE("pypi.org")])],
    ids=["setup-less", "with-setup"],
)
@pytest.mark.parametrize("signed", [True, False], ids=["variant-identity", "none"])
async def test_direct_use_with_an_attached_sandbox_advances_into_the_agent_phase(
    chutes_env, tmp_path, monkeypatch, plan, signed
) -> None:
    """Direct use (``attach_sandbox_id`` with ``egress_plan``: the plan is not compiled): Harbor's
    first network-policy call advances into the agent phase as before, for a setup-less plan too
    and with a variant identity given; only the compiled signed variant plan starts its sandbox in
    the agent phase (negative)."""
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    trial_paths = TrialPaths(tmp_path / "trial")
    trial_paths.mkdir()
    env = ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / "tasks") / "environment",
        environment_name="t",
        session_id="t__env",
        trial_paths=trial_paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[NetworkPolicy()] * 2,
        attach_sandbox_id="sbx-1",
        egress_plan=plan,
        openshell_variant=_variant(plan) if signed else None,
    )
    advanced: list[str] = []

    async def advance(to: str) -> None:
        advanced.append(to)

    monkeypatch.setattr(env, "_advance", advance)
    await env._apply_network_policy(NetworkPolicy())
    assert advanced == ["agent"]
    assert not any(call["op"] == "policy_noop" for call in env.call_log())
    assert chutes_env.sandboxes == {}


@pytest.mark.parametrize("variant", [True, False], ids=["variant", "standard"])
async def test_a_hosted_plan_without_grading_is_refused_before_any_create(
    chutes_env, tmp_path, monkeypatch, variant
) -> None:
    """A hosted plan must name its grading phase, the variant's (with its signed identity) and a
    standard one alike: refused at the environment's build, before any create (negative)."""
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    base = hosted_plan("harbor", "agent", "shared", [RULE("pypi.org")])
    plan = {**base, "grading": None, **({"setup": None} if variant else {})}
    kwargs = {"egress_plan": plan, "run": RUN}
    if variant:
        kwargs["openshell_variant"] = _variant(plan)
    with pytest.raises(ChutesRequestError, match="need setup and grading"):
        await Trial.create(_config(_refusal_task(tmp_path), tmp_path, kwargs=kwargs))
    assert chutes_env.sandboxes == {}


async def test_multi_step_with_a_shared_verifier_is_refused(chutes_env, tmp_path) -> None:
    """A multi-step task with a shared verifier is refused before any create (Harbor 0.24.0 and
    0.25.0)."""
    multi = make_multi_step_task(tmp_path / "a", verifier="")
    with pytest.raises(ChutesRequestError, match="separate verifier on every step"):
        await Trial.create(_config(multi, tmp_path))
    assert not chutes_env.calls("POST", "/v1/sandboxes")


async def test_a_separate_verifier_grades_in_a_second_sandbox(chutes_env, tmp_path) -> None:
    """Harbor 0.25 only: a separate verifier grades in a second sandbox (test_harbor_separate.py
    has the details; Harbor 0.24.0 refuses it)."""
    sep = make_task(
        tmp_path / "b",
        verifier='environment_mode = "separate"\n',
        top='artifacts = ["/app/answer.txt"]\n',
    )
    _, result = await _run(sep, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert len(chutes_env.calls("POST", "/v1/sandboxes")) == 2


async def test_ip_allowlist_rejected_by_harbor(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks", agent=_net("allowlist", ["10.1.2.3"]))
    with pytest.raises(ValueError, match="IPv4"):
        await Trial.create(_config(task, tmp_path))


async def test_build_ref_accepted_in_direct_mode(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks", docker_image=None)
    ref = {"set_id": "terminal-bench-2", "task_id": "hello-world", "variant": "agent_ready"}
    _, result = await _run(task, tmp_path, kwargs={"build_ref": ref})
    assert _sandbox(chutes_env).create_body["build_ref"] == ref
    assert result.verifier_result.rewards == {"reward": 1.0}


def _exec_bodies(stack) -> list[dict]:
    return [json.loads(r["body"]) for r in stack.calls("POST", "/v1/sandboxes/{id}/exec")]


async def test_a_direct_create_has_no_workdir_and_the_mkdir_precedes_every_exec(
    chutes_env, tmp_path
) -> None:
    """A create whose workdir the image lacks fails at the TD's begin, so direct use
    creates without the task's workdir. The first exec makes it (as root, with no cwd); every
    later exec without a cwd of its own runs there, as Harbor's docker environment does. The
    oracle writes a relative path, so its reward also shows where it ran."""
    solve = "#!/bin/bash\nset -euo pipefail\necho 42 > answer.txt\n"
    _, result = await _run(make_task(tmp_path / "tasks", solve_sh=solve), tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    body = _sandbox(chutes_env).create_body
    assert "workdir" not in body and "run" not in body
    first, *later = _exec_bodies(chutes_env)
    assert (first["argv"], first["user"]) == (["bash", "-c", "mkdir -p /app"], "root")
    assert "cwd" not in first
    assert later and all(item["cwd"] == "/app" for item in later)


async def test_a_hosted_create_still_sends_the_task_workdir(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """A hosted environment (``run`` set) keeps sending the task's workdir (the runner's
    images are built with it), and its execs are sent with no cwd added."""
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    task = make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        agent=_net("allowlist", []),
        verifier=_net("no-network"),
    )
    plan = hosted_plan("harbor", "agent", "shared", [])
    kwargs = {"egress_plan": plan, "run": {"run_id": "run-1", "trial_id": "t-1", "role": "agent"}}
    _, result = await _run(task, tmp_path, kwargs=kwargs)
    assert result.exception_info is None, result.exception_info
    body = _sandbox(chutes_env).create_body
    assert list(body) == ["image", "workdir", "egress", "lifetime_seconds", "run"]
    assert body["workdir"] == "/app"
    execs = _exec_bodies(chutes_env)
    assert execs and not [item for item in execs if "cwd" in item]
    # a standard hosted sandbox makes Harbor's mount directories at its start, as root
    (mounts,) = [e for e in chutes_env.exec_log if "chmod 777" in e["argv"][-1]]
    assert mounts["user"] == "root" and mounts["phase"] != "grading"


async def test_a_variant_agent_sandbox_names_no_user_before_its_grade_handoff(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """chutes-api refuses an exec ``user`` on an OpenShell variant run's agent sandbox before its
    grade handoff (``identity_from_policy``). Before the handoff the environment's own directory
    creation names no user and Harbor's mount directories wait; after the advance into grading
    (the handoff) a directory is made as root and the mount directories are made, as root."""
    from harbor.environments.base import ExecResult

    env = _direct_env(tmp_path)
    sent: list[tuple[str, object]] = []

    async def recorded(command, cwd=None, env_vars=None, timeout_sec=None, user=None):
        sent.append((command, user))
        return ExecResult(stdout="", stderr="", return_code=0)

    async def mounts(dirs, *, chmod=True):
        await recorded(" ".join(str(d) for d in dirs), user="root")

    monkeypatch.setattr(env, "exec", recorded)
    monkeypatch.setattr(env, "ensure_dirs", mounts)
    monkeypatch.setattr(env, "_signed_variant_plan", lambda: True)
    env._phase = "agent"
    await env._make_dir("/tmp/before")
    await env._make_mount_dirs()
    assert sent == [("mkdir -p /tmp/before", None)] and env._mount_dirs_pending
    env._phase = "grading"
    await env._make_dir("/logs/after")
    await env._make_mount_dirs()
    targets = " ".join(env._mount_targets(writable_only=True))
    assert sent[1:] == [("mkdir -p /logs/after", "root"), (targets, "root")]
    assert not env._mount_dirs_pending
    # a standard sandbox makes its directories as root at any phase
    monkeypatch.setattr(env, "_signed_variant_plan", lambda: False)
    env._phase = "agent"
    await env._make_dir("/tmp/standard")
    assert sent[-1] == ("mkdir -p /tmp/standard", "root")


async def test_dockerfile_only_task_needs_a_build(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks", docker_image=None, dockerfile="FROM python:3.12\n")
    with pytest.raises(ChutesRequestError) as info:
        await Trial.create(_config(task, tmp_path))
    assert info.value.error_code == "image_build_required"


# ---------------------------------------------------------------------------- the barrier


@pytest.mark.parametrize(
    ("close", "attestation"),
    [("incomplete", "verified"), ("open", "verified"), ("complete", "failed")],
)
async def test_barrier_failures_leave_no_verifier_result(
    chutes_env, tmp_path, monkeypatch, close, attestation
) -> None:
    monkeypatch.setattr(ch, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.close_transcript = close
    chutes_env.faults.attestation = attestation
    _, result = await _run(make_task(tmp_path / "tasks"), tmp_path)
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "DownloadVerifierDirError"
    stats = JobStats()
    stats.increment(result)
    assert all(not s.reward_stats for s in stats.evals.values())


async def test_barrier_complete_reward_counts(chutes_env, tmp_path) -> None:
    _, result = await _run(make_task(tmp_path / "tasks"), tmp_path)
    stats = JobStats()
    stats.increment(result)
    assert any(s.reward_stats for s in stats.evals.values())


async def test_restore_after_barrier_is_local_noop(chutes_env, tmp_path) -> None:
    # B = public, A = public, V = no-network.
    task = make_task(tmp_path / "tasks", verifier=_net("no-network"))
    trial, result = await _run(task, tmp_path)
    sbx = _sandbox(chutes_env)
    assert sbx.plan["agent"]["allow"] == [PUBLIC_RULE] and sbx.plan["grading"] == {"allow": []}
    assert result.verifier_result.rewards == {"reward": 1.0}
    index = next(i for i, r in enumerate(chutes_env.requests) if r["method"] == "DELETE")
    assert all(r["method"] == "GET" for r in chutes_env.requests[index + 1 :])
    after = [c for c in trial.agent_environment.call_log() if c.get("after_barrier")]
    assert len(after) == 1


async def test_restore_after_failed_barrier_keeps_barrier_error(
    chutes_env, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(ch, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.close_transcript = "incomplete"
    task = make_task(tmp_path / "tasks", verifier=_net("no-network"))
    _, result = await _run(task, tmp_path)
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "DownloadVerifierDirError"


async def test_stale_reward_copy_is_not_parsed_n1(chutes_env, tmp_path) -> None:
    test_sh = "#!/bin/bash\nmkdir -p /logs/verifier\necho done\n"
    task = make_task(tmp_path / "tasks", test_sh=test_sh)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("./reward.txt")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"1"))
    original = chutes_env.tar_override

    class OnlyVerifier(dict):
        def get(self, key, default=None):
            return gzip.compress(buf.getvalue()) if self.armed else default

    override = OnlyVerifier()
    override.armed = False
    chutes_env.tar_override = override

    async def hook(sbx, argv, cwd, env, timeout):
        if "test.sh" in " ".join(argv):
            override.armed = True
        return None

    chutes_env.exec_hook = hook
    _, result = await _run(task, tmp_path)
    chutes_env.tar_override = original
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "RewardFileNotFoundError"


# ------------------------------------------------------------------------- safe archives


def _tar(members: list[tuple[str, str, bytes | str]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            elif kind == "sym":
                info.type, info.linkname = tarfile.SYMTYPE, payload
                tf.addfile(info)
            elif kind == "hard":
                info.type, info.linkname = tarfile.LNKTYPE, payload
                tf.addfile(info)
            elif kind == "dev":
                info.type = tarfile.CHRTYPE
                tf.addfile(info)
    return gzip.compress(buf.getvalue())


HOSTILE = {
    "traversal": _tar([("../escape.txt", "file", b"x")]),
    "absolute": _tar([("/tmp/abs-escape.txt", "file", b"x")]),
    "symlink": _tar([("link", "sym", "/etc"), ("link/passwd", "file", b"x")]),
    "hardlink": _tar([("hl", "hard", "/etc/passwd")]),
    "device": _tar([("dev0", "dev", b"")]),
}


def _bomb() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("big")
        info.size = 8 * 1024 * 1024
        tf.addfile(info, io.BytesIO(b"\0" * info.size))
    return gzip.compress(buf.getvalue(), compresslevel=9)


HOSTILE["bomb"] = _bomb()


def _pax_bomb() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("small.txt")
        info.pax_headers = {"comment": "a" * (4 * 1024 * 1024)}
        info.size = 1
        tf.addfile(info, io.BytesIO(b"1"))
    return gzip.compress(buf.getvalue(), compresslevel=9)


def _hidden_bomb() -> bytes:
    """A large zero file the filtered download does not select."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in (("keep.txt", b"1"), ("skip.tmp", b"\0" * (8 * 1024 * 1024))):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue(), compresslevel=9)


BOMBS = {"pax": _pax_bomb(), "hidden": _hidden_bomb(), "plain": HOSTILE["bomb"]}


@pytest.mark.parametrize("kind", sorted(BOMBS))
@pytest.mark.parametrize("path", ["download_dir", "exclusions", "filtered"])
async def test_bombs_are_refused_on_every_download_path(chutes_env, tmp_path, kind, path) -> None:
    """Metadata and skipped members count toward the caps on all three paths."""
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.trial.paths import TrialPaths

    trial_paths = TrialPaths(tmp_path / "trial")
    trial_paths.mkdir()
    env = ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / "tasks") / "environment",
        environment_name="t",
        session_id="t__env",
        trial_paths=trial_paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[__import__("harbor").models.task.config.NetworkPolicy()] * 2,
    )
    await env.start(force_build=False)
    chutes_env.tar_override[env.sandbox_id] = BOMBS[kind]
    target = tmp_path / "out"
    target.mkdir()
    with pytest.raises(ch.ChutesSandboxError) as info:
        if path == "download_dir":
            await env.download_dir("/logs/agent", target)
        elif path == "exclusions":
            await env.download_dir_with_exclusions(
                source_dir="/logs/agent", target_dir=target, exclude=["*.tmp"]
            )
        else:
            await env.download_dir_filtered(
                source_dir="/logs/agent", target_dir=target, include=["keep.txt", "small.txt"]
            )
    assert info.value.error_code == "archive_refused"
    skipped = target / "skip.tmp"
    if path == "filtered":
        assert not skipped.exists()  # never selected, yet counted
    else:
        assert not skipped.exists() or skipped.stat().st_size < 8 * 1024 * 1024
    with pytest.raises(ch.ChutesSandboxError):
        await env.stop(delete=True)  # the refusal was recorded; raised after the DELETE


async def test_a_filtered_download_leaves_out_large_nested_files(chutes_env, tmp_path) -> None:
    """Harbor's limit for agent logs. Files at the top level, protected ones and the agent's own
    session logs are kept whatever their size, and ``exclude`` still applies to the last."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name in ("top.txt", "a/big.txt", "a/small", "a/kept.txt", "a/s.jsonl", "b/s.jsonl"):
            info = tarfile.TarInfo(name)
            info.size = 10 if name == "a/small" else 11
            tf.addfile(info, io.BytesIO(b"x" * info.size))
    chutes_env.tar_override[env.sandbox_id] = buf.getvalue()
    out = tmp_path / "out"
    await env.download_dir_filtered(
        source_dir="/logs/agent",
        target_dir=out,
        exclude=["b/*", "a/kept.txt"],
        protect=["a/kept.txt", "absent"],
        max_nested_file_bytes=10,
        size_exempt=["*.jsonl"],
    )
    got = {path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file()}
    assert got == {"top.txt", "a/small", "a/kept.txt", "a/s.jsonl"}
    await env.stop(delete=True)


@pytest.mark.parametrize("kind", sorted(HOSTILE))
@pytest.mark.parametrize("path", ["download_dir", "exclusions", "filtered"])
async def test_malicious_archives_write_nothing_outside(chutes_env, tmp_path, kind, path) -> None:
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.trial.paths import TrialPaths

    trial_paths = TrialPaths(tmp_path / "trial")
    trial_paths.mkdir()
    env = ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / "tasks") / "environment",
        environment_name="t",
        session_id="t__env",
        trial_paths=trial_paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[__import__("harbor").models.task.config.NetworkPolicy()] * 2,
    )
    await env.start(force_build=False)
    chutes_env.tar_override[env.sandbox_id] = HOSTILE[kind]
    target = tmp_path / "out" / "inner"
    target.mkdir(parents=True)
    try:
        if path == "download_dir":
            await env.download_dir("/logs/agent", target)
        elif path == "exclusions":
            await env.download_dir_with_exclusions(
                source_dir="/logs/agent", target_dir=target, exclude=["*.tmp"]
            )
        else:
            await env.download_dir_filtered(
                source_dir="/logs/agent", target_dir=target, include=["*"]
            )
    except Exception:  # noqa: BLE001, S110 - a refusal is acceptable; writes are checked
        pass
    outside = [p for p in (tmp_path / "out").rglob("*") if not str(p).startswith(str(target))]
    assert outside == []
    assert not Path("/tmp/abs-escape.txt").exists()
    for p in target.rglob("*"):
        assert p.is_dir() or (p.is_file() and not p.is_symlink())
    assert not (target / "big").exists() or (target / "big").stat().st_size < 8 * 1024 * 1024
    try:
        await env.stop(delete=True)
    except Exception:  # noqa: BLE001, S110 - a recorded refusal is raised after DELETE
        pass
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


# ------------------------------------------------------------------------------- budgets


async def test_test_sh_past_its_limit_gives_no_reward(chutes_env, tmp_path) -> None:
    test_sh = "#!/bin/bash\nsleep 3\nmkdir -p /logs/verifier\necho 1 > /logs/verifier/reward.txt\n"
    task = make_task(tmp_path / "tasks", test_sh=test_sh)
    _, result = await _run(
        task,
        tmp_path,
        kwargs={"grading_exec_timeout_sec": 1},
        verifier=VerifierConfig(override_timeout_sec=30),
    )
    assert result.verifier_result is None


async def test_reward_stands_when_close_is_slow_within_allowance(chutes_env, tmp_path) -> None:
    chutes_env.faults.close_polls_open = 2  # the close takes a while; the barrier waits
    test_sh = "#!/bin/bash\nsleep 1\nmkdir -p /logs/verifier\necho 1 > /logs/verifier/reward.txt\n"
    task = make_task(tmp_path / "tasks", test_sh=test_sh)
    _, result = await _run(
        task,
        tmp_path,
        kwargs={"grading_exec_timeout_sec": 2},
        verifier=VerifierConfig(override_timeout_sec=30),
    )
    assert result.verifier_result.rewards == {"reward": 1.0}


async def test_barrier_past_its_budget_gives_no_reward(chutes_env, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(ch, "FINALIZE_POLL_SEC", 0.5)
    chutes_env.faults.close_polls_open = 10_000
    _, result = await _run(make_task(tmp_path / "tasks"), tmp_path)
    assert result.verifier_result is None


# ------------------------------------------------------------------- orphans and canaries


async def test_start_cancelled_during_create_replays_once_and_deletes(chutes_env, tmp_path) -> None:
    chutes_env.faults.create_delay_once = 5.0
    task = make_task(tmp_path / "tasks", environment="")
    (task / "task.toml").write_text(
        (task / "task.toml")
        .read_text()
        .replace("build_timeout_sec = 600.0", "build_timeout_sec = 0.5")
    )
    _, result = await _run(task, tmp_path)
    assert result.exception_info.exception_type == "EnvironmentStartTimeoutError"
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and creates[0]["idempotency_key"] == creates[1]["idempotency_key"]
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


async def test_template_canary_in_environment_env_refused_before_create(
    chutes_env, tmp_path
) -> None:
    task = make_task(
        tmp_path / "tasks", environment='[environment.env]\nX = "${CHUTES_SANDBOX_TOKEN}"\n'
    )
    with pytest.raises(ChutesRequestError) as info:
        await Trial.create(_config(task, tmp_path))
    assert info.value.error_code == "secret_env_refused"
    assert not chutes_env.calls("POST", "/v1/sandboxes")


async def test_alias_of_bearer_in_environment_env_refused(
    chutes_env, tmp_path, monkeypatch
) -> None:
    # The bearer hidden in a non-secret-named alias, allowed or not.
    monkeypatch.setenv("AUTHORIZATION", f"Bearer {PASSWORD}")
    monkeypatch.setenv("CHUTES_SANDBOX_ENV_ALLOW", "AUTHORIZATION")
    task = make_task(tmp_path / "tasks", environment='[environment.env]\nX = "${AUTHORIZATION}"\n')
    _, result = await _run(task, tmp_path)
    assert result.exception_info.exception_type == "ChutesRequestError"
    assert not chutes_env.calls("POST", "/v1/sandboxes")


async def test_the_saved_key_in_environment_env_is_refused(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """The key ``chutes-sandboxes login`` saved, which no variable holds."""
    key = f"cvk_{'0a' * 8}_{'B' * 43}"
    ends = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30)
    facts = {"scopes": ["sandbox"], "expires_at": ends.isoformat(), "username": "someone"}
    credentials.save_key({"api_key": key, **facts})
    chutes_env.site_keys = {key}
    for name in ("CHUTES_SANDBOX_URL", "CHUTES_SANDBOX_TOKEN"):
        monkeypatch.delenv(name)
    monkeypatch.setenv("AUTHORIZATION", f"Bearer {key}")
    env = '[environment.env]\nX = "${AUTHORIZATION}"\n'
    _, result = await _run(make_task(tmp_path / "a", environment=env), tmp_path)
    message = result.exception_info.exception_message
    assert message.startswith("secret_env_refused: env variable 'X' refused") and key not in message
    assert not chutes_env.requests
    _, result = await _run(make_task(tmp_path / "b"), tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}


async def test_alias_of_bearer_in_verifier_env_refused_at_exec(
    chutes_env, tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("AUTHORIZATION", f"Bearer {PASSWORD}")
    task = make_task(tmp_path / "tasks", verifier='[verifier.env]\nX = "${AUTHORIZATION}"\n')
    _, result = await _run(task, tmp_path)
    assert result.verifier_result is None
    sent = b"".join(r["body"] for r in chutes_env.requests)
    assert PASSWORD.encode() not in sent
    import json

    bodies = [json.loads(r["body"]) for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")]
    assert not any("X" in (b.get("env") or {}) for b in bodies)  # the test.sh exec was not sent


async def test_ambient_floor_lets_harmless_values_through(
    chutes_env, tmp_path, monkeypatch
) -> None:
    for name, value in {
        "TOKENIZERS_PARALLELISM": "false",
        "HF_HUB_DISABLE_IMPLICIT_TOKEN": "1",
        "KEYTIMEOUT": "1",
        "OPENAI_MAX_TOKENS": "4096",
        "EMPTY_KEY": "",
    }.items():
        monkeypatch.setenv(name, value)
    task = make_task(tmp_path / "tasks", verifier='[verifier.env]\nPYTHONUNBUFFERED = "1"\n')
    _, result = await _run(task, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}


async def test_stop_deletes_exactly_once_without_barrier(chutes_env, tmp_path) -> None:
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    trial_paths = TrialPaths(tmp_path / "trial")
    trial_paths.mkdir()
    env = ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / "tasks") / "environment",
        environment_name="t",
        session_id="t__env",
        trial_paths=trial_paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[NetworkPolicy()] * 2,
    )
    await env.start(force_build=False)
    await env.stop(delete=False)
    await env.stop(delete=True)
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1
    assert plans_mod.plan_sha256(_sandbox(chutes_env).plan)


# ------------------------------------------------------------- an already started sandbox


def _direct_env(tmp_path):
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    trial_paths = TrialPaths(tmp_path / "trial")
    trial_paths.mkdir()
    return ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / "tasks") / "environment",
        environment_name="t",
        session_id="t__env",
        trial_paths=trial_paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[NetworkPolicy()] * 2,
    )


@pytest.mark.parametrize("later", ["connect", "503:edge_api_not_open"])
async def test_lost_create_then_later_failures_replay_and_score(
    chutes_env, tmp_path, later
) -> None:
    """Through Harbor: an earlier attempt committed an already started
    sandbox; a later connect error or no-resource answer does not make it pre-start. The
    replay names it, it is deleted, and the failure is scored."""
    from chutes_sandboxes.errors import ChutesScoredFailure

    chutes_env.faults.begin_on_create = True
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["lost", later]
    env = _direct_env(tmp_path)
    env._client_or_new().max_attempts = 2
    with pytest.raises(ChutesScoredFailure):
        await env.start(force_build=False)
    sbx = _sandbox(chutes_env)
    assert env.sandbox_id == sbx.id and sbx.deleted and env.candidate_started is True


async def test_cancel_during_the_start_poll_exposes_the_started_flag(chutes_env, tmp_path) -> None:
    """Through Harbor: the create answered for an already started sandbox; the running
    poll is cancelled; after the delete the environment reports the started flag."""
    import asyncio

    chutes_env.faults.begin_on_create = True
    chutes_env.faults.reply_delay[("GET", "/v1/sandboxes/{id}")] = 5.0
    env = _direct_env(tmp_path)
    task = asyncio.ensure_future(env.start(force_build=False))
    for _ in range(100):
        await asyncio.sleep(0.02)
        if chutes_env.calls("GET", "/v1/sandboxes/{id}"):
            break
    task.cancel()
    chutes_env.faults.reply_delay.clear()
    with pytest.raises(asyncio.CancelledError):
        await task
    sbx = _sandbox(chutes_env)
    assert sbx.deleted and env.candidate_started is True


# ------------------------------------------------------------------------- an unusable success


@pytest.mark.parametrize("step", ["malformed", "noid"])
async def test_unusable_create_success_replays_and_scores(chutes_env, tmp_path, step) -> None:
    """Through Harbor: the origin created an already started sandbox, but the 2xx
    body is not a sandbox view. The same-key replay names it, it is deleted, and the failure
    is scored by its flag (never a retryable pre-start fault)."""
    from chutes_sandboxes.errors import ChutesScoredFailure

    chutes_env.faults.begin_on_create = True
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = [step]
    env = _direct_env(tmp_path)
    with pytest.raises(ChutesScoredFailure):
        await env.start(force_build=False)
    sbx = _sandbox(chutes_env)
    assert env.sandbox_id == sbx.id and sbx.deleted and env.candidate_started is True


async def test_unusable_create_and_replay_successes_stay_unresolved(chutes_env, tmp_path) -> None:
    """Negative: both answers unusable, so the outcome stays unknown and is scored."""
    from chutes_sandboxes.errors import ChutesScoredFailure

    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed", "malformed"]
    env = _direct_env(tmp_path)
    with pytest.raises(ChutesScoredFailure):
        await env.start(force_build=False)
    assert env.create_unresolved and env.candidate_started is None


async def test_lost_console_create_with_a_replay_at_the_member_cap_is_scored(
    chutes_env, tmp_path
) -> None:
    """Through Harbor: the console create committed (every reply lost) and its replay is
    refused at the member cap, which the sandbox API checks before a console create's key
    under no lock: unresolved and scored, never a pre-start ChutesPlatformFault."""
    from chutes_sandboxes.errors import ChutesSandboxError, ChutesScoredFailure

    chutes_env.faults.begin_on_create = True
    env = _fast(_direct_env(tmp_path))
    attempts = env._client.max_attempts
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["lost"] * attempts + [
        "429:sandbox_quota_exceeded"
    ]
    with pytest.raises(ChutesSandboxError) as info:
        await env.start(force_build=False)
    assert isinstance(info.value, ChutesScoredFailure), type(info.value)
    assert env.create_unresolved and env.candidate_started is None
    assert _sandbox(chutes_env).candidate_started is True  # the original exists and has started


# --------------------------------------------------------------------- an undecodable reply


def _fast(env):
    """The environment's client without real backoff sleeps (the fake API's transport)."""
    from chutes_sandboxes.client import SandboxClient
    from chutes_sandboxes.credentials import HOLDER

    async def no_sleep(_seconds: float) -> None:
        return None

    env._client = SandboxClient("https://sandbox.test", holder=HOLDER, sleep=no_sleep)
    return env


@pytest.mark.parametrize("step", ["badgzip", "badgzip-502"])
async def test_an_undecodable_create_reply_is_resent_and_the_start_completes(
    chutes_env, tmp_path, step
) -> None:
    """Through Harbor: the origin created an already started sandbox and the create's reply
    cannot be decoded. The same-key resend names it; the start completes and stop() deletes it
    (no DecodingError escapes start() with the sandbox unrecorded)."""
    chutes_env.faults.begin_on_create = True
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = [step]
    env = _fast(_direct_env(tmp_path))
    await env.start(force_build=False)
    sbx = _sandbox(chutes_env)
    assert env.sandbox_id == sbx.id
    await env.stop(delete=True)
    assert sbx.deleted


async def test_undecodable_create_replies_replay_and_score(chutes_env, tmp_path) -> None:
    """Through Harbor: every create attempt is undecodable; the same-key recovery
    names the started sandbox, deletes it and scores the failure by its flag."""
    from chutes_sandboxes.errors import ChutesScoredFailure

    chutes_env.faults.begin_on_create = True
    env = _fast(_direct_env(tmp_path))
    attempts = env._client_or_new().max_attempts
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["badgzip"] * attempts
    with pytest.raises(ChutesScoredFailure):
        await env.start(force_build=False)
    sbx = _sandbox(chutes_env)
    assert env.sandbox_id == sbx.id and sbx.deleted and env.candidate_started is True


# ---------------------------------------------------------- undecodable 2xx and 5xx replies


@pytest.mark.parametrize("kind", ["deep", "gzip", "utf8", "json"])
@pytest.mark.parametrize("status", [201, 500, 502, 504])
async def test_an_undecodable_create_reply_recovers_under_its_key(
    chutes_env, tmp_path, status, kind
) -> None:
    """Through Harbor: the origin creates an already started sandbox, and the create's 2xx or 5xx
    reply cannot be decoded. The keyed create recovers under its key: a resend names the sandbox and
    the start completes, or, for a 2xx body that arrived whole, the same-key replay names it,
    deletes it and scores the failure by its flag. A deeply nested 5xx never escapes start() as
    RecursionError with the sandbox unrecorded."""
    from chutes_sandboxes.errors import ChutesScoredFailure

    chutes_env.faults.begin_on_create = True
    origin = "origin" if status == 201 else str(status)
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = [f"unreadable:{origin}:{kind}"]
    env = _fast(_direct_env(tmp_path))
    replayed = status == 201 and kind != "gzip"
    error: Exception | None = None
    try:
        await env.start(force_build=False)
    except Exception as exc:  # noqa: BLE001 - classified below
        error = exc
    sbx = _sandbox(chutes_env)
    assert env.sandbox_id == sbx.id and env.candidate_started is True
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and len({c["idempotency_key"] for c in creates}) == 1
    assert creates[0]["body"] == creates[1]["body"]
    if replayed:
        assert isinstance(error, ChutesScoredFailure) and sbx.deleted
    else:
        assert error is None
        await env.stop(delete=True)
    assert sbx.deleted


@pytest.mark.parametrize("kind", ["deep", "utf8", "json"])
async def test_undecodable_5xx_create_replies_replay_and_score(chutes_env, tmp_path, kind) -> None:
    """Through Harbor: every attempt's 5xx reply is undecodable; the same-key recovery names
    the started sandbox, deletes it and scores the failure by its flag."""
    from chutes_sandboxes.errors import ChutesScoredFailure

    chutes_env.faults.begin_on_create = True
    env = _fast(_direct_env(tmp_path))
    attempts = env._client_or_new().max_attempts
    steps = [f"unreadable:500:{kind}"] * attempts
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = steps
    with pytest.raises(ChutesScoredFailure):
        await env.start(force_build=False)
    sbx = _sandbox(chutes_env)
    assert env.sandbox_id == sbx.id and sbx.deleted and env.candidate_started is True
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == attempts + 1 and len({c["idempotency_key"] for c in creates}) == 1


# ------------------------------------------------------------------- views that do not decode

UNUSABLE_VIEWS = ["list", "null", "string", "number", "egress", "flag", "transcript"]


@pytest.mark.parametrize("kind", UNUSABLE_VIEWS)
async def test_an_unusable_running_view_never_proves_prestart(chutes_env, tmp_path, kind) -> None:
    """Through Harbor (direct use, no setup phase): the create answers a pre-begin view (flag
    false); the running poll begins the sandbox, but every view of it then decodes as no usable
    view. The start raises the documented ChutesScoredFailure (never retryable, never a raw
    AttributeError with the stale false flag), the flag is unknown, and the sandbox is deleted.
    stop() keeps the scored failure."""
    from chutes_sandboxes.errors import ChutesScoredFailure

    chutes_env.faults.unusable_view = kind
    env = _fast(_direct_env(tmp_path))
    with pytest.raises(ChutesScoredFailure) as info:
        await env.start(force_build=False)
    assert not info.value.retryable
    sbx = _sandbox(chutes_env)
    assert sbx.candidate_started is True  # the candidate did start
    assert env.candidate_started is None
    with pytest.raises(ChutesScoredFailure):
        await env.stop(delete=True)
    assert env.candidate_started is None
    assert sbx.deleted and len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


@pytest.mark.parametrize("kind", UNUSABLE_VIEWS)
async def test_an_unusable_terminal_view_never_proves_prestart(chutes_env, tmp_path, kind) -> None:
    """Through Harbor (a whole direct trial): the barrier deletes the sandbox and every view after
    the delete decodes as no usable view. No verifier_result is recorded, the recorded failure is
    the documented ChutesScoredFailure (never a raw AttributeError, and a malformed flag is never
    terminal evidence), and the flag is unknown."""
    from chutes_sandboxes.errors import ChutesScoredFailure

    chutes_env.faults.unusable_view = kind
    chutes_env.faults.unusable_view_after_delete = True
    trial, result = await _run(make_task(tmp_path / "tasks"), tmp_path)
    env = trial.agent_environment
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "DownloadVerifierDirError"
    assert isinstance(env._failure, ChutesScoredFailure), repr(env._failure)
    assert env._failure.error_code == "transcript_incomplete"
    assert env.candidate_started is None
    sbx = _sandbox(chutes_env)
    assert sbx.deleted and len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


# ---------------------------------------------------------------- the agent-exit operation


async def test_the_agent_exit_hook_runs_before_the_grading_advance_is_sent(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """Hosted: the restoration after the agent phase, which maps to the egress/advance
    into grading, is the adapter's first agent-exit operation; ``on_agent_exit`` runs there,
    before anything is awaited: when it runs only the agent advance has been sent. It never
    runs at the agent advance itself (negative)."""
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    task = make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        agent=_net("allowlist", []),
        verifier=_net("no-network"),
    )
    plan = hosted_plan("harbor", "agent", "shared", [])
    kwargs = {"egress_plan": plan, "run": {"run_id": "run-1", "trial_id": "t-1", "role": "agent"}}
    trial = await Trial.create(_config(task, tmp_path, kwargs=kwargs))
    sent_at_exit: list[list[str]] = []

    def on_agent_exit() -> None:
        sbx = _sandbox(chutes_env)
        sent_at_exit.append(
            [
                r["to"]
                for r in sbx.records
                if r["op"] == "egress_advance" and r["stage"] == "outcome"
            ]
        )

    trial.agent_environment.on_agent_exit = on_agent_exit
    result = await trial.run()
    assert result.exception_info is None, result.exception_info
    assert sent_at_exit == [["agent"]]
    advances = [
        r["to"]
        for r in _sandbox(chutes_env).records
        if r["op"] == "egress_advance" and r["stage"] == "outcome"
    ]
    assert advances == ["agent", "grading"]


# -------------------------------------------------------------- uploads create their target


async def test_upload_dir_creates_a_missing_target_with_one_exec(chutes_env, tmp_path) -> None:
    """sandboxd answers 404 to PUT /tar on a missing directory, and TB2 images have no /tests:
    upload_dir first creates the target with one recorded exec, as root, as Harbor's docker
    environment does (docker_unix.py ``_extract_tar``)."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    root = chutes_env.sandboxes[env.sandbox_id].root
    shutil.rmtree(root / "tests")
    source = tmp_path / "tests-src"
    (source / "sub").mkdir(parents=True)
    (source / "sub/test.sh").write_bytes(b"echo ok\n")
    await env.upload_dir(source, "/tests")
    assert (root / "tests/sub/test.sh").read_bytes() == b"echo ok\n"
    made, put = env.call_log()[-2:]
    assert made["op"] == "exec" and made["argv"] == ["bash", "-c", "mkdir -p /tests"]
    assert made["seq"] is not None and put["seq"] > made["seq"]
    assert put["op"] == "tar_put" and put["path"] == "/tests"
    sent = json.loads(chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")[-1]["body"])
    assert sent["argv"] == made["argv"] and sent["user"] == "root"
    await env.stop(delete=True)


async def test_the_agent_log_upload_ends_at_its_end_of_archive_blocks(chutes_env, tmp_path) -> None:
    """sandboxd's ``podman cp -`` fails on an archive whose record padding follows the
    end-of-archive blocks (tarfile's layout; a hosted regex-log agent-log upload). The PUT /tar
    body, gunzipped, ends at its second end block."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    source = tmp_path / "agent-logs"
    source.mkdir()
    for name, size in (
        ("recording.cast", 10_121),
        ("terminus_2.pane", 5_233),
        ("trajectory.json", 11_240),
    ):
        (source / name).write_bytes(b"x" * size)
    sent = len(chutes_env.requests)
    await env.upload_dir(source, "/logs/agent")
    (put,) = [r for r in chutes_env.requests[sent:] if r["method"] == "PUT"]
    raw = gzip.decompress(put["body"])
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        assert sorted(m.name for m in tf.getmembers() if m.isreg()) == [
            "./recording.cast",
            "./terminus_2.pane",
            "./trajectory.json",
        ]
        end = tf.offset
    assert raw[end:] == b"\0" * (2 * tarfile.BLOCKSIZE)
    root = chutes_env.sandboxes[env.sandbox_id].root
    assert (root / "logs/agent/trajectory.json").read_bytes() == b"x" * 11_240
    await env.stop(delete=True)


@pytest.mark.parametrize("content", ["nothing", "an empty subdirectory"])
async def test_an_empty_directory_upload_creates_the_target_and_sends_no_archive(
    chutes_env, tmp_path, content
) -> None:
    """Harbor uploads an empty agent-log directory, and
    sandboxd answers file_not_found to an archive with no members (``podman cp -``). As Docker,
    an empty directory upload creates the target (``mkdir -p``) and sends no archive; a
    directory holding only an empty subdirectory is not empty, and its archive is sent."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    root = chutes_env.sandboxes[env.sandbox_id].root
    source = tmp_path / "agent-logs"
    source.mkdir()
    if content == "an empty subdirectory":
        (source / "sub").mkdir()
    sent = len(chutes_env.requests)
    await env.upload_dir(source, "/logs/agent")
    assert (root / "logs/agent").is_dir()
    puts = [r for r in chutes_env.requests[sent:] if r["method"] == "PUT"]
    made = next(c for c in reversed(env.call_log()) if c["op"] == "exec")
    assert made["argv"] == ["bash", "-c", "mkdir -p /logs/agent"]
    if content == "nothing":
        assert puts == []
        assert env.call_log()[-1] == made
    else:
        assert len(puts) == 1 and (root / "logs/agent/sub").is_dir()
        assert env.call_log()[-1]["op"] == "tar_put"
    await env.stop(delete=True)


@pytest.mark.parametrize("content", ["nothing", "a file"])
async def test_an_upload_whose_target_cannot_be_created_fails(
    chutes_env, tmp_path, content
) -> None:
    """When ``mkdir -p`` of the target fails (here a path component is a
    regular file), an empty directory's upload fails as a non-empty one does, never silently."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    root = chutes_env.sandboxes[env.sandbox_id].root
    (root / "app/obstacle").write_text("an existing regular file\n")
    source = tmp_path / "upload"
    source.mkdir()
    if content == "a file":
        (source / "content.txt").write_text("ordinary content\n")
    with pytest.raises(ChutesSandboxError):
        await env.upload_dir(source, "/app/obstacle/child")
    assert not (root / "app/obstacle/child").exists()
    await env.stop(delete=True)


async def test_upload_file_creates_a_missing_parent_with_one_exec(chutes_env, tmp_path) -> None:
    """sandboxd answers 404 to PUT /tar under a missing directory: upload_file first creates
    the target's parent with one recorded exec (the path is shell-quoted)."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    root = chutes_env.sandboxes[env.sandbox_id].root
    source = tmp_path / "run.sh"
    source.write_bytes(b"#!/bin/bash\necho ok\n")
    source.chmod(0o755)
    await env.upload_file(source, "/opt/new dir/deep/run.sh")
    assert (root / "opt/new dir/deep/run.sh").read_bytes() == source.read_bytes()
    made, put = env.call_log()[-2:]
    assert made["op"] == "exec" and made["argv"] == ["bash", "-c", "mkdir -p '/opt/new dir/deep'"]
    assert put["op"] == "tar_put" and put["path"] == "/opt/new dir/deep/run.sh"
    await env.stop(delete=True)


async def test_a_task_without_a_workdir_gets_its_environment_folder_at_the_images_workdir(
    chutes_env, tmp_path
) -> None:
    """Harbor uploads a prebuilt-image task's ``environment/`` to the image's own working
    directory when the task names none; an image without one starts in ``/``."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    root = chutes_env.sandboxes[env.sandbox_id].root
    (put,) = [call for call in env.call_log() if call["op"] == "tar_put"]
    assert put["path"] == "/" and (root / ".keep").is_file()
    source = tmp_path / "run.sh"
    source.write_bytes(b"echo ok\n")
    await env.upload_file(source, "/run.sh")
    assert (root / "run.sh").read_bytes() == source.read_bytes()
    await env.stop(delete=True)


@pytest.mark.parametrize("executable", [True, False])
async def test_upload_file_archives_mode_0755_for_executables_only(
    chutes_env, tmp_path, executable
) -> None:
    """Through the tar writer: an executable source's member
    carries 0755 and reads back as 0755; any other source's carries 0644."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    root = chutes_env.sandboxes[env.sandbox_id].root
    source = tmp_path / "run.sh"
    source.write_bytes(b"#!/bin/bash\necho ok\n")
    source.chmod(0o755 if executable else 0o644)
    puts = len(chutes_env.calls("PUT", "/v1/sandboxes/{id}/tar"))
    await env.upload_file(source, "/opt/run.sh")
    (put,) = chutes_env.calls("PUT", "/v1/sandboxes/{id}/tar")[puts:]
    with tarfile.open(fileobj=io.BytesIO(put["body"])) as archive:
        (member,) = archive.getmembers()
    expected = 0o755 if executable else 0o644
    assert member.name == "run.sh" and member.mode == expected
    assert (root / "opt/run.sh").stat().st_mode & 0o7777 == expected
    assert not chutes_env.calls("PUT", "/v1/sandboxes/{id}/files")
    await env.stop(delete=True)


@pytest.mark.parametrize("size", [29_252, 30_000, 31_000, 62_000])
async def test_upload_file_goes_through_put_tar_at_the_band_sizes(chutes_env, tmp_path, size):
    """``upload_file`` sends ``write_archive``'s archive (the member cut at its end blocks) to
    the target's directory through ``PUT /tar``, never ``PUT /files``, at sizes that fail
    through ``PUT /files``; the file arrives intact."""
    from chutes_sandboxes.archives import write_archive

    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    source = tmp_path / "data.bin"
    source.write_bytes(os.urandom(size))
    puts = len(chutes_env.calls("PUT", "/v1/sandboxes/{id}/tar"))
    await env.upload_file(source, "/app/in/data.bin")
    (put,) = chutes_env.calls("PUT", "/v1/sandboxes/{id}/tar")[puts:]
    directory, body = write_archive("/app/in/data.bin", source.read_bytes())
    assert parse_qs(put["query"])["path"] == [directory] == ["/app/in"] and put["body"] == body
    assert not chutes_env.calls("PUT", "/v1/sandboxes/{id}/files")
    root = chutes_env.sandboxes[env.sandbox_id].root
    assert (root / "app/in/data.bin").read_bytes() == source.read_bytes()
    entry = env.call_log()[-1]
    assert entry["op"] == "tar_put" and entry["bytes"] == size
    assert entry["archive_sha256"] == hashlib.sha256(body).hexdigest()
    await env.stop(delete=True)


async def test_upload_file_refuses_what_the_writer_refuses_before_any_request(
    chutes_env, tmp_path
) -> None:
    """The writer's caps and refusals hold for Harbor's uploads: a file whose archive would
    expand past sandboxd's 256 MiB is refused before the mkdir exec or any PUT, and recorded
    as an API refusal of the size would be."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    source = tmp_path / "zeros.bin"
    with source.open("wb") as handle:
        handle.truncate(256 * 1024 * 1024)
    sent = len(chutes_env.requests)
    with pytest.raises(ChutesSandboxError) as info:
        await env.upload_file(source, "/app/zeros.bin")
    assert info.value.error_code == "payload_too_large"
    assert len(chutes_env.requests) == sent
    with pytest.raises(ChutesSandboxError):
        await env.stop(delete=True)


@pytest.mark.parametrize("kind", ["key", "credential"])
async def test_a_hosted_upload_file_the_writer_gzips_is_scanned_for_run_secrets(
    tmp_path, monkeypatch, kind
) -> None:
    """On the runner TD, a file that fits one plain ``PUT /files`` but whose archive
    the writer gzips is scanned as the plain tar sandboxd expands, so a run secret in it is
    refused before the upload is sent: ``secret_env_refused`` and the trial's
    ``secret_in_body`` latch, as for a plain upload. Synthetic secrets only."""
    from chutes_sandboxes.client import new_key
    from tests.fakes.runner_td import CREDENTIAL, KEY
    from tests.unit.test_runner_binding import AGENT_SID, BODY, _client, _runner_api

    secret = {"key": KEY, "credential": CREDENTIAL}[kind].encode()
    source = tmp_path / "payload.bin"
    with source.open("wb") as handle:
        handle.write(secret)
        handle.truncate(64 * 1024 * 1024 - 1024)
    sandbox_api = _runner_api()
    client, sink, _ = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    await client.wait_running(AGENT_SID, budget_seconds=30)
    env = _direct_env(tmp_path)
    env.sandbox_id = AGENT_SID
    env._client = client

    async def made(_path):
        return None

    monkeypatch.setattr(env, "_make_dir", made)
    try:
        with pytest.raises(ChutesSandboxError) as info:
            await env.upload_file(source, "/app/payload.bin")
    finally:
        await client.aclose()
    assert info.value.error_code == "secret_env_refused"
    assert not [r for r in sandbox_api.seen if r.method == "PUT"]
    latches = [r["data"]["reason"] for r in sink.records if r["op"] == "trial_latch"]
    assert latches == ["secret_in_body"]


@pytest.mark.parametrize("upload", ["dir", "file"])
async def test_a_failed_mkdir_exec_fails_the_upload_like_any_exec(
    chutes_env, tmp_path, upload
) -> None:
    """The mkdir exec's failure is mapped as any exec's (recorded, then raised at stop), and
    nothing is uploaded."""
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    source = tmp_path / "tests-src"
    source.mkdir()
    (source / "test.sh").write_bytes(b"echo ok\n")
    chutes_env.faults.status_once[("POST", "/v1/sandboxes/{id}/exec")] = [
        (409, "sandbox_not_running", False, {})
    ]
    sent = len(chutes_env.requests)
    with pytest.raises(ChutesSandboxError) as info:
        if upload == "dir":
            await env.upload_dir(source, "/tests")
        else:
            await env.upload_file(source / "test.sh", "/tests/test.sh")
    assert info.value.error_code == "sandbox_not_running"
    assert env._failure is info.value
    assert not [r for r in chutes_env.requests[sent:] if r["method"] == "PUT"]
    with pytest.raises(ChutesSandboxError):
        await env.stop(delete=True)


async def test_hosted_verifier_grades_an_image_without_tests(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """End to end on the hosted path: the task image has no /tests (as TB2's), Harbor's verifier
    uploads the tests there in the grading phase, and the trial grades."""
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    chutes_env.on_create = lambda root: shutil.rmtree(root / "tests")
    task = make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        agent=_net("allowlist", []),
        verifier=_net("no-network"),
    )
    plan = hosted_plan("harbor", "agent", "shared", [])
    kwargs = {"egress_plan": plan, "run": {"run_id": "run-1", "trial_id": "t-1", "role": "agent"}}
    trial = await Trial.create(_config(task, tmp_path, kwargs=kwargs))
    result = await trial.run()
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    log = trial.agent_environment.call_log()
    (at,) = [i for i, c in enumerate(log) if c["op"] == "tar_put" and c["path"] == "/tests"]
    made = log[at - 1]
    assert made["argv"] == ["bash", "-c", "mkdir -p /tests"] and made["phase"] == "grading"


# --------------------------------------------------------- direct Harbor with catalog_set


def _tb2_entry(stack, task_id: str) -> dict:
    tb2 = next(s for s in stack.task_list["sets"] if s["set_id"] == "terminal-bench-2")
    return next(t for t in tb2["tasks"] if t["task_id"] == task_id)


async def test_catalog_set_sends_each_tasks_own_record_sha(chutes_env, tmp_path) -> None:
    """A two-task direct job with ``catalog_set="terminal-bench-2"`` (two trials in one
    process): each create carries its own task's record sha from ``GET /v1/sets``, read once;
    the task id is Harbor's environment name (the task's short name)."""
    names = ["regex-log", "openssl-selfsigned-cert"]
    for name in names:
        task = make_task(tmp_path / "tasks", name=name)
        trial, result = await _run(task, tmp_path, kwargs={"catalog_set": "terminal-bench-2"})
        assert result.exception_info is None, result.exception_info
        assert result.verifier_result.rewards == {"reward": 1.0}
    bodies = [json.loads(r["body"]) for r in chutes_env.calls("POST", "/v1/sandboxes")]
    assert [b["build_ref"] for b in bodies] == [
        _tb2_entry(chutes_env, n)["image"]["build_record_sha256"] for n in names
    ]
    assert all("image" not in b for b in bodies)
    assert len(chutes_env.calls("GET", "/v1/sets")) == 1


def _named_env(tmp_path, name: str, **kwargs):
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    trial_paths = TrialPaths(tmp_path / f"trial-{name}")
    trial_paths.mkdir()
    return ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / f"tasks-{name}", name=name) / "environment",
        environment_name=name,
        session_id=f"{name}__env",
        trial_paths=trial_paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[NetworkPolicy()] * 2,
        **kwargs,
    )


@pytest.mark.parametrize(
    ("name", "code"), [("hello-world", "task_not_listed"), ("fix-git", "image_build_required")]
)
async def test_catalog_set_refuses_an_unlisted_or_unbuilt_task_with_no_create(
    chutes_env, tmp_path, name, code
) -> None:
    from tests.conftest import EARLIER_TASK_LIST

    chutes_env.task_list = json.loads(EARLIER_TASK_LIST.read_text())  # fix-git listed, image null
    env = _named_env(tmp_path, name, catalog_set="terminal-bench-2")
    with pytest.raises(ChutesRequestError) as info:
        await env.start(force_build=False)
    assert info.value.error_code == code
    assert chutes_env.calls("POST", "/v1/sandboxes") == [] and env.sandbox_id is None


def test_catalog_set_with_build_ref_is_refused(chutes_env, tmp_path) -> None:
    with pytest.raises(ChutesRequestError) as info:
        _named_env(tmp_path, "regex-log", catalog_set="terminal-bench-2", build_ref="a" * 64)
    assert "catalog_set" in info.value.message
    assert chutes_env.requests == []


async def test_a_failed_sets_read_is_a_retryable_pre_start_fault(chutes_env, tmp_path) -> None:
    from chutes_sandboxes.errors import ChutesPlatformFault

    chutes_env.faults.status_once[("GET", "/v1/sets")] = [(500, "internal_error", False, {})] * 5
    env = _named_env(tmp_path, "regex-log", catalog_set="terminal-bench-2")
    with pytest.raises(ChutesPlatformFault) as info:
        await env.start(force_build=False)
    assert info.value.retryable
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_a_wrong_token_is_a_refusal_not_a_retryable_fault(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """Through the catalog read and through the create: neither looks retryable to Harbor's
    ``--retry-include ChutesPlatformFault``."""
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.canary")
    for name, kwargs in (("regex-log", {"catalog_set": "terminal-bench-2"}), ("a", {})):
        with pytest.raises(ChutesRequestError) as info:
            await _named_env(tmp_path, name, **kwargs).start(force_build=False)
        assert info.value.error_code == "unauthorized" and not info.value.retryable
        assert "does not accept the token in CHUTES_SANDBOX_TOKEN" in info.value.message
        assert "canary" not in str(info.value)
    assert not chutes_env.sandboxes


@pytest.mark.parametrize("status", [403, 404, 409])
async def test_a_refusal_that_is_not_the_apis_own_may_be_tried_again(
    chutes_env, tmp_path, status
) -> None:
    """Harbor's ``--retry-include ChutesPlatformFault`` starts such a trial again; as a refusal it
    would count as a 0."""
    from chutes_sandboxes.errors import ChutesPlatformFault

    chutes_env.faults.bare_status_once[("GET", "/v1/sets")] = [status] * 9
    env = _named_env(tmp_path, "regex-log", catalog_set="terminal-bench-2")
    env._client_or_new().backoff_base = 0.0
    with pytest.raises(ChutesPlatformFault, match=f"status {status}.*CHUTES_SANDBOX_URL"):
        await env.start(force_build=False)
    assert not chutes_env.sandboxes


@pytest.mark.parametrize("kwargs", [{}, {"image": "alpine:3.22"}], ids=["task", "option"])
async def test_an_image_the_account_lacks_is_imported_once(
    chutes_env, tmp_path, monkeypatch, kwargs
) -> None:
    """The task's ``docker_image`` and ``--ek image``. The import comes before the trial's shared
    VM, which would wait for it."""
    monkeypatch.setattr("chutes_sandboxes.first_use.IMAGE_POLL_SECONDS", 0.05)
    task = make_task(tmp_path / "tasks", docker_image="python:3.13")
    shared = {**kwargs, "boundary": "shared_vm"}
    for _ in range(2):
        _, result = await _run(task, tmp_path, kwargs=shared)
        assert result.exception_info is None, result.exception_info
        assert result.verifier_result.rewards == {"reward": 1.0}
    (imported,) = chutes_env.calls("POST", "/v1/images")
    name = "library/alpine:3.22" if kwargs else "library/python:3.13"
    assert json.loads(imported["body"]) == {"source_reference": f"docker.io/{name}"}
    creates = [json.loads(r["body"]) for r in chutes_env.calls("POST", "/v1/sandboxes")]
    assert creates[0]["image"] == creates[1]["image"]
    assert f"{name.split(':')[0]}@sha256:" in creates[0]["image"]
    posts = [r["path"] for r in chutes_env.requests if r["method"] == "POST"]
    assert posts.index("/v1/images") < posts.index("/v1/trust-domains")


async def test_an_image_that_cannot_be_imported_is_a_refusal(chutes_env, tmp_path) -> None:
    with pytest.raises(ChutesRequestError) as info:
        await _named_env(tmp_path, "a", image="quay.io/org/tool:1").start(force_build=False)
    assert info.value.error_code == "image_not_allowed"
    assert "chutes-sandboxes images upload <archive>" in info.value.message
    assert [r["path"] for r in chutes_env.requests] == ["/v1/images"]  # the account's list


async def test_catalog_set_refuses_a_task_list_its_statement_does_not_sign(
    chutes_env, tmp_path
) -> None:
    """A ``GET /v1/sets`` reply whose raw bytes are not the ones the catalog
    statement signs (the same JSON re-serialised) is a retryable pre-start fault,
    ``catalog_unsigned``; no listed identity is used and no sandbox is created."""
    from chutes_sandboxes.errors import ChutesPlatformFault

    chutes_env.sets_body = json.dumps(chutes_env.task_list, indent=2).encode()
    env = _named_env(tmp_path, "regex-log", catalog_set="terminal-bench-2")
    with pytest.raises(ChutesPlatformFault) as info:
        await env.start(force_build=False)
    assert info.value.error_code == "catalog_unsigned" and info.value.retryable
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_build_ref_accepts_a_record_sha_and_the_dict_form(chutes_env, tmp_path) -> None:
    sha_env = _named_env(tmp_path, "a", build_ref="a" * 64)
    await sha_env.start(force_build=False)
    dict_env = _named_env(
        tmp_path, "b", build_ref={"set_id": "s", "task_id": "t", "variant": "agent_ready"}
    )
    await dict_env.start(force_build=False)
    first, second = [json.loads(r["body"]) for r in chutes_env.calls("POST", "/v1/sandboxes")]
    assert first["build_ref"] == "a" * 64 and "image" not in first
    assert second["build_ref"] == {"set_id": "s", "task_id": "t", "variant": "agent_ready"}
    await sha_env.stop(delete=True)
    await dict_env.stop(delete=True)


# ------------------------------------------------------- Harbor's --ek capacity_wait_seconds


def test_the_environment_passes_its_capacity_wait_to_its_client(chutes_env, tmp_path) -> None:
    """``--ek capacity_wait_seconds=<s>`` (Harbor passes text or a number) sets the
    environment's client; unset means the module setting (600 s by default)."""
    assert (
        _named_env(tmp_path, "a", capacity_wait_seconds="45")._client_or_new().capacity_wait_seconds
        == 45.0
    )
    assert _named_env(tmp_path, "b")._client_or_new().capacity_wait_seconds == 600.0


@pytest.mark.parametrize("value", ["3601", "-1", "soon"])
def test_an_invalid_capacity_wait_kwarg_is_refused_at_construction(
    chutes_env, tmp_path, value
) -> None:
    with pytest.raises(ChutesRequestError) as info:
        _named_env(tmp_path, "a", capacity_wait_seconds=value)
    assert info.value.error_code == "invalid_request"
    assert chutes_env.requests == []


async def test_a_zero_capacity_wait_makes_a_refused_create_a_pre_start_fault(
    chutes_env, tmp_path
) -> None:
    from chutes_sandboxes.errors import ChutesPlatformFault

    chutes_env.faults.status_once[("POST", "/v1/sandboxes")] = [
        (429, "sandbox_quota_exceeded", True, {})
    ] * 5
    env = _named_env(tmp_path, "a", capacity_wait_seconds=0)
    env._client_or_new().backoff_base = 0.0
    with pytest.raises(ChutesPlatformFault) as info:
        await env.start(force_build=False)
    assert info.value.retryable and env.sandbox_id is None and chutes_env.sandboxes == {}


# ---------------------------------------------------------------- Harbor's --ek tee

ATTESTATION = "/v1/sandboxes/{id}/attestation"


async def test_the_environment_asks_for_its_tee_and_any_sends_none(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """``--ek tee=<tdx|sev-snp|any>``, else ``CHUTES_SANDBOX_TEE``, else ``any``, which is
    sent as no ``tee``; each sandbox is bound in the TEE asked for."""
    named = _named_env(tmp_path, "a", tee="sev-snp")
    monkeypatch.setenv("CHUTES_SANDBOX_TEE", "sev-snp")
    from_env = _named_env(tmp_path, "b")
    explicit_any = _named_env(tmp_path, "c", tee="any")
    monkeypatch.delenv("CHUTES_SANDBOX_TEE")
    default = _named_env(tmp_path, "d")
    envs = (named, from_env, explicit_any, default)
    for env in envs:
        await env.start(force_build=False)
    bodies = [json.loads(r["body"]) for r in chutes_env.calls("POST", "/v1/sandboxes")]
    assert [body.get("tee") for body in bodies] == ["sev-snp", "sev-snp", None, None]
    bound = [chutes_env.sandboxes[env.sandbox_id].tee_type for env in envs]
    assert bound == ["sev-snp", "sev-snp", "tdx", "tdx"]
    for env in envs:
        await env.stop(delete=True)


@pytest.mark.parametrize("value", ["snp", "TDX", "", 1])
def test_an_invalid_tee_is_refused_at_construction(
    chutes_env, tmp_path, monkeypatch, value
) -> None:
    with pytest.raises(ChutesRequestError) as info:
        _named_env(tmp_path, "a", tee=value)
    assert info.value.error_code == "invalid_request"
    if isinstance(value, str) and value:
        monkeypatch.setenv("CHUTES_SANDBOX_TEE", value)
        with pytest.raises(ChutesRequestError) as info:
            _named_env(tmp_path, "b")
        assert "CHUTES_SANDBOX_TEE" in info.value.message
    assert chutes_env.requests == []


async def test_a_tee_the_stack_does_not_offer_is_a_request_error(chutes_env, tmp_path) -> None:
    chutes_env.offered_tees = ("tdx",)
    env = _named_env(tmp_path, "a", tee="sev-snp")
    with pytest.raises(ChutesRequestError) as info:
        await env.start(force_build=False)
    assert info.value.error_code == "tee_not_offered"
    assert chutes_env.sandboxes == {} and env.sandbox_id is None


async def test_a_sandbox_bound_in_another_tee_is_closed_before_anything_runs(
    chutes_env, tmp_path
) -> None:
    """A create answered with another ``tee_type`` than the one asked for is
    deleted at once; the fault is ``tee_mismatch``, pre-start (retryable)."""
    from chutes_sandboxes.errors import ChutesPlatformFault

    chutes_env.faults.bind_tee = "tdx"
    env = _named_env(tmp_path, "a", tee="sev-snp")
    with pytest.raises(ChutesPlatformFault) as info:
        await env.start(force_build=False)
    assert info.value.error_code == "tee_mismatch" and info.value.retryable
    assert "asked for sev-snp, and the API bound tdx" in info.value.message
    sbx = _sandbox(chutes_env)
    assert sbx.deleted and env.candidate_started is False
    assert chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []
    assert chutes_env.calls("GET", "/v1/sandboxes/{id}") == []  # not even its running poll


@pytest.mark.parametrize("tee", ["tdx", "any"])
async def test_a_signed_session_in_another_tee_withholds_the_reward(
    chutes_env, tmp_path, monkeypatch, tee
) -> None:
    """Where the attestation is read: the sandbox's signed session names another TEE than its view;
    no ``verifier_result``, the failure is ``tee_mismatch``. The signed session is read once its
    attestation is verified, before the sandbox's first use (the same one read, for its TEE and
    boundary): the sandbox is closed before anything runs in it, and the barrier does not read it
    again."""
    monkeypatch.setattr(ch, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.session_tee = "sev-snp"
    trial, result = await _run(make_task(tmp_path / "tasks"), tmp_path, kwargs={"tee": tee})
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesScoredFailure"  # no setup phase
    failure = trial.agent_environment._failure
    assert failure.error_code == "tee_mismatch"
    assert "the sandbox view names tdx, and its signed session sev-snp" in failure.message
    assert len(chutes_env.calls("GET", ATTESTATION)) == 1
    assert _sandbox(chutes_env).deleted
    assert chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []


async def test_the_barrier_reads_the_signed_tee_once_and_the_reward_stands(
    chutes_env, tmp_path
) -> None:
    trial, result = await _run(make_task(tmp_path / "tasks"), tmp_path, kwargs={"tee": "tdx"})
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert len(chutes_env.calls("GET", ATTESTATION)) == 1
    assert trial.agent_environment._tee_checked


async def test_a_view_that_names_no_tee_is_not_compared_under_any(chutes_env, tmp_path) -> None:
    """A stack before TEE choice names no ``tee_type``: with ``any`` the barrier compares
    nothing and reads no attestation view; the reward stands."""
    from tests.fakes import fake_api

    original = fake_api.FakeSandbox.view

    def without_tee(self):
        view = original(self)
        del view["tee_type"]
        return view

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(fake_api.FakeSandbox, "view", without_tee)
        _, result = await _run(make_task(tmp_path / "tasks"), tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert chutes_env.calls("GET", ATTESTATION) == []


@pytest.mark.parametrize("agent_signs", [None, "sev-snp"])
async def test_a_separate_verifiers_barrier_checks_the_agent_sandboxs_tee(
    chutes_env, tmp_path, monkeypatch, agent_signs
) -> None:
    """The verifier's barrier also covers the agent sandbox (deleted by then): its TEE is
    checked against the agent environment's request, once, beside the grader's own; an agent
    session signed in another TEE withholds the reward. Here the agent's own read before its
    first use cannot be made (an isolated sandbox's is then left to the barrier),
    so the verifier's barrier makes it."""
    monkeypatch.setattr(ch, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.sequence[("GET", ATTESTATION)] = ["500:internal_error"]  # the edge's
    sep = make_task(
        tmp_path / "b",
        verifier='environment_mode = "separate"\n',
        top='artifacts = ["/app/answer.txt"]\n',
    )
    created: list[str] = []

    def on_sandbox(sbx) -> None:
        if not created:  # the agent sandbox, the trial's first create
            sbx.signed_tee = agent_signs
        created.append(sbx.id)

    chutes_env.on_sandbox = on_sandbox
    trial, result = await _run(sep, tmp_path, kwargs={"tee": "tdx"})
    # The agent's read before its use was answered at the edge (not logged by the origin); the
    # barrier then read it, and the verifier's own sandbox was read before its use.
    assert chutes_env.faults.sequence[("GET", ATTESTATION)] == []
    assert len(created) == 2 and len(chutes_env.calls("GET", ATTESTATION)) == 2
    reads = [call["path"].split("/")[3] for call in chutes_env.calls("GET", ATTESTATION)]
    assert sorted(reads) == sorted(created)
    if agent_signs is None:
        assert result.verifier_result.rewards == {"reward": 1.0}
    else:
        assert result.verifier_result is None
        assert trial.agent_environment._tee_checked is False


async def test_a_hosted_sandbox_asks_for_no_tee_and_is_checked_by_its_run(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """A hosted environment (``run`` set) binds its run's TEE: it sends no ``tee`` whatever
    ``CHUTES_SANDBOX_TEE`` says, and its barrier reads no attestation view (the run's check is
    J12, from signed data)."""
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", RUNNER_TOKEN)
    monkeypatch.setenv("CHUTES_SANDBOX_TEE", "sev-snp")
    chutes_env.faults.session_tee = "sev-snp"  # would fail a direct sandbox's barrier
    task = make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        agent=_net("allowlist", []),
        verifier=_net("no-network"),
    )
    plan = hosted_plan("harbor", "agent", "shared", [])
    kwargs = {"egress_plan": plan, "run": {"run_id": "run-1", "trial_id": "t-1", "role": "agent"}}
    _, result = await _run(task, tmp_path, kwargs=kwargs)
    assert result.exception_info is None, result.exception_info
    assert "tee" not in _sandbox(chutes_env).create_body
    assert chutes_env.calls("GET", ATTESTATION) == []


async def test_upload_dir_sends_an_archive_over_the_limit_in_tar_parts(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """Client 0.5.1 (the limit 64 KiB here, 30 MiB through the site): ``upload_dir`` sends a
    directory whose archive is over the limit as tar parts, in order, each its own ``PUT /tar`` of
    at most the limit and its own recorded call after the one ``mkdir -p``; every file arrives
    intact."""
    from chutes_sandboxes import archives

    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    env = _direct_env(tmp_path)
    await env.start(force_build=False)
    source = tmp_path / "big-logs"
    files = {f"d{i % 2}/f{i}.bin": os.urandom(25 * 1024) for i in range(8)}
    for name, data in files.items():
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        (source / name).write_bytes(data)
    sent = len(chutes_env.requests)
    logged = len(env.call_log())
    await env.upload_dir(source, "/logs/agent")
    puts = [r for r in chutes_env.requests[sent:] if r["method"] == "PUT"]
    assert len(puts) > 1 and all(len(put["body"]) <= 64 * 1024 for put in puts)
    root = chutes_env.sandboxes[env.sandbox_id].root
    for name, data in files.items():
        assert (root / "logs/agent" / name).read_bytes() == data
    made, *calls = env.call_log()[logged:]
    assert made["op"] == "exec" and {c["op"] for c in calls} == {"tar_put"}
    assert [c["bytes"] for c in calls] == [len(put["body"]) for put in puts]
    assert [c["sha256"] for c in calls] == [hashlib.sha256(p["body"]).hexdigest() for p in puts]
    await env.stop(delete=True)
