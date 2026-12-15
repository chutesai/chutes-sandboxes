"""Hosted runs of Harbor's separate verifier (``separate_verifier``), through the runner's
``run_harbor_trial`` and the pinned Harbor against the fake API.

A DeepSWE-like synthetic task: the oracle writes its answer, a ``[[verifier.collect]]`` hook
copies it to ``/logs/artifacts/model.patch`` in the agent sandbox, and the grader (the task's
``grader_ready``, which holds the tests) grades the artifact it received. Every task here is
synthetic."""

from __future__ import annotations

import copy
import gzip
import hashlib
import io
import json
import posixpath
import tarfile
from pathlib import Path
from typing import Any

import pytest
from chutes_sandboxes_runner import harbor_run as hr
from chutes_sandboxes_runner import results as results_mod
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.harbor_run import (
    HarborTrialSpec,
    refuse_unsupported,
    rewrite_network,
    run_harbor_trial,
)
from chutes_sandboxes_runner.results import SEPARATE_VERIFIER

import chutes_sandboxes.harbor as ch
from chutes_sandboxes import archives, plans
from chutes_sandboxes.catalog import SEPARATE_VERIFIER_LABEL
from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.credentials import HOLDER
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_task
from tests.fakes.runner_td import KEY

pytestmark = pytest.mark.anyio
ORACLE = frozenset({"oracle"})
AGENT_SHA = "a" * 64
GRADER_SHA = "b" * 64
IMAGES = {"agent": ("build_ref", AGENT_SHA), "grader": ("build_ref", GRADER_SHA)}
R = lambda h, p=(443,): {"host": h, "ports": list(p)}  # noqa: E731
SV_SET = {
    "set_id": "deepswe-1-1",
    "harness": "harbor",
    "harness_version": "0.25.0",
    "grading": {"mode": SEPARATE_VERIFIER, "label": SEPARATE_VERIFIER_LABEL},
}
SHARED_SET = {
    "set_id": "terminal-bench-2",
    "harness": "harbor",
    "harness_version": "0.25.0",
    "grading": {"mode": "shared", "label": results_mod.SHARED_LABEL},
}
PATCH = "/logs/artifacts/model.patch"
SEPARATE = 'environment_mode = "separate"\n'
COLLECT = (
    "[verifier.environment]\ncpus = 1\n"
    '[[verifier.collect]]\ncommand = "cp /app/answer.txt /logs/artifacts/model.patch"\n'
    "timeout_sec = 60.0\n"
)
GRADER_TEST = (
    "#!/bin/bash\nmkdir -p /logs/verifier\n"
    f'if [[ "$(cat {PATCH} 2>/dev/null)" == "42" ]]; then echo 1 > /logs/verifier/reward.txt;\n'
    "else echo 0 > /logs/verifier/reward.txt; fi\n"
)
BUNDLED = "FROM agent\nCOPY . /tests/\n"


@pytest.fixture
def runner_env(chutes_env, monkeypatch):
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    HOLDER.set_token(RUNNER_TOKEN)
    HOLDER.register_secret(KEY)
    chutes_env.tar_root_member = True  # as sandboxd's GET /tar: the directory itself first
    _grader_holds_tests(chutes_env)
    yield chutes_env
    HOLDER.clear()


def _grader_holds_tests(stack, test_sh: str = GRADER_TEST) -> None:
    """The grader_ready image holds the tests (Harbor's bundled tests: never uploaded)."""

    def hook(sbx) -> None:
        if sbx.create_body.get("build_ref") == GRADER_SHA:
            target = sbx.root / "tests/test.sh"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(test_sh)
            target.chmod(0o755)

    stack.on_sandbox = hook


def sv_task(root: Path, *, collect: str = COLLECT, top: str = f'artifacts = ["{PATCH}"]\n'):
    task = make_task(root, "demo-task", verifier=SEPARATE, extra=collect, top=top)
    (task / "tests/Dockerfile").write_text(BUNDLED)
    return task


def _spec(task: Path, tmp_path: Path, run_allow, **kw) -> HarborTrialSpec:
    kw.setdefault("images", dict(IMAGES))
    kw.setdefault(
        "grader_plan", plans.hosted_plan("harbor", "grader", SEPARATE_VERIFIER, run_allow)
    )
    return HarborTrialSpec(
        run_id="run-1",
        trial_id=kw.pop("trial_id", "trial-0001"),
        task_id=task.name,
        set_doc=kw.pop("set_doc", SV_SET),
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


async def _trial(stack, tmp_path: Path, run_allow, task: Path | None = None, **kw):
    task = task or sv_task(tmp_path / "tasks")
    out = await run_harbor_trial(
        _spec(task, tmp_path, run_allow, **kw),
        client=await _client(stack),
        gate=None,
        allowed_agents=ORACLE,
    )
    return out


def _roles(stack) -> dict[str, Any]:
    out = {}
    for sbx in stack.sandboxes.values():
        out[sbx.owner["role"]] = sbx
    return out


def _outcomes(sbx, *ops: str) -> list[dict]:
    return [r for r in sbx.records if r["op"] in ops and r["stage"] == "outcome"]


def module_records(sbx) -> list[dict]:
    """The fake's transcript in the shared module's record form (op, stage, seq, request id,
    caller kind, data; an outcome's ``status``), as ``artifact_binding`` reads it."""
    out = []
    for record in sbx.records:
        if record["op"] not in ss.OPERATIONS:
            continue
        data = {
            key: value
            for key, value in record.items()
            if key not in ("op", "seq", "stage", "egress_phase", "egress_revision")
            and key != "candidate_started"
        }
        accept = record["seq"] - (1 if record["stage"] == "outcome" else 0)
        if record["stage"] == "outcome":
            data["status"] = "failed" if "error_code" in data else "completed"
        out.append(
            {
                "op": record["op"],
                "stage": record["stage"],
                "seq": record["seq"],
                "request_id": f"op:{accept}",
                "caller_kind": "runner",
                "data": data,
            }
        )
    return out


def strict_binding(agent: list[dict], grader: list[dict]) -> list[str]:
    """The shared modules' J16 checks for a scored claim, written out independently of the module:
    the artifact downloads are the agent TD's completed downloads after its last exec or process
    start, at least one; an upload into the agent TD after that fails only when its path overlaps an
    artifact download's (equal, or one under the other); every upload into the grader completed, and
    every artifact download reached the grader. Returns the problems."""
    problems = []
    last = max((r["seq"] for r in agent if r["op"] in ("exec", "process_start")), default=-1)
    accepts = {r["request_id"]: r for r in agent if r["stage"] == "accept"}
    downloads = [
        r
        for r in agent
        if r["stage"] == "outcome"
        and r["op"] in ("tar_get", "file_get")
        and r["data"]["status"] == "completed"
        and accepts[r["request_id"]]["seq"] > last
    ]
    if not downloads:
        problems.append("no artifact download")

    def overlaps(a: str, b: str) -> bool:
        a, b = posixpath.normpath(a), posixpath.normpath(b)
        return a == b or a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/")

    for record in agent:
        if record["op"] in ("tar_put", "file_put") and record["stage"] == "accept":
            if record["seq"] > last and any(
                overlaps(record["data"]["path"], d["data"]["path"]) for d in downloads
            ):
                problems.append("an upload into the agent TD over an artifact path")

    def digest(record: dict) -> tuple:
        data = record["data"]
        if record["op"] in ("tar_get", "tar_put"):
            return data["path"], data["archive"]["sha256"], data["archive"]["bytes"]
        return data["path"], data["sha256"], data["size"]

    delivered = set()
    for record in grader:
        if record["stage"] != "outcome" or record["op"] not in ("tar_put", "file_put"):
            continue
        if record["data"]["status"] != "completed":
            problems.append("an upload into the grader did not complete")
            continue
        delivered.add(digest(record))
    for record in downloads:
        if digest(record) not in delivered:
            problems.append(f"artifact download {record['data']['path']} not delivered")
    return problems


# ----------------------------------------------------------------------- the honest trial


@pytest.mark.parametrize(
    "run_allow", [[], [R("pypi.org")], [R("*", (80, 443))]], ids=["empty", "concrete", "star"]
)
async def test_a_hosted_separate_verifier_trial_is_graded_on_the_artifacts_alone(
    runner_env, tmp_path, run_allow
) -> None:
    out = await _trial(runner_env, tmp_path, run_allow)
    result = out.result
    assert result["class"] == "completed", result["detail"]
    assert result["reward_micros"] == 1_000_000
    assert result["schema"] == results_mod.SCHEMA_V2_ID
    assert result["grading"] == SV_SET["grading"]
    roles = _roles(runner_env)
    agent, grader = roles["agent"], roles["grader"]
    assert [s["role"] for s in result["sandboxes"]] == ["agent", "grader"]
    assert {s["sandbox_id"] for s in result["sandboxes"]} == {agent.id, grader.id}
    # The two creates: the agent from agent_ready on the agent plan, then (after the agent's
    # delete) the grader from grader_ready on the spec's grader plan, as the run's grader.
    assert agent.create_body["build_ref"] == AGENT_SHA
    assert agent.plan == plans.hosted_plan("harbor", "agent", SEPARATE_VERIFIER, run_allow)
    assert grader.create_body["build_ref"] == GRADER_SHA and "image" not in grader.create_body
    assert grader.plan == plans.hosted_plan("harbor", "grader", SEPARATE_VERIFIER, run_allow)
    assert grader.owner == {
        "kind": "run",
        "run_id": "run-1",
        "trial_id": "trial-0001",
        "role": "grader",
    }
    assert grader.create_body["lifetime_seconds"] < agent.create_body["lifetime_seconds"]
    order = [
        (r["method"], r["path"].rsplit("/", 1)[-1])
        for r in runner_env.requests
        if (r["method"], r["path"]) == ("POST", "/v1/sandboxes") or r["method"] == "DELETE"
    ]
    assert order.index(("DELETE", agent.id)) < order.index(("POST", "sandboxes"), 1)
    # The grader advances into its agent phase for the test run only when its plan has a setup
    # phase (R non-empty); with an empty R it holds the none plan and never advances.
    advances = [r["to"] for r in _outcomes(grader, "egress_advance")]
    assert advances == (["agent"] if run_allow else [])
    # The tests never entered the agent sandbox; the grader's came with its image.
    assert not (agent.root / "tests/test.sh").exists()
    assert not [r for r in _outcomes(grader, "tar_put", "file_put") if r["path"] == "/tests"]
    # The verdict is the grader's reward file, after the last upload.
    binding = result["verdict"]["binding"]
    assert binding["sandbox_id"] == grader.id and binding["path"] == "/logs/verifier/reward.txt"
    artifacts = result["artifacts"]
    assert binding["seq"] > max(a["grader_upload_seq"] for a in artifacts)
    # The artifacts: the convention directory's archive, sent unchanged.
    (transfer,) = artifacts
    (download,) = [r for r in _outcomes(agent, "tar_get") if r["path"] == "/logs/artifacts"]
    (upload,) = _outcomes(grader, "tar_put")
    assert transfer == {
        "path": "/logs/artifacts",
        "agent_download_seq": download["seq"],
        "grader_upload_seq": upload["seq"],
        "sha256": download["archive"]["sha256"],
        "bytes": download["archive"]["bytes"],
    }
    assert upload["archive"] == download["archive"] and upload["path"] == "/logs/artifacts"
    assert (grader.root / "logs/artifacts/model.patch").read_text() == "42\n"
    # The shared module's binding over both TDs' records, and the scored-claim reading
    # (``strict_binding``).
    agent_records, grader_records = module_records(agent), module_records(grader)
    bound = ss.artifact_binding(agent_records, grader_records)
    assert bound["result"] == "pass", bound
    assert bound["transfers"] == artifacts
    assert strict_binding(agent_records, grader_records) == []


async def test_the_agent_sandbox_runs_the_collect_hook_then_marks_the_collection(
    runner_env, tmp_path
) -> None:
    """``[[verifier.collect]]`` runs in the agent sandbox as a recorded exec after the agent; the
    collection mark is the agent sandbox's last exec, and from it on only GET /stat and the
    downloads: no exec, and no upload after the agent phase (Harbor's put-back of the agent's
    logs is not sent)."""
    out = await _trial(runner_env, tmp_path, [])
    assert out.result["class"] == "completed", out.result["detail"]
    agent = _roles(runner_env)["agent"]
    grading = [
        r for r in agent.records if r["stage"] == "outcome" and r["egress_phase"] == "grading"
    ]
    ops = [r["op"] for r in grading]
    execs = [i for i, op in enumerate(ops) if op == "exec"]
    assert len(execs) >= 2  # the collect hook, then the mark
    assert "tar_put" not in ops and "file_put" not in ops
    after = ops[execs[-1] + 1 :]
    assert set(after) <= {"stat", "tar_get", "file_get", "close"} and "tar_get" in after
    # The hook's output is the artifact the agent sandbox kept.
    assert (agent.root / "logs/artifacts/model.patch").read_text() == "42\n"
    # Before the mark: the agent's logs (Harbor's download), never an artifact download.
    before = ops[: execs[-1]]
    assert "tar_get" in before


async def test_an_empty_artifacts_directory_still_reaches_the_grader(runner_env, tmp_path) -> None:
    """A task with no declared artifact and no collect hook (Terminal-Bench 3/4's shape): the
    convention directory's archive (its ``.`` member only) is the one transfer."""
    _grader_holds_tests(
        runner_env, "#!/bin/bash\nmkdir -p /logs/verifier\necho 1 > /logs/verifier/reward.txt\n"
    )
    task = sv_task(tmp_path / "tasks", collect="[verifier.environment]\ncpus = 1\n", top="")
    out = await _trial(runner_env, tmp_path, [R("pypi.org")], task=task)
    result = out.result
    assert result["class"] == "completed", result["detail"]
    (transfer,) = result["artifacts"]
    assert transfer["path"] == "/logs/artifacts"
    roles = _roles(runner_env)
    agent_records, grader_records = module_records(roles["agent"]), module_records(roles["grader"])
    assert ss.artifact_binding(agent_records, grader_records)["result"] == "pass"
    assert strict_binding(agent_records, grader_records) == []


async def test_a_declared_artifact_directory_is_its_own_transfer(runner_env, tmp_path) -> None:
    """A declared directory artifact outside the convention directory: its archive is sent to
    the same path, so the trial lists two transfers in upload order."""
    _grader_holds_tests(
        runner_env,
        "#!/bin/bash\nmkdir -p /logs/verifier\n"
        '[[ "$(cat /app/out/answer.txt)" == "42" ]] && echo 1 > /logs/verifier/reward.txt'
        " || echo 0 > /logs/verifier/reward.txt\n",
    )
    collect = (
        "[verifier.environment]\ncpus = 1\n"
        '[[verifier.collect]]\ncommand = "mkdir -p /app/out && cp /app/answer.txt /app/out/"\n'
    )
    task = sv_task(tmp_path / "tasks", collect=collect, top='artifacts = ["/app/out"]\n')
    out = await _trial(runner_env, tmp_path, [], task=task)
    result = out.result
    assert result["class"] == "completed", result["detail"]
    assert [a["path"] for a in result["artifacts"]] == ["/logs/artifacts", "/app/out"]
    roles = _roles(runner_env)
    agent_records, grader_records = module_records(roles["agent"]), module_records(roles["grader"])
    bound = ss.artifact_binding(agent_records, grader_records)
    assert bound["result"] == "pass" and bound["transfers"] == result["artifacts"]
    assert strict_binding(agent_records, grader_records) == []


async def test_a_wrong_answer_is_graded_zero_with_its_transfer(runner_env, tmp_path) -> None:
    collect = (
        "[verifier.environment]\ncpus = 1\n"
        '[[verifier.collect]]\ncommand = "echo 41 > /logs/artifacts/model.patch"\n'
    )
    out = await _trial(runner_env, tmp_path, [], task=sv_task(tmp_path / "tasks", collect=collect))
    assert out.result["class"] == "completed" and out.result["reward_micros"] == 0
    assert len(out.result["artifacts"]) == 1


# --------------------------------------------------------------------- DeepSWE's -1


async def test_a_minus_one_reward_is_a_verifier_failure_never_a_score(runner_env, tmp_path) -> None:
    _grader_holds_tests(
        runner_env, "#!/bin/bash\nmkdir -p /logs/verifier\necho -1 > /logs/verifier/reward.txt\n"
    )
    out = await _trial(runner_env, tmp_path, [])
    result = out.result
    assert result["class"] == "failed" and result["reward_micros"] is None
    codes = [(d["source"], d["code"], d["message"]) for d in result["detail"]]
    assert ("runner", "harness_error", results_mod.VERIFIER_FAILURE_MESSAGE) in codes
    # The bound bytes stay what the verifier wrote; the transfer is listed.
    assert result["rewards_micros"] == {"reward": -1_000_000}
    assert len(result["artifacts"]) == 1


# ----------------------------------------------------------------------- refusals


async def test_a_separate_verifier_outside_its_mode_and_the_reverse_are_refused(
    runner_env, tmp_path
) -> None:
    out = await _trial(runner_env, tmp_path, [], set_doc=SHARED_SET)
    assert out.result["class"] == "platform_fault"
    assert "separate verifiers are refused" not in json.dumps(out.result)  # code only
    assert out.result["schema"] == results_mod.SCHEMA_ID and "artifacts" not in out.result
    plain = make_task(tmp_path / "plain", "plain-task")
    out = await _trial(runner_env, tmp_path, [], task=plain)
    assert out.result["class"] == "platform_fault"
    assert out.result["detail"][0]["message"] == "task_unsupported: refused"
    assert out.result["artifacts"] == []
    assert not runner_env.sandboxes


def test_refuse_unsupported_by_mode(tmp_path) -> None:
    task = sv_task(tmp_path / "tasks")
    assert refuse_unsupported(task, "oracle", ORACLE, SEPARATE_VERIFIER)["verifier"]
    with pytest.raises(hr.TaskRefused, match="separate verifiers are refused"):
        refuse_unsupported(task, "oracle", ORACLE, "shared")
    with pytest.raises(hr.TaskRefused, match="has a separate verifier"):
        refuse_unsupported(make_task(tmp_path / "p", "p"), "oracle", ORACLE, SEPARATE_VERIFIER)
    shared_env = make_task(
        tmp_path / "s", "s", verifier='environment_mode = "shared"\n', extra=COLLECT
    )
    with pytest.raises(hr.TaskRefused, match="has a separate verifier"):
        refuse_unsupported(shared_env, "oracle", ORACLE, SEPARATE_VERIFIER)
    steps = sv_task(tmp_path / "m")
    (steps / "task.toml").write_text((steps / "task.toml").read_text() + '[[steps]]\nname = "a"\n')
    with pytest.raises(hr.TaskRefused, match="multi-step"):
        refuse_unsupported(steps, "oracle", ORACLE, SEPARATE_VERIFIER)


@pytest.mark.parametrize(
    "grader_plan",
    [
        plans.NONE_PLAN,
        plans.make_plan([], [], [R("pypi.org")]),  # grading outside agent
        plans.hosted_plan("harbor", "agent", SEPARATE_VERIFIER, [R("pypi.org")]),
        None,
    ],
    ids=["none", "grading-only", "agent-plan", "null"],
)
async def test_another_grader_plan_is_refused_before_any_create(
    runner_env, tmp_path, grader_plan
) -> None:
    out = await _trial(runner_env, tmp_path, [R("pypi.org")], grader_plan=grader_plan)
    assert out.result["class"] == "platform_fault"
    assert out.result["detail"][0]["message"].startswith("grader_plan:")
    assert not runner_env.sandboxes


async def test_a_trial_without_its_grader_ready_is_refused_before_any_create(
    runner_env, tmp_path
) -> None:
    out = await _trial(runner_env, tmp_path, [], images={"agent": IMAGES["agent"], "grader": None})
    assert out.result["class"] == "platform_fault"
    assert "no grader image identity" in out.result["detail"][0]["message"]
    assert not runner_env.sandboxes


# ------------------------------------------------------------- the grader's forwarding


def _archive(members: list[tarfile.TarInfo], data: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for info in members:
            body = (data or {}).get(info.name)
            if body is not None:
                info.size = len(body)
                tf.addfile(info, io.BytesIO(body))
            else:
                tf.addfile(info)
    return gzip.compress(buf.getvalue(), mtime=0)


def _info(name: str, kind: bytes = tarfile.REGTYPE, mode: int = 0o644, link: str = ""):
    info = tarfile.TarInfo(name)
    info.type, info.mode, info.linkname = kind, mode, link
    return info


def test_forward_problem_passes_what_harbors_filter_keeps() -> None:
    root = _info(".", tarfile.DIRTYPE, 0o777)
    ok = _archive(
        [
            root,
            _info("./a.txt"),
            _info("./bin", tarfile.DIRTYPE, 0o755),
            _info("./bin/run", mode=0o755),
            _info("./link", tarfile.SYMTYPE, link="bin/run"),
            _info("./hard", tarfile.LNKTYPE, link="./a.txt"),
        ],
        {"./a.txt": b"x", "./bin/run": b"#!/bin/sh\n"},
    )
    assert archives.forward_problem(ok) is None
    for bad, why in (
        (_info("./s", mode=0o4755), "setuid"),
        (_info("./g", mode=0o2755), "setgid"),
        (_info("./dev", tarfile.CHRTYPE), "special"),
        (_info("./fifo", tarfile.FIFOTYPE), "special"),
        (_info("./up", tarfile.SYMTYPE, link="../../etc/passwd"), "leaves"),
        (_info("./abs", tarfile.SYMTYPE, link="/etc/passwd"), "leaves"),
        (_info("./hard", tarfile.LNKTYPE, link="../x"), "leaves"),
        (_info("../x"), "escapes"),
        (_info("/abs"), "absolute"),
    ):
        problem = archives.forward_problem(_archive([root, bad]))
        assert problem is not None and why in problem, (bad.name, problem)


async def test_an_unsafe_artifact_archive_fails_the_trial_and_reaches_no_grader(
    runner_env, tmp_path
) -> None:
    """An artifact directory holding a setuid file: Harbor's data filter would change it, so it
    is not sent; the trial fails with nothing uploaded into the grader."""
    collect = (
        "[verifier.environment]\ncpus = 1\n"
        '[[verifier.collect]]\ncommand = "cp /app/answer.txt /logs/artifacts/model.patch && '
        'chmod 4755 /logs/artifacts/model.patch"\n'
    )
    out = await _trial(runner_env, tmp_path, [], task=sv_task(tmp_path / "tasks", collect=collect))
    result = out.result
    assert result["class"] == "failed"
    assert ch.ARTIFACTS_UNBOUND in json.dumps(result["detail"])
    assert result["artifacts"] == []
    grader = _roles(runner_env)["grader"]
    assert not _outcomes(grader, "tar_put", "file_put")


async def test_one_artifact_that_cannot_be_sent_stops_every_upload(runner_env, tmp_path) -> None:
    """Every artifact download must reach the grader (J16), so an artifact directory Harbor's
    data filter would change fails the trial before the grader's first upload, the convention
    directory's included."""
    collect = (
        "[verifier.environment]\ncpus = 1\n"
        '[[verifier.collect]]\ncommand = "mkdir -p /app/out && cp /app/answer.txt /app/out/ && '
        'chmod 2755 /app/out/answer.txt && cp /app/answer.txt /logs/artifacts/model.patch"\n'
    )
    task = sv_task(tmp_path / "tasks", collect=collect, top='artifacts = ["/app/out"]\n')
    out = await _trial(runner_env, tmp_path, [], task=task)
    result = out.result
    assert result["class"] == "failed" and result["artifacts"] == []
    assert "/app/out" in json.dumps(result["detail"])
    assert not _outcomes(_roles(runner_env)["grader"], "tar_put", "file_put")


async def test_an_artifact_over_one_upload_fails_the_trial(
    runner_env, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(ch, "UPLOAD_BODY_MAX_BYTES", 16)
    out = await _trial(runner_env, tmp_path, [])
    result = out.result
    assert result["class"] == "failed" and "payload_too_large" in json.dumps(result["detail"])
    assert result["artifacts"] == []
    assert not _outcomes(_roles(runner_env)["grader"], "tar_put", "file_put")


async def test_a_failed_upload_into_the_grader_fails_the_trial(runner_env, tmp_path) -> None:
    """The grader's artifact upload fails (sandboxd's outcome is a failure, here the API's
    answer): Harbor's upload raises, so the grader never grades and the trial fails."""
    hook = runner_env.on_sandbox

    def failing_upload(sbx) -> None:
        hook(sbx)
        if sbx.create_body.get("build_ref") == GRADER_SHA:
            runner_env.faults.status_once[("PUT", "/v1/sandboxes/{id}/tar")] = [
                (500, "transcript_unavailable", False, {})
            ]

    runner_env.on_sandbox = failing_upload
    out = await _trial(runner_env, tmp_path, [])
    assert out.result["class"] == "failed"
    assert out.result["artifacts"] == []


def test_the_grader_takes_only_the_agents_downloads(chutes_env, tmp_path) -> None:
    """Unit: the grader's environment refuses bytes no artifact download carries, skips a path
    inside a directory it already sent, and creates an empty directory nothing was downloaded
    into (``_forward``)."""
    import asyncio

    agent = ch.ChutesEnvironment.__new__(ch.ChutesEnvironment)
    agent._collected = {
        "/out": {"op": "tar_get", "data": b"", "seq": 9, "sha256": "0" * 64, "bytes": 0}
    }
    agent._stat_modes = {}
    grader = ch.ChutesEnvironment.__new__(ch.ChutesEnvironment)
    grader._verifier_of = agent
    grader._forwarded = [("/out", "tar_get")]
    grader.sandbox_id = "g"
    grader._deleted = False
    grader._failure = None
    grader._attach = None
    grader._run = None
    grader._candidate_started = False
    grader._calls = []
    made: list[str] = []

    async def make_dir(path: str):
        made.append(path)
        return type("R", (), {"return_code": 0})()

    grader._make_dir = make_dir
    full = tmp_path / "full"
    full.mkdir()
    (full / "x").write_text("x")
    empty = tmp_path / "empty"
    empty.mkdir()
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(
            grader._forward("/out/sub/file", directory=False, source=full / "x")
        )
        loop.run_until_complete(grader._forward("/elsewhere", directory=True, source=empty))
        assert made == ["/elsewhere"]
        with pytest.raises(ch.ChutesSandboxError) as info:
            loop.run_until_complete(grader._forward("/elsewhere", directory=True, source=full))
        assert info.value.error_code == ch.ARTIFACTS_UNBOUND
        with pytest.raises(ch.ChutesSandboxError):
            loop.run_until_complete(grader._forward("/tests", directory=True, source=full))
    finally:
        loop.close()


# --------------------------------------------------------------- the network rewrite


def test_the_rewrite_gives_the_verifier_phase_the_graders_network() -> None:
    toml = (
        'schema_version = "1.4"\n[verifier]\nnetwork_mode = "public"\n'
        'environment_mode = "separate"\n[verifier.environment]\ncpus = 1\n'
        'network_mode = "public"\n[[verifier.collect]]\ncommand = "true"\n[agent]\n'
        "timeout_sec = 1.0\n[environment]\ncpus = 1\n"
    )
    import tomllib

    out = tomllib.loads(rewrite_network(toml, [R("pypi.org")], separate_verifier=True))
    assert out["verifier"]["network_mode"] == "allowlist"
    assert out["verifier"]["allowed_hosts"] == ["pypi.org"]
    assert out["verifier"]["environment"]["network_mode"] == "no-network"
    assert out["verifier"]["collect"] == [{"command": "true"}]
    assert out["environment"]["network_mode"] == "no-network"
    assert out["agent"]["network_mode"] == "allowlist"
    empty = tomllib.loads(rewrite_network(toml, [], separate_verifier=True))
    assert empty["verifier"]["network_mode"] == "no-network"
    star = tomllib.loads(rewrite_network(toml, [R("*", (80, 443))], separate_verifier=True))
    assert star["verifier"]["network_mode"] == "public"
    # Other modes keep the verifier offline.
    shared = tomllib.loads(rewrite_network(toml, [R("pypi.org")]))
    assert shared["verifier"]["network_mode"] == "no-network"
    assert shared["verifier"]["environment"]["network_mode"] == "public"


def test_the_grader_environment_takes_the_grader_plan_and_role(chutes_env, tmp_path) -> None:
    """``separate_verifier_kwargs``: the grader_ready identity, the spec's grader plan and a
    lifetime for the grader's own start, uploads and tests."""
    task = sv_task(tmp_path / "tasks")
    spec = _spec(task, tmp_path, [R("pypi.org")])
    kw = hr.separate_verifier_kwargs(spec, 600.0, 4200.0)
    assert kw["verifier_build_ref"] == GRADER_SHA and "verifier_image" not in kw
    assert kw["verifier_egress_plan"] == spec.grader_plan
    assert kw["verifier_lifetime_seconds"] == 1200 + 4200 + 900
    imported = _spec(
        task, tmp_path, [], images={**IMAGES, "grader": ("image", "sandbox/x@sha256:" + "1" * 64)}
    )
    kw = hr.separate_verifier_kwargs(imported, 600.0, 600.0)
    assert kw["verifier_image"].startswith("sandbox/x@") and "verifier_build_ref" not in kw


def test_the_result_is_v2_for_the_mode_only() -> None:
    claim = results_mod.Claim("failed", None, {}, [])
    common = dict(
        run_id="r",
        trial_id="t",
        task_id="x",
        set_id="s",
        attempt=1,
        harness={"name": "harbor", "version": "0.25.0"},
        sandboxes=[],
        claim=claim,
        binding=None,
        parser=None,
        patch=None,
        model_calls=results_mod.model_calls_aggregate("none", "", []),
        started_at="2026-12-03T00:00:00.000000Z",
        ended_at="2026-12-03T00:00:01.000000Z",
    )
    v2 = results_mod.build_result(grading=dict(SV_SET["grading"]), artifacts=None, **common)
    assert v2["schema"] == results_mod.SCHEMA_V2_ID and v2["artifacts"] == []
    v1 = results_mod.build_result(grading=dict(SHARED_SET["grading"]), **common)
    assert v1["schema"] == results_mod.SCHEMA_ID and "artifacts" not in v1
    listed = copy.deepcopy(v2)
    listed["artifacts"] = [
        {
            "path": "/logs/artifacts",
            "agent_download_seq": 1,
            "grader_upload_seq": 2,
            "sha256": hashlib.sha256(b"").hexdigest(),
            "bytes": 0,
        }
    ]
    results_mod.validate_result(listed)


# ------------------------------------------------------------------------- artifact edge cases

ALWAYS_ONE = "#!/bin/bash\nmkdir -p /logs/verifier\necho 1 > /logs/verifier/reward.txt\n"


def _execs(stack, sandbox_id: str) -> list[list[str]]:
    return [
        json.loads(r["body"])["argv"]
        for r in stack.calls("POST", "/v1/sandboxes/{id}/exec")
        if r["path"] == f"/v1/sandboxes/{sandbox_id}/exec"
    ]


async def test_the_agent_removing_its_artifacts_is_never_scored(runner_env, tmp_path) -> None:
    """The agent removes /logs/artifacts (its collect hook here); the grader's tests pass on
    nothing. No artifact reached the grader, so the trial is failed (artifacts_unbound named),
    lists no transfer and carries no verdict, and its records still bind (J16 passes an unscored
    trial)."""
    _grader_holds_tests(runner_env, ALWAYS_ONE)
    collect = '[verifier.environment]\ncpus = 1\n[[verifier.collect]]\ncommand = "rm -rf /logs/artifacts"\n'
    out = await _trial(runner_env, tmp_path, [], task=sv_task(tmp_path / "tasks", collect=collect))
    result = out.result
    assert result["class"] == "failed" and result["reward_micros"] is None
    # Unscored (a verdict makes a claim scored): the grader's reward did not grade
    # the agent's artifacts.
    assert result["artifacts"] == [] and result["verdict"] is None
    assert any(
        d["code"] == "harness_error" and "artifacts_unbound" in (d["message"] or "")
        for d in result["detail"]
    )
    roles = _roles(runner_env)
    bound = ss.artifact_binding(module_records(roles["agent"]), module_records(roles["grader"]))
    assert bound["result"] == "pass" and bound["transfers"] == []


async def test_a_failed_artifacts_download_is_never_scored(runner_env, tmp_path) -> None:
    """The convention directory's GET /tar fails (the agent logs' passes first): the grader
    gets an empty directory and no bytes, and the trial is failed with no transfer."""
    _grader_holds_tests(runner_env, ALWAYS_ONE)
    runner_env.faults.sequence[("GET", "/v1/sandboxes/{id}/tar")] = ["pass", "404:file_not_found"]
    out = await _trial(runner_env, tmp_path, [])
    result = out.result
    assert result["class"] == "failed" and result["artifacts"] == []
    assert result["verdict"] is None
    assert "artifacts_unbound: no artifact reached the grader" in json.dumps(result["detail"])
    assert not _outcomes(_roles(runner_env)["grader"], "tar_put", "file_put")


def test_unsent_artifacts_names_the_first_one_missing() -> None:
    from types import SimpleNamespace

    kept = {"sha256": "a" * 64, "bytes": 3}
    env = SimpleNamespace(_collected={"/logs/artifacts": kept, "/app/out": {**kept, "bytes": 4}})
    sent = {"path": "/logs/artifacts", "sha256": "a" * 64, "bytes": 3}
    assert "/app/out did not reach the grader" in hr.unsent_artifacts(env, [sent])
    assert "no artifact reached the grader" in hr.unsent_artifacts(env, [])
    both = [sent, {"path": "/app/out", "sha256": "a" * 64, "bytes": 4}]
    assert hr.unsent_artifacts(env, both) is None


def test_upload_caps_problem_applies_sandboxds_caps(monkeypatch) -> None:
    files = {f"./f{i}": b"x" * 1024 for i in range(3)}
    data = _archive([_info(".", tarfile.DIRTYPE, 0o755), *(_info(n) for n in files)], files)
    assert archives.upload_caps_problem(data) is None
    monkeypatch.setattr(archives, "UPLOAD_MAX_MEMBERS", 3)
    assert "more than 3 members" in archives.upload_caps_problem(data)
    monkeypatch.setattr(archives, "UPLOAD_MAX_MEMBERS", 65_536)
    monkeypatch.setattr(archives, "UPLOAD_EXPANDED_MAX_BYTES", 2048)
    assert "expanded" in archives.upload_caps_problem(data)


async def test_an_archive_over_sandboxds_upload_caps_fails_before_any_upload(
    runner_env, tmp_path, monkeypatch
) -> None:
    """An artifact archive within 30 MiB but over sandboxd's per-upload caps (here lowered)
    fails the trial before the grader's first upload, with the adapter's reason."""
    monkeypatch.setattr(archives, "UPLOAD_EXPANDED_MAX_BYTES", 1024)
    collect = (
        "[verifier.environment]\ncpus = 1\n"
        '[[verifier.collect]]\ncommand = "head -c 8192 /dev/zero > /logs/artifacts/model.patch"\n'
    )
    out = await _trial(runner_env, tmp_path, [], task=sv_task(tmp_path / "tasks", collect=collect))
    result = out.result
    assert result["class"] == "failed" and result["artifacts"] == []
    assert "payload_too_large" in json.dumps(result["detail"])
    assert not _outcomes(_roles(runner_env)["grader"], "tar_put", "file_put")


async def test_a_task_without_bundled_tests_is_refused_before_any_create(
    runner_env, tmp_path
) -> None:
    """A hosted grader runs from its own verifier image only, so a separate-verifier task
    whose tests are not in one (no tests/Dockerfile, no [verifier.environment] docker_image) is
    refused before the agent sandbox exists."""
    task = sv_task(tmp_path / "tasks")
    (task / "tests/Dockerfile").unlink()
    out = await _trial(runner_env, tmp_path, [], task=task)
    assert out.result["class"] == "platform_fault" and not runner_env.sandboxes
    with pytest.raises(hr.TaskRefused, match="its own verifier image"):
        refuse_unsupported(task, "oracle", ORACLE, SEPARATE_VERIFIER)
    imaged = sv_task(tmp_path / "imaged")
    (imaged / "tests/Dockerfile").unlink()
    toml = (imaged / "task.toml").read_text()
    (imaged / "task.toml").write_text(
        toml.replace("[verifier.environment]\n", '[verifier.environment]\ndocker_image = "v:1"\n')
    )
    assert refuse_unsupported(imaged, "oracle", ORACLE, SEPARATE_VERIFIER)


async def test_an_artifact_declared_inside_another_is_covered(runner_env, tmp_path) -> None:
    """``artifacts = ["/app/out", "/app"]``: Harbor downloads /app/out and skips /app (it
    overlaps), then empties /app in the grader before its upload of /app's copy, which holds only
    /app/out: the grader gets /app/out's archive again (the same bytes), so it holds what Harbor's
    copy holds, and every upload still carries an artifact download (J16)."""
    _grader_holds_tests(
        runner_env,
        "#!/bin/bash\nmkdir -p /logs/verifier\n"
        '[[ "$(cat /app/out/answer.txt)" == "42" ]] && echo 1 > /logs/verifier/reward.txt'
        " || echo 0 > /logs/verifier/reward.txt\n",
    )
    collect = (
        "[verifier.environment]\ncpus = 1\n"
        '[[verifier.collect]]\ncommand = "mkdir -p /app/out && mv /app/answer.txt /app/out/"\n'
    )
    top = 'artifacts = ["/app/out", "/app"]\n'
    out = await _trial(
        runner_env, tmp_path, [], task=sv_task(tmp_path / "t", collect=collect, top=top)
    )
    result = out.result
    assert result["class"] == "completed" and result["reward_micros"] == 1_000_000, result["detail"]
    assert [a["path"] for a in result["artifacts"]] == ["/logs/artifacts", "/app/out", "/app/out"]
    roles = _roles(runner_env)
    agent_records, grader_records = module_records(roles["agent"]), module_records(roles["grader"])
    bound = ss.artifact_binding(agent_records, grader_records)
    assert bound["result"] == "pass" and bound["transfers"] == result["artifacts"]
    assert strict_binding(agent_records, grader_records) == []


async def test_only_separate_verifier_trials_probe_paths_by_stat(runner_env, tmp_path) -> None:
    """A separate verifier's agent sandbox is probed by GET /stat (no test -d exec); a
    shared trial keeps Harbor's own check."""
    await _trial(runner_env, tmp_path, [])
    agent = _roles(runner_env)["agent"]
    assert not [argv for argv in _execs(runner_env, agent.id) if "test -d" in " ".join(argv)]
    shared = make_task(tmp_path / "shared", "shared-task")
    out = await _trial(
        runner_env, tmp_path, [], task=shared, set_doc=SHARED_SET, trial_id="trial-0002"
    )
    assert out.result["class"] == "completed", out.result["detail"]
    (sbx,) = [s for s in runner_env.sandboxes.values() if s.owner.get("trial_id") == "trial-0002"]
    assert [argv for argv in _execs(runner_env, sbx.id) if "test -d" in " ".join(argv)]


async def test_the_binding_refuses_tampered_records(runner_env, tmp_path) -> None:
    """The honest trial's records bind; the same records with another archive digest in the
    grader, or a put into the agent TD after its last exec, do not (the shared module's J16
    binding); without the grader's upload a completed claim would not (the scored-claim reading)."""
    out = await _trial(runner_env, tmp_path, [])
    assert out.result["class"] == "completed"
    roles = _roles(runner_env)
    agent, grader = module_records(roles["agent"]), module_records(roles["grader"])
    assert ss.artifact_binding(agent, grader)["result"] == "pass"
    swapped = copy.deepcopy(grader)
    for record in swapped:
        if record["op"] == "tar_put" and record["stage"] == "outcome":
            record["data"]["archive"]["sha256"] = "f" * 64
    assert ss.artifact_binding(agent, swapped)["result"] == "fail"
    late = copy.deepcopy(agent)
    seq = late[-1]["seq"] + 1
    late += [
        {
            "op": "tar_put",
            "stage": "accept",
            "seq": seq,
            "request_id": f"op:{seq}",
            "caller_kind": "runner",
            "data": {"path": "/logs/artifacts"},
        },
        {
            "op": "tar_put",
            "stage": "outcome",
            "seq": seq + 1,
            "request_id": f"op:{seq}",
            "caller_kind": "runner",
            "data": {
                "status": "completed",
                "path": "/logs/artifacts",
                "archive": {"sha256": "f" * 64, "bytes": 1},
            },
        },
    ]
    assert ss.artifact_binding(late, grader)["result"] == "fail"
    assert strict_binding(late, grader) == ["an upload into the agent TD over an artifact path"]
    dropped = [r for r in grader if r["op"] != "tar_put"]
    assert strict_binding(agent, dropped)


# ------------------------------------------------------------------------- agent-side failures


async def test_an_agent_side_failure_leaves_the_claim_unscored(runner_env, tmp_path, monkeypatch):
    """A collection download the agent sandbox completed but the adapter did
    not keep (here a declared file over the per-file cap, lowered) records the agent sandbox's
    failure; the grader's barrier fails on it after the tests ran. The claim is failed and
    carries no verdict (unscored), so the binding holds although that download never reached the
    grader."""
    monkeypatch.setattr(ch, "MAX_DOWNLOAD_FILE", 2)
    task = sv_task(tmp_path / "tasks", top='artifacts = ["/app/answer.txt"]\n')
    out = await _trial(runner_env, tmp_path, [], task=task)
    result = out.result
    assert result["class"] == "failed" and result["verdict"] is None
    assert [a["path"] for a in result["artifacts"]] == ["/logs/artifacts"]
    roles = _roles(runner_env)
    agent_records, grader_records = module_records(roles["agent"]), module_records(roles["grader"])
    bound = ss.artifact_binding(agent_records, grader_records)
    assert bound["result"] == "pass" and bound["transfers"] == result["artifacts"]
    # A scored claim would not bind: the answer's completed download never reached the grader.
    assert "artifact download /app/answer.txt not delivered" in strict_binding(
        agent_records, grader_records
    )
