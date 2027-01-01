"""Harbor 0.25 parity: separate verifiers on a clean grader sandbox,
multi-step tasks, per-phase egress (Harbor's inference-host allowlisting included) and the
evidence plugin, with the pinned Harbor's own ``Trial`` and ``Job`` against the fake API."""

from __future__ import annotations

import contextlib
import io
import json
import tarfile
from pathlib import Path

import pytest
from harbor.agents.base import BaseAgent
from harbor.models.trial.config import (
    AgentConfig,
    EnvironmentConfig,
    TaskConfig,
    TrialConfig,
    VerifierConfig,
)
from harbor.trial.trial import Trial

import chutes_sandboxes.harbor as ch
from chutes_sandboxes import plans as plans_mod
from chutes_sandboxes.errors import (
    UNSET,
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesSandboxError,
    ChutesScoredFailure,
)
from chutes_sandboxes.plans import PUBLIC_RULE
from tests.fakes.harbor_tasks import make_multi_step_task, make_task

pytestmark = pytest.mark.anyio
IMPORT = "chutes_sandboxes.harbor:ChutesEnvironment"
STEP_AGENT = "tests.harbor_pinned.test_harbor_separate:StepAgent"
OVERTIME_AGENT = "tests.harbor_pinned.test_harbor_separate:OvertimeAgent"
RULE = lambda h: {"host": h, "ports": [80, 443]}  # noqa: E731
SEPARATE = 'environment_mode = "separate"\n'
ANSWER = 'artifacts = ["/app/answer.txt"]\n'
# What a create names for python:3.12-slim, which the fake account holds.
PYTHON = "sandbox/library/python@sha256:" + "1" * 64
VERIFIER_IMAGE = "sandbox/library/verifier:1"
TB2 = "terminal-bench-2"


def _config(task: Path, tmp_path: Path, *, kwargs=None, agent=None, **extra) -> TrialConfig:
    return TrialConfig(
        task=TaskConfig(path=task),
        trials_dir=tmp_path / "trials",
        agent=agent or AgentConfig(name="oracle"),
        environment=EnvironmentConfig(import_path=IMPORT, kwargs=kwargs or {}),
        verifier=VerifierConfig(),
        **extra,
    )


@pytest.fixture(autouse=True)
def _no_plugin_state():
    yield
    ch._EVIDENCE.clear()
    ch._EVIDENCE_PLUGINS = 0


async def _run(task: Path, tmp_path: Path, **kw):
    """One trial; returns it, its result and its environments in start order (agent first)."""
    trial = await Trial.create(_config(task, tmp_path, **kw))
    envs = _watched(trial)
    result = await trial.run()
    return trial, result, envs


def _watched(trial) -> list:
    """The trial's environments as ChutesEvidencePlugin keeps them (in start order)."""
    from harbor.trial.hooks import TrialEvent

    ch._EVIDENCE_PLUGINS += 1

    async def done(event) -> None:
        ch._EVIDENCE.pop(str(event.trial_id), None)
        ch._EVIDENCE_PLUGINS -= 1

    trial.add_hook(TrialEvent.END, done)
    return ch._EVIDENCE.setdefault(str(trial._id), [])


def _by_role(stack) -> dict[str, list]:
    roles: dict[str, list] = {}
    for sbx in stack.sandboxes.values():
        roles.setdefault(sbx.image["reference"], []).append(sbx)
    return roles


def _ops(sbx, op: str) -> list[dict]:
    return [r for r in sbx.records if r["op"] == op and r["stage"] == "outcome"]


def _advances(sbx) -> list[str]:
    return [r["to"] for r in _ops(sbx, "egress_advance")]


def _creates(stack) -> list[dict]:
    return [json.loads(r["body"]) for r in stack.calls("POST", "/v1/sandboxes")]


def _order(stack) -> list[tuple[str, str]]:
    """(method, sandbox id or "create") of every create and delete, in request order."""
    out = []
    for r in stack.requests:
        if r["method"] == "POST" and r["path"] == "/v1/sandboxes":
            out.append(("POST", "create"))
        elif r["method"] == "DELETE":
            out.append(("DELETE", r["path"].rsplit("/", 1)[1]))
    return out


# ------------------------------------------------- separate verifier on the agent's definition


async def test_a_separate_verifier_grades_in_a_new_sandbox_the_tests_never_enter_the_agent(
    chutes_env, tmp_path
) -> None:
    """Harbor 0.25's separate verifier on the agent's own definition: the agent sandbox is
    deleted before a second, fresh sandbox (the same image) is created; only the declared
    artifact and the tests cross into it; the reward is bound to the grader's file_get and both
    sandboxes' transcripts are final before Harbor parses it."""
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    trial, result, envs = await _run(task, tmp_path)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert result.verifier_environment_mode.value == "separate"
    agent_env, verifier_env = envs
    agent = chutes_env.sandboxes[agent_env.sandbox_id]
    grader = chutes_env.sandboxes[verifier_env.sandbox_id]
    assert agent.id != grader.id and len(chutes_env.sandboxes) == 2
    assert agent_env.evidence_role == "agent" and verifier_env.evidence_role == "verifier"
    # The agent sandbox is deleted before the grader is created; nothing reaches it under /tests.
    assert _order(chutes_env) == [
        ("POST", "create"),
        ("DELETE", agent.id),
        ("POST", "create"),
        ("DELETE", grader.id),
    ]
    agent_puts = _ops(agent, "tar_put") + _ops(agent, "file_put")
    assert not [r for r in agent_puts if r["path"].startswith("/tests")]
    assert not (agent.root / "tests/test.sh").exists()
    # The grader receives the artifact and the tests, and grades.
    grader_puts = [r["path"] for r in _ops(grader, "tar_put")]
    assert "/tests" in grader_puts and "/app" in grader_puts
    assert (grader.root / "app/answer.txt").read_bytes() == b"42\n"
    binding = verifier_env.reward_binding
    assert binding["sandbox_id"] == grader.id and binding["path"] == "/logs/verifier/reward.txt"
    assert binding["seq"] in [r["seq"] for r in _ops(grader, "file_get")]
    assert agent_env.reward_binding is None
    # Both sandboxes' final views were read at the grader's barrier.
    assert verifier_env.final_views[agent.id]["transcript"]["state"] == "complete"
    assert verifier_env.final_views[grader.id]["transcript"]["state"] == "complete"
    # Same image (the agent's definition), no run binding (direct use).
    first, second = _creates(chutes_env)
    assert first["image"] == second["image"] == PYTHON
    assert "run" not in second


@pytest.mark.parametrize(
    ("kind", "target"),
    [("dir", "/tests"), ("file", "/tests/test.sh"), ("dir", "/app/../tests/x")],
    ids=["dir", "file", "dotdot"],
)
async def test_the_agent_sandbox_refuses_an_upload_into_tests(
    chutes_env, tmp_path, kind, target
) -> None:
    """Defence in depth: under a separate verifier, an upload into /tests in the agent sandbox
    is refused before any request and recorded as the sandbox's failure."""
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    trial = await Trial.create(_config(task, tmp_path))
    env = trial.agent_environment
    await env.start(force_build=False)
    source = tmp_path / "t"
    source.mkdir()
    (source / "test.sh").write_text("echo 1\n")
    before = len(chutes_env.requests)
    with pytest.raises(ChutesSandboxError) as info:
        if kind == "dir":
            await env.upload_dir(source, target)
        else:
            await env.upload_file(source / "test.sh", target)
    assert info.value.error_code == "task_unsupported"
    assert len(chutes_env.requests) == before
    with pytest.raises(ChutesSandboxError) as stopped:
        await env.stop(delete=True)
    assert stopped.value.error_code == "task_unsupported"


async def test_a_shared_verifier_still_uploads_its_tests_into_the_agent_sandbox(
    chutes_env, tmp_path
) -> None:
    """The guard is for separate verifiers only: a shared verifier grades in the agent sandbox."""
    trial, result, envs = await _run(make_task(tmp_path / "tasks"), tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    (sbx,) = chutes_env.sandboxes.values()
    assert "/tests" in [r["path"] for r in _ops(sbx, "tar_put")]
    assert len(envs) == 1 and envs[0].evidence_role == "agent"


# ------------------------------------------------------- a separate verifier's own image


def _bundle_tests(stack, image: str) -> None:
    """The verifier image holds its tests (Harbor's bundled tests: no upload)."""

    def hook(sbx) -> None:
        if sbx.image["reference"] == image:
            target = sbx.root / "tests/test.sh"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                "#!/bin/bash\nmkdir -p /logs/verifier\n"
                '[[ "$(cat /app/answer.txt)" == "42" ]] && echo 1 > /logs/verifier/reward.txt'
                " || echo 0 > /logs/verifier/reward.txt\n"
            )
            target.chmod(0o755)

    stack.on_sandbox = hook


@pytest.mark.parametrize(
    ("kwargs", "image"),
    [
        ({}, VERIFIER_IMAGE),
        ({"image": "python:3.12-slim"}, VERIFIER_IMAGE),
        (
            {"verifier_image": "sandbox/library/other-verifier:2"},
            "sandbox/library/other-verifier:2",
        ),
    ],
    ids=["task-image", "agent-image-kwarg", "verifier-image-kwarg"],
)
async def test_a_verifier_with_its_own_image_starts_from_that_image(
    chutes_env, tmp_path, kwargs, image
) -> None:
    """``[verifier.environment] docker_image`` (Harbor: tests bundled in the image): the grader
    starts from the verifier's image (or ``verifier_image``), never the agent's identity, and
    nothing is uploaded under /tests anywhere."""
    _bundle_tests(chutes_env, image)
    task = make_task(
        tmp_path / "tasks",
        verifier=SEPARATE,
        extra=f'[verifier.environment]\ndocker_image = "{VERIFIER_IMAGE}"\n',
        top=ANSWER,
    )
    _, result, envs = await _run(task, tmp_path, kwargs=kwargs)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    agent_body, grader_body = _creates(chutes_env)
    assert agent_body["image"] == PYTHON and grader_body["image"] == image
    for sbx in chutes_env.sandboxes.values():
        assert "/tests" not in [r["path"] for r in _ops(sbx, "tar_put")]


async def test_a_verifier_build_ref_names_the_graders_record(chutes_env, tmp_path) -> None:
    _bundle_tests(chutes_env, "x")
    task = make_task(
        tmp_path / "tasks",
        verifier=SEPARATE,
        extra=f'[verifier.environment]\ndocker_image = "{VERIFIER_IMAGE}"\n',
        top=ANSWER,
    )
    sha = "a" * 64
    await _run(task, tmp_path, kwargs={"verifier_build_ref": sha})
    agent_body, grader_body = _creates(chutes_env)
    assert grader_body["build_ref"] == sha and "image" not in grader_body
    assert agent_body["image"] == PYTHON


@pytest.mark.parametrize("tests", ["tests", "steps/two/tests"])
async def test_a_verifier_image_that_needs_a_build_is_refused_before_the_agent_runs(
    chutes_env, tmp_path, tests
) -> None:
    """The verifier's own Dockerfile, as ``harbor init`` makes it, or a step's: without a prebuilt
    image the trial ends before any sandbox and says what to do."""
    make = make_multi_step_task if "steps" in tests else make_task
    task = make(tmp_path / "tasks", verifier=SEPARATE)
    (task / tests / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /tests/\n")
    _, result, _ = await _run(task, tmp_path)
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesRequestError"
    assert result.exception_info.exception_message == (
        "image_build_required: this task's verifier has an image of its own (tests/Dockerfile), "
        "which a sandbox does not build. Build it, upload it with chutes-sandboxes images upload, "
        "and name it with --ek verifier_image=<reference>"
    )
    assert not chutes_env.requests


@pytest.mark.parametrize("named", ["", "docker_image", "verifier_image"])
async def test_a_verifiers_compose_file_is_refused_before_the_agent_runs(
    chutes_env, tmp_path, named
) -> None:
    """A named image does not take its place."""
    extra = f'[verifier.environment]\ndocker_image = "{VERIFIER_IMAGE}"\n'
    task = make_task(
        tmp_path / "tasks", verifier=SEPARATE, extra=extra if named == "docker_image" else ""
    )
    (task / "tests/docker-compose.yaml").write_text("services:\n  main:\n    image: x\n")
    kwargs = {named: VERIFIER_IMAGE} if named == "verifier_image" else {}
    _, result, _ = await _run(task, tmp_path, kwargs=kwargs)
    assert result.exception_info.exception_message == "task_unsupported: compose tasks are refused"
    assert not chutes_env.requests


@pytest.mark.parametrize("option", [False, True], ids=["task", "option"])
async def test_a_verifiers_image_is_imported_before_the_agent_runs(
    chutes_env, tmp_path, monkeypatch, option
) -> None:
    """Both steps' graders start from the one reference."""
    monkeypatch.setattr("chutes_sandboxes.first_use.IMAGE_POLL_SECONDS", 0.05)

    def hook(sbx) -> None:
        if "org/verifier" in sbx.image["reference"]:
            test = sbx.root / "tests/test.sh"
            test.parent.mkdir(exist_ok=True)
            test.write_text("#!/bin/bash\necho 1 > /logs/verifier/reward.txt\n")
            test.chmod(0o755)

    chutes_env.on_sandbox = hook
    named = "quay.io/org/unused:1" if option else "ghcr.io/org/verifier:1"
    image = f'[verifier.environment]\ndocker_image = "{named}"\n'
    task = make_multi_step_task(tmp_path / "tasks", verifier=SEPARATE + image)
    kwargs = {"verifier_image": "ghcr.io/org/verifier:1"} if option else {}
    _, result, _ = await _run(task, tmp_path, kwargs=kwargs)
    assert result.verifier_result.rewards == {"reward": 1.0}
    (imported,) = chutes_env.calls("POST", "/v1/images")
    assert json.loads(imported["body"]) == {"source_reference": "ghcr.io/org/verifier:1"}
    first = next(i for i, r in enumerate(chutes_env.requests) if r["path"] == "/v1/sandboxes")
    assert all("/v1/images" not in r["path"] for r in chutes_env.requests[first:])
    agent, one, two = [body["image"] for body in _creates(chutes_env)]
    assert agent == PYTHON and one == two and "ghcr.io/org/verifier@sha256:" in one


@pytest.mark.parametrize("image", ["quay.io/org/verifier:1", "ghcr.io/org/private:1"])
async def test_a_verifiers_image_that_cannot_be_used_costs_no_agent_run(
    chutes_env, tmp_path, monkeypatch, image
) -> None:
    monkeypatch.setattr("chutes_sandboxes.first_use.IMAGE_POLL_SECONDS", 0.05)
    chutes_env.image_failures["ghcr.io/org/private:1"] = ("reference_not_found", "(401)")
    task = make_task(
        tmp_path / "tasks",
        verifier=SEPARATE,
        extra=f'[verifier.environment]\ndocker_image = "{image}"\n',
        top=ANSWER,
    )
    _, result, _ = await _run(task, tmp_path)
    assert result.exception_info.exception_type == "ChutesRequestError"
    assert image in result.exception_info.exception_message
    assert not _creates(chutes_env)


@pytest.mark.parametrize(
    "kwargs",
    [{}, {"image": "python:3.12-slim"}, {"build_ref": "a" * 64}, {"catalog_set": TB2}],
    ids=["task", "image", "build-ref", "catalog"],
)
async def test_a_grader_on_the_agents_definition_starts_from_what_the_agents_create_named(
    chutes_env, tmp_path, kwargs
) -> None:
    """Nothing is looked up again, so a failed read after the agent ran takes no reward."""

    def hook(sbx) -> None:
        for route in ("/v1/images", "/v1/sets"):
            chutes_env.faults.status_once[("GET", route)] = [(500, "internal", False, {})] * 9

    chutes_env.on_sandbox = hook
    task = make_task(tmp_path / "tasks", "regex-log", verifier=SEPARATE, top=ANSWER)
    _, result, _ = await _run(task, tmp_path, kwargs=kwargs)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    agent, grader = [
        {key: body.get(key) for key in ("image", "build_ref")} for body in _creates(chutes_env)
    ]
    assert agent == grader and any(agent.values())


async def test_a_named_verifier_image_takes_the_place_of_the_build(chutes_env, tmp_path) -> None:
    _bundle_tests(chutes_env, VERIFIER_IMAGE)
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    (task / "tests/Dockerfile").write_text("FROM python:3.12-slim\n")
    _, result, _ = await _run(task, tmp_path, kwargs={"verifier_image": VERIFIER_IMAGE})
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert _creates(chutes_env)[1]["image"] == VERIFIER_IMAGE


async def test_a_verifier_image_is_not_needed_without_verification(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    (task / "tests/Dockerfile").write_text("FROM python:3.12-slim\n")
    config = _config(task, tmp_path).model_copy(update={"verifier": VerifierConfig(disable=True)})
    trial = await Trial.create(config)
    envs = _watched(trial)
    result = await trial.run()
    assert result.exception_info is None, result.exception_info
    assert len(_creates(chutes_env)) == 1
    assert ch.trial_evidence("t", envs)["grading_placement"] == "not_graded"


def test_verifier_build_ref_with_verifier_image_is_refused(chutes_env, tmp_path) -> None:
    with pytest.raises(ChutesRequestError, match="verifier_build_ref or verifier_image"):
        _config_env(tmp_path, verifier_build_ref="a" * 64, verifier_image="sandbox/x:1")


def _config_env(tmp_path, **kwargs):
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
        **kwargs,
    )


# ---------------------------------------------------------- the barrier covers the agent


async def test_a_failed_agent_sandbox_starts_no_grader(chutes_env, tmp_path) -> None:
    """The agent's command ran past its timeout, which the adapter recorded as the sandbox's
    failure. Harbor grades from 0.26 on after any error of the agent, and the barrier would
    withhold that reward."""
    agent = AgentConfig(import_path=OVERTIME_AGENT)
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    _, result, envs = await _run(task, tmp_path, agent=agent)
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesScoredFailure"
    assert "timed_out" in result.exception_info.exception_message
    assert len(_creates(chutes_env)) == 1
    document = ch.trial_evidence("t", envs)
    assert document["grading_placement"] == "not_graded"
    assert document["grading_label"] == "Not graded"


async def test_an_agent_sandbox_whose_delete_failed_starts_no_grader(chutes_env, tmp_path) -> None:
    """Harbor records the agent environment's stop failure and still starts the separate
    verifier."""
    chutes_env.faults.status_once[("DELETE", "/v1/sandboxes/{id}")] = [
        (403, "forbidden", False, {})
    ]
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    _, result, envs = await _run(task, tmp_path)
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesScoredFailure"
    assert len(envs) == 1 and len(_creates(chutes_env)) == 1


async def test_an_agent_transcript_that_ends_incomplete_withholds_the_reward(
    chutes_env, tmp_path
) -> None:
    """The agent sandbox's transcript ends ``incomplete`` after Harbor stopped it: the grader's
    barrier, which waits for the agent's final transcript, gives no reward."""
    agent_ids: list[str] = []
    chutes_env.on_sandbox = lambda sbx: agent_ids.append(sbx.id)
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    trial = await Trial.create(_config(task, tmp_path))
    envs = _watched(trial)
    real_stop = trial._stop_agent_environment

    async def stop_then_break() -> None:
        await real_stop()
        chutes_env.sandboxes[agent_ids[0]].transcript_state = "incomplete"

    trial._stop_agent_environment = stop_then_break
    result = await trial.run()
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "DownloadVerifierDirError"
    assert envs[1].final_views[agent_ids[0]]["transcript"]["state"] == "incomplete"


async def test_a_grader_that_cannot_be_created_after_the_candidate_ran_is_scored(
    chutes_env, tmp_path
) -> None:
    """The agent's candidate has run and its sandbox is deleted, then the
    separate verifier's create is refused 503 ``edge_api_not_open`` (a known no-resource
    answer). The trial fails with ``ChutesScoredFailure``, never the pre-start
    ``ChutesPlatformFault`` that section 4's retry settings retry."""
    chutes_env.faults.create_refusal[VERIFIER_IMAGE] = (503, "edge_api_not_open")
    task = make_task(
        tmp_path / "tasks",
        verifier=SEPARATE,
        extra=f'[verifier.environment]\ndocker_image = "{VERIFIER_IMAGE}"\n',
        top=ANSWER,
    )
    _, result, envs = await _run(task, tmp_path)
    assert envs[0].candidate_started is True
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesScoredFailure"
    assert "edge_api_not_open" in result.exception_info.exception_message
    assert len(chutes_env.sandboxes) == 1


@pytest.mark.parametrize("step", ["one", "two"])
async def test_a_grader_that_cannot_be_created_at_a_step_fails_that_step(
    chutes_env, tmp_path, step
) -> None:
    """In a task with steps, Harbor's
    ``MultiStepTrial`` catches a step verifier's exception into that step's result. When a
    step's grader create is refused after the agent's candidate ran, at the first step or at
    the last, that step's exception is ``ChutesScoredFailure``, Harbor ends the task there, and
    the trial has no reward and no trial-level exception (unlike a task without steps, above)."""
    seen: list = []
    refuse_after = {"one": 1, "two": 2}[step]  # the agent sandbox, then each step's grader

    def hook(sbx) -> None:
        seen.append(sbx)
        if len(seen) == refuse_after:
            chutes_env.faults.create_refusal[PYTHON] = (503, "edge_api_not_open")

    chutes_env.on_sandbox = hook
    task = make_multi_step_task(tmp_path / "tasks")
    _, result, envs = await _run(
        task, tmp_path, agent=_step_agent(bail=False), kwargs={"capacity_wait_seconds": 0}
    )
    assert envs[0].candidate_started is True
    rewards = [s.verifier_result and s.verifier_result.rewards for s in result.step_results]
    assert rewards == ({"one": [None], "two": [{"reward": 1.0}, None]}[step])
    failed = result.step_results[-1].exception_info
    assert failed is not None and failed.exception_type == "ChutesScoredFailure"
    assert "edge_api_not_open" in failed.exception_message
    assert result.verifier_result is None and result.exception_info is None
    assert len(chutes_env.sandboxes) == refuse_after


@pytest.mark.parametrize(
    ("status", "code", "text"),
    [
        (400, "image_not_allowed", f"image_not_allowed: '{VERIFIER_IMAGE}'"),
        (402, "chutes_balance_required", "chutes_balance_required"),
        (401, "token_revoked", "token_revoked"),
        (403, "chutes_billing_not_granted", "chutes_billing_not_granted"),
    ],
)
async def test_a_verifier_that_is_refused_after_the_agent_ran_is_scored(
    chutes_env, tmp_path, status, code, text
) -> None:
    """The image is deleted, or the balance used up, while the agent runs. Harbor's retry settings
    never run such a trial again, and so never charge its agent twice."""

    def hook(sbx) -> None:
        chutes_env.faults.create_refusal[VERIFIER_IMAGE] = (status, code)

    chutes_env.on_sandbox = hook
    task = make_task(
        tmp_path / "tasks",
        verifier=SEPARATE,
        extra=f'[verifier.environment]\ndocker_image = "{VERIFIER_IMAGE}"\n',
        top=ANSWER,
    )
    _, result, envs = await _run(task, tmp_path)
    assert envs[0].candidate_started is True and result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesScoredFailure"
    assert text in result.exception_info.exception_message
    assert len(chutes_env.sandboxes) == 1


def _arm_pre_start_fault(stack, kind: str) -> None:
    """One fault before the next sandbox exists."""
    create = ("POST", "/v1/sandboxes")
    if kind == "refused":
        stack.faults.create_refusal[PYTHON] = (503, "edge_api_not_open")
    elif kind == "capacity":  # with a capacity wait of 0 s
        stack.faults.create_refusal[PYTHON] = (503, "capacity_unavailable")
    elif kind == "connect":  # never sent
        stack.faults.connect_error_once[create] = 1
    else:  # outcome unknown, then the same-key replay proves absence
        stack.faults.sequence[create] = ["502:bad_gateway", "503:capacity_unavailable"]


@pytest.mark.parametrize("kind", ["refused", "capacity", "connect", "replay-absent"])
@pytest.mark.parametrize(
    ("flag", "expected"),
    [(True, ChutesScoredFailure), (UNSET, ChutesScoredFailure), (False, ChutesPlatformFault)],
    ids=["started", "unknown", "not-started"],
)
async def test_a_verifiers_pre_start_fault_is_retryable_only_if_the_candidate_never_started(
    chutes_env, tmp_path, kind, flag, expected
) -> None:
    """A separate verifier's environment fails before its sandbox exists (the create refused,
    the capacity wait exhausted, a connect failure, a replay that proves absence):
    ``ChutesScoredFailure`` unless the agent sandbox's ``candidate_started`` is known ``False``, so
    Harbor's retry never re-runs a trial whose candidate ran."""
    (tmp_path / "no-task" / "environment").mkdir(parents=True)
    paths = _paths(tmp_path, "a")
    agent = _direct(tmp_path, paths, ["no-network"])
    agent._candidate_started, agent._create_body = flag, {"image": PYTHON}
    _arm_pre_start_fault(chutes_env, kind)
    verifier = _direct(tmp_path, paths, ["no-network"], capacity_wait_seconds=0)
    assert verifier._verifier_of is agent
    client = verifier._client_or_new()
    client.backoff_base, client.max_attempts = 0.0, 1
    with pytest.raises(ChutesSandboxError) as info:
        await verifier.start(force_build=False)
    assert type(info.value) is expected, info.value
    assert verifier.sandbox_id is None and not chutes_env.sandboxes


# ----------------------------------------------------------------------- per-phase egress


def _net(mode: str, hosts: list[str] | None = None) -> str:
    line = f'network_mode = "{mode}"\n'
    if hosts is not None:
        line += "allowed_hosts = [" + ", ".join(f'"{h}"' for h in hosts) + "]\n"
    return line


async def test_per_phase_egress_maps_each_sandbox_to_its_own_phases(chutes_env, tmp_path) -> None:
    """Agent sandbox: B no-network, A [pypi.org] -> setup [], agent A, grading [] (the restore
    after the agent phase, in which Harbor collects the artifacts). Grader: its baseline (the
    task's environment, no-network) for the artifact upload, then the verifier phase
    [files.example.com] (Harbor's verify uploads the tests and runs them) -> setup [], agent V.
    Neither sandbox ever holds the other's hosts."""
    task = make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        agent=_net("allowlist", ["pypi.org"]),
        verifier=SEPARATE + _net("allowlist", ["files.example.com"]),
        top=ANSWER,
    )
    _, result, envs = await _run(task, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    agent = chutes_env.sandboxes[envs[0].sandbox_id]
    grader = chutes_env.sandboxes[envs[1].sandbox_id]
    assert agent.plan == plans_mod.make_plan([], [RULE("pypi.org")], [])
    assert _advances(agent) == ["agent", "grading"]
    assert grader.plan == plans_mod.make_plan([], [RULE("files.example.com")], None)
    assert _advances(grader) == ["agent"]
    uploads = {r["path"]: r["egress_phase"] for r in _ops(grader, "tar_put")}
    assert uploads == {"/app": "setup", "/tests": "agent"}


async def test_a_narrower_verifier_phase_is_the_graders_grading_phase(chutes_env, tmp_path) -> None:
    task = make_task(
        tmp_path / "tasks", verifier=SEPARATE + _net("no-network"), top=ANSWER
    )  # B = A = public; V narrower
    _, result, envs = await _run(task, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    grader = chutes_env.sandboxes[envs[1].sandbox_id]
    assert grader.plan == plans_mod.make_plan(None, [PUBLIC_RULE], [])
    assert _advances(grader) == ["grading"]
    agent = chutes_env.sandboxes[envs[0].sandbox_id]
    assert agent.plan == plans_mod.make_plan(None, [PUBLIC_RULE], None)


async def test_an_explicit_allowlist_narrows_the_grader_too(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    _, _, envs = await _run(task, tmp_path, kwargs={"egress_allow": ["pypi.org"]})
    for env in envs:
        assert chutes_env.sandboxes[env.sandbox_id].plan["agent"] == {"allow": [RULE("pypi.org")]}


async def test_different_narrowings_in_the_verifier_are_refused_before_the_agent_runs(
    chutes_env, tmp_path
) -> None:
    task = make_task(
        tmp_path / "tasks",
        verifier=SEPARATE + _net("allowlist", ["b.example.com"]),
        extra='[verifier.environment]\ndocker_image = "python:3.12-slim"\n'
        + _net("allowlist", ["a.example.com"]),
        top=ANSWER,
    )
    _, result, _ = await _run(task, tmp_path)
    assert result.verifier_result is None
    assert "harbor_policy_unsupported" in result.exception_info.exception_message
    assert not chutes_env.requests


@pytest.fixture
def default_openai_endpoint(monkeypatch) -> None:
    """mini-swe-agent's openai/* model with no endpoint override: Harbor's inferred host."""
    for name in ("OPENAI_BASE_URL", "OPENAI_API_BASE", "OPENAI_API_KEY", "MSWEA_API_KEY"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.usefixtures("default_openai_endpoint")
async def test_harbors_inference_host_is_the_agent_phase_only(chutes_env, tmp_path) -> None:
    """Harbor 0.25 allowlists an installed agent's inference host in the agent phase (a dynamic
    environment); the adapter maps that phase as Harbor gives it: the host is in the agent
    phase only, never in the setup phase or the restore after it."""
    task = make_task(
        tmp_path / "tasks",
        environment=_net("no-network"),
        verifier=SEPARATE,
        top=ANSWER,
    )
    agent = AgentConfig(name="mini-swe-agent", model_name="openai/gpt-5")
    trial = await Trial.create(_config(task, tmp_path, agent=agent))
    plan = trial.agent_environment.compiled_plan
    assert plan == plans_mod.validate(plans_mod.make_plan([], [RULE("api.openai.com")], []))


@pytest.mark.usefixtures("default_openai_endpoint")
async def test_an_explicit_allowlist_without_the_inference_host_refuses_the_trial(
    chutes_env, tmp_path
) -> None:
    """Never wider than declared: an explicit allowlist that leaves Harbor's inference host out
    refuses the trial before any sandbox."""
    task = make_task(tmp_path / "tasks", environment=_net("no-network"), verifier=SEPARATE)
    agent = AgentConfig(name="mini-swe-agent", model_name="openai/gpt-5")
    with pytest.raises(ChutesRequestError) as info:
        await Trial.create(_config(task, tmp_path, agent=agent, kwargs={"egress_allow": "x.org"}))
    assert info.value.error_code == "egress_not_narrowed"
    assert not chutes_env.sandboxes


# ------------------------------------------------------------------------------ multi-step


async def test_a_multi_step_task_grades_each_step_in_its_own_grader(chutes_env, tmp_path) -> None:
    """Two steps, each with a separate verifier: one agent sandbox for both steps and one fresh
    grader per step. The first grader reads the live agent sandbox's evidence so far; the agent
    sandbox is deleted before the last step's grader, whose barrier requires its final
    transcript. The last step's reward is the trial reward (``final``)."""
    task = make_multi_step_task(tmp_path / "tasks")
    trial, result, envs = await _run(task, tmp_path)
    assert result.exception_info is None, result.exception_info
    assert [s.verifier_result.rewards for s in result.step_results] == [
        {"reward": 1.0},
        {"reward": 1.0},
    ]
    assert result.verifier_result.rewards == {"reward": 1.0}
    agent_env, first, last = envs
    agent = agent_env.sandbox_id
    assert [e.evidence_role for e in envs] == ["agent", "verifier", "verifier"]
    assert first.session_id.endswith("__verifier__one")
    assert last.session_id.endswith("__verifier__two")
    assert first.final_views[agent]["transcript"]["state"] == "open"
    assert last.final_views[agent]["transcript"]["state"] == "complete"
    order = _order(chutes_env)
    assert order == [
        ("POST", "create"),
        ("POST", "create"),
        ("DELETE", first.sandbox_id),
        ("DELETE", agent),
        ("POST", "create"),
        ("DELETE", last.sandbox_id),
    ]
    sbx = chutes_env.sandboxes[agent]
    assert not [r for r in _ops(sbx, "tar_put") if r["path"].startswith("/tests")]
    assert (chutes_env.sandboxes[last.sandbox_id].root / "app/one.txt").exists()


async def test_a_multi_step_tasks_agent_phase_holds_its_rules_across_steps(
    chutes_env, tmp_path
) -> None:
    """A within B: the setup phase is B, then the sandbox holds A for every later step (the
    restores to the wider B are local no-ops), never B again."""
    task = make_multi_step_task(
        tmp_path / "tasks",
        environment=_net("allowlist", ["pypi.org", "github.com"]),
        agent=_net("allowlist", ["pypi.org"]),
    )
    _, result, envs = await _run(task, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}
    sbx = chutes_env.sandboxes[envs[0].sandbox_id]
    assert _advances(sbx) == ["agent"]
    phases = [r["egress_phase"] for r in _ops(sbx, "exec")]
    assert phases[0] == "setup" and phases[-1] == "agent"
    assert "setup" not in phases[phases.index("agent") :]


async def test_a_multi_step_task_whose_baseline_is_narrower_than_its_agent_is_refused(
    chutes_env, tmp_path
) -> None:
    task = make_multi_step_task(
        tmp_path / "tasks", environment=_net("no-network"), agent=_net("allowlist", ["pypi.org"])
    )
    with pytest.raises(ChutesRequestError) as info:
        await Trial.create(_config(task, tmp_path))
    assert info.value.error_code == "harbor_policy_unsupported"
    assert not chutes_env.sandboxes


async def test_a_multi_step_task_with_a_shared_step_is_refused(chutes_env, tmp_path) -> None:
    task = make_multi_step_task(tmp_path / "tasks", verifier="")
    with pytest.raises(ChutesRequestError, match="separate verifier on every step"):
        await Trial.create(_config(task, tmp_path))
    assert not chutes_env.sandboxes


async def test_a_step_whose_agent_evidence_is_not_verified_gets_no_reward(
    chutes_env, tmp_path
) -> None:
    """An earlier step's grader requires the live agent sandbox's attestation verified: when it
    is not, the step has no reward and Harbor stops the task there."""
    seen: list = []

    def hook(sbx) -> None:
        seen.append(sbx)
        if len(seen) == 2:  # the first grader: the agent sandbox's attestation now reads failed
            seen[0].attestation_state = "failed"

    chutes_env.on_sandbox = hook
    _, result, _ = await _run(make_multi_step_task(tmp_path / "tasks"), tmp_path)
    assert len(result.step_results) == 1
    assert result.step_results[0].verifier_result is None
    assert result.verifier_result is None


class StepAgent(BaseAgent):
    """A probe agent: it passes step one; at step two it answers wrongly and, with
    ``bail``, also runs one command past its own exec timeout (the candidate's choice), which
    the adapter records as the agent sandbox's failure."""

    def __init__(self, *args, bail: bool = False, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.bail = bail

    @staticmethod
    def name() -> str:
        return "step-agent"

    def version(self) -> str | None:
        return "0"

    async def setup(self, environment) -> None:
        return None

    async def run(self, instruction, environment, context) -> None:
        if "one" in instruction:
            await environment.exec("echo one > /app/one.txt")
            return
        await environment.exec("echo wrong > /app/two.txt")
        if self.bail:
            with contextlib.suppress(Exception):
                await environment.exec("sleep 5", timeout_sec=1)


class OvertimeAgent(StepAgent):
    async def run(self, instruction, environment, context) -> None:
        await environment.exec("sleep 5", timeout_sec=1)


def _step_agent(*, bail: bool) -> AgentConfig:
    return AgentConfig(import_path=STEP_AGENT, kwargs={"bail": bail})


@pytest.mark.parametrize("strategy", [None, "mean"], ids=["unset", "mean"])
async def test_a_multi_step_task_under_mean_is_refused_before_any_sandbox(
    chutes_env, tmp_path, strategy
) -> None:
    """Under ``mean`` (also Harbor's default when the task sets no strategy) Harbor leaves a step
    without a ``verifier_result`` out of the average, so a later step's failed barrier could not
    withhold the earlier steps' rewards: refused before any request."""
    task = make_multi_step_task(tmp_path / "tasks", strategy=strategy)
    with pytest.raises(ChutesRequestError, match='multi_step_reward_strategy = "final"') as info:
        await Trial.create(_config(task, tmp_path))
    assert info.value.error_code == "task_unsupported"
    assert not chutes_env.requests


@pytest.mark.parametrize("strategy", [None, "mean", "final"], ids=["unset", "mean", "final"])
async def test_bailing_out_of_a_later_step_never_keeps_an_earlier_steps_reward(
    chutes_env, tmp_path, strategy
) -> None:
    """Step one passes; at step two the agent answers wrongly and runs one command past its own exec
    timeout, so step two starts no grader. Harbor's ``mean`` would keep step one's reward and score
    the trial 1.0 (an honest wrong answer scores 0.5), so the trial scores nothing under every
    strategy: ``mean`` and an unset strategy are refused before any sandbox; ``final`` gives no
    trial reward."""
    task = make_multi_step_task(tmp_path / "tasks", strategy=strategy)
    agent = _step_agent(bail=True)
    if strategy != "final":
        with pytest.raises(ChutesRequestError) as info:
            await Trial.create(_config(task, tmp_path, agent=agent))
        assert info.value.error_code == "task_unsupported" and not chutes_env.sandboxes
        return
    _, result, envs = await _run(task, tmp_path, agent=agent)
    assert envs[0]._failure is not None and envs[0]._failure.error_code == "timed_out"
    steps = [s.verifier_result and s.verifier_result.rewards for s in result.step_results]
    assert steps == [{"reward": 1.0}, None]
    assert result.step_results[1].exception_info.exception_type == "ChutesScoredFailure"
    assert result.verifier_result is None


async def test_an_honest_wrong_last_step_scores_the_last_steps_reward(chutes_env, tmp_path) -> None:
    """``final``: the trial's reward is the last step's, read after the agent's final
    transcript (the probe's honest run)."""
    task = make_multi_step_task(tmp_path / "tasks")
    _, result, _ = await _run(task, tmp_path, agent=_step_agent(bail=False))
    steps = [s.verifier_result.rewards for s in result.step_results]
    assert steps == [{"reward": 1.0}, {"reward": 0.0}]
    assert result.verifier_result.rewards == {"reward": 0.0}


async def test_a_final_agent_transcript_that_ends_incomplete_withholds_the_trial_reward(
    chutes_env, tmp_path
) -> None:
    """The agent sandbox's transcript ends ``incomplete`` after Harbor stops it before the last
    step's grader: that grader's barrier refuses, and the trial has no reward although step one
    scored 1.0."""
    agent_ids: list[str] = []
    chutes_env.on_sandbox = lambda sbx: agent_ids.append(sbx.id)
    trial = await Trial.create(_config(make_multi_step_task(tmp_path / "tasks"), tmp_path))
    envs = _watched(trial)
    real_stop = trial._stop_agent_environment

    async def stop_then_break() -> None:
        await real_stop()
        chutes_env.sandboxes[agent_ids[0]].transcript_state = "incomplete"

    trial._stop_agent_environment = stop_then_break
    result = await trial.run()
    steps = [s.verifier_result and s.verifier_result.rewards for s in result.step_results]
    assert steps == [{"reward": 1.0}, None]
    assert envs[2].final_views[agent_ids[0]]["transcript"]["state"] == "incomplete"
    assert result.verifier_result is None


async def test_a_min_reward_before_the_last_step_is_refused(chutes_env, tmp_path) -> None:
    """An earlier step's ``min_reward`` could end the trial on that step's reward, before the
    agent sandbox's final transcript is read; the last step's is accepted."""
    task = make_multi_step_task(tmp_path / "a", min_reward={"one": 1.0})
    with pytest.raises(ChutesRequestError, match=r"only the last step .* min_reward \(one\)"):
        await Trial.create(_config(task, tmp_path))
    assert not chutes_env.requests
    last = make_multi_step_task(tmp_path / "b", min_reward={"two": 1.0})
    _, result, _ = await _run(last, tmp_path)
    assert result.verifier_result.rewards == {"reward": 1.0}


# ---------------------------------------------------------------------- the evidence plugin


async def _job(task: Path, tmp_path: Path, *, plugin: bool):
    from harbor.cli.job_plugins import PluginConfig, attach_job_plugins, finalize_job_plugins
    from harbor.job import Job
    from harbor.models.job.config import JobConfig

    config = JobConfig(
        job_name="evidence",
        jobs_dir=tmp_path / "jobs",
        tasks=[TaskConfig(path=task)],
        agents=[AgentConfig(name="oracle")],
        environment=EnvironmentConfig(import_path=IMPORT),
    )
    job = await Job.create(config)
    configs = [PluginConfig(import_path="chutes_sandboxes.harbor:ChutesEvidencePlugin")]
    plugins = await attach_job_plugins(job, configs if plugin else [])
    job_result = await job.run()
    await finalize_job_plugins(plugins, job_result)
    return job, job_result


async def test_the_plugin_attaches_each_trials_evidence_reference(chutes_env, tmp_path) -> None:
    """``--plugin chutes_sandboxes.harbor:ChutesEvidencePlugin`` through Harbor's own plugin
    loading and ``Job``: each trial's ``artifacts/chutes-evidence.json`` names its sandboxes
    with their session and transcript digests and the reward binding, and Harbor's trial archive
    (the one a Hub upload sends) carries it."""
    from harbor.upload.uploader import _create_trial_archive

    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    job, _ = await _job(task, tmp_path, plugin=True)
    (trial_dir,) = [p for p in job.job_dir.iterdir() if p.is_dir()]
    document = json.loads((trial_dir / "artifacts" / ch.EVIDENCE_FILE).read_text())
    agent, grader = (chutes_env.sandboxes[s["sandbox_id"]] for s in document["sandboxes"])
    assert document["schema"] == ch.EVIDENCE_SCHEMA
    assert document["harbor_version"] == ch.harbor.__version__
    assert document["trial_name"] == trial_dir.name
    assert [s["role"] for s in document["sandboxes"]] == ["agent", "verifier"]
    for entry, sbx in zip(document["sandboxes"], (agent, grader), strict=True):
        view = sbx.view()
        assert entry["session_sha256"] == view["attestation"]["session_sha256"]
        assert entry["transcript_head_sha256"] == view["transcript"]["head_sha256"]
        assert entry["transcript_records"] == len(sbx.records)
        assert entry["transcript_state"] == "complete"
        assert entry["plan_sha256"] == plans_mod.plan_sha256(sbx.plan)
    assert document["sandboxes"][1]["harbor_session_id"].endswith("__verifier__trial")
    (binding,) = document["reward_bindings"]
    assert binding["sandbox_id"] == grader.id
    assert binding["seq"] in [r["seq"] for r in _ops(grader, "file_get")]
    assert document["patch"] is None
    archive = tarfile.open(fileobj=io.BytesIO(_create_trial_archive(trial_dir)))
    assert f"artifacts/{ch.EVIDENCE_FILE}" in archive.getnames()
    assert not ch._EVIDENCE and ch._EVIDENCE_PLUGINS == 0


def test_the_documented_command_line_runs(chutes_env, tmp_path) -> None:
    """``harbor run`` itself, with the options the guide names."""
    from harbor.cli.main import app
    from typer.testing import CliRunner

    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    line = (
        f"run -p {task} -a oracle -e {IMPORT} --ek tee=any -n 1 -y -o {tmp_path / 'jobs'} "
        "--job-name cli --environment-build-timeout-multiplier 3 --verifier-timeout-multiplier 2 "
        "--max-retries 1 --retry-include ChutesPlatformFault --retry-exclude ChutesScoredFailure "
        "--plugin chutes_sandboxes.harbor:ChutesEvidencePlugin"
    )
    result = CliRunner().invoke(app, line.split(), env={"HARBOR_TELEMETRY": "off"})
    assert result.exit_code == 0, result.output
    (trial_dir,) = [p for p in (tmp_path / "jobs/cli").iterdir() if p.is_dir()]
    document = json.loads((trial_dir / "result.json").read_text())
    assert document["verifier_result"]["rewards"] == {"reward": 1.0}
    assert (trial_dir / "artifacts" / ch.EVIDENCE_FILE).is_file()


async def test_without_the_plugin_nothing_is_kept_or_written(chutes_env, tmp_path) -> None:
    task = make_task(tmp_path / "tasks", verifier=SEPARATE, top=ANSWER)
    job, _ = await _job(task, tmp_path, plugin=False)
    (trial_dir,) = [p for p in job.job_dir.iterdir() if p.is_dir()]
    assert not (trial_dir / "artifacts" / ch.EVIDENCE_FILE).exists()
    assert not ch._EVIDENCE


async def test_the_plugin_names_a_shared_trials_one_sandbox(chutes_env, tmp_path) -> None:
    job, _ = await _job(make_task(tmp_path / "tasks"), tmp_path, plugin=True)
    (trial_dir,) = [p for p in job.job_dir.iterdir() if p.is_dir()]
    document = json.loads((trial_dir / "artifacts" / ch.EVIDENCE_FILE).read_text())
    (entry,) = document["sandboxes"]
    assert entry["role"] == "agent" and entry["transcript_state"] == "complete"
    (binding,) = document["reward_bindings"]
    assert binding["sandbox_id"] == entry["sandbox_id"]


# ------------------------------------------------------------ versions and the hosted path


async def test_harbor_0_24_keeps_shared_tasks_and_refuses_separate_ones(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """Harbor 0.24.0 makes the same network-policy calls for a shared verifier, so its setup
    phase stays; it does not sanitize a separate verifier's artifacts, so those are refused."""
    monkeypatch.setattr(ch.harbor, "__version__", "0.24.0")
    shared = make_task(
        tmp_path / "a",
        environment=_net("allowlist", ["pypi.org"]),
        agent=_net("allowlist", ["pypi.org", "github.com"]),
    )
    trial = await Trial.create(_config(shared, tmp_path))
    assert trial.agent_environment.compiled_plan["setup"] == {"allow": [RULE("pypi.org")]}
    for task in (
        make_task(tmp_path / "b", verifier=SEPARATE, top=ANSWER),
        make_multi_step_task(tmp_path / "c"),
    ):
        with pytest.raises(ChutesRequestError, match="Harbor 0.25 or later"):
            await Trial.create(_config(task, tmp_path))
    assert not chutes_env.sandboxes


def _paths(tmp_path, name):
    from harbor.models.trial.paths import TrialPaths

    paths = TrialPaths(tmp_path / name)
    paths.mkdir()
    return paths


def _direct(tmp_path, paths, phases, **kwargs):
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkMode, NetworkPolicy

    policies = [NetworkPolicy(network_mode=NetworkMode(mode)) for mode in phases]
    return ch.ChutesEnvironment(
        environment_dir=tmp_path / "no-task" / "environment",
        environment_name="t",
        session_id="t__env",
        trial_paths=paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
        phase_network_policies=policies,
        **kwargs,
    )


def test_a_hosted_trial_takes_no_separate_verifier(chutes_env, tmp_path) -> None:
    """A shared hosted plan is for a shared verifier's agent sandbox: an agent-only shape that is
    not a separate verifier's task is refused, and a second (verifier) environment in the trial
    takes a separate verifier's own grader plan only (``verifier_egress_plan``), from its
    own verifier image only."""
    hosted = plans_mod.hosted_plan("harbor", "agent", "shared", [])
    run = {"run_id": "r", "trial_id": "t", "role": "agent"}
    (tmp_path / "no-task" / "environment").mkdir(parents=True)
    with pytest.raises(ChutesRequestError, match="single-step with a shared verifier"):
        _direct(tmp_path, _paths(tmp_path, "a"), ["allowlist"], egress_plan=hosted, run=run)
    paths = _paths(tmp_path, "b")
    agent = _direct(tmp_path, paths, ["allowlist", "no-network"], egress_plan=hosted, run=run)
    with pytest.raises(ChutesRequestError, match="needs its grader plan"):
        _direct(tmp_path, paths, ["no-network"], egress_plan=hosted, run=run)
    grader_plan = plans_mod.hosted_plan("harbor", "grader", "separate_verifier", [])
    with pytest.raises(ChutesRequestError, match="its own verifier image"):
        _direct(
            tmp_path,
            paths,
            ["no-network"],
            egress_plan=hosted,
            run=run,
            verifier_egress_plan=grader_plan,
        )
    verifier = _direct(
        tmp_path,
        paths,
        ["no-network"],
        egress_plan=hosted,
        run=run,
        verifier_egress_plan=grader_plan,
        enable_environment_dir_upload=False,
    )
    assert agent.compiled_plan == hosted
    assert verifier.compiled_plan == grader_plan and verifier.role == "grader"
    assert verifier._run == {**run, "role": "grader"}
    assert agent.verifier_environments[-1] is verifier


def test_only_a_second_environment_of_the_same_trial_is_its_verifier(chutes_env, tmp_path) -> None:
    (tmp_path / "no-task" / "environment").mkdir(parents=True)
    paths = _paths(tmp_path, "a")
    agent = _direct(tmp_path, paths, ["no-network"])
    verifier = _direct(tmp_path, paths, ["no-network"])
    other = _direct(tmp_path, _paths(tmp_path, "b"), ["no-network"])
    assert verifier._verifier_of is agent and verifier.role == "grader"
    assert other._verifier_of is None and other.role == "agent"
    assert agent._verifier_of is None
