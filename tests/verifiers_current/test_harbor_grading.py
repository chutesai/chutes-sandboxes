"""VERIF04: verifiers 0.4.0, the current release, grading Harbor tasks with ``ChutesRuntime``
against the fake API, with no network.

- Shared box: ``HarborTask.solved`` asks for unrestricted egress (``prepare_execution(None)``)
  before it stages the tests, and reads ``reward.json`` with a capped ``read``. The sandbox
  advances to the grading phase ``grading_allow`` declared, and the score stands; without one the
  grading is refused, naming ``grading_allow``, before anything is staged.
- Separate verifier (``[verifier].environment_mode = "separate"``): ``HarborEnv.finalize``
  provisions a fresh box with ``provision_runtime`` from ``verifier_config``. Inside
  ``verifiers_provisioning()``, a ``verifier_config`` that names a ``ChutesConfig`` makes that
  box a sandbox: task setup, the solver's artifacts and the tests in its setup phase, the
  advance, then ``tests/test.sh`` in the agent phase and the reward on the solver's trace. A
  grading box without terminal evidence fails the episode. A ``Rollout`` that builds its own
  runtime is refused before any sandbox exists.
- A rollout's view of a borrowed runtime (``with_env``) shares the sandbox and its call log.
"""

from __future__ import annotations

import io
import tarfile
import types
from pathlib import Path

import pytest
from verifiers.v1.configs.agent import AgentConfig
from verifiers.v1.state import state_cls
from verifiers.v1.tasksets.harbor.env import HarborEnv, HarborEnvConfig
from verifiers.v1.tasksets.harbor.taskset import (
    HarborData,
    HarborTask,
    VerifierConfig,
    verifier_box_data,
)
from verifiers.v1.trace import AgentInfo, Trace, TraceTask
from verifiers.v1.utils.compile import resolve_runtime_config

from chutes_sandboxes import plans
from chutes_sandboxes import runtime as rt
from chutes_sandboxes.runtime import (
    ChutesConfig,
    ChutesRequestError,
    ChutesRuntime,
    ChutesScoredFailure,
    verifiers_provisioning,
)

pytestmark = pytest.mark.anyio

TEST_SH = """#!/bin/bash
mkdir -p /logs/verifier
if [ "$(cat /app/out/answer.txt)" = "42" ]; then
  echo '{"reward": 1.0, "lines": 1.0}' > /logs/verifier/reward.json
else
  echo '{"reward": 0.0, "lines": 0.0}' > /logs/verifier/reward.json
fi
"""
GRADER = ChutesConfig(allow=[], setup_allow=[])


class ChutesGradedHarborEnv(HarborEnv):
    """verifiers' Harbor env with each separate verifier box in a sandbox (INTEGRATE §3)."""

    def verifier_config(self, task: HarborTask):
        return resolve_runtime_config(GRADER, HarborTask(verifier_box_data(task.data)))

    async def finalize(self, task, episode) -> None:
        with verifiers_provisioning():
            await super().finalize(task, episode)


def _task(tmp_path: Path, **fields) -> HarborTask:
    tests = tmp_path / "task" / "tests"
    tests.mkdir(parents=True)
    (tests / "test.sh").write_text(TEST_SH)
    data = HarborData(idx=0, name="answer", prompt="?", task_dir=str(tests.parent), **fields)
    return HarborTask(data)


def _trace(task: HarborTask, **fields) -> Trace:
    """The trace a rollout of ``task`` starts with (``Rollout.__init__``)."""
    return Trace(
        task=TraceTask(type=type(task).__name__, data=task.data, key=task.key, hash=task.hash),
        state=state_cls(type(task))(),
        agent=AgentInfo(config=AgentConfig()),
        **fields,
    )


def _artifact(root: str, name: str, data: bytes) -> bytes:
    """A collected artifact: ``root`` and one file in it, as ``tar -cf ... -C /`` archives it."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        directory = tarfile.TarInfo(root.lstrip("/"))
        directory.type, directory.mode = tarfile.DIRTYPE, 0o755
        tar.addfile(directory)
        member = tarfile.TarInfo(f"{root.lstrip('/')}/{name}")
        member.size, member.mode = len(data), 0o644
        tar.addfile(member, io.BytesIO(data))
    return out.getvalue()


def _phases(stack, seen: list[tuple[str, str]]) -> None:
    """Record the phase each grading step runs in; every command still runs for real."""

    async def hook(sbx, argv, cwd, env, timeout):
        if argv == ["bash", "/tests/test.sh"]:
            seen.append(("test.sh", sbx.phase))
        elif len(argv) > 2 and "tar -xzf /tmp/tests.tgz" in argv[2]:
            seen.append(("stage tests", sbx.phase))
        elif len(argv) > 2 and argv[2].startswith("tar -xf /tmp/vf-artifact-"):
            seen.append(("restore", sbx.phase))
        return None

    stack.exec_hook = hook


def _advances(sbx) -> list[str]:
    return [r["to"] for r in sbx.records if r["op"] == "egress_advance" and r["stage"] == "outcome"]


async def test_shared_box_grading_runs_in_the_declared_grading_phase(chutes_env, tmp_path):
    """``solved`` calls ``prepare_execution(None)`` in the agent phase (0.3.1 made no such
    call): the sandbox advances to the grading phase ``grading_allow`` declared, exactly those
    hosts (here the test tools' hosts, without the agent's model host), the tests are staged and
    run in it, and ``reward.json`` comes back through the capped read (``GET /stat`` first)."""
    tools = ["astral.sh", "pypi.org", "files.pythonhosted.org"]
    task = _task(tmp_path)
    trace = _trace(task)
    seen: list[tuple[str, str]] = []
    _phases(chutes_env, seen)
    config = ChutesConfig(allow=[*tools, "api.example.com"], setup_allow=[], grading_allow=tools)
    runtime = ChutesRuntime(config)
    await runtime.start()
    await runtime.prepare_setup()
    await task.setup(runtime)
    await runtime.prepare_execution([])
    await runtime.write("/app/out/answer.txt", b"42")  # the agent's work
    scores = await task.solved(runtime, trace)
    await runtime.teardown()
    assert scores == {"reward": 1.0} and trace.metrics == {"lines": 1.0}
    assert seen == [("stage tests", "grading"), ("test.sh", "grading")]
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    assert _advances(sbx) == ["agent", "grading"]
    assert all(plans.match(sbx.plan, "grading", host, 443) for host in tools)
    assert not plans.match(sbx.plan, "grading", "api.example.com", 443)
    assert chutes_env.calls("GET", "/v1/sandboxes/{id}/stat")
    assert sbx.state == "closed"


async def test_shared_box_grading_without_grading_allow_is_refused(chutes_env, tmp_path):
    """Without a declared grading phase the grading fails closed and visibly: ``solved``
    raises ``grading_policy_required`` naming ``grading_allow`` before anything is staged, no
    egress widens, and no reward stands."""
    task = _task(tmp_path)
    trace = _trace(task)
    seen: list[tuple[str, str]] = []
    _phases(chutes_env, seen)
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    await runtime.start()
    await runtime.prepare_setup()
    await task.setup(runtime)
    await runtime.prepare_execution([])
    with pytest.raises(ChutesScoredFailure) as info:
        await task.solved(runtime, trace)
    await runtime.teardown()
    assert info.value.error_code == "grading_policy_required"
    assert "grading_allow" in info.value.message
    assert seen == [] and trace.rewards == {}
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    assert _advances(sbx) == ["agent"] and sbx.plan["grading"] is None


async def test_the_separate_verifier_grades_in_its_own_sandbox(
    chutes_env, tmp_path, runtime_selection
) -> None:
    """``finalize`` provisions the verifier's box through verifiers' own ``provision_runtime``,
    inside ``verifiers_provisioning()``. The solver's artifact and the tests arrive in the box's
    setup phase (no egress), the box advances, ``test.sh`` runs in the agent phase, the reward
    and metric land on the solver's trace, and the box is deleted after its terminal check."""
    task = _task(tmp_path, verifier=VerifierConfig(network_allow=[]))
    solution = _trace(task, ok=True)
    solution.state.artifacts.update({"/app/out": _artifact("/app/out", "answer.txt", b"42")})
    env = object.__new__(ChutesGradedHarborEnv)  # no taskset load (a Harbor Hub download)
    env.config = HarborEnvConfig.model_validate({"verifier": {"retries": 0}})
    episode = types.SimpleNamespace(traces=[solution])
    seen: list[tuple[str, str]] = []
    _phases(chutes_env, seen)
    await env.finalize(task, episode)
    graded = episode.traces[0]
    assert graded.rewards["reward"].score == 1.0 and graded.metrics == {"lines": 1.0}
    assert seen == [("restore", "setup"), ("stage tests", "setup"), ("test.sh", "agent")]
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.plan["setup"] == {"allow": []} and sbx.plan["agent"] == {"allow": []}
    assert _advances(sbx) == ["agent"] and sbx.state == "closed"
    assert (sbx.root / "app/out/answer.txt").read_bytes() == b"42"


async def test_a_verifier_box_without_terminal_evidence_fails_the_episode(
    chutes_env, tmp_path, runtime_selection, monkeypatch
) -> None:
    """``provision_runtime`` stops the box in its own ``finally``, so the terminal check's
    failure reaches ``grade`` and, with no retries left, fails the episode: no reward stands
    without the sandbox's evidence."""
    monkeypatch.setattr(rt, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.attestation = "failed"
    task = _task(tmp_path, verifier=VerifierConfig(network_allow=[]))
    solution = _trace(task, ok=True)
    solution.state.artifacts.update({"/app/out": _artifact("/app/out", "answer.txt", b"42")})
    env = object.__new__(ChutesGradedHarborEnv)
    env.config = HarborEnvConfig.model_validate({"verifier": {"retries": 0}})
    episode = types.SimpleNamespace(traces=[solution])
    with pytest.raises(ChutesScoredFailure) as info:
        await env.finalize(task, episode)
    assert info.value.error_code == "verdict_unbound"
    assert episode.traces[0] is solution and solution.rewards == {}


async def test_a_rollouts_view_shares_the_sandbox_and_its_call_log(chutes_env) -> None:
    """0.4.0's ``Rollout`` runs a borrowed runtime through ``with_env`` (``rollout.py:252``): a
    view with its own process environment over the same runtime. Its operations reach the same
    sandbox and land in the owner's call log, which the owner's terminal check binds. Another
    user (``with_user``, a task's ``agent_user``) is refused."""
    runtime = ChutesRuntime(ChutesConfig(allow=[]))
    await runtime.start()
    view = runtime.with_env({"TASK_VAR": "view"})
    assert (await view.run(["sh", "-c", "echo $TASK_VAR"], {})).stdout == "view\n"
    assert (await runtime.run(["sh", "-c", "echo ${TASK_VAR:-unset}"], {})).stdout == "unset\n"
    assert view.sandbox_id == runtime.sandbox_id and view.call_log() == runtime.call_log()
    assert len(runtime.call_log()) == 3  # the workdir, then one exec each
    with pytest.raises(ValueError, match="cannot run commands as another user"):
        runtime.with_user("agent")
    await view.teardown()  # the view tears down the one sandbox, as the owner would
    assert runtime._deleted and chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


async def test_a_rollout_that_builds_its_own_runtime_is_refused_before_any_sandbox(
    chutes_env, runtime_selection
) -> None:
    """0.4.0's ``Rollout`` without ``runtime=`` builds its own with ``make_runtime``
    (``rollout.py:226``) and only logs a failed teardown (``rollout.py:652-658``), so its reward
    would stand without terminal evidence. Once a grade has installed the selection, that
    rollout is refused at ``open`` before any request; inside ``verifiers_provisioning()`` the
    same config builds a box."""
    import verifiers.v1 as vf
    from verifiers.v1.clients import ModelContext
    from verifiers.v1.configs.client import EvalClientConfig
    from verifiers.v1.harnesses.bash.harness import BashHarness, BashHarnessConfig
    from verifiers.v1.rollout import Rollout, RolloutTimeouts
    from verifiers.v1.session import RolloutLimits

    config = ChutesConfig(allow=[])
    rollout = Rollout(
        task=vf.Task(vf.TaskData(idx=0, prompt="6 x 7?"), vf.TaskConfig()),
        agent_config=AgentConfig(),
        harness=BashHarness(BashHarnessConfig()),
        ctx=ModelContext(
            model="m",
            client=EvalClientConfig(base_url="http://127.0.0.1:9/v1", api_key_var="VERIF04_UNSET"),
        ),
        runtime_config=config,
        timeouts=RolloutTimeouts(),
        limits=RolloutLimits(),
    )
    with verifiers_provisioning():  # a grade's box, built (not started) inside the block
        assert isinstance(runtime_selection.make_runtime(config), ChutesRuntime)
    with pytest.raises(ChutesRequestError) as info:
        await rollout.open()
    assert info.value.error_code == "harness_unsupported"
    assert "runtime=" in info.value.message
    assert chutes_env.requests == [] and rollout.runtime is None
