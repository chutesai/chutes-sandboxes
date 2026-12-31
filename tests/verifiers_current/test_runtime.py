"""ChutesRuntime with the real pinned verifiers 0.3.1 classes, against the fake API."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import textwrap

import pytest
from verifiers.v1.errors import SandboxError

from chutes_sandboxes import errors as core
from chutes_sandboxes import first_use, lifecycle, plans
from chutes_sandboxes import runtime as rt
from chutes_sandboxes.plans import PUBLIC_RULE
from chutes_sandboxes.runtime import (
    ChutesConfig,
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesRuntime,
    ChutesScoredFailure,
    compile_plan,
)
from tests.fakes.fake_api import PASSWORD

pytestmark = pytest.mark.anyio


def _agent_rules(**kw):
    return compile_plan(ChutesConfig(**kw), environ=kw.pop("environ", {}))["agent"]["allow"]


def test_egress_compilation_with_pinned_classes() -> None:
    assert compile_plan(ChutesConfig(allow=[]), environ={})["agent"]["allow"] == []
    assert compile_plan(ChutesConfig(allow=["*"]), environ={})["agent"]["allow"] == [PUBLIC_RULE]
    hosts = [
        r["host"]
        for r in compile_plan(ChutesConfig(allow=["*.example.com"]), environ={})["agent"]["allow"]
    ]
    assert hosts == ["*.example.com", "example.com"]
    with pytest.raises(core.ChutesRequestError):
        compile_plan(ChutesConfig(allow=["*"], block=["evil.com"]), environ={})


@pytest.mark.parametrize("environ", [{}, {"CHUTES_SANDBOX_EGRESS": "pypi.org"}])
def test_a_bare_config_has_no_egress_default_and_is_refused(environ) -> None:
    """With no ``allow`` nothing defaults to ``*``; the plan is refused, and no
    narrowing variable stands in for it."""
    config = ChutesConfig()
    assert config.allow is None
    with pytest.raises(core.ChutesRequestError) as info:
        compile_plan(config, environ=environ)
    assert info.value.error_code == "egress_policy_required"


async def test_a_bare_config_is_refused_before_any_request(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(image="python:3.12-slim"))
    with pytest.raises(core.ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "egress_policy_required"
    assert chutes_env.requests == [] and runtime.sandbox_id is None


def test_egress_env_narrowing() -> None:
    none = {"CHUTES_SANDBOX_EGRESS": "none"}
    assert compile_plan(ChutesConfig(allow=["*"]), environ=none)["agent"]["allow"] == []
    narrow = {"CHUTES_SANDBOX_EGRESS": "pypi.org"}
    assert [
        r["host"] for r in compile_plan(ChutesConfig(allow=["*"]), environ=narrow)["agent"]["allow"]
    ] == ["pypi.org"]
    with pytest.raises(core.ChutesRequestError) as info:
        compile_plan(ChutesConfig(allow=["github.com"]), environ=narrow)
    assert info.value.error_code == "egress_not_narrowed"


def test_setup_phase_and_gpu() -> None:
    plan = compile_plan(ChutesConfig(allow=["pypi.org"], setup_allow=[]), environ={})
    assert plan["setup"] == {"allow": []}
    assert compile_plan(ChutesConfig(allow=["*"]), environ={})["setup"] is None
    with pytest.raises(ValueError):
        ChutesConfig(gpu="A100")


def test_name_parity_between_core_and_verifiers_classes() -> None:
    for name in ("ChutesPlatformFault", "ChutesScoredFailure", "ChutesRequestError"):
        vf_cls = getattr(rt, name)
        assert vf_cls.__name__ == getattr(core, name).__name__
        assert issubclass(vf_cls, getattr(core, name)) and issubclass(vf_cls, SandboxError)
    assert ChutesPlatformFault("x").retryable and not ChutesScoredFailure("x").retryable


async def test_a_task_setup_call_pattern(chutes_env) -> None:
    runtime = ChutesRuntime(
        ChutesConfig(allow=["*"], image="python:3.12-slim", workdir="/app", cpu=1, memory=2)
    )
    await runtime.start()
    assert runtime.candidate_started is True  # no setup phase: started at begin
    await runtime.write("/app/task.txt", b"setup")  # task setup
    result = await asyncio.wait_for(
        runtime.run(["bash", "-lc", "cat /app/task.txt; [[ -f /app/task.txt ]] && echo ok"], {}), 60
    )
    assert result.exit_code == 0 and result.stdout == "setupok\n"
    assert await runtime.read("/app/task.txt") == b"setup"
    assert await runtime.read("/app/task.txt", max_bytes=100) == b"setup"
    signalled = await runtime.run(["bash", "-c", "kill -9 $$"], {})
    assert signalled.exit_code == 128 + 9
    await runtime.teardown()
    ops = [entry["op"] for entry in runtime.call_log()]
    # The workdir at start, then the write's parent before its tar_put.
    assert ops[:3] == ["exec", "exec", "tar_put"] and "file_get" in ops
    assert runtime.call_log()[1]["argv"] == ["mkdir", "-p", "/app"]
    assert all(entry["seq"] is not None for entry in runtime.call_log())
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


def _exec_bodies(stack) -> list[dict]:
    return [json.loads(r["body"]) for r in stack.calls("POST", "/v1/sandboxes/{id}/exec")]


async def test_a_direct_create_has_no_workdir_and_the_mkdir_precedes_every_exec(
    chutes_env,
) -> None:
    """A create whose workdir the image lacks fails at the TD's begin, so direct use
    creates without one (the TD starts in the image's WorkingDir or /). The first exec makes
    the workdir, with no cwd; every later exec runs with the workdir as its cwd."""
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], image="python:3.12-slim", workdir="/app"))
    await runtime.start()
    await runtime.write("/app/task.txt", b"setup")
    assert (await runtime.run(["cat", "task.txt"], {})).stdout == "setup"
    await runtime.teardown()
    (body,) = chutes_env.sandbox_bodies()
    assert "workdir" not in body and "run" not in body
    first, *later = _exec_bodies(chutes_env)
    assert first["argv"] == ["mkdir", "-p", "/app"] and "cwd" not in first
    assert len(later) == 2 and all(item["cwd"] == "/app" for item in later)


async def test_a_hosted_create_has_no_workdir_and_the_mkdir_precedes_every_exec(
    chutes_env, monkeypatch
) -> None:
    """A hosted runtime (``run`` set, a hosted runner's) creates as direct use does, without a
    workdir: public images lack it (``python:3.12-slim`` has no ``/app``). The first exec makes
    the workdir, with no cwd; every later exec runs with the workdir as its cwd."""
    from chutes_sandboxes.credentials import HOLDER
    from chutes_sandboxes.plans import hosted_plan
    from tests.fakes.fake_api import RUNNER_TOKEN

    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    HOLDER.set_token(RUNNER_TOKEN)
    run = {"run_id": "run-1", "trial_id": "trial-1", "role": "agent"}
    plan = hosted_plan("harbor", "agent", "shared", [])
    runtime = ChutesRuntime(
        ChutesConfig(image="python:3.12-slim", workdir="/app", run=run, egress_plan=plan)
    )
    await runtime.start()
    await runtime.write("/app/task.txt", b"setup")
    assert (await runtime.run(["cat", "task.txt"], {})).stdout == "setup"
    await runtime.teardown()
    (body,) = chutes_env.sandbox_bodies()
    assert list(body) == ["image", "egress", "lifetime_seconds", "run"]
    assert body["run"] == run
    first, *later = _exec_bodies(chutes_env)
    assert first["argv"] == ["mkdir", "-p", "/app"] and "cwd" not in first
    assert len(later) == 2 and all(item["cwd"] == "/app" for item in later)


async def test_explicit_setup_then_advance(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    await runtime.start()
    assert runtime.candidate_started is False
    await runtime.prepare_setup()
    await runtime.prepare_execution([])
    assert runtime.candidate_started is True
    with pytest.raises(ChutesScoredFailure):
        await runtime.prepare_setup()
    advances = len(chutes_env.calls("POST", "/v1/sandboxes/{id}/egress/advance"))
    # VERIF04: in the agent phase ``None`` (verifiers 0.4.0's shared-box grading) takes the
    # grading phase ``grading_allow`` declares; with none it is refused, naming the setting, and
    # nothing advances or widens (before the agent phase: test_rollout_routes.py).
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.prepare_execution(None)
    assert info.value.error_code == "grading_policy_required"
    assert info.value.details == {"setting": "grading_allow"}
    assert runtime._phase == "agent"
    assert len(chutes_env.calls("POST", "/v1/sandboxes/{id}/egress/advance")) == advances
    await runtime.teardown()


async def test_image_not_allowed_is_request_error_and_leaves_nothing(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], image="registry.example.com/image:latest"))
    with pytest.raises(ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "image_not_allowed"
    assert chutes_env.sandboxes == {}
    await runtime.teardown()


async def test_secret_in_env_refused_before_create(chutes_env, monkeypatch) -> None:
    monkeypatch.setenv("AUTHORIZATION", f"Bearer {PASSWORD}")
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime.env = {"X": f"Bearer {PASSWORD}"}
    with pytest.raises(ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "secret_env_refused" and PASSWORD not in str(info.value)
    assert not chutes_env.calls("POST", "/v1/sandboxes")


async def test_secret_in_run_env_refused_and_nothing_sent(chutes_env, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_ENV_ALLOW", "AUTHORIZATION")
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    before = len(chutes_env.calls("POST", "/v1/sandboxes/{id}/exec"))
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.run(["true"], {"X": f"Bearer {PASSWORD}"})
    assert info.value.error_code == "secret_env_refused"
    assert len(chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")) == before
    with pytest.raises(ChutesScoredFailure):
        await runtime.teardown()  # the recorded failure is raised after DELETE
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


async def test_cancelled_run_sends_one_process_delete(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    task = asyncio.ensure_future(runtime.run(["bash", "-c", "sleep 30"], {}))
    await asyncio.sleep(0.5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}/processes/{id}")) == 1
    await runtime.teardown()


async def test_teardown_deletes_after_failed_start(chutes_env) -> None:
    chutes_env.faults.start_failure = "attestation_failed"
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "attestation_failed"
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1
    with pytest.raises(ChutesPlatformFault):
        await runtime.teardown()
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


@pytest.mark.parametrize(
    ("close", "attestation", "code"),
    [
        ("incomplete", "verified", "transcript_incomplete"),
        ("open", "verified", "transcript_incomplete"),
        ("complete", "failed", "verdict_unbound"),
    ],
)
async def test_teardown_terminal_check_fails(
    chutes_env, monkeypatch, close, attestation, code
) -> None:
    monkeypatch.setattr(lifecycle, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.close_transcript = close
    chutes_env.faults.attestation = attestation
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    await runtime.run(["true"], {})
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.teardown()
    assert info.value.error_code == code


async def test_teardown_terminal_check_passes(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    await runtime.run(["true"], {})
    await runtime.teardown()
    await runtime.teardown()  # idempotent: no second DELETE
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


async def test_cancelled_create_replays_once_and_deletes(chutes_env) -> None:
    chutes_env.faults.drop_reply_once[("POST", "/v1/sandboxes")] = 1  # the reply is lost

    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime_client = runtime._client_or_new()
    runtime_client.max_attempts = 1
    with pytest.raises(ChutesPlatformFault):
        await runtime.start()
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2  # the original and exactly one replay
    assert creates[0]["idempotency_key"] == creates[1]["idempotency_key"]
    assert len(chutes_env.sandboxes) == 1
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


async def test_unreadable_candidate_started_is_scored(chutes_env) -> None:
    chutes_env.faults.candidate_started_unreadable = True
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    assert runtime.candidate_started is None
    chutes_env.faults.status_once[("POST", "/v1/sandboxes/{id}/exec")] = [
        (409, "sandbox_not_running", False, {})
    ]
    with pytest.raises(ChutesScoredFailure):
        await runtime.run(["true"], {})


async def test_config_is_serialisable_without_credentials(chutes_env) -> None:
    config = ChutesConfig(image="python:3.12-slim")
    dumped = json.dumps(config.model_dump())
    assert PASSWORD not in dumped
    with pytest.raises(ValueError):
        rt.configure(token="x")


# --------------------------------------------------- refusals, lifecycle failures and replays


async def test_tolerated_missing_read_does_not_void_the_sample(chutes_env) -> None:
    """A request-scoped refusal is raised, never recorded, so a taskset that catches
    it keeps its sample; teardown's terminal check then passes."""
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    await runtime.start()
    with pytest.raises(SandboxError) as info:
        await runtime.read("/app/missing.txt")
    assert info.value.error_code == "file_not_found"
    await runtime.prepare_execution([])
    assert (await runtime.run(["true"], {})).exit_code == 0
    await runtime.teardown()  # no raise: nothing was recorded
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


async def test_recovered_setup_error_never_surfaces_as_retryable(chutes_env) -> None:
    """Through the public API: setup with a phase, a tolerated missing-file read, the
    advance, a candidate exec, then teardown: no stale ChutesPlatformFault is raised."""
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    await runtime.start()
    assert runtime.candidate_started is False
    with pytest.raises(SandboxError):
        await runtime.read("/optional/file")
    await runtime.advance("agent")
    assert (await runtime.run(["bash", "-c", "echo candidate"], {})).stdout == "candidate\n"
    await runtime.teardown()


async def test_failure_recorded_before_the_start_blocks_the_advance(chutes_env) -> None:
    """After a recorded lifecycle failure nothing more runs; the candidate never
    starts, and the failure stays pre-start."""
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    await runtime.start()
    runtime._client_or_new().max_attempts = 1
    chutes_env.faults.drop_reply_once[("PUT", "/v1/sandboxes/{id}/tar")] = 1
    with pytest.raises(ChutesPlatformFault):
        await runtime.write("/app/setup.txt", b"x")  # a lost reply on a mutating op
    advances = len(chutes_env.calls("POST", "/v1/sandboxes/{id}/egress/advance"))
    with pytest.raises(ChutesPlatformFault):
        await runtime.advance("agent")
    with pytest.raises(ChutesPlatformFault):
        await runtime.run(["true"], {})
    assert len(chutes_env.calls("POST", "/v1/sandboxes/{id}/egress/advance")) == advances
    with pytest.raises(ChutesPlatformFault):
        await runtime.teardown()


async def test_retained_platform_fault_is_reclassified_by_the_final_flag(chutes_env) -> None:
    """A fault recorded while the flag was false is re-checked at teardown; once the
    sandbox reports the candidate started, it is a ChutesScoredFailure."""
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    await runtime.start()
    runtime._client_or_new().max_attempts = 1
    chutes_env.faults.drop_reply_once[("PUT", "/v1/sandboxes/{id}/tar")] = 1
    with pytest.raises(ChutesPlatformFault):
        await runtime.write("/app/setup.txt", b"x")
    chutes_env.sandboxes[runtime.sandbox_id].candidate_started = True  # the TD says started
    with pytest.raises(ChutesScoredFailure):
        await runtime.teardown()


async def test_lost_create_replay_names_a_started_sandbox(chutes_env) -> None:
    """The replay returns the original, already started sandbox: its identity and
    flag are kept, it is deleted, and the failure is scored (never pre-start)."""
    chutes_env.faults.begin_on_create = True  # no setup phase: started at begin
    chutes_env.faults.drop_reply_once[("POST", "/v1/sandboxes")] = 1
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime._client_or_new().max_attempts = 1
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert info.value.sandbox_id == sbx.id == runtime.sandbox_id
    assert sbx.deleted and runtime.candidate_started is True
    assert len(chutes_env.calls("POST", "/v1/sandboxes")) == 2  # original + one replay
    with pytest.raises(ChutesScoredFailure):
        await runtime.teardown()
    assert len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


async def test_lost_create_with_unresolved_replay_is_scored(chutes_env) -> None:
    """When the replay cannot settle the outcome, nothing establishes pre-start."""
    chutes_env.faults.drop_reply_once[("POST", "/v1/sandboxes")] = 2  # original and replay
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime._client_or_new().max_attempts = 1
    with pytest.raises(ChutesScoredFailure):
        await runtime.start()
    assert runtime.create_unresolved and runtime.candidate_started is None


async def test_lost_console_create_with_a_replay_at_the_member_cap_is_scored(chutes_env) -> None:
    """The console create committed (its reply lost) and its replay is refused at the member cap,
    which the sandbox API checks before a console create's key under no lock: unresolved and scored,
    never a pre-start ChutesPlatformFault."""
    chutes_env.faults.begin_on_create = True
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["lost", "429:sandbox_quota_exceeded"]
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime._client_or_new().max_attempts = 1
    with pytest.raises(core.ChutesSandboxError) as info:
        await runtime.start()
    assert isinstance(info.value, ChutesScoredFailure), type(info.value)
    assert runtime.create_unresolved and runtime.candidate_started is None
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.candidate_started is True  # the original exists and has started


async def test_connect_error_before_sending_is_pre_start_without_replay(chutes_env) -> None:
    chutes_env.faults.connect_error_once[("POST", "/v1/sandboxes")] = 1
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime._client_or_new().max_attempts = 1
    with pytest.raises(ChutesPlatformFault):
        await runtime.start()
    assert chutes_env.sandboxes == {} and not runtime.create_unresolved


async def test_edge_5xx_after_commit_replays_and_deletes(chutes_env) -> None:
    """A 504 after the origin created the sandbox gets the same-key replay and the
    DELETE, so no member is held until its lifetime ends."""
    chutes_env.faults.edge_status_after_once[("POST", "/v1/sandboxes")] = [
        (504, "edge_upstream_timeout")
    ]
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    runtime._client_or_new().max_attempts = 1
    with pytest.raises(ChutesPlatformFault):  # deleted while starting: known pre-start
        await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and runtime.sandbox_id == sbx.id
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and creates[0]["idempotency_key"] == creates[1]["idempotency_key"]


# ------------------------------------------------------------- an already started sandbox


async def test_lost_create_then_connect_errors_replays_and_is_scored(chutes_env) -> None:
    """The first create attempt committed an already started
    sandbox and lost its reply; later attempts failed to connect. The same-key replay names the
    sandbox, it is deleted, and the failure is scored (never a free retry)."""
    chutes_env.faults.begin_on_create = True  # no setup phase: started at begin
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["lost", "connect"]
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime._client_or_new().max_attempts = 2
    with pytest.raises(ChutesScoredFailure):
        await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert runtime.sandbox_id == sbx.id and sbx.deleted
    assert runtime.candidate_started is True
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2  # the committed original and the replay (the connect never landed)
    assert len({c["idempotency_key"] for c in creates}) == 1


async def test_lost_create_then_edge_refusal_replays(chutes_env) -> None:
    """A later no-resource answer does not hide the earlier lost reply."""
    chutes_env.faults.begin_on_create = True
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["lost", "503:edge_api_not_open"]
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime._client_or_new().max_attempts = 2
    with pytest.raises(ChutesScoredFailure):
        await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert runtime.sandbox_id == sbx.id and sbx.deleted


async def test_cancel_during_the_start_poll_exposes_the_started_flag(
    chutes_env, monkeypatch
) -> None:
    """A created, already started sandbox whose running poll is cancelled is
    deleted, and the runtime then reports the authoritative started flag, so step 1 never
    classifies the sample as retryable; the terminal check keeps it current."""
    chutes_env.faults.begin_on_create = True
    chutes_env.faults.reply_delay[("GET", "/v1/sandboxes/{id}")] = 5.0
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    task = asyncio.ensure_future(runtime.start())
    for _ in range(100):
        await asyncio.sleep(0.02)
        if chutes_env.calls("GET", "/v1/sandboxes/{id}"):
            break
    task.cancel()
    chutes_env.faults.reply_delay.clear()
    with pytest.raises(asyncio.CancelledError):
        await task
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and runtime.candidate_started is True
    await runtime.teardown()
    assert runtime.candidate_started is True
    verdict = classify(TimeoutError(), _started(type("S", (), {"runtime": runtime})))
    assert isinstance(verdict, FailedSample)


async def test_cancel_during_the_start_poll_before_any_start_stays_retryable(chutes_env) -> None:
    """Negative: with a setup phase the cancelled sandbox never started; the flag stays known
    false (pre-start, retryable)."""
    chutes_env.faults.reply_delay[("GET", "/v1/sandboxes/{id}")] = 5.0
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    task = asyncio.ensure_future(runtime.start())
    for _ in range(100):
        await asyncio.sleep(0.02)
        if chutes_env.calls("GET", "/v1/sandboxes/{id}"):
            break
    task.cancel()
    chutes_env.faults.reply_delay.clear()
    with pytest.raises(asyncio.CancelledError):
        await task
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and runtime.candidate_started is False


# ------------------------------------------------------------------------- an unusable success


def _example():
    """Section 1's classification, as a harness applies it (this module's)."""
    return sys.modules[__name__]


@pytest.mark.parametrize("step", ["malformed", "noid"])
async def test_unusable_create_success_is_replayed_and_classified_by_the_flag(
    chutes_env, step
) -> None:
    """The origin created and started the sandbox (no setup phase), but the
    create's 2xx body is not a sandbox view. The same-key replay names it; it is deleted and
    the failure is scored by its started flag, never a retryable pre-start fault."""
    example = _example()
    chutes_env.faults.begin_on_create = True
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = [step]
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert runtime.sandbox_id == sbx.id and sbx.deleted
    assert runtime.candidate_started is True
    assert isinstance(example.classify(info.value, runtime.candidate_started), example.FailedSample)
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and len({c["idempotency_key"] for c in creates}) == 1


async def test_unusable_create_and_replay_successes_stay_unresolved(chutes_env) -> None:
    """When the replay's success is unusable too, the outcome stays unknown:
    scored, ``create_unresolved``, the flag unknown, and the example never retries it."""
    example = _example()
    chutes_env.faults.begin_on_create = True
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed", "malformed"]
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.start()
    assert runtime.create_unresolved and runtime.candidate_started is None
    with pytest.raises(ChutesScoredFailure):
        await runtime.teardown()

    class _Session:
        pass

    session = _Session()
    session.runtime = runtime  # type: ignore[attr-defined]
    assert example._started(session) is None
    assert isinstance(example.classify(info.value, example._started(session)), example.FailedSample)


# --------------------------------------------------------------------- an undecodable reply


def _fast(runtime: ChutesRuntime) -> ChutesRuntime:
    """The runtime's client without real backoff sleeps (the fake API's transport)."""
    from chutes_sandboxes.client import SandboxClient
    from chutes_sandboxes.credentials import HOLDER

    async def no_sleep(_seconds: float) -> None:
        return None

    runtime._client = SandboxClient(runtime.config.api_url, holder=HOLDER, sleep=no_sleep)
    return runtime


@pytest.mark.parametrize("step", ["badgzip", "badgzip-502"])
async def test_an_undecodable_create_reply_never_leaves_a_started_sandbox_behind(
    chutes_env, step
) -> None:
    """Direct use, no setup phase. The origin creates and starts the sandbox, but the create's
    reply cannot be decoded. No DecodingError escapes start() (no id, nothing unresolved,
    nothing deleted, and the example classifying it RetryableSample): the same-key resend
    names the sandbox, the start completes and teardown deletes it."""
    chutes_env.faults.begin_on_create = True
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = [step]
    runtime = _fast(ChutesRuntime(ChutesConfig(allow=["*"])))
    await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert runtime.sandbox_id == sbx.id and runtime.candidate_started is True
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and len({c["idempotency_key"] for c in creates}) == 1
    await runtime.teardown()
    assert sbx.deleted


async def test_undecodable_create_replies_replay_and_score_by_the_flag(chutes_env) -> None:
    """Every attempt of the create is undecodable, so start() runs the same-key
    recovery. The replay names the started sandbox; it is deleted and the failure is scored,
    never a retryable pre-start fault."""
    example = _example()
    chutes_env.faults.begin_on_create = True
    runtime = _fast(ChutesRuntime(ChutesConfig(allow=["*"])))
    attempts = runtime._client_or_new().max_attempts
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["badgzip"] * attempts
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert runtime.sandbox_id == sbx.id and sbx.deleted and runtime.candidate_started is True
    assert isinstance(example.classify(info.value, runtime.candidate_started), example.FailedSample)
    assert len(chutes_env.calls("POST", "/v1/sandboxes")) == attempts + 1


# ---------------------------------------------------------- undecodable 2xx and 5xx replies


@pytest.mark.parametrize("kind", ["deep", "gzip", "utf8", "json"])
@pytest.mark.parametrize("status", [201, 500, 502, 504])
async def test_an_undecodable_create_reply_recovers_under_its_key(chutes_env, status, kind) -> None:
    """Direct use, no setup phase. The origin creates and starts the sandbox, and the create's 2xx
    or 5xx reply cannot be decoded (JSON nested past the decoder's bound, a bad Content-Encoding or
    text encoding, invalid JSON). The keyed create recovers under its key (a deeply nested 5xx never
    escapes start() as RecursionError): a resend names the sandbox and the start completes, or, for
    a 2xx body that arrived whole, the same-key replay names it, deletes it and scores the failure.
    Either way the sandbox is named and deleted, and nothing is retryable."""
    example = _example()
    chutes_env.faults.begin_on_create = True
    origin = "origin" if status == 201 else str(status)
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = [f"unreadable:{origin}:{kind}"]
    runtime = _fast(ChutesRuntime(ChutesConfig(allow=["*"])))
    replayed = status == 201 and kind != "gzip"
    error: Exception | None = None
    try:
        await runtime.start()
    except Exception as exc:  # noqa: BLE001 - classified below
        error = exc
    (sbx,) = chutes_env.sandboxes.values()
    assert runtime.sandbox_id == sbx.id and runtime.candidate_started is True
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and len({c["idempotency_key"] for c in creates}) == 1
    assert creates[0]["body"] == creates[1]["body"]
    if replayed:
        assert isinstance(error, ChutesScoredFailure) and sbx.deleted
        verdict = example.classify(error, runtime.candidate_started)
        assert isinstance(verdict, example.FailedSample)
        with pytest.raises(ChutesScoredFailure):
            await runtime.teardown()
    else:
        assert error is None
        await runtime.teardown()
    assert sbx.deleted


@pytest.mark.parametrize("kind", ["deep", "utf8", "json"])
async def test_undecodable_5xx_create_replies_replay_and_score_by_the_flag(
    chutes_env, kind
) -> None:
    """Every attempt's 5xx reply is undecodable, so start() runs the same-key recovery.
    The replay names the started sandbox; it is deleted and the failure is scored, never a
    retryable pre-start fault (the deeply nested case included)."""
    example = _example()
    chutes_env.faults.begin_on_create = True
    runtime = _fast(ChutesRuntime(ChutesConfig(allow=["*"])))
    attempts = runtime._client_or_new().max_attempts
    steps = [f"unreadable:500:{kind}"] * attempts
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = steps
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert runtime.sandbox_id == sbx.id and sbx.deleted and runtime.candidate_started is True
    assert isinstance(example.classify(info.value, runtime.candidate_started), example.FailedSample)
    creates = chutes_env.calls("POST", "/v1/sandboxes")
    assert len(creates) == attempts + 1 and len({c["idempotency_key"] for c in creates}) == 1


# ----------------------------------------------------------------- a cancel during a replay


async def test_a_cancel_during_the_runtimes_replay_leaves_the_delete_to_the_child(
    chutes_env, monkeypatch
) -> None:
    """A hosted runtime: the create's reply is unusable, so the replay starts
    with nothing cancelled; the trial's cancel lands during it. The runtime's own deferral is
    asked after the replay, so it sends no DELETE: the sandbox is named and recorded for the
    child, which posts `cancelled` first."""
    from chutes_sandboxes import client as client_mod
    from tests.fakes import fake_api

    class _Hosted(ChutesRuntime):
        cancelled = False

        def _deletes_deferred(self) -> bool:
            return self.cancelled

    runtime = _fast(_Hosted(ChutesConfig(allow=["*"])))
    chutes_env.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed"]
    seen = {"creates": 0}
    original = fake_api.FaultTransport.handle_async_request

    async def cancel_inside_the_replay(self, request):
        if request.method == "POST" and request.url.path == "/v1/sandboxes":
            seen["creates"] += 1
            if seen["creates"] == 2:
                runtime.cancelled = True
                await asyncio.sleep(0.05)
        return await original(self, request)

    monkeypatch.setattr(fake_api.FaultTransport, "handle_async_request", cancel_inside_the_replay)
    with pytest.raises(core.ChutesSandboxError):
        await runtime.start()
    (sbx,) = chutes_env.sandboxes.values()
    assert seen["creates"] == 2 and runtime.sandbox_id == sbx.id
    assert not sbx.deleted and not chutes_env.calls("DELETE", "/v1/sandboxes/{id}")
    assert any(e["sandbox_id"] == sbx.id for e in client_mod.CREATED_SANDBOXES)


# ------------------------------------------------------------------- views that do not decode

UNUSABLE_VIEWS = ["list", "null", "string", "number", "egress", "flag", "transcript"]


async def _whole_session(runtime: ChutesRuntime, *, step: bool = False):
    """Step 1 around the whole session, as section 1's rule has a harness do it: the
    first error is classified by the flag read when it was raised, re-read after close when that
    was known false. Returns (first error, the verdict, the flag after start)."""
    example = _example()

    class _Session:
        pass

    session = _Session()
    session.runtime = runtime  # type: ignore[attr-defined]
    first: BaseException | None = None
    try:
        await runtime.start()
        if step:
            await runtime.run(["true"], {})
    except Exception as exc:  # noqa: BLE001 - classified below
        first = exc
    flag_after_start = runtime.candidate_started
    before = example._started(session)
    try:
        await runtime.teardown()
    except Exception as exc:  # noqa: BLE001 - the first error is classified
        first = first or exc
    started = before if before is not False else example._started(session)
    verdict = example.classify(first, started) if first is not None else None
    return first, verdict, flag_after_start


@pytest.mark.parametrize("kind", UNUSABLE_VIEWS)
async def test_an_unusable_running_view_never_proves_prestart(chutes_env, kind) -> None:
    """Direct use, no setup phase. The create answers a pre-begin view (flag false); the running
    poll begins the sandbox but every view of it then decodes as no usable view (``[]``,
    ``null``). Each unusable view is a delivered unknown, never an AttributeError with the stale
    false flag: the flag is unknown, the failure is scored, and the sandbox is deleted."""
    example = _example()
    chutes_env.faults.unusable_view = kind
    runtime = _fast(ChutesRuntime(ChutesConfig(allow=["*"])))
    first, verdict, flag_after_start = await _whole_session(runtime)
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.candidate_started is True  # the candidate did start
    assert isinstance(first, ChutesScoredFailure), repr(first)
    assert flag_after_start is None and runtime.candidate_started is None
    assert isinstance(verdict, example.FailedSample), verdict
    assert sbx.deleted and len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


@pytest.mark.parametrize("setup", [False, True], ids=["no-setup", "setup"])
@pytest.mark.parametrize("kind", UNUSABLE_VIEWS)
async def test_an_unusable_terminal_view_never_proves_prestart(chutes_env, kind, setup) -> None:
    """At the terminal poll: the session runs, teardown deletes the sandbox, and every view after
    the delete decodes as no usable view. The terminal check raises the documented
    ChutesScoredFailure (never an AttributeError, and a malformed flag is never terminal evidence),
    the exposed flag is unknown, never a stale value (with a setup phase it would be false before
    close, and the example would classify the sample RetryableSample), and the sample is never
    retryable."""
    example = _example()
    chutes_env.faults.unusable_view = kind
    chutes_env.faults.unusable_view_after_delete = True
    config = ChutesConfig(allow=[], setup_allow=[]) if setup else ChutesConfig(allow=["*"])
    runtime = _fast(ChutesRuntime(config))
    first, verdict, flag_after_start = await _whole_session(runtime, step=True)
    assert flag_after_start is (False if setup else True)
    assert isinstance(first, ChutesScoredFailure), repr(first)
    assert first.error_code == "transcript_incomplete"
    assert runtime.candidate_started is None
    assert isinstance(verdict, example.FailedSample), verdict
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted and len(chutes_env.calls("DELETE", "/v1/sandboxes/{id}")) == 1


async def test_a_usable_view_after_an_unusable_one_settles_the_flag(chutes_env) -> None:
    """Negative (until a valid authoritative read settles it): with a setup phase the
    running poll's view is unusable once; the refresh reads a usable view whose flag is known
    false, so the start's failure stays a pre-start platform fault (retryable), and the
    sandbox is deleted."""
    example = _example()
    chutes_env.faults.sequence[("GET", "/v1/sandboxes/{id}")] = ["view:null"]
    runtime = _fast(ChutesRuntime(ChutesConfig(allow=[], setup_allow=[])))
    first, verdict, flag_after_start = await _whole_session(runtime)
    (sbx,) = chutes_env.sandboxes.values()
    assert isinstance(first, ChutesPlatformFault), repr(first)
    assert flag_after_start is False and isinstance(verdict, example.RetryableSample)
    assert sbx.deleted and sbx.candidate_started is False


async def test_an_unusable_advance_reply_leaves_the_flag_unknown(chutes_env, monkeypatch) -> None:
    """The advance's egress state: the agent advance is applied, but its reply is no usable egress
    state; the runtime raises the documented scored failure (never a raw AttributeError), the flag
    is read again and the sandbox is deleted at teardown."""
    import httpx

    from tests.fakes import fake_api

    example = _example()
    original = fake_api.FaultTransport.handle_async_request

    async def unusable_advance(self, request):
        response = await original(self, request)
        if request.url.path.endswith("/egress/advance"):
            await response.aread()
            return httpx.Response(
                200, headers={"content-type": "application/json"}, content=b"[]", request=request
            )
        return response

    runtime = _fast(ChutesRuntime(ChutesConfig(allow=[], setup_allow=[])))
    await runtime.start()
    monkeypatch.setattr(fake_api.FaultTransport, "handle_async_request", unusable_advance)
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.advance("agent")
    assert runtime.candidate_started is True  # the refresh read the started sandbox
    with pytest.raises(ChutesScoredFailure):
        await runtime.teardown()
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.deleted
    assert isinstance(example.classify(info.value, runtime.candidate_started), example.FailedSample)


async def test_an_unusable_view_after_a_revision_conflict_is_a_typed_failure(chutes_env) -> None:
    """The agent advance meets a revision conflict, and the view read to learn the revision is
    unusable. The runtime raises its documented failure type (never a raw AttributeError),
    classified by a fresh authoritative read: the refused advance left the flag known false, so it
    is a pre-start platform fault."""
    runtime = _fast(ChutesRuntime(ChutesConfig(allow=[], setup_allow=[])))
    await runtime.start()
    chutes_env.faults.status_once[("POST", "/v1/sandboxes/{id}/egress/advance")] = [
        (409, "egress_revision_conflict", False, {})
    ]
    chutes_env.faults.sequence[("GET", "/v1/sandboxes/{id}")] = ["view:list"]
    with pytest.raises(ChutesPlatformFault):
        await runtime.advance("agent")
    assert runtime.candidate_started is False
    (sbx,) = chutes_env.sandboxes.values()
    assert sbx.candidate_started is False and sbx.phase == "setup"
    with pytest.raises(ChutesPlatformFault):
        await runtime.teardown()
    assert sbx.deleted


# -------------------------------------------------------------- a write creates its parent


async def test_write_creates_a_missing_parent_with_one_exec(chutes_env) -> None:
    """sandboxd answers 404 under a missing directory (verifiers' uv scripts go to
    /tmp/vf-scripts): write first creates the parent with one recorded exec, as verifiers'
    DockerRuntime.write runs ``mkdir -p`` of it, then sends ``PUT /tar`` to it."""
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], image="python:3.12-slim", workdir="/app"))
    await runtime.start()
    await runtime.write("/tmp/vf-scripts/new dir/x.py", b"print(1)\n")
    root = chutes_env.sandboxes[runtime.sandbox_id].root
    assert (root / "tmp/vf-scripts/new dir/x.py").read_bytes() == b"print(1)\n"
    made, put = runtime.call_log()[-2:]
    assert made["op"] == "exec" and made["argv"] == ["mkdir", "-p", "/tmp/vf-scripts/new dir"]
    assert made["seq"] is not None and made["exit_code"] == 0 and put["seq"] > made["seq"]
    assert put["op"] == "tar_put" and put["path"] == "/tmp/vf-scripts/new dir/x.py"
    (sent,) = chutes_env.calls("PUT", "/v1/sandboxes/{id}/tar")
    assert "path=%2Ftmp%2Fvf-scripts%2Fnew+dir" in sent["query"] and not chutes_env.calls(
        "PUT", "/v1/sandboxes/{id}/files"
    )
    await runtime.teardown()


async def test_a_failed_mkdir_exec_fails_the_write_like_any_exec(chutes_env) -> None:
    """The mkdir exec's failure is mapped as any exec's (recorded, then raised at teardown),
    and nothing is uploaded."""
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    await runtime.start()
    chutes_env.faults.status_once[("POST", "/v1/sandboxes/{id}/exec")] = [
        (409, "sandbox_not_running", False, {})
    ]
    with pytest.raises(ChutesPlatformFault) as info:  # in setup: the candidate never started
        await runtime.write("/app/setup.txt", b"x")
    assert info.value.error_code == "sandbox_not_running"
    assert not chutes_env.calls("PUT", "/v1/sandboxes/{id}/tar")
    assert not chutes_env.calls("PUT", "/v1/sandboxes/{id}/files")
    with pytest.raises(ChutesPlatformFault):
        await runtime.teardown()


# ------------------------------------------------------------- platform endpoints as configuration


def _platform_fqdn() -> str:
    """A valid platform FQDN (two labels or more) from the configured fixture document."""
    from tests.fakes.fake_api import PLATFORM_ENDPOINTS

    return next(name for name in PLATFORM_ENDPOINTS["names"] if "." in name)


async def test_a_configured_client_refuses_a_platform_fqdn_with_no_request(
    chutes_env, configured_platform
) -> None:
    """Configured client: ``egress_policy_invalid`` with reason ``platform_endpoint``
    and the rule's path, and the fake API records zero requests."""
    runtime = ChutesRuntime(ChutesConfig(allow=["pypi.org", _platform_fqdn()]))
    with pytest.raises(core.ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "egress_policy_invalid"
    assert info.value.details == {"reason": "platform_endpoint", "path": "allow[1]"}
    assert chutes_env.requests == []


async def test_an_unconfigured_client_leaves_the_platform_fqdn_to_the_api(chutes_env) -> None:
    """Unconfigured client: the local check passes; exactly one create reaches the fake API, which
    (as the sandbox API does) answers 400 ``egress_policy_invalid``/``platform_endpoint`` before any
    allocation (no sandbox, no id); the client raises it as a pre-start request error."""
    runtime = ChutesRuntime(ChutesConfig(allow=["pypi.org", _platform_fqdn()]))
    with pytest.raises(core.ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "egress_policy_invalid"
    assert info.value.details["reason"] == "platform_endpoint"
    assert not info.value.retryable and runtime.sandbox_id is None
    assert len(chutes_env.calls("POST", "/v1/sandboxes")) == 1 and chutes_env.sandboxes == {}
    # Besides the create, only the image-identity reads and the catalog statement that signs
    # GET /v1/sets reached the API.
    assert [r["route"] for r in chutes_env.requests] == [
        "/v1/sets",
        "/v1/sets/statement",
        "/v1/images",
        "/v1/sandboxes",
    ]


def test_configure_and_the_platform_setting_leave_each_other_unchanged(
    configured_platform,
) -> None:
    """Like the capacity wait, the document sits outside ``configure()``: configure() clears
    only its own defaults, and the document survives it."""
    from chutes_sandboxes import plans

    rt.configure(allow=["pypi.org"])
    try:
        assert plans.platform_endpoints() == configured_platform
        assert ChutesConfig().allow == ["pypi.org"]
    finally:
        rt.configure()


# ------------------------------------------------------------------- direct image identities

REGEX_SHA = "a" * 64


def _list_build(stack, task_id: str, sha: str, upstream: str) -> None:
    tb2 = next(s for s in stack.task_list["sets"] if s["set_id"] == "terminal-bench-2")
    tb2["tasks"].append(
        {
            "task_id": task_id,
            "image": {
                "repository": f"sandbox/tasks/terminal-bench-2/{task_id}/agent_ready",
                "manifest_digest": "sha256:" + "2" * 64,
                "build_record_sha256": sha,
                "upstream_reference": upstream,
            },
            "grader_image": None,
            "evidence": None,
        }
    )


async def test_an_upstream_reference_of_a_listed_build_sends_its_record_sha(chutes_env) -> None:
    """``image="alexgshaw/regex-log:20251031"`` with a listed build whose upstream_reference is
    ``docker.io/alexgshaw/regex-log:20251031`` (the sandbox API's normalisation) sends that record
    sha."""
    from tests.conftest import EARLIER_TASK_LIST

    chutes_env.task_list = json.loads(
        EARLIER_TASK_LIST.read_text()
    )  # no build lists that reference
    _list_build(chutes_env, "regex-x", REGEX_SHA, "docker.io/alexgshaw/regex-log:20251031")
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], image="alexgshaw/regex-log:20251031"))
    await runtime.start()
    (body,) = [json.loads(r["body"]) for r in chutes_env.calls("POST", "/v1/sandboxes")]
    assert body["build_ref"] == REGEX_SHA and "image" not in body
    await runtime.teardown()


@pytest.mark.parametrize("which", ["python", "import"])
async def test_other_references_go_as_their_admitted_digest(chutes_env, which) -> None:
    """``python:3.12-slim`` and another import's reference (an import entry, not a build) go as
    the unique admitted import's ``repository@digest``."""
    if which == "python":
        reference, (row,) = "python:3.12-slim", chutes_env.images
    else:
        reference = "docker.io/library/ubuntu:24.04"
        row = {
            "source_reference": reference,
            "repository": "sandbox/docker.io/library/ubuntu",
            "manifest_digest": "sha256:" + "4" * 64,
        }
        chutes_env.images.append(row)
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], image=reference))
    await runtime.start()
    (body,) = [json.loads(r["body"]) for r in chutes_env.calls("POST", "/v1/sandboxes")]
    assert body["image"] == f"{row['repository']}@{row['manifest_digest']}"
    assert "build_ref" not in body
    await runtime.teardown()


async def test_an_ambiguous_upstream_reference_makes_no_create(chutes_env) -> None:
    _list_build(chutes_env, "regex-x", REGEX_SHA, "docker.io/alexgshaw/regex-log:20251031")
    _list_build(chutes_env, "regex-y", "b" * 64, "docker.io/alexgshaw/regex-log:20251031")
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], image="alexgshaw/regex-log:20251031"))
    with pytest.raises(core.ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "image_ambiguous"
    assert chutes_env.calls("POST", "/v1/sandboxes") == [] and runtime.sandbox_id is None


async def test_a_failed_sets_read_is_a_retryable_pre_start_fault(chutes_env) -> None:
    chutes_env.faults.status_once[("GET", "/v1/sets")] = [(500, "internal_error", False, {})] * 5
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.retryable and isinstance(info.value, SandboxError)
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_an_unsigned_task_list_is_a_retryable_pre_start_fault(chutes_env) -> None:
    """A catalog statement signed for another stack's origin is
    ``catalog_unsigned``, raised as verifiers' ``SandboxError`` before any create."""
    chutes_env.catalog_audience = "https://sandbox.chutes.ai"
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "catalog_unsigned" and info.value.retryable
    assert isinstance(info.value, SandboxError)
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_build_ref_as_a_record_sha_skips_the_lookup(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], build_ref=REGEX_SHA))
    await runtime.start()
    (body,) = [json.loads(r["body"]) for r in chutes_env.calls("POST", "/v1/sandboxes")]
    assert body["build_ref"] == REGEX_SHA
    assert chutes_env.calls("GET", "/v1/sets") == []
    await runtime.teardown()


# ------------------------------------------------------- the capacity wait is a client setting


def test_configure_and_the_capacity_wait_leave_each_other_unchanged(chutes_env) -> None:
    """``configure(allow=...)`` after ``set_capacity_wait(30)`` leaves the wait at 30, and
    ``set_capacity_wait`` leaves configure()'s defaults unchanged; the 2-line swap's runtime
    takes the module setting."""
    from chutes_sandboxes import client as client_mod

    client_mod.set_capacity_wait(30)
    rt.configure(allow=["pypi.org"], lifetime_seconds=900)
    try:
        runtime = ChutesRuntime(ChutesConfig())
        assert runtime._client_or_new().capacity_wait_seconds == 30.0
        client_mod.set_capacity_wait(45)
        config = ChutesConfig()
        assert config.allow == ["pypi.org"] and config.lifetime_seconds == 900
        assert ChutesRuntime(config)._client_or_new().capacity_wait_seconds == 45.0
    finally:
        rt.configure()


async def test_a_capacity_refusal_with_a_zero_bound_is_a_pre_start_fault(chutes_env) -> None:
    """Bound 0: the refusal is raised after the request's own resends, no sandbox exists, and
    the failure is a retryable pre-start ``ChutesPlatformFault`` (the harness decides on a
    retry)."""
    from chutes_sandboxes import client as client_mod

    client_mod.set_capacity_wait(0)
    chutes_env.faults.status_once[("POST", "/v1/sandboxes")] = [
        (503, "capacity_unavailable", True, {})
    ] * 5
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    runtime._client_or_new().backoff_base = 0.0
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "capacity_unavailable" and info.value.retryable
    assert chutes_env.sandboxes == {} and runtime.sandbox_id is None


async def test_an_out_of_range_capacity_variable_is_refused_before_any_request(
    chutes_env, monkeypatch
) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_CAPACITY_WAIT", "7200")
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    with pytest.raises(ValueError, match="CHUTES_SANDBOX_CAPACITY_WAIT"):
        await runtime.start()
    assert chutes_env.requests == []


# ----------------------------------------------------------------------- run_background

PROCESSES = "/v1/sandboxes/{id}/processes"


async def _log_text(stack, sandbox_id: str, path: str, expected: str) -> str:
    text = ""
    async with asyncio.timeout(30):
        while expected not in text:
            await asyncio.sleep(0.05)
            target = stack.sandboxes[sandbox_id].root / path.lstrip("/")
            text = target.read_text() if target.exists() else ""
    return text


async def _all_finished(stack, sandbox_id: str) -> None:
    """Every process the test started has exited (none outlives the test's loop)."""
    entries = [e for pid, e in stack.sandboxes[sandbox_id].processes.items() if "proc-" in pid]
    async with asyncio.timeout(30):
        while not all(entry["task"].done() for entry in entries):
            await asyncio.sleep(0.05)


async def test_run_background_sends_argv_env_cwd_and_log_path_under_a_fresh_key(
    chutes_env,
) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], workdir="/app"))
    await runtime.start()
    runtime.env = {"TASK": "t1"}  # the task's runtime-wide environment joins each process's
    argv = ["sh", "-c", 'echo "$TASK $STEP in $(pwd)"']
    await runtime.run_background(argv, {"STEP": "s1"}, "/app/bg.log")
    await runtime.run_background(["true"], {}, "/app/second.log")
    posts = chutes_env.calls("POST", PROCESSES)
    assert len(posts) == 2
    assert json.loads(posts[0]["body"]) == {
        "argv": argv,
        "cwd": "/app",
        "log_path": "/app/bg.log",
        "env": {"TASK": "t1", "STEP": "s1"},
    }
    keys = [post["idempotency_key"] for post in posts]
    assert all(keys) and keys[0] != keys[1]  # one key per process start
    await _all_finished(chutes_env, runtime.sandbox_id)
    assert await _log_text(chutes_env, runtime.sandbox_id, "/app/bg.log", "\n") == "t1 s1 in /app\n"
    await runtime.teardown()  # nothing recorded: the terminal check passes
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


async def test_run_background_refuses_a_secret_env_and_sends_nothing(
    chutes_env, monkeypatch
) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_ENV_ALLOW", "AUTHORIZATION")
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.run_background(["true"], {"X": f"Bearer {PASSWORD}"}, "/app/bg.log")
    assert info.value.error_code == "secret_env_refused" and PASSWORD not in str(info.value)
    assert chutes_env.calls("POST", PROCESSES) == []
    with pytest.raises(ChutesScoredFailure):  # recorded: nothing more runs in the sandbox
        await runtime.run_background(["true"], {}, "/app/bg.log")
    assert chutes_env.calls("POST", PROCESSES) == []
    with pytest.raises(ChutesScoredFailure):
        await runtime.teardown()
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


@pytest.mark.parametrize(
    "fault",
    [
        ("status", 409, "sandbox_not_running"),
        ("status", 502, "transcript_unavailable"),
        ("lost", None, "transport_error"),
    ],
)
async def test_a_failed_process_start_after_the_start_is_a_scored_failure(
    chutes_env, fault
) -> None:
    kind, status, code = fault
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    assert runtime.candidate_started is True
    runtime._client_or_new().max_attempts = 1  # the fault reaches the runtime
    if kind == "status":
        chutes_env.faults.status_once[("POST", PROCESSES)] = [(status, code, status >= 500, {})]
    else:
        chutes_env.faults.drop_reply_once[("POST", PROCESSES)] = 1
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.run_background(["true"], {}, "/app/bg.log")
    assert info.value.error_code == code and info.value.sandbox_id == runtime.sandbox_id
    assert not isinstance(info.value, ChutesPlatformFault)
    with pytest.raises(ChutesScoredFailure):  # recorded: the next operation sends nothing
        await runtime.run(["true"], {})
    with pytest.raises(ChutesScoredFailure):
        await runtime.teardown()
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


async def test_a_failed_process_start_in_the_setup_phase_is_a_platform_fault(chutes_env) -> None:
    """The contrast: before the agent's start (the flag known false) the same refusal is a
    retryable platform fault, and it becomes scored once the flag is no longer false."""
    runtime = ChutesRuntime(ChutesConfig(allow=[], setup_allow=[]))
    await runtime.start()
    assert runtime.candidate_started is False
    chutes_env.faults.status_once[("POST", PROCESSES)] = [(409, "sandbox_not_running", False, {})]
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.run_background(["true"], {}, "/app/bg.log")
    assert info.value.error_code == "sandbox_not_running" and info.value.retryable
    with pytest.raises(ChutesPlatformFault):
        await runtime.teardown()
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


async def test_a_cancelled_run_deletes_its_own_exec_id(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    task = asyncio.ensure_future(runtime.run(["bash", "-c", "sleep 30"], {}))
    async with asyncio.timeout(30):
        while not chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")[1:]:
            await asyncio.sleep(0.05)
    exec_id = json.loads(chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")[-1]["body"])["exec_id"]
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    (delete,) = chutes_env.calls("DELETE", "/v1/sandboxes/{id}/processes/{id}")
    assert delete["path"] == f"/v1/sandboxes/{runtime.sandbox_id}/processes/{exec_id}"
    assert chutes_env.sandboxes[runtime.sandbox_id].processes[exec_id].get("killed") is True
    await runtime.teardown()


# ---------------------------------------------------- verifiers 0.4.0's runtime contract too
# These run under verifiers 0.4.0 (envs/verifiers).

FILES = "/v1/sandboxes/{id}/files"


async def test_a_capped_read_transfers_nothing_over_the_cap_and_leaves_the_sandbox_usable(
    chutes_env,
) -> None:
    """verifiers 0.4.0's ``read(path, max_bytes)`` calls ``_read(path, max_bytes + 1)`` and wants
    the cap enforced before the transfer: ``GET /stat`` first, and a larger file is refused
    (``payload_too_large``) with no ``GET /files``. Raised, never recorded: a file within the cap
    reads as before, verifiers' own capped ``read`` refuses the larger one in either version,
    and the terminal check still passes."""
    runtime = ChutesRuntime(ChutesConfig(allow=[]))
    await runtime.start()
    await runtime.write("/app/big.bin", b"x" * 11)
    await runtime.write("/app/fits.bin", b"y" * 10)
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime._read("/app/big.bin", max_bytes=10)
    assert info.value.error_code == "payload_too_large" and "'/app/big.bin'" in info.value.message
    assert not chutes_env.calls("GET", FILES)
    assert await runtime._read("fits.bin", max_bytes=10) == b"y" * 10  # relative: the workdir
    with pytest.raises(SandboxError):
        await runtime.read("/app/big.bin", max_bytes=10)
    assert await runtime.read("/app/fits.bin", max_bytes=10) == b"y" * 10
    assert (await runtime.run(["true"], {})).exit_code == 0
    await runtime.teardown()  # no raise: nothing was recorded
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"


async def test_a_file_that_grew_past_the_cap_since_its_stat_is_refused(
    chutes_env, monkeypatch
) -> None:
    """The size check and the transfer are two requests: bytes over the cap that arrive anyway
    are refused too (the transfer is logged, as every recorded operation is)."""
    runtime = ChutesRuntime(ChutesConfig(allow=[]))
    await runtime.start()
    await runtime.write("/app/grows.log", b"z" * 64)
    client = runtime._client_or_new()
    stat = client.stat

    async def stale_stat(sandbox_id: str, path: str) -> dict:
        return {**(await stat(sandbox_id, path)), "size": 4}

    monkeypatch.setattr(client, "stat", stale_stat)
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime._read("/app/grows.log", max_bytes=8)
    assert info.value.error_code == "payload_too_large"
    gets = [entry for entry in runtime.call_log() if entry["op"] == "file_get"]
    assert [(entry["path"], entry["bytes"]) for entry in gets] == [("/app/grows.log", 64)]
    await runtime.teardown()


async def test_expose_is_refused_a_sandbox_publishes_no_port(chutes_env) -> None:
    """verifiers 0.4.0's default ``expose`` names the port on this host's loopback, which for a
    sandbox is another machine's port; 0.3.1's returned ``None``. Refused, with no request."""
    runtime = ChutesRuntime(ChutesConfig(allow=[]))
    await runtime.start()
    sent = len(chutes_env.requests)
    with pytest.raises(ChutesRequestError) as info:
        await runtime.expose(8000)
    assert info.value.error_code == "harness_unsupported" and not info.value.retryable
    assert "8000" in info.value.message and len(chutes_env.requests) == sent
    await runtime.teardown()


def test_grading_allow_compiles_a_grading_phase_within_the_agent_phase() -> None:
    """``grading_allow`` (VERIF04) maps as ``allow`` does, into the grading phase only: exactly
    those hosts, ``[]`` for none, within the agent phase (``allow`` and ``host_routes``). Unset,
    there is no grading phase."""
    pypi = ["pypi.org", "files.pythonhosted.org"]
    plan = compile_plan(
        ChutesConfig(allow=[*pypi, "github.com"], setup_allow=[], grading_allow=pypi), environ={}
    )
    assert plan["grading"] == {"allow": plans.verifiers_rules(pypi, [])}
    assert plan["agent"]["allow"] == plans.verifiers_rules([*pypi, "github.com"], [])
    assert compile_plan(ChutesConfig(allow=pypi), environ={})["grading"] is None
    assert compile_plan(ChutesConfig(allow=pypi, grading_allow=[]), environ={})["grading"] == {
        "allow": []
    }
    routed = ChutesConfig(
        allow=[], host_routes=["evals.example.com"], grading_allow=["https://evals.example.com"]
    )
    assert compile_plan(routed, environ={})["grading"]["allow"] == [
        {"host": "evals.example.com", "ports": [443]}
    ]
    suffix = ChutesConfig(allow=["*.example.com"], grading_allow=["api.example.com"])
    assert compile_plan(suffix, environ={})["grading"]["allow"][0]["host"] == "api.example.com"


@pytest.mark.parametrize(
    ("allow", "grading_allow", "reason", "path"),
    [
        (["*"], ["*"], "not_hostname", "grading_allow[0]"),
        (["pypi.org"], ["pypi.org", "*:443"], "not_hostname", "grading_allow[1]"),
        ([], ["pypi.org"], "grading_not_contained", "grading_allow[0]"),
        (["https://pypi.org"], ["pypi.org"], "grading_not_contained", "grading_allow[0]"),
        (
            ["pypi.org"],
            ["pypi.org", "files.pythonhosted.org"],
            "grading_not_contained",
            "grading_allow[1]",
        ),
    ],
    ids=["star", "star-port", "outside-none", "wider-ports", "outside-host"],
)
async def test_grading_allow_never_widens_and_never_is_star(
    chutes_env, allow, grading_allow, reason, path
) -> None:
    """Egress never widens once the agent may have run and never becomes ``*``: a
    ``grading_allow`` entry that is ``*`` or outside the agent phase is refused before any
    request, naming the entry."""
    runtime = ChutesRuntime(ChutesConfig(allow=allow, grading_allow=grading_allow))
    with pytest.raises(core.ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "egress_policy_invalid"
    assert info.value.details == {"reason": reason, "path": path}
    assert "grading_allow" in info.value.message
    assert chutes_env.requests == [] and runtime.sandbox_id is None


def test_grading_allow_stays_within_the_egress_narrowing() -> None:
    """``CHUTES_SANDBOX_EGRESS`` narrows the agent phase, and the grading phase lies within it."""
    config = ChutesConfig(allow=["*"], grading_allow=["pypi.org"])
    plan = compile_plan(config, environ={"CHUTES_SANDBOX_EGRESS": "pypi.org"})
    assert plan["grading"] == {"allow": [{"host": "pypi.org", "ports": [80, 443]}]}
    with pytest.raises(core.ChutesRequestError) as info:
        compile_plan(config, environ={"CHUTES_SANDBOX_EGRESS": "github.com"})
    assert info.value.details["reason"] == "grading_not_contained"


async def test_verifiers_provisioning_builds_a_chutes_runtime_only_inside_it(
    chutes_env, runtime_selection
) -> None:
    """verifiers' ``provision_runtime`` (Harbor's separate verifier box) builds through
    ``make_runtime``. Before ``verifiers_provisioning`` a ``ChutesConfig`` is no ``ChutesRuntime``
    there (0.3.1: its ``SubprocessRuntime``, on this host; 0.4.0: an unknown type). Inside it the
    box is a sandbox, created with the given env and deleted on exit. Outside it, once installed,
    a ``ChutesConfig`` is refused at construction with no request (a ``Rollout`` that builds its
    own runtime only logs a failed teardown), and still reads as not local. Other configs keep
    verifiers' choice, and a second use installs nothing new."""
    vr = runtime_selection
    config = ChutesConfig(allow=[])
    try:
        before = vr._runtime_cls(config)
    except KeyError:
        before = None
    assert before is not ChutesRuntime
    with rt.verifiers_provisioning():
        chooser = vr._runtime_cls
        assert chooser(config) is ChutesRuntime
        async with vr.provision_runtime(config, env={"TASK_VAR": "1"}) as runtime:
            assert isinstance(runtime, ChutesRuntime)
            assert (await runtime.run(["sh", "-c", "echo $TASK_VAR"], {})).stdout == "1\n"
    (body,) = chutes_env.sandbox_bodies()
    assert body["env"] == {"TASK_VAR": "1"}
    assert chutes_env.sandboxes[runtime.sandbox_id].state == "closed"
    sent = len(chutes_env.requests)
    with pytest.raises(ChutesRequestError) as info:
        vr.make_runtime(config)
    assert info.value.error_code == "harness_unsupported"
    assert "verifiers_provisioning()" in info.value.message and "runtime=" in info.value.message
    assert len(chutes_env.requests) == sent
    assert vr.runtime_is_local(config) is False
    assert vr._runtime_cls is chooser and chooser(vr.SubprocessConfig()) is vr.SubprocessRuntime
    with rt.verifiers_provisioning():
        assert vr._runtime_cls is chooser


async def test_verifiers_provisioning_holds_only_in_its_own_task(
    chutes_env, runtime_selection
) -> None:
    """The block reaches the task that entered it and the tasks it starts, never a concurrent
    one: a rollout running beside a grade still cannot build its own ``ChutesRuntime``."""
    vr = runtime_selection
    config = ChutesConfig(allow=[])
    release = asyncio.Event()

    async def grade() -> list[type]:
        with rt.verifiers_provisioning():
            await release.wait()

            async def pick() -> type:
                return vr._runtime_cls(config)

            return [vr._runtime_cls(config), await asyncio.create_task(pick())]

    task = asyncio.create_task(grade())
    await asyncio.sleep(0)  # the grade runs to its wait, inside the block
    if task.done():
        task.result()  # the grade's own failure, if it never got there
    with pytest.raises(ChutesRequestError):
        vr.make_runtime(config)
    release.set()
    assert await task == [ChutesRuntime, ChutesRuntime]
    assert vr._runtime_cls(config) is rt.UnscopedChutesRuntime
    assert chutes_env.requests == []


# ---------------------------------------------------------------- ChutesConfig(tee=...)

ATTESTATION = "/v1/sandboxes/{id}/attestation"


async def test_the_config_asks_for_its_tee_and_any_sends_none(chutes_env, monkeypatch) -> None:
    """``ChutesConfig(tee=...)``, else ``configure(tee=...)``, else ``CHUTES_SANDBOX_TEE``,
    else ``any``, which is sent as no ``tee``; each sandbox is bound in the TEE asked for and
    its terminal check passes."""
    configs = [ChutesConfig(allow=[], tee="sev-snp")]
    monkeypatch.setenv("CHUTES_SANDBOX_TEE", "sev-snp")
    configs.append(ChutesConfig(allow=[]))
    rt.configure(tee="tdx")
    try:
        configs.append(ChutesConfig(allow=[]))
    finally:
        rt.configure()
    monkeypatch.delenv("CHUTES_SANDBOX_TEE")
    configs += [ChutesConfig(allow=[], tee="any"), ChutesConfig(allow=[])]
    assert [config.tee for config in configs] == ["sev-snp", "sev-snp", "tdx", "any", "any"]
    for config in configs:
        runtime = ChutesRuntime(config)
        await runtime.start()
        await runtime.teardown()
    sent = [body.get("tee") for body in chutes_env.sandbox_bodies()]
    assert sent == ["sev-snp", "sev-snp", "tdx", None, None]
    bound = [sbx.tee_type for sbx in chutes_env.sandboxes.values()]
    assert bound == ["sev-snp", "sev-snp", "tdx", "tdx", "tdx"]
    assert len(chutes_env.calls("GET", ATTESTATION)) == 5  # one per terminal check


def test_an_invalid_tee_is_refused_at_construction(monkeypatch) -> None:
    with pytest.raises(ValueError):
        ChutesConfig(allow=[], tee="snp")
    monkeypatch.setenv("CHUTES_SANDBOX_TEE", "TDX")
    with pytest.raises(ValueError, match="CHUTES_SANDBOX_TEE"):
        ChutesConfig(allow=[])


async def test_a_sandbox_bound_in_another_tee_is_closed_before_anything_runs(chutes_env) -> None:
    """A create answered with another ``tee_type``: deleted at once, ``tee_mismatch``, a
    pre-start (retryable) fault; not even the workdir's exec is sent."""
    chutes_env.faults.bind_tee = "tdx"
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], tee="sev-snp"))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.error_code == "tee_mismatch" and info.value.retryable
    assert isinstance(info.value, SandboxError)  # verifiers-flavoured
    assert chutes_env.sandboxes[runtime.sandbox_id].deleted
    assert chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []
    with pytest.raises(ChutesPlatformFault):
        await runtime.teardown()


async def test_a_tee_the_stack_does_not_offer_is_a_request_error(chutes_env) -> None:
    chutes_env.offered_tees = ("tdx",)
    runtime = ChutesRuntime(ChutesConfig(allow=[], tee="sev-snp"))
    with pytest.raises(ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "tee_not_offered" and chutes_env.sandboxes == {}


@pytest.mark.parametrize(
    ("setup", "fault"), [(False, ChutesScoredFailure), (True, ChutesPlatformFault)]
)
async def test_a_signed_session_in_another_tee_is_closed_before_use(
    chutes_env, setup, fault
) -> None:
    """Where the attestation is read: the signed session names another TEE than the view
    (``tee_mismatch``), classified as the start's other failures: scored once the candidate may have
    started, a platform fault while it is known not to. It is read once the attestation is verified,
    before the sandbox's first use (one read, for the TEE and the boundary): the sandbox is closed
    before anything runs in it, and the terminal check does not read it again."""
    chutes_env.faults.session_tee = "sev-snp"
    config = ChutesConfig(allow=[], setup_allow=[] if setup else None, tee="tdx")
    runtime = ChutesRuntime(config)
    with pytest.raises(fault) as info:
        await runtime.start()
    assert type(info.value) is fault and info.value.error_code == "tee_mismatch"
    assert "the sandbox view names tdx, and its signed session sev-snp" in info.value.message
    assert chutes_env.sandboxes[runtime.sandbox_id].deleted
    assert chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") == []
    with pytest.raises(fault):
        await runtime.teardown()
    assert len(chutes_env.calls("GET", ATTESTATION)) == 1


async def test_an_unreadable_attestation_view_leaves_the_verdict_unbound(chutes_env) -> None:
    """An attestation view that cannot be read before an isolated sandbox's first use is left
    to the terminal check, which reads it again; unreadable there too, the verdict is unbound."""
    runtime = ChutesRuntime(ChutesConfig(allow=["*"], tee="tdx"))
    runtime._client_or_new().max_attempts = 1
    reads = chutes_env.faults.sequence[("GET", ATTESTATION)] = ["500:internal_error"] * 2
    await runtime.start()
    assert len(reads) == 1  # one unreadable read, before use
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime.teardown()
    assert info.value.error_code == "verdict_unbound" and reads == []


async def test_a_hosted_runtime_asks_for_no_tee_and_is_checked_by_its_run(
    chutes_env, monkeypatch
) -> None:
    from chutes_sandboxes.credentials import HOLDER
    from chutes_sandboxes.plans import hosted_plan
    from tests.fakes.fake_api import RUNNER_TOKEN

    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    monkeypatch.setenv("CHUTES_SANDBOX_TEE", "sev-snp")
    HOLDER.set_token(RUNNER_TOKEN)
    chutes_env.faults.session_tee = "sev-snp"  # would fail a direct sandbox's terminal check
    run = {"run_id": "run-1", "trial_id": "trial-1", "role": "agent"}
    plan = hosted_plan("harbor", "agent", "shared", [])
    runtime = ChutesRuntime(ChutesConfig(image="python:3.12-slim", run=run, egress_plan=plan))
    await runtime.start()
    await runtime.teardown()
    (body,) = chutes_env.sandbox_bodies()
    assert "tee" not in body and chutes_env.calls("GET", ATTESTATION) == []


# ------------------------------------------------------------- a background process's output

PROCESS_VIEW = "/v1/sandboxes/{id}/processes/{id}"
OUTPUTS = "/v1/sandboxes/{id}/outputs/{id}"


async def _background(chutes_env, runtime, argv: list[str], log: str = "/app/bg.log") -> str:
    await runtime.run_background(argv, {}, log)
    await _all_finished(chutes_env, runtime.sandbox_id)
    return runtime._background[log if log.startswith("/") else f"/app/{log}"]


async def test_a_background_log_is_read_as_sandboxd_captured_it(chutes_env) -> None:
    """``read`` of a background process's log, once the process has exited and the API has
    stored its streams: ``GET .../processes/{id}``, then each stream by digest; no file read.
    The bytes are standard output then standard error, the call log binds them to the
    ``process_exit`` record, and the terminal check passes."""
    import hashlib

    runtime = ChutesRuntime(ChutesConfig(allow=["*"], workdir="/app"))
    await runtime.start()
    process_id = await _background(
        chutes_env, runtime, ["sh", "-c", "echo out; echo err >&2"], "bg.log"
    )
    data = await runtime.read("bg.log")  # relative: the workdir, as the log path is
    assert data == b"out\nerr\n"
    assert [c["path"] for c in chutes_env.calls("GET", PROCESS_VIEW)] == [
        f"/v1/sandboxes/{runtime.sandbox_id}/processes/{process_id}"
    ]
    assert len(chutes_env.calls("GET", OUTPUTS)) == 2 and not chutes_env.calls("GET", FILES)
    entry = runtime.call_log()[-1]
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    exit_seq = sbx.processes[process_id]["exit_seq"]
    assert entry == {
        "op": "process_exit",
        "seq": exit_seq,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "argv": None,
        "path": "/app/bg.log",
    }
    await runtime.teardown()


async def test_an_empty_stream_is_not_fetched(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    await _background(chutes_env, runtime, ["sh", "-c", "echo only-out"])
    assert await runtime.read("/app/bg.log") == b"only-out\n"
    assert len(chutes_env.calls("GET", OUTPUTS)) == 1
    await runtime.teardown()


async def test_a_running_process_log_is_read_from_the_file(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    await runtime.run_background(["sh", "-c", "sleep 30"], {}, "/app/bg.log")
    try:
        chutes_env.write_file(runtime.sandbox_id, "/app/bg.log", b"so far\n")
        assert await runtime.read("/app/bg.log") == b"so far\n"
        assert len(chutes_env.calls("GET", PROCESS_VIEW)) == 1
        assert len(chutes_env.calls("GET", FILES)) == 1 and not chutes_env.calls("GET", OUTPUTS)
    finally:  # the delete ends the process: none outlives the test's loop
        await runtime.teardown()


@pytest.mark.parametrize(
    "unavailable",
    ["view_405", "view_403", "view_502", "unstored", "outputs_404"],
)
async def test_unavailable_stored_output_falls_back_to_the_log_file(
    chutes_env, unavailable
) -> None:
    """The view cannot be read (an API without the route answers 405; a reader the API
    refuses, 403; a sandboxd before background capture, 502 ``transcript_unavailable``), the
    streams stay unstored over the view's re-reads, or a stream cannot be read: the log file in
    the container is read, as before. Nothing is recorded as the sandbox's failure."""
    from chutes_sandboxes import client as client_mod

    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    client = runtime._client_or_new()
    client.max_attempts = 1
    sleeps: list[float] = []

    async def no_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    client._sleep = no_sleep
    await _background(chutes_env, runtime, ["sh", "-c", "echo out"])
    if unavailable == "view_405":
        chutes_env.faults.status_once[("GET", PROCESS_VIEW)] = [
            (405, "method_not_allowed", False, {})
        ]
    elif unavailable == "view_403":
        chutes_env.faults.status_once[("GET", PROCESS_VIEW)] = [(403, "forbidden", False, {})]
    elif unavailable == "view_502":
        chutes_env.faults.status_once[("GET", PROCESS_VIEW)] = [
            (502, "transcript_unavailable", False, {})
        ]
    elif unavailable == "unstored":
        chutes_env.faults.process_outputs_unstored = 5
    else:
        chutes_env.faults.sequence[("GET", OUTPUTS)] = ["404:output_not_found"]
    assert await runtime.read("/app/bg.log") == b"out\n"  # the file's copy
    assert len(chutes_env.calls("GET", FILES)) == 1
    reads = client_mod.PROCESS_VIEW_READS if unavailable == "unstored" else 1
    assert len(chutes_env.calls("GET", PROCESS_VIEW)) == reads
    assert sleeps == [client_mod.PROCESS_VIEW_POLL_SECONDS] * (reads - 1)
    # A later read does not pay for it again. An API that refused the
    # view or a stream for good is not asked again; streams that stayed unstored over a full
    # poll are asked for once more, without waiting.
    assert await runtime.read("/app/bg.log") == b"out\n"
    assert len(chutes_env.calls("GET", FILES)) == 2
    again = 1 if unavailable == "unstored" else 0
    assert len(chutes_env.calls("GET", PROCESS_VIEW)) == reads + again
    assert sleeps == [client_mod.PROCESS_VIEW_POLL_SECONDS] * (reads - 1)
    assert (await runtime.run(["true"], {})).exit_code == 0  # still usable
    await runtime.teardown()


@pytest.mark.parametrize(
    "transient",
    ["view_429", "view_500", "view_proxy_502", "outputs_504"],
)
async def test_a_transient_refusal_of_stored_output_reads_the_file_only_that_once(
    chutes_env, transient
) -> None:
    """A refusal that can pass, left after the client's own resends (a
    retryable 429, a 500, a proxy's bare 502 or a 504, on the view or a stream), reads the log
    file for that read only. A later read asks for the view again and returns the stored
    streams, not the file the workload has rewritten since."""
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    client = runtime._client_or_new()
    client.max_attempts = 1

    async def no_sleep(seconds: float) -> None:
        return None

    client._sleep = no_sleep
    await _background(chutes_env, runtime, ["sh", "-c", "echo out"])
    if transient == "view_429":
        chutes_env.faults.status_once[("GET", PROCESS_VIEW)] = [
            (429, "too_many_operations", True, {})
        ]
    elif transient == "view_500":
        chutes_env.faults.status_once[("GET", PROCESS_VIEW)] = [(500, "internal_error", False, {})]
    elif transient == "view_proxy_502":
        chutes_env.faults.bare_status_once[("GET", PROCESS_VIEW)] = [502]
    else:
        chutes_env.faults.sequence[("GET", OUTPUTS)] = ["504:http_504"]
    assert await runtime.read("/app/bg.log") == b"out\n"  # the file's copy, this once
    assert len(chutes_env.calls("GET", FILES)) == 1
    assert runtime.call_log()[-1]["op"] == "file_get"
    chutes_env.write_file(runtime.sandbox_id, "/app/bg.log", b"rewritten\n")
    views = len(chutes_env.calls("GET", PROCESS_VIEW))
    assert await runtime.read("/app/bg.log") == b"out\n"  # asked again: the stored streams
    assert len(chutes_env.calls("GET", PROCESS_VIEW)) == views + 1
    assert len(chutes_env.calls("GET", FILES)) == 1
    assert runtime.call_log()[-1]["op"] == "process_exit"
    assert (await runtime.run(["true"], {})).exit_code == 0  # still usable
    await runtime.teardown()


async def test_streams_stored_after_a_full_poll_are_read_by_a_later_read(chutes_env) -> None:
    """After streams stayed unstored over one read's full poll, each later
    read reads the view once, without waiting (the file while they stay unstored), and returns
    the stored streams once the API holds them, not the file the workload has rewritten."""
    from chutes_sandboxes import client as client_mod

    reads, poll = client_mod.PROCESS_VIEW_READS, client_mod.PROCESS_VIEW_POLL_SECONDS
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    client = runtime._client_or_new()
    sleeps: list[float] = []

    async def no_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    client._sleep = no_sleep
    await _background(chutes_env, runtime, ["sh", "-c", "echo out"])
    chutes_env.faults.process_outputs_unstored = reads + 1
    assert await runtime.read("/app/bg.log") == b"out\n"  # the file, after a full poll
    assert len(chutes_env.calls("GET", PROCESS_VIEW)) == reads
    chutes_env.write_file(runtime.sandbox_id, "/app/bg.log", b"rewritten\n")
    assert await runtime.read("/app/bg.log") == b"rewritten\n"  # one view, still unstored
    assert len(chutes_env.calls("GET", PROCESS_VIEW)) == reads + 1
    assert await runtime.read("/app/bg.log") == b"out\n"  # one view, now stored
    assert len(chutes_env.calls("GET", PROCESS_VIEW)) == reads + 2
    assert len(chutes_env.calls("GET", FILES)) == 2 and len(chutes_env.calls("GET", OUTPUTS)) == 1
    assert sleeps == [poll] * (reads - 1)
    assert runtime.call_log()[-1]["op"] == "process_exit"
    await runtime.teardown()


async def test_a_truncated_stream_reads_the_log_file(chutes_env) -> None:
    """sandboxd stores at most 64 MiB of each stream (``truncated`` true,
    ``total_bytes`` all it read) but feeds every byte to the log file, so a log whose stored
    stream was cut is read from the file, which holds it all; later reads go to the file
    without asking for the view again."""
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    chutes_env.faults.process_stream_cap = 4
    await _background(chutes_env, runtime, ["sh", "-c", "echo 0123456789; echo ab >&2"])
    assert await runtime.read("/app/bg.log") == b"0123456789\nab\n"
    assert len(chutes_env.calls("GET", PROCESS_VIEW)) == 1 and not chutes_env.calls("GET", OUTPUTS)
    assert runtime.call_log()[-1]["op"] == "file_get"
    assert await runtime._read("/app/bg.log", max_bytes=14) == b"0123456789\nab\n"
    assert len(chutes_env.calls("GET", PROCESS_VIEW)) == 1
    assert len(chutes_env.calls("GET", FILES)) == 2
    await runtime.teardown()


async def test_a_capped_read_of_stored_output_transfers_nothing_over_the_cap(chutes_env) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    await _background(chutes_env, runtime, ["sh", "-c", "echo 12345; echo 678 >&2"])
    with pytest.raises(ChutesScoredFailure) as info:
        await runtime._read("/app/bg.log", max_bytes=9)
    assert info.value.error_code == "payload_too_large"
    assert not chutes_env.calls("GET", OUTPUTS) and not chutes_env.calls("GET", FILES)
    assert await runtime._read("/app/bg.log", max_bytes=10) == b"12345\n678\n"
    await runtime.teardown()  # the refusal was not recorded


async def test_a_log_path_two_processes_share_is_read_from_the_file(chutes_env) -> None:
    """The file holds both processes' output; either one's stored streams alone would not."""
    runtime = ChutesRuntime(ChutesConfig(allow=["*"]))
    await runtime.start()
    await runtime.run_background(["sh", "-c", "echo first"], {}, "/app/bg.log")
    await _all_finished(chutes_env, runtime.sandbox_id)
    await runtime.run_background(["sh", "-c", "echo second"], {}, "/app/bg.log")
    await _all_finished(chutes_env, runtime.sandbox_id)
    assert await runtime.read("/app/bg.log") == b"first\nsecond\n"
    assert not chutes_env.calls("GET", PROCESS_VIEW) and len(chutes_env.calls("GET", FILES)) == 1
    await runtime.teardown()


# ---------------------------------------------- section 1's rule, as a harness applies it


class FailedSample(Exception):  # noqa: N818 - a harness's scored failure
    """Scored as a failure; never retried."""


class RetryableSample(Exception):  # noqa: N818
    """May be retried: the candidate never started (or no sandbox existed)."""


def classify(exc: BaseException, candidate_started: bool | None) -> Exception:
    """Step 1 around the whole sandbox's life (INTEGRATE.md section 1): a
    ``ChutesScoredFailure`` is never retried, and a ``ChutesPlatformFault`` never overrides a
    started or unknown flag."""
    if isinstance(exc, core.ChutesScoredFailure):
        return FailedSample(f"scored failure: {exc.error_code}")
    if candidate_started is False:
        return RetryableSample(f"failed before the candidate started: {type(exc).__name__}")
    return FailedSample(f"failed after the start: {type(exc).__name__}")


def _started(session) -> bool | None:
    """The runtime's flag: ``False`` when no sandbox exists yet (retryable)."""
    runtime = getattr(session, "runtime", None) if session is not None else None
    if runtime is None or getattr(runtime, "sandbox_id", None) is None:
        if getattr(runtime, "create_unresolved", False):
            return None  # a create whose outcome is unknown is never pre-start
        return False
    return runtime.candidate_started


# ----------------------------------------------------------- refusals that say what to do


async def test_a_wrong_token_is_a_refusal_not_a_retryable_fault(chutes_env, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.canary")
    runtime = ChutesRuntime(ChutesConfig(allow=[], image="python:3.12-slim"))
    with pytest.raises(ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "unauthorized" and not info.value.retryable
    assert "does not accept the token in CHUTES_SANDBOX_TOKEN" in info.value.message
    assert "canary" not in str(info.value) and isinstance(info.value, SandboxError)
    assert chutes_env.calls("POST", "/v1/sandboxes") == [] and runtime.sandbox_id is None


@pytest.mark.parametrize("status", [403, 404, 409])
async def test_a_refusal_that_is_not_the_apis_own_may_be_tried_again(chutes_env, status) -> None:
    chutes_env.faults.bare_status_once[("GET", "/v1/sets")] = [status] * 9
    runtime = ChutesRuntime(ChutesConfig(allow=[]))
    runtime._client_or_new().backoff_base = 0.0
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.retryable and "CHUTES_SANDBOX_URL" in info.value.message
    assert "https://vms.chutes.ai/api/sandbox" in info.value.message
    assert chutes_env.calls("POST", "/v1/sandboxes") == []


async def test_an_image_that_cannot_be_imported_is_a_refusal_that_says_why(
    chutes_env, monkeypatch
) -> None:
    monkeypatch.setattr(first_use, "IMAGE_POLL_SECONDS", 0.0)
    chutes_env.image_failures["docker.io/library/python:3.13-slim"] = (
        "platform_not_amd64",
        "no linux/amd64 manifest",
    )
    with pytest.raises(ChutesRequestError) as info:
        await ChutesRuntime(ChutesConfig(allow=[], image="python:3.13-slim")).start()
    assert info.value.error_code == "image_import_failed"
    assert "it has no linux/amd64 version" in info.value.message
    assert isinstance(info.value, SandboxError) and chutes_env.sandboxes == {}


async def test_the_apis_refusal_of_a_plan_is_explained(chutes_env) -> None:
    details = {"path": "agent.allow[0]", "reason": "platform_endpoint"}
    chutes_env.faults.status_once[("POST", "/v1/sandboxes")] = [
        (400, "egress_policy_invalid", False, {}, details)
    ]
    with pytest.raises(ChutesRequestError) as info:
        await ChutesRuntime(ChutesConfig(allow=["example.org"])).start()
    assert info.value.message.startswith("agent.allow[0] is an address of the sandbox service")
    assert info.value.details == details


async def test_a_program_without_the_network_logs_what_to_write_once(chutes_env, caplog) -> None:
    runtime = ChutesRuntime(ChutesConfig(allow=[], image="python:3.12-slim"))
    await runtime.start()
    lookup = ["sh", "-c", "echo 'Temporary failure in name resolution' >&2; exit 2"]
    with caplog.at_level("WARNING", logger="chutes_sandboxes"):
        first = await runtime.run(lookup, {})
        await runtime.run(lookup, {})
    await runtime.teardown()
    assert first.exit_code == 2 and first.stderr == "Temporary failure in name resolution\n"
    (record,) = [r for r in caplog.records if "look up a host name" in r.getMessage()]
    assert "allow" in record.getMessage()


def test_cleanup_at_the_interpreters_exit_reaches_a_named_host(tmp_path) -> None:
    """verifiers' atexit backstop: asyncio's own name lookups take no work at that point."""
    code = """
        import atexit, os, threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class Handler(BaseHTTPRequestHandler):
            def do_DELETE(self):
                print("DELETE", self.path)
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        os.environ["CHUTES_SANDBOX_URL"] = f"http://localhost:{server.server_port}"
        os.environ["CHUTES_SANDBOX_TOKEN"] = "canary"
        from chutes_sandboxes.runtime import ChutesConfig, ChutesRuntime

        runtime = ChutesRuntime(ChutesConfig(allow=[]))
        runtime.sandbox_id = "sbx-1"
        atexit.register(runtime.cleanup)
    """
    done = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)], capture_output=True, text=True, timeout=60
    )
    assert done.stdout == "DELETE /v1/sandboxes/sbx-1\n", done.stderr


def test_the_adapter_without_verifiers_names_the_install() -> None:
    code = """
        import sys

        class Missing:
            def find_spec(self, name, path=None, target=None):
                if name.split(".")[0] == "verifiers":
                    raise ModuleNotFoundError(f"No module named {name!r}", name=name)

        sys.meta_path.insert(0, Missing())
        try:
            import chutes_sandboxes.runtime
        except ModuleNotFoundError as exc:
            print(exc.name, exc)
    """
    done = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)], capture_output=True, text=True, timeout=60
    )
    assert done.stdout.startswith("verifiers chutes_sandboxes.runtime is"), done
    assert "python -m pip install verifiers==0.4.0 'renderers<0.5'. " in done.stdout
    assert "chutes_sandboxes.Sandbox" in done.stdout
