"""Pinned Terminus-2 end to end.

Each trial runs the production path: ``run_harbor_trial`` with Terminus-2 (the only allowed
agent), its LiteLLM pointed at the model gate's loopback server with the placeholder key and
no retries (``child.terminus_kwargs``), and the gate forwarding to a fake model upstream. The
fake API's sandboxes are persistent (a tmux server started by one exec serves the next), so
Terminus-2's whole tmux session lifecycle runs: setup, send-keys, capture-pane, completion.

Test accommodation: ``record_terminal_session=False`` (asciinema is not on the test host; the
agent_ready image carries it).

The gate is the runner TD's (records on the fake SL-19 socket, bodies in a fake store, Terminus-2's
context limit from ``run_limits``); a call's settlement is read from the chain.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path

import httpx
import pytest
from chutes_sandboxes_runner import child as child_mod
from chutes_sandboxes_runner.harbor_run import HarborTrialSpec, run_harbor_trial
from chutes_sandboxes_runner.results import PATCH_TRANSFER_LABEL, SHARED_LABEL

from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.credentials import HOLDER
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_task
from tests.fakes.runner_td import KEY, GateRun, gate_run

pytestmark = pytest.mark.anyio
MODEL = "m/coder"
CONTEXT_WINDOW = 200_000  # the run's run_limits value (the recorded models lookup)
MAX_OUTPUT = 16_384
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
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


def turn(keystrokes: list[str], complete: bool) -> dict:
    return {
        "analysis": "terminal inspected",
        "plan": "run the next commands",
        "commands": [{"keystrokes": k, "duration": 0.3} for k in keystrokes],
        "task_complete": complete,
    }


class FakeModel:
    """The fake model upstream behind the gate: scripted Terminus-2 turns, or a fault."""

    def __init__(self, turns: list[dict], *, fault: str | None = None) -> None:
        self.turns = turns
        self.fault = fault
        self.calls: list[dict] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.calls.append({"body": body, "auth": request.headers.get("authorization")})
        if self.fault == "drop":
            raise httpx.ReadError("upstream dropped the reply", request=request)
        if self.fault == "malformed":
            return httpx.Response(200, json={"error": {"message": "overloaded", "code": 529}})
        step = self.turns[min(len(self.calls) - 1, len(self.turns) - 1)]
        return httpx.Response(
            200,
            json={
                "id": f"chatcmpl-{len(self.calls)}",
                "object": "chat.completion",
                "model": MODEL,
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": json.dumps(step)},
                    }
                ],
                "usage": (
                    {"prompt_tokens": "unknown", "completion_tokens": 20, "total_tokens": 70}
                    if self.fault == "bad-usage"  # a usage count that is not a number
                    else {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70}
                ),
            },
        )


@pytest.fixture
def runner_env(chutes_env, monkeypatch):
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    chutes_env.executor.persistent = True
    HOLDER.set_token(RUNNER_TOKEN)
    HOLDER.register_secret(KEY)
    yield chutes_env
    HOLDER.clear()


async def _gate(upstream) -> GateRun:
    """The runner TD's gate on its loopback server, ``upstream`` its provider's chat route."""
    run = await gate_run(upstream, model=MODEL, trial=None)
    run.gate.context_window = CONTEXT_WINDOW
    await run.gate.serve()
    return run


def _spec(task: Path, tmp_path: Path, set_doc: dict, gate) -> HarborTrialSpec:
    kwargs = child_mod.terminus_kwargs(gate, MAX_OUTPUT)  # the production wiring
    kwargs["record_terminal_session"] = False
    return HarborTrialSpec(
        run_id="run-1",
        trial_id="trial-0001",
        task_id=task.name,
        set_doc=set_doc,
        task_dir=task,
        run_allow=[],
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        images={"agent": ("build_ref", "a" * 64), "grader": ("build_ref", "b" * 64)},
        agent_name="terminus-2",
        model_name=f"openai/{MODEL}",
        agent_kwargs=kwargs,
    )


async def _client(stack) -> SandboxClient:
    return SandboxClient("https://sandbox.test", holder=HOLDER, transport=stack.transport())


def _no_secret_anywhere(stack, tmp_path: Path, result: dict) -> None:
    for path in (tmp_path / "trials").rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert KEY.encode() not in data and RUNNER_TOKEN.encode() not in data, path
    assert KEY not in json.dumps(result)
    bodies = b"".join(r["body"] for r in stack.requests)
    assert KEY.encode() not in bodies and RUNNER_TOKEN.encode() not in bodies


async def test_terminal_bench_style_task_end_to_end(runner_env, tmp_path) -> None:
    """Acceptance (TB-style): Terminus-2 solves the task through tmux, Harbor grades
    in the agent's sandbox, the barrier binds the reward, and the claim is completed."""
    model = FakeModel(
        [turn(["echo 42 > /app/answer.txt\n", "cat /app/answer.txt\n"], True), turn([], True)]
    )
    gate = (await _gate(model.handler)).gate
    task = make_task(tmp_path / "tasks", name="hello-world")
    try:
        out = await run_harbor_trial(
            _spec(task, tmp_path, TB_SET, gate), client=await _client(runner_env), gate=gate
        )
    finally:
        await gate.aclose()
    result = out.result
    assert result["class"] == "completed", result["detail"]
    assert result["reward_micros"] == 1_000_000
    assert result["model_calls"]["calls"] == len(model.calls) >= 2
    assert result["model_calls"]["failed_calls"] == 0
    assert all(c["auth"] == f"Bearer {KEY}" for c in model.calls)  # only the gate holds it
    assert all(c["body"]["model"] == MODEL for c in model.calls)
    assert all(c["body"]["max_tokens"] <= MAX_OUTPUT for c in model.calls)
    (sbx,) = runner_env.sandboxes.values()
    agent_phase = [r for r in sbx.records if r["op"] == "exec" and r["egress_phase"] == "agent"]
    assert agent_phase and all(r["candidate_started"] is True for r in agent_phase)
    commands = [
        json.loads(r["body"])["argv"][-1]
        for r in runner_env.calls("POST", "/v1/sandboxes/{id}/exec")
    ]
    assert any("tmux new-session" in c for c in commands)  # the session lifecycle ran
    assert any("tmux send-keys" in c and "echo 42" in c for c in commands)
    assert any("capture-pane" in c for c in commands)
    assert (sbx.root / "app/answer.txt").read_text() == "42\n"  # written by the pane's shell
    _no_secret_anywhere(runner_env, tmp_path, result)


def _seed_repo(root: Path) -> None:
    repo = root / "testbed"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "calc.py").write_text("def f():\n    return 1\n")
    env = dict(os.environ, **GIT_ENV)
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-q", "-m", "b"]):
        subprocess.run(cmd, cwd=repo, env=env, check=True)


def _swe_task(tmp_path: Path) -> Path:
    probe = tmp_path / "probe"
    _seed_repo(probe)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=probe / "testbed", capture_output=True, text=True
    ).stdout.strip()
    test_sh = (
        "#!/bin/bash\nmkdir -p /logs/verifier\ncd /testbed\n"
        "if grep -q 'return 2' calc.py; then echo 1; else echo 0; fi > /logs/verifier/reward.txt\n"
    )
    return make_task(
        tmp_path / "tasks",
        name="django__django-1",
        test_sh=test_sh,
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )


async def test_swebench_patch_transfer_end_to_end(runner_env, tmp_path) -> None:
    """Acceptance (SWE-bench Verified): Terminus-2 edits /testbed through tmux; the
    patch crosses into the clean grader TD; the grader's reward is bound and claimed."""
    runner_env.on_create = _seed_repo
    model = FakeModel(
        [turn(["sed -i 's/return 1/return 2/' /testbed/calc.py\n"], True), turn([], True)]
    )
    gate = (await _gate(model.handler)).gate
    try:
        out = await run_harbor_trial(
            _spec(_swe_task(tmp_path), tmp_path, SWE_SET, gate),
            client=await _client(runner_env),
            gate=gate,
        )
    finally:
        await gate.aclose()
    result = out.result
    assert result["class"] == "completed", result["detail"]
    assert result["reward_micros"] == 1_000_000
    grader = next(s for s in runner_env.sandboxes.values() if s.owner["role"] == "grader")
    agent = next(s for s in runner_env.sandboxes.values() if s.owner["role"] == "agent")
    assert result["verdict"]["binding"]["sandbox_id"] == grader.id
    assert not any(r.get("path") == "/tests" for r in agent.records)  # tests never in the agent
    assert result["patch"]["sha256"]
    _no_secret_anywhere(runner_env, tmp_path, result)


@pytest.mark.parametrize("fault", ["drop", "malformed", "bad-usage"])
async def test_failed_model_call_is_sent_once_through_terminus2(runner_env, tmp_path, fault):
    """A dropped reply, a reply with no usable completion, or one with a usage count that is not a
    number, through pinned Terminus-2's _query_llm and LiteLLM: the upstream sees exactly one call,
    the gate latches, and the claim is failed with model_provider_error (post-start, scored 0)."""
    model = FakeModel([turn([], True)], fault=fault)
    gate = (await _gate(model.handler)).gate
    try:
        out = await run_harbor_trial(
            _spec(make_task(tmp_path / "tasks"), tmp_path, TB_SET, gate),
            client=await _client(runner_env),
            gate=gate,
        )
    finally:
        await gate.aclose()
    assert len(model.calls) == 1
    assert out.result["class"] == "failed"
    assert any(d["code"] == "model_provider_error" for d in out.result["detail"])


async def test_a_call_the_agent_gave_up_on_settles_into_no_later_trial(runner_env, tmp_path):
    """Through pinned Terminus-2: Harbor times the agent out while its model
    call is still open at the gate. Trial finalization stops that call before the result
    (`lost`, full reservation kept), so its reply, arriving during the next trial, settles
    nowhere: the next trial's tokens are exactly its own call's usage.

    That call is a failed sent call whose outcome is unknown, so the gate latches and the trial
    ends `failed` with runner detail model_provider_error, not `completed` and graded."""
    release = asyncio.Event()
    calls: list[dict] = []

    async def held(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content))
        await release.wait()
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"role": "assistant", "content": json.dumps(turn([], True))}}
                ],
                "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
            },
        )

    run = await _gate(held)
    gate = run.gate
    task = make_task(tmp_path / "tasks", name="hello-world")
    toml = task / "task.toml"
    toml.write_text(
        toml.read_text().replace("[agent]\ntimeout_sec = 120.0", "[agent]\ntimeout_sec = 3.0")
    )
    try:
        out = await run_harbor_trial(
            _spec(task, tmp_path, TB_SET, gate), client=await _client(runner_env), gate=gate
        )
        assert len(calls) == 1
        calls_seen = out.result["model_calls"]
        assert calls_seen["calls"] == 1 and calls_seen["failed_calls"] == 1
        assert calls_seen["prompt_tokens"] == calls_seen["completion_tokens"] == 0
        assert not gate.state.sends
        assert gate.state.latched and gate.state.latch_detail == "model_provider_error"
        assert out.result["class"] == "failed", out.result["detail"]
        assert any(
            d["source"] == "runner" and d["code"] == "model_provider_error"
            for d in out.result["detail"]
        )
        assert run.statuses("trial-0001") == ["outcome_unknown"]
        gate.start_trial("trial-0002")
        release.set()  # the first trial's reply arrives now
        await asyncio.sleep(0.2)
        assert gate.state.trial_tokens == 0 and run.statuses("trial-0002") == []
        await gate.chat([{"role": "user", "content": "hello"}])
        assert gate.state.trial_tokens == 70 and not gate.state.latched
        # The first call keeps its full reservation; the second is charged its own usage.
        assert run.statuses("trial-0001") == ["outcome_unknown"]
        assert run.charges("trial-0001") == {"requests": 1, "tokens": run.reserved("trial-0001")[0]}
        assert run.charges("trial-0002") == {"requests": 1, "tokens": 70}
    finally:
        await gate.aclose()


async def test_an_abandoned_call_answered_before_finalization_still_fails_the_trial(
    runner_env, tmp_path
) -> None:
    """Through pinned Terminus-2: the agent writes its answer, then Harbor's agent timeout fires
    while the next model call is held upstream. The held reply is released after AgentTimeoutError,
    once the verifier has run but before trial finalization, and given time to settle. The end of
    the agent phase sealed the gate, so the abandoned call stays `lost` with its full reservation
    and the trial ends `failed` with model_provider_error, never `completed` with the late reply
    settled `ok`."""
    release = asyncio.Event()
    calls: list[dict] = []

    async def upstream(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content))
        if len(calls) == 1:
            step = turn(["echo 42 > /app/answer.txt\n"], False)
        else:
            await release.wait()  # held: the agent times out meanwhile
            step = turn([], True)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": json.dumps(step)}}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
            },
        )

    run = await _gate(upstream)
    gate = run.gate
    finalize = gate.finish_trial
    seen: dict = {}

    async def finish_after_the_reply(*args, **kwargs):
        # The verifier has run; the abandoned call's upstream answers now, before finalization.
        release.set()
        await asyncio.sleep(0.5)
        seen["records"] = run.statuses("trial-0001")
        await finalize(*args, **kwargs)

    gate.finish_trial = finish_after_the_reply  # type: ignore[method-assign]
    task = make_task(tmp_path / "tasks", name="hello-world")
    toml = task / "task.toml"
    toml.write_text(
        toml.read_text().replace("[agent]\ntimeout_sec = 120.0", "[agent]\ntimeout_sec = 3.0")
    )
    try:
        out = await run_harbor_trial(
            _spec(task, tmp_path, TB_SET, gate), client=await _client(runner_env), gate=gate
        )
    finally:
        release.set()
        await gate.aclose()
    harbor = json.loads((out.trial_dir / "result.json").read_text())
    assert (harbor.get("exception_info") or {}).get("exception_type") == "AgentTimeoutError"
    assert harbor["verifier_result"] is not None  # graded by Harbor, as before
    assert len(calls) == 2 and seen["records"] == ["completed", "outcome_unknown"]
    result = out.result
    assert result["class"] == "failed", result["detail"]
    assert result.get("reward_micros") is None
    assert any(
        d["source"] == "runner" and d["code"] == "model_provider_error" for d in result["detail"]
    )
    assert result["model_calls"]["calls"] == 2 and result["model_calls"]["failed_calls"] == 1
    assert gate.state.latched and gate.state.latch_detail == "model_provider_error"
    # The completed call is charged its usage; the lost call keeps its reservation.
    lost = run.reserved("trial-0001")[1]
    assert run.charges("trial-0001") == {"requests": 2, "tokens": 70 + lost}


@pytest.mark.parametrize("upstream_status", [200, 500])
async def test_an_abandoned_call_answered_during_the_grading_advance_still_fails_the_trial(
    runner_env, tmp_path, monkeypatch, upstream_status
) -> None:
    """Through pinned Terminus-2: the agent writes its answer, then Harbor's agent timeout fires
    while the next model call is held upstream. Harbor then restores the network policy, which the
    adapter maps to the egress/advance into grading; the origin applies it but its reply is delayed,
    and the held upstream reply is released meanwhile. The agent phase ended at that agent-exit
    operation, before it was awaited, so the abandoned call stays `lost` with its full reservation,
    the gate is latched and the trial ends `failed` with model_provider_error, for an `ok` reply and
    its 500 twin alike; the 200 reply never settles `ok` during the advance."""
    from tests.fakes.fake_api import FaultTransport

    release = asyncio.Event()
    calls: list[dict] = []

    async def upstream(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content))
        if len(calls) == 1:
            step = turn(["echo 42 > /app/answer.txt\n"], False)
        else:
            await release.wait()  # held: the agent times out meanwhile
            if upstream_status != 200:
                return httpx.Response(upstream_status)
            step = turn([], True)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": json.dumps(step)}}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
            },
        )

    run = await _gate(upstream)
    gate = run.gate
    original = FaultTransport.handle_async_request
    seen: dict = {}

    async def delayed_grading_advance(self, request: httpx.Request) -> httpx.Response:
        response = await original(self, request)
        if request.url.path.endswith("/egress/advance") and b'"grading"' in request.content:
            # The origin has entered grading; its reply is still on the way while the
            # abandoned call's upstream answers.
            seen["records_at_advance"] = run.statuses("trial-0001")
            seen["sealed_at_advance"] = gate.state.sealed
            release.set()
            await asyncio.sleep(0.5)
            seen["records_after_reply"] = run.statuses("trial-0001")
        return response

    monkeypatch.setattr(FaultTransport, "handle_async_request", delayed_grading_advance)
    task = make_task(tmp_path / "tasks", name="hello-world")
    toml = task / "task.toml"
    toml.write_text(
        toml.read_text().replace("[agent]\ntimeout_sec = 120.0", "[agent]\ntimeout_sec = 3.0")
    )
    try:
        out = await run_harbor_trial(
            _spec(task, tmp_path, TB_SET, gate), client=await _client(runner_env), gate=gate
        )
    finally:
        release.set()
        await gate.aclose()
    harbor = json.loads((out.trial_dir / "result.json").read_text())
    assert (harbor.get("exception_info") or {}).get("exception_type") == "AgentTimeoutError"
    assert len(calls) == 2
    # The trial was sealed at the agent exit, before the advance was awaited: the held call's
    # send is stopped, so at the advance it has no outcome yet or ``outcome_unknown`` (its
    # chain record is appended as the stopped send leaves), never ``completed``.
    assert seen["sealed_at_advance"]
    assert seen["records_at_advance"] in (
        ["completed", None],
        ["completed", "outcome_unknown"],
    )
    assert seen["records_after_reply"] == ["completed", "outcome_unknown"]
    result = out.result
    assert result["class"] == "failed", result["detail"]
    assert result.get("reward_micros") is None
    assert any(
        d["source"] == "runner" and d["code"] == "model_provider_error" for d in result["detail"]
    )
    assert result["model_calls"]["calls"] == 2 and result["model_calls"]["failed_calls"] == 1
    assert gate.state.latched and gate.state.latch_detail == "model_provider_error"
    # The completed call is charged its usage; the lost call keeps its reservation.
    lost = run.reserved("trial-0001")[1]
    assert run.charges("trial-0001") == {"requests": 2, "tokens": 70 + lost}


async def test_parallel_trials_run_concurrently_through_the_child_loop(
    runner_env, tmp_path, monkeypatch
) -> None:
    """On the production path: three TB-style tasks run at once through
    the runner TD's trial loop (``run_trials`` with ``parallel_trials`` 3 from the spec) and
    runner. Each Terminus-2 reaches its own trial gate on the run's one loopback server; every
    trial completes in its own sandbox, created with its task's exact build record, and each
    result counts only its own model calls."""
    from chutes_sandboxes_runner import records as rec
    from chutes_sandboxes_runner.child import Deadline, MonotonicClock, RunContext

    from tests.fakes.runner_td import Routes

    model = FakeModel([turn(["echo 42 > /app/answer.txt\n"], True)])
    run = await _gate(model.handler)
    gate = run.gate
    names = [f"hello-{index}" for index in range(3)]
    for name in names:
        make_task(tmp_path / "tasks" / "terminal-bench-2", name=name)
    production = child_mod.terminus_kwargs
    monkeypatch.setattr(
        child_mod,
        "terminus_kwargs",
        lambda *args: dict(production(*args), record_terminal_session=False),
    )
    config = {
        "api_url": "https://sandbox.test",
        "tasks_root": str(tmp_path / "tasks"),
        "trials_dir": str(tmp_path / "trials"),
    }
    runner = child_mod.default_runner(config)
    in_flight: set[str] = set()
    peak = 0
    urls: set[str] = set()

    async def counted(ctx):
        nonlocal peak
        in_flight.add(ctx.trial_id)
        peak = max(peak, len(in_flight))
        urls.add(ctx.gate.url)
        try:
            return await runner(ctx)
        finally:
            in_flight.discard(ctx.trial_id)

    shas = {name: f"{index + 1:x}" * 64 for index, name in enumerate(names)}
    spec = {
        "run_id": "run-1",
        "set": {"set_id": "terminal-bench-2", "harness": "harbor", "grading_mode": "shared"},
        "agent": "terminus-2",
        "model": {"model": MODEL, "max_output_tokens": MAX_OUTPUT},
        "parallel_trials": 3,
        "egress": {"allow": []},
        "tasks": [
            {
                "task_id": name,
                "order": index,
                "attempts_allowed": 1,
                "budget": {"attempt_seconds": 600, "failed_attempt_seconds": 60},
                # The exact build records the creates send.
                "images": {
                    "agent": {"kind": "build", "build_record_sha256": shas[name]},
                    "grader": None,
                },
            }
            for index, name in enumerate(names)
        ],
        "limits": {"run_deadline_seconds": 3600},
    }
    clock = MonotonicClock()
    now = clock.mono_ns()
    context = RunContext(
        spec=spec,
        set_doc=TB_SET,
        recorder=gate.recorder,
        client=await _client(runner_env),
        routes=Routes(),
        gate=gate,
        config=config,
        deadline=Deadline(
            clock, claim_sent_ns=now, claim_received_ns=now, run_deadline_seconds=3600
        ),
    )
    try:
        report = await child_mod.run_trials(context, counted)
    finally:
        await gate.aclose()
    assert peak == 3 and len(urls) == 3 and gate.url not in urls
    assert report.classes == ["completed"] * 3 and report.posted == report.expected == 3
    results = context.routes.posts
    assert sorted(r["task_id"] for r in results) == names
    assert all(r["reward_micros"] == 1_000_000 for r in results)
    assert all(r["model_calls"]["calls"] >= 1 for r in results)
    assert sum(r["model_calls"]["calls"] for r in results) == len(model.calls)
    for result in results:  # each trial's calls are its own chain records (J7)
        assert result["model_calls"] == gate.model_calls(result["trial_id"])
    trial_results = [r["data"] for r in run.sink.records if r["op"] == "trial_result"]
    assert sorted(r["trial_id"] for r in trial_results) == sorted(r["trial_id"] for r in results)
    hashes = {r["trial_id"]: r["result_sha256"] for r in trial_results}
    assert all(hashes[r["trial_id"]] == rec.sha256_hex(rec.canonical_body(r)) for r in results)
    agents = {s.owner["trial_id"]: s for s in runner_env.sandboxes.values()}
    assert sorted(agents) == sorted(r["trial_id"] for r in results)
    assert all((s.root / "app/answer.txt").read_text() == "42\n" for s in agents.values())
    by_task = {r["trial_id"]: r["task_id"] for r in results}
    assert all(s.create_body["build_ref"] == shas[by_task[t]] for t, s in agents.items())
    _no_secret_anywhere(runner_env, tmp_path, results[0])
