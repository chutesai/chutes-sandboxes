"""The run's trials in the runner TD (``child.run_trials``), against the fake API's sandboxes,
the sandbox API's trial routes in memory and the fake SL-19 socket.

Each stop cause gives its enum value with ``stopped_detail`` the exception's class name, never a
body; the run-deadline cut appends ``run_deadline`` first and posts each in-flight trial
``platform_fault`` with runner detail ``run_deadline`` after its deletes; the attempt deadline and
the ``q`` and ``k`` deadlines bound a trial. Also: one retry only after ``platform_fault``, the
cancel order (post ``cancelled``, then delete), work that does not stop is never acknowledged,
parallel trials up to the spec's ``parallel_trials``."""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass
from typing import Any

import pytest
from chutes_sandboxes_runner import child as child_mod
from chutes_sandboxes_runner import manifest as manifest_mod
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner.cancel import TrialWorkNotStopped
from chutes_sandboxes_runner.child import (
    Clock,
    Deadline,
    MonotonicClock,
    RunContext,
    RunReport,
    run_trials,
    terminus_kwargs,
)
from chutes_sandboxes_runner.manifest import deadline_record
from chutes_sandboxes_runner.results import (
    SHARED_LABEL,
)

from chutes_sandboxes.client import ApiError, SandboxClient, TransportFailure, new_key
from chutes_sandboxes.credentials import HOLDER, CredentialHolder
from tests.conftest import REPO_ROOT
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.runner_td import (
    ManualClock,
    Routes,
    SyntheticSandboxd,
    gate_run,
    opened,
    records_of,
    trial_result,
)

pytestmark = pytest.mark.anyio
SET_DOC = {
    "set_id": "terminal-bench-2",
    "harness": "harbor",
    "harness_version": "0.24.0",
    "grading": {"mode": "shared", "label": SHARED_LABEL},
}
TASKS = [f"task-{index}" for index in range(5)]
MARKER = "BODY-MARKER"  # a body's text: never in stopped_detail


def _spec(tasks=("task-0",), *, parallel: int = 3, attempt_seconds: int = 3600) -> dict:
    return {
        "run_id": "run-1",
        "set": {"set_id": "terminal-bench-2", "harness": "harbor", "grading_mode": "shared"},
        "agent": "terminus-2",
        "parallel_trials": parallel,
        "tasks": [
            {
                "task_id": task,
                "order": index,
                "attempts_allowed": 2,
                "budget": {"attempt_seconds": attempt_seconds, "failed_attempt_seconds": 60},
                "images": {"agent": None, "grader": None},
            }
            for index, task in enumerate(tasks)
        ],
        "limits": {"run_deadline_seconds": 3600},
    }


@dataclass
class Child:
    run: RunContext
    routes: Routes
    sink: SyntheticSandboxd

    def kinds(self) -> list[tuple[str, str]]:
        return self.sink.kinds()[1:]

    def results(self) -> list[dict]:
        return records_of(self.sink.records, "trial_result")

    def resolve(self) -> tuple:
        return self.run.stop.resolve(deadline_record(self.run.recorder.records))


async def _child(
    stack, *, spec: dict | None = None, gate: Any = None, clock: Clock | None = None
) -> Child:
    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await opened(sink, recorder)
    holder = CredentialHolder()
    holder.set_token(RUNNER_TOKEN)
    client = SandboxClient("https://sandbox.test", holder=holder, transport=stack.transport())
    spec = spec or _spec()
    clock = clock or MonotonicClock()
    now = clock.mono_ns()
    deadline = Deadline(
        clock,
        claim_sent_ns=now,
        claim_received_ns=now,
        run_deadline_seconds=spec["limits"]["run_deadline_seconds"],
    )
    run = RunContext(
        spec=spec,
        set_doc=SET_DOC,
        recorder=recorder,
        client=client,
        routes=Routes(),
        gate=gate,
        config={},
        deadline=deadline,
    )
    return Child(run, run.routes, sink)  # type: ignore[arg-type]


def _classes(*classes: str):
    calls = iter(classes)

    async def runner(ctx):
        return trial_result(ctx, next(calls))

    return runner


async def _create(ctx, role: str = "agent") -> str:
    view = await ctx.client.create_sandbox(
        {
            "image": "python:3.12-slim",
            "run": {"run_id": ctx.run_id, "trial_id": ctx.trial_id, "role": role},
            "egress": "none",
        },
        idempotency_key=new_key(),
    )
    return str(view["id"])


# ------------------------------------------------------------------- attempts and records


async def test_one_retry_only_after_platform_fault(fake_stack) -> None:
    child = await _child(fake_stack)
    report = await run_trials(child.run, _classes("platform_fault", "failed"))
    assert [p["attempt"] for p in child.routes.puts] == [1, 2]
    assert len({p["trial_id"] for p in child.routes.puts}) == 2
    assert report.posted == 2 and report.classes == ["platform_fault", "failed"]
    assert child.run.stop.cause is None


async def test_attempt_two_is_refused_after_a_recorded_chat(fake_stack) -> None:
    """J10's prerequisite: attempt 1 made a chat call the runner recorded, then failed; the sandbox
    API answers its result ``platform_fault`` regardless. The runner's own records hold the chat
    accept, so no attempt 2 is opened."""
    gate = await gate_run(trial=None)
    child = await _child(fake_stack, gate=gate.gate)
    gate.gate.recorder = child.run.recorder
    child.routes.validate = lambda result: {"class": "platform_fault"}

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.chat([{"role": "user", "content": "synthetic trial"}])
        result = trial_result(ctx, "failed")
        result["model_calls"] = ctx.gate.model_calls(ctx.trial_id)
        return result

    report = await run_trials(child.run, runner)
    assert [p["attempt"] for p in child.routes.puts] == [1]
    assert report.classes == ["platform_fault"]
    assert child_mod.chat_accepted(child.run.recorder.records, child.routes.puts[0]["trial_id"])


async def test_a_platform_fault_without_a_chat_still_opens_attempt_two(fake_stack) -> None:
    """The same contradictory-looking answer for a trial with no chat accept: J10 allows the
    retry, so attempt 2 opens (allocation and unproven handling are J10's, unchanged)."""
    gate = await gate_run(trial=None)
    child = await _child(fake_stack, gate=gate.gate)
    gate.gate.recorder = child.run.recorder
    child.routes.validate = lambda result: {"class": "platform_fault"}

    async def runner(ctx):
        return trial_result(ctx, "platform_fault" if ctx.attempt == 1 else "failed")

    await run_trials(child.run, runner)
    assert [p["attempt"] for p in child.routes.puts] == [1, 2]


async def test_no_retry_after_failed(fake_stack) -> None:
    child = await _child(fake_stack)
    report = await run_trials(child.run, _classes("failed"))
    assert [p["attempt"] for p in child.routes.puts] == [1] and report.classes == ["failed"]


async def test_each_trial_is_opened_upserted_and_posted_in_the_chains_order(fake_stack) -> None:
    """``trial_open``, the ``trial_upsert`` run_call around the PUT of exactly the bytes
    its accept digests, then ``trial_result`` and the ``result`` run_call around the POST."""
    child = await _child(fake_stack)
    await run_trials(child.run, _classes("failed"))
    assert child.kinds() == [
        ("trial_open", "event"),
        ("run_call", "accept"),
        ("run_call", "outcome"),
        ("trial_result", "event"),
        ("run_call", "accept"),
        ("run_call", "outcome"),
    ]
    upsert, _, result, _ = records_of(child.sink.records, "run_call")
    (body,) = child.routes.put_bodies
    assert (upsert["route"], upsert["body_sha256"]) == ("trial_upsert", rec.sha256_hex(body))
    (put,) = child.routes.puts
    assert set(json.loads(body)) == {"task_id", "attempt", "started_at"}
    assert put["task_id"] == "task-0" and put["attempt"] == 1
    (posted,) = child.routes.posts
    assert result["body_sha256"] == rec.sha256_hex(rec.canonical_body(posted))
    (trial_result,) = child.results()
    assert trial_result["result_sha256"] == result["body_sha256"]


# ------------------------------------------------------------------------- stop causes


def _refuse_put(child: Child, error: BaseException) -> None:
    child.routes.put_errors.append(error)


STOPS = {
    "upsert-refused": (
        lambda c: _refuse_put(c, ApiError(409, "conflict", MARKER)),
        "trial_upsert_refused",
        "ApiError",
        ("failed", 409),
    ),
    "upsert-lost": (
        lambda c: _refuse_put(c, TransportFailure(MARKER, sent=True)),
        "trial_upsert_refused",
        "TransportFailure",
        ("outcome_unknown", None),
    ),
    "result-refused": (
        lambda c: c.routes.post_errors.append(ApiError(400, "invalid_request", MARKER)),
        "result_post_failed",
        "ApiError",
        ("failed", 400),
    ),
    "result-lost": (
        lambda c: c.routes.post_errors.append(TransportFailure(MARKER, sent=True)),
        "result_post_failed",
        "TransportFailure",
        ("outcome_unknown", None),
    ),
}


@pytest.mark.parametrize("name", sorted(STOPS))
async def test_a_route_failure_stops_the_run_with_its_enum_value(fake_stack, name) -> None:
    """A refused or lost trial PUT is ``trial_upsert_refused``; a refused or lost result
    POST is ``result_post_failed`` and is never resent. ``stopped_detail`` is the
    exception's class name only; the run_call outcome records what the API answered. No further
    trial starts."""
    arrange, cause, detail, outcome = STOPS[name]
    child = await _child(fake_stack, spec=_spec(TASKS[:2], parallel=1))
    arrange(child)
    report = await run_trials(child.run, _classes("failed", "failed"))
    assert (child.run.stop.cause, child.run.stop.detail) == (cause, detail)
    assert MARKER not in (child.run.stop.detail or "")
    assert child.resolve() == (cause, detail, None)
    outcomes = [r for r in records_of(child.sink.records, "run_call", "outcome")]
    assert (outcomes[-1]["status"], outcomes[-1]["http_status"]) == outcome
    assert len(child.routes.puts) == 1  # the second task never starts
    if cause == "result_post_failed":
        assert len(child.routes.attempts) == 1 and report.posted == 0  # never resent


async def test_a_trial_upsert_past_its_q_deadline_is_trial_upsert_refused(
    fake_stack, monkeypatch
) -> None:
    """The ``q`` deadline bounds the trial upsert (budgets.PRE_TRIAL_SECONDS)."""
    monkeypatch.setattr(child_mod, "PRE_TRIAL_SEC", 0.05)
    child = await _child(fake_stack)
    child.routes.hang_put = True
    await run_trials(child.run, _classes("failed"))
    assert (child.run.stop.cause, child.run.stop.detail) == ("trial_upsert_refused", "TimeoutError")
    assert records_of(child.sink.records, "run_call", "outcome")[-1]["status"] == "outcome_unknown"
    assert child.results() == []


async def test_a_run_deadline_passed_refusal_is_the_api_signal_deadline(fake_stack) -> None:
    """SL-04: the sandbox API refuses the trial upsert ``run_deadline_passed``: no stop cause, but
    the ``api_signal`` deadline; ``run_deadline`` is appended (nothing in flight) and resolves
    ``stopped: deadline`` with no detail."""
    child = await _child(fake_stack, spec=_spec(TASKS[:2], parallel=1))
    passed = ApiError(
        400,
        "invalid_request",
        MARKER,
        details={"field": "run_id", "reason": "run_deadline_passed"},
    )
    child.routes.put_errors.append(passed)
    report = await run_trials(child.run, _classes("failed", "failed"))
    assert child.run.stop.cause is None and child.run.deadline.source == "api_signal"
    (record,) = records_of(child.sink.records, "run_deadline")
    assert record["source"] == "api_signal" and record["in_flight"] == [] and report.cut == []
    assert record["signal_received_ns"] is not None
    stopped, detail, deadline = child.resolve()
    assert (stopped, detail) == ("deadline", None)
    assert deadline == {"source": "api_signal", "elapsed_seconds": record["elapsed_seconds"]}
    assert len(child.routes.puts) == 1 and child.results() == []


async def test_a_trial_that_raises_stops_only_itself_with_trial_fault(fake_stack) -> None:
    """Task-1's runner raises while task-0 and task-2 are in flight. That trial alone
    stops (its gate sealed, nothing posted for it); the two in flight finish and post; no new
    trial starts; ``trial_fault`` with the class name, never the message."""
    all_in = asyncio.Event()
    raised = asyncio.Event()
    started: list[str] = []
    gates: dict[str, Any] = {}
    run = await gate_run(trial=None)

    async def runner(ctx):
        started.append(ctx.task_id)
        gates[ctx.task_id] = ctx.gate
        if len(started) == 3:
            all_in.set()
        await asyncio.wait_for(all_in.wait(), 5)
        if ctx.task_id == "task-1":
            raised.set()
            raise FileNotFoundError(MARKER)
        await asyncio.wait_for(raised.wait(), 5)
        await asyncio.sleep(0.05)  # still in flight after the raise
        return trial_result(ctx, "failed")

    child = await _child(fake_stack, spec=_spec(TASKS), gate=run.gate)
    report = await asyncio.wait_for(run_trials(child.run, runner), 30)
    assert (child.run.stop.cause, child.run.stop.detail) == ("trial_fault", "FileNotFoundError")
    assert not report.cancelled and started == ["task-0", "task-1", "task-2"]
    assert sorted(p["task_id"] for p in child.routes.posts) == ["task-0", "task-2"]
    assert report.posted == 2 and gates["task-1"].state.sealed


async def test_an_exhausted_grant_stops_the_run_budget(fake_stack) -> None:
    """Once the grant cannot cover one more request the run stops ``budget``: the trial
    in hand posts and no further trial starts."""
    from chutes_sandboxes_runner import gate as gm

    run = await gate_run(trial=None, grant=gm.Budget(1, gm.RUN_BUDGET.tokens))

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.chat([{"role": "user", "content": "hi"}])
        return trial_result(ctx, "failed")

    child = await _child(fake_stack, spec=_spec(TASKS[:2], parallel=1), gate=run.gate)
    report = await run_trials(child.run, runner)
    assert (child.run.stop.cause, child.run.stop.detail) == ("budget", None)
    assert report.posted == 1 and len(child.routes.puts) == 1


# ----------------------------------------------------------------------- cancel (SL-04)


async def test_cancel_posts_cancelled_then_deletes(fake_stack) -> None:
    order: list[str] = []

    async def runner(ctx):
        await _create(ctx)
        ctx.cancel.set()
        await asyncio.sleep(3600)

    child = await _child(fake_stack)
    child.routes.on_post = lambda result: order.append(
        "post-after-delete" if any(s.deleted for s in fake_stack.sandboxes.values()) else "post"
    )
    report = await run_trials(child.run, runner)
    assert report.cancelled and not report.abandoned
    assert (child.run.stop.cause, child.run.stop.detail) == ("cancelled", None)
    (posted,) = child.routes.posts
    assert posted["class"] == "cancelled" and order == ["post"]  # post, then delete
    assert all(s.deleted for s in fake_stack.sandboxes.values())
    assert [r["class"] for r in child.results()] == ["cancelled"]


async def test_cancel_posts_exact_roles_when_the_grader_is_created_first(fake_stack) -> None:
    """Roles come from each create's run binding, not creation order."""

    async def runner(ctx):
        for role in ("grader", "agent"):  # patch transfer allocates the grader first
            await _create(ctx, role)
        ctx.cancel.set()
        await asyncio.sleep(3600)

    child = await _child(fake_stack)
    report = await run_trials(child.run, runner)
    assert report.cancelled
    (posted,) = child.routes.posts
    actual = {s.owner["role"]: s.id for s in fake_stack.sandboxes.values()}
    assert {s["role"]: s["sandbox_id"] for s in posted["sandboxes"]} == actual
    assert all(s.deleted for s in fake_stack.sandboxes.values())


async def test_cancel_deletes_even_when_the_post_fails(fake_stack) -> None:
    async def runner(ctx):
        await _create(ctx)
        ctx.cancel.set()
        await asyncio.sleep(3600)

    child = await _child(fake_stack)
    child.routes.post_errors.append(ApiError(400, "invalid_request", MARKER))
    report = await run_trials(child.run, runner)
    assert report.cancelled and child.routes.posts == []
    assert all(s.deleted for s in fake_stack.sandboxes.values())


@pytest.mark.parametrize("how", ["not-stopped", "slow-cleanup"])
async def test_work_that_does_not_stop_is_never_acknowledged(fake_stack, monkeypatch, how) -> None:
    """A cancelled trial whose work does not stop (TrialWorkNotStopped, or a cleanup past the
    bounded wait) gets no post and no delete; the run credential is dropped (``HOLDER.clear()``) and
    the run is left without run_finish (``abandoned``). ``cancel_not_stopped`` is no stop cause any
    more: the cause is ``cancelled``."""
    monkeypatch.setattr(child_mod, "CANCEL_WAIT_SEC", 0.1)
    cleanup_done = asyncio.Event()

    async def runner(ctx):
        await _create(ctx)
        ctx.cancel.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            if how == "not-stopped":
                raise TrialWorkNotStopped("still running") from None
            await asyncio.sleep(0.5)  # longer than the scaled wait
            cleanup_done.set()
            raise

    HOLDER.set_token(RUNNER_TOKEN)
    try:
        child = await _child(fake_stack)
        report = await run_trials(child.run, runner)
        assert report.cancelled and report.abandoned
        assert (child.run.stop.cause, child.run.stop.detail) == ("cancelled", None)
        assert child.routes.attempts == [] and child.results() == []
        assert not fake_stack.calls("DELETE", "/v1/sandboxes/{id}")
        assert HOLDER.token() is None
        assert "cancel_not_stopped" not in manifest_mod.STOPPED
        if how == "slow-cleanup":
            assert not cleanup_done.is_set()
            await asyncio.wait_for(cleanup_done.wait(), 5)
    finally:
        HOLDER.clear()


async def test_a_cleanup_within_the_wait_posts_then_deletes(fake_stack, monkeypatch) -> None:
    monkeypatch.setattr(child_mod, "CANCEL_WAIT_SEC", 5.0)

    async def runner(ctx):
        await _create(ctx)
        ctx.cancel.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            await asyncio.sleep(0.05)
            raise

    child = await _child(fake_stack)
    report = await run_trials(child.run, runner)
    assert report.cancelled and not report.abandoned
    assert [p["class"] for p in child.routes.posts] == ["cancelled"]
    assert fake_stack.calls("DELETE", "/v1/sandboxes/{id}")


async def test_a_cancelled_result_carries_the_trials_own_model_calls(fake_stack) -> None:
    """J7: a trial made one completed and one failed model call, then was
    cancelled; its ``cancelled`` result reports its calls from the chain. A trial cancelled
    before it reached the gate reports none of an earlier trial's calls."""
    import httpx
    from chutes_sandboxes_runner.gate import GateRefused

    def ok() -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    # A 400 fails the call at once (a 5xx is resent).
    answers = iter([ok(), ok(), httpx.Response(400, json={"error": "boom"})])
    run = await gate_run(lambda request: next(answers), trial="previous-trial")
    await run.gate.chat([{"role": "user", "content": "earlier"}])

    called = asyncio.Event()

    async def runner(ctx):
        if ctx.task_id == "task-0":
            ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
            await ctx.gate.chat([{"role": "user", "content": "one"}])
            with pytest.raises(GateRefused):
                await ctx.gate.chat([{"role": "user", "content": "two"}])
            called.set()
        else:
            await asyncio.wait_for(called.wait(), 5)  # task-1 cancels once task-0 has called
        ctx.cancel.set()
        await asyncio.sleep(3600)

    child = await _child(fake_stack, spec=_spec(TASKS[:2], parallel=2), gate=run.gate)
    await run_trials(child.run, runner)
    posted = {p["task_id"]: p for p in child.routes.posts}
    assert posted["task-0"]["class"] == "cancelled"
    calls = posted["task-0"]["model_calls"]
    assert (calls["calls"], calls["failed_calls"]) == (2, 1)
    assert (calls["prompt_tokens"], calls["completion_tokens"]) == (10, 5)
    started = {p["trial_id"]: p["started_at"] for p in child.routes.puts}
    assert posted["task-0"]["started_at"] == started[posted["task-0"]["trial_id"]]
    if "task-1" in posted:
        assert posted["task-1"]["model_calls"]["calls"] == 0


# ----------------------------------------------------------------------- parallel trials


@pytest.mark.parametrize("parallel", [1, 2, 3])
async def test_trials_run_concurrently_up_to_the_specs_parallel_trials(
    fake_stack, parallel
) -> None:
    """Up to the spec's ``parallel_trials`` overlap, never more; tasks start in order."""
    in_flight: list[str] = []
    peak = 0
    wave = asyncio.Event()

    async def runner(ctx):
        nonlocal peak
        in_flight.append(ctx.trial_id)
        peak = max(peak, len(in_flight))
        if len(in_flight) == parallel:
            wave.set()
        await asyncio.wait_for(wave.wait(), 5)
        await asyncio.sleep(0.02)
        in_flight.remove(ctx.trial_id)
        return trial_result(ctx, "failed")

    child = await _child(fake_stack, spec=_spec(TASKS, parallel=parallel))
    report = await run_trials(child.run, runner)
    assert peak == parallel
    assert report.posted == report.expected == 5 and child.run.stop.cause is None
    assert [p["task_id"] for p in child.routes.puts] == TASKS


async def test_result_order_is_the_task_order_whatever_finishes_first(fake_stack) -> None:
    """Trials finish out of order, yet they start in task order and the report lists
    their classes in task order, attempt 2 right after attempt 1."""
    finished: list[str] = []
    done = {task: asyncio.Event() for task in TASKS}

    async def runner(ctx):
        if ctx.task_id in ("task-0", "task-1") and ctx.attempt == 1:
            later = TASKS[TASKS.index(ctx.task_id) + 1]
            await asyncio.wait_for(done[later].wait(), 5)
        finished.append(f"{ctx.task_id}-{ctx.attempt}")
        done[ctx.task_id].set()
        return trial_result(ctx, "failed")

    child = await _child(fake_stack, spec=_spec(TASKS))
    child.routes.validate = lambda result: {
        "class": "platform_fault"
        if (result["task_id"], result["attempt"]) == ("task-0", 1)
        else f"seen-{result['task_id']}-{result['attempt']}",
        "downgraded_from": None,
        "reason": None,
    }
    report = await run_trials(child.run, runner)
    assert finished[:3] == ["task-2-1", "task-1-1", "task-0-1"]
    assert report.classes == [
        "platform_fault",
        "seen-task-0-2",
        "seen-task-1-1",
        "seen-task-2-1",
        "seen-task-3-1",
        "seen-task-4-1",
    ]
    firsts = [p for p in child.routes.puts if p["attempt"] == 1]
    assert [p["task_id"] for p in firsts] == TASKS
    assert report.posted == report.expected == 6


async def test_cancel_stops_every_trial_in_flight(fake_stack) -> None:
    """A cancel with three trials in flight posts ``cancelled`` for each with only its
    own sandbox, deletes each sandbox after its post, and starts no further task."""
    created: dict[str, str] = {}
    deleted_at_post: dict[str, bool] = {}

    async def runner(ctx):
        created[ctx.trial_id] = await _create(ctx)
        if len(created) == 3:
            ctx.cancel.set()
        await asyncio.sleep(3600)

    child = await _child(fake_stack, spec=_spec(TASKS))
    child.routes.on_post = lambda result: deleted_at_post.update(
        {result["trial_id"]: fake_stack.sandboxes[created[result["trial_id"]]].deleted}
    )
    report = await asyncio.wait_for(run_trials(child.run, runner), 30)
    assert report.cancelled and not report.abandoned
    assert len(child.routes.puts) == 3  # tasks 3 and 4 never start
    assert sorted(p["trial_id"] for p in child.routes.posts) == sorted(created)
    for result in child.routes.posts:
        assert result["class"] == "cancelled"
        assert result["sandboxes"] == [{"sandbox_id": created[result["trial_id"]], "role": "agent"}]
    assert deleted_at_post == dict.fromkeys(created, False)  # per trial: post, then delete
    assert all(s.deleted for s in fake_stack.sandboxes.values())


# --------------------------------------------------------------- the run-deadline cut


async def test_the_run_deadline_cut_records_first_then_cuts_each_trial_in_flight(
    fake_stack,
) -> None:
    """On the trigger the ``run_deadline`` record is appended first, naming
    the trials in flight; each is stopped through the per-trial cancel path, its sandbox
    deleted, then its ``trial_result`` (``platform_fault``, runner detail ``run_deadline``) and
    its post. A trial whose own result came first keeps it; no further trial starts;
    the manifest resolves ``deadline`` from the record."""
    created: dict[str, str] = {}
    started = asyncio.Event()
    deleted_at_post: dict[str, bool] = {}
    child = await _child(fake_stack, spec=_spec(TASKS, parallel=3))

    async def runner(ctx):
        if ctx.task_id == "task-0":
            return trial_result(ctx, "failed")  # finishes before the cut; task-3 takes its slot
        created[ctx.trial_id] = await _create(ctx)
        if len(created) == 3:
            started.set()
        await asyncio.sleep(3600)

    async def trigger() -> None:
        await asyncio.wait_for(started.wait(), 10)
        await asyncio.sleep(0.05)
        child.run.deadline.signal("runner_clock")

    child.routes.on_post = lambda result: deleted_at_post.update(
        {result["trial_id"]: fake_stack.sandboxes[created[result["trial_id"]]].deleted}
        if result["trial_id"] in created
        else {}
    )
    report, _ = await asyncio.wait_for(asyncio.gather(run_trials(child.run, runner), trigger()), 30)
    (record,) = records_of(child.sink.records, "run_deadline")
    assert record["source"] == "runner_clock" and record["signal_received_ns"] is None
    assert sorted(record["in_flight"]) == sorted(created) == sorted(report.cut)
    kinds = [kind for kind, _ in child.kinds()]
    cut_at = kinds.index("run_deadline")
    results = child.results()
    cut_results = [r for r in results if r["trial_id"] in created]
    assert len(cut_results) == 3
    assert all(r["class"] == "platform_fault" for r in cut_results)
    assert all(r["detail_codes"] == ["run_deadline"] for r in cut_results)
    result_positions = [i for i, k in enumerate(kinds) if k == "trial_result"]
    assert len(result_positions) == 4 and sum(1 for i in result_positions if i > cut_at) == 3
    assert deleted_at_post == dict.fromkeys(created, True)  # deleted before each cut claim
    assert {p["task_id"]: p["class"] for p in child.routes.posts} == {
        "task-0": "failed",
        "task-1": "platform_fault",
        "task-2": "platform_fault",
        "task-3": "platform_fault",
    }
    assert len(child.routes.puts) == 4  # task-4 never starts
    assert child.resolve() == (
        "deadline",
        None,
        {"source": "runner_clock", "elapsed_seconds": record["elapsed_seconds"]},
    )
    for result in child.routes.posts:
        if result["trial_id"] in created:
            assert result["detail"][0] == {
                "source": "runner",
                "code": "run_deadline",
                "sandbox_id": None,
                "seq": None,
                "message": None,
            }


async def test_a_cut_after_an_earlier_cause_resolves_deadline_with_that_detail(
    fake_stack,
) -> None:
    """Once the run_deadline record exists, ``stopped`` is ``deadline`` and the earlier
    cause moves to ``stopped_detail``."""
    child = await _child(fake_stack, spec=_spec(TASKS[:2], parallel=2))
    gate_open = asyncio.Event()

    async def runner(ctx):
        if ctx.task_id == "task-0":
            await asyncio.wait_for(gate_open.wait(), 5)
            raise FileNotFoundError(MARKER)
        gate_open.set()
        await asyncio.sleep(0.1)
        child.run.deadline.signal("runner_clock")
        await asyncio.sleep(3600)

    await asyncio.wait_for(run_trials(child.run, runner), 30)
    assert child.run.stop.cause == "trial_fault"
    assert child.resolve()[:2] == ("deadline", "trial_fault:FileNotFoundError")


async def test_a_faulted_trial_is_not_listed_by_a_later_cut_and_its_sandbox_is_deleted(
    fake_stack,
) -> None:
    """Task-0's trial creates a sandbox and raises (``trial_fault``) while
    task-1's runs; the run deadline then cuts. The faulted trial left ``in_flight`` when it
    stopped, so the ``run_deadline`` record names only task-1's trial and the shared
    ``established_cut`` does not read the fault as a cut; its sandbox was deleted."""
    from chutes_sandboxes_runner import sandbox_session as ss

    child = await _child(fake_stack, spec=_spec(TASKS[:2], parallel=2))
    gate_open = asyncio.Event()
    trials: dict[str, str] = {}
    created: dict[str, str] = {}

    async def runner(ctx):
        trials[ctx.task_id] = ctx.trial_id
        if ctx.task_id == "task-0":
            created[ctx.trial_id] = await _create(ctx)
            await asyncio.wait_for(gate_open.wait(), 5)
            raise FileNotFoundError(MARKER)
        gate_open.set()
        await asyncio.sleep(0.1)
        child.run.deadline.signal("runner_clock")
        await asyncio.sleep(3600)

    report = await asyncio.wait_for(run_trials(child.run, runner), 30)
    faulted, cut = trials["task-0"], trials["task-1"]
    (deadline,) = records_of(child.sink.records, "run_deadline")
    assert deadline["in_flight"] == [cut] and report.cut == [cut]
    records = child.run.recorder.records
    assert not ss.established_cut(records, faulted) and ss.established_cut(records, cut)
    assert fake_stack.sandboxes[created[faulted]].deleted
    assert child.resolve()[:2] == ("deadline", "trial_fault:FileNotFoundError")


async def test_a_cut_trials_deletes_are_bounded_by_k(fake_stack, monkeypatch) -> None:
    """The ``k`` deadline (budgets.TEARDOWN_SECONDS) bounds a cut trial's deletes: a delete that
    does not answer does not hold the cut claim back."""
    monkeypatch.setattr(child_mod, "TEARDOWN_SEC", 0.2)
    created = asyncio.Event()
    child = await _child(fake_stack)

    async def runner(ctx):
        await _create(ctx)
        created.set()
        await asyncio.sleep(3600)

    async def trigger() -> None:
        await asyncio.wait_for(created.wait(), 10)
        fake_stack.faults.reply_delay[("DELETE", "/v1/sandboxes/{id}")] = 30.0
        child.run.deadline.signal("runner_clock")

    loop = asyncio.get_running_loop()
    began = loop.time()
    await asyncio.wait_for(asyncio.gather(run_trials(child.run, runner), trigger()), 20)
    assert loop.time() - began < 10
    assert [p["class"] for p in child.routes.posts] == ["platform_fault"]
    fake_stack.faults.reply_delay.clear()


# --------------------------------------------------------------------- the attempt deadline


async def test_an_attempt_past_its_deadline_is_stopped_deleted_and_claimed(fake_stack) -> None:
    """An attempt runs at most ``d_t`` (the task's ``budget.attempt_seconds``) from its
    upsert on the run's clock; then its work stops through the per-trial cancel path, its
    sandbox is deleted and its claim is posted ``failed`` with runner detail ``harness_error``
    (message ``attempt_deadline``). Nothing earlier fires it."""
    clock = ManualClock()
    child = await _child(fake_stack, spec=_spec(attempt_seconds=100), clock=clock)
    created = asyncio.Event()
    stopped = asyncio.Event()

    async def runner(ctx):
        await _create(ctx)
        created.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            stopped.set()
            raise

    task = asyncio.ensure_future(run_trials(child.run, runner))
    await asyncio.wait_for(created.wait(), 10)
    clock.advance(99)
    await asyncio.sleep(0.1)
    assert not stopped.is_set() and child.routes.attempts == []
    clock.advance(1)
    report = await asyncio.wait_for(task, 10)
    assert stopped.is_set()
    (posted,) = child.routes.posts
    assert posted["class"] == "failed"
    assert posted["detail"] == [
        {
            "source": "runner",
            "code": "harness_error",
            "sandbox_id": None,
            "seq": None,
            "message": "attempt_deadline",
        }
    ]
    assert all(s.deleted for s in fake_stack.sandboxes.values())
    assert report.classes == ["failed"] and child.run.stop.cause is None
    assert records_of(child.sink.records, "run_deadline") == []


# -------------------------------------------------------------- Terminus-2's limits


def test_terminus_takes_its_context_limit_from_run_limits() -> None:
    """``max_input_tokens`` is the run's ``run_limits`` value (the gate's
    ``context_window``), ``max_output_tokens`` the spec's; the key is a placeholder."""

    class Gate:
        url = "http://127.0.0.1:1/v1"
        context_window = 200_000

    kwargs = terminus_kwargs(Gate(), 16_384)
    assert kwargs["api_base"] == Gate.url and kwargs["llm_kwargs"]["api_key"] == "gate"
    info = kwargs["model_info"]
    assert (info["max_input_tokens"], info["max_output_tokens"]) == (200_000, 16_384)


def test_the_child_refuses_a_credential_environment() -> None:
    with pytest.raises(SystemExit):
        child_mod.check_environment({"CHUTES_SANDBOX_TOKEN": "x"})
    child_mod.check_environment({"PATH": "/usr/bin"})


def test_a_report_starts_empty() -> None:
    assert RunReport() == RunReport(0, 0, False, False, [], [])


# ------------------------------------------------------------- the redaction run_td installs
# td_main installs child.install_redaction and install_stream_redaction for the run credential
# and provider key.

KEY = "sk-or-v1-canary-supervisor-key-000000000"


def test_child_redacts_token_and_key_from_every_log_record() -> None:
    """The child's logging redacts the runner token and the provider key, including
    third-party loggers with their own handlers and captured warnings."""
    import io
    import logging
    import warnings

    previous_factory = logging.getLogRecordFactory()
    root = logging.getLogger()
    root_handlers = list(root.handlers)
    redactor = None
    try:
        redactor = child_mod.install_redaction([RUNNER_TOKEN, KEY])
        stream = io.StringIO()
        third_party = logging.getLogger("litellm.verbose.test")
        third_party.propagate = False
        third_party.addHandler(logging.StreamHandler(stream))
        third_party.warning("request headers: Authorization: Bearer %s key=%s", RUNNER_TOKEN, KEY)
        warn_stream = io.StringIO()
        logging.getLogger("py.warnings").addHandler(logging.StreamHandler(warn_stream))
        with warnings.catch_warnings():
            warnings.simplefilter("always")
            warnings.warn(f"leaked {KEY}", UserWarning, stacklevel=1)
        output = stream.getvalue() + warn_stream.getvalue()
        assert "request headers" in output and "leaked" in output
        assert RUNNER_TOKEN not in output and KEY not in output
    finally:
        logging.setLogRecordFactory(previous_factory)
        logging.captureWarnings(False)
        for handler in root.handlers:
            if handler not in root_handlers:
                root.removeHandler(handler)
        for handler in root_handlers:
            handler.removeFilter(redactor)


def test_child_redacts_formatted_tracebacks() -> None:
    """A third-party logger's logging.exception carries the canary in its exception text; the
    formatted output (traceback included) is redacted."""
    import io
    import logging

    previous_factory = logging.getLogRecordFactory()
    root = logging.getLogger()
    root_handlers = list(root.handlers)
    redactor = None
    logger = logging.getLogger("third.party.tracebacks")
    handler = logging.StreamHandler(io.StringIO())
    try:
        redactor = child_mod.install_redaction([RUNNER_TOKEN, KEY])
        logger.propagate = False
        logger.addHandler(handler)
        try:
            raise ValueError(f"diagnostic {RUNNER_TOKEN} {KEY}")
        except ValueError:
            logger.exception("ordinary failure")
        try:
            raise RuntimeError(f"stacked {KEY}")
        except RuntimeError:
            logger.error("with stack", exc_info=True, stack_info=True)
        output = handler.stream.getvalue()
        assert "ordinary failure" in output and "ValueError: diagnostic" in output
        assert "Traceback" in output and "RuntimeError: stacked" in output
        assert RUNNER_TOKEN not in output and KEY not in output
    finally:
        logger.removeHandler(handler)
        logging.setLogRecordFactory(previous_factory)
        logging.captureWarnings(False)
        for extra in root.handlers:
            if extra not in root_handlers:
                root.removeHandler(extra)
        for kept in root_handlers:
            kept.removeFilter(redactor)


def test_child_redacts_prints_stderr_writes_and_uncaught_exceptions(tmp_path) -> None:
    """In the child, print(), direct stderr writes, a crashing thread and the final
    uncaught exception are redacted (a fresh interpreter, as the child runs)."""
    import subprocess

    script = tmp_path / "child_probe.py"
    script.write_text(
        f"""
import sys, threading
sys.path[:0] = [{str(REPO_ROOT / "runners")!r}, {str(REPO_ROOT / "src")!r}]
from chutes_sandboxes_runner import child
redactor = child.install_redaction([{RUNNER_TOKEN!r}, {KEY!r}])
child.install_stream_redaction(redactor)
print("printed", {RUNNER_TOKEN!r})
sys.stderr.write("direct " + {KEY!r} + "\\n")
def crash():
    raise RuntimeError("thread " + {KEY!r})
t = threading.Thread(target=crash); t.start(); t.join()
raise SystemError("uncaught " + {RUNNER_TOKEN!r})
"""
    )
    proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=60)
    output = proc.stdout + proc.stderr
    assert proc.returncode != 0
    assert "printed" in output and "direct" in output
    assert "RuntimeError: thread" in output and "SystemError: uncaught" in output
    assert RUNNER_TOKEN not in output and KEY not in output
