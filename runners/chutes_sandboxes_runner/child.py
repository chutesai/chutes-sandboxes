"""The run's trials in the runner TD.

``td_main`` calls ``run_trials`` once per run with the claimed spec. Up to the spec's
``parallel_trials`` trials run at once; tasks start in the spec's order and each task's
attempts run in one slot. Per trial, in the runner chain's order (as in the golden runs):

1. ``trial_open``; the ``trial_upsert`` ``run_call`` accept; ``PUT .../trials/{trial_id}``
   ``{task_id, attempt, started_at}`` (the exact bytes the accept digests) and its outcome;
2. the trial (``harbor_run`` or the QA engine), whose adapters delete its sandboxes;
3. ``trial_result``, then the ``result`` ``run_call`` and ``POST .../result``;
4. The sandbox API's returned class: attempt 2, once, with fresh sandboxes, only after
   ``platform_fault`` and only when the runner's own records hold no chat ``model_call`` accept
   of attempt 1 (J10's prerequisite).
   **In-run re-runs** (shared module revision 6; a run spec v5 signing ``trial_rerun_rule``):
   instead, after attempt n's result the shared module's ``trial_rerun_decision`` over the task's
   claims 1..n and the runner's records decides whether attempt n+1 opens (a provider or platform
   cause at most ``TRIAL_PROVIDER_RERUNS`` times, provider latency once, attempts up to
   ``MAX_TRIAL_ATTEMPT``; J10 and the API decide by the same function). A provider re-run waits
   ``trial_rerun_backoff`` (60, 300, 900 s) on the run's clock, a latency re-run none; the wait
   gives the task's slot back and ends at once on the run's cancel, deadline or stop. Each re-run
   takes a slot again behind the tasks waiting for one, opens behind the breaker (``model_wait``),
   with fresh sandboxes, and only while the run's soft deadline leaves room for it (checked before
   the wait and again right before the attempt opens: the task's ``attempt_seconds``, a QA item's
   worst case). Otherwise the last attempt is the task's final one. Every attempt is a trial of its
   own in the record. The provider latency kind reads the records' timing, which sandboxd signs and
   returns with each append (``records.kept_record``); with a sandboxd that returns none (an
   earlier image) only the sealed instance-wait form, whose seconds the claim names, can justify
   it. A refused re-run upsert (the API's 409 ``retry_not_allowed``) stops the run
   ``trial_upsert_refused``, as any refused upsert.

The ``q`` (pre-trial) and ``k`` (teardown) budgets of ``budgets.py`` bound steps 1 and the cut's
deletes. **The attempt deadline**: each attempt runs for at most the task's
``budget.attempt_seconds`` (``d_t``) from its upsert; then its work is stopped through the per-trial
cancel path, its sandboxes deleted (an unbound one recorded ``abandoned``) and its claim posted
``failed`` with runner detail ``harness_error`` (message ``attempt_deadline``). **Stop causes**
(``manifest.StopState``, the first one wins, its ``stopped_detail`` the exception's class name
only, never a body): a trial ``PUT`` refused or
failed → ``trial_upsert_refused``, except a ``run_deadline_passed`` refusal, which is the
``api_signal`` deadline; a trial's own exception → ``trial_fault``; a result ``POST`` that failed
(never resent) → ``result_post_failed``; the creator's cancel → ``cancelled``; an exhausted grant
→ ``budget``. A stop starts no further trial; the trials in flight finish and post.

**A billed run's fail-fast rule**: after the run's first trial latched
``billing_refused`` or ``credential_expired`` (``gate.ModelGate.billing_refusal``), each new trial
is opened as any trial (step 1) and closed at once ``failed`` with runner detail
``model_provider_error`` "the model gate latched: <note>; an earlier call of the run was refused"
(``billing_fast_result``): no sandbox, no model call. Trials in flight keep their own outcomes.
``credential_expired`` asks the run's renewal once before each such trial and ends with a newer
key; ``billing_refused`` holds for the rest of the run. No manifest ``stopped`` value names it.

**The run's circuit breaker**
(``gate.ModelHealth``): when half the run's trial lanes (at least two) of trials in a row
latched on a provider cause with no completed model call between, a new trial (an attempt 2 too)
waits before step 1, nothing of it written, until the breaker lets it go (``model_wait``). A
trial's provider latch is reported to the breaker when it happens, on the run's clock
(the breaker's ``clock``); every other trial's end is reported after its gate is
finished (``finish_gate``), and in the half-open state lets the next trial go as the probe. The
wait ends with the run's cancel or its deadline (then no trial starts, as before). Trials in flight
are never held.

**The run-deadline cut**: on the first trigger (``Deadline.signal``: the
runner's own clock, ``deadline_run_id``, or a ``run_deadline_passed`` refusal) the signed
``run_deadline`` record is appended first, naming the trials in flight; no attempt starts; each
in-flight trial is cut through the per-trial cancel path, its sandboxes deleted, and its
``trial_result`` (``platform_fault`` with runner detail ``run_deadline``) appended and posted.
A trial whose own ``trial_result`` came first keeps it. **Cancel** (SL-04): in-flight
trials are posted ``cancelled``, then their sandboxes deleted. Trial work that does not stop
within the cancel wait is never acknowledged: the run credential is dropped (``HOLDER.clear()``)
and the run is left without ``run_finish`` for the sandbox API to finalize.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from chutes_sandboxes import client as client_mod
from chutes_sandboxes.catalog import CatalogError, ImageSource, image_source, task_images
from chutes_sandboxes.client import ApiError, SandboxClient, TransportFailure
from chutes_sandboxes.credentials import HOLDER, KEY_ENV, TOKEN_ENV, RedactingFilter
from chutes_sandboxes_runner import budgets
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.cancel import CANCEL_JOIN_SEC, TrialWorkNotStopped
from chutes_sandboxes_runner.manifest import StopState
from chutes_sandboxes_runner.results import (
    Claim,
    ClaimInputs,
    build_qa_result,
    build_result,
    compute_claim,
    deadline_cut_claim,
    detail,
    utc_now,
)

LOG = logging.getLogger("chutes_sandboxes_runner.child")
FORBIDDEN_ENV = (TOKEN_ENV, KEY_ENV, "OPENROUTER_API_KEY", "CHUTES_API_KEY", "RUNNER_TOKEN")
# How long a cancelled or cut trial's own cleanup may run before the runner gives up on it:
# the cooperative join plus a margin. Heartbeat lag (<= 15 s) + this wait stays inside
# the sandbox API's 60 s cancel grace (SL-04).
CANCEL_WAIT_SEC = CANCEL_JOIN_SEC + 5.0
DEFAULT_CAPACITY_WAIT_SECONDS = 600.0  # budgets.CAPACITY_WAIT_SECONDS: the client's capacity wait
# A card_mode run's (budgets.CARD_CAPACITY_WAIT_SECONDS).
CARD_CAPACITY_WAIT_SECONDS = float(budgets.CARD_CAPACITY_WAIT_SECONDS)
PRE_TRIAL_SEC = float(budgets.PRE_TRIAL_SECONDS)  # q: the trial upsert's bound
TEARDOWN_SEC = float(budgets.TEARDOWN_SECONDS)  # k: a cut trial's deletes
DEADLINE_PASSED = "run_deadline_passed"


# ------------------------------------------------------------------------- the clock


class Clock(Protocol):
    """CLOCK_MONOTONIC in nanoseconds, and sleeping on it (tests use a fake clock)."""

    def mono_ns(self) -> int: ...

    async def sleep(self, seconds: float) -> None: ...


class MonotonicClock:
    def mono_ns(self) -> int:
        return time.clock_gettime_ns(time.CLOCK_MONOTONIC)

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


class Deadline:
    """The run deadline's trigger: the runner's own cut time is
    ``claim.received_ns + run_deadline_seconds + 60 s``; the sandbox API's ``deadline_run_id`` and a
    ``run_deadline_passed`` refusal are the ``api_signal``. The first trigger wins."""

    def __init__(
        self,
        clock: Clock,
        *,
        claim_sent_ns: int,
        claim_received_ns: int,
        run_deadline_seconds: int,
    ) -> None:
        self.clock = clock
        self.claim_sent_ns = claim_sent_ns
        self.claim_received_ns = claim_received_ns
        self.run_deadline_seconds = run_deadline_seconds
        self.own_cut_ns = claim_received_ns + (
            run_deadline_seconds + budgets.DEADLINE_SKEW_SECONDS
        ) * (10**9)
        self.event = asyncio.Event()
        self.source: str | None = None
        self.signal_received_ns: int | None = None

    def soft_left(self) -> float:
        """Seconds until the run's soft deadline (``claim.received_ns + run_deadline_seconds``; the
        runner's own cut comes ``DEADLINE_SKEW_SECONDS`` later): what an in-run re-run must fit
        (shared module revision 6)."""
        soft_ns = self.claim_received_ns + self.run_deadline_seconds * 10**9
        return (soft_ns - self.clock.mono_ns()) / 1e9

    def signal(self, source: str, received_ns: int | None = None) -> None:
        if self.event.is_set():
            return
        self.source = source
        self.signal_received_ns = received_ns if source == "api_signal" else None
        self.event.set()

    async def watch_clock(self) -> None:
        """Sleep until the runner's own cut time, then trigger ``runner_clock``."""
        while not self.event.is_set():
            left = self.own_cut_ns - self.clock.mono_ns()
            if left <= 0:
                self.signal("runner_clock")
                return
            await self.clock.sleep(min(left / 1e9, 15.0))

    def record(self, in_flight: list[str]) -> rec.Rec:
        """The ``run_deadline`` record of this trigger, cut now."""
        assert self.source is not None
        return rec.run_deadline(
            source=self.source,
            cut_ns=self.clock.mono_ns(),
            claim_sent_ns=self.claim_sent_ns,
            signal_received_ns=self.signal_received_ns,
            in_flight=in_flight,
        )


def deadline_passed(exc: BaseException) -> bool:
    """A trial upsert refused because the sandbox API reached the run deadline (SL-04)."""
    if not isinstance(exc, ApiError) or exc.error_code != "invalid_request":
        return False
    return exc.details.get("field") == "run_id" and exc.details.get("reason") == DEADLINE_PASSED


# ---------------------------------------------------------------------- the run's parts


class RunRoutes(Protocol):
    """SL-04's trial routes (``td_main.RunApi``); each sends exactly ``body``."""

    async def put_trial(self, run_id: str, trial_id: str, body: bytes) -> None: ...

    async def post_result(self, run_id: str, trial_id: str, body: bytes) -> dict[str, Any]: ...


@dataclass
class TrialContext:
    run_id: str
    trial_id: str
    task_id: str
    attempt: int
    set_doc: dict[str, Any]
    spec: dict[str, Any]
    client: SandboxClient
    gate: Any
    config: dict[str, Any]
    cancel: asyncio.Event | None = None  # set on cancel, before the trial task is cancelled
    task: Mapping[str, Any] = field(default_factory=dict)  # the spec's task
    started_at: str = ""
    # A card_mode run (the spec's ``limits.card_mode``) and its per-call model deadline in seconds
    # (``limits.call_deadline_seconds``); None and False for every other run, whose calls keep the
    # 540 s ``model_call_deadline``.
    call_deadline: float | None = None
    card_mode: bool = False
    # The run's agent timeout (``limits.agent_timeout_seconds``): every task's Harbor agent
    # timeout; None: each task's own.
    agent_timeout: int | None = None


TrialRunner = Callable[[TrialContext], Awaitable[dict[str, Any]]]


def capacity_wait_of(card_mode: bool) -> float:
    """How long the run's sandbox creates (agent and grader) wait for capacity: a card_mode run's
    ``CARD_CAPACITY_WAIT_SECONDS``, every other run's ``DEFAULT_CAPACITY_WAIT_SECONDS``."""
    return CARD_CAPACITY_WAIT_SECONDS if card_mode else DEFAULT_CAPACITY_WAIT_SECONDS


def run_limits(spec: Mapping[str, Any]) -> dict[str, Any]:
    """A trial context's run limits from the verified spec's ``limits``: ``call_deadline`` and
    ``card_mode`` (a card_mode run's ``call_deadline_seconds``, else None and False) and
    ``agent_timeout`` (``agent_timeout_seconds``, else None). The spec was checked at intake
    (``td_main.run_limit_problems``)."""
    limits = spec.get("limits") if isinstance(spec.get("limits"), Mapping) else {}
    card = limits.get("card_mode") is True
    deadline = limits.get("call_deadline_seconds") if card else None
    timeout = limits.get("agent_timeout_seconds")
    return {
        "call_deadline": float(deadline) if isinstance(deadline, int) else None,
        "card_mode": card,
        "agent_timeout": timeout if isinstance(timeout, int) else None,
    }


@dataclass
class RunContext:
    spec: dict[str, Any]
    set_doc: dict[str, Any]
    recorder: rec.Recorder
    client: SandboxClient
    routes: RunRoutes
    gate: Any
    config: dict[str, Any]
    deadline: Deadline
    stop: StopState = field(default_factory=StopState)
    cancel: asyncio.Event = field(default_factory=asyncio.Event)
    bindings: Any = None


@dataclass
class RunReport:
    posted: int = 0
    expected: int = 0
    cancelled: bool = False
    # Trial work did not stop within the cancel wait: nothing more is acknowledged and the run
    # has no run_finish.
    abandoned: bool = False
    classes: list[str] = field(default_factory=list)
    cut: list[str] = field(default_factory=list)  # the run_deadline record's in_flight


# -------------------------------------------------------------------------- the trials


def result_doc(ctx: TrialContext, claim: Any, sandboxes: list, started_at: str) -> dict[str, Any]:
    """The SL-05 result of a claim the runner builds itself (cancelled or cut), its
    ``model_calls`` from the chain's records (J7)."""
    harness = ctx.set_doc.get("harness", "harbor")
    if ctx.gate is not None:
        model_calls = ctx.gate.model_calls(ctx.trial_id)
    else:
        recorder = ctx.client.recorder
        records = recorder.records if recorder is not None else []
        model_calls = ss.model_calls_aggregate(records, ctx.trial_id)
    if harness == ss.QA_HARNESS:
        # A QA trial's result is trial result v2 (no sandboxes, no verdict here).
        return build_qa_result(
            run_id=ctx.run_id,
            trial_id=ctx.trial_id,
            task_id=ctx.task_id,
            set_id=ctx.set_doc["set_id"],
            attempt=ctx.attempt,
            harness={"name": harness, "version": ctx.set_doc.get("harness_version", "unknown")},
            grading=dict(ctx.set_doc["grading"]),
            cls=claim.cls,
            reward_micros=None,
            rewards_micros={},
            verdict=None,
            detail=list(claim.detail),
            model_calls=model_calls,
            started_at=started_at,
        )
    return build_result(
        run_id=ctx.run_id,
        trial_id=ctx.trial_id,
        task_id=ctx.task_id,
        set_id=ctx.set_doc["set_id"],
        attempt=ctx.attempt,
        harness={"name": harness, "version": ctx.set_doc.get("harness_version", "unknown")},
        grading=dict(ctx.set_doc["grading"]),
        sandboxes=sandboxes,
        claim=claim,
        binding=None,
        parser=None,
        patch=None,
        model_calls=model_calls,
        started_at=started_at,
        ended_at=utc_now(),
    )


def cancelled_result(
    ctx: TrialContext, sandboxes: list[dict[str, str]], started_at: str
) -> dict[str, Any]:
    harness = ctx.set_doc.get("harness", "harbor")
    claim = compute_claim(ClaimInputs(harness=harness, cancelled=True))
    return result_doc(ctx, claim, sandboxes, started_at)


def cut_result(ctx: TrialContext, sandboxes: list[dict[str, str]], started_at: str) -> dict:
    """SL-06 rule 2a's claim path: ``platform_fault`` with runner detail ``run_deadline``."""
    return result_doc(ctx, deadline_cut_claim(), sandboxes, started_at)


def attempt_deadline_result(
    ctx: TrialContext, sandboxes: list[dict[str, str]], started_at: str
) -> dict[str, Any]:
    """The attempt deadline: the runner claims ``failed`` with runner detail
    ``harness_error`` (message ``attempt_deadline``); SL-06 decides the class as for any harness
    error, pre-start only on positive pre-start evidence."""
    claim = Claim(
        "failed", None, {}, [detail("runner", "harness_error", message="attempt_deadline")]
    )
    return result_doc(ctx, claim, sandboxes, started_at)


# The cause a billed run's fail-fast trial names after its note.
BILLING_EARLIER = "an earlier call of the run was refused"


def billing_fast_result(ctx: TrialContext, note: str, started_at: str) -> dict[str, Any]:
    """A billed run's trial failed fast (module docstring): ``failed`` with runner detail
    ``model_provider_error`` "the model gate latched: <note>; an earlier call of the run was
    refused" (the API's form), no sandbox and no model call."""
    claim = Claim(
        "failed",
        None,
        {},
        [
            detail(
                "runner",
                "model_provider_error",
                message=f"the model gate latched: {note}; {BILLING_EARLIER}",
            )
        ],
    )
    return result_doc(ctx, claim, [], started_at)


def chat_accepted(records: list[dict[str, Any]], trial_id: str) -> bool:
    """Whether the runner's records hold a chat ``model_call`` accept of ``trial_id``: then the
    trial reached the model, and J10 forbids its attempt 2 whatever the sandbox API answers."""
    return any(
        r.get("observer") == "runner"
        and r.get("op") == "model_call"
        and r.get("stage") == "accept"
        and r["data"].get("purpose") == "chat"
        and r["data"].get("trial_id") == trial_id
        for r in records
    )


def trial_sandboxes(trial_id: str) -> list[dict[str, str]]:
    """The trial's sandboxes as its create bodies bound them."""
    return [
        {"sandbox_id": str(entry["sandbox_id"]), "role": str(entry["role"])}
        for entry in client_mod.CREATED_SANDBOXES
        if entry.get("trial_id") == trial_id and entry.get("role") in ("agent", "grader")
    ][:8]


def trial_lanes(spec: Mapping[str, Any]) -> int:
    """How many of the run's trials run at once: the spec's ``parallel_trials``; for a QA run
    (its spec's ``parallel_trials`` is 1) its ``qa.parallel_calls``, the call slots its
    ``qa_run.QARunner`` shares across the items, so the run's calls, not its items, are bounded
    (call-level parallelism)."""
    if (spec.get("set") or {}).get("harness") == ss.QA_HARNESS:
        return int(spec["qa"]["parallel_calls"])
    return int(spec["parallel_trials"])


async def run_trials(run: RunContext, runner: TrialRunner) -> RunReport:
    spec = run.spec
    recorder = run.recorder
    run_id = spec["run_id"]
    tasks = sorted(spec["tasks"], key=lambda task: task["order"])
    report = RunReport(expected=len(tasks))
    classes: list[list[str]] = [[] for _ in tasks]
    slots = asyncio.Semaphore(trial_lanes(spec))
    lock = asyncio.Lock()  # trial starts and trial_result appends against the cut
    in_flight: dict[str, None] = {}  # started (upsert completed), no trial_result yet
    cut_done = asyncio.Event()
    cut_set: set[str] = set()
    # The run's circuit breaker (module docstring), half the lanes, at least 2.
    health = getattr(run.gate, "health", None)
    if health is not None:
        health.threshold = max(2, -(-trial_lanes(spec) // 2))
        clock = run.deadline.clock
        health.clock = lambda: clock.mono_ns() / 1e9  # A latch is counted when it happens

    def stopping() -> bool:
        return (
            run.cancel.is_set()
            or run.deadline.event.is_set()
            or run.stop.cause is not None
            or report.abandoned
        )

    async def begin_cut() -> None:
        await run.deadline.event.wait()
        async with lock:
            if cut_done.is_set():
                return
            report.cut = list(in_flight)
            cut_set.update(report.cut)
            await recorder.append(run.deadline.record(report.cut))
            cut_done.set()

    async def post(ctx: TrialContext, result: dict[str, Any]) -> dict[str, Any] | None:
        """``trial_result`` was appended; the result ``run_call`` and the POST, never resent."""
        body = rec.canonical_body(result)
        call_id = await recorder.run_call_accept("result", ctx.trial_id, body)
        try:
            answer = await run.routes.post_result(run_id, ctx.trial_id, body)
        except ApiError as exc:
            await recorder.run_call_outcome(call_id, "failed", exc.status)
            run.stop.stop("result_post_failed", exc)
            return None
        except TransportFailure as exc:
            await recorder.run_call_outcome(call_id, "outcome_unknown", None)
            run.stop.stop("result_post_failed", exc)
            return None
        await recorder.run_call_outcome(call_id, "completed", 200)
        report.posted += 1
        return answer

    async def append_result(ctx: TrialContext, result: dict[str, Any]) -> None:
        await recorder.append(rec.trial_result(claim=result))
        in_flight.pop(ctx.trial_id, None)

    async def stop_work(trial_task: asyncio.Future) -> bool:
        """The per-trial cancel path: cancel the trial's work and wait (bounded) until it has
        stopped; ``False`` when it has not (never acknowledged)."""
        trial_task.cancel()
        try:
            await asyncio.wait_for(asyncio.shield(trial_task), timeout=CANCEL_WAIT_SEC)
        except (TrialWorkNotStopped, TimeoutError):
            return False
        except BaseException:  # noqa: BLE001, S110 - a cancelled trial's own outcome
            pass
        return True

    def abandon(reason: str) -> None:
        # Never acknowledge work that may still act: no post, no delete, and no
        # credential for it to use; the sandbox API finalizes the run.
        HOLDER.clear()
        LOG.warning("%s: trial work did not stop; left to the sandbox API", reason)
        report.abandoned = True
        # Every other task's re-run backoff ends now; no cause.
        run.stop.stopped.set()

    async def delete_all(trial_id: str) -> None:
        async def go() -> None:
            for entry in [e for e in client_mod.CREATED_SANDBOXES if e.get("trial_id") == trial_id]:
                with contextlib.suppress(Exception):
                    await run.client.delete_sandbox(str(entry["sandbox_id"]))

        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(go(), timeout=TEARDOWN_SEC)

    async def finish_gate(ctx: TrialContext) -> None:
        """Trial finalization at the gate, then, for a variant run, the relay's: the
        trial's token is refused from now on and each of its relay calls has its ``relay_call``
        outcome before the trial's result."""
        if ctx.gate is not None:
            await ctx.gate.finish_trial()
            state = ctx.gate.state
            if health is not None and not getattr(state, "breaker_counted", False):
                # A provider latch the gate already reported is not counted again.
                health.trial_ended(
                    bool(getattr(state, "provider_latched", False)),
                    run.deadline.clock.mono_ns() / 1e9,
                )
        variant = getattr(run.bindings, "variant", None)
        if variant is not None:
            await variant.end_trial(ctx.trial_id)

    async def model_wait() -> None:
        """A new trial waits while the run's circuit breaker holds new trials
        (module docstring); it returns at once when the run is stopping (``start_trial`` then
        starts nothing)."""
        if health is None:
            return
        clock = run.deadline.clock
        while not stopping():
            wait = health.wait(clock.mono_ns() / 1e9)
            if wait <= 0:
                return
            waits = {
                asyncio.ensure_future(clock.sleep(min(wait, gate_module.BREAKER_POLL))),
                asyncio.ensure_future(run.cancel.wait()),
                asyncio.ensure_future(run.deadline.event.wait()),
            }
            try:
                await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for waiter in waits:
                    waiter.cancel()

    async def start_trial(task: Mapping[str, Any], attempt: int) -> TrialContext | None:
        """Steps 1: under the lock, so the cut sees every started trial."""
        async with lock:
            if stopping():
                return None
            trial_id = str(uuid.uuid4())
            started_at = utc_now()
            await recorder.append(
                rec.trial_open(
                    trial_id=trial_id,
                    task_id=task["task_id"],
                    attempt=attempt,
                    set_id=spec["set"]["set_id"],
                    grading_mode=spec["set"]["grading_mode"],
                )
            )
            body = rec.canonical_body(
                {"task_id": task["task_id"], "attempt": attempt, "started_at": started_at}
            )
            call_id = await recorder.run_call_accept("trial_upsert", trial_id, body)
            try:
                await asyncio.wait_for(
                    run.routes.put_trial(run_id, trial_id, body), timeout=PRE_TRIAL_SEC
                )
            except ApiError as exc:
                await recorder.run_call_outcome(call_id, "failed", exc.status)
                if deadline_passed(exc):
                    run.deadline.signal("api_signal", run.deadline.clock.mono_ns())
                else:
                    run.stop.stop("trial_upsert_refused", exc)
                return None
            except (TransportFailure, TimeoutError) as exc:
                await recorder.run_call_outcome(call_id, "outcome_unknown", None)
                run.stop.stop("trial_upsert_refused", exc)
                return None
            await recorder.run_call_outcome(call_id, "completed", 200)
            in_flight[trial_id] = None
        trial_gate = run.gate.for_trial() if run.gate is not None else None
        if run.bindings is not None:
            # The trial's gate too: a variant run's relay serves the trial through it.
            run.bindings.open_trial(trial_id, task, gate=trial_gate)
        ctx = TrialContext(
            run_id,
            trial_id,
            task["task_id"],
            attempt,
            run.set_doc,
            spec,
            run.client,
            trial_gate,
            run.config,
            run.cancel,
            task,
            started_at,
            **run_limits(spec),
        )
        call_deadline = getattr(ctx, "call_deadline", None)
        card_mode = bool(getattr(ctx, "card_mode", False))
        if trial_gate is not None and (call_deadline is not None or card_mode):
            # A card-mode trial: its gate's own call deadline, and the relay's context rule.
            trial_gate.trial_mode(call_deadline=call_deadline, card_mode=card_mode)
        return ctx

    async def cut_trial(ctx: TrialContext) -> None:
        """The cut trial's claim after its deletes: ``trial_result``, then its post."""
        result = cut_result(ctx, trial_sandboxes(ctx.trial_id), ctx.started_at)
        await append_result(ctx, result)
        await post(ctx, result)

    async def run_trial(
        task: Mapping[str, Any], attempt: int
    ) -> tuple[str, bool, dict[str, Any]] | None:
        """One trial: its class, whether attempt 2 may open without an in-run re-run rule (the
        sandbox API validated ``platform_fault`` and the trial made no chat call), and the runner's
        claim (the result it appended and posted, which ``trial_rerun_decision`` reads), or
        ``None`` when the run stops."""
        ctx = await start_trial(task, attempt)
        if ctx is None:
            return None
        started_at = ctx.started_at
        trial_id = ctx.trial_id
        # A billed run whose credential or account was refused fails new trials fast.
        refusal = getattr(run.gate, "billing_refusal", None)
        refused = await refusal() if callable(refusal) else None
        if refused is not None:

            async def failed_fast() -> dict[str, Any]:
                return billing_fast_result(ctx, refused, started_at)

            trial_task = asyncio.ensure_future(failed_fast())
        else:
            trial_task = asyncio.ensure_future(runner(ctx))
        # The attempt deadline: d_t from the trial upsert, on the run's clock.
        limit = float((task.get("budget") or {}).get("attempt_seconds") or 0)
        timer = asyncio.ensure_future(run.deadline.clock.sleep(limit)) if limit > 0 else None
        waits = {
            trial_task,
            asyncio.ensure_future(run.cancel.wait()),
            asyncio.ensure_future(cut_done.wait()),
        }
        if timer is not None:
            waits.add(timer)
        done, _ = await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
        for waiter in waits - {trial_task}:
            waiter.cancel()
        cut = cut_done.is_set() and trial_id in cut_set
        expired = (
            not cut
            and not run.cancel.is_set()
            and trial_task not in done
            and timer is not None
            and timer in done
        )
        if not cut and not expired and (trial_task not in done or run.cancel.is_set()):
            # Cancel (SL-04): post `cancelled`, then delete. The trial's own work has stopped
            # before the post; the adapters
            # left every DELETE to us. Every in-flight trial of the run takes
            # this branch for itself.
            run.stop.stop("cancelled")
            report.cancelled = True
            if not await stop_work(trial_task):
                abandon("cancel")
                return None
            await finish_gate(ctx)
            async with lock:
                if cut_done.is_set() and trial_id in cut_set:
                    cut = True
                else:
                    result = cancelled_result(ctx, trial_sandboxes(trial_id), started_at)
                    await append_result(ctx, result)
            if not cut:
                try:
                    await post(ctx, result)
                finally:
                    await delete_all(trial_id)
                return None
        if cut or expired:
            # The run-deadline cut (the record is in the chain) or the attempt deadline:
            # the trial's work stops through the per-trial cancel path, its sandboxes are
            # deleted, then its claim's trial_result and post.
            if not await stop_work(trial_task):
                abandon("deadline cut" if cut else "attempt deadline")
                return None
            await finish_gate(ctx)
            await delete_all(trial_id)
            if not cut:
                async with lock:
                    if cut_done.is_set() and trial_id in cut_set:
                        cut = True
                    else:
                        result = attempt_deadline_result(ctx, trial_sandboxes(trial_id), started_at)
                        await append_result(ctx, result)
            if cut:
                await cut_trial(ctx)
                return None
        else:
            try:
                result = trial_task.result()
            except Exception as exc:  # noqa: BLE001 - one trial's fault stops that trial only
                # Its gate is sealed and nothing is posted for it (the sandbox API settles the
                # open trial); the trials in flight finish and post, and no new trial starts. It
                # is no longer in flight, so a later cut does not list it (unless one already
                # did), and its sandboxes are deleted.
                run.stop.stop("trial_fault", exc)
                LOG.warning("trial %s stopped: %s", trial_id, type(exc).__name__)
                async with lock:
                    if not (cut_done.is_set() and trial_id in cut_set):
                        in_flight.pop(trial_id, None)
                await finish_gate(ctx)
                await delete_all(trial_id)
                return None
            await finish_gate(ctx)
            async with lock:
                if cut_done.is_set() and trial_id in cut_set:
                    # The cut came first: the trial is cut although its work had ended.
                    cut = True
                else:
                    await append_result(ctx, result)
            if cut:
                await delete_all(trial_id)
                await cut_trial(ctx)
                return None
        validated = await post(ctx, result)
        if validated is None:
            return None
        if run.gate is not None and run.gate.run_exhausted():
            run.stop.stop("budget")
        cls = validated.get("class", result["class"])
        # J10's prerequisite: the API's platform_fault opens attempt 2 only when
        # the runner's own records hold no chat accept of this attempt.
        return (
            cls,
            cls == "platform_fault" and not chat_accepted(recorder.records, trial_id),
            result,
        )

    def attempt_room(task: Mapping[str, Any]) -> float:
        """Seconds one more attempt of ``task`` may take (shared module revision 6): its
        ``attempt_seconds``, or a QA item's worst case (``qa_trials.QAEngine.item_seconds``, the
        API's ``w_i``: a QA item has no budget of its own)."""
        engine = run.config.get("qa")
        if engine is not None and hasattr(engine, "item_seconds"):
            return float(engine.item_seconds(str(task["task_id"])))
        return float((task.get("budget") or {}).get("attempt_seconds") or 0)

    def room_for(task: Mapping[str, Any], attempt: int, wait: float, why: str) -> bool:
        """The run's soft deadline leaves ``wait`` plus one more attempt of ``task``; the runner
        journal says so when it does not (the task's last attempt is then its final one)."""
        if run.deadline.soft_left() >= wait + attempt_room(task):
            return True
        LOG.warning(
            "task %s: no in-run re-run as attempt %d (%s): the run's deadline leaves no room",
            task["task_id"],
            attempt,
            why,
        )
        return False

    def rerun_plan(
        task: Mapping[str, Any], claims: list[dict[str, Any]], provider_reruns: int
    ) -> tuple[str, float] | None:
        """Shared module revision 6: the next in-run attempt of a task, ``(kind, wait)``, or None
        when the task's last attempt is its final one: ``trial_rerun_decision`` over its claims and
        the runner's records (each with the timing sandboxd signed: ``records.kept_record``, so a
        provider latency re-run is decided on the values J10 reads), the provider re-run's
        backoff (a latency re-run waits none), and room before the run's soft deadline for that
        wait and one more attempt (``room_for``; checked again before the attempt opens)."""
        allowed, kind, why = ss.trial_rerun_decision(spec, claims, recorder.records)
        if not allowed:
            return None
        wait = (
            float(ss.trial_rerun_backoff(provider_reruns))
            if kind == ss.TRIAL_RERUN_PROVIDER
            else 0.0
        )
        if not room_for(task, len(claims) + 1, wait, f"{kind}: {why}"):
            return None
        LOG.warning(
            "task %s: attempt %d re-runs in %.0f s (%s: %s)",
            task["task_id"],
            len(claims) + 1,
            wait,
            kind,
            why,
        )
        return str(kind), wait

    async def rerun_pause(seconds: float) -> bool:
        """A provider re-run's backoff on the run's clock, ended at once by the run's cancel, its
        deadline or any stop (``StopState.stopped``: another trial's fault, a refused upsert or
        post, the budget, an abandoned run); whether the run still goes on."""
        if seconds > 0 and not stopping():
            clock = run.deadline.clock
            waits = {
                asyncio.ensure_future(clock.sleep(seconds)),
                asyncio.ensure_future(run.cancel.wait()),
                asyncio.ensure_future(run.deadline.event.wait()),
                asyncio.ensure_future(run.stop.stopped.wait()),
            }
            try:
                await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for waiter in waits:
                    waiter.cancel()
        return not stopping()

    rerun_rule = ss.trial_rerun_rule(spec)

    async def run_task(index: int, task: Mapping[str, Any]) -> None:
        # The slots are taken in task order and held for every attempt of a task; under the
        # in-run rule a re-run's backoff gives the slot back, and the
        # re-run takes one again behind the tasks already waiting, as a batch's re-run pass would.
        attempt = 1
        allowed = int(task.get("attempts_allowed", 2))
        claims: list[dict[str, Any]] = []
        provider_reruns = 0
        await slots.acquire()
        held = True
        try:
            while True:
                await model_wait()
                if attempt > 1:
                    # After the backoff, the slot and the breaker: room for the attempt again.
                    if rerun_rule is not None and (
                        stopping() or not room_for(task, attempt, 0.0, "after its wait")
                    ):
                        return
                    report.expected += 1
                outcome = await run_trial(task, attempt)
                if outcome is None:
                    return
                cls, platform_fault, claim = outcome
                classes[index].append(cls)
                if rerun_rule is not None:
                    claims.append(claim)
                    planned = rerun_plan(task, claims, provider_reruns)
                    if planned is None:
                        return
                    kind, wait = planned
                    if kind == ss.TRIAL_RERUN_PROVIDER:
                        provider_reruns += 1
                    slots.release()
                    held = False
                    if not await rerun_pause(wait):
                        return
                    await slots.acquire()
                    held = True
                elif not (platform_fault and attempt < allowed):
                    return
                attempt += 1
        finally:
            if held:
                slots.release()

    cutter = asyncio.ensure_future(begin_cut())
    try:
        await asyncio.gather(*(run_task(index, task) for index, task in enumerate(tasks)))
        if run.deadline.event.is_set():
            await cutter  # the record precedes run_finish even with nothing in flight
    finally:
        if not cutter.done():
            cutter.cancel()
    report.classes = [cls for per_task in classes for cls in per_task]
    return report


# --------------------------------------------------------------------- the trial runner


def spec_images(task: Mapping[str, Any]) -> dict[str, ImageSource | None]:
    """The trial's exact image identities from the spec's task."""
    images = task.get("images") or {}
    return {role: image_source(images.get(role)) for role in ("agent", "grader")}


def catalog_images(set_doc: dict[str, Any], task_id: str) -> dict[str, ImageSource | None]:
    """The trial's identities from a task list (the seeding tool's catalog); a task the list
    does not name has none, and the runner then refuses it before any create."""
    try:
        return task_images(set_doc, task_id)
    except CatalogError:
        return {"agent": None, "grader": None}


# The installed agent CLIs of the OpenShell variant (``agents.AGENTS``; run spec v4): their trials
# run the installed-CLI driver (``installed_cli``) through the model relay; Claude Code also in
# installed-CLI root mode (a run spec of v5's shape naming ``agent_mode``; ``root_mode``).
INSTALLED_AGENTS = frozenset({"claude-code", "codex"})
# The function-calling agent (``tool_agent``): its model calls go through the trial's gate
# route as Terminus-2's do, with the set's baked system prompt and tools.
FUNCTION_AGENT = "automationbench-api"
# mini-swe-agent (``mini_agent``): its model calls go through the trial's gate route too.
MINI_AGENT = "mini-swe-agent"


def terminus_kwargs(gate: Any, max_output_tokens: int) -> dict[str, Any]:
    """Terminus-2 talks to the gate over loopback with a placeholder key (never the real one).
    Its context limit is ``max_input_tokens`` from the run's ``run_limits`` record
    (``gate.context_window``); ``max_output_tokens`` is the spec's."""
    return {
        "api_base": gate.url,
        "llm_kwargs": {"num_retries": 0, "api_key": "gate"},
        "model_info": {
            "max_input_tokens": gate.context_window,
            "max_output_tokens": max_output_tokens,
            "max_tokens": max_output_tokens,
            "input_cost_per_token": 0.0,
            "output_cost_per_token": 0.0,
        },
    }


def default_runner(config: dict[str, Any]) -> TrialRunner:
    """The runner TD's trial runner: Harbor (``terminus-2``, the function-calling
    ``automationbench-api``, an installed CLI or ``oracle``) or a QA item."""

    async def run(ctx: TrialContext) -> dict[str, Any]:
        if ctx.set_doc["harness"] == ss.QA_HARNESS:
            # A QA item's trial (``qa_trials.QAEngine``, which td_main prepared).
            return await config["qa"].run_trial(ctx)
        tasks_root = Path(config["tasks_root"])
        images = spec_images(ctx.task)
        model = ctx.spec.get("model") or {}
        if ctx.set_doc["harness"] != "harbor":
            raise ValueError(f"no trial runner for harness {ctx.set_doc['harness']!r}")
        from chutes_sandboxes_runner.harbor_run import HarborTrialSpec, run_harbor_trial

        agent = ctx.spec["agent"]
        agent_kwargs: dict[str, Any] = (
            terminus_kwargs(ctx.gate, int(model["max_output_tokens"]))
            if ctx.gate is not None
            else {}
        )
        model_name = f"openai/{model['model']}" if model else None
        egress_plan = None
        variant = None
        agent_mode = None
        if agent in INSTALLED_AGENTS and ss.spec_root_mode(ctx.spec):
            # Installed-CLI root mode: the installed CLI as root in the trial's standard agent TD,
            # through the run's model relay; the trial is otherwise the standard Harbor path
            # (its plans, grader and grading mode the set's).
            from chutes_sandboxes_runner import installed_cli

            agent_kwargs = installed_cli.root_agent_kwargs(
                agent,
                model["model"],
                relay_root_pem=str(config.get("relay_root_pem") or ""),
                context_window=getattr(ctx.gate, "context_window", None),
                max_output_tokens=int(model["max_output_tokens"]),
                set_id=(ctx.spec.get("set") or {}).get("set_id"),
                call_deadline=getattr(ctx, "call_deadline", None),
                card_mode=bool(getattr(ctx, "card_mode", False)),
            )
            model_name = None
            agent_mode = ss.INSTALLED_CLI_ROOT
        elif agent in INSTALLED_AGENTS:
            # The OpenShell variant: the installed CLI reaches the run's model through the relay
            # only; its create's plan is the run spec's agent plan (installed_cli).
            from chutes_sandboxes_runner import installed_cli

            agent_kwargs = installed_cli.agent_kwargs(
                agent,
                model["model"],
                context_window=getattr(ctx.gate, "context_window", None),
                max_output_tokens=int(model["max_output_tokens"]),
                set_id=(ctx.spec.get("set") or {}).get("set_id"),
                call_deadline=getattr(ctx, "call_deadline", None),
                card_mode=bool(getattr(ctx, "card_mode", False)),
            )
            model_name = None
            egress_plan = ((ctx.spec.get("egress") or {}).get("plans") or {}).get("agent")
            if (
                ss.run_spec_shape(ctx.spec) == ss.RUN_SPEC_SCHEMA_V4
                and ctx.spec.get("sandbox_variant") == ss.OPENSHELL_VARIANT
            ):
                # The verified spec's variant identity (only v4's shape carries it: run spec v7
                # as producers emit it).
                variant = {
                    "sandbox_variant": ctx.spec["sandbox_variant"],
                    "openshell": ctx.spec.get("openshell"),
                }
        elif agent == MINI_AGENT:
            from chutes_sandboxes_runner import mini_agent

            card = bool(getattr(ctx, "card_mode", False))
            agent_kwargs = mini_agent.agent_kwargs(
                getattr(ctx.gate, "url", None),
                model["model"],
                int(model["max_output_tokens"]),
                context_tokens=getattr(ctx.gate, "context_window", None) if card else None,
                call_deadline=getattr(ctx, "call_deadline", None),
            )
            model_name = None
        elif agent == FUNCTION_AGENT:
            from chutes_sandboxes_runner import tool_agent

            agent_kwargs = tool_agent.agent_kwargs(
                getattr(ctx.gate, "url", None),
                model["model"],
                tasks_root / ctx.set_doc["set_id"] / tool_agent.AGENT_DIR,
            )
            model_name = None
        spec = HarborTrialSpec(
            run_id=ctx.run_id,
            trial_id=ctx.trial_id,
            task_id=ctx.task_id,
            set_doc=ctx.set_doc,
            task_dir=tasks_root / ctx.set_doc["set_id"] / ctx.task_id,
            run_allow=list((ctx.spec.get("egress") or {}).get("allow") or []),
            attempt=ctx.attempt,
            api_url=config["api_url"],
            ca_bundle=None,
            trials_dir=Path(config["trials_dir"]),
            images=images,
            agent_name=agent,
            model_name=model_name,
            agent_kwargs=agent_kwargs,
            cancel=ctx.cancel,
            egress_plan=egress_plan,
            variant=variant,
            agent_mode=agent_mode,
            security_profile=ss.task_security_profile(ctx.task),
            # A patch-transfer trial's grader is created with the signed spec's grader plan
            # (harbor_run checks it before any create).
            grader_plan=((ctx.spec.get("egress") or {}).get("plans") or {}).get("grader"),
            # The run's agent timeout: Harbor's override for every task, and the sandbox lifetime.
            agent_timeout_sec=ctx.agent_timeout,
        )
        allowed = frozenset({agent})
        outcome = await run_harbor_trial(
            spec, client=ctx.client, gate=ctx.gate, allowed_agents=allowed
        )
        return outcome.result

    return run


# ------------------------------------------------------------------------ process setup


def install_redaction(secrets: list[str]) -> RedactingFilter:
    """Redact the run credential and the provider key from every log record. The
    record factory cleans each record where it is made, so loggers with their own handlers are
    covered too."""
    redactor = RedactingFilter(secrets)
    previous = logging.getLogRecordFactory()

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = previous(*args, **kwargs)
        redactor.filter(record)
        return record

    logging.setLogRecordFactory(factory)
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(level=logging.WARNING)
    for handler in root.handlers:
        handler.addFilter(redactor)
    logging.captureWarnings(True)
    return redactor


class RedactingStream:
    """A text stream that redacts each write: direct writes and ``print`` calls by third-party
    code are cleaned too."""

    def __init__(self, stream: Any, redactor: RedactingFilter) -> None:
        self._stream = stream
        self._redactor = redactor

    def write(self, text: str) -> int:
        self._stream.write(self._redactor.clean(text))
        return len(text)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def install_stream_redaction(redactor: RedactingFilter) -> None:
    """Redact stdout and stderr and every uncaught exception's traceback, in the main thread and
    in other threads."""
    import threading
    import traceback

    sys.stdout = RedactingStream(sys.stdout, redactor)
    sys.stderr = RedactingStream(sys.stderr, redactor)

    def hook(exc_type: Any, exc: Any, tb: Any) -> None:
        text = "".join(traceback.format_exception(exc_type, exc, tb))
        sys.stderr.write(redactor.clean(text))

    sys.excepthook = hook
    threading.excepthook = lambda args: hook(args.exc_type, args.exc_value, args.exc_traceback)


def check_environment(environ: Mapping[str, str] | None = None) -> None:
    """The process environment holds no credential or key."""
    env = os.environ if environ is None else environ
    leaked = [name for name in FORBIDDEN_ENV if name in env]
    if leaked:
        raise SystemExit(f"refusing to run: credential variables in the environment: {leaked}")
