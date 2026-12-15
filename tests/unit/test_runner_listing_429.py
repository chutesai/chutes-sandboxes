"""A 429 on the runner's instance listing (``GET /e2e/instances/{chute}``, the program key's) backs
off, honouring Retry-After, and is retried at the listing rate within the call's deadline (at
prepare, within ``PREPARE_LISTING_SECONDS`` of the run start), latching only when that bound is
spent; other refusals keep their own rule. Real time, scaled: a listing minute of 0.25 s and the
bounds below, on the fake Chutes of tests/unit/test_runner_e2ee.py. Function-based tests, synthetic
instances only."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module

from chutes_sandboxes.e2ee import nras
from tests.fakes.e2ee import CHUTE
from tests.fakes.runner_td import trial_result
from tests.unit.test_runner_e2ee import (  # noqa: F401 (_fast_resends: an autouse fixture)
    _fast_resends,
    claim_message,
    deps,
    e2ee_td,
    latched_result,
    make_chutes,
    of,
    outcomes,
    transport,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
LISTING = f"/e2e/instances/{CHUTE}"
WINDOW = 0.25  # the listing minute, scaled (60 s)


@pytest.fixture(autouse=True)
def _scaled(monkeypatch, request):
    """The listing rate and the bounds, scaled to real time: a minute is ``WINDOW`` s, prepare's
    other calls 0.5 s and prepare's listing 1 s (240 s); the numbers test reads them unscaled."""
    if request.node.name == "test_the_listing_429_bounds":
        return
    monkeypatch.setattr(attest, "LISTING_WINDOW", WINDOW)
    monkeypatch.setattr(attest, "PREPARE_RETRY_SECONDS", 0.5)
    monkeypatch.setattr(attest, "PREPARE_LISTING_SECONDS", 1.0)


class Script:
    """The fake Chutes behind a script for its listing: answers ``codes`` in turn (a status, or
    ``(status, Retry-After)``), then the listing; each listing request's real time is kept."""

    def __init__(self, chutes: Any, codes: list[Any], *, after: int = 0) -> None:
        self.inner = transport(chutes)
        self.codes = list(codes)
        self.after = after  # listings answered normally before the script starts
        self.times: list[float] = []

    async def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == LISTING:
            self.times.append(time.monotonic())
            if len(self.times) > self.after and self.codes:
                code = self.codes.pop(0)
                status, retry_after = code if isinstance(code, tuple) else (code, None)
                headers = {"Retry-After": retry_after} if retry_after is not None else {}
                return httpx.Response(status, json={"detail": "fake"}, headers=headers)
        return await self.inner.handle_async_request(request)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


def real_deps(chutes: Any) -> attest.Deps:
    return deps(chutes, time.monotonic, sleep=asyncio.sleep)


def gaps(times: list[float]) -> list[float]:
    return [b - a for a, b in zip(times, times[1:], strict=False)]


async def test_a_429_on_prepares_listing_is_retried_and_the_run_goes_on(tmp_path) -> None:
    """Prepare's listing answers 429 twice, then lists: the run is not stopped. The three wire
    attempts are one logical call, a listing minute apart."""
    chutes = make_chutes()
    script = Script(chutes, [429, 429])
    td = await e2ee_td(
        tmp_path,
        chutes,
        calls=1,
        provider_transport=script.transport(),
        attestation=real_deps(chutes),
    )
    await asyncio.wait_for(td.start(), 30)
    assert td.finish_body()["state"] == "completed"
    listings = of(td, "e2e_instances")
    assert [a["wire_attempt"] for a in listings] == [1, 2, 3]
    assert len({a["logical_call_id"] for a in listings}) == 1
    assert [outcomes(td)[a["call_id"]]["http_status"] for a in listings] == [429, 429, 200]
    assert all(g >= WINDOW * 0.98 for g in gaps(script.times))
    assert outcomes(td)[of(td, "chat")[0]["call_id"]]["status"] == "completed"


async def test_a_429_on_a_trials_listing_is_retried_within_the_calls_deadline(
    tmp_path, monkeypatch
) -> None:
    """A trial's listing refresh (one nonce per instance) answers 429 three times, then lists: the
    call completes on the fourth wire attempt, each a listing minute after the last, inside the
    call's deadline."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 5.0)
    chutes = make_chutes(nonces_per_instance=1)
    script = Script(chutes, [429, 429, 429], after=1)
    td = await e2ee_td(
        tmp_path,
        chutes,
        calls=2,
        provider_transport=script.transport(),
        attestation=real_deps(chutes),
    )
    await asyncio.wait_for(td.start(), 30)
    chats = of(td, "chat")
    assert len(chats) == 2
    assert all(outcomes(td)[c["call_id"]]["status"] == "completed" for c in chats)
    refreshes = [a for a in of(td, "e2e_instances") if a["trial_id"] is not None]
    assert [a["wire_attempt"] for a in refreshes] == [1, 2, 3, 4]
    assert len({a["logical_call_id"] for a in refreshes}) == 1
    assert all(g >= WINDOW * 0.98 for g in gaps(script.times[1:]))


async def test_a_listings_retry_after_is_honoured(tmp_path, monkeypatch) -> None:
    """A 429 whose Retry-After is longer than the listing minute: the next attempt waits for it."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 5.0)
    chutes = make_chutes(nonces_per_instance=1)
    script = Script(chutes, [(429, "0.6")], after=1)
    td = await e2ee_td(
        tmp_path,
        chutes,
        calls=2,
        provider_transport=script.transport(),
        attestation=real_deps(chutes),
    )
    await asyncio.wait_for(td.start(), 30)
    assert all(outcomes(td)[c["call_id"]]["status"] == "completed" for c in of(td, "chat"))
    first_429, resend = script.times[1], script.times[2]
    assert resend - first_429 >= 0.6 * 0.98


async def test_a_429_that_outlasts_the_calls_deadline_latches_naming_it(
    tmp_path, monkeypatch
) -> None:
    """Every listing answers 429: the call keeps trying at the listing rate until its deadline and
    then latches ``model_attestation_unavailable`` naming the 429; no attempt is sent after the
    deadline. (The batch rules keep that form final, as the listing's own bound: batch_rules.py.)"""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.2)
    chutes = make_chutes(nonces_per_instance=1)
    script = Script(chutes, [429] * 50, after=1)
    states: list[Any] = []
    began: list[float] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        began.append(time.monotonic())
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=script.transport(),
        attestation=real_deps(chutes),
    )
    await asyncio.wait_for(td.start(), 30)
    (state,) = states
    cause = "the instance listing could not be refreshed: upstream 429"
    assert (state.latch_note, state.named_cause) == ("model_attestation_unavailable", cause)
    refreshes = [a for a in of(td, "e2e_instances") if a["trial_id"] is not None]
    assert len(refreshes) >= 3  # more than two attempts in 120 s
    assert all(t - began[0] < 1.2 for t in script.times[1:])
    assert len(chutes.invoked) == 1
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    assert (
        result["detail"][0]["message"]
        == f"the model gate latched: model_attestation_unavailable; {cause}"
    )
    assert claim_message(state) == result["detail"][0]["message"]


async def test_prepares_listing_429s_past_its_bound_stop_the_run_unavailable(tmp_path) -> None:
    """At prepare the listing is retried within ``PREPARE_LISTING_SECONDS`` (scaled 1 s); a 429 that
    outlasts it stops the run ``model_attestation_unavailable`` before any trial, as before."""
    chutes = make_chutes()
    script = Script(chutes, [429] * 50)
    started = time.monotonic()
    td = await e2ee_td(
        tmp_path,
        chutes,
        calls=1,
        provider_transport=script.transport(),
        attestation=real_deps(chutes),
    )
    await asyncio.wait_for(td.start(), 30)
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "model_attestation_unavailable")
    assert of(td, "chat") == [] and td.seen("trial") == []
    assert len(script.times) >= 3
    assert script.times[-1] - started < 1.0 + 0.5  # inside the bound (and prepare's start)


@pytest.mark.parametrize("status", [404, 529])
async def test_other_listing_refusals_keep_their_rule(tmp_path, monkeypatch, status) -> None:
    """Only a 429 takes the listing's longer retry: a 529 is resent up to MAX_FETCH_ATTEMPTS within
    prepare's 120 s (scaled 0.5 s) and a 404 is final, as before."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 5.0)
    chutes = make_chutes(nonces_per_instance=1)
    script = Script(chutes, [status] * 50, after=1)
    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        states.append(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=script.transport(),
        attestation=real_deps(chutes),
    )
    await asyncio.wait_for(td.start(), 30)
    (state,) = states
    assert state.named_cause == f"the instance listing could not be refreshed: upstream {status}"
    refreshes = [a for a in of(td, "e2e_instances") if a["trial_id"] is not None]
    if status == 404:
        assert [a["wire_attempt"] for a in refreshes] == [1]
    else:
        assert 2 <= len(refreshes) <= gate_module.MAX_FETCH_ATTEMPTS
        assert script.times[-1] - script.times[1] < 0.5  # prepare's retry bound, scaled


def test_the_listing_429_bounds() -> None:
    """The numbers (unscaled): prepare's listing bound leaves a minute of the run start's 300 s
    allowance for prepare's other calls; the attempt cap covers a whole call deadline at one
    listing a minute; Retry-After is read as delta-seconds or a date and not capped."""
    from chutes_sandboxes_runner import budgets

    assert attest.PREPARE_LISTING_SECONDS + 60 <= budgets.RUN_OVERHEAD_PARTS["run_start"]
    assert attest.LISTING_MAX_ATTEMPTS * attest.LISTING_WINDOW >= gate_module.CALL_DEADLINE
    assert attest.listing_retry_after("90") == 90.0  # beyond the gate's 30 s cap
    assert attest.listing_retry_after(None) == 0.0
    assert attest.listing_retry_after("soon") == 0.0
    assert attest.listing_retry_after("-5") == 0.0


# --------------------------------------------- a trial's listing resent one wire attempt per look


class _NewKey:
    """A billed run's renewal as the gate sees it (``renew``): each ask brings a newer key."""

    def __init__(self, gate: Any) -> None:
        self.gate, self.asked = gate, 0

    async def renew(self) -> int:
        self.asked += 1
        self.gate.set_key(f"sk-synthetic-renewed-{self.asked:024d}")
        return 1

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass


@pytest.mark.parametrize(
    "held_by",
    ["the evidence rate", "a round past the deadline", "a renewed listing the rate holds"],
)
async def test_a_listing_that_came_on_its_resend_is_not_the_calls_reason(
    tmp_path, monkeypatch, held_by
) -> None:
    """Call X excludes the attested A and needs the newly listed B. X's listing is answered 529 and
    its resend, a look later, lists A and B: the listing came. B's round then cannot end by X's 1 s
    deadline (the evidence rate puts it a minute away, or NVIDIA answers after the deadline). X ends
    on "the call's deadline passed before an instance", the form ``one_rerun_v2`` re-runs, not on
    the 529 its listing no longer stood on. On a billed run (its listing rate 3 in 3 s here): the
    resend is answered 401, the renewal brings a newer key and the listing made again with it is
    held by the rate past X's deadline; that new listing has no answer yet, so X ends on the
    deadline too."""
    from chutes_sandboxes import batch_rules as br
    from tests.unit.test_runner_e2ee import IDS
    from tests.unit.test_runner_hosted_retry import _choose_after

    chutes = make_chutes(2, nonces_per_instance=20)
    a, _b = IDS
    chutes.listing_ids = [a]  # prepare attests A only
    renewed = held_by == "a renewed listing the rate holds"
    if held_by == "the evidence rate":
        monkeypatch.setattr(attest, "EVIDENCE_RATE", 1)
    if renewed:
        monkeypatch.setattr(attest, "LISTING_RATE", 3)
        monkeypatch.setattr(attest, "LISTING_WINDOW", 3.0)
    script = Script(chutes, [529, 401] if renewed else [529], after=1)  # the trial's listings
    slow = {"on": False}
    renewals: list[_NewKey] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if slow["on"] and request.url.host == nras.NRAS_HOST and request.method == "POST":
            await asyncio.sleep(1.5)
        return await script.handler(request)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        chutes.listing_ids = None  # A and B listed from now on
        slow["on"] = held_by == "a round past the deadline"
        if renewed:
            session.gate.renewal = _NewKey(session.gate)
            renewals.append(session.gate.renewal)
        with pytest.raises(gate_module.AttestationUnavailable) as info:
            await session.choose(gate.state, loop.time() + 1.0, set(), exclude=frozenset({a}))
        return info.value.reason, info.value.note

    td, (reason, note) = await _choose_after(
        tmp_path,
        chutes,
        act,
        attestation=real_deps(chutes),
        provider_transport=httpx.MockTransport(handler),
    )
    assert (reason, note) == (gate_module.DEADLINE_BEFORE_INSTANCE, "model_attestation_unavailable")
    refreshes = [x for x in of(td, "e2e_instances") if x["trial_id"] is not None]
    statuses = [529, 401] if renewed else [529, 200]
    assert [outcomes(td)[x["call_id"]]["http_status"] for x in refreshes] == statuses
    assert [x["wire_attempt"] for x in refreshes] == [1, 2]
    assert [renewal.asked for renewal in renewals] == ([1] if renewed else [])
    message = f"the model gate latched: model_attestation_unavailable; {reason}"
    assert br.RERUN_ATTESTATION_V2.fullmatch(message)


async def test_a_listings_retry_after_holds_every_listing_of_the_run(tmp_path, monkeypatch) -> None:
    """A billed run's rate, 3 in any minute: call X's listing is answered 429 asking 1 s; call Y,
    which needs a listing too, does not list inside that wait either. One listing after the wait
    (X's resend or Y's, whichever takes the lock first) serves both."""
    from tests.unit.test_runner_e2ee import IDS
    from tests.unit.test_runner_hosted_retry import _choose_after

    monkeypatch.setattr(attest, "LISTING_RATE", 3)
    chutes = make_chutes(1, nonces_per_instance=20)
    script = Script(chutes, [(429, "1.0")], after=1)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        session.refresh()  # the current listing's nonces are not live: each call needs a listing
        first = asyncio.ensure_future(session.choose(gate.state, loop.time() + 5.0, set()))
        await asyncio.sleep(0.05)  # X was answered 429
        second = await session.choose(gate.state, loop.time() + 5.0, set())
        return (await first).instance_id, second.instance_id

    td, (x_instance, y_instance) = await _choose_after(
        tmp_path,
        chutes,
        act,
        attestation=real_deps(chutes),
        provider_transport=script.transport(),
    )
    assert x_instance == y_instance == IDS[0]
    refused, *later = script.times[1:]
    assert later and all(t - refused >= 1.0 * 0.98 for t in later)
    refreshes = [x for x in of(td, "e2e_instances") if x["trial_id"] is not None]
    assert [outcomes(td)[x["call_id"]]["http_status"] for x in refreshes] == [429, 200]


async def test_a_listing_resend_due_after_its_retry_after_holds_no_lock(tmp_path, monkeypatch):
    """A 429 asking 0.6 s on call X's listing: a call Y that can use the current listing's instance
    has it at once meanwhile (X does not wait out the Retry-After holding the run's lock)."""
    from tests.unit.test_runner_e2ee import IDS
    from tests.unit.test_runner_hosted_retry import _choose_after

    chutes = make_chutes(2, nonces_per_instance=20)
    a, _b = IDS
    chutes.listing_ids = [a]
    script = Script(chutes, [(429, "0.6")], after=1)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        waiting = asyncio.ensure_future(
            session.choose(gate.state, loop.time() + 1.5, set(), exclude=frozenset({a}))
        )
        while len(script.times) < 2:  # X's listing was sent (prepare's is the first)
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)  # and answered 429: X waits out its Retry-After
        started = loop.time()
        choice = await session.choose(gate.state, loop.time() + 1.5, set())
        took = loop.time() - started
        with pytest.raises(gate_module.AttestationUnavailable):
            await waiting
        return choice.instance_id, took

    _td, (instance, took) = await _choose_after(
        tmp_path,
        chutes,
        act,
        attestation=real_deps(chutes),
        provider_transport=script.transport(),
    )
    assert instance == a and took < 0.15, took


async def test_a_far_retry_after_holds_the_runs_listings_only_to_the_calls_bound(
    tmp_path, monkeypatch
) -> None:
    """Call X's listing is answered 429 asking an hour. X ends at its 1 s
    deadline naming the 429; the run's listings are held only to X's bound, so call Y, made right
    after the 429 with a 3 s deadline, lists once X's bound has passed and has its instance."""
    from tests.unit.test_runner_e2ee import IDS
    from tests.unit.test_runner_hosted_retry import _choose_after

    chutes = make_chutes(1, nonces_per_instance=20)
    script = Script(chutes, [(429, "3600")], after=1)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        session.refresh()  # the current listing's nonces are not live: each call needs a listing
        bound = loop.time() + 1.0  # X's deadline, its 429's bound (loop time is time.monotonic)
        first = asyncio.ensure_future(session.choose(gate.state, bound, set()))
        while len(script.times) < 2:  # X's listing was sent (prepare's is the first)
            await asyncio.sleep(0.01)
        second = await session.choose(gate.state, loop.time() + 3.0, set())
        with pytest.raises(gate_module.AttestationUnavailable) as info:
            await first
        return second.instance_id, info.value.reason, bound

    _td, (instance, reason, bound) = await _choose_after(
        tmp_path,
        chutes,
        act,
        attestation=real_deps(chutes),
        provider_transport=script.transport(),
    )
    assert instance == IDS[0]
    assert reason == "the instance listing could not be refreshed: upstream 429"
    listed = script.times[2]
    assert bound - 0.02 <= listed < bound + 1.0  # held to X's bound, not the hour
