"""The runner's instance-listing rate (``attest.ListingPacer``).

The listing (``GET /e2e/instances/{chute_id}``) is the one attestation call made with the program
key, which every run shares. Chutes' documentation states 10 a minute per key for it; chutes-api's
code applies no limit (3b5609f4 ``api/e2e/router.py``), so the runner bounds itself: one listing
in any minute per run, each wire attempt counted, so all runs together send at most as many in
any minute as runs are active (``LISTING_SHARE_RUNS``, the stack's runner slots, 10).
These tests run the listing rate at its own values: its numbers, concurrent runs' pacers together,
and whole runs on the fake Chutes of tests/unit/test_runner_e2ee.py (whose other tests hold the
listing rate apart). Function-based tests, synthetic instances only."""

from __future__ import annotations

import asyncio
import json
import math
import random
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module

from tests.fakes.e2ee import CHUTE
from tests.fakes.runner_td import trial_result
from tests.unit.test_runner_e2ee import (  # noqa: F401 (_fast_resends: an autouse fixture)
    VirtualTime,
    _fast_resends,
    claim_message,
    deps,
    e2ee_td,
    latched_result,
    make_chutes,
    most_in_a_window,
    of,
    outcomes,
    pool_chutes,
    timed,
    transport,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
CHUTE_LISTING = "/e2e/instances/"


def test_the_listing_share_keeps_every_run_together_at_the_documented_figure() -> None:
    """The numbers: one listing in any 60 s per run; the runs the share is sized for (the stack's
    runner slots) together reach the documented 10 a minute and no more; a minute is
    no longer than a listing's nonces last (60 s, ``nonce_expires_in``), so a run calling
    continuously is never left without a listing it may take."""
    assert attest.LISTING_ROUTE_LIMIT == 10 and attest.LISTING_SHARE_RUNS == 10
    assert (attest.LISTING_RATE, attest.LISTING_WINDOW) == (1, 60.0)
    per_minute = attest.LISTING_RATE * 60.0 / attest.LISTING_WINDOW
    assert attest.LISTING_SHARE_RUNS * per_minute <= attest.LISTING_ROUTE_LIMIT
    assert attest.LISTING_WINDOW <= 60.0  # the nonces' client TTL (chutes-api NONCE_CLIENT_TTL)


async def test_the_pacer_waits_out_the_minute_and_refuses_past_its_room() -> None:
    clock = VirtualTime()
    pacer = attest.ListingPacer(monotonic=clock, sleep=clock.sleep)
    assert await pacer.take(10.0) and clock.now == 1000.0
    assert pacer.delay() == 60.0
    assert not await pacer.take(59.0)  # the next listing is 60 s away
    assert (pacer.used, clock.now) == (1, 1000.0)  # nothing counted, no wait
    clock.now += 15.0
    assert await pacer.take(120.0) and clock.now == 1060.0  # waited out the rest of the minute
    assert (pacer.used, pacer.waited) == (2, 45.0)
    assert len(pacer.recent) == attest.LISTING_RATE  # only what the window needs is kept


async def test_concurrent_runs_listing_pacers_hold_the_key_to_ten_a_minute() -> None:
    """Across concurrent runs: ``LISTING_SHARE_RUNS`` runs' pacers on one clock, each listing as
    soon as its pacer lets it (some also after random pauses), for 30 minutes: each run lists at
    most once in any minute and all together at most 10 (the documented figure), in sliding
    windows and in minute counters at any offset; and each run gets its listing a minute."""
    rng = random.Random(11)
    now = [0.0]

    async def never(_seconds: float) -> None:  # the driver moves the clock; take never waits
        raise AssertionError("take waited")

    runs = [
        attest.ListingPacer(monotonic=lambda: now[0], sleep=never)
        for _ in range(attest.LISTING_SHARE_RUNS)
    ]
    ready = [rng.uniform(0, 5) for _ in runs]
    sent: list[list[float]] = [[] for _ in runs]
    while True:
        k = min(range(len(runs)), key=lambda i: max(ready[i], now[0] + runs[i].delay()))
        at = max(ready[k], now[0] + runs[k].delay())
        if at >= 1800.0:
            break
        now[0] = at
        while runs[k].delay() > 0:  # a rounding step short of the slot
            now[0] = max(now[0] + runs[k].delay(), math.nextafter(now[0], math.inf))
        assert await runs[k].take(room=math.inf)
        sent[k].append(now[0])
        ready[k] = now[0] + rng.choice([0.0, 0.0, 0.0, rng.uniform(0, 90)])
    together = sorted(t for times in sent for t in times)
    assert all(most_in_a_window(times, 60.0) <= attest.LISTING_RATE for times in sent)
    assert most_in_a_window(together, 60.0) <= attest.LISTING_ROUTE_LIMIT
    for offset in (0.0, 13.7, 29.99, 59.5):
        counters: dict[int, int] = {}
        for t in together:
            counters[int((t + offset) // 60)] = counters.get(int((t + offset) // 60), 0) + 1
        assert max(counters.values()) <= attest.LISTING_ROUTE_LIMIT
    # The bound is met, not idle: the busiest minutes reach it.
    assert most_in_a_window(together, 60.0) == attest.LISTING_ROUTE_LIMIT
    assert all(len(times) >= 25 for times in sent)  # about one a minute each over 30 minutes


async def test_concurrent_pacers_on_the_event_loop_hold_the_rate_together() -> None:
    """The same with real concurrency (scaled: a 0.3 s window): ``LISTING_SHARE_RUNS`` tasks each
    take listings as fast as their pacer allows for 1.0 s; each pacer's listings hold at most one
    per window, all together at most ``LISTING_SHARE_RUNS``."""
    import time

    window = 0.3
    stamps: list[list[float]] = [[] for _ in range(attest.LISTING_SHARE_RUNS)]
    pacers = [
        attest.ListingPacer(monotonic=time.monotonic, sleep=asyncio.sleep, window=window)
        for _ in range(attest.LISTING_SHARE_RUNS)
    ]
    stop = time.monotonic() + 1.0

    async def drive(i: int) -> None:
        while time.monotonic() < stop:
            if not await pacers[i].take(room=stop - time.monotonic()):
                return
            stamps[i].append(pacers[i].recent[-1])
            await asyncio.sleep(0)

    await asyncio.gather(*(drive(i) for i in range(len(pacers))))
    assert all(most_in_a_window(times, window) <= attest.LISTING_RATE for times in stamps)
    together = [t for times in stamps for t in times]
    assert most_in_a_window(together, window) <= attest.LISTING_SHARE_RUNS
    assert all(p.used > 1 and p.waited > 0 for p in pacers)  # each waited out the rate


async def test_spent_nonces_wait_out_the_minute_for_the_next_listing(tmp_path) -> None:
    """A run whose listing's nonces are spent (one per instance) takes its next listing a minute
    after the last, never sooner: prepare's listing, then one a minute; every call completes, each
    on a nonce of a listing taken before it."""
    chutes = make_chutes(nonces_per_instance=1)
    clock = VirtualTime()
    td = await e2ee_td(
        tmp_path,
        chutes,
        calls=3,
        provider_transport=timed(chutes, clock),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    assert clock.listings == [1000.0, 1060.0, 1120.0]
    listings = of(td, "e2e_instances")
    assert listings[0]["trial_id"] is None and all(a["trial_id"] for a in listings[1:])
    chats = of(td, "chat")
    assert len(chats) == 3 == len(chutes.invoked)
    assert all(outcomes(td)[c["call_id"]]["status"] == "completed" for c in chats)


async def test_a_refused_nonce_resend_waits_out_the_minute(tmp_path) -> None:
    """A 403 (the nonce refused) asks for a fresh listing; the resend takes it a minute after the
    last listing and completes on its nonce."""
    chutes = make_chutes()
    clock = VirtualTime()
    chutes.invoke_answers = [httpx.Response(403, json={"detail": "nonce"})]
    td = await e2ee_td(
        tmp_path,
        chutes,
        calls=1,
        provider_transport=timed(chutes, clock),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    assert clock.listings == [1000.0, 1060.0]
    first, second = of(td, "chat")
    assert outcomes(td)[first["call_id"]]["http_status"] == 403
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    assert second["logical_call_id"] == first["logical_call_id"]


async def test_a_listing_resent_after_a_429_counts_against_the_rate(tmp_path) -> None:
    """Each wire attempt of a listing is the key's request: after a 429 the resend waits out the
    minute too (whatever the 429's own wait), and the call completes on the second attempt."""
    chutes = make_chutes(nonces_per_instance=1)
    clock = VirtualTime()
    inner = timed(chutes, clock)
    answered = {"n": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith(CHUTE_LISTING) and len(clock.listings) == 1:
            if answered["n"] == 0:
                answered["n"] += 1
                clock.listings.append(clock.now)
                return httpx.Response(429, json={"detail": "rate"}, headers={"Retry-After": "1"})
        return await inner.handle_async_request(request)

    td = await e2ee_td(
        tmp_path,
        chutes,
        calls=2,
        provider_transport=httpx.MockTransport(handler),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    # Prepare's, the call's first attempt (429) a minute later, its resend a minute after that.
    assert clock.listings == [1000.0, 1060.0, 1120.0]
    listings = of(td, "e2e_instances")
    assert [a["wire_attempt"] for a in listings] == [1, 1, 2]
    assert outcomes(td)[listings[1]["call_id"]]["http_status"] == 429
    assert all(outcomes(td)[c["call_id"]]["status"] == "completed" for c in of(td, "chat"))


async def test_a_listing_the_rate_puts_past_the_deadline_latches_naming_the_deadline(
    tmp_path, monkeypatch
) -> None:
    """The listing rate would put the call's listing past its deadline (scaled: 30 s): nothing is
    sent, and the trial latches ``model_attestation_unavailable`` naming the call's deadline, as
    the evidence rate does, which ``one_rerun_v2`` re-runs."""
    from chutes_sandboxes import batch_rules as br

    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 30.0)
    chutes = make_chutes(nonces_per_instance=1)
    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await e2ee_td(tmp_path, chutes, runner=runner)  # the frozen clock: the wait is 60 s
    await asyncio.wait_for(td.start(), 60)
    (state,) = states
    cause = "the call's deadline passed before an instance"
    assert (state.latch_note, state.named_cause) == ("model_attestation_unavailable", cause)
    assert len(of(td, "e2e_instances")) == 1  # prepare's only: the refresh was not sent
    assert len(chutes.invoked) == 1
    message = f"the model gate latched: model_attestation_unavailable; {cause}"
    assert claim_message(state) == message
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    trial = {"id": result["trial_id"], "state": "finished", "result": result, "sandboxes": []}
    assert br.rerun_decision(trial, list(td.records), br.RERUN_TWO)[:2] == (
        True,
        "attestation_exhausted",
    )


async def test_the_rate_is_the_runs_every_trial_gate_shares_its_pacer(tmp_path) -> None:
    """The rate is the run's, not a trial's: every trial's gate (``ModelGate.for_trial``) holds the
    run's one attestation, so the run's concurrent trials share its listing pacer and its minute."""
    chutes = make_chutes()
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        other = gate.for_trial()
        seen.append((gate.e2ee, other.e2ee))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((mine, other),) = seen
    assert isinstance(mine, attest.ModelAttestation) and other is mine
    assert mine.listing_pacer.used == len(of(td, "e2e_instances")) == 1


async def test_a_29_instance_pool_completes_its_40_call_trial_at_the_listing_rate(
    tmp_path, monkeypatch
) -> None:
    """The on-demand case of tests/unit/test_runner_e2ee.py (item (a)) at the listing rate: 29
    one-GPU instances, every listing naming 5 at random with one nonce each, a trial of 40 calls
    5 s apart. Every call completes; the run lists at most once a minute and sends its evidence
    requests within the budget and the evidence rate; each call waits at most a minute for a
    listing."""
    chutes, _ids = pool_chutes(29, seed=4242)
    clock = VirtualTime()
    calls = 40
    waits: list[float] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for n in range(calls):
            began = clock.now
            await gate.chat([{"role": "user", "content": f"step {n}"}], max_tokens=64)
            waits.append(clock.now - began)
            clock.now += 5.0
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=timed(chutes, clock),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    result = await asyncio.wait_for(td.start(), 120)
    assert result.finish_status == "completed"
    chats = of(td, "chat")
    assert len(chats) == calls == len(chutes.invoked)
    assert all(outcomes(td)[c["call_id"]]["status"] == "completed" for c in chats)
    assert most_in_a_window(clock.listings, attest.LISTING_WINDOW) <= attest.LISTING_RATE
    assert len(clock.evidence) <= attest.MAX_EVIDENCE_CALLS
    assert most_in_a_window(clock.evidence, attest.EVIDENCE_WINDOW) <= attest.EVIDENCE_RATE
    # A call waits for the next listing (a minute at most) and any rounds it needs.
    assert max(waits) <= attest.LISTING_WINDOW * 4
    assert sum(1 for w in waits if w > 0) >= 1


async def test_a_rounds_refused_evidence_is_never_resent_under_the_lock(
    tmp_path, monkeypatch
) -> None:
    """Through ``choose`` (evidence rate 3, the listing rate at its value): a trial's round whose
    evidence answers 503 ends there, nothing sent again under the run's lock (a resend would fall
    inside the route's minute); the call's next round goes on its next fresh listing, a listing
    minute later. Every round is one wire attempt, the run stays within the evidence rate, and
    every call completes. (Prepare's resends and the rate's slot stamping are the pacer's own
    tests.) Three one-GPU instances listed one at a time, one nonce each; a listing takes 5 s
    once (network time)."""
    monkeypatch.setattr(attest, "EVIDENCE_RATE", 3)
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 1.0)
    chutes, ids = pool_chutes(3)
    pick = {"k": 0}
    chutes.listing_pick = lambda _n: [ids[pick["k"]]]
    clock = VirtualTime()
    inner = transport(chutes)
    # By evidence request, from 0: 503s, each ending its round (tests/unit/test_runner_evidence_429.py
    # for the route's minute and the 429s).
    answers = {1: 503, 2: 503, 4: 503, 5: 503, 6: 503}
    seen = {"evidence": 0, "listings": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/chutes/{CHUTE}/evidence":
            clock.evidence.append(clock.now)
            n, seen["evidence"] = seen["evidence"], seen["evidence"] + 1
            if n in answers:
                return httpx.Response(answers[n], json={"detail": "rate"})
        if request.url.path == f"/e2e/instances/{CHUTE}":
            clock.listings.append(clock.now)
            n, seen["listings"] = seen["listings"], seen["listings"] + 1
            if n == 1:
                clock.now += 5.0
        return await inner.handle_async_request(request)

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for k in range(3):
            pick["k"] = k
            await gate.chat([{"role": "user", "content": f"call {k}"}])
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=httpx.MockTransport(handler),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    await asyncio.wait_for(td.start(), 60)
    assert all(outcomes(td)[c["call_id"]]["status"] == "completed" for c in of(td, "chat"))
    assert len(of(td, "chat")) == 3
    assert most_in_a_window(clock.evidence, attest.EVIDENCE_WINDOW) <= attest.EVIDENCE_RATE
    evidence = of(td, "evidence")
    assert [e["wire_attempt"] for e in evidence] == [1] * 8  # never resent within a round
    statuses = [outcomes(td)[e["call_id"]]["http_status"] for e in evidence]
    assert statuses == [200, 503, 503, 200, 503, 503, 503, 200]
    # Each round after a 503 waited for the call's next fresh listing (one a minute).
    assert clock.listings == [1000.0, 1060.0, 1120.0, 1180.0, 1240.0, 1300.0, 1360.0, 1420.0]
    assert clock.evidence == [1000.0, 1065.0, 1120.0, 1180.0, 1240.0, 1300.0, 1360.0, 1420.0]
