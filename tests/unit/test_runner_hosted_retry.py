"""Provider failures on hosted runs never count against the model, at the call level and in the
runner.

Chutes' edge can answer ``POST /e2e/invoke`` 404 ``{"error":"not found"}`` on every attested
instance of a chute for minutes while every listing goes on naming them. These tests replay that
pattern and check the runner's rules: the edge's 404 names no instance, so the call waits its
backoff and is sent again preferring another instance, nothing dropped; a 404 in the API's own
form ("Instance not found") drops the instance until a later listing names it again and keeps it
out of the call until the call's next wait; a call with no usable instance waits for the next
listing until its deadline; billed runs list 3 times a minute; and the circuit breaker holds new
trials while the model is unavailable. (tests/unit/test_runner_route_outage.py runs whole outages.)

Function-based tests over ``td_main.run_td`` with the fake Chutes of ``tests.fakes.chutes_e2ee_api``
(as tests/unit/test_runner_e2ee.py), and over ``attest`` and ``gate`` directly.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module

from chutes_sandboxes.e2ee import nras
from tests.fakes.e2ee import CHUTE
from tests.fakes.runner_td import trial_result
from tests.unit.test_runner_e2ee import (
    IDS,
    Clock,
    accepts,
    deps,
    e2ee_td,
    j6,
    j13,
    make_chutes,
    of,
    outcomes,
    transport,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
EDGE_404 = {"error": "not found"}  # the body Chutes' edge answers
INSTANCE_404 = {"detail": "Instance not found"}  # chutes-api's own answer for the instance
TOKEN_LISTING = re.compile(r"-l([0-9]+)-n[0-9]+-")


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    """The gate's resend waits are taken at once, the listing rate is held apart (each test here
    lists on a clock that does not move), and a waiting call looks again after 50 ms."""
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.0)
    monkeypatch.setattr(attest, "LISTING_RATE", 10**6)
    monkeypatch.setattr(attest, "RELIST_INTERVAL", 0.05, raising=False)  # absent before the change


def rotating_burst(chutes, burst: dict[int, str]) -> httpx.MockTransport:
    """``transport(chutes)``, but an invoke carrying a nonce of listing ``n`` sent to the instance
    ``burst[n]`` is answered 404 ``{"error":"not found"}`` at once, as Chutes' edge did: every
    instance is answered gone in its turn while each listing still names it with fresh nonces."""
    inner = transport(chutes)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke":
            found = TOKEN_LISTING.search(request.headers.get("x-e2e-nonce", ""))
            if found and burst.get(int(found.group(1))) == request.headers.get("x-instance-id"):
                chutes.requests.append(request)
                return httpx.Response(404, json=EDGE_404)
        return await inner.handle_async_request(request)

    return httpx.MockTransport(handler)


def latch_messages(state: gate_module.GateState) -> str | None:
    if not state.latched:
        return None
    cause = "; ".join(item for item in (state.latch_note, state.named_cause) if item)
    return f"the model gate latched: {cause}" if cause else "the model gate latched"


# ------------------------------------------------------------------------------- the replay


async def test_a_404_burst_on_every_instance_no_longer_latches_six_parallel_trials(
    tmp_path, monkeypatch
) -> None:
    """The pattern, six trials at once: every listing names both attested instances with fresh
    nonces, first the one Chutes' edge answers 404 for that listing's nonces (A for the first
    listing's, B for the second's, A for the third's, B for the fourth's). The calls spread over
    both instances, so every listing made has its 404. The edge's 404 names no instance: the call
    waits its backoff (taken at once here) and is sent again, preferring another instance, and
    every trial's every call completes: nothing latches, every 404 is a recorded ``failed``
    attempt followed by the call's next wire attempt, and J6 and J13 pass."""
    chutes = make_chutes(2, nonces_per_instance=20)
    a, b = IDS
    order = {1: [a, b], 2: [b, a], 3: [a, b], 4: [b, a]}
    chutes.listing_pick = lambda n: order.get(n, [a, b])
    burst = {1: a, 2: b, 3: a, 4: b}
    latched: dict[str, str | None] = {}

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for n in range(4):
            try:
                await gate.chat([{"role": "user", "content": f"{ctx.task_id} step {n}"}])
            except gate_module.GateRefused:
                break
        latched[ctx.task_id] = latch_messages(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    tasks = [f"task-{n}" for n in range(6)]
    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        task_ids=tasks,
        parallel=6,
        provider_transport=rotating_burst(chutes, burst),
    )
    await asyncio.wait_for(td.start(), 120)
    assert td.finish_body()["state"] == "completed"
    assert latched == dict.fromkeys(tasks), latched
    chats = of(td, "chat")
    results = outcomes(td)
    gone = [c for c in chats if results[c["call_id"]]["http_status"] == 404]
    # Every listing made had its 404 (at least two listings: the first 404 asks for one).
    listed = {int(TOKEN_LISTING.search(c["e2ee"]["nonce"]).group(1)) for c in gone}
    assert chutes.listings >= 2 and listed == set(range(1, chutes.listings + 1))
    assert {c["e2ee"]["instance_id"] for c in gone} == {a, b}
    completed = [c for c in chats if results[c["call_id"]]["status"] == "completed"]
    assert len(completed) == 6 * 4
    for refused in gone:
        # Each 404 is followed by the next wire attempt of its call (the other instance is
        # preferred, but the same one is taken when only it has an unused nonce of the listing;
        # the preference itself is checked in
        # test_the_call_that_had_the_404_goes_to_the_other_and_the_next_call_returns).
        nxt = [
            c
            for c in chats
            if c["logical_call_id"] == refused["logical_call_id"]
            and c["wire_attempt"] == refused["wire_attempt"] + 1
        ]
        assert len(nxt) == 1
    # A came back after its 404 at the first listing: later calls went to it again.
    first_a_404 = min(chats.index(c) for c in gone if c["e2ee"]["instance_id"] == a)
    assert any(
        c["e2ee"]["instance_id"] == a and results[c["call_id"]]["status"] == "completed"
        for c in chats[first_a_404 + 1 :]
    )
    for trial in {c["trial_id"] for c in chats}:
        assert j6(td, trial) == ("pass", None)
    assert j13(td, monkeypatch)["run"] == "pass"


# ---------------------------------------------------------------- gone, then listed again


@pytest.mark.parametrize("answer", [EDGE_404, INSTANCE_404], ids=["edge", "instance"])
async def test_the_call_that_had_the_404_goes_to_the_other_and_the_next_call_returns(
    tmp_path, monkeypatch, answer
) -> None:
    """The edge's 404 sends the call's next attempt to the other instance (it avoids the one that
    answered; nothing is dropped); a 404 in the API's own form drops its instance until a later
    listing names it again and keeps it out of the call until the call's next wait (as an
    instance failure does), so the call goes at once to the other. Either way the run's next call
    is sent to A again."""
    chutes = make_chutes(2, nonces_per_instance=1)
    a, b = IDS
    chutes.invoke_answers.append(httpx.Response(404, json=answer))
    td = await e2ee_td(tmp_path, chutes, calls=3)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    chats = of(td, "chat")
    first, resend = chats[0], chats[1]
    assert (
        first["e2ee"]["instance_id"] == a and outcomes(td)[first["call_id"]]["http_status"] == 404
    )
    assert resend["logical_call_id"] == first["logical_call_id"]
    assert resend["e2ee"]["instance_id"] == b
    later = [c for c in chats[2:] if c["logical_call_id"] != first["logical_call_id"]]
    assert a in {c["e2ee"]["instance_id"] for c in later}
    assert all(outcomes(td)[c["call_id"]]["status"] == "completed" for c in chats[1:])
    assert j13(td, monkeypatch)["run"] == "pass"


async def test_a_gone_instance_is_out_only_until_a_later_listing_names_it() -> None:
    """``drop`` marks the listing generation; ``is_gone`` holds until a listing of a later
    generation; ``dropped`` names the instances out now."""
    session = attest.ModelAttestation(
        gate=object(), model="m/x", chute_id="c", session_sha256="0" * 64
    )
    session.generation = 3
    session.drop("i-1")
    assert session.is_gone("i-1") and session.dropped == {"i-1"}
    session.generation = 4
    assert not session.is_gone("i-1") and session.dropped == set()


# ------------------------------------------------------------------- a call waits


async def _choose_after(tmp_path, chutes, act, **kw: Any) -> list[Any]:
    """Run one trial whose runner calls ``act(gate, session)`` and keep what it returns."""
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        seen.append(await act(gate, gate.e2ee))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner, **kw)
    await asyncio.wait_for(td.start(), 60)
    return [td, *seen]


async def test_a_call_with_no_usable_instance_waits_for_the_next_listing(tmp_path) -> None:
    """The fresh listing names no instance the call may use: the call no longer latches at once;
    it waits (the lock released), lists again, and has the instance once a listing names it."""
    chutes = make_chutes(1, nonces_per_instance=3)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        chutes.listing_ids = []  # Chutes lists no instance for a while
        session.refresh()

        async def recover():
            await asyncio.sleep(0.2)
            chutes.listing_ids = None

        task = asyncio.ensure_future(recover())
        started = loop.time()
        choice = await session.choose(gate.state, loop.time() + 30, set())
        await task
        return choice.instance_id, loop.time() - started

    td, (instance, waited) = await _choose_after(tmp_path, chutes, act)
    assert instance == IDS[0]
    assert waited >= 0.2
    listings = of(td, "e2e_instances")
    assert len(listings) >= 3  # prepare's, the empty ones while it waited, the one that names it


async def test_only_the_deadline_ends_the_wait(tmp_path) -> None:
    """Nothing usable comes: the call is refused only once its deadline has passed, with the
    reason it stood on and the attestation note, after listing again while it waited."""
    chutes = make_chutes(1, nonces_per_instance=3)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        chutes.listing_ids = []  # listings that name no instance at all
        session.refresh()
        started = loop.time()
        with pytest.raises(gate_module.AttestationUnavailable) as info:
            await session.choose(gate.state, loop.time() + 0.4, set())
        return info.value.reason, info.value.note, loop.time() - started

    td, (reason, note, waited) = await _choose_after(tmp_path, chutes, act)
    assert reason == "no listed instance is attested with an unused nonce"
    assert note == "model_attestation_unavailable"
    assert waited >= 0.4
    assert len(of(td, "e2e_instances")) >= 3


async def test_a_listing_that_cannot_be_refreshed_is_waited_out_too(tmp_path) -> None:
    """Chutes answers the listing 404 ("No E2E-capable instances available") for a while: the
    call waits and lists again, and has its instance once the listing answers again."""
    chutes = make_chutes(1, nonces_per_instance=3)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        chutes.status["instances"] = 404
        session.refresh()

        async def recover():
            await asyncio.sleep(0.2)
            del chutes.status["instances"]

        task = asyncio.ensure_future(recover())
        choice = await session.choose(gate.state, loop.time() + 30, set())
        await task
        return choice.instance_id

    td, instance = await _choose_after(tmp_path, chutes, act)
    assert instance == IDS[0]
    statuses = [outcomes(td)[a["call_id"]]["http_status"] for a in of(td, "e2e_instances")]
    assert 404 in statuses and statuses[-1] == 200


async def test_a_listing_refused_402_ends_the_call_at_once(tmp_path) -> None:
    """The waits are for provider failures only: a listing refused 402 (on a billed run, the
    account; 401 the same, the credential) ends the look at once, as before; the gate names it
    ``billing_refused`` on a billed run (tests/unit/test_billing_run_e2ee.py)."""
    chutes = make_chutes(1, nonces_per_instance=3)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        chutes.status["instances"] = 402
        session.refresh()
        started = loop.time()
        with pytest.raises(gate_module.AttestationUnavailable) as info:
            await session.choose(gate.state, loop.time() + 30, set())
        return info.value.reason, loop.time() - started

    _td, (reason, waited) = await _choose_after(tmp_path, chutes, act)
    assert reason == "the instance listing could not be refreshed: upstream 402"
    assert waited < 5


# ------------------------------------------------------------------ billed listing rate


def test_a_billed_run_lists_three_times_a_minute_and_a_program_key_run_once(monkeypatch) -> None:
    monkeypatch.setattr(attest, "LISTING_RATE", 1)  # the module's own value (the fixture's aside)

    class Billed:
        renewal = object()

    class ProgramKey:
        renewal = None

    billed = attest.ModelAttestation(
        gate=Billed(), model="m/x", chute_id="c", session_sha256="0" * 64
    )
    program = attest.ModelAttestation(
        gate=ProgramKey(), model="m/x", chute_id="c", session_sha256="0" * 64
    )
    assert attest.LISTING_RATE_BILLED == 3
    assert billed.listing_pacer.rate == 3 and program.listing_pacer.rate == attest.LISTING_RATE


async def test_a_billed_runs_three_listings_go_within_a_minute_and_the_fourth_waits(
    monkeypatch,
) -> None:
    monkeypatch.setattr(attest, "LISTING_RATE", 1)
    clock = Clock()
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock.now += seconds

    pacer = attest.ListingPacer(
        monotonic=clock, sleep=sleep, rate=max(attest.LISTING_RATE, attest.LISTING_RATE_BILLED)
    )
    for _ in range(3):
        assert await pacer.take(120)
        clock.now += 1
    assert slept == []
    assert await pacer.take(120)
    assert slept == [pytest.approx(57.0)]


# ------------------------------------------------------------------ the circuit breaker


def _latched(cause: str, note: str | None = None) -> gate_module.GateState:
    state = gate_module.GateState(trial_id="t")
    gate_module.ModelGate._latch(state, "model_provider_error", cause, note)
    return state


def test_the_provider_latch_forms_the_breaker_counts() -> None:
    counted = [
        _latched("upstream 529 after 9"),
        _latched("upstream 503 after 4"),
        _latched("instance failure: no reply by the call's deadline"),
        _latched("the request could not be sent after 7"),
        _latched(
            "upstream 404: the instance is gone after 2; no listed instance is attested with an"
            " unused nonce",
            "model_attestation_unavailable",
        ),
        _latched(
            "no listed instance is attested with an unused nonce", "model_attestation_unavailable"
        ),
    ]
    assert all(state.provider_latched for state in counted)
    not_counted = [
        gate_module.GateState(trial_id="t"),
        _latched("the trial ended before the reply"),
        _latched("upstream 401 after 1", gate_module.CREDENTIAL_EXPIRED),
        _latched("upstream 402 after 1", gate_module.BILLING_REFUSED),
        _latched("the reply does not decrypt (aead)", "model_attestation_failed"),
    ]
    assert not any(state.provider_latched for state in not_counted)
    budget = gate_module.GateState(trial_id="t")
    gate_module.ModelGate._latch(budget, "model_budget_exceeded", "budget")
    assert not budget.provider_latched


def test_the_breaker_opens_holds_probes_and_closes() -> None:
    health = gate_module.ModelHealth(threshold=3)
    for _ in range(2):
        health.trial_ended(True, 100.0)
    assert health.state == "closed" and health.wait(100.0) == 0.0
    health.trial_ended(True, 100.0)
    assert health.state == "open" and health.wait(130.0) == pytest.approx(30.0)
    assert health.wait(160.0) == 0.0  # the hold ended: this trial goes as the probe
    assert health.state == "half_open" and health.wait(160.0) == gate_module.BREAKER_POLL
    health.trial_ended(True, 200.0)  # the probe latched too: open again, twice as long
    assert health.state == "open" and health.wait(200.0) == pytest.approx(120.0)
    health.success()  # a call of the run completed meanwhile
    assert health.state == "closed" and health.wait(201.0) == 0.0 and health.failures == 0


def test_the_breaker_doubles_to_its_cap_and_gives_up_after_an_hour() -> None:
    health = gate_module.ModelHealth(threshold=1)
    now = 0.0
    health.trial_ended(True, now)
    holds = []
    while not health.gave_up:
        holds.append(health.hold)
        now = health.until
        assert health.wait(now) == 0.0
        health.trial_ended(True, now)
    assert holds[:5] == [60.0, 120.0, 240.0, 480.0, 600.0]
    assert max(holds) == gate_module.BREAKER_HOLD_MAX
    assert now >= gate_module.BREAKER_GIVE_UP
    assert health.state == "closed" and health.wait(now) == 0.0
    health.trial_ended(True, now + 1)
    assert health.state == "closed"
    health.success()  # the model answered again: a later outage is held again
    assert not health.gave_up
    health.trial_ended(True, now + 2)
    assert health.state == "open"


def test_a_probe_that_ends_without_a_provider_latch_or_a_completed_call_lets_the_next_go() -> None:
    """A probe that never reached the model (its sandbox did not start, its agent failed before a
    call) says nothing of the model. It does not close the breaker: the next trial goes as the
    probe, the others keep waiting, and only a completed call closes it."""
    health = gate_module.ModelHealth(threshold=1)
    health.trial_ended(True, 0.0)
    assert health.wait(60.0) == 0.0 and health.state == "half_open"
    assert health.wait(60.0) == gate_module.BREAKER_POLL  # the others wait for the probe
    health.trial_ended(False, 61.0)
    assert health.state == "open"
    assert health.wait(61.0) == 0.0 and health.state == "half_open"  # the next probe
    assert health.wait(61.0) == gate_module.BREAKER_POLL
    health.trial_ended(True, 70.0)  # that probe latched on a provider cause: twice as long
    assert health.state == "open" and health.wait(70.0) == pytest.approx(120.0)
    health.success()
    assert health.state == "closed" and health.wait(71.0) == 0.0


def _bare_gate() -> gate_module.ModelGate:
    return gate_module.ModelGate(
        provider="chutes",
        model="m/x",
        key="sk-synthetic-bare",
        recorder=object(),
        store=object(),
        grant=gate_module.Budget(10, 100_000),
        max_output_tokens=64,
    )


def test_every_trial_gate_shares_the_runs_breaker() -> None:
    """Through ``ModelGate.for_trial`` itself: every trial gate holds the run's one breaker, each
    with its own state, and its trial state reports a provider latch to it; a QA judge's gate has a
    breaker of its own."""
    gate = _bare_gate()
    trials = [gate.for_trial() for _ in range(3)]
    assert all(trial.health is gate.health for trial in trials)
    assert len({id(trial.state) for trial in trials}) == 3
    trials[0].start_trial("t-1")
    assert trials[0].state.on_provider_latch is not None
    judge = gate.judge_gate(model="m/judge", max_output_tokens=64)
    assert judge.health is not gate.health and judge.for_trial().health is judge.health


def test_a_provider_latch_is_counted_when_it_happens_and_once() -> None:
    """With the run's clock set (``child.run_trials`` sets it), the breaker counts a trial's
    provider latch at the latch, once, whatever latches follow; a latch that is not the provider's
    is not counted then (the trial's end reports it)."""
    gate = _bare_gate()
    now = [100.0]
    gate.health.clock = lambda: now[0]
    gate.health.threshold = 2
    first, second, third = (gate.for_trial() for _ in range(3))
    for n, trial in enumerate((first, second, third)):
        trial.start_trial(f"t-{n}")
    first._latch(first.state, "model_provider_error", "upstream 529 after 9")
    first._latch(first.state, "model_provider_error", "upstream 529 after 9")  # once per trial
    assert (gate.health.failures, gate.health.state) == (1, "closed")
    assert first.state.breaker_counted
    third._latch(third.state, "model_budget_exceeded", "budget")
    assert not third.state.breaker_counted and gate.health.failures == 1
    now[0] = 130.0
    second._latch(
        second.state, "model_provider_error", "instance failure: no reply by the call's deadline"
    )
    assert gate.health.state == "open" and gate.health.wait(130.0) == pytest.approx(60.0)


async def test_the_runner_holds_new_trials_while_the_model_is_unavailable(
    tmp_path, monkeypatch
) -> None:
    """Two lanes, four tasks: the first two trials latch on a provider cause (Chutes' 529 at the
    call's deadline), which opens the breaker (half of two lanes, at least two); of the last two,
    one starts only after the hold, as the probe, and its call completes, which closes the
    breaker, so the other starts then, without another hold. Nothing of a held trial is written
    before it starts: its ``trial_open`` (a trial's first record) is appended only after the hold.
    Times are the run's clock (the test TD's manual clock, driven here)."""
    monkeypatch.setattr(gate_module, "BREAKER_HOLD_FIRST", 0.5, raising=False)
    monkeypatch.setattr(gate_module, "BREAKER_POLL", 0.05, raising=False)
    chutes = make_chutes(1, nonces_per_instance=5)
    starts: dict[str, float] = {}
    ends: dict[str, float] = {}
    holder: dict[str, Any] = {}

    def now() -> float:
        return holder["td"].clock.mono_ns() / 1e9

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        starts[ctx.task_id] = now()
        if ctx.task_id in ("task-0", "task-1"):
            gate._latch(gate.state, "model_provider_error", "upstream 529 after 9")
        else:
            await gate.chat([{"role": "user", "content": ctx.task_id}])
        ends[ctx.task_id] = now()
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path, chutes, runner=runner, task_ids=[f"task-{n}" for n in range(4)], parallel=2
    )
    holder["td"] = td
    opened_at: dict[str, float] = {}
    append = td.sink.append

    async def stamped(kind: str, stage: str, data: dict) -> Any:
        if kind == "trial_open":
            opened_at[data["task_id"]] = now()
        return await append(kind, stage, data)

    td.sink.append = stamped  # type: ignore[method-assign]
    task = td.start()

    async def drive() -> None:
        while not task.done():
            await asyncio.sleep(0.005)
            td.clock.advance(0.05)

    driver = asyncio.ensure_future(drive())
    try:
        await asyncio.wait_for(task, 60)
    finally:
        driver.cancel()
    assert td.finish_body()["state"] == "completed"
    assert set(starts) == {"task-0", "task-1", "task-2", "task-3"}
    opened = max(ends["task-0"], ends["task-1"])
    probe, other = sorted(("task-2", "task-3"), key=starts.__getitem__)
    assert starts[probe] - opened >= 0.5
    assert starts[other] >= ends[probe]  # after the probe's call completed
    assert starts[other] - ends[probe] < 0.5  # not another hold
    opens = [r for r in td.records if r["op"] == "trial_open"]
    assert len(opens) == 4
    assert opened_at[probe] - opened >= 0.5  # nothing of the held trial before the hold's end
    assert opened_at[other] >= ends[probe]


async def test_the_breaker_counts_a_provider_latch_before_the_trials_verifier_ends(
    tmp_path, monkeypatch
) -> None:
    """Two lanes, three tasks. task-0 latches on a provider cause, then its trial goes on for 3 s (a
    verifier and teardown); task-1 latches and ends. The breaker counts both latches when they
    happen, so it opens at task-1's latch and task-2 waits out the hold while task-0 is still
    running. task-2's call completes and closes the breaker; task-0's end counts nothing again."""
    monkeypatch.setattr(gate_module, "BREAKER_HOLD_FIRST", 0.5, raising=False)
    monkeypatch.setattr(gate_module, "BREAKER_POLL", 0.05, raising=False)
    chutes = make_chutes(1, nonces_per_instance=5)
    starts: dict[str, float] = {}
    latched: dict[str, float] = {}
    ends: dict[str, float] = {}
    holder: dict[str, Any] = {}

    def now() -> float:
        return holder["td"].clock.mono_ns() / 1e9

    async def runner(ctx):
        gate = ctx.gate
        holder["health"] = gate.health
        gate.start_trial(ctx.trial_id, ctx.attempt)
        starts[ctx.task_id] = now()
        if ctx.task_id in ("task-0", "task-1"):
            gate._latch(gate.state, "model_provider_error", "upstream 529 after 9")
            latched[ctx.task_id] = now()
            if ctx.task_id == "task-0":
                while now() < latched["task-0"] + 3.0:  # the verifier, on the run's clock
                    await asyncio.sleep(0.005)
        else:
            await gate.chat([{"role": "user", "content": ctx.task_id}])
        ends[ctx.task_id] = now()
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path, chutes, runner=runner, task_ids=[f"task-{n}" for n in range(3)], parallel=2
    )
    holder["td"] = td
    task = td.start()

    async def drive() -> None:
        while not task.done():
            await asyncio.sleep(0.005)
            td.clock.advance(0.05)

    driver = asyncio.ensure_future(drive())
    try:
        await asyncio.wait_for(task, 60)
    finally:
        driver.cancel()
    assert td.finish_body()["state"] == "completed"
    opened = max(latched["task-0"], latched["task-1"])
    assert starts["task-2"] - opened >= 0.5  # held from the second latch
    assert starts["task-2"] < ends["task-0"]  # while task-0 was still running
    health = holder["health"]
    assert (health.state, health.failures, health.opened) == ("closed", 0, 1)


async def test_a_run_without_provider_latches_never_holds_a_trial(tmp_path) -> None:
    chutes = make_chutes(1, nonces_per_instance=5)
    td = await e2ee_td(
        tmp_path, chutes, calls=1, task_ids=["task-0", "task-1", "task-2"], parallel=1
    )
    started = time.monotonic()
    await asyncio.wait_for(td.start(), 60)
    assert time.monotonic() - started < 30
    assert len([a for a in accepts(td) if a["purpose"] == "chat"]) == 3


def test_a_fresh_session_is_built_with_the_billed_rate_from_the_gates_renewal(monkeypatch) -> None:
    monkeypatch.setattr(attest, "LISTING_RATE", 1)
    gate = gate_module.ModelGate.__new__(gate_module.ModelGate)
    gate.renewal = object()
    session = attest.ModelAttestation(gate=gate, model="m/x", chute_id="c", session_sha256="0" * 64)
    assert session.listing_pacer.rate == 3


# ------------------------------------------------- the class table over the runner's own forms


def _published(klass: str, message: str | None = None, verdict: Any = None) -> dict:
    """A trial as the batch rules read it (the API's published result)."""
    detail = (
        [{"source": "runner", "code": "model_provider_error", "message": message}]
        if message is not None
        else []
    )
    return {
        "id": "t",
        "attempt": 1,
        "state": "finished",
        "result": {"class": klass, "reward_micros": None, "detail": detail, "verdict": verdict},
        "sandboxes": [],
    }


def test_a_sandbox_start_failure_is_a_platform_fault_rerun_and_never_scored() -> None:
    """``sandbox_start_failed`` with ``td_code`` ``dns_unavailable_at_start`` (the start's DoT probe
    unanswered; the sandbox's error is marked ``retryable: false``): the agent sandbox was created
    and never started its candidate, so the runner claims ``platform_fault`` (re-run in the run as
    attempt 2, J10's case), and the class table makes it not scored and re-run under
    provider_rerun_v3 (as under one_rerun_v2): never counted against the model, whatever the error's
    retryable flag."""
    from chutes_sandboxes_runner.results import ClaimInputs, compute_claim

    from chutes_sandboxes import batch_rules as br

    claim = compute_claim(
        ClaimInputs(harness="harbor", agent_created=True, agent_candidate_started=False)
    )
    assert claim.cls == "platform_fault"
    trial = _published("platform_fault")
    assert br.not_scored_cause(trial) == "platform_fault"
    for rule in (br.RERUN_THREE, br.RERUN_TWO):
        rerun, kind, _why = br.rerun_decision(trial, None, rule)
        assert rerun and kind == "platform_fault"


def test_the_runners_new_latch_forms_are_not_scored_model_unavailable() -> None:
    """The latch a call gives at its deadline after waiting (the refusal it stood on, then the
    reason) and the immediate one are both ``model_unavailable``: not scored, and re-run under
    provider_rerun_v3; the same latch with a verifier verdict is scored."""
    from chutes_sandboxes import batch_rules as br

    forms = [
        "the model gate latched: model_attestation_unavailable; no listed instance is attested"
        " with an unused nonce",
        "the model gate latched: model_attestation_unavailable; upstream 404: the instance is"
        " gone after 2; no listed instance is attested with an unused nonce",
        "the model gate latched: model_attestation_unavailable; the instance listing could not"
        " be refreshed: upstream 404",
    ]
    for message in forms:
        trial = _published("failed", message)
        assert br.not_scored_cause(trial) == "model_unavailable", message
        assert br.rerun_decision(trial, None, br.RERUN_THREE)[0] is True
        assert br.not_scored_cause(_published("failed", message, verdict={"kind": "x"})) is None


# ----------------------------------------------------- a call that waits for an instance


async def test_a_trial_ended_while_its_call_waits_for_an_instance_names_the_wait(tmp_path) -> None:
    """The agent's time runs out (the trial is sealed) while its call waits for an instance. The
    seal names the wait with the attestation's note (not "the trial ended before the call's
    outcome", which no rule reads as the provider's), so an ungraded trial is not scored
    (model_unavailable) and the breaker counts it; nothing of the attempt was written."""
    chutes = make_chutes(1, nonces_per_instance=3)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.listing_ids = []  # no instance listed from now on
        gate.e2ee.refresh()
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "two"}]))
        await asyncio.sleep(0.3)
        await gate.finish_trial()  # the seal, as the agent's timeout gives it
        with pytest.raises(gate_module.GateRefused):
            await call
        seen.append(gate.state)
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state),) = seen
    assert state.latch_note == "model_attestation_unavailable"
    assert re.fullmatch(
        r"the trial ended while the call waited [0-9]+ s for an instance", state.latch_cause
    )
    assert state.named_cause == state.latch_cause and state.provider_latched
    assert latch_messages(state) == (
        f"the model gate latched: model_attestation_unavailable; {state.latch_cause}"
    )
    assert len(of(td, "chat")) == 1  # the waiting call's attempt was never written
    from chutes_sandboxes import batch_rules as br

    message = latch_messages(state)
    assert br.not_scored_cause(_published("failed", message)) == "model_unavailable"


async def test_a_waiting_call_never_holds_the_lock_through_the_listing_rate(
    tmp_path, monkeypatch
) -> None:
    """Scaled (one listing a second): two calls wait (each excludes both attested
    instances, as after a 404 from each); a third call of the run that can use the fresh listing
    gets its instance at once every time, never behind a waiting call's listing-rate wait under the
    run's lock."""
    monkeypatch.setattr(attest, "LISTING_RATE", 1)
    monkeypatch.setattr(attest, "LISTING_WINDOW", 1.0)
    chutes = make_chutes(2, nonces_per_instance=50)
    a, b = IDS

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        excluded = frozenset({a, b})
        waiting = [
            asyncio.ensure_future(
                session.choose(gate.state, loop.time() + 3.0, set(), exclude=excluded)
            )
            for _ in range(2)
        ]
        await asyncio.sleep(1.2)
        took = []
        for _ in range(4):
            started = loop.time()
            await session.choose(gate.state, loop.time() + 3.0, set())
            took.append(loop.time() - started)
            await asyncio.sleep(0.25)
        reasons = []
        for call in waiting:
            with pytest.raises(gate_module.AttestationUnavailable) as info:
                await call
            reasons.append(info.value.reason)
        # Each waiting call ends on the reason it stood on: only instances it excludes are listed.
        assert reasons == [gate_module.NO_OTHER_INSTANCE] * 2
        return took

    attestation = deps(chutes, time.monotonic, sleep=asyncio.sleep)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        seen.append(await act(gate, gate.e2ee))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner, attestation=attestation)
    await asyncio.wait_for(td.start(), 60)
    ((took),) = seen
    assert max(took) < 0.15, took


# ------------------------------------------------------------------------ a bare latch's triggers


def _malformed(request: httpx.Request) -> httpx.Response:
    raise httpx.RemoteProtocolError("illegal status line: bytearray(b'NOT HTTP')", request=request)


@pytest.mark.parametrize(
    "answer, form",
    [
        ("cut", "reply cut after headers (RemoteProtocolError)"),
        ("malformed", "malformed reply (RemoteProtocolError)"),
    ],
)
async def test_a_cut_or_malformed_reply_is_named_not_scored_and_re_run(
    tmp_path, monkeypatch, answer, form
) -> None:
    """A reply cut after its headers and a malformed reply (not HTTP) are gate-level provider
    faults: lost replies, sent again until the call's charged failures are used up (6 here; a
    reply that is not HTTP is a broken connection, not bounded by ``MALFORMED_RESENDS``) and then
    named; the trial's result message carries the name, the class table makes an ungraded trial
    ``provider_error`` (not scored) and provider_rerun_v3 re-runs it; the breaker counts it. (A
    bare latch, whatever its trigger, classifies the same.)"""
    from chutes_sandboxes_runner.results import ClaimInputs, compute_claim

    from chutes_sandboxes import batch_rules as br
    from tests.unit.test_runner_e2ee import _cut

    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 0.0)
    chutes = make_chutes(1, nonces_per_instance=10)
    monkeypatch.setattr(gate_module, "MAX_CHARGED_FAILURES", 6)
    attempts = 6 + 1
    chutes.invoke_answers.extend([_cut(200) if answer == "cut" else _malformed] * attempts)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state),) = seen
    assert state.latch_cause == state.named_cause == form and state.provider_latched
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=True,
            gate_detail=state.latch_detail,
            gate_note=state.latch_note,
            gate_cause=state.named_cause,
        )
    )
    detail = [d for d in claim.detail if d["source"] == "runner"]
    assert detail[0]["message"] == f"the model gate latched: {form}"
    trial = {
        "id": "t",
        "attempt": 1,
        "state": "finished",
        "result": {"class": "failed", "reward_micros": None, "verdict": None, "detail": detail},
        "sandboxes": [],
    }
    assert br.not_scored_cause(trial) == "provider_error"
    assert br.rerun_decision(trial, None, br.RERUN_THREE)[:2] == (True, "provider")
    bare = {
        **trial,
        "result": {
            **trial["result"],
            "detail": [{**detail[0], "message": "the model gate latched"}],
        },
    }
    assert br.not_scored_cause(bare) == "provider_error"
    assert br.rerun_decision(bare, None, br.RERUN_THREE)[:2] == (True, "provider")


# ---------------------------------------------------------------- no wait under the run's lock


def listing_refused(chutes, answer: dict[str, Any]) -> httpx.MockTransport:
    """``transport(chutes)``, but while ``answer["status"]`` is set every instance listing is
    answered with it (and ``answer["retry_after"]`` as its Retry-After); each listing request's
    real time is kept in ``answer["times"]``."""
    inner = transport(chutes)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/e2e/instances/{CHUTE}":
            answer.setdefault("times", []).append(time.monotonic())
            if answer.get("status"):
                headers = (
                    {"Retry-After": answer["retry_after"]} if answer.get("retry_after") else {}
                )
                return httpx.Response(answer["status"], json={"detail": "x"}, headers=headers)
        return await inner.handle_async_request(request)

    return httpx.MockTransport(handler)


@pytest.mark.parametrize("case", ["529 resent", "429 resent", "the listing after a round"])
async def test_a_waiting_calls_listing_waits_never_hold_the_runs_lock(
    tmp_path, monkeypatch, case
) -> None:
    """Call X waits for an instance (it excludes the attested A, as after a 404 from it). Its look's
    listing is answered 529 (resent after the backoff, 0.6 s here) or 429 (resent after its
    Retry-After, 0.6 s), or, after a round on a newly listed B that the chute's evidence leaves out,
    its next listing is held by the listing rate (one a second here). X waits those out with the
    run's lock released, so call Y, which can use A from the fresh listing at once, has A at once
    every time. A resent listing stays one logical call, its wire attempts the backoff apart, and X
    ends at its deadline on the reason it stood on."""
    chutes = make_chutes(2, nonces_per_instance=50)
    a, b = IDS
    chutes.listing_ids = [a]  # prepare attests A only
    answer: dict[str, Any] = {}
    if case == "the listing after a round":
        monkeypatch.setattr(attest, "LISTING_RATE", 1)
        monkeypatch.setattr(attest, "LISTING_WINDOW", 1.0)
    else:
        monkeypatch.setattr(gate_module, "retry_delay_from", lambda *args, **kw: 0.6)
    status = {"529 resent": 529, "429 resent": 429}.get(case)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        if case == "the listing after a round":
            chutes.listing_ids = None  # B listed too; the chute's evidence leaves it out
            chutes.chute_omit = {b}
        waiting = asyncio.ensure_future(
            session.choose(gate.state, loop.time() + 3.0, set(), exclude=frozenset({a}))
        )
        if status is not None:
            answer.update(status=status, retry_after="0.6" if status == 429 else None)
            await asyncio.sleep(0.1)  # X's first listing attempt was answered
        else:
            while session.pacer.used < 2:  # X's round took its evidence slot
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.05)
        took = []
        for _ in range(3):
            started = loop.time()
            choice = await session.choose(gate.state, loop.time() + 3.0, set())
            took.append(loop.time() - started)
            assert choice.instance_id == a
            await asyncio.sleep(0.25)
        with pytest.raises(gate_module.AttestationUnavailable) as info:
            await waiting
        return took, info.value.reason

    attestation = deps(chutes, time.monotonic, sleep=asyncio.sleep)
    td, (took, reason) = await _choose_after(
        tmp_path,
        chutes,
        act,
        attestation=attestation,
        provider_transport=listing_refused(chutes, answer),
    )
    assert max(took) < 0.15, took
    if status is None:
        assert reason == gate_module.NO_OTHER_INSTANCE  # only A, which X excludes, is attested
        return
    assert reason == f"the instance listing could not be refreshed: upstream {status}"
    refreshes = [x for x in of(td, "e2e_instances") if x["trial_id"] is not None]
    first = [x for x in refreshes if x["logical_call_id"] == refreshes[0]["logical_call_id"]]
    assert [x["wire_attempt"] for x in first] == list(range(1, len(first) + 1))
    assert len(first) >= 3
    times = answer["times"][1 : 1 + len(first)]  # after prepare's
    assert all(
        later - earlier >= 0.6 * 0.98 for earlier, later in zip(times, times[1:], strict=False)
    )
    assert {outcomes(td)[x["call_id"]]["http_status"] for x in first} == {status}


async def test_a_later_look_that_meets_the_deadline_ends_on_the_reason_the_call_waited_on(
    tmp_path,
) -> None:
    """Call X waits on "no other attested instance" (it excludes the only attested A). A later
    look finds a newly listed B whose round (NVIDIA answering after 1.5 s) runs past X's
    deadline. That look ends on the reason X stood on, as the same wait ending between looks
    does, not "the call's deadline passed before an instance", the form ``one_rerun_v2``
    re-runs. The round still decided B."""
    chutes = make_chutes(2, nonces_per_instance=50)
    a, b = IDS
    chutes.listing_ids = [a]
    slow = {"on": False}
    inner = transport(chutes)

    async def handler(request: httpx.Request) -> httpx.Response:
        if slow["on"] and request.url.host == nras.NRAS_HOST and request.method == "POST":
            await asyncio.sleep(1.5)
        return await inner.handle_async_request(request)

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        waiting = asyncio.ensure_future(
            session.choose(gate.state, loop.time() + 1.0, set(), exclude=frozenset({a}))
        )
        await asyncio.sleep(0.2)  # X has looked and waits
        chutes.listing_ids = None
        slow["on"] = True
        with pytest.raises(gate_module.AttestationUnavailable) as info:
            await waiting
        return info.value.reason, info.value.note, session.verified

    td, (reason, note, verified) = await _choose_after(
        tmp_path, chutes, act, provider_transport=httpx.MockTransport(handler)
    )
    assert reason == gate_module.NO_OTHER_INSTANCE
    assert note == "model_attestation_unavailable"
    assert b in {instance for instance, _key in verified}
    assert len(of(td, "evidence")) == 2  # prepare's and the late look's round


async def test_a_seal_during_a_look_that_has_not_waited_does_not_name_an_instance_wait(
    tmp_path,
) -> None:
    """The instance-wait form is the seal's only once the call has waited for an instance. A trial
    sealed while its call's first look is still in its listing request (it has not waited) latches
    as any open call does, "the trial ended before the call's outcome", with no attestation note."""
    chutes = make_chutes(1, nonces_per_instance=1)
    inner = transport(chutes)
    slow = {"on": False}

    async def handler(request: httpx.Request) -> httpx.Response:
        if slow["on"] and request.url.path == f"/e2e/instances/{CHUTE}":
            await asyncio.sleep(2.0)
        return await inner.handle_async_request(request)

    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])  # the listing's one nonce
        slow["on"] = True
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "two"}]))
        await asyncio.sleep(0.3)
        await gate.finish_trial()
        with pytest.raises(gate_module.GateRefused):
            await call
        seen.append(gate.state)
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path, chutes, runner=runner, provider_transport=httpx.MockTransport(handler)
    )
    await asyncio.wait_for(td.start(), 60)
    ((state),) = seen
    assert (state.latch_note, state.latch_cause) == (
        None,
        "the trial ended before the call's outcome",
    )
    assert not state.provider_latched
    assert len(of(td, "chat")) == 1


async def test_a_seal_while_a_call_waits_after_a_404_names_the_refusal_it_stood_on(
    tmp_path, monkeypatch
) -> None:
    """The seal's standing form. The call's first attempt is answered the edge's 404, so it waits
    its backoff (5 s here) before it is sent again; the trial is sealed meanwhile. The latch names
    the 404 it stood on, then the wait; the class table reads it ``model_unavailable`` and the
    breaker counts it."""
    from chutes_sandboxes import batch_rules as br

    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 5.0)
    chutes = make_chutes(1, nonces_per_instance=3)
    chutes.invoke_answers.append(httpx.Response(404, json=EDGE_404))
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "one"}]))
        await asyncio.sleep(0.3)
        await gate.finish_trial()
        with pytest.raises(gate_module.GateRefused):
            await call
        seen.append(gate.state)
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state),) = seen
    assert state.latch_note is None
    cause = "upstream 404: the instance is gone; the trial ended during the retry wait"
    assert state.latch_cause == state.named_cause == cause
    assert state.provider_latched
    message = latch_messages(state)
    assert br.not_scored_cause(_published("failed", message)) == "model_unavailable"
    (chat,) = of(td, "chat")
    assert outcomes(td)[chat["call_id"]]["http_status"] == 404


async def test_a_round_the_evidence_rate_holds_is_waited_for_with_the_lock_released(
    tmp_path, monkeypatch
) -> None:
    """Scaled (one evidence request a second): call X excludes the attested A
    and needs the newly listed B, whose round the evidence rate holds. X waits for the slot with the
    run's lock released, so call Y has A at once from the fresh listing each time; X then lists
    again and has B."""
    monkeypatch.setattr(attest, "EVIDENCE_RATE", 1)
    monkeypatch.setattr(attest, "EVIDENCE_WINDOW", 1.0)
    chutes = make_chutes(2, nonces_per_instance=50)
    a, b = IDS
    chutes.listing_ids = [a]  # prepare attests A only

    async def act(gate, session):
        loop = asyncio.get_running_loop()
        chutes.listing_ids = None
        waiting = asyncio.ensure_future(
            session.choose(gate.state, loop.time() + 5.0, set(), exclude=frozenset({a}))
        )
        await asyncio.sleep(0.1)
        took = []
        for _ in range(3):
            started = loop.time()
            choice = await session.choose(gate.state, loop.time() + 5.0, set())
            took.append(loop.time() - started)
            assert choice.instance_id == a
            await asyncio.sleep(0.1)
        return took, (await waiting).instance_id

    attestation = deps(chutes, time.monotonic, sleep=asyncio.sleep)
    _td, (took, instance) = await _choose_after(tmp_path, chutes, act, attestation=attestation)
    assert max(took) < 0.15, took
    assert instance == b
