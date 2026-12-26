"""The chute evidence route's 429 in the runner TD (``attest``, module docstring "Evidence 429s").

Chutes allows one evidence fetch a minute per caller and chute (its 429 carries a
Retry-After of the seconds left) besides its per-caller and global rates. At
prepare a 429 is waited out (its Retry-After plus jitter, never sooner) and sent again while the
run start's allowance holds it, then the run stops; in a trial's round a 429 ends the
round without a resend under the run's lock, holds the run's next round for its wait, and the
call waits for it with the lock released. Each 429 gives its unit back to the evidence budget
and counts against the run's 429 cap. The tests run ``td_main.run_td`` with the fake
Chutes of tests/unit/test_runner_e2ee.py, scaled to real seconds; synthetic instances only.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module

from tests.fakes.e2ee import CHUTE
from tests.fakes.runner_td import trial_result
from tests.unit.test_runner_e2ee import (
    IDS,
    VirtualTime,
    _stopped,
    deps,
    e2ee_td,
    make_chutes,
    of,
    outcomes,
    transport,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
EVIDENCE = f"/chutes/{CHUTE}/evidence"
RATE = {"detail": "Rate limit exceeded. Try again later."}


@pytest.fixture
def scaled(monkeypatch):
    """For the runs below: the listing and evidence rates held apart (as in
    tests/unit/test_runner_e2ee.py), the jitter scaled to 0.1 s and the backoff without a
    Retry-After to 0.05-0.1 s doubling to 0.2 s."""
    monkeypatch.setattr(attest, "LISTING_RATE", 10**6)
    monkeypatch.setattr(attest, "EVIDENCE_RATE", 10**6)
    monkeypatch.setattr(attest, "EVIDENCE_429_JITTER", 0.1)
    monkeypatch.setattr(attest, "EVIDENCE_429_BACKOFF_FLOOR", 0.05)
    monkeypatch.setattr(attest, "EVIDENCE_429_BACKOFF_FIRST", 0.1)
    monkeypatch.setattr(attest, "EVIDENCE_429_BACKOFF_CAP", 0.2)


class Evidence:
    """The fake Chutes behind a transport whose evidence route answers ``answers`` in turn (a
    status and a Retry-After, or None for the instance side's answer), then the real answer;
    ``times`` the moment of each evidence request."""

    def __init__(self, chutes: Any, answers: list[tuple[int, str | None] | None]) -> None:
        self.chutes = chutes
        self.answers = list(answers)
        self.times: list[float] = []
        self.inner = transport(chutes)

    def transport(self) -> httpx.MockTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == EVIDENCE:
                self.times.append(time.monotonic())
                answer = self.answers.pop(0) if self.answers else None
                if answer is not None:
                    status, retry_after = answer
                    headers = {"Retry-After": retry_after} if retry_after is not None else {}
                    return httpx.Response(status, json=RATE, headers=headers)
            return await self.inner.handle_async_request(request)

        return httpx.MockTransport(handler)


def real(chutes: Any, draw: float = 0.0) -> attest.Deps:
    """The attestation's clock and sleep on real time, with a fixed jitter draw."""
    return deps(chutes, time.monotonic, sleep=asyncio.sleep, jitter=lambda: draw)


def gaps(times: list[float]) -> list[float]:
    return [b - a for a, b in zip(times, times[1:], strict=False)]


# ---------------------------------------------------------------------------- the wait itself


def test_a_429s_wait_is_its_retry_after_plus_bounded_jitter_never_sooner() -> None:
    assert attest.EVIDENCE_429_JITTER == 5.0 and attest.MAX_EVIDENCE_429 == 24
    for draw in (0.0, 0.3, 1.0, -1.0, 2.0):
        wait = attest.evidence_429_wait("42", 1, draw)
        assert 42.0 <= wait <= 42.0 + attest.EVIDENCE_429_JITTER
    assert attest.evidence_429_wait("42", 1, 0.0) == 42.0
    assert attest.evidence_429_wait("42", 9, 1.0) == 47.0  # no backoff on top of a Retry-After
    assert attest.evidence_429_wait("0", 1, 0.5) == 2.5
    # Never the 30 s clamp of the other refusals: a 55 s Retry-After waits 55 s and more.
    assert attest.evidence_429_wait("55", 1, 0.0) == 55.0


def test_without_a_retry_after_the_backoff_has_full_jitter_within_its_cap() -> None:
    """From 5 s up to 10 s for the run's first 429, the ceiling doubling per 429 to 60 s; an
    unparsable or negative Retry-After counts as none."""
    assert (
        attest.EVIDENCE_429_BACKOFF_FLOOR,
        attest.EVIDENCE_429_BACKOFF_FIRST,
        attest.EVIDENCE_429_BACKOFF_CAP,
    ) == (5.0, 10.0, 60.0)
    assert attest.evidence_429_wait(None, 1, 0.0) == 5.0
    assert attest.evidence_429_wait(None, 1, 1.0) == 10.0
    assert attest.evidence_429_wait(None, 2, 1.0) == 20.0
    assert attest.evidence_429_wait(None, 3, 1.0) == 40.0
    assert attest.evidence_429_wait(None, 4, 1.0) == 60.0
    assert attest.evidence_429_wait(None, 40, 1.0) == 60.0
    for header in ("soon", "-3", "nan", ""):
        assert 5.0 <= attest.evidence_429_wait(header, 1, 0.7) <= 10.0


@pytest.mark.parametrize("header", ["inf", "Infinity", "nan", "-5", "soon"])
def test_a_retry_after_that_is_no_finite_non_negative_number_counts_as_none(header) -> None:
    for draw in (0.0, 1.0):
        assert attest.evidence_429_wait(header, 1, draw) == attest.evidence_429_wait(None, 1, draw)


@pytest.mark.parametrize("header", ["1e9", "86400", "121"])
def test_a_429s_wait_is_at_most_two_minutes(header) -> None:
    assert attest.EVIDENCE_429_WAIT_CAP == 120.0
    assert attest.evidence_429_wait(header, 1, 0.0) == 120.0
    assert attest.evidence_429_wait("119", 1, 1.0) == 120.0  # the jitter stops at the cap too


def test_the_pacers_hold_takes_no_non_finite_value_and_at_most_two_minutes() -> None:
    clock = VirtualTime()
    pacer = attest.EvidencePacer(monotonic=clock, sleep=clock.sleep)
    for seconds in (float("inf"), float("nan"), -5.0, 0.0):
        pacer.hold(seconds)
        assert pacer.delay() == 0.0
    pacer.hold(1e9)
    assert pacer.delay() == 120.0
    pacer.hold(86400.0)
    assert pacer.delay() == 120.0


def test_prepares_room_for_429s_is_what_the_run_start_leaves_its_other_calls() -> None:
    """The run start's 300 s (``budgets.RUN_OVERHEAD_PARTS``) less ``PREPARE_RETRY_SECONDS``:
    180 s, two waits of the route's 60 s minute and their jitter."""
    from chutes_sandboxes_runner import budgets

    assert budgets.RUN_OVERHEAD_PARTS["run_start"] == 300
    assert attest.PREPARE_EVIDENCE_429_SECONDS == 300 - attest.PREPARE_RETRY_SECONDS == 180
    assert 2 * (60 + attest.EVIDENCE_429_JITTER) < attest.PREPARE_EVIDENCE_429_SECONDS


# ----------------------------------------------------------------------------------- prepare


async def test_prepare_waits_out_429s_then_attests(tmp_path, scaled) -> None:
    """Two 429s with a Retry-After, then the evidence: one logical call of three wire attempts,
    each no sooner than the last 429's Retry-After and within its jitter; the run attests and
    completes. The 429s gave their units back: the run's budget counts one request."""
    chutes = make_chutes()
    script = Evidence(chutes, [(429, "0.3"), (429, "0.2")])
    seen: list[Any] = []

    async def runner(ctx):
        seen.append(ctx.gate.e2ee.pacer)
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=script.transport(),
        attestation=real(chutes, draw=1.0),
    )
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    evidence = of(td, "evidence")
    assert [e["wire_attempt"] for e in evidence] == [1, 2, 3]
    assert len({e["logical_call_id"] for e in evidence}) == 1
    statuses = [outcomes(td)[e["call_id"]]["http_status"] for e in evidence]
    assert statuses == [429, 429, 200]
    first, second = gaps(script.times)
    assert 0.3 + 0.1 * 0.98 <= first <= 0.3 + 0.1 + 0.2  # Retry-After + jitter (1.0 of 0.1 s)
    assert 0.2 + 0.1 * 0.98 <= second <= 0.2 + 0.1 + 0.2
    ((pacer),) = seen
    assert (pacer.used, pacer.limited, len(pacer.sent)) == (1, 2, 3)


async def test_prepares_429_room_spent_stops_the_run(tmp_path, monkeypatch, scaled) -> None:
    """Every evidence request answered 429 (scaled: 0.5 s of room, a 0.2 s Retry-After): the
    attempts that fit go, then prepare stops the run ``model_attestation_unavailable``
    (the batch's child settles and its tasks are submitted again)."""
    monkeypatch.setattr(attest, "PREPARE_EVIDENCE_429_SECONDS", 0.5)
    chutes = make_chutes()
    script = Evidence(chutes, [(429, "0.2")] * 50)
    td = await e2ee_td(
        tmp_path, chutes, provider_transport=script.transport(), attestation=real(chutes)
    )
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_unavailable")
    assert len(script.times) == 3  # at 0, 0.2 and 0.4 s; the next would pass 0.5 s
    assert all(g >= 0.2 * 0.98 for g in gaps(script.times))


async def test_the_429_cap_ends_prepares_resends(tmp_path, monkeypatch, scaled) -> None:
    """The run's 429 cap (scaled to 2) ends the call before its room does."""
    monkeypatch.setattr(attest, "MAX_EVIDENCE_429", 2)
    chutes = make_chutes()
    script = Evidence(chutes, [(429, "0")] * 50)
    td = await e2ee_td(
        tmp_path, chutes, provider_transport=script.transport(), attestation=real(chutes)
    )
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_unavailable")
    assert len(script.times) == 2


async def test_a_429_without_a_retry_after_backs_off_within_its_cap(tmp_path, scaled) -> None:
    """No Retry-After (scaled backoff: from 0.05 s, ceilings 0.1, 0.2, then 0.2): each wait is
    inside its ceiling and never below the floor."""
    chutes = make_chutes()
    script = Evidence(chutes, [(429, None)] * 3)
    td = await e2ee_td(
        tmp_path, chutes, provider_transport=script.transport(), attestation=real(chutes, 1.0)
    )
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    waits = gaps(script.times)
    assert len(waits) == 3
    for wait, ceiling in zip(waits, (0.1, 0.2, 0.2), strict=True):
        assert ceiling * 0.98 <= wait <= ceiling + 0.2


# ------------------------------------------------------------------------------------ mid-run


def _two_listed(chutes: Any) -> None:
    """Prepare lists (and attests) the first instance only; later listings name both."""
    listings = {"n": 0}

    def pick(_n: int) -> list[str]:
        listings["n"] += 1
        return [IDS[0]] if listings["n"] == 1 else [IDS[0], IDS[1]]

    chutes.listing_pick = pick


async def test_a_429_in_a_round_never_holds_the_runs_lock(tmp_path, monkeypatch, scaled) -> None:
    """Call A may not use the attested instance (as after its 404) and a fresh listing names a new
    one: its round's evidence answers 429 (Retry-After 1 s). The round ends at once, nothing sent
    again; meanwhile call B of the run takes the attested instance without waiting. A's next
    round goes no sooner than the Retry-After, attests the new instance and A gets it."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 10.0)
    chutes = make_chutes(2, nonces_per_instance=20)
    _two_listed(chutes)
    script = Evidence(chutes, [None, (429, "1.0")])  # prepare's answer, then the round's 429
    seen: dict[str, Any] = {}

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        session = gate.e2ee
        loop = asyncio.get_running_loop()
        a = asyncio.ensure_future(
            session.choose(gate.state, loop.time() + 8.0, set(), exclude=frozenset({IDS[0]}))
        )
        while len(script.times) < 2:  # A's round has had its 429
            await asyncio.sleep(0.01)
        began = loop.time()
        b = await session.choose(gate.state, loop.time() + 8.0, set())
        seen["b"] = (b.instance_id, loop.time() - began, a.done())
        seen["a"] = (await a).instance_id
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=script.transport(),
        attestation=real(chutes),
    )
    await asyncio.wait_for(td.start(), 60)
    b_instance, b_took, a_done = seen["b"]
    assert b_instance == IDS[0] and b_took < 0.5 and not a_done
    assert seen["a"] == IDS[1]
    prepare, limited, attested = script.times
    assert attested - limited >= 1.0 * 0.98  # the next round honoured the Retry-After
    evidence = of(td, "evidence")
    assert [outcomes(td)[e["call_id"]]["http_status"] for e in evidence] == [200, 429, 200]
    # The round's 429 was not sent again within its logical call.
    assert [e["wire_attempt"] for e in evidence] == [1, 1, 1]


async def test_the_429_cap_ends_a_trials_call_as_the_budget_does(
    tmp_path, monkeypatch, scaled
) -> None:
    """The run's 429 cap (scaled to 1) spent by a round's 429: the call ends at once with the
    budget's cause, ``model_attestation_unavailable``, nothing more sent."""
    monkeypatch.setattr(attest, "MAX_EVIDENCE_429", 1)
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 10.0)
    chutes = make_chutes(2, nonces_per_instance=20)
    _two_listed(chutes)
    script = Evidence(chutes, [None, (429, "1.0")])
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        loop = asyncio.get_running_loop()
        with pytest.raises(gate_module.AttestationUnavailable) as info:
            await gate.e2ee.choose(
                gate.state, loop.time() + 8.0, set(), exclude=frozenset({IDS[0]})
            )
        seen.append((info.value.reason, info.value.note, loop.time()))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=script.transport(),
        attestation=real(chutes),
    )
    await asyncio.wait_for(td.start(), 60)
    ((reason, note, _at),) = seen
    assert reason == "attestation_budget_exhausted: 2 evidence requests"
    assert note == "model_attestation_unavailable"
    assert len(script.times) == 2


# ------------------------------------------------------------------------- the route's minute


class Minute:
    """The fake Chutes behind a transport whose evidence route keeps Chutes' one fetch a minute
    per caller and chute on the test's clock: a request inside the minute is
    answered 429 with the seconds left; one that takes the minute is answered ``answers`` in turn
    (a status, or None for the instance side's answer), and keeps the minute whatever it answers
    (a 200 or a 5xx)."""

    def __init__(self, chutes: Any, clock: VirtualTime, answers: list[int | None]) -> None:
        self.chutes, self.clock, self.answers = chutes, clock, list(answers)
        self.inner = transport(chutes)
        self.taken: float | None = None
        self.limited = 0

    def transport(self) -> httpx.MockTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == EVIDENCE:
                now = self.clock.now
                self.clock.evidence.append(now)
                if self.taken is not None and now - self.taken < 60.0:
                    self.limited += 1
                    left = str(int(60.0 - (now - self.taken)) or 1)
                    return httpx.Response(429, json=RATE, headers={"Retry-After": left})
                self.taken = now
                answer = self.answers.pop(0) if self.answers else None
                if answer is not None:
                    return httpx.Response(answer, json={"detail": "fake"})
            return await self.inner.handle_async_request(request)

        return httpx.MockTransport(handler)


@pytest.fixture
def minute(monkeypatch):
    """The route's minute at its value (the conftest holds it apart), the rates held apart, the
    429 wait's jitter none."""
    monkeypatch.setattr(attest, "EVIDENCE_INTERVAL_SECONDS", 60.0)
    monkeypatch.setattr(attest, "LISTING_RATE", 10**6)
    monkeypatch.setattr(attest, "EVIDENCE_RATE", 10**6)


async def test_a_round_inside_the_minute_of_a_200_waits_instead_of_sending(
    tmp_path, minute
) -> None:
    """Prepare's evidence (a 200) took the run's minute: a trial's round needed at once waits it
    out with the run's lock released and goes at 60 s, so Chutes never answers it 429 and no 429
    is counted against the run."""
    clock = VirtualTime()
    chutes = make_chutes(2, nonces_per_instance=20)
    _two_listed(chutes)
    route = Minute(chutes, clock, [])
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        loop = asyncio.get_running_loop()
        got = await gate.e2ee.choose(
            gate.state, loop.time() + 300.0, set(), exclude=frozenset({IDS[0]})
        )
        seen.append((got.instance_id, gate.e2ee.pacer))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=route.transport(),
        attestation=deps(chutes, clock, sleep=clock.sleep, jitter=lambda: 0.0),
    )
    await asyncio.wait_for(td.start(), 60)
    ((instance, pacer),) = seen
    assert instance == IDS[1]
    assert clock.evidence == [1000.0, 1060.0]
    assert route.limited == 0 and pacer.limited == 0


async def test_a_5xx_is_never_resent_inside_the_minute(tmp_path, minute) -> None:
    """A 503 keeps the route's minute (it reached the route's work). At prepare the evidence is
    sent again only once the minute is over; in a trial's round it is not sent again at all: the
    round ends and the next round goes once the minute is over. Chutes never answers 429."""
    clock = VirtualTime()
    chutes = make_chutes(2, nonces_per_instance=20)
    _two_listed(chutes)
    route = Minute(chutes, clock, [503, None, 503])
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        clock.now += 100.0  # the prepare's minute is over
        loop = asyncio.get_running_loop()
        got = await gate.e2ee.choose(
            gate.state, loop.time() + 300.0, set(), exclude=frozenset({IDS[0]})
        )
        seen.append((got.instance_id, gate.e2ee.pacer))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=route.transport(),
        attestation=deps(chutes, clock, sleep=clock.sleep, jitter=lambda: 0.0),
    )
    await asyncio.wait_for(td.start(), 60)
    ((instance, pacer),) = seen
    assert instance == IDS[1]
    prepare_503, prepare_200, round_503, round_200 = clock.evidence
    assert prepare_200 - prepare_503 >= 60.0 and round_200 - round_503 >= 60.0
    evidence = of(td, "evidence")
    assert [e["wire_attempt"] for e in evidence] == [1, 2, 1, 1]  # the round's 503 not resent
    statuses = [outcomes(td)[e["call_id"]]["http_status"] for e in evidence]
    assert statuses == [503, 200, 503, 200]
    assert route.limited == 0 and pacer.limited == 0


# ------------------------------------------------------------------- prepare's room, dynamic


class Slow:
    """The fake Chutes behind a transport whose measurement list and instance listing answer after
    ``measurements`` and ``listing`` seconds and whose evidence route answers 429 (Retry-After
    0.3 s) ``limited`` times first; ``times`` the moment of each request, by path."""

    def __init__(self, chutes: Any, measurements: float, listing: float, limited: int) -> None:
        self.chutes, self.inner = chutes, transport(chutes)
        self.delays = {
            "/servers/tee/measurements": measurements,
            f"/e2e/instances/{CHUTE}": listing,
        }
        self.limited = limited
        self.times: list[tuple[str, float]] = []
        self.ended = 0.0

    def transport(self) -> httpx.MockTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            self.times.append((path, time.monotonic()))
            if path == EVIDENCE and self.limited:
                self.limited -= 1
                return httpx.Response(429, json=RATE, headers={"Retry-After": "0.3"})
            await asyncio.sleep(self.delays.get(path, 0.0))
            answer = await self.inner.handle_async_request(request)
            self.ended = time.monotonic()
            return answer

        return httpx.MockTransport(handler)


@pytest.fixture
def run_start(monkeypatch, scaled):
    """Scaled: the run start's allowance 3 s, prepare's per-call bound 1 s, prepare's room for
    429s at most 1.8 s."""
    monkeypatch.setattr(attest, "RUN_START_SECONDS", 3.0)
    monkeypatch.setattr(attest, "PREPARE_RETRY_SECONDS", 1.0)
    monkeypatch.setattr(attest, "PREPARE_EVIDENCE_429_SECONDS", 1.8)


@pytest.mark.parametrize("measurements", [1.8, 2.1])
async def test_a_429_at_the_edge_of_the_run_start_is_given_up_at_once(
    tmp_path, run_start, measurements
) -> None:
    """The measurement list took most of the run start (1.8 s or 2.1 s of 3 s): what is left
    after it and the next call's bound (0.2 s, or none) holds no 429 wait, so the evidence is not
    sent again and prepare stops the run, inside the run start."""
    chutes = make_chutes()
    slow = Slow(chutes, measurements=measurements, listing=0.0, limited=50)
    td = await e2ee_td(
        tmp_path, chutes, provider_transport=slow.transport(), attestation=real(chutes)
    )
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_unavailable")
    evidence = [at for path, at in slow.times if path == EVIDENCE]
    assert len(evidence) == 1
    began = slow.times[0][1]
    assert time.monotonic() - began < 3.0


async def test_prepare_never_runs_past_the_run_start_for_its_429s(tmp_path, run_start) -> None:
    """A slow measurement list (1 s), two 429s waited out inside the room the run start leaves
    (1 s after it and the next call's bound), then a slow listing (0.9 s): prepare attests and
    ends inside the run start's 3 s."""
    chutes = make_chutes()
    slow = Slow(chutes, measurements=1.0, listing=0.9, limited=2)
    td = await e2ee_td(
        tmp_path, chutes, provider_transport=slow.transport(), attestation=real(chutes)
    )
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    evidence = [at for path, at in slow.times if path == EVIDENCE]
    assert len(evidence) == 3
    began = slow.times[0][1]
    listed = max(at for path, at in slow.times if path == f"/e2e/instances/{CHUTE}")
    assert listed + 0.9 - began < 3.0
