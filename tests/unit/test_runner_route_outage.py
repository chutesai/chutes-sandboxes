"""A short outage of the model route never ends a trial whose call still has time (``gate.py``
module docstring, "Route outages").

``td_main.run_td`` runs the run spec v3 Harbor run of ``tests/unit/test_runner_e2ee.py`` against the
fake Chutes (``tests.fakes.chutes_e2ee_api``: two attested instances), four trials at once, each
in card mode (a 1,800 s call deadline). Once every trial's first call has completed, the route goes
out for a while in one way (``INVOKE_KINDS``, the listing, the evidence route) or in several in
turn (the mixed outage); every trial's second call is sent into it, and each trial makes a third
call after its second returns. Every call completes, no trial latches (so the run's circuit
breaker, which counts latched trials, never opens), and each second call completes soon after
the route's return. The event loop runs on a virtual clock (``VirtualLoop``): every wait the gate
and the attestation take is the real one (the backoff, the listing rate, the evidence rate and
minute, the cool-down), taken in no real time. Every key is made in the test; every reply is
synthetic."""

from __future__ import annotations

import asyncio
import json
import selectors
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import sandbox_session as ss

from tests.fakes.chutes_e2ee_api import RelayStream, tee_instance
from tests.fakes.e2ee import CHUTE
from tests.fakes.runner_td import records_of, trial_result
from tests.unit.test_runner_e2ee import IDS, deps, e2ee_td, make_chutes, of, outcomes, transport
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

CARD_DEADLINE = 1800.0
TRIALS = 4
TEN_MINUTES = 600.0
EDGE_404 = b'{"error":"not found"}\n'  # the edge's answer (22 bytes), no instance named
NEW = "2d3e4f50-6172-4839-a4b5-c6d7e8f9a0b1"  # an instance first listed during the outage
# How soon after the route's return each trial's second call completes, at most: one resend wait
# (``RETRY_WAIT_CAP``) for a failure the call waits out; a listing more (the run's listing rate,
# one a minute on the program key) when the outage took the call's instances or its listing; the
# evidence route's minute more when the instance had to be attested after it.
AFTER_WAIT = gate_module.RETRY_WAIT_CAP + 1.0
AFTER_LISTING = AFTER_WAIT + attest.LISTING_WINDOW
AFTER_EVIDENCE = AFTER_LISTING + attest.EVIDENCE_INTERVAL_SECONDS


# ------------------------------------------------------------------------------ virtual time


class _WarpSelector(selectors.BaseSelector):
    """The loop's selector: an event ready now is returned at once; when none is and the loop
    has a timer, the virtual clock moves to it instead of the process waiting (nothing in these
    runs waits on a thread or a socket). Fails after ``real_limit`` seconds of real time."""

    def __init__(self, loop_now: list[float], real_limit: float) -> None:
        self._inner = selectors.DefaultSelector()
        self._now = loop_now
        self._began = time.monotonic()
        self._limit = real_limit

    def register(self, fileobj, events, data=None):
        return self._inner.register(fileobj, events, data)

    def unregister(self, fileobj):
        return self._inner.unregister(fileobj)

    def modify(self, fileobj, events, data=None):
        return self._inner.modify(fileobj, events, data)

    def select(self, timeout=None):
        if time.monotonic() - self._began > self._limit:
            raise RuntimeError(f"virtual loop: more than {self._limit} s of real time")
        ready = self._inner.select(0)
        if ready or timeout == 0:
            return ready
        if timeout is None:
            ready = self._inner.select(5.0)
            if not ready:
                raise RuntimeError("virtual loop: nothing left to run and no timer")
            return ready
        self._now[0] += timeout
        return []

    def close(self) -> None:
        self._inner.close()

    def get_key(self, fileobj):
        return self._inner.get_key(fileobj)

    def get_map(self):
        return self._inner.get_map()


class VirtualLoop(asyncio.SelectorEventLoop):
    """An event loop whose clock (``time``) is virtual: it starts at 1,000 s and moves only when
    the loop would otherwise wait (``_WarpSelector``)."""

    def __init__(self, real_limit: float = 300.0) -> None:
        self._virtual = [1000.0]
        super().__init__(selector=_WarpSelector(self._virtual, real_limit))

    def time(self) -> float:
        return self._virtual[0]


def run_virtual(main: Callable[[], Any], real_seconds: float = 300.0) -> Any:
    """``main()`` to its end on a fresh ``VirtualLoop``, which fails after ``real_seconds`` of
    real time."""
    loop = VirtualLoop(real_seconds)
    try:
        return loop.run_until_complete(main())
    finally:
        loop.close()


def loop_now() -> float:
    return asyncio.get_running_loop().time()


async def loop_sleep(seconds: float) -> None:
    await asyncio.sleep(seconds)


def test_the_virtual_loop_moves_its_clock_only_by_the_waits_it_takes() -> None:
    async def main():
        began = loop_now()
        await asyncio.sleep(600.0)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(asyncio.sleep(10.0), 2.5)
        return loop_now() - began

    real = time.monotonic()
    assert run_virtual(main) == pytest.approx(602.5)
    assert time.monotonic() - real < 5.0


# ------------------------------------------------------------------------------ the outage


def _json(status: int, detail: Any) -> httpx.Response:
    return httpx.Response(status, json=detail)


def _raise(error: type[Exception], text: str) -> Callable[[httpx.Request], httpx.Response]:
    def answer(request: httpx.Request) -> httpx.Response:
        raise error(text, request=request)

    return answer


# What the route does to every invoke request while it is out, by kind: an answer, or the
# transport's error. "cut after head" and "stream incomplete" are the instance side's streamed
# answer, cut after five lines with a reset, or ending cleanly without its sealed [DONE]
# (``STREAM_KINDS``).
INVOKE_KINDS: dict[str, Callable[[httpx.Request], httpx.Response]] = {
    "edge 404": lambda r: httpx.Response(
        404, content=EDGE_404, headers={"content-type": "application/json"}
    ),
    "instance 404": lambda r: _json(404, {"detail": "Instance not found"}),
    "instance 409": lambda r: _json(
        409, {"detail": "Instance is not ready or is draining; discover a fresh E2E target"}
    ),
    "instance 410": lambda r: _json(410, {"detail": "Instance is no longer active"}),
    "chute 404": lambda r: _json(404, {"detail": "Chute not found"}),
    "403": lambda r: _json(403, {"detail": "Invalid, expired, or already-used nonce"}),
    "500": lambda r: _json(500, {"detail": "Instance returned status 500"}),
    "502": lambda r: _json(502, {"detail": "bad gateway"}),
    "503": lambda r: _json(503, {"detail": "No instances available"}),
    "504": lambda r: _json(504, {"detail": "gateway timeout"}),
    "connect refused": _raise(httpx.ConnectError, "[Errno 111] Connection refused"),
    "connect timeout": _raise(httpx.ConnectTimeout, "timed out"),
    "closed unanswered": _raise(
        httpx.RemoteProtocolError, "Server disconnected without sending a response."
    ),
    "reset": _raise(httpx.ReadError, "[Errno 104] Connection reset by peer"),
    "not HTTP": _raise(httpx.RemoteProtocolError, "illegal status line: bytearray(b'NOT HTTP')"),
}


def _drop_done(lines: list[bytes]) -> list[bytes]:
    return [line for line in lines if line != b"data: [DONE]\n"]


STREAM_KINDS: dict[str, tuple[str, Callable[[list[bytes]], Any]]] = {
    "cut after head": ("stream_relay", lambda lines: RelayStream(lines, cut_after=5, reset=True)),
    "stream incomplete": ("stream_edit", _drop_done),
}


class Outage:
    """The route's outage: ``begin`` starts it (at the virtual clock's reading) for ``seconds``;
    ``phases`` lists the kinds in turn (each ``phase`` seconds long, cycling) for a mixed one.
    ``served`` counts the failures it served per route."""

    def __init__(self, phases: list[str], seconds: float, phase: float | None = None) -> None:
        self.phases = phases
        self.seconds = seconds
        self.phase = phase or seconds
        self.start: float | None = None
        self.served: dict[str, int] = {}

    def begin(self) -> None:
        if self.start is None:
            self.start = loop_now()

    @property
    def end(self) -> float:
        assert self.start is not None
        return self.start + self.seconds

    def kind(self) -> str | None:
        if self.start is None:
            return None
        now = loop_now()
        if not self.start <= now < self.end:
            return None
        return self.phases[int((now - self.start) // self.phase) % len(self.phases)]

    def count(self, route: str) -> None:
        self.served[route] = self.served.get(route, 0) + 1


def outage_transport(
    chutes: Any,
    outage: Outage,
    invoke_answer: Callable[[httpx.Request], httpx.Response] | None = None,
) -> httpx.MockTransport:
    """The fake Chutes behind the outage: while it lasts, every invoke request meets its kind
    (or ``invoke_answer``'s answer for it, when given); the ``listing`` kind fails the instance
    listing (503 and refused connects in turn) and the ``evidence`` kind fails the chute's evidence
    route (500). A phase of several kinds joins them with "+" (a listing kind and an invoke kind
    at once)."""
    inner = transport(chutes)
    listing_path = f"/e2e/instances/{CHUTE}"
    evidence_path = f"/chutes/{CHUTE}/evidence"

    async def handler(request: httpx.Request) -> httpx.Response:
        phase = outage.kind()
        kinds = phase.split("+") if phase else []
        path = request.url.path
        if path == "/e2e/invoke":
            chutes.stream_edit = chutes.stream_relay = None
            if invoke_answer is not None and phase:
                chutes.requests.append(request)
                outage.count("invoke")
                return invoke_answer(request)
            for kind in kinds:
                if kind in INVOKE_KINDS:
                    chutes.requests.append(request)
                    outage.count("invoke")
                    return INVOKE_KINDS[kind](request)
                if kind in STREAM_KINDS:
                    outage.count("invoke")
                    name, change = STREAM_KINDS[kind]
                    setattr(chutes, name, change)
        if "listing" in kinds and path == listing_path:
            chutes.requests.append(request)
            outage.count("listing")
            if outage.served["listing"] % 2:
                return _json(503, {"detail": "Service unavailable"})
            raise httpx.ConnectError("[Errno 111] Connection refused", request=request)
        if "evidence" in kinds and path == evidence_path:
            chutes.requests.append(request)
            outage.count("evidence")
            return _json(500, {"detail": "Internal server error"})
        return await inner.handle_async_request(request)

    return httpx.MockTransport(handler)


# ------------------------------------------------------------------------------ the run


class Trials:
    """Every trial's calls: ``done[trial]`` the virtual time each call returned, ``refused`` any
    refusal, ``states`` the trials' gate states, ``session`` the run's attestation."""

    def __init__(self, outage: Outage) -> None:
        self.outage = outage
        self.first_done = 0
        self.all_first = asyncio.Event()
        self.done: dict[str, list[float]] = {}
        self.refused: dict[str, Any] = {}
        self.states: dict[str, Any] = {}
        self.second_sent: dict[str, float] = {}
        self.refused_at: dict[str, float] = {}
        self.session: Any = None

    def runner(self, offsets: list[float]):
        async def run(ctx):
            gate = ctx.gate
            gate.trial_mode(call_deadline=CARD_DEADLINE)
            gate.start_trial(ctx.trial_id, ctx.attempt)
            index = len(self.states)
            self.states[ctx.trial_id] = gate.state
            self.session = gate.e2ee
            times: list[float] = []
            self.done[ctx.trial_id] = times
            try:
                await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
                times.append(loop_now())
                self.first_done += 1
                if self.first_done == TRIALS:
                    self.outage.begin()
                    self.all_first.set()
                await self.all_first.wait()
                await asyncio.sleep(offsets[index % len(offsets)])
                self.second_sent[ctx.trial_id] = loop_now()
                await gate.chat([{"role": "user", "content": "two"}], max_tokens=64)
                times.append(loop_now())
                await gate.chat([{"role": "user", "content": "three"}], max_tokens=64)
                times.append(loop_now())
            except gate_module.GateRefused as exc:
                self.refused[ctx.trial_id] = exc
                self.refused_at[ctx.trial_id] = loop_now()
            await gate.finish_trial()
            return trial_result(ctx, "failed")

        return run


def simulate(
    tmp_path,
    phases: list[str],
    seconds: float,
    *,
    phase: float | None = None,
    offsets: list[float] | None = None,
    chutes: Any = None,
    prepare: Callable[[Any, Outage], None] | None = None,
    invoke_answer: Callable[[httpx.Request], httpx.Response] | None = None,
) -> tuple[Any, Trials, Outage]:
    """The run: two attested instances (or ``chutes``), four trials at once, the outage of
    ``phases`` for ``seconds`` once every trial's first call completed; ``prepare(chutes,
    outage)`` before it starts."""
    chutes = chutes or make_chutes(2, nonces_per_instance=10)
    outage = Outage(phases, seconds, phase)
    if prepare is not None:
        prepare(chutes, outage)
    trials = Trials(outage)

    async def main():
        td = await e2ee_td(
            tmp_path,
            chutes,
            runner=trials.runner(offsets or [0.0, 0.5, 1.0, 1.5]),
            provider_transport=outage_transport(chutes, outage, invoke_answer),
            attestation=deps(chutes, loop_now, sleep=loop_sleep),
            task_ids=[f"task-{n}" for n in range(TRIALS)],
            parallel=TRIALS,
        )
        await asyncio.wait_for(td.start(), 6 * 3600)
        return td

    td = run_virtual(main)
    return td, trials, outage


def calls_of(td) -> dict[str, list[dict]]:
    """Each logical chat call's wire attempts (accepts), in order."""
    found: dict[str, list[dict]] = {}
    for chat in of(td, "chat"):
        found.setdefault(chat["logical_call_id"], []).append(chat)
    return found


def summary(td, trials: Trials, outage: Outage, name: str) -> dict[str, Any]:
    """One line of the outage's results (printed; ``pytest -rP`` shows it)."""
    back = [times[1] - outage.end for times in trials.done.values() if len(times) > 1]
    attempts = calls_of(td)
    line = {
        "kind": name,
        "outage_s": outage.seconds,
        "served": outage.served,
        "trials": len(trials.done),
        "latched": sum(1 for s in trials.states.values() if s.latched),
        "calls_completed": sum(len(t) for t in trials.done.values()),
        "most_attempts_in_a_call": max(len(a) for a in attempts.values()),
        "second_call_done_after_return_s": round(max(back), 1) if back else None,
        "evidence_requests": len(of(td, "evidence")),
    }
    print(json.dumps(line))
    return line


def assert_every_trial_went_on(td, trials: Trials, outage: Outage, *, after: float) -> None:
    """Every trial made its three calls, none latched or was refused, and each second call
    completed within ``after`` seconds of the route's return (or of its own send, when that came
    later); every call stayed inside its charged-failure bound; every record is valid."""
    assert outage.start is not None, "the outage never began"
    assert trials.refused == {}, {t: str(e) for t, e in trials.refused.items()}
    assert len(trials.done) == TRIALS
    for trial_id, times in trials.done.items():
        state = trials.states[trial_id]
        assert not state.latched, (trial_id, state.latch_detail, state.latch_cause)
        assert len(times) == 3, (trial_id, times)
        assert times[1] <= max(outage.end, trials.second_sent[trial_id]) + after, (
            trial_id,
            times[1] - outage.end,
        )
    assert records_of(td.records, "trial_latch") == []
    for attempts in calls_of(td).values():
        assert len(attempts) <= gate_module.MAX_CHARGED_FAILURES + 1
    for record in td.records:
        ss.validate_runner_record(record)


# ------------------------------------------------------------------------------ each kind


@pytest.mark.parametrize("seconds", [60.0, TEN_MINUTES], ids=["1 min", "10 min"])
def test_an_edge_404_on_every_instance_never_ends_a_trial(tmp_path, seconds) -> None:
    """The edge answers 404 ``{"error":"not found"}`` (no instance named) to
    every invoke of both instances for ``seconds``: every trial's second call waits it out and
    completes within one resend wait of the route's return; nothing is dropped and nothing
    latches."""
    td, trials, outage = simulate(tmp_path, ["edge 404"], seconds)
    summary(td, trials, outage, f"edge 404 ({seconds:.0f} s)")
    assert outage.served["invoke"] >= TRIALS
    assert_every_trial_went_on(td, trials, outage, after=AFTER_WAIT)
    assert trials.session.gone == {}  # never dropped: the edge named no instance


@pytest.mark.parametrize(
    ("kind", "after"),
    [
        ("instance 404", AFTER_LISTING),
        ("instance 409", AFTER_LISTING),
        ("instance 410", AFTER_LISTING),
        ("chute 404", AFTER_WAIT),
        ("403", AFTER_LISTING),
        ("500", AFTER_WAIT),
        ("502", AFTER_WAIT),
        ("503", AFTER_WAIT),
        ("504", AFTER_WAIT),
        ("connect refused", AFTER_WAIT),
        ("connect timeout", AFTER_WAIT),
        ("closed unanswered", AFTER_WAIT),
        ("reset", AFTER_WAIT),
        ("not HTTP", AFTER_WAIT),
        ("cut after head", AFTER_WAIT),
        ("stream incomplete", AFTER_WAIT),
    ],
)
def test_a_ten_minute_outage_of_each_kind_never_ends_a_trial(tmp_path, kind, after) -> None:
    """Every invoke of both instances meets ``kind`` for ten minutes: every trial's calls go on
    once the route is back. A gone answer in the API's own form drops the instance until a later
    listing names it again, and a refused nonce asks for a fresh listing, so those calls may wait
    for the run's next listing too."""
    td, trials, outage = simulate(tmp_path, [kind], TEN_MINUTES)
    summary(td, trials, outage, kind)
    assert outage.served["invoke"] >= TRIALS
    assert_every_trial_went_on(td, trials, outage, after=after)


def test_an_instance_failure_outage_leaves_both_instances_cooling_and_the_calls_go_on(
    tmp_path,
) -> None:
    """Ten minutes of 500s on every instance cool both down for ``COOL_DOWN_SECONDS`` (900 s)
    from their last failure; the run's calls still go to the instance whose cool-down ends first,
    so the third calls complete while both are cooling down."""
    td, trials, outage = simulate(tmp_path, ["500"], TEN_MINUTES)
    assert_every_trial_went_on(td, trials, outage, after=AFTER_WAIT)
    cooling = trials.session.cooling
    assert set(cooling) == set(IDS)
    ends = min(cooling.values())
    assert ends > outage.end
    assert any(times[2] < ends for times in trials.done.values())


def test_a_ten_minute_listing_outage_never_ends_a_trial(tmp_path) -> None:
    """The instance listing answers 503 or refuses the connection for ten minutes while invoke
    works: the calls whose listing went stale (its nonces are good for 50 s) wait for a listing,
    and every call goes on once one comes."""
    td, trials, outage = simulate(tmp_path, ["listing"], TEN_MINUTES, offsets=[55.0, 70.0, 90.0])
    summary(td, trials, outage, "listing")
    assert outage.served["listing"] >= 2
    assert_every_trial_went_on(td, trials, outage, after=AFTER_LISTING)


def test_a_ten_minute_evidence_outage_with_only_a_new_instance_listed_never_ends_a_trial(
    tmp_path,
) -> None:
    """During the outage the listing names only an instance first listed then, and the chute's
    evidence route answers 500, so no round can attest it; afterwards the listing still names only
    it. The second calls go out once the listing made before the outage is stale (its nonces are
    good for 50 s). Every call goes on once its round attests the new instance, the rounds taking
    one evidence request a minute (the route's minute), inside the run's evidence budget."""
    chutes = make_chutes(2, nonces_per_instance=10)
    chutes.instances.append(tee_instance(NEW, "instance-3"))

    def only_the_new_one(chutes: Any, outage: Outage) -> None:
        chutes.listing_pick = lambda _n: [NEW] if outage.start is not None else list(IDS)

    td, trials, outage = simulate(
        tmp_path,
        ["evidence"],
        TEN_MINUTES,
        chutes=chutes,
        prepare=only_the_new_one,
        offsets=[55.0, 70.0, 90.0, 120.0],
    )
    summary(td, trials, outage, "evidence")
    assert outage.served["evidence"] >= 2
    assert_every_trial_went_on(td, trials, outage, after=AFTER_EVIDENCE)
    assert len(of(td, "evidence")) <= attest.MAX_EVIDENCE_CALLS
    seconds = [c for c in of(td, "chat") if c["e2ee"]["instance_id"] == NEW]
    assert len(seconds) >= 2 * TRIALS  # the second and third calls went to the new instance


MIXED = [
    "edge 404",
    "instance 404",
    "500",
    "connect refused",
    "closed unanswered",
    "502",
    "listing+connect refused",
    "reset",
    "instance 410",
    "504",
    "403",
    "cut after head",
    "503",
    "connect timeout",
    "listing+edge 404",
    "not HTTP",
    "chute 404",
]


@pytest.mark.parametrize("phase", [40.0, 7.0], ids=["40 s each", "7 s each"])
def test_a_ten_minute_mixed_outage_never_ends_a_trial(tmp_path, phase) -> None:
    """The kinds in turn, ``phase`` seconds each, for ten minutes (every phase fails every invoke,
    two of them the listing too): no call completes before the route is back, and every trial
    goes on once it is."""
    td, trials, outage = simulate(tmp_path, MIXED, TEN_MINUTES, phase=phase)
    summary(td, trials, outage, f"mixed ({phase:.0f} s each)")
    assert outage.served["invoke"] >= TRIALS
    assert_every_trial_went_on(td, trials, outage, after=AFTER_LISTING)
    assert all(times[1] >= outage.end for times in trials.done.values())


@pytest.mark.parametrize(
    ("kind", "within"),
    [("edge 404", 5.0), ("closed unanswered", 5.0), ("instance 404", AFTER_LISTING)],
)
def test_both_instances_failing_within_a_second_then_healthy(tmp_path, kind, within) -> None:
    """The route fails both instances' invokes within one second, then serves: the edge's 404 and a connection ended before a reply wait the
    first backoff (2 s) before the next attempt, never 30 ms, so the call completes within a few
    seconds; an instance gone in the API's own form waits for the run's next listing (up to its
    minute) and the backoff."""
    td, trials, outage = simulate(tmp_path, [kind], 1.0, offsets=[0.0, 0.2, 0.4, 0.6])
    summary(td, trials, outage, f"{kind} for 1 s")
    assert_every_trial_went_on(td, trials, outage, after=within)
    for trial_id, times in trials.done.items():
        assert times[1] - trials.second_sent[trial_id] <= within + 1.0


@pytest.mark.parametrize("billed", [False, True], ids=["program key", "billed listing rate"])
def test_known_refusals_between_gone_answers_never_rearm_the_resends_at_once(
    tmp_path, monkeypatch, billed
) -> None:
    """Five listed instances (a listing's most), all attested: four answer "Instance not found"
    and the fifth 503 and 403 in turn, for ten minutes. A 503's wait (a known refusal, charged
    nothing) once the call has had a charged failure paces the call as any failure's wait does,
    so the resends at once never start again and the call's charged failures stay inside their
    bound: every trial goes on once the route is back."""
    monkeypatch.setattr(attest, "MAX_ROUND_INSTANCES", 5)
    if billed:
        monkeypatch.setattr(attest, "LISTING_RATE", attest.LISTING_RATE_BILLED)
    chutes = make_chutes(2, nonces_per_instance=10)
    fifth = "50617283-94a5-4bc6-97e8-f9a0b1c2d3e4"
    for n, iid in enumerate(("3e4f5061-7283-49a4-b5c6-d7e8f9a0b1c2", NEW, fifth)):
        chutes.instances.append(tee_instance(iid, f"instance-{n + 3}"))
    turns: list[int] = []

    def answer(request: httpx.Request) -> httpx.Response:
        if request.headers["x-instance-id"] != fifth:
            return _json(404, {"detail": "Instance not found"})
        turns.append(1)
        if len(turns) % 2:
            return _json(503, {"detail": "No instances available"})
        return _json(403, {"detail": "Invalid, expired, or already-used nonce"})

    td, trials, outage = simulate(
        tmp_path, ["gone or busy"], TEN_MINUTES, chutes=chutes, invoke_answer=answer
    )
    summary(td, trials, outage, "4 gone, 1 503/403" + (" (billed)" if billed else ""))
    assert len({pair[0] for pair in trials.session.verified}) == 5
    assert turns, "the fifth instance was never sent to"
    assert_every_trial_went_on(td, trials, outage, after=AFTER_LISTING)
    for attempts in calls_of(td).values():
        failures = [a for a in attempts if outcomes(td)[a["call_id"]]["status"] != "completed"]
        charged_failures = [a for a in failures if outcomes(td)[a["call_id"]]["http_status"] != 503]
        assert len(charged_failures) <= 7 + int(TEN_MINUTES // gate_module.RETRY_WAIT_CAP)


# ------------------------------------------------------------------------------ the bound


def test_a_calls_charged_failures_end_at_their_bound_before_the_deadline(tmp_path) -> None:
    """500s on every instance for longer than the bound allows: each trial's second call makes
    ``MAX_CHARGED_FAILURES + 1`` charged attempts, then latches on the instance failure it stands
    on, before its 1,800 s deadline. Its charges are that many requests and their reservations."""
    td, trials, outage = simulate(tmp_path, ["500"], CARD_DEADLINE + 600.0)
    assert len(trials.refused) == TRIALS
    bound = gate_module.MAX_CHARGED_FAILURES
    seconds = [a for a in calls_of(td).values() if len(a) > 1]
    assert len(seconds) == TRIALS
    for attempts in seconds:
        assert len(attempts) == bound + 1
        assert {outcomes(td)[a["call_id"]]["http_status"] for a in attempts} == {500}
    for trial_id, state in trials.states.items():
        assert state.latched and state.latch_detail == "model_provider_error"
        assert state.latch_cause.startswith("instance failure: upstream 500 after ")
        assert trials.done[trial_id] == trials.done[trial_id][:1]
        assert charged(td, trial_id)["requests"] == 1 + bound + 1
        assert trials.refused_at[trial_id] - trials.second_sent[trial_id] < CARD_DEADLINE


def charged(td, trial_id: str) -> dict:
    stored = {digest: len(data) for (_, digest), data in td.sandbox_api.bodies.items()}
    return ss.model_call_charges(td.records, trial_id, stored=stored)


# ------------------------------------------------------------------------------ the forms


@pytest.mark.parametrize(
    ("raw", "named"),
    [
        (b'{"detail":"Instance not found"}', True),
        (b'{"detail":"Instance is no longer active"}', True),
        (b'{"detail":"Instance is not ready or is draining; discover a fresh E2E target"}', True),
        (b'{"detail":"Instance returned status 404"}', True),
        (EDGE_404, False),
        (b'{"detail":"Chute not found"}', False),
        (b'{"detail":["Instance not found"]}', False),
        (b"<html>404 Not Found</html>", False),
        (b"", False),
        (b'{"detail":"Instance not found"' + b" " * gate_module.MAX_CLASSIFIED_BYTES + b"}", False),
    ],
)
def test_only_the_apis_own_form_names_the_instance(raw, named) -> None:
    assert gate_module.instance_named(raw) is named
