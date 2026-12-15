"""The gate's per-attempt rules on both paths, with a stub recorder and a stub E2EE session (the
encrypted path's control flow; the real attestation is in test_qa_runner_e2ee.py). Synthetic values
only.

A concurrent gate's budget check is atomic with its reservation on the encrypted path. The run's
hold and the rate share are one turn (no attempt inside a hold, no burst at its end). An agent's
gate binds a queued call's trial state and deadline on arrival. Also the encrypted path's key scan
(before any instance is chosen), its share per wire attempt (resends included) and concurrent
calls."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import gate as gm
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.gate import GateRefused

from tests.fakes.runner_td import CREDENTIAL, KEY, PLAIN_MODEL, ManualClock, MemoryStore, chat_reply

pytestmark = pytest.mark.anyio


class StubRecorder:
    """The runner chain's recorder, without intake (each append yields once, as the socket's)."""

    def __init__(self) -> None:
        self.records: list = []
        self.n = 0

    def next_call_id(self) -> str:
        self.n += 1
        return f"c{self.n:04d}"

    async def append(self, record: Any) -> None:
        self.records.append(record)
        await asyncio.sleep(0)

    def kinds(self) -> list[str]:
        return [f"{kind}/{stage}" for kind, stage, _ in self.records]


class Choice:
    e2e_pubkey = "x"
    chute_id = "ch"
    instance_id = "i1"
    key_sha256 = "0" * 64
    evidence_call_id = "c0000"
    token = "n" * 8


class Session:
    """``attest.ModelAttestation``'s per-call face: ``choose`` (yields once), ``cool``,
    ``refresh``, ``drop``; counts the choices."""

    def __init__(self) -> None:
        self.chosen = 0

    async def choose(self, state: Any, deadline: float, avoid: Any, **kw: Any) -> Choice:
        self.chosen += 1
        await asyncio.sleep(0)
        return Choice()

    def cool(self, instance_id: str) -> None:
        pass

    def refresh(self) -> None:
        pass

    def drop(self, instance_id: str) -> None:
        pass


class Sealed:
    """``crypto.build_request``'s result: the blob is the request's first message, so a handler
    can tell the calls apart."""

    def __init__(self, body: bytes) -> None:
        self.blob = json.loads(body)["messages"][0]["content"].encode()
        self.ciphertext_sha256 = "1" * 64
        self.ciphertext_bytes = len(self.blob)


@pytest.fixture
def sealed(monkeypatch):
    from chutes_sandboxes.e2ee import crypto

    monkeypatch.setattr(crypto, "build_request", lambda pk, body: Sealed(body))


def _gate(transport: Any, *, e2ee: bool, **kw: Any) -> tuple[gm.ModelGate, StubRecorder]:
    recorder = StubRecorder()
    options: dict[str, Any] = {
        "call_deadline": 1800,
        "request_digests": True,
        "concurrent": True,
        "trial_cap": gm.TRIAL_BUDGET,
    }
    options.update(kw)
    gate = gm.ModelGate(
        provider="chutes",
        model=PLAIN_MODEL,
        key=KEY,
        recorder=recorder,
        store=MemoryStore(),
        grant=gm.RUN_BUDGET,
        secrets=(CREDENTIAL,),
        max_output_tokens=4096,
        transport=transport,
        **options,
    )
    if e2ee:
        gate.e2ee = Session()
    return gate, recorder


def _body(content: str) -> dict[str, Any]:
    return {"model": PLAIN_MODEL, "messages": [{"role": "user", "content": content}]}


def _name(request: httpx.Request, e2ee: bool) -> str:
    if e2ee:
        return request.content.decode()
    return json.loads(request.content)["messages"][0]["content"]


async def _drive(clock: ManualClock, tasks: list[asyncio.Future], seconds: int = 120) -> None:
    for _ in range(seconds):
        for _ in range(5):
            await asyncio.sleep(0.005)
        if all(task.done() for task in tasks):
            return
        clock.advance(1)


# --------------------------------------------- the budget check and its reservation


@pytest.mark.parametrize("e2ee", [False, True], ids=["plaintext", "encrypted"])
async def test_a_trial_cap_holds_for_concurrent_calls_on_both_paths(sealed, e2ee) -> None:
    """A trial cap of one request and two calls of the trial at once: never more than one is
    reserved or sent, and the other is refused ``model_budget_exceeded`` (the encrypted path
    awaits the instance's choice; it reserves before that wait)."""
    release = asyncio.Event()
    sent: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        await release.wait()
        return httpx.Response(400)

    gate, _ = _gate(httpx.MockTransport(handler), e2ee=e2ee, trial_cap=gm.Budget(1, 20_000_000))
    trial = gate.for_trial()
    trial.start_trial("t-1")
    calls = [asyncio.ensure_future(trial.complete(_body(f"q{n}"))) for n in range(2)]
    for _ in range(100):
        await asyncio.sleep(0.01)
        if len(sent) >= 2 or any(call.done() for call in calls):
            break
    await asyncio.sleep(0.05)
    # Never more than the cap: one reservation and at most one send. The call over the cap is
    # refused model_budget_exceeded and latches the trial, so on the encrypted path (reserved
    # before the instance is chosen) the first call, still choosing, is refused before it sends.
    assert len(sent) <= 1 and trial.state.trial_requests <= 1
    assert calls[1].done()
    with pytest.raises(GateRefused) as info:
        calls[1].result()
    assert info.value.code == "model_budget_exceeded"
    assert trial.state.latch_detail == "model_budget_exceeded"
    release.set()
    await asyncio.gather(*calls, return_exceptions=True)


# ------------------------------------------------ the run's hold and the rate share


@pytest.mark.parametrize("e2ee", [False, True], ids=["plaintext", "encrypted"])
async def test_no_attempt_goes_inside_the_runs_hold_or_in_a_burst_at_its_end(sealed, e2ee) -> None:
    """A share of 6 a minute (one attempt every 10 s): a's 429 with Retry-After 20 at t=0 holds the
    run until t=20; b's turn (t=10) was taken before the hold began. Neither b nor a's resend goes
    inside the hold, and they go 10 s apart after it."""
    clock = ManualClock(start_ns=0)
    sent: list[tuple[float, str]] = []
    answers = {"a": [429, 200], "b": [200]}

    def handler(request: httpx.Request) -> httpx.Response:
        name = _name(request, e2ee)
        sent.append((clock.now / 1e9, name))
        status = answers[name].pop(0)
        if status == 429:
            return httpx.Response(429, headers={"Retry-After": "20"})
        if e2ee:
            return httpx.Response(400, json={"error": "x"})  # ends the call (latch), no reply
        return httpx.Response(200, json=chat_reply("ok"))

    gate, _ = _gate(
        httpx.MockTransport(handler),
        e2ee=e2ee,
        rate=gm.RateShare(6),
        monotonic=lambda: clock.now / 1e9,
        sleep=clock.sleep,
    )
    trials = [gate.for_trial(), gate.for_trial()]
    for n, trial in enumerate(trials):
        trial.start_trial(f"t-{n}")
    # Both arrive together: b takes its turn (t=10) before a's 429 starts the hold.
    a = asyncio.ensure_future(trials[0].complete(_body("a")))
    b = asyncio.ensure_future(trials[1].complete(_body("b")))
    await _drive(clock, [a, b])
    await asyncio.gather(a, b, return_exceptions=True)
    times = [t for t, _ in sent]
    assert sent[0] == (0.0, "a") and len(sent) == 3
    assert all(t == 0.0 or t >= 20.0 for t in times), sent
    assert all(later - earlier >= 10.0 for earlier, later in zip(times, times[1:], strict=False))


# ------------------------------------------------------ a queued call's trial state


async def test_an_agent_gates_queued_call_keeps_its_arrival_trial_and_deadline() -> None:
    """An agent's (one call at a time) gate: b arrives while a is open; the trial is replaced
    before a returns. b belongs to the sealed trial: it is refused, never forwarded under the next
    trial."""
    release = asyncio.Event()
    sent: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content)["messages"][0]["content"])
        if len(sent) == 1:
            await release.wait()
        return httpx.Response(200, json=chat_reply("ok"))

    gate, _ = _gate(httpx.MockTransport(handler), e2ee=False, concurrent=False, call_deadline=None)
    gate.start_trial("t-1")
    a = asyncio.ensure_future(gate.complete(_body("a")))
    for _ in range(50):
        await asyncio.sleep(0.005)
    b = asyncio.ensure_future(gate.complete(_body("b")))
    for _ in range(20):
        await asyncio.sleep(0.005)
    gate.start_trial("t-2")
    release.set()
    results = await asyncio.gather(a, b, return_exceptions=True)
    assert sent == ["a"]
    assert isinstance(results[1], GateRefused) and results[1].status == 401


# --------------------------------- the encrypted path's scan, share and concurrency


async def test_the_encrypted_paths_key_scan_runs_before_any_instance_is_chosen(sealed) -> None:
    """A key string in the messages: the trial latches ``answer_key_in_prompt`` and its
    ``trial_latch`` (two nulls) is the only record; no instance is chosen and nothing is sent."""
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(400)

    gate, recorder = _gate(httpx.MockTransport(handler), e2ee=True, key_scan=["secret answer"])
    trial = gate.for_trial()
    trial.start_trial("t-1")
    with pytest.raises(GateRefused) as info:
        await trial.complete(_body("this holds the Secret  Answer"))
    assert info.value.code == ss.ANSWER_KEY_IN_PROMPT
    assert gate.e2ee.chosen == 0 and not sent
    assert recorder.kinds() == ["trial_latch/event"]
    assert recorder.records[0][2] == {
        "trial_id": "t-1",
        "reason": ss.ANSWER_KEY_IN_PROMPT,
        "logical_call_id": None,
        "sandbox_id": None,
    }


async def test_the_encrypted_paths_resends_each_take_a_share(sealed) -> None:
    """A refused invocation nonce (403) is sent again at once on the encrypted path; with a share of
    6 a minute the resend waits for its own turn (10 s later), and every accept carries the
    request digests and purpose ``chat``."""
    clock = ManualClock(start_ns=0)
    sent: list[float] = []
    statuses = [403, 400]

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(clock.now / 1e9)
        return httpx.Response(statuses.pop(0), json={"error": "x"})

    share = gm.RateShare(6)
    gate, recorder = _gate(
        httpx.MockTransport(handler),
        e2ee=True,
        rate=share,
        monotonic=lambda: clock.now / 1e9,
        sleep=clock.sleep,
    )
    trial = gate.for_trial()
    trial.start_trial("t-1")
    call = asyncio.ensure_future(trial.complete(_body("q")))
    await _drive(clock, [call])
    with pytest.raises(GateRefused):
        call.result()
    assert sent == [0.0, 10.0] and share.taken == 2
    accepts = [
        data for kind, stage, data in recorder.records if (kind, stage) == ("model_call", "accept")
    ]
    assert [a["purpose"] for a in accepts] == ["chat", "chat"]
    assert all("messages_sha256" in a and "envelope_sha256" in a and "e2ee" in a for a in accepts)


async def test_a_concurrent_encrypted_gate_has_a_trials_calls_in_flight_together(sealed) -> None:
    release = asyncio.Event()
    sent: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request.content.decode())
        await release.wait()
        return httpx.Response(400, json={"error": "x"})

    gate, _ = _gate(httpx.MockTransport(handler), e2ee=True)
    trial = gate.for_trial()
    trial.start_trial("t-1")
    calls = [asyncio.ensure_future(trial.complete(_body(f"q{n}"))) for n in range(3)]
    for _ in range(100):
        await asyncio.sleep(0.005)
        if len(sent) == 3:
            break
    assert sorted(sent) == ["q0", "q1", "q2"] and trial.state.open_calls == 3
    release.set()
    await asyncio.gather(*calls, return_exceptions=True)


def test_a_trials_concurrent_retry_waits_each_keep_their_refusal() -> None:
    """One ``retrying`` per trial, but a call ending its wait leaves another call's (a seal then
    still names "<refusal>; the trial ended during the retry wait")."""
    state = gm.GateState(trial_id="t-1")
    with gm._retry_wait(state, "upstream 429"):
        with gm._retry_wait(state, "upstream 503"):
            assert state.retrying == "upstream 503"
        assert state.retrying == "upstream 429"
    assert state.retrying is None and state.retry_waits == []


async def test_the_key_scan_reads_every_string_of_the_request_but_the_model_name(sealed) -> None:
    """The run gate's scan reads every string of the request but its ``model`` value: a scan
    string that is part of the spec's model name is sent, while one in any
    other string (here the effort name) latches the trial and nothing is sent."""
    sent: list[httpx.Request] = []
    gate, recorder = _gate(
        httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200, json=chat_reply("ok"))),
        e2ee=False,
        key_scan=["1017"],
    )
    gate.model = "synthetic/flash-1017-tee"
    named = gate.for_trial()
    named.start_trial("t-1")
    await named.complete({**_body("an honest question"), "model": "synthetic/flash-1017-tee"})
    assert len(sent) == 1 and not named.state.latched
    other = gate.for_trial()
    other.start_trial("t-2")
    body = {**_body("an honest question"), "model": "synthetic/flash-1017-tee"}
    with pytest.raises(GateRefused) as info:
        await other.complete({**body, "reasoning_effort": "1017"})
    assert info.value.code == ss.ANSWER_KEY_IN_PROMPT and len(sent) == 1
