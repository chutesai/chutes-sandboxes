"""Lost replies on the encrypted path (``gate.py`` module docstring, "Lost replies"): a wire attempt
whose request was sent and whose reply was lost is settled ``outcome_unknown`` with an error code
of its own and sent again, never latching the trial while the call's deadline and its resend
bounds allow; an instance fails a call only by a fault that points at it, and once every attested
instance has failed a call they are allowed again after the backoff.

``td_main.run_td`` runs the run spec v3 Harbor run of ``tests/unit/test_runner_e2ee.py`` against
the fake Chutes (``tests.fakes.chutes_e2ee_api``), whose instance side seals each line with the
chutes SDK's own handle. Every key is made in the test; every reply is synthetic."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import sandbox_session as ss

from chutes_sandboxes import batch_rules as br
from tests.fakes.chutes_e2ee_api import RelayStream, tee_instance
from tests.fakes.e2ee import MODEL
from tests.fakes.runner_td import trial_result
from tests.unit.test_runner_e2ee import (
    IDS,
    VirtualTime,
    claim_message,
    deps,
    e2ee_td,
    j6,
    j13,
    make_chutes,
    of,
    outcomes,
    timed,
    transport,
)
from tests.unit.test_runner_e2ee_relay import relay_outcomes, relay_run
from tests.unit.test_runner_e2ee_stream import (
    USAGE,
    cause_class,
    lost_then_completed,
    once,
    one_call,
    relayed,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
ENDED = "instance failure: the connection ended before a reply"
NEW = "2d3e4f50-6172-4839-a4b5-c6d7e8f9a0b1"  # an instance first listed mid-run
TEXT = {"model": MODEL, "max_tokens": 64, "messages": [{"role": "user", "content": "go on"}]}


@pytest.fixture(autouse=True)
def _fast_resends(monkeypatch):
    """The gate's resend waits (a refusal's and a lost reply's backoff) are taken at once, and the
    run's listing rate is held apart (as in tests/unit/test_runner_e2ee.py)."""
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.0)
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 0.0)
    monkeypatch.setattr(attest, "LISTING_RATE", 10**6)


def cut(reset: bool = False, after: int = 5):
    """A stream relayed ``after`` lines, then its connection closed or reset."""
    return lambda lines: RelayStream(lines, cut_after=after, reset=reset)


def times(change, count: int):
    """``change`` for the call's first ``count`` streams; the later ones as they are."""
    done: list[bool] = []

    def apply(lines):
        if len(done) >= count:
            return lines
        done.append(True)
        return change(lines)

    return apply


def drop_done(lines: list[bytes]) -> list[bytes]:
    """The stream without its sealed ``[DONE]``: it then ends cleanly."""
    return [line for line in lines if line != b"data: [DONE]\n"]


def ended(chutes: Any, count: int, instances: frozenset[str] | None = None):
    """``transport`` whose first ``count`` invoke requests (to ``instances``, all by default) end
    before any response: the far end closes the connection unanswered, as httpcore names it."""
    inner = transport(chutes)
    left = [count]

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke" and left[0] > 0:
            instance = request.headers.get("x-instance-id")
            if instances is None or instance in instances:
                left[0] -= 1
                chutes.requests.append(request)
                raise httpx.RemoteProtocolError(
                    "Server disconnected without sending a response.", request=request
                )
        return await inner.handle_async_request(request)

    return httpx.MockTransport(handler)


# ------------------------------------------------------------------------ broken connections


async def test_a_connection_ended_before_a_reply_is_sent_again_without_a_cool_down(
    tmp_path, monkeypatch
) -> None:
    """The connection ends before the response's head (Chutes' gateway closed it unanswered):
    ``outcome_unknown`` ``connection_ended_remote_protocol_error``, nothing received, the
    reservation kept, no cool-down and no exclusion; the call is sent again with a new nonce and
    completes. J6 and J13 pass."""
    chutes = make_chutes(2)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen), provider_transport=ended(chutes, 1))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched and cooling == set()
    first, _second = lost_then_completed(td, "connection_ended_remote_protocol_error", b"")
    assert state.trial_tokens == first["reserved"]["tokens"] + USAGE["total_tokens"]
    assert j6(td, first["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


@pytest.mark.parametrize(
    "relay, transport_of, cause, code",
    [
        (
            cut(),
            None,
            "reply cut after headers (RemoteProtocolError)",
            "reply_cut_remote_protocol_error",
        ),
        (cut(reset=True), None, "reply cut after headers (ReadError)", "reply_cut_read_error"),
        (None, "ended", ENDED, "connection_ended_remote_protocol_error"),
        (drop_done, None, "reply cut after headers (StreamIncomplete)", "stream_incomplete"),
    ],
    ids=["closed", "reset", "ended_before_reply", "clean_end"],
)
async def test_with_its_resends_used_up_the_call_latches_naming_the_loss(
    tmp_path, monkeypatch, relay, transport_of, cause, code
) -> None:
    """Every attempt loses its reply: the call is sent again until its charged failures are used
    up (``MAX_CHARGED_FAILURES``, 6 here; ``MAX_PROMPT_RETRIES`` does not bound it), every
    attempt ``outcome_unknown`` with its code and its reservation kept, then the trial latches
    naming the loss, a cause the batch rules class ``provider_error``."""
    monkeypatch.setattr(gate_module, "MAX_CHARGED_FAILURES", 6)
    chutes = make_chutes(2)
    if relay is drop_done:
        chutes.stream_edit = drop_done
    elif relay is not None:
        chutes.stream_relay = relay
    provider = ended(chutes, 10**6) if transport_of == "ended" else None
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen), provider_transport=provider)
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, gate_module.GateRefused) and str(answer) == f"upstream: {cause}"
    chats = of(td, "chat")
    assert len(chats) == 6 + 1
    assert [c["wire_attempt"] for c in chats] == list(range(1, len(chats) + 1))
    done = outcomes(td)
    assert {(done[c["call_id"]]["status"], done[c["call_id"]]["error_code"]) for c in chats} == {
        ("outcome_unknown", code)
    }
    assert state.latch_cause == state.named_cause == cause and state.provider_latched
    assert claim_message(state) == f"the model gate latched: {cause}"
    assert cause_class(state) == "provider_error"
    assert state.trial_tokens == sum(c["reserved"]["tokens"] for c in chats)
    # Only a clean end without the sealed end cools an instance down.
    assert bool(cooling) == (code == "stream_incomplete")
    assert j6(td, chats[0]["trial_id"]) == ("pass", None)


async def test_the_deadline_passing_during_a_lost_replys_backoff_latches_naming_it(
    tmp_path, monkeypatch
) -> None:
    """The deadline passes during the backoff: a lost reply whose backoff would end at or after
    the call's deadline is not waited for; the trial latches naming the loss at once, one attempt
    sent."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 2.0)
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 5.0)
    chutes = make_chutes(2, stream_relay=cut())
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    cause = "reply cut after headers (RemoteProtocolError)"
    assert str(answer) == f"upstream: {cause}" and state.latch_cause == cause
    (chat,) = of(td, "chat")
    assert outcomes(td)[chat["call_id"]]["error_code"] == "reply_cut_remote_protocol_error"
    assert cooling == set()


# ------------------------------------------------------------- instance failures, every instance


async def test_a_clean_end_on_every_instance_is_sent_to_them_again_after_the_backoff(
    tmp_path, monkeypatch, caplog
) -> None:
    """Both instances end the call's stream cleanly without its sealed end (an instance failure
    each): the first goes to the second at once; with both failed and cooling down, the call
    waits the backoff and they are allowed again, the earliest cool-down's end first, where it
    completes. Nothing latches; J13 passes."""
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    chutes = make_chutes(2, stream_edit=times(drop_done, 2))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    first, second, third = of(td, "chat")
    done = outcomes(td)
    assert [done[c["call_id"]]["error_code"] for c in (first, second)] == ["stream_incomplete"] * 2
    assert done[third["call_id"]]["status"] == "completed"
    assert {first["e2ee"]["instance_id"], second["e2ee"]["instance_id"]} == set(IDS[:2])
    assert third["e2ee"]["instance_id"] == first["e2ee"]["instance_id"]  # its cool-down ends first
    assert cooling == set(IDS[:2])
    assert any("they are allowed again" in r.getMessage() for r in caplog.records)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_an_instance_500_on_both_instances_is_sent_to_them_again_after_the_backoff(
    tmp_path, monkeypatch
) -> None:
    """Two instances, each answering the call 500 once (an instance failure each): with both
    failed, the call waits the backoff and goes to them again, and completes."""
    chutes = make_chutes(2)
    failure = httpx.Response(500, json={"detail": "Instance returned status 500"})
    chutes.invoke_answers.extend([failure, failure])
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    chats = of(td, "chat")
    done = outcomes(td)
    assert [done[c["call_id"]]["error_code"] for c in chats] == [
        "upstream_500",
        "upstream_500",
        None,
    ]
    assert cooling == set(IDS[:2])
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_with_no_room_for_the_backoff_every_instance_failed_latches(
    tmp_path, monkeypatch
) -> None:
    """The deadline passes during the backoff: both instances answered 500 and the backoff
    before allowing them again would pass the call's deadline; the trial latches naming the
    call's last instance failure."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 2.0)
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 5.0)
    chutes = make_chutes(2)
    failure = httpx.Response(500, json={"detail": "Instance returned status 500"})
    chutes.invoke_answers.extend([failure, failure])
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, _cooling),) = seen
    assert isinstance(answer, gate_module.GateRefused)
    cause = "instance failure: upstream 500 after 2; no other attested instance"
    assert state.latch_cause == state.named_cause == cause
    assert cause_class(state) == "provider_error"
    assert len(of(td, "chat")) == 2


# ----------------------------------------------------------------- several losses in one run


async def test_two_trials_losing_the_same_instance_at_once_both_go_on(
    tmp_path, monkeypatch
) -> None:
    """Two trials' calls on the one instance listed both end cleanly without the sealed end at
    once: each cools that instance down (the later extends it) and goes on; a listing then names
    a second instance, attested on demand, and both calls complete there. Both trials' J6 and
    J13 pass; nothing latches."""
    chutes = make_chutes(2, nonces_per_instance=20)
    chutes.listing_ids = [IDS[0]]
    arrived: list[httpx.Request] = []
    both = asyncio.Event()
    inner = transport(chutes)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke" and len(arrived) < 2:
            arrived.append(request)
            if len(arrived) == 2:
                chutes.listing_ids = [IDS[0], IDS[1]]
                both.set()
            await both.wait()
            return httpx.Response(
                200, headers={"content-type": "text/event-stream"}, content=b": ok\n\n"
            )
        return await inner.handle_async_request(request)

    states: dict[str, Any] = {}

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        answer = await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        states[ctx.trial_id] = (gate.state, answer)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        task_ids=["task-0", "task-1"],
        provider_transport=httpx.MockTransport(handler),
    )
    await asyncio.wait_for(td.start(), 60)
    assert len(states) == 2
    assert all(isinstance(a, dict) and not s.latched for s, a in states.values())
    chats = of(td, "chat")
    done = outcomes(td)
    lost = [c for c in chats if c["wire_attempt"] == 1]
    assert {c["e2ee"]["instance_id"] for c in lost} == {IDS[0]}
    assert {done[c["call_id"]]["error_code"] for c in lost} == {"stream_incomplete"}
    resent = [c for c in chats if c["wire_attempt"] == 2]
    assert {c["e2ee"]["instance_id"] for c in resent} == {IDS[1]}
    assert {done[c["call_id"]]["status"] for c in resent} == {"completed"}
    for trial in states:
        assert j6(td, trial) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_both_known_instances_gone_between_calls_the_call_waits_for_a_new_one(
    tmp_path, monkeypatch
) -> None:
    """Both instances the run attested at prepare leave the listing between a trial's two calls,
    which names a new one: the second call attests it on demand under the route's one evidence
    fetch a minute (prepare's at 1000 s, this at 1060 s, the call waiting the rest of the minute
    with the run's lock released) and completes there."""
    monkeypatch.setattr(attest, "EVIDENCE_INTERVAL_SECONDS", 60.0)
    monkeypatch.setattr(attest, "EVIDENCE_RATE", 10**6)
    clock = VirtualTime()
    chutes = make_chutes(2, nonces_per_instance=20)
    chutes.instances.append(tee_instance(NEW, "instance-3"))
    chutes.listing_ids = [IDS[0], IDS[1]]
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        chutes.listing_ids = [NEW]  # both known instances gone, a new one listed
        clock.now += 51.0  # past the listing's freshness, inside the evidence minute
        answer = await gate.chat([{"role": "user", "content": "two"}], max_tokens=64)
        seen.append((gate.state, answer))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=timed(chutes, clock),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    await asyncio.wait_for(td.start(), 60)
    ((state, answer),) = seen
    assert isinstance(answer, dict) and not state.latched
    one, two = of(td, "chat")
    assert one["e2ee"]["instance_id"] in IDS and two["e2ee"]["instance_id"] == NEW
    assert clock.evidence == [1000.0, 1060.0]
    assert outcomes(td)[two["call_id"]]["status"] == "completed"
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


# ------------------------------------------------------- the agent's view and the agent timeout


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
async def test_the_agent_gets_only_the_whole_answer_of_the_resend(
    tmp_path, monkeypatch, stream
) -> None:
    """A relay call whose first attempt's stream is cut after some chunks: the agent receives
    nothing of that attempt, only the resend's whole answer (whole, or one Messages stream with
    one ``message_start``), recorded as one delivered relay call. J13 passes."""
    chutes = make_chutes(2, stream_relay=once(cut()))
    request = {**TEXT, "stream": stream}
    td, seen = await relay_run(tmp_path, monkeypatch, chutes, [request])
    ((status, data),) = seen["answers"]
    assert status == 200
    if stream:
        text = data.decode()
        assert text.count("event: message_start") == 1 and "event: error" not in text
        assert '"text_delta"' in text and '"text":"ok"' in text.replace(" ", "")
    else:
        assert json.loads(data)["content"] == [{"type": "text", "text": "ok"}]
    first, _second = lost_then_completed(
        td, "reply_cut_remote_protocol_error", relayed(chutes.streams[0], 5)
    )
    assert relay_outcomes(td) == [("delivered", 200, None)]
    assert not seen["gate"].state.latched
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_the_agent_timeout_during_a_resends_backoff_latches_naming_the_loss(
    tmp_path, monkeypatch
) -> None:
    """Harbor's agent timeout ends the agent phase while the call waits its backoff after a lost
    reply: nothing more is sent, and the trial latches naming the loss ("reply cut after headers
    (RemoteProtocolError)"), classed ``provider_error`` without a verdict."""
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 30.0)
    chutes = make_chutes(2, stream_relay=once(cut()))
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "one"}]))
        for _ in range(500):
            if gate.state.retrying:
                break
            await asyncio.sleep(0.01)
        gate.end_agent_phase()
        with pytest.raises(gate_module.GateRefused):
            await call
        seen.append(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    (state,) = seen
    cause = "reply cut after headers (RemoteProtocolError)"
    assert state.latch_cause == state.named_cause == cause
    assert claim_message(state) == f"the model gate latched: {cause}"
    assert cause_class(state) == "provider_error"
    (chat,) = of(td, "chat")  # never sent again
    assert outcomes(td)[chat["call_id"]]["error_code"] == "reply_cut_remote_protocol_error"
    assert j6(td, chat["trial_id"]) == ("pass", None)


async def test_after_a_lost_reply_sent_again_the_agent_timeout_keeps_the_trials_class(
    tmp_path, monkeypatch
) -> None:
    """A call's reply is lost and the call completes on its resend; the trial's next call is in
    flight when Harbor's agent timeout ends the agent phase. The shared module's rule 3a
    (``agent_timeout_cut``) and the batch rules' excuse an earlier attempt only when it was
    ``request_not_sent`` and sent again, so neither upgrades this trial to ``agent_timeout``
    (both would, the lost reply's code being ``request_not_sent``): it keeps its class, a bare
    latch, ``failed``; with a verdict it is scored and its reward is not credited."""
    streams: list[str] = []

    def relay(lines: list[bytes]) -> Any:
        streams.append("x")
        if len(streams) == 1:
            return RelayStream(lines, cut_after=5)
        if len(streams) == 3:
            return RelayStream(lines, delay=0.2)  # the next call, in flight at the timeout
        return lines

    chutes = make_chutes(2, stream_relay=relay)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "two"}]))
        for _ in range(500):
            if len(chutes.streams) == 3 and chutes.streams[2].sent >= 2:
                break
            await asyncio.sleep(0.01)
        gate.end_agent_phase()
        with pytest.raises(gate_module.GateRefused):
            await call
        seen.append(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    (state,) = seen
    assert state.latch_cause == "the trial ended before the call's outcome"
    assert claim_message(state) == "the model gate latched"
    lost, resent, flying = of(td, "chat")
    done = outcomes(td)
    assert done[lost["call_id"]]["error_code"] == "reply_cut_remote_protocol_error"
    assert done[resent["call_id"]]["status"] == "completed"
    assert done[flying["call_id"]]["status"] == "outcome_unknown"
    agent, runner_sid = (
        "5d0e1c2b-3a49-4f58-8d6e-7f8091a2b3c4",
        "6e1f2d3c-4b5a-4069-9e7f-8091a2b3c4d5",
    )
    records = [dict(r) for r in td.records]
    (settled,) = [
        r
        for r in records
        if (r["op"], r["stage"]) == ("model_call", "outcome")
        and r["data"]["call_id"] == flying["call_id"]
    ]
    advance = {
        "observer": "runner",
        "op": "sandbox_call",
        "stage": "accept",
        "seq": settled["seq"] - 0.5,  # after the call's accept, before its outcome
        "data": {
            "trial_id": flying["trial_id"],
            "op": "egress_advance",
            "sandbox_id": agent,
            "params": {"from": "agent", "to": "grading"},
        },
    }
    cut_at = sorted([*records, advance], key=lambda r: r["seq"])
    assert ss.agent_timeout_cut(cut_at, flying["trial_id"], agent, runner_sid) is None
    assert br.agent_timeout_cut(cut_at, flying["trial_id"], agent) is None
    # The same records with the lost reply's code request_not_sent: rule 3a holds.
    not_sent = [
        {**r, "data": {**r["data"], "error_code": "request_not_sent"}}
        if (r["op"], r["stage"]) == ("model_call", "outcome")
        and r["data"].get("call_id") == lost["call_id"]
        else r
        for r in cut_at
    ]
    upgraded = ss.agent_timeout_cut(not_sent, flying["trial_id"], agent, runner_sid)
    assert upgraded is not None and upgraded["code"] == "agent_timeout"
    scored = {
        "class": "failed",
        "verdict": {"passed": False},
        "reward_micros": None,
        "detail": [
            {"source": "runner", "code": "model_provider_error", "message": claim_message(state)}
        ],
    }
    assert ss.trial_not_scored_cause(scored) is None  # a verdict: scored


# ------------------------------------------------- the next attempt's instance after a break


async def test_after_a_cut_the_next_attempt_prefers_another_instance_and_later_calls_stick(
    tmp_path, monkeypatch
) -> None:
    """A cut on one instance (a broken connection: it cannot be told from that instance dying):
    no cool-down and no exclusion, but the call's next attempt goes to the other attested
    instance; the trial's next call prefers the instance that answered."""
    chutes = make_chutes(2, stream_relay=once(cut()))
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for n in range(2):
            await gate.chat([{"role": "user", "content": f"step {n}"}], max_tokens=64)
        seen.append((gate.state, set(gate.e2ee.cooling)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state, cooling),) = seen
    assert not state.latched and cooling == set()
    lost, resent, after = of(td, "chat")
    assert resent["e2ee"]["instance_id"] != lost["e2ee"]["instance_id"]
    assert after["e2ee"]["instance_id"] == resent["e2ee"]["instance_id"]
    assert (after["wire_attempt"], outcomes(td)[after["call_id"]]["status"]) == (1, "completed")


async def test_after_a_cut_with_no_other_instance_the_call_returns_to_it_after_the_backoff(
    tmp_path, monkeypatch
) -> None:
    waits: list[int] = []

    def backoff(attempt: int) -> float:
        waits.append(attempt)
        return 0.0

    monkeypatch.setattr(gate_module, "_backoff", backoff)
    chutes = make_chutes(1, stream_relay=once(cut()), nonces_per_instance=4)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched and cooling == set()
    lost, resent = of(td, "chat")
    assert lost["e2ee"]["instance_id"] == resent["e2ee"]["instance_id"] == IDS[0]
    assert waits == [1]  # the backoff after the first wire attempt


# ------------------------------------------------------- a secret, a seal, a cut 429 or 5xx head


async def test_a_secret_in_a_lost_replys_bytes_is_withheld_and_latches(tmp_path) -> None:
    """The bytes that came before the cut carry the program key (the route's own text): the lost
    attempt's response is withheld (``secret_in_body``: its size kept, no digest, nothing
    stored), the trial latches with ``trial_latch {secret_in_body}``, and nothing is sent
    again, as for any response that carries a secret."""
    from tests.fakes.runner_td import KEY

    def leaky(lines: list[bytes]) -> Any:
        noted = b": " + KEY.encode() + b"\n\n"
        return RelayStream([*lines[:3], noted, *lines[3:]], cut_after=5)

    chutes = make_chutes(2, stream_relay=leaky)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, _cooling),) = seen
    assert str(answer) == "response withheld: secret_in_body"
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["withheld"]) == ("outcome_unknown", "secret_in_body")
    assert outcome["response_sha256"] is None and outcome["response_bytes"] > 0
    assert state.latch_cause == "secret_in_body"
    from tests.fakes.runner_td import records_of

    assert [r["reason"] for r in records_of(td.records, "trial_latch")] == ["secret_in_body"]
    assert j6(td, chat["trial_id"]) == ("pass", None)


async def test_a_seal_while_a_lost_reply_is_recorded_latches_and_sends_nothing_more(
    tmp_path, monkeypatch
) -> None:
    """The trial ends while the lost attempt's bytes are being stored: the call is still open,
    so the seal latches as for any call in flight; the outcome is appended, nothing is sent
    again, and no backoff is waited for (the trial's end comes at once)."""
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 30.0)
    storing, release = asyncio.Event(), asyncio.Event()
    real = gate_module.ModelGate._store

    async def slow(self, kind, data):
        # The lost attempt's bytes (the relayed lines), not the run's other bodies.
        if kind == "model_response" and data.startswith(b"data: ") and not release.is_set():
            storing.set()
            await release.wait()
        return await real(self, kind, data)

    monkeypatch.setattr(gate_module.ModelGate, "_store", slow)
    chutes = make_chutes(2, stream_relay=once(cut()))
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "one"}]))
        await asyncio.wait_for(storing.wait(), 10)
        gate.end_agent_phase()
        release.set()
        loop = asyncio.get_running_loop()
        began = loop.time()
        with pytest.raises(gate_module.GateRefused):
            await call
        await gate.finish_trial()
        seen.append((gate.state, loop.time() - began))
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state, took),) = seen
    assert state.latch_cause == "the trial ended before the call's outcome"
    (chat,) = of(td, "chat")  # never sent again
    assert outcomes(td)[chat["call_id"]]["error_code"] == "reply_cut_remote_protocol_error"
    assert took < 5.0  # no 30 s backoff
    assert j6(td, chat["trial_id"]) == ("pass", None)


def _cut_head(status: int, retry_after: str | None = None):
    from tests.unit.test_runner_e2ee import CutBody

    headers = {"Content-Length": "100"}
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return lambda request: httpx.Response(status, headers=headers, stream=CutBody())


async def test_a_5xx_answer_cut_after_its_head_is_an_instance_failure(
    tmp_path, monkeypatch
) -> None:
    """A 500 whose body is cut after its head: handled as that 500, an instance failure (the
    body as it came stored, ``failed`` ``upstream_500``, the instance cooled down), sent at once
    to the other instance, where it completes."""
    chutes = make_chutes(2)
    chutes.invoke_answers.append(_cut_head(500))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    first, second = of(td, "chat")
    outcome = outcomes(td)[first["call_id"]]
    assert (outcome["status"], outcome["error_code"], outcome["http_status"]) == (
        "failed",
        "upstream_500",
        500,
    )
    assert outcome["response_bytes"] == 11  # the bytes that came
    assert cooling == {first["e2ee"]["instance_id"]}
    assert second["e2ee"]["instance_id"] != first["e2ee"]["instance_id"]
    assert outcomes(td)[second["call_id"]]["status"] == "completed"


async def test_a_429_answer_cut_after_its_head_follows_the_429_rules(tmp_path, monkeypatch) -> None:
    """A 429 whose body is cut after its head: handled as that 429 (``failed``
    ``upstream_429_other``, settled to 0 tokens, its Retry-After holding the run), then sent
    again, where it completes."""
    chutes = make_chutes(2)
    chutes.invoke_answers.append(_cut_head(429, retry_after="1"))
    seen: list[Any] = []
    holds: list[float] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        answer = await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        holds.append(gate.hold.until)
        seen.append((gate.state, answer))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state, answer),) = seen
    assert isinstance(answer, dict) and not state.latched
    first, second = of(td, "chat")
    outcome = outcomes(td)[first["call_id"]]
    assert (outcome["status"], outcome["error_code"], outcome["http_status"]) == (
        "failed",
        "upstream_429_other",
        429,
    )
    assert state.trial_tokens == USAGE["total_tokens"]  # the 429 settled to 0
    assert holds[0] > 0  # the Retry-After held the run
    assert outcomes(td)[second["call_id"]]["status"] == "completed"


# ----------------------------------------------------------- the latch's name, the export


@pytest.mark.parametrize(
    "edit, cause",
    [
        (drop_done, "reply cut after headers (StreamIncomplete)"),
        ("error", "upstream 200: the stream carried an error"),
    ],
    ids=["clean_end", "error_event"],
)
async def test_every_instance_failed_with_no_room_for_the_backoff_names_the_fault(
    tmp_path, monkeypatch, edit, cause
) -> None:
    """Both instances end the call without its sealed end (or send a 5xx error event), and the
    backoff before allowing them again would pass the deadline: the trial latches naming the
    fault, with no count or tail."""
    from tests.unit.test_runner_e2ee_stream import ERROR_500, _error_event

    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 2.0)
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 5.0)
    chutes = make_chutes(2, stream_edit=_error_event(ERROR_500) if edit == "error" else edit)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, _cooling),) = seen
    assert isinstance(answer, gate_module.GateRefused)
    assert state.latch_cause == state.named_cause == cause and state.latch_note is None
    assert claim_message(state) == f"the model gate latched: {cause}"
    assert cause_class(state) == "provider_error"
    assert len(of(td, "chat")) == 2


@pytest.mark.parametrize(
    "error, code",
    [
        ("RemoteProtocolError", "reply_cut_remote_protocol_error"),
        ("ReadError", "reply_cut_read_error"),
        ("StreamMalformed", "malformed_reply_stream_malformed"),
    ],
)
def test_a_lost_replys_code_gives_back_its_exception_class(error, code) -> None:
    """The export's outcome names the class in its error code: the snake case after the kind
    gives the class back."""
    lost = gate_module._NoResponse(error, head=True, malformed=error == "StreamMalformed")
    assert lost.lost == code
    kind = "malformed_reply" if code.startswith("malformed_reply") else "reply_cut"
    tail = code.removeprefix(f"{kind}_")
    assert "".join(part.title() for part in tail.split("_")) == error


async def test_a_lost_attempts_records_carry_what_the_watcher_reads(tmp_path) -> None:
    """What a run's export holds of a lost attempt, in its records: the outcome's
    ``response_bytes`` and error code, the accept's ``e2ee.instance_id``; and every record's
    ``wall_time``, ``mono_start_ns`` and ``mono_end_ns`` as sandboxd stamps them (the fake's
    clock here)."""
    import time

    chutes = make_chutes(2, stream_relay=once(cut()))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    td.sink.clock = time.monotonic_ns
    await asyncio.wait_for(td.start(), 60)
    lost, _resent = of(td, "chat")
    (accept,) = [
        r
        for r in td.records
        if (r["op"], r["stage"]) == ("model_call", "accept")
        and r["data"]["call_id"] == lost["call_id"]
    ]
    (outcome,) = [
        r
        for r in td.records
        if (r["op"], r["stage"]) == ("model_call", "outcome")
        and r["data"]["call_id"] == lost["call_id"]
    ]
    assert accept["data"]["e2ee"]["instance_id"] in IDS
    assert isinstance(accept["mono_end_ns"], int)
    assert isinstance(outcome["mono_start_ns"], int) and isinstance(outcome["mono_end_ns"], int)
    assert outcome["mono_start_ns"] >= accept["mono_end_ns"]
    assert isinstance(outcome["wall_time"], str) and outcome["wall_time"].endswith("Z")
    assert outcome["data"]["response_bytes"] == len(relayed(chutes.streams[0], 5))
    assert outcome["data"]["error_code"] == "reply_cut_remote_protocol_error"


async def test_after_a_5xx_error_event_sent_again_the_agent_timeout_keeps_the_trials_class(
    tmp_path, monkeypatch
) -> None:
    """A call's stream carries a 5xx error event and the call completes on its resend; the
    trial's next call is in flight when Harbor's agent timeout ends the agent phase. The
    shared rule 3a excuses no failed 200 sent again, so ``agent_timeout_cut`` gives None (the
    batch rules' too)."""
    from tests.unit.test_runner_e2ee_stream import ERROR_500, _error_event

    streams: list[str] = []
    errored = _error_event(ERROR_500)

    def edit(lines: list[bytes]) -> list[bytes]:
        streams.append("x")
        return errored(lines) if len(streams) == 1 else lines

    def relay(lines: list[bytes]) -> Any:
        return RelayStream(lines, delay=0.2) if len(streams) == 3 else lines

    chutes = make_chutes(2, stream_edit=edit, stream_relay=relay)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "two"}]))
        for _ in range(500):
            if len(chutes.streams) == 3 and chutes.streams[2].sent >= 2:
                break
            await asyncio.sleep(0.01)
        gate.end_agent_phase()
        with pytest.raises(gate_module.GateRefused):
            await call
        seen.append(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    errored_call, resent, flying = of(td, "chat")
    done = outcomes(td)
    assert done[errored_call["call_id"]]["error_code"] == "upstream_stream_error"
    assert done[errored_call["call_id"]]["http_status"] == 200
    assert done[resent["call_id"]]["status"] == "completed"
    agent, runner_sid = (
        "5d0e1c2b-3a49-4f58-8d6e-7f8091a2b3c4",
        "6e1f2d3c-4b5a-4069-9e7f-8091a2b3c4d5",
    )
    records = [dict(r) for r in td.records]
    (settled,) = [
        r
        for r in records
        if (r["op"], r["stage"]) == ("model_call", "outcome")
        and r["data"]["call_id"] == flying["call_id"]
    ]
    advance = {
        "observer": "runner",
        "op": "sandbox_call",
        "stage": "accept",
        "seq": settled["seq"] - 0.5,
        "data": {
            "trial_id": flying["trial_id"],
            "op": "egress_advance",
            "sandbox_id": agent,
            "params": {"from": "agent", "to": "grading"},
        },
    }
    cut_at = sorted([*records, advance], key=lambda r: r["seq"])
    assert ss.agent_timeout_cut(cut_at, flying["trial_id"], agent, runner_sid) is None
    assert br.agent_timeout_cut(cut_at, flying["trial_id"], agent) is None


async def test_a_seal_while_a_cut_429_is_handled_refuses_at_once(tmp_path, monkeypatch) -> None:
    """The trial ends while a 429 cut after its head is being handled (its body stored): the
    call was open, so the seal latches as for any call in flight; the 429's outcome is appended,
    and the call is refused at once, without its 30 s retry wait or a resend."""
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 30.0)
    storing, release = asyncio.Event(), asyncio.Event()
    real = gate_module.ModelGate._store

    async def slow(self, kind, data):
        # The cut 429's body as it came, not the run's other bodies.
        if kind == "model_response" and data.startswith(b'{"detail": ') and not release.is_set():
            storing.set()
            await release.wait()
        return await real(self, kind, data)

    monkeypatch.setattr(gate_module.ModelGate, "_store", slow)
    chutes = make_chutes(2)
    chutes.invoke_answers.append(_cut_head(429))
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "one"}]))
        await asyncio.wait_for(storing.wait(), 10)
        gate.end_agent_phase()
        loop = asyncio.get_running_loop()
        began = loop.time()
        release.set()
        with pytest.raises(gate_module.GateRefused) as info:
            await call
        await gate.finish_trial()
        seen.append((gate.state, str(info.value), loop.time() - began))
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state, message, took),) = seen
    assert state.latch_cause == "the trial ended before the call's outcome"
    assert message == "the trial ended before the reply"
    (chat,) = of(td, "chat")  # never sent again
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_429_other")
    assert took < 5.0  # no 30 s retry wait


# ---------------------------------------------------------------- the gate's own faults


def _runner_detail(state: gate_module.GateState) -> list[dict[str, Any]]:
    from chutes_sandboxes_runner.results import ClaimInputs, compute_claim

    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=state.latched,
            gate_detail=state.latch_detail,
            gate_note=state.latch_note,
            gate_cause=state.named_cause,
        )
    )
    return [d for d in claim.detail if d["source"] == "runner"]


def _internal_settled(td, state, code: str) -> None:
    """One attempt, ``outcome_unknown`` with ``code``, never sent again; the trial latched
    ``harness_error``, which the class table does not read as a provider cause."""
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("outcome_unknown", code)
    assert outcome["response_received"] is False
    assert state.latch_detail == "harness_error" and not state.provider_latched
    detail = _runner_detail(state)
    assert detail[0]["code"] == "harness_error"  # the gate's latch, first
    assert not [d for d in detail if d["code"] == "model_provider_error"]
    trial = {
        "id": "t",
        "attempt": 1,
        "state": "finished",
        "result": {"class": "failed", "reward_micros": None, "verdict": None, "detail": detail},
        "sandboxes": [],
    }
    assert br.not_scored_cause(trial) is None  # scored as failed: not provider_error
    assert br.rerun_decision(trial, None, br.RERUN_THREE)[0] is False
    assert j6(td, chat["trial_id"]) == ("pass", None)


@pytest.mark.parametrize("error", [AssertionError, TypeError], ids=["assertion", "type_error"])
async def test_an_exception_of_the_gates_own_before_any_reply_is_not_sent_again(
    tmp_path, caplog, error
) -> None:
    """An exception that is no transport's (a fake's assertion on the invoke path, a TypeError)
    ends the exchange before any reply: ``outcome_unknown`` ``gate_internal_<class>``, nothing
    sent again, the trial latched ``harness_error`` with its traceback in the runner journal."""
    caplog.set_level(logging.ERROR, logger="chutes_sandboxes_runner.gate")
    chutes = make_chutes(2)

    def broken(request: httpx.Request) -> httpx.Response:
        raise error("a check of the fake")

    chutes.invoke_answers.append(broken)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert str(answer) == gate_module.GATE_INTERNAL and cooling == set()
    code = (
        "gate_internal_assertion_error" if error is AssertionError else "gate_internal_type_error"
    )
    _internal_settled(td, state, code)
    (logged,) = [r for r in caplog.records if "failed inside the gate" in r.getMessage()]
    # The traceback, as the runner's redacting filter leaves it (``exc_text``).
    text = logged.exc_text or (
        logging.Formatter().formatException(logged.exc_info) if logged.exc_info else ""
    )
    assert "Traceback" in text and error.__name__ in text


async def test_an_exception_of_the_gates_own_in_the_stream_reader_is_not_sent_again(
    tmp_path, monkeypatch
) -> None:
    """A TypeError inside the stream reader after the head: the gate's own fault, not a lost
    reply. One send, ``gate_internal_type_error``, the trial latched ``harness_error``."""
    from chutes_sandboxes.e2ee import stream as e2ee_stream

    def feed(self, chunk):
        raise TypeError("a bug in the reader")

    monkeypatch.setattr(e2ee_stream.StreamReader, "feed", feed)
    chutes = make_chutes(2)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, _cooling),) = seen
    assert str(answer) == gate_module.GATE_INTERNAL
    assert len(chutes.streams) == 1
    _internal_settled(td, state, "gate_internal_type_error")


@pytest.mark.parametrize("where", ["event", "relay_line"])
async def test_a_clean_end_inside_a_line_is_an_incomplete_stream(
    tmp_path, monkeypatch, where
) -> None:
    """The stream ends cleanly inside its last line, before its sealed ``[DONE]``: inside a
    decrypted event (the instance's last sealed chunk holds part of an event line), or inside a
    relay line (part of a sealed chunk's line). Either is an answer that ended early,
    ``stream_incomplete`` (an instance failure: it cools down, the call goes to the other
    instance and completes), never a malformed reply."""
    if where == "event":
        chutes = make_chutes(2, stream_edit=once(lambda lines: [*lines[:2], lines[2][:20]]))
    else:
        chutes = make_chutes(
            2, stream_relay=once(lambda lines: RelayStream([*lines[:4], lines[4][:40]]))
        )
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    first, second = of(td, "chat")
    lost = outcomes(td)[first["call_id"]]
    assert (lost["status"], lost["error_code"]) == ("outcome_unknown", "stream_incomplete")
    assert cooling == {first["e2ee"]["instance_id"]}
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_an_exception_of_the_gates_own_on_a_trials_listing_latches_the_harness_error(
    tmp_path, monkeypatch
) -> None:
    """A TypeError ends a trial's instance listing (the gate's own fault, not the far end's):
    the listing's attempt is settled ``outcome_unknown`` ``gate_internal_type_error``, and the
    chat call that needed it latches the trial ``harness_error``; no invoke is sent."""
    clock = VirtualTime()
    chutes = make_chutes(2, nonces_per_instance=20)
    inner = transport(chutes)
    armed = {"on": False}

    async def handler(request: httpx.Request) -> httpx.Response:
        if armed["on"] and request.url.path.startswith("/e2e/instances/"):
            raise TypeError("a bug on the listing path")
        return await inner.handle_async_request(request)

    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        armed["on"] = True
        clock.now += 51.0  # the listing stale: the call lists again
        try:
            answer: Any = await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        except gate_module.GateRefused as exc:
            answer = exc
        seen.append((gate.state, answer))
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
    ((state, answer),) = seen
    assert str(answer) == gate_module.GATE_INTERNAL
    assert state.latch_detail == "harness_error" and not state.provider_latched
    listing = of(td, "e2e_instances")[-1]
    assert listing["trial_id"] is not None
    outcome = outcomes(td)[listing["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == (
        "outcome_unknown",
        "gate_internal_type_error",
    )
    assert of(td, "chat") == [] and chutes.invoked == []
