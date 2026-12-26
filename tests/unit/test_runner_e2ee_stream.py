"""The runner TD's encrypted chat call, streamed: ``X-E2E-Stream: true``, the sealed chunks opened
as they arrive and assembled into the one completion the call settles.

``td_main.run_td`` runs the run spec v3 Harbor run of ``tests/unit/test_runner_e2ee.py`` against
the fake Chutes (``tests.fakes.chutes_e2ee_api``), whose instance side seals each line of the
model server's event stream with the chutes SDK's own handle and relays it as the invoke route
does. Each test reads the records the runner appends (the shared module validates every one), the
bodies it stores, the trial's latch, and how the batch rules class the trial's message. Every key
is made in the test; every reply is synthetic.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import types
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module

from chutes_sandboxes import batch_rules as br
from chutes_sandboxes.e2ee import recheck
from chutes_sandboxes.e2ee import stream as e2ee_stream
from tests.fakes.chutes_e2ee_api import RelayStream
from tests.fakes.e2ee import CHUTE, MODEL
from tests.fakes.runner_td import trial_result
from tests.unit.test_runner_e2ee import (
    _unopened,
    accepts,
    body,
    claim_message,
    e2ee_td,
    j6,
    j13,
    kinds,
    make_chutes,
    of,
    outcomes,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
USAGE = {"prompt_tokens": 9, "completion_tokens": 1, "total_tokens": 10}


@pytest.fixture(autouse=True)
def _fast_resends(monkeypatch):
    """The gate's resend waits (2 s and up, a lost reply's backoff included) are taken at once
    here, and the run's listing rate is held apart (as in tests/unit/test_runner_e2ee.py)."""
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.0)
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 0.0)
    monkeypatch.setattr(attest, "LISTING_RATE", 10**6)


@pytest.fixture
def call_waits(monkeypatch):
    """Scaled as in tests/unit/test_runner_e2ee.py: the 540 s deadline as 2 s, the wait between
    a waiting call's looks 0.5 s."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 2.0)
    monkeypatch.setattr(attest, "RELIST_INTERVAL", 0.5)


def one_call(seen: list[Any]):
    """A trial runner that makes one chat call, keeps the gate's state and the call's answer or
    refusal, and posts a ``failed`` claim."""

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        try:
            answer: Any = await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        except gate_module.GateRefused as exc:
            answer = exc
        seen.append((gate.state, answer, set(gate.e2ee.cooling)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    return runner


def cause_class(state: gate_module.GateState) -> str | None:
    """How the batch rules (the API's ``batch_rules``, byte for byte) class a trial without a
    verdict whose message is this latch's."""
    trial = {
        "id": "t",
        "attempt": 1,
        "state": "finished",
        "result": {
            "class": "failed",
            "reward_micros": None,
            "verdict": None,
            "detail": [
                {
                    "source": "runner",
                    "code": "model_provider_error",
                    "message": claim_message(state),
                }
            ],
        },
        "sandboxes": [],
    }
    return br.not_scored_cause(trial)


def reservation_kept(state: gate_module.GateState, accept: dict) -> None:
    """The attempt's reservation stands: one request and its reserved tokens."""
    assert state.trial_requests == accept["reserved"]["requests"] == 1
    assert state.trial_tokens == accept["reserved"]["tokens"]


def relayed(stream: RelayStream, lines: int | None = None) -> bytes:
    return b"".join(stream.lines[:lines])


def once(change):
    """``change`` for the call's first stream only; the later ones as they are."""
    done: list[bool] = []

    def apply(lines):
        if done:
            return lines
        done.append(True)
        return change(lines)

    return apply


def lost_then_completed(td, code: str, sent: bytes):
    """The trial's two wire attempts of its one logical call: the first ``outcome_unknown`` with
    error code ``code`` in the E2EE form, the bytes that came after its head (``sent``) stored as
    its response, its reservation kept; the second completed with a new nonce. Returns both
    accepts."""
    first, second = of(td, "chat")
    lost = outcomes(td)[first["call_id"]]
    assert (lost["status"], lost["error_code"]) == ("outcome_unknown", code)
    assert lost["e2ee"] == gate_module.E2EE_UNOPENED and lost["usage"] is None
    if sent:
        assert (lost["http_status"], lost["response_bytes"]) == (200, len(sent))
        assert body(td, lost["response_sha256"]) == sent
        assert kinds(td)[lost["response_sha256"]] == "model_response"
    else:
        assert lost["response_received"] is False and lost["http_status"] is None
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    assert (second["logical_call_id"], second["wire_attempt"]) == (first["logical_call_id"], 2)
    assert second["e2ee"]["nonce"] != first["e2ee"]["nonce"]
    return first, second


def r7_chat(td, accept: dict) -> recheck.ChatRecheck:
    """R7's re-check of one chat call (``recheck._chat``) over the TD's records and bodies, the
    call's instance taken as passed (its own re-check is ``test_verify_e2ee.py``'s)."""
    records = [r for r in td.records if r.get("observer") == "runner"]
    calls = recheck._Calls(records)
    (record,) = [
        r
        for r in records
        if (r["op"], r["stage"]) == ("model_call", "accept")
        and r["data"]["call_id"] == accept["call_id"]
    ]
    e2ee = accept["e2ee"]
    passed = recheck.InstanceRecheck(
        instance_id=e2ee["instance_id"],
        evidence_call_id=e2ee["evidence_call_id"],
        seq=0,
        e2e_pubkey_sha256=e2ee["e2e_pubkey_sha256"],
        result=recheck.PASS,
    )
    bodies = {digest: data for (_, digest), data in td.sandbox_api.bodies.items()}
    entry = types.SimpleNamespace(id=MODEL, chute_id=CHUTE)
    key = (e2ee["evidence_call_id"], e2ee["instance_id"])
    return recheck._chat(calls, bodies.get, entry, record, {key: passed})


# --------------------------------------------------------------------------- a streamed call


async def test_a_streamed_call_settles_the_assembled_completion_as_a_whole_answer(
    tmp_path, monkeypatch
) -> None:
    """The body asks for the stream and its usage and goes with ``X-E2E-Stream: true``; the
    chunks are opened as they arrive; the assembled ``chat.completion`` is what the call returns,
    what is stored as the ``model_response`` and settled (I8, the usage); the outcome's ``e2ee``
    names the answer as received. J6, J13 and R7 read it as a whole answer's."""
    chutes = make_chutes()
    td = await e2ee_td(tmp_path, chutes, calls=2)
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    chats = of(td, "chat")
    assert len(chats) == 2 and len(chutes.invoked) == 2 and len(chutes.streams) == 2
    for invoked in chutes.invoked:
        headers = invoked["headers"]
        assert headers["x-e2e-stream"] == "true" and headers["accept"] == "text/event-stream"
        assert headers["x-e2e-path"] == "/v1/chat/completions"
        assert invoked["body"]["stream"] is True
        assert invoked["body"]["stream_options"] == {"include_usage": True}
    done = outcomes(td)
    for chat, stream in zip(chats, chutes.streams, strict=True):
        sent = json.loads(body(td, chat["request_sha256"]))
        assert sent["stream"] is True and sent["stream_options"] == {"include_usage": True}
        outcome = done[chat["call_id"]]
        assert (outcome["status"], outcome["error_code"]) == ("completed", None)
        assert outcome["http_status"] == 200 and outcome["usage"] == USAGE
        assert outcome["e2ee"] == {
            "aead": "ok",
            "ciphertext_sha256": hashlib.sha256(relayed(stream)).hexdigest(),
            "ciphertext_bytes": len(relayed(stream)),
            "response_model": MODEL,
        }
        reply = body(td, outcome["response_sha256"])
        assert kinds(td)[outcome["response_sha256"]] == "model_response"
        value = json.loads(reply)
        assert value["object"] == "chat.completion" and value["model"] == MODEL
        assert value["choices"][0]["message"] == {"role": "assistant", "content": "ok"}
        assert value["choices"][0]["finish_reason"] == "stop" and value["usage"] == USAGE
        assert outcome["delivered"] is None  # the loopback route delivers the stored bytes
        assert stream.sent == len(stream.lines)  # read to its end
        assert r7_chat(td, chat).result == recheck.PASS
    assert j6(td, chats[0]["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


async def test_a_qa_runs_gates_send_the_encrypted_call_whole() -> None:
    """A QA run's gates (``concurrent``, and its judge's) send the call whole, as the shared
    module's QA rule reads their requests; an agent trial's gate and each ``for_trial`` copy
    stream it."""
    from chutes_sandboxes_runner import records as rec

    def make(concurrent: bool) -> gate_module.ModelGate:
        return gate_module.ModelGate(
            provider="chutes",
            model=MODEL,
            key="k" * 16,
            recorder=rec.Recorder.__new__(rec.Recorder),
            store=None,  # type: ignore[arg-type]
            grant=gate_module.Budget(10, 10_000),
            max_output_tokens=64,
            concurrent=concurrent,
        )

    agent = make(False)
    assert agent.e2ee_stream and agent.for_trial().e2ee_stream
    qa = make(True)
    assert not qa.e2ee_stream and not qa.for_trial().e2ee_stream
    judge = agent.judge_gate(model="judge/model", max_output_tokens=64)
    assert not judge.e2ee_stream


# ------------------------------------------------------------- an answer that ends early


def _drop(name: str):
    def edit(lines: list[bytes]) -> list[bytes]:
        if name == "done":
            return [line for line in lines if line != b"data: [DONE]\n"]
        if name == "finish":
            return [line for line in lines if b'"finish_reason": "stop"' not in line]
        kept = []
        for line in lines:  # "usage": no usage on any event
            if line.startswith(b"data: {"):
                value = json.loads(line[len(b"data: ") :])
                if not value["choices"]:
                    continue
                value.pop("usage")
                line = b"data: " + json.dumps(value).encode() + b"\n"
            kept.append(line)
        return kept

    return edit


async def test_a_stream_that_ends_cleanly_without_its_sealed_end_goes_to_another_instance(
    tmp_path, monkeypatch
) -> None:
    """The answer ends cleanly (the connection closed in order) without its sealed
    ``[DONE]``, though its content, finish and usage all came: the instance ended its answer
    early. ``outcome_unknown`` ``stream_incomplete`` in the E2EE form, the bytes that came stored
    as its response, its reservation kept; the instance cools down and the call goes at once to
    the other instance, where it completes. Nothing latches; J6 and J13 pass."""
    chutes = make_chutes(2, stream_edit=once(_drop("done")))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and answer["object"] == "chat.completion"
    first, second = lost_then_completed(td, "stream_incomplete", relayed(chutes.streams[0]))
    assert second["e2ee"]["instance_id"] != first["e2ee"]["instance_id"]
    assert cooling == {first["e2ee"]["instance_id"]}
    assert not state.latched
    assert state.trial_tokens == first["reserved"]["tokens"] + USAGE["total_tokens"]
    assert j6(td, first["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


@pytest.mark.parametrize(
    "dropped, fault",
    [
        ("usage", "the stream carried no usage"),
        ("finish", "a choice of the stream ended without a finish_reason"),
    ],
)
async def test_a_sealed_stream_without_its_usage_or_finish_is_a_failed_attempt(
    tmp_path, monkeypatch, dropped, fault
) -> None:
    """``[DONE]`` came but the last decrypted event carries no usage (a plaintext usage line is
    never read for it), or a choice has no ``finish_reason``: the call was processed. ``failed``
    ``upstream_unusable``, the assembled answer stored, the reservation kept, never sent again; the
    trial latches "upstream 200: <fault>", which the batch rules class ``provider_error``."""
    chutes = make_chutes(2, stream_edit=_drop(dropped))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_unusable")
    assert outcome["usage"] is None and outcome["e2ee"]["aead"] == "ok"
    assert outcome["e2ee"]["response_model"] == MODEL
    stored = json.loads(body(td, outcome["response_sha256"]))
    assert stored["object"] == "chat.completion"
    if dropped == "usage":
        assert stored["usage"] is None
    cause = f"upstream 200: {fault}"
    assert str(answer) == cause
    assert state.latch_cause == state.provider_cause == state.named_cause == cause
    assert state.latch_note is None and state.provider_latched
    assert cause_class(state) == "provider_error"
    assert cooling == set()
    reservation_kept(state, chat)
    assert j6(td, chat["trial_id"]) == ("pass", None)


# ---------------------------------------------------------------- a chunk that does not open


def _tamper(index: int):
    def relay(lines: list[bytes]) -> list[bytes]:
        event = json.loads(lines[index][len(b"data: ") :])
        sealed = bytearray(base64.b64decode(event["e2e"]))
        sealed[-1] ^= 1
        changed = {"e2e": base64.b64encode(bytes(sealed)).decode()}
        line = b"data: " + json.dumps(changed).encode() + b"\n\n"
        return [*lines[:index], line, *lines[index + 1 :]]

    return relay


async def test_a_chunk_that_does_not_open_is_an_attestation_failure_and_keeps_its_reservation(
    tmp_path, monkeypatch
) -> None:
    """A chunk does not authenticate under the stream key. As a whole answer that does
    not open: ``failed`` ``aead_failed``, the outcome's ciphertext and stored response that chunk's
    sealed bytes, the trial latched ``model_attestation_failed`` ("the reply does not decrypt
    (aead_failed)"), never sent again; the reservation kept. The batch rules class it
    ``attestation_failed``. J6 and J13 pass (a failed call to a passed instance)."""
    chutes = make_chutes(2, stream_relay=_tamper(4))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "aead_failed")
    assert outcome["e2ee"]["aead"] == "failed" and outcome["e2ee"]["response_model"] is None
    chunk = base64.b64decode(json.loads(chutes.streams[0].lines[4][len(b"data: ") :])["e2e"])
    assert outcome["response_sha256"] == outcome["e2ee"]["ciphertext_sha256"]
    assert outcome["response_sha256"] == hashlib.sha256(chunk).hexdigest()
    assert body(td, outcome["response_sha256"]) == chunk
    assert kinds(td)[outcome["response_sha256"]] == "model_response"
    assert state.latch_note == "model_attestation_failed"
    assert state.latch_cause == "the reply does not decrypt (aead_failed)"
    assert str(answer) == "the reply does not decrypt"
    assert cause_class(state) == "attestation_failed"
    assert cooling == set()
    reservation_kept(state, chat)
    assert chutes.streams[0].sent < len(chutes.streams[0].lines)  # the read stopped there
    assert j6(td, chat["trial_id"]) == ("pass", None)
    assert j13(td, monkeypatch)["run"] == "pass"


# ------------------------------------------------------- an error status before any chunk

PER_USER = {"detail": "Too many requests for this user, try again later"}


@pytest.mark.parametrize(
    "answer, code, kept",
    [
        (httpx.Response(429, json=PER_USER), "upstream_429_api_user_json", False),
        (httpx.Response(503, json={"detail": "busy"}), "upstream_503", False),
        (httpx.Response(504, content=b"<html>504</html>"), "upstream_504", True),
        (
            httpx.Response(500, json={"detail": "Instance returned status 500"}),
            "upstream_500",
            True,
        ),
    ],
)
async def test_an_error_status_before_any_chunk_is_handled_as_on_the_whole_path(
    tmp_path, answer, code, kept
) -> None:
    """The route answers a status other than 200 before the stream begins. It is read
    whole and handled exactly as a whole answer's: a 429 or 503 settles to 0 tokens and is resent
    after its wait, a 504 keeps its reservation and is resent, an instance's 500 is an instance
    failure (the instance cools down, the call goes at once to the other instance). The resend is
    streamed and completes."""
    chutes = make_chutes(2)
    chutes.invoke_answers.append(answer)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, reply, cooling),) = seen
    assert isinstance(reply, dict) and reply["object"] == "chat.completion"
    first, second = of(td, "chat")
    done = outcomes(td)
    assert (done[first["call_id"]]["status"], done[first["call_id"]]["error_code"]) == (
        "failed",
        code,
    )
    assert done[first["call_id"]]["e2ee"] == gate_module.E2EE_UNOPENED
    assert done[second["call_id"]]["status"] == "completed"
    assert second["logical_call_id"] == first["logical_call_id"]
    assert second["wire_attempt"] == 2 and not state.latched
    tokens = USAGE["total_tokens"] + (first["reserved"]["tokens"] if kept else 0)
    assert state.trial_tokens == tokens
    if code == "upstream_500":
        assert cooling == {first["e2ee"]["instance_id"]}
        assert second["e2ee"]["instance_id"] != first["e2ee"]["instance_id"]
    assert len(chutes.streams) == 1


# ------------------------------------------------------------ a connection cut mid-stream


@pytest.mark.parametrize("reset", [False, True])
async def test_a_connection_cut_mid_stream_is_sent_again_without_a_cool_down(
    tmp_path, monkeypatch, reset
) -> None:
    """The connection breaks (closed or reset) after some chunks. Nothing says the
    instance failed: ``outcome_unknown`` ``reply_cut_<class>`` in the E2EE form, the bytes that
    came stored as its response, its reservation kept, no cool-down; the call is sent again after
    the backoff and completes. Nothing latches; J6 and J13 pass."""
    chutes = make_chutes(
        2, stream_relay=once(lambda lines: RelayStream(lines, cut_after=5, reset=reset))
    )
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    code = "reply_cut_read_error" if reset else "reply_cut_remote_protocol_error"
    first, _second = lost_then_completed(td, code, relayed(chutes.streams[0], 5))
    assert cooling == set()
    assert state.trial_tokens == first["reserved"]["tokens"] + USAGE["total_tokens"]
    assert j6(td, first["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


@pytest.mark.parametrize(
    "relay, code",
    [
        (lambda lines: [lines[1], *lines], "chunk_before_init"),
        (lambda lines: [*lines[:3], lines[2], *lines[3:]], "chunk_repeated"),
        (lambda lines: [lines[0], lines[0], *lines[1:]], "stream_init_repeated"),
        (lambda lines: [lines[0], b'data: {"e2e":"not*base64"}\n\n', *lines[1:]], "chunk_refused"),
    ],
)
async def test_framing_only_a_relay_could_make_is_an_attestation_failure(
    tmp_path, monkeypatch, relay, code
) -> None:
    """Framing no authenticated chunk explains (a chunk before the stream's start, a repeated
    chunk, a second start, a chunk that is not base64) goes the way a whole blob that does not
    open goes: ``failed`` ``aead_failed``, the bytes that came stored and named as the outcome's
    ciphertext, the trial latched ``model_attestation_failed`` ("the reply does not decrypt
    (<code>)"), classed ``attestation_failed``; the reservation kept. J6 and J13 pass."""
    chutes = make_chutes(2, stream_relay=relay)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, _answer, cooling),) = seen
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "aead_failed")
    assert outcome["e2ee"]["aead"] == "failed"
    assert outcome["response_sha256"] == outcome["e2ee"]["ciphertext_sha256"]
    assert kinds(td)[outcome["response_sha256"]] == "model_response"
    assert state.latch_note == "model_attestation_failed"
    assert state.latch_cause == f"the reply does not decrypt ({code})"
    assert cause_class(state) == "attestation_failed" and cooling == set()
    reservation_kept(state, chat)
    assert j6(td, chat["trial_id"]) == ("pass", None)
    assert j13(td, monkeypatch)["run"] == "pass"


async def test_a_usage_count_that_falls_is_an_attestation_failure(tmp_path) -> None:
    """Two events of the one choice whose usage counts fall (the stream's events reordered): as
    framing a relay made, ``aead_failed`` and ``model_attestation_failed`` ("the reply does not
    decrypt (usage_decreased)")."""

    def reorder(lines: list[bytes]) -> list[bytes]:
        events = [i for i, line in enumerate(lines) if b'"completion_tokens": ' in line]
        out = list(lines)
        first, last = events[1], events[-2]  # the content event (1 token), the finish (all)
        out[first] = lines[last].replace(b'"finish_reason": "stop"', b'"finish_reason": null')
        out[last] = lines[first].replace(b'"completion_tokens": 1', b'"completion_tokens": 0')
        return out

    chutes = make_chutes(1, reply_content="a longer answer", stream_edit=reorder)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, _answer, _cooling),) = seen
    assert state.latch_note == "model_attestation_failed"
    assert state.latch_cause == "the reply does not decrypt (usage_decreased)"


async def test_authenticated_content_not_in_the_streams_form_is_resent_once_then_latches(
    tmp_path,
) -> None:
    """A decrypted event that is not JSON (the instance's own output, not tampering): a malformed
    reply, ``outcome_unknown`` ``malformed_reply_stream_malformed``, sent again once without a
    cool-down; the repeat latches "malformed reply (StreamMalformed)", classed
    ``provider_error``. Both attempts keep their reservations."""
    chutes = make_chutes(2, stream_edit=lambda lines: [*lines[:2], b"data: {nope\n", *lines[2:]])
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    first, second = of(td, "chat")
    for chat in (first, second):
        outcome = outcomes(td)[chat["call_id"]]
        assert (outcome["status"], outcome["error_code"]) == (
            "outcome_unknown",
            "malformed_reply_stream_malformed",
        )
    assert second["wire_attempt"] == 2 and len(chutes.streams) == 2
    cause = "malformed reply (StreamMalformed)"
    assert str(answer) == f"upstream: {cause}"
    assert state.latch_cause == state.named_cause == cause
    assert cause_class(state) == "provider_error" and cooling == set()
    assert state.trial_tokens == first["reserved"]["tokens"] + second["reserved"]["tokens"]


# ------------------------------------------------------------ the model server's error event


ERROR = {"object": "error", "message": "engine fault", "type": "InternalServerError"}
ERROR_400 = {"error": {"message": "bad request", "type": "BadRequestError", "code": 400}}


def _error_event(error: dict[str, Any]):
    """The model server's error event mid-stream, then its sealed end (as vLLM writes them)."""

    def edit(lines: list[bytes]) -> list[bytes]:
        event = b"data: " + json.dumps(error).encode() + b"\n"
        return [*lines[:4], event, b"\n", b"data: [DONE]\n", b"\n"]

    return edit


async def test_an_error_event_without_its_sealed_end_is_an_incomplete_stream(tmp_path) -> None:
    """An error event and then no ``[DONE]``: the stream is incomplete, as any other without its
    end (``stream_incomplete``, the instance cooled down, the call sent to the other one)."""
    error = b"data: " + json.dumps(ERROR).encode() + b"\n"
    chutes = make_chutes(2, stream_edit=once(lambda lines: [*lines[:4], error, b"\n"]))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    first, _second = lost_then_completed(td, "stream_incomplete", relayed(chutes.streams[0]))
    assert cooling == {first["e2ee"]["instance_id"]}


ERROR_500 = {"error": {"message": "engine fault", "type": "InternalServerError", "code": 500}}


@pytest.mark.parametrize("error", [ERROR, ERROR_500], ids=["no_code", "error_500"])
async def test_an_error_event_with_a_5xx_code_or_none_is_sent_to_another_instance(
    tmp_path, monkeypatch, error
) -> None:
    """The model server's error event (sealed), then ``[DONE]``, naming no code (an older
    ``object: error``) or a 5xx one (vLLM 0.35's ``{"error": {..., "code": 500}}``): the
    instance's own failure. ``failed`` ``upstream_stream_error`` with ``http_status`` 200, the
    event stored as the response, the reservation kept; the instance cools down and the call goes
    at once to the other instance, where it completes. The shared rules take the failed 200 and
    the next attempt (J6, J13)."""
    chutes = make_chutes(2, stream_edit=once(_error_event(error)))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    first, second = of(td, "chat")
    outcome = outcomes(td)[first["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_stream_error")
    assert outcome["http_status"] == 200 and outcome["e2ee"]["aead"] == "ok"
    assert json.loads(body(td, outcome["response_sha256"])) == error
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    assert second["e2ee"]["instance_id"] != first["e2ee"]["instance_id"]
    assert cooling == {first["e2ee"]["instance_id"]}
    assert state.trial_tokens == first["reserved"]["tokens"] + USAGE["total_tokens"]
    assert j6(td, first["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_an_error_event_with_a_5xx_code_on_every_attempt_latches_by_name(
    tmp_path, monkeypatch
) -> None:
    """Every stream carries the error event: the call goes to the other instance, then (both
    failed it) to them again after each backoff, until its charged failures are used up
    (``MAX_CHARGED_FAILURES``, 6 here); the trial latches "upstream 200: the stream carried an
    error"."""
    monkeypatch.setattr(gate_module, "MAX_CHARGED_FAILURES", 6)
    chutes = make_chutes(2, stream_edit=_error_event(ERROR_500))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    cause = "upstream 200: the stream carried an error"
    assert isinstance(answer, gate_module.GateRefused)
    assert state.latch_cause == state.named_cause == cause
    assert cause_class(state) == "provider_error"
    chats = of(td, "chat")
    assert len(chats) == 6 + 1
    assert {c["e2ee"]["instance_id"] for c in chats} == set(cooling) and len(cooling) == 2


@pytest.mark.parametrize("error", [ERROR_400], ids=["error_400"])
async def test_an_error_event_with_a_4xx_code_latches_and_is_never_resent(tmp_path, error) -> None:
    """The model server's error event with a 4xx code (its refusal of the request), then
    ``[DONE]``: ``failed`` ``upstream_stream_error``, the event stored as the response, the
    reservation kept, never sent again and no cool-down; the trial latches "upstream 200: the
    stream carried an error", classed ``provider_error`` (the upstream 400's record form names
    an answer whose status was 400; this one came under a 200)."""
    chutes = make_chutes(2, stream_edit=_error_event(error))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    cause = "upstream 200: the stream carried an error"
    assert isinstance(answer, gate_module.GateRefused) and str(answer) == cause
    (chat,) = of(td, "chat")  # never sent again
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_stream_error")
    assert outcome["http_status"] == 200 and outcome["e2ee"]["aead"] == "ok"
    assert json.loads(body(td, outcome["response_sha256"])) == error
    assert state.latch_cause == state.provider_cause == state.named_cause == cause
    assert state.latch_note is None and state.provider_latched
    assert cause_class(state) == "provider_error"
    assert cooling == set()
    reservation_kept(state, chat)


async def test_an_error_event_leaves_no_resend_for_the_agent_timeout_rule(tmp_path) -> None:
    """A 4xx error-event attempt, then an agent-timeout cut (the egress advance after the agent
    phase): there is no resend of the attempt, so neither the shared module's rule 3a
    (``agent_timeout_cut``) nor the API's (``batch_rules.agent_timeout_cut``) upgrades the trial,
    ``instance_failure_resends`` finds none, and the trial keeps its latch's class,
    ``provider_error``."""
    from chutes_sandboxes_runner import sandbox_session as ss

    chutes = make_chutes(2, stream_edit=_error_event(ERROR_400))
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, _answer, _cooling),) = seen
    (chat,) = of(td, "chat")
    agent, runner_sid = (
        "5d0e1c2b-3a49-4f58-8d6e-7f8091a2b3c4",
        "6e1f2d3c-4b5a-4069-9e7f-8091a2b3c4d5",
    )
    records = [dict(r) for r in td.records]
    records.append(
        {
            "observer": "runner",
            "op": "sandbox_call",
            "stage": "accept",
            "seq": max(r["seq"] for r in records) + 1,
            "data": {
                "trial_id": chat["trial_id"],
                "op": "egress_advance",
                "sandbox_id": agent,
                "params": {"from": "agent", "to": "grading"},
            },
        }
    )
    assert ss.agent_timeout_cut(records, chat["trial_id"], agent, runner_sid) is None
    assert br.agent_timeout_cut(records, chat["trial_id"], agent) is None
    assert br.instance_failure_resends(records, chat["trial_id"]) == []
    assert br.instance_failure_resends(records, chat["trial_id"], not_sent=True) == []
    assert cause_class(state) == "provider_error"


# --------------------------------------------------------------------------------- the bound


async def test_an_assembled_answer_over_the_body_bound_is_withheld(tmp_path, monkeypatch) -> None:
    """The gate reads a streamed answer under ``MAX_BODY_BYTES`` (shown here at 2 KiB; the
    stream's bounds all derive from it): an answer past them is withheld, as a whole answer over
    the bound is (``failed``, ``body_too_large``, the answer so far not stored, the trial latched
    ``body_too_large``), and its read stops there."""
    bounds: list[tuple[int, int]] = []
    real = e2ee_stream.StreamReader

    def reader(open_stream, *, max_bytes, max_decrypted, **kw):
        bounds.append((max_bytes, max_decrypted))
        return real(open_stream, max_bytes=2048, max_decrypted=2048, **kw)

    monkeypatch.setattr(e2ee_stream, "StreamReader", reader)
    chutes = make_chutes(1, reply_content="w" * 4096)
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    # The answer's bound, and the decrypted bytes' scaled from the attempt's max_tokens (64).
    floor = gate_module.MAX_BODY_BYTES
    assert bounds == [(floor, e2ee_stream.decrypted_bound(64, floor))]
    ((state, answer, _cooling),) = seen
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "body_too_large")
    assert outcome["withheld"] == "body_too_large" and outcome["response_bytes"] > 0
    assert outcome["response_sha256"] not in kinds(td)
    assert outcome["e2ee"] == gate_module.E2EE_UNOPENED
    assert str(answer) == "response withheld: body_too_large"
    assert state.latch_cause == "body_too_large"
    assert chutes.streams[0].sent < len(chutes.streams[0].lines)


# ------------------------------------------------------------------ the deadline and the cut


async def test_the_calls_deadline_bounds_the_whole_stream_never_one_chunk(
    tmp_path, monkeypatch
) -> None:
    """Scaled (the 540 s deadline as 2 s): a stream whose chunks come 0.05 s apart completes; one
    whose chunks come 0.3 s apart, each gap far inside the deadline, is still going when the
    deadline passes. That is no reply by the call's deadline, an instance failure: the instance
    cools down, the attempt is ``outcome_unknown``, its reservation kept, never sent again."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 2.0)
    fast = make_chutes(1, stream_relay=lambda lines: RelayStream(lines, delay=0.05))
    (tmp_path / "fast").mkdir()
    (tmp_path / "slow").mkdir()
    seen: list[Any] = []
    td = await e2ee_td(tmp_path / "fast", fast, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, reply, _cooling),) = seen
    assert isinstance(reply, dict) and not state.latched
    slow = make_chutes(2, stream_relay=lambda lines: RelayStream(lines, delay=0.3))
    seen.clear()
    td = await e2ee_td(tmp_path / "slow", slow, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, cooling),) = seen
    (chat,) = of(td, "chat")
    _unopened(outcomes(td)[chat["call_id"]])
    cause = "instance failure: no reply by the call's deadline"
    assert str(answer) == f"upstream: {cause}"
    assert state.latch_cause == state.named_cause == cause
    assert cooling == {chat["e2ee"]["instance_id"]}
    assert 0 < slow.streams[0].sent < len(slow.streams[0].lines)
    reservation_kept(state, chat)


@pytest.mark.parametrize("reset", [False, True])
async def test_a_cut_after_the_sealed_end_settles_the_answer(tmp_path, monkeypatch, reset) -> None:
    """The connection is cut (closed or reset) after the sealed ``[DONE]``, before the route's
    close: the answer is decided and settles as complete, as if it had closed cleanly."""
    chutes = make_chutes(
        1, stream_relay=lambda lines: RelayStream(lines, cut_after=len(lines), reset=reset)
    )
    seen: list[Any] = []
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, reply, _cooling),) = seen
    assert isinstance(reply, dict) and not state.latched
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert outcome["status"] == "completed" and outcome["usage"] == USAGE
    assert state.trial_tokens == USAGE["total_tokens"]
    assert j13(td, monkeypatch)["run"] == "pass"


async def test_a_close_that_comes_after_the_deadline_settles_an_ended_answer(
    tmp_path, monkeypatch
) -> None:
    """Scaled (the deadline as 2 s, sooner than the 30 s the close is waited for after the sealed
    end): every line, the sealed ``[DONE]`` included, comes at once; the route then holds the
    connection open past the deadline. The read waits for the close until the deadline, the
    nearer bound, and the answer, decided, settles as complete."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 2.0)
    chutes = make_chutes(1, stream_relay=lambda lines: RelayStream(lines, stall=3600.0))
    seen: list[Any] = []
    loop = asyncio.get_running_loop()
    began = loop.time()
    td = await e2ee_td(tmp_path, chutes, runner=one_call(seen))
    await asyncio.wait_for(td.start(), 60)
    ((state, reply, cooling),) = seen
    assert isinstance(reply, dict) and not state.latched and cooling == set()
    (chat,) = of(td, "chat")
    assert outcomes(td)[chat["call_id"]]["status"] == "completed"
    (stream,) = chutes.streams
    assert stream.sent == len(stream.lines) and stream.closed.is_set()
    assert loop.time() - began >= 2.0  # it waited for the close until the deadline


async def test_a_close_that_stalls_after_the_sealed_end_is_waited_for_at_most_30_s(
    tmp_path, monkeypatch
) -> None:
    """Scaled by 100 (30 s as 0.3 s; the deadline 60 s): the route holds the connection open
    after the sealed ``[DONE]`` for 3.1 s (31 s unscaled). The read waits for the close
    ``STREAM_CLOSE_AFTER_DONE`` after the end and then settles the answer as complete, far
    before the deadline."""
    assert gate_module.STREAM_CLOSE_AFTER_DONE == 30.0
    monkeypatch.setattr(gate_module, "STREAM_CLOSE_AFTER_DONE", 0.3)
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 60.0)
    chutes = make_chutes(1, stream_relay=lambda lines: RelayStream(lines, stall=3.1))
    seen: list[Any] = []
    timed: list[float] = []

    async def runner(ctx):
        loop = asyncio.get_running_loop()
        began = loop.time()
        result = await one_call(seen)(ctx)
        timed.append(loop.time() - began)
        return result

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state, reply, _cooling),) = seen
    assert isinstance(reply, dict) and not state.latched
    (chat,) = of(td, "chat")
    assert outcomes(td)[chat["call_id"]]["status"] == "completed"
    (stream,) = chutes.streams
    assert stream.sent == len(stream.lines) and stream.closed.is_set()
    ((took),) = timed
    assert 0.3 <= took < 2.0  # about the 0.3 s after the end, not the 3.1 s stall


async def test_the_agent_timeout_cuts_a_stream_in_flight_and_stops_its_read(tmp_path) -> None:
    """The trial's agent phase ends while a streamed call is being read: the read stops (the
    route's disconnect check then aborts the instance's call), the attempt is ``outcome_unknown``
    in the E2EE form with its reservation kept, and the trial latches as for any call cut in
    flight."""
    chutes = make_chutes(1, stream_relay=lambda lines: RelayStream(lines, delay=0.2))
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "one"}]))
        for _ in range(500):
            if chutes.streams and chutes.streams[0].sent >= 3:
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
    ((state),) = seen
    (chat,) = of(td, "chat")
    _unopened(outcomes(td)[chat["call_id"]])
    assert state.latch_cause == "the trial ended before the call's outcome"
    assert claim_message(state) == "the model gate latched"
    (stream,) = chutes.streams
    assert stream.closed.is_set() and 3 <= stream.sent < len(stream.lines)
    reservation_kept(state, chat)
    assert j6(td, chat["trial_id"]) == ("pass", None)
    assert all(a["purpose"] != "chat" or a["call_id"] == chat["call_id"] for a in accepts(td))
