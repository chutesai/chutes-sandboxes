"""Card mode (a trial whose gate ``trial_mode`` set from the run spec's ``limits``): the trial's
gate takes the spec's call deadline (1,800 s) as its logical-call deadline; the relay keeps that
trial's connections open past it (the deadline plus ``IDLE_MARGIN_SECONDS``); Claude Code's
``API_TIMEOUT_MS`` and Codex's ``stream_idle_timeout_ms`` sit above it; and the relay answers the
trial's calls as vLLM 0.35 serving the run's window would (``relay.card_decision``): a reply whose
prompt and completion fit the window is delivered; one past it is not, and the same request goes
through the gate once more with ``max_tokens`` window - prompt, whose reply is delivered (both
calls recorded as they are); a prompt over or filling the window gets vLLM 0.35's 400, recorded as
a delivered call (no latch, no failed call), and Claude Code's repeat of a stream's request
without streaming gets it at once. Every other trial keeps today's deadline, idle wait, timeouts
and replies."""

from __future__ import annotations

import base64
import hashlib
import json
import shlex
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import agents, installed_cli
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss

from tests.fakes import runner_td as fakes
from tests.fakes.runner_td import gate_run, records_of
from tests.unit.test_gate_retry import NGINX_429
from tests.unit.test_relay import TOKEN, V5_RUNNER, FakeGate, collect, events, post
from tests.unit.test_relay_listener import _closed, _listen, _request, _response
from tests.unit.test_relay_reasoning import BILLING, FIRST_TURN, MODEL, cc_request, completion

pytestmark = pytest.mark.anyio
WINDOW = 131_072
CAP = 32_768
# A later request of the trial (not the refused one again).
NEXT = [FIRST_TURN, {"role": "assistant", "content": "x"}, {"role": "user", "content": "y"}]
OVER = (
    f"This model's maximum context length is {WINDOW} tokens. However, your prompt contains at "
    f"least {WINDOW + 1} input tokens, which exceeds this limit even without any output tokens. "
    f"Please reduce the length of the input prompt. (parameter=input_tokens, value={WINDOW + 1})"
)
FILLED = "max_tokens must be at least 1, got 0. (parameter=max_tokens, value=0)"


def answer(text: str, prompt: int, completion_tokens: int = 40) -> dict[str, Any]:
    """A completion whose usage reports ``prompt`` and ``completion_tokens``."""
    data = completion(text, prompt=prompt)
    data["usage"] = {
        "prompt_tokens": prompt,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt + completion_tokens,
    }
    return data


class CardGate(FakeGate):
    """A card-mode trial's gate as the relay reads it (``card_mode``, the run's window, the call
    deadline), answering each call with the next reply in turn (the last one again after)."""

    def __init__(self, *replies: dict[str, Any], window: int | None = WINDOW, card: bool = True):
        super().__init__(replies[0])
        self.replies = list(replies)
        self.card_mode = card
        self.context_window = window
        self.call_deadline = 1800.0

    async def complete(self, body, *, reply_check=None, logical_call_id=None, via=None):
        self.reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        return await super().complete(
            body, reply_check=reply_check, logical_call_id=logical_call_id, via=via
        )


def relay_for(gate: FakeGate, **options: Any) -> rl.Relay:
    relay = rl.Relay(model=MODEL, keepalive_seconds=0.01, **options)
    relay.open_trial("trial-1", TOKEN, gate)
    return relay


def outcomes(relay: rl.Relay) -> list[dict[str, Any]]:
    return [r["data"] for r in relay.log.records if r["stage"] == "outcome"]


# ------------------------------------------------------------------ vLLM 0.35's rule


def test_the_decision_is_vllm_035s_clamp_and_its_two_refusals() -> None:
    assert rl.card_decision(WINDOW - 100, 100, WINDOW) is None  # within: as served
    assert rl.card_decision(WINDOW - 100, 101, WINDOW) == 100  # past: clamped to the rest
    assert rl.card_decision(1, WINDOW, WINDOW) == WINDOW - 1
    for prompt, message in ((WINDOW, FILLED), (WINDOW + 5, OVER), (WINDOW + 1, OVER)):
        for completion_tokens in (0, 1, CAP):
            refusal = rl.card_decision(prompt, completion_tokens, WINDOW)
            assert isinstance(refusal, rl.RelayError)
            assert (refusal.status, refusal.kind, refusal.message) == (
                400,
                "invalid_request_error",
                message,
            )


async def test_a_reply_within_the_window_is_delivered_as_it_is() -> None:
    gate = CardGate(answer("fits", WINDOW - CAP, CAP))
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", cc_request([FIRST_TURN], stream=False))
    assert response.status == 200 and json.loads(response.body)["content"][-1]["text"] == "fits"
    assert len(gate.bodies) == 1
    (outcome,) = outcomes(relay)
    assert outcome["logical_call_id"] == gate.logical[0]


async def test_a_reply_past_the_window_is_sent_again_with_the_clamped_max_tokens() -> None:
    """Prompt plus completion past the window: that reply is not delivered; the same request
    goes once more, a logical call of its own, with ``max_tokens`` window - prompt, and its reply
    is the agent's even when it runs past again (one re-send only). The ``relay_call`` outcome
    names the second call."""
    prompt = WINDOW - 1000
    gate = CardGate(
        answer("too long", prompt, 1500),
        answer("clamped", prompt, 1500),
        answer("later", 900),
    )
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", cc_request([FIRST_TURN], stream=False))
    assert response.status == 200
    reply = json.loads(response.body)
    assert reply["content"][-1]["text"] == "clamped" and b"too long" not in response.body
    assert reply["id"] == f"msg_{gate.logical[0]}"  # the relay call's own id
    first, second = gate.bodies
    assert second == {**first, "max_tokens": 1000} and first["max_tokens"] == CAP
    assert gate.logical[0] != gate.logical[1] and gate.via == ["relay", "relay"]
    (outcome,) = outcomes(relay)
    assert (outcome["status"], outcome["http_status"]) == ("delivered", 200)
    assert outcome["logical_call_id"] == gate.logical[1]
    later = await post(relay, "/v1/messages", cc_request(NEXT, stream=False))
    assert later.status == 200 and len(gate.bodies) == 3


async def test_a_streamed_reply_past_the_window_streams_the_clamped_reply() -> None:
    """The stream's head and pings go out while both calls run; the rest is the second call's
    reply, under the one ``message_start``."""
    prompt = WINDOW - 10
    gate = CardGate(answer("too long", prompt, 50), answer("clamped", prompt, 10))
    gate.delay = 0.03
    relay = relay_for(gate)
    data = await collect(await post(relay, "/v1/messages?beta=true", cc_request([FIRST_TURN])))
    names = [name for name, _ in events(data)]
    assert names.count("message_start") == 1 and names[-1] == "message_stop"
    texts = [
        p["delta"]["text"]
        for n, p in events(data)
        if n == "content_block_delta" and p["delta"]["type"] == "text_delta"
    ]
    assert texts == ["clamped"] and gate.bodies[1]["max_tokens"] == 10
    (outcome,) = outcomes(relay)
    assert outcome["logical_call_id"] == gate.logical[1]
    assert outcome["model_delivered_sha256"] == hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize(("prompt", "message"), [(WINDOW + 5, OVER), (WINDOW, FILLED)])
async def test_a_prompt_over_or_filling_the_window_gets_vllm_035s_400(prompt, message) -> None:
    gate = CardGate(answer("x", prompt, 7))
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages?beta=true", cc_request([FIRST_TURN], stream=False))
    assert response.status == 400
    assert json.loads(response.body) == {
        "type": "error",
        "error": {"type": "invalid_request_error", "message": message},
    }
    assert len(gate.bodies) == 1  # no re-send
    (outcome,) = outcomes(relay)
    assert (outcome["status"], outcome["http_status"], outcome["error_type"]) == (
        "delivered",
        400,
        None,
    )
    assert outcome["model_delivered_sha256"] == hashlib.sha256(response.body).hexdigest()
    assert not gate.state.latched
    gate.replies = [answer("short", 1000)]
    again = await post(relay, "/v1/messages", cc_request(NEXT, stream=False))
    assert again.status == 200


async def test_the_streams_refusal_and_its_repeat_without_streaming() -> None:
    """A stream's refusal is its ``error`` event (the head went out at once). Claude Code then
    sends the same request without streaming (seen with the pinned 2.1.126 build, offline), its
    billing-header block carrying another per-request value, which the translation leaves out:
    the same chat body, so the same 400 at once, no gate call (a ``refused`` relay call).
    Another request goes to the gate as usual; a trial not in card mode keeps no refusal."""
    gate = CardGate(answer("x", WINDOW + 5))
    relay = relay_for(gate)
    data = await collect(await post(relay, "/v1/messages?beta=true", cc_request([FIRST_TURN])))
    parsed = events(data)
    assert parsed[0][0] == "message_start" and parsed[-1][0] == "error"
    assert parsed[-1][1]["error"] == {"type": "invalid_request_error", "message": OVER}
    assert "content_block_start" not in [name for name, _ in parsed]
    repeated = cc_request([FIRST_TURN], stream=False)
    repeated["system"] = [{"type": "text", "text": BILLING.replace("e7a54", "ac0cd")}] + list(
        repeated["system"][1:]
    )
    again = await post(relay, "/v1/messages?beta=true", repeated)
    assert again.status == 400 and len(gate.bodies) == 1
    assert json.loads(again.body)["error"]["message"] == OVER
    assert [(o["status"], o["http_status"], o["error_type"]) for o in outcomes(relay)] == [
        ("delivered", 400, None),
        ("refused", 400, "invalid_request_error"),
    ]
    gate.replies = [answer("fine", 1000)]
    answered = await post(relay, "/v1/messages", cc_request(NEXT, stream=False))
    assert answered.status == 200 and len(gate.bodies) == 2
    plain = FakeGate(answer("x", WINDOW + 1))
    plain_relay = relay_for(plain)
    for _ in range(2):
        response = await post(plain_relay, "/v1/messages", cc_request([FIRST_TURN], stream=False))
        assert response.status == 200
    assert len(plain.bodies) == 2


def test_the_repeat_key_is_the_chat_bodys() -> None:
    chat, _ = rl.messages_to_chat(cc_request([FIRST_TURN]), MODEL)
    repeated = cc_request([FIRST_TURN], stream=False)
    repeated["system"][0] = {"type": "text", "text": BILLING.replace("e7a54", "ac0cd")}
    again, _ = rl.messages_to_chat(repeated, MODEL)
    assert rl.repeat_key(chat) == rl.repeat_key(again)
    other, _ = rl.messages_to_chat(cc_request(NEXT), MODEL)
    assert rl.repeat_key(chat) != rl.repeat_key(other)


async def test_a_repeat_with_another_max_tokens_is_the_same_refusal() -> None:
    """The refusal stands on the prompt alone, so the cache leaves the sampling fields out: a
    repeat of the refused request with another ``max_tokens`` (or temperature) is answered at
    once, no second over-window model call."""
    gate = CardGate(answer("x", WINDOW + 5))
    relay = relay_for(gate)
    data = await collect(await post(relay, "/v1/messages", cc_request([FIRST_TURN])))
    assert events(data)[-1][0] == "error" and len(gate.bodies) == 1
    other = cc_request([FIRST_TURN], stream=False, max_tokens=CAP - 768, temperature=0.2)
    again = await post(relay, "/v1/messages", other)
    assert again.status == 400 and len(gate.bodies) == 1
    assert json.loads(again.body)["error"]["message"] == OVER
    chat, _ = rl.messages_to_chat(cc_request([FIRST_TURN]), MODEL)
    assert rl.repeat_key(chat) == rl.repeat_key({**chat, "max_tokens": 1, "top_p": 0.5})
    assert rl.repeat_key(chat) != rl.repeat_key({**chat, "tools": []})


async def test_no_re_send_once_the_agent_left_the_stream() -> None:
    """The agent closes the stream while the first call runs; that reply runs past the window,
    and nothing is sent again (the request ends as a stream the agent left: ``client_closed``)."""
    gate = CardGate(answer("too long", WINDOW - 10, 50), answer("clamped", WINDOW - 10, 10))
    gate.delay = 0.1
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages?beta=true", cc_request([FIRST_TURN]))
    assert response.stream is not None
    head = await response.stream.__anext__()
    assert head.startswith(b"event: message_start")
    await response.stream.aclose()  # the agent went away
    assert await relay.drain("trial-1", 5.0)
    assert len(gate.bodies) == 1
    (outcome,) = outcomes(relay)
    assert (outcome["status"], outcome["error_type"]) == ("failed", rl.CLIENT_CLOSED)
    assert outcome["logical_call_id"] == gate.logical[0]


def test_a_non_streamed_card_request_fits_the_clis_timeouts() -> None:
    """A non-streamed request gets nothing until its reply, so the CLI's timeout must cover a
    call past the window and its re-send, each up to the call deadline."""
    for deadline in (1800, 1800.5, 900):
        seconds = agents.timeout_ms(deadline) / 1000
        assert seconds >= 2 * deadline + agents.TIMEOUT_MARGIN_SECONDS


async def test_the_responses_path_refuses_in_its_own_error_shape() -> None:
    relay = relay_for(CardGate(answer("x", WINDOW + 1)))
    response = await post(relay, "/v1/responses", {"input": "x"})
    assert response.status == 400
    assert json.loads(response.body) == {
        "error": {"type": "invalid_request_error", "code": None, "message": OVER}
    }


async def test_other_trials_keep_todays_replies() -> None:
    """No card mode, or card mode without a window: a reply past any window is delivered, one
    gate call."""
    reply = answer("kept", WINDOW + 5, CAP)
    whole = cc_request([FIRST_TURN], stream=False)
    for gate in (FakeGate(reply), CardGate(reply, card=False), CardGate(reply, window=None)):
        response = await post(relay_for(gate), "/v1/messages", whole)
        assert response.status == 200 and json.loads(response.body)["content"][-1]["text"] == "kept"
        assert len(gate.bodies) == 1


async def test_through_the_real_gate_a_429_page_then_the_clamped_re_send() -> None:
    """A card-mode trial's call through the runner's own gate: the gateway's HTML 429 page is
    resent and the call completes past the window; that call's outcome is ``completed`` with
    ``delivered`` null (the relay took it and gave the agent nothing of it); the same request
    then goes as a logical call of its own with ``max_tokens`` window - prompt, and its outcome
    delivers the bytes the agent received, which the ``relay_call`` outcome names. The trial's
    ``model_calls`` counts both calls, none failed; nothing latches."""
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    prompt = WINDOW - 1000
    answers = [
        httpx.Response(429, headers={"content-type": "text/html"}, content=NGINX_429),
        httpx.Response(200, json=answer("too long", prompt, 1500)),
        httpx.Response(200, json=answer("clamped", prompt, 700)),
        httpx.Response(200, json=answer("short", 900)),
    ]
    mock, seen = fakes.provider(lambda request: answers.pop(0))
    # A variant run's runner chain (record v5: the gate's accepts carry ``via: relay``).
    sink = fakes.SyntheticSandboxd({"session": V5_RUNNER})
    recorder = rec.Recorder(sink, record_schema=rec.record_schema(V5_RUNNER))
    await recorder.append(
        rec.run_open(
            run_id="run-1",
            run_spec_sha256=fakes.HEX,
            version="0.0.0",
            commit="c" * 40,
            harness="harbor",
            agent="claude-code",
            provider="openrouter",
            model=MODEL,
            claim_sent_ns=1_000,
            claim_received_ns=2_000,
        )
    )
    run = gate_module.ModelGate(
        provider="openrouter",
        model=MODEL,
        key=fakes.KEY,
        recorder=recorder,
        store=fakes.MemoryStore(),
        grant=gate_module.RUN_BUDGET,
        max_output_tokens=CAP,
        transport=mock,
        sleep=sleep,
    )
    run.context_window = WINDOW  # the run's run_limits.max_input_tokens
    gate = run.for_trial()
    gate.start_trial("trial-1")
    gate.trial_mode(call_deadline=1800, card_mode=True)
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages?beta=true", cc_request([FIRST_TURN], stream=False))
    assert response.status == 200
    assert json.loads(response.body)["content"][-1]["text"] == "clamped"
    assert waits == [2.0]  # the 429's backoff (the jitter held at 0 in tests)
    sent = [json.loads(request.content) for request in seen if request.method == "POST"]
    assert [body["max_tokens"] for body in sent] == [CAP, CAP, 1000]
    accepts = records_of(sink.records, "model_call", "accept")
    results = records_of(sink.records, "model_call", "outcome")
    assert [(o["status"], o["http_status"]) for o in results] == [
        ("failed", 429),
        ("completed", 200),
        ("completed", 200),
    ]
    assert results[1]["delivered"] is None
    assert results[2]["delivered"]["sha256"] == hashlib.sha256(response.body).hexdigest()
    assert accepts[0]["logical_call_id"] == accepts[1]["logical_call_id"]
    assert accepts[2]["logical_call_id"] != accepts[1]["logical_call_id"]
    (relayed,) = outcomes(relay)
    assert relayed["logical_call_id"] == accepts[2]["logical_call_id"]
    assert relayed["model_delivered_sha256"] == results[2]["delivered"]["sha256"]
    counted = gate.model_calls("trial-1")
    assert (counted["calls"], counted["failed_calls"]) == (2, 0)
    assert counted["prompt_tokens"] == 2 * prompt and not gate.state.latched
    again = await post(relay, "/v1/messages", cc_request(NEXT, stream=False))
    assert again.status == 200 and gate.model_calls("trial-1")["calls"] == 3
    for record in sink.records:
        ss.validate_runner_record(record)


# ------------------------------------------------------------------ the call deadline


class VirtualTime:
    """The gate's clock and sleep: time moves only by the gate's waits."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.mark.parametrize(("deadline", "attempts"), [(None, 21), (1800, 63)])
async def test_the_trials_call_deadline_bounds_its_resends(deadline, attempts) -> None:
    """A 429 without Retry-After on every attempt (waits 2, 4, 8, 16, then 30 s): the call is
    resent until the next attempt could not start before the deadline, then latches as today,
    naming the 429. The run's 540 s deadline, or a card-mode trial's own 1,800 s."""
    clock = VirtualTime()
    r = await gate_run(
        lambda request: httpx.Response(
            429, headers={"content-type": "text/html"}, content=NGINX_429
        ),
        model=MODEL,
        monotonic=clock,
        sleep=clock.sleep,
    )
    if deadline is not None:
        r.gate.trial_mode(call_deadline=deadline, card_mode=True)
    with pytest.raises(gate_module.GateRefused):
        await r.gate.complete({"model": MODEL, "messages": [{"role": "user", "content": "x"}]})
    limit = deadline or gate_module.CALL_DEADLINE
    assert r.gate.state.latch_cause == f"upstream 429 after {attempts}"
    assert len(r.chats()) == attempts and clock.now < limit <= clock.now + 30
    assert r.gate.model_calls("trial-1")["failed_calls"] == 1


async def test_trial_mode_sets_only_that_trials_gate() -> None:
    r = await gate_run(model=MODEL)
    run = r.gate
    trial, other = run.for_trial(), run.for_trial()
    trial.trial_mode(call_deadline=1800, card_mode=True)
    assert (trial.call_deadline, trial.card_mode) == (1800.0, True)
    assert (run.call_deadline, run.card_mode) == (None, False)
    assert (other.call_deadline, other.card_mode) == (None, False)
    trial.trial_mode(card_mode=False)  # no deadline given: the gate's stays
    assert (trial.call_deadline, trial.card_mode) == (1800.0, False)
    for bad in (0, -1, True):
        with pytest.raises(ValueError):
            other.trial_mode(call_deadline=bad)


async def test_a_card_mode_trials_connections_wait_past_its_deadline(monkeypatch) -> None:
    """The idle wait of a tied connection is the trial's gate deadline plus the margin when that
    is longer (scaled: a plain trial's 0.3 s, a card trial's 1.3 s deadline plus 0.7 s): the
    plain trial's connection closes at its bound, the card trial's still serves after it."""
    relay = rl.Relay(model=MODEL)
    assert relay.idle_seconds(None) == rl.ADMITTED_IDLE_SECONDS == 600.0
    assert relay.idle_seconds(rl.RelayTrial("t", b"", FakeGate())) == 600.0
    card = CardGate(completion("ok", reasoning=None))
    assert relay.idle_seconds(rl.RelayTrial("t", b"", card)) == 1800.0 + rl.IDLE_MARGIN_SECONDS
    card.call_deadline = 100.0
    assert relay.idle_seconds(rl.RelayTrial("t", b"", card)) == 600.0

    monkeypatch.setattr(rl, "IDLE_MARGIN_SECONDS", 0.7)
    relay = rl.Relay(model=MODEL, unadmitted_read_seconds=0.2, admitted_idle_seconds=0.3)
    other = rl.mint_token()
    card = CardGate(completion("ok", reasoning=None))
    card.call_deadline = 1.3
    relay.open_trial("trial-1", TOKEN, card)
    relay.open_trial("trial-2", other, FakeGate())
    listener = await _listen(relay)
    try:
        card_reader, card_writer = await listener.connect()
        plain_reader, plain_writer = await listener.connect()
        card_writer.write(_request())
        plain_writer.write(_request(token=other))
        assert (await _response(card_reader))[0] == 200
        assert (await _response(plain_reader))[0] == 200
        assert await _closed(plain_reader, within=1.5)
        assert not await _closed(card_reader, within=0.1)
        card_writer.write(_request())
        assert (await _response(card_reader))[0] == 200
        assert await _closed(card_reader, within=4.0)
    finally:
        await listener.stop()


# ------------------------------------------------------------------ the CLIs' timeouts


def test_the_clis_timeouts_sit_above_the_call_deadline_only_in_card_mode() -> None:
    assert agents.timeout_ms() == agents.timeout_ms(None) == agents.TIMEOUT_MS == 600_000
    # Two calls under the deadline (a reply past the window and its clamped re-send) + 60 s.
    assert agents.timeout_ms(1800) == 3_660_000
    assert agents.timeout_ms(100) == 600_000
    assert agents.timeout_ms(1800) / 1000 > rl.Relay(model=MODEL).idle_seconds(None)
    url = agents.relay_url(agents.RELAY_NAME, agents.RELAY_PORT)
    plain = agents.claude_code_env(url, MODEL, context_window=WINDOW, max_output_tokens=CAP)
    card = agents.claude_code_env(
        url, MODEL, context_window=WINDOW, max_output_tokens=CAP, call_deadline=1800, card_mode=True
    )
    assert plain["API_TIMEOUT_MS"] == "600000" and card["API_TIMEOUT_MS"] == "3660000"
    # A card-mode run compacts at 45 percent of the CLI's own default window: no window is set.
    assert "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE" not in plain
    assert card["CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"] == "45"
    assert plain["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] == str(WINDOW)
    assert "CLAUDE_CODE_AUTO_COMPACT_WINDOW" not in card
    changed = (
        "API_TIMEOUT_MS",
        "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE",
        "CLAUDE_CODE_AUTO_COMPACT_WINDOW",
    )
    assert {k: v for k, v in card.items() if k not in changed} == {
        k: v for k, v in plain.items() if k not in changed
    }
    assert agents.codex_config(url, MODEL) == agents.codex_config(
        url, MODEL, stream_idle_timeout_ms=agents.timeout_ms(None)
    )
    assert "stream_idle_timeout_ms = 3660000" in agents.codex_config(
        url, MODEL, stream_idle_timeout_ms=agents.timeout_ms(1800)
    )


class Environment:
    """An agent environment that records each exec and answers 0."""

    default_user = None

    def __init__(self) -> None:
        self.commands: list[str] = []

    async def exec(self, command, cwd=None, env=None, timeout_sec=None, user=None):
        from harbor.environments.base import ExecResult

        self.commands.append(command)
        return ExecResult(stdout="", stderr="", return_code=0)


async def test_the_installed_clis_take_a_card_mode_call_deadline(tmp_path: Path) -> None:
    """A card-mode trial's kwargs carry ``call_deadline`` and ``card_mode`` (an ordinary trial's
    carry neither): Claude Code's ``API_TIMEOUT_MS`` and Codex's
    ``stream_idle_timeout_ms`` are its deadline plus 60 s, and Claude Code compacts at 45
    percent of its own default window (no window set), in the variant and in root mode alike."""
    plain = installed_cli.agent_kwargs("claude-code", MODEL, context_window=WINDOW)
    assert "call_deadline" not in plain and "card_mode" not in plain
    card = installed_cli.agent_kwargs(
        "claude-code", MODEL, context_window=WINDOW, call_deadline=1800, card_mode=True
    )
    assert card == {**plain, "call_deadline": 1800, "card_mode": True}
    claude = installed_cli.ClaudeCodeCli(tmp_path, None, **card)
    assert claude.environment()["API_TIMEOUT_MS"] == "3660000"
    assert claude.environment()["CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"] == "45"
    assert "CLAUDE_CODE_AUTO_COMPACT_WINDOW" not in claude.environment()
    ordinary = installed_cli.ClaudeCodeCli(tmp_path, None, **plain).environment()
    assert ordinary["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] == str(WINDOW)
    assert ordinary["API_TIMEOUT_MS"] == "600000"
    assert "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE" not in ordinary
    pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    root = installed_cli.root_agent_kwargs(
        "claude-code", MODEL, relay_root_pem=pem, call_deadline=1800.0, card_mode=True
    )
    assert root["card_mode"] is True and root["call_deadline"] == 1800
    env = installed_cli.ClaudeCodeRootCli(tmp_path, None, **root).environment()
    assert env["CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"] == "45"
    assert "card_mode" not in installed_cli.root_agent_kwargs(
        "claude-code", MODEL, relay_root_pem=pem
    )

    async def config(**kwargs: Any) -> str:
        environment = Environment()
        await installed_cli.CodexCli(tmp_path, None, **kwargs).setup(environment)  # type: ignore[arg-type]
        (written,) = [c for c in environment.commands if "config.toml" in c]
        words = shlex.split(written)
        return base64.b64decode(words[words.index("%s") + 1]).decode()

    codex_plain = installed_cli.agent_kwargs("codex", MODEL, context_window=WINDOW)
    codex_card = installed_cli.agent_kwargs(
        "codex", MODEL, context_window=WINDOW, call_deadline=1800, card_mode=True
    )
    url = agents.relay_url(agents.RELAY_NAME, agents.RELAY_PORT)
    assert await config(**codex_plain) == agents.codex_config(url, MODEL, context_window=WINDOW)
    assert "stream_idle_timeout_ms = 3660000" in await config(**codex_card)
