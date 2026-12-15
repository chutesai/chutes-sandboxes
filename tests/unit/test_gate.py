"""The runner TD's model gate with a fake provider, sandboxd's SL-19 side (the shared intake
rules) and the sandbox API's body store in memory. Synthetic keys only.

Also pinned here: the latch, trial sealing, the 540 s logical-call deadline, the 429/503 resend
waits, the budgets as runaway guards and the loopback route. The gate keeps no day ledger
(``UsageLedger``) and no call list of its own; every wire attempt is a ``model_call`` accept and
outcome on the chain instead, and the charges are the chain's."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import os
import socket
import ssl
import struct
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any

import certifi
import httpx
import pytest
from chutes_sandboxes_runner import gate as gm
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner.gate import TRIAL_BUDGET, GateRefused, GateState, ModelGate
from chutes_sandboxes_runner.results import ClaimInputs, compute_claim

from tests.conftest import REPO_ROOT
from tests.fakes.runner_td import (
    CREDENTIAL,
    KEY,
    MODELS_BODY,
    GateRun,
    MemoryStore,
    SyntheticSandboxd,
    chat_reply,
    gate_run,
    provider,
)

pytestmark = pytest.mark.anyio
MODEL = "moonshotai/Kimi-K2.6-TEE"
CHAT_URL = "https://llm.chutes.ai/v1/chat/completions"
MODELS_URL = "https://llm.chutes.ai/v1/models"
GOLDEN = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-01.json"


Run = GateRun


async def _run(chat=None, models=None, **kw: Any) -> GateRun:
    return await gate_run(chat, models, model=MODEL, **kw)


def _body(**kw: Any) -> dict[str, Any]:
    return {"model": f"openai/{MODEL}", "messages": [{"role": "user", "content": "hi"}], **kw}


def _reply(**kw: Any) -> httpx.Response:
    return httpx.Response(200, json=chat_reply(**kw))


def _gate_lines(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "chutes_sandboxes_runner.gate"]


def _hold_lines(caplog) -> list[str]:
    """The gate's journal lines of the run-wide hold (a 429 or 529 with Retry-After)."""
    return [line for line in _gate_lines(caplog) if line.startswith("model gate: the run holds ")]


def _other_lines(caplog) -> list[str]:
    """The gate's journal lines but the run-wide hold's."""
    return [line for line in _gate_lines(caplog) if line not in _hold_lines(caplog)]


# ------------------------------------------------------------------ forwarding and the caps


async def test_forwards_only_the_runs_model_to_the_fixed_provider_url() -> None:
    r = await _run()
    await r.gate.complete(_body())
    (request,) = r.chats()
    assert str(request.url) == CHAT_URL
    assert json.loads(request.content)["model"] == MODEL
    assert request.headers["authorization"] == f"Bearer {KEY}"
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(dict(_body(), model="openai/other"))
    assert info.value.code == "model_not_allowed" and len(r.chats()) == 1


def test_only_the_coded_providers_have_a_url() -> None:
    """The URL is fixed per provider in this code; the sandbox API supplies neither URL nor
    host."""
    assert gm.PROVIDER_BASE_URLS == {
        "chutes": "https://llm.chutes.ai/v1",
        "openrouter": "https://openrouter.ai/api/v1",
    }
    assert gm.provider_url("openrouter", "/models") == "https://openrouter.ai/api/v1/models"
    with pytest.raises(ValueError):
        ModelGate(
            provider="other",
            model=MODEL,
            key=KEY,
            recorder=rec.Recorder(SyntheticSandboxd()),
            store=MemoryStore(),
            grant=gm.RUN_BUDGET,
            max_output_tokens=1,
        )


async def test_trial_request_cap_exact() -> None:
    r = await _run(trial_cap=gm.Budget(5, TRIAL_BUDGET.tokens))
    for _ in range(5):
        await r.gate.complete(_body())
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.code == "model_budget_exceeded" and len(r.chats()) == 5
    (latch,) = r.latches()
    assert (latch["trial_id"], latch["reason"]) == ("trial-1", "budget")
    assert latch["logical_call_id"] and latch["logical_call_id"].startswith("l-")
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_budget_exceeded"


async def test_token_cap_large_prompt_near_limit() -> None:
    # No usage: the reservation stands.
    r = await _run(
        chat=lambda request: httpx.Response(200, json={"choices": chat_reply()["choices"]})
    )
    body = _body()
    forward = dict(body, model=MODEL, stream=False)
    bound = len(json.dumps(forward).encode()) + gm.TEMPLATE_ALLOWANCE
    # One token of room left: forwarded with max_tokens == 1.
    r.gate.state.trial_tokens = TRIAL_BUDGET.tokens - bound - 1
    await r.gate.complete(dict(body))
    assert json.loads(r.chats()[-1].content)["max_tokens"] == 1
    r.gate.start_trial("trial-2")
    r.gate.state.trial_tokens = TRIAL_BUDGET.tokens - bound
    with pytest.raises(GateRefused):
        await r.gate.complete(dict(body))
    assert len(r.chats()) == 1


async def test_max_tokens_never_exceeds_the_runs_max_output_tokens() -> None:
    r = await _run(max_output_tokens=8192)
    await r.gate.complete(_body())  # none requested
    await r.gate.complete(_body(max_tokens=100))
    await r.gate.complete(_body(max_tokens=30_000))
    await r.gate.complete(_body(max_completion_tokens=50))
    sent = [json.loads(request.content) for request in r.chats()]
    assert [s["max_tokens"] for s in sent] == [8192, 100, 8192, 50]
    assert all("max_completion_tokens" not in s and s["stream"] is False for s in sent)


async def test_a_response_without_usage_keeps_the_reservation() -> None:
    r = await _run(
        chat=lambda request: httpx.Response(200, json={"choices": chat_reply()["choices"]})
    )
    await r.gate.complete(_body())
    (accept,), (outcome,) = r.accepts(), r.outcomes()
    reserved = accept["reserved"]["tokens"]
    assert outcome["status"] == "completed" and outcome["usage"] is None
    assert r.gate.state.trial_tokens == reserved > 16_384
    assert r.charges() == {"requests": 1, "tokens": reserved}


async def test_known_usage_settles_even_above_the_reservation() -> None:
    usage = {"prompt_tokens": 10, "completion_tokens": 20_000, "total_tokens": 20_010}
    r = await _run(chat=lambda request: _reply(usage=usage))
    await r.gate.complete(_body())
    (outcome,) = r.outcomes()
    assert outcome["usage"] == usage and r.gate.state.trial_tokens == 20_010
    assert r.charges() == {"requests": 1, "tokens": 20_010}


async def test_a_lost_response_keeps_the_reservation_and_latches() -> None:
    def dropped(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadError("dropped", request=request)

    r = await _run(chat=dropped)
    with pytest.raises(GateRefused) as first:
        await r.gate.complete(_body())
    assert first.value.status == 502
    with pytest.raises(GateRefused) as again:
        await r.gate.complete(_body())
    assert again.value.status == 401 and str(again.value) == gm.LATCH_MESSAGE
    assert len(r.chats()) == 1 and r.gate.state.trial_requests == 1
    r.gate.start_trial("trial-2")  # the latch resets for the next trial
    assert not r.gate.state.latched


async def test_non_text_part_refused_nothing_sent() -> None:
    r = await _run()
    body = _body(
        messages=[
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "look"},
                    {"type": "image_url", "image_url": {"url": "x"}},
                ],
            }
        ]
    )
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(body)
    assert info.value.code == "model_budget_exceeded" and r.seen == []
    assert r.accepts() == [] and r.store.bodies == {}
    assert [latch["reason"] for latch in r.latches()] == ["budget"]


async def test_the_key_and_the_credential_appear_nowhere(caplog) -> None:
    """The key reaches the provider only in the chat request's Authorization header; it
    is in no record, stored body, log line, environment variable or the gate's repr."""
    caplog.set_level(logging.DEBUG)
    r = await _run()
    await r.gate.lookup_context_window()
    await r.gate.complete(_body())
    texts = [
        repr(r.gate),
        json.dumps(r.sink.records),
        *(data.decode("utf-8", "replace") for data in r.store.bodies.values()),
        "\n".join(record.getMessage() for record in caplog.records),
        *os.environ.values(),
    ]
    for secret in (KEY, CREDENTIAL):
        assert all(secret not in text for text in texts)
    assert [request.headers.get("authorization") for request in r.seen] == [
        None,
        f"Bearer {KEY}",
    ]


MALFORMED = {
    "error-object": {"error": {"message": "upstream overloaded", "code": 529}},
    "no-choices": {"id": "x", "choices": []},
    "missing-choices": {"id": "x"},
    "no-message": {"choices": [{"finish_reason": "stop"}]},
    "non-text-content": {"choices": [{"message": {"role": "assistant", "content": [1, 2]}}]},
    "bad-tool-call": {"choices": [{"message": {"role": "assistant", "tool_calls": [{"x": 1}]}}]},
    "not-an-object": [1, 2, 3],
    "role-object": {"choices": [{"message": {"role": {"x": 1}, "content": "ok"}}]},
    "role-number": {"choices": [{"message": {"role": 7, "content": "ok"}}]},
}
BAD_USAGE = {
    "nonnumeric-prompt": {"total_tokens": 10, "prompt_tokens": "unknown", "completion_tokens": 2},
    "string-total": {"total_tokens": "10"},
    "negative-total": {"total_tokens": -1},
    "fractional-completion": {"total_tokens": 3, "completion_tokens": 1.5},
    "boolean-total": {"total_tokens": True},
    "not-an-object": [10],
}
UNUSABLE = {f"malformed-{k}": v for k, v in MALFORMED.items()} | {
    f"usage-{k}": dict(chat_reply(), usage=v) for k, v in BAD_USAGE.items()
}


@pytest.mark.parametrize("name", sorted(UNUSABLE))
async def test_an_unusable_200_is_a_failed_call_that_keeps_its_reservation(name) -> None:
    """A 200 that is no usable completion, or whose usage cannot be settled, is a failed sent call:
    its body stored, ``upstream_unusable``, the trial latched, the full reservation charged, and
    nothing more forwarded."""
    body = UNUSABLE[name]
    if name.startswith("malformed-") and isinstance(body, dict):
        body = dict(body, usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2})
    r = await _run(chat=lambda request: httpx.Response(200, json=body))
    with pytest.raises(GateRefused) as first:
        await r.gate.complete(_body())
    assert first.value.status == 502 and first.value.code == "model_provider_error"
    (accept,), (outcome,) = r.accepts(), r.outcomes()
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_unusable")
    assert ("model_response", outcome["response_sha256"]) in r.store.bodies
    assert r.gate.state.latched
    assert r.charges() == {"requests": 1, "tokens": accept["reserved"]["tokens"]}
    with pytest.raises(GateRefused) as again:
        await r.gate.complete(_body())
    assert again.value.status == 401 and len(r.chats()) == 1


@pytest.mark.parametrize(
    "usage",
    [
        None,
        {"total_tokens": 7},
        {"total_tokens": 7, "prompt_tokens": None},
        {"prompt_tokens": 4, "completion_tokens": 3, "total_tokens": 7},
    ],
)
async def test_valid_or_absent_usage_completes(usage) -> None:
    """Negative: absent or partial usage completes and keeps the reservation (the outcome's
    ``usage`` needs all three counts); full usage completes and settles."""
    body = {"choices": chat_reply()["choices"]}
    if usage is not None:
        body["usage"] = usage
    r = await _run(chat=lambda request: httpx.Response(200, json=body))
    await r.gate.complete(_body())
    (accept,), (outcome,) = r.accepts(), r.outcomes()
    assert outcome["status"] == "completed" and not r.gate.state.latched
    full = usage is not None and len(usage) == 3
    assert outcome["usage"] == (usage if full else None)
    assert r.gate.state.trial_tokens == (7 if full else accept["reserved"]["tokens"])
    assert r.charges()["tokens"] == r.gate.state.trial_tokens


# ---------------------------------------------------------------------- the wire records


async def test_each_wire_attempt_is_stored_and_recorded_around_its_send() -> None:
    """The request is stored, then the accept appended, then the bytes sent; the
    response is stored before the outcome is appended and the reply returned."""
    events: list[tuple] = []

    def chat(request: httpx.Request) -> httpx.Response:
        events.append(("send",))
        return _reply()

    r = await _run(chat=chat)
    r.sink.events = r.store.events = events
    await r.gate.complete(_body())
    (accept,) = r.accepts()
    call_id = accept["call_id"]
    assert events == [
        ("put", "model_request"),
        ("append", "model_call", "accept", call_id),
        ("send",),
        ("put", "model_response"),
        ("append", "model_call", "outcome", call_id),
    ]


async def test_the_wire_capture_equals_the_hashed_and_stored_bytes() -> None:
    """The bytes on the wire are exactly the bytes hashed into the accept and stored as
    ``model_request``; the provider's bytes are exactly the outcome's and ``model_response``."""
    answer = json.dumps(chat_reply("wire"), indent=1).encode()
    r = await _run(chat=lambda request: httpx.Response(200, content=answer))
    await r.gate.complete(_body(temperature=0.5))
    (request,) = r.chats()
    (accept,), (outcome,) = r.accepts(), r.outcomes()
    wire = request.content
    assert accept["request_sha256"] == rec.sha256_hex(wire)
    assert accept["request_bytes"] == len(wire)
    assert r.store.bodies[("model_request", accept["request_sha256"])] == wire
    assert wire == json.dumps(json.loads(wire), separators=(",", ":")).encode()
    assert json.loads(wire) == {
        "model": MODEL,
        "messages": [{"role": "user", "content": "hi"}],
        "temperature": 0.5,
        "stream": False,
        "max_tokens": 16_384,
    }
    assert request.headers["accept-encoding"] == "identity"
    assert request.headers["content-type"] == "application/json"
    assert (accept["url"], accept["method"], accept["purpose"]) == (CHAT_URL, "POST", "chat")
    assert (accept["trial_id"], accept["attempt"], accept["wire_attempt"]) == ("trial-1", 1, 1)
    assert outcome["response_sha256"] == rec.sha256_hex(answer)
    assert outcome["response_bytes"] == len(answer)
    assert r.store.bodies[("model_response", outcome["response_sha256"])] == answer
    assert outcome["delivered"] is None  # the Python interface consumes the stored bytes


class Statuses:
    """A provider answering each call with the next status in turn (200: a completion of 15
    tokens), its refusals carrying ``Retry-After`` (``None``: no header)."""

    def __init__(self, statuses: list[int], retry_after: str | None = "0") -> None:
        self.statuses = list(statuses)
        self.retry_after = retry_after
        self.calls: list[bytes] = []
        self.refusals: list[bytes] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.content)
        status = self.statuses.pop(0)
        if status != 200:
            headers = {} if self.retry_after is None else {"Retry-After": self.retry_after}
            detail = json.dumps({"detail": f"at capacity ({len(self.calls)})"}).encode()
            self.refusals.append(detail)
            return httpx.Response(status, headers=headers, content=detail)
        return _reply()


def _scale_waits(monkeypatch, factor: float, *, deadline: bool = False) -> None:
    """The gate's retry waits and its run-wide holds (and, with ``deadline``, its call deadline)
    at ``factor`` of their real length: ``retry_delay`` and ``run_hold_seconds`` themselves still
    choose each wait (a 429 or 529 with Retry-After holds the run as long as the refused
    call's own wait)."""
    real = gm.retry_delay
    monkeypatch.setattr(
        gm, "retry_delay", lambda response, attempt, now=None: real(response, attempt, now) * factor
    )
    hold = gm.run_hold_seconds
    monkeypatch.setattr(
        gm, "run_hold_seconds", lambda retry_after, now=None: hold(retry_after, now) * factor
    )
    if deadline:
        monkeypatch.setattr(gm, "CALL_DEADLINE", gm.CALL_DEADLINE * factor)


async def test_429_and_503_are_resent_with_their_bodies_stored(monkeypatch) -> None:
    """Waits at 1/100: a 429 and a 503 are each a ``failed`` outcome whose body is stored, followed
    by the next wire attempt of the same logical call with the same bytes. Each attempt is one
    request; each refusal settles to 0 tokens, so the chain charges the call its usage only."""
    _scale_waits(monkeypatch, 0.01)
    up = Statuses([429, 503, 200])
    r = await _run(chat=up.handler)
    data = await r.gate.complete(_body())
    assert data["usage"]["total_tokens"] == 15
    assert len(up.calls) == 3 and up.calls[0] == up.calls[1] == up.calls[2]
    accepts, outcomes = r.accepts(), r.outcomes()
    assert [a["wire_attempt"] for a in accepts] == [1, 2, 3]
    assert len({a["logical_call_id"] for a in accepts}) == 1
    assert {a["request_sha256"] for a in accepts} == {rec.sha256_hex(up.calls[0])}
    assert [(o["status"], o["http_status"], o["error_code"]) for o in outcomes] == [
        ("failed", 429, "upstream_429"),
        ("failed", 503, "upstream_503"),
        ("completed", 200, None),
    ]
    for outcome, refusal in zip(outcomes, up.refusals, strict=False):
        assert r.store.bodies[("model_response", outcome["response_sha256"])] == refusal
    assert r.charges() == {"requests": 3, "tokens": 15}
    state = r.gate.state
    assert state.trial_requests == state.run_requests == 3
    assert state.trial_tokens == state.run_tokens == 15 and not state.latched
    calls = r.gate.model_calls("trial-1")
    assert (calls["calls"], calls["failed_calls"]) == (1, 0)
    assert (calls["prompt_tokens"], calls["completion_tokens"]) == (10, 5)


async def test_a_529_then_a_200_completes_and_the_529_is_charged_nothing(monkeypatch) -> None:
    """Waits at 1/100: Chutes' 529 "overloaded" is a ``failed`` outcome whose body is stored,
    followed by the next wire attempt of the same logical call with the same bytes, as a 429 or 503
    is. It is a known refusal (``ss.KNOWN_REFUSAL_STATUSES``), so it settles to 0 tokens: the gate's
    own count equals the shared settlement's charge, and nothing latches."""
    _scale_waits(monkeypatch, 0.01)
    up = Statuses([529, 200])
    r = await _run(chat=up.handler)
    data = await r.gate.complete(_body())
    assert data["usage"]["total_tokens"] == 15
    assert len(up.calls) == 2 and up.calls[0] == up.calls[1]
    accepts, outcomes = r.accepts(), r.outcomes()
    assert [a["wire_attempt"] for a in accepts] == [1, 2]
    assert len({a["logical_call_id"] for a in accepts}) == 1
    assert [(o["status"], o["http_status"], o["error_code"]) for o in outcomes] == [
        ("failed", 529, "upstream_529"),
        ("completed", 200, None),
    ]
    assert r.store.bodies[("model_response", outcomes[0]["response_sha256"])] == up.refusals[0]
    assert r.charges() == {"requests": 2, "tokens": 15}
    state = r.gate.state
    assert state.trial_requests == 2 and state.trial_tokens == 15
    assert not state.latched and state.latch_cause is None and state.overloaded_cause is None
    calls = r.gate.model_calls("trial-1")
    assert (calls["calls"], calls["failed_calls"]) == (1, 0)


def test_the_resent_statuses_are_the_four_and_529() -> None:
    """The known refusals are 429, 503 and 529, and nothing else."""
    assert gm.RETRY_STATUSES == frozenset({429, 502, 503, 504, 529}) and gm.OVERLOADED == 529
    assert gm.ss.KNOWN_REFUSAL_STATUSES == (429, 503, 529)


def test_the_instance_failure_statuses_are_every_other_5xx() -> None:
    """On the encrypted path every 5xx but the resent 502, 503, 504 and 529 is an instance failure;
    no 4xx is, and the resent statuses keep their own handling."""
    assert gm.INSTANCE_FAILURE_STATUSES == frozenset(range(500, 600)) - {502, 503, 504, 529}
    assert {500, 501, 505, 507, 520, 530, 599} <= gm.INSTANCE_FAILURE_STATUSES
    assert not gm.INSTANCE_FAILURE_STATUSES & (gm.RETRY_STATUSES | gm.INSTANCE_GONE_STATUSES)
    assert not gm.INSTANCE_FAILURE_STATUSES & {400, 403, 404, 409, 410, 429}


def test_the_statuses_are_the_shared_modules_rule_3a_sets() -> None:
    """The gate resends what rule 3a counts. Its resent statuses are the shared module's
    ``AGENT_TIMEOUT_RESENT_STATUSES`` and its instance failures the shared module's
    ``AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES`` (sek8s 3b7949fd), so the API and the offline check
    count exactly the runner's resends. The tuple keeps its bytes (a batch selector reads it)."""
    assert gm.ss.AGENT_TIMEOUT_RESENT_STATUSES == (429, 502, 503, 504, 529)
    assert gm.RETRY_STATUSES == frozenset(gm.ss.AGENT_TIMEOUT_RESENT_STATUSES)
    assert gm.INSTANCE_FAILURE_STATUSES == gm.ss.AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES
    assert len(gm.INSTANCE_FAILURE_STATUSES) == 96
    assert gm.RESENT_NAMED_STATUSES == (429, 502, 503, 504)


# The trial result's message names the latch's cause only for these three kinds: the 529 forms
# byte for byte, the instance-failure forms byte for byte, and the same forms for the other resent
# refusals, 429, 502, 503 and 504.
NAMED_529 = [
    "upstream 529 after 6",
    "upstream 529 after 1; the deadline passed before the send",
    "upstream 529 after 7; the call's deadline passed before an instance",
    "upstream 529 after 2; the instance listing could not be refreshed: upstream 529",
    "upstream 529; the trial ended during the retry wait",
    "the instance listing could not be refreshed: upstream 529",
]
NAMED_INSTANCE_FAILURE = [
    "instance failure: no reply by the call's deadline",
    "instance failure: the connection ended before a reply",
    "instance failure: upstream 500 after 1",
    "instance failure: upstream 507 after 3",
    "instance failure: upstream 500 after 2; the deadline passed before the send",
    "instance failure: upstream 500 after 1; no other attested instance",
    "instance failure: upstream 520 after 1; the call's deadline passed before an instance",
    "instance failure: upstream 500 after 1; the instance listing could not be refreshed: "
    "upstream 404",
    "instance failure: upstream 500 after 2; no listed instance is attested with an unused nonce",
]
# The 529 forms with 429, 502, 503 or 504 (latch causes the result's message names).
NAMED_RESENT = [
    "upstream 429 after 6",
    "upstream 502 after 3",
    "upstream 503 after 12",
    "upstream 504 after 1",
    "upstream 503 after 2; the deadline passed before the send",
    "upstream 429 after 7; the call's deadline passed before an instance",
    "upstream 502 after 2; the instance listing could not be refreshed: upstream 404",
    "upstream 429; the trial ended during the retry wait",
    "upstream 504; the trial ended during the retry wait",
    "the instance listing could not be refreshed: upstream 503",
    "upstream 403: the invocation nonce was refused after 2; the instance listing could not be "
    "refreshed: upstream 503",
]
# The plaintext path's provider faults, resent then named (``fault_cause``).
NAMED_FAULT = [
    "upstream 500 after 7",
    "upstream 501 after 2",
    "upstream 599 after 1",
    "upstream 520; the trial ended during the retry wait",
    "the request could not be sent after 7",
    "the request could not be sent; the trial ended during the retry wait",
    # the encrypted path's (as on the plaintext path, with why it was not resent)
    "the request could not be sent after 2; the deadline passed before the send",
    "the request could not be sent after 1; the call's deadline passed before an instance",
]
# Provider failures, named (``provider_cause``), so the class table and the run's circuit breaker
# see them.
NAMED_PROVIDER = [
    "no reply by the call's deadline",  # the plaintext path's no reply
    "no complete reply (ReadTimeout)",  # the connection's own timeout
    # the gate's reply faults, named
    "reply cut after headers (RemoteProtocolError)",
    "reply cut after headers (ReadError)",
    "malformed reply (RemoteProtocolError)",
    "upstream 200: sent no JSON",
    "upstream 200: sent an error object",
    "upstream 403: the invocation nonce was refused after 7",  # the encrypted path's deadline
    "upstream 404: the instance is gone after 2",
    "upstream 410: the instance is gone after 1; the deadline passed before the send",
]
# The model's own refusals and replies, named so a bare latch is only a provider's fault; scored
# by the class table (``refusal_cause``; latch cause -> named form).
NAMED_REFUSAL = {
    "upstream 400": "upstream 400",
    "upstream 413 after 3 attempts": "upstream 413 after 3 attempts",
    "secret_in_body": "the reply was withheld (secret_in_body)",
    "body_too_large": "the reply was withheld (body_too_large)",
}
NAMED_NONE = [
    "upstream 500",  # the earlier form of a plaintext 5xx's latch
    "upstream 302",  # a redirect: bare (a gate-level provider fault)
    "upstream 400 after 0 attempts",
    "upstream 500 after 3 attempts",  # the plaintext path's latch after resent refusals
    "upstream 500 after 0",
    "upstream 600 after 2",  # not a 5xx
    "upstream 500 after 2; x",
    "the request could not be sent after 0",
    "the request could not be sent",
    "RemoteProtocolError",  # the bare exception class, an earlier latch form
    "no complete reply",
    "no complete reply (Read Timeout)",
    "the trial ended before the call's outcome",
    "the trial ended before the reply",
    "the trial ended before the call was sent",
    "the reply was withheld (secret_in_body)",  # the named form, not a latch cause
    "the reply does not decrypt (aead)",
    "no listed instance is attested with an unused nonce",
    "upstream 404: the instance is gone after 0",
    "upstream 405: the instance is gone after 1",
    "the instance listing could not be refreshed: upstream 404",
    "the instance failure: upstream 500",  # not the fixed opening
    "upstream 5030 after 1",  # not a status the gate resends
    "xupstream 503 after 1",
]


@pytest.mark.parametrize(
    "cause, kind",
    [
        *((c, "529") for c in NAMED_529),
        *((c, "instance") for c in NAMED_INSTANCE_FAILURE),
        *((c, "resent") for c in NAMED_RESENT),
        *((c, "fault") for c in NAMED_FAULT),
        *((c, "provider") for c in NAMED_PROVIDER),
    ]
    + [(c, None) for c in NAMED_NONE],
)
def test_the_result_names_a_529_an_instance_failure_or_a_resent_refusal_and_nothing_else(
    cause, kind
) -> None:
    """``GateState.named_cause`` (the trial result's ``gate_cause``) is the latch's cause when a
    529, an instance failure or another resent refusal (429, 502, 503, 504) gave it: the
    529 forms through ``overloaded_cause`` as before, the instance-failure forms (opening
    "instance failure: ") through ``instance_failure_cause`` as before, and the other resent
    refusals' through ``resent_cause``; None for every other latch, and for a trial not
    latched. The message of the 529 and instance-failure forms is unchanged."""
    state = GateState(latched=True, latch_detail="model_provider_error", latch_cause=cause)
    assert state.overloaded_cause == (cause if kind == "529" else None)
    assert state.instance_failure_cause == (cause if kind == "instance" else None)
    assert state.resent_cause == (cause if kind == "resent" else None)
    assert state.fault_cause == (cause if kind == "fault" else None)
    assert state.provider_cause == (cause if kind == "provider" else None)
    assert state.named_cause == (cause if kind else None)
    assert state.provider_latched == (kind is not None)
    assert GateState(latch_cause=cause).named_cause is None  # not latched
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=True,
            gate_detail="model_provider_error",
            gate_cause=state.named_cause,
        )
    )
    (item,) = [d for d in claim.detail if d["code"] == "model_provider_error"]
    assert item["message"] == (
        f"the model gate latched: {cause}" if kind else "the model gate latched"
    )


@pytest.mark.parametrize("cause", sorted(NAMED_REFUSAL))
def test_the_models_own_refusals_are_named_and_not_a_provider_latch(cause) -> None:
    """A bare latch is the provider's fault, so the model's own refusals the gate latches on (a 4xx
    refusal of the request, a reply withheld for a secret or its size) are named
    (``refusal_cause``); they are not provider latches (the breaker does not count them) and the
    class table scores them."""
    from chutes_sandboxes import batch_rules as br

    named = NAMED_REFUSAL[cause]
    state = GateState(latched=True, latch_detail="model_provider_error", latch_cause=cause)
    assert state.refusal_cause == state.named_cause == named
    assert state.provider_cause is None and not state.provider_latched
    message = f"the model gate latched: {named}"
    assert br.latch_cause(message) is None
    # The same cause under another detail code (the request's own secret is a harness_error) is not
    # named here.
    assert (
        GateState(latched=True, latch_detail="harness_error", latch_cause=cause).named_cause is None
    )


@pytest.mark.parametrize(
    "note, cause",
    [
        ("model_attestation_unavailable", "no listed instance is attested with an unused nonce"),
        ("model_attestation_unavailable", "attestation_budget_exhausted: 24 evidence requests"),
        ("model_attestation_unavailable", "the call's deadline passed before an instance"),
        (
            "model_attestation_unavailable",
            "the instance listing could not be refreshed: upstream 404",
        ),
        ("model_attestation_unavailable", "an attestation record was not appended (refused)"),
        ("model_attestation_failed", "upstream 400"),
        ("model_attestation_failed", "the reply does not decrypt (aead)"),
        # a named form keeps its own name; the note opens the message as before
        ("model_attestation_unavailable", "upstream 529 after 2; no listed instance is attested"),
        ("model_attestation_unavailable", "instance failure: upstream 500 after 1; x"),
    ],
)
def test_an_attestation_latch_names_the_cause_its_note_came_with(note, cause) -> None:
    """A latch with the attestation's note names the cause the note came with
    (``attestation_cause``), so the result's message is the note and that cause."""
    state = GateState()
    ModelGate._latch(state, "model_provider_error", cause, note)
    assert (state.latch_note, state.latch_cause, state.latch_note_cause) == (note, cause, cause)
    assert state.attestation_cause == state.named_cause == cause
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=True,
            gate_detail="model_provider_error",
            gate_note=state.latch_note,
            gate_cause=state.named_cause,
        )
    )
    (item,) = [d for d in claim.detail if d["code"] == "model_provider_error"]
    assert item["message"] == f"the model gate latched: {note}; {cause}"
    # A latch without the note names nothing new; a later note keeps its own cause.
    plain = GateState()
    ModelGate._latch(plain, "model_provider_error", "the trial ended before the reply")
    assert plain.attestation_cause is None and plain.named_cause is None
    ModelGate._latch(plain, "model_provider_error", cause, note)
    assert plain.latch_cause == "the trial ended before the reply"
    assert plain.attestation_cause == cause
    assert GateState(latch_note=note, latch_note_cause=cause).named_cause is None  # not latched


async def test_a_gateway_502_or_504_is_resent_keeping_its_reservation(monkeypatch) -> None:
    """The provider gateway's 502 and 504 are each a ``failed`` outcome whose body is stored,
    followed by the next wire attempt of the same logical call with the same bytes, as a 429 or 503
    is. Neither is a known refusal, so each keeps its reservation: the gate's own count equals the
    shared settlement's charge."""
    _scale_waits(monkeypatch, 0.01)
    up = Statuses([502, 504, 200], retry_after=None)
    r = await _run(chat=up.handler)
    data = await r.gate.complete(_body())
    assert data["usage"]["total_tokens"] == 15
    assert len(up.calls) == 3 and up.calls[0] == up.calls[1] == up.calls[2]
    accepts, outcomes = r.accepts(), r.outcomes()
    assert [a["wire_attempt"] for a in accepts] == [1, 2, 3]
    assert len({a["logical_call_id"] for a in accepts}) == 1
    assert [(o["status"], o["http_status"], o["error_code"]) for o in outcomes] == [
        ("failed", 502, "upstream_502"),
        ("failed", 504, "upstream_504"),
        ("completed", 200, None),
    ]
    for outcome, refusal in zip(outcomes, up.refusals, strict=False):
        assert r.store.bodies[("model_response", outcome["response_sha256"])] == refusal
    kept = accepts[0]["reserved"]["tokens"] + accepts[1]["reserved"]["tokens"]
    assert r.charges() == {"requests": 3, "tokens": kept + 15}
    state = r.gate.state
    assert state.trial_requests == state.run_requests == 3
    assert state.trial_tokens == state.run_tokens == kept + 15 and not state.latched


@pytest.mark.parametrize(
    "error",
    [httpx.ReadTimeout, httpx.ReadError, httpx.RemoteProtocolError],
    ids=["timeout", "read-error", "protocol-error"],
)
async def test_no_response_after_the_send_is_outcome_unknown_keeping_the_reservation(
    error,
) -> None:
    """A timeout or a connection lost after the send is ``outcome_unknown`` with no
    response fields (none is fabricated); the reservation is kept and charged, the trial
    latches, and nothing more is sent."""

    def lost(request: httpx.Request) -> httpx.Response:
        raise error("BODY-MARKER", request=request)

    r = await _run(chat=lost)
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.code == "model_provider_error"
    (accept,), (outcome,) = r.accepts(), r.outcomes()
    assert outcome == {
        "call_id": accept["call_id"],
        "status": "outcome_unknown",
        "http_status": None,
        "response_received": False,
        "response_sha256": None,
        "response_bytes": None,
        "withheld": None,
        "delivered": None,
        "usage": None,
        "tls_peer_spki_sha256": None,
        "error_code": "model_provider_error",
    }
    reserved = accept["reserved"]["tokens"]
    assert r.gate.state.trial_tokens == reserved and r.charges()["tokens"] == reserved
    assert r.stored_kinds() == ["model_request"]
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_provider_error"
    with pytest.raises(GateRefused) as again:
        await r.gate.complete(_body())
    assert again.value.status == 401 and len(r.chats()) == 1


@pytest.mark.parametrize("secret", ["key", "credential"])
async def test_a_request_carrying_a_secret_is_neither_stored_nor_sent(secret) -> None:
    """The scan of the exact request bytes finds the provider key or the run
    credential: nothing is stored or sent, no accept is appended, ``trial_latch
    {secret_in_body}`` is, and the trial latches."""
    value = {"key": KEY, "credential": CREDENTIAL}[secret]
    r = await _run()
    body = _body(messages=[{"role": "user", "content": f"use {value} please"}])
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(body)
    assert (info.value.status, info.value.code) == (400, "secret_in_body")
    assert r.seen == [] and r.store.bodies == {} and r.accepts() == []
    (latch,) = r.latches()
    assert (latch["trial_id"], latch["reason"]) == ("trial-1", "secret_in_body")
    assert r.gate.state.latched and r.gate.state.trial_requests == 0
    with pytest.raises(GateRefused) as again:
        await r.gate.complete(_body())
    assert again.value.status == 401 and r.seen == []


@pytest.mark.parametrize("secret", ["key", "credential"])
async def test_a_response_carrying_a_secret_is_withheld(secret) -> None:
    """A response carrying the key or the credential is withheld: never stored,
    its digest dropped (its size kept), ``withheld: secret_in_body``, ``trial_latch
    {secret_in_body}``, and the caller receives nothing of it."""
    value = {"key": KEY, "credential": CREDENTIAL}[secret]
    answer = json.dumps(chat_reply(f"echo {value}")).encode()
    r = await _run(chat=lambda request: httpx.Response(200, content=answer))
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.status == 502 and value not in str(info.value)
    (outcome,) = r.outcomes()
    assert (outcome["status"], outcome["withheld"], outcome["error_code"]) == (
        "failed",
        "secret_in_body",
        "secret_in_body",
    )
    assert outcome["response_sha256"] is None and outcome["response_bytes"] == len(answer)
    assert r.stored_kinds() == ["model_request"]
    assert [(latch["reason"]) for latch in r.latches()] == ["secret_in_body"]
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_provider_error"


async def test_a_request_over_the_body_bound_is_neither_stored_nor_sent(monkeypatch) -> None:
    monkeypatch.setattr(gm, "MAX_BODY_BYTES", 300)
    r = await _run()
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body(messages=[{"role": "user", "content": "x" * 400}]))
    assert info.value.code == "body_too_large"
    assert r.seen == [] and r.store.bodies == {} and r.accepts() == []
    assert [latch["reason"] for latch in r.latches()] == ["body_too_large"]
    assert r.gate.state.latched


async def test_a_response_over_the_body_bound_is_withheld(monkeypatch) -> None:
    monkeypatch.setattr(gm, "MAX_BODY_BYTES", 300)
    answer = json.dumps(chat_reply("y" * 400)).encode()
    r = await _run(chat=lambda request: httpx.Response(200, content=answer))
    with pytest.raises(GateRefused):
        await r.gate.complete(_body())
    (outcome,) = r.outcomes()
    assert (outcome["status"], outcome["withheld"]) == ("failed", "body_too_large")
    assert r.stored_kinds() == ["model_request"]
    assert [latch["reason"] for latch in r.latches()] == ["body_too_large"]
    assert r.gate.state.latched


async def test_a_request_the_store_refuses_is_not_sent() -> None:
    """The request body is stored before the accept; when the API refuses it nothing is sent,
    the reservation is returned and the trial latches ``store_failed``."""
    r = await _run()
    r.store.fail.add("model_request")
    with pytest.raises(GateRefused):
        await r.gate.complete(_body())
    assert r.seen == [] and r.accepts() == []
    assert [latch["reason"] for latch in r.latches()] == ["store_failed"]
    state = r.gate.state
    assert (state.trial_requests, state.trial_tokens, state.run_requests) == (0, 0, 0)
    assert state.latched


async def test_a_response_the_store_refuses_is_not_used() -> None:
    """Every response body is stored before use; a refused PUT fails the attempt
    (``store_failed``), the caller gets nothing, and the trial latches."""
    r = await _run()
    r.store.fail.add("model_response")
    with pytest.raises(GateRefused):
        await r.gate.complete(_body())
    (outcome,) = r.outcomes()
    assert (outcome["status"], outcome["error_code"]) == ("failed", "store_failed")
    assert [latch["reason"] for latch in r.latches()] == ["store_failed"]
    assert r.gate.state.latched


async def test_a_redirect_is_a_failed_attempt_and_never_followed() -> None:
    """No redirects; a 3xx is a failed attempt, recorded with its stored body."""
    r = await _run(
        chat=lambda request: httpx.Response(
            302, headers={"Location": "https://elsewhere.test/v1/chat/completions"}
        )
    )
    with pytest.raises(GateRefused):
        await r.gate.complete(_body())
    assert [str(request.url) for request in r.seen] == [CHAT_URL]
    (outcome,) = r.outcomes()
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_302")
    assert r.gate.state.latched


async def test_each_wire_attempt_opens_its_own_client(monkeypatch) -> None:
    """J6(b): the models lookup and every chat wire attempt each open a client (and so a
    connection) of their own."""
    _scale_waits(monkeypatch, 0.01)
    up = Statuses([429, 200])
    mock, _ = provider(up.handler)
    made: list[httpx.AsyncBaseTransport] = []

    def factory() -> httpx.AsyncBaseTransport:
        made.append(mock)
        return mock

    r = await _run(transport=factory)
    await r.gate.lookup_context_window()
    await r.gate.complete(_body())
    assert len(made) == 3 and len(r.accepts()) == 3


async def test_a_wire_client_follows_no_redirect_reads_no_proxy_and_keeps_no_connection(
    monkeypatch,
) -> None:
    """The default transport is a new pool of one connection without keep-alive or
    retries, verified with the gate's SSL context; proxy variables are never read."""
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "http://proxy.invalid:3128")
    context = ssl.create_default_context(cafile=certifi.where())
    gate = ModelGate(
        provider="chutes",
        model=MODEL,
        key=KEY,
        recorder=rec.Recorder(SyntheticSandboxd()),
        store=MemoryStore(),
        grant=gm.RUN_BUDGET,
        max_output_tokens=1,
        ssl_context=context,
    )
    first, second = gate._client(30.0), gate._client(30.0)
    try:
        assert first.follow_redirects is False and first.trust_env is False
        assert first._mounts == {}
        pool = first._transport._pool
        assert (pool._max_connections, pool._max_keepalive_connections, pool._retries) == (1, 0, 0)
        assert pool._ssl_context is context
        assert second._transport is not first._transport
    finally:
        await first.aclose()
        await second.aclose()


def _extra_ca_pem() -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "not-in-the-image-bundle")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_the_provider_ca_is_the_images_bundle_whatever_the_environment(
    tmp_path, monkeypatch
) -> None:
    """The provider's certificate is checked against the runner image's bundle; an
    environment variable naming another CA file or directory adds nothing."""
    extra = tmp_path / "extra.pem"
    extra.write_bytes(_extra_ca_pem())
    monkeypatch.setenv("SSL_CERT_FILE", str(extra))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
    bundle = ssl.create_default_context(cafile=certifi.where()).cert_store_stats()["x509_ca"]
    context = gm._default_ssl()
    assert context.cert_store_stats()["x509_ca"] == bundle > 100
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    sentinel = ssl.create_default_context(cafile=certifi.where())
    monkeypatch.setattr(gm, "_default_ssl", lambda: sentinel)
    gate = ModelGate(
        provider="chutes",
        model=MODEL,
        key=KEY,
        recorder=rec.Recorder(SyntheticSandboxd()),
        store=MemoryStore(),
        grant=gm.RUN_BUDGET,
        max_output_tokens=1,
    )
    assert gate._client(5.0)._transport._pool._ssl_context is sentinel


async def test_the_grant_is_the_run_cap_across_trials() -> None:
    """The spec's run grant is one budget for every trial of the run, reserved before
    each attempt; past it a trial latches ``budget`` and the run is exhausted."""
    r = await _run(grant=gm.Budget(3, gm.RUN_BUDGET.tokens), trial=None)
    trials = [r.gate.for_trial() for _ in range(2)]
    trials[0].start_trial("trial-0")
    trials[1].start_trial("trial-1")
    await trials[0].complete(_body())
    await trials[0].complete(_body())
    assert not trials[1].run_exhausted()
    await trials[1].complete(_body())
    assert trials[0].run_exhausted() and trials[1].run_exhausted()
    with pytest.raises(GateRefused) as info:
        await trials[1].complete(_body())
    assert info.value.code == "model_budget_exceeded" and len(r.chats()) == 3
    (latch,) = r.latches()
    assert (latch["trial_id"], latch["reason"]) == ("trial-1", "budget")
    assert not trials[0].state.latched
    over = gm.Budget(gm.RUN_BUDGET.requests + 1, gm.RUN_BUDGET.tokens)
    with pytest.raises(ValueError):
        ModelGate(
            provider="chutes",
            model=MODEL,
            key=KEY,
            recorder=r.gate.recorder,
            store=r.store,
            grant=over,
            max_output_tokens=1,
        )


def test_the_grant_and_trial_caps_come_from_the_spec() -> None:
    spec = json.loads(GOLDEN.read_text())["view"]["spec"]
    assert gm.grant_of(spec) == (gm.Budget(500, 20_000_000), gm.Budget(20_000, 400_000_000))


def test_the_td_gate_keeps_no_day_ledger() -> None:
    """No ``UsageLedger`` in the TD; the gate takes no ledger, day flag or base URL."""
    assert not hasattr(gm, "UsageLedger") and not hasattr(gm, "DAY_BUDGET")
    params = set(inspect.signature(ModelGate).parameters)
    assert not {"ledger", "daily", "base_url", "run_id", "clock"} & params


# --------------------------------------------------------------------- the metadata lookup


def _golden_models() -> tuple[dict, dict, dict[str, bytes]]:
    import base64

    view = json.loads(GOLDEN.read_text())["view"]
    records = [entry["record"] for entry in view["runner"]["records"]]
    accept = next(
        r["data"]
        for r in records
        if r["op"] == "model_call" and r["data"].get("purpose") == "models"
    )
    outcome = next(
        r["data"]
        for r in records
        if r["op"] == "model_call"
        and r["stage"] == "outcome"
        and r["data"]["call_id"] == accept["call_id"]
    )
    bodies = {sha: base64.b64decode(data) for sha, data in view["bodies"].items()}
    return accept, outcome, bodies


async def test_the_models_lookup_matches_the_metadata_fixture() -> None:
    """The one ``GET /v1/models`` without ``Authorization``, recorded as GT-01 records
    it (run-level, ``reserved`` 0/0, its canonical 36-byte request), both bodies stored, and
    the window parsed from the stored response."""
    golden_accept, golden_outcome, bodies = _golden_models()
    assert MODELS_BODY == bodies[golden_outcome["response_sha256"]]
    r = await _run(trial=None)
    window, call_id = await r.gate.lookup_context_window()
    assert window == 262_144
    (request,) = r.seen
    assert (request.method, str(request.url)) == ("GET", MODELS_URL)
    assert "authorization" not in request.headers and request.content == b""
    (accept,), (outcome,) = r.accepts(), r.outcomes()
    assert accept["call_id"] == outcome["call_id"] == call_id

    def without(data: dict, *names: str) -> dict:
        return {k: v for k, v in data.items() if k not in names}

    assert without(accept, "call_id") == without(golden_accept, "call_id")
    assert without(outcome, "call_id", "tls_peer_spki_sha256") == without(
        golden_outcome, "call_id", "tls_peer_spki_sha256"
    )
    request_body = bodies[golden_accept["request_sha256"]]
    assert request_body == gm.models_request("chutes") and len(request_body) == 36
    assert r.store.bodies == {
        ("model_request", golden_accept["request_sha256"]): request_body,
        ("model_response", golden_outcome["response_sha256"]): MODELS_BODY,
    }
    assert r.gate.bodies.summary() == {"count": 2, "bytes": 36 + len(MODELS_BODY)}
    assert r.charges(None) == {"requests": 0, "tokens": 0}  # a lookup is charged nothing


def _listing(*entries: dict) -> httpx.Response:
    return httpx.Response(
        200, json={"data": [{"id": "other/model", "context_length": 8}, *entries]}
    )


def _dropped(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadError("BODY-MARKER", request=request)


NO_WINDOW = {
    "missing": (lambda r: _listing(), ("completed", None)),
    "no-context-length": (
        lambda r: _listing({"id": MODEL, "context_length": None}),
        ("completed", None),
    ),
    "unavailable": (
        lambda r: httpx.Response(503, json={"detail": "BODY-MARKER"}),
        ("failed", "upstream_503"),
    ),
    "dropped": (_dropped, ("outcome_unknown", "model_provider_error")),
    "not-json": (lambda r: httpx.Response(200, content=b"BODY-MARKER"), ("completed", None)),
    "secret": (
        lambda r: _listing({"id": MODEL, "context_length": 262_144, "note": KEY}),
        ("failed", "secret_in_body"),
    ),
    # Output-limit substitutions: no other field stands in for context_length.
    "max-output-tokens": (
        lambda r: _listing({"id": MODEL, "max_output_tokens": 16_384}),
        ("completed", None),
    ),
    "max-completion-tokens": (
        lambda r: _listing({"id": MODEL, "max_completion_tokens": 16_384}),
        ("completed", None),
    ),
    "top-provider": (
        lambda r: _listing(
            {"id": MODEL, "top_provider": {"context_length": 262_144, "max_completion_tokens": 1}}
        ),
        ("completed", None),
    ),
    "context-window-alias": (
        lambda r: _listing({"id": MODEL, "context_window": 262_144}),
        ("completed", None),
    ),
    "string": (lambda r: _listing({"id": MODEL, "context_length": "262144"}), ("completed", None)),
    "float": (lambda r: _listing({"id": MODEL, "context_length": 262_144.0}), ("completed", None)),
    "zero": (lambda r: _listing({"id": MODEL, "context_length": 0}), ("completed", None)),
    "boolean": (lambda r: _listing({"id": MODEL, "context_length": True}), ("completed", None)),
}


@pytest.mark.parametrize("name", sorted(NO_WINDOW))
async def test_a_models_lookup_without_the_window_gives_none(name, caplog, monkeypatch) -> None:
    """A model missing from the list, listed without an integer ``context_length``, a list that
    cannot be read or a withheld one gives no window (the run then starts no trial); an output limit
    or any other field is never substituted, and there is no built-in fallback. The lookup is
    recorded either way, without the key. A 503 or no answer is resent as wire attempts of the one
    logical call, at most ``MAX_FETCH_ATTEMPTS`` (waits taken at once here)."""
    caplog.set_level(logging.WARNING)
    _scale_waits(monkeypatch, 0.0)
    handler, (status, error_code) = NO_WINDOW[name]
    r = await _run(models=handler, trial=None, max_output_tokens=16_384)
    window, call_id = await r.gate.lookup_context_window()
    assert window is None and call_id is not None and r.gate.context_window is None
    attempts = gm.MAX_FETCH_ATTEMPTS if name in ("unavailable", "dropped") else 1
    assert len(r.seen) == attempts
    assert all("authorization" not in request.headers for request in r.seen)
    accepts, outcomes = r.accepts(), r.outcomes()
    assert [a["wire_attempt"] for a in accepts] == list(range(1, attempts + 1))
    assert {a["logical_call_id"] for a in accepts} == {"models"}
    assert call_id == accepts[-1]["call_id"]
    assert {(o["status"], o["error_code"]) for o in outcomes} == {(status, error_code)}
    stored = status != "outcome_unknown" and error_code != "secret_in_body"
    assert r.stored_kinds() == (
        ["model_request", "model_response"] if stored else ["model_request"]
    )
    assert all("BODY-MARKER" not in line and KEY not in line for line in _gate_lines(caplog))


@pytest.mark.parametrize(
    "first",
    [[429], [503], [502, 504], [529], ["dropped"], [503, "dropped", 429, 502], [529, 529, 529]],
    ids=["429", "503", "502-504", "529", "no-answer", "four", "529x3"],
)
async def test_a_transient_models_answer_is_resent_and_the_completed_one_is_the_source(
    first, monkeypatch
) -> None:
    """Every Chutes run depends on the lookup (J13's TEE decision), so a 429, 502, 503, 504, 529 or
    no answer is sent again, as a new wire attempt of the logical call ``models`` (waits as
    ``retry_delay`` takes them, here at once), instead of stopping the run. The completed attempt's
    call is the one returned (run_limits' source), and nothing is charged."""
    _scale_waits(monkeypatch, 0.0)
    answers = list(first)

    def handler(request: httpx.Request) -> httpx.Response:
        if not answers:
            return httpx.Response(200, content=MODELS_BODY)
        answer = answers.pop(0)
        if answer == "dropped":
            raise httpx.ReadError("dropped", request=request)
        return httpx.Response(answer, json={"detail": "busy"}, headers={"Retry-After": "0"})

    r = await _run(models=handler, trial=None)
    window, call_id = await r.gate.lookup_context_window()
    assert window == 262_144
    accepts, outcomes = r.accepts(), r.outcomes()
    assert len(r.seen) == len(accepts) == len(outcomes) == len(first) + 1
    assert [a["wire_attempt"] for a in accepts] == list(range(1, len(first) + 2))
    assert {a["logical_call_id"] for a in accepts} == {"models"}
    assert {(a["trial_id"], a["attempt"]) for a in accepts} == {(None, None)}
    refused = [("outcome_unknown", None) if f == "dropped" else ("failed", f) for f in first]
    assert [(o["status"], o["http_status"]) for o in outcomes] == [*refused, ("completed", 200)]
    assert call_id == accepts[-1]["call_id"] == outcomes[-1]["call_id"]
    assert r.charges(None) == {"requests": 0, "tokens": 0}


async def test_a_models_lookup_is_not_resent_after_a_final_answer_or_past_its_budget() -> None:
    """A 404 is final (one attempt); a 503 whose wait (2 s, the first backoff) would pass the
    lookup's budget is not resent either."""
    gone = await _run(models=lambda request: httpx.Response(404), trial=None)
    assert await gone.gate.lookup_models() == (None, gone.accepts()[0]["call_id"])
    assert len(gone.seen) == 1
    busy = await _run(models=lambda request: httpx.Response(503), trial=None)
    body, call_id = await busy.gate.lookup_models(budget=1.0)
    assert body is None and call_id == busy.accepts()[0]["call_id"] and len(busy.seen) == 1
    assert gm.LOOKUP_RETRY_SECONDS == 120.0 and gm.MAX_FETCH_ATTEMPTS == 5


# -------------------------------------------------------------------------- trial boundaries


class Held:
    """A provider that answers only when released (a slow provider)."""

    def __init__(self, *, fail: bool = False) -> None:
        self.release = asyncio.Event()
        self.calls: list[httpx.Request] = []
        self.fail = fail

    async def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        await self.release.wait()
        if self.fail:
            raise httpx.ReadError("dropped", request=request)
        return _reply()


async def _in_flight(gate: ModelGate, up: Held) -> asyncio.Future:
    task = asyncio.ensure_future(gate.complete(_body()))
    for _ in range(500):
        if up.calls:
            break
        await asyncio.sleep(0.01)
    assert up.calls
    return task


async def test_finish_trial_stops_an_open_call_which_stays_unknown_and_latches() -> None:
    """Trial finalization stops a call the agent gave up on. The attempt is
    ``outcome_unknown`` with its full reservation, and the trial latches; the next trial's call
    goes through at once."""
    up = Held()
    r = await _run(up.handler)
    task = await _in_flight(r.gate, up)
    await r.gate.finish_trial()
    with pytest.raises(GateRefused) as info:
        await task
    assert info.value.code == "model_provider_error"
    (accept,), (outcome,) = r.accepts(), r.outcomes()
    assert outcome["status"] == "outcome_unknown"
    state = r.gate.state
    assert state.latched and state.latch_detail == "model_provider_error" and not state.sends
    assert state.trial_tokens == accept["reserved"]["tokens"]
    r.gate.start_trial("trial-2")
    up.release.set()
    await r.gate.complete(_body())
    assert r.gate.state.trial_id == "trial-2" and r.gate.state.trial_tokens == 15
    assert [o["status"] for o in r.outcomes()] == ["outcome_unknown", "completed"]


@pytest.mark.parametrize("fail", [False, True], ids=["late-reply", "late-failure"])
async def test_a_late_outcome_lands_only_in_its_own_trial(fail) -> None:
    """A call keeps the trial state it reserved in; its reply (or failure)
    arriving after the next trial's state is in place settles (or latches) only its own
    trial, and its records name its own trial."""
    up = Held(fail=fail)
    r = await _run(up.handler)
    task = await _in_flight(r.gate, up)
    first = r.gate.state
    r.gate.state = GateState(trial_id="trial-2", run=first.run)  # the race window
    up.release.set()
    (outcome,) = await asyncio.gather(task, return_exceptions=True)
    assert r.gate.state.trial_tokens == 0 and not r.gate.state.latched
    assert [a["trial_id"] for a in r.accepts()] == ["trial-1"]
    if fail:
        assert isinstance(outcome, GateRefused) and first.latched
        assert [o["status"] for o in r.outcomes()] == ["outcome_unknown"]
    else:
        assert first.trial_tokens == 15 and not first.latched
        assert [o["status"] for o in r.outcomes()] == ["completed"]
    assert r.gate.state.run_tokens == first.run_tokens  # run accounting is shared


async def test_start_trial_stops_a_previous_trials_open_call() -> None:
    up = Held()
    r = await _run(up.handler)
    task = await _in_flight(r.gate, up)
    first = r.gate.state
    r.gate.start_trial("trial-2")
    with pytest.raises(GateRefused):
        await asyncio.wait_for(task, 5)
    assert [o["status"] for o in r.outcomes()] == ["outcome_unknown"]
    assert first.sealed and first.latched and first.latch_detail == "model_provider_error"
    assert not r.gate.state.latched


async def test_finish_trial_without_an_open_call_does_not_latch() -> None:
    r = await _run()
    await r.gate.complete(_body())
    await r.gate.finish_trial()
    assert r.gate.state.sealed and not r.gate.state.latched
    assert [o["status"] for o in r.outcomes()] == ["completed"]


@pytest.mark.parametrize("queued", [1, 2])
async def test_requests_queued_at_finalization_are_refused_not_forwarded(queued) -> None:
    """Requests waiting behind an open call when the trial is finalized belong to that trial; none
    is forwarded or reserved, in it or in the next trial, and the next trial's own call is the only
    one in it."""
    up = Held()
    r = await _run(up.handler)
    first_task = await _in_flight(r.gate, up)
    first = r.gate.state
    queued_tasks = [asyncio.ensure_future(r.gate.complete(_body())) for _ in range(queued)]
    await asyncio.sleep(0.05)
    await r.gate.finish_trial(wait_seconds=0.5)
    assert not first.sends
    r.gate.start_trial("trial-2")
    await asyncio.sleep(0.1)
    up.release.set()
    outcomes = await asyncio.gather(first_task, *queued_tasks, return_exceptions=True)
    assert all(isinstance(o, GateRefused) for o in outcomes)
    assert [o.status for o in outcomes[1:]] == [401] * queued
    assert len(up.calls) == 1
    assert [a["trial_id"] for a in r.accepts()] == ["trial-1"]
    assert first.latched and first.trial_requests == 1
    assert r.gate.state.trial_tokens == 0 and not r.gate.state.latched
    await r.gate.complete(_body())
    assert r.gate.state.trial_tokens == 15
    assert [a["trial_id"] for a in r.accepts()] == ["trial-1", "trial-2"]


async def test_a_reply_already_received_at_finalization_still_counts_as_unknown() -> None:
    """Finalization is deterministic: a reply that has arrived but whose handler has not run at
    finalization is still ``outcome_unknown``; it is not stored or settled afterwards."""
    up = Held()
    r = await _run(up.handler)
    task = await _in_flight(r.gate, up)
    (send,) = r.gate.state.sends
    up.release.set()
    for _ in range(500):  # the upstream reply is in; the handler has not resumed yet
        if send.done():
            break
        await asyncio.sleep(0)
    assert send.done() and r.outcomes() == []
    await r.gate.finish_trial()
    with pytest.raises(GateRefused):
        await task
    assert [o["status"] for o in r.outcomes()] == ["outcome_unknown"]
    assert r.stored_kinds() == ["model_request"] and r.gate.state.latched


async def test_a_call_whose_caller_was_cancelled_is_unknown_and_latches() -> None:
    """A sent call abandoned by its own caller (a session's cancelled chat, say) has
    no outcome either: ``outcome_unknown``, and the trial latches."""
    up = Held()
    r = await _run(up.handler)
    task = await _in_flight(r.gate, up)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [o["status"] for o in r.outcomes()] == ["outcome_unknown"]
    assert not r.gate.state.sends and r.gate.state.open_calls == 0
    await r.gate.finish_trial()
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_provider_error"


async def test_a_sealed_trial_forwards_nothing() -> None:
    r = await _run()
    await r.gate.finish_trial()
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.status == 401 and r.seen == [] and r.accepts() == []
    assert r.gate.state.trial_requests == 0


async def test_the_end_of_the_agent_phase_latches_an_abandoned_call() -> None:
    """An open call when the agent phase ends was abandoned: unknown, latched; its later reply
    settles nothing, and every later forward is refused."""
    up = Held()
    r = await _run(up.handler)
    task = await _in_flight(r.gate, up)
    r.gate.end_agent_phase()
    up.release.set()
    with pytest.raises(GateRefused):
        await asyncio.wait_for(task, 5)
    assert [o["status"] for o in r.outcomes()] == ["outcome_unknown"]
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_provider_error"
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.status == 401 and len(up.calls) == 1 and len(r.accepts()) == 1
    await r.gate.finish_trial()
    assert r.gate.state.latched


async def test_the_end_of_the_agent_phase_without_an_open_call_does_not_latch() -> None:
    r = await _run()
    await r.gate.complete(_body())
    r.gate.end_agent_phase()
    assert r.gate.state.sealed and not r.gate.state.latched
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.status == 401 and len(r.chats()) == 1
    assert [o["status"] for o in r.outcomes()] == ["completed"]


@pytest.mark.parametrize("during", ["request store", "accept append"])
async def test_a_seal_while_the_attempt_is_written_sends_nothing(during) -> None:
    """On the plaintext path, the trial is sealed while the attempt's request body is stored, or
    while its accept is appended. Nothing is in ``sends`` and ``open_calls`` is 0 then, so the seal
    itself latches nothing. Nothing is sent: the accepted attempt is ``outcome_unknown`` (its
    reservation kept, as the shared settlement charges it) and the trial latches "the trial ended
    before the call was sent", naming no cause in the result."""
    r = await _run()
    gate = r.gate
    if during == "request store":
        real_put = r.store.put

        async def put(kind: str, data: bytes) -> None:
            if kind == "model_request":
                gate.end_agent_phase()
            await real_put(kind, data)

        r.store.put = put  # type: ignore[method-assign]
    else:
        real_append = gate.recorder.append

        async def append(record: Any) -> Any:
            kind, stage, data = record
            if (kind, stage, data.get("purpose")) == ("model_call", "accept", "chat"):
                gate.end_agent_phase()
            return await real_append(record)

        gate.recorder.append = append  # type: ignore[method-assign]
    with pytest.raises(GateRefused) as info:
        await gate.complete(_body())
    assert str(info.value) == "the trial ended before the call was sent"
    assert r.chats() == []  # nothing reached the provider
    (accept,) = r.accepts()
    assert [o["status"] for o in r.outcomes()] == ["outcome_unknown"]
    state = gate.state
    assert state.sealed and state.latched and state.latch_detail == "model_provider_error"
    assert state.latch_cause == gm.SEALED_BEFORE_SEND and state.named_cause is None
    assert state.open_calls == 0 and not state.sends
    assert r.charges() == {"requests": 1, "tokens": accept["reserved"]["tokens"]}
    with pytest.raises(GateRefused) as again:
        await gate.complete(_body())
    assert again.value.status == 401 and r.chats() == []


# ------------------------------------------------------ parallel trials and the loopback


async def test_the_run_cap_is_one_budget_across_concurrent_trials() -> None:
    """Of nine overlapping calls from three trials under a grant of five requests, exactly five
    are forwarded, and the trials' calls reach the provider at the same time."""
    open_calls = 0
    peak = 0

    async def slow(request: httpx.Request) -> httpx.Response:
        nonlocal open_calls, peak
        open_calls += 1
        peak = max(peak, open_calls)
        await asyncio.sleep(0.05)
        open_calls -= 1
        return _reply(usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2})

    r = await _run(slow, grant=gm.Budget(5, gm.RUN_BUDGET.tokens), trial=None)
    trials = [r.gate.for_trial() for _ in range(3)]
    for index, trial in enumerate(trials):
        trial.start_trial(f"trial-{index}")

    async def call(trial: ModelGate) -> str:
        try:
            await trial.complete(_body())
        except GateRefused as exc:
            return exc.code
        return "ok"

    outcomes = await asyncio.gather(*(call(t) for t in trials for _ in range(3)))
    assert outcomes.count("ok") == 5
    assert set(outcomes) == {"ok", "model_budget_exceeded"}
    assert trials[0].state.run is r.gate.state.run and r.gate.state.run.requests == 5
    assert peak >= 3 and len(r.chats()) == 5
    await r.gate.aclose()


async def test_each_trial_gate_has_its_own_loopback_path_and_its_delivered_bytes_stored() -> None:
    """Terminus-2 of each concurrent trial reaches its own trial gate on the run's one loopback
    server; an unknown trial path forwards nothing. The bytes the route sends differ from the
    provider's here, so each is stored as ``model_delivered`` and named by its outcome before
    the route answers."""
    answer = json.dumps(chat_reply(), indent=2).encode()
    r = await _run(chat=lambda request: httpx.Response(200, content=answer), trial=None)
    await r.gate.serve()
    trials = [r.gate.for_trial() for _ in range(2)]
    for index, trial in enumerate(trials):
        trial.start_trial(f"trial-{index}")
    delivered: list[bytes] = []
    # The first reply check imports the pinned LiteLLM (seconds, on a cold cache).
    async with httpx.AsyncClient(timeout=60) as http:
        for trial, count in zip(trials, (1, 2), strict=True):
            assert trial.url and trial.url != r.gate.url
            for _ in range(count):
                reply = await http.post(f"{trial.url}/chat/completions", json=_body())
                assert reply.status_code == 200
                delivered.append(reply.content)
        unknown = (r.gate.url or "").replace("/v1", "/t/unknown/v1")
        missing = await http.post(f"{unknown}/chat/completions", json=_body())
    assert missing.status_code == 404
    assert [r.gate.model_calls(f"trial-{i}")["calls"] for i in range(2)] == [1, 2]
    assert len(r.chats()) == 3
    for outcome, body in zip(r.outcomes(), delivered, strict=True):
        assert body != answer
        assert outcome["delivered"] == rec.digest_pair(body)
        assert r.store.bodies[("model_delivered", rec.sha256_hex(body))] == body
        assert r.store.bodies[("model_response", outcome["response_sha256"])] == answer
    await r.gate.aclose()


# ------------------------------------------------------------------- capacity retries


async def test_capacity_refusals_are_retried_past_five_attempts(monkeypatch) -> None:
    """No fixed attempt limit. Within the call's deadline seven refusals are
    retried and the eighth attempt completes; each attempt is one request and each refusal is
    charged 0 tokens."""
    _scale_waits(monkeypatch, 0.01)
    up = Statuses([429, 503, 429, 503, 429, 503, 429, 200])
    r = await _run(up.handler)
    data = await r.gate.complete(_body())
    assert data["usage"]["total_tokens"] == 15
    assert len(up.calls) == 8 and r.gate.state.trial_requests == 8
    assert [a["wire_attempt"] for a in r.accepts()] == list(range(1, 9))
    assert r.charges() == {"requests": 8, "tokens": 15}
    assert not r.gate.state.latched and r.gate.state.trial_tokens == 15


async def test_capacity_refusals_until_the_deadline_latch_before_it(monkeypatch, caplog) -> None:
    """Scaled (the 540 s deadline as 1.65 s, waits at 1/100): every attempt
    is refused with Retry-After 45 (a 30 s wait, 0.3 s here), so attempts start at about 0, 0.3,
    0.6, 0.9, 1.2 and 1.5 s. A seventh could not start before the deadline, so the sixth refusal
    latches at once. Every refusal is a stored ``failed`` outcome charged 0 tokens, and a resend
    is refused without a send."""
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    _scale_waits(monkeypatch, 0.01)
    monkeypatch.setattr(gm, "CALL_DEADLINE", 1.65)
    up = Statuses([429] * 20, retry_after="45")
    r = await _run(up.handler)
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert loop.time() - started < 1.65
    assert info.value.status == 502 and info.value.code == "model_provider_error"
    assert len(up.calls) == 6 and r.gate.state.trial_requests == 6
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_provider_error"
    assert [o["error_code"] for o in r.outcomes()] == ["upstream_429"] * 6
    assert r.charges() == {"requests": 6, "tokens": 0} and r.gate.state.trial_tokens == 0
    assert _other_lines(caplog) == [
        "model gate latched: trial trial-1: model_provider_error (upstream 429 after 6)"
    ]
    # Each 429 with Retry-After (45 s, held 30 s, 0.3 s here) holds the run as long as the
    # refused call's own wait; the call waits no longer for it.
    held = "model gate: the run holds new model calls for 0.3 s (trial trial-1: upstream 429, "
    assert _hold_lines(caplog) == [held + "Retry-After)"] * 6
    assert r.gate.state.latch_cause == "upstream 429 after 6"
    assert r.gate.state.overloaded_cause is None  # only a 529's cause is named in the result
    with pytest.raises(GateRefused) as again:
        await r.gate.complete(_body())
    assert again.value.status == 401 and len(up.calls) == 6


async def test_a_persistent_529_latches_after_the_deadline_naming_529(monkeypatch, caplog) -> None:
    """Scaled as the 429 case above (the 540 s deadline as 1.65 s, waits at 1/100, Retry-After 45):
    Chutes answers 529 to every attempt. Six attempts start before the deadline, each a stored
    ``failed`` outcome charged 0 tokens; the sixth 529 latches the trial, whose cause names 529 in
    the runner journal and in the trial result's message (the batch's one re-run is for such a
    trial only). A resend after the latch is refused without a send."""
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    _scale_waits(monkeypatch, 0.01)
    monkeypatch.setattr(gm, "CALL_DEADLINE", 1.65)
    up = Statuses([529] * 20, retry_after="45")
    r = await _run(up.handler)
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert loop.time() - started < 1.65
    assert info.value.status == 502 and info.value.code == "model_provider_error"
    assert str(info.value) == "upstream answered 529"
    assert len(up.calls) == 6 and r.gate.state.trial_requests == 6
    state = r.gate.state
    assert state.latched and state.latch_detail == "model_provider_error"
    assert [o["error_code"] for o in r.outcomes()] == ["upstream_529"] * 6
    assert len({a["logical_call_id"] for a in r.accepts()}) == 1
    assert r.charges() == {"requests": 6, "tokens": 0} and state.trial_tokens == 0
    assert not r.latches()  # a provider error: no trial_latch record (rule 3a's input)
    assert _other_lines(caplog) == [
        "model gate latched: trial trial-1: model_provider_error (upstream 529 after 6)"
    ]
    assert len(_hold_lines(caplog)) == 6  # each 529 with Retry-After holds the run
    assert state.latch_cause == state.overloaded_cause == "upstream 529 after 6"
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=state.latched,
            gate_detail=state.latch_detail,
            gate_note=state.latch_note,
            gate_cause=state.overloaded_cause,
        )
    )
    assert claim.cls == "failed"
    assert claim.detail[0] == {
        "source": "runner",
        "code": "model_provider_error",
        "sandbox_id": None,
        "seq": None,
        "message": "the model gate latched: upstream 529 after 6",
    }
    with pytest.raises(GateRefused) as again:
        await r.gate.complete(_body())
    assert again.value.status == 401 and len(up.calls) == 6


@pytest.mark.parametrize("status", [429, 502, 503, 504])
async def test_a_persistent_resent_refusal_latches_after_the_deadline_naming_it(
    monkeypatch, caplog, status
) -> None:
    """Scaled as the 529 case above: the provider answers ``status`` to every attempt. Six attempts
    start before the deadline; the sixth latches the trial, and the trial result's message names the
    cause in the 529's form ("the model gate latched: upstream <status> after 6"). A 429 or 503 is
    charged 0 tokens, a 502 or 504 its reservation."""
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    _scale_waits(monkeypatch, 0.01)
    monkeypatch.setattr(gm, "CALL_DEADLINE", 1.65)
    up = Statuses([status] * 20, retry_after="45")
    r = await _run(up.handler)
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert str(info.value) == f"upstream answered {status}"
    assert len(up.calls) == 6
    state = r.gate.state
    cause = f"upstream {status} after 6"
    assert _other_lines(caplog) == [
        f"model gate latched: trial trial-1: model_provider_error ({cause})"
    ]
    assert len(_hold_lines(caplog)) == (6 if status == 429 else 0)  # a 429 holds the run
    assert state.latch_cause == state.resent_cause == state.named_cause == cause
    assert state.overloaded_cause is None and state.instance_failure_cause is None
    assert not r.latches()
    if status in gm.ss.KNOWN_REFUSAL_STATUSES:
        assert r.charges() == {"requests": 6, "tokens": 0} and state.trial_tokens == 0
    else:
        assert state.trial_tokens > 0
        assert r.charges() == {"requests": 6, "tokens": state.trial_tokens}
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
    assert claim.detail[0]["message"] == f"the model gate latched: upstream {status} after 6"


async def test_a_529_whose_wait_would_pass_the_deadline_latches_at_once(monkeypatch) -> None:
    """A 529 answered with less than one wait (2 s, the first backoff) left before the 540 s
    deadline latches without a resend, as a 429 does; the cause names the one attempt."""
    up = Statuses([529, 200], retry_after=None)
    monkeypatch.setattr(gm, "CALL_DEADLINE", 1.0)
    r = await _run(up.handler)
    with pytest.raises(GateRefused):
        await r.gate.complete(_body())
    assert len(up.calls) == 1 and r.gate.state.overloaded_cause == "upstream 529 after 1"
    assert r.charges() == {"requests": 1, "tokens": 0}


async def test_a_call_ends_by_its_deadline_before_the_clients_timeout(monkeypatch) -> None:
    """On the loopback route, scaled (the 540 s deadline as 1.5 s, waits at 1/100, the pinned
    client's 600 s timeout as 2.5 s). The provider refuses the first attempt and would answer the
    second only after 3 s. The deadline cuts the second attempt, ``outcome_unknown`` with its
    reservation, so the client gets the latch's 502 before its own timeout, and the harness's resend
    is refused (401) without a send."""
    _scale_waits(monkeypatch, 0.01)
    monkeypatch.setattr(gm, "CALL_DEADLINE", 1.5)
    sends = 0

    async def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal sends
        sends += 1
        if sends == 1:
            return httpx.Response(429, headers={"Retry-After": "1"}, json={"detail": "capacity"})
        await asyncio.sleep(3)
        return _reply()

    r = await _run(upstream)
    await r.gate.serve()
    outcomes: list[int | str] = []
    async with httpx.AsyncClient(timeout=2.5) as client:
        for _ in range(2):  # the call, then the harness's resend (Harbor's LiteLLM.call retry)
            try:
                reply = await client.post(f"{r.gate.url}/chat/completions", json=_body())
            except httpx.TimeoutException:
                outcomes.append("client timeout")
            else:
                outcomes.append(reply.status_code)
    assert outcomes == [502, 401] and sends == 2
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_provider_error"
    assert [o["status"] for o in r.outcomes()] == ["failed", "outcome_unknown"]
    second = r.accepts()[1]["reserved"]["tokens"]
    assert r.gate.state.trial_requests == 2 and r.gate.state.trial_tokens == second
    assert r.charges() == {"requests": 2, "tokens": second}
    await r.gate.aclose()


@pytest.mark.parametrize("status", [400, 404, 409, 451])
async def test_any_other_error_status_latches_at_once(status) -> None:
    """Negative: only 429, 502, 503, 504 and 529 are resent, and on the plaintext path every other
    5xx (``test_a_plaintext_5xx_is_resent_after_the_backoff``); any other status is a ``failed``
    outcome (its body stored) that latches on the first attempt and keeps its reservation, and its
    result names no cause."""
    up = Statuses([status, 200])
    r = await _run(up.handler)
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.code == "model_provider_error" and len(up.calls) == 1
    assert r.gate.state.latched and r.gate.state.trial_requests == 1
    (accept,), (outcome,) = r.accepts(), r.outcomes()
    assert (outcome["status"], outcome["error_code"]) == ("failed", f"upstream_{status}")
    assert ("model_response", outcome["response_sha256"]) in r.store.bodies
    assert r.gate.state.trial_tokens == accept["reserved"]["tokens"]
    assert r.charges()["tokens"] == accept["reserved"]["tokens"]
    assert r.gate.state.latch_cause == f"upstream {status}"
    assert r.gate.state.overloaded_cause is None and r.gate.state.fault_cause is None
    # Named (the model's own refusal; scored), not a provider latch.
    assert r.gate.state.named_cause == r.gate.state.refusal_cause == f"upstream {status}"
    assert not r.gate.state.provider_latched


# ----------------------------------- a plaintext 5xx and a request not sent are resent, then named


def _claim_message(state: GateState) -> str:
    """The trial result's ``model_provider_error`` message for the gate's latch (harbor_run's)."""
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
    (item,) = [d for d in claim.detail if d["code"] == "model_provider_error"]
    return item["message"]


def _instant(waits: list[float]):
    """The gate's sleep, taken at once; each wait it was asked for is kept."""

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    return sleep


@pytest.mark.parametrize("status", [500, 501, 505, 520, 530, 599])
async def test_a_plaintext_5xx_is_resent_after_the_backoff(status) -> None:
    """On the plaintext path (non-TEE Chutes models, OpenRouter) a 5xx other than 502, 503, 504 and
    529 is a ``failed`` outcome with its stored body that keeps its reservation (it may have been
    processed, as a 502), and the call is sent again, the same bytes as the next wire attempt of its
    logical call, after the backoff (2 s, then 4 s); it then completes and nothing latches."""
    up = Statuses([status, status, 200], retry_after=None)
    waits: list[float] = []
    r = await _run(up.handler, sleep=_instant(waits))
    data = await r.gate.complete(_body())
    assert data["choices"] and len(up.calls) == 3 and len(set(up.calls)) == 1
    assert waits == [2.0, 4.0] and not r.gate.state.latched
    accepts, outcomes = r.accepts(), r.outcomes()
    assert [a["wire_attempt"] for a in accepts] == [1, 2, 3]
    assert len({a["logical_call_id"] for a in accepts}) == 1
    assert [(o["status"], o["http_status"], o["error_code"]) for o in outcomes] == [
        ("failed", status, f"upstream_{status}"),
        ("failed", status, f"upstream_{status}"),
        ("completed", 200, None),
    ]
    assert all(("model_response", o["response_sha256"]) in r.store.bodies for o in outcomes)
    kept = 2 * accepts[0]["reserved"]["tokens"]
    assert r.gate.state.trial_tokens == kept + 15 == r.charges()["tokens"]
    assert r.gate.state.trial_requests == 3 == r.charges()["requests"]


@pytest.mark.parametrize("status", [500, 520])
async def test_a_plaintext_5xx_that_stays_latches_after_the_resend_bound_naming_it(status) -> None:
    """A call still answered so after ``MAX_PROMPT_RETRIES`` resends (6: seven attempts, waits 2,
    4, 8, 16, 30 and 30 s) latches standing on it, in the fixed form "upstream <S> after 7", which
    the trial result's message names (``fault_cause``); ``one_rerun_v2`` re-runs it."""
    from chutes_sandboxes import batch_rules as br

    up = Statuses([status] * 10, retry_after=None)
    waits: list[float] = []
    r = await _run(up.handler, sleep=_instant(waits))
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.code == "model_provider_error" and len(up.calls) == gm.MAX_PROMPT_RETRIES + 1
    assert waits == [2.0, 4.0, 8.0, 16.0, 30.0, 30.0]
    cause = f"upstream {status} after 7"
    state = r.gate.state
    assert state.latch_cause == state.fault_cause == state.named_cause == cause
    assert state.overloaded_cause is None and state.resent_cause is None
    message = _claim_message(state)
    assert message == f"the model gate latched: {cause}"
    assert br.RERUN_FAULT_V2.fullmatch(message) and not br.RERUN_INSTANCE.fullmatch(message)


@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ConnectTimeout, httpx.WriteError])
async def test_a_plaintext_request_that_could_not_be_sent_is_resent_after_the_backoff(
    error,
) -> None:
    """The connect fails, or a write of the request does: nothing reached the
    provider. The attempt is ``outcome_unknown`` (nothing received) with the error code
    ``request_not_sent`` and no latch, and the call is sent again after the backoff; it then
    completes."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if len(calls) == 1:
            raise error("refused", request=request)
        return _reply()

    waits: list[float] = []
    r = await _run(handler, sleep=_instant(waits))
    data = await r.gate.complete(_body())
    assert data["choices"] and len(calls) == 2 and waits == [2.0]
    assert not r.gate.state.latched
    first, second = r.outcomes()
    assert (first["status"], first["error_code"]) == ("outcome_unknown", "request_not_sent")
    assert first["response_received"] is False and first["http_status"] is None
    assert second["status"] == "completed"
    assert [a["wire_attempt"] for a in r.accepts()] == [1, 2]


async def test_a_plaintext_request_never_sent_latches_after_the_resend_bound_naming_it() -> None:
    """Every attempt's connect fails: seven attempts, then the latch "the request could not be
    sent after 7", named (``fault_cause``); ``one_rerun_v2`` re-runs it, v1 does not."""
    from chutes_sandboxes import batch_rules as br

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    waits: list[float] = []
    r = await _run(handler, sleep=_instant(waits))
    with pytest.raises(GateRefused):
        await r.gate.complete(_body())
    state = r.gate.state
    cause = "the request could not be sent after 7"
    assert state.latch_cause == state.fault_cause == state.named_cause == cause
    assert len(r.outcomes()) == 7 and {o["error_code"] for o in r.outcomes()} == {
        "request_not_sent"
    }
    message = _claim_message(state)
    trial = {
        "id": "t",
        "state": "finished",
        "sandboxes": [],
        "result": {
            "class": "failed",
            "detail": [{"source": "runner", "code": "model_provider_error", "message": message}],
        },
    }
    assert br.rerun_decision(trial, None, br.RERUN_TWO)[:2] == (True, "instance_failure")
    assert br.rerun_decision(trial, None, br.RERUN_ONE)[:2] == (False, None)


async def test_the_trial_ending_while_a_request_not_sent_waits_latches_it_final() -> None:
    """The trial ends while a call whose request could not be sent waits out its backoff: nothing
    more is sent, and the latch names it in the retry wait's form, which stays final in every
    rule (as a 529's does)."""
    from chutes_sandboxes import batch_rules as br

    clock = VirtualClock()

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    r = await _run(handler, monotonic=clock, sleep=clock.sleep)
    call = asyncio.ensure_future(r.gate.complete(_body()))
    await _until(lambda: r.gate.state.retrying)
    assert r.gate.state.retrying == gm.NOT_SENT
    await r.gate.finish_trial()
    with pytest.raises(GateRefused):
        await asyncio.wait_for(call, 5)
    cause = "the request could not be sent; the trial ended during the retry wait"
    assert r.gate.state.named_cause == r.gate.state.fault_cause == cause
    assert len(r.outcomes()) == 1
    message = f"the model gate latched: {cause}"
    assert not br.RERUN_FAULT_V2.fullmatch(message)


async def test_a_request_delivered_whole_is_never_sent_again() -> None:
    """A send fault never duplicates a delivered request, over real loopback sockets
    through the gate's own transport stack: a first connect that is refused (nothing listening)
    is sent again after the backoff to the server, which answers; a server that reads the whole
    request and closes without a reply gets that one request only, and the call latches unnamed,
    its outcome unknown."""
    received: list[int] = []

    async def answer(reader, writer, reply: bool) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        length = next(
            int(line.split(b":")[1])
            for line in head.split(b"\r\n")
            if line.lower().startswith(b"content-length:")
        )
        await reader.readexactly(length)
        received.append(length)
        if reply:
            body = json.dumps(chat_reply()).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        writer.close()

    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    refused_port = closed.getsockname()[1]
    closed.close()  # nothing listens there: the connect is refused
    for reply in (True, False):
        received.clear()
        server = await asyncio.start_server(
            lambda r_, w_, reply=reply: answer(r_, w_, reply), "127.0.0.1", 0
        )
        ports = (
            [refused_port, server.sockets[0].getsockname()[1]]
            if reply
            else [server.sockets[0].getsockname()[1]]
        )
        waits: list[float] = []
        r = await _run(transport=lambda ports=ports: _Loopback(ports), sleep=_instant(waits))
        try:
            if reply:
                data = await r.gate.complete(_body())
                assert data["choices"] and waits == [2.0] and len(received) == 1
                assert [o["error_code"] for o in r.outcomes()] == ["request_not_sent", None]
            else:
                with pytest.raises(GateRefused):
                    await r.gate.complete(_body())
                assert len(received) == 1 and waits == []
                (outcome,) = r.outcomes()
                assert (outcome["status"], outcome["error_code"]) == (
                    "outcome_unknown",
                    "model_provider_error",
                )
                # Named, and still never sent again.
                assert r.gate.state.latched
                assert r.gate.state.named_cause == "no complete reply (RemoteProtocolError)"
        finally:
            server.close()
            await server.wait_closed()


@pytest.mark.parametrize(
    "event, error, ends",
    [
        ("http11.send_request_body.failed", httpx.ReadError, (False, True)),
        ("http11.send_request_headers.failed", httpx.RemoteProtocolError, (False, True)),
        ("http11.send_request_body.complete", httpx.ReadError, (True, False)),
        ("http11.send_request_body.complete", httpx.ConnectError, (False, True)),
    ],
)
async def test_a_write_failure_httpcore_traces_is_not_sent_whatever_error_follows(
    event, error, ends
) -> None:
    """httpcore drops a ``WriteError`` while it writes the request and reads on, so the error
    ``_exchange`` sees is the read's; the write's failure shows only in the ``trace`` extension's
    ``send_request_headers``/``send_request_body`` ``failed`` event. With that event the attempt is
    "not sent" (never wholly written: resent); with the body written whole the same read error is
    the connection that ended before a reply (never resent). A failed connect is "not sent" whatever
    the trace says."""

    async def handler(request: httpx.Request) -> httpx.Response:
        trace = request.extensions["trace"]
        await trace("http11.send_request_headers.started", {})
        await trace(event, {"exception": httpx.WriteError("reset")} if "failed" in event else {})
        if error is httpx.RemoteProtocolError:
            raise error(gm.NOT_ANSWERED, request=request)
        raise error("reset", request=request)

    r = await _run(trial=None, transport=httpx.MockTransport(handler))
    with pytest.raises(gm._NoResponse) as info:
        await r.gate._exchange("POST", "https://llm.chutes.ai/v1/x", b"x", {}, 10)
    assert (info.value.before_reply, info.value.unsent) == ends


class _Loopback(httpx.AsyncBaseTransport):
    """The gate's real HTTP stack (``httpx.AsyncHTTPTransport``, the trace extension included)
    with each wire attempt sent, in plain HTTP, to the next of ``ports`` on 127.0.0.1 (the last
    one again once they run out)."""

    def __init__(self, ports: list[int]) -> None:
        self.ports = ports
        self.inner = httpx.AsyncHTTPTransport(retries=0)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        port = self.ports.pop(0) if len(self.ports) > 1 else self.ports[0]
        request.url = request.url.copy_with(scheme="http", host="127.0.0.1", port=port)
        return await self.inner.handle_async_request(request)


@pytest.mark.parametrize("status", [429, 529])
@pytest.mark.parametrize("end", ["finish_trial", "end_agent_phase"])
async def test_the_trial_ending_during_a_retry_wait_latches_and_sends_nothing_more(
    end, status, caplog
) -> None:
    """The trial ends while a refused call waits to resend. The wait stops at once, nothing more is
    sent and the trial latches. The refusal is a known outcome with its body stored, so the chain
    charges it 0 tokens and the gate agrees. For Chutes' 529 the result names the cause, through
    ``overloaded_cause``; a 429's is named too, in the same form, through ``resent_cause``."""
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    up = Statuses([status, 200], retry_after="30")
    r = await _run(up.handler)
    task = asyncio.ensure_future(r.gate.complete(_body()))
    for _ in range(500):
        if r.gate.state.retrying:
            break
        await asyncio.sleep(0.01)
    state = r.gate.state
    assert state.retrying == f"upstream {status}" and len(up.calls) == 1
    if end == "finish_trial":
        await r.gate.finish_trial()
    else:
        r.gate.end_agent_phase()
    with pytest.raises(GateRefused) as info:
        await asyncio.wait_for(task, 5)
    assert info.value.code == "model_provider_error" and len(up.calls) == 1
    assert state.latched and state.latch_detail == "model_provider_error" and not state.sends
    assert [o["error_code"] for o in r.outcomes()] == [f"upstream_{status}"]
    assert state.trial_requests == 1 and state.trial_tokens == 0
    assert r.charges() == {"requests": 1, "tokens": 0}
    cause = f"upstream {status}; the trial ended during the retry wait"
    assert _other_lines(caplog) == [
        f"model gate latched: trial trial-1: model_provider_error ({cause})"
    ]
    assert _hold_lines(caplog) == [  # Retry-After 30 holds the run 30 s
        "model gate: the run holds new model calls for 30.0 s "
        f"(trial trial-1: upstream {status}, Retry-After)"
    ]
    assert state.latch_cause == cause
    assert state.overloaded_cause == (cause if status == 529 else None)
    assert state.resent_cause == (cause if status != 529 else None)
    assert state.named_cause == cause


async def test_a_retry_the_budget_cannot_cover_latches_budget_exceeded(monkeypatch) -> None:
    """A resend is reserved like any attempt; when the trial's caps cannot
    cover it nothing more is sent and the trial latches ``budget`` naming the logical call."""
    _scale_waits(monkeypatch, 0.01)
    up = Statuses([429, 429, 429])
    r = await _run(up.handler, trial_cap=gm.Budget(2, TRIAL_BUDGET.tokens))
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.code == "model_budget_exceeded" and len(up.calls) == 2
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_budget_exceeded"
    (latch,) = r.latches()
    assert latch["reason"] == "budget"
    assert latch["logical_call_id"] == r.accepts()[0]["logical_call_id"]
    assert r.gate.state.trial_requests == 2 and r.gate.state.trial_tokens == 0


@pytest.mark.parametrize(
    ("header", "attempt", "delay"),
    [
        (None, 1, 2.0),
        (None, 2, 4.0),
        (None, 3, 8.0),
        (None, 4, 16.0),
        (None, 5, 30.0),
        (None, 40, 30.0),
        ("7", 1, 7.0),
        ("9", 3, 9.0),
        ("0", 1, 2.0),
        ("0", 4, 16.0),
        ("1.5", 2, 4.0),
        ("120", 1, 30.0),
        ("Wed, 21 Oct 2026 07:28:00 GMT", 2, 7.0),
        ("Wed, 21 Oct 2026 07:28:00 -0000", 2, 7.0),
        ("Wed, 21 Oct 2026 07:29:00 GMT", 1, 30.0),
        ("Wed, 21 Oct 2026 07:27:55 GMT", 2, 4.0),
        ("Wed, 21 Oct 2026 07:27:00 GMT", 3, 8.0),
        ("Wed, 32 Oct 2026 07:28:00 GMT", 2, 4.0),
        ("soon", 1, 2.0),
        ("-3", 1, 2.0),
        ("nan", 3, 8.0),
    ],
)
def test_the_retry_wait_honours_retry_after_in_either_form_up_to_30_seconds(
    header, attempt, delay
) -> None:
    """``Retry-After`` as delta-seconds or as an HTTP date (here 7:27:53 GMT is now), floored at the
    backoff, 2, 4, 8 and 16 s after attempts 1 to 4 and 30 s after every later one, and at most
    30 s."""
    headers = {} if header is None else {"Retry-After": header}
    now = datetime(2026, 10, 21, 7, 27, 53, tzinfo=UTC)
    assert gm.retry_delay(httpx.Response(429, headers=headers), attempt, now=now) == delay
    assert gm.retry_delay_from(429, header, attempt, now=now) == delay


async def test_an_http_date_retry_after_is_honoured_by_the_gate(monkeypatch) -> None:
    """Waits at 1/100: refusals whose Retry-After is an HTTP date about
    20 s ahead wait until it (about 0.2 s each here), not the 2 s and 4 s backoff."""
    _scale_waits(monkeypatch, 0.01)
    ahead = format_datetime(datetime.now(UTC) + timedelta(seconds=21), usegmt=True)
    up = Statuses([429, 503, 200], retry_after=ahead)
    r = await _run(up.handler)
    loop = asyncio.get_running_loop()
    started = loop.time()
    data = await r.gate.complete(_body())
    assert loop.time() - started >= 0.35
    assert data["usage"]["total_tokens"] == 15 and len(up.calls) == 3
    assert not r.gate.state.latched and r.gate.state.trial_requests == 3


@pytest.mark.parametrize("retry_after", ["0", "passed"])
async def test_a_zero_or_passed_retry_after_waits_the_backoff_until_the_deadline(
    monkeypatch, retry_after
) -> None:
    """Scaled 1/100 (the 540 s deadline as 5.4 s): every attempt is refused with Retry-After 0, or
    an HTTP date already passed. Each wait is floored at its attempt's backoff, so there are at most
    21 sends, never a tight loop, each before the deadline; the call latches
    ``model_provider_error`` within one wait of the deadline, never ``model_budget_exceeded``, and
    every refusal is charged 0 tokens."""
    factor = 0.01
    _scale_waits(monkeypatch, factor, deadline=True)
    if retry_after == "passed":
        retry_after = format_datetime(datetime.now(UTC) - timedelta(seconds=30), usegmt=True)
    up = Statuses([429] * 600, retry_after=retry_after)
    loop = asyncio.get_running_loop()
    sent: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(loop.time())
        return up.handler(request)

    r = await _run(handler)
    started = loop.time()
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    elapsed = loop.time() - started
    assert info.value.code == "model_provider_error"
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_provider_error"
    assert len(sent) <= 21
    gaps = [later - earlier for earlier, later in zip(sent, sent[1:], strict=False)]
    floors = [min(2.0 ** min(attempt, 5), 30.0) * factor for attempt in range(1, len(sent))]
    assert all(gap >= floor - 1e-6 for gap, floor in zip(gaps, floors, strict=True))
    assert sent[-1] - started < gm.CALL_DEADLINE
    assert elapsed >= gm.CALL_DEADLINE - gm.RETRY_WAIT_CAP * factor
    assert [o["error_code"] for o in r.outcomes()] == ["upstream_429"] * len(sent)
    assert r.gate.state.trial_requests == len(sent) and r.gate.state.trial_tokens == 0
    assert r.charges() == {"requests": len(sent), "tokens": 0}


async def test_a_trial_refused_once_per_call_runs_to_its_real_usage_cap(monkeypatch) -> None:
    """Scaled 1/20: every call is refused once with 429 and then completes. Each prompt is about
    20 KB, so each attempt reserves about 21,000 tokens (max_tokens 410), and each completion uses
    5,000 tokens, against a 1M-token trial cap. Each refusal settles to 0 tokens, so the trial runs
    until its real usage leaves no room for one more prompt: 196 calls and 980,000 tokens. The
    gate's counters and the chain's charges agree."""
    _scale_waits(monkeypatch, 0.0)
    sends = 0

    def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal sends
        sends += 1
        if sends % 2:
            return httpx.Response(429, json={"detail": "capacity"})
        usage = {"prompt_tokens": 4_800, "completion_tokens": 200, "total_tokens": 5_000}
        return _reply(content="Done.", usage=usage)

    r = await _run(
        upstream,
        trial_cap=gm.Budget(TRIAL_BUDGET.requests, 1_000_000),
        max_output_tokens=410,
    )
    body = _body(messages=[{"role": "user", "content": "x" * 20_000}])
    completed = 0
    with pytest.raises(GateRefused) as info:
        while True:
            await r.gate.complete(body)
            completed += 1
    assert info.value.code == "model_budget_exceeded"
    real = 5_000 * completed
    assert completed == 196 and sends == 2 * completed
    reserve = r.accepts()[0]["reserved"]["tokens"]
    assert 1_000_000 - real - (reserve - 410) < 1  # no room for one more prompt
    assert r.charges() == {"requests": sends, "tokens": real}
    state = r.gate.state
    assert state.trial_tokens == state.run_tokens == real
    assert state.trial_requests == state.run_requests == sends


async def test_an_unknown_outcome_after_a_refusal_keeps_its_full_reservation(monkeypatch) -> None:
    """The refusal is charged 0 tokens, but the next attempt fails in transport,
    ``outcome_unknown``: it keeps its full reservation and latches."""
    _scale_waits(monkeypatch, 0.01)
    sends = 0

    def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal sends
        sends += 1
        if sends == 1:
            return httpx.Response(503, json={"detail": "capacity"})
        raise httpx.ReadError("dropped", request=request)

    r = await _run(upstream)
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(_body())
    assert info.value.code == "model_provider_error" and sends == 2
    assert r.gate.state.latched and r.gate.state.latch_detail == "model_provider_error"
    assert [o["status"] for o in r.outcomes()] == ["failed", "outcome_unknown"]
    reserve = r.accepts()[1]["reserved"]["tokens"]
    assert r.gate.state.trial_tokens == r.gate.state.run_tokens == reserve
    assert r.charges() == {"requests": 2, "tokens": reserve}


LATCHES = {
    "status": (lambda r: httpx.Response(400, json={"error": "BODY-MARKER"}), "upstream 400"),
    "exception": (_dropped, "no complete reply (ReadError)"),
    "unusable-200": (
        lambda r: httpx.Response(200, json={"error": {"message": "BODY-MARKER"}}),
        "upstream 200: sent an error object",
    ),
}


@pytest.mark.parametrize("name", sorted(LATCHES))
async def test_a_latch_writes_one_journal_line_naming_the_trial_and_the_cause(caplog, name) -> None:
    """A latch writes one runner journal line with the trial id and the upstream
    status or exception class, never the body, the key or the prompt. Later refusals and the
    trial's finalization write nothing more."""
    handler, cause = LATCHES[name]
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    r = await _run(handler)
    body = _body(messages=[{"role": "user", "content": "PROMPT-MARKER"}])
    with pytest.raises(GateRefused):
        await r.gate.complete(body)
    with pytest.raises(GateRefused):
        await r.gate.complete(body)
    await r.gate.finish_trial()
    lines = _gate_lines(caplog)
    assert lines == [f"model gate latched: trial trial-1: model_provider_error ({cause})"]
    text = "\n".join(lines) + json.dumps(r.sink.records)
    assert "BODY-MARKER" not in text and "PROMPT-MARKER" not in text and KEY not in text


async def test_a_budget_latch_writes_its_journal_line_too(caplog) -> None:
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    r = await _run()
    r.gate.state.trial_requests = TRIAL_BUDGET.requests
    with pytest.raises(GateRefused):
        await r.gate.complete(_body())
    assert _gate_lines(caplog) == [
        "model gate latched: trial trial-1: model_budget_exceeded (budget)"
    ]
    assert [latch["reason"] for latch in r.latches()] == ["budget"]


# ------------------------------------------------ the budgets are runaway guards


def test_the_budgets_are_runaway_guards() -> None:
    """Per trial 500 requests and 20M tokens; per run at most 20,000 and 400M (the
    spec's grant)."""
    assert (gm.TRIAL_BUDGET, gm.RUN_BUDGET) == (
        gm.Budget(500, 20_000_000),
        gm.Budget(20_000, 400_000_000),
    )


async def test_a_trial_past_the_old_caps_is_still_forwarded_in_full() -> None:
    """Twelve near-window Terminus-2 turns of 120,000 tokens each (1.44M)
    are each forwarded with the full max_tokens, and the trial does not latch."""
    usage = {"prompt_tokens": 115_000, "completion_tokens": 5_000, "total_tokens": 120_000}
    r = await _run(chat=lambda request: _reply(usage=usage))
    for _ in range(12):
        await r.gate.complete(_body())
    assert [json.loads(c.content)["max_tokens"] for c in r.chats()] == [16_384] * 12
    assert r.gate.state.trial_tokens == 1_440_000 and r.gate.state.trial_requests == 12
    assert not r.gate.state.latched
    assert [o["status"] for o in r.outcomes()] == ["completed"] * 12


# ------------------------------------------------------------ the run-wide Retry-After hold
# On a 429 or 529 with Retry-After, a run-wide hold of new calls, honoured by every trial's gate;
# never past a call's deadline, never cutting a call already sent, bounded as every wait is.


@pytest.mark.parametrize(
    ("header", "seconds"),
    [
        (None, 0.0),
        ("", 0.0),
        ("0", 0.0),
        ("-3", 0.0),
        ("nan", 0.0),
        ("soon", 0.0),
        ("1.5", 1.5),
        ("7", 7.0),
        ("30", 30.0),
        ("120", 30.0),
        ("inf", 30.0),
        ("Wed, 21 Oct 2026 07:28:00 GMT", 7.0),
        ("Wed, 21 Oct 2026 07:30:00 GMT", 30.0),
        ("Wed, 21 Oct 2026 07:27:00 GMT", 0.0),
    ],
)
def test_the_hold_is_the_retry_after_bounded_as_every_wait(header, seconds) -> None:
    """``run_hold_seconds``: delta-seconds or an HTTP date (7:27:53 GMT is now), at most
    ``RETRY_WAIT_CAP`` (30 s); none when the header names no wait. No backoff floor (the other
    trials were refused nothing). Only a 429 or a 529 holds the run."""
    now = datetime(2026, 10, 21, 7, 27, 53, tzinfo=UTC)
    assert gm.run_hold_seconds(header, now=now) == seconds
    assert gm.HOLD_STATUSES == frozenset({429, 529}) and gm.RETRY_WAIT_CAP == 30.0


class VirtualClock:
    """The gate's call-path clock and sleep (``ModelGate(monotonic=, sleep=)``) on virtual
    seconds that only the test moves (``advance``): a sleeper wakes once the time reaches its end.
    Nothing measures the wall clock, so these tests decide by order and virtual time alone,
    whatever the host's load."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleepers: list[tuple[float, asyncio.Future[None]]] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        future = asyncio.get_running_loop().create_future()
        self.sleepers.append((self.now + max(seconds, 0.0), future))
        await future

    def waiting(self) -> int:
        return sum(1 for _when, future in self.sleepers if not future.done())

    async def advance(self, seconds: float) -> None:
        self.now += seconds
        for when, future in self.sleepers:
            if when <= self.now and not future.done():
                future.set_result(None)
        self.sleepers = [(when, f) for when, f in self.sleepers if not f.done()]
        for _ in range(50):
            await asyncio.sleep(0)


class Tagged:
    """A provider answering by the trial a request names in its first message ("A", "B", ...):
    each trial's own statuses in turn (200: a completion), each refusal with the ``Retry-After``
    of ``retry_after`` (one header for all, or one per status; None: no header). Each send's
    virtual time is kept per trial. A trial in ``gated`` is answered only once its event is set."""

    def __init__(
        self,
        plan: dict[str, list[int]],
        retry_after: str | dict[int, str | None] | None,
        clock: VirtualClock,
        gated: tuple[str, ...] = (),
    ) -> None:
        self.plan = {tag: list(statuses) for tag, statuses in plan.items()}
        self.retry_after = retry_after
        self.clock = clock
        self.sent: dict[str, list[float]] = {tag: [] for tag in plan}
        self.gates = {tag: asyncio.Event() for tag in gated}

    async def handler(self, request: httpx.Request) -> httpx.Response:
        tag = json.loads(request.content)["messages"][0]["content"]
        self.sent[tag].append(self.clock.now)
        status = self.plan[tag].pop(0)
        if tag in self.gates:
            await self.gates[tag].wait()
        if status != 200:
            header = (
                self.retry_after.get(status)
                if isinstance(self.retry_after, dict)
                else self.retry_after
            )
            headers = {} if header is None else {"Retry-After": header}
            return httpx.Response(status, headers=headers, json={"detail": "busy"})
        return _reply()


def _tag(tag: str) -> dict[str, Any]:
    return _body(messages=[{"role": "user", "content": tag}])


async def _until(condition) -> None:
    """Wait (at most 10 s of wall time, an upper bound only) until ``condition()`` holds."""
    for _ in range(2000):
        if condition():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("the condition never held")


async def _trials(
    handler, *tags: str, clock: VirtualClock, provider: str = "chutes"
) -> tuple[Run, list[ModelGate]]:
    """The run's gate on ``clock`` and one trial gate per tag (trial "trial-<tag>"), as td_main
    runs trials concurrently (``for_trial``)."""
    r = await _run(handler, trial=None, monotonic=clock, sleep=clock.sleep)
    r.gate.provider = provider
    gates = [r.gate.for_trial() for _ in tags]
    for tag, gate in zip(tags, gates, strict=True):
        gate.start_trial(f"trial-{tag}")
    return r, gates


def test_a_later_shorter_retry_after_never_shortens_the_hold() -> None:
    """``RunHold.extend`` only ever moves the end later: an answer naming a shorter wait than the
    hold left, or the same end, changes nothing."""
    hold = gm.RunHold()
    assert hold.extend(1020.0, "upstream 429") and (hold.until, hold.cause) == (
        1020.0,
        "upstream 429",
    )
    assert not hold.extend(1005.0, "upstream 529")
    assert not hold.extend(1020.0, "upstream 529")
    assert (hold.until, hold.cause) == (1020.0, "upstream 429")
    assert hold.extend(1021.0, "upstream 529") and hold.cause == "upstream 529"


@pytest.mark.parametrize("provider", ["chutes", "openrouter"])
@pytest.mark.parametrize("status", [429, 529])
async def test_a_429_or_529_with_retry_after_holds_the_other_trials_next_call(
    caplog, status, provider
) -> None:
    """On virtual time: trial A's call is answered ``status`` with Retry-After 20, and the
    run holds new calls for 20 s. Trial B's call, made at once, is not sent at 19.5 s and is sent
    at 20 s, as A's own resend after its own wait is. Trial C's call, already in flight when the
    hold began, is not cut; its answer, a 429 naming a shorter wait (5 s), leaves the end at 20 s,
    and its resend waits for it too. Everything completes and nothing latches. The
    hold and the waits are runner journal lines, and the chain holds no other record kind than
    before. The same for an OpenRouter run's gate."""
    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    clock = VirtualClock()
    up = Tagged({"A": [status, 200], "B": [200], "C": [429, 200]}, "20", clock, gated=("C",))
    r, (a, b, c) = await _trials(up.handler, "A", "B", "C", clock=clock, provider=provider)
    assert a.hold is b.hold is c.hold is r.gate.hold
    start = clock.now
    third = asyncio.ensure_future(c.complete(_tag("C")))
    await _until(lambda: up.sent["C"])
    first = asyncio.ensure_future(a.complete(_tag("A")))
    await _until(lambda: r.gate.hold.until)
    assert r.gate.hold.until == start + 20
    second = asyncio.ensure_future(b.complete(_tag("B")))
    await _until(lambda: b.state.holds)
    up.retry_after = "5"
    up.gates["C"].set()
    await _until(lambda: c.state.retrying)
    assert r.gate.hold.until == start + 20  # C's 5 s never shortens it
    await clock.advance(5)  # C's own wait ends; it waits out the hold
    await clock.advance(14.5)
    assert up.sent["B"] == [] and up.sent["A"] == [start] and up.sent["C"] == [start]
    await clock.advance(0.5)
    await asyncio.wait_for(asyncio.gather(first, second, third), 10)
    assert up.sent == {"A": [start, start + 20], "B": [start + 20], "C": [start, start + 20]}
    assert not a.state.latched and not b.state.latched and not c.state.latched
    lines = _gate_lines(caplog)
    assert _hold_lines(caplog) == [
        "model gate: the run holds new model calls for 20.0 s "
        f"(trial trial-A: upstream {status}, Retry-After)"
    ]
    assert f"model gate: trial trial-B waits 20.0 s for the run's hold (upstream {status})" in lines
    assert f"model gate: trial trial-C waits 15.0 s for the run's hold (upstream {status})" in lines
    assert {record["op"] for record in r.sink.records} == {"run_open", "model_call"}
    assert sorted(o["status"] for o in r.outcomes()) == ["completed"] * 3 + ["failed"] * 2
    assert {a["provider"] for a in r.accepts()} == {provider}


@pytest.mark.parametrize("status", [502, 503, 504, 500])
async def test_only_a_429_or_529_holds_the_run(status) -> None:
    """A 502, 503 or 504 with Retry-After is resent after its own wait, and a 500 latches its
    trial; neither holds another trial's call, which is sent at once."""
    clock = VirtualClock()
    up = Tagged({"A": [status, 200], "B": [200]}, "20", clock)
    r, (a, b) = await _trials(up.handler, "A", "B", clock=clock)
    first = asyncio.ensure_future(a.complete(_tag("A")))
    await _until(lambda: a.state.retrying or a.state.latched)
    await asyncio.wait_for(b.complete(_tag("B")), 10)
    assert up.sent["B"] == [clock.now] and r.gate.hold.until == 0.0
    await clock.advance(20)
    with contextlib.suppress(GateRefused):
        await asyncio.wait_for(first, 10)


async def test_a_call_already_sent_is_not_cut_by_a_hold() -> None:
    """Trial B's call is in flight (its provider answers only when the test lets it) when trial A
    is answered 429 with Retry-After: B's call is not cut; it completes with its reply. Only calls
    not yet sent wait."""
    clock = VirtualClock()
    up = Tagged({"A": [429, 200], "B": [200]}, "20", clock, gated=("B",))
    r, (a, b) = await _trials(up.handler, "A", "B", clock=clock)
    second = asyncio.ensure_future(b.complete(_tag("B")))
    await _until(lambda: up.sent["B"])
    first = asyncio.ensure_future(a.complete(_tag("A")))
    await _until(lambda: r.gate.hold.until)
    up.gates["B"].set()
    data = await asyncio.wait_for(second, 10)
    assert data["usage"]["total_tokens"] == 15 and not b.state.latched and not b.state.sends
    await clock.advance(20)
    await asyncio.wait_for(first, 10)
    assert sorted(o["status"] for o in r.outcomes()) == ["completed", "completed", "failed"]


async def test_a_hold_never_takes_a_call_past_its_deadline(monkeypatch) -> None:
    """A hold that outlasts a call's deadline (the deadline 25 s here, the hold 30 s; live, at most
    30 s against 540 s) ends the call as that deadline would, at once and with nothing more sent.
    Trial A, answered 429 with Retry-After 30, latches on it at once (its own wait would pass its
    deadline); trial B's new call is refused without a send and without a latch; trial C's call,
    refused 503 once and waiting 2 s to resend, latches naming that 503 (the form batch rule
    one_rerun_v2 re-runs) when its wait ends, without waiting for the hold. Shared module
    revision 6: trial B's gate latches naming the deadline (``DEADLINE_MESSAGE``, a platform cause
    the batch rules do not score and re-run); the breaker does not count it."""
    monkeypatch.setattr(gm, "CALL_DEADLINE", 25.0)
    clock = VirtualClock()
    up = Tagged({"A": [429, 200], "B": [200], "C": [503, 200]}, {429: "30", 503: None}, clock)
    r, (a, b, c) = await _trials(up.handler, "A", "B", "C", clock=clock)
    start = clock.now
    third = asyncio.ensure_future(c.complete(_tag("C")))
    await _until(lambda: c.state.retrying)
    with pytest.raises(GateRefused):
        await asyncio.wait_for(a.complete(_tag("A")), 10)
    assert r.gate.hold.until == start + 30
    with pytest.raises(GateRefused) as fresh:
        await asyncio.wait_for(b.complete(_tag("B")), 10)
    assert (fresh.value.status, str(fresh.value)) == (504, gm.DEADLINE_MESSAGE)
    assert up.sent["B"] == []
    assert b.state.latched and b.state.latch_note is None
    assert b.state.platform_cause == b.state.named_cause == gm.DEADLINE_MESSAGE
    assert not b.state.provider_latched
    await clock.advance(2)
    with pytest.raises(GateRefused):
        await asyncio.wait_for(third, 10)
    assert clock.now == start + 2
    assert c.state.latched and c.state.named_cause == "upstream 503 after 1"
    assert a.state.latched and a.state.named_cause == "upstream 429 after 1"
    assert len(up.sent["A"]) == len(up.sent["C"]) == 1


async def test_the_send_after_a_hold_keeps_the_calls_deadline(monkeypatch) -> None:
    """On the plaintext path a call held until shortly before its deadline is sent with only what
    is left of it as its exchange's time limit (the deadline 31 s, held 30 s: 1 s), so no call
    runs past its deadline because it was held."""
    monkeypatch.setattr(gm, "CALL_DEADLINE", 31.0)
    clock = VirtualClock()
    up = Tagged({"A": [429, 200], "B": [200]}, "30", clock)
    limits: dict[str, float] = {}
    real = gm.ModelGate._exchange

    async def exchange(self, method, url, content, headers, timeout):
        limits[json.loads(content)["messages"][0]["content"]] = timeout
        return await real(self, method, url, content, headers, timeout)

    monkeypatch.setattr(gm.ModelGate, "_exchange", exchange)
    r, (a, b) = await _trials(up.handler, "A", "B", clock=clock)
    first = asyncio.ensure_future(a.complete(_tag("A")))
    await _until(lambda: r.gate.hold.until)
    second = asyncio.ensure_future(b.complete(_tag("B")))
    await _until(lambda: b.state.holds)
    await clock.advance(30)
    await asyncio.wait_for(asyncio.gather(first, second), 10)
    assert limits["B"] == pytest.approx(1.0)


@pytest.mark.parametrize("waiting", ["a first attempt", "a resend"])
async def test_the_trials_end_stops_its_wait_for_the_hold(waiting) -> None:
    """A trial that ends (its finalization) while a call waits out the run's hold sends nothing
    more, and the call ends at once, not when the hold does (no virtual time passes). A first
    attempt's wait latches nothing (nothing of the call was written; it is refused as a call
    arriving after the end is); a resend's wait is part of its retry wait and latches as that does,
    naming the refusal it stood on."""
    clock = VirtualClock()
    up = Tagged({"A": [429, 200], "B": [503, 200]}, {429: "30", 503: None}, clock)
    r, (a, b) = await _trials(up.handler, "A", "B", clock=clock)
    second = None
    if waiting == "a resend":
        second = asyncio.ensure_future(b.complete(_tag("B")))  # 503, then a resend after 2 s
        await _until(lambda: b.state.retrying)
    first = asyncio.ensure_future(a.complete(_tag("A")))  # 429 with Retry-After 30: the hold
    await _until(lambda: r.gate.hold.until)
    if second is None:
        second = asyncio.ensure_future(b.complete(_tag("B")))
        await _until(lambda: b.state.holds)
        assert not b.state.retrying and not b.state.sends
    else:
        await clock.advance(2)  # B's own wait ends; it now waits out the hold
        assert b.state.retrying == "upstream 503" and not b.state.holds and b.state.sends
    ended = clock.now
    await b.finish_trial()
    with pytest.raises(GateRefused) as info:
        await asyncio.wait_for(second, 1)
    assert clock.now == ended
    if waiting == "a first attempt":
        assert info.value.status == 401 and not b.state.latched and up.sent["B"] == []
    else:
        assert b.state.latched and len(up.sent["B"]) == 1
        assert b.state.named_cause == "upstream 503; the trial ended during the retry wait"
    assert not b.state.holds and not b.state.sends
    await a.finish_trial()
    with contextlib.suppress(GateRefused):
        await asyncio.wait_for(first, 5)


# --------------------------------------------------- which ended connection is an instance failure


async def _answer_after_request(reader, writer, response: bytes | None, *, reset: bool) -> None:
    head = await reader.readuntil(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":")[1])
    await reader.readexactly(length)
    if response:
        writer.write(response)
        await writer.drain()
    _end(writer, reset=reset)


def _end(writer, *, reset: bool) -> None:
    if reset:
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.transport.abort()
    else:
        writer.close()


async def _reset_while_written(reader, writer) -> None:
    await reader.readuntil(b"\r\n\r\n")
    await reader.read(65536)
    _end(writer, reset=True)


PEERS = {
    # Cases A-H, and I (a reset after a response's head): (peer, request
    # size, the causes httpx may raise, the ends it may be: (before_reply, unsent) pairs). A
    # write of the request that httpcore sees fail is "unsent"; whether a peer
    # that closes or resets before reading makes the write fail is the event loop's timing (on
    # loopback the kernel and asyncio usually take the bytes, and the read then fails), so D, E
    # and G may be either end. Each is one that was never resent when it may have been delivered.
    "A closed after the request, no reply": (
        lambda r, w: _answer_after_request(r, w, None, reset=False),
        1024,
        {"RemoteProtocolError"},
        {(True, False)},
    ),
    "B reset after the request, no reply": (
        lambda r, w: _answer_after_request(r, w, None, reset=True),
        1024,
        {"ReadError"},
        {(True, False)},
    ),
    "C a 200 head, its body cut": (
        lambda r, w: _answer_after_request(
            r, w, b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n0123456789", reset=False
        ),
        1024,
        {"RemoteProtocolError"},
        {(False, False)},
    ),
    # closed at once: a FIN, or a reset when the request had already arrived unread
    "D closed on accept": (
        lambda r, w: _end(w, reset=False),
        1024,
        {"RemoteProtocolError", "ReadError", "WriteError"},
        {(True, False), (False, True)},
    ),
    # A reset on accept is "not sent" when httpcore sees the write fail (its trace; the error
    # raised is the read's), else the connection ended: the event loop's timing decides it.
    # ``test_a_write_failure_httpcore_traces_is_not_sent_whatever_error_follows`` pins the trace.
    "E reset on accept": (
        lambda r, w: _end(w, reset=True),
        1024,
        {"ReadError", "RemoteProtocolError", "WriteError"},
        {(True, False), (False, True)},
    ),
    "F a malformed response": (
        lambda r, w: _answer_after_request(r, w, b"NOT HTTP\r\n\r\n", reset=False),
        1024,
        {"RemoteProtocolError"},
        {(False, False)},
    ),
    "G reset while the 8 MiB request is written": (
        _reset_while_written,
        8 * 1024 * 1024,
        {"ReadError", "RemoteProtocolError", "WriteError"},
        {(True, False), (False, True)},
    ),
    "I a 200 head, then a reset in its body": (
        lambda r, w: _answer_after_request(
            r, w, b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n0123456789", reset=True
        ),
        1024,
        {"ReadError"},
        {(False, False)},
    ),
    "H a 429 head, its body cut": (
        lambda r, w: _answer_after_request(
            r,
            w,
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 100\r\nRetry-After: 5\r\n\r\n{}",
            reset=False,
        ),
        1024,
        {"RemoteProtocolError"},
        {(False, False)},
    ),
}


@pytest.mark.parametrize("case", sorted(PEERS))
async def test_only_a_connection_ended_before_any_response_is_before_reply(case) -> None:
    """Over a real loopback socket through the gate's own ``_exchange`` (httpx
    and httpcore as locked): the connection ended before any response arrived (closed or reset
    after the request, closed or reset on accept, and reset while the request was still being
    written, which httpcore reports as a read error) is ``before_reply``, the one end the
    encrypted path names "instance failure: the connection ended before a reply". A response whose
    head arrived and whose body was cut (closed or reset; a 200 or a 429) and a malformed response
    are not."""
    peer, size, causes, ends = PEERS[case]

    async def handle(reader, writer):
        try:
            result = peer(reader, writer)
            if inspect.isawaitable(result):
                await result
        except (ConnectionError, asyncio.IncompleteReadError):
            pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    r = await _run(trial=None, transport=lambda: httpx.AsyncHTTPTransport(retries=0))
    try:
        with pytest.raises(gm._NoResponse) as info:
            await r.gate._exchange(
                "POST",
                f"http://127.0.0.1:{port}/x",
                b"x" * size,
                {"Content-Type": "text/plain"},
                10,
            )
    finally:
        server.close()
        await server.wait_closed()
    assert info.value.cause in causes
    assert (info.value.before_reply, info.value.unsent) in ends
