"""The runner's gate reads a reply's reasoning from both fields providers use, ``reasoning_content``
and ``reasoning`` (Amazon-FMR/Ergo-TEE's), and keeps both in the stored bytes and the token counts.
Synthetic replies only."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import gate as gm

from tests.fakes.runner_td import gate_run

pytestmark = pytest.mark.anyio
MODEL = "Amazon-FMR/Ergo-TEE"
USAGE = {
    "prompt_tokens": 40,
    "completion_tokens": 25,
    "total_tokens": 65,
    "completion_tokens_details": {"reasoning_tokens": 20},
}


def _reply(message: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": MODEL,
        "choices": [{"index": 0, "finish_reason": "stop", "message": message}],
        "usage": USAGE,
    }


def test_the_order_is_reasoning_content_then_reasoning() -> None:
    assert gm.REASONING_FIELDS == ("reasoning_content", "reasoning")


@pytest.mark.parametrize(
    "message, expected",
    [
        ({"content": "x", "reasoning_content": "rc"}, "rc"),
        ({"content": "x", "reasoning": "r"}, "r"),  # Ergo's field
        ({"content": "x", "reasoning_content": "rc", "reasoning": "r"}, "rc"),
        ({"content": "x", "reasoning_content": None, "reasoning": "r"}, "r"),
        ({"content": "x", "reasoning_content": "", "reasoning": "r"}, "r"),
        ({"content": "x"}, None),
        ({"content": "x", "reasoning": None}, None),
        ("not a message", None),
    ],
    ids=[
        "content-field",
        "reasoning-field",
        "both",
        "null-first",
        "empty-first",
        "none",
        "null",
        "bad",
    ],
)
def test_reasoning_of_reads_either_field(message: Any, expected: str | None) -> None:
    assert gm.reasoning_of(message) == expected


@pytest.mark.parametrize("field", gm.REASONING_FIELDS)
def test_a_reasoning_only_reply_is_a_usable_completion(field: str) -> None:
    """Ergo's 17-27% of replies: empty or null content with the reasoning only."""
    for content in ("", None):
        message = {"role": "assistant", "content": content, field: "thinking..."}
        assert gm.completion_problem(_reply(message)) is None


@pytest.mark.parametrize("field", gm.REASONING_FIELDS)
@pytest.mark.parametrize("value", [{"text": "x"}, ["x"], 7])
def test_reasoning_that_is_not_text_is_refused_in_either_field(field: str, value: Any) -> None:
    message = {"role": "assistant", "content": "x", field: value}
    assert gm.completion_problem(_reply(message)) == "sent malformed reasoning"


async def test_an_ergo_reply_settles_with_its_reasoning_kept_and_counted() -> None:
    """Through the gate (its Python interface, as the function-calling agent uses it): the
    reply completes, the stored response is the provider's bytes with ``reasoning`` in them, the
    caller gets the field, and the outcome's usage (reasoning tokens inside completion_tokens)
    settles the reservation to the reply's total."""
    message = {"role": "assistant", "content": "", "reasoning": "step by step"}
    raw = json.dumps(_reply(message)).encode()

    def chat(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=raw)

    run = await gate_run(chat, model=MODEL)
    data = await run.gate.chat([{"role": "user", "content": "hi"}], max_tokens=64)
    assert gm.reasoning_of(data["choices"][0]["message"]) == "step by step"
    (outcome,) = run.outcomes()
    assert outcome["status"] == "completed"
    assert outcome["usage"] == {
        k: USAGE[k] for k in ("prompt_tokens", "completion_tokens", "total_tokens")
    }
    stored = [data for (kind, _), data in run.store.bodies.items() if kind == "model_response"]
    assert stored == [raw]
    assert run.gate.state.trial_tokens == USAGE["total_tokens"]
    assert not run.gate.state.latched


async def test_a_reply_with_both_fields_keeps_both_in_the_delivered_bytes() -> None:
    """The loopback route's rendering (``RenderCheck``) keeps every field of the reply, so a
    ``reasoning_content`` and a ``reasoning`` both reach the consumer and the stored response."""
    message = {"role": "assistant", "content": "ok", "reasoning_content": "a", "reasoning": "b"}

    def chat(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_reply(message))

    run = await gate_run(chat, model=MODEL)
    check = gm.RenderCheck()
    await run.gate.complete(
        {"model": MODEL, "messages": [{"role": "user", "content": "hi"}]}, reply_check=check
    )
    delivered = json.loads(check.rendered[-1])["choices"][0]["message"]
    assert delivered["reasoning_content"] == "a" and delivered["reasoning"] == "b"
    (outcome,) = run.outcomes()
    assert outcome["status"] == "completed"


async def test_malformed_reasoning_latches_the_trial_as_any_unusable_completion() -> None:
    message = {"role": "assistant", "content": "x", "reasoning": {"a": 1}}

    def chat(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_reply(message))

    run = await gate_run(chat, model=MODEL)
    with pytest.raises(gm.GateRefused, match="malformed reasoning"):
        await run.gate.chat([{"role": "user", "content": "hi"}])
    (outcome,) = run.outcomes()
    assert outcome["status"] == "failed" and outcome["error_code"] == "upstream_unusable"
    assert run.gate.state.latched
