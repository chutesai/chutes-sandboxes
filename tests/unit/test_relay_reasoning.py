"""The model relay's reasoning hand-back on the Anthropic Messages path: a reply's reasoning reaches
Claude Code as a ``thinking`` block (whole and streamed: ``content_block_start``, a
``thinking_delta``, a ``signature_delta``, ``content_block_stop``, before the text and tool
calls), and an assistant turn's ``thinking`` blocks go back to the model as that chat message's
``reasoning_content``; ``redacted_thinking`` is dropped. A reply without reasoning and a request
without thinking blocks translate exactly as before. The requests are in Claude Code 2.1.126's
captured shape (an offline capture against a stub Messages server: its keys, its ``thinking``,
``output_config`` and ``context_management`` values, its system, tool and message forms, with the
texts replaced), and a round trip carries one call's reasoning into the next call."""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

import pytest
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss

from tests.unit.test_relay import TOKEN, FakeGate, call, collect, events, post, recorded

pytestmark = pytest.mark.anyio
MODEL = "chutesai/Fixture-Reasoning-TEE"
REASONING = "The user wants the files listed.\nI will run ls."
BETA = (
    "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,"
    "prompt-caching-scope-2026-01-05,effort-2025-11-24"
)
# Claude Code's first system block: its value changes with every request.
BILLING = "x-anthropic-billing-header: cc_version=2.1.126.e53; cc_entrypoint=sdk-cli; cch=e7a54;"
BASH = {
    "name": "Bash",
    "description": "Executes a given bash command and returns its output.",
    "input_schema": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "additionalProperties": False,
        "properties": {
            "command": {"description": "The command to execute", "type": "string"},
            "timeout": {"description": "Optional timeout in milliseconds", "type": "number"},
        },
        "required": ["command"],
        "type": "object",
    },
}
READ = {
    "name": "Read",
    "description": "Reads a file from the local filesystem.",
    "input_schema": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "additionalProperties": False,
        "properties": {"file_path": {"description": "The absolute path", "type": "string"}},
        "required": ["file_path"],
        "type": "object",
    },
}
FIRST_TURN = {
    "role": "user",
    "content": [
        {"type": "text", "text": "<system-reminder>\nskills\n</system-reminder>"},
        {"type": "text", "text": "<system-reminder>\ncontext\n</system-reminder>"},
        {"type": "text", "text": "List the files.", "cache_control": {"type": "ephemeral"}},
    ],
}


def cc_request(messages: list[dict[str, Any]], **over: Any) -> dict[str, Any]:
    """A POST /v1/messages body in Claude Code 2.1.126's captured shape (the run's environment:
    ``CLAUDE_CODE_MAX_OUTPUT_TOKENS=32768``)."""
    body: dict[str, Any] = {
        "model": MODEL,
        "max_tokens": 32768,
        "stream": True,
        "thinking": {"type": "adaptive"},
        "output_config": {"effort": "high"},
        "context_management": {"edits": [{"keep": "all", "type": "clear_thinking_20251015"}]},
        "metadata": {"user_id": json.dumps({"device_id": "0" * 64, "session_id": "s"})},
        "system": [
            {"type": "text", "text": BILLING},
            {"type": "text", "text": "You are an agent.", "cache_control": {"type": "ephemeral"}},
            {"type": "text", "text": "\nUse the tools.", "cache_control": {"type": "ephemeral"}},
        ],
        "tools": [BASH, READ],
        "messages": messages,
    }
    body.update(over)
    return body


def completion(
    text: str = "",
    *,
    reasoning: str | None = REASONING,
    field: str = "reasoning_content",
    calls: list | None = None,
    finish: str = "stop",
    prompt: int = 1200,
) -> dict[str, Any]:
    """A vLLM chat completion with the qwen3 reasoning parser's reasoning in ``field``."""
    message: dict[str, Any] = {"role": "assistant", "content": text}
    if reasoning is not None:
        message[field] = reasoning
    if calls:
        message["tool_calls"] = calls
    return {
        "id": "chatcmpl-upstream",
        "object": "chat.completion",
        "created": 1,
        "model": MODEL,
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": 40, "total_tokens": prompt + 40},
    }


class Gate(FakeGate):
    """A trial's gate answering each call with the next reply in turn."""

    def __init__(self, *replies: dict[str, Any]) -> None:
        super().__init__(replies[0])
        self.replies = list(replies)

    async def complete(self, body, *, reply_check=None, logical_call_id=None, via=None):
        self.reply = self.replies.pop(0)
        return await super().complete(
            body, reply_check=reply_check, logical_call_id=logical_call_id, via=via
        )


def relay_for(gate: FakeGate) -> rl.Relay:
    relay = rl.Relay(model=MODEL, keepalive_seconds=0.01)
    relay.open_trial("trial-1", TOKEN, gate)
    return relay


def accumulate(data: bytes) -> dict[str, Any]:
    """A Messages stream as an SDK's accumulator builds the message: each block from its
    ``content_block_start``, its deltas applied in turn (a tool's input parsed at its stop)."""
    message: dict[str, Any] = {}
    partial: dict[int, str] = {}
    for name, event in events(data):
        if name == "message_start":
            message = copy.deepcopy(event["message"])
        elif name == "content_block_start":
            assert event["index"] == len(message["content"])
            message["content"].append(copy.deepcopy(event["content_block"]))
        elif name == "content_block_delta":
            block, delta = message["content"][event["index"]], event["delta"]
            if delta["type"] == "thinking_delta":
                block["thinking"] += delta["thinking"]
            elif delta["type"] == "signature_delta":
                block["signature"] = delta["signature"]
            elif delta["type"] == "text_delta":
                block["text"] += delta["text"]
            else:
                assert delta["type"] == "input_json_delta"
                partial[event["index"]] = partial.get(event["index"], "") + delta["partial_json"]
        elif name == "content_block_stop":
            if event["index"] in partial:
                message["content"][event["index"]]["input"] = json.loads(
                    partial.pop(event["index"])
                )
        elif name == "message_delta":
            message.update(event["delta"])
    return message


# ------------------------------------------------------------------ the reply's reasoning


def test_a_reply_without_reasoning_is_delivered_exactly_as_before() -> None:
    """The bytes before the change (rendered at the base commit for this reply), whole and
    streamed: no reasoning, no thinking block."""
    data = completion(
        "running it",
        reasoning=None,
        calls=[call("Bash", '{"command":"ls -la"}')],
        finish="tool_calls",
    )
    reply = rl.read_reply(data)
    assert reply.reasoning is None
    whole = json.dumps(
        rl.messages_reply(reply, "sn/Model-TEE", "l-0123456789ab"), separators=(",", ":")
    )
    assert whole == (
        '{"id":"msg_l-0123456789ab","type":"message","role":"assistant","model":"sn/Model-TEE",'
        '"content":[{"type":"text","text":"running it"},{"type":"tool_use","id":"call_1",'
        '"name":"Bash","input":{"command":"ls -la"}}],"stop_reason":"tool_use",'
        '"stop_sequence":null,"usage":{"input_tokens":1200,"output_tokens":40,'
        '"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}'
    )
    assert rl.messages_rest(reply, "sn/Model-TEE", "l-0123456789ab") == (
        b'event: content_block_start\ndata: {"type":"content_block_start","index":0,'
        b'"content_block":{"type":"text","text":""}}\n\n'
        b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,'
        b'"delta":{"type":"text_delta","text":"running it"}}\n\n'
        b'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
        b'event: content_block_start\ndata: {"type":"content_block_start","index":1,'
        b'"content_block":{"type":"tool_use","id":"call_1","name":"Bash","input":{}}}\n\n'
        b'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,'
        b'"delta":{"type":"input_json_delta","partial_json":"{\\"command\\":\\"ls -la\\"}"}}\n\n'
        b'event: content_block_stop\ndata: {"type":"content_block_stop","index":1}\n\n'
        b'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"tool_use",'
        b'"stop_sequence":null},"usage":{"input_tokens":1200,"output_tokens":40}}\n\n'
        b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
    )
    # An empty reasoning field is no reasoning.
    assert rl.read_reply(completion("x", reasoning="")).reasoning is None


@pytest.mark.parametrize("field", ["reasoning_content", "reasoning"])
async def test_a_replys_reasoning_is_a_thinking_block_before_the_text_and_tools(field) -> None:
    gate = Gate(
        completion(
            "running it",
            field=field,
            calls=[call("Bash", '{"command":"ls"}'), call("Read", '{"file_path":"/a"}', "c2")],
            finish="tool_calls",
        )
    )
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages?beta=true", cc_request([FIRST_TURN], stream=False))
    assert response.status == 200
    content = json.loads(response.body)["content"]
    assert [block["type"] for block in content] == ["thinking", "text", "tool_use", "tool_use"]
    assert content[0] == {
        "type": "thinking",
        "thinking": REASONING,
        "signature": hashlib.sha256(REASONING.encode()).hexdigest(),
    }
    assert content[0]["signature"] == rl.thinking_signature(REASONING)


async def test_a_streamed_reply_carries_its_thinking_block_first_with_its_signature() -> None:
    """Indices in order (thinking 0, text 1, tool 2), the thinking block opened empty, then its
    text, then its signature, then closed; an SDK's accumulation gives the whole reply's
    content."""
    data = completion("running it", calls=[call("Bash", '{"command":"ls"}')], finish="tool_calls")
    relay = relay_for(Gate(data))
    streamed = await collect(await post(relay, "/v1/messages?beta=true", cc_request([FIRST_TURN])))
    parsed = events(streamed)
    names = [name for name, _ in parsed if name != "ping"]
    assert names == [
        "message_start",
        "content_block_start",
        "content_block_delta",
        "content_block_delta",
        "content_block_stop",
        "content_block_start",
        "content_block_delta",
        "content_block_stop",
        "content_block_start",
        "content_block_delta",
        "content_block_stop",
        "message_delta",
        "message_stop",
    ]
    blocks = [(n, p) for n, p in parsed if n and n.startswith("content_block")]
    assert blocks[0][1] == {
        "type": "content_block_start",
        "index": 0,
        "content_block": {"type": "thinking", "thinking": ""},
    }
    assert blocks[1][1]["delta"] == {"type": "thinking_delta", "thinking": REASONING}
    assert blocks[2][1]["delta"] == {
        "type": "signature_delta",
        "signature": rl.thinking_signature(REASONING),
    }
    assert [p["index"] for _, p in blocks] == [0, 0, 0, 0, 1, 1, 1, 2, 2, 2]
    whole = rl.messages_reply(rl.read_reply(data), MODEL, "l-0")
    assert accumulate(streamed)["content"] == whole["content"]


def test_the_signature_is_deterministic_and_made_of_the_text_only() -> None:
    assert rl.thinking_signature("abc") == rl.thinking_signature("abc")
    assert rl.thinking_signature("abc") != rl.thinking_signature("abd")
    assert rl.thinking_signature("abc") == hashlib.sha256(b"abc").hexdigest()
    # A lone surrogate (valid JSON text) still has a signature; the reply escapes it.
    assert len(rl.thinking_signature("x\ud800y")) == 64
    reply = rl.read_reply(completion("ok", reasoning="x\ud800y"))
    assert b"\\ud800" in json.dumps(rl.messages_reply(reply, MODEL, "l-0")).encode()


async def test_the_responses_path_delivers_no_reasoning_as_before() -> None:
    """Only the Messages path hands reasoning back: a Responses reply is the same bytes with or
    without the reply's reasoning."""
    with_reasoning = relay_for(Gate(completion("done")))
    without = relay_for(Gate(completion("done", reasoning=None)))
    first = await post(with_reasoning, "/v1/responses", {"input": "x"})
    second = await post(without, "/v1/responses", {"input": "x"})
    strip = {"id", "created_at", "output"}
    one, two = json.loads(first.body), json.loads(second.body)
    assert {k: v for k, v in one.items() if k not in strip} == {
        k: v for k, v in two.items() if k not in strip
    }
    assert [item["type"] for item in one["output"]] == ["message"]
    assert one["output"][0]["content"] == two["output"][0]["content"]


# ------------------------------------------------------------------ the request's thinking blocks


async def test_claude_code_2_1_126s_first_request_translates_as_vllms_endpoint_does() -> None:
    """No thinking blocks, so no ``reasoning_content``; the request's ``thinking``,
    ``output_config``, ``context_management`` and ``metadata`` are ignored, as is the beta
    header. The system text is what vLLM 0.35's Messages endpoint gives the model: the
    billing-header block left out, the other blocks joined with nothing between them (Claude
    Code's own blocks carry their newlines)."""
    gate = Gate(completion("ok", reasoning=None))
    relay = relay_for(gate)
    response = await post(
        relay, "/v1/messages?beta=true", cc_request([FIRST_TURN]), **{"anthropic-beta": BETA}
    )
    assert response.status == 200 and b"message_stop" in await collect(response)
    assert gate.bodies[0] == {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": "You are an agent.\nUse the tools."},
            {
                "role": "user",
                "content": "<system-reminder>\nskills\n</system-reminder>\n\n"
                "<system-reminder>\ncontext\n</system-reminder>\n\nList the files.",
            },
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "parameters": tool["input_schema"],
                    "description": tool["description"],
                },
            }
            for tool in (BASH, READ)
        ],
        "max_tokens": 32768,
    }
    assert relay.log.accepts()[0]["ignored"] == [
        "anthropic-beta",
        "context_management",
        "metadata",
        "output_config",
        "thinking",
    ]


def test_an_assistant_turns_thinking_blocks_become_its_reasoning_content() -> None:
    """Joined in order with nothing between them (vLLM's Messages endpoint), whatever their
    signatures; a null thinking adds nothing, ``redacted_thinking`` is dropped, and a turn
    without thinking blocks is the message it was."""
    turn = {
        "role": "assistant",
        "content": [
            {"type": "thinking", "thinking": "first ", "signature": "s1"},
            {"type": "redacted_thinking", "data": "opaque"},
            {"type": "thinking", "thinking": None, "signature": ""},
            {"type": "text", "text": "running"},
            {"type": "thinking", "thinking": "second", "signature": "not ours"},
            {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": "ls"}},
        ],
    }
    chat, _ = rl.messages_to_chat(cc_request([FIRST_TURN, turn]), MODEL)
    assert chat["messages"][2] == {
        "role": "assistant",
        "content": "running",
        "reasoning_content": "first second",
        "tool_calls": [
            {
                "id": "tu_1",
                "type": "function",
                "function": {"name": "Bash", "arguments": '{"command":"ls"}'},
            }
        ],
    }
    plain = {"role": "assistant", "content": [{"type": "text", "text": "hi"}]}
    chat, _ = rl.messages_to_chat(cc_request([FIRST_TURN, plain]), MODEL)
    assert chat["messages"][2] == {"role": "assistant", "content": "hi"}
    redacted = {"role": "assistant", "content": [{"type": "redacted_thinking", "data": "x"}]}
    chat, _ = rl.messages_to_chat(cc_request([FIRST_TURN, redacted]), MODEL)
    assert chat["messages"][2] == {"role": "assistant", "content": None}


async def test_a_thinking_block_whose_thinking_is_not_text_is_400() -> None:
    gate = Gate(completion("ok"))
    relay = relay_for(gate)
    turn = {"role": "assistant", "content": [{"type": "thinking", "thinking": {"x": 1}}]}
    response = await post(relay, "/v1/messages", cc_request([FIRST_TURN, turn], stream=False))
    error = json.loads(response.body)["error"]
    assert response.status == 400 and error["type"] == "invalid_request_error"
    assert "thinking" in error["message"] and gate.bodies == []


async def test_a_round_trip_hands_one_calls_reasoning_to_the_next_call() -> None:
    """Claude Code's turn: the first call's streamed reply (thinking, text, a tool call) as the
    SDK accumulates it is the assistant turn of the next request, with the tool's result after it
    (``context_management`` keeping every thinking block); the next chat body's assistant message
    carries the first reply's reasoning as ``reasoning_content``, its text and its tool call, and
    the tool result follows. The second reply's own reasoning reaches the agent too."""
    gate = Gate(
        completion("running it", calls=[call("Bash", '{"command":"ls"}')], finish="tool_calls"),
        completion("There are two files.", reasoning="Two lines came back."),
    )
    relay = relay_for(gate)
    first = accumulate(
        await collect(await post(relay, "/v1/messages?beta=true", cc_request([FIRST_TURN])))
    )
    assert first["stop_reason"] == "tool_use"
    thinking, text, tool = first["content"]
    assert thinking["thinking"] == REASONING and thinking["signature"]
    turns = [
        FIRST_TURN,
        {"role": "assistant", "content": first["content"]},
        {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "tool_use_id": tool["id"],
                    "content": "a.txt\nb.txt",
                    "is_error": False,
                }
            ],
        },
    ]
    second = accumulate(
        await collect(await post(relay, "/v1/messages?beta=true", cc_request(turns)))
    )
    sent = gate.bodies[1]["messages"]
    assert sent[2] == {
        "role": "assistant",
        "content": "running it",
        "reasoning_content": REASONING,
        "tool_calls": [
            {
                "id": tool["id"],
                "type": "function",
                "function": {"name": "Bash", "arguments": '{"command":"ls"}'},
            }
        ],
    }
    assert sent[3] == {"role": "tool", "tool_call_id": tool["id"], "content": "a.txt\nb.txt"}
    assert [m["role"] for m in sent] == ["system", "user", "assistant", "tool"]
    assert [block["type"] for block in second["content"]] == ["thinking", "text"]
    assert second["content"][0]["thinking"] == "Two lines came back."


async def test_a_reply_with_reasoning_is_recorded_as_any_delivered_reply() -> None:
    """The runner chain's ``relay_call`` records stay valid: the delivered bytes (the thinking
    block included) are the ``model_delivered`` body the outcome names."""
    relay, sink, store = await recorded(
        Gate(completion("hi"), completion("hi")), keepalive_seconds=0.01
    )
    whole = await post(relay, "/v1/messages", cc_request([FIRST_TURN], stream=False))
    streamed = await collect(await post(relay, "/v1/messages", cc_request([FIRST_TURN])))
    outcomes = [
        r["data"] for r in sink.records if r["op"] == "relay_call" and r["stage"] == "outcome"
    ]
    assert [o["status"] for o in outcomes] == ["delivered", "delivered"]
    assert outcomes[0]["model_delivered_sha256"] == hashlib.sha256(whole.body).hexdigest()
    assert outcomes[1]["model_delivered_sha256"] == hashlib.sha256(streamed).hexdigest()
    assert b'"type":"thinking"' in whole.body and b"signature_delta" in streamed
    for record in sink.records:
        ss.validate_runner_record(record)


def test_system_text_is_rendered_as_vllms_messages_endpoint_renders_it() -> None:
    """For every run, top-level and inline system alike: text blocks joined with nothing between
    them; a block whose text starts with Claude Code's billing header, and an empty block, left
    out; no system message when nothing is left. A top-level string is taken as it is, as vLLM
    takes it; a block that names the header later in its text is kept."""

    def system_of(body: dict[str, Any]) -> list[dict[str, Any]]:
        chat, _ = rl.messages_to_chat({"messages": [], **body}, MODEL)
        return [m for m in chat["messages"] if m["role"] == "system"]

    blocks = [
        {"type": "text", "text": BILLING},
        {"type": "text", "text": ""},
        {"type": "text", "text": "A"},
        {"type": "text", "text": "\nB, not x-anthropic-billing-header"},
    ]
    assert system_of({"system": blocks}) == [
        {"role": "system", "content": "A\nB, not x-anthropic-billing-header"}
    ]
    assert system_of({"system": [{"type": "text", "text": BILLING}]}) == []
    assert system_of({"system": BILLING}) == [{"role": "system", "content": BILLING}]
    inline = {"messages": [{"role": "system", "content": blocks}]}
    assert system_of(inline) == [
        {"role": "system", "content": "A\nB, not x-anthropic-billing-header"}
    ]
    assert system_of({"messages": [{"role": "system", "content": BILLING}]}) == []
    assert system_of({"messages": [{"role": "system", "content": "plain"}]}) == [
        {"role": "system", "content": "plain"}
    ]
