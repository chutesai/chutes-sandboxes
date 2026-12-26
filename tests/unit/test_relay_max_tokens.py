"""A reply cut at ``max_tokens`` (``finish_reason`` ``length``) through the runner's model relay:
it settles as the completed call it is, with its usage as received, and reaches Claude Code as a
Messages reply with ``stop_reason`` ``max_tokens``, its thinking, text and complete tool calls as
in any reply, and a tool call the cut left without complete arguments carried as it came: streamed
as vLLM 0.35's Messages stream sends it (input ``{}``, then the arguments as received in
``input_json_delta``), not streamed with input ``{}``. Claude Code 2.1.126 keeps such a call with
input ``{}``, and its next request, holding that call and the tool's error result, goes through.
The trial goes on. Malformed arguments with any other ``finish_reason`` are still refused and
latch. Over the relay alone (a fake gate that checks the reply as the gate does), the runner's own
gate on the plaintext path, and the encrypted path's stream against the fake Chutes whose instance
side is the chutes SDK's own handle. Synthetic replies only."""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss

from tests.fakes import runner_td as fakes
from tests.fakes.e2ee import MODEL as TEE_MODEL
from tests.fakes.runner_td import records_of
from tests.unit.test_relay import TOKEN, V5_RUNNER, FakeGate, collect, events, post
from tests.unit.test_relay_reasoning import BASH, MODEL, READ, REASONING, cc_request, completion
from tests.unit.test_runner_e2ee import (  # noqa: F401 (the module's autouse fixtures)
    _fast_resends,
    _listing_rate_apart,
    body,
    j13,
    make_chutes,
    of,
    outcomes,
)
from tests.unit.test_runner_e2ee_relay import relay_outcomes, relay_run
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
CUT_WRITE = '{"file_path": "/app/interp.c", "content": "#include <stdio.h>\\nint main('
WHOLE_READ = '{"file_path": "/app/README"}'
FIRST = {"role": "user", "content": "Write the interpreter."}
NEXT = [
    FIRST,
    {"role": "assistant", "content": [{"type": "text", "text": "Starting."}]},
    {"role": "user", "content": "Continue."},
]
WRITE = {
    "name": "Write",
    "description": "Writes a file to the local filesystem.",
    "input_schema": {
        "type": "object",
        "properties": {"file_path": {"type": "string"}, "content": {"type": "string"}},
        "required": ["file_path", "content"],
    },
}
TOOLS = [BASH, READ, WRITE]
# The tool's answer to input {} (Claude Code's form: an is_error tool_result).
REFUSED = (
    "<tool_use_error>InputValidationError: Write failed due to the following issues:\n"
    "The required parameter `file_path` is missing\n"
    "The required parameter `content` is missing</tool_use_error>"
)
CUT_WRITE_USE = {"type": "tool_use", "id": "call_w", "name": "Write", "input": {}}


def tool_call(name: str, arguments: str | None, ident: str) -> dict[str, Any]:
    """A chat tool call; ``arguments`` None: the field missing."""
    function: dict[str, Any] = {"name": name}
    if arguments is not None:
        function["arguments"] = arguments
    return {"id": ident, "type": "function", "function": function}


def cut(*calls: dict[str, Any], text: str = "Writing the file now.", **kw: Any) -> dict[str, Any]:
    """A reply cut at ``max_tokens``: reasoning, text and ``calls``, ``finish_reason`` length."""
    return completion(text, calls=list(calls) or None, finish="length", **kw)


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


def shape(data: bytes) -> list[tuple[Any, ...]]:
    """A Messages stream's events in order, pings left out: each with its block index and its
    block's or delta's type."""
    out: list[tuple[Any, ...]] = []
    for name, event in events(data):
        if name == "content_block_start":
            out.append((name, event["index"], event["content_block"]["type"]))
        elif name == "content_block_delta":
            out.append((name, event["index"], event["delta"]["type"]))
        elif name == "content_block_stop":
            out.append((name, event["index"]))
        elif name != "ping":
            out.append((name,))
    return out


def partials(data: bytes) -> dict[int, str]:
    """Each block's ``input_json_delta`` text joined, by block index, as received."""
    out: dict[int, str] = {}
    for name, event in events(data):
        if name == "content_block_delta" and event["delta"]["type"] == "input_json_delta":
            out[event["index"]] = out.get(event["index"], "") + event["delta"]["partial_json"]
    return out


def as_claude_code(data: bytes) -> dict[str, Any]:
    """A Messages stream as Claude Code 2.1.126 keeps the message: each block from its
    ``content_block_start`` with its deltas applied, a ``tool_use``'s input its joined
    ``partial_json`` parsed, or ``{}`` when that does not parse or is null (its block normalizer
    keeps any other value)."""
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
            if delta["type"] == "input_json_delta":
                partial[event["index"]] = partial.get(event["index"], "") + delta["partial_json"]
            elif delta["type"] == "signature_delta":
                block["signature"] = delta["signature"]
            else:
                key = {"thinking_delta": "thinking", "text_delta": "text"}[delta["type"]]
                block[key] += delta[key]
        elif name == "content_block_stop" and event["index"] in partial:
            try:
                value = json.loads(partial.pop(event["index"]))
            except ValueError:
                value = None
            message["content"][event["index"]]["input"] = {} if value is None else value
        elif name == "message_delta":
            message.update(event["delta"])
    return message


def after_cut(content: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Claude Code's next request after the cut reply: that reply's blocks as the assistant turn
    (the cut call's input ``{}``) and the tool's refusal of that input as an error result."""
    result = {"type": "tool_result", "tool_use_id": "call_w", "content": REFUSED, "is_error": True}
    return [FIRST, {"role": "assistant", "content": content}, {"role": "user", "content": [result]}]


def cut_turn(reasoning: str = REASONING) -> list[dict[str, Any]]:
    """The chat messages ``after_cut``'s last two turns translate to."""
    return [
        {
            "role": "assistant",
            "content": "Writing the file now.",
            "reasoning_content": reasoning,
            "tool_calls": [
                {
                    "id": "call_w",
                    "type": "function",
                    "function": {"name": "Write", "arguments": "{}"},
                }
            ],
        },
        {"role": "tool", "tool_call_id": "call_w", "content": "[tool error] " + REFUSED},
    ]


# ------------------------------------------------------------------------- over the relay


async def test_a_streamed_cut_tool_call_carries_its_arguments_as_received() -> None:
    """The served shape: reasoning, text and a Write call cut in its arguments, ``length``. The
    agent gets vLLM's event order and block indexes (thinking 0, text 1, the call 2), the call's
    ``tool_use`` started with input ``{}`` and its ``input_json_delta`` the arguments exactly as
    received, then ``stop_reason`` ``max_tokens``; nothing latches."""
    gate = Gate(cut(tool_call("Write", CUT_WRITE, "call_w")))
    relay = relay_for(gate)
    data = await collect(await post(relay, "/v1/messages", cc_request([FIRST], tools=TOOLS)))
    assert shape(data) == [
        ("message_start",),
        ("content_block_start", 0, "thinking"),
        ("content_block_delta", 0, "thinking_delta"),
        ("content_block_delta", 0, "signature_delta"),
        ("content_block_stop", 0),
        ("content_block_start", 1, "text"),
        ("content_block_delta", 1, "text_delta"),
        ("content_block_stop", 1),
        ("content_block_start", 2, "tool_use"),
        ("content_block_delta", 2, "input_json_delta"),
        ("content_block_stop", 2),
        ("message_delta",),
        ("message_stop",),
    ]
    starts = [e["content_block"] for n, e in events(data) if n == "content_block_start"]
    assert starts[2] == CUT_WRITE_USE
    assert partials(data) == {2: CUT_WRITE}
    (delta,) = [e for n, e in events(data) if n == "message_delta"]
    assert delta["delta"]["stop_reason"] == "max_tokens"
    assert delta["usage"]["output_tokens"] == 40  # as received
    message = as_claude_code(data)
    assert message["content"][1]["text"] == "Writing the file now."
    assert message["content"][2] == CUT_WRITE_USE
    assert not gate.state.latched


async def test_without_streaming_the_cut_call_is_a_tool_use_with_input_empty() -> None:
    gate = Gate(cut(tool_call("Write", CUT_WRITE, "call_w")))
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", cc_request([FIRST], stream=False, tools=TOOLS))
    assert response.status == 200
    reply = json.loads(response.body)
    assert reply["stop_reason"] == "max_tokens"
    assert [block["type"] for block in reply["content"]] == ["thinking", "text", "tool_use"]
    assert reply["content"][2] == CUT_WRITE_USE
    assert reply["usage"]["output_tokens"] == 40  # as received
    assert not gate.state.latched


async def test_the_next_request_with_the_cut_call_and_its_error_result_goes_through() -> None:
    """Claude Code's next request holds the cut call with input ``{}`` and the tool's error
    result: it translates as any (``messages_to_chat``), goes through the gate, and its reply
    reaches the agent."""
    gate = Gate(
        cut(tool_call("Write", CUT_WRITE, "call_w")),
        completion("Writing it in two parts.", reasoning=None),
    )
    relay = relay_for(gate)
    first = as_claude_code(
        await collect(await post(relay, "/v1/messages", cc_request([FIRST], tools=TOOLS)))
    )
    assert first["stop_reason"] == "max_tokens" and first["content"][2] == CUT_WRITE_USE
    request = cc_request(after_cut(first["content"]), tools=TOOLS)
    translated, _ignored = rl.messages_to_chat(request, MODEL)
    assert translated["messages"][-2:] == cut_turn()
    again = as_claude_code(await collect(await post(relay, "/v1/messages", request)))
    assert again["stop_reason"] == "end_turn"
    assert again["content"] == [{"type": "text", "text": "Writing it in two parts."}]
    assert gate.bodies[1]["messages"] == translated["messages"]
    assert not gate.state.latched


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
async def test_complete_tool_calls_beside_the_cut_one_stay_as_they_are(stream) -> None:
    gate = Gate(
        cut(tool_call("Read", WHOLE_READ, "call_r"), tool_call("Write", CUT_WRITE, "call_w"))
    )
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", cc_request([FIRST], stream=stream, tools=TOOLS))
    if stream:
        data = await collect(response)
        assert partials(data) == {2: '{"file_path":"/app/README"}', 3: CUT_WRITE}
        message = as_claude_code(data)
    else:
        message = json.loads(response.body)
    assert message["stop_reason"] == "max_tokens"
    uses = [block for block in message["content"] if block["type"] == "tool_use"]
    assert [(u["id"], u["name"], u["input"]) for u in uses] == [
        ("call_r", "Read", {"file_path": "/app/README"}),
        ("call_w", "Write", {}),
    ]
    assert not gate.state.latched


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("arguments", ["", None], ids=["empty", "missing"])
async def test_a_cut_reply_whose_call_has_no_arguments_gives_input_empty(arguments, stream) -> None:
    gate = Gate(cut(tool_call("Bash", arguments, "call_b")))
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", cc_request([FIRST], stream=stream))
    if stream:
        data = await collect(response)
        assert partials(data) == {2: "{}"}
        message = as_claude_code(data)
    else:
        message = json.loads(response.body)
    assert response.status == 200 and message["stop_reason"] == "max_tokens"
    assert message["content"][2] == {
        "type": "tool_use",
        "id": "call_b",
        "name": "Bash",
        "input": {},
    }
    assert not gate.state.latched


async def test_under_length_any_call_whose_arguments_are_not_an_object_is_carried() -> None:
    """As vLLM 0.35 passes arguments on: a call that is not the last, and a complete JSON value
    that is not an object, are carried as received too (Claude Code keeps such a value as the
    input); a complete call stays as it is."""
    gate = Gate(
        cut(
            tool_call("Bash", "[1, 2]", "call_a"),
            tool_call("Read", '{"file_path": "/a', "call_b"),
            tool_call("Read", WHOLE_READ, "call_r"),
        )
    )
    relay = relay_for(gate)
    data = await collect(await post(relay, "/v1/messages", cc_request([FIRST], tools=TOOLS)))
    assert partials(data) == {
        2: "[1, 2]",
        3: '{"file_path": "/a',
        4: '{"file_path":"/app/README"}',
    }
    message = as_claude_code(data)
    assert message["stop_reason"] == "max_tokens"
    assert [block["input"] for block in message["content"][2:]] == [
        [1, 2],
        {},
        {"file_path": "/app/README"},
    ]
    assert not gate.state.latched


@pytest.mark.parametrize(
    "reply, kinds",
    [
        (cut(text="half a sente", reasoning=None), ["text"]),
        (cut(text="", reasoning="thinking still"), ["thinking"]),
        (cut(text="", reasoning=None), []),
    ],
    ids=["text_only", "thinking_only", "nothing"],
)
async def test_a_cut_reply_without_a_tool_call_is_max_tokens_as_it_is(reply, kinds) -> None:
    gate = Gate(reply)
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", cc_request([FIRST], stream=False))
    message = json.loads(response.body)
    assert response.status == 200 and message["stop_reason"] == "max_tokens"
    assert [block["type"] for block in message["content"]] == kinds
    assert not gate.state.latched


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("finish", ["stop", "tool_calls"])
async def test_malformed_arguments_with_any_other_finish_still_latch(finish, stream) -> None:
    gate = Gate(completion("", calls=[tool_call("Write", CUT_WRITE, "call_w")], finish=finish))
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", cc_request([FIRST], stream=stream))
    if stream:
        errors = [e for n, e in events(await collect(response)) if n == "error"]
        assert [e["error"]["message"] for e in errors] == [rl.MALFORMED_ARGUMENTS]
    else:
        assert response.status == 502
        assert json.loads(response.body)["error"]["message"] == rl.MALFORMED_ARGUMENTS
    assert gate.state.latched


RESPONSES_TOOLS = [
    {"type": "function", "name": "exec_command", "parameters": {"type": "object"}},
    {
        "type": "custom",
        "name": "apply_patch",
        "description": "patch",
        "format": {"type": "grammar", "syntax": "lark", "definition": "start: x"},
    },
]


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
async def test_the_responses_route_carries_cut_arguments_as_received_and_is_incomplete(
    stream,
) -> None:
    """A function call's arguments as received, the complete one's and the cut one's; the
    response ``incomplete`` (``max_output_tokens``), its last item ``incomplete`` and the others
    ``completed``, as vLLM 0.35's ``build_response_output_items`` builds them."""
    gate = Gate(
        cut(
            tool_call("exec_command", '{"cmd": "ls"}', "c1"),
            tool_call("exec_command", '{"cmd": "ma', "c2"),
            reasoning=None,
        )
    )
    relay = relay_for(gate)
    request = {"model": "gpt-x", "stream": stream, "input": "go", "tools": RESPONSES_TOOLS}
    response = await post(relay, "/v1/responses", request)
    assert response.status == 200
    if stream:
        data = await collect(response)
        done = [e for n, e in events(data) if n == "response.function_call_arguments.done"]
        assert [e["arguments"] for e in done] == ['{"cmd": "ls"}', '{"cmd": "ma']
        name, last = events(data)[-1]
        assert name == "response.incomplete"
        reply = last["response"]
    else:
        reply = json.loads(response.body)
    assert reply["status"] == "incomplete"
    assert reply["incomplete_details"] == {"reason": "max_output_tokens"}
    assert [(item["type"], item.get("call_id"), item["status"]) for item in reply["output"]] == [
        ("message", None, "completed"),
        ("function_call", "c1", "completed"),
        ("function_call", "c2", "incomplete"),
    ]
    calls = [item for item in reply["output"] if item["type"] == "function_call"]
    assert [(c["call_id"], c["arguments"]) for c in calls] == [
        ("c1", '{"cmd": "ls"}'),
        ("c2", '{"cmd": "ma'),
    ]
    assert not gate.state.latched


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
async def test_a_cut_custom_tool_calls_input_is_its_arguments_as_received(stream) -> None:
    """As vLLM 0.35's ``decode_custom_tool_input`` passes through text that does not decode."""
    patch = '{"input": "*** Begin Patch\\n*** Add File: a.py\\n+print('
    gate = Gate(cut(tool_call("apply_patch", patch, "c1"), reasoning=None))
    relay = relay_for(gate)
    request = {"model": "gpt-x", "stream": stream, "input": "go", "tools": RESPONSES_TOOLS}
    response = await post(relay, "/v1/responses", request)
    if stream:
        data = await collect(response)
        done = [e for n, e in events(data) if n == "response.custom_tool_call_input.done"]
        assert [e["input"] for e in done] == [patch]
        reply = events(data)[-1][1]["response"]
    else:
        reply = json.loads(response.body)
    assert reply["status"] == "incomplete"
    (item,) = reply["output"][1:]
    assert (item["type"], item["call_id"], item["input"]) == ("custom_tool_call", "c1", patch)
    assert not gate.state.latched


async def test_a_cut_responses_reply_without_a_call_ends_in_an_incomplete_message() -> None:
    gate = Gate(cut(text="half a sente", reasoning=None))
    relay = relay_for(gate)
    request = {"model": "gpt-x", "stream": False, "input": "go"}
    reply = json.loads((await post(relay, "/v1/responses", request)).body)
    assert reply["status"] == "incomplete"
    assert [(item["type"], item["status"]) for item in reply["output"]] == [
        ("message", "incomplete")
    ]


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
async def test_the_chat_route_passes_the_cut_reply_through_as_received(stream) -> None:
    gate = Gate(cut(tool_call("Write", CUT_WRITE, "call_w"), reasoning=None))
    relay = relay_for(gate)
    request = {"model": "any", "stream": stream, "messages": [FIRST]}
    response = await post(relay, "/v1/chat/completions", request)
    assert response.status == 200
    if stream:
        chunks = [e for _, e in events(await collect(response)) if e is not None]
        (call,) = chunks[0]["choices"][0]["delta"]["tool_calls"]
        finish = [c["choices"][0]["finish_reason"] for c in chunks if c.get("choices")]
        assert "length" in finish
    else:
        (choice,) = json.loads(response.body)["choices"]
        (call,) = choice["message"]["tool_calls"]
        assert choice["finish_reason"] == "length"
    assert call["function"]["arguments"] == CUT_WRITE
    assert not gate.state.latched


# ------------------------------------------------------- the plaintext path, the real gate


async def test_through_the_real_gate_a_cut_reply_completes_and_the_trial_goes_on() -> None:
    """The plaintext path (OpenRouter): the cut reply's call is ``completed`` 200 with its usage
    as received, the stored response the reply as received (``finish_reason`` length, the cut
    arguments kept), the delivered bytes the ``max_tokens`` Messages reply with the cut call; the
    next request, holding that call with input ``{}`` and its error result, goes through, nothing
    latches, and the trial's ``model_calls`` counts both calls, none failed, and the cut reply's
    tokens. Malformed arguments with ``finish_reason`` stop still fail the call and latch."""
    cut_reply = cut(tool_call("Write", CUT_WRITE, "call_w"), prompt=83_747)
    cut_reply["usage"] = {
        "prompt_tokens": 83_747,
        "completion_tokens": 32_768,
        "total_tokens": 83_747 + 32_768,
    }
    answers = [
        httpx.Response(200, json=cut_reply),
        httpx.Response(200, json=completion("Writing it in two parts.", reasoning=None)),
        httpx.Response(
            200, json=completion("", calls=[tool_call("Write", CUT_WRITE, "w2")], finish="stop")
        ),
    ]
    mock, seen = fakes.provider(lambda request: answers.pop(0))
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
    store = fakes.MemoryStore()
    run = gate_module.ModelGate(
        provider="openrouter",
        model=MODEL,
        key=fakes.KEY,
        recorder=recorder,
        store=store,
        grant=gate_module.RUN_BUDGET,
        max_output_tokens=32_768,
        transport=mock,
    )
    gate = run.for_trial()
    gate.start_trial("trial-1")
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", cc_request([FIRST], stream=False, tools=TOOLS))
    assert response.status == 200
    reply = json.loads(response.body)
    assert reply["stop_reason"] == "max_tokens" and reply["content"][2] == CUT_WRITE_USE
    results = records_of(sink.records, "model_call", "outcome")
    (first,) = results
    assert (first["status"], first["http_status"], first["error_code"]) == ("completed", 200, None)
    assert first["usage"] == cut_reply["usage"]
    stored = json.loads(
        next(v for k, v in store.bodies.items() if k[1] == first["response_sha256"])
    )
    (choice,) = stored["choices"]
    assert choice["finish_reason"] == "length"  # the cut, countable from the body
    assert choice["message"]["tool_calls"][0]["function"]["arguments"] == CUT_WRITE
    assert first["delivered"]["sha256"] == hashlib.sha256(response.body).hexdigest()
    assert not gate.state.latched
    following = cc_request(after_cut(reply["content"]), stream=False, tools=TOOLS)
    again = await post(relay, "/v1/messages", following)
    assert again.status == 200
    assert json.loads(again.body)["stop_reason"] == "end_turn"
    posts = [r for r in seen if r.method == "POST"]
    assert json.loads(posts[1].content)["messages"][-2:] == cut_turn()
    counted = gate.model_calls("trial-1")
    assert (counted["calls"], counted["failed_calls"]) == (2, 0)
    assert counted["completion_tokens"] == 32_768 + 40
    refused = await post(relay, "/v1/messages", cc_request(NEXT, stream=False))
    assert refused.status == 502 and gate.state.latched
    last = records_of(sink.records, "model_call", "outcome")[-1]
    assert (last["status"], last["error_code"]) == ("failed", "upstream_unusable")
    for record in sink.records:
        ss.validate_runner_record(record)


# -------------------------------------------------------- the encrypted path, streamed


def _served_cut(lines: list[bytes]) -> list[bytes]:
    """The served stream's shape in place of the fake's: reasoning, content and a Write call
    whose arguments the cut leaves incomplete, then ``length``, the final usage and ``[DONE]``."""
    base = {"id": "chatcmpl-cut", "object": "chat.completion.chunk", "created": 0}
    base["model"] = TEE_MODEL

    def event(delta: dict[str, Any] | None, finish: Any = None, usage: Any = None) -> list[bytes]:
        value: dict[str, Any] = {**base, "choices": []}
        if delta is not None:
            value["choices"] = [
                {"index": 0, "delta": delta, "logprobs": None, "finish_reason": finish}
            ]
        if usage is not None:
            value["usage"] = usage
        return [b"data: " + json.dumps(value).encode() + b"\n", b"\n"]

    head = {"index": 0, "id": "call_w", "type": "function"}
    head["function"] = {"name": "Write", "arguments": ""}
    usage = {"prompt_tokens": 900, "completion_tokens": 64, "total_tokens": 964}
    return [
        *event({"role": "assistant", "content": ""}),
        *event({"reasoning_content": "plan the "}),
        *event({"reasoning_content": "interpreter"}),
        *event({"content": "Writing the file now."}),
        *event({"tool_calls": [head]}),
        *event({"tool_calls": [{"index": 0, "function": {"arguments": CUT_WRITE[:30]}}]}),
        *event({"tool_calls": [{"index": 0, "function": {"arguments": CUT_WRITE[30:]}}]}),
        *event({}, finish="length"),
        *event(None, usage=usage),
        b"data: [DONE]\n",
        b"\n",
    ]


async def test_on_the_encrypted_path_a_cut_stream_reaches_claude_code_as_max_tokens(
    tmp_path, monkeypatch
) -> None:
    """The served stream through the relay of a variant run, streamed to the agent: the call is
    ``completed`` 200 with its usage, the stored response the assembled answer (``finish_reason``
    length, the cut arguments kept as received), the agent's stream ``max_tokens`` with its
    thinking, text and the cut call, whose ``input_json_delta`` is the arguments as received.
    Claude Code's next request, holding that call with input ``{}`` and its error result, goes
    through the gate as translated; nothing latches, and J13 passes with no finding."""
    edits = iter([_served_cut])
    chutes = make_chutes()
    chutes.stream_edit = lambda lines: next(edits, lambda kept: kept)(lines)
    request = {"model": TEE_MODEL, "max_tokens": 64, "stream": True, "messages": [FIRST]}
    request["tools"] = TOOLS
    blocks = {
        "content": [
            {"type": "thinking", "thinking": "plan the interpreter", "signature": "0" * 64},
            {"type": "text", "text": "Writing the file now."},
            CUT_WRITE_USE,
        ]
    }
    follow = {"model": TEE_MODEL, "max_tokens": 64, "messages": after_cut(blocks["content"])}
    follow["tools"] = TOOLS
    td, seen = await relay_run(tmp_path, monkeypatch, chutes, [request, follow])
    (status, data), (again, _) = seen["answers"]
    assert status == 200 and again == 200
    assert partials(data) == {2: CUT_WRITE}
    message = as_claude_code(data)
    assert message["stop_reason"] == "max_tokens"
    assert [block["type"] for block in message["content"]] == ["thinking", "text", "tool_use"]
    assert message["content"][0]["thinking"] == "plan the interpreter"
    assert message["content"][2] == CUT_WRITE_USE
    first, second = of(td, "chat")
    done = outcomes(td)
    assert (done[first["call_id"]]["status"], done[first["call_id"]]["http_status"]) == (
        "completed",
        200,
    )
    assert done[first["call_id"]]["usage"] == {
        "prompt_tokens": 900,
        "completion_tokens": 64,
        "total_tokens": 964,
    }
    stored = json.loads(body(td, done[first["call_id"]]["response_sha256"]))
    (choice,) = stored["choices"]
    assert choice["finish_reason"] == "length"
    assert choice["message"]["tool_calls"][0]["function"]["arguments"] == CUT_WRITE
    sent = json.loads(body(td, second["request_sha256"]))
    assert sent["messages"][-2:] == cut_turn("plan the interpreter")
    assert done[second["call_id"]]["status"] == "completed"
    assert relay_outcomes(td) == [("delivered", 200, None), ("delivered", 200, None)]
    assert not seen["gate"].state.latched
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
