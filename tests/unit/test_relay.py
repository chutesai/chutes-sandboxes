"""The OpenShell variant's model relay in the runner TD: Messages and Responses to chat completions
and back (text, tool calls, parallel calls, tool results with errors, stop reasons, usage, custom
tools, refusals), the synthesized streams (event order, the head first, keep-alives against a slow
gate), admission (the token, the trial, the size, JSON, the request bound counting refused
requests), the error mapping, the ``relay_call`` records and the HTTP/1.1 listener over loopback;
and the records in the runner chain (record v5 of a v5 runner session, through the run's
``Recorder`` and the shared intake): one pair per request, the bodies stored first, write before
send, a reply never delivered unrecorded, a stream the agent left, and the gate's ``via``."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import agents
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss

from tests.fakes import runner_td as fakes

pytestmark = pytest.mark.anyio
MODEL = "chutesai/Fixture-Model-TEE"
TOKEN = rl.mint_token()


def completion(text: str = "hello", *, calls: list | None = None, finish: str = "stop") -> dict:
    message: dict[str, Any] = {"role": "assistant", "content": text}
    if calls:
        message["tool_calls"] = calls
    return {
        "id": "chatcmpl-upstream",
        "object": "chat.completion",
        "created": 1,
        "model": MODEL,
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
    }


def call(name: str, arguments: str, ident: str = "call_1") -> dict:
    return {"id": ident, "type": "function", "function": {"name": name, "arguments": arguments}}


class FakeGate:
    """A trial's gate as the relay sees it: ``complete`` checks the reply as the real gate does
    (a reply the check refuses latches the trial), after an optional delay."""

    def __init__(
        self,
        reply: dict | None = None,
        *,
        delay: float = 0.0,
        provider="openrouter",
        refuse: gate_module.GateRefused | None = None,
    ) -> None:
        self.provider = provider
        self.e2ee = object() if provider == "chutes" else None
        self.state = gate_module.GateState(trial_id="trial-1")
        self.reply = reply or completion()
        self.delay = delay
        self.refuse = refuse
        self.bodies: list[dict] = []
        self.logical: list[str | None] = []
        self.via: list[str | None] = []

    async def complete(self, body, *, reply_check=None, logical_call_id=None, via=None):
        self.bodies.append(body)
        self.logical.append(logical_call_id)
        self.via.append(via)
        await asyncio.sleep(self.delay)
        if self.refuse is not None:
            gate_module.ModelGate._latch(self.state, "model_provider_error", "fixture")
            raise self.refuse
        problem = reply_check(self.reply) if reply_check is not None else None
        if problem is not None:
            gate_module.ModelGate._latch(self.state, "model_provider_error", problem)
            raise gate_module.GateRefused(502, "model_provider_error", problem)
        return self.reply


def relay_for(gate: FakeGate, **options) -> rl.Relay:
    relay = rl.Relay(model=MODEL, **options)
    relay.open_trial("trial-1", TOKEN, gate)
    return relay


async def post(relay: rl.Relay, path: str, body: Any, **headers: str) -> rl.Response:
    sent = {"x-api-key": TOKEN} if "authorization" not in headers else {}
    sent.update(headers)
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    return await relay.handle("POST", path, sent, data)


async def collect(response: rl.Response) -> bytes:
    assert response.stream is not None
    return b"".join([chunk async for chunk in response.stream])


def events(data: bytes) -> list[tuple[str | None, Any]]:
    out = []
    for block in data.decode().split("\n\n"):
        if not block.strip() or block.startswith(":"):
            continue
        name = None
        payload = None
        for line in block.split("\n"):
            if line.startswith("event: "):
                name = line[7:]
            elif line.startswith("data: "):
                payload = line[6:]
        out.append((name, None if payload == "[DONE]" else json.loads(payload)))
    return out


# ------------------------------------------------------------------ Messages


async def test_messages_text_tools_and_results_translate_to_one_chat_call() -> None:
    gate = FakeGate(
        completion(
            "done",
            calls=[call("Bash", '{"command":"ls"}'), call("Read", '{"path":"/x"}', "call_2")],
            finish="tool_calls",
        )
    )
    relay = relay_for(gate)
    body = {
        "model": "claude-sonnet-x",
        "max_tokens": 32000,
        "stream": False,
        "top_k": 3,
        "metadata": {"user_id": "u"},
        "system": [
            {"type": "text", "text": "be brief", "cache_control": {"type": "ephemeral"}},
            {"type": "text", "text": "really"},
        ],
        "tools": [{"name": "Bash", "description": "run", "input_schema": {"type": "object"}}],
        "tool_choice": {"type": "any", "disable_parallel_tool_use": True},
        "stop_sequences": ["END"],
        "messages": [
            {"role": "user", "content": "list files"},
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "hmm", "signature": "s"},
                    {"type": "text", "text": "running"},
                    {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": "ls"}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "tu_1",
                        "is_error": True,
                        "content": [{"type": "text", "text": "no such dir"}],
                    },
                    {"type": "text", "text": "try again"},
                ],
            },
            # Claude Code 2.1.327 sends system text inside messages too.
            {"role": "system", "content": [{"type": "text", "text": "reminder"}]},
        ],
        "context_management": {"edits": []},
        "output_config": {},
    }
    response = await post(relay, "/v1/messages?beta=true", body, **{"anthropic-beta": "x"})
    assert response.status == 200
    sent = gate.bodies[0]
    assert sent["model"] == MODEL and sent["max_tokens"] == 32000 and sent["stop"] == ["END"]
    assert sent["tool_choice"] == "required" and sent["parallel_tool_calls"] is False
    # System blocks join with nothing between them, as vLLM's Messages endpoint joins them.
    assert sent["messages"][0] == {"role": "system", "content": "be briefreally"}
    assert sent["messages"][2]["tool_calls"][0]["function"] == {
        "name": "Bash",
        "arguments": '{"command":"ls"}',
    }
    assert sent["messages"][3] == {
        "role": "tool",
        "tool_call_id": "tu_1",
        "content": "[tool error] no such dir",
    }
    assert sent["messages"][4] == {"role": "user", "content": "try again"}
    assert sent["messages"][5] == {"role": "system", "content": "reminder"}
    reply = json.loads(response.body)
    logical = gate.logical[0]
    assert reply["id"] == f"msg_{logical}" and reply["model"] == MODEL
    assert reply["stop_reason"] == "tool_use"
    assert [b["type"] for b in reply["content"]] == ["text", "tool_use", "tool_use"]
    assert reply["content"][2] == {
        "type": "tool_use",
        "id": "call_2",
        "name": "Read",
        "input": {"path": "/x"},
    }
    assert reply["usage"]["input_tokens"] == 11 and reply["usage"]["output_tokens"] == 7
    accept = relay.log.accepts()[0]
    assert accept["requested_model"] == "claude-sonnet-x"
    assert accept["ignored"] == [
        "anthropic-beta",
        "context_management",
        "metadata",
        "output_config",
        "top_k",
    ]


@pytest.mark.parametrize(
    ("finish", "stop"),
    [
        ("stop", "end_turn"),
        ("length", "max_tokens"),
        ("tool_calls", "tool_use"),
        ("content_filter", "refusal"),
        ("other", "end_turn"),
    ],
)
async def test_messages_stop_reasons(finish, stop) -> None:
    relay = relay_for(FakeGate(completion(finish=finish)))
    response = await post(relay, "/v1/messages", {"messages": [{"role": "user", "content": "x"}]})
    assert json.loads(response.body)["stop_reason"] == stop


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (
            # An OpenRouter run's trial (no e2ee): images are not offered.
            {"messages": [{"role": "user", "content": [{"type": "image", "source": {}}]}]},
            "called end to end encrypted only",
        ),
        (
            {"messages": [{"role": "user", "content": [{"type": "document", "source": {}}]}]},
            "documents are not offered",
        ),
        (
            {"messages": [], "tools": [{"type": "web_search_20250305", "name": "web_search"}]},
            "server tools",
        ),
        ({"messages": [], "stop_sequences": ["a", "b", "c", "d", "e"]}, "at most 4"),
    ],
)
async def test_messages_features_the_relay_does_not_offer_are_400(body, message) -> None:
    gate = FakeGate()
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", body)
    error = json.loads(response.body)
    assert response.status == 400 and error["type"] == "error"
    assert (
        error["error"]["type"] == "invalid_request_error" and message in error["error"]["message"]
    )
    assert gate.bodies == []


async def test_a_messages_stream_sends_its_head_first_then_keepalives_then_the_rest() -> None:
    gate = FakeGate(
        completion("hi", calls=[call("Bash", '{"command":"ls"}')], finish="tool_calls"), delay=0.08
    )
    relay = relay_for(gate, keepalive_seconds=0.02)
    response = await post(
        relay, "/v1/messages", {"stream": True, "messages": [{"role": "user", "content": "x"}]}
    )
    assert response.headers["content-type"] == "text/event-stream"
    data = await collect(response)
    names = [name for name, _ in events(data)]
    assert names[:2] == ["message_start", "ping"]
    pings = names[2 : names.index("content_block_start")]
    assert pings and set(pings) == {"ping"}
    assert names[names.index("content_block_start") :] == [
        "content_block_start",
        "content_block_delta",
        "content_block_stop",
        "content_block_start",
        "content_block_delta",
        "content_block_stop",
        "message_delta",
        "message_stop",
    ]
    parsed = events(data)
    assert parsed[0][1]["message"]["usage"]["output_tokens"] == 0
    delta = [p for n, p in parsed if n == "content_block_delta"]
    assert delta[0]["delta"] == {"type": "text_delta", "text": "hi"}
    assert delta[1]["delta"] == {"type": "input_json_delta", "partial_json": '{"command":"ls"}'}
    final = [p for n, p in parsed if n == "message_delta"][0]
    assert final["delta"]["stop_reason"] == "tool_use"
    assert final["usage"] == {"input_tokens": 11, "output_tokens": 7}
    outcome = [r for r in relay.log.records if r["stage"] == "outcome"][0]["data"]
    assert outcome["status"] == "delivered"
    assert outcome["model_delivered_sha256"] == rl.hashlib.sha256(data).hexdigest()


async def test_malformed_tool_arguments_are_a_502_api_error_and_latch_the_trial() -> None:
    gate = FakeGate(completion("", calls=[call("Bash", "[1, 2]")], finish="tool_calls"))
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", {"messages": [{"role": "user", "content": "x"}]})
    error = json.loads(response.body)["error"]
    assert response.status == 502 and error == {
        "type": "api_error",
        "message": rl.MALFORMED_ARGUMENTS,
    }
    assert gate.state.latched
    again = await post(relay, "/v1/messages", {"messages": [{"role": "user", "content": "x"}]})
    assert again.status == 403 and json.loads(again.body)["error"]["type"] == "permission_error"


# ------------------------------------------------------------------ Responses


async def test_responses_items_tools_and_custom_tools_translate() -> None:
    gate = FakeGate(
        completion(
            "",
            calls=[
                call("exec_command", '{"cmd":"ls"}', "c1"),
                call("apply_patch", '{"input":"*** Begin Patch"}', "c2"),
            ],
            finish="tool_calls",
        )
    )
    relay = relay_for(gate)
    body = {
        "model": "gpt-x",
        "stream": False,
        "store": False,
        "reasoning": {"effort": "low"},
        "instructions": "you are codex",
        "tools": [
            {"type": "function", "name": "exec_command", "parameters": {"type": "object"}},
            {
                "type": "custom",
                "name": "apply_patch",
                "description": "patch",
                "format": {"type": "grammar", "syntax": "lark", "definition": "start: x"},
            },
            {"type": "web_search"},
        ],
        "input": [
            {
                "type": "message",
                "role": "developer",
                "content": [{"type": "input_text", "text": "rules"}],
            },
            {"role": "user", "content": "fix it"},
            {"type": "reasoning", "summary": []},
            {
                "type": "function_call",
                "call_id": "a",
                "name": "exec_command",
                "arguments": '{"cmd":"pwd"}',
            },
            {"type": "custom_tool_call", "call_id": "b", "name": "apply_patch", "input": "p"},
            {"type": "function_call_output", "call_id": "a", "output": "/repo"},
            {"type": "custom_tool_call_output", "call_id": "b", "output": "ok"},
        ],
    }
    response = await post(relay, "/v1/responses", body, authorization=f"Bearer {TOKEN}")
    assert response.status == 200
    sent = gate.bodies[0]
    assert [m["role"] for m in sent["messages"]] == [
        "system",
        "system",
        "user",
        "assistant",
        "tool",
        "tool",
    ]
    assert len(sent["messages"][3]["tool_calls"]) == 2  # consecutive calls merged
    assert sent["messages"][3]["tool_calls"][1]["function"]["arguments"] == '{"input": "p"}'
    custom = sent["tools"][1]["function"]
    assert custom["parameters"]["required"] == ["input"] and "start: x" in custom["description"]
    assert len(sent["tools"]) == 2
    accept = relay.log.accepts()[0]
    assert accept["dropped_tools"] == ["web_search"]
    assert accept["ignored"] == ["reasoning", "store"]
    reply = json.loads(response.body)
    assert reply["id"] == f"resp_{gate.logical[0]}" and reply["status"] == "completed"
    assert [item["type"] for item in reply["output"]] == ["function_call", "custom_tool_call"]
    assert reply["output"][1]["input"] == "*** Begin Patch"
    assert reply["usage"]["total_tokens"] == 18


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ({"input": "x", "previous_response_id": "resp_1"}, "keeps no state"),
        (
            {
                "input": [
                    {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_image", "image_url": "x"}],
                    }
                ]
            },
            "input_image",
        ),
        ({"input": [{"type": "item_reference", "id": "x"}]}, "does not offer"),
    ],
)
async def test_responses_features_the_relay_does_not_offer_are_400(body, message) -> None:
    relay = relay_for(FakeGate())
    response = await post(relay, "/v1/responses", body)
    error = json.loads(response.body)["error"]
    assert response.status == 400 and error["type"] == "invalid_request_error"
    assert message in error["message"]


async def test_a_responses_stream_and_a_length_stop() -> None:
    gate = FakeGate(completion("partial", finish="length"), delay=0.06)
    relay = relay_for(gate, keepalive_seconds=0.02)
    response = await post(relay, "/v1/responses", {"stream": True, "input": "x"})
    data = await collect(response)
    assert data.count(b": keep-alive\n\n") >= 1
    parsed = events(data)
    assert [n for n, _ in parsed] == [
        "response.created",
        "response.in_progress",
        "response.output_item.added",
        "response.content_part.added",
        "response.output_text.delta",
        "response.output_text.done",
        "response.content_part.done",
        "response.output_item.done",
        "response.incomplete",
    ]
    assert [p["sequence_number"] for _, p in parsed] == list(range(9))
    final = parsed[-1][1]["response"]
    assert final["incomplete_details"] == {"reason": "max_output_tokens"}


# ------------------------------------------------------------------ chat and local endpoints


async def test_chat_completions_pass_through_and_stream_as_chunks() -> None:
    gate = FakeGate()
    relay = relay_for(gate)
    response = await post(
        relay,
        "/v1/chat/completions",
        {"model": "any", "stream": True, "messages": [{"role": "user", "content": "x"}]},
    )
    data = await collect(response)
    assert data.endswith(b"data: [DONE]\n\n")
    assert gate.bodies[0]["model"] == MODEL and "stream" not in gate.bodies[0]
    chunks = [p for _, p in events(data) if p is not None]
    assert chunks[0]["object"] == "chat.completion.chunk"
    assert chunks[0]["choices"][0]["delta"]["content"] == "hello"


async def test_models_and_hello_are_served_locally_and_are_not_model_calls() -> None:
    gate = FakeGate()
    relay = relay_for(gate)
    hello = await relay.handle("HEAD", "/api/hello", {}, b"")
    assert hello.status == 200 and hello.body == b""
    models = await relay.handle("GET", "/v1/models", {"x-api-key": TOKEN}, b"")
    assert json.loads(models.body)["data"][0]["id"] == MODEL
    missing = await relay.handle("POST", "/v1/messages/count_tokens", {"x-api-key": TOKEN}, b"{}")
    assert missing.status == 404 and json.loads(missing.body)["type"] == "error"
    assert relay.log.records == [] and gate.bodies == []


# ------------------------------------------------------------------ admission


async def test_a_wrong_missing_doubled_or_unresolved_token_is_401_with_no_trial() -> None:
    relay = relay_for(FakeGate())
    body = {"messages": []}
    for headers in (
        {"x-api-key": "wrong"},
        {},
        {"x-api-key": TOKEN, "authorization": f"Bearer {TOKEN}"},
        {"x-api-key": "openshell:resolve:env:ANTHROPIC_API_KEY"},
    ):
        response = await relay.handle("POST", "/v1/messages", headers, json.dumps(body).encode())
        assert response.status == 401
        assert json.loads(response.body)["error"]["type"] == "authentication_error"
    openai = await relay.handle("POST", "/v1/responses", {"authorization": "Bearer nope"}, b"{}")
    assert json.loads(openai.body)["error"]["code"] == "invalid_api_key"
    accepts = relay.log.accepts()
    assert len(accepts) == 5 and {a["trial_id"] for a in accepts} == {None}
    other = rl.Relay(model=MODEL)
    other.open_trial("trial-2", rl.mint_token(), FakeGate())
    assert (await post(other, "/v1/messages", body)).status == 401  # another trial's relay


async def test_a_finished_latched_or_unattested_trial_is_403() -> None:
    gate = FakeGate()
    relay = relay_for(gate)
    relay.close_trial("trial-1")
    response = await post(relay, "/v1/messages", {"messages": []})
    assert response.status == 403
    latched = FakeGate()
    latched.state.latched = True
    assert (await post(relay_for(latched), "/v1/responses", {"input": "x"})).status == 403
    chutes = FakeGate(provider="chutes")
    chutes.e2ee = None
    refused = await post(relay_for(chutes), "/v1/messages", {"messages": []})
    assert (
        refused.status == 403
        and "end to end encrypted" in json.loads(refused.body)["error"]["message"]
    )
    assert chutes.bodies == []


async def test_size_and_json_are_checked_after_the_token_and_counted() -> None:
    gate = FakeGate()
    relay = relay_for(gate, request_bound=3)
    big = b'{"messages": [], "x": "' + b"a" * rl.MAX_BODY_BYTES + b'"}'
    assert (await post(relay, "/v1/messages", big)).status == 413
    assert (await post(relay, "/v1/messages", b"{not json")).status == 400
    assert (await post(relay, "/v1/messages", {"messages": []})).status == 200
    fourth = await post(relay, "/v1/messages", {"messages": []})
    assert fourth.status == 403 and gate.state.latched
    assert len(relay.log.accepts("trial-1")) == 4
    statuses = [r["data"]["status"] for r in relay.log.records if r["stage"] == "outcome"]
    assert statuses == ["refused", "refused", "delivered", "refused"]


@pytest.mark.parametrize(
    ("refusal", "status", "kind"),
    [
        (gate_module.GateRefused(400, "model_budget_exceeded", "spent"), 403, "permission_error"),
        (
            gate_module.GateRefused(502, "model_provider_error", "upstream 529 after 9"),
            403,
            "permission_error",
        ),
    ],
)
async def test_a_refusal_the_gate_latches_on_is_403_never_a_retry_invitation(
    refusal, status, kind
) -> None:
    gate = FakeGate(refuse=refusal)
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", {"messages": []})
    assert response.status == status and json.loads(response.body)["error"]["type"] == kind
    responses = await post(relay_for(FakeGate(refuse=refusal)), "/v1/responses", {"input": "x"})
    assert json.loads(responses.body)["error"]["type"] == "insufficient_quota"
    outcome = [r for r in relay.log.records if r["stage"] == "outcome"][0]["data"]
    assert outcome["status"] == "failed" and outcome["logical_call_id"] == gate.logical[0]


async def test_a_stream_whose_call_fails_ends_with_an_error_event() -> None:
    gate = FakeGate(refuse=gate_module.GateRefused(502, "model_provider_error", "x"), delay=0.03)
    relay = relay_for(gate, keepalive_seconds=0.01)
    data = await collect(await post(relay, "/v1/messages", {"stream": True, "messages": []}))
    parsed = events(data)
    assert parsed[0][0] == "message_start" and parsed[-1][0] == "error"
    assert parsed[-1][1]["error"]["type"] == "permission_error"


# ------------------------------------------------------------------ the listener and parity


async def test_the_http_listener_serves_both_cli_shapes_over_loopback() -> None:
    gate = FakeGate(delay=0.05)
    relay = relay_for(gate, keepalive_seconds=0.02)
    server = await rl.start(relay, "127.0.0.1", 0, ssl_context=None)
    port = server.sockets[0].getsockname()[1]
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as http:
            hello = await http.head("/api/hello")
            assert hello.status_code == 200
            whole = await http.post(
                "/v1/messages?beta=true",
                headers={"x-api-key": TOKEN},
                json={"messages": [{"role": "user", "content": "x"}]},
            )
            assert whole.status_code == 200 and whole.json()["content"][0]["text"] == "hello"
            async with http.stream(
                "POST",
                "/v1/responses",
                headers={"authorization": f"Bearer {TOKEN}"},
                json={"stream": True, "input": "x"},
            ) as streamed:
                data = b"".join([chunk async for chunk in streamed.aiter_bytes()])
            assert data.startswith(b"event: response.created")
            assert b"event: response.completed" in data
    finally:
        server.close()
        await server.wait_closed()
    accepts = relay.log.accepts("trial-1")
    decisions = [
        {"relay": True, "decision": "allow", "method": "POST", "path": a["path"]} for a in accepts
    ]
    assert rl.relay_parity(accepts, decisions)
    assert not rl.relay_parity(accepts, decisions[:1])


def test_each_clis_relay_profile_allows_exactly_the_served_rows_and_compiles() -> None:
    """The runner's profiles and templates are the shared compiler's (the digests run spec v4
    signs and sandbox-api pins): each compiles as a hosted agent's one provider with
    ``hosted-policy-v1``, and its rows are exactly the ones the relay serves."""
    from chutes_sandboxes import shared_openshell_policy as op

    platform = {"schema": "chutes.sandbox-platform-endpoints.v1", "names": [], "cidrs": []}
    relay = {"address": "10.128.0.7", "name": agents.RELAY_NAME, "port": agents.RELAY_PORT}
    for agent in (agents.CLAUDE_CODE, agents.CODEX):
        profile = agents.relay_profile(agent)
        assert profile == op.relay_profile(agent.name, agents.RELAY_PORT)
        rules = profile["endpoints"][0]["rules"]
        assert [(r["allow"]["method"], r["allow"]["path"]) for r in rules] == list(
            agents.RELAY_PATHS
        )
        assert {path for method, path in agents.RELAY_PATHS if method == "POST"} == set(
            rl.MODEL_PATHS
        )
        assert profile["credentials"][0]["env_vars"] == [agent.env_var]
        assert profile["binaries"] == [agent.binary]
        compiled, plan = op.hosted_fence(agent.name, [], [], relay, platform)
        assert compiled.provider_names == ["run-relay"]
        assert plan["agent"] == {"allow": [], "relay": relay}
        assert agents.relay_profile_sha256(agent) == op.profile_sha256(profile)
        assert agents.policy_template_sha256(agent) == op.policy_template_sha256(agent.name)
    assert agents.RELAY_PORT == 18443  # sandbox-api's SANDBOX_OPENSHELL_RELAY_PORT default
    config = agents.codex_config(agents.relay_url(agents.RELAY_NAME, agents.RELAY_PORT), MODEL)
    assert 'wire_api = "responses"' in config and "stream_idle_timeout_ms = 600000" in config
    assert 'env_key = "RUN_RELAY_TOKEN"' in config
    assert "https://model-relay.sandbox.chutes.internal:18443/v1" in config
    env = agents.claude_code_env("https://model-relay.sandbox.chutes.internal:18443", MODEL)
    assert env["API_TIMEOUT_MS"] == "600000" and "ANTHROPIC_API_KEY" not in env
    assert int(env["API_TIMEOUT_MS"]) / 1000 > gate_module.CALL_DEADLINE


async def test_any_other_gate_failure_is_answered_and_recorded() -> None:
    """A failure the gate does not turn into a refusal still gets an answer (500, or 403 when
    the trial is latched) and its relay_call outcome; the connection never just drops."""

    class Broken(FakeGate):
        async def complete(self, body, *, reply_check=None, logical_call_id=None, via=None):
            raise RuntimeError("a defect")

    relay = relay_for(Broken())
    response = await post(relay, "/v1/messages", {"messages": []})
    assert response.status == 500 and json.loads(response.body)["error"]["type"] == "api_error"
    streamed = await collect(await post(relay, "/v1/responses", {"stream": True, "input": "x"}))
    assert events(streamed)[-1][0] == "error"
    outcomes = [r["data"]["status"] for r in relay.log.records if r["stage"] == "outcome"]
    assert outcomes == ["failed", "failed"]


# ------------------------------------------------------------------ the runner chain's records

V5_RUNNER = {"schema": ss.SESSION_SCHEMA_V5, "role": ss.RUNNER_ROLE}


async def recorded(gate: FakeGate, *, store: fakes.MemoryStore | None = None, **options):
    """A relay recording through the run's recorder into a synthetic sandboxd applying the shared
    intake with a v5 runner session's tables, after the chain's ``run_open``."""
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
    store = store or fakes.MemoryStore()
    relay = rl.Relay(model=MODEL, log=rl.RecordRelayLog(recorder, store), **options)
    relay.open_trial("trial-1", TOKEN, gate)
    return relay, sink, store


def relay_records(sink: fakes.SyntheticSandboxd) -> list[dict]:
    return [r for r in sink.records if r["op"] == "relay_call"]


async def test_every_relay_call_is_a_relay_call_pair_in_the_runner_chain() -> None:
    gate = FakeGate()
    relay, sink, store = await recorded(gate)
    assert rec.record_schema(V5_RUNNER) == ss.RECORD_SCHEMA_V5
    whole = await post(relay, "/v1/messages?beta=true", {"messages": [], "model": "x"})
    streamed = await post(relay, "/v1/responses", {"stream": True, "input": "hi"})
    delivered = await collect(streamed)
    refused = await post(relay, "/v1/chat/completions", b"not json")
    stranger = await relay.handle(
        "POST", "/v1/messages", {"x-api-key": "not-the-token"}, b'{"messages":[]}'
    )
    assert (whole.status, refused.status, stranger.status) == (200, 400, 401)
    records = relay_records(sink)
    pairs = [(r["stage"], r["data"]["call_id"]) for r in records]
    assert [stage for stage, _ in pairs] == ["accept", "outcome"] * 4
    ids = [call_id for stage, call_id in pairs if stage == "accept"]
    assert len(set(ids)) == 4 and all(i.startswith("c") for i in ids)  # the recorder's call ids
    accepts = [r["data"] for r in records if r["stage"] == "accept"]
    assert [a["path"] for a in accepts] == [
        "/v1/messages",  # without its query
        "/v1/responses",
        "/v1/chat/completions",
        "/v1/messages",
    ]
    assert [a["trial_id"] for a in accepts] == ["trial-1", "trial-1", "trial-1", None]
    assert accepts[0]["requested_model"] == "x" and accepts[0]["protocol"] == "anthropic-messages"
    outcomes = [r["data"] for r in records if r["stage"] == "outcome"]
    assert [o["status"] for o in outcomes] == ["delivered", "delivered", "refused", "refused"]
    assert outcomes[0]["model_delivered_sha256"] == rec.sha256_hex(whole.body)
    assert outcomes[1]["model_delivered_sha256"] == rec.sha256_hex(delivered)
    assert outcomes[1]["model_delivered_bytes"] == len(delivered)
    assert outcomes[3]["error_type"] == "authentication_error"
    # The gate's calls carry via relay and the relay's logical call ids.
    assert gate.via == ["relay", "relay"]
    assert [o["logical_call_id"] for o in outcomes[:2]] == gate.logical
    # Every body a record names is stored under its kind, and the shared readers find them.
    calls = ss.relay_calls(sink.records, "trial-1") + ss.relay_calls(sink.records, None)
    for accept, outcome in calls:
        for kind, sha, size in ss.relay_call_bodies(accept, outcome):
            assert len(store.bodies[(kind, sha)]) == size
    assert ss.relay_call_requests(sink.records, "trial-1") == sorted(
        [("POST", "/v1/messages"), ("POST", "/v1/responses"), ("POST", "/v1/chat/completions")]
    )
    for record in sink.records:
        ss.validate_runner_record(record)


async def test_a_relay_call_whose_accept_cannot_be_written_is_never_sent() -> None:
    gate = FakeGate()
    store = fakes.MemoryStore()
    store.fail.add("relay_request")
    relay, sink, _ = await recorded(gate, store=store)
    response = await post(relay, "/v1/messages", {"messages": []})
    assert response.status == 403
    assert json.loads(response.body)["error"]["type"] == "permission_error"
    assert gate.bodies == [] and relay_records(sink) == []
    assert gate.state.latched and gate.state.latch_detail == "harness_error"
    again = await post(relay, "/v1/messages", {"messages": []})
    assert again.status == 403 and gate.bodies == []


async def test_a_reply_the_relay_cannot_record_is_never_delivered() -> None:
    store = fakes.MemoryStore()
    store.fail.add("model_delivered")
    gate = FakeGate(completion("secret-free text"))
    relay, sink, _ = await recorded(gate, store=store)
    response = await post(relay, "/v1/messages", {"messages": []})
    assert response.status == 500 and b"secret-free text" not in response.body
    outcome = [r for r in relay_records(sink) if r["stage"] == "outcome"][0]["data"]
    assert outcome["status"] == "failed" and outcome["model_delivered_sha256"] is None
    assert gate.state.latched
    gate2 = FakeGate(completion("streamed text"))
    relay2, sink2, _ = await recorded(gate2, store=store)
    data = await collect(await post(relay2, "/v1/messages", {"messages": [], "stream": True}))
    assert b"streamed text" not in data and events(data)[-1][0] == "error"
    outcome = [r for r in relay_records(sink2) if r["stage"] == "outcome"][0]["data"]
    assert outcome["status"] == "failed"


async def test_requests_no_token_admits_are_recorded_up_to_the_runs_bound() -> None:
    relay, sink, _ = await recorded(FakeGate(), request_bound=2)
    for _ in range(3):
        response = await relay.handle(
            "POST", "/v1/messages", {"x-api-key": "wrong"}, b'{"messages":[]}'
        )
        assert response.status == 401
    assert len([r for r in relay_records(sink) if r["stage"] == "accept"]) == 2
    assert relay.unadmitted == 2


async def test_a_stream_the_agent_leaves_is_recorded_failed_and_drained() -> None:
    gate = FakeGate(delay=0.2)
    relay, sink, _ = await recorded(gate, keepalive_seconds=0.05)
    response = await post(relay, "/v1/messages", {"messages": [], "stream": True})
    assert response.stream is not None
    head = await response.stream.__anext__()
    assert head.startswith(b"event: message_start")
    await response.stream.aclose()  # the agent went away
    assert await relay.drain("trial-1", 5.0)
    outcome = [r for r in relay_records(sink) if r["stage"] == "outcome"][0]["data"]
    assert outcome["status"] == "failed" and outcome["error_type"] == rl.CLIENT_CLOSED
    after = await post(relay, "/v1/messages", {"messages": []})
    assert after.status == 403  # drained: the trial is closed


ACCEPT_ARGS = {
    "call_id": "c0001",
    "purpose": "chat",
    "logical_call_id": "l-0123456789ab",
    "wire_attempt": 1,
    "trial_id": "trial-1",
    "attempt": 1,
    "provider": "openrouter",
    "url": "https://openrouter.ai/api/v1/chat/completions",
    "reserved_requests": 1,
    "reserved_tokens": 10,
}


def test_a_relay_calls_model_call_carries_via_in_record_v5_only() -> None:
    accept = rec.model_call_accept(**ACCEPT_ARGS, request=b"{}", via="relay")
    rec.check(*accept, schema=ss.RECORD_SCHEMA_V5)
    with pytest.raises(rec.RecordError):
        rec.check(*accept, schema=ss.RECORD_SCHEMA_V4)
    assert (
        "via"
        not in rec.model_call_accept(
            **{**ACCEPT_ARGS, "request": b"{}"}  # no via: absent, never null
        )[2]
    )
