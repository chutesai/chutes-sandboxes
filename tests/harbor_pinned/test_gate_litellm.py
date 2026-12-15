"""Through pinned Harbor's LiteLLM, a dropped reply is sent upstream once.

The gate is the runner TD's (its calls recorded on the fake SL-19 socket, its bodies in a fake
store); each check reads the chain's ``model_call`` records instead of the pinned gate's call list
and day ledger."""

from __future__ import annotations

import pytest
from harbor.llms.lite_llm import LiteLLM

from tests.fakes.runner_td import gate_run

pytestmark = pytest.mark.anyio


async def test_loopback_server_and_litellm_single_upstream_call(tmp_path) -> None:
    """Through Harbor's LiteLLM, an upstream that drops the reply sees exactly one call."""
    import httpx

    def dropped(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadError("dropped", request=request)

    run = await gate_run(dropped)
    g = run.gate
    url = await g.serve()
    llm = LiteLLM(model_name="openai/m/x", api_base=url, api_key="gate", num_retries=0)
    with pytest.raises(Exception):  # noqa: B017 - LiteLLM surfaces the failure
        await llm.call(prompt="hello")
    assert len(run.chats()) == 1
    assert [o["status"] for o in run.outcomes()] == ["outcome_unknown"]
    await g.aclose()


@pytest.mark.parametrize(
    "body",
    [
        {"error": {"message": "overloaded", "code": 529}},
        {"choices": []},
        {"object": "chat.completion"},
        {
            "choices": [{"message": {"role": "assistant", "content": "Done."}}],
            "usage": {"total_tokens": 10, "prompt_tokens": "unknown", "completion_tokens": 2},
        },
        # Shapes pinned LiteLLM rejects (its own retry layer then resends the call twice
        # more); the gate counts each as no usable completion.
        {"choices": [{"message": {"role": {"type": "assistant"}, "content": "Done."}}]},
        {"choices": [{"message": {"role": "robot", "content": "Done."}}]},
        {"choices": [{"message": {"role": "assistant", "content": "Done."}, "finish_reason": {}}]},
        {"choices": [{"message": {"role": "assistant", "content": "x", "function_call": "f"}}]},
        {"choices": [{"message": {"role": "assistant", "content": "x", "reasoning": {"a": 1}}}]},
        {"choices": [{"message": {"role": "assistant", "content": "x", "audio": {}}}]},
        {"choices": [{"message": {"role": "assistant", "content": "x", "annotations": ["a"]}}]},
        {
            "choices": [
                {"message": {"role": "assistant", "content": "x"}, "logprobs": {"content": 1}}
            ]
        },
    ],
    ids=[
        "error-object",
        "no-choices",
        "no-choices-key",
        "bad-usage",
        "role-object",
        "role-unknown",
        "finish-reason-object",
        "function-call-string",
        "reasoning-object",
        "audio-empty",
        "annotation-string",
        "logprobs-malformed",
    ],
)
async def test_malformed_success_reaches_upstream_once_through_litellm(tmp_path, body) -> None:
    """Through pinned LiteLLM (num_retries=0), a 200 carrying no usable completion
    sends exactly one upstream call and latches the gate."""
    import httpx

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=body)

    run = await gate_run(handler)
    g = run.gate
    url = await g.serve()
    llm = LiteLLM(model_name="openai/m/x", api_base=url, api_key="gate", num_retries=0)
    with pytest.raises(Exception):  # noqa: B017 - LiteLLM surfaces the failure
        await llm.call(prompt="hello")
    assert len(calls) == 1
    assert g.state.latched and g.state.latch_detail == "model_provider_error"
    await g.aclose()


@pytest.mark.parametrize(
    "message",
    [
        {"content": "Done."},
        {"role": None, "content": "Done."},
        {"role": "assistant", "content": "Done.", "refusal": {"a": 1}},
        {"role": "assistant", "content": "Done.", "reasoning": "thought", "vendor": {"a": 1}},
    ],
    ids=["no-role", "null-role", "refusal-object", "extra-fields"],
)
# Pinned LiteLLM's own serializer warns about the odd `refusal` vector; it still accepts it.
@pytest.mark.filterwarnings("ignore:Pydantic serializer warnings")
async def test_replies_the_pinned_client_accepts_are_not_latched(tmp_path, message) -> None:
    """Negative: a reply pinned LiteLLM converts is usable: one upstream call,
    no latch, a settled ``ok`` record. The pinned-client check adds no false failures."""
    import httpx

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": message, "finish_reason": "stop"}],
                "usage": {"total_tokens": 3, "prompt_tokens": 2, "completion_tokens": 1},
            },
        )

    run = await gate_run(handler)
    g = run.gate
    url = await g.serve()
    llm = LiteLLM(model_name="openai/m/x", api_base=url, api_key="gate", num_retries=0)
    await llm.call(prompt="hello")
    assert len(calls) == 1 and not g.state.latched
    assert [o["status"] for o in run.outcomes()] == ["completed"]
    await g.aclose()


# ----------------------------------------------------------------------------- unrenderable replies

_USAGE = '"usage":{"total_tokens":3,"prompt_tokens":2,"completion_tokens":1}'
_DONE = '"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Done."}'


@pytest.mark.parametrize(
    "raw",
    [
        '{"choices":[{' + _DONE + ',"logprobs":{"content":[{"token":"D","logprob":NaN,'
        '"bytes":null,"top_logprobs":[]}]}}],' + _USAGE + "}",
        '{"choices":[{' + _DONE + "}]," + _USAGE + ',"x_vendor":Infinity}',
        '{"choices":[{' + _DONE + "}]," + _USAGE + ',"x_vendor":-Infinity}',
        '{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant",'
        '"content":"Done \\ud800"}}],' + _USAGE + "}",
    ],
    ids=["nan-logprob", "infinity-extra", "minus-infinity-extra", "lone-surrogate"],
)
async def test_a_reply_the_route_cannot_render_is_sent_once_and_latches(tmp_path, raw) -> None:
    """A 200 that passes every completion check but that the loopback route cannot render (NaN,
    Infinity, a lone surrogate) is a failed sent call. Through pinned LiteLLM the upstream sees
    exactly one call, the gate latches, the outcome is ``failed`` and its full reservation is
    charged (no settlement)."""
    import httpx

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            200, content=raw.encode(), headers={"content-type": "application/json"}
        )

    run = await gate_run(handler)
    g = run.gate
    url = await g.serve()
    llm = LiteLLM(model_name="openai/m/x", api_base=url, api_key="gate", num_retries=0)
    with pytest.raises(Exception):  # noqa: B017 - LiteLLM surfaces the failure
        await llm.call(prompt="hello")
    assert len(calls) == 1
    assert g.state.latched and g.state.latch_detail == "model_provider_error"
    (accept,), (outcome,) = run.accepts(), run.outcomes()
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_unusable")
    assert run.charges()["tokens"] == accept["reserved"]["tokens"] == g.state.trial_tokens
    await g.aclose()


async def test_the_route_sends_the_bytes_it_rendered(tmp_path) -> None:
    """Negative: a renderable reply with non-ASCII text and a vendor field
    goes through once, settles `ok`, and the client receives Starlette's own rendering of it."""
    import json

    import httpx
    from chutes_sandboxes_runner.gate import render_reply
    from starlette.responses import JSONResponse

    reply = {
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "Done é世 \U0001f600"},
            }
        ],
        "usage": {"total_tokens": 3, "prompt_tokens": 2, "completion_tokens": 1},
        "x_vendor": {"score": 1.5},
    }
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=reply)

    run = await gate_run(handler)
    g = run.gate
    url = await g.serve()
    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"{url}/chat/completions",
            json={"model": "openai/m/x", "messages": [{"role": "user", "content": "hi"}]},
        )
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.content == render_reply(reply) == JSONResponse(reply).body
    assert json.loads(response.content) == reply
    assert len(calls) == 1 and not g.state.latched
    assert [o["status"] for o in run.outcomes()] == ["completed"]
    llm = LiteLLM(model_name="openai/m/x", api_base=url, api_key="gate", num_retries=0)
    await llm.call(prompt="hello")
    assert len(calls) == 2
    assert [o["status"] for o in run.outcomes()] == ["completed", "completed"]
    await g.aclose()


# --------------------------------------------------------------- queued retries, pinned LiteLLM


async def test_pinned_litellm_retries_queued_at_finalization_never_reach_the_next_trial(
    tmp_path,
) -> None:
    """Through pinned LiteLLM: with a short client timeout its retry layer queues further requests
    behind the open call at the gate; the agent then gives up, the trial is finalized and the next
    one starts. Nothing queued is forwarded: the upstream sees one call, every reservation is the
    old trial's, the old trial is latched and the next trial starts empty: no queued retry reserves
    or settles under the next trial."""
    import asyncio
    import json

    import httpx

    release = asyncio.Event()
    calls = []

    async def upstream(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content))
        await release.wait()
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    run = await gate_run(upstream)
    g = run.gate
    url = await g.serve()
    llm = LiteLLM(model_name="openai/m/x", api_base=url, api_key="gate", num_retries=0, timeout=0.2)
    agent = asyncio.ensure_future(llm.call(prompt="old trial"))
    try:
        for _ in range(2000):
            if len(g._lock._waiters or ()) >= 2 or agent.done():
                break
            await asyncio.sleep(0.01)
        assert len(g._lock._waiters or ()) >= 2  # two retries queued behind the open call
        agent.cancel()  # the agent gives up (Harbor's agent timeout)
        await asyncio.gather(agent, return_exceptions=True)
        old = g.state
        await g.finish_trial(wait_seconds=0.5)
        assert not old.sends and old.latched
        g.start_trial("next-trial")
        release.set()
        for _ in range(100):
            if not g._lock.locked() and not g._lock._waiters:
                break
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)
        assert len(calls) == 1
        assert [a["trial_id"] for a in run.accepts()] == ["trial-1"]
        assert [o["status"] for o in run.outcomes()] == ["outcome_unknown"]
        assert g.state.trial_tokens == 0 and not g.state.latched
    finally:
        agent.cancel()
        release.set()
        await asyncio.gather(agent, return_exceptions=True)
        await g.aclose()


# ------------------------------------------------ a reply's reasoning in either field (Ergo's)


@pytest.mark.parametrize("field", ["reasoning_content", "reasoning"])
async def test_terminus_2s_client_reads_the_reasoning_from_either_field(tmp_path, field) -> None:
    """Through the loopback route and pinned LiteLLM (Terminus-2's client): a reply carrying its
    reasoning in ``reasoning`` (Amazon-FMR/Ergo-TEE) reaches Harbor's ``LLMResponse`` as
    ``reasoning_content``, as one in ``reasoning_content`` does; the call completes unlatched and
    the delivered bytes keep the field as the provider sent it."""
    import json

    import httpx
    from chutes_sandboxes_runner import gate as gm

    message = {"role": "assistant", "content": "Done.", field: "thought"}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                "usage": {"total_tokens": 3, "prompt_tokens": 2, "completion_tokens": 1},
            },
        )

    run = await gate_run(handler)
    g = run.gate
    url = await g.serve()
    llm = LiteLLM(model_name="openai/m/x", api_base=url, api_key="gate", num_retries=0)
    response = await llm.call(prompt="hello")
    assert response.content == "Done." and response.reasoning_content == "thought"
    assert not g.state.latched
    assert [o["status"] for o in run.outcomes()] == ["completed"]
    stored = [d for (kind, _), d in run.store.bodies.items() if kind == "model_response"]
    assert gm.reasoning_of(json.loads(stored[0])["choices"][0]["message"]) == "thought"
    await g.aclose()
