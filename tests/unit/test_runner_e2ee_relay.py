"""A variant run's relay calls on the encrypted path, against the fake Chutes whose instance side
is the chutes SDK's own E2EE handler (``tests.fakes.chutes_e2ee_api``): a Messages request's image
reaches the attested instance end to end encrypted as an ``image_url`` part, reserved at its token
bound. A relay call's 400 is read for its form: the instance's envelope, opened under the call's
key, reaches the agent as a 400 with the server's message (whole or streamed), recorded as a
delivered call, and the trial goes on; an envelope that does not open latches; the transport
cipher's form, which cannot be opened, is passed on three times a trial and latches the fourth;
readable text latches, and so does any form on a call that is not the relay's. Synthetic keys and
image bytes only."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner import variant

from tests.fakes.chutes_e2ee_api import REFUSAL_MESSAGE, FakeChutes
from tests.fakes.e2ee import MODEL
from tests.fakes.runner_td import records_of, trial_result
from tests.unit.test_runner_e2ee import (  # noqa: F401 (the module's autouse fixtures)
    _fast_resends,
    _listing_rate_apart,
    body,
    e2ee_td,
    j13,
    make_chutes,
    of,
    outcomes,
)
from tests.unit.test_td_main import (
    _process_state,  # noqa: F401 (an autouse fixture)
    _relay_material,
    _variant_runner,
    _variant_spec,
)

pytestmark = pytest.mark.anyio
PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(56)).decode("ascii")
LOOK = {
    "model": MODEL,
    "max_tokens": 64,
    "messages": [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "what is this?"},
                {
                    "type": "image",
                    "source": {"type": "base64", "media_type": "image/png", "data": PNG},
                },
            ],
        }
    ],
}
TEXT = {"model": MODEL, "max_tokens": 64, "messages": [{"role": "user", "content": "go on"}]}


async def relay_run(
    tmp_path, monkeypatch, chutes: FakeChutes, requests: list[dict[str, Any]]
) -> tuple[Any, dict[str, Any]]:
    """A variant run (run spec v4 on a v5 runner) on ``chutes`` whose one trial sends each of
    ``requests`` (Messages bodies) through the relay in turn, as Claude Code would; the relay's
    answers (each a status and the bytes the agent received, a stream's collected), the trial's
    gate and its id."""
    started: list[Any] = []
    real = variant.start_relay

    async def spy(**kwargs):
        served = await real(**kwargs)
        started.append(served)
        return served

    monkeypatch.setattr(variant, "start_relay", spy)
    seen: dict[str, Any] = {"answers": []}

    async def relaying(ctx):
        (served,) = started
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        token = rl.mint_token()
        served.relay.open_trial(ctx.trial_id, token, gate)  # as RunnerRelay.admit does
        seen.update(gate=gate, trial_id=ctx.trial_id)
        for request in requests:
            answer = await served.relay.handle(
                "POST", "/v1/messages", {"x-api-key": token}, json.dumps(request).encode()
            )
            data = answer.body
            if answer.stream is not None:
                data = b"".join([chunk async for chunk in answer.stream])
            seen["answers"].append((answer.status, data))
        return trial_result(ctx, "failed")

    spki, material = _relay_material()
    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=relaying,
        spec_edit=_variant_spec,
        session_edit=_variant_runner(spki),
    )
    td.sink.handover_doc["relay"] = material
    td.env.relay_listen = ("127.0.0.1", 0)
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    return td, seen


def relay_outcomes(td) -> list[tuple[str, int, str | None]]:
    return [
        (o["status"], o["http_status"], o["error_type"])
        for o in records_of(td.records, "relay_call", "outcome")
    ]


def error_codes(td) -> list[str | None]:
    return [outcomes(td)[chat["call_id"]]["error_code"] for chat in of(td, "chat")]


def last_event(data: bytes) -> tuple[str, Any]:
    block = [b for b in data.decode().split("\n\n") if b.strip()][-1]
    name, payload = block.split("\n", 1)
    return name.removeprefix("event: "), json.loads(payload.removeprefix("data: "))


async def test_a_relay_calls_image_reaches_the_attested_instance_encrypted(
    tmp_path, monkeypatch
) -> None:
    chutes = make_chutes()
    td, seen = await relay_run(tmp_path, monkeypatch, chutes, [LOOK])
    ((status, data),) = seen["answers"]
    assert status == 200, data
    assert json.loads(data)["content"][0] == {"type": "text", "text": "ok"}
    (invoked,) = chutes.invoked  # the instance side decrypted the request
    assert invoked["body"]["messages"] == [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "what is this?"},
                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{PNG}"}},
            ],
        }
    ]
    (chat,) = of(td, "chat")
    assert chat["via"] == "relay" and chat["url"] == ss.E2EE_INVOKE_URL
    # Reserved at the image's token bound, not its bytes: the stored request's prompt bound plus
    # the max_tokens it carries.
    sent = json.loads(body(td, chat["request_sha256"]))
    assert chat["reserved"]["tokens"] == gate_module.prompt_bound(sent) + sent["max_tokens"]
    url = f"data:image/png;base64,{PNG}"
    assert gate_module.prompt_bound(sent) == (
        len(json.dumps(sent).encode())
        + gate_module.TEMPLATE_ALLOWANCE
        + gate_module.IMAGE_TOKEN_BOUND
        - len(url)
    )
    outcome = outcomes(td)[chat["call_id"]]
    assert outcome["status"] == "completed" and outcome["e2ee"]["aead"] == "ok"
    assert relay_outcomes(td) == [("delivered", 200, None)]
    assert not seen["gate"].state.latched
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_the_models_opened_400_reaches_the_agent_with_its_message_and_the_trial_goes_on(
    tmp_path, monkeypatch
) -> None:
    chutes = make_chutes()
    chutes.invoke_answers += [chutes.model_refusal, chutes.model_refusal]
    td, seen = await relay_run(
        tmp_path, monkeypatch, chutes, [LOOK, {**LOOK, "stream": True}, TEXT]
    )
    (whole_status, whole), (stream_status, streamed), (served, _) = seen["answers"]
    assert whole_status == 400
    assert json.loads(whole)["error"] == {
        "type": "invalid_request_error",
        "message": REFUSAL_MESSAGE,
    }
    assert stream_status == 200  # the head went before the reply
    assert streamed.startswith(b"event: message_start")
    assert last_event(streamed) == (
        "error",
        {"type": "error", "error": {"type": "invalid_request_error", "message": REFUSAL_MESSAGE}},
    )
    assert served == 200 and not seen["gate"].state.latched
    assert [call.get("refused", False) for call in chutes.invoked] == [True, True, False]
    chats = of(td, "chat")  # no refused call was sent again
    assert len({chat["logical_call_id"] for chat in chats}) == 3
    assert error_codes(td) == ["upstream_400_opened", "upstream_400_opened", None]
    assert relay_outcomes(td) == [
        ("delivered", 400, None),
        ("delivered", 400, None),
        ("delivered", 200, None),
    ]
    logical = [o["logical_call_id"] for o in records_of(td.records, "relay_call", "outcome")]
    assert logical == [chat["logical_call_id"] for chat in chats]
    counted = seen["gate"].model_calls(seen["trial_id"])
    assert (counted["calls"], counted["failed_calls"]) == (3, 2)
    found = j13(td, monkeypatch)
    assert found["run"] == "pass"


async def test_the_transport_ciphers_form_is_passed_on_three_times_then_latches(
    tmp_path, monkeypatch
) -> None:
    chutes = make_chutes()
    chutes.invoke_answers += [chutes.model_refusal_sealed] * 4
    td, seen = await relay_run(tmp_path, monkeypatch, chutes, [TEXT] * 5)
    statuses = [status for status, _ in seen["answers"]]
    assert statuses == [400, 400, 400, 403, 403]
    assert json.loads(seen["answers"][0][1])["error"]["message"] == rl.MODEL_REFUSED
    state = seen["gate"].state
    assert state.sealed_refusals == 4
    assert state.latched and state.latch_note == "model_attestation_failed"
    assert error_codes(td) == ["upstream_400_sealed"] * 4
    assert relay_outcomes(td) == [
        ("delivered", 400, None),
        ("delivered", 400, None),
        ("delivered", 400, None),
        ("failed", 403, "permission_error"),
        ("refused", 403, "permission_error"),
    ]


async def test_an_envelope_that_does_not_open_latches(tmp_path, monkeypatch) -> None:
    chutes = make_chutes()
    chutes.invoke_answers.append(chutes.model_refusal_other_key)
    td, seen = await relay_run(tmp_path, monkeypatch, chutes, [TEXT, TEXT])
    assert [status for status, _ in seen["answers"]] == [403, 403]
    state = seen["gate"].state
    assert state.latched and state.latch_note == "model_attestation_failed"
    assert (
        state.latch_cause
        == "upstream 400: the answer's envelope does not open under the call's key"
    )
    assert error_codes(td) == ["upstream_400_aead_failed"]


@pytest.mark.parametrize(
    "detail",
    [
        "Instance does not belong to the specified chute",
        '{"detail":"E2E decryption failed"}',
        base64.b64encode(bytes(64)).decode("ascii"),
    ],
)
async def test_a_400_not_told_from_a_refusal_of_the_encrypted_request_latches(
    tmp_path, monkeypatch, detail
) -> None:
    chutes = make_chutes()
    chutes.invoke_answers.append(httpx.Response(400, json={"detail": detail}))
    td, seen = await relay_run(tmp_path, monkeypatch, chutes, [TEXT, TEXT])
    assert [status for status, _ in seen["answers"]] == [403, 403]
    state = seen["gate"].state
    assert state.latched and state.latch_note == "model_attestation_failed"
    assert relay_outcomes(td) == [
        ("failed", 403, "permission_error"),
        ("refused", 403, "permission_error"),
    ]
    assert error_codes(td) == ["upstream_400"] and chutes.invoked == []


@pytest.mark.parametrize("refusal", ["model_refusal", "model_refusal_sealed"])
async def test_any_form_on_a_call_that_is_not_the_relays_still_latches(tmp_path, refusal) -> None:
    chutes = make_chutes()
    chutes.invoke_answers.append(getattr(chutes, refusal))
    noted: list[tuple] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused) as info:
            await gate.chat([{"role": "user", "content": "one"}], max_tokens=64)
        noted.append((type(info.value), gate.state.latched, gate.state.latch_note))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert noted == [(gate_module.GateRefused, True, "model_attestation_failed")]
    assert error_codes(td) == ["upstream_400"]
