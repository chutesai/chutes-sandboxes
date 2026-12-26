"""The model gate's images and the model server's own 400. A user message may hold ``image_url``
parts with a canonical base64 data URI of an offered type only when the relay says the body holds
its checked images, on a relay call of an end-to-end encrypted run, on a gate without a key scan;
nothing else non-text passes (another role, another call, a plaintext run, another URL, a gate
with a key scan: refused, nothing sent, the trial latched). An image counts its token
bound in a call's prompt bound, not its data's bytes. ``refusal_form`` reads an encrypted call's
400 answer: the instance's envelope, the transport cipher's form, or readable text; and
``refusal_message`` the server's message in an opened answer. Synthetic keys and image bytes
only."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from chutes_sandboxes_runner import gate as gm
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner.gate import GateRefused

from tests.fakes import runner_td as fakes
from tests.fakes.runner_td import records_of
from tests.unit.test_relay import V5_RUNNER

pytestmark = pytest.mark.anyio
MODEL = "chutesai/Fixture-Model-TEE"
PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(56)).decode("ascii")
URL = f"data:image/png;base64,{PNG}"


def image_part(url: str = URL) -> dict[str, Any]:
    return {"type": "image_url", "image_url": {"url": url}}


def body(*messages: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return {"model": f"openai/{MODEL}", "messages": list(messages), "max_tokens": 64, **kw}


def looking(*parts: dict[str, Any]) -> dict[str, Any]:
    return {"role": "user", "content": [{"type": "text", "text": "look"}, *parts]}


async def v5_gate(*, key_scan: list[str] | None = None):
    """A trial's gate on a variant run's runner chain (record v5: a relay call's accept carries
    ``via``), its provider a fake that answers every chat call; no end-to-end encryption."""
    mock, seen = fakes.provider()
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
            provider="chutes",
            model=MODEL,
            claim_sent_ns=1_000,
            claim_received_ns=2_000,
        )
    )
    store = fakes.MemoryStore()
    gate = gm.ModelGate(
        provider="chutes",
        model=MODEL,
        key=fakes.KEY,
        recorder=recorder,
        store=store,
        grant=gm.RUN_BUDGET,
        secrets=(fakes.CREDENTIAL,),
        max_output_tokens=4096,
        transport=mock,
        key_scan=key_scan,
    )
    gate.start_trial("trial-1")
    return fakes.GateRun(gate, sink, store, seen)


async def test_images_are_allowed_only_on_the_relays_word_for_an_encrypted_run() -> None:
    r = await v5_gate()
    gate = r.gate
    assert not gate._images_allowed("relay", True)  # a plaintext run (no e2ee)
    gate.e2ee = object()  # an attested run (the allowance reads only that it is set)
    assert gate._images_allowed("relay", True)
    assert not gate._images_allowed("relay", False)  # the chat route, or a body without images
    assert not gate._images_allowed(None, True)  # not the relay's call
    gate.key_scan = ["zz"]
    assert not gate._images_allowed("relay", True)  # a QA run's gate


@pytest.mark.parametrize(
    ("messages", "via", "images"),
    [
        ((looking(image_part()),), "relay", True),  # a plaintext run: no e2ee
        ((looking(image_part()),), None, True),
        ((looking(image_part()),), "relay", False),
    ],
)
async def test_an_image_outside_the_allowance_is_refused_and_latches(messages, via, images) -> None:
    r = await v5_gate()
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(body(*messages), via=via, images=images)
    assert info.value.code == "model_budget_exceeded" and r.chats() == []
    assert r.accepts() == [] and r.store.bodies == {}
    assert [latch["reason"] for latch in records_of(r.sink.records, "trial_latch")] == ["budget"]


@pytest.mark.parametrize(
    "messages",
    [
        (looking(), {"role": "assistant", "content": [image_part()]}),
        ({"role": "system", "content": [image_part()]}, looking()),
        ({"role": "tool", "tool_call_id": "t1", "content": [image_part()]},),
        (looking(image_part("https://example.test/a.png")),),
        (looking(image_part(f"data:image/svg+xml;base64,{PNG}")),),
        (looking(image_part("data:image/png;base64,@@@@")),),
        (looking(image_part("data:image/png;base64," + PNG + "\n")),),
        (looking(image_part("data:image/png;base64,")),),  # empty
        (looking(image_part("data:image/png;base64,AAA")),),  # not a whole group of four
        (looking(image_part("data:image/png;base64,AAAA===")),),  # excess padding
        (looking(image_part("data:image/png;base64,AA==AAAA")),),  # padding inside
        (looking({"type": "image_url", "image_url": {"url": URL, "detail": "high"}}),),
        (looking({"type": "image_url", "image_url": URL}),),
        (looking({"type": "input_audio", "input_audio": {"data": PNG}}),),
    ],
)
def test_only_a_user_messages_canonical_image_part_passes_the_part_check(messages) -> None:
    allowed = body(looking(image_part()))
    assert not gm.ModelGate._non_text(allowed, images=True)
    assert gm.ModelGate._non_text(allowed, images=False)
    assert gm.ModelGate._non_text(body(*messages), images=True)


def test_the_canonical_form_takes_each_padding() -> None:
    for data in (b"a", b"ab", b"abc", b"abcd"):
        url = "data:image/gif;base64," + base64.b64encode(data).decode("ascii")
        assert gm.image_url_of(image_part(url)) == url


async def test_a_gate_with_a_key_scan_refuses_images_even_on_a_relay_call() -> None:
    """A key scan (a QA run's gate) reads every string of a request: an image's data is never
    scanned, it is refused."""
    r = await v5_gate(key_scan=["zz"])
    r.gate.e2ee = object()  # refused at admission, before anything reads it
    with pytest.raises(GateRefused) as info:
        await r.gate.complete(body(looking(image_part())), via="relay", images=True)
    assert info.value.code == "model_budget_exceeded" and r.chats() == []


def test_the_prompt_bound_counts_an_image_as_its_token_bound() -> None:
    plain = {
        "model": MODEL,
        "messages": [{"role": "user", "content": [{"type": "text", "text": "é"}]}],
    }
    assert gm.prompt_bound(plain) == len(json.dumps(plain).encode()) + gm.TEMPLATE_ALLOWANCE
    # Only a user message's well-formed image counts as an image.
    other = {"model": MODEL, "messages": [{"role": "assistant", "content": [image_part()]}]}
    assert gm.prompt_bound(other) == len(json.dumps(other).encode()) + gm.TEMPLATE_ALLOWANCE
    large = "data:image/jpeg;base64," + base64.b64encode(bytes(3 * 1024 * 1024)).decode("ascii")
    shown = {"model": MODEL, "messages": [looking(image_part(large), image_part())]}
    expected = len(json.dumps(shown).encode()) + gm.TEMPLATE_ALLOWANCE
    expected += 2 * gm.IMAGE_TOKEN_BOUND - len(large) - len(URL)
    assert gm.prompt_bound(shown) == expected
    # 3 MiB of image data counts 16,384 tokens: about 0.2% of the bytes.
    assert expected < 40_000


def _answer(detail: Any) -> bytes:
    return json.dumps({"detail": detail}).encode()


ENVELOPE = base64.b64encode(json.dumps({"e2e": base64.b64encode(bytes(1116)).decode()}).encode())
SEALED = base64.b64encode(bytes(range(256)) * 8).decode("ascii")


@pytest.mark.parametrize(
    ("answer", "form", "blob"),
    [
        (_answer(ENVELOPE.decode()), gm.REFUSAL_ENVELOPE, bytes(1116)),
        (
            _answer(base64.b64encode(json.dumps({"e2e": "@@"}).encode()).decode()),
            gm.REFUSAL_ENVELOPE,
            None,
        ),
        (_answer(SEALED), gm.REFUSAL_SEALED, None),
        (_answer(base64.b64encode(bytes(1116)).decode("ascii")), gm.REFUSAL_SEALED, None),
        (_answer(base64.b64encode(bytes(1115)).decode("ascii")), gm.REFUSAL_PLAIN, None),
        (_answer("Instance does not belong to the specified chute"), gm.REFUSAL_PLAIN, None),
        (_answer('{"detail":"E2E decryption failed"}'), gm.REFUSAL_PLAIN, None),
        (_answer("Empty request body"), gm.REFUSAL_PLAIN, None),
        (_answer(SEALED + "\n"), gm.REFUSAL_PLAIN, None),
        (_answer(SEALED[:-1]), gm.REFUSAL_PLAIN, None),
        (_answer({"message": SEALED}), gm.REFUSAL_PLAIN, None),
        (json.dumps({"detail": SEALED, "code": 400}).encode(), gm.REFUSAL_PLAIN, None),
        (json.dumps([SEALED]).encode(), gm.REFUSAL_PLAIN, None),
        (b"", gm.REFUSAL_PLAIN, None),
        (b"<html>400 Bad Request</html>", gm.REFUSAL_PLAIN, None),
        (SEALED.encode(), gm.REFUSAL_PLAIN, None),
    ],
)
def test_a_400_answers_form_is_read_from_its_bytes(answer, form, blob) -> None:
    assert gm.refusal_form(answer) == (form, blob)


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ({"detail": {"error": {"message": "too many images", "code": 400}}}, "too many images"),
        ({"detail": {"object": "error", "message": "bad value"}}, "bad value"),
        ({"detail": "a text detail"}, "a text detail"),
        ({"error": {"message": "unwrapped"}}, "unwrapped"),
        ({"detail": {"error": {"code": 400}}}, None),
        ({"detail": ""}, None),
        ([1, 2], None),
    ],
)
def test_the_opened_answers_message(answer, message) -> None:
    assert gm.refusal_message(json.dumps(answer).encode()) == message
    assert gm.refusal_message(b"\xff not json") is None
    long = {"detail": {"error": {"message": "x" * 10_000}}}
    assert gm.refusal_message(json.dumps(long).encode()) == "x" * gm.MAX_REFUSAL_MESSAGE
