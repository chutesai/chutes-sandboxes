"""The model relay's images, usage and the model's own 400 (Anthropic Messages, as vLLM 0.35's
Messages endpoint serves them): a user turn's base64 ``image`` block becomes a chat ``image_url``
part with a data URI, in block order; a ``tool_result``'s images follow its tool message as a user
message of their own; each image is checked (media type, canonical base64, 5 MiB decoded, 100 a
request, 1 GiB a run) before any gate call, and a failed check, a URL or file source, an image in
a system or assistant turn, a document, an image on a run whose model is not end-to-end
encrypted and a chat completions content part that is not text are a 400 that latches nothing; a
translated body over the gate's 16 MiB bound is a 413. The gate is told the body holds images. A
stream's ``message_delta`` carries the reply's input and output tokens. The model server's own
400 (``gate.ModelRefused``) reaches the agent as a 400, recorded as a delivered call, and a
card-mode trial's repeat without streaming gets it at once; the trial goes on. Synthetic image
bytes only."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss

from tests.unit.test_relay import (
    MODEL,
    TOKEN,
    FakeGate,
    collect,
    completion,
    events,
    post,
    recorded,
    relay_for,
    relay_records,
)

pytestmark = pytest.mark.anyio
WINDOW = 131_072
# Synthetic bytes: a PNG signature and zeros (no image decoder reads them here).
PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(56)).decode("ascii")
JPEG = base64.b64encode(b"\xff\xd8\xff\xe0" + bytes(28)).decode("ascii")


def image(data: str = PNG, media_type: str = "image/png") -> dict[str, Any]:
    return {"type": "image", "source": {"type": "base64", "media_type": media_type, "data": data}}


def part(data: str = PNG, media_type: str = "image/png") -> dict[str, Any]:
    return {"type": "image_url", "image_url": {"url": f"data:{media_type};base64,{data}"}}


def user(*blocks: Any) -> dict[str, Any]:
    return {"role": "user", "content": list(blocks)}


class ImageGate(FakeGate):
    """A trial's gate of an end-to-end encrypted run (``e2ee`` set), as the relay sees it, that
    records each call's ``images`` word."""

    def __init__(self, reply: dict | None = None, **kwargs: Any) -> None:
        kwargs.setdefault("provider", "chutes")
        super().__init__(reply, **kwargs)
        self.images: list[bool] = []

    async def complete(
        self, body, *, reply_check=None, logical_call_id=None, via=None, images=False
    ):
        self.images.append(images)
        return await super().complete(
            body, reply_check=reply_check, logical_call_id=logical_call_id, via=via
        )


async def sent_messages(messages: list[dict[str, Any]], images: bool = True) -> list[dict]:
    gate = ImageGate()
    response = await post(relay_for(gate), "/v1/messages", {"messages": messages})
    assert response.status == 200, response.body
    assert gate.images == [images]  # the gate is told whether the body holds images
    return gate.bodies[0]["messages"]


# ------------------------------------------------------------------ the mapping


async def test_a_user_turns_images_are_image_url_parts_in_block_order() -> None:
    messages = await sent_messages(
        [
            user(
                {"type": "text", "text": "compare"},
                image(),
                {"type": "text", "text": ""},
                image(JPEG, "image/jpeg"),
                {"type": "text", "text": "which is larger?"},
            )
        ]
    )
    assert messages == [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "compare"},
                part(),
                part(JPEG, "image/jpeg"),
                {"type": "text", "text": "which is larger?"},
            ],
        }
    ]


async def test_a_user_turn_without_an_image_translates_as_before() -> None:
    messages = await sent_messages(
        [
            user(
                {"type": "text", "text": "a"},
                {"type": "text", "text": ""},
                {"type": "text", "text": "b"},
            )
        ],
        images=False,
    )
    assert messages == [{"role": "user", "content": "a\n\n\n\nb"}]


async def test_a_tool_results_images_follow_its_tool_message_as_a_user_message() -> None:
    """vLLM 0.35 (``_convert_user_tool_result``): the tool message holds the result's text, and a
    user message of its images follows it; the turn's own content comes after its tool results.
    The relay keeps its own two-newline join of a result's text blocks."""
    messages = await sent_messages(
        [
            user(
                {
                    "type": "tool_result",
                    "tool_use_id": "tu_1",
                    "content": [
                        {"type": "text", "text": "the screenshot"},
                        image(),
                        {"type": "text", "text": "done"},
                    ],
                },
                {
                    "type": "tool_result",
                    "tool_use_id": "tu_2",
                    "is_error": True,
                    "content": [image(JPEG, "image/jpeg")],
                },
                {"type": "tool_result", "tool_use_id": "tu_3", "content": "plain"},
                {"type": "text", "text": "go on"},
            )
        ]
    )
    assert messages == [
        {"role": "tool", "tool_call_id": "tu_1", "content": "the screenshot\n\ndone"},
        {"role": "user", "content": [part()]},
        {"role": "tool", "tool_call_id": "tu_2", "content": "[tool error] "},
        {"role": "user", "content": [part(JPEG, "image/jpeg")]},
        {"role": "tool", "tool_call_id": "tu_3", "content": "plain"},
        {"role": "user", "content": "go on"},
    ]


async def test_the_image_bounds_admit_five_mib_and_one_hundred_images() -> None:
    largest = base64.b64encode(bytes(rl.MAX_IMAGE_BYTES)).decode("ascii")
    messages = await sent_messages([user(image(largest, "image/webp"))])
    assert messages[0]["content"] == [part(largest, "image/webp")]
    many = [image(media_type="image/gif") for _ in range(rl.MAX_IMAGES - 1)]
    messages = await sent_messages(
        [user(*many), {"role": "assistant", "content": "seen"}, user(image())]
    )
    assert sum(len(m["content"]) for m in messages if m["role"] == "user") == rl.MAX_IMAGES


# ------------------------------------------------------------------ the refusals


TOO_LARGE = base64.b64encode(bytes(rl.MAX_IMAGE_BYTES + 1)).decode("ascii")


@pytest.mark.parametrize(
    ("messages", "message"),
    [
        ([user({"type": "image", "source": {}})], "not base64 data"),
        ([user(image(media_type="image/bmp"))], "media_type"),
        ([user(image(media_type="image/svg+xml"))], "media_type"),
        (
            [user({"type": "image", "source": {"type": "url", "url": "https://example.test/a"}})],
            "url and file sources",
        ),
        (
            [user({"type": "image", "source": {"type": "file", "file_id": "file_0"}})],
            "url and file sources",
        ),
        ([user(image("not base64!"))], "not valid base64"),
        ([user(image(PNG[:-1]))], "not valid base64"),
        ([user(image(PNG + "="))], "not valid base64"),  # excess padding
        ([user(image("AAAA==="))], "not valid base64"),  # excess padding a lenient decode takes
        ([user(image(""))], "not valid base64"),
        ([user(image(TOO_LARGE))], f"over the {rl.MAX_IMAGE_BYTES}-byte bound"),
        ([user(*[image() for _ in range(rl.MAX_IMAGES + 1)])], "at most 100 images"),
        (
            [user({"type": "text", "text": "x"}), {"role": "assistant", "content": [image()]}],
            "user turns only",
        ),
        ([{"role": "system", "content": [image()]}, user()], "user turns only"),
        (
            [user({"type": "document", "source": {"type": "base64", "data": PNG}})],
            "documents are not offered",
        ),
        (
            [
                user(
                    {
                        "type": "tool_result",
                        "tool_use_id": "tu_1",
                        "content": [{"type": "document", "source": {}}],
                    }
                )
            ],
            "documents are not offered",
        ),
        (
            [
                user(
                    {
                        "type": "tool_result",
                        "tool_use_id": "tu_1",
                        "content": [image(media_type="image/tiff")],
                    }
                )
            ],
            "media_type",
        ),
    ],
)
async def test_an_image_the_relay_does_not_offer_is_a_400_before_any_gate_call(
    messages, message
) -> None:
    gate = ImageGate()
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", {"stream": True, "messages": messages})
    error = json.loads(response.body)["error"]
    assert response.status == 400 and error["type"] == "invalid_request_error"
    assert message in error["message"]
    assert gate.bodies == []
    (trial,) = relay._trials.values()
    assert not trial.latched and not gate.state.latched
    outcome = [r["data"] for r in relay.log.records if r["stage"] == "outcome"][0]
    assert (outcome["status"], outcome["http_status"]) == ("refused", 400)
    # The trial goes on.
    again = await post(relay, "/v1/messages", {"messages": [user(image())]})
    assert again.status == 200 and len(gate.bodies) == 1


async def test_the_responses_input_image_stays_refused() -> None:
    gate = FakeGate()
    body = {
        "input": [
            {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_image", "image_url": f"data:image/png;base64,{PNG}"}],
            }
        ]
    }
    response = await post(relay_for(gate), "/v1/responses", body)
    assert response.status == 400 and "input_image" in json.loads(response.body)["error"]["message"]
    assert gate.bodies == []


# ------------------------------------------------------------------ usage


async def test_a_streams_message_delta_carries_the_replys_input_and_output_tokens() -> None:
    gate = ImageGate(completion("hi"))
    relay = relay_for(gate)
    streamed = await collect(
        await post(relay, "/v1/messages", {"stream": True, "messages": [user(image())]})
    )
    parsed = events(streamed)
    start = [p for n, p in parsed if n == "message_start"][0]
    delta = [p for n, p in parsed if n == "message_delta"][0]
    # The head goes before the reply exists; the delta carries both counts, as vLLM's does.
    assert start["message"]["usage"] == {"input_tokens": 0, "output_tokens": 0}
    assert delta["usage"] == {"input_tokens": 11, "output_tokens": 7}
    whole = json.loads((await post(relay, "/v1/messages", {"messages": [user(image())]})).body)
    assert (whole["usage"]["input_tokens"], whole["usage"]["output_tokens"]) == (11, 7)


# ------------------------------------------------------------------ the model's own 400


class RefusingGate(ImageGate):
    """A trial's gate whose first ``refusals`` calls end in the model server's own 400
    (``gate.ModelRefused`` with ``detail``, nothing latched), then answer as ``FakeGate``;
    ``card`` makes it a card-mode trial's (its window ``WINDOW``)."""

    def __init__(
        self, refusals: int = 1, *, detail: str | None = None, card: bool = False, **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        self.refusals = refusals
        self.detail = detail
        self.card_mode = card
        self.context_window = WINDOW

    async def complete(
        self, body, *, reply_check=None, logical_call_id=None, via=None, images=False
    ):
        if self.refusals:
            self.refusals -= 1
            self.bodies.append(body)
            self.logical.append(logical_call_id)
            self.via.append(via)
            self.images.append(images)
            raise gate_module.ModelRefused(self.detail)
        return await super().complete(
            body,
            reply_check=reply_check,
            logical_call_id=logical_call_id,
            via=via,
            images=images,
        )


async def test_the_models_own_400_reaches_the_agent_and_is_recorded_delivered() -> None:
    gate = RefusingGate(refusals=2)
    relay, sink, store = await recorded(gate)
    whole = await post(relay, "/v1/messages", {"messages": [user(image())]})
    assert whole.status == 400
    assert json.loads(whole.body) == {
        "type": "error",
        "error": {"type": "invalid_request_error", "message": rl.MODEL_REFUSED},
    }
    streamed = await post(relay, "/v1/messages", {"stream": True, "messages": [user(image())]})
    assert streamed.status == 200  # the stream's head went before the reply
    data = await collect(streamed)
    names = [name for name, _ in events(data)]
    assert names[:2] == ["message_start", "ping"] and names[-1] == "error"
    assert events(data)[-1][1]["error"] == {
        "type": "invalid_request_error",
        "message": rl.MODEL_REFUSED,
    }
    # Nothing latched: the trial's next request is served.
    assert not gate.state.latched and not any(t.latched for t in relay._trials.values())
    after = await post(relay, "/v1/messages", {"messages": [user({"type": "text", "text": "x"})]})
    assert after.status == 200
    outcomes = [r["data"] for r in relay_records(sink) if r["stage"] == "outcome"]
    assert [(o["status"], o["http_status"], o["error_type"]) for o in outcomes] == [
        ("delivered", 400, None),
        ("delivered", 400, None),
        ("delivered", 200, None),
    ]
    assert [o["logical_call_id"] for o in outcomes] == gate.logical
    assert outcomes[0]["model_delivered_sha256"] == rl.hashlib.sha256(whole.body).hexdigest()
    assert outcomes[1]["model_delivered_sha256"] == rl.hashlib.sha256(data).hexdigest()
    for accept, outcome in ss.relay_calls(sink.records, "trial-1"):
        for kind, sha, size in ss.relay_call_bodies(accept, outcome):
            assert len(store.bodies[(kind, sha)]) == size
    for record in sink.records:
        ss.validate_runner_record(record)


async def test_any_other_gate_400_is_still_a_failed_call() -> None:
    """A 400 the gate refuses with on its own (not the model server's) stays a failed call, as
    before: the gate's code in the message, no delivered body."""

    class Refusing(ImageGate):
        async def complete(
            self, body, *, reply_check=None, logical_call_id=None, via=None, images=False
        ):
            raise gate_module.GateRefused(400, "model_not_allowed", "only the gate's chat model")

    relay = relay_for(Refusing())
    response = await post(relay, "/v1/messages", {"messages": [user(image())]})
    assert response.status == 400
    assert (
        json.loads(response.body)["error"]["message"] == "the model gate refused: model_not_allowed"
    )
    outcome = [r["data"] for r in relay.log.records if r["stage"] == "outcome"][0]
    assert (outcome["status"], outcome["error_type"]) == ("failed", "invalid_request_error")
    assert outcome["model_delivered_sha256"] is None


async def test_the_models_own_message_reaches_the_agent_when_the_gate_opened_it() -> None:
    gate = RefusingGate(detail="at most 2 images may be provided in one request")
    response = await post(relay_for(gate), "/v1/messages", {"messages": [user(image())]})
    assert response.status == 400
    assert json.loads(response.body)["error"] == {
        "type": "invalid_request_error",
        "message": "at most 2 images may be provided in one request",
    }


async def test_a_card_mode_trials_repeat_of_a_refused_stream_gets_the_400_at_once() -> None:
    """Claude Code answers a stream's error event by sending the same request again without
    streaming: a card-mode trial keeps the model's own 400 under the request's repeat key, so the
    repeat gets it with no gate call (a refused call); a later request goes to the gate."""
    gate = RefusingGate(refusals=1, card=True)
    relay, sink, _ = await recorded(gate)
    request = {"model": "x", "max_tokens": 64, "messages": [user(image())]}
    streamed = await collect(await post(relay, "/v1/messages", {**request, "stream": True}))
    assert events(streamed)[-1][1]["error"]["message"] == rl.MODEL_REFUSED
    repeat = await post(relay, "/v1/messages", {**request, "max_tokens": 32})
    assert repeat.status == 400
    assert json.loads(repeat.body)["error"]["message"] == rl.MODEL_REFUSED
    assert len(gate.bodies) == 1  # the repeat made no gate call
    later = await post(relay, "/v1/messages", {"messages": [user({"type": "text", "text": "y"})]})
    assert later.status == 200 and len(gate.bodies) == 2
    outcomes = [r["data"] for r in relay_records(sink) if r["stage"] == "outcome"]
    assert [(o["status"], o["http_status"]) for o in outcomes] == [
        ("delivered", 400),
        ("refused", 400),
        ("delivered", 200),
    ]
    for record in sink.records:
        ss.validate_runner_record(record)


async def test_another_trial_kind_has_no_repeat_of_the_models_400() -> None:
    gate = RefusingGate(refusals=2)
    relay = relay_for(gate)
    request = {"messages": [user(image())]}
    await collect(await post(relay, "/v1/messages", {**request, "stream": True}))
    again = await post(relay, "/v1/messages", request)
    assert again.status == 400 and len(gate.bodies) == 2  # sent again: not a card-mode trial


# ------------------------------------------------------------------ the route and run bounds


async def test_a_run_whose_model_is_not_encrypted_end_to_end_gets_a_400_for_an_image() -> None:
    gate = FakeGate()  # an OpenRouter run's trial gate: no e2ee
    relay = relay_for(gate)
    response = await post(relay, "/v1/messages", {"messages": [user(image())]})
    error = json.loads(response.body)["error"]
    assert response.status == 400 and error["message"] == rl.IMAGES_NOT_OFFERED
    assert gate.bodies == [] and not gate.state.latched
    text = await post(relay, "/v1/messages", {"messages": [user({"type": "text", "text": "x"})]})
    assert text.status == 200 and len(gate.bodies) == 1


@pytest.mark.parametrize(
    "content",
    [
        [{"type": "text", "text": "look"}, part()],
        [{"type": "input_audio", "input_audio": {"data": PNG}}],
        ["a bare string"],
    ],
)
async def test_the_chat_route_refuses_a_part_that_is_not_text(content) -> None:
    gate = ImageGate()
    relay = relay_for(gate)
    body = {"messages": [{"role": "user", "content": content}]}
    response = await post(relay, "/v1/chat/completions", body)
    error = json.loads(response.body)["error"]
    assert response.status == 400 and error["message"] == rl.CHAT_PARTS_REFUSED
    assert gate.bodies == [] and not gate.state.latched
    texts = {"messages": [{"role": "user", "content": [{"type": "text", "text": "x"}]}]}
    assert (await post(relay, "/v1/chat/completions", texts)).status == 200
    assert gate.images == [False]


async def test_a_translated_body_over_the_gates_bound_is_a_413_before_any_gate_call() -> None:
    """The request is under 16 MiB as sent (UTF-8), its translation over it as the gate
    serializes it (each non-ASCII character escaped to six bytes): a 413, nothing latched."""
    gate = ImageGate()
    relay = relay_for(gate)
    text = "\u00e9" * (3 * 1024 * 1024)
    body = json.dumps({"messages": [user({"type": "text", "text": text})]}, ensure_ascii=False)
    sent = body.encode("utf-8")
    assert len(sent) < rl.MAX_BODY_BYTES
    response = await post(relay, "/v1/messages", sent)
    error = json.loads(response.body)["error"]
    assert response.status == 413 and error["type"] == "request_too_large"
    assert gate.bodies == [] and not gate.state.latched
    outcome = [r["data"] for r in relay.log.records if r["stage"] == "outcome"][0]
    assert (outcome["status"], outcome["http_status"]) == ("refused", 413)


async def test_the_runs_image_allowance_refuses_images_past_it_and_nothing_else() -> None:
    gate = ImageGate()
    size = len(base64.b64decode(PNG))
    relay = rl.Relay(model=MODEL, image_bytes_bound=2 * size)
    relay.open_trial("trial-1", TOKEN, gate)
    for _ in range(2):
        assert (await post(relay, "/v1/messages", {"messages": [user(image())]})).status == 200
    assert relay.image_bytes == 2 * size
    spent = await post(relay, "/v1/messages", {"messages": [user(image())]})
    error = json.loads(spent.body)["error"]
    assert spent.status == 400 and error["message"] == rl.RUN_IMAGES_SPENT
    assert relay.image_bytes == 2 * size and not gate.state.latched
    text = await post(relay, "/v1/messages", {"messages": [user({"type": "text", "text": "x"})]})
    assert text.status == 200 and len(gate.bodies) == 3
    assert rl.MAX_RUN_IMAGE_BYTES == 1024**3
    assert rl.Relay(model="m").image_bytes_bound == rl.MAX_RUN_IMAGE_BYTES
