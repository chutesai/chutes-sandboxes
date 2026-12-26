"""The streamed end-to-end encrypted reply (``chutes_sandboxes.e2ee.stream``) and its key
(``crypto.E2EERequest.open_stream``), read against the chutes SDK's own instance side: the byte
copy of ``cpu_e2e.py`` (``tests.fakes.chutes_e2ee_api.oracle``) seals each line with its
``e2e_stream_begin`` and ``e2e_stream_chunk``, as the chute's middleware does. Every key is made
in the test; every reply is synthetic."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import pickle
from typing import Any

import pytest

from chutes_sandboxes.e2ee import checks, crypto
from chutes_sandboxes.e2ee import stream as st
from tests.fakes.chutes_e2ee_api import oracle, reply_body, stream_lines

MODEL = "moonshotai/Kimi-K2.6-TEE"


class Instance:
    """One request's two ends: the client's ``E2EERequest`` and the instance's handle and
    context, the response key set from the request as the middleware sets it."""

    def __init__(self) -> None:
        self.handle = oracle().CpuE2EHandle()
        public = self.handle.e2e_init()
        self.request = crypto.build_request(public, b'{"model":"m","stream":true}')
        self.ctx = self.handle.e2e_new_ctx()
        compressed = self.handle.e2e_decrypt_request(self.ctx, self.request.blob)
        sent = json.loads(gzip.decompress(compressed))
        assert self.handle.e2e_set_client_pk(self.ctx, base64.b64decode(sent["e2e_response_pk"]))

    def init(self) -> bytes:
        mlkem_ct = self.handle.e2e_stream_begin(self.ctx)
        return event({"e2e_init": base64.b64encode(mlkem_ct).decode()})

    def chunk(self, line: bytes) -> bytes:
        return event({"e2e": base64.b64encode(self.seal(line)).decode()})

    def seal(self, line: bytes) -> bytes:
        return self.handle.e2e_stream_chunk(self.ctx, line)

    def answer(self, lines: list[bytes], extra: dict[int, bytes] | None = None) -> bytes:
        """The relayed answer: ``e2e_init``, then each line sealed; ``extra`` relay lines
        inserted before the sealed line of that index."""
        out = [self.init()]
        for index, line in enumerate(lines):
            if extra and index in extra:
                out.append(extra[index])
            out.append(self.chunk(line))
        return b"".join(out)

    def reader(self, **kw: Any) -> st.StreamReader:
        kw.setdefault("max_bytes", 16 * 1024 * 1024)
        return st.StreamReader(self.request.open_stream, **kw)


def event(value: dict[str, Any]) -> bytes:
    return b"data: " + json.dumps(value, separators=(",", ":")).encode() + b"\n\n"


def completion(**message: Any) -> bytes:
    value = json.loads(reply_body(MODEL, message.pop("content", "hello, streamed world")))
    value["choices"][0]["message"].update(message)
    value["usage"] = {"prompt_tokens": 120, "completion_tokens": 7, "total_tokens": 127}
    return json.dumps(value).encode()


def read(instance: Instance, data: bytes, *, step: int | None = None, **kw: Any) -> st.StreamAnswer:
    reader = instance.reader(**kw)
    if step is None:
        reader.feed(data)
    else:
        for start in range(0, len(data), step):
            reader.feed(data[start : start + step])
    return reader.finish()


# ------------------------------------------------------------------------------- an answer


def test_a_streamed_answer_assembles_the_one_completion_a_whole_answer_is() -> None:
    instance = Instance()
    data = instance.answer(stream_lines(completion()))
    answer = read(instance, data)
    assert answer.kind == st.KIND_COMPLETION and answer.model == MODEL
    value = json.loads(answer.body)
    assert value == {
        "id": "chatcmpl-e2ee-1",
        "object": "chat.completion",
        "created": 0,
        "model": MODEL,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "hello, streamed world"},
                "logprobs": None,
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 120, "completion_tokens": 7, "total_tokens": 127},
    }
    # Rendered as the gate renders a reply (the loopback route delivers these same bytes).
    assert answer.body == json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    # The answer as received is named by every byte of it.
    assert answer.ciphertext_sha256 == hashlib.sha256(data).hexdigest()
    assert answer.ciphertext_bytes == len(data)
    assert answer.chunks == len([line for line in stream_lines(completion()) if line])
    assert answer.i8_problem is None
    # I8 reads it as a whole answer's reply.
    found, named = checks.check_response(answer.body, MODEL)
    assert found.result == "pass" and named == MODEL


@pytest.mark.parametrize("step", [1, 7, 4096])
def test_the_answer_is_the_same_however_the_bytes_arrive(step: int) -> None:
    instance = Instance()
    whole = read(instance, instance.answer(stream_lines(completion())))
    again = Instance()
    data = again.answer(stream_lines(completion()))
    assert read(again, data, step=step).body == whole.body


def test_the_last_usage_is_the_answers_and_plaintext_relay_lines_are_never_read() -> None:
    """With ``continuous_usage_stats`` every event carries the running usage; the last one is
    the answer's. Relay lines that are not sealed (the instance's plaintext usage event, a comment,
    the relay's error text) are counted and never read."""
    instance = Instance()
    lines = stream_lines(completion())
    unsealed = event({"usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
    extra = {2: unsealed, 3: b": keep-alive\n\n", 4: event({"e2e_error": "relay text"})}
    answer = read(instance, instance.answer(lines, extra))
    assert json.loads(answer.body)["usage"]["total_tokens"] == 127
    assert answer.ignored == 3


def chunk_event(delta: dict[str, Any], finish: Any = None, usage: Any = None) -> list[bytes]:
    """One ``chat.completion.chunk`` event of choice 0 and its separator."""
    value: dict[str, Any] = {
        "id": "chatcmpl-e2ee-1",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": MODEL,
        "choices": [{"index": 0, "delta": delta, "logprobs": None, "finish_reason": finish}],
    }
    if usage is not None:
        value["usage"] = usage
    return [b"data: " + json.dumps(value).encode() + b"\n", b"\n"]


def fragment(index: int, **parts: Any) -> dict[str, Any]:
    """A tool-call delta of call ``index``: an ``id``, ``type``, ``name`` or ``arguments`` part."""
    call: dict[str, Any] = {"index": index}
    for name in ("id", "type"):
        if name in parts:
            call[name] = parts[name]
    function = {name: parts[name] for name in ("name", "arguments") if name in parts}
    if function:
        call["function"] = function
    return {"tool_calls": [call]}


USAGE = {"prompt_tokens": 120, "completion_tokens": 7, "total_tokens": 127}
FINAL = [
    b"data: "
    + json.dumps(
        {
            "id": "chatcmpl-e2ee-1",
            "object": "chat.completion.chunk",
            "created": 0,
            "model": MODEL,
            "choices": [],
            "usage": USAGE,
        }
    ).encode()
    + b"\n",
    b"\n",
    b"data: [DONE]\n",
    b"\n",
]


def test_tool_calls_merge_by_index_whatever_fragments_come_between() -> None:
    """Three calls whose argument fragments arrive interleaved (calls 0, 2 and 1 in turn, a
    fragment of one, then another's): each call's ``arguments`` are its own fragments joined in
    arrival order, its ``id``, ``type`` and ``name`` the ones it was given, and the calls come
    out by index. The reasoning stays under its own name, and the finish reason is the last."""
    instance = Instance()
    lines = [
        *chunk_event({"role": "assistant", "content": ""}),
        *chunk_event({"reasoning_content": "first "}),
        *chunk_event({"reasoning_content": "think"}),
        *chunk_event(fragment(0, id="call_a", type="function", name="bash", arguments="")),
        *chunk_event(fragment(2, id="call_c", type="function", name="grep", arguments='{"p"')),
        *chunk_event(fragment(0, arguments='{"cmd": "ls')),
        *chunk_event(fragment(1, id="call_b", type="function", name="read")),
        *chunk_event(fragment(2, arguments=': "x"}')),
        *chunk_event(fragment(1, arguments='{"path": ')),
        *chunk_event(fragment(0, arguments=' -la"}')),
        *chunk_event(fragment(1, arguments='"/tmp/a"}')),
        *chunk_event({}, finish="tool_calls"),
        *FINAL,
    ]
    answer = read(instance, instance.answer(lines), step=13)
    assert answer.fault is None
    (choice,) = json.loads(answer.body)["choices"]
    assert choice["finish_reason"] == "tool_calls"
    message = choice["message"]
    assert message["reasoning_content"] == "first think" and "reasoning" not in message
    assert message["content"] == ""
    assert message["tool_calls"] == [
        {
            "id": "call_a",
            "type": "function",
            "function": {"name": "bash", "arguments": '{"cmd": "ls -la"}'},
        },
        {
            "id": "call_b",
            "type": "function",
            "function": {"name": "read", "arguments": '{"path": "/tmp/a"}'},
        },
        {
            "id": "call_c",
            "type": "function",
            "function": {"name": "grep", "arguments": '{"p": "x"}'},
        },
    ]
    for call in message["tool_calls"]:
        json.loads(call["function"]["arguments"])  # each a whole JSON object again


def test_both_reasoning_fields_reach_the_relay_as_they_reach_it_whole() -> None:
    """``reasoning`` (or ``reasoning_content``) is kept under the name the server streamed it in,
    so the relay's ``reasoning_of`` reads it from the assembled message as from a whole one."""
    from chutes_sandboxes_runner import gate as gate_module

    for name in ("reasoning", "reasoning_content"):
        instance = Instance()
        value = json.loads(completion(content="the answer", **{name: "step by step"}))
        answer = read(instance, instance.answer(stream_lines(json.dumps(value).encode())))
        (choice,) = json.loads(answer.body)["choices"]
        assert choice["message"][name] == "step by step"
        assert gate_module.reasoning_of(choice["message"]) == "step by step"
        assert choice["message"]["content"] == "the answer"
        assert gate_module.completion_problem(json.loads(answer.body)) is None


def test_an_error_event_is_the_answer_only_with_its_sealed_end() -> None:
    """The model server's error event mid-stream: the rest is read, events after it ignored; with
    the sealed ``[DONE]`` the answer is the error event, without it the stream is incomplete."""
    error = {"object": "error", "message": "engine fault", "type": "InternalServerError"}
    head = stream_lines(completion())[:4]
    line = b"data: " + json.dumps(error).encode() + b"\n"
    instance = Instance()
    data = instance.answer([*head, line, b"\n", *head[2:], b"data: [DONE]\n", b"\n"])
    answer = read(instance, data)
    assert answer.kind == st.KIND_ERROR and json.loads(answer.body) == error
    vllm = {"error": {"message": "boom", "type": "BadRequestError", "code": 400}}
    other = Instance()
    lines = [b"data: " + json.dumps(vllm).encode() + b"\n", b"\n", b"data: [DONE]\n"]
    assert read(other, other.answer(lines)).kind == st.KIND_ERROR
    cut = Instance()
    with pytest.raises(st.StreamIncomplete, match="before its sealed end"):
        read(cut, cut.answer([*head, line, b"\n"]))


def _edit_event(lines: list[bytes], index: int, **changes: Any) -> list[bytes]:
    value = json.loads(lines[index][len(b"data: ") :])
    value.update(changes)
    return [*lines[:index], b"data: " + json.dumps(value).encode() + b"\n", *lines[index + 1 :]]


def test_an_event_naming_another_model_or_not_a_chunk_is_the_streams_i8_finding() -> None:
    instance = Instance()
    lines = _edit_event(stream_lines(completion()), 2, model="moonshotai/Kimi-K2.5")
    answer = read(instance, instance.answer(lines))
    assert answer.i8_problem == "the stream's events name more than one model"
    instance = Instance()
    lines = _edit_event(stream_lines(completion()), 2, object="chat.completion")
    answer = read(instance, instance.answer(lines))
    assert answer.i8_problem == "a stream event is not a chat.completion.chunk"


# ------------------------------------------------------------- an answer that ends early


def _without_usage(lines: list[bytes]) -> list[bytes]:
    kept = []
    for line in lines:
        if line.startswith(b"data: {"):
            value = json.loads(line[len(b"data: ") :])
            if not value["choices"]:
                continue  # the usage event
            value.pop("usage")
            line = b"data: " + json.dumps(value).encode() + b"\n"
        kept.append(line)
    return kept


@pytest.mark.parametrize(
    "cut",
    ["done", "done_after_everything", "done_after_an_error", "all"],
)
def test_an_answer_without_its_sealed_end_is_incomplete_whatever_else_came(cut: str) -> None:
    """No decrypted ``[DONE]``. The content, the finish and the usage all came, or an
    error event did, or nothing at all: the stream is incomplete."""
    instance = Instance()
    lines = stream_lines(completion())
    without = [line for line in lines if line != b"data: [DONE]\n"]
    if cut in ("done", "done_after_everything"):
        data = instance.answer(without)
    elif cut == "done_after_an_error":
        error = b'data: {"object": "error", "message": "engine fault"}\n'
        data = instance.answer([*without[:4], error, b"\n"])
    else:
        data = b""
    reason = (
        "the answer carried no stream" if cut == "all" else "the stream ended before its sealed end"
    )
    with pytest.raises(st.StreamIncomplete) as info:
        read(instance, data)
    assert str(info.value) == reason and info.value.code == "stream_incomplete"


@pytest.mark.parametrize(
    "case, fault",
    [
        ("no_usage", "the stream carried no usage"),
        ("usage_mid_stream_only", "the stream carried no usage"),
        ("plaintext_usage_only", "the stream carried no usage"),
        ("no_finish", "a choice of the stream ended without a finish_reason"),
    ],
)
def test_a_sealed_answer_without_its_final_usage_or_a_finish_names_its_fault(
    case: str, fault: str
) -> None:
    """``[DONE]`` came, but the last decrypted event carries no usage (none at all, only an
    earlier event's running count, or only a plaintext relay line's, which is never read), or a
    choice has no ``finish_reason``: the answer is assembled and its fault named; its usage is
    never filled in from elsewhere."""
    instance = Instance()
    lines = stream_lines(completion())
    extra = None
    if case == "no_usage":
        lines = _without_usage(lines)
    elif case == "usage_mid_stream_only":
        lines = [line for line in lines if b'"choices": []' not in line]  # the usage event
        finish = next(i for i, line in enumerate(lines) if b'"finish_reason": "stop"' in line)
        lines = _edit_event(lines, finish, usage=None)
    elif case == "plaintext_usage_only":
        lines = _without_usage(lines)
        extra = {len(lines) - 2: event({"usage": USAGE})}  # before the sealed [DONE]
    else:
        lines = [line for line in lines if b'"finish_reason": "stop"' not in line]
    answer = read(instance, instance.answer(lines, extra))
    assert answer.kind == st.KIND_COMPLETION and answer.fault == fault
    if case != "no_finish":
        assert json.loads(answer.body)["usage"] is None


# ---------------------------------------------------------------- a chunk that does not open


def test_a_chunk_that_does_not_authenticate_is_refused_with_its_sealed_bytes() -> None:
    instance = Instance()
    lines = stream_lines(completion())
    good = [instance.init()] + [instance.chunk(line) for line in lines[:3]]
    tampered = bytearray(instance.seal(lines[3]))
    tampered[-1] ^= 1
    bad = event({"e2e": base64.b64encode(bytes(tampered)).decode()})
    reader = instance.reader()
    with pytest.raises(st.StreamUnopened) as info:
        reader.feed(b"".join(good) + bad)
    assert info.value.evidence == bytes(tampered) and info.value.code == "aead_failed"


def test_a_stream_sealed_to_another_response_key_does_not_open() -> None:
    """An ``e2e_init`` encapsulated to another key gives a key under which no chunk opens."""
    instance, other = Instance(), Instance()
    data = other.answer(stream_lines(completion()))
    with pytest.raises(st.StreamUnopened):
        read(instance, data)


# ----------------------------------------------------------------- an answer in another form


@pytest.mark.parametrize(
    "case, code",
    [
        ("chunk_first", "chunk_before_init"),
        ("init_twice", "stream_init_repeated"),
        ("repeated", "chunk_repeated"),
        ("not_base64", "chunk_refused"),
        ("short_chunk", "chunk_refused"),
        ("short_init", "stream_init_refused"),
        ("init_not_base64", "stream_init_refused"),
        ("unopened_repeat", "aead_failed"),
    ],
)
def test_framing_only_a_relay_could_make_is_refused_as_tampering(case: str, code: str) -> None:
    """Framing no authenticated chunk explains (module docstring, "Tampering"): refused as bytes
    that do not open, with what came as the evidence; a repeated nonce is checked only after the
    chunk authenticates, so one that does not is ``aead_failed``."""
    instance = Instance()
    lines = stream_lines(completion())
    init = instance.init()  # the stream's key; relayed or not as the case says
    first = instance.chunk(lines[0])
    if case == "chunk_first":
        data, evidence = first, first.rstrip(b"\n")
    elif case == "init_twice":
        data, evidence = init + first + init, init.rstrip(b"\n")
    elif case == "repeated":
        data = init + first + first
        evidence = base64.b64decode(json.loads(first[len(b"data: ") :])["e2e"])
    elif case == "not_base64":
        bad = event({"e2e": "not*base64"})
        data, evidence = init + bad, bad.rstrip(b"\n")
    elif case == "short_chunk":
        bad = event({"e2e": base64.b64encode(b"x" * 27).decode()})
        data, evidence = init + bad, bad.rstrip(b"\n")
    elif case == "short_init":
        bad = event({"e2e_init": base64.b64encode(b"x" * 1087).decode()})
        data, evidence = bad, bad.rstrip(b"\n")
    elif case == "init_not_base64":
        bad = event({"e2e_init": "%%"})
        data, evidence = bad, bad.rstrip(b"\n")
    else:
        sealed = bytearray(base64.b64decode(json.loads(first[len(b"data: ") :])["e2e"]))
        sealed[-1] ^= 1  # the first chunk's nonce, with bytes that do not authenticate
        evidence = bytes(sealed)
        data = init + first + event({"e2e": base64.b64encode(evidence).decode()})
    with pytest.raises(st.StreamUnopened) as info:
        read(instance, data)
    assert info.value.code == code and info.value.evidence == evidence


@pytest.mark.parametrize(
    "case, reason",
    [
        ("not_json", "a decrypted stream event is not strict JSON"),
        ("not_object", "a decrypted stream event is not a JSON object"),
        ("after_done", "an event came after the stream's sealed end"),
    ],
)
def test_authenticated_content_not_in_the_streams_form_is_malformed(case: str, reason: str) -> None:
    instance = Instance()
    lines = stream_lines(completion())
    init = instance.init()
    if case == "not_json":
        data = init + instance.chunk(b"data: {not json\n")
    elif case == "not_object":
        data = init + instance.chunk(b"data: [1, 2]\n")
    else:
        data = init + b"".join(instance.chunk(line) for line in lines)
        data += instance.chunk(lines[2])
    with pytest.raises(st.StreamMalformed) as info:
        read(instance, data)
    assert str(info.value) == reason and info.value.code == "stream_malformed"


def test_a_relay_line_longer_than_its_bound_is_refused_before_its_end() -> None:
    instance = Instance()
    reader = instance.reader(max_line=4096)
    reader.feed(instance.init())
    with pytest.raises(st.StreamTooLarge, match="longer than 4096"):
        reader.feed(b"data: " + b"x" * 5000)
    ended = Instance()
    reader = ended.reader(max_line=4096)
    reader.feed(ended.init())
    with pytest.raises(st.StreamTooLarge, match="longer than 4096"):
        reader.feed(b": " + b"x" * 5000 + b"\n")  # never ignored, ended or not


# --------------------------------------------------------------------------------- the bound


def test_an_answer_over_the_bound_is_refused_with_the_answer_so_far() -> None:
    """A long answer meets the decrypted-bytes bound (which the assembled text never passes
    first: every decrypted event carries its text and more) while it arrives: refused, with the
    answer as assembled so far."""
    instance = Instance()
    lines = stream_lines(completion(content="y" * 3000), piece=500)
    with pytest.raises(st.StreamTooLarge, match="decrypted bytes are over") as info:
        read(instance, instance.answer(lines), max_bytes=2048, step=256)
    assert info.value.code == "body_too_large"
    so_far = json.loads(info.value.body)
    assert so_far["object"] == "chat.completion"
    assert so_far["choices"][0]["message"]["content"].startswith("y" * 500)


def test_a_decrypted_line_over_the_bound_is_refused_before_its_end() -> None:
    instance = Instance()
    reader = instance.reader(max_bytes=1024, max_line=1 << 20)
    reader.feed(instance.init())
    with pytest.raises(st.StreamTooLarge):
        reader.feed(instance.chunk(b"data: " + b"z" * 2000))


def test_the_bound_counts_the_rendered_answer_not_only_its_bytes_received() -> None:
    """The rendered answer is bounded at the end too: text the server wrote as raw UTF-8 beside
    a lone surrogate (which only an escape can carry) renders escaped, larger than it came."""
    instance = Instance()
    base = {"id": "c", "object": "chat.completion.chunk", "created": 0, "model": MODEL}
    text = json.dumps({"content": "\ud800" + "\u4e2d" * 300}, ensure_ascii=False)
    text = text.replace("\ud800", "\\ud800")
    head = json.dumps({**base, "choices": [{"index": 0, "delta": "DELTA"}]})
    content = head.replace('"DELTA"', text).encode("utf-8", "surrogatepass")
    end = {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
    end["usage"] = USAGE
    lines = [b"data: " + content + b"\n", b"data: " + json.dumps(end).encode() + b"\n"]
    data = instance.answer([*lines, b"data: [DONE]\n"])
    reader = instance.reader(max_bytes=1500, max_line=1 << 20)
    reader.feed(data)
    assert reader.decrypted <= 1500
    with pytest.raises(st.StreamTooLarge, match="the assembled answer is"):
        reader.finish()


@pytest.mark.parametrize(
    "bound, message",
    [
        ("decrypted", "decrypted bytes are over"),
        ("chunks", "chunks"),
        ("lines", "lines"),
        ("received", "-byte bound"),
    ],
)
def test_the_whole_stream_is_bounded_by_the_body_bound(bound: str, message: str) -> None:
    """Every bound derives from ``max_bytes``: all decrypted bytes together, the chunks (one per
    ``MIN_EVENT_BYTES``), the relay lines (four per chunk) and the bytes received (three per
    ``max_bytes``). Shown at 4 KiB: 64 chunks, 256 lines, 12 KiB received."""
    instance = Instance()
    reader = instance.reader(max_bytes=4096)
    assert (reader.max_chunks, reader.max_lines, reader.max_received) == (64, 256, 12288)
    reader.feed(instance.init())
    with pytest.raises(st.StreamTooLarge, match=message) as info:
        if bound == "decrypted":
            # Under 4 KiB each, with separators, so no one line or the assembly is over its bound.
            for _ in range(20):
                reader.feed(instance.chunk(b": " + b"k" * 400 + b"\n"))
        elif bound == "chunks":
            for _ in range(70):
                reader.feed(instance.chunk(b"\n"))
        elif bound == "lines":
            reader.feed(b": keep-alive\n" * 300)
        else:
            reader.feed(b"\n" * 13000)
    assert info.value.code == "body_too_large"
    assert st.StreamReader(instance.request.open_stream, max_bytes=16 << 20).max_chunks == 262144


# ------------------------------------------------------------------- the usage check


def served_shape(reasoning: str = "plan", content: str = "done") -> list[bytes]:
    """A stream shaped as a served model's (no continuous usage): reasoning, content and
    tool-call deltas with no usage on any of them, then one final usage event, then ``[DONE]``."""
    return [
        *chunk_event({"role": "assistant", "content": ""}),
        *chunk_event({"reasoning_content": reasoning[:2]}),
        *chunk_event({"reasoning_content": reasoning[2:]}),
        *chunk_event({"content": content}),
        *chunk_event(fragment(0, id="call_a", type="function", name="bash", arguments='{"c":')),
        *chunk_event(fragment(0, arguments='"ls"}')),
        *chunk_event({}, finish="tool_calls"),
        *FINAL,
    ]


def continuous(counts: list[tuple[int, int]], final: int) -> list[bytes]:
    """Events of (choice index, that choice's completion tokens so far), each carrying its
    running usage as vLLM's continuous usage does, a finish event per choice, then the final
    usage event (the sum over choices) and ``[DONE]``."""
    base = {"id": "c", "object": "chat.completion.chunk", "created": 0, "model": MODEL}

    def line(value: dict[str, Any]) -> list[bytes]:
        return [b"data: " + json.dumps({**base, **value}).encode() + b"\n", b"\n"]

    def usage(tokens: int) -> dict[str, int]:
        return {"prompt_tokens": 5, "completion_tokens": tokens, "total_tokens": 5 + tokens}

    lines: list[bytes] = []
    for index, tokens in counts:
        choice = {"index": index, "delta": {"content": "x"}, "logprobs": None}
        lines += line({"choices": [{**choice, "finish_reason": None}], "usage": usage(tokens)})
    for index in sorted({index for index, _ in counts}):
        choice = {"index": index, "delta": {}, "logprobs": None, "finish_reason": "stop"}
        lines += line({"choices": [choice]})
    return [*lines, *line({"choices": [], "usage": usage(final)}), b"data: [DONE]\n", b"\n"]


@pytest.mark.parametrize(
    "shape",
    ["final_usage_only", "continuous_one_choice", "continuous_two_choices", "no_usage_mid_stream"],
)
def test_valid_usage_shapes_are_never_refused(shape: str) -> None:
    """The usage check refuses nothing a server writes: usage on the final event alone (the
    served shape: reasoning, content and tool-call deltas without usage), continuous usage on
    every event of one choice, continuous usage of two choices interleaved (each choice counts
    its own tokens, the final event their sum), and no usage before the final event."""
    instance = Instance()
    if shape == "final_usage_only":
        lines = served_shape()
    elif shape == "continuous_one_choice":
        lines = continuous([(0, 0), (0, 1), (0, 2), (0, 3)], final=3)
    elif shape == "continuous_two_choices":
        lines = continuous([(0, 0), (1, 0), (0, 1), (1, 1), (1, 2), (0, 2), (0, 3)], final=5)
    else:
        lines = _without_usage(stream_lines(completion()))[:-4] + FINAL
    answer = read(instance, instance.answer(lines))
    assert answer.kind == st.KIND_COMPLETION and answer.fault is None


@pytest.mark.parametrize(
    "counts, final",
    [
        ([(0, 1), (0, 3), (0, 2)], 3),  # one choice's count falls
        ([(0, 1), (0, 4)], 3),  # the final sum below a choice's count
        ([(0, 2), (1, 3), (1, 1)], 5),  # the second choice's count falls
    ],
)
def test_a_usage_count_that_falls_is_refused_as_tampering(counts, final) -> None:
    """An event whose usage counts fewer completion tokens than an earlier one of its choice (or
    a final sum below a choice's count) shows the events reordered: refused as tampering, its
    sealed chunk the evidence."""
    instance = Instance()
    with pytest.raises(st.StreamUnopened) as info:
        read(instance, instance.answer(continuous(counts, final)))
    assert info.value.code == "usage_decreased" and len(info.value.evidence) >= 28


# ----------------------------------------------------------------------- the end and the bound


def test_done_marks_the_answer_decided_before_the_close() -> None:
    instance = Instance()
    reader = instance.reader()
    lines = stream_lines(completion())
    reader.feed(instance.init() + b"".join(instance.chunk(line) for line in lines[:-2]))
    assert not reader.done
    reader.feed(instance.chunk(lines[-2]))
    assert reader.done
    assert reader.finish().kind == st.KIND_COMPLETION


def test_the_decrypted_bound_scales_with_the_calls_max_tokens() -> None:
    """``BYTES_PER_TOKEN`` a token plus ``HEADROOM_BYTES``, never below the 16 MiB floor; the
    chunk, line and byte counts follow it, the assembled answer stays at the floor."""
    floor = 16 << 20
    assert st.decrypted_bound(0, floor) == floor
    assert st.decrypted_bound(8192, floor) == floor  # 3.3 MB + 4 MiB < 16 MiB
    big = st.decrypted_bound(131072, floor)
    assert big == 131072 * st.BYTES_PER_TOKEN + st.HEADROOM_BYTES > floor
    reader = st.StreamReader(Instance().request.open_stream, max_bytes=floor, max_decrypted=big)
    assert reader.max_decrypted == big and reader.max_bytes == floor
    assert reader.max_chunks == big // st.MIN_EVENT_BYTES
    assert reader.max_received == 3 * big


# ---------------------------------------------------------------------------- the stream key


def test_the_stream_key_is_derived_as_the_instance_derives_it() -> None:
    """``e2e-stream-v1`` over the encapsulation to the response key, as the SDK's handle does:
    a chunk the handle seals opens, and nothing of the key shows."""
    instance = Instance()
    mlkem_ct = instance.handle.e2e_stream_begin(instance.ctx)
    key = instance.request.open_stream(mlkem_ct)
    assert key.unseal(instance.seal(b"data: [DONE]\n")) == b"data: [DONE]\n"
    assert repr(key) == "E2EEStream()"
    with pytest.raises(TypeError):
        pickle.dumps(key)
    with pytest.raises(crypto.CryptoError) as info:
        instance.request.open_stream(mlkem_ct[:-1])
    assert info.value.code == "stream_init_refused"
    with pytest.raises(crypto.CryptoError) as info:
        key.unseal(b"x" * 27)
    assert info.value.code == "blob_truncated"
