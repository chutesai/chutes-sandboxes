"""A streamed end-to-end encrypted reply, read as it arrives (``StreamReader``).

The wire format, as Chutes' invoke route relays it (chutes-api ``api/e2e/router.py``: ``e2e_invoke``
and ``_stream_e2e_response``), as the instance's middleware seals it (the chutes SDK's
``chutes/entrypoint/run.py``, with ``chutes/entrypoint/cpu_e2e.py``'s handle, the tests' oracle)
and as the e2ee-proxy reads it (``lua/e2ee_stream.lua``):

- **The request** is the call's JSON body with ``"stream": true`` (the instance reads the body to
  decide whether it streams), sealed as a non-streamed call's (``crypto.build_request``) and sent
  with ``X-E2E-Stream: true``, which makes the invoke route relay the instance's answer as it
  arrives (``text/event-stream``).
- **The answer** is lines. ``data: {"e2e_init": "<base64>"}`` comes once, first: the ML-KEM-768
  ciphertext the stream key derives from (``crypto.E2EERequest.open_stream``). Each
  ``data: {"e2e": "<base64>"}`` after it is one chunk, nonce || ciphertext || tag under the
  stream key (``crypto.E2EEStream.unseal``). The chunks' bytes, in order, are the model server's own
  event stream (its ``data: {...}`` lines, blank lines between events, and ``data: [DONE]``), cut
  anywhere. The route ends the answer by closing it: no unsealed line marks the end.
- **Any other relay line** (a blank line, a comment, a plaintext usage event, error text) is not
  authenticated: it is counted (``ignored``) and never read.

``feed`` takes the answer's bytes as they arrive, opens each chunk at once and assembles the
events' deltas, per choice: the role, the ``content`` and reasoning texts
(``reasoning_content``, ``reasoning``, each kept under its own name), the tool calls by their
``index`` (the last non-empty ``id``, ``type`` and ``name``, the ``arguments`` fragments joined in
arrival order, whatever other calls' fragments come between), and the last ``finish_reason``.
``finish``, at the answer's end, gives the one ``chat.completion`` a non-streamed call answers
(``StreamAnswer.body``): ``id``, ``created``, ``model`` and ``system_fingerprint`` from the first
event, ``usage`` from the last decrypted event before ``[DONE]`` (the usage event the server sends
last; never a plaintext relay line), rendered as the gate renders replies (compact JSON, UTF-8;
``\\u`` escapes only for text that is not valid UTF-8).

- **The end**: an answer is ended only by its sealed ``data: [DONE]`` (``done``). An answer that
  ends without it raises ``StreamIncomplete``, whatever else came (content, usage, an error event):
  the route ends a stream by closing it, so a stream cut anywhere (the instance failing, the
  route's own read of the instance ending, a load balancer's limit) ends the same way. Once
  ``done``, the answer is decided: the caller may settle it even if the connection then breaks or
  its deadline passes before the close.
- **After its end**: the last decrypted event carries no ``usage``, or a choice has no
  ``finish_reason``: the answer is assembled and ``StreamAnswer.fault`` names it ("the stream
  carried no usage", "a choice of the stream ended without a finish_reason"); the caller fails it.
- **An error event** (a decrypted event with a non-null ``error``, or ``object`` ``error``: the
  model server failing a stream it began, as vLLM writes one and then ``[DONE]``; the route itself
  adds none): the rest is read to the end, events after it ignored; with ``[DONE]`` the answer is
  of kind ``error``, whose body is that event's bytes.
- **Tampering** (``StreamUnopened``, whose ``code`` names it and whose ``evidence`` holds the bytes
  that came): a chunk that does not authenticate under the stream key (``aead_failed``; its sealed
  bytes), and framing only a relay could have made, each with the relay line as it came: an
  ``e2e_init`` that is not standard base64 of an ML-KEM-768 ciphertext (``stream_init_refused``),
  a second one (``stream_init_repeated``), a chunk before the ``e2e_init``
  (``chunk_before_init``), a chunk that is not standard base64 of at least a nonce and a tag
  (``chunk_refused``); a chunk that authenticates but whose nonce came before
  (``chunk_repeated``: checked after the chunk opens: one that does not is ``aead_failed``); and
  an event whose usage counts fewer completion tokens than an earlier one of the same choice
  (``usage_decreased``; its sealed chunk): the only reordering the events themselves show. The
  check compares only events that carry usage: per choice for an event of one choice (vLLM's
  continuous usage counts each choice's own tokens), and the final usage event (no choices, the
  sum over choices) against every choice's last count. A stream with usage on its final event
  alone, or none mid-stream, has nothing to compare and is never refused. The sealing has no
  sequence in its associated data, so ordering is not otherwise guaranteed.
- **Refused as malformed** (``StreamMalformed``): authenticated content not in the stream's form:
  a decrypted event that is not a strict JSON object or not in the completion chunk's form, an
  event after ``[DONE]``.
- **Unknown keys**: a relay line's object is read only for ``e2e_init`` or ``e2e`` (any other key
  beside them is ignored); a line with neither, plaintext usage included, is counted (``ignored``)
  and never read. A decrypted event is read only for the fields above. Nothing unsealed reaches the
  answer or its accounting.
- **I8's part** (``StreamAnswer.i8_problem``): every completion event is a
  ``chat.completion.chunk`` and names the first event's ``model``. The caller runs
  ``checks.check_response`` over the assembled body as for a non-streamed reply.
- **Bounds** (``StreamTooLarge``; ``body`` holds the answer as assembled when refused): the
  assembled answer and each decrypted line at most ``max_bytes`` (the gate's 16 MiB body bound);
  all decrypted bytes together at most ``max_decrypted``, which the gate scales from the call's
  ``max_tokens`` (``decrypted_bound``: ``BYTES_PER_TOKEN`` a token plus ``HEADROOM_BYTES``, never
  below ``max_bytes``; a server that sends its usage on every event, as the middleware asks, writes
  about 300 decrypted bytes per token); at most ``max_decrypted // MIN_EVENT_BYTES`` chunks (one
  per event line and one per separator; their nonces are kept to refuse a repeat) and four times as
  many relay lines; at most ``3 * max_decrypted`` received in all (the base64 of the decrypted bytes
  and each event's framing); one relay line at most ``max_line``.

``ciphertext_sha256`` and ``ciphertext_bytes`` name every byte of the answer as received. The
chunks carry no counter (``crypto``): which of one answer's sealed chunks arrive, and in what
order, rests on the relay, apart from the usage check above. A changed, added or repeated chunk
and an answer that ends early are refused.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from chutes_sandboxes.e2ee import E2EEError, b64decode_strict, load_json
from chutes_sandboxes.e2ee.crypto import (
    MIN_CHUNK_BYTES,
    NONCE_SIZE,
    CryptoError,
    E2EEStream,
)

DATA = b"data:"
DONE = b"[DONE]"
CHUNK_OBJECT = "chat.completion.chunk"
COMPLETION_OBJECT = "chat.completion"
TEXT_FIELDS = ("content", "reasoning_content", "reasoning")
# The bounds (module docstring, "Bounds"): the smallest event line a chunk is counted as (the
# chunks' cap is ``max_decrypted // MIN_EVENT_BYTES``), the relay lines' cap as a multiple of it,
# and the bytes received as a multiple of ``max_decrypted``; the decrypted bytes allowed per token
# of the call's ``max_tokens`` and the headroom on top (``decrypted_bound``). The most choices and
# the most tool calls of one choice.
MIN_EVENT_BYTES = 64
BYTES_PER_TOKEN = 400
HEADROOM_BYTES = 4 << 20
RELAY_LINES_PER_CHUNK = 4
RECEIVED_PER_BYTE = 3
MAX_CHOICES = 128
MAX_TOOL_CALLS = 4096
KIND_COMPLETION = "completion"
KIND_ERROR = "error"


class StreamFailed(E2EEError):
    """A streamed answer the reader refuses (module docstring). The message never carries the
    answer's text."""

    code = "stream_refused"


class StreamIncomplete(StreamFailed):
    """The answer ended before it was complete."""

    code = "stream_incomplete"


class StreamMalformed(StreamFailed):
    """The answer is not in the stream's form."""

    code = "stream_malformed"


class StreamUnopened(StreamFailed):
    """Bytes of the answer that do not authenticate, or framing only a relay could have made
    (module docstring, "Tampering"): ``code`` names which, ``evidence`` holds the bytes as they
    came (a chunk's sealed bytes, or the relay line)."""

    code = "aead_failed"

    def __init__(self, message: str, *, evidence: bytes, code: str = "aead_failed") -> None:
        super().__init__(message, code=code)
        self.evidence = evidence


class StreamTooLarge(StreamFailed):
    """The assembled answer is over the bound. ``body``: the answer as assembled when it was
    refused."""

    code = "body_too_large"

    def __init__(self, message: str, *, body: bytes) -> None:
        super().__init__(message)
        self.body = body


@dataclass(frozen=True)
class StreamAnswer:
    """A streamed answer read to its sealed end (``StreamReader.finish``). ``kind``:
    ``completion`` (``body`` the assembled ``chat.completion``) or ``error`` (``body`` the error
    event's bytes). ``model``: the first event's ``model`` (None when it named none).
    ``i8_problem``: the stream's own I8 finding, or None. ``fault``: what makes a completion
    unusable though it ended (module docstring, "After its end"), or None."""

    kind: str
    body: bytes
    model: str | None
    ciphertext_sha256: str
    ciphertext_bytes: int
    chunks: int
    ignored: int
    i8_problem: str | None = None
    fault: str | None = None


@dataclass
class _Call:
    id: str | None = None
    type: str | None = None
    name: str | None = None
    arguments: list[str] = field(default_factory=list)


@dataclass
class _Choice:
    role: str | None = None
    texts: dict[str, list[str]] = field(default_factory=dict)
    calls: dict[int, _Call] = field(default_factory=dict)
    finish: Any = None

    def add(self, delta: dict[str, Any]) -> int:
        """One delta's parts; returns the bytes of text it added."""
        added = 0
        role = delta.get("role")
        if isinstance(role, str) and role:
            self.role = role
        for name in TEXT_FIELDS:
            value = delta.get(name)
            if value is None:
                continue
            if not isinstance(value, str):
                raise StreamMalformed(f"a stream delta's {name} is not text")
            self.texts.setdefault(name, []).append(value)
            added += _size(value)
        calls = delta.get("tool_calls")
        if calls is None:
            return added
        if not isinstance(calls, list):
            raise StreamMalformed("a stream delta's tool_calls is not a list")
        for position, item in enumerate(calls):
            if not isinstance(item, dict):
                raise StreamMalformed("a stream delta's tool call is not an object")
            index = _index(_given(item.get("index"), position), MAX_TOOL_CALLS, "tool call")
            call = self.calls.setdefault(index, _Call())
            for name in ("id", "type"):
                value = item.get(name)
                if isinstance(value, str) and value:
                    setattr(call, name, value)
                    added += _size(value)
            function = item.get("function")
            if function is None:
                continue
            if not isinstance(function, dict):
                raise StreamMalformed("a stream delta's tool call function is not an object")
            name_ = function.get("name")
            if isinstance(name_, str) and name_:
                call.name = name_
                added += _size(name_)
            arguments = function.get("arguments")
            if arguments is None:
                continue
            if not isinstance(arguments, str):
                raise StreamMalformed("a stream delta's tool call arguments are not text")
            call.arguments.append(arguments)
            added += _size(arguments)
        return added

    def message(self) -> dict[str, Any]:
        texts = {name: "".join(parts) for name, parts in self.texts.items()}
        out: dict[str, Any] = {"role": self.role or "assistant", "content": texts.get("content")}
        for name in TEXT_FIELDS[1:]:
            if name in texts:
                out[name] = texts[name]
        if self.calls:
            out["tool_calls"] = [
                {
                    "id": call.id,
                    "type": call.type or "function",
                    "function": {"name": call.name, "arguments": "".join(call.arguments)},
                }
                for _, call in sorted(self.calls.items())
            ]
        return out


def _size(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def _given(value: Any, position: int) -> Any:
    """An item's ``index``, or its position in the list when it names none."""
    return position if value is None else value


def _index(value: Any, bound: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < bound:
        raise StreamMalformed(f"a stream {what}'s index is not an integer below {bound}")
    return value


def render(value: Any) -> bytes:
    """``value`` as the gate renders a reply: compact JSON, UTF-8 (``ensure_ascii`` only when a
    text holds a lone surrogate, which UTF-8 cannot carry). ``StreamMalformed`` for a value JSON
    cannot render."""
    try:
        try:
            text = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            return text.encode("utf-8")
        except UnicodeEncodeError:
            text = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
            return text.encode("ascii")
    except (ValueError, RecursionError):
        raise StreamMalformed("the assembled answer cannot be rendered as JSON") from None


def decrypted_bound(max_tokens: int, floor: int) -> int:
    """All decrypted bytes a stream of a call with ``max_tokens`` may carry (module docstring,
    "Bounds"): ``BYTES_PER_TOKEN`` a token plus ``HEADROOM_BYTES``, never below ``floor``."""
    tokens = max_tokens if isinstance(max_tokens, int) and max_tokens > 0 else 0
    return max(floor, tokens * BYTES_PER_TOKEN + HEADROOM_BYTES)


def max_line_for(max_bytes: int) -> int:
    """The longest relay line a chunk of at most ``max_bytes`` takes: its base64 and the event's
    few bytes around it."""
    return (max_bytes + MIN_CHUNK_BYTES + 2) // 3 * 4 + 1024


class StreamReader:
    """One streamed answer's reader (module docstring). ``open_stream``: the request's
    ``E2EERequest.open_stream``."""

    def __init__(
        self,
        open_stream: Callable[[bytes], E2EEStream],
        *,
        max_bytes: int,
        max_decrypted: int | None = None,
        max_line: int | None = None,
    ) -> None:
        self._open_stream = open_stream
        self.max_bytes = max_bytes
        self.max_decrypted = max(max_bytes, max_decrypted or 0)
        self.max_line = max_line if max_line is not None else max_line_for(max_bytes)
        self.max_chunks = max(1, self.max_decrypted // MIN_EVENT_BYTES)
        self.max_lines = RELAY_LINES_PER_CHUNK * self.max_chunks
        self.max_received = RECEIVED_PER_BYTE * self.max_decrypted
        self._digest = hashlib.sha256()
        self.received = 0
        self.decrypted = 0
        self.chunks = 0
        self.lines = 0
        self.ignored = 0
        self._pending = bytearray()  # the relay line not yet ended
        self._plain = bytearray()  # the decrypted line not yet ended
        self._stream: E2EEStream | None = None
        self._nonces: set[bytes] = set()
        self._done = False  # the sealed [DONE] came
        self._error: tuple[bytes, Any] | None = None  # an error event's bytes and model
        self._first: dict[str, Any] | None = None
        self._choices: dict[int, _Choice] = {}
        self._usage: Any = None  # the last decrypted event's usage (``finish``: the answer's)
        # The completion tokens the last usage-bearing event of each choice counted, and of the
        # final usage event (key None): the usage check (module docstring, "Tampering").
        self._counts: dict[int | None, int] = {}
        self._sealed = b""  # the chunk whose bytes are being read
        self._size = 0
        self._i8: str | None = None
        self._ended = False

    @property
    def done(self) -> bool:
        """The sealed ``[DONE]`` came: the answer is decided (module docstring, "The end")."""
        return self._done

    def feed(self, data: bytes) -> None:
        """The answer's next bytes; raises ``StreamFailed``'s refusals (module docstring)."""
        if self._ended:
            raise RuntimeError("the reader has finished")
        self._digest.update(data)
        self.received += len(data)
        if self.received > self.max_received:
            raise StreamTooLarge(
                f"the stream is over its {self.max_received}-byte bound", body=self._render()
            )
        base = len(self._pending)
        self._pending += data
        found = self._pending.find(b"\n", base)
        if found >= 0:
            start = 0
            while found >= 0:
                self._relay_line(bytes(self._pending[start:found]))
                start = found + 1
                found = self._pending.find(b"\n", start)
            del self._pending[:start]
        if len(self._pending) > self.max_line:
            raise StreamTooLarge(
                f"a relay line is longer than {self.max_line} bytes", body=self._render()
            )

    def finish(self) -> StreamAnswer:
        """The answer at its end (module docstring): a ``StreamAnswer``, or a refusal."""
        if self._ended:
            raise RuntimeError("the reader has finished")
        self._ended = True
        if self._pending:
            line, self._pending = bytes(self._pending), bytearray()
            self._relay_line(line)
        if self._plain:
            line, self._plain = bytes(self._plain), bytearray()
            self._event_line(line)
        if self._stream is None:
            raise StreamIncomplete("the answer carried no stream")
        if not self._done:
            raise StreamIncomplete("the stream ended before its sealed end")
        if self._error is not None:
            body, model = self._error
            return self._answer(KIND_ERROR, body, model if isinstance(model, str) else None)
        fault = None
        if any(choice.finish is None for choice in self._choices.values()):
            fault = "a choice of the stream ended without a finish_reason"
        elif self._usage is None:
            fault = "the stream carried no usage"
        body = self._render()
        if len(body) > self.max_bytes:
            raise StreamTooLarge(
                f"the assembled answer is {len(body)} bytes, over the {self.max_bytes}-byte bound",
                body=body,
            )
        first = self._first or {}
        model = first.get("model")
        return self._answer(KIND_COMPLETION, body, model if isinstance(model, str) else None, fault)

    # ------------------------------------------------------------------------- the relay's lines

    def _relay_line(self, line: bytes) -> None:
        if len(line) > self.max_line:
            raise StreamTooLarge(
                f"a relay line is longer than {self.max_line} bytes", body=self._render()
            )
        self.lines += 1
        if self.lines > self.max_lines:
            raise StreamTooLarge(
                f"the stream carried more than {self.max_lines} lines", body=self._render()
            )
        line = line.rstrip(b" \t\r")
        if not line:
            return
        if not line.startswith(DATA):
            self.ignored += 1
            return
        try:
            event = load_json(
                line[len(DATA) :].strip(b" \t"), "a relay event", self.max_line, E2EEError
            )
        except E2EEError:
            self.ignored += 1
            return
        if not isinstance(event, dict):
            self.ignored += 1
        elif "e2e_init" in event:
            self._init(event["e2e_init"], line)
        elif "e2e" in event:
            self._chunk(event["e2e"], line)
        else:
            # A plaintext usage event, the relay's error text, a key a later server may add: not
            # authenticated, never read.
            self.ignored += 1

    def _init(self, value: Any, line: bytes) -> None:
        if self._stream is not None:
            raise StreamUnopened(
                "the stream started twice", evidence=line, code="stream_init_repeated"
            )
        try:
            ciphertext = b64decode_strict(value, "the stream's e2e_init", CryptoError)
            self._stream = self._open_stream(ciphertext)
        except CryptoError as exc:
            raise StreamUnopened(
                f"the stream's e2e_init is refused ({exc.code})",
                evidence=line,
                code="stream_init_refused",
            ) from None

    def _chunk(self, value: Any, line: bytes) -> None:
        if self._stream is None:
            raise StreamUnopened(
                "a chunk came before the stream started", evidence=line, code="chunk_before_init"
            )
        try:
            sealed = b64decode_strict(value, "a stream chunk", CryptoError)
        except CryptoError:
            raise StreamUnopened(
                "a stream chunk is not standard base64", evidence=line, code="chunk_refused"
            ) from None
        if len(sealed) < MIN_CHUNK_BYTES:
            raise StreamUnopened(
                f"a stream chunk is shorter than {MIN_CHUNK_BYTES} bytes",
                evidence=line,
                code="chunk_refused",
            )
        try:
            plain = self._stream.unseal(sealed)
        except CryptoError as exc:
            raise StreamUnopened(
                f"a stream chunk does not open ({exc.code})", evidence=sealed
            ) from None
        # A repeat is checked once the chunk authenticates (one that does not is ``aead_failed``).
        nonce = sealed[:NONCE_SIZE]
        if nonce in self._nonces:
            raise StreamUnopened(
                "a stream chunk came twice", evidence=sealed, code="chunk_repeated"
            )
        if len(self._nonces) >= self.max_chunks:
            raise StreamTooLarge(
                f"the stream carried more than {self.max_chunks} chunks", body=self._render()
            )
        self._nonces.add(nonce)
        self._sealed = sealed
        self.chunks += 1
        self.decrypted += len(plain)
        if self.decrypted > self.max_decrypted:
            raise StreamTooLarge(
                f"the stream's decrypted bytes are over the {self.max_decrypted}-byte bound",
                body=self._render(),
            )
        base = len(self._plain)
        self._plain += plain
        found = self._plain.find(b"\n", base)
        if found >= 0:
            start = 0
            while found >= 0:
                self._event_line(bytes(self._plain[start:found]))
                start = found + 1
                found = self._plain.find(b"\n", start)
            del self._plain[:start]
        if len(self._plain) > self.max_bytes:
            raise StreamTooLarge(
                f"a decrypted line is longer than {self.max_bytes} bytes", body=self._render()
            )

    # ---------------------------------------------------------------------- the decrypted events

    def _event_line(self, line: bytes) -> None:
        line = line.rstrip(b"\r")
        if not line.startswith(DATA):
            return  # a blank line between events, a comment, an "event:" or "id:" field
        data = line[len(DATA) :].strip(b" \t")
        if not data:
            return
        if self._done:
            raise StreamMalformed("an event came after the stream's sealed end")
        if data == DONE:
            self._done = True
            return
        if self._error is not None:
            return  # after an error event only the sealed end is read
        try:
            event = load_json(data, "a stream event", self.max_bytes, StreamMalformed)
        except StreamMalformed:
            raise StreamMalformed("a decrypted stream event is not strict JSON") from None
        if not isinstance(event, dict):
            raise StreamMalformed("a decrypted stream event is not a JSON object")
        if event.get("error") is not None or event.get("object") == "error":
            self._error = (data, event.get("model"))
            return
        self._event(event)

    def _event(self, event: dict[str, Any]) -> None:
        if event.get("object") != CHUNK_OBJECT:
            self._i8 = self._i8 or f"a stream event is not a {CHUNK_OBJECT}"
            return
        if self._first is None:
            self._first = {
                name: event[name]
                for name in ("id", "created", "model", "system_fingerprint")
                if name in event
            }
        elif event.get("model") != self._first.get("model"):
            self._i8 = self._i8 or "the stream's events name more than one model"
        # The answer's usage is the last event's (the usage event the server sends last); an
        # earlier event's running count never stands for it.
        self._usage = event.get("usage")
        self._count(event)
        choices = event.get("choices")
        if choices is None:
            return
        if not isinstance(choices, list):
            raise StreamMalformed("a stream event's choices are not a list")
        for position, item in enumerate(choices):
            if not isinstance(item, dict):
                raise StreamMalformed("a stream event's choice is not an object")
            index = _index(_given(item.get("index"), position), MAX_CHOICES, "choice")
            choice = self._choices.setdefault(index, _Choice())
            delta = item.get("delta")
            if delta is not None:
                if not isinstance(delta, dict):
                    raise StreamMalformed("a stream event's delta is not an object")
                self._size += choice.add(delta)
            if item.get("finish_reason") is not None:
                choice.finish = item["finish_reason"]
        if self._size > self.max_bytes:
            raise StreamTooLarge(
                f"the assembled answer is over the {self.max_bytes}-byte bound",
                body=self._render(),
            )

    def _count(self, event: dict[str, Any]) -> None:
        """The usage check (module docstring, "Tampering"): an event's completion tokens never
        fall below the last count of the same choice, nor the final usage event's below any
        choice's. Events without usage are not compared."""
        usage = event.get("usage")
        tokens = usage.get("completion_tokens") if isinstance(usage, dict) else None
        if isinstance(tokens, bool) or not isinstance(tokens, int):
            return
        choices = event.get("choices")
        key: int | None
        if not choices:
            key, floor = None, max(self._counts.values(), default=0)
        elif isinstance(choices, list) and len(choices) == 1 and isinstance(choices[0], dict):
            key = _index(_given(choices[0].get("index"), 0), MAX_CHOICES, "choice")
            floor = self._counts.get(key, 0)
        else:
            return  # several choices in one event: no one choice's count
        if tokens < floor:
            raise StreamUnopened(
                "a stream event counts fewer completion tokens than an earlier one",
                evidence=self._sealed,
                code="usage_decreased",
            )
        self._counts[key] = tokens

    # ------------------------------------------------------------------------------- the answer

    def _render(self) -> bytes:
        first = self._first or {}
        out: dict[str, Any] = {
            "id": first.get("id"),
            "object": COMPLETION_OBJECT,
            "created": first.get("created"),
            "model": first.get("model"),
            "choices": [
                {
                    "index": index,
                    "message": choice.message(),
                    "logprobs": None,
                    "finish_reason": choice.finish,
                }
                for index, choice in sorted(self._choices.items())
            ],
            "usage": self._usage,
        }
        if first.get("system_fingerprint") is not None:
            out["system_fingerprint"] = first["system_fingerprint"]
        return render(out)

    def _answer(
        self, kind: str, body: bytes, model: str | None, fault: str | None = None
    ) -> StreamAnswer:
        return StreamAnswer(
            kind=kind,
            body=body,
            model=model,
            ciphertext_sha256=self._digest.hexdigest(),
            ciphertext_bytes=self.received,
            chunks=self.chunks,
            ignored=self.ignored,
            i8_problem=self._i8 if kind == KIND_COMPLETION else None,
            fault=fault,
        )
