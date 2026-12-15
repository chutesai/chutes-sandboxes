"""The runner TD's SL-19 client and its record builders.

It records the claim's times (``run_open.claim``), the run-deadline cut (``run_deadline``), the
create and delete answers, the result's detail codes (``trial_result.detail_codes``) and the
sticky uncertainty of a create. Content functions come from the byte copy of the runtime's
shared module (``sandbox_session.py``): ``accept_data``, ``params_view``, ``create_view``,
``outcome_view`` and ``classify_answer``; nothing here re-derives them.

- **``RunnerSocket``**: JSON lines over ``/run/chutes-runner/sandboxd.sock``, one reply per
  request. ``handover()`` once per TD life; ``append(kind, stage, data)`` answers
  ``{seq, chain_sha256}``, and from sandboxd's change for shared module revision 6 also the
  appended record's signed ``mono_start_ns``, ``mono_end_ns`` and ``wall_time`` (``appended_of``;
  sek8s ``runner_link.APPEND_REPLY_KEYS``), which the ``Recorder`` keeps with its copy of the record
  so the in-run re-run rule reads the timing J10 reads; an ``{error_code, message}`` reply raises
  ``RecordError`` with that
  code (``invalid_record``, ``transcript_unavailable``, ``closed``, ``handover_taken``). A line
  over 262,144 bytes is refused here before anything is sent. Replies are never logged: the
  handover carries the credential and the model key. The handover is the connection's first
  exchange and its reply is read with ``recvmsg``: a variant run's (``relay`` in it) passes the
  model relay's listening socket with it (``SCM_RIGHTS``, one descriptor; sek8s
  ``runner_link.send_with_rights``), which ``take_relay_listener`` hands
  to its one user; any other reply passes none, and a descriptor SL-19 does not name is refused
  ``protocol``. The stream reader takes over after it.
- **Builders**: one function per runner kind, each returning ``(kind, stage,
  data)`` with ``data`` in the closed form ``validate_runner_record`` accepts.
- **``Recorder``**: appends through a sink (the socket), checks every record's content with
  ``validate_runner_record`` before it is sent (a builder defect is refused here, never signed),
  numbers calls ``c0001``…, and is the client's recorder hook for sandbox calls: one
  accept before the first HTTP attempt of a runner-level call, one outcome after its final
  answer. **Write before send:** the accept is appended (and acknowledged by sandboxd) before
  the client sends; a refused append raises and nothing is sent.

Sandbox-call outcomes: the status is ``classify_answer`` of the sandbox API's final answer
with the client's ``after_unknown`` (a ``create`` refused after an earlier attempt may
have committed is ``outcome_unknown``; SL-08 operations and ``delete`` follow their final
answer). A ``completed`` outcome's ``result_sha256`` is the digest of ``outcome_view`` over the
bytes the runner consumed: upload digests from the bytes sent, download digests from the
bytes received, exec streams from the verified stream bytes. An answer the loop would consume but
that gives no outcome view is recorded ``outcome_unknown`` and reaches the loop as a delivered
unknown (``UNUSABLE_ANSWER``). A malformed error envelope reaches the loop as
``transcript_unavailable``.
"""

from __future__ import annotations

import array
import asyncio
import hashlib
import json
import os
import re
import socket
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from chutes_sandboxes_runner import sandbox_session as ss

SOCKET_PATH = ss.RUNNER_SOCKET_PATH
MAX_LINE_BYTES = ss.MAX_RUNNER_LINE_BYTES
# A reply line: the handover (session, CA, platform endpoints) is the largest; 1 MiB is ample.
MAX_REPLY_BYTES = 1024 * 1024
HANDOVER_KEYS = (
    "session",
    "session_sha256",
    "run_spec_sha256",
    "api",
    "platform_endpoints",
    "credential",
    "provider",
    "provider_key",
)
# A variant run's handover (the OpenShell variant, a v5 runner session) adds the model relay's
# ``{address, chain_pem, key_pem}``: the runner TD's VPC address and a leaf for the relay name under
# the runner TD's issuer.
HANDOVER_VARIANT_KEYS = ("relay",)
REFUSAL_CODES = ("invalid_record", "transcript_unavailable", "closed", "handover_taken")
# The handover's reply read with ``recvmsg``: its chunk, and room for more descriptors than SL-19
# passes (one), so a surplus is seen and refused rather than truncated.
READ_CHUNK = 65536
RIGHTS_ROOM = 4
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CREATE_KEY = re.compile(r"[0-9a-f]{32}")
UPLOAD_OPS = ss.UPLOAD_OPS
# What ``Recorder.call_outcome`` returns instead of None (the client's ``TRANSCRIPT_UNAVAILABLE``
# and ``UNUSABLE_ANSWER``): the loop receives SL-02 ``transcript_unavailable``, or a delivered
# unknown.
TRANSCRIPT_UNAVAILABLE = "transcript_unavailable"
UNUSABLE_ANSWER = "unusable"

Rec = tuple[str, str, dict[str, Any]]


class RecordError(Exception):
    """A record that could not be appended: ``code`` is sandboxd's refusal (``invalid_record``,
    ``transcript_unavailable``, ``closed``, ``handover_taken``), ``protocol`` for an answer out
    of SL-19's grammar, or ``invalid_record`` for content this module refuses before sending."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Appended:
    """An append's reply: the record's seq, the chain's head, and (``timing``) the
    ``mono_start_ns``, ``mono_end_ns`` and ``wall_time`` sandboxd signed in the record, or None
    from a sandboxd that replies without them (an earlier image)."""

    seq: int
    chain_sha256: str
    timing: Mapping[str, Any] | None = None


# An append's reply (SL-19): the record's seq and the chain's head, and from sandboxd's change for
# shared module revision 6 (sek8s ``runner_link.APPEND_REPLY_KEYS``) the appended record's timing
# as signed.
APPEND_REPLY_KEYS = ("seq", "chain_sha256")
APPEND_TIMING_KEYS = ("mono_start_ns", "mono_end_ns", "wall_time")
_WALL = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")


def appended_of(document: Mapping[str, Any]) -> Appended:
    """An SL-19 append reply as ``Appended``: exactly ``APPEND_REPLY_KEYS``, or those and
    ``APPEND_TIMING_KEYS`` (two non-negative integers, the end not before the start, and the
    module's wall-time form); ``RecordError`` ``protocol`` for anything else."""
    keys = set(document)
    seq, chain = document.get("seq"), document.get("chain_sha256")
    if (
        keys not in (set(APPEND_REPLY_KEYS), set(APPEND_REPLY_KEYS + APPEND_TIMING_KEYS))
        or type(seq) is not int
        or seq < 0
        or not isinstance(chain, str)
        or _HEX64.fullmatch(chain) is None
    ):
        raise RecordError("protocol", "the append reply is not {seq, chain_sha256[, timing]}")
    if "wall_time" not in keys:
        return Appended(seq, chain)
    start, end, wall = document["mono_start_ns"], document["mono_end_ns"], document["wall_time"]
    if (
        type(start) is not int
        or type(end) is not int
        or not 0 <= start <= end
        or not isinstance(wall, str)
        or _WALL.fullmatch(wall) is None
    ):
        raise RecordError("protocol", "the append reply's timing is not the record's form")
    return Appended(seq, chain, {"mono_start_ns": start, "mono_end_ns": end, "wall_time": wall})


def kept_record(
    kind: str, stage: str, data: Mapping[str, Any], appended: Appended, *, schema: str
) -> dict:
    """The runner's copy of an appended record (``Recorder.records``): ``runner_record`` at its
    seq, with the timing sandboxd signed in it when the reply carried it (shared module revision 6:
    the in-run re-run rule's provider latency measures the records' ``mono_end_ns`` and their
    ``wall_time``)."""
    record = runner_record(kind, stage, data, seq=appended.seq, schema=schema)
    if appended.timing is not None:
        record.update(appended.timing)
    return record


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_pair(data: bytes) -> dict[str, Any]:
    return {"sha256": sha256_hex(data), "bytes": len(data)}


def canonical_body(document: Any) -> bytes:
    """The exact bytes a runner posts for a signed-by-reference document (a claim, a manifest):
    canonical JSON, so the digest a record names is the digest of what the sandbox API receives."""
    return ss.canonical(document)


# ------------------------------------------------------------------------------ the socket


async def settled[T](task: asyncio.Future[T]) -> T:
    """``task``'s result, awaited to its end even when the caller is cancelled meanwhile; a
    cancellation received is raised after it: an
    append on SL-19 and its accounting finish as one unit before the cancellation goes on."""
    cancelled = False
    while True:
        try:
            result = await asyncio.shield(task)
        except asyncio.CancelledError:
            if task.done():  # the task itself was cancelled: nothing is left to wait for
                raise
            cancelled = True
            continue
        except BaseException:
            if cancelled:
                raise asyncio.CancelledError() from None
            raise
        if cancelled:
            raise asyncio.CancelledError()
        return result


class RunnerSocket:
    """SL-19's client side: one connection, request and reply in strict alternation. Made by
    ``connect`` it holds the connected socket until the handover, whose reply it reads with
    ``recvmsg`` (the module docstring), and then the stream reader and writer; made from a reader
    and writer (tests) it has no descriptor to receive."""

    def __init__(
        self,
        reader: asyncio.StreamReader | None,
        writer: asyncio.StreamWriter | None,
        *,
        sock: socket.socket | None = None,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._sock = sock if reader is None else None
        self._relay_listener: socket.socket | None = None
        self._lock = asyncio.Lock()

    @classmethod
    async def connect(cls, path: str = SOCKET_PATH) -> RunnerSocket:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            await loop.sock_connect(sock, path)
        except BaseException:
            sock.close()
            raise
        return cls(None, None, sock=sock)

    def take_relay_listener(self) -> socket.socket | None:
        """The model relay's listening socket the variant handover passed, now the caller's (it
        closes it); None without one."""
        listener, self._relay_listener = self._relay_listener, None
        return listener

    async def aclose(self) -> None:
        listener = self.take_relay_listener()
        if listener is not None:
            listener.close()
        if self._writer is None:
            if self._sock is not None:
                self._sock.close()
                self._sock = None
            return
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except (ConnectionError, OSError):
            pass

    async def _streams(self) -> None:
        """The stream reader and writer over the connected socket, once its handover (if any)
        was read."""
        if self._reader is None:
            sock, self._sock = self._sock, None
            if sock is None:
                raise RecordError("closed", "the runner socket is closed")
            self._reader, self._writer = await asyncio.open_unix_connection(
                sock=sock, limit=MAX_REPLY_BYTES
            )

    async def _roundtrip_rights(self, line: bytes) -> tuple[bytes, list[int]]:
        """One request on the connected socket and its reply read with ``recvmsg`` to its
        newline, with every descriptor that came with it (close-on-exec). Nothing past the
        newline is read: SL-19 alternates strictly."""
        loop = asyncio.get_running_loop()
        sock = self._sock
        assert sock is not None
        reply = bytearray()
        fds: list[int] = []
        try:
            await loop.sock_sendall(sock, line + b"\n")
            while not reply.endswith(b"\n"):
                try:
                    chunk, ancillary, flags, _ = sock.recvmsg(
                        READ_CHUNK,
                        socket.CMSG_SPACE(RIGHTS_ROOM * array.array("i").itemsize),
                        socket.MSG_CMSG_CLOEXEC,
                    )
                except (BlockingIOError, InterruptedError):
                    await _readable(loop, sock)
                    continue
                fds += _rights(ancillary)
                if flags & socket.MSG_CTRUNC:
                    raise RecordError("protocol", "the handover passed more than SL-19 names")
                if not chunk:
                    break
                if b"\n" in chunk[:-1]:
                    raise RecordError("protocol", "bytes after the handover reply")
                reply += chunk
                if len(reply) > MAX_REPLY_BYTES:
                    raise RecordError("protocol", "a reply over the reader's bound")
        except (ConnectionError, OSError):
            _close_all(fds)
            raise RecordError("closed", "the runner socket is closed") from None
        except BaseException:
            _close_all(fds)
            raise
        return bytes(reply), fds

    async def _roundtrip(self, line: bytes) -> bytes:
        assert self._reader is not None and self._writer is not None
        try:
            self._writer.write(line + b"\n")
            await self._writer.drain()
            return await self._reader.readline()
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            raise RecordError("closed", "the runner socket is closed") from None
        except ValueError:  # a reply line over the reader's limit
            raise RecordError("protocol", "a reply over the reader's bound") from None

    async def _exchange(self, line: bytes) -> dict[str, Any]:
        document, fds = await self._exchange_with(line, rights=False)
        assert not fds
        return document

    async def _exchange_with(
        self, line: bytes, *, rights: bool
    ) -> tuple[dict[str, Any], list[int]]:
        """One line and its reply document; with ``rights`` on a socket still before its
        streams (the handover), the reply is read with ``recvmsg`` and its descriptors returned
        (the caller owns them)."""
        if len(line) > MAX_LINE_BYTES:
            raise RecordError("invalid_record", f"a line over {MAX_LINE_BYTES} bytes")
        fds: list[int] = []
        async with self._lock:  # a cancellation while waiting here sends nothing
            # Once written, the line's reply is read before a cancellation goes on: SL-19
            # strictly alternates, so an unread reply would be taken by the next request.
            if rights and self._reader is None and self._sock is not None:
                task = asyncio.ensure_future(self._roundtrip_rights(line))
                try:
                    reply, fds = await settled(task)
                except asyncio.CancelledError:
                    # A reply read before the cancellation goes on: its descriptors are closed.
                    if task.done() and not task.cancelled() and task.exception() is None:
                        _close_all(task.result()[1])
                    raise
            else:
                await self._streams()
                reply = await settled(asyncio.ensure_future(self._roundtrip(line)))
        try:
            return _reply_document(reply), fds
        except BaseException:
            _close_all(fds)
            raise

    async def handover(self) -> dict[str, Any]:
        """The one handover of this TD life. The reply holds the credential and the model key;
        it is returned to the caller and never logged or kept here. A variant run's handover
        also carries ``relay`` (``HANDOVER_VARIANT_KEYS``: the model relay's address, leaf and key;
        ``td_main`` refuses it for any other run) and passes the relay's listening socket
        (``take_relay_listener``); any other passes none (the module docstring)."""
        document, fds = await self._exchange_with(ss.canonical({"op": "handover"}), rights=True)
        try:
            if set(document) not in (
                set(HANDOVER_KEYS),
                set(HANDOVER_KEYS + HANDOVER_VARIANT_KEYS),
            ):
                raise RecordError("protocol", "the handover reply is not the SL-19 document")
            if len(fds) > 1 or (fds and "relay" not in document):
                raise RecordError(
                    "protocol", "the handover passed a descriptor SL-19 does not name"
                )
            if fds:
                try:
                    listener = socket.socket(fileno=fds[0])
                except OSError:
                    raise RecordError("protocol", "the handover passed no socket") from None
                fds.clear()
                self._relay_listener = listener
        except BaseException:
            _close_all(fds)
            raise
        return document

    async def append(self, kind: str, stage: str, data: Mapping[str, Any]) -> Appended:
        line = ss.canonical({"op": "append", "kind": kind, "stage": stage, "data": data})
        document = await self._exchange(line)
        return appended_of(document)


def _reply_document(reply: bytes) -> dict[str, Any]:
    """An SL-19 reply line's document; ``RecordError`` for a refusal or anything out of the
    grammar."""
    if not reply.endswith(b"\n"):
        raise RecordError("closed", "the runner socket closed")
    try:
        document = json.loads(reply)
    except ValueError:
        raise RecordError("protocol", "the reply is not JSON") from None
    if not isinstance(document, dict):
        raise RecordError("protocol", "the reply is not an object")
    if "error_code" in document:
        code = document["error_code"]
        message = document.get("message")
        raise RecordError(
            code if code in REFUSAL_CODES else "protocol",
            message[:256] if isinstance(message, str) else "",
        )
    return document


def _rights(ancillary: Sequence[tuple[int, int, bytes]]) -> list[int]:
    """The descriptors of ``SCM_RIGHTS`` messages (any other ancillary message is dropped)."""
    fds: list[int] = []
    for level, kind, payload in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            size = array.array("i").itemsize
            fds.extend(array.array("i", payload[: len(payload) - len(payload) % size]))
    return fds


def _close_all(fds: list[int]) -> None:
    while fds:
        try:
            os.close(fds.pop())
        except OSError:
            pass


async def _readable(loop: asyncio.AbstractEventLoop, sock: socket.socket) -> None:
    ready = loop.create_future()

    def wake() -> None:
        if not ready.done():
            ready.set_result(None)

    loop.add_reader(sock.fileno(), wake)
    try:
        await ready
    finally:
        loop.remove_reader(sock.fileno())


class Sink(Protocol):
    async def append(self, kind: str, stage: str, data: Mapping[str, Any]) -> Appended: ...


# ------------------------------------------------------------------------------- builders


def record_schema(session: Mapping[str, Any]) -> str:
    """The record schema of a runner session's chain: record v5 for a v5 session (an OpenShell
    variant run's runner, shared module revision 2: its runner kinds carry the model relay's
    ``relay_call``), record v4 for a v4 session (sandboxd of a v4 image serves record v4 only),
    record v3 for a v3 one, record v2 for a v2 one."""
    schema = session.get("schema")
    if schema == ss.SESSION_SCHEMA_V5:
        return ss.RECORD_SCHEMA_V5
    if schema == ss.SESSION_SCHEMA_V4:
        return ss.RECORD_SCHEMA_V4
    if schema == ss.SESSION_SCHEMA_V3:
        return ss.RECORD_SCHEMA_V3
    return ss.RECORD_SCHEMA_V2


def runner_record(
    kind: str,
    stage: str,
    data: Mapping[str, Any],
    *,
    seq: int = 0,
    schema: str = ss.RECORD_SCHEMA_V2,
) -> dict:
    """``data`` in the envelope sandboxd's sequencer gives a runner append, enough for
    ``validate_runner_record``; ``schema`` is the chain's record schema (``record_schema``)."""
    return {
        "schema": schema,
        "seq": seq,
        "observer": "runner",
        "op": kind,
        "stage": stage,
        "request_id": None,
        "caller_kind": None,
        "data": dict(data),
    }


def check(
    kind: str, stage: str, data: Mapping[str, Any], *, schema: str = ss.RECORD_SCHEMA_V2
) -> None:
    """``validate_runner_record`` over the record this append would make; ``RecordError``
    ``invalid_record`` when it refuses (the reason names fields, never values)."""
    try:
        ss.validate_runner_record(runner_record(kind, stage, data, schema=schema))
    except ss.SessionError as exc:
        raise RecordError("invalid_record", f"{kind}/{stage}: {exc}"[:256]) from None


def run_open(
    *,
    run_id: str,
    run_spec_sha256: str,
    version: str,
    commit: str,
    harness: str,
    agent: str,
    provider: str | None,
    model: str | None,
    claim_sent_ns: int,
    claim_received_ns: int,
) -> Rec:
    """``claim.sent_ns`` read on CLOCK_MONOTONIC before the claim was sent and
    ``claim.received_ns`` when its reply arrived."""
    return (
        "run_open",
        "event",
        {
            "run_id": run_id,
            "run_spec_sha256": run_spec_sha256,
            "runner_version": {"version": version, "commit": commit},
            "harness": harness,
            "agent": agent,
            "provider": provider,
            "model": model,
            "claim": {"sent_ns": claim_sent_ns, "received_ns": claim_received_ns},
        },
    )


def run_limits(
    *,
    max_input_tokens: int | None,
    max_output_tokens: int | None,
    source_call_id: str | None,
    model_attestation: Mapping[str, Any] | None = None,
) -> Rec:
    """``source_call_id``: the run's ``models`` lookup (J8's context window and J13's TEE
    decision read the same call). ``model_attestation`` (the shared module's
    ``{required, measurements_call_id, measurements_sha256, measurements_bytes}``) only for a
    run whose model needs attestation; absent, never null, otherwise."""
    data: dict[str, Any] = {
        "max_input_tokens": max_input_tokens,
        "max_output_tokens": max_output_tokens,
        "source_call_id": source_call_id,
    }
    if model_attestation is not None:
        data["model_attestation"] = dict(model_attestation)
    return ("run_limits", "event", data)


def trial_open(*, trial_id: str, task_id: str, attempt: int, set_id: str, grading_mode: str) -> Rec:
    return (
        "trial_open",
        "event",
        {
            "trial_id": trial_id,
            "task_id": task_id,
            "attempt": attempt,
            "set_id": set_id,
            "grading_mode": grading_mode,
        },
    )


def sandbox_bound(
    *,
    trial_id: str,
    sandbox_id: str,
    role: str,
    caller_kind: str,
    session_sha256: str,
    image: Mapping[str, Any],
    plan_sha256: str,
) -> Rec:
    return (
        "sandbox_bound",
        "event",
        {
            "trial_id": trial_id,
            "sandbox_id": sandbox_id,
            "role": role,
            "caller_kind": caller_kind,
            "session_sha256": session_sha256,
            "image": dict(image),
            "plan_sha256": plan_sha256,
        },
    )


def sandbox_unadmitted(
    *,
    trial_id: str,
    sandbox_id: str,
    reason: str,
    observed_state: str | None,
    error_code: str | None,
) -> Rec:
    return (
        "sandbox_unadmitted",
        "event",
        {
            "trial_id": trial_id,
            "sandbox_id": sandbox_id,
            "reason": reason,
            "observed_state": observed_state,
            "error_code": error_code,
        },
    )


def model_call_accept(
    *,
    call_id: str,
    purpose: str,
    logical_call_id: str,
    wire_attempt: int,
    trial_id: str | None,
    attempt: int | None,
    provider: str,
    url: str,
    request: bytes,
    reserved_requests: int,
    reserved_tokens: int,
    e2ee: Mapping[str, Any] | None = None,
    via: str | None = None,
    digests: Mapping[str, str] | None = None,
    model_role: str | None = None,
) -> Rec:
    """One wire attempt: ``request`` is the exact buffer sent (a GET's canonical
    ``{method, path}`` request, as for the ``models`` lookup); for an end-to-end encrypted
    ``chat`` it is the plaintext body that was encrypted. The method is the purpose's
    (``MODEL_CALL_METHODS``). ``e2ee`` is the accept's ``ACCEPT_E2EE_KEYS`` form, for the
    purposes that carry it; absent otherwise. ``via``: ``"relay"`` for a
    chat call the gate makes for the OpenShell model relay (record v5 runner chains only;
    absent otherwise). Shared module revision 5 (record v2-v4 runner chains): ``digests``, a
    ``chat`` or ``judge`` call's ``{messages_sha256, envelope_sha256}``
    (``sandbox_session.request_digests`` of ``request``; a QA run's), and ``model_role`` on a
    ``models`` or attestation call (``judge`` for a QA run's judge); each absent without a value."""
    data: dict[str, Any] = {
        "call_id": call_id,
        "purpose": purpose,
        "method": ss.MODEL_CALL_METHODS[purpose],
        "logical_call_id": logical_call_id,
        "wire_attempt": wire_attempt,
        "trial_id": trial_id,
        "attempt": attempt,
        "provider": provider,
        "url": url,
        "request_sha256": sha256_hex(request),
        "request_bytes": len(request),
        "reserved": {"requests": reserved_requests, "tokens": reserved_tokens},
    }
    if e2ee is not None:
        data["e2ee"] = dict(e2ee)
    if via is not None:
        data["via"] = via
    if digests is not None:
        data["messages_sha256"] = digests["messages_sha256"]
        data["envelope_sha256"] = digests["envelope_sha256"]
    if model_role is not None and purpose not in ss.CHAT_PURPOSES:
        data["model_role"] = model_role
    return ("model_call", "accept", data)


def relay_call_accept(
    *,
    call_id: str,
    trial_id: str | None,
    path: str,
    stream: bool,
    requested_model: str | None,
    request: bytes,
    ignored: Sequence[str],
    dropped_tools: Sequence[str],
) -> Rec:
    """The model relay's ``relay_call`` accept (record v5 runner chains):
    one per request on a model path, admitted or refused, appended before the gate is
    called; ``request`` the agent's bytes (the ``relay_request`` body), ``path`` without its
    query; ``trial_id`` null for a request no trial's token admits."""
    return (
        "relay_call",
        "accept",
        {
            "call_id": call_id,
            "trial_id": trial_id,
            "method": "POST",
            "path": path,
            "protocol": ss.RELAY_PROTOCOLS[path],
            "stream": bool(stream),
            "requested_model": requested_model,
            "relay_request_sha256": sha256_hex(request),
            "relay_request_bytes": len(request),
            "ignored": list(ignored),
            "dropped_tools": list(dropped_tools),
        },
    )


def relay_call_outcome(
    *,
    call_id: str,
    status: str,
    http_status: int,
    error_type: str | None,
    logical_call_id: str | None,
    delivered: bytes | None,
) -> Rec:
    """A ``relay_call`` outcome: ``delivered`` (the agent received a reply: ``delivered`` the
    bytes, the ``model_delivered`` body), ``refused`` (no gate call) or ``failed``."""
    return (
        "relay_call",
        "outcome",
        {
            "call_id": call_id,
            "status": status,
            "http_status": http_status,
            "error_type": error_type,
            "logical_call_id": logical_call_id,
            "model_delivered_sha256": sha256_hex(delivered) if delivered is not None else None,
            "model_delivered_bytes": len(delivered) if delivered is not None else None,
        },
    )


def model_call_outcome(
    *,
    call_id: str,
    status: str,
    http_status: int | None,
    response: bytes | None,
    withheld: str | None = None,
    delivered: bytes | None = None,
    usage: Mapping[str, int] | None = None,
    tls_peer_spki_sha256: str | None = None,
    error_code: str | None = None,
    e2ee: Mapping[str, Any] | None = None,
) -> Rec:
    """``response`` None: nothing was received (``outcome_unknown``, no response fields). A
    response withheld for a secret keeps its size and drops its digest; ``delivered`` only when
    the bytes handed to the loop differ from the response. ``response`` is the stored body: an
    encrypted chat call's decrypted reply (or its blob, when it did not decrypt), a collateral
    call's canonical body. ``e2ee``: the chat form of an end-to-end encrypted chat call, or the
    evidence form of a completed evidence call; absent otherwise."""
    received = response is not None
    data: dict[str, Any] = {
        "call_id": call_id,
        "status": status,
        "http_status": http_status if received else None,
        "response_received": received,
        "response_sha256": (
            sha256_hex(response) if response is not None and withheld != "secret_in_body" else None
        ),
        "response_bytes": len(response) if response is not None else None,
        "withheld": withheld,
        "delivered": digest_pair(delivered) if delivered is not None else None,
        "usage": dict(usage) if usage is not None else None,
        "tls_peer_spki_sha256": tls_peer_spki_sha256,
        "error_code": error_code,
    }
    if e2ee is not None:
        data["e2ee"] = dict(e2ee)
    return ("model_call", "outcome", data)


def trial_latch(
    *,
    trial_id: str,
    reason: str,
    logical_call_id: str | None = None,
    sandbox_id: str | None = None,
) -> Rec:
    return (
        "trial_latch",
        "event",
        {
            "trial_id": trial_id,
            "reason": reason,
            "logical_call_id": logical_call_id,
            "sandbox_id": sandbox_id,
        },
    )


def run_call_accept(*, call_id: str, route: str, trial_id: str | None, body: bytes) -> Rec:
    """Before each trial upsert, result post and finish: ``body`` is the exact request
    body sent."""
    return (
        "run_call",
        "accept",
        {"call_id": call_id, "route": route, "trial_id": trial_id, "body_sha256": sha256_hex(body)},
    )


def run_call_outcome(*, call_id: str, status: str, http_status: int | None) -> Rec:
    return (
        "run_call",
        "outcome",
        {"call_id": call_id, "status": status, "http_status": http_status},
    )


def trial_result(*, claim: Mapping[str, Any]) -> Rec:
    """Appended before the result is posted: ``result_sha256`` over the canonical claim
    (``canonical_body``, the bytes posted) and ``detail_codes`` = the claim's ``detail[].code``
    list in order."""
    detail = claim.get("detail") or []
    return (
        "trial_result",
        "event",
        {
            "trial_id": claim["trial_id"],
            "attempt": claim["attempt"],
            "result_sha256": sha256_hex(canonical_body(claim)),
            "class": claim["class"],
            "reward_micros": claim.get("reward_micros"),
            "detail_codes": [item["code"] for item in detail],
        },
    )


def deadline_elapsed_seconds(cut_ns: int, claim_sent_ns: int) -> int:
    """``floor((cut_ns − claim.sent_ns) / 10^9)``, measured from before the sandbox API
    committed the claim, so an honest ``api_signal`` never reads early."""
    if cut_ns < claim_sent_ns:
        raise RecordError("invalid_record", "the cut precedes the claim")
    return (cut_ns - claim_sent_ns) // 1_000_000_000


def run_deadline(
    *,
    source: str,
    cut_ns: int,
    claim_sent_ns: int,
    signal_received_ns: int | None,
    in_flight: Sequence[str],
) -> Rec:
    """Once, when a cut begins, before any cut claim's ``trial_result`` and before
    ``run_finish``. ``signal_received_ns`` is set exactly for ``api_signal``."""
    return (
        "run_deadline",
        "event",
        {
            "source": source,
            "elapsed_seconds": deadline_elapsed_seconds(cut_ns, claim_sent_ns),
            "cut_ns": cut_ns,
            "signal_received_ns": signal_received_ns,
            "in_flight": list(in_flight),
        },
    )


def run_finish(*, run_id: str, status: str, manifest: Mapping[str, Any]) -> Rec:
    """``manifest_sha256`` over the canonical manifest (the bytes the finish body carries)."""
    return (
        "run_finish",
        "event",
        {
            "run_id": run_id,
            "status": status,
            "manifest_sha256": sha256_hex(canonical_body(manifest)),
        },
    )


# ------------------------------------------------------- sandbox calls (the client's hook)


def request_id(
    op: str,
    sandbox_id: str | None,
    method: str,
    path: str,
    request: Mapping[str, Any],
    idempotency_key: str | None,
) -> str:
    """The predictable request ids: ``create:<key>`` (the runner's 32-hex create key),
    ``close:<sandbox_id>`` for a delete, ``exec:<exec_id>``, else the sandbox API's ``key:`` +
    sha256(canonical(["runner", METHOD, concrete_path, key]))."""
    if op == "create":
        if not isinstance(idempotency_key, str) or _CREATE_KEY.fullmatch(idempotency_key) is None:
            raise RecordError("invalid_record", "a runner create key is 32 lowercase hex")
        return f"create:{idempotency_key}"
    if op == "delete":
        return f"close:{sandbox_id}"
    if op == "exec":
        return f"exec:{request['exec_id']}"
    if not idempotency_key:
        raise RecordError("invalid_record", f"a runner {op} carries an Idempotency-Key")
    return "key:" + ss.canonical_sha256(["runner", method.upper(), path, idempotency_key])


def call_params(op: str, request: Mapping[str, Any]) -> dict[str, Any]:
    """The accept's ``params``: ``create_view`` of a create body, ``{reason: "deleted"}`` for a
    delete, else ``params_view(op, accept_data(op, request))`` (argv and exclude as digests)."""
    if op == "create":
        return ss.create_view(request)
    if op == "delete":
        return {"reason": "deleted"}
    return ss.params_view(op, ss.accept_data(op, request))


def consumed_view(
    op: str,
    request: Mapping[str, Any],
    body: bytes | None,
    result: Any,
    streams: Mapping[str, bytes] | None,
) -> dict[str, Any]:
    """The TD-outcome-form data ``outcome_view`` reads, from what the runner consumed:
    the sandbox API's fields as received, with every digest computed here over the bytes sent
    (uploads) or received (downloads, exec streams); paths in sandboxd's normalised form."""
    if op == "create":
        return {"sandbox_id": result["id"]}
    if op == "delete":
        return {}
    if op == "exec":
        view = {
            name: result[name]
            for name in ("exit_code", "signal", "timed_out", "output_limit_exceeded")
        }
        if streams is None:
            raise RecordError("invalid_record", "an exec outcome needs its consumed streams")
        for name in ("stdout", "stderr"):
            raw = streams[name]
            view[name] = {
                "sha256": sha256_hex(raw),
                "bytes": len(raw),
                "total_bytes": result[f"{name}_bytes_total"],
                "truncated": bool(result[f"{name}_truncated"]),
            }
        return view
    if op == "process_start":
        return {"process_id": result["process_id"]}
    if op == "process_stop":
        return {"process_id": result["process_id"], "killed": bool(result["killed"])}
    if op == "egress_advance":
        return {
            "to": result["phase"],
            "revision": result["revision"],
            "candidate_started_after": result["candidate_started"],
            "cut_connections": result["cut_connections"],
        }
    path = ss.normalise_path(request["path"])
    if op in UPLOAD_OPS and not isinstance(body, (bytes, bytearray)):
        raise RecordError("invalid_record", f"{op} outcome needs the bytes sent")
    if op == "file_put":
        assert body is not None
        return {"path": path, "size": len(body), "sha256": sha256_hex(body)}
    if op == "file_get":
        return {"path": path, "size": len(result), "sha256": sha256_hex(result)}
    if op == "stat":
        fields = ("exists", "is_file", "is_dir", "size", "mode")
        return {"path": path, **{name: result[name] for name in fields}}
    if op == "tar_put":
        assert body is not None
        return {
            "path": path,
            "archive": digest_pair(body),
            "member_manifest_sha256": result["member_manifest_sha256"],
            "members": result["members"],
        }
    if op == "tar_get":
        return {"path": path, "archive": digest_pair(result)}
    raise RecordError("invalid_record", f"{op} has no outcome view")


@dataclass
class CallToken:
    call_id: str
    trial_id: str
    request_id: str


@dataclass
class Recorder:
    """Appends checked runner records through ``sink``; the client's recorder hook.

    ``call_accept(call)`` / ``call_outcome(token, call, answer)`` read the client's
    ``RunnerCall`` (``op``, ``sandbox_id``, ``method``, ``path``, ``request``,
    ``idempotency_key``, ``body``) and ``CallAnswer`` (``http_status``, ``body``, ``result``,
    ``streams``, ``after_unknown``). The trial of a create is its body's ``run.trial_id``; of any
    other call, the trial whose create named the sandbox (``trial_of``), so an operation on a
    sandbox this runner did not create is refused before it is sent.

    ``records`` keeps every appended record in the envelope form the shared functions read
    (``{seq, observer, op, stage, data}``, with the timing sandboxd signed when its reply carries
    it: ``kept_record``), for the manifest, the claims' ``model_calls`` (J7)
    and ``api_refused`` details. The binding stage: an SL-08 operation is
    refused before it is sent unless the sandbox is ``bound`` (its ``sandbox_bound`` appended);
    a ``delete`` of any allocated sandbox is allowed. ``record_schema`` is the chain's record
    schema, the one its session implies (``record_schema``; td_main sets it from the handover):
    every record is checked and kept in that envelope."""

    sink: Sink
    record_schema: str = ss.RECORD_SCHEMA_V2
    calls: int = 0
    trial_of: dict[str, str] = field(default_factory=dict)
    head: Appended | None = None
    records: list[dict[str, Any]] = field(default_factory=list)
    bound: set[str] = field(default_factory=set)

    def next_call_id(self) -> str:
        self.calls += 1
        return f"c{self.calls:04d}"

    async def append(self, rec: Rec) -> Appended:
        kind, stage, data = rec
        check(kind, stage, data, schema=self.record_schema)
        # The append and its accounting (records, head, bindings) are one unit: a cancellation
        # waits for both, so the manifest and every later reference agree with the chain.
        return await settled(asyncio.ensure_future(self._commit(kind, stage, data)))

    async def _commit(self, kind: str, stage: str, data: dict[str, Any]) -> Appended:
        appended = await self.sink.append(kind, stage, data)
        self.head = appended
        self.records.append(kept_record(kind, stage, data, appended, schema=self.record_schema))
        if kind == "sandbox_bound":
            self.bound.add(data["sandbox_id"])
        return appended

    # -- run control (an accept before each trial upsert, result post and finish)

    async def run_call_accept(self, route: str, trial_id: str | None, body: bytes) -> str:
        call_id = self.next_call_id()
        await self.append(
            run_call_accept(call_id=call_id, route=route, trial_id=trial_id, body=body)
        )
        return call_id

    async def run_call_outcome(self, call_id: str, status: str, http_status: int | None) -> None:
        await self.append(run_call_outcome(call_id=call_id, status=status, http_status=http_status))

    # -- sandbox calls

    def bind(self, sandbox_id: str, trial_id: str) -> None:
        """Take ``sandbox_id`` as the trial's allocated and bound sandbox without its records
        (a test hook; the runner learns both from its create outcome and ``sandbox_bound``)."""
        self.trial_of[sandbox_id] = trial_id
        self.bound.add(sandbox_id)

    def _trial(self, call: Any) -> str:
        if call.op == "create":
            run = call.request.get("run") if isinstance(call.request, Mapping) else None
            trial_id = run.get("trial_id") if isinstance(run, Mapping) else None
            if not isinstance(trial_id, str):
                raise RecordError("invalid_record", "a runner create names its trial")
            return trial_id
        trial_id = self.trial_of.get(call.sandbox_id)
        if trial_id is None:
            raise RecordError("invalid_record", "a sandbox this runner did not create")
        if call.op != "delete" and call.sandbox_id not in self.bound:
            raise RecordError("invalid_record", "an operation on a sandbox before its binding")
        return trial_id

    async def call_accept(self, call: Any) -> CallToken:
        """The ``sandbox_call`` accept, appended before the call's first HTTP attempt."""
        op = call.op
        trial_id = self._trial(call)
        try:
            rid = request_id(
                op, call.sandbox_id, call.method, call.path, call.request, call.idempotency_key
            )
            params = call_params(op, call.request)
        except (KeyError, TypeError, ss.SessionError) as exc:
            raise RecordError(
                "invalid_record", f"{op}: no accept form ({type(exc).__name__})"
            ) from None
        body = None
        if op in UPLOAD_OPS:
            if not isinstance(call.body, (bytes, bytearray)):
                raise RecordError("invalid_record", f"{op} carries its body")
            body = digest_pair(bytes(call.body))
        call_id = self.next_call_id()
        await self.append(
            (
                "sandbox_call",
                "accept",
                {
                    "call_id": call_id,
                    "trial_id": trial_id,
                    "sandbox_id": None if op == "create" else call.sandbox_id,
                    "op": op,
                    "request_id": rid,
                    "params": params,
                    "body": body,
                },
            )
        )
        return CallToken(call_id, trial_id, rid)

    async def call_outcome(self, token: CallToken, call: Any, answer: Any) -> str | None:
        """The ``sandbox_call`` outcome for the call's final answer, appended before the loop
        gets it. Returns what the client hands the loop instead of the answer:
        ``TRANSCRIPT_UNAVAILABLE`` for a malformed envelope; ``UNUSABLE_ANSWER`` for a
        success answer that gives no outcome view (recorded ``outcome_unknown``; the client
        raises a delivered unknown and the loop never consumes it); else ``None``."""
        op = call.op
        fields = ss.classify_answer(
            op, answer.http_status, answer.body, after_unknown=bool(answer.after_unknown)
        )
        sandbox_id = None
        result_sha256 = None
        unusable = False
        if fields["status"] == "completed":
            try:
                view = consumed_view(op, call.request, call.body, answer.result, answer.streams)
                result_sha256 = ss.outcome_digest(op, view)
                if op == "create":
                    sandbox_id = view["sandbox_id"]
            except (AssertionError, KeyError, TypeError, ValueError, RecordError):
                unusable = True
        data = {
            "call_id": token.call_id,
            **fields,
            "sandbox_id": sandbox_id,
            "result_sha256": result_sha256,
        }
        if not unusable and fields["status"] == "completed":
            try:
                check("sandbox_call", "outcome", data, schema=self.record_schema)
            except RecordError:
                unusable = True
        if unusable:
            # A success the runner cannot state as an outcome view (no usable id, missing
            # fields): recorded as nothing usable received, and never handed to the loop.
            data = {
                "call_id": token.call_id,
                **ss.classify_answer(op, None, None),
                "sandbox_id": None,
                "result_sha256": None,
            }
        await self.append(("sandbox_call", "outcome", data))
        if sandbox_id is not None and not unusable:
            self.trial_of[sandbox_id] = token.trial_id
        if unusable:
            return UNUSABLE_ANSWER
        return TRANSCRIPT_UNAVAILABLE if fields["raw"] is not None else None
