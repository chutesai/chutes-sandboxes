"""Lost replies over real sockets: an encrypted call's first wire attempt goes, through the gate's
own HTTP stack (httpx's transport and httpcore, the trace extension included), to a loopback TLS
server that ends the connection in one way or another; the resend goes to the fake Chutes
(``tests.fakes.chutes_e2ee_api``) and completes. Every way the connection ends after the request
was sent is a lost reply (``gate.py`` module docstring, "Lost replies"), whatever class httpx,
httpcore, anyio or ssl raise for it; a failed TLS handshake is a connect that failed, not sent;
a call in flight when Harbor's agent timeout ends the agent phase is not sent again.

The server's certificate is made in the test (self-signed, for 127.0.0.1); nothing leaves the
host."""

from __future__ import annotations

import asyncio
import base64
import datetime
import ipaddress
import os
import socket
import ssl
import struct
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import sandbox_session as ss
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from chutes_sandboxes import batch_rules as br
from tests.fakes.runner_td import trial_result
from tests.unit.test_runner_e2ee import (
    claim_message,
    e2ee_td,
    j6,
    j13,
    make_chutes,
    of,
    outcomes,
    transport,
)
from tests.unit.test_td_main import _process_state  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
# About a large call's request size (368,919 bytes): a body that does not compress, so the
# server's alert can come while the request is still being written.
PROMPT = base64.b64encode(os.urandom(276_000)).decode()
CHUNK = b"5\r\nhello\r\n"
STREAM_HEAD = (
    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n"
)


@pytest.fixture(autouse=True)
def _fast_resends(monkeypatch):
    """The gate's resend waits are taken at once, and the run's listing rate is held apart (as in
    tests/unit/test_runner_e2ee.py)."""
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.0)
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 0.0)
    monkeypatch.setattr(attest, "LISTING_RATE", 10**6)


@pytest.fixture
def tls(tmp_path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """A server context with a self-signed certificate for 127.0.0.1, and a client context that
    trusts only it."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "cert.pem").write_bytes(cert_pem)
    (tmp_path / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    client = ssl.create_default_context(cadata=cert_pem.decode())
    return server, client


async def breaking(mode: str, server_ctx: ssl.SSLContext) -> asyncio.Server:
    """A TLS server that reads one request (its head and body; for ``alert-midbody`` only the
    first 64 KiB of the body), then ends the connection as ``mode`` says, on the raw socket under
    the TLS layer: a FIN without close_notify (``fin``, ``truncate``), a reset (``rst``), a TLS
    record that does not authenticate (``garbage-record``), a TLS alert (``alert``,
    ``alert-midbody``), plain HTTP (``plain-http``); or, after a streamed response's head and a
    chunk, a record that does not authenticate (``head-then-garbage``) or a FIN without
    close_notify (``head-then-truncate``); ``stall`` answers nothing for an hour."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = writer.transport.get_extra_info("socket")
        under = socket.socket(fileno=os.dup(raw.fileno()))
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            length = next(
                int(line.split(b":")[1])
                for line in head.split(b"\r\n")
                if line.lower().startswith(b"content-length")
            )
            await reader.readexactly(min(length, 65536) if mode == "alert-midbody" else length)
            if mode == "stall":
                await asyncio.sleep(3600)
            if mode.startswith("head-then"):
                writer.write(STREAM_HEAD + CHUNK)
                await writer.drain()
                await asyncio.sleep(0.2)
            if mode in ("garbage-record", "head-then-garbage"):
                under.send(b"\x17\x03\x03\x00\x20" + os.urandom(32))
            elif mode in ("alert", "alert-midbody"):
                under.send(b"\x15\x03\x03\x00\x02\x02\x28")  # fatal handshake_failure
            elif mode == "plain-http":
                under.send(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            elif mode == "rst":
                under.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                writer.transport.abort()
                return
            elif mode == "fin":
                under.shutdown(socket.SHUT_WR)
                await asyncio.sleep(0.5)
                writer.transport.abort()
                return
            elif mode in ("truncate", "head-then-truncate"):
                writer.transport.abort()  # the socket closes below, with no close_notify
                return
            await asyncio.sleep(1)
            writer.transport.abort()
        except Exception:  # noqa: BLE001 - the server only ends connections
            writer.transport.abort()
        finally:
            under.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx, limit=2**20)


class FirstBreaks(httpx.AsyncBaseTransport):
    """For the gate: its run's first ``breaks`` invoke requests go through httpx's own transport
    (the request as the gate made it, its trace extension included), with a client context that
    trusts the test's certificate, to the loopback server at ``port``; every other request goes
    to the fake Chutes."""

    def __init__(self, chutes: Any, port: int, client_ctx: ssl.SSLContext, breaks: int = 1):
        self.inner = transport(chutes)
        self.port, self.ctx, self.breaks = port, client_ctx, breaks
        self.real: list[httpx.AsyncHTTPTransport] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke" and self.breaks > 0:
            self.breaks -= 1
            real = httpx.AsyncHTTPTransport(
                retries=0,
                verify=self.ctx,
                trust_env=False,
                limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
            )
            self.real.append(real)
            request.url = request.url.copy_with(scheme="https", host="127.0.0.1", port=self.port)
            return await real.handle_async_request(request)
        return await self.inner.handle_async_request(request)

    async def aclose(self) -> None:
        for real in self.real:
            await real.aclose()
        self.real.clear()


def big_call(seen: list[Any]):
    """A trial runner that makes one large chat call and keeps the gate's state and the call's
    answer or refusal."""

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        try:
            answer: Any = await gate.chat([{"role": "user", "content": PROMPT}], max_tokens=64)
        except gate_module.GateRefused as exc:
            answer = exc
        seen.append((gate.state, answer, set(gate.e2ee.cooling)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    return runner


# The way each end is named: the outcome's error code (``_NoResponse.lost``).
ENDS = {
    "fin": "connection_ended_remote_protocol_error",
    "rst": "connection_ended_read_error",
    "garbage-record": "connection_ended_ssl_error",
    "alert": "connection_ended_ssl_error",
    "plain-http": "connection_ended_ssl_error",
    "alert-midbody": "connection_ended_ssl_error",
    "head-then-garbage": "reply_cut_ssl_error",
    "truncate": "connection_ended_remote_protocol_error",
    "head-then-truncate": "reply_cut_remote_protocol_error",
}


@pytest.mark.parametrize("mode", sorted(ENDS))
async def test_every_end_of_a_real_connection_is_a_lost_reply_sent_again(
    tmp_path, monkeypatch, tls, mode
) -> None:
    """The first attempt's connection ends as ``mode`` says, after the request reached the server
    (``alert-midbody``: while it was still being written): ``outcome_unknown`` with its error
    code, nothing cooled down; the call is sent again, prefers the other instance, and completes.
    A TLS alert, a record that does not authenticate and plain HTTP on the TLS connection come up
    as ``ssl.SSLError``, which httpcore and httpx pass on unwrapped; they are lost replies too,
    never a latch. J6 and J13 pass."""
    server_ctx, client_ctx = tls
    server = await breaking(mode, server_ctx)
    port = server.sockets[0].getsockname()[1]
    chutes = make_chutes(2)
    seen: list[Any] = []
    try:
        td = await e2ee_td(
            tmp_path,
            chutes,
            runner=big_call(seen),
            provider_transport=FirstBreaks(chutes, port, client_ctx),
        )
        await asyncio.wait_for(td.start(), 60)
    finally:
        server.close()
    ((state, answer, cooling),) = seen
    assert isinstance(answer, dict) and answer["object"] == "chat.completion", answer
    assert not state.latched and cooling == set()
    first, second = of(td, "chat")
    lost = outcomes(td)[first["call_id"]]
    assert (lost["status"], lost["error_code"]) == ("outcome_unknown", ENDS[mode])
    assert lost["e2ee"] == gate_module.E2EE_UNOPENED
    if mode.startswith("head-then"):
        assert lost["http_status"] == 200 and lost["response_bytes"] == len(b"hello")
    assert first["request_bytes"] > 368_000
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    assert (second["logical_call_id"], second["wire_attempt"]) == (first["logical_call_id"], 2)
    assert second["e2ee"]["instance_id"] != first["e2ee"]["instance_id"]
    assert j6(td, first["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def no_tls(chunk: bytes) -> asyncio.Server:
    """A plain TCP server that answers a TLS ClientHello with ``chunk`` and closes: the client's
    handshake fails."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1)
        writer.write(chunk)
        await writer.drain()
        writer.transport.abort()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


@pytest.mark.parametrize(
    "chunk",
    [b"\x15\x03\x03\x00\x02\x02\x28", b"HTTP/1.1 400 Bad Request\r\n\r\n"],
    ids=["alert", "plain-http"],
)
async def test_a_failed_tls_handshake_is_a_connect_that_failed_then_sent_again(
    tmp_path, monkeypatch, tls, chunk
) -> None:
    """The TLS handshake fails (an alert, or plain HTTP, in place of the server's hello):
    httpcore maps the handshake's ``ssl.SSLError`` to ``ConnectError`` (shown on the socket
    first), so the request was never sent: ``outcome_unknown`` ``request_not_sent``, then the
    resend completes."""
    _server_ctx, client_ctx = tls
    server = await no_tls(chunk)
    port = server.sockets[0].getsockname()[1]
    try:
        async with httpx.AsyncClient(verify=client_ctx, trust_env=False) as client:
            with pytest.raises(httpx.ConnectError) as raised:
                await client.post(f"https://127.0.0.1:{port}/", content=b"x")
        cause = raised.value.__cause__ or raised.value.__context__
        while cause is not None and not isinstance(cause, ssl.SSLError):
            cause = cause.__cause__ or cause.__context__
        assert isinstance(cause, ssl.SSLError)
        chutes = make_chutes(2)
        seen: list[Any] = []
        td = await e2ee_td(
            tmp_path,
            chutes,
            runner=big_call(seen),
            provider_transport=FirstBreaks(chutes, port, client_ctx),
        )
        await asyncio.wait_for(td.start(), 60)
    finally:
        server.close()
    ((state, answer, _cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    first, second = of(td, "chat")
    assert outcomes(td)[first["call_id"]]["error_code"] == "request_not_sent"
    assert outcomes(td)[second["call_id"]]["status"] == "completed"


async def test_a_call_in_flight_at_the_agent_timeout_is_not_sent_again(
    tmp_path, monkeypatch, tls
) -> None:
    """Harbor's agent timeout ends the agent phase while a call's request sits at a server that
    has not answered: the read is cut by the trial's end, not lost. The attempt is
    ``outcome_unknown`` (the gate's own form), nothing is sent again, and the trial latches with
    no cause named; with the egress advance after the agent phase, the shared rule 3a and the
    batch rules both give ``agent_timeout`` (the verifier's reward decides the trial)."""
    server_ctx, client_ctx = tls
    server = await breaking("stall", server_ctx)
    port = server.sockets[0].getsockname()[1]
    chutes = make_chutes(2)
    relay = FirstBreaks(chutes, port, client_ctx)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "one"}]))
        for _ in range(500):
            if relay.real and gate.state.open_calls:
                break
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.3)  # the request is at the server
        gate.end_agent_phase()
        with pytest.raises(gate_module.GateRefused):
            await call
        seen.append(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    try:
        td = await e2ee_td(tmp_path, chutes, runner=runner, provider_transport=relay)
        await asyncio.wait_for(td.start(), 60)
    finally:
        server.close()
    (state,) = seen
    assert state.latch_cause == "the trial ended before the call's outcome"
    assert claim_message(state) == "the model gate latched"
    (chat,) = of(td, "chat")  # never sent again
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("outcome_unknown", "model_provider_error")
    agent, runner_sid = (
        "5d0e1c2b-3a49-4f58-8d6e-7f8091a2b3c4",
        "6e1f2d3c-4b5a-4069-9e7f-8091a2b3c4d5",
    )
    records = [dict(r) for r in td.records]
    (settled,) = [
        r
        for r in records
        if (r["op"], r["stage"]) == ("model_call", "outcome")
        and r["data"]["call_id"] == chat["call_id"]
    ]
    advance = {
        "observer": "runner",
        "op": "sandbox_call",
        "stage": "accept",
        "seq": settled["seq"] - 0.5,  # after the call's accept, before its outcome
        "data": {
            "trial_id": chat["trial_id"],
            "op": "egress_advance",
            "sandbox_id": agent,
            "params": {"from": "agent", "to": "grading"},
        },
    }
    cut_at = sorted([*records, advance], key=lambda r: r["seq"])
    detail = ss.agent_timeout_cut(cut_at, chat["trial_id"], agent, runner_sid)
    assert detail is not None and detail["code"] == "agent_timeout"
    assert br.agent_timeout_cut(cut_at, chat["trial_id"], agent) is not None


class Relayed(FirstBreaks):
    """``FirstBreaks``, but the first invoke request's answer is the fake Chutes' own stream,
    read whole and handed to the loopback server (``payload``) to send over real TLS."""

    def __init__(self, chutes: Any, port: int, client_ctx: ssl.SSLContext, payload: dict):
        super().__init__(chutes, port, client_ctx)
        self.payload = payload

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke" and self.breaks > 0:
            answer = await self.inner.handle_async_request(request)
            self.payload["data"] = b"".join([chunk async for chunk in answer.stream])
        return await super().handle_async_request(request)


async def done_then_alert(server_ctx: ssl.SSLContext, payload: dict) -> asyncio.Server:
    """A TLS server that answers one request with ``payload["data"]`` as a streamed answer's one
    chunk (its sealed ``[DONE]`` included), then, before the chunked body's end, a TLS alert."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = writer.transport.get_extra_info("socket")
        under = socket.socket(fileno=os.dup(raw.fileno()))
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            length = next(
                int(line.split(b":")[1])
                for line in head.split(b"\r\n")
                if line.lower().startswith(b"content-length")
            )
            await reader.readexactly(length)
            data = payload["data"]
            writer.write(STREAM_HEAD + f"{len(data):x}\r\n".encode() + data + b"\r\n")
            await writer.drain()
            await asyncio.sleep(0.2)
            under.send(b"\x15\x03\x03\x00\x02\x02\x28")
            await asyncio.sleep(1)
            writer.transport.abort()
        except Exception:  # noqa: BLE001 - the server only ends connections
            writer.transport.abort()
        finally:
            under.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx, limit=2**20)


async def test_a_tls_alert_after_the_sealed_end_settles_the_answer_once(
    tmp_path, monkeypatch, tls
) -> None:
    """The whole streamed answer, its sealed ``[DONE]`` included, comes over real TLS, then a TLS
    alert (an ``ssl.SSLError``) cuts the connection before its close: the answer is decided and
    settles complete, one wire attempt; nothing is bought again."""
    server_ctx, client_ctx = tls
    payload: dict = {}
    server = await done_then_alert(server_ctx, payload)
    port = server.sockets[0].getsockname()[1]
    chutes = make_chutes(2)
    seen: list[Any] = []
    try:
        td = await e2ee_td(
            tmp_path,
            chutes,
            runner=big_call(seen),
            provider_transport=Relayed(chutes, port, client_ctx, payload),
        )
        await asyncio.wait_for(td.start(), 60)
    finally:
        server.close()
    ((state, answer, _cooling),) = seen
    assert isinstance(answer, dict) and answer["object"] == "chat.completion", answer
    assert not state.latched
    (chat,) = of(td, "chat")
    assert outcomes(td)[chat["call_id"]]["status"] == "completed"
    assert j6(td, chat["trial_id"]) == ("pass", None)
