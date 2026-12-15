"""The model relay's listener bounds: a connection is counted from its accept, its TLS handshake
included, and must be tied to a trial by a request carrying that trial's token within 30 s of the
accept, its bodies until then at most 1 MiB; any request carrying a trial's token ties its
connection to that trial when its head is read, before its body, so the trial's
``TRIAL_CONNECTIONS`` cap applies; a tied connection keeps keep-alive with an idle wait of at least
the gate's 540 s call deadline; run-wide, past ``UNADMITTED_CONNECTIONS`` unadmitted connections a
token-free request is answered 503, and past ``UNADMITTED_CEILING`` a new connection is closed at
its accept. Over loopback, without TLS except where the handshake is the subject, with the bounds
scaled down where a test waits."""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import Any

import pytest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import relay as rl

from tests.unit.test_relay import MODEL, TOKEN, FakeGate

pytestmark = pytest.mark.anyio
BODY = json.dumps({"messages": [{"role": "user", "content": "x"}]}).encode()


def test_the_bounds_are_note_10s() -> None:
    assert rl.UNADMITTED_READ_SECONDS == 30.0
    assert rl.UNADMITTED_BODY_BYTES == 1024 * 1024
    assert rl.ADMITTED_IDLE_SECONDS >= gate_module.CALL_DEADLINE
    assert rl.TRIAL_CONNECTIONS == 32
    # The bodies held at once are 1 MiB per unadmitted connection, 128 MiB over the ceiling, and 16
    # MiB per tied connection, 512 MiB per trial.
    assert (rl.UNADMITTED_CONNECTIONS, rl.UNADMITTED_CEILING) == (64, 128)
    # One source (an agent TD's address) holds at most 16 untied.
    assert rl.UNADMITTED_PER_SOURCE == 16 < rl.UNADMITTED_CEILING
    assert rl.UNADMITTED_CEILING * rl.UNADMITTED_BODY_BYTES == 128 * 1024 * 1024
    assert rl.TRIAL_CONNECTIONS * rl.MAX_BODY_BYTES == 512 * 1024 * 1024
    relay = rl.Relay(model=MODEL)
    assert (relay.unadmitted_read_seconds, relay.admitted_idle_seconds) == (
        rl.UNADMITTED_READ_SECONDS,
        rl.ADMITTED_IDLE_SECONDS,
    )
    assert relay.trial_connections == rl.TRIAL_CONNECTIONS
    assert relay.unadmitted_connection_cap == rl.UNADMITTED_CONNECTIONS
    assert relay.unadmitted_ceiling == rl.UNADMITTED_CEILING
    assert relay.unadmitted_per_source == rl.UNADMITTED_PER_SOURCE


class Listener:
    """The relay's listener on loopback and the test's connections to it, every one closed at
    the end (so a failing test never waits on a server-side idle bound)."""

    def __init__(self, server: Any) -> None:
        self.server = server
        self.port = server.sockets[0].getsockname()[1]
        self.writers: list[asyncio.StreamWriter] = []

    async def connect(
        self, source: str | None = None
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """A connection to the listener, from ``source`` (a loopback address) when given."""
        local = (source, 0) if source is not None else None
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port, local_addr=local)
        self.writers.append(writer)
        return reader, writer

    async def stop(self) -> None:
        for writer in self.writers:
            writer.close()
        self.server.close()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self.server.wait_closed(), 5)


async def _listen(relay: rl.Relay) -> Listener:
    return Listener(await rl.start(relay, "127.0.0.1", 0, ssl_context=None))


def _request(body: bytes = BODY, *, token: str | None = TOKEN, length: int | None = None) -> bytes:
    head = [
        "POST /v1/messages HTTP/1.1",
        "host: model-relay.sandbox.chutes.internal",
        "content-type: application/json",
        f"content-length: {len(body) if length is None else length}",
    ]
    if token is not None:
        head.append(f"x-api-key: {token}")
    return ("\r\n".join(head) + "\r\n\r\n").encode() + body


def _hello(token: str | None = None) -> bytes:
    head = ["HEAD /api/hello HTTP/1.1", "host: model-relay.sandbox.chutes.internal"]
    if token is not None:
        head.append(f"x-api-key: {token}")
    return ("\r\n".join(head) + "\r\n\r\n").encode()


async def _response(reader: asyncio.StreamReader) -> tuple[int, dict[str, str], bytes]:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    lines = head.decode().split("\r\n")
    status = int(lines[0].split(" ")[1])
    headers = {}
    for line in lines[1:]:
        if line:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
    body = await reader.readexactly(int(headers.get("content-length", "0")))
    return status, headers, body


async def _closed(reader: asyncio.StreamReader, within: float = 5.0) -> bool:
    """Whether the server closes the connection within ``within`` seconds: EOF, or a reset (a
    server that closes with the client's data unread makes the kernel send RST)."""
    try:
        data = await asyncio.wait_for(reader.read(), within)
    except TimeoutError:
        return False
    except ConnectionResetError:
        return True
    return data == b""


async def test_an_unadmitted_body_over_1_mib_is_413_unread_and_unrecorded() -> None:
    relay = rl.Relay(model=MODEL)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    big = b"{" + b" " * (rl.UNADMITTED_BODY_BYTES + 10) + b"}"
    try:
        reader, writer = await listener.connect()
        # The head alone: the refusal comes before any of the body is read.
        writer.write(_request(b"", token="wrong", length=len(big)))
        await writer.drain()
        status, _, body = await _response(reader)
        assert status == 413 and b"over 1 MiB before a trial's relay token admits it" in body
        assert await _closed(reader)
        writer.close()
        # The same body with the trial's token is read and answered (16 MiB holds there).
        reader, writer = await listener.connect()
        writer.write(_request(big))
        await writer.drain()
        status, _, _ = await _response(reader)
        assert status == 400  # read whole, then refused as no JSON object with messages
        writer.close()
    finally:
        await listener.stop()
    accepts = relay.log.accepts()
    assert [a["trial_id"] for a in accepts] == ["trial-1"]  # the 413 was never recorded
    assert accepts[0]["relay_request_bytes"] == len(big)


async def test_an_unadmitted_head_or_body_is_read_within_its_bound() -> None:
    relay = rl.Relay(model=MODEL, unadmitted_read_seconds=0.2)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    try:
        # A head that never ends.
        reader, writer = await listener.connect()
        writer.write(b"POST /v1/messages HTTP/1.1\r\nhost: x\r\n")
        await writer.drain()
        assert await _closed(reader, within=2.0)
        writer.close()
        # A head without a token whose body never comes.
        reader, writer = await listener.connect()
        writer.write(_request(b"", token=None, length=100))
        await writer.drain()
        assert await _closed(reader, within=2.0)
        writer.close()
        # The trial's token: its body is read within the admitted bound, so it is not cut yet.
        reader, writer = await listener.connect()
        writer.write(_request(b"", length=len(BODY)))
        await writer.drain()
        assert not await _closed(reader, within=0.6)
        writer.write(BODY)
        await writer.drain()
        status, _, _ = await _response(reader)
        assert status == 200
        writer.close()
    finally:
        await listener.stop()
    assert [a["trial_id"] for a in relay.log.accepts()] == ["trial-1"]


async def test_an_admitted_connection_keeps_alive_until_its_idle_bound() -> None:
    relay = rl.Relay(model=MODEL, unadmitted_read_seconds=0.2, admitted_idle_seconds=1.0)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    try:
        reader, writer = await listener.connect()
        writer.write(_request())
        await writer.drain()
        assert (await _response(reader))[0] == 200
        # Past the unadmitted bound, the admitted connection still serves its next request.
        assert not await _closed(reader, within=0.5)
        writer.write(_request())
        await writer.drain()
        status, headers, _ = await _response(reader)
        assert status == 200 and headers.get("connection") != "close"
        # Idle past its own bound, it closes.
        assert await _closed(reader, within=3.0)
        writer.close()
        # A connection that carried only unadmitted requests closes at the unadmitted bound.
        reader, writer = await listener.connect()
        writer.write(_request(token="wrong"))
        await writer.drain()
        assert (await _response(reader))[0] == 401
        assert await _closed(reader, within=0.8)
        writer.close()
    finally:
        await listener.stop()


async def test_a_trial_holds_at_most_its_connection_cap_and_ended_ones_give_it_back() -> None:
    relay = rl.Relay(model=MODEL, trial_connections=2)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    try:
        held = []
        for _ in range(2):
            reader, writer = await listener.connect()
            writer.write(_request())
            await writer.drain()
            assert (await _response(reader))[0] == 200
            held.append((reader, writer))
        reader, writer = await listener.connect()
        writer.write(_request())
        await writer.drain()
        status, headers, body = await _response(reader)
        assert status == 429 and headers["connection"] == "close"
        assert json.loads(body)["error"]["type"] == "rate_limit_error"
        assert await _closed(reader)
        writer.close()
        # One of the held connections ends: a new one is served.
        held[0][1].close()
        await asyncio.sleep(0.2)
        reader, writer = await listener.connect()
        writer.write(_request())
        await writer.drain()
        assert (await _response(reader))[0] == 200
        writer.close()
        held[1][1].close()
    finally:
        await listener.stop()
    accepts = relay.log.accepts("trial-1")
    outcomes = [r["data"] for r in relay.log.records if r["stage"] == "outcome"]
    # Every request on a model path is one relay_call pair, the refused one included.
    assert len(accepts) == len(outcomes) == 4
    assert [o["http_status"] for o in outcomes] == [200, 200, 429, 200]
    assert outcomes[2]["status"] == "refused"
    trial = next(iter(relay._trials.values()))
    assert trial.connections == 0 and trial.requests == 4


async def test_a_connection_serves_one_trial() -> None:
    relay = rl.Relay(model=MODEL)
    other = rl.mint_token()
    relay.open_trial("trial-1", TOKEN, FakeGate())
    relay.open_trial("trial-2", other, FakeGate())
    listener = await _listen(relay)
    try:
        reader, writer = await listener.connect()
        writer.write(_request())
        await writer.drain()
        assert (await _response(reader))[0] == 200
        writer.write(_request(token=other))
        await writer.drain()
        status, headers, body = await _response(reader)
        assert status == 403 and headers["connection"] == "close"
        assert b"this connection serves another trial" in body
        assert await _closed(reader)
        writer.close()
    finally:
        await listener.stop()
    assert [a["trial_id"] for a in relay.log.accepts()] == ["trial-1", "trial-2"]


async def test_past_the_cap_only_a_token_free_request_meets_the_503() -> None:
    """A connection counts from its accept; past the ceiling a new one is closed at once, before
    anything is read; past the cap a request carrying no trial's token is answered 503 (nothing
    recorded), while one carrying a trial's token is tied to its trial and served, past the cap or
    not; a tied or ended connection gives its place back."""
    relay = rl.Relay(model=MODEL, unadmitted_connections=2, unadmitted_ceiling=4)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    try:
        c1, c2, c3, c4 = [await listener.connect() for _ in range(4)]
        await asyncio.sleep(0.2)
        assert relay.unadmitted_connections == 4
        # Past the ceiling: closed at its accept, before anything is read.
        reader, writer = await listener.connect()
        assert await _closed(reader, within=2.0)
        assert relay.unadmitted_connections == 4
        # Past the cap: a token-free request is answered 503 and its connection closed.
        c4[1].write(_hello())
        await c4[1].drain()
        status, headers, body = await _response(c4[0])
        assert status == 503 and headers["connection"] == "close"
        assert json.loads(body)["error"]["type"] == "overloaded_error"
        assert await _closed(c4[0])
        await asyncio.sleep(0.1)
        assert relay.unadmitted_connections == 3
        # Still past the cap (3 > 2): the trial's token ties its connection and is served.
        c3[1].write(_request())
        await c3[1].drain()
        assert (await _response(c3[0]))[0] == 200
        assert relay.unadmitted_connections == 2
        # At the cap (two untied, this one included), a token-free request is served.
        c2[1].write(_hello())
        await c2[1].drain()
        assert (await _response(c2[0]))[0] == 200
        assert relay.unadmitted_connections == 2
        c1[1].close()
        await asyncio.sleep(0.2)
        assert relay.unadmitted_connections == 1
    finally:
        await listener.stop()
    await asyncio.sleep(0.2)
    assert relay.unadmitted_connections == 0
    assert [a["trial_id"] for a in relay.log.accepts()] == ["trial-1"]


async def test_one_source_holds_at_most_its_untied_connections() -> None:
    """Past ``UNADMITTED_PER_SOURCE`` untied connections from one address
    (an agent TD's), a new connection from it is closed at its accept, before anything is read,
    while another address still connects under the run's ceiling; a tie, or an end, gives the
    source its place back."""
    relay = rl.Relay(model=MODEL, unadmitted_per_source=2, unadmitted_ceiling=10)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    try:
        first, second = [await listener.connect("127.0.0.2") for _ in range(2)]
        await asyncio.sleep(0.2)
        assert relay.unadmitted_by_source == {"127.0.0.2": 2}
        reader, writer = await listener.connect("127.0.0.2")
        assert await _closed(reader, within=2.0)
        # Another source is not held back by this one.
        other = await listener.connect("127.0.0.3")
        other[1].write(_hello())
        await other[1].drain()
        assert (await _response(other[0]))[0] == 200
        assert relay.unadmitted_by_source == {"127.0.0.2": 2, "127.0.0.3": 1}
        # The trial's token ties the first: its source has a place again.
        first[1].write(_request())
        await first[1].drain()
        assert (await _response(first[0]))[0] == 200
        assert relay.unadmitted_by_source["127.0.0.2"] == 1
        reader, writer = await listener.connect("127.0.0.2")
        writer.write(_hello())
        await writer.drain()
        assert (await _response(reader))[0] == 200
        # An ended connection gives its place back too.
        second[1].close()
        await asyncio.sleep(0.2)
        assert relay.unadmitted_by_source["127.0.0.2"] == 1
    finally:
        await listener.stop()
    await asyncio.sleep(0.2)
    assert relay.unadmitted_by_source == {} and relay.unadmitted_connections == 0


async def test_hellos_carrying_a_token_tie_their_connection_and_hold_no_other_trial_back() -> None:
    """Connections sending ``HEAD /api/hello`` with trial A's token every 0.2 s: the first hello
    ties each to trial A (A's own cap counts them), so they do not fill the run-wide cap and trial
    B's new connection is served; and a token-free hello every 0.1 s keeps no connection past 0.3 s
    from its accept."""
    relay = rl.Relay(model=MODEL, unadmitted_connections=2, unadmitted_read_seconds=0.3)
    other = rl.mint_token()
    relay.open_trial("trial-a", TOKEN, FakeGate())
    relay.open_trial("trial-b", other, FakeGate())
    listener = await _listen(relay)
    try:
        held = [await listener.connect() for _ in range(2)]
        for _ in range(10):  # 2 s of hellos carrying trial A's token
            for reader, writer in held:
                writer.write(_hello(TOKEN))
                await writer.drain()
                assert (await _response(reader))[0] == 200
            await asyncio.sleep(0.2)
        trial_a = next(t for t in relay._trials.values() if t.trial_id == "trial-a")
        assert relay.unadmitted_connections == 0 and trial_a.connections == 2
        reader, writer = await listener.connect()
        writer.write(_request(token=other))
        await writer.drain()
        assert (await _response(reader))[0] == 200
        # A token-free keep-alive is closed 0.3 s after its accept, however often it asks.
        reader, writer = await listener.connect()
        opened = asyncio.get_running_loop().time()
        with contextlib.suppress(ConnectionError, asyncio.IncompleteReadError, TimeoutError):
            while True:
                writer.write(_hello())
                await writer.drain()
                assert (await _response(reader))[0] == 200
                await asyncio.sleep(0.1)
        assert asyncio.get_running_loop().time() - opened < 1.5
        assert await _closed(reader)
    finally:
        await listener.stop()
    assert [a["trial_id"] for a in relay.log.accepts()] == ["trial-b"]


async def test_an_untied_connection_closes_at_its_deadline_counted_from_the_accept() -> None:
    """The unadmitted bound runs from the accept, not from each read: a
    token-free hello answered 0.8 s after the accept leaves the connection 0.2 s, and it is
    closed then, not a full bound (1 s) after the hello."""
    relay = rl.Relay(model=MODEL, unadmitted_read_seconds=1.0)
    listener = await _listen(relay)
    try:
        reader, writer = await listener.connect()
        await asyncio.sleep(0.8)
        writer.write(_hello())
        await writer.drain()
        assert (await _response(reader))[0] == 200
        answered = asyncio.get_running_loop().time()
        assert await _closed(reader, within=2.0)
        assert asyncio.get_running_loop().time() - answered < 0.7
    finally:
        await listener.stop()


async def test_a_token_refused_by_its_trials_cap_is_429_past_the_run_wide_cap_too() -> None:
    """Only a request carrying no trial's token meets the 503. A model call
    carrying the token of a trial at its own cap, on an untied connection while the run is past
    its unadmitted cap, is the trial's 429, recorded as a refused call."""
    relay = rl.Relay(model=MODEL, trial_connections=1, unadmitted_connections=1)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    try:
        tied = await listener.connect()
        tied[1].write(_request())
        await tied[1].drain()
        assert (await _response(tied[0]))[0] == 200
        idle = await listener.connect()  # untied, holding the run at its cap
        reader, writer = await listener.connect()
        await asyncio.sleep(0.2)
        assert relay.unadmitted_connections == 2 and idle is not None
        writer.write(_request())
        await writer.drain()
        status, headers, _ = await _response(reader)
        assert status == 429 and headers["connection"] == "close"
    finally:
        await listener.stop()
    outcomes = [r["data"] for r in relay.log.records if r["stage"] == "outcome"]
    assert [o["http_status"] for o in outcomes] == [200, 429]


async def test_a_hello_carrying_a_token_counts_against_its_trials_cap() -> None:
    """A ``HEAD /api/hello`` carrying a trial's token ties its connection, so a
    second one past a cap of 1 is answered 429 and closed (a hello is no model call: nothing is
    recorded)."""
    relay = rl.Relay(model=MODEL, trial_connections=1)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    try:
        reader, writer = await listener.connect()
        writer.write(_hello(TOKEN))
        await writer.drain()
        assert (await _response(reader))[0] == 200
        reader, writer = await listener.connect()
        writer.write(_hello(TOKEN))
        await writer.drain()
        status, headers, body = await _response(reader)
        assert status == 429 and headers["connection"] == "close"
        assert await _closed(reader)
    finally:
        await listener.stop()
    assert relay.log.records == []


async def test_the_trials_cap_is_checked_before_a_body_is_read() -> None:
    """A request carrying the token of a trial at its connection cap has its
    body read only under the 1 MiB bound: a 4 MiB body is 413 on its head alone, closed and not
    recorded; within 1 MiB it is read and recorded as a refused call (429)."""
    relay = rl.Relay(model=MODEL, trial_connections=1)
    relay.open_trial("trial-1", TOKEN, FakeGate())
    listener = await _listen(relay)
    try:
        reader, writer = await listener.connect()
        writer.write(_request())
        await writer.drain()
        assert (await _response(reader))[0] == 200
        reader, writer = await listener.connect()
        writer.write(_request(b"", length=4 * 1024 * 1024))  # the head alone
        await writer.drain()
        status, _, body = await _response(reader)
        assert status == 413 and b"over 1 MiB" in body
        assert await _closed(reader)
        reader, writer = await listener.connect()
        writer.write(_request())
        await writer.drain()
        assert (await _response(reader))[0] == 429
    finally:
        await listener.stop()
    outcomes = [r["data"] for r in relay.log.records if r["stage"] == "outcome"]
    assert [o["http_status"] for o in outcomes] == [200, 429]
    assert len(relay.log.accepts("trial-1")) == 2


def _tls_context(tmp_path) -> tuple[Any, bytes]:
    """A server context with a self-signed P-256 certificate for the relay name, and its PEM."""
    import datetime as dt
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "relay-test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("model-relay.sandbox.chutes.internal")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    path = tmp_path / "relay.pem"
    path.write_bytes(
        pem
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    return context, pem


async def test_tls_handshakes_count_from_the_accept(tmp_path) -> None:
    """A connection still in its TLS handshake counts against the unadmitted
    bounds from its accept: two connections that never send a ClientHello hold a ceiling of 2, so a
    third is closed at once; both are closed at the unadmitted bound (0.5 s from their accept), and
    then a TLS client carrying the trial's token is served."""
    import ssl

    context, pem = _tls_context(tmp_path)
    relay = rl.Relay(
        model=MODEL, unadmitted_connections=1, unadmitted_ceiling=2, unadmitted_read_seconds=0.5
    )
    relay.open_trial("trial-1", TOKEN, FakeGate())
    server = await rl.start(relay, "127.0.0.1", 0, ssl_context=context)
    listener = Listener(server)
    try:
        silent = [await listener.connect() for _ in range(2)]
        await asyncio.sleep(0.2)
        assert relay.unadmitted_connections == 2
        reader, writer = await listener.connect()
        assert await _closed(reader, within=1.0)
        for reader, _ in silent:
            assert await _closed(reader, within=2.0)
        await asyncio.sleep(0.1)
        assert relay.unadmitted_connections == 0
        client = ssl.create_default_context(cadata=pem.decode("ascii"))
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            listener.port,
            ssl=client,
            server_hostname="model-relay.sandbox.chutes.internal",
        )
        listener.writers.append(writer)
        writer.write(_request())
        await writer.drain()
        assert (await _response(reader))[0] == 200
    finally:
        await listener.stop()
    assert [a["trial_id"] for a in relay.log.accepts()] == ["trial-1"]
