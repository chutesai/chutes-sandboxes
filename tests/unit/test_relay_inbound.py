"""The inbound model relay, from the runner's side: the relay of a variant run serves on the one
listening socket the runner TD's sandboxd made in the TD's network namespace and passed with the
variant handover (``SCM_RIGHTS``, one descriptor on the reply's first byte; sek8s
``runner_link.send_with_rights``). The runner's own network namespace holds only ``lo``.

The sandboxd side here is a fake on a real unix socket (the shared intake of
``test_runner_records.FakeSandboxd``, the descriptor as sek8s passes it) and the runner side is the
real ``records.RunnerSocket`` (``connect``, ``handover``, ``take_relay_listener``) and
``variant.start_relay``. Connections come from distinct loopback sources, so the relay's peers are
real addresses end to end and its per-source bound counts each one. No socket leaves loopback;
every value is a dummy."""

from __future__ import annotations

import array
import asyncio
import os
import socket
import ssl
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes_runner import agents, variant
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss

from tests.fakes import relay_root as rr
from tests.fakes import runner_td as fakes
from tests.unit.test_runner_records import HANDOVER, FakeSandboxd

pytestmark = pytest.mark.anyio
RUNNER_ADDRESS = "10.128.0.7"


class PassingSandboxd:
    """sandboxd's SL-19 side on a unix socket, in a thread: each line through the shared intake;
    the handover answered with ``handover`` and, when given, ``fds`` passed as ``SCM_RIGHTS`` on
    the reply's first byte (as sek8s passes the relay listener)."""

    def __init__(
        self, handover: dict[str, Any], fds: tuple[int, ...] = (), *, delay: float = 0.0
    ) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="sl19-", dir=os.environ.get("TMPDIR")))
        self.path = self.directory / "sandboxd.sock"
        self.fake = FakeSandboxd()
        self.handover = handover
        self.fds = fds
        self.delay = delay  # before the handover's reply
        self.handovers = 0
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        self.server.listen(1)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        conn, _ = self.server.accept()
        with conn:
            buffer = b""
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    reply = self.fake.handle(line)
                    if "credential" in reply:
                        self.handovers += 1
                        time.sleep(self.delay)
                        data = ss.canonical(self.handover) + b"\n"
                        if self.fds:
                            rights = array.array("i", self.fds).tobytes()
                            conn.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
                            continue
                        conn.sendall(data)
                    else:
                        conn.sendall(ss.canonical(reply) + b"\n")

    def close(self) -> None:
        self.server.close()
        self.thread.join(timeout=10)


def _variant_handover(material: dict[str, Any]) -> dict[str, Any]:
    return {
        **HANDOVER,
        "session": {"schema": ss.SESSION_SCHEMA_V5, "role": "runner"},
        "relay": material,
    }


def _material() -> tuple[rr.RelayRoot, dict[str, Any]]:
    root = rr.RelayRoot()
    leaf_key, leaf = root.leaf()
    return root, {
        "address": RUNNER_ADDRESS,
        "chain_pem": rr.pem(leaf) + rr.pem(root.cert),
        "key_pem": rr.key_pem(leaf_key),
    }


# --- the SL-19 client ---------------------------------------------------------------------------


async def test_the_runner_takes_the_listener_the_variant_handover_passes() -> None:
    _root, material = _material()
    listener = socket.create_server(("127.0.0.1", 0))
    handover = _variant_handover(material)
    sandboxd = PassingSandboxd(handover, (listener.fileno(),))
    sock = await rec.RunnerSocket.connect(str(sandboxd.path))
    try:
        assert await sock.handover() == handover
        passed = sock.take_relay_listener()
        assert passed is not None and sock.take_relay_listener() is None  # once
        assert passed.getsockname() == listener.getsockname()
        assert passed.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
        assert not passed.get_inheritable()  # close-on-exec: no child of the runner gets it
        # The stream reader takes over after the handover: the next line is answered there.
        with pytest.raises(rec.RecordError) as refused:
            await sock.append("no_such_kind", "event", {})
        assert refused.value.code == "invalid_record"
        passed.close()
    finally:
        await sock.aclose()
        sandboxd.close()
        listener.close()


async def test_a_standard_handover_passes_nothing_and_reads_as_before() -> None:
    """A non-variant handover: the same document as the stream reader reads it, no listener."""
    sandboxd = PassingSandboxd(dict(HANDOVER))
    sock = await rec.RunnerSocket.connect(str(sandboxd.path))
    try:
        assert await sock.handover() == HANDOVER
        assert sock.take_relay_listener() is None
    finally:
        await sock.aclose()
        sandboxd.close()
    # The reader-and-writer form (no descriptor to receive) reads the same document.
    ours, theirs = socket.socketpair()
    reader, writer = await asyncio.open_connection(sock=ours, limit=rec.MAX_REPLY_BYTES)
    theirs.sendall(ss.canonical(HANDOVER) + b"\n")
    plain = rec.RunnerSocket(reader, writer)
    try:
        assert await plain.handover() == HANDOVER and plain.take_relay_listener() is None
    finally:
        await plain.aclose()
        theirs.close()


@pytest.mark.parametrize("case", ["a standard handover", "two descriptors", "not a socket"])
async def test_a_descriptor_sl19_does_not_name_is_refused_and_closed(case) -> None:
    _root, material = _material()
    left, right = socket.socketpair()
    read_end, write_end = os.pipe()
    handover, fds = {
        "a standard handover": (dict(HANDOVER), (right.fileno(),)),
        "two descriptors": (_variant_handover(material), (right.fileno(), right.fileno())),
        "not a socket": (_variant_handover(material), (write_end,)),
    }[case]
    sandboxd = PassingSandboxd(handover, fds)
    sock = await rec.RunnerSocket.connect(str(sandboxd.path))
    try:
        with pytest.raises(rec.RecordError) as refused:
            await sock.handover()
        assert refused.value.code == "protocol"
        assert sock.take_relay_listener() is None
    finally:
        await sock.aclose()
        sandboxd.close()
    # The runner closed what it received: with the test's own copies closed, the peers see EOF.
    right.close()
    os.close(write_end)
    left.settimeout(5)
    assert left.recv(1) == b""
    assert os.read(read_end, 1) == b""
    left.close()
    os.close(read_end)


# --- the relay on the passed listener -----------------------------------------------------------


async def _open_from(source: str, address: tuple[str, int]) -> tuple[Any, Any]:
    return await asyncio.open_connection(*address, local_addr=(source, 0))


async def _until(predicate, seconds: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    end = loop.time() + seconds
    while not predicate():
        assert loop.time() < end, "the condition never held"
        await asyncio.sleep(0.01)


async def test_peers_are_the_agent_tds_own_addresses_and_the_per_source_bound_bites_per_source():
    """End to end over a real unix socket and ``SCM_RIGHTS``: the relay started on the passed
    listener serves TLS with the handover's leaf, sees each connection's own source address
    (never a forwarder's 127.0.0.1) and closes at once a 17th unadmitted connection from one
    source (``UNADMITTED_PER_SOURCE``, 16) while another source is still admitted."""
    root, material = _material()
    listener = socket.create_server(("127.0.0.1", 0))
    bound = listener.getsockname()
    handover = _variant_handover(material)
    sandboxd = PassingSandboxd(handover, (listener.fileno(),))
    sock = await rec.RunnerSocket.connect(str(sandboxd.path))
    held: list[Any] = []
    try:
        document = await sock.handover()
        listener.close()  # only the runner's copy serves from here
        passed = sock.take_relay_listener()
        recorder = fakes.rec.Recorder(
            fakes.SyntheticSandboxd(
                {"session": {"schema": ss.SESSION_SCHEMA_V5, "role": "runner"}}
            ),
            record_schema=ss.RECORD_SCHEMA_V5,
        )
        started = await variant.start_relay(
            spec={"agent": "claude-code"},
            session=root.session(issuer_spki_sha256="ab" * 32),
            material=variant.relay_material(document),
            recorder=recorder,
            store=fakes.MemoryStore(),
            model="m/x",
            sock=passed,
            bound=bound,  # a test host has no VPC address: the loopback listener stands in
        )
        relay = started.relay
        assert [s.getsockname() for s in started.server.sockets] == [bound]
        # TLS with the handover's leaf, a client trusting only the relay root.
        client = ssl.create_default_context(cadata=rr.pem(root.cert))
        reader, writer = await asyncio.open_connection(
            *bound, ssl=client, server_hostname=agents.RELAY_NAME, local_addr=("127.0.0.5", 0)
        )
        writer.write(b"HEAD /api/hello HTTP/1.1\r\nhost: relay\r\nconnection: close\r\n\r\n")
        await writer.drain()
        assert (await reader.readline()).startswith(b"HTTP/1.1 200")
        writer.close()
        await _until(lambda: "127.0.0.5" not in relay.unadmitted_by_source)
        # Sixteen unadmitted connections from one source are held, each counted by its address.
        for _ in range(rl.UNADMITTED_PER_SOURCE):
            held.append(await _open_from("127.0.0.2", bound))
        await _until(
            lambda: relay.unadmitted_by_source.get("127.0.0.2") == rl.UNADMITTED_PER_SOURCE
        )
        # The seventeenth from that source is closed at once, before any handshake ...
        reader, writer = await _open_from("127.0.0.2", bound)
        assert await asyncio.wait_for(reader.read(1), 5) == b""
        writer.close()
        # ... while another source is still admitted.
        other = await _open_from("127.0.0.3", bound)
        held.append(other)
        await _until(lambda: relay.unadmitted_by_source.get("127.0.0.3") == 1)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(other[0].read(1), 0.5)
        assert set(relay.unadmitted_by_source) == {"127.0.0.2", "127.0.0.3"}
        assert relay.unadmitted_by_source["127.0.0.2"] == rl.UNADMITTED_PER_SOURCE
        for _reader, writer in held:
            writer.close()
        held.clear()
        await asyncio.wait_for(started.aclose(), 10)
        assert passed.fileno() == -1  # the relay owned it and closed it
    finally:
        for _reader, writer in held:
            writer.close()
        await sock.aclose()
        sandboxd.close()
        listener.close()


async def test_a_handover_cancelled_after_its_reply_closes_the_passed_listener() -> None:
    """A cancellation while the handover's reply is read: the reply is read to its end
    (``settled``), the cancellation goes on and the descriptor that came with it is closed."""
    _root, material = _material()
    left, right = socket.socketpair()
    sandboxd = PassingSandboxd(_variant_handover(material), (right.fileno(),), delay=0.5)
    sock = await rec.RunnerSocket.connect(str(sandboxd.path))
    try:
        task = asyncio.ensure_future(sock.handover())
        await _until(lambda: sandboxd.handovers == 1)  # sent; its reply comes 0.5 s later
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert sock.take_relay_listener() is None
    finally:
        await sock.aclose()
        sandboxd.close()
    right.close()
    left.settimeout(5)
    assert left.recv(1) == b""  # the runner's copy was closed too
    left.close()
