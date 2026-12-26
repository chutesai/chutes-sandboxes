"""TCP keepalive on the gate's own connections (``gate.keepalive_options``): every wire attempt's
new transport sets it; a peer gone without a FIN or a reset is found dead and the exchange ends as
a lost reply; a live peer that only pauses is never cut (there is no limit on a stream's gaps).

The dead peer needs dropped packets, which a loopback cannot give while both ends' kernels answer
keepalive probes: those tests run ``tests.fakes.keepalive_probe`` in a network namespace of their
own (``unshare -rn``, an unprivileged user and network namespace) where iptables drops the
server's packets; they are skipped where that is not available."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import records as rec

ROOT = Path(__file__).resolve().parents[2]
SBIN = "/usr/sbin:/sbin:/usr/bin:/bin"


def bare_gate() -> gate_module.ModelGate:
    return gate_module.ModelGate(
        provider="chutes",
        model="probe/model",
        key="k" * 16,
        recorder=rec.Recorder.__new__(rec.Recorder),
        store=None,  # type: ignore[arg-type]
        grant=gate_module.Budget(10, 10_000),
        max_output_tokens=64,
    )


@pytest.mark.anyio
async def test_every_attempts_new_connection_carries_tcp_keepalive() -> None:
    """Two wire attempts' clients (``ModelGate._client``), each a new transport and connection:
    each socket has SO_KEEPALIVE on, 60 s idle, 15 s between probes, 4 probes."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    gate = bare_gate()
    seen = []
    try:
        for _ in range(2):
            async with gate._client(5.0) as http:
                async with http.stream("GET", f"http://127.0.0.1:{port}/") as response:
                    sock = response.extensions["network_stream"].get_extra_info("socket")
                    seen.append(
                        (
                            id(sock),
                            sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) != 0,
                            sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE),
                            sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL),
                            sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT),
                        )
                    )
                    await response.aread()
    finally:
        server.close()
    assert [entry[1:] for entry in seen] == [(True, 60, 15, 4)] * 2


def _namespace() -> str | None:
    """Why the namespace tests cannot run here, or None."""
    unshare = shutil.which("unshare")
    if unshare is None or shutil.which("iptables", path=SBIN) is None:
        return "unshare or iptables is not installed"
    if shutil.which("ip", path=SBIN) is None:
        return "ip is not installed"
    done = subprocess.run([unshare, "-rn", "true"], capture_output=True, timeout=10)
    return None if done.returncode == 0 else "unprivileged network namespaces are not allowed"


def probe(mode: str) -> dict:
    unshare = shutil.which("unshare")
    ip = shutil.which("ip", path=SBIN)
    assert unshare is not None and ip is not None
    script = f'{ip} link set lo up && exec "$0" -m tests.fakes.keepalive_probe {mode}'
    done = subprocess.run(
        [unshare, "-rn", "sh", "-c", script, sys.executable],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PATH": f"{os.environ.get('PATH', '')}:{SBIN}"},
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


NAMESPACE = _namespace()


@pytest.mark.skipif(NAMESPACE is not None, reason=NAMESPACE or "")
def test_a_peer_gone_silent_without_fin_or_reset_is_found_dead_and_lost() -> None:
    """The server sends a head and a chunk, then its packets are dropped (gone without a FIN or a
    reset). With keepalive (scaled to 1 s idle, 1 s apart, 2 probes) the exchange ends within
    seconds as a lost reply (``reply_cut_<class>``), which the gate sends again; without
    keepalive, it is still waiting 10 s later."""
    alive = probe("dead")
    assert alive["ended"] == "lost" and alive["code"].startswith("reply_cut_"), alive
    assert alive["seconds"] < 9, alive
    plain = probe("dead-plain")
    assert plain["ended"] == "pending", plain


@pytest.mark.skipif(NAMESPACE is not None, reason=NAMESPACE or "")
def test_a_live_peer_that_pauses_longer_than_the_keepalive_window_is_not_cut() -> None:
    """The server sends a head and a chunk, pauses 5 s (longer than the scaled keepalive's 3 s),
    then finishes: its kernel answers the probes, so the exchange completes."""
    paused = probe("pause")
    assert paused == {**paused, "ended": "reply", "status": 200, "body": "hello world"}, paused
    assert paused["seconds"] >= 5, paused
