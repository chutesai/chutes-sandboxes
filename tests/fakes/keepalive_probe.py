"""One exchange through the gate's own HTTP stack (``ModelGate._exchange``, its transport built by
``_client`` with ``keepalive_options``), run by tests/unit/test_gate_keepalive.py inside a network
namespace of its own (``unshare -rn``), where iptables may drop packets on its loopback. The
server sends a chunked response's head and a chunk; then, by mode: ``dead`` (and ``dead-plain``,
the same with no keepalive) goes silent while its packets to the client are dropped, the peer
gone without a FIN or a reset; ``pause`` pauses longer than the keepalive's window and finishes.
The keepalive is scaled: 1 s idle, 1 s between probes, 2 probes. Prints one JSON line: how the
exchange ended and after how many seconds."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
import time

from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import records as rec

HEAD = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n"


async def main(mode: str) -> dict:
    gate_module.KEEPALIVE_IDLE = 1
    gate_module.KEEPALIVE_INTERVAL = 1
    gate_module.KEEPALIVE_COUNT = 2
    if mode == "dead-plain":
        gate_module.keepalive_options = lambda: []  # type: ignore[assignment]

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        await reader.readexactly(1)
        writer.write(HEAD)
        await writer.drain()
        if mode == "pause":
            await asyncio.sleep(5)  # longer than the keepalive's 3 s window
            writer.write(b"6\r\n world\r\n0\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        await asyncio.sleep(3600)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    gate = gate_module.ModelGate(
        provider="chutes",
        model="probe/model",
        key="k" * 16,
        recorder=rec.Recorder.__new__(rec.Recorder),
        store=None,  # type: ignore[arg-type]
        grant=gate_module.Budget(10, 10_000),
        max_output_tokens=64,
    )
    began = time.monotonic()
    exchange = asyncio.ensure_future(
        gate._exchange("POST", f"http://127.0.0.1:{port}/", b"x", {}, 60.0)
    )
    await asyncio.sleep(0.5)  # the head and the chunk have come
    if mode.startswith("dead"):
        iptables = shutil.which("iptables", path="/usr/sbin:/sbin:/usr/bin:/bin")
        assert iptables is not None
        subprocess.run(
            [iptables, "-A", "INPUT", "-i", "lo", "-p", "tcp", "--sport", str(port), "-j", "DROP"],
            check=True,
        )
    out: dict = {}
    try:
        reply = await asyncio.wait_for(exchange, 10)
        out = {"ended": "reply", "status": reply.status, "body": reply.body.decode()}
    except gate_module._NoResponse as exc:
        out = {"ended": "lost", "code": exc.lost, "cause": exc.cause}
    except TimeoutError:
        out = {"ended": "pending"}
    out["seconds"] = round(time.monotonic() - began, 1)
    server.close()
    return out


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(sys.argv[1]))))
