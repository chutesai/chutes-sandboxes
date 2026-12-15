"""Direct ``ChutesRuntime`` and ``SandboxClient`` use on the stack. Run in envs/verifiers with
``-m stack --stack-config <file>``; see harness.py.

No test here asserts the HTTP status or error code of an exec poll after a close: only the
client's recorded outcomes are asserted.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import tarfile
import time

import httpx
import pytest

from tests.stack.harness import StackPassword, token_env, transcript_records

pytestmark = [pytest.mark.stack, pytest.mark.anyio, pytest.mark.usefixtures("verifiers_env")]

IMAGE = "python:3.12-slim"
# Resolve the name in the sandbox, then a TLS handshake with SNI through the egress broker.
CONNECT = """
import socket, ssl, sys
host = sys.argv[1]
try:
    raw = socket.create_connection((host, 443), timeout=30)
    with ssl.create_default_context().wrap_socket(raw, server_hostname=host):
        print("connected")
except Exception as exc:
    print("refused", type(exc).__name__)
"""


def _client(stack, password: StackPassword, transport: httpx.AsyncBaseTransport | None = None):
    from chutes_sandboxes.client import SandboxClient

    return SandboxClient(stack.url, environ=token_env(password), transport=transport)


async def _runtime(**config):
    from chutes_sandboxes.runtime import ChutesConfig, ChutesRuntime

    runtime = ChutesRuntime(ChutesConfig(image=IMAGE, **config))
    await runtime.start()
    return runtime


async def _until(predicate, seconds: float = 120.0, every: float = 2.0):
    deadline = time.monotonic() + seconds
    while True:
        value = await predicate()
        if value or time.monotonic() > deadline:
            return value
        await asyncio.sleep(every)


def _tar(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _members(data: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        for member in archive.getmembers():
            if member.isfile():
                handle = archive.extractfile(member)
                assert handle is not None
                out[member.name.removeprefix("./")] = handle.read()
    return out


async def test_create_exec_files_tar_processes_delete_and_terminal_check(
    stack, stack_password, canary
) -> None:
    """Create; exec with argv; files with mode 0644 and 0755 read back by
    stat; tar with exclude and the content check; a background process and its log; delete,
    with teardown's terminal check."""
    runtime = await _runtime(allow=[])
    sandbox_id = runtime.sandbox_id
    async with _client(stack, stack_password) as client:
        # 2. argv arrives unchanged: no shell is added.
        argument = "a b 'c' $HOME \"d\""
        result = await runtime.run(
            ["python3", "-c", "import sys; print(sys.argv[1])", argument], {}
        )
        # Produced output is compared without pytest's introspection, and shown only through
        # canary.safe, so a failure never prints a password form.
        same = (result.exit_code, result.stdout) == (0, argument + "\n")
        assert same, canary.safe(result)
        # 3. file modes, read back by stat; the 0755 file runs.
        for mode in (0o644, 0o755):
            path = f"/app/mode-{mode:o}.sh"
            await client.put_file(sandbox_id, path, b"#!/bin/sh\necho mode-ok\n", mode=mode)
            stat = await client.stat(sandbox_id, path)
            assert stat["is_file"] and stat["mode"] & 0o7777 == mode, stat
        assert (await runtime.run(["/app/mode-755.sh"], {})).stdout == "mode-ok\n"
        # 4. tar in, tar out with an exclude, contents compared (the client checks the
        # served bytes against X-Sandbox-Content-Sha256).
        tree = {"keep/a.txt": b"A\n", "keep/b.log": b"B\n", "other/c.txt": b"C\n"}
        assert (await runtime.run(["mkdir", "-p", "/app/tree"], {})).exit_code == 0
        await client.put_tar(sandbox_id, "/app/tree", _tar(tree))
        fetched = await client.get_tar(sandbox_id, "/app/tree", exclude=["*.log"])
        assert _members(fetched.data) == {"keep/a.txt": b"A\n", "other/c.txt": b"C\n"}
        # 5. a background process; its log read back.
        await runtime.run_background(
            ["sh", "-c", 'echo "started $GREETING"'], {"GREETING": "hello"}, "/app/bg.log"
        )

        async def logged() -> bytes:
            with contextlib.suppress(Exception):
                return await runtime.read("/app/bg.log")
            return b""

        assert await _until(logged) == b"started hello\n"
        # Delete, then teardown's terminal check (complete, verified, bound), which
        # raises if it fails; the canary fixture then waits for the end state.
        await runtime.teardown()
        view = await client.get_sandbox(sandbox_id)
        assert (view.get("transcript") or {}).get("state") == "complete", view
    canary.add("call log", runtime.call_log())
    canary.evidence["items"] = [1, 2, 3, 4, 5, 6, "T2"]


async def test_cancellation_kills_the_remote_process(stack, stack_password, canary) -> None:
    """A cancelled run's process is killed in the sandbox (checked inside it)."""
    runtime = await _runtime(allow=[])
    task = asyncio.ensure_future(
        runtime.run(["sh", "-c", "echo $$ > /app/pid; exec sleep 600"], {})
    )

    async def pid() -> str:
        with contextlib.suppress(Exception):
            return (await runtime.read("/app/pid")).decode().strip()
        return ""

    process = await _until(pid, 120.0, 1.0)
    assert process.isdigit()
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task

    async def gone() -> bool:
        # Gone: no /proc entry, or only a zombie waiting to be reaped.
        probe = (
            f"if [ -d /proc/{process} ] && ! grep -q '^State:.*Z' /proc/{process}/status;"
            " then echo alive; else echo gone; fi"
        )
        return (await runtime.run(["sh", "-c", probe], {})).stdout.strip() == "gone"

    assert await _until(gone, 60.0, 2.0)
    await runtime.teardown()
    canary.evidence["items"] = [7]


class _DropOneExecReply(httpx.AsyncBaseTransport):
    """Sends the first ``POST .../exec`` and loses its reply after the API answered."""

    def __init__(self) -> None:
        self.inner = httpx.AsyncHTTPTransport()
        self.dropped = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self.inner.handle_async_request(request)
        if not self.dropped and request.method == "POST" and request.url.path.endswith("/exec"):
            await response.aread()
            await response.aclose()
            self.dropped += 1
            raise httpx.ReadError("the reply was lost after sending", request=request)
        return response

    async def aclose(self) -> None:
        await self.inner.aclose()


async def test_a_lost_exec_reply_is_recovered_by_exec_id(stack, stack_password, canary) -> None:
    """The reply to an exec is lost after sending; the client recovers it by its
    exec_id, and the transcript holds exactly one exec accept for it."""
    from chutes_sandboxes.client import new_exec_id

    runtime = await _runtime(allow=[])
    sandbox_id = runtime.sandbox_id
    transport = _DropOneExecReply()
    exec_id = new_exec_id()
    async with _client(stack, stack_password, transport) as client:
        result = await client.exec(
            sandbox_id,
            ["sh", "-c", "echo x >> /app/count; wc -l < /app/count"],
            timeout_seconds=60,
            exec_id=exec_id,
        )
    assert transport.dropped == 1
    # Run exactly once: the resent POST was answered from the exec_id, not run again.
    once = result["exit_code"] == 0 and result["stdout"].strip() == "1"
    assert once, canary.safe(result)
    await runtime.teardown()
    async with _client(stack, stack_password) as client:
        records = await transcript_records(client, sandbox_id)
    accepts = [
        r
        for r in records
        if r.get("op") == "exec"
        and r.get("stage") == "accept"
        and (r.get("data") or {}).get("exec_id") == exec_id
    ]
    assert len(accepts) == 1
    canary.evidence["items"] = [8]


async def test_an_egress_contact_pair_under_a_one_host_allowlist(
    stack, stack_password, canary
) -> None:
    """One allowed contact connects, one blocked contact is refused; SL-10's egress
    view lists both, the refused name as ``not_allowed``, and the plan is in the verified
    session."""
    allowed, blocked = stack.task("egress_allowed"), stack.task("egress_blocked")
    runtime = await _runtime(allow=[allowed])
    sandbox_id = runtime.sandbox_id
    connected = await runtime.run(["python3", "-c", CONNECT, allowed], {})
    refused = await runtime.run(["python3", "-c", CONNECT, blocked], {})
    allowed_ok = connected.stdout.strip() == "connected"
    blocked_ok = refused.stdout.startswith("refused")
    assert allowed_ok, canary.safe(connected)
    assert blocked_ok, canary.safe(refused)
    await runtime.teardown()
    async with _client(stack, stack_password) as client:

        async def complete() -> dict:
            egress = await client.egress(sandbox_id)
            return egress if egress.get("complete") else {}

        egress = await _until(complete, 300.0, 5.0)
    assert egress, "the egress view never completed"
    assert egress["plan_in_verified_session"] is True and len(egress["plan_sha256"]) == 64
    assert allowed in [entry.get("name") for entry in egress["allowed"]]
    refusals = [entry for entry in egress["denied"] if entry.get("dest") == blocked]
    assert refusals and all(entry.get("reason") == "not_allowed" for entry in refusals), egress
    canary.evidence.update(
        items=[11],
        egress={
            "plan_sha256": egress["plan_sha256"],
            "allowed": sorted({entry.get("name") for entry in egress["allowed"]}),
            "denied": [(e.get("dest"), e.get("reason"), e.get("count")) for e in refusals],
        },
    )
