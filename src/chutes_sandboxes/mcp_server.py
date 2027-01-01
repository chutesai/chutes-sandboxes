"""``chutes-sandboxes mcp``: the commands as tools for a coding agent, over the Model Context
Protocol on standard input and output, one JSON object a line.

It is written with the standard library because verifiers pins one version of the MCP SDK, and both
have to install beside each other. It serves revision 2026-07-28, which names its version in each
request, and the ``initialize`` handshake of the revisions before.

A tool answers within ``ANSWER_SECONDS``, before an agent's client gives up. What takes longer goes
on, and the answer names a call for ``sandbox_wait``.

An agent's client can kill the process it started within half a second of its end, and deleting
takes longer. So the server runs in a process and a session of its own, and deletes what it made
once the first process or the input is gone.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import queue
import select
import signal
import threading
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import Any

import jsonschema

from chutes_sandboxes import __version__, commands
from chutes_sandboxes.client import ApiError, SandboxClient
from chutes_sandboxes.commands import Answer, CommandError
from chutes_sandboxes.credentials import COMMAND, CredentialHolder
from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes.kept import LONGEST_SECONDS, known_id
from chutes_sandboxes.lifecycle import shielded

MODERN = "2026-07-28"
HANDSHAKE = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
META = "io.modelcontextprotocol/"
LIST_CACHE = {"ttlMs": 3_600_000, "cacheScope": "public"}
ANSWER_SECONDS = 45.0
END_SECONDS, DELETE_AGAIN_SECONDS = 120.0, 5.0
LAST_ANSWERS_SECONDS = 1.0  # for what is still to be written once nothing runs any more
OUTPUT_CHARACTERS = 16_000  # of each stream
# What no tool copies out of or into: the keys and sign-ins of this computer.
PRIVATE = (
    ".ssh",
    ".chutes",
    ".bittensor",
    ".aws",
    ".gnupg",
    ".config/gcloud",
    ".config/gh",
    ".claude",
    ".claude.json",
    ".codex",
    ".docker",
    ".kube",
    ".netrc",
    ".git-credentials",
)
INSTRUCTIONS = (
    "Attested sandboxes on vms.chutes.ai. Each is a container in a confidential VM of its own, and "
    "what runs in it is recorded and signed. For one command use sandbox_run, which deletes its "
    "sandbox. For several use sandbox_create, sandbox_exec and sandbox_delete. A sandbox reaches "
    "only the hosts in allow. It is charged by the second until it is deleted. Read "
    '"error" first, and in sandbox_delete the "error" of each item. With "pending": true the work '
    'goes on: call sandbox_wait with its "call", never the same tool again. To stop it, call '
    'sandbox_delete with its "id". When error.exit_code is 3 or 7, ask the user to sign in or to '
    "add credits. When it is 10, do not use the sandbox's results and tell the user. Put no key or "
    "password into a command, because the record keeps it."
)

# ------------------------------------------------------------------------------------- tools


def _text(description: str | None = None) -> dict[str, Any]:
    text = {"type": "string", "minLength": 1}
    return text if description is None else {**text, "description": description}


def _object(properties: dict[str, Any], required: Iterable[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


def _copies(description: str) -> dict[str, Any]:
    pair = {"local_path": _text(), "sandbox_path": _text()}
    return {"type": "array", "items": _object(pair, pair), "description": description}


def _whole(description: str, most: int, default: int) -> dict[str, Any]:
    return {
        "type": "integer",
        "minimum": 1,
        "maximum": most,
        "default": default,
        "description": description,
    }


_IMAGE = _text("The image, such as python:3.12-slim.")
_COMMAND = _text("The command, run by sh in the sandbox.")
_WORKDIR = _text("The directory to run it in. Default: the image's own.")
_ID = _text("The sandbox's id.")
_ALLOW = {
    "type": "array",
    "items": _text(),
    "description": "Hosts it may reach on ports 80 and 443, such as pypi.org and "
    "files.pythonhosted.org for pip. None by default.",
}
_TEE = {
    "enum": ["tdx", "sev-snp"],
    "description": "Intel TDX or AMD SEV-SNP. Default: either.",
}
_OVERWRITE = {
    "type": "boolean",
    "default": False,
    "description": "download: replace what is at local_path.",
}
_STOP = "Stop the command after this many seconds (exit_code 124)."


def _tool(
    name: str, description: str, required: Iterable[str], properties: dict[str, Any], **hints: bool
) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": _object(properties, required),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "openWorldHint": True,
            **hints,
        },
    }


TOOLS = [
    _tool(
        "sandbox_run",
        "Make a sandbox, copy files in, run one command, copy files out and delete the sandbox. "
        "Answers exit_code, stdout and stderr once the sandbox's record has been checked.",
        ["image", "command"],
        {
            "image": _IMAGE,
            "command": _COMMAND,
            "allow": _ALLOW,
            "tee": _TEE,
            "upload": _copies("Files or directories to copy in first."),
            "download": _copies("Files or directories to copy out after."),
            "overwrite": _OVERWRITE,
            "workdir": _WORKDIR,
            "timeout_seconds": _whole(_STOP, commands.LONGEST_RUN, 600),
        },
    ),
    _tool(
        "sandbox_create",
        "Make a sandbox for several commands. It is charged until sandbox_delete, its lifetime or "
        "the end of this session, whichever comes first.",
        ["image"],
        {
            "image": _IMAGE,
            "allow": _ALLOW,
            "tee": _TEE,
            "ttl_minutes": _whole("It ends by itself after this many minutes.", 1440, 60),
        },
    ),
    _tool(
        "sandbox_exec",
        "Run a command in a sandbox. Answers exit_code, stdout and stderr.",
        ["id", "command"],
        {
            "id": _ID,
            "command": _COMMAND,
            "workdir": _WORKDIR,
            "timeout_seconds": _whole(_STOP, LONGEST_SECONDS, 600),
        },
    ),
    _tool(
        "sandbox_copy",
        "Copy a file or directory between this computer and a sandbox, as cp -r does.",
        ["id", "direction", "local_path", "sandbox_path"],
        {
            "id": _ID,
            "direction": {"enum": ["upload", "download"]},
            "local_path": _text("An absolute path on this computer."),
            "sandbox_path": _text("An absolute path in the sandbox."),
            "overwrite": _OVERWRITE,
        },
        destructiveHint=True,
    ),
    _tool(
        "sandbox_list",
        "The account's running sandboxes, with what each costs an hour. made_here marks those made "
        "on this computer.",
        [],
        {},
        readOnlyHint=True,
    ),
    _tool(
        "sandbox_delete",
        "Delete sandboxes and check the record of each. One that this session did not make needs "
        "confirm: true, which the user gives.",
        ["ids"],
        {
            "ids": {"type": "array", "items": _text(), "minItems": 1},
            "confirm": {"type": "boolean", "default": False},
        },
        destructiveHint=True,
        idempotentHint=True,
    ),
    _tool(
        "sandbox_wait",
        "The answer of a call that was pending.",
        ["call"],
        {"call": _text("The call that an answer with pending: true named.")},
        readOnlyHint=True,
    ),
]
SCHEMAS = {tool["name"]: tool["inputSchema"] for tool in TOOLS}
# The word of the command line whose document a tool answers.
WORDS = {
    "sandbox_run": "run",
    "sandbox_create": "create",
    "sandbox_exec": "exec",
    "sandbox_copy": "cp",
    "sandbox_list": "ps",
    "sandbox_delete": "rm",
    "sandbox_wait": "wait",
}


def _local_path(text: str, remote: str | None = None) -> Path:
    """The path of a copy on this computer. For a download of ``remote`` the one that is written
    is checked."""
    path = Path(text)
    if not path.is_absolute():
        raise CommandError("path_refused", f"{text} is not an absolute path")
    used = path if remote is None else commands.landing(path, remote)
    if any(commands.holds(used, Path.home() / name) for name in PRIVATE):
        raise CommandError("path_refused", f"{used} holds keys of this computer")
    return path


def _cut(document: dict[str, Any]) -> dict[str, Any]:
    """The document with the beginning and the end of a long output, where a failure stands."""
    half = OUTPUT_CHARACTERS // 2
    for name in ("stdout", "stderr"):
        text = document.get(name)
        if isinstance(text, str) and len(text) > OUTPUT_CHARACTERS:
            left = f"[{len(text) - 2 * half} characters left out]"
            document[name] = f"{text[:half]}\n{left}\n{text[-half:]}"
            document[f"{name}_truncated"] = True
    return document


def _failed(document: dict[str, Any]) -> bool:
    return "error" in document or any("error" in item for item in document.get("items", ()))


# ------------------------------------------------------------------------------------ server


class _Call:
    """A tool at work. ``sandbox_id`` is the sandbox it makes or uses, once there is one, and
    ``progress`` the last line a person would have read."""

    def __init__(self, name: str, tool: str) -> None:
        self.name, self.tool = name, tool
        self.sandbox_id: str | None = None
        self.progress: str | None = None
        self.task: asyncio.Task[dict[str, Any]]

    def say(self, text: str) -> None:
        self.progress = text

    def pending(self) -> dict[str, Any]:
        return {
            "schema": commands.SCHEMA,
            "pending": True,
            "call": self.name,
            "tool": self.tool,
            "id": self.sandbox_id,
            "progress": self.progress,
            "message": "It goes on. Call sandbox_wait with this call for its answer, and do not "
            "start it again",
        }


class Server:
    """``send`` takes each message for the client."""

    def __init__(self, send: Callable[[dict[str, Any]], None]) -> None:
        self.send = send
        self.requests: dict[str | int, asyncio.Task[None]] = {}
        self.calls: dict[str, _Call] = {}
        self.count = 0
        self.ours: set[str] = set()
        # The sandboxes to delete at the end, each with the address and the key it was made with:
        # another key may be saved since.
        self.made: dict[str, tuple[str, str]] = {}
        # The creates that may have made one, by call: the address, the key, and the body and the
        # idempotency key they are sent again with.
        self.unsettled: dict[str, tuple[str, str, dict[str, Any], str]] = {}
        self.undoing: set[asyncio.Task[None]] = set()

    # -------------------------------------------------------------------------- the protocol

    def receive(self, line: bytes) -> None:
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            self._refuse(None, -32700, "not JSON")
            return
        # Revision 2025-03-26 has a batch of messages in one line. Each gets its own answer.
        for one in message if isinstance(message, list) and message else [message]:
            self._take(one)

    def _take(self, message: Any) -> None:
        if not isinstance(message, dict) or not isinstance(message.get("method"), str):
            self._refuse(None, -32600, "not a request")
            return
        method, params = message["method"], message.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        if "id" not in message:
            if method == "notifications/cancelled":
                asked = params.get("requestId")
                task = self.requests.get(asked) if isinstance(asked, str | int) else None
                if task is not None:
                    task.cancel()
            return
        number = message["id"]
        if not isinstance(number, str | int):
            self._refuse(None, -32600, "not a request")
            return
        meta = params.get("_meta")
        version = meta.get(META + "protocolVersion") if isinstance(meta, dict) else None
        if version not in (None, MODERN):
            data = {"supported": [MODERN, *HANDSHAKE], "requested": version}
            self._refuse(number, -32022, "Unsupported protocol version", data=data)
        elif method == "tools/call":
            task = asyncio.create_task(self._answer_call(number, params, modern=bool(version)))
            self.requests[number] = task
            task.add_done_callback(lambda _: self.requests.pop(number, None))
        elif (result := self._result(method, params, modern=bool(version))) is None:
            self._refuse(number, -32601, f"no method {method}")
        else:
            self._reply(number, result, modern=bool(version))

    def _refuse(self, number: str | int | None, code: int, message: str, **more: Any) -> None:
        self.send({"id": number, "error": {"code": code, "message": message, **more}})

    def _reply(self, number: str | int, result: dict[str, Any], *, modern: bool) -> None:
        self.send({"id": number, "result": result | ({"resultType": "complete"} if modern else {})})

    def _result(
        self, method: str, params: dict[str, Any], *, modern: bool
    ) -> dict[str, Any] | None:
        about = {"name": COMMAND, "version": __version__}
        offers = {"capabilities": {"tools": {}}, "instructions": INSTRUCTIONS}
        if method == "server/discover":
            return {
                "supportedVersions": [MODERN, *HANDSHAKE],
                "_meta": {META + "serverInfo": about},
                **offers,
                **LIST_CACHE,
            }
        if method == "initialize":
            asked = params.get("protocolVersion")
            version = asked if asked in HANDSHAKE else HANDSHAKE[0]
            return {"protocolVersion": version, "serverInfo": about, **offers}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS, **(LIST_CACHE if modern else {})}
        return None

    async def _answer_call(
        self, number: str | int, params: dict[str, Any], *, modern: bool
    ) -> None:
        name, given = params.get("name"), params.get("arguments") or {}
        if not isinstance(name, str) or name not in SCHEMAS:
            self._refuse(number, -32602, f"no tool {name}")
            return
        document = await self._call(name, given)
        text = json.dumps(document, ensure_ascii=False)
        result = {"content": [{"type": "text", "text": text}], "isError": _failed(document)}
        self._reply(number, result, modern=modern)

    # ------------------------------------------------------------------------------ the calls

    async def _call(self, tool: str, given: Any) -> dict[str, Any]:
        try:
            jsonschema.validate(given, SCHEMAS[tool])
        except jsonschema.ValidationError as exc:
            return CommandError("usage", exc.message[:500]).document(WORDS[tool])
        if tool == "sandbox_wait":
            waited = self.calls.get(given["call"])
            if waited is None:
                return CommandError("usage", f"no call {given['call']} is pending").document("wait")
            return await self._settled(waited)
        self.count += 1
        call = _Call(f"call-{self.count}", tool)
        self.calls[call.name] = call
        call.task = asyncio.create_task(self._work(call, given))
        try:
            return await self._settled(call)
        except asyncio.CancelledError:
            undo = asyncio.create_task(self._take_back(call))
            self.undoing.add(undo)
            undo.add_done_callback(self.undoing.discard)
            raise

    async def _settled(self, call: _Call) -> dict[str, Any]:
        """The call's document, or after ``ANSWER_SECONDS`` that it goes on."""
        await asyncio.wait({call.task}, timeout=ANSWER_SECONDS)
        if not call.task.done():
            return call.pending()
        self.calls.pop(call.name, None)
        return call.task.result()

    async def _take_back(self, call: _Call) -> None:
        """Undo a call whose request was cancelled: a sandbox it has made goes too."""
        self.calls.pop(call.name, None)
        call.task.cancel()
        await asyncio.wait({call.task})
        if call.tool in ("sandbox_create", "sandbox_run"):
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(END_SECONDS):
                    await self._clear(call.name)
                    await self._clear(str(call.sandbox_id))

    async def _work(self, call: _Call, given: dict[str, Any]) -> dict[str, Any]:
        """The document of a call, also of one that was cancelled."""
        try:
            async with commands.connected() as client:
                work: Awaitable[Answer] = getattr(self, call.tool)(client, call, **given)
                return _cut((await work).document)
        except CommandError as error:
            if error.checked is not None:
                _cut(error.checked.document)
            return error.document(WORDS[call.tool])
        except asyncio.CancelledError:
            return CommandError("stopped", "Stopped").document(WORDS[call.tool])

    def _maker(self, client: SandboxClient, call: _Call) -> Callable[[str], None]:
        def made(sandbox_id: str) -> None:
            call.sandbox_id = sandbox_id
            self.ours.add(sandbox_id)
            self.made[sandbox_id] = (client.base_url, client.bearer())

        return made

    async def _making(self, client: SandboxClient, call: _Call, work: Awaitable[Answer]) -> Answer:
        """``work``'s answer, with the sandbox forgotten that it has deleted itself."""
        try:
            answer = await work
        except CommandError as error:
            if error.unsettled is not None:
                self.unsettled[call.name] = (client.base_url, client.bearer(), *error.unsettled)
            elif error.code == "delete_failed":
                self._maker(client, call)(error.details["sandbox_id"])
            else:
                self.made.pop(str(call.sandbox_id), None)
            raise
        if call.tool == "sandbox_run":
            self.made.pop(str(call.sandbox_id), None)
        return answer

    async def sandbox_run(
        self,
        client: SandboxClient,
        call: _Call,
        *,
        image: str,
        command: str,
        allow: list[str] | None = None,
        tee: str | None = None,
        upload: list[dict[str, str]] | None = None,
        download: list[dict[str, str]] | None = None,
        overwrite: bool = False,
        workdir: str | None = None,
        timeout_seconds: int = 600,
    ) -> Answer:
        copies = [(copy["local_path"], copy["sandbox_path"]) for copy in upload or ()]
        results = [(copy["local_path"], copy["sandbox_path"]) for copy in download or ()]
        work = commands.run(
            client,
            image,
            ["sh", "-c", command],
            allow=allow or (),
            workdir=workdir,
            timeout=timeout_seconds,
            tee=tee,
            upload=[(_local_path(local), remote) for local, remote in copies],
            download=[(remote, _local_path(local, remote)) for local, remote in results],
            overwrite=overwrite,
            say=call.say,
            made=self._maker(client, call),
        )
        return await self._making(client, call, work)

    async def sandbox_create(
        self,
        client: SandboxClient,
        call: _Call,
        *,
        image: str,
        allow: list[str] | None = None,
        tee: str | None = None,
        ttl_minutes: int = 60,
    ) -> Answer:
        work = commands.create(
            client,
            image,
            allow=allow or (),
            ttl=ttl_minutes * 60,
            tee=tee,
            say=call.say,
            made=self._maker(client, call),
        )
        return await self._making(client, call, work)

    async def sandbox_exec(
        self,
        client: SandboxClient,
        call: _Call,
        *,
        id: str,
        command: str,
        workdir: str | None = None,
        timeout_seconds: int = 600,
    ) -> Answer:
        call.sandbox_id = id
        return await commands.exec_(
            client,
            id,
            ["sh", "-c", command],
            workdir=workdir,
            timeout=timeout_seconds,
            say=call.say,
        )

    async def sandbox_copy(
        self,
        client: SandboxClient,
        call: _Call,
        *,
        id: str,
        direction: str,
        local_path: str,
        sandbox_path: str,
        overwrite: bool = False,
    ) -> Answer:
        call.sandbox_id = id
        if direction == "upload":
            return await commands.upload(client, id, _local_path(local_path), sandbox_path)
        local = _local_path(local_path, sandbox_path)
        return await commands.download(client, id, sandbox_path, local, overwrite=overwrite)

    async def sandbox_list(self, client: SandboxClient, call: _Call) -> Answer:
        return await commands.list_(client)

    async def sandbox_delete(
        self, client: SandboxClient, call: _Call, *, ids: list[str], confirm: bool = False
    ) -> Answer:
        try:
            for sandbox_id in ids:
                known_id(sandbox_id)
        except ChutesRequestError as exc:
            raise CommandError(exc.error_code, f"{exc.message}: nothing was deleted") from None
        others = [sandbox_id for sandbox_id in ids if sandbox_id not in self.ours]
        if others and not confirm:
            raise CommandError(
                "confirmation_required",
                f"this session did not make {', '.join(others)}: nothing was deleted. Ask the "
                "user, then call again with confirm: true",
            )
        running = {
            other.task
            for other in self.calls.values()
            if other.sandbox_id in ids and not other.task.done()
        }
        for task in running:
            task.cancel()
        if running:
            await asyncio.wait(running)
        answer = await commands.delete(client, ids, say=call.say)
        for item in answer.document["items"]:
            if item["deleted"]:
                self.made.pop(item["id"], None)
        return answer

    # -------------------------------------------------------------------------------- the end

    async def _clear(self, name: str) -> None:
        """Delete what a sandbox or a call has left, until nothing is."""
        while name in self.made or name in self.unsettled:
            try:
                await (self._remove(name) if name in self.made else self._settle(name))
            except Exception:  # noqa: BLE001 - whatever it is, the next try may work
                await asyncio.sleep(DELETE_AGAIN_SECONDS)

    async def _remove(self, sandbox_id: str) -> None:
        address, bearer = self.made[sandbox_id]
        try:
            async with _client(address, bearer) as client:
                if await client.delete_sandbox(sandbox_id) is None:
                    raise CommandError("delete_failed", "its own key did not find it")
        except ApiError as exc:
            if exc.status != 401:
                raise
            # That key is revoked or has ended. The one in use now is of the same account if it
            # finds the sandbox.
            async with commands.connected() as client:
                if client.base_url != address or await client.delete_sandbox(sandbox_id) is None:
                    raise
        self.made.pop(sandbox_id, None)

    async def _settle(self, name: str) -> None:
        """Ask once more what a create of unknown outcome has made, and delete that."""
        address, bearer, body, key = self.unsettled[name]
        async with _client(address, bearer) as client:
            # It can make the sandbox now. Then the delete behind it must not be cut off.
            outcome = await shielded(client.recover_create(body, idempotency_key=key))
        if not (outcome.deleted if outcome.view is not None else outcome.resolved):
            raise CommandError("delete_failed", "not known yet, or not deleted")
        self.unsettled.pop(name, None)

    async def end(self) -> None:
        """Cancel what runs and delete every sandbox this session made. Each has its own tries, so one
        without an answer holds up no other."""
        work = [self._clear(name) for name in (*self.made, *self.unsettled)]
        work += [self._take_back(call) for call in self.calls.values()]
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(END_SECONDS):
                await asyncio.gather(*work, *self.undoing, return_exceptions=True)


def _client(address: str, bearer: str) -> SandboxClient:
    holder = CredentialHolder()
    holder.set_token(bearer)
    return SandboxClient(address, holder=holder)


# -------------------------------------------------------------------------------- processes


def _write(lines: queue.SimpleQueue[bytes | None]) -> None:
    """Each line to standard output, until ``None``. It has a thread of its own, because a client
    that has stopped reading holds up the write, and the server must still end."""
    while (line := lines.get()) is not None:
        left = memoryview(line)
        with contextlib.suppress(OSError):  # the client has closed its end
            while left:
                left = left[os.write(1, left) :]


def _read(front: int, put: Callable[[bytes | None], object]) -> None:
    """Each line of standard input, then ``None`` once it is closed or the first process, which
    holds the other end of the pipe ``front``, is gone."""
    begun = b""
    with contextlib.suppress(OSError):
        while front not in select.select([0, front], [], [])[0]:
            data = os.read(0, 65536)
            if not data:
                break
            *lines, begun = (begun + data).split(b"\n")
            for line in filter(bytes.strip, lines):
                put(line)
    put(None)


async def serve(front: int) -> None:
    loop = asyncio.get_running_loop()
    lines: asyncio.Queue[bytes | None] = asyncio.Queue()
    reader = threading.Thread(
        target=_read,
        args=(front, lambda line: loop.call_soon_threadsafe(lines.put_nowait, line)),
        daemon=True,
    )
    reader.start()
    answers: queue.SimpleQueue[bytes | None] = queue.SimpleQueue()
    writer = threading.Thread(target=_write, args=(answers,), daemon=True)
    writer.start()

    def send(message: dict[str, Any]) -> None:
        answers.put(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")

    for number in commands.STOPS:
        loop.add_signal_handler(number, lines.put_nowait, None)
    server = Server(send)
    while (line := await lines.get()) is not None:
        server.receive(line)
    await server.end()
    answers.put(None)
    writer.join(LAST_ANSWERS_SECONDS)


def main() -> int:
    ours, theirs = os.pipe()
    worker = os.fork()
    if worker:
        os.close(ours)
        _wait_for(worker)
    os.close(theirs)
    os.setsid()
    asyncio.run(serve(ours))
    return 0


def _wait_for(worker: int) -> None:
    """The process the client started: it ends at once on a signal, else with the server."""
    for number in commands.STOPS:
        signal.signal(number, lambda received, _frame: os._exit(128 + received))
    os.close(0)
    os.close(1)
    code = os.waitstatus_to_exitcode(os.waitpid(worker, 0)[1])
    os._exit(code if code >= 0 else 128 - code)
