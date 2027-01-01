"""A sandbox that one command makes, others use and one deletes.

``KeptSandbox`` is the sandbox behind ``Sandbox``, with the same checks by the same code. What one
command has to tell the next is in the sandbox's ``Record`` on this computer.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import posixpath
import re
import signal
import stat
import tempfile
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, NamedTuple, Self

from chutes_sandboxes import credentials, hints
from chutes_sandboxes.archives import (
    MAX_TOTAL,
    check_expanded,
    has_members,
    make_tar_gz,
    tar_parts,
    write_archive,
)
from chutes_sandboxes.client import (
    ANY_TEE,
    SHARED_VM,
    TEE_CHOICES,
    TERMINAL_TRANSCRIPT,
    ApiError,
    Boundary,
    SandboxClient,
    TransportFailure,
    new_key,
    view_container_runtime,
)
from chutes_sandboxes.errors import (
    UNSET,
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesSandboxError,
    ChutesScoredFailure,
)
from chutes_sandboxes.lifecycle import START_BUDGET_SEC
from chutes_sandboxes.sandbox import _Config, _Lifecycle

RECORD_SCHEMA = "chutes.sandbox-record.v1"
RECORD_UNREADABLE = "record_unreadable"
SANDBOX_ID = re.compile(r"[0-9A-Za-z][0-9A-Za-z_-]{7,63}")
PROCESS_ID = re.compile(r"[0-9A-Za-z][0-9A-Za-z_-]{0,127}")
LONGEST_SECONDS = 86_400  # of a sandbox's life and of a command, by the API
# After this long the user is told what a create waits for.
WAITING_SECONDS = 15.0
WAITING = (
    "Still waiting for a machine. A new one takes about 2.5 to 3.5 minutes, and an account runs at "
    "most 16 sandboxes at a time"
)
STOPPING = "Stopping. A machine on its way is deleted first, which can take half a minute"
PROCESS_POLL_SECONDS = 2.0
ENDED = "the sandbox has ended and runs nothing more: create another"
CONNECTION_LOST = "an earlier command lost its connection"
ENDED_STATES = ("closed", "failed")
Say = Callable[[str], object]


def known_id(text: str) -> str:
    """``text`` when it has the form of a sandbox's id, which goes into an address and into a
    file's name."""
    if not isinstance(text, str) or not SANDBOX_ID.fullmatch(text):
        raise ChutesRequestError("invalid_request", f"{text!r} is not a sandbox's id")
    return text


# ------------------------------------------------------------------------------- the record


class Record:
    """What this computer knows of a sandbox, a JSON line for each event: the session checked at
    its start, then each operation's place in its transcript, or the failure after which its
    results don't count. Every command appends whole lines, so commands at the same time lose
    none."""

    def __init__(self, sandbox_id: str) -> None:
        self.sandbox_id = known_id(sandbox_id)

    @property
    def path(self) -> Path:
        return credentials.folder() / f"{self.sandbox_id}.jsonl"

    @staticmethod
    def check_folder() -> None:
        """Raise when no record could be written in the folder or read from it again."""
        try:
            with tempfile.TemporaryFile(dir=credentials.make_folder()) as file:
                owner = os.fstat(file.fileno()).st_uid
        except (OSError, RuntimeError) as exc:
            raise ChutesRequestError(
                "invalid_request", f"~/.chutes/sandboxes on this computer can't be written: {exc}"
            ) from None
        if owner != os.getuid():  # as on some network drives
            raise ChutesRequestError(
                "invalid_request",
                "files made in ~/.chutes/sandboxes on this computer get another owner, so nothing "
                "can be kept there. Set HOME to a folder on another drive",
            )

    def lines(self) -> list[dict[str, Any]]:
        """The lines, ``[]`` without a file. One that can't be read is a failure, and so is a file
        without any."""
        try:
            data = self._read()
            if not data:  # another command may be about to write its first line
                time.sleep(0.05)
                data = self._read()
        except (FileNotFoundError, RuntimeError):  # no file, or no home folder
            return []
        except OSError:
            return [self._unreadable()]
        lines: list[dict[str, Any]] = []
        for raw in data.splitlines():
            line = _line(raw, first=not lines)
            if line is None and lines and (again := _line(raw, first=True)) is not None:
                # Two commands that made the file at the same time each wrote a first line.
                if again["session_sha256"] == lines[0].get("session_sha256"):
                    continue
            lines.append(line or self._unreadable())
        return lines or [self._unreadable()]

    def _read(self) -> bytes:
        # O_NONBLOCK: opening a pipe of this name returns, and the check below refuses it.
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with open(os.open(self.path, flags), "rb") as file:
            info = os.fstat(file.fileno())
            # Commands run without another check in a sandbox that has a record.
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise OSError(f"{self.path} is not a file of this user's")
            return file.read()

    def _unreadable(self) -> dict[str, Any]:
        return {"failure": [RECORD_UNREADABLE, unreadable(self.sandbox_id)]}

    def begin(self, first: Mapping[str, Any]) -> None:
        """Make the file with its first line, unless another command has."""
        self.check_folder()
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
        _append(os.open(self.path, flags, 0o600), [{"schema": RECORD_SCHEMA, **first}], first=True)

    def add(self, *entries: Mapping[str, Any]) -> None:
        """Append to the file, if there is one: a command can end after the sandbox's ``rm``."""
        try:
            descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
        except FileNotFoundError:
            return
        _append(descriptor, entries)

    def forget(self) -> None:
        with contextlib.suppress(OSError, RuntimeError):
            self.path.unlink()


def unreadable(sandbox_id: str) -> str:
    return (
        f"this computer's record of {sandbox_id} can't be read, so its commands can't be compared "
        "with the transcript"
    )


def _append(descriptor: int, entries: Iterable[Mapping[str, Any]], *, first: bool = False) -> None:
    data = "".join(json.dumps(entry, separators=(",", ":")) + "\n" for entry in entries).encode()
    with open(descriptor, "ab", buffering=0) as file:
        if first and os.fstat(descriptor).st_size:
            return
        if file.write(data) != len(data):
            raise OSError("the disk is full")


def _line(raw: bytes, *, first: bool) -> dict[str, Any] | None:
    """A line of a record, ``None`` for one that isn't."""
    try:
        line = json.loads(raw)
        if first:
            whole = (
                line["schema"] == RECORD_SCHEMA
                and isinstance(line["session_sha256"], str | None)
                and line["tee"] in TEE_CHOICES
                and isinstance(line["image"], str | None)
                and isinstance(line["made_here"], bool)
            )
        elif "failure" in line:
            code, reason = line["failure"]
            whole = isinstance(code, str) and isinstance(reason, str)
        else:
            whole = isinstance(line["op"], str) and type(line["seq"]) in (int, type(None))
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    return line if whole else None


# ------------------------------------------------------------------------------ the sandbox


class Download(NamedTuple):
    """A file's bytes, or a directory as an archive."""

    is_directory: bool
    data: bytes
    executable: bool


class KeptSandbox(_Lifecycle):
    """``new`` and ``start()`` make one. ``find`` gives one that runs, checked and ready to use.
    ``to_end`` gives any for its delete."""

    record: Record | None = None
    last: Mapping[str, Any]
    view: Mapping[str, Any]  # as the check of its attestation read it
    _made: Say | None = None  # takes the id. None: another command made it
    _session: str | None = None
    _waiting: asyncio.TimerHandle | None = None
    _lost = ""
    kill_failed = False
    preparing = False  # the sandbox of a run whose command has not been sent yet

    @classmethod
    def _of(cls, client: SandboxClient, **config: Any) -> Self:
        box = cls(_Config(api_url=client.base_url, **config))
        box._client = client
        box.last, box.view = {}, {}
        return box

    @classmethod
    def new(
        cls,
        client: SandboxClient,
        image: str,
        *,
        allow: Sequence[str],
        workdir: str | None,
        seconds: int,
        tee: str,
        say: Say,
        made: Say,
    ) -> Self:
        """One to ``start()``. ``made`` takes its id once the create has answered, before the
        check."""
        box = cls._of(
            client,
            image=image,
            allow=tuple(allow),
            workdir=workdir,
            lifetime_seconds=seconds,
            tee=tee,
        )
        box.workdir, box.say, box._made, box.preparing = workdir, say, made, True
        return box

    @classmethod
    def to_end(cls, client: SandboxClient, sandbox_id: str) -> Self:
        """One to delete, whatever its state. It reads nothing."""
        known_id(sandbox_id)
        # The sandbox's own end is the limit of a command that names none.
        box = cls._of(client, image="", allow=(), tee=ANY_TEE, lifetime_seconds=LONGEST_SECONDS)
        box.sandbox_id = sandbox_id
        box._candidate_started = UNSET
        return box

    @classmethod
    async def find(
        cls, client: SandboxClient, sandbox_id: str, *, workdir: str | None = None
    ) -> Self:
        """The sandbox once it may be used: a command on this computer has checked it, this one or
        an earlier one. Nothing is sent to one that fails the check."""
        box = cls.to_end(client, sandbox_id)
        box.config, box.workdir = replace(box.config, workdir=workdir), workdir
        if box.read_record():
            if (kept := box._failure) is not None:
                text = kept.message
                if text == CONNECTION_LOST:
                    text += (
                        ", so this sandbox's results can't be checked. Delete it and create another"
                    )
                raise ChutesScoredFailure(kept.error_code, text, sandbox_id=sandbox_id)
            return box
        view = await client.wait_running(sandbox_id, budget_seconds=START_BUDGET_SEC)
        if view.get("state") in (*ENDED_STATES, "closing"):
            raise ChutesRequestError("sandbox_not_running", ENDED, sandbox_id=sandbox_id)
        if view.get("state") != "running":
            raise ChutesPlatformFault(
                "start_timeout",
                f"the sandbox did not start within {START_BUDGET_SEC // 60} minutes",
                sandbox_id=sandbox_id,
            )
        await box._check_before_use(client, view)
        box.write_record()
        return box

    # ----------------------------------------------------------------------------- the record

    def read_record(self) -> bool:
        """Take over what earlier commands have recorded, and say whether there is a record."""
        assert self.sandbox_id is not None
        self.record = Record(self.sandbox_id)
        lines = self.record.lines()
        for line in lines:
            if "failure" in line:
                code, reason = line["failure"]
                text = reason if code == RECORD_UNREADABLE else CONNECTION_LOST
                self._failure = self._failure or ChutesScoredFailure(
                    code, text, sandbox_id=self.sandbox_id
                )
            elif "seq" in line:
                self._calls.append(line)
            else:
                self._session, self._session_checked = line["session_sha256"], True
        return bool(lines)

    def write_record(self) -> None:
        """Begin the record of a sandbox that has passed its check."""
        record = Record(str(self.sandbox_id))
        record.begin(
            {
                "session_sha256": self._session,
                "tee": self.config.tee,
                "image": self.config.image or (self.view.get("image") or {}).get("reference"),
                "made_here": self._made is not None,
            }
        )
        self.record = record

    async def kept[T](self, operation: Awaitable[T]) -> T:
        """``operation``'s result, once its place in the transcript is in the record."""
        before, failure = len(self._calls), self._failure
        try:
            return await operation
        finally:
            entries: list[dict[str, Any]] = [
                {"op": call["op"], "seq": call.get("seq")} for call in self._calls[before:]
            ]
            if self._failure is not None and self._failure is not failure:
                entries.append({"failure": [self._failure.error_code, self._lost]})
            if entries and self.record is not None:
                self._add(self.record, entries)

    def _add(self, record: Record, entries: Sequence[Mapping[str, Any]]) -> None:
        try:
            record.add(*entries)
        except OSError:
            if self._made is None:  # the command that made it needs no record for its check
                raise ChutesScoredFailure(
                    RECORD_UNREADABLE, unreadable(record.sandbox_id), sandbox_id=record.sandbox_id
                ) from None

    # ----------------------------------------------------------- what differs in the lifecycle

    async def start(self) -> None:
        try:
            await super().start()
        finally:
            if self._waiting is not None:
                self._waiting.cancel()

    async def _create(self, client: SandboxClient) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        self._waiting = loop.call_later(WAITING_SECONDS, self.say, WAITING)
        try:
            view = await super()._create(client)
        except asyncio.CancelledError:
            self._waiting.cancel()
            self.say(STOPPING)
            raise
        if self._made is not None:
            self._made(str(view["id"]))
        return view

    async def _session_failure(
        self, client: SandboxClient, view: dict[str, Any]
    ) -> tuple[str, str] | None:
        """Also holds the final view to the session that was checked before the first command."""
        session = (view.get("attestation") or {}).get("session_sha256")
        if self._session_checked and session != self._session:
            return (
                "verdict_unbound",
                "the deleted sandbox names another session than the one checked at its start",
            )
        if self._made is None and not self._session_checked:
            self._boundary = _boundary(view)
        failure = await super()._session_failure(client, view)
        if failure is None:
            self._session, self.view = session, view
        return failure

    def _unused(self, code: str, problem: str) -> ChutesSandboxError:
        if self._made is not None:
            return super()._unused(code, problem)
        return ChutesScoredFailure(
            code,
            f"the sandbox failed its check, and nothing was sent to it: {problem}",
            sandbox_id=self.sandbox_id,
        )

    def _closed_before_use(self, code: str, message: str) -> ChutesSandboxError:
        if self._made is not None:
            return super()._closed_before_use(code, message)
        return self._unused(code, message)

    async def _api_failure(self, exc: Exception, *, read: str | None = None) -> ChutesSandboxError:
        """A refusal did not run and leaves the sandbox usable. After any other failure the command
        may have run, so the sandbox's results can't be checked, whatever code the answer has."""
        if not self._session_checked:
            return await super()._api_failure(exc, read=read)
        request_id = getattr(exc, "request_id", None)
        if isinstance(exc, ApiError) and exc.status < 500 and not exc.after_unknown:
            text = hints.refused(exc, self._client_or_new())
            if exc.error_code == "sandbox_not_running":
                text = ENDED
            return ChutesRequestError(
                exc.error_code,
                text,
                sandbox_id=self.sandbox_id,
                request_id=request_id,
                details=exc.details,
            )
        code = "transport_error"
        reason = f"status {exc.status}" if isinstance(exc, ApiError) else str(exc)
        if self.preparing:
            return ChutesPlatformFault(
                code,
                f"the sandbox could not be prepared ({reason}), and the command did not run. Try "
                "again",
                sandbox_id=self.sandbox_id,
                request_id=request_id,
            )
        text = f"the command lost its connection ({reason}), so its result is not known"
        if self._made is None:
            text += " and this sandbox's results can't be checked. Delete it and create another"
        failure = ChutesScoredFailure(code, text, sandbox_id=self.sandbox_id, request_id=request_id)
        if self._failure is None:
            self._failure, self._lost = failure, reason
        return failure

    @property
    def not_deleted(self) -> bool:
        """Whether its view, as the final check read it after the delete, says that it runs on."""
        state = self.final_view.get("state")
        transcript = (self.final_view.get("transcript") or {}).get("state")
        return (
            state not in (None, "closing", *ENDED_STATES) and transcript not in TERMINAL_TRANSCRIPT
        )

    async def _kill(self, exec_id: str) -> None:
        if self._made is not None:  # its delete follows at once and ends the command too
            return
        try:
            await self._client_or_new().kill(self._require_sandbox(), exec_id)
        except (ApiError, TransportFailure):
            self.kill_failed = True

    # ------------------------------------------------------------------------------- commands

    def _log_exec(self, argv: list[str], result: dict[str, Any]) -> None:
        super()._log_exec(argv, result)
        self.last = result

    async def stream(self, name: str) -> tuple[bytes, bool]:
        """The last command's ``stdout`` or ``stderr``, byte for byte, and whether it is cut."""
        data = str(self.last.get(name) or "").encode("utf-8", "replace")
        digest = str(self.last.get(f"{name}_sha256"))
        if hashlib.sha256(data).hexdigest() != digest:  # not all of it, or not UTF-8
            try:
                data = await self._client_or_new().outputs(self._require_sandbox(), digest)
            except (ApiError, TransportFailure) as exc:
                raise await self._api_failure(exc) from None
        return data, int(self.last.get(f"{name}_bytes_total") or 0) > len(data)

    async def background(self, argv: Sequence[str], env: Mapping[str, str]) -> tuple[str, str]:
        """Start a command that goes on by itself: its process id, and its log in the sandbox."""
        key = new_key()
        log = f"/tmp/chutes-{key[:8]}.log"  # noqa: S108 - a path in the sandbox
        try:
            answer = await self._client_or_new().start_process(
                self._require_sandbox(),
                list(argv),
                idempotency_key=key,
                cwd=self.config.workdir,
                env=env,
                log_path=log,
            )
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        self._note("process_start", answer)
        return str(answer["process_id"]), log

    async def finished(self, process_id: str, seconds: float) -> int:
        """The exit code of a command ``background`` started, once it has ended. Its streams are
        then ``stream``'s. ``TimeoutError`` says what is missing after ``seconds``."""
        if not PROCESS_ID.fullmatch(process_id):
            raise ChutesRequestError("invalid_request", f"{process_id!r} is not a process's id")
        client, now = self._client_or_new(), asyncio.get_running_loop().time
        sandbox_id, ends, over = self._require_sandbox(), now() + seconds, False
        # A failed read here is no failure of the sandbox: the process goes on without it.
        while True:
            view = await client.poll_process(sandbox_id, process_id)
            exited = view["state"] == "exited"
            if exited and view["outputs_stored"]:
                break
            if over:
                raise ChutesRequestError(
                    "sandbox_not_running",
                    f"the sandbox has ended, and there is no result of {process_id}",
                    sandbox_id=sandbox_id,
                )
            # The API calls a process running until its end is recorded, also in a sandbox that has
            # ended. Only then is its answer final, so it is asked once more.
            over = (await client.get_sandbox(sandbox_id)).get("state") in ENDED_STATES
            if over:
                continue
            if now() >= ends:
                raise TimeoutError(
                    "has ended, but its output can't be read yet" if exited else "still runs"
                )
            await asyncio.sleep(min(PROCESS_POLL_SECONDS, max(0.0, ends - now())))
        ended = view["exit"]
        self._calls.append({"op": "process_exit", "seq": view["records"]["exit_seq"]})
        self.last = {
            f"{name}_{field}": ended[name][given]
            for name in ("stdout", "stderr")
            for field, given in (("sha256", "sha256"), ("bytes_total", "total_bytes"))
        }
        if ended["exit_code"] is not None:
            return int(ended["exit_code"])
        return 128 + int(ended["signal"] or signal.SIGKILL)

    def _note(self, op: str, answer: Mapping[str, Any]) -> None:
        self._calls.append({"op": op, "seq": (answer.get("records") or {}).get("outcome_seq")})

    # ---------------------------------------------------------------------------------- files

    async def _stat(self, path: str) -> dict[str, Any]:
        try:
            found = await self._client_or_new().stat(self._require_sandbox(), path)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        self._note("stat", found)
        return found

    async def _target(self, name: str, remote: str) -> str:
        """Where ``cp -r`` puts ``name``: into an existing directory, else under the name given."""
        if remote.endswith("/") or posixpath.basename(remote) in (".", ".."):
            return await self.locate(posixpath.join(remote, name))
        target = await self.locate(remote)
        if name and (await self._stat(target))["is_dir"]:
            target = await self.locate(posixpath.join(target, name))
        return target

    async def _make_directory(self, directory: str) -> None:
        made = await self.execute(["mkdir", "-p", directory], {})
        # An image without mkdir can have the directory all the same.
        if made.exit_code != 0 and not (await self._stat(directory))["is_dir"]:
            raise ChutesRequestError(
                "invalid_request",
                f"{directory} can't be made in the sandbox",
                sandbox_id=self.sandbox_id,
            )

    async def upload(self, local: Path, remote: str) -> dict[str, Any]:
        """Copy a file or directory in, as ``cp -r`` does."""
        target = await self._target(own_name(str(local)), remote)
        if local.is_dir():
            size, links = await asyncio.to_thread(_measure, local)
            folder, archive = target, await asyncio.to_thread(make_tar_gz, local)
        else:
            size, links = local.stat().st_size, 0
            check_expanded(target, size)
            mode = 0o755 if local.stat().st_mode & 0o111 else 0o644
            folder, archive = await asyncio.to_thread(
                lambda: write_archive(target, local.read_bytes(), mode=mode)
            )
        await self._make_directory(folder)
        if has_members(archive):
            # Packing a large archive again takes seconds, in which a signal must still be heard.
            for part in await asyncio.to_thread(tar_parts, archive):
                try:
                    answer = await self._client_or_new().put_tar(
                        self._require_sandbox(), folder, part
                    )
                except (ApiError, TransportFailure) as exc:
                    raise await self._api_failure(exc) from None
                self._note("tar_put", answer)
        return {"sandbox_path": target, "bytes": size, "links_left_out": links}

    async def download(self, remote: str) -> Download:
        path = await self.locate(remote)
        found = await self._stat(path)
        if not found["exists"]:
            raise ChutesRequestError(
                "file_not_found", f"there is no {path} in the sandbox", sandbox_id=self.sandbox_id
            )
        client, is_directory = self._client_or_new(), bool(found["is_dir"])
        try:
            read = client.get_tar if is_directory else client.get_file
            fetched = await read(self._require_sandbox(), path)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        self._calls.append({"op": "tar_get" if is_directory else "file_get", "seq": fetched.seq})
        mode = found.get("mode") or 0
        mode = int(mode, 8) if isinstance(mode, str) else mode
        return Download(is_directory, fetched.data, bool(mode & 0o111))


def own_name(path: str) -> str:
    """The name a copy of ``path`` gets in a directory: none for ``.`` and ``..``, whose contents
    ``cp -r`` copies."""
    name = posixpath.basename(path.rstrip("/"))
    return "" if name in (".", "..") else name


def _measure(folder: Path) -> tuple[int, int]:
    """The bytes of the files in ``folder``, and how many links it has."""
    size = links = 0
    for path in folder.rglob("*"):
        if path.is_symlink():
            links += 1
        elif path.is_file():
            size += path.stat().st_size
    if size > MAX_TOTAL:
        raise ChutesRequestError(
            "payload_too_large", f"{folder} holds more than {MAX_TOTAL >> 30} GiB"
        )
    return size, links


def _boundary(view: Mapping[str, Any]) -> Boundary:
    """The boundary a sandbox's view names, for one that another computer made."""
    block = view.get("boundary") or {}
    if block.get("mode") != SHARED_VM:
        return Boundary()
    domain = block.get("trust_domain") or {}
    return Boundary(
        SHARED_VM,
        trust_domain=domain.get("name"),
        domain_id=domain.get("id"),
        container_runtime=str(view_container_runtime(block)),
    )


__all__ = ["Download", "KeptSandbox", "Record", "known_id", "own_name"]
