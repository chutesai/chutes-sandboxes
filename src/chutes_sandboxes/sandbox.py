"""``Sandbox``: an attested sandbox in three lines of synchronous Python.

    from chutes_sandboxes import Sandbox

    with Sandbox("python:3.12-slim") as sandbox:
        print(sandbox.run("python -c 'print(6 * 7)'").stdout)

It is ``SandboxLifecycle`` behind a synchronous face, so what ``ChutesRuntime`` checks about a
sandbox is checked here by the same code. Before the first command the attestation reads
``verified`` and the signed session names the TEE and the boundary asked for. Once the sandbox is
deleted, its transcript is complete, its attestation verified and every recorded operation inside
that transcript. The API appraises the TEE evidence; ``python -m chutes_sandboxes.verify`` appraises
a sandbox's export offline.

``close()`` returns only when the final check passed. A failed one is logged as an error and raised,
from ``SystemExit`` too; an exception of the caller's own stays the one raised, with a note. A check
that Ctrl-C cut short is no pass: every later ``close()`` says that nothing was checked.

The requests run on an event loop in a thread of their own, so ``Sandbox`` also works where the
caller's thread already runs one, as a notebook's does. A sandbox belongs to the process that
created it.
"""

from __future__ import annotations

import asyncio
import atexit
import concurrent.futures
import contextlib
import logging
import math
import os
import signal
import threading
import time
import warnings
from collections.abc import Buffer, Coroutine, Iterator, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Self

from chutes_sandboxes import hints, plans
from chutes_sandboxes.client import SandboxClient, address_problem, tee_from_environ
from chutes_sandboxes.credentials import (
    BEARER_GRAMMAR,
    HOLDER,
    TOKEN_ENV,
    URL_ENV,
    CredentialHolder,
    bearer_name,
    environ_bearer,
)
from chutes_sandboxes.errors import (
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesSandboxError,
    ChutesScoredFailure,
)
from chutes_sandboxes.lifecycle import (
    DEFAULT_LIFETIME,
    CommandResult,
    InlineNamesLoop,
    SandboxLifecycle,
    shielded,
)

LOG = logging.getLogger("chutes_sandboxes.sandbox")
# How often a waiting call wakes up: a platform whose lock waits ignore Ctrl-C sees it then.
_WAKE_SECONDS = 0.5
# How long a started sandbox may take until its attestation reads ``verified``. The API reports a
# sandbox as running once it has appraised it, so the first view reads so.
ATTESTATION_WAIT_SECONDS = 60.0
ATTESTATION_POLL_SECONDS = 1.0


@dataclass(frozen=True)
class _Config:
    """What ``SandboxLifecycle`` reads of its config."""

    image: str
    allow: tuple[str, ...]
    api_url: str
    tee: str
    ca_bundle: str | None = None
    build_ref: None = None
    run: None = None
    workdir: None = None
    lifetime_seconds: int = DEFAULT_LIFETIME


class _Lifecycle(SandboxLifecycle):
    """A direct sandbox whose commands run in the image's own working directory, and in which
    nothing runs before its attestation is verified. ``workdir`` is that directory once ``locate``
    has asked for it."""

    workdir: str | None = None

    @property
    def _directory(self) -> str:
        return self.workdir or "/"

    def _compile_plan(self) -> dict[str, Any]:
        rules = plans.verifiers_rules(self.config.allow, [])
        return plans.validate(
            plans.make_plan(None, plans.narrow(rules, plans.egress_from_environ()), None)
        )

    async def _check_before_use(self, client: SandboxClient, view: dict[str, Any]) -> None:
        """Hold the sandbox to a ``verified`` attestation, then to its signed session, before
        anything runs in it; the start deletes one that is refused here. A state that is not final
        is read again for ``ATTESTATION_WAIT_SECONDS``."""
        assert self.sandbox_id is not None
        now = asyncio.get_running_loop().time
        deadline = now() + ATTESTATION_WAIT_SECONDS
        while (state := (view.get("attestation") or {}).get("state")) != "verified":
            if state == "failed":
                raise self._unused("attestation_failed", "the sandbox's attestation failed")
            if now() >= deadline:
                raise self._unused(
                    "verdict_unbound",
                    f"the sandbox's attestation was not verified within {ATTESTATION_WAIT_SECONDS:g}"
                    f" seconds of its start (it reads {state!r})",
                )
            await asyncio.sleep(ATTESTATION_POLL_SECONDS)
            view = await client.get_sandbox(self.sandbox_id)
        failure = await self._session_failure(client, view)
        if failure is None:
            return
        if failure[0] == "verdict_unbound":
            raise self._unused(*failure)
        raise self._closed_before_use(*failure)

    def _unused(self, code: str, problem: str) -> ChutesSandboxError:
        """The refusal of a sandbox in which nothing has run: another one may be created."""
        err = ChutesPlatformFault(
            code,
            f"{problem}. Nothing has run in it: try again",
            sandbox_id=self.sandbox_id,
        )
        self._failure = self._failure or err
        return err

    async def locate(self, path: str) -> str:
        """``path`` as the API takes it; a relative one is in the directory commands run in."""
        if not path.startswith("/") and self.workdir is None:
            result = await self.execute(["pwd"], {})
            directory = result.stdout.removesuffix("\n")
            if result.exit_code != 0 or not directory.startswith("/"):
                raise self.request_error(
                    "invalid_request",
                    f"{path!r} is relative and this image does not say where its commands run: "
                    "give the absolute path",
                    sandbox_id=self.sandbox_id,
                )
            self.workdir = directory
        return self._path(path)

    async def read(self, path: str) -> bytes:
        return await self.fetch(await self.locate(path))

    async def put(self, path: str, data: bytes) -> None:
        await self.write(await self.locate(path), data)

    async def discard(self) -> None:
        """Delete the sandbox and check nothing. A delete that failed before is tried again; one
        that fails now is raised."""
        if self._failure is not None and self._failure.error_code == "delete_failed":
            self._failure = None
        await self._delete()
        if not self.gone:
            raise ChutesScoredFailure(
                "delete_failed",
                "the sandbox could not be deleted. close() tries again, and so does the end of "
                "the program; it ends by itself two hours after its start",
                sandbox_id=self.sandbox_id,
            )

    async def verdict(self) -> None:
        """Raise a failure recorded while the sandbox was used, else hold the deleted sandbox to
        its final transcript and attestation."""
        await self._verdict()

    @property
    def gone(self) -> bool:
        """Whether no sandbox of this lifecycle is known to run."""
        return self.sandbox_id is None or self._deleted

    async def release(self) -> None:
        """Close the connections."""
        if self._client is not None:
            with contextlib.suppress(Exception):
                await self._client.aclose()


class _Closed(Exception):
    """A call that the closing of its sandbox refused or cut short."""


class _Call[T]:
    """A coroutine on the portal's loop. ``ended`` has its outcome once it has ended, with whatever
    a cancel made it do first."""

    def __init__(self) -> None:
        self.ended: concurrent.futures.Future[T] = concurrent.futures.Future()
        self.task: asyncio.Task[T] | None = None

    def cancel(self) -> None:
        if self.task is not None:
            self.task.cancel()

    def settle(self, task: asyncio.Task[T]) -> None:
        if task.cancelled():
            self.ended.set_exception(_Closed())
        elif (error := task.exception()) is not None:
            self.ended.set_exception(error)
        else:
            self.ended.set_result(task.result())


class _Portal:
    """An event loop in a daemon thread, and calls into it from synchronous code. ``_tasks`` and
    ``_draining`` change in that thread alone."""

    def __init__(self) -> None:
        self._loop = InlineNamesLoop()
        self._tasks: set[asyncio.Task[Any]] = set()
        self._draining = False
        self._stopped = False
        self._stopping = threading.Lock()
        self._thread = threading.Thread(target=self._serve, name="chutes-sandbox", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_forever()
        finally:
            self._loop.close()

    def submit[T](self, coro: Coroutine[Any, Any, T], *, closing: bool = False) -> _Call[T]:
        """Start ``coro``. Once ``drain`` has begun, only the closing's own (``closing``) start."""
        call: _Call[T] = _Call()

        def begin() -> None:
            if self._draining and not closing:
                refuse()
                return
            call.task = self._loop.create_task(coro)
            self._tasks.add(call.task)
            call.task.add_done_callback(end)

        def end(task: asyncio.Task[T]) -> None:
            self._tasks.discard(task)
            call.settle(task)

        def refuse() -> None:
            coro.close()
            call.ended.set_exception(_Closed())

        with self._stopping:
            if not self._stopped:
                self._loop.call_soon_threadsafe(begin)
                return call
        refuse()
        return call

    def call[T](self, coro: Coroutine[Any, Any, T], *, closing: bool = False) -> T:
        """``coro``'s result. An exception raised here meanwhile (Ctrl-C) cancels it, waits for
        what it does then (a killed command, a deleted sandbox) and is raised after."""
        call = self.submit(coro, closing=closing)
        try:
            self._wait(call)
        except BaseException:
            self._loop.call_soon_threadsafe(call.cancel)
            self._wait(call)
            raise
        return call.ended.result()

    @staticmethod
    def _wait(call: _Call[Any]) -> None:
        while not call.ended.done():
            concurrent.futures.wait([call.ended], timeout=_WAKE_SECONDS)

    async def drain(self, closing: asyncio.Task[Any] | None) -> None:
        """Take no further call, cancel the running ones and wait until each has ended;
        ``closing`` is the task that waits."""
        self._draining = True
        others = {task for task in self._tasks if task is not closing}
        for task in others:
            task.cancel()
        if others:
            await asyncio.wait(others)

    @property
    def busy(self) -> bool:
        """Whether a call its caller stopped waiting for has not ended yet."""
        return bool(self._tasks)

    def close(self) -> None:
        with self._stopping:
            self._stopped = True
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=10)


# The sandboxes not known to be deleted, each with its portal still open.
_OPEN: set[Sandbox] = set()
# How long the end of the program waits for all their deletes together.
_EXIT_WAIT_SECONDS = 60.0


@contextlib.contextmanager
def _interrupts_noted() -> Iterator[list[int]]:
    """Within the block Ctrl-C raises nothing: the list it gives holds the signals received."""
    seen: list[int] = []
    try:
        before = signal.signal(signal.SIGINT, lambda number, _frame: seen.append(number))
    except ValueError:  # not the main thread, which alone receives Ctrl-C
        yield seen
        return
    try:
        yield seen
    finally:
        signal.signal(signal.SIGINT, signal.SIG_DFL if before is None else before)


@atexit.register
def _close_open() -> None:
    """Delete every sandbox this process left open, all at once, then check them. Ctrl-C ends the
    checks and no delete. The exit status is decided before this runs, so a failure is logged."""
    left = [sandbox for sandbox in list(_OPEN) if sandbox._pid == os.getpid()]
    if not left:
        return
    with _interrupts_noted() as interrupts:
        for sandbox in left:
            if sandbox._closed:
                LOG.warning("%r is not deleted yet: trying again", sandbox)
            else:
                LOG.warning(
                    "%r was still open when the program ended and is deleted now. Use `with "
                    "Sandbox(...)` or close() to delete a sandbox as soon as you are done with it",
                    sandbox,
                )
        deletes = [
            (sandbox, sandbox._portal.submit(sandbox._removal(), closing=True)) for sandbox in left
        ]
        concurrent.futures.wait([call.ended for _, call in deletes], timeout=_EXIT_WAIT_SECONDS)
        checks = []
        for sandbox, call in deletes:
            if not call.ended.done() or call.ended.exception() is not None:
                LOG.error(
                    "%r could not be deleted: it ends by itself two hours after its start", sandbox
                )
            elif not sandbox._skipped:
                verdict = sandbox._lifecycle.verdict()
                checks.append((sandbox, sandbox._portal.submit(verdict, closing=True)))
        while not interrupts and any(not call.ended.done() for _, call in checks):
            time.sleep(0.05)
        for sandbox, call in checks:
            if not call.ended.done():
                LOG.error("%r: %s", sandbox, sandbox._unchecked())
            elif (failed := call.ended.exception()) is not None:
                LOG.error("%r: %s", sandbox, failed)


def _refusal(message: str) -> ChutesRequestError:
    return ChutesRequestError("invalid_request", message)


def _endpoint(url: str | None) -> str:
    """The sandbox API's base URL, from ``url`` or ``CHUTES_SANDBOX_URL``. A refusal names the
    one that gave it, never its value: a token or a password may stand in it."""
    value = os.environ.get(URL_ENV) if url is None else url
    how = f"set {URL_ENV}, or pass url=, to your site's sandbox API, such as {hints.SITE_API_URL}"
    if not value:
        raise _refusal(f"no sandbox API address: {how}")
    if (problem := address_problem(value)) is not None:
        raise _refusal(f"the address in {URL_ENV if url is None else 'url='} {problem}: {how}")
    return value.rstrip("/")


def _credentials(token: str | None, base_url: str) -> CredentialHolder:
    """A holder of this sandbox's own with the bearer: ``token``, else the process's, from
    ``CHUTES_SANDBOX_TOKEN`` or ``CHUTES_VMS_API_KEY``. The sandbox is deleted with the token it was
    created with, whatever becomes of the variable."""
    source = bearer_name() if token is None else None
    value = (HOLDER.token() or environ_bearer()) if token is None else token
    how = f"create one at {hints.token_page(base_url)} and set {TOKEN_ENV} to it, or pass token="
    if not value:
        raise ChutesRequestError("unauthorized", f"no sandbox token: {how}")
    if not isinstance(value, str) or not BEARER_GRAMMAR.match(value):
        given = "the token passed as token=" if token is not None else f"the token in {source}"
        raise ChutesRequestError(
            "unauthorized",
            f"{given} is not a token (it holds a space or a line break, or is too long): {how}",
        )
    holder = CredentialHolder()
    holder.set_token(value, source=source)
    return holder


def _hosts(allow: Sequence[str]) -> tuple[str, ...]:
    if isinstance(allow, str):
        raise ChutesRequestError(
            "egress_policy_invalid", f"allow is a list of host names: allow=[{allow!r}]"
        )
    try:
        hosts = tuple(allow)
    except TypeError:
        hosts = (None,)  # type: ignore[assignment]
    if not all(isinstance(host, str) for host in hosts):
        raise ChutesRequestError(
            "egress_policy_invalid", "allow is a list of host names, such as allow=['pypi.org']"
        )
    return hosts


def _argv(command: str | Sequence[str]) -> list[str]:
    if isinstance(command, str):
        argv = ["sh", "-c", command]
    else:
        argv = list(command) if isinstance(command, Sequence) else []
        if not argv or not all(isinstance(arg, str) for arg in argv):
            raise _refusal("command is a string, or a list of strings that names a program first")
    for arg in argv:
        _utf8(arg, "command")
    return argv


def _utf8(text: str, name: str) -> bytes:
    try:
        return text.encode()
    except UnicodeEncodeError:
        raise _refusal(f"{name} holds a character that UTF-8 cannot encode") from None


def _file(path: str) -> str:
    if not isinstance(path, str):
        raise _refusal("path is a string, such as '/work/data.txt'")
    _utf8(path, "path")
    return path


class Sandbox:
    """A single-use sandbox in a confidential VM of its own, started here and deleted by
    ``close()`` or at the end of its ``with`` block, whatever ends it: an exception and Ctrl-C too.
    One left open is deleted when the program ends. A program that a signal kills (SIGTERM, SIGKILL)
    deletes nothing: its sandbox ends by itself two hours after its start.

    ``image`` is a name such as ``python:3.12-slim`` or the reference of an image of yours.
    ``allow`` lists the host names the sandbox may reach on ports 80 and 443 (``pypi.org``,
    ``*.example.org``); it reaches none by default. ``url`` and ``token`` default to
    ``CHUTES_SANDBOX_URL`` and ``CHUTES_SANDBOX_TOKEN``.

    It starts only with a verified attestation. Every failure is a
    ``chutes_sandboxes.errors.ChutesSandboxError``. A command's non-zero exit code is a result, not
    a failure."""

    def __init__(
        self,
        image: str,
        *,
        allow: Sequence[str] = (),
        url: str | None = None,
        token: str | None = None,
    ) -> None:
        if not isinstance(image, str):
            raise _refusal("image is a name such as 'python:3.12-slim'")
        base_url = _endpoint(url)
        hosts, holder = _hosts(allow), _credentials(token, base_url)
        try:
            self._lifecycle = _Lifecycle(
                _Config(image=image, allow=hosts, api_url=base_url, tee=tee_from_environ()),
                holder=holder,
            )
            self._lifecycle._client_or_new()  # it reads the environment's other settings
        except (ValueError, OSError) as exc:
            raise _refusal(str(exc)) from None
        self._pid = os.getpid()
        self._ending = threading.RLock()
        self._closed = False
        # The outcome of the final check: passed, failed, or skipped (Ctrl-C, or a failed start).
        self._passed = self._skipped = False
        self._failed: ChutesSandboxError | None = None
        self._portal = _Portal()
        _OPEN.add(self)
        try:
            self._portal.call(self._lifecycle.start())
        except BaseException as exc:
            self._closed = self._skipped = True
            try:
                self._portal.call(self._removal(), closing=True)
            except ChutesSandboxError as failed:
                LOG.error("%r: %s", self, failed)
                exc.add_note(str(failed))
            finally:
                self._release()
            raise

    @property
    def id(self) -> str:
        """The sandbox's id, which names its evidence export."""
        return str(self._lifecycle.sandbox_id)

    def __repr__(self) -> str:
        image, state = self._lifecycle.config.image, "closed" if self._closed else "open"
        return f"<Sandbox {image} {self._lifecycle.sandbox_id} {state}>"

    def __enter__(self) -> Self:
        self._require_open()
        return self

    def run(self, command: str | Sequence[str], *, timeout: float | None = None) -> CommandResult:
        """Run ``command`` in the image's working directory and return its ``exit_code``,
        ``stdout`` and ``stderr``. A string is run by the image's shell, a list as it is. A
        command still running after ``timeout`` seconds is stopped and exits 124; one ended by a
        signal exits 128 plus the signal's number. Each of ``stdout`` and ``stderr`` holds the
        first 16 MiB: ``stdout_truncated`` or ``stderr_truncated`` is true when there was more."""
        argv = _argv(command)
        if timeout is not None and not (isinstance(timeout, int | float) and timeout > 0):
            raise _refusal("timeout is a number of seconds above 0")
        seconds = None if timeout is None else math.ceil(min(timeout, DEFAULT_LIFETIME))
        result = self._use(self._lifecycle.execute(argv, {}, timeout=seconds))
        cut = [name for name in ("stdout", "stderr") if getattr(result, f"{name}_truncated")]
        if cut:
            warnings.warn(
                f"{' and '.join(cut)} of this command is longer than the 16 MiB a result holds, "
                "and the rest is left out. Write it to a file in the sandbox and use read()",
                stacklevel=2,
            )
        if hint := self._lifecycle.network_hint(result, "allow=['pypi.org']"):
            warnings.warn(hint, stacklevel=2)
        return result

    def write(self, path: str, data: str | Buffer) -> None:
        """Write ``data`` (bytes, or a string as UTF-8) to the file ``path``, with its directories.
        A relative path is in the directory commands run in."""
        if isinstance(data, str):
            body = _utf8(data, "data")
        else:
            try:
                body = bytes(memoryview(data))
            except TypeError:
                raise _refusal("data is a string or bytes") from None
        self._use(self._lifecycle.put(_file(path), body))

    def read(self, path: str) -> bytes:
        """The bytes of the file ``path``; a relative path is in the directory commands run in."""
        return self._use(self._lifecycle.read(_file(path)))

    def close(self) -> None:
        """Delete the sandbox, then check its final transcript and attestation. It returns only
        when that check passed: a failed one is raised here, and so is one that Ctrl-C cut short,
        by every later ``close()`` too. A delete that failed is tried again."""
        self._require_own_process()
        self._end()

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        """Close the sandbox. A failed check is raised, from ``SystemExit`` and ``GeneratorExit``
        too; on any other exception of the block it is a note, and that exception goes on. After
        Ctrl-C the sandbox is deleted and not checked."""
        if error is None:
            self.close()
            return
        if self._pid != os.getpid():
            return
        try:
            self._end(check=not isinstance(error, KeyboardInterrupt))
        except ChutesSandboxError as failed:
            if isinstance(error, SystemExit | GeneratorExit):
                raise failed from error
            if failed is not error:
                error.add_note(f"while the sandbox was closed: {failed}")

    def _end(self, *, check: bool = True) -> None:
        """Delete the sandbox and, with ``check``, hold it to its final transcript and attestation.
        Returns only when that check has passed, now or before."""
        with self._ending:
            self._closed = True
            if self._passed:
                return
            self._skipped = self._skipped or not check
            try:
                if self in _OPEN:
                    self._portal.call(self._removal(), closing=True)
                    if self._failed is None and not self._skipped:
                        self._portal.call(self._lifecycle.verdict(), closing=True)
                        self._passed = True
                        return
            except ChutesSandboxError as failed:
                LOG.error("%r: %s", self, failed)
                if self._lifecycle.gone:
                    self._failed = failed
                raise
            except BaseException as cut:
                self._skipped = True
                unchecked = self._unchecked()
                if isinstance(cut, SystemExit | GeneratorExit):
                    raise unchecked from cut
                cut.add_note(f"while the sandbox was closed: {unchecked}")
                raise
            finally:
                self._release()
            raise self._failed or self._unchecked()

    async def _removal(self) -> None:
        """End the calls still running, a create in flight among them, then delete the sandbox:
        to its end, even if this is cancelled."""

        async def remove(closing: asyncio.Task[Any] | None) -> None:
            await self._portal.drain(closing)
            await self._lifecycle.discard()

        await shielded(remove(asyncio.current_task()))

    def _release(self) -> None:
        """Close the connections and the event loop of a sandbox that is gone. One whose delete
        failed or was cut short stays, and is tried again when the program ends."""
        if self in _OPEN and self._lifecycle.gone and not self._portal.busy:
            _OPEN.discard(self)
            self._portal.call(self._lifecycle.release(), closing=True)
            self._portal.close()

    def _unchecked(self) -> ChutesSandboxError:
        """The final check that was not made, or not to its end."""
        deleted = "was deleted" if self._lifecycle.gone else "is not deleted yet"
        return ChutesScoredFailure(
            "verdict_unbound",
            f"the sandbox {deleted}, and its final transcript and attestation were not checked. Do "
            "not use its results",
            sandbox_id=self._lifecycle.sandbox_id,
        )

    def _use[T](self, coro: Coroutine[Any, Any, T]) -> T:
        """``coro``'s result, from the open sandbox."""
        try:
            self._require_open()
        except ChutesSandboxError:
            coro.close()
            raise
        try:
            return self._portal.call(coro)
        except _Closed:
            raise ChutesRequestError(
                "sandbox_not_running",
                "the sandbox was closed while this call was running, which ended the call",
                sandbox_id=self._lifecycle.sandbox_id,
            ) from None

    def _require_open(self) -> None:
        self._require_own_process()
        if self._closed:
            raise ChutesRequestError(
                "sandbox_not_running",
                "this sandbox is closed and cannot be used again: create another",
                sandbox_id=self._lifecycle.sandbox_id,
            )

    def _require_own_process(self) -> None:
        if self._pid != os.getpid():
            raise ChutesRequestError(
                "invalid_request",
                f"this sandbox belongs to process {self._pid}, which created it: use and close it "
                "there, and create another one for this process",
                sandbox_id=self._lifecycle.sandbox_id,
            )
