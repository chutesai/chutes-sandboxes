"""``Sandbox``: an attested sandbox in three lines of synchronous Python.

    from chutes_sandboxes import Sandbox

    with Sandbox("python:3.12-slim") as sandbox:
        print(sandbox.run("python -c 'print(6 * 7)'").stdout)

It is ``SandboxLifecycle`` behind a synchronous face, so what ``ChutesRuntime`` checks about a
sandbox is checked here by the same code: the signed session names the TEE and the boundary asked
for before the first command, and once the sandbox is deleted its transcript is complete, its
attestation verified and every recorded operation inside that transcript. The API appraises the
TEE evidence; ``python -m chutes_sandboxes.verify`` appraises a sandbox's export offline.

The requests run on an event loop in a thread of their own, so ``Sandbox`` also works where the
caller's thread already runs one, as a notebook's does.
"""

from __future__ import annotations

import asyncio
import atexit
import concurrent.futures
import contextlib
import logging
import math
import os
import threading
import warnings
from collections.abc import Coroutine, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Self
from urllib.parse import urlsplit

from chutes_sandboxes import hints, plans
from chutes_sandboxes.client import tee_from_environ
from chutes_sandboxes.credentials import (
    BEARER_GRAMMAR,
    HOLDER,
    KEY_ENV,
    TOKEN_ENV,
    URL_ENV,
    CredentialHolder,
    environ_bearer,
)
from chutes_sandboxes.errors import ChutesRequestError, ChutesSandboxError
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
    """A direct sandbox whose commands run in the image's own working directory. ``workdir`` is
    that directory once ``locate`` has asked for it."""

    workdir: str | None = None

    @property
    def _directory(self) -> str:
        return self.workdir or "/"

    def _compile_plan(self) -> dict[str, Any]:
        rules = plans.verifiers_rules(self.config.allow, [])
        return plans.validate(
            plans.make_plan(None, plans.narrow(rules, plans.egress_from_environ()), None)
        )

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
        """Delete the sandbox and check nothing."""
        await shielded(self._delete())

    @property
    def gone(self) -> bool:
        """Whether no sandbox of this lifecycle is known to run."""
        return self.sandbox_id is None or self._deleted

    async def release(self) -> None:
        """Close the connections."""
        if self._client is not None:
            with contextlib.suppress(Exception):
                await self._client.aclose()


class _Portal:
    """An event loop in a daemon thread, and calls into it from synchronous code."""

    def __init__(self) -> None:
        self._loop = InlineNamesLoop()
        self._pending: set[concurrent.futures.Future[None]] = set()
        self._thread = threading.Thread(target=self._serve, name="chutes-sandbox", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_forever()
        finally:
            self._loop.close()

    def call[T](self, coro: Coroutine[Any, Any, T]) -> T:
        """``coro``'s result. An exception raised here meanwhile (Ctrl-C) cancels it, waits for
        what it does then (a killed command, a deleted sandbox) and is raised after."""
        started: concurrent.futures.Future[asyncio.Task[T]] = concurrent.futures.Future()
        ended: concurrent.futures.Future[None] = concurrent.futures.Future()

        def begin() -> None:
            task = self._loop.create_task(coro)
            task.add_done_callback(lambda _task: end())
            started.set_result(task)

        def end() -> None:
            self._pending.discard(ended)
            ended.set_result(None)

        self._pending.add(ended)
        self._loop.call_soon_threadsafe(begin)
        try:
            self._wait(ended)
        except BaseException:
            task = started.result()
            self._loop.call_soon_threadsafe(task.cancel)
            self._wait(ended)
            if not task.cancelled():
                task.exception()  # read, so asyncio logs nothing about it
            raise
        return started.result().result()

    @staticmethod
    def _wait(future: concurrent.futures.Future[None]) -> None:
        while True:
            try:
                return future.result(timeout=_WAKE_SECONDS)
            except TimeoutError:
                continue

    @property
    def busy(self) -> bool:
        """Whether a call its caller stopped waiting for has not ended yet."""
        return bool(self._pending)

    def settle(self, seconds: float) -> None:
        """Wait for every such call, at most ``seconds``."""
        concurrent.futures.wait(list(self._pending), timeout=seconds)

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=10)


# The sandboxes not yet deleted: deleted when the program ends.
_OPEN: set[Sandbox] = set()
_EXIT_WAIT_SECONDS = 60.0


@atexit.register
def _close_open() -> None:
    for sandbox in list(_OPEN):
        LOG.warning(
            "%r was still open when the program ended and is deleted now. Use `with Sandbox(...)`"
            " or close() to delete a sandbox as soon as you are done with it",
            sandbox,
        )
        try:
            sandbox._portal.settle(_EXIT_WAIT_SECONDS)
            sandbox._finish()
        except ChutesSandboxError as exc:
            LOG.error("%r: %s", sandbox, exc)


def _endpoint(url: str | None) -> str:
    """The sandbox API's base URL, from ``url`` or ``CHUTES_SANDBOX_URL``."""
    value = os.environ.get(URL_ENV) if url is None else url
    how = f"set {URL_ENV}, or pass url=, to your site's sandbox API, such as {hints.SITE_API_URL}"
    if not value:
        raise ChutesRequestError("invalid_request", f"no sandbox API address: {how}")
    value = value.rstrip("/")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ChutesRequestError("invalid_request", f"{value!r} is not an http(s) address: {how}")
    if parts.path.endswith("/v1"):
        raise ChutesRequestError(
            "invalid_request",
            f"leave /v1 off the sandbox API address: {value.removesuffix('/v1')}",
        )
    return value


def _credentials(token: str | None, base_url: str) -> CredentialHolder:
    """The holder of the bearer: ``token`` in one of its own, else the process's, which reads
    ``CHUTES_SANDBOX_TOKEN`` or ``CHUTES_VMS_API_KEY``."""
    value = (HOLDER.token() or environ_bearer()) if token is None else token
    how = f"create one at {hints.token_page(base_url)} and set {TOKEN_ENV} to it, or pass token="
    if not value:
        raise ChutesRequestError("unauthorized", f"no sandbox token: {how}")
    if not BEARER_GRAMMAR.match(value):
        given = "the token passed as token="
        if token is None:
            given = f"the token in {TOKEN_ENV if os.environ.get(TOKEN_ENV) else KEY_ENV}"
        raise ChutesRequestError(
            "unauthorized",
            f"{given} is not a token (it holds a space or a line break, or is too long): {how}",
        )
    if token is None:
        return HOLDER
    holder = CredentialHolder()
    holder.set_token(token)
    return holder


class Sandbox:
    """A single-use sandbox in a confidential VM of its own, started here and deleted by
    ``close()`` or at the end of its ``with`` block.

    ``image`` is a name such as ``python:3.12-slim`` or the reference of an image of yours.
    ``allow`` lists the host names the sandbox may reach on ports 80 and 443 (``pypi.org``,
    ``*.example.org``); it reaches none by default. ``url`` and ``token`` default to
    ``CHUTES_SANDBOX_URL`` and ``CHUTES_SANDBOX_TOKEN``. The sandbox lives for two hours at most.

    Every failure is a ``chutes_sandboxes.errors.ChutesSandboxError``. A command's non-zero exit
    code is a result, not a failure."""

    def __init__(
        self,
        image: str,
        *,
        allow: Sequence[str] = (),
        url: str | None = None,
        token: str | None = None,
    ) -> None:
        if isinstance(allow, str):
            raise ChutesRequestError(
                "egress_policy_invalid", f"allow is a list of host names: allow=[{allow!r}]"
            )
        base_url = _endpoint(url)
        self._lifecycle = _Lifecycle(
            _Config(image=image, allow=tuple(allow), api_url=base_url, tee=tee_from_environ()),
            holder=_credentials(token, base_url),
        )
        self._closed = False
        self._portal = _Portal()
        _OPEN.add(self)
        try:
            self._portal.call(self._lifecycle.start())
        except BaseException as exc:
            self._abandon(exc)
            raise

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
        signal exits 128 plus the signal's number."""
        self._require_open()
        if isinstance(command, str):
            argv = ["sh", "-c", command]
        else:
            argv = list(command)
        if not argv or not all(isinstance(arg, str) for arg in argv):
            raise TypeError("command is a string, or a list of strings that names a program first")
        if timeout is not None and not timeout > 0:
            raise ValueError("timeout is a number of seconds above 0")
        seconds = None if timeout is None else math.ceil(min(timeout, DEFAULT_LIFETIME))
        result = self._portal.call(self._lifecycle.execute(argv, {}, timeout=seconds))
        if hint := self._lifecycle.network_hint(result, "allow=['pypi.org']"):
            warnings.warn(hint, stacklevel=2)
        return result

    def write(self, path: str, data: str | bytes) -> None:
        """Write ``data`` (a string as UTF-8) to the file ``path``, with its directories. A
        relative path is in the directory commands run in."""
        self._require_open()
        body = data.encode() if isinstance(data, str) else bytes(data)
        self._portal.call(self._lifecycle.put(path, body))

    def read(self, path: str) -> bytes:
        """The bytes of the file ``path``; a relative path is in the directory commands run in."""
        self._require_open()
        return self._portal.call(self._lifecycle.read(path))

    def close(self) -> None:
        """Delete the sandbox, then check its final transcript and attestation: a failed check is
        raised here. Closing it again does nothing."""
        if not self._closed:
            self._finish()

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        if error is None:
            self.close()
        elif not self._closed:
            self._abandon(error)

    def _abandon(self, error: BaseException) -> None:
        """Delete the sandbox because of ``error``, which the caller sees: a failed check is a note
        on it. After Ctrl-C nothing is checked, so nothing but the delete is waited for."""
        try:
            if isinstance(error, KeyboardInterrupt):
                self._finish(check=False)
            else:
                self._finish()
        except ChutesSandboxError as failed:
            if failed is not error:
                error.add_note(f"while the sandbox was closed: {failed}")

    def _finish(self, *, check: bool = True) -> None:
        """Delete the sandbox and, with ``check``, hold it to its final transcript and attestation.
        One whose delete failed or was cut short is tried again when the program ends."""
        self._closed = True
        end = self._lifecycle.teardown() if check else self._lifecycle.discard()
        try:
            self._portal.call(end)
        finally:
            if self._lifecycle.gone and not self._portal.busy:
                _OPEN.discard(self)
                self._portal.call(self._lifecycle.release())
                self._portal.close()

    def _require_open(self) -> None:
        if self._closed:
            raise ChutesRequestError(
                "sandbox_not_running",
                "this sandbox is closed and cannot be used again: create another",
                sandbox_id=self._lifecycle.sandbox_id,
            )
