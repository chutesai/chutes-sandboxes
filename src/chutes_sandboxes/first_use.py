"""Find the image a sandbox names, and import it when the account does not have it yet.

``Sandbox``, ``ChutesRuntime``, the Harbor environment and the command line name an image as Docker
does. ``usable_image`` looks the name up in ``GET /v1/images`` and has the sandbox API import a
missing Docker Hub or GHCR image. The API reads a tag once, at the import, and keeps the digest:
every later sandbox of that name starts from it, until ``chutes-sandboxes images import`` reads the
tag again.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import threading
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from typing import Any

from chutes_sandboxes import hints
from chutes_sandboxes.client import (
    IMAGE_POLL_SECONDS,
    IMAGE_WAIT_SECONDS,
    RATE_LIMITED,
    ApiError,
    ImageJobFailed,
    SandboxClient,
    TransportFailure,
)
from chutes_sandboxes.errors import ChutesPlatformFault, ChutesRequestError, ChutesSandboxError
from chutes_sandboxes.reference import InvalidReference, parse

LOG = logging.getLogger("chutes_sandboxes.first_use")
# How often an import refused for the account's two running ones is sent again, and how often a
# sandbox looks whether another one of this process is done with the import they share.
SLOT_POLL_SECONDS = 10.0
TURN_POLL_SECONDS = 0.5
ACTIVE_JOBS = "active_jobs"  # the API's name for the quota of two running imports
Say = Callable[[str], object]


def listed_image(image: str, rows: Iterable[Mapping[str, Any]]) -> str | None:
    """The reference a create sends for ``image`` when ``rows`` (``GET /v1/images``) hold it, else
    ``None``: the newest import of that very name, as the API resolves it. A digest reference goes
    as given. A tag the account holds only as ``name:tag@sha256:...`` is that digest, when there is
    one. A name without a tag is ``:latest``, else the repository's one digest; more than one is
    ``image_ambiguous``."""
    wanted = parse(image)
    tag = wanted.tag if not wanted.digest and ":" in image.rsplit("/", 1)[-1] else None
    exact: list[Mapping[str, Any]] = []
    others: dict[str, Mapping[str, Any]] = {}
    for row in rows:
        try:
            source = parse(str(row.get("source_reference")))
        except InvalidReference:
            continue
        if source == wanted:
            exact.append(row)
        elif source.repository == wanted.repository and tag in (None, source.tag):
            others[str(row["manifest_digest"])] = row
    if exact:
        newest = max(exact, key=lambda row: int(row.get("import_id") or 0))
        return image if wanted.digest else _by_digest(newest)
    if wanted.digest:
        return _by_digest(others[wanted.digest]) if wanted.digest in others else None
    if len(others) > 1 and tag is None:
        names = sorted(
            f"{str(row['source_reference']).split('@')[0]}@{digest}"
            for digest, row in others.items()
        )
        raise ChutesRequestError(
            "image_ambiguous",
            f"{image!r} names {len(names)} of your images. Write the tag, as in "
            f"{' or '.join(names[: hints.IMAGES_NAMED])}",
        )
    return _by_digest(*others.values()) if len(others) == 1 else None


def _by_digest(row: Mapping[str, Any]) -> str:
    return f"{row['repository']}@{row['manifest_digest']}"


async def usable_image(client: SandboxClient, image: str, *, say: Say = LOG.warning) -> str:
    """The reference a create sends for ``image``, imported first when the account does not have
    it. ``say`` takes what the user is told meanwhile. The default is a warning, which Python shows
    without any logging set up. A digest the user named is never replaced."""
    if image.startswith(hints.OWN_PREFIX):
        return image
    try:
        wanted = parse(image)
    except InvalidReference:
        raise ChutesRequestError("image_not_allowed", hints.unknown_image(image)) from None
    shared = _shared_import(client, str(wanted))
    looked = shared.ends
    try:
        rows = await client.list_images()
        if (listed := listed_image(image, rows)) is not None:
            return listed
        if wanted.domain not in hints.IMPORT_REGISTRIES:
            raise ChutesRequestError("image_not_allowed", hints.unknown_image(image, rows))
        job = await shared.admitted(client, str(wanted), looked, say)
    except (ApiError, TransportFailure) as exc:
        raise _failed(exc, client) from None
    except ImageJobFailed as exc:
        raise hints.failed_import(exc, str(wanted)) from None
    except TimeoutError:
        raise ChutesPlatformFault(
            "image_import_failed",
            f"{wanted} is still being imported after "
            f"{IMAGE_WAIT_SECONDS / 60:.0f} minutes. Try again later",
        ) from None
    # A job without an id is an image found meanwhile, whose reference is the one to send.
    return image if wanted.digest and "id" in job else str(job["reference"])


def _failed(exc: ApiError | TransportFailure, client: SandboxClient) -> ChutesSandboxError:
    if isinstance(exc, ApiError) and exc.details.get("quota") == "private_images":
        return ChutesRequestError(exc.error_code, hints.IMAGES_FULL, request_id=exc.request_id)
    refused, code, message = hints.failed_read(exc, "finding or importing the image", client)
    kind = ChutesRequestError if refused else ChutesPlatformFault
    return kind(code, message, request_id=getattr(exc, "request_id", None))


class _Import:
    """An image's import, which the sandboxes of this process that need it share: its job as last
    read, how often it has ended, and the error of its last end. The one that holds ``turn`` follows
    it for all. That is a thread's lock, because each ``Sandbox`` has an event loop of its own."""

    def __init__(self) -> None:
        self.turn = threading.Lock()
        self.job: dict[str, Any] | None = None
        self.ends = 0
        self.error: Exception | None = None

    def _keep(self, job: dict[str, Any]) -> None:
        self.job = job

    async def admitted(
        self, client: SandboxClient, name: str, looked: int, say: Say
    ) -> dict[str, Any]:
        """The admitted job. ``looked`` is ``ends`` from before the account's images were read: an
        end since then is the answer, else this one follows the import itself. When the one that
        follows it is cancelled, the next goes on with the same job."""
        async with _held(self.turn):
            if self.ends == looked:
                await self._follow(client, name, say)
            if self.error is not None:
                raise self.error
            assert self.job is not None
            return self.job

    async def _follow(self, client: SandboxClient, name: str, say: Say) -> None:
        if self.job is not None and self.job["state"] in ("admitted", "failed"):
            self.job = None
        self.error = None
        try:
            if self.job is None:
                say(f"importing {name}: your account does not have it yet")
                self.job = await _started(client, name, say)
            done = self.job
            if "id" in done:
                done = await client.wait_image(
                    done["id"], poll_seconds=IMAGE_POLL_SECONDS, on_update=self._keep
                )
            say(f"imported {name}: {done['reference'].split('@')[1]}")
        except asyncio.CancelledError:
            if self.job is not None:
                state = f"{hints.IMAGES} status {self.job['id']}"
                say(f"the import of {name} goes on. Its state: {state}")
            raise
        except (ApiError, TransportFailure, ImageJobFailed, TimeoutError) as exc:
            if isinstance(exc, ApiError):
                self.job = None  # the API may not know the job any more
            self.error = exc
        self.ends += 1


# By process: a lock that another thread held at a fork stays held in the child.
_IMPORTS: dict[tuple[int, str, str, str], _Import] = {}
_SLOTS: dict[int, threading.Lock] = {}


def _shared_import(client: SandboxClient, name: str) -> _Import:
    account = hashlib.sha256(client.bearer().encode()).hexdigest()
    return _IMPORTS.setdefault((os.getpid(), client.base_url, account, name), _Import())


@contextlib.asynccontextmanager
async def _held(lock: threading.Lock) -> AsyncIterator[None]:
    while not lock.acquire(blocking=False):
        await asyncio.sleep(TURN_POLL_SECONDS)
    try:
        yield
    finally:
        lock.release()


async def _started(client: SandboxClient, name: str, say: Say) -> dict[str, Any]:
    """``name``'s import job. An account runs two at a time: a start refused for that is sent
    again, by one sandbox of this process at once. After a wait it looks for the image first, which
    another process may have imported: each import takes one of the account's places. An image found
    is an admitted job without an id."""
    told = False
    deadline = client._now() + IMAGE_WAIT_SECONDS
    slot = _SLOTS.setdefault(os.getpid(), threading.Lock())
    waited = slot.locked()
    async with _held(slot):
        while True:
            try:
                if waited and (listed := listed_image(name, await client.list_images())):
                    return {"state": "admitted", "reference": listed}
                return await client.import_image(name, raise_quota=ACTIVE_JOBS)
            except ApiError as exc:
                full = exc.details.get("quota") == ACTIVE_JOBS
                if not (full or exc.error_code == RATE_LIMITED) or client._now() >= deadline:
                    raise
            if full and not told:
                say(f"{name} waits until one of your two running imports has ended")
                told = True
            await client._sleep(SLOT_POLL_SECONDS)
            waited = True
