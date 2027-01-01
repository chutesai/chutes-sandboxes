"""``chutes-sandboxes login`` and ``logout``: a key of this computer's own for vms.chutes.ai.

A person approves a code in a browser that is signed in there (RFC 8628 with PKCE). The key has the
scope ``sandbox`` alone and lasts 30 days. It is never printed.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import hashlib
import json
import os
import re
import secrets
import socket
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx

from chutes_sandboxes import credentials
from chutes_sandboxes.client import default_transport
from chutes_sandboxes.credentials import (
    COMMAND,
    KEY_FILE,
    SCOPE,
    SITE_API_URL,
    URL_ENV,
    VMS_API_KEY,
)
from chutes_sandboxes.kept import Record, Say
from chutes_sandboxes.lifecycle import shielded

SITE = SITE_API_URL.removesuffix("/api/sandbox")
APPROVAL_PAGE = f"{SITE}/account/api-keys/approve/"
KEYS_PAGE = f"{SITE}/account/#api-keys"
LIFETIME_DAYS = 30
USER_CODE = re.compile(r"[A-Z2-9]{4}-[A-Z2-9]{4}")
HOST_CHARACTERS = 60  # the site takes a device's name of 80
SLOWER_SECONDS = 5  # RFC 8628, section 3.5
STOP_SECONDS = 5.0  # how long a stopped login waits for the answer on its way
# The site makes the key as it answers a poll, so one whose answer was lost may be alive.
MAY_BE_LOST = f"If you have approved the code, revoke its key at {KEYS_PAGE}"


class LoginFailed(Exception):
    """``code`` is the site's own, or one of the client's. ``status`` is the answer's, ``None``
    without a usable one."""

    def __init__(self, code: str, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.code, self.status = code, status


def _unusable(what: str) -> LoginFailed:
    return LoginFailed("unusable_answer", f"{SITE} gave {what}, so the sign-in was stopped")


def _site() -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=SITE, timeout=30, transport=default_transport())


async def _ask(http: httpx.AsyncClient, method: str, path: str, **sent: Any) -> dict[str, Any]:
    """The site's answer. Its refusal, and an answer that never came, are ``LoginFailed``."""
    try:
        answer = await http.request(method, f"/api/v1{path}", **sent)
    except httpx.HTTPError as exc:
        raise LoginFailed(
            "transport_error", f"{SITE} did not answer ({type(exc).__name__}). Try again"
        ) from None
    try:
        body = answer.json()
        if answer.status_code < 400:
            return dict(body)
        code, message = str(body["error"]["code"]), str(body["error"]["message"])
    except (ValueError, KeyError, TypeError, RecursionError):
        status = answer.status_code if answer.status_code >= 400 else None
        code, message = "unusable_answer", f"{SITE} answered with status {answer.status_code}"
        raise LoginFailed(code, f"{message}. Try again", status=status) from None
    raise LoginFailed(code, message, status=answer.status_code)


async def login(
    say: Say, *, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
) -> dict[str, Any]:
    """Have a person approve a key and save it: its public facts and its ``file``."""
    given = os.environ.get(URL_ENV)
    if given and given.rstrip("/") != SITE_API_URL:
        raise LoginFailed(
            "invalid_request",
            f"login signs in to vms.chutes.ai, and {URL_ENV} names another address. Unset it first",
        )
    Record.check_folder()  # before a person approves a key that could not be kept
    credentials.check_key_folder()
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    host = "".join(c for c in socket.gethostname() if c.isprintable())[:HOST_CHARACTERS]
    async with _site() as http:
        device = await _ask(
            http,
            "POST",
            "/auth/device",
            json={
                "code_challenge": challenge.decode().rstrip("="),
                "device_name": f"{host or 'computer'} {COMMAND}",
                "scopes": [SCOPE],
                "lifetime_days": LIFETIME_DAYS,
            },
        )
        try:
            code, page = str(device["user_code"]), device["verification_uri"]
            wait, lasts = max(1, int(device["interval"])), int(device["expires_in"])
            proof = {"device_code": str(device["device_code"]), "code_verifier": verifier}
        except (KeyError, TypeError, ValueError):
            raise _unusable("no sign-in code") from None
        if page != APPROVAL_PAGE:
            raise _unusable("another approval page than its own")
        if not USER_CODE.fullmatch(code):
            raise _unusable("no sign-in code")
        say(f"Open {page} and approve the code {code}")
        say(f"Waiting for the approval. The code ends in {lasts // 60} minutes")
        answer = await _approved(http, proof, wait, lasts, sleep, say)
        return await _kept(http, answer, say)


async def _approved(
    http: httpx.AsyncClient,
    proof: dict[str, str],
    wait: float,
    lasts: float,
    sleep: Callable[[float], Awaitable[None]],
    say: Say,
) -> dict[str, Any]:
    """The site's answer once the code is approved. It gives the key out once, so a lost
    connection, a 429 and a 5xx are asked again until the code ends."""
    ends, waited, lost = time.monotonic() + lasts, 0.0, False
    while waited < lasts and time.monotonic() < ends:
        try:
            await sleep(wait)
        except asyncio.CancelledError:
            if lost:
                say(MAY_BE_LOST)
            raise
        waited += wait
        try:
            return await _polled(http, proof, lost, say)
        except LoginFailed as exc:
            if exc.code == "slow_down":
                wait += SLOWER_SECONDS
            elif exc.code == "access_denied":
                text = "the sign-in was refused in the browser"
                raise LoginFailed(exc.code, text, status=exc.status) from None
            elif exc.code == "expired_token":
                break
            elif exc.code == "invalid_grant" and lost:
                raise LoginFailed(
                    exc.code,
                    f"the approved key was lost on its way. Revoke it at {KEYS_PAGE} and run "
                    f"{COMMAND} login again",
                    status=exc.status,
                ) from None
            elif exc.code != "authorization_pending" and not _passes(exc.status):
                raise
            lost = lost or _unknown(exc.status)
    text = f"the code has ended. Run {COMMAND} login again"
    raise LoginFailed("expired_token", f"{text}. {MAY_BE_LOST}" if lost else text)


async def _polled(
    http: httpx.AsyncClient, proof: dict[str, str], lost: bool, say: Say
) -> dict[str, Any]:
    """One question for the key. When it is cancelled, a key that still arrives is revoked.
    ``lost``: an earlier answer may have had it."""
    asked = asyncio.ensure_future(_ask(http, "POST", "/auth/device/token", json=proof))
    try:
        return await asyncio.shield(asked)
    except asyncio.CancelledError:

        async def undone() -> None:
            key, unknown = None, lost
            try:
                async with asyncio.timeout(STOP_SECONDS):
                    key = (await asked).get("api_key")
            except TimeoutError:
                unknown = True
            except LoginFailed as exc:
                unknown = lost or _unknown(exc.status)
            if isinstance(key, str) and VMS_API_KEY.fullmatch(key):
                await _undo(http, key, say)
            elif unknown:
                say(MAY_BE_LOST)

        await shielded(undone())
        raise


def _unknown(status: int | None) -> bool:
    """Whether the site may have given the key out in an answer that did not arrive."""
    return status is None or status >= 500


def _passes(status: int | None) -> bool:
    return status == 429 or _unknown(status)


async def _kept(http: httpx.AsyncClient, answer: dict[str, Any], say: Say) -> dict[str, Any]:
    """Save the key. One that can't be used or saved is revoked: nobody else has it."""
    key = answer.get("api_key")
    if not isinstance(key, str) or not VMS_API_KEY.fullmatch(key):
        raise _unusable("no key")
    try:
        scopes, expires = list(answer["key"]["scopes"]), str(answer["key"]["expires_at"])
        if SCOPE not in scopes:
            raise _unusable("a key that can't be used for sandboxes")
        if not _in_time(expires):
            raise _unusable("a key that has already ended, or whose end can't be read")
        facts = {"scopes": scopes, "expires_at": expires, "username": answer.get("username")}
        path = credentials.save_key({"api_key": key, **facts})
    except BaseException as exc:
        await shielded(_undo(http, key, say))
        if isinstance(exc, KeyError | TypeError):
            raise _unusable("no key") from None
        raise
    return {**facts, "file": str(path)}


def _in_time(expires: str) -> bool:
    try:
        return datetime.datetime.fromisoformat(expires) > datetime.datetime.now(datetime.UTC)
    except (ValueError, TypeError):  # no time, or one without a zone
        return False


async def _undo(http: httpx.AsyncClient, key: str, say: Say) -> None:
    """Revoke a key that is not kept, or say where the user can."""
    try:
        await _revoke(http, key)
    except LoginFailed:
        say(f"The approved key could not be revoked. Revoke it at {KEYS_PAGE}")


async def _revoke(http: httpx.AsyncClient, key: str) -> None:
    try:
        headers = {"Authorization": f"Bearer {key}"}
        await _ask(http, "DELETE", "/keys/current", headers=headers)
    except LoginFailed as exc:
        if exc.status != 401:  # it has ended or is revoked already
            raise


def _key_of(path: Path) -> str | None:
    """The key in the file, also one that ``saved_key`` refuses, such as one that others can
    read."""
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError, RecursionError):
        if path.is_file():
            key = json.loads(path.read_text())["api_key"]
            if isinstance(key, str) and VMS_API_KEY.fullmatch(key):
                return key
    return None


async def logout() -> str:
    """Revoke the saved key and remove its file, and say what was done. The file stays when the
    site can't be reached."""
    path = credentials.folder() / KEY_FILE
    if not os.path.lexists(path):
        return "there is no saved key on this computer"
    key = _key_of(path)
    if key is None:
        credentials.forget_key()
        return (
            f"The key in {path} can't be read, so its file is removed and the key is not revoked. "
            f"Revoke it at {KEYS_PAGE}"
        )
    async with _site() as http:
        await _revoke(http, key)
    if _key_of(path) == key:  # a login may have saved another one meanwhile
        credentials.forget_key()
    return "Signed out. The key is revoked and removed"
