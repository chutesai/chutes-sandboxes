"""Bearer custody and the secret-env guard (SL-03).

The bearer comes from, in order: a process-local holder (the hosted runner and the seeding tool),
then ``CHUTES_SANDBOX_TOKEN`` (const), then, when that is unset or empty, ``CHUTES_VMS_API_KEY``
(``KEY_ENV``). Either variable may hold a sandbox token (``vsbx1.``) or a vms API key
(``cvk_<16 hex>_<43 base64url>``, ``VMS_API_KEY``): the client checks only the SL-03 grammar and
never a prefix, and the site tells the two apart. It is never a config field, and never appears in a
URL, ``repr``, log or exception text; ``RedactingFilter`` also redacts any text shaped like a vms API
key.

The guard (``refuse_secret_env``) runs on every env mapping before it is sent:
  (a) the active bearer: a value equal to it or containing it is refused at any length, and
      ``CHUTES_SANDBOX_ENV_ALLOW`` does not exempt it;
  (b) ambient secrets: values of host variables whose names match ``*KEY*``, ``*TOKEN*``,
      ``*SECRET*`` or ``*PASSWORD*`` (case-insensitive) and are not listed in
      ``CHUTES_SANDBOX_ENV_ALLOW``; refused when equal or contained, only for secrets of at least
      8 characters;
  (c) registered secrets (the provider key in the hosted child), checked like (a);
  (d) the vms API key in ``CHUTES_VMS_API_KEY``, checked like (a) whether or not it is the active
      bearer.
The refusal names the variable, never the value.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from collections.abc import Iterable, Mapping
from typing import Any

TOKEN_ENV = "CHUTES_SANDBOX_TOKEN"  # noqa: S105 - a variable name, not a value
KEY_ENV = "CHUTES_VMS_API_KEY"  # read when TOKEN_ENV is unset or empty
URL_ENV = "CHUTES_SANDBOX_URL"
ALLOW_ENV = "CHUTES_SANDBOX_ENV_ALLOW"
CAPACITY_WAIT_ENV = "CHUTES_SANDBOX_CAPACITY_WAIT"
MAX_CAPACITY_WAIT_SECONDS = 3600.0
BEARER_GRAMMAR = re.compile(r"^[\x21-\x7E]{1,256}\Z")
# The site's vms API key (its BE accepts it on the sandbox routes beside sandbox tokens).
VMS_API_KEY = re.compile(r"cvk_[0-9a-f]{16}_[A-Za-z0-9_-]{43}")
# The beginning of a sandbox token or a vms API key, in any case: a host name is lower-cased.
BEARER_START = re.compile(r"vsbx1\.|cvk_[0-9a-f]", re.IGNORECASE)
SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD", re.IGNORECASE)
AMBIENT_FLOOR = 8
# Harbor's template pattern (hb:utils/env.py:4, 0.24.0 and 0.25.0); a pinned test asserts equality.
HARBOR_TEMPLATE_PATTERN = r"\$\{([^}:]+)(?::-(.*))?\}"
_TEMPLATE = re.compile(HARBOR_TEMPLATE_PATTERN)


class SecretEnvRefused(Exception):
    """An env value would carry a secret. ``name`` is the variable and ``holders`` the host
    variables that hold the same secret; the value is never kept."""

    def __init__(self, name: str, reason: str, *, holders: Iterable[str] = ()) -> None:
        super().__init__(f"env variable {name!r} refused: {reason}")
        self.name = name
        self.reason = reason
        self.holders = tuple(holders)


class BearerUnavailable(Exception):
    """No bearer: neither the holder, ``CHUTES_SANDBOX_TOKEN`` nor ``CHUTES_VMS_API_KEY`` is set,
    or it is malformed."""


class _Secret:
    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "<secret>"

    __str__ = __repr__


class CredentialHolder:
    """Process-local credential holder (the hosted runner child and the seeding tool)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._token: _Secret | None = None
        self._extra: list[_Secret] = []
        self.source: str | None = None

    def set_token(self, token: str, *, source: str | None = None) -> None:
        """``source``: the variable the token was read from, if any, which messages name."""
        if not BEARER_GRAMMAR.match(token):
            raise BearerUnavailable("bearer does not match the SL-03 grammar")
        with self._lock:
            self._token = _Secret(token)
            self.source = source

    def clear(self) -> None:
        with self._lock:
            self._token = None
            self._extra = []
            self.source = None

    def token(self) -> str | None:
        with self._lock:
            return self._token.reveal() if self._token else None

    def register_secret(self, value: str) -> None:
        """Register a further secret the guard checks like the bearer ((c) of the module
        docstring)."""
        if value:
            with self._lock:
                self._extra.append(_Secret(value))

    def registered_secrets(self) -> list[str]:
        with self._lock:
            return [s.reveal() for s in self._extra]

    def __repr__(self) -> str:
        return "CredentialHolder(<redacted>)"


HOLDER = CredentialHolder()


def environ_bearer(environ: Mapping[str, str] | None = None) -> str | None:
    """The bearer the environment gives: ``CHUTES_SANDBOX_TOKEN``, else (unset or empty)
    ``CHUTES_VMS_API_KEY``; ``None`` when neither is set. Not checked against the grammar."""
    source = os.environ if environ is None else environ
    return source.get(TOKEN_ENV) or source.get(KEY_ENV) or None


def bearer_name(
    holder: CredentialHolder | None = None, environ: Mapping[str, str] | None = None
) -> str | None:
    """The variable the active bearer comes from: the holder's ``source``, else the environment's.
    ``None`` when a holder was given it without one, or there is no bearer."""
    holder = HOLDER if holder is None else holder
    if holder.token() is not None:
        return holder.source
    source = os.environ if environ is None else environ
    return next((name for name in (TOKEN_ENV, KEY_ENV) if source.get(name)), None)


def active_bearer(
    holder: CredentialHolder | None = None, environ: Mapping[str, str] | None = None
) -> str:
    holder = HOLDER if holder is None else holder
    token = holder.token()
    if token is None:
        token = environ_bearer(environ)
    if not token or not BEARER_GRAMMAR.match(token):
        raise BearerUnavailable(
            f"set {TOKEN_ENV} or {KEY_ENV} (or the process holder) to a valid bearer"
        )
    return token


def capacity_wait_seconds(value: Any, *, source: str = "capacity wait") -> float:
    """A capacity wait in seconds, 0-3600: a number or its decimal text. Anything
    else (a bool, a negative or larger value, non-numeric text) raises ``ValueError``."""
    if isinstance(value, bool):
        raise ValueError(f"{source} must be a number of seconds 0-3600")
    try:
        seconds = float(value.strip() if isinstance(value, str) else value)
    except (TypeError, ValueError):
        raise ValueError(f"{source} must be a number of seconds 0-3600") from None
    if not 0.0 <= seconds <= MAX_CAPACITY_WAIT_SECONDS:
        raise ValueError(f"{source} must be a number of seconds 0-3600")
    return seconds


def capacity_wait_from_environ(environ: Mapping[str, str] | None = None) -> float | None:
    """``CHUTES_SANDBOX_CAPACITY_WAIT`` parsed and checked, or ``None`` when unset or empty."""
    source = os.environ if environ is None else environ
    raw = source.get(CAPACITY_WAIT_ENV)
    if raw is None or raw.strip() == "":
        return None
    return capacity_wait_seconds(raw, source=CAPACITY_WAIT_ENV)


def allowed_names(environ: Mapping[str, str] | None = None) -> set[str]:
    source = os.environ if environ is None else environ
    raw = source.get(ALLOW_ENV, "")
    return {name.strip() for name in raw.split(",") if name.strip()}


def ambient_secrets(environ: Mapping[str, str] | None = None) -> list[tuple[str, str]]:
    """(name, value) of host variables that look secret, are not allowed and reach the floor."""
    source = os.environ if environ is None else environ
    allowed = allowed_names(source)
    out = []
    for name, value in source.items():
        if name in allowed or not SECRET_NAME.search(name):
            continue
        if value and len(value) >= AMBIENT_FLOOR:
            out.append((name, value))
    return out


def refuse_secret_env(
    env: Mapping[str, Any] | None,
    *,
    bearer: str | None,
    registered: Iterable[str] = (),
    environ: Mapping[str, str] | None = None,
) -> None:
    """Raise ``SecretEnvRefused`` naming the first offending variable; otherwise return."""
    if not env:
        return
    source = os.environ if environ is None else environ
    key = source.get(KEY_ENV)
    always = [s for s in ([bearer] if bearer else []) + list(registered) + [key] if s]
    ambient = ambient_secrets(environ)
    for name, raw in env.items():
        value = "" if raw is None else str(raw)
        for secret in always:
            if secret in value:
                raise SecretEnvRefused(str(name), "contains the active credential")
        holders = [holder for holder, secret in ambient if secret in value]
        if holders:
            raise SecretEnvRefused(str(name), "contains a host secret", holders=holders)


def template_names(value: str) -> list[str]:
    """Names referenced by a Harbor ``${NAME}`` / ``${NAME:-default}`` template (full match)."""
    match = _TEMPLATE.fullmatch(value.strip()) if isinstance(value, str) else None
    return [match.group(1)] if match else []


def refuse_secret_templates(
    env: Mapping[str, str] | None, environ: Mapping[str, str] | None = None
) -> None:
    """The constructor's name-based check of ``${NAME}`` templates (no floor)."""
    allowed = allowed_names(environ)
    for key, value in (env or {}).items():
        for name in template_names(value):
            if SECRET_NAME.search(name) and name not in allowed:
                raise SecretEnvRefused(str(key), f"templates the secret-looking variable {name}")


class RedactingFilter(logging.Filter):
    """Redacts ``Authorization`` header values and configured canaries from log records."""

    _AUTH = re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?)(bearer\s+)?[^\s'\",}]+")

    def __init__(self, canaries: Iterable[str] = ()) -> None:
        super().__init__()
        self.canaries = [c for c in canaries if c]

    def _clean(self, text: str) -> str:
        text = self._AUTH.sub(r"\1<redacted>", text)
        text = VMS_API_KEY.sub("<redacted>", text)
        for canary in self.canaries:
            text = text.replace(canary, "<redacted>")
        return text

    clean = _clean

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a broken record is still redacted, not dropped
            message = str(record.msg)
        record.msg = self._clean(message)
        record.args = None
        # A handler's formatter appends the traceback and stack: render them here, redacted,
        # so no formatter can append the raw text.
        if record.exc_info:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
            record.exc_info = None
        if record.exc_text:
            record.exc_text = self._clean(record.exc_text)
        if record.stack_info:
            record.stack_info = self._clean(record.stack_info)
        return True
