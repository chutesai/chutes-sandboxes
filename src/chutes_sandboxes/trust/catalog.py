"""The catalog statement ``chutes.sandbox-task-list-statement.v1``: the signed statement over the
task list ``GET /v1/sets`` serves.

**Envelope.** ``{"payload": base64(payload bytes), "signature": base64(signature bytes)}``, with
exactly these two keys: the site's connection-catalog envelope. Each member decodes to at most
2 MiB. The signature is ECDSA P-256 SHA-256 (DER), Ed25519 or RSA PKCS#1 v1.5 SHA-256 over the
raw payload bytes, by the publisher key's type.

**Payload.** Canonical JSON (sorted keys, compact, ASCII, integers only), no trailing newline::

    {"audience": "<the stack's origin>", "environment": "vms",
     "expires_at": <unix s>, "issued_at": <unix s>,
     "schema": "chutes.sandbox-task-list-statement.v1", "sequence": <1 .. 2^31-1>,
     "sets": [{"excluded": <len(excluded_tasks)>, "grading_mode", "harness", "set_id",
               "tasks": <len(tasks)>}, ...],             # per set, in the file's order
     "task_list": {"bytes", "reviewed_at", "schema", "sha256", "source_commit"}}

``verify_statement`` applies the API's statement checks in the API's order: the envelope, the
signature, ``schema`` before anything else of the payload is used (the site's connection
catalogs share the publisher key), the canonical form and closed key set, ``environment`` and
``audience``, ``issued_at <= now < expires_at`` with a lifetime of at most 90 days, the task
list, then the sequence's range. The task list's bytes are parsed only after their sha256 and
length equal the signed ``task_list``; ``sets`` and the rest of ``task_list`` are then derived
from them and must be equal. ``now < expires_at`` is the API's run-admission rule (it starts on
an expired statement but admits no new hosted run under it); the client refuses an expired
statement, which is what bounds a rollback to an older one. The sequence floor is
the caller's: the API keeps it in its database, the client in the user's cache directory
(``chutes_sandboxes.catalog``).

**Trust inputs** (``catalog_trust``). The audience is ``CHUTES_SANDBOX_CATALOG_AUDIENCE``, else
the API URL's origin. The environment is ``CHUTES_SANDBOX_CATALOG_ENVIRONMENT``, else the one
whose stack has that origin (``ENVIRONMENTS``). The publisher key is the PEM file named by
``CHUTES_SANDBOX_CATALOG_KEY``, else the environment's key built into the package
(``publishers/``), which is used only for that environment's own origin: any other audience
needs ``CHUTES_SANDBOX_CATALOG_KEY``. A missing input refuses, so a statement is never checked
against a key the caller did not choose. Both environments have a built-in key: the vms stack's
is the site catalog publisher key (client 0.3.10). The environments and the built-in keys are the
offline verifier's (``trust.roots``: client 0.3.9 moved the tables there; the names stay
importable from here).

This module needs ``cryptography``; without it, importing it raises ``ModuleNotFoundError``
saying so. ``chutes_sandboxes.catalog`` imports it only when a statement is checked.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from chutes_sandboxes.canonical import canonical_bytes
from chutes_sandboxes.credentials import BEARER_START, URL_ENV
from chutes_sandboxes.trust.roots import ENVIRONMENTS as ENVIRONMENTS
from chutes_sandboxes.trust.roots import PUBLISHER_FILES as PUBLISHER_FILES
from chutes_sandboxes.trust.roots import builtin_catalog_key

NO_CRYPTOGRAPHY = (
    "the catalog statement cannot be checked: the cryptography package is not installed"
)
try:
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
except ModuleNotFoundError as _missing:
    if (_missing.name or "").partition(".")[0] != "cryptography":
        raise
    raise ModuleNotFoundError(NO_CRYPTOGRAPHY, name="cryptography") from None

STATEMENT_SCHEMA = "chutes.sandbox-task-list-statement.v1"
TASK_LIST_SCHEMA = "chutes.sandbox-task-list.v1"
STATEMENT_KEYS = frozenset(
    {
        "audience",
        "environment",
        "expires_at",
        "issued_at",
        "schema",
        "sequence",
        "sets",
        "task_list",
    }
)
MAX_LIFETIME_SECONDS = 90 * 86400
# Each decoded envelope member at most 2 MiB, each encoded one at most twice that, so the
# envelope is bounded too (the API's bounds).
MAX_DOCUMENT = 2 * 1024 * 1024
MAX_ENVELOPE = 4 * MAX_DOCUMENT + 64
MAX_SEQUENCE = 2**31 - 1

KEY_ENV = "CHUTES_SANDBOX_CATALOG_KEY"
AUDIENCE_ENV = "CHUTES_SANDBOX_CATALOG_AUDIENCE"
ENVIRONMENT_ENV = "CHUTES_SANDBOX_CATALOG_ENVIRONMENT"
MAX_KEY_FILE = 64 * 1024
_DEFAULT_PORTS = {"https": 443, "http": 80}


class StatementError(ValueError):
    """A catalog statement that does not verify, or trust inputs that cannot be used; the
    message names the failed check (never a key or a token)."""


@dataclass(frozen=True)
class VerifiedStatement:
    """A statement that verified for a task list: the sha256 of the envelope bytes, the payload's
    values, and the task list parsed from the bytes the statement signs."""

    sha256: str
    sequence: int
    issued_at: int
    expires_at: int
    environment: str
    audience: str
    task_list_sha256: str
    task_list: dict[str, Any]


@dataclass(frozen=True)
class CatalogTrust:
    """What a client checks a statement against, and where the key came from."""

    environment: str
    audience: str
    key_pem: bytes
    key_source: str


def _integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical(value: Any) -> bytes | None:
    try:
        return canonical_bytes(value)
    except (ValueError, TypeError, RecursionError):
        return None


def task_list_subject(raw: bytes, document: Any) -> dict[str, Any]:
    """The payload members derived from a task list file: ``task_list`` (its ``bytes`` and
    ``sha256``, and its ``reviewed_at``, ``schema`` and ``source_commit``) and ``sets`` (per set,
    in file order, its id, harness, grading mode, listed task count and ``excluded_tasks``
    count)."""
    if not isinstance(document, dict) or document.get("schema") != TASK_LIST_SCHEMA:
        raise StatementError(f"the task list is not {TASK_LIST_SCHEMA}")
    try:
        sets = []
        for item in document["sets"]:
            tasks, excluded = item["tasks"], item["excluded_tasks"]
            if not isinstance(tasks, list) or not isinstance(excluded, list):
                raise TypeError
            sets.append(
                {
                    "excluded": len(excluded),
                    "grading_mode": item["grading"]["mode"],
                    "harness": item["harness"],
                    "set_id": item["set_id"],
                    "tasks": len(tasks),
                }
            )
        block = {
            "bytes": len(raw),
            "reviewed_at": document["reviewed_at"],
            "schema": document["schema"],
            "sha256": hashlib.sha256(raw).hexdigest(),
            "source_commit": document["source_commit"],
        }
    except (KeyError, TypeError):
        raise StatementError("the task list lacks a member the statement derives") from None
    return {"sets": sets, "task_list": block}


def build_payload(
    task_list: bytes,
    *,
    environment: str,
    audience: str,
    sequence: int,
    issued_at: int,
    expires_at: int,
) -> dict[str, Any]:
    """The statement payload for the task list bytes ``task_list``; its canonical bytes
    (``payload_bytes``) are what the publisher signs."""
    if environment not in ENVIRONMENTS:
        raise StatementError("the environment must be vms")
    if not isinstance(audience, str) or not audience:
        raise StatementError("the audience must be the stack's origin")
    if not _integer(sequence) or not 1 <= sequence <= MAX_SEQUENCE:
        raise StatementError(f"the sequence must be an integer from 1 to {MAX_SEQUENCE}")
    if not _integer(issued_at) or not _integer(expires_at):
        raise StatementError("issued_at and expires_at must be integer Unix seconds")
    if not 0 < expires_at - issued_at <= MAX_LIFETIME_SECONDS:
        raise StatementError("the lifetime must be more than 0 s and at most 90 days")
    try:
        document = json.loads(task_list)
    except (ValueError, RecursionError):
        raise StatementError("the task list is not JSON") from None
    subject = task_list_subject(task_list, document)
    payload = {
        "audience": audience,
        "environment": environment,
        "expires_at": expires_at,
        "issued_at": issued_at,
        "schema": STATEMENT_SCHEMA,
        "sequence": sequence,
        "sets": subject["sets"],
        "task_list": subject["task_list"],
    }
    if _canonical(payload) is None:
        raise StatementError("the task list's derived members are not canonical JSON")
    return payload


def payload_bytes(payload: Mapping[str, Any]) -> bytes:
    """The exact signed bytes: canonical JSON, no trailing newline."""
    return canonical_bytes(dict(payload))


def envelope_bytes(payload: bytes, signature: bytes) -> bytes:
    """The ``sets.statement.json`` bytes: the canonical ``{payload, signature}`` envelope."""
    return canonical_bytes(
        {
            "payload": base64.b64encode(payload).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii"),
        }
    )


def load_public_key(key_pem: bytes) -> Any:
    """A publisher's public key: ECDSA P-256, Ed25519 or RSA, from PEM."""
    try:
        key = serialization.load_pem_public_key(key_pem)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise StatementError("the catalog publisher key is not a PEM public key") from None
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    if isinstance(key, (ed25519.Ed25519PublicKey, rsa.RSAPublicKey)):
        return key
    raise StatementError("the catalog publisher key is not ECDSA P-256, Ed25519 or RSA")


def spki_sha256(key_pem: bytes) -> str:
    """The sha256 of a publisher key's DER SubjectPublicKeyInfo (how records name a key)."""
    der = load_public_key(key_pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def verify_signature(payload: bytes, signature: bytes, key_pem: bytes) -> None:
    """The signature over the raw payload bytes under the publisher key, by its type."""
    key = load_public_key(key_pem)
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, payload)
        else:
            key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise StatementError(
            "the catalog statement's signature does not verify under the publisher key"
        ) from None


def _member(envelope: dict[str, Any], name: str) -> bytes:
    value = envelope[name]
    if not isinstance(value, str) or len(value) > 2 * MAX_DOCUMENT:
        raise StatementError(f"the catalog statement's {name} is not bounded base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError:
        raise StatementError(f"the catalog statement's {name} is not base64") from None
    if len(decoded) > MAX_DOCUMENT:
        raise StatementError(f"the catalog statement's {name} exceeds 2 MiB")
    return decoded


def verify_statement(
    envelope: bytes,
    task_list: bytes,
    *,
    key_pem: bytes,
    environment: str,
    audience: str,
    now: float,
) -> VerifiedStatement:
    """Verify the statement ``envelope`` (the bytes as served or loaded) for the task list bytes
    ``task_list`` under ``key_pem``, for ``environment`` and ``audience`` at Unix time ``now``.
    Returns the verified statement with the task list parsed; any failure raises
    ``StatementError``. The sequence floor is the caller's."""
    if not isinstance(envelope, bytes) or len(envelope) > MAX_ENVELOPE:
        raise StatementError("the catalog statement exceeds its size bound")
    try:
        outer = json.loads(envelope)
    except (ValueError, RecursionError):
        raise StatementError("the catalog statement is not JSON") from None
    if not isinstance(outer, dict) or set(outer) != {"payload", "signature"}:
        raise StatementError("the catalog statement is not {payload, signature}")
    raw_payload, signature = _member(outer, "payload"), _member(outer, "signature")
    verify_signature(raw_payload, signature, key_pem)
    try:
        payload = json.loads(raw_payload)
    except (ValueError, RecursionError):
        raise StatementError("the catalog statement's payload is not JSON") from None
    # Domain separation from the site's connection catalogs (same key): the schema first.
    if not isinstance(payload, dict) or payload.get("schema") != STATEMENT_SCHEMA:
        raise StatementError(f"the catalog statement's payload is not {STATEMENT_SCHEMA}")
    if _canonical(payload) != raw_payload:
        raise StatementError("the catalog statement's payload is not canonical JSON")
    if set(payload) != STATEMENT_KEYS:
        raise StatementError("the catalog statement's payload keys are not the statement's")
    named = payload["environment"]
    if not isinstance(named, str) or named not in ENVIRONMENTS or named != environment:
        raise StatementError(f"the catalog statement is not for environment {environment}")
    if payload["audience"] != audience:
        raise StatementError(f"the catalog statement is not for audience {audience}")
    issued_at, expires_at = payload["issued_at"], payload["expires_at"]
    if not _integer(issued_at) or not _integer(expires_at):
        raise StatementError("the catalog statement's issued_at and expires_at are not integers")
    if not 0 < expires_at - issued_at <= MAX_LIFETIME_SECONDS:
        raise StatementError("the catalog statement's lifetime is not within 90 days")
    if not issued_at <= now:
        raise StatementError("the catalog statement is not yet valid (issued_at is after now)")
    if not now < expires_at:
        raise StatementError("the catalog statement has expired")
    block = payload["task_list"]
    file_sha256 = hashlib.sha256(task_list).hexdigest()
    if (
        not isinstance(block, dict)
        or block.get("sha256") != file_sha256
        or not _integer(block.get("bytes"))
        or block["bytes"] != len(task_list)
    ):
        raise StatementError(
            "the task list's bytes are not the ones the catalog statement signs (sha256 or bytes)"
        )
    # Only now are the bytes parsed: their digest is the signed one.
    try:
        document = json.loads(task_list)
    except (ValueError, RecursionError):
        raise StatementError("the signed task list is not JSON") from None
    subject = task_list_subject(task_list, document)
    if _canonical(block) != _canonical(subject["task_list"]):
        raise StatementError(
            "the catalog statement's task_list is not this task list (reviewed_at, schema or "
            "source_commit)"
        )
    if _canonical(payload["sets"]) != _canonical(subject["sets"]):
        raise StatementError("the catalog statement's sets are not the task list's sets")
    sequence = payload["sequence"]
    if not _integer(sequence) or not 1 <= sequence <= MAX_SEQUENCE:
        raise StatementError("the catalog statement's sequence is not an integer from 1")
    return VerifiedStatement(
        sha256=hashlib.sha256(envelope).hexdigest(),
        sequence=sequence,
        issued_at=issued_at,
        expires_at=expires_at,
        environment=named,
        audience=payload["audience"],
        task_list_sha256=file_sha256,
        task_list=document,
    )


# ------------------------------------------------------------------- the client's trust inputs


def origin_of(url: str) -> str:
    """``scheme://host[:port]`` of a URL: scheme and host lower-cased, the default port
    dropped, any path ignored."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except (AttributeError, ValueError):
        raise StatementError(f"{URL_ENV} or {AUDIENCE_ENV} is not a URL") from None
    scheme, host = parts.scheme.lower(), parts.hostname
    if not scheme or not host:
        raise StatementError(
            f"{URL_ENV} or {AUDIENCE_ENV} is not an address with a scheme and host"
        )
    if BEARER_START.match(host):
        raise StatementError(f"{URL_ENV} or {AUDIENCE_ENV} holds a token, not an address")
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}"


def builtin_key(environment: str) -> bytes | None:
    """The publisher key built into the package for ``environment`` (``trust.roots``), or
    ``None``. The environments a statement may name, each with its stack's origin, are
    ``ENVIRONMENTS``; the vms stack's key is the site catalog publisher key (client 0.3.10)."""
    return builtin_catalog_key(environment)


def catalog_trust(base_url: str, environ: Mapping[str, str] | None = None) -> CatalogTrust:
    """The environment, audience and publisher key a client checks the statement of the API at
    ``base_url`` against (the module docstring's rule). A missing input raises
    ``StatementError`` naming the variable that supplies it."""
    source: Mapping[str, str] = os.environ if environ is None else environ
    audience = origin_of(source.get(AUDIENCE_ENV) or base_url)
    environment = source.get(ENVIRONMENT_ENV) or next(
        (name for name, origin in ENVIRONMENTS.items() if origin == audience), None
    )
    if environment is None:
        raise StatementError(
            f"no catalog environment is known for {audience}. If its host name is mistyped, "
            f"correct {URL_ENV} (this client knows {', '.join(ENVIRONMENTS.values())}); for "
            f"another site, set {ENVIRONMENT_ENV} (vms) and {KEY_ENV}"
        )
    if environment not in ENVIRONMENTS:
        raise StatementError(f"{ENVIRONMENT_ENV} must be vms")
    path = source.get(KEY_ENV)
    if path:
        try:
            with open(path, "rb") as handle:
                key_pem = handle.read(MAX_KEY_FILE + 1)
        except OSError as exc:
            raise StatementError(f"{KEY_ENV} cannot be read ({type(exc).__name__})") from None
        if len(key_pem) > MAX_KEY_FILE:
            raise StatementError(f"{KEY_ENV} is not a public key file")
        load_public_key(key_pem)
        return CatalogTrust(environment, audience, key_pem, KEY_ENV)
    if audience != ENVIRONMENTS[environment]:
        # A built-in key speaks for its own stack only: naming its environment never makes it
        # trusted for another origin.
        raise StatementError(
            f"the built-in {environment} catalog key is for {ENVIRONMENTS[environment]} only; "
            f"for {audience} set {KEY_ENV} to the publisher's public key (PEM)"
        )
    builtin = builtin_key(environment)
    if builtin is None:
        raise StatementError(
            f"no catalog publisher key is built in for environment {environment}; set {KEY_ENV} "
            "to the publisher's public key (PEM)"
        )
    return CatalogTrust(environment, audience, builtin, f"built-in {environment}")
