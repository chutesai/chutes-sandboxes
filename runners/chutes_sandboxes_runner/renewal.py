"""The user's Chutes credential for a billed run's life
(renewal channel v2).

A run spec v5 with ``billing {provider: "chutes", account}`` calls Chutes with the signed-in user's
own credential: the API seals the user's access token in ``begin`` exactly as it seals an
OpenRouter key, so it reaches this TD as the handover's provider key (the token held before any
renewal). An access token lasts an hour and a runner lives up to a day, so the run's later tokens
come through a channel that survives an API restart (the vectors
``chutes.sandbox-credential-renewal-vectors.v2``):

- **The renewal key.** The runner makes an X25519 key pair in memory (``epoch`` 0 first) and
  publishes its public key with ``PUT /internal/v1/runs/{run_id}/renewal-key {x25519, epoch}``
  (the sandbox API's runner-only route, the run's credential, which only this attested TD holds).
  The private key never leaves this process.
- **A renewal.** Renewal n (1, 2, ... per epoch) is a newer token sealed to that key: a fresh
  ephemeral X25519 key, key = HKDF-SHA256(X25519(ephemeral, runner), salt
  ``bytes.fromhex(run_spec_sha256)``, info ``RENEWAL_INFO`` | ephemeral public | runner public),
  AES-256-GCM under the zero nonce (each key seals once), additional data ``renewal_aad`` (the run
  id, then the epoch and n as 8 bytes big-endian each). The runner takes exactly ``held + 1`` of its
  own run and epoch; anything else is refused by a named reason (``REFUSAL_REASONS``) and the
  current token stays.
- **The route.** ``GET /internal/v1/runs/{run_id}/credential?after=<held>`` answers renewal
  ``held + 1`` of the epoch last published, 204 while there is none, or 409 ``renewal_key_unknown``
  when the API holds no key for the run (it restarted): the runner then makes a new key pair and
  publishes it with ``epoch + 1`` (its renewals start at 1 again) and keeps its current token until
  the site's next push. ``CredentialRenewal.renew`` takes every renewal the route has, in order;
  ``start`` publishes and asks at once, then every ``RENEWAL_POLL_SECONDS``; the gate also asks
  when Chutes answers 401 (``gate.ModelGate``'s billing answers).
- **Custody.** Each token taken goes to ``on_token`` (the gate's key swap and the run's secret
  registration: log redaction, the env guard, the gate's and the sandbox calls' scans) before it
  is used. Nothing here logs, stores or records a token, a key or a renewal's bytes: epochs,
  renewal numbers and refusal reasons only; no repr shows a key.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import json
import logging
import re
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LOG = logging.getLogger("chutes_sandboxes_runner.renewal")

RENEWAL_INFO = b"chutes-sandbox credential renewal v2"
RENEWAL_SCHEMA = "chutes.sandbox-credential-renewal.v2"
RENEWAL_KEYS = ("schema", "run_id", "epoch", "n", "ephemeral_x25519", "ciphertext")
KEY_ROUTE = "/internal/v1/runs/{run_id}/renewal-key"
CREDENTIAL_ROUTE = "/internal/v1/runs/{run_id}/credential"
KEY_UNKNOWN = "renewal_key_unknown"  # the route's 409 code: publish a new key, epoch + 1
# Why a renewal is refused (the vectors' ``refusal_reasons``, in the order they are checked).
REFUSAL_REASONS = ("form", "other_run", "other_epoch", "replay", "skipped", "decrypt", "token")
RENEWAL_POLL_SECONDS = 300.0  # the site pushes a token when its predecessor has under 30 min left
MAX_RENEWALS_PER_ASK = 16  # renewals taken in one ask (a TD that missed several catches up)
_NONCE = b"\0" * 12
# A token is a bearer: printable ASCII, no whitespace (the credential holder's grammar).
_TOKEN = re.compile(r"[\x21-\x7e]{1,4096}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_X25519 = re.compile(r"[0-9a-f]{64}")


def is_bearer(token: Any) -> bool:
    """A token this channel takes: printable ASCII without whitespace, 1-4096 characters."""
    return isinstance(token, str) and _TOKEN.fullmatch(token) is not None


class RenewalRefused(Exception):
    """A renewal this TD does not take; ``reason`` is one of ``REFUSAL_REASONS``, ``detail`` says
    why in words; neither carries its bytes."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


class RenewalKeyUnknown(Exception):
    """The route's 409 ``renewal_key_unknown``: the API holds no renewal key for the run."""


def public_hex(private: x25519.X25519PrivateKey) -> str:
    return _raw(private.public_key()).hex()


def _raw(public: x25519.X25519PublicKey) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def renewal_key(
    private: x25519.X25519PrivateKey, ephemeral_public: bytes, run_spec_sha256: str
) -> bytes:
    """A renewal's AES-256-GCM key: HKDF-SHA256 over X25519(runner, ephemeral) with salt
    ``bytes.fromhex(run_spec_sha256)`` and info ``RENEWAL_INFO`` | ephemeral public | runner
    public (32 bytes each), 32 bytes."""
    if not _SHA256.fullmatch(run_spec_sha256):
        raise ValueError("run_spec_sha256 is 64 lowercase hex characters")
    shared = private.exchange(x25519.X25519PublicKey.from_public_bytes(ephemeral_public))
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(run_spec_sha256),
        info=RENEWAL_INFO + b"|" + ephemeral_public + _raw(private.public_key()),
    ).derive(shared)


def renewal_aad(run_id: str, epoch: int, n: int) -> bytes:
    """Renewal n's additional data: the run id (ASCII), then the epoch and n, 8 bytes big-endian
    each."""
    return run_id.encode("ascii") + epoch.to_bytes(8, "big") + n.to_bytes(8, "big")


def open_renewal(
    private: x25519.X25519PrivateKey,
    document: Any,
    *,
    run_id: str,
    run_spec_sha256: str,
    epoch: int,
    held: int,
) -> tuple[int, str]:
    """``(n, token)`` of the route ``document`` for this TD's key ``private`` of ``epoch`` when it
    is renewal ``held + 1`` of this run; ``RenewalRefused`` (the vectors' reasons, in their order)
    otherwise."""
    if not (
        isinstance(document, Mapping)
        and set(document) == set(RENEWAL_KEYS)
        and document["schema"] == RENEWAL_SCHEMA
        and isinstance(document["run_id"], str)
        and type(document["epoch"]) is int
        and type(document["n"]) is int
        and isinstance(document["ephemeral_x25519"], str)
        and _X25519.fullmatch(document["ephemeral_x25519"])
        and isinstance(document["ciphertext"], str)
    ):
        raise RenewalRefused("form", f"a renewal is exactly {RENEWAL_SCHEMA}'s keys")
    try:
        sealed = base64.b64decode(document["ciphertext"], validate=True)
    except (binascii.Error, ValueError):
        raise RenewalRefused("form", "a renewal's ciphertext is not base64") from None
    if document["run_id"] != run_id:
        raise RenewalRefused("other_run", "the route answered another run's renewal")
    if document["epoch"] != epoch:
        raise RenewalRefused("other_epoch", f"the route answered another epoch than {epoch}")
    n = document["n"]
    if n <= held:
        raise RenewalRefused("replay", f"renewal {n} again (held {held})")
    if n != held + 1:
        raise RenewalRefused("skipped", f"renewal {n} skips {held + 1}")
    try:
        key = renewal_key(private, bytes.fromhex(document["ephemeral_x25519"]), run_spec_sha256)
        plain = AESGCM(key).decrypt(_NONCE, sealed, renewal_aad(run_id, epoch, n))
    except (InvalidTag, ValueError):
        raise RenewalRefused("decrypt", f"renewal {n} does not open with this TD's key") from None
    try:
        token = plain.decode("ascii")
    except UnicodeDecodeError:
        raise RenewalRefused("token", f"renewal {n} is not a bearer") from None
    if not is_bearer(token):
        raise RenewalRefused("token", f"renewal {n} is not a bearer")
    return n, token


class CredentialRenewal:
    """A billed run's credential channel (module docstring). ``publish(epoch, x25519_hex)`` puts
    this TD's renewal key on the sandbox API's route; ``fetch(after)`` asks for the renewal after
    ``after`` (the route's JSON document, None for its 204, ``RenewalKeyUnknown`` for its 409);
    ``on_token(token)`` takes each renewed token (the gate's key swap and the run's secret
    registration); ``sleep`` is the run's; ``key_factory`` makes each epoch's key pair (a test's
    fixed keys)."""

    def __init__(
        self,
        *,
        fetch: Callable[[int], Awaitable[Any]],
        publish: Callable[[int, str], Awaitable[Any]],
        run_id: str,
        run_spec_sha256: str,
        on_token: Callable[[str], None],
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
        poll_seconds: float = RENEWAL_POLL_SECONDS,
        key_factory: Callable[[], x25519.X25519PrivateKey] = x25519.X25519PrivateKey.generate,
    ) -> None:
        if not _SHA256.fullmatch(run_spec_sha256):
            raise ValueError("run_spec_sha256 is 64 lowercase hex characters")
        self._fetch = fetch
        self._publish = publish
        self.run_id = run_id
        self.run_spec_sha256 = run_spec_sha256
        self._on_token = on_token
        self._sleep = sleep
        self.poll_seconds = float(poll_seconds)
        self._key_factory = key_factory
        self._private = key_factory()
        self.epoch = 0
        self.held = 0  # renewals taken in this epoch
        self.taken = 0  # renewals taken in the run
        self.published = False
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[Any] | None = None

    def __repr__(self) -> str:
        return f"CredentialRenewal(run_id={self.run_id!r}, epoch={self.epoch}, held={self.held})"

    async def _publish_key(self) -> bool:
        try:
            await self._publish(self.epoch, public_hex(self._private))
        except Exception as exc:  # noqa: BLE001 - published again at the next ask
            LOG.warning(
                "credential renewal: epoch %d not published (%s)", self.epoch, type(exc).__name__
            )
            return False
        self.published = True
        return True

    def _new_epoch(self) -> None:
        """The API holds no key for the run (it restarted): a new key pair for ``epoch + 1``, its
        renewals from 1; the current token stays until a renewal comes."""
        self._private = self._key_factory()
        self.epoch += 1
        self.held = 0
        self.published = False
        LOG.warning("credential renewal: the API holds no renewal key; epoch %d", self.epoch)

    async def renew(self) -> int:
        """Publish the renewal key when it is not (yet) held, ask the route for the renewals after
        the one held and take each, in order; the number taken. A failed ask or a refused renewal
        ends the ask (logged by reason) and the current token stays; the next ask tries again."""
        async with self._lock:
            taken = 0
            restarted = False
            while taken < MAX_RENEWALS_PER_ASK:
                if not self.published and not await self._publish_key():
                    break
                try:
                    document = await self._fetch(self.held)
                except RenewalKeyUnknown:
                    if restarted:
                        break  # once per ask
                    restarted = True
                    self._new_epoch()
                    continue
                except Exception as exc:  # noqa: BLE001 - any failed ask is retried later
                    LOG.warning("credential renewal: the ask failed (%s)", type(exc).__name__)
                    break
                if document is None:
                    break
                try:
                    n, token = open_renewal(
                        self._private,
                        document,
                        run_id=self.run_id,
                        run_spec_sha256=self.run_spec_sha256,
                        epoch=self.epoch,
                        held=self.held,
                    )
                except RenewalRefused as exc:
                    LOG.warning("credential renewal refused (%s): %s", exc.reason, exc.detail)
                    break
                self._on_token(token)
                self.held = n
                self.taken += 1
                taken += 1
            if taken:
                LOG.info("credential renewal: epoch %d renewal %d", self.epoch, self.held)
            return taken

    async def run(self) -> None:
        """Publish and ask at once, then every ``poll_seconds`` until cancelled."""
        await self.renew()
        while True:
            await self._sleep(self.poll_seconds)
            await self.renew()

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.ensure_future(self.run())

    def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            self._task = None


def route_document(body: bytes) -> Any:
    """The route's 200 answer as JSON (``RenewalRefused`` ``form`` when it is not)."""
    with contextlib.suppress(ValueError, UnicodeDecodeError):
        return json.loads(body)
    raise RenewalRefused("form", "the route's answer is not JSON")
