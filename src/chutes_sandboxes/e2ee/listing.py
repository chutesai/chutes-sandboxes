"""The model list's entry for a run's model and Chutes' E2E instance listings (check I1).

- ``model_entry``: from the stored bytes of a ``GET /v1/models`` answer, the entry whose ``id`` is
  the model: its ``chute_id``, ``confidential_compute`` flag and context length. Chutes'
  ``llm.chutes.ai/v1/models`` sets ``confidential_compute`` to the chute's ``tee`` flag
  (chutes-api ``api/chute/util.py`` ``get_and_store_llm_details``).
- ``attestation_required``: E2EE with attestation is required when the
  entry says ``confidential_compute: true`` or the id ends in ``-TEE``; an id ending in ``-TEE``
  that the list marks ``confidential_compute: false`` is refused as inconsistent. Neither signal
  is the proof: the instance's evidence is (``checks``).
- ``parse_listing``: the answer of ``GET /e2e/instances/{chute_id}`` (chutes-api
  ``api/e2e/router.py``): up to five E2E-capable instances, each with its ``instance_id``, its
  ML-KEM-768 public key ``e2e_pubkey`` (base64 of 1,184 bytes) and single-use invocation nonces
  (``secrets.token_urlsafe(24)``, alone or after its minute bucket and a dot:
  ``{unix_time // 60}.{token}``), valid for ``nonce_expires_in`` seconds. A nonce is opaque: it is
  checked to be header-safe and sent back exactly as listed. An instance's ``config_id`` (its
  launch config) is kept as the listing gives it, whatever its type, and never refuses the
  listing: only check I4 reads it, for evidence in VM image 1.6.0's bound form, where anything
  but the launch config the quote names is a mismatch for that instance (absent or null: not
  compared). Its ``version`` (the chute's, not the VM's) is information only and is not read.
  The listing names no chute; the caller states the ``chute_id`` it asked for (the recorded
  request's).

Every parse is strict (bounded size, strict JSON, every field typed); a malformed answer raises
``ListingError`` and nothing of it is used.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes.e2ee import E2EEError, b64decode_strict, load_json
from chutes_sandboxes.e2ee.nonce import INSTANCE_ID

TEE_SUFFIX = "-TEE"
MLKEM768_PUBLIC_KEY_BYTES = 1184
MAX_MODEL_LIST_BYTES = 16 * 1024 * 1024  # the gate's per-body bound
MAX_LISTING_BYTES = 1024 * 1024  # the relay's bound for the listing route
MAX_INSTANCES = 64  # chutes-api returns at most 5
MAX_NONCES = 256  # chutes-api issues 10 per instance
# A Chutes invocation nonce: secrets.token_urlsafe(24) is 32 URL-safe characters, alone or after
# its minute bucket and a dot (8 digits today: 41 characters). It travels in the X-E2E-Nonce
# header, so only header-safe characters are accepted; it is otherwise opaque.
INVOCATION_NONCE = re.compile(r"[A-Za-z0-9._-]{16,128}")
CHUTE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")


class ListingError(E2EEError):
    code = "listing_refused"


@dataclass(frozen=True)
class ModelEntry:
    """A model's entry in a recorded model list. ``root`` is the entry's ``root`` (the served
    model's name, which may differ from ``id``, the chute's name): check I8's comparand is ``id``
    or ``root``, whichever a reply names, never a value from elsewhere."""

    id: str
    chute_id: str | None
    confidential_compute: bool | None  # None: the entry does not carry the flag
    context_length: int | None
    root: str | None = None


def model_entry(body: bytes, model: str) -> ModelEntry:
    """The entry whose ``id`` is ``model`` in a ``GET /v1/models`` answer (``{"data": [...]}``)."""
    value = load_json(body, "the model list", MAX_MODEL_LIST_BYTES, ListingError)
    if not isinstance(value, dict) or not isinstance(value.get("data"), list):
        raise ListingError("the model list is not an object with a data list")
    entries = [e for e in value["data"] if isinstance(e, dict) and e.get("id") == model]
    if not entries:
        raise ListingError(
            f"the model list has no entry for {model[:200]!r}", code="model_unlisted"
        )
    if len(entries) > 1:
        raise ListingError(f"the model list has {len(entries)} entries for {model[:200]!r}")
    entry = entries[0]
    chute_id = entry.get("chute_id")
    if chute_id is not None and not (isinstance(chute_id, str) and CHUTE_ID.fullmatch(chute_id)):
        raise ListingError("the model's chute_id is not a chute id")
    flag = entry.get("confidential_compute")
    if flag is not None and not isinstance(flag, bool):
        raise ListingError("the model's confidential_compute is not a boolean")
    window = entry.get("context_length")
    context_length = window if type(window) is int and window >= 1 else None
    root = entry.get("root")
    if root is not None and not isinstance(root, str):
        raise ListingError("the model's root is not text")
    return ModelEntry(model, chute_id, flag, context_length, root)


def attestation_required(entry: ModelEntry) -> bool:
    """Whether a call to ``entry``'s model must be end-to-end encrypted to an attested instance
    (module docstring). Raises ``ListingError`` for an inconsistent entry, and for a model that
    needs attestation but whose entry names no chute (no instance can be listed for it)."""
    suffix = entry.id.endswith(TEE_SUFFIX)
    if suffix and entry.confidential_compute is False:
        raise ListingError(
            f"{entry.id[:200]!r} ends in {TEE_SUFFIX} but the model list marks it "
            "confidential_compute false",
            code="model_tee_inconsistent",
        )
    required = suffix or entry.confidential_compute is True
    if required and entry.chute_id is None:
        raise ListingError(
            f"{entry.id[:200]!r} needs attestation but its model-list entry names no chute_id",
            code="model_chute_unknown",
        )
    return required


@dataclass(frozen=True)
class ListedInstance:
    """One instance of a listing. ``e2e_pubkey`` is the base64 text exactly as listed (the key
    binding hashes this text); ``public_key`` its 1,184 bytes; ``config_id`` its launch config as
    the listing gives it, any JSON value (None when absent or null; module docstring)."""

    instance_id: str
    e2e_pubkey: str
    public_key: bytes
    nonces: tuple[str, ...]
    config_id: Any = None

    @property
    def e2e_pubkey_sha256(self) -> str:
        """sha256 of the key's bytes (what a record names instead of the key)."""
        return hashlib.sha256(self.public_key).hexdigest()


@dataclass(frozen=True)
class Listing:
    """A parsed ``/e2e/instances/{chute_id}`` answer, with the ``chute_id`` it was asked for and
    the sha256 of its exact bytes."""

    chute_id: str
    instances: tuple[ListedInstance, ...]
    nonce_expires_in: int
    nonce_expires_at: int
    sha256: str

    def instance(self, instance_id: str) -> ListedInstance | None:
        for item in self.instances:
            if item.instance_id == instance_id:
                return item
        return None


def _int(value: Any, what: str) -> int:
    if type(value) is not int or value < 0:
        raise ListingError(f"the listing's {what} is not a non-negative integer")
    return value


def _instance(value: Any, index: int) -> ListedInstance:
    if not isinstance(value, Mapping):
        raise ListingError(f"listed instance {index} is not an object")
    instance_id = value.get("instance_id")
    if not isinstance(instance_id, str) or not INSTANCE_ID.fullmatch(instance_id):
        raise ListingError(f"listed instance {index}: instance_id is not an instance id")
    text = value.get("e2e_pubkey")
    key = b64decode_strict(
        text, f"listed instance {index}: e2e_pubkey", ListingError, canonical=True
    )
    if len(key) != MLKEM768_PUBLIC_KEY_BYTES:
        raise ListingError(
            f"listed instance {index}: e2e_pubkey is {len(key)} bytes, not an ML-KEM-768 "
            f"public key ({MLKEM768_PUBLIC_KEY_BYTES})",
            code="listing_key_refused",
        )
    nonces = value.get("nonces")
    if not isinstance(nonces, list) or len(nonces) > MAX_NONCES:
        raise ListingError(f"listed instance {index}: nonces is not a list of at most {MAX_NONCES}")
    for nonce in nonces:
        if not isinstance(nonce, str) or not INVOCATION_NONCE.fullmatch(nonce):
            raise ListingError(f"listed instance {index}: a nonce is not a header-safe token")
    if len(set(nonces)) != len(nonces):
        raise ListingError(f"listed instance {index}: a nonce is listed twice")
    return ListedInstance(instance_id, str(text), key, tuple(nonces), value.get("config_id"))


def parse_listing(body: bytes, chute_id: str) -> Listing:
    """A ``GET /e2e/instances/{chute_id}`` answer (module docstring)."""
    if not isinstance(chute_id, str) or not CHUTE_ID.fullmatch(chute_id):
        raise ListingError("the listing's chute_id is not a chute id")
    value = load_json(body, "the instance listing", MAX_LISTING_BYTES, ListingError)
    if not isinstance(value, dict) or not isinstance(value.get("instances"), list):
        raise ListingError("the instance listing is not an object with an instances list")
    raw = value["instances"]
    if len(raw) > MAX_INSTANCES:
        raise ListingError(f"the instance listing has more than {MAX_INSTANCES} instances")
    instances = tuple(_instance(item, index) for index, item in enumerate(raw))
    ids = [item.instance_id for item in instances]
    if len(set(ids)) != len(ids):
        raise ListingError("the instance listing names an instance twice")
    every = [n for item in instances for n in item.nonces]
    if len(set(every)) != len(every):
        raise ListingError("the instance listing gives one nonce to two instances")
    return Listing(
        chute_id=chute_id,
        instances=instances,
        nonce_expires_in=_int(value.get("nonce_expires_in"), "nonce_expires_in"),
        nonce_expires_at=_int(value.get("nonce_expires_at"), "nonce_expires_at"),
        sha256=hashlib.sha256(bytes(body)).hexdigest(),
    )
