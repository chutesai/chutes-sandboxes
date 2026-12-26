"""Evidence nonces and the instance key binding.

Chutes' evidence routes take a caller nonce of exactly 64 hex characters (32 bytes; chutes-api
``validate_user_nonce``). The instance asks its VM for a quote with ``n = sha256(nonce +
e2e_pubkey)``, the hex nonce and its base64 key concatenated as text (chutes SDK ``verify.py``
``_fetch_evidence``; ``key_binding``). Its GPU reports carry n. Its TDX quote's REPORTDATA[0:32] is
n before VM image 1.6.0, and from 1.6.0 ``sha256(n ‖ workload ‖ evidence)`` (``evidence``, "The
two forms").

- Hosted runs derive the nonce from the run (``evidence_nonce``): ``sha256("chutes-sandbox-model-
  evidence-v1" || 0x00 || session_sha256 (32 bytes) || 0x00 || instance_id)``, lowercase hex. A
  verifier recomputes it from the run's session, so evidence fetched for another run or another
  instance cannot match (I2).
- The chute-wide evidence route (``GET /chutes/{chute_id}/evidence?nonce=``, the evidence
  source ``chute_evidence`` reads) takes one nonce for all of the chute's instances: hosted runs
  derive it with the ``chute_id`` in place of the ``instance_id`` (``chute_evidence_nonce``). I4
  binds each instance's key, so the instance is not needed in it.
- Local runs use 32 random bytes per evidence call (``random_nonce``).
"""

from __future__ import annotations

import hashlib
import re
import secrets

from chutes_sandboxes.e2ee import E2EEError

EVIDENCE_NONCE_LABEL = b"chutes-sandbox-model-evidence-v1"
NONCE_HEX = re.compile(r"[0-9a-f]{64}")
# An instance id as it may appear in a URL path and a header: chutes-api's are UUIDs.
INSTANCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")


class NonceError(E2EEError):
    code = "nonce_refused"


def check_nonce(value: object) -> str:
    """``value`` if it is a nonce of the form this package sends (64 lowercase hex characters)."""
    if not isinstance(value, str) or not NONCE_HEX.fullmatch(value):
        raise NonceError("an evidence nonce is 64 lowercase hex characters")
    return value


def check_instance_id(value: object) -> str:
    if not isinstance(value, str) or not INSTANCE_ID.fullmatch(value):
        raise NonceError("an instance id is 1-64 letters, digits or '-', not starting with '-'")
    return value


def _derived(session_sha256: str, name: str) -> str:
    if not isinstance(session_sha256, str) or not NONCE_HEX.fullmatch(session_sha256):
        raise NonceError("session_sha256 is 64 lowercase hex characters")
    material = b"".join(
        (
            EVIDENCE_NONCE_LABEL,
            b"\x00",
            bytes.fromhex(session_sha256),
            b"\x00",
            name.encode("ascii"),
        )
    )
    return hashlib.sha256(material).hexdigest()


def evidence_nonce(session_sha256: str, instance_id: str) -> str:
    """The hosted run's evidence nonce for ``instance_id`` (module docstring)."""
    check_instance_id(instance_id)
    return _derived(session_sha256, instance_id)


def chute_evidence_nonce(session_sha256: str, chute_id: str) -> str:
    """The hosted run's nonce for the chute-wide evidence of ``chute_id`` (module docstring).
    A chute id has an instance id's form (both are chutes-api UUIDs)."""
    if not isinstance(chute_id, str) or not INSTANCE_ID.fullmatch(chute_id):
        raise NonceError("a chute id is 1-64 letters, digits or '-', not starting with '-'")
    return _derived(session_sha256, chute_id)


def random_nonce() -> str:
    """A local run's evidence nonce: 32 random bytes, lowercase hex."""
    return secrets.token_hex(32)


def key_binding(nonce: str, e2e_pubkey_b64: str) -> bytes:
    """``sha256(nonce + e2e_pubkey)`` over the text the instance hashes: the nonce as sent and the
    key exactly as listed (32 bytes: the GPU evidence nonce, and REPORTDATA[0:32] before VM image
    1.6.0 or the first input of its bound value from 1.6.0)."""
    if not isinstance(nonce, str) or not isinstance(e2e_pubkey_b64, str):
        raise NonceError("the key binding takes the nonce and the listed key as text")
    if not (nonce + e2e_pubkey_b64).isascii():
        raise NonceError("the key binding's text is ASCII (hex nonce, base64 key)")
    return hashlib.sha256((nonce + e2e_pubkey_b64).encode("ascii")).digest()
