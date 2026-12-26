"""End-to-end encryption and instance attestation for Chutes TEE model calls.

A Chutes TEE model's instance holds an ML-KEM-768 key generated inside its Intel TDX TD, and
Chutes' E2EE encrypts each request to that key. Encryption alone proves nothing about where the
key lives: both Chutes clients encrypt to whatever ``GET /e2e/instances/{chute_id}`` returns. The
attestation is the instance's evidence (``GET /instances/{id}/evidence?nonce=``), whose TDX quote
binds ``n = sha256(nonce + e2e_pubkey)``: as REPORTDATA[0:32] itself before VM image 1.6.0, and
from 1.6.0 hashed with the pod's workload and the evidence returned with the quote
(``evidence``, "The two forms"). This package checks that evidence before the first byte is
encrypted to the key (I1-I7), checks each decrypted reply (I8), and gives the caller what to
record. The hosted runner TD (which fetches everything it checks itself) and the local client
share it.

- ``crypto``: the E2EE envelope, ported from chutes-e2ee-transport's ``crypto.py`` (MIT; the
  notice is in THIRD_PARTY_NOTICES). It needs ``pqcrypto`` (the ``e2ee`` extra);
- ``listing``: the model list's ``chute_id`` and TEE flag, and ``/e2e/instances`` listings;
- ``evidence``: the evidence document (v1), its signed attested body and the TDX quote's fields;
- ``chute_evidence``: the chute-wide evidence answer (``GET /chutes/{chute_id}/evidence``,
  keyless for a public chute: every instance's evidence in one call) and how its entries map to
  the listed instances' checks;
- ``nonce``: evidence nonces (derived from the run for hosted runs, random for local ones) and
  the key binding;
- ``measurements``: Chutes' published TEE measurement list (``GET /servers/tee/measurements``) as
  fetched for a run, kept as its exact bytes and digest with the path it came by, and matched
  against a quote (Chutes' live list, recorded per run, not a list pinned in an image);
- ``nras``: NVIDIA's verdict on an instance's GPUs, asked of NVIDIA's Remote Attestation Service
  directly and checked here: the request, the key set, and the appraisal with
  chutes-api nv-attest's own code (``nvattest``, copies) under the rule for the GPUs'
  architecture (``ppcie-per-gpu`` for Hopper, ``nvle`` for Blackwell);
- ``checks``: I1-I8, the collateral dates an evidence outcome records, and the per-instance
  verdict;
- ``collateral``: Intel's DCAP collateral as the runner VM records it (the four Intel PCS
  answers) and the collateral document I3 reads, assembled from those records only (client
  0.4.5);
- ``recheck``: R7, a hosted run's attested model calls re-checked offline from its export: every
  check the runner VM made, recomputed from the recorded bytes (client 0.4.5).

Nothing here opens a connection or logs: a caller fetches the bytes, keeps them for the record
and passes them in (the one file read is the GPU appraisal policy, package data of ``nvattest``).
The local E2EE gateway, which does both, is outside the package:
``chutes_sandboxes.e2ee_gateway`` and its command line ``chutes_sandboxes.e2ee_serve``, to which
``python -m chutes_sandboxes.e2ee serve`` (this package's ``__main__``) only hands over.
Error messages and reprs never carry key material. Only ``crypto`` needs pqcrypto, only I3
(``checks.check_hardware``) needs chutes-attest and dcap-qvl, and only I7's appraisal
(``nras.appraise``) needs PyJWT, so every module imports without the extra.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

# What the e2ee extra installs (pyproject.toml).
E2EE_EXTRA = "chutes-sandboxes[e2ee]"


class E2EEError(ValueError):
    """Bytes this package refuses: a malformed model list, listing, evidence document,
    measurement list, GPU verdict or E2EE blob. ``code`` names the refusal for a record; the
    message never carries key material."""

    code = "e2ee_refused"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key[:64]!r}")
        out[key] = value
    return out


def load_json(body: bytes, what: str, max_bytes: int, error: type[E2EEError]) -> Any:
    """``body`` as strict JSON: at most ``max_bytes``, UTF-8, no duplicate object key (two parsers
    could read different members), no NaN or Infinity. Anything else raises ``error``."""
    if not isinstance(body, (bytes, bytearray)):
        raise error(f"{what}: bytes required, got {type(body).__name__}")
    if len(body) > max_bytes:
        raise error(
            f"{what}: {len(body)} bytes is over the {max_bytes}-byte bound", code="too_large"
        )
    try:
        text = bytes(body).decode("utf-8")
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_refuse_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise error(f"{what}: not strict JSON ({type(exc).__name__}: {str(exc)[:120]})") from None


def b64decode_strict(
    value: Any, what: str, error: type[E2EEError], *, canonical: bool = False
) -> bytes:
    """Standard base64 with padding and no other character. ``canonical``: also the one encoding
    of its bytes (a string that is hashed as text, such as an instance's ``e2e_pubkey``)."""
    if not isinstance(value, str) or not value.isascii():
        raise error(f"{what}: base64 text required")
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise error(f"{what}: not standard base64") from None
    if canonical and base64.b64encode(data).decode("ascii") != value:
        raise error(f"{what}: not the canonical base64 of its bytes")
    return data
