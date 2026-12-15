"""A Chutes instance's evidence document, v1 (checks I3-I7).

``GET /instances/{instance_id}/evidence?nonce=<64 hex>`` answers chutes-api's
``TeeInstanceEvidence`` (``api/server/schemas.py``)::

    {"quote": b64 TDX quote, "gpu_evidence": [per-GPU objects], "instance_id": str | null,
     "certificate": b64 DER certificate, "signature": b64 | null, "attested_body": b64 | null,
     "tee_type": "tdx" | absent}

- ``quote``: the instance's TDX quote. REPORTDATA[0:32] is ``sha256(nonce + e2e_pubkey)``,
  REPORTDATA[32:64] the sha256 of the certificate's DER SubjectPublicKeyInfo (chutes-api
  ``api/server/util.py``; sek8s ``providers/base.py`` ``_build_report_data``).
- ``certificate``: the in-TD attestation service's TLS certificate; ``signature`` is
  RSA-PKCS1v15-SHA256 over ``attested_body`` by its key (chutes-api ``docs/tee-verification.md``).
- ``attested_body``: the attestation proxy's raw answer, the bytes the signature covers: the
  caller's ``nonce`` (the chute adds it; chutes SDK ``verify.py`` ``_fetch_evidence``) beside
  ``evidence``, which holds the quote and the GPU evidence as the JSON text ``nvtrust_evidence``.
  The quote's member is named by the TEE VM version's attestation proxy: ``tdx_quote`` (chutes-api
  3b5609f4 ``api/server/client.py`` ``get_chute_evidence`` reads only that name), or ``quote``,
  which production's VM version 1.5.0 writes (1.4.1 instances write ``tdx_quote``). Exactly one
  of the two is read; a body naming both, or neither, is refused.
- ``tee_type``: production sends ``"tdx"``; chutes-api 3b5609f4 does not send it.
  Absent or ``"tdx"`` is read; any other value (an AMD SEV-SNP report, say) is refused: only TDX
  evidence is read here.

``parse_evidence`` keeps every field's bytes and parses the quote's fields with ``parse_tdx_quote``:
a TDX quote v4 (the layout chutes-api's ``TdxQuote.from_bytes`` and chutes-attest's ``parse_quote``
read, at the same offsets), or a v5 quote whose body descriptor names a TD 1.0 or TD 1.5 report
(the versions the shared TDX policy may accept; the TD 1.5 report begins with the
TD 1.0 fields). Parsing is not verification: Intel's signature and the TDX policy are I3's
(``checks.check_hardware``, chutes-attest over dcap-qvl), which decides whether a version passes.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes.e2ee import E2EEError, b64decode_strict, load_json
from chutes_sandboxes.e2ee.nonce import INSTANCE_ID

MAX_EVIDENCE_BYTES = 8 * 1024 * 1024  # the relay's evidence bound
MAX_ATTESTED_BODY_BYTES = 8 * 1024 * 1024
MAX_GPUS = 64
TDX_QUOTE_VERSIONS = (4, 5)
TDX_TEE_TYPE = 0x81
# The evidence document's ``tee_type`` values read (module docstring).
EVIDENCE_TEE_TYPES = ("tdx",)
# The attested body's names for its quote (module docstring), in VM-version order.
ATTESTED_QUOTE_FIELDS = ("tdx_quote", "quote")
_HEADER = 48
_TD10_REPORT = 584
# v5's body descriptor (type u16, size u32) and the report sizes per type: TD 1.0, TD 1.5.
_V5_DESCRIPTOR = 6
_V5_BODIES = {2: 584, 3: 648}
_DEBUG_BIT = 0


class EvidenceError(E2EEError):
    code = "evidence_refused"


@dataclass(frozen=True)
class TdxQuote:
    """The fields of a TDX quote the checks read (upper-case hex, as chutes-api writes them)."""

    raw: bytes
    version: int
    mrtd: str
    rtmr0: str
    rtmr1: str
    rtmr2: str
    rtmr3: str
    report_data: bytes  # 64 bytes
    td_attributes: bytes  # 8 bytes, memory order

    @property
    def rtmrs(self) -> dict[str, str]:
        return {"RTMR0": self.rtmr0, "RTMR1": self.rtmr1, "RTMR2": self.rtmr2, "RTMR3": self.rtmr3}

    @property
    def debug(self) -> bool:
        return bool(int.from_bytes(self.td_attributes, "little") & (1 << _DEBUG_BIT))

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()


def parse_tdx_quote(raw: bytes) -> TdxQuote:
    """A TDX quote's fields (module docstring); ``EvidenceError`` (code ``quote_refused``) when it
    is not one: a non-TDX quote, a version other than 4 or 5, a v5 body that is not a TD report,
    a truncated body or signature section."""

    def refuse(message: str) -> EvidenceError:
        return EvidenceError(message, code="quote_refused")

    if len(raw) < _HEADER:
        raise refuse(f"the quote is {len(raw)} bytes, shorter than a quote header")
    version, att_key_type, tee_type = struct.unpack_from("<HHI", raw, 0)
    if tee_type != TDX_TEE_TYPE:
        raise refuse(f"not a TDX quote (tee_type 0x{tee_type:08x})")
    if version not in TDX_QUOTE_VERSIONS:
        raise refuse(f"TDX quote version {version} (only v4 and v5 are read)")
    if att_key_type not in (2, 3):
        raise refuse(f"unexpected attestation key type {att_key_type}")
    if version == 4:
        start, size = _HEADER, _TD10_REPORT
    else:
        if len(raw) < _HEADER + _V5_DESCRIPTOR:
            raise refuse(f"the TDX quote v5 body descriptor is truncated ({len(raw)} bytes)")
        body_type, size = struct.unpack_from("<HI", raw, _HEADER)
        if _V5_BODIES.get(body_type) != size:
            raise refuse(
                f"the TDX quote v5 body is type {body_type} of {size} bytes, not a TD report"
            )
        start = _HEADER + _V5_DESCRIPTOR
    end = start + size
    if len(raw) < end + 4:
        raise refuse(f"the TDX quote v{version} body is truncated ({len(raw)} bytes)")
    (signature_length,) = struct.unpack_from("<I", raw, end)
    if signature_length == 0 or signature_length > len(raw) - end - 4:
        raise refuse(f"the TDX quote v{version} signature section is empty or truncated")
    td = bytes(raw[start : start + _TD10_REPORT])
    return TdxQuote(
        raw=bytes(raw),
        version=version,
        mrtd=td[136:184].hex().upper(),
        rtmr0=td[328:376].hex().upper(),
        rtmr1=td[376:424].hex().upper(),
        rtmr2=td[424:472].hex().upper(),
        rtmr3=td[472:520].hex().upper(),
        report_data=td[520:584],
        td_attributes=td[120:128],
    )


@dataclass(frozen=True)
class AttestedBody:
    """What the signed attestation-proxy answer says: its quote's bytes, its GPU evidence, the
    nonce it names (None when it names none) and the member its quote came from
    (``ATTESTED_QUOTE_FIELDS``)."""

    quote: bytes
    gpu_evidence: Any
    nonce: str | None
    quote_field: str = "tdx_quote"


@dataclass(frozen=True)
class Evidence:
    """A parsed evidence document (module docstring). ``sha256`` is the sha256 of the document's
    exact bytes; for an entry of the chute-wide answer (``chute_evidence``), whose own bytes are
    a part of that answer, it is the sha256 of the entry's canonical JSON (sorted keys, no
    whitespace), and the record names the answer's bytes."""

    quote: TdxQuote
    gpu_evidence: tuple[Mapping[str, Any], ...]
    instance_id: str | None
    certificate: bytes  # DER
    signature: bytes | None
    attested_body: bytes | None
    sha256: str
    tee_type: str | None = None


def _optional_b64(value: Any, what: str) -> bytes | None:
    return None if value is None else b64decode_strict(value, what, EvidenceError)


def parse_evidence(body: bytes) -> Evidence:
    """A v1 evidence document (module docstring). Raises ``EvidenceError``."""
    value = load_json(body, "the evidence document", MAX_EVIDENCE_BYTES, EvidenceError)
    return evidence_from_value(value, hashlib.sha256(bytes(body)).hexdigest())


def evidence_from_value(value: Any, sha256: str) -> Evidence:
    """A v1 evidence document already read as JSON (``parse_evidence``; an entry of the chute-wide
    answer), with the digest the caller names it by. Raises ``EvidenceError``."""
    if not isinstance(value, dict):
        raise EvidenceError("the evidence document is not an object")
    tee_type = value.get("tee_type")
    if tee_type is not None and tee_type not in EVIDENCE_TEE_TYPES:
        raise EvidenceError(
            f"evidence for tee_type {str(tee_type)[:40]!r} is not read (TDX only)",
            code="quote_refused",
        )
    quote = parse_tdx_quote(
        b64decode_strict(value.get("quote"), "the evidence quote", EvidenceError)
    )
    gpus = value.get("gpu_evidence")
    if not isinstance(gpus, list) or len(gpus) > MAX_GPUS:
        raise EvidenceError(f"gpu_evidence is not a list of at most {MAX_GPUS} entries")
    if not all(isinstance(item, dict) for item in gpus):
        raise EvidenceError("a gpu_evidence entry is not an object")
    instance_id = value.get("instance_id")
    if instance_id is not None and not (
        isinstance(instance_id, str) and INSTANCE_ID.fullmatch(instance_id)
    ):
        raise EvidenceError("the evidence's instance_id is not an instance id")
    certificate = b64decode_strict(
        value.get("certificate"), "the evidence certificate", EvidenceError
    )
    signature = _optional_b64(value.get("signature"), "the evidence signature")
    attested = _optional_b64(value.get("attested_body"), "the evidence attested_body")
    if (signature is None) != (attested is None):
        raise EvidenceError("signature and attested_body come together or not at all")
    return Evidence(
        quote=quote,
        gpu_evidence=tuple(gpus),
        instance_id=instance_id,
        certificate=certificate,
        signature=signature,
        attested_body=attested,
        sha256=sha256,
        tee_type=tee_type,
    )


def parse_attested_body(data: bytes) -> AttestedBody:
    """The signed attestation-proxy answer: ``{"evidence": {"tdx_quote" | "quote": b64,
    "nvtrust_evidence": JSON text}, "nonce": str?}`` (module docstring: exactly one of the two
    quote names). Raises ``EvidenceError`` (code ``attested_body_refused``)."""

    def refuse(message: str) -> EvidenceError:
        return EvidenceError(message, code="attested_body_refused")

    try:
        value = load_json(data, "the attested body", MAX_ATTESTED_BODY_BYTES, EvidenceError)
    except EvidenceError as exc:
        raise refuse(str(exc)) from None
    inner = value.get("evidence") if isinstance(value, dict) else None
    if not isinstance(inner, dict):
        raise refuse("the attested body has no evidence object")
    named = [name for name in ATTESTED_QUOTE_FIELDS if name in inner]
    if len(named) != 1:
        raise refuse(
            "the attested body names its quote as both tdx_quote and quote"
            if named
            else "the attested body names no quote (tdx_quote or quote)"
        )
    (quote_field,) = named
    try:
        quote = b64decode_strict(
            inner[quote_field], f"the attested quote ({quote_field})", EvidenceError
        )
    except EvidenceError as exc:
        raise refuse(str(exc)) from None
    text = inner.get("nvtrust_evidence")
    if not isinstance(text, str):
        raise refuse("the attested body's nvtrust_evidence is not JSON text")
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError:
        raise refuse("the attested body's nvtrust_evidence is not UTF-8 text") from None
    try:
        gpus = load_json(encoded, "nvtrust_evidence", MAX_ATTESTED_BODY_BYTES, EvidenceError)
    except EvidenceError as exc:
        raise refuse(str(exc)) from None
    nonce = value.get("nonce")
    if nonce is not None and not isinstance(nonce, str):
        raise refuse("the attested body's nonce is not text")
    return AttestedBody(quote=quote, gpu_evidence=gpus, nonce=nonce, quote_field=quote_field)
