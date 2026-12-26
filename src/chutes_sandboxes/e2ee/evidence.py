"""A Chutes instance's evidence document, v1 (checks I3-I7).

``GET /instances/{instance_id}/evidence?nonce=<64 hex>`` answers chutes-api's
``TeeInstanceEvidence`` (``api/server/schemas.py``)::

    {"quote": b64 TDX quote, "gpu_evidence": [per-GPU objects], "instance_id": str | null,
     "certificate": b64 DER certificate, "signature": b64 | null, "attested_body": b64 | null,
     "tee_type": "tdx" | absent, "gpu_evidence_raw": JSON text | null | absent,
     "nvswitch_evidence_raw": JSON text | null | absent, "workload": object | null | absent}

- ``quote``: the instance's TDX quote. REPORTDATA[32:64] is the sha256 of the certificate's DER
  SubjectPublicKeyInfo (sek8s ``providers/base.py`` ``_build_report_data``). REPORTDATA[0:32]
  depends on the TEE VM image (the two forms below). The instance asks its VM for the quote with
  ``n = sha256(nonce + e2e_pubkey)`` (``nonce.key_binding``; chutes SDK ``verify.py``
  ``_fetch_evidence``).
- ``certificate``: the in-TD attestation service's TLS certificate; ``signature`` is
  RSA-PKCS1v15-SHA256 over ``attested_body`` by its key (chutes-api ``docs/tee-verification.md``).
- ``attested_body``: the attestation proxy's raw answer, the bytes the signature covers: the
  caller's ``nonce`` (the chute adds it; chutes SDK ``verify.py`` ``_fetch_evidence``) beside
  ``evidence``, which holds the quote and the evidence of its form. The quote's member is named by
  the TEE VM version's attestation proxy: ``tdx_quote`` (chutes-api 3b5609f4 ``api/server/
  client.py`` ``get_chute_evidence`` reads only that name), or ``quote``, which production's VM
  versions 1.5.0 and later write (1.4.1 instances write ``tdx_quote``). Exactly one of the two is
  read; a body naming both, or neither, is refused.
- ``tee_type``: production sends ``"tdx"``; chutes-api 3b5609f4 does not send it.
  Absent or ``"tdx"`` is read; any other value (an AMD SEV-SNP report, say) is refused: only TDX
  evidence is read here.
- ``gpu_evidence_raw``, ``nvswitch_evidence_raw``, ``workload``: chutes-api's copies of the
  attested body's evidence texts and workload (the second and third from VM image 1.6.0 on; null
  or absent before). They are read only for the bound form, where each must equal the signed
  body's (check I5).

**The two forms**, named by the attested body's member for its GPU evidence (``EVIDENCE_FORMS``):

- ``nvtrust_evidence`` (``UNBOUND_FORM``, VM images before 1.6.0): REPORTDATA[0:32] is ``n``
  itself, and each GPU report's SPDM request carries ``n`` (REPORTDATA[0:32]).
- ``gpu_evidence`` (``BOUND_FORM``, VM image 1.6.0 and later; sek8s ``workload/digest.py``
  ``bind_nonce``): REPORTDATA[0:32] is ``sha256(n ‖ image digest ‖ sha256(chute_id) ‖
  sha256(config_id) ‖ sha256(gpu_evidence) ‖ sha256(nvswitch_evidence))`` over raw bytes: ``n``'s
  32 bytes, the 32 bytes of the workload's ``sha256:`` image digest, the ids hashed as UTF-8, and
  the two evidence texts hashed exactly as the body gives them (UTF-8). The body adds
  ``nvswitch_evidence`` (JSON text, ``[]`` when the VM is given no NVSwitches) and ``workload``
  (``image_digest``, ``chute_id``, ``config_id``: the pod that asked for the quote, read by the
  guest itself from its container runtime and the pod's labels). Each GPU report's SPDM request
  carries ``n``, which in this form is not REPORTDATA[0:32]. The guest gives a quote without a
  workload only to callers that are not a chute pod (server registration, validators), never to
  an instance's evidence, so a ``gpu_evidence`` body without one is refused.

A body naming both GPU members, or neither, or an ``nvtrust_evidence`` body that names
``nvswitch_evidence`` or ``workload``, is refused (``FORM_MIXED``, ``FORM_UNKNOWN``); so is an
entry whose own copies give the other form than its signed body (``checks.evidence_form``). The
form is never guessed by trying one and then the other.

``parse_evidence`` keeps every field's bytes and parses the quote's fields with ``parse_tdx_quote``:
a TDX quote v4 (the layout chutes-api's ``TdxQuote.from_bytes`` and chutes-attest's ``parse_quote``
read, at the same offsets), or a v5 quote whose body descriptor names a TD 1.0 or TD 1.5 report
(the versions the shared TDX policy may accept; the TD 1.5 report begins with the
TD 1.0 fields). Parsing is not verification: Intel's signature and the TDX policy are I3's
(``checks.check_hardware``, chutes-attest over dcap-qvl), which decides whether a version passes.
"""

from __future__ import annotations

import hashlib
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes.e2ee import E2EEError, b64decode_strict, load_json
from chutes_sandboxes.e2ee.nonce import INSTANCE_ID

MAX_EVIDENCE_BYTES = 8 * 1024 * 1024  # the relay's evidence bound
MAX_ATTESTED_BODY_BYTES = 8 * 1024 * 1024
MAX_GPUS = 64
# The two evidence forms (module docstring), by the attested body's GPU member.
UNBOUND_FORM = "nvtrust_evidence"
BOUND_FORM = "gpu_evidence"
EVIDENCE_FORMS = (UNBOUND_FORM, BOUND_FORM)
# The first VM image that writes the bound form (sek8s changelogs/vm, 1.6.0).
BOUND_FORM_MIN_VERSION = (1, 6, 0)
# Refusal codes of the form (the record names them in a check's detail).
FORM_MIXED = "evidence_form_mixed"
FORM_UNKNOWN = "evidence_form_unknown"
FORM_MISMATCH = "evidence_form_mismatch"
WORKLOAD_MISSING = "workload_missing"
WORKLOAD_REFUSED = "workload_refused"
WORKLOAD_KEYS = ("image_digest", "chute_id", "config_id")
MAX_WORKLOAD_ID = 128
IMAGE_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
# At most 9 digits a part: a longer one reads as no version, never as an int too large to parse.
_VERSION = re.compile(r"([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(?![0-9])")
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
class Workload:
    """The pod a bound quote was issued to (module docstring): the ``sha256:`` registry digest of
    its chute container's image, and its chute and launch config ids."""

    image_digest: str
    chute_id: str
    config_id: str

    @property
    def image_digest_bytes(self) -> bytes:
        match = IMAGE_DIGEST.fullmatch(self.image_digest)
        if match is None:  # pragma: no cover - parse_workload refuses it
            raise EvidenceError("the workload's image digest is not sha256:<64 hex>")
        return bytes.fromhex(match.group(1))

    def record(self) -> dict[str, str]:
        return {name: getattr(self, name) for name in WORKLOAD_KEYS}


def parse_workload(value: Any, what: str) -> Workload:
    """A workload object: exactly ``WORKLOAD_KEYS``, ``image_digest`` ``sha256:`` and 64 lowercase
    hex, the ids text of 1-``MAX_WORKLOAD_ID`` characters that UTF-8 can encode. Raises
    ``EvidenceError`` (code ``WORKLOAD_REFUSED``)."""
    if not isinstance(value, dict):
        raise EvidenceError(f"{what} is not an object", code=WORKLOAD_REFUSED)
    if set(value) != set(WORKLOAD_KEYS):
        raise EvidenceError(
            f"{what} does not name exactly {', '.join(WORKLOAD_KEYS)}", code=WORKLOAD_REFUSED
        )
    digest = value["image_digest"]
    if not isinstance(digest, str) or IMAGE_DIGEST.fullmatch(digest) is None:
        raise EvidenceError(f"{what}: image_digest is not sha256:<64 hex>", code=WORKLOAD_REFUSED)
    for name in ("chute_id", "config_id"):
        item = value[name]
        if not isinstance(item, str) or not 1 <= len(item) <= MAX_WORKLOAD_ID:
            raise EvidenceError(
                f"{what}: {name} is not text of 1-{MAX_WORKLOAD_ID} characters",
                code=WORKLOAD_REFUSED,
            )
        try:
            item.encode("utf-8")
        except UnicodeEncodeError:
            raise EvidenceError(
                f"{what}: {name} is not UTF-8 text", code=WORKLOAD_REFUSED
            ) from None
    return Workload(digest, value["chute_id"], value["config_id"])


def image_version(version: Any) -> tuple[int, int, int] | None:
    """A measurement row's VM image version as numbers: its leading ``major.minor.patch``, each
    part of 1-9 digits (chutes-api compares the same part); None when it has none."""
    match = _VERSION.match(version) if isinstance(version, str) else None
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def form_of_version(version: Any) -> str | None:
    """The form a VM image of ``version`` writes (``BOUND_FORM`` from ``BOUND_FORM_MIN_VERSION``
    on), or None when the version cannot be read."""
    parsed = image_version(version)
    if parsed is None:
        return None
    return BOUND_FORM if parsed >= BOUND_FORM_MIN_VERSION else UNBOUND_FORM


@dataclass(frozen=True)
class AttestedBody:
    """What the signed attestation-proxy answer says: its quote's bytes, its GPU evidence, the
    nonce it names (None when it names none) and the member its quote came from
    (``ATTESTED_QUOTE_FIELDS``). ``form`` is its evidence form (``EVIDENCE_FORMS``); ``gpu_text``
    the GPU evidence's JSON text as signed. A bound body also carries ``nvswitch_text`` (the
    NVSwitch evidence's JSON text as signed), ``nvswitch`` (that text parsed) and ``workload``."""

    quote: bytes
    gpu_evidence: Any
    nonce: str | None
    quote_field: str = "tdx_quote"
    form: str = UNBOUND_FORM
    gpu_text: str = ""
    nvswitch_text: str | None = None
    nvswitch: Any = None
    workload: Workload | None = None


@dataclass(frozen=True)
class Evidence:
    """A parsed evidence document (module docstring). ``sha256`` is the sha256 of the document's
    exact bytes; for an entry of the chute-wide answer (``chute_evidence``), whose own bytes are
    a part of that answer, it is the sha256 of the entry's canonical JSON (sorted keys, no
    whitespace), and the record names the answer's bytes. ``gpu_evidence_raw``,
    ``nvswitch_evidence_raw`` and ``workload`` are chutes-api's copies as the document gives them
    (None when absent or null), read only for the bound form (``checks``)."""

    quote: TdxQuote
    gpu_evidence: tuple[Mapping[str, Any], ...]
    instance_id: str | None
    certificate: bytes  # DER
    signature: bytes | None
    attested_body: bytes | None
    sha256: str
    tee_type: str | None = None
    gpu_evidence_raw: Any = None
    nvswitch_evidence_raw: Any = None
    workload: Any = None

    @property
    def entry_form(self) -> str:
        """The form the document's own copies give: ``BOUND_FORM`` when it carries NVSwitch
        evidence or a workload (VM image 1.6.0 and later), else ``UNBOUND_FORM``. chutes-api sends
        ``gpu_evidence_raw`` for both forms, so it does not tell them apart."""
        if self.nvswitch_evidence_raw is not None or self.workload is not None:
            return BOUND_FORM
        return UNBOUND_FORM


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
        gpu_evidence_raw=value.get("gpu_evidence_raw"),
        nvswitch_evidence_raw=value.get("nvswitch_evidence_raw"),
        workload=value.get("workload"),
    )


def _json_text(inner: Mapping[str, Any], name: str, refuse: Any) -> tuple[str, Any]:
    """A member of the attested evidence that is JSON text: the text and its parsed value."""
    text = inner.get(name)
    if not isinstance(text, str):
        raise refuse(f"the attested body's {name} is not JSON text")
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError:
        raise refuse(f"the attested body's {name} is not UTF-8 text") from None
    try:
        return text, load_json(encoded, name, MAX_ATTESTED_BODY_BYTES, EvidenceError)
    except EvidenceError as exc:
        raise refuse(str(exc)) from None


def parse_attested_body(data: bytes) -> AttestedBody:
    """The signed attestation-proxy answer: ``{"evidence": {"tdx_quote" | "quote": b64,
    "nvtrust_evidence": JSON text}, "nonce": str?}`` before VM image 1.6.0, ``{"evidence":
    {"quote": b64, "gpu_evidence": JSON text, "nvswitch_evidence": JSON text, "workload": {...}},
    "nonce": str?}`` from it (module docstring: exactly one of the two quote names and one of the
    two forms). Raises ``EvidenceError``: code ``attested_body_refused``, or for the form
    ``FORM_MIXED``, ``FORM_UNKNOWN``, ``WORKLOAD_MISSING`` or ``WORKLOAD_REFUSED``; the code ends
    the message, so a check's detail names it."""

    def refuse(message: str, code: str = "attested_body_refused") -> EvidenceError:
        if code != "attested_body_refused":
            message = f"{message} ({code})"
        return EvidenceError(message, code=code)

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
    forms = [name for name in EVIDENCE_FORMS if name in inner]
    if len(forms) != 1:
        raise (
            refuse("the attested body names both nvtrust_evidence and gpu_evidence", FORM_MIXED)
            if forms
            else refuse(
                "the attested body names no GPU evidence (nvtrust_evidence or gpu_evidence)",
                FORM_UNKNOWN,
            )
        )
    (form,) = forms
    nvswitch_text: str | None = None
    nvswitch: Any = None
    workload: Workload | None = None
    if form == UNBOUND_FORM:
        later = [name for name in ("nvswitch_evidence", "workload") if name in inner]
        if later:
            raise refuse(
                f"the attested body names nvtrust_evidence beside {' and '.join(later)}, which "
                "only the gpu_evidence form carries",
                FORM_MIXED,
            )
    text, gpus = _json_text(inner, form, refuse)
    if form == BOUND_FORM:
        nvswitch_text, nvswitch = _json_text(inner, "nvswitch_evidence", refuse)
        if not isinstance(nvswitch, list):
            # The guest writes a list (``[]`` without switches); ``null`` or any other value is
            # no NVSwitch evidence it gives.
            raise refuse("the attested body's nvswitch_evidence is not a JSON list")
        if inner.get("workload") is None:
            raise refuse(
                "the attested body's gpu_evidence form names no workload: the guest gives one "
                "to every chute pod",
                WORKLOAD_MISSING,
            )
        try:
            workload = parse_workload(inner["workload"], "the attested body's workload")
        except EvidenceError as exc:
            raise refuse(str(exc), WORKLOAD_REFUSED) from None
    nonce = value.get("nonce")
    if nonce is not None and not isinstance(nonce, str):
        raise refuse("the attested body's nonce is not text")
    return AttestedBody(
        quote=quote,
        gpu_evidence=gpus,
        nonce=nonce,
        quote_field=quote_field,
        form=form,
        gpu_text=text,
        nvswitch_text=nvswitch_text,
        nvswitch=nvswitch,
        workload=workload,
    )
