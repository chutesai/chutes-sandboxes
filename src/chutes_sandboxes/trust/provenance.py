"""Release provenance offline (check D10): the cosign blob signature
over a release's provenance payload, the payload's canonical form, and the map from a pin entry to
its signed provenance row (chutes-api's field map).

**Signature.** ``cosign verify-blob --key <provenance key> --signature <sig> <payload>``, as
chutes-api's ``api/releases/provenance.py`` ``verify_provenance_signature`` runs it, checks an
ECDSA P-256 SHA-256 signature (DER, base64 text) over the payload bytes. ``verify_signature`` does
the same with ``cryptography`` and no subprocess.

**Payload.** The canonical provenance document: sorted keys, compact separators, ASCII, no NaN,
no duplicate key, one trailing newline, at most 64 KiB (chutes-api ``load_canonical_provenance``).
``load`` checks that form and the fields the pin checks read (``tee_type``, ``provider: gcp``,
``image.sha256`` and the rows ``{name, vcpus, values}``); chutes-api's full schema validation ran
when the release was registered.

**The field map** (``pin_mismatches``), per row of the pin's ``measurement_name`` and ``vcpus``:

- TDX: ``values.rtmr1..3`` = the row's ``runtime_rtmrs.RTMR1..3``; ``firmware_policy``
  ``reference_mrtd`` = ``mrtd``, ``{acceptance, min_svn}`` = ``gcp_firmware``,
  ``rtmr0_template`` = ``gcp_rtmr0_template`` and ``rtmr0_alternatives`` =
  ``gcp_rtmr0_alternatives`` (both absent, or equal in order);
- SEV-SNP: ``values.vtpm_pcrs`` = ``vtpm_pcrs``, ``vtpm_security_flags``,
  ``firmware_policy.reference_measurement`` = ``measurement``, ``{acceptance, min_svn, vcpus,
  reference_svn}`` = ``gcp_firmware``, and ``platform_policy`` = ``snp_platform_policy``. A row
  without ``snp_platform_policy`` is a mismatch (a sandbox SEV-SNP entry always needs it).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

MAX_PROVENANCE = 64 * 1024
MAX_SIGNATURE = 16 * 1024
SNP_PLATFORM_POLICY_KEY = "snp_platform_policy"
# Client 0.4.3: a sandbox GCP build's signed lower-layer mode (chutes-api
# ``validate_sandbox_lower_layers``), which the release's shared pins declare.
LOWER_LAYERS_KEY = "sandbox_lower_layers"
LOWER_LAYERS_FIELDS = ("mode", "podman_version", "supports_shifting")
LOWER_LAYER_MODES = ("idmapped_shared", "per_slot_copy")
# Client 0.5.0: a sandbox GCP build's signed gVisor runtime
# (the shared module's ``check_sandbox_oci_runtimes``: absent or null for an image of runc only),
# which a shared pin's ``oci_runtimes`` may name only when signed here.
OCI_RUNTIMES_KEY = "sandbox_oci_runtimes"


class ProvenanceError(ValueError):
    """A provenance payload or signature that does not verify; the message names the check."""


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ProvenanceError(f"the provenance repeats the key {key}")
        out[key] = value
    return out


def _reject_constant(value: str) -> None:
    raise ProvenanceError(f"the provenance carries the JSON constant {value}")


def canonical_bytes(document: Mapping[str, Any]) -> bytes:
    """chutes-api's one accepted provenance representation."""
    return (
        json.dumps(
            document, allow_nan=False, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        ).encode("ascii")
        + b"\n"
    )


def verify_signature(payload: bytes, signature: bytes, keys: Sequence[bytes]) -> int:
    """The index in ``keys`` (public PEMs) of the key whose ECDSA P-256 SHA-256 signature
    ``signature`` (cosign's base64 text) verifies over ``payload``; ``ProvenanceError`` when none
    does."""
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    if not isinstance(signature, bytes) or not signature.strip() or len(signature) > MAX_SIGNATURE:
        raise ProvenanceError("the provenance signature is empty or too large")
    try:
        raw = base64.b64decode(b"".join(signature.split()), validate=True)
    except (binascii.Error, ValueError):
        raise ProvenanceError("the provenance signature is not base64") from None
    for index, pem in enumerate(keys):
        try:
            key = serialization.load_pem_public_key(pem)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            continue
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            continue
        try:
            key.verify(raw, payload, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            continue
        return index
    raise ProvenanceError("the provenance signature does not verify under the provenance key")


def load(payload: bytes) -> dict[str, Any]:
    """The canonical provenance document of ``payload`` (module docstring)."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_PROVENANCE:
        raise ProvenanceError("the provenance payload is empty or over 64 KiB")
    try:
        document = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, ProvenanceError):
            raise
        raise ProvenanceError("the provenance payload is not ASCII JSON") from None
    if not isinstance(document, dict):
        raise ProvenanceError("the provenance payload is not an object")
    if canonical_bytes(document) != payload:
        raise ProvenanceError("the provenance payload is not canonical JSON with one newline")
    image = document.get("image")
    rows = document.get("measurements")
    if (
        document.get("tee_type") not in ("tdx", "sev-snp")
        or not isinstance(image, dict)
        or not isinstance(image.get("sha256"), str)
        or not isinstance(rows, list)
        or not rows
        or not all(
            isinstance(row, dict)
            and isinstance(row.get("name"), str)
            and isinstance(row.get("vcpus"), int)
            and isinstance(row.get("values"), dict)
            for row in rows
        )
    ):
        raise ProvenanceError("the provenance payload lacks its tee_type, image or rows")
    return document


def release_lower_layers(document: Mapping[str, Any]) -> str:
    """The lower-layer mode a release provenance signs (``sandbox_lower_layers``: exactly its
    fields, the mode its ``supports_shifting`` answer gives: ``idmapped_shared`` for ``true``
    only); ``ProvenanceError`` when it signs none or one out of form."""
    block = document.get(LOWER_LAYERS_KEY)
    if not isinstance(block, dict) or sorted(block) != list(LOWER_LAYERS_FIELDS):
        raise ProvenanceError(f"the release provenance signs no {LOWER_LAYERS_KEY} block")
    shifting = block["supports_shifting"]
    expected = "idmapped_shared" if shifting == "true" else "per_slot_copy"
    if (
        not isinstance(shifting, str)
        or not isinstance(block["podman_version"], str)
        or block["mode"] not in LOWER_LAYER_MODES
        or block["mode"] != expected
    ):
        raise ProvenanceError(
            f"the release provenance's {LOWER_LAYERS_KEY} is not a mode with its answer"
        )
    return block["mode"]


def check_release(release: Mapping[str, Any], payload: bytes) -> dict[str, Any]:
    """``payload`` is ``release``'s provenance (pin set v2): its sha256 is the release's
    ``provenance_sha256``, it is canonical GCP provenance of the release's TEE and image, and
    every pin of the release has its row (``row``), each SEV-SNP row signing
    ``snp_platform_policy`` equal to the pin's ``platform_policy``, and each shared pin's
    ``lower_layers`` the mode the provenance signs (``release_lower_layers``; chutes-api
    ``pins.check_signed_provenance``), and (client 0.5.0) each pin's ``oci_runtimes`` a list the
    provenance's signed ``sandbox_oci_runtimes`` carries (the shared module's
    ``check_pin_oci_runtimes``; a shared pin is one declaring ``lower_layers``). Returns the
    document."""
    if hashlib.sha256(payload).hexdigest() != release["provenance_sha256"]:
        raise ProvenanceError(
            f"release {release['release_id']} provenance is not the document its "
            "provenance_sha256 names"
        )
    document = load(payload)
    if document.get("tee_type") != release["tee_type"] or document.get("provider") != "gcp":
        raise ProvenanceError(
            f"release {release['release_id']} provenance is not GCP {release['tee_type']}"
        )
    if document["image"]["sha256"] != release["image_sha256"]:
        raise ProvenanceError(f"release {release['release_id']} provenance is for another image")
    for pin in release["pins"]:
        values = row(document, pin)["values"]
        if "lower_layers" in pin and pin["lower_layers"] != release_lower_layers(document):
            raise ProvenanceError(
                f"pin {pin['measurement_name']}: its lower_layers differs from the signed "
                f"{LOWER_LAYERS_KEY} mode"
            )
        _check_oci_runtimes(pin, document)
        if pin["tee_type"] != "sev-snp":
            continue
        signed = values.get(SNP_PLATFORM_POLICY_KEY)
        if signed is None:
            raise ProvenanceError(
                f"pin {pin['measurement_name']}: its signed provenance row lacks "
                f"{SNP_PLATFORM_POLICY_KEY}"
            )
        if signed != pin["platform_policy"]:
            raise ProvenanceError(
                f"pin {pin['measurement_name']}: its platform_policy differs from the signed "
                f"{SNP_PLATFORM_POLICY_KEY}"
            )
    return document


def _check_oci_runtimes(pin: Mapping[str, Any], document: Mapping[str, Any]) -> None:
    from chutes_sandboxes import sandbox_session as ss

    try:
        ss.check_pin_oci_runtimes(
            pin.get("oci_runtimes"), document.get(OCI_RUNTIMES_KEY), shared="lower_layers" in pin
        )
    except ss.SessionError as exc:
        raise ProvenanceError(f"pin {pin['measurement_name']}: {exc}") from None


def row(document: Mapping[str, Any], pin: Mapping[str, Any]) -> dict[str, Any]:
    """The provenance row of the pin's measurement name, with the pin's vCPU count."""
    rows = [r for r in document["measurements"] if r["name"] == pin["measurement_name"]]
    if len(rows) != 1 or rows[0]["vcpus"] != pin.get("vcpus", rows[0]["vcpus"]):
        raise ProvenanceError(f"pin {pin['measurement_name']} has no signed provenance row")
    return rows[0]


def _differs(name: str, mine: Any, theirs: Any) -> list[str]:
    return [] if mine == theirs else [name]


def pin_mismatches(pin: Mapping[str, Any], values: Mapping[str, Any]) -> list[str]:
    """The pin fields that differ from the signed row's ``values`` (module docstring)."""
    firmware = pin["firmware_policy"]
    signed_firmware = values.get("gcp_firmware") or {}
    if pin["tee_type"] == "tdx":
        runtime = values.get("runtime_rtmrs") or {}
        out = []
        for index in (1, 2, 3):
            out += _differs(
                f"rtmr{index}", pin["values"][f"rtmr{index}"], runtime.get(f"RTMR{index}")
            )
        out += _differs("reference_mrtd", firmware["reference_mrtd"], values.get("mrtd"))
        out += _differs(
            "gcp_firmware",
            {"acceptance": firmware["acceptance"], "min_svn": firmware["min_svn"]},
            signed_firmware,
        )
        out += _differs(
            "rtmr0_template", firmware["rtmr0_template"], values.get("gcp_rtmr0_template")
        )
        out += _differs(
            "rtmr0_alternatives",
            firmware.get("rtmr0_alternatives"),
            values.get("gcp_rtmr0_alternatives"),
        )
        return out
    out = _differs("vtpm_pcrs", pin["values"]["vtpm_pcrs"], values.get("vtpm_pcrs"))
    out += _differs(
        "vtpm_security_flags", pin["vtpm_security_flags"], values.get("vtpm_security_flags")
    )
    out += _differs("measurement", firmware["reference_measurement"], values.get("measurement"))
    out += _differs(
        "gcp_firmware",
        {key: firmware[key] for key in ("acceptance", "min_svn", "vcpus", "reference_svn")},
        signed_firmware,
    )
    if SNP_PLATFORM_POLICY_KEY not in values:
        out.append(f"{SNP_PLATFORM_POLICY_KEY} (absent from the signed row)")
    else:
        out += _differs(
            SNP_PLATFORM_POLICY_KEY, pin["platform_policy"], values[SNP_PLATFORM_POLICY_KEY]
        )
    return out
