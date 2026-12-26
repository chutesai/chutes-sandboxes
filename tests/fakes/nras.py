"""Synthetic NVIDIA GPU evidence and NRAS answers for the in-process GPU check (check I7).
Test-only: nothing here is NVIDIA's.

- ``gpu_evidence(label, count)``: GPU entries as Chutes serves them (``certificate``, ``evidence``,
  ``arch``): a PEM certificate chain per GPU whose identity certificate (above the leaf, a subject
  serial number, no DICE FWID) is the GPU's own, and an SPDM GET_MEASUREMENTS report whose opaque
  data signs Protected-PCIe mode (FEATURE_FLAG PPCIE, OPAQUE_DATA_VERSION 1,
  PROTECTED_PCIE_STATUS 0xaa) unless told otherwise; for ``arch="BLACKWELL"`` multi-GPU
  passthrough mode instead (FEATURE_FLAG MPT, OPAQUE_DATA_VERSION 1, no PROTECTED_PCIE_STATUS, as
  real B300 reports sign it). nv-attest's own parsers read them
  (``chain.chain_identity``, ``spdm.parse_gpu_report``). ``layout`` writes the reports in NVIDIA's
  versioned opaque-data layout.
- ``answer_body(request)``: NRAS's ``/v4/attest/gpu`` answer to a request body, ``[["JWT",
  overall], {"GPU-<i>": token}]``, every token ES384-signed by a test signing key whose
  certificate a test intermediate issued, with the claims NRAS's claims 3.0 answers carry (the
  recorded capture's set) and every claim nv-attest's policy requires, or for a request in claims
  4.0 that version's three new claims too; keyword arguments change one thing at a time.
- ``jwks_body()``: the key set naming the test signing key with ``x5c`` [signing certificate,
  test intermediate].
- ``test_policies()``: ``test_policy()`` for each claims version.
- ``test_policy()``: the packaged appraisal policy with the test intermediate added to its pinned
  anchors, under the packaged digest (as nv-attest's synthetic vectors do), so verdicts record the
  digest every consumer pins. The packaged policy alone refuses every token here.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import functools
import hashlib
import json
import struct
from collections.abc import Callable, Mapping
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from chutes_sandboxes.e2ee import nras
from tests.fakes import tee

KID = "chutes-sandboxes-test-nras-kid-not-nvidia"
IAT = 1_794_139_140  # 2026-11-08T11:59:00Z, a minute before the E2EE fakes' clock (e2ee.AT)
EXP = IAT + 3600
ANSWERED_AT = IAT + 60
NOT_BEFORE = dt.datetime(2025, 1, 1, tzinfo=dt.UTC)
NOT_AFTER = dt.datetime(2040, 1, 1, tzinfo=dt.UTC)
SPT = 0
MPT = 1
PPCIE = 2
STATUS_ON = 0xAA
DEVICE_CLAIMS: dict[str, Any] = {
    "measres": "success",
    "x-nvidia-gpu-arch-check": True,
    "x-nvidia-gpu-attestation-report-parsed": True,
    "x-nvidia-gpu-attestation-report-nonce-match": True,
    "x-nvidia-gpu-attestation-report-signature-verified": True,
    "x-nvidia-gpu-attestation-report-cert-chain-fwid-match": True,
    "x-nvidia-gpu-driver-rim-fetched": True,
    "x-nvidia-gpu-driver-rim-schema-validated": True,
    "x-nvidia-gpu-driver-rim-signature-verified": True,
    "x-nvidia-gpu-driver-rim-version-match": True,
    "x-nvidia-gpu-driver-rim-measurements-available": True,
    "x-nvidia-gpu-vbios-rim-fetched": True,
    "x-nvidia-gpu-vbios-rim-schema-validated": True,
    "x-nvidia-gpu-vbios-rim-signature-verified": True,
    "x-nvidia-gpu-vbios-rim-version-match": True,
    "x-nvidia-gpu-vbios-rim-measurements-available": True,
    "x-nvidia-gpu-vbios-index-no-conflict": True,
    "secboot": True,
    "dbgstat": "disabled",
    "x-nvidia-gpu-driver-version": "595.71.05",
    "x-nvidia-gpu-vbios-version": "96.00.D9.00.02",
    "x-nvidia-attestation-warning": None,
    "hwmodel": "GH100",
    "oemid": "5703",
}
CHAIN_CLAIM = {
    "x-nvidia-cert-status": "valid",
    "x-nvidia-cert-ocsp-status": "good",
    "x-nvidia-cert-ocsp-nonce-matches": True,
    "x-nvidia-cert-ocsp-response-valid": True,
    "x-nvidia-cert-expiration-date": "2027-05-26T21:06:24",
    "x-nvidia-cert-revocation-reason": None,
}
# What claims 4.0 adds to every GPU token (as NVIDIA's 4.0 answers carry them).
NEW_CLAIMS_4: dict[str, Any] = {
    "x-nvidia-gpu-claims-version": "4.0",
    "x-nvidia-attester-claims": {},
    "x-nvidia-mismatch-opaque-data-records": None,
}
VERSIONED = (2, 0, 0)
CHAIN_CLAIMS = (
    "x-nvidia-gpu-attestation-report-cert-chain",
    "x-nvidia-gpu-driver-rim-cert-chain",
    "x-nvidia-gpu-vbios-rim-cert-chain",
)


def _name(common_name: str, serial: str | None = None) -> x509.Name:
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if serial is not None:
        attributes.append(x509.NameAttribute(NameOID.SERIAL_NUMBER, serial))
    return x509.Name(attributes)


def _certificate(
    subject: x509.Name,
    issuer: x509.Name,
    public_key: Any,
    signer: Any,
    serial: int,
    *,
    ca: bool,
    path_length: int | None = None,
    usage: str | None = None,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
    )
    if usage is not None:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=usage == "sign",
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=usage == "ca",
                crl_sign=usage == "ca",
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    return builder.sign(signer, hashes.SHA384())


# ------------------------------------------------------------------------- the NRAS test PKI


@functools.cache
def pki() -> dict[str, Any]:
    """The test root, intermediate (the test anchor) and signing certificate, and the keys."""
    root_key = tee.p384_key("nras-test-root")
    intermediate_key = tee.p384_key("nras-test-intermediate")
    signing_key = tee.p384_key("nras-test-signing")
    root_name = _name("Chutes Sandboxes Test NRAS Root (not NVIDIA)")
    intermediate_name = _name("Chutes Sandboxes Test NRAS Intermediate (not NVIDIA)")
    root = _certificate(
        root_name, root_name, root_key.public_key(), root_key, 1, ca=True, usage="ca"
    )
    intermediate = _certificate(
        intermediate_name,
        root_name,
        intermediate_key.public_key(),
        root_key,
        2,
        ca=True,
        path_length=0,
        usage="ca",
    )
    signing = _certificate(
        _name("Chutes Sandboxes Test NRAS Signing (not NVIDIA)"),
        intermediate_name,
        signing_key.public_key(),
        intermediate_key,
        3,
        ca=False,
        usage="sign",
    )
    return {
        "root": root,
        "intermediate": intermediate,
        "signing": signing,
        "signing_key": signing_key,
        "intermediate_key": intermediate_key,
    }


def anchor() -> str:
    """The sha256 of the test intermediate's DER (the anchor ``test_policy`` adds)."""
    return hashlib.sha256(tee.der(pki()["intermediate"])).hexdigest()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwk(
    *,
    kid: str = KID,
    x5c: list[x509.Certificate] | None = None,
    key: Any = None,
) -> dict[str, Any]:
    """The key set entry of the signing key (or ``key``), with ``x5c`` (default: [signing
    certificate, test intermediate])."""
    material = pki()
    numbers = (key or material["signing_key"]).public_key().public_numbers()
    chain = x5c if x5c is not None else [material["signing"], material["intermediate"]]
    return {
        "kty": "EC",
        "crv": "P-384",
        "kid": kid,
        "x": _b64url(numbers.x.to_bytes(48, "big")),
        "y": _b64url(numbers.y.to_bytes(48, "big")),
        "x5c": [_b64(tee.der(c)) for c in chain],
    }


def jwks_body(*keys: dict[str, Any]) -> bytes:
    """NRAS's key set: the test signing key unless ``keys`` are given."""
    return json.dumps({"keys": list(keys) if keys else [jwk()]}).encode()


@functools.cache
def test_policy(claims_version: str = nras.CLAIMS_VERSION) -> Any:
    """The packaged policy plus the test anchor, under the packaged digest (module docstring)."""
    packaged = nras.load_policy(claims_version)
    document = copy.deepcopy(packaged.document)
    document["signer"]["x5c_anchor_sha256s"] = [
        *document["signer"]["x5c_anchor_sha256s"],
        anchor(),
    ]
    return type(packaged)(document=document, sha256=packaged.sha256)


def test_policies() -> dict[str, Any]:
    """``test_policy`` for every claims version (``nras.load_policies``' form)."""
    return {version: test_policy(version) for version in nras.POLICY_SHA256S}


def sign(claims: Mapping[str, Any], *, kid: str = KID, key: Any = None) -> str:
    """An ES384 compact JWS of ``claims`` under ``kid`` (default: the test signing key)."""
    header = _b64url(json.dumps({"kid": kid, "alg": "ES384"}).encode())
    payload = _b64url(json.dumps(dict(claims)).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    der = (key or pki()["signing_key"]).sign(signing_input, ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(der)
    return f"{header}.{payload}.{_b64url(r.to_bytes(48, 'big') + s.to_bytes(48, 'big'))}"


# ------------------------------------------------------------------------- the GPU evidence


def _tlv(kind: int, value: bytes, layout: tuple[int, int, int] | None = None) -> bytes:
    """One opaque-data entry: type, size, value; in the versioned layout with a value type between
    type and size (0x82: raw hardware configuration, which no reader looks at)."""
    if layout is None:
        return struct.pack("<HH", kind, len(value)) + value
    if kind == 34:  # OPAQUE_DATA_VERSION, as a real versioned report writes it: minor, then major
        value = bytes([layout[1], layout[0]])
    return struct.pack("<HHH", kind, 0x82, len(value)) + value


def spdm_report(
    *,
    nonce: bytes = b"\0" * 32,
    feature_flag: int | None = PPCIE,
    opaque_data_version: int | None = 1,
    status: int | None = STATUS_ON,
    label: str = "gpu",
    layout: tuple[int, int, int] | None = None,
    profile: int = 0,
) -> bytes:
    """A GET_MEASUREMENTS request (37 bytes, the nonce at 4..36) and a MEASUREMENTS response with
    one measurement record, the nonce, the opaque-data TLVs and a placeholder signature.
    ``layout`` (major, minor, patch): the opaque data in NVIDIA's versioned layout."""
    request = bytes([0x11, 0xE0, 0x01, 0xFF]) + nonce + b"\0"
    record = hashlib.sha384(label.encode()).digest()
    opaque = b""
    if layout is not None:
        opaque = b"NVDAOD" + struct.pack("<H", profile) + bytes([*layout, 0])
    if status is not None:
        opaque += _tlv(21, bytes([status]), layout)
    if opaque_data_version is not None:
        opaque += _tlv(34, struct.pack("<I", opaque_data_version), layout)
    if feature_flag is not None:
        opaque += _tlv(36, struct.pack("<I", feature_flag), layout)
    opaque += _tlv(22, b"\x01" * 32, layout)  # SWITCH_PDI: four 8-byte PDIs, as H200s sign them
    header = bytes([0x11, 0x60, 0x00, 0x00, 0x01]) + len(record).to_bytes(3, "little")
    response = header + record + nonce + struct.pack("<H", len(opaque)) + opaque
    return request + response + b"\x5a" * 96


@functools.cache
def gpu_chain(label: str, index: int) -> bytes:
    """A GPU's PEM certificate chain: the per-firmware leaf, the GPU's identity certificate (a hex
    subject serial number, no DICE FWID) and a test device CA."""
    ca_key = tee.p384_key("nras-test-device-ca")
    ca_name = _name("Chutes Sandboxes Test GPU Device CA (not NVIDIA)")
    ca = _certificate(ca_name, ca_name, ca_key.public_key(), ca_key, 10, ca=True)
    device_key = tee.p384_key(f"gpu-{label}-{index}-device")
    serial = hashlib.sha256(f"{label}-{index}".encode()).hexdigest()[:16].upper()
    device_name = _name("GH100 A01 GSP BROM", serial=serial)
    device = _certificate(
        device_name, ca_name, device_key.public_key(), ca_key, 1000 + index, ca=True
    )
    leaf_key = tee.p384_key(f"gpu-{label}-{index}-leaf")
    leaf = _certificate(
        _name("GH100 A01 GSP FMC LF"),
        device_name,
        leaf_key.public_key(),
        device_key,
        int(serial, 16),
        ca=False,
    )
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (leaf, device, ca))


def gpu_evidence(
    label: str,
    count: int,
    *,
    arch: str = "HOPPER",
    report: Callable[[int], bytes] | None = None,
    layout: tuple[int, int, int] | None = None,
) -> list[dict[str, Any]]:
    """``count`` GPU entries for an instance ``label`` (module docstring); ``report(i)`` replaces
    GPU ``i``'s report. BLACKWELL GPUs sign multi-GPU passthrough mode (MPT, no status)."""

    def default(i: int) -> bytes:
        if arch == "BLACKWELL":
            return spdm_report(feature_flag=MPT, status=None, label=f"{label}-{i}", layout=layout)
        return spdm_report(label=f"{label}-{i}", layout=layout)

    return [
        {
            "arch": arch,
            "certificate": _b64(gpu_chain(label, i)),
            "evidence": _b64(report(i) if report else default(i)),
        }
        for i in range(count)
    ]


# ------------------------------------------------------------------------- the NRAS answer


def answer_body(
    request: bytes,
    *,
    overall: Mapping[str, Any] | None = None,
    device: Mapping[str, Any] | None = None,
    device_for: Mapping[int, Mapping[str, Any]] | None = None,
    names: list[str] | None = None,
    submods: Mapping[str, Any] | None = None,
    kid: str = KID,
    key: Any = None,
    iat: int = IAT,
) -> bytes:
    """NRAS's answer to ``request`` (a ``nras.gpu_request`` body) in the claims version it asks.
    ``overall`` and ``device`` update every overall or GPU claim set (a value ``...`` removes the
    claim); ``device_for`` one GPU's; ``names`` renames the detached keys; ``submods`` replaces the
    overall token's digests."""
    sent = json.loads(request)
    nonce = sent["nonce"]
    new = NEW_CLAIMS_4 if sent["claims_version"] == nras.VERSIONED_CLAIMS_VERSION else {}

    def apply(claims: dict[str, Any], change: Mapping[str, Any] | None) -> dict[str, Any]:
        for name, value in (change or {}).items():
            if value is ...:
                claims.pop(name, None)
            else:
                claims[name] = value
        return claims

    detached: dict[str, str] = {}
    keys = names or [f"GPU-{i}" for i in range(len(sent["evidence_list"]))]
    for index, item in enumerate(sent["evidence_list"]):
        if index >= len(keys):
            break
        chain = x509.load_pem_x509_certificates(base64.b64decode(item["certificate"]))
        claims: dict[str, Any] = {
            **copy.deepcopy(DEVICE_CLAIMS),
            **{name: dict(CHAIN_CLAIM) for name in CHAIN_CLAIMS},
            **copy.deepcopy(new),
            "eat_nonce": nonce,
            "iss": nras.NRAS_ISSUER,
            "iat": iat,
            "nbf": iat - 60,
            "exp": iat + 3600,
            "jti": f"test-jti-{index}",
            "ueid": str(chain[0].serial_number),
            "x-nvidia-gpu-switch-pdis": ["0101010101010101"] * 4,
        }
        apply(claims, device)
        apply(claims, (device_for or {}).get(index))
        detached[keys[index]] = sign(claims, kid=kid, key=key)
    top: dict[str, Any] = {
        "sub": "NVIDIA-PLATFORM-ATTESTATION",
        "x-nvidia-ver": sent["claims_version"],
        "nbf": iat - 60,
        "iss": nras.NRAS_ISSUER,
        "x-nvidia-overall-att-result": True,
        "submods": dict(submods)
        if submods is not None
        else {
            name: ["DIGEST", ["SHA-256", hashlib.sha256(token.encode()).hexdigest()]]
            for name, token in detached.items()
        },
        "eat_nonce": nonce,
        "exp": iat + 3600,
        "iat": iat,
        "jti": "test-jti-overall",
    }
    apply(top, overall)
    return json.dumps([["JWT", sign(top, kid=kid, key=key)], detached]).encode()


def answer_for(
    gpu_evidence: list[dict[str, Any]],
    nonce: str,
    *,
    status: int | None = 200,
    keys: bytes | None = None,
    answered_at: int = ANSWERED_AT,
    request: bytes | None = None,
    **changes: Any,
) -> nras.GpuAnswer:
    """The recorded exchange for these GPUs under ``nonce``: the request (or ``request``),
    NRAS's answer to the request these GPUs make (with ``changes``, as ``answer_body`` takes
    them) and the key set (``keys``: other key set bytes)."""
    built = nras.gpu_request(gpu_evidence, nonce)
    return nras.GpuAnswer(
        request=built if request is None else request,
        status=status,
        body=answer_body(built, **changes) if status is not None else b"",
        answered_at=answered_at,
        keys=nras.parse_gpu_keys(jwks_body() if keys is None else keys),
        error=None if status is not None else "no answer within 120 s",
    )


__all__ = [
    "ANSWERED_AT",
    "EXP",
    "IAT",
    "KID",
    "MPT",
    "SPT",
    "VERSIONED",
    "anchor",
    "answer_body",
    "answer_for",
    "gpu_chain",
    "gpu_evidence",
    "jwk",
    "jwks_body",
    "pki",
    "sign",
    "spdm_report",
    "test_policies",
    "test_policy",
]
