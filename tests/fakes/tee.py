"""Synthetic TEE evidence for the offline verifier's whole-bundle tests. Test-only: nothing here
is hardware evidence, and nothing here is used by the per-check tests with real vectors
(``tests/fixtures/verify/``).

A whole bundle needs evidence that binds the bundle's own (fixture-signed) v3 sessions, which no
real quote does, so the hardware roots are synthetic and the tests install them where chutes-attest
pins its roots (``SyntheticRoots.install``, through pytest's ``monkeypatch``):

- **Intel TDX:** ``tdx_quote`` builds a TDX quote v4 that chutes-attest parses (REPORTDATA, MRTD,
  RTMRs, the TD identity registers and TDATTRIBUTES at their TD10 offsets), with a placeholder
  signature section. A real DCAP signature cannot be made, so ``SyntheticIntel`` stands in for
  ``chutes_attest.offline.verify_tdx_quote_offline``: it "verifies" exactly the quotes it issued
  (by sha256), over the collateral it issued, and refuses anything else as Intel's verifier does
  (``TdxQuoteRejected``). D4 with Intel's real verifier is ``tests/unit/test_verify_trust.py``'s.
  The collateral's signer is checked before that verifier (``trust.tdx.collateral_signers``), so
  the synthetic collateral carries a real chain, ``intel_pki``: a synthetic SGX root CA, which the
  test pins (``intel_root.INTEL_SGX_ROOT_CA_DER``), and the TCB signing certificate it issues.
- **AMD SEV-SNP:** a real ECDSA-P384 chain (ARK and ASK RSA, the VCEK P-384 with its productName
  and TCB extensions), a report signed by the VCEK, the GHCB certificate table and a CRL signed
  by the ARK; the test pins the synthetic ARK as ``Milan``'s (``snp_verify.ARK_PUBKEY_SHA384``).
  Port of sek8s ``tests/fixtures/snp_synthetic.py``.
- **The GCE vTPM:** a Google-shaped AK chain (root, intermediate with the TPM AIK EKU, AK with
  Google's instance-identity extension) and a TPMS_ATTEST quote over the PCRs, RSASSA-signed by
  the AK; the test pins the synthetic root and intermediate SPKI (``gcp_vtpm``). The event log
  carries a ``SecureBoot`` variable event, so PCR7 replays.
- **Google's firmware endorsements:** a GCE TCB PKI and ``VMLaunchEndorsement`` protobufs (port of
  chutes-api ``tests/unit/gce_endorsement_testkit.py``); the verifier takes the synthetic root as
  ``TrustInputs.gce_tcb_root_der``. ``synthetic_tdvf`` is an OVMF image with a TDVF CFV section.
"""

from __future__ import annotations

import base64
import datetime as dt
import functools
import hashlib
import struct
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

UTC = dt.UTC
NOT_BEFORE = dt.datetime(2025, 1, 1, tzinfo=UTC)
NOT_AFTER = dt.datetime(2045, 1, 1, tzinfo=UTC)
PSS_SALT32 = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def _name(common_name: str, **extra: str) -> x509.Name:
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    for oid, value in extra.items():
        attributes.append(x509.NameAttribute(getattr(NameOID, oid), value))
    return x509.Name(attributes)


@functools.cache
def rsa_key(label: str, bits: int = 2048) -> rsa.RSAPrivateKey:
    """An RSA key per label for this test process (RSA has no seeded generation)."""
    del label
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def p384_key(label: str) -> ec.EllipticCurvePrivateKey:
    value = int.from_bytes(hashlib.sha384(label.encode()).digest(), "big")
    return ec.derive_private_key(value % (2**383) + 1, ec.SECP384R1())


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def spki(public_key: Any) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


# ------------------------------------------------------------------ Intel TDX


TD_ATTRIBUTES_PRODUCTION = bytes.fromhex("0000001000000000")  # SEPT_VE_DISABLE (bit 28) only


def tdx_quote(
    *,
    report_data: bytes,
    mrtd: str,
    rtmrs: Sequence[str],
    mr_owner: str = "AB" * 48,
    mr_config_id: str = "0" * 96,
    mr_owner_config: str = "0" * 96,
    td_attributes: bytes = TD_ATTRIBUTES_PRODUCTION,
) -> bytes:
    """A TDX quote v4 chutes-attest parses (sek8s ``tests/fixtures/tdx_synthetic.py``'s layout),
    with a placeholder signature: never DCAP-valid."""
    signature = bytes(range(64))
    quote = bytearray(636 + len(signature))
    struct.pack_into(
        "<HHI16s20s",
        quote,
        0,
        4,
        2,
        0x81,
        bytes.fromhex("939A7233F79C4CA9940A0DB3957F0607"),
        bytes(20),
    )
    body = 48
    quote[body + 120 : body + 128] = td_attributes
    quote[body + 136 : body + 184] = bytes.fromhex(mrtd)
    quote[body + 184 : body + 232] = bytes.fromhex(mr_config_id)
    quote[body + 232 : body + 280] = bytes.fromhex(mr_owner)
    quote[body + 280 : body + 328] = bytes.fromhex(mr_owner_config)
    for index, value in enumerate(rtmrs):
        start = body + 328 + 48 * index
        quote[start : start + 48] = bytes.fromhex(value)
    quote[body + 520 : body + 584] = report_data
    struct.pack_into("<I", quote, 632, len(signature))
    quote[636:] = signature
    return bytes(quote)


TCB_SIGNING_CN = "Intel SGX TCB Signing"


def p256_key(label: str) -> ec.EllipticCurvePrivateKey:
    value = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big")
    return ec.derive_private_key(value % (2**255) + 1, ec.SECP256R1())


def intel_cert(
    common_name: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: x509.Certificate | None,
    issuer_key: ec.EllipticCurvePrivateKey,
    *,
    ca: bool,
    not_before: dt.datetime = NOT_BEFORE,
    not_after: dt.datetime = NOT_AFTER,
) -> x509.Certificate:
    """A certificate shaped as Intel's SGX ones (P-256, ECDSA-SHA256); ``issuer`` None: self-signed."""
    subject = _name(common_name, ORGANIZATION_NAME="Intel Corporation")
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if issuer is None else issuer.subject)
        .public_key(key.public_key())
        .serial_number(int.from_bytes(hashlib.sha256(common_name.encode()).digest()[:8], "big"))
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA256())
    )


def pem_chain(*certs: x509.Certificate) -> str:
    """An issuer chain as Intel PCS sends it: the PEM certificates one after another."""
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in certs)


@dataclass(frozen=True)
class IntelPki:
    """A synthetic Intel SGX root CA and the TCB signing certificate it issues."""

    root: x509.Certificate
    root_key: ec.EllipticCurvePrivateKey
    tcb_signing: x509.Certificate

    @property
    def root_der(self) -> bytes:
        return der(self.root)

    @property
    def signer_chain(self) -> str:
        """The issuer chain of a TCB Info or a QE Identity: the TCB signing certificate, the root."""
        return pem_chain(self.tcb_signing, self.root)


@functools.cache
def intel_pki() -> IntelPki:
    root_key = p256_key("intel-sgx-root")
    root = intel_cert("Intel SGX Root CA", root_key, None, root_key, ca=True)
    signing = intel_cert(TCB_SIGNING_CN, p256_key("intel-tcb-signing"), root, root_key, ca=False)
    return IntelPki(root=root, root_key=root_key, tcb_signing=signing)


SYNTHETIC_COLLATERAL = {
    "synthetic": "dcap collateral issued by SyntheticIntel",
    "tcb_info_issuer_chain": intel_pki().signer_chain,
    "qe_identity_issuer_chain": intel_pki().signer_chain,
}


@dataclass
class SyntheticIntel:
    """Stands in for Intel's DCAP verification of the quotes it issued (module docstring)."""

    issued: set[str] = field(default_factory=set)

    def issue(self, quote: bytes) -> bytes:
        self.issued.add(hashlib.sha256(quote).hexdigest())
        return quote

    def verify(self, raw: bytes, collateral: Any, *, now: Any, **_kwargs: Any) -> Any:
        from chutes_attest import tdx_policy
        from chutes_attest.tdx_verify import TdxQuoteRejected, TdxVerdict, VerifierUnavailable

        if collateral != SYNTHETIC_COLLATERAL:
            raise VerifierUnavailable("the supplied DCAP collateral is malformed: synthetic")
        if hashlib.sha256(bytes(raw)).hexdigest() not in self.issued:
            raise TdxQuoteRejected(
                "Intel DCAP verification failed: synthetic Intel did not sign it"
            )
        td = bytes(raw)[48 : 48 + 584]
        return TdxVerdict(
            verified={
                "status": "UpToDate",
                "advisory_ids": [],
                "report": {"TD10": {"mr_td": td[136:184].hex(), "rt_mr0": td[328:376].hex()}},
            },
            checks=[tdx_policy.PolicyCheck("tcb_status", True, "UpToDate (synthetic)")],
        )


# ------------------------------------------------------------------ AMD SEV-SNP


SNP_TCB = {"bootloader": 10, "tee": 0, "snp": 30, "microcode": 230}
_TCB_BYTES = {"bootloader": 0, "tee": 1, "snp": 6, "microcode": 7}
_TCB_OIDS = {
    "bootloader": "1.3.6.1.4.1.3704.1.3.1",
    "tee": "1.3.6.1.4.1.3704.1.3.2",
    "snp": "1.3.6.1.4.1.3704.1.3.3",
    "microcode": "1.3.6.1.4.1.3704.1.3.8",
}
_PRODUCT_NAME_OID = "1.3.6.1.4.1.3704.1.2"


def pack_tcb(parts: dict[str, int]) -> int:
    value = 0
    for component, byte in _TCB_BYTES.items():
        value |= (parts[component] & 0xFF) << (8 * byte)
    return value


def snp_report_body(
    *,
    report_data: bytes,
    measurement: str,
    policy: int,
    vmpl: int = 0,
    tcb: dict[str, int] = SNP_TCB,
) -> bytes:
    """The signed body (0x000..0x29F) of a v3 report (sek8s ``snp_synthetic``'s writer)."""
    body = bytearray(0x2A0)
    struct.pack_into("<I", body, 0x00, 3)
    struct.pack_into("<Q", body, 0x08, policy)
    struct.pack_into("<I", body, 0x30, vmpl)
    struct.pack_into("<Q", body, 0x38, pack_tcb(tcb))
    body[0x50:0x90] = report_data
    body[0x90:0xC0] = bytes.fromhex(measurement)
    struct.pack_into("<Q", body, 0x180, pack_tcb(tcb))
    body[0x188:0x18B] = bytes((0x19, 0x01, 0x01))
    body[0x1A0:0x1E0] = hashlib.sha512(b"synthetic chip").digest()
    struct.pack_into("<Q", body, 0x1E0, pack_tcb(tcb))
    body[0x1E8:0x1EB] = bytes((0, 55, 1))
    body[0x1EC:0x1EF] = bytes((0, 55, 1))
    struct.pack_into("<Q", body, 0x1F0, pack_tcb(tcb))
    return bytes(body)


@dataclass(frozen=True)
class SnpChain:
    ark: x509.Certificate
    ask: x509.Certificate
    vcek: x509.Certificate
    vcek_key: ec.EllipticCurvePrivateKey
    issuer_key: rsa.RSAPrivateKey

    @property
    def ark_spki_sha384(self) -> str:
        return hashlib.sha384(spki(self.ark.public_key())).hexdigest()

    def ghcb_table(self) -> bytes:
        certs = [der(self.vcek), der(self.ask), der(self.ark)]
        header = 24 * (len(certs) + 1)
        table = bytearray(header + sum(len(cert) for cert in certs))
        offset = header
        for index, cert in enumerate(certs):
            table[index * 24 : index * 24 + 16] = bytes([index + 1]) * 16
            struct.pack_into("<II", table, index * 24 + 16, offset, len(cert))
            table[offset : offset + len(cert)] = cert
            offset += len(cert)
        return bytes(table)

    def sign(self, body: bytes) -> bytes:
        signature = self.vcek_key.sign(body, ec.ECDSA(hashes.SHA384()))
        r_value, s_value = decode_dss_signature(signature)
        report = bytearray(1184)
        report[:0x2A0] = body
        report[0x2A0 : 0x2A0 + 72] = r_value.to_bytes(72, "little")
        report[0x2A0 + 72 : 0x2A0 + 144] = s_value.to_bytes(72, "little")
        return bytes(report)

    def crl(
        self,
        *,
        revoked: Sequence[int] = (),
        last: dt.datetime = NOT_BEFORE,
        next_: dt.datetime = NOT_AFTER,
    ) -> bytes:
        """An ARK-issued CRL (AMD KDS's shape), listing ``revoked`` serials (ASK 2, VCEK 3)."""
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.ark.subject)
            .last_update(last)
            .next_update(next_)
        )
        for serial in revoked:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(NOT_BEFORE)
                .build()
            )
        return builder.sign(self.issuer_key, hashes.SHA384()).public_bytes(
            serialization.Encoding.DER
        )


def _snp_cert(public_key, subject, issuer, key, serial, *, ca, extensions=()) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    for oid, value in extensions:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier(oid), value), critical=False
        )
    return builder.sign(key, hashes.SHA384())


@functools.cache
def snp_chain(product_name: str = "Milan-B0") -> SnpChain:
    issuer_key = rsa_key("snp-ark", 2048)
    vcek_key = p384_key("snp-vcek")
    ark = _snp_cert(
        issuer_key.public_key(), _name("ARK-Milan"), _name("ARK-Milan"), issuer_key, 1, ca=True
    )
    ask = _snp_cert(
        issuer_key.public_key(), _name("SEV-Milan"), ark.subject, issuer_key, 2, ca=True
    )
    extensions = [(oid, b"\x02\x01" + bytes([SNP_TCB[c]])) for c, oid in _TCB_OIDS.items()]
    name = product_name.encode("ascii")
    extensions.append((_PRODUCT_NAME_OID, b"\x16" + bytes([len(name)]) + name))
    vcek = _snp_cert(
        vcek_key.public_key(),
        _name("SEV-VCEK"),
        ask.subject,
        issuer_key,
        3,
        ca=False,
        extensions=extensions,
    )
    return SnpChain(ark=ark, ask=ask, vcek=vcek, vcek_key=vcek_key, issuer_key=issuer_key)


# ------------------------------------------------------------------ the GCE vTPM


GOOGLE_ATTESTATION_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.1.21")
TPM_AIK_EKU = ObjectIdentifier("2.23.133.8.1")
SECURITY_FLAGS = {2: True, 3: False, 4: False, 5: False}


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _der_int(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True)
    return _tlv(0x02, raw)


def instance_identity(
    *, zone: str, project_number: int, project_id: str, instance_id: int, instance_name: str
) -> bytes:
    """Google's AK attestation extension (chutes-attest ``_parse_google_instance_identity``)."""
    flags = b"".join(
        _tlv(0xA0 + tag, _tlv(0x01, b"\xff" if value else b"\x00"))
        for tag, value in sorted(SECURITY_FLAGS.items())
    )
    security = _tlv(0x30, _tlv(0xA0, _der_int(0)) + _tlv(0xA1, _tlv(0x01, b"\xff")) + flags)
    return _tlv(
        0x30,
        _tlv(0x0C, zone.encode())
        + _der_int(project_number)
        + _tlv(0x0C, project_id.encode())
        + _der_int(instance_id)
        + _tlv(0x0C, instance_name.encode())
        + _tlv(0xA0, security),
    )


@dataclass(frozen=True)
class GoogleAk:
    root: x509.Certificate
    intermediate: x509.Certificate
    ak: x509.Certificate
    ak_key: rsa.RSAPrivateKey
    intermediate_key: rsa.RSAPrivateKey
    identity: dict[str, Any]

    @property
    def intermediate_spki_sha256(self) -> str:
        return hashlib.sha256(spki(self.intermediate.public_key())).hexdigest()


def _usage(**set_bits: bool) -> x509.KeyUsage:
    bits = dict(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    bits.update(set_bits)
    return x509.KeyUsage(**bits)


@functools.cache
def google_ak(
    *,
    zone: str = "us-central1-a",
    project_number: int = 123456789012,
    project_id: str = "synthetic-project",
    instance_id: int = 4815162342108,
    instance_name: str = "sbx-synthetic",
    intermediate_crl_url: str | None = None,
) -> GoogleAk:
    root_key, inter_key, ak_key = rsa_key("g-root"), rsa_key("g-inter"), rsa_key("g-ak")
    root_name = _name("EK/AK CA Root")
    root = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(1)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name("EK/AK CA Intermediate"))
        .issuer_name(root_name)
        .public_key(inter_key.public_key())
        .serial_number(2)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([TPM_AIK_EKU]), critical=False)
    )
    if intermediate_crl_url is not None:
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        [x509.UniformResourceIdentifier(intermediate_crl_url)], None, None, None
                    )
                ]
            ),
            critical=False,
        )
    intermediate = builder.sign(root_key, hashes.SHA256())
    identity = {
        "zone": zone,
        "project_number": project_number,
        "project_id": project_id,
        "instance_id": instance_id,
        "instance_name": instance_name,
    }
    ak = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Google Compute Engine"),
                    x509.NameAttribute(NameOID.LOCALITY_NAME, zone),
                    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, project_id),
                    x509.NameAttribute(NameOID.COMMON_NAME, str(instance_id)),
                ]
            )
        )
        .issuer_name(intermediate.subject)
        .public_key(ak_key.public_key())
        .serial_number(3)
        .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=UTC))
        .not_valid_after(dt.datetime(2056, 1, 1, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(digital_signature=True), critical=True)
        .add_extension(
            x509.UnrecognizedExtension(GOOGLE_ATTESTATION_OID, instance_identity(**identity)),
            critical=False,
        )
        .sign(inter_key, hashes.SHA256())
    )
    return GoogleAk(root, intermediate, ak, ak_key, inter_key, identity)


def tpms_attest(extra_data: bytes, pcrs: dict[int, bytes]) -> bytes:
    """A TPMS_ATTEST quote over one SHA-256 bank selecting exactly ``pcrs``."""
    bitmap = bytearray(3)
    for index in pcrs:
        bitmap[index // 8] |= 1 << (index % 8)
    digest = hashlib.sha256(b"".join(pcrs[i] for i in sorted(pcrs))).digest()
    return (
        struct.pack(">IH", 0xFF544347, 0x8018)
        + struct.pack(">H", 4)
        + b"\x00\x0b\x00\x00"
        + struct.pack(">H", len(extra_data))
        + extra_data
        + bytes(17)
        + bytes(8)
        + struct.pack(">I", 1)
        + struct.pack(">HB", 0x000B, 3)
        + bytes(bitmap)
        + struct.pack(">H", len(digest))
        + digest
    )


def tpmt_signature(key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return struct.pack(">HHH", 0x0014, 0x000B, len(signature)) + signature


EFI_GLOBAL_VARIABLE = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")


def _uefi_variable(guid: uuid.UUID, name: str, value: bytes) -> bytes:
    encoded = name.encode("utf-16-le")
    return guid.bytes_le + struct.pack("<QQ", len(name), len(value)) + encoded + value


def event_log(*, secure_boot: int = 1) -> tuple[bytes, bytes]:
    """``(log, pcr7)``: a crypto-agile TCG log whose PCR7 events (the SecureBoot variable and a
    separator) replay to ``pcr7``."""
    spec = (
        b"Spec ID Event03\x00"
        + struct.pack("<IBBBB", 0, 0, 2, 0, 2)
        + struct.pack("<I", 2)
        + struct.pack("<HH", 0x0004, 20)
        + struct.pack("<HH", 0x000B, 32)
        + b"\x00"
    )
    log = struct.pack("<II", 0, 3) + bytes(20) + struct.pack("<I", len(spec)) + spec
    pcr7 = bytes(32)
    events = [
        (0x80000001, _uefi_variable(EFI_GLOBAL_VARIABLE, "SecureBoot", bytes([secure_boot]))),
        (0x00000004, b"\x00\x00\x00\x00"),
    ]
    for event_type, data in events:
        sha1, sha256 = hashlib.sha1(data).digest(), hashlib.sha256(data).digest()  # noqa: S324
        log += struct.pack("<III", 7, event_type, 2)
        log += struct.pack("<H", 0x0004) + sha1 + struct.pack("<H", 0x000B) + sha256
        log += struct.pack("<I", len(data)) + data
        pcr7 = hashlib.sha256(pcr7 + sha256).digest()
    return log, pcr7


# ------------------------------------------------------------------ Google's endorsements


GCE_FAMILY_ID_BYTES = bytes.fromhex("f73a6949e8f3473b9553e40e056fa3a2")


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _field(number: int, wire_type: int, value: Any) -> bytes:
    key = _varint((number << 3) | wire_type)
    if wire_type == 0:
        return key + _varint(value)
    return key + _varint(len(value)) + bytes(value)


@dataclass(frozen=True)
class GcePki:
    root_der: bytes
    signer_key: rsa.RSAPrivateKey
    signer_der: bytes


@functools.lru_cache(maxsize=1)
def gce_pki() -> GcePki:
    root_key = rsa_key("gce-root", 3072)
    ski = x509.SubjectKeyIdentifier.from_public_key(root_key.public_key())
    root = (
        x509.CertificateBuilder()
        .subject_name(_name("test-gce-cc-tcb-root"))
        .issuer_name(_name("test-gce-cc-tcb-root"))
        .public_key(root_key.public_key())
        .serial_number(1)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(ski, critical=False)
        .sign(root_key, hashes.SHA256(), rsa_padding=PSS_SALT32)
    )
    signer_key = rsa_key("gce-signer", 3072)
    signer = (
        x509.CertificateBuilder()
        .subject_name(_name("test-gce-uefi-signer"))
        .issuer_name(_name("test-gce-cc-tcb-root"))
        .public_key(signer_key.public_key())
        .serial_number(7)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(dt.datetime(2031, 1, 1, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(digital_signature=True), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=ski.digest,
                authority_cert_issuer=None,
                authority_cert_serial_number=None,
            ),
            critical=False,
        )
        .sign(root_key, hashes.SHA256(), rsa_padding=PSS_SALT32)
    )
    return GcePki(root_der=der(root), signer_key=signer_key, signer_der=der(signer))


def endorsement(
    *,
    uefi_sha384: bytes,
    tdx_mrtds: Sequence[str] = (),
    snp_measurements: dict[int, str] | None = None,
    svn: int = 2,
    cl_spec: int = 957008435,
    when: dt.datetime = dt.datetime(2026, 6, 1, tzinfo=UTC),
) -> bytes:
    """A ``VMLaunchEndorsement`` signed by the synthetic GCE PKI (chutes-api testkit layout).
    ``cl_spec`` and ``when`` are the build's changelist and Google's signing time (the client's
    firmware code floor is changelist 919307640, 2026-05-21: ``trust.gce``)."""
    pki = gce_pki()
    stamp = _field(1, 0, int(when.timestamp())) + _field(2, 0, 0)
    parts = [_field(1, 2, stamp), _field(2, 0, cl_spec), _field(4, 2, pki.signer_der)]
    parts.append(_field(5, 2, uefi_sha384))
    if snp_measurements is not None:
        entries = [
            _field(2, 2, _field(1, 0, key) + _field(2, 2, bytes.fromhex(value)))
            for key, value in sorted(snp_measurements.items())
        ]
        block = _field(1, 0, svn) + b"".join(entries)
        block += (
            _field(3, 2, GCE_FAMILY_ID_BYTES) + _field(4, 2, b"\x11" * 16) + _field(5, 0, 0x70000)
        )
        parts.append(_field(7, 2, block))
    if tdx_mrtds:
        entries = [_field(2, 2, _field(3, 2, bytes.fromhex(mrtd))) for mrtd in tdx_mrtds]
        parts.append(_field(8, 2, _field(1, 0, svn) + b"".join(entries)))
    golden = b"".join(parts)
    signature = pki.signer_key.sign(golden, PSS_SALT32, hashes.SHA256())
    return _field(1, 2, golden) + _field(2, 2, signature)


_TABLE_FOOTER_GUID = bytes.fromhex("de82b596b21ff745baeaa366c55a082d")
_TDX_METADATA_GUID = bytes.fromhex("35657ae44a989847865e4685a7bf8ec2")


def synthetic_tdvf(cfv: bytes, *, size: int = 0x10000) -> bytes:
    """An OVMF image whose TDVF metadata names ``cfv`` (at offset 0) as its CFV section
    (chutes-api testkit ``synthetic_tdvf``)."""
    fw = bytearray(size)
    fw[: len(cfv)] = cfv
    sections = [
        (len(cfv), 0x1000, 0xFFE20000, 0x1000, 0, 1),
        (0, len(cfv), 0xFFE00000, -(-len(cfv) // 0x1000) * 0x1000, 1, 0),
        (0, 0, 0x809000, 0x2000, 2, 0),
        (0, 0, 0x800000, 0x6000, 3, 0),
    ]
    descriptor_offset = size - 0x1000
    descriptor = b"TDVF" + struct.pack("<III", 16 + 32 * len(sections), 1, len(sections))
    for section in sections:
        descriptor += struct.pack("<IIQQII", *section)
    fw[descriptor_offset : descriptor_offset + len(descriptor)] = descriptor
    entry = struct.pack("<I", size - descriptor_offset) + struct.pack("<H", 4 + 18)
    entry += _TDX_METADATA_GUID
    footer = struct.pack("<H", len(entry) + 18) + _TABLE_FOOTER_GUID
    table_end = size - 32
    fw[table_end - len(footer) - len(entry) : table_end] = entry + footer
    return bytes(fw)


def evaluate_rtmr0_template(template: dict[str, Any], cfv_sha384: str) -> str:
    """The RTMR0 template rule, written here so fixtures need no chutes-attest:
    ``fold(sha384(before_cfv || cfv), after_cfv)`` (upper-case hex)."""
    register = hashlib.sha384(
        bytes.fromhex(template["before_cfv"]) + bytes.fromhex(cfv_sha384)
    ).digest()
    for digest in template["after_cfv"]:
        register = hashlib.sha384(register + bytes.fromhex(digest)).digest()
    return register.hex().upper()


def cfv_sha384(cfv: bytes) -> str:
    """The CFV digest of ``synthetic_tdvf(cfv)`` (its CFV section is ``cfv``)."""
    return hashlib.sha384(cfv).hexdigest()


def gce_pcr0(svn: int, technology: str = "sev-snp") -> str:
    """GCE's PCR0 rule, written here: the sha256 fold of the S-CRTM version, the GCE
    NonHostInfo event (technology byte: SEV 1, SEV-ES 2, TDX 3, SEV-SNP 4) and the separator."""
    events = (
        f"GCE Virtual Firmware v{svn}\0".encode("utf-16-le"),
        b"GCE NonHostInfo\x00"
        + bytes([{"sev": 1, "sev-es": 2, "tdx": 3, "sev-snp": 4}[technology]])
        + bytes(15),
        bytes(4),
    )
    register = bytes(32)
    for event in events:
        register = hashlib.sha256(register + hashlib.sha256(event).digest()).digest()
    return register.hex().upper()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# ------------------------------------------------------------------ installing the roots


@dataclass
class SyntheticRoots:
    """The synthetic hardware roots a test installs where chutes-attest pins its own."""

    intel: SyntheticIntel = field(default_factory=SyntheticIntel)

    def install(self, monkeypatch: Any) -> None:
        from chutes_attest import gce_endorsement, gcp_vtpm, intel_root, offline, snp_verify

        monkeypatch.setattr(intel_root, "INTEL_SGX_ROOT_CA_DER", intel_pki().root_der)
        monkeypatch.setattr(gce_endorsement, "GCE_CC_TCB_ROOT_DER", gce_pki().root_der)
        monkeypatch.setitem(snp_verify.ARK_PUBKEY_SHA384, "Milan", snp_chain().ark_spki_sha384)
        google = google_ak()
        monkeypatch.setattr(
            gcp_vtpm,
            "GCE_EK_AK_CA_ROOT_PEM",
            google.root.public_bytes(serialization.Encoding.PEM),
        )
        monkeypatch.setattr(
            gcp_vtpm, "_GOOGLE_EK_AK_INTERMEDIATE_SPKI_SHA256", {google.intermediate_spki_sha256}
        )
        monkeypatch.setattr(offline, "verify_tdx_quote_offline", self.intel.verify)

    def pinned(self) -> dict[str, Any]:
        """What ``install`` pins, as JSON a child process reads (``CHILD_ROOTS``): the roots'
        bytes (the RSA roots are this process's own) and the quotes synthetic Intel issued so far.
        Write it after the export a child verifies was written."""
        google = google_ak()
        return {
            "intel_root_der": intel_pki().root_der.hex(),
            "gce_root_der": gce_pki().root_der.hex(),
            "ark_milan_sha384": snp_chain().ark_spki_sha384,
            "google_root_pem": google.root.public_bytes(serialization.Encoding.PEM).decode(),
            "google_intermediate_spki_sha256": google.intermediate_spki_sha256,
            "collateral": SYNTHETIC_COLLATERAL,
            "issued": sorted(self.intel.issued),
        }


# A child process's ``install``: Python source defining ``install_synthetic_roots(path)``, which
# pins ``SyntheticRoots.pinned()``'s JSON at ``path`` where ``install`` pins it in this process,
# importing chutes-attest only (a child that must not import this package's tests or runner).
CHILD_ROOTS = """
def install_synthetic_roots(path):
    import hashlib
    import json

    from chutes_attest import gce_endorsement, gcp_vtpm, intel_root, offline, snp_verify
    from chutes_attest import tdx_policy
    from chutes_attest.tdx_verify import TdxQuoteRejected, TdxVerdict, VerifierUnavailable

    with open(path, encoding="utf-8") as handle:
        pinned = json.load(handle)
    issued = set(pinned["issued"])
    collateral_pinned = pinned["collateral"]

    def verify(raw, collateral, *, now, **_kwargs):
        if collateral != collateral_pinned:
            raise VerifierUnavailable("the supplied DCAP collateral is malformed: synthetic")
        if hashlib.sha256(bytes(raw)).hexdigest() not in issued:
            raise TdxQuoteRejected("Intel DCAP verification failed: synthetic Intel did not sign it")
        td = bytes(raw)[48 : 48 + 584]
        return TdxVerdict(
            verified={
                "status": "UpToDate",
                "advisory_ids": [],
                "report": {"TD10": {"mr_td": td[136:184].hex(), "rt_mr0": td[328:376].hex()}},
            },
            checks=[tdx_policy.PolicyCheck("tcb_status", True, "UpToDate (synthetic)")],
        )

    intel_root.INTEL_SGX_ROOT_CA_DER = bytes.fromhex(pinned["intel_root_der"])
    gce_endorsement.GCE_CC_TCB_ROOT_DER = bytes.fromhex(pinned["gce_root_der"])
    snp_verify.ARK_PUBKEY_SHA384["Milan"] = pinned["ark_milan_sha384"]
    gcp_vtpm.GCE_EK_AK_CA_ROOT_PEM = pinned["google_root_pem"].encode()
    gcp_vtpm._GOOGLE_EK_AK_INTERMEDIATE_SPKI_SHA256 = {pinned["google_intermediate_spki_sha256"]}
    offline.verify_tdx_quote_offline = verify
"""


__all__ = [
    "CHILD_ROOTS",
    "ExtendedKeyUsageOID",
    "GoogleAk",
    "SnpChain",
    "SyntheticIntel",
    "SyntheticRoots",
    "endorsement",
    "event_log",
    "gce_pki",
    "google_ak",
    "intel_cert",
    "intel_pki",
    "pem_chain",
    "snp_chain",
    "snp_report_body",
    "synthetic_tdvf",
    "tdx_quote",
    "tpms_attest",
    "tpmt_signature",
]
