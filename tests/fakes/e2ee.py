"""Synthetic Chutes TEE instance evidence for the E2EE checks. Test-only: nothing here is
hardware evidence. Real Chutes bodies come from the probe (``models check --probe``).

- ``Instance``: a TEE instance as the checks see it: an instance id, a listed ML-KEM-768 public
  key (1,184 bytes; the checks never encapsulate to it, so its bytes are arbitrary), an RSA
  attestation certificate and key (the in-TD attestation service's TLS key), and measurements.
- ``evidence_document``: the instance's v1 evidence answer for a nonce, built as chutes-api and the
  chute build it: a TDX quote v4 (chutes-attest's layout, ``tee.tdx_quote``) whose REPORTDATA is
  ``sha256(nonce + e2e_pubkey) || sha256(SPKI(certificate))``, GPU evidence entries, and the
  attestation proxy's answer (``attested_body``) signed RSA-PKCS1v15-SHA256 by the certificate's
  key. Keyword arguments break one thing at a time.
- ``gpu_answer``: NRAS's answer on an instance's GPU evidence and the key set, as the runner VM
  records them (``tests.fakes.nras``: synthetic, signed by a test key that ``nras.test_policy()``
  pins beside NVIDIA's anchors). Each instance's GPU entries are ``tests.fakes.nras``'s: a PEM
  chain per GPU and an SPDM report signing Protected-PCIe mode, 8 GPUs as the row describes.
- ``pcs_answers``: the four Intel PCS answers a dcap-qvl collateral document was assembled from,
  recorded as the runner VM records them (``chutes.sandbox-collateral-response.v1`` bodies), for
  the collateral assembly R7 rebuilds (``chutes_sandboxes.e2ee.collateral``).
- ``FakeIntel``: stands in for chutes-attest's offline DCAP verification (``checks.QuoteVerifier``):
  it accepts exactly the quotes it issued, over ``COLLATERAL`` (dcap-qvl's collateral JSON shape,
  with synthetic contents), and refuses anything else as Intel's verifier does. Intel's real
  verification is ``tests/unit/test_e2ee_hardware.py``'s.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from chutes_sandboxes.e2ee import checks, nonce
from tests.fakes import nras as fake_nras
from tests.fakes import tee

MODEL = "moonshotai/Kimi-K2.6-TEE"
CHUTE = "8f2c1d34-5a6b-4c7d-9e0f-1a2b3c4d5e6f"
SESSION_SHA256 = hashlib.sha256(b"a run's session").hexdigest()
AT = dt.datetime(2026, 11, 8, 12, 0, tzinfo=dt.UTC)
COLLATERAL = {
    "synthetic": "dcap collateral issued by FakeIntel",
    "tcb_info": json.dumps(
        {
            "id": "TDX",
            "issueDate": "2026-11-08T00:58:05Z",
            "nextUpdate": "2026-12-08T00:58:05Z",
            "tcbEvaluationDataNumber": 20,
        }
    ),
    "qe_identity": json.dumps(
        {
            "id": "TD_QE",
            "issueDate": "2026-11-08T00:53:00Z",
            "nextUpdate": "2026-12-08T00:53:00Z",
            "tcbEvaluationDataNumber": 20,
        }
    ),
}
MRTD = "A1" * 48
RUNTIME_RTMRS = ["B0" * 48, "B1" * 48, "B2" * 48, "B3" * 48]
GPU_COUNT = 8  # the GPUs an instance's evidence covers: the whole baseboard, as the row's
ROW_GPU_COUNT = 8  # the GPUs of the whole VM a measurement row describes


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _certificate(key: rsa.RSAPrivateKey, name: str) -> bytes:
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(tee.NOT_BEFORE)
        .not_valid_after(tee.NOT_AFTER)
        .sign(key, hashes.SHA256())
    )
    return tee.der(cert)


@dataclass
class Instance:
    instance_id: str = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9"
    label: str = "instance-1"
    mrtd: str = MRTD
    rtmrs: list[str] = field(default_factory=lambda: list(RUNTIME_RTMRS))
    gpus: int = GPU_COUNT
    # The GPUs' architecture: HOPPER (Protected-PCIe H200s) or BLACKWELL (MPT B300s).
    arch: str = "HOPPER"
    # Each GPU's report, by index, in place of the architecture's (client 0.5.2's one-GPU form:
    # ``spt_report``); None keeps the architecture's.
    report: Callable[[int], bytes] | None = None

    @property
    def public_key(self) -> bytes:
        seed = hashlib.sha256(self.label.encode()).digest()
        return (seed * 37)[:1184]

    @property
    def e2e_pubkey(self) -> str:
        return b64(self.public_key)

    @property
    def key(self) -> rsa.RSAPrivateKey:
        return tee.rsa_key(f"e2ee-attestation-{self.label}")

    @property
    def certificate(self) -> bytes:
        return _certificate(self.key, self.label)

    def gpu_evidence(
        self, count: int | None = None, arch: str | None = None
    ) -> list[dict[str, Any]]:
        return fake_nras.gpu_evidence(
            self.label,
            self.gpus if count is None else count,
            arch=arch or self.arch,
            report=self.report,
        )

    def spt_report(self, index: int) -> bytes:
        """A Blackwell GPU's report signing single-GPU passthrough mode (FEATURE_FLAG SPT,
        OPAQUE_DATA_VERSION 1, no PROTECTED_PCIE_STATUS), as RTX PRO 6000s sign it."""
        return fake_nras.spdm_report(
            feature_flag=fake_nras.SPT, status=None, label=f"{self.label}-{index}"
        )


def listing_body(*instances: Instance, nonces: int = 3) -> bytes:
    return json.dumps(
        {
            "instances": [
                {
                    "instance_id": inst.instance_id,
                    "e2e_pubkey": inst.e2e_pubkey,
                    "nonces": [f"{inst.label}-nonce-token-{n:02d}-padding" for n in range(nonces)],
                }
                for inst in instances
            ],
            "nonce_expires_in": 60,
            "nonce_expires_at": 1_762_603_260,
        }
    ).encode()


def model_list_body(
    model: str = MODEL, chute_id: str | None = CHUTE, confidential: Any = True
) -> bytes:
    entry: dict[str, Any] = {"id": model, "context_length": 262144, "object": "model"}
    if chute_id is not None:
        entry["chute_id"] = chute_id
    if confidential is not None:
        entry["confidential_compute"] = confidential
    other = {"id": "other/model", "chute_id": "1" * 8, "confidential_compute": False}
    return json.dumps({"object": "list", "data": [other, entry]}).encode()


def measurement_row(
    inst: Instance | None = None,
    *,
    name: str = "tdx-h200x8",
    version: str = "1.2.0",
    gpus: int = ROW_GPU_COUNT,
    expected_gpus: tuple[str, ...] = ("h200",),
) -> dict[str, Any]:
    inst = inst or Instance()
    names = ("RTMR0", "RTMR1", "RTMR2", "RTMR3")
    return {
        "version": version,
        "name": name,
        "mrtd": inst.mrtd,
        "boot_rtmrs": dict(zip(names, [*inst.rtmrs[:3], "0" * 96], strict=True)),
        "runtime_rtmrs": dict(zip(names, inst.rtmrs, strict=True)),
        "expected_gpus": list(expected_gpus),
        "gpu_count": gpus,
        "fingerprint": f"fp-{name}",
    }


def measurements_body(*rows: dict[str, Any]) -> bytes:
    return json.dumps(list(rows) if rows else [measurement_row()]).encode()


def report_data(inst: Instance, evidence_nonce: str, *, certificate: bytes | None = None) -> bytes:
    cert = x509.load_der_x509_certificate(certificate or inst.certificate)
    return (
        nonce.key_binding(evidence_nonce, inst.e2e_pubkey)
        + hashlib.sha256(tee.spki(cert.public_key())).digest()
    )


@dataclass
class Built:
    """An evidence document and the parts a test may need."""

    body: bytes
    quote: bytes
    gpu_evidence: list[dict[str, Any]]
    report_data: bytes


def evidence_document(
    inst: Instance,
    evidence_nonce: str,
    *,
    intel: FakeIntel | None = None,
    report: bytes | None = None,
    td_attributes: bytes = tee.TD_ATTRIBUTES_PRODUCTION,
    gpus: list[dict[str, Any]] | None = None,
    certificate: bytes | None = None,
    signing_key: rsa.RSAPrivateKey | None = None,
    attested: dict[str, Any] | None = None,
    attested_bytes: bytes | None = None,
    signed: bool = True,
    instance_id: str | None = None,
    mrtd: str | None = None,
    rtmrs: list[str] | None = None,
    quote_field: str = "tdx_quote",
    tee_type: str | None = None,
) -> Built:
    """``quote_field``: the attested body's name for its quote (``tdx_quote``; ``quote`` as VM
    version 1.5.0 writes it). ``tee_type``: the document's ``tee_type`` member (absent when None;
    production sends ``"tdx"``)."""
    quote = tee.tdx_quote(
        report_data=report if report is not None else report_data(inst, evidence_nonce),
        mrtd=mrtd or inst.mrtd,
        rtmrs=rtmrs or inst.rtmrs,
        td_attributes=td_attributes,
    )
    if intel is not None:
        intel.issue(quote)
    gpu = inst.gpu_evidence() if gpus is None else gpus
    body = (
        attested
        if attested is not None
        else {
            "evidence": {quote_field: b64(quote), "nvtrust_evidence": json.dumps(gpu)},
            "nonce": evidence_nonce,
        }
    )
    raw = attested_bytes if attested_bytes is not None else json.dumps(body).encode()
    key = signing_key or inst.key
    signature = key.sign(raw, padding.PKCS1v15(), hashes.SHA256())
    document = {
        "quote": b64(quote),
        "gpu_evidence": gpu,
        "instance_id": instance_id,
        "certificate": b64(certificate or inst.certificate),
        "signature": b64(signature) if signed else None,
        "attested_body": b64(raw) if signed else None,
    }
    if tee_type is not None:
        document["tee_type"] = tee_type
    return Built(json.dumps(document).encode(), quote, gpu, quote[48 + 520 : 48 + 584])


def report_sha256s(gpus: list[dict[str, Any]]) -> list[str]:
    return [hashlib.sha256(base64.b64decode(g["evidence"])).hexdigest() for g in gpus]


def gpu_answer(built: Built, **changes: Any) -> Any:
    """The recorded NRAS exchange for ``built``'s GPU evidence under its REPORTDATA[0:32]
    (``tests.fakes.nras.answer_for``; ``changes`` as it takes them)."""
    return fake_nras.answer_for(built.gpu_evidence, built.report_data[:32].hex(), **changes)


@dataclass
class FakeIntel:
    """chutes-attest's offline DCAP verification, for synthetic quotes (module docstring)."""

    issued: set[str] = field(default_factory=set)
    status: str = "UpToDate"
    policy_passes: bool = True

    def issue(self, quote: bytes) -> bytes:
        self.issued.add(hashlib.sha256(quote).hexdigest())
        return quote

    def __call__(self, raw: bytes, collateral: Any, *, now: dt.datetime) -> Any:
        assert now.tzinfo is not None
        if collateral != COLLATERAL:
            raise checks.QuoteUnverifiable("the supplied DCAP collateral is malformed: synthetic")
        if hashlib.sha256(bytes(raw)).hexdigest() not in self.issued:
            raise checks.QuoteRejected("Intel DCAP verification failed: FakeIntel did not sign it")
        rows = [
            SimpleNamespace(
                name="tcb_status", passed=self.policy_passes, detail=f"TCB status={self.status}"
            )
        ]
        return SimpleNamespace(status=self.status, checks=rows, passed=self.policy_passes)


# ------------------------------------------------------------------ Intel PCS's collateral answers

PCS_HEADERS = {
    "pck_crl": "SGX-PCK-CRL-Issuer-Chain",
    "tcb_info": "TCB-Info-Issuer-Chain",
    "qe_identity": "SGX-Enclave-Identity-Issuer-Chain",
    "root_ca_crl": None,
}


def pcs_answers(document: dict[str, Any], *, ca: str = "platform") -> dict[str, bytes]:
    """The four Intel PCS answers a dcap-qvl collateral document (``QuoteCollateralV3`` JSON) was
    assembled from, each recorded as the runner VM records it
    (``sandbox_session.collateral_response``): the CRLs' bytes, the TCB Info and QE Identity
    answers ``{<member>, "signature"}``, and each PEM issuer chain URL-encoded as Intel sends it in
    its header (``chutes_sandboxes.e2ee.collateral``)."""
    from urllib.parse import quote

    from chutes_sandboxes import sandbox_session as ss
    from chutes_sandboxes.e2ee import collateral

    fmspc = json.loads(document["tcb_info"])["fmspc"]
    urls = collateral.collateral_urls(fmspc, ca)
    answers = {
        "pck_crl": bytes.fromhex(document["pck_crl"]),
        "tcb_info": (
            '{"tcbInfo":'
            + document["tcb_info"]
            + ',"signature":"'
            + document["tcb_info_signature"]
            + '"}'
        ).encode(),
        "qe_identity": (
            '{"enclaveIdentity":'
            + document["qe_identity"]
            + ',"signature":"'
            + document["qe_identity_signature"]
            + '"}'
        ).encode(),
        "root_ca_crl": bytes.fromhex(document["root_ca_crl"]),
    }
    chains = {
        "pck_crl": document["pck_crl_issuer_chain"],
        "tcb_info": document["tcb_info_issuer_chain"],
        "qe_identity": document["qe_identity_issuer_chain"],
    }
    return {
        kind: ss.collateral_response(
            url=urls[kind],
            http_status=200,
            issuer_chain_header=PCS_HEADERS[kind],
            issuer_chain=quote(chains[kind], safe="-") if kind in chains else None,
            body=answers[kind],
        )
        for kind in collateral.KINDS
    }
