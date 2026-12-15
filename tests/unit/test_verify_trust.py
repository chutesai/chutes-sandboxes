"""The TEE checks D1-D13 with real vectors, through chutes-attest's offline entry (the ``verify``
extra: chutes-attest 0.8.5 built from the public chutesai/chutes-attest tag v0.8.5 from client
0.7.0, 0.8.3 from client 0.4.8, 0.8.2 from client 0.4.7, and dcap-qvl 0.5.3). With
``CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1`` (``scripts/check.sh``, in the Harbor env, which installs
the extra) a missing extra fails these tests; without it they are skipped, and a skip is not
evidence.

Real vectors (``tests/fixtures/verify/``, see its README):

- **Intel TDX:** one TD of an early development-stack export: its v1 session and signature,
  boot and serving certificates, records, the quote sandbox-api fetched, the DCAP collateral and
  Google's endorsement it captured, its enrollment statement and the pin set v1 it was admitted
  under. Its quote binds its session (D3), Intel's DCAP verifies it over the stored collateral
  at the fetch instant (D4), and so on.
- **AMD SEV-SNP:** a Genoa report with its VCEK, AMD KDS's Genoa chain and CRL; GCP Milan reports
  with their GHCB tables; GCE vTPM event logs with Secure Boot on and off.
- **Google's endorsements:** the three GCE launch endorsements chutes-api and sek8s test with.

Synthetic evidence (``tests/fakes/tee.py``) covers what no real vector shows: the RTMR0 half of
D6 (Google's binaries are never committed), a vTPM chain whose revocation is current."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from chutes_sandboxes import evidence as ev
from chutes_sandboxes import verify
from chutes_sandboxes.trust import (
    FAIL,
    NOT_APPLICABLE,
    PASS,
    SERVICE_ASSERTED,
    UNVERIFIABLE,
    gce,
    releases,
    roots,
    snp,
    tdx,
    vtpm,
)
from tests.conftest import REPO_ROOT
from tests.fakes import tee

FIXTURES = REPO_ROOT / "tests/fixtures/verify"
REAL = FIXTURES / "real_v1_td"
SNP = FIXTURES / "snp"
GCE = FIXTURES / "gce"
LOGS = FIXTURES / "vtpm_logs"
TD = "e94ff6a3-f56f-4e0f-ace3-9eed14e5b8e6"
FETCHED_AT = dt.datetime(2026, 10, 17, 1, 31, 28, 449906, tzinfo=dt.UTC)
# Inside the Genoa CRL's window, every real certificate's validity and every endorsement signer's.
AT = dt.datetime(2026, 10, 18, 13, 0, tzinfo=dt.UTC)
NOW = dt.datetime(2026, 10, 30, tzinfo=dt.UTC)
UTC = dt.UTC


# ------------------------------------------------------------------ the network is denied


def _deny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


async def _adeny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    """Offline by default; no socket is opened, loopback included."""
    from chutes_attest import gcp_vtpm, snp_verify, tdx_verify

    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    monkeypatch.setattr(snp_verify, "_fetch_crl", _adeny)
    monkeypatch.setattr(gcp_vtpm, "_fetch_google_ca_object", _adeny)
    monkeypatch.setattr(gcp_vtpm, "_fetch_intermediate", _adeny)
    monkeypatch.setattr(tdx_verify, "_fetch_collateral", _adeny)
    import dcap_qvl

    for name in ("get_collateral", "get_collateral_from_pcs", "get_collateral_and_verify"):
        if hasattr(dcap_qvl, name):
            monkeypatch.setattr(dcap_qvl, name, _adeny)
    yield


def test_the_network_is_denied() -> None:
    with pytest.raises(AssertionError, match="network"):
        socket.create_connection(("127.0.0.1", 443))


# ------------------------------------------------------------------ a real TDX TD (bundle v1)


def _real_members(**replace: bytes) -> dict[str, bytes]:
    members = {
        f"tds/{TD}/{path.relative_to(REAL).as_posix()}": path.read_bytes()
        for path in sorted(REAL.rglob("*"))
        if path.is_file() and path.name != "pin-set.json"
    }
    members["pins/pin-set.json"] = (REAL / "pin-set.json").read_bytes()
    members.update(replace)
    return members


def _bundle(members: dict[str, bytes], *, schema: str = ev.BUNDLE_SCHEMA_V1, at=None, trust=None):
    files = [
        {"path": p, "sha256": hashlib.sha256(d).hexdigest(), "bytes": len(d)}
        for p, d in sorted(members.items())
    ]
    document = {"schema": schema, "files": files, "kind": "sandbox", "environment": "vms"}
    export = ev.Export("0" * 64, {**members, "bundle.json": json.dumps(document).encode()})
    state = verify.Bundle(
        export=export,
        document=document,
        trust=trust or roots.default_trust("vms"),
        at=at,
        now=NOW,
    )
    state.pin_set = releases.parse_pin_set(members["pins/pin-set.json"])
    return state, export


def _checks(members=None, **options) -> dict[str, object]:
    state, export = _bundle(members or _real_members(), **options)
    return {c.id: c for c in verify.td_checks(state, ev.td_evidence(export, TD))}


def test_a_real_tdx_td_passes_every_check_its_bundle_v1_carries() -> None:
    """The real TDX TD, read as bundle v1 under the development trust: D1-D5 and D12 pass on its
    own bytes (Intel DCAP over its stored collateral at the quote's fetch instant), D9 is
    sandbox-api's statement, and what bundle v1 cannot carry (the firmware binary, the release
    provenance and statement, a v3 isolation record) is unverifiable and named so. D7 and D8
    compare with the bundle's own pins, which no provenance signs (D10 not carried): the unsigned
    pins rule makes them unverifiable and not carried too, their details saying why. Client 0.4.0:
    a session before v4 ran in an Isolated VM, so D14 (the member ledger) is not applicable, and
    D15 (the boundary of the shape the pin matched) rests on D3, D4, D6 and D8, of which D6 and D8
    are not carried: unverifiable, not carried."""
    checks = _checks()
    assert {k: c.result for k, c in checks.items()} == {
        "D1": PASS,
        "D2": PASS,
        "D3": PASS,
        "D4": PASS,
        "D5": PASS,
        "D6": UNVERIFIABLE,
        "D7": UNVERIFIABLE,
        "D8": UNVERIFIABLE,
        "D9": SERVICE_ASSERTED,
        "D10": UNVERIFIABLE,
        "D11": UNVERIFIABLE,
        "D12": PASS,
        "D13": UNVERIFIABLE,
        "D14": NOT_APPLICABLE,
        "D15": UNVERIFIABLE,
    }
    assert [k for k, c in checks.items() if not c.carried] == [
        "D6",
        "D7",
        "D8",
        "D10",
        "D11",
        "D13",
        "D15",
    ]
    assert checks["D14"].detail == "Isolated VM: no member ledger"
    assert checks["D15"].detail == (
        "the session states an Isolated VM; the shape it ran on rests on D3, D4, D6 and D8: D6 "
        "unverifiable, D8 unverifiable"
    )
    for check_id in ("D7", "D8"):
        assert checks[check_id].detail.endswith(
            "; it rests on a pin no verified provenance signs (D10 unverifiable: bundle v1 "
            "carries no release provenance: its pins are the bundle's own)"
        )
    assert checks["D7"].detail.startswith("RTMR1-3 equal pin ")
    assert checks["D4"].detail.endswith("TCB status UpToDate")
    assert "at 2026-10-17T01:31:28Z" in checks["D4"].detail
    assert checks["D6"].detail.startswith("MRTD endorsed by Google (SVN 2); RTMR0 not checked")
    assert "the quote's REPORTDATA binds this session" in checks["D3"].detail


def test_the_same_td_in_a_bundle_v2_does_not_excuse_what_v1_cannot_carry() -> None:
    checks = _checks(schema=ev.BUNDLE_SCHEMA_V2)
    assert checks["D13"].result == UNVERIFIABLE and checks["D13"].carried
    assert checks["D6"].result == UNVERIFIABLE and checks["D6"].carried
    assert checks["D10"].result == FAIL  # a v2 bundle must carry its release provenance


def _quote_member(change) -> dict[str, bytes]:
    members = _real_members()
    path = f"tds/{TD}/attestation.json"
    attestation = json.loads(members[path])
    raw = bytearray(base64.b64decode(attestation["quote"]["quote_b64"]))
    change(raw)
    attestation["quote"]["quote_b64"] = base64.b64encode(bytes(raw)).decode()
    attestation["quote"]["sha256"] = hashlib.sha256(bytes(raw)).hexdigest()
    members[path] = json.dumps(attestation).encode()
    return members


def test_a_tampered_quote_fails_its_binding_and_intels_signature() -> None:
    def flip_report_data(raw: bytearray) -> None:
        raw[48 + 520] ^= 0x01

    checks = _checks(_quote_member(flip_report_data))
    assert checks["D3"].result == FAIL and "is not this session's binding" in checks["D3"].detail
    assert checks["D4"].result == FAIL and "Intel DCAP refuses the quote" in checks["D4"].detail


def test_a_quote_whose_bytes_are_not_the_named_digest_fails() -> None:
    members = _real_members()
    path = f"tds/{TD}/attestation.json"
    attestation = json.loads(members[path])
    attestation["quote"]["sha256"] = "0" * 64
    members[path] = json.dumps(attestation).encode()
    assert "not the ones attestation.json names" in _checks(members)["D3"].detail


def test_stale_collateral_at_the_chosen_instant_is_unverifiable_not_failed() -> None:
    checks = _checks(at=FETCHED_AT + dt.timedelta(days=31))
    assert checks["D4"].result == UNVERIFIABLE and "could not judge" in checks["D4"].detail


# ------------------------------------------------------------------ D4: the collateral's signers


def _documents_member(change) -> dict[str, bytes]:
    members = _real_members()
    path = f"tds/{TD}/collateral/documents.json"
    held = json.loads(members[path])
    change(held["documents"]["dcap"])
    members[path] = json.dumps(held).encode()
    return members


def test_real_collateral_under_another_intel_certificate_fails_d4() -> None:
    """The real TD's collateral with its TCB Info's issuer chain replaced by its PCK CRL's: Intel's
    real PCK Platform CA certificate and root. It chains to the pinned root, as dcap-qvl 0.5.3
    asks of the signer, but it is not Intel's TCB signing certificate: D4 fails on the signer
    rule, before Intel's verifier is asked."""

    def change(dcap: dict) -> None:
        dcap["tcb_info_issuer_chain"] = dcap["pck_crl_issuer_chain"]

    check = _checks(_documents_member(change))["D4"]
    assert check.result == FAIL
    assert check.detail == (
        "the stored DCAP collateral is not Intel's: the TCB Info is signed by 'Intel SGX PCK "
        "Platform CA', not by 'Intel SGX TCB Signing'"
    )


def test_real_collateral_without_its_issuer_chains_is_unverifiable_as_before() -> None:
    def change(dcap: dict) -> None:
        del dcap["qe_identity_issuer_chain"]

    check = _checks(_documents_member(change))["D4"]
    assert check.result == UNVERIFIABLE and "could not judge" in check.detail


def _pin_synthetic_intel(monkeypatch) -> tee.IntelPki:
    from chutes_attest import intel_root

    pki = tee.intel_pki()
    monkeypatch.setattr(intel_root, "INTEL_SGX_ROOT_CA_DER", pki.root_der)
    return pki


def _pem_block(body: str) -> str:
    """One ``CERTIFICATE`` block around the base64 ``body`` as it is given."""
    lines = [body[at : at + 64] for at in range(0, len(body), 64)]
    return "\n".join(["-----BEGIN CERTIFICATE-----", *lines, "-----END CERTIFICATE-----", ""])


def _respelled(pki: tee.IntelPki) -> str:
    """The base64 of a genuine TCB signing certificate with the unused bits of its last character
    set: another spelling, which a lenient decoder reads as the same DER. Only a padded body has
    such bits, and an ECDSA signature's length varies, so the certificate is issued until one is."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    key = tee.p256_key("intel-tcb-signing")
    for _ in range(256):
        signer = tee.intel_cert(tdx.TCB_SIGNING_CN, key, pki.root, pki.root_key, ca=False)
        body = base64.b64encode(tee.der(signer)).decode()
        if body.endswith("="):
            break
    else:
        raise AssertionError("no padded certificate in 256 issues")
    stem = body.rstrip("=")
    respelled = stem[:-1] + alphabet[alphabet.index(stem[-1]) + 1] + body[len(stem) :]
    assert respelled != body and base64.b64decode(respelled) == tee.der(signer)
    return respelled


def _other_chains(pki: tee.IntelPki) -> dict[str, str]:
    """Issuer chains that are not Intel's TCB signing certificate under the pinned root, each as
    a holder of another key under that root, or of another root, could present it."""
    platform_key = tee.p256_key("pck-platform-ca")
    platform = tee.intel_cert(
        "Intel SGX PCK Platform CA", platform_key, pki.root, pki.root_key, ca=True
    )
    pck_key = tee.p256_key("pck")
    pck = tee.intel_cert("Intel SGX PCK Certificate", pck_key, platform, platform_key, ca=False)
    renamed = tee.intel_cert(tdx.TCB_SIGNING_CN, pck_key, platform, platform_key, ca=False)
    other_key = tee.p256_key("another-root")
    other_root = tee.intel_cert("Intel SGX Root CA", other_key, None, other_key, ca=True)
    forged = tee.intel_cert(tdx.TCB_SIGNING_CN, pck_key, other_root, other_key, ca=False)
    genuine = pki.signer_chain
    pck_block = tee.pem_chain(pck).replace("CERTIFICATE", "X509 CERTIFICATE")
    # The genuine certificate naming a signature algorithm nothing can verify.
    ecdsa_with_sha256 = bytes.fromhex("06082a8648ce3d040302")
    unverifiable = tee.der(pki.tcb_signing).replace(
        ecdsa_with_sha256, ecdsa_with_sha256[:-1] + b"\x09"
    )
    return {
        "pck-chain": tee.pem_chain(pck, platform, pki.root),
        "platform-ca": tee.pem_chain(platform, pki.root),
        "named-as-the-signer-under-the-platform-ca": tee.pem_chain(renamed, pki.root),
        "named-as-the-signer-under-another-root": tee.pem_chain(forged, pki.root),
        "another-root-of-the-same-name": tee.pem_chain(forged, other_root),
        "the-signer-alone": tee.pem_chain(pki.tcb_signing),
        "the-root-first": tee.pem_chain(pki.root, pki.tcb_signing),
        "a-third-certificate": genuine + tee.pem_chain(pck),
        "a-block-of-another-label-first": pck_block + genuine,
        "text-before-the-chain": "Proc-Type: 4,ENCRYPTED\n" + genuine,
        "text-after-the-chain": genuine + "trailing data",
        "respelled-base64": _pem_block(_respelled(pki)) + tee.pem_chain(pki.root),
        "an-unknown-signature-algorithm": _pem_block(base64.b64encode(unverifiable).decode())
        + tee.pem_chain(pki.root),
        "not-certificates": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" * 2,
        "empty": "",
    }


@pytest.mark.parametrize(
    ("chain", "needle"),
    [
        ("pck-chain", "issuer chain is not exactly two PEM certificates"),
        ("platform-ca", "is signed by 'Intel SGX PCK Platform CA', not by 'Intel SGX TCB Signing'"),
        (
            "named-as-the-signer-under-the-platform-ca",
            "signer was not issued by the pinned Intel SGX root CA",
        ),
        (
            "named-as-the-signer-under-another-root",
            "signer was not issued by the pinned Intel SGX root CA",
        ),
        ("another-root-of-the-same-name", "does not end at the pinned Intel SGX root CA"),
        ("the-signer-alone", "issuer chain is not exactly two PEM certificates"),
        ("the-root-first", "does not end at the pinned Intel SGX root CA"),
        ("a-third-certificate", "issuer chain is not exactly two PEM certificates"),
        ("a-block-of-another-label-first", "issuer chain is not exactly two PEM certificates"),
        ("text-before-the-chain", "issuer chain is not exactly two PEM certificates"),
        ("text-after-the-chain", "issuer chain is not exactly two PEM certificates"),
        ("respelled-base64", "holds a certificate that does not parse"),
        ("an-unknown-signature-algorithm", "signer was not issued by the pinned Intel SGX root CA"),
        ("not-certificates", "holds a certificate that does not parse"),
        ("empty", "issuer chain is not exactly two PEM certificates"),
    ],
)
def test_collateral_under_any_signer_but_intels_tcb_signing_certificate_is_refused(
    monkeypatch, chain, needle
) -> None:
    """H4: the TCB Info's and the QE Identity's issuer chain must each be exactly Intel's TCB
    signing certificate and the pinned root, read as dcap-qvl reads it (the first PEM block is
    the signer, whatever its label). Each other chain is refused, whichever of the two it is."""
    pki = _pin_synthetic_intel(monkeypatch)
    genuine, other = pki.signer_chain, _other_chains(pki)[chain]
    both = {"tcb_info_issuer_chain": genuine, "qe_identity_issuer_chain": genuine}
    assert tdx.collateral_signers(both) is None
    for member, what in (
        ("tcb_info_issuer_chain", "TCB Info"),
        ("qe_identity_issuer_chain", "QE Identity"),
    ):
        refused = tdx.collateral_signers({**both, member: other})
        assert refused is not None and refused.startswith(f"the {what} ") and needle in refused


def test_intels_signer_chain_passes_under_the_pinned_root_only(monkeypatch) -> None:
    pki = tee.intel_pki()
    # As a PCCS may send it: CRLF line ends, blank lines around and between the certificates.
    spaced = "\n" + pki.signer_chain.replace("\n", "\r\n").replace(
        "-----END CERTIFICATE-----\r\n", "-----END CERTIFICATE-----\r\n\r\n"
    )
    both = {"tcb_info_issuer_chain": pki.signer_chain, "qe_identity_issuer_chain": spaced}
    real = json.loads((REAL / "collateral/documents.json").read_bytes())["documents"]["dcap"]
    # Under chutes-attest's own pin, Intel's, the synthetic chain is another root's.
    assert tdx.collateral_signers(real) is None
    assert "does not end at the pinned Intel SGX root CA" in (tdx.collateral_signers(both) or "")
    _pin_synthetic_intel(monkeypatch)
    assert tdx.collateral_signers(both) is None
    assert "does not end at the pinned Intel SGX root CA" in (tdx.collateral_signers(real) or "")


NOT_VALID_AT_THE_TDS_INSTANT = "a certificate of it is not valid at the judged time"


@pytest.mark.parametrize(
    ("valid_from", "valid_for", "needle", "dcap_needle"),
    [
        (-1, 2, "Signature is invalid for tcb_info", "Signature is invalid for tcb_info"),
        (-2, 1, NOT_VALID_AT_THE_TDS_INSTANT, "CertExpired"),
        (1, 1, NOT_VALID_AT_THE_TDS_INSTANT, "CertNotValidYet"),
    ],
    ids=["valid", "expired", "not-yet-valid"],
)
def test_intels_verifier_judges_the_signers_validity_at_the_tds_instant(
    monkeypatch, valid_from, valid_for, needle, dcap_needle
) -> None:
    """The client's signer rule reads no validity dates (``tdx.collateral_signers``). From client
    0.4.8, chutes-attest 0.8.3's own copy of the rule (``check_collateral_signers``)
    runs before dcap-qvl and judges the signer at the TD's instant: with a synthetic
    root pinned for both, a TCB signing certificate that has expired or is not yet valid then
    fails D4 there. Without that check dcap-qvl refuses its chain as with 0.8.2 (``CertExpired``,
    ``CertNotValidYet``), and a valid one is refused only later either way, for the TCB Info
    signature it did not make."""
    from chutes_attest import tdx_verify
    from cryptography.hazmat.primitives import hashes

    pki = _pin_synthetic_intel(monkeypatch)
    monkeypatch.setattr(tdx_verify, "INTEL_SGX_ROOT_CA_DER", pki.root_der)
    day = dt.timedelta(days=1)
    signer = tee.intel_cert(
        tdx.TCB_SIGNING_CN,
        tee.p256_key("intel-tcb-signing"),
        pki.root,
        pki.root_key,
        ca=False,
        not_before=FETCHED_AT + valid_from * day,
        not_after=FETCHED_AT + (valid_from + valid_for) * day,
    )
    # dcap-qvl asks for the root's own revocation status first: a CRL of the synthetic root.
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(pki.root.subject)
        .last_update(FETCHED_AT - day)
        .next_update(FETCHED_AT + 30 * day)
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.root_key.public_key()),
            critical=False,
        )
        .sign(pki.root_key, hashes.SHA256())
    )
    real = json.loads((REAL / "collateral/documents.json").read_bytes())["documents"]["dcap"]
    chain = tee.pem_chain(signer, pki.root)
    document = {
        **real,
        "tcb_info_issuer_chain": chain,
        "qe_identity_issuer_chain": chain,
        "root_ca_crl": crl.public_bytes(serialization.Encoding.DER).hex(),
    }
    assert tdx.collateral_signers(document) is None
    quote = base64.b64decode(
        json.loads((REAL / "attestation.json").read_bytes())["quote"]["quote_b64"]
    )
    check = tdx.hardware(quote, document, at=FETCHED_AT)
    assert check.result == FAIL
    assert check.detail.startswith("Intel DCAP refuses the quote: ") and needle in check.detail
    monkeypatch.setattr(tdx_verify, "check_collateral_signers", lambda *_args: None)
    check = tdx.hardware(quote, document, at=FETCHED_AT)
    assert check.result == FAIL
    assert check.detail.startswith("Intel DCAP refuses the quote: ") and dcap_needle in check.detail


@pytest.mark.parametrize("form", ["mapping", "text", "bytes"])
def test_d4_refuses_another_signer_before_intels_verifier_and_hands_it_what_it_checked(
    monkeypatch, form
) -> None:
    """``hardware`` with a verifier that, as dcap-qvl 0.5.3, accepts collateral under any signer
    chaining to the root: collateral the platform CA signed fails D4 and never reaches it; Intel's
    reaches it as the mapping whose chains were checked, however the caller held the document."""
    from chutes_attest import offline, tdx_policy
    from chutes_attest.tdx_verify import TdxVerdict

    pki = _pin_synthetic_intel(monkeypatch)
    seen = []

    def accepts_any_signer(raw, collateral, *, now, **_kwargs):
        seen.append(collateral)
        return TdxVerdict(
            verified={"status": "UpToDate"},
            checks=[tdx_policy.PolicyCheck("tcb_status", True, "UpToDate (synthetic)")],
        )

    monkeypatch.setattr(offline, "verify_tdx_quote_offline", accepts_any_signer)

    def held(document: dict[str, str]):
        text = json.dumps(document)
        return {"mapping": document, "text": text, "bytes": text.encode()}[form]

    genuine = {
        "tcb_info_issuer_chain": pki.signer_chain,
        "qe_identity_issuer_chain": pki.signer_chain,
    }
    forged = {**genuine, "qe_identity_issuer_chain": _other_chains(pki)["platform-ca"]}
    check = tdx.hardware(b"quote", held(forged), at=AT)
    assert check.result == FAIL and seen == []
    assert check.detail == (
        "the stored DCAP collateral is not Intel's: the QE Identity is signed by 'Intel SGX PCK "
        "Platform CA', not by 'Intel SGX TCB Signing'"
    )
    check = tdx.hardware(b"quote", held(genuine), at=AT)
    assert check.result == PASS and seen == [genuine]


@pytest.mark.parametrize(
    "collateral",
    ["forged", b"\xff", "[1]", {"tcb_info_issuer_chain": "x"}, {"qe_identity_issuer_chain": 1}],
)
def test_d4_is_unverifiable_for_a_document_that_is_not_collateral(monkeypatch, collateral) -> None:
    from chutes_attest import offline

    def never(*_args, **_kwargs):
        raise AssertionError("Intel's verifier was handed a document that was not checked")

    monkeypatch.setattr(offline, "verify_tdx_quote_offline", never)
    check = tdx.hardware(b"quote", collateral, at=AT)
    assert check.result == UNVERIFIABLE
    assert check.detail == (
        "Intel DCAP could not judge the quote at 2026-10-18T13:00:00Z: the stored DCAP collateral "
        "is not dcap-qvl's collateral document"
    )


def test_the_serving_leaf_is_judged_at_the_chosen_instant() -> None:
    leaf = x509.load_pem_x509_certificate((REAL / "serving.crt").read_bytes())
    after = leaf.not_valid_after_utc + dt.timedelta(days=1)
    assert _checks(at=after)["D2"].result == FAIL
    members = _real_members()
    del members[f"tds/{TD}/serving.crt"]
    assert _checks(members)["D2"].result == UNVERIFIABLE


def test_a_tampered_session_fails_d1_d3_and_d12() -> None:
    members = _real_members()
    path = f"tds/{TD}/session.json"
    session = json.loads(members[path])
    session["lifetime_max_seconds"] = session["lifetime_max_seconds"] - 1
    members[path] = json.dumps(session, sort_keys=True, separators=(",", ":")).encode()
    checks = _checks(members)
    assert checks["D1"].result == FAIL and "does not verify" in checks["D1"].detail
    assert checks["D3"].result == FAIL
    assert checks["D12"].result == FAIL


def test_another_boot_certificate_beside_the_session_fails_d1() -> None:
    other = tee.google_ak().root.public_bytes(serialization.Encoding.PEM)
    checks = _checks(_real_members(**{f"tds/{TD}/issuer.crt": other}))
    assert checks["D1"].result == FAIL and "issuer.crt is not" in checks["D1"].detail


def test_a_pin_that_is_not_the_quotes_fails_d7() -> None:
    pin_set = json.loads((REAL / "pin-set.json").read_bytes())
    pin_set["pins"][0]["values"]["rtmr2"] = "0" * 96
    checks = _checks(_real_members(**{"pins/pin-set.json": json.dumps(pin_set).encode()}))
    assert checks["D7"].result == FAIL and checks["D7"].detail == "RTMR2 differ from the pin"


def _readmitted(pin_set: dict) -> dict[str, bytes]:
    """The members with ``pin_set`` exported, and the TD stated admitted under it."""
    raw = json.dumps(pin_set).encode()
    members = _real_members(**{"pins/pin-set.json": raw})
    path = f"tds/{TD}/attestation.json"
    attestation = json.loads(members[path])
    attestation["pin_set_sha256"] = hashlib.sha256(raw).hexdigest()
    members[path] = json.dumps(attestation).encode()
    return members


def test_a_session_of_another_release_fails_d8() -> None:
    pin_set = json.loads((REAL / "pin-set.json").read_bytes())
    pin_set["release_id"] = "another-release"
    checks = _checks(_readmitted(pin_set))
    assert checks["D8"].result == FAIL and "release" in checks["D8"].detail


def test_a_td_admitted_under_another_pin_set_leaves_d8_unverifiable() -> None:
    """A pin set reload during the run (``pin_set_differs``): the TD's attestation names
    another pin set than the exported one, so its platform and pin-signature checks cannot be
    judged against the exported pins."""
    pin_set = json.loads((REAL / "pin-set.json").read_bytes())
    pin_set["release_id"] = "another-release"
    checks = _checks(_real_members(**{"pins/pin-set.json": json.dumps(pin_set).encode()}))
    assert checks["D8"].result == UNVERIFIABLE and "a pin set reload" in checks["D8"].detail


def test_sandbox_apis_identity_statement_is_service_asserted_and_a_failed_one_fails() -> None:
    members = _real_members()
    path = f"tds/{TD}/enrollment.json"
    enrollment = json.loads(members[path])
    assert _checks(members)["D9"].result == SERVICE_ASSERTED
    for check in enrollment["checks"]:
        check["result"] = "fail"
    members[path] = json.dumps(enrollment).encode()
    assert _checks(members)["D9"].result == FAIL
    enrollment["binding"] = {"td_mr_owner": "0" * 96}
    members[path] = json.dumps(enrollment).encode()
    assert "MROWNER is not the value" in _checks(members)["D9"].detail


def test_a_rewritten_record_fails_d12() -> None:
    members = _real_members()
    path = f"tds/{TD}/records.jsonl"
    lines = members[path].splitlines(keepends=True)
    entry = json.loads(lines[3])
    entry["record"]["wall_time"] = "2026-10-17T02:00:00.000000Z"
    lines[3] = json.dumps(entry).encode() + b"\n"
    members[path] = b"".join(lines)
    checks = _checks(members)
    assert checks["D12"].result == FAIL and "the chain is invalid" in checks["D12"].detail


# ------------------------------------------------------------------ D6 on TDX


def _real_quote():
    attestation = json.loads((REAL / "attestation.json").read_bytes())
    raw = base64.b64decode(attestation["quote"]["quote_b64"])
    return raw, tdx.parse(raw)


def _real_pin() -> dict:
    return releases.parse_pin_set((REAL / "pin-set.json").read_bytes()).releases[0]["pins"][0]


def test_googles_real_endorsement_lists_the_real_mrtd() -> None:
    """D6's endorsement half on real bytes: the May build's endorsement, verified to the pinned
    GCE TCB root at the quote's instant, lists the TD's MRTD at SVN 2. Without the build's binary
    the RTMR0 half is unverifiable (carried by bundle v2, not by v1)."""
    _raw, parsed = _real_quote()
    documents = json.loads((REAL / "collateral/documents.json").read_bytes())["documents"]
    blobs = [base64.b64decode(e["body_b64"]) for e in documents["gcp_launch_endorsements"]]
    for carried in (False, True):
        check = tdx.firmware(
            parsed,
            _real_pin(),
            blobs,
            lambda _u: None,
            at=FETCHED_AT,
            root_der=None,
            binaries_carried=carried,
        )
        assert (check.result, check.carried) == (UNVERIFIABLE, carried)
    binary = tee.synthetic_tdvf(b"not Google's CFV" * 32)
    check = tdx.firmware(
        parsed,
        _real_pin(),
        blobs,
        lambda _u: binary,
        at=FETCHED_AT,
        root_der=None,
        binaries_carried=True,
    )
    assert check.result == FAIL and "does not hash to the endorsed UEFI digest" in check.detail
    before = dt.datetime(2020, 1, 1, tzinfo=UTC)
    check = tdx.firmware(
        parsed, _real_pin(), blobs, lambda _u: None, at=before, root_der=None, binaries_carried=True
    )
    assert check.result == FAIL and "no endorsement verified to Google's GCE root" in check.detail


def _synthetic_d6(**changes):
    cfv = b"synthetic CFV " * 64
    binary = tee.synthetic_tdvf(cfv)
    template = {
        "profile_id": "tdx-c3-standard-4",
        "profile_sha256": "0" * 64,
        "before_cfv": "A" * 96,
        "after_cfv": ["B" * 96],
    }
    alternative = dict(template, profile_id="tdx-c3-standard-4-acpi3", after_cfv=["C" * 96])
    rtmr0 = changes.pop("rtmr0", tee.evaluate_rtmr0_template(alternative, tee.cfv_sha384(cfv)))
    mrtd = "D" * 96
    svn = changes.pop("svn", 2)
    blob = tee.endorsement(uefi_sha384=hashlib.sha384(binary).digest(), tdx_mrtds=[mrtd], svn=svn)
    quote = tdx.parse(
        tee.tdx_quote(report_data=bytes(64), mrtd=mrtd, rtmrs=[rtmr0, "1" * 96, "2" * 96, "3" * 96])
    )
    pin = {
        "measurement_name": "m",
        "firmware_policy": {
            "min_svn": changes.pop("min_svn", 2),
            "rtmr0_template": template,
            "rtmr0_alternatives": [alternative],
        },
    }
    return tdx.firmware(
        quote,
        pin,
        [blob],
        lambda uefi: binary if uefi == hashlib.sha384(binary).hexdigest() else None,
        at=AT,
        root_der=changes.pop("root_der", tee.gce_pki().root_der),
        binaries_carried=True,
    )


def test_d6_tdx_checks_the_binary_and_rtmr0_over_its_cfv() -> None:
    """D6's RTMR0 half (synthetic: Google's binaries are never committed): the endorsed build's
    binary hashes to its UEFI digest, and RTMR0 is the pin's template or an ACPI alternative
    over the binary's CFV (chutes-attest's ``derive_cfv_sha384`` and
    ``evaluate_rtmr0_template``, which agree with the contract written in the test kit)."""
    check = _synthetic_d6()
    assert check.result == PASS and "RTMR0 is the tdx-c3-standard-4-acpi3 template" in check.detail
    assert _synthetic_d6(rtmr0="E" * 96).result == FAIL
    below = _synthetic_d6(svn=2, min_svn=3)
    assert below.result == FAIL and "below the SVN floor 3" in below.detail
    assert _synthetic_d6(root_der=None).result == FAIL  # not under Google's pinned root


# ------------------------------------------------------------------ AMD SEV-SNP


def _ghcb(*certs: bytes) -> bytes:
    header = 24 * (len(certs) + 1)
    table = bytearray(header + sum(len(c) for c in certs))
    offset = header
    for index, cert in enumerate(certs):
        table[index * 24 : index * 24 + 16] = bytes([index + 1]) * 16
        struct.pack_into("<II", table, index * 24 + 16, offset, len(cert))
        table[offset : offset + len(cert)] = cert
        offset += len(cert)
    return bytes(table)


def _genoa_table() -> bytes:
    chain = x509.load_pem_x509_certificates((SNP / "kds-genoa/cert_chain.pem").read_bytes())
    return _ghcb(
        (SNP / "vcek.der").read_bytes(),
        *[c.public_bytes(serialization.Encoding.DER) for c in chain],
    )


def _genoa(**options):
    arguments = {"model": "Genoa", "crl_der": (SNP / "kds-genoa/crl.der").read_bytes(), "at": AT}
    arguments.update(options)
    return snp.hardware((SNP / "report.bin").read_bytes(), _genoa_table(), **arguments)


def test_a_real_genoa_report_verifies_with_amds_crl() -> None:
    check, result = _genoa()
    assert check.result == PASS and "chained to the Genoa ARK" in check.detail
    assert result.matched_model == "Genoa"


@pytest.mark.parametrize(
    ("options", "result", "needle"),
    [
        ({"at": dt.datetime(2026, 11, 10, tzinfo=UTC)}, UNVERIFIABLE, "not current"),
        ({"crl_der": None}, UNVERIFIABLE, "carries no AMD CRL"),
        ({"model": "Milan"}, FAIL, ""),
    ],
    ids=["crl-window", "no-crl", "another-model"],
)
def test_the_amd_chain_crl_and_model_are_judged(options, result, needle) -> None:
    check, _ = _genoa(**options)
    assert check.result == result and needle in check.detail


def test_a_tampered_snp_report_or_an_empty_table_fails() -> None:
    report = bytearray((SNP / "report.bin").read_bytes())
    report[0x50] ^= 1
    check, _ = snp.hardware(bytes(report), _genoa_table(), model="Genoa", crl_der=None, at=AT)
    assert check.result == FAIL
    check, _ = snp.hardware(
        (SNP / "report.bin").read_bytes(), b"", model="Genoa", crl_der=None, at=AT
    )
    assert check.result == FAIL and "no GHCB certificate table" in check.detail


def test_real_gcp_milan_reports_verify_their_chain_but_no_milan_crl_is_stored() -> None:
    for report, aux in (
        ("gcp-report.bin", "gcp-aux.bin"),
        ("gcp-report-20261003.bin", "gcp-aux-20261003.bin"),
    ):
        check, result = snp.hardware(
            (SNP / report).read_bytes(),
            (SNP / aux).read_bytes(),
            model="Milan",
            crl_der=None,
            at=AT,
        )
        assert check.result == UNVERIFIABLE and result.matched_model == "Milan"


# Client 0.7.0: D4 on the recorded GCP Milan report and its GHCB certificate table, whose AMD
# certificate has a serial that is not positive, in a fresh interpreter with Python's default
# warning filters, as the verify command runs (nothing ran before to have shown it).
_D4_SCRIPT = """
import datetime as dt, socket, sys
from pathlib import Path

def deny(*args, **kwargs):
    raise AssertionError("offline verification touched the network")

socket.socket.connect = deny
socket.create_connection = deny
snp_dir = Path(sys.argv[1])
report = (snp_dir / "gcp-report.bin").read_bytes()
table = (snp_dir / "gcp-aux.bin").read_bytes()
at = dt.datetime(2026, 10, 18, 13, 0, tzinfo=dt.UTC)
if sys.argv[2] == "client":
    from chutes_sandboxes.trust import snp

    check, result = snp.hardware(report, table, model="Milan", crl_der=None, at=at)
    print(check.result, result.matched_model, check.detail)
else:
    from chutes_attest import offline

    result = offline.verify_snp_report_offline(report, table, model="Milan", crl_der=None, at=at)
    print(result.matched_model)
"""


def _d4_in_a_fresh_interpreter(entry: str) -> subprocess.CompletedProcess:
    environ = {k: v for k, v in os.environ.items() if k != "PYTHONWARNINGS"}
    return subprocess.run(
        [sys.executable, "-c", _D4_SCRIPT, str(SNP), entry],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env=environ,
    )


def test_no_warning_reaches_stderr_on_the_recorded_sev_snp_evidence() -> None:
    """D4 filters cryptography's deprecation warning for the non-positive serial around its
    chutes-attest call; the verdict is the one without the filter (the recorded table has no
    Milan CRL: the chain verifies, the check is unverifiable). The control: chutes-attest's own
    call, unfiltered, still warns on stderr, so the fixture does carry that certificate."""
    proc = _d4_in_a_fresh_interpreter("client")
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    assert proc.stdout.startswith(f"{UNVERIFIABLE} Milan the chain verifies, but the bundle ")
    control = _d4_in_a_fresh_interpreter("attest")
    assert control.returncode == 0, control.stderr
    assert control.stdout == "Milan\n"
    assert "CryptographyDeprecationWarning: Parsed a serial number which wasn't positive" in (
        control.stderr
    )


def test_d4_filters_only_that_warning_and_only_during_its_call(monkeypatch) -> None:
    """The filter names cryptography's category, the serial warning's text and the module that
    loads the table: another warning raised inside the call still shows, the serial warning
    attributed to another chutes-attest module still shows, and after the call the serial warning
    shows again (the filter is scoped with ``warnings.catch_warnings()``)."""
    import warnings

    from chutes_attest import offline, snp_verify
    from cryptography.utils import CryptographyDeprecationWarning

    real = offline.verify_snp_report_offline
    serial = "Parsed a serial number which wasn't positive (i.e., it was negative or zero)"

    def warn(text: str, category: type[Warning] = CryptographyDeprecationWarning) -> None:
        # Attributed to snp_verify, as cryptography's warning is while that module loads a
        # certificate.
        warnings.warn_explicit(
            text, category, snp_verify.__file__, 655, module=snp_verify.__name__, registry={}
        )

    def noisy(*args, **kwargs):
        warn(serial)
        warn("another deprecation")
        warn("a user warning in the call", UserWarning)
        # The same text attributed to another module still shows.
        warnings.warn_explicit(
            serial + " (from offline)",
            CryptographyDeprecationWarning,
            offline.__file__,
            1,
            module="chutes_attest.offline",
            registry={},
        )
        return real(*args, **kwargs)

    monkeypatch.setattr(offline, "verify_snp_report_offline", noisy)
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        check, _ = snp.hardware(
            (SNP / "gcp-report.bin").read_bytes(),
            (SNP / "gcp-aux.bin").read_bytes(),
            model="Milan",
            crl_der=None,
            at=AT,
        )
        shown = [str(w.message) for w in seen]
        assert check.result == UNVERIFIABLE
        assert "another deprecation" in shown and "a user warning in the call" in shown
        assert [text for text in shown if text.startswith("Parsed a serial number")] == [
            serial + " (from offline)"
        ]
        warn(serial)
        assert str(seen[-1].message) == serial


def _pin_policy(parsed, **changes) -> dict:
    policy = {
        "processor_model": "Genoa",
        "policy": parsed.policy,
        "expected_vmpl": parsed.vmpl,
        "min_tcb": dict(parsed.reported_tcb_parts),
    }
    policy.update(changes)
    return {"platform_policy": policy}


def test_d5_applies_the_pins_platform_policy_to_a_real_report() -> None:
    parsed = snp.parse((SNP / "report.bin").read_bytes())
    _check, result = _genoa()
    assert snp.policy(parsed, _pin_policy(parsed), result).result == PASS
    assert snp.policy(parsed, _pin_policy(parsed, policy=0x30001), result).result == FAIL
    assert snp.policy(parsed, _pin_policy(parsed, expected_vmpl=0), result).result == FAIL
    high = dict(parsed.reported_tcb_parts, snp=parsed.reported_tcb_parts["snp"] + 1)
    failing = snp.policy(parsed, _pin_policy(parsed, min_tcb=high), result)
    assert failing.result == FAIL and "below floor" in failing.detail
    assert snp.policy(parsed, _pin_policy(parsed), None).result == UNVERIFIABLE


def test_d5_on_a_real_gcp_milan_report_with_the_inventory_policy() -> None:
    """The SNP image inventory's explicit platform policy (Milan, 0x30000, VMPL 0, min_tcb
    4/0/29/222) on a real GCP Milan report."""
    report = (SNP / "gcp-report.bin").read_bytes()
    _check, result = snp.hardware(
        report, (SNP / "gcp-aux.bin").read_bytes(), model="Milan", crl_der=None, at=AT
    )
    pin = {
        "platform_policy": {
            "processor_model": "Milan",
            "policy": 0x30000,
            "expected_vmpl": 0,
            "min_tcb": {"bootloader": 4, "tee": 0, "snp": 29, "microcode": 222},
        }
    }
    assert snp.policy(snp.parse(report), pin, result).result == PASS


def test_d6_snp_finds_googles_real_endorsement_under_the_vcpu_count_and_pcr0() -> None:
    """The October 3 GCP report's MEASUREMENT is listed by Google's June endorsement under 2 vCPUs
    (SVN 2): it passes for a 2-vCPU pin with the PCR0 that SVN states, not for 4 vCPUs or another
    PCR0."""
    parsed = snp.parse((SNP / "gcp-report-20261003.bin").read_bytes())
    blobs = [p.read_bytes() for p in sorted(GCE.glob("*.binarypb"))]
    pin = {"firmware_policy": {"vcpus": 2, "min_svn": 2}}
    pcr0 = tee.gce_pcr0(2, "sev-snp")
    check = snp.firmware(parsed, pin, blobs, pcr0, at=AT, root_der=None)
    assert check.result == PASS and "for 2 vCPUs" in check.detail
    assert (
        snp.firmware(parsed, pin, blobs, tee.gce_pcr0(3, "sev-snp"), at=AT, root_der=None).result
        == FAIL
    )
    four = snp.firmware(
        parsed, {"firmware_policy": {"vcpus": 4, "min_svn": 2}}, blobs, pcr0, at=AT, root_der=None
    )
    assert four.result == FAIL and "vCPU keys [2]" in four.detail
    assert snp.firmware(parsed, pin, blobs, None, at=AT, root_der=None).result == UNVERIFIABLE


def test_googles_three_real_endorsements_verify_and_index_their_launch_values() -> None:
    blobs = [p.read_bytes() for p in sorted(GCE.glob("*.binarypb"))]
    good, errors = gce.verified(blobs, at=AT)
    assert (len(good), errors) == (3, [])
    _raw, parsed = _real_quote()
    (admission,) = gce.tdx_admissions(good, parsed.mrtd, min_svn=2)
    assert admission.uefi_sha384.startswith("53c558fe0671")
    assert gce.tdx_admissions(good, parsed.mrtd, min_svn=3) == []
    tampered = bytearray(blobs[0])
    tampered[-10] ^= 1
    assert gce.verified([bytes(tampered)], at=AT)[0] == []


# ------------------------------------------------------------------ the GCE vTPM


@pytest.mark.parametrize(("log", "on"), [("sbon", True), ("sboff", False)])
def test_secure_boot_replays_from_real_gce_vtpm_event_logs(log, on) -> None:
    data = (LOGS / log / "tpmlog.bin").read_bytes()
    pcr7 = json.loads((LOGS / log / "pcr256.json").read_text())["7"]
    assert vtpm.secure_boot_from_log(data, pcr7) is on
    with pytest.raises(vtpm.VtpmError, match="do not replay"):
        vtpm.secure_boot_from_log(data, "0" * 64)


def test_d8_secure_boot_without_a_log_rests_on_the_pin_and_pcr7() -> None:
    quote = vtpm.Stored(b"", b"", b"", {7: b"\x01" * 32}, None)
    pin = {"secure_boot": True, "values": {"vtpm_pcrs": {"7": ("01" * 32).upper()}}}
    assert vtpm.secure_boot(quote, pin)[0] is True
    assert vtpm.secure_boot(quote, dict(pin, values={"vtpm_pcrs": {"7": "0" * 64}}))[0] is False
    sha = hashlib.sha256((LOGS / "sboff/tpmlog.bin").read_bytes()).hexdigest()
    with pytest.raises(vtpm.VtpmError, match="not its event_log_sha256"):
        vtpm.stored(
            {
                "ak_cert": "AA==",
                "quote_msg": "AA==",
                "quote_sig": "AA==",
                "pcrs": {"7": "00"},
                "event_log": "AA==",
                "event_log_sha256": sha,
            }
        )


def test_a_vtpm_chain_whose_revocation_is_established_passes(monkeypatch) -> None:
    """D7 says ``pass`` only when the stored CRLs establish revocation (here neither certificate
    advertises any); an intermediate that advertises a CRL nobody stored is ``service_asserted``
    (synthetic Google chain, pinned in place of Google's)."""
    tee.SyntheticRoots().install(monkeypatch)
    log, pcr7 = tee.event_log()
    pcrs = {i: hashlib.sha256(f"PCR{i}".encode()).digest() for i in range(10)}
    pcrs[7] = pcr7
    google = tee.google_ak()
    qualifying = hashlib.sha256(b"session").digest()
    message = tee.tpms_attest(qualifying, pcrs)
    quote = vtpm.Stored(
        tee.der(google.ak), message, tee.tpmt_signature(google.ak_key, message), pcrs, log
    )
    pin = {
        "values": {"vtpm_pcrs": {str(i): pcrs[i].hex().upper() for i in (4, 7, 8, 9)}},
        "vtpm_security_flags": {"2": True, "3": False, "4": False, "5": False},
    }
    check, _ = vtpm.image(
        quote, pin, qualifying, intermediate_der=tee.der(google.intermediate), crls=[], at=AT
    )
    assert check.result == PASS and "list neither the AK nor the intermediate" in check.detail
    advertised = tee.google_ak(intermediate_crl_url="http://crl.example/intermediate.crl")
    monkeypatch.setattr(
        "chutes_attest.gcp_vtpm.GCE_EK_AK_CA_ROOT_PEM",
        advertised.root.public_bytes(serialization.Encoding.PEM),
    )
    monkeypatch.setattr(
        "chutes_attest.gcp_vtpm._GOOGLE_EK_AK_INTERMEDIATE_SPKI_SHA256",
        {advertised.intermediate_spki_sha256},
    )
    message = tee.tpms_attest(qualifying, pcrs)
    quote = vtpm.Stored(
        tee.der(advertised.ak), message, tee.tpmt_signature(advertised.ak_key, message), pcrs, log
    )
    check, _ = vtpm.image(
        quote, pin, qualifying, intermediate_der=tee.der(advertised.intermediate), crls=[], at=AT
    )
    assert check.result == SERVICE_ASSERTED


def test_the_contract_functions_of_the_test_kit_agree_with_chutes_attests() -> None:
    from chutes_attest import gce_firmware

    cfv = b"synthetic CFV " * 64
    assert gce_firmware.derive_cfv_sha384(tee.synthetic_tdvf(cfv)) == tee.cfv_sha384(cfv)
    template = {"before_cfv": "A" * 96, "after_cfv": ["B" * 96, "C" * 96]}
    assert gce_firmware.evaluate_rtmr0_template(template, "0" * 96) == tee.evaluate_rtmr0_template(
        template, "0" * 96
    )
    for svn in (2, 3):
        assert gce_firmware.gce_pcr0(svn, "sev-snp") == tee.gce_pcr0(svn, "sev-snp")


def test_the_report_names_the_hardware_roots_chutes_attest_pins() -> None:
    """chutes-attest 0.8.2 (client 0.4.7) pins the AMD ARK of four processor models: 0.3.1's Genoa
    and Milan, the same digests, plus Turin (its own ARK) and Siena (Genoa's ARK: AMD KDS serves
    Siena as Genoa). No other root changed."""
    digests = roots.root_digests()
    assert (
        digests["gce_tcb_root_sha256"]
        == "e876bc6978bf4f3da445f98a0a82363c8c0bae5a1fc033c6df65846a6cb0f18c"
    )
    arks = digests["amd_ark_sha384"]
    assert arks == {
        "Genoa": GENOA_ARK_SHA384,
        "Milan": "1249f67f15cf229a4069195e1a9ce537d1765ef706a1f4a123c36be9518786515d25ecc007f366b"
        "564d2b3f31c48082e",
        "Turin": "3475f08a9727f8ac9a1deaea5f2a2097aa59d64d05c2a678c229c873e6359d3a6926287a2a22cd5"
        "f88a385e333a2fcc5",
        "Siena": GENOA_ARK_SHA384,
    }
    assert len(digests["intel_root_sha256"]) == 64 and len(digests["google_ak_root_sha256"]) == 64
    assert (
        digests["google_ak_root_sha256"]
        == "594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2"
    )


GENOA_ARK_SHA384 = "32ab53a6ce5ec14926207396e5c475ae768a6a9831b7e860b5acf2e1c1dff222bc5a8bfc43eb5e06393189c1f246d880"
# chutes-attest 0.8.2's GCE EK/AK CA intermediates
# (``gcp_vtpm._GOOGLE_EK_AK_INTERMEDIATE_SPKI_SHA256``), SPKI sha256 per region: 0.3.1 pinned
# us-central1's only. D7 (``vtpm``) accepts an AK chain through any of them to the pinned Google
# EK/AK root. Each was checked to be signed by that root, a CA with keyCertSign and cRLSign and the
# TCG EK-certificate EKU.
GCE_EK_AK_INTERMEDIATES = {
    "us-central1": "5c808bf682efecd8d3ca93496bbecefce4967891e8e47b14b973b39a872b618d",
    "europe-west4": "9aed7f43d16090ead5454b729381323d3c2bbe505e22beb08d70b798feab463d",
    "europe-west3": "5137637849ceac709ac5688ceb2b6f20090e93d96f3893a70795f4aa2f650f61",
    "asia-southeast1": "297d20e215ca58e1a824f15a665839b027424088d2e7c1a7a91cdd6effcaf5f8",
}


def test_d7_trusts_exactly_four_gce_ek_ak_intermediates() -> None:
    """The widening chutes-attest 0.8.2 brings to D7 is exactly these three regions'
    intermediates beside us-central1's. A later wheel that widens or changes the set fails here
    until the set is reviewed again (fail closed on a silent trust change)."""
    from chutes_attest import gcp_vtpm

    assert set(gcp_vtpm._GOOGLE_EK_AK_INTERMEDIATE_SPKI_SHA256) == set(
        GCE_EK_AK_INTERMEDIATES.values()
    )


def test_d5_refuses_a_report_whose_cpuid_is_not_the_pins_model() -> None:
    """chutes-attest 0.8.2's D5 (``evaluate_snp_policy``'s ``processor_model`` row) also requires
    the report's signed CPUID to agree with the pin: a Milan pin needs CPUID family 19h whenever
    the report carries one. The real GCP Milan report passes (family 19h); the same fields with
    the family byte changed to 1Ah (Turin's) fail D5. D4's verdict is the real report's."""
    report = (SNP / "gcp-report.bin").read_bytes()
    _check, result = snp.hardware(
        report, (SNP / "gcp-aux.bin").read_bytes(), model="Milan", crl_der=None, at=AT
    )
    pin = {
        "platform_policy": {
            "processor_model": "Milan",
            "policy": 0x30000,
            "expected_vmpl": 0,
            "min_tcb": {"bootloader": 4, "tee": 0, "snp": 29, "microcode": 222},
        }
    }
    parsed = snp.parse(report)
    assert parsed.fields.cpuid_fam_id == 0x19
    assert snp.policy(parsed, pin, result).result == PASS
    other = bytearray(report)
    other[0x188] = 0x1A
    failing = snp.policy(snp.parse(bytes(other)), pin, result)
    assert failing.result == FAIL and "processor_model" in failing.detail


def test_d4_refuses_a_genoa_report_under_a_siena_pin() -> None:
    """chutes-attest 0.8.3 (client 0.4.8): the offline SEV-SNP entry applies
    the online callers' CPUID gate right after the ARK pin. Siena shares Genoa's AMD root, VCEK
    productName and TCB layout, so with 0.8.2 the real Genoa report (CPUID family 19h, model 11h)
    passed D4 under a Siena pin; now D4 fails, naming the pin, before the chain is read. The gate
    alone refuses it."""
    from chutes_attest import offline

    parsed = snp.parse((SNP / "report.bin").read_bytes())
    assert (parsed.fields.cpuid_fam_id, parsed.fields.cpuid_mod_id) == (0x19, 0x11)
    check, result = _genoa(model="Siena")
    assert check.result == FAIL
    assert "SEV-SNP report CPUID does not name the pinned processor model 'Siena'" in check.detail
    assert result.matched_model is None and result.revocation_status == {}
    check, result = _genoa()
    assert check.result == PASS and result.matched_model == "Genoa"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(offline, "cpuid_matches_model", lambda *_args: True)
        check, result = _genoa(model="Siena")
    assert check.result == PASS and result.matched_model == "Siena"


def _pck_with_cpu_svn(chain_pem: str, cpu_svn: bytes) -> str:
    """A throwaway certificate carrying the SGX extension of ``chain_pem``'s leaf with its CPUSVN
    replaced (after the upstream test helper of the same name): what a PCK leaf with other SVNs
    presents to dcap-qvl's extension parser."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    sgx_extension = x509.ObjectIdentifier("1.2.840.113741.1.13.1")
    # The CPUSVN item: OID 1.2.840.113741.1.13.1.2.18, then a 16-byte OCTET STRING.
    cpu_svn_item = bytes.fromhex("060b2a864886f84d010d0102120410")
    leaf = x509.load_pem_x509_certificates(chain_pem.encode())[0]
    value = leaf.extensions.get_extension_for_oid(sgx_extension).value.value
    at = value.index(cpu_svn_item) + len(cpu_svn_item)
    value = value[:at] + cpu_svn + value[at + 16 :]
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(leaf.subject)
        .issuer_name(leaf.issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(leaf.not_valid_before_utc)
        .not_valid_after(leaf.not_valid_after_utc)
        .add_extension(x509.UnrecognizedExtension(sgx_extension, value), critical=False)
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def test_the_tdx_fallback_reads_the_svns_of_the_pck_chain_intels_verifier_checked() -> None:
    """chutes-attest 0.8.3 (client 0.4.8), on the real vector and the real
    dcap-qvl: dcap-qvl verifies the collateral's ``pck_certificate_chain`` when it carries one,
    else the quote's embedded chain, and the audited module-identity fallback of D4 and I3 reads
    the platform's CPUSVN and PCESVN from that same chain (0.8.2 read the quote's embedded leaf,
    which nothing verified once the collateral carried a chain of its own). The real TD's
    collateral carries the quote's own chain, so its verdict is unchanged (its D4 above does not
    take the fallback)."""
    import dcap_qvl
    from chutes_attest import tdx_verify

    raw = base64.b64decode(
        json.loads((REAL / "attestation.json").read_bytes())["quote"]["quote_b64"]
    )
    dcap = json.loads((REAL / "collateral/documents.json").read_bytes())["documents"]["dcap"]
    parsed = dcap_qvl.Quote.parse(raw)
    embedded = parsed.pck_extension()

    def svns(document: dict) -> tuple[bytes, int]:
        collateral = dcap_qvl.QuoteCollateralV3.from_json(json.dumps(document))
        extension = tdx_verify._verified_pck_extension(dcap_qvl, parsed, collateral)
        return bytes(extension.cpu_svn), extension.pce_svn

    assert parsed.cert_chain_pem_bytes().decode() == dcap["pck_certificate_chain"]
    assert svns(dcap) == (bytes(embedded.cpu_svn), embedded.pce_svn)
    other = bytes(range(1, 17))
    assert other != bytes(embedded.cpu_svn)
    rewritten = _pck_with_cpu_svn(dcap["pck_certificate_chain"], other)
    assert svns({**dcap, "pck_certificate_chain": rewritten}) == (other, embedded.pce_svn)
    bare = {name: value for name, value in dcap.items() if name != "pck_certificate_chain"}
    assert svns(bare) == (bytes(embedded.cpu_svn), embedded.pce_svn)
    with pytest.raises(tdx_verify.TdxQuoteRejected, match="verified PCK certificate's extension"):
        svns({**dcap, "pck_certificate_chain": dcap["tcb_info_issuer_chain"]})


def test_the_extra_missing_is_an_input_error(monkeypatch) -> None:
    """Spec section 6.5: a TDX or SEV-SNP bundle without chutes-attest (or a TDX one without
    dcap-qvl) is exit 2, never a verdict."""
    import sys

    from chutes_sandboxes.trust import MissingExtra, require_attest

    monkeypatch.setitem(sys.modules, "chutes_attest.offline", None)
    with pytest.raises(MissingExtra, match="chutes-attest's offline entry"):
        require_attest()
    monkeypatch.undo()
    from chutes_attest import tdx_verify

    def unavailable():
        raise tdx_verify.VerifierUnavailable("dcap-qvl 0.5.3 is required")

    monkeypatch.setattr(tdx_verify, "_library", unavailable)
    with pytest.raises(MissingExtra, match="dcap-qvl 0.5.3"):
        tdx.require_dcap()
