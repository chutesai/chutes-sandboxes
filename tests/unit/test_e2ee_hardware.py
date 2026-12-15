"""Check I3 of the E2EE instance checks with Intel's real DCAP verification: chutes-attest's offline
entry over dcap-qvl 0.5.3 (the ``e2ee`` extra, which carries the ``verify`` extra's chutes-attest
and dcap-qvl). With ``CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1`` (``scripts/check.sh``, in the Harbor
env, which installs the extra) a missing extra fails these tests; without it they are skipped, and a
skip is not evidence.

The real vector is the Intel TDX quote of ``tests/fixtures/verify/real_v1_td/`` with the DCAP
collateral the sandbox API stored for it: I3 judges a quote and its collateral the same way whoever
produced the quote, so it shows the check's Intel path on real bytes. Its REPORTDATA binds a
sandbox session, not an E2EE key, so I4 and I5 are not run on it.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import socket

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes.e2ee import checks
from chutes_sandboxes.e2ee.checks import FAIL, PASS, UNPROVEN
from chutes_sandboxes.e2ee.evidence import parse_tdx_quote
from tests.conftest import REPO_ROOT

REAL = REPO_ROOT / "tests/fixtures/verify/real_v1_td"
FETCHED_AT = dt.datetime(2026, 10, 17, 1, 31, 28, 449906, tzinfo=dt.UTC)


def _deny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


async def _adeny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    """I3 is offline: no socket is opened, loopback included, and no collateral is fetched."""
    from chutes_attest import tdx_verify

    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    monkeypatch.setattr(tdx_verify, "_fetch_collateral", _adeny)
    import dcap_qvl

    for name in ("get_collateral", "get_collateral_from_pcs", "get_collateral_and_verify"):
        if hasattr(dcap_qvl, name):
            monkeypatch.setattr(dcap_qvl, name, _adeny)
    yield


def _real() -> tuple[bytes, dict]:
    attestation = json.loads((REAL / "attestation.json").read_bytes())
    raw = base64.b64decode(attestation["quote"]["quote_b64"])
    documents = json.loads((REAL / "collateral/documents.json").read_bytes())["documents"]
    return raw, documents["dcap"]


def test_the_quote_parser_reads_chutes_attests_fields_from_a_real_quote() -> None:
    from chutes_attest.quote import parse_quote

    raw, _collateral = _real()
    ours, theirs = parse_tdx_quote(raw), parse_quote(raw)
    assert ours.mrtd == theirs.mrtd
    assert [ours.rtmr0, ours.rtmr1, ours.rtmr2, ours.rtmr3] == [
        theirs.rtmr0,
        theirs.rtmr1,
        theirs.rtmr2,
        theirs.rtmr3,
    ]
    assert ours.report_data.hex().upper() == theirs.report_data.upper()
    assert ours.td_attributes == raw[48 + 120 : 48 + 128] and not ours.debug


def test_i3_passes_a_real_quote_over_its_stored_collateral() -> None:
    raw, collateral = _real()
    check, status = checks.check_hardware(parse_tdx_quote(raw), collateral, at=FETCHED_AT)
    assert check.result == PASS, check.detail
    assert status == "UpToDate" and "TCB status UpToDate" in check.detail
    # The collateral as the stored bytes, too.
    check, _status = checks.check_hardware(
        parse_tdx_quote(raw), json.dumps(collateral).encode(), at=FETCHED_AT
    )
    assert check.result == PASS, check.detail


def test_i3_fails_a_tampered_real_quote() -> None:
    raw, collateral = _real()
    tampered = bytearray(raw)
    tampered[48 + 520] ^= 0x01  # REPORTDATA: a key binding someone else chose
    check, _status = checks.check_hardware(
        parse_tdx_quote(bytes(tampered)), collateral, at=FETCHED_AT
    )
    assert check.result == FAIL and "Intel DCAP refuses the quote" in check.detail


def test_i3_is_unproven_with_collateral_stale_at_the_evidence_instant() -> None:
    raw, collateral = _real()
    later = FETCHED_AT + dt.timedelta(days=31)
    check, _status = checks.check_hardware(parse_tdx_quote(raw), collateral, at=later)
    assert check.result == UNPROVEN and "could not judge" in check.detail


def test_i3_is_unproven_with_collateral_dcap_cannot_read() -> None:
    raw, _collateral = _real()
    check, _status = checks.check_hardware(
        parse_tdx_quote(raw), {"not": "collateral"}, at=FETCHED_AT
    )
    assert check.result == UNPROVEN and "could not judge" in check.detail


def test_the_offline_verifier_maps_intels_outcomes_to_the_checks_exceptions() -> None:
    raw, collateral = _real()
    verify = checks.offline_quote_verifier()
    assert verify(raw, collateral, now=FETCHED_AT).passed
    with pytest.raises(checks.QuoteUnverifiable):
        verify(raw, None, now=FETCHED_AT)
    tampered = bytearray(raw)
    tampered[48 + 136] ^= 0x01  # MRTD
    with pytest.raises(checks.QuoteRejected):
        verify(bytes(tampered), collateral, now=FETCHED_AT)


def test_i3_fails_real_collateral_under_another_intel_certificate() -> None:
    """The collateral's TCB Info under Intel's real PCK Platform CA certificate instead of the
    TCB signing certificate: it chains to the pinned root, which is all dcap-qvl 0.5.3 asks of
    the signer, and I3 refuses it by the signer rule (``trust.tdx.collateral_signers``)."""
    raw, collateral = _real()
    other = {**collateral, "tcb_info_issuer_chain": collateral["pck_crl_issuer_chain"]}
    check, _status = checks.check_hardware(parse_tdx_quote(raw), other, at=FETCHED_AT)
    assert check.result == FAIL
    assert check.detail == (
        "Intel DCAP refuses the quote: the stored DCAP collateral is not Intel's: the TCB Info is "
        "signed by 'Intel SGX PCK Platform CA', not by 'Intel SGX TCB Signing'"
    )


def test_the_offline_verifier_checks_the_signers_before_intels_verifier(monkeypatch) -> None:
    """With a verifier that, as dcap-qvl 0.5.3, accepts collateral under any signer chaining to
    the root: the real collateral reaches it, as the mapping whose chains were checked; the same
    collateral under the PCK Platform CA is rejected and never reaches it."""
    from chutes_attest import offline

    raw, collateral = _real()
    seen = []

    def accepts_any_signer(quote, document, *, now):
        seen.append(document)
        return "verdict"

    monkeypatch.setattr(offline, "verify_tdx_quote_offline", accepts_any_signer)
    verify = checks.offline_quote_verifier()
    other = {**collateral, "qe_identity_issuer_chain": collateral["pck_crl_issuer_chain"]}
    with pytest.raises(checks.QuoteRejected, match="the QE Identity is signed by 'Intel SGX PCK"):
        verify(raw, json.dumps(other), now=FETCHED_AT)
    assert seen == []
    assert verify(raw, json.dumps(collateral).encode(), now=FETCHED_AT) == "verdict"
    assert seen == [collateral]
