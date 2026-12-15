"""Whole evidence bundles v2 through ``python -m chutes_sandboxes.verify``: a sandbox bundle per
TEE (TDX and SEV-SNP) and a run bundle (TDX), laid out as chutes-api writes them
(``tests/fakes/evidence_v2.py``), each verified, then tampered (exit 1), checked under the
default trust (the R0 message), under trust they were not signed for, and without the ``verify``
extra (exit 2).

The sessions and records are signed fixtures; the hardware roots are synthetic and pinned in place
of chutes-attest's for these tests (``tests/fakes/tee.py``: Intel's DCAP signature is the one part
stood in for; the AMD chain, the vTPM quote, Google's endorsements and every other check run
chutes-attest's real code). The same checks on real hardware evidence are
``test_verify_trust.py``'s. With ``CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1`` a missing extra fails
these tests; without it they are skipped."""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import hashlib
import io
import json
import os
import socket
import sys
import tarfile

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import verify
from chutes_sandboxes.trust import roots
from tests.fakes import bundle as v1
from tests.fakes import evidence_v2 as e2
from tests.fakes import tee

TEES = ("tdx", "sev-snp")
R0_LINE = (
    "this bundle is from the retired development environment sandbox-dev; it is not verified under "
    "the vms trust set, and this client carries no keys for it"
)


def _deny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    """The synthetic roots, pinned; and no socket at all (loopback included): offline."""
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    return pinned


def _sid(tee_type: str) -> str:
    return e2.sessions_v3()[tee_type]["session"]["sandbox_id"]


def _cli(capsys, tmp_path, members, *argv, environment="vms", keys=True):
    path = tmp_path / "bundle.tar"
    path.write_bytes(e2.tar(members))
    extra = e2.keys().argv(tmp_path / "keys") if keys else []
    if environment is not None:
        extra = ["--environment", environment, *extra]
    code = verify.main([str(path), *extra, *argv])
    out, err = capsys.readouterr()
    return code, out.splitlines(), err


def _report(members, trust=None, **options) -> verify.VerifyReport:
    trust = trust or e2.keys().trust("vms")
    return verify.verify_bundle(e2.tar(members), trust=trust, **options)


def _results(report: verify.VerifyReport) -> dict[str, str]:
    return {
        f"{scope}:{c.id}" if not scope.startswith("td:") else c.id: c.result
        for scope, c in report.checks
    }


# ------------------------------------------------------------------ one sandbox bundle per TEE


@pytest.mark.parametrize("tee_type", TEES)
def test_a_whole_sandbox_bundle_of_each_tee_verifies_and_names_its_environment(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    members = e2.sandbox_members(tee_type, synthetic)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err) == (0, "")
    # Client 0.4.0: the line names the boundary, and an isolated TD passes 14 checks (D1-D13 and
    # D15; D14, the member ledger, is not applicable), 16 with R0 and R1.
    assert lines == [
        f"verified: sandbox {_sid(tee_type)} (environment vms, custom keys; {tee_type}; "
        "Isolated VM): 16 checks pass (1 service-asserted)"
    ]
    report = _report(members)
    assert report.verified and report.tee_types == [tee_type]
    results = {c.id: c.result for _s, c in report.checks}
    assert results == {
        **{f"D{n}": "pass" for n in range(1, 16)},
        "D9": "service_asserted",
        "D14": "not_applicable",
        "R0": "pass",
        "R1": "pass",
    }


def test_the_snp_bundle_states_the_snp_trust_differences(capsys, tmp_path, synthetic) -> None:
    """For an SEV-SNP TD, ``--details`` says image identity is Google-rooted (the GCE
    vTPM), the clock has no protected TSC, and instance identity is Google's AK certificate."""
    code, lines, _ = _cli(capsys, tmp_path, e2.sandbox_members("sev-snp", synthetic), "--details")
    text = "\n".join(lines)
    assert code == 0
    assert "image identity on SEV-SNP is Google-rooted (the GCE vTPM)" in text
    assert "N2D (AMD Milan) has no protected TSC" in text
    assert "instance identity is Google's AK certificate" in text
    assert "Secure Boot on: the stored event log replays to PCR7" in text


@pytest.mark.parametrize("tee_type", TEES)
def test_a_development_bundle_under_the_default_trust_fails_r0(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    members = e2.sandbox_members(tee_type, synthetic, environment="sandbox-dev")
    code, lines, _ = _cli(capsys, tmp_path, members, environment=None, keys=False)
    assert code == 1
    assert lines == [f"not verified: sandbox {_sid(tee_type)} (environment vms): {R0_LINE}"]


@pytest.mark.parametrize("tee_type", TEES)
def test_under_the_default_trust_a_development_bundle_fails_r0_against_the_vms_keys(
    synthetic, tee_type
) -> None:
    """Client 0.3.10: the default trust is ``vms`` with the site's keys built in (no key file,
    not custom). A development bundle, signed under the development keys, is still refused by
    R0 with its message, and nothing else is reported as passing."""
    members = e2.sandbox_members(tee_type, synthetic, environment="sandbox-dev")
    report = verify.verify_bundle(e2.tar(members))
    assert report.trust == roots.default_trust() and report.trust.environment == "vms"
    assert report.trust.provenance_keys == (roots.builtin_provenance_key("vms"),)
    assert report.trust.catalog_keys == (roots.builtin_catalog_key("vms"),)
    assert dict(report.trust.release_keys) == roots.builtin_release_keys("vms") != {}
    assert not report.trust.custom_keys and not report.verified
    assert [(s, c.id, c.result, c.detail) for s, c in report.checks] == [
        ("sandbox", "R0", "fail", R0_LINE)
    ]
    assert report.line() == f"not verified: sandbox {_sid(tee_type)} (environment vms): {R0_LINE}"


@pytest.mark.parametrize("tee_type", TEES)
def test_a_bundle_claiming_vms_but_signed_with_development_keys_is_not_verified(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """A bundle that claims ``vms`` but whose provenance and release statement were signed with
    development keys passes R0 under the default trust and fails D10 and D11 under the vms keys,
    built into the wheel from client 0.3.10."""
    members = e2.sandbox_members(tee_type, synthetic, environment="vms")
    code, lines, _ = _cli(capsys, tmp_path, members, environment=None, keys=False)
    assert code == 1
    assert lines[0].startswith(f"not verified: sandbox {_sid(tee_type)} (environment vms): ")
    assert "D10: the provenance signature does not verify under the provenance key" in lines[0]
    assert (
        "D11: the release statement's signature does not verify under a sandbox release key"
        in lines[0]
    )
    assert "unverifiable: no" not in lines[0]


# ------------------------------------------------------------------ tampered copies


def _json_member(members, path, change) -> None:
    document = json.loads(members[path])
    change(document)
    members[path] = ss.canonical(document)


def _quote(members, sid, change) -> None:
    def edit(attestation):
        quote = attestation["quote"]
        key = "quote_b64" if quote["tee_type"] == "tdx" else "report_b64"
        raw = bytearray(base64.b64decode(quote[key]))
        change(raw)
        quote[key] = base64.b64encode(bytes(raw)).decode()
        quote["sha256"] = hashlib.sha256(bytes(raw)).hexdigest()

    _json_member(members, f"tds/{sid}/attestation.json", edit)


def _flip_report_data(raw: bytearray) -> None:
    raw[48 + 520 if len(raw) != 1184 else 0x50] ^= 1


def _records(members, sid) -> None:
    path = f"tds/{sid}/records.jsonl"
    lines = members[path].splitlines(keepends=True)
    entry = json.loads(lines[2])
    entry["record"]["wall_time"] = "2026-10-08T12:59:59.000000Z"
    lines[2] = ss.canonical(entry) + b"\n"
    members[path] = b"".join(lines)


def _release_path(members, name) -> str:
    return next(p for p in members if p.startswith("release/") and p.endswith(name))


TAMPERS = {
    "unlisted": (lambda m, sid: m.__setitem__(f"tds/{sid}/egress.json", b"{}"), "R1", False),
    "quote": (lambda m, sid: _quote(m, sid, _flip_report_data), "D3", True),
    "session": (
        lambda m, sid: _json_member(
            m, f"tds/{sid}/session.json", lambda s: s.__setitem__("lifetime_max_seconds", 1)
        ),
        "D1",
        True,
    ),
    "records": (lambda m, sid: _records(m, sid), "D12", True),
    "provenance": (
        lambda m, sid: m.__setitem__(
            _release_path(m, "provenance.json"),
            m[_release_path(m, "provenance.json")].replace(b'"min_svn":2', b'"min_svn":3'),
        ),
        "D10",
        True,
    ),
    "statement": (
        lambda m, sid: _json_member(
            m,
            _release_path(m, "statement.json"),
            lambda s: s.__setitem__("signature", base64.b64encode(b"x" * 64).decode()),
        ),
        "D11",
        True,
    ),
    "endorsement": (
        lambda m, sid: m.__setitem__(next(p for p in m if p.endswith(".binarypb")), b"forged"),
        "R1",
        True,
    ),
    "enrollment": (
        lambda m, sid: _json_member(
            m,
            f"tds/{sid}/enrollment.json",
            lambda e: e["binding"].update(
                {
                    k: ("0" * 96 if k == "td_mr_owner" else 1)
                    for k in e["binding"]
                    if k != "ak_cert_sha256"
                }
            ),
        ),
        "D9",
        True,
    ),
    "environment": (
        lambda m, sid: _json_member(
            m, "bundle.json", lambda b: b.__setitem__("environment", "sandbox-dev")
        ),
        "R0",
        False,
    ),
}


@pytest.mark.parametrize("tamper", sorted(TAMPERS))
@pytest.mark.parametrize("tee_type", TEES)
def test_a_tampered_copy_of_each_fixture_is_not_verified(
    capsys, tmp_path, synthetic, tee_type, tamper
) -> None:
    change, check, relist = TAMPERS[tamper]
    members = e2.sandbox_members(tee_type, synthetic)
    sid = _sid(tee_type)
    change(members, sid)
    if relist:
        members = e2.relist(members)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err) == (1, "")
    assert lines[0].startswith(f"not verified: sandbox {sid} (environment vms, custom keys): ")
    report = _report(members)
    failing = {c.id for _s, c in report.checks if c.result == "fail"}
    assert check in failing, (tamper, failing, lines[0])


def test_a_tampered_tdx_binary_fails_d6(capsys, tmp_path, synthetic) -> None:
    members = e2.sandbox_members("tdx", synthetic)
    path = next(p for p in members if p.endswith(".fd"))
    members[path] = members[path][:-1] + b"\x01"
    members = e2.relist(members)
    report = _report(members)
    (d6,) = [c for _s, c in report.checks if c.id == "D6"]
    assert (d6.result, report.verified) == ("fail", False)
    assert "does not hash to the endorsed UEFI digest" in d6.detail


def test_a_revoked_ask_fails_d4(synthetic) -> None:
    """AMD's KDS CRL is the ARK's and lists ASKs (serial 2 here): a listed ASK revokes the
    chain."""

    def revoke(td: e2.Td) -> None:
        td.documents["amd"]["crl"]["der_b64"] = e2.b64(tee.snp_chain().crl(revoked=[2]))

    report = _report(e2.sandbox_members("sev-snp", synthetic, edit_td=revoke))
    (d4,) = [c for _s, c in report.checks if c.id == "D4"]
    assert d4.result == "fail" and "revoked" in d4.detail.lower()


def test_a_secure_boot_off_event_log_fails_d8(synthetic) -> None:
    def off(td: e2.Td) -> None:
        log, _pcr7 = tee.event_log(secure_boot=0)
        td.quote["vtpm"]["event_log"] = e2.b64(log)
        td.quote["vtpm"]["event_log_sha256"] = hashlib.sha256(log).hexdigest()

    report = _report(e2.sandbox_members("sev-snp", synthetic, edit_td=off))
    (d8,) = [c for _s, c in report.checks if c.id == "D8"]
    assert d8.result == "fail" and "do not replay" in d8.detail


def test_a_vtpm_pcr_changed_after_signing_fails_d7(synthetic) -> None:
    def change(td: e2.Td) -> None:
        td.quote["vtpm"]["pcrs"]["4"] = "00" * 32

    report = _report(e2.sandbox_members("sev-snp", synthetic, edit_td=change))
    (d7,) = [c for _s, c in report.checks if c.id == "D7"]
    assert d7.result == "fail" and "pcrDigest" in d7.detail


def test_an_ak_of_another_instance_fails_d9(synthetic) -> None:
    def other(td: e2.Td) -> None:
        td.binding["instance_id"] = 1

    report = _report(e2.sandbox_members("sev-snp", synthetic, edit_td=other))
    (d9,) = [c for _s, c in report.checks if c.id == "D9"]
    assert d9.result == "fail" and "instance_id is not the one enrollment.json binds" in d9.detail


# ------------------------------------------------------------------ pins and provenance (D10)


def test_an_snp_release_whose_signed_row_lacks_the_platform_policy_fails_d10(synthetic) -> None:
    def bare(release: e2.Release) -> None:
        del release.row["values"]["snp_platform_policy"]

    report = _report(e2.sandbox_members("sev-snp", synthetic, edit_release=bare))
    checks = {c.id: c for _s, c in report.checks}
    assert checks["D10"].result == "fail" and "lacks snp_platform_policy" in checks["D10"].detail
    assert checks["D11"].result == "fail" and not report.verified


@pytest.mark.parametrize("tee_type", TEES)
def test_pins_that_differ_from_the_signed_provenance_fail_d10(synthetic, tee_type) -> None:
    def resign(release: e2.Release) -> None:
        values = release.row["values"]
        if tee_type == "tdx":
            values["runtime_rtmrs"]["RTMR1"] = "0" * 96
        else:
            values["vtpm_pcrs"]["8"] = "0" * 64

    report = _report(e2.sandbox_members(tee_type, synthetic, edit_release=resign))
    checks = {c.id: c for _s, c in report.checks}
    assert checks["D10"].result == "fail"
    assert (
        "differs from its signed provenance row in "
        + ("rtmr1" if tee_type == "tdx" else "vtpm_pcrs")
        in checks["D10"].detail
    )
    # The image still equals the bundle's pin, but that pin is not the signed one.
    assert checks["D7"].result == "unverifiable"
    assert "it rests on a pin no verified provenance signs (D10 fail: pin " in checks["D7"].detail


# The unsigned pins rule (verify.PIN_DEPENDENT): the checks that compare with a pin value.
DEPENDENT = {"tdx": {"D6", "D7", "D8"}, "sev-snp": {"D4", "D5", "D6", "D7", "D8"}}


@pytest.mark.parametrize("tee_type", TEES)
def test_checks_resting_on_pins_of_another_pin_set_are_unverifiable(synthetic, tee_type) -> None:
    """A TD admitted under another pin set than the exported one leaves D10 unverifiable, so the
    exported pins are not shown signed for it; the checks that compare with them report that
    dependence (unverifiable with D10's reason), never a plain pass. TDX D4 and D5 read no pin value
    and still pass."""

    def elsewhere(document: dict) -> None:
        document["pin_set_sha256"] = "ab" * 32

    members = e2.sandbox_members(tee_type, synthetic)
    _json_member(members, f"tds/{_sid(tee_type)}/attestation.json", elsewhere)
    members = e2.relist(members)
    report = _report(members, allow_incomplete=True)
    checks = {c.id: c for _s, c in report.checks}
    unverifiable = {k for k, c in checks.items() if c.result == "unverifiable"}
    # D15 (client 0.4.0) rests on the shape D8 matched.
    assert unverifiable == DEPENDENT[tee_type] | {"D8", "D10", "D11", "D15"}
    assert report.verified  # with --allow-incomplete, every one named on the line
    for check_id in DEPENDENT[tee_type] - {"D8"}:
        detail = checks[check_id].detail
        assert detail.endswith(
            "; it rests on a pin no verified provenance signs (D10 unverifiable: the TD was "
            f"admitted under pin set abababababab, the bundle carries {_pin_set_sha(members)[:12]} "
            "(a pin set reload))"
        ), (check_id, detail)
    if tee_type == "tdx":
        assert (checks["D4"].result, checks["D5"].result) == ("pass", "pass")
    assert not _report(members).verified


def _pin_set_sha(members: dict[str, bytes]) -> str:
    return hashlib.sha256(members["pins/pin-set.json"]).hexdigest()


@pytest.mark.parametrize("tee_type", TEES)
def test_without_a_provenance_key_the_checks_resting_on_pins_are_unverifiable(
    synthetic, tee_type
) -> None:
    """A trust set without a provenance key (client 0.3.9's ``vms`` set, kept here by removing
    0.3.10's built-in key): D10 is unverifiable, and so is every check that compares with the
    unsigned pins, its detail saying which key is missing."""
    members = e2.sandbox_members(tee_type, synthetic, environment="vms")
    keyless = dataclasses.replace(roots.default_trust(), provenance_keys=())
    report = verify.verify_bundle(e2.tar(members), trust=keyless)
    checks = {c.id: c for _s, c in report.checks}
    assert not report.verified
    for check_id in DEPENDENT[tee_type]:
        assert checks[check_id].result == "unverifiable", check_id
        assert (
            "(D10 unverifiable: no release provenance key is built in for environment vms; pass "
            "--provenance-key)" in checks[check_id].detail
        )
    assert {k: set(v) for k, v in verify.PIN_DEPENDENT.items()} == DEPENDENT


# The fixtures' TD admission (every quote's ``fetched_at``, ``e2.FETCHED_AT``) and a verifier's
# clock after every statement below has expired.
ADMITTED = dt.datetime(2026, 10, 8, 12, 0, 5, tzinfo=dt.UTC)
DAY = 86400
LATER = dt.datetime(2026, 12, 1, tzinfo=dt.UTC)


def _statement(issued: dt.datetime, lifetime: int):
    def make(**kwargs):
        return e2.release_statement(issued_at=int(issued.timestamp()), lifetime=lifetime, **kwargs)

    return make


def _d11(report: verify.VerifyReport):
    (d11,) = [c for _s, c in report.checks if c.id == "D11"]
    return d11


@pytest.mark.parametrize("tee_type", TEES)
def test_a_statement_in_force_at_admission_and_expired_now_is_reported_and_verifies(
    synthetic, tee_type
) -> None:
    """A release statement's expiry refuses only new member creation. A statement in
    force at the TD's admission (10-01 to 10-11, the TD admitted 10-08) that has expired by the
    verifier's clock passes D11, its expiry reported."""
    statement = _statement(dt.datetime(2026, 10, 1, tzinfo=dt.UTC), 10 * DAY)
    report = _report(e2.sandbox_members(tee_type, synthetic, statement=statement), now=LATER)
    d11 = _d11(report)
    assert report.verified and d11.result == "pass", d11.detail
    assert d11.detail.endswith(
        ", in force at the TD's admission at 2026-10-08T12:00:05Z (issued 2026-10-01T00:00:00Z); "
        "expired 2026-10-11T00:00:00Z by this clock, so it admits no new member now"
    )


@pytest.mark.parametrize(
    "issued",
    [dt.datetime(2026, 9, 20, tzinfo=dt.UTC), ADMITTED - dt.timedelta(days=10)],
    ids=["expired-days-before", "expired-at-the-admission"],
)
@pytest.mark.parametrize("tee_type", TEES)
def test_a_td_admitted_after_its_release_statement_expired_fails_d11(
    capsys, tmp_path, synthetic, tee_type, issued
) -> None:
    """The statement is judged at the TD's own instant, its admission, as well as at the verifier's
    clock. A member admitted at or after the statement's ``expires_at`` was created against the rule
    (an expired statement admits no new member): D11 fails, the bundle is not verified even with
    ``--allow-incomplete``."""
    statement = _statement(issued, 10 * DAY)
    members = e2.sandbox_members(tee_type, synthetic, statement=statement)
    report = _report(members, allow_incomplete=True)
    d11 = _d11(report)
    expiry = verify._iso(issued + dt.timedelta(days=10))
    assert (d11.result, report.verified) == ("fail", False)
    assert d11.detail.startswith("the TD was admitted at 2026-10-08T12:00:05Z, after the release ")
    assert d11.detail.endswith(f" expired at {expiry}: an expired statement admits no new member")
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 1 and f"TD {_sid(tee_type)} D11: the TD was admitted at" in lines[0]


@pytest.mark.parametrize("tee_type", TEES)
def test_a_later_re_signing_issued_after_admission_leaves_d11_unverifiable(
    synthetic, tee_type
) -> None:
    """An export of the earlier form carries the highest-sequence statement for the pin set, which
    may be a re-signing issued after the TD's admission: it does not show the statement in force
    then, so D11 is unverifiable (accepted only with ``--allow-incomplete``), never a pass."""
    statement = _statement(dt.datetime(2026, 10, 9, tzinfo=dt.UTC), 30 * DAY)
    members = e2.sandbox_members(tee_type, synthetic, statement=statement)
    now = dt.datetime(2026, 10, 20, tzinfo=dt.UTC)
    report = _report(members, now=now)
    d11 = _d11(report)
    assert (d11.result, report.verified) == ("unverifiable", False)
    assert d11.detail.startswith(
        "the TD was admitted at 2026-10-08T12:00:05Z, before the release statement sequence 1 "
    )
    assert "was issued at 2026-10-09T00:00:00Z (a later re-signing)" in d11.detail
    assert _report(members, now=now, allow_incomplete=True).verified


def test_a_statement_issued_after_the_verifiers_clock_fails_d11(synthetic) -> None:
    """The verifier's clock still applies: a statement issued after it is not yet valid."""
    statement = _statement(dt.datetime(2026, 10, 1, tzinfo=dt.UTC), 30 * DAY)
    members = e2.sandbox_members("tdx", synthetic, statement=statement)
    report = _report(members, now=dt.datetime(2026, 9, 30, tzinfo=dt.UTC), allow_incomplete=True)
    d11 = _d11(report)
    assert d11.result == "fail" and "not yet valid" in d11.detail


def test_without_an_admission_time_d11_is_unverifiable(synthetic) -> None:
    def unstated(td: e2.Td) -> None:
        td.quote["fetched_at"] = None

    report = _report(
        e2.sandbox_members("sev-snp", synthetic, edit_td=unstated),
        at=ADMITTED,
        allow_incomplete=True,
    )
    d11 = _d11(report)
    assert d11.result == "unverifiable" and "the TD's admission time is unknown" in d11.detail


# ------------------------------------------------------------------ the caller's floors (D11)


def _numbered(sequence: int):
    def make(**kwargs):
        return e2.release_statement(sequence=sequence, **kwargs)

    return make


@pytest.mark.parametrize("tee_type", TEES)
def test_a_release_statement_below_the_callers_sequence_floor_fails_d11(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """A statement stays valid for its whole lifetime, so an export can show a superseded
    release at an admission inside it. ``--min-release-sequence N`` is the caller's floor: a
    verified statement whose sequence is below N fails D11, whatever ``--allow-incomplete``; at or
    above it D11 passes and says so; without the option nothing changes."""
    members = e2.sandbox_members(tee_type, synthetic, statement=_numbered(4))
    plain = _report(members)
    assert plain.verified and "your floor" not in _d11(plain).detail
    for floor in (0, 4):
        report = _report(members, min_release_sequence=floor)
        assert report.verified and _d11(report).detail.endswith(
            f"; at or above your floor (--min-release-sequence {floor})"
        )
    report = _report(members, min_release_sequence=5, allow_incomplete=True)
    d11 = _d11(report)
    assert (d11.result, report.verified) == ("fail", False)
    assert d11.detail.startswith("the release statement sequence 4 for release ")
    assert d11.detail.endswith(", is below your floor (--min-release-sequence 5)")
    code, lines, err = _cli(capsys, tmp_path, members, "--min-release-sequence", "5")
    assert (code, err) == (1, "")
    assert f"TD {_sid(tee_type)} D11: the release statement sequence 4 for release " in lines[0]
    assert lines[0].endswith(", is below your floor (--min-release-sequence 5)")
    code, lines, _ = _cli(capsys, tmp_path, members, "--min-release-sequence", "4")
    assert code == 0 and lines[0].startswith(f"verified: sandbox {_sid(tee_type)} ")


@pytest.mark.parametrize("tee_type", TEES)
def test_a_td_admitted_before_the_callers_floor_fails_d11(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """The admission is sandbox-api's statement (the quote's ``fetched_at``), and every
    certificate, CRL, collateral document and release statement is judged at it.
    ``--admitted-after`` is the caller's floor on that statement: a TD that states an earlier
    admission fails D11, so evidence saved before the floor cannot be shown as current."""
    members = e2.sandbox_members(tee_type, synthetic)  # admitted 2026-10-08T12:00:05Z
    for floor in (ADMITTED - dt.timedelta(days=1), ADMITTED):
        report = _report(members, admitted_after=floor)
        assert report.verified and _d11(report).detail.endswith(
            f"; admitted at or after your floor (--admitted-after {verify._iso(floor)})"
        )
    floor = ADMITTED + dt.timedelta(seconds=1)
    report = _report(members, admitted_after=floor, allow_incomplete=True)
    d11 = _d11(report)
    assert (d11.result, report.verified) == ("fail", False)
    assert d11.detail == (
        "the TD was admitted at 2026-10-08T12:00:05Z, before your floor (--admitted-after "
        "2026-10-08T12:00:06Z)"
    )
    code, lines, err = _cli(
        capsys, tmp_path, members, "--admitted-after", "2026-10-08T14:00:06+02:00"
    )
    assert (code, err) == (1, "")
    assert lines[0].endswith(
        f"TD {_sid(tee_type)} D11: the TD was admitted at 2026-10-08T12:00:05Z, before your "
        "floor (--admitted-after 2026-10-08T12:00:06Z)"
    )
    code, lines, _ = _cli(capsys, tmp_path, members, "--admitted-after", "2026-10-08T12:00:05Z")
    assert code == 0


def test_a_floor_does_not_pass_a_td_that_states_no_admission(synthetic) -> None:
    def unstated(td: e2.Td) -> None:
        td.quote["fetched_at"] = None

    members = e2.sandbox_members("tdx", synthetic, edit_td=unstated)
    report = _report(members, at=ADMITTED, admitted_after=ADMITTED - dt.timedelta(days=1))
    d11 = _d11(report)
    assert (d11.result, d11.carried, report.verified) == ("unverifiable", True, False)
    assert d11.detail.startswith("release statement sequence 1 for release ")
    assert d11.detail.endswith(
        "; the TD's admission time is unknown (attestation.json's quote names no fetched_at), so "
        "whether the statement was in force then is not decided; your floor (--admitted-after "
        "2026-10-07T12:00:05Z) is not decided: the TD states no admission time"
    )


@pytest.mark.parametrize("tee_type", TEES)
def test_a_floor_does_not_turn_a_failed_d11_into_an_unverifiable_one(synthetic, tee_type) -> None:
    """Under ``--admitted-after`` a TD that states no admission time leaves the floor undecided, but
    D11's own checks still run first, so a release statement that fails (here its signature forged)
    fails D11 with or without the floor, and ``--allow-incomplete`` accepts none of the four. Adding
    the floor never weakens the verdict."""

    def unstated(td: e2.Td) -> None:
        td.quote["fetched_at"] = None

    members = e2.sandbox_members(tee_type, synthetic, edit_td=unstated)
    TAMPERS["statement"][0](members, _sid(tee_type))
    members = e2.relist(members)
    floor = {"admitted_after": ADMITTED - dt.timedelta(days=1)}
    for options in ({}, {"allow_incomplete": True}, floor, {**floor, "allow_incomplete": True}):
        report = _report(members, at=ADMITTED, **options)
        d11 = _d11(report)
        assert (d11.result, report.verified) == ("fail", False), (options, d11.detail)
        assert "your floor" not in d11.detail
    # The same bundle with its statement intact: unverifiable with or without the floor, which
    # it names; accepted only by --allow-incomplete.
    honest = e2.sandbox_members(tee_type, synthetic, edit_td=unstated)
    for options in ({}, floor):
        report = _report(honest, at=ADMITTED, **options)
        d11 = _d11(report)
        assert (d11.result, report.verified) == ("unverifiable", False)
        assert ("your floor (--admitted-after" in d11.detail) == bool(options)
        assert _report(honest, at=ADMITTED, allow_incomplete=True, **options).verified


def test_both_floors_reach_the_report_and_bad_values_are_usage_errors(
    capsys, tmp_path, synthetic
) -> None:
    members = e2.sandbox_members("tdx", synthetic)
    code, lines, _ = _cli(capsys, tmp_path, members, "--json")
    trust = json.loads("\n".join(lines))["trust"]
    assert (trust["min_release_sequence"], trust["admitted_after"]) == (None, None)
    floors = ("--min-release-sequence", "1", "--admitted-after", "2026-10-01T00:00:00Z")
    code, lines, _ = _cli(capsys, tmp_path, members, "--json", *floors)
    trust = json.loads("\n".join(lines))["trust"]
    assert code == 0
    assert (trust["min_release_sequence"], trust["admitted_after"]) == (1, "2026-10-01T00:00:00Z")
    code, lines, err = _cli(capsys, tmp_path, members, "--admitted-after", "2026-10-01")
    assert (code, lines) == (2, [])
    assert "--admitted-after '2026-10-01' is not an RFC 3339 time with a zone" in err
    with pytest.raises(SystemExit) as usage:
        _cli(capsys, tmp_path, members, "--min-release-sequence", "two")
    assert usage.value.code == 2
    capsys.readouterr()


@pytest.mark.parametrize("fetched_at", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
@pytest.mark.parametrize("tee_type", TEES)
def test_an_admission_time_out_of_range_is_unknown_not_a_traceback(
    capsys, tmp_path, synthetic, tee_type, fetched_at
) -> None:
    """A quote's ``fetched_at`` whose UTC instant datetime cannot hold (``OverflowError``) is no
    admission time: D11 is
    unverifiable as for a quote that names none, and the line says why."""

    def extreme(td: e2.Td) -> None:
        td.quote["fetched_at"] = fetched_at

    members = e2.sandbox_members(tee_type, synthetic, edit_td=extreme)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err) == (1, "")
    assert lines[0].startswith(f"not verified: sandbox {_sid(tee_type)} ")
    assert "D11 unverifiable: " in lines[0] and "the TD's admission time is unknown" in lines[0]
    d11 = _d11(_report(members, at=ADMITTED))
    assert d11.result == "unverifiable" and "the TD's admission time is unknown" in d11.detail


@pytest.mark.parametrize("tee_type", TEES)
def test_an_overflow_while_reading_is_a_malformed_export_not_a_traceback(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """``OverflowError`` is among what a crafted export may raise (``MALFORMED``),
    so the command prints the malformed-export line and exits 1. A signed release statement whose
    ``issued_at`` is past the platform's ``time_t`` passes the statement's own checks (integers,
    a lifetime of a day, issued before now) and overflows when D11 reports it."""

    def ancient(**kwargs):
        return e2.release_statement(**{**kwargs, "issued_at": -(2**70), "lifetime": DAY})

    members = e2.sandbox_members(tee_type, synthetic, statement=ancient)
    with pytest.raises(OverflowError):
        _report(members)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, lines, err) == (1, ["not verified: the export is malformed (OverflowError)"], "")


def test_a_release_statement_of_another_environment_fails_d11(synthetic) -> None:
    def dev(**kwargs):
        return e2.release_statement(**{**kwargs, "environment": "sandbox-dev"})

    report = _report(e2.sandbox_members("tdx", synthetic, statement=dev))
    (d11,) = [c for _s, c in report.checks if c.id == "D11"]
    assert d11.result == "fail" and "not for environment vms" in d11.detail


# ------------------------------------------------------------------ the keyed release layout

# chutes-api (``bundle.release_members``): when a release's TDs took more than
# one statement, each is at ``release/<release_id>/<tee_type>/<sequence>/`` with its own
# provenance, and nothing at ``release/<release_id>/``. The fixtures' TDs are admitted at
# ``ADMITTED`` (12:00:05); ``RESIGNED`` is a re-signing after it.
RESIGNED = ADMITTED + dt.timedelta(seconds=5)
STATEMENT_START = dt.datetime(2026, 10, 1, tzinfo=dt.UTC)


def _window(sequence: int, issued: dt.datetime, until: dt.datetime) -> dict:
    """A statement's keyword arguments (``e2.release_statement``): in force from ``issued`` until
    ``until``."""
    return {
        "sequence": sequence,
        "issued_at": int(issued.timestamp()),
        "lifetime": int((until - issued).total_seconds()),
    }


def _admit(members: dict[str, bytes], sid: str, when: dt.datetime) -> None:
    """The TD's admission (its quote's ``fetched_at``) moved to ``when``."""
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    _json_member(
        members,
        f"tds/{sid}/attestation.json",
        lambda a: a["quote"].__setitem__("fetched_at", stamp),
    )


def _td_checks(report: verify.VerifyReport, sid: str) -> dict:
    return {c.id: c for s, c in report.checks if s == f"td:{sid}"}


def _release_id(tee_type: str) -> str:
    return e2.sessions_v3()[tee_type]["session"]["release_id"]


@pytest.mark.parametrize(
    "first_until",
    [RESIGNED, dt.datetime(2026, 10, 31, tzinfo=dt.UTC)],
    ids=["expired-then-re-signed", "re-signed-before-expiry"],
)
def test_tds_straddling_a_re_signing_each_verify_against_their_own_statement(
    synthetic, first_until
) -> None:
    """A run whose runner TD was admitted under statement 1 and whose agent TD was
    admitted after the re-signing (statement 2) exports both, keyed by TEE and sequence. Each TD's
    D10 and D11 read the directory of the statement in force at its admission, the highest
    sequence when two were (the agent's, when statement 1 had not yet expired)."""
    view = json.loads((e2.GOLDENS_V3 / "GT-01.json").read_text())["view"]
    runner = view["runner"]["sandbox_id"]
    (agent,) = [s for s, e in view["sandboxes"].items() if e.get("session") is not None]
    release_id = view["runner"]["session"]["release_id"]
    keyed = {
        "tdx": [
            _window(1, STATEMENT_START, first_until),
            _window(2, RESIGNED, RESIGNED + dt.timedelta(days=30)),
        ]
    }
    members = e2.run_members(
        synthetic,
        keyed=keyed,
        edit=lambda out: _admit(out, agent, ADMITTED + dt.timedelta(seconds=25)),
    )
    assert f"release/{release_id}/statement.json" not in members
    assert {p for p in members if p.startswith("release/")} == {
        f"release/{release_id}/tdx/{n}/{name}"
        for n in (1, 2)
        for name in ("statement.json", "provenance.json", "provenance.sig")
    }
    report = _report(members, allow_incomplete=True, now=LATER)
    for sid, sequence in ((runner, 1), (agent, 2)):
        checks = _td_checks(report, sid)
        assert (checks["D10"].result, checks["D11"].result) == ("pass", "pass"), (
            sid,
            checks["D10"].detail,
            checks["D11"].detail,
        )
        assert checks["D11"].detail.startswith(f"release statement sequence {sequence} ")
        assert report.release_statements[f"td:{sid}"]["sequence"] == sequence
    assert report.verified


@pytest.mark.parametrize("tee_type", TEES)
def test_two_tees_sharing_a_release_id_each_take_their_own_tees_statement(
    synthetic, tee_type
) -> None:
    """A pin set may give its TDX and SEV-SNP releases one id: their statements are keyed by TEE.
    The TD takes its own TEE's statement and provenance, never the other TEE's, even when that
    one has the higher sequence and is in force."""
    other = "sev-snp" if tee_type == "tdx" else "tdx"
    until = STATEMENT_START + dt.timedelta(days=30)
    keyed = {
        tee_type: [_window(1, STATEMENT_START, until)],
        other: [_window(3, STATEMENT_START, until)],
    }
    members = e2.sandbox_members(tee_type, synthetic, keyed=keyed, twin=True)
    release_id = _release_id(tee_type)
    assert {p.rsplit("/", 1)[0] for p in members if p.startswith("release/")} == {
        f"release/{release_id}/{tee_type}/1",
        f"release/{release_id}/{other}/3",
    }
    report = _report(members)
    checks = _td_checks(report, _sid(tee_type))
    assert (checks["D10"].result, checks["D11"].result) == ("pass", "pass"), (
        checks["D10"].detail,
        checks["D11"].detail,
    )
    assert report.release_statements[f"td:{_sid(tee_type)}"]["sequence"] == 1
    assert report.verified


def _mislabelled(kind: str, tee_type: str, pin_set: bytes) -> dict:
    """A statement signed by the sandbox release key whose payload names another sequence, TEE
    or release than the path it is placed at (``release/<id>/<tee_type>/2/``), or one whose
    payload does not decode."""
    entry = next(r for r in json.loads(pin_set)["releases"] if r["tee_type"] == tee_type)
    window = _window(2, STATEMENT_START, STATEMENT_START + dt.timedelta(days=30))
    if kind == "undecodable":
        return {"payload": "not base64", "signature": e2.b64(b"x" * 64)}
    if kind == "sequence":
        window["sequence"] = 3
    elif kind == "tee":
        entry = {**entry, "tee_type": "sev-snp" if tee_type == "tdx" else "tdx"}
    else:
        entry = {**entry, "release_id": "another-release"}
    return e2.release_statement(pin_set=pin_set, release=entry, **window)


@pytest.mark.parametrize("kind", ["sequence", "tee", "release", "undecodable"])
@pytest.mark.parametrize("tee_type", TEES)
def test_a_statement_whose_payload_is_not_its_path_fails_d11(synthetic, tee_type, kind) -> None:
    """The path only locates a statement; the signed payload decides. A validly signed statement
    placed at ``release/<id>/<tee>/2/`` whose payload names another sequence, TEE or release (or
    a payload that does not decode) is never chosen by its path, and its presence fails D11, even
    beside the TD's own statement in force (whose provenance D10 still verifies), and even when
    ``unavailable`` names the release."""
    until = STATEMENT_START + dt.timedelta(days=30)
    members = e2.sandbox_members(
        tee_type, synthetic, keyed={tee_type: [_window(1, STATEMENT_START, until)]}
    )
    release_id = _release_id(tee_type)
    own = f"release/{release_id}/{tee_type}/1/"
    placed = f"release/{release_id}/{tee_type}/2/"
    members[placed + "statement.json"] = ss.canonical(
        _mislabelled(kind, tee_type, members["pins/pin-set.json"])
    )
    for name in ("provenance.json", "provenance.sig"):
        members[placed + name] = members[own + name]
    document = json.loads(members["bundle.json"])
    for unavailable in ([], [_not_in_force(release_id)]):
        members["bundle.json"] = ss.canonical({**document, "unavailable": unavailable})
        report = _report(e2.relist(members), allow_incomplete=True)
        checks = _td_checks(report, _sid(tee_type))
        assert checks["D10"].result == "pass", checks["D10"].detail
        d11 = checks["D11"]
        assert (d11.result, report.verified) == ("fail", False), d11.detail
        named = {
            "sequence": "'s sequence is not 2",
            "tee": f"'s tee_type is not {tee_type}",
            "release": f"'s release_id is not {release_id}",
            "undecodable": " does not decode to an object",
        }
        assert d11.detail == (
            f"{placed}statement.json is not the statement its path names: its payload{named[kind]}"
        ), d11.detail


def _not_in_force(release_id: str) -> dict:
    return {
        "what": "release",
        "name": release_id,
        "reason": "statement_not_in_force_at_admission",
    }


def test_a_td_with_no_statement_in_force_is_unverifiable_when_unavailable_names_it(
    synthetic,
) -> None:
    """A run of three TDs (GT-02): the runner admitted under statement 1, a sandbox admitted after
    it expired and before the re-signing, another under statement 2. chutes-api exports both
    statements, keyed, and lists the release in ``unavailable``
    (``statement_not_in_force_at_admission``). The runner and the later sandbox verify against
    their own statements; the sandbox in the gap has D10 and D11 unverifiable, naming the reason
    (accepted only with ``--allow-incomplete``). Without that listing its D10 and D11 fail."""
    view = json.loads((e2.GOLDENS_V3 / "GT-02.json").read_text())["view"]
    runner = view["runner"]["sandbox_id"]
    gap, later = [s for s, e in view["sandboxes"].items() if e.get("session") is not None]
    release_id = view["runner"]["session"]["release_id"]
    expired, resigned = ADMITTED + dt.timedelta(seconds=10), ADMITTED + dt.timedelta(seconds=40)
    keyed = {
        "tdx": [
            _window(1, STATEMENT_START, expired),
            _window(2, resigned, resigned + dt.timedelta(days=30)),
        ]
    }

    def admit(out: dict[str, bytes]) -> None:
        _admit(out, gap, ADMITTED + dt.timedelta(seconds=25))
        _admit(out, later, ADMITTED + dt.timedelta(seconds=55))

    for listed in (True, False):
        members = e2.run_members(
            synthetic,
            "GT-02",
            keyed=keyed,
            edit=admit,
            unavailable=[_not_in_force(release_id)] if listed else [],
        )
        report = _report(members, allow_incomplete=True, now=LATER)
        for sid, sequence in ((runner, 1), (later, 2)):
            checks = _td_checks(report, sid)
            assert (checks["D10"].result, checks["D11"].result) == ("pass", "pass"), sid
            assert report.release_statements[f"td:{sid}"]["sequence"] == sequence
        checks = _td_checks(report, gap)
        if listed:
            for check_id in ("D10", "D11"):
                assert checks[check_id].result == "unverifiable", checks[check_id].detail
                assert checks[check_id].detail.startswith(
                    f"sandbox-api did not export release {release_id}'s "
                )
                assert checks[check_id].detail.endswith(
                    " in force at the TD's admission (statement_not_in_force_at_admission)"
                )
            assert report.verified
        else:
            assert (checks["D10"].result, checks["D11"].result) == ("fail", "fail")
            assert checks["D11"].detail == (
                "the bundle carries no release statement in force at the TD's admission for "
                f"release {release_id}"
            )
            assert not report.verified


def test_keyed_statements_without_an_admission_time_leave_d11_unverifiable(synthetic) -> None:
    """With statements keyed by sequence, the TD's admission chooses among them: when its quote
    names no ``fetched_at``, D11 is unverifiable."""
    until = STATEMENT_START + dt.timedelta(days=30)

    def unstated(td: e2.Td) -> None:
        td.quote["fetched_at"] = None

    members = e2.sandbox_members(
        "tdx", synthetic, edit_td=unstated, keyed={"tdx": [_window(1, STATEMENT_START, until)]}
    )
    d11 = _d11(_report(members, at=ADMITTED, allow_incomplete=True))
    assert d11.result == "unverifiable", d11.detail
    assert "the TD's admission time is unknown" in d11.detail


@pytest.mark.parametrize("tee_type", TEES)
def test_the_plain_layout_is_read_as_before_whatever_is_keyed_beside_it(
    synthetic, tee_type
) -> None:
    """``release/<id>/statement.json`` present: D10 and D11 read ``release/<id>/``, and
    statements under ``release/<id>/<tee>/<sequence>/`` are not consulted (here a
    higher sequence in force whose signature does not verify)."""
    members = e2.sandbox_members(tee_type, synthetic)
    release_id = _release_id(tee_type)
    plain = f"release/{release_id}/"
    decoy = f"{plain}{tee_type}/5/"
    envelope = json.loads(members[plain + "statement.json"])
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["sequence"] = 5
    members[decoy + "statement.json"] = ss.canonical(
        {
            "payload": base64.b64encode(ss.canonical(payload)).decode(),
            "signature": envelope["signature"],
        }
    )
    for name in ("provenance.json", "provenance.sig"):
        members[decoy + name] = members[plain + name]
    report = _report(e2.relist(members))
    checks = _td_checks(report, _sid(tee_type))
    assert (checks["D10"].result, checks["D11"].result) == ("pass", "pass")
    assert checks["D11"].detail.startswith("release statement sequence 1 ")
    assert report.verified


# ------------------------------------------------------------------ the run kind


def test_a_whole_run_bundle_verifies_with_its_gaps_named(capsys, tmp_path, synthetic) -> None:
    """The v3 golden run GT-01 (runner and agent TDs, TDX) exported as bundle v2: the runner TD
    admitted on its own D1-D13, J1-J12 over the signed chains, R4 from the run spec v2. The
    goldens carry no serving certificate and their run spec binds no catalog statement, so D2 and
    R3 are unverifiable: accepted only with ``--allow-incomplete``, and named."""
    members = e2.run_members(synthetic)
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 0
    assert lines[0].startswith(
        "verified: run run-gt-01 (environment vms, custom keys; tdx; Isolated VM; "
        "client_nonce None): "
    )
    assert "; unverifiable, accepted by --allow-incomplete: R3, D2; " in lines[0]
    # Client 0.4.5: a run spec before v3 asks no attestation of its model calls (no J13 row), so
    # R7 is not applicable and the line says its model calls are not attested.
    assert lines[0].endswith(
        "runner chain complete to its signed close, no J1-J12 rule fails, evidence complete; "
        "model calls: not attested (a run spec before v3); 1 trials (signed by the runner: "
        "completed 1)"
    )
    code, lines, _ = _cli(capsys, tmp_path, members)
    assert code == 1 and "R3 unverifiable: the run spec names no catalog statement" in lines[0]
    report = _report(members, allow_incomplete=True)
    assert {c.id: c.result for s, c in report.checks if s == "run"} == {
        "R0": "pass",
        "R1": "pass",
        "R2": "pass",
        "R3": "unverifiable",
        "R4": "pass",
        "R6": "not_applicable",
        "R7": "not_applicable",
    }
    (r4,) = [c for s, c in report.checks if c.id == "R4"]
    assert r4.detail == "the run asked for any, ran on tdx, and every TD's session names tdx"


def test_a_run_whose_runner_quote_is_tampered_is_not_admitted(synthetic) -> None:
    view = json.loads((e2.GOLDENS_V3 / "GT-01.json").read_text())["view"]
    runner = view["runner"]["sandbox_id"]
    members = e2.relist(_tampered(e2.run_members(synthetic), runner))
    report = _report(members, allow_incomplete=True)
    failing = {(s, c.id) for s, c in report.checks if c.result == "fail"}
    assert (f"td:{runner}", "D3") in failing and ("run", "R2") in failing
    (r2,) = [c for s, c in report.checks if c.id == "R2"]
    assert "failing rules: J1" in r2.detail


def _tampered(members, sid):
    _quote(members, sid, _flip_report_data)
    return members


def test_the_client_nonce_of_a_run_bundle_is_r5(synthetic) -> None:
    report = _report(e2.run_members(synthetic), allow_incomplete=True, client_nonce="0" * 32)
    (r5,) = [c for s, c in report.checks if c.id == "R5"]
    assert r5.result == "fail" and not report.verified


@pytest.mark.parametrize("tee_type", TEES)
def test_a_client_nonce_with_a_sandbox_bundle_is_a_usage_error(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """``--client-nonce`` is R5, a run's check (the run's request and manifest carry the nonce);
    with a sandbox's export it is a usage error (exit 2) with a message, whatever the trust
    chosen."""
    members = e2.sandbox_members(tee_type, synthetic)
    for environment, keys in (("vms", True), (None, False)):
        code, lines, err = _cli(
            capsys,
            tmp_path,
            members,
            "--client-nonce",
            "0" * 32,
            environment=environment,
            keys=keys,
        )
        assert (code, lines) == (2, [])
        assert err.endswith(
            f"--client-nonce applies to a run's export (R5: the run's request and manifest carry "
            f"the nonce); this is sandbox {_sid(tee_type)}'s export, which has neither\n"
        )
    with pytest.raises(verify.UsageError):
        _report(members, client_nonce="0" * 32)


def test_a_runner_digest_with_a_sandbox_bundle_is_a_usage_error(
    capsys, tmp_path, synthetic
) -> None:
    """``--runner-digest`` is R8, a run's check (the run's runner build): a sandbox's export has
    no runner, so the option is a usage error (exit 2), never ignored."""
    members = e2.sandbox_members("tdx", synthetic)
    digest = "sha256:" + "ab" * 32
    code, lines, err = _cli(capsys, tmp_path, members, "--runner-digest", digest)
    assert (code, lines) == (2, [])
    assert err.endswith(
        "--runner-digest applies to a run's export (R8: the run's runner build); this is "
        f"sandbox {_sid('tdx')}'s export, which has no runner\n"
    )
    with pytest.raises(verify.UsageError):
        _report(members, runner_digests=frozenset({digest}))


def test_a_run_bundle_pinned_to_its_runner_digest_passes_r8(synthetic) -> None:
    members = e2.run_members(synthetic)
    view = json.loads((e2.GOLDENS_V3 / "GT-01.json").read_text())["view"]
    digest = view["runner"]["session"]["task_image"]["manifest_digest"]
    report = _report(members, allow_incomplete=True, runner_digests=frozenset({digest}))
    (r8,) = [c for s, c in report.checks if c.id == "R8"]
    assert (r8.result, report.verified) == ("pass", True)
    assert f"@{digest} (build record " in report.line() and ", pinned by you; " in report.line()
    report = _report(
        members, allow_incomplete=True, runner_digests=frozenset({"sha256:" + "0" * 64})
    )
    (r8,) = [c for s, c in report.checks if c.id == "R8"]
    assert (r8.result, report.verified) == ("fail", False)


def test_a_bundle_v1_holding_a_v3_session_is_refused(capsys, tmp_path) -> None:
    """Bundle v1 is what earlier stacks exported (v1 and v2 sessions only); a v3 session in
    one is not a v1 export, so the v1 allowances never apply to v3 evidence."""
    view = json.loads((e2.GOLDENS_V3 / "GT-01.json").read_text())["view"]
    path = tmp_path / "v1.tar"
    path.write_bytes(v1.export(view, pin_set=v1.V1_PIN_SET))
    keys = e2.keys().argv(tmp_path / "k")
    code = verify.main(
        [
            str(path),
            "--environment",
            "sandbox-dev",
            *keys,
            "--allow-incomplete",
            "--accept-bundle-v1",
        ]
    )
    out, _ = capsys.readouterr()
    assert code == 1
    assert "bundle v1 holds a v3 session" in out


# ------------------------------------------------------------- a bundle v1 is the caller's choice


@pytest.mark.parametrize("tee_type", TEES)
def test_a_sandbox_export_naming_bundle_v1_is_not_verified_without_the_callers_choice(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """The sandbox kind: a sandbox's export whose ``bundle.json`` names schema v1 (a bundle v1 is
    a run's, so its ``kind`` is not read). The schema alone selects nothing: without
    ``--accept-bundle-v1`` it is not verified, with or without ``--allow-incomplete``, and
    nothing after R0 is judged. With the option it is read as what a bundle v1 is, a run's
    export, which a sandbox's members are not."""
    members = e2.sandbox_members(tee_type, synthetic)
    document = json.loads(members["bundle.json"])
    assert (document["kind"], document["sandbox_id"]) == ("sandbox", _sid(tee_type))
    document["schema"] = "chutes.sandbox-evidence-bundle.v1"
    members["bundle.json"] = ss.canonical(document)
    dev = e2.keys().trust("sandbox-dev")
    for options in ({}, {"allow_incomplete": True}):
        report = _report(members, trust=dev, **options)
        assert not report.verified and report.reasons == [verify.BUNDLE_V1_NOT_ACCEPTED]
        assert [(s, c.id, c.result) for s, c in report.checks] == [("run", "R0", "pass")]
        assert report.sandbox is None and report.run is None and report.tds == {}
    code, lines, _ = _cli(
        capsys, tmp_path, members, "--allow-incomplete", environment="sandbox-dev"
    )
    assert code == 1 and lines == [
        "not verified: run ? (environment sandbox-dev, custom keys): "
        + verify.BUNDLE_V1_NOT_ACCEPTED
    ]
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--accept-bundle-v1")
    assert code == 1 and lines[0].startswith("not verified: ")
    assert "--accept-bundle-v1" not in lines[0]


@pytest.mark.parametrize("tee_type", TEES)
def test_accept_bundle_v1_changes_nothing_for_a_bundle_v2(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """The option reads a bundle v1 and nothing else: a bundle v2 of either kind has the same
    checks and the same line with it, and what a bundle v2 leaves unverifiable is no format gap."""
    members = e2.sandbox_members(tee_type, synthetic)
    plain, accepting = _report(members), _report(members, accept_bundle_v1=True)
    assert plain.verified and accepting.verified
    assert (plain.line(), plain.checks) == (accepting.line(), accepting.checks)
    assert plain.to_json()["trust"]["accept_bundle_v1"] is False
    assert accepting.to_json()["trust"]["accept_bundle_v1"] is True
    code, lines, _ = _cli(capsys, tmp_path, members, "--accept-bundle-v1")
    assert (code, lines) == (0, [plain.line()])
    run = e2.run_members(synthetic)
    plain = _report(run, allow_incomplete=True)
    accepting = _report(run, allow_incomplete=True, accept_bundle_v1=True)
    assert plain.verified and accepting.verified
    assert (plain.line(), plain.checks) == (accepting.line(), accepting.checks)
    strict = _report(run, accept_bundle_v1=True)
    assert not strict.verified and strict.problems() == _report(run).problems()
    assert "R3 unverifiable: the run spec names no catalog statement" in strict.line()


def test_the_json_report_of_a_sandbox_bundle(capsys, tmp_path, synthetic) -> None:
    code, lines, _ = _cli(capsys, tmp_path, e2.sandbox_members("sev-snp", synthetic), "--json")
    report = json.loads("\n".join(lines))
    assert code == 0 and report["result"] == "verified"
    assert (report["kind"], report["id"], report["tee_types"]) == (
        "sandbox",
        _sid("sev-snp"),
        ["sev-snp"],
    )
    assert report["trust"]["custom_keys"] is True and len(report["trust"]["receipt_key_ids"]) == 1
    # D11's statement as structured fields, not only in its detail.
    (key_id,) = report["trust"]["receipt_key_ids"]
    statement = report["release_statements"][f"td:{_sid('sev-snp')}"]
    assert statement == {
        "release_id": e2.sessions_v3()["sev-snp"]["session"]["release_id"],
        "sequence": 1,
        "key_id": key_id,
        "issued_at": "2026-10-01T00:00:00Z",
        "expires_at": "2026-10-31T00:00:00Z",
        "admitted_at": "2026-10-08T12:00:05Z",
        "expired_now": statement["expired_now"],
    }
    assert isinstance(statement["expired_now"], bool)
    assert report["transcripts"][_sid("sev-snp")]["state"] == "complete"
    assert {c["id"] for c in report["checks"]} == {"R0", "R1", *(f"D{n}" for n in range(1, 16))}
    assert (report["boundaries"], report["members"], report["leaderboard_eligible"]) == (
        ["isolated"],
        [],
        None,
    )
    assert report["tds"][_sid("sev-snp")]["boundary"] == "isolated"
    assert report["disclosure"]["resources"][_sid("sev-snp")]["pids_max"] == 4096


def test_without_the_verify_extra_a_tee_bundle_is_an_input_error(
    capsys, tmp_path, synthetic, monkeypatch
) -> None:
    members = e2.sandbox_members("sev-snp", synthetic)
    monkeypatch.setitem(sys.modules, "chutes_attest.offline", None)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, lines) == (2, [])
    assert "needs chutes-attest's offline entry (the verify extra)" in err


def test_a_tdx_bundle_without_dcap_qvl_is_an_input_error(
    capsys, tmp_path, synthetic, monkeypatch
) -> None:
    from chutes_attest import tdx_verify

    def unavailable():
        raise tdx_verify.VerifierUnavailable("dcap-qvl 0.5.3 is required")

    members = e2.sandbox_members("tdx", synthetic)
    monkeypatch.setattr(tdx_verify, "_library", unavailable)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, lines) == (2, []) and "a TDX quote needs dcap-qvl 0.5.3" in err


def test_the_at_flag_judges_every_td_at_that_instant(capsys, tmp_path, synthetic) -> None:
    members = e2.sandbox_members("tdx", synthetic)
    code, lines, _ = _cli(capsys, tmp_path, members, "--at", "2030-01-01T00:00:00Z")
    assert code == 1 and "D2: the serving leaf does not verify at 2030-01-01T00:00:00Z" in lines[0]


def test_a_sandbox_bundle_without_a_transcript_is_not_verified(synthetic) -> None:
    members = e2.sandbox_members("tdx", synthetic)
    sid = _sid("tdx")
    for path in [p for p in members if p.startswith(f"tds/{sid}/")]:
        del members[path]
    report = _report(e2.relist(members))
    assert not report.verified and "has no transcript" in report.line()


# ------------------------------------------------------------------ the archive's tar format


def _pax_archive(members: dict[str, bytes]) -> bytes:
    """``tarfile.PAX_FORMAT`` throughout: a pax header for every name over 100 bytes."""
    return e2.tar(members, tarfile.PAX_FORMAT)


def _a6_archive(members: dict[str, bytes]) -> bytes:
    """As chutes-api's writer (``bundle._header``): a ustar header for a path ustar
    holds (its prefix field split included), otherwise a pax extended header carrying the path
    and then the member's ustar header, the bytes ``tarfile`` writes for that one member in pax
    format; sorted members, mtime 0, two zero blocks at the end."""
    out = io.BytesIO()
    for path in sorted(members):
        data = members[path]
        info = tarfile.TarInfo(path)
        info.size, info.mtime = len(data), 0
        try:
            header = info.tobuf(format=tarfile.USTAR_FORMAT, encoding="utf-8", errors="strict")
        except ValueError:
            header = info.tobuf(format=tarfile.PAX_FORMAT, encoding="utf-8", errors="strict")
        out.write(header + data + b"\0" * (-len(data) % tarfile.BLOCKSIZE))
    out.write(b"\0" * 2 * tarfile.BLOCKSIZE)
    return out.getvalue()


@pytest.mark.parametrize("writer", [_pax_archive, _a6_archive], ids=["pax-format", "a6-mixed"])
@pytest.mark.parametrize("tee_type", TEES)
def test_a_pax_archive_with_a_105_byte_firmware_basename_verifies(
    capsys, tmp_path, synthetic, tee_type, writer
) -> None:
    """chutes-api's writer emits pax headers for names that do not fit ustar:
    ``firmware/<uefi_sha384>.binarypb`` has a 105-byte basename, over ustar's 100-byte name field,
    which ``tarfile.USTAR_FORMAT`` refuses. An archive written with ``tarfile.PAX_FORMAT``, or as
    chutes-api writes it (pax only where ustar cannot hold the path), carries a pax header for that
    member, and the reader takes it: the endorsement is restored from ``firmware/`` and D6
    passes."""
    members = e2.sandbox_members(tee_type, synthetic)
    long_names = [p for p in members if p.startswith("firmware/") and p.endswith(".binarypb")]
    assert long_names and all(len(p.split("/")[1]) == 105 for p in long_names)
    with pytest.raises(ValueError, match="name is too long"):
        e2.tar(members, tarfile.USTAR_FORMAT)
    data = writer(members)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        pax = [i.name for i in archive.getmembers() if i.pax_headers.get("path")]
    if writer is _a6_archive:
        assert pax == long_names
    else:  # tarfile's pax writer gives every name over 100 bytes one (a TDX .fd member's too)
        assert set(long_names) <= set(pax) and all(len(name) > 100 for name in pax)
    path = tmp_path / "pax.tar"
    path.write_bytes(data)
    code = verify.main([str(path), "--environment", "vms", *e2.keys().argv(tmp_path / "k")])
    out, _ = capsys.readouterr()
    assert code == 0 and out.startswith(f"verified: sandbox {_sid(tee_type)} ")
    report = verify.verify_bundle(data, trust=e2.keys().trust("vms"))
    assert {c.id: c.result for _s, c in report.checks}["D6"] == "pass"


def test_a_variant_tds_d11_takes_its_own_releases_statement(synthetic) -> None:
    """The pin set lists the TEE's OpenShell variant release beside its standard one, and the TD is
    of the variant release. It verifies under the variant release's own statement (which names
    ``sandbox_variant``); the standard release's statement and provenance placed at the variant
    release's directory fail D11: that statement activates the TEE's other release, not the TD's."""
    members = e2.sandbox_members("tdx", synthetic, variant="openshell")
    pin_set = members["pins/pin-set.json"]
    document = json.loads(pin_set)
    assert [r.get("sandbox_variant") for r in document["releases"]] == [None, "openshell"]
    release_id = _release_id("tdx")
    statement = json.loads(members[f"release/{release_id}/statement.json"])
    assert json.loads(base64.b64decode(statement["payload"]))["sandbox_variant"] == "openshell"
    report = _report(members)
    checks = _td_checks(report, _sid("tdx"))
    assert (checks["D10"].result, checks["D11"].result) == ("pass", "pass"), (
        checks["D10"].detail,
        checks["D11"].detail,
    )
    assert report.verified
    standard = document["releases"][0]
    for name in ("statement.json", "provenance.json", "provenance.sig"):
        members[f"release/{release_id}/{name}"] = members[
            f"release/{standard['release_id']}/{name}"
        ]
    checks = _td_checks(_report(e2.relist(members)), _sid("tdx"))
    assert checks["D11"].result == "fail"
    assert checks["D11"].detail == (
        f"the release statement activates the tdx release {standard['release_id']}, not this TD's "
        f"release {release_id}"
    )
