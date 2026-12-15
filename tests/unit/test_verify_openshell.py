"""Client 0.5.0's offline checks OS1-OS9 of an OpenShell variant TD: a direct variant sandbox's
bundle v4 (``tests/fakes/evidence_v5.py``) verifies with D1-D15 and OS1-OS9, then each check's
tamper negatives: a release digest not in the pin table, a base policy that does not hash or compile
to the session's, a revision outside the fence or with a wrong diff, a decision allowing a host
outside the fence or labelled against its endpoint, a credential value in the export (the owner's
scan), a missing read-back projection, a capture file or line that does not back a decision; the
bundle gating (a v5 session only in bundle v4); and for a hosted agent sandbox OS8's binding of the
relay to the trial's runner and its parity with the runner's ``relay_call`` records (equal
multisets; a runner call the agent's log lacks only within a reported gap).

As in ``test_verify_shared.py`` the hardware roots are synthetic and pinned, and no socket is
opened."""

from __future__ import annotations

import base64
import copy
import json
import os
import socket
import urllib.parse
from typing import Any

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import egress_plan, openshell_pins, verify
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import verify_openshell as vo
from tests.fakes import evidence_v2 as e2
from tests.fakes import evidence_v3 as e3
from tests.fakes import evidence_v5 as e5
from tests.fakes import relay_root as rr
from tests.fakes import tee

OS = tuple(f"OS{n}" for n in range(1, 10))


def _deny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    return pinned


def _report(members, **options) -> verify.VerifyReport:
    return verify.verify_bundle(e2.tar(members), trust=e2.keys().trust("vms"), **options)


def _checks(report: verify.VerifyReport, sid: str) -> dict[str, Any]:
    return {c.id: c for s, c in report.checks if s == f"td:{sid}"}


def _built(**options) -> e5.Variant:
    built = e5.variant()
    e5.direct_chain(built, **options)
    return built


def _members(synthetic, built: e5.Variant | None = None, **options) -> dict[str, bytes]:
    return e5.variant_members(synthetic, built or _built(), **options)


def _resign(built: e5.Variant) -> None:
    built.signature = e3.sign_session(built.session, built.vm)


def test_a_direct_variant_sandbox_verifies_with_d1_to_d15_and_os1_to_os9(
    synthetic, capsys, tmp_path
) -> None:
    built = _built()
    members = _members(synthetic, built)
    report = _report(members)
    checks = _checks(report, built.sandbox_id)
    assert report.verified, report.line()
    assert [checks[c].result for c in OS] == ["pass"] * 7 + ["not_applicable"] * 2
    assert "OpenShell 0.1.9" in checks["OS1"].detail
    assert '1 audit endpoint(s) labelled "Audit, not enforced"' in checks["OS2"].detail
    assert "1 revision(s), 1 loaded" in checks["OS3"].detail
    assert '2 enforced allow(s), 1 "Audit, not enforced", 2 denial(s)' in checks["OS4"].detail
    assert "structural" in checks["OS5"].detail
    assert "gaps: supervisor restarted x1" in checks["OS7"].detail
    # The CLI view: decisions by binary, host, method and path, audit marked.
    path = tmp_path / "bundle.tar"
    path.write_bytes(e2.tar(members))
    keys = e2.keys().argv(tmp_path / "keys")
    code = verify.main([str(path), "--environment", "vms", *keys, "--openshell"])
    out = capsys.readouterr().out
    assert code == 0
    assert "registry.npmjs.org, PUT, /-/user/x, Audit, not enforced: 1" in out
    assert f"OpenShell v0.1.9, NVIDIA’s agent sandbox, on sandbox {built.sandbox_id}" in out
    assert "CNCF" not in out
    assert "trust claims:" in out and "code identity, not behaviour" in out


def test_a_v5_session_comes_only_in_bundle_v4(synthetic) -> None:
    """Bundle-version gating: no stack exports a v5 session in a bundle v1-v3."""
    members = _members(synthetic)
    for schema in ("v3", "v2"):
        document = json.loads(members["bundle.json"])
        document["schema"] = f"chutes.sandbox-evidence-bundle.{schema}"
        changed = dict(members)
        changed["bundle.json"] = ss.canonical(document)
        report = _report(changed)
        assert not report.verified
        assert f"bundle {schema} holds a v5 session" in report.line()


def test_os1_a_binary_not_in_the_pin_table_fails(synthetic) -> None:
    built = _built()
    built.session["openshell"]["binaries"]["gateway"] = "ab" * 32
    _resign(built)
    e5.direct_chain(built)
    report = _report(_members(synthetic, built))
    os1 = _checks(report, built.sandbox_id)["OS1"]
    assert os1.result == "fail" and "gateway" in os1.detail
    assert not report.verified


def test_os1_a_version_the_table_does_not_name_fails(synthetic, monkeypatch) -> None:
    built = _built()
    members = _members(synthetic, built)
    table = copy.deepcopy(openshell_pins.packaged())
    del table["releases"]["0.1.9"]
    monkeypatch.setattr(openshell_pins, "packaged", lambda: table)
    report = _report(members)
    os1 = _checks(report, built.sandbox_id)["OS1"]
    assert os1.result == "fail" and "not in the client's pin table" in os1.detail


@pytest.mark.parametrize("version", ["0.1.10", "0.1.9"])
def test_os1_passes_for_the_current_pin_and_the_one_before(synthetic, version) -> None:
    """The table pins 0.1.10 (the variant image's) and keeps 0.1.9: a session of either
    verifies, its release and binaries the row's."""
    built = e5.variant(openshell_version=version)
    e5.direct_chain(built)
    report = _report(_members(synthetic, built))
    os1 = _checks(report, built.sandbox_id)["OS1"]
    assert os1.result == "pass" and f"OpenShell {version}:" in os1.detail
    assert os1.detail.endswith("(the pin table's names)")  # a pin set of v11's form
    assert report.openshell[built.sandbox_id].v12_pin_set is False
    assert report.verified, report.line()


def _v12_pin_set(monkeypatch, platform_names: list[str] | None = None) -> None:
    """Every export the fakes write from here carries a pin set of v12's form (client 0.7.0): the
    variant TD's release is the TDX OpenShell variant release, naming ``platform_names`` (the
    fakes' default when None), beside a standard TDX release of its own id, image and
    measurement, each with its provenance and statement, the identity text v12's."""
    from chutes_sandboxes.trust import roots

    original = e3.release_members

    def release_members(out, sessions, *, environment, **kwargs):
        original(out, sessions, environment=environment, **kwargs)
        document = json.loads(out["pins/pin-set.json"])
        (variant,) = document["releases"]
        variant["sandbox_variant"] = "openshell"
        if platform_names is not None:
            variant["platform_names"] = platform_names
        pin = {**copy.deepcopy(variant["pins"][0]), "measurement_name": "cpu-gcp-tdx-std-4vcpu"}
        image = e2.sha256(b"image tdx standard")
        payload = e2.provenance_bytes(
            "tdx", [e2.provenance_row(pin, rtmr0=e2.tdx_firmware()[2])], image
        )
        standard = {
            "tee_type": "tdx",
            "release_id": "tdx-standard-release",
            "image_sha256": image,
            "provenance_sha256": e2.sha256(payload),
            "pins": [pin],
        }
        entries = [standard, variant]
        pin_set = e2.pin_set_bytes(entries, roots.RELEASE_CHANNELS[environment], v12=True)
        out["pins/pin-set.json"] = pin_set
        prefix = f"release/{standard['release_id']}/"
        out[prefix + "provenance.json"] = payload
        out[prefix + "provenance.sig"] = e2.cosign(payload, e2.keys().provenance)
        for entry in entries:
            out[f"release/{entry['release_id']}/statement.json"] = e2.canonical(
                e2.release_statement(pin_set=pin_set, release=entry, environment=environment)
            )
        return pin_set

    monkeypatch.setattr(e3, "release_members", release_members)


def test_os1_under_a_v12_pin_set_reads_the_variant_releases_platform_names(
    synthetic, monkeypatch
) -> None:
    """Client 0.7.0: under a v12 pin set the denied telemetry names are held to the signed
    ``platform_names`` of the TD's variant release (D8-D11 bind that release), not the table's."""
    from chutes_sandboxes.trust import releases

    _v12_pin_set(monkeypatch)
    built = _built()
    members = _members(synthetic, built)
    pin_set = releases.parse_pin_set(members["pins/pin-set.json"])
    release, _pin = pin_set.entry(built.session["measurement_name"])
    assert pin_set.v12 and release["sandbox_variant"] == "openshell"
    report = _report(members)
    assert report.verified, report.line()
    os1 = _checks(report, built.sandbox_id)["OS1"]
    assert os1.result == "pass"
    assert os1.detail.endswith(
        "telemetry.data.nvidia.com denied under every rule (the platform names of the pin set's "
        "variant release)"
    )
    evidence = report.openshell[built.sandbox_id]
    assert evidence.platform_names == ["telemetry.data.nvidia.com"] and evidence.v12_pin_set


def test_os1_under_a_v12_pin_set_fails_denied_names_its_release_does_not_name(
    synthetic, monkeypatch
) -> None:
    """The same export with the variant release naming another host (the table's row unchanged):
    OS1 fails, so the signed names decide, not the client's table."""
    _v12_pin_set(monkeypatch, platform_names=["telemetry.other.example"])
    built = _built()
    report = _report(_members(synthetic, built))
    checks = _checks(report, built.sandbox_id)
    assert checks["OS1"].result == "fail"
    assert checks["OS1"].detail == (
        "the denied telemetry names are not the platform names the pin set's variant release names"
    )
    assert checks["D8"].result == "pass" and checks["D11"].result == "pass"
    assert not report.verified


def test_os1_platform_names_are_the_exact_set_of_the_variants_denied_names(
    synthetic, monkeypatch
) -> None:
    """The rule (one rule for render_pin_set, the API and the client): ``platform_names`` is exactly
    the variant's added names, which are the names its sessions deny. A release naming more names
    than the session denies fails OS1, as one naming fewer or others does; only the same list
    passes."""
    row = openshell_pins.row("0.1.9")
    shell = {
        "version": "0.1.9",
        "release": {"tarballs": row["tarballs"], "checksum_files": row["checksum_files"]},
        "binaries": dict(row["binaries"]),
        "telemetry": {
            "enabled": False,
            "checked": True,
            "denied_names": ["telemetry.data.nvidia.com"],
        },
    }
    assert openshell_pins.release_problem(shell) is None
    exact = ["telemetry.data.nvidia.com"]
    assert openshell_pins.release_problem(shell, platform_names=exact) is None
    for names in (
        ["inference.example", "telemetry.data.nvidia.com"],  # a superset
        ["other.example"],
        ["telemetry.data.nvidia.com", "telemetry.data.nvidia.com"],
    ):
        assert openshell_pins.release_problem(shell, platform_names=names) == (
            "the denied telemetry names are not the platform names the pin set's variant release "
            "names"
        ), names
    # End to end: a v12 export whose variant release names a superset fails OS1.
    _v12_pin_set(monkeypatch, platform_names=["inference.example", "telemetry.data.nvidia.com"])
    built = _built()
    report = _report(_members(synthetic, built))
    os1 = _checks(report, built.sandbox_id)["OS1"]
    assert os1.result == "fail" and "platform names" in os1.detail
    assert not report.verified


def test_os1_under_a_v12_pin_set_never_falls_back_to_the_table(synthetic, monkeypatch) -> None:
    """Under a v12 pin set a variant TD whose release names no ``platform_names`` (its
    measurement names another release, which D8 reports) leaves OS1 unverifiable; the table's
    names are read only under pin sets v11 and earlier."""
    import dataclasses

    _v12_pin_set(monkeypatch)
    built = _built()
    report = _report(_members(synthetic, built))
    evidence = report.openshell[built.sandbox_id]
    unnamed = dataclasses.replace(evidence, platform_names=None)
    os1 = vo.os1(unnamed)
    assert os1.result == "unverifiable"
    assert "the pin set is of v12's form" in os1.detail and "no platform_names" in os1.detail
    # The same evidence under a v11 pin set reads the table and passes.
    older = vo.os1(dataclasses.replace(evidence, platform_names=None, v12_pin_set=False))
    assert older.result == "pass" and older.detail.endswith("(the pin table's names)")


def test_an_export_of_a_verify_only_1_23_0_os1_member_still_verifies(synthetic) -> None:
    """Client 0.7.1: the pin table lists the 1.23.0-os1 member for verification only (its live
    seals are refused). Offline verification reads the signed pin set, never that flag: an export
    of a direct variant sandbox that is a 1.23.0-os1 member (OpenShell 0.1.10) verifies, D1 to
    D15 and OS1 to OS9."""
    name = "cpu-gcp-tdx-1.23.0-os1-4vcpu"
    (member,) = [
        member
        for member in openshell_pins.packaged()["releases"]["0.1.10"]["member_releases"]
        if member["measurement_name"] == name
    ]
    assert member["sealing"] is False
    built = e5.variant(openshell_version="0.1.10")
    built.session["measurement_name"] = name
    ss.validate_session_v5(built.session)
    _resign(built)
    e5.direct_chain(built)
    report = verify.verify_bundle(e2.tar(_members(synthetic, built)), trust=_test_keys_trust())
    checks = _checks(report, built.sandbox_id)
    assert report.verified, report.line()
    assert [checks[c].result for c in OS] == ["pass"] * 7 + ["not_applicable"] * 2
    assert "OpenShell 0.1.10" in checks["OS1"].detail


def _test_keys_trust():
    """``e2.keys().trust("vms")`` built without reading the packaged keys that its key
    files replace (all three kinds come from the test keys), so it reads no packaged key file."""
    from chutes_sandboxes.trust import roots

    keys = e2.keys()
    return roots.TrustInputs(
        environment="vms", audience=roots.ENVIRONMENTS.get("vms")
    ).with_key_files(
        provenance=[keys.pem(keys.provenance.public_key())],
        catalog=[keys.pem(keys.catalog.public_key())],
        release=[keys.pem(keys.release.public_key())],
    )


def test_os2_a_missing_or_changed_base_policy_fails(synthetic) -> None:
    built = _built()
    members = _members(synthetic, built)
    base = built.session["openshell"]["base_policy_sha256"]
    del members[f"tds/{built.sandbox_id}/openshell/{base}"]
    report = _report(e3.relist(members))
    os2 = _checks(report, built.sandbox_id)["OS2"]
    assert os2.result == "fail" and "no base policy" in os2.detail
    # A blob whose name is not its digest fails every OpenShell check.
    members = _members(synthetic, built)
    members[f"tds/{built.sandbox_id}/openshell/{base}"] = b"version: 1\n"
    report = _report(e3.relist(members))
    checks = _checks(report, built.sandbox_id)
    assert {checks[c].result for c in OS[:7]} == {"fail"}
    assert "not named by its sha256" in checks["OS2"].detail


def test_os2_a_session_whose_fence_is_not_the_policys_fails(synthetic) -> None:
    """A wider plan than the policy derives (sandbox-api widening the fence) is refused."""
    built = _built()
    plan = built.session["egress"]["plan"]
    plan["agent"]["allow"].append({"host": "example.com", "ports": [443]})
    plan["agent"]["allow"].sort(key=lambda rule: rule["host"])
    built.session["egress"]["plan_sha256"] = egress_plan.plan_sha256(plan)
    built.session["egress"]["policy_sha256"] = ss.egress_policy_sha256(built.session)
    built.session["openshell"]["fence"]["plan_sha256"] = built.session["egress"]["plan_sha256"]
    _resign(built)
    e5.direct_chain(built)
    report = _report(_members(synthetic, built))
    os2 = _checks(report, built.sandbox_id)["OS2"]
    assert os2.result == "fail" and "not the session's plan" in os2.detail


def _edit_record(built: e5.Variant, op: str, stage: str, edit) -> None:
    """Change one record's data, then the summary's counts, and relink and re-sign the chain (a
    TD that signed it)."""
    chain = e5.Chain(built)
    chain.records = [copy.deepcopy(entry["record"]) for entry in built.entries]
    for record in chain.records:
        if record["op"] == op and record["stage"] == stage:
            edit(record["data"])
            break
    chain.resummarize()
    built.entries = chain.entries()


def test_os3_a_revision_whose_diff_is_not_its_own_fails(synthetic) -> None:
    built = _built()
    _edit_record(built, "openshell_policy", "accept", lambda d: d.update(removed=[]))
    report = _report(_members(synthetic, built))
    os3 = _checks(report, built.sandbox_id)["OS3"]
    assert os3.result == "fail" and "removed are not the revision's" in os3.detail


def test_os3_a_revision_outside_the_fence_fails(synthetic) -> None:
    built = _built()
    outside = e5.OUTSIDE.encode()
    built.add_blob(outside)

    def outside_policy(data: dict) -> None:
        data["policy_sha256"] = e5.sha(outside)

    _edit_record(built, "openshell_policy", "accept", outside_policy)
    report = _report(_members(synthetic, built))
    os3 = _checks(report, built.sandbox_id)["OS3"]
    assert os3.result == "fail" and "outside the fence" in os3.detail


def test_os4_an_allow_outside_the_fence_or_a_wrong_label_fails(synthetic) -> None:
    built = _built()

    def outside(data: dict) -> None:
        data["host"] = "example.com"

    _edit_record(built, "openshell_decision", "outcome", outside)
    report = _report(_members(synthetic, built))
    os4 = _checks(report, built.sandbox_id)["OS4"]
    assert os4.result == "fail" and "outside the fence" in os4.detail
    built = _built()
    chain = e5.Chain(built)
    chain.records = [copy.deepcopy(entry["record"]) for entry in built.entries]
    audit = next(
        r
        for r in chain.records
        if r["op"] == "openshell_decision" and r["data"]["decision"] == "audit"
    )
    audit["data"]["enforcement"] = "enforce"  # an audit endpoint labelled enforced
    chain.resummarize()
    built.entries = chain.entries()
    report = _report(_members(synthetic, built))
    os4 = _checks(report, built.sandbox_id)["OS4"]
    assert os4.result == "fail" and "its endpoint under revision 0 is 'audit'" in os4.detail


@pytest.mark.parametrize("encode", ["raw", "base64", "base64url", "percent"])
def test_os5_the_owners_scan_finds_a_value_in_the_export(synthetic, encode) -> None:
    value = e5.DUMMY_VALUE + "/+?"
    form = {
        "raw": value.encode(),
        "base64": base64.b64encode(value.encode()),
        "base64url": base64.urlsafe_b64encode(value.encode()).rstrip(b"="),
        "percent": urllib.parse.quote(value, safe="").encode(),
    }[encode]
    built = _built()
    built.add_blob(b"captured: " + form + b"\n")
    members = _members(synthetic, built)
    owner = {"echo": {"ECHO_TOKEN": value}}
    report = _report(members, openshell_values=owner)
    os5 = _checks(report, built.sandbox_id)["OS5"]
    assert os5.result == "fail" and "echo.ECHO_TOKEN" in os5.detail
    assert value not in os5.detail and value not in report.line()
    clean = _report(_members(synthetic, _built()), openshell_values=owner)
    assert clean.verified
    assert "finds none" in _checks(clean, clean.id)["OS5"].detail


def test_os6_a_missing_read_back_projection_is_unverifiable(synthetic) -> None:
    built = _built()
    members = _members(synthetic, built)
    digest = built.session["posture"]["supervisor"]["readback_sha256"]
    del members[f"tds/{built.sandbox_id}/openshell/{digest}"]
    report = _report(e3.relist(members))
    os6 = _checks(report, built.sandbox_id)["OS6"]
    assert os6.result == "unverifiable" and "supervisor read-back" in os6.detail
    assert not report.verified
    assert _report(e3.relist(members), allow_incomplete=True).verified


def test_os7_a_decision_its_line_does_not_back_fails(synthetic) -> None:
    built = _built()
    _edit_record(built, "openshell_decision", "outcome", lambda d: d.update(reason="changed"))
    report = _report(_members(synthetic, built))
    os7 = _checks(report, built.sandbox_id)["OS7"]
    assert os7.result == "fail" and "reason is not its line's" in os7.detail
    built = _built()
    _edit_record(
        built, "openshell_decision", "outcome", lambda d: d.update(source_line_sha256="cd" * 32)
    )
    report = _report(_members(synthetic, built))
    assert "backed by no line" in _checks(report, built.sandbox_id)["OS7"].detail


def test_os7_a_capture_file_that_is_not_the_summarys_fails(synthetic) -> None:
    built = _built()
    members = _members(synthetic, built)
    summary = next(
        e["record"] for e in built.entries if e["record"]["op"] == "openshell_decision_summary"
    )
    gateway = summary["data"]["ocsf_files"][0]["sha256"]
    del members[f"tds/{built.sandbox_id}/openshell/{gateway}"]
    report = _report(e3.relist(members))
    os7 = _checks(report, built.sandbox_id)["OS7"]
    assert os7.result == "fail" and "gateway-ocsf.jsonl" in os7.detail


def test_the_openshell_checks_are_unverifiable_when_the_chain_does_not_verify(synthetic) -> None:
    built = _built()
    members = _members(synthetic, built)
    path = f"tds/{built.sandbox_id}/records.jsonl"
    lines = members[path].splitlines()
    members[path] = b"\n".join(lines[:4] + lines[5:]) + b"\n"
    report = _report(e3.relist(members))
    checks = _checks(report, built.sandbox_id)
    assert checks["D12"].result == "fail"
    assert checks["OS1"].result == "unverifiable" and "D12" in checks["OS1"].detail


def test_the_openshell_checks_are_unverifiable_when_the_session_does_not_verify(synthetic) -> None:
    """OS1-OS9 read only what D1 verified; a session its boot key did not sign
    leaves each unverifiable, naming D1, though the chain itself verifies."""
    built = _built()
    members = _members(synthetic, built)
    members[f"tds/{built.sandbox_id}/session.sig"] = e3.sign_session(
        built.session, e3.boot("someone else")
    ).encode("ascii")
    report = _report(e3.relist(members))
    checks = _checks(report, built.sandbox_id)
    assert checks["D1"].result == "fail" and not report.verified
    for check_id in OS:
        assert checks[check_id].result == "unverifiable", check_id
        assert "the session did not verify (D1)" in checks[check_id].detail


def test_view_lines_name_the_trust_claims_and_mark_audit(synthetic) -> None:
    built = _built()
    report = _report(_members(synthetic, built))
    lines = vo.view_lines(report.openshell[built.sandbox_id])
    assert any("Audit, not enforced" in line for line in lines)
    assert any("ancestor" in line for line in lines)
    assert any("does not scrub responses" in line for line in lines)
    # Client 0.7.0: no internal reference, and OpenShell named as NVIDIA's.
    assert any(line.endswith("part of the variant TD's trusted base.") for line in lines)
    assert not any("(U-1)" in line or "CNCF" in line for line in lines)
    assert lines[0].startswith("OpenShell v0.1.9, NVIDIA’s agent sandbox, on sandbox ")
    assert any(
        "OpenShell, NVIDIA’s agent sandbox, ran inside the attested variant TD" in line
        for line in lines
    )


def _hosted_evidence(synthetic, built, **options) -> vo.VariantEvidence:
    chained = {name: options.pop(name) for name in ("relay_paths", "gap") if name in options}
    entries, _ = e5.direct_chain(built, revise=False, **chained)
    chain = ss.check_bundle_v5(built.session, built.signature, entries)
    assert chain["state"] == "complete", chain
    members = {f"tds/{built.sandbox_id}/openshell/{d}": b for d, b in built.blobs.items()}
    return vo.VariantEvidence(
        sandbox_id=built.sandbox_id,
        session=built.session,
        records=[e["record"] for e in entries],
        chain=chain,
        members={**members, **options.pop("extra", {})},
        **options,
    )


def _relay_call(seq: int, trial_id: str | None, path: str = "/v1/messages") -> dict:
    """A runner chain's ``relay_call`` accept as the verified runner chain holds it."""
    return {
        "observer": "runner",
        "op": "relay_call",
        "stage": "accept",
        "seq": seq,
        "data": {
            "call_id": f"c{seq:04d}",
            "trial_id": trial_id,
            "method": "POST",
            "path": path,
            "protocol": ss.RELAY_PROTOCOLS[path],
            "stream": True,
            "requested_model": None,
            "relay_request_sha256": "ab" * 32,
            "relay_request_bytes": 10,
            "ignored": [],
            "dropped_tools": [],
        },
    }


def _runner() -> tuple[rr.RelayRoot, Any, dict[str, Any]]:
    """A trial's runner: its relay root (shared module revision 3.1), its boot VM and the runner
    session's parts OS8 reads (the root it names, its boot SPKI, its issued_at and lifetime)."""
    root = rr.RelayRoot()
    runner_vm = e3.boot("fixture runner")
    return root, runner_vm, root.session(issuer_spki_sha256=runner_vm.spki_sha256)


def _blob(built, data: bytes) -> dict[str, bytes]:
    return {f"tds/{built.sandbox_id}/openshell/{e5.sha(data)}": data}


def _bound_hosted(synthetic, **options) -> vo.VariantEvidence:
    root, _, runner = _runner()
    built = e5.hosted_variant(relay_root_spki=root.spki)
    bundle = _blob(built, root.pem.encode())
    return _hosted_evidence(synthetic, built, runner_session=runner, extra=bundle, **options)


def test_os8_binds_the_relay_to_the_trials_runner(synthetic) -> None:
    root, runner_vm, runner = _runner()
    other = e5.hosted_variant(relay_root_spki="ef" * 32)
    evidence = _hosted_evidence(
        synthetic,
        other,
        runner_session=runner,
        extra=_blob(other, root.pem.encode()),
        runner_records=[],
    )
    assert "not bound to the relay root of the trial's runner" in vo.os8(evidence).detail
    no_bundle = _hosted_evidence(
        synthetic,
        e5.hosted_variant(relay_root_spki=root.spki),
        runner_session=runner,
        runner_records=[],
    )
    assert "no relay CA bundle" in vo.os8(no_bundle).detail
    alone = _hosted_evidence(synthetic, e5.hosted_variant(relay_root_spki=root.spki))
    assert vo.os8(alone).result == "unverifiable"
    unchained = _bound_hosted(synthetic)
    os8 = vo.os8(unchained)
    assert os8.result == "unverifiable" and "no verified runner chain" in os8.detail
    # The session's relay is checked against its plan v2's relay rule too.
    evidence = _bound_hosted(synthetic, runner_records=[])
    evidence.session = copy.deepcopy(evidence.session)
    evidence.session["egress"]["plan"]["agent"]["relay"]["port"] = 19443
    assert "not its plan v2's relay rule" in vo.os8(evidence).detail


@pytest.mark.parametrize(
    "case",
    [
        "relay names the boot SPKI",
        "runner names no relay root",
        "bundle is the boot certificate",
        "bundle is another root",
        "bundle holds the root and another certificate",
    ],
)
def test_os8_refuses_a_relay_bound_by_anything_but_the_runners_relay_root(synthetic, case) -> None:
    """Shared module revision 3.1 (OS8(a)): the agent's relay names the runner session's
    ``keys.relay_root_spki_sha256``, and the export carries a relay CA bundle that is that root as
    ``check_relay_root`` holds it. Shared module revision 3's binding (the boot SPKI and the boot
    certificate as the bundle), a runner session naming no root, another root (its own SPKI named as
    the relay's would still not be the session's) and a bundle of two certificates each fail OS8."""
    root, runner_vm, runner = _runner()
    spki, bundle = root.spki, root.pem.encode()
    if case == "relay names the boot SPKI":
        spki, bundle = runner_vm.spki_sha256, runner_vm.pem.encode()
    elif case == "runner names no relay root":
        runner = {"keys": {"issuer_spki_sha256": runner_vm.spki_sha256}}
    elif case == "bundle is the boot certificate":
        bundle = runner_vm.pem.encode()
    elif case == "bundle is another root":
        bundle = rr.RelayRoot().pem.encode()
    else:
        bundle = root.pem.encode() + runner_vm.pem.encode()
    built = e5.hosted_variant(relay_root_spki=spki)
    evidence = _hosted_evidence(
        synthetic, built, runner_session=runner, extra=_blob(built, bundle), runner_records=[]
    )
    check = vo.os8(evidence)
    assert check.result == "fail", check
    expected = (
        "not bound to the relay root"
        if case in ("relay names the boot SPKI", "runner names no relay root")
        else "no relay CA bundle that is the runner's relay root"
    )
    assert expected in check.detail
    good = e5.hosted_variant(relay_root_spki=root.spki)
    passing = _hosted_evidence(
        synthetic,
        good,
        runner_session=root.session(issuer_spki_sha256=runner_vm.spki_sha256),
        extra=_blob(good, root.pem.encode()),
        runner_records=[],
    )
    assert vo.os8(passing).result == "pass"


def test_os8_parity_with_the_runners_relay_call_records(synthetic) -> None:
    paths = ("/v1/messages", "/v1/messages", "/v1/responses")
    calls = [_relay_call(i, "trial-1", path) for i, path in enumerate(paths)]
    other_trial = [_relay_call(9, "trial-2"), _relay_call(10, None)]
    equal = _bound_hosted(synthetic, relay_paths=paths, runner_records=calls + other_trial)
    os8 = vo.os8(equal)
    assert os8.result == "pass" and "3 relay model call(s)" in os8.detail
    # A relay call of the agent TD the runner did not record fails, gap or not.
    short = _bound_hosted(synthetic, relay_paths=paths, runner_records=calls[:2])
    os8 = vo.os8(short)
    assert os8.result == "fail" and "POST /v1/responses" in os8.detail
    # Another path for one of them fails too (the multisets differ).
    swapped = [_relay_call(0, "trial-1", "/v1/chat/completions"), *calls[1:]]
    assert vo.os8(_bound_hosted(synthetic, relay_paths=paths, runner_records=swapped)).result == (
        "fail"
    )
    # A runner call the agent TD's best-effort log lacks: excused within a reported gap only.
    extra = calls + [_relay_call(5, "trial-1")]
    gapped = vo.os8(_bound_hosted(synthetic, relay_paths=paths, runner_records=extra))
    assert gapped.result == "pass" and "chain reports OpenShell log gaps" in gapped.detail
    # The excuse is unbounded (a gap's count bounds no lines), and says so.
    assert "does not bound how many lines it lost" in gapped.detail
    many = calls + [_relay_call(20 + i, "trial-1") for i in range(5)]
    assert vo.os8(_bound_hosted(synthetic, relay_paths=paths, runner_records=many)).result == (
        "pass"
    )
    tight = vo.os8(_bound_hosted(synthetic, relay_paths=paths, runner_records=extra, gap=False))
    assert tight.result == "fail" and "reports no OpenShell log gap" in tight.detail


def test_os4_a_hosted_agents_relay_allows_are_inside_its_plan_v2(synthetic) -> None:
    evidence = _bound_hosted(synthetic, relay_paths=("/v1/messages",), runner_records=[])
    relay = [d for d in vo._decisions(evidence) if d["relay"]]
    assert relay and relay[0]["enforcement"] == "enforce"
    plan = evidence.session["egress"]["plan"]
    assert vo.op.fence_admits(plan, relay[0]["host"], relay[0]["port"])
    assert not vo.op.fence_admits(plan, relay[0]["host"], relay[0]["port"] + 1)


def test_os9_an_agent_that_never_reached_grading_has_no_handoff(synthetic) -> None:
    evidence = _hosted_evidence(synthetic, e5.hosted_variant())
    os9 = vo.os9(evidence)
    assert os9.result == "pass" and "never reached grading" in os9.detail


def test_os8_reads_the_runner_chain_its_own_d12_verifies(monkeypatch) -> None:
    """``verify._runner_records``: the runner TD the bundle names (``terminal.runner_sandbox_id``),
    its chain walked as D12 walks it (``evidence.chain_of``), the records of its verified prefix;
    none for an invalid chain or a bundle naming no runner TD; walked once per export."""
    from chutes_sandboxes import evidence as ev

    runner_sid = "2b3f9622-0cda-4289-a983-9985f3ae141e"
    entries = [{"record": {"seq": i, "op": "x"}, "signature": "s"} for i in range(3)]
    runner = ev.TdEvidence(runner_sid, {}, "s", None, None, None, None, None, None, entries)
    walks: list = []
    walked = {"state": "complete"}

    def chain_of(td):
        walks.append(td.sandbox_id)
        return {"state": walked["state"], "records": 2}

    monkeypatch.setattr(ev, "td_ids", lambda export: [runner_sid, "other"])
    monkeypatch.setattr(ev, "td_evidence", lambda export, sid: runner)
    monkeypatch.setattr(ev, "chain_of", chain_of)

    def bundle(document: dict) -> verify.Bundle:
        return verify.Bundle(
            export=None,  # type: ignore[arg-type]
            document=document,
            trust=None,  # type: ignore[arg-type]
            at=None,
            now=None,  # type: ignore[arg-type]
        )

    named = {"terminal": {"runner_sandbox_id": runner_sid}}
    for state, expected in (
        ("complete", [{"seq": 0, "op": "x"}, {"seq": 1, "op": "x"}]),
        ("incomplete", [{"seq": 0, "op": "x"}, {"seq": 1, "op": "x"}]),
        ("invalid", None),
    ):
        walked["state"] = state
        held = bundle(named)
        assert verify._runner_records(held) == expected
        assert verify._runner_records(held) == expected  # cached: one walk per export
    assert walks == [runner_sid] * 3
    assert verify._runner_records(bundle({"terminal": {}})) is None
    assert verify._runner_records(bundle({"terminal": {"runner_sandbox_id": "absent"}})) is None
