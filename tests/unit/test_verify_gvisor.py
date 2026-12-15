"""Client 0.5.0's verifier over the gVisor runtime and member v2 (shared module revision 3): a
sandbox in a Shared VM whose member is a gVisor member v2 (its session v5 with
``sandbox_variant: "standard"``, a record v5 chain with the begin probe, a bundle v4) and one whose
member is a runc member v2 (a v4 session, member record v2), for each TEE, laid out as
``tests/fakes/evidence_v3.py`` writes them, then tampered. D10 binds the runtime to the pin and the
signed provenance; D13 checks the gVisor posture and the begin probe; D14 walks member record v2;
D15 names the runtime of the TD and of every co-tenant; the verdict line and ``--json`` name it; a
gVisor TD takes no OpenShell check. Every tamper below is signed by the key that signs the real
document, so each refusal is the rule's, not a broken signature's.

As in ``test_verify_shared.py``, the hardware roots are synthetic and pinned in place of
chutes-attest's (``tests/fakes/tee.py``); with ``CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1`` a missing
extra fails these tests, without it they are skipped."""

from __future__ import annotations

import copy
import json
import os
import socket
from collections.abc import Callable
from typing import Any

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import verify
from chutes_sandboxes.client import ESCAPE_SENTENCE, GVISOR_VIEW_SENTENCES
from tests.fakes import evidence_v2 as e2
from tests.fakes import evidence_v3 as e3
from tests.fakes import tee

TEES = ("tdx", "sev-snp")
RELEASE = e3.GVISOR_RELEASE
LABEL = (
    "Shared VM (trust domain `fixture-graders`): 4 other sandboxes ran in its VM before or "
    "during its life"
)
GVISOR_LABEL = f"{LABEL}, all under gVisor runsc {RELEASE}"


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
    return e3.sandbox_ids(tee_type)["T"]


def _shared(tee_type, synthetic, **options) -> dict[str, bytes]:
    return e3.shared_members(tee_type, synthetic, options=e3.Shared(**options))


def _report(members, **options) -> verify.VerifyReport:
    return verify.verify_bundle(e2.tar(members), trust=e2.keys().trust("vms"), **options)


def _cli(capsys, tmp_path, members, *argv):
    path = tmp_path / "bundle.tar"
    path.write_bytes(e2.tar(members))
    keys = e2.keys().argv(tmp_path / "keys")
    code = verify.main([str(path), "--environment", "vms", *keys, *argv])
    out, err = capsys.readouterr()
    return code, out.splitlines(), err


def _td(report: verify.VerifyReport, sid: str) -> dict[str, Any]:
    return {c.id: c for s, c in report.checks if s == f"td:{sid}"}


def _bundle_schema(members: dict[str, bytes]) -> str:
    return json.loads(members["bundle.json"])["schema"]


# ------------------------------------------------------------------ a gVisor member v2


@pytest.mark.parametrize("tee_type", TEES)
def test_a_gvisor_td_verifies_and_the_line_names_its_runtime_and_every_cotenants(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """D1-D15 pass for a sandbox of a gVisor member v2 (D9 and D15's same-account claim
    service-asserted, as for any shared TD), and the line names the Shared VM, its four co-tenants
    and "all under gVisor runsc <release>", then the escape sentence, unchanged."""
    members = _shared(tee_type, synthetic, runtime="gvisor")
    assert _bundle_schema(members) == e3.BUNDLE_SCHEMA_V4
    sid = _sid(tee_type)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err) == (0, "")
    assert lines == [
        f"verified: sandbox {sid} (environment vms, custom keys; {tee_type}; "
        f"{GVISOR_LABEL}): 17 checks pass (2 service-asserted). " + ESCAPE_SENTENCE.format(others=4)
    ]
    checks = _td(_report(members), sid)
    assert {k: c.result for k, c in checks.items()} == {
        **{f"D{n}": "pass" for n in range(1, 16)},
        "D9": "service_asserted",
        "D15": "service_asserted",
    }
    assert not any(check_id.startswith("OS") for check_id in checks)  # no OpenShell check
    runtime = json.loads(members[f"tds/{sid}/session.json"])["oci_runtime"]
    assert (
        f"the member session's runtime gVisor (runsc {RELEASE}, runtime file "
        f"{runtime['config_sha256'][:12]}) is that provenance's signed sandbox_oci_runtimes entry, "
        "and the pin offers it; this sandbox's runtime block (release, runtime file, binaries and "
        "both seccomp digests) is that entry's (checked once for its VM at "
    ) in checks["D10"].detail
    assert checks["D13"].detail.endswith(
        "with KSM off and image layers shared read-only between its sandboxes (idmapped_shared), "
        f"the mode its release declares for its shape; container runtime gVisor (runsc {RELEASE}, "
        "systrap, host network, overlay none): the measured profile is enforced by gVisor "
        "(--oci-seccomp), device paths are masked by empty read-only tmpfs mounts, and the begin "
        "probe read seccomp mode 2 and a refused unshare (per the gVisor profile's measurement, "
        "not checked here, that profile gives runc's verdict on 19 of its 20 probes, clone3 ENOSYS "
        "by design)"
    )
    assert checks["D14"].detail.endswith(
        "with 1 other slots live then; member record v2: its member_open and every slot_open and "
        f"slot_prepare name the runtime its member session signs, gVisor (runsc {RELEASE})"
    )
    assert (
        f"; this sandbox and every one of them ran under gVisor (runsc {RELEASE}), as the member "
        "session and each slot_open record sign; "
    ) in checks["D15"].detail


@pytest.mark.parametrize("tee_type", TEES)
def test_json_and_details_name_the_runtime_of_the_td_and_of_each_cotenant(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """``--json`` gives the TD's ``container_runtime`` and ``container_runtime_release`` and
    each co-tenant's ``container_runtime``; ``--details`` states the runtime and the sandbox
    page's two gVisor sentences above the escape sentence."""
    members = _shared(tee_type, synthetic, runtime="gvisor")
    sid = _sid(tee_type)
    info = _report(members).to_json()["tds"][sid]
    assert (info["container_runtime"], info["container_runtime_release"]) == ("gvisor", RELEASE)
    assert [c["container_runtime"] for c in info["cotenants"]] == ["gvisor"] * 4
    code, lines, _ = _cli(capsys, tmp_path, members, "--details")
    assert code == 0
    expected = [
        f"TD {sid}: container runtime gVisor (runsc {RELEASE})",
        *(f"TD {sid}: {s.format(release=RELEASE)}" for s in GVISOR_VIEW_SENTENCES),
        f"TD {sid}: {ESCAPE_SENTENCE.format(others=4)}",
    ]
    stripped = [line.strip() for line in lines]
    start = stripped.index(expected[0])
    assert stripped[start : start + 4] == expected


@pytest.mark.parametrize("tee_type", TEES)
def test_a_gvisor_session_in_a_bundle_v3_is_refused(synthetic, tee_type) -> None:
    """A gVisor sandbox's session is v5, which comes only in a bundle v4."""
    members = _shared(tee_type, synthetic, runtime="gvisor")
    document = json.loads(members.pop("bundle.json"))
    document["schema"] = e3.BUNDLE_SCHEMA_V3
    members = e3.finish(members, document)
    report = _report(members)
    assert not report.verified and "bundle v3 holds a v5 session" in report.line()


@pytest.mark.parametrize("tee_type", TEES)
def test_a_runc_member_v2s_export_comes_in_a_bundle_v4_and_a_bundle_v3_is_refused(
    synthetic, tee_type
) -> None:
    """A member v2 comes only in a bundle v4, whatever its runtime: a runc member v2's export
    relabelled bundle v3 is refused before any check, for its slot's session (a v4 session with
    member v2's control reserve)."""
    members = _shared(tee_type, synthetic, runtime="runc")
    assert _bundle_schema(members) == e3.BUNDLE_SCHEMA_V4
    assert _report(members).verified
    document = json.loads(members.pop("bundle.json"))
    document["schema"] = e3.BUNDLE_SCHEMA_V3
    report = _report(e3.finish(members, document))
    sid = _sid(tee_type)
    assert not report.verified
    assert f"bundle v3 holds a slot of a member v2 (TD {sid}): no stack exports that" in (
        report.line()
    )
    assert not any(scope == f"td:{sid}" for scope, _ in report.checks)


@pytest.mark.parametrize("tee_type", TEES)
def test_a_bundle_v3_carrying_a_member_session_v2_is_refused(synthetic, tee_type) -> None:
    """The member's own session counts too: a member v1's bundle v3 whose member session states
    v2 (the TD's v4 session unchanged, so its slot reads as a member v1's) is refused before any
    check, so no member v2 is ever judged under a bundle v3's rules."""
    members = _shared(tee_type, synthetic)
    assert _bundle_schema(members) == e3.BUNDLE_SCHEMA_V3
    mid = json.loads(members["bundle.json"])["members"][0]
    session = json.loads(members[f"members/{mid}/session.json"])
    session["schema"] = ss.MEMBER_SESSION_SCHEMA_V2
    members[f"members/{mid}/session.json"] = e2.canonical(session)
    report = _report(e3.finish(members, json.loads(members.pop("bundle.json"))))
    assert not report.verified
    assert f"bundle v3 holds a member session v2 (member {mid}): no stack exports that" in (
        report.line()
    )


# ------------------------------------------------------------------ a runc member v2


@pytest.mark.parametrize("tee_type", TEES)
def test_a_runc_member_v2s_td_verifies_with_the_member_v1_line(
    capsys, tmp_path, synthetic, tee_type
) -> None:
    """A runc sandbox (a v4 session with member v2's control reserve) on a runc member v2 verifies:
    its line is a member v1's word for word (no runtime words), and D14 and D15 name runc from
    member record v2."""
    members = _shared(tee_type, synthetic, runtime="runc")
    sid = _sid(tee_type)
    code, lines, err = _cli(capsys, tmp_path, members)
    assert (code, err) == (0, "")
    plain = _cli(capsys, tmp_path, _shared(tee_type, synthetic))[1]
    assert (
        lines
        == plain
        == [
            f"verified: sandbox {sid} (environment vms, custom keys; {tee_type}; {LABEL}): "
            "17 checks pass (2 service-asserted). " + ESCAPE_SENTENCE.format(others=4)
        ]
    )
    report = _report(members)
    checks = _td(report, sid)
    member = json.loads(members[f"members/{e3.member_id(tee_type)}/session.json"])
    assert (
        member["schema"] == ss.MEMBER_SESSION_SCHEMA_V2 and member["oci_runtime"]["name"] == "runc"
    )
    assert "the member session names runc, the image's own runtime" in checks["D10"].detail
    assert checks["D14"].detail.endswith(
        "slot_prepare name the runtime its member session signs, runc"
    )
    assert "this sandbox and every one of them ran under runc, as the member session" in (
        checks["D15"].detail
    )
    info = report.to_json()["tds"][sid]
    assert (info["container_runtime"], info["container_runtime_release"]) == ("runc", None)
    assert [c["container_runtime"] for c in info["cotenants"]] == ["runc"] * 4


@pytest.mark.parametrize("tee_type", TEES)
def test_a_member_v1s_td_keeps_0_4_8s_words_and_runs_runc(synthetic, tee_type) -> None:
    """A member v1's TD (every export before member v2): no runtime words in D10, D14 or D15, and
    ``--json`` names runc for the TD and each co-tenant (a member v1 runs runc only)."""
    report = _report(_shared(tee_type, synthetic))
    checks = _td(report, _sid(tee_type))
    assert report.verified
    for check_id in ("D10", "D13", "D14", "D15"):
        assert "runtime" not in checks[check_id].detail, check_id
    info = report.to_json()["tds"][_sid(tee_type)]
    assert info["container_runtime"] == "runc" and info["container_runtime_release"] is None
    assert {c["container_runtime"] for c in info["cotenants"]} == {"runc"}


# ------------------------------------------------------------------ tamper negatives

OTHER_FILE = e3.runtime_file(release="release-20261123.0")


def _slot_runtime(sandbox: str, value: Any):
    def edit(kind: str, data: dict[str, Any]) -> dict[str, Any]:
        if kind == "slot_open" and data["sandbox_id"] == sandbox:
            return {**data, "oci_runtime": value}
        return data

    return edit


def _member_open_runtime(kind: str, data: dict[str, Any]) -> dict[str, Any]:
    if kind == "member_open":
        return {
            **data,
            "oci_runtime": {**data["oci_runtime"], "config_sha256": e3.sha("another file")},
        }
    return data


def _posture_v1(session: dict[str, Any]) -> None:
    session["posture"]["version"] = ss.POSTURE_VERSION


def _binaries(session: dict[str, Any]) -> None:
    session["oci_runtime"]["binaries_sha256"] = e3.sha("other binaries")


def _member_file(member: dict[str, Any]) -> None:
    member["oci_runtime"] = ss.gvisor_member_block(OTHER_FILE)


def _member_runc(member: dict[str, Any]) -> None:
    member["oci_runtime"] = ss.runc_member_block()


def _member_gvisor(member: dict[str, Any]) -> None:
    member["oci_runtime"] = ss.gvisor_member_block(e3.RUNTIME_FILE)


def _pin_without(pin: dict[str, Any]) -> None:
    pin.pop("oci_runtimes", None)


def _pin_with_gvisor(pin: dict[str, Any]) -> None:
    if "lower_layers" in pin:
        pin["oci_runtimes"] = ["gvisor", "runc"]


def _probe(**changes: Any) -> dict[str, Any]:
    probe = copy.deepcopy(e3.PASSING_PROBE)
    for key, value in changes.items():
        part, name = key.split("__", 1)
        probe[part][name] = value
    return probe


# name: (the options for a TEE, the check that fails). Every tampered document is signed by its
# real key.
def _cotenant(value: str):
    return lambda t: {"ledger_data": _slot_runtime(e3.sandbox_ids(t)["E"], value)}


GVISOR_TAMPERS: dict[str, tuple[Callable[[str], dict[str, Any]], str]] = {
    # A co-tenant's signed slot_open names runc in a gVisor member's ledger (member record v2).
    "cotenant-slot-open-runtime": (_cotenant("runc"), "D14"),
    # The TD's own slot_open names runc.
    "own-slot-open-runtime": (
        lambda t: {"ledger_data": _slot_runtime(e3.sandbox_ids(t)["T"], "runc")},
        "D14",
    ),
    # member_open names another runtime file than the member session.
    "member-open-runtime": (lambda t: {"ledger_data": _member_open_runtime}, "D14"),
    # The member session names another runtime file than the release provenance signs.
    "member-session-runtime-file": (lambda t: {"member": _member_file}, "D10"),
    # The release provenance signs another runtime file than the member and the TD name.
    "provenance-runtime-file": (lambda t: {"provenance_runtime_file": OTHER_FILE}, "D10"),
    # The shared pin does not offer gVisor (no oci_runtimes: runc only).
    "pin-without-gvisor": (lambda t: {"edit_pin": _pin_without}, "D10"),
    # The posture version swapped back to runc's.
    "posture-version": (lambda t: {"session_raw": _posture_v1}, "D1"),
    # The TD's runtime block names other binaries than the signed entry.
    "session-binaries": (lambda t: {"session_raw": _binaries}, "D10"),
    # A probe value changed in a completed begin: the walk refuses it.
    "probe-netns": (lambda t: {"runtime_probe": _probe(sentry__netns="other")}, "D12"),
    "probe-unshare": (lambda t: {"runtime_probe": _probe(inside__unshare="allowed")}, "D12"),
    "probe-seccomp": (lambda t: {"runtime_probe": _probe(inside__seccomp=0)}, "D12"),
    # A completed begin without a probe.
    "probe-null": (lambda t: {"runtime_probe": None}, "D12"),
    # A gVisor sandbox on a runc member.
    "gvisor-td-on-runc-member": (lambda t: {"member": _member_runc}, "D14"),
}
RUNC_TAMPERS: dict[str, tuple[Callable[[str], dict[str, Any]], str]] = {
    # A runc sandbox on a gVisor member (whose release signs no gVisor runtime).
    "runc-td-on-gvisor-member": (lambda t: {"member": _member_gvisor}, "D14"),
    # A pin naming gVisor that its release provenance does not sign.
    "pin-gvisor-unsigned": (lambda t: {"edit_pin": _pin_with_gvisor}, "D10"),
    # A co-tenant's slot_open names gvisor in a runc member's ledger.
    "cotenant-slot-open-gvisor": (_cotenant("gvisor"), "D14"),
}


@pytest.mark.parametrize("tamper", sorted(GVISOR_TAMPERS))
@pytest.mark.parametrize("tee_type", TEES)
def test_each_gvisor_tamper_is_not_verified(synthetic, tee_type, tamper) -> None:
    options, check = GVISOR_TAMPERS[tamper]
    members = _shared(tee_type, synthetic, runtime="gvisor", **options(tee_type))
    report = _report(members, allow_incomplete=True)
    failing = {c.id for s, c in report.checks if c.result == "fail"}
    assert not report.verified and check in failing, (tamper, failing, report.line())
    assert report.line().startswith(f"not verified: sandbox {_sid(tee_type)} ")


@pytest.mark.parametrize("tamper", sorted(RUNC_TAMPERS))
@pytest.mark.parametrize("tee_type", TEES)
def test_each_runc_member_v2_tamper_is_not_verified(synthetic, tee_type, tamper) -> None:
    options, check = RUNC_TAMPERS[tamper]
    members = _shared(tee_type, synthetic, runtime="runc", **options(tee_type))
    report = _report(members, allow_incomplete=True)
    failing = {c.id for s, c in report.checks if c.result == "fail"}
    assert not report.verified and check in failing, (tamper, failing, report.line())


@pytest.mark.parametrize("tee_type", TEES)
def test_the_own_slot_open_tamper_names_the_runtime_rule(synthetic, tee_type) -> None:
    """D14's refusal of a ledger whose slot_open names another runtime is member record v2's
    rule (the record's runtime is not the member session's), the record signed by the ledger
    key."""
    members = _shared(
        tee_type,
        synthetic,
        runtime="gvisor",
        ledger_data=_slot_runtime(e3.sandbox_ids(tee_type)["T"], "runc"),
    )
    checks = _td(_report(members, allow_incomplete=True), _sid(tee_type))
    assert checks["D14"].result == "fail"
    assert "oci_runtime is the member session's" in checks["D14"].detail


@pytest.mark.parametrize("tee_type", TEES)
def test_a_session_whose_runtime_is_not_the_signed_entrys_fails_d10_as_its_own(
    synthetic, tee_type
) -> None:
    """The TD's runtime block is bound to its member's signed entry for this TD (evaluated on
    the sandbox, not as the VM's check); the member's own D10 passes."""
    members = _shared(tee_type, synthetic, runtime="gvisor", session_raw=_binaries)
    checks = _td(_report(members, allow_incomplete=True), _sid(tee_type))
    assert checks["D10"].result == "fail"
    assert checks["D10"].evaluated_on == "sandbox"
    assert (
        checks["D10"].detail.startswith("this sandbox's container runtime is not its release's: ")
        and "binaries_sha256" in checks["D10"].detail
    )


# ------------------------------------------------------------------ the layers behind the walk


@pytest.mark.parametrize("tee_type", TEES)
def test_a_pin_naming_gvisor_its_provenance_does_not_sign_fails_d10_and_d11(
    synthetic, tee_type
) -> None:
    """The release provenance check (``provenance.check_release``, which D11's statement check
    runs too) refuses a shared pin whose ``oci_runtimes`` names a runtime the provenance does not
    sign, as well as D10's own binding."""
    members = _shared(tee_type, synthetic, runtime="runc", edit_pin=_pin_with_gvisor)
    checks = _td(_report(members, allow_incomplete=True), _sid(tee_type))
    for check_id in ("D10", "D11"):
        assert checks[check_id].result == "fail", check_id
        assert "names a runtime its release's signed provenance does not carry" in (
            checks[check_id].detail
        )


def _gvisor_ctx(synthetic, tee_type: str, probe: Any) -> verify.TdContext:
    from chutes_sandboxes import evidence as ev

    members = _shared(tee_type, synthetic, runtime="gvisor")
    td = ev.td_evidence(ev.read_export(e2.tar(members)), _sid(tee_type))
    ctx = verify.TdContext(
        td=td, quote=None, tee=tee_type, at=verify.dt.datetime.now(verify.dt.UTC)
    )
    ctx.chain = {"state": "complete", "oci_runtime": {"runtime_probe": probe}}
    return ctx


@pytest.mark.parametrize("tee_type", TEES)
def test_d13_reads_the_probe_and_the_posture_itself(synthetic, tee_type) -> None:
    """D13's gVisor part does not lean on the walk alone: a recorded probe that does not pass
    (a failed begin's, which the walk admits) fails, no probe is unverifiable, and a session whose
    posture is not gVisor's fails (D1 refuses such a session first)."""
    base = verify.passed("D13", "the open record's self-check")
    passing = verify._d13_gvisor(_gvisor_ctx(synthetic, tee_type, e3.PASSING_PROBE), base)
    assert passing.result == "pass"
    assert "per the gVisor profile's measurement, not checked here" in passing.detail
    failing = verify._d13_gvisor(
        _gvisor_ctx(synthetic, tee_type, _probe(sentry__cgroup="outside")), base
    )
    assert failing.result == "fail" and "begin probe did not pass" in failing.detail
    none = verify._d13_gvisor(_gvisor_ctx(synthetic, tee_type, None), base)
    assert none.result == "unverifiable" and "records no gVisor begin probe" in none.detail
    ctx = _gvisor_ctx(synthetic, tee_type, e3.PASSING_PROBE)
    ctx.td.session["posture"]["version"] = ss.POSTURE_VERSION
    swapped = verify._d13_gvisor(ctx, base)
    assert swapped.result == "fail" and "posture is not gVisor's" in swapped.detail


@pytest.mark.parametrize("tee_type", TEES)
def test_d15_refuses_a_cotenant_set_of_two_runtimes(synthetic, tee_type, monkeypatch) -> None:
    """D15 holds the member session's runtime, this TD's and every co-tenant's signed one to one
    value itself (member record v2 and ``cotenants_of`` already refuse a mixed ledger)."""
    real = ss.cotenants_of

    def mixed(*args, **kwargs):
        found = real(*args, **kwargs)
        found["cotenants"][0] = {**found["cotenants"][0], "oci_runtime": "runc"}
        return found

    monkeypatch.setattr(verify.ss, "cotenants_of", mixed)
    checks = _td(_report(_shared(tee_type, synthetic, runtime="gvisor")), _sid(tee_type))
    assert checks["D15"].result == "fail"
    assert "do not name one container runtime" in checks["D15"].detail
