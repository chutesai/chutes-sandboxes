"""Client 0.6.0: D6's firmware floor (``trust.gce.Floor``; sandbox-api's firmware floor, the vms
site's model).

sandbox-api now admits a Google-endorsed GCE firmware build at or above its policy's changelist
and SVN floors without an index edit, and its export's ``firmware/index.json`` is then the merged
index (``chutes.gce-firmware-merged-index.v1``: the policy, the mounted index and the
automatically admitted one). D6 holds every admitting build to the client's own code floor
(changelist 919307640, signed no earlier than 2026-05-21) and a build the export calls
automatically admitted to the export's floors as well; a build of the mounted index is judged as
before. Real vectors: Google's endorsements of builds 759990ee (March, below the code floor),
53c558fe (May), a315a017 (June) and 3cf4e1fe (the SEV-SNP build GCE rolled to on 2026-11-07/08),
and the merged index chutes-api writes over them (``tests/fixtures/verify/README.md``,
``gce-floor``). The whole-bundle cases use the synthetic roots (``tests/fakes/tee.py``). The
OpenShell variant's live-seal rows stay literal: a member on a build they do not list is refused.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import openshell_pins, verify
from chutes_sandboxes.trust import FAIL, PASS, gce, snp, tdx
from tests.fakes import evidence_v2 as e2
from tests.fakes import tee
from tests.unit.test_openshell_pins import SEALABLE

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "verify"
AT = dt.datetime(2026, 12, 1, 12, tzinfo=dt.UTC)
SITE_POLICY_SHA256 = "ad58240db9f57f95ebc3e7de40dde34c3e7243c7185e1cb9d4543431582b3dd7"
ROLLED_4 = "2279d213af547f03377a189d6e0c949eef1c2d1796eb276f2f75d3cbd97979a97d3884e01d9596b1c9303528c0de9f3b"
ROLLED_32 = "adfbe5d1ad36f2c6976e22b7aea2e401ece62f491db82810a012c23c47383c1d9a071a90416f8e90e1150b7fef7b7365"
ROLLED_UEFI = "3cf4e1feb18c4e7eca34e7e7c2fc15579cdb1c79cc3923214b6cbc3dc3c362b86d465386f33204794ed01aba3b34b3b3"
ROLLED_BLOB = (FIXTURES / "gce-floor" / f"{ROLLED_4}.binarypb").read_bytes()
ROLLED_SHA256 = "32861e0af774d1787859f9739f012f93fdc5834892bb939bcba00826efdbcb04"
MERGED = (FIXTURES / "gce-floor" / "merged-index.json").read_bytes()
MARCH = "2d24cf9624ee36449e50c6c84042540b05898f6559f02741b7b354e0cc2ed18d108352ade7dfc4cecce4fa974e51c773"
MAY = "c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5"
JUNE = "0e017d2fba7c4964575fdd8c770061abf07f0753148d030f94e969a2d1fa5a5747ba0ced9174f2d44b5f6663fa2de00f"
SNP4 = {"firmware_policy": {"vcpus": 4, "min_svn": 2}}


def _blob(name: str) -> bytes:
    return (FIXTURES / "gce" / f"{name}.binarypb").read_bytes()


def _verified(blob: bytes):
    (item,), errors = gce.verified([blob], at=AT)
    assert errors == []
    return item


def _canonical(document) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _edited(edit) -> bytes:
    """The real merged index with ``edit`` applied, each part's sha256 recomputed."""
    document = json.loads(MERGED)
    edit(document)
    for part in ("curated", "auto"):
        if isinstance(document.get(part), dict):
            document[part]["sha256"] = hashlib.sha256(
                _canonical(document[part]["index"])
            ).hexdigest()
    return _canonical(document)


def _snp_d6(measurement: str, raw_index: bytes | None, *, vcpus: int = 4, blobs=None):
    return snp.firmware(
        SimpleNamespace(measurement=measurement.upper()),
        {"firmware_policy": {"vcpus": vcpus, "min_svn": 2}},
        blobs if blobs is not None else [ROLLED_BLOB],
        tee.gce_pcr0(2, "sev-snp"),
        at=AT,
        root_der=None,
        firmware_floor=gce.export_floor(raw_index),
    )


# ------------------------------------------------------------------ the export's floor


def test_the_merged_index_chutes_api_writes_states_its_floor() -> None:
    floor = gce.export_floor(MERGED)
    assert floor.problem is None and floor.policy_sha256 == SITE_POLICY_SHA256
    assert floor.mounted == {_verified(_blob(MAY)).uefi_sha384, _verified(_blob(JUNE)).uefi_sha384}
    assert floor.auto == ((ROLLED_UEFI, ROLLED_SHA256),)
    assert floor.minimum("sev-snp") == (972529506, 2)
    assert floor.minimum("tdx") == (957008435, 2)
    assert floor.automatic(ROLLED_UEFI) and not floor.automatic(_verified(_blob(MAY)).uefi_sha384)
    # No index, or an index that is not merged: the client's code floor alone.
    for raw in (None, b"not json", _canonical({"schema": gce.INDEX_SCHEMA, "builds": []})):
        assert gce.export_floor(raw) == gce.CODE_FLOOR


def test_a_build_sandbox_api_admitted_automatically_passes_at_or_above_the_floor() -> None:
    """The rolled build offline: the TD's launch measurement is listed only by the rolled build's
    endorsement, which the export's merged index names as automatically admitted. Changelist
    1001116247 and SVN 2 clear the export's SEV-SNP floor (972529506, 2) and the code floor."""
    for value, vcpus in ((ROLLED_4, 4), (ROLLED_32, 32)):
        check = _snp_d6(value, MERGED, vcpus=vcpus)
        assert check.result == PASS, check.detail
        assert check.detail.endswith(
            "; admitted automatically by sandbox-api's firmware floor: changelist 1001116247 >= "
            "972529506, SVN 2 >= 2"
        )
    # The same evidence with no merged index: Google's endorsement and the code floor decide.
    plain = _snp_d6(ROLLED_4, None)
    assert plain.result == PASS and "automatically" not in plain.detail


@pytest.mark.parametrize(
    ("edit", "needle"),
    [
        (
            lambda d: d["policy"]["document"]["sev_snp"].update(min_cl_spec=1001116248),
            "below the export's firmware floor (changelist 1001116248, SVN 2)",
        ),
        (
            lambda d: d["policy"]["document"]["sev_snp"].update(min_svn=3),
            "below the export's firmware floor (changelist 972529506, SVN 3)",
        ),
        (
            lambda d: d["policy"]["document"].update(denied_builds=[ROLLED_UEFI]),
            "the export's firmware policy denies build 3cf4e1feb18c",
        ),
        (
            lambda d: d["auto"]["index"]["builds"][0].update(endorsement_sha256="0" * 64),
            "the export's firmware index names another endorsement of build 3cf4e1feb18c",
        ),
    ],
    ids=["changelist", "svn", "denied", "other-endorsement"],
)
def test_an_automatically_admitted_build_is_refused_otherwise(edit, needle) -> None:
    check = _snp_d6(ROLLED_4, _edited(edit))
    assert check.result == FAIL and needle in check.detail, check.detail


def test_a_merged_index_that_cannot_be_read_refuses_every_build() -> None:
    document = json.loads(MERGED)
    document["curated"]["sha256"] = "0" * 64
    broken = _canonical(document)
    check = _snp_d6(ROLLED_4, broken)
    assert check.result == FAIL
    assert "the export's merged firmware index cannot be read: its curated sha256" in check.detail
    for edit in (
        lambda d: d.pop("policy"),
        lambda d: d["policy"]["document"].update(tdx={"min_cl_spec": "957008435", "min_svn": 2}),
        lambda d: d["auto"]["index"]["builds"][0].pop("endorsement_sha256"),
    ):
        floor = gce.export_floor(_edited(edit))
        assert floor.problem is not None and floor.mounted == frozenset()


def _june_d6(raw_index: bytes | None):
    """The GCP SEV-SNP report fixture's MEASUREMENT, which Google's June build a315a017
    (changelist 934695515) lists under 2 vCPUs, judged with the given export index."""
    parsed = snp.parse((FIXTURES / "snp" / "gcp-report-20261003.bin").read_bytes())
    blobs = [_blob(name) for name in (MARCH, MAY, JUNE)]
    pin = {"firmware_policy": {"vcpus": 2, "min_svn": 2}}
    floor = gce.CODE_FLOOR if raw_index is None else gce.export_floor(raw_index)
    pcr0 = tee.gce_pcr0(2, "sev-snp")
    return snp.firmware(parsed, pin, blobs, pcr0, at=AT, root_der=None, firmware_floor=floor)


def test_a_mounted_build_is_judged_as_before() -> None:
    """Google's June build is below the export's SEV-SNP floor, but the merged index lists it as
    mounted: D6 is exactly what it is without a floor. Moved into the mounted index, the rolled
    build is not held to the export's floor either."""
    before = _june_d6(None)
    assert before.result == PASS and _june_d6(MERGED) == before

    def mount(document) -> None:
        build = document["auto"]["index"]["builds"][0]
        document["curated"]["index"]["builds"].append(build)
        document["policy"]["document"]["sev_snp"]["min_cl_spec"] = 2000000000

    check = _snp_d6(ROLLED_4, _edited(mount))
    assert check.result == PASS and "automatically" not in check.detail


def test_the_deny_list_applies_to_every_build() -> None:
    """The export policy's ``denied_builds`` is the revocation signal and applies to a mounted
    build as it does on sandbox-api, and to a build in neither part."""
    june = _verified(_blob(JUNE)).uefi_sha384

    def deny(document) -> None:
        document["policy"]["document"]["denied_builds"] = [june]

    mounted = _june_d6(_edited(deny))
    assert mounted.result == FAIL
    assert "the export's firmware policy denies build a315a017d881" in mounted.detail

    def deny_pruned(document) -> None:
        deny(document)
        builds = document["curated"]["index"]["builds"]
        document["curated"]["index"]["builds"] = [b for b in builds if b["uefi_sha384"] != june]

    pruned = _june_d6(_edited(deny_pruned))
    assert pruned.result == FAIL and "denies build a315a017d881" in pruned.detail


def test_a_build_in_neither_part_is_judged_by_the_code_floor() -> None:
    """An export built after its TD's mounted build was pruned from the mounted index lists the
    build in neither part; D6 is then what it is without a merged index (the June build), and so
    is the rolled build with no auto part. A build the export does
    name as automatically admitted is still held to its floor
    (``test_an_automatically_admitted_build_is_refused_otherwise``)."""
    june = _verified(_blob(JUNE)).uefi_sha384

    def prune(document) -> None:
        builds = document["curated"]["index"]["builds"]
        document["curated"]["index"]["builds"] = [b for b in builds if b["uefi_sha384"] != june]

    pruned = _edited(prune)
    assert june not in gce.export_floor(pruned).mounted
    assert _june_d6(pruned) == _june_d6(None)
    assert _june_d6(pruned).result == PASS
    no_auto = _snp_d6(ROLLED_4, _edited(lambda d: d.update(auto=None)))
    assert no_auto == _snp_d6(ROLLED_4, None)
    assert no_auto.result == PASS and "automatically" not in no_auto.detail


def test_the_live_pin_set_v10_and_its_statements_still_verify() -> None:
    """The live pin set v10 (ca247e5c) and its three release statements at sequence
    10 (tests/fixtures/verify/pin-set-v10, the served bytes) verify under this client's built-in
    vms keys: each statement's signature and fields at an instant it is in force (D11), its binding
    to the pin set and to its release's provenance, and that provenance's cosign signature under
    the vms provenance key (D10). The SEV-SNP pins' firmware policies admit the build GCE serves
    (3cf4e1fe) under the new floor, with or without a merged index, and the TDX pins' policy
    admits Google's May build 53c558fe (MRTD C1EE9C16), which is exactly at the code floor."""
    from chutes_sandboxes.trust import provenance, releases, roots

    raw = (FIXTURES / "pin-set-v10" / "pin-set.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == (
        "ca247e5cafa7f64c3c4cfece8386de92eced712bdfc8294e581e324d12346867"
    )
    pin_set = releases.parse_pin_set(raw)
    trust = roots.default_trust()
    entries = json.loads((FIXTURES / "pin-set-v10" / "release-statements.json").read_bytes())
    seen = []
    for entry in entries["releases"]:
        envelope = entry["statement"]
        payload = json.loads(base64.b64decode(envelope["payload"]))
        statement = releases.verify_statement(
            envelope, keys=trust.release_keys, environment="vms", now=payload["issued_at"] + 3600
        )
        prov = entry["provenance"]
        provenance.verify_signature(
            prov["payload"].encode("utf-8"),
            prov["signature"].encode("ascii"),
            trust.provenance_keys,
        )
        release = releases.check_entry(statement, prov["payload"].encode("utf-8"), pin_set)
        seen.append((statement.tee_type, statement.sandbox_variant, statement.sequence))
        assert release["release_id"] == statement.release_id
    assert sorted(seen) == [
        ("sev-snp", "standard", 10),
        ("tdx", "openshell", 10),
        ("tdx", "standard", 10),
    ]
    pins = {pin["measurement_name"]: pin for release in pin_set.releases for pin in release["pins"]}
    for name, value in (
        ("cpu-gcp-snp-milan-1.23.0-4vcpu", ROLLED_4),
        ("cpu-gcp-snp-milan-1.23.0-32vcpu", ROLLED_32),
    ):
        policy = pins[name]["firmware_policy"]
        for raw_index in (None, MERGED):
            check = snp.firmware(
                SimpleNamespace(measurement=value.upper()),
                {"firmware_policy": {"vcpus": policy["vcpus"], "min_svn": policy["min_svn"]}},
                [ROLLED_BLOB],
                tee.gce_pcr0(2, "sev-snp"),
                at=AT,
                root_der=None,
                firmware_floor=gce.export_floor(raw_index),
            )
            assert check.result == PASS, (name, check.detail)
    may = _verified(_blob(MAY))
    for name in ("cpu-gcp-tdx-1.23.0-4vcpu", "cpu-gcp-tdx-1.23.0-os1-4vcpu"):
        policy = pins[name]["firmware_policy"]
        (admission,) = gce.tdx_admissions([may], MAY[:96], min_svn=policy["min_svn"])
        assert admission.uefi_sha384.startswith("53c558fe")
        assert gce.export_floor(MERGED).refusal("tdx", admission) is None


def test_the_client_code_floor_refuses_an_older_build_whatever_the_export_says() -> None:
    """Google's March build 759990ee (changelist 882812715, signed 2026-03-12) is older than any
    build a stack has run: D6 refuses it with or without an index (before client 0.6.0 its
    endorsement alone passed). May 53c558fe is exactly at the code floor."""
    march, may = _verified(_blob(MARCH)), _verified(_blob(MAY))
    assert (march.cl_spec, may.cl_spec) == (882812715, 919307640)
    value = dict(march.snp.measurements)[2]
    assert value not in dict(may.snp.measurements).values()
    for raw in (None, MERGED):
        check = _snp_d6(value, raw, vcpus=2, blobs=[_blob(MARCH)])
        assert check.result == FAIL
        assert (
            "build 759990eeb41a (changelist 882812715, signed 2026-03-12) is below the client's "
            "firmware code floor (changelist 919307640, signed no earlier than 2026-05-21)"
        ) in check.detail
    (admission,) = gce.snp_admissions([may], dict(may.snp.measurements)[4], vcpus=4, min_svn=2)
    assert gce.CODE_FLOOR.refusal("sev-snp", admission) is None


# ------------------------------------------------------------------ TDX and whole bundles


@pytest.fixture
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)

    def deny(*_args, **_kwargs):
        raise AssertionError("offline verification touched the network")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    return pinned


def _index(*builds: tuple[str, str]) -> dict:
    index = {
        "schema": gce.INDEX_SCHEMA,
        "builds": [{"uefi_sha384": uefi, "endorsement_sha256": sha} for uefi, sha in builds],
    }
    return {"sha256": hashlib.sha256(_canonical(index)).hexdigest(), "index": index}


def _merged(*, auto=(), curated=(), snp_cl=972529506, tdx_cl=957008435) -> bytes:
    policy = {
        "schema": "chutes.gce-firmware-policy.v1",
        "auto_admit": True,
        "sev_snp": {"min_cl_spec": snp_cl, "min_svn": 2},
        "tdx": {"min_cl_spec": tdx_cl, "min_svn": 2},
        "denied_builds": [],
    }
    return _canonical(
        {
            "schema": gce.MERGED_INDEX_SCHEMA,
            "policy": {
                "sha256": hashlib.sha256(_canonical(policy)).hexdigest(),
                "document": policy,
            },
            "curated": _index(*curated),
            "auto": _index(*auto),
        }
    )


def _tdx_d6(cl_spec: int, raw_index_for) -> object:
    cfv = b"floor CFV " * 64
    binary = tee.synthetic_tdvf(cfv)
    uefi = hashlib.sha384(binary).hexdigest()
    template = {
        "profile_id": "tdx-c3-standard-4",
        "profile_sha256": "0" * 64,
        "before_cfv": "A" * 96,
        "after_cfv": ["B" * 96],
    }
    mrtd = "D" * 96
    blob = tee.endorsement(uefi_sha384=bytes.fromhex(uefi), tdx_mrtds=[mrtd], cl_spec=cl_spec)
    rtmr0 = tee.evaluate_rtmr0_template(template, tee.cfv_sha384(cfv))
    quote = tdx.parse(
        tee.tdx_quote(report_data=bytes(64), mrtd=mrtd, rtmrs=[rtmr0, "1" * 96, "2" * 96, "3" * 96])
    )
    pin = {"measurement_name": "m", "firmware_policy": {"min_svn": 2, "rtmr0_template": template}}
    return tdx.firmware(
        quote,
        pin,
        [blob],
        lambda name: binary if name == uefi else None,
        at=AT,
        root_der=tee.gce_pki().root_der,
        binaries_carried=True,
        firmware_floor=gce.export_floor(raw_index_for(uefi, hashlib.sha256(blob).hexdigest())),
    )


def test_d6_tdx_holds_an_automatically_admitted_build_to_the_exports_floor(synthetic) -> None:
    def auto(uefi, sha):
        return _merged(auto=[(uefi, sha)])

    above = _tdx_d6(957008435, auto)
    assert above.result == PASS, above.detail
    assert above.detail.endswith(
        "; admitted automatically by sandbox-api's firmware floor: changelist 957008435 >= "
        "957008435, SVN 2 >= 2"
    )
    below = _tdx_d6(957008434, auto)
    assert below.result == FAIL and "below the export's firmware floor" in below.detail
    mounted = _tdx_d6(930000000, lambda uefi, sha: _merged(curated=[(uefi, sha)]))
    assert mounted.result == PASS and "automatically" not in mounted.detail
    older = _tdx_d6(900000000, lambda uefi, sha: None)
    assert older.result == FAIL and "below the client's firmware code floor" in older.detail


@pytest.mark.parametrize("tee_type", ["tdx", "sev-snp"])
def test_a_whole_bundle_with_a_merged_index_verifies_only_at_or_above_its_floor(
    synthetic, tee_type
) -> None:
    """A sandbox export whose TD runs on a build the merged index names as automatically
    admitted (the synthetic builds' changelist is 957008435): verified at that floor, not
    verified when the export's floor for the TD's TEE is above it, and R1 still binds the index
    (an index changed after ``bundle.json`` listed it fails R1)."""
    if tee_type == "tdx":
        uefi, blob = e2.tdx_firmware()[1], e2.tdx_endorsement()
    else:
        uefi, blob = e2.SNP_UEFI, e2.snp_endorsement()
    build = (uefi, hashlib.sha256(blob).hexdigest())
    trust = e2.keys().trust("vms")

    def report(raw: bytes, relist: bool = True):
        members = e2.sandbox_members(tee_type, synthetic)
        members["firmware/index.json"] = raw
        if relist:
            members = e2.relist(members)
        report = verify.verify_bundle(e2.tar(members), trust=trust)
        return report, {check.id: check for _scope, check in report.checks}

    at_floor, checks = report(_merged(auto=[build], snp_cl=957008435, tdx_cl=957008435))
    assert at_floor.verified, checks["D6"].detail
    assert "admitted automatically by sandbox-api's firmware floor" in checks["D6"].detail
    above, checks = report(_merged(auto=[build], snp_cl=957008436, tdx_cl=957008436))
    assert not above.verified and checks["D6"].result == FAIL
    assert "below the export's firmware floor (changelist 957008436, SVN 2)" in checks["D6"].detail
    _tampered, checks = report(_merged(auto=[build]), relist=False)
    assert checks["R1"].result == FAIL


# ------------------------------------------------------------------ the variant's live seal


def test_the_variant_rows_stay_literal_when_a_new_endorsed_build_appears() -> None:
    """The OpenShell variant's live seal anchors on the client's own rows, never on the service's
    index: the 1.23.0-os1 member on builds 624ac419 (MRTD F21E6B48) and 53c558fe (MRTD C1EE9C16),
    and each sealable member (``SEALABLE``) on six TDX builds, the rolled build 3cf4e1fe among them,
    each with its RTMR0 values. A
    member on a Google-endorsed TDX build its row does not list, such as one sandbox-api admits
    automatically under its floor (the rolled build 3cf4e1fe's MRTD for the 1.23.0-os1 member
    here), is refused by the seal until a client whose row lists that build ships."""
    members = openshell_pins.packaged()["releases"]["0.1.10"]["member_releases"]
    older, *sealable = members
    assert [member["measurement_name"] for member in sealable] == list(SEALABLE)
    rolled = _verified(ROLLED_BLOB)
    mrtds = {entry.mrtd.lower() for entry in rolled.tdx.measurements}
    assert [(entry["build"][:8], entry["mrtd"][:8]) for entry in older["firmware"]] == [
        ("624ac419", "f21e6b48"),
        ("53c558fe", "c1ee9c16"),
    ]
    # The 1.23.0-os1 row does not list the rolled build: its MRTD is refused with any listed RTMR0.
    assert mrtds and not mrtds & {entry["mrtd"] for entry in older["firmware"]}
    for mrtd in sorted(mrtds):
        for rtmr0 in older["firmware"][0]["rtmr0"]:
            assert openshell_pins.firmware_problem(older, mrtd, rtmr0) == (
                "the quote's MRTD is not a firmware build the pinned variant release names"
            )
    # A sealable row lists it: accepted with that build's own RTMR0 values only; an MRTD the row does
    # not list is refused as above.
    for member in sealable:
        assert [(entry["build"][:8], entry["mrtd"][:8]) for entry in member["firmware"]] == [
            ("624ac419", "f21e6b48"),
            ("0ab78da0", "8fd75eca"),
            ("3cf4e1fe", "7f1769ec"),
            ("53c558fe", "c1ee9c16"),
            ("867ee19c", "730a97ed"),
            ("abd40f8b", "85aefc5d"),
        ]
        (rolled_entry,) = [entry for entry in member["firmware"] if entry["build"] == ROLLED_UEFI]
        assert rolled_entry["mrtd"] in mrtds
        for rtmr0 in rolled_entry["rtmr0"]:
            assert openshell_pins.firmware_problem(member, rolled_entry["mrtd"], rtmr0) is None
        for rtmr0 in member["firmware"][0]["rtmr0"]:
            assert openshell_pins.firmware_problem(member, rolled_entry["mrtd"], rtmr0) is not None
            assert openshell_pins.firmware_problem(member, "ab" * 48, rtmr0) == (
                "the quote's MRTD is not a firmware build the pinned variant release names"
            )
    for row in members:
        listed = row["firmware"][0]
        assert openshell_pins.firmware_problem(row, listed["mrtd"], listed["rtmr0"][0]) is None
