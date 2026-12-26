"""The client pin table's OpenShell variant member rows (``openshell_pins``: a member row is matched
by its OpenShell version's row, TEE and measurement name, never by release id, and lists each
firmware build it may boot on as an MRTD with that build's RTMR0 values). None of these needs the
verify extra: the live seal over a quote is ``test_openshell_client.py``'s.

* The packaged v0.1.10 row's firmware entries are exactly the builds the pin set's variant
  firmware policy admits (endorsed, an SVN of at least ``trust.gce.floor(min_svn)``) in the GCE
  firmware index the stack serves, each MRTD with the RTMR0 of the pin's template and each
  alternative at that build's CFV, derived here from the same index file and pin.
* ``member_release`` finds the row without a release id; ``firmware_problem`` accepts each
  entry's own pair and refuses a cross-pair; the schema refuses the old single-MRTD form, a row
  with a release id, and malformed or duplicated entries.
* Client 0.8.2: the row also holds the 1.25.3-os1 member (in place of client 0.8.0's 1.25.2-os1
  member), derived the same way from its own pin (the 1.25.3-os1 image's trust pin,
  ``trust-pins-1.25.3-os1.yaml``) over its release's signed firmware index
  (``gce-firmware-index-1.25.2.json``, also the 1.25.3 release's) and over the list that adds
  Google's later build 867ee19c to it (``gce-firmware-index-7-builds.json``): its measurement
  name, shape, RTMR1-3 (RTMR3 the pin's runtime value) and firmware entries, the whole row equal to
  the derivation: six builds, each with the RTMR0 of the pin's three templates (base, acpi3,
  acpi4). The later build's MRTD, SVN and build id are those of Google's signed launch endorsement.
  The reference build's first RTMR0 is the pin's (its signed provenance's), and its
  second the one an image's capture quoted on that build; on build 0ab78da0 the acpi4 value is
  the one the image's other two captures quoted.
  Its registers are distinct from the 1.23.0-os1 row's, each row is found by its own name, and a
  one-byte change in the MRTD or an RTMR0 refuses it.
* A sealable member's row (``SEALABLE``) also equals the derivation from its image's measurement
  prediction (``prediction-<version>.json``), which exists before any capture does.
* Every member row states ``sealing`` (client 0.7.1). The 1.23.0-os1 row is listed for
  verification only (false), the 1.25.3-os1 row seals (true); a row without the key, or with
  another value than true or false, refuses the whole table.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
from operator import itemgetter
from typing import Any

import pytest
import yaml

from chutes_sandboxes import openshell_pins
from chutes_sandboxes.trust import gce
from tests.conftest import REPO_ROOT

FIXTURES = REPO_ROOT / "tests/fixtures/verify/openshell"
INDEX_SHA256 = "1b4710f64d547ae66a3295c3b4814b605fb20e642ffd54bc5712e26026037cbb"
MEASUREMENT = "cpu-gcp-tdx-1.23.0-os1-4vcpu"
MEASUREMENT_125 = "cpu-gcp-tdx-1.25.3-os1-4vcpu"
PIN_125_SHA256 = "f90c13f6aa855fd2d1f5255b881d3ad0c68c358432fef25c81f60768192b0750"
PIN_125_VERSION = "1.25.3-os1-tdx-4vcpu"
# The 1.25.3-os1 member's release index: the signed GCE firmware index of the 1.25.2 and 1.25.3
# releases.
INDEX_125 = (
    "gce-firmware-index-1.25.2.json",
    "c2d4fbbf0cace4a1fcbcf66bd5ebd1b9ad8661f72709a60d73094726fc516a5c",
)
# That index and Google's later build 867ee19c, whose CFV digest is that of Google's published binary.
INDEX_7 = (
    "gce-firmware-index-7-builds.json",
    "754e6c321210b1d3e0c039017ec42fee284ca4e4b77c39930c752cf89c8159ae",
)
BUILD_867 = "867ee19c4bb08abca4919e6c8020ab949e565dd294904f691ab4735d974c852de062d99e6a398b25dc2d88a9345ae2cd"
MRTD_867 = "730a97edae7d9192d70571e239f3b05a836243ab7b7e7c7fc4b8013518b4abd1651ef8b9908c2f5bb9ab6a226541e56c"
# The members a seal may go to, in the table's order, each with the sha256 of its image's measurement
# prediction (``prediction-<version>.json``).
SEALABLE = {
    MEASUREMENT_125: "2d8b82018cf8ac9b59e9d638bc01125120802e4853c110690ad1318dcae4dbbf",
    "cpu-gcp-tdx-1.25.6-os1-4vcpu": "b50ef06725cffd7bd2276db317f52367fb3db60bce08eacf5bf49f915486f392",
}
# The RTMR0 one of the 1.25.3-os1 image's three signed captures quoted, on a host of build 624ac419:
# its pin's acpi3 template at that build's CFV.
CAPTURED_RTMR0_125 = "28e847e777aa4576d2de067af161179e7c3deaffb5a1d93dd1aa107986e835507aeb5a463fa0121eaa9af4b0775806dc"
# Its pin's acpi4 template at the CFV of build 0ab78da0 (the acpi4 hosts' build): the RTMR0 the
# image's other two signed captures quoted, on hosts of that build.
ACPI4_RTMR0_125 = "310a59469fb59baa90b7ef4086d29495d9d6e35022fb9f55b735cca370e2c2484236dfd3b57ddf704b07cc64c4828620"
BUILDS_125 = ["624ac419", "0ab78da0", "3cf4e1fe", "53c558fe", "867ee19c", "abd40f8b"]
BUILD_624 = "624ac419f063f0d17a261e6ba512174cd174194ffd06e72531dce3514ec7e148aa876331b95dfa20cd4341004b280fb1"
BUILD_53C = "53c558fe06714203d7428484c46ee7c0b9df748a9789e173421c28d097115b30efb8476304617532488ab40c3122db88"


def _fold(template: dict[str, Any], cfv_sha384: str) -> str:
    """The RTMR0 template, as chutes-attest's ``evaluate_rtmr0_template`` computes it: RTMR0 =
    fold(sha384(before_cfv || cfv), after_cfv), lowercase."""
    register = hashlib.sha384(
        bytes.fromhex(template["before_cfv"]) + bytes.fromhex(cfv_sha384)
    ).digest()
    for digest in template["after_cfv"]:
        register = hashlib.sha384(register + bytes.fromhex(digest)).digest()
    return register.hex()


def _variant_pin() -> dict[str, Any]:
    (pin,) = json.loads((FIXTURES / "variant-pin-release.json").read_bytes())["pins"]
    return pin


def _pin_125() -> dict[str, Any]:
    """The 1.25.3-os1 variant's pin: the one row of its trust pin (byte copy)."""
    raw = (FIXTURES / "trust-pins-1.25.3-os1.yaml").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN_125_SHA256
    (pin,) = yaml.safe_load(raw)["measurements"]
    assert pin["version"] == PIN_125_VERSION
    return pin


def _policy_125() -> dict[str, Any]:
    """The 1.25.3-os1 pin's firmware policy in the rendered pin's form."""
    pin = _pin_125()
    return {
        **pin["gcp_firmware"],
        "rtmr0_template": pin["gcp_rtmr0_template"],
        "rtmr0_alternatives": pin["gcp_rtmr0_alternatives"],
    }


def _admitted_firmware(
    policy: dict[str, Any] | None = None,
    index: tuple[str, str] = ("gce-firmware-index.json", INDEX_SHA256),
) -> list[dict[str, Any]]:
    """Every firmware entry the variant pin's policy admits: each TDX build of the index at an
    SVN of at least the floor, each of its MRTDs with the RTMR0 of the pin's template and each
    alternative at the build's CFV (the 1.23.0-os1 pin's policy over index ``1b4710f6`` unless
    ``policy`` and ``index``, a fixture file and its sha256, are given)."""
    name, index_sha256 = index
    raw = (FIXTURES / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == index_sha256
    index = json.loads(raw)
    policy = policy or _variant_pin()["firmware_policy"]
    assert policy["acceptance"] == "endorsed"
    templates = [policy["rtmr0_template"], *(policy.get("rtmr0_alternatives") or [])]
    return [
        {
            "build": build["uefi_sha384"],
            "mrtd": mrtd.lower(),
            "rtmr0": [_fold(template, build["cfv_sha384"]) for template in templates],
        }
        for build in index["builds"]
        if build.get("tdx") and build["tdx"]["svn"] >= gce.floor(policy["min_svn"])
        for mrtd in build["tdx"]["mrtds"]
    ]


def _row(name: str = MEASUREMENT) -> dict[str, Any]:
    members = openshell_pins.packaged()["releases"]["0.1.10"]["member_releases"]
    (member,) = [member for member in members if member["measurement_name"] == name]
    return member


def test_the_member_rows_firmware_is_what_the_pin_sets_variant_policy_admits() -> None:
    """The client never refuses a member the pin set admits, and admits no other build.
    The table's entries, MRTD set and RTMR0 values equal the derivation from the index and the
    pin; its measurement, shape and RTMR1-3 are the pin's."""
    member, pin = _row(), _variant_pin()
    derived = _admitted_firmware()
    by_build = itemgetter("build")
    assert sorted(member["firmware"], key=by_build) == sorted(derived, key=by_build)
    assert {entry["mrtd"] for entry in member["firmware"]} == {e["mrtd"] for e in derived}
    assert {entry["build"] for entry in member["firmware"]} == {BUILD_624, BUILD_53C}
    assert (member["tee_type"], member["measurement_name"]) == ("tdx", pin["measurement_name"])
    assert member["measurement_name"] == MEASUREMENT
    assert (member["machine_type"], member["vcpus"]) == (pin["machine_type"], pin["vcpus"])
    for name in ("rtmr1", "rtmr2", "rtmr3"):
        assert member[name] == pin["values"][name].lower()
    # The reference build's MRTD is the pin's, and its first RTMR0 the pin's (its signed
    # provenance's: the base template on build 624ac419). The captures quoted the acpi3
    # template's RTMR0, the entry's second value.
    (reference,) = [entry for entry in member["firmware"] if entry["build"] == BUILD_624]
    assert reference["mrtd"] == pin["firmware_policy"]["reference_mrtd"].lower()
    assert reference["rtmr0"][0].startswith("23e7c305")
    assert openshell_pins.packaged()["releases"]["0.1.9"]["member_releases"] == []


def test_the_member_row_is_found_by_tee_and_measurement_name_without_a_release_id() -> None:
    session = {
        "tee_type": "tdx",
        "measurement_name": MEASUREMENT,
        "openshell": {"version": "0.1.10"},
    }
    assert openshell_pins.member_release(session) == _row()
    for release_id in ("any-release-id", None):
        assert openshell_pins.member_release({**session, "release_id": release_id}) == _row()
    assert "release_id" not in _row()
    assert openshell_pins.member_release({**session, "measurement_name": "cpu-other"}) is None
    assert openshell_pins.member_release({**session, "tee_type": "sev-snp"}) is None
    assert openshell_pins.member_release({**session, "openshell": {"version": "0.1.9"}}) is None


def test_each_firmware_entry_is_accepted_and_a_cross_pair_refused() -> None:
    member = _row()
    first, second = member["firmware"]
    for entry in (first, second):
        for rtmr0 in entry["rtmr0"]:
            assert openshell_pins.firmware_problem(member, entry["mrtd"].upper(), rtmr0) is None
    for entry, other in ((first, second), (second, first)):
        for rtmr0 in other["rtmr0"]:
            problem = openshell_pins.firmware_problem(member, entry["mrtd"], rtmr0)
            assert problem is not None and "RTMR0" in problem and "its MRTD's build" in problem
    problem = openshell_pins.firmware_problem(member, "ab" * 48, first["rtmr0"][0])
    assert problem is not None and "MRTD" in problem


def _table(edit) -> dict[str, Any]:
    table = copy.deepcopy(openshell_pins.packaged())
    edit(table["releases"]["0.1.10"]["member_releases"])
    return table


def _old_form(members: list) -> None:
    member = members[0]
    first = member.pop("firmware")[0]
    member.update(release_id="11111111-1111-4111-8111-111111111111", mrtd=first["mrtd"])
    member["rtmr0"] = first["rtmr0"]


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (_old_form, "has the member release keys"),
        (lambda m: m[0].__setitem__("release_id", "r"), "has the member release keys"),
        (lambda m: m[0].__setitem__("firmware", []), "lists the member's firmware builds"),
        (lambda m: m[0]["firmware"].append(dict(m[0]["firmware"][0])), "names each build once"),
        (lambda m: m[0]["firmware"][0].__setitem__("svn", 2), "keys build, mrtd and rtmr0"),
        (lambda m: m[0]["firmware"][0].pop("build"), "keys build, mrtd and rtmr0"),
        (
            lambda m: m[0]["firmware"][0].__setitem__("mrtd", m[0]["firmware"][0]["mrtd"].upper()),
            "firmware\\[0\\].mrtd is 48 bytes",
        ),
        (
            lambda m: m[0]["firmware"][1]["rtmr0"].append(m[0]["firmware"][1]["rtmr0"][0]),
            "rtmr0 lists distinct",
        ),
        (lambda m: m[0]["firmware"][1].__setitem__("rtmr0", []), "rtmr0 lists distinct"),
        (lambda m: m[0].__setitem__("rtmr3", "ab" * 47), "rtmr3 is 48 bytes"),
        (lambda m: m.append(copy.deepcopy(m[0])), "names each TEE and measurement once"),
        (lambda m: m[0].pop("sealing"), "has the member release keys"),
        (lambda m: m[0].__setitem__("sealing", "false"), "sealing is true or false"),
        (lambda m: m[0].__setitem__("sealing", 0), "sealing is true or false"),
        (lambda m: m[1].__setitem__("sealing", 1), "sealing is true or false"),
    ],
    ids=[
        "the-old-single-mrtd-form",
        "a-release-id",
        "no-firmware",
        "a-build-twice",
        "an-extra-firmware-key",
        "no-build",
        "uppercase-mrtd",
        "an-rtmr0-twice",
        "no-rtmr0",
        "short-rtmr3",
        "a-measurement-twice",
        "no-sealing",
        "a-sealing-string",
        "a-sealing-number",
        "a-sealing-number-on-the-sealable-row",
    ],
)
def test_the_table_refuses_a_malformed_member_row(edit, message) -> None:
    with pytest.raises(openshell_pins.PinTableError, match=message):
        openshell_pins.validate(_table(edit))


# ------------------------------------------------------------------ the 1.25.3-os1 member


def _derived_row_125(index: tuple[str, str] = INDEX_7) -> dict[str, Any]:
    """The 1.25.3-os1 member row as its pin and a firmware index give it: the measurement name, the
    shape (the base template's profile is ``tdx-<machine type>``; the version's ``-4vcpu``),
    RTMR1, RTMR2 and the runtime RTMR3, and every admitted firmware build, the reference build
    first; sealable."""
    pin = _pin_125()
    (name,) = pin["image_measurement_names"]
    profile = pin["gcp_rtmr0_template"]["profile_id"]
    assert profile.startswith("tdx-") and PIN_125_VERSION.endswith("-4vcpu")
    firmware = sorted(
        _admitted_firmware(_policy_125(), index), key=lambda e: e["build"] != BUILD_624
    )
    return {
        "firmware": firmware,
        "machine_type": profile.removeprefix("tdx-"),
        "measurement_name": name,
        "rtmr1": pin["rtmr1"].lower(),
        "rtmr2": pin["rtmr2"].lower(),
        "rtmr3": pin["runtime_rtmr3"].lower(),
        "sealing": True,
        "tee_type": pin["tee_type"],
        "vcpus": 4,
    }


def test_the_1_25_3_os1_member_row_is_what_its_pin_admits() -> None:
    """The 1.25.3-os1 member: the whole row equals the derivation from the firmware index and its
    pin (the firmware entries from the pin's policy and templates; the measurement name, shape and
    RTMR1-3 the pin's, RTMR3 the runtime value a live quote carries): the index's six TDX builds,
    the reference build first, each with the RTMR0 of the base, acpi3 and acpi4 templates. On the
    reference build the MRTD is the pin's, the base template's RTMR0 the pin's (its signed
    provenance's), and the acpi3 template's RTMR0 the one an image's capture quoted. On build
    0ab78da0 the acpi4 template's RTMR0 is the one the image's other two captures quoted."""
    member, pin = _row(MEASUREMENT_125), _pin_125()
    assert member == _derived_row_125()
    assert [entry["build"][:8] for entry in member["firmware"]] == BUILDS_125
    assert member["firmware"][0]["build"] == BUILD_624
    assert member["firmware"][3]["build"] == BUILD_53C
    assert pin["gcp_firmware"] == {"acceptance": "endorsed", "min_svn": 2}
    assert (pin["tee_type"], pin["provider"]) == ("tdx", "gcp")
    assert pin["debug"] is False and pin["rc"] is False
    assert pin["image_measurement_names"] == [MEASUREMENT_125] == [pin["hardware"][0]["name"]]
    templates = (pin["gcp_rtmr0_template"], *pin["gcp_rtmr0_alternatives"])
    assert [t["profile_id"] for t in templates] == [
        "tdx-c3-standard-4",
        "tdx-c3-standard-4-acpi3",
        "tdx-c3-standard-4-acpi4",
    ]
    assert (member["machine_type"], member["vcpus"]) == ("c3-standard-4", 4)
    reference = member["firmware"][0]
    assert reference["mrtd"] == pin["mrtd"].lower()
    assert reference["rtmr0"][:2] == [pin["hardware"][0]["rtmr0"].lower(), CAPTURED_RTMR0_125]
    assert all(len(entry["rtmr0"]) == 3 for entry in member["firmware"])
    (acpi4_host,) = [e for e in member["firmware"] if e["build"].startswith("0ab78da0")]
    assert acpi4_host["mrtd"].startswith("8fd75eca")
    assert acpi4_host["rtmr0"][2] == ACPI4_RTMR0_125
    assert member["sealing"] is True


def _predicted_row(name: str) -> dict[str, Any]:
    """The row of a sealable member as its image's measurement prediction and the firmware index give
    it: RTMR1-3 the prediction's, and on every admitted build, the reference build first, the RTMR0
    of each of the prediction's templates at that build's CFV."""
    version = name.removeprefix("cpu-gcp-tdx-").removesuffix("-4vcpu")
    raw = (FIXTURES / f"prediction-{version}.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SEALABLE[name]
    prediction = json.loads(raw)
    posture = {"debug_build": False, "dev_identity": False, "posture": "production"}
    assert (prediction["tee_type"], prediction["posture"]) == ("tdx", posture)
    (image,) = prediction["rows"]
    alternatives = image["rtmr0_alternatives"]
    cfv = prediction["reference_build"]["cfv_sha384"]
    for item in (image, *alternatives):
        assert _fold(item["rtmr0_template"], cfv) == item["rtmr0_reference"].lower()
    policy = {
        "acceptance": "endorsed",
        "min_svn": 2,
        "rtmr0_template": image["rtmr0_template"],
        "rtmr0_alternatives": [item["rtmr0_template"] for item in alternatives],
    }
    firmware = sorted(
        _admitted_firmware(policy, INDEX_7), key=lambda entry: entry["build"] != BUILD_624
    )
    assert prediction["reference_build"]["uefi_sha384"] == firmware[0]["build"] == BUILD_624
    return {
        "firmware": firmware,
        "machine_type": image["machine_type"],
        "measurement_name": name,
        **{register: image[register].lower() for register in ("rtmr1", "rtmr2", "rtmr3")},
        "sealing": True,
        "tee_type": "tdx",
        "vcpus": image["vcpus"],
    }


@pytest.mark.parametrize("name", SEALABLE)
def test_a_sealable_member_row_is_what_its_images_prediction_gives(name) -> None:
    member = _row(name)
    assert member == _predicted_row(name)
    assert [entry["build"][:8] for entry in member["firmware"]] == BUILDS_125
    assert all(len(entry["rtmr0"]) == 3 for entry in member["firmware"])
    others = [_row(other) for other in (MEASUREMENT, *SEALABLE) if other != name]
    own = {member["rtmr1"], member["rtmr2"], member["rtmr3"]}
    own |= {rtmr0 for entry in member["firmware"] for rtmr0 in entry["rtmr0"]}
    for other in others:
        assert not own & {other["rtmr1"], other["rtmr2"], other["rtmr3"]}
        assert not own & {rtmr0 for entry in other["firmware"] for rtmr0 in entry["rtmr0"]}


def test_the_later_build_is_the_one_google_endorsed() -> None:
    """Every entry but build 867ee19c's comes from the release's own signed index. The later build's
    row is the MRTD of Google's signed launch endorsement, verified under the pinned root, at the
    policy's SVN; its RTMR0 values use the CFV digest that the index gives for that build."""
    pytest.importorskip("chutes_attest")
    later = [e for e in _row(MEASUREMENT_125)["firmware"] if e["build"] == BUILD_867]
    assert [entry["mrtd"] for entry in later] == [MRTD_867]
    others = [e for e in _row(MEASUREMENT_125)["firmware"] if e["build"] != BUILD_867]
    assert others == _derived_row_125(INDEX_125)["firmware"]
    old, new = (json.loads((FIXTURES / name).read_bytes()) for name, _ in (INDEX_125, INDEX_7))
    (added,) = [build for build in new.pop("builds") if build["uefi_sha384"] == BUILD_867]
    assert new == {key: old[key] for key in new}
    blob = (FIXTURES / f"{MRTD_867}.binarypb").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == added["endorsement_sha256"]
    good, errors = gce.verified([blob], at=dt.datetime(2026, 12, 26, tzinfo=dt.UTC))
    assert errors == [] and good[0].timestamp.date() == dt.date(2026, 12, 7)
    (admission,) = gce.tdx_admissions(good, MRTD_867, min_svn=_policy_125()["min_svn"])
    assert (admission.uefi_sha384, admission.cl_spec) == (BUILD_867, 1038478049)


def test_the_1_25_3_os1_registers_are_distinct_from_the_other_rows() -> None:
    """Another image than 1.23.0-os1, on firmware builds that include both of the 1.23.0-os1
    row's (the same MRTDs there): its own RTMR0 values (its boot entry names its own disk) and its
    own RTMR1-3."""
    member, older = _row(MEASUREMENT_125), _row(MEASUREMENT)
    mrtd_by_build = {e["build"]: e["mrtd"] for e in member["firmware"]}
    assert all(mrtd_by_build[e["build"]] == e["mrtd"] for e in older["firmware"])
    assert all(older[name] != member[name] for name in ("rtmr1", "rtmr2", "rtmr3"))
    rtmr0 = {r for e in member["firmware"] for r in e["rtmr0"]}
    assert len(rtmr0) == 18
    assert not {r for e in older["firmware"] for r in e["rtmr0"]} & rtmr0
    assert not {member[name] for name in ("rtmr1", "rtmr2", "rtmr3")} & {
        older[name] for name in ("rtmr1", "rtmr2", "rtmr3")
    }


def test_the_member_rows_are_found_by_their_measurement_names() -> None:
    members = openshell_pins.packaged()["releases"]["0.1.10"]["member_releases"]
    assert [member["measurement_name"] for member in members] == [MEASUREMENT, *SEALABLE]
    for name in (MEASUREMENT, *SEALABLE):
        session = {"tee_type": "tdx", "measurement_name": name, "openshell": {"version": "0.1.10"}}
        assert openshell_pins.member_release(session) == _row(name)
        assert openshell_pins.member_release({**session, "release_id": "any"}) == _row(name)
        assert openshell_pins.member_release({**session, "openshell": {"version": "0.1.9"}}) is None
    session = {"tee_type": "tdx", "openshell": {"version": "0.1.10"}}
    for absent in (
        "cpu-gcp-tdx-1.25.2-os1-4vcpu",
        "cpu-gcp-tdx-1.25.1-os1-4vcpu",
        "cpu-gcp-tdx-1.25.0-os2-4vcpu",
        "cpu-gcp-tdx-1.25.0-os1-4vcpu",
        "cpu-gcp-tdx-1.25.0-4vcpu",
    ):
        assert openshell_pins.member_release({**session, "measurement_name": absent}) is None


def _one_byte_changed(value: str) -> str:
    """``value`` (hex) with its last byte changed."""
    last = int(value[-2:], 16)
    return value[:-2] + f"{last ^ 0x01:02x}"


@pytest.mark.parametrize("name", SEALABLE)
@pytest.mark.parametrize("register", ["mrtd", "rtmr0"])
def test_a_one_byte_change_in_the_mrtd_or_an_rtmr0_refuses_a_sealable_row(register, name) -> None:
    member = _row(name)
    for entry in member["firmware"]:
        for rtmr0 in entry["rtmr0"]:
            assert openshell_pins.firmware_problem(member, entry["mrtd"], rtmr0) is None
            if register == "mrtd":
                problem = openshell_pins.firmware_problem(
                    member, _one_byte_changed(entry["mrtd"]), rtmr0
                )
                assert problem is not None and "MRTD" in problem
            else:
                problem = openshell_pins.firmware_problem(
                    member, entry["mrtd"], _one_byte_changed(rtmr0)
                )
                assert problem is not None and "RTMR0" in problem


# ------------------------------------------------------------------ sealing per member


def test_the_1_23_0_os1_member_is_verify_only_and_the_sealable_members_seal() -> None:
    """The 1.23.0-os1 row says ``sealing: false`` (verification only), the rows of ``SEALABLE`` true,
    and no other row of any version is sealable."""
    assert _row(MEASUREMENT)["sealing"] is False
    sealable = [
        member["measurement_name"]
        for row in openshell_pins.packaged()["releases"].values()
        for member in row["member_releases"]
        if member["sealing"] is True
    ]
    assert sealable == list(SEALABLE)
    members = openshell_pins.packaged()["releases"]["0.1.10"]["member_releases"]
    assert all(type(member["sealing"]) is bool for member in members)


def test_a_table_whose_member_row_lacks_sealing_is_refused_as_a_whole() -> None:
    """Refused, not read with a default: the member schema is closed, so a row that does not
    state whether it may be sealed to is not a row of this client's table, and nothing in that
    table (sealing or the OpenShell release rows) is used. Either row."""
    for index in (0, 1):
        table = _table(lambda members, i=index: members[i].pop("sealing"))
        with pytest.raises(openshell_pins.PinTableError, match="has the member release keys"):
            openshell_pins.validate(table)
