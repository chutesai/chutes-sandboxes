"""Checks I4-I7 on VM image 1.6.0's bound evidence form, beside the earlier form (synthetic
fixtures, ``tests.fakes.e2ee``): ``e2ee.evidence`` module docstring, "The two forms".

- A right bound entry passes I1-I7; its NVIDIA question is asked under n, not REPORTDATA[0:32].
- Each part REPORTDATA[0:32] hashes, changed on its own in the signed body, fails I4; changed in
  the entry's copy only, fails I5.
- Another key bound, the nonce replayed, the forms mixed, the workload missing or another chute's or
  launch config's, NVSwitch evidence naming switches, GPU evidence under the wrong nonce, and a
  form the matched row's VM image does not write each fail their check, with its code in the detail.
- The earlier form has checks of its own.
"""

from __future__ import annotations

import base64
import dataclasses
import json

import pytest

from chutes_sandboxes.e2ee import checks, evidence, listing, measurements, nonce
from chutes_sandboxes.e2ee.checks import FAIL, PASS, verify_instance
from tests.fakes import e2ee as fx
from tests.fakes import nras as fake_nras

EXPECTED = nonce.evidence_nonce(fx.SESSION_SHA256, fx.Instance().instance_id)
BOUND_ROW = fx.measurement_row(version=fx.BOUND_VERSION, name="tdx-h200x8-1.6")


def _inst(**changes) -> fx.Instance:
    return fx.Instance(**{"config_id": fx.CONFIG_ID, **changes})


def _run(
    inst: fx.Instance | None = None,
    *,
    built: fx.Built | None = None,
    intel: fx.FakeIntel | None = None,
    listed: listing.Listing | None = None,
    expected: str = EXPECTED,
    row: dict | None = None,
    gpu="default",
    bound: bool = True,
    **evidence_kw,
):
    inst = inst or _inst()
    intel = intel or fx.FakeIntel()
    built = built or fx.evidence_document(inst, expected, intel=intel, bound=bound, **evidence_kw)
    if gpu == "default":
        gpu = fx.gpu_answer(built)
    return verify_instance(
        model=listing.model_entry(fx.model_list_body(), fx.MODEL),
        listing=listed or listing.parse_listing(fx.listing_body(inst), fx.CHUTE),
        instance_id=inst.instance_id,
        evidence_body=built.body,
        requested_nonce=expected,
        expected_nonce=expected,
        collateral=fx.COLLATERAL,
        measurements=measurements.parse_measurements(
            fx.measurements_body(row or (BOUND_ROW if bound else fx.measurement_row())),
            via="direct",
        ),
        gpu=gpu,
        at=fx.AT,
        verify_quote=intel,
        nvidia_policy=fake_nras.test_policy(),
    )


def _only(verdict, id: str, result: str, needle: str = "") -> None:
    got = {k: c.result for k, c in verdict.checks.items()}
    assert got[id] == result, (id, verdict.checks[id])
    assert needle in verdict.checks[id].detail, verdict.checks[id].detail
    others = {k: v for k, v in got.items() if k != id}
    assert set(others.values()) == {PASS}, verdict.checks


def _failing(verdict) -> dict[str, str]:
    return {k: c.detail for k, c in verdict.checks.items() if c.result != PASS}


# ------------------------------------------------------------------ a right bound entry


def test_a_right_bound_entry_passes_i1_to_i7_under_n() -> None:
    inst = _inst()
    intel = fx.FakeIntel()
    built = fx.evidence_document(inst, EXPECTED, intel=intel, bound=True)
    n = nonce.key_binding(EXPECTED, inst.e2e_pubkey)
    assert built.report_data[:32] != n and built.gpu_nonce == n.hex()
    verdict = _run(inst, built=built, intel=intel)
    assert verdict.verdict == "pass", _failing(verdict)
    detail = verdict.checks["I4"].detail
    assert "VM image 1.6.0 form" in detail and f"chute {fx.CHUTE}, the chute called" in detail
    assert f"launch config {fx.CONFIG_ID}, the listing's" in detail
    assert f"image {fx.IMAGE_DIGEST}, recorded, not compared" in detail
    assert "gpu_evidence form" in verdict.checks["I5"].detail
    assert verdict.measurement["version"] == fx.BOUND_VERSION
    assert verdict.gpu is not None and verdict.gpu.nonce == n.hex()
    assert verdict.gpu.record()["switch_evidence"] == "absent"


def test_a_listing_without_a_config_id_leaves_it_not_compared() -> None:
    inst = fx.Instance()  # the listing gives no config_id
    verdict = _run(inst)
    assert verdict.verdict == "pass", _failing(verdict)
    assert "not compared: the listing gives none" in verdict.checks["I4"].detail


def test_the_gpu_nonce_and_binds_key_follow_the_form() -> None:
    inst = _inst()
    bound = evidence.parse_evidence(fx.evidence_document(inst, EXPECTED, bound=True).body)
    unbound = evidence.parse_evidence(fx.evidence_document(inst, EXPECTED).body)
    n = nonce.key_binding(EXPECTED, inst.e2e_pubkey)
    assert checks.gpu_nonce(bound, EXPECTED, inst.e2e_pubkey) == n.hex()
    assert (
        checks.gpu_nonce(unbound, EXPECTED, inst.e2e_pubkey) == unbound.quote.report_data[:32].hex()
    )
    assert checks.binds_key(bound, EXPECTED, inst.e2e_pubkey)
    assert checks.binds_key(unbound, EXPECTED, inst.e2e_pubkey)
    other = fx.Instance(label="instance-2")
    assert not checks.binds_key(bound, EXPECTED, other.e2e_pubkey)
    assert not checks.binds_key(unbound, EXPECTED, other.e2e_pubkey)


def test_the_bound_value_is_the_guests_formula() -> None:
    """sek8s ``bind_nonce`` written out: n, the digest's 32 bytes, the two id hashes, the two
    evidence hashes, all raw, then sha256."""
    import hashlib

    n = bytes(range(32))
    load = evidence.Workload("sha256:" + "ab" * 32, "chute-x", "config-y")
    data = (
        n
        + bytes.fromhex("ab" * 32)
        + hashlib.sha256(b"chute-x").digest()
        + hashlib.sha256(b"config-y").digest()
        + hashlib.sha256(b'[{"a": 1}]').digest()
        + hashlib.sha256(b"[]").digest()
    )
    assert checks.bound_value(n, load, '[{"a": 1}]', "[]") == hashlib.sha256(data).digest()


# ------------------------------------------------------------------ each hashed part on its own


@pytest.mark.parametrize(
    "member, value",
    [
        ("workload", fx.workload(image_digest="sha256:" + "cd" * 32)),
        ("workload", fx.workload(chute_id=fx.CHUTE)),  # unchanged: control below
        ("workload", fx.workload(config_id="6f7a8b9c-0d1e-4f2a-8b3c-4d5e6f7a8b9c")),
        ("nvswitch_evidence", "[ ]"),
    ],
)
def test_each_signed_part_changed_alone_fails_i4(member, value) -> None:
    verdict = _run(signed_changes={member: value}, outer_changes={_outer(member): value})
    if value == fx.workload():
        assert verdict.verdict == "pass", _failing(verdict)
        return
    failing = _failing(verdict)
    assert set(failing) <= {"I4", "I7"}, failing
    assert "is not sha256(n ‖ image digest" in failing["I4"]


def test_the_signed_gpu_evidence_text_changed_alone_fails_i4() -> None:
    """The same GPU entries written with other whitespace: the parsed list is equal (I5 holds)
    but the hashed text is not (I4)."""
    inst = _inst()
    gpus = inst.gpu_evidence()
    text = json.dumps(gpus, indent=1)
    verdict = _run(
        inst, signed_changes={"gpu_evidence": text}, outer_changes={"gpu_evidence_raw": text}
    )
    _only(verdict, "I4", FAIL, "is not sha256(n ‖ image digest")


def test_another_chute_in_the_workload_fails_i4_by_name() -> None:
    """A pod of another chute, its quote right for its own workload: I4 names the mismatch."""
    load = fx.workload(chute_id="1" * 8)
    verdict = _run(load=load)
    _only(verdict, "I4", FAIL, checks.WORKLOAD_CHUTE_MISMATCH)


def test_another_launch_config_than_the_listings_fails_i4_by_name() -> None:
    load = fx.workload(config_id="7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d")
    verdict = _run(load=load)
    _only(verdict, "I4", FAIL, checks.WORKLOAD_CONFIG_MISMATCH)


@pytest.mark.parametrize(
    "name, value",
    [
        ("gpu_evidence_raw", "[]"),
        ("nvswitch_evidence_raw", "[ ]"),
        ("workload", fx.workload(config_id="7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d")),
    ],
)
def test_an_outer_copy_changed_alone_fails_i5(name, value) -> None:
    verdict = _run(outer_changes={name: value})
    _only(verdict, "I5", FAIL, f"the entry's {name} is not the signed body's")


def test_the_outer_parsed_gpu_evidence_changed_alone_fails_i5() -> None:
    inst = _inst()
    gpus = inst.gpu_evidence()
    verdict = _run(inst, outer_changes={"gpu_evidence": gpus[:1]})
    assert verdict.checks["I5"].result == FAIL
    assert "other GPU evidence" in verdict.checks["I5"].detail


# ------------------------------------------------------------------ key, nonce, GPU nonce


def test_a_quote_that_binds_another_key_fails_i4() -> None:
    """The listing names another key for the instance than the one the quote was made for."""
    inst = _inst()
    built = fx.evidence_document(inst, EXPECTED, bound=True)
    swapped = dataclasses.replace(inst, label="instance-2")  # same id, another key
    listed = listing.parse_listing(fx.listing_body(swapped), fx.CHUTE)
    verdict = _run(inst, built=built, listed=listed)
    assert verdict.checks["I4"].result == FAIL
    assert "is not sha256(n ‖ image digest" in verdict.checks["I4"].detail


def test_a_replayed_nonce_fails() -> None:
    """Evidence made for another run's nonce, presented to this one."""
    inst = _inst()
    other = nonce.evidence_nonce("ab" * 32, inst.instance_id)
    intel = fx.FakeIntel()
    built = fx.evidence_document(inst, other, intel=intel, bound=True)
    verdict = _run(inst, built=built, intel=intel)
    failing = _failing(verdict)
    assert "is not sha256(n ‖ image digest" in failing["I4"]
    assert "names another nonce" in failing["I5"]
    assert verdict.verdict == "fail"


def test_gpu_evidence_answered_under_reportdata_fails_i7() -> None:
    """NVIDIA asked under REPORTDATA[0:32], not n: I7 fails."""
    inst = _inst()
    intel = fx.FakeIntel()
    built = fx.evidence_document(inst, EXPECTED, intel=intel, bound=True)
    answer = fx.gpu_answer(built, nonce_hex=built.report_data[:32].hex())
    verdict = _run(inst, built=built, intel=intel, gpu=answer)
    _only(verdict, "I7", FAIL)


# ------------------------------------------------------------------ forms


def test_a_body_naming_both_gpu_members_is_refused_as_mixed() -> None:
    inst = _inst()
    verdict = _run(inst, signed_changes={"nvtrust_evidence": json.dumps(inst.gpu_evidence())})
    failing = _failing(verdict)
    assert evidence.FORM_MIXED in failing["I4"] and evidence.FORM_MIXED in failing["I5"]


def test_an_unbound_body_with_a_workload_is_refused_as_mixed() -> None:
    verdict = _run(bound=False, signed_changes={"workload": fx.workload()})
    failing = _failing(verdict)
    assert evidence.FORM_MIXED in failing["I4"] and evidence.FORM_MIXED in failing["I5"]


def test_a_body_naming_no_gpu_member_is_refused_as_unknown() -> None:
    verdict = _run(signed_changes={"gpu_evidence": None})
    assert evidence.FORM_UNKNOWN in _failing(verdict)["I4"]


def test_a_bound_body_without_a_workload_is_refused() -> None:
    verdict = _run(signed_changes={"workload": None}, outer_changes={"workload": None})
    failing = _failing(verdict)
    assert evidence.WORKLOAD_MISSING in failing["I4"]
    assert evidence.WORKLOAD_MISSING in failing["I5"]


def test_an_entry_whose_copies_give_the_other_form_is_refused_as_mixed() -> None:
    """A bound body inside an entry carrying no copies (as an earlier answer would)."""
    verdict = _run(outer_changes={"workload": None, "nvswitch_evidence_raw": None})
    failing = _failing(verdict)
    assert evidence.FORM_MIXED in failing["I4"] and evidence.FORM_MIXED in failing["I5"]


def test_a_malformed_workload_is_refused() -> None:
    load = fx.workload(image_digest="sha256:" + "AB" * 32)
    verdict = _run(signed_changes={"workload": load}, outer_changes={"workload": load})
    assert evidence.WORKLOAD_REFUSED in _failing(verdict)["I4"]


# ------------------------------------------------------------------ the form against the row


def test_a_bound_entry_on_a_row_before_1_6_is_refused() -> None:
    """Only an image of 1.6.0 or later writes the bound form. The quote matches a 1.5.0 row: I4's
    hash holds, and I6 refuses the form."""
    verdict = _run(row=fx.measurement_row(version="1.5.0"), load=fx.workload())
    _only(verdict, "I6", FAIL, evidence.FORM_MISMATCH)


def test_an_unbound_entry_on_a_1_6_row_is_refused() -> None:
    verdict = _run(bound=False, row=fx.measurement_row(version="1.6.0"))
    _only(verdict, "I6", FAIL, evidence.FORM_MISMATCH)


@pytest.mark.parametrize("version", ["1.10.0", "2.0.0", "1.6.0", "1.6.1-rc1"])
def test_later_versions_write_the_bound_form_compared_as_numbers(version) -> None:
    verdict = _run(row=fx.measurement_row(version=version))
    assert verdict.verdict == "pass", (version, _failing(verdict))


@pytest.mark.parametrize("version", ["1.5.9", "1.2.0", "0.9.10"])
def test_earlier_versions_write_the_unbound_form(version) -> None:
    verdict = _run(bound=False, row=fx.measurement_row(version=version))
    assert verdict.verdict == "pass", (version, _failing(verdict))


@pytest.mark.parametrize("version", ["", "1.6", "v1.6.1", "latest", "1.x.0"])
def test_a_row_version_that_cannot_be_read_is_refused(version) -> None:
    for bound in (True, False):
        verdict = _run(bound=bound, row=fx.measurement_row(version=version))
        _only(verdict, "I6", FAIL, evidence.FORM_MISMATCH)


# ------------------------------------------------------------------ NVSwitch evidence


def test_nvswitch_evidence_naming_switches_is_refused_in_i7() -> None:
    switches = json.dumps([{"evidence": base64.b64encode(b"s").decode(), "certificate": "c"}])
    verdict = _run(switch_text=switches)
    _only(verdict, "I7", FAIL, checks.NVSWITCH_UNAPPRAISED)
    assert verdict.gpu is None


def test_nvswitch_evidence_that_is_not_a_list_is_refused() -> None:
    verdict = _run(switch_text='{"x": 1}')
    failing = _failing(verdict)
    assert set(failing) == {"I4", "I5", "I7"}, failing
    assert "nvswitch_evidence is not a JSON list" in failing["I5"]
    assert checks.NVSWITCH_UNAPPRAISED in failing["I7"]


# ------------------------------------------------------------------ the earlier form


def test_the_earlier_form_keeps_its_checks() -> None:
    verdict = _run(bound=False)
    assert verdict.verdict == "pass", _failing(verdict)
    assert verdict.checks["I4"].detail == (
        "REPORTDATA[0:32] binds the expected nonce and the listed key"
    )
    built = fx.evidence_document(_inst(), EXPECTED)
    assert built.gpu_nonce == built.report_data[:32].hex()


def _outer(member: str) -> str:
    return {"gpu_evidence": "gpu_evidence_raw", "nvswitch_evidence": "nvswitch_evidence_raw"}.get(
        member, member
    )


# ------------------------------------------------------------------ values that cannot be read


def test_nvswitch_evidence_null_is_refused() -> None:
    """``null`` is no NVSwitch evidence the guest writes (it writes a list, ``[]`` without
    switches): the signed body is refused, and I7 refuses the entry's copy too."""
    verdict = _run(switch_text="null")
    failing = _failing(verdict)
    assert "nvswitch_evidence is not a JSON list" in failing["I4"]
    assert "nvswitch_evidence is not a JSON list" in failing["I5"]
    assert checks.NVSWITCH_UNAPPRAISED in failing["I7"]
    assert verdict.verdict == "fail"


@pytest.mark.parametrize("config_id", [7, "", "x" * 300, ["k"]])
def test_a_malformed_listed_config_is_a_mismatch_for_that_instance(config_id) -> None:
    verdict = _run(_inst(config_id=config_id))
    _only(verdict, "I4", FAIL, checks.WORKLOAD_CONFIG_MISMATCH)


def test_a_malformed_listed_config_leaves_the_earlier_form_alone() -> None:
    verdict = _run(_inst(config_id=7), bound=False)
    assert verdict.verdict == "pass", _failing(verdict)


def test_an_absurd_row_version_gives_a_verdict_not_an_exception() -> None:
    for bound in (True, False):
        verdict = _run(bound=bound, row=fx.measurement_row(version="9" * 5000 + ".0.0"))
        _only(verdict, "I6", FAIL, evidence.FORM_MISMATCH)


def test_a_one_gpu_blackwell_instance_in_the_bound_form_passes() -> None:
    """One RTX PRO 6000 signing SPT, on an 8-GPU pro_6000 row of VM
    image 1.6.1, NVIDIA asked under n."""
    inst = _inst(arch="BLACKWELL", gpus=1, label="pro6000-instance")
    inst.report = inst.spt_report
    row = fx.measurement_row(
        inst,
        name="8xpro_6000 [synthetic]",
        gpus=8,
        expected_gpus=("pro_6000",),
        version=fx.BOUND_VERSION,
    )
    verdict = _run(inst, row=row)
    assert verdict.verdict == "pass", _failing(verdict)
    assert verdict.gpu is not None and verdict.gpu.mode == "nvle" and verdict.gpu.shared_vm
    assert verdict.gpu.nonce == nonce.key_binding(EXPECTED, inst.e2e_pubkey).hex()


def test_without_a_listed_key_i7_takes_i1s_result_in_the_bound_form() -> None:
    """The instance is not in the listing: I1 fails, and I7 has no n to ask NVIDIA under."""
    inst = _inst()
    other = fx.Instance(instance_id="9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a", label="instance-9")
    listed = listing.parse_listing(fx.listing_body(other), fx.CHUTE)
    verdict = _run(inst, listed=listed)
    assert verdict.checks["I1"].result == FAIL
    assert verdict.checks["I7"].result == verdict.checks["I1"].result
    assert "no listed key gives the GPU nonce" in verdict.checks["I7"].detail
