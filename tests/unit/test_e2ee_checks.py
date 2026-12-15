"""The parsers and the instance checks I1-I8 of ``chutes_sandboxes.e2ee``, each passing and
failing, from synthetic fixtures (``tests/fakes/e2ee.py``): the model list, instance listings,
nonces, the evidence document v1 and its TDX quote, Chutes' measurement list as fetched for a run
(Chutes' live list, recorded, not pinned), NVIDIA's verdict on the GPUs checked in this process
(synthetic NRAS answers signed by a test key, ``tests/fakes/nras.py``), and the per-instance
verdict that admits an instance only when I1-I7 all pass. Intel's real DCAP verification of I3 is
``test_e2ee_hardware.py``'s."""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import hashlib
import json
import re
import struct
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from chutes_sandboxes.e2ee import checks, listing, measurements, nonce, nras
from chutes_sandboxes.e2ee.checks import FAIL, PASS, UNPROVEN, verify_instance
from chutes_sandboxes.e2ee.evidence import EvidenceError, parse_evidence, parse_tdx_quote
from chutes_sandboxes.trust import MissingExtra
from tests.fakes import e2ee as fx
from tests.fakes import nras as fake_nras
from tests.fakes import tee

EXPECTED = nonce.evidence_nonce(fx.SESSION_SHA256, fx.Instance().instance_id)


def _entry(**kw):
    return listing.model_entry(fx.model_list_body(**kw), kw.get("model", fx.MODEL))


def _listing(*instances, chute_id: str = fx.CHUTE):
    return listing.parse_listing(fx.listing_body(*(instances or (fx.Instance(),))), chute_id)


def _measurements(*rows, via: str = "direct"):
    return measurements.parse_measurements(fx.measurements_body(*rows), via=via)


def _run(
    inst: fx.Instance | None = None,
    *,
    built: fx.Built | None = None,
    intel: fx.FakeIntel | None = None,
    model=None,
    listed=None,
    requested: str | None = None,
    expected: str = EXPECTED,
    collateral=fx.COLLATERAL,
    measured="default",
    gpu="default",
    policy="test",
    **evidence_kw,
):
    inst = inst or fx.Instance()
    intel = intel or fx.FakeIntel()
    built = built or fx.evidence_document(inst, expected, intel=intel, **evidence_kw)
    if gpu == "default":
        gpu = fx.gpu_answer(built)
    return verify_instance(
        model=model or _entry(),
        listing=listed or _listing(inst),
        instance_id=inst.instance_id,
        evidence_body=built.body,
        requested_nonce=requested or expected,
        expected_nonce=expected,
        collateral=collateral,
        measurements=_measurements() if measured == "default" else measured,
        gpu=gpu,
        at=fx.AT,
        verify_quote=intel,
        nvidia_policy=fake_nras.test_policy() if policy == "test" else policy,
    )


def _only(verdict, id: str, result: str, needle: str = "") -> None:
    """``id`` is ``result`` (its detail containing ``needle``) and every other check passes."""
    got = {k: c.result for k, c in verdict.checks.items()}
    assert got[id] == result, (id, verdict.checks[id])
    assert needle in verdict.checks[id].detail, verdict.checks[id].detail
    others = {k: v for k, v in got.items() if k != id}
    assert set(others.values()) == {PASS}, verdict.checks


# ------------------------------------------------------------------ the whole verdict


def test_an_instance_whose_evidence_is_right_passes_i1_to_i7() -> None:
    verdict = _run()
    assert verdict.verdict == "pass" and verdict.admitted
    assert {k: c.result for k, c in verdict.checks.items()} == dict.fromkeys(
        checks.INSTANCE_CHECKS, PASS
    )
    assert verdict.tcb_status == "UpToDate" and verdict.gpu_count == fx.GPU_COUNT
    assert verdict.measurement == {
        "name": "tdx-h200x8",
        "version": "1.2.0",
        "fingerprint": "fp-tdx-h200x8",
    }
    # NVIDIA's answer, checked here under the policy's ppcie-per-gpu rule: the record is the shared
    # module's form.
    assert verdict.checks["I7"].detail.startswith(
        "8 GPUs (row 'tdx-h200x8' has 8); GPU verdict by NVIDIA (NRAS), its tokens checked "
        "against NVIDIA's key set: NRAS's verdict on 8 GPUs verifies (claims 3.0, overall true"
    )
    assert verdict.gpu is not None and verdict.gpu.record() == {
        "verifier": "nras",
        "mode": "ppcie-per-gpu",
        "expected_gpu_count": 8,
        "switch_evidence": "absent",
        "claims_version": "3.0",
        "policy_sha256": "52db81ae2eee2a4a35910d1e1b946b628a2ec4c3fdf827f3a06fae81e02cce1e",
        "token_kid": fake_nras.KID,
    }
    assert verdict.collateral == {
        "tcb_info": {
            "issue_date": "2026-11-08T00:58:05Z",
            "next_update": "2026-12-08T00:58:05Z",
            "evaluation_data_number": 20,
        },
        "qe_identity": {
            "issue_date": "2026-11-08T00:53:00Z",
            "next_update": "2026-12-08T00:53:00Z",
            "evaluation_data_number": 20,
        },
    }


def test_the_outcome_is_the_designs_evidence_fields() -> None:
    built = fx.evidence_document(fx.Instance(), EXPECTED, intel=(intel := fx.FakeIntel()))
    outcome = _run(built=built, intel=intel).outcome()
    assert set(outcome) == {
        "verdict",
        "checks",
        "quote_sha256",
        "tcb_status",
        "collateral",
        "measurement",
        "gpu_count",
        "gpu",
        "detail",
    }
    assert outcome["checks"] == dict.fromkeys(("I1", "I2", "I3", "I4", "I5", "I6", "I7"), "pass")
    assert outcome["gpu"]["mode"] == "ppcie-per-gpu"
    assert outcome["gpu"]["token_kid"] == fake_nras.KID
    assert outcome["quote_sha256"] == hashlib.sha256(built.quote).hexdigest()
    json.dumps(outcome)  # recordable as it is


def test_a_failing_check_fails_the_instance_even_beside_an_unproven_one() -> None:
    verdict = _run(collateral=None, requested="0" * 64)
    assert verdict.checks["I3"].result == UNPROVEN and verdict.checks["I2"].result == FAIL
    assert verdict.verdict == "fail" and not verdict.admitted
    assert verdict.detail.startswith("I2: ")


def test_only_unproven_checks_leave_the_instance_unavailable_not_admitted() -> None:
    verdict = _run(collateral=None)
    assert verdict.verdict == "unavailable" and not verdict.admitted
    assert verdict.detail.startswith("I3: no DCAP collateral")


@pytest.mark.parametrize(
    "body",
    [b"not json", b"{}", b'{"quote": "!!"}', json.dumps({"quote": "AAAA"}).encode()],
)
def test_an_unparseable_evidence_document_fails_every_evidence_check(body: bytes) -> None:
    built = fx.Built(body, b"", [], bytes(64))
    verdict = _run(built=built, gpu=None)
    assert verdict.verdict == "fail" and verdict.checks["I1"].result == PASS
    for id in checks.INSTANCE_CHECKS[1:]:
        assert verdict.checks[id].result == FAIL
        assert "the evidence document is refused" in verdict.checks[id].detail
    assert verdict.quote_sha256 is None and verdict.gpu_count is None


# ------------------------------------------------------------------ I1 listing


def test_i1_fails_for_a_listing_of_another_chute() -> None:
    verdict = _run(listed=_listing(fx.Instance(), chute_id="ffffffff-0000-4000-8000-000000000000"))
    _only(verdict, "I1", FAIL, "not the model's chute")


def test_i1_and_i4_fail_for_an_instance_not_in_the_listing() -> None:
    verdict = _run(listed=_listing(fx.Instance(instance_id="another-instance", label="x")))
    assert (
        verdict.checks["I1"].result == FAIL
        and "not in the recorded listing" in verdict.checks["I1"].detail
    )
    assert verdict.checks["I4"].result == FAIL and verdict.verdict == "fail"


def test_i1_fails_when_the_evidence_names_another_instance() -> None:
    _only(_run(instance_id="someone-else"), "I1", FAIL, "names instance someone-else")
    assert _run(instance_id=fx.Instance().instance_id).verdict == "pass"


def test_i1_fails_when_the_model_list_names_no_chute() -> None:
    model = listing.ModelEntry(fx.MODEL, None, True, None)
    _only(_run(model=model), "I1", FAIL, "names no chute")


# ------------------------------------------------------------------ I2 nonce


def test_i2_fails_for_evidence_requested_with_another_nonce() -> None:
    _only(_run(requested="f" * 64), "I2", FAIL, "another nonce")


def test_i2_fails_for_a_malformed_expected_nonce() -> None:
    assert checks.check_nonce("ABC", "ABC").result == FAIL
    assert checks.check_nonce(EXPECTED.upper(), EXPECTED.upper()).result == FAIL


# ------------------------------------------------------------------ I3 hardware


def test_i3_fails_for_a_debug_td_before_any_verifier_runs() -> None:
    debug = bytes([0x01, 0, 0, 0x10, 0, 0, 0, 0])
    _only(_run(td_attributes=debug), "I3", FAIL, "DEBUG set")
    quote = parse_tdx_quote(
        tee.tdx_quote(
            report_data=bytes(64), mrtd="0" * 96, rtmrs=["0" * 96] * 4, td_attributes=debug
        )
    )

    def never(*_a, **_k):
        raise AssertionError("the verifier ran for a debug TD")

    check, status = checks.check_hardware(quote, None, at=fx.AT, verify_quote=never)
    assert check.result == FAIL and status is None


def test_i3_fails_for_a_quote_intel_refuses() -> None:
    inst = fx.Instance()
    built = fx.evidence_document(inst, EXPECTED)  # FakeIntel did not issue it
    _only(_run(inst, built=built), "I3", FAIL, "Intel DCAP refuses the quote")


def test_i3_fails_when_the_tdx_policy_refuses_the_tcb() -> None:
    verdict = _run(intel=fx.FakeIntel(status="OutOfDate", policy_passes=False))
    _only(
        verdict, "I3", FAIL, "the TDX policy refuses the quote: tcb_status (TCB status=OutOfDate)"
    )
    assert verdict.tcb_status == "OutOfDate"


def test_i3_is_unproven_without_collateral_or_with_collateral_intel_cannot_use() -> None:
    _only(_run(collateral=None), "I3", UNPROVEN, "no DCAP collateral")
    _only(
        _run(collateral={"other": 1}),
        "I3",
        UNPROVEN,
        "could not judge the quote at 2026-11-08T12:00:00Z",
    )


def test_i3_needs_a_timezone_aware_instant() -> None:
    quote = parse_tdx_quote(
        tee.tdx_quote(report_data=bytes(64), mrtd="0" * 96, rtmrs=["0" * 96] * 4)
    )
    with pytest.raises(ValueError, match="timezone-aware"):
        checks.check_hardware(
            quote, fx.COLLATERAL, at=dt.datetime(2026, 11, 8), verify_quote=fx.FakeIntel()
        )


def test_i3_without_the_extra_is_an_input_error_not_a_verdict(monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "chutes_attest", None)
    quote = parse_tdx_quote(
        tee.tdx_quote(report_data=bytes(64), mrtd="0" * 96, rtmrs=["0" * 96] * 4)
    )
    with pytest.raises(MissingExtra, match=r"chutes-sandboxes\[e2ee\]"):
        checks.check_hardware(quote, fx.COLLATERAL, at=fx.AT)
    with pytest.raises(MissingExtra):
        checks.offline_quote_verifier()


# ------------------------------------------------------------------ I4 key binding


def test_i4_fails_when_the_quote_binds_another_nonce() -> None:
    inst = fx.Instance()
    report = fx.report_data(inst, "d" * 64)
    _only(_run(inst, report=report), "I4", FAIL, "is not sha256(nonce + e2e_pubkey)")


def test_i4_fails_when_the_quote_binds_another_key_than_the_listed_one() -> None:
    inst = fx.Instance()
    impostor = fx.Instance(label="impostor-key")  # same instance id, another listed key
    verdict = _run(inst, listed=_listing(impostor))
    _only(verdict, "I4", FAIL, "is not sha256(nonce + e2e_pubkey)")


def test_i4_binds_the_listed_key_text_exactly() -> None:
    inst = fx.Instance()
    quote = parse_tdx_quote(
        tee.tdx_quote(
            report_data=fx.report_data(inst, EXPECTED), mrtd=fx.MRTD, rtmrs=fx.RUNTIME_RTMRS
        )
    )
    assert checks.check_key_binding(quote, EXPECTED, inst.e2e_pubkey).result == PASS
    raw = hashlib.sha256((EXPECTED + inst.e2e_pubkey).encode()).digest()
    assert quote.report_data[:32] == raw == nonce.key_binding(EXPECTED, inst.e2e_pubkey)
    # The hex nonce's case matters: Chutes hashes the text it was given.
    assert checks.check_key_binding(quote, EXPECTED.upper(), inst.e2e_pubkey).result == FAIL


# ------------------------------------------------------------------ I5 responder


def test_i5_fails_when_reportdata_binds_another_certificate() -> None:
    inst = fx.Instance()
    other = fx.Instance(label="other-cert")
    _only(_run(inst, certificate=other.certificate), "I5", FAIL, "REPORTDATA[32:64]")


def test_i5_fails_without_the_key_possession_signature() -> None:
    _only(_run(signed=False), "I5", FAIL, "no key-possession signature")


def test_i5_fails_for_a_signature_by_another_key() -> None:
    _only(_run(signing_key=fx.Instance(label="other-signer").key), "I5", FAIL, "does not verify")


def test_i5_fails_for_an_attested_body_with_another_quote_or_gpu_evidence() -> None:
    inst = fx.Instance()
    intel = fx.FakeIntel()
    other = fx.evidence_document(inst, "c" * 64)
    attested = {
        "evidence": {
            "tdx_quote": fx.b64(other.quote),
            "nvtrust_evidence": json.dumps(inst.gpu_evidence()),
        },
        "nonce": EXPECTED,
    }
    built = fx.evidence_document(inst, EXPECTED, intel=intel, attested=attested)
    _only(_run(inst, built=built, intel=intel), "I5", FAIL, "carries another quote")
    first = fx.evidence_document(inst, EXPECTED, intel=intel)
    attested = {
        "evidence": {
            "tdx_quote": fx.b64(first.quote),
            "nvtrust_evidence": json.dumps(inst.gpu_evidence(1)),
        },
        "nonce": EXPECTED,
    }
    built = fx.evidence_document(inst, EXPECTED, intel=intel, attested=attested)
    _only(_run(inst, built=built, intel=intel), "I5", FAIL, "carries other GPU evidence")


def _attested(inst: fx.Instance, quote: bytes, **extra) -> dict:
    gpus = json.dumps(inst.gpu_evidence())
    return {"evidence": {"tdx_quote": fx.b64(quote), "nvtrust_evidence": gpus}, **extra}


@pytest.mark.parametrize(
    ("extra", "needle"),
    [({"nonce": "e" * 64}, "names another nonce"), ({}, "names no nonce")],
)
def test_i5_fails_when_the_signed_attested_body_does_not_name_the_expected_nonce(
    extra, needle
) -> None:
    """The signed body's nonce must equal the derived nonce, so evidence the attestation service
    produced for another request cannot stand in."""
    inst = fx.Instance()
    intel = fx.FakeIntel()
    quote = fx.evidence_document(inst, EXPECTED, intel=intel).quote
    built = fx.evidence_document(
        inst, EXPECTED, intel=intel, attested=_attested(inst, quote, **extra)
    )
    _only(_run(inst, built=built, intel=intel), "I5", FAIL, needle)


@pytest.mark.parametrize(
    "attested_bytes",
    [
        b"not json",
        b'{"evidence": {}}',
        b'{"evidence": {"tdx_quote": "AAAA", "nvtrust_evidence": 5}}',
    ],
)
def test_i5_fails_for_a_signed_attested_body_it_cannot_read(attested_bytes: bytes) -> None:
    _only(_run(attested_bytes=attested_bytes), "I5", FAIL, "the signed attested body is refused")


def test_i5_reads_the_quote_the_signed_body_names_quote_as_vm_version_1_5_0_writes_it() -> None:
    """In the E0 bodies, a 1.5.0 instance's attestation proxy names the quote ``quote`` in the
    signed body, a 1.4.1 one ``tdx_quote``. Both are read; the check says which."""
    for field in ("tdx_quote", "quote"):
        verdict = _run(quote_field=field)
        assert verdict.verdict == "pass", verdict.checks
        assert verdict.checks["I5"].detail.endswith(
            f"with the same quote (as {field}) and GPU evidence"
        )


@pytest.mark.parametrize(
    ("evidence", "needle"),
    [
        ({"tdx_quote": "QUFBQQ==", "quote": "QUFBQQ==", "nvtrust_evidence": "[]"}, "both"),
        ({"nvtrust_evidence": "[]"}, "names no quote (tdx_quote or quote)"),
        ({"quote": 5, "nvtrust_evidence": "[]"}, "the attested quote (quote): base64 text"),
    ],
)
def test_the_signed_body_names_its_quote_exactly_once(evidence, needle) -> None:
    from chutes_sandboxes.e2ee.evidence import parse_attested_body

    body = json.dumps({"evidence": evidence, "nonce": EXPECTED}).encode()
    with pytest.raises(EvidenceError, match=re.escape(needle)) as exc:
        parse_attested_body(body)
    assert exc.value.code == "attested_body_refused"
    _only(_run(attested_bytes=body), "I5", FAIL, needle)


def test_the_evidence_documents_tee_type_is_tdx_or_absent() -> None:
    inst = fx.Instance()
    assert (
        parse_evidence(fx.evidence_document(inst, EXPECTED, tee_type="tdx").body).tee_type == "tdx"
    )
    assert parse_evidence(fx.evidence_document(inst, EXPECTED).body).tee_type is None
    with pytest.raises(EvidenceError, match="tee_type 'sev-snp' is not read") as exc:
        parse_evidence(fx.evidence_document(inst, EXPECTED, tee_type="sev-snp").body)
    assert exc.value.code == "quote_refused"


def test_i5_fails_for_a_certificate_that_is_not_der_or_not_rsa() -> None:
    inst = fx.Instance()
    verdict = _run(inst, certificate=b"not a certificate")
    assert (
        verdict.checks["I5"].result == FAIL
        and "not a DER certificate" in verdict.checks["I5"].detail
    )
    key = tee.p384_key("e2ee-ec")
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "ec")])
    cert = tee.der(
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(tee.NOT_BEFORE)
        .not_valid_after(tee.NOT_AFTER)
        .sign(key, hashes.SHA256())
    )
    intel = fx.FakeIntel()
    report = fx.report_data(inst, EXPECTED, certificate=cert)
    built = fx.evidence_document(inst, EXPECTED, intel=intel, report=report, certificate=cert)
    _only(_run(inst, built=built, intel=intel), "I5", FAIL, "not RSA")
    assert isinstance(key, ec.EllipticCurvePrivateKey)


# ------------------------------------------------------------------ I6 measurement


@pytest.mark.parametrize(
    "change",
    [
        {"mrtd": "C0" * 48},
        {"rtmrs": [*fx.RUNTIME_RTMRS[:3], "0" * 96]},  # a boot quote's RTMR3, not the runtime row's
        {"rtmrs": ["C0" * 48, *fx.RUNTIME_RTMRS[1:]]},
    ],
)
def test_i6_fails_for_an_mrtd_or_rtmr_no_row_has(change) -> None:
    verdict = _run(**change)
    got = {k: c.result for k, c in verdict.checks.items()}
    assert (
        got.pop("I6") == FAIL and "match no row of the recorded list" in verdict.checks["I6"].detail
    )
    assert got.pop("I7") == UNPROVEN  # no row, so no GPU count to compare
    assert set(got.values()) == {PASS} and verdict.verdict == "fail"


def test_i6_is_unproven_without_a_list_and_an_empty_list_is_refused_as_none() -> None:
    """A failed fetch, or a malformed or empty list, leaves the run without a list
    (it stops as unavailable before any trial)."""
    verdict = _run(measured=None)
    got = {k: c.result for k, c in verdict.checks.items()}
    assert got.pop("I6") == UNPROVEN and got.pop("I7") == UNPROVEN  # no row, no GPU rule
    assert set(got.values()) == {PASS} and verdict.verdict == "unavailable"
    with pytest.raises(measurements.MeasurementListError) as exc:
        measurements.parse_measurements(b"[]", via="direct")
    assert exc.value.code == "measurements_empty"


def test_i6_matches_case_insensitively_and_names_the_first_matching_row() -> None:
    row = fx.measurement_row(name="lower")
    row["mrtd"] = row["mrtd"].lower()
    row["runtime_rtmrs"] = {k.lower(): v.lower() for k, v in row["runtime_rtmrs"].items()}
    second = fx.measurement_row(name="second")
    unrelated = dict(fx.measurement_row(name="unrelated"), mrtd="EE" * 48)
    verdict = _run(measured=_measurements(unrelated, row, second, via="direct"))
    assert verdict.verdict == "pass" and verdict.measurement["name"] == "lower"
    assert "via direct" in verdict.checks["I6"].detail


# ------------------------------------------------------------------ I7 GPU


def _i7(inst: fx.Instance, built: fx.Built, intel: fx.FakeIntel, gpu, **kw):
    """I7 alone: the run's other checks pass (asserted), I7 is returned."""
    verdict = _run(inst, built=built, intel=intel, gpu=gpu, **kw)
    others = {k: c.result for k, c in verdict.checks.items() if k != "I7"}
    assert set(others.values()) == {PASS}, verdict.checks
    return verdict.checks["I7"]


def _built(**kw):
    inst = fx.Instance()
    intel = fx.FakeIntel()
    return inst, intel, fx.evidence_document(inst, EXPECTED, intel=intel, **kw)


def test_i7_passes_for_exactly_the_rows_gpus_and_records_the_count() -> None:
    """The ``ppcie-per-gpu`` rule: a Protected-PCIe set is the whole baseboard, so the evidence
    carries exactly the row's ``gpu_count`` GPUs."""
    inst, intel, built = _built()
    check = _i7(inst, built, intel, fx.gpu_answer(built))
    assert check.result == PASS and "8 GPUs (row 'tdx-h200x8' has 8)" in check.detail
    assert "mode ppcie-per-gpu: 8 HOPPER GPUs signing PPCIE and 0xaa, the row's 8" in check.detail
    assert check.detail.endswith("distinct device certificates, switch evidence absent")
    assert _run(inst, built=built, intel=intel).gpu_count == 8


def test_i7_fails_for_fewer_gpus_than_the_row_under_the_users_rule() -> None:
    """Evidence covering fewer GPUs than the row fails: the GPUs between which the Protected-PCIe
    setup goes unchecked are the whole set."""
    inst = fx.Instance()
    intel = fx.FakeIntel()
    built = fx.evidence_document(inst, EXPECTED, intel=intel, gpus=inst.gpu_evidence(1))
    check = _i7(inst, built, intel, fx.gpu_answer(built))
    assert check.result == FAIL
    assert "the evidence carries 1 GPUs, not the expected 8" in check.detail


@pytest.mark.parametrize(
    ("gpus", "needle", "result"),
    [
        ([], "carries no GPU", FAIL),
        ("nine", "the evidence has 9 GPUs; row 'tdx-h200x8' has 8", FAIL),
        ("blackwell", "is 'BLACKWELL', none of the GPU types ['h200'] of row 'tdx-h200x8'", FAIL),
        ("no-arch", "GPU 0 names no architecture", FAIL),
        (
            "unknown-arch",
            "architecture 'AMPERE' has no GPU rule (HOPPER: ppcie-per-gpu, BLACKWELL: nvle)",
            FAIL,
        ),
        ("bad-report", "carries no base64 report", FAIL),
    ],
)
def test_i7_refuses_gpu_evidence_the_row_does_not_cover(gpus, needle, result) -> None:
    inst = fx.Instance()
    intel = fx.FakeIntel()
    entries = {
        "nine": lambda: inst.gpu_evidence(fx.ROW_GPU_COUNT + 1),
        "blackwell": lambda: inst.gpu_evidence(arch="BLACKWELL"),
        "no-arch": lambda: [
            {k: v for k, v in g.items() if k != "arch"} for g in inst.gpu_evidence()
        ],
        "unknown-arch": lambda: inst.gpu_evidence(arch="AMPERE"),
        "bad-report": lambda: [dict(g, evidence="not base64!") for g in inst.gpu_evidence()],
    }
    chosen = entries[gpus]() if isinstance(gpus, str) else gpus
    built = fx.evidence_document(inst, EXPECTED, intel=intel, gpus=chosen)
    check = _i7(inst, built, intel, None)
    assert check.result == result and needle in check.detail, check


def test_i7_maps_architectures_case_insensitively_and_the_rule_names_them_exactly() -> None:
    """The row check maps ``arch`` to the row's GPU types case-insensitively; the GPU rule is then
    chosen by exactly ``HOPPER`` or ``BLACKWELL``, the names NVIDIA's evidence carries."""
    inst = fx.Instance()
    intel = fx.FakeIntel()
    built = fx.evidence_document(inst, EXPECTED, intel=intel, gpus=inst.gpu_evidence(arch="Hopper"))
    check = _i7(inst, built, intel, fx.gpu_answer(built))
    assert check.result == FAIL
    assert "no GPU rule takes architecture 'Hopper' (HOPPER: ppcie-per-gpu" in check.detail
    rows = _measurements(fx.measurement_row(expected_gpus=("pro_6000",), name="pro"))
    built = fx.evidence_document(
        inst, EXPECTED, intel=intel, gpus=inst.gpu_evidence(arch="Blackwell")
    )
    check = _i7(inst, built, intel, fx.gpu_answer(built), measured=rows)
    assert check.result == FAIL and "no GPU rule takes architecture 'Blackwell'" in check.detail
    assert checks.ARCHITECTURE_GPUS["HOPPER"] >= {"h100", "h200", "h20"}
    assert checks.ARCHITECTURE_GPUS["BLACKWELL"] >= {"b200", "b300"}


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        ({"status": None}, "NRAS gave no answer (no answer within 120 s)"),
        ({"status": 502}, "NRAS answered HTTP 502"),
        ({"keys": None}, "no NRAS key set is recorded"),
    ],
)
def test_i7_is_unproven_without_an_answer_or_a_key_set(change, needle) -> None:
    inst, intel, built = _built()
    answer = fx.gpu_answer(built)
    if "keys" in change:
        answer = dataclasses.replace(answer, keys=None)
    else:
        answer = fx.gpu_answer(built, **change)
    check = _i7(inst, built, intel, answer)
    assert check.result == UNPROVEN and needle in check.detail
    assert _i7(inst, built, intel, None).detail == "8 GPUs and no NVIDIA answer recorded for them"


def _another_nonce(built: fx.Built):
    return fake_nras.answer_for(built.gpu_evidence, "a" * 64)


def _other_gpus(built: fx.Built):
    other = fx.Instance(label="instance-2").gpu_evidence()
    return fake_nras.answer_for(other, built.report_data[:32].hex())


def _zero_digests(built: fx.Built):
    digests = {f"GPU-{i}": ["DIGEST", ["SHA-256", "0" * 64]] for i in range(8)}
    return fx.gpu_answer(built, submods=digests)


@pytest.mark.parametrize(
    ("answer", "needle"),
    [
        (_another_nonce, "the recorded NRAS request is not these GPUs' evidence under"),
        (_other_gpus, "the recorded NRAS request is not these GPUs' evidence under"),
        (
            lambda b: fx.gpu_answer(b, overall={"x-nvidia-overall-att-result": False}),
            "gpu overall token: x-nvidia-overall-att-result is not True",
        ),
        (
            lambda b: fx.gpu_answer(b, overall={"x-nvidia-ver": "2.0"}),
            "x-nvidia-ver is '2.0', not 3.0",
        ),
        (lambda b: fx.gpu_answer(b, overall={"eat_nonce": "b" * 64}), "eat_nonce is missing"),
        (
            lambda b: fx.gpu_answer(b, device_for={3: {"measres": "fail"}}),
            "GPU-3: measres does not satisfy the appraisal policy",
        ),
        (
            lambda b: fx.gpu_answer(b, device={"x-nvidia-attestation-warning": "RIM expired"}),
            "NRAS attached an attestation warning",
        ),
        (lambda b: fx.gpu_answer(b, answered_at=fake_nras.EXP), "token has expired"),
        (
            lambda b: fx.gpu_answer(b, names=[f"GPU-{i}" for i in range(7)]),
            "gpu detached token keys are not GPU-0..7",
        ),
        (
            lambda b: fx.gpu_answer(b, overall={"iss": "https://x"}, device={"iss": "https://x"}),
            "the overall token's issuer is not https://nras.attestation.nvidia.com",
        ),
        (_zero_digests, "the overall token's digest of GPU-0 is not its token's"),
        (
            lambda b: fx.gpu_answer(b, keys=fake_nras.jwks_body(fake_nras.jwk(kid="another"))),
            "no key for kid 'chutes-sandboxes-test-nras-kid-not-nvidia'",
        ),
    ],
)
def test_i7_fails_for_an_answer_that_does_not_verify_for_this_evidence(answer, needle) -> None:
    inst, intel, built = _built()
    check = _i7(inst, built, intel, answer(built))
    assert check.result == FAIL and needle in check.detail, check.detail


def test_i7_fails_under_the_packaged_policy_for_a_key_nvidia_did_not_issue() -> None:
    """The test key verifies only under the test anchor: the packaged policy (NVIDIA's NRAS
    intermediates 004 and 005) refuses it."""
    inst, intel, built = _built()
    check = _i7(inst, built, intel, fx.gpu_answer(built), policy=None)
    assert check.result == FAIL and "reaches no pinned anchor" in check.detail


def _first_gpu_report(report):
    def make(index: int) -> bytes:
        return report() if index == 0 else fake_nras.spdm_report(label=f"gpu-{index}")

    return make


@pytest.mark.parametrize(
    ("report", "needle"),
    [
        (lambda: fake_nras.spdm_report(feature_flag=0), "GPU 0 does not sign FEATURE_FLAG PPCIE"),
        (lambda: fake_nras.spdm_report(feature_flag=None), "does not sign FEATURE_FLAG PPCIE"),
        (
            lambda: fake_nras.spdm_report(opaque_data_version=None),
            "GPU 0 signs no OPAQUE_DATA_VERSION >= 1",
        ),
        (lambda: fake_nras.spdm_report(status=0), "does not sign PROTECTED_PCIE_STATUS aa"),
        (
            lambda: fake_nras.spdm_report(feature_flag=7),
            "a GPU report is refused: FEATURE_FLAG 7 is not a known multi-GPU mode",
        ),
    ],
)
def test_i7_fails_for_gpus_that_do_not_sign_protected_pcie_mode(report, needle) -> None:
    inst = fx.Instance()
    intel = fx.FakeIntel()
    gpus = fake_nras.gpu_evidence(inst.label, 8, report=_first_gpu_report(report))
    built = fx.evidence_document(inst, EXPECTED, intel=intel, gpus=gpus)
    check = _i7(inst, built, intel, fx.gpu_answer(built))
    assert check.result == FAIL and needle in check.detail, check.detail


def test_i7_fails_for_two_gpus_with_one_certificate() -> None:
    inst = fx.Instance()
    intel = fx.FakeIntel()
    gpus = inst.gpu_evidence()
    gpus[1] = dict(gpus[1], certificate=gpus[0]["certificate"])
    built = fx.evidence_document(inst, EXPECTED, intel=intel, gpus=gpus)
    check = _i7(inst, built, intel, fx.gpu_answer(built))
    assert check.result == FAIL and "repeats a device certificate" in check.detail


# ------------------------------------------------------------- I7 for Blackwell sets (nvle)
# The GPU rule is chosen by the GPUs' architecture; BLACKWELL sets take the
# policy's nvle rule with the row's count and distinct device certificates. These are synthetic
# (tests/fakes/nras.py's MPT reports).


def _b300_rows(*expected: str) -> measurements.MeasurementList:
    return _measurements(fx.measurement_row(name="tdx-b300x8", expected_gpus=expected or ("b300",)))


def _blackwell(gpus=None):
    inst = fx.Instance(arch="BLACKWELL")
    intel = fx.FakeIntel()
    return inst, intel, fx.evidence_document(inst, EXPECTED, intel=intel, gpus=gpus)


def test_i7_passes_a_blackwell_set_signing_mpt_under_nvle() -> None:
    inst, intel, built = _blackwell()
    verdict = _run(inst, built=built, intel=intel, measured=_b300_rows())
    assert {k: c.result for k, c in verdict.checks.items()} == dict.fromkeys(
        checks.INSTANCE_CHECKS, PASS
    ), verdict.checks
    assert "8 GPUs (row 'tdx-b300x8' has 8)" in verdict.checks["I7"].detail
    assert verdict.checks["I7"].detail.endswith(
        "mode nvle: 8 BLACKWELL GPUs signing MPT (not 0xaa), the row's 8, distinct device "
        "certificates, switch evidence absent"
    )
    assert verdict.gpu is not None and verdict.gpu.page_text == nras.PAGE_TEXTS["nvle"]
    assert verdict.outcome()["gpu"]["mode"] == "nvle"
    assert verdict.outcome()["gpu"]["expected_gpu_count"] == 8


def _blackwell_first(report):
    def make(index: int) -> bytes:
        if index == 0:
            return report()
        return fake_nras.spdm_report(feature_flag=fake_nras.MPT, status=None, label=f"gpu-{index}")

    return make


@pytest.mark.parametrize(
    ("report", "needle"),
    [
        (
            lambda: fake_nras.spdm_report(feature_flag=0, status=None),
            "multi-GPU mode nvle refused: GPU 0 does not sign FEATURE_FLAG MPT",
        ),
        (
            lambda: fake_nras.spdm_report(status=None),
            "multi-GPU mode nvle refused: GPU 0 does not sign FEATURE_FLAG MPT",
        ),
        (
            lambda: fake_nras.spdm_report(feature_flag=None, status=None),
            "multi-GPU mode nvle refused: GPU 0 does not sign FEATURE_FLAG MPT",
        ),
        (
            lambda: fake_nras.spdm_report(
                feature_flag=fake_nras.MPT, opaque_data_version=None, status=None
            ),
            "multi-GPU mode nvle refused: GPU 0 signs no OPAQUE_DATA_VERSION >= 1",
        ),
        (
            lambda: fake_nras.spdm_report(feature_flag=fake_nras.MPT),
            "multi-GPU mode nvle refused: GPU 0 signs PROTECTED_PCIE_STATUS aa",
        ),
    ],
    ids=["spt", "ppcie", "no-flag", "no-version", "status-aa"],
)
def test_i7_fails_a_blackwell_set_with_a_gpu_in_another_mode(report, needle) -> None:
    gpus = fake_nras.gpu_evidence(
        "instance-1", 8, arch="BLACKWELL", report=_blackwell_first(report)
    )
    inst, intel, built = _blackwell(gpus)
    check = _i7(inst, built, intel, fx.gpu_answer(built), measured=_b300_rows())
    assert check.result == FAIL and needle in check.detail, check.detail


def test_i7_fails_a_blackwell_set_short_of_the_rows_count() -> None:
    inst, intel, built = _blackwell(fx.Instance(arch="BLACKWELL").gpu_evidence(7))
    check = _i7(inst, built, intel, fx.gpu_answer(built), measured=_b300_rows())
    assert check.result == FAIL
    assert "multi-GPU mode nvle refused: the evidence carries 7 GPUs, not the expected 8" in (
        check.detail
    )


def test_i7_fails_a_blackwell_set_with_two_gpus_on_one_certificate() -> None:
    gpus = fx.Instance(arch="BLACKWELL").gpu_evidence()
    gpus[3] = dict(gpus[3], certificate=gpus[0]["certificate"])
    inst, intel, built = _blackwell(gpus)
    check = _i7(inst, built, intel, fx.gpu_answer(built), measured=_b300_rows())
    assert check.result == FAIL and "repeats a device certificate" in check.detail


def test_i7_fails_protected_pcie_gpus_labelled_blackwell() -> None:
    """Hopper Protected-PCIe reports named BLACKWELL take the nvle rule, and fail it."""
    gpus = fx.Instance().gpu_evidence(arch="BLACKWELL")
    gpus = [
        dict(g, evidence=base64.b64encode(fake_nras.spdm_report(label=f"h-{i}")).decode())
        for i, g in enumerate(gpus)
    ]
    inst, intel, built = _blackwell(gpus)
    check = _i7(inst, built, intel, fx.gpu_answer(built), measured=_b300_rows())
    assert check.result == FAIL
    assert "multi-GPU mode nvle refused: GPU 0 does not sign FEATURE_FLAG MPT" in check.detail


def test_i7_fails_mpt_gpus_labelled_hopper() -> None:
    """Blackwell MPT reports named HOPPER take the Hopper rule, and fail it."""
    gpus = fx.Instance(arch="BLACKWELL").gpu_evidence(arch="BLACKWELL")
    gpus = [dict(g, arch="HOPPER") for g in gpus]
    inst = fx.Instance()
    intel = fx.FakeIntel()
    built = fx.evidence_document(inst, EXPECTED, intel=intel, gpus=gpus)
    check = _i7(inst, built, intel, fx.gpu_answer(built))
    assert check.result == FAIL
    assert "multi-GPU mode ppcie-per-gpu refused: GPU 0 does not sign FEATURE_FLAG PPCIE" in (
        check.detail
    )


def test_i7_fails_a_mix_of_hopper_and_blackwell_gpus() -> None:
    """A row naming both types lets each entry's family pass; the mix has no rule."""
    hopper = fx.Instance().gpu_evidence(4)
    blackwell = fake_nras.gpu_evidence("mixed", 4, arch="BLACKWELL")
    inst, intel, built = _blackwell([*hopper, *blackwell])
    # No request names two architectures: NVIDIA's answer is the Hopper half's, and the mix is
    # refused before it is read.
    answer = fake_nras.answer_for(hopper, built.report_data[:32].hex())
    check = _i7(inst, built, intel, answer, measured=_b300_rows("h200", "b300"))
    assert check.result == FAIL
    assert check.detail == "the GPU entries name more than one architecture: a mix has no GPU rule"


# ------------------------------------------------------------------ I8 response


def _reply(**kw) -> bytes:
    value = {"id": "chatcmpl-1", "object": "chat.completion", "model": fx.MODEL, "choices": []}
    value.update(kw)
    return json.dumps(value).encode()


def test_i8_passes_a_chat_completion_naming_the_runs_model() -> None:
    check, model = checks.check_response(_reply(), fx.MODEL)
    assert check.result == PASS and model == fx.MODEL


@pytest.mark.parametrize(
    ("body", "needle", "named"),
    [
        (_reply(model="other/model"), "names 'other/model', not the run's model", "other/model"),
        (_reply(model=None), "names no model", None),
        (_reply(object="text_completion"), "is not a chat.completion", fx.MODEL),
        (b"[]", "not a JSON object", None),
        (b'{"object": "chat.completion", "object": "x"}', "not strict JSON", None),
        (b"\x1f\x8b gzip", "not strict JSON", None),
    ],
)
def test_i8_fails_any_other_reply(body: bytes, needle: str, named) -> None:
    check, model = checks.check_response(body, fx.MODEL)
    assert check.result == FAIL and needle in check.detail and model == named


def test_collateral_dates_read_dcap_qvls_collateral_json() -> None:
    """The evidence outcome records the collateral's issue and next-update dates."""
    expected = checks.collateral_dates(fx.COLLATERAL)
    assert expected is not None and expected["tcb_info"]["next_update"] == "2026-12-08T00:58:05Z"
    assert checks.collateral_dates(json.dumps(fx.COLLATERAL).encode()) == expected
    assert checks.collateral_dates(json.dumps(fx.COLLATERAL)) == expected
    empty = {"issue_date": None, "next_update": None, "evaluation_data_number": None}
    assert checks.collateral_dates({"tcb_info": "{}", "qe_identity": "{}"}) == {
        "tcb_info": empty,
        "qe_identity": empty,
    }
    for bad in (
        None,
        b"\xff",
        "not json",
        [],
        {"tcb_info": "{}"},
        {"tcb_info": "[]", "qe_identity": "{}"},
    ):
        assert checks.collateral_dates(bad) is None, bad


# ------------------------------------------------------------------ the model list


def test_the_model_entry_gives_the_chute_and_the_tee_flag() -> None:
    entry = _entry()
    assert entry == listing.ModelEntry(fx.MODEL, fx.CHUTE, True, 262144)
    assert listing.attestation_required(entry)


def test_the_model_entry_carries_root_for_i8s_comparand() -> None:
    value = json.loads(fx.model_list_body())
    value["data"][1]["root"] = "moonshotai/Kimi-K2.6"
    assert listing.model_entry(json.dumps(value).encode(), fx.MODEL).root == "moonshotai/Kimi-K2.6"
    value["data"][1]["root"] = ["not", "text"]
    with pytest.raises(listing.ListingError, match="root"):
        listing.model_entry(json.dumps(value).encode(), fx.MODEL)


@pytest.mark.parametrize(
    ("model", "confidential", "required"),
    [
        ("vendor/model-TEE", None, True),  # the suffix alone requires it
        ("vendor/model", True, True),  # the flag alone requires it
        ("vendor/model", False, False),
        ("vendor/model", None, False),
    ],
)
def test_attestation_is_required_by_the_flag_or_the_suffix(model, confidential, required) -> None:
    entry = _entry(model=model, confidential=confidential)
    assert listing.attestation_required(entry) is required


def test_a_tee_suffix_marked_not_confidential_is_refused_as_inconsistent() -> None:
    with pytest.raises(listing.ListingError) as exc:
        listing.attestation_required(_entry(confidential=False))
    assert exc.value.code == "model_tee_inconsistent"


def test_a_tee_model_without_a_chute_id_is_refused() -> None:
    with pytest.raises(listing.ListingError) as exc:
        listing.attestation_required(_entry(chute_id=None))
    assert exc.value.code == "model_chute_unknown"
    assert not listing.attestation_required(
        _entry(model="plain/model", chute_id=None, confidential=False)
    )


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (fx.model_list_body(model="other"), "model_unlisted"),
        (b'{"data": []}', "model_unlisted"),
        (b"[]", "listing_refused"),
        (b'{"data": [], "data": []}', "listing_refused"),
        (json.dumps({"data": [{"id": fx.MODEL}, {"id": fx.MODEL}]}).encode(), "listing_refused"),
        (fx.model_list_body(confidential="yes"), "listing_refused"),
        (fx.model_list_body(chute_id="../etc"), "listing_refused"),
    ],
)
def test_a_model_list_that_cannot_decide_is_refused(body: bytes, code: str) -> None:
    with pytest.raises(listing.ListingError) as exc:
        listing.model_entry(body, fx.MODEL)
    assert exc.value.code == code


# ------------------------------------------------------------------ instance listings


def test_a_listing_parses_with_its_digest_and_keys() -> None:
    one, two = fx.Instance(), fx.Instance(instance_id="second-instance", label="second")
    body = fx.listing_body(one, two)
    parsed = listing.parse_listing(body, fx.CHUTE)
    assert parsed.sha256 == hashlib.sha256(body).hexdigest() and parsed.chute_id == fx.CHUTE
    assert [i.instance_id for i in parsed.instances] == [one.instance_id, two.instance_id]
    got = parsed.instance(two.instance_id)
    assert got is not None and got.public_key == two.public_key and len(got.nonces) == 3
    assert got.e2e_pubkey_sha256 == hashlib.sha256(two.public_key).hexdigest()
    assert parsed.instance("absent") is None and parsed.nonce_expires_in == 60


def _listing_value() -> dict:
    return json.loads(fx.listing_body(fx.Instance()))


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda v: v["instances"][0].update(e2e_pubkey=fx.b64(bytes(1183))), "listing_key_refused"),
        (
            lambda v: v["instances"][0].update(e2e_pubkey=fx.b64(bytes(1184)).rstrip("=") + "\n"),
            "listing_refused",
        ),
        (
            lambda v: v["instances"][0].update(e2e_pubkey=fx.b64(bytes(1184))[:-4] + "AAB="),
            "listing_refused",
        ),
        (lambda v: v["instances"][0].update(instance_id="bad id/../x"), "listing_refused"),
        (
            lambda v: v["instances"][0].update(nonces=["bad nonce with spaces!!!"]),
            "listing_refused",
        ),
        (
            lambda v: v["instances"][0].update(nonces=["same-token-xxxxxxxxx"] * 2),
            "listing_refused",
        ),
        (lambda v: v["instances"].append(dict(v["instances"][0])), "listing_refused"),
        (lambda v: v.update(nonce_expires_in=-1), "listing_refused"),
        (lambda v: v.update(nonce_expires_at="soon"), "listing_refused"),
        (lambda v: v.pop("instances"), "listing_refused"),
    ],
)
def test_a_malformed_listing_is_refused_whole(change, code: str) -> None:
    value = _listing_value()
    change(value)
    with pytest.raises(listing.ListingError) as exc:
        listing.parse_listing(json.dumps(value).encode(), fx.CHUTE)
    assert exc.value.code == code


def test_one_nonce_given_to_two_instances_and_oversized_listings_are_refused() -> None:
    value = json.loads(fx.listing_body(fx.Instance(), fx.Instance(instance_id="b", label="b")))
    value["instances"][1]["nonces"] = value["instances"][0]["nonces"]
    with pytest.raises(listing.ListingError, match="one nonce to two instances"):
        listing.parse_listing(json.dumps(value).encode(), fx.CHUTE)
    with pytest.raises(listing.ListingError) as exc:
        listing.parse_listing(b" " * (listing.MAX_LISTING_BYTES + 1), fx.CHUTE)
    assert exc.value.code == "too_large"
    with pytest.raises(listing.ListingError, match="chute id"):
        listing.parse_listing(fx.listing_body(fx.Instance()), "../x")


# ------------------------------------------------------------------ nonces


def test_the_evidence_nonce_is_derived_from_the_run_and_the_instance() -> None:
    instance_id = fx.Instance().instance_id
    material = (
        b"chutes-sandbox-model-evidence-v1\x00"
        + bytes.fromhex(fx.SESSION_SHA256)
        + b"\x00"
        + instance_id.encode()
    )
    assert EXPECTED == hashlib.sha256(material).hexdigest() == nonce.check_nonce(EXPECTED)
    assert nonce.evidence_nonce(fx.SESSION_SHA256, "other-instance") != EXPECTED
    assert nonce.evidence_nonce(hashlib.sha256(b"another run").hexdigest(), instance_id) != EXPECTED


def test_the_chute_evidence_nonce_is_derived_from_the_run_and_the_chute() -> None:
    """The instance's nonce with the chute_id in place of the instance_id."""
    material = (
        b"chutes-sandbox-model-evidence-v1\x00"
        + bytes.fromhex(fx.SESSION_SHA256)
        + b"\x00"
        + fx.CHUTE.encode()
    )
    derived = nonce.chute_evidence_nonce(fx.SESSION_SHA256, fx.CHUTE)
    assert derived == hashlib.sha256(material).hexdigest() == nonce.check_nonce(derived)
    assert nonce.chute_evidence_nonce(fx.SESSION_SHA256, "another-chute") != derived
    assert (
        nonce.chute_evidence_nonce(hashlib.sha256(b"another run").hexdigest(), fx.CHUTE) != derived
    )
    for session, chute_id in (("A" * 64, fx.CHUTE), ("0" * 64, ""), ("0" * 64, "a/b")):
        with pytest.raises(nonce.NonceError):
            nonce.chute_evidence_nonce(session, chute_id)


@pytest.mark.parametrize(
    ("session", "instance_id"),
    [
        ("A" * 64, "i"),
        ("0" * 63, "i"),
        ("0" * 64, ""),
        ("0" * 64, "-x"),
        ("0" * 64, "x" * 65),
        ("0" * 64, "a/b"),
    ],
)
def test_malformed_nonce_inputs_are_refused(session: str, instance_id: str) -> None:
    with pytest.raises(nonce.NonceError):
        nonce.evidence_nonce(session, instance_id)


def test_a_local_nonce_is_32_random_bytes_and_the_binding_hashes_text() -> None:
    first, second = nonce.random_nonce(), nonce.random_nonce()
    assert first != second and nonce.check_nonce(first) == first
    assert nonce.key_binding("ab", "cd") == hashlib.sha256(b"abcd").digest()
    with pytest.raises(nonce.NonceError):
        nonce.key_binding("ab", "é")
    for bad in (None, "AB" * 32, "g" * 64, "0" * 63):
        with pytest.raises(nonce.NonceError):
            nonce.check_nonce(bad)


# ------------------------------------------------------------------ the evidence document


def test_the_evidence_document_parses_with_its_quote_fields() -> None:
    inst = fx.Instance()
    built = fx.evidence_document(inst, EXPECTED)
    evidence = parse_evidence(built.body)
    assert evidence.sha256 == hashlib.sha256(built.body).hexdigest()
    assert evidence.quote.raw == built.quote and evidence.quote.mrtd == fx.MRTD
    assert [evidence.quote.rtmr0, evidence.quote.rtmr3] == [
        fx.RUNTIME_RTMRS[0],
        fx.RUNTIME_RTMRS[3],
    ]
    assert evidence.quote.report_data == built.report_data and not evidence.quote.debug
    assert evidence.certificate == inst.certificate and evidence.instance_id is None
    assert list(evidence.gpu_evidence) == built.gpu_evidence


def _quote(**kw) -> bytes:
    return tee.tdx_quote(report_data=bytes(64), mrtd="0" * 96, rtmrs=["0" * 96] * 4, **kw)


def _v5(body_type: int = 2, extra: bytes = b"", *, size: int | None = None) -> bytes:
    """A v5 quote around the v4 quote's TD 1.0 report (``extra``: TD 1.5's 64 added bytes)."""
    v4 = tee.tdx_quote(
        report_data=bytes(range(64)), mrtd="A1" * 48, rtmrs=fx.RUNTIME_RTMRS, mr_owner="AB" * 48
    )
    body = v4[48:632] + extra
    descriptor = struct.pack("<HI", body_type, len(body) if size is None else size)
    return (5).to_bytes(2, "little") + v4[2:48] + descriptor + body + v4[632:]


def test_a_v5_quote_with_a_td_report_is_read_at_its_body_offset() -> None:
    """The versions the shared TDX policy may accept; I3 decides on them."""
    for body_type, extra in ((2, b""), (3, b"\x55" * 64)):
        quote = parse_tdx_quote(_v5(body_type, extra))
        assert quote.version == 5 and quote.mrtd == "A1" * 48
        assert [quote.rtmr0, quote.rtmr3] == [fx.RUNTIME_RTMRS[0], fx.RUNTIME_RTMRS[3]]
        assert quote.report_data == bytes(range(64)) and not quote.debug
    assert parse_tdx_quote(_quote()).version == 4


@pytest.mark.parametrize(
    ("raw", "needle"),
    [
        (_quote()[:47], "shorter than a quote header"),
        (bytes(_quote()[:4]) + (0).to_bytes(4, "little") + _quote()[8:], "not a TDX quote"),
        ((6).to_bytes(2, "little") + _quote()[2:], "version 6"),
        ((3).to_bytes(2, "little") + _quote()[2:], "version 3"),
        (_quote()[:2] + (4).to_bytes(2, "little") + _quote()[4:], "attestation key type 4"),
        (_quote()[:635], "v4 body is truncated"),
        (_quote()[:632] + (0).to_bytes(4, "little") + _quote()[636:], "empty or truncated"),
        (_quote()[:632] + (65).to_bytes(4, "little") + _quote()[636:], "empty or truncated"),
        (_v5()[:53], "v5 body descriptor is truncated"),
        (_v5(1), "type 1 of 584 bytes, not a TD report"),
        (_v5(3), "type 3 of 584 bytes, not a TD report"),
        (_v5(2, size=600), "type 2 of 600 bytes, not a TD report"),
        (_v5()[:600], "v5 body is truncated"),
        (_v5()[:700], "v5 signature section is empty or truncated"),
    ],
    ids=lambda value: value if isinstance(value, str) else f"{len(value)}-bytes",
)
def test_a_quote_that_is_not_a_tdx_quote_with_a_td_report_is_refused(
    raw: bytes, needle: str
) -> None:
    with pytest.raises(EvidenceError, match=needle) as exc:
        parse_tdx_quote(raw)
    assert exc.value.code == "quote_refused"


def _document(**change) -> bytes:
    value = json.loads(fx.evidence_document(fx.Instance(), EXPECTED).body)
    value.update(change)
    return json.dumps(value).encode()


@pytest.mark.parametrize(
    "body",
    [
        _document(gpu_evidence={}),
        _document(gpu_evidence=["text"]),
        _document(gpu_evidence=[{}] * 65),
        _document(signature=None),
        _document(attested_body=None),
        _document(certificate="not base64!"),
        _document(quote=base64.b64encode(b"x" * 700).decode()),
        _document(instance_id=5),
        b'{"quote": "AAAA", "quote": "AAAA"}',
    ],
)
def test_a_malformed_evidence_document_is_refused(body: bytes) -> None:
    with pytest.raises(EvidenceError):
        parse_evidence(body)


def test_an_oversized_evidence_document_is_refused_before_parsing() -> None:
    from chutes_sandboxes.e2ee import evidence

    with pytest.raises(EvidenceError) as exc:
        parse_evidence(b" " * (evidence.MAX_EVIDENCE_BYTES + 1))
    assert exc.value.code == "too_large"


# ------------------------------------------------------------------ the measurement list


def test_the_measurement_list_keeps_its_exact_bytes_and_digest() -> None:
    row = dict(fx.measurement_row(), future_field={"kept": True})
    body = b"  " + json.dumps([row]).encode() + b"\n"
    parsed = measurements.parse_measurements(body, via="direct")
    assert parsed.raw == body and parsed.sha256 == hashlib.sha256(body).hexdigest()
    assert parsed.record() == {
        "sha256": parsed.sha256,
        "bytes": len(body),
        "via": "direct",
        "rows": 1,
    }
    assert parsed.rows[0].gpu_count == fx.ROW_GPU_COUNT
    assert parsed.rows[0].fingerprint == "fp-tdx-h200x8"
    assert parsed.rows[0].expected_gpus == ("h200",)
    assert measurements.MEASUREMENTS_PATH == "/servers/tee/measurements"


def _rows_with(**change) -> bytes:
    row = fx.measurement_row()
    row.update(change)
    return json.dumps([row]).encode()


@pytest.mark.parametrize(
    "body",
    [
        b"{}",
        b"[]",
        b"[1]",
        _rows_with(mrtd="AB"),
        _rows_with(mrtd="ZZ" * 48),
        _rows_with(version=1),
        _rows_with(runtime_rtmrs={"RTMR0": "00" * 48, "RTMR1": "00" * 48, "RTMR2": "00" * 48}),
        _rows_with(
            runtime_rtmrs={
                "RTMR0": "00" * 48,
                "rtmr0": "00" * 48,
                "RTMR1": "00" * 48,
                "RTMR2": "00" * 48,
            }
        ),
        _rows_with(
            runtime_rtmrs={
                "RTMR0": "00" * 48,
                "RTMR1": "00" * 48,
                "RTMR2": "00" * 48,
                "RTMR4": "00" * 48,
            }
        ),
        _rows_with(boot_rtmrs=None),
        _rows_with(gpu_count=-1),
        _rows_with(gpu_count=True),
        _rows_with(expected_gpus="H200"),
        _rows_with(fingerprint=7),
        b"[NaN]",
    ],
)
def test_a_measurement_list_with_a_malformed_row_is_refused_whole(body: bytes) -> None:
    with pytest.raises(measurements.MeasurementListError):
        measurements.parse_measurements(body, via="direct")


def test_the_measurement_list_names_its_path_and_is_bounded() -> None:
    """The list comes only directly from Chutes; a ``sandbox-api`` relay path, like any other,
    is refused."""
    assert measurements.VIA == ("direct",)
    for via in ("pinned", "sandbox-api"):
        with pytest.raises(measurements.MeasurementListError, match="via must be"):
            measurements.parse_measurements(fx.measurements_body(), via=via)
    with pytest.raises(measurements.MeasurementListError) as exc:
        measurements.parse_measurements(
            b" " * (measurements.MAX_MEASUREMENTS_BYTES + 1), via="direct"
        )
    assert exc.value.code == "too_large"
