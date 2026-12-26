"""The two layouts of a GPU report's opaque data in the client's own GPU check (I7).

A report in NVIDIA's versioned layout (its opaque data begins ``NVDAOD``) is asked and appraised in
claims version 4.0, a legacy one in 3.0; the report's bytes decide. Synthetic reports and
tokens (``tests.fakes.nras``). The runner's calls are in ``test_runner_e2ee.py``, the offline
verifier's re-check in ``test_verify_e2ee.py``.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import json
from typing import Any

import pytest

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.e2ee import checks, evidence, listing, measurements, nras
from chutes_sandboxes.e2ee.nvattest import policy as nv_policy
from chutes_sandboxes.e2ee.nvattest import spdm
from tests.fakes import e2ee as fx
from tests.fakes import nras as fake

V2 = fake.VERSIONED
NONCE = "ab" * 32
OVERALL = "x-nvidia-overall-att-result"
MISMATCH = "x-nvidia-mismatch-opaque-data-records"
SIGNED, FRESH = "x-nvidia-cert-ocsp-response-valid", "x-nvidia-cert-ocsp-nonce-matches"


def _gpus(arch: str = "HOPPER", count: int = 8, **kw: Any) -> list[dict[str, Any]]:
    kw.setdefault("layout", V2)
    return fake.gpu_evidence("layouts", count, arch=arch, **kw)


def _with(gpus: list[dict[str, Any]], index: int, **report: Any) -> list[dict[str, Any]]:
    gpus = copy.deepcopy(gpus)
    gpus[index]["evidence"] = base64.b64encode(fake.spdm_report(**report)).decode()
    return gpus


def _appraise(gpus: list[dict[str, Any]], count: int = 8, **changes: Any) -> nras.GpuVerdict:
    return nras.appraise(
        gpus,
        NONCE,
        fake.answer_for(gpus, NONCE, **changes),
        expected_gpu_count=count,
        policy=fake.test_policies(),
    )


def _chain(name: str, **changes: Any) -> dict[str, Any]:
    return {name: {**fake.CHAIN_CLAIM, **changes}}


# ------------------------------------------------------------------ the request and the verdict


def test_the_request_differs_in_the_claims_version_only() -> None:
    legacy, versioned = _gpus(layout=None), _gpus()
    asked = (
        json.loads(nras.gpu_request(legacy, NONCE)),
        json.loads(nras.gpu_request(versioned, NONCE)),
    )
    assert [body.pop("claims_version") for body in asked] == ["3.0", "4.0"]
    assert [list(body) for body in asked] == [["nonce", "evidence_list", "arch"]] * 2
    assert asked[1]["evidence_list"] == [
        {"evidence": g["evidence"], "certificate": g["certificate"]} for g in versioned
    ]


@pytest.mark.parametrize(
    ("gpus", "count", "one_gpu"),
    [
        (lambda layout: _gpus(layout=layout), 8, False),
        (lambda layout: _gpus("BLACKWELL", layout=layout), 8, False),
        (
            lambda layout: _gpus(
                "BLACKWELL",
                1,
                report=lambda i: fake.spdm_report(
                    feature_flag=fake.SPT, status=None, layout=layout
                ),
            ),
            8,
            True,
        ),
    ],
    ids=["hopper", "blackwell", "one-gpu"],
)
def test_both_layouts_pass_and_record_their_own_version(gpus, count, one_gpu) -> None:
    legacy, versioned = _appraise(gpus(None), count), _appraise(gpus(V2), count)
    assert (legacy.result, versioned.result) == ("pass", "pass"), versioned.detail
    assert legacy.one_gpu is versioned.one_gpu is one_gpu
    old, new = legacy.record(), versioned.record()
    assert old is not None and new is not None
    assert (old["claims_version"], old["policy_sha256"]) == ("3.0", nras.POLICY_SHA256)
    assert (new["claims_version"], new["policy_sha256"]) == ("4.0", nras.VERSIONED_POLICY_SHA256)
    same = {"claims_version": None, "policy_sha256": None}
    assert {**old, **same} == {**new, **same}
    # The words differ in the version only.
    assert legacy.detail.replace("(claims 3.0,", "(claims 4.0,") == versioned.detail
    assert legacy.page_text == versioned.page_text


def test_a_single_policy_never_passes_the_other_layout() -> None:
    for layout, version in ((V2, "3.0"), (None, "4.0")):
        gpus = _gpus(layout=layout)
        verdict = nras.appraise(
            gpus,
            NONCE,
            fake.answer_for(gpus, NONCE),
            expected_gpu_count=8,
            policy=fake.test_policy(version),
        )
        assert verdict.result == "fail" and f"not {version}" in verdict.detail


@pytest.mark.parametrize("layout", [None, V2])
def test_an_answer_or_request_of_the_other_version_is_refused(layout) -> None:
    gpus = _gpus(layout=layout)
    other = _gpus(layout=V2 if layout is None else None)
    version = "3.0" if layout is None else "4.0"
    body = json.loads(nras.gpu_request(gpus, NONCE))
    swapped = {**body, "claims_version": "4.0" if layout is None else "3.0"}
    answer = fake.answer_for(gpus, NONCE)
    asked = nras.GpuAnswer(
        json.dumps(swapped).encode(), 200, answer.body, answer.answered_at, answer.keys
    )
    verdict = nras.appraise(gpus, NONCE, asked, expected_gpu_count=8, policy=fake.test_policies())
    assert verdict.result == "fail" and f"form, claims version {version})" in verdict.detail
    answered = nras.GpuAnswer(
        answer.request,
        200,
        fake.answer_body(json.dumps(swapped).encode()),
        answer.answered_at,
        answer.keys,
    )
    verdict = nras.appraise(
        gpus, NONCE, answered, expected_gpu_count=8, policy=fake.test_policies()
    )
    assert verdict.result == "fail" and f"not {version}" in verdict.detail
    assert nras.claims_version_of(other) != version


# --------------------------------------------------------------------- unknown and mixed layouts


@pytest.mark.parametrize(
    ("base", "report", "code"),
    [
        (V2, {"layout": (3, 0, 0)}, "gpu_layout_unknown"),
        (None, {"layout": (3, 0, 0)}, "gpu_layout_unknown"),
        (V2, {"layout": V2, "profile": 1}, "gpu_layout_unknown"),
        (V2, {"layout": None}, "gpu_layout_mixed"),
        (None, {"layout": V2}, "gpu_layout_mixed"),
    ],
)
def test_unknown_and_mixed_layouts_are_refused_by_name_before_nvidia_is_asked(
    base, report, code
) -> None:
    gpus = _with(_gpus(layout=base), 5, **report)
    for ask in (nras.claims_version_of, lambda g: nras.gpu_request(g, NONCE)):
        with pytest.raises(nras.GpuVerdictError) as raised:
            ask(gpus)
        assert raised.value.code == code and code in str(raised.value)
    # An answer recorded all the same is refused, and never read.
    answer = nras.GpuAnswer(b"{}", 200, b"[]", fake.ANSWERED_AT, None)
    verdict = nras.appraise(gpus, NONCE, answer, expected_gpu_count=8, policy=fake.test_policies())
    assert verdict.result == "fail" and code in verdict.detail and verdict.record() is None


def _instance_verdict(inst: fx.Instance, *, answered: bool, **kw: Any) -> Any:
    intel = fx.FakeIntel()
    nonce = "cd" * 32
    built = fx.evidence_document(inst, nonce, intel=intel, **kw)
    return checks.verify_instance(
        model=listing.model_entry(fx.model_list_body(), fx.MODEL),
        listing=listing.parse_listing(fx.listing_body(inst), fx.CHUTE),
        instance_id=inst.instance_id,
        evidence_body=built.body,
        requested_nonce=nonce,
        expected_nonce=nonce,
        collateral=fx.COLLATERAL,
        measurements=measurements.parse_measurements(
            fx.measurements_body(
                fx.measurement_row(version=fx.BOUND_VERSION)
                if kw.get("bound")
                else fx.measurement_row()
            ),
            via="direct",
        ),
        gpu=fx.gpu_answer(built) if answered else None,
        at=fx.AT,
        verify_quote=intel,
        nvidia_policy=fake.test_policies(),
    )


@pytest.mark.parametrize("bound", [False, True])
def test_i7_fails_an_unreadable_layout_and_does_not_wait_for_an_answer(bound) -> None:
    inst = fx.Instance(config_id=fx.CONFIG_ID, layout=(3, 0, 0))
    verdict = _instance_verdict(inst, answered=False, bound=bound)
    assert verdict.verdict == "fail"
    assert "gpu_layout_unknown" in verdict.checks["I7"].detail
    # A layout it reads, without an answer, stays open.
    inst = fx.Instance(config_id=fx.CONFIG_ID, layout=V2)
    assert _instance_verdict(inst, answered=False, bound=bound).verdict == "unavailable"
    passed = _instance_verdict(inst, answered=True, bound=bound)
    assert passed.verdict == "pass", passed.checks


# --------------------------------------------------------------- every condition of claims 4.0


@pytest.mark.parametrize("name", sorted(nras.load_policy("4.0").document["device_required"]))
def test_every_condition_is_required_of_every_gpu(name) -> None:
    verdict = _appraise(_gpus(), device_for={6: {name: ...}})
    assert verdict.result == "fail" and f"GPU-6: {name}" in verdict.detail


def test_every_condition_of_claims_3_is_one_of_claims_4() -> None:
    three, four = (nras.load_policy(v).document for v in ("3.0", "4.0"))

    def flat(value: dict[str, Any], path: str = "") -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, item in value.items():
            out.update(
                flat(item, f"{path}{key}/") if isinstance(item, dict) else {path + key: item}
            )
        return out

    old, new = flat(three["device_required"]), flat(four["device_required"])
    assert len(old) == 25 and old.items() <= new.items() and len(new) == 32
    for key in ("overall_required", "device_required_present", "refuse_warnings", "signer"):
        assert three[key] == four[key]
    for mode in set(nras.GPU_MODE_BY_ARCHITECTURE.values()):
        assert three["modes"][mode] == four["modes"][mode]


@pytest.mark.parametrize("overall", [True, False])
@pytest.mark.parametrize("value", [False, None])
@pytest.mark.parametrize("claim", [SIGNED, FRESH])
@pytest.mark.parametrize("name", fake.CHAIN_CLAIMS)
def test_an_unconfirmed_revocation_answer_alone_is_no_verdict(name, claim, value, overall) -> None:
    """NVIDIA could not confirm its own question: as open as an NRAS error, never a pass."""
    verdict = _appraise(
        _gpus(),
        overall={OVERALL: overall},
        device_for={2: _chain(name, **{claim: value})},
    )
    assert verdict.result == "unavailable"
    assert f"GPU-2 {name}: {claim}" in verdict.detail
    assert verdict.record() is None and verdict.unconfirmed  # as for an NRAS error


OTHER = {
    "revoked": _chain(fake.CHAIN_CLAIMS[1], **{"x-nvidia-cert-status": "revoked"}),
    "ocsp": _chain(fake.CHAIN_CLAIMS[1], **{"x-nvidia-cert-ocsp-status": "unknown"}),
    "measres": {"measres": "fail"},
    "debug": {"dbgstat": "enabled"},
    "secboot": {"secboot": False},
    "claims": {"x-nvidia-gpu-claims-version": "3.0"},
    "nonce": {"eat_nonce": "00" * 32},
    "warning": {"x-nvidia-attestation-warning": "w"},
    "minimum": {MISMATCH: [{"id": 37, "name": "FSP_UCODE_MIN_SVN"}]},
    "issuer": {"iss": "https://example.com"},
}


@pytest.mark.parametrize("overall", [True, False])
@pytest.mark.parametrize("other", sorted(OTHER))
@pytest.mark.parametrize("index", [0, 2, 7])
def test_any_other_miss_beside_it_is_a_refusal(index, other, overall) -> None:
    open_ = _chain(fake.CHAIN_CLAIMS[0], **{FRESH: False})
    devices = {2: open_}
    devices[index] = {**devices.get(index, {}), **OTHER[other]}
    verdict = _appraise(_gpus(), overall={OVERALL: overall}, device_for=devices)
    assert verdict.result == "fail" and not verdict.unconfirmed, verdict.detail


@pytest.mark.parametrize("overall", [True, False])
@pytest.mark.parametrize("claim", [SIGNED, FRESH])
@pytest.mark.parametrize("name", fake.CHAIN_CLAIMS)
@pytest.mark.parametrize(
    "other", [{"x-nvidia-cert-status": "revoked"}, {"x-nvidia-cert-ocsp-status": "unknown"}]
)
def test_another_miss_in_the_same_chain_is_a_refusal(name, claim, other, overall) -> None:
    """The open claim and the miss sit in one certificate chain's claim."""
    devices = {2: _chain(name, **{claim: False}, **other)}
    verdict = _appraise(_gpus(), overall={OVERALL: overall}, device_for=devices)
    assert verdict.result == "fail" and f"GPU-2: {name}" in verdict.detail


def test_a_wrong_mode_beside_it_is_a_refusal() -> None:
    gpus = _with(_gpus(), 3, layout=V2, feature_flag=fake.SPT, status=None)
    open_ = {"device_for": {2: _chain(fake.CHAIN_CLAIMS[0], **{FRESH: False})}}
    verdict = _appraise(gpus, overall={OVERALL: False}, **open_)
    assert verdict.result == "fail" and "GPU 3 does not sign FEATURE_FLAG PPCIE" in verdict.detail


def test_a_false_verdict_that_nothing_explains_is_a_refusal() -> None:
    verdict = _appraise(_gpus(), overall={OVERALL: False})
    assert verdict.result == "fail" and f"{OVERALL} is not True" in verdict.detail


@pytest.mark.parametrize("value", [None, [], ...])
def test_no_mismatch_record_is_no_problem(value) -> None:
    assert _appraise(_gpus(), device={MISMATCH: value}).result == "pass"


@pytest.mark.parametrize("value", [{}, False, "", [{}], [{"id": 37, "name": "FSP_UCODE_MIN_SVN"}]])
def test_a_signed_value_below_nvidias_minimum_is_refused_by_name(value) -> None:
    """The second net: NVIDIA fails ``measres`` for it too, so here every other claim is good."""
    verdict = _appraise(_gpus(), device_for={4: {MISMATCH: value}})
    assert verdict.result == "fail" and "gpu_below_minimum" in verdict.detail
    assert verdict.detail.startswith("GPU-4: NVIDIA names signed values below its minimum")
    ueid = base64.b64decode(_gpus()[4]["certificate"])
    assert ueid not in verdict.detail.encode()


RECORD = {"id": 37, "name": "FSP_UCODE_MIN_SVN"}
BELOW = {MISMATCH: [RECORD], "measres": "fail"}


def test_nvidias_own_refusal_names_the_values_below_its_minimum() -> None:
    """NVIDIA fails ``measres`` and its verdict too, and the policy meets those
    first."""
    failed = {"measres": "fail"}
    for overall in (False, True):
        changes: dict[str, Any] = {"overall": {OVERALL: overall}}
        plain = _appraise(_gpus(), **changes, device_for={2: failed, 5: failed})
        named = _appraise(_gpus(), **changes, device_for={2: BELOW, 5: BELOW})
        assert plain.result == named.result == "fail"
        assert plain.detail == (
            "NVIDIA's answer fails the appraisal: GPU-2: measres does not satisfy the appraisal "
            "policy"
        )
        assert named.detail == plain.detail + (
            "; GPU-2, GPU-5: NVIDIA names signed values below its minimum: FSP_UCODE_MIN_SVN "
            "(type 37) (gpu_below_minimum)"
        )
        assert named.record() == plain.record()
    legacy = _appraise(_gpus(layout=None), overall={OVERALL: False}, device_for={2: BELOW})
    assert legacy.result == "fail" and "gpu_below_minimum" not in legacy.detail


def test_a_token_that_does_not_verify_names_no_cause() -> None:
    gpus = _gpus()
    causes = {**_error(4024), **BELOW}
    answer = fake.answer_for(
        gpus, NONCE, overall={OVERALL: False}, device_for={2: causes, 5: causes}
    )
    head, detached = json.loads(answer.body)
    claims = detached["GPU-5"].rpartition(".")[0]  # they stay, under another token's signature
    detached["GPU-5"] = f"{claims}.{detached['GPU-4'].rpartition('.')[2]}"
    verdict = nras.appraise(
        gpus,
        NONCE,
        dataclasses.replace(answer, body=json.dumps([head, detached]).encode()),
        expected_gpu_count=8,
        policy=fake.test_policies(),
    )
    assert verdict.result == "fail"
    assert "; GPU-2: NVIDIA names signed values" in verdict.detail
    assert "error 4024 for GPU-2:" in verdict.detail and "GPU-5" not in verdict.detail


def test_claims_3_ask_for_none_of_the_new_conditions() -> None:
    changed = {
        MISMATCH: [{"id": 37}],
        **_chain(fake.CHAIN_CLAIMS[0], **{SIGNED: False, FRESH: None}),
    }
    assert _appraise(_gpus(layout=None), device=changed).result == "pass"


# ------------------------------------------------- the error of a claims version that is too old


def _error(code: Any) -> dict[str, Any]:
    return {
        "x-nvidia-error-details": {
            "code": code,
            "message": "EVIDENCE_REQUIRES_NEWER_CLAIMS_VERSION",
        },
        "measres": None,
        "secboot": ...,
        "dbgstat": ...,
    }


def test_a_legacy_refusal_names_the_claims_version_that_is_too_old() -> None:
    """NVIDIA asks for 4.0 also when a reference file declares an opaque-data value: legacy reports
    then fail in 3.0. It stays a refusal, and says why."""
    refused = {"overall": {OVERALL: False}}
    plain = _appraise(_gpus(layout=None), **refused)
    named = _appraise(_gpus(layout=None), **refused, device_for={0: _error(4024), 3: _error(4024)})
    assert plain.result == named.result == "fail"
    assert plain.detail == (
        "NVIDIA's answer fails the appraisal: gpu overall token: "
        "x-nvidia-overall-att-result is not True"
    )
    assert named.detail == plain.detail + (
        "; NVIDIA's error 4024 for GPU-0, GPU-3: this evidence needs a newer claims version than "
        "3.0, which reports in the legacy layout are asked in"
    )
    assert named.record() == plain.record()
    for code in (4010, "4024", None):
        assert _appraise(_gpus(layout=None), **refused, device=_error(code)).detail == plain.detail


def test_a_versioned_refusal_names_the_claims_version_that_is_too_old() -> None:
    verdict = _appraise(_gpus(), overall={OVERALL: False}, device_for={3: _error(4024)})
    assert verdict.result == "fail" and verdict.detail.endswith(
        "; NVIDIA's error 4024 for GPU-3: this evidence needs a newer claims version than 4.0, "
        "which reports in the versioned layout are asked in"
    )


# ------------------------------------------------------------------------------ switch evidence


SWITCH = spdm.SwitchReport(None, (), (), None, b"\x01\x00", None)


def test_the_policys_switch_mode_never_gives_a_pass() -> None:
    """Version 4's ``protected-pcie`` mode takes switch evidence under looser rules than version
    3's. No architecture maps to it, no rule set of ours admits a switch, and a pass names another
    mode with the switch evidence absent."""
    assert set(nras.GPU_MODE_BY_ARCHITECTURE.values()) == {"ppcie-per-gpu", "nvle"}
    assert nras.GPU_MODE_BY_ARCHITECTURE == ss.GPU_MODE_BY_ARCHITECTURE
    assert nras.SINGLE_GPU_RULES["switch_evidence"] == "forbidden"
    v4 = fake.test_policy("4.0")
    # The evidence that mode would take:
    nv_policy.apply_switch_mode_rules(v4, "protected-pcie", gpu_reports=[], switch_reports=[SWITCH])
    for arch, count in (("HOPPER", 8), ("BLACKWELL", 8), ("BLACKWELL", 1)):
        kw: dict[str, Any] = {}
        if count == 1:
            kw["report"] = lambda i: fake.spdm_report(feature_flag=fake.SPT, status=None, layout=V2)
        gpus = _gpus(arch, count, **kw)
        verdict = _appraise(gpus)
        record = verdict.record()
        assert verdict.result == "pass" and record is not None
        assert record["mode"] == nras.GPU_MODE_BY_ARCHITECTURE[arch] != "protected-pcie"
        assert record["switch_evidence"] == "absent"
        for version in ("3.0", "4.0"):
            with pytest.raises(nv_policy.PolicyError, match="switch evidence is not admitted"):
                nras.apply_gpu_rule(
                    record["mode"],
                    architectures=[arch] * count,
                    gpu_reports=[
                        spdm.parse_gpu_report(base64.b64decode(g["evidence"])) for g in gpus
                    ],
                    expected_gpu_count=8,
                    device_certificate_sha256s=[str(i) for i in range(count)],
                    switch_reports=[SWITCH],
                    policy=fake.test_policy(version),
                )


def test_signed_switch_evidence_is_refused_with_versioned_reports() -> None:
    inst = fx.Instance(config_id=fx.CONFIG_ID, layout=V2)
    text = json.dumps([{"certificate": "eA==", "evidence": "eA=="}])
    verdict = _instance_verdict(inst, answered=True, bound=True, switch_text=text)
    assert verdict.verdict == "fail"
    assert checks.NVSWITCH_UNAPPRAISED in verdict.checks["I7"].detail
    assert verdict.gpu is None


# --------------------------------------------------------------------- the two readers agree


def _corpus() -> list[bytes]:
    reports = []
    for layout in (None, V2, (2, 9, 1), (3, 0, 0), (1, 0, 0)):
        for flag in (None, 0, 1, 2, 7):
            for status in (None, 0x55, 0xAA):
                for version in (None, 0, 1):
                    reports.append(
                        fake.spdm_report(
                            layout=layout,
                            feature_flag=flag,
                            status=status,
                            opaque_data_version=version,
                        )
                    )
    whole = fake.spdm_report(layout=V2)
    reports += [whole[:n] for n in range(0, len(whole), 7)]
    reports += [fake.spdm_report(layout=V2, profile=p) for p in (0, 1, 256)]
    return reports


def test_the_shared_module_and_nv_attest_read_every_report_alike() -> None:
    """J13 reads the shared module's reader, step 6 nv-attest's: one decision, one set of fields."""
    seen = set()
    for report in _corpus():
        try:
            layout: Any = spdm.opaque_layout(report)
        except spdm.SpdmError:
            layout = "refused"
        try:
            shared: Any = ss.gpu_report_layout(report)
        except ss.SessionError:
            shared = "refused"
        assert layout == shared
        seen.add(layout)
        try:
            fields = ss.gpu_report_mode(report)
        except ss.SessionError:
            with pytest.raises(spdm.SpdmError):
                spdm.parse_gpu_report(report)
            continue
        if (
            fields["feature_flag"] == 7
        ):  # no mode of NVIDIA's: refused by one, no rule's in the other
            with pytest.raises(spdm.SpdmError):
                spdm.parse_gpu_report(report)
            continue
        parsed = spdm.parse_gpu_report(report)
        assert (
            parsed.feature_flag_value,
            parsed.opaque_data_version,
            parsed.protected_pcie_status,
        ) == (
            fields["feature_flag"],
            fields["opaque_data_version"],
            fields["protected_pcie_status"],
        )
    assert seen == {None, 2, "refused"}


def test_the_evidence_entry_keeps_its_report_bytes() -> None:
    inst = fx.Instance(layout=V2)
    built = fx.evidence_document(inst, "cd" * 32)
    parsed = evidence.parse_evidence(built.body)
    assert nras.claims_version_of(parsed.gpu_evidence) == "4.0"
