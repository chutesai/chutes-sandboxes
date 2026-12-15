"""Client 0.5.2: I7's one-GPU Blackwell form. For Blackwell GPUs ``nvle`` takes exactly the row's
count each signing MPT (unchanged), or exactly one GPU signing FEATURE_FLAG SPT with
OPAQUE_DATA_VERSION >= 1 and no PROTECTED_PCIE_STATUS 0xaa, switch evidence absent and NVIDIA's
overall and per-GPU verdict passing; the verdict names ``nvle`` and the row's count, its
``gpu_count`` 1; any other count or mode is refused; Hopper is unchanged.

- **The shared vectors** (``tests/fixtures/shared/sandbox_gpu_spt_v1.json``, the byte copy of
  sek8s's: synthetic, one per model, NVIDIA's answers signed by a test PKI): every model's GPU takes
  the one-GPU form at the GPU report, and J13's I7 (the shared module copy) passes the answer on the
  three ``nras`` vectors under the pinned test anchor and refuses it under NVIDIA's anchors.
- **The refusals**, on synthetic GPUs (``tests/fakes/nras.py``): two GPUs signing SPT, one GPU
  signing MPT, PPCIE or no flag, no or a zero opaque-data version, Protected-PCIe status 0xaa,
  switch evidence and NVIDIA's verdict failing.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import struct
from types import SimpleNamespace
from typing import Any

import pytest

from chutes_sandboxes import sandbox_session
from chutes_sandboxes.e2ee import nras
from tests.conftest import REPO_ROOT
from tests.fakes import nras as fake_nras

VECTORS = json.loads(
    (REPO_ROOT / "tests/fixtures/shared/sandbox_gpu_spt_v1.json").read_text(encoding="utf-8")
)
KEYS_SHA256 = "3fd6b18561fdc0a50bfa0c6adb369d7e7f3faa42287561b774ddf1dae40e7999"
MEASUREMENTS_SHA256 = "206a50628e6337caeb8dc1484bba72dc2d21caaec431e6d387ca31e007c6e671"
# The shared synthetic vectors: their models, measurement list and test intermediate (the anchor
# their NVIDIA answers reach; sek8s ``e2ee_material.pinned_test_anchor`` pins the same).
VECTOR_MODELS = [f"example/one-gpu-model-{x}-TEE" for x in "abcdefg"]
VECTOR_MEASUREMENTS_SHA256 = "42ccb6b4cb841c03a07007e1dec18067ae7874cd439986cb861ef2022442d2e4"
VECTOR_TEST_ANCHOR = "c3effaee6614c5e1f433b2a3bd0e43e6bb416862adc2bf706bda1f4dcc59cc8b"
VECTOR_OPAQUE_ORDER = [6, 14, 15, 16, 17, 18, 19, 3, 4, 12, 13, 11, 20, 33, 35, 34, 36]
# The one-GPU form's sentence, byte for byte.
ONE_GPU_TEXT = (
    "This instance runs as a pod on 1 of its TDX VM's GPUs. The VM (Intel TDX, measured image) "
    "and this pod's GPU (NVIDIA's verdict, SPT) are attested. The VM's other GPUs and the other "
    "chutes' pods that share the VM are not checked."
)
PASS_TAIL = (
    "mode nvle, shared VM: 1 of 8 GPUs attested (SPT): 1 BLACKWELL GPU signing single-GPU "
    "passthrough mode SPT (not 0xaa), its own device certificate, switch evidence absent"
)
J13_PASS = (
    "NVIDIA's verdict on the one Blackwell GPU, signing single-GPU passthrough mode (SPT), "
    "verifies under the recorded key set (mode nvle, shared VM: 1 of 8 GPUs attested, switch "
    "evidence absent)"
)
SHARED_DETAIL = "I1-I7 pass; I7 nvle, shared VM: 1 of 8 GPUs attested (SPT)"
# What client 0.5.1 recorded for every one of these instances (each gateway's verdict).
REFUSED_0_5_1 = (
    "I7: GPU verdict by NVIDIA (NRAS), its tokens checked against NVIDIA's key set: multi-GPU mode "
    "nvle refused: the evidence carries 1 GPUs, not the expected 8; devices: GPU 0 "
    "(feature_flag=SPT, opaque_data_version=1, protected_pcie_status=None)"
)


def _id(pair: tuple[dict, dict]) -> str:
    return f"{pair[0]['slug']}-{pair[1]['instance_id'][:8]}"


def _intel_stand_in(raw: bytes, collateral: Any, *, now: dt.datetime) -> Any:
    """Stands in for Intel's DCAP here (the gateway ran Intel's real one: TCB UpToDate)."""
    assert collateral is not None and now.tzinfo is not None
    return SimpleNamespace(status="UpToDate", passed=True, checks=[])


# ------------------------------------------------------------------------------ the refusals


def _opaque(report: bytes) -> tuple[int, list[tuple[int, bytes]]]:
    response = 37
    record = int.from_bytes(report[response + 5 : response + 8], "little")
    at = response + 8 + record + 32
    length = int.from_bytes(report[at : at + 2], "little")
    block = report[at + 2 : at + 2 + length]
    tlvs, position = [], 0
    while position < len(block):
        kind, size = struct.unpack_from("<HH", block, position)
        tlvs.append((kind, block[position + 4 : position + 4 + size]))
        position += 4 + size
    return at, tlvs


def _patched(report: bytes, **values: bytes | None) -> bytes:
    """``report`` with opaque-data TLVs replaced (``t36=b"..."``), added, or removed (None)."""
    at, tlvs = _opaque(report)
    length = int.from_bytes(report[at : at + 2], "little")
    wanted = {int(name[1:]): value for name, value in values.items()}
    kept = [(k, v if k not in wanted else wanted[k]) for k, v in tlvs]
    kept = [(k, v) for k, v in kept if v is not None]
    kept += [(k, v) for k, v in wanted.items() if v is not None and k not in dict(tlvs)]
    block = b"".join(struct.pack("<HH", k, len(v)) + v for k, v in kept)
    return report[:at] + struct.pack("<H", len(block)) + block + report[at + 2 + length :]


def _with_report(gpus: list[dict[str, Any]], **values: bytes | None) -> list:
    report = base64.b64decode(gpus[0]["evidence"])
    return [dict(gpus[0], evidence=base64.b64encode(_patched(report, **values)).decode())]


def _spt(label: str, count: int = 1, **report: Any) -> list[dict[str, Any]]:
    options = {"feature_flag": fake_nras.SPT, "status": None, **report}
    return fake_nras.gpu_evidence(
        label,
        count,
        arch="BLACKWELL",
        report=lambda i: fake_nras.spdm_report(label=f"{label}-{i}", **options),
    )


def _synthetic(gpus: list[dict[str, Any]], count: int = 8, **changes: Any) -> nras.GpuVerdict:
    nonce = "ab" * 32
    return nras.appraise(
        gpus,
        nonce,
        fake_nras.answer_for(gpus, nonce, **changes),
        expected_gpu_count=count,
        policy=fake_nras.test_policy(),
    )


def test_one_synthetic_spt_gpu_passes_and_the_8_gpu_rule_is_unchanged() -> None:
    one = _synthetic(_spt("one"))
    assert one.result == "pass" and one.one_gpu and one.detail.endswith(PASS_TAIL), one.detail
    eight = _synthetic(fake_nras.gpu_evidence("eight", 8, arch="BLACKWELL"))
    assert eight.result == "pass" and not eight.one_gpu
    assert eight.detail.endswith(
        "mode nvle: 8 BLACKWELL GPUs signing MPT (not 0xaa), the row's 8, distinct device "
        "certificates, switch evidence absent"
    )
    assert eight.page_text == nras.PAGE_TEXTS[nras.NVLE_MODE]
    # A row of 1 and one GPU signing MPT: the row's count (unchanged).
    mpt = _synthetic(fake_nras.gpu_evidence("mpt-1", 1, arch="BLACKWELL"), count=1)
    assert mpt.result == "pass" and not mpt.one_gpu
    assert mpt.page_text == nras.PAGE_TEXTS[nras.NVLE_MODE]
    assert one.shared_vm == "shared VM: 1 of 8 GPUs attested"
    assert eight.shared_vm is None and mpt.shared_vm is None


@pytest.mark.parametrize(
    ("gpus", "count", "needle"),
    [
        (
            lambda: _spt("two", 2),
            8,
            "multi-GPU mode nvle refused: the evidence carries 2 GPUs, not the expected 8; ",
        ),
        (
            lambda: _spt("two-of-2", 2),
            2,
            "multi-GPU mode nvle refused: GPU 0 does not sign FEATURE_FLAG MPT; ",
        ),
        (
            lambda: fake_nras.gpu_evidence("one-mpt", 1, arch="BLACKWELL"),
            8,
            "multi-GPU mode nvle (one GPU, SPT) refused: GPU 0 does not sign FEATURE_FLAG SPT; ",
        ),
        (
            lambda: _spt("one-ppcie", feature_flag=fake_nras.PPCIE),
            8,
            "multi-GPU mode nvle (one GPU, SPT) refused: GPU 0 does not sign FEATURE_FLAG SPT; ",
        ),
        (
            lambda: _spt("no-version", opaque_data_version=None),
            8,
            "multi-GPU mode nvle (one GPU, SPT) refused: GPU 0 signs no OPAQUE_DATA_VERSION >= 1",
        ),
        (
            lambda: _spt("version-0", opaque_data_version=0),
            8,
            "multi-GPU mode nvle (one GPU, SPT) refused: GPU 0 signs no OPAQUE_DATA_VERSION >= 1",
        ),
        (
            lambda: _spt("spt-aa", status=fake_nras.STATUS_ON),
            8,
            "multi-GPU mode nvle (one GPU, SPT) refused: GPU 0 signs PROTECTED_PCIE_STATUS aa",
        ),
        (
            lambda: fake_nras.gpu_evidence("hopper-one", 1),
            8,
            "multi-GPU mode ppcie-per-gpu refused: the evidence carries 1 GPUs, not the "
            "expected 8; ",
        ),
        (
            lambda: [dict(g, arch="HOPPER") for g in _spt("hopper-spt")],
            8,
            "multi-GPU mode ppcie-per-gpu refused: the evidence carries 1 GPUs, not the "
            "expected 8; ",
        ),
    ],
    ids=[
        "two-spt",
        "two-spt-row-2",
        "one-mpt",
        "one-ppcie",
        "no-version",
        "version-0",
        "spt-aa",
        "hopper-one",
        "hopper-spt",
    ],
)
def test_every_other_count_or_mode_is_refused(gpus, count, needle) -> None:
    verdict = _synthetic(gpus(), count=count)
    assert verdict.result == "fail" and verdict.detail.startswith(needle), verdict.detail


@pytest.mark.parametrize(
    ("changes", "needle"),
    [
        ({"device": {"measres": "fail"}}, "NVIDIA's answer fails the appraisal: "),
        (
            {"device": {"x-nvidia-gpu-attestation-report-nonce-match": False}},
            "NVIDIA's answer fails the appraisal: ",
        ),
        (
            {"overall": {"x-nvidia-overall-att-result": False}},
            "NVIDIA's answer fails the appraisal",
        ),
    ],
    ids=["measres", "nonce-match", "overall"],
)
def test_nvidias_failing_verdict_on_the_one_gpu_is_refused(changes, needle) -> None:
    verdict = _synthetic(_spt("nras"), **changes)
    assert verdict.result == "fail" and verdict.detail.startswith(needle), verdict.detail


def test_switch_evidence_is_refused_with_the_one_gpu_form() -> None:
    """None is ever sent (the request form has no switch evidence, so a request carrying it is
    not these GPUs' evidence), and the one-GPU form's rules forbid it."""
    gpus = _spt("switch")
    nonce = "ab" * 32
    request = json.loads(nras.gpu_request(gpus, nonce))
    request["switch_evidence"] = [{"evidence": "AA==", "certificate": "AA=="}]
    verdict = nras.appraise(
        gpus,
        nonce,
        fake_nras.answer_for(gpus, nonce, request=json.dumps(request).encode()),
        expected_gpu_count=8,
        policy=fake_nras.test_policy(),
    )
    assert verdict.result == "fail" and verdict.detail.startswith(
        "the recorded NRAS request is not these GPUs' evidence"
    )
    spdm, chain = nras._nvattest()[3], nras._nvattest()[2]
    reports = [spdm.parse_gpu_report(base64.b64decode(g["evidence"])) for g in gpus]
    identity = chain.chain_identity(base64.b64decode(gpus[0]["certificate"]))
    policy = nras._nvattest()[0]
    with pytest.raises(policy.PolicyError, match="switch evidence is not admitted"):
        nras.apply_gpu_rule(
            "nvle",
            architectures=["BLACKWELL"],
            gpu_reports=reports,
            expected_gpu_count=8,
            device_certificate_sha256s=[identity.device_certificate_sha256],
            switch_reports=[object()],
        )


# ----------------------------------------------------------- J13's I7 (the shared module copy)


def _j13_gpu(
    *,
    verdict: dict,
    gpu_call: dict,
    keys_call: dict,
    chute_id: str,
    request: bytes,
    reply: bytes,
    keys: bytes,
    quote_b64: str,
    row_body: bytes,
    gpus: list,
    before: int,
    evidence_call_id: str,
) -> tuple:
    """J13's I7 (the shared module copy's ``_ModelAttestation._gpu``) over a recorded
    ``gpu_verdict`` and ``gpu_keys`` call (the runner's record form), the request sent, NVIDIA's
    answer and the key set, under the module's anchors at call time (sek8s's owner test of the
    same)."""
    ss = sandbox_session
    reading = object.__new__(ss._ModelAttestation)
    gpu_call, keys_call = copy.deepcopy(gpu_call), copy.deepcopy(keys_call)
    keys_call["outcome"]["data"]["response_sha256"] = ss.sha256_hex(keys)
    reading.accepts = {
        c["accept"]["data"]["call_id"]: {"observer": "runner", "stage": "accept", **c["accept"]}
        for c in (gpu_call, keys_call)
    }
    reading.outcomes = {
        c["outcome"]["data"]["call_id"]: {"observer": "runner", "stage": "outcome", **c["outcome"]}
        for c in (gpu_call, keys_call)
    }
    reading.chute_id = chute_id
    reading._blobs = {}
    reading.check = SimpleNamespace(
        view={
            "bodies": {
                ss.sha256_hex(data): base64.b64encode(data).decode()
                for data in (request, reply, keys)
            }
        }
    )
    quote = ss.tdx_quote_fields(base64.b64decode(quote_b64))
    rows = ss.parse_measurement_rows(row_body)
    return reading._gpu(
        verdict,
        {"gpu_evidence": gpus},
        quote,
        ss.matching_measurement(rows, quote),
        before,
        {"call_id": evidence_call_id},
    )


# ----------------------------------------------------- the shared vectors: one per model


def test_the_shared_vectors_are_seven_synthetic_models() -> None:
    assert VECTORS["schema"] == "chutes.sandbox-gpu-spt-vectors.v1"
    assert [v["model"] for v in VECTORS["vectors"]] == VECTOR_MODELS
    assert [v["kind"] for v in VECTORS["vectors"]] == ["nras"] * 3 + ["gpu_report"] * 4
    assert VECTORS["measurements_sha256"] == VECTOR_MEASUREMENTS_SHA256
    for key in VECTORS["nras_keys"]["keys"]:
        top = base64.b64decode(key["x5c"][-1])
        assert hashlib.sha256(top).hexdigest() == VECTOR_TEST_ANCHOR
    assert VECTOR_TEST_ANCHOR not in nras.load_policy().anchors


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["model"])
def test_each_models_gpu_takes_the_one_gpu_form_at_the_gpu_report(vector) -> None:
    """GPU-report level: every model's report reads as one GB202 signing SPT, the one-GPU form
    takes it with the row's 8, and 0.5.1's count rule refuses it."""
    policy_module, _jwks, chain, spdm, _env = nras._nvattest()
    (gpu,) = vector["gpu_evidence"]
    report = spdm.parse_gpu_report(base64.b64decode(gpu["evidence"]))
    assert (report.feature_flag, report.opaque_data_version, report.chip_name) == (
        "SPT",
        1,
        "GB202",
    )
    assert report.protected_pcie_status is None
    # A GB202 report's layout: the 17 opaque-data fields in its order, type 11 holding 0xaa.
    _at, tlvs = _opaque(base64.b64decode(gpu["evidence"]))
    assert [kind for kind, _ in tlvs] == VECTOR_OPAQUE_ORDER and dict(tlvs)[11] == b"\xaa"
    identity = chain.chain_identity(base64.b64decode(gpu["certificate"]))
    counted = {
        "gpu_reports": [report],
        "expected_gpu_count": vector["row"]["gpu_count"],
        "device_certificate_sha256s": [identity.device_certificate_sha256],
    }
    assert vector["row"]["gpu_count"] == 8
    assert nras.one_gpu_form("nvle", [report], 8) is True
    assert nras.apply_gpu_rule("nvle", architectures=[gpu["arch"]], **counted) is True
    # Client 0.5.1's step 6 for nvle: the row's count first.
    with pytest.raises(policy_module.PolicyError, match="carries 1 GPUs, not the expected 8"):
        policy_module._apply_count_rules(nras.COUNT_RULES, "nvle", **counted)


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["model"])
def test_each_models_gpu_passes_with_a_synthetic_answer(vector) -> None:
    """The vector's GPU entry with NVIDIA's answer the fake NRAS's (GPU-report level)."""
    gpus = [dict(g) for g in vector["gpu_evidence"]]
    verdict = _synthetic(gpus)
    assert verdict.result == "pass" and verdict.one_gpu, verdict.detail
    assert verdict.page_text == ONE_GPU_TEXT


def _j13_i7(vector: dict) -> tuple:
    """J13's I7 over the vector's recorded ``gpu_verdict`` and ``gpu_keys`` calls, the request
    the gateway sent, NVIDIA's answer and the keys of the recorded key set it names."""
    quote = sandbox_session.tdx_quote_fields(base64.b64decode(vector["quote"]))
    return _j13_gpu(
        verdict=vector["verdict"],
        gpu_call=vector["gpu_verdict"],
        keys_call=vector["gpu_keys"],
        chute_id=vector["chute_id"],
        request=nras.gpu_request(vector["gpu_evidence"], quote["report_data"][:32].hex()),
        reply=base64.b64decode(vector["gpu_answer"]),
        keys=json.dumps({"keys": VECTORS["nras_keys"]["keys"]}).encode(),
        quote_b64=vector["quote"],
        row_body=json.dumps([vector["row"]]).encode(),
        gpus=vector["gpu_evidence"],
        before=vector["evidence_seq"],
        evidence_call_id=vector["evidence_call_id"],
    )


NRAS_VECTORS = [v for v in VECTORS["vectors"] if v["kind"] == "nras"]


@pytest.mark.parametrize("vector", NRAS_VECTORS, ids=lambda v: v["model"])
def test_j13s_i7_passes_the_vectors_answer_under_the_test_anchor(vector, monkeypatch) -> None:
    monkeypatch.setattr(sandbox_session, "NRAS_X5C_ANCHOR_SHA256S", (VECTOR_TEST_ANCHOR,))
    assert _j13_i7(vector) == ("pass", J13_PASS)


@pytest.mark.parametrize("vector", NRAS_VECTORS, ids=lambda v: v["model"])
def test_nvidias_own_anchors_refuse_the_vectors_test_answer(vector) -> None:
    result, detail = _j13_i7(vector)
    assert result == "fail" and "reaches no pinned anchor" in detail, detail
