"""The runner TD's attested end-to-end encrypted calls to a Chutes TEE model.

``td_main.run_td`` runs a run spec v3 Harbor run of ``moonshotai/Kimi-K2.6-TEE`` against a fake
Chutes (``tests.fakes.chutes_e2ee_api``: the keyless model list, measurement list and chute
evidence, the keyed listing and invoke, whose instance side is the chutes SDK's own E2EE
handler), a fake Intel PCS (``tests.fakes.intel_pcs``) and a fake NRAS (``tests.fakes.nras``),
all synthetic. The fake trial runner makes chat calls through the gate, as Terminus-2 does.
Each test checks the records the runner appends (the shared module validates
every one before it is sent), the bodies it stores, the requests it sends, and, where the run
should pass, J13's own recomputation over those records and bodies. Function-based tests.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import gzip
import itertools
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import attest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.results import ClaimInputs, compute_claim, validate_run_manifest

from chutes_sandboxes.e2ee import collateral as e2ee_collateral
from chutes_sandboxes.e2ee import nras
from chutes_sandboxes.trust import MissingExtra
from tests.fakes import e2ee as e2ee_fakes
from tests.fakes import intel_pcs
from tests.fakes import nras as fake_nras
from tests.fakes.chutes_e2ee_api import FakeChutes, tee_instance
from tests.fakes.e2ee import AT, CHUTE, MODEL, measurement_row
from tests.fakes.runner_td import CREDENTIAL, KEY, RUNNER_SID, records_of, trial_result
from tests.unit.test_td_main import _process_state, make_td  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
WALL = AT.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
IDS = ("0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9", "1c2d3e4f-5061-4728-93a4-b5c6d7e8f9a0")
PURPOSES = (
    "models",
    "measurements",
    "evidence",
    "e2e_instances",
    "collateral",
    "collateral",
    "collateral",
    "collateral",
    "gpu_verdict",
    "gpu_keys",
)


class Clock:
    """``Deps.monotonic``: the listing's freshness clock, moved by the test."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


async def _nosleep(_seconds: float) -> None:
    return None


@pytest.fixture(autouse=True)
def _fast_resends(monkeypatch):
    """The gate's resend waits (2 s and up) are taken at once here."""
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.0)


@pytest.fixture(autouse=True)
def _listing_rate_apart(monkeypatch):
    """The run's listing rate (``attest.ListingPacer``: one instance listing a minute) is
    held apart here: these tests list on a clock that does not move (``Clock``) or that only the
    evidence rate moves, and each tests another rule. tests/unit/test_runner_listing_rate.py runs
    these flows at the listing rate's own values."""
    monkeypatch.setattr(attest, "LISTING_RATE", 10**6)


@pytest.fixture
def call_waits(monkeypatch):
    """A call with no usable instance waits for the next listing until its
    deadline (``attest.ModelAttestation.choose``), and only the deadline ends it. Scaled here: the
    540 s deadline as 2 s, the wait between looks 0.5 s. A test whose call has no usable instance
    reaches its latch at the deadline, with the note and cause it names."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 2.0)
    monkeypatch.setattr(attest, "RELIST_INTERVAL", 0.5)


def make_chutes(n: int = 1, arch: str = "HOPPER", **kw: Any) -> FakeChutes:
    """A fake Chutes with ``n`` instances of 8 ``arch`` GPUs (HOPPER: Protected-PCIe H200s on an
    h200 row; BLACKWELL: B300s signing MPT on a b300 row)."""
    instances = [tee_instance(IDS[i], f"instance-{i + 1}", arch=arch) for i in range(n)]
    pcs = intel_pcs.FakePcs()
    chutes = FakeChutes(instances=instances, intel=intel_pcs.PcsIntel(pcs=pcs), key=KEY, **kw)
    if chutes.rows is None:
        if arch == "BLACKWELL":
            chutes.rows = [
                measurement_row(instances[0], name="tdx-b300x8", expected_gpus=("b300",))
            ]
        else:
            chutes.rows = [measurement_row(instances[0])]
    return chutes


def transport(chutes: FakeChutes) -> httpx.MockTransport:
    pcs = chutes.intel.pcs  # type: ignore[attr-defined]

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host in (intel_pcs.PCS, intel_pcs.CERTS):
            return pcs.handle(request)
        return await chutes.handle(request)

    return httpx.MockTransport(handler)


def in_order() -> Callable[[], float]:
    """``Deps.draw`` as rising draws: instances that rank equal are taken in the listing's
    order, so a test can name the instance each call goes to (the run's random draw is
    tests/unit/test_runner_e2ee_429.py's)."""
    count = itertools.count()
    return lambda: float(next(count))


def deps(chutes: FakeChutes, clock: Clock | None = None, **kw: Any) -> attest.Deps:
    return attest.Deps(
        now=lambda: AT,
        verify_quote=kw.pop("verify_quote", chutes.intel),
        nvidia_policy=fake_nras.test_policies(),
        quote_identity=intel_pcs.quote_identity,
        monotonic=clock or Clock(),
        sleep=kw.pop("sleep", _nosleep),
        draw=kw.pop("draw", None) or in_order(),
        **kw,
    )


def chatting(calls: int = 1) -> Callable[[Any], Any]:
    """A trial runner that makes ``calls`` chat calls through the trial's gate, as Terminus-2's
    loopback route does, and posts a ``failed`` claim (the fake runners' valid
    SL-05 result; the gate's records are what these tests read)."""

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for n in range(calls):
            try:
                await gate.chat([{"role": "user", "content": f"step {n}"}], max_tokens=64)
            except gate_module.GateRefused:
                break
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    return runner


async def e2ee_td(tmp_path, chutes: FakeChutes, *, calls: int = 1, clock=None, **kw: Any):
    kw.setdefault("corpus", "v4")
    attestation = kw.pop("attestation", None) or deps(chutes, clock)
    td = await make_td(
        tmp_path,
        golden="GT-01",
        model=kw.pop("model", MODEL),
        provider_transport=kw.pop("provider_transport", None) or transport(chutes),
        attestation=attestation,
        wall=lambda: AT,
        runner=kw.pop("runner", None) or chatting(calls),
        **kw,
    )
    return td


def accepts(td) -> list[dict]:
    return records_of(td.records, "model_call", "accept")


def outcomes(td) -> dict[str, dict]:
    return {o["call_id"]: o for o in records_of(td.records, "model_call", "outcome")}


def of(td, purpose: str) -> list[dict]:
    return [a for a in accepts(td) if a["purpose"] == purpose]


def body(td, sha: str) -> bytes:
    found = [data for (_, digest), data in td.sandbox_api.bodies.items() if digest == sha]
    assert found, f"no body {sha}"
    return found[0]


def kinds(td) -> dict[str, str]:
    return {digest: kind for (kind, digest) in td.sandbox_api.bodies}


class MiniCheck:
    """What J13 (``sandbox_session._ModelAttestation``) reads of a cross-check view: the run's
    spec, the runner chain's records (each given the TD's fixed wall time) and the stored
    bodies, the runner session (the evidence nonce derives from it)."""

    def __init__(self, td) -> None:
        self.spec = td.spec
        self.records = [dict(r, wall_time=WALL) for r in td.records]
        self.view = {
            "bodies": {
                digest: base64.b64encode(data).decode("ascii")
                for (_, digest), data in td.sandbox_api.bodies.items()
            }
        }
        self.runner_session = td.sink.handover_doc["session"]
        self.walk = {"state": "complete"}
        self.trials = {r["data"]["trial_id"]: {} for r in self.records if r["op"] == "trial_open"}

    def _first(self, kind: str):
        return next(
            (r for r in self.records if r["observer"] == "runner" and r["op"] == kind), None
        )

    def _at_runner(self, seq=None, call_id=None) -> dict:
        return {"seq": seq, "call_id": call_id}


def j13(td, monkeypatch) -> dict:
    monkeypatch.setattr(ss, "NRAS_X5C_ANCHOR_SHA256S", (fake_nras.anchor(),))
    return ss._ModelAttestation(MiniCheck(td)).detail()


def _custody(td, chutes: FakeChutes) -> None:
    """The program key goes only to the listing and invoke, in their Authorization header; it
    and the run credential are in no record, body or other request."""
    keyed = []
    for request in chutes.requests:
        auth = request.headers.get("authorization")
        if auth is not None:
            assert auth == f"Bearer {KEY}"
            keyed.append(request.url.path)
        assert KEY.encode() not in request.content
    assert all(path == f"/e2e/instances/{CHUTE}" or path == "/e2e/invoke" for path in keyed)
    for request in chutes.intel.pcs.requests:  # type: ignore[attr-defined]
        assert "authorization" not in request.headers
    assert KEY.encode() not in ss.canonical(td.records)
    assert CREDENTIAL.encode() not in ss.canonical(td.records)
    for data in td.sandbox_api.bodies.values():
        assert KEY.encode() not in data and CREDENTIAL.encode() not in data
        assert b"e2e_response_pk" not in data


# --------------------------------------------------------------------------- an honest run


async def test_an_honest_tee_run_attests_then_encrypts_every_call(tmp_path, monkeypatch) -> None:
    chutes = make_chutes()
    td = await e2ee_td(tmp_path, chutes, calls=2)
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    body_ = td.finish_body()
    assert (body_["state"], body_["reason"]) == ("completed", None)
    validate_run_manifest(body_["manifest"])
    # Prepare: exactly the prepare calls, run-level, in order, each a direct call of its purpose.
    prepare = [a for a in accepts(td) if a["trial_id"] is None]
    assert tuple(a["purpose"] for a in prepare) == PURPOSES
    hosts = [a["url"].split("/")[2] for a in prepare]
    assert hosts == [
        "llm.chutes.ai",
        "api.chutes.ai",
        "api.chutes.ai",
        "api.chutes.ai",
        intel_pcs.PCS,
        intel_pcs.PCS,
        intel_pcs.PCS,
        intel_pcs.CERTS,
        nras.NRAS_HOST,
        nras.NRAS_HOST,
    ]
    for accept in accepts(td):
        assert ss.model_call_host_ok(accept, "chutes"), accept
        assert accept["method"] == ss.MODEL_CALL_METHODS[accept["purpose"]]
    done = outcomes(td)
    assert all(done[a["call_id"]]["status"] == "completed" for a in accepts(td))
    models, measurements, evidence = prepare[0], prepare[1], prepare[2]
    nonce = ss.model_evidence_nonce(ss.session_sha256(td.sink.handover_doc["session"]), CHUTE)
    assert evidence["url"] == ss.chute_evidence_url(CHUTE, nonce)
    assert evidence["e2ee"]["nonce"] == nonce and evidence["e2ee"]["instance_id"] is None
    # The evidence outcome comes after the listing, collateral and NVIDIA calls, with the verdict.
    order = [r["data"]["call_id"] for r in td.records if r["op"] == "model_call"]
    assert order.index(evidence["call_id"], order.index(evidence["call_id"]) + 1) > max(
        order.index(a["call_id"], order.index(a["call_id"]) + 1) for a in prepare[3:]
    )
    (verdict,) = done[evidence["call_id"]]["e2ee"]["instances"]
    assert tuple(verdict) == ss.INSTANCE_VERDICT_KEYS
    assert verdict["verdict"] == "pass" and set(verdict["checks"].values()) == {"pass"}
    assert verdict["instance_id"] == IDS[0] and verdict["tcb_status"] == "UpToDate"
    assert verdict["listing_call_id"] == prepare[3]["call_id"]
    assert verdict["collateral_call_ids"] == [a["call_id"] for a in prepare[4:8]]
    pcs = chutes.intel.pcs  # type: ignore[attr-defined]
    assert verdict["collateral_sha256"] == ss.canonical_sha256(pcs.document())
    assert verdict["measurements_call_id"] == measurements["call_id"]
    assert verdict["gpu_call_id"] == prepare[8]["call_id"]
    assert verdict["gpu_keys_call_id"] == prepare[9]["call_id"]
    assert verdict["gpu"] == {
        "verifier": "nras",
        "mode": "ppcie-per-gpu",
        "expected_gpu_count": 8,
        "switch_evidence": "absent",
        "claims_version": "3.0",
        "policy_sha256": nras.POLICY_SHA256,
        "token_kid": fake_nras.KID,
    }
    gpu = prepare[8]
    assert gpu["e2ee"]["evidence_call_id"] == evidence["call_id"]
    assert gpu["e2ee"]["instance_id"] == IDS[0]
    # run_limits: the lookup is its source and names the run's one list.
    (limits,) = records_of(td.records, "run_limits")
    assert limits["source_call_id"] == models["call_id"]
    listed = body(td, done[measurements["call_id"]]["response_sha256"])
    assert limits["model_attestation"] == {
        "required": True,
        "measurements_call_id": measurements["call_id"],
        "measurements_sha256": ss.sha256_hex(listed),
        "measurements_bytes": len(listed),
    }
    assert td.kinds().index("run_limits") < td.kinds().index("trial_open")
    # Two chat calls, each encrypted to the attested instance with its own nonce.
    chats = of(td, "chat")
    assert len(chats) == 2 and len(chutes.invoked) == 2
    for chat in chats:
        assert chat["url"] == ss.E2EE_INVOKE_URL and chat["trial_id"] is not None
        e2ee = chat["e2ee"]
        assert (e2ee["chute_id"], e2ee["instance_id"]) == (CHUTE, IDS[0])
        assert e2ee["evidence_call_id"] == evidence["call_id"]
        assert e2ee["e2e_pubkey_sha256"] == verdict["e2e_pubkey_sha256"]
        assert e2ee["e2e_path"] == ss.E2EE_PATH
        sent = body(td, chat["request_sha256"])
        assert json.loads(sent)["model"] == MODEL and json.loads(sent)["stream"] is True
        outcome = done[chat["call_id"]]
        assert outcome["e2ee"]["aead"] == "ok" and outcome["e2ee"]["response_model"] == MODEL
        reply = json.loads(body(td, outcome["response_sha256"]))
        assert reply["object"] == "chat.completion" and reply["model"] == MODEL
    assert len({c["e2ee"]["nonce"] for c in chats}) == 2
    for invoked in chutes.invoked:
        headers = invoked["headers"]
        assert headers["x-chute-id"] == CHUTE and headers["x-instance-id"] == IDS[0]
        assert headers["x-e2e-stream"] == "true"  # an agent trial's call is streamed
        assert headers["x-e2e-path"] == "/v1/chat/completions"
        assert invoked["body"]["stream"] is True
    # Nothing on the plaintext route; each body under its purpose's kind.
    assert not [r for r in chutes.requests if r.url.path.endswith("/chat/completions")]
    stored = kinds(td)
    for accept in accepts(td):
        response = done[accept["call_id"]]["response_sha256"]
        assert stored[response] == ss.MODEL_RESPONSE_KINDS[accept["purpose"]]
        assert stored[accept["request_sha256"]] == "model_request"
    _custody(td, chutes)
    # J13's own recomputation over these records and bodies passes.
    found = j13(td, monkeypatch)
    assert found["required"] is True and found["chute_id"] == CHUTE
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}
    (instance,) = found["instances"]
    assert instance["result"] == "pass"
    assert {item["result"] for item in instance["recheck"].values()} == {"pass"}


async def test_an_honest_blackwell_run_attests_under_nvle_then_encrypts(
    tmp_path, monkeypatch
) -> None:
    """B300 instances whose GPUs sign multi-GPU passthrough mode (MPT) pass I7
    under the Blackwell rule (``nvle`` with the row's count), the verdict names that mode, the
    calls are encrypted to them, and J13 recomputes I7 under the same rule."""
    chutes = make_chutes(arch="BLACKWELL")
    td = await e2ee_td(tmp_path, chutes, calls=2)
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    prepare = [a for a in accepts(td) if a["trial_id"] is None]
    assert tuple(a["purpose"] for a in prepare) == PURPOSES
    (sent,) = chutes.nras_requests
    assert sent["body"]["arch"] == "BLACKWELL" and len(sent["body"]["evidence_list"]) == 8
    done = outcomes(td)
    (evidence,) = of(td, "evidence")
    (verdict,) = done[evidence["call_id"]]["e2ee"]["instances"]
    assert verdict["verdict"] == "pass" and set(verdict["checks"].values()) == {"pass"}
    assert verdict["measurement"]["name"] == "tdx-b300x8"
    assert verdict["gpu"] == {
        "verifier": "nras",
        "mode": "nvle",
        "expected_gpu_count": 8,
        "switch_evidence": "absent",
        "claims_version": "3.0",
        "policy_sha256": nras.POLICY_SHA256,
        "token_kid": fake_nras.KID,
    }
    assert verdict["detail"] == "I1-I7 pass"
    chats = of(td, "chat")
    assert len(chats) == 2 and len(chutes.invoked) == 2
    assert all(c["e2ee"]["instance_id"] == IDS[0] for c in chats)
    _custody(td, chutes)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}
    (instance,) = found["instances"]
    assert instance["recheck"]["I7"] == {
        "result": "pass",
        "detail": "NVIDIA's verdict on each of 8 Blackwell GPUs signing MPT verifies under the "
        "recorded key set (mode nvle, switch evidence absent)",
    }


async def test_a_single_gpu_blackwell_run_attests_under_the_one_gpu_form_then_encrypts(
    tmp_path, monkeypatch
) -> None:
    """Client 0.5.2: an instance of one RTX PRO 6000 signing single-GPU passthrough mode (SPT) on an
    ``8xpro_6000`` row of 8 passes I7 under ``nvle``'s one-GPU form (the runner of 0.5.1 stopped
    such a run ``model_attestation_failed``); the verdict names ``nvle``, the row's 8 and
    ``gpu_count`` 1, the calls are encrypted to it, and J13 recomputes I7 under the same rule. The
    recorded detail names the shared VM."""
    chutes = make_chutes(arch="BLACKWELL")
    for inst in chutes.instances:
        inst.gpus = 1
        inst.report = inst.spt_report
    chutes.rows = [
        measurement_row(chutes.instances[0], name="tdx-pro_6000x8", expected_gpus=("pro_6000",))
    ]
    td = await e2ee_td(tmp_path, chutes, calls=2)
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    (sent,) = chutes.nras_requests
    assert sent["body"]["arch"] == "BLACKWELL" and len(sent["body"]["evidence_list"]) == 1
    done = outcomes(td)
    (evidence,) = of(td, "evidence")
    (verdict,) = done[evidence["call_id"]]["e2ee"]["instances"]
    assert verdict["verdict"] == "pass" and set(verdict["checks"].values()) == {"pass"}
    assert verdict["gpu_count"] == 1
    assert verdict["detail"] == "I1-I7 pass; I7 nvle, shared VM: 1 of 8 GPUs attested (SPT)"
    assert verdict["gpu"] == {
        "verifier": "nras",
        "mode": "nvle",
        "expected_gpu_count": 8,
        "switch_evidence": "absent",
        "claims_version": "3.0",
        "policy_sha256": nras.POLICY_SHA256,
        "token_kid": fake_nras.KID,
    }
    chats = of(td, "chat")
    assert len(chats) == 2 and len(chutes.invoked) == 2
    _custody(td, chutes)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    (instance,) = found["instances"]
    assert instance["recheck"]["I7"] == {
        "result": "pass",
        "detail": "NVIDIA's verdict on the one Blackwell GPU, signing single-GPU passthrough mode "
        "(SPT), verifies under the recorded key set (mode nvle, shared VM: 1 of 8 GPUs attested, "
        "switch evidence absent)",
    }


def _blackwell_gpus(inst, report) -> list[dict[str, Any]]:
    return fake_nras.gpu_evidence(inst.label, 8, arch="BLACKWELL", report=report)


@pytest.mark.parametrize(
    ("gpus", "cause", "needle"),
    [
        (
            lambda inst: _blackwell_gpus(
                inst,
                lambda i: fake_nras.spdm_report(
                    feature_flag=0 if i == 2 else fake_nras.MPT, status=None, label=f"g{i}"
                ),
            ),
            "model_attestation_failed",
            "multi-GPU mode nvle refused: GPU 2 does not sign FEATURE_FLAG MPT",
        ),
        (
            lambda inst: _blackwell_gpus(
                inst,
                lambda i: fake_nras.spdm_report(
                    feature_flag=fake_nras.MPT, status=0xAA if i == 0 else None, label=f"g{i}"
                ),
            ),
            "model_attestation_failed",
            "multi-GPU mode nvle refused: GPU 0 signs PROTECTED_PCIE_STATUS aa",
        ),
        (
            lambda inst: [
                *inst.gpu_evidence(4),
                *fake_nras.gpu_evidence("other-hopper", 4, arch="HOPPER"),
            ],
            "model_attestation_failed",
            "a mix has no GPU rule",
        ),
        (
            lambda inst: inst.gpu_evidence(arch="AMPERE"),
            "model_attestation_failed",
            "architecture 'AMPERE' has no GPU rule",
        ),
    ],
    ids=["one-spt", "status-aa", "mixed", "unknown-arch"],
)
async def test_a_blackwell_instance_outside_the_rule_stops_the_run(
    tmp_path, gpus, cause, needle
) -> None:
    chutes = make_chutes(arch="BLACKWELL")
    chutes.rows = [
        measurement_row(chutes.instances[0], name="tdx-b300x8", expected_gpus=("b300", "h200"))
    ]

    def evidence(inst, nonce):
        built = e2ee_fakes.evidence_document(
            inst, nonce, intel=chutes.intel, instance_id=inst.instance_id, gpus=gpus(inst)
        )
        return built.body

    chutes.evidence_for[IDS[0]] = evidence
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, cause)
    (evidence_call,) = of(td, "evidence")
    (verdict,) = outcomes(td)[evidence_call["call_id"]]["e2ee"]["instances"]
    assert verdict["verdict"] == "fail" and verdict["checks"]["I7"] == "fail"
    assert needle in verdict["detail"], verdict["detail"]
    assert not chutes.invoked


async def test_the_collateral_bodies_are_intels_answers_in_the_canonical_form(tmp_path) -> None:
    """One body per collateral call, the shared module's canonical form with the issuer
    chain header as sent; the verdict's document is assembled from those bodies only."""
    chutes = make_chutes()
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    done = outcomes(td)
    bodies = [body(td, done[a["call_id"]]["response_sha256"]) for a in of(td, "collateral")]
    parsed = [ss.parse_collateral_response(b) for b in bodies]
    assert [p["url"] for p in parsed] == [a["url"] for a in of(td, "collateral")]
    assert [p["issuer_chain_header"] for p in parsed] == [
        "SGX-PCK-CRL-Issuer-Chain",
        "TCB-Info-Issuer-Chain",
        "SGX-Enclave-Identity-Issuer-Chain",
        None,
    ]
    pcs = chutes.intel.pcs  # type: ignore[attr-defined]
    assert e2ee_collateral.assemble(bodies).document == pcs.document()
    assert chutes.intel.seen == [pcs.document()]  # type: ignore[attr-defined]


async def test_a_transient_models_answer_is_resent_and_j13_reads_the_completed_one(
    tmp_path, monkeypatch
) -> None:
    """One 503 from the keyless models list at prepare does not stop the run. The lookup is sent
    again (wire attempt 2 of the logical call
    ``models``); the TEE decision and run_limits' source are the completed attempt, and J13's
    own recomputation over the run, both lookups included, passes."""
    chutes = make_chutes()
    inner = transport(chutes)
    refused: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if (request.url.host, request.url.path) == ("llm.chutes.ai", "/v1/models") and not refused:
            refused.append(request)
            return httpx.Response(503, json={"detail": "busy"})
        return await inner.handle_async_request(request)

    td = await e2ee_td(tmp_path, chutes, provider_transport=httpx.MockTransport(handler))
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    first, second = of(td, "models")
    assert (first["logical_call_id"], second["logical_call_id"]) == ("models", "models")
    assert (first["wire_attempt"], second["wire_attempt"]) == (1, 2)
    done = outcomes(td)
    assert (done[first["call_id"]]["status"], done[first["call_id"]]["http_status"]) == (
        "failed",
        503,
    )
    assert done[second["call_id"]]["status"] == "completed"
    (limits,) = records_of(td.records, "run_limits")
    assert limits["source_call_id"] == second["call_id"]
    prepare = [a["purpose"] for a in accepts(td) if a["trial_id"] is None]
    assert tuple(prepare) == ("models", *PURPOSES)
    (chat,) = of(td, "chat")
    assert chat["url"] == ss.E2EE_INVOKE_URL
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


# ------------------------------------------------------------------- prepare fails closed


def _stopped(td, cause: str) -> None:
    body_ = td.finish_body()
    assert (body_["state"], body_["reason"]) == ("failed", cause)
    assert body_["manifest"]["stopped"] == cause
    validate_run_manifest(body_["manifest"])
    assert "trial_open" not in td.kinds() and td.seen("trial") == []
    assert not of(td, "chat")


@pytest.mark.parametrize(
    "where, cause, calls",
    [
        ("measurements", "model_attestation_unavailable", 2),
        ("chute-evidence", "model_attestation_unavailable", 3),
        ("instances", "model_attestation_unavailable", 4),
    ],
)
async def test_a_missing_prepare_input_stops_the_run_unavailable(
    tmp_path, where, cause, calls
) -> None:
    chutes = make_chutes(status={where: 404})
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, cause)
    assert len(accepts(td)) == calls
    (limits,) = records_of(td.records, "run_limits")
    attestation = limits["model_attestation"]
    assert attestation["required"] is True
    assert (attestation["measurements_call_id"] is None) == (where == "measurements")
    if where != "measurements":
        (evidence,) = of(td, "evidence")
        outcome = outcomes(td)[evidence["call_id"]]
        if where == "chute-evidence":
            assert outcome["status"] == "failed" and "e2ee" not in outcome
        else:
            assert outcome["status"] == "completed" and outcome["e2ee"] == {"instances": []}


async def test_a_measurement_list_that_does_not_parse_stops_unavailable(tmp_path) -> None:
    chutes = make_chutes()
    chutes.rows = []  # an empty list
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_unavailable")
    (limits,) = records_of(td.records, "run_limits")
    (measurements,) = of(td, "measurements")
    assert limits["model_attestation"]["measurements_call_id"] == measurements["call_id"]
    assert len(accepts(td)) == 2


@pytest.mark.parametrize(
    "edit, cause, failing",
    [
        (
            lambda c: c.nras_changes.update(
                {"*": {"overall": {"x-nvidia-overall-att-result": False}}}
            ),
            "model_attestation_failed",
            "I7",
        ),
        (lambda c: c.status.update({"nras": 503}), "model_attestation_unavailable", "I7"),
        (
            lambda c: c.intel.pcs.status.update({"tcb_info": 404}),
            "model_attestation_unavailable",
            "I3",
        ),
        (lambda c: c.intel.pcs.drop.add("qe_identity"), "model_attestation_unavailable", "I3"),
        (
            lambda c: setattr(
                c, "rows", [measurement_row(name="other", version="9.9.9") | {"mrtd": "C3" * 48}]
            ),
            "model_attestation_failed",
            "I6",
        ),
        (lambda c: setattr(c.intel, "policy_passes", False), "model_attestation_failed", "I3"),
    ],
    ids=["nvidia-false", "nras-503", "pcs-404", "no-issuer-chain", "no-row", "tcb-policy"],
)
async def test_an_instance_that_does_not_pass_stops_the_run(tmp_path, edit, cause, failing) -> None:
    chutes = make_chutes()
    edit(chutes)
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, cause)
    (evidence,) = of(td, "evidence")
    (verdict,) = outcomes(td)[evidence["call_id"]]["e2ee"]["instances"]
    assert verdict["verdict"] == ("fail" if cause.endswith("failed") else "unavailable")
    assert verdict["checks"][failing] != "pass"
    assert not chutes.invoked


async def test_the_second_instance_passes_when_the_first_does_not(tmp_path, monkeypatch) -> None:
    chutes = make_chutes(2)
    chutes.nras_changes["instance-1"] = {"overall": {"x-nvidia-overall-att-result": False}}
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    (evidence,) = of(td, "evidence")
    verdicts = outcomes(td)[evidence["call_id"]]["e2ee"]["instances"]
    assert [(v["instance_id"], v["verdict"]) for v in verdicts] == [
        (IDS[0], "fail"),
        (IDS[1], "pass"),
    ]
    assert len(of(td, "gpu_keys")) == 1
    (chat,) = of(td, "chat")
    assert chat["e2ee"]["instance_id"] == IDS[1]
    found = j13(td, monkeypatch)
    assert found["run"] == "pass" and set(found["trials"].values()) == {"pass"}


async def test_a_tee_model_under_run_spec_v2_stops_before_any_attestation_call(tmp_path) -> None:
    """No J13 statement under run spec v2, so the runner refuses (fail closed)."""
    chutes = make_chutes()
    td = await e2ee_td(tmp_path, chutes, corpus="v3")
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_unavailable")
    assert [a["purpose"] for a in accepts(td)] == ["models"]
    (limits,) = records_of(td.records, "run_limits")
    assert limits["model_attestation"]["measurements_call_id"] is None


# A confidential chute whose model id has no ``-TEE`` suffix: the sandbox API's create-time guard
# (chutes-api ``runner_td.attested_model``) reads the suffix, or the catalog only for a ``"*"``
# limit entry, so through an exact limit entry it admits such a run under run spec v2.
SUFFIXLESS = "moonshotai/Kimi-K2.6-Confidential"


async def test_a_suffixless_confidential_chute_under_run_spec_v2_stops_before_any_attestation_call(
    tmp_path,
) -> None:
    """The runner stops a run whose recorded model list marks the model TEE when its signed spec is
    not run spec v3, whatever the model's id. The decision is the list's flag (J13's own reading),
    so a suffix-less confidential chute that the sandbox API's create-time guard lets through under
    run spec v2 is stopped ``model_attestation_unavailable`` after the models lookup and before any
    other call: no trial, nothing sent to the model, run_limits naming the lookup and no list."""
    chutes = make_chutes(model=SUFFIXLESS)
    assert not SUFFIXLESS.endswith("-TEE")
    decided = ss.model_attestation_decision(chutes.model_list(), SUFFIXLESS)
    assert (decided["required"], decided["chute_id"]) == (True, CHUTE)
    td = await e2ee_td(tmp_path, chutes, corpus="v3", model=SUFFIXLESS)
    assert td.spec["schema"] == ss.RUN_SPEC_SCHEMA_V8
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_unavailable")
    (models,) = accepts(td)
    assert models["purpose"] == "models"
    assert [(r.url.host, r.url.path) for r in chutes.requests] == [("llm.chutes.ai", "/v1/models")]
    assert not chutes.intel.pcs.requests  # type: ignore[attr-defined]
    (limits,) = records_of(td.records, "run_limits")
    assert limits["source_call_id"] == models["call_id"]
    assert limits["model_attestation"] == {
        "required": True,
        "measurements_call_id": None,
        "measurements_sha256": None,
        "measurements_bytes": None,
    }


async def test_a_suffixless_confidential_chute_under_run_spec_v3_is_attested_and_encrypted(
    tmp_path, monkeypatch
) -> None:
    """The same chute under run spec v3: attested at prepare, every call encrypted to the
    attested instance, and J13's own recomputation passes (the guard is the spec version, not
    the id)."""
    chutes = make_chutes(model=SUFFIXLESS)
    td = await e2ee_td(tmp_path, chutes, model=SUFFIXLESS)
    assert td.spec["schema"] == ss.RUN_SPEC_SCHEMA_V9
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    assert tuple(a["purpose"] for a in accepts(td) if a["trial_id"] is None) == PURPOSES
    (chat,) = of(td, "chat")
    assert chat["url"] == ss.E2EE_INVOKE_URL and chat["e2ee"]["chute_id"] == CHUTE
    assert not [r for r in chutes.requests if r.url.path.endswith("/chat/completions")]
    found = j13(td, monkeypatch)
    assert found["required"] is True and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


async def test_the_checks_are_decided_at_the_instant_the_evidence_outcome_records(
    tmp_path,
) -> None:
    """I1-I7 are decided at the attestation clock's one reading after the round's last call (NRAS's
    key set), right before the evidence outcome that carries the verdicts is appended (sandboxd
    stamps its wall_time from the same TD clock; R7 judges I3 at that recorded time), not at the
    evidence answer's arrival (the gate's clock), which no record carries."""
    import dataclasses
    from datetime import timedelta

    chutes = make_chutes()
    intel = chutes.intel
    later = AT + timedelta(seconds=30)
    read_after: list[str] = []
    judged: list[Any] = []

    def clock() -> Any:
        last = chutes.requests[-1]
        read_after.append(f"{last.url.host}{last.url.path}")
        return later

    def verify(raw: bytes, collateral: Any, *, now: Any) -> Any:
        judged.append(now)
        return intel(raw, collateral, now=now)

    attestation = dataclasses.replace(deps(chutes, verify_quote=verify), now=clock)
    td = await e2ee_td(tmp_path, chutes, attestation=attestation)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    jwks = httpx.URL(nras.NRAS_JWKS_URL)
    assert read_after == [f"{jwks.host}{jwks.path}"]
    assert judged == [later]
    # Nothing is recorded between the decision and the evidence outcome that carries it.
    (evidence,) = of(td, "evidence")
    (keys,) = of(td, "gpu_keys")
    sequence = [(r["op"], r.get("stage"), r["data"].get("call_id")) for r in td.records]
    keys_done = sequence.index(("model_call", "outcome", keys["call_id"]))
    assert sequence[keys_done + 1] == ("model_call", "outcome", evidence["call_id"])


async def test_a_tee_model_the_list_names_no_chute_for_stops_unavailable(tmp_path) -> None:
    chutes = make_chutes(model="moonshotai/Other-TEE")  # the list does not carry the run's model
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_unavailable")
    assert [a["purpose"] for a in accepts(td)] == ["models"]


async def test_a_runner_without_its_verifiers_stops_before_any_call(tmp_path, monkeypatch) -> None:
    """An image without chutes-attest (I3) stops every TEE run as unavailable: never a pass."""

    def missing() -> Any:
        raise MissingExtra("no chutes-attest")

    monkeypatch.setattr(attest.e2ee_checks, "offline_quote_verifier", missing)
    chutes = make_chutes()
    td = await e2ee_td(tmp_path, chutes, attestation=deps(chutes, verify_quote=None))
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_unavailable")
    assert [a["purpose"] for a in accepts(td)] == ["models"]


# ------------------------------------------------------------------------------- per call


async def test_spent_nonces_are_refreshed_by_a_new_listing(tmp_path, monkeypatch) -> None:
    chutes = make_chutes(nonces_per_instance=1)
    td = await e2ee_td(tmp_path, chutes, calls=3)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    listings = of(td, "e2e_instances")
    assert len(listings) == 3 and listings[0]["trial_id"] is None
    assert all(a["trial_id"] is not None and a["attempt"] == 1 for a in listings[1:])
    chats = of(td, "chat")
    assert len(chats) == 3 and len({c["e2ee"]["nonce"] for c in chats}) == 3
    assert len(of(td, "evidence")) == 1  # the same instance and key: no new evidence
    found = j13(td, monkeypatch)
    assert found["run"] == "pass" and set(found["trials"].values()) == {"pass"}


async def test_a_bucketed_nonce_is_sent_and_recorded_exactly_as_listed(
    tmp_path, monkeypatch
) -> None:
    """Chutes' minute-bucket nonces: every listed nonce is ``{unix_time // 60}.{token}`` and each
    instance also carries ``config_id`` and ``version``. The listing parses (the extra keys are
    not read), each call sends its listed nonce unchanged in ``X-E2E-Nonce``, the chat records
    name it exactly, and the run's records verify (J13)."""
    chutes = make_chutes(nonces_per_instance=2)
    plain = chutes.listing

    def bucketed() -> bytes:
        value = json.loads(plain())
        for item in value["instances"]:
            tokens = [f"29963249.{token}" for token in item["nonces"]]
            for old, new in zip(item["nonces"], tokens, strict=True):
                chutes.issued[new] = chutes.issued.pop(old)
            item.update(
                nonces=tokens,
                config_id="00000000-0000-4000-8000-0000000000c1",
                version="00000000-0000-5000-8000-0000000000e1",
            )
        return json.dumps(value).encode()

    monkeypatch.setattr(chutes, "listing", bucketed)
    sent: list[str] = []
    inner = transport(chutes)

    async def recording(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke":
            sent.append(request.headers["X-E2E-Nonce"])
        return await inner.handle_async_request(request)

    td = await e2ee_td(tmp_path, chutes, calls=2, provider_transport=httpx.MockTransport(recording))
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    nonces = [c["e2ee"]["nonce"] for c in of(td, "chat")]
    assert len(nonces) == 2 and sent == nonces and chutes.used == set(nonces)
    assert all(n.startswith("29963249.") and chutes.issued[n] for n in nonces)
    found = j13(td, monkeypatch)
    assert found["run"] == "pass" and set(found["trials"].values()) == {"pass"}


async def test_a_listing_about_to_expire_is_refreshed(tmp_path) -> None:
    clock = Clock()
    chutes = make_chutes()

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        clock.now += 60 - attest.NONCE_MARGIN
        await gate.chat([{"role": "user", "content": "two"}])
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, clock=clock, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert len(of(td, "e2e_instances")) == 2 and len(of(td, "chat")) == 2


async def test_a_refused_nonce_is_resent_with_a_fresh_listings_nonce(tmp_path, monkeypatch) -> None:
    """A 403 (the nonce invalid, expired or already used) refreshes the listing, and the
    resend takes a nonce of the new listing; no new evidence for the same instance and key."""
    chutes = make_chutes()
    chutes.invoke_answers.append(httpx.Response(403, json={"detail": "nonce used"}))
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    first, second = of(td, "chat")
    assert first["logical_call_id"] == second["logical_call_id"]
    assert (first["wire_attempt"], second["wire_attempt"]) == (1, 2)
    assert first["e2ee"]["nonce"] != second["e2ee"]["nonce"]
    listings = of(td, "e2e_instances")
    assert len(listings) == 2 and listings[1]["trial_id"] == first["trial_id"]
    order = [a["call_id"] for a in accepts(td)]
    assert order.index(first["call_id"]) < order.index(listings[1]["call_id"])
    assert order.index(listings[1]["call_id"]) < order.index(second["call_id"])
    assert "-l2-" in second["e2ee"]["nonce"]  # the fake's second listing issued it
    assert len(of(td, "evidence")) == 1
    refused = outcomes(td)[first["call_id"]]
    assert (refused["status"], refused["http_status"]) == ("failed", 403)
    assert refused["e2ee"] == gate_module.E2EE_UNOPENED
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    assert j13(td, monkeypatch)["run"] == "pass"


@pytest.mark.parametrize("status", [404, 409, 410])
async def test_an_instance_gone_is_dropped_for_another(tmp_path, monkeypatch, status) -> None:
    """404 or 410 (the instance gone) drops the instance for the run and the call is resent at
    once to another. So does 409, an answer for an instance not ready or draining ("discover a
    fresh E2E target"): no latch, no wait."""
    chutes = make_chutes(2)
    chutes.invoke_answers.append(httpx.Response(status, json={"detail": "gone"}))
    td = await e2ee_td(tmp_path, chutes, calls=2)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    chats = of(td, "chat")
    assert [c["e2ee"]["instance_id"] for c in chats] == [IDS[0], IDS[1], IDS[1]]
    assert chats[0]["logical_call_id"] == chats[1]["logical_call_id"]
    refused = outcomes(td)[chats[0]["call_id"]]
    assert (refused["status"], refused["http_status"]) == ("failed", status)
    assert refused["e2ee"] == gate_module.E2EE_UNOPENED
    # Both calls are answered by the other instance: the next call does not try the dropped one.
    assert [i["instance_id"] for i in chutes.invoked] == [IDS[1], IDS[1]]
    assert j13(td, monkeypatch)["run"] == "pass"


async def test_a_502_prefers_another_attested_instance(tmp_path) -> None:
    chutes = make_chutes(2)
    chutes.invoke_answers.append(httpx.Response(502, json={"detail": "key exchange"}))
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert [c["e2ee"]["instance_id"] for c in of(td, "chat")] == [IDS[0], IDS[1]]


@pytest.mark.parametrize("status", [429, 529])
async def test_a_429_is_resent_and_charged_nothing(tmp_path, monkeypatch, status) -> None:
    """A 429 waits and is resent; so is Chutes' 529 "overloaded". Each is a known refusal, charged
    nothing, and the trial completes; J13's recomputation over the run passes."""
    chutes = make_chutes()
    chutes.invoke_answers.append(httpx.Response(status, json={"detail": "capacity"}))
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    first, second = of(td, "chat")
    assert first["logical_call_id"] == second["logical_call_id"]
    assert (first["wire_attempt"], second["wire_attempt"]) == (1, 2)
    assert outcomes(td)[first["call_id"]]["http_status"] == status
    assert outcomes(td)[first["call_id"]]["e2ee"] == gate_module.E2EE_UNOPENED
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    stored = {digest: len(data) for (_, digest), data in td.sandbox_api.bodies.items()}
    trial = first["trial_id"]
    charged = ss.model_call_charges(td.records, trial, stored=stored)
    assert charged["requests"] == 2 and charged["tokens"] == 10
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


async def test_an_nginx_429_page_on_the_encrypted_path_is_resent_and_no_call_failed(
    tmp_path, monkeypatch
) -> None:
    """The invoke route's gateway answering its HTML 429 page (``text/html``, no JSON, no blob
    to open) is a 429 as any other: stored as received, charged nothing, waited out with the
    gate's jitter on the wait (0.02 s here, plus up to 25 %) and resent, and the trial completes;
    its ``model_calls`` counts one call and no failed call."""
    from tests.unit.test_gate_retry import NGINX_429

    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.02)
    monkeypatch.setattr(gate_module, "RETRY_JITTER", 0.25)
    jittered = gate_module.jittered
    waits: list[tuple[float, float]] = []

    def spy(delay: float, draw: float) -> float:
        waits.append((delay, jittered(delay, draw)))
        return waits[-1][1]

    monkeypatch.setattr(gate_module, "jittered", spy)
    chutes = make_chutes()
    chutes.invoke_answers.append(
        httpx.Response(429, headers={"content-type": "text/html"}, content=NGINX_429)
    )
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    first, second = of(td, "chat")
    assert first["logical_call_id"] == second["logical_call_id"]
    refused = outcomes(td)[first["call_id"]]
    assert (refused["status"], refused["http_status"]) == ("failed", 429)
    assert refused["e2ee"] == gate_module.E2EE_UNOPENED
    assert body(td, refused["response_sha256"]) == NGINX_429
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    ((delay, waited),) = waits
    assert delay == 0.02 and 0.02 <= waited <= 0.025
    stored = {digest: len(data) for (_, digest), data in td.sandbox_api.bodies.items()}
    trial = first["trial_id"]
    assert ss.model_call_charges(td.records, trial, stored=stored)["tokens"] == 10
    counted = ss.model_calls_aggregate(td.records, trial)
    assert (counted["calls"], counted["failed_calls"]) == (1, 0)


async def test_a_persistent_529_latches_the_trial_naming_529(tmp_path, monkeypatch) -> None:
    """A persistent 529 on the encrypted path, scaled (the 540 s deadline as 1.2 s, each wait
    0.4 s): every invoke answers 529. Each attempt is a stored ``failed`` outcome of the one logical
    call, charged nothing; when the next attempt could not start before the deadline the trial
    latches, without an attestation note, its cause naming 529."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.2)
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.4)
    chutes = make_chutes()
    chutes.invoke_answers.extend(
        httpx.Response(529, json={"detail": "overloaded"}) for _ in range(50)
    )
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        state = gate.state
        seen.append((state.latch_detail, state.latch_note, state.overloaded_cause))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    chats = of(td, "chat")
    attempts = len(chats)
    assert attempts >= 2 and len({c["logical_call_id"] for c in chats}) == 1
    assert [c["wire_attempt"] for c in chats] == list(range(1, attempts + 1))
    assert [outcomes(td)[c["call_id"]]["http_status"] for c in chats] == [529] * attempts
    assert seen == [("model_provider_error", None, f"upstream 529 after {attempts}")]
    stored = {digest: len(data) for (_, digest), data in td.sandbox_api.bodies.items()}
    charged = ss.model_call_charges(td.records, chats[0]["trial_id"], stored=stored)
    assert charged == {"requests": attempts, "tokens": 0}
    found = j13(td, monkeypatch)  # failed attempts to a passed instance: nothing unattested
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


@pytest.mark.parametrize("status", [404, 529])
async def test_a_listing_refresh_that_fails_latches_naming_only_a_529(
    tmp_path, status, call_waits
) -> None:
    """The second call needs a fresh listing (one nonce per instance) and the listing answers
    ``status``. A 529 is sent again, as every attestation call's is, up to MAX_FETCH_ATTEMPTS;
    a 404 is final. The trial latches ``model_attestation_unavailable`` either way, its cause
    naming the listing's answer; only the 529's is the overloaded cause. The trial result's
    message carries the cause after the note for both. The call waits and lists again until its
    deadline before it latches."""
    chutes = make_chutes(nonces_per_instance=1)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.status["instances"] = status
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        state = gate.state
        seen.append((state.latch_note, state.latch_cause, state.overloaded_cause))
        messages.append(claim_message(state))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    messages: list[str] = []
    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    cause = f"the instance listing could not be refreshed: upstream {status}"
    assert seen == [("model_attestation_unavailable", cause, cause if status == 529 else None)]
    assert messages == [f"the model gate latched: model_attestation_unavailable; {cause}"]
    refreshes = [a for a in of(td, "e2e_instances") if a["trial_id"] is not None]
    looks = {}
    for a in refreshes:
        looks.setdefault(a["logical_call_id"], []).append(a["wire_attempt"])
    assert len(looks) >= 2  # it listed again while it waited
    for attempts in looks.values():
        assert attempts == (
            list(range(1, gate_module.MAX_FETCH_ATTEMPTS + 1)) if status == 529 else [1]
        )
    assert len(chutes.invoked) == 1 and len(of(td, "chat")) == 1


@pytest.mark.parametrize("then", ["send", "unavailable"])
async def test_the_deadline_passing_after_a_529_names_the_529(tmp_path, monkeypatch, then) -> None:
    """The encrypted path, scaled (the 540 s deadline as 1.0 s, the wait 0.3 s): the first attempt
    is answered 529; finding the next attempt's instance and nonce takes past the deadline. The
    latch's cause names the 529 the call stood on, whether the instance came (``send``: nothing
    more is sent) or attestation gave none (``unavailable``: its note and reason kept)."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.0)
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.3)
    chutes = make_chutes()
    chutes.invoke_answers.append(httpx.Response(529, json={"detail": "overloaded"}))
    real = attest.ModelAttestation.choose
    calls: list[int] = []

    async def slow_second(self, state, deadline, avoid, **kw):
        calls.append(1)
        if len(calls) == 2:
            await asyncio.sleep(1.0)
            if then == "unavailable":
                raise gate_module.AttestationUnavailable(
                    "the call's deadline passed before an instance"
                )
        return await real(self, state, deadline, avoid, **kw)

    monkeypatch.setattr(attest.ModelAttestation, "choose", slow_second)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        state = gate.state
        seen.append((state.latch_note, state.overloaded_cause))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    reason = (
        "the deadline passed before the send"
        if then == "send"
        else "the call's deadline passed before an instance"
    )
    note = "model_attestation_unavailable" if then == "unavailable" else None
    assert seen == [(note, f"upstream 529 after 1; {reason}")]
    assert len(of(td, "chat")) == 1 and len(chutes.invoked) == 0


async def test_an_instance_first_listed_mid_run_is_verified_before_use(
    tmp_path, monkeypatch
) -> None:
    chutes = make_chutes(2, nonces_per_instance=1)
    chutes.listing_ids = [IDS[0]]
    chutes.chute_omit = {IDS[1]}

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.listing_ids = [IDS[1]]  # the first instance is no longer listed
        chutes.chute_omit = set()
        await gate.chat([{"role": "user", "content": "two"}])
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    first, second = of(td, "evidence")
    assert first["trial_id"] is None and second["trial_id"] is not None
    assert second["url"] == first["url"]  # the chute's keyless route, the run's nonce
    (verdict,) = outcomes(td)[second["call_id"]]["e2ee"]["instances"]
    assert verdict["instance_id"] == IDS[1] and verdict["verdict"] == "pass"
    chats = of(td, "chat")
    assert [c["e2ee"]["instance_id"] for c in chats] == [IDS[0], IDS[1]]
    assert chats[1]["e2ee"]["evidence_call_id"] == second["call_id"]
    found = j13(td, monkeypatch)
    assert found["run"] == "pass" and set(found["trials"].values()) == {"pass"}
    assert [i["result"] for i in found["instances"]] == ["pass", "pass"]


async def test_no_attested_instance_latches_the_trial_and_sends_nothing(
    tmp_path, call_waits
) -> None:
    chutes = make_chutes(nonces_per_instance=1)

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.status["instances"] = 404  # the listing can no longer be refreshed
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        assert gate.state.latch_note == "model_attestation_unavailable"
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert len(chutes.invoked) == 1 and len(of(td, "chat")) == 1


async def test_a_reply_that_does_not_decrypt_latches_the_trial(tmp_path, monkeypatch) -> None:
    chutes = make_chutes(seal_to_other_key=True)
    td = await e2ee_td(tmp_path, chutes, calls=2)
    await asyncio.wait_for(td.start(), 60)
    (chat,) = of(td, "chat")  # no resend after an AEAD failure
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "aead_failed")
    assert outcome["e2ee"]["aead"] == "failed" and outcome["e2ee"]["response_model"] is None
    assert outcome["response_sha256"] == outcome["e2ee"]["ciphertext_sha256"]
    assert kinds(td)[outcome["response_sha256"]] == "model_response"
    (posted,) = [json.loads(r.content) for r in td.seen("result")]
    assert posted["class"] == "failed"
    found = j13(td, monkeypatch)
    assert found["run"] == "pass"  # a failed call to a passed instance: nothing unattested


async def test_a_reply_naming_another_model_fails_i8_and_latches(tmp_path, monkeypatch) -> None:
    chutes = make_chutes(reply_model="moonshotai/Kimi-K2.5")
    notes: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for n in range(2):
            with pytest.raises(gate_module.GateRefused):
                await gate.chat([{"role": "user", "content": f"step {n}"}])
        notes.append((gate.state.latch_detail, gate.state.latch_note))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert notes == [("model_provider_error", "model_attestation_failed")]
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_unusable")
    assert outcome["e2ee"] == {
        "aead": "ok",
        "ciphertext_sha256": outcome["e2ee"]["ciphertext_sha256"],
        "ciphertext_bytes": outcome["e2ee"]["ciphertext_bytes"],
        "response_model": "moonshotai/Kimi-K2.5",
    }


async def test_a_bounded_decompression_refuses_a_gzip_bomb(tmp_path) -> None:
    """The decrypted reply inflates at most 16 MiB: a bomb is a reply that
    does not decrypt to a usable body, and the trial latches. A whole answer (a QA run's gates
    send the call whole; a streamed answer carries no gzip and is bounded as it is assembled,
    tests/unit/test_runner_e2ee_stream.py)."""
    from chutes_sandboxes.e2ee import crypto

    chutes = make_chutes()
    whole = chatting()

    async def runner(ctx):
        ctx.gate.e2ee_stream = False
        return await whole(ctx)

    def bomb(request: httpx.Request) -> httpx.Response:
        inst = chutes.instance(request.headers["x-instance-id"])
        handle = inst.handle
        ctx = handle.e2e_new_ctx()
        compressed = handle.e2e_decrypt_request(ctx, request.content)
        sent = json.loads(gzip.decompress(compressed))
        handle.e2e_set_client_pk(ctx, base64.b64decode(sent["e2e_response_pk"]))
        inflated = gzip.compress(b" " * (crypto.MAX_PLAINTEXT_BYTES + 1))
        return httpx.Response(200, content=handle.e2e_encrypt_response(ctx, inflated))

    chutes.invoke_answers.append(bomb)
    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    (chat,) = of(td, "chat")
    outcome = outcomes(td)[chat["call_id"]]
    assert outcome["status"] == "failed" and outcome["e2ee"]["aead"] == "failed"


# ------------------------------------------------------- the OpenShell variant (run spec v4)


async def test_a_variant_run_on_a_tee_model_relays_its_calls_end_to_end_encrypted(
    tmp_path, monkeypatch
) -> None:
    """A variant run (run spec v4 on a v5 runner; the relay serves Chutes TEE models (E2EE) and
    OpenRouter) is attested before any trial as a run spec v3 is, so the
    gate has its E2EE (``gate.e2ee``) when the relay starts. The trial's relay call (Claude Code's
    Messages shape) reaches the attested instance encrypted on the invoke URL, never the
    plaintext route; its ``model_call`` carries ``via: "relay"``, the ``relay_call`` pair names
    its logical call, and J13's own recomputation passes. The trial's end closes its token on
    the relay (``child.finish_gate``)."""
    from chutes_sandboxes_runner import relay as rl
    from chutes_sandboxes_runner import variant

    from tests.unit.test_td_main import _relay_material, _variant_runner, _variant_spec

    started: list = []
    real = variant.start_relay

    async def spy(**kwargs):
        served = await real(**kwargs)
        started.append(served)
        return served

    monkeypatch.setattr(variant, "start_relay", spy)
    seen: dict[str, Any] = {}

    async def relaying(ctx):
        (served,) = started
        gate = ctx.gate
        seen["e2ee"] = gate.e2ee
        gate.start_trial(ctx.trial_id, ctx.attempt)
        token = rl.mint_token()
        served.relay.open_trial(ctx.trial_id, token, gate)  # as RunnerRelay.admit does
        seen["token"], seen["trial_id"] = token, ctx.trial_id
        body = json.dumps(
            {
                "model": MODEL,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "step 0"}],
            }
        ).encode()
        seen["answer"] = await served.relay.handle(
            "POST", "/v1/messages?beta=true", {"x-api-key": token}, body
        )
        return trial_result(ctx, "failed")

    chutes = make_chutes()
    spki, material = _relay_material()
    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=relaying,
        spec_edit=_variant_spec,
        session_edit=_variant_runner(spki),
    )
    td.sink.handover_doc["relay"] = material
    td.env.relay_listen = ("127.0.0.1", 0)
    result = await asyncio.wait_for(td.start(), 60)
    assert result.finish_status == "completed"
    assert td.spec["schema"] == ss.RUN_SPEC_SCHEMA_V7
    assert (td.finish_body()["state"], td.finish_body()["reason"]) == ("completed", None)
    # Attested before any trial, exactly as a run spec v3 (the prepare calls, run-level).
    prepare = [a for a in accepts(td) if a["trial_id"] is None]
    assert tuple(a["purpose"] for a in prepare) == PURPOSES
    assert seen["e2ee"] is not None
    (limits,) = records_of(td.records, "run_limits")
    assert limits["model_attestation"]["required"] is True
    # The relay's one call, answered from the attested instance.
    answer = seen["answer"]
    assert answer.status == 200, answer.body
    reply = json.loads(answer.body)
    assert reply["type"] == "message" and reply["content"][0]["type"] == "text"
    (chat,) = of(td, "chat")
    assert chat["via"] == "relay" and chat["trial_id"] == seen["trial_id"]
    assert chat["url"] == ss.E2EE_INVOKE_URL
    assert (chat["e2ee"]["chute_id"], chat["e2ee"]["instance_id"]) == (CHUTE, IDS[0])
    outcome = outcomes(td)[chat["call_id"]]
    assert outcome["status"] == "completed" and outcome["e2ee"]["aead"] == "ok"
    assert len(chutes.invoked) == 1
    assert not [r for r in chutes.requests if r.url.path.endswith("/chat/completions")]
    (relay_accept,) = records_of(td.records, "relay_call", "accept")
    (relay_outcome,) = records_of(td.records, "relay_call", "outcome")
    assert relay_accept["trial_id"] == seen["trial_id"]
    assert relay_accept["path"] == "/v1/messages"  # without its query
    assert relay_outcome["status"] == "delivered"
    assert relay_outcome["logical_call_id"] == chat["logical_call_id"]
    assert ss.relay_call_requests(td.records, seen["trial_id"]) == [("POST", "/v1/messages")]
    # The trial's end closed its token on the relay.
    (served,) = started
    assert [trial.closed for trial in served.relay._trials.values()] == [True]
    # Custody: the program key and the run credential as before; the token in no record or body.
    _custody(td, chutes)
    assert seen["token"].encode() not in ss.canonical(td.records)
    for data in td.sandbox_api.bodies.values():
        assert seen["token"].encode() not in data
    # J13's own recomputation over these records and bodies passes for the run spec v4.
    found = j13(td, monkeypatch)
    assert found["required"] is True and found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


# ---------------------------------------------------------------- non-TEE and OpenRouter


async def test_a_non_tee_chutes_model_run_looks_up_the_list_and_stays_plaintext(tmp_path) -> None:
    """Every Chutes run makes the models lookup: a model the list does not
    mark TEE is called in plaintext as before, with no attestation call, and run_limits names
    the lookup and the window the list gives."""
    td = await make_td(tmp_path, golden="GT-04", runner=chatting(1))
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    purposes = [a["purpose"] for a in accepts(td)]
    assert purposes == ["models", "chat"]
    (limits,) = records_of(td.records, "run_limits")
    assert limits["source_call_id"] == accepts(td)[0]["call_id"]
    assert limits["max_input_tokens"] == 262144 and "model_attestation" not in limits
    (chat,) = of(td, "chat")
    assert chat["url"] == "https://llm.chutes.ai/v1/chat/completions" and "e2ee" not in chat


async def test_an_openrouter_model_run_makes_no_attestation_call(tmp_path) -> None:
    """A Harbor run's models lookup gives its context window whatever the provider; an
    OpenRouter model's run makes no attestation call and records no model attestation."""

    def openrouter(spec: dict) -> None:
        spec["model"]["provider"] = "openrouter"

    td = await make_td(tmp_path, golden="GT-04", runner=chatting(1), spec_edit=openrouter)
    await asyncio.wait_for(td.start(), 60)
    assert [a["purpose"] for a in accepts(td)] == ["models", "chat"]
    (limits,) = records_of(td.records, "run_limits")
    assert limits["source_call_id"] == accepts(td)[0]["call_id"]
    assert "model_attestation" not in limits


# ------------------------------------------------------------------------- the attestation


def test_the_evidence_nonce_is_the_shared_modules_and_the_librarys() -> None:
    from chutes_sandboxes.e2ee import nonce as e2ee_nonce

    session = "ab" * 32
    assert ss.model_evidence_nonce(session, CHUTE) == e2ee_nonce.chute_evidence_nonce(
        session, CHUTE
    )


def test_the_decision_is_j13s_reading() -> None:
    assert attest.decision(None, MODEL)["required"] is None
    listed = json.dumps({"data": [{"id": MODEL, "chute_id": CHUTE}]}).encode()
    assert attest.decision(listed, MODEL) == ss.model_attestation_decision(listed, MODEL)
    assert attest.decision(listed, MODEL)["required"] is True


# ------------------------------------------------------------- the gate's recorded fetch


async def _fetch_gate(handler):
    from tests.fakes.runner_td import gate_run

    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    run = await gate_run(transport=httpx.MockTransport(wrapped), trial=None)
    return run, seen


async def test_a_fetch_is_written_before_it_is_sent_and_stored_as_its_kind() -> None:
    run, seen = await _fetch_gate(lambda r: httpx.Response(200, content=b"[]"))
    fetched = await run.gate.fetch(
        purpose="measurements", url=ss.MEASUREMENTS_URL, logical_call_id="measurements-1"
    )
    assert fetched.ok and fetched.stored == b"[]" and fetched.answered_at is not None
    (accept,) = run.accepts()
    assert (accept["purpose"], accept["method"], accept["trial_id"]) == (
        "measurements",
        "GET",
        None,
    )
    assert accept["reserved"] == {"requests": 0, "tokens": 0} and "e2ee" not in accept
    request = ss.canonical({"method": "GET", "path": "/servers/tee/measurements"})
    assert run.store.bodies[("model_request", accept["request_sha256"])] == request
    (outcome,) = run.outcomes()
    assert outcome["status"] == "completed" and "e2ee" not in outcome
    assert run.store.bodies[("model_measurements", outcome["response_sha256"])] == b"[]"
    (sent,) = seen
    assert "authorization" not in sent.headers


async def test_a_fetch_sends_the_key_only_when_asked() -> None:
    run, seen = await _fetch_gate(lambda r: httpx.Response(200, content=b'{"instances":[]}'))
    await run.gate.fetch(
        purpose="e2e_instances",
        url=ss.e2e_instances_url(CHUTE),
        logical_call_id="l",
        auth=True,
        e2ee={**dict.fromkeys(ss.ACCEPT_E2EE_KEYS), "chute_id": CHUTE},
    )
    assert seen[0].headers["authorization"] == f"Bearer {KEY}"
    assert run.accepts()[0]["e2ee"]["chute_id"] == CHUTE
    assert KEY.encode() not in ss.canonical(run.sink.records)


@pytest.mark.parametrize(
    "answer, status, error, withheld, stored",
    [
        (httpx.Response(404, content=b"no"), "failed", "upstream_404", None, True),
        (
            httpx.Response(200, content=b"x" * 2048),
            "failed",
            "body_too_large",
            "body_too_large",
            False,
        ),
        (
            httpx.Response(200, content=KEY.encode()),
            "failed",
            "secret_in_body",
            "secret_in_body",
            False,
        ),
    ],
    ids=["not-200", "too-large", "secret"],
)
async def test_a_fetch_that_does_not_complete_is_recorded_failed(
    answer, status, error, withheld, stored
) -> None:
    run, _seen = await _fetch_gate(lambda r: answer)
    fetched = await run.gate.fetch(
        purpose="gpu_keys", url=nras.NRAS_JWKS_URL, logical_call_id="k", max_bytes=1024
    )
    assert not fetched.ok
    (outcome,) = run.outcomes()
    assert (outcome["status"], outcome["error_code"], outcome["withheld"]) == (
        status,
        error,
        withheld,
    )
    assert ("model_gpu_keys" in run.stored_kinds()) is stored


async def test_a_fetch_without_an_answer_is_outcome_unknown() -> None:
    def lost(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("lost")

    run, _seen = await _fetch_gate(lost)
    fetched = await run.gate.fetch(purpose="gpu_keys", url=nras.NRAS_JWKS_URL, logical_call_id="k")
    assert fetched.status is None and fetched.call_id is not None
    (outcome,) = run.outcomes()
    assert outcome["status"] == "outcome_unknown" and outcome["response_received"] is False


async def test_a_request_carrying_a_secret_is_never_sent() -> None:
    run, seen = await _fetch_gate(lambda r: httpx.Response(200))
    fetched = await run.gate.fetch(
        purpose="gpu_verdict",
        url=nras.NRAS_ATTEST_URL,
        logical_call_id="g",
        method="POST",
        content=json.dumps({"leak": CREDENTIAL}).encode(),
    )
    assert fetched.error == "secret_in_body" and fetched.call_id is None
    assert not seen and not run.accepts()


async def test_a_collateral_answer_not_in_its_form_is_recorded_unusable() -> None:
    def form(reply) -> bytes:
        raise e2ee_collateral.CollateralError("no")

    run, _seen = await _fetch_gate(lambda r: httpx.Response(200, content=b"crl"))
    fetched = await run.gate.fetch(
        purpose="collateral",
        url=e2ee_collateral.ROOT_CA_CRL_URL,
        logical_call_id="c",
        stored_form=form,
    )
    assert fetched.error == "upstream_unusable" and not fetched.ok
    (outcome,) = run.outcomes()
    assert (outcome["status"], outcome["error_code"]) == ("failed", "upstream_unusable")
    assert run.store.bodies[("model_collateral", outcome["response_sha256"])] == b"crl"


async def test_a_deferred_outcome_is_appended_with_its_e2ee_form() -> None:
    run, _seen = await _fetch_gate(lambda r: httpx.Response(200, content=b'{"evidence":[]}'))
    nonce = "ab" * 32
    fetched = await run.gate.fetch(
        purpose="evidence",
        url=ss.chute_evidence_url(CHUTE, nonce),
        logical_call_id="e",
        e2ee={**dict.fromkeys(ss.ACCEPT_E2EE_KEYS), "chute_id": CHUTE, "nonce": nonce},
        defer=True,
    )
    assert fetched.ok and not run.outcomes()
    await run.gate.append_deferred(fetched, e2ee={"instances": []})
    (outcome,) = run.outcomes()
    assert outcome["status"] == "completed" and outcome["e2ee"] == {"instances": []}
    await run.gate.append_deferred(fetched, e2ee={"instances": []})  # once only
    assert len(run.outcomes()) == 1


@pytest.mark.parametrize("status", [503, 529])
async def test_fetch_retrying_resends_as_wire_attempts_of_one_call(status) -> None:
    """An attestation call answered 503, or Chutes' 529 "overloaded", is sent again as wire attempt
    2 of the same logical call; one that keeps answering so stops after MAX_FETCH_ATTEMPTS."""
    answers = [httpx.Response(status), httpx.Response(200, content=b"[]")]
    run, _seen = await _fetch_gate(lambda r: answers.pop(0))
    fetched = await run.gate.fetch_retrying(
        budget=10.0,
        sleep=_nosleep,
        purpose="measurements",
        url=ss.MEASUREMENTS_URL,
        logical_call_id="m",
    )
    assert fetched.ok and fetched.wire_attempt == 2
    first, second = run.accepts()
    assert first["logical_call_id"] == second["logical_call_id"] == "m"
    assert (first["wire_attempt"], second["wire_attempt"]) == (1, 2)
    always = [httpx.Response(status)] * 10
    run, _seen = await _fetch_gate(lambda r: always.pop(0))
    await run.gate.fetch_retrying(
        budget=10.0, sleep=_nosleep, purpose="gpu_keys", url=nras.NRAS_JWKS_URL, logical_call_id="k"
    )
    assert len(run.accepts()) == gate_module.MAX_FETCH_ATTEMPTS


async def test_j13_fails_a_run_whose_run_limits_name_another_source(tmp_path, monkeypatch) -> None:
    """Through the shared module's copy: the runner names its models lookup as
    run_limits.source_call_id; a record naming another call fails J13 (sek8s 23fbf395)."""
    chutes = make_chutes()
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert j13(td, monkeypatch)["run"] == "pass"
    (measurements,) = of(td, "measurements")
    for record in td.records:
        if record["op"] == "run_limits":
            record["data"]["source_call_id"] = measurements["call_id"]
    found = j13(td, monkeypatch)
    assert found["run"] == "fail"
    assert any("source_call_id" in item["reason"] for item in found["findings"])


@pytest.mark.parametrize(
    "change, note",
    [
        ({"overall": {"x-nvidia-overall-att-result": False}}, "model_attestation_failed"),
        ("nras-503", "model_attestation_unavailable"),
    ],
    ids=["refused", "undecided"],
)
async def test_a_later_instance_that_does_not_pass_latches_with_its_cause(
    tmp_path, change, note, call_waits
) -> None:
    """Only the newly listed instance remains, and its own verdict does not pass: the call is
    never sent, and the trial's latch names a refused instance as failed and an undecided one as
    unavailable."""
    chutes = make_chutes(2, nonces_per_instance=1)
    chutes.listing_ids = [IDS[0]]
    chutes.chute_omit = {IDS[1]}
    notes: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.listing_ids = [IDS[1]]
        chutes.chute_omit = set()
        if change == "nras-503":
            chutes.status["nras"] = 503
        else:
            chutes.nras_changes["instance-2"] = change
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        notes.append(gate.state.latch_note)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert notes == [note]
    assert len(chutes.invoked) == 1 and len(of(td, "chat")) == 1
    second = of(td, "evidence")[1]
    (verdict,) = outcomes(td)[second["call_id"]]["e2ee"]["instances"]
    assert verdict["verdict"] == ("fail" if note.endswith("failed") else "unavailable")


# ------------------------------------------------------------- instance failures and J6
#
# One of two attested instances stops answering while the other answers: calls with no reply by
# their deadline and calls answered HTTP 500. The encrypted path records an outcome without a
# reply in the chat call's E2EE form, so J6 passes, and the instance failure cools the instance
# down.

NO_REPLY_CAUSE = "instance failure: no reply by the call's deadline"


def stalling(
    chutes: FakeChutes,
    *,
    stalled: frozenset[str] = frozenset(),
    lost: frozenset[str] = frozenset(),
    error: type[httpx.HTTPError] = httpx.RemoteProtocolError,
    message: str = "Server disconnected without sending a response.",
    answer: Callable[[httpx.Request], httpx.Response] | None = None,
) -> httpx.MockTransport:
    """``transport`` with the invoke route never answering a call encrypted to an instance in
    ``stalled``, and, for one in ``lost``, ``answer``'s response
    when given, else the connection failing with ``error`` and ``message`` (by default httpcore's
    for a peer that closed the connection without a response)."""
    inner = transport(chutes)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke":
            instance = request.headers.get("x-instance-id")
            if instance in stalled:
                chutes.requests.append(request)
                await asyncio.sleep(3600)
            if instance in lost:
                chutes.requests.append(request)
                if answer is not None:
                    return answer(request)
                raise error(message, request=request)
        return await inner.handle_async_request(request)

    return httpx.MockTransport(handler)


class MiniJ6(ss._Check):
    """What J6 reads of a cross-check view, for ``sandbox_session._Check.j6`` as it stands: the
    shared module's rule, byte for byte the one the sandbox API's cross-check (chutes-api
    ``api/sandbox/session.py``) and client 0.4.6's verifier run. The run's spec, the runner chain's
    records, each body the TD stored as referenced and available, and no claim; ``_Check.__init__``
    (the signed chain's walk) is not run."""

    def __init__(self, td, records: list[dict] | None = None) -> None:
        self.spec = td.spec
        self.claims: dict = {}
        self.records = records if records is not None else list(td.records)
        self.refs = {
            (kind, digest): len(data) for (kind, digest), data in td.sandbox_api.bodies.items()
        }
        self.blobs = {digest: len(data) for (_kind, digest), data in td.sandbox_api.bodies.items()}
        self.runner_sid = RUNNER_SID


def j6(td, trial_id: str, records: list[dict] | None = None) -> tuple:
    return MiniJ6(td, records).j6(trial_id)


def in_the_earlier_form(td, call_id: str) -> list[dict]:
    """The runner chain with ``call_id``'s outcome in an earlier runner's form of an encrypted
    call without a reply: no ``e2ee`` (J6 fails it)."""
    records = copy.deepcopy(td.records)
    for record in records:
        outcome = (record["op"], record["stage"]) == ("model_call", "outcome")
        if outcome and record["data"]["call_id"] == call_id:
            del record["data"]["e2ee"]
    return records


def claim_message(state: gate_module.GateState) -> str:
    """The trial result's ``model_provider_error`` message for the gate's latch, as harbor_run
    gives it (``results.compute_claim`` with ``GateState.named_cause``)."""
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=state.latched,
            gate_detail=state.latch_detail,
            gate_note=state.latch_note,
            gate_cause=state.named_cause,
        )
    )
    (item,) = [d for d in claim.detail if d["code"] == "model_provider_error"]
    return item["message"]


def _unopened(outcome: dict) -> None:
    """An encrypted call's attempt without a reply, as the runner records it."""
    assert (outcome["status"], outcome["error_code"]) == ("outcome_unknown", "model_provider_error")
    assert outcome["response_received"] is False and outcome["http_status"] is None
    assert outcome["response_sha256"] is None and outcome["usage"] is None
    assert outcome["e2ee"] == gate_module.E2EE_UNOPENED
    assert set(outcome["e2ee"]) == set(ss.CHAT_OUTCOME_E2EE_KEYS)


async def test_no_reply_by_the_deadline_is_an_instance_failure_recorded_in_its_e2ee_form(
    tmp_path, monkeypatch
) -> None:
    """Scaled (the 540 s deadline as 0.6 s): the instance the call is encrypted to never answers.
    The attempt is ``outcome_unknown``, its reservation kept, and carries the chat call's E2EE
    form, no blob opened (``E2EE_UNOPENED``): J6 passes, and the same chain in an earlier runner's
    form (no ``e2ee``) fails J6 at that outcome. No reply when the deadline passed is an instance
    failure: the instance cools down, and the trial's latch names
    it in its fixed form, which the result's message carries. J13 still passes."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 0.6)
    chutes = make_chutes(2)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused) as info:
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state, set(gate.e2ee.cooling), str(info.value)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=stalling(chutes, stalled=frozenset({IDS[0]})),
    )
    await asyncio.wait_for(td.start(), 60)
    (chat,) = of(td, "chat")
    assert chat["e2ee"]["instance_id"] == IDS[0] and not chutes.invoked
    outcome = outcomes(td)[chat["call_id"]]
    _unopened(outcome)
    stored = {digest: len(data) for (_, digest), data in td.sandbox_api.bodies.items()}
    charged = ss.model_call_charges(td.records, chat["trial_id"], stored=stored)
    assert charged == {"requests": 1, "tokens": chat["reserved"]["tokens"]}
    ((state, cooling, message),) = seen
    assert (state.latch_detail, state.latch_note, state.latch_cause) == (
        "model_provider_error",
        None,
        NO_REPLY_CAUSE,
    )
    assert state.instance_failure_cause == state.named_cause == NO_REPLY_CAUSE
    assert state.overloaded_cause is None
    assert claim_message(state) == f"the model gate latched: {NO_REPLY_CAUSE}"
    assert message == f"upstream: {NO_REPLY_CAUSE}"
    assert cooling == {IDS[0]}
    # J6, unchanged: the recorded form passes; the earlier form fails at that outcome.
    assert j6(td, chat["trial_id"]) == ("pass", None)
    verdict, at = j6(td, chat["trial_id"], in_the_earlier_form(td, chat["call_id"]))
    assert verdict == "fail" and at["call_id"] == chat["call_id"]
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


async def test_a_stalled_instance_cools_down_and_the_next_calls_go_to_the_one_that_answers(
    tmp_path, monkeypatch
) -> None:
    """Scaled (the deadline as 0.6 s): two attested instances, the first
    listed stalls and the other answers. The first trial's call goes to the stalled one and has
    no reply at its deadline, an instance failure: the instance cools down. The second trial's
    calls, made after that, go to the instance that answers, though the stalled one is listed
    first with unused nonces. Both trials' J6 and J13 pass,
    and no instance is verified again."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 0.6)
    chutes = make_chutes(2)
    stalled_done = asyncio.Event()
    states: dict[str, Any] = {}

    async def runner(ctx):
        role = "stalled" if not states else "answered"
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        states[role] = (ctx.trial_id, gate.state)
        if role == "stalled":
            with pytest.raises(gate_module.GateRefused):
                await gate.chat([{"role": "user", "content": "stalls"}])
            stalled_done.set()
        else:
            await stalled_done.wait()
            for n in range(2):
                await gate.chat([{"role": "user", "content": f"answered {n}"}])
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        task_ids=["task-0", "task-1"],
        provider_transport=stalling(chutes, stalled=frozenset({IDS[0]})),
    )
    await asyncio.wait_for(td.start(), 60)
    stalled_trial, stalled_state = states["stalled"]
    answered_trial, answered_state = states["answered"]
    chats = of(td, "chat")
    assert [(c["trial_id"], c["e2ee"]["instance_id"]) for c in chats] == [
        (stalled_trial, IDS[0]),
        (answered_trial, IDS[1]),
        (answered_trial, IDS[1]),
    ]
    done = outcomes(td)
    _unopened(done[chats[0]["call_id"]])
    for chat in chats[1:]:
        assert done[chat["call_id"]]["status"] == "completed"
        assert done[chat["call_id"]]["e2ee"]["aead"] == "ok"
    assert [i["instance_id"] for i in chutes.invoked] == [IDS[1], IDS[1]]
    assert stalled_state.named_cause == NO_REPLY_CAUSE and not answered_state.latched
    assert len(of(td, "evidence")) == 1
    for trial in (stalled_trial, answered_trial):
        assert j6(td, trial) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


@pytest.mark.parametrize("status", [500, 501, 507, 520])
async def test_an_instance_failure_answer_is_sent_at_once_to_another_attested_instance(
    tmp_path, monkeypatch, status
) -> None:
    """Chutes answers 500 "Instance returned status 500" for a stalled instance. A 5xx other than
    502, 503, 504 and 529 is an instance failure:
    a stored ``failed`` outcome in the E2EE form, charged its reservation (it may have been
    processed); the instance cools down, and the call goes at once, as wire attempt 2 of the same
    logical call, to the other attested instance, where it completes. The trial's next call goes
    there too, though the failed instance is listed first. Nothing latches; J6 and J13 pass."""
    chutes = make_chutes(2)
    chutes.invoke_answers.append(
        httpx.Response(status, json={"detail": f"Instance returned status {status}"})
    )
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for n in range(2):
            await gate.chat([{"role": "user", "content": f"step {n}"}])
        seen.append((gate.state.latched, set(gate.e2ee.cooling)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    assert seen == [(False, {IDS[0]})]
    chats = of(td, "chat")
    assert [c["e2ee"]["instance_id"] for c in chats] == [IDS[0], IDS[1], IDS[1]]
    assert [c["wire_attempt"] for c in chats] == [1, 2, 1]
    assert chats[0]["logical_call_id"] == chats[1]["logical_call_id"] != chats[2]["logical_call_id"]
    done = outcomes(td)
    failed = done[chats[0]["call_id"]]
    assert (failed["status"], failed["http_status"], failed["error_code"]) == (
        "failed",
        status,
        f"upstream_{status}",
    )
    assert failed["e2ee"] == gate_module.E2EE_UNOPENED
    assert [done[c["call_id"]]["status"] for c in chats[1:]] == ["completed", "completed"]
    assert [i["instance_id"] for i in chutes.invoked] == [IDS[1], IDS[1]]
    stored = {digest: len(data) for (_, digest), data in td.sandbox_api.bodies.items()}
    charged = ss.model_call_charges(td.records, chats[0]["trial_id"], stored=stored)
    used = sum(done[c["call_id"]]["usage"]["total_tokens"] for c in chats[1:])
    assert charged == {"requests": 3, "tokens": chats[0]["reserved"]["tokens"] + used}
    assert j6(td, chats[0]["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}


async def test_an_instance_failure_with_no_other_attested_instance_goes_to_it_after_the_backoff(
    tmp_path, monkeypatch
) -> None:
    """Only one attested instance, and it answers 500: the call is not sent back to it at once. A
    fresh listing names no other (``choose`` says so at once, ``others_now``), so the call waits
    the backoff and the instance is allowed again, cooling down as it is; the call completes
    there. Another call still goes to the only instance, cooling down or not (no other attested
    instance exists)."""
    waits: list[float] = []

    def backoff(attempt: int) -> float:
        waits.append(attempt)
        return 0.0

    monkeypatch.setattr(gate_module, "_backoff", backoff)
    chutes = make_chutes(1)
    chutes.invoke_answers.append(
        httpx.Response(500, json={"detail": "Instance returned status 500"})
    )
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        answer = await gate.chat([{"role": "user", "content": "one"}])
        loop = asyncio.get_running_loop()
        other = await gate.e2ee.choose(gate.state, loop.time() + 5, set())
        seen.append((gate.state, answer, other.instance_id, set(gate.e2ee.cooling)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state, answer, other, cooling),) = seen
    assert isinstance(answer, dict) and not state.latched
    assert other == IDS[0] and cooling == {IDS[0]}
    assert waits == [2]  # the backoff before the second wire attempt
    first, second = of(td, "chat")
    assert outcomes(td)[first["call_id"]]["http_status"] == 500
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    assert first["e2ee"]["instance_id"] == second["e2ee"]["instance_id"] == IDS[0]
    assert j6(td, first["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_the_cool_down_ends_only_with_a_listing_fetched_after_it(tmp_path) -> None:
    """The cool-down (``attest.COOL_DOWN_SECONDS``, 900 s) on the listing's own clock: the
    instance that answered 500 is not chosen while it lasts, nor after it ends until a listing
    fetched since then names it again with the key it was verified under; then it is chosen
    again on its standing verdict, with no new evidence call. The trial's calls stay on the
    other instance, which answered them, so from the third call on that one is at capacity
    (its back-off): the third call still goes to it, the fourth to the first instance."""
    clock = Clock()
    chutes = make_chutes(2)
    chutes.invoke_answers.append(
        httpx.Response(500, json={"detail": "Instance returned status 500"})
    )
    cooled = attest.COOL_DOWN_SECONDS

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])  # 500 there, then the other
        clock.now += cooled - 1  # cooling; the listing is stale and refreshed
        await gate.chat([{"role": "user", "content": "two"}])
        clock.now += 2  # the cool-down is over; the listing was fetched before it ended
        gate.e2ee.capacity(IDS[1])
        await gate.chat([{"role": "user", "content": "three"}])
        clock.now += 60  # a listing fetched after it ended
        gate.e2ee.capacity(IDS[1])
        await gate.chat([{"role": "user", "content": "four"}])
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, clock=clock, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    assert [c["e2ee"]["instance_id"] for c in of(td, "chat")] == [
        IDS[0],
        IDS[1],
        IDS[1],
        IDS[1],
        IDS[0],
    ]
    assert len(of(td, "e2e_instances")) == 3 and len(of(td, "evidence")) == 1


@pytest.mark.parametrize("then", ["send", "unavailable"])
async def test_the_deadline_passing_after_an_instance_failure_names_it(
    tmp_path, monkeypatch, then
) -> None:
    """As for a 529 (``test_the_deadline_passing_after_a_529_names_the_529``), scaled: the first
    attempt is answered 500; finding another instance for the resend takes past the deadline. The
    latch names the instance failure the call stood on, whether the instance came (nothing more
    is sent) or attestation gave none (its note and reason kept). The resend asked for an
    instance other than one cooling down."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.0)
    chutes = make_chutes(2)
    chutes.invoke_answers.append(
        httpx.Response(500, json={"detail": "Instance returned status 500"})
    )
    real = attest.ModelAttestation.choose
    asked: list[bool] = []

    async def slow_second(self, state, deadline, avoid, **kw):
        asked.append(kw.get("others_only", False))
        if len(asked) == 2:
            await asyncio.sleep(1.0)
            if then == "unavailable":
                raise gate_module.AttestationUnavailable(
                    "the call's deadline passed before an instance"
                )
        return await real(self, state, deadline, avoid, **kw)

    monkeypatch.setattr(attest.ModelAttestation, "choose", slow_second)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state.latch_note, gate.state.named_cause, claim_message(gate.state)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    reason = (
        "the deadline passed before the send"
        if then == "send"
        else "the call's deadline passed before an instance"
    )
    cause = f"instance failure: upstream 500 after 1; {reason}"
    note = "model_attestation_unavailable" if then == "unavailable" else None
    prefix = f"{note}; " if note else ""
    assert seen == [(note, cause, f"the model gate latched: {prefix}{cause}")]
    assert asked == [False, True]
    assert len(of(td, "chat")) == 1 and len(chutes.invoked) == 0


async def test_instance_failures_count_against_the_calls_resends_at_once(
    tmp_path, monkeypatch
) -> None:
    """An instance failure's resend at once is counted with 403's and 404's against
    MAX_PROMPT_RETRIES (here 0): past it the call does not latch; it waits its backoff, every
    instance allowed again, and the next attempt completes."""
    monkeypatch.setattr(gate_module, "MAX_PROMPT_RETRIES", 0)
    waits: list[int] = []

    def backoff(attempt: int) -> float:
        waits.append(attempt)
        return 0.0

    monkeypatch.setattr(gate_module, "_backoff", backoff)
    chutes = make_chutes(2)
    chutes.invoke_answers.append(
        httpx.Response(500, json={"detail": "Instance returned status 500"})
    )
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        answer = await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state.latched, answer))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((latched, answer),) = seen
    assert not latched and isinstance(answer, dict)
    assert waits == [1]  # the one backoff, after the first attempt
    first, second = of(td, "chat")
    assert outcomes(td)[first["call_id"]]["http_status"] == 500
    assert outcomes(td)[second["call_id"]]["status"] == "completed"


class CutBody(httpx.AsyncByteStream):
    """A response body the peer cuts after its first bytes: closed (httpcore's
    ``RemoteProtocolError``) or reset (``ReadError``)."""

    def __init__(self, reset: bool = False) -> None:
        self.reset = reset

    async def __aiter__(self):
        yield b'{"detail": '
        if self.reset:
            raise httpx.ReadError("[Errno 104] Connection reset by peer")
        raise httpx.RemoteProtocolError(
            "peer closed connection without sending complete message body (received 11 bytes, "
            "expected 100)"
        )


def _cut(status: int, reset: bool = False) -> Callable[[httpx.Request], httpx.Response]:
    return lambda request: httpx.Response(
        status, headers={"Content-Length": "100", "Retry-After": "5"}, stream=CutBody(reset)
    )


ENDS: dict[str, dict[str, Any]] = {
    "connection lost": {"error": httpx.RemoteProtocolError},
    "read error": {"error": httpx.ReadError},
    "malformed response": {
        "error": httpx.RemoteProtocolError,
        "message": "illegal status line: bytearray(b'NOT HTTP')",
    },
    "a 200 cut after its head": {"answer": _cut(200)},
    "a 429 cut after its head": {"answer": _cut(429)},
    "a 429 reset after its head": {"answer": _cut(429, reset=True)},
}


# Each far end's end: its outcome's status and error code, and the response's status and the
# body's bytes that came after its head (none before a head). A lost reply is outcome_unknown; a
# 429 cut after its head is handled as that 429.
LOST: dict[str, tuple[str, str, int | None, int | None]] = {
    "connection lost": ("outcome_unknown", "connection_ended_remote_protocol_error", None, None),
    "read error": ("outcome_unknown", "connection_ended_read_error", None, None),
    "malformed response": (
        "outcome_unknown",
        "malformed_reply_remote_protocol_error",
        None,
        None,
    ),
    "a 200 cut after its head": ("outcome_unknown", "reply_cut_remote_protocol_error", 200, 11),
    "a 429 cut after its head": ("failed", "upstream_429_other", 429, 11),
    "a 429 reset after its head": ("failed", "upstream_429_other", 429, 11),
}


@pytest.mark.parametrize("end", [*ENDS, "trial ended"])
async def test_an_encrypted_call_ended_without_a_reply_carries_its_e2ee_form(
    tmp_path, monkeypatch, end
) -> None:
    """J6's other cases of an encrypted call without a reply: the far end ends the connection
    before an answer (closed, or reset while the answer is read), a response is cut after its
    head (a 200, or a 429 whose Retry-After was read) or is not HTTP, and the trial ends
    (Harbor's agent phase) while the call is in flight. Each is ``outcome_unknown`` with
    ``E2EE_UNOPENED`` and J6 passes.

    The far end's ends are lost replies (gate.py module docstring, "Lost replies"): each has its
    error code and the bytes that came after a head stored as its response, nothing cools down,
    and the call is sent again and completes; a 429 cut after its head is handled as that 429
    (its Retry-After held, then sent again). The trial's end is not the instance's: the result
    names no cause. (A failed connection is resent:
    ``test_a_single_blip_at_the_gateway_is_resent_after_the_backoff_not_latched``.)"""
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 0.0)
    chutes = make_chutes(2)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "one"}]))
        if end == "trial ended":
            for _ in range(500):
                if gate.state.open_calls:
                    break
                await asyncio.sleep(0.01)
            gate.end_agent_phase()
            with pytest.raises(gate_module.GateRefused):
                await call
        else:
            assert isinstance(await call, dict)
        seen.append((gate.state, set(gate.e2ee.cooling)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    transport_ = (
        stalling(chutes, lost=frozenset({IDS[0]}), **ENDS[end])
        if end in ENDS
        else stalling(chutes, stalled=frozenset({IDS[0]}))
    )
    td = await e2ee_td(tmp_path, chutes, runner=runner, provider_transport=transport_)
    await asyncio.wait_for(td.start(), 60)
    chat, *rest = of(td, "chat")
    ((state, cooling),) = seen
    assert cooling == set()
    if end == "trial ended":
        assert rest == []
        _unopened(outcomes(td)[chat["call_id"]])
        assert state.latch_cause == "the trial ended before the call's outcome"
        assert state.named_cause is None
        assert claim_message(state) == "the model gate latched"
    else:
        settled, code, status, received = LOST[end]
        outcome = outcomes(td)[chat["call_id"]]
        assert (outcome["status"], outcome["error_code"]) == (settled, code)
        assert (outcome["http_status"], outcome["response_bytes"]) == (status, received)
        assert outcome["e2ee"] == gate_module.E2EE_UNOPENED and outcome["usage"] is None
        (resent,) = rest
        assert outcomes(td)[resent["call_id"]]["status"] == "completed"
        assert resent["wire_attempt"] == 2 and not state.latched
    assert j6(td, chat["trial_id"]) == ("pass", None)
    verdict, _at = j6(td, chat["trial_id"], in_the_earlier_form(td, chat["call_id"]))
    assert verdict == "fail"


# ------------------------------------------------- instance choice, cool-down and named causes
# An instance that failed a call, cooling instances, a sealed trial, and ``named_cause`` for
# 429/502/503/504.

R500 = {"detail": "Instance returned status 500"}


async def test_a_call_never_returns_to_an_instance_that_failed_it(
    tmp_path, monkeypatch, call_waits
) -> None:
    """The first instance answers 500 (it cools down; wire attempt 2 goes to the other), the
    other answers 404 (dropped for the run). An instance that failed a call is not chosen again
    for that call while another attested instance is listed, and no later attempt of the call
    goes to an instance cooling down: a fresh listing names no other, so the call would wait the
    backoff and allow the first again; with no room for it before the deadline the trial latches
    naming the call's last instance failure, with no attestation note, as when no other instance
    was listed at all. The 404 takes the other out only until a later listing names it, and
    never again for this call."""
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 5.0)
    chutes = make_chutes(2)
    chutes.invoke_answers += [
        httpx.Response(500, json=R500),
        httpx.Response(404, json={"detail": "Instance not found"}),
    ]
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused) as info:
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state, str(info.value), set(gate.e2ee.cooling), set(gate.e2ee.dropped)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    chats = of(td, "chat")
    assert [c["e2ee"]["instance_id"] for c in chats] == [IDS[0], IDS[1]]
    assert [c["wire_attempt"] for c in chats] == [1, 2]
    assert len({c["logical_call_id"] for c in chats}) == 1
    assert not chutes.invoked  # neither attempt reached an instance's side
    assert [outcomes(td)[c["call_id"]]["http_status"] for c in chats] == [500, 404]
    ((state, message, cooling, dropped),) = seen
    cause = "instance failure: upstream 500 after 2; no other attested instance"
    assert (state.latch_detail, state.latch_note, state.latch_cause) == (
        "model_provider_error",
        None,
        cause,
    )
    assert state.instance_failure_cause == state.named_cause == cause
    assert claim_message(state) == f"the model gate latched: {cause}"
    assert message == "instance failure: no other attested instance"
    assert cooling == {IDS[0]} and dropped == set()
    listings = of(td, "e2e_instances")
    assert listings[0]["trial_id"] is None and len(listings) >= 2  # the call's fresh listing
    assert all(a["trial_id"] is not None for a in listings[1:])
    assert j6(td, chats[0]["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_choose_never_picks_an_instance_the_call_excludes(tmp_path) -> None:
    """``exclude`` on its own. In the gate an instance that failed a call also cools down for longer
    than the call's deadline, so ``others_only`` alone would keep it out; here the excluded instance
    is attested, listed first, has unused nonces and is not cooling down. ``choose`` never picks it
    for the call that excludes it, not even when ``avoid`` names the only other one, and with it the
    only instance listed raises ``NO_OTHER_INSTANCE`` (the gate's "no other attested instance"
    latch) rather than the plain refusal. The exclusion is the call's alone: it neither drops nor
    cools the instance, and a call without it is sent there."""
    chutes = make_chutes(2)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        session = gate.e2ee
        loop = asyncio.get_running_loop()
        excluded = frozenset({IDS[0]})
        picks = []
        for avoid in (set(), {IDS[1]}):
            choice = await session.choose(
                gate.state, loop.time() + 5, avoid, others_only=True, exclude=excluded
            )
            picks.append(choice.instance_id)
        chutes.listing_ids = [IDS[0]]  # the next listing names the excluded instance only
        session.refresh()
        with pytest.raises(gate_module.AttestationUnavailable) as info:
            await session.choose(
                gate.state, loop.time() + 5, set(), others_only=True, exclude=excluded
            )
        unexcluded = await session.choose(gate.state, loop.time() + 5, set(), others_only=True)
        seen.append(
            (
                picks,
                info.value.reason,
                info.value.note,
                unexcluded.instance_id,
                dict(session.cooling),
                set(session.dropped),
            )
        )
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((picks, reason, note, unexcluded, cooling, dropped),) = seen
    assert picks == [IDS[1], IDS[1]]
    assert (reason, note) == (gate_module.NO_OTHER_INSTANCE, "model_attestation_unavailable")
    assert unexcluded == IDS[0]
    assert cooling == {} and dropped == set()
    assert not of(td, "chat") and not chutes.invoked
    listings = of(td, "e2e_instances")
    assert [a["trial_id"] is None for a in listings] == [True, False]  # one fresh listing


async def test_an_instance_failure_resend_takes_a_fresh_listing_for_the_other_instance(
    tmp_path, monkeypatch
) -> None:
    """One nonce per instance. The first call spends the first instance's; the second goes to the
    other, which answers 500. The resend may not go back to the failed instance, and the first has
    no unused nonce left in the listing, so ``choose`` takes a fresh listing and the resend
    completes on the first instance there."""
    chutes = make_chutes(2, nonces_per_instance=1)

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.invoke_answers.append(httpx.Response(500, json=R500))
        await gate.chat([{"role": "user", "content": "two"}])
        assert not gate.state.latched and set(gate.e2ee.cooling) == {IDS[1]}
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    chats = of(td, "chat")
    assert [c["e2ee"]["instance_id"] for c in chats] == [IDS[0], IDS[1], IDS[0]]
    assert [c["wire_attempt"] for c in chats] == [1, 1, 2]
    assert [i["instance_id"] for i in chutes.invoked] == [IDS[0], IDS[0]]
    listings = of(td, "e2e_instances")
    assert [a["trial_id"] is None for a in listings] == [True, False]
    assert chats[2]["e2ee"]["nonce"] != chats[0]["e2ee"]["nonce"]
    assert len(of(td, "evidence")) == 1  # the first instance's standing verdict
    assert j6(td, chats[0]["trial_id"]) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_a_resend_whose_listing_refresh_fails_latches_in_form_5(tmp_path, call_waits) -> None:
    """The resend after an instance failure needs a fresh listing, and the
    listing answers 404. The trial latches ``model_attestation_unavailable`` with the instance
    failure it stood on and the listing's problem: form 5 with another listing problem, which
    the batch rule keeps final."""
    chutes = make_chutes(2, nonces_per_instance=1)
    seen: list[Any] = []

    def fail_then_break_listing(request: httpx.Request) -> httpx.Response:
        chutes.status["instances"] = 404
        return httpx.Response(500, json=R500)

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])  # the first instance's only nonce
        await gate.chat([{"role": "user", "content": "two"}])  # the other's
        chutes.listing_ids = [IDS[0]]  # the next listing names the first only
        chutes.invoke_answers.append(fail_then_break_listing)
        with pytest.raises(gate_module.GateRefused) as info:
            await gate.chat([{"role": "user", "content": "three"}])
        seen.append((gate.state, str(info.value)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert [c["e2ee"]["instance_id"] for c in of(td, "chat")] == [IDS[0], IDS[1], IDS[0]]
    ((state, message),) = seen
    cause = (
        "instance failure: upstream 500 after 1; the instance listing could not be refreshed: "
        "upstream 404"
    )
    assert (state.latch_note, state.latch_cause, state.named_cause) == (
        "model_attestation_unavailable",
        cause,
        cause,
    )
    assert message == "model_attestation_unavailable: no attested instance"
    assert claim_message(state) == (
        "the model gate latched: model_attestation_unavailable; instance failure: upstream 500 "
        "after 1; the instance listing could not be refreshed: upstream 404"
    )


async def test_an_attestation_failure_while_standing_on_an_instance_failure_opens_with_it(
    tmp_path, monkeypatch
) -> None:
    """The resend after an instance failure finds only a refused instance. The latch's note is
    ``model_attestation_failed`` and its cause the instance failure with the attestation's reason;
    ``named_cause`` returns that cause, and the trial result's message opens with the note, so it
    reads as the attestation failure (a batch stop) before anything else."""
    chutes = make_chutes(2)
    chutes.invoke_answers.append(httpx.Response(500, json=R500))
    real = attest.ModelAttestation.choose

    async def choose(self, state, deadline, avoid, **kw):
        if kw.get("others_only"):
            raise gate_module.AttestationUnavailable(
                "no listed instance is attested with an unused nonce", "model_attestation_failed"
            )
        return await real(self, state, deadline, avoid, **kw)

    monkeypatch.setattr(attest.ModelAttestation, "choose", choose)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused) as info:
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state, str(info.value)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    ((state, message),) = seen
    cause = "instance failure: upstream 500 after 1; no listed instance is attested with an unused nonce"
    assert (state.latch_note, state.latch_cause) == ("model_attestation_failed", cause)
    assert state.instance_failure_cause == state.named_cause == cause
    assert message == "model_attestation_failed: no attested instance"
    assert claim_message(state) == f"the model gate latched: model_attestation_failed; {cause}"
    assert claim_message(state).startswith("the model gate latched: model_attestation_failed")


async def test_with_every_instance_cooling_the_earliest_ending_cool_down_is_chosen(
    tmp_path, call_waits
) -> None:
    """Two attested instances both cool down, the second listed one first (it answered
    500 first). A call made while every attested instance listed is cooling goes to the one
    whose cool-down ends first, though the listing now names the other first (Chutes orders the
    listing at random)."""
    clock = Clock()
    chutes = make_chutes(2)
    chutes.listing_ids = [IDS[1], IDS[0]]
    chutes.invoke_answers.append(httpx.Response(500, json=R500))
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])  # 500 at the second; resent
        clock.now += 100
        chutes.invoke_answers.append(httpx.Response(500, json=R500))
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])  # 500 at the first; none left
        chutes.listing_ids = [IDS[0], IDS[1]]
        gate.e2ee.refresh()
        loop = asyncio.get_running_loop()
        choice = await gate.e2ee.choose(gate.state, loop.time() + 5, set())
        seen.append((gate.state.latch_cause, dict(gate.e2ee.cooling), choice.instance_id))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, clock=clock, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert [c["e2ee"]["instance_id"] for c in of(td, "chat")] == [IDS[1], IDS[0], IDS[0]]
    ((cause, cooling, chosen),) = seen
    assert cause == "instance failure: upstream 500 after 1; no other attested instance"
    ends = attest.COOL_DOWN_SECONDS
    assert cooling == {IDS[1]: 1000 + ends, IDS[0]: 1100 + ends}
    assert chosen == IDS[1]  # the earliest-ending cool-down, listed second


@pytest.mark.parametrize("which", ["first attempt", "resend after 500"])
async def test_a_seal_while_an_encrypted_attempt_is_written_sends_nothing(
    tmp_path, monkeypatch, which
) -> None:
    """The trial is sealed while an attempt's request body is stored (no send and no open call
    yet, so the seal latches nothing). Nothing more is sent: the accepted
    attempt is ``outcome_unknown`` in the chat call's E2EE form, no blob opened (J6 passes), and
    the trial latches "the trial ended before the call was sent"."""
    chutes = make_chutes(2)
    if which == "resend after 500":
        chutes.invoke_answers.append(httpx.Response(500, json=R500))
    gates: list[Any] = []
    stores = {"chat": 0}
    real_store = gate_module.ModelGate._store

    async def store(self, kind, data):
        ok = await real_store(self, kind, data)
        trial_gate = gates[0] if gates else None
        if kind == "model_request" and trial_gate is not None and b'"messages"' in data:
            stores["chat"] += 1
            if stores["chat"] == (1 if which == "first attempt" else 2):
                trial_gate.end_agent_phase()
        return ok

    monkeypatch.setattr(gate_module.ModelGate, "_store", store)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gates.append(gate)
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused) as info:
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state, str(info.value)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    invokes = [r for r in chutes.requests if r.url.path == "/e2e/invoke"]
    chats = of(td, "chat")
    assert len(chats) == (1 if which == "first attempt" else 2)
    assert len(invokes) == len(chats) - 1  # the sealed attempt was never sent
    assert not chutes.invoked
    _unopened(outcomes(td)[chats[-1]["call_id"]])
    ((state, message),) = seen
    assert message == "the trial ended before the call was sent"
    assert state.latch_cause == gate_module.SEALED_BEFORE_SEND and state.named_cause is None
    assert state.open_calls == 0 and not state.sends
    assert j6(td, chats[0]["trial_id"]) == ("pass", None)


@pytest.mark.parametrize("status", [429, 502, 503, 504])
async def test_a_persistent_resent_refusal_latches_the_trial_naming_it(
    tmp_path, monkeypatch, status
) -> None:
    """``named_cause`` for 429/502/503/504 on the encrypted path, scaled as
    ``test_a_persistent_529_latches_the_trial_naming_529``: every invoke answers ``status``. The
    trial latches when the next attempt could not start before the deadline, with no attestation
    note, and its result's message names the refusal in the 529's form, not the bare "the model gate
    latched". J13 still passes."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.2)
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.4)
    chutes = make_chutes()
    chutes.invoke_answers.extend(httpx.Response(status, json={"detail": "busy"}) for _ in range(50))
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state, claim_message(gate.state)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    chats = of(td, "chat")
    attempts = len(chats)
    assert attempts >= 2 and len({c["logical_call_id"] for c in chats}) == 1
    assert [outcomes(td)[c["call_id"]]["http_status"] for c in chats] == [status] * attempts
    ((state, message),) = seen
    cause = f"upstream {status} after {attempts}"
    assert (state.latch_detail, state.latch_note) == ("model_provider_error", None)
    assert state.latch_cause == state.resent_cause == state.named_cause == cause
    assert state.overloaded_cause is None and state.instance_failure_cause is None
    assert message == f"the model gate latched: {cause}"
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("then", ["send", "unavailable"])
async def test_the_deadline_passing_after_a_resent_refusal_names_it(
    tmp_path, monkeypatch, then, status
) -> None:
    """As ``test_the_deadline_passing_after_a_529_names_the_529``, with a 429 or 503: the latch
    names the refusal the call stood on when its deadline passed, whether the instance came
    (nothing more is sent) or attestation gave none (its note and reason kept), and the result's
    message carries it."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.0)
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.3)
    chutes = make_chutes()
    chutes.invoke_answers.append(httpx.Response(status, json={"detail": "busy"}))
    real = attest.ModelAttestation.choose
    calls: list[int] = []

    async def slow_second(self, state, deadline, avoid, **kw):
        calls.append(1)
        if len(calls) == 2:
            await asyncio.sleep(1.0)
            if then == "unavailable":
                raise gate_module.AttestationUnavailable(
                    "the call's deadline passed before an instance"
                )
        return await real(self, state, deadline, avoid, **kw)

    monkeypatch.setattr(attest.ModelAttestation, "choose", slow_second)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state.latch_note, gate.state.named_cause, claim_message(gate.state)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    reason = (
        "the deadline passed before the send"
        if then == "send"
        else "the call's deadline passed before an instance"
    )
    cause = f"upstream {status} after 1; {reason}"
    note = "model_attestation_unavailable" if then == "unavailable" else None
    prefix = f"{note}; " if note else ""
    assert seen == [(note, cause, f"the model gate latched: {prefix}{cause}")]
    assert len(of(td, "chat")) == 1 and len(chutes.invoked) == 0


# ------------------------------------------------------ the latch's cause in the signed result
# The named cause reaches the trial result the runner signs, in the form batch rule one_rerun_v2
# reads.


def latched_result(ctx: Any, state: gate_module.GateState) -> dict:
    """The trial's SL-05 result as harbor_run claims a trial whose gate latched (its gate fields,
    ``GateState.named_cause`` as the cause; no verdict binding, as when Harbor's agent stopped)."""
    from chutes_sandboxes_runner.results import build_result, utc_now

    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            harbor_verifier_rewards={"reward": 0},
            gate_latched=state.latched,
            gate_detail=state.latch_detail if state.latched else None,
            gate_note=state.latch_note if state.latched else None,
            gate_cause=state.named_cause if state.latched else None,
            gate_refusals=state.latch_refusals if state.latched else None,
            all_deleted=True,
        )
    )
    return build_result(
        run_id=ctx.run_id,
        trial_id=ctx.trial_id,
        task_id=ctx.task_id,
        set_id=ctx.set_doc["set_id"],
        attempt=ctx.attempt,
        harness={"name": "harbor", "version": "0.25.0"},
        grading=dict(ctx.set_doc["grading"]),
        sandboxes=[],
        claim=claim,
        binding=None,
        parser=None,
        patch=None,
        model_calls=ctx.gate.model_calls(ctx.trial_id),
        started_at=utc_now(),
        ended_at=utc_now(),
    )


@pytest.mark.parametrize("fault", [429, 502, 503, 504, 529, "connection ended", "not sent"])
async def test_the_latchs_named_cause_reaches_the_signed_result_and_one_rerun_v2_reruns_it(
    tmp_path, monkeypatch, fault
) -> None:
    """A trial on the encrypted path whose call still stands on a 429, 502, 503, 504 or 529
    at its deadline (scaled: the deadline 1.2 s, each wait 0.4 s), or whose call's connection the
    far end ended before a reply (two instances), latches with the cause in its fixed form. The
    result the runner posts is the one its ``trial_result`` record signs (``result_sha256`` over
    the bytes posted, ``detail_codes`` naming ``model_provider_error`` first), and its message
    names the cause. ``batch_rules`` ``one_rerun_v2`` re-runs that signed trial, as the API and
    verify-batch apply it; ``one_rerun_v1`` re-runs only the 529, and strict one-shot nothing."""
    from chutes_sandboxes_runner.records import canonical_body, sha256_hex

    from chutes_sandboxes import batch_rules as br

    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.2)
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.4)
    if fault == "connection ended":
        chutes = make_chutes(2)
        provider = stalling(chutes, lost=frozenset({IDS[0]}))
        cause = "instance failure: the connection ended before a reply"
    elif fault == "not sent":
        # The connect fails at the gateway; the first backoff
        # (2 s) would end past the 1.2 s deadline, so the call latches standing on it.
        chutes = make_chutes(2)
        provider = blip(chutes, httpx.ConnectError, 100)
        cause = "the request could not be sent after 1"
    else:
        chutes = make_chutes()
        chutes.invoke_answers.extend(
            httpx.Response(fault, json={"detail": "busy"}) for _ in range(50)
        )
        provider = None
    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await e2ee_td(tmp_path, chutes, runner=runner, provider_transport=provider)
    await asyncio.wait_for(td.start(), 60)
    chats = of(td, "chat")
    if fault == "not sent":
        assert len(chats) == 1
        assert outcomes(td)[chats[0]["call_id"]]["error_code"] == "request_not_sent"
    elif fault != "connection ended":
        cause = f"upstream {fault} after {len(chats)}"
        assert len(chats) >= 2 and {outcomes(td)[c["call_id"]]["http_status"] for c in chats} == {
            fault
        }
    (state,) = states
    assert state.latch_cause == state.named_cause == cause and state.latch_note is None
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    (signed,) = records_of(td.records, "trial_result")
    assert signed["trial_id"] == result["trial_id"] and signed["class"] == "failed"
    assert (
        signed["result_sha256"] == sha256_hex(posted.content) == sha256_hex(canonical_body(result))
    )
    assert signed["detail_codes"][0] == "model_provider_error"
    assert result["detail"][0] == {
        "source": "runner",
        "code": "model_provider_error",
        "sandbox_id": None,
        "seq": None,
        "message": f"the model gate latched: {cause}",
    }
    trial = {"id": result["trial_id"], "state": "finished", "result": result, "sandboxes": []}
    kind = (
        "529" if fault == 529 else "instance_failure" if isinstance(fault, str) else "retry_status"
    )
    assert br.rerun_decision(trial, list(td.records), br.RERUN_TWO)[:2] == (True, kind)
    v1 = br.rerun_decision(trial, list(td.records), br.RERUN_ONE)[:2]
    assert v1 == ((True, "529") if fault == 529 else (False, None))
    assert br.rerun_decision(trial, list(td.records), br.RERUN_NONE)[:2] == (False, None)
    assert j6(td, result["trial_id"]) == ("pass", None)


async def test_a_429_with_retry_after_on_the_encrypted_path_holds_the_runs_other_trial(
    tmp_path, monkeypatch, caplog
) -> None:
    """The run-wide hold on the encrypted path (scaled: the hold 0.3 s): the first trial's
    invoke is answered 429 with Retry-After, which holds the run's new calls; the second trial's
    call, made meanwhile, waits it out and is then encrypted and sent; both complete. The hold
    and the wait are runner journal lines, and J6 and J13 pass."""
    import logging

    caplog.set_level(logging.WARNING, logger="chutes_sandboxes_runner.gate")
    monkeypatch.setattr(gate_module, "run_hold_seconds", lambda retry_after, now=None: 0.3)
    chutes = make_chutes()
    chutes.invoke_answers.append(
        httpx.Response(429, headers={"Retry-After": "30"}, json={"detail": "rate limited"})
    )
    held = asyncio.Event()
    order: list[str] = []

    async def runner(ctx):
        role = "refused" if not order else "held"
        order.append(role)
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        if role == "refused":
            call = asyncio.ensure_future(gate.chat([{"role": "user", "content": "first"}]))
            for _ in range(1000):
                if gate.hold.until:
                    break
                await asyncio.sleep(0.005)
            held.set()
            await call
        else:
            await held.wait()
            await gate.chat([{"role": "user", "content": "second"}])
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner, task_ids=["task-0", "task-1"])
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    chats = of(td, "chat")
    assert [outcomes(td)[c["call_id"]]["http_status"] for c in chats].count(429) == 1
    assert sorted(outcomes(td)[c["call_id"]]["status"] for c in chats) == [
        "completed",
        "completed",
        "failed",
    ]
    lines = [r.getMessage() for r in caplog.records if r.name == "chutes_sandboxes_runner.gate"]
    refused_trial = chats[0]["trial_id"]
    (held_trial,) = {c["trial_id"] for c in chats} - {refused_trial}
    assert (
        "model gate: the run holds new model calls for 0.3 s "
        f"(trial {refused_trial}: upstream 429, Retry-After)"
    ) in lines
    assert any(line.startswith(f"model gate: trial {held_trial} waits ") for line in lines)
    for trial in (refused_trial, held_trial):
        assert j6(td, trial) == ("pass", None)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"


async def test_a_hold_that_begins_while_the_instance_is_chosen_is_waited_out_before_the_send(
    tmp_path, monkeypatch
) -> None:
    """On the encrypted path the run's hold is read again once the instance
    is chosen. A hold that begins while the call takes its instance (here: set from inside
    ``choose``, as another trial's 429 with Retry-After would during a listing refresh) is waited
    out before the attempt is written or sent; the call then completes."""
    chutes = make_chutes()
    real = attest.ModelAttestation.choose
    holds: list[float] = []

    async def choose_then_hold(self, state, deadline, avoid, **kw):
        choice = await real(self, state, deadline, avoid, **kw)
        gate = gates[0]
        if not holds:
            gate.hold.extend(asyncio.get_running_loop().time() + 0.3, "upstream 429")
            holds.append(gate.hold.until)
        return choice

    monkeypatch.setattr(attest.ModelAttestation, "choose", choose_then_hold)
    gates: list[Any] = []
    invoked: list[float] = []
    inner = transport(chutes)

    async def timed(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke":
            invoked.append(asyncio.get_running_loop().time())
        return await inner.handle_async_request(request)

    async def runner(ctx):
        gates.append(ctx.gate)
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.chat([{"role": "user", "content": "one"}])
        await ctx.gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path, chutes, runner=runner, provider_transport=httpx.MockTransport(timed)
    )
    await asyncio.wait_for(td.start(), 60)
    (chat,) = of(td, "chat")
    assert outcomes(td)[chat["call_id"]]["status"] == "completed"
    (until,) = holds
    (sent,) = invoked
    assert sent >= until


async def test_after_a_hold_wait_that_began_while_choosing_the_instance_is_chosen_again(
    tmp_path, monkeypatch
) -> None:
    """A hold that begins while the call takes its instance (set from inside ``choose``) is waited
    out, and then the instance is chosen again before anything of the attempt is written. Here the
    wait takes the chosen nonce past the margin before it expires (the listing's clock moved 60 s -
    ``NONCE_MARGIN`` meanwhile): the second choice refreshes the listing, and the one attempt sent
    carries the new listing's nonce; the first nonce is never sent."""
    clock = Clock()
    chutes = make_chutes()
    real = attest.ModelAttestation.choose
    chosen: list[tuple[float, str]] = []
    gates: list[Any] = []
    holds: list[float] = []

    async def choose_then_hold(self, state, deadline, avoid, **kw):
        choice = await real(self, state, deadline, avoid, **kw)
        now = asyncio.get_running_loop().time()
        chosen.append((now, choice.token))
        if len(chosen) == 1:
            gates[0].hold.extend(now + 0.3, "upstream 429")
            holds.append(gates[0].hold.until)
            clock.now += 60 - attest.NONCE_MARGIN
        return choice

    monkeypatch.setattr(attest.ModelAttestation, "choose", choose_then_hold)
    sent: list[tuple[float, str]] = []
    inner = transport(chutes)

    async def timed(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke":
            sent.append((asyncio.get_running_loop().time(), request.headers["X-E2E-Nonce"]))
        return await inner.handle_async_request(request)

    async def runner(ctx):
        gates.append(ctx.gate)
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.chat([{"role": "user", "content": "one"}])
        await ctx.gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path, chutes, clock=clock, runner=runner, provider_transport=httpx.MockTransport(timed)
    )
    await asyncio.wait_for(td.start(), 60)
    (until,) = holds
    (first, first_nonce), (second, second_nonce) = chosen
    assert first < until <= second
    (chat,) = of(td, "chat")
    assert chat["wire_attempt"] == 1 and chat["e2ee"]["nonce"] == second_nonce
    assert sent == [(sent[0][0], second_nonce)] and sent[0][0] >= until
    assert first_nonce != second_nonce and "-l2-" in second_nonce
    assert len(of(td, "e2e_instances")) == 2
    assert outcomes(td)[chat["call_id"]]["status"] == "completed"


async def test_a_call_under_a_hold_in_force_takes_no_nonce_until_it_ends(
    tmp_path, monkeypatch
) -> None:
    """The hold is read before the instance is chosen as well as after. A call made while the run's
    hold is in force (0.3 s, from another trial's 429 with Retry-After) takes its instance and nonce
    only once the hold ends, once."""
    chutes = make_chutes()
    real = attest.ModelAttestation.choose
    chosen: list[float] = []

    async def timed_choose(self, state, deadline, avoid, **kw):
        chosen.append(asyncio.get_running_loop().time())
        return await real(self, state, deadline, avoid, **kw)

    monkeypatch.setattr(attest.ModelAttestation, "choose", timed_choose)
    holds: list[float] = []

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        ctx.gate.hold.extend(asyncio.get_running_loop().time() + 0.3, "upstream 429")
        holds.append(ctx.gate.hold.until)
        await ctx.gate.chat([{"role": "user", "content": "one"}])
        await ctx.gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    (until,) = holds
    (at,) = chosen
    assert at >= until
    (chat,) = of(td, "chat")
    assert outcomes(td)[chat["call_id"]]["status"] == "completed"


# ------------------------------------------------- a request that could not be sent is resent
# (on the encrypted path as on the plaintext path)


def blip(chutes: FakeChutes, error: type[httpx.HTTPError], failures: int) -> httpx.MockTransport:
    """``transport`` with the first ``failures`` invoke calls failing with ``error`` (a connect or a
    write that fails at Chutes' gateway), whichever instance they name; the rest answered."""
    inner = transport(chutes)
    seen: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke":
            seen.append(request.headers.get("x-instance-id"))
            if len(seen) <= failures:
                chutes.requests.append(request)
                raise error("refused", request=request)
        return await inner.handle_async_request(request)

    return httpx.MockTransport(handler)


@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ConnectTimeout, httpx.WriteError])
async def test_a_single_blip_at_the_gateway_is_resent_after_the_backoff_not_latched(
    tmp_path, monkeypatch, error
) -> None:
    """A connect or write that fails at Chutes' gateway (the invoke URL; the
    instance is only a header) says nothing of the chosen instance. With the one attested
    instance, a single blip is ``outcome_unknown`` with ``E2EE_UNOPENED`` and ``request_not_sent``,
    latches nothing, cools nothing, and the call is sent again after the backoff (asked for once,
    after attempt 1; taken at once here) with a new nonce to that same instance, where it
    completes. J6 passes."""
    asked: list[int] = []

    def backoff(attempt: int) -> float:
        asked.append(attempt)
        return 0.0

    monkeypatch.setattr(gate_module, "_backoff", backoff)
    chutes = make_chutes()
    cooled: list[set] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        cooled.append(set(gate.e2ee.cooling))
        assert not gate.state.latched
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner, provider_transport=blip(chutes, error, 1))
    await asyncio.wait_for(td.start(), 60)
    first, second = of(td, "chat")
    assert (first["wire_attempt"], second["wire_attempt"]) == (1, 2)
    assert first["logical_call_id"] == second["logical_call_id"]
    assert first["e2ee"]["instance_id"] == second["e2ee"]["instance_id"] == IDS[0]
    assert first["e2ee"]["nonce"] != second["e2ee"]["nonce"]
    unsent = outcomes(td)[first["call_id"]]
    assert (unsent["status"], unsent["error_code"]) == ("outcome_unknown", "request_not_sent")
    assert unsent["response_received"] is False and unsent["e2ee"] == gate_module.E2EE_UNOPENED
    assert outcomes(td)[second["call_id"]]["status"] == "completed"
    assert asked == [1] and cooled == [set()]
    assert j6(td, first["trial_id"]) == ("pass", None)


async def test_the_gateway_failing_every_attempt_latches_after_the_charged_failure_bound(
    tmp_path, monkeypatch
) -> None:
    """Every attempt's connect fails at the gateway: the call is resent after each backoff (taken
    at once here) within ``MAX_CHARGED_FAILURES`` (2 here; ``MAX_PROMPT_RETRIES`` does not bound
    it), never cooling or excluding an instance, then latches standing on it in the plaintext
    path's form, "the request could not be sent after 3", which the result's message names
    (``fault_cause``)."""
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 0.0)
    monkeypatch.setattr(gate_module, "MAX_PROMPT_RETRIES", 0)
    monkeypatch.setattr(gate_module, "MAX_CHARGED_FAILURES", 2)
    chutes = make_chutes(2)
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        seen.append((gate.state, set(gate.e2ee.cooling)))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    provider = blip(chutes, httpx.ConnectError, 100)
    td = await e2ee_td(tmp_path, chutes, runner=runner, provider_transport=provider)
    await asyncio.wait_for(td.start(), 60)
    chats = of(td, "chat")
    assert len(chats) == 3
    assert {outcomes(td)[c["call_id"]]["error_code"] for c in chats} == {"request_not_sent"}
    ((state, cooling),) = seen
    cause = "the request could not be sent after 3"
    assert state.latch_cause == state.fault_cause == state.named_cause == cause
    assert state.instance_failure_cause is None and state.latch_note is None
    assert cooling == set()
    assert claim_message(state) == f"the model gate latched: {cause}"
    assert j6(td, chats[0]["trial_id"]) == ("pass", None)


@pytest.mark.parametrize("fault", ["upstream 500", "upstream 520", "not sent"])
async def test_a_plaintext_fault_reaches_the_signed_result_and_one_rerun_v2_reruns_it(
    tmp_path, monkeypatch, fault
) -> None:
    """On the plaintext path (a non-TEE Chutes model): a call still answered a 5xx other than 502,
    503, 504 and 529, or whose request could not be sent, after ``MAX_PROMPT_RETRIES`` resends (2
    here; the waits taken at once) latches naming it, and the result the runner posts, the one its
    ``trial_result`` record signs, carries that message. ``one_rerun_v2`` re-runs the signed trial;
    ``one_rerun_v1`` and strict one-shot do not."""
    from chutes_sandboxes_runner.records import canonical_body, sha256_hex

    from chutes_sandboxes import batch_rules as br
    from tests.fakes.runner_td import PLAIN_MODELS_BODY, provider

    monkeypatch.setattr(gate_module, "MAX_PROMPT_RETRIES", 2)
    monkeypatch.setattr(gate_module, "_backoff", lambda attempt: 0.0)

    def chat(request: httpx.Request) -> httpx.Response:
        if fault == "not sent":
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(int(fault.split()[1]), json={"detail": "internal error"})

    mock, _seen = provider(chat, models_body=PLAIN_MODELS_BODY)
    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        assert gate.e2ee is None  # the plaintext path
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "one"}])
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await make_td(tmp_path, corpus="v4", runner=runner, provider_transport=mock)
    await asyncio.wait_for(td.start(), 60)
    cause = "the request could not be sent after 3" if fault == "not sent" else f"{fault} after 3"
    (state,) = states
    assert state.latch_cause == state.fault_cause == state.named_cause == cause
    chats = [a for a in records_of(td.records, "model_call", "accept") if a["purpose"] == "chat"]
    assert len(chats) == 3
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    (signed,) = records_of(td.records, "trial_result")
    assert (
        signed["result_sha256"] == sha256_hex(posted.content) == sha256_hex(canonical_body(result))
    )
    assert result["detail"][0]["message"] == f"the model gate latched: {cause}"
    trial = {"id": result["trial_id"], "state": "finished", "result": result, "sandboxes": []}
    assert br.rerun_decision(trial, list(td.records), br.RERUN_TWO)[:2] == (
        True,
        "instance_failure",
    )
    assert br.rerun_decision(trial, list(td.records), br.RERUN_ONE)[:2] == (False, None)
    assert br.rerun_decision(trial, list(td.records), br.RERUN_NONE)[:2] == (False, None)


# ------------------------------------------------------------ the runner attests on demand
#
# A pool of about 29 one-GPU instances whose listings each name 5: a fresh listing can name none
# of the instances the run has attested, and the runner attests the newly listed ones within its
# evidence budget and rate.


def pool_chutes(n: int, seed: int = 4242, listed: int = 5) -> tuple[FakeChutes, list[str]]:
    """``n`` instances of one RTX PRO 6000 signing SPT on an ``8xpro_6000`` row (the Qwen chute's
    one-GPU form), each listing naming ``listed`` of them at random (seeded), one nonce each, so
    a call often needs a fresh listing, as the trials' listings rotated every minute."""
    import hashlib
    import random
    import uuid

    ids = [
        str(uuid.UUID(bytes=hashlib.sha256(f"pool-{i}".encode()).digest()[:16], version=4))
        for i in range(n)
    ]
    instances = [
        tee_instance(iid, f"pool-{i + 1}", arch="BLACKWELL", gpus=1) for i, iid in enumerate(ids)
    ]
    for inst in instances:
        inst.report = inst.spt_report
    pcs = intel_pcs.FakePcs()
    chutes = FakeChutes(
        instances=instances,
        intel=intel_pcs.PcsIntel(pcs=pcs),
        key=KEY,
        nonces_per_instance=1,
        rows=[measurement_row(instances[0], name="tdx-pro_6000x8", expected_gpus=("pro_6000",))],
    )
    rng = random.Random(seed)
    chutes.listing_pick = lambda _n: rng.sample(ids, listed)
    return chutes, ids


class VirtualTime:
    """``Deps.monotonic`` and ``Deps.sleep`` on one clock that a sleep moves (the evidence rate's
    waits, the listing's freshness), and the times of the chute's evidence and listing requests."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.evidence: list[float] = []
        self.listings: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += max(0.0, seconds)


def timed(chutes: FakeChutes, clock: VirtualTime) -> httpx.MockTransport:
    """``transport``, noting the clock at each request to the chute's evidence route and to its
    instance listing."""
    inner = transport(chutes)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/chutes/{CHUTE}/evidence":
            clock.evidence.append(clock.now)
        if request.url.path == f"/e2e/instances/{CHUTE}":
            clock.listings.append(clock.now)
        return await inner.handle_async_request(request)

    return httpx.MockTransport(handler)


def most_in_a_window(times: list[float], window: float) -> int:
    """The most of ``times`` in any half-open ``window``-second interval."""
    ordered = sorted(times)
    return max(
        (sum(1 for t in ordered if start <= t < start + window) for start in ordered), default=0
    )


def _passed(td) -> dict[str, set[tuple[str, str]]]:
    """Evidence call -> the (instance, key digest) pairs its outcome passed."""
    done = outcomes(td)
    return {
        e["call_id"]: {
            (v["instance_id"], v["e2e_pubkey_sha256"])
            for v in done[e["call_id"]]["e2ee"]["instances"]
            if v["verdict"] == "pass"
        }
        for e in of(td, "evidence")
        if done.get(e["call_id"], {}).get("e2ee")
    }


@pytest.mark.parametrize(
    "seed, step, waits",
    [(4242, 5.0, False), (38, 0.5, True)],
    ids=["5 s a call", "0.5 s a call, the rate waits"],
)
async def test_a_29_instance_pool_with_rotating_listings_completes_a_40_call_trial(
    tmp_path, monkeypatch, seed, step, waits
) -> None:
    """29 one-GPU instances, every listing naming 5 at random with one nonce each, and a
    trial of 40 calls (each takes ``step`` s of the virtual clock, so listings also expire). When a
    fresh listing names no attested instance with an unused nonce, a round attests its newly
    listed instances (at most ``MAX_ROUND_INSTANCES``) instead of latching; the trial's 40 calls
    all complete. Every call goes to an instance whose verdict passed under the key it was listed
    with, before the call, on an unused nonce; each evidence outcome carries its round's verdicts
    after the round's calls; the run stays within its evidence budget, and its evidence requests
    within the rate (with calls 0.5 s apart the seventh request waits out the minute); J13
    passes."""
    chutes, _ids = pool_chutes(29, seed=seed)
    clock = VirtualTime()
    calls = 40
    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        for n in range(calls):
            await gate.chat([{"role": "user", "content": f"step {n}"}], max_tokens=64)
            clock.now += step
        states.append(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=timed(chutes, clock),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    result = await asyncio.wait_for(td.start(), 120)
    assert result.finish_status == "completed"
    (state,) = states
    assert not state.latched and state.named_cause is None
    done = outcomes(td)
    chats = of(td, "chat")
    assert len(chats) == calls == len(chutes.invoked)
    assert all(done[c["call_id"]]["status"] == "completed" for c in chats)
    evidence = of(td, "evidence")
    # More rounds than a budget of 4 allows, within the budget; each round at most 2 verdicts.
    assert attest.MAX_EVIDENCE_CALLS >= len(evidence) > 4
    assert len(clock.evidence) == len(evidence)
    assert most_in_a_window(clock.evidence, attest.EVIDENCE_WINDOW) <= attest.EVIDENCE_RATE
    if waits:
        rate = attest.EVIDENCE_RATE
        assert len(clock.evidence) > rate
        assert clock.evidence[rate] - clock.evidence[0] >= attest.EVIDENCE_WINDOW
    for e in evidence:
        verdicts = done[e["call_id"]]["e2ee"]["instances"]
        assert len(verdicts) <= attest.MAX_ROUND_INSTANCES
        assert all(v["verdict"] == "pass" for v in verdicts)
    passed = _passed(td)
    attested = set().union(*passed.values())
    assert len(attested) > 2 * 4  # beyond the 8 instances a budget of 4 could attest
    seq = {
        r["data"]["call_id"]: r["seq"]
        for r in td.records
        if (r["op"], r["stage"]) == ("model_call", "accept")
    }
    outcome_seq = {
        r["data"]["call_id"]: r["seq"]
        for r in td.records
        if (r["op"], r["stage"]) == ("model_call", "outcome")
    }
    for chat in chats:
        e2ee = chat["e2ee"]
        # Only to an instance that passed I1-I7 under this key, on that evidence call, before.
        assert (e2ee["instance_id"], e2ee["e2e_pubkey_sha256"]) in passed[e2ee["evidence_call_id"]]
        assert outcome_seq[e2ee["evidence_call_id"]] < seq[chat["call_id"]]
    assert len({c["e2ee"]["nonce"] for c in chats}) == calls  # each nonce used once
    for gpu in of(td, "gpu_verdict"):
        # The deferred evidence outcome follows its round's calls.
        assert outcome_seq[gpu["call_id"]] < outcome_seq[gpu["e2ee"]["evidence_call_id"]]
    _custody(td, chutes)
    found = j13(td, monkeypatch)
    assert found["findings"] == [] and found["run"] == "pass"
    assert set(found["trials"].values()) == {"pass"}
    assert {i["result"] for i in found["instances"]} == {"pass"}


async def test_the_same_trial_under_m41s_budget_latches_naming_the_budget(
    tmp_path, monkeypatch
) -> None:
    """The same pool and trial with a budget of 4 evidence requests latches once a listing names
    none of the attested instances. The call is not sent;
    the latch carries the attestation's note and its cause (``attestation_budget_exhausted``),
    the result the runner signs carries both, and ``one_rerun_v2`` re-runs it
    (``attestation_exhausted``); ``one_rerun_v1`` and strict one-shot do not."""
    from chutes_sandboxes_runner.records import canonical_body, sha256_hex

    from chutes_sandboxes import batch_rules as br

    monkeypatch.setattr(attest, "MAX_EVIDENCE_CALLS", 4)
    chutes, _ids = pool_chutes(29)
    clock = VirtualTime()
    states: list[Any] = []
    sent: list[int] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        with pytest.raises(gate_module.GateRefused):
            for n in range(40):
                await gate.chat([{"role": "user", "content": f"step {n}"}], max_tokens=64)
                sent.append(n)
                clock.now += 5.0
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=timed(chutes, clock),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    await asyncio.wait_for(td.start(), 120)
    (state,) = states
    cause = "attestation_budget_exhausted: 4 evidence requests"
    assert (state.latch_note, state.latch_cause) == ("model_attestation_unavailable", cause)
    assert state.attestation_cause == state.named_cause == cause
    assert len(of(td, "evidence")) == len(clock.evidence) == 4
    chats = of(td, "chat")
    assert len(chats) == len(sent) == len(chutes.invoked) < 40  # the latching call is never sent
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    (signed,) = records_of(td.records, "trial_result")
    assert (
        signed["result_sha256"] == sha256_hex(posted.content) == sha256_hex(canonical_body(result))
    )
    message = f"the model gate latched: model_attestation_unavailable; {cause}"
    assert result["detail"][0]["message"] == message == claim_message(state)
    assert runner_refusals(result) == [] and state.latch_refusals is None  # none refused
    trial = {"id": result["trial_id"], "state": "finished", "result": result, "sandboxes": []}
    assert br.rerun_decision(trial, list(td.records), br.RERUN_TWO)[:2] == (
        True,
        "attestation_exhausted",
    )
    assert br.rerun_decision(trial, list(td.records), br.RERUN_ONE)[:2] == (False, None)
    assert br.rerun_decision(trial, list(td.records), br.RERUN_NONE)[:2] == (False, None)
    assert j6(td, result["trial_id"]) == ("pass", None)


async def test_every_evidence_resend_counts_against_the_runs_budget(tmp_path, monkeypatch) -> None:
    """Chutes counts every evidence request against the route's bucket, a refused one too, so the
    budget counts each wire attempt: a newly listed instance's round meets a 503 (the round ends,
    nothing sent again under the run's lock), the next round's request takes the rest of a
    3-request budget, and the round after it is refused before anything is sent. The trial
    latches naming the budget. (A 429 gives its unit back and counts against the 429 cap:
    tests/unit/test_runner_evidence_429.py.)"""
    monkeypatch.setattr(attest, "MAX_EVIDENCE_CALLS", 3)
    chutes = make_chutes(2, nonces_per_instance=1)
    chutes.listing_ids = [IDS[0]]
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.listing_ids = [IDS[1]]
        chutes.status["chute-evidence"] = 503
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        seen.append((gate.state.latch_note, gate.state.named_cause))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert seen == [
        ("model_attestation_unavailable", "attestation_budget_exhausted: 3 evidence requests")
    ]
    evidence = of(td, "evidence")
    assert len(evidence) == 3
    # Prepare's request, then two rounds of one wire attempt each (the third was refused).
    assert [e["wire_attempt"] for e in evidence] == [1, 1, 1]
    assert len({e["logical_call_id"] for e in evidence[1:]}) == 2
    assert {outcomes(td)[e["call_id"]]["http_status"] for e in evidence[1:]} == {503}
    assert len(chutes.invoked) == 1 and len(of(td, "chat")) == 1


async def test_a_round_the_rate_puts_past_the_deadline_latches_naming_the_deadline(
    tmp_path, monkeypatch
) -> None:
    """The run's evidence rate (scaled: 1 request a minute) would put the newly listed instance's
    round past the call's deadline (scaled: 30 s): the round is not started, nothing is sent, and
    the trial latches ``model_attestation_unavailable`` naming the call's deadline, which
    ``one_rerun_v2`` re-runs."""
    from chutes_sandboxes import batch_rules as br

    monkeypatch.setattr(attest, "EVIDENCE_RATE", 1)
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 30.0)
    chutes = make_chutes(2, nonces_per_instance=1)
    chutes.listing_ids = [IDS[0]]
    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.listing_ids = [IDS[1]]
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await e2ee_td(tmp_path, chutes, runner=runner)  # the frozen clock: the wait is 60 s
    await asyncio.wait_for(td.start(), 60)
    (state,) = states
    cause = "the call's deadline passed before an instance"
    assert (state.latch_note, state.named_cause) == ("model_attestation_unavailable", cause)
    assert len(of(td, "evidence")) == 1 and len(chutes.invoked) == 1
    message = f"the model gate latched: model_attestation_unavailable; {cause}"
    assert claim_message(state) == message
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    assert result["detail"][0]["message"] == message
    trial = {"id": result["trial_id"], "state": "finished", "result": result, "sandboxes": []}
    assert br.rerun_decision(trial, list(td.records), br.RERUN_TWO)[:2] == (
        True,
        "attestation_exhausted",
    )
    assert br.rerun_decision(trial, list(td.records), br.RERUN_ONE)[:2] == (False, None)


async def test_a_round_that_takes_the_rest_of_the_deadline_latches_naming_the_deadline(
    tmp_path, monkeypatch
) -> None:
    """A newly listed instance's round (scaled: NVIDIA answers after 1.2 s, the call's deadline
    1 s) ends past the call's deadline: the instance passed, but nothing is sent and the trial
    latches naming the deadline, as when the deadline passes before a round."""
    monkeypatch.setattr(gate_module, "CALL_DEADLINE", 1.0)
    chutes = make_chutes(2, nonces_per_instance=1)
    chutes.listing_ids = [IDS[0]]
    slow = {"on": False}
    inner = transport(chutes)

    async def handler(request: httpx.Request) -> httpx.Response:
        if slow["on"] and request.url.host == nras.NRAS_HOST and request.method == "POST":
            await asyncio.sleep(1.2)
        return await inner.handle_async_request(request)

    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.listing_ids = [IDS[1]]
        slow["on"] = True
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        states.append(gate.state)
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path, chutes, runner=runner, provider_transport=httpx.MockTransport(handler)
    )
    await asyncio.wait_for(td.start(), 60)
    (state,) = states
    cause = "the call's deadline passed before an instance"
    assert (state.latch_note, state.named_cause) == ("model_attestation_unavailable", cause)
    assert claim_message(state) == f"the model gate latched: model_attestation_unavailable; {cause}"
    second = of(td, "evidence")[1]
    (verdict,) = outcomes(td)[second["call_id"]]["e2ee"]["instances"]
    assert (verdict["instance_id"], verdict["verdict"]) == (IDS[1], "pass")
    assert len(of(td, "chat")) == 1 and len(chutes.invoked) == 1


@pytest.mark.parametrize("listed", ["refused and undecided", "only refused"])
async def test_a_refused_listed_instance_stops_the_batch_only_with_none_attested_or_undecided(
    tmp_path, monkeypatch, listed
) -> None:
    """A refused instance is never called. Instance B, newly listed, fails I1-I7. When the next
    listing also names an undecided C and the run's budget (2 here) is spent, the latch names the
    budget with ``model_attestation_unavailable``, which ``one_rerun_v2`` re-runs; when the listing
    names only B, none attested or undecided, it is ``model_attestation_failed``, a batch stop never
    re-run, now with its cause."""
    from chutes_sandboxes import batch_rules as br

    chutes, ids = pool_chutes(3)
    a, b, c = ids
    script = [[a], [b], [b, c]] if listed == "refused and undecided" else [[a], [b]]
    chutes.listing_pick = lambda n: script[min(n, len(script)) - 1]
    chutes.nras_changes["pool-2"] = {"overall": {"x-nvidia-overall-att-result": False}}
    if listed == "refused and undecided":
        monkeypatch.setattr(attest, "MAX_EVIDENCE_CALLS", 2)
    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    (state,) = states
    first, second = of(td, "evidence")
    (refused,) = outcomes(td)[second["call_id"]]["e2ee"]["instances"]
    assert (refused["instance_id"], refused["verdict"]) == (b, "fail")
    assert [ch["e2ee"]["instance_id"] for ch in of(td, "chat")] == [a]
    assert len(chutes.invoked) == 1
    if listed == "refused and undecided":
        note = "model_attestation_unavailable"
        cause = "attestation_budget_exhausted: 2 evidence requests"
        rerun = {br.RERUN_ONE: (False, None), br.RERUN_TWO: (True, "attestation_exhausted")}
    else:
        note = "model_attestation_failed"
        cause = "no listed instance is attested with an unused nonce"
        rerun = {br.RERUN_ONE: (False, None), br.RERUN_TWO: (False, None)}
    assert (state.latch_note, state.named_cause) == (note, cause)
    message = f"the model gate latched: {note}; {cause}"
    assert claim_message(state) == message
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    assert result["detail"][0]["message"] == message
    trial = {"id": result["trial_id"], "state": "finished", "result": result, "sandboxes": []}
    assert br.stop_reason(trial) == (None if note.endswith("unavailable") else note)
    for rule, expected in rerun.items():
        assert br.rerun_decision(trial, list(td.records), rule)[:2] == expected
    # An unavailable latch names the refused B in a detail of its own; the failed one,
    # whose note already says it, is unchanged.
    refusals = runner_refusals(result)
    if note.endswith("unavailable"):
        assert refusals == [refusal_text(td, b)]
        assert_classified_as_without_refusals(trial, td)
    else:
        assert refusals == [] and state.latch_refusals is None


def runner_refusals(result: dict) -> list[str]:
    """The messages of the trial result's refusal details."""
    return [
        d["message"]
        for d in result["detail"]
        if d["source"] == "runner" and d["message"].startswith(attest.REFUSALS_PREFIX)
    ]


def refusal_text(td, *instances: str) -> str:
    """The refusals detail for ``instances``, each with the checks its recorded verdict failed."""
    failed = {}
    for e in of(td, "evidence"):
        for v in outcomes(td)[e["call_id"]]["e2ee"]["instances"]:
            if v["verdict"] == "fail":
                failed[v["instance_id"]] = [k for k, r in v["checks"].items() if r == "fail"]
    named = ", ".join(f"{i} ({', '.join(failed[i])})" for i in instances)
    return attest.REFUSALS_PREFIX + named


def assert_classified_as_without_refusals(trial: dict, td) -> None:
    """Batch rules v1, v2 and none decide the trial, its stop and its fault exactly as without
    the refusals detail (the latch's message is unchanged; the detail is one more
    ``model_provider_error`` of the runner)."""
    from chutes_sandboxes import batch_rules as br

    bare = copy.deepcopy(trial)
    bare["result"]["detail"] = [
        d for d in bare["result"]["detail"] if not d["message"].startswith(attest.REFUSALS_PREFIX)
    ]
    assert len(bare["result"]["detail"]) < len(trial["result"]["detail"])
    for rule in (br.RERUN_ONE, br.RERUN_TWO, br.RERUN_NONE):
        assert (
            br.rerun_decision(trial, list(td.records), rule)[:2]
            == br.rerun_decision(bare, list(td.records), rule)[:2]
        )
    assert br.stop_reason(trial) == br.stop_reason(bare) is None
    assert br.fault_kind(trial) == br.fault_kind(bare) == "provider"


@pytest.mark.parametrize("ends", ["none left to decide", "the deadline"])
async def test_an_unavailable_latch_names_the_refused_instance_the_listing_names(
    tmp_path, monkeypatch, ends, call_waits
) -> None:
    """B, newly listed, fails I1-I7 and is never called; the next listing names B and C with none
    attested. In one case C is left out of the evidence answer, so none is left to decide; in the
    other the rate (2 a minute) would put C's round past the call's deadline (30 s). Either way the
    latch is ``model_attestation_unavailable`` (the batch does not stop), its message as before, and
    the trial result names B and its failed checks in a detail of its own; batch rules decide the
    trial as without that detail."""
    from chutes_sandboxes import batch_rules as br

    chutes, ids = pool_chutes(3)
    a, b, c = ids
    script = [[a], [b], [b, c]]
    chutes.listing_pick = lambda n: script[min(n, len(script)) - 1]
    chutes.nras_changes["pool-2"] = {"overall": {"x-nvidia-overall-att-result": False}}
    if ends == "the deadline":
        monkeypatch.setattr(attest, "EVIDENCE_RATE", 2)
        monkeypatch.setattr(gate_module, "CALL_DEADLINE", 30.0)
        cause = "the call's deadline passed before an instance"
        rerun = (True, "attestation_exhausted")
    else:
        chutes.chute_omit = {c}
        cause = "no listed instance is attested with an unused nonce"
        rerun = (False, None)
    states: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    (state,) = states
    assert (state.latch_note, state.named_cause) == ("model_attestation_unavailable", cause)
    assert [ch["e2ee"]["instance_id"] for ch in of(td, "chat")] == [a]  # B never called
    assert len(chutes.invoked) == 1
    message = f"the model gate latched: model_attestation_unavailable; {cause}"
    assert claim_message(state) == message
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    assert result["detail"][0]["message"] == message
    assert result["detail"][1] == {
        "source": "runner",
        "code": "model_provider_error",
        "sandbox_id": None,
        "seq": None,
        "message": refusal_text(td, b),
    }
    assert state.latch_refusals == refusal_text(td, b)
    assert state.latch_refusals.endswith(f"{b} (I7)")
    (signed,) = records_of(td.records, "trial_result")
    assert signed["detail_codes"][:2] == ["model_provider_error", "model_provider_error"]
    trial = {"id": result["trial_id"], "state": "finished", "result": result, "sandboxes": []}
    assert br.rerun_decision(trial, list(td.records), br.RERUN_TWO)[:2] == rerun
    assert br.rerun_decision(trial, list(td.records), br.RERUN_ONE)[:2] == (False, None)
    assert_classified_as_without_refusals(trial, td)
    assert j6(td, result["trial_id"]) == ("pass", None)


def test_the_refusals_name_the_first_three_listed_and_count_the_rest() -> None:
    """The refusals detail's form: the refused instances the current listing names, in its order,
    each with its failed checks, the first ``MAX_NAMED_REFUSALS`` (3) and "and N more"; instances
    refused otherwise (undecided, unproven), not listed or attested are not named; none gives
    None."""
    import uuid

    from chutes_sandboxes.e2ee.listing import parse_listing

    ids = [str(uuid.UUID(int=0x1000 + i, version=4)) for i in range(7)]
    insts = [e2ee_fakes.Instance(instance_id=iid, label=f"r-{i}") for i, iid in enumerate(ids)]
    session = attest.ModelAttestation(
        gate=None, model=MODEL, chute_id=CHUTE, session_sha256="0" * 64
    )
    assert session.listed_refusals() is None  # no listing
    session.listing = parse_listing(e2ee_fakes.listing_body(*insts), CHUTE)
    assert session.listed_refusals() is None
    pairs = [(inst.instance_id, inst.e2e_pubkey) for inst in insts]
    session.verified[pairs[0]] = "c0001"
    session.refused[pairs[1]] = "unavailable"  # undecided: not an I1-I7 failure
    for k, checks in ((2, ["I3"]), (3, ["I4", "I7"]), (4, ["I1"]), (5, ["I6"]), (6, ["I7"])):
        session.refused[pairs[k]] = "fail"
        session.refused_checks[pairs[k]] = checks
    assert session.listed_refusals() == (
        attest.REFUSALS_PREFIX + f"{ids[2]} (I3), {ids[3]} (I4, I7), {ids[4]} (I1) and 2 more"
    )
    session.listing = parse_listing(e2ee_fakes.listing_body(insts[3]), CHUTE)
    assert session.listed_refusals() == attest.REFUSALS_PREFIX + f"{ids[3]} (I4, I7)"


@pytest.mark.parametrize("answer", [404, 500], ids=["gone (404)", "instance failure (500)"])
async def test_a_listed_instance_the_evidence_leaves_out_takes_one_round_then_m41s_latch(
    tmp_path, answer, call_waits
) -> None:
    """A two-instance chute whose listing always names both, B left out of the chute's evidence
    answer (a refusal at Chutes), and the attested A unusable for the call (404: gone, in the
    API's own form; 500: an instance failure). The call takes one round, which cannot decide B; B
    is not tried again in that call, so no rate wait and no other evidence request. Only A is left
    and the call excludes it until its next wait, which the scaled 2 s deadline has no room for
    (the backoff after attempt 1 is 2 s), so the trial latches: the 404 ``upstream 404: the
    instance is gone after 1; no other attested instance`` with the attestation's note (final),
    the 500 ``instance failure: upstream 500 after 1; no other attested instance``, which v1 and
    v2 re-run."""
    from chutes_sandboxes import batch_rules as br

    chutes = make_chutes(2, nonces_per_instance=1)
    a, b = IDS
    chutes.chute_omit = {b}
    clock = VirtualTime()
    states: list[Any] = []
    detail = "Instance not found" if answer == 404 else "Instance returned status 500"

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.invoke_answers = [httpx.Response(answer, json={"detail": detail})]
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        states.append(gate.state)
        await gate.finish_trial()
        return latched_result(ctx, gate.state)

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=timed(chutes, clock),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    await asyncio.wait_for(td.start(), 60)
    (state,) = states
    first, second = of(td, "evidence")  # prepare's, and the call's one round
    assert first["trial_id"] is None and second["trial_id"] is not None
    assert outcomes(td)[second["call_id"]]["e2ee"]["instances"] == []  # B undecided, unasked
    assert clock.now == 1000.0  # no rate wait
    assert [c["e2ee"]["instance_id"] for c in of(td, "chat")] == [a, a]
    if answer == 500:
        cause = "instance failure: upstream 500 after 1; no other attested instance"
        assert (state.latch_note, state.named_cause) == (None, cause)
        message = f"the model gate latched: {cause}"
        expected = (True, "instance_failure")
        decisions = {br.RERUN_ONE: expected, br.RERUN_TWO: expected}
    else:
        cause = "upstream 404: the instance is gone after 1; no other attested instance"
        assert (state.latch_note, state.named_cause) == ("model_attestation_unavailable", cause)
        message = f"the model gate latched: model_attestation_unavailable; {cause}"
        decisions = {br.RERUN_ONE: (False, None), br.RERUN_TWO: (False, None)}
    assert claim_message(state) == message
    (posted,) = td.seen("result")
    result = json.loads(posted.content)
    assert result["detail"][0]["message"] == message
    trial = {"id": result["trial_id"], "state": "finished", "result": result, "sandboxes": []}
    for rule, expected_decision in decisions.items():
        assert br.rerun_decision(trial, list(td.records), rule)[:2] == expected_decision


async def test_a_round_that_waits_out_the_rate_takes_its_slot_before_a_fresh_listing(
    tmp_path, monkeypatch
) -> None:
    """Scaled (1 evidence request a minute): the newly listed B needs a round 60 s
    after prepare's. The slot is taken first, then a fresh listing (at the slot's time), and the
    round decides B on that listing, so the call goes to B with one of its nonces at once (a
    listing fetched before the wait would be stale by the round's end: 60 s less the 10 s margin)."""
    monkeypatch.setattr(attest, "EVIDENCE_RATE", 1)
    chutes = make_chutes(2, nonces_per_instance=1)
    chutes.listing_ids = [IDS[0]]
    clock = VirtualTime()

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.listing_ids = [IDS[1]]
        await gate.chat([{"role": "user", "content": "two"}])
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(
        tmp_path,
        chutes,
        runner=runner,
        provider_transport=timed(chutes, clock),
        attestation=deps(chutes, clock, sleep=clock.sleep),
    )
    await asyncio.wait_for(td.start(), 60)
    assert clock.evidence == [1000.0, 1060.0]
    # Prepare's listing, the call's listing before the wait, and the fresh one at the slot.
    assert clock.listings == [1000.0, 1000.0, 1060.0]
    listings = of(td, "e2e_instances")
    second = of(td, "evidence")[1]
    (verdict,) = outcomes(td)[second["call_id"]]["e2ee"]["instances"]
    assert (verdict["instance_id"], verdict["verdict"]) == (IDS[1], "pass")
    assert verdict["listing_call_id"] == listings[-1]["call_id"]
    chats = of(td, "chat")
    assert [c["e2ee"]["instance_id"] for c in chats] == [IDS[0], IDS[1]]
    assert chats[1]["e2ee"]["nonce"].startswith("instance-2-l3-")  # the fresh listing's


def test_the_static_share_keeps_every_run_together_under_the_evidence_routes_minute() -> None:
    """The numbers: the most runs the API holds at once (chutes-api RUNNER_SLOTS_MAX, 16) times
    each run's rate stays below the evidence routes' 60 a minute, and the budget covers attesting
    every instance of a 29-instance pool once in rounds of ``MAX_ROUND_INSTANCES``."""
    assert attest.MAX_CONCURRENT_RUNS == 16 and attest.EVIDENCE_ROUTE_LIMIT == 60
    assert attest.EVIDENCE_WINDOW == 60.0
    assert attest.MAX_CONCURRENT_RUNS * attest.EVIDENCE_RATE < attest.EVIDENCE_ROUTE_LIMIT
    assert attest.MAX_EVIDENCE_CALLS > -(-29 // attest.MAX_ROUND_INSTANCES)


async def test_concurrent_runs_pacers_driven_together_never_exceed_the_minute_budget() -> None:
    """The rate holds across concurrent runs: ``MAX_CONCURRENT_RUNS`` runs' pacers on one clock,
    each sending as soon as its pacer lets it (some also after random pauses), for 30 minutes:
    each run sends at most ``EVIDENCE_RATE`` in any minute and all together at most
    ``MAX_CONCURRENT_RUNS * EVIDENCE_RATE`` (< 60), in sliding windows and in Chutes' own
    minute counters at any offset."""
    import math
    import random

    rng = random.Random(7)
    now = [0.0]

    async def never(_seconds: float) -> None:  # the driver moves the clock; take never waits
        raise AssertionError("take waited")

    runs = [
        attest.EvidencePacer(monotonic=lambda: now[0], sleep=never, budget=10**6)
        for _ in range(attest.MAX_CONCURRENT_RUNS)
    ]
    ready = [rng.uniform(0, 5) for _ in runs]  # when each run next wants to send
    sent: list[list[float]] = [[] for _ in runs]
    while True:
        # The run that can send soonest sends (its own wish and its pacer's delay).
        k = min(range(len(runs)), key=lambda i: max(ready[i], now[0] + runs[i].delay()))
        at = max(ready[k], now[0] + runs[k].delay())
        if at >= 1800.0:
            break
        now[0] = at
        while runs[k].delay() > 0:  # a rounding step short of the slot
            now[0] = max(now[0] + runs[k].delay(), math.nextafter(now[0], math.inf))
        assert await runs[k].take(room=math.inf)
        at = now[0]
        sent[k].append(at)
        ready[k] = at + (rng.choice([0.0, 0.0, 0.0, rng.uniform(0, 90)]))
    together = sorted(t for times in sent for t in times)
    limit = attest.MAX_CONCURRENT_RUNS * attest.EVIDENCE_RATE
    assert all(most_in_a_window(times, 60.0) <= attest.EVIDENCE_RATE for times in sent)
    assert most_in_a_window(together, 60.0) <= limit < attest.EVIDENCE_ROUTE_LIMIT
    for offset in (0.0, 13.7, 29.99, 59.5):
        counters: dict[int, int] = {}
        for t in together:
            counters[int((t + offset) // 60)] = counters.get(int((t + offset) // 60), 0) + 1
        assert max(counters.values()) <= limit
    # Each run is held to the rate, so the busiest minutes reach it: the bound is met, not idle.
    assert max(most_in_a_window(times, 60.0) for times in sent) == attest.EVIDENCE_RATE


async def test_concurrent_pacers_on_the_event_loop_hold_the_rate_together() -> None:
    """The same with real concurrency (scaled: a 0.4 s window): ``MAX_CONCURRENT_RUNS`` tasks
    each take evidence slots as fast as their pacer allows for 1.2 s; the times each pacer
    recorded hold at most ``EVIDENCE_RATE`` per window per run and the product together."""
    import time

    window = 0.4
    pacers = [
        attest.EvidencePacer(
            monotonic=time.monotonic, sleep=asyncio.sleep, budget=10**6, window=window
        )
        for _ in range(attest.MAX_CONCURRENT_RUNS)
    ]
    stop = time.monotonic() + 1.2

    async def drive(pacer: attest.EvidencePacer) -> None:
        while time.monotonic() < stop:
            if not await pacer.take(room=stop - time.monotonic()):
                return
            await asyncio.sleep(0)

    await asyncio.gather(*(drive(p) for p in pacers))
    assert all(most_in_a_window(p.sent, window) <= attest.EVIDENCE_RATE for p in pacers)
    together = [t for p in pacers for t in p.sent]
    assert most_in_a_window(together, window) <= attest.MAX_CONCURRENT_RUNS * attest.EVIDENCE_RATE
    assert all(p.used > attest.EVIDENCE_RATE for p in pacers)  # each waited out the rate


async def test_the_pacer_refuses_past_its_budget_or_room_and_counts_nothing_then() -> None:
    clock = VirtualTime()
    pacer = attest.EvidencePacer(monotonic=clock, sleep=clock.sleep, budget=3, rate=2, window=60.0)
    assert await pacer.take(10.0) and await pacer.take(10.0)
    assert pacer.delay() == 60.0 == pacer.due()  # a look reads it, never waits
    assert not await pacer.take(59.0)  # the next slot is 60 s away
    assert (pacer.used, pacer.refusal, pacer.cause()) == (
        2,
        "the call's deadline passed before an instance",
        "the call's deadline passed before an instance",
    )
    assert await pacer.take(61.0) and clock.now == 1060.0  # waited out the rate
    assert not await pacer.take(1000.0)
    assert (pacer.used, pacer.cause()) == (3, "attestation_budget_exhausted: 3 evidence requests")
    # The look reads the spent budget without taking anything (a look takes no slot before its
    # listing).
    pacer.refusal = None
    assert pacer.due() is None and pacer.used == 3
    assert pacer.cause() == "attestation_budget_exhausted: 3 evidence requests"


# ------------------------------------------------- NVIDIA's versioned GPU report layout

FRESH = "x-nvidia-cert-ocsp-nonce-matches"
UNCONFIRMED: dict[str, Any] = {
    "overall": {"x-nvidia-overall-att-result": False},
    "device": {fake_nras.CHAIN_CLAIMS[1]: {**fake_nras.CHAIN_CLAIM, FRESH: False}},
}


def versioned(chutes: FakeChutes, *indices: int) -> FakeChutes:
    for index in indices or range(len(chutes.instances)):
        chutes.instances[index].layout = fake_nras.VERSIONED
    return chutes


@pytest.mark.parametrize("arch", ["HOPPER", "BLACKWELL"])
async def test_versioned_reports_are_asked_in_claims_4_and_j13_agrees(
    tmp_path, monkeypatch, arch
) -> None:
    """One instance in each layout in one run: each is asked once, in its own claims version, and
    the shared module recomputes both."""
    chutes = versioned(make_chutes(2, arch=arch), 1)
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
    assert [r["body"]["claims_version"] for r in chutes.nras_requests] == ["3.0", "4.0"]
    (evidence,) = of(td, "evidence")
    verdicts = outcomes(td)[evidence["call_id"]]["e2ee"]["instances"]
    assert [v["verdict"] for v in verdicts] == ["pass", "pass"]
    assert [(v["gpu"]["claims_version"], v["gpu"]["policy_sha256"]) for v in verdicts] == list(
        nras.POLICY_SHA256S.items()
    )
    found = j13(td, monkeypatch)["instances"]
    assert [i["recheck"]["I7"]["result"] for i in found] == ["pass", "pass"]


@pytest.mark.parametrize("code", ["gpu_layout_unknown", "gpu_layout_mixed"])
async def test_a_layout_with_no_claims_version_is_refused_and_nvidia_never_asked(
    tmp_path, code
) -> None:
    chutes = make_chutes()
    (inst,) = chutes.instances
    if code == "gpu_layout_unknown":
        inst.layout = (3, 0, 0)
    else:
        inst.report = lambda i: fake_nras.spdm_report(
            label=f"mixed-{i}", layout=fake_nras.VERSIONED if i == 5 else None
        )
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    _stopped(td, "model_attestation_failed")
    assert chutes.nras_requests == [] and of(td, "gpu_verdict") == []
    (evidence,) = of(td, "evidence")
    (verdict,) = outcomes(td)[evidence["call_id"]]["e2ee"]["instances"]
    assert verdict["verdict"] == "fail" and verdict["checks"]["I7"] == "fail"
    assert verdict["gpu"] is None and verdict["gpu_call_id"] is None
    assert code in verdict["detail"]


async def test_an_unconfirmed_revocation_answer_stops_a_run_as_an_nras_503_does(tmp_path) -> None:
    """The one instance's verdict is open: the run stops unavailable, not failed, after one
    evidence request."""
    seen = []
    for edit in (
        lambda c: c.nras_changes.update({"*": UNCONFIRMED}),
        lambda c: c.status.update({"nras": 503}),
    ):
        chutes = versioned(make_chutes())
        edit(chutes)
        td = await e2ee_td(tmp_path, chutes)
        await asyncio.wait_for(td.start(), 60)
        _stopped(td, "model_attestation_unavailable")
        (evidence,) = of(td, "evidence")
        (verdict,) = outcomes(td)[evidence["call_id"]]["e2ee"]["instances"]
        assert not chutes.invoked and verdict["gpu"] is None
        seen.append((verdict["verdict"], verdict["checks"]))
    assert seen[0] == seen[1] and seen[0][0] == "unavailable"


@pytest.mark.parametrize("change", [UNCONFIRMED, "nras-503"], ids=["unconfirmed", "nras-503"])
async def test_an_open_verdict_is_not_asked_again_in_the_run_and_spends_one_evidence_request(
    tmp_path, change, call_waits
) -> None:
    """A later instance whose verdict stays open is left out for the rest of the run, exactly as
    after an NRAS 503: many looks at the listing, one more evidence request, never a call to it;
    and it is no refusal (the latch names unavailable, and no refused instance). Another run
    decides it anew."""
    chutes = versioned(make_chutes(2, nonces_per_instance=1))
    chutes.listing_ids = [IDS[0]]
    chutes.chute_omit = {IDS[1]}
    seen: list[Any] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        await gate.chat([{"role": "user", "content": "one"}])
        chutes.listing_ids = [IDS[1]]
        chutes.chute_omit = set()
        if change == "nras-503":
            chutes.status["nras"] = 503
        else:
            chutes.nras_changes["instance-2"] = change
        with pytest.raises(gate_module.GateRefused):
            await gate.chat([{"role": "user", "content": "two"}])
        seen.append((gate.state.latch_note, gate.e2ee.listed_refusals()))
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await e2ee_td(tmp_path, chutes, runner=runner)
    await asyncio.wait_for(td.start(), 60)
    assert seen == [("model_attestation_unavailable", None)]
    asked = of(td, "evidence")
    assert len(asked) == 2 <= attest.MAX_EVIDENCE_CALLS and len(of(td, "e2e_instances")) > 3
    (verdict,) = outcomes(td)[asked[1]["call_id"]]["e2ee"]["instances"]
    assert (verdict["instance_id"], verdict["verdict"]) == (IDS[1], "unavailable")
    if change != "nras-503":  # a 503 is sent again within its bounds, an answer never
        assert [r["label"] for r in chutes.nras_requests] == ["instance-1", "instance-2"]
    assert len(chutes.invoked) == 1
    # The next run asks again, and passes once NVIDIA confirms.
    chutes.status.pop("nras", None)
    chutes.nras_changes.clear()
    td = await e2ee_td(tmp_path, chutes)
    await asyncio.wait_for(td.start(), 60)
    assert td.finish_body()["state"] == "completed"
