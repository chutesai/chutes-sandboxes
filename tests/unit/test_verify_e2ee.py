"""Client 0.4.5's R7 over a hosted run whose model calls are a Chutes TEE model's attested,
end-to-end encrypted calls: the synthetic export of ``tests/fakes/e2ee_run.py`` (the runtime's
golden run GT-02 with its Chutes TEE model kept and the runner VM's attestation records), honest,
then with every part of what the runner recorded tampered or missing.

The instances' quotes, Intel's collateral and NVIDIA's answers are synthetic: ``E2eeIntel``
stands in for chutes-attest's offline DCAP verifier and the test NRAS key is pinned beside
NVIDIA's (``e2ee_run.pinned``). Intel's real DCAP over the collateral R7 rebuilds, and nv-attest's
appraisal of NVIDIA's real answers, run on the E0 probe's and NV1's real bodies in
``test_e2ee_hardware.py``. As for the other verifier tests, with
``CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1`` a missing extra fails these tests; without it they are
skipped.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import time
from typing import Any
from urllib.parse import quote

import httpx
import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import client as client_module
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import verify
from chutes_sandboxes.e2ee import collateral, nras
from chutes_sandboxes.trust import MissingExtra
from tests.fakes import e2ee as fake
from tests.fakes import e2ee_run, tee
from tests.fakes import evidence_v2 as e2
from tests.fakes import nras as fake_nras

MARK = "model calls: E2EE · attested TEE instance (R7: "


def _deny(*_args: Any, **_kwargs: Any) -> None:
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def pins(monkeypatch: pytest.MonkeyPatch) -> e2ee_run.Pinned:
    """The synthetic roots and NRAS key pinned (``e2ee_run.pinned``); no socket at all."""
    pinned = e2ee_run.pinned(monkeypatch)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    return pinned


def _report(members: dict[str, bytes], **options: Any) -> verify.VerifyReport:
    options.setdefault("allow_incomplete", True)
    return verify.verify_bundle(e2.tar(members), trust=e2.keys().trust("vms"), **options)


def _cli(capsys, tmp_path, members, *argv):
    path = tmp_path / "bundle.tar"
    path.write_bytes(e2.tar(members))
    keys = e2.keys().argv(tmp_path / "keys")
    code = verify.main([str(path), "--environment", "vms", *keys, *argv])
    out, err = capsys.readouterr()
    return code, out.splitlines(), err


def _check(report: verify.VerifyReport, check_id: str) -> Any:
    (found,) = [c for s, c in report.checks if s == "run" and c.id == check_id]
    return found


def _rules(report: verify.VerifyReport, rule: str) -> list[str]:
    assert report.run is not None
    return [r["result"] for r in report.run.report["rules"] if r["id"] == rule]


# ------------------------------------------------------------------ an honest attested run


def test_an_attested_run_verifies_and_its_line_names_j13_and_the_mark(
    capsys, tmp_path, pins
) -> None:
    """R2 passes J1-J14 (J13 recomputed by the shared evaluator over the export's bodies) and R7
    re-checks the run's one instance (I1-I7 with I3 over the rebuilt collateral and nv-attest's
    whole appraisal of NVIDIA's recorded answer) and both encrypted chat calls (I8). The verified
    line names J13 ("no J1-J14 rule fails") and the run view's mark with what R7 re-checked."""
    members = e2ee_run.members(pins)
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 0, lines
    line = lines[0]
    assert "no J1-J14 rule fails, evidence complete; " in line
    assert (
        MARK + "1 instance the runner VM passed, re-checked; 2 completed encrypted chat calls; "
        in line
    )
    assert (
        "measurement '8xh200 [synthetic]'; TCB UpToDate; NVIDIA's verdict on each of 8 GPUs); 1 trials"
        in line
    )
    report = _report(members)
    assert report.verified
    assert _rules(report, "J13") == ["pass"]
    r7 = _check(report, "R7")
    assert r7.result == "pass"
    assert r7.detail.startswith(
        "the run's model calls were end-to-end encrypted to Chutes TEE instances the runner VM "
        "checked, re-checked offline: 1 instance"
    )
    recheck = report.model_attestation
    assert recheck is not None and recheck.result == "pass" and recheck.chute_id == e2ee_run.CHUTE
    (instance,) = recheck.instances
    assert {name: result for name, (result, _d) in instance.checks.items()} == dict.fromkeys(
        ("I1", "I2", "I3", "I4", "I5", "I6", "I7"), "pass"
    )
    assert instance.tcb_status == "UpToDate" and instance.gpu_count == 8
    assert instance.measurement == {
        "name": "8xh200 [synthetic]",
        "version": "1.5.0",
        "fingerprint": "fp-8xh200 [synthetic]",
    }
    assert instance.gpu is not None and instance.gpu["mode"] == "ppcie-per-gpu"
    assert (
        instance.collateral_sha256
        == collateral.assemble(list(e2ee_run.collateral_bodies().values())).sha256
    )
    assert [c.result for c in recheck.chats] == ["pass", "pass"]
    assert recheck.measurements is not None and recheck.measurements["rows"] == 2
    assert recheck.measurements["url"] == ss.MEASUREMENTS_URL


def test_a_bound_form_run_verifies_under_n_and_j13_agrees(pins) -> None:
    """VM image 1.6.0's bound evidence form: R7 re-checks I1-I7 (I4 over the signed workload and
    evidence, NVIDIA's answer under n) and J13 recomputes the run as passed."""
    members = e2ee_run.members(pins, bound=True)
    report = _report(members)
    assert report.verified
    assert _rules(report, "J13") == ["pass"]
    assert _check(report, "R7").result == "pass"
    recheck = report.model_attestation
    assert recheck is not None and recheck.result == "pass"
    (instance,) = recheck.instances
    assert {name: result for name, (result, _d) in instance.checks.items()} == dict.fromkeys(
        ("I1", "I2", "I3", "I4", "I5", "I6", "I7"), "pass"
    )
    assert "VM image 1.6.0 form" in instance.checks["I4"][1]
    assert "recorded, not compared" in instance.checks["I4"][1]
    assert instance.measurement["version"] == "1.6.1"


def test_json_carries_the_recheck_and_details_print_each_part(capsys, tmp_path, pins) -> None:
    """``--json`` gives ``model_attestation`` (each instance's checks, the measurement list as
    recorded, each chat call) and ``trust.online`` false; ``--details`` prints the list, each
    instance with its TCB status, collateral and row, NVIDIA's verdict with the page's GPU
    sentence (``nras.PAGE_TEXTS``), and each chat call."""
    members = e2ee_run.members(pins)
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--json")
    assert code == 0
    document = json.loads("\n".join(lines))
    attested = document["model_attestation"]
    assert attested["result"] == "pass" and attested["failing"] == [] == attested["unproven"]
    assert attested["measurements"]["via"] == "direct"
    assert [c["call_id"] for c in attested["chats"]] == ["c0005", "c0006"]
    assert attested["instances"][0]["checks"]["I3"]["result"] == "pass"
    assert document["online"] is None and document["trust"]["online"] is False
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--details")
    assert code == 0
    text = "\n".join(lines)
    assert "  model attestation (R7): pass: 1 instance the runner VM passed" in text
    assert (
        "model measurement list: https://api.chutes.ai/servers/tee/measurements as fetched by "
        in text
    )
    assert "Intel TDX, TCB status UpToDate, collateral document " in text
    assert nras.PAGE_TEXTS[nras.PPCIE_PER_GPU_MODE] in text
    assert "model chat call c0005 (trial t1, completed): pass: encrypted to instance " in text
    assert "  run R7 pass: the run's model calls were end-to-end encrypted" in text


def test_two_instances_each_re_checked_and_each_chat_to_its_own(pins) -> None:
    def tamper(item: e2ee_run.Material) -> None:
        item.chats[1].instance = 1

    report = _report(e2ee_run.members(pins, instances=2, tamper=tamper))
    recheck = report.model_attestation
    assert report.verified and recheck is not None and recheck.result == "pass"
    assert len(recheck.instances) == 2
    assert [c.instance_id for c in recheck.chats] == [i.instance_id for i in recheck.instances]
    assert "2 instances the runner VM passed, re-checked" in _check(report, "R7").detail


# ------------------------------------------------------------ an encrypted call without a reply


def test_an_encrypted_call_without_a_reply_verifies_in_its_e2ee_form(pins) -> None:
    """The verifier (its shared module is byte for byte the runner's and the sandbox API's) over an
    export whose second encrypted chat call had no reply, recorded as the runner records it:
    ``outcome_unknown`` with the chat form for no blob opened (the runner's ``gate.E2EE_UNOPENED``).
    J6 passes, and so do J13, R2 and R7 (the call encrypted to a passed instance, no reply), and the
    export verifies. The same call in the runner's earlier form (no ``e2ee``) fails J6 at that
    outcome: R2 fails and the export is not verified, while J13 and R7 pass."""
    pytest.importorskip("chutes_sandboxes_runner", reason="the runner is not installed")
    from chutes_sandboxes_runner import gate

    def no_reply(item: e2ee_run.Material) -> None:
        item.chats[1].no_reply = True

    members = e2ee_run.members(pins, tamper=no_reply)
    report = _report(members)
    assert report.verified, [(s, c.id, c.result, c.detail) for s, c in report.checks]
    assert _rules(report, "J6") == ["pass"] and _rules(report, "J13") == ["pass"]
    assert _rules(report, "J7") == ["pass"]
    assert _check(report, "R2").result == "pass" and _check(report, "R7").result == "pass"
    assert report.run is not None
    outcomes = {
        e["record"]["data"]["call_id"]: e["record"]["data"]
        for e in report.run.view["runner"]["records"]
        if (e["record"]["op"], e["record"]["stage"]) == ("model_call", "outcome")
    }
    recheck = report.model_attestation
    assert recheck is not None and recheck.result == "pass"
    first, second = recheck.chats
    assert (first.status, first.result) == ("completed", "pass")
    assert (second.status, second.result) == ("outcome_unknown", "pass")
    assert second.detail.endswith("no reply (outcome_unknown)")
    assert outcomes[second.call_id]["e2ee"] == gate.E2EE_UNOPENED
    assert "1 completed encrypted chat call" in _check(report, "R7").detail

    def in_the_earlier_form(item: e2ee_run.Material) -> None:
        item.chats[1].no_reply = True
        item.chats[1].unopened = False

    old = _report(e2ee_run.members(pins, tamper=in_the_earlier_form))
    assert not old.verified
    assert _rules(old, "J6") == ["fail"] and _rules(old, "J13") == ["pass"]
    assert _check(old, "R2").result == "fail" and _check(old, "R7").result == "pass"
    (row,) = [r for r in old.run.report["rules"] if r["id"] == "J6"]  # type: ignore[union-attr]
    assert row["first_mismatch"]["call_id"] == second.call_id


# ------------------------------------------------------------------ a Blackwell run (nvle)


def test_a_blackwell_run_verifies_under_nvle_and_details_give_its_sentence(
    capsys, tmp_path, pins
) -> None:
    """An export whose instance has 8 B300s signing multi-GPU passthrough mode
    (MPT), passed by the runner under ``nvle``: J13 and R7 recompute I7 under the same rule, the
    verdict names the mode, and the details give the Blackwell sentence, not the Hopper one."""
    members = e2ee_run.members(pins, arch="BLACKWELL")
    report = _report(members)
    assert report.verified, [(s, c.id, c.result, c.detail) for s, c in report.checks]
    assert _rules(report, "J13") == ["pass"]
    recheck = report.model_attestation
    assert recheck is not None and recheck.result == "pass"
    (instance,) = recheck.instances
    assert {name: result for name, (result, _d) in instance.checks.items()} == dict.fromkeys(
        ("I1", "I2", "I3", "I4", "I5", "I6", "I7"), "pass"
    )
    assert instance.gpu is not None and instance.gpu["mode"] == "nvle"
    assert instance.gpu["expected_gpu_count"] == 8
    assert instance.measurement is not None
    assert instance.measurement["name"] == "8xb300 [synthetic]"
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--details")
    assert code == 0, lines
    text = "\n".join(lines)
    assert nras.PAGE_TEXTS[nras.NVLE_MODE] in text
    assert nras.PAGE_TEXTS[nras.PPCIE_PER_GPU_MODE] not in text
    assert "mode nvle: 8 BLACKWELL GPUs signing MPT (not 0xaa), the row's 8" in text
    assert instance.gpu_shared_vm is None and "shared VM" not in text


def test_a_single_gpu_blackwell_run_verifies_and_details_give_the_one_gpu_sentence(
    capsys, tmp_path, pins
) -> None:
    """Client 0.5.2: an export whose instance has one RTX PRO 6000 signing single-GPU passthrough
    mode (SPT) on an ``8xpro_6000`` row of 8, passed by the runner under ``nvle``'s one-GPU form
    (the verdict names ``nvle``, the row's 8, ``gpu_count`` 1): J13 and R7 recompute I7 under the
    same rule, and the details give the one-GPU sentence, not the 8-GPU Blackwell one, and name the
    shared VM. Client 0.5.1 refuses it (R7: one GPU against the row's 8; J13: one GPU where the rule
    took exactly the row's 8)."""
    members = e2ee_run.members(pins, arch="BLACKWELL", one_gpu=True)
    report = _report(members)
    assert report.verified, [(s, c.id, c.result, c.detail) for s, c in report.checks]
    assert _rules(report, "J13") == ["pass"]
    assert _check(report, "R7").result == "pass"
    recheck = report.model_attestation
    assert recheck is not None and recheck.result == "pass"
    (instance,) = recheck.instances
    assert {name: result for name, (result, _d) in instance.checks.items()} == dict.fromkeys(
        ("I1", "I2", "I3", "I4", "I5", "I6", "I7"), "pass"
    )
    assert instance.gpu_count == 1
    assert instance.gpu is not None and instance.gpu["mode"] == "nvle"
    assert instance.gpu["expected_gpu_count"] == 8
    assert instance.measurement is not None
    assert instance.measurement["name"] == "8xpro_6000 [synthetic]"
    assert instance.gpu_page_text == nras.PAGE_TEXTS[nras.NVLE_ONE_GPU]
    assert instance.gpu_shared_vm == "shared VM: 1 of 8 GPUs attested"
    assert recheck.reason.endswith("; shared VM: 1 of 8 GPUs attested (SPT)"), recheck.reason
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--details")
    assert code == 0, lines
    text = "\n".join(lines)
    assert nras.PAGE_TEXTS[nras.NVLE_ONE_GPU] in text
    assert nras.PAGE_TEXTS[nras.NVLE_MODE] not in text
    # The per-instance detail names the shared VM; the mode stays nvle.
    assert (
        "mode nvle, shared VM: 1 of 8 GPUs attested (SPT): 1 BLACKWELL GPU signing single-GPU "
        "passthrough mode SPT (not 0xaa), its own device certificate" in text
    )


@pytest.mark.parametrize(
    ("gpu", "finding"),
    [
        (
            {"expected_gpu_count": 1},
            "the verdict's GPU expected_gpu_count is not the recomputed one",
        ),
        ({"mode": "ppcie-per-gpu"}, "the verdict's GPU mode is not the recomputed one"),
    ],
)
def test_a_single_gpu_verdict_naming_another_count_or_rule_fails(pins, gpu, finding) -> None:
    """A runner build recording the one GPU's count as the row's, or another mode: R7's
    recomputation (the row's 8, ``nvle``) differs, and J13 fails the instance's I7."""

    def tamper(item: e2ee_run.Material) -> None:
        def edit(verdicts: list[dict[str, Any]]) -> None:
            verdicts[0]["gpu"] = {**verdicts[0]["gpu"], **gpu}

        item.edit_verdicts = edit

    report = _report(e2ee_run.members(pins, arch="BLACKWELL", one_gpu=True, tamper=tamper))
    r7 = _check(report, "R7")
    assert r7.result == "fail" and finding in r7.detail, r7.detail
    assert not report.verified
    assert _rules(report, "J13")[:1] == ["fail"]


@pytest.mark.parametrize(
    ("gpu", "finding"),
    [
        ({"mode": "ppcie-per-gpu"}, "the verdict's GPU mode is not the recomputed one"),
        (
            {"expected_gpu_count": 4},
            "the verdict's GPU expected_gpu_count is not the recomputed one",
        ),
    ],
)
def test_a_blackwell_verdict_naming_another_rule_fails(pins, gpu, finding) -> None:
    """A runner build that records another mode (or count) than the Blackwell rule gives: R7's
    recomputation differs, naming the field, and J13 fails the instance's I7 (J13's reasons
    are the shared module's tests)."""

    def tamper(item: e2ee_run.Material) -> None:
        def edit(verdicts: list[dict[str, Any]]) -> None:
            verdicts[0]["gpu"] = {**verdicts[0]["gpu"], **gpu}

        item.edit_verdicts = edit

    report = _report(e2ee_run.members(pins, arch="BLACKWELL", tamper=tamper))
    r7 = _check(report, "R7")
    assert r7.result == "fail" and finding in r7.detail, r7.detail
    assert not report.verified
    assert _rules(report, "J13")[:1] == ["fail"]


# ------------------------------------------------------------------ what the runner recorded, tampered


def _instance(item: e2ee_run.Material, index: int = 0) -> fake.Instance:
    return item.instances[index]


def _reissue(item: e2ee_run.Material, **options: Any) -> None:
    """The instance's evidence rebuilt with ``options`` (``fake.evidence_document``'s), its quote
    issued by Intel unless ``options`` says ``intel=None``."""
    inst = _instance(item)
    options.setdefault("intel", item.intel)
    built = fake.evidence_document(
        inst,
        options.pop("nonce", item.evidence_nonce),
        instance_id=inst.instance_id,
        tee_type="tdx",
        **options,
    )
    item.documents[0] = json.loads(built.body)
    item.evidence = e2ee_run.evidence_answer(item.documents)


def _quote_not_intels(item: e2ee_run.Material) -> None:
    item.intel.issued.clear()  # Intel signed none of the instances' quotes


def _debug_quote(item: e2ee_run.Material) -> None:
    _reissue(item, td_attributes=bytes.fromhex("0100001000000000"))


def _collateral_not_intels(item: e2ee_run.Material) -> None:
    """A TCB Info under Intel's signer chain whose signature Intel did not make."""
    answer = ss.parse_collateral_response(item.collateral["tcb_info"])
    body = e2ee_run.tcb_info_body().replace(b'"' + b"ab" * 64 + b'"', b'"' + b"ef" * 64 + b'"')
    item.collateral["tcb_info"] = ss.collateral_response(
        url=e2ee_run.URLS["tcb_info"],
        http_status=200,
        issuer_chain_header="TCB-Info-Issuer-Chain",
        issuer_chain=answer["issuer_chain"],
        body=body,
    )


def _collateral_signed_by_a_platform_certificate(item: e2ee_run.Material) -> None:
    """A TCB Info and a QE Identity that another certificate under Intel's root signed, here the
    PCK Platform CA's, recorded by a runner that passed them: dcap-qvl 0.5.3 accepts any signer
    that chains to the root (``E2eeIntel`` stands in: it "signs" the document), so only the
    signer rule refuses them."""
    pki = tee.intel_pki()
    platform = tee.intel_cert(
        "Intel SGX PCK Platform CA",
        tee.p256_key("pck-platform-ca"),
        pki.root,
        pki.root_key,
        ca=True,
    )
    for kind in ("tcb_info", "qe_identity"):
        answer = ss.parse_collateral_response(item.collateral[kind])
        item.collateral[kind] = ss.collateral_response(
            url=answer["url"],
            http_status=200,
            issuer_chain_header=answer["issuer_chain_header"],
            issuer_chain=quote(tee.pem_chain(platform, pki.root), safe="-"),
            body=answer["body"],
        )
    item.intel.sign(collateral.assemble(list(item.collateral.values())).document)
    item.honest = True


def _collateral_without_root_crl(item: e2ee_run.Material) -> None:
    del item.collateral["root_ca_crl"]


def _collateral_answered_404(item: e2ee_run.Material) -> None:
    answer = ss.parse_collateral_response(item.collateral["qe_identity"])
    item.collateral["qe_identity"] = ss.collateral_response(
        url=answer["url"],
        http_status=404,
        issuer_chain_header=answer["issuer_chain_header"],
        issuer_chain=answer["issuer_chain"],
        body=answer["body"],
    )


def _collateral_without_issuer_chain(item: e2ee_run.Material) -> None:
    answer = ss.parse_collateral_response(item.collateral["tcb_info"])
    item.collateral["tcb_info"] = ss.collateral_response(
        url=answer["url"],
        http_status=200,
        issuer_chain_header=None,
        issuer_chain=None,
        body=answer["body"],
    )


def _collateral_two_tcb_answers(item: e2ee_run.Material) -> None:
    item.collateral["pck_crl"] = item.collateral["tcb_info"]


def _nvidia_says(**changes: Any):
    def tamper(item: e2ee_run.Material) -> None:
        changes.setdefault("iat", e2ee_run.NRAS_IAT)
        item.gpu_answers[0] = fake_nras.answer_body(item.gpu_requests[0], **changes)

    return tamper


def _keys_without_the_kid(item: e2ee_run.Material) -> None:
    item.keys = fake_nras.jwks_body(fake_nras.jwk(kid="another-kid"))


def _request_for_another_nonce(item: e2ee_run.Material) -> None:
    document = item.documents[0]
    request = nras.gpu_request(document["gpu_evidence"], "0" * 64)
    item.gpu_requests[0] = request
    item.gpu_answers[0] = fake_nras.answer_body(request, iat=e2ee_run.NRAS_IAT)


def _row(item: e2ee_run.Material, **changes: Any) -> None:
    rows = json.loads(item.measurements)
    rows[1].update(changes)
    item.measurements = json.dumps(rows).encode()


def _row_counts_four_gpus(item: e2ee_run.Material) -> None:
    _row(item, gpu_count=4)


def _list_without_the_row(item: e2ee_run.Material) -> None:
    rows = json.loads(item.measurements)
    item.measurements = json.dumps(rows[:1]).encode()


def _run_limits_names_another_list(item: e2ee_run.Material) -> None:
    item.run_limits = {"measurements_sha256": "0" * 64}


def _evidence_under_another_nonce(item: e2ee_run.Material) -> None:
    item.evidence_nonce = "1" * 64  # asked with a nonce not derived from the run
    _reissue(item)


def _attested_body_signed_by_another_key(item: e2ee_run.Material) -> None:
    _reissue(item, signing_key=fake.tee.rsa_key("another attestation key"))


def _listing_names_another_key(item: e2ee_run.Material) -> None:
    listing = json.loads(item.listing)
    listing["instances"][0]["e2e_pubkey"] = fake.Instance(label="another key").e2e_pubkey
    item.listing = json.dumps(listing).encode()


def _reply_names_another_model(item: e2ee_run.Material) -> None:
    item.chats[0].reply = e2ee_run.chat_reply("x", model="moonshotai/Kimi-K2.6")


def _plaintext_chat(item: e2ee_run.Material) -> None:
    item.chats[1].plaintext = True


def _chat_to_another_key(item: e2ee_run.Material) -> None:
    item.chats[0].accept_e2ee = {"e2e_pubkey_sha256": "0" * 64}


def _stored_reply_names_another_model(item: e2ee_run.Material) -> None:
    item.chats[0].reply = e2ee_run.chat_reply("x", model="moonshotai/Kimi-K2.6")
    item.chats[0].outcome_e2ee = {"response_model": e2ee_run.MODEL}


def _nras_call_names_another_instance(item: e2ee_run.Material) -> None:
    item.gpu_accept_e2ee = {"instance_id": "0c0ffee0-0000-4000-8000-0000000000ff"}


def _verdict_names_another_token_kid(item: e2ee_run.Material) -> None:
    def edit(verdicts: list[dict[str, Any]]) -> None:
        verdicts[0]["gpu"] = {**verdicts[0]["gpu"], "token_kid": "another-kid"}

    item.edit_verdicts = edit


def _evidence_url_with_another_nonce(item: e2ee_run.Material) -> None:
    item.evidence_url = ss.chute_evidence_url(e2ee_run.CHUTE, "2" * 64)


def _two_measurement_lists(item: e2ee_run.Material) -> None:
    item.measurements_twice = True


def _verdict(**changes: Any):
    def tamper(item: e2ee_run.Material) -> None:
        def edit(verdicts: list[dict[str, Any]]) -> None:
            verdicts[0].update(changes)

        item.edit_verdicts = edit

    return tamper


TAMPERED = [
    # (name, tamper, R7's finding, J13's result)
    ("quote_not_intels", _quote_not_intels, "I3: Intel DCAP refuses the quote", "pass"),
    ("debug_quote", _debug_quote, "I3: the TD's attributes have DEBUG set", "fail"),
    (
        "collateral_not_intels",
        _collateral_not_intels,
        "I3: Intel DCAP refuses the quote: Intel DCAP verification failed: the collateral is not",
        "pass",
    ),
    (
        "collateral_signed_by_a_platform_certificate",
        _collateral_signed_by_a_platform_certificate,
        "I3: Intel DCAP refuses the quote: the stored DCAP collateral is not Intel's: the TCB Info "
        "is signed by 'Intel SGX PCK Platform CA', not by 'Intel SGX TCB Signing'",
        "pass",
    ),
    (
        "collateral_without_root_crl",
        _collateral_without_root_crl,
        "does not assemble into Intel's collateral: no collateral body answers root_ca_crl",
        "pass",
    ),
    (
        "collateral_answered_404",
        _collateral_answered_404,
        "does not assemble into Intel's collateral: Intel answered qe_identity with HTTP 404",
        "fail",
    ),
    (
        "collateral_without_issuer_chain",
        _collateral_without_issuer_chain,
        "names issuer chain header None, not 'TCB-Info-Issuer-Chain'",
        "pass",
    ),
    (
        "collateral_two_tcb_answers",
        _collateral_two_tcb_answers,
        "two collateral bodies answer tcb_info",
        "pass",
    ),
    (
        "nvidia_device_claim_false",
        _nvidia_says(device={"x-nvidia-gpu-driver-rim-signature-verified": False}),
        "I7: GPU verdict by NVIDIA (NRAS), its tokens checked against NVIDIA's key set: NVIDIA's "
        "answer fails the appraisal",
        "pass",
    ),
    (
        "nvidia_overall_false",
        _nvidia_says(overall={"x-nvidia-overall-att-result": False}),
        "I7: GPU verdict by NVIDIA (NRAS)",
        "fail",
    ),
    (
        "nvidia_expired_when_recorded",
        _nvidia_says(iat=e2ee_run.NRAS_IAT - 7200),
        "I7: GPU verdict by NVIDIA (NRAS)",
        "fail",
    ),
    ("keys_without_the_kid", _keys_without_the_kid, "I7: GPU verdict by NVIDIA (NRAS)", "fail"),
    (
        "request_for_another_nonce",
        _request_for_another_nonce,
        "I7: the NRAS call names another nonce than REPORTDATA[0:32]",
        "fail",
    ),
    ("row_counts_four_gpus", _row_counts_four_gpus, "I7: the evidence has 8 GPUs; row", "fail"),
    ("list_without_the_row", _list_without_the_row, "I6: MRTD", "fail"),
    (
        "run_limits_names_another_list",
        _run_limits_names_another_list,
        "run_limits names another list than its call's answer",
        "fail",
    ),
    (
        "evidence_under_another_nonce",
        _evidence_under_another_nonce,
        "I2: the evidence was requested with another nonce than the expected one",
        "fail",
    ),
    (
        "attested_body_signed_by_another_key",
        _attested_body_signed_by_another_key,
        "I5: the signature over attested_body does not verify with the certificate",
        "pass",
    ),
    (
        "listing_names_another_key",
        _listing_names_another_key,
        "I4: REPORTDATA[0:32]",
        "fail",
    ),
    (
        "reply_names_another_model",
        _reply_names_another_model,
        "the reply's recorded model is not the run's (I8)",
        "fail",
    ),
    (
        "stored_reply_names_another_model",
        _stored_reply_names_another_model,
        "I8: the reply names 'moonshotai/Kimi-K2.6', not the run's model",
        "fail",
    ),
    (
        "nras_call_names_another_instance",
        _nras_call_names_another_instance,
        "I7: the NRAS call does not name this instance and evidence call",
        "fail",
    ),
    (
        "verdict_names_another_token_kid",
        _verdict_names_another_token_kid,
        "the verdict's GPU token_kid is not the recomputed one",
        "fail",
    ),
    (
        "evidence_url_with_another_nonce",
        _evidence_url_with_another_nonce,
        "I2: the evidence call's URL is not the fixed one with its nonce",
        "fail",
    ),
    (
        "two_measurement_lists",
        _two_measurement_lists,
        "the run completed more than one measurements call",
        "fail",
    ),
    (
        "plaintext_chat",
        _plaintext_chat,
        "a chat call went on the plaintext route in a TEE model run",
        "fail",
    ),
    (
        "chat_to_another_key",
        _chat_to_another_key,
        "encrypted to another key than the instance's verified one",
        "fail",
    ),
    (
        "verdict_states_another_tcb_status",
        _verdict(tcb_status="OutOfDate"),
        "the verdict's tcb_status is not the recomputed one",
        "pass",
    ),
    (
        "verdict_names_another_row",
        _verdict(measurement={"name": "8xh100 [other]", "version": "1.4.1", "fingerprint": None}),
        "the verdict's measurement is not the recomputed one",
        "fail",
    ),
    (
        "verdict_names_another_collateral_document",
        _verdict(collateral_sha256="0" * 64),
        "the verdict names collateral document 0000000000000000..., the recorded bodies assemble",
        "pass",
    ),
    (
        "verdict_names_other_collateral_dates",
        _verdict(
            collateral={
                "tcb_info": {
                    "issue_date": "2026-01-01T00:00:00Z",
                    "next_update": "2026-02-01T00:00:00Z",
                    "evaluation_data_number": 20,
                },
                "qe_identity": {
                    "issue_date": "2026-10-08T00:00:00Z",
                    "next_update": "2026-11-07T00:00:00Z",
                    "evaluation_data_number": 20,
                },
            }
        ),
        "the verdict's collateral is not the recomputed one",
        "pass",
    ),
]


@pytest.mark.parametrize(
    ("tamper", "finding", "j13"),
    [pytest.param(t, f, j, id=name) for name, t, f, j in TAMPERED],
)
def test_each_tamper_fails_r7_and_the_export_is_not_verified(pins, tamper, finding, j13) -> None:
    """Each part of what the runner VM recorded, signed as a faulty or lying runner build would
    sign it (the verdict is its check of the material before the change, ``pass``): R7 fails,
    naming the finding, and the export is not verified. Where J13 already fails, R2 fails too;
    the cases J13 does not read (Intel's DCAP, the collateral, nv-attest's per-device claims, the
    attestation key's signature, the verdict's TCB status and collateral) fail R7 alone."""
    report = _report(e2ee_run.members(pins, tamper=tamper))
    r7 = _check(report, "R7")
    assert r7.result == "fail", r7.detail
    assert finding in r7.detail, r7.detail
    assert not report.verified
    assert _rules(report, "J13")[:1] == [j13], report.run.report["rules"] if report.run else None
    assert (_check(report, "R2").result == "pass") is (j13 == "pass")


def test_more_than_three_findings_are_counted_in_r7s_detail(pins) -> None:
    def tamper(item: e2ee_run.Material) -> None:
        _quote_not_intels(item)
        _attested_body_signed_by_another_key(item)
        _nvidia_says(device={"x-nvidia-gpu-driver-rim-signature-verified": False})(item)
        _verdict(tcb_status="OutOfDate")(item)

    r7 = _check(_report(e2ee_run.members(pins, tamper=tamper)), "R7")
    assert r7.result == "fail" and " more" in r7.detail


# ------------------------------------------------------------------ missing collateral and bodies


def _stale_collateral(item: e2ee_run.Material) -> None:
    """Intel's genuine collateral, but stale at the verdict's recorded time: the runner's verdict
    names it with its dates (a runner whose clock or collateral was wrong)."""
    item.collateral = e2ee_run.collateral_bodies(
        issued="2026-08-01T00:00:00Z", next_update="2026-09-01T00:00:00Z"
    )
    assembled = collateral.assemble(list(item.collateral.values()))
    item.intel.sign(assembled.document)

    def edit(verdicts: list[dict[str, Any]]) -> None:
        dates = {
            "issue_date": "2026-08-01T00:00:00Z",
            "next_update": "2026-09-01T00:00:00Z",
            "evaluation_data_number": 20,
        }
        verdicts[0].update(
            collateral_sha256=assembled.sha256,
            collateral={"tcb_info": dict(dates), "qe_identity": dict(dates)},
        )

    item.edit_verdicts = edit


def test_collateral_stale_at_the_recorded_time_leaves_r7_unverifiable(pins) -> None:
    """Intel's verifier gives no verdict on collateral that is not current at the verdict's
    recorded time (chutes-attest's freshness check): I3 is unproven and R7 unverifiable, accepted
    only with ``--allow-incomplete``. R7 judges at the recorded time; ``--at`` does not move it."""
    members = e2ee_run.members(pins, tamper=_stale_collateral)
    strict = _report(members, allow_incomplete=False)
    r7 = _check(strict, "R7")
    assert r7.result == "unverifiable" and "I3: Intel DCAP could not judge the quote" in r7.detail
    assert (
        not strict.verified
        and "--allow-incomplete accepts unverifiable checks" in strict.problems()
    )
    lenient = _report(members)
    assert lenient.verified
    assert (
        "R7" in lenient.counts()
        and f"model calls: {verify.E2EE_MARK}, not fully re-checked" in lenient.line()
    )
    import datetime as dt

    moved = _report(members, at=dt.datetime(2026, 8, 15, tzinfo=dt.UTC))
    assert _check(moved, "R7").result == "unverifiable"


@pytest.mark.parametrize(
    ("name", "finding"),
    [
        ("collateral:tcb_info", "I3: collateral call m-0005's body is not in the export"),
        ("evidence", "the evidence bytes are not in the export"),
        ("keys", "I7: the NRAS request, answer or key set is not in the export"),
        ("gpu:0", "I7: the NRAS request, answer or key set is not in the export"),
        ("listing", "I1: the listing's bytes are not in the export"),
        ("measurements", "the measurement list's bytes are not in the export"),
        ("chat:0", "the decrypted reply is not in the export"),
    ],
)
@pytest.mark.parametrize("bound", [False, True], ids=["unbound", "bound"])
def test_a_body_the_export_does_not_carry_leaves_r7_unverifiable(
    pins, name, finding, bound
) -> None:
    """A body the runner recorded that the export does not carry: R7 cannot decide, so it is
    unverifiable, never a pass (J6 then also fails R2: every recorded body must be exported).
    In VM image 1.6.0's bound form too, where without the listing's bytes there is no listed key
    and so no n for I7: it takes I1's result, never a fail against REPORTDATA[0:32]."""

    def tamper(item: e2ee_run.Material) -> None:
        item.dropped = {name}

    report = _report(e2ee_run.members(pins, tamper=tamper, bound=bound))
    r7 = _check(report, "R7")
    assert r7.result == "unverifiable", r7.detail
    assert finding in r7.detail, r7.detail
    assert not report.verified
    if bound and name == "listing":
        recheck = report.model_attestation
        assert recheck is not None
        (instance,) = recheck.instances
        assert instance.checks["I7"][0] == "unproven", instance.checks["I7"]


def test_a_verdict_naming_no_collateral_call_is_refused_by_the_record_rules(pins) -> None:
    """A passing verdict must name its collateral calls (the shared module's verdict rule): one
    naming none is a record whose content fails, so the runner chain does not verify (R2) and R7
    does not read it as a pass."""
    report = _report(e2ee_run.members(pins, tamper=_verdict(collateral_call_ids=[])))
    assert not report.verified
    assert _check(report, "R2").result == "fail"
    assert _check(report, "R7").result != "pass"


def test_a_different_gpu_policy_is_named_and_the_run_still_verifies(pins) -> None:
    """The runner VM's GPU policy digest is its own: R7 appraises under this verifier's packaged
    policy and names a different one, without failing."""

    def edit(item: e2ee_run.Material) -> None:
        def change(verdicts: list[dict[str, Any]]) -> None:
            verdicts[0]["gpu"] = {**verdicts[0]["gpu"], "policy_sha256": "1" * 64}

        item.edit_verdicts = change

    report = _report(e2ee_run.members(pins, tamper=edit))
    assert report.verified and _check(report, "R7").result == "pass"
    (instance,) = report.model_attestation.instances  # type: ignore[union-attr]
    assert instance.notes == [
        f"the runner VM applied GPU policy {'1' * 16}...; this verifier applied "
        f"{nras.POLICY_SHA256[:16]}..."
    ]


def test_without_pyjwt_an_attested_run_is_an_input_error(
    capsys, tmp_path, pins, monkeypatch
) -> None:
    members = e2ee_run.members(pins)

    def missing() -> Any:
        raise MissingExtra("the GPU check needs PyJWT (install chutes-sandboxes[verify])")

    monkeypatch.setattr(nras, "_nvattest", missing)
    code, _lines, err = _cli(capsys, tmp_path, members, "--allow-incomplete")
    assert code == 2 and "needs PyJWT" in err


# ------------------------------------------------------------------ today's state (online)


def _transport(monkeypatch, handler) -> list[httpx.Request]:
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    monkeypatch.setattr(client_module, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(record))
    return seen


def test_online_measurements_reports_each_matched_row_against_todays_list(
    capsys, tmp_path, pins, monkeypatch
) -> None:
    members = e2ee_run.members(pins)
    today = e2ee_run.material(ss.ZERO_SHA256, e2ee_run.E2eeIntel()).measurements
    seen = _transport(monkeypatch, lambda request: httpx.Response(200, content=today))
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--online-measurements")
    assert code == 0 and [str(r.url) for r in seen] == [ss.MEASUREMENTS_URL]
    assert seen[0].method == "GET" and "authorization" not in seen[0].headers
    assert lines[1] == (
        "  online (today's list, not proof for the run's time): measurement '8xh200 [synthetic]' "
        "version '1.5.0': still published"
    )
    retired = json.dumps(json.loads(today)[:1]).encode()
    _transport(monkeypatch, lambda request: httpx.Response(200, content=retired))
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--online-measurements")
    assert code == 0 and lines[1].endswith(": no longer published (may be retired)")
    _transport(monkeypatch, lambda request: httpx.Response(503, content=b"down"))
    code, lines, _ = _cli(
        capsys, tmp_path, members, "--allow-incomplete", "--online-measurements", "--json"
    )
    document = json.loads("\n".join(lines))
    assert code == 0 and document["online"]["measurements"]["error"] == "HTTP 503"
    assert document["trust"]["online"] is True


def test_online_gpu_asks_nvidia_again_on_the_recorded_request(
    capsys, tmp_path, pins, monkeypatch
) -> None:
    members = e2ee_run.members(pins)

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            body = fake_nras.answer_body(request.content, iat=int(time.time()) - 60)
            return httpx.Response(200, content=body)
        return httpx.Response(200, content=fake_nras.jwks_body())

    seen = _transport(monkeypatch, answer)
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--online-gpu")
    assert code == 0, lines
    assert [(r.method, str(r.url)) for r in seen] == [
        ("POST", nras.NRAS_ATTEST_URL),
        ("GET", nras.NRAS_JWKS_URL),
    ]
    report = _report(members)
    (instance,) = report.model_attestation.instances  # type: ignore[union-attr]
    assert seen[0].content == instance.gpu_request
    assert lines[1].startswith(
        "  online (today's NVIDIA answer, not proof for the run's time): instance "
        f"{instance.instance_id}: pass: NRAS's verdict on 8 GPUs verifies"
    )
    _transport(monkeypatch, lambda request: httpx.Response(503, content=b"busy"))
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--online-gpu")
    assert code == 0 and ": unavailable: NRAS answered HTTP 503" in lines[1]


def test_online_checks_never_change_the_verdict_and_need_an_attested_instance(
    capsys, tmp_path, pins, monkeypatch
) -> None:
    seen = _transport(monkeypatch, lambda request: httpx.Response(500))
    members = e2ee_run.members(pins, tamper=_plaintext_chat)
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--online-gpu")
    assert code == 1 and lines[0].startswith("not verified: ")
    plain = e2ee_run.e3.shared_run_members(pins.roots)
    code, lines, _ = _cli(capsys, tmp_path, plain, "--allow-incomplete", "--online-measurements")
    assert code == 0 and lines[1] == "  online: the export has no attested instance to check online"
    assert len(seen) == 2  # the tampered run's instance was still asked about, the plain run's none


def test_without_the_online_options_nothing_is_fetched(pins, monkeypatch) -> None:
    seen = _transport(monkeypatch, lambda request: httpx.Response(500))
    report = _report(e2ee_run.members(pins))
    assert verify.online_checks(report, measurements=False, gpu=False) is None
    assert report.online is None and seen == []


# ------------------------------------------------------------------ not applicable


def test_r7_is_not_applicable_for_runs_whose_model_calls_need_no_attestation(pins) -> None:
    plain = _report(e2ee_run.e3.shared_run_members(pins.roots))
    assert _check(plain, "R7").result == "not_applicable"
    assert "does not mark TEE" in _check(plain, "R7").detail
    assert "model calls: not attested (a Chutes model without confidential compute)" in plain.line()


def test_the_bodies_r7_reads_are_the_exports_own(pins) -> None:
    """``run_body_reader`` gives a body only when its bytes hash to its name."""
    report = _report(e2ee_run.members(pins))
    assert report.run is not None
    body = verify.run_body_reader(report.run)
    sha, text = next(iter(report.run.view["bodies"].items()))
    assert body(sha) == base64.b64decode(text)
    report.run.view["bodies"][sha] = base64.b64encode(b"other bytes").decode()
    assert verify.run_body_reader(report.run)(sha) is None
    assert body("0" * 64) is None


# ------------------------------------------------- NVIDIA's versioned GPU report layout


@pytest.mark.parametrize("bound", [False, True])
@pytest.mark.parametrize(
    "kw", [{}, {"arch": "BLACKWELL"}, {"arch": "BLACKWELL", "one_gpu": True}], ids=str
)
def test_a_run_on_versioned_reports_verifies_in_claims_4(pins, kw, bound) -> None:
    """R2 (J13) and R7 both re-check the recorded 4.0 exchange, and the report reads as a legacy
    run's but for the claims version and its policy."""
    layout = fake_nras.VERSIONED
    report = _report(e2ee_run.members(pins, layout=layout, bound=bound, **kw))
    assert report.verified and _rules(report, "J13") == ["pass"]
    assert _check(report, "R7").result == "pass"
    (instance,) = report.model_attestation.instances  # type: ignore[union-attr]
    assert instance.gpu["claims_version"] == "4.0"
    assert instance.gpu["policy_sha256"] == nras.VERSIONED_POLICY_SHA256
    assert instance.notes == [] and instance.mismatches == []
    assert json.loads(instance.gpu_request)["claims_version"] == "4.0"
    legacy = _report(e2ee_run.members(pins, bound=bound, **kw))
    assert _check(legacy, "R7").detail == _check(report, "R7").detail
    (old,) = legacy.model_attestation.instances  # type: ignore[union-attr]
    assert (old.gpu["claims_version"], old.gpu["policy_sha256"]) == ("3.0", nras.POLICY_SHA256)
    assert old.gpu_detail.replace("claims 3.0", "claims 4.0") == instance.gpu_detail


def _asked_in(version: str):
    """A request, and NVIDIA's answer to it, in the other layout's claims version."""

    def tamper(item: e2ee_run.Material) -> None:
        request = json.loads(item.gpu_requests[0])
        request["claims_version"] = version
        item.gpu_requests[0] = json.dumps(request).encode()
        item.gpu_answers[0] = fake_nras.answer_body(item.gpu_requests[0], iat=e2ee_run.NRAS_IAT)

    return tamper


def _verdict_states(version: str):
    def tamper(item: e2ee_run.Material) -> None:
        def edit(verdicts: list[dict[str, Any]]) -> None:
            verdicts[0]["gpu"] = {**verdicts[0]["gpu"], "claims_version": version}

        item.edit_verdicts = edit

    return tamper


def _open_revocation(item: e2ee_run.Material) -> None:
    name = fake_nras.CHAIN_CLAIMS[0]
    chain = {**fake_nras.CHAIN_CLAIM, "x-nvidia-cert-ocsp-response-valid": False}
    _nvidia_says(device={name: chain})(item)


@pytest.mark.parametrize(
    ("layout", "tamper", "needle", "j13"),
    [
        (fake_nras.VERSIONED, _asked_in("3.0"), "form, claims version 4.0)", "fail"),
        (None, _asked_in("4.0"), "form, claims version 3.0)", "fail"),
        (fake_nras.VERSIONED, _verdict_states("3.0"), "GPU claims_version is not the", "fail"),
        (None, _verdict_states("4.0"), "GPU claims_version is not the", "fail"),
        (
            fake_nras.VERSIONED,
            _nvidia_says(
                device={
                    "x-nvidia-mismatch-opaque-data-records": [
                        {"id": 37, "name": "FSP_UCODE_MIN_SVN"}
                    ]
                }
            ),
            "FSP_UCODE_MIN_SVN (type 37) (gpu_below_minimum)",
            "fail",
        ),
        (
            fake_nras.VERSIONED,
            _nvidia_says(device={"x-nvidia-gpu-claims-version": "3.0"}),
            "x-nvidia-gpu-claims-version does not satisfy",
            "fail",
        ),
    ],
    ids=["asked-3", "asked-4", "states-3", "states-4", "minimum", "device-version"],
)
def test_a_run_recorded_in_the_other_claims_version_is_not_verified(
    pins, layout, tamper, needle, j13
) -> None:
    report = _report(e2ee_run.members(pins, layout=layout, tamper=tamper))
    assert not report.verified and _rules(report, "J13") == [j13]
    r7 = _check(report, "R7")
    assert r7.result == "fail"
    (instance,) = report.model_attestation.instances  # type: ignore[union-attr]
    said = " | ".join([d for _r, d in instance.checks.values()] + instance.mismatches)
    assert needle in said, said


def test_a_passed_instance_with_an_open_revocation_answer_is_not_verified(pins) -> None:
    """A runner that passed an instance on an answer NVIDIA left open: no evidence is missing, so
    R7 fails it rather than leaving it open."""
    layout = fake_nras.VERSIONED
    report = _report(e2ee_run.members(pins, layout=layout, tamper=_open_revocation))
    assert not report.verified
    assert _check(report, "R7").result == "fail"
    (instance,) = report.model_attestation.instances  # type: ignore[union-attr]
    result, detail = instance.checks["I7"]
    assert result == "fail" and "could not confirm a certificate revocation answer" in detail


@pytest.mark.parametrize("version", ["3.0", "4.0"])
def test_online_gpu_asks_again_in_the_recorded_claims_version(
    capsys, tmp_path, pins, monkeypatch, version
) -> None:
    layout = fake_nras.VERSIONED if version == "4.0" else None
    members = e2ee_run.members(pins, layout=layout)

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            body = fake_nras.answer_body(request.content, iat=int(time.time()) - 60)
            return httpx.Response(200, content=body)
        return httpx.Response(200, content=fake_nras.jwks_body())

    seen = _transport(monkeypatch, answer)
    code, lines, _ = _cli(capsys, tmp_path, members, "--allow-incomplete", "--online-gpu")
    assert code == 0 and f"verifies (claims {version}, overall true" in lines[1]
    assert json.loads(seen[0].content)["claims_version"] == version
