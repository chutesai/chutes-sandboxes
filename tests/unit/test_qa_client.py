"""The client side of QA runs: the task list's ``qa`` sets (``catalog``,
``sets.schema.json``), the run request's ``qa`` block (``client.qa_run_block``), R7 leaving a QA
run's judge calls out (``e2ee.recheck``) and R3's QA branch (``verify._r3_qa``). Synthetic values
only."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from chutes_sandboxes import catalog, verify
from chutes_sandboxes.client import qa_run_block
from chutes_sandboxes.e2ee import recheck
from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes.trust import FAIL, PASS, UNVERIFIABLE

SHA = {
    name: digit * 64 for name, digit in zip(("pack", "index", "keys", "scan"), "abcd", strict=True)
}
JUDGE = {
    "default": {
        "provider": "chutes",
        "model": "moonshotai/Kimi-K3-TEE",
        "settings": {"temperature": 0, "seed": 0, "max_tokens": 8192},
    },
    "template_sha256": "7" * 64,
    "openrouter_allowed": True,
}


def _qa_set(method: str = "mcq_letter", judge: Any = None) -> dict[str, Any]:
    return {
        "set_id": "gpqa",
        "harness": "qa",
        "harness_version": "chutes-qa-1",
        "status": "in_progress",
        "grading": {"mode": "qa_runner", "label": catalog.QA_RUNNER_LABEL},
        "pass_threshold_micros": 0,
        "recommended_allow": [],
        "grading_hosts": [],
        "source": {"kind": "hf_dataset", "name": "example/qa", "pin": "0" * 40},
        "tasks": [],
        "excluded": {"multi_step": 0, "separate_verifier": 0, "other": 0},
        "excluded_tasks": [],
        "qa": {
            "configs": [
                {
                    "id": "diamond",
                    "items": 3,
                    "pack_sha256": SHA["pack"],
                    "index_sha256": SHA["index"],
                    "keys_sha256": SHA["keys"],
                    "scan_sha256": SHA["scan"],
                }
            ],
            "source": {
                "kind": "hf_dataset",
                "name": "example/qa",
                "revision": "0" * 40,
                "files": [{"path": "data.csv", "sha256": "1" * 64}],
                "licence": "MIT",
                "terms": "synthetic",
                "canary": None,
                "harness_pin": "example/harness@0000000",
            },
            "converter": {"name": "gpqa", "version": 1},
            "samples": {"default": 4, "max": 10},
            "grading": {"method": method, "label": "synthetic", "judge": judge},
            "exposure": "digest_only",
            "call_deadline_seconds": 1800,
        },
    }


def _doc(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "chutes.sandbox-task-list.v1",
        "reviewed_at": "2026-12-03T00:00:00Z",
        "source_commit": None,
        "sets": [item],
    }


def test_a_qa_set_validates_and_its_rules_hold(tmp_path: Path) -> None:
    catalog.validate_catalog(_doc(_qa_set()))
    catalog.validate_catalog(_doc(_qa_set("hle_judge", JUDGE)))
    listed = _qa_set()
    listed["status"] = "listed"  # a QA set has no tasks to carry evidence
    catalog.validate_catalog(_doc(listed))
    git_source = _qa_set()
    git_source["source"] = {"kind": "git", "name": "example/qa-evals", "pin": "a" * 40}
    catalog.validate_catalog(_doc(git_source))
    for edit, error in (
        (lambda s: s["qa"]["grading"].__setitem__("judge", JUDGE), catalog.CatalogError),
        (lambda s: s["qa"]["grading"].update(method="hle_judge"), catalog.CatalogError),
        (lambda s: s["qa"]["configs"].append(dict(s["qa"]["configs"][0])), catalog.CatalogError),
        (lambda s: s["qa"]["samples"].update(default=5, max=4), catalog.CatalogError),
        (lambda s: s["source"].update(pin="1" * 40), catalog.CatalogError),
        (lambda s: s["tasks"].append({}), jsonschema.ValidationError),
        (lambda s: s["grading"].update(mode="shared"), jsonschema.ValidationError),
        (lambda s: s.pop("qa"), jsonschema.ValidationError),
        (lambda s: s["recommended_allow"].append({"host": "x.test"}), jsonschema.ValidationError),
    ):
        broken = copy.deepcopy(_qa_set())
        edit(broken)
        with pytest.raises(error):
            catalog.validate_catalog(_doc(broken))


def test_only_a_qa_set_takes_a_qa_object_or_a_dataset_source() -> None:
    assert catalog.source_problem("harbor", {"kind": "hf_dataset", "name": "x", "pin": "0" * 40})
    assert (
        catalog.source_problem("qa", {"kind": "hf_dataset", "name": "x", "pin": "0" * 40}) is None
    )
    schema = catalog.load_schema()
    harbor = {**_qa_set(), "harness": "harbor", "grading": {"mode": "shared", "label": "x"}}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(_doc(harbor), schema, cls=jsonschema.Draft202012Validator)


def test_the_qa_block_of_a_run_request() -> None:
    block = qa_run_block("diamond", samples=4, sampling={"temperature": 1, "seed": 7})
    assert block == {
        "config_id": "diamond",
        "samples": 4,
        "sampling": {"temperature": 1, "seed": 7},
        "judge": None,
        "parallel_calls": 16,
    }
    judged = qa_run_block("hle-text", judge={"provider": "openrouter", "model": "a/b"})
    assert judged["judge"] == {"provider": "openrouter", "model": "a/b"}
    # The set's default Chutes judge may be named, as the service's QAJudgeChoice takes it (it
    # refuses another Chutes judge with judge_not_offered, which the client cannot know), also
    # for a run whose model is on OpenRouter.
    named = qa_run_block("hle-text", judge={"provider": "chutes", "model": "a/b"})
    assert named["judge"] == {"provider": "chutes", "model": "a/b"}
    for kwargs in (
        {"samples": 11},
        {"sampling": {"stop": ["x"]}},
        {"sampling": {"reasoning_effort": "extreme"}},
        {"judge": {"provider": "anthropic", "model": "a/b"}},
        {"judge": {"provider": "chutes", "model": ""}},
        {"judge": {"provider": "chutes", "model": "a/b", "settings": {}}},
        {"parallel_calls": 33},
        {"parallel_calls": 0},
    ):
        with pytest.raises(ChutesRequestError):
            qa_run_block("diamond", **kwargs)
    with pytest.raises(ChutesRequestError):
        qa_run_block("Not An Id")
    # The signed spec carries a fraction as millionths: at most 6 decimal places.
    assert qa_run_block("diamond", sampling={"temperature": 0.123456})["sampling"] == {
        "temperature": 0.123456
    }
    with pytest.raises(ChutesRequestError):
        qa_run_block("diamond", sampling={"temperature": 0.1234567})


def _record(seq: int, stage: str, data: dict[str, Any]) -> dict[str, Any]:
    return {"seq": seq, "observer": "runner", "op": "model_call", "stage": stage, "data": data}


def test_r7_leaves_a_qa_runs_judge_calls_out() -> None:
    """A non-TEE run model with a Chutes TEE judge: the judge's attestation and encrypted judge
    calls are not the run model's, so R7 states the run model's calls not attested, never
    "stray" calls."""
    import json

    listed = json.dumps(
        {"data": [{"id": "m/plain", "chute_id": "c1", "confidential_compute": False}]}
    ).encode()
    records = [
        _record(1, "accept", {"call_id": "c0001", "purpose": "models", "trial_id": None}),
        _record(
            2,
            "outcome",
            {
                "call_id": "c0001",
                "status": "completed",
                "http_status": 200,
                "response_sha256": "ab" * 32,
            },
        ),
        _record(
            3,
            "accept",
            {
                "call_id": "c0002",
                "purpose": "measurements",
                "trial_id": None,
                "model_role": "judge",
            },
        ),
        _record(4, "accept", {"call_id": "c0003", "purpose": "judge", "trial_id": "t", "e2ee": {}}),
    ]

    def body(sha: str) -> bytes | None:
        return listed if sha == "ab" * 32 else None

    found = recheck.recheck_run(
        records, body, model={"provider": "chutes", "model": "m/plain"}, session_sha256=None
    )
    assert found.result == "not_applicable"
    before = recheck.recheck_run(
        [*records, _record(5, "accept", {"call_id": "c0004", "purpose": "evidence"})],
        body,
        model={"provider": "chutes", "model": "m/plain"},
        session_sha256=None,
    )
    assert before.result == "fail"  # an attestation call of the run model's own is still stray


def test_r3_holds_a_qa_run_to_its_signed_configuration() -> None:
    trust = type("T", (), {"environment": "vms", "audience": "aud"})()
    pins = {
        "config_id": "diamond",
        "method": "mcq_letter",
        "pack_sha256": SHA["pack"],
        "index_sha256": SHA["index"],
        "keys_sha256": SHA["keys"],
        "scan_sha256": SHA["scan"],
    }
    named = {"set_id": "gpqa", "harness": "qa", "qa": pins}
    chosen = _qa_set()
    check = verify._r3_qa(7, trust, named, chosen, "f" * 64, None)
    assert check.result == PASS and "configuration diamond" in check.detail
    other = {**named, "qa": {**pins, "scan_sha256": "9" * 64}}
    assert verify._r3_qa(7, trust, other, chosen, "f" * 64, None).result == FAIL
    candidate = verify._r3_qa(7, trust, other, chosen, None, "c" * 64)
    assert candidate.result == UNVERIFIABLE and "candidate catalog" in candidate.detail
    missing = {**named, "qa": {**pins, "config_id": "other"}}
    assert verify._r3_qa(7, trust, missing, chosen, "f" * 64, None).result == FAIL


def test_a_specs_sampling_micros_are_the_requests_numbers() -> None:
    """Run spec v5 carries a fractional sampling parameter as ``<name>_micros`` (integers only in a
    signed spec); the request sends ``<name>`` = micros / 10^6, which maps back exactly."""
    import json

    from chutes_sandboxes.qa.pack import PackError, sampling_from_spec

    spec = {"temperature_micros": 700000, "top_p_micros": 950000, "seed": 7, "max_tokens": 1000}
    sent = sampling_from_spec(spec)
    assert sent == {"temperature": 0.7, "top_p": 0.95, "seed": 7, "max_tokens": 1000}
    assert list(sent) == ["temperature", "top_p", "seed", "max_tokens"]
    assert json.dumps(sent, separators=(",", ":")) == (
        '{"temperature":0.7,"top_p":0.95,"seed":7,"max_tokens":1000}'
    )
    for name, micros in (("temperature", 700000), ("top_p", 950000), ("min_p", 1)):
        assert round(sampling_from_spec({f"{name}_micros": micros})[name] * 10**6) == micros
    assert sampling_from_spec({"reasoning_effort": "high"}) == {"reasoning_effort": "high"}
    for bad in (
        {"temperature_micros": 0.7},
        {"temperature_micros": True},
        {"seed_micros": 1},
        {"temperature_micros": 1, "temperature": 1},
        {"stop_micros": 1},
        {"stop": ["x"]},
    ):
        with pytest.raises(PackError):
            sampling_from_spec(bad)


def test_a_withheld_rule_result_is_ranked_and_never_read_as_a_failure() -> None:
    """``withheld`` ranks between ``not_applicable`` and ``unproven``: a statement of it
    narrows a pass and is narrowed by unproven or fail, and the report's state stays ``pass``
    (an unknown result still counts as a failure)."""
    from chutes_sandboxes import evidence

    assert evidence._worse("pass", "withheld") == "withheld"
    assert evidence._worse("withheld", "not_applicable") == "withheld"
    assert evidence._worse("withheld", "unproven") == "unproven"
    assert evidence._worse("fail", "withheld") == "fail"
    assert evidence._worse("pass", "hidden") == "fail"
    evaluated = {
        "crosscheck": {
            "state": "pass",
            "rules": [{"id": "J15", "result": "pass", "trial_id": "t-1", "first_mismatch": None}],
            "input_unverified": [],
            "allocation_unverified": [],
            "withheld_by_rule": 2,
        },
        "flags": {"missing": [], "execution_evidence_complete": True, "trials": {}},
    }
    stated = {
        "state": "pass",
        "rules": [{"id": "J15", "result": "withheld", "trial_id": "t-1", "first_mismatch": None}],
    }
    bundle = {"completeness": {"execution_evidence_complete": True, "complete": True}}
    report, flags = evidence.conservative(evaluated, stated, bundle)
    assert report["state"] == "pass" and report["withheld_by_rule"] == 2
    assert [r["result"] for r in report["rules"]] == ["withheld"]
    assert flags["execution_evidence_complete"] is True


def test_the_export_view_carries_qa_withheld_as_is() -> None:
    """``bundle.json``'s ``qa_withheld`` reaches the crosscheck view as is (the shared
    check reads it); an export without it gives a view without it."""
    from chutes_sandboxes import evidence
    from tests.fakes import bundle

    view = bundle.golden(sorted(p.stem for p in bundle.GOLDENS.glob("*.json"))[0])
    entry = {
        "sha256": "e" * 64,
        "bytes": 10,
        "kind": "model_response",
        "call_id": "c0001",
        "envelope": None,
        "key_order": None,
    }
    listed = evidence.read_export(
        bundle.export(view, stated=lambda doc: doc.update(qa_withheld=[entry]))
    )
    assert evidence.crosscheck_view(listed)["qa_withheld"] == [entry]
    plain = evidence.read_export(bundle.export(view))
    assert "qa_withheld" not in evidence.crosscheck_view(plain)


def test_r7_counts_a_decrypted_reply_withheld_by_rule_without_failing_it() -> None:
    """A completed encrypted chat call whose decrypted reply a QA export withholds by rule
    is ``withheld`` (every other check of the call made, I8 not re-derived); the same reply
    missing outside the rule is unproven. R7's reason counts the withheld calls."""
    import hashlib

    from chutes_sandboxes import sandbox_session as ss
    from chutes_sandboxes.e2ee.listing import model_entry
    from tests.fakes import e2ee as fake
    from tests.unit.test_e2ee_recheck import Run

    run = Run()
    run.call("models", fake.model_list_body())
    inst = fake.Instance()
    key = hashlib.sha256(inst.public_key).hexdigest()
    e2ee = {
        "chute_id": fake.CHUTE,
        "instance_id": inst.instance_id,
        "e2e_pubkey_sha256": key,
        "evidence_call_id": "c9999",
    }
    entry = model_entry(fake.model_list_body(), fake.MODEL)
    run.call(
        "chat", b'{"a reply": 1}', url=ss.E2EE_INVOKE_URL, trial_id="t1", e2ee=e2ee, store=False
    )
    outcome = run.records[-1]["data"]
    outcome["e2ee"] = {"aead": "ok", "response_model": entry.id}
    calls = recheck._Calls(run.records)
    (accept,) = calls.of("chat")
    passed = recheck.InstanceRecheck(
        instance_id=inst.instance_id,
        evidence_call_id="c9999",
        seq=accept["seq"] - 1,
        e2e_pubkey_sha256=key,
        result="pass",
    )
    instances = {("c9999", inst.instance_id): passed}
    sha = outcome["response_sha256"]
    held = recheck._chat(calls, run.bodies.get, entry, accept, instances, lambda s: s == sha)
    assert held.result == "withheld" and "withheld by rule" in held.detail
    missing = recheck._chat(calls, run.bodies.get, entry, accept, instances, lambda s: False)
    assert missing.result == "unproven"
    out = recheck.Recheck("pass", "", chats=[held])
    assert out.withheld() == [held.call_id] and out.unproven() == [] and out.failing() == []
    assert "1 with a decrypted reply withheld by rule" in recheck._summary(out)
    assert [c["result"] for c in out.to_json()["chats"]] == ["withheld"]


def test_r9s_score_reads_only_each_items_final_attempt(monkeypatch) -> None:
    """Shared module revision 6: an item re-run inside the run has grades on more than one attempt;
    the run's score reads the final attempt's only (``ss.trial_final_attempt``): under the in-run
    re-run rule the highest finished attempt (a signed result, or a run-deadline cut),
    without it attempt 1 unless ``platform_fault``."""
    from chutes_sandboxes import sandbox_session as ss
    from chutes_sandboxes.qa import recheck as qa_recheck

    def opened(trial_id: str, attempt: int) -> dict[str, Any]:
        data = {"trial_id": trial_id, "task_id": "i1", "attempt": attempt}
        return {"op": "trial_open", "data": data}

    def result(trial_id: str, klass: str) -> dict[str, Any]:
        return {"op": "trial_result", "data": {"trial_id": trial_id, "class": klass}}

    def grade(trial_id: str, score: int) -> dict[str, Any]:
        return {"op": ss.QA_GRADE_KIND, "data": {"trial_id": trial_id, "score_micros": score}}

    records = [
        opened("t1", 1),
        grade("t1", 0),
        result("t1", "failed"),
        opened("t2", 2),
        grade("t2", 1_000_000),
        result("t2", "completed"),
    ]
    ruled = {
        "schema": ss.RUN_SPEC_SCHEMA_V6,
        "trial_rerun_rule": ss.TRIAL_RERUN_RULE,
        "set": {"qa": {"method": "mcq_letter"}},
    }
    assert qa_recheck._summary(ruled, records) == {"trials_graded": 1, "score_micros": 1_000_000}
    plain = {k: v for k, v in ruled.items() if k != "trial_rerun_rule"}
    assert qa_recheck._summary(plain, records) == {"trials_graded": 1, "score_micros": 0}
    # Attempt 1 a platform fault: attempt 2 is final under either rule.
    faulted = [records[0], records[1], result("t1", "platform_fault"), *records[3:]]
    assert qa_recheck._summary(plain, faulted)["score_micros"] == 1_000_000
    # An item none of whose attempts finished (a view cut short before its result) keeps its
    # highest opened attempt, as R9 read every trial before in-run re-runs.
    unsigned = [opened("w1", 1), grade("w1", 250_000)]
    assert qa_recheck._summary(plain, unsigned) == {"trials_graded": 1, "score_micros": 250_000}
    # A re-run the run deadline cut (established from the records; no signed result) is the
    # item's final attempt under the rule, as the service counts it: attempt 1's grade does not
    # count, and the cut attempt has none.
    cut = [opened("t1", 1), grade("t1", 1_000_000), result("t1", "failed"), opened("t2", 2)]
    monkeypatch.setattr(
        qa_recheck.ss, "established_cut", lambda records, trial_id: trial_id == "t2"
    )
    assert qa_recheck._summary(ruled, cut) == {"trials_graded": 0}
    assert qa_recheck._summary(plain, cut) == {"trials_graded": 1, "score_micros": 1_000_000}
