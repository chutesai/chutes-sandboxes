"""Shared module revision 5 in this package: the module copies' new names agree with the QA code and
the schemas, run spec v6 (v5's shape) and trial result v2 take the forms the module's rules read,
and the batch rules take the new agents. Synthetic inputs only (no dataset item).
"""

from __future__ import annotations

import copy
import json
from importlib import resources

import jsonschema
import pytest
from chutes_sandboxes_runner import qa_run
from chutes_sandboxes_runner import sandbox_session as runner_ss

from chutes_sandboxes import batch_rules as br
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.qa import graders as g
from chutes_sandboxes.qa import pack as qa_pack

H = "ab" * 32


def schema(name: str) -> dict:
    text = resources.files("chutes_sandboxes").joinpath(f"schemas/{name}").read_text("utf-8")
    return json.loads(text)


RUN_SPEC_V6 = schema("run-spec.v6.json")
TRIAL_RESULT_V2 = schema("trial-result.v2.json")


def valid(document: dict, against: dict) -> bool:
    return jsonschema.Draft202012Validator(against).is_valid(document)


def test_the_two_module_copies_are_one_module():
    assert runner_ss.RULES == ss.RULES and runner_ss.GRADING_MODES == ss.GRADING_MODES


def test_the_module_names_are_the_qa_codes_names():
    assert ss.QA_METHODS == qa_run.METHODS
    assert set(ss.QA_JUDGED_METHODS) == set(qa_run.JUDGED)
    assert ss.QA_RUNNER == qa_run.GRADING_MODE
    assert ss.ANSWER_KEY_IN_PROMPT == qa_run.LATCH_KEY_IN_PROMPT
    assert ss.QA_REPLIES_VISIBLE == qa_pack.REPLY_VISIBILITY
    assert qa_run.MAX_SAMPLES == ss.QA_MAX_SAMPLES
    # The qa_grade record qa_run.py appends has exactly the module's keys.
    assert set(ss.QA_GRADE_KEYS) == {
        "trial_id",
        "item_id",
        "sample",
        "messages_sha256",
        "chat_call_id",
        "response_sha256",
        "method",
        "score_micros",
        "metrics",
        "judge_call_ids",
        "key_hmac",
        "reply_visible",
    }


@pytest.mark.parametrize(
    "text",
    ["  Ｈello\t\nWORLD ", "Straße ﬁle", "", "a b", "ÅNGSTRÖM  sign"],
)
def test_the_module_scan_is_the_graders_scan(text):
    assert ss.qa_normal_form(text) == g.normalize_text(text)
    messages = [{"role": "user", "content": f"before {text} after"}]
    needles = sorted({g.normalize_text(text), "before", "missing"} - {""})
    assert ss.qa_scan_hits(messages, needles) == g.scan_hits(messages, needles)


def test_the_request_digest_is_the_packs_messages_digest():
    messages = [{"role": "system", "content": "s"}, {"role": "user", "content": "synthetic?"}]
    body = {"model": "m", "messages": messages, "temperature": 0.25, "stream": False}
    digests = ss.request_digests(json.dumps(body).encode())
    assert digests["messages_sha256"] == qa_pack.messages_sha256(messages)


def test_the_module_sampling_form_is_check_samplings():
    """Run spec v5's ``qa.sampling`` and J15's envelope take exactly the QA pack's
    ``check_sampling`` form."""
    assert set(ss.QA_SAMPLING_NUMBERS) == set(qa_pack.SAMPLING_NUMBERS)
    assert set(ss.QA_REASONING_EFFORTS) == set(qa_pack.REASONING_EFFORTS)
    # No float in a spec: a non-integer parameter is signed as <name>_micros.
    assert set(ss.QA_SAMPLING_INTEGERS) | set(ss.QA_SAMPLING_MICROS) == set(ss.QA_SAMPLING_NUMBERS)
    numbers = RUN_SPEC_V6["$defs"]["qa_sampling"]["properties"]
    assert set(numbers) == set(ss.qa_sampling_keys()) | {"reasoning_effort"}
    assert all(numbers[name]["type"] == "integer" for name in ss.qa_sampling_keys())
    # The runner sends micros / 10**6 as a JSON number (qa_run builds from the converted form).
    body = qa_pack.request_body("m", _prompt(), 0, {"temperature": 500000 / 10**6, "seed": 3})
    request = {**body, "max_tokens": 64}  # the gate's rule
    spec = {
        "model": {"model": "m", "max_output_tokens": 64},
        "qa": {"sampling": {"temperature_micros": 500000, "seed": 3}},
    }
    assert ss.qa_envelope_ok(request, spec)
    assert not ss.qa_envelope_ok({**request, "temperature": 0.500001}, spec)
    assert (
        ss.RULE_FAILURE_CODES["J16"]
        in TRIAL_RESULT_V2["properties"]["detail"]["items"]["properties"]["code"]["enum"]
    )
    assert (
        ss.RULE_FAILURE_CODES["J15"]
        in TRIAL_RESULT_V2["properties"]["detail"]["items"]["properties"]["code"]["enum"]
    )


def _prompt():
    return qa_pack.PromptRecord(
        item_id="i1",
        canary="c",
        messages=[{"role": "user", "content": "synthetic?"}],
        per_sample=False,
    )


def test_the_batch_rules_take_the_new_agents():
    assert br.AGENTS[-3:] == ("direct", "automationbench-api", "mini-swe-agent")
    assert set(br.AGENTS) >= set(ss.RUN_AGENTS) | set(ss.RUN_AGENTS_V5)


# --- run spec v5 ------------------------------------------------------------------------------


IDENTITY = {
    "kind": "build",
    "repository": "sandbox/tasks/x/y",
    "manifest_digest": "sha256:" + H,
    "build_record_sha256": H,
}
PLAN = {"schema": "chutes.sandbox-egress-plan.v1"}


def harbor_spec(**over) -> dict:
    spec = {
        "schema": "chutes.sandbox-run-spec.v6",
        "run_id": "run-1",
        "created_at": "2026-12-03T00:00:00.000000Z",
        "client_nonce": None,
        "set": {
            "set_id": "swe-bench-verified",
            "harness": "harbor",
            "grading_mode": "shared",
            "catalog_sha256": H,
            "candidate_catalog_sha256": None,
            "catalog_statement_sha256": H,
            "qa": None,
        },
        "agent": "terminus-2",
        "tasks": [
            {
                "task_id": "t1",
                "order": 0,
                "attempts_allowed": 1,
                "timeouts": {"build": 600, "setup": 360, "agent": 900, "verifier": 900},
                "budget": {"attempt_seconds": 4470, "failed_attempt_seconds": 2070},
                "tree_sha256": None,
                "images": {"agent": IDENTITY, "grader": None},
            }
        ],
        "egress": {"allow": [], "plans": {"agent": PLAN, "grader": None}},
        "model": {
            "provider": "chutes",
            "model": "moonshotai/Kimi-K3-TEE",
            "max_turns": None,
            "max_output_tokens": 8192,
            "max_input_tokens": None,
        },
        "budget": None,
        "parallel_trials": 12,
        "limits": {
            "max_sandbox_members": 12,
            "lifetime_seconds": 86400,
            "worst_case_seconds": 9000,
            "run_deadline_seconds": 6000,
        },
        "phase_budgets": {
            "pre_trial": 60,
            "capacity_wait": 600,
            "create_request": 30,
            "grader_start": 1200,
            "setup": 360,
            "finalize_allowance": 600,
            "session_start": 1650,
            "model_call_deadline": 540,
            "teardown": 300,
            "result_post": 150,
            "run_overhead_seconds": 2580,
        },
        "runner_image": {
            "repository": "sandbox/runner/harbor",
            "manifest_digest": "sha256:" + H,
            "build_record_sha256": H,
        },
        "tee_requested": "any",
        "tee_type": "tdx",
        "boundary": {"mode": "isolated"},
        "qa": None,
    }
    spec.update(over)
    return spec


def qa_spec(method: str = "hle_judge", agent: str = "direct") -> dict:
    spec = harbor_spec(agent=agent, parallel_trials=1)
    spec["set"].update(
        harness="qa",
        grading_mode="qa_runner",
        set_id="hle-text",
        qa={
            "config_id": "hle-text",
            "method": method,
            "pack_sha256": H,
            "index_sha256": H,
            "keys_sha256": H,
            "scan_sha256": H,
            "replies_visible": "none",
            "call_deadline_seconds": 1800,
        },
    )
    spec["tasks"] = [{"task_id": f"item-{i}", "order": i, "attempts_allowed": 1} for i in range(25)]
    spec["egress"] = {"allow": [], "plans": {"agent": None, "grader": None}}
    spec["limits"]["max_sandbox_members"] = 0
    if agent == "oracle":
        spec["model"] = None
    judged = method in ss.QA_JUDGED_METHODS and agent == "direct"
    spec["qa"] = {
        "samples": 4,
        "sampling": {"temperature_micros": 500000},
        "judge": (
            {
                "provider": "chutes",
                "model": "moonshotai/Kimi-K3-TEE",
                "settings": {"temperature_micros": 0, "seed": 0, "max_tokens": 8192},
                "template_sha256": H,
            }
            if judged
            else None
        ),
        "parallel_calls": 16,
        "calls_per_minute": 4,
    }
    return spec


def _set(spec, path, value):
    spec = copy.deepcopy(spec)
    *head, last = path
    target = spec
    for name in head:
        target = target[name]
    target[last] = value
    return spec


def test_run_spec_v5_is_a_draft_2020_12_schema_and_takes_its_runs():
    jsonschema.Draft202012Validator.check_schema(RUN_SPEC_V6)
    assert RUN_SPEC_V6["$id"] == ss.RUN_SPEC_SCHEMA_V6
    assert ss.run_spec_shape({"schema": ss.RUN_SPEC_SCHEMA_V6}) == ss.RUN_SPEC_SCHEMA_V5
    sv = _set(harbor_spec(), ("set", "grading_mode"), "separate_verifier")
    sv["tasks"][0]["images"]["grader"] = IDENTITY
    ab = harbor_spec(agent="automationbench-api")
    ab["set"]["agents"] = ["automationbench-api"]
    twenty = harbor_spec(parallel_trials=20)
    for spec in (
        harbor_spec(),
        sv,
        ab,
        twenty,
        qa_spec(),
        qa_spec("mcq_letter"),
        qa_spec(agent="oracle"),
    ):
        assert valid(spec, RUN_SPEC_V6), list(
            jsonschema.Draft202012Validator(RUN_SPEC_V6).iter_errors(spec)
        )[:1]
        assert ss.run_spec_v5_refusal(spec) is None


@pytest.mark.parametrize(
    "base,path,value",
    [
        ("harbor", ("parallel_trials",), 21),
        ("harbor", ("limits", "max_sandbox_members"), 0),
        ("harbor", ("agent",), "direct"),
        ("harbor", ("agent",), "claude-code"),
        ("harbor", ("set", "grading_mode"), "qa_runner"),
        ("harbor", ("qa",), {"samples": 1}),
        ("harbor", ("set", "agents"), []),
        ("harbor", ("tasks",), [{"task_id": "t", "order": 0, "attempts_allowed": 1}]),
        ("qa", ("limits", "max_sandbox_members"), 1),
        ("qa", ("parallel_trials",), 2),
        ("qa", ("agent",), "terminus-2"),
        ("qa", ("qa", "judge"), None),
        ("qa", ("qa", "samples"), 11),
        ("qa", ("qa", "parallel_calls"), 33),
        ("qa", ("set", "qa"), None),
        ("qa", ("egress", "allow"), [{"host": "pypi.org"}]),
        (
            "qa_code",
            ("qa", "judge"),
            {"provider": "chutes", "model": "m", "settings": {}, "template_sha256": H},
        ),
        ("qa", ("qa", "sampling"), {"stop": ["x"]}),
        ("qa", ("qa", "sampling"), {"temperature_micros": "0.5"}),
        ("qa", ("qa", "sampling"), {"temperature": 0.7}),
        ("qa", ("qa", "sampling"), {"temperature_micros": 2_000_001}),
        ("qa", ("qa", "sampling"), {"reasoning_effort": "extreme"}),
        ("sv", ("tasks", 0, "images", "grader"), None),
        ("patch", ("tasks", 0, "images", "grader"), None),
    ],
)
def test_run_spec_v5_refuses_what_run_spec_v5_refusal_refuses(base, path, value):
    spec = {
        "harbor": harbor_spec(),
        "qa": qa_spec(),
        "qa_code": qa_spec("mcq_letter"),
        "sv": _graded(harbor_spec(), "separate_verifier"),
        "patch": _graded(harbor_spec(), "patch_transfer"),
    }[base]
    assert valid(spec, RUN_SPEC_V6)
    bad = _set(spec, path, value)
    assert not valid(bad, RUN_SPEC_V6)
    if (
        path[0] in ("qa", "tasks")
        and base in ("qa", "sv", "patch")
        and path[-1]
        in (
            "sampling",
            "grader",
        )
    ):
        assert ss.run_spec_v5_refusal(bad) is not None  # the module refuses these too


def _graded(spec: dict, mode: str) -> dict:
    spec = _set(spec, ("set", "grading_mode"), mode)
    spec["tasks"][0]["images"]["grader"] = IDENTITY
    return spec


def test_run_spec_v5_keeps_v3s_shared_vm_rules():
    shared = {
        "mode": "shared_vm",
        "scope": "trial",
        "slot_class": "small",
        "agent_grader_opt_in": True,
    }
    patch = _graded(harbor_spec(boundary=shared), "patch_transfer")
    assert valid(patch, RUN_SPEC_V6)
    for mode in ("shared", "separate_verifier"):
        spec = _graded(harbor_spec(boundary=shared), mode)
        assert not valid(spec, RUN_SPEC_V6)
        assert ss.run_boundary_refusal(shared, agent="terminus-2", grading_mode=mode) == (
            "nothing_to_share"
        )


def test_run_spec_v7_keeps_v4s_shape():
    v7 = schema("run-spec.v7.json")
    assert v7["$id"] == ss.RUN_SPEC_SCHEMA_V7
    assert ss.run_spec_shape({"schema": ss.RUN_SPEC_SCHEMA_V7}) == ss.RUN_SPEC_SCHEMA_V4
    assert v7["properties"]["agent"]["enum"] == ["claude-code", "codex"]
    assert v7["properties"]["parallel_trials"]["maximum"] == 8


# --- trial result v2 --------------------------------------------------------------------------


def result(mode: str, **over) -> dict:
    doc = {
        "schema": "chutes.sandbox-trial-result.v2",
        "run_id": "run-1",
        "trial_id": "trial-1",
        "task_id": "t1",
        "set_id": "terminal-bench-3",
        "attempt": 1,
        "harness": {"name": "harbor", "version": "0.25.0"},
        "grading": {"mode": mode, "label": "graded"},
        "sandboxes": [
            {"sandbox_id": "a1", "role": "agent"},
            {"sandbox_id": "g1", "role": "grader"},
        ],
        "class": "completed",
        "reward_micros": 1_000_000,
        "rewards_micros": {"reward": 1_000_000},
        "verdict": {
            "kind": "harbor_reward_file",
            "binding": {
                "sandbox_id": "g1",
                "seq": 12,
                "op": "file_get",
                "path": "/logs/verifier/reward.txt",
                "stream": None,
                "sha256": H,
                "bytes": 2,
            },
            "parser": "harbor.verifier:reward_file@0.25.0",
        },
        "patch": None,
        "detail": [],
        "model_calls": None,
        "started_at": "2026-12-03T00:00:00Z",
        "ended_at": "2026-12-03T00:10:00Z",
        "artifacts": [
            {
                "path": "/logs/artifacts",
                "agent_download_seq": 20,
                "grader_upload_seq": 7,
                "sha256": H,
                "bytes": 100,
            }
        ],
    }
    doc.update(over)
    return doc


def qa_result(**over) -> dict:
    doc = result(
        "qa_runner",
        harness={"name": "qa", "version": "1"},
        sandboxes=[],
        verdict={
            "kind": "qa_grade",
            "binding": {"sandbox_id": "r1", "seqs": [30, 41]},
            "parser": "chutes_sandboxes.qa.graders:grade_hle@1",
        },
        artifacts=None,
    )
    doc.update(over)
    return doc


def test_trial_result_v2_takes_the_new_modes():
    jsonschema.Draft202012Validator.check_schema(TRIAL_RESULT_V2)
    assert TRIAL_RESULT_V2["$id"] == "chutes.sandbox-trial-result.v2"
    assert valid(result("separate_verifier"), TRIAL_RESULT_V2)
    assert valid(
        result(
            "separate_verifier",
            artifacts=[],
            **{"class": "failed"},
            reward_micros=None,
            verdict=None,
        ),
        TRIAL_RESULT_V2,
    )
    assert valid(result("shared", artifacts=None), TRIAL_RESULT_V2)
    assert valid(qa_result(), TRIAL_RESULT_V2)
    failed = qa_result(
        **{"class": "failed"},
        reward_micros=None,
        verdict=None,
        detail=[
            {
                "source": "runner",
                "code": "answer_key_in_prompt",
                "sandbox_id": None,
                "seq": None,
                "message": "nothing sent",
            }
        ],
    )
    assert valid(failed, TRIAL_RESULT_V2)


@pytest.mark.parametrize(
    "doc",
    [
        result("separate_verifier", artifacts=None),
        result("shared"),  # artifacts only for the separate verifier
        result("shared", artifacts=None, verdict=qa_result()["verdict"]),
        qa_result(verdict=result("shared")["verdict"]),
        qa_result(harness={"name": "harbor", "version": "1"}),
        result("separate_verifier", artifacts=[{"path": "/x", "sha256": H}]),
        qa_result(
            verdict={
                "kind": "qa_grade",
                "binding": {"sandbox_id": "r1", "seqs": []},
                "parser": "a:b@1",
            }
        ),
        qa_result(schema="chutes.sandbox-trial-result.v1"),
    ],
)
def test_trial_result_v2_refuses_mismatched_forms(doc):
    assert not valid(doc, TRIAL_RESULT_V2)


def test_trial_result_v1_stays_v1():
    v1 = schema("trial-result.v1.json")
    assert v1["properties"]["grading"]["properties"]["mode"]["enum"] == ["shared", "patch_transfer"]
    assert "artifacts" not in v1["properties"]


BILLING = {"provider": "chutes", "account": "5f0c6a8e-2d1b-4c3a-9e7f-0a1b2c3d4e5f"}


def test_run_spec_v5_takes_an_optional_closed_billing():
    assert valid(harbor_spec(), RUN_SPEC_V6)
    assert valid(harbor_spec(billing=dict(BILLING)), RUN_SPEC_V6)
    openrouter = harbor_spec(billing=dict(BILLING))
    openrouter["model"]["provider"] = "openrouter"
    oracle = harbor_spec(agent="oracle", model=None, billing=dict(BILLING))
    for bad in (
        harbor_spec(billing={**BILLING, "token": "x"}),
        harbor_spec(billing={**BILLING, "provider": "openrouter"}),
        harbor_spec(billing={**BILLING, "account": "a b"}),
        harbor_spec(billing={**BILLING, "account": ""}),
        harbor_spec(billing={**BILLING, "account": "x" * 129}),
        harbor_spec(billing={"provider": "chutes"}),
        openrouter,
        oracle,
    ):
        assert not valid(bad, RUN_SPEC_V6)
        assert ss.run_spec_v5_refusal(bad) == "billing_mismatch"


def test_run_spec_v5_bills_a_chutes_judge_only_on_a_qa_run_with_a_model():
    # Shared module revision 6: a QA run whose judge is on Chutes bills chutes, its model on
    # either provider; an oracle QA run calls no provider, so billing there is refused even with
    # a Chutes judge.
    dual = qa_spec()
    dual["model"]["provider"] = "openrouter"
    dual["billing"] = dict(BILLING)
    assert valid(dual, RUN_SPEC_V6)
    assert ss.run_spec_v5_refusal(dual) is None
    oracle = qa_spec(agent="oracle")
    oracle["qa"]["judge"] = copy.deepcopy(qa_spec()["qa"]["judge"])
    assert valid(oracle, RUN_SPEC_V6)
    oracle["billing"] = dict(BILLING)
    assert not valid(oracle, RUN_SPEC_V6)
    assert ss.run_spec_v5_refusal(oracle) == "billing_mismatch"


# --- the run manifest of a QA run --------------------------------------------------------------


RUN_MANIFEST_V1 = schema("run-manifest.v1.json")


def qa_manifest(items: int) -> dict:
    sid = "5f0c6a8e-2d1b-4c3a-9e7f-0a1b2c3d4e5f"
    return {
        "schema": "chutes.sandbox-run-manifest.v1",
        "run_id": "run-1",
        "run_spec_sha256": H,
        "client_nonce": None,
        "runner": {
            "sandbox_id": sid,
            "session_sha256": H,
            "image_digest": "sha256:" + H,
            "build_record_sha256": H,
        },
        "limits": {"max_input_tokens": None, "max_output_tokens": 8192, "max_sandbox_members": 0},
        "tasks": [{"task_id": f"item-{i}", "attempts": []} for i in range(items)],
        "model_calls": {
            "logical": 0,
            "wire_attempts": 0,
            "completed": 0,
            "failed": 0,
            "unknown": 0,
            "withheld": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "metadata_calls": 0,
        },
        "bodies": {"count": 0, "bytes": 0},
        "chain_head": {"seq": 3, "chain_sha256": H},
        "stopped": None,
        "stopped_detail": None,
        "deadline": None,
        "status": "completed",
        "finished_at": "2026-12-03T00:00:00.000000Z",
    }


def test_a_qa_runs_manifest_takes_many_items_and_no_members():
    for items in (21, 2500):
        assert valid(qa_manifest(items), RUN_MANIFEST_V1), list(
            jsonschema.Draft202012Validator(RUN_MANIFEST_V1).iter_errors(qa_manifest(items))
        )[:1]
    assert not valid(qa_manifest(2501), RUN_MANIFEST_V1)
    # Harbor runs stay within run spec v6's own bounds: 20 tasks, at least 1 member.
    many = harbor_spec()
    many["tasks"] = [{**many["tasks"][0], "task_id": f"t{i}", "order": i} for i in range(21)]
    assert not valid(many, RUN_SPEC_V6)
    assert not valid(_set(harbor_spec(), ("limits", "max_sandbox_members"), 0), RUN_SPEC_V6)
