"""The shared batch rules (``chutes_sandboxes.batch_rules``) and their vectors.

* ``tests/fixtures/shared/batch_rules_v1.json`` is what ``tools/batch_vectors.py`` renders from its
  cases with this module (``--check``): resolve (the site picker's own vectors included, which
  the generator asserts literally, so the client, chutes-api's byte copy and the site picker select
  the same tasks), the descriptor and each run's ``client_nonce``, the allowlist digest, the re-run
  rule (the earlier re-run selector's message forms and R1-2; ``one_rerun_v2`` over every v1 case
  and the forms it adds), outcomes, the score and the appearance checks. The file records the
  module's sha256, which chutes-api's copy test compares. The v1 cases are pinned by digest.
* A sample is stable: the same seed and pool give the same tasks, a smaller sample lies inside a
  larger one, and the tasks come in the pool's order; a pasted list keeps its order.
* A child nonce is 64 lowercase hex characters (a run's ``client_nonce`` form) and binds the index
  and the descriptor.
* ``tests/fixtures/shared/batch_rules_v3.json`` is the generator's v3 output
  and records this module's sha256 (the v1 file keeps its bytes and names the module that first
  rendered it). The not-scored classifier names each form of the class table and scores the rest;
  ``provider_rerun_v3`` re-runs platform faults, runner losses and provider causes (``provider``,
  3 a task) and a graded trial the provider slowed (``provider_latency``, 1 a task), never billing
  or an attestation failure; its outcomes and score leave not-scored tasks out of the score; and
  the old rules decide, score and check appearances as before.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from chutes_sandboxes import batch_rules as br

ROOT = Path(__file__).resolve().parents[2]
VECTORS_PATH = ROOT / "tests/fixtures/shared/batch_rules_v1.json"
VECTORS = json.loads(VECTORS_PATH.read_text())
V3_PATH = ROOT / "tests/fixtures/shared/batch_rules_v3.json"
V3 = json.loads(V3_PATH.read_text())


def _generator():
    spec = importlib.util.spec_from_file_location("batch_vectors", ROOT / "tools/batch_vectors.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_vectors_are_the_generators_output_for_this_module():
    generator = _generator()
    assert generator.render() == VECTORS_PATH.read_bytes()
    assert generator.render_v3() == V3_PATH.read_bytes()
    module = ROOT / "src/chutes_sandboxes/batch_rules.py"
    assert V3["module_sha256"] == hashlib.sha256(module.read_bytes()).hexdigest()
    # The v1 file keeps its bytes: it names the module that first rendered its cases.
    assert VECTORS["module_sha256"] == generator.V1_MODULE_SHA256


@pytest.mark.parametrize("case", VECTORS["resolve"], ids=lambda case: case["name"])
def test_resolve_vectors(case):
    raw = VECTORS["task_list"].encode()
    try:
        got = {"tasks": br.resolve(case["selection"], raw)}
    except br.SelectionError as exc:
        got = {"error": exc.reason}
    assert got == case["expect"]


@pytest.mark.parametrize("case", VECTORS["site_picker"]["resolve"], ids=lambda case: case["name"])
def test_the_site_pickers_vectors(case):
    raw = VECTORS["site_picker"]["task_list"].encode()
    try:
        got = {"tasks": br.resolve(case["selection"], raw)}
    except br.SelectionError as exc:
        got = {"error": exc.reason}
    assert got == case["expect"]


@pytest.mark.parametrize("case", VECTORS["reruns"], ids=lambda case: case["name"])
def test_rerun_vectors(case):
    rerun, kind, _reason = br.rerun_decision(case["trial"], case["records"], case["rule"])
    assert (rerun, kind) == (case["expect"]["rerun"], case["expect"]["kind"])


def test_a_sample_is_stable_nested_and_in_pool_order():
    pool = [f"t{i:03d}" for i in range(200)]
    seed = "0f" * 16
    five = br.sample(pool, 5, seed)
    fifty = br.sample(pool, 50, seed)
    assert five == br.sample(pool, 5, seed)
    assert set(five) <= set(fifty)
    assert fifty == sorted(fifty, key=pool.index)
    assert br.sample(pool, 5, "f0" * 16) != five
    assert br.sample(pool, 200, seed) == pool


def test_child_nonces_have_the_run_nonce_form():
    digest = hashlib.sha256(b"descriptor").hexdigest()
    nonces = {br.child_nonce(digest, index) for index in range(100)}
    assert len(nonces) == 100
    assert all(br.CLIENT_NONCE.fullmatch(nonce) and len(nonce) == 64 for nonce in nonces)
    with pytest.raises(ValueError):
        br.child_nonce("x", 0)
    with pytest.raises(ValueError):
        br.child_nonce(digest, -1)


def test_the_select_rerun_parity_cases():
    """The earlier re-run selector's cases (its self-test, the message forms): RERUN exactly
    where it said RERUN; a platform fault, which that selector left to the runner's attempt 2, is
    the batch rule's re-run."""
    by_name = {case["name"]: case["expect"] for case in VECTORS["reruns"]}
    assert by_name["529 after N"]["rerun"] and by_name["instance failure 507"]["rerun"]
    assert not by_name["bare latch"]["rerun"] and not by_name["503 after N (not named)"]["rerun"]
    assert by_name["attestation failed latch"]["stop"] == "model_attestation_failed"
    assert by_name["platform fault"]["kind"] == "platform_fault"
    assert not by_name["platform fault, strict one-shot"]["rerun"]


# The v1 re-run vectors as client 0.5.0 shipped them (the 41 cases of ``batch_rules_v1.json``
# then: names, trials, records, rules and decisions): sha256 of their canonical JSON. A batch's
# rule is in its descriptor, which its runs' nonces bind, so ``one_rerun_v1`` and ``none`` keep
# these decisions for good.
V1_RERUNS_SHA256 = "76f112cec5f434a1de48b8a3b4a659226d4fd99437edd9bf1047b3cc6c26cfb8"


def _canonical_sha256(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def test_one_rerun_v1_and_none_decide_as_first_shipped():
    """``one_rerun_v2`` adds a rule and changes none: the v1 cases, still in the vectors, decide
    exactly as in client 0.5.0 (the generator recomputes them from this module), and each v1 case
    still gives v1's decision here."""
    v1_cases = [
        case
        for case in VECTORS["reruns"]
        if case["rule"] != br.RERUN_TWO and not case["name"].endswith(" (v1)")
    ]
    assert len(v1_cases) == 41 and _canonical_sha256(v1_cases) == V1_RERUNS_SHA256
    for case in v1_cases:
        rerun, kind, _reason = br.rerun_decision(case["trial"], case["records"], case["rule"])
        assert (rerun, kind) == (case["expect"]["rerun"], case["expect"]["kind"]), case["name"]


def test_one_rerun_v2_re_runs_whatever_v1_does_and_only_its_added_forms_besides():
    """``one_rerun_v2`` is v1 plus four kinds of named latch: every case v1 re-runs, v2
    re-runs with the same kind; every case v1 keeps final, v2 keeps final unless its one runner
    message is in ``RERUN_RESENT_V2`` (kind ``retry_status``), ``RERUN_INSTANCE_V2`` or
    ``RERUN_FAULT_V2`` (kind ``instance_failure``) or ``RERUN_ATTESTATION_V2`` (kind
    ``attestation_exhausted``)."""
    by_name = {case["name"]: case for case in VECTORS["reruns"]}
    pairs = 0
    for name, case in by_name.items():
        if case["rule"] != br.RERUN_ONE:
            continue
        twin = by_name.get(f"{name} (v2)") or by_name.get(name.removesuffix(" (v1)") + " (v2)")
        assert twin is not None and twin["rule"] == br.RERUN_TWO, name
        assert twin["trial"] == case["trial"] and twin["records"] == case["records"]
        pairs += 1
        if case["expect"]["rerun"]:
            assert twin["expect"]["rerun"] and twin["expect"]["kind"] == case["expect"]["kind"]
            continue
        messages = br._latch_messages(case["trial"])
        added = (
            "retry_status"
            if any(br.RERUN_RESENT_V2.fullmatch(m) for m in messages)
            else "instance_failure"
            if any(
                br.RERUN_INSTANCE_V2.fullmatch(m) or br.RERUN_FAULT_V2.fullmatch(m)
                for m in messages
            )
            else "attestation_exhausted"
            if any(br.RERUN_ATTESTATION_V2.fullmatch(m) for m in messages)
            else None
        )
        if name.startswith("R1-2: a request not sent"):
            added = "r1_2"  # v2 counts a request not sent and resent for R1-2
        trial = case["trial"]
        if (
            trial["state"] != "finished"
            or br.stop_reason(trial)
            or (trial.get("result") or {}).get("class") != "failed"
        ):
            added = None
        assert (twin["expect"]["rerun"], twin["expect"]["kind"]) == (added is not None, added), name
    assert pairs == 38 + 36 + 14


@pytest.mark.parametrize(
    "message, kind",
    [
        ("upstream 429 after 6", "retry_status"),
        ("upstream 502 after 3", "retry_status"),
        ("upstream 503 after 12", "retry_status"),
        ("upstream 504 after 1", "retry_status"),
        ("upstream 503 after 2; the deadline passed before the send", "retry_status"),
        (
            "model_attestation_unavailable; upstream 504 after 7; the call's deadline passed "
            "before an instance",
            "retry_status",
        ),
        ("instance failure: the connection ended before a reply", "instance_failure"),
        # A request that could not be sent, on either path, and a plaintext
        # 5xx other than 502, 503, 504 and 529, each resent and then named
        ("upstream 501 after 2", "instance_failure"),
        ("upstream 500 after 7", "instance_failure"),
        ("the request could not be sent after 7", "instance_failure"),
        (
            "the request could not be sent after 2; the deadline passed before the send",
            "instance_failure",
        ),
        (
            "model_attestation_unavailable; the request could not be sent after 1; the call's "
            "deadline passed before an instance",
            "instance_failure",
        ),
        (
            "model_attestation_unavailable; the request could not be sent after 3; the instance "
            "listing could not be refreshed: upstream 529",
            "instance_failure",
        ),
        # finals: the trial ended (an agent timeout), the listing's own bound, another reason,
        # a cause the runner does not name, a bare latch
        ("the request could not be sent; the trial ended during the retry wait", None),
        ("upstream 500; the trial ended during the retry wait", None),
        (
            "model_attestation_unavailable; the request could not be sent after 1; the instance "
            "listing could not be refreshed: upstream 404",
            None,
        ),
        # not an instance failure, so never in that form; and the new forms after 0 and with
        # trailing text, independent of the vector file
        (
            "instance failure: the request could not be sent after 1; no other attested instance",
            None,
        ),
        ("the request could not be sent after 0", None),
        ("upstream 500 after 0", None),
        ("upstream 520 after 0", None),
        ("the request could not be sent after 2; x", None),
        ("the request could not be sent after 2; the deadline passed before the send; x", None),
        ("upstream 500 after 3; x", None),
        ("upstream 500 after 3 attempts", None),
        ("xthe request could not be sent after 2", None),
        ("upstream 600 after 2", None),
        ("upstream 503 after 2; no other attested instance", None),
        ("upstream 429; the trial ended during the retry wait", None),
        (
            "model_attestation_unavailable; the instance listing could not be refreshed: upstream 503",
            None,
        ),
        (
            "model_attestation_unavailable; upstream 503 after 2; no listed instance is attested "
            "with an unused nonce",
            None,
        ),
        ("upstream 500", None),
        ("RemoteProtocolError", None),
        (None, None),
        # The runner's on-demand attestation exhausted, bare or after the refusal the
        # call stood on (the 529's tails are v1's own forms, so not among these)
        (
            "model_attestation_unavailable; attestation_budget_exhausted: 24 evidence requests",
            "attestation_exhausted",
        ),
        (
            "model_attestation_unavailable; attestation_budget_exhausted: 1 evidence requests",
            "attestation_exhausted",
        ),
        (
            "model_attestation_unavailable; the call's deadline passed before an instance",
            "attestation_exhausted",
        ),
        (
            "model_attestation_unavailable; upstream 503 after 4; attestation_budget_exhausted: 24 "
            "evidence requests",
            "attestation_exhausted",
        ),
        (
            "model_attestation_unavailable; upstream 529 after 2; attestation_budget_exhausted: 24 "
            "evidence requests",
            "attestation_exhausted",
        ),
        (
            "model_attestation_unavailable; instance failure: upstream 507 after 3; "
            "attestation_budget_exhausted: 24 evidence requests",
            "attestation_exhausted",
        ),
        (
            "model_attestation_unavailable; upstream 404: the instance is gone after 2; the call's "
            "deadline passed before an instance",
            "attestation_exhausted",
        ),
        # its finals: the failed note (a stop), no note, after 0, trailing text, another reason or
        # another standing refusal
        ("model_attestation_failed; attestation_budget_exhausted: 24 evidence requests", None),
        ("attestation_budget_exhausted: 24 evidence requests", None),
        ("model_attestation_unavailable; attestation_budget_exhausted: 0 evidence requests", None),
        (
            "model_attestation_unavailable; attestation_budget_exhausted: 24 evidence requests; x",
            None,
        ),
        ("model_attestation_unavailable; attestation_budget_exhausted: 24 evidence calls", None),
        ("model_attestation_unavailable; attestation_budget_exhausted", None),
        ("model_attestation_unavailable", None),
        (
            "model_attestation_unavailable; upstream 400 after 1; the call's deadline passed before "
            "an instance",
            None,
        ),
        (
            "model_attestation_unavailable; upstream 529 after 0; attestation_budget_exhausted: 24 "
            "evidence requests",
            None,
        ),
        (
            "model_attestation_unavailable; an attestation record was not appended (record_refused)",
            None,
        ),
    ],
)
def test_one_rerun_v2_reads_the_runners_named_forms(message, kind):
    """The forms ``one_rerun_v2`` adds to v1 (a 429, 502, 503 or 504 still standing at the call's
    deadline, in the 529's forms; an encrypted call whose connection ended before a reply; a
    request that could not be sent and a plaintext 5xx the runner resent; the runner's on-demand
    attestation exhausted), and those it keeps final; v1 re-runs
    none of them, and strict one-shot never re-runs."""
    text = "the model gate latched" + (f": {message}" if message else "")
    trial = {
        "id": "t1",
        "state": "finished",
        "sandboxes": [],
        "result": {
            "class": "failed",
            "detail": [{"source": "runner", "code": "model_provider_error", "message": text}],
        },
    }
    rerun, got, _reason = br.rerun_decision(trial, None, br.RERUN_TWO)
    assert (rerun, got) == (kind is not None, kind)
    assert br.rerun_decision(trial, None, br.RERUN_ONE)[:2] == (False, None)
    assert br.rerun_decision(trial, None, br.RERUN_NONE)[:2] == (False, None)


def test_a_descriptor_takes_one_rerun_v2_and_binds_it_in_every_nonce():
    """The descriptor's closed form takes ``one_rerun_v2``; the rule is part of the descriptor's
    digest, so a v2 batch's runs carry other nonces than the same batch under v1."""
    (v1,) = [c for c in VECTORS["descriptors"] if c["name"] == "a model batch"]
    (v2,) = [c for c in VECTORS["descriptors"] if c["name"] == "a model batch under one_rerun_v2"]
    assert v2["expect"]["descriptor"]["rerun_rule"] == br.RERUN_TWO
    assert {**v2["inputs"], "rerun_rule": br.RERUN_ONE} == v1["inputs"]
    assert v1["expect"]["child_nonces"]["0"] != v2["expect"]["child_nonces"]["0"]
    assert br.check_descriptor(v2["expect"]["descriptor"]) == v2["expect"]["descriptor"]
    with pytest.raises(br.DescriptorError, match="one_rerun_v2"):
        br.check_descriptor({**v2["expect"]["descriptor"], "rerun_rule": "one_rerun_v3"})
    with pytest.raises(ValueError):
        br.rerun_decision({"state": "finished"}, None, "one_rerun_v3")


def test_the_catalog_schema_takes_a_tasks_closed_meta():
    """A catalog task may carry ``meta`` (catalog sequence 5's attributes for a batch
    filter), the closed ``{repo, category, difficulty, language}``; the schema the client checks
    catalogs with refuses another key or an empty value, and a filter then reads it."""
    import jsonschema

    from chutes_sandboxes.catalog import load_schema

    schema = load_schema()
    node = {"$defs": schema["$defs"], **schema["$defs"]["task"]}
    task = {"task_id": "t1", "image": None, "grader_image": None, "evidence": None}
    jsonschema.validate(task, node, cls=jsonschema.Draft202012Validator)
    meta = {"repo": "a/b", "category": "web", "difficulty": "hard", "language": "python"}
    jsonschema.validate({**task, "meta": meta}, node, cls=jsonschema.Draft202012Validator)
    for bad in ({"stars": "5"}, {"repo": ""}, None):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({**task, "meta": bad}, node, cls=jsonschema.Draft202012Validator)
    tasks = [
        {**task, "task_id": "x1", "meta": {"category": "web"}},
        {**task, "task_id": "x2", "meta": {"category": "data"}},
    ]
    raw = json.dumps({"sets": [{"set_id": "s", "tasks": tasks}]}).encode()
    pin = {"sequence": 5, "task_list_sha256": hashlib.sha256(raw).hexdigest()}
    selection = {"set_id": "s", "catalog": pin, "select": {"kind": "filter", "categories": ["web"]}}
    assert br.resolve(selection, raw) == ["x1"]


def _not_sent_cut(resent: bool) -> tuple[dict, list[dict]]:
    """A Harbor trial cut by its agent timeout with a call in flight (rule 3a's shape) whose earlier
    call's first attempt could not be sent; ``resent``: the call was sent again and completed."""
    trial_id, agent = "11111111-1111-4111-8111-111111111111", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

    def rec(seq, op, stage, data):
        return {"seq": seq, "observer": "runner", "op": op, "stage": stage, "data": data}

    def accept(seq, call, logical, wire):
        return rec(
            seq,
            "model_call",
            "accept",
            {
                "call_id": call,
                "purpose": "chat",
                "logical_call_id": logical,
                "wire_attempt": wire,
                "trial_id": trial_id,
            },
        )

    def outcome(seq, call, status, **fields):
        return rec(seq, "model_call", "outcome", {"call_id": call, "status": status, **fields})

    records = [
        accept(2, "c1", "L1", 1),
        outcome(3, "c1", "outcome_unknown", http_status=None, error_code="request_not_sent"),
    ]
    if resent:
        records += [accept(4, "c2", "L1", 2), outcome(5, "c2", "completed", http_status=200)]
    records += [
        accept(6, "c3", "L2", 1),
        rec(
            7,
            "sandbox_call",
            "accept",
            {
                "call_id": "s7",
                "trial_id": trial_id,
                "sandbox_id": agent,
                "op": "egress_advance",
                "params": {"from": "agent", "to": "grading"},
            },
        ),
        outcome(8, "c3", "outcome_unknown", http_status=None),
    ]
    trial = {
        "id": trial_id,
        "state": "finished",
        "sandboxes": [{"sandbox_id": agent, "role": "agent", "state": "closed"}],
        "result": {
            "class": "failed",
            "harness": {"name": "harbor", "version": "0.25.0"},
            "verdict": {"kind": "harbor_reward_file"},
            "detail": [
                {
                    "source": "runner",
                    "code": "model_provider_error",
                    "message": "the model gate latched",
                }
            ],
        },
    }
    return trial, records


@pytest.mark.parametrize("resent", [True, False])
def test_one_rerun_v2_counts_a_request_not_sent_and_resent_as_a_resend(resent):
    """An agent-timeout cut after a call whose request could not be sent and was
    sent again is R1-2 under ``one_rerun_v2``, as after a resent 500; ``one_rerun_v1`` and ``none``
    keep it final, as before. Not sent again, it is no resend. From shared module revision 5 the
    shared module's rule 3a counts the pair too (the API decides the claim by its verdict); the
    re-run rules keep their fixed reading, so each decides as it did when its batches ran."""
    from chutes_sandboxes import sandbox_session as ss

    trial, records = _not_sent_cut(resent)
    assert br.rerun_decision(trial, records, br.RERUN_TWO)[:2] == (
        (True, "r1_2") if resent else (False, None)
    )
    assert br.rerun_decision(trial, records, br.RERUN_ONE)[:2] == (False, None)
    assert br.rerun_decision(trial, records, br.RERUN_NONE)[:2] == (False, None)
    cut = ss.agent_timeout_cut(records, trial["id"], trial["sandboxes"][0]["sandbox_id"], "r")
    assert (cut is not None) == resent
    assert (
        br.agent_timeout_cut(
            records, trial["id"], trial["sandboxes"][0]["sandbox_id"], br.RESENT_R12, not_sent=True
        )
        is not None
    ) == resent


# ------------------------------------------------------------ not scored, provider_rerun_v3


def test_the_v1_vector_file_keeps_its_bytes():
    """The v3 cases are in a file of their own: the v1 file keeps the bytes it shipped with."""
    assert (
        hashlib.sha256(VECTORS_PATH.read_bytes()).hexdigest()
        == "72a2340c8022362ff121fde0f5fcda3b3e12a5ff00e185daa0b298c2e15d5788"
    )


@pytest.mark.parametrize("case", V3["classifier"], ids=lambda case: case["name"])
def test_not_scored_classifier_vectors(case):
    assert br.not_scored_cause(case["trial"]) == case["expect"]


@pytest.mark.parametrize("case", V3["reruns"], ids=lambda case: case["name"])
def test_provider_rerun_v3_vectors(case):
    rerun, kind, _reason = br.rerun_decision(case["trial"], case["records"], case["rule"])
    assert (rerun, kind) == (case["expect"]["rerun"], case["expect"]["kind"])
    assert br.rerun_budget(kind) == case["expect"]["budget"]
    assert br.not_scored_cause(case["trial"]) == case["expect"]["not_scored_cause"]


@pytest.mark.parametrize("case", V3["appearances"], ids=lambda case: case["name"])
def test_provider_rerun_v3_appearance_vectors(case):
    assert br.check_appearances(case["appearances"], case["rule"]) == case["expect"]


@pytest.mark.parametrize("case", V3["outcomes"], ids=lambda case: case["name"])
def test_provider_rerun_v3_outcome_vectors(case):
    got = br.task_outcome(case["appearances"], case["threshold_micros"], case["rule"])
    assert got == case["expect"]


@pytest.mark.parametrize("case", V3["scores"], ids=lambda case: case["name"])
def test_provider_rerun_v3_score_vectors(case):
    assert br.score(case["outcomes"], case["tasks"], case["rule"]) == case["expect"]


def test_the_class_table():
    """Each cause of the accepted class table, by the runner's own texts (gate.py, results.py,
    child.py), and the forms that stay scored."""
    by_name = {case["name"]: case["expect"] for case in V3["classifier"]}
    assert {cause for cause in by_name.values() if cause is not None} == set(br.NOT_SCORED_CAUSES)
    # No listed instance attested with an unused nonce, and the same at the call's deadline
    # after a wait.
    assert by_name["no listed instance attested with an unused nonce"] == "model_unavailable"
    assert (
        by_name["no attested instance at the call's deadline after a wait"] == "model_unavailable"
    )
    for name in ("credential expired", "billing refused, an earlier call of the run"):
        assert by_name[name] == "billing"
    for name in (
        "400 (unnamed)",
        "400 after 3 attempts",
        "a reply withheld for a secret",
        "a reply withheld for its size",
        "budget exceeded",
        "answer key in the prompt",
    ):
        assert by_name[name] is None
    # A bare latch and the gate's reply faults
    # (a reply cut after its headers, a malformed reply, a 200 that is not a completion) are the
    # provider's: not scored, re-run.
    for name in (
        "bare latch",
        "reply cut after headers",
        "reply cut after headers, a reset",
        "malformed reply",
        "a 200 that sent no JSON",
    ):
        assert by_name[name] == "provider_error", name
    reruns = {case["name"]: case["expect"] for case in V3["reruns"]}
    for name in (
        "a bare latch without a verdict",
        "a reply cut after headers without a verdict",
        "a malformed reply without a verdict",
    ):
        assert (reruns[name]["rerun"], reruns[name]["kind"]) == (True, "provider"), name
    assert reruns["a reply withheld without a verdict: scored"]["rerun"] is False
    for name in ("unavailable latch with a verdict", "529 latch with a verdict", "a wrong answer"):
        assert by_name[name] is None  # the verifier graded the work: scored
    assert by_name["attempt deadline"] == "platform_fault"
    assert by_name["attempt deadline with a verdict"] is None


def test_the_runners_message_builders_give_the_classified_forms():
    """The latch messages as the runner builds them (gate.py ``_standing`` and the notes,
    results.py's "the model gate latched: <note>; <cause>", child.py's billing fail-fast)."""
    from chutes_sandboxes_runner import child, gate

    def message(note, cause):
        return "the model gate latched: " + "; ".join(item for item in (note, cause) if item)

    unavailable = gate.UNAVAILABLE_NOTE
    cases = [
        (
            message(unavailable, "no listed instance is attested with an unused nonce"),
            "model_unavailable",
        ),
        (message(unavailable, gate.DEADLINE_BEFORE_INSTANCE), "model_unavailable"),
        (
            message(unavailable, gate._standing("upstream 529", 4, gate.DEADLINE_BEFORE_INSTANCE)),
            "model_unavailable",
        ),
        (
            message(None, gate._standing("upstream 529", 4, "the deadline passed before the send")),
            "provider_overloaded",
        ),
        (
            message(None, "upstream 429; the trial ended during the retry wait"),
            "provider_overloaded",
        ),
        (message(None, "upstream 503 after 3"), "provider_error"),
        (message(None, f"{gate.INSTANCE_FAILURE}: {gate.NO_REPLY}"), "provider_error"),
        (message(None, f"{gate.INSTANCE_FAILURE}: {gate.CONNECTION_ENDED}"), "provider_error"),
        (
            message(
                None, gate._standing("instance failure: upstream 500", 3, gate.NO_OTHER_INSTANCE)
            ),
            "provider_error",
        ),
        (message(None, f"{gate.NOT_SENT} after 4"), "provider_error"),
        (message(gate.CREDENTIAL_EXPIRED, "upstream 401 after 1"), "billing"),
        (message(gate.BILLING_REFUSED, child.BILLING_EARLIER), "billing"),
        (message("model_attestation_failed", "upstream 400"), "attestation_failed"),
        (message(None, None), None),
    ]
    for text, cause in cases:
        assert br.latch_cause(text) == cause, text


def test_old_rules_keep_their_outcomes_scores_and_checks():
    """A new rule changes no old one: under one_rerun_v1, one_rerun_v2 and none a not-scored
    trial's task is ``failed`` with no ``not_scored_cause`` key and the score has no new keys."""
    unavailable = (
        "the model gate latched: model_attestation_unavailable; no listed instance is attested "
        "with an unused nonce"
    )
    trial = {
        "id": "a",
        "attempt": 1,
        "state": "finished",
        "sandboxes": [],
        "result": {
            "class": "failed",
            "detail": [
                {"source": "runner", "code": "model_provider_error", "message": unavailable}
            ],
        },
    }
    appearance = [{"index": 0, "kind": "first", "trial": trial}]
    for rule in (br.RERUN_ONE, br.RERUN_TWO, br.RERUN_NONE):
        outcome = br.task_outcome(appearance, 1_000_000, rule)
        assert outcome == br.task_outcome(appearance, 1_000_000)
        assert outcome["cause"] == "failed" and "not_scored_cause" not in outcome
        assert set(br.score({"a": outcome}, ["a"], rule)) == {
            "n_tasks",
            "n_resolved",
            "n_finished",
            "score_ppm",
            "finished_score_ppm",
            "by_cause",
        }
    v3 = br.task_outcome(appearance, 1_000_000, br.RERUN_THREE)
    assert (v3["cause"], v3["not_scored_cause"]) == ("not_scored", "model_unavailable")
    # one_rerun_v2 re-runs it once (attestation_exhausted needs its reasons; the bare note stays
    # final there), v3 as a provider failure.
    assert br.rerun_decision(trial, None, br.RERUN_THREE)[:2] == (True, "provider")


def test_the_hosted_runs_pattern_scores_over_the_graded_tasks():
    (case,) = [c for c in V3["scores"] if c["name"] == "the hosted runs' pattern"]
    got = case["expect"]
    assert got["n_tasks"] == 20 and got["n_not_scored"] == 14 and got["incomplete"] is True
    assert got["not_scored_causes"] == {"model_unavailable": 14}
    assert got["n_resolved"] == 4 and got["score_ppm"] == 4 * 1_000_000 // 6
    assert got["n_finished"] == 6 and got["finished_score_ppm"] == got["score_ppm"]


def test_provider_reruns_have_their_backoff_and_budgets():
    assert [br.provider_backoff(used) for used in range(4)] == [60, 300, 900, 900]
    assert (br.PROVIDER_RERUNS, br.LATENCY_RERUNS) == (3, 1)
    assert br.max_reruns(br.RERUN_THREE) == 4
    assert br.max_reruns(br.RERUN_ONE) == br.max_reruns(br.RERUN_TWO) == 1
    assert br.max_reruns(br.RERUN_NONE) == 0
    by_name = {case["name"]: case["expect"] for case in V3["appearances"]}
    assert by_name["three provider re-runs"] is None
    assert "beyond its 3 provider re-runs" in by_name["a fourth provider re-run"]
    assert "beyond its 1 provider_latency re-runs" in by_name["a second latency re-run"]
    assert by_name["three provider re-runs and a latency re-run"] is None
    assert "does not re-run" in by_name["a re-run with a kind of another rule"]


def test_a_descriptor_takes_provider_rerun_v3():
    (case,) = V3["descriptors"]
    document = br.descriptor(**case["inputs"])
    assert document == case["expect"]["descriptor"]
    assert document["rerun_rule"] == br.RERUN_THREE
    digest = br.descriptor_sha256(document)
    assert {str(i): br.child_nonce(digest, i) for i in (0, 1, 2, 36)} == case["expect"][
        "child_nonces"
    ]


def test_every_v1_case_under_v3():
    """Each v1 file trial under ``provider_rerun_v3``: a stop stays a stop, a trial v3 re-runs is
    a platform fault, a runner loss or not scored for a provider cause (or, with records, a graded
    trial the provider slowed), and nothing not scored for billing is re-run."""
    by_name = {case["name"]: case for case in VECTORS["reruns"]}
    assert set(V3["v1_reruns_under_v3"]) == set(by_name)
    for name, want in V3["v1_reruns_under_v3"].items():
        case = by_name[name]
        rerun, kind, _reason = br.rerun_decision(case["trial"], case["records"], br.RERUN_THREE)
        assert {
            "rerun": rerun,
            "kind": kind,
            "not_scored_cause": br.not_scored_cause(case["trial"]),
        } == want
        if rerun:
            assert kind in br.V3_KINDS
        if want["not_scored_cause"] in br.PROVIDER_CAUSES and case["trial"]["state"] == "finished":
            assert rerun or br.stop_reason(case["trial"]) is not None, name
        if want["not_scored_cause"] == "billing":
            assert not rerun, name


# ---------------------------------------------- the runner's named latch forms and waits

SEAL = (
    "the model gate latched: model_attestation_unavailable; upstream 404: the instance is gone "
    "after 1; the trial ended while the call waited 312 s for an instance"
)


@pytest.mark.parametrize(
    "message, cause",
    [
        # 1. sealed while the call waited for an instance (no verdict)
        (SEAL, "model_unavailable"),
        (
            "the model gate latched: model_attestation_unavailable; the trial ended while the call "
            "waited 40 s for an instance",
            "model_unavailable",
        ),
        # 2. a refused nonce or a gone instance standing at the deadline, named without a note
        ("the model gate latched: upstream 404: the instance is gone after 2", "model_unavailable"),
        (
            "the model gate latched: upstream 410: the instance is gone after 2; the deadline "
            "passed before the send",
            "model_unavailable",
        ),
        (
            "the model gate latched: upstream 403: the invocation nonce was refused after 3; the "
            "deadline passed before the send",
            "model_unavailable",
        ),
        # 3. the plaintext path's no reply by the deadline
        ("the model gate latched: no reply by the call's deadline", "provider_error"),
        # 4. a reply not complete (cut, not HTTP, the client's timeout)
        ("the model gate latched: no complete reply (RemoteProtocolError)", "provider_error"),
        ("the model gate latched: no complete reply (ReadError)", "provider_error"),
        ("the model gate latched: no complete reply (ReadTimeout)", "provider_error"),
        ("the model gate latched: no complete reply", None),
        ("the model gate latched: no reply by the call's deadline; x", None),
        # the attestation note's platform causes
        (
            "the model gate latched: model_attestation_unavailable; an attestation record was not "
            "appended (record_refused)",
            "platform_fault",
        ),
        (
            "the model gate latched: model_attestation_unavailable; the request was not encrypted "
            "(bad_key)",
            "platform_fault",
        ),
        (
            "the model gate latched: model_attestation_unavailable; attestation_budget_exhausted: "
            "24 evidence requests",
            "model_unavailable",
        ),
    ],
)
def test_the_runner_heads_named_forms(message, cause):
    """The runner's newer latch texts and the attestation note's platform causes; the old rules
    re-run none of the new texts."""
    assert br.latch_cause(message) == cause
    trial = {
        "id": "t1",
        "state": "finished",
        "sandboxes": [],
        "result": {
            "class": "failed",
            "verdict": None,
            "detail": [{"source": "runner", "code": "model_provider_error", "message": message}],
        },
    }
    assert br.not_scored_cause(trial) == cause
    if "attestation_budget_exhausted" not in message:  # v2's own form
        for rule in (br.RERUN_ONE, br.RERUN_TWO):
            assert br.rerun_decision(trial, None, rule)[:2] == (False, None), (rule, message)


@pytest.mark.parametrize(
    "message, cause",
    [
        (
            "model_attestation_unavailable; no listed instance is attested with an unused nonce",
            "model_unavailable",
        ),
        ("upstream 529 after 9", "provider_overloaded"),
        ("instance failure: no reply by the call's deadline", "provider_error"),
        ("the request could not be sent after 3", "provider_error"),
        ("no reply by the call's deadline", "provider_error"),
        ("the model gate latched: billing_refused; upstream 402 after 1", "billing"),
        ("upstream answered 400", None),
    ],
)
def test_a_qa_trials_message_is_read_with_the_prefix_optional(message, cause):
    """A QA trial's runner detail is "<note>; <cause>" (``qa_trials.TrialPort.call``); it is
    classified as an agent trial's "the model gate latched: <note>; <cause>" is. The same text on a
    Harbor trial stays scored (its runner always writes the prefix)."""

    def trial(harness):
        return {
            "id": "t1",
            "state": "finished",
            "sandboxes": [],
            "result": {
                "class": "failed",
                "verdict": None,
                "harness": {"name": harness, "version": "1"},
                "detail": [
                    {"source": "runner", "code": "model_provider_error", "message": message}
                ],
            },
        }

    assert br.not_scored_cause(trial("qa")) == cause
    expected = cause if message.startswith("the model gate latched: ") else None
    assert br.not_scored_cause(trial("harbor")) == expected
    rerun, kind, _why = br.rerun_decision(trial("qa"), [], br.RERUN_THREE)
    assert (rerun, kind) == ((True, "provider") if cause in br.PROVIDER_CAUSES else (False, None))


def test_provider_latency_counts_open_and_sealed_waits_on_the_monotonic_clock():
    """A 404 at 1300 s and the call still waiting at the cut at 1800 s (no call in flight) re-runs
    as provider latency; a sealed wait of 312 s too; an open 404 and its sealed wait are one wait; a
    400 is not a wait; the monotonic clock decides over a stepped wall clock."""
    by_name = {case["name"]: case["expect"] for case in V3["reruns"]}
    for name in (
        "latency: a 404 at 1300 s, waiting until the cut at 1800 s",
        "latency: a 529 the trial ended waiting to resend, 200 s of 1800",
        "latency: sealed after a 312 s wait for an instance",
        "latency: sealed after a 300 s wait (the bound)",
        "latency: sealed after 150 s, with retry waits, 10 % of the phase",
        "latency: the wall clock without monotonic times",
        "latency: records with monotonic times only",
    ):
        assert (by_name[name]["rerun"], by_name[name]["kind"]) == (True, "provider_latency"), name
    for name in (
        "latency: sealed after a 120 s wait",
        "latency: an open 404 and its sealed wait count once",
        "latency: a 400 is not a wait",
        "latency: the monotonic clock, not a stepped wall clock",
        "latency: records with no times",
    ):
        assert (by_name[name]["rerun"], by_name[name]["kind"]) == (False, None), name


def test_a_v3_score_is_incomplete_with_a_task_not_run_or_cancelled():
    """Not run and cancelled tasks stay in the score as not resolved, and make the batch
    incomplete."""
    by_name = {case["name"]: case["expect"] for case in V3["scores"]}
    for name in ("a cancelled task makes it incomplete", "a task not run makes it incomplete"):
        got = by_name[name]
        assert got["incomplete"] is True and got["n_not_scored"] == 0
        assert got["score_ppm"] == 500_000
    assert by_name["none not scored"]["incomplete"] is False


# --- shared module revision 6: the sealed open-wait reading and QA batches ------------------------


@pytest.mark.parametrize("case", V3["reruns"], ids=lambda case: case["name"])
def test_the_sealed_reading_vectors(case):
    rerun, kind, _why = br.rerun_decision(
        case["trial"], case["records"], case["rule"], br.OPEN_WAITS_SEALED
    )
    assert {"rerun": rerun, "kind": kind} == case["expect_sealed"]


def test_the_sealed_reading_counts_a_call_only_while_the_gate_held_it():
    by_name = {case["name"]: case for case in V3["reruns"]}
    # v3's published reading is unchanged: these stay provider_latency under ``any``.
    for name in (
        "latency: a graded 529 latch, the agent idle 500 s after it",
        "latency: a plaintext 403 latch 500 s before the cut",
        "latency: a 404 at 1300 s, waiting until the cut at 1800 s",
        "latency: a plaintext 404 at 1300 s, sealed after a 100 s instance wait",
    ):
        assert by_name[name]["expect"]["kind"] == "provider_latency"
        assert by_name[name]["expect_sealed"] == {"rerun": False, "kind": None}
    # A seal-time latch on the encrypted path, and a retry-wait seal, still count.
    for name in (
        "latency: an encrypted 404 at 1300 s, sealed after a 100 s instance wait",
        "latency: a 529 the trial ended waiting to resend, 200 s of 1800",
        "latency: a call in flight 455 s at the agent's timeout",
    ):
        assert by_name[name]["expect_sealed"] == {"rerun": True, "kind": "provider_latency"}
    # Every sealed re-run is an ``any`` re-run (verify-batch's reading accepts the API's).
    for case in V3["reruns"]:
        if case["expect_sealed"]["rerun"]:
            assert case["expect"]["rerun"]
            assert case["expect"]["kind"] == case["expect_sealed"]["kind"]
    with pytest.raises(ValueError):
        br.provider_latency(by_name["latency: a 400 is not a wait"]["trial"], [], "some")


def test_the_platform_rerun_names_its_cause():
    deadline = {
        "id": "t1",
        "attempt": 1,
        "state": "finished",
        "result": {
            "class": "failed",
            "verdict": None,
            "detail": [
                {"source": "runner", "code": "harness_error", "message": "attempt_deadline"}
            ],
        },
        "sandboxes": [],
    }
    record = json.loads(json.dumps(deadline))
    record["result"]["detail"] = [
        {
            "source": "runner",
            "code": "model_provider_error",
            "message": "the model gate latched: model_attestation_unavailable; an attestation "
            "record was not appended (OSError)",
        }
    ]
    assert br.rerun_decision(deadline, None, br.RERUN_THREE)[2] == (
        "the run's attempt deadline ended the trial"
    )
    rerun, kind, why = br.rerun_decision(record, None, br.RERUN_THREE)
    assert (rerun, kind) == (True, "platform_fault")
    assert "attempt deadline" not in why


@pytest.mark.parametrize("case", V3["qa_resolve"], ids=lambda case: case["name"])
def test_qa_resolve_vectors(case):
    raw = V3["qa_task_list"].encode()
    try:
        items = case.get("items", V3["qa_items"])
        got = {"items": br.resolve_items(case["selection"], raw, items)}
    except br.SelectionError as exc:
        got = {"error": exc.reason}
    assert got == case["expect"]


@pytest.mark.parametrize("case", V3["qa_descriptors"], ids=lambda case: case["name"])
def test_qa_descriptor_vectors(case):
    if "inputs" in case:
        document = br.descriptor(**case["inputs"])
        digest = br.descriptor_sha256(document)
        assert document == case["expect"]["descriptor"]
        assert digest == case["expect"]["descriptor_sha256"]
        for index, nonce in case["expect"]["child_nonces"].items():
            assert br.child_nonce(digest, int(index)) == nonce
        assert br.check_descriptor(document) is document
        return
    try:
        br.check_descriptor(case["document"])
        verdict = "accepted"
    except br.DescriptorError:
        verdict = "refused"
    assert verdict == case["expect"]


@pytest.mark.parametrize("case", V3["qa_stops"], ids=lambda case: case["name"])
def test_qa_stop_vectors(case):
    assert {
        "stop": br.stop_reason(case["trial"]),
        "not_scored_cause": br.not_scored_cause(case["trial"]),
    } == case["expect"]


def test_qa_settings_are_the_childs_signed_qa_blocks():
    spec = {
        "set": {"qa": {"config_id": "hle-text", "pack_sha256": "ab" * 32, "method": "hle_judge"}},
        "qa": {
            "samples": 2,
            "sampling": {"temperature_micros": 600000},
            "judge": None,
            "parallel_calls": 16,
            "calls_per_minute": 40,
        },
    }
    assert br.qa_settings(spec) == {
        "config_id": "hle-text",
        "pack_sha256": "ab" * 32,
        "samples": 2,
        "sampling": {"temperature_micros": 600000},
        "judge": None,
    }
    assert tuple(br.qa_settings(spec)) == br.QA_SETTINGS_KEYS
    # The rules' trial view keeps the harness, which tells a QA trial apart.
    assert "harness" in br.SCORED_RESULT_KEYS
    assert br.QA_RERUN_RULES == ("provider_rerun_v3", "none")
    assert br.MAX_QA_ITEMS > br.MAX_SET_TASKS


# --- shared module revision 6: the in-run class table is provider_rerun_v3's, sealed reading ---

from chutes_sandboxes import sandbox_session as ss  # noqa: E402

_IN_RUN_KIND = {
    "platform_fault": "provider",
    "runner_lost": "provider",
    "provider": "provider",
    "provider_latency": "provider_latency",
}


def _as_result(trial):
    """A rules trial as the runner's trial result document the module reads."""
    return {
        **(trial.get("result") or {}),
        "trial_id": trial.get("id"),
        "attempt": trial.get("attempt"),
        "sandboxes": trial.get("sandboxes") or [],
    }


@pytest.mark.parametrize("case", V3["classifier"], ids=lambda case: case["name"])
def test_the_modules_not_scored_cause_is_the_rules(case):
    assert ss.trial_not_scored_cause(_as_result(case["trial"])) == br.not_scored_cause(
        case["trial"]
    )


@pytest.mark.parametrize("case", V3["reruns"], ids=lambda case: case["name"])
def test_the_modules_rerun_kind_is_the_rules_sealed_reading(case):
    trial = case["trial"]
    details = (trial.get("result") or {}).get("detail") or []
    if trial.get("state") != "finished" or any(
        isinstance(d, dict)
        and d.get("code") in ("run_deadline", "model_unattested", "runner_unbound")
        for d in details
    ):
        pytest.skip("a state or stop the in-run rule never reads (claims are final)")
    rerun, kind, _why = br.rerun_decision(
        trial, case["records"], br.RERUN_THREE, br.OPEN_WAITS_SEALED
    )
    got, _reason = ss.trial_rerun_kind(_as_result(trial), case["records"])
    assert got == (_IN_RUN_KIND[kind] if rerun else None)
