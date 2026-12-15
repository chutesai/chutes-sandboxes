"""The offline check on a separate verifier's run (``separate_verifier``): R3's grader plan is
the hosted one for the spec's R, and R2 fails a Harbor trial scored on its verifier's failure
value (-1)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from chutes_sandboxes import plans, verify
from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.catalog import SEPARATE_VERIFIER

R = [{"host": "pypi.org", "ports": [443]}]
SV = {"grading": {"mode": SEPARATE_VERIFIER}}


def _spec(grader, allow=R) -> dict:
    return {"egress": {"allow": allow, "plans": {"grader": grader}}}


def test_a_separate_verifiers_grader_plan_is_the_hosted_one_for_r() -> None:
    hosted = plans.hosted_plan("harbor", "grader", SEPARATE_VERIFIER, R)
    tasks = {"b", "a"}
    assert verify.separate_grader_digest(_spec(hosted)) == canonical_sha256(hosted)
    assert verify.grader_plan_mismatches(_spec(hosted), SV, {}, tasks) == []
    for other in (
        plans.NONE_PLAN,
        plans.hosted_plan("harbor", "grader", SEPARATE_VERIFIER, []),
        plans.hosted_plan("harbor", "agent", SEPARATE_VERIFIER, R),
        plans.make_plan([], [], R),
        None,
    ):
        assert verify.grader_plan_mismatches(_spec(other), SV, {}, tasks) == ["a", "b"]
    # R decides it, never an entry's grading_network (a patch-transfer field).
    entries = {"a": {"task_id": "a", plans.GRADING_NETWORK: {"hosts": R}}}
    assert verify.grader_plan_mismatches(_spec(hosted), SV, entries, {"a"}) == []
    # An empty R: the none plan.
    assert verify.grader_plan_mismatches(_spec(plans.NONE_PLAN, []), SV, {}, {"a"}) == []
    # A spec whose R is not a rule list names every task.
    assert verify.separate_grader_digest({"egress": {"allow": "x"}}) is None
    assert verify.grader_plan_mismatches(_spec(hosted, "x"), SV, {}, {"a"}) == ["a"]


def test_shared_sets_still_name_no_grader_plan() -> None:
    shared = {"grading": {"mode": "shared"}}
    assert verify.grader_plan_mismatches(_spec(None), shared, {}, {"a"}) == []


def _trial(signed_class, reward, decided=None):
    return SimpleNamespace(
        signed={"class": signed_class, "reward_micros": reward},
        reward_micros=reward,
        decided=decided or {},
    )


def _run(trials, harness="harbor"):
    return SimpleNamespace(spec={"set": {"harness": harness}}, trials=lambda: trials)


def test_a_trial_scored_on_the_verifiers_failure_value_is_named() -> None:
    run = _run(
        {
            "t1": _trial("completed", -1_000_000),
            "t2": _trial("failed", None),
            "t3": _trial("completed", 0),
            "t4": _trial("failed", None, {"class": "completed", "reward_micros": -1_000_000}),
            "t5": _trial("completed", 1_000_000),
        }
    )
    found = verify.verifier_failures_scored(run)
    assert len(found) == 2
    assert found[0].startswith("trial t1 ") and found[1].startswith("trial t4 ")
    assert all("reward -1" in line for line in found)
    # A failed claim keeping -1 in its rewards map is the runner's verifier failure: not named.
    assert verify.verifier_failures_scored(_run({"t": _trial("failed", None)})) == []
    # A QA run's grades are its own: not named.
    qa = _run({"t": _trial("completed", -1_000_000)}, "qa")
    assert verify.verifier_failures_scored(qa) == []


def test_r2_lists_the_verifier_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    run = _run({"t1": _trial("completed", -1_000_000)})
    run.walk = {"state": "complete"}
    run.chain_complete = True
    run.failed_rules = lambda: []
    run.rule = lambda rule, trial_id=None: "pass"
    run.report = {"state": "pass"}
    run.run_checks_pass = lambda: True
    monkeypatch.setattr(verify, "departures", lambda _run: [])
    (line,) = verify.run_failures(run)
    assert "trial t1" in line and "never a score" in line


# ------------------------------------------------------------- grading labels, rules, mode names

NPM = [{"host": "pypi.org", "ports": [443]}, {"host": "registry.npmjs.org", "ports": [443]}]


def _run_spec(mode: str, allow, grader) -> dict:
    return {
        "set": {"grading_mode": mode},
        "egress": {"allow": allow, "plans": {"grader": grader}},
    }


def test_a_separate_verifier_grading_on_r_is_labelled_as_shared_mode() -> None:
    """A separate verifier's grader reaches R, hosts its agent already had: no online-grading
    label and no grading-host exception, as a shared-mode run with that R (a host that can serve
    the project's source included); hosts outside R keep the label; patch transfer is unchanged."""
    sv = _run_spec(
        SEPARATE_VERIFIER, NPM, plans.hosted_plan("harbor", "grader", SEPARATE_VERIFIER, NPM)
    )
    assert verify.online_grader_plan(sv) is None
    assert verify.grading_ineligible_reason(sv) is None
    shared = {"set": {"grading_mode": "shared"}, "egress": {"allow": NPM, "plans": {}}}
    assert verify.grading_ineligible_reason(shared) is None
    run = SimpleNamespace(spec=sv, trials=lambda: {"t1": SimpleNamespace(task_id="a")})
    assert verify.run_grading_networks(run) == {}
    # A grader plan reaching hosts outside R keeps the online-grading label (R3 also fails it).
    outside = _run_spec(SEPARATE_VERIFIER, R, plans.make_plan([], NPM, None))
    assert verify.online_grader_plan(outside) == plans.make_plan([], NPM, None)
    assert verify.grading_ineligible_reason(outside) == plans.INELIGIBLE_SOURCE_SERVING
    # Patch transfer: the source-serving label and its exception, as before.
    patch = _run_spec("patch_transfer", R, plans.make_plan(None, NPM[1:], None))
    assert verify.grading_ineligible_reason(patch) == plans.INELIGIBLE_SOURCE_SERVING
    run = SimpleNamespace(spec=patch, trials=lambda: {"t1": SimpleNamespace(task_id="a")})
    (label,) = verify.run_grading_networks(run).values()
    assert label["label"] == "online_grading" and label["leaderboard_eligible"] is False


def test_the_run_line_names_j1_j16_with_j15_or_j16_rows() -> None:
    """A run spec v5 report (J15 and J16 rows) names J1-J16; earlier reports keep theirs."""
    v5 = {"schema": "chutes.sandbox-run-spec.v5"}
    rows = [{"id": "J14", "trial_id": None}, {"id": "J16", "trial_id": "t1"}]
    assert verify.rules_label(v5, {"rules": rows}) == "J1-J16"
    assert verify.rules_label(v5, {"rules": [{"id": "J15", "trial_id": "t1"}]}) == "J1-J16"
    v3 = {"schema": "chutes.sandbox-run-spec.v3"}
    assert verify.rules_label(v3, {"rules": [{"id": "J13", "trial_id": "t1"}]}) == "J1-J14"
    assert verify.rules_label(v3, {"rules": []}) == "J1-J12 or J14"


def test_r2_fails_on_a_failing_j16_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """A separate verifier's trial whose artifact binding fails (a J16 ``fail`` row) fails
    R2, naming the rule and the trial."""
    run = _run({"t1": _trial("completed", 1_000_000)})
    run.walk = {"state": "complete"}
    run.chain_complete = True
    run.failed_rules = lambda: [{"id": "J16", "trial_id": "t1", "result": "fail"}]
    run.rule = lambda rule, trial_id=None: "pass"
    run.report = {"state": "fail"}
    run.run_checks_pass = lambda: False
    monkeypatch.setattr(verify, "departures", lambda _run: [])
    found = verify.run_failures(run)
    assert "failing rules: J16 t1" in found


def test_the_plans_mode_name_is_the_catalogs() -> None:
    """plans repeats catalog's mode name (catalog imports plans); results takes catalog's."""
    from chutes_sandboxes_runner import results

    assert plans.SEPARATE_VERIFIER == SEPARATE_VERIFIER == results.SEPARATE_VERIFIER
