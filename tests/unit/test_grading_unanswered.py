"""A task whose grader leaves one destination unanswered (client 0.8.13): the task list's
``grading_unanswered {address, port, reason}``, the grader plan it gives, and the verifier's words.

* The value, the plan (``plans.grader_plan``) and the runner's check of a spec's plan.
* The list's rules, the schemas and the generator's reviewed input: only evidence graded with that
  plan lists the task, and signing the list needs the run's export.
* The verifier: R3 holds the spec's plan to the signed entry, J5 the grader TD to the spec, and the
  report shows the destination, the reason and the packets the grader's close counts.
"""

from __future__ import annotations

import json
import re
import socket
from pathlib import Path

import jsonschema
import pytest

from chutes_sandboxes import catalog, plans, verify
from chutes_sandboxes import egress_plan as ep
from chutes_sandboxes.catalog import CatalogError, validate_catalog
from chutes_sandboxes.errors import ChutesRequestError
from tests.conftest import REPO_ROOT
from tests.fakes import evidence_v2 as e2
from tests.fakes import tee
from tests.fakes import unanswered_run as ur
from tests.unit import test_site_list as sl
from tests.unit import test_task_values as tv
from tests.unit.test_generate import (
    EXCLUSIONS,
    KNOWN_ISSUE,
    SWE,
    TB2,
    X2,
    _record,
    _set,
    _sha,
    _task,
    _where,
    generate,
)

VALUE = ur.VALUE
KEY = plans.GRADING_UNANSWERED
VALUES = {(SWE, KNOWN_ISSUE): VALUE}
TEXT = "offline grading with 10.255.255.1:80 left unanswered"
PLAN = {
    "schema": "chutes.sandbox-egress-plan.v3",
    "setup": None,
    "agent": {"allow": []},
    "grading": None,
    "unanswered": {"address": "10.255.255.1", "port": 80},
}
pytestmark = pytest.mark.exact_posture


@pytest.fixture
def x2(tmp_path) -> X2:
    return X2(tmp_path)


# --- the value and its plan ------------------------------------------------------------------------

BAD_VALUES = [
    None,
    "10.255.255.1:80",
    {},
    {"address": "10.255.255.1", "port": 80},
    {**VALUE, "address": "10.255.255.2"},
    {**VALUE, "address": "10.255.255.1/32"},
    {**VALUE, "port": 443},
    {**VALUE, "port": "80"},
    {**VALUE, "port": True},
    {**VALUE, "reason": ""},
    {**VALUE, "reason": "r" * 257},
    {**VALUE, "hosts": []},
    [VALUE],
]


def test_the_plan_is_the_none_plan_with_the_destination_left_unanswered() -> None:
    assert plans.grader_plan({KEY: VALUE}) == PLAN
    assert plans.grader_plan({}) == {k: v for k, v in PLAN.items() if k != "unanswered"} | {
        "schema": "chutes.sandbox-egress-plan.v1"
    }
    assert ep.validate_plan(PLAN, plans.unconfigured_platform_endpoints(), allow_v3=True) == PLAN
    # A caller's plan is never one.
    with pytest.raises(ChutesRequestError):
        plans.validate(PLAN)
    network = {"label": "online_grading", "hosts": [{"host": "a.org", "ports": [443]}]}
    with pytest.raises(ValueError, match="grading_network and grading_unanswered"):
        plans.grader_plan({KEY: VALUE, plans.GRADING_NETWORK: network})


@pytest.mark.parametrize("value", BAD_VALUES[1:])
def test_another_value_gives_no_plan(value) -> None:
    assert plans.grading_unanswered_problem(value) is not None
    with pytest.raises(ValueError, match=KEY):
        plans.grader_plan({KEY: value})


def test_the_runner_takes_the_plan_as_offline_grading_and_no_other_form_of_it() -> None:
    assert plans.grading_network_of(PLAN) is None
    allow = {"allow": [{"host": "a.org", "ports": [443]}]}
    for changes in (
        {"agent": allow},
        {"setup": allow},
        {"grading": {"allow": []}},
        {"schema": "chutes.sandbox-egress-plan.v1"},
        {"unanswered": {"address": "10.255.255.2", "port": 80}},
        {"unanswered": None},
        {"relay": None},
    ):
        with pytest.raises(ChutesRequestError) as refused:
            plans.grading_network_of({**PLAN, **changes})
        assert refused.value.details["reason"] == plans.GRADER_PLAN_REFUSED, changes


def test_the_runner_starts_a_spec_with_the_plan() -> None:
    from chutes_sandboxes_runner.td_main import grader_plan_problems

    spec = {
        "set": {"harness": "harbor", "grading_mode": "patch_transfer"},
        "egress": {"plans": {"grader": PLAN}},
    }
    assert grader_plan_problems(spec) == []
    spec["egress"]["plans"]["grader"] = {**PLAN, "unanswered": {"address": "10.0.0.1", "port": 80}}
    assert grader_plan_problems(spec) == ["grader_plan"]


@pytest.mark.parametrize("version", [6, 8, 9])
def test_a_run_spec_takes_the_plan_for_its_grader_only(version) -> None:
    path = REPO_ROOT / f"src/chutes_sandboxes/schemas/run-spec.v{version}.json"
    schema = json.loads(path.read_text())

    def valid(name: str, plan: dict) -> bool:
        egress = schema["properties"]["egress"]
        sub = {**egress["properties"]["plans"]["properties"][name], "$defs": schema["$defs"]}
        return jsonschema.Draft202012Validator(sub).is_valid(plan)

    assert valid("grader", PLAN) and valid("grader", plans.NONE_PLAN) and valid("grader", None)
    assert valid("agent", plans.NONE_PLAN) and not valid("agent", PLAN)
    for other in ({"address": "10.255.255.2", "port": 80}, {"address": "10.255.255.1"}):
        assert not valid("grader", {**PLAN, "unanswered": other})


# --- the list --------------------------------------------------------------------------------------


def _excluded(**changes) -> dict:
    entry = {
        "task_id": "another-task",
        "upstream_reference": None,
        "reason": "grading_host_denied",
        "detail": "",
        KEY: dict(VALUE),
    }
    return {**entry, **changes}


def _with(doc: dict, item: dict, entry: dict) -> dict:
    item["excluded_tasks"].append(entry)
    item["excluded"]["other"] = len(item["excluded_tasks"])
    return doc


def test_a_patch_transfer_entry_that_names_its_task_may_carry_one() -> None:
    doc = tv._doc()
    item, task = tv._entry(doc, "patch_transfer")
    task[KEY] = dict(VALUE)
    validate_catalog(_with(doc, item, _excluded()))
    # A listed entry and an excluded one, whatever its reason, give the plan.
    for task_id in (task["task_id"], "another-task"):
        assert plans.grader_plan(catalog.grader_entry(item, task_id) or {}) == PLAN
    plain = _excluded(task_id="plain")
    del plain[KEY]
    assert catalog.grader_entry({"excluded_tasks": [plain]}, "plain") is None


@pytest.mark.parametrize("value", BAD_VALUES)
@pytest.mark.parametrize("where", ["listed", "excluded"])
def test_any_other_value_is_refused_by_the_schema_and_by_the_lists_own_rule(where, value) -> None:
    doc = tv._doc()
    item, task = tv._entry(doc, "patch_transfer")
    named = task if where == "listed" else _excluded()
    if where == "excluded":
        _with(doc, item, named)
    named[KEY] = value
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)
    with pytest.raises(CatalogError, match=KEY):
        validate_catalog(doc, schema={"type": "object"})


def test_only_where_a_grader_td_grades_offline() -> None:
    loose = {"type": "object"}
    doc = tv._doc()
    _item, task = tv._entry(doc, "shared")
    task[KEY] = dict(VALUE)
    for options in ({}, {"schema": loose}):
        with pytest.raises((CatalogError, jsonschema.ValidationError)):
            validate_catalog(doc, **options)
    doc = tv._doc()
    item, _task_ = tv._entry(doc, "patch_transfer")
    _with(doc, item, _excluded(task_id=None, upstream_reference="docker.io/library/x:1"))
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)
    with pytest.raises(CatalogError, match="only on an entry that names its task"):
        validate_catalog(doc, schema=loose)
    patch = {"harness": "harbor", "grading": {"mode": "patch_transfer"}}
    both = {"task_id": "t", KEY: VALUE, plans.GRADING_NETWORK: tv.NETWORK}
    assert "not both" in str(catalog.grading_unanswered_problem(patch, both))
    named = {"task_id": "t", KEY: VALUE}
    assert catalog.grading_unanswered_problem(patch, named) is None
    for other in (
        {"harness": "qa", "grading": {"mode": "patch_transfer"}},
        {"harness": "harbor", "grading": {"mode": "separate_verifier"}},
        {"harness": "harbor"},
        None,
    ):
        assert "patch-transfer Harbor set's task only" in str(
            catalog.grading_unanswered_problem(other, named)
        )


# --- the generator's reviewed input ----------------------------------------------------------------


def _fact(**changes) -> list[dict]:
    return [{"set_id": SWE, "task_id": KNOWN_ISSUE, "source": "s", **VALUE, **changes}]


def test_the_reviewed_input_is_read_from_the_pinned_facts_file(tmp_path) -> None:
    path, sha = tv._facts(tmp_path, grading_unanswered=_fact())
    assert generate.load_grading_unanswered(path, sha) == VALUES
    with pytest.raises(generate.GenerateError, match="sha256 mismatch"):
        generate.load_grading_unanswered(path, "0" * 64)
    doc = json.loads(path.read_text())
    del doc["grading_unanswered"]  # a facts file of an earlier form
    path.write_text(json.dumps(doc))
    assert generate.load_grading_unanswered(path, _sha(path)) == {}


BAD_FACTS = {
    "not-a-list": ({}, "is a list"),
    "no-source": ([{k: v for k, v in _fact()[0].items() if k != "source"}], "source"),
    "another-key": (_fact(hosts=[]), "address, port, reason"),
    "another-address": (_fact(address="10.255.255.2"), "one of 10.255.255.1:80"),
    "no-reason": (_fact(reason=""), "1 to 256 characters"),
    "twice": (_fact() * 2, "twice"),
}


@pytest.mark.parametrize("name", BAD_FACTS)
def test_a_malformed_reviewed_input_is_refused(tmp_path, name) -> None:
    value, needle = BAD_FACTS[name]
    path, sha = tv._facts(tmp_path, grading_unanswered=value)
    with pytest.raises(generate.GenerateError, match=re.escape(needle)):
        generate.load_grading_unanswered(path, sha)


def test_the_committed_inputs_are_the_two_tasks_that_need_one() -> None:
    found = generate.load_grading_unanswered(EXCLUSIONS, _sha(EXCLUSIONS))
    assert set(found) == {
        ("swebench-verified", "psf__requests-2931"),
        ("swebench-verified", "psf__requests-5414"),
    }
    assert {value["address"] for value in found.values()} == {"10.255.255.1"}


@pytest.fixture
def swe(x2):
    """KNOWN_ISSUE with both images and no install step, so its evidence line alone lists it."""
    task = _task(_set(x2.candidate, SWE), KNOWN_ISSUE)
    for variant in ("agent_ready", "grader_ready"):
        task["images"][variant] = x2.build(SWE, KNOWN_ISSUE, variant)
    task["has_install_step"] = False
    return x2


def _line(x2, plan=PLAN) -> dict:
    line = x2.line(SWE, KNOWN_ISSUE)
    line["evidence"]["key"]["plans"]["grader"] = plans.plan_sha256(plan)
    return line


def test_a_task_is_excluded_with_the_value_then_listed_with_it(swe) -> None:
    denied = _record(
        SWE,
        KNOWN_ISSUE,
        decided_class="failed",
        reward_micros=0,
        grading_denied=[{"host": "10.255.255.1", "port": 80}],
    )
    inputs = {"seeding": [denied], "grading_unanswered": VALUES}
    first = swe.run(**inputs)
    where, entry = _where(first, SWE, KNOWN_ISSUE)
    assert (where, entry[KEY]) == ("grading_host_denied", VALUE)
    assert plans.grader_plan(catalog.grader_entry(_set(first, SWE), KNOWN_ISSUE)) == PLAN
    second = swe.run(evidence=[_line(swe)], **inputs)
    where, entry = _where(second, SWE, KNOWN_ISSUE)
    assert (where, entry[KEY]) == ("listed", VALUE)
    for doc in (first, second):
        validate_catalog(doc)
        entries = [e for item in doc["sets"] for e in (*item["tasks"], *item["excluded_tasks"])]
        assert [e["task_id"] for e in entries if KEY in e] == [KNOWN_ISSUE]


@pytest.mark.parametrize(
    ("plan", "reviewed", "listed"),
    [
        (PLAN, VALUES, True),
        (plans.NONE_PLAN, {}, True),
        (plans.NONE_PLAN, VALUES, False),
        (PLAN, {}, False),
    ],
)
def test_evidence_lists_a_task_only_from_a_grader_with_the_same_plan(
    swe, plan, reviewed, listed
) -> None:
    doc = swe.run(evidence=[_line(swe, plan)], grading_unanswered=reviewed)
    assert (_where(doc, SWE, KNOWN_ISSUE)[0] == "listed") is listed


def test_a_value_the_lists_cannot_take_is_refused(swe) -> None:
    with pytest.raises(generate.GenerateError, match="no candidate task"):
        swe.run(grading_unanswered={(SWE, KNOWN_ISSUE + "x"): VALUE})
    with pytest.raises(generate.GenerateError, match="a patch-transfer set's task only"):
        swe.run(grading_unanswered={(TB2, "regex-log"): VALUE})
    with pytest.raises(generate.GenerateError, match="the task has a grading_network"):
        swe.run(exclusions=[tv.FACT], grading_network=tv.ONLINE, grading_unanswered=VALUES)
    assert swe.run(grading_unanswered={("absent-set", "t"): VALUE}) == swe.run()
    with pytest.raises(generate.GenerateError, match="read in x2 only"):
        generate.generate_sets(
            generate.SetsInputs(
                mode="x1",
                candidate=swe.candidate,
                task_list=swe.task_list,
                reviewed_at="2026-10-21T00:00:00Z",
                source_commit="a" * 40,
                grading_unanswered=VALUES,
            )
        )


def test_the_task_needs_its_runs_export_before_signing(swe) -> None:
    doc = swe.run(evidence=[_line(swe)], grading_unanswered=VALUES)
    where = f"{SWE}/{KNOWN_ISSUE}: "
    assert tv._problems(doc, task_id=KNOWN_ISSUE) == [
        where + "grading_unanswered: its reference run is no hosted run with an export"
    ]
    task = _task(_set(doc, SWE), KNOWN_ISSUE)
    task["evidence"]["key"]["bundle_sha256"] = "a" * 64
    assert tv._problems(doc, task_id=KNOWN_ISSUE) == [
        where + f"grading_unanswered: its reference run's export is needed ({'a' * 64}.tar)"
    ]
    del task[KEY]
    (line,) = tv._problems(doc, task_id=KNOWN_ISSUE)
    assert "had other network plans" in line


def test_the_site_list_carries_a_tasks_value(tmp_path, capsys) -> None:
    committed = json.loads(sl.TASK_LIST.read_text())
    (swe_set,) = [item for item in committed["sets"] if item["set_id"] == "swebench-verified"]
    for task in swe_set["tasks"]:
        task[KEY] = dict(VALUE)
        task.pop(plans.GRADING_NETWORK, None)
    task_list, out = tmp_path / "sets.json", tmp_path / "sets.vms.json"
    task_list.write_text(json.dumps(committed, indent=2) + "\n")
    argv = sl._argv(out)
    argv[argv.index(str(sl.TASK_LIST))] = str(task_list)
    argv[argv.index(sl._sha(sl.TASK_LIST))] = sl._sha(task_list)
    assert sl.site.main(argv) == 0, capsys.readouterr().err
    sets = {item["set_id"]: item for item in json.loads(out.read_text())["sets"]}
    assert sets["swebench-verified"]["tasks"]
    assert all(t[KEY] == VALUE for t in sets["swebench-verified"]["tasks"])
    others = [t for key, item in sets.items() if key != "swebench-verified" for t in item["tasks"]]
    assert others and not any(KEY in t for t in others)


# --- the verifier ----------------------------------------------------------------------------------


@pytest.fixture
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    def deny(*_args, **_kwargs):
        raise AssertionError("the verifier is offline")

    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    for name in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, deny)
    return pinned


def _report(members, **options) -> verify.VerifyReport:
    return verify.verify_bundle(e2.tar(members), trust=e2.keys().trust("vms"), **options)


def _r3(report):
    return next(c for scope, c in report.checks if c.id == "R3")


def test_a_run_graded_with_the_none_plan_says_nothing_of_it(synthetic) -> None:
    report = _report(ur.members(synthetic))
    assert report.verified, report.problems()
    lines = verify.details(report, Path("bundle.tar"))
    assert "unanswered" not in json.dumps([report.line(), lines, report.to_json()])


@pytest.mark.parametrize("candidate", [False, True], ids=["model", "oracle"])
@pytest.mark.parametrize(("packets", "words"), [(4, "4 packets counted"), (None, "no count")])
def test_a_verified_run_names_the_destination_the_reason_and_the_count(
    synthetic, candidate, packets, words
) -> None:
    members = ur.members(
        synthetic, signed=VALUE, planned=VALUE, packets=packets, candidate=candidate
    )
    report = _report(members)
    assert report.verified, report.problems()
    assert TEXT in _r3(report).detail and f"; {TEXT}; " in report.line()
    document = report.to_json()
    (trial,) = document["grading_unanswered"].values()
    assert trial == {**VALUE, "packets": packets}
    # Offline grading: no online label, and the run's eligibility is its boundary's.
    assert set(document[plans.GRADING_NETWORK].values()) == {None}
    assert document["leaderboard_eligible"] is True
    (line,) = [x for x in verify.details(report, Path("b.tar")) if x.startswith("trial ")]
    assert line.endswith(f"; {TEXT} ({words}): {VALUE['reason']}")


R3_CASES = {
    # (the signed entry's value, the spec's plan, what R3 says)
    "unsigned": (ur.UNSET, VALUE, "grader_plan_mismatch"),
    "dropped": (VALUE, None, "grader_plan_mismatch"),
    "another-address-signed": ({**VALUE, "address": "10.0.0.1"}, VALUE, "the list's rules refuse"),
    "no-reason-signed": ({"address": "10.255.255.1", "port": 80}, VALUE, "the list's rules refuse"),
}


@pytest.mark.parametrize("candidate", [False, True], ids=["model", "oracle"])
@pytest.mark.parametrize("name", R3_CASES)
def test_r3_holds_the_specs_plan_to_the_signed_entry(synthetic, name, candidate) -> None:
    signed, planned, needle = R3_CASES[name]
    members = ur.members(synthetic, signed=signed, planned=planned, candidate=candidate)
    report = _report(members, allow_incomplete=True)
    r3 = _r3(report)
    assert r3.result == "fail" and needle in r3.detail, r3
    assert not report.verified
    shown = report.to_json().get("grading_unanswered", {})
    assert all(value["reason"] is None for value in shown.values()), shown


def test_an_excluded_tasks_oracle_run_is_graded_with_its_entrys_plan(synthetic) -> None:
    options = {"candidate": True, "excluded": "grading_host_denied", "planned": VALUE}
    members = ur.members(synthetic, signed=VALUE, **options)
    r3 = _r3(_report(members))
    assert r3.result == "unverifiable" and "grader_plan_mismatch" not in r3.detail, r3
    accepted = _report(members, allow_incomplete=True)
    assert accepted.verified, accepted.problems()
    (trial,) = accepted.to_json()["grading_unanswered"].values()
    assert trial["reason"] == VALUE["reason"]


@pytest.mark.parametrize(("planned", "ran"), [(VALUE, None), (None, VALUE)])
def test_j5_holds_the_grader_td_to_the_specs_plan(synthetic, planned, ran) -> None:
    signed = ur.UNSET if planned is None else planned
    report = _report(ur.members(synthetic, signed=signed, planned=planned, ran=ran))
    assert not report.verified and _r3(report).result == "pass"
    assert "J5" in {r["id"] for r in report.run.report["rules"] if r["result"] == "fail"}


def test_a_plan_v3s_close_without_the_count_does_not_verify(synthetic) -> None:
    report = _report(ur.members(synthetic, signed=VALUE, planned=VALUE, packets=ur.UNSET))
    assert not report.verified and _r3(report).result == "pass"
    (trial,) = report.to_json()["grading_unanswered"].values()
    assert trial["packets"] is None


def test_the_committed_schemas_name_the_shared_modules_destinations() -> None:
    schema = json.loads((REPO_ROOT / "catalog/sets.schema.json").read_text())
    value = schema["$defs"][KEY]["properties"]
    found = {"address": value["address"]["const"], "port": value["port"]["const"]}
    assert (found,) == tuple(dict(item) for item in ep.UNANSWERED)
