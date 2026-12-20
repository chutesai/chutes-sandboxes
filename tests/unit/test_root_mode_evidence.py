"""Installed-CLI root mode through the shared evaluator (the shared module's copies): a root-mode
run (``tests.fakes.root_mode_run``: GT-02 converted, the model relay's v5 runner, a v4 agent TD
naming ``agent_mode`` with the spec's agent plan and the relay as plan v2, a v4 grader TD without
it) passes J1-J16 with J5, J12 and J14 holding it to the mode; each departure fails the rule that
covers it. Synthetic keys only."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from chutes_sandboxes_runner import sandbox_session as runner_ss

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import verify
from tests.fakes import root_mode_run as rm

APPLIES = {"pass", "not_applicable"}


def rows(report: dict[str, Any], rule: str) -> list[str]:
    return [row["result"] for row in report["rules"] if row["id"] == rule]


def results(report: dict[str, Any]) -> dict[tuple[str, Any], str]:
    return {(row["id"], row["trial_id"]): row["result"] for row in report["rules"]}


@pytest.fixture(scope="module")
def view() -> dict[str, Any]:
    return rm.root_mode_run()


def test_the_root_mode_view_is_what_root_mode_names(view) -> None:
    spec = view["spec"]
    assert ss.run_spec_shape(spec) == ss.RUN_SPEC_SCHEMA_V5
    assert ss.spec_root_mode(spec) and ss.run_spec_v5_refusal(spec) is None
    assert spec["limits"]["card_mode"] is True
    runner = view["runner"]["session"]
    assert ss.validate_any_session(runner) is runner
    assert runner["schema"] == ss.SESSION_SCHEMA_V5 and ss.runner_session(runner)
    assert runner["sandbox_variant"] == ss.OPENSHELL_VARIANT and runner["openshell"] is None
    ss.check_relay_root(runner["keys"]["relay_root_cert_pem"], session=runner)
    by_role = {entry["session"]["role"]: entry["session"] for entry in view["sandboxes"].values()}
    agent, grader = by_role["agent"], by_role["grader"]
    assert ss.root_mode_session(agent) and ss.validate_session_v4(agent) is agent
    assert agent["egress"]["plan"] == ss.root_mode_agent_plan(
        spec["egress"]["plans"]["agent"], rm.RELAY
    )
    assert ss.AGENT_MODE_KEY not in grader
    assert grader["egress"]["plan"] == spec["egress"]["plans"]["grader"]
    # The runner's create named the spec's plan v1; its binding names the session's plan v2.
    records = [entry["record"] for entry in view["runner"]["records"]]
    create = next(
        r["data"]["params"]
        for r in records
        if r["op"] == "sandbox_call"
        and r["stage"] == "accept"
        and r["data"]["op"] == "create"
        and r["data"]["params"]["run"]["role"] == "agent"
    )
    bound = next(
        r["data"] for r in records if r["op"] == "sandbox_bound" and r["data"]["role"] == "agent"
    )
    assert create["plan_sha256"] == ss.canonical_sha256(spec["egress"]["plans"]["agent"])
    assert bound["plan_sha256"] == agent["egress"]["plan_sha256"] != create["plan_sha256"]
    assert {r["schema"] for r in records} == {ss.RECORD_SCHEMA_V5}


def test_a_root_mode_run_passes_j5_j12_and_j14_and_every_rule_that_applies(view) -> None:
    report = ss.crosscheck(view)
    assert report["state"] == "pass"
    assert rows(report, "J5") == ["pass"]
    assert rows(report, "J12") == ["pass"]
    assert rows(report, "J14") == ["pass"]
    stated = results(report)
    assert {rule for rule, _ in stated} == {f"J{n}" for n in range(1, 17)}
    assert set(stated.values()) <= APPLIES
    assert rows(report, "J13") == ["not_applicable"]  # a model that is not a Chutes TEE model


def test_the_runners_copy_of_the_shared_module_reads_the_same_rows(view) -> None:
    assert results(runner_ss.crosscheck(copy.deepcopy(view))) == results(ss.crosscheck(view))


def test_the_root_mode_rule_of_j5_is_the_one_applied(view) -> None:
    """J5 takes the agent TD through ``_root_mode_agent_ok``: the session against the spec's plan,
    the create's plan digest and the relay's runner; another relay name or port is refused."""
    check = ss._Check(view)
    by_role = {entry["session"]["role"]: entry["session"] for entry in view["sandboxes"].values()}
    agent = by_role["agent"]
    plan = view["spec"]["egress"]["plans"]["agent"]
    create = {"plan_sha256": ss.canonical_sha256(plan)}
    assert check._root_mode_agent_ok(agent, plan, create)
    for relay in ({**rm.RELAY, "port": 443}, {**rm.RELAY, "name": "relay.example.org"}):
        other = rm.root_agent_session(agent, plan, relay)
        assert not check._root_mode_agent_ok(other, plan, create)
    assert not check._root_mode_agent_ok(agent, plan, {"plan_sha256": "c" * 64})


def _plain_agent(role: str, session: dict[str, Any]) -> dict[str, Any]:
    """The agent TD as a standard one: no ``agent_mode``, the spec's plan v1."""
    if role != "agent":
        return session
    out = copy.deepcopy(session)
    del out[ss.AGENT_MODE_KEY]
    return rm._replan(out, rm.spec_plan("agent"))


def test_a_root_mode_runs_agent_td_without_agent_mode_fails_j5_and_j14() -> None:
    report = ss.crosscheck(rm.root_mode_run(edit=_plain_agent, label="plain agent"))
    assert rows(report, "J5") == ["fail"]
    assert rows(report, "J14") == ["fail"]
    assert rows(report, "J12") == ["pass"]
    assert rows(report, "J1") == ["pass"]


def test_a_grader_td_naming_agent_mode_is_not_a_valid_session() -> None:
    """``agent_mode`` belongs to an agent TD: a grader session naming it is refused by the session
    rules (``validate_session_v4``). The grader TD then has no verified session, which J14 leaves
    to J5 (its ``sandbox_bound`` names no verified session) and the call rules: the run fails."""

    def grader_mode(role: str, session: dict[str, Any]) -> dict[str, Any]:
        if role != "grader":
            return session
        return {**session, ss.AGENT_MODE_KEY: rm.ROOT}

    view = rm.root_mode_run(edit=grader_mode, label="grader mode")
    grader = next(
        e["session"] for e in view["sandboxes"].values() if e["session"]["role"] == "grader"
    )
    with pytest.raises(ss.SessionError, match="agent TD"):
        ss.validate_session_v4(grader)
    report = ss.crosscheck(view)
    assert report["state"] == "fail"
    assert rows(report, "J5") == ["fail"]
    assert rows(report, "J14") == ["pass"]  # TDs without a verified session are J5's


def test_a_root_mode_agent_td_in_a_standard_run_fails_j14() -> None:
    """A standard run (no ``agent_mode``, ``terminus-2``, a standard v4 runner) whose agent TD
    names ``agent_mode`` with plan v2."""

    def standard(spec: dict[str, Any]) -> None:
        del spec[ss.AGENT_MODE_KEY]
        spec["agent"] = "terminus-2"

    report = ss.crosscheck(
        rm.root_mode_run(spec_edit=standard, relay_runner=False, label="standard run")
    )
    assert rows(report, "J12") == ["pass"]
    assert rows(report, "J14") == ["fail"]
    assert rows(report, "J5") == ["fail"]


def test_a_root_mode_run_on_a_standard_runner_fails_j12_and_j14() -> None:
    report = ss.crosscheck(rm.root_mode_run(relay_runner=False, label="standard runner"))
    assert rows(report, "J12") == ["fail"]
    assert rows(report, "J14") == ["fail"]
    # J5 also asks that the run's runner hosts the relay (its v5 session names a relay root).
    assert rows(report, "J5") == ["fail"]


def test_an_agent_plan_whose_rules_are_not_the_specs_fails_j5() -> None:
    """The agent TD's plan v2 over other rules than the spec's agent plan (the relay the spec's):
    a valid root-mode session that J5 refuses, and only J5."""

    def other_rules(role: str, session: dict[str, Any]) -> dict[str, Any]:
        if role != "agent":
            return session
        plan = copy.deepcopy(rm.spec_plan("agent"))
        plan["agent"] = {"allow": [{"host": "example.org", "ports": [443]}]}
        return rm.root_agent_session(session, plan)

    view = rm.root_mode_run(edit=other_rules, label="other rules")
    agent = next(
        e["session"] for e in view["sandboxes"].values() if e["session"]["role"] == "agent"
    )
    assert ss.validate_session_v4(agent) is agent
    report = ss.crosscheck(view)
    failed = {rule for (rule, _), result in results(report).items() if result == "fail"}
    assert failed == {"J5"}


def test_the_verify_report_names_the_runs_agent_mode(view) -> None:
    assert verify.run_agent_mode(view["spec"]) == ss.INSTALLED_CLI_ROOT
    assert verify.run_agent_mode({**view["spec"], ss.AGENT_MODE_KEY: "other"}) is None
    standard = {k: v for k, v in view["spec"].items() if k != ss.AGENT_MODE_KEY}
    assert verify.run_agent_mode(standard) is None
    assert "root mode" in verify.ROOT_MODE_RUN_TEXT
