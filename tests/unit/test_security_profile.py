"""A task's security profile (client 0.8.13): the task list's ``security_profile {name, reason}``,
the run spec's name, the exact posture of the sandbox that ran, and what the verifier says of it.

* The list's rules, the committed schema, and the generator's reviewed input: the profile goes to
  the task's entry, listed or excluded, and only evidence of a run in the same profile lists it.
* The signing tool asks for that run's export, and the site list carries the value.
* The runner binds a sandbox only in the profile its task names.
* The verifier: R3 holds the spec to the signed entry, J5 the sandbox to the spec, and D13 the
  capabilities and the seccomp digest to exactly the profile's, the standard one's included. In
  ``traceme-v1`` R11 asks that each reward's claim names the completed read of a reward file, and
  that the sandbox's last exec, before it, ended by its own exit.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import re
import socket
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_runner import sandbox_session as runner_ss
from chutes_sandboxes_runner.binding import posture_ok, pre_use_problems

from chutes_sandboxes import catalog, verify
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.catalog import CatalogError, load_catalog, validate_catalog
from tests.conftest import REPO_ROOT
from tests.fakes import evidence_v2 as e2
from tests.fakes import evidence_v3 as e3
from tests.fakes import profile_run as pr
from tests.fakes import tee
from tests.unit import test_site_list as sl
from tests.unit import test_task_values as tv
from tests.unit.test_generate import EXCLUSIONS, SWE, TB2, X2, OracleRuns, _sha, _where, generate
from tests.unit.test_runner_binding import _v3, _v3_case
from tests.unit.test_task_values import UNSET, _problems, _task

CHROOT, TRACEME = "chroot-v1", "traceme-v1"
PROFILE = {"name": CHROOT, "reason": pr.REASON}
FORM = "{name: chroot-v1|traceme-v1, reason}"
VALUES = {(TB2, "regex-log"): PROFILE}
pytestmark = pytest.mark.exact_posture


@pytest.fixture
def x2(tmp_path) -> X2:
    return X2(tmp_path)


# --- the list ------------------------------------------------------------------------------------


def test_the_names_are_the_shared_modules_everywhere() -> None:
    assert (catalog.SECURITY_PROFILE, catalog.SECURITY_PROFILES) == (
        ss.SECURITY_PROFILE_KEY,
        ss.SECURITY_PROFILES,
    )
    assert set(verify.SECURITY_PROFILE_WORDS) == set(ss.SECURITY_PROFILES)
    names = list(ss.SECURITY_PROFILES)
    schema = json.loads((REPO_ROOT / "catalog/sets.schema.json").read_text())
    assert schema["$defs"]["security_profile"]["properties"]["name"]["enum"] == names
    for version in (6, 7, 8, 9):
        path = REPO_ROOT / f"src/chutes_sandboxes/schemas/run-spec.v{version}.json"
        spec = json.loads(path.read_text())
        task = spec["properties"]["tasks"]["items"]
        if "oneOf" in task:  # v6: a Harbor task or a QA item
            task = spec["$defs"]["task"]
        assert task["additionalProperties"] is False and "security_profile" not in task["required"]
        assert task["properties"]["security_profile"]["enum"] == names


def _excluded(**changes) -> dict:
    entry = {
        "task_id": "another-task",
        "upstream_reference": None,
        "reason": "sandbox_restriction",
        "detail": "",
        "security_profile": dict(PROFILE),
    }
    return {**entry, **changes}


def _with(doc: dict, item: dict, entry: dict) -> dict:
    item["excluded_tasks"].append(entry)
    item["excluded"]["other"] = len(item["excluded_tasks"])
    return doc


def test_a_shared_mode_entry_that_names_its_task_may_carry_a_profile() -> None:
    doc = tv._doc()
    item, task = tv._entry(doc, "shared")
    task["security_profile"] = dict(PROFILE)
    validate_catalog(_with(doc, item, _excluded()))
    assert catalog.security_profile_of(item, task["task_id"]) == PROFILE
    assert catalog.security_profile_of(item, "another-task") == PROFILE
    assert catalog.security_profile_of(item, item["tasks"][1]["task_id"]) is None
    assert catalog.security_profile_of(item, "absent") is None
    assert catalog.security_profile_of(None, "absent") is None


BAD_VALUES = [
    None,
    CHROOT,
    {},
    {"name": CHROOT},
    {**PROFILE, "name": "standard"},
    {**PROFILE, "name": "chroot-v2"},
    {**PROFILE, "name": ["chroot-v1"]},
    {**PROFILE, "reason": ""},
    {**PROFILE, "reason": "r" * 257},
    {**PROFILE, "capabilities": []},
    [PROFILE],
]


@pytest.mark.parametrize("value", BAD_VALUES)
@pytest.mark.parametrize("where", ["listed", "excluded"])
def test_any_other_value_is_refused_by_the_schema_and_by_the_lists_own_rule(where, value) -> None:
    doc = tv._doc()
    item, task = tv._entry(doc, "shared")
    named = task if where == "listed" else _excluded()
    if where == "excluded":
        _with(doc, item, named)
    named["security_profile"] = value
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)
    with pytest.raises(CatalogError, match=re.escape(f"security_profile is {FORM}")):
        validate_catalog(doc, schema={"type": "object"})
    with pytest.raises(CatalogError, match="security_profile is"):
        catalog.security_profile_of(item, named["task_id"])


def test_a_profile_only_where_grading_runs_in_the_agents_sandbox() -> None:
    loose = {"type": "object"}
    doc = tv._doc()
    _item, task = tv._entry(doc, "patch_transfer")
    task["security_profile"] = dict(PROFILE)
    with pytest.raises(CatalogError, match="for a shared-mode Harbor set's task only"):
        validate_catalog(doc)
    doc = tv._doc()
    item, _task_ = tv._entry(doc, "shared")
    unnamed = _excluded(task_id=None, upstream_reference="docker.io/library/x:1")
    _with(doc, item, unnamed)
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)
    with pytest.raises(CatalogError, match="only on an entry that names its task"):
        validate_catalog(doc, schema=loose)
    named = {"task_id": "t", "security_profile": PROFILE}
    for other in ({"harness": "qa", "grading": {"mode": "shared"}}, {"harness": "harbor"}, None):
        assert "shared-mode Harbor set's task only" in catalog.security_profile_problem(
            other, named
        )
    doc = tv._doc()
    tv._entry(doc, "shared")[0]["security_profile"] = PROFILE  # never a set's
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)


# --- the generator's reviewed input ----------------------------------------------------------------


def _fact(**changes) -> list[dict]:
    entry = {"set_id": TB2, "task_id": "regex-log", "source": "s", **PROFILE}
    return [{**entry, **changes}]


def test_the_reviewed_input_is_read_from_the_pinned_facts_file(tmp_path) -> None:
    path, sha = tv._facts(tmp_path, security_profile=_fact())
    assert generate.load_security_profile(path, sha) == VALUES
    with pytest.raises(generate.GenerateError, match="sha256 mismatch"):
        generate.load_security_profile(path, "0" * 64)
    doc = json.loads(path.read_text())
    del doc["security_profile"]  # a facts file of an earlier form
    path.write_text(json.dumps(doc))
    assert generate.load_security_profile(path, _sha(path)) == {}


BAD_FACTS = {
    "not-a-list": ({}, "is a list"),
    "no-source": ([{k: v for k, v in _fact()[0].items() if k != "source"}], "source"),
    "another-key": (_fact(capabilities=[]), "name, reason, set_id"),
    "an-unknown-name": (_fact(name="chroot-v2"), FORM),
    "no-name": (_fact(name=None), FORM),
    "no-reason": (_fact(reason=""), FORM),
    "twice": (_fact() * 2, "twice"),
}


@pytest.mark.parametrize("name", BAD_FACTS)
def test_a_malformed_reviewed_input_is_refused(tmp_path, name) -> None:
    value, needle = BAD_FACTS[name]
    path, sha = tv._facts(tmp_path, security_profile=value)
    with pytest.raises(generate.GenerateError, match=re.escape(needle)):
        generate.load_security_profile(path, sha)


def test_the_committed_inputs_are_the_six_tasks_that_need_a_profile() -> None:
    found = generate.load_security_profile(EXCLUSIONS, _sha(EXCLUSIONS))
    assert {task: value["name"] for (_set, task), value in found.items()} == {
        "configure-git-webserver": CHROOT,
        "git-multibranch": CHROOT,
        "mailman": CHROOT,
        "path-tracing": CHROOT,
        "path-tracing-reverse": CHROOT,
        "vulnerable-secret": TRACEME,
    }
    assert {set_id for set_id, _task_id in found} == {"terminal-bench-2-1"}
    assert all(value["reason"].endswith(".") for value in found.values())


def _ran_in(monkeypatch, value) -> None:
    """The verified export as if its run spec named ``value`` for its tasks."""
    real = generate._Decider.verified_run

    class Ran:
        def __init__(self, run) -> None:
            self._run, self.spec = run, copy.deepcopy(run.spec)
            for task in self.spec["tasks"]:
                if value is not UNSET:
                    task["security_profile"] = value

        def __getattr__(self, name):
            return getattr(self._run, name)

    def verified(self, sha):
        run = real(self, sha)
        return None if run is None else Ran(run)

    monkeypatch.setattr(generate._Decider, "verified_run", verified)


@pytest.fixture
def recorded(monkeypatch):
    """The generator reads recorded oracle runs, whose postures are stand-ins."""
    from tests.fakes import recorded_postures

    recorded_postures.admit(monkeypatch, ss)
    recorded_postures.admit(monkeypatch, runner_ss)


def test_a_profiled_task_is_excluded_with_it_then_listed_with_it(x2, recorded, monkeypatch) -> None:
    fact = {
        "set_id": TB2,
        "match": {"task_id": "regex-log"},
        "reason": "sandbox_restriction",
        "detail": "its server needs chroot",
        "source": "s",
    }
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    line = runs.line("SR-01", "t1", runs.export("SR-01"))
    failed = tv._record(TB2, "regex-log", decided_class="failed", reward_micros=0)
    inputs = {"exclusions": [fact], "security_profile": VALUES, "seeding": [failed]}
    first = runs.run([], **inputs)
    where, entry = _where(first, TB2, "regex-log")
    assert (where, entry["security_profile"]) == ("sandbox_restriction", PROFILE)
    _ran_in(monkeypatch, CHROOT)
    second = runs.run([line], **inputs)
    where, entry = _where(second, TB2, "regex-log")
    assert where == "listed" and entry["security_profile"] == PROFILE
    for doc in (first, second):
        validate_catalog(doc)
        assert not [
            e
            for item in doc["sets"]
            for e in (*item["tasks"], *item["excluded_tasks"])
            if e["task_id"] != "regex-log" and "security_profile" in e
        ]


@pytest.mark.parametrize(
    ("ran", "reviewed", "listed"),
    [
        (CHROOT, VALUES, True),
        (UNSET, {}, True),
        (UNSET, VALUES, False),
        (CHROOT, {}, False),
        ("chroot-v2", VALUES, False),
        (None, {}, False),
    ],
)
def test_evidence_lists_a_task_only_from_a_run_in_the_same_profile(
    x2, recorded, monkeypatch, ran, reviewed, listed
) -> None:
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    line = runs.line("SR-01", "t1", runs.export("SR-01"))
    _ran_in(monkeypatch, ran)
    where, _ = _where(runs.run([line], security_profile=reviewed), TB2, "regex-log")
    assert (where == "listed") is listed


def test_a_console_line_never_lists_a_profiled_task(x2) -> None:
    line = x2.line(TB2, "regex-log")
    assert _where(x2.run(evidence=[line]), TB2, "regex-log")[0] == "listed"
    where, entry = _where(x2.run(evidence=[line], security_profile=VALUES), TB2, "regex-log")
    assert where == "not_seeded" and entry["security_profile"] == PROFILE


def test_a_value_the_lists_cannot_take_is_refused(x2) -> None:
    with pytest.raises(generate.GenerateError, match="no candidate task"):
        x2.run(security_profile={(TB2, "regex-lgo"): PROFILE})
    swe_task = next(
        t["task_id"] for s in x2.candidate["sets"] if s["set_id"] == SWE for t in s["tasks"]
    )
    with pytest.raises(generate.GenerateError, match="a shared-mode set's task only"):
        x2.run(security_profile={(SWE, swe_task): PROFILE})
    assert x2.run(security_profile={("absent-set", "t"): PROFILE}) == x2.run()
    with pytest.raises(generate.GenerateError, match="read in x2 only"):
        generate.generate_sets(
            generate.SetsInputs(
                mode="x1",
                candidate=x2.candidate,
                task_list=x2.task_list,
                reviewed_at="2026-10-21T00:00:00Z",
                source_commit="a" * 40,
                security_profile=VALUES,
            )
        )


@pytest.mark.parametrize(
    ("ran", "listed", "why"),
    [
        (CHROOT, PROFILE, None),
        (UNSET, PROFILE, "used security profile None, not the listed chroot-v1"),
        (CHROOT, None, "used security profile chroot-v1, not the listed None"),
        ("chroot-v2", PROFILE, "names an unknown security profile"),
    ],
)
def test_a_profiled_task_needs_its_runs_export_before_signing(
    x2, recorded, monkeypatch, tmp_path, ran, listed, why
) -> None:
    doc, runs = tv._listed(x2, monkeypatch, tmp_path)
    task = _task(tv._set(doc, TB2), "regex-log")
    if listed is not None:
        task["security_profile"] = dict(listed)
        digest = task["evidence"]["key"]["bundle_sha256"]
        assert _problems(doc) == [
            f"{TB2}/regex-log: security_profile: its reference run's export is needed "
            f"({digest}.tar)"
        ]
    from chutes_sandboxes import evidence as ev

    real = ev.verify_export

    class Ran:
        def __init__(self, run) -> None:
            self._run, self.spec = run, copy.deepcopy(run.spec)
            for item in self.spec["tasks"]:
                if ran is not UNSET:
                    item["security_profile"] = ran

        def __getattr__(self, name):
            return getattr(self._run, name)

    monkeypatch.setattr(ev, "verify_export", lambda export: Ran(real(export)))
    found = _problems(doc, runs.bundles)
    assert found == [] if why is None else why in found[0]


def test_the_site_list_carries_a_tasks_profile(tmp_path, capsys) -> None:
    committed = json.loads(sl.TASK_LIST.read_text())
    (tb2,) = [item for item in committed["sets"] if item["set_id"] == TB2]
    for task in tb2["tasks"]:
        task["security_profile"] = dict(PROFILE)
    task_list, out = tmp_path / "sets.json", tmp_path / "sets.vms.json"
    task_list.write_text(json.dumps(committed, indent=2) + "\n")
    argv = sl._argv(out)
    argv[argv.index(str(sl.TASK_LIST))] = str(task_list)
    argv[argv.index(sl._sha(sl.TASK_LIST))] = sl._sha(task_list)
    assert sl.site.main(argv) == 0, capsys.readouterr().err
    sets = {item["set_id"]: item for item in json.loads(out.read_text())["sets"]}
    assert sets[TB2]["tasks"]
    assert all(t["security_profile"] == PROFILE for t in sets[TB2]["tasks"])
    others = [t for key, item in sets.items() if key != TB2 for t in item["tasks"]]
    assert others and not any("security_profile" in t for t in others)


# --- the runner's pre-use check --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("task", "ran", "problems"),
    [
        ({}, None, []),
        ({"security_profile": CHROOT}, CHROOT, []),
        ({}, CHROOT, ["posture"]),
        ({"security_profile": CHROOT}, None, ["posture"]),
        ({"security_profile": TRACEME}, TRACEME, []),
        ({"security_profile": TRACEME}, CHROOT, ["posture"]),
        ({"security_profile": CHROOT}, TRACEME, ["posture"]),
        ({"security_profile": "chroot-v2"}, CHROOT, ["posture"]),
        ({"security_profile": None}, None, ["posture"]),
    ],
)
def test_a_sandbox_binds_only_in_the_profile_its_task_names(task, ran, problems) -> None:
    view = _v3("GT-01")
    spec, listed, _, session, accept = _v3_case("GT-01")
    posture = (
        pr.standard_posture(session["posture"])
        if ran is None
        else pr.named_posture(session["posture"], ran)
    )
    listed = {**listed, **task}
    assert (
        pre_use_problems(
            {**session, "posture": posture},
            params=accept["params"],
            spec={**spec, "tasks": [listed]},
            trial_id="t1",
            task=listed,
            builds=view["builds"],
            imports=view["imports"],
        )
        == problems
    )


def test_the_runner_takes_the_exact_values_only() -> None:
    _, _, _, session, _ = _v3_case("GT-01")
    exact = pr.standard_posture(session["posture"])
    named = pr.named_posture(session["posture"], CHROOT)
    task = {"security_profile": CHROOT}
    assert posture_ok({"posture": exact}, role="agent", task=None)
    assert posture_ok({"posture": named}, role="agent", task=task)
    # A grader is in the standard profile whatever its task names.
    assert posture_ok({"posture": exact}, role="grader", task=task)
    assert not posture_ok({"posture": named}, role="grader", task=task)
    for changes in (
        {"capabilities": [*exact["capabilities"], "CAP_SYS_CHROOT"]},
        {"capabilities": exact["capabilities"][:-1]},
        {"seccomp_sha256": "d" * 64},
        {"seccomp_sha256": named["seccomp_sha256"]},
    ):
        assert not posture_ok({"posture": {**exact, **changes}}, role="agent", task=None), changes
    for changes in (
        {"capabilities": exact["capabilities"]},
        {"seccomp_sha256": exact["seccomp_sha256"]},
    ):
        assert not posture_ok({"posture": {**named, **changes}}, role="agent", task=task), changes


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


def _check(report, check_id: str, role: str | None = None):
    found = [c for s, c in report.checks if c.id == check_id and (role is None) == (s == "run")]
    if role is None:
        return found[0]
    runner = report.run.view["runner"]["sandbox_id"]
    return next(
        c
        for s, c in report.checks
        if c.id == check_id and s.startswith("td:") and (s == f"td:{runner}") == (role == "runner")
    )


def test_a_run_in_the_standard_profile_says_nothing_of_a_profile(synthetic) -> None:
    report = _report(pr.members(synthetic))
    assert report.verified, report.problems()
    lines = verify.details(report, Path("bundle.tar"))
    text = json.dumps([report.line(), lines, report.to_json()])
    assert "security profile" not in text and "security_profile" not in text
    assert "posture" not in text


def test_a_run_view_that_says_null_reads_as_one_without_the_field(synthetic) -> None:
    """The API's run view names a profile, or null for the standard one, and the profile of each task
    that has one. The verifier's words for a standard run are the same with the fields and without
    them."""
    plain = pr.members(synthetic)
    view = json.loads(plain["run/view.json"])
    assert not {"security_profile", "security_profiles"} & set(view)
    named = json.dumps({**view, "security_profile": None, "security_profiles": {}}).encode()
    shown = e3.relist({**plain, "run/view.json": named})
    before, after = _report(plain), _report(shown)
    assert before.verified and after.verified, after.problems()
    path = Path("bundle.tar")
    assert after.line() == before.line()
    # The first line of the details is the export's own sha256.
    assert verify.details(after, path)[1:] == verify.details(before, path)[1:]
    assert after.to_json() == before.to_json()


GIVES = {
    CHROOT: "the standard profile with the chroot system call (CAP_SYS_CHROOT)",
    TRACEME: "the standard profile with one ptrace request (PTRACE_TRACEME)",
}


@pytest.mark.parametrize("profile", ss.SECURITY_PROFILES)
@pytest.mark.parametrize("candidate", [False, True], ids=["model", "oracle"])
def test_a_run_in_a_named_profile_verifies_and_every_output_names_it(
    synthetic, tmp_path, candidate, profile
) -> None:
    signed = {"name": profile, "reason": pr.REASON}
    members = pr.members(
        synthetic, signed=signed, spec_profile=profile, ran=profile, candidate=candidate
    )
    report = _report(members)
    assert report.verified, report.problems()
    text = f"security profile {profile} (task regex-log)"
    assert text in _check(report, "R3").detail and f"; {text}; " in report.line()
    assert f"security profile {profile}, {GIVES[profile]}" in _check(report, "D13", "agent").detail
    assert "security profile" not in _check(report, "D13", "runner").detail
    document = report.to_json()
    assert document["security_profiles"] == {"regex-log": signed}
    runner = report.run.view["runner"]["sandbox_id"]
    for sandbox_id, td in document["tds"].items():
        named = None if sandbox_id == runner else profile
        assert td.get("security_profile", "absent") == (named or "absent")
        label = "Isolated VM" + (f", security profile {profile}" if named else "")
        assert verify.td_label(report.tds[sandbox_id]) == label
    lines = verify.details(report, tmp_path / "bundle.tar")
    assert (
        f"task regex-log: its agent sandboxes ran in security profile {profile}, "
        f"{GIVES[profile]}: {pr.REASON}"
    ) in lines


R3_CASES = {
    # (the signed entry's value, the spec's name, what the sandbox ran in, what R3 says)
    "unsigned": (pr.UNSET, CHROOT, CHROOT, "security_profile_mismatch"),
    "dropped": (PROFILE, pr.UNSET, None, "security_profile_mismatch"),
    "the-other-one": (PROFILE, TRACEME, TRACEME, "security_profile_mismatch"),
    "unknown-in-the-spec": (PROFILE, "chroot-v2", CHROOT, "security_profile_mismatch"),
    "null-in-the-spec": (pr.UNSET, None, None, "security_profile_mismatch"),
    "unknown-in-the-list": (
        {**PROFILE, "name": "chroot-v2"},
        CHROOT,
        CHROOT,
        "the list's rules refuse",
    ),
    "no-reason-in-the-list": ({"name": CHROOT}, CHROOT, CHROOT, "the list's rules refuse"),
}


@pytest.mark.parametrize("candidate", [False, True], ids=["model", "oracle"])
@pytest.mark.parametrize("name", R3_CASES)
def test_r3_holds_the_specs_profile_to_the_signed_entrys(synthetic, name, candidate) -> None:
    signed, spec_profile, ran, needle = R3_CASES[name]
    members = pr.members(
        synthetic, signed=signed, spec_profile=spec_profile, ran=ran, candidate=candidate
    )
    report = _report(members, allow_incomplete=True)
    r3 = _check(report, "R3")
    assert r3.result == "fail" and needle in r3.detail and "regex-log" in r3.detail, r3
    assert not report.verified
    # The reason shown is the verified entry's of the same profile only.
    shown = report.to_json().get("security_profiles", {})
    assert all(value["reason"] is None for value in shown.values()), shown


def test_an_excluded_tasks_oracle_run_uses_its_excluded_entrys_profile(synthetic) -> None:
    options = {"candidate": True, "excluded": "sandbox_restriction", "spec_profile": CHROOT}
    members = pr.members(synthetic, signed=PROFILE, ran=CHROOT, **options)
    r3 = _check(_report(members), "R3")
    assert r3.result == "unverifiable" and "security profile" not in r3.detail, r3
    accepted = _report(members, allow_incomplete=True)
    assert accepted.verified, accepted.problems()
    assert accepted.to_json()["security_profiles"] == {"regex-log": PROFILE}


@pytest.mark.parametrize(
    ("spec_profile", "ran"),
    [(CHROOT, None), (pr.UNSET, CHROOT), (CHROOT, TRACEME), (TRACEME, CHROOT)],
    ids=["standard", "named", "traceme", "chroot"],
)
def test_j5_holds_the_sandbox_to_the_specs_profile(synthetic, spec_profile, ran) -> None:
    signed = pr.UNSET if spec_profile is pr.UNSET else {**PROFILE, "name": spec_profile}
    report = _report(pr.members(synthetic, signed=signed, spec_profile=spec_profile, ran=ran))
    assert not report.verified
    assert _check(report, "R3").result == "pass" and _check(report, "R2").result == "fail"
    assert {r["id"] for r in report.run.report["rules"] if r["result"] == "fail"} == {"J5"}


# The verifier exec's outcome. sandboxd records signal 9, not an exit code, for a process that still
# ran after podman had given its status.
UNENDED = "did not end by its own exit"
VERIFIER = {
    "exit 0": ({}, None),
    "exit 1": ({"exit_code": 1}, None),
    "signal 9, completed": ({"exit_code": None, "signal": 9}, UNENDED),
    "signal 9, failed": ({"status": "failed", "exit_code": None, "signal": 9}, UNENDED),
}


TRACED = {
    "signed": {"name": TRACEME, "reason": pr.REASON},
    "spec_profile": TRACEME,
    "ran": TRACEME,
}


@pytest.mark.parametrize("name", VERIFIER)
def test_a_reward_in_traceme_v1_follows_an_exec_that_exited(synthetic, name) -> None:
    outcome, problem = VERIFIER[name]
    report = _report(pr.members(synthetic, verifier=outcome, **TRACED))
    r11 = _check(report, "R11")
    if problem is None:
        assert report.verified, report.problems()
        assert r11.result == "pass" and "(t1)" in r11.detail
        return
    assert not report.verified
    assert r11.result == "fail" and "trial t1" in r11.detail and problem in r11.detail, r11


def _bound(**changes):
    """An edit of the golden view after which the claim names its reward's read with ``changes``."""

    def edit(view) -> None:
        (claim,) = view["claims"].values()
        claim["verdict"]["binding"].update(changes)
        pr.sign_claim(view)

    return edit


def _record(view, seq: int) -> dict:
    ((_, entry),) = view["sandboxes"].items()
    return next(e["record"]["data"] for e in entry["records"] if e["record"]["seq"] == seq)


def _names_the_upload(view) -> None:
    data = _record(view, 7)
    _bound(seq=7, path=data["path"])(view)


def _names_the_verifiers_output(view) -> None:
    stdout = _record(view, pr.VERIFIER_SEQ)["stdout"]
    named = {"op": "exec", "stream": "stdout", "path": None}
    _bound(seq=pr.VERIFIER_SEQ, sha256=stdout["sha256"], bytes=stdout["bytes"], **named)(view)


# What the claim names in place of the read of its reward file after the verifier.
CLAIMED = {
    "a read before the verifier": (pr.read_before_verifier, "an exec came after the read"),
    "a failed read": (_bound(seq=9), "did not complete"),
    "an upload": (_names_the_upload, "is not the outcome of a file's read"),
    "an accept": (_bound(seq=16), "is not the outcome of a file's read"),
    "an exec's output": (_names_the_verifiers_output, "is not the outcome of a file's read"),
    "no record": (_bound(seq=4000), "names no record of its sandbox"),
    "another file": (_bound(path="/logs/verifier/x/reward.txt"), "is of another file"),
    "no path": (_bound(path=None), "names no reward file"),
    "a stream": (_bound(stream="stdout"), "names no reward file"),
    "another digest": (_bound(sha256="d" * 64), "another sha256 or size"),
    "another size": (_bound(bytes=2), "another sha256 or size"),
}


@pytest.mark.parametrize("name", CLAIMED)
@pytest.mark.parametrize("outcome", [{}, {"exit_code": None, "signal": 9}], ids=["exit", "killed"])
def test_the_claim_names_the_read_of_the_reward_file(synthetic, name, outcome) -> None:
    edit, problem = CLAIMED[name]
    report = _report(pr.members(synthetic, verifier=outcome, golden_edit=edit, **TRACED))
    r11 = _check(report, "R11")
    assert r11.result == "fail" and "trial t1" in r11.detail and problem in r11.detail, r11
    assert not report.verified


def test_the_read_may_name_its_file_in_another_form(synthetic) -> None:
    """sandboxd records a path in its normal form; the claim has the runner's."""
    edit = _bound(path="//logs/verifier/./reward.txt")
    report = _report(pr.members(synthetic, golden_edit=edit, **TRACED))
    assert report.verified, report.problems()


def _no_verdict(view) -> None:
    (claim,) = view["claims"].values()
    claim["verdict"] = None
    pr.sign_claim(view)


def _no_binding(view) -> None:
    (claim,) = view["claims"].values()
    claim["verdict"]["binding"] = {"sandbox_id": claim["sandboxes"][0]["sandbox_id"], "seqs": [1]}
    pr.sign_claim(view)


@pytest.mark.parametrize("edit", [_no_verdict, _no_binding])
def test_a_claim_that_names_no_read_is_never_accepted(synthetic, edit) -> None:
    """Nothing is missing from the export, so ``--allow-incomplete`` does not take it either."""
    members = pr.members(synthetic, golden_edit=edit, **TRACED)
    report = _report(members, allow_incomplete=True)
    r11 = _check(report, "R11")
    assert r11.result == "fail" and "does not say where its reward was read" in r11.detail
    assert not report.verified


@pytest.mark.parametrize("profile", [None, CHROOT])
@pytest.mark.parametrize("name", VERIFIER)
def test_no_other_profiles_report_has_that_check(synthetic, name, profile) -> None:
    outcome, _problem = VERIFIER[name]
    options = {}
    if profile is not None:
        options = {"signed": PROFILE, "spec_profile": profile, "ran": profile}
    report = _report(pr.members(synthetic, verifier=outcome, **options))
    assert report.verified, report.problems()
    assert not [check for _scope, check in report.checks if check.id == "R11"]


def test_the_check_needs_the_signed_claim_and_a_scored_trial(synthetic, monkeypatch) -> None:
    run = _report(pr.members(synthetic, **TRACED)).run
    (trial,) = run.trials().values()

    def judged(**changes) -> verify.Check:
        changed = dataclasses.replace(trial, **changes)
        monkeypatch.setattr(type(run), "trials", lambda _self: {trial.trial_id: changed})
        return verify._r11(run)

    assert judged().result == "pass"
    unknown = judged(claim=None)
    assert unknown.result == "unverifiable" and "no signed claim" in unknown.detail
    elsewhere = copy.deepcopy(trial.claim)
    elsewhere["verdict"]["binding"]["sandbox_id"] = run.view["runner"]["sandbox_id"]
    assert judged(claim=elsewhere).result == "fail"
    # A trial the API scores with no reward is asked nothing.
    decided = {**trial.decided, "class": "failed", "result": None}
    assert judged(decided=decided, claim=None).result == "not_applicable"
    monkeypatch.setattr(type(run), "td_records", lambda _self, _sandbox_id: None)
    assert judged().result == "unverifiable"


STANDARD = ss.WORKLOAD_PROFILES[ss.STANDARD_PROFILE]
NAMED = ss.WORKLOAD_PROFILES[CHROOT]


@pytest.mark.parametrize(
    ("role", "changes", "why"),
    [
        ("agent", {"seccomp_sha256": "d" * 64}, "the seccomp profile is not the standard"),
        ("agent", {"seccomp_sha256": NAMED["seccomp_sha256s"][0]}, "the seccomp profile is not"),
        ("agent", {"capabilities": list(NAMED["capabilities"])}, "the capabilities are not"),
        ("agent", {"capabilities": list(STANDARD["capabilities"][1:])}, "the capabilities are not"),
        ("runner", {"seccomp_sha256": "d" * 64}, "the seccomp profile is not the standard"),
    ],
)
def test_d13_takes_the_standard_profiles_exact_values_only(synthetic, role, changes, why) -> None:
    """A standard sandbox's session that signs one capability more or less, or another seccomp
    profile, does not verify, whatever else holds."""

    def edit(at: str, session: dict) -> dict:
        if at == role:
            session["posture"].update(changes)
        return session

    report = _report(pr.members(synthetic, edit=edit))
    d13 = _check(report, "D13", role)
    assert d13.result == "fail" and why in d13.detail, d13
    assert not report.verified
    assert _check(report, "D1", role).result == "pass" and _check(report, "R3").result == "pass"


@pytest.mark.parametrize("digest", STANDARD["seccomp_sha256s"])
def test_d13_takes_each_released_standard_seccomp_profile(synthetic, digest) -> None:
    def edit(_role: str, session: dict) -> dict:
        session["posture"]["seccomp_sha256"] = digest
        return session

    report = _report(pr.members(synthetic, edit=edit))
    assert report.verified, report.problems()


def test_a_recorded_stand_in_posture_is_not_the_standard_one() -> None:
    """The suites that replay recorded vectors admit their values (tests/conftest.py); the verifier
    does not."""
    session = _v3_case("GT-01")[3]
    assert ss.posture_problem(session) is not None
    ten = {**session["posture"], "capabilities": list(STANDARD["capabilities"])}
    assert "seccomp" in str(ss.posture_problem({"posture": ten}))


def test_the_committed_list_validates_unchanged() -> None:
    validate_catalog(copy.deepcopy(load_catalog()))
