"""The reviewed per-task values of the task list: grading networks and storage classes (client
0.8.11; ``catalog/generate.py``, ``catalog.storage_class_problem``).

* The committed facts file: which tasks have them, each checked, and its loaders' refusals.
* Two lists from one facts file: a networked task is excluded ``grading_needs_network`` carrying
  its hosts, then listed carrying them once evidence graded through those hosts is given; a
  storage-class task likewise, from evidence whose run used that storage class.
* The list's rules: where ``storage_class`` may be, and its values.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys

import jsonschema
import pytest

from chutes_sandboxes import catalog, plans
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.catalog import (
    CatalogError,
    load_catalog,
    validate_candidate,
    validate_catalog,
)
from tests.conftest import REPO_ROOT
from tests.unit.test_generate import (
    EXCLUSIONS,
    KNOWN_ISSUE,
    SWE,
    TB2,
    X2,
    OracleRuns,
    _record,
    _set,
    _sha,
    _task,
    _where,
    generate,
)

TB21 = "terminal-bench-2-1"
HOSTS = {
    "matplotlib__matplotlib-20488": [{"host": "matplotlib.org", "ports": [443]}],
    "sphinx-doc__sphinx-10435": [
        {"host": "www.google.com", "ports": [443]},
        {"host": "www.python.org", "ports": [443]},
    ],
    **{
        f"sphinx-doc__sphinx-{n}": [
            {"host": "www.google.com", "ports": [443]},
            {"host": "www.sphinx-doc.org", "ports": [80, 443]},
            {"host": "www.w3.org", "ports": [443]},
        ]
        for n in (7985, 8269, 8475)
    },
}
STORAGE = {(TB21, "mteb-leaderboard"): "scratch", (TB21, "mteb-retrieve"): "scratch"}
NETWORK = {
    "label": "online_grading",
    "hosts": [{"host": "example.org", "ports": [80, 443]}],
    "reason": "A graded test fetches from example.org.",
}
FACT = {
    "set_id": SWE,
    "match": {"task_id": KNOWN_ISSUE},
    "reason": "grading_needs_network",
    "detail": "the tests call example.org at grading",
    "source": "s",
}


@pytest.fixture
def x2(tmp_path) -> X2:
    return X2(tmp_path)


# --- the committed facts file ----------------------------------------------------------------------


def test_the_committed_file_gives_the_reviewed_values() -> None:
    networks = generate.load_grading_network(EXCLUSIONS, _sha(EXCLUSIONS))
    assert {key: value["hosts"] for key, value in networks.items()} == {
        (SWE, task): hosts for task, hosts in HOSTS.items()
    }
    assert generate.load_storage_class(EXCLUSIONS, _sha(EXCLUSIONS)) == STORAGE
    # Each value names a task its set has, with the fact that goes with it.
    generated = json.loads(
        (REPO_ROOT / "catalog/bench/swebench-verified/generated.json").read_text()
    )
    known = {t["task_id"] for t in generated["generated"]["tasks"]}
    assert set(HOSTS) <= known
    facts = {
        (f["set_id"], f["match"].get("task_id")): f
        for f in generate.load_exclusions(EXCLUSIONS, _sha(EXCLUSIONS))
    }
    assert {facts[key]["reason"] for key in networks} == {"grading_needs_network"}
    assert {facts[key]["reason"] for key in STORAGE} == {"sandbox_restriction"}
    for (_, task), network in networks.items():
        for rule in network["hosts"]:  # the fact and the disclosure name every host
            assert rule["host"] in facts[(SWE, task)]["detail"]
            assert rule["host"] in network["reason"]


def test_four_of_the_five_networked_tasks_are_not_leaderboard_eligible() -> None:
    """Each project's documentation site publishes its modules; only 10435 names none."""
    found = {task: plans.source_serving_hosts(hosts) for task, hosts in HOSTS.items()}
    assert {task for task, hosts in found.items() if not hosts} == {"sphinx-doc__sphinx-10435"}
    assert found["matplotlib__matplotlib-20488"] == ["matplotlib.org"]
    assert found["sphinx-doc__sphinx-7985"] == ["www.sphinx-doc.org"]


def _facts(tmp_path, **parts):
    doc = json.loads(EXCLUSIONS.read_text())
    doc.update(parts)
    path = tmp_path / "facts.json"
    path.write_text(json.dumps(doc))
    return path, _sha(path)


def _network_entry(**changes) -> list[dict]:
    entry = {
        "set_id": SWE,
        "task_id": KNOWN_ISSUE,
        "hosts": copy.deepcopy(NETWORK["hosts"]),
        "reason": NETWORK["reason"],
        "source": "s",
    }
    entry.update(changes)
    return [entry]


def _storage_entry(**changes) -> list[dict]:
    entry = {"set_id": TB2, "task_id": "regex-log", "storage_class": "scratch", "source": "s"}
    entry.update(changes)
    return [entry]


BAD_NETWORK = {
    "not-a-list": ({}, "is a list"),
    "no-source": ([{k: v for k, v in _network_entry()[0].items() if k != "source"}], "source"),
    "another-key": (_network_entry(label="online_grading"), "source, task_id"),
    "empty-source": (_network_entry(source=""), "empty field"),
    "no-reason": (_network_entry(reason=""), "reason is 1 to 256"),
    "long-reason": (_network_entry(reason="x" * 257), "reason is 1 to 256"),
    "no-hosts": (_network_entry(hosts=[]), "1 to 16 rules"),
    "a-wildcard": (_network_entry(hosts=[{"host": "*.org", "ports": [443]}]), "exact host"),
    "no-ports": (_network_entry(hosts=[{"host": "a.org"}]), "{host, ports}"),
    "unsorted": (
        _network_entry(
            hosts=[{"host": "b.org", "ports": [443]}, {"host": "a.org", "ports": [443]}]
        ),
        "canonical order",
    ),
    "twice": (_network_entry() * 2, "twice"),
}


@pytest.mark.parametrize("name", BAD_NETWORK)
def test_a_malformed_grading_network_entry_is_refused(tmp_path, name) -> None:
    value, needle = BAD_NETWORK[name]
    path, sha = _facts(tmp_path, grading_network=value)
    with pytest.raises(generate.GenerateError, match=re.escape(needle)):
        generate.load_grading_network(path, sha)


BAD_STORAGE = {
    "not-a-list": ({}, "is a list"),
    "no-source": ([{"set_id": TB2, "task_id": "t", "storage_class": "scratch"}], "source"),
    "an-unknown-class": (_storage_entry(storage_class="tmpfs"), "one of scratch"),
    "null": (_storage_entry(storage_class=None), "one of scratch"),
    "a-list": (_storage_entry(storage_class=["scratch"]), "one of scratch"),
    "twice": (_storage_entry() * 2, "twice"),
}


@pytest.mark.parametrize("name", BAD_STORAGE)
def test_a_malformed_storage_class_entry_is_refused(tmp_path, name) -> None:
    value, needle = BAD_STORAGE[name]
    path, sha = _facts(tmp_path, storage_class=value)
    with pytest.raises(generate.GenerateError, match=re.escape(needle)):
        generate.load_storage_class(path, sha)


def test_the_two_values_are_pinned_with_the_facts_file(tmp_path) -> None:
    path, sha = _facts(tmp_path, grading_network=_network_entry(), storage_class=_storage_entry())
    assert generate.load_grading_network(path, sha) == {(SWE, KNOWN_ISSUE): NETWORK}
    assert generate.load_storage_class(path, sha) == {(TB2, "regex-log"): "scratch"}
    for load in (generate.load_grading_network, generate.load_storage_class):
        with pytest.raises(generate.GenerateError, match="sha256 mismatch"):
            load(path, "0" * 64)
    doc = json.loads(path.read_text())
    del doc["grading_network"], doc["storage_class"]  # a facts file of an earlier form
    path.write_text(json.dumps(doc))
    assert generate.load_grading_network(path, _sha(path)) == {}
    assert generate.load_storage_class(path, _sha(path)) == {}


# --- the two lists of a networked task --------------------------------------------------------------

ONLINE = {(SWE, KNOWN_ISSUE): NETWORK}


@pytest.fixture
def swe(x2):
    """KNOWN_ISSUE with both images and no install step, so its evidence line alone lists it."""
    task = _task(_set(x2.candidate, SWE), KNOWN_ISSUE)
    for variant in ("agent_ready", "grader_ready"):
        task["images"][variant] = x2.build(SWE, KNOWN_ISSUE, variant)
    task["has_install_step"] = False
    return x2


def _online_line(x2, hosts=None, **kw) -> dict:
    network = NETWORK if hosts is None else dict(NETWORK, hosts=hosts)
    line = x2.line(SWE, KNOWN_ISSUE, **kw)
    line["evidence"]["key"]["plans"]["grader"] = plans.plan_sha256(
        plans.grader_plan({"grading_network": network})
    )
    return line


def test_one_facts_file_excludes_the_task_with_its_hosts_then_lists_it(swe) -> None:
    inputs = {"exclusions": [FACT], "grading_network": ONLINE}
    first = swe.run(**inputs)
    where, entry = _where(first, SWE, KNOWN_ISSUE)
    assert where == "grading_needs_network" and entry["grading_network"] == NETWORK
    assert entry["detail"] == FACT["detail"]
    # The served list with the task excluded already gives its grader plan (the API's rule).
    given = catalog.grader_entry(_set(first, SWE), KNOWN_ISSUE)
    assert plans.grader_plan(given)["agent"]["allow"] == NETWORK["hosts"]
    line = _online_line(swe)
    second = swe.run(evidence=[line], **inputs)
    where, entry = _where(second, SWE, KNOWN_ISSUE)
    assert where == "listed" and entry["grading_network"] == NETWORK
    assert entry["evidence"] == line["evidence"]
    # Nothing else differs between the two lists.
    for doc in (first, second):
        validate_catalog(doc)
        item = _set(doc, SWE)
        item["tasks"] = [t for t in item["tasks"] if t["task_id"] != KNOWN_ISSUE]
        item["excluded_tasks"] = [t for t in item["excluded_tasks"] if t["task_id"] != KNOWN_ISSUE]
        item["excluded"].pop("other"), item["source"].pop("note")
    assert first == second


def test_evidence_graded_without_the_reviewed_hosts_never_lists_the_task(swe) -> None:
    inputs = {"exclusions": [FACT], "grading_network": ONLINE}
    offline = swe.line(SWE, KNOWN_ISSUE)
    other = _online_line(swe, hosts=[{"host": "example.org", "ports": [443]}])
    for line in (offline, other):
        doc = swe.run(evidence=[line], **inputs)
        where, entry = _where(doc, SWE, KNOWN_ISSUE)
        assert where == "grading_needs_network" and entry["grading_network"] == NETWORK
        assert entry["detail"].endswith(
            "; not listed: no accepting evidence whose key matches the listed entry"
        )
    # And without reviewed hosts the fact is hard, whatever the evidence, and carries none.
    for line in (offline, _online_line(swe)):
        where, entry = _where(swe.run(evidence=[line], exclusions=[FACT]), SWE, KNOWN_ISSUE)
        assert where == "grading_needs_network" and "grading_network" not in entry


def test_a_task_that_fails_through_its_hosts_keeps_them_and_names_why(swe) -> None:
    inputs = {"exclusions": [FACT], "grading_network": ONLINE}
    failed = _record(SWE, KNOWN_ISSUE, decided_class="failed", reward_micros=0)
    denied = _record(
        SWE,
        KNOWN_ISSUE,
        decided_class="failed",
        reward_micros=0,
        grading_denied=[
            {"host": "example.org", "port": 443},  # one of the reviewed hosts: not outside
            {"host": "elsewhere.org", "port": 443},
        ],
    )
    other = dict(denied, grading_denied=denied["grading_denied"][1:])
    hosts = "the tests call live hosts at grading (example.org:80/443); not listed: "
    for record, detail in (
        # A run through the hosts that failed: never the fact's words, whose runs passed.
        (failed, hosts + "the reference solution did not pass with them reachable"),
        (other, hosts + "with them reachable, grading denied elsewhere.org:443"),
        # Denied one of the task's own hosts: the run graded offline, the fact's own finding; a
        # host outside the reviewed ones is named.
        (denied, FACT["detail"] + "; this run was also denied elsewhere.org:443"),
        (dict(denied, grading_denied=denied["grading_denied"][:1]), FACT["detail"]),
    ):
        where, entry = _where(swe.run(seeding=[record], **inputs), SWE, KNOWN_ISSUE)
        assert (where, entry["detail"]) == ("grading_needs_network", detail)
        assert entry["grading_network"] == NETWORK
    # An offline failure beside a failed run through the hosts: the later finding stands.
    for records in ([denied, failed], [failed, denied]):
        _, entry = _where(swe.run(seeding=records, **inputs), SWE, KNOWN_ISSUE)
        assert entry["detail"].endswith("did not pass with them reachable")
    many = [{"host": f"h{n:02d}.{'x' * 40}.org", "ports": [443]} for n in range(16)]
    network = {(SWE, KNOWN_ISSUE): dict(NETWORK, hosts=many)}
    doc = swe.run(seeding=[failed], exclusions=[FACT], grading_network=network)
    assert len(_where(doc, SWE, KNOWN_ISSUE)[1]["detail"]) == 256


def test_no_detail_of_a_failed_recheck_claims_a_pass() -> None:
    """The committed facts' own words say the reference passes with the hosts reachable; a decider
    given a failed run through them must not repeat that."""
    facts = [
        f
        for f in generate.load_exclusions(EXCLUSIONS, _sha(EXCLUSIONS))
        if f["reason"] == "grading_needs_network" and f["match"].get("task_id") in HOSTS
    ]
    networks = generate.load_grading_network(EXCLUSIONS, _sha(EXCLUSIONS))
    assert len(facts) == 5 and all("1 with those hosts reachable" in f["detail"] for f in facts)
    for fact in facts:
        task_id = fact["match"]["task_id"]
        record = _record(SWE, task_id, decided_class="failed", reward_micros=0)
        inputs = generate.SetsInputs(
            mode="x2",
            candidate={},
            task_list={},
            reviewed_at="2026-10-21T00:00:00Z",
            source_commit="a" * 40,
            exclusions=facts,
            seeding=[record],
            grading_network=networks,
        )
        image = {"kind": "build"}
        task = {
            "task_id": task_id,
            "tree_sha256": "a" * 64,
            "images": {"agent_ready": image, "grader_ready": image},
            "has_install_step": False,
        }
        cset = {"set_id": SWE, "harness": "harbor", "grading_mode": "patch_transfer"}
        _, why = generate._Decider(inputs).decide(cset, task, [])
        assert why is not None and why[0] == "grading_needs_network"
        assert "1 with" not in why[1] and "did not pass with them reachable" in why[1]
        for rule in HOSTS[task_id]:
            assert rule["host"] in why[1]


def test_a_reviewed_cause_is_published_before_a_denied_host(swe) -> None:
    """A denied host is what one run met; a reviewed fact that names the task is what was found to
    decide. A fact by image prefix, or a reviewed denied host, changes nothing."""
    denied = _record(
        SWE,
        KNOWN_ISSUE,
        decided_class="failed",
        reward_micros=0,
        grading_denied=[{"host": "10.255.255.1", "port": 80}],
    )
    cause = dict(FACT, reason="upstream_known_oracle_issue", detail="the true cause")
    also = "; this run was also denied 10.255.255.1:80"
    where, entry = _where(swe.run(seeding=[denied], exclusions=[cause]), SWE, KNOWN_ISSUE)
    assert (where, entry["detail"]) == ("upstream_known_oracle_issue", "the true cause" + also)
    failed = dict(denied, grading_denied=[])  # nothing denied, nothing added
    where, entry = _where(swe.run(seeding=[failed], exclusions=[cause]), SWE, KNOWN_ISSUE)
    assert (where, entry["detail"]) == ("upstream_known_oracle_issue", "the true cause")
    # The denial is kept whole where the two do not fit: the cause is cut.
    long = dict(cause, detail="x" * 256)
    _, entry = _where(swe.run(seeding=[denied], exclusions=[long]), SWE, KNOWN_ISSUE)
    assert len(entry["detail"]) == 256 and entry["detail"].endswith("x" + also)
    many = [{"host": f"{'h' * 60}{n}.org", "port": 443} for n in range(6)]
    crowded = dict(denied, grading_denied=many)
    _, entry = _where(swe.run(seeding=[crowded], exclusions=[long]), SWE, KNOWN_ISSUE)
    assert len(entry["detail"]) == 256 and "x; this run was also denied h" in entry["detail"]
    where, entry = _where(swe.run(seeding=[denied]), SWE, KNOWN_ISSUE)
    assert (where, entry["detail"]) == ("grading_host_denied", "grading denied 10.255.255.1:80")
    host = dict(FACT, reason="grading_host_denied", detail="reviewed")
    where, entry = _where(swe.run(seeding=[denied], exclusions=[cause, host]), SWE, KNOWN_ISSUE)
    assert (where, entry["detail"]) == ("grading_host_denied", "reviewed")


def test_a_fact_by_image_prefix_does_not_hide_a_denied_host(swe) -> None:
    """Such a fact is about a family of images, not a finding on this task: the host this task's
    own run was denied stays the published reason. Without a denial the fact gives it."""
    task = _task(_set(swe.candidate, SWE), KNOWN_ISSUE)
    image = "docker.io/swebench/family.x86_64.member"
    task["docker_image"] = image
    fact = dict(
        FACT,
        match={"docker_image_prefix": "docker.io/swebench/family."},
        reason="upstream_known_oracle_issue",
        detail="the family's cause",
    )
    failed = _record(SWE, KNOWN_ISSUE, decided_class="failed", reward_micros=0)
    denied = dict(failed, grading_denied=[{"host": "10.255.255.1", "port": 80}])
    decider = generate._Decider(
        generate.SetsInputs(
            mode="x2",
            candidate=swe.candidate,
            task_list=swe.task_list,
            reviewed_at="2026-10-21T00:00:00Z",
            source_commit="a" * 40,
            exclusions=[fact],
            seeding=[denied],
        )
    )
    cset = _set(swe.candidate, SWE)
    assert decider.decide(cset, task, [])[1] == (
        "grading_host_denied",
        "grading denied 10.255.255.1:80",
    )
    decider.inputs.seeding = [failed]
    assert decider.decide(cset, task, [])[1] == (
        "upstream_known_oracle_issue",
        "the family's cause",
    )


def test_two_known_oracle_issues_name_the_cause_found() -> None:
    facts = {
        f["match"].get("task_id"): f
        for f in generate.load_exclusions(EXCLUSIONS, _sha(EXCLUSIONS))
        if f["set_id"] == SWE
    }
    order = facts["django__django-10097"]
    assert "order" in order["detail"] and "INSTALLED_APPS" not in order["detail"]
    redirect = facts["psf__requests-2317"]
    assert "certificate" in redirect["detail"] and "10.255.255.1" not in redirect["detail"]
    # Whole beside the host its run was denied.
    assert len(redirect["detail"] + "; this run was also denied 10.255.255.1:80") <= 256
    assert {order["reason"], redirect["reason"]} == {"upstream_known_oracle_issue"}


# --- a note that holds only while its task is listed --------------------------------------------------


def test_a_listed_note_is_in_the_sets_note_only_when_its_task_is_listed(swe) -> None:
    text = "Image repair: the grader image of this task."
    inputs = {
        "exclusions": [FACT],
        "grading_network": ONLINE,
        "set_notes": {SWE: "Graded twice."},
        "listed_notes": {SWE: {KNOWN_ISSUE: text}},
    }
    for evidence, listed in (([], False), ([_online_line(swe)], True)):
        doc = swe.run(evidence=evidence, **inputs)
        assert (_where(doc, SWE, KNOWN_ISSUE)[0] == "listed") is listed
        note = _set(doc, SWE)["source"]["note"]
        assert note.endswith("Graded twice. " + text if listed else "Graded twice.")


def test_the_committed_repair_is_a_listed_note(tmp_path) -> None:
    notes = generate.load_listed_notes(EXCLUSIONS, _sha(EXCLUSIONS))
    assert list(notes) == [SWE] and list(notes[SWE]) == ["sphinx-doc__sphinx-9711"]
    assert "repair" in notes[SWE]["sphinx-doc__sphinx-9711"]
    assert "repair" not in generate.load_set_notes(EXCLUSIONS, _sha(EXCLUSIONS))[SWE]
    for bad, needle in (
        ([], "is {set_id"),
        ({SWE: {}}, "is {task_id"),
        ({SWE: {"t": ""}}, "is {task_id"),
        ({SWE: {"t": "x" * 300}}, "together are over"),
    ):
        path, sha = _facts(tmp_path, listed_notes=bad)
        with pytest.raises(generate.GenerateError, match=re.escape(needle)):
            generate.load_listed_notes(path, sha)


def test_a_missing_image_keeps_the_hosts_and_a_hard_reason_does_not(swe) -> None:
    inputs = {"exclusions": [FACT], "grading_network": ONLINE}
    refused = {(SWE, KNOWN_ISSUE): ["build_failed"]}
    where, entry = _where(swe.run(build_outcomes=refused, **inputs), SWE, KNOWN_ISSUE)
    assert where == "build_failed" and "grading_network" not in entry
    _task(_set(swe.candidate, SWE), KNOWN_ISSUE)["images"]["grader_ready"] = None
    where, entry = _where(swe.run(**inputs), SWE, KNOWN_ISSUE)
    assert where == "grading_needs_network" and entry["grading_network"] == NETWORK
    assert entry["detail"].endswith("; not listed: no registered image")


def test_a_grading_network_needs_its_fact_and_a_patch_transfer_task(swe) -> None:
    denied = dict(FACT, reason="grading_host_denied")
    for facts in ([], [denied], [FACT, denied]):
        with pytest.raises(generate.GenerateError, match="reviewed fact is grading_needs_network"):
            swe.run(exclusions=facts, grading_network=ONLINE)
    with pytest.raises(generate.GenerateError, match="patch-transfer set's task only"):
        swe.run(
            exclusions=[dict(FACT, set_id=TB2, match={"task_id": "regex-log"})],
            grading_network={(TB2, "regex-log"): NETWORK},
        )


def test_a_value_for_a_set_outside_the_lists_is_not_read(swe) -> None:
    plain = swe.run()
    same = swe.run(
        grading_network={("absent-set", "t"): NETWORK},
        storage_class={("absent-set", "t"): "scratch"},
        listed_notes={"absent-set": {"t": "a note"}},
    )
    assert plain == same


@pytest.mark.parametrize(
    "values",
    [
        {"grading_network": {(SWE, KNOWN_ISSUE + "x"): NETWORK}},
        {"storage_class": {(TB2, "regex-lgo"): "scratch"}},
        {"listed_notes": {SWE: {KNOWN_ISSUE[:-1]: "a note"}}},
    ],
)
def test_a_misspelled_task_is_refused(swe, values) -> None:
    """As ``agent_network``'s is: a value no task takes would otherwise be lost silently."""
    with pytest.raises(generate.GenerateError, match="no candidate task"):
        swe.run(exclusions=[FACT], **values)


@pytest.mark.parametrize(
    "values",
    [
        {"grading_network": {("a-qa-set", "t"): NETWORK}},
        {"storage_class": {("a-qa-set", "t"): "scratch"}},
        {"listed_notes": {"a-qa-set": {"t": "a note"}}},
    ],
)
def test_a_value_for_another_harness_is_refused(swe, values) -> None:
    inputs = generate.SetsInputs(
        mode="x2",
        candidate=swe.candidate,
        task_list=swe.task_list,
        reviewed_at="2026-10-21T00:00:00Z",
        source_commit="a" * 40,
        **values,
    )
    sets = {"a-qa-set": {"set_id": "a-qa-set", "harness": "qa", "grading": {"mode": "qa_runner"}}}
    held = {"a-qa-set": {"tasks": [{"task_id": "t"}]}}
    with pytest.raises(generate.GenerateError, match="a-qa-set/t: a Harbor set's task only"):
        generate._check_task_values(inputs, sets, held, frozenset())
    generate._check_task_values(inputs, sets, held, frozenset({"a-qa-set"}))  # a named set


def test_the_values_are_x2s_only(swe) -> None:
    for values in (
        {"grading_network": ONLINE},
        {"storage_class": {(TB2, "regex-log"): "scratch"}},
        {"listed_notes": {SWE: {KNOWN_ISSUE: "a note"}}},
    ):
        with pytest.raises(generate.GenerateError, match="read in x2 only"):
            generate.generate_sets(
                generate.SetsInputs(
                    mode="x1",
                    candidate=swe.candidate,
                    task_list=swe.task_list,
                    reviewed_at="2026-10-21T00:00:00Z",
                    source_commit="a" * 40,
                    **values,
                )
            )


# --- the two lists of a storage-class task ---------------------------------------------------------

CLASSED = {(TB2, "regex-log"): "scratch"}
UNSET = object()


def _ran_with(monkeypatch, value) -> None:
    """The verified export as if its run spec named ``value`` for its tasks (J5 holds the TDs to
    it: the shared module's tests)."""
    real = generate._Decider.verified_run

    class Ran:
        def __init__(self, run) -> None:
            self._run, self.spec = run, copy.deepcopy(run.spec)
            for task in self.spec["tasks"]:
                task.pop(ss.STORAGE_CLASS_KEY, None)
                if value is not UNSET:
                    task[ss.STORAGE_CLASS_KEY] = value

        def __getattr__(self, name):
            return getattr(self._run, name)

    def verified(self, sha):
        run = real(self, sha)
        return None if run is None else Ran(run)

    monkeypatch.setattr(generate._Decider, "verified_run", verified)


def test_a_storage_class_task_is_excluded_with_it_then_listed_with_it(x2, monkeypatch) -> None:
    fact = {
        "set_id": TB2,
        "match": {"task_id": "regex-log"},
        "reason": "sandbox_restriction",
        "detail": "the verifier's install fills 8 GiB",
        "source": "s",
    }
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    line = runs.line("SR-01", "t1", runs.export("SR-01"))
    failed = _record(TB2, "regex-log", decided_class="failed", reward_micros=0)
    inputs = {"exclusions": [fact], "storage_class": CLASSED, "seeding": [failed]}
    first = runs.run([], **inputs)
    where, entry = _where(first, TB2, "regex-log")
    assert (where, entry["detail"], entry["storage_class"]) == (
        "sandbox_restriction",
        fact["detail"],
        "scratch",
    )
    assert catalog.storage_class_of(_set(first, TB2), "regex-log") == "scratch"
    _ran_with(monkeypatch, "scratch")
    second = runs.run([line], **inputs)
    where, entry = _where(second, TB2, "regex-log")
    assert where == "listed" and entry["storage_class"] == "scratch"
    assert entry["evidence"] == line["evidence"]
    for doc in (first, second):
        validate_catalog(doc)
        others = [
            e
            for item in doc["sets"]
            for e in (*item["tasks"], *item["excluded_tasks"])
            if e["task_id"] != "regex-log"
        ]
        assert others and not any("storage_class" in e for e in others)


@pytest.mark.parametrize(
    ("ran", "reviewed", "listed"),
    [
        ("scratch", "scratch", True),
        (UNSET, None, True),  # neither names one
        (UNSET, "scratch", False),  # the evidence ran by size
        ("scratch", None, False),  # the evidence ran on storage the list will not give it
        ("disk", "scratch", False),
        (None, None, False),
    ],
)
def test_evidence_lists_a_task_only_from_the_same_storage(
    x2,
    monkeypatch,
    ran,
    reviewed,
    listed,
) -> None:
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    line = runs.line("SR-01", "t1", runs.export("SR-01"))
    _ran_with(monkeypatch, ran)
    values = {} if reviewed is None else {(TB2, "regex-log"): reviewed}
    where, _ = _where(runs.run([line], storage_class=values), TB2, "regex-log")
    assert (where == "listed") is listed


def test_a_console_line_never_lists_a_storage_class_task(x2) -> None:
    line = x2.line(TB2, "regex-log")
    assert _where(x2.run(evidence=[line]), TB2, "regex-log")[0] == "listed"
    where, entry = _where(x2.run(evidence=[line], storage_class=CLASSED), TB2, "regex-log")
    assert where == "not_seeded" and entry["storage_class"] == "scratch"


# --- the list's rules -------------------------------------------------------------------------------


def _doc() -> dict:
    doc = copy.deepcopy(load_catalog())
    validate_catalog(doc)
    return doc


def _entry(doc: dict, mode: str) -> tuple[dict, dict]:
    item = next(
        s
        for s in doc["sets"]
        if s["harness"] == "harbor" and s["grading"]["mode"] == mode and s["tasks"]
    )
    return item, item["tasks"][0]


@pytest.mark.parametrize("mode", ["shared", "patch_transfer"])
def test_a_harbor_task_or_exclusion_may_carry_a_storage_class(mode) -> None:
    doc = _doc()
    item, task = _entry(doc, mode)
    task["storage_class"] = "scratch"
    item["excluded_tasks"].append(
        {
            "task_id": "another-task",
            "upstream_reference": None,
            "reason": "sandbox_restriction",
            "detail": "",
            "storage_class": "scratch",
        }
    )
    item["excluded"]["other"] = len(item["excluded_tasks"])
    validate_catalog(doc)
    assert catalog.storage_class_of(item, task["task_id"]) == "scratch"
    assert catalog.storage_class_of(item, "another-task") == "scratch"
    assert catalog.storage_class_of(item, item["tasks"][1]["task_id"]) is None
    assert catalog.storage_class_of(item, "absent") is None
    assert catalog.storage_class_of(None, "absent") is None


@pytest.mark.parametrize("value", [None, "", "tmpfs", "Scratch", 1, True, ["scratch"], {}])
def test_an_unknown_storage_class_is_refused(value) -> None:
    doc = _doc()
    item, task = _entry(doc, "shared")
    task["storage_class"] = value
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)
    # The rule itself, for a caller's own schema and for the verifier's signed entries.
    assert catalog.storage_class_problem(item, task) == "storage_class is one of scratch"
    with pytest.raises(CatalogError, match="one of scratch"):
        catalog.storage_class_of(item, task["task_id"])


@pytest.mark.parametrize("value", [None, "tmpfs"])
@pytest.mark.parametrize("where", ["listed", "excluded"])
def test_the_lists_own_rules_refuse_a_storage_class_without_the_schema(where, value) -> None:
    """``validate_catalog``'s own check, on listed tasks and excluded entries alike: under a schema
    that lets everything through it still refuses."""
    loose = {"type": "object"}
    doc = _doc()
    item, task = _entry(doc, "shared")
    if where == "listed":
        named = task
    else:
        named = {"task_id": "out", "upstream_reference": None, "reason": "oracle_failed"}
        named["detail"] = ""
        item["excluded_tasks"].append(named)
        item["excluded"]["other"] = len(item["excluded_tasks"])
    validate_catalog(doc, schema=loose)
    named["storage_class"] = "scratch"
    validate_catalog(doc, schema=loose)
    named["storage_class"] = value
    with pytest.raises(CatalogError, match=f"task {named['task_id']}: storage_class is one of"):
        validate_catalog(doc, schema=loose)


def test_a_storage_class_only_on_a_harbor_entry_that_names_its_task() -> None:
    doc = _doc()
    item, _ = _entry(doc, "shared")
    unnamed = {
        "task_id": None,
        "upstream_reference": "docker.io/library/x:1",
        "reason": "not_seeded",
        "detail": "",
        "storage_class": "scratch",
    }
    item["excluded_tasks"].append(unnamed)
    item["excluded"]["other"] = len(item["excluded_tasks"])
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)
    assert "names its task" in catalog.storage_class_problem(item, unnamed)
    named = {"task_id": "t", "storage_class": "scratch"}
    assert "Harbor set's task only" in catalog.storage_class_problem({"harness": "qa"}, named)
    doc = _doc()
    _entry(doc, "shared")[0]["storage_class"] = "scratch"  # never a set's
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)


# --- before a list is signed ------------------------------------------------------------------------


def _listed(x2, monkeypatch, tmp_path, **inputs):
    """A list with ``regex-log`` listed from an oracle run whose export is ``<sha256>.tar`` in the
    returned directory; the run's spec names ``inputs["ran"]`` as its class."""
    ran, storage = inputs.pop("ran", UNSET), inputs.pop("storage", None)
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    line = runs.line("SR-01", "t1", runs.export("SR-01"))
    _ran_with(monkeypatch, ran)
    values = {} if storage is None else {(TB2, "regex-log"): storage}
    # The fixture exports ran the runtime's scenario plans, which ``OracleRuns`` puts in the place
    # of a set's own for the generator; the check before signing gets the same.
    ran_plans = generate.expected_plans
    monkeypatch.setattr(
        catalog,
        "expected_plans",
        lambda harness, mode, allow, task=None: ran_plans(harness, mode, allow),
    )
    doc = runs.run([line], storage_class=values)
    assert _where(doc, TB2, "regex-log")[0] == "listed"
    return doc, runs


def _statement_tool():
    spec = importlib.util.spec_from_file_location("statement", REPO_ROOT / "catalog/statement.py")
    assert spec is not None and spec.loader is not None
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


STATEMENT = _statement_tool()


def _problems(doc: dict, exports=None, task_id: str = "regex-log") -> list[str]:
    return [p for p in STATEMENT.reference_run_problems(doc, exports) if f"/{task_id}: " in p]


def test_every_listed_task_needs_a_passing_reference_run_under_its_own_plan(x2) -> None:
    doc = x2.run(evidence=[x2.line(TB2, "regex-log")])
    assert _where(doc, TB2, "regex-log")[0] == "listed" and _problems(doc) == []
    where = f"{TB2}/regex-log: "

    def changed(edit) -> list[str]:
        other = copy.deepcopy(doc)
        edit(_task(_set(other, TB2), "regex-log"), _set(other, TB2))
        return _problems(other)

    assert changed(lambda t, s: t.update(evidence=None)) == [
        where + "listed without a reference run"
    ]
    assert changed(lambda t, s: t["evidence"].update(kind="model")) == [
        where + "listed without a reference run"
    ]
    assert changed(lambda t, s: t["evidence"].update(reward_micros=0)) == [
        where + "its reference run did not pass (reward 0)"
    ]
    plans_text = "had other network plans than the ones this list gives the task"
    assert plans_text in changed(lambda t, s: s["recommended_allow"].pop())[0]
    assert (
        "agent image is not the entry's"
        in changed(
            lambda t, s: t["evidence"]["key"]["agent_image"].update(
                manifest_digest="sha256:" + "0" * 64
            )
        )[0]
    )
    # A storage class needs the run's export, which the key does not speak for.
    assert changed(lambda t, s: t.update(storage_class="scratch")) == [
        where + "storage_class: its reference run is no hosted run with an export"
    ]
    # A set without reference solutions is exempt.
    other = copy.deepcopy(doc)
    _task(_set(other, TB2), "regex-log")["evidence"] = None
    assert _problems(other) == [where + "listed without a reference run"]
    _set(other, TB2)["set_id"] = catalog.SETS_WITHOUT_REFERENCES[0]
    assert _problems(other) == []


def test_a_networked_task_needs_a_run_through_its_hosts_before_signing(swe) -> None:
    inputs = {"exclusions": [FACT], "grading_network": ONLINE}
    doc = swe.run(evidence=[_online_line(swe)], **inputs)
    where = f"{SWE}/{KNOWN_ISSUE}: "
    # The key names the right plans, and no export says that a run had them.
    assert _problems(doc, task_id=KNOWN_ISSUE) == [
        where + "grading_network: its reference run is no hosted run with an export"
    ]
    task = _task(_set(doc, SWE), KNOWN_ISSUE)
    hosts = task["grading_network"]["hosts"]
    for edit in (
        lambda: task.pop("grading_network"),
        lambda: task.update(
            grading_network=dict(NETWORK, hosts=hosts[:1] + [{"host": "z.org", "ports": [443]}])
        ),
    ):
        edit()
        (line,) = _problems(doc, task_id=KNOWN_ISSUE)
        assert "had other network plans" in line
        task["grading_network"] = NETWORK
    task["evidence"]["key"]["bundle_sha256"] = "a" * 64
    assert _problems(doc, task_id=KNOWN_ISSUE) == [
        where + f"grading_network: its reference run's export is needed ({'a' * 64}.tar)"
    ]


@pytest.fixture
def signing(x2, monkeypatch, tmp_path):
    """``(document, exports)``: ``regex-log`` listed from its own oracle run, whose export also holds
    ``train-fasttext``'s passing trial."""
    doc, runs = _listed(x2, monkeypatch, tmp_path)
    assert _problems(doc, runs.bundles) == []
    return doc, runs.bundles


def test_a_key_the_export_does_not_give_is_refused(signing) -> None:
    """A list edited by hand: the entry and its key agree with each other, the run does not."""
    doc, exports = signing

    def edited(edit) -> str:
        other = copy.deepcopy(doc)
        task = _task(_set(other, TB2), "regex-log")
        edit(task, task["evidence"]["key"])
        assert _problems(other) == [] or "export is needed" in _problems(other)[0]
        (line,) = _problems(other, exports)
        return line

    def another_image(task, key) -> None:
        for image in (task["image"], key["agent_image"]):
            image.update(manifest_digest="sha256:" + "1" * 64, build_record_sha256="2" * 64)

    def another_trial(task, key) -> None:
        task["evidence"]["ref"] = "trial:t2"

    not_given = "its evidence key is not the one its export gives"
    assert f"{not_given} (agent_image)" in edited(another_image)
    assert f"{not_given} (tree_sha256)" in edited(lambda t, k: k.update(tree_sha256="0" * 64))
    assert f"{not_given} (runner)" in edited(
        lambda t, k: k.update(runner={"build_record_sha256": "3" * 64})
    )
    assert f"{not_given} (runtime)" in edited(lambda t, k: k["runtime"].update(release_id="r"))
    assert "holds no passing reference trial trial:t2 of the task" in edited(another_trial)
    # Another task's evidence, its key rewritten to this task and its image.
    other = copy.deepcopy(doc)
    task = _task(_set(other, TB2), "regex-log")
    task["evidence"]["ref"] = "trial:t2"
    task["storage_class"] = "scratch"
    assert "holds no passing reference trial" in _problems(other, exports)[0]


def test_a_networked_tasks_offline_run_is_refused(signing, monkeypatch) -> None:
    """The list and the key name the hosts' plan; the run's grader had none."""
    doc, exports = signing
    task = _task(_set(doc, TB2), "regex-log")
    online = {"agent": "a" * 64, "grader": "b" * 64}
    task["grading_network"], task["evidence"]["key"]["plans"] = NETWORK, online
    monkeypatch.setattr(catalog, "expected_plans", lambda *args: online)
    (line,) = _problems(doc, exports)
    assert "its evidence key is not the one its export gives (plans)" in line


def test_without_the_runner_package_an_export_is_refused(signing, monkeypatch) -> None:
    doc, exports = signing
    monkeypatch.setitem(sys.modules, "chutes_sandboxes_runner.evidence", None)
    (line,) = _problems(doc, exports)
    assert "cannot be read here (no chutes_sandboxes_runner)" in line


@pytest.mark.parametrize(
    "change",
    [
        lambda run, trial: run.spec.update(agent="terminus-2"),
        lambda run, trial: run.spec["set"].update(set_id="another-set"),
        lambda run, trial: setattr(type(run), "run_checks_pass", lambda self: False),
        lambda run, trial: setattr(type(trial), "deadline_cut", True),
        lambda run, trial: setattr(type(trial), "complete", False),
        lambda run, trial: setattr(type(trial), "scored_completed", False),
        lambda run, trial: setattr(type(trial), "attempt", 2),
    ],
    ids=["model-run", "another-set", "rules", "cut", "incomplete", "unscored", "attempt-2"],
)
def test_a_run_the_generator_would_not_take_is_refused(signing, monkeypatch, change) -> None:
    from chutes_sandboxes import evidence as ev

    doc, exports = signing
    real = ev.verify_export

    class Trial:
        def __init__(self, trial) -> None:
            self._trial = trial

        def __getattr__(self, name):
            return getattr(self._trial, name)

    class Run:
        def __init__(self, run) -> None:
            self._run, self.spec = run, copy.deepcopy(run.spec)
            self._trials = {name: Trial(trial) for name, trial in run.trials().items()}

        def trials(self):
            return self._trials

        def __getattr__(self, name):
            return getattr(self._run, name)

    def verified(export):
        run = Run(real(export))
        change(run, run.trials()["t1"])
        return run

    monkeypatch.setattr(ev, "verify_export", verified)
    assert "holds no passing reference trial trial:t1 of the task" in _problems(doc, exports)[0]


@pytest.mark.parametrize(
    ("ran", "listed", "why"),
    [
        ("scratch", "scratch", None),
        (UNSET, "scratch", "used storage class None, not the listed scratch"),
        ("scratch", None, "used storage class scratch, not the listed None"),
        ("disk", "scratch", "names an unknown storage class"),
    ],
)
def test_a_storage_class_task_needs_its_runs_export_before_signing(
    x2, monkeypatch, tmp_path, ran, listed, why
) -> None:
    doc, runs = _listed(x2, monkeypatch, tmp_path)
    task = _task(_set(doc, TB2), "regex-log")
    if listed is not None:
        task["storage_class"] = listed
    digest = task["evidence"]["key"]["bundle_sha256"]
    from chutes_sandboxes import evidence as ev

    real = ev.verify_export

    class Ran:
        def __init__(self, run) -> None:
            self._run, self.spec = run, copy.deepcopy(run.spec)
            for item in self.spec["tasks"]:
                item.pop("storage_class", None)
                if ran is not UNSET:
                    item["storage_class"] = ran

        def __getattr__(self, name):
            return getattr(self._run, name)

    monkeypatch.setattr(ev, "verify_export", lambda export: Ran(real(export)))
    found = _problems(doc, runs.bundles)
    assert found == [] if why is None else why in found[0]
    # An export that is another one, or holds no such passing trial.
    if why is None:
        task["evidence"]["ref"] = "trial:another"
        assert "holds no passing reference trial" in _problems(doc, runs.bundles)[0]
        (tmp_path / f"{digest}.tar").write_bytes(b"not a tar" * 100)
        assert "does not verify" in _problems(doc, tmp_path)[0]


def test_the_signing_tool_refuses_a_list_with_an_unproven_task(
    x2, monkeypatch, tmp_path, capsys
) -> None:
    tool = STATEMENT
    committed = load_catalog()
    path = tmp_path / "sets.json"
    path.write_text(json.dumps(committed))
    assert tool.main(["check", "--file", str(path)]) == 0
    listed = next(t for s in committed["sets"] for t in s["tasks"])
    listed["evidence"] = None
    path.write_text(json.dumps(committed))
    out = tmp_path / "payload.json"
    base = ["--file", str(path), "--environment", "vms", "--audience", "https://vms.chutes.ai"]
    window = ["--sequence", "15", "--lifetime-days", "90", "--out", str(out)]
    for argv in (
        ["check", "--file", str(path)],
        ["payload", *base, *window, "--request-out", str(tmp_path / "request.txt")],
    ):
        assert tool.main(argv) == 1
        err = capsys.readouterr().err
        assert "1 listed tasks without a passing reference run" in err
        assert f"{listed['task_id']}: listed without a reference run" in err
    assert not out.exists()


def test_a_candidate_never_carries_either_value(x2) -> None:
    for key, value in (("storage_class", "scratch"), ("grading_network", NETWORK)):
        doc = copy.deepcopy(x2.candidate)
        validate_candidate(doc)
        _set(doc, SWE)["tasks"][0][key] = value
        with pytest.raises(jsonschema.ValidationError):
            validate_candidate(doc)


def test_the_names_are_the_shared_modules() -> None:
    assert (catalog.STORAGE_CLASS, catalog.STORAGE_CLASSES) == (
        ss.STORAGE_CLASS_KEY,
        ss.STORAGE_CLASSES,
    )
    schema = json.loads((REPO_ROOT / "catalog/sets.schema.json").read_text())
    assert tuple(schema["$defs"]["storage_class"]["enum"]) == ss.STORAGE_CLASSES
