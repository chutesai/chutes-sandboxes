"""``catalog/generate.py sets --mode x1|x2``.

X1 runs on the committed inputs under ``tests/fixtures/catalog/x1/`` (the installed catalog X0,
a candidate catalog that adds the new TB2 source task ``train-fasttext`` and a rebuild of
``regex-log``, and their record files) and must reproduce ``tests/fixtures/catalog/x1-parity.json``
byte for byte; the sandbox API keeps a byte copy of that fixture and runs its ``check`` on it.
X2 runs on the same candidate with every TB2 image registered, synthetic evidence lines, trial
records and build ledgers; oracle-run lines list only from SL-20 exports the shared evaluator
accepts, written from the signed seed-run fixtures (``tests/fakes/bundle.py``). Hosted passes
are verified from exports too: the seed-run
fixtures, and the attested, end-to-end encrypted run of client 0.4.5's R7 tests
(``tests/fakes/e2ee_run.py``).
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_sandboxes_builder.record import make_record
from chutes_sandboxes_runner import evidence as ev
from chutes_sandboxes_runner.evidence import EVIDENCE_SCHEMA, record_line

from chutes_sandboxes import plans
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.catalog import EXCLUSION_REASONS, validate_catalog
from tests.conftest import REPO_ROOT
from tests.fakes import bundle, e2ee_run
from tests.fakes import evidence_v2 as e2
from tests.fakes import evidence_v3 as e3


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / f"catalog/{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


generate = _load("generate")

X1_DIR = REPO_ROOT / "tests/fixtures/catalog/x1"
X1_PARITY = REPO_ROOT / "tests/fixtures/catalog/x1-parity.json"
EXCLUSIONS = REPO_ROOT / "catalog/exclusions.json"


def facts_for(candidate: Path, directory: Path) -> Path:
    """The committed facts file as a run over ``candidate`` takes it: its per-task values
    (``grading_network``, ``grading_unanswered``, ``storage_class``, ``security_profile``,
    ``listed_notes``) name candidate
    tasks only, and the fixture catalogs hold a few tasks of each set."""
    held = {
        (item["set_id"], task["task_id"])
        for item in json.loads(candidate.read_text())["sets"]
        for task in item["tasks"]
    }
    doc = json.loads(EXCLUSIONS.read_text())
    for name in ("grading_network", "grading_unanswered", "storage_class", "security_profile"):
        doc[name] = [e for e in doc[name] if (e["set_id"], e["task_id"]) in held]
    kept = {
        set_id: {task: text for task, text in tasks.items() if (set_id, task) in held}
        for set_id, tasks in doc["listed_notes"].items()
    }
    doc["listed_notes"] = {set_id: tasks for set_id, tasks in kept.items() if tasks}
    path = directory / "facts.json"
    path.write_text(json.dumps(doc))
    return path


REVIEWED_AT = "2026-10-13T00:00:00Z"
SOURCE_COMMIT = "cb1a77c7cf21c00c76a360b84bd7c4ad5d4cb62f"
TB2, SWE = ("terminal-bench-2", "swebench-verified")
KNOWN_ISSUE = "astropy__astropy-8872"
# The 9 TB2 tasks the builder's leak check refuses.
LEAK_TASKS = (
    "break-filter-js-from-html",
    "circuit-fibsqrt",
    "large-scale-text-editing",
    "overfull-hbox",
    "portfolio-optimization",
    "pytorch-model-recovery",
    "schemelike-metacircular-eval",
    "tune-mjcf",
    "write-compressor",
)
# Pin set v2: one release per TEE, the fields the generator's cohort reads.
PIN_SET = (
    json.dumps(
        {
            "schema": "chutes.sandbox-pin-set.v2",
            "releases": [
                {
                    "tee_type": "tdx",
                    "release_id": "r2",
                    "pins": [{"measurement_name": "cpu-r2"}, {"measurement_name": "cpu-r2-alt"}],
                },
                {
                    "tee_type": "sev-snp",
                    "release_id": "s1",
                    "pins": [{"measurement_name": "cpu-snp-s1"}],
                },
            ],
        }
    )
    + "\n"
).encode()
RUNTIME = {
    "release_id": "r2",
    "measurement_name": "cpu-r2",
    "pin_set_sha256": hashlib.sha256(PIN_SET).hexdigest(),
    "tee_type": "tdx",
}
SNP_RUNTIME = dict(RUNTIME, release_id="s1", measurement_name="cpu-snp-s1", tee_type="sev-snp")
RUNNER_SHA = "9" * 64
FULL = 1_000_000


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _set(doc: dict, set_id: str) -> dict:
    return next(item for item in doc["sets"] if item["set_id"] == set_id)


def _task(item: dict, task_id: str) -> dict:
    return next(task for task in item["tasks"] if task["task_id"] == task_id)


def _where(doc: dict, set_id: str, task_id: str) -> tuple[str, dict]:
    item = _set(doc, set_id)
    for task in item["tasks"]:
        if task["task_id"] == task_id:
            return "listed", task
    for entry in item["excluded_tasks"]:
        if entry["task_id"] == task_id:
            return entry["reason"], entry
    raise AssertionError(f"{set_id}/{task_id} is in neither list")


def _assert_every_task_once(doc: dict, candidate: dict) -> None:
    for cset in candidate["sets"]:
        item = _set(doc, cset["set_id"])
        have = [t["task_id"] for t in item["tasks"]] + [
            e["task_id"] for e in item["excluded_tasks"]
        ]
        assert sorted(have) == sorted(t["task_id"] for t in cset["tasks"])
        assert len(have) == len(set(have))
        assert item["excluded"]["other"] == len(item["excluded_tasks"])


def _x1_argv(out: Path, *extra: str, candidate: Path | None = None) -> list[str]:
    candidate = candidate or X1_DIR / "candidate.json"
    return [
        "sets",
        "--mode",
        "x1",
        "--candidate",
        str(candidate),
        "--candidate-sha256",
        _sha(candidate),
        "--task-list",
        str(X1_DIR / "installed.json"),
        "--task-list-sha256",
        _sha(X1_DIR / "installed.json"),
        "--reviewed-at",
        REVIEWED_AT,
        "--source-commit",
        SOURCE_COMMIT,
        "--records",
        str(X1_DIR / "records"),
        "--out",
        str(out),
        *extra,
    ]


@pytest.fixture
def installed() -> dict:
    return json.loads((X1_DIR / "installed.json").read_text())


@pytest.fixture
def candidate() -> dict:
    return json.loads((X1_DIR / "candidate.json").read_text())


@pytest.fixture
def x1doc(tmp_path) -> dict:
    out = tmp_path / "x1.json"
    assert generate.main(_x1_argv(out)) == 0
    return json.loads(out.read_text())


# --------------------------------------------------------------------------------- catalog X1


def test_x1_parity_fixture_is_the_generators_output(tmp_path, capsys) -> None:
    """The parity fixture the sandbox API copies is the generator's X1 output from committed
    inputs; identical inputs give identical bytes."""
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    assert generate.main(_x1_argv(first)) == 0
    assert capsys.readouterr().out == f"ok {_sha(first)} {first}\n"
    assert generate.main(_x1_argv(second)) == 0
    assert first.read_bytes() == second.read_bytes() == X1_PARITY.read_bytes()
    validate_catalog(json.loads(X1_PARITY.read_text()))


def test_x1_harbor_sets_copy_the_installed_entries_byte_for_byte(x1doc, installed, candidate):
    _assert_every_task_once(x1doc, candidate)
    for set_id in (SWE, TB2):
        mine, theirs = _set(x1doc, set_id), _set(installed, set_id)
        assert [json.dumps(t) for t in mine["tasks"]] == [json.dumps(t) for t in theirs["tasks"]]
        for field in ("status", "recommended_allow", "grading_hosts", "grading", "harness"):
            assert mine[field] == theirs[field]
    # The three entries with records and model evidence stay as installed.
    for task_id in ("log-summary-date-ranges", "openssl-selfsigned-cert", "regex-log"):
        assert _where(x1doc, TB2, task_id)[1] == _task(_set(installed, TB2), task_id)
    for set_id, task_id in (
        (TB2, "train-fasttext"),
        (TB2, "chess-best-move"),
        (SWE, "astropy__astropy-12907"),
    ):
        reason, entry = _where(x1doc, set_id, task_id)
        assert (reason, entry["detail"]) == ("not_seeded", "X1 interim; listed at X2")


def test_missing_or_unknown_mode_is_a_usage_error(tmp_path, capsys) -> None:
    out = tmp_path / "out.json"
    argv = _x1_argv(out)
    without = argv[:1] + argv[3:]
    for bad in (without, argv[:2] + ["x3"] + argv[3:]):
        with pytest.raises(SystemExit) as info:
            generate.main(bad)
        assert info.value.code == 2
    assert "--mode" in capsys.readouterr().err
    assert not out.exists()


def test_a_wrong_input_pin_writes_nothing(tmp_path, capsys) -> None:
    out = tmp_path / "out.json"
    argv = _x1_argv(out)
    argv[argv.index("--candidate-sha256") + 1] = "0" * 64
    assert generate.main(argv) == 1
    assert capsys.readouterr().err.startswith("refused: ")
    assert not out.exists()


def _tb2_record(task_id: str, *, set_id: str = TB2, variant: str = "agent_ready") -> dict:
    return make_record(
        set_id=set_id,
        task_id=task_id,
        variant=variant,
        source={"repository": "r", "commit": "a" * 40, "path": task_id, "tree_sha256": _h(task_id)},
        recipe_sha256=_h("recipe"),
        manifest_digest="sha256:" + _h(f"{set_id}/{task_id}/{variant}"),
        config_digest="sha256:" + _h("config"),
        uncompressed_bytes=1,
        vm="sbx-tb-1",
        started_at=REVIEWED_AT,
        ended_at=REVIEWED_AT,
        commit=SOURCE_COMMIT,
        mirror="198.51.100.10:5002",
    )


# --------------------------------------------------------------------------------- catalog X2


class X2:
    """The fixture candidate with every TB2 task built (and the 9 leak tasks added), two SWE
    tasks with both images, and one recorded Harbor known issue."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        cand = json.loads((X1_DIR / "candidate.json").read_text())
        self.records: dict[str, dict] = {}
        harbor = _set(cand, TB2)
        for task_id in LEAK_TASKS:
            harbor["tasks"].append(
                {
                    "task_id": task_id,
                    "path": task_id,
                    "tree_sha256": _h(f"tree:{task_id}"),
                    "tests_tree_sha256": _h(f"tests:{task_id}"),
                    "docker_image": f"alexgshaw/{task_id}:20251031",
                    "images": {"agent_ready": None, "grader_ready": None},
                }
            )
        for task in harbor["tasks"]:
            if task["task_id"] not in LEAK_TASKS:
                task["images"]["agent_ready"] = self.build(TB2, task["task_id"], "agent_ready")
        swe = _set(cand, SWE)
        swe["tasks"].append(
            {
                "task_id": KNOWN_ISSUE,
                "path": f"datasets/swebench-verified/{KNOWN_ISSUE}",
                "tree_sha256": _h(f"tree:{KNOWN_ISSUE}"),
                "tests_tree_sha256": _h(f"tests:{KNOWN_ISSUE}"),
                "docker_image": None,
                "images": {"agent_ready": None, "grader_ready": None},
                "has_install_step": True,
            }
        )
        for task in swe["tasks"]:
            if task["task_id"] in ("pytest-dev__pytest-5809", KNOWN_ISSUE):
                for variant in ("agent_ready", "grader_ready"):
                    task["images"][variant] = self.build(SWE, task["task_id"], variant)
        self.candidate = cand
        self.task_list = json.loads((X1_DIR / "installed.json").read_text())
        self.allow: dict[str, list] = {}

    def build(self, set_id: str, task_id: str, variant: str) -> dict:
        sha = _h(f"record:{set_id}/{task_id}/{variant}")
        self.records[sha] = {"set_id": set_id, "task_id": task_id, "variant": variant}
        return {
            "kind": "build",
            "repository": f"sandbox/tasks/{set_id}/{task_id}/{variant}",
            "manifest_digest": "sha256:" + _h(f"digest:{set_id}/{task_id}/{variant}"),
            "build_record_sha256": sha,
        }

    def allow_for(self, set_id: str) -> list:
        return self.allow.get(set_id, _set(self.candidate, set_id)["recommended_allow"])

    def key(self, set_id: str, task_id: str, *, allow: list | None = None, **changes) -> dict:
        cset = _set(self.candidate, set_id)
        task = _task(cset, task_id)
        rules = self.allow_for(set_id) if allow is None else allow
        mode = cset["grading_mode"]
        grader = None
        if mode == "patch_transfer":
            grader = plans.plan_sha256(plans.hosted_plan("harbor", "grader", mode, rules))
        key = {
            "task_id": task_id,
            "tree_sha256": task["tree_sha256"],
            "agent_image": task["images"]["agent_ready"],
            "grader_image": task["images"]["grader_ready"],
            "runtime": dict(RUNTIME),
            "plans": {
                "agent": plans.plan_sha256(
                    plans.hosted_plan(cset["harness"], "agent", mode, rules)
                ),
                "grader": grader,
            },
            "runner": None,
            "bundle_sha256": None,
        }
        key.update(changes)
        return key

    def line(
        self,
        set_id: str,
        task_id: str,
        *,
        ref: str | None = None,
        mode: str = "console",
        reward: int = FULL,
        observed_at: str = "2026-10-20T00:00:00Z",
        key: dict | None = None,
        **changes,
    ) -> dict:
        return {
            "schema": EVIDENCE_SCHEMA,
            "sweep": "accepting",
            "mode": mode,
            "evidence": {
                "kind": "oracle",
                "ref": ref or f"sandbox:sbx-{set_id}-{task_id}",
                "reward_micros": reward,
                "observed_at": observed_at,
                "key": key or self.key(set_id, task_id, **changes),
            },
        }

    def run(self, **inputs) -> dict:
        inputs.setdefault("cohort", generate.Cohort.from_bytes(PIN_SET))
        doc = generate.generate_sets(
            generate.SetsInputs(
                mode="x2",
                candidate=self.candidate,
                task_list=self.task_list,
                reviewed_at=REVIEWED_AT,
                source_commit=SOURCE_COMMIT,
                records=self.records,
                allow=self.allow,
                **inputs,
            )
        )
        _assert_every_task_once(doc, self.candidate)
        return doc


def _record(set_id: str, task_id: str, outcome: str = "finished", **fields) -> dict:
    fields.setdefault("ref", f"sandbox:sbx-{set_id}-{task_id}")
    return record_line(
        "accepting", "console", set_id=set_id, task_id=task_id, outcome=outcome, **fields
    )


@pytest.fixture
def x2(tmp_path) -> X2:
    return X2(tmp_path)


def _accept_passes(monkeypatch) -> None:
    """Hosted passes are verified from their exports (``hosted_pass_ok``, tested below, on an
    attested E2EE run's export too). These tests of what an
    accepted pass does to the listing of a set accept every pass, so that their fixtures need no
    export."""
    monkeypatch.setattr(generate._Decider, "hosted_pass_ok", lambda self, set_id, entry: (True, ""))


def test_x2_lists_from_a_matching_accepting_line(x2, monkeypatch) -> None:
    _accept_passes(monkeypatch)
    line = x2.line(TB2, "regex-log")
    doc = x2.run(evidence=[line])
    where, task = _where(doc, TB2, "regex-log")
    assert where == "listed"
    assert task["evidence"] == line["evidence"]  # the inner object only; no sweep, no wrapper
    assert (
        task["image"]["build_record_sha256"]
        == line["evidence"]["key"]["agent_image"]["build_record_sha256"]
    )
    assert task["image"]["upstream_reference"] == "docker.io/alexgshaw/regex-log:20251031"
    assert _where(doc, TB2, "fix-git")[1]["detail"] == "no accepting-sweep evidence"
    assert _set(doc, TB2)["status"] == "in_progress"
    hosted = {
        "task_id": "regex-log",
        "evidence": {
            "kind": "model",
            "ref": "r",
            "reward_micros": FULL,
            "observed_at": REVIEWED_AT,
        },
        "bundle_sha256": "e" * 64,
    }
    assert _set(x2.run(evidence=[line], hosted_pass={TB2: hosted}), TB2)["status"] == "listed"
    validate_catalog(doc)


def _stale(x2: X2) -> dict:
    image = dict(x2.key(TB2, "regex-log")["agent_image"])
    image.update(build_record_sha256=_h("older record"), manifest_digest="sha256:" + _h("older"))
    return {"agent_image": image}


@pytest.mark.parametrize(
    "case",
    [
        "stale-image",
        "wrong-grader",
        "changed-plan",
        "other-cohort",
        "other-measurement",
        "other-tee",
        "no-tee",
        "snp-measurement-on-tdx",
        "another-tasks-tree",
    ],
)
def test_x2_a_key_that_differs_in_any_field_is_not_seeded(x2, case) -> None:
    """An older record, another grader record, R0's plans when R1 is listed, another
    runtime cohort, or another task's tree never lists the task."""
    set_id, task_id = TB2, "regex-log"
    if case == "stale-image":
        changes = _stale(x2)
    elif case == "wrong-grader":
        set_id, task_id = SWE, "pytest-dev__pytest-5809"
        grader = dict(
            x2.key(set_id, task_id)["grader_image"], build_record_sha256=_h("other grader")
        )
        changes = {"grader_image": grader}
    elif case == "changed-plan":
        r0 = list(_set(x2.candidate, TB2)["recommended_allow"])
        x2.allow[TB2] = r0 + [{"host": "example.org", "ports": [443]}]  # the reviewed R1
        changes = {"allow": r0}
    elif case == "other-cohort":
        changes = {
            "runtime": {
                "release_id": "r1",
                "measurement_name": "cpu-r1",
                "pin_set_sha256": _h("r1 pins"),
            }
        }
    elif case == "other-measurement":
        changes = {"runtime": dict(RUNTIME, measurement_name="cpu-r3")}
    elif case == "other-tee":  # the TDX release named as an SEV-SNP TD's
        changes = {"runtime": dict(RUNTIME, tee_type="sev-snp")}
    elif case == "no-tee":
        changes = {"runtime": {k: v for k, v in RUNTIME.items() if k != "tee_type"}}
    elif case == "snp-measurement-on-tdx":  # another TEE's measurement under the TDX release
        changes = {"runtime": dict(RUNTIME, measurement_name="cpu-snp-s1")}
    else:
        changes = {"tree_sha256": _task(_set(x2.candidate, TB2), "fix-git")["tree_sha256"]}
    install = [
        _record(
            SWE,
            "pytest-dev__pytest-5809",
            decided_class="completed",
            reward_micros=FULL,
            has_install_step=True,
            install_record={"exit_code": 0, "timed_out": False},
        )
    ]
    listed = x2.run(evidence=[x2.line(set_id, task_id)], seeding=install)
    assert _where(listed, set_id, task_id)[0] == "listed"  # the unchanged key lists
    doc = x2.run(evidence=[x2.line(set_id, task_id, **changes)], seeding=install)
    reason, entry = _where(doc, set_id, task_id)
    assert (reason, entry["detail"]) == (
        "not_seeded",
        "no accepting evidence whose key matches the listed entry",
    )


@pytest.mark.parametrize(
    "install, listed",
    [
        ({"exit_code": 0, "timed_out": False}, True),
        ({"exit_code": 1, "timed_out": False}, False),
        ({"exit_code": None, "timed_out": True}, False),
    ],
)
def test_x2_the_grader_install_exec_must_exit_0(x2, install, listed) -> None:
    """Reward 1,000,000 with a failed or timed-out install exec is install_offline_failed,
    whatever the reward."""
    task_id = "pytest-dev__pytest-5809"
    record = _record(
        SWE,
        task_id,
        decided_class="completed",
        reward_micros=FULL,
        has_install_step=True,
        install_record=install,
    )
    doc = x2.run(evidence=[x2.line(SWE, task_id)], seeding=[record])
    assert _where(doc, SWE, task_id)[0] == ("listed" if listed else "install_offline_failed")
    # Without the trial's install record a patch-transfer line is not support.
    assert _where(x2.run(evidence=[x2.line(SWE, task_id)]), SWE, task_id)[0] == "not_seeded"


@pytest.mark.parametrize(
    "install",
    [None, {"exit_code": 1, "timed_out": False}, {"exit_code": None, "timed_out": True}],
    ids=["no-install-record", "failed", "timed-out"],
)
def test_x2_the_install_requirement_comes_from_the_candidate_not_the_evidence(x2, install):
    """The candidate entry says the task's test.sh has an install step; a record claiming none, at
    reward 1,000,000, is not support whatever its install evidence. A task whose pinned test.sh has
    none lists without an install record."""
    task_id = "pytest-dev__pytest-5809"
    assert _task(_set(x2.candidate, SWE), task_id)["has_install_step"] is True
    record = _record(
        SWE,
        task_id,
        decided_class="completed",
        reward_micros=FULL,
        has_install_step=False,
        install_record=install,
    )
    doc = x2.run(evidence=[x2.line(SWE, task_id)], seeding=[record])
    assert _where(doc, SWE, task_id)[0] == "install_offline_failed"
    _task(_set(x2.candidate, SWE), task_id)["has_install_step"] = False
    doc = x2.run(evidence=[x2.line(SWE, task_id)], seeding=[record])
    assert _where(doc, SWE, task_id)[0] == "listed"


@pytest.mark.parametrize(
    "grading, agent, reason",
    [
        ([{"host": "example.org", "port": 443}], [], "grading_host_denied"),
        ([{"host": "pypi.org", "port": 443}], [], "oracle_failed"),  # in the final R
        ([], [{"host": "example.org", "port": 443}], "oracle_host_not_folded"),
        (
            [{"host": "example.org", "port": 443}],
            [{"host": "example.net", "port": 80}],
            "grading_host_denied",
        ),
    ],
)
def test_x2_denied_names_outside_the_final_r(x2, grading, agent, reason) -> None:
    record = _record(
        TB2,
        "regex-log",
        decided_class="failed",
        reward_micros=0,
        grading_denied=grading,
        agent_denied=agent,
    )
    assert _where(x2.run(seeding=[record]), TB2, "regex-log")[0] == reason


def test_x2_reasons_from_build_ledgers_and_the_reviewed_facts(x2, tmp_path) -> None:
    ledger = tmp_path / "tb2-ledger.jsonl"
    lines = [
        {
            "event": "task_refused",
            "task_id": task,
            "variant": "agent_ready",
            "class": "refused",
            "reason": "leak check: tests/x found in the image",
        }
        for task in LEAK_TASKS
    ]
    lines.append({"event": "task_refused", "task_id": "fix-git", "reason": "build_failed: exit 1"})
    lines.append({"event": "task_refused", "task_id": "fix-git", "reason": "leak check: tests/y"})
    lines.append(
        {
            "event": "task_refused",
            "task_id": "sqlite-db-truncate",
            "class": "refused",
            "reason": "image_too_large: over a batch's 64 GiB",
        }
    )
    lines.append(
        {"event": "task_refused", "task_id": "prove-plus-comm", "reason": "build_failed: exit 2"}
    )
    lines.append({"event": "batch_done", "task_id": "regex-log"})
    ledger.write_text("".join(json.dumps(line) + "\n" for line in lines))
    facts = generate.load_exclusions(EXCLUSIONS, _sha(EXCLUSIONS))
    # The known issue's tests fail after its install exec exits 0 (its entry has an install step).
    failed = _record(
        SWE,
        KNOWN_ISSUE,
        decided_class="failed",
        reward_micros=0,
        has_install_step=True,
        install_record={"exit_code": 0, "timed_out": False},
    )
    doc = x2.run(
        build_outcomes=generate.load_build_outcomes([f"{TB2}={ledger}"]),
        exclusions=facts,
        evidence=[x2.line(TB2, "prove-plus-comm")],
        seeding=[failed],
    )
    assert {_where(doc, TB2, task)[0] for task in LEAK_TASKS} == {"leak_check_refused"}
    assert _where(doc, TB2, "fix-git")[0] == "leak_check_refused"  # precedence over build_failed
    assert _where(doc, TB2, "sqlite-db-truncate")[0] == "image_too_large"
    assert _where(doc, TB2, "prove-plus-comm")[0] == "build_failed"  # evidence does not override
    issue = _where(doc, SWE, KNOWN_ISSUE)
    assert issue[0] == "upstream_known_oracle_issue" and "known issue" in issue[1]["detail"]
    note = _set(doc, TB2)["source"]["note"]
    assert "leak_check_refused 10" in note and note.endswith("see excluded_tasks).")
    # A known issue that does not fail as recorded is just not seeded.
    assert _where(x2.run(exclusions=facts), SWE, KNOWN_ISSUE)[0] == "not_seeded"


def test_the_reviewed_facts_file_holds_facts_only(tmp_path) -> None:
    facts = generate.load_exclusions(EXCLUSIONS, _sha(EXCLUSIONS))
    assert sorted({fact["reason"] for fact in facts}) == [
        "gpu_required",
        "grading_host_denied",
        "grading_needs_network",
        "image_too_large",
        "multi_container",
        "sandbox_restriction",
        "upstream_drift",
        "upstream_known_oracle_issue",
    ]
    # Terminal-Bench-Science's 5 multi_container tasks (test_bench_tbsci); DeepSWE's 4 and
    # Terminal-Bench-Science's 7 facts from their reference-solution runs (test_bench_int2), the
    # first sandbox_restriction facts; CWE-bench's 9 sandbox_restriction facts from its console
    # admission. Terminal-Bench 2.1's 2 (storage). Terminal-Bench 3.0/4.0/4.1's 5
    # sandbox_restriction facts.
    assert len(facts) == 22 + 44 + 6 + 33 + 5 + 5 + 4 + 7 + 9 + 2 + 5
    # The reference-solution runs: SWE-bench Multilingual 6 (three tests calling live hosts, three
    # images over the sandbox's storage) and NL2Repo-Bench 27 (references below the full count,
    # tests calling hosts).
    bench = [
        f for f in facts if f["set_id"] in ("swebench-multilingual", "nl2repo-bench", "cwe-bench-2")
    ]
    assert sorted({(f["set_id"], f["reason"]) for f in bench}) == [
        ("cwe-bench-2", "grading_needs_network"),
        ("cwe-bench-2", "image_too_large"),
        ("cwe-bench-2", "sandbox_restriction"),
        ("nl2repo-bench", "grading_needs_network"),
        ("nl2repo-bench", "upstream_known_oracle_issue"),
        ("swebench-multilingual", "grading_needs_network"),
        ("swebench-multilingual", "image_too_large"),
    ]
    assert len(bench) == 47 and all(set(f["match"]) == {"task_id"} for f in bench)
    # The Terminal-Bench 3.0/4.0/4.1 tasks a sandbox cannot host by their shape, by task id, as
    # catalog/tb34_data.py classifies them from the pinned trees (test_tb34 checks the match).
    tb34 = [
        f for f in facts if f["set_id"].startswith("terminal-bench-") and f["set_id"][15] in "34"
    ]
    shape = [f for f in tb34 if f["reason"] in ("multi_container", "gpu_required")]
    assert len(shape) == 44 and len(tb34) == 55
    # The reference-solution runs: an upstream data drift, an image over the standard sandbox's
    # storage and a file too large to leave a sandbox, in each of the three sets; two graders of
    # 4.1 that need what a sandbox does not allow.
    assert sorted({(f["match"]["task_id"], f["reason"]) for f in tb34 if f not in shape}) == [
        ("distributed-dedup", "sandbox_restriction"),
        ("mp-checkpoint-consolidation", "sandbox_restriction"),
        ("protein-autointerp-disulfide", "upstream_drift"),
        ("takens-embedding-lean", "image_too_large"),
        ("vba-userform-port", "sandbox_restriction"),
    ]
    assert all(set(f["match"]) == {"task_id"} for f in tb34)
    # No Go-modules facts. The six SWE-bench Pro V2 tasks whose test.sh
    # resolves Go modules online at grading are built with their module graphs prefetched
    # (grader_ready.swebench_pro version 2) instead of being excluded.
    network = [f for f in facts if f["reason"] == "grading_host_denied"]
    assert not [f for f in facts if f["source"].startswith("scaleapi/SWE-bench_Pro-os@")]
    # The oracle failures found at the pin beside Harbor's recorded ones: a fourth upstream oracle
    # failure, and the four requests tasks, which fail even networked (httpbin.org's certificate
    # fails requests' bundled CA list), so they are upstream oracle issues.
    at_pin = "oracle runs at the pin, offline and with the network"
    found = [f for f in facts if f["source"] == at_pin]
    assert sorted((f["set_id"], f["match"]["task_id"], f["reason"]) for f in found) == [
        ("swebench-verified", "astropy__astropy-13398", "upstream_known_oracle_issue"),
        *(
            ("swebench-verified", f"psf__requests-{n}", "upstream_known_oracle_issue")
            for n in (1724, 1766, 1921, 2317)
        ),
    ]
    # The 4 tasks whose tests call a live host at grading and that have no reviewed hosts (the
    # five swebench-verified ones that have them are grading_needs_network: test_task_values).
    assert sorted((f["set_id"], f["match"]["task_id"]) for f in network) == sorted(
        [
            *(
                ("swebench-pro-v2", task_id)
                for task_id in (
                    "instance_flipt-io__flipt-5aef5a14890aa145c22d864a834694bae3a6f112",
                    "instance_NodeBB__NodeBB-76c6e30282906ac664f2c9278fc90999b27b1f48-"
                    "vd59a5728dfc977f44533186ace531248c2917516",
                    "instance_internetarchive__openlibrary-3f7db6bbbcc7c418b3db72d157c6aed1d45b2ccf"
                    "-v430f20c722405e462d9ef44dee7d34c41e76fe7a",
                    "instance_internetarchive__openlibrary-8a9d9d323dfcf2a5b4f38d70b1108b030b20ebf3"
                    "-v13642507b4fc1f8d234172bf8129942da2c2ca26",
                )
            ),
        ]
    )
    assert len(network) == 4
    for fact in network:
        assert set(fact["match"]) == {"task_id"} and len(fact["detail"]) <= 256
    # The reviewed set notes the file carries beside its facts (load_set_notes).
    notes = generate.load_set_notes(EXCLUSIONS, _sha(EXCLUSIONS))
    assert sorted(notes) == [
        "automationbench-public",
        "cwe-bench-2",
        "deepswe-1-1",
        "gpqa",
        "nl2repo-bench",
        "swebench-multilingual",
        "swebench-pro-v2",
        "swebench-verified",
        "terminal-bench-2",
        "terminal-bench-2-1",
        "terminal-bench-3",
        "terminal-bench-4",
        "terminal-bench-4-1",
        "terminal-bench-science",
    ]  # the added sets' notes; GPQA's attribution (a QA set)
    with pytest.raises(generate.GenerateError, match="sha256"):
        generate.load_exclusions(EXCLUSIONS, "0" * 64)
    doc = json.loads(EXCLUSIONS.read_text())
    doc["facts"][0]["reason"] = "oracle_failed"
    bad = tmp_path / "exclusions.json"
    bad.write_text(json.dumps(doc))
    with pytest.raises(generate.GenerateError, match="derived from outcomes only"):
        generate.load_exclusions(bad, _sha(bad))


# ---------------------------------------------------------------- the reviewed set notes


def _facts_with_notes(tmp_path: Path, notes) -> Path:
    """The fixture candidate's facts file (``facts_for``) with ``set_notes`` replaced (``None``:
    without it)."""
    doc = json.loads(facts_for(X1_DIR / "candidate.json", tmp_path).read_text())
    doc.pop("set_notes")
    if notes is not None:
        doc["set_notes"] = notes
    path = tmp_path / "exclusions-notes.json"
    path.write_text(json.dumps(doc))
    return path


def test_set_notes_are_pinned_with_the_facts_file_and_bounded(tmp_path) -> None:
    cap = generate.SET_NOTE_MAX
    # Derived from the 18 reasons (multi_container and gpu_required included).
    assert cap == 492
    committed = generate.load_set_notes(EXCLUSIONS, _sha(EXCLUSIONS))
    assert all(1 <= len(text.strip()) <= len(text) <= cap for text in committed.values())
    with pytest.raises(generate.GenerateError, match="sha256"):
        generate.load_set_notes(EXCLUSIONS, "0" * 64)
    path = _facts_with_notes(tmp_path, None)  # a facts file without notes (sequence 5's form)
    assert generate.load_set_notes(path, _sha(path)) == {}
    path = _facts_with_notes(tmp_path, {TB2: "x" * cap})
    assert generate.load_set_notes(path, _sha(path)) == {TB2: "x" * cap}
    facts = generate.load_exclusions(EXCLUSIONS, _sha(EXCLUSIONS))
    assert generate.load_exclusions(path, _sha(path)) == facts  # the facts load as before
    for bad in ("x" * (cap + 1), "", "   ", 7, None):
        path = _facts_with_notes(tmp_path, {TB2: bad})
        with pytest.raises(generate.GenerateError, match=f"1 to {cap} characters"):
            generate.load_set_notes(path, _sha(path))
    path = _facts_with_notes(tmp_path, [TB2, "text"])
    with pytest.raises(generate.GenerateError, match=re.escape("set_notes is {set_id: text}")):
        generate.load_set_notes(path, _sha(path))


def test_a_noted_sets_note_stays_under_1024_with_worst_case_counts() -> None:
    """The cap keeps a noted set's note under the note limit (1,024) whatever its counts: every
    exclusion reason present with a two-digit count, and the committed note or one at the cap."""
    notes = generate.load_set_notes(EXCLUSIONS, _sha(EXCLUSIONS))
    excluded = [{"reason": reason} for reason in EXCLUSION_REASONS for _ in range(10)]
    for set_id, text in notes.items():
        item = {"harness": "harbor", "set_id": set_id, "source": {"pin": "6" * 40}}
        base = generate._note_base(item, "x2")
        # Each set's cap is its own (``set_note_max``: a longer id, a no-reference
        # note first).
        for reviewed in (text, "x" * generate.set_note_max(set_id)):
            extra = generate._extra_note(set_id, {set_id: reviewed})
            note = generate._set_note(base, 99, excluded, extra)
            assert len(note) < 1024 and note.endswith("; see excluded_tasks). " + extra)


def test_the_note_cap_is_derived_from_the_exclusion_reasons() -> None:
    """The cap is the note limit less the longest note before the reviewed
    text, a Harbor set id of ``NOTED_SET_ID_MAX`` characters (terminal-bench-2-1, the longest noted
    set's, and terminal-bench-4-1's) with 99 listed and all 18 reasons at 99, and its space. A note
    at the cap then fills the limit exactly, one character more is refused, and every committed
    note fits beside the worst counts on its own set."""
    assert len(EXCLUSION_REASONS) == 18 and generate.NOTED_SET_ID_MAX == len("terminal-bench-2-1")
    assert generate.NOTED_SET_ID_MAX == len("terminal-bench-4-1")
    worst = [{"reason": reason} for reason in EXCLUSION_REASONS for _ in range(99)]
    item = {"harness": "harbor", "set_id": "terminal-bench-2-1", "source": {"pin": "6" * 40}}
    base = generate._note_base(item, "x2")
    cap = generate.SET_NOTE_MAX
    assert len(generate._set_note(base, 99, worst, "x" * cap)) == generate.NOTE_MAX == 1024
    with pytest.raises(generate.GenerateError, match="over 1,024 characters"):
        generate._set_note(base, 99, worst, "x" * (cap + 1))
    for set_id, text in generate.load_set_notes(EXCLUSIONS, _sha(EXCLUSIONS)).items():
        noted = {"harness": "harbor", "set_id": set_id, "source": {"pin": "6" * 40}}
        # A longer id (swebench-multilingual, automationbench-public) has a lower
        # cap (``set_note_max``) instead of raising NOTED_SET_ID_MAX for every set.
        assert len(set_id) <= generate.NOTED_SET_ID_MAX or generate.set_note_max(set_id) < cap
        assert len(text) <= generate.set_note_max(set_id)
        extra = generate._extra_note(set_id, {set_id: text})
        assert len(generate._set_note(generate._note_base(noted, "x2"), 99, worst, extra)) <= 1024


def test_a_set_note_follows_its_sets_counts(x2) -> None:
    notes = generate.load_set_notes(EXCLUSIONS, _sha(EXCLUSIONS))
    plain, doc = x2.run(), x2.run(set_notes=notes)
    for set_id in (TB2, SWE):
        before = _set(plain, set_id)["source"]["note"]
        assert before.endswith("; see excluded_tasks).")
        assert _set(doc, set_id)["source"]["note"] == before + " " + notes[set_id]
    for item in plain["sets"]:  # the other sets' notes are unchanged
        if item["set_id"] not in (TB2, SWE):
            assert _set(doc, item["set_id"])["source"]["note"] == item["source"]["note"]
    validate_catalog(doc)


def test_the_cli_takes_the_set_notes_and_reads_none_for_a_set_outside_the_list(tmp_path) -> None:
    """A note for a set outside the task list is not read, as facts for such a set are not (the
    committed file's notes name sets the fixture lists lack)."""
    out = tmp_path / "out.json"
    argv = _x2_argv(tmp_path, out)
    at = argv.index("--exclusions")
    note = "R2 and the drift pins."
    outputs = []
    for notes in ({TB2: note}, {TB2: note, "terminal-bench-9": "x"}):
        path = _facts_with_notes(tmp_path, notes)
        argv[at + 1 : at + 4] = [str(path), "--exclusions-sha256", _sha(path)]
        assert generate.main(argv) == 0
        outputs.append(out.read_bytes())
    assert outputs[0] == outputs[1]
    doc = json.loads(outputs[0])
    assert _set(doc, TB2)["source"]["note"].endswith(f"; see excluded_tasks). {note}")
    assert "terminal-bench-9" not in {item["set_id"] for item in doc["sets"]}


# ------------------------------------------------------- R2, the TB sets' widened host lists


def test_r2_is_r1_then_the_new_hosts_within_the_rule_cap() -> None:
    from chutes_sandboxes import egress_plan

    r2 = json.loads((REPO_ROOT / "catalog/allow-r2.vms.json").read_text())
    r1 = _set(json.loads((REPO_ROOT / "catalog/sets.vms.json").read_text()), TB2)
    r1 = r1["recommended_allow"]
    assert len(r1) == 25 and sorted(r2) == [TB2, "terminal-bench-2-1"]
    assert (len(r2[TB2]), len(r2["terminal-bench-2-1"])) == (39, 37)
    # Hugging Face's xet CDN edge differs by network (us.gcp.cdn.hf.co on GCP, us.aws.cdn.hf.co
    # off GCP); both are listed.
    for set_id in r2:
        assert {"us.aws.cdn.hf.co", "us.gcp.cdn.hf.co"} <= {rule["host"] for rule in r2[set_id]}
    assert egress_plan.MAX_RULES_PER_PHASE == 64
    for set_id, rules in r2.items():
        assert rules[: len(r1)] == r1, set_id
        hosts = [rule["host"] for rule in rules]
        assert len(hosts) == len(set(hosts)), set_id
        assert all(set(rule) == {"host", "ports"} and rule["ports"] for rule in rules), set_id
        assert len(rules) <= egress_plan.MAX_RULES_PER_PHASE
        plans.hosted_plan("harbor", "agent", "shared", rules)  # the validator's rules, within R


def test_a_reviewed_grading_host_denied_fact_excludes_its_task(x2, tmp_path) -> None:
    """A task whose grading still needs the network after the build-time prefetch is excluded
    grading_host_denied through the reviewed facts file, by task id and with its source. An
    accepting oracle line does not list it: the prefetch holds what the reference's grading fetches,
    so the reference grading offline does not show that another patch can. A prefix match or a fact
    without a source is refused."""
    doc = json.loads(EXCLUSIONS.read_text())
    doc["facts"].append(
        {
            "set_id": TB2,
            "match": {"task_id": "regex-log"},
            "reason": "grading_host_denied",
            "detail": "its verifier fetches at test time what no prefetch covers",
            "source": "a networked oracle run of the task",
        }
    )
    path = tmp_path / "exclusions.json"
    path.write_text(json.dumps(doc))
    facts = generate.load_exclusions(path, _sha(path))
    reason, entry = _where(x2.run(exclusions=facts), TB2, "regex-log")
    assert reason == "grading_host_denied" and entry["detail"].startswith("its verifier")
    out = x2.run(exclusions=facts, evidence=[x2.line(TB2, "regex-log")])
    assert _where(out, TB2, "regex-log")[0] == "grading_host_denied"
    assert _where(x2.run(evidence=[x2.line(TB2, "regex-log")]), TB2, "regex-log")[0] == "listed"
    for change in ({"match": {"docker_image_prefix": "docker.io/x/"}}, {"source": ""}):
        bad_doc = copy.deepcopy(doc)
        bad_doc["facts"][-1].update(change)
        bad = tmp_path / "bad.json"
        bad.write_text(json.dumps(bad_doc))
        with pytest.raises(generate.GenerateError, match="names its task|cites its source"):
            generate.load_exclusions(bad, _sha(bad))


def _fact(set_id: str, task_id: str, reason: str, detail: str | None = None) -> dict:
    return {
        "set_id": set_id,
        "match": {"task_id": task_id},
        "reason": reason,
        "detail": detail or f"{reason}: reviewed",
        "source": "a reviewed oracle run",
    }


def test_the_three_precise_reasons_come_from_reviewed_facts(tmp_path) -> None:
    """The facts file may give ``grading_needs_network``, ``sandbox_restriction`` and
    ``upstream_drift``; the first is hard and names its task (a prefix match is refused, as for
    ``grading_host_denied``), the other two apply only when the oracle did not pass. Every other
    reason stays derived from outcomes."""
    assert generate.FACT_REASONS == (
        "image_too_large",
        "multi_container",
        "gpu_required",
        "upstream_known_oracle_issue",
        "grading_host_denied",
        "grading_needs_network",
        "sandbox_restriction",
        "upstream_drift",
    )
    assert generate.FACT_HARD == (
        "image_too_large",
        "multi_container",
        "gpu_required",
        "grading_host_denied",
        "grading_needs_network",
    )
    assert generate.FACT_ORACLE == (
        "upstream_known_oracle_issue",
        "sandbox_restriction",
        "upstream_drift",
    )
    assert set(generate.FACT_REASONS) <= set(EXCLUSION_REASONS)
    doc = json.loads(EXCLUSIONS.read_text())
    added = [
        _fact(TB2, "regex-log", "grading_needs_network"),
        _fact(TB2, "fix-git", "sandbox_restriction"),
        {**_fact(SWE, KNOWN_ISSUE, "upstream_drift"), "match": {"docker_image_prefix": "x/"}},
    ]
    doc["facts"] += added
    path = tmp_path / "exclusions.json"
    path.write_text(json.dumps(doc))
    facts = generate.load_exclusions(path, _sha(path))
    assert facts[-3:] == added
    doc["facts"][-3]["match"] = {"docker_image_prefix": "docker.io/x/"}
    path.write_text(json.dumps(doc))
    with pytest.raises(generate.GenerateError, match="a grading_needs_network fact names its task"):
        generate.load_exclusions(path, _sha(path))


def test_a_grading_needs_network_fact_excludes_its_task_whatever_the_evidence(x2) -> None:
    """Hard, as ``grading_host_denied``: a task whose own tests call live hosts at grading is
    excluded ``grading_needs_network`` even with an accepting oracle line (the reference grading
    with its network does not show another patch would), and ahead of any later reason."""
    facts = [_fact(TB2, "regex-log", "grading_needs_network", "its tests call example.org")]
    for evidence in ([], [x2.line(TB2, "regex-log")]):
        reason, entry = _where(x2.run(exclusions=facts, evidence=evidence), TB2, "regex-log")
        assert reason == "grading_needs_network" and entry["detail"] == "its tests call example.org"
    failed = _record(TB2, "regex-log", decided_class="failed", reward_micros=0)
    both = facts + [_fact(TB2, "regex-log", "sandbox_restriction")]
    out = x2.run(exclusions=both, seeding=[failed])
    assert _where(out, TB2, "regex-log")[0] == "grading_needs_network"
    assert _where(x2.run(evidence=[x2.line(TB2, "regex-log")]), TB2, "regex-log")[0] == "listed"


@pytest.mark.parametrize("reason", ["sandbox_restriction", "upstream_drift"])
def test_sandbox_restriction_and_upstream_drift_apply_only_when_the_oracle_did_not_pass(
    x2, reason
) -> None:
    """Like a known oracle issue: the fact names why the oracle fails, so it excludes the task
    only beside an oracle failure. With an accepting line the task is listed (a later passing run
    lists it without editing the fact); with no record it is not seeded."""
    facts = [_fact(TB2, "regex-log", reason, f"{reason}: the reviewed cause")]
    failed = _record(TB2, "regex-log", decided_class="failed", reward_micros=0)
    excluded, entry = _where(x2.run(exclusions=facts, seeding=[failed]), TB2, "regex-log")
    assert excluded == reason and entry["detail"] == f"{reason}: the reviewed cause"
    assert _where(x2.run(seeding=[failed]), TB2, "regex-log")[0] == "oracle_failed"
    passing = x2.run(exclusions=facts, evidence=[x2.line(TB2, "regex-log")])
    assert _where(passing, TB2, "regex-log")[0] == "listed"
    assert _where(x2.run(exclusions=facts), TB2, "regex-log")[0] == "not_seeded"


def test_a_fact_names_why_a_reference_run_ended_without_a_reward(x2) -> None:
    """A reference solution that ran and got no reward (its grading ended first) is not called
    untested when a reviewed fact names the task: the fact gives the reason. A platform fault alone
    is no such run, and a passing line lists the task."""
    facts = [_fact(TB2, "regex-log", "sandbox_restriction", "the reviewed cause")]
    ran = _fault(TB2, "regex-log", 1, decided_class="failed")
    fault = _fault(TB2, "regex-log", 2)
    for seeding in ([ran], [ran, fault]):
        reason, entry = _where(x2.run(exclusions=facts, seeding=seeding), TB2, "regex-log")
        assert (reason, entry["detail"]) == ("sandbox_restriction", "the reviewed cause")
    for given, seeding in ((facts, [fault]), ([], [ran])):
        reason, entry = _where(x2.run(exclusions=given, seeding=seeding), TB2, "regex-log")
        assert reason == "not_seeded" and entry["detail"].startswith("untested: ")
    passing = x2.run(exclusions=facts, seeding=[ran], evidence=[x2.line(TB2, "regex-log")])
    assert _where(passing, TB2, "regex-log")[0] == "listed"


def test_the_oracle_facts_keep_the_exclusion_precedence(x2) -> None:
    """Several facts for one failing task: the first reason by ``EXCLUSION_REASONS`` names it,
    whatever the facts file's order: sandbox_restriction, then upstream_drift, then a known oracle
    issue, then oracle_failed."""
    failed = _record(TB2, "regex-log", decided_class="failed", reward_micros=0)
    cases = [
        (
            ["upstream_known_oracle_issue", "upstream_drift", "sandbox_restriction"],
            "sandbox_restriction",
        ),
        (["sandbox_restriction", "upstream_drift"], "sandbox_restriction"),
        (["upstream_known_oracle_issue", "upstream_drift"], "upstream_drift"),
        (["upstream_known_oracle_issue"], "upstream_known_oracle_issue"),
        ([], "oracle_failed"),
    ]
    for reasons, expected in cases:
        facts = [_fact(TB2, "regex-log", reason) for reason in reasons]
        assert _where(x2.run(exclusions=facts, seeding=[failed]), TB2, "regex-log")[0] == expected


@pytest.mark.parametrize(
    "code, reason",
    [("image_pull_failed", "pending_image_roll"), ("sandbox_start_timeout", "start_failed")],
)
def test_x2_start_failures(x2, code, reason) -> None:
    record = _record(
        TB2, "regex-log", "start_failed", start_error_code=code, detail="after one rerun"
    )
    assert _where(x2.run(seeding=[record]), TB2, "regex-log")[0] == reason


@pytest.mark.parametrize(
    "reasons, expected",
    [
        (["incomplete"], "not_seeded"),  # still waiting for its one requeue
        (["incomplete", "incomplete"], "start_failed"),
        (["unproven", "unproven"], "start_failed"),
        (["never_started", "never_started"], "start_failed"),
    ],
)
def test_x2_a_requeued_task_failing_again_is_start_failed(x2, reasons, expected) -> None:
    """Two incomplete or unproven outcomes, or never started in two deadline-stopped
    runs."""
    records = [
        _record(TB2, "regex-log", "requeued", requeue_reason=reason, ref=None) for reason in reasons
    ]
    assert _where(x2.run(seeding=records), TB2, "regex-log")[0] == expected


SWE_TASK = "pytest-dev__pytest-5809"  # both images registered; its entry has an install step


def _fault(set_id: str, task_id: str, attempt: int = 1, *codes: str, **fields) -> dict:
    """A ``finished`` oracle-run trial record the platform failed, as the full sweep's seeding
    tool wrote astropy__astropy-13453's two: class ``platform_fault``, no
    reward, no install record, the trial's detail codes in ``facts``."""
    fields.setdefault("decided_class", "platform_fault")
    return record_line(
        "accepting",
        "oracle-run",
        set_id=set_id,
        task_id=task_id,
        ref=f"trial:{task_id}-{attempt}",
        outcome="finished",
        facts={"attempt": attempt, "detail_codes": list(codes)},
        **fields,
    )


def test_x2_platform_fault_records_decide_nothing_and_the_task_stays_untested(x2) -> None:
    """A platform_fault record (astropy__astropy-13453's two: GraderAllocationFailed or api_refused
    inside one run; no install ran) is not install_offline_failed; it decides nothing: the task
    stays untested, ``not_seeded`` with the cause, on a patch-transfer task with an install step and
    on a shared one."""
    assert _task(_set(x2.candidate, SWE), SWE_TASK)["has_install_step"] is True
    records = [
        _fault(SWE, SWE_TASK, 1, "harness_error", "api_refused"),
        _fault(SWE, SWE_TASK, 2, "api_refused", has_install_step=True),
        _fault(TB2, "regex-log", 1, "harness_error", "api_refused"),
    ]
    doc = x2.run(seeding=records)
    assert _where(doc, SWE, SWE_TASK) == (
        "not_seeded",
        {
            "task_id": SWE_TASK,
            "upstream_reference": None,
            "reason": "not_seeded",
            "detail": "untested: 2 trial records decided nothing "
            "(platform_fault; codes api_refused, harness_error)",
        },
    )
    reason, entry = _where(doc, TB2, "regex-log")
    assert (reason, entry["detail"]) == (
        "not_seeded",
        "untested: 1 trial record decided nothing (platform_fault; codes api_refused, "
        "harness_error)",
    )
    assert "install_offline_failed" not in _set(doc, SWE)["source"]["note"]
    assert "oracle_failed" not in _set(doc, TB2)["source"]["note"]
    # Without detail codes the cause is the class alone.
    bare = _fault(TB2, "regex-log", 1)
    assert _where(x2.run(seeding=[bare]), TB2, "regex-log")[1]["detail"] == (
        "untested: 1 trial record decided nothing (platform_fault)"
    )


@pytest.mark.parametrize("decided_class", ["failed", None])
def test_x2_a_record_without_a_reward_or_an_install_record_decides_nothing(
    x2, decided_class
) -> None:
    """The second case: a finished record with no reward and no install record (a
    console trial's post-start harness error, or a record without a class) is no oracle result
    either."""
    for set_id, task_id in ((SWE, SWE_TASK), (TB2, "regex-log")):
        record = _fault(set_id, task_id, 1, decided_class=decided_class)
        reason, entry = _where(x2.run(seeding=[record]), set_id, task_id)
        assert (reason, entry["detail"]) == (
            "not_seeded",
            f"untested: 1 trial record decided nothing (class {decided_class} with no reward and "
            "no install record)",
        )


def test_x2_a_platform_fault_records_other_fields_decide_nothing(x2) -> None:
    """Every field of a platform_fault record is ignored, also when it holds a reward or an
    install record: its denied names, a failed install exec and a reward of 0."""
    denied = [{"host": "example.org", "port": 443}]
    record = _fault(TB2, "regex-log", 1, grading_denied=denied, agent_denied=denied)
    assert _where(x2.run(seeding=[record]), TB2, "regex-log")[0] == "not_seeded"
    decided = _fault(
        TB2, "regex-log", 1, decided_class="failed", reward_micros=0, grading_denied=denied
    )
    assert _where(x2.run(seeding=[decided]), TB2, "regex-log")[0] == "grading_host_denied"
    failed_install = {"exit_code": 1, "timed_out": False}
    for fields in ({"install_record": failed_install}, {"reward_micros": 0}):
        fault = _fault(SWE, SWE_TASK, 1, has_install_step=True, **fields)
        reason, entry = _where(x2.run(seeding=[fault]), SWE, SWE_TASK)
        assert (reason, entry["detail"]) == (
            "not_seeded",
            "untested: 1 trial record decided nothing (platform_fault)",
        )


def test_x2_records_that_decide_keep_deciding_beside_a_platform_fault(x2, tmp_path) -> None:
    """The rule changes only what such a record decides: every other record and reason decides
    as before, and a matching accepting line still lists."""
    fault = _fault(SWE, SWE_TASK, 1, "api_refused")
    tb2_fault = _fault(TB2, "regex-log", 1, "api_refused")

    def where(records: list[dict], set_id: str = SWE, task_id: str = SWE_TASK, **inputs) -> str:
        return _where(x2.run(seeding=records, **inputs), set_id, task_id)[0]

    # A graded failure (a reward, even 0), with or without an install record.
    zero = _fault(SWE, SWE_TASK, 2, decided_class="failed", reward_micros=0)
    assert where([fault, zero]) == "install_offline_failed"  # no install record, as before
    zero_tb2 = _fault(TB2, "regex-log", 2, decided_class="completed", reward_micros=0)
    assert where([tb2_fault, zero_tb2], TB2, "regex-log") == "oracle_failed"
    # An install record without a reward still decides.
    failed_install = _fault(
        SWE,
        SWE_TASK,
        2,
        decided_class="failed",
        has_install_step=True,
        install_record={"exit_code": 1, "timed_out": False},
    )
    assert where([fault, failed_install]) == "install_offline_failed"
    # The seeding tool's own start_failed (no class, reward or install record) and requeues.
    start = _record(TB2, "regex-log", "start_failed", start_error_code="sandbox_start_timeout")
    assert where([tb2_fault, start], TB2, "regex-log") == "start_failed"
    requeued = [
        _record(TB2, "regex-log", "requeued", requeue_reason="incomplete", ref=None)
        for _ in range(2)
    ]
    assert where([tb2_fault, *requeued], TB2, "regex-log") == "start_failed"
    # A build outcome.
    ledger = tmp_path / "ledger.jsonl"
    ledger.write_text(json.dumps({"event": "task_refused", "task_id": "regex-log", "reason": "x"}))
    outcomes = generate.load_build_outcomes([f"{TB2}={ledger}"])
    assert where([tb2_fault], TB2, "regex-log", build_outcomes=outcomes) == "build_failed"
    # The full sweep's ten attempt-1 platform faults whose attempt 2 passed: listed.
    assert where([tb2_fault], TB2, "regex-log", evidence=[x2.line(TB2, "regex-log")]) == "listed"


def test_x2_an_untested_tasks_detail_also_names_a_line_whose_key_differs(x2) -> None:
    fault = _fault(TB2, "regex-log", 1, "api_refused")
    stale = x2.line(TB2, "regex-log", **_stale(x2))
    reason, entry = _where(x2.run(seeding=[fault], evidence=[stale]), TB2, "regex-log")
    assert (reason, entry["detail"]) == (
        "not_seeded",
        "untested: 1 trial record decided nothing (platform_fault; codes api_refused); no "
        "accepting evidence whose key matches the listed entry",
    )


def test_x2_a_task_with_a_pass_beside_a_platform_fault_is_not_untested(x2) -> None:
    """The untested detail is for a task whose finished records all decided nothing. A
    completed 1,000,000 record decides (it gives no reason): when its line does not list, the
    task keeps the detail it had before, as it was tested."""
    fault = _fault(TB2, "regex-log", 1, "api_refused")
    passed = _fault(TB2, "regex-log", 2, decided_class="completed", reward_micros=FULL)
    reason, entry = _where(x2.run(seeding=[fault, passed]), TB2, "regex-log")
    assert (reason, entry["detail"]) == ("not_seeded", "no accepting-sweep evidence")
    stale = x2.line(TB2, "regex-log", **_stale(x2))
    doc = x2.run(seeding=[fault, passed], evidence=[stale])
    assert _where(doc, TB2, "regex-log")[1]["detail"] == (
        "no accepting evidence whose key matches the listed entry"
    )
    # A matching line lists it, as before.
    line = x2.line(TB2, "regex-log")
    assert _where(x2.run(seeding=[fault, passed], evidence=[line]), TB2, "regex-log")[0] == (
        "listed"
    )


class OracleRuns:
    """Oracle-run exports for X2, written from the signed seed-run fixtures: the candidate's entries
    for the fixtures' tasks take their identities and the runner record's trees; the cohort is the
    fixtures' release and measurement with the pin set the exports' attestation views name. The
    fixtures' egress plans are the runtime's scenario plans (setup and grading null), not
    ``hosted_plan``'s, so the expected plans are the fixtures' (the plan comparison itself is the
    console lines' tests)."""

    def __init__(self, x2: X2, monkeypatch, *fixtures: str) -> None:
        self.x2 = x2
        self.bundles = x2.tmp / "bundles"
        self.bundles.mkdir(exist_ok=True)
        self.views = {fid: bundle.load(fid) for fid in fixtures}
        self.records = {fid: bundle.runner_record(fid) for fid in fixtures}
        plans_by_mode: dict[str, dict] = {}
        for fid, view in self.views.items():
            spec = view["spec"]
            cset = _set(x2.candidate, spec["set"]["set_id"])
            trees = {
                t["task_id"]: t["tree_sha256"]
                for t in self.records[fid]["tasks"]
                if t["set_id"] == spec["set"]["set_id"]
            }
            for task in spec["tasks"]:
                entry = _task(cset, task["task_id"])
                entry["tree_sha256"] = trees[task["task_id"]]
                for role, variant in (("agent", "agent_ready"), ("grader", "grader_ready")):
                    identity = task["images"][role]
                    if identity is None:
                        continue
                    entry["images"][variant] = identity
                    x2.records[identity["build_record_sha256"]] = {
                        "set_id": spec["set"]["set_id"],
                        "task_id": task["task_id"],
                        "variant": variant,
                    }
            sessions = {
                sb["session"]["role"]: sb["session"]
                for sb in view["sandboxes"].values()
                if sb["session"] is not None
            }
            plans_by_mode[(spec["set"]["harness"], spec["set"]["grading_mode"])] = {
                "agent": sessions["agent"]["egress"]["plan_sha256"],
                "grader": sessions["grader"]["egress"]["plan_sha256"]
                if "grader" in sessions
                else None,
            }
            self.session = sessions["agent"]
        original = generate.expected_plans
        monkeypatch.setattr(
            generate,
            "expected_plans",
            lambda harness, mode, allow: plans_by_mode.get((harness, mode))
            or original(harness, mode, allow),
        )
        self.pins = (
            json.dumps(
                {
                    "schema": "chutes.sandbox-pin-set.v2",
                    "releases": [
                        {
                            "tee_type": self.session["tee_type"],
                            "release_id": self.session["release_id"],
                            "pins": [{"measurement_name": self.session["measurement_name"]}],
                        }
                    ],
                }
            )
            + "\n"
        ).encode()
        self.runner_sha = canonical_sha256(self.records[fixtures[0]])

    def export(self, fid: str, view: dict | None = None, **options) -> str:
        data = bundle.export(view or self.views[fid], pin_set=self.pins, **options)
        return bundle.write(self.bundles, data)

    def line(self, fid: str, trial_id: str, digest: str, **key_changes) -> dict:
        """The line the seeding tool writes: its key from the verified export."""
        run = ev.verify_export(ev.read_export((self.bundles / f"{digest}.tar").read_bytes()))
        trial = run.trials()[trial_id]
        tree = next(
            t["tree_sha256"] for t in self.records[fid]["tasks"] if t["task_id"] == trial.task_id
        )
        key = ev.oracle_key(run, trial, tree_sha256=tree, runner_record_sha256=self.runner_sha)
        key.update(key_changes)
        return {
            "schema": EVIDENCE_SCHEMA,
            "sweep": "accepting",
            "mode": "oracle-run",
            "evidence": {
                "kind": "oracle",
                "ref": f"trial:{trial_id}",
                "reward_micros": FULL,
                "observed_at": "2026-10-20T00:00:00Z",
                "key": key,
            },
        }

    def run(self, lines: list[dict], **inputs) -> dict:
        inputs.setdefault("runner_records", [self.runner_sha])
        return self.x2.run(
            evidence=lines,
            bundles=self.bundles,
            cohort=generate.Cohort.from_bytes(self.pins),
            **inputs,
        )


def test_x2_an_oracle_run_line_lists_from_its_verified_export(x2, monkeypatch) -> None:
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    digest = runs.export("SR-01")
    lines = [runs.line("SR-01", "t1", digest), runs.line("SR-01", "t2", digest)]
    doc = runs.run(lines)
    where, task = _where(doc, TB2, "regex-log")
    assert where == "listed" and task["evidence"] == lines[0]["evidence"]
    assert _where(doc, TB2, "train-fasttext")[0] == "listed"
    assert task["evidence"]["key"]["runner"] == {"build_record_sha256": runs.runner_sha}
    validate_catalog(doc)


def test_x2_an_oracle_run_line_whose_tree_differs_from_its_export_does_not_list(
    x2, monkeypatch
) -> None:
    """The key's tree comes from the verified export (the spec's entry for the task, bound by the
    exported runner record), never from the line. An authentic export of regex-log's tree does not
    support a candidate and a line that name another tree; nothing else changes."""
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    digest = runs.export("SR-01")
    line = runs.line("SR-01", "t1", digest)
    assert _where(runs.run([copy.deepcopy(line)]), TB2, "regex-log")[0] == "listed"
    assert line["evidence"]["key"]["tree_sha256"] == next(
        e["tree_sha256"] for e in runs.records["SR-01"]["tasks"] if e["task_id"] == "regex-log"
    )
    other = _h("another tree of regex-log")
    _task(_set(x2.candidate, TB2), "regex-log")["tree_sha256"] = other
    line["evidence"]["key"]["tree_sha256"] = other
    doc = runs.run([line])
    assert _where(doc, TB2, "regex-log")[0] != "listed"


def test_x2_an_export_without_its_runner_record_lists_none(x2, monkeypatch) -> None:
    """The runner record the export's session names is where the tree comes from: an export
    that does not carry it (``builds/<sha256>.json``) supports no line."""
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    member = f"builds/{runs.runner_sha}.json"
    digest = runs.export("SR-01", edit=lambda out: out.pop(member))
    lines = [runs.line("SR-01", "t1", digest), runs.line("SR-01", "t2", digest)]
    doc = runs.run(lines)
    assert _where(doc, TB2, "regex-log")[0] != "listed"
    assert _where(doc, TB2, "train-fasttext")[0] != "listed"


def test_x2_per_trial_completeness_and_j10(x2, monkeypatch) -> None:
    """chess-best-move complete (listed although the run-level flag is false); train-fasttext's TD
    has no collateral (incomplete); regex-log's attempt 2 is J10 unproven, its attempt 1
    allocation_unverified."""
    runs = OracleRuns(x2, monkeypatch, "SR-05")
    view = copy.deepcopy(runs.views["SR-05"])
    sid = next(
        s["sandbox_id"]
        for task in view["manifest"]["tasks"]
        for a in task["attempts"]
        if a["trial_id"] == "t2"
        for s in a["sandboxes"]
    )
    view["sandboxes"][sid]["collateral"] = None
    digest = runs.export("SR-05", view)
    run = ev.verify_export(ev.read_export((runs.bundles / f"{digest}.tar").read_bytes()))
    assert run.flags["execution_evidence_complete"] is False
    lines = [runs.line("SR-05", tid, digest) for tid in ("a2", "t2", "t3")]
    doc = runs.run(lines)
    assert [_where(doc, TB2, t)[0] for t in ("regex-log", "train-fasttext", "chess-best-move")] == [
        "not_seeded",
        "not_seeded",
        "listed",
    ]


@pytest.mark.parametrize("failure", ["j11", "chain_incomplete", "bad_signature", "j8"])
def test_x2_a_run_whose_run_level_checks_fail_lists_none(x2, monkeypatch, failure) -> None:
    fid = "SR-09" if failure == "j11" else "SR-01"
    runs = OracleRuns(x2, monkeypatch, fid)
    line = runs.line(fid, "t1", runs.export(fid))  # keyed from the good export
    view = copy.deepcopy(runs.views[fid])
    if failure == "chain_incomplete":
        view["runner"]["records"] = view["runner"]["records"][:-2]
    elif failure == "bad_signature":
        entry = view["runner"]["records"][5]
        entry["signature"] = entry["signature"][:-4] + "AAAA"
    elif failure == "j8":
        view["results"]["t1"] = {
            "class": "platform_fault",
            "detail_codes": ["run_deadline"],
            "source": "api",
        }
    if failure != "j11":
        digest = runs.export(fid, view)
        line["evidence"]["key"]["bundle_sha256"] = digest
    assert _where(runs.run([line]), TB2, "regex-log")[0] == "not_seeded"


def test_x2_a_latched_run_exported_by_the_api_lists_none(x2, monkeypatch) -> None:
    """The lines keyed from the sandbox API's export of a run whose runner TD latched an evidence
    failure after its results (the report and flags say fail; the bytes alone evaluate to pass) list
    nothing."""
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    digest = runs.export("SR-01", latched=True)
    doc = runs.run([runs.line("SR-01", "t1", digest), runs.line("SR-01", "t2", digest)])
    assert _where(doc, TB2, "regex-log")[0] == "not_seeded"
    assert _where(doc, TB2, "train-fasttext")[0] == "not_seeded"


def test_x2_oracle_run_lines_need_their_bundle_registered_runner_and_derived_key(
    x2, monkeypatch
) -> None:
    runs = OracleRuns(x2, monkeypatch, "SR-01")
    digest = runs.export("SR-01")
    line = runs.line("SR-01", "t1", digest)
    assert _where(runs.run([line]), TB2, "regex-log")[0] == "listed"
    assert _where(runs.run([line], runner_records=["8" * 64]), TB2, "regex-log")[0] == "not_seeded"
    other = runs.line("SR-01", "t1", digest, runner={"build_record_sha256": "8" * 64})
    assert _where(runs.run([other], runner_records=["8" * 64]), TB2, "regex-log")[0] == "not_seeded"
    # The key must be the one the export gives (here: another trial's ref).
    swapped = copy.deepcopy(line)
    swapped["evidence"]["ref"] = "trial:t2"
    assert _where(runs.run([swapped]), TB2, "regex-log")[0] == "not_seeded"
    console = copy.deepcopy(line)
    console["mode"] = "console"
    assert _where(runs.run([console]), TB2, "regex-log")[0] == "not_seeded"
    (runs.bundles / f"{digest}.tar").unlink()
    assert _where(runs.run([line]), TB2, "regex-log")[0] == "not_seeded"


def test_x2_a_deadline_cut_is_neither_evidence_nor_an_oracle_failure(x2, monkeypatch) -> None:
    """A line for a cut trial (shared ``established_cut``) does not list it, and
    its deadline_cut record is not an oracle failure; the run's complete trial lists."""
    runs = OracleRuns(x2, monkeypatch, "SR-02")
    digest = runs.export("SR-02")
    forged = runs.line("SR-02", "t1", digest)
    cut = copy.deepcopy(forged)
    cut["evidence"]["ref"] = "trial:t2"
    cut["evidence"]["key"]["task_id"] = "train-fasttext"
    record = _record(TB2, "train-fasttext", "deadline_cut", ref="trial:t2")
    doc = runs.run([forged, cut], seeding=[record])
    assert _where(doc, TB2, "regex-log")[0] == "listed"
    assert _where(doc, TB2, "train-fasttext")[0] == "not_seeded"  # not oracle_failed


def test_x2_install_support_comes_from_the_exports_grader_chain(x2, monkeypatch) -> None:
    """Both trials completed at 1,000,000; astropy's grader install exec exited 0 (listed),
    django's exited 1 (``install_offline_failed``). A JSONL line saying otherwise changes
    nothing."""
    runs = OracleRuns(x2, monkeypatch, "SR-04")
    for task_id in ("astropy__astropy-12907", "django__django-11087"):
        _task(_set(x2.candidate, SWE), task_id)["has_install_step"] = True
    digest = runs.export("SR-04")
    lines = [runs.line("SR-04", "t1", digest), runs.line("SR-04", "t2", digest)]
    claims_ok = _record(
        SWE,
        "django__django-11087",
        ref="trial:t2",
        install_record={"exit_code": 0, "timed_out": False},
    )
    doc = runs.run(lines, seeding=[claims_ok])
    assert _where(doc, SWE, "astropy__astropy-12907")[0] == "listed"
    where, entry = _where(doc, SWE, "django__django-11087")
    assert where == "install_offline_failed", entry


def test_x2_cli_takes_bundles_and_runner_records(x2, tmp_path) -> None:
    """``--bundles`` and ``--runner-record-sha256`` reach the listing: an oracle-run line whose
    export is not in the directory lists nothing, a console line beside it lists."""
    console = x2.line(TB2, "fix-git")
    oracle = x2.line(
        TB2,
        "regex-log",
        ref="trial:t1",
        mode="oracle-run",
        runner={"build_record_sha256": RUNNER_SHA},
        bundle_sha256="e" * 64,
    )
    path = tmp_path / "lines.jsonl"
    path.write_text(json.dumps(console) + "\n" + json.dumps(oracle) + "\n")
    out = tmp_path / "out.json"
    (tmp_path / "bundles").mkdir()
    argv = _x2_argv(tmp_path, out, "--evidence", str(path))
    argv += ["--bundles", str(tmp_path / "bundles"), "--runner-record-sha256", RUNNER_SHA]
    assert generate.main(argv) == 0
    doc = json.loads(out.read_text())
    assert _where(doc, TB2, "regex-log")[0] != "listed"


def test_x2_an_sev_snp_key_lists_under_its_own_release(x2) -> None:
    """The cohort holds every TEE pin set v2 has a release for; an SEV-SNP TD's
    key lists under the SEV-SNP release and its measurement, and the listed key keeps its TEE."""
    doc = x2.run(evidence=[x2.line(TB2, "regex-log", runtime=dict(SNP_RUNTIME))])
    reason, entry = _where(doc, TB2, "regex-log")
    assert reason == "listed"
    assert entry["evidence"]["key"]["runtime"] == SNP_RUNTIME
    tdx = x2.run(evidence=[x2.line(TB2, "regex-log")])
    assert _where(tdx, TB2, "regex-log")[1]["evidence"]["key"]["runtime"]["tee_type"] == "tdx"


@pytest.mark.parametrize(
    "document, message",
    [
        (
            {"schema": "chutes.sandbox-pin-set.v1", "release_id": "r2", "pins": []},
            "not a pin set v2",
        ),
        (
            {
                "schema": "chutes.sandbox-pin-set.v2",
                "releases": [
                    {"tee_type": "tdx", "release_id": "r2", "pins": []},
                    {"tee_type": "tdx", "release_id": "r3", "pins": []},
                ],
            },
            "two tdx releases",
        ),
    ],
    ids=["v1", "two-tdx"],
)
def test_the_cohort_reads_pin_set_v2_only(document, message) -> None:
    """The generator reads pin set v2, the only form the sandbox API serves; a v1 pin set, or two
    releases of one TEE, is refused."""
    with pytest.raises(generate.GenerateError, match=message):
        generate.Cohort.from_bytes(json.dumps(document).encode())
    cohort = generate.Cohort.from_bytes(PIN_SET)
    assert cohort.releases == {
        "tdx": ("r2", frozenset({"cpu-r2", "cpu-r2-alt"})),
        "sev-snp": ("s1", frozenset({"cpu-snp-s1"})),
    }
    assert cohort.admits(RUNTIME) and cohort.admits(SNP_RUNTIME)
    assert not cohort.admits(dict(SNP_RUNTIME, tee_type="tdx"))


def test_the_cohort_is_each_tees_standard_release_beside_a_variant_release() -> None:
    """A pin set listing a TEE's OpenShell variant release beside its standard one holds the
    standard release in the cohort (a variant run is no leaderboard evidence), and a key of the
    variant release is not admitted; an unknown ``sandbox_variant`` is refused."""
    document = json.loads(PIN_SET)
    variant = {
        "tee_type": "tdx",
        "release_id": "os1",
        "pins": [{"measurement_name": "cpu-os1"}],
        "sandbox_variant": "openshell",
    }
    document["releases"].append(variant)
    raw = json.dumps(document).encode()
    cohort = generate.Cohort.from_bytes(raw)
    assert cohort.releases == {
        "tdx": ("r2", frozenset({"cpu-r2", "cpu-r2-alt"})),
        "sev-snp": ("s1", frozenset({"cpu-snp-s1"})),
    }
    assert cohort.admits(dict(RUNTIME, pin_set_sha256=cohort.sha256))
    assert not cohort.admits(
        dict(RUNTIME, release_id="os1", measurement_name="cpu-os1", pin_set_sha256=cohort.sha256)
    )
    named = json.loads(PIN_SET)
    named["releases"][0]["sandbox_variant"] = "standard"
    assert generate.Cohort.from_bytes(json.dumps(named).encode()).releases["tdx"][0] == "r2"
    document["releases"][-1]["sandbox_variant"] = "gvisor"
    with pytest.raises(generate.GenerateError, match="no known sandbox_variant"):
        generate.Cohort.from_bytes(json.dumps(document).encode())


def test_the_cohort_refuses_a_variant_release_of_a_tee_the_variant_has_none_of() -> None:
    """As ``trust.releases.parse_pin_set`` refuses it, an OpenShell variant release of SEV-SNP (the
    variant's TEEs are TDX only) is refused, not skipped."""
    document = json.loads(PIN_SET)
    document["releases"].append(
        {
            "tee_type": "sev-snp",
            "release_id": "snp-os1",
            "pins": [{"measurement_name": "cpu-snp-os1"}],
            "sandbox_variant": "openshell",
        }
    )
    with pytest.raises(
        generate.GenerateError, match="the openshell variant has no sev-snp release"
    ):
        generate.Cohort.from_bytes(json.dumps(document).encode())
    document["releases"][-1]["tee_type"] = "tdx"
    assert generate.Cohort.from_bytes(json.dumps(document).encode()).releases["tdx"][0] == "r2"


_V2 = "chutes.sandbox-pin-set.v2"


@pytest.mark.parametrize(
    "raw",
    [
        b"{not json",
        json.dumps({"schema": _V2}).encode(),
        json.dumps({"schema": _V2, "releases": []}).encode(),
        json.dumps({"schema": _V2, "releases": {"tdx": {}}}).encode(),
        json.dumps({"schema": _V2, "releases": ["tdx"]}).encode(),
        json.dumps({"schema": _V2, "releases": [{"tee_type": "tdx", "release_id": "r"}]}).encode(),
        json.dumps(
            {"schema": _V2, "releases": [{"tee_type": "tdx", "release_id": "r", "pins": 3}]}
        ).encode(),
        json.dumps(
            {"schema": _V2, "releases": [{"tee_type": "tdx", "release_id": "r", "pins": [{}]}]}
        ).encode(),
        json.dumps(
            {"schema": _V2, "releases": [{"tee_type": "tdx", "release_id": "r", "pins": ["m"]}]}
        ).encode(),
        json.dumps({"schema": _V2, "releases": [{"tee_type": "tdx", "pins": []}]}).encode(),
        json.dumps(
            {"schema": _V2, "releases": [{"tee_type": "amd", "release_id": "r", "pins": []}]}
        ).encode(),
        json.dumps(
            {"schema": _V2, "releases": [{"tee_type": ["tdx"], "release_id": "r", "pins": []}]}
        ).encode(),
    ],
    ids=[
        "not-json",
        "no-releases",
        "empty-releases",
        "releases-object",
        "release-not-object",
        "no-pins",
        "pins-not-list",
        "pin-without-name",
        "pin-not-object",
        "no-release-id",
        "unknown-tee",
        "tee-unhashable",
    ],
)
def test_a_malformed_pin_set_is_a_generator_refusal(raw) -> None:
    """A truncated or mis-saved ``--pins`` file is the generator's refusal
    (``GenerateError``, "not a pin set v2"), never a KeyError or TypeError traceback."""
    with pytest.raises(generate.GenerateError, match="not a pin set v2"):
        generate.Cohort.from_bytes(raw)


@pytest.mark.parametrize(
    "runtime",
    [
        dict(RUNTIME, tee_type=["tdx"]),
        dict(RUNTIME, tee_type={"tdx": 1}),
        dict(RUNTIME, measurement_name=["cpu-r2"]),
        ["tdx"],
        None,
    ],
    ids=["tee-list", "tee-object", "name-list", "runtime-list", "runtime-null"],
)
def test_a_malformed_key_runtime_is_not_admitted(runtime) -> None:
    """An evidence line whose key runtime is malformed is outside the cohort,
    not a TypeError or AttributeError."""
    assert generate.Cohort.from_bytes(PIN_SET).admits(runtime) is False


def test_a_malformed_pin_set_on_the_cli_is_refused_with_its_message(tmp_path, capsys) -> None:
    out = tmp_path / "out.json"
    argv = _x2_argv(tmp_path, out)
    (tmp_path / "pins.json").write_bytes(json.dumps({"schema": _V2, "releases": [{}]}).encode())
    assert generate.main(argv) == 1
    assert "refused: --pins is not a pin set v2" in capsys.readouterr().err
    assert not out.exists()


def test_x2_identical_inputs_give_identical_bytes_and_need_the_pin_set(x2) -> None:
    lines = [x2.line(TB2, "regex-log"), x2.line(TB2, "fix-git")]
    first = generate.sets_bytes(x2.run(evidence=lines))
    assert first == generate.sets_bytes(x2.run(evidence=copy.deepcopy(lines)))
    assert _where(json.loads(first), TB2, "fix-git")[0] == "listed"
    with pytest.raises(generate.GenerateError, match="--pins"):
        x2.run(cohort=None)


# ------------------------------------------------------------------------- carried cohorts


def _pin_set(tdx: tuple[str, list[str]], snp: tuple[str, list[str]] | None = None) -> bytes:
    releases = [
        {
            "tee_type": "tdx",
            "release_id": tdx[0],
            "pins": [{"measurement_name": name} for name in tdx[1]],
        }
    ]
    if snp is not None:
        releases.append(
            {
                "tee_type": "sev-snp",
                "release_id": snp[0],
                "pins": [{"measurement_name": name} for name in snp[1]],
            }
        )
    return (json.dumps({"schema": _V2, "releases": releases}) + "\n").encode()


# "Pin set v3": the next pin set document (its schema stays pin set v2), naming the
# rolled releases; PIN_SET above plays pin set v2.
PIN_SET_V3 = _pin_set(("r3", ["cpu-r3"]), ("s2", ["cpu-snp-s2"]))
RUNTIME_V3 = dict(
    RUNTIME,
    release_id="r3",
    measurement_name="cpu-r3",
    pin_set_sha256=hashlib.sha256(PIN_SET_V3).hexdigest(),
)


def _carry_record(
    carried: bytes = PIN_SET, current: bytes = PIN_SET_V3, verdict: object = "pass", **fields
) -> bytes:
    doc = {
        "schema": "chutes.sandbox-cohort-carry.v1",
        "carried_pin_set_sha256": hashlib.sha256(carried).hexdigest(),
        "current_pin_set_sha256": hashlib.sha256(current).hexdigest(),
        "verdict": verdict,
        "record": "the targeted re-check",
    }
    doc.update(fields)
    return (json.dumps(doc, indent=2) + "\n").encode()


def _carry(record: bytes | None = None, pins: bytes = PIN_SET) -> generate.Carry:
    return generate.Carry.load(
        pins, record or _carry_record(), generate.Cohort.from_bytes(PIN_SET_V3), "test"
    )


def test_carry_a_v2_line_lists_under_v3_only_with_its_record(x2) -> None:
    """A v2 line under v3 with the carry record is admitted, and keeps its own
    runtime (the evidence came from v2); without the record it is not; a v3 line is admitted."""
    v2_line = x2.line(TB2, "regex-log")
    v3_line = x2.line(TB2, "fix-git", runtime=dict(RUNTIME_V3))
    v3 = generate.Cohort.from_bytes(PIN_SET_V3)
    doc = x2.run(evidence=[v2_line, v3_line], cohort=v3, carried=[_carry()])
    where, task = _where(doc, TB2, "regex-log")
    assert where == "listed" and task["evidence"] == v2_line["evidence"]
    assert task["evidence"]["key"]["runtime"] == RUNTIME  # pin set v2's sha256, not v3's
    assert _where(doc, TB2, "fix-git")[0] == "listed"
    alone = x2.run(evidence=[v2_line, v3_line], cohort=v3)
    reason, entry = _where(alone, TB2, "regex-log")
    assert reason == "not_seeded"
    assert entry["detail"] == "no accepting evidence whose key matches the listed entry"
    assert _where(alone, TB2, "fix-git")[0] == "listed"
    # A line of a third pin set lists under neither.
    other = x2.line(TB2, "regex-log", runtime=dict(RUNTIME, pin_set_sha256=_h("pin set v1")))
    doc = x2.run(evidence=[other], cohort=v3, carried=[_carry()])
    assert _where(doc, TB2, "regex-log")[0] == "not_seeded"


def test_carry_which_cohort_admits_a_line_never_changes_the_bytes(x2) -> None:
    """Sequence 4 generated on v3 with the v2 lines carried gives the bytes sequence 3's inputs
    give on v2: the cohort selects lines and is never written into the list."""
    lines = [x2.line(TB2, "regex-log"), x2.line(TB2, "fix-git")]
    on_v2 = generate.sets_bytes(x2.run(evidence=lines))
    carried = generate.sets_bytes(
        x2.run(
            evidence=copy.deepcopy(lines),
            cohort=generate.Cohort.from_bytes(PIN_SET_V3),
            carried=[_carry()],
        )
    )
    assert carried == on_v2
    assert _where(json.loads(on_v2), TB2, "fix-git")[0] == "listed"


@pytest.mark.parametrize(
    "record, message",
    [
        (
            _carry_record(carried=_pin_set(("r1", ["cpu-r1"]))),
            "the record carries pin set",
        ),
        (_carry_record(current=PIN_SET), "the record's current pin set is"),
        (_carry_record(verdict="fail"), "the record's verdict is 'fail', not 'pass'"),
        (_carry_record(verdict="PASS"), "the record's verdict is 'PASS'"),
        (_carry_record(verdict=True), "the record's verdict is True"),
        (_carry_record(verdict=None), "the record's verdict is None"),
        (_carry_record(schema="chutes.sandbox-cohort-carry.v0"), "not a carry record"),
        (_carry_record(carried_pin_set_sha256="ab" * 31), "has no carried_pin_set_sha256"),
        (_carry_record(current_pin_set_sha256=None), "has no current_pin_set_sha256"),
        (b"verdict: pass\n", "the carry record is not JSON"),
        (b"[]\n", "not a carry record"),
    ],
    ids=[
        "another-pin-set",
        "another-current",
        "failing-verdict",
        "verdict-case",
        "verdict-bool",
        "no-verdict",
        "schema",
        "carried-sha",
        "current-sha",
        "not-json",
        "not-object",
    ],
)
def test_carry_a_record_that_does_not_carry_this_pin_set_with_pass_is_refused(
    record, message
) -> None:
    """The record is read; its carried and current pin set shas must be this pin set's and
    the first --pins', and its verdict exactly ``pass``."""
    with pytest.raises(generate.GenerateError, match=re.escape(message)):
        _carry(record)
    carry = _carry()
    assert carry.cohort.sha256 == hashlib.sha256(PIN_SET).hexdigest()
    assert carry.record_sha256 == hashlib.sha256(_carry_record()).hexdigest()


def test_carry_the_current_pin_set_is_never_carried_and_a_bad_carried_set_is_named() -> None:
    record = _carry_record(carried=PIN_SET_V3)
    with pytest.raises(generate.GenerateError, match="is the current one"):
        _carry(record, pins=PIN_SET_V3)
    with pytest.raises(generate.GenerateError, match="--carry test: the pin set is not a pin set"):
        _carry(pins=b"{not json")


def test_carry_generate_sets_checks_each_carry_against_the_current_pin_set(x2) -> None:
    v3 = generate.Cohort.from_bytes(PIN_SET_V3)
    other = generate.Cohort.from_bytes(_pin_set(("r4", ["cpu-r4"])))
    with pytest.raises(generate.GenerateError, match="names another current pin set"):
        x2.run(cohort=other, carried=[_carry()])
    with pytest.raises(generate.GenerateError, match="given twice"):
        x2.run(cohort=v3, carried=[_carry(), _carry()])
    inputs = generate.SetsInputs(
        mode="x1",
        candidate=x2.candidate,
        task_list=x2.task_list,
        reviewed_at=REVIEWED_AT,
        source_commit=SOURCE_COMMIT,
        cohort=v3,
        carried=[_carry()],
    )
    with pytest.raises(generate.GenerateError, match="is for x2"):
        generate.generate_sets(inputs)


def _carry_cli(
    tmp_path: Path,
    out: Path,
    *extra: str,
    record: bytes | None = None,
    current: bytes = PIN_SET_V3,
) -> list[str]:
    """``sets --mode x2`` on the X2 fixture's Harbor sets (written as files, so that its console
    lines can list), ``current`` as the first --pins, then ``extra``; v2, v3 and the carry record
    as files."""
    x2 = X2(tmp_path)
    candidate, installed = tmp_path / "candidate.json", tmp_path / "installed.json"
    candidate.write_text(json.dumps(x2.candidate))
    installed.write_text(json.dumps(x2.task_list))
    (tmp_path / "v3.json").write_bytes(PIN_SET_V3)
    (tmp_path / "v2.json").write_bytes(PIN_SET)
    (tmp_path / "current.json").write_bytes(current)
    (tmp_path / "recheck.json").write_bytes(record or _carry_record())
    facts = facts_for(candidate, tmp_path)
    return [
        "sets",
        "--mode",
        "x2",
        "--candidate",
        str(candidate),
        "--candidate-sha256",
        _sha(candidate),
        "--task-list",
        str(installed),
        "--task-list-sha256",
        _sha(installed),
        "--reviewed-at",
        REVIEWED_AT,
        "--source-commit",
        SOURCE_COMMIT,
        "--out",
        str(out),
        "--pins",
        str(tmp_path / "current.json"),
        "--exclusions",
        str(facts),
        "--exclusions-sha256",
        _sha(facts),
        *extra,
    ]


def test_carry_on_the_cli_with_its_generation_record(tmp_path, capsys) -> None:
    """``--pins v3 --pins v2 --carry v2=<record>``: the v2 line lists, and the generation record
    names every pin set, the carry record's sha256 and the tasks each pin set's lines list."""
    x2 = X2(tmp_path)
    lines = tmp_path / "lines.jsonl"
    v2_line = x2.line(TB2, "regex-log")
    v3_line = x2.line(TB2, "fix-git", runtime=dict(RUNTIME_V3))
    lines.write_text(json.dumps(v2_line) + "\n" + json.dumps(v3_line) + "\n")
    out, rec = tmp_path / "out.json", tmp_path / "generation.json"
    v2 = str(tmp_path / "v2.json")
    carry = f"{v2}={tmp_path / 'recheck.json'}"
    argv = _carry_cli(tmp_path, out, "--evidence", str(lines), "--pins", v2, "--carry", carry)
    assert generate.main([*argv, "--generation-record", str(rec)]) == 0
    assert capsys.readouterr().out == (f"ok {_sha(out)} {out}\nrecord {_sha(rec)} {rec}\n")
    doc = json.loads(out.read_text())
    assert _where(doc, TB2, "regex-log")[0] == "listed"
    assert _where(doc, TB2, "fix-git")[0] == "listed"
    record = json.loads(rec.read_text())
    assert record == {
        "schema": "chutes.sandbox-catalog-generation.v1",
        "mode": "x2",
        "sets_sha256": _sha(out),
        "reviewed_at": REVIEWED_AT,
        "source_commit": SOURCE_COMMIT,
        "pin_sets": [
            {
                "role": "current",
                "pin_set_sha256": hashlib.sha256(PIN_SET_V3).hexdigest(),
                "releases": {"sev-snp": "s2", "tdx": "r3"},
                "listed": [f"{TB2}/fix-git"],
            },
            {
                "role": "carried",
                "pin_set_sha256": hashlib.sha256(PIN_SET).hexdigest(),
                "releases": {"sev-snp": "s1", "tdx": "r2"},
                "listed": [f"{TB2}/regex-log"],
                "carry_record_sha256": _sha(tmp_path / "recheck.json"),
                "exceptions": [],
            },
        ],
        "hosted_passes": [],
    }
    assert rec.read_bytes() == generate.candidate_bytes(record)


@pytest.mark.parametrize(
    "case, message",
    [
        ("no-carry", "has no --carry record"),
        ("no-record-file", "--generation-record is required"),
        ("carry-not-pinned", "which is not a further --pins"),
        ("pins-twice", "a further --pins is given twice"),
        ("carry-twice", "two --carry for pin set"),
        ("current-again", "a further --pins is the current pin set"),
        ("no-equals", "give <pin set file>=<carry record file>"),
        ("two-equals", "give <pin set file>=<carry record file>"),
        ("failing-verdict", "the record's verdict is 'fail'"),
        ("another-pin-set", "the record carries pin set"),
        ("x1", "are for x2 only"),
    ],
)
def test_carry_cli_refusals_write_nothing(tmp_path, capsys, case, message) -> None:
    """A further --pins without its record (the line "without the record is refused"), a record
    that does not carry it with a pass, and every malformed pairing refuse before anything is
    written."""
    out, rec = tmp_path / "out.json", tmp_path / "generation.json"
    v2, v3, recheck = (str(tmp_path / name) for name in ("v2.json", "v3.json", "recheck.json"))
    record = None
    extra = ["--pins", v2, "--carry", f"{v2}={recheck}", "--generation-record", str(rec)]
    if case == "no-carry":
        extra = ["--pins", v2, "--generation-record", str(rec)]
    elif case == "no-record-file":
        extra = extra[:4]
    elif case == "carry-not-pinned":
        extra = ["--carry", f"{v2}={recheck}", "--generation-record", str(rec)]
    elif case == "pins-twice":
        extra = ["--pins", v2, *extra]
    elif case == "carry-twice":
        extra = [*extra[:4], "--carry", f"{v2}={recheck}", *extra[4:]]
    elif case == "current-again":
        extra = ["--pins", v3, "--generation-record", str(rec)]
    elif case == "no-equals":
        extra[3] = v2
    elif case == "two-equals":
        extra[3] = f"{v2}={recheck}={recheck}"
    elif case == "failing-verdict":
        record = _carry_record(verdict="fail")
    elif case == "another-pin-set":
        record = _carry_record(carried=_pin_set(("r1", ["cpu-r1"])))
    argv = _carry_cli(tmp_path, out, *extra, record=record)
    if case == "x1":
        argv[argv.index("x2")] = "x1"
    assert generate.main(argv) == 1
    assert message in capsys.readouterr().err
    assert not out.exists() and not rec.exists()


def test_carry_one_pins_gives_todays_bytes_and_output_with_or_without_a_record(
    tmp_path, capsys
) -> None:
    """Today's single --pins invocation is unchanged: the same list bytes and the same ``ok``
    line; a generation record, when asked for, names the one pin set."""
    x2 = X2(tmp_path)
    lines = tmp_path / "lines.jsonl"
    lines.write_text(json.dumps(x2.line(TB2, "regex-log")) + "\n")
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    rec = tmp_path / "generation.json"
    argv = _carry_cli(tmp_path, first, "--evidence", str(lines), current=PIN_SET)
    assert generate.main(argv) == 0
    assert capsys.readouterr().out == f"ok {_sha(first)} {first}\n"
    assert _where(json.loads(first.read_text()), TB2, "regex-log")[0] == "listed"
    argv = _carry_cli(
        tmp_path, second, "--evidence", str(lines), "--generation-record", str(rec), current=PIN_SET
    )
    assert generate.main(argv) == 0
    assert capsys.readouterr().out == f"ok {_sha(second)} {second}\nrecord {_sha(rec)} {rec}\n"
    assert first.read_bytes() == second.read_bytes()
    record = json.loads(rec.read_text())
    assert [p["role"] for p in record["pin_sets"]] == ["current"]
    assert record["pin_sets"][0]["pin_set_sha256"] == hashlib.sha256(PIN_SET).hexdigest()
    assert record["pin_sets"][0]["listed"] == [f"{TB2}/regex-log"]
    assert record["sets_sha256"] == _sha(first)


# -------------------------------------------------------- a carry record's per-task exceptions

CARRY_EXCEPTION = REPO_ROOT / "tests/fixtures/catalog/carry-exception"
MTEB = ("terminal-bench-2-1", "mteb-leaderboard")
REAL_V2 = "eaad8c8e9d9d9483bc6c4fb316dd004cf90e48fc2c3ec92e33d7f31588c6bdb1"
REAL_V3 = "51104ac994eec982f643e300066cfd900e7d38f5d55d10042dff018d56fc679d"


def _mteb_argv(out: Path, records: Path, *extra: str) -> list[str]:
    """``sets --mode x2`` on the inputs of ``tests/fixtures/catalog/carry-exception``, with a
    facts file that says nothing about the task."""
    f = CARRY_EXCEPTION
    facts = out.parent / "facts-then.json"
    doc = json.loads(EXCLUSIONS.read_text())
    doc["facts"] = [fact for fact in doc["facts"] if fact["set_id"] != MTEB[0]]
    for name in ("storage_class", "grading_network", "security_profile", "grading_unanswered"):
        del doc[name]
    facts.write_text(json.dumps(doc))
    return [
        "sets",
        "--mode",
        "x2",
        "--candidate",
        str(f / "candidate.json"),
        "--candidate-sha256",
        _sha(f / "candidate.json"),
        "--task-list",
        str(f / "installed.json"),
        "--task-list-sha256",
        _sha(f / "installed.json"),
        "--reviewed-at",
        REVIEWED_AT,
        "--source-commit",
        SOURCE_COMMIT,
        "--evidence",
        str(f / "evidence.jsonl"),
        "--seeding-records",
        str(records),
        "--exclusions",
        str(facts),
        "--exclusions-sha256",
        _sha(facts),
        "--out",
        str(out),
        *extra,
    ]


def test_carry_exception_mteb_leaderboards_real_case(tmp_path, capsys) -> None:
    """On the real inputs (the fixture's README): mteb-leaderboard is listed from its v2 line when
    the carry record names no exception, and is ``oracle_failed`` from its v3 record when the record
    excepts it. Its v2 line and v2 record are then not used, and the generation record names the
    exception."""
    f = CARRY_EXCEPTION
    v2, v3, records = f / "pin-set-v2.json", f / "pin-set-v3.json", f / "records.jsonl"
    assert (_sha(v2), _sha(v3)) == (REAL_V2, REAL_V3)
    v2_line = json.loads((f / "evidence.jsonl").read_text())
    assert v2_line["evidence"]["key"]["runtime"]["pin_set_sha256"] == REAL_V2
    v2_record, v3_record = (json.loads(line) for line in records.read_text().splitlines())
    assert (v2_record["class"], v2_record["reward_micros"]) == ("completed", FULL)
    assert (v3_record["class"], v3_record["reward_micros"], v3_record["install_record"]) == (
        "failed",
        None,
        None,
    )
    assert v3_record["facts"]["detail_codes"] == ["harness_error", "harness_error"]
    assert v3_record["observations"]["agent"]["sl10"]["pin_set_sha256"] == REAL_V3
    assert v2_record["observations"]["agent"]["sl10"]["pin_set_sha256"] == REAL_V2
    plain, excepting = tmp_path / "carry.json", tmp_path / "carry-excepting.json"
    plain.write_bytes(_carry_record(v2.read_bytes(), v3.read_bytes()))
    excepting.write_bytes(
        _carry_record(v2.read_bytes(), v3.read_bytes(), exceptions=["/".join(MTEB)])
    )

    def run(name: str, *extra: str, seeding: Path = records) -> tuple[dict, dict | None, bytes]:
        out, rec = tmp_path / f"{name}.json", tmp_path / f"{name}.record.json"
        argv = _mteb_argv(out, seeding, *extra)
        if "--carry" in extra:
            argv += ["--generation-record", str(rec)]
        assert generate.main(argv) == 0, capsys.readouterr().err
        capsys.readouterr()
        record = json.loads(rec.read_text()) if rec.exists() else None
        return json.loads(out.read_text()), record, out.read_bytes()

    carried = ("--pins", str(v3), "--pins", str(v2))
    # Without the exception: the v2 line lists the task on v3, in the bytes sequence 3's v2 gives.
    doc, record, data = run("plain", *carried, "--carry", f"{v2}={plain}")
    where, task = _where(doc, *MTEB)
    assert where == "listed" and task["evidence"] == v2_line["evidence"]
    assert data == run("on-v2", "--pins", str(v2))[2]
    assert record is not None
    assert [(p["role"], p["listed"], p.get("exceptions")) for p in record["pin_sets"]] == [
        ("current", [], None),
        ("carried", ["/".join(MTEB)], []),
    ]
    # With the exception: oracle_failed from the v3 record, its true detail.
    doc, record, _ = run("excepted", *carried, "--carry", f"{v2}={excepting}")
    reason, entry = _where(doc, *MTEB)
    assert (reason, entry["detail"]) == (
        "oracle_failed",
        "the oracle did not complete at 1,000,000",
    )
    assert record is not None and record["pin_sets"] == [
        {
            "role": "current",
            "pin_set_sha256": REAL_V3,
            "releases": {
                "sev-snp": "31e0242f-a39b-48b0-816f-db9d42845d67",
                "tdx": "f2fa7b39-444e-46b9-a6a8-4c26bd4a37ed",
            },
            "listed": [],
        },
        {
            "role": "carried",
            "pin_set_sha256": REAL_V2,
            "releases": {
                "sev-snp": "54e0b69f-ffd2-493e-b182-d54b5b9a3147",
                "tdx": "34776052-19cd-4431-b27e-cc6118641a30",
            },
            "listed": [],
            "carry_record_sha256": _sha(excepting),
            "exceptions": ["terminal-bench-2-1/mteb-leaderboard"],
        },
    ]
    # Only the v3 record decides: without it, the v2 record is not used and the task is untested.
    only_v2 = tmp_path / "v2-record.jsonl"
    only_v2.write_text(records.read_text().splitlines()[0] + "\n")
    doc = run("excepted-no-v3", *carried, "--carry", f"{v2}={excepting}", seeding=only_v2)[0]
    assert _where(doc, *MTEB)[1]["detail"] == (
        "no accepting evidence whose key matches the listed entry"
    )
    assert _where(doc, *MTEB)[0] == "not_seeded"
    # Without a carry, on v3 alone, the platform_fault rule holds for the same v3 record: it
    # decides nothing.
    only_v3 = tmp_path / "v3-record.jsonl"
    only_v3.write_text(records.read_text().splitlines()[1] + "\n")
    doc = run("on-v3", "--pins", str(v3), seeding=only_v3)[0]
    assert _where(doc, *MTEB) == (
        "not_seeded",
        {
            "task_id": "mteb-leaderboard",
            "upstream_reference": None,
            "reason": "not_seeded",
            "detail": "untested: 1 trial record decided nothing (class failed with no reward and "
            "no install record; codes harness_error); no accepting evidence whose key matches "
            "the listed entry",
        },
    )


def _seen(pins: bytes, measurement: str, *, result: str = "pass", roles=("agent",)) -> dict:
    """A trial record's observations on ``pins`` (the seeding tool's per-role SL-10 summary)."""
    sha = hashlib.sha256(pins).hexdigest()
    return {
        role: {
            "sandbox_id": f"sbx-{role}",
            "sl10": {"result": result, "measurement_name": measurement, "pin_set_sha256": sha},
        }
        for role in roles
    }


ON_V2, ON_V3 = _seen(PIN_SET, "cpu-r2"), _seen(PIN_SET_V3, "cpu-r3")


def _excepting(*items: str) -> generate.Carry:
    return _carry(_carry_record(exceptions=list(items)))


def test_carry_exception_an_excepted_tasks_carried_lines_do_not_list_it(x2) -> None:
    """An excepted task's carried lines are not used, from any carried pin set; the set's other
    tasks still list from theirs; a current-cohort line lists the excepted task, in the bytes it
    gives without the exception."""
    v3 = generate.Cohort.from_bytes(PIN_SET_V3)
    lines = [x2.line(TB2, "regex-log"), x2.line(TB2, "fix-git")]
    plain = x2.run(evidence=lines, cohort=v3, carried=[_carry()])
    for set_id, task_id in ((TB2, "regex-log"), (TB2, "fix-git")):
        assert _where(plain, set_id, task_id)[0] == "listed"
    doc = x2.run(evidence=lines, cohort=v3, carried=[_excepting(f"{TB2}/regex-log")])
    reason, entry = _where(doc, TB2, "regex-log")
    assert (reason, entry["detail"]) == (
        "not_seeded",
        "no accepting evidence whose key matches the listed entry",
    )
    assert _where(doc, TB2, "fix-git")[0] == "listed"
    # With two carried pin sets, one record's exception keeps both carried lines out.
    v1_pins = _pin_set(("r1", ["cpu-r1"]))
    v1 = dict(
        RUNTIME, release_id="r1", measurement_name="cpu-r1", pin_set_sha256=_sha_bytes(v1_pins)
    )
    v1_line = x2.line(TB2, "regex-log", runtime=v1)
    v1_carry = _carry(_carry_record(carried=v1_pins), pins=v1_pins)
    both = x2.run(evidence=[v1_line], cohort=v3, carried=[_carry(), v1_carry])
    assert _where(both, TB2, "regex-log")[0] == "listed"
    both = x2.run(evidence=[v1_line], cohort=v3, carried=[_excepting(f"{TB2}/regex-log"), v1_carry])
    assert _where(both, TB2, "regex-log")[0] == "not_seeded"
    current = x2.line(
        TB2, "regex-log", runtime=dict(RUNTIME_V3), observed_at="2026-11-09T00:00:00Z"
    )
    excepted = x2.run(
        evidence=[*lines, current], cohort=v3, carried=[_excepting(f"{TB2}/regex-log")]
    )
    where, task = _where(excepted, TB2, "regex-log")
    assert where == "listed" and task["evidence"] == current["evidence"]
    unexcepted = x2.run(evidence=[*lines, current], cohort=v3, carried=[_carry()])
    assert generate.sets_bytes(excepted) == generate.sets_bytes(unexcepted)


def test_carry_exception_an_excepted_task_reads_only_its_current_cohort_records(x2) -> None:
    """Of an excepted task's trial records only those whose observations show the current pin
    set are read: a carried record, and one that shows no cohort, are not; every other task reads
    every record, as before."""
    v3 = generate.Cohort.from_bytes(PIN_SET_V3)
    denied = [{"host": "example.org", "port": 443}]

    def where(records: list[dict], carry: generate.Carry) -> str:
        return _where(x2.run(seeding=records, cohort=v3, carried=[carry]), TB2, "regex-log")[0]

    excepting = _excepting(f"{TB2}/regex-log")
    failure = _record(
        TB2, "regex-log", decided_class="failed", reward_micros=0, grading_denied=denied
    )
    start = _record(TB2, "regex-log", "start_failed", start_error_code="sandbox_start_timeout")
    unavailable = {"agent": {"sandbox_id": "sbx-agent", "sl10": {"unavailable": "no view"}}}
    for record, reason in ((failure, "grading_host_denied"), (start, "start_failed")):
        for observations in (ON_V2, None, unavailable, _seen(PIN_SET_V3, "cpu-r3", result="fail")):
            shown = dict(record, observations=observations)
            assert where([shown], _carry()) == reason
            assert where([shown], excepting) == "not_seeded"
        assert where([dict(record, observations=ON_V3)], excepting) == reason
    # A completed 1,000,000 carried record is not read either: the task stays untested.
    passed = _fault(TB2, "regex-log", 2, decided_class="completed", reward_micros=FULL)
    fault = _fault(TB2, "regex-log", 1, "api_refused", observations=ON_V3)
    doc = x2.run(seeding=[fault, dict(passed, observations=ON_V2)], cohort=v3, carried=[excepting])
    assert _where(doc, TB2, "regex-log")[1]["detail"] == (
        "untested: 1 trial record decided nothing (platform_fault; codes api_refused)"
    )


def test_carry_exception_an_excepted_tasks_failed_record_without_a_reward_is_its_oracle_failure(
    x2,
) -> None:
    """An excepted task's current-cohort ``failed`` record without a reward or an install record
    (mteb-leaderboard's harness error) is its oracle failure, not a record that decides nothing. It
    holds no install result, so a task with an install step is not ``install_offline_failed``; its
    denied names still count. A ``platform_fault`` record, one without a class, and every other task
    keep the rule that such a record decides nothing."""
    v3 = generate.Cohort.from_bytes(PIN_SET_V3)

    def where(record: dict, carry: generate.Carry, set_id: str = TB2, task_id: str = "regex-log"):
        reason, entry = _where(
            x2.run(seeding=[record], cohort=v3, carried=[carry]), set_id, task_id
        )
        return reason, entry.get("detail")

    excepting = _excepting(f"{TB2}/regex-log", f"{SWE}/{SWE_TASK}")
    harness_error = _fault(
        TB2, "regex-log", 1, "harness_error", decided_class="failed", observations=ON_V3
    )
    oracle_failed = ("oracle_failed", "the oracle did not complete at 1,000,000")
    assert where(harness_error, _carry()) == (
        "not_seeded",
        "untested: 1 trial record decided nothing (class failed with no reward and no install "
        "record; codes harness_error)",
    )
    assert where(harness_error, excepting) == oracle_failed
    for kept in ({"class": "platform_fault"}, {"class": None}):
        reason, detail = where(dict(harness_error, **kept), excepting)
        assert reason == "not_seeded" and detail.startswith("untested: 1 trial record")
    swe = _fault(
        SWE,
        SWE_TASK,
        1,
        "harness_error",
        decided_class="failed",
        has_install_step=True,
        observations=_seen(PIN_SET_V3, "cpu-r3", roles=("agent", "grader")),
    )
    assert where(swe, _carry(), SWE, SWE_TASK)[0] == "not_seeded"
    assert where(swe, excepting, SWE, SWE_TASK) == oracle_failed
    denied = dict(harness_error, grading_denied=[{"host": "example.org", "port": 443}])
    assert where(denied, excepting)[0] == "grading_host_denied"
    # The same record on the carried cohort is not read.
    assert where(dict(harness_error, observations=ON_V2), excepting) == (
        "not_seeded",
        "no accepting-sweep evidence",
    )


@pytest.mark.parametrize(
    "observations, seen",
    [
        (ON_V3, True),
        (_seen(PIN_SET_V3, "cpu-snp-s2"), True),
        (_seen(PIN_SET_V3, "cpu-r3", roles=("agent", "grader")), True),
        (None, False),
        ({}, False),
        (ON_V2, False),
        (_seen(PIN_SET_V3, "cpu-r3", result="fail"), False),
        (_seen(PIN_SET_V3, "cpu-r2"), False),
        ({**ON_V3, "grader": ON_V2["agent"]}, False),
        ({"agent": {"sandbox_id": "sbx-agent", "sl10": {"unavailable": "no view"}}}, False),
        ({"agent": {"unavailable": "no agent sandbox"}}, False),
        ({"agent": {"sl10": dict(ON_V3["agent"]["sl10"], measurement_name=["cpu-r3"])}}, False),
        ({"agent": {"sl10": dict(ON_V3["agent"]["sl10"], pin_set_sha256=None)}}, False),
    ],
    ids=[
        "v3",
        "v3-other-release",
        "v3-two-roles",
        "none",
        "empty",
        "v2",
        "sl10-failed",
        "measurement-of-v2",
        "one-role-on-v2",
        "sl10-unavailable",
        "role-unavailable",
        "measurement-not-a-string",
        "no-pin-set",
    ],
)
def test_carry_exception_a_records_cohort_is_every_roles_passing_sl10_summary(
    observations, seen
) -> None:
    v3 = generate.Cohort.from_bytes(PIN_SET_V3)
    assert v3.observed({"observations": observations}) is seen


def test_carry_exception_a_records_exceptions_are_read() -> None:
    assert _carry().exceptions == frozenset()
    assert _carry(_carry_record(exceptions=[])).exceptions == frozenset()
    carry = _excepting(f"{TB2}/regex-log", "terminal-bench-2-1/mteb-leaderboard")
    assert carry.exceptions == {(TB2, "regex-log"), ("terminal-bench-2-1", "mteb-leaderboard")}
    assert _excepting(f"{SWE}/{SWE_TASK}").exceptions == {(SWE, SWE_TASK)}


@pytest.mark.parametrize(
    "exceptions, message",
    [
        (f"{TB2}/regex-log", "the record's exceptions are not a list of <set_id>/<task_id>"),
        (None, "the record's exceptions are not a list"),
        ({TB2: "regex-log"}, "the record's exceptions are not a list"),
        ([1], "the record's exception 1 is not <set_id>/<task_id>"),
        ([[TB2, "regex-log"]], "is not <set_id>/<task_id>"),
        (["regex-log"], "the record's exception 'regex-log' is not"),
        ([f"{TB2}/regex-log/x"], "is not <set_id>/<task_id>"),
        (["Terminal-Bench-2/regex-log"], "is not <set_id>/<task_id>"),
        ([f"{TB2}/"], "is not <set_id>/<task_id>"),
        (["/regex-log"], "is not <set_id>/<task_id>"),
        ([f" {TB2}/regex-log"], "is not <set_id>/<task_id>"),
        ([f"{TB2}/regex-log\n"], "is not <set_id>/<task_id>"),
        ([f"{TB2}/regex-log", f"{TB2}/regex-log"], f"names the exception {TB2}/regex-log twice"),
    ],
    ids=[
        "a-string",
        "null",
        "an-object",
        "a-number",
        "a-pair",
        "no-set",
        "two-slashes",
        "upper-case-set",
        "no-task",
        "empty-set",
        "space",
        "newline",
        "twice",
    ],
)
def test_carry_exception_a_records_exceptions_are_distinct_set_task_ids(
    exceptions, message
) -> None:
    with pytest.raises(generate.GenerateError, match=re.escape(message)):
        _carry(_carry_record(exceptions=exceptions))


@pytest.mark.parametrize(
    "item", [f"{TB2}/no-such-task", "no-such-set/regex-log", f"{SWE}/regex-log"]
)
def test_carry_exception_an_exception_names_a_candidate_task_of_the_task_list(x2, item) -> None:
    """An exception that names no candidate task would except nothing; it is refused."""
    v3 = generate.Cohort.from_bytes(PIN_SET_V3)
    with pytest.raises(generate.GenerateError, match=re.escape(f"excepts {item}, which is no")):
        x2.run(cohort=v3, carried=[_excepting(item)])


# ------------------------------------------------------------------ hosted passes verified


class HostedPasses:
    """Hosted passes from the signed model-run seed fixture B1-01 (terminus-2 on Kimi K2.6 TEE in
    terminal-bench-2: t1 regex-log completed at 1,000,000, t2 train-fasttext failed), exported
    with a pin set v2 naming the fixture's release and measurement as the current cohort."""

    def __init__(self, x2: X2) -> None:
        self.x2 = x2
        self.bundles = x2.tmp / "bundles"
        self.bundles.mkdir(exist_ok=True)
        self.views = {f: bundle.load(f) for f in ("B1-01", "B1-05", "SR-01")}
        self.runner_shas = [canonical_sha256(bundle.runner_record(f)) for f in self.views]
        session = self.views["B1-01"]["runner"]["session"]
        self.release = (session["release_id"], [session["measurement_name"]])
        self.pins = _pin_set(self.release)

    def export(self, fid: str = "B1-01", **options) -> str:
        options.setdefault("pin_set", self.pins)
        return bundle.write(self.bundles, bundle.export(self.views[fid], **options))

    @staticmethod
    def entry(digest: str, trial: str = "t1", task: str = "regex-log", reward: int = FULL):
        return {
            "task_id": task,
            "evidence": {
                "kind": "model",
                "ref": f"trial:{trial}",
                "reward_micros": reward,
                "observed_at": REVIEWED_AT,
            },
            "bundle_sha256": digest,
        }

    def run(self, passes: dict, **inputs) -> dict:
        inputs.setdefault("cohort", generate.Cohort.from_bytes(self.pins))
        inputs.setdefault("runner_records", self.runner_shas)
        return self.x2.run(hosted_pass=passes, bundles=self.bundles, **inputs)


def test_carry_a_hosted_pass_from_a_run_before_e2ee_is_refused(x2) -> None:
    """A pass whose export meets every other check (verified, a model run of the set with
    its run checks, a registered runner, the trial completed at the evidence's reward, every TD
    in the current cohort) is refused when its run is from before E2EE: B1-01 is a run spec v8
    run (v2's shape) whose Chutes TEE model was called in plaintext, so its runner recorded no
    ``run_limits.model_attestation`` and its report has no J13 row."""
    hp = HostedPasses(x2)
    digest = hp.export()
    run = ev.verify_export(ev.read_export((hp.bundles / f"{digest}.tar").read_bytes()))
    assert run.spec["schema"] == "chutes.sandbox-run-spec.v8" and run.spec["model"]["model"] == (
        "moonshotai/Kimi-K2.6-TEE"
    )
    assert generate._model_attestation(run) is None and generate._j13(run, "t1") is None
    with pytest.raises(generate.GenerateError) as refused:
        hp.run({TB2: hp.entry(digest)})
    assert str(refused.value) == (
        f"--hosted-pass {TB2}: run_limits.model_attestation.required is not true: the runner "
        "recorded no model attestation (a model that needs none, or a run before E2EE)"
    )


@pytest.mark.parametrize(
    "case, message",
    [
        ("old-form", "a pass is {task_id, evidence, bundle_sha256}"),
        ("kind", "its evidence is not model evidence"),
        ("ref", "its evidence ref names no trial"),
        ("reward-type", "no integer reward_micros"),
        ("digest", "bundle_sha256 is not a sha256"),
        ("no-export", "is not given or not verifiable"),
        ("tampered", "is not given or not verifiable"),
        ("runner", "runner record is not a registered runner build record"),
        ("other-set", "the export is not a run of the set"),
        ("oracle", "the export is not a model run"),
        ("run-checks", "the run's J8, J11, runner chain or a rule did not hold"),
        ("other-trial", "the trial is not in the export, or is another task's"),
        ("failed-trial", "the trial was not decided completed as the runner signed it"),
        ("decided-not-signed", "the trial was not decided completed as the runner signed it"),
        ("reward", "the evidence's reward is not the trial's signed reward"),
        ("carried-cohort", "is not in the current cohort"),
        ("runner-td-cohort", "the runner TD"),
        ("runner-td-another-session", "has no verified runtime"),
        ("agent-td-cohort", "the agent TD"),
        ("unknown-set", "--hosted-pass names 'nope', not a set of the task list"),
        ("not-object", "--hosted-pass is"),
    ],
)
def test_carry_a_hosted_pass_that_its_export_does_not_support_refuses_the_run(
    x2, monkeypatch, case, message
) -> None:
    """Each check of ``hosted_pass_ok`` before the two attestation checks on its own, on the
    seed-run fixtures from before E2EE (the two attestation checks stubbed as passing, so that the
    refusal is this check's): the export accepted by ``verify_export`` and bound to the pass. The
    checks on an attested E2EE run's export, with nothing stubbed, are in
    ``test_carry_an_e2ee_pass_its_export_does_not_support_refuses_the_run``."""
    monkeypatch.setattr(generate, "_model_attestation", lambda run: {"required": True})
    monkeypatch.setattr(generate, "_j13", lambda run, trial_id: "pass")
    hp = HostedPasses(x2)
    digest = hp.export()
    entry, set_id, inputs = hp.entry(digest), TB2, {}
    if case == "old-form":
        del entry["bundle_sha256"]
    elif case == "kind":
        entry["evidence"]["kind"] = "oracle"
    elif case == "ref":
        entry["evidence"]["ref"] = "sandbox:sbx-1"
    elif case == "reward-type":
        entry["evidence"]["reward_micros"] = "1000000"
    elif case == "digest":
        entry["bundle_sha256"] = "E" * 64
    elif case == "no-export":
        entry["bundle_sha256"] = "e" * 64
    elif case == "tampered":
        path = hp.bundles / f"{digest}.tar"
        path.write_bytes(path.read_bytes() + b"\0" * 512)  # another digest under this name
    elif case == "runner":
        inputs["runner_records"] = ["8" * 64]
    elif case == "other-set":
        set_id = SWE
    elif case == "oracle":
        entry = hp.entry(hp.export("SR-01"))
    elif case == "run-checks":
        entry = hp.entry(hp.export("B1-05"))
    elif case == "other-trial":
        entry["evidence"]["ref"] = "trial:t2"
    elif case == "failed-trial":
        entry = hp.entry(digest, trial="t2", task="train-fasttext", reward=0)
    elif case == "decided-not-signed":
        # The API states t2 completed although the runner signed it failed (J8 does not compare
        # them).
        view = copy.deepcopy(hp.views["B1-01"])
        view["results"]["t2"] = {"class": "completed", "detail_codes": [], "source": "runner"}
        hp.views["B1-01"] = view
        entry = hp.entry(hp.export(), trial="t2", task="train-fasttext", reward=0)
    elif case in ("runner-td-cohort", "agent-td-cohort"):
        view = hp.views["B1-01"]
        sandbox_id = (
            view["runner"]["sandbox_id"]
            if case == "runner-td-cohort"
            else next(
                s["sandbox_id"]
                for task in view["manifest"]["tasks"]
                for a in task["attempts"]
                if a["trial_id"] == "t1"
                for s in a["sandboxes"]
            )
        )
        other = _sha_bytes(_pin_set(("r-other", [hp.release[1][0]])))

        def restate(out: dict) -> None:  # the API's attestation view names another pin set
            path = f"tds/{sandbox_id}/attestation.json"
            out[path] = json.dumps(dict(json.loads(out[path]), pin_set_sha256=other)).encode()

        entry = hp.entry(hp.export(edit=restate))
    elif case == "runner-td-another-session":
        runner_id = hp.views["B1-01"]["runner"]["sandbox_id"]

        def another(out: dict) -> None:  # the API's runner view attests another session document
            path = f"tds/{runner_id}/attestation.json"
            doc = json.loads(out[path])
            doc["session"]["document"] = dict(doc["session"]["document"], nonce="another")
            out[path] = json.dumps(doc).encode()

        entry = hp.entry(hp.export(edit=another))
    elif case == "reward":
        entry["evidence"]["reward_micros"] = FULL - 1
    elif case == "carried-cohort":
        current = _pin_set(("r-next", ["cpu-next"]))
        record = _carry_record(carried=hp.pins, current=current)
        inputs["cohort"] = generate.Cohort.from_bytes(current)
        inputs["carried"] = [
            generate.Carry.load(hp.pins, record, inputs["cohort"], "test"),
        ]
    elif case == "unknown-set":
        set_id = "nope"
    passes: object = {set_id: entry}
    if case == "not-object":
        passes = [entry]
    with pytest.raises(generate.GenerateError, match=re.escape(message)):
        hp.run(passes, **inputs)


def test_carry_the_two_attestation_checks_take_only_required_true_and_j13_pass(
    x2, monkeypatch
) -> None:
    """The two attestation checks on their own, each value the readers can give (stubbed on B1-01,
    whose other checks pass): ``model_attestation`` only with ``required`` exactly true, then J13
    only ``pass``; a report without a J13 row for the trial (a run spec of v2's shape) is named as
    such."""
    hp = HostedPasses(x2)
    entry = hp.entry(hp.export())
    for attestation in (None, {"required": False}, {"required": "yes"}, {"required": 1}, {}):
        monkeypatch.setattr(generate, "_model_attestation", lambda run, a=attestation: a)
        with pytest.raises(generate.GenerateError, match="model_attestation.required is not true"):
            hp.run({TB2: copy.deepcopy(entry)})
    monkeypatch.setattr(generate, "_model_attestation", lambda run: {"required": True})
    for j13, message in (
        (None, "the report has no J13 row for the trial (not a run spec v3 model run)"),
        ("fail", "J13 is 'fail' for the trial, not 'pass'"),
        ("unproven", "J13 is 'unproven' for the trial, not 'pass'"),
        ("not_applicable", "J13 is 'not_applicable' for the trial, not 'pass'"),
    ):
        monkeypatch.setattr(generate, "_j13", lambda run, trial_id, r=j13: r)
        with pytest.raises(generate.GenerateError) as refused:
            hp.run({TB2: copy.deepcopy(entry)})
        assert str(refused.value) == f"--hosted-pass {TB2}: {message}"
    seen: list[str] = []
    monkeypatch.setattr(generate, "_j13", lambda run, trial_id: seen.append(trial_id) or "pass")
    hp.run({TB2: copy.deepcopy(entry)})
    assert seen == ["t1"]


def test_carry_the_model_attestation_is_the_one_runner_run_limits_records() -> None:
    """``_model_attestation`` reads the runner's one ``run_limits`` record; a second one (J13
    reads the first) gives none, so the pass is refused (fail closed)."""
    attestation = {
        "required": True,
        "measurements_call_id": "m-0001",
        "measurements_sha256": "a" * 64,
        "measurements_bytes": 1,
    }

    def limits(observer: str = "runner", **data) -> dict:
        return {"observer": observer, "op": "run_limits", "data": data}

    def read(*records: dict):
        return generate._model_attestation(SimpleNamespace(records=list(records)))

    assert read(limits(model_attestation=attestation)) == attestation
    assert read(limits(source_call_id="c0001")) is None  # a model that needs no attestation
    twice = (limits(model_attestation=attestation), limits(model_attestation=attestation))
    assert read(*twice) is None
    assert read(limits("sandbox", model_attestation=attestation)) is None
    assert read() is None


# ------------------------------------------- hosted passes from an attested E2EE run's export


class E2eePasses:
    """Hosted passes from the attested, end-to-end encrypted Chutes TEE model run that client
    0.4.5's R7 tests verify (``tests/fakes/e2ee_run.py``): the runtime's golden run GT-02 as a run
    spec v3 run of ``moonshotai/Kimi-K2.6-TEE`` on shared VMs, with the runner VM's attestation
    records (``run_limits.model_attestation`` naming Chutes' measurement list, the chute's evidence
    with the instance verdicts, Intel's collateral, NVIDIA's answers and key set, both chat calls
    encrypted to the instance the runner passed). Its t1 is astropy__astropy-12907 of
    ``swe_bench_verified``, completed at 1,000,000. Nothing is stubbed: the verdicts are the shared
    evaluator's (J13 recomputed from the stored bodies), under the test roots and NRAS key
    ``e2ee_run.pinned`` installs. The fixture's SWE-bench Verified set takes the run's set id; the
    current cohort is the pin set the export carries (``pins/pin-set.json``). The shared runner
    corpus (sek8s ``sandbox_runner_v3``) holds no E2EE run; this export is the repository's attested
    run."""

    SET = "swe_bench_verified"
    TASK = "astropy__astropy-12907"

    def __init__(self, x2: X2, monkeypatch) -> None:
        self.x2 = x2
        self.pinned = e2ee_run.pinned(monkeypatch)
        for doc in (x2.candidate, x2.task_list):
            _set(doc, SWE)["set_id"] = self.SET
        for task in _set(x2.candidate, self.SET)["tasks"]:  # each build is its own set's
            for variant, identity in task["images"].items():
                if identity is not None:
                    task["images"][variant] = x2.build(self.SET, task["task_id"], variant)
        self.bundles = x2.tmp / "bundles"
        self.bundles.mkdir(exist_ok=True)
        self.pins = b""
        self.runner_shas: list[str] = []

    def write(self, members: dict[str, bytes]) -> str:
        """The export written as ``<bundles>/<sha256>.tar``; the first one written names the
        current cohort (its pin set) and the registered runner record."""
        digest = bundle.write(self.bundles, e2.tar(members))
        if not self.pins:
            self.pins = members["pins/pin-set.json"]
        run = self.verified(digest)
        if run.runner_record_sha256 not in self.runner_shas:
            self.runner_shas.append(str(run.runner_record_sha256))
        return digest

    def export(self, **options) -> str:
        return self.write(e2ee_run.members(self.pinned, **options))

    def plain_export(self, **options) -> str:
        """GT-02 under run spec v3 calling a Chutes model that is not TEE, in plaintext."""
        return self.write(e3.shared_run_members(self.pinned.roots, plain_model=True, **options))

    def verified(self, digest: str):
        return ev.verify_export(ev.read_export((self.bundles / f"{digest}.tar").read_bytes()))

    def entry(self, digest: str, **options) -> dict:
        return HostedPasses.entry(digest, task=self.TASK, **options)

    def run(self, passes: dict, **inputs) -> dict:
        inputs.setdefault("cohort", generate.Cohort.from_bytes(self.pins))
        inputs.setdefault("runner_records", self.runner_shas)
        return self.x2.run(hosted_pass=passes, bundles=self.bundles, **inputs)


def test_carry_an_attested_e2ee_runs_pass_lists_its_set(x2, monkeypatch) -> None:
    """On a real E2EE export: ``verify_export`` accepts it, the runner's one ``run_limits`` names
    ``model_attestation`` with ``required`` true, J13 is ``pass`` for t1 (a trial row), and every
    TD is in the current cohort; so the pass is accepted with no
    check stubbed, the set lists once a task reaches the threshold, and the generation record
    names the pass with its export."""
    ep = E2eePasses(x2, monkeypatch)
    digest = ep.export()
    run = ep.verified(digest)
    attestation = generate._model_attestation(run)
    assert attestation["required"] is True and attestation["measurements_call_id"] is not None
    assert generate._j13(run, "t1") == "pass"
    assert [r["trial_id"] for r in run.report["rules"] if r["id"] == "J13"] == ["t1"]
    entry = ep.entry(digest)
    doc = ep.run({ep.SET: copy.deepcopy(entry)})
    assert _set(doc, ep.SET)["status"] == "in_progress"  # no listed task reaches the threshold
    task_id = "pytest-dev__pytest-5809"  # both images registered, an install step
    agent = next(s for s in run.trials()["t1"].sandboxes if s["role"] == "agent")
    runtime = ev.runtime_from(
        run.session(agent["sandbox_id"]) or {}, run.attestation(agent["sandbox_id"]) or {}
    )
    assert runtime["pin_set_sha256"] == _sha_bytes(ep.pins)
    line = x2.line(ep.SET, task_id, runtime=runtime)
    record = _record(
        ep.SET,
        task_id,
        decided_class="completed",
        reward_micros=FULL,
        has_install_step=True,
        install_record={"exit_code": 0, "timed_out": False},
    )
    doc = ep.run({ep.SET: copy.deepcopy(entry)}, evidence=[line], seeding=[record])
    assert _set(doc, ep.SET)["status"] == "listed"
    validate_catalog(doc)
    sets_inputs = generate.SetsInputs(
        mode="x2",
        candidate=x2.candidate,
        task_list=x2.task_list,
        reviewed_at=REVIEWED_AT,
        source_commit=SOURCE_COMMIT,
        hosted_pass={ep.SET: entry},
        cohort=generate.Cohort.from_bytes(ep.pins),
    )
    generation = generate.generation_record(sets_inputs, doc, generate.sets_bytes(doc))
    assert generation["hosted_passes"] == [
        {
            "set_id": ep.SET,
            "task_id": ep.TASK,
            "bundle_sha256": digest,
            "trial_id": "t1",
            "reward_micros": FULL,
        }
    ]
    assert generation["pin_sets"][0]["listed"] == [f"{ep.SET}/{task_id}"]


def _plaintext_second_chat(item: e2ee_run.Material) -> None:
    item.chats[1].plaintext = True


@pytest.mark.parametrize(
    "case, message",
    [
        ("not-attested", "run_limits.model_attestation.required is not true: the runner recorded"),
        ("j13-unproven", "J13 is 'unproven' for the trial, not 'pass'"),
        ("plaintext-chat", "the run's J8, J11, runner chain or a rule did not hold"),
        ("tampered", "is not given or not verifiable"),
        ("runner", "runner record is not a registered runner build record"),
        ("reward", "the evidence's reward is not the trial's signed reward"),
        ("other-trial", "the trial is not in the export, or is another task's"),
        ("carried-cohort", "is not in the current cohort"),
        ("runner-td-cohort", "the runner TD"),
        ("agent-td-cohort", "the agent TD"),
        ("grader-td-cohort", "the grader TD"),
    ],
)
def test_carry_an_e2ee_pass_its_export_does_not_support_refuses_the_run(
    x2, monkeypatch, case, message
) -> None:
    """Each check of ``hosted_pass_ok`` on the attested run's export, nothing stubbed:
    - ``not-attested``: GT-02 under run spec v9 calling a Chutes model that is not TEE (J13
      ``not_applicable``; the runner recorded no ``model_attestation``);
    - ``j13-unproven``: the API states t1's J13 ``unproven`` (it could not re-read a body) while
      the export's bytes recompute ``pass``; the report takes the API's;
    - ``plaintext-chat``: the second chat call on the plaintext route, which fails J13 for every
      trial, so the run checks fail first;
    - the export's integrity, the runner build, the evidence's binding, and the cohort of the
      runner TD and of the trial's shared TDs (the API's attestation views naming another pin
      set),
      and of a carried pin set."""
    ep = E2eePasses(x2, monkeypatch)
    digest = ep.export()
    entry, inputs = ep.entry(digest), {}
    run = ep.verified(digest)
    roles = {s["role"]: s["sandbox_id"] for s in run.trials()["t1"].sandboxes}
    roles["runner"] = run.view["runner"]["sandbox_id"]
    if case == "not-attested":
        plain = ep.plain_export()
        other = ep.verified(plain)
        assert other.spec["schema"] == "chutes.sandbox-run-spec.v9" and other.run_checks_pass()
        assert generate._model_attestation(other) is None
        assert generate._j13(other, "t1") == "not_applicable"
        entry = ep.entry(plain)
    elif case == "j13-unproven":

        def unproven(out: dict) -> None:  # the API's statement of the run's rules
            stated = json.loads(out["run/crosscheck.json"])
            for rule in stated["rules"]:
                if rule["id"] == "J13" and rule["trial_id"] == "t1":
                    rule["result"] = "unproven"
            out["run/crosscheck.json"] = e2.canonical(stated)

        stated = ep.export(edit=unproven)
        other = ep.verified(stated)
        assert ss.model_attestation_detail(other.view)["trials"] == {"t1": "pass"}  # the bytes'
        assert generate._j13(other, "t1") == "unproven" and other.run_checks_pass()
        entry = ep.entry(stated)
    elif case == "plaintext-chat":
        plaintext = ep.export(tamper=_plaintext_second_chat)
        assert generate._j13(ep.verified(plaintext), "t1") == "fail"
        entry = ep.entry(plaintext)
    elif case == "tampered":
        path = ep.bundles / f"{digest}.tar"
        path.write_bytes(path.read_bytes() + b"\0" * 512)  # another digest under this name
    elif case == "runner":
        inputs["runner_records"] = ["8" * 64]
    elif case == "reward":
        entry["evidence"]["reward_micros"] = FULL - 1
    elif case == "other-trial":
        entry["evidence"]["ref"] = "trial:t2"
    elif case == "carried-cohort":
        current = _pin_set(("r-next", ["cpu-next"]))
        inputs["cohort"] = generate.Cohort.from_bytes(current)
        inputs["carried"] = [
            generate.Carry.load(
                ep.pins, _carry_record(carried=ep.pins, current=current), inputs["cohort"], "test"
            ),
        ]
    elif case.endswith("-td-cohort"):
        sandbox_id = roles[case[: -len("-td-cohort")]]
        other = _sha_bytes(_pin_set(("r-other", ["cpu-other"])))

        def restate(out: dict) -> None:  # the API's attestation view names another pin set
            path = f"tds/{sandbox_id}/attestation.json"
            out[path] = json.dumps(dict(json.loads(out[path]), pin_set_sha256=other)).encode()

        entry = ep.entry(ep.export(edit=restate))
    with pytest.raises(generate.GenerateError, match=re.escape(message)):
        ep.run({ep.SET: entry}, **inputs)


def test_carry_catalog_sequence_4s_form_on_the_cli_takes_an_attested_pass(
    tmp_path, monkeypatch, capsys
) -> None:
    """Catalog sequence 4's invocation:
    ``--pins <current> --pins <carried> --carry <carried>=<carry record> --hosted-pass <passes>``,
    with the attested run's export in ``--bundles`` and its runner record in
    ``--runner-record-sha256``. The pass is accepted from the attestation fields in the export
    (nothing stubbed); a carried line and a current one list; and the generation record names both
    pin sets, the carry record and the pass."""
    x2 = X2(tmp_path)
    ep = E2eePasses(x2, monkeypatch)
    digest = ep.export()
    run = ep.verified(digest)
    agent = next(s for s in run.trials()["t1"].sandboxes if s["role"] == "agent")
    runtime = ev.runtime_from(
        run.session(agent["sandbox_id"]) or {}, run.attestation(agent["sandbox_id"]) or {}
    )
    task_id = "pytest-dev__pytest-5809"
    files = {
        "candidate.json": json.dumps(x2.candidate).encode(),
        "installed.json": json.dumps(x2.task_list).encode(),
        "current.json": ep.pins,
        "carried.json": PIN_SET,
        "recheck.json": _carry_record(carried=PIN_SET, current=ep.pins),
        "lines.jsonl": (
            json.dumps(x2.line(TB2, "regex-log"))  # pin set PIN_SET's runtime: carried
            + "\n"
            + json.dumps(x2.line(ep.SET, task_id, runtime=runtime))
            + "\n"
        ).encode(),
        "seeding.jsonl": (
            json.dumps(
                _record(
                    ep.SET,
                    task_id,
                    decided_class="completed",
                    reward_micros=FULL,
                    has_install_step=True,
                    install_record={"exit_code": 0, "timed_out": False},
                )
            )
            + "\n"
        ).encode(),
        "passes.json": json.dumps({ep.SET: ep.entry(digest)}).encode(),
    }
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    out, rec = tmp_path / "out.json", tmp_path / "generation.json"
    carried = str(tmp_path / "carried.json")
    facts = facts_for(tmp_path / "candidate.json", tmp_path)
    argv = [
        "sets",
        "--mode",
        "x2",
        "--candidate",
        str(tmp_path / "candidate.json"),
        "--candidate-sha256",
        _sha(tmp_path / "candidate.json"),
        "--task-list",
        str(tmp_path / "installed.json"),
        "--task-list-sha256",
        _sha(tmp_path / "installed.json"),
        "--reviewed-at",
        REVIEWED_AT,
        "--source-commit",
        SOURCE_COMMIT,
        "--out",
        str(out),
        "--pins",
        str(tmp_path / "current.json"),
        "--pins",
        carried,
        "--carry",
        f"{carried}={tmp_path / 'recheck.json'}",
        "--exclusions",
        str(facts),
        "--exclusions-sha256",
        _sha(facts),
        "--evidence",
        str(tmp_path / "lines.jsonl"),
        "--seeding-records",
        str(tmp_path / "seeding.jsonl"),
        "--bundles",
        str(ep.bundles),
        "--runner-record-sha256",
        str(run.runner_record_sha256),
        "--hosted-pass",
        str(tmp_path / "passes.json"),
        "--generation-record",
        str(rec),
    ]
    assert generate.main(argv) == 0, capsys.readouterr().err
    assert capsys.readouterr().out == f"ok {_sha(out)} {out}\nrecord {_sha(rec)} {rec}\n"
    doc = json.loads(out.read_text())
    assert _set(doc, ep.SET)["status"] == "listed"
    assert _where(doc, ep.SET, task_id)[0] == "listed"
    assert _where(doc, TB2, "regex-log")[0] == "listed"
    record = json.loads(rec.read_text())
    assert [(p["role"], p["pin_set_sha256"], p["listed"]) for p in record["pin_sets"]] == [
        ("current", _sha_bytes(ep.pins), [f"{ep.SET}/{task_id}"]),
        ("carried", _sha_bytes(PIN_SET), [f"{TB2}/regex-log"]),
    ]
    assert record["pin_sets"][1]["carry_record_sha256"] == _sha(tmp_path / "recheck.json")
    assert record["hosted_passes"] == [
        {
            "set_id": ep.SET,
            "task_id": ep.TASK,
            "bundle_sha256": digest,
            "trial_id": "t1",
            "reward_micros": FULL,
        }
    ]


def test_carry_a_hosted_pass_on_the_cli_needs_the_generation_record(tmp_path, capsys) -> None:
    out = tmp_path / "out.json"
    passes = tmp_path / "passes.json"
    passes.write_text(json.dumps({TB2: HostedPasses.entry("e" * 64)}))
    assert generate.main(_x2_argv(tmp_path, out, "--hosted-pass", str(passes))) == 1
    assert "--generation-record is required" in capsys.readouterr().err
    rec = tmp_path / "generation.json"
    argv = _x2_argv(tmp_path, out, "--hosted-pass", str(passes), "--generation-record", str(rec))
    assert generate.main(argv) == 1
    assert "is not given or not verifiable" in capsys.readouterr().err
    assert not out.exists() and not rec.exists()


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------ accepting lines only


def _x2_argv(tmp_path: Path, out: Path, *extra: str) -> list[str]:
    pins = tmp_path / "pins.json"
    pins.write_bytes(PIN_SET)
    argv = _x1_argv(out, *extra)
    argv[argv.index("x1")] = "x2"
    facts = facts_for(Path(argv[argv.index("--candidate") + 1]), tmp_path)
    return argv + [
        "--pins",
        str(pins),
        "--exclusions",
        str(facts),
        "--exclusions-sha256",
        _sha(facts),
    ]


@pytest.mark.parametrize("flag", ["--evidence", "--seeding-records"])
@pytest.mark.parametrize("sweep", ["discovery", None])
def test_a_discovery_line_or_one_without_sweep_refuses_the_run(tmp_path, capsys, flag, sweep):
    x2 = X2(tmp_path)
    good = (
        x2.line(TB2, "regex-log")
        if flag == "--evidence"
        else _record(TB2, "regex-log", decided_class="completed", reward_micros=FULL)
    )
    bad = dict(good, sweep=sweep)
    if sweep is None:
        del bad["sweep"]
    path = tmp_path / "lines.jsonl"
    path.write_text(json.dumps(good) + "\n" + json.dumps(bad) + "\n")
    out = tmp_path / "out.json"
    assert generate.main(_x2_argv(tmp_path, out, flag, str(path))) == 1
    err = capsys.readouterr().err
    assert f"{path}:2: sweep {sweep!r} is not accepting" in err
    assert not out.exists()
    path.write_text(json.dumps(good) + "\n")
    assert generate.main(_x2_argv(tmp_path, out, flag, str(path))) == 0
    assert out.exists()


def test_the_exclusion_reasons_keep_the_briefs_precedence() -> None:
    assert generate.EXCLUSION_REASONS == EXCLUSION_REASONS
    assert EXCLUSION_REASONS[0] == "leak_check_refused" and EXCLUSION_REASONS[-1] == "not_seeded"


# --------------------------------------------------------------------- named sets and QA sets

SV3 = "terminal-bench-3"
QA_SET_IDS = ["hle", "gpqa", "healthbench", "graphwalks"]


def _sv_shell(x2: X2, set_id: str = SV3) -> dict:
    """A separate-verifier Harbor set's shell, as the vms base names it (no task, no exclusion)."""
    from chutes_sandboxes.catalog import SEPARATE_VERIFIER_LABEL

    shell = copy.deepcopy(_set(x2.task_list, TB2))
    shell.update(
        set_id=set_id,
        status="in_progress",
        grading={"mode": "separate_verifier", "label": SEPARATE_VERIFIER_LABEL},
        tasks=[],
        excluded_tasks=[],
        excluded={"multi_step": None, "separate_verifier": None, "other": 0},
    )
    shell["source"] = dict(shell["source"], pin="2b0442c3c583b710ca8da14c8e601b99f2f1f244")
    return shell


def _qa_packs(**changes) -> dict:
    """A packs summary for every hosted QA configuration (synthetic digests; the pins' counts and
    replies_visible)."""
    from chutes_sandboxes.qa.convert import sources

    packs = {}
    for entry in sources()["sets"].values():
        if not entry.get("hosted"):
            continue
        for config_id, config in entry["configs"].items():
            packs[config_id] = {
                "pack_sha256": _h(f"pack:{config_id}"),
                "items": config["items"],
                "replies_visible": entry["replies_visible"],
                "files": {
                    "index.json": _h(f"index:{config_id}"),
                    "keys.jsonl": _h(f"keys:{config_id}"),
                    "scan.json": _h(f"scan:{config_id}"),
                    "prompts.jsonl": _h(f"prompts:{config_id}"),
                },
                "scan_strings": 0,
                "self_check": {"self_check": "synthetic"},
            }
    for config_id, change in changes.items():
        packs[config_id.replace("_", "-")] = change
    return {"schema": "synthetic.packs-summary", "packs": packs}


def _loaded_packs(tmp_path: Path, doc: dict | None = None) -> dict:
    path = tmp_path / "packs-summary.json"
    path.write_text(json.dumps(doc if doc is not None else _qa_packs()))
    return generate.load_qa_packs(path, _sha(path))


def test_a_named_set_is_in_progress_with_no_task_decided(x2) -> None:
    plain = x2.run()
    x2.task_list["sets"].append(_sv_shell(x2))
    with pytest.raises(generate.GenerateError, match="no candidate entry; every task must be"):
        x2.run()
    doc = x2.run(named_sets=(SV3,))
    item = _set(doc, SV3)
    assert item["status"] == "in_progress" and item["tasks"] == [] and item["excluded_tasks"] == []
    assert item["excluded"] == {"multi_step": None, "separate_verifier": None, "other": 0}
    assert item["recommended_allow"] == _sv_shell(x2)["recommended_allow"]
    # A separate-verifier set keeps the task list's grading hosts (here its R, as for
    # Terminal-Bench 3.0/4.0/4.1)
    assert item["grading_hosts"] == _sv_shell(x2)["grading_hosts"] == item["recommended_allow"]
    assert item["grading_hosts"]
    assert item["source"]["note"] == (
        f"Harbor {SV3} at 2b0442c3c583; catalog X2 (generate.py sets --mode x2). Listed 0; "
        "excluded 0."
    )
    assert [s["set_id"] for s in doc["sets"]] == [s["set_id"] for s in plain["sets"]] + [SV3]
    for other in plain["sets"]:  # every other set as before
        assert _set(doc, other["set_id"]) == other
    validate_catalog(doc)


def test_a_named_set_takes_the_reviewed_note_fields_and_allow_file(x2) -> None:
    x2.task_list["sets"].append(_sv_shell(x2))
    rules = [{"host": "pypi.org", "ports": [443]}]
    x2.allow[SV3] = rules
    labels = [{"label": "fixed_clock", "text": "synthetic"}]
    doc = x2.run(
        named_sets=(SV3,),
        set_notes={SV3: "A reviewed note."},
        set_fields={SV3: {"headline": "mean_reward", "labels": labels}},
    )
    item = _set(doc, SV3)
    assert item["recommended_allow"] == rules
    assert item["source"]["note"].endswith("Listed 0; excluded 0. A reviewed note.")
    assert (item["headline"], item["labels"]) == ("mean_reward", labels)
    validate_catalog(doc)


def test_a_separate_verifier_sets_grading_hosts_come_from_the_task_list(x2) -> None:
    """A separate-verifier Harbor set's grading hosts are the task list's: R where the task list
    names its R (the final R, an allow file's included), none where it names none
    (Terminal-Bench-Science, DeepSWE), its own subset otherwise; hosts outside the final R refuse
    the list."""
    r = _sv_shell(x2)["recommended_allow"]
    shells = {
        "sv-as-r": _sv_shell(x2, "sv-as-r"),
        "sv-none": dict(_sv_shell(x2, "sv-none"), grading_hosts=[]),
        "sv-subset": dict(_sv_shell(x2, "sv-subset"), grading_hosts=r[:2]),
    }
    x2.task_list["sets"] += list(shells.values())
    doc = x2.run(named_sets=tuple(shells))
    assert _set(doc, "sv-as-r")["grading_hosts"] == r
    assert _set(doc, "sv-none")["grading_hosts"] == []
    assert _set(doc, "sv-subset")["grading_hosts"] == r[:2]
    validate_catalog(doc)
    x2.allow["sv-as-r"] = r[:3]  # the allow file's R carries to a set whose hosts are its R
    assert _set(x2.run(named_sets=tuple(shells)), "sv-as-r")["grading_hosts"] == r[:3]
    x2.allow["sv-subset"] = r[2:]  # its own hosts are no longer within R
    with pytest.raises(generate.GenerateError, match="grading_hosts must lie within"):
        x2.run(named_sets=tuple(shells))
    # unchanged: a shared Harbor set's grading hosts are R, a patch-transfer set's none
    harbor = {"harness": "harbor", "grading_mode": "shared"}
    assert (
        generate._set_shell(_set(x2.task_list, TB2), harbor, r[:1], "x")["grading_hosts"] == r[:1]
    )
    patch = dict(harbor, grading_mode="patch_transfer")
    assert generate._set_shell(_set(x2.task_list, SWE), patch, r, "x")["grading_hosts"] == []


def test_named_set_refusals(x2, monkeypatch) -> None:
    _accept_passes(monkeypatch)
    x2.task_list["sets"].append(_sv_shell(x2))
    cases = [
        ({"named_sets": ("absent",)}, "is not a set of the task list"),
        ({"named_sets": (TB2,)}, "a named set has no candidate entry"),
        ({"named_sets": (SV3, SV3)}, "names a set twice"),
        (
            {"named_sets": (SV3,), "hosted_pass": {SV3: {"task_id": "x"}}},
            "a named set has no hosted pass",
        ),
    ]
    for inputs, message in cases:
        with pytest.raises(generate.GenerateError, match=message):
            x2.run(**inputs)
    with pytest.raises(generate.GenerateError, match="are for x2 only"):
        generate.generate_sets(
            generate.SetsInputs(
                mode="x1",
                candidate=x2.candidate,
                task_list=x2.task_list,
                reviewed_at=REVIEWED_AT,
                source_commit=SOURCE_COMMIT,
                named_sets=(SV3,),
            )
        )


def test_a_named_sets_agent_network_fact_is_not_read(x2) -> None:
    x2.task_list["sets"].append(_sv_shell(x2))
    doc = x2.run(named_sets=(SV3,), agent_network={(SV3, "any-task"): "reason"})
    assert _set(doc, SV3)["tasks"] == []


def test_qa_sets_are_written_from_the_pins_and_the_packs_summary(x2, tmp_path) -> None:
    from chutes_sandboxes_runner import qa_run, qa_trials

    from chutes_sandboxes.catalog import QA_RUNNER_LABEL
    from chutes_sandboxes.qa import CONVERTER_VERSION
    from chutes_sandboxes.qa.convert import sources
    from chutes_sandboxes.qa.templates import TEMPLATE_SHA256

    plain = x2.run()
    packs = _loaded_packs(tmp_path)
    doc = x2.run(qa_packs=packs)
    assert [s["set_id"] for s in doc["sets"]] == [s["set_id"] for s in plain["sets"]] + QA_SET_IDS
    for other in plain["sets"]:
        assert _set(doc, other["set_id"]) == other
    validate_catalog(doc)
    pins = sources()["sets"]
    for set_id in QA_SET_IDS:
        item, pin = _set(doc, set_id), pins[set_id]
        qa = item["qa"]
        assert (item["harness"], item["harness_version"]) == ("qa", qa_trials.QA_HARNESS_VERSION)
        assert item["grading"] == {"mode": "qa_runner", "label": QA_RUNNER_LABEL}
        assert (item["status"], item["pass_threshold_micros"]) == ("in_progress", FULL)
        assert item["tasks"] == item["excluded_tasks"] == item["recommended_allow"] == []
        assert [c["id"] for c in qa["configs"]] == list(pin["configs"])
        for config in qa["configs"]:
            summary = packs[config["id"]]
            assert config == {
                "id": config["id"],
                "items": pin["configs"][config["id"]]["items"],
                "pack_sha256": summary["pack_sha256"],
                "index_sha256": summary["index_sha256"],
                "keys_sha256": summary["keys_sha256"],
                "scan_sha256": summary["scan_sha256"],
            }
        first = next(iter(pin["configs"].values()))["source"]
        assert (qa["source"]["name"], qa["source"]["revision"]) == (
            first["repo"],
            first["revision"],
        )
        assert (item["source"]["kind"], item["source"]["name"], item["source"]["pin"]) == (
            "hf_dataset",
            first["repo"],
            first["revision"],
        )
        assert qa["source"]["licence"] == pin["licence"] and qa["source"]["canary"] == pin["canary"]
        assert qa["source"]["terms"] == " ".join(pin["terms"])
        assert qa["source"]["harness_pin"].startswith(pin["harness"]["repo"].split(" (")[0] + "@")
        assert qa["converter"] == {
            "name": next(iter(pin["configs"].values()))["converter"],
            "version": CONVERTER_VERSION,
        }
        assert qa["samples"] == pin["samples"] and qa["replies_visible"] == pin["replies_visible"]
        assert (qa["exposure"], qa["call_deadline_seconds"]) == ("digest_only", 1800)
        assert qa["grading"]["method"] == pin["grading"]
        judge = qa["grading"]["judge"]
        if pin["grading"] in qa_run.JUDGED:
            assert judge["default"] == {
                "provider": qa_run.DEFAULT_JUDGE.provider,
                "model": qa_run.DEFAULT_JUDGE.model,
                "settings": dict(qa_run.DEFAULT_JUDGE.settings),
            }
            name = generate.QA_JUDGE_TEMPLATES[pin["grading"]]
            assert judge["template_sha256"] == TEMPLATE_SHA256[name]
            assert judge["openrouter_allowed"] is True
        else:
            assert judge is None
    hle = _set(doc, "hle")["qa"]["source"]
    diamond = pins["hle"]["configs"]["hle-diamond-text"]["source"]
    assert [f["path"] for f in hle["files"]] == [
        "data/test-00000-of-00001.parquet",
        f"cais/hle-diamond@{diamond['revision']}/{diamond['path']}",
    ]
    assert _set(doc, "hle")["source"]["note"].endswith(
        "Configurations: hle-text 2,158 items; hle-diamond-text 728 items from cais/hle-diamond "
        f"at {diamond['revision'][:12]}."
    )
    assert _set(doc, "graphwalks")["qa"]["source"]["harness_pin"] == (
        "huggingface.co/datasets/openai/graphwalks@be6cc6ecf9b4d495b07d1ff53d2a16598e90fed7 "
        "(card grading code)"
    )


def test_the_committed_facts_give_the_qa_sets_their_note_and_headline(x2, tmp_path) -> None:
    sha = _sha(EXCLUSIONS)
    notes = generate.load_set_notes(EXCLUSIONS, sha)
    fields = generate.load_set_fields(EXCLUSIONS, sha)
    doc = x2.run(qa_packs=_loaded_packs(tmp_path), set_notes=notes, set_fields=fields)
    gpqa = _set(doc, "gpqa")
    assert gpqa["source"]["note"].endswith(" " + notes["gpqa"])
    assert "CC BY 4.0" in notes["gpqa"] and "Rein et al." in notes["gpqa"]
    for set_id in QA_SET_IDS:
        assert _set(doc, set_id)["headline"] == "mean_reward"
    validate_catalog(doc)


def test_qa_set_refusals(x2, tmp_path) -> None:
    good = _qa_packs()["packs"]
    cases = [
        ({k: v for k, v in good.items() if k != "gpqa-diamond"}, "has no pack for gpqa-diamond"),
        ({**good, "gpqa-diamond": dict(good["gpqa-diamond"], items=197)}, "holds 197 items"),
        (
            {**good, "hle-text": dict(good["hle-text"], replies_visible="public")},
            "states replies_visible public",
        ),
        ({**good, "aime-2026": good["gpqa-diamond"]}, "configurations that are not hosted"),
    ]
    for packs, message in cases:
        loaded = _loaded_packs(tmp_path, {"packs": packs})
        with pytest.raises(generate.GenerateError, match=message):
            x2.run(qa_packs=loaded)
    qa_list = copy.deepcopy(x2.task_list)
    qa_list["sets"].append(dict(_sv_shell(x2), set_id="gpqa"))
    x2.task_list = qa_list
    with pytest.raises(generate.GenerateError, match="a qa set's id is a task list set's"):
        x2.run(named_sets=("gpqa",), qa_packs=_loaded_packs(tmp_path))
    x2.task_list["sets"][-1] = dict(x2.task_list["sets"][-1], harness="qa")
    with pytest.raises(generate.GenerateError, match="qa sets come from --qa-packs only"):
        x2.run()


def test_load_qa_packs_reads_digests_and_counts_only(tmp_path) -> None:
    path = tmp_path / "packs.json"
    path.write_text(json.dumps(_qa_packs()))
    packs = generate.load_qa_packs(path, _sha(path))
    assert sorted(packs["gpqa-diamond"]) == [
        "index_sha256",
        "items",
        "keys_sha256",
        "pack_sha256",
        "replies_visible",
        "scan_sha256",
    ]
    with pytest.raises(generate.GenerateError, match="sha256 mismatch"):
        generate.load_qa_packs(path, "0" * 64)
    entry = _qa_packs()["packs"]["gpqa-diamond"]
    bad_entries = [
        (dict(entry, files={"index.json": "x"}), "files names the sha256"),
        (dict(entry, pack_sha256="A" * 64), "pack_sha256 is 64 lower-case hex"),
        (dict(entry, items=0), "items is 1 to 5,000"),
        (dict(entry, items=True), "items is 1 to 5,000"),
        (dict(entry, replies_visible=False), "replies_visible is one of"),
    ]
    for bad, message in bad_entries:
        path.write_text(json.dumps({"packs": {"gpqa-diamond": bad}}))
        with pytest.raises(generate.GenerateError, match=message):
            generate.load_qa_packs(path, _sha(path))
    for doc, message in (("[]", "is {"), ('{"packs": {}}', "is {"), ("not json", "not JSON")):
        path.write_text(doc)
        with pytest.raises(generate.GenerateError, match=message):
            generate.load_qa_packs(path, _sha(path))
    path.write_text(json.dumps({"packs": {"Not An Id": entry}}))
    with pytest.raises(generate.GenerateError, match="a configuration id"):
        generate.load_qa_packs(path, _sha(path))


def test_the_qa_constants_follow_the_runner() -> None:
    from chutes_sandboxes_runner import qa_run

    assert set(generate.QA_GRADING_LABELS) == set(qa_run.METHODS)
    assert set(generate.QA_JUDGE_TEMPLATES) == set(qa_run.JUDGED)
    assert all(1 <= len(label) <= 256 for label in generate.QA_GRADING_LABELS.values())
    assert generate.QA_PASS_THRESHOLD == FULL


def test_named_and_qa_sets_on_the_cli_with_the_generation_record(tmp_path, capsys) -> None:
    x2 = X2(tmp_path)
    task_list = tmp_path / "task-list.json"
    doc = copy.deepcopy(x2.task_list)
    doc["sets"].append(_sv_shell(x2))
    task_list.write_text(json.dumps(doc))
    packs = tmp_path / "packs.json"
    packs.write_text(json.dumps(_qa_packs()))
    out, rec = tmp_path / "out.json", tmp_path / "generation.json"
    argv = _x2_argv(tmp_path, out)
    at = argv.index("--task-list")
    argv[at + 1 : at + 4] = [str(task_list), "--task-list-sha256", _sha(task_list)]
    assert generate.main([*argv, "--named-set", SV3, "--qa-packs", str(packs)]) == 1
    assert "--qa-packs and --qa-packs-sha256 go together" in capsys.readouterr().err
    extra = ["--named-set", SV3, "--qa-packs", str(packs), "--qa-packs-sha256", _sha(packs)]
    assert generate.main([*argv, *extra, "--generation-record", str(rec)]) == 0
    assert capsys.readouterr().out == f"ok {_sha(out)} {out}\nrecord {_sha(rec)} {rec}\n"
    written = json.loads(out.read_text())
    assert [s["set_id"] for s in written["sets"]][-5:] == [SV3, *QA_SET_IDS]
    assert _set(written, "gpqa")["headline"] == "mean_reward"  # the committed facts file
    record = json.loads(rec.read_text())
    assert record["named_sets"] == [SV3]
    assert record["qa_packs_sha256"] == _sha(packs) and record["qa_sets"] == QA_SET_IDS
    rec2 = tmp_path / "generation-2.json"
    assert generate.main([*argv[:], "--generation-record", str(rec2)]) == 1  # SV3 undecided
    assert "no candidate entry" in capsys.readouterr().err


# ---------------------------------------------------------------- QA admission: a QA set listed
#
# Synthetic items, keys and replies only (the gated-dataset rule): the packs are
# tests/unit/test_qa_runner.py's GPQA-like and HLE-like ones. The exports are QA runs written as the
# QA API writes one (``test_qa_runner._qa_export``'s form), made complete: the runner's signed
# manifest, run_finish, the finish call and GT-02's close.

QA_GOLDEN = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-02.json"
GPQA_CONFIG = "gpqa-diamond"
GPQA_ITEMS = 198  # the pins' (sources.json)


def _qa_pack_dir(root: Path, files_by_config: dict[str, dict[str, bytes]]) -> Path:
    """``<root>/packs/<configuration>/``: the packs R9 reads (``--qa-pack-dir``)."""
    from chutes_sandboxes.qa.pack import write_pack

    for config_id, files in files_by_config.items():
        write_pack(files, root / "packs" / config_id)
    return root / "packs"


def _qa_export(
    files: dict[str, bytes],
    pack_dir: Path,
    *,
    method: str,
    items: list[str],
    oracle: bool,
    judge: dict | None = None,
    complete: bool = True,
    stop: str | None = None,
    answer: str = "Answer: A",
) -> tuple[bytes, bytes]:
    """A QA run's export over ``items`` of the pack ``files`` (its configuration's directory under
    ``pack_dir``): GT-02's runner session (its egress plan the spec's: an oracle run's carries the
    oracle plan and makes no models call) and chain prefix re-signed under test keys; one trial per
    item as this runner's QA engine records it (one sample; a model run's chat calls answer
    ``answer``, its judge calls "yes"); each body the shared rule lets a QA export withhold
    (``qa_withheld_rule``) withheld with its ``qa_withheld`` entry, every other carried (a public
    set's replies); ``qa/index.json`` the pack's index; the API's results as the runner signed them.
    ``complete``: the runner's manifest (``manifest.build_manifest``; ``stop`` a stop cause, the run
    then ``failed``), run_finish, the finish call and GT-02's close; else the chain ends after the
    last trial. Returns the export's bytes and the pin set naming its runner TD's release and
    measurement (the current cohort)."""
    import asyncio
    import base64

    import httpx
    from chutes_sandboxes_runner import manifest as mf
    from chutes_sandboxes_runner import qa_trials
    from chutes_sandboxes_runner import records as rec

    from chutes_sandboxes.qa.pack import load_pack
    from tests.unit import test_qa_runner as q

    golden = json.loads(QA_GOLDEN.read_text())["view"]
    view = copy.deepcopy(golden)
    names: dict[str, str] = {}
    e3._plain_model(view, names)
    header = json.loads(files["pack.json"])
    set_id = header["set_id"]
    pack = load_pack(pack_dir / header["config_id"])
    spec = q._qa_spec(
        files,
        method=method,
        samples=1,
        items=items,
        judge=judge,
        agent="oracle" if oracle else "direct",
    )
    spec["run_id"] = golden["run_id"]
    spec["runner_image"] = copy.deepcopy(golden["spec"]["runner_image"])
    q.validate_run_spec(spec)
    runner_sid = golden["runner"]["sandbox_id"]

    def handler(request: httpx.Request) -> httpx.Response:
        if q._is_judge(request):
            return httpx.Response(200, json=q.chat_reply(q._verdict("yes")))
        return httpx.Response(200, json=q.chat_reply(answer))

    async def trials() -> tuple:
        sink, recorder = await q._chain(
            agent=spec["agent"], model=None if oracle else spec["model"]["model"]
        )
        recorder.calls = 100  # the trials' call ids follow the golden prefix's c0001
        gate = judge_gate = None
        if not oracle:
            gate = q._gate(recorder, httpx.MockTransport(handler), key_scan=pack.scan)
            if judge is not None:
                judge_gate = gate.judge_gate(model=judge["model"], max_output_tokens=8192)
        engine = qa_trials.QAEngine(
            spec=spec,
            pack=pack,
            recorder=recorder,
            runner_sandbox_id=runner_sid,
            run_gate=gate,
            judge_gate=judge_gate,
        )
        claims: dict[str, dict] = {}
        for n, item in enumerate(items):
            trial_id = f"t-{n + 1}"
            await q._open_trial(recorder, trial_id, item, set_id)
            ctx = q._ctx(gate.for_trial() if gate is not None else None, trial_id, item, set_id)
            claims[trial_id] = await engine.run_trial(ctx)
            await recorder.append(rec.trial_result(claim=claims[trial_id]))
        return sink, gate, claims

    sink, gate, claims = asyncio.run(trials())
    runner_vm = e3.boot("qa admission runner")
    transcript = e3.ed("qa admission runner transcript")
    old = golden["runner"]["session"]
    template = e3._with_plan(
        dict(old, run_spec_sha256=ss.canonical_sha256(spec)), ss.runner_plan_for_spec(spec), names
    )
    session, _ = e3.session_v4(
        "tdx",
        runner_vm,
        boundary=dict(ss.ISOLATED_BOUNDARY),
        transcript=transcript,
        template=template,
    )
    names[ss.canonical_sha256(golden["spec"])] = ss.canonical_sha256(spec)
    names[ss.session_sha256(old)] = ss.session_sha256(session)
    source = [e["record"] for e in golden["runner"]["records"]]
    # GT-02's start, its claim's connection and run_open; a model run's models call and run_limits
    records = [e3._substitute(copy.deepcopy(r), names) for r in source[: 7 if oracle else 12]]
    records[6]["data"].update(harness="qa", agent=spec["agent"])
    if oracle:
        records[6]["data"].update(model=None, provider=None)
    event, accept, outcome = source[12], source[22], source[25]
    connect, end = source[23], source[24]

    def put(template: dict, op: str, stage: str, data: dict) -> None:
        records.append({**copy.deepcopy(template), "op": op, "stage": stage, "data": data})

    conn = 100
    for item in sink.records[1:]:  # after the sink's own run_open
        data = copy.deepcopy(item["data"])
        if item["stage"] == "event":
            put(event, item["op"], "event", data)
        elif item["stage"] == "accept":
            put(accept, item["op"], "accept", data)
            conn += 1
            put(connect, "egress_accept", "accept", {**connect["data"], "conn_id": conn})
            put(end, "egress_end", "outcome", {**end["data"], "conn_id": conn})
        else:
            put(outcome, item["op"], "outcome", data)
    for trial_id, claim in claims.items():  # each verdict binds its qa_grade records' seqs
        if claim.get("verdict") is not None:
            claim["verdict"]["binding"]["seqs"] = [
                n
                for n, r in enumerate(records)
                if r["op"] == ss.QA_GRADE_KIND and r["data"].get("trial_id") == trial_id
            ]
        (at,) = [
            n
            for n, r in enumerate(records)
            if r["op"] == "trial_result" and r["data"]["trial_id"] == trial_id
        ]
        records[at]["data"] = rec.trial_result(claim=claim)[2]
    if complete:  # run_finish (its data once the chain head is known), the finish call, the close
        records.append({**copy.deepcopy(source[52]), "data": {}})
        records += [e3._substitute(copy.deepcopy(r), names) for r in source[53:62]]
    store = gate.store.bodies if gate is not None else {}
    state = mf.StopState()
    if stop is not None:
        state.stop(stop)
    manifest = None
    digest, prev, entries = ss.session_sha256(session), ss.ZERO_SHA256, []
    for seq, record in enumerate(records):
        record.update(
            seq=seq,
            schema=ss.RECORD_SCHEMA_V4,
            prev_sha256=prev,
            session_sha256=digest,
            mono_start_ns=1_081_000_000 + seq * 1_000_000,
            mono_end_ns=1_081_000_500 + seq * 1_000_000,
            wall_time=f"2026-10-08T12:00:{seq // 1000:02d}.{seq % 1000:03d}000Z",
        )
        if record["op"] == "open" and record["observer"] == "sandboxd":
            record["data"] = {**record["data"], "boundary": {"mode": "isolated"}}
        if record["op"] == "run_finish":
            manifest = mf.build_manifest(
                spec=spec,
                runner={
                    "sandbox_id": runner_sid,
                    "session_sha256": digest,
                    "image_digest": session["task_image"]["manifest_digest"],
                    "build_record_sha256": session["task_image"]["build_record_sha256"],
                },
                records=[r for r in records[:seq] if r["observer"] == "runner"],
                bodies={"count": len(store), "bytes": sum(len(b) for b in store.values())},
                chain_head={"seq": seq - 1, "chain_sha256": prev},
                stop=state,
                status="failed" if stop is not None else "completed",
                finished_at="2026-10-08T12:30:00.000000Z",
            )
            record["data"] = rec.run_finish(
                run_id=spec["run_id"], status=manifest["status"], manifest=manifest
            )[2]
        if record["op"] == "close" and record["stage"] == "outcome":
            record["data"] = {**record["data"], "head_sha256": prev, "records": seq}
        signature = ss.sign_record(record, transcript)
        entries.append({"record": record, "signature": signature})
        prev = ss.record_link(record, signature)
    refs: dict[tuple[str, str], int] = {}
    for record in records:
        data = record["data"]
        if record["op"] != "model_call":
            continue
        if record["stage"] == "accept":
            refs[("model_request", data["request_sha256"])] = data["request_bytes"]
        elif data.get("response_received"):
            refs[("model_response", data["response_sha256"])] = data["response_bytes"]
    # The bodies the shared rule lets a QA export withhold (``qa_withheld_rule``: every chat and
    # judge request, a judge reply, a chat reply unless the set's replies are public) are listed
    # in qa_withheld; every other is carried (the models answer GT-02 holds, a public reply).
    allowed, _others = ss.qa_withheld_rule(records, spec)
    withheld = []
    for (kind, sha), by_call in sorted(allowed.items()):
        call_id, (size, _data) = sorted(by_call.items())[0]
        request = store[(kind, sha)] if kind == "model_request" else None
        withheld.append(ss.qa_withheld_entry(kind, call_id, sha, size, request=request))
    bodies = {
        sha: view["bodies"][sha]
        if sha in view["bodies"]
        else base64.b64encode(store[(kind, sha)]).decode("ascii")
        for (kind, sha) in refs
        if (kind, sha) not in allowed
    }
    view.update(
        spec=spec,
        manifest=manifest,
        claims=claims,
        results={
            trial_id: {
                "class": claim["class"],
                "detail_codes": [d["code"] for d in claim.get("detail") or []],
                "source": "runner",
            }
            for trial_id, claim in claims.items()
        },
        sandboxes={},
        tds_without_transcript=[],
        body_refs=[
            {"kind": kind, "sha256": sha, "bytes": size}
            for (kind, sha), size in sorted(refs.items())
        ],
        bodies=bodies,
        blobs={sha: size for (_, sha), size in refs.items() if sha in bodies},
        qa_withheld=withheld,
        qa={"index": pack.index},
    )
    view["runner"] = {
        **view["runner"],
        "session": session,
        "session_signature": e3.sign_session(session, runner_vm),
        "records": entries,
    }
    pins = _pin_set((session["release_id"], [session["measurement_name"]]))
    return _qa_bundle(view, files, withheld, pins), pins


def _qa_bundle(view: dict, files: dict[str, bytes], withheld: list, pins: bytes) -> bytes:
    """The export of a QA run's ``view``: ``tests/fakes/bundle.py``'s members with the pack's
    ``qa/index.json``, and bundle.json with its qa_withheld as the API's ``bundle.to_json`` writes it
    (sorted, compact, ASCII): a judge request's envelope holds its sampling as numbers
    (temperature 0.0), which the test writer's canonical form (integers only) cannot carry."""

    def add_index(out: dict[str, bytes]) -> None:
        out["qa/index.json"] = files["index.json"]

    out = bundle.members(view, pin_set=pins, edit=add_index)
    document = json.loads(out["bundle.json"])
    document["qa_withheld"] = withheld
    out["bundle.json"] = json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return bundle.tar(out)


def _qa_e2ee_export(
    root: Path,
    files: dict[str, bytes],
    pack_dir: Path,
    *,
    method: str,
    items: list[str],
    answer: str,
    judge: dict | None = None,
) -> tuple[bytes, bytes]:
    """A QA run on a Chutes TEE model, recorded by this runner itself (``td_main.run_td``, as
    ``test_qa_runner_e2ee`` runs it): the fake Chutes (attestation, listings, encrypted invokes),
    the fake Intel PCS and NVIDIA (``test_runner_e2ee.deps``) and a fake sandbox API with the pack
    route. The run model's prepare and, for a judged method, the judge's own; every chat and judge
    call end to end encrypted to an attested instance; the chat replies ``answer``, the judge's
    "yes". Exported as the QA API exports it: GT-02's runner session re-made for this spec under
    test keys (its sandboxd start before the runner's chain and its close after), the runner's own
    records, run_finish over the runner's manifest with its chain head in this chain; each body the
    shared rule lets a QA export withhold (``qa_withheld_rule``) withheld with its entry, every
    other body carried; the API's results as the runner signed them. J13 and J15 are the shared
    evaluator's over this export (with ``e2ee_run.pinned``'s test anchors). Returns the export's
    bytes and the pin set naming the runner TD's release and measurement."""
    import asyncio
    import base64
    import datetime as dt

    import httpx
    from chutes_sandboxes_runner import budgets, td_main
    from chutes_sandboxes_runner.td_main import TdEnv

    from chutes_sandboxes.credentials import HOLDER
    from chutes_sandboxes.qa.pack import load_pack
    from tests.fakes.e2ee import AT, MODEL
    from tests.fakes.fake_api import PLATFORM_ENDPOINTS
    from tests.fakes.runner_td import CREDENTIAL, KEY, ManualClock, SyntheticSandboxd
    from tests.unit import test_qa_runner as q
    from tests.unit.test_runner_e2ee import deps, make_chutes, transport

    golden = json.loads(QA_GOLDEN.read_text())["view"]
    view = copy.deepcopy(golden)
    old = golden["runner"]["session"]
    header = json.loads(files["pack.json"])
    pack = load_pack(pack_dir / header["config_id"])
    # one call at a time: the fake Chutes serves one instance, and the runner clock is manual
    spec = q._qa_spec(
        files, method=method, samples=1, items=items, judge=judge, model=MODEL, parallel_calls=1
    )
    spec["run_id"] = golden["run_id"]
    spec["runner_image"] = {
        name: old["task_image"][name]
        for name in ("repository", "manifest_digest", "build_record_sha256")
    }
    q.validate_run_spec(spec)
    names: dict[str, str] = {}
    runner_vm = e3.boot("qa admission e2ee runner")
    transcript = e3.ed("qa admission e2ee runner transcript")
    template = e3._with_plan(
        dict(old, run_spec_sha256=ss.canonical_sha256(spec)), ss.runner_plan_for_spec(spec), names
    )
    session, _ = e3.session_v4(
        "tdx",
        runner_vm,
        boundary=dict(ss.ISOLATED_BOUNDARY),
        transcript=transcript,
        template=template,
    )
    digest = ss.session_sha256(session)
    names[ss.session_sha256(old)] = digest

    def reply(body):
        request = json.loads(body) if isinstance(body, (bytes, str)) else body
        return q._verdict("yes") if "response_format" in request else answer

    chutes = make_chutes()
    chutes.reply_content = reply
    sink = SyntheticSandboxd(
        {
            "credential": CREDENTIAL,
            "provider_key": KEY,
            "provider": "chutes",
            "session": session,
            "session_sha256": digest,
            "platform_endpoints": PLATFORM_ENDPOINTS,
            "api": {"url": "https://sandbox-api.test", "ca_pem": q._ca_pem()},
            "run_spec_sha256": ss.canonical_sha256(spec),
        }
    )
    sandbox_api = q.QAApi(files)
    sandbox_api.answer(
        "POST", "claim", httpx.Response(200, json={"run_id": spec["run_id"], "spec": spec})
    )
    root.mkdir(parents=True)
    record_path = root / "runner-build-record.json"
    record_path.write_text(json.dumps(q._record()))
    env = TdEnv(
        sink=sink,
        clock=ManualClock(10_000 * 10**9),
        record_path=record_path,
        tasks_root=root / "tasks",
        cache_source=root / "cache-source",
        work_dir=root / "work",
        transport=sandbox_api.transport(),
        provider_transport=transport(chutes),
        runner=None,
        environ={},
        version="0.0.0-test",
        attestation=deps(chutes),
        wall=lambda: AT,
    )
    try:
        result = asyncio.run(asyncio.wait_for(td_main.run_td(env), 300))
    finally:
        # run_td puts the run's credential in the process holder, which every later client
        # without a holder of its own would send.
        HOLDER.clear()
    assert result.exit_code == 0 and result.manifest is not None
    assert result.manifest["stopped"] is None and budgets.LIFETIME_SECONDS
    assert [r["seq"] for r in sink.records] == list(range(6, 6 + len(sink.records)))
    source = [e["record"] for e in golden["runner"]["records"]]
    shape = {"event": source[12], "accept": source[22], "outcome": source[25]}
    records = [e3._substitute(copy.deepcopy(r), names) for r in source[:6]]
    records += [
        {**copy.deepcopy(shape[r["stage"]]), "op": r["op"], "stage": r["stage"], "data": r["data"]}
        for r in copy.deepcopy(sink.records)
    ]
    records += [e3._substitute(copy.deepcopy(r), names) for r in source[57:62]]
    claim_ns = records[6]["data"]["claim"]["received_ns"]
    manifest = copy.deepcopy(result.manifest)
    prev, entries = ss.ZERO_SHA256, []
    for seq, record in enumerate(records):
        start = claim_ns + 1_000 + (seq - 6) * 1_000_000
        record.update(
            seq=seq,
            schema=ss.RECORD_SCHEMA_V4,
            prev_sha256=prev,
            session_sha256=digest,
            mono_start_ns=start,
            mono_end_ns=start + 500,
            wall_time=ss.wall_time(AT + dt.timedelta(milliseconds=seq)),
        )
        if record["op"] == "open" and record["observer"] == "sandboxd":
            record["data"] = {**record["data"], "boundary": {"mode": "isolated"}}
        if record["op"] == "run_finish":
            manifest["chain_head"] = {"seq": seq - 1, "chain_sha256": prev}
            record["data"] = {**record["data"], "manifest_sha256": ss.canonical_sha256(manifest)}
        if record["op"] == "close" and record["stage"] == "outcome":
            record["data"] = {**record["data"], "head_sha256": prev, "records": seq}
        signature = ss.sign_record(record, transcript)
        entries.append({"record": record, "signature": signature})
        prev = ss.record_link(record, signature)
    allowed, _others = ss.qa_withheld_rule(records, spec)
    stored = dict(sandbox_api.bodies)
    withheld = []
    for (kind, sha), calls in sorted(allowed.items()):
        call_id, (size, _data) = sorted(calls.items())[0]
        request = stored.get((kind, sha)) if kind == "model_request" else None
        withheld.append(ss.qa_withheld_entry(kind, call_id, sha, size, request=request))
    carried = {sha: data for (kind, sha), data in stored.items() if (kind, sha) not in allowed}
    claims = {
        post["trial_id"]: post
        for post in (
            json.loads(r.content)
            for r in sandbox_api.seen
            if sandbox_api.route(r.method, r.url.path) == "result"
        )
    }
    view.update(
        spec=spec,
        manifest=manifest,
        claims=claims,
        results={
            trial_id: {
                "class": claim["class"],
                "detail_codes": [d["code"] for d in claim.get("detail") or []],
                "source": "runner",
            }
            for trial_id, claim in claims.items()
        },
        sandboxes={},
        tds_without_transcript=[],
        body_refs=[
            {"kind": kind, "sha256": sha, "bytes": len(data)}
            for (kind, sha), data in sorted(stored.items())
        ],
        bodies={sha: base64.b64encode(data).decode("ascii") for sha, data in carried.items()},
        blobs={sha: len(data) for sha, data in carried.items()},
        qa_withheld=withheld,
        qa={"index": pack.index},
    )
    view["runner"] = {
        **view["runner"],
        "session": session,
        "session_signature": e3.sign_session(session, runner_vm),
        "records": entries,
    }
    pins = _pin_set((session["release_id"], [session["measurement_name"]]))
    return _qa_bundle(view, files, withheld, pins), pins


def _e2ee_pinned(monkeypatch) -> None:
    """``e2ee_run.pinned``'s test anchors (Intel, the NRAS policy, the shared module's NRAS anchor
    for J13), the anchor also in the runner package's byte copy of the shared module, which the
    test export writer's statements (``tests/fakes/bundle.py``: ``run/crosscheck.json``) use."""
    from chutes_sandboxes_runner import sandbox_session as runner_ss

    from tests.fakes import e2ee_run
    from tests.fakes import nras as fake_nras

    e2ee_run.pinned(monkeypatch)
    monkeypatch.setattr(runner_ss, "NRAS_X5C_ANCHOR_SHA256S", (fake_nras.anchor(),))


def _qa_summary(files_by_config: dict[str, dict[str, bytes]], **changes) -> dict:
    """``_qa_packs()`` naming the synthetic packs' digests for ``files_by_config`` (the pins'
    counts: the summary carries digests and counts, never a pack)."""
    base = _qa_packs()["packs"]
    named = {}
    for config_id, files in files_by_config.items():
        named[config_id.replace("-", "_")] = dict(
            base[config_id],
            pack_sha256=_sha_bytes(files["pack.json"]),
            files={
                **base[config_id]["files"],
                "index.json": _sha_bytes(files["index.json"]),
                "keys.jsonl": _sha_bytes(files["keys.jsonl"]),
                "scan.json": _sha_bytes(files["scan.json"]),
            },
        )
    return _qa_packs(**named, **changes)


def _qa_admission(tmp_path: Path, sets: dict, *, name: str = "admission.json") -> dict:
    path = tmp_path / name
    path.write_text(json.dumps({"schema": "chutes.qa-admission.v1", "sets": sets}))
    return generate.load_qa_admission(path, _sha(path))


def _x2_inputs(x2: X2, **inputs) -> generate.SetsInputs:
    inputs.setdefault("cohort", generate.Cohort.from_bytes(PIN_SET))
    return generate.SetsInputs(
        mode="x2",
        candidate=x2.candidate,
        task_list=x2.task_list,
        reviewed_at=REVIEWED_AT,
        source_commit=SOURCE_COMMIT,
        records=x2.records,
        allow=x2.allow,
        **inputs,
    )


def _e3_passing(monkeypatch, j13: str = "pass") -> None:
    """The two attestation fields stubbed (as the hosted-pass tests do): the synthetic QA runs call
    a Chutes model that is not TEE (J13 ``not_applicable``, no ``model_attestation``); the attested
    form is ``test_carry_an_attested_e2ee_runs_pass_lists_its_set``'s, through the same two
    readers."""
    monkeypatch.setattr(generate, "_model_attestation", lambda run: {"required": True})
    monkeypatch.setattr(generate, "_j13", lambda run, trial_id: j13)


class QAExports:
    """GPQA-like exports of one pack (198 synthetic items, the pins' count): the oracle over every
    item and a 50-item pass, in ``bundles``; the cohort's pin set and the runner record."""

    def __init__(self, root: Path) -> None:
        from tests.unit import test_qa_runner as q

        self.root = root
        self.files = q._gpqa_files(GPQA_ITEMS)
        self.pack_dir = _qa_pack_dir(root, {GPQA_CONFIG: self.files})
        self.items = [f"g{i}" for i in range(GPQA_ITEMS)]
        self.bundles = root / "bundles"
        self.bundles.mkdir()
        oracle, self.pins = _qa_export(
            self.files, self.pack_dir, method="mcq_letter", items=self.items, oracle=True
        )
        self.oracle = bundle.write(self.bundles, oracle)
        self.passed = self.write(items=self.items[:50], oracle=False)
        self.runner = str(ev.verify_export(ev.read_export(oracle)).runner_record_sha256)

    def write(self, **options) -> str:
        options.setdefault("method", "mcq_letter")
        data, pins = _qa_export(self.files, self.pack_dir, **options)
        assert pins == self.pins
        return bundle.write(self.bundles, data)

    def inputs(self, tmp_path: Path, sets: dict | None = None, **inputs) -> dict:
        packs_doc = inputs.pop("packs_doc", None) or _qa_summary({GPQA_CONFIG: self.files})
        if sets is None:
            sets = {
                "gpqa": {"configs": {GPQA_CONFIG: {"oracle": self.oracle, "pass": self.passed}}}
            }
        out = {
            "qa_packs": _loaded_packs(tmp_path, packs_doc),
            "cohort": generate.Cohort.from_bytes(self.pins),
            "runner_records": [self.runner],
            "bundles": self.bundles,
            "qa_admission": _qa_admission(tmp_path, sets),
            "qa_pack_dir": self.pack_dir,
        }
        out.update(inputs)
        return out


@pytest.fixture(scope="module")
def qa_exports(tmp_path_factory) -> QAExports:
    return QAExports(tmp_path_factory.mktemp("qa-admission"))


def test_qa_admission_lists_a_set_on_its_oracle_and_its_hosted_pass(
    x2, tmp_path, monkeypatch, qa_exports
) -> None:
    """GPQA's one configuration: the oracle over every item at 1,000,000 with no model call and its
    J15 pass, and a 50-item pass whose R9 passes with the configuration's pack (every withheld
    request rebuilt to its signed bytes; the shared J15 with the pack's index and scan). The set is
    ``listed``; nothing else in the list changes, the client's ``validate_catalog`` accepts a listed
    QA set with no tasks, and the generation record and the log name the exports by digest and
    counts (no item text)."""
    _e3_passing(monkeypatch)
    qe = qa_exports
    inputs = qe.inputs(tmp_path)
    plain = x2.run(**{k: inputs[k] for k in ("qa_packs", "cohort")})
    run = ev.verify_export(ev.read_export((qe.bundles / f"{qe.oracle}.tar").read_bytes()))
    assert run.run_checks_pass() and run.rule("J15", "t-1") == "pass" and run.spec["model"] is None
    sets_inputs = _x2_inputs(x2, **inputs)
    doc = generate.generate_sets(sets_inputs)
    expected = copy.deepcopy(plain)
    _set(expected, "gpqa")["status"] = "listed"
    assert doc == expected  # only the status changes
    assert [s["status"] for s in doc["sets"] if s["harness"] == "qa"] == [
        "in_progress",
        "listed",
        "in_progress",
        "in_progress",
    ]
    assert _set(doc, "gpqa")["tasks"] == []
    validate_catalog(doc)
    decisions = {d["set_id"]: d for d in sets_inputs.qa_admitted}
    gpqa = decisions["gpqa"]
    assert gpqa["why"] == "every configuration has its accepted oracle and pass"
    (row,) = gpqa["configs"]
    assert row["oracle"] == {"bundle_sha256": qe.oracle, "items": GPQA_ITEMS}
    assert row["pass"] == {
        "bundle_sha256": qe.passed,
        "items": 50,
        "decided": 50,
        "j13_withheld": 0,  # J13 stubbed pass here; its real states: the E2EE tests below
        "model": {"provider": "chutes", "model": "moonshotai/Kimi-K2.6-OSS"},
        "judge": None,  # graded by code
        "score_micros": FULL,
        "r9": {"requests": 50, "rebuilt": 50, "withheld": 0, "regraded": 0},
    }
    assert gpqa["calibration"] is None
    record = generate.generation_record(sets_inputs, doc, generate.sets_bytes(doc))
    assert record["qa_admission"]["sha256"] == inputs["qa_admission"]["sha256"]
    assert [s["set_id"] for s in record["qa_admission"]["sets"]] == QA_SET_IDS
    assert generate.qa_admission_lines(sets_inputs.qa_admitted) == [
        "qa-admission hle: in_progress (not in the admission input)",
        "qa-admission gpqa: listed (every configuration has its accepted oracle and pass)",
        "qa-admission healthbench: in_progress (not in the admission input)",
        "qa-admission graphwalks: in_progress (not in the admission input)",
    ]
    text = json.dumps(record) + "\n".join(generate.qa_admission_lines(sets_inputs.qa_admitted))
    assert "Synthetic MCQ" not in text and "Answer:" not in text  # digests and counts only
    # Without --qa-admission: every QA set in_progress, and the record names no admission.
    plain_inputs = _x2_inputs(x2, qa_packs=inputs["qa_packs"], cohort=inputs["cohort"])
    assert generate.generate_sets(plain_inputs) == plain
    assert plain_inputs.qa_admitted is None
    plain_record = generate.generation_record(plain_inputs, plain, generate.sets_bytes(plain))
    assert "qa_admission" not in plain_record


@pytest.mark.parametrize(
    "role, case, message",
    [
        ("oracle", "no-export", "is not given or not verifiable"),
        ("oracle", "runner", "runner record is not a registered runner build record"),
        ("oracle", "other-set", "the export is not a QA run of the set"),
        ("oracle", "other-pack", "set.qa.pack_sha256 is not the set entry's"),
        ("oracle", "a-model-run", "is not an oracle run (agent oracle, no model)"),
        ("oracle", "some-items", "not each of the configuration's 198 once"),
        ("oracle", "below-full", "is not decided completed at 1,000,000"),
        ("oracle", "cohort", "the runner TD"),
        ("oracle", "incomplete", "the run's J8, J11, runner chain or a rule did not hold"),
        ("oracle", "stopped", "the run did not complete"),
        ("pass", "an-oracle", "the export is not a model run"),
        ("pass", "few", "49 items decided completed, under the pass's 50"),
        ("pass", "no-pack", "R9 needs the configuration's pack: give --qa-pack-dir"),
        ("pass", "other-pack", "R9 is unverifiable"),
        ("pass", "not-attested", "run_limits.model_attestation.required is not true"),
        ("pass", "j13", "J13 is 'unproven' for item"),
        ("pass", "incomplete", "the run's J8, J11, runner chain or a rule did not hold"),
    ],
)
def test_qa_admission_an_export_that_fails_a_check_refuses_the_run(
    x2, tmp_path, monkeypatch, qa_exports, role, case, message
) -> None:
    """Each check of the oracle and of the pass on its own (the pattern of a refused hosted pass):
    the generation is refused, naming the set, configuration, role and why."""
    from chutes_sandboxes_runner import qa_run

    from tests.unit import test_qa_runner as q

    qe = qa_exports
    _e3_passing(monkeypatch, j13="unproven" if case == "j13" else "pass")
    entry = {"oracle": qe.oracle, "pass": qe.passed}
    set_id, config_id, extra = "gpqa", GPQA_CONFIG, {}
    if case == "no-export":
        entry[role] = "e" * 64
    elif case == "runner":
        extra["runner_records"] = ["8" * 64]
    elif case == "other-set":
        set_id, config_id = "graphwalks", "graphwalks-le128k"
    elif case == "other-pack" and role == "oracle":
        extra["packs_doc"] = _qa_packs()  # the set entry names other (synthetic) digests
    elif case == "a-model-run":
        entry = {"oracle": qe.passed}
    elif case == "some-items":
        entry["oracle"] = qe.write(items=qe.items[:10], oracle=True)
    elif case == "below-full":
        import dataclasses

        real, graded = qa_run.oracle_grade, []

        def lowered(method: str, key: dict, sample: int):  # the sixth item's key (g5) scores 0
            graded.append(sample)
            grade = real(method, key, sample)
            return dataclasses.replace(grade, score_micros=0) if len(graded) == 6 else grade

        monkeypatch.setattr(qa_run, "oracle_grade", lowered)
        entry["oracle"] = qe.write(items=qe.items, oracle=True)
        assert len(graded) == GPQA_ITEMS
    elif case == "cohort":
        extra["cohort"] = generate.Cohort.from_bytes(_pin_set(("r-other", ["cpu-other"])))
    elif case == "incomplete":
        entry[role] = qe.write(items=qe.items[:2], oracle=role == "oracle", complete=False)
    elif case == "stopped":
        entry["oracle"] = qe.write(items=qe.items[:2], oracle=True, stop="budget")
    elif case == "an-oracle":
        entry = {"pass": qe.oracle}
    elif case == "few":
        entry["pass"] = qe.write(items=qe.items[50:99], oracle=False)
    elif case == "no-pack":
        extra["qa_pack_dir"] = None
    elif case == "other-pack" and role == "pass":
        extra["qa_pack_dir"] = _qa_pack_dir(tmp_path / "other", {GPQA_CONFIG: q._gpqa_files(4)})
    elif case == "not-attested":
        monkeypatch.setattr(generate, "_model_attestation", lambda run: None)
    sets = {set_id: {"configs": {config_id: entry}}}
    inputs = qe.inputs(tmp_path, sets, **extra)
    with pytest.raises(generate.GenerateError) as refused:
        x2.run(**inputs)
    assert str(refused.value).startswith(f"--qa-admission {set_id}/{config_id} {role}: ")
    assert message in str(refused.value)


def _graphwalks_files(config_id: str, n: int) -> dict[str, bytes]:
    """A GraphWalks-like pack (``replies_visible`` public): synthetic edges and answer nodes."""
    from chutes_sandboxes.qa.convert import graphwalks
    from chutes_sandboxes.qa.pack import build_pack
    from tests.unit import test_qa_runner as q

    rows = [
        {
            "prompt": f"Synthetic edges {i}: a->b, b->c\nOperation: bfs from a",
            "answer_nodes": ["b", "c"],
            "prompt_chars": 40,
            "problem_type": "bfs",
        }
        for i in range(n)
    ]
    return build_pack(
        set_id="graphwalks",
        config_id=config_id,
        items=graphwalks.convert(config_id, rows).items,
        source=q.SOURCE,
        converter={"name": "t", "version": 1},
        canary="canary:t",
        replies_visible="public",
    )


def _qa_decider(x2: X2, pins: bytes, data: bytes, bundles: Path, pack_dir: Path, **inputs):
    """The export written to ``bundles``, and a decider whose current cohort, registered runner,
    bundles and pack directory take it."""
    digest = bundle.write(bundles, data)
    run = ev.verify_export(ev.read_export(data))
    decider = generate._Decider(
        _x2_inputs(
            x2,
            cohort=generate.Cohort.from_bytes(pins),
            runner_records=[str(run.runner_record_sha256)],
            bundles=bundles,
            qa_pack_dir=pack_dir,
            **inputs,
        )
    )
    return digest, run, decider


def test_a_pass_reads_j13_withheld_only_where_the_set_withholds_its_replies(
    x2, tmp_path, monkeypatch
) -> None:
    """On real J13 states: QA runs recorded by this runner on a Chutes TEE model (every
    chat call attested and end-to-end encrypted), exported as the QA API exports them. A set whose
    replies are withheld by rule (gpqa: none) has J13 ``withheld`` for every item, as the shared
    evaluator states it, and its pass is accepted with that count; a public set's (graphwalks)
    export carries its replies and J13 is ``pass``. A public set's J13 ``withheld`` is refused (a
    consistent public export cannot give it, so that guard is checked with J13 stated)."""
    from tests.unit import test_qa_runner as q

    _e2ee_pinned(monkeypatch)
    monkeypatch.setattr(generate, "QA_PASS_MIN_ITEMS", 3)
    bundles = tmp_path / "bundles"
    bundles.mkdir()
    gpqa_files = q._gpqa_files(3)
    walks_files = _graphwalks_files("graphwalks-le128k", 3)
    configs = {GPQA_CONFIG: gpqa_files, "graphwalks-le128k": walks_files}
    pack_dir = _qa_pack_dir(tmp_path, configs)
    doc = x2.run(qa_packs=_loaded_packs(tmp_path, _qa_summary(configs)))
    gpqa, walks = _set(doc, "gpqa"), _set(doc, "graphwalks")
    data, pins = _qa_e2ee_export(
        tmp_path / "gpqa-run",
        gpqa_files,
        pack_dir,
        method="mcq_letter",
        items=["g0", "g1", "g2"],
        answer="Answer: A",
    )
    digest, run, decider = _qa_decider(x2, pins, data, bundles, pack_dir)
    assert run.run_checks_pass() and generate._model_attestation(run)["required"] is True
    assert sorted(run.rule("J13", t) for t in run.trials()) == ["withheld"] * 3
    ok, why, facts = decider.qa_pass_ok(digest, "gpqa", gpqa, GPQA_CONFIG)
    assert ok, why
    assert (facts["decided"], facts["j13_withheld"], facts["judge"]) == (3, 3, None)
    items = [f"le128k-{i:04d}" for i in range(3)]
    data, pins = _qa_e2ee_export(
        tmp_path / "walks-run",
        walks_files,
        pack_dir,
        method="graphwalks_f1",
        items=items,
        answer="Final Answer: [b, c]",
    )
    digest, run, decider = _qa_decider(x2, pins, data, bundles, pack_dir)
    assert sorted(run.rule("J13", t) for t in run.trials()) == ["pass"] * 3
    ok, why, facts = decider.qa_pass_ok(digest, "graphwalks", walks, "graphwalks-le128k")
    assert ok, why
    assert (facts["decided"], facts["j13_withheld"], facts["score_micros"]) == (3, 0, FULL)
    assert facts["r9"]["regraded"] == 3  # its replies are in the export
    monkeypatch.setattr(generate, "_j13", lambda run, trial_id: "withheld")
    ok, why, _ = decider.qa_pass_ok(digest, "graphwalks", walks, "graphwalks-le128k")
    assert not ok and why == (
        "J13 is 'withheld' for item le128k-0000: the set's replies are public, so its export "
        "carries them"
    )


def test_a_judged_sets_pass_runs_on_its_attested_default_judge(x2, tmp_path, monkeypatch) -> None:
    """HLE (judged, replies none), recorded by this runner on a Chutes TEE model with the catalog's
    Chutes TEE judge: J13 ``withheld`` for every item, the spec's judge the set's default as
    the API signs it (``qa_spec_judge``: its settings in micros, the template's digest), R9 passing
    with its judge requests over withheld replies counted as withheld, and the judge's calls
    attested as the run model's (R9's label attested, the judge's own prepare recorded). The pass
    is accepted. A pass on other judge settings, a judge R9 does not state attested, and records
    without the judge's prepare are refused. (The fake Chutes serves one TEE model: the entry's
    judge is that model here.)"""
    from chutes_sandboxes.qa.recheck import ATTESTED_JUDGE
    from chutes_sandboxes.qa.templates import TEMPLATE_SHA256
    from tests.fakes.e2ee import MODEL
    from tests.unit import test_qa_runner as q

    _e2ee_pinned(monkeypatch)
    monkeypatch.setattr(generate, "QA_PASS_MIN_ITEMS", 3)
    files = q._hle_files(3)
    pack_dir = _qa_pack_dir(tmp_path, {"hle-text": files})
    items = [f"{i:024d}" for i in range(3)]
    hle = _set(x2.run(qa_packs=_loaded_packs(tmp_path, _qa_summary({"hle-text": files}))), "hle")
    hle["qa"]["grading"]["judge"]["default"]["model"] = MODEL
    judge = generate.qa_spec_judge(hle["qa"]["grading"]["judge"])
    assert judge == {
        "provider": "chutes",
        "model": MODEL,
        "settings": {"temperature_micros": 0, "seed": 0, "max_tokens": 8192},
        "template_sha256": TEMPLATE_SHA256["HLE_JUDGE_PROMPT"],
    }
    bundles = tmp_path / "bundles"
    bundles.mkdir()
    reply = "Explanation: e\nAnswer: x\nConfidence: 70%"
    data, pins = _qa_e2ee_export(
        tmp_path / "run",
        files,
        pack_dir,
        method="hle_judge",
        items=items,
        answer=reply,
        judge=judge,
    )
    digest, run, decider = _qa_decider(x2, pins, data, bundles, pack_dir)
    assert sorted(run.rule("J13", t) for t in run.trials()) == ["withheld"] * 3
    ok, why, facts = decider.qa_pass_ok(digest, "hle", hle, "hle-text")
    assert ok, why
    assert facts["decided"] == 3 and facts["j13_withheld"] == 3 and facts["score_micros"] == FULL
    assert facts["r9"] == {"requests": 6, "rebuilt": 3, "withheld": 3, "regraded": 0}
    assert ATTESTED_JUDGE in facts["judge"]
    assert generate.judge_attestation_problem(run.records, facts["judge"]) is None
    unprepared = [r for r in run.records if r["data"].get("model_role") != "judge"]
    assert generate.judge_attestation_problem(unprepared, facts["judge"]) == (
        "the runner recorded no completed judge prepare call for measurements, evidence, "
        "e2e_instances, collateral, gpu_verdict, gpu_keys"
    )
    real = generate.recheck_qa

    def unattested(*args, **kwargs):
        found = real(*args, **kwargs)
        found.judge = f"judge: {MODEL} (chutes), not attested"
        return found

    monkeypatch.setattr(generate, "recheck_qa", unattested)
    ok, why, _ = decider.qa_pass_ok(digest, "hle", hle, "hle-text")
    assert not ok and why == (
        "the judge's calls are not all end-to-end encrypted to attested instances (R9)"
    )
    monkeypatch.setattr(generate, "recheck_qa", real)
    other = dict(judge, settings=dict(judge["settings"], temperature_micros=700_000))
    data, _ = _qa_e2ee_export(
        tmp_path / "other",
        files,
        pack_dir,
        method="hle_judge",
        items=items,
        answer=reply,
        judge=other,
    )
    wrong, _, decider = _qa_decider(x2, pins, data, bundles, pack_dir)
    ok, why, _ = decider.qa_pass_ok(wrong, "hle", hle, "hle-text")
    assert not ok and why == "the run's judge is not the set's default judge"


def test_a_pass_minimum_is_per_configuration(x2, tmp_path, monkeypatch) -> None:
    """A hosted pass decides at least 50 items, except graphwalks-gt128k at 5 (its 5-10 item
    pass).
    A five-item gt128k pass is accepted, a four-item one refused."""
    _e3_passing(monkeypatch)
    assert generate.qa_pass_min_items("graphwalks-gt128k") == 5
    for config_id in ("graphwalks-le128k", "gpqa-diamond", "hle-text", "healthbench-professional"):
        assert generate.qa_pass_min_items(config_id) == 50
    files = _graphwalks_files("graphwalks-gt128k", 5)
    pack_dir = _qa_pack_dir(tmp_path, {"graphwalks-gt128k": files})
    walks = _set(
        x2.run(qa_packs=_loaded_packs(tmp_path, _qa_summary({"graphwalks-gt128k": files}))),
        "graphwalks",
    )
    bundles = tmp_path / "bundles"
    bundles.mkdir()
    items = [f"gt128k-{i:04d}" for i in range(5)]
    for count, expected in ((5, None), (4, "4 items decided completed, under the pass's 5")):
        data, pins = _qa_export(
            files,
            pack_dir,
            method="graphwalks_f1",
            items=items[:count],
            oracle=False,
            answer="Final Answer: [b, c]",
        )
        digest, _run, decider = _qa_decider(x2, pins, data, bundles, pack_dir)
        ok, why, facts = decider.qa_pass_ok(digest, "graphwalks", walks, "graphwalks-gt128k")
        assert (ok, why or None) == (expected is None, expected)
        if ok:
            assert facts["decided"] == 5 and facts["r9"]["regraded"] == 5


def _stub_exports(monkeypatch, refused: dict[str, str] | None = None) -> None:
    """The set-level rules on their own: each export check accepts a digest (its facts: the
    digest), except those ``refused`` names (digest -> why)."""
    refused = refused or {}

    def check(self, digest, set_id, item, config_id):
        if digest in refused:
            return False, refused[digest], {}
        return True, "", {"bundle_sha256": digest}

    monkeypatch.setattr(generate._Decider, "qa_oracle_ok", check)
    monkeypatch.setattr(generate._Decider, "qa_pass_ok", check)


def _calibration(calibrated: str, packs: dict, **changes) -> bytes:
    """A ``chutes.qa-calibration.v1`` record (``tools/qa_calibrate.py``) for ``calibrated`` over the
    set entry the packs summary ``packs`` gives: 200 items (HLE split 150/50 across its two
    configurations), the calibration tool's case kinds (hle: gold, perturbed, equivalent at 594/600;
    healthbench: criterion_performed and content_free), its agreement computed from its cases,
    passed. Written as the producer writes it (sorted, compact, ASCII)."""
    method = _qa_pins()["sets"][calibrated]["grading"]
    judge = generate._qa_judge(method)
    configs = list(_qa_pins()["sets"][calibrated]["configs"])
    shares = {"hle-text": 150, "hle-diamond-text": 50}
    doc = {
        "schema": "chutes.qa-calibration.v1",
        "set_id": calibrated,
        "judge": {**judge["default"], "template_sha256": judge["template_sha256"]},
        "configs": [
            {
                "id": config_id,
                "pack_sha256": packs[config_id]["pack_sha256"],
                "items": shares.get(config_id, 200),
                "item_ids_sha256": _h(f"ids:{config_id}"),
            }
            for config_id in configs
        ],
        "cases": [
            {"kind": "gold", "expected": "correct", "n": 200, "agree": 200},
            {"kind": "perturbed", "expected": "incorrect", "n": 200, "agree": 198},
            {"kind": "equivalent", "expected": "correct", "n": 200, "agree": 196},
        ]
        if calibrated == "hle"
        else [
            {"kind": "criterion_performed", "expected": "correct", "n": 180, "agree": 178},
            {"kind": "content_free", "expected": "incorrect", "n": 200, "agree": 199},
        ],
        "unparseable": 1,
        "threshold_micros": 980_000,
        "passed": True,
        "usage": {
            "calls": 600,
            "prompt_tokens": 840_000,
            "completion_tokens": 600_000,
            "cost_usd": "7.254",
        },
        "started_at": "2026-12-08T20:00:00Z",
        "ended_at": "2026-12-08T20:31:07Z",
        "tool": {
            "repository": "chutes-sandboxes",
            "commit": "a" * 40,
            "path": "tools/qa_calibrate.py",
            "sha256": "b" * 64,
        },
    }
    doc.update(changes)
    if "agreement_micros" not in changes:
        n = sum(case["n"] for case in doc["cases"] if isinstance(case.get("n"), int))
        agree = sum(case["agree"] for case in doc["cases"] if isinstance(case.get("agree"), int))
        doc["agreement_micros"] = 10**6 * agree // n if n else 0
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _qa_pins():
    from chutes_sandboxes.qa.convert import sources

    return sources()


def _with_calibration(tmp_path: Path, sets: dict, set_id: str, record: bytes) -> dict:
    path = tmp_path / f"{set_id}.calibration.json"
    path.write_bytes(record)
    sets[set_id]["calibration"] = {"path": path.name, "sha256": _sha_bytes(record)}
    return sets


def _both(set_id: str) -> dict:
    """An admission entry naming an oracle and a pass for every configuration of ``set_id``."""
    return {
        "configs": {
            config_id: {"oracle": _h(f"oracle:{config_id}"), "pass": _h(f"pass:{config_id}")}
            for config_id in _qa_pins()["sets"][set_id]["configs"]
        }
    }


def _admitted(x2: X2, tmp_path: Path, sets: dict) -> tuple[dict, dict[str, dict]]:
    """The list and each QA set's decision under the admission ``sets`` (exports stubbed)."""
    inputs = _x2_inputs(
        x2, qa_packs=_loaded_packs(tmp_path), qa_admission=_qa_admission(tmp_path, sets)
    )
    doc = generate.generate_sets(inputs)
    validate_catalog(doc)
    return doc, {d["set_id"]: d for d in inputs.qa_admitted or []}


def test_graphwalks_lists_only_once_both_configurations_are_admitted(x2, tmp_path, monkeypatch):
    """A set lists only when every configuration of its entry has an accepted oracle and pass:
    graphwalks with le128k admitted and gt128k not (or only its oracle) stays in_progress, and the
    log says why; with both it lists."""
    _stub_exports(monkeypatch)
    le = {"oracle": _h("oracle:le"), "pass": _h("pass:le")}
    doc, why = _admitted(x2, tmp_path, {"graphwalks": {"configs": {"graphwalks-le128k": le}}})
    assert _set(doc, "graphwalks")["status"] == "in_progress"
    assert why["graphwalks"]["why"] == "graphwalks-gt128k is not admitted"
    assert why["graphwalks"]["configs"] == [
        {
            "id": "graphwalks-le128k",
            "oracle": {"bundle_sha256": le["oracle"]},
            "pass": {"bundle_sha256": le["pass"]},
        },
        {"id": "graphwalks-gt128k", "oracle": None, "pass": None},
    ]
    gt = {"oracle": _h("oracle:gt")}
    sets = {"graphwalks": {"configs": {"graphwalks-le128k": le, "graphwalks-gt128k": gt}}}
    doc, why = _admitted(x2, tmp_path, sets)
    assert _set(doc, "graphwalks")["status"] == "in_progress"
    assert why["graphwalks"]["why"] == "graphwalks-gt128k has no pass"
    doc, why = _admitted(x2, tmp_path, {"graphwalks": _both("graphwalks")})
    assert _set(doc, "graphwalks")["status"] == "listed"
    assert [
        s["set_id"] for s in doc["sets"] if s.get("status") == "listed" and s["harness"] == "qa"
    ] == ["graphwalks"]


def test_a_judged_set_lists_only_on_a_passing_calibration_record(x2, tmp_path, monkeypatch):
    """HLE and HealthBench list on their exports and a calibration record that passes the consumer
    rules (agreement recomputed from its cases, the entry's judge and packs); without a record, with
    one that did not pass (below 98%, passed false) or one over a sample under 200 items, the set
    stays in_progress and the log says why."""
    _stub_exports(monkeypatch)
    packs = _loaded_packs(tmp_path)
    sets = {"hle": _both("hle")}
    doc, why = _admitted(x2, tmp_path, sets)
    assert (_set(doc, "hle")["status"], why["hle"]["why"]) == (
        "in_progress",
        "no calibration record",
    )
    record = _calibration("hle", packs)
    doc, why = _admitted(x2, tmp_path, _with_calibration(tmp_path, sets, "hle", record))
    assert _set(doc, "hle")["status"] == "listed"
    assert (
        why["hle"]["why"]
        == "every configuration has its accepted oracle and pass; the calibration passed"
    )
    assert why["hle"]["calibration"] == {
        "sha256": _sha_bytes(record),
        "agreement_micros": 990_000,
        "passed": True,
        "items": 200,
    }
    low = [
        {"kind": "gold", "expected": "correct", "n": 200, "agree": 200},
        {"kind": "perturbed", "expected": "incorrect", "n": 200, "agree": 182},
    ]
    record = _calibration(
        "hle", packs, cases=low, unparseable=0, agreement_micros=955_000, passed=False
    )
    doc, why = _admitted(x2, tmp_path, _with_calibration(tmp_path, sets, "hle", record))
    assert _set(doc, "hle")["status"] == "in_progress"
    assert (
        why["hle"]["why"]
        == "the calibration did not pass (955,000 micros agreement, threshold 980,000)"
    )
    configs = json.loads(_calibration("hle", packs))["configs"]
    for config in configs:
        config["items"] //= 2
    halved = [
        {"kind": "gold", "expected": "correct", "n": 100, "agree": 100},
        {"kind": "perturbed", "expected": "incorrect", "n": 100, "agree": 99},
        {"kind": "equivalent", "expected": "correct", "n": 100, "agree": 99},
    ]
    record = _calibration("hle", packs, configs=configs, cases=halved)
    doc, why = _admitted(x2, tmp_path, _with_calibration(tmp_path, sets, "hle", record))
    assert _set(doc, "hle")["status"] == "in_progress"
    assert why["hle"]["why"] == "the calibration sampled 100 items, under 200"
    sets = {"healthbench": _both("healthbench")}
    record = _calibration("healthbench", packs)
    doc, why = _admitted(x2, tmp_path, _with_calibration(tmp_path, sets, "healthbench", record))
    assert _set(doc, "healthbench")["status"] == "listed"


def _cases(*pairs: tuple[int, int]) -> list[dict]:
    return [
        {"kind": f"k{n}", "expected": "correct", "n": total, "agree": agree}
        for n, (total, agree) in enumerate(pairs)
    ]


@pytest.mark.parametrize(
    "case, message",
    [
        ("below-but-passed", "states passed with an agreement under the 980,000 threshold"),
        ("agreement", "states an agreement_micros its cases do not give"),
        ("judge-model", "judge is not the set entry's default judge"),
        ("judge-settings", "judge is not the set entry's default judge"),
        ("judge-micros", "judge is not the set entry's default judge"),
        ("template", "judge template is not the set entry's"),
        ("pack", "names another pack for hle-text than the set entry's"),
        ("config-missing", "configs are not the set's configurations"),
        ("other-set", "calibrates another set"),
        ("threshold", "states a threshold_micros other than 980,000"),
        ("unparseable", "counts more unparseable replies than disagreements"),
        ("agree-over-n", "agree at most n"),
        ("extra-field", "has 1 unexpected and 0 missing top-level fields"),
        ("item-text", "has 1 unexpected and 0 missing top-level fields"),
        ("not-canonical", "is not canonical JSON"),
        ("schema", "is not chutes.qa-calibration.v1"),
        ("tool", "tool is not chutes-sandboxes' tools/qa_calibrate.py"),
        ("cost", "usage is not"),
        ("time", "started_at is not a UTC time"),
        ("kind", "names a case kind that is not a name"),
    ],
)
def test_a_calibration_record_that_breaks_a_consumer_rule_refuses_the_run(
    x2, tmp_path, monkeypatch, case, message
) -> None:
    """The consumer rules: ``agreement_micros`` and ``passed`` recomputed from ``cases``; the judge
    block and each configuration's ``pack_sha256`` against the set entry; exactly the record's
    fields (digests, counts and grades only). A record that breaks one refuses the generation,
    naming why."""
    _stub_exports(monkeypatch)
    packs = _loaded_packs(tmp_path)
    good = json.loads(_calibration("hle", packs))
    changes: dict = {}
    if case == "below-but-passed":
        changes = {"cases": _cases((200, 194)), "unparseable": 0, "agreement_micros": 970_000}
    elif case == "agreement":
        changes = {"agreement_micros": 990_001}
    elif case == "judge-model":
        changes = {"judge": dict(good["judge"], model="moonshotai/Kimi-K2.6-TEE")}
    elif case == "judge-settings":
        changes = {
            "judge": dict(good["judge"], settings={"temperature": 0, "seed": 1, "max_tokens": 8192})
        }
    elif case == "judge-micros":  # the record states the entry's settings, not the spec's form
        changes = {
            "judge": dict(
                good["judge"], settings={"temperature_micros": 0, "seed": 0, "max_tokens": 8192}
            )
        }
    elif case == "template":
        changes = {"judge": dict(good["judge"], template_sha256="c" * 64)}
    elif case == "pack":
        configs = copy.deepcopy(good["configs"])
        configs[0]["pack_sha256"] = "d" * 64
        changes = {"configs": configs}
    elif case == "config-missing":
        changes = {"configs": good["configs"][:1]}
    elif case == "other-set":
        changes = {"set_id": "healthbench"}
    elif case == "threshold":
        changes = {"threshold_micros": 970_000}
    elif case == "unparseable":
        changes = {"unparseable": 7}
    elif case == "agree-over-n":
        changes = {"cases": _cases((200, 201))}
    elif case == "extra-field":
        changes = {"note": "x"}
    elif case == "item-text":  # a sampled item's text is never in the record
        changes = {"items": ["synthetic item text"]}
    elif case == "schema":
        changes = {"schema": "chutes.qa-calibration.v2"}
    elif case == "tool":
        changes = {"tool": dict(good["tool"], path="tools/other.py")}
    elif case == "cost":
        changes = {"usage": dict(good["usage"], cost_usd="7,254")}
    elif case == "time":
        changes = {"started_at": "2026-12-08 20:00:00"}
    elif case == "kind":
        changes = {"cases": [dict(good["cases"][0], kind="a reply: yes")] + good["cases"][1:]}
    record = _calibration("hle", packs, **changes)
    if case == "not-canonical":
        record = json.dumps(good, indent=2, sort_keys=True).encode()
    hle = _set(x2.run(qa_packs=packs), "hle")
    with pytest.raises(generate.GenerateError) as refused:
        generate.check_qa_calibration(record, hle)
    assert str(refused.value).startswith("--qa-admission hle: the calibration record ")
    assert message in str(refused.value)
    sets = _with_calibration(tmp_path, {"hle": _both("hle")}, "hle", record)
    with pytest.raises(generate.GenerateError, match=re.escape(message)):
        _admitted(x2, tmp_path, sets)


def test_a_calibration_record_with_a_final_newline_and_a_partial_record_are_read(x2, tmp_path):
    """One final newline is allowed; a partial record (the tool stopped at its spend cap: passed
    false whatever its agreement so far) is read and keeps its set in_progress."""
    packs = _loaded_packs(tmp_path)
    hle = _set(x2.run(qa_packs=packs), "hle")
    assert generate.check_qa_calibration(_calibration("hle", packs) + b"\n", hle)["passed"] is True
    partial = _calibration("hle", packs, passed=False)
    assert generate.check_qa_calibration(partial, hle) == {
        "agreement_micros": 990_000,
        "passed": False,
        "items": 200,
    }
    empty = _calibration("hle", packs, cases=[], unparseable=0, agreement_micros=0, passed=False)
    assert generate.check_qa_calibration(empty, hle)["agreement_micros"] == 0


@pytest.mark.parametrize(
    "case, message",
    [
        ("one-gold-case", "states passed, and no case kind was graded for every sampled item"),
        ("correct-only", "states passed without both expected verdicts each under 98%"),
        ("healthbench-floor", "states passed without both expected verdicts each under 98%"),
        ("n-over-sample", "names a case kind graded more times than its sample has items"),
        ("kind-twice", "names a case kind twice"),
    ],
)
def test_a_passed_calibration_record_has_the_producers_complete_shape(
    x2, tmp_path, monkeypatch, case, message
) -> None:
    """A passed record's 200-item sample is backed by its cases (some case kind graded
    for every sampled item, none more often), and it holds both expected verdicts, each under 98%
    of its cases, so a judge giving one verdict to every case cannot pass. A record with one gold
    case over a claimed 150 + 50 sample and a correct-only record are refused; HealthBench's
    content_free on all 200 items needs 5 criterion_performed cases (4 refused, 5 list)."""
    _stub_exports(monkeypatch)
    packs = _loaded_packs(tmp_path)
    set_id = "healthbench" if case == "healthbench-floor" else "hle"
    good = json.loads(_calibration(set_id, packs))
    if case == "one-gold-case":
        cases = [{"kind": "gold", "expected": "correct", "n": 1, "agree": 1}]
    elif case == "correct-only":
        cases = [good["cases"][0], {**good["cases"][2], "agree": 199}]
    elif case == "healthbench-floor":
        cases = [
            {"kind": "criterion_performed", "expected": "correct", "n": 4, "agree": 4},
            {"kind": "content_free", "expected": "incorrect", "n": 200, "agree": 200},
        ]
    elif case == "n-over-sample":
        cases = [{**good["cases"][0], "n": 201, "agree": 201}] + good["cases"][1:]
    else:
        cases = good["cases"] + [good["cases"][0]]
    record = _calibration(set_id, packs, cases=cases, unparseable=0)
    assert json.loads(record)["passed"] is True
    assert json.loads(record)["agreement_micros"] >= 980_000
    entry = _set(x2.run(qa_packs=packs), set_id)
    with pytest.raises(generate.GenerateError) as refused:
        generate.check_qa_calibration(record, entry)
    assert str(refused.value).startswith(
        f"--qa-admission {set_id}: the calibration record {message}"
    )
    sets = _with_calibration(tmp_path, {set_id: _both(set_id)}, set_id, record)
    with pytest.raises(generate.GenerateError, match=re.escape(message)):
        _admitted(x2, tmp_path, sets)
    if case == "healthbench-floor":
        cases[0].update(n=5, agree=5)
        record = _calibration(set_id, packs, cases=cases, unparseable=0)
        sets = _with_calibration(tmp_path, {set_id: _both(set_id)}, set_id, record)
        doc, why = _admitted(x2, tmp_path, sets)
        assert _set(doc, set_id)["status"] == "listed", why[set_id]["why"]


def test_the_calibration_record_is_read_as_its_producer_writes_it(x2, tmp_path) -> None:
    """The record's bytes are the producer's (``tools/qa_calibrate.py``'s ``write_record``:
    ``canonical_bytes``, ASCII with escapes, integers only). A non-ASCII character written that
    way is canonical (this one is then refused by the kind rule, not as non-canonical); the same
    record in raw UTF-8, and a float, are not canonical."""
    from chutes_sandboxes.canonical import canonical_bytes

    packs = _loaded_packs(tmp_path)
    hle = _set(x2.run(qa_packs=packs), "hle")
    good = json.loads(_calibration("hle", packs))
    assert generate.check_qa_calibration(canonical_bytes(good), hle)["passed"] is True
    accented = dict(good, cases=[dict(good["cases"][0], kind="gold\u00e9")] + good["cases"][1:])
    with pytest.raises(generate.GenerateError, match="names a case kind that is not a name"):
        generate.check_qa_calibration(canonical_bytes(accented), hle)
    raw = json.dumps(accented, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with pytest.raises(generate.GenerateError, match="is not canonical JSON"):
        generate.check_qa_calibration(raw.encode("utf-8"), hle)
    floats = json.dumps(dict(good, unparseable=1.0), sort_keys=True, separators=(",", ":"))
    with pytest.raises(generate.GenerateError, match="is not canonical JSON"):
        generate.check_qa_calibration(floats.encode(), hle)


def test_a_refusal_names_the_field_never_a_value_or_key(x2, tmp_path) -> None:
    """Custody (only digests and counts printed): a refused calibration record or
    admission input names the field, never a key or value the file holds."""
    mark = "MARKER-never-printed"
    packs = _loaded_packs(tmp_path)
    hle = _set(x2.run(qa_packs=packs), "hle")
    for changes in ({mark: 1}, {"agreement_micros": mark}, {"threshold_micros": mark}):
        with pytest.raises(generate.GenerateError) as refused:
            generate.check_qa_calibration(_calibration("hle", packs, **changes), hle)
        assert mark not in str(refused.value) and "calibration record" in str(refused.value)
    path = tmp_path / "admission.json"
    for sets, message in (
        ({mark: _both("gpqa")}, "--qa-admission names a set id that is not an id"),
        (
            {"gpqa": {"configs": {mark: {"oracle": "a" * 64}}}},
            "--qa-admission gpqa: a configuration id that is not an id",
        ),
    ):
        path.write_text(json.dumps({"schema": "chutes.qa-admission.v1", "sets": sets}))
        with pytest.raises(generate.GenerateError) as refused:
            generate.load_qa_admission(path, _sha(path))
        assert str(refused.value) == message


def _edit_verified(monkeypatch, edits: dict) -> None:
    """Each export ``edits`` names (digest -> edit) as the shared evaluator read it, then edited:
    a check the export's earlier checks shadow is reached on its own."""
    real = generate._Decider.verified_run

    def verified_run(self, sha256):
        run = real(self, sha256)
        edit = edits.get(sha256)
        return run if run is None or edit is None else edit(run)

    monkeypatch.setattr(generate._Decider, "verified_run", verified_run)


def _first_trial(run, task_id: str = "g0") -> str:
    return next(t.trial_id for t in run.trials().values() if t.task_id == task_id)


def _rule_set(rule: str, result: str):
    def edit(run):
        import dataclasses

        report = copy.deepcopy(run.report)
        trial = _first_trial(run)
        for row in report["rules"]:
            if row["id"] == rule and row["trial_id"] == trial:
                row["result"] = result
        return dataclasses.replace(run, report=report)

    return edit


def _view_changed(change):
    def edit(run):
        import dataclasses

        view = copy.deepcopy(run.view)
        change(run, view)
        return dataclasses.replace(run, view=view)

    return edit


def _grade_zero(run, view) -> None:
    trial = _first_trial(run)
    for entry in view["runner"]["records"]:
        record = entry["record"]
        if record["op"] == ss.QA_GRADE_KIND and record["data"]["trial_id"] == trial:
            record["data"]["score_micros"] = 0


@pytest.mark.parametrize(
    "role, case, message",
    [
        ("oracle", "j15", "J15 is 'withheld' for item g0, not 'pass'"),
        ("oracle", "grade-below-full", "1 qa_grade record(s) of the oracle run below 1,000,000"),
        ("oracle", "model-call", "the oracle run made a model call"),
        ("pass", "j15", "J15 is 'unproven' for item g0"),
        ("pass", "judge-on-a-code-set", "the run names a judge, and the set is graded by code"),
        ("pass", "other-pack", "the run's set.qa.pack_sha256 is not the set entry's"),
    ],
)
def test_qa_admission_checks_their_earlier_checks_shadow(
    x2, tmp_path, monkeypatch, qa_exports, role, case, message
) -> None:
    """Branches the earlier checks shadow, each on its own, on the GPQA exports
    as the shared evaluator read them and then edited (its report's J15 row for item g0; a
    qa_grade below full, which the signed reward otherwise refuses first; a model_call record in
    an oracle chain, which J15 otherwise fails first; a judge on a code-graded set's spec), and a
    pass whose ``set.qa`` names another pack than the set entry (a pass alone in the input)."""
    _e3_passing(monkeypatch)
    qe = qa_exports
    entry, extra, edits = {"oracle": qe.oracle, "pass": qe.passed}, {}, {}
    target = qe.oracle if role == "oracle" else qe.passed
    if case == "j15":
        edits[target] = _rule_set("J15", "withheld" if role == "oracle" else "unproven")
    elif case == "grade-below-full":
        edits[target] = _view_changed(_grade_zero)
    elif case == "model-call":
        edits[target] = _view_changed(
            lambda run, view: view["runner"]["records"][4]["record"].update(op="model_call")
        )
    elif case == "judge-on-a-code-set":
        judge = generate.qa_spec_judge(generate._qa_judge("hle_judge"))
        edits[target] = _view_changed(lambda run, view: view["spec"]["qa"].update(judge=judge))
    else:
        entry, extra["packs_doc"] = {"pass": qe.passed}, _qa_packs()
    _edit_verified(monkeypatch, edits)
    inputs = qe.inputs(tmp_path, {"gpqa": {"configs": {GPQA_CONFIG: entry}}}, **extra)
    with pytest.raises(generate.GenerateError) as refused:
        x2.run(**inputs)
    assert str(refused.value) == f"--qa-admission gpqa/{GPQA_CONFIG} {role}: {message}"


def test_qa_admission_input_refusals(x2, tmp_path, monkeypatch) -> None:
    """The input's own form, and what it may name: QA sets of the list, their configurations, a
    calibration record only for a judged set; x2 with --qa-packs only."""
    _stub_exports(monkeypatch)
    path = tmp_path / "admission.json"
    good = {"schema": "chutes.qa-admission.v1", "sets": {"gpqa": _both("gpqa")}}
    path.write_text(json.dumps(good))
    with pytest.raises(generate.GenerateError, match="--qa-admission sha256 mismatch"):
        generate.load_qa_admission(path, "0" * 64)
    oracle = _h("oracle:gpqa-diamond")
    bad_docs = [
        ("not json", "is not JSON"),
        (json.dumps({"sets": good["sets"]}), "--qa-admission is {"),
        (json.dumps(dict(good, schema="chutes.qa-admission.v2")), "--qa-admission is {"),
        (json.dumps(dict(good, sets={})), "--qa-admission is {"),
        (json.dumps(dict(good, sets={"gpqa": {"configs": {}}})), "a set id and its"),
        (json.dumps(dict(good, sets={"gpqa": {"configs": {}, "note": 1}})), "a set id and its"),
        (
            json.dumps(dict(good, sets={"gpqa": {"configs": {"gpqa-diamond": {}}}})),
            "its oracle, its pass or both",
        ),
        (
            json.dumps(dict(good, sets={"gpqa": {"configs": {"gpqa-diamond": {"grade": oracle}}}})),
            "its oracle, its pass or both",
        ),
        (
            json.dumps(
                dict(good, sets={"gpqa": {"configs": {"gpqa-diamond": {"oracle": "E" * 64}}}})
            ),
            "its oracle is a bundle sha256",
        ),
        (
            json.dumps(
                dict(
                    good,
                    sets={
                        "gpqa": {"configs": {"gpqa-diamond": {"oracle": oracle, "pass": oracle}}}
                    },
                )
            ),
            "is named twice",
        ),
        (
            json.dumps(dict(good, sets={"hle": dict(_both("hle"), calibration={"path": "x"})})),
            "calibration is {path, sha256}",
        ),
    ]
    for text, message in bad_docs:
        path.write_text(text)
        with pytest.raises(generate.GenerateError, match=re.escape(message)):
            generate.load_qa_admission(path, _sha(path))
    record = tmp_path / "hle.calibration.json"
    record.write_bytes(b"{}")
    path.write_text(
        json.dumps(
            dict(
                good,
                sets={
                    "hle": dict(_both("hle"), calibration={"path": record.name, "sha256": "0" * 64})
                },
            )
        )
    )
    with pytest.raises(generate.GenerateError, match="the calibration record's sha256 is not"):
        generate.load_qa_admission(path, _sha(path))
    packs = _loaded_packs(tmp_path)
    cases = [
        ({"aime": _both("gpqa")}, "--qa-admission names 'aime', not a QA set of the list"),
        (
            {"gpqa": {"configs": {"gpqa-main": {"oracle": oracle}}}},
            "['gpqa-main'] are not its configurations",
        ),
        (
            _with_calibration(
                tmp_path, {"gpqa": _both("gpqa")}, "gpqa", _calibration("hle", packs)
            ),
            "a calibration record for a set graded by code",
        ),
    ]
    for sets, message in cases:
        with pytest.raises(generate.GenerateError, match=re.escape(message)):
            _admitted(x2, tmp_path, sets)
    admission = _qa_admission(tmp_path, {"gpqa": _both("gpqa")})
    with pytest.raises(generate.GenerateError, match="needs --qa-packs"):
        generate.generate_sets(_x2_inputs(x2, qa_admission=admission))
    with pytest.raises(generate.GenerateError, match="--qa-admission is for x2 only"):
        generate.generate_sets(
            generate.SetsInputs(
                mode="x1",
                candidate=x2.candidate,
                task_list=x2.task_list,
                reviewed_at=REVIEWED_AT,
                source_commit=SOURCE_COMMIT,
                qa_admission=admission,
            )
        )


def test_qa_admission_on_the_cli(tmp_path, monkeypatch, capsys) -> None:
    """``--qa-admission <file> --qa-admission-sha256 <sha> [--qa-pack-dir <dir>]``: the log names
    each QA set's status and why on standard error, the generation record the admission; the
    options go together, need the generation record, and --qa-pack-dir needs --qa-admission. A
    refused export refuses the run, naming why, and nothing is written."""
    _stub_exports(monkeypatch, refused={_h("pass:gpqa-diamond"): "the export is not a model run"})
    packs = tmp_path / "packs.json"
    packs.write_text(json.dumps(_qa_packs()))
    graphwalks = tmp_path / "admission.json"
    graphwalks.write_text(
        json.dumps(
            {"schema": "chutes.qa-admission.v1", "sets": {"graphwalks": _both("graphwalks")}}
        )
    )
    out, rec = tmp_path / "out.json", tmp_path / "generation.json"
    base = [*_x2_argv(tmp_path, out), "--qa-packs", str(packs), "--qa-packs-sha256", _sha(packs)]
    admit = ["--qa-admission", str(graphwalks), "--qa-admission-sha256", _sha(graphwalks)]
    assert generate.main([*base, "--generation-record", str(rec)]) == 0
    plain = json.loads(out.read_text())
    assert "qa_admission" not in json.loads(rec.read_text())
    capsys.readouterr()
    for argv, message in (
        (
            [*base, "--qa-admission", str(graphwalks)],
            "--qa-admission and --qa-admission-sha256 go together",
        ),
        ([*base, "--qa-pack-dir", str(tmp_path)], "--qa-pack-dir is read with --qa-admission only"),
        ([*base, *admit], "--generation-record is required with --qa-admission"),
    ):
        assert generate.main(argv) == 1
        assert message in capsys.readouterr().err
    out.unlink()
    rec.unlink()
    argv = [*base, *admit, "--qa-pack-dir", str(tmp_path), "--generation-record", str(rec)]
    assert generate.main(argv) == 0
    captured = capsys.readouterr()
    assert captured.out == f"ok {_sha(out)} {out}\nrecord {_sha(rec)} {rec}\n"
    assert captured.err.splitlines() == [
        "qa-admission hle: in_progress (not in the admission input)",
        "qa-admission gpqa: in_progress (not in the admission input)",
        "qa-admission healthbench: in_progress (not in the admission input)",
        "qa-admission graphwalks: listed (every configuration has its accepted oracle and pass)",
    ]
    doc = json.loads(out.read_text())
    expected = copy.deepcopy(plain)
    _set(expected, "graphwalks")["status"] = "listed"
    assert doc == expected
    admission = json.loads(rec.read_text())["qa_admission"]
    assert admission["sha256"] == _sha(graphwalks)
    walks = next(s for s in admission["sets"] if s["set_id"] == "graphwalks")
    assert [c["pass"] for c in walks["configs"]] == [
        {"bundle_sha256": _h("pass:graphwalks-le128k")},
        {"bundle_sha256": _h("pass:graphwalks-gt128k")},
    ]
    refused = tmp_path / "refused.json"
    refused.write_text(
        json.dumps({"schema": "chutes.qa-admission.v1", "sets": {"gpqa": _both("gpqa")}})
    )
    out.unlink()
    rec.unlink()
    argv = [
        *base,
        "--qa-admission",
        str(refused),
        "--qa-admission-sha256",
        _sha(refused),
        "--generation-record",
        str(rec),
    ]
    assert generate.main(argv) == 1
    assert capsys.readouterr().err == (
        "refused: --qa-admission gpqa/gpqa-diamond pass: the export is not a model run\n"
    )
    assert not out.exists() and not rec.exists()
