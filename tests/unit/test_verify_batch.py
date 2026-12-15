"""``verify-batch`` (``chutes_sandboxes.verify_batch``) on synthetic batches.

Each run's strict verify is replaced by a fake that answers what ``verify_child`` reads from a
verified export (its signed spec's fields, each task's final trial and the rule's decision on it),
built from a plan beside each export; the batch checks B1-B8 run unchanged over it.

* A positive batch verifies, its score recomputed over the selection; a batch with a re-run of a
  qualifying trial and a resubmit of a task that never started verifies too; a run that never
  started is accepted as the API's record (service-asserted).
* Tampers each fail their check: a missing middle run (B2), an extra run's export (B2), a run that
  does not verify (B2), a nonce mismatch in the signed spec or in the manifest (B3), changed
  settings (B3), a selection that does not resolve to the manifest's tasks from the signed catalog
  (B1), a sample re-derived with another seed (B1), a task outside the selection (B4), a second
  ``first`` run of a task (B4), a re-run of a trial the rule does not re-run (B5), a re-run under
  strict one-shot (B5), the API's results differing from the evidence (B6), a shared run in a
  batch labelled isolated (B7), and a caller nonce the descriptor does not carry (B8).
* Parallel (process pool) and sequential verification give the same report.
* A re-run reads the runner's signed trial, never the API's result; a resubmit after a signed
  opening fails B4, a runner loss is re-run; a lost run leaves the batch verified with its tasks
  not resolved and its re-runs service-asserted, while a run that does not verify still fails it;
  re-pinned runs carry their pin's catalog.
* ``provider_rerun_v3``: up to three provider re-runs of a task verify, a
  fourth fails B4 and a re-run of a trial not scored for billing fails B5; the score leaves the
  not-scored tasks out, counts them by cause and the report says the batch is incomplete.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from pathlib import Path

import pytest

from chutes_sandboxes import batch_rules as br
from chutes_sandboxes import verify_batch as vb

SET = "tb"
TASKS = [f"t{i:02d}" for i in range(24)]
STATEMENT = hashlib.sha256(b"statement").hexdigest()
SETTINGS = br.settings_of(
    agent="terminus-2",
    model={"provider": "chutes", "name": "moonshotai/Kimi-K3-TEE"},
    egress_allow_sha256=br.allowlist_sha256([{"host": "pypi.org"}]),
    tee_requested="any",
    boundary={"mode": "isolated"},
    sandbox_variant="standard",
    candidate_catalog_sha256=None,
)
LATCH_529 = "the model gate latched: upstream 529 after 3"


def _catalog(networks: dict | None = None) -> bytes:
    tasks = [
        {"task_id": task, "image": None, "grader_image": None, "evidence": None} for task in TASKS
    ]
    for task in tasks:
        if task["task_id"] in (networks or {}):
            task["grading_network"] = networks[task["task_id"]]
    document = {
        "schema": "chutes.sandbox-task-list.v1",
        "sets": [{"set_id": SET, "pass_threshold_micros": 1_000_000, "tasks": tasks}],
    }
    return (json.dumps(document, indent=1) + "\n").encode()


RAW = _catalog()
PIN = {"sequence": 4, "task_list_sha256": hashlib.sha256(RAW).hexdigest()}


def _trial(klass, reward=None, messages=()):
    detail = [{"source": "runner", "code": "model_provider_error", "message": m} for m in messages]
    return {
        "id": str(uuid.uuid4()),
        "attempt": 1,
        "state": "finished",
        "result": {"class": klass, "reward_micros": reward, "detail": detail},
        "sandboxes": [],
    }


def _resolved():
    return _trial("completed", 1_000_000)


class Batch:
    """A synthetic fetched batch: manifest.json, runs/*.tar and each run's plan (the fake
    verifier's answer)."""

    def __init__(self, root: Path, *, select=None, rule=br.RERUN_ONE, settings=None, nonce=None):
        self.root = root
        self.selection = {"set_id": SET, "catalog": dict(PIN), "select": select or {"kind": "all"}}
        self.tasks = br.resolve(self.selection, RAW)
        self.settings = copy.deepcopy(settings or SETTINGS)
        self.descriptor = br.descriptor(
            batch_id="b" * 8,
            created_at="2026-11-22T12:00:00.000000Z",
            selection=self.selection,
            catalog_statement_sha256=STATEMENT,
            tasks=self.tasks,
            settings=self.settings,
            rerun_rule=rule,
            client_nonce=nonce,
        )
        self.digest = br.descriptor_sha256(self.descriptor)
        self.children: list[dict] = []
        self.plans: dict[int, dict] = {}

    def child(self, tasks, kind="first", trials=None, run_state="completed", **plan):
        index = len(self.children)
        run_id = str(uuid.uuid4())
        self.children.append(
            {
                "index": index,
                "kind": kind,
                "run_id": run_id,
                "child_nonce": br.child_nonce(self.digest, index),
                "tasks": list(tasks),
                "state": "settled",
                "run_state": run_state,
                "export_sha256": None,
            }
        )
        trials = trials if trials is not None else {task: _resolved() for task in tasks}
        self.plans[index] = {"trials": trials, **plan}
        return index

    def spec(self, index: int) -> dict:
        child = self.children[index]
        return {
            "client_nonce": child["child_nonce"],
            **{key: copy.deepcopy(self.settings[key]) for key in br.SETTINGS_KEYS},
            "set_id": SET,
            "catalog_sha256": PIN["task_list_sha256"],
            "catalog_statement_sha256": STATEMENT,
            "tasks": list(child["tasks"]),
        }

    def results(self) -> list[dict]:
        appearances: dict[str, list] = {}
        for child in self.children:
            for task in child["tasks"]:
                trial = self.plans[child["index"]]["trials"].get(task)
                appearances.setdefault(task, []).append(
                    {"index": child["index"], "kind": child["kind"], "trial": trial}
                )
        rows = []
        for position, task in enumerate(self.tasks):
            outcome = br.task_outcome(
                appearances.get(task, []), 1_000_000, self.descriptor["rerun_rule"]
            )
            rows.append({"task_id": task, "position": position, "state": "final", **outcome})
        return rows

    def write(self, *, results=None, manifest_edit=None) -> Path:
        runs = self.root / "runs"
        runs.mkdir(parents=True, exist_ok=True)
        manifest = {
            "schema": br.MANIFEST_SCHEMA,
            "batch_id": self.descriptor["batch_id"],
            "descriptor": self.descriptor,
            "descriptor_sha256": self.digest,
            "tasks": list(self.tasks),
            "state": "completed",
            "children": copy.deepcopy(self.children),
            "results": results if results is not None else self.results(),
            "generated_at": "2026-11-23T00:00:00Z",
        }
        if manifest_edit is not None:
            manifest_edit(manifest)
        (self.root / "manifest.json").write_text(json.dumps(manifest))
        for child in self.children:
            path = runs / f"{child['index']:04d}-{child['run_id']}.tar"
            path.write_bytes(b"")
            plan = self.plans[child["index"]]
            spec = plan.get("spec") or self.spec(child["index"])
            (path.parent / (path.name + ".plan.json")).write_text(
                json.dumps(
                    {
                        **plan,
                        "spec": spec,
                        "run_id": child["run_id"],
                        "rule": self.descriptor["rerun_rule"],
                    }
                )
            )
        return self.root


def fake_verify_child(job: vb.ChildJob) -> dict:
    """What ``verify_child`` returns for an export, from the plan beside it (module-level, so a
    worker process runs it): ``status`` (``verified`` unless the plan says otherwise), and each
    opened task's scored trial, ``started`` and the rule's decision on its signed trial (the plan's
    ``signed`` trial when given, else its trial: the fake's runner signed what the API decided)."""
    plan = json.loads(Path(job.path + ".plan.json").read_text())
    if plan.get("not_started"):
        return {
            "index": job.index,
            "path": job.path,
            "run_id": plan["run_id"],
            "status": "not_started",
            "verified": False,
            "problems": [],
            "spec": None,
            "trials": {},
            "seconds": 0,
        }
    status = plan.get("status") or ("verified" if plan.get("verified", True) else "not_verified")
    signed_trials = plan.get("signed") or {}
    trials = {}
    for task, trial in plan["trials"].items():
        if trial is None:
            continue
        signed = signed_trials.get(task, trial)
        rerun, kind, _why = br.rerun_decision(signed, None, plan["rule"])
        scored = trial if status != "lost" else br.runner_loss_trial(trial["id"], 1)
        trials[task] = {
            "trial": vb._scored({**scored, "attempt": 1, "state": "finished"}),
            "started": True,
            "rerun_ok": rerun,
            "rerun_kind": kind,
            "stop": br.stop_reason(signed),
            # The online-grading label of the run's patch-transfer trials (verify's
            # run_grading_networks).
            "grading_network": plan.get("grading_network"),
        }
    return {
        "index": job.index,
        "path": job.path,
        "run_id": plan.get("export_run_id", plan["run_id"]),
        "status": status,
        "verified": status == "verified",
        "problems": [] if status == "verified" else ["R2 fails"],
        "line": "",
        "catalog_sequence": plan.get("catalog_sequence", 4),
        "catalog_sha256": PIN["task_list_sha256"],
        "spec": plan["spec"],
        "trials": trials,
        "runner_build": {
            "repository": "sandbox/runner/harbor",
            "manifest_digest": "sha256:" + "1" * 64,
            "build_record_sha256": "2" * 64,
        },
        "leaderboard": plan.get("leaderboard", True),
        "seconds": 0,
    }


def _verify(root: Path, **kwargs) -> vb.BatchReport:
    kwargs.setdefault("verifier", fake_verify_child)
    kwargs.setdefault("catalog_reader", lambda _path: RAW)
    return vb.verify_batch(root, trust=object(), **kwargs)


def _failed(report: vb.BatchReport) -> dict[str, str]:
    return {check.id: check.detail for check in report.checks if not report.accepted(check)}


def _three(tmp_path: Path, **kwargs) -> Batch:
    made = Batch(tmp_path, **kwargs)
    for part in (made.tasks[0:8], made.tasks[8:16], made.tasks[16:24]):
        made.child(part)
    return made


def test_a_batch_verifies_and_its_score_is_recomputed(tmp_path):
    report = _verify(_three(tmp_path).write())
    assert report.verified, report.problems()
    assert report.score["n_resolved"] == 24 and report.score["score_ppm"] == 1_000_000
    assert report.label == "leaderboard_eligible"
    assert report.line().startswith("verified: batch bbbbbbbb: 3 runs verified")
    assert "rests on the API's record" in report.line()


def test_reruns_resubmits_and_a_run_that_never_started_verify(tmp_path):
    made = Batch(tmp_path)
    first = made.tasks[:12]
    trials = {task: _resolved() for task in first}
    trials[first[0]] = _trial("platform_fault")
    trials[first[1]] = _trial("failed", messages=(LATCH_529,))
    trials[first[2]] = None  # never started
    trials[first[3]] = _trial("failed")  # a wrong answer: final
    made.child(first, trials=trials)
    made.child(made.tasks[12:], not_started=True, run_state="cancelled")
    made.child(
        first[:2], kind="rerun", trials={first[0]: _resolved(), first[1]: _trial("platform_fault")}
    )
    made.child(made.tasks[12:] + [first[2]], kind="resubmit")
    report = _verify(made.write())
    assert report.verified, report.problems()
    assert {check.id: check.result for check in report.checks}[
        "B2-not-started"
    ] == vb.SERVICE_ASSERTED
    assert report.score["by_cause"] == {
        "resolved": 22,
        "failed": 1,
        "platform_fault": 1,
        "cancelled": 0,
        "not_run": 0,
    }


def test_a_missing_middle_run_fails_b2(tmp_path):
    made = _three(tmp_path)
    root = made.write(manifest_edit=lambda m: m["children"].pop(1))
    (root / "runs" / f"0001-{made.children[1]['run_id']}.tar").unlink()
    failed = _failed(_verify(root))
    assert "missing 1" in failed["B2"]


def test_an_extra_run_and_a_run_that_does_not_verify_fail_b2(tmp_path):
    made = _three(tmp_path)
    root = made.write()
    (root / "runs" / f"0007-{uuid.uuid4()}.tar").write_bytes(b"")
    assert "extra run" in _failed(_verify(root))["B2"]
    made = _three(tmp_path / "two")
    made.plans[2]["verified"] = False
    assert "run 2 is not verified" in _failed(_verify(made.write()))["B2"]


def test_a_nonce_mismatch_fails_b3(tmp_path):
    made = _three(tmp_path)
    made.plans[1]["spec"] = {**made.spec(1), "client_nonce": "00" * 32}
    assert "run 1's signed client_nonce" in _failed(_verify(made.write()))["B3"]
    made = _three(tmp_path / "two")
    root = made.write(manifest_edit=lambda m: m["children"][2].update(child_nonce="11" * 32))
    assert "B3" in _failed(_verify(root))


def test_changed_settings_fail_b3(tmp_path):
    made = _three(tmp_path)
    made.plans[0]["spec"] = {**made.spec(0), "model": {"provider": "chutes", "name": "another-TEE"}}
    made.plans[1]["spec"] = {**made.spec(1), "tee_requested": "sev-snp"}
    detail = _failed(_verify(made.write()))["B3"]
    assert "run 0's signed model" in detail and "run 1's signed tee_requested" in detail


def test_a_selection_the_signed_catalog_does_not_give_fails_b1(tmp_path):
    made = _three(tmp_path)
    root = made.write(manifest_edit=lambda m: m["tasks"].reverse())
    assert "not the manifest's task list" in _failed(_verify(root))["B1"]
    other = json.loads(RAW)
    other["sets"][0]["tasks"].pop()
    changed = (json.dumps(other, indent=1) + "\n").encode()
    made = _three(tmp_path / "two")
    detail = _failed(_verify(made.write(), catalog_reader=lambda _path: changed))["B1"]
    assert "catalog_changed" in detail


def test_a_sample_with_another_seed_fails_b1(tmp_path):
    made = Batch(tmp_path, select={"kind": "sample", "n": 8, "seed": "aa" * 16})
    made.child(made.tasks)
    other = br.resolve(
        {**made.selection, "select": {"kind": "sample", "n": 8, "seed": "bb" * 16}}, RAW
    )
    assert other != made.tasks
    made.tasks = other
    made.children[0]["tasks"] = other
    made.plans[0]["trials"] = {task: _resolved() for task in other}
    failed = _failed(_verify(made.write()))
    assert "B1" in failed


def test_a_task_outside_the_selection_and_two_first_runs_fail_b4(tmp_path):
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:8]})
    made.child(made.tasks + ["t20"], trials={task: _resolved() for task in made.tasks + ["t20"]})
    assert "outside the selection" in _failed(_verify(made.write()))["B4"]
    made = Batch(tmp_path / "two", select={"kind": "list", "tasks": TASKS[:8]})
    made.child(made.tasks)
    made.child(made.tasks[:1])
    assert "two first children" in _failed(_verify(made.write()))["B4"]


def test_a_rerun_the_rule_does_not_allow_fails_b5(tmp_path):
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:4]})
    made.child(
        made.tasks, trials={**{t: _resolved() for t in made.tasks}, made.tasks[0]: _trial("failed")}
    )
    made.child(made.tasks[:1], kind="rerun")
    assert "the rule does not re-run" in _failed(_verify(made.write()))["B5"]
    made = Batch(tmp_path / "two", select={"kind": "list", "tasks": TASKS[:4]}, rule=br.RERUN_NONE)
    made.child(
        made.tasks,
        trials={**{t: _resolved() for t in made.tasks}, made.tasks[0]: _trial("platform_fault")},
    )
    made.child(made.tasks[:1], kind="rerun")
    assert "strict one-shot" in _failed(_verify(made.write()))["B5"]


def test_the_apis_results_must_equal_the_evidence(tmp_path):
    made = _three(tmp_path)
    results = made.results()
    results[3] = {**results[3], "cause": "failed", "resolved": False}
    assert (
        "the API says failed, the evidence resolved"
        in _failed(_verify(made.write(results=results)))["B6"]
    )


def test_the_label_and_the_callers_nonce(tmp_path):
    made = _three(tmp_path)
    made.plans[2]["leaderboard"] = False
    assert "run 2 is not leaderboard eligible" in _failed(_verify(made.write()))["B7"]
    made = _three(tmp_path / "two", nonce="cd" * 16)
    root = made.write()
    assert _verify(root, client_nonce="cd" * 16).verified
    assert "B8" in _failed(_verify(root, client_nonce="ef" * 16))
    shared = dict(
        SETTINGS,
        boundary={
            "mode": "shared_vm",
            "scope": "trial",
            "slot_class": "medium",
            "agent_grader_opt_in": True,
        },
    )
    assert _verify(_three(tmp_path / "three", settings=shared).write()).label == vb.NOT_COUNTED


def test_parallel_and_sequential_verification_agree(tmp_path, monkeypatch):
    made = Batch(tmp_path)
    for start in range(0, 24, 4):
        made.child(made.tasks[start : start + 4])
    root = made.write()
    monkeypatch.setattr(vb, "verify_child", fake_verify_child)
    kwargs = {"trust": object(), "catalog_reader": lambda _path: RAW}
    one = vb.verify_batch(root, workers=1, **kwargs).to_json()
    many = vb.verify_batch(root, workers=4, **kwargs).to_json()
    for report in (one, many):
        report.pop("seconds")
        report.pop("workers")
    assert one == many and one["result"] == "verified"


def test_the_command_refuses_a_directory_without_a_manifest(tmp_path, capsys):
    assert vb.main([str(tmp_path)]) == 2
    assert "holds no manifest.json" in capsys.readouterr().err


# Re-runs, lost runs and re-pinned runs.


def test_a_re_run_reads_the_signed_trial_not_the_apis_result(tmp_path):
    """Run 0's API result says a 529 latch, the runner signed ``completed``: the re-run in
    run 1 fails B5."""
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:4]})
    trials = {task: _resolved() for task in made.tasks}
    trials[made.tasks[0]] = _trial("failed", messages=[LATCH_529])
    made.child(made.tasks, trials=trials, signed={made.tasks[0]: _resolved()})
    made.child(made.tasks[:1], kind="rerun")
    assert "the rule does not re-run" in _failed(_verify(made.write()))["B5"]
    honest = Batch(tmp_path / "honest", select={"kind": "list", "tasks": TASKS[:4]})
    honest.child(honest.tasks, trials=dict(trials))
    honest.child(honest.tasks[:1], kind="rerun")
    assert _verify(honest.write()).verified


def test_a_resubmit_after_a_signed_opening_fails_b4(tmp_path):
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:2]})
    loss = br.runner_loss_trial("x1", 1)
    made.child(made.tasks, trials={made.tasks[0]: loss, made.tasks[1]: _resolved()})
    made.child(made.tasks[:1], kind="resubmit")
    assert "resubmits a task that started" in _failed(_verify(made.write()))["B4"]
    # A runner loss is re-run instead.
    rerun = Batch(tmp_path / "rerun", select={"kind": "list", "tasks": TASKS[:2]})
    rerun.child(rerun.tasks, trials={rerun.tasks[0]: loss, rerun.tasks[1]: _resolved()})
    rerun.child(rerun.tasks[:1], kind="rerun")
    report = _verify(rerun.write())
    assert report.verified, report.problems()
    assert report.score["n_resolved"] == 2


def test_a_lost_run_verifies_its_tasks_unresolved_and_its_re_runs_asserted(tmp_path):
    """Run 0 lost its runner after task 1 completed and with task 0 open; task 2 never
    opened. Run 1 re-runs task 0, run 2 resubmits task 2. The batch verifies: run 0's tasks count
    as not resolved (task 1, which the API counts resolved, included), the re-run after the lost
    runner is service-asserted."""
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:3]})
    first, second, third = made.tasks
    made.child(
        made.tasks,
        trials={first: br.runner_loss_trial("x0", 1), second: _resolved(), third: None},
        status="lost",
        run_state="failed",
    )
    made.child([first], kind="rerun")
    made.child([third], kind="resubmit")
    report = _verify(made.write())
    assert report.verified, report.problems()
    checks = {check.id: check.result for check in report.checks}
    assert checks["B2-lost"] == checks["B5-lost"] == vb.SERVICE_ASSERTED
    assert report.score["n_resolved"] == 2  # first (its re-run) and third (its resubmit)
    assert report.outcomes[second]["resolved"] is False
    assert "1 lost their runner" in report.line()
    assert any("lower bound" in note for note in report.notes)


def test_a_run_that_does_not_verify_still_fails_the_batch(tmp_path):
    made = _three(tmp_path)
    made.plans[1]["status"] = "not_verified"
    assert "run 1 is not verified" in _failed(_verify(made.write()))["B2"]


def test_re_pinned_runs_carry_their_pins_catalog(tmp_path):
    """From run 1 on, the batch runs under catalog sequence 5 (the manifest's ``pins``)."""
    new = {
        "from_index": 1,
        "sequence": 5,
        "task_list_sha256": "5" * 64,
        "catalog_statement_sha256": "6" * 64,
    }
    made = _three(tmp_path)
    for index in (1, 2):
        made.plans[index]["spec"] = {
            **made.spec(index),
            "catalog_sha256": new["task_list_sha256"],
            "catalog_statement_sha256": new["catalog_statement_sha256"],
        }
        made.plans[index]["catalog_sequence"] = 5
    report = _verify(made.write(manifest_edit=lambda m: m.update(pins=[new])))
    assert report.verified, report.problems()
    assert any("re-pinned from run 1" in note for note in report.notes)
    # Without the re-pin the same runs fail B3.
    assert "catalog statement is not its pin's" in _failed(_verify(made.write()))["B3"]


# Only the manifest's word makes a run lost or never started.


def test_lost_or_never_started_needs_the_manifests_word(tmp_path):
    """A run read as lost or never started fails B2 unless the manifest gives no stored export
    and a run state that agrees (lost: failed; never started: failed or cancelled)."""
    for status, state, export, ok in (
        ("lost", "failed", None, True),
        ("lost", "completed", None, False),
        ("lost", "cancelled", None, False),
        ("lost", "failed", "ab" * 32, False),
        ("not_started", "cancelled", None, True),
        ("not_started", "failed", None, True),
        ("not_started", "completed", None, False),
        ("not_started", "failed", "ab" * 32, False),
    ):
        made = Batch(
            tmp_path / f"{status}-{state}-{export is None}",
            select={"kind": "list", "tasks": TASKS[:2]},
        )
        if status == "lost":
            made.child(made.tasks, status="lost", run_state=state)
        else:
            made.child(made.tasks, not_started=True, run_state=state)
        made.children[0]["export_sha256"] = export
        report = _verify(made.write())
        failed = _failed(report)
        assert ("B2" not in failed) is ok, (status, state, export, failed)
        if not ok:
            assert "the manifest gives run state" in failed["B2"]


@pytest.mark.parametrize(
    ("rule", "message", "allowed"),
    [
        (br.RERUN_TWO, "the model gate latched: upstream 503 after 12", True),
        (br.RERUN_ONE, "the model gate latched: upstream 503 after 12", False),
        (
            br.RERUN_TWO,
            "the model gate latched: instance failure: the connection ended before a reply",
            True,
        ),
        (
            br.RERUN_ONE,
            "the model gate latched: instance failure: the connection ended before a reply",
            False,
        ),
        (br.RERUN_TWO, "the model gate latched", False),
    ],
    ids=["v2-503", "v1-503", "v2-connection-ended", "v1-connection-ended", "v2-bare"],
)
def test_b5_reads_the_batchs_own_rule_one_rerun_v2_included(tmp_path, rule, message, allowed):
    """B5 decides each re-run under the rule the descriptor names, which its runs' nonces
    bind. Under ``one_rerun_v2`` a re-run of a trial whose signed result names a 503 still
    standing at the call's deadline, or a connection ended before a reply, verifies; under
    ``one_rerun_v1`` the same re-run fails B5, and a bare latch's re-run fails under both."""
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:4]}, rule=rule)
    latched = _trial("failed", messages=(message,))
    made.child(made.tasks, trials={**{t: _resolved() for t in made.tasks}, made.tasks[0]: latched})
    made.child(made.tasks[:1], kind="rerun")
    report = _verify(made.write())
    if allowed:
        assert report.verified, report.problems()
        assert report.score["n_resolved"] == 4
    else:
        assert "the rule does not re-run" in _failed(report)["B5"]


# The online-grading label (client 0.5.1): each task's outcome carries the online grading of the
# run that scored it, and a note names each label's tasks.

# The label verify gives the trial, {label, hosts, reason, plan_sha256, leaderboard_eligible,
# ineligible_reason}.
ONLINE = {
    "label": "online_grading",
    "hosts": [
        {"host": "httpbin.org", "ports": [80, 443]},
        {"host": "www.google.com", "ports": [443]},
    ],
    "reason": "the tests call httpbin.org while they grade",
    "plan_sha256": "7" * 64,
    "leaderboard_eligible": True,
    "ineligible_reason": None,
}
SOURCE = {
    **ONLINE,
    "hosts": [{"host": "registry.npmjs.org", "ports": [443]}],
    "plan_sha256": "8" * 64,
    "leaderboard_eligible": False,
    "ineligible_reason": "grading_host_can_serve_source",
}


def test_each_tasks_outcome_carries_the_online_grading_of_the_run_that_scored_it(tmp_path):
    made = Batch(tmp_path)
    first, second = made.tasks[:12], made.tasks[12:]
    trials = {task: _resolved() for task in first}
    trials[first[0]] = _trial("platform_fault")
    made.child(first, trials=trials, grading_network=ONLINE)
    made.child(second)
    made.child(first[:1], kind="rerun")  # an offline run scores the re-run task
    report = _verify(made.write())
    assert report.verified, report.problems()
    assert report.outcomes[first[0]]["grading_network"] is None
    assert all(report.outcomes[task]["grading_network"] == ONLINE for task in first[1:])
    assert all(report.outcomes[task]["grading_network"] is None for task in second)
    assert report.to_json()["outcomes"][first[1]]["grading_network"] == ONLINE
    assert (
        "online grading: httpbin.org:80/443, www.google.com:443: 11 tasks "
        f"({', '.join(sorted(first[1:])[:5])} and 6 more); their grades can depend on those hosts"
    ) in report.notes
    # The score is the evidence's either way.
    assert report.score["n_resolved"] == 24


def test_a_batch_without_online_grading_has_no_label_and_no_note(tmp_path):
    report = _verify(_three(tmp_path).write())
    assert report.verified, report.problems()
    assert {outcome["grading_network"] for outcome in report.outcomes.values()} == {None}
    assert {outcome["leaderboard_eligible"] for outcome in report.outcomes.values()} == {True}
    assert report.label == "leaderboard_eligible"
    assert not [note for note in report.notes if "online grading" in note]


def test_a_batch_with_a_task_graded_through_a_source_serving_host_is_not_counted(tmp_path):
    """A task graded through a host that can serve the project's source is graded and scored, its
    outcome is not leaderboard-eligible, and the batch's label is "not counted for leaderboard
    claims", as a shared_vm batch's is; B7 still passes (every run's boundary is isolated); the note
    says why. Every other online-graded task stays eligible."""
    made = Batch(tmp_path)
    first, second = made.tasks[:12], made.tasks[12:]
    made.child(first, grading_network=SOURCE)
    made.child(second, grading_network=ONLINE)
    report = _verify(made.write())
    assert report.verified, report.problems()
    assert all(report.outcomes[task]["leaderboard_eligible"] is False for task in first)
    assert all(report.outcomes[task]["leaderboard_eligible"] is True for task in second)
    assert report.outcomes[first[0]]["grading_network"] == SOURCE
    assert report.label == "not counted for leaderboard claims"
    assert report.to_json()["label"] == "not counted for leaderboard claims"
    assert report.to_json()["outcomes"][first[0]]["leaderboard_eligible"] is False
    assert "not counted for leaderboard claims" in report.line()
    assert next(c for c in report.checks if c.id == "B7").result == "pass"
    assert (
        "online grading, not leaderboard-eligible (a grading host can serve the project's own "
        f"later source): registry.npmjs.org:443: 12 tasks ({', '.join(sorted(first)[:5])} and 7 "
        "more); their grades can depend on those hosts"
    ) in report.notes
    assert report.score["n_resolved"] == 24


def test_b7_still_refuses_a_shared_run_in_a_leaderboard_batch_with_a_source_serving_task(tmp_path):
    """B7 checks each run's signed boundary against the settings' label, also when the
    eligibility exception has already moved the batch's label to not counted."""
    made = Batch(tmp_path)
    made.child(made.tasks[:12], grading_network=SOURCE)
    made.child(made.tasks[12:])
    made.plans[1]["leaderboard"] = False
    assert "run 1 is not leaderboard eligible" in _failed(_verify(made.write()))["B7"]


def test_an_oracle_batch_with_a_source_serving_task_keeps_its_reference_label():
    """Only a leaderboard-eligible label moves: an oracle batch stays reference solutions (and a
    not-counted one stays not counted); the task's outcome is not eligible either way."""
    for label in (vb.REFERENCE, vb.NOT_COUNTED):
        report = vb.BatchReport("b", label=label)
        outcomes = {"t": {"index": 0}}
        appearances = {"t": [{"index": 0, "trial": {"id": "x"}, "grading_network": SOURCE}]}
        vb._label_outcomes(report, outcomes, appearances)
        assert report.label == label
        assert outcomes["t"]["leaderboard_eligible"] is False


def test_a_selected_source_serving_task_makes_the_batch_not_counted_even_unscored(
    tmp_path, monkeypatch
):
    """As chutes-api's batch view decides it: eligibility is the task's.
    A selected task whose grader entry in B1's signed catalog (``catalog.grader_entry``) grades
    through a host that can serve the project's own later source makes a leaderboard batch "not
    counted for leaderboard claims" even when no run scored it (here it never started); its
    outcome is not eligible and carries no label, and a note names it. An entry graded online
    through other hosts changes nothing."""
    import sys

    module = sys.modules[__name__]
    npm = [{"host": "registry.npmjs.org", "ports": [443]}]
    networks = {
        TASKS[0]: {"label": "online_grading", "hosts": npm, "reason": "the tests fetch from npm"},
        TASKS[1]: {"label": "online_grading", "hosts": ONLINE["hosts"], "reason": "httpbin"},
    }
    raw = _catalog(networks)
    monkeypatch.setattr(module, "RAW", raw)
    monkeypatch.setattr(
        module, "PIN", {"sequence": 4, "task_list_sha256": hashlib.sha256(raw).hexdigest()}
    )
    made = Batch(tmp_path)
    first = made.tasks[:12]
    assert first[:2] == TASKS[:2]
    trials = {task: _resolved() for task in first}
    trials[first[0]] = None  # never started: no run scores it
    made.child(first, trials=trials)
    made.child(made.tasks[12:])
    report = _verify(made.write(), catalog_reader=lambda _path: raw)
    assert report.verified, report.problems()
    assert report.outcomes[first[0]]["leaderboard_eligible"] is False
    assert report.outcomes[first[0]]["grading_network"] is None
    assert all(report.outcomes[task]["leaderboard_eligible"] for task in made.tasks[1:])
    assert report.label == "not counted for leaderboard claims"
    assert next(c for c in report.checks if c.id == "B7").result == "pass"
    assert (
        f"1 task ({first[0]}) not leaderboard-eligible by the signed catalog: a grading host can "
        "serve the project's own later source"
    ) in report.notes
    # The same batch over a catalog without that entry stays eligible.
    plain = _catalog({TASKS[1]: networks[TASKS[1]]})
    monkeypatch.setattr(module, "RAW", plain)
    monkeypatch.setattr(
        module, "PIN", {"sequence": 4, "task_list_sha256": hashlib.sha256(plain).hexdigest()}
    )
    again = Batch(tmp_path / "plain")
    again.child(first, trials=trials)
    again.child(again.tasks[12:])
    report = _verify(again.write(), catalog_reader=lambda _path: plain)
    assert report.verified, report.problems()
    assert report.label == "leaderboard_eligible"
    assert report.outcomes[first[0]]["leaderboard_eligible"] is True


def test_planned_ineligibility_reads_the_grader_entry_of_the_selected_set():
    """``_planned_ineligible``: a listed entry, or a ``grading_needs_network`` excluded one, whose
    hosts can serve the project's own source; other sets, other reasons, other hosts and
    malformed bytes give nothing."""
    npm = {"label": "online_grading", "hosts": [{"host": "registry.npmjs.org", "ports": [443]}]}
    document = {
        "sets": [
            {"set_id": "other", "tasks": [{"task_id": "a", "grading_network": npm}]},
            {
                "set_id": SET,
                "tasks": [{"task_id": "a", "grading_network": npm}, {"task_id": "b"}],
                "excluded_tasks": [
                    {"task_id": "c", "reason": "grading_needs_network", "grading_network": npm},
                    {"task_id": "d", "reason": "oracle_failed", "grading_network": npm},
                ],
            },
        ]
    }
    raw = json.dumps(document).encode()
    assert vb._planned_ineligible(raw, SET, ["a", "b", "c", "d"]) == {"a", "c"}
    assert vb._planned_ineligible(raw, "other", ["a"]) == {"a"}
    assert vb._planned_ineligible(raw, "missing", ["a"]) == set()
    assert vb._planned_ineligible(b"not json", SET, ["a"]) == set()


UNAVAILABLE = (
    "the model gate latched: model_attestation_unavailable; no listed instance is attested with an "
    "unused nonce"
)
BILLING = "the model gate latched: billing_refused; upstream 402 after 1"


def _v3_batch(tmp_path: Path, reruns: int) -> Batch:
    """A provider_rerun_v3 batch of six tasks: t00 not scored (model unavailable) in its first run
    and each of its ``reruns`` re-runs, t01 overloaded then resolved on its re-run, t02 not scored
    for billing, t03 a wrong answer, t04 and t05 resolved."""
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:6]}, rule=br.RERUN_THREE)
    t = made.tasks
    first = {task: _resolved() for task in t}
    first[t[0]] = _trial("failed", messages=(UNAVAILABLE,))
    first[t[1]] = _trial("failed", messages=("the model gate latched: upstream 529 after 9",))
    first[t[2]] = _trial("failed", messages=(BILLING,))
    first[t[3]] = _trial("failed", reward=0)
    first[t[3]]["result"]["verdict"] = {"kind": "harbor_reward_file"}
    made.child(t, trials=first)
    made.child(
        t[:2],
        kind="rerun",
        trials={t[0]: _trial("failed", messages=(UNAVAILABLE,)), t[1]: _resolved()},
    )
    for _ in range(reruns - 1):
        made.child(t[:1], kind="rerun", trials={t[0]: _trial("failed", messages=(UNAVAILABLE,))})
    return made


def test_a_provider_rerun_v3_batch_scores_its_graded_tasks_and_says_it_is_incomplete(tmp_path):
    report = _verify(_v3_batch(tmp_path, reruns=3).write())
    assert report.verified, report.problems()
    score = report.score
    assert (score["n_tasks"], score["n_resolved"], score["n_not_scored"]) == (6, 3, 2)
    assert score["not_scored_causes"] == {"billing": 1, "model_unavailable": 1}
    assert score["score_ppm"] == 750_000 and score["incomplete"] is True
    assert score["by_cause"]["not_scored"] == 2 and score["n_finished"] == 4
    t = TASKS[:6]
    assert report.outcomes[t[0]]["cause"] == "not_scored"
    assert report.outcomes[t[0]]["not_scored_cause"] == "model_unavailable"
    assert report.outcomes[t[1]]["cause"] == "resolved"
    assert report.outcomes[t[3]]["cause"] == "failed"
    assert "score 750000 ppm over 4 tasks; 2 not scored (billing 1, model_unavailable 1)" in (
        report.line()
    )
    assert any("not scored" in note and "incomplete" in note for note in report.notes)


def test_the_v3_line_names_the_tasks_not_run_or_cancelled_it_counts() -> None:
    """Client 0.7.0: the score's denominator is every task but the not-scored ones, the not-run and
    cancelled ones included as not resolved; the line says so, and calls none of them "scored"."""
    score = br.score(
        {
            "a": {"cause": "resolved"},
            "b": {"cause": "failed"},
            "c": {"cause": "cancelled"},
            "e": {"cause": "not_scored", "not_scored_cause": "billing"},
        },
        ["a", "b", "c", "d", "e"],
        br.RERUN_THREE,
    )
    report = vb.BatchReport(batch_id="b1", score=score, label="leaderboard_eligible")
    report.add("B1", "pass", "ok")
    line = report.line()
    assert (
        "1 of 5 tasks resolved (score 250000 ppm over 4 tasks (2 not run or cancelled, counted as "
        "not resolved); 1 not scored (billing 1))"
    ) in line
    assert "scored tasks" not in line


def test_the_scored_view_keeps_the_results_harness() -> None:
    """Client 0.7.0: ``_scored`` keeps ``harness``, which ``not_scored_cause`` reads for a QA
    trial's latch message (its "<note>; <cause>" form); a result without one stays without one."""
    message = "model_attestation_unavailable; no listed instance is attested with an unused nonce"
    trial = {
        "id": "t1",
        "attempt": 1,
        "state": "completed",
        "result": {
            "class": "failed",
            "reward_micros": 0,
            "verdict": None,
            "harness": {"name": "qa"},
            "detail": [{"source": "runner", "code": "model_provider_error", "message": message}],
        },
    }
    view = vb._scored(trial)
    assert view["result"]["harness"] == {"name": "qa"}
    assert br.not_scored_cause(view) == br.not_scored_cause(trial) == "model_unavailable"
    bare = copy.deepcopy(trial)
    del bare["result"]["harness"]
    assert "harness" not in vb._scored(bare)["result"]
    # Without the harness the same message reads as scored: what the view dropped before.
    assert br.not_scored_cause(vb._scored(bare)) is None


def test_a_fourth_provider_rerun_fails_b4(tmp_path):
    report = _verify(_v3_batch(tmp_path, reruns=4).write())
    assert "beyond its 3 provider re-runs" in _failed(report)["B4"]


def test_a_rerun_of_a_billing_trial_fails_b5(tmp_path):
    made = _v3_batch(tmp_path, reruns=1)
    made.child(made.tasks[2:3], kind="rerun")
    report = _verify(made.write())
    assert "the rule does not re-run" in _failed(report)["B5"]


def test_the_api_must_say_not_scored_where_the_evidence_does(tmp_path):
    made = _v3_batch(tmp_path, reruns=1)
    results = made.results()
    for row in results:
        if row["cause"] == "not_scored":
            row["cause"] = "failed"
    report = _verify(made.write(results=results))
    assert "the API says failed, the evidence not_scored" in _failed(report)["B6"]


def test_a_lost_run_under_provider_rerun_v3_leaves_its_tasks_not_scored(tmp_path):
    """Under provider_rerun_v3 a task scored by a run that lost its runner is a platform fault,
    not scored (outside the score), and the note says so; its re-run after the loss verifies."""
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:3]}, rule=br.RERUN_THREE)
    first, second, third = made.tasks
    made.child(
        made.tasks,
        trials={first: br.runner_loss_trial("x0", 1), second: _resolved(), third: None},
        status="lost",
        run_state="failed",
    )
    made.child([first], kind="rerun")
    made.child([third], kind="resubmit")
    results = made.results()
    for row in results:
        if row["task_id"] == second:  # the API counts it resolved; the evidence does not
            row.update(cause="resolved", resolved=True, not_scored_cause=None)
    report = _verify(made.write(results=results))
    assert report.verified, report.problems()
    assert report.outcomes[second]["cause"] == "not_scored"
    assert report.outcomes[second]["not_scored_cause"] == "platform_fault"
    assert (report.score["n_resolved"], report.score["n_not_scored"]) == (2, 1)
    assert report.score["score_ppm"] == 1_000_000
    assert any("not scored here (a platform fault)" in note for note in report.notes)


def test_b6_compares_the_not_scored_cause_under_v3(tmp_path):
    """The API's per-task ``not_scored_cause`` must be the evidence's."""
    made = _v3_batch(tmp_path, reruns=1)
    results = made.results()
    for row in results:
        if row.get("not_scored_cause") == "billing":
            row["not_scored_cause"] = "provider_error"
    report = _verify(made.write(results=results))
    assert (
        "the API says not scored for provider_error, the evidence billing" in _failed(report)["B6"]
    )


def test_the_line_says_no_task_scored_and_the_note_names_each_gap(tmp_path):
    """When every task is not scored the line says so plainly; a task not run makes the batch
    incomplete (counted as not resolved) and the note names it."""
    made = Batch(tmp_path, select={"kind": "list", "tasks": TASKS[:2]}, rule=br.RERUN_THREE)
    a, b = made.tasks
    made.child(
        made.tasks,
        trials={
            a: _trial("failed", messages=(UNAVAILABLE,)),
            b: _trial("failed", messages=(BILLING,)),
        },
    )
    for _ in range(3):
        made.child([a], kind="rerun", trials={a: _trial("failed", messages=(UNAVAILABLE,))})
    report = _verify(made.write())
    assert report.verified, report.problems()
    assert report.score["score_ppm"] is None
    assert "no task scored; 2 not scored (billing 1, model_unavailable 1)" in report.line()
    made2 = Batch(tmp_path / "2", select={"kind": "list", "tasks": TASKS[:2]}, rule=br.RERUN_THREE)
    c, d = made2.tasks
    made2.child(made2.tasks, trials={c: _resolved(), d: None})
    made2.child([d], kind="resubmit", trials={d: None}, not_started=True, run_state="cancelled")
    report = _verify(made2.write())
    assert report.verified, report.problems()
    assert report.score["incomplete"] is True and report.score["n_not_scored"] == 0
    assert "the batch is incomplete: 1 task not run (counted as not resolved)" in report.notes


# ------------------------------------------------------------------ shared module revision 6

QA_SET = "qa-set"
QA_CONFIG = "c"
QA_ITEMS = [f"i{n:02d}" for n in range(12)]
QA_SEED = "0f" * 16


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _qa_pack(tmp_path: Path, items: list[str] = QA_ITEMS, name: str = "pack") -> Path:
    """A synthetic pack of QA_SET's configuration (no real item: QA rules)."""
    from chutes_sandboxes.qa.pack import PackItem, build_pack, write_pack

    files = build_pack(
        set_id=QA_SET,
        config_id=QA_CONFIG,
        items=[
            PackItem(item, [{"role": "user", "content": f"Synthetic {item}?"}], {"answer": "B"})
            for item in items
        ],
        source={"repo": "example/qa", "revision": "0" * 40, "path": "x", "sha256": "0" * 64},
        converter={"name": "test", "version": 1},
        canary=None,
        replies_visible="none",
    )
    out = tmp_path / name
    write_pack(files, out)
    return out


def _qa_catalog(pack: Path) -> bytes:
    config = {
        "id": QA_CONFIG,
        "pack_sha256": _sha(pack / "pack.json"),
        "index_sha256": _sha(pack / "index.json"),
    }
    document = {
        "schema": "chutes.sandbox-task-list.v1",
        "sets": [
            {
                "set_id": QA_SET,
                "harness": "qa",
                "pass_threshold_micros": 1_000_000,
                "qa": {"configs": [config]},
            }
        ],
    }
    return (json.dumps(document, indent=1) + "\n").encode()


def _qa_batch(
    tmp_path: Path, *, select: dict | None = None, tasks: list[str] | None = None
) -> tuple[Batch, bytes, Path]:
    """A synthetic QA batch (shared module revision 6): its selection over the pack's item ids, the
    descriptor's ``settings.qa`` and two QA runs whose signed specs carry the same."""
    from chutes_sandboxes.qa.pack import load_pack

    pack = _qa_pack(tmp_path)
    raw = _qa_catalog(pack)
    qa = {
        "config_id": QA_CONFIG,
        "pack_sha256": _sha(pack / "pack.json"),
        "samples": 1,
        "sampling": {},
        "judge": None,
    }
    made = Batch.__new__(Batch)
    made.root = tmp_path / "batch"
    made.selection = {
        "set_id": QA_SET,
        "catalog": {"sequence": 4, "task_list_sha256": hashlib.sha256(raw).hexdigest()},
        "select": select or {"kind": "all"},
    }
    made.tasks = tasks or br.resolve_items(made.selection, raw, load_pack(pack).item_ids)
    made.settings = br.settings_of(
        agent=br.QA_AGENT,
        model={"provider": "chutes", "name": "moonshotai/Kimi-K3-TEE"},
        egress_allow_sha256=br.allowlist_sha256([]),
        tee_requested="any",
        boundary={"mode": "isolated"},
        sandbox_variant="standard",
        candidate_catalog_sha256=None,
        qa=qa,
    )
    made.descriptor = br.descriptor(
        batch_id="q" * 8,
        created_at="2026-12-07T12:00:00.000000Z",
        selection=made.selection,
        catalog_statement_sha256=STATEMENT,
        tasks=made.tasks,
        settings=made.settings,
        rerun_rule=br.RERUN_THREE,
        client_nonce=None,
    )
    made.digest = br.descriptor_sha256(made.descriptor)
    made.children, made.plans = [], {}
    half = len(made.tasks) // 2 or 1
    for part in (made.tasks[:half], made.tasks[half:]):
        if not part:
            continue
        index = made.child(part)
        made.plans[index]["spec"] = {
            **made.spec(index),
            "set_id": QA_SET,
            "catalog_sha256": made.selection["catalog"]["task_list_sha256"],
            "qa": copy.deepcopy(qa),
        }
    return made, raw, pack


def test_the_scored_view_carries_the_rules_result_keys() -> None:
    """The scored view is built from ``batch_rules.SCORED_RESULT_KEYS`` (the API's rule views'
    one list): every one of them, no other key of the result."""
    trial = {
        "id": "t1",
        "attempt": 1,
        "state": "finished",
        "result": {
            "class": "failed",
            "reward_micros": 0,
            "verdict": None,
            "harness": {"name": "qa"},
            "detail": [],
            "summary": "not read by the rules",
        },
    }
    assert set(vb._scored(trial)["result"]) == set(br.SCORED_RESULT_KEYS)


def test_a_batch_run_whose_spec_carries_the_in_run_rerun_rule_fails_b3(tmp_path):
    """Shared module revision 6: a batch's runs never sign ``trial_rerun_rule``; their re-runs
    are the batch rule's. verify-batch refuses a run whose signed spec carries it."""
    made = _three(tmp_path)
    made.plans[1]["spec"] = {**made.spec(1), "trial_rerun_rule": "in_run_provider_v1"}
    report = _verify(made.write())
    assert (
        "run 1's signed spec carries trial_rerun_rule 'in_run_provider_v1'"
        in (_failed(report)["B3"])
    )


def test_a_qa_batch_verifies_with_your_pack_and_is_unverifiable_without(tmp_path):
    """A QA batch's selection re-resolves over the item ids of your own pack (the configuration
    the signed catalog pins) to the manifest's items, and each run is verified with the pack (its
    R9); without ``--qa-pack`` B1 is unverifiable."""
    made, raw, pack = _qa_batch(tmp_path)
    root = made.write()
    seen: list[str | None] = []

    def verifier(job: vb.ChildJob) -> dict:
        seen.append(job.qa_pack)
        return fake_verify_child(job)

    report = _verify(root, catalog_reader=lambda _path: raw, verifier=verifier, qa_pack=pack)
    assert report.verified, report.problems()
    b1 = next(check for check in report.checks if check.id == "B1")
    assert b1.result == "pass" and "12 items of your pack of its QA configuration" in b1.detail
    assert seen == [str(pack), str(pack)]
    assert report.score["n_tasks"] == 12 and report.score["n_resolved"] == 12
    without = _verify(root, catalog_reader=lambda _path: raw)
    b1 = next(check for check in without.checks if check.id == "B1")
    assert b1.result == "unverifiable" and "--qa-pack DIR" in b1.detail
    assert not without.verified


def test_a_qa_sample_re_resolves_and_a_list_naming_an_item_outside_the_pack_fails_b1(tmp_path):
    made, raw, pack = _qa_batch(tmp_path / "s", select={"kind": "sample", "n": 5, "seed": QA_SEED})
    report = _verify(made.write(), catalog_reader=lambda _path: raw, qa_pack=pack)
    assert report.verified, report.problems()
    assert len(made.tasks) == 5
    listed = {"kind": "list", "tasks": ["i01", "zz-not-in-the-pack"]}
    made, raw, pack = _qa_batch(tmp_path / "l", select=listed, tasks=listed["tasks"])
    report = _verify(made.write(), catalog_reader=lambda _path: raw, qa_pack=pack)
    assert (
        "over your pack's item ids from the signed catalog: task_not_listed"
        in (_failed(report)["B1"])
    )


def test_another_pack_fails_b1_and_a_runs_other_qa_settings_fail_b3(tmp_path):
    made, raw, _pack = _qa_batch(tmp_path)
    other = _qa_pack(tmp_path, items=QA_ITEMS[:3], name="other")
    report = _verify(made.write(), catalog_reader=lambda _path: raw, qa_pack=other)
    assert "your pack is not the configuration the catalog pins" in _failed(report)["B1"]
    made, raw, pack = _qa_batch(tmp_path / "b3")
    made.plans[1]["spec"]["qa"] = {**made.plans[1]["spec"]["qa"], "samples": 2}
    report = _verify(made.write(), catalog_reader=lambda _path: raw, qa_pack=pack)
    assert (
        "run 1's signed QA configuration, pack, samples, sampling and judge are not"
        in (_failed(report)["B3"])
    )


def test_batch_resolve_reads_a_qa_sets_items_from_your_pack(tmp_path):
    """``python -m chutes_sandboxes.batch resolve SELECTION.json --qa-pack DIR``: a QA set's
    selection resolves over the pack's item ids (the configuration the task list pins); without a
    pack it is refused; another set resolves as before."""
    from chutes_sandboxes import batch

    pack = _qa_pack(tmp_path)
    raw = _qa_catalog(pack)
    selection = {
        "set_id": QA_SET,
        "catalog": {"sequence": 4, "task_list_sha256": hashlib.sha256(raw).hexdigest()},
        "select": {"kind": "sample", "n": 3, "seed": QA_SEED},
    }
    items = batch.resolve_selection(selection, raw, pack)
    assert items == br.resolve_items(selection, raw, QA_ITEMS) and len(items) == 3
    with pytest.raises(ValueError, match="--qa-pack"):
        batch.resolve_selection(selection, raw)
    plain = {"set_id": SET, "catalog": dict(PIN), "select": {"kind": "all"}}
    assert batch.resolve_selection(plain, RAW) == TASKS


def test_a_qa_batch_without_settings_qa_and_runs_with_other_qa_settings_fails(tmp_path):
    """A QA batch's descriptor without ``settings.qa`` (which still parses for agent direct)
    whose runs sign other samples and judges is not
    verified: B1 and B3 name the missing settings, so nothing lets the runs' QA settings differ."""
    made, raw, pack = _qa_batch(tmp_path)
    settings = {key: made.settings[key] for key in br.SETTINGS_KEYS}
    made.settings = settings
    made.descriptor = br.descriptor(
        batch_id="q" * 8,
        created_at="2026-12-07T12:00:00.000000Z",
        selection=made.selection,
        catalog_statement_sha256=STATEMENT,
        tasks=made.tasks,
        settings=settings,
        rerun_rule=br.RERUN_THREE,
        client_nonce=None,
    )
    made.digest = br.descriptor_sha256(made.descriptor)
    for index, child in enumerate(made.children):
        child["child_nonce"] = br.child_nonce(made.digest, index)
        made.plans[index]["spec"]["client_nonce"] = child["child_nonce"]
    made.plans[1]["spec"]["qa"] = {
        **made.plans[1]["spec"]["qa"],
        "samples": 5,
        "judge": {
            "provider": "openrouter",
            "model": "a/b",
            "settings": {},
            "template_sha256": "c" * 64,
        },
    }
    report = _verify(made.write(), catalog_reader=lambda _path: raw, qa_pack=pack)
    failed = _failed(report)
    assert not report.verified
    assert vb.NO_QA_SETTINGS in failed["B1"] and vb.NO_QA_SETTINGS in failed["B3"]


def test_a_catalog_configuration_without_its_pins_fails_b1_and_batch_resolve(tmp_path):
    """A configuration the signed catalog names without ``pack_sha256`` or
    ``index_sha256`` never loads your pack unpinned."""
    from chutes_sandboxes import batch

    made, raw, pack = _qa_batch(tmp_path)
    document = json.loads(raw)
    del document["sets"][0]["qa"]["configs"][0]["index_sha256"]
    bare = (json.dumps(document, indent=1) + "\n").encode()
    made.selection["catalog"]["task_list_sha256"] = hashlib.sha256(bare).hexdigest()
    report = _verify(made.write(), catalog_reader=lambda _path: bare, qa_pack=pack)
    assert "the signed catalog pins no pack and index for c" in _failed(report)["B1"]
    with pytest.raises(ValueError, match="pins no pack and index"):
        batch.resolve_selection(made.selection, bare, pack)
