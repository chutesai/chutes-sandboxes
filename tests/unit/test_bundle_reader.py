"""The SL-20 reader: an export is read back into the crosscheck view it carries and accepted only
through the shared ``check_run_bundle``; the sandbox API's statements never stand in for the
evaluation."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile

import pytest
from chutes_sandboxes_runner import evidence as ev
from chutes_sandboxes_runner import sandbox_session as ss

from tests.conftest import REPO_ROOT
from tests.fakes import bundle

GOLDEN_IDS = sorted(p.stem for p in bundle.GOLDENS.glob("*.json"))
# tools/b1_driver.py's model runs (``B1-*``); every other seed-run fixture is an oracle run.
B1_RUN_IDS = sorted(p.stem for p in bundle.SEED_RUNS.glob("B1-*.json"))
SEED_RUN_IDS = sorted(p.stem for p in bundle.SEED_RUNS.glob("*.json") if p.stem not in B1_RUN_IDS)


def _without_blobs(view: dict) -> dict:
    return {k: v for k, v in view.items() if k != "blobs"}


READER_NAMES = (
    "BUNDLE_SCHEMA",
    "FULL_REWARD",
    "MAX_EXPORT_BYTES",
    "MAX_MEMBER_BYTES",
    "STATES",
    "EvidenceError",
    "Export",
    "TrialEvidence",
    "VerifiedRun",
    "conservative",
    "crosscheck_view",
    "read_export",
    "verify_export",
)


def test_the_runner_names_the_client_packages_reader() -> None:
    """The reader is the client package's ``chutes_sandboxes.evidence`` (which
    ``python -m chutes_sandboxes.verify`` wraps); the runner's evidence module re-exports the same
    objects, so the seeding tool, the generator and ``tools/b1_driver.py`` read exports with the
    reader the client ships, and an ``EvidenceError`` is one class for both."""
    from chutes_sandboxes import evidence as client
    from chutes_sandboxes import sandbox_session as client_ss

    for name in READER_NAMES:
        assert getattr(ev, name) is getattr(client, name), name
    assert client.ss is client_ss
    assert ev.verify_export.__module__ == "chutes_sandboxes.evidence"


@pytest.mark.parametrize("gid", GOLDEN_IDS)
def test_every_golden_view_round_trips_through_its_export(gid: str) -> None:
    """The members the sandbox API writes (``tests/fakes/bundle.py``) read back into the same view,
    and the shared evaluator gives the same walk, sandbox checks, report and flags on it."""
    view = bundle.golden(gid)
    export = ev.read_export(bundle.export(view))
    assert ev.crosscheck_view(export) == _without_blobs(bundle.as_written(view))
    expected = ss.check_run_bundle(view)
    run = ev.verify_export(export)
    assert (run.walk, run.checks, run.report, run.flags) == (
        expected["runner"],
        expected["sandboxes"],
        expected["crosscheck"],
        expected["flags"],
    )
    assert run.sha256 == bundle.sha256(bundle.export(view))
    assert run.api_flags_differ() == []


@pytest.mark.parametrize("fid", SEED_RUN_IDS)
def test_every_seed_run_fixture_is_an_oracle_run_the_evaluator_accepts(fid: str) -> None:
    view = bundle.load(fid)
    run = ev.verify_export(ev.read_export(bundle.export(view)))
    assert run.spec["agent"] == "oracle" and run.walk["state"] == "complete"
    expected = ss.check_run_bundle(view)
    assert run.report == expected["crosscheck"] and run.flags == expected["flags"]


@pytest.mark.parametrize("fid", B1_RUN_IDS)
def test_every_model_run_fixture_is_one_the_evaluator_accepts(fid: str) -> None:
    view = bundle.load(fid)
    run = ev.verify_export(ev.read_export(bundle.export(view)))
    assert run.spec["agent"] == "terminus-2" and run.spec["model"]["provider"] == "chutes"
    assert run.walk["state"] == "complete"
    expected = ss.check_run_bundle(view)
    assert run.report == expected["crosscheck"] and run.flags == expected["flags"]


def test_trials_come_from_the_signed_chain_with_the_shared_cut_predicate() -> None:
    run = ev.verify_export(ev.read_export(bundle.export(bundle.load("SR-02"))))
    trials = run.trials()
    assert list(trials) == ["t1", "t2", "t3"]
    t1, t2, t3 = trials.values()
    assert (t1.task_id, t1.attempt, t1.scored_completed, t1.deadline_cut) == (
        "regex-log",
        1,
        True,
        False,
    )
    assert t2.deadline_cut and t2.claim is not None  # the claim path
    assert t3.deadline_cut and t3.claim is None and t3.decided["source"] == "api"  # the API path
    record = run.deadline_record()
    assert record is not None and record["op"] == "run_deadline"
    assert record["data"]["in_flight"] == ["t2", "t3"]
    assert run.run_checks_pass()


def test_a_signed_non_cut_result_is_never_a_cut() -> None:
    run = ev.verify_export(ev.read_export(bundle.export(bundle.load("SR-03"))))
    t1, t2 = run.trials().values()
    assert t1.signed["class"] == "failed" and not t1.deadline_cut
    assert t2.deadline_cut


def test_the_install_record_comes_from_the_grader_chain() -> None:
    run = ev.verify_export(ev.read_export(bundle.export(bundle.load("SR-04"))))
    t1, t2 = run.trials().values()
    first, second = ev.install_record(run, t1), ev.install_record(run, t2)
    assert first is not None and second is not None
    assert (first["exit_code"], first["timed_out"]) == (0, False)
    assert second["exit_code"] == 1
    prefix = _install_prefix(run, t1)
    assert prefix.endswith("python -m pip install -e .")
    assert first["prefix_sha256"] == hashlib.sha256(prefix.encode()).hexdigest()
    assert first["argv_sha256"] == ss.canonical_sha256(["bash", "-c", prefix])


def _install_prefix(run: ev.VerifiedRun, trial: ev.TrialEvidence) -> str:
    grader = next(s["sandbox_id"] for s in trial.sandboxes if s["role"] == "grader")
    read = run.td_records(grader)
    assert read is not None
    return next(
        r["data"]["argv"][2]
        for r in read[1]
        if r["op"] == "exec" and r["stage"] == "accept" and r["data"]["argv"][:2] == ["bash", "-c"]
    )


def test_a_second_install_shaped_exec_makes_the_record_missing(monkeypatch) -> None:
    """Exactly one install exec in the grader's verified chain, or no record (never support)."""
    run = ev.verify_export(ev.read_export(bundle.export(bundle.load("SR-04"))))
    trial = run.trials()["t1"]
    grader = next(s["sandbox_id"] for s in trial.sandboxes if s["role"] == "grader")
    read = run.td_records(grader)
    assert read is not None
    state, records = read
    accept = next(
        r for r in records if r["op"] == "exec" and r["data"]["argv"][:2] == ["bash", "-c"]
    )
    again = dict(accept, request_id="exec:again", seq=accept["seq"] + 1000)
    monkeypatch.setattr(run, "td_records", lambda sid: (state, [*records, again]))
    assert ev.install_record(run, trial) is None


def test_no_install_record_without_a_complete_grader_chain_or_a_grader() -> None:
    view = bundle.load("SR-04")
    run = ev.verify_export(ev.read_export(bundle.export(view)))
    t1 = run.trials()["t1"]
    grader = next(s["sandbox_id"] for s in t1.sandboxes if s["role"] == "grader")
    view["sandboxes"][grader]["records"] = view["sandboxes"][grader]["records"][:-1]
    cut = ev.verify_export(ev.read_export(bundle.export(view)))
    assert ev.install_record(cut, cut.trials()["t1"]) is None
    one = ev.verify_export(ev.read_export(bundle.export(bundle.load("SR-01"))))
    assert ev.install_record(one, one.trials()["t1"]) is None


def test_a_session_is_used_only_when_it_verified_and_the_apis_verdict_passed() -> None:
    view = bundle.load("SR-01")
    sid = next(iter(view["sandboxes"]))
    run = ev.verify_export(ev.read_export(bundle.export(view, verdicts={sid: "fail"})))
    assert run.session(sid) is None
    run = ev.verify_export(ev.read_export(bundle.export(view)))
    assert run.session(sid) == view["sandboxes"][sid]["session"]


# ------------------------------------------------------------------------------- refusals


def _tamper(data: bytes, path: str, change) -> bytes:
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for info in archive:
            handle = archive.extractfile(info)
            assert handle is not None
            files[info.name] = handle.read()
    files[path] = change(files[path])
    return bundle.tar(files)


def test_an_altered_member_refuses_the_export() -> None:
    data = bundle.export(bundle.load("SR-01"))
    altered = _tamper(data, "request/spec.json", lambda b: b.replace(b"regex-log", b"regex-loh"))
    with pytest.raises(ev.EvidenceError, match="differs from bundle.json"):
        ev.verify_export(ev.read_export(altered))


def test_an_unlisted_member_refuses_the_export() -> None:
    view = bundle.load("SR-01")
    files = bundle.members(view)
    files["run/extra.json"] = b"{}"
    with pytest.raises(ev.EvidenceError, match="do not list"):
        ev.verify_export(ev.read_export(bundle.tar(files)))


def test_a_record_altered_by_the_api_and_relisted_fails_the_walk_not_the_reader() -> None:
    """The sandbox API rewriting a signed record (and listing the new bytes) is caught by the
    signatures: the run's checks fail, so nothing from it is evidence."""
    view = bundle.load("SR-01")

    def rewrite(files: dict[str, bytes]) -> None:
        path = f"tds/{view['runner']['sandbox_id']}/records.jsonl"
        lines = files[path].splitlines(keepends=True)
        entry = json.loads(lines[-3])
        entry["record"]["wall_time"] = "2026-10-08T12:59:59.000000Z"
        lines[-3] = ss.canonical(entry) + b"\n"
        files[path] = b"".join(lines)

    run = ev.verify_export(ev.read_export(bundle.export(view, edit=rewrite)))
    assert run.walk["state"] == "invalid" and not run.run_checks_pass()


@pytest.mark.parametrize("kind", ["symlink", "duplicate", "absolute", "parent"])
def test_unsafe_tar_members_refuse_the_export(kind: str) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        if kind == "symlink":
            info = tarfile.TarInfo("bundle.json")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)
        else:
            names = {
                "duplicate": ["bundle.json", "bundle.json"],
                "absolute": ["/bundle.json"],
                "parent": ["../bundle.json"],
            }[kind]
            for name in names:
                info = tarfile.TarInfo(name)
                info.size = 2
                archive.addfile(info, io.BytesIO(b"{}"))
    with pytest.raises(ev.EvidenceError):
        ev.read_export(buffer.getvalue())


def test_not_a_tar_and_not_a_bundle_are_refused() -> None:
    with pytest.raises(ev.EvidenceError, match="not a tar"):
        ev.read_export(b"\x00not a tar" * 100)
    with pytest.raises(ev.EvidenceError, match="bundle.json"):
        ev.verify_export(ev.read_export(bundle.tar({"x.json": b"{}"})))
    files = bundle.members(bundle.load("SR-01"))
    doc = json.loads(files["bundle.json"])
    doc["schema"] = "chutes.sandbox-evidence-bundle.v0"
    files["bundle.json"] = json.dumps(doc).encode()
    with pytest.raises(ev.EvidenceError, match="is not chutes.sandbox-evidence-bundle.v1"):
        ev.verify_export(ev.read_export(bundle.tar(files)))


@pytest.mark.parametrize("result", [b"[]", b'{"detail": [1]}', b'{"detail_codes": "x"}'])
def test_a_malformed_decision_is_an_evidence_error(result: bytes) -> None:
    """A ``result.json`` that is not a decision object refuses the export with ``EvidenceError``
    (not AttributeError or TypeError, which the seeding tool, the generator and
    ``tools/b1_driver.py`` do not catch)."""

    def decided(files: dict[str, bytes]) -> None:
        files["run/trials/t1/result.json"] = result

    export = ev.read_export(bundle.export(bundle.load("SR-01"), edit=decided))
    with pytest.raises(ev.EvidenceError, match="run/trials/t1/result.json"):
        ev.crosscheck_view(export)
    with pytest.raises(ev.EvidenceError, match="run/trials/t1/result.json"):
        ev.verify_export(export)


def test_the_signed_reward_s_docstring_names_rule_3a() -> None:
    """The docstring does not say the sandbox API never changes a reward, only the class: rule 3a
    publishes the verifier's reward on a claim the runner signed ``failed``."""
    doc = " ".join((ev.TrialEvidence.reward_micros.__doc__ or "").split())
    assert "never changes a reward" not in doc
    assert "rule 3a" in doc and "signed as ``failed``" in doc


def test_the_apis_stated_flags_never_replace_the_evaluation() -> None:
    """``bundle.json.trials`` saying complete for a trial the evaluator finds incomplete: the
    reader uses the evaluation and names the difference."""
    view = bundle.load("SR-05")

    def claim_complete(doc: dict) -> None:
        doc["trials"]["a1"] = dict(
            doc["trials"]["a1"], execution_evidence_complete=True, allocation_unverified=[]
        )

    run = ev.verify_export(ev.read_export(bundle.export(view, stated=claim_complete)))
    a1 = run.trials()["a1"]
    assert not a1.complete and a1.flags["allocation_unverified"]
    assert run.api_flags_differ() == ["a1"]


@pytest.mark.parametrize("fid", ["GT-01", "SR-01", "B1-01"])
def test_a_latched_run_exported_by_the_api_fails_offline(fid: str) -> None:
    """The sandbox API latched an evidence failure on the runner TD after the trials' results; its
    export says so only in its report and flags (the runner's attestation view still passed, no
    signed member changed), so the export's bytes alone evaluate to pass. The reader takes the more
    conservative: the run fails offline."""
    view = bundle.golden(fid) if fid.startswith("GT-") else bundle.load(fid)
    export = ev.read_export(bundle.export(view, latched=True))
    alone = ss.check_run_bundle(ev.crosscheck_view(export))
    assert alone["crosscheck"]["state"] == "pass" and alone["flags"]["execution_evidence_complete"]
    run = ev.verify_export(export)
    trials = run.trials()
    assert run.report["state"] == "fail" and not run.run_checks_pass()
    assert {(r["id"], r["trial_id"]) for r in run.failed_rules()} == {("J1", t) for t in trials}
    assert run.flags["execution_evidence_complete"] is False
    assert trials and not any(trial.complete for trial in trials.values())
    assert run.api_flags_differ() == sorted(trials)


def _drop_rule(out: dict[str, bytes]) -> None:
    report = json.loads(out["run/crosscheck.json"])
    report["rules"] = [r for r in report["rules"] if (r["id"], r["trial_id"]) != ("J1", "t1")]
    out["run/crosscheck.json"] = ss.canonical(report)


def _drop_state(out: dict[str, bytes]) -> None:
    report = json.loads(out["run/crosscheck.json"])
    del report["state"]
    out["run/crosscheck.json"] = ss.canonical(report)


@pytest.mark.parametrize(
    "missing, options",
    [
        ("report", {"edit": lambda out: out.pop("run/crosscheck.json")}),
        ("state", {"edit": _drop_state}),
        ("rule", {"edit": _drop_rule}),
        ("completeness", {"stated": lambda doc: doc.pop("completeness")}),
        ("trial", {"stated": lambda doc: doc["trials"].pop("t1")}),
    ],
)
def test_a_statement_the_export_does_not_make_counts_as_failed_or_incomplete(
    missing: str, options: dict
) -> None:
    """A missing statement is never upgraded. Without the report (or its state) the state and every
    rule count as failed; a rule it does not state fails; without the completeness flags the run is
    incomplete; without a trial's flags that trial is."""
    run = ev.verify_export(ev.read_export(bundle.export(bundle.load("SR-01"), **options)))
    trials = run.trials()
    if missing in ("report", "state", "rule"):
        assert not run.run_checks_pass() and run.report["state"] == "fail"
        failed = {(r["id"], r["trial_id"]) for r in run.failed_rules()}
        assert failed == (
            {("J1", "t1")}
            if missing == "rule"
            else {(r["id"], r["trial_id"]) for r in run.report["rules"]}
        )
    elif missing == "completeness":
        assert run.run_checks_pass() and run.flags["execution_evidence_complete"] is False
    else:
        assert run.run_checks_pass() and not trials["t1"].complete and trials["t2"].complete


def test_imports_resolve_an_imported_identity() -> None:
    view = bundle.load("SR-07")
    run = ev.verify_export(ev.read_export(bundle.export(view)))
    (trial,) = run.trials().values()
    key = ev.oracle_key(run, trial, tree_sha256="1" * 64, runner_record_sha256="2" * 64)
    (import_id, row) = next(iter(view["imports"].items()))
    assert key["agent_image"] == {
        "kind": "import",
        "repository": row["repository"],
        "manifest_digest": row["manifest_digest"],
        "source_reference": row["source_reference"],
        "import_id": import_id,
    }
    assert key["bundle_sha256"] == run.sha256 and key["tree_sha256"] == "1" * 64


# ----------------------------------------------------------------------------------- the key's TEE

V3_GOLDEN = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden"
PASSING = {"verdict": {"result": "pass"}, "pin_set_sha256": "d" * 64}


@pytest.mark.parametrize("golden_id, tee", [("GT-01", "tdx"), ("GR-08", "sev-snp")])
def test_the_key_runtime_carries_the_verified_sessions_tee(golden_id, tee) -> None:
    """``runtime_from`` adds the verified session's ``tee_type`` to the key's runtime: a v3
    session's own (each TEE)."""
    view = json.loads((V3_GOLDEN / f"{golden_id}.json").read_text())["view"]
    session = next(iter(view["sandboxes"].values()))["session"]
    assert ev.runtime_from(session, PASSING) == {
        "release_id": session["release_id"],
        "measurement_name": session["measurement_name"],
        "pin_set_sha256": "d" * 64,
        "tee_type": tee,
    }


@pytest.mark.parametrize("tee", [None, "amd", "any"])
def test_a_session_without_a_known_tee_gives_no_key(tee) -> None:
    session = dict(next(iter(bundle.golden("GT-01")["sandboxes"].values()))["session"])
    if tee is None:
        del session["tee_type"]
    else:
        session["tee_type"] = tee
    with pytest.raises(ev.EvidenceError, match="names no TEE"):
        ev.runtime_from(session, PASSING)


# -------------------------------------------------------------- the key's task tree from the export


def _sr01_trial(view: dict | None = None) -> tuple[ev.VerifiedRun, ev.TrialEvidence]:
    run = ev.verify_export(ev.read_export(bundle.export(view or bundle.load("SR-01"))))
    return run, run.trials()["t1"]


def test_the_key_tree_is_the_exported_runner_record_entry_the_spec_binds() -> None:
    """The verified spec's entry for the trial's task is bound by the exported runner record
    (its ``build_tree_sha256``); the key's tree is that record entry's: the Harbor
    task's own tree."""
    run, trial = _sr01_trial()
    record = bundle.runner_record("SR-01")
    assert run.runner_record() == record
    spec_tree = next(t["tree_sha256"] for t in run.spec["tasks"] if t["task_id"] == "regex-log")
    assert ev.task_tree(run, trial) == spec_tree


def test_an_export_without_its_runner_record_gives_no_tree() -> None:
    view = bundle.load("SR-01")
    sha = view["runner"]["session"]["task_image"]["build_record_sha256"]
    view["builds"].pop(sha)
    run, trial = _sr01_trial(view)
    assert run.runner_record() is None
    with pytest.raises(ev.EvidenceError, match="does not carry the runner record"):
        ev.task_tree(run, trial)


def test_an_exported_record_under_another_digest_is_not_the_runner_record() -> None:
    view = bundle.load("SR-01")
    sha = view["runner"]["session"]["task_image"]["build_record_sha256"]
    view["builds"][sha] = dict(view["builds"][sha], harness="qa")
    run, trial = _sr01_trial(view)
    assert run.runner_record() is None
    with pytest.raises(ev.EvidenceError, match="does not carry the runner record"):
        ev.task_tree(run, trial)


@pytest.mark.parametrize(
    ("where", "change", "needle"),
    [
        ("spec", lambda rows: rows.clear(), "0 spec entries"),
        ("spec", lambda rows: rows.append(dict(rows[0])), "2 spec entries"),
        ("record", lambda rows: rows.clear(), "0 runner record entries"),
        ("record", lambda rows: rows.append(dict(rows[0])), "2 runner record entries"),
        ("record", lambda rows: rows[0].update(build_tree_sha256="e" * 64), "does not bind"),
        ("record", lambda rows: rows[0].pop("build_tree_sha256"), "does not bind"),
        ("record", lambda rows: rows[0].update(tree_sha256=None), "gives no tree"),
    ],
)
def test_a_missing_duplicate_or_unbound_entry_gives_no_tree(monkeypatch, where, change, needle):
    run, trial = _sr01_trial()
    if where == "spec":
        rows = [t for t in run.view["spec"]["tasks"] if t["task_id"] == trial.task_id]
        run.view["spec"]["tasks"] = [
            t for t in run.view["spec"]["tasks"] if t["task_id"] != trial.task_id
        ]
        change(rows)
        run.view["spec"]["tasks"] += rows
    else:
        record = json.loads(json.dumps(run.runner_record()))
        rows = [e for e in record["tasks"] if e["task_id"] == trial.task_id]
        record["tasks"] = [e for e in record["tasks"] if e["task_id"] != trial.task_id]
        change(rows)
        record["tasks"] += rows
        monkeypatch.setattr(run, "runner_record", lambda: record)
    with pytest.raises(ev.EvidenceError, match=needle):
        ev.task_tree(run, trial)
