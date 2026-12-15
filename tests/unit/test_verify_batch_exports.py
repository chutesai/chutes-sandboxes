"""``verify_child`` over whole run exports, the real reading path (no fake verifier).

The exports are the shared v3 golden runs as bundle v2 (``tests/fakes/evidence_v2.py``: the
runner chains are signed fixtures, the hardware roots synthetic). The goldens bind no catalog
statement and no client nonce, so each job runs with ``allow_incomplete`` and no nonce.

* A run's ``result.json`` relabelled with a runner 529 latch (the API's published result,
  which the run verifier does not compare) gives no re-run: the decision reads the signed
  ``trial_result`` and the claim it binds. A signed platform fault is re-run, a signed wrong
  answer is not.
* A trial the runner opened and never finished is started and re-runnable (``runner_lost``),
  and scores as a platform fault, also when the export carries no API decision for it.
* A runner chain cut short with nothing else wrong is ``lost`` (its tasks not resolved); the
  same chain with a changed run spec is ``not_verified``; an export with no runner TD and no trial
  never started; one with no runner TD but a trial is ``not_verified``.
* The score reads the signed result, the API's decision only as a permitted
  downgrade; ``lost`` and ``not_started`` need the manifest's word (no stored export, a run
  state that agrees), an export must be the manifest's ``export_sha256``, and a cut chain with an
  API upgrade is never lost.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket

import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import batch_rules as br
from chutes_sandboxes import verify_batch as vb
from tests.fakes import evidence_v2 as e2
from tests.fakes import tee

LATCH_529 = "the model gate latched: upstream 529 after 3"


def _deny(*_args, **_kwargs):
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def synthetic(monkeypatch) -> tee.SyntheticRoots:
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    return pinned


def _child(
    tmp_path, members, *, rule=br.RERUN_ONE, name="run.tar", run_state=None, export_sha256=None
) -> dict:
    path = tmp_path / name
    path.write_bytes(e2.tar(members))
    # The manifest's fields only when given, so these tests also run on a client before them.
    manifest = {
        key: value
        for key, value in (("export_sha256", export_sha256), ("run_state", run_state))
        if value is not None
    }
    job = vb.ChildJob(
        index=0,
        path=str(path),
        run_id="x",
        child_nonce=None,  # the goldens carry none
        trust=e2.keys().trust("vms"),
        allow_incomplete=True,
        rerun_rule=rule,
        **manifest,
    )
    return vb.verify_child(job)


def _runner(golden: str) -> str:
    return json.loads((e2.GOLDENS_V3 / f"{golden}.json").read_text())["view"]["runner"][
        "sandbox_id"
    ]


def _relabel_529(members: dict[str, bytes], trial_id: str) -> dict[str, bytes]:
    """A tamper: only ``result.json`` changes (a runner-sourced 529 latch added to the
    published result), and ``bundle.json`` lists the new digest."""
    path = f"run/trials/{trial_id}/result.json"
    doc = json.loads(members[path])
    doc["class"] = "failed"
    doc["result"] = {
        **(doc.get("result") or {}),
        "class": "failed",
        "detail": [{"source": "runner", "code": "model_provider_error", "message": LATCH_529}],
    }
    members[path] = e2.canonical(doc)
    return e2.relist(members)


def test_a_signed_wrong_answer_relabelled_as_a_529_latch_is_not_re_run(tmp_path, synthetic):
    members = e2.run_members(synthetic, "GT-08")
    honest = _child(tmp_path, dict(members), name="honest.tar")
    assert honest["status"] == "verified", honest["problems"]
    assert honest["trials"]["regex-log"]["rerun_ok"] is False
    tampered = _child(tmp_path, _relabel_529(dict(members), "t1"), name="tampered.tar")
    # The run verifier compares the class and reward only, so the run still verifies...
    assert tampered["status"] == "verified", tampered["problems"]
    # ...and the re-run decision ignores the API's published detail.
    row = tampered["trials"]["regex-log"]
    assert (row["rerun_ok"], row["rerun_kind"], row["started"]) == (False, None, True)


def test_a_signed_platform_fault_is_re_run_and_a_signed_wrong_answer_is_not(tmp_path, synthetic):
    out = _child(tmp_path, e2.run_members(synthetic, "GR-05"))
    assert out["status"] == "verified", out["problems"]
    assert (out["trials"]["task-a"]["rerun_ok"], out["trials"]["task-a"]["rerun_kind"]) == (
        False,
        None,
    )
    assert (out["trials"]["task-b"]["rerun_ok"], out["trials"]["task-b"]["rerun_kind"]) == (
        True,
        "platform_fault",
    )
    out = _child(tmp_path, e2.run_members(synthetic, "GR-05"), rule=br.RERUN_NONE, name="b.tar")
    assert out["trials"]["task-b"]["rerun_ok"] is False


def test_an_opened_trial_without_a_signed_result_is_a_runner_loss(tmp_path, synthetic):
    """GT-13a: the runner restarted with the trial open (its chain closed by the restart); the API
    finalized it ``failed`` (``runner_restarted``)."""
    out = _child(tmp_path, e2.run_members(synthetic, "GT-13a"))
    assert out["status"] == "verified", out["problems"]
    row = out["trials"]["regex-log"]
    assert (row["started"], row["rerun_ok"], row["rerun_kind"]) == (True, True, "runner_lost")
    outcome = br.task_outcome([{"index": 0, "kind": "first", "trial": row["trial"]}], 1_000_000)
    assert outcome["cause"] == "platform_fault" and outcome["resolved"] is False


def _cut(members: dict[str, bytes], runner: str, *, before_op: str) -> dict[str, bytes]:
    """A runner lost before its first ``before_op`` record: its chain cut there (no close), the
    open trial's claim gone and its result the API's ``runner_lost`` finalization."""
    path = f"tds/{runner}/records.jsonl"
    lines = [line for line in members[path].decode().splitlines() if line.strip()]
    ops = [json.loads(line)["record"]["op"] for line in lines]
    kept = lines[: ops.index(before_op)]
    members[path] = ("\n".join(kept) + "\n").encode()
    opened = {
        json.loads(line)["record"]["data"]["trial_id"]
        for line in kept
        if json.loads(line)["record"]["op"] == "trial_open"
    }
    for trial_id in opened:
        members.pop(f"run/trials/{trial_id}/claim.json", None)
        members[f"run/trials/{trial_id}/result.json"] = e2.canonical(
            {"class": "failed", "detail_codes": ["runner_lost"], "source": "api"}
        )
    bundle = json.loads(members["bundle.json"])
    bundle["terminal"] = {**bundle["terminal"], "close_seq": None, "chain_sha256": None}
    members["bundle.json"] = e2.canonical(bundle)
    return e2.relist(members)


def test_a_runner_chain_cut_short_is_lost_and_its_task_not_resolved(tmp_path, synthetic):
    runner = _runner("GT-01")
    cut = _cut(dict(e2.run_members(synthetic)), runner, before_op="trial_result")
    out = _child(tmp_path, cut, run_state="failed")
    assert out["status"] == "lost", out["problems"]
    row = out["trials"]["regex-log"]
    assert (row["started"], row["rerun_ok"], row["rerun_kind"]) == (True, True, "runner_lost")
    assert row["trial"]["result"]["class"] == "failed"
    assert (
        br.task_outcome([{"index": 0, "kind": "first", "trial": row["trial"]}], 1)["resolved"]
        is False
    )


def test_a_cut_chain_with_a_changed_spec_is_not_verified(tmp_path, synthetic):
    runner = _runner("GT-01")
    members = _cut(dict(e2.run_members(synthetic)), runner, before_op="trial_result")
    spec = json.loads(members["request/spec.json"])
    spec["tee_requested"] = "sev-snp"
    members["request/spec.json"] = e2.canonical(spec)
    out = _child(tmp_path, e2.relist(members), run_state="failed")
    assert out["status"] == "not_verified"


def test_an_export_with_no_runner_and_no_trial_never_started(tmp_path, synthetic):
    members = {
        path: data
        for path, data in e2.run_members(synthetic).items()
        if not path.startswith(("tds/", "run/trials/"))
    }
    bundle = json.loads(members["bundle.json"])
    bundle["terminal"] = {"runner_sandbox_id": None, "close_seq": None, "chain_sha256": None}
    members["bundle.json"] = e2.canonical(bundle)
    out = _child(tmp_path, e2.relist(members), run_state="cancelled")
    assert (out["status"], out["run_id"], out["trials"]) == ("not_started", "run-gt-01", {})
    with_trial = dict(members)
    with_trial["run/trials/t1/result.json"] = e2.canonical(
        {"class": "failed", "detail_codes": [], "source": "api"}
    )
    out = _child(tmp_path, e2.relist(with_trial), name="b.tar", run_state="cancelled")
    assert out["status"] == "not_verified"


def test_an_opened_trial_with_no_api_decision_still_started(tmp_path, synthetic):
    """The runner opened the trial (signed) and the export carries no ``result.json`` for it; the
    task started (a resubmit after it fails B4) and is a runner loss."""
    members = dict(e2.run_members(synthetic, "GT-13a"))
    del members["run/trials/t1/result.json"]
    out = _child(tmp_path, e2.relist(members))
    row = out["trials"]["regex-log"]
    assert (row["started"], row["rerun_ok"], row["rerun_kind"]) == (True, True, "runner_lost")


# The score's sources and the manifest's word.


def _outcome(row: dict) -> dict:
    return br.task_outcome([{"index": 0, "kind": "first", "trial": row["trial"]}], 1_000_000)


def test_a_signed_completed_trial_relabelled_a_runner_loss_scores_failed(tmp_path, synthetic):
    """GR-01's trial, signed ``completed`` at 1,000,000. The API's ``failed`` over it is a
    permitted downgrade: it scores ``failed``, never a runner loss, whatever ``detail_codes`` say;
    with its ``result.json`` deleted it scores as signed (resolved)."""
    members = dict(e2.run_members(synthetic, "GR-01"))
    honest = _child(tmp_path, dict(members), name="honest.tar")
    assert _outcome(honest["trials"]["regex-log"])["cause"] == "resolved"
    relabel = dict(members)
    relabel["run/trials/t1/result.json"] = e2.canonical(
        {"class": "failed", "detail_codes": ["runner_lost"], "source": "api"}
    )
    out = _child(tmp_path, e2.relist(relabel), name="relabel.tar")
    assert out["status"] == "verified", out["problems"]
    row = out["trials"]["regex-log"]
    assert _outcome(row)["cause"] == "failed" and row["rerun_ok"] is False
    deleted = dict(members)
    del deleted["run/trials/t1/result.json"]
    out = _child(tmp_path, e2.relist(deleted), name="deleted.tar")
    assert _outcome(out["trials"]["regex-log"])["cause"] == "resolved"


def test_an_export_that_is_not_the_manifests_fails(tmp_path, synthetic):
    members = e2.run_members(synthetic)
    data = e2.tar(members)
    good = hashlib.sha256(data).hexdigest()
    assert _child(tmp_path, members, export_sha256=good)["status"] == "verified"
    out = _child(tmp_path, members, export_sha256="ab" * 32, name="b.tar")
    assert out["status"] == "not_verified"
    assert "is not the manifest's export_sha256" in out["problems"][0]


def test_lost_and_never_started_need_the_manifests_word(tmp_path, synthetic):
    """A cut chain is lost only for a run the manifest says failed, with no stored export; a
    stripped export never started only for one that failed or was cancelled, with no stored
    export. A cut chain carrying an API upgrade is never lost."""
    runner = _runner("GT-01")
    cut = _cut(dict(e2.run_members(synthetic)), runner, before_op="trial_result")
    for state, export, want in (
        ("failed", None, "lost"),
        (None, None, "not_verified"),
        ("completed", None, "not_verified"),
        ("failed", "ab" * 32, "not_verified"),
    ):
        out = _child(tmp_path, dict(cut), run_state=state, export_sha256=export, name="c.tar")
        assert out["status"] == want, (state, export, out["problems"])
    upgraded = dict(cut)
    upgraded["run/trials/t1/result.json"] = e2.canonical(
        {"class": "completed", "detail_codes": [], "source": "runner", "reward_micros": 1_000_000}
    )
    out = _child(tmp_path, e2.relist(upgraded), run_state="failed", name="u.tar")
    assert out["status"] == "not_verified"
    stripped = {
        path: data
        for path, data in e2.run_members(synthetic).items()
        if not path.startswith(("tds/", "run/trials/"))
    }
    bundle = json.loads(stripped["bundle.json"])
    bundle["terminal"] = {"runner_sandbox_id": None, "close_seq": None, "chain_sha256": None}
    stripped["bundle.json"] = e2.canonical(bundle)
    stripped = e2.relist(stripped)
    for state, want in (
        ("completed", "not_verified"),
        (None, "not_verified"),
        ("failed", "not_started"),
    ):
        out = _child(tmp_path, stripped, run_state=state, name="s.tar")
        assert out["status"] == want, (state, out["problems"])


def test_verify_child_carries_each_online_tasks_label_from_the_run_check(tmp_path, synthetic):
    """The real reading path over a whole run export with online grading
    (``tests/fakes/online_grading.py``): the task's row carries the label the run check gives its
    trial (the signed entry's reason under a verified list), an offline run's row null."""
    from tests.fakes import online_grading as og

    members = og.online_run_members(synthetic, "tdx", entry=og.ONLINE, plan=og.ONLINE)
    out = _child(tmp_path, members, name="online.tar")
    assert out["status"] == "verified", out["problems"]
    assert out["trials"][og.gt02_spec()["tasks"][0]["task_id"]]["grading_network"] == og.label(
        og.ONLINE
    )
    offline = _child(
        tmp_path, og.online_run_members(synthetic, "tdx", entry=None, plan=None), name="off.tar"
    )
    assert offline["status"] == "verified", offline["problems"]
    assert [row["grading_network"] for row in offline["trials"].values()] == [None]


def test_verify_child_labels_a_source_serving_task_not_eligible_and_b7_reads_the_boundary(
    tmp_path, synthetic
):
    """A source-serving task on the real reading path: the task's row carries the run check's label,
    not leaderboard-eligible; the run's ``leaderboard`` (B7's) is its signed boundary's alone (GT-02
    converted is shared_vm), never the grader plan's, so B7 never fails a run for it (the batch's
    label moves instead)."""
    from chutes_sandboxes import verify
    from tests.fakes import online_grading as og

    source = [{"host": "packages.nodebb.org", "ports": [443]}]
    members = og.online_run_members(synthetic, "tdx", entry=source, plan=source)
    out = _child(tmp_path, members, name="source.tar")
    assert out["status"] == "verified", out["problems"]
    (row,) = out["trials"].values()
    assert row["grading_network"] == og.label(source)
    assert row["grading_network"]["leaderboard_eligible"] is False
    spec = json.loads(members["request/spec.json"])
    assert verify.leaderboard_eligible({**spec, "boundary": {"mode": "isolated"}}) is False
    assert out["leaderboard"] is verify.boundary_leaderboard_eligible(spec)
    isolated = {**spec, "boundary": {"mode": "isolated"}}
    assert verify.boundary_leaderboard_eligible(isolated) is True


def test_verify_child_gives_b7_the_boundary_alone_on_an_isolated_run(
    tmp_path, synthetic, monkeypatch
):
    """On an isolated run whose grader plan reaches a source-serving host, ``verify_child``'s
    ``leaderboard`` (B7's) is the boundary's, true, so B7 never fails the run for its grader plan;
    the task's own label says not eligible. The run is the online-grading whole run (the fakes build
    shared runs only), read as isolated once its strict check has passed: ``verify.run_boundary``
    answers isolated from then on."""
    from chutes_sandboxes import verify
    from tests.fakes import online_grading as og

    real = verify.verify_bundle

    def then_isolated(*args, **kwargs):
        report = real(*args, **kwargs)
        monkeypatch.setattr(verify, "run_boundary", lambda spec: {"mode": "isolated"})
        return report

    monkeypatch.setattr(verify, "verify_bundle", then_isolated)
    source = [{"host": "registry.npmjs.org", "ports": [443]}]
    members = og.online_run_members(synthetic, "tdx", entry=source, plan=source)
    out = _child(tmp_path, members, name="isolated.tar")
    assert out["status"] == "verified", out["problems"]
    spec = json.loads(members["request/spec.json"])
    assert verify.boundary_leaderboard_eligible(spec) is True
    assert verify.leaderboard_eligible(spec) is False  # the grader plan's exception
    assert out["leaderboard"] is True
    (row,) = out["trials"].values()
    assert row["grading_network"]["leaderboard_eligible"] is False
