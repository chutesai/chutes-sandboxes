"""Shared module revision 6 in the client: ``verify`` over exports whose run spec v5 signs the
in-run re-run rule (``trial_rerun_rule`` ``in_run_provider_v1``).

Each export is a QA run written as the QA API writes one (``tests/unit/test_qa_runner.py``'s
``_qa_export`` form): the runtime's golden GT-02 runner session and chain prefix re-signed under
test keys, then the run's trials as this runner's own code records them (``records.Recorder``:
``trial_open``, the QA engine's model calls through the gate and its ``qa_grade`` records,
``trial_result`` over the engine's claim). An attempt the provider overloads ends ``failed``
with the gate's own latch (``upstream 529 after N``, a provider cause); the attempt after it is
the same item's next attempt. The shared evaluator (the byte-copied module) reads the export, and
the client's run checks over it (R2's rule part: these exports end after the last trial, with no
signed close, as ``_qa_export``'s do):

* attempts 2-4 of one item (three provider re-runs, the cap) pass J10 and no rule fails, the item's
  final attempt is 4 (``final_attempts``), the details name the run's re-runs and mark attempts
  1-3 superseded, and R9's score reads only attempt 4's grades;
* a fifth attempt after a fourth provider failure (a fourth provider re-run) fails J10 and R2;
* an attempt 3 after a graded attempt 2 (no cause to re-run) fails J10 at attempt 3, and R2;
* a second trial of attempt 1 of the same item fails J10 at its own trial, and R2.

Attempt 5 is reachable only by the latency re-run, which needs a Harbor trial's agent sandbox;
the shared module's own tests hold it."""

from __future__ import annotations

import asyncio
import copy
import json
import types
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.conftest import REPO_ROOT

pytest.importorskip("chutes_sandboxes_runner.qa_trials")

from chutes_sandboxes_runner import qa_trials  # noqa: E402
from chutes_sandboxes_runner import records as rec  # noqa: E402
from chutes_sandboxes_runner import sandbox_session as ss  # noqa: E402

from chutes_sandboxes import evidence, verify  # noqa: E402
from chutes_sandboxes.qa import recheck as qa_recheck  # noqa: E402
from chutes_sandboxes.qa.pack import write_pack  # noqa: E402
from tests.unit import test_qa_runner as q  # noqa: E402

pytestmark = pytest.mark.anyio
ITEM = "g1"
GOLDEN = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-02.json"


async def _rerun_export(
    tmp_path: Path, plan: list[tuple[str, int, bool]], *, rule: bool = True
) -> tuple[bytes, dict[str, bytes]]:
    """A QA run's export over one item: ``plan`` its trials in order, each ``(trial_id, attempt,
    answered)``; an unanswered trial's every chat call is overloaded (529) until the call's
    deadline, on a clock its waits move. The spec signs the in-run re-run rule (``rule``).
    Returns the export's bytes and the pack's files."""
    from tests.fakes import bundle as fake_bundle
    from tests.fakes import evidence_v3 as e3

    golden = json.loads(GOLDEN.read_text())["view"]
    view = copy.deepcopy(golden)
    names: dict[str, str] = {}
    e3._plain_model(view, names)
    files = q._gpqa_files()
    pack = q._load(tmp_path, files)
    spec = q._qa_spec(files, method="mcq_letter", samples=1, items=[ITEM])
    spec["run_id"] = golden["run_id"]
    spec["runner_image"] = copy.deepcopy(golden["spec"]["runner_image"])
    if rule:
        spec["trial_rerun_rule"] = ss.TRIAL_RERUN_RULE
    q.validate_run_spec(spec)
    assert ss.run_spec_v5_refusal(spec) is None
    assert ss.trial_rerun_rule(spec) == (ss.TRIAL_RERUN_RULE if rule else None)
    runner_sid = golden["runner"]["sandbox_id"]
    answered = {"now": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if not answered["now"]:
            return httpx.Response(529, json={"error": "overloaded"})
        return httpx.Response(200, json=q.chat_reply("Answer: A"))

    clock = [1_000.0]

    async def sleep(seconds: float) -> None:
        clock[0] += seconds
        await asyncio.sleep(0)

    sink, recorder = await q._chain()
    recorder.calls = 100  # the trials' call ids follow the golden prefix's c0001
    gate = q._gate(
        recorder,
        httpx.MockTransport(handler),
        key_scan=pack.scan,
        call_deadline=30,
        monotonic=lambda: clock[0],
        sleep=sleep,
    )
    engine = qa_trials.QAEngine(
        spec=spec, pack=pack, recorder=recorder, runner_sandbox_id=runner_sid, run_gate=gate
    )
    claims: dict[str, dict[str, Any]] = {}
    for trial_id, attempt, ok in plan:
        answered["now"] = ok
        await recorder.append(
            rec.trial_open(
                trial_id=trial_id,
                task_id=ITEM,
                attempt=attempt,
                set_id="gpqa",
                grading_mode="qa_runner",
            )
        )
        ctx = types.SimpleNamespace(
            **{**vars(q._ctx(gate.for_trial(), trial_id, ITEM, "gpqa")), "attempt": attempt}
        )
        claim = await engine.run_trial(ctx)
        assert claim["attempt"] == attempt and claim["class"] == ("completed" if ok else "failed")
        await recorder.append(rec.trial_result(claim=claim))
        claims[trial_id] = claim
    runner_vm = e3.boot("in-run export runner")
    transcript = e3.ed("in-run export runner transcript")
    old = golden["runner"]["session"]
    session, _ = e3.session_v4(
        "tdx",
        runner_vm,
        boundary=dict(ss.ISOLATED_BOUNDARY),
        transcript=transcript,
        template=dict(old, run_spec_sha256=ss.canonical_sha256(spec)),
    )
    names[ss.canonical_sha256(golden["spec"])] = ss.canonical_sha256(spec)
    names[ss.session_sha256(old)] = ss.session_sha256(session)
    source = [e["record"] for e in golden["runner"]["records"]]
    records = [e3._substitute(copy.deepcopy(r), names) for r in source[:12]]
    records[6]["data"].update(harness="qa", agent="direct")
    event, accept, outcome = source[12], source[22], source[25]
    connect, end = source[23], source[24]

    def put(template: dict[str, Any], op: str, stage: str, data: dict[str, Any]) -> None:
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
    # Each graded claim's verdict binds its own qa_grade records at their seqs in this chain;
    # its trial_result signs that claim.
    for trial_id, claim in claims.items():
        if claim.get("verdict") is None:
            continue
        claim["verdict"]["binding"]["seqs"] = [
            n
            for n, r in enumerate(records)
            if r["op"] == ss.QA_GRADE_KIND and r["data"].get("trial_id") == trial_id
        ]
        (at,) = [
            n
            for n, r in enumerate(records)
            if r["op"] == "trial_result" and r["data"].get("trial_id") == trial_id
        ]
        records[at]["data"] = rec.trial_result(claim=claim)[2]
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
        signature = ss.sign_record(record, transcript)
        entries.append({"record": record, "signature": signature})
        prev = ss.record_link(record, signature)
    store = gate.store.bodies
    refs: dict[tuple[str, str], int] = {}
    for record in records:
        data = record["data"]
        if record["op"] != "model_call":
            continue
        if record["stage"] == "accept":
            refs[("model_request", data["request_sha256"])] = data["request_bytes"]
        elif data.get("response_received"):
            refs[("model_response", data["response_sha256"])] = data["response_bytes"]
    qa_calls = [r for r in sink.records[1:] if r["op"] == "model_call"]
    withheld = q._withheld_entries(qa_calls, store, set())
    listed = {entry["sha256"] for entry in withheld}
    bodies = {sha: view["bodies"][sha] for (_, sha) in refs if sha not in listed}
    view.update(
        spec=spec,
        manifest=None,
        claims=claims,
        results={},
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

    def add_index(out: dict[str, bytes]) -> None:
        out["qa/index.json"] = files["index.json"]

    data = fake_bundle.export(
        view, stated=lambda doc: doc.update(qa_withheld=withheld), edit=add_index
    )
    return data, files


def _run(data: bytes) -> evidence.VerifiedRun:
    return evidence.verify_export(evidence.read_export(data))


def _rule_failures(run: evidence.VerifiedRun) -> list[str]:
    """R2's rule part (``verify.run_failures``' "failing rules" line). These exports, as
    ``_qa_export``'s, end after the last trial (no ``run_finish``, manifest or close), so R2's
    chain-complete part is not what they show."""
    return [line for line in verify.run_failures(run) if line.startswith("failing rules")]


def _j10(run: evidence.VerifiedRun) -> dict[str, str | None]:
    return {
        row["trial_id"]: row["result"]
        for row in run.report.get("rules") or []
        if row["id"] == "J10"
    }


async def test_attempts_2_to_4_of_an_item_pass_j10_and_the_final_attempt_is_4(tmp_path):
    """Three provider re-runs (the cap) after a provider overload: J10 passes each, R2 passes,
    the item's final attempt is 4, the details name the re-runs and mark attempts 1-3, and R9's
    score reads attempt 4's grade only."""
    plan = [("t-1", 1, False), ("t-2", 2, False), ("t-3", 3, False), ("t-4", 4, True)]
    data, files = await _rerun_export(tmp_path, plan)
    run = _run(data)
    assert run.trial_rerun_rule == "in_run_provider_v1"
    assert _j10(run) == {"t-1": "not_applicable", "t-2": "pass", "t-3": "pass", "t-4": "pass"}
    assert run.failed_rules() == [] and _rule_failures(run) == []
    assert run.final_attempts() == {ITEM: 4}
    lines = verify._run_details(run)
    assert any(
        line.startswith("in-run re-runs (in_run_provider_v1): 3 re-run attempt(s)")
        for line in lines
    )
    for trial_id, attempt in (("t-1", 1), ("t-2", 2), ("t-3", 3)):
        (line,) = [
            x for x in lines if x.startswith(f"trial {trial_id}: task {ITEM}, attempt {attempt};")
        ]
        assert line.endswith("not its task's final attempt (attempt 4 is)")
    (last,) = [x for x in lines if x.startswith(f"trial t-4: task {ITEM}, attempt 4;")]
    assert "final attempt" not in last
    write_pack(files, tmp_path / "mine")
    found = qa_recheck.recheck_qa(run.view, tmp_path / "mine", records=run.records)
    assert found.result == "pass", found.reason
    (graded,) = [
        r["data"]["score_micros"]
        for r in run.records
        if r["op"] == ss.QA_GRADE_KIND and r["data"]["trial_id"] == "t-4"
    ]
    assert found.summary == {"trials_graded": 1, "score_micros": graded}


async def test_a_fourth_provider_rerun_fails_j10_and_r2(tmp_path):
    plan = [(f"t-{n}", n, n == 5) for n in range(1, 6)]
    run = _run((await _rerun_export(tmp_path, plan))[0])
    j10 = _j10(run)
    assert [j10[f"t-{n}"] for n in range(2, 5)] == ["pass", "pass", "pass"]
    assert j10["t-5"] == "fail"
    assert any("J10 t-5" in line for line in _rule_failures(run))


async def test_an_attempt_3_after_a_graded_attempt_2_fails_j10(tmp_path):
    """Attempt 2 was graded (completed): nothing justifies attempt 3."""
    plan = [("t-1", 1, False), ("t-2", 2, True), ("t-3", 3, True)]
    run = _run((await _rerun_export(tmp_path, plan))[0])
    j10 = _j10(run)
    assert (j10["t-2"], j10["t-3"]) == ("pass", "fail")
    assert any("J10 t-3" in line for line in _rule_failures(run))


async def test_a_second_trial_of_attempt_1_fails_j10(tmp_path):
    """Under the rule a task has at most one trial per attempt: the second-opened trial of
    attempt 1 fails J10 at its own trial; the first keeps not_applicable."""
    plan = [("t-1", 1, False), ("t-1b", 1, True)]
    run = _run((await _rerun_export(tmp_path, plan))[0])
    j10 = _j10(run)
    assert (j10["t-1"], j10["t-1b"]) == ("not_applicable", "fail")
    assert any("J10 t-1b" in line for line in _rule_failures(run))


async def test_without_the_rule_an_attempt_2_after_a_provider_failure_fails_j10(tmp_path):
    """The old rule (a spec without ``trial_rerun_rule``): attempt 2 only after a platform fault
    with no chat call; a provider-overloaded attempt 1 made chat calls, so attempt 2 fails J10."""
    plan = [("t-1", 1, False), ("t-2", 2, True)]
    run = _run((await _rerun_export(tmp_path, plan, rule=False))[0])
    assert run.trial_rerun_rule is None
    assert _j10(run)["t-2"] == "fail"
    assert run.final_attempts() == {ITEM: 1}
