"""Shared module revision 6 in the runner: in-run re-runs under a run spec v5's ``trial_rerun_rule``
(the shared module's ``trial_rerun_decision``, the backoff on the run's clock, the run's soft
deadline), and the two platform causes the gate names in a trial's message (a model_call record the
runner could not append; a first wire attempt whose run hold or QA rate turn fell past the call's
deadline), which the batch rules and the module's class table read as ``platform_fault``.
Function-based tests over ``td_main.run_td`` with the test TD of tests/unit/test_td_main.py (golden
GT-01: one task, ``attempt_seconds`` 4,470 s, run deadline 13,380 s), synthetic results only."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import child
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.cancel import TrialWorkNotStopped
from chutes_sandboxes_runner.gate import GateState, ModelGate
from chutes_sandboxes_runner.results import ClaimInputs, compute_claim

from chutes_sandboxes import batch_rules as br
from tests.fakes.runner_td import envelope, trial_result
from tests.unit.test_runner_e2ee import latched_result
from tests.unit.test_td_main import _process_state, make_td  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio


def _with_rule(spec: dict[str, Any]) -> None:
    spec["trial_rerun_rule"] = ss.TRIAL_RERUN_RULE


async def _driven(
    td: Any, step: float = 30.0, *, start: Any = None
) -> tuple[Any, list[tuple[str, int, float]]]:
    """Run the TD with its manual clock moved ``step`` seconds every 2 ms of real time (a re-run's
    backoff is on the run's clock); the run's result and each ``trial_open``'s (task, attempt,
    run clock seconds). ``start``: the run's coroutine when not ``td.start()`` (a QA TD's)."""
    opened: list[tuple[str, int, float]] = []
    append = td.sink.append

    async def stamped(kind: str, stage: str, data: dict) -> Any:
        if kind == "trial_open":
            opened.append((data["task_id"], data["attempt"], td.clock.mono_ns() / 1e9))
        return await append(kind, stage, data)

    td.sink.append = stamped  # type: ignore[method-assign]
    task = td.start() if start is None else asyncio.ensure_future(start)

    async def drive() -> None:
        while not task.done():
            await asyncio.sleep(0.002)
            td.clock.advance(step)

    driver = asyncio.ensure_future(drive())
    try:
        result = await asyncio.wait_for(task, 60)
    finally:
        driver.cancel()
    return result, opened


def _posted(td: Any) -> list[dict[str, Any]]:
    return [json.loads(r.content) for r in td.seen("result")]


@pytest.mark.parametrize("rule", [True, False], ids=["the rule", "no rule"])
async def test_a_platform_fault_is_re_run_inside_the_run_by_the_specs_rule(tmp_path, rule) -> None:
    """Every attempt of the task ends ``platform_fault`` (a provider kind). Under the spec's rule
    the runner opens attempts 2, 3 and 4 after 60, 300 and 900 s on the run's clock, each by
    ``trial_rerun_decision`` over the posted claims and its records, and then stops: a fourth
    provider re-run is beyond the budget. Attempts 3 and 4 are trial result v2 (v1 holds 1 and
    2). Without the rule, the rule before it: one attempt 2 at once (no chat call reached)."""

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        return trial_result(ctx, "platform_fault")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule if rule else None)
    result, opened = await _driven(td)
    assert result.finish_status == "completed"
    posted = _posted(td)
    attempts = [attempt for _task, attempt, _at in opened]
    if not rule:
        assert attempts == [1, 2] and [p["attempt"] for p in posted] == [1, 2]
        return
    assert attempts == [1, 2, 3, 4] and [p["attempt"] for p in posted] == [1, 2, 3, 4]
    times = [at for _task, _attempt, at in opened]
    gaps = [later - earlier for earlier, later in zip(times, times[1:], strict=False)]
    for gap, backoff in zip(gaps, ss.TRIAL_RERUN_BACKOFF_SECONDS, strict=True):
        assert backoff <= gap < backoff + 60, (gaps, ss.TRIAL_RERUN_BACKOFF_SECONDS)
    for n in (1, 2, 3):
        assert ss.trial_rerun_decision(td.spec, posted[:n], td.records)[:2] == (
            True,
            ss.TRIAL_RERUN_PROVIDER,
        )
    allowed, _kind, why = ss.trial_rerun_decision(td.spec, posted, td.records)
    assert not allowed and "beyond the task's 3 provider re-runs" in why
    assert [p["schema"] for p in posted] == ["chutes.sandbox-trial-result.v1"] * 2 + [
        "chutes.sandbox-trial-result.v2"
    ] * 2
    assert all(p["artifacts"] is None for p in posted[2:])
    assert result.manifest is not None
    (task,) = result.manifest["tasks"]
    assert [a["attempt"] for a in task["attempts"]] == [1, 2, 3, 4]


async def test_a_scored_trial_is_never_re_run(tmp_path) -> None:
    """A trial the model's work decided (``failed``, nothing latched) is scored: no in-run re-run,
    whatever the rule."""

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule)
    _result, opened = await _driven(td)
    assert [attempt for _task, attempt, _at in opened] == [1]


async def test_no_re_run_opens_when_the_runs_deadline_leaves_no_room(tmp_path, monkeypatch) -> None:
    """A re-run needs its backoff plus the task's ``attempt_seconds`` before the run's soft
    deadline; with less left, the platform fault of attempt 1 is the task's final attempt."""
    monkeypatch.setattr(child.Deadline, "soft_left", lambda self: 60.0 + 4470.0 - 1.0)

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        return trial_result(ctx, "platform_fault")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule)
    _result, opened = await _driven(td)
    assert [attempt for _task, attempt, _at in opened] == [1]


async def test_a_record_the_runner_could_not_append_is_named_and_re_run(tmp_path) -> None:
    """Shared module revision 6: the chat accept of attempt 1 cannot be appended. The gate latches
    naming it ("accept not appended (<code>)"), the trial's message carries it, the batch rules and
    the module read it ``platform_fault`` (not scored; the breaker does not count it), and under the
    rule the runner re-runs the task after the first backoff; attempt 2's call is appended and
    answered (its trial scored, so no further re-run)."""
    seen: list[GateState] = []

    async def runner(ctx):
        gate = ctx.gate
        gate.start_trial(ctx.trial_id, ctx.attempt)
        if ctx.attempt == 1:
            td.sink.refuse = lambda kind, stage, data: (
                "transcript_unavailable"
                if (kind, stage) == ("model_call", "accept") and data.get("purpose") == "chat"
                else None
            )
            with pytest.raises(gate_module.GateRefused):
                await gate.chat([{"role": "user", "content": "one"}])
            td.sink.refuse = None
            seen.append(gate.state)
            await gate.finish_trial()
            return latched_result(ctx, gate.state)
        await gate.chat([{"role": "user", "content": "two"}])
        await gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule)
    _result, opened = await _driven(td)
    (state,) = seen
    cause = "accept not appended (transcript_unavailable)"
    assert state.platform_cause == state.named_cause == cause and not state.provider_latched
    first, second = _posted(td)
    message = first["detail"][0]["message"]
    assert message == f"the model gate latched: {cause}"
    trial = {"id": first["trial_id"], "attempt": 1, "state": "finished", "result": first}
    assert br.not_scored_cause(trial) == "platform_fault"
    assert br.platform_cause(trial) == "a record the runner did not append"
    assert ss.trial_not_scored_cause(first) == "platform_fault"
    assert [attempt for _task, attempt, _at in opened] == [1, 2]
    assert second["class"] == "failed" and second["detail"] == []


@pytest.mark.parametrize(
    "cause, reason",
    [
        ("accept not appended (closed)", "a record the runner did not append"),
        ("outcome not appended (invalid_record)", "a record the runner did not append"),
        (gate_module.DEADLINE_MESSAGE, "a hold or rate turn passed the call's deadline"),
    ],
)
def test_the_platform_causes_the_gate_names_are_platform_faults(cause, reason) -> None:
    """Shared module revision 6: the two platform causes the trial's message names
    (``GateState.platform_cause``) read as ``platform_fault`` in the batch rules
    (``RECORD_NOT_APPENDED``, ``DEADLINE_PASSED``) and in the module's class table, a provider
    re-run kind under the rule; never a provider latch; and not with an attestation note or under
    another detail code."""
    state = GateState()
    ModelGate._latch(state, "model_provider_error", cause)
    assert state.platform_cause == state.named_cause == cause
    assert not state.provider_latched and state.provider_cause is None
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=True,
            gate_detail=state.latch_detail,
            gate_note=state.latch_note,
            gate_cause=state.named_cause,
        )
    )
    message = f"the model gate latched: {cause}"
    (item,) = [d for d in claim.detail if d["code"] == "model_provider_error"]
    assert item["message"] == message
    assert br.latch_cause(message) == "platform_fault"
    assert ss.trial_latch_cause(message) == "platform_fault"
    trial = {
        "id": "t",
        "attempt": 1,
        "state": "finished",
        "result": {"class": "failed", "reward_micros": None, "verdict": None, "detail": [item]},
    }
    assert br.not_scored_cause(trial) == "platform_fault" and br.platform_cause(trial) == reason
    assert ss.trial_rerun_kind({**trial["result"], "attempt": 1}, None)[0] == (
        ss.TRIAL_RERUN_PROVIDER
    )
    noted = GateState()
    ModelGate._latch(noted, "model_provider_error", cause, "model_attestation_unavailable")
    assert noted.platform_cause is None
    other = GateState(latched=True, latch_detail="harness_error", latch_cause=cause)
    assert other.platform_cause is None


# ------------------------------------------------------------ re-run records, backoffs and refusals

V3 = Path(__file__).resolve().parents[1] / "fixtures" / "shared" / "batch_rules_v3.json"
RULED = {"schema": ss.RUN_SPEC_SCHEMA_V6, "trial_rerun_rule": ss.TRIAL_RERUN_RULE}


def _latency_cases() -> list[dict[str, Any]]:
    document = json.loads(V3.read_text("utf-8"))
    return [
        case
        for case in document["reruns"]
        if (case.get("expect_sealed") or {}).get("kind") == "provider_latency"
    ]


def _claim(trial: dict[str, Any]) -> dict[str, Any]:
    """The runner's claim of a vector trial (the API's published trial's result, with its id,
    attempt and sandboxes, as the runner's trial result carries them)."""
    return {
        **trial["result"],
        "trial_id": trial["id"],
        "attempt": trial["attempt"],
        "sandboxes": trial["sandboxes"],
    }


def _runner_form(records: list[dict[str, Any]], *, timing: bool) -> list[dict[str, Any]]:
    """Each vector record as the runner keeps it (``records.kept_record``) from sandboxd's append
    reply: with the record's signed timing (shared module revision 6's reply, read by
    ``appended_of``), or without (an earlier one). A few vector records carry one clock only (the
    vectors' fallback cases: a mono pair or a wall time alone); those keep exactly what
    they carry."""
    kept = []
    for record in records:
        assert record["observer"] == "runner"
        reply: dict[str, Any] = {"seq": record["seq"], "chain_sha256": "0" * 64}
        carried = {name: record[name] for name in rec.APPEND_TIMING_KEYS if name in record}
        if timing and len(carried) == len(rec.APPEND_TIMING_KEYS):
            appended = rec.appended_of({**reply, **carried})
        elif timing:
            appended = rec.Appended(record["seq"], "0" * 64, carried)
        else:
            appended = rec.appended_of(reply)
        kept.append(
            rec.kept_record(
                record["op"], record["stage"], record["data"], appended, schema=ss.RECORD_SCHEMA_V4
            )
        )
    return kept


def test_the_v3_latency_vectors_justify_a_re_run_through_the_runners_record_form() -> None:
    """Provider latency re-runs are required: batch_rules_v3's 12 re-run cases whose reading is
    ``provider_latency``, their records passed through the runner's own form, the timing sandboxd
    now returns with each append kept: ``trial_rerun_decision`` grants the latency re-run in all 12,
    as over the vector's verified records. Without the timing (an earlier sandboxd's reply), only
    the sealed instance-wait forms, whose seconds the claim names, still do."""
    cases = _latency_cases()
    assert len(cases) == 12
    granted, untimed = 0, 0
    for case in cases:
        claim = _claim(case["trial"])
        expected = ss.trial_rerun_decision(RULED, [claim], case["records"])
        assert expected[:2] == (True, ss.TRIAL_RERUN_LATENCY), case["name"]
        decided = ss.trial_rerun_decision(
            RULED, [claim], _runner_form(case["records"], timing=True)
        )
        assert decided == expected, case["name"]
        granted += decided[0]
        untimed += ss.trial_rerun_decision(
            RULED, [claim], _runner_form(case["records"], timing=False)
        )[0]
    assert (granted, untimed) == (12, 2)


def test_an_append_reply_is_the_record_form_or_refused() -> None:
    """The runner takes an append reply of ``{seq, chain_sha256}`` (an earlier sandboxd) or with
    the record's timing (``APPEND_TIMING_KEYS``), and refuses any other form ``protocol``."""
    head = {"seq": 7, "chain_sha256": "a" * 64}
    timing = {"mono_start_ns": 5, "mono_end_ns": 9, "wall_time": "2026-12-07T00:00:00.000001Z"}
    assert rec.appended_of(head) == rec.Appended(7, "a" * 64)
    assert rec.appended_of({**head, **timing}) == rec.Appended(7, "a" * 64, timing)
    for bad in (
        {**head, "mono_start_ns": 5},
        {**head, **timing, "extra": 1},
        {**head, **timing, "mono_end_ns": 4},
        {**head, **timing, "mono_start_ns": -1},
        {**head, **timing, "mono_end_ns": True},
        {**head, **timing, "wall_time": "2026-12-07T00:00:00Z"},
    ):
        with pytest.raises(rec.RecordError) as info:
            rec.appended_of(bad)
        assert info.value.code == "protocol"


class _MiniJ10(ss._Check):
    """What J10 reads of a cross-check view, over the chain the runner wrote: the spec, the runner
    records, each trial's task and attempt from its ``trial_open`` and its claim as posted."""

    def __init__(self, td: Any) -> None:
        self.spec = td.spec
        self.records = list(td.records)
        self.prefix = self.records
        self.runner_sid = "runner"
        self.trials = {
            r["data"]["trial_id"]: {
                "task_id": r["data"]["task_id"],
                "attempt": r["data"]["attempt"],
            }
            for r in self.records
            if r["op"] == "trial_open"
        }
        self.claims = {claim["trial_id"]: claim for claim in _posted(td)}


async def test_a_latency_re_run_opens_at_once_on_the_records_signed_timing(
    tmp_path, monkeypatch
) -> None:
    """The runner's side: with sandboxd returning each record's signed timing, the
    records ``trial_rerun_decision`` reads are the runner's copies with that timing (equal to the
    signed ones), and a latency kind re-runs at once (no backoff). (The decision itself is the
    module's: here it answers latency for attempt 1, so the runner's handling of the kind is what
    runs.)"""
    seen: list[list[dict[str, Any]]] = []
    real = ss.trial_rerun_decision

    def decision(spec, claims, records):
        seen.append([dict(record) for record in records])
        if len(claims) == 1:
            return True, ss.TRIAL_RERUN_LATENCY, "a chat call in flight 455 s"
        return real(spec, claims, records)

    monkeypatch.setattr(ss, "trial_rerun_decision", decision)

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        return trial_result(ctx, "failed")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule)
    td.sink.clock = td.clock.mono_ns
    _result, opened = await _driven(td, step=1.0)
    assert [attempt for _task, attempt, _at in opened] == [1, 2]
    assert opened[1][2] - opened[0][2] < 5.0  # no backoff
    signed = {r["seq"]: r for r in td.records}
    kept = seen[0]
    assert kept and all(
        (r["mono_start_ns"], r["mono_end_ns"], r["wall_time"])
        == (
            signed[r["seq"]]["mono_start_ns"],
            signed[r["seq"]]["mono_end_ns"],
            signed[r["seq"]]["wall_time"],
        )
        for r in kept
    )


async def test_j10_passes_over_the_chain_the_runner_wrote(tmp_path) -> None:
    """J10 over the runner's own chain and posted claims (order, one trial per task
    and attempt, each earlier claim bound to its ``trial_result``, the decision): attempts 2 to 4
    pass, attempt 1 is not applicable."""

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        return trial_result(ctx, "platform_fault")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule)
    await _driven(td)
    check = _MiniJ10(td)
    by_attempt = {info["attempt"]: tid for tid, info in check.trials.items()}
    assert sorted(by_attempt) == [1, 2, 3, 4]
    assert check.j10(by_attempt[1]) == ("not_applicable", None)
    assert [check.j10(by_attempt[n])[0] for n in (2, 3, 4)] == ["pass"] * 3


def _latency_read(records: list[dict[str, Any]], trial_id: str) -> list[dict[str, Any]]:
    """The records of a trial that the latency reading (``trial_provider_latency`` and
    ``agent_timeout_cut``) takes: its chat calls' ``model_call`` accepts and their outcomes, its
    ``egress_advance`` sandbox calls and its ``trial_latch`` records."""
    calls = {
        r["data"]["call_id"]
        for r in records
        if (r["op"], r["stage"]) == ("model_call", "accept") and r["data"]["trial_id"] == trial_id
    }
    return [
        r
        for r in records
        if (r["op"] == "model_call" and r["data"].get("call_id") in calls)
        or (
            r["data"].get("trial_id") == trial_id
            and (
                r["op"] == "trial_latch"
                or (r["op"] == "sandbox_call" and r["data"].get("op") == "egress_advance")
            )
        )
    ]


async def test_a_trials_latency_records_precede_its_trial_result(tmp_path) -> None:
    """The API decides a task's next attempt on the chain synced through the earlier attempt's
    ``trial_result``, the runner on its own records and J10 on the whole chain; they agree because
    every record the latency reading takes for a trial is appended before the trial's
    ``trial_result``. Over four attempts under the rule, each making two chat calls: each trial's
    calls (two accepts, two outcomes) precede its ``trial_result``, and the module's reading of the
    trial over the chain cut at its ``trial_result`` equals the reading over the whole chain."""

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.chat([{"role": "user", "content": "one"}])
        await ctx.gate.chat([{"role": "user", "content": "two"}])
        await ctx.gate.finish_trial()
        return trial_result(ctx, "platform_fault")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule)
    await _driven(td)
    records = list(td.records)
    results = {r["data"]["trial_id"]: r for r in records if r["op"] == "trial_result"}
    claims = {claim["trial_id"]: claim for claim in _posted(td)}
    assert len(results) == 4 and set(claims) == set(results)
    for trial_id, final in results.items():
        read = _latency_read(records, trial_id)
        assert sorted(r["stage"] for r in read if r["op"] == "model_call") == [
            "accept",
            "accept",
            "outcome",
            "outcome",
        ]
        assert all(r["seq"] < final["seq"] for r in read), trial_id
        prefix = [r for r in records if r["seq"] <= final["seq"]]
        claim = claims[trial_id]
        assert ss.trial_rerun_kind(claim, prefix) == ss.trial_rerun_kind(claim, records)
        assert ss.trial_provider_latency(claim, prefix) == ss.trial_provider_latency(claim, records)


async def test_a_refused_re_run_upsert_stops_the_run(tmp_path) -> None:
    """The API refuses attempt 2's upsert 409 ``retry_not_allowed``; the run stops
    ``trial_upsert_refused`` (as any refused upsert), its attempt-2 ``trial_open`` already written
    and nothing more posted."""

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        return trial_result(ctx, "platform_fault")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule)
    td.sandbox_api.answer(
        "PUT", "trial", httpx.Response(200, json={}), envelope(409, "retry_not_allowed")
    )
    result, opened = await _driven(td)
    assert result.manifest["stopped"] == "trial_upsert_refused"
    assert [attempt for _task, attempt, _at in opened] == [1, 2]
    assert [p["attempt"] for p in _posted(td)] == [1]


@pytest.mark.parametrize("ender", ["another trial's stop", "cancel", "the deadline"])
async def test_a_backoff_ends_at_once_when_the_run_stops(tmp_path, ender) -> None:
    """task-a's platform fault starts a 60 s backoff. Another task's trial fault (a stop), the
    creator's cancel or the API's deadline signal (each through the run's heartbeat or trials) ends
    the wait at once: attempt 2 never opens and the run ends well inside the backoff (before, a stop
    let the backoff run its 60 s)."""
    tasks = ["task-a", "task-b"] if ender == "another trial's stop" else None

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        if ctx.task_id == "task-b":
            while not _posted(td):  # task-a's attempt 1 is posted: its backoff runs
                await asyncio.sleep(0.002)
            await asyncio.sleep(0.01)
            raise RuntimeError("synthetic trial fault")
        await ctx.gate.finish_trial()
        if ender != "another trial's stop":
            answer = {"cancel_run_id": None, "deadline_run_id": None}
            answer["cancel_run_id" if ender == "cancel" else "deadline_run_id"] = "run-1"
            td.sandbox_api.answer("POST", "heartbeat", httpx.Response(200, json=answer))
        return trial_result(ctx, "platform_fault")

    td = await make_td(
        tmp_path,
        corpus="v5",
        runner=runner,
        spec_edit=_with_rule,
        task_ids=tasks,
        parallel=2 if tasks else None,
    )
    _result, opened = await _driven(td, step=1.0)
    first = next(at for task, attempt, at in opened if attempt == 1 and task != "task-b")
    assert all(attempt == 1 for _task, attempt, _at in opened)
    assert td.clock.mono_ns() / 1e9 - first < ss.TRIAL_RERUN_BACKOFF_SECONDS[0]


async def test_an_abandoned_run_ends_another_tasks_backoff(tmp_path, monkeypatch) -> None:
    """task-a's platform fault starts a backoff made longer than the attempt deadline; task-b's work
    does not stop at its attempt deadline, so the run is abandoned (no stop cause). task-a's backoff
    ends then, not at its full length: attempt 2 never opens and the run ends at task-b's attempt
    deadline."""
    backoff = 10_000.0
    monkeypatch.setattr(ss, "trial_rerun_backoff", lambda reruns: backoff)
    monkeypatch.setattr(child.Deadline, "soft_left", lambda self: 1e9)

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        if ctx.task_id == "task-b":
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                raise TrialWorkNotStopped("synthetic: still running") from None
        await ctx.gate.finish_trial()
        return trial_result(ctx, "platform_fault")

    td = await make_td(
        tmp_path,
        corpus="v5",
        runner=runner,
        spec_edit=_with_rule,
        task_ids=["task-a", "task-b"],
        parallel=2,
    )
    result, opened = await _driven(td)
    assert result.exit_code == 2 and result.report is not None and result.report.abandoned
    assert sorted((task, attempt) for task, attempt, _at in opened) == [
        ("task-a", 1),
        ("task-b", 1),
    ]
    first = min(at for _task, _attempt, at in opened)
    assert td.clock.mono_ns() / 1e9 - first < backoff


async def test_a_backoff_gives_the_slot_back(tmp_path) -> None:
    """One trial lane, two tasks. task-a's platform fault starts its 60 s backoff with
    the slot given back, so task-b starts during it; task-a's attempt 2 then takes the slot again
    behind it."""

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        cls = "platform_fault" if (ctx.task_id, ctx.attempt) == ("task-a", 1) else "failed"
        return trial_result(ctx, cls)

    td = await make_td(
        tmp_path,
        corpus="v5",
        runner=runner,
        spec_edit=_with_rule,
        task_ids=["task-a", "task-b"],
        parallel=1,
    )
    _result, opened = await _driven(td, step=1.0)
    at = {(task, attempt): when for task, attempt, when in opened}
    assert set(at) == {("task-a", 1), ("task-b", 1), ("task-a", 2)}
    assert at[("task-b", 1)] - at[("task-a", 1)] < ss.TRIAL_RERUN_BACKOFF_SECONDS[0]
    assert at[("task-a", 2)] - at[("task-a", 1)] >= ss.TRIAL_RERUN_BACKOFF_SECONDS[0]


async def test_the_room_is_checked_again_before_the_re_run_opens(tmp_path, monkeypatch) -> None:
    """Room before the backoff, none left once the wait, the slot and the breaker
    are over: the re-run does not open (the platform fault stays the task's final attempt)."""
    answers = iter([1e9, 10.0])
    monkeypatch.setattr(child.Deadline, "soft_left", lambda self: next(answers, 10.0))

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        return trial_result(ctx, "platform_fault")

    td = await make_td(tmp_path, corpus="v5", runner=runner, spec_edit=_with_rule)
    _result, opened = await _driven(td)
    assert [attempt for _task, attempt, _at in opened] == [1]


async def test_a_repeated_task_id_is_refused_under_the_rule(tmp_path) -> None:
    """Under the rule a task has one trial per attempt (J10), so a spec naming a task
    twice stops ``spec_mismatch`` before any trial; without the rule it is not the runner's to
    refuse."""

    async def runner(ctx):
        ctx.gate.start_trial(ctx.trial_id, ctx.attempt)
        await ctx.gate.finish_trial()
        return trial_result(ctx, "failed")

    for rule in (True, False):
        where = tmp_path / str(rule)
        where.mkdir()
        td = await make_td(
            where,
            corpus="v5",
            runner=runner,
            spec_edit=_with_rule if rule else None,
            task_ids=["same", "same"],
            parallel=2,
        )
        result, opened = await _driven(td)
        if rule:
            assert result.manifest["stopped"] == "spec_mismatch" and opened == []
        else:
            assert result.manifest["stopped"] is None and len(opened) == 2


def test_the_deadline_latch_is_an_agent_trials() -> None:
    """The latch on a first attempt's hold or rate turn past the call's deadline is an
    agent trial's (a gate that is not ``concurrent``: Harbor's), and the class table reads it
    ``platform_fault``; a QA trial's (``concurrent``) gate latches nothing."""
    harness = "harbor"
    agent = GateState(trial_id="t")
    gate = ModelGate.__new__(ModelGate)
    gate.concurrent = False
    with pytest.raises(gate_module.GateRefused) as refused:
        gate._past_deadline(agent)
    assert refused.value.status == 504 and agent.platform_cause == gate_module.DEADLINE_MESSAGE
    claim = compute_claim(
        ClaimInputs(
            harness=harness,
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=True,
            gate_detail=agent.latch_detail,
            gate_note=agent.latch_note,
            gate_cause=agent.named_cause,
        )
    )
    (item,) = [d for d in claim.detail if d["code"] == "model_provider_error"]
    trial = {
        "id": "t",
        "attempt": 1,
        "state": "finished",
        "result": {
            "class": "failed",
            "reward_micros": None,
            "verdict": None,
            "detail": [item],
            "harness": {"name": harness, "version": "x"},
        },
    }
    assert br.not_scored_cause(trial) == "platform_fault"
    qa = GateState(trial_id="q")
    gate.concurrent = True
    with pytest.raises(gate_module.GateRefused):
        gate._past_deadline(qa)
    assert not qa.latched
