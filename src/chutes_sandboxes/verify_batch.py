"""Verify a batch of hosted runs offline (client 0.5.0; docs/EVIDENCE.md "What a batch
proves").

    python -m chutes_sandboxes.verify_batch DIR [--workers N] [--environment vms]
        [--provenance-key PEM]... [--catalog-key PEM]... [--receipt-key PEM]...
        [--client-nonce NONCE] [--allow-incomplete] [--json] [--qa-pack DIR]

DIR is what ``python -m chutes_sandboxes.batch fetch`` writes: ``manifest.json`` (the API's
``chutes.sandbox-batch-manifest.v1``) and ``runs/<index>-<run_id>.tar`` (each run's evidence
export). Each run is verified by the strict run verifier (``verify.verify_bundle``, every check
of ``python -m chutes_sandboxes.verify``, with the run's own ``client_nonce`` as R5's), in
``--workers`` processes (default the CPU count, at most 8).

Each run gets its own verdict: ``verified``; ``lost`` (its runner chain verifies up to where
it ends, with no signed close, every record's signature, R5, R3, every D-check but D12 and B3
pass, and no API decision is better than the runner signed; its cross-check fails as a matter of
course; its tasks count as not resolved, a lower bound); ``not_started`` (no runner TD and no
trial); or ``not_verified``, which fails the batch. ``lost`` and ``not_started`` also need the
manifest's word: no stored export and the run state ``failed`` (``not_started``: or
``cancelled``). An export that is not the manifest's ``export_sha256`` is ``not_verified``.
Then the batch's checks:

* **B1** the descriptor (``batch_rules.check_descriptor``) and its sha256 are the manifest's; the
  selection, re-resolved by ``batch_rules.resolve`` from a verified run's ``catalog/sets.json``,
  whose sha256 is the selection's pin and whose statement the run's R3 verified at the pinned
  sequence, is the manifest's task list (``tasks_sha256``, ``n_tasks``). A batch of QA runs
  (shared module revision 6; its set's harness ``qa``) selects its configuration's item ids, which
  no catalog lists: with ``--qa-pack DIR`` (your own pack of that configuration, the one the signed
  catalog pins: its ``pack_sha256`` and ``index_sha256``) the selection re-resolves over the
  pack's item ids in index order (``batch_rules.resolve_items``); without it B1 is unverifiable
  (each QA run's R9 needs the pack too, and gets it).
* **B2** the runs are indices 0..n-1 with no gap, the runs created are a prefix, every created
  run's export is here (and no other), and none is ``not_verified``. A run that never started
  or lost its runner rests on the API's record, and the report says so.
* **B3** each started run's signed spec carries its ``client_nonce`` (sha256 of the descriptor's
  digest and its index), its tasks, its set, and the descriptor's settings (agent, model,
  allowlist digest, TEE, boundary, variant, candidate catalog); its catalog statement and task
  list are its pin's (the descriptor's, or a re-pin the manifest lists from that run on). Runs
  on different runner builds are reported as a settings split, not a failure. Shared module
  revision 6: no child's spec carries ``trial_rerun_rule`` (a batch run's re-runs are its batch
  rule's, across runs; the in-run rule is a single run's), and a batch of QA runs (its set a QA set
  in the signed catalog, or a run signing a QA block) names ``settings.qa``, which is each child's
  ``batch_rules.qa_settings`` (configuration, pack, samples, sampling, judge).
* **B4** every run's tasks are in the selection; each task is in one ``first`` run, ``resubmit``
  runs only after one where no signed ``trial_open`` opened it, and at most one ``rerun``
  (``provider_rerun_v3``: at most 3 provider and 1 latency re-runs, counted by the kind each
  re-run's previous trial was decided with).
* **B5** each ``rerun`` follows a trial the batch's rule re-runs, read from what the runner
  signed only (``batch_rules.rerun_decision`` over its ``trial_result``, the claim that result
  binds and its verified records; an opened trial with no signed result is a runner loss), never
  the API's ``result.json``; an API stop only narrows it. None under ``none``.
* **B6** each task's scored trial (the last that exists) and the score over the whole selection
  (``batch_rules.score``: resolved / n_tasks, every task not run, faulted or stopped not
  resolved; ``provider_rerun_v3``: a task whose scored trial is not scored,
  ``batch_rules.not_scored_cause``, is outside the score, counted by cause, and the batch is
  incomplete, as it is with a task not run or cancelled), and the API's per-task results (under
  ``provider_rerun_v3`` their ``not_scored_cause`` too) equal them, except for tasks a lost run
  scores. A
  trial scores as the runner signed it; the API's decision counts only as a departure the run
  check accepts (a downgrade, or rule 3a's re-derived upgrade), and a runner loss only for a trial
  with no signed result or in a lost run (``_scored_trial``).
* **B7** the label: isolated standard runs are leaderboard eligible; shared VMs or the OpenShell
  variant "not counted for leaderboard claims"; an oracle batch "reference solutions, not a model
  score". B7 checks each run's signed boundary against the settings' label. A batch a task of which
  was graded, or would be graded, through a host that can serve the project's own later source
  (``plans.SOURCE_SERVING_HOSTS``) is labelled "not counted for
  leaderboard claims" as a shared_vm batch is, with a note naming those tasks: eligibility is the
  task's, so a selected task whose grader entry in B1's signed catalog (``catalog.grader_entry``)
  names such a host counts whether or not a run scored it, as chutes-api decides it.
* **B8** with ``--client-nonce``, the descriptor carries that nonce.

Each task's outcome (``--json`` ``outcomes``) carries ``grading_network``: the online-grading label
of the trial that scored it, ``{label, hosts, reason, plan_sha256, leaderboard_eligible,
ineligible_reason}`` as the run verifier gives it (the hosts its grader could reach, which its R3
checks against the signed task list; ``leaderboard_eligible`` false, ``ineligible_reason``
``grading_host_can_serve_source``, when one can serve the project's own later source), or null
(offline grading, or no run scored it); and ``leaderboard_eligible``: false for such a task, or
for one whose signed grader entry names such a host (scored or not), else true. The text names
each set of hosts' tasks in a note (client 0.5.1).

What it proves: every trial is TD-signed as a run's export proves it; each run's settings,
selection, catalog and place in the batch are bound by its signed ``client_nonce``, so a run
moved to another index fails, and a re-run can only follow a trial the runner's own signed
result qualifies. Which runs make up the batch, that each index ran once, that a run never
started and that a runner was lost rest on the manifest, the API's record, as a run list in any
report does: verify a manifest you fetched from the API yourself. A batch proves nothing about
other batches its owner ran.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from chutes_sandboxes import batch_rules as br
from chutes_sandboxes.plans import GRADING_NETWORK

PROG = "python -m chutes_sandboxes.verify_batch"
REPORT_SCHEMA = "chutes.sandbox-verify-batch-report.v1"
PASS, FAIL, UNVERIFIABLE, SERVICE_ASSERTED = "pass", "fail", "unverifiable", "service_asserted"
MAX_WORKERS = 8
EXPORT_NAME = re.compile(r"([0-9]{1,6})-([0-9a-f-]{36})\.tar")
LEADERBOARD = "leaderboard_eligible"
NOT_COUNTED = "not counted for leaderboard claims"
REFERENCE = "reference solutions, not a model score"
CREATED = ("created", "settled")
# The run states the manifest must give for a run to be read as lost (its
# runner was lost: the run failed) or as never started (it failed before a runner claimed it, or
# a stop cancelled it while it was queued). The API stores an export only for a run whose runner
# chain is complete, so a run the manifest gives an export_sha256 is never either.
LOST_STATES = ("failed",)
NOT_STARTED_STATES = ("failed", "cancelled")


@dataclass(frozen=True)
class ChildJob:
    """One run to verify (picklable: a worker process takes it)."""

    index: int
    path: str
    run_id: str
    child_nonce: str
    trust: Any
    allow_incomplete: bool
    rerun_rule: str
    # What the manifest says of the run: its stored export's sha256 (the export
    # must be that one) and its state. ``lost`` and ``not_started`` need no stored export and a
    # state that agrees (``LOST_STATES``, ``NOT_STARTED_STATES``); without them neither is given.
    export_sha256: str | None = None
    run_state: str | None = None
    # Shared module revision 6: the caller's own QA pack (``--qa-pack``) for a QA child's R9;
    # None otherwise.
    qa_pack: str | None = None


def _spec_view(spec: Mapping[str, Any]) -> dict[str, Any]:
    named: dict[str, Any] = spec["set"] if isinstance(spec.get("set"), dict) else {}
    model: dict[str, Any] | None = spec["model"] if isinstance(spec.get("model"), dict) else None
    egress: dict[str, Any] = spec["egress"] if isinstance(spec.get("egress"), dict) else {}
    allow = egress.get("allow") if isinstance(egress.get("allow"), list) else None
    boundary = (
        spec.get("boundary") if isinstance(spec.get("boundary"), dict) else {"mode": "isolated"}
    )
    return {
        "client_nonce": spec.get("client_nonce"),
        "agent": spec.get("agent"),
        "model": None
        if model is None
        else {"provider": model.get("provider"), "name": model.get("model")},
        "egress_allow_sha256": br.allowlist_sha256(allow) if allow is not None else None,
        "tee_requested": spec.get("tee_requested"),
        "boundary": boundary,
        "sandbox_variant": spec.get("sandbox_variant") or "standard",
        "set_id": named.get("set_id"),
        "catalog_sha256": named.get("catalog_sha256"),
        "candidate_catalog_sha256": named.get("candidate_catalog_sha256"),
        "catalog_statement_sha256": named.get("catalog_statement_sha256"),
        "tasks": [t.get("task_id") for t in spec.get("tasks") or [] if isinstance(t, dict)],
        # Shared module revision 6: a batch child never signs the in-run re-run rule (B3 refuses one
        # that does), and a QA child's configuration, pack, samples, sampling and judge
        # (``batch_rules.qa_settings``) are its batch's ``settings.qa``.
        "trial_rerun_rule": spec.get("trial_rerun_rule"),
        "qa": br.qa_settings(spec) if isinstance(spec.get("qa"), dict) else None,
    }


def _sandboxes(trial: Any) -> list[dict[str, Any]]:
    return [
        {"sandbox_id": s.get("sandbox_id"), "role": s.get("role")}
        for s in trial.sandboxes
        if isinstance(s, dict)
    ]


def _signed_view(trial: Any) -> dict[str, Any]:
    """A trial as the runner signed it, as the shared rules read it: its class and reward
    from the signed ``trial_result``, its detail (the runner's latch messages), harness and verdict
    from the claim that result binds by ``result_sha256``; never the API's ``result.json``. An
    opened trial with no signed result is a runner loss (``batch_rules.runner_loss_trial``)."""
    signed = trial.signed
    if signed is None:
        return br.runner_loss_trial(trial.trial_id, trial.attempt)
    claim = trial.claim or {}
    detail = [dict(d, source="runner") for d in claim.get("detail") or [] if isinstance(d, dict)]
    return {
        "id": trial.trial_id,
        "attempt": trial.attempt,
        "state": "finished",
        "result": {
            "class": signed.get("class"),
            "reward_micros": trial.reward_micros,
            "detail": detail,
            "harness": claim.get("harness"),
            "verdict": claim.get("verdict"),
        },
        "sandboxes": _sandboxes(trial),
    }


def _decided_view(trial: Any) -> dict[str, Any] | None:
    """A trial as the API decided it (``result.json``), which the run verifier holds to the
    signed result (only a permitted downgrade departs from it): what the score reads, and an API
    stop, which can only narrow a re-run. None when the export carries no decision."""
    decided = trial.decided or {}
    if not decided:
        return None
    result = dict(decided.get("result") or {})
    result["class"] = (
        decided.get("class") if decided.get("class") is not None else result.get("class")
    )
    detail = [d for d in result.get("detail") or [] if isinstance(d, dict)]
    if decided.get("source") == "api":
        named = {d.get("code") for d in detail}
        detail += [
            {"source": "api", "code": code}
            for code in decided.get("detail_codes") or []
            if code in br.RUNNER_LOSS_CODES and code not in named
        ]
    result["detail"] = detail
    return {
        "id": trial.trial_id,
        "attempt": trial.attempt,
        "state": "finished",
        "result": result,
        "sandboxes": _sandboxes(trial),
    }


def _scored_trial(trial: Any, departure: Any) -> dict[str, Any]:
    """The trial as the score reads it, from what the runner signed. The API's
    decision counts only where the run verifier accepts it as a departure: a downgrade (a class
    ``failed`` over the signed one, or a lower reward) or rule 3a's re-derived upgrade. A runner
    loss is scored only when the runner signed no result."""
    from chutes_sandboxes import verify as v

    view = _signed_view(trial)
    if trial.signed is None or departure is None:
        return view
    result = dict(view["result"])
    decided = trial.decided or {}
    published: dict[str, Any] = decided["result"] if isinstance(decided.get("result"), dict) else {}
    stated_reward = published.get("reward_micros")
    if departure.kind == v.DOWNGRADE:
        if "failed" in v.stated_classes(decided):
            result["class"] = "failed"
        signed_reward = result.get("reward_micros")
        if br._int(stated_reward) and br._int(signed_reward) and stated_reward < signed_reward:
            result["reward_micros"] = stated_reward
    elif departure.kind == v.REDERIVED:
        result["class"] = "completed"
        result["reward_micros"] = stated_reward if br._int(stated_reward) else None
    return {**view, "result": result}


# The details the score reads of a scored trial: a runner loss's, and (``provider_rerun_v3``,
# ``batch_rules.not_scored_cause``) the runner's latch messages and its attempt deadline.
_SCORED_CODES = (*br.RUNNER_LOSS_CODES, "model_provider_error", "harness_error")


# The result keys a scored view always carries (null when the result has none); the other keys of
# ``batch_rules.SCORED_RESULT_KEYS`` (``harness``) only when the result has them.
_ALWAYS_SCORED = ("class", "reward_micros", "detail", "verdict")


def _scored(trial: Mapping[str, Any]) -> dict[str, Any]:
    """The scored view the outcome rules read: the result's ``batch_rules.SCORED_RESULT_KEYS``
    (shared module revision 6), the API's rule views' one list. It keeps ``harness``:
    ``batch_rules.not_scored_cause`` reads a QA trial's latch message by it, so a QA
    batch's not-scored causes come out as the API's. Of ``detail`` only the runner's latch, loss
    and attempt-deadline entries (``_SCORED_CODES``)."""
    result = trial.get("result") or {}
    kept = [
        {key: d.get(key) for key in ("source", "code", "message") if key in d}
        for d in result.get("detail") or []
        if isinstance(d, dict) and d.get("code") in _SCORED_CODES
    ]
    view: dict[str, Any] = {
        key: kept if key == "detail" else result.get(key)
        for key in br.SCORED_RESULT_KEYS
        if key in _ALWAYS_SCORED or key in result
    }
    return {
        "id": trial.get("id"),
        "attempt": trial.get("attempt"),
        "state": trial.get("state"),
        "result": view,
    }


def _lost(report: Any) -> bool:
    """The run lost its runner. The runner chain is a valid prefix (every record verifies, no
    walk failure) that never reached its signed close, and nothing else fails: R2 (the incomplete
    chain and what follows from it) and D12 (a TD's chain with no signed close) are the only
    checks not accepted. A signature, nonce, settings or catalog failure is never ``lost``."""
    run = report.run
    if run is None or report.reasons or run.chain_complete:
        return False
    walk = run.walk
    if walk.get("state") != "incomplete" or walk.get("failure") or walk.get("content_failures"):
        return False
    for scope, check in report.checks:
        if report.accepted(check):
            continue
        if scope == "run" and check.id == "R2":
            continue
        if scope.startswith("td:") and check.id == "D12" and check.result == UNVERIFIABLE:
            continue
        return False
    # The API finalizes a lost runner's open trials as failed, a downgrade;
    # a decision better than the runner signed in a cut chain is never a loss.
    from chutes_sandboxes import verify as v

    for departure in v.departures(run):
        if departure.kind in (v.UPGRADE, v.AGENT_TIMEOUT) or (
            departure.kind == v.UNOPENED and departure.stated not in ("failed", "cancelled")
        ):
            return False
    return True


def _never_started(export: Any) -> tuple[bool, str | None]:
    """``(True, run_id)`` for a run export with no runner TD and no trial or TD member: a run that
    never started (the API's record); ``(False, None)`` otherwise."""
    from chutes_sandboxes import evidence as ev

    bundle = ev.bundle_document(export)
    if ev.bundle_kind(bundle) != ev.RUN:
        return False, None
    if (bundle.get("terminal") or {}).get("runner_sandbox_id"):
        return False, None
    if any(path.startswith(("tds/", "run/trials/")) for path in export.members):
        return False, None
    return True, None if bundle.get("run_id") is None else str(bundle.get("run_id"))


def verify_child(job: ChildJob) -> dict[str, Any]:
    """Verify one run's export strictly and read what the batch checks need from it (runs in a
    worker process). Its ``status``: ``verified``; ``lost`` (``_lost``: its tasks count as not
    resolved); ``not_started`` (no runner TD and no trial: the API's record); or
    ``not_verified``. ``lost`` and ``not_started`` need the manifest's word for them: no stored
    export and a run state that agrees (``LOST_STATES``, ``NOT_STARTED_STATES``); an export that is
    not the manifest's ``export_sha256`` is ``not_verified``. Each opened task's re-run
    eligibility and its scored trial are read from the signed data (``_scored_trial``)."""
    from chutes_sandboxes import evidence as ev
    from chutes_sandboxes import verify as v

    began = time.monotonic()
    out: dict[str, Any] = {
        "index": job.index,
        "path": job.path,
        "seconds": 0.0,
        "status": "not_verified",
        "verified": False,
        "spec": None,
        "trials": {},
    }
    try:
        data = v.read_bounded(Path(job.path))
        out["export_sha256"] = hashlib.sha256(data).hexdigest()
        if job.export_sha256 is not None and out["export_sha256"] != job.export_sha256:
            out.update(
                problems=[
                    f"the export's sha256 {out['export_sha256']} is not the manifest's "
                    f"export_sha256 {job.export_sha256}"
                ]
            )
            out["seconds"] = round(time.monotonic() - began, 3)
            return out
        never, run_id = _never_started(ev.read_export(data))
    except Exception as exc:  # noqa: BLE001 - an export the reader refuses is a failed run
        out.update(problems=[f"{type(exc).__name__}: {exc}"])
        out["seconds"] = round(time.monotonic() - began, 3)
        return out
    if never:
        if job.export_sha256 is None and job.run_state in NOT_STARTED_STATES:
            out.update(status="not_started", run_id=run_id, problems=[])
        else:
            out.update(
                run_id=run_id,
                problems=[
                    "the export has no runner TD and no trial, but the manifest gives the run "
                    f"state {job.run_state} and export_sha256 {job.export_sha256}: not a run that "
                    "never started"
                ],
            )
        out["seconds"] = round(time.monotonic() - began, 3)
        return out
    try:
        report = v.verify_bundle(
            data,
            trust=job.trust,
            client_nonce=job.child_nonce,
            allow_incomplete=job.allow_incomplete,
            # R10 reads the owner's billing disclosure beside the export, if any.
            disclosure=ev.read_disclosure(job.path),
            # Shared module revision 6: a QA child's R9 re-checks it with the caller's own pack.
            qa_pack=Path(job.qa_pack) if job.qa_pack else None,
        )
    except Exception as exc:  # noqa: BLE001
        out.update(problems=[f"{type(exc).__name__}: {exc}"])
        out["seconds"] = round(time.monotonic() - began, 3)
        return out
    lost = (
        not report.verified
        and job.export_sha256 is None
        and job.run_state in LOST_STATES
        and _lost(report)
    )
    status = "verified" if report.verified else "lost" if lost else "not_verified"
    export = report.export
    catalog = export.members.get("catalog/sets.json") if export is not None else None
    out.update(
        status=status,
        run_id=report.id,
        verified=report.verified,
        problems=[] if report.verified else report.problems(),
        line=report.line(),
        catalog_sequence=report.catalog_sequence,
        catalog_sha256=hashlib.sha256(catalog).hexdigest() if catalog is not None else None,
        runner_build=None,
        leaderboard=None,
    )
    run = report.run
    if run is not None:
        spec = run.spec
        out["spec"] = _spec_view(spec)
        out["runner_build"] = v.runner_build(run)
        # B7's: the signed boundary (the eligibility exception is per task, ``_label_outcomes``).
        out["leaderboard"] = v.boundary_leaderboard_eligible(spec)
        # The online-grading label: each patch-transfer trial's online grading (one grader plan
        # per run).
        labels = v.run_grading_networks(run, report.signed_entries)
        by_task: dict[str, list[Any]] = {}
        for trial in run.trials().values():
            by_task.setdefault(trial.task_id, []).append(trial)
        departures = {item.trial_id: item for item in v.departures(run)}
        for task_id, items in by_task.items():
            signed = br.final_trial([_signed_view(t) for t in items])
            decided = br.final_trial([d for d in map(_decided_view, items) if d is not None])
            scored_final = br.final_trial(
                [_scored_trial(t, departures.get(t.trial_id)) for t in items]
            )
            rerun, kind = False, None
            if signed is not None:
                # provider_rerun_v3 reads a graded trial's records too (provider latency).
                wanted = job.rerun_rule == br.RERUN_THREE or br.fault_kind(signed) == "provider"
                records = run.records if wanted else None
                rerun, kind, _why = br.rerun_decision(signed, records, job.rerun_rule)
            stop = (signed is not None and br.stop_reason(signed)) or (
                decided is not None and br.stop_reason(decided)
            )
            if stop:
                rerun, kind = False, None
            assert scored_final is not None  # every opened trial has a scored view
            scored = (
                scored_final
                if status != "lost"
                else br.runner_loss_trial(scored_final["id"], scored_final["attempt"])
            )
            out["trials"][task_id] = {
                "trial": _scored(scored),
                "started": True,
                "rerun_ok": rerun,
                "rerun_kind": kind,
                "stop": stop or None,
                GRADING_NETWORK: labels.get(items[-1].trial_id),
            }
    out["seconds"] = round(time.monotonic() - began, 3)
    return out


@dataclass
class Check:
    id: str
    result: str
    detail: str


@dataclass
class BatchReport:
    batch_id: str
    checks: list[Check] = field(default_factory=list)
    children: list[dict[str, Any]] = field(default_factory=list)
    score: dict[str, Any] | None = None
    outcomes: dict[str, Any] = field(default_factory=dict)
    label: str | None = None
    notes: list[str] = field(default_factory=list)
    allow_incomplete: bool = False
    seconds: float = 0.0
    workers: int = 1

    def add(self, check_id: str, result: str, detail: str) -> None:
        self.checks.append(Check(check_id, result, detail))

    def accepted(self, check: Check) -> bool:
        if check.result in (PASS, SERVICE_ASSERTED):
            return True
        return check.result == UNVERIFIABLE and self.allow_incomplete

    @property
    def verified(self) -> bool:
        return bool(self.checks) and all(self.accepted(check) for check in self.checks)

    def problems(self) -> list[str]:
        return [
            f"{check.id}{'' if check.result == FAIL else ' ' + check.result}: {check.detail}"
            for check in self.checks
            if not self.accepted(check)
        ]

    def line(self) -> str:
        if not self.verified:
            return f"not verified: batch {self.batch_id}: " + "; ".join(self.problems())
        score = self.score or {}
        trials = sum(len(child.get("trials") or {}) for child in self.children)
        counts = {
            status: sum(1 for child in self.children if child.get("status") == status)
            for status in ("verified", "lost", "not_started")
        }
        extra = "".join(
            f", {counts[status]} {words}"
            for status, words in (("lost", "lost their runner"), ("not_started", "never started"))
            if counts[status]
        )
        if score.get("n_not_scored") is not None and score.get("score_ppm") is None:
            over = (
                "no task scored; "
                + f"{score['n_not_scored']} not scored"
                + (
                    " ("
                    + ", ".join(f"{k} {v}" for k, v in score["not_scored_causes"].items())
                    + ")"
                    if score.get("not_scored_causes")
                    else ""
                )
            )
        elif score.get("n_not_scored") is not None:
            # Client 0.7.0: the denominator is every task but the
            # not-scored ones, so it holds the tasks not run or cancelled, which count as not
            # resolved; the line says so instead of calling them all scored.
            by_cause = score.get("by_cause") or {}
            unrun = (by_cause.get("not_run") or 0) + (by_cause.get("cancelled") or 0)
            over = (
                f"score {score.get('score_ppm')} ppm over "
                f"{score.get('n_tasks', 0) - score['n_not_scored']} tasks"
                + (f" ({unrun} not run or cancelled, counted as not resolved)" if unrun else "")
                + f"; {score['n_not_scored']} not scored"
                + (
                    " ("
                    + ", ".join(f"{k} {v}" for k, v in score["not_scored_causes"].items())
                    + ")"
                    if score.get("not_scored_causes")
                    else ""
                )
            )
        else:
            over = f"score {score.get('score_ppm')} ppm over the selection"
        return (
            f"verified: batch {self.batch_id}: {counts['verified']} runs verified{extra} "
            f"({trials} tasks' trials), "
            f"{score.get('n_resolved')} of {score.get('n_tasks')} tasks resolved "
            f"({over}); {self.label}; which runs "
            "exist rests on the API's record"
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": REPORT_SCHEMA,
            "result": "verified" if self.verified else "not_verified",
            "batch_id": self.batch_id,
            "line": self.line(),
            "label": self.label,
            "score": self.score,
            "outcomes": self.outcomes,
            "checks": [check.__dict__ for check in self.checks],
            "children": [
                {
                    key: child.get(key)
                    for key in ("index", "run_id", "status", "verified", "problems", "seconds")
                }
                for child in self.children
            ],
            "notes": self.notes,
            "seconds": self.seconds,
            "workers": self.workers,
        }


def result_label(settings: Mapping[str, Any]) -> str:
    if settings.get("agent") == "oracle":
        return REFERENCE
    if (settings.get("boundary") or {}).get("mode") == "shared_vm":
        return NOT_COUNTED
    if settings.get("sandbox_variant") == "openshell":
        return NOT_COUNTED
    return LEADERBOARD


def _catalog_bytes(path: str) -> bytes | None:
    from chutes_sandboxes import verify as v
    from chutes_sandboxes.evidence import read_export

    try:
        return read_export(v.read_bounded(Path(path))).members.get("catalog/sets.json")
    except Exception:  # noqa: BLE001
        return None


def _run_jobs(
    jobs: list[ChildJob], workers: int, verifier: Callable[[ChildJob], dict[str, Any]] | None
) -> list[dict[str, Any]]:
    if verifier is not None or workers <= 1 or len(jobs) <= 1:
        run = verifier or verify_child
        return [run(job) for job in jobs]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(verify_child, jobs))


def pin_for(descriptor: Mapping[str, Any], pins: list[Mapping[str, Any]], index: int) -> dict:
    """The catalog pin child ``index`` runs under: the descriptor's, or the last re-pin (the
    manifest's ``pins``, each from its ``from_index``) at or before ``index``."""
    selection = descriptor["selection"]
    pin = {
        "sequence": selection["catalog"]["sequence"],
        "task_list_sha256": selection["catalog"]["task_list_sha256"],
        "catalog_statement_sha256": descriptor["catalog_statement_sha256"],
    }
    for item in sorted(pins, key=lambda p: p.get("from_index", 0)):
        if isinstance(item.get("from_index"), int) and item["from_index"] <= index:
            pin = {key: item.get(key) for key in pin}
    return pin


def verify_batch(
    directory: Path,
    *,
    trust: Any = None,
    workers: int | None = None,
    client_nonce: str | None = None,
    allow_incomplete: bool = False,
    verifier: Callable[[ChildJob], dict[str, Any]] | None = None,
    catalog_reader: Callable[[str], bytes | None] | None = None,
    qa_pack: Path | None = None,
) -> BatchReport:
    """Check a fetched batch (module docstring). ``trust`` defaults to the ``vms`` set;
    ``verifier`` and ``catalog_reader`` replace the per-run verify and the catalog read (tests);
    ``qa_pack`` is the caller's own pack of a QA batch's configuration (``--qa-pack``): each QA
    run's R9 and B1's item ids."""
    began = time.monotonic()
    if trust is None:
        from chutes_sandboxes.trust import roots

        trust = roots.default_trust()
    workers = max(1, min(MAX_WORKERS, workers or (os.cpu_count() or 1)))
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    report = BatchReport(
        batch_id=str(manifest.get("batch_id")), allow_incomplete=allow_incomplete, workers=workers
    )
    if manifest.get("schema") != br.MANIFEST_SCHEMA:
        report.add("B1", FAIL, f"manifest.json is not {br.MANIFEST_SCHEMA}")
        return report
    descriptor = manifest.get("descriptor")
    try:
        br.check_descriptor(descriptor)
    except br.DescriptorError as exc:
        report.add("B1", FAIL, f"the descriptor is refused: {exc}")
        return report
    digest = br.descriptor_sha256(descriptor)
    settings = descriptor["settings"]
    selection = descriptor["selection"]
    pins = [p for p in manifest.get("pins") or [] if isinstance(p, dict)]
    report.label = result_label(settings)
    rule = descriptor["rerun_rule"]
    tasks = list(manifest.get("tasks") or [])
    children = sorted(manifest.get("children") or [], key=lambda child: child.get("index", -1))

    # B2 (structure first: the jobs follow from it).
    b2: list[str] = []
    indices = [child.get("index") for child in children]
    if indices != list(range(len(children))):
        missing = sorted(
            set(range(max(indices or [0]) + 1)) - set(i for i in indices if isinstance(i, int))
        )
        b2.append(
            f"the runs are not indices 0..{len(children) - 1} with no gap"
            + (f" (missing {', '.join(map(str, missing[:5]))})" if missing else "")
        )
    created_flags = [child.get("state") in CREATED for child in children]
    if any(
        later and not earlier
        for earlier, later in zip(created_flags, created_flags[1:], strict=False)
    ):
        b2.append("a run was created after a lower index that never was")
    files: dict[int, Path] = {}
    runs_dir = directory / "runs"
    for path in sorted(runs_dir.glob("*.tar")) if runs_dir.is_dir() else []:
        found = EXPORT_NAME.fullmatch(path.name)
        if found is None:
            b2.append(f"runs/{path.name} is not <index>-<run_id>.tar")
            continue
        index, run_id = int(found.group(1)), found.group(2)
        child = next((c for c in children if c.get("index") == index), None)
        if child is None or child.get("run_id") != run_id:
            b2.append(
                f"runs/{path.name} is an extra run: the manifest names no run {run_id} at index {index}"
            )
            continue
        files[index] = path
    jobs = []
    for child in children:
        if child.get("state") not in CREATED:
            continue
        if child.get("child_nonce") != br.child_nonce(digest, child["index"]):
            report.add(
                "B3",
                FAIL,
                f"run {child['index']}'s client_nonce is not the descriptor's child nonce",
            )
        export = files.get(child["index"])
        if export is None:
            b2.append(f"run {child['index']} ({child.get('run_id')}) has no export here")
            continue
        jobs.append(
            ChildJob(
                index=child["index"],
                path=str(export),
                run_id=child["run_id"],
                child_nonce=br.child_nonce(digest, child["index"]),
                trust=trust,
                allow_incomplete=allow_incomplete,
                rerun_rule=rule,
                export_sha256=child.get("export_sha256"),
                run_state=child.get("run_state"),
                qa_pack=None if qa_pack is None else str(qa_pack),
            )
        )
    results = {result["index"]: result for result in _run_jobs(jobs, workers, verifier)}
    by_status: dict[str, list[int]] = {"not_started": [], "lost": []}
    for child in children:
        result = results.get(child.get("index"))
        entry = {
            "index": child.get("index"),
            "run_id": child.get("run_id"),
            "kind": child.get("kind"),
        }
        if child.get("state") not in CREATED:
            entry["status"] = "not_created"
        elif result is None:
            entry["status"] = "missing"
        else:
            entry.update(result)
            status = result.get("status") or "not_verified"
            entry["status"] = status
            if result.get("run_id") not in (None, child.get("run_id")):
                b2.append(
                    f"run {child['index']}'s export is run {result.get('run_id')}, not {child.get('run_id')}"
                )
            allowed = LOST_STATES if status == "lost" else NOT_STARTED_STATES
            if status in by_status and (
                child.get("export_sha256") is not None or child.get("run_state") not in allowed
            ):
                # Only the manifest's word makes a run lost or never started.
                status = entry["status"] = "not_verified"
                entry.setdefault("problems", []).append(
                    f"read as {result.get('status')}, but the manifest gives run state "
                    f"{child.get('run_state')} and export_sha256 {child.get('export_sha256')}"
                )
            if result.get("export_sha256") not in (None, child.get("export_sha256")) and (
                child.get("export_sha256") is not None
            ):
                status = entry["status"] = "not_verified"
            if status in by_status:
                by_status[status].append(child["index"])
            elif status != "verified":
                b2.append(
                    f"run {child['index']} is not verified: "
                    + "; ".join(result.get("problems") or [])[:500]
                )
        report.children.append(entry)
    if b2:
        report.add("B2", FAIL, "; ".join(b2))
    else:
        detail = (
            f"runs 0..{len(children) - 1}; every created run's export verifies strictly, or "
            "lost its runner, or never started"
        )
        report.add("B2", PASS, detail)
        if by_status["not_started"]:
            report.add(
                "B2-not-started",
                SERVICE_ASSERTED,
                f"runs {', '.join(map(str, by_status['not_started']))} never started (no runner "
                "TD, no trial): the API's record",
            )
        if by_status["lost"]:
            report.add(
                "B2-lost",
                SERVICE_ASSERTED,
                f"runs {', '.join(map(str, by_status['lost']))} lost their runner (each runner "
                "chain verifies up to where it ends, with no signed close): their tasks count as "
                "not resolved here (a lower bound); that the runner was lost, not its chain cut "
                "short, is the API's record",
            )

    # B1: the descriptor, the catalog and the selection.
    threshold = 1_000_000
    planned: frozenset[str] = frozenset()  # selected tasks whose signed grader entry is ineligible
    first_repin = min(
        (p["from_index"] for p in pins if isinstance(p.get("from_index"), int)), default=None
    )
    sources = [
        c
        for c in report.children
        if c.get("spec") is not None
        and c.get("status") in ("verified", "lost")
        and (first_repin is None or c["index"] < first_repin)
    ]
    qa_set = False  # the signed catalog names the selection's set a QA set
    if manifest.get("descriptor_sha256") != digest:
        report.add("B1", FAIL, "the manifest's descriptor_sha256 is not its descriptor's")
    elif not sources:
        report.add("B1", UNVERIFIABLE, "no run verified, so no signed catalog to resolve from")
    else:
        source = sources[0]
        raw = (catalog_reader or _catalog_bytes)(source["path"])
        problems = []
        if raw is None:
            problems.append(f"run {source['index']}'s export carries no catalog/sets.json")
        else:
            threshold = _threshold(raw, selection["set_id"], threshold)
            qa_set = _set_harness(raw, selection["set_id"]) == "qa"
            resolved: list[str] | None = None
            if qa_set:
                named = settings.get(br.QA_SETTINGS_KEY)
                resolved, why = _resolve_qa(raw, selection, named, qa_pack)
                if why is not None:
                    problems.append(why)
            else:
                try:
                    resolved = br.resolve(selection, raw)
                except br.SelectionError as exc:
                    problems.append(
                        f"the selection does not resolve from the signed catalog: {exc.reason}"
                    )
                planned = _planned_ineligible(raw, selection["set_id"], tasks)
            if resolved is not None and resolved != tasks:
                problems.append(
                    "the selection re-resolved from the signed catalog is not the manifest's task list"
                )
        if (
            br.tasks_sha256(tasks) != descriptor["tasks_sha256"]
            or len(tasks) != descriptor["n_tasks"]
        ):
            problems.append(
                "the manifest's tasks are not the descriptor's tasks_sha256 and n_tasks"
            )
        if source.get("catalog_sequence") not in (None, selection["catalog"]["sequence"]):
            problems.append(
                f"run {source['index']}'s catalog statement is sequence "
                f"{source.get('catalog_sequence')}, not the pinned {selection['catalog']['sequence']}"
            )
        if problems == [NO_PACK]:
            report.add(
                "B1",
                UNVERIFIABLE,
                "a QA batch's selection resolves over its configuration's item ids: pass "
                "--qa-pack DIR, your pack of that configuration (each QA run's R9 needs it too)",
            )
        elif problems:
            report.add("B1", FAIL, "; ".join(p for p in problems if p != NO_PACK))
        else:
            report.add(
                "B1",
                PASS,
                f"descriptor {digest}; the selection re-resolves from the signed catalog (sequence "
                f"{selection['catalog']['sequence']}) to the {len(tasks)} "
                + ("items of your pack of its QA configuration" if qa_set else "tasks"),
            )
    for item in pins:
        report.notes.append(
            f"re-pinned from run {item.get('from_index')} to catalog sequence "
            f"{item.get('sequence')} (task list {item.get('task_list_sha256')}): the API's record "
            "of the owner's confirmation"
        )
    report.notes.append(f"pass threshold {threshold} micros")
    _rest(
        report,
        manifest,
        descriptor,
        digest,
        children,
        threshold,
        client_nonce,
        pins,
        planned,
        qa_set=qa_set,
    )
    report.seconds = round(time.monotonic() - began, 3)
    return report


NO_PACK = "no QA pack"
NO_QA_SETTINGS = (
    "a batch of QA runs names its settings.qa (configuration, pack, samples, sampling, judge): "
    "this descriptor has none"
)


def _set_harness(raw: bytes, set_id: str) -> str | None:
    """The harness the task list names for ``set_id``, or None."""
    try:
        for item in json.loads(raw).get("sets") or []:
            if isinstance(item, dict) and item.get("set_id") == set_id:
                harness = item.get("harness")
                return harness if isinstance(harness, str) else None
    except (ValueError, AttributeError, TypeError):
        pass
    return None


def _resolve_qa(
    raw: bytes, selection: Mapping[str, Any], qa: Any, qa_pack: Path | None
) -> tuple[list[str] | None, str | None]:
    """A QA batch's B1 (shared module revision 6): the selection over its configuration's item ids,
    in the index order of the caller's own pack (``--qa-pack``), by ``batch_rules.resolve_items``.
    The configuration is the descriptor's ``settings.qa``, which a batch of QA runs must name (the
    API writes it for every one; without it nothing would hold the runs' QA settings to one
    another); the pack must be the one the signed catalog pins for it (its ``pack_sha256`` and
    ``index_sha256``, both required). ``(items, None)``, or ``(None, why)``; ``NO_PACK`` without
    a pack."""
    from chutes_sandboxes.qa.pack import PackError, load_pack

    if not isinstance(qa, Mapping) or not isinstance(qa.get("config_id"), str):
        return None, NO_QA_SETTINGS
    try:
        entry = next(
            item
            for item in json.loads(raw).get("sets") or []
            if isinstance(item, dict) and item.get("set_id") == selection["set_id"]
        )
        configs = {c.get("id"): c for c in (entry.get("qa") or {}).get("configs") or []}
    except (StopIteration, ValueError, AttributeError, TypeError):
        return None, "the signed catalog does not list the QA set"
    config = configs.get(qa["config_id"])
    if not isinstance(config, Mapping):
        return None, f"the signed catalog's QA set has no configuration {qa['config_id']!r}"
    if not all(isinstance(config.get(name), str) for name in ("pack_sha256", "index_sha256")):
        return None, f"the signed catalog pins no pack and index for {qa['config_id']}"
    if config.get("pack_sha256") != qa.get("pack_sha256"):
        return None, f"settings.qa's pack is not the signed catalog's for {qa['config_id']}"
    if qa_pack is None:
        return None, NO_PACK
    try:
        pack = load_pack(
            qa_pack,
            expected_pack_sha256=config.get("pack_sha256"),
            expected_index_sha256=config.get("index_sha256"),
        )
    except (PackError, OSError, ValueError, KeyError, TypeError) as exc:
        return None, f"your pack is not the configuration the catalog pins ({exc})"[:300]
    try:
        return br.resolve_items(selection, raw, pack.item_ids), None
    except br.SelectionError as exc:
        return None, (
            f"the selection does not resolve over your pack's item ids from the signed catalog: "
            f"{exc.reason}"
        )


def _threshold(raw: bytes, set_id: str, default: int) -> int:
    try:
        for item in json.loads(raw).get("sets") or []:
            if item.get("set_id") == set_id:
                return int(item.get("pass_threshold_micros", default))
    except (ValueError, AttributeError, TypeError):
        pass
    return default


def _planned_ineligible(raw: bytes, set_id: str, tasks: list[str]) -> frozenset[str]:
    """The selected tasks of ``set_id`` that are not leaderboard-eligible by the signed catalog
    (``raw``, B1's bytes): their grader entry (``catalog.grader_entry``: the listed entry, else the
    ``grading_needs_network`` excluded one) grades through a host that can serve the project's own
    later source (``plans.source_serving_hosts``). Eligibility is
    the task's, as chutes-api's batch view decides it: whether or not a run scored the task."""
    from chutes_sandboxes import catalog, plans

    try:
        sets = json.loads(raw).get("sets") or []
        set_doc = next((s for s in sets if isinstance(s, dict) and s.get("set_id") == set_id), None)
    except (ValueError, AttributeError, TypeError):
        return frozenset()
    out = set()
    for task in tasks:
        entry = catalog.grader_entry(set_doc, task) or {}
        network = entry.get(GRADING_NETWORK)
        if isinstance(network, Mapping) and plans.source_serving_hosts(network.get("hosts")):
            out.add(task)
    return frozenset(out)


RULE_PROBLEMS = ("the rule does not re-run", "under strict one-shot")


def _label_outcomes(
    report: BatchReport,
    outcomes: dict[str, dict[str, Any]],
    appearances: Mapping[str, list[dict[str, Any]]],
    planned: frozenset[str] = frozenset(),
) -> None:
    """The online-grading label on each task's outcome (``grading_network``): the online grading
    of the trial that scored it, as ``python -m chutes_sandboxes.verify`` labels it (``{label,
    hosts, reason, plan_sha256, leaderboard_eligible, ineligible_reason}``), or null (offline
    grading, or no run scored the task); and the outcome's ``leaderboard_eligible`` (false when
    its label is not, or when the task is in ``planned``, its signed grader entry's ineligibility,
    scored or not). A note per set of hosts names its tasks; a batch labelled leaderboard-eligible
    with such a task is "not counted for leaderboard claims", as a shared_vm batch is."""
    from chutes_sandboxes import verify as v

    online: dict[str, list[str]] = {}
    ineligible: list[str] = []
    for task, outcome in outcomes.items():
        row = next((r for r in appearances.get(task) or [] if r["index"] == outcome["index"]), None)
        label = None if row is None or row["trial"] is None else row.get(GRADING_NETWORK)
        outcome[GRADING_NETWORK] = label
        outcome["leaderboard_eligible"] = task not in planned and (
            not isinstance(label, dict) or label.get("leaderboard_eligible") is not False
        )
        if not outcome["leaderboard_eligible"]:
            ineligible.append(task)
        if label:
            online.setdefault(v.grading_network_text(label), []).append(task)
    if (ineligible or planned) and report.label == LEADERBOARD:
        report.label = NOT_COUNTED
    unlabelled = sorted(
        task
        for task in planned
        if not isinstance((outcomes.get(task) or {}).get(GRADING_NETWORK), dict)
        or (outcomes.get(task) or {})[GRADING_NETWORK].get("leaderboard_eligible") is not False
    )
    if unlabelled:
        more = f" and {len(unlabelled) - 5} more" if len(unlabelled) > 5 else ""
        report.notes.append(
            f"{len(unlabelled)} task{'s' if len(unlabelled) != 1 else ''} "
            f"({', '.join(unlabelled[:5])}{more}) not leaderboard-eligible by the signed catalog: "
            "a grading host can serve the project's own later source"
        )
    for text, tasks in sorted(online.items()):
        names = sorted(tasks)
        more = f" and {len(names) - 5} more" if len(names) > 5 else ""
        report.notes.append(
            f"{text}: {len(names)} task{'s' if len(names) != 1 else ''} "
            f"({', '.join(names[:5])}{more}); their grades can depend on those hosts"
        )


def _rest(
    report,
    manifest,
    descriptor,
    digest,
    children,
    threshold,
    client_nonce,
    pins,
    planned=frozenset(),
    *,
    qa_set: bool = False,
) -> None:
    """B3-B8 over the children's results. ``qa_set``: B1 read the selection's set as a QA set in
    the signed catalog."""
    settings, selection = descriptor["settings"], descriptor["selection"]
    tasks = list(manifest.get("tasks") or [])
    by_index = {child["index"]: child for child in report.children}
    # B3
    b3 = [check.detail for check in report.checks if check.id == "B3"]
    report.checks = [check for check in report.checks if check.id != "B3"]
    builds = set()
    started = [
        (by_index.get(child["index"]) or {}).get("spec")
        for child in children
        if (by_index.get(child["index"]) or {}).get("status") in ("verified", "lost")
    ]
    # A batch of QA runs (the catalog's QA set, or a run signing a QA block) names its
    # settings.qa, and every run's QA settings are those (below).
    qa_batch = qa_set or any(isinstance(s, dict) and s.get("qa") is not None for s in started)
    if qa_batch and br.QA_SETTINGS_KEY not in settings:
        b3.append(NO_QA_SETTINGS)
    for child in children:
        entry = by_index.get(child["index"]) or {}
        spec = entry.get("spec")
        if spec is None or entry.get("status") not in ("verified", "lost"):
            continue
        index = child["index"]
        pin = pin_for(descriptor, pins, index)
        if spec["client_nonce"] != br.child_nonce(digest, index):
            b3.append(f"run {index}'s signed client_nonce is not its child nonce")
        if spec["tasks"] != list(child.get("tasks") or []):
            b3.append(f"run {index}'s signed tasks are not the manifest's")
        for key in (
            "agent",
            "model",
            "egress_allow_sha256",
            "tee_requested",
            "boundary",
            "sandbox_variant",
            "candidate_catalog_sha256",
        ):
            if spec[key] != settings[key]:
                b3.append(f"run {index}'s signed {key} is not the descriptor's")
        if spec["set_id"] != selection["set_id"]:
            b3.append(f"run {index}'s signed set is not the selection's")
        # Shared module revision 6: a child's attempts are its batch rule's, never an in-run re-run
        # rule; a QA batch's settings.qa is each child's own (``batch_rules.qa_settings``).
        if spec.get("trial_rerun_rule") is not None:
            b3.append(
                f"run {index}'s signed spec carries trial_rerun_rule "
                f"{spec['trial_rerun_rule']!r}: a batch run's re-runs are its batch's rule's"
            )
        if br.QA_SETTINGS_KEY in settings and spec.get("qa") != settings[br.QA_SETTINGS_KEY]:
            b3.append(
                f"run {index}'s signed QA configuration, pack, samples, sampling and judge are not "
                "the descriptor's settings.qa"
            )
        if spec["catalog_statement_sha256"] != pin["catalog_statement_sha256"]:
            b3.append(f"run {index}'s catalog statement is not its pin's")
        if settings["agent"] != "oracle" and spec["catalog_sha256"] != pin["task_list_sha256"]:
            b3.append(f"run {index}'s signed task list is not its pin's")
        if entry.get("catalog_sequence") not in (None, pin["sequence"]):
            b3.append(f"run {index}'s catalog statement is not sequence {pin['sequence']}")
        builds.add(json.dumps(entry.get("runner_build") or {}, sort_keys=True))
    if len(builds) > 1:
        report.notes.append(f"settings split: the runs ran on {len(builds)} runner builds")
    report.add(
        "B3",
        FAIL if b3 else PASS,
        "; ".join(b3[:10])
        if b3
        else "every started run's signed spec carries its child nonce and the descriptor's settings",
    )

    # B4 and B5
    selected = set(tasks)
    appearances: dict[str, list[dict[str, Any]]] = {}
    outside = []
    for child in children:
        if child.get("state") not in CREATED:
            continue
        entry = by_index.get(child["index"]) or {}
        found = entry.get("trials") or {}
        for task in child.get("tasks") or []:
            if task not in selected:
                outside.append(task)
                continue
            got = found.get(task)
            appearances.setdefault(task, []).append(
                {
                    "index": child["index"],
                    "kind": child.get("kind"),
                    "trial": None if got is None else got["trial"],
                    "started": got is not None,
                    "rerun_ok": bool(got and got["rerun_ok"]),
                    "lost": entry.get("status") == "lost",
                    "rerun_kind": None if got is None else got.get("rerun_kind"),
                    GRADING_NETWORK: None if got is None else got.get(GRADING_NETWORK),
                }
            )
    b4 = [f"tasks outside the selection: {', '.join(sorted(set(outside))[:5])}"] if outside else []
    b5: list[str] = []
    asserted: list[str] = []
    for task, rows in appearances.items():
        problem = br.check_appearances(rows, descriptor["rerun_rule"])
        if problem is not None:
            (b5 if any(word in problem for word in RULE_PROBLEMS) else b4).append(
                f"{task}: {problem}"
            )
            continue
        for previous, current in zip(rows, rows[1:], strict=False):
            if (
                current["kind"] == br.CHILD_RERUN
                and previous["lost"]
                and previous["rerun_kind"] == "runner_lost"
            ):
                asserted.append(f"{task} (run {current['index']})")
    report.add(
        "B4",
        FAIL if b4 else PASS,
        "; ".join(b4[:10])
        if b4
        else "each task in one first run, resubmitted only where no signed trial opened it, re-run "
        "at most once",
    )
    report.add(
        "B5",
        FAIL if b5 else PASS,
        "; ".join(b5[:10])
        if b5
        else f"every re-run follows a trial the runner signed that the {descriptor['rerun_rule']} "
        "rule re-runs",
    )
    if asserted and not b5:
        report.add(
            "B5-lost",
            SERVICE_ASSERTED,
            "re-runs after a trial a lost runner opened and never finished: "
            + ", ".join(asserted[:10])
            + "; that the chain ended there is the API's record",
        )

    # B6
    rule = descriptor["rerun_rule"]
    outcomes = {task: br.task_outcome(rows, threshold, rule) for task, rows in appearances.items()}
    _label_outcomes(report, outcomes, appearances, planned)
    report.outcomes = outcomes
    report.score = br.score(outcomes, tasks, rule)
    lost_scored = {
        task
        for task, rows in appearances.items()
        if any(row["lost"] for row in rows)
        and (
            outcomes[task]["index"] is None
            or by_index[outcomes[task]["index"]].get("status") == "lost"
        )
    }
    b6 = []
    for row in manifest.get("results") or []:
        if row.get("state") != "final" or row.get("task_id") in lost_scored:
            continue
        mine = outcomes.get(row.get("task_id")) or br.task_outcome([], threshold, rule)
        if (row.get("cause"), bool(row.get("resolved"))) != (mine["cause"], mine["resolved"]):
            b6.append(
                f"{row.get('task_id')}: the API says {row.get('cause')}, the evidence {mine['cause']}"
            )
        elif rule == br.RERUN_THREE and row.get("not_scored_cause") != mine["not_scored_cause"]:
            b6.append(
                f"{row.get('task_id')}: the API says not scored for "
                f"{row.get('not_scored_cause')}, the evidence {mine['not_scored_cause']}"
            )
    if lost_scored:
        report.notes.append(
            f"{len(lost_scored)} tasks are scored by a run that lost its runner: "
            + (
                "not scored here (a platform fault), whatever the API states"
                if rule == br.RERUN_THREE
                else "not resolved here, whatever the API states (a lower bound)"
            )
        )
    if manifest.get("state") not in ("completed", "stopped"):
        report.notes.append("the batch has not ended: its score is provisional")
    if report.score.get("incomplete"):
        by_cause = report.score["by_cause"]
        parts = [
            f"{count} task{'' if count == 1 else 's'} {words}"
            for count, words in (
                (
                    report.score["n_not_scored"],
                    "not scored (no verifier verdict, for a cause outside the model's work; left "
                    "out of the score)",
                ),
                (by_cause["not_run"], "not run (counted as not resolved)"),
                (by_cause["cancelled"], "cancelled (counted as not resolved)"),
            )
            if count
        ]
        report.notes.append("the batch is incomplete: " + "; ".join(parts))
    report.add(
        "B6",
        FAIL if b6 else PASS,
        "; ".join(b6[:10])
        if b6
        else f"{report.score['n_resolved']} of {report.score['n_tasks']} resolved over the "
        "selection; the API's results agree",
    )
    # B7: each run's signed boundary against the settings' label (the online-grading exception
    # has already moved a batch with such a task to NOT_COUNTED, ``_label_outcomes``).
    b7 = [
        f"run {entry['index']} is not leaderboard eligible"
        for entry in report.children
        if entry.get("spec") is not None
        and entry.get("leaderboard") is False
        and result_label(settings) == LEADERBOARD
    ]
    report.add("B7", FAIL if b7 else PASS, "; ".join(b7) if b7 else f"label: {report.label}")
    # B8
    if client_nonce is not None:
        carried = descriptor["client_nonce"] == client_nonce
        report.add(
            "B8",
            PASS if carried else FAIL,
            "the descriptor carries your client_nonce"
            if carried
            else "the descriptor does not carry your client_nonce",
        )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROG, description="Verify a fetched batch offline.")
    parser.add_argument("directory")
    parser.add_argument("--workers", type=int, default=None)
    parser.add_argument("--environment", default="vms")
    parser.add_argument("--provenance-key", action="append", default=[])
    parser.add_argument("--catalog-key", action="append", default=[])
    parser.add_argument("--receipt-key", action="append", default=[])
    parser.add_argument("--client-nonce")
    parser.add_argument("--allow-incomplete", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--qa-pack",
        help="a QA batch: your own pack of its configuration (each run's R9 and B1's item ids)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    from chutes_sandboxes import verify as v

    args = _parser().parse_args(argv)
    try:
        trust = v.trust_from_args(args)
    except Exception as exc:  # noqa: BLE001
        print(f"{PROG}: {exc}", file=sys.stderr)
        return 2
    if args.client_nonce is not None and not br.CLIENT_NONCE.fullmatch(args.client_nonce):
        print(f"{PROG}: --client-nonce is 32 to 128 lowercase hex characters", file=sys.stderr)
        return 2
    directory = Path(args.directory)
    if not (directory / "manifest.json").is_file():
        print(f"{PROG}: {directory} holds no manifest.json", file=sys.stderr)
        return 2
    report = verify_batch(
        directory,
        trust=trust,
        workers=args.workers,
        client_nonce=args.client_nonce,
        allow_incomplete=args.allow_incomplete,
        qa_pack=Path(args.qa_pack) if args.qa_pack else None,
    )
    if args.json:
        print(json.dumps(report.to_json(), indent=1, sort_keys=True))
    else:
        print(v.printable(report.line()))
        for note in report.notes:
            print(v.printable(f"  note: {note}"))
    return 0 if report.verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
