"""The benchmark driver: whole benchmarks as hosted model runs.

The runs are staged: a pilot (every listed TB2 task and 50 stratified SWE-bench Verified tasks), a
checkpoint, then the rest. This tool submits those runs one at a time and records them. It
adds no secret, spend or route: it calls only ``GET /v1/sets``, ``POST /v1/runs``, ``GET
/v1/runs/{id}`` and ``GET /v1/runs/{id}/evidence``, and never sends a model key.

    python tools/b1_driver.py run --stage <label> --set <set_id> \\
        --select all | pilot --seed <int> [--pilot-size 50] | rest | tasks --tasks <t1,t2,...> \\
        --runner-record <record.json> --runner-record-sha256 <sha> \\
        --model-provider <provider> --model-name <model> \\
        --api-url <origin> --password-file <path> --ledger <ledger.jsonl> \\
        [--ca-bundle <pem>] [--poll-seconds 30] [--busy-seconds 60] [--usd-per-day <usd>]
    python tools/b1_driver.py checkpoint --ledger <ledger.jsonl> [--stage <label>] [--set <id>]

- **Selection.** The pool is the set's listed tasks (``GET /v1/sets``; the set must be
  ``listed``) that the runner build record carries; a listed task the record does not carry
  cannot run and is recorded as ``not_in_runner_record``. ``all`` takes the pool in listed
  order; ``tasks`` the given ones; ``rest`` the pool less every task an earlier ``selection``
  line of the ledger chose for the set; ``pilot`` the stratified SWE pilot: the strata are the
  repositories (``<owner>__<repo>`` of ``<owner>__<repo>-<number>``), each gets at least one
  task when the size allows and the rest of the size in proportion to its pool (largest
  remainder), and within a stratum the tasks with the smallest ``sha256("<seed>\\n<task_id>")``
  are taken. The seed, the strata (pool count and chosen tasks) and the list's sha256 (the
  canonical JSON array of the chosen ids, sorted) are recorded.
- **Sizing.** Each run is the longest prefix of what is pending whose ``W`` is at most the
  runner TD's lifetime, at most 20 tasks: ``budgets.split_runs`` over the runner build
  record's ``tasks[]`` entries and ``phase_budgets``, each run at the default ``p`` the sandbox
  API gives a run that names none, ``min(budgets.parallel_trials(...), its tasks)`` for the
  harness's model agent (6). No run size or ``W`` is stated here.
- **Submission.** One run at a time: ``POST /v1/runs {set_id, tasks, model {provider, name},
  client_nonce}`` (the set's ``recommended_allow``; no key). ``409 runner_busy`` (another run holds
  the slot) waits ``--busy-seconds`` and submits again under a new ``Idempotency-Key``, since a
  definitive refusal created nothing. A transport failure, or a refusal after an attempt whose reply
  was lost, may have created the run: the same key is resent, so the API returns that run instead of
  creating a second. Any other refusal ends the invocation (exit 1); a
  ``worst_case_exceeds_lifetime`` refusal means the API's ``W`` and ``budgets.py`` disagree (S-27).
- **Outcomes.** Once the run is terminal its SL-20 export is read and accepted only through the
  shared evaluator (``evidence.verify_export``); it must be the run submitted (its id; the
  request's ``client_nonce`` in the spec and the signed manifest; the request's set, tasks,
  provider and model; the model agent and the runner record sized with). A task's outcome is the
  sandbox API's decided class of its last attempt, or ``not_started``. ``platform_fault`` and
  ``not_started`` are queued once into a later run; a second time they stand. ``failed``,
  ``completed`` and ``cancelled`` are never queued.
- **Stops (exit 3).** S-19: the runner chain is not complete to its signed close. S-3: any
  J1-J11 rule fails (the API's ``runner_unbound``). S-25: a trial decided ``platform_fault`` with
  ``run_deadline`` that the shared ``established_cut`` does not establish, or a cut trial
  decided ``completed`` or ``failed``. A cancelled run, an export that cannot be fetched or
  verified, or one that is not the run submitted also stops the invocation. Nothing further is
  submitted after a stop.
- **Figures (the checkpoint's).** Per run, from the verified export: the
  ``input_unverified`` uploads and unproven retries (attempts whose J10 is ``unproven``),
  the ``allocation_unverified`` creates, and the runner-chain record count per trial
  (a record counts for the trial it names, an outcome for its accept's trial). They are printed
  after each run and, summed over the ledger, by ``checkpoint``.
- **Ledger.** ``--ledger`` is appended to, never rewritten: one ``chutes.sandbox-b1-ledger.v1``
  JSON line per event (``selection``, ``submitted``, ``run``, ``refused``, ``stop``). A ``run``
  line carries ``run_id``, the tasks, the class counts and a cost line: the wall time, ``W``,
  the model calls and tokens from the verified chat records, the sandbox TDs, and, with
  ``--usd-per-day``, the standing cost of the wall time at that rate.
- **Credential.** The password is read from ``--password-file`` into a holder of this process
  only; the environment's ``CHUTES_SANDBOX_TOKEN`` is never read. It is in no request body,
  ledger line or output.

Exit status 0; 1 refused (locally or by the API); 2 bad arguments; 3 stopped.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import json
import os
import re
import statistics
import sys
import time
import uuid
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

import httpx

ROOT = Path(__file__).resolve().parents[1]
for _path in ("src", "runners"):
    if str(ROOT / _path) not in sys.path:
        sys.path.insert(0, str(ROOT / _path))

from chutes_sandboxes_runner import budgets  # noqa: E402
from chutes_sandboxes_runner import sandbox_session as ss  # noqa: E402
from chutes_sandboxes_runner.evidence import (  # noqa: E402
    EvidenceError,
    TrialEvidence,
    VerifiedRun,
    read_export,
    verify_export,
)

from chutes_sandboxes.canonical import canonical_bytes, canonical_sha256  # noqa: E402
from chutes_sandboxes.client import ApiError, SandboxClient, TransportFailure  # noqa: E402
from chutes_sandboxes.credentials import BearerUnavailable, CredentialHolder  # noqa: E402

LEDGER_SCHEMA = "chutes.sandbox-b1-ledger.v1"
SELECT_MODES = ("all", "pilot", "rest", "tasks")
PILOT_SIZE = 50  # the pilot's stratified SWE tasks
TERMINAL_RUN_STATES = ("completed", "failed", "cancelled")
# The sandbox API's finishing phases (the seeding tool's set). A terminal run's export is fetched
# only after it leaves them, so the runner's close is stored and the run retired.
FINISHING_PHASES = ("manifest_stored", "close_requested", "collecting", "close_stored")
RETIRE_WAIT_SECONDS = 1200
# A run the API failed ``runner_unavailable`` before any runner claimed it (no runner, never
# started, no trial) ran nothing, so it has no evidence to verify: its tasks are ``not_started``
# (queued once), and the next submission waits for the runner role to be free.
RUNNER_FREE_WAIT_SECONDS = 1800
ZERO_FIGURES = {
    "allocation_unverified": 0,
    "allocation_unverified_trials": [],
    "input_unverified": 0,
    "input_unverified_trials": [],
    "run_records": 0,
    "trial_records": {},
    "unproven_retries": [],
}
NOT_STARTED = "not_started"
CLASSES = (*ss.TRIAL_CLASSES, NOT_STARTED)
QUEUED_ONCE = ("platform_fault", NOT_STARTED)
EXIT_OK, EXIT_REFUSED, EXIT_STOP = 0, 1, 3  # argparse exits 2 on bad arguments
SUBMIT_TRANSPORT_RETRIES = 20  # resends of one submission under its key before stopping
POLL_FAILURES = 60  # consecutive failed reads of a run before stopping
STAGE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
SWE_ID = re.compile(r"^(?P<stratum>[A-Za-z0-9_.-]+__[A-Za-z0-9_.-]+)-(?P<number>[0-9]+)$")


class Refused(Exception):
    """A refusal, local or the API's: ``code`` and a reason. Nothing further is submitted."""

    def __init__(self, code: str, reason: str = "") -> None:
        super().__init__(f"{code}: {reason}" if reason else code)
        self.code, self.reason = code, reason


class Stop(Exception):
    """A stop rule (or an export the driver cannot accept): ``rule`` and a reason."""

    def __init__(self, rule: str, reason: str, run_id: str | None = None) -> None:
        super().__init__(f"{rule}: {reason}")
        self.rule, self.reason, self.run_id = rule, reason, run_id


def utc_now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


# ------------------------------------------------------------------------------- ledger


class Ledger:
    """The append-only JSONL ledger: every line is written once, flushed and synced; earlier
    lines are never rewritten."""

    def __init__(self, path: Path, *, now: Callable[[], str] = utc_now) -> None:
        self.path, self._now = path, now

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = []
        for number, text in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                line = json.loads(text)
            except ValueError:
                raise Refused("ledger_unreadable", f"line {number} is not JSON") from None
            if not isinstance(line, dict) or line.get("schema") != LEDGER_SCHEMA:
                raise Refused("ledger_unreadable", f"line {number} is not a {LEDGER_SCHEMA} line")
            lines.append(line)
        return lines

    def append(self, kind: str, **fields: Any) -> dict[str, Any]:
        line = {"schema": LEDGER_SCHEMA, "kind": kind, "at": self._now(), **fields}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(line, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return line


# ---------------------------------------------------------------------------- selection


def stratum(task_id: str) -> str:
    """A SWE-bench Verified task's repository, ``<owner>__<repo>``."""
    match = SWE_ID.match(task_id)
    if match is None:
        raise Refused("not_stratifiable", f"{task_id!r} is not <owner>__<repo>-<number>")
    return match.group("stratum")


def allocate(pool: Mapping[str, int], size: int) -> dict[str, int]:
    """``size`` split over the strata: one each when ``size`` allows, the remainder in proportion
    to what each has left (largest remainder, ties by stratum name). Exact integer arithmetic."""
    total = sum(pool.values())
    if not 1 <= size <= total:
        raise Refused("pilot_size", f"the pilot size {size} is not within 1-{total}")
    base = dict.fromkeys(pool, 1 if size >= len(pool) else 0)
    left = {name: count - base[name] for name, count in pool.items()}
    remaining, weight = size - sum(base.values()), sum(left.values())
    shares = {
        name: divmod(remaining * count, weight) if weight else (0, 0)
        for name, count in left.items()
    }
    out = {name: base[name] + shares[name][0] for name in pool}
    short = size - sum(out.values())
    for name in sorted(pool, key=lambda n: (-shares[n][1], n))[:short]:
        out[name] += 1
    return out


def pilot_rank(seed: int, task_id: str) -> str:
    return hashlib.sha256(f"{seed}\n{task_id}".encode()).hexdigest()


def list_sha256(task_ids: Iterable[str]) -> str:
    """The sha256 of the canonical JSON array of the ids, sorted."""
    return hashlib.sha256(canonical_bytes(sorted(task_ids))).hexdigest()


def stratified_pilot(task_ids: Sequence[str], size: int, seed: int) -> dict[str, Any]:
    """The stratified SWE pilot of ``size`` tasks from ``task_ids`` (order does not matter)."""
    strata: dict[str, list[str]] = {}
    for task_id in sorted(set(task_ids)):
        strata.setdefault(stratum(task_id), []).append(task_id)
    counts = allocate({name: len(ids) for name, ids in strata.items()}, size)
    chosen = {
        name: sorted(sorted(ids, key=lambda t: (pilot_rank(seed, t), t))[: counts[name]])
        for name, ids in sorted(strata.items())
    }
    tasks = sorted(t for ids in chosen.values() for t in ids)
    return {
        "mode": "pilot",
        "seed": seed,
        "size": size,
        "strata": {
            name: {"pool": len(strata[name]), "chosen": chosen[name]} for name in sorted(strata)
        },
        "list_sha256": list_sha256(tasks),
        "tasks": tasks,
    }


def earlier_selections(lines: Iterable[Mapping[str, Any]], set_id: str) -> set[str]:
    return {
        str(task)
        for line in lines
        if line.get("kind") == "selection" and line.get("set_id") == set_id
        for task in line.get("tasks") or []
    }


def select(
    mode: str,
    pool: Sequence[str],
    *,
    seed: int | None = None,
    size: int = PILOT_SIZE,
    tasks: Sequence[str] = (),
    earlier: Iterable[str] = (),
) -> dict[str, Any]:
    """The selection document (``tasks`` in run order) for ``mode`` over ``pool``."""
    if mode == "pilot":
        if seed is None:
            raise Refused("seed_required", "--select pilot needs --seed")
        return stratified_pilot(pool, size, seed)
    if mode == "all":
        chosen = list(pool)
    elif mode == "tasks":
        unknown = [t for t in tasks if t not in pool]
        if unknown:
            raise Refused("task_not_selectable", f"{', '.join(unknown[:4])} not in the pool")
        chosen = list(dict.fromkeys(tasks))
    elif mode == "rest":
        done = set(earlier)
        chosen = [t for t in pool if t not in done]
    else:
        raise Refused("select_mode", f"unknown selection mode {mode!r}")
    if not chosen:
        raise Refused("nothing_selected", f"--select {mode} selects no task")
    return {"mode": mode, "list_sha256": list_sha256(chosen), "tasks": chosen}


# ------------------------------------------------------------------------------- sizing


def record_entries(record: Mapping[str, Any], set_id: str) -> dict[str, dict[str, Any]]:
    """The runner build record's ``tasks[]`` entries of ``set_id`` by task id."""
    return {
        str(entry.get("task_id")): dict(entry)
        for entry in record.get("tasks") or []
        if isinstance(entry, Mapping) and entry.get("set_id") == set_id
    }


@dataclass(frozen=True)
class Sizing:
    harness: str
    grading_mode: str
    phases: dict[str, int]
    entries: dict[str, dict[str, Any]]

    @property
    def agent(self) -> str:
        return budgets.MODEL_AGENTS[self.harness]

    def split(self, tasks: Sequence[str]) -> list[list[str]]:
        try:
            runs = budgets.split_runs(
                [self.entries[t] for t in tasks],
                agent=self.agent,
                harness=self.harness,
                grading_mode=self.grading_mode,
                phases=self.phases,
            )
        except budgets.BudgetError as exc:
            raise Refused("run_over_bound", str(exc)) from None
        return [[tasks[i] for i in run] for run in runs]

    def worst_case(self, tasks: Sequence[str]) -> int:
        return budgets.run_bound(
            [self.entries[t] for t in tasks],
            agent=self.agent,
            harness=self.harness,
            grading_mode=self.grading_mode,
            phases=self.phases,
        ).worst_case_seconds


def make_sizing(record: Mapping[str, Any], set_doc: Mapping[str, Any]) -> Sizing:
    harness = str(set_doc.get("harness"))
    grading_mode = str((set_doc.get("grading") or {}).get("mode"))
    if record.get("harness") != harness:
        raise Refused(
            "runner_record_mismatch",
            f"the runner record is for {record.get('harness')!r}, the set is {harness!r}",
        )
    try:
        phases = budgets.check_phases(record.get("phase_budgets") or {})
        budgets.parallel_trials(budgets.MODEL_AGENTS.get(harness, ""), harness, grading_mode)
    except budgets.BudgetError as exc:
        raise Refused("runner_record_invalid", str(exc)) from None
    return Sizing(harness, grading_mode, phases, record_entries(record, str(set_doc["set_id"])))


# ------------------------------------------------------------------------------ figures


def trial_record_counts(records: Sequence[Mapping[str, Any]]) -> tuple[dict[str, int], int]:
    """The runner chain's verified records per trial (a record naming ``trial_id``, an
    outcome by its accept's ``call_id``), and the run-level rest."""
    call_trial: dict[str, Any] = {}
    counts: Counter[str] = Counter()
    run_level = 0
    for record in records:
        data = record.get("data") if isinstance(record.get("data"), Mapping) else {}
        assert isinstance(data, Mapping)
        trial_id = data.get("trial_id")
        call_id = data.get("call_id")
        if record.get("stage") == "accept" and isinstance(call_id, str):
            call_trial[call_id] = trial_id
        elif not isinstance(trial_id, str) and isinstance(call_id, str):
            trial_id = call_trial.get(call_id)
        if isinstance(trial_id, str):
            counts[trial_id] += 1
        else:
            run_level += 1
    return dict(sorted(counts.items())), run_level


def run_figures(run: VerifiedRun) -> dict[str, Any]:
    report = run.report
    per_trial, run_level = trial_record_counts(run.records)
    uploads = list(report.get("input_unverified") or [])
    creates = list(report.get("allocation_unverified") or [])
    return {
        "input_unverified": len(uploads),
        "input_unverified_trials": sorted({str(i.get("trial_id")) for i in uploads}),
        "unproven_retries": sorted(str(t) for t in report.get("unproven_retries") or []),
        "allocation_unverified": len(creates),
        "allocation_unverified_trials": sorted({str(i.get("trial_id")) for i in creates}),
        "trial_records": per_trial,
        "run_records": run_level,
    }


def cost_line(
    run: VerifiedRun,
    trials: Iterable[str],
    *,
    wall_seconds: float,
    worst_case_seconds: int,
    usd_per_day: float | None,
) -> dict[str, Any]:
    calls = failed = prompt = completion = 0
    for trial_id in trials:
        aggregate = ss.model_calls_aggregate(run.records, trial_id)
        calls += aggregate["calls"]
        failed += aggregate["failed_calls"]
        prompt += aggregate["prompt_tokens"]
        completion += aggregate["completion_tokens"]
    wall = int(round(wall_seconds))
    return {
        "wall_seconds": wall,
        "worst_case_seconds": worst_case_seconds,
        "model_calls": calls,
        "failed_model_calls": failed,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "sandbox_tds": len(run.view.get("sandboxes") or {}),
        "usd_per_day": usd_per_day,
        "standing_usd": None if usd_per_day is None else round(wall / 86400 * usd_per_day, 2),
    }


def deadline_violations(trials: Mapping[str, TrialEvidence]) -> list[str]:
    """S-25 over the sandbox API's decisions: a ``platform_fault``/``run_deadline`` trial the shared
    ``established_cut`` does not establish, or a cut trial that was scored."""
    out = []
    for trial_id, trial in trials.items():
        cut_code = "run_deadline" in (trial.decided.get("detail_codes") or [])
        if trial.decided_class == "platform_fault" and cut_code and not trial.deadline_cut:
            out.append(f"{trial_id} is platform_fault/run_deadline without an established cut")
        if trial.deadline_cut and trial.decided_class in ("completed", "failed"):
            out.append(f"{trial_id} was cut and decided {trial.decided_class}")
    return out


def final_classes(trials: Mapping[str, TrialEvidence], tasks: Sequence[str]) -> dict[str, str]:
    """Each submitted task's outcome: the API's class of its last attempt, or ``not_started``."""
    last: dict[str, TrialEvidence] = {}
    for trial in trials.values():
        if trial.task_id not in last or trial.attempt > last[trial.task_id].attempt:
            last[trial.task_id] = trial
    return {task: str(last[task].decided_class) if task in last else NOT_STARTED for task in tasks}


def counts(values: Iterable[str]) -> dict[str, int]:
    tally = Counter(values)
    return {name: tally[name] for name in CLASSES if tally[name]}


# ---------------------------------------------------------------------------- reporting


def run_text(line: Mapping[str, Any]) -> list[str]:
    figures = line["figures"]
    classes = ", ".join(f"{k} {v}" for k, v in line["classes"].items()) or "none"
    records = ", ".join(f"{t} {n}" for t, n in figures["trial_records"].items()) or "none"
    out = [
        f"run {line['run_id']} ({len(line['tasks'])} tasks): {classes}",
        f"  requeued: {', '.join(line['requeued']) or 'none'}; "
        f"stand after a second fault: {', '.join(line['exhausted']) or 'none'}",
        f"  input_unverified uploads {figures['input_unverified']}, "
        f"unproven retries {len(figures['unproven_retries'])}; "
        f"allocation_unverified creates {figures['allocation_unverified']}",
        f"  runner records per trial: {records} (run level {figures['run_records']})",
    ]
    return out


def checkpoint_text(
    lines: Sequence[Mapping[str, Any]], *, stage: str | None = None, set_id: str | None = None
) -> list[str]:
    """The checkpoint figures summed over the ledger's ``run`` lines."""
    runs = [
        line
        for line in lines
        if line.get("kind") == "run"
        and (stage is None or line.get("stage") == stage)
        and (set_id is None or line.get("set_id") == set_id)
    ]
    final: dict[tuple[str, str], str] = {}
    for line in runs:
        for task, cls in (line.get("final") or {}).items():
            final[(str(line["set_id"]), str(task))] = str(cls)
    per_trial = [n for line in runs for n in line["figures"]["trial_records"].values()]
    trials = sum(sum(line["trial_classes"].values()) for line in runs)
    uploads = sum(line["figures"]["input_unverified"] for line in runs)
    upload_trials = sum(len(line["figures"]["input_unverified_trials"]) for line in runs)
    unproven = sum(len(line["figures"]["unproven_retries"]) for line in runs)
    creates = sum(line["figures"]["allocation_unverified"] for line in runs)
    create_trials = sum(len(line["figures"]["allocation_unverified_trials"]) for line in runs)
    cost = {
        key: sum(line["cost"][key] for line in runs)
        for key in ("wall_seconds", "model_calls", "prompt_tokens", "completion_tokens")
    }
    standing = [line["cost"]["standing_usd"] for line in runs]
    scope = ", ".join(
        part
        for part in (f"stage {stage}" if stage else "", f"set {set_id}" if set_id else "")
        if part
    )
    out = [
        f"checkpoint{f' ({scope})' if scope else ''}: {len(runs)} runs, {trials} trials, "
        f"{len(final)} tasks",
        "  final task outcomes: "
        + (", ".join(f"{k} {v}" for k, v in counts(final.values()).items()) or "none"),
        f"  input_unverified uploads {uploads} (trials {upload_trials}); "
        f"unproven retries {unproven}",
        f"  allocation_unverified creates {creates} (trials {create_trials})",
    ]
    if per_trial:
        out.append(
            f"  runner records per trial: min {min(per_trial)}, median "
            f"{statistics.median(per_trial):g}, max {max(per_trial)} ({len(per_trial)} trials)"
        )
    else:
        out.append("  runner records per trial: no trials")
    usd = (
        f"{sum(standing):.2f}"
        if standing and all(isinstance(value, (int, float)) for value in standing)
        else "not computed"
    )
    out.append(
        f"  cost: wall {cost['wall_seconds']} s, model calls {cost['model_calls']}, tokens "
        f"{cost['prompt_tokens']} in / {cost['completion_tokens']} out, standing USD {usd}"
    )
    return out


# ------------------------------------------------------------------------------- driver


def decoded(response: httpx.Response) -> dict[str, Any]:
    try:
        doc = response.json()
    except ValueError:
        raise TransportFailure("reply unusable", sent=True) from None
    if not isinstance(doc, dict):
        raise TransportFailure("reply unusable", sent=True)
    return doc


@dataclass
class Driver:
    client: SandboxClient
    ledger: Ledger
    stage: str
    set_id: str
    sizing: Sizing
    record_sha256: str
    provider: str
    model: str
    out: TextIO = sys.stdout
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    clock: Callable[[], float] = time.monotonic
    poll_seconds: float = 30.0
    busy_seconds: float = 60.0
    usd_per_day: float | None = None
    queued: set[str] = field(default_factory=set)  # tasks already queued once
    run_lines: list[dict[str, Any]] = field(default_factory=list)
    new_nonce: Callable[[], str] = lambda: uuid.uuid4().hex  # a fresh client_nonce per run

    def say(self, text: str) -> None:
        print(text, file=self.out, flush=True)

    def request_body(self, tasks: Sequence[str], nonce: str) -> dict[str, Any]:
        return {
            "set_id": self.set_id,
            "tasks": list(tasks),
            "model": {"provider": self.provider, "name": self.model},
            "client_nonce": nonce,
        }

    async def submit(self, tasks: Sequence[str]) -> tuple[dict[str, Any], str, dict[str, Any]]:
        """``POST /v1/runs``, one run; returns its view, the key and the submitted request."""
        body = self.request_body(tasks, self.new_nonce())
        key = uuid.uuid4().hex
        failures = 0
        while True:
            try:
                response = await self.client.request(
                    "POST", "/v1/runs", json=body, idempotency_key=key
                )
                return decoded(response), key, body
            except TransportFailure as exc:
                failures += 1
                if failures > SUBMIT_TRANSPORT_RETRIES:
                    raise Stop(
                        "api",
                        f"POST /v1/runs failed {failures} times ({exc.reason}); a run may "
                        f"exist under Idempotency-Key {key}",
                    ) from None
                self.say(f"POST /v1/runs: {exc.reason}; resending under the same key")
                await self.sleep(self.busy_seconds)
            except ApiError as exc:
                stack_members = (
                    exc.error_code == "capacity_unavailable"
                    and exc.details.get("reason") == "stack_members"
                )
                if exc.error_code == "runner_busy" or stack_members:
                    # A full stack member cap is waited out like a busy slot.
                    if not exc.after_unknown:
                        key = uuid.uuid4().hex  # nothing was created under the old key
                    self.say(f"{exc.error_code}; waiting {self.busy_seconds:g} s")
                    await self.sleep(self.busy_seconds)
                    continue
                if exc.details.get("reason") == "worst_case_exceeds_lifetime":
                    raise Stop(
                        "S-27",
                        f"the API refused W = {exc.details.get('worst_case_seconds')} for a run "
                        f"budgets.py sized at {self.sizing.worst_case(tasks)}",
                    ) from None
                if exc.after_unknown:
                    raise Refused(
                        exc.error_code,
                        f"{exc.message} (an earlier attempt's reply was lost; check for a "
                        f"run under Idempotency-Key {key})",
                    ) from None
                raise Refused(exc.error_code, exc.message) from None

    async def wait(self, view: dict[str, Any]) -> dict[str, Any]:
        """The run's view once it is terminal and has left the API's finishing phases (as the
        seeding tool's): the export is fetched only after the runner's close is stored. A
        run still finishing after ``RETIRE_WAIT_SECONDS`` of terminal state stops the invocation."""
        run_id = str(view["id"])
        failures = 0
        finishing = 0.0
        while view.get("state") not in TERMINAL_RUN_STATES or (
            view.get("finish_phase") in FINISHING_PHASES
        ):
            if view.get("state") in TERMINAL_RUN_STATES:
                if finishing >= RETIRE_WAIT_SECONDS:
                    raise Stop(
                        "export",
                        f"still finishing after {RETIRE_WAIT_SECONDS} s "
                        f"(finish_phase {view.get('finish_phase')})",
                        run_id,
                    )
                finishing += max(self.poll_seconds, 1.0)
            await self.sleep(self.poll_seconds)
            try:
                view = decoded(await self.client.request("GET", f"/v1/runs/{run_id}"))
                failures = 0
            except (TransportFailure, ApiError) as exc:
                if isinstance(exc, ApiError) and exc.status < 500:
                    raise Stop("api", f"GET /v1/runs/{run_id}: {exc}", run_id) from None
                failures += 1
                if failures >= POLL_FAILURES:
                    raise Stop("api", f"GET /v1/runs/{run_id} failed {failures} times", run_id)
        return view

    async def export(self, run_id: str) -> VerifiedRun:
        try:
            response = await self.client.request("GET", f"/v1/runs/{run_id}/evidence")
            return verify_export(read_export(bytes(response.content)))
        except (ApiError, TransportFailure) as exc:
            raise Stop("export", f"the export could not be fetched ({exc})", run_id) from None
        except EvidenceError as exc:
            raise Stop("export", f"the export is not verifiable ({exc})", run_id) from None

    def mismatch(
        self, view: Mapping[str, Any], run: VerifiedRun, request: Mapping[str, Any]
    ) -> str:
        """Why the verified export is not the run submitted, or ``""``: its spec and its signed
        manifest carry the request's ``client_nonce`` (an authentic export of an older run
        never stands in for this one), and the spec the
        request's set, tasks and model."""
        spec, manifest = run.spec, run.manifest
        model = spec.get("model") or {}
        nonce = request.get("client_nonce")
        tasks = [str(t) for t in request.get("tasks") or []]
        wanted = request.get("model") or {}
        named = {
            "run view": (view.get("runner") or {}).get("build_record_sha256"),
            "runner session": run.runner_record_sha256,
            "spec": (spec.get("runner_image") or {}).get("build_record_sha256"),
            "manifest": (manifest.get("runner") or {}).get("build_record_sha256"),
        }
        if run.run_id != str(view.get("id")):
            return f"the export is run {run.run_id}, not {view.get('id')}"
        if not nonce or spec.get("client_nonce") != nonce:
            return "the export's spec does not carry the client_nonce the run was submitted with"
        if manifest.get("client_nonce") != nonce:
            return "the export's signed manifest does not carry the submitted client_nonce"
        if (spec.get("set") or {}).get("set_id") != request.get("set_id"):
            return "the export's spec names another set"
        if sorted(str(t.get("task_id")) for t in spec.get("tasks") or []) != sorted(tasks):
            return "the export's spec lists other tasks than the run submitted"
        if spec.get("agent") != self.sizing.agent:
            return f"the export's spec agent is {spec.get('agent')!r}, not {self.sizing.agent!r}"
        if (model.get("provider"), model.get("model")) != (
            wanted.get("provider"),
            wanted.get("name"),
        ):
            return "the export's spec names another provider or model"
        for where, sha in named.items():
            if sha != self.record_sha256:
                return f"the {where} names runner record {sha}, not the one sized with"
        return ""

    def process(
        self,
        view: Mapping[str, Any],
        run: VerifiedRun,
        request: Mapping[str, Any],
        *,
        wall_seconds: float,
    ) -> list[str]:
        """The run's ledger line from its verified export, checked against the request the run
        was submitted with; returns the tasks queued again. Raises ``Stop`` after writing the
        line when a stop rule holds."""
        run_id = str(view.get("id"))
        tasks = [str(t) for t in request.get("tasks") or []]
        why = self.mismatch(view, run, request)
        if why:
            raise Stop("export", why, run_id)
        trials = run.trials()
        undecided = sorted(t for t, trial in trials.items() if trial.decided_class is None)
        final = final_classes(trials, tasks)
        requeued: list[str] = []
        exhausted: list[str] = []
        cancelled = view.get("state") == "cancelled"
        for task, cls in final.items():
            if cls not in QUEUED_ONCE or cancelled:
                continue
            if task in self.queued:
                exhausted.append(task)
            else:
                requeued.append(task)
        stops: list[tuple[str, str]] = []
        if not run.chain_complete:
            stops.append(("S-19", "the runner chain is not complete to its signed close"))
        failed = [f"{r['id']}:{r['trial_id']}" for r in run.failed_rules()]
        if failed or view.get("failure_reason") == "runner_unbound":
            stops.append(("S-3", f"runner_unbound; failing rules {', '.join(failed) or 'none'}"))
        stops += [("S-25", why) for why in deadline_violations(trials)]
        if undecided:
            stops.append(("export", f"trials without the API's decision: {', '.join(undecided)}"))
        if cancelled:
            stops.append(("cancelled", "the run was cancelled"))
        if stops:
            requeued = []
        line = self.ledger.append(
            "run",
            stage=self.stage,
            set_id=self.set_id,
            run_id=run_id,
            tasks=list(tasks),
            state=view.get("state"),
            stopped=run.manifest.get("stopped"),
            classes=counts(final.values()),
            trial_classes=counts(str(t.decided_class) for t in trials.values()),
            final=final,
            requeued=requeued,
            exhausted=exhausted,
            figures=run_figures(run),
            cost=cost_line(
                run,
                trials,
                wall_seconds=wall_seconds,
                worst_case_seconds=self.sizing.worst_case(tasks),
                usd_per_day=self.usd_per_day,
            ),
            bundle_sha256=run.sha256,
            crosscheck=run.report.get("state"),
        )
        self.run_lines.append(line)
        for text in run_text(line):
            self.say(text)
        if stops:
            reason = "; ".join(f"{rule}: {why}" for rule, why in stops)
            raise Stop(stops[0][0], reason, run_id)
        self.queued.update(requeued)
        return requeued

    async def never_started(self, view: Mapping[str, Any]) -> bool:
        """The sandbox API failed the run ``runner_unavailable`` before any runner claimed it, and
        it has no trial: nothing ran, so there is no runner chain or evidence to verify."""
        if not (
            view.get("state") == "failed"
            and view.get("failure_reason") == "runner_unavailable"
            and view.get("runner") is None
            and view.get("started_at") is None
        ):
            return False
        run_id = str(view.get("id"))
        try:
            trials = decoded(await self.client.request("GET", f"/v1/runs/{run_id}/trials"))
        except (ApiError, TransportFailure) as exc:
            raise Stop("api", f"GET /v1/runs/{run_id}/trials: {exc}", run_id) from None
        return not trials.get("trials")

    def not_started(
        self, view: Mapping[str, Any], request: Mapping[str, Any], *, wall_seconds: float
    ) -> list[str]:
        """The ledger line of a run that never started: every task ``not_started``,
        queued once as the rule for ``not_started`` says; returns the tasks queued again."""
        run_id = str(view.get("id"))
        tasks = [str(t) for t in request.get("tasks") or []]
        requeued = [t for t in tasks if t not in self.queued]
        exhausted = [t for t in tasks if t in self.queued]
        final = {task: NOT_STARTED for task in tasks}
        line = self.ledger.append(
            "run",
            stage=self.stage,
            set_id=self.set_id,
            run_id=run_id,
            tasks=list(tasks),
            state=view.get("state"),
            stopped=None,
            failure_reason=view.get("failure_reason"),
            classes=counts(final.values()),
            trial_classes={},
            final=final,
            requeued=requeued,
            exhausted=exhausted,
            figures=dict(ZERO_FIGURES),
            cost={
                "completion_tokens": 0,
                "failed_model_calls": 0,
                "model_calls": 0,
                "prompt_tokens": 0,
                "sandbox_tds": 0,
                "standing_usd": None,
                "usd_per_day": self.usd_per_day,
                "wall_seconds": round(wall_seconds),
                "worst_case_seconds": self.sizing.worst_case(tasks),
            },
            bundle_sha256=None,
            crosscheck=None,
        )
        self.run_lines.append(line)
        for text in run_text(line):
            self.say(text)
        self.queued.update(requeued)
        return requeued

    async def wait_runner_free(self) -> None:
        """Before the next submission after a run that never started: wait until
        whoami reports no runner-role member live (the previous runner's member is deleted),
        at most ``RUNNER_FREE_WAIT_SECONDS``."""
        waited = 0.0
        step = max(self.poll_seconds, 1.0)
        while True:
            try:
                who = decoded(await self.client.request("GET", "/v1/auth/whoami"))
            except (ApiError, TransportFailure):
                who = {}
            if (who.get("capacity") or {}).get("runner_role_live") == 0:
                return
            if waited >= RUNNER_FREE_WAIT_SECONDS:
                raise Stop(
                    "api", f"the runner role is still busy after {RUNNER_FREE_WAIT_SECONDS} s"
                )
            await self.sleep(self.poll_seconds)
            waited += step

    async def drive(self, tasks: Sequence[str]) -> None:
        pending = list(tasks)
        while pending:
            batch = self.sizing.split(pending)[0]
            pending = [t for t in pending if t not in batch]
            started = self.clock()
            view, key, request = await self.submit(batch)
            run_id = str(view.get("id"))
            self.ledger.append(
                "submitted",
                stage=self.stage,
                set_id=self.set_id,
                run_id=run_id,
                tasks=batch,
                worst_case_seconds=self.sizing.worst_case(batch),
                idempotency_key=key,
                client_nonce=request["client_nonce"],
            )
            self.say(f"submitted run {run_id}: {len(batch)} tasks")
            view = await self.wait(view)
            if await self.never_started(view):
                requeued = self.not_started(view, request, wall_seconds=self.clock() - started)
                pending += [t for t in requeued if t not in pending]
                if pending:
                    await self.wait_runner_free()
                continue
            run = await self.export(run_id)
            requeued = self.process(view, run, request, wall_seconds=self.clock() - started)
            pending += [t for t in requeued if t not in pending]


# ---------------------------------------------------------------------------------- CLI


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="b1_driver.py", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="select, size, submit and record benchmark runs")
    run.add_argument("--stage", required=True, help="a ledger label, e.g. pilot or rest")
    run.add_argument("--set", required=True, dest="set_id")
    run.add_argument("--select", required=True, choices=SELECT_MODES)
    run.add_argument("--seed", type=int)
    run.add_argument("--pilot-size", type=int, default=PILOT_SIZE)
    run.add_argument("--tasks", default="", help="comma-separated ids for --select tasks")
    run.add_argument("--runner-record", required=True)
    run.add_argument("--runner-record-sha256", required=True)
    run.add_argument("--model-provider", required=True)
    run.add_argument("--model-name", required=True)
    run.add_argument("--api-url", required=True)
    run.add_argument("--password-file", required=True)
    run.add_argument("--ledger", required=True)
    run.add_argument("--ca-bundle")
    run.add_argument("--poll-seconds", type=float, default=30.0)
    run.add_argument("--busy-seconds", type=float, default=60.0)
    run.add_argument("--usd-per-day", type=float)
    check = sub.add_parser("checkpoint", help="print the checkpoint figures from the ledger")
    check.add_argument("--ledger", required=True)
    check.add_argument("--stage")
    check.add_argument("--set", dest="set_id")
    return ap


def read_password(path: str) -> CredentialHolder:
    """The password, by path only, into a holder of this process."""
    holder = CredentialHolder()
    try:
        holder.set_token(Path(path).read_text(encoding="utf-8").rstrip(" \t\r\n"))
    except (OSError, UnicodeDecodeError):
        raise Refused("password_unreadable", "--password-file cannot be read") from None
    except BearerUnavailable:
        raise Refused("password_invalid", "--password-file does not hold a valid bearer") from None
    return holder


def read_record(path: str, sha256: str) -> dict[str, Any]:
    try:
        record = json.loads(Path(path).read_bytes())
    except (OSError, ValueError):
        raise Refused("runner_record_unreadable", path) from None
    if not isinstance(record, dict) or canonical_sha256(record) != sha256:
        raise Refused("runner_record_sha256", "the runner record's canonical sha256 differs")
    return record


async def run_command(
    args: argparse.Namespace,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    clock: Callable[[], float] = time.monotonic,
    out: TextIO = sys.stdout,
    nonce: Callable[[], str] | None = None,
) -> int:
    if not STAGE.match(args.stage):
        raise Refused("stage", "--stage is 1-32 of a-z, 0-9 and -")
    ledger = Ledger(Path(args.ledger))
    earlier = ledger.read()
    record = read_record(args.runner_record, args.runner_record_sha256)
    holder = read_password(args.password_file)
    client = SandboxClient(
        args.api_url,
        ca_bundle=args.ca_bundle,
        holder=holder,
        environ={},
        transport=transport,
        sleep=sleep,
    )
    driver: Driver | None = None
    try:
        try:
            listing = await client.sets()
        except (ApiError, TransportFailure) as exc:
            raise Refused("api", f"GET /v1/sets: {exc}") from None
        set_doc = next(
            (s for s in listing.get("sets") or [] if s.get("set_id") == args.set_id), None
        )
        if set_doc is None or set_doc.get("status") != "listed":
            raise Refused("set_not_listed", f"{args.set_id} is not a listed set")
        sizing = make_sizing(record, set_doc)
        listed = [str(t["task_id"]) for t in set_doc.get("tasks") or []]
        pool = [t for t in listed if t in sizing.entries]
        missing = [t for t in listed if t not in sizing.entries]
        selection = select(
            args.select,
            pool,
            seed=args.seed,
            size=args.pilot_size,
            tasks=[t for t in args.tasks.split(",") if t],
            earlier=earlier_selections(earlier, args.set_id),
        )
        plan = sizing.split(selection["tasks"])
        driver = Driver(
            client=client,
            ledger=ledger,
            stage=args.stage,
            set_id=args.set_id,
            sizing=sizing,
            record_sha256=args.runner_record_sha256,
            provider=args.model_provider,
            model=args.model_name,
            out=out,
            sleep=sleep,
            clock=clock,
            poll_seconds=args.poll_seconds,
            busy_seconds=args.busy_seconds,
            usd_per_day=args.usd_per_day,
        )
        if nonce is not None:
            driver.new_nonce = nonce
        ledger.append(
            "selection",
            stage=args.stage,
            set_id=args.set_id,
            harness=sizing.harness,
            grading_mode=sizing.grading_mode,
            agent=sizing.agent,
            parallel_trials=budgets.parallel_trials(
                sizing.agent, sizing.harness, sizing.grading_mode
            ),
            model={"provider": args.model_provider, "name": args.model_name},
            runner_record_sha256=args.runner_record_sha256,
            select={k: v for k, v in selection.items() if k != "tasks"},
            tasks=selection["tasks"],
            not_in_runner_record=missing,
            plan=[{"tasks": run, "worst_case_seconds": sizing.worst_case(run)} for run in plan],
        )
        driver.say(
            f"selected {len(selection['tasks'])} tasks of {args.set_id} ({args.select}; "
            f"list sha256 {selection['list_sha256']}) in {len(plan)} runs"
            + (f"; {len(missing)} listed tasks not in the runner record" if missing else "")
        )
        try:
            await driver.drive(selection["tasks"])
        except Refused as exc:
            ledger.append(
                "refused", stage=args.stage, set_id=args.set_id, code=exc.code, reason=exc.reason
            )
            raise
        except Stop as exc:
            ledger.append(
                "stop",
                stage=args.stage,
                set_id=args.set_id,
                rule=exc.rule,
                reason=exc.reason,
                run_id=exc.run_id,
            )
            raise
    finally:
        await client.aclose()
        holder.clear()
    for text in checkpoint_text(driver.run_lines if driver else [], stage=args.stage):
        print(text, file=out)
    return EXIT_OK


async def run_main(args: argparse.Namespace, **options: Any) -> int:
    """A parsed command, with refusals and stops as exit statuses (``options`` reach
    ``run_command``: the tests' transport, sleep and clock)."""
    try:
        if args.command == "checkpoint":
            lines = Ledger(Path(args.ledger)).read()
            for text in checkpoint_text(lines, stage=args.stage, set_id=args.set_id):
                print(text, file=options.get("out", sys.stdout))
            return EXIT_OK
        return await run_command(args, **options)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except Stop as exc:
        print(f"stopped ({exc.rule}): {exc.reason}", file=sys.stderr)
        return EXIT_STOP


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(run_main(parser().parse_args(argv)))


if __name__ == "__main__":
    sys.exit(main())
