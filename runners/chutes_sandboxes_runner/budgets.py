"""The one definition of the hosted runner's phase budgets and run bound.

The budgets include the +60 s clock skew and the grader install exec. The runner build record's
generator copies ``phase_budgets()`` into the record, ``td_main`` recomputes the spec with these
functions, the seeding tool and the benchmark driver (``tools/b1_driver.py``) split selections
with them, and the sandbox API mirrors them in ``api/sandbox/run_budget.py``, tested against the
vectors this module writes (``tests/fixtures/shared/run_budget_v1.json``):

    python -m chutes_sandboxes_runner.budgets --vectors            # print the vector file
    python -m chutes_sandboxes_runner.budgets --vectors --check F  # exit 1 unless F equals it

**Per task** (``timeouts`` and ``attempts_allowed`` from the runner build record's ``tasks[]``):

=========================  =====================================  ==========================
Harness and mode           ``d_t`` (one full attempt)             ``f_t`` (pre-start attempt)
=========================  =====================================  ==========================
Harbor, shared             q + S_t + u + A_t + V_t + k + y        q + S_t + u + k + y
Harbor, patch transfer     q + (c + r + g) + S_t + u + A_t        q + (c + r + g) + S_t + u
                           + V_t + k + y                          + k + y
Harbor, separate verifier  q + S_t + u + A_t + (c + r + g)        q + S_t + u + k + y
                           + V_t + k + y
=========================  =====================================  ==========================

with ``S_t = max(g, build)`` (the agent sandbox's start budget is the same 1,200 s constant as
the grader's running wait, ``harbor_run.START_BUDGET_SEC``), ``A_t = agent``,
``V_t = verifier + finalize_allowance`` plus ``verifier`` again for an ``agent: "oracle"``
patch-transfer trial (the grader install exec);
``w_t = d_t + (attempts_allowed − 1) × f_t``. A Harbor model run's ``agent_timeout_seconds``
(``limits.agent_timeout_seconds``, 60 to 14,400 s) is ``A_t`` for every task of the run in place of
the task's own agent timeout, as Harbor's ``override_timeout_sec`` replaces it
(``agent_timeout``). A separate verifier's trial
runs its two sandboxes one after the other: the grader's capacity
wait, create and start (``c + r + g``) follow the agent phase, so a pre-start attempt never
reaches them (``f_t`` is shared's), and its agent timeouts run to 8 h (Terminal-Bench 3.0-4.1).
The phase budgets keep ``session_start`` (1,650 s), a frozen key of run spec v6 and of runner
build record v2 that no task budget here reads.

**Per run:** ``W = ⌈Σ_t w_t / p⌉ + max_t w_t + 2,580`` (the sum over ``p`` is rounded up,
so a fractional share never admits a run the exact bound refuses), ``p = parallel_trials``,
and ``limits.run_deadline_seconds = W − 2,280``. The sandbox API refuses ``W > 86,400``.

**Parallel trials:**
``p`` is a field of the run request, from 1 to ``min(20, n)`` for a run of ``n`` tasks
(``run_parallel_trials``). A request without one takes ``min(default, n)``: the default is 6 for
a model run and, for an oracle run, by grading mode (Harbor shared 4, patch transfer 2;
``parallel_trials``), so a run never holds more trials at once than it has tasks. A run's
``limits.max_sandbox_members`` is ``MEMBERS_PER_TRIAL[grading_mode] × p + p``
(``max_sandbox_members``: patch transfer 3p, shared 2p): one more member per lane, for a finished
trial's member that is still being deleted (it counts until the member controller reports it
deleted), so the next trial's create is not refused meanwhile. ``f_t`` is unchanged.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# ------------------------------------------------------------------------- phase constants
# Each is a constant of the identified runner code; the pinned sources
# below are asserted by tests/unit/test_budgets.py against the code that enforces them.

PRE_TRIAL_SECONDS = 60  # q: task copy and trial upsert; a new runner deadline
CAPACITY_WAIT_SECONDS = 600  # c: child.DEFAULT_CAPACITY_WAIT_SECONDS, client's capacity wait
# A card_mode run's sandbox creates wait this long for capacity instead (``child.capacity_wait_of``).
# Not a phase budget (``phase_budgets`` keep c = 600, the signed value): the agent sandbox's create
# waits inside Harbor's environment start, bounded by S_t, and a patch-transfer grader's create
# takes any wait past c + r from its own running wait (``harbor_run.grader_start_budget``), so a
# trial's create and start stay within the budgets above.
CARD_CAPACITY_WAIT_SECONDS = 1800
CREATE_REQUEST_SECONDS = 30  # r: SL-01's 30 s create bound (the API's create deadline and resends)
GRADER_START_SECONDS = 1200  # g: harbor_run.START_BUDGET_SEC (grader wait; agent start floor)
SETUP_SECONDS = 360  # u: harbor_run.TERMINUS_SETUP_SEC (Harbor agents/base.py:59)
FINALIZE_ALLOWANCE_SECONDS = 600  # harbor_run.FINALIZE_ALLOWANCE_SEC
# A session's start: capacity wait 600 + create request 30 + lifecycle.START_BUDGET_SEC 960 + one
# 60 s mkdir.
SESSION_START_SECONDS = 1650
MODEL_CALL_DEADLINE_SECONDS = 540  # gate.CALL_DEADLINE
TEARDOWN_SECONDS = 300  # k: a new runner deadline
RESULT_POST_SECONDS = 150  # y: client.RESULT_POST_TIMEOUT_SECONDS

# The run overhead: preparation 600 + claim 120 + run start 300 + cut 300 + skew 60 + finish
# resend 600 + collection 600 (the 60 s skew added to 2,520).
RUN_OVERHEAD_PARTS = {
    "preparation": 600,
    "claim": 120,
    "run_start": 300,
    "cut": 300,
    "skew": 60,
    "finish_resend": 600,
    "collection": 600,
}
RUN_OVERHEAD_SECONDS = 2580
# limits.run_deadline_seconds = W − 2,280 (= ⌈Σ/p⌉ + max + 300, the trial budget).
RUN_DEADLINE_OFFSET_SECONDS = 2280
DEADLINE_SKEW_SECONDS = 60  # the runner's own clock cuts this long after its soft deadline
HARD_DEADLINE_GRACE_SECONDS = 960  # run_hard_deadline_at = run_deadline_at + 960 (cut+skew+resend)
LIFETIME_SECONDS = 86400  # the runner TD's lifetime; the API refuses W above it
# A Harbor model run's ``limits.agent_timeout_seconds``: A_t of every task of the run.
AGENT_TIMEOUT_MIN_SECONDS = 60
AGENT_TIMEOUT_MAX_SECONDS = 14_400
# A card_mode run's ``limits.call_deadline_seconds`` (the sandbox API's
# ``SANDBOX_CARD_CALL_DEADLINE_SECONDS`` bounds): at least the 540 s model_call_deadline.
CALL_DEADLINE_MIN_SECONDS = 540
CALL_DEADLINE_MAX_SECONDS = 1800
# A model run's ``budget.trial`` (the sandbox API's ``SANDBOX_TRIAL_BUDGET_REQUESTS`` and
# ``SANDBOX_TRIAL_BUDGET_TOKENS`` bounds; 500 requests and 20M tokens by default).
TRIAL_BUDGET_MAX = {"requests": 10_000, "tokens": 400_000_000}
MAX_RUN_TASKS = 20  # SL-01's 1–20 tasks per run
HOSTED_ATTEMPTS_ALLOWED = 2
# A run's parallel_trials is 1 to min(MAX_PARALLEL_TRIALS, its tasks) (run spec v5); a
# model run's default.
MAX_PARALLEL_TRIALS = 20
DEFAULT_MODEL_PARALLEL_TRIALS = 6

# The runner build record's and the spec's ``phase_budgets``, in the frozen key order.
PHASE_BUDGETS: dict[str, int] = {
    "pre_trial": PRE_TRIAL_SECONDS,
    "capacity_wait": CAPACITY_WAIT_SECONDS,
    "create_request": CREATE_REQUEST_SECONDS,
    "grader_start": GRADER_START_SECONDS,
    "setup": SETUP_SECONDS,
    "finalize_allowance": FINALIZE_ALLOWANCE_SECONDS,
    "session_start": SESSION_START_SECONDS,
    "model_call_deadline": MODEL_CALL_DEADLINE_SECONDS,
    "teardown": TEARDOWN_SECONDS,
    "result_post": RESULT_POST_SECONDS,
    "run_overhead_seconds": RUN_OVERHEAD_SECONDS,
}
PHASE_KEYS = tuple(PHASE_BUDGETS)

# The harnesses timed per task (a qa run is timed by its calls).
HARNESSES = ("harbor",)
GRADING_MODES = ("shared", "patch_transfer", "separate_verifier")
AGENTS = ("terminus-2", "oracle")
MODEL_AGENTS = {"harbor": "terminus-2"}
# The other model agents a set may name (its ``agents``): AutomationBench's
# function-calling agent and mini-swe-agent's own agent loop. Each is timed as its harness's model
# agent (the same task timeouts and setup bound u, which bounds any Harbor agent's setup), so the
# budgets and their vectors do not depend on it and the sandbox API times it the same way
# (``td_main.budget_agent``).
NAMED_MODEL_AGENTS: dict[str, tuple[str, ...]] = {
    "harbor": ("automationbench-api", "mini-swe-agent")
}
# A named model agent that runs only sets of one grading mode (the sandbox API's
# ``runner_td.SET_AGENT_MODES``).
NAMED_AGENT_MODES = {"mini-swe-agent": "patch_transfer"}
HARBOR_TIMEOUT_KEYS = ("build", "setup", "agent", "verifier")
# The sandbox-role members one trial holds at once, by grading mode (a run's
# limits.max_sandbox_members is this times its p).
MEMBERS_PER_TRIAL = {"shared": 1, "patch_transfer": 2, "separate_verifier": 1}
# The members one lane may also hold while its finished trial's member is still being deleted
# (run_members counts a member until the member controller reports it deleted; GCE deletes took
# up to 12 min).
DELETING_SLACK = 1

VECTORS_SCHEMA = "chutes.sandbox-run-budget-vectors.v1"
VECTORS_GENERATOR = "python -m chutes_sandboxes_runner.budgets --vectors"
VECTORS_PATH = "tests/fixtures/shared/run_budget_v1.json"


class BudgetError(ValueError):
    """An input the budget functions refuse (unknown agent or mode, malformed timeouts or phase
    budgets, a run overhead other than 2,580, a task that can never fit a run)."""


def _int(value: Any, where: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise BudgetError(f"{where} must be an integer >= {minimum}")
    return value


def phase_budgets() -> dict[str, int]:
    """A copy of the frozen phase budgets (the runner build record's ``phase_budgets``)."""
    return dict(PHASE_BUDGETS)


def check_phases(phases: Mapping[str, Any]) -> dict[str, int]:
    """``phases`` as the record or spec carries them: exactly the frozen keys, non-negative
    integers, and ``run_overhead_seconds`` equal to 2,580 (the sandbox API refuses another
    value)."""
    if not isinstance(phases, Mapping) or set(phases) != set(PHASE_KEYS):
        raise BudgetError(f"phase_budgets must have exactly the keys {list(PHASE_KEYS)}")
    out = {key: _int(phases[key], f"phase_budgets.{key}") for key in PHASE_KEYS}
    if out["run_overhead_seconds"] != RUN_OVERHEAD_SECONDS:
        raise BudgetError(
            f"phase_budgets.run_overhead_seconds is {out['run_overhead_seconds']}, "
            f"not {RUN_OVERHEAD_SECONDS}"
        )
    return out


def _mode(agent: str, harness: str, grading_mode: str) -> None:
    if harness not in HARNESSES:
        raise BudgetError(f"unknown harness {harness!r}")
    if grading_mode not in GRADING_MODES:
        raise BudgetError(f"unknown grading mode {grading_mode!r}")
    if agent not in (MODEL_AGENTS[harness], *NAMED_MODEL_AGENTS[harness], "oracle"):
        raise BudgetError(f"agent {agent!r} is not a {harness} agent")


def parallel_trials(agent: str, harness: str, grading_mode: str) -> int:
    """The default trials a run holds at once, before its task count caps it
    (``run_parallel_trials``): model runs 6 (3 before); oracle runs keep their earlier
    values: Harbor shared 4, patch transfer 2, and a separate verifier 4 (its trial holds one live
    sandbox at a time)."""
    _mode(agent, harness, grading_mode)
    if agent != "oracle":
        return DEFAULT_MODEL_PARALLEL_TRIALS
    if harness == "harbor" and grading_mode == "patch_transfer":
        return 2
    return 4


def max_parallel_trials(tasks: int) -> int:
    """The largest ``parallel_trials`` a run of ``tasks`` tasks may name: ``min(20, tasks)``."""
    return min(MAX_PARALLEL_TRIALS, _int(tasks, "tasks", minimum=1))


def run_parallel_trials(
    agent: str, harness: str, grading_mode: str, tasks: int, requested: int | None = None
) -> int:
    """A run's ``parallel_trials``: ``requested`` when it is from 1 to ``max_parallel_trials``
    (else ``BudgetError``), or without one ``min(parallel_trials(...), tasks)``."""
    cap = max_parallel_trials(tasks)
    if requested is None:
        return min(parallel_trials(agent, harness, grading_mode), cap)
    _mode(agent, harness, grading_mode)
    if isinstance(requested, bool) or not isinstance(requested, int) or not 1 <= requested <= cap:
        raise BudgetError(f"parallel_trials must be an integer from 1 to {cap} (the run's cap)")
    return requested


def split_parallel(parallel: int | None, tasks: int) -> int | None:
    """One run's ``parallel_trials`` when a selection that names ``parallel`` is split into runs:
    ``min(parallel, tasks)`` (None stays None: each run takes its default)."""
    return None if parallel is None else min(parallel, tasks)


def max_sandbox_members(grading_mode: str, parallel: int) -> int:
    """A run's ``limits.max_sandbox_members``: ``MEMBERS_PER_TRIAL[grading_mode] × p`` (patch
    transfer: each trial's agent and grader; shared: its one sandbox) plus ``DELETING_SLACK`` per
    lane, ``p`` more, for a finished trial's member still being deleted: patch transfer 3p,
    shared 2p. A mode whose trials hold no member (0 per trial) has no slack either."""
    if grading_mode not in MEMBERS_PER_TRIAL:
        raise BudgetError(f"unknown grading mode {grading_mode!r}")
    per_trial = MEMBERS_PER_TRIAL[grading_mode]
    parallel = _int(parallel, "parallel_trials", minimum=1)
    return (per_trial + (DELETING_SLACK if per_trial else 0)) * parallel


def _timeouts(timeouts: Any, harness: str) -> dict[str, int]:
    keys = HARBOR_TIMEOUT_KEYS
    if not isinstance(timeouts, Mapping) or set(timeouts) != set(keys):
        raise BudgetError(f"{harness} timeouts must have exactly the keys {list(keys)}")
    return {key: _int(timeouts[key], f"timeouts.{key}", minimum=1) for key in keys}


def check_agent_timeout(value: Any) -> int | None:
    """A run's ``agent_timeout_seconds``: None, or an integer from 60 to 14,400."""
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not AGENT_TIMEOUT_MIN_SECONDS <= value <= AGENT_TIMEOUT_MAX_SECONDS
    ):
        raise BudgetError(
            f"agent_timeout_seconds must be an integer from {AGENT_TIMEOUT_MIN_SECONDS} "
            f"to {AGENT_TIMEOUT_MAX_SECONDS}"
        )
    return value


# ------------------------------------------------------------------------- a task's timeouts
# The runner build record's generator and ``harbor_run`` at trial time read a
# task's timeouts with these functions, so the record and the runner cannot disagree silently.

HARBOR_DEFAULT_BUILD_SECONDS = 600  # Harbor's environment.build_timeout_sec default
HARBOR_DEFAULT_AGENT_SECONDS = 3600  # applied when the task sets none
HARBOR_DEFAULT_VERIFIER_SECONDS = 600  # Harbor's verifier.timeout_sec default


def _seconds(value: Any, where: str) -> int:
    """A ``task.toml`` duration as whole seconds >= 1 (TOML writes ``900.0``; ``900.5`` is
    refused, since the record and the spec carry integers only)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BudgetError(f"{where} must be a number of seconds")
    if isinstance(value, float) and not value.is_integer():
        raise BudgetError(f"{where} must be whole seconds, not {value!r}")
    seconds = int(value)
    if seconds < 1:
        raise BudgetError(f"{where} must be at least 1 s")
    return seconds


def harbor_timeouts(task_config: Mapping[str, Any]) -> dict[str, int]:
    """A Harbor task's ``{build, setup, agent, verifier}`` from its parsed ``task.toml``, with
    Harbor's defaults when unset (``agent`` also when 0) and the agent setup ``u``."""
    environment = task_config.get("environment") or {}
    agent = (task_config.get("agent") or {}).get("timeout_sec")
    verifier = (task_config.get("verifier") or {}).get("timeout_sec")
    return {
        "build": _seconds(
            environment.get("build_timeout_sec", HARBOR_DEFAULT_BUILD_SECONDS),
            "environment.build_timeout_sec",
        ),
        "setup": SETUP_SECONDS,
        "agent": _seconds(agent or HARBOR_DEFAULT_AGENT_SECONDS, "agent.timeout_sec"),
        "verifier": _seconds(
            HARBOR_DEFAULT_VERIFIER_SECONDS if verifier is None else verifier,
            "verifier.timeout_sec",
        ),
    }


@dataclass(frozen=True)
class TaskBudget:
    attempt_seconds: int  # d_t
    failed_attempt_seconds: int  # f_t
    work_seconds: int  # w_t


def task_budget(
    timeouts: Mapping[str, Any],
    attempts_allowed: int,
    *,
    agent: str,
    harness: str,
    grading_mode: str,
    phases: Mapping[str, Any] = PHASE_BUDGETS,
    agent_timeout: int | None = None,
) -> TaskBudget:
    """``d_t``, ``f_t`` and ``w_t`` of one task for this run kind; ``agent_timeout`` (the run's
    ``limits.agent_timeout_seconds``) is ``A_t`` in place of the task's own agent timeout."""
    _mode(agent, harness, grading_mode)
    ph = check_phases(phases)
    t = _timeouts(timeouts, harness)
    override = check_agent_timeout(agent_timeout)
    if override is not None:
        t["agent"] = override
    attempts = _int(attempts_allowed, "attempts_allowed", minimum=1)
    q, k, y = ph["pre_trial"], ph["teardown"], ph["result_post"]
    start = q + max(ph["grader_start"], t["build"]) + ph["setup"]
    if grading_mode == "patch_transfer":
        start += ph["capacity_wait"] + ph["create_request"] + ph["grader_start"]
    verify = t["verifier"] + ph["finalize_allowance"]
    if grading_mode == "separate_verifier":
        # The grader is created after the agent phase (the agent sandbox deleted first).
        verify += ph["capacity_wait"] + ph["create_request"] + ph["grader_start"]
    if agent == "oracle" and grading_mode == "patch_transfer":
        verify += t["verifier"]  # the grader install exec
    full = start + t["agent"] + verify + k + y
    failed = start + k + y
    return TaskBudget(full, failed, full + (attempts - 1) * failed)


@dataclass(frozen=True)
class RunBound:
    parallel_trials: int
    tasks: tuple[TaskBudget, ...]
    worst_case_seconds: int  # W
    run_deadline_seconds: int  # W − 2,280

    @property
    def admitted(self) -> bool:
        return self.worst_case_seconds <= LIFETIME_SECONDS


def worst_case(work: Sequence[int], p: int, *, run_overhead: int = RUN_OVERHEAD_SECONDS) -> int:
    """``W = ⌈Σ w / p⌉ + max w + run_overhead`` over the tasks' ``w_t`` (at least one task)."""
    if not work:
        raise BudgetError("a run has at least one task")
    _int(p, "parallel_trials", minimum=1)
    return -(-sum(work) // p) + max(work) + run_overhead


def run_bound(
    tasks: Sequence[Mapping[str, Any]],
    *,
    agent: str,
    harness: str,
    grading_mode: str,
    phases: Mapping[str, Any] = PHASE_BUDGETS,
    parallel: int | None = None,
    agent_timeout: int | None = None,
) -> RunBound:
    """The run bound ``W`` for a selection; each task is ``{timeouts, attempts_allowed}`` (the
    runner build record's ``tasks[]`` entry or the spec's ``tasks[]``; other keys are ignored).
    ``parallel`` is the run's ``parallel_trials`` (``run_parallel_trials``: the request's,
    checked, else the default for the run's kind and size); ``agent_timeout`` the run's
    ``limits.agent_timeout_seconds`` (every task's ``A_t``), or None."""
    if not tasks:
        raise BudgetError("a run has at least one task")
    p = run_parallel_trials(agent, harness, grading_mode, len(tasks), parallel)
    ph = check_phases(phases)
    budgets = tuple(
        task_budget(
            task["timeouts"],
            task["attempts_allowed"],
            agent=agent,
            harness=harness,
            grading_mode=grading_mode,
            phases=ph,
            agent_timeout=agent_timeout,
        )
        for task in tasks
    )
    w = worst_case([b.work_seconds for b in budgets], p, run_overhead=ph["run_overhead_seconds"])
    return RunBound(p, budgets, w, w - RUN_DEADLINE_OFFSET_SECONDS)


def split_runs(
    tasks: Sequence[Mapping[str, Any]],
    *,
    agent: str,
    harness: str,
    grading_mode: str,
    phases: Mapping[str, Any] = PHASE_BUDGETS,
    max_tasks: int = MAX_RUN_TASKS,
    parallel: int | None = None,
    agent_timeout: int | None = None,
) -> list[list[int]]:
    """Partition a selection, in order, into runs: each run is the longest prefix of what is left
    whose ``W`` is at most the lifetime and that holds at most ``max_tasks`` tasks. Returns
    index lists. A task that does not fit a run alone is refused. ``parallel`` is the
    selection's ``parallel_trials`` (1 to 20, or None for the default): each run takes
    ``min(parallel, its tasks)`` (``split_parallel``); ``agent_timeout`` is every task's
    ``A_t`` (the run's ``agent_timeout_seconds``), or None."""
    _int(max_tasks, "max_tasks", minimum=1)
    if parallel is not None:
        _int(parallel, "parallel_trials", minimum=1)
        if parallel > MAX_PARALLEL_TRIALS:
            raise BudgetError(f"parallel_trials must be at most {MAX_PARALLEL_TRIALS}")

    def bound_of(indices: list[int]) -> RunBound:
        return run_bound(
            [tasks[i] for i in indices],
            agent=agent,
            harness=harness,
            grading_mode=grading_mode,
            phases=phases,
            parallel=split_parallel(parallel, len(indices)),
            agent_timeout=agent_timeout,
        )

    runs: list[list[int]] = []
    current: list[int] = []
    for index in range(len(tasks)):
        trial = current + [index]
        bound = bound_of(trial)
        if bound.admitted and len(trial) <= max_tasks:
            current = trial
            continue
        if not current:
            raise BudgetError(
                f"task {index} alone has W = {bound.worst_case_seconds} > {LIFETIME_SECONDS}"
            )
        runs.append(current)
        current = [index]
        alone = bound_of([index])
        if not alone.admitted:
            raise BudgetError(
                f"task {index} alone has W = {alone.worst_case_seconds} > {LIFETIME_SECONDS}"
            )
    if current:
        runs.append(current)
    return runs


# ------------------------------------------------------------------------------- vectors

_SWE = {"build": 1800, "setup": SETUP_SECONDS, "agent": 3000, "verifier": 3000}
_TB2_900 = {"build": 600, "setup": SETUP_SECONDS, "agent": 900, "verifier": 900}
_TB2_3600 = {"build": 600, "setup": SETUP_SECONDS, "agent": 3600, "verifier": 3600}
_TB2_SAM = {"build": 600, "setup": SETUP_SECONDS, "agent": 7200, "verifier": 7200}
_TB2_POVRAY = {"build": 600, "setup": SETUP_SECONDS, "agent": 12000, "verifier": 12000}
_TB2_SLOW_BUILD = {"build": 2400, "setup": SETUP_SECONDS, "agent": 900, "verifier": 900}
_TB2_ODD = {"build": 600, "setup": SETUP_SECONDS, "agent": 901, "verifier": 900}
# Separate verifiers: Terminal-Bench 3.0-4.1's longest agent timeout (8 h) and DeepSWE v1.1's.
_TB34_8H = {"build": 600, "setup": SETUP_SECONDS, "agent": 28800, "verifier": 3600}
_DEEPSWE = {"build": 600, "setup": SETUP_SECONDS, "agent": 10800, "verifier": 1800}

# (name, agent, harness, grading_mode, [(timeouts, count), ...], parallel_trials requested or
# None): the reference run sizes at p = 3 with the runs on each side of every maximum, the
# same selections at the default and at chosen p (6, 12, 20), plus edge cases (a fractional
# Σ/p, a build timeout above the 1,200 s start floor, mixed TB2 timeouts, single-attempt tasks, one
# task at the lifetime, a default above the task count).
_RUN_CASES: list[tuple[str, str, str, str, list[tuple[dict[str, int], int, int]], int | None]] = [
    ("swe-model-13-p3", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 13)], 3),
    ("swe-model-14-p3", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 14)], 3),
    ("swe-model-20-p3", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 20)], 3),
    ("swe-model-20-p4", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 20)], 4),
    ("swe-model-20-p5", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 20)], 5),
    ("swe-model-20", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 20)], None),
    ("swe-model-20-p12", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 20)], 12),
    ("swe-model-20-p20", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 20)], 20),
    ("swe-model-3", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 3)], None),
    ("swe-oracle-7", "oracle", "harbor", "patch_transfer", [(_SWE, 2, 7)], None),
    ("swe-oracle-8", "oracle", "harbor", "patch_transfer", [(_SWE, 2, 8)], None),
    ("swe-oracle-9", "oracle", "harbor", "patch_transfer", [(_SWE, 2, 9)], None),
    ("swe-oracle-9-p4", "oracle", "harbor", "patch_transfer", [(_SWE, 2, 9)], 4),
    ("tb2-model-900-20", "terminus-2", "harbor", "shared", [(_TB2_900, 2, 20)], None),
    ("tb2-model-900-20-p3", "terminus-2", "harbor", "shared", [(_TB2_900, 2, 20)], 3),
    ("tb2-model-3600-18-p3", "terminus-2", "harbor", "shared", [(_TB2_3600, 2, 18)], 3),
    ("tb2-model-3600-19-p3", "terminus-2", "harbor", "shared", [(_TB2_3600, 2, 19)], 3),
    ("tb2-model-3600-20", "terminus-2", "harbor", "shared", [(_TB2_3600, 2, 20)], None),
    ("tb2-model-3600-20-p20", "terminus-2", "harbor", "shared", [(_TB2_3600, 2, 20)], 20),
    ("tb2-model-sam-cell-seg-1", "terminus-2", "harbor", "shared", [(_TB2_SAM, 2, 1)], None),
    ("tb2-model-build-pov-ray-1", "terminus-2", "harbor", "shared", [(_TB2_POVRAY, 2, 1)], None),
    (
        "tb2-model-mixed",
        "terminus-2",
        "harbor",
        "shared",
        [(_TB2_POVRAY, 2, 1), (_TB2_SAM, 2, 1), (_TB2_900, 2, 5)],
        None,
    ),
    (
        "tb2-model-mixed-p3",
        "terminus-2",
        "harbor",
        "shared",
        [(_TB2_POVRAY, 2, 1), (_TB2_SAM, 2, 1), (_TB2_900, 2, 5)],
        3,
    ),
    ("tb2-oracle-900-20", "oracle", "harbor", "shared", [(_TB2_900, 2, 20)], None),
    ("tb2-model-slow-build-1", "terminus-2", "harbor", "shared", [(_TB2_SLOW_BUILD, 2, 1)], None),
    ("tb2-model-901-1-fractional", "terminus-2", "harbor", "shared", [(_TB2_ODD, 2, 1)], None),
    ("tb2-model-901-7-fractional", "terminus-2", "harbor", "shared", [(_TB2_ODD, 2, 7)], None),
    ("tb2-oracle-901-3-fractional", "oracle", "harbor", "shared", [(_TB2_ODD, 2, 3)], None),
    (
        "swe-model-single-attempt-2",
        "terminus-2",
        "harbor",
        "patch_transfer",
        [(_SWE, 1, 2)],
        None,
    ),
    ("tb34-model-8h-3-p3", "terminus-2", "harbor", "separate_verifier", [(_TB34_8H, 2, 3)], 3),
    ("tb34-model-8h-4-p3", "terminus-2", "harbor", "separate_verifier", [(_TB34_8H, 2, 4)], 3),
    ("tb34-model-8h-4", "terminus-2", "harbor", "separate_verifier", [(_TB34_8H, 2, 4)], None),
    ("tb34-oracle-8h-4", "oracle", "harbor", "separate_verifier", [(_TB34_8H, 2, 4)], None),
    ("deepswe-model-10-p3", "terminus-2", "harbor", "separate_verifier", [(_DEEPSWE, 2, 10)], 3),
    ("deepswe-model-11-p3", "terminus-2", "harbor", "separate_verifier", [(_DEEPSWE, 2, 11)], 3),
    ("deepswe-model-20", "terminus-2", "harbor", "separate_verifier", [(_DEEPSWE, 2, 20)], None),
]

# (name, agent, harness, grading_mode, [(timeouts, count), ...], parallel_trials requested or
# None, agent_timeout_seconds): runs whose agent timeout replaces every task's own (A_t), from the
# minimum and a shortened one to the 4 h maximum, in each grading mode, with the runs on each side
# of the bound.
_OVERRIDE_RUN_CASES: list[
    tuple[str, str, str, str, list[tuple[dict[str, int], int, int]], int | None, int]
] = [
    ("tb2-model-900-20-at60", "terminus-2", "harbor", "shared", [(_TB2_900, 2, 20)], None, 60),
    (
        "tb2-model-mixed-at600",
        "terminus-2",
        "harbor",
        "shared",
        [(_TB2_POVRAY, 2, 1), (_TB2_SAM, 2, 1), (_TB2_900, 2, 5)],
        None,
        600,
    ),
    (
        "tb21-model-4h-18-p15",
        "terminus-2",
        "harbor",
        "shared",
        [(_TB2_POVRAY, 2, 1), (_TB2_SAM, 2, 1), (_TB2_3600, 2, 2), (_TB2_900, 2, 14)],
        15,
        14400,
    ),
    (
        "tb21-model-4h-povray-1",
        "terminus-2",
        "harbor",
        "shared",
        [(_TB2_POVRAY, 2, 1)],
        None,
        14400,
    ),
    ("tb21-model-4h-900-15-p5", "terminus-2", "harbor", "shared", [(_TB2_900, 2, 15)], 5, 14400),
    ("tb21-model-4h-900-16-p5", "terminus-2", "harbor", "shared", [(_TB2_900, 2, 16)], 5, 14400),
    ("swe-model-6-p3-at7200", "terminus-2", "harbor", "patch_transfer", [(_SWE, 2, 6)], 3, 7200),
    (
        "tb34-model-8h-4-p3-at3600",
        "terminus-2",
        "harbor",
        "separate_verifier",
        [(_TB34_8H, 2, 4)],
        3,
        3600,
    ),
]

# (name, agent, harness, grading_mode, timeouts, attempts_allowed, n, parallel_trials requested or
# None): selections split in order, each run at min(p, its tasks).
_SPLIT_CASES = [
    ("swe-oracle-9", "oracle", "harbor", "patch_transfer", _SWE, 2, 9, None),
    ("swe-model-30-p3", "terminus-2", "harbor", "patch_transfer", _SWE, 2, 30, 3),
    ("swe-model-30", "terminus-2", "harbor", "patch_transfer", _SWE, 2, 30, None),
    ("swe-model-45-p20", "terminus-2", "harbor", "patch_transfer", _SWE, 2, 45, 20),
    ("tb2-oracle-900-20", "oracle", "harbor", "shared", _TB2_900, 2, 20, None),
    ("tb2-oracle-900-45", "oracle", "harbor", "shared", _TB2_900, 2, 45, None),
    ("tb34-model-8h-7-p3", "terminus-2", "harbor", "separate_verifier", _TB34_8H, 2, 7, 3),
    ("deepswe-model-30", "terminus-2", "harbor", "separate_verifier", _DEEPSWE, 2, 30, None),
]

# The same with the run's agent timeout (agent_timeout_seconds) replacing every task's own.
_OVERRIDE_SPLIT_CASES = [
    ("tb21-model-4h-89-p5", "terminus-2", "harbor", "shared", _TB2_900, 2, 89, 5, 14400),
    ("tb21-model-4h-89-p15", "terminus-2", "harbor", "shared", _TB2_900, 2, 89, 15, 14400),
]

# (name, agent, harness, grading_mode, n, parallel_trials requested): requests refused.
_REFUSED_CASES = [
    ("p-above-tasks", "terminus-2", "harbor", "patch_transfer", 3, 4),
    ("p-above-20", "terminus-2", "harbor", "shared", 20, 21),
    ("p-zero", "terminus-2", "harbor", "shared", 5, 0),
    ("oracle-p-above-tasks", "oracle", "harbor", "shared", 2, 3),
]


def _expand(groups: list[tuple[dict[str, int], int, int]]) -> list[dict[str, Any]]:
    tasks = []
    for timeouts, attempts, count in groups:
        tasks += [{"timeouts": dict(timeouts), "attempts_allowed": attempts}] * count
    return [{"task_id": f"t{i + 1:02d}", **task} for i, task in enumerate(tasks)]


def _override_key(agent_timeout: int | None) -> dict[str, int]:
    """A vector's ``agent_timeout_seconds`` key, present only when the case names one (so the cases
    without one render as before)."""
    return {} if agent_timeout is None else {"agent_timeout_seconds": agent_timeout}


def _run_vector(
    name: str,
    agent: str,
    harness: str,
    mode: str,
    tasks: list[dict[str, Any]],
    requested: int | None,
    agent_timeout: int | None = None,
):
    bound = run_bound(
        tasks,
        agent=agent,
        harness=harness,
        grading_mode=mode,
        parallel=requested,
        agent_timeout=agent_timeout,
    )
    return {
        "name": name,
        "agent": agent,
        "harness": harness,
        "grading_mode": mode,
        **_override_key(agent_timeout),
        "parallel_trials_requested": requested,
        "parallel_trials": bound.parallel_trials,
        "max_sandbox_members": max_sandbox_members(mode, bound.parallel_trials),
        "tasks": [
            {
                **task,
                "budget": {
                    "attempt_seconds": b.attempt_seconds,
                    "failed_attempt_seconds": b.failed_attempt_seconds,
                },
                "work_seconds": b.work_seconds,
            }
            for task, b in zip(tasks, bound.tasks, strict=True)
        ],
        "worst_case_seconds": bound.worst_case_seconds,
        "run_deadline_seconds": bound.run_deadline_seconds,
        "admitted": bound.admitted,
    }


def vectors() -> dict[str, Any]:
    """The vector file's document (deterministic)."""
    combos = [
        (agent, harness, mode)
        for harness in HARNESSES
        for agent in (MODEL_AGENTS[harness], "oracle")
        for mode in GRADING_MODES
    ]
    runs = [
        _run_vector(name, agent, harness, mode, _expand(groups), requested)
        for name, agent, harness, mode, groups, requested in _RUN_CASES
    ] + [
        _run_vector(name, agent, harness, mode, _expand(groups), requested, agent_timeout)
        for name, agent, harness, mode, groups, requested, agent_timeout in _OVERRIDE_RUN_CASES
    ]
    splits = []
    split_cases = [(*case, None) for case in _SPLIT_CASES] + list(_OVERRIDE_SPLIT_CASES)
    for name, agent, harness, mode, timeouts, attempts, n, requested, override in split_cases:
        tasks = _expand([(timeouts, attempts, n)])
        parts = split_runs(
            tasks,
            agent=agent,
            harness=harness,
            grading_mode=mode,
            parallel=requested,
            agent_timeout=override,
        )
        rows = []
        for part in parts:
            bound = run_bound(
                [tasks[i] for i in part],
                agent=agent,
                harness=harness,
                grading_mode=mode,
                parallel=split_parallel(requested, len(part)),
                agent_timeout=override,
            )
            rows.append(
                {
                    "size": len(part),
                    "parallel_trials": bound.parallel_trials,
                    "worst_case_seconds": bound.worst_case_seconds,
                }
            )
        splits.append(
            {
                "name": name,
                "agent": agent,
                "harness": harness,
                "grading_mode": mode,
                **_override_key(override),
                "timeouts": dict(timeouts),
                "attempts_allowed": attempts,
                "tasks": n,
                "parallel_trials_requested": requested,
                "runs": rows,
            }
        )
    refused = []
    for name, agent, harness, mode, n, requested in _REFUSED_CASES:
        try:
            run_parallel_trials(agent, harness, mode, n, requested)
        except BudgetError:
            refused.append(
                {
                    "name": name,
                    "agent": agent,
                    "harness": harness,
                    "grading_mode": mode,
                    "tasks": n,
                    "parallel_trials_requested": requested,
                    "max_parallel_trials": max_parallel_trials(n),
                }
            )
        else:  # pragma: no cover - the cases are refusals by construction
            raise AssertionError(f"refusal vector {name} was admitted")
    return {
        "schema": VECTORS_SCHEMA,
        "generator": VECTORS_GENERATOR,
        "rules": {
            "parallel_trials": "the request's, an integer from 1 to min(20, tasks); without one "
            "min(default, tasks)",
            "worst_case_seconds": "ceil(sum(work_seconds) / parallel_trials) + max(work_seconds) "
            "+ phase_budgets.run_overhead_seconds",
            "run_deadline_seconds": "worst_case_seconds - 2280",
            "admitted": "worst_case_seconds <= 86400",
            "max_sandbox_members": "(members_per_trial[grading_mode] + deleting_slack) * "
            "parallel_trials",
            "split": "in order, the longest prefix with admitted and at most 20 tasks; each run "
            "at min(parallel_trials_requested, its tasks), or its default without one",
            "agent_timeout_seconds": "when a case names it, every task's agent timeout (A_t) in "
            "place of the task's own; the tasks' timeouts are as recorded",
        },
        "phase_budgets": phase_budgets(),
        "run_overhead_parts": dict(RUN_OVERHEAD_PARTS),
        "limits": {
            "lifetime_seconds": LIFETIME_SECONDS,
            "max_run_tasks": MAX_RUN_TASKS,
            "max_parallel_trials": MAX_PARALLEL_TRIALS,
            "run_deadline_offset_seconds": RUN_DEADLINE_OFFSET_SECONDS,
            "deadline_skew_seconds": DEADLINE_SKEW_SECONDS,
            "hard_deadline_grace_seconds": HARD_DEADLINE_GRACE_SECONDS,
        },
        "members_per_trial": dict(MEMBERS_PER_TRIAL),
        "deleting_slack": DELETING_SLACK,
        "parallel_trials": [
            {
                "agent": agent,
                "harness": harness,
                "grading_mode": mode,
                "parallel_trials": parallel_trials(agent, harness, mode),
            }
            for agent, harness, mode in combos
        ],
        "runs": runs,
        "splits": splits,
        "refused": refused,
    }


def vectors_text() -> str:
    return json.dumps(vectors(), indent=1, sort_keys=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--vectors", action="store_true", required=True)
    ap.add_argument("--check", metavar="PATH", help="exit 1 unless PATH equals the vectors")
    args = ap.parse_args(argv)
    text = vectors_text()
    if args.check:
        if Path(args.check).read_text(encoding="utf-8") != text:
            print(f"{args.check} differs from the generated vectors", file=sys.stderr)
            return 1
        print(f"{args.check}: equal")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
