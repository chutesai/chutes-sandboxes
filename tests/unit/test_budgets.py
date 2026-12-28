"""budgets.py, the one definition of the phase budgets, ``W`` and ``parallel_trials`` (a per-run
choice, 1 to min(20, tasks), default 6 for model runs)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest
from chutes_sandboxes_runner import budgets as b

from tests.conftest import REPO_ROOT

VECTORS = REPO_ROOT / b.VECTORS_PATH
SWE = {"build": 1800, "setup": 360, "agent": 3000, "verifier": 3000}
TB2_900 = {"build": 600, "setup": 360, "agent": 900, "verifier": 900}
TB2_3600 = {"build": 600, "setup": 360, "agent": 3600, "verifier": 3600}


def tasks(timeouts: dict, n: int, attempts: int = 2) -> list[dict]:
    return [{"timeouts": dict(timeouts), "attempts_allowed": attempts} for _ in range(n)]


def w(timeouts: dict, n: int, agent: str, harness: str, mode: str, p: int | None = None) -> int:
    return b.run_bound(
        tasks(timeouts, n), agent=agent, harness=harness, grading_mode=mode, parallel=p
    ).worst_case_seconds


# ------------------------------------------------------------------------ the size table


@pytest.mark.parametrize(
    ("timeouts", "n", "agent", "harness", "mode", "p", "expected"),
    [
        # SWE-bench Verified, model (patch transfer), p = 3: 13 / 14 / 20.
        (SWE, 13, "terminus-2", "harbor", "patch_transfer", 3, 85_780),
        (SWE, 14, "terminus-2", "harbor", "patch_transfer", 3, 90_980),
        (SWE, 20, "terminus-2", "harbor", "patch_transfer", 3, 122_180),
        # 20 SWE-V tasks at the default 6 fit one run; at 20 about 9.4 h.
        (SWE, 20, "terminus-2", "harbor", "patch_transfer", None, 70_180),
        (SWE, 20, "terminus-2", "harbor", "patch_transfer", 12, 44_180),
        (SWE, 20, "terminus-2", "harbor", "patch_transfer", 20, 33_780),
        # SWE-bench Verified, oracle with the install exec, p = 2: 7 / 8.
        (SWE, 7, "oracle", "harbor", "patch_transfer", None, 86_280),
        (SWE, 8, "oracle", "harbor", "patch_transfer", None, 95_580),
        # TB2 model 900/900 and 3,600/3,600, p = 3.
        (TB2_900, 20, "terminus-2", "harbor", "shared", 3, 52_720),
        (TB2_3600, 18, "terminus-2", "harbor", "shared", 3, 86_160),
        (TB2_3600, 19, "terminus-2", "harbor", "shared", 3, 90_140),
        (TB2_3600, 20, "terminus-2", "harbor", "shared", None, 54_320),
        # TB2 oracle 900/900, shared (no install exec), p = 4.
        (TB2_900, 20, "oracle", "harbor", "shared", None, 41_820),
    ],
)
def test_size_table_rows(timeouts, n, agent, harness, mode, p, expected):
    assert w(timeouts, n, agent, harness, mode, p) == expected


@pytest.mark.parametrize(
    ("timeouts", "agent", "harness", "mode", "d", "f", "work"),
    [
        (SWE, "terminus-2", "harbor", "patch_transfer", 11_100, 4_500, 15_600),
        (SWE, "oracle", "harbor", "patch_transfer", 14_100, 4_500, 18_600),
        (TB2_900, "terminus-2", "harbor", "shared", 4_470, 2_070, 6_540),
        (TB2_900, "oracle", "harbor", "shared", 4_470, 2_070, 6_540),
        (TB2_3600, "terminus-2", "harbor", "shared", 9_870, 2_070, 11_940),
        (
            {"build": 600, "setup": 360, "agent": 7200, "verifier": 7200},
            "terminus-2",
            "harbor",
            "shared",
            17_070,
            2_070,
            19_140,
        ),
        (
            {"build": 600, "setup": 360, "agent": 12000, "verifier": 12000},
            "terminus-2",
            "harbor",
            "shared",
            26_670,
            2_070,
            28_740,
        ),
    ],
)
def test_task_budgets(timeouts, agent, harness, mode, d, f, work):
    budget = b.task_budget(timeouts, 2, agent=agent, harness=harness, grading_mode=mode)
    assert (budget.attempt_seconds, budget.failed_attempt_seconds, budget.work_seconds) == (
        d,
        f,
        work,
    )


def test_largest_admitted_sizes():
    """The maxima of the size table: each admitted size, and one more refused."""
    cases = [
        (SWE, "terminus-2", "harbor", "patch_transfer", 13, 3),
        (SWE, "oracle", "harbor", "patch_transfer", 7, None),
        (TB2_3600, "terminus-2", "harbor", "shared", 18, 3),
    ]
    for timeouts, agent, harness, mode, largest, p in cases:
        assert w(timeouts, largest, agent, harness, mode, p) <= b.LIFETIME_SECONDS
        assert w(timeouts, largest + 1, agent, harness, mode, p) > b.LIFETIME_SECONDS
    # Sizes capped by the 20-task limit, not by W (every model run at the default 6).
    for timeouts, agent, harness, mode in [
        (SWE, "terminus-2", "harbor", "patch_transfer"),
        (TB2_900, "terminus-2", "harbor", "shared"),
        (TB2_3600, "terminus-2", "harbor", "shared"),
        (TB2_900, "oracle", "harbor", "shared"),
    ]:
        assert w(timeouts, 20, agent, harness, mode) <= b.LIFETIME_SECONDS


def test_run_deadline_is_w_minus_2280():
    bound = b.run_bound(
        tasks(SWE, 13),
        agent="terminus-2",
        harness="harbor",
        grading_mode="patch_transfer",
        parallel=3,
    )
    assert bound.run_deadline_seconds == 83_500  # 85,780 − 2,280
    assert bound.admitted
    assert b.RUN_DEADLINE_OFFSET_SECONDS == b.RUN_OVERHEAD_SECONDS - b.RUN_OVERHEAD_PARTS["cut"]


def test_overhead_and_grace_arithmetic():
    """2,580 = preparation 600 + claim 120 + run start 300 + cut 300 + skew 60 + finish
    resend 600 + collection 600; the hard deadline is the soft + cut + skew + resend = 960."""
    parts = b.RUN_OVERHEAD_PARTS
    assert sum(parts.values()) == b.RUN_OVERHEAD_SECONDS == 2580
    assert parts["skew"] == b.DEADLINE_SKEW_SECONDS == 60
    assert parts["cut"] + parts["skew"] + parts["finish_resend"] == b.HARD_DEADLINE_GRACE_SECONDS
    assert b.phase_budgets()["run_overhead_seconds"] == 2580


def test_install_exec_only_for_oracle_patch_transfer():
    """The grader install exec adds the verifier timeout to V_t only for ``agent: "oracle"``
    patch-transfer trials; model runs and shared oracle runs are unchanged."""
    model = b.task_budget(
        SWE, 2, agent="terminus-2", harness="harbor", grading_mode="patch_transfer"
    )
    oracle = b.task_budget(SWE, 2, agent="oracle", harness="harbor", grading_mode="patch_transfer")
    assert oracle.attempt_seconds - model.attempt_seconds == SWE["verifier"]
    assert oracle.failed_attempt_seconds == model.failed_attempt_seconds
    shared_model = b.task_budget(
        TB2_900, 2, agent="terminus-2", harness="harbor", grading_mode="shared"
    )
    shared_oracle = b.task_budget(
        TB2_900, 2, agent="oracle", harness="harbor", grading_mode="shared"
    )
    assert shared_model == shared_oracle


def test_start_floor_and_build_timeout():
    slow = dict(TB2_900, build=2400)
    fast = b.task_budget(TB2_900, 2, agent="terminus-2", harness="harbor", grading_mode="shared")
    late = b.task_budget(slow, 2, agent="terminus-2", harness="harbor", grading_mode="shared")
    assert late.attempt_seconds - fast.attempt_seconds == 2400 - 1200  # S_t = max(1,200, build)


def test_sum_over_p_rounds_up():
    odd = dict(TB2_900, agent=901)
    budget = b.task_budget(odd, 2, agent="terminus-2", harness="harbor", grading_mode="shared")
    assert budget.work_seconds == 6541
    bound = b.run_bound(
        [{"timeouts": odd, "attempts_allowed": 2}] * 3,
        agent="terminus-2",
        harness="harbor",
        grading_mode="shared",
        parallel=2,
    )
    assert bound.worst_case_seconds == 9812 + 6541 + 2580  # ⌈19,623 / 2⌉ = 9,812


# ------------------------------------------------------------------------------ parallel_trials


@pytest.mark.parametrize(
    ("agent", "harness", "mode", "p"),
    [
        ("terminus-2", "harbor", "shared", 6),
        ("terminus-2", "harbor", "patch_transfer", 6),
        ("oracle", "harbor", "shared", 4),
        ("oracle", "harbor", "patch_transfer", 2),
        ("terminus-2", "harbor", "separate_verifier", 6),
        ("oracle", "harbor", "separate_verifier", 4),
    ],
)
def test_parallel_trials(agent, harness, mode, p):
    """The default before the task count caps it: model runs 6, oracle runs 4 or 2 (patch
    transfer)."""
    assert b.parallel_trials(agent, harness, mode) == p
    assert b.run_parallel_trials(agent, harness, mode, 20) == p
    assert b.run_parallel_trials(agent, harness, mode, 1) == 1


@pytest.mark.parametrize("n", [1, 2, 5, 6, 7, 20, 21])
def test_a_default_never_exceeds_the_tasks(n):
    """Without a request, p = min(default, n): a run never holds more trials than tasks."""
    assert b.run_parallel_trials("terminus-2", "harbor", "shared", n) == min(6, n)
    assert b.run_parallel_trials("oracle", "harbor", "shared", n) == min(4, n)
    assert b.run_parallel_trials("oracle", "harbor", "patch_transfer", n) == min(2, n)
    assert b.max_parallel_trials(n) == min(20, n)


@pytest.mark.parametrize("p", [1, 2, 7, 13, 20])
def test_a_requested_p_from_1_to_the_tasks_is_used(p):
    selection = tasks(TB2_900, 20)
    bound = b.run_bound(
        selection, agent="terminus-2", harness="harbor", grading_mode="shared", parallel=p
    )
    assert bound.parallel_trials == p
    assert bound.worst_case_seconds == -(-20 * 6540 // p) + 6540 + 2580
    oracle = b.run_bound(
        selection, agent="oracle", harness="harbor", grading_mode="shared", parallel=p
    )
    assert oracle.parallel_trials == p


@pytest.mark.parametrize(
    ("n", "p"),
    [(3, 4), (20, 21), (5, 0), (5, -1), (1, 2), (5, True), (5, 2.0), (5, "3")],
)
def test_a_requested_p_outside_1_to_the_tasks_is_refused(n, p):
    with pytest.raises(b.BudgetError):
        b.run_parallel_trials("terminus-2", "harbor", "shared", n, p)
    with pytest.raises(b.BudgetError):
        b.run_bound(
            tasks(TB2_900, n),
            agent="terminus-2",
            harness="harbor",
            grading_mode="shared",
            parallel=p,
        )


def test_max_sandbox_members_is_derived_from_p():
    """Per lane: the trial's members (patch transfer 2: agent and grader; shared 1) and one more
    for a finished trial's member still being deleted: patch transfer 3p, shared 2p. The
    oracle defaults (p = 2 and 4) give 6 and 8."""
    assert b.DELETING_SLACK == 1
    assert b.max_sandbox_members("patch_transfer", 6) == 18
    assert b.max_sandbox_members("shared", 6) == 12
    assert b.max_sandbox_members("patch_transfer", 20) == 60
    assert b.max_sandbox_members("shared", 1) == 2
    for harness, mode, members in (
        ("harbor", "shared", 8),
        ("harbor", "patch_transfer", 6),
    ):
        assert b.max_sandbox_members(mode, b.parallel_trials("oracle", harness, mode)) == members
    with pytest.raises(b.BudgetError):
        b.max_sandbox_members("graded", 3)
    with pytest.raises(b.BudgetError):
        b.max_sandbox_members("shared", 0)


@pytest.mark.parametrize(
    ("agent", "harness", "mode"),
    [
        ("terminus-2", "qa", "shared"),
        ("direct", "harbor", "shared"),
        ("oracle", "qa", "patch_transfer"),
        ("oracle", "harbor", "graded"),
        ("oracle", "other", "shared"),
        ("claude", "harbor", "shared"),
    ],
)
def test_parallel_trials_refuses_unknown_kinds(agent, harness, mode):
    with pytest.raises(b.BudgetError):
        b.parallel_trials(agent, harness, mode)


# ---------------------------------------------------------------------- the split at p = 3 and 4


def test_split_takes_min_p_and_each_runs_size():
    """A selection's p caps each run: 45 SWE-V tasks at p = 20 are 20 + 20 + 5, the last at p 5."""
    selection = tasks(SWE, 45)
    runs = b.split_runs(
        selection, agent="terminus-2", harness="harbor", grading_mode="patch_transfer", parallel=20
    )
    assert [len(run) for run in runs] == [20, 20, 5]
    assert b.split_parallel(20, 5) == 5 and b.split_parallel(None, 5) is None
    with pytest.raises(b.BudgetError):
        b.split_runs(
            selection,
            agent="terminus-2",
            harness="harbor",
            grading_mode="patch_transfer",
            parallel=21,
        )


def test_split_is_the_longest_admitted_prefix():
    selection = tasks(SWE, 9)
    runs = b.split_runs(selection, agent="oracle", harness="harbor", grading_mode="patch_transfer")
    assert [len(run) for run in runs] == [7, 2]
    for run in runs:
        bound = b.run_bound(
            [selection[i] for i in run],
            agent="oracle",
            harness="harbor",
            grading_mode="patch_transfer",
        )
        assert bound.admitted
    longer = b.run_bound(
        selection[:8], agent="oracle", harness="harbor", grading_mode="patch_transfer"
    )
    assert not longer.admitted
    # 45 TB2 oracle tasks: the 20-task limit, not W, decides.
    assert [
        len(r)
        for r in b.split_runs(
            tasks(TB2_900, 45), agent="oracle", harness="harbor", grading_mode="shared"
        )
    ] == [20, 20, 5]


def test_split_refuses_a_task_that_never_fits():
    huge = tasks({"build": 600, "setup": 360, "agent": 72000, "verifier": 72000}, 1)
    with pytest.raises(b.BudgetError):
        b.split_runs(huge, agent="terminus-2", harness="harbor", grading_mode="shared")
    with pytest.raises(b.BudgetError):
        b.split_runs(
            tasks(TB2_900, 2) + huge, agent="terminus-2", harness="harbor", grading_mode="shared"
        )


# ----------------------------------------------------------------------- input refusals


def test_phase_budgets_refuse_another_overhead():
    """A record whose run_overhead_seconds is 2,520 (not 2,580) is refused."""
    phases = dict(b.phase_budgets(), run_overhead_seconds=2520)
    with pytest.raises(b.BudgetError):
        b.check_phases(phases)
    with pytest.raises(b.BudgetError):
        b.run_bound(
            tasks(SWE, 1),
            agent="terminus-2",
            harness="harbor",
            grading_mode="patch_transfer",
            phases=phases,
        )


@pytest.mark.parametrize(
    "phases",
    [
        {k: v for k, v in b.PHASE_BUDGETS.items() if k != "setup"},
        dict(b.PHASE_BUDGETS, extra=1),
        dict(b.PHASE_BUDGETS, setup=True),
        dict(b.PHASE_BUDGETS, setup=360.0),
        dict(b.PHASE_BUDGETS, setup=-1),
    ],
)
def test_phase_budgets_refuse_malformed(phases):
    with pytest.raises(b.BudgetError):
        b.check_phases(phases)


def test_record_phases_are_used():
    """The sandbox API computes W from the record's copied values: a different (valid) phase
    constant moves W."""
    phases = dict(b.phase_budgets(), teardown=400)
    base = b.run_bound(
        tasks(TB2_900, 3), agent="terminus-2", harness="harbor", grading_mode="shared"
    )
    moved = b.run_bound(
        tasks(TB2_900, 3),
        agent="terminus-2",
        harness="harbor",
        grading_mode="shared",
        phases=phases,
    )
    assert moved.tasks[0].attempt_seconds == base.tasks[0].attempt_seconds + 100
    assert moved.worst_case_seconds > base.worst_case_seconds


@pytest.mark.parametrize(
    ("timeouts", "harness"),
    [
        ({"build": 600, "agent": 900, "verifier": 900}, "harbor"),
        (dict(TB2_900, lifetime=7200), "harbor"),
        (dict(TB2_900, agent=900.0), "harbor"),
        (dict(TB2_900, agent=0), "harbor"),
        ({"lifetime": 7200}, "harbor"),
        (TB2_900, "qa"),
    ],
)
def test_timeouts_refused(timeouts, harness):
    agent = "terminus-2"
    with pytest.raises(b.BudgetError):
        b.task_budget(timeouts, 2, agent=agent, harness=harness, grading_mode="shared")


def test_attempts_and_empty_runs_refused():
    with pytest.raises(b.BudgetError):
        b.task_budget(TB2_900, 0, agent="terminus-2", harness="harbor", grading_mode="shared")
    with pytest.raises(b.BudgetError):
        b.run_bound([], agent="terminus-2", harness="harbor", grading_mode="shared")


# ------------------------------------------------------------- pinned sources of constants


def _constants(path: Path) -> dict:
    out = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
        ):
            out[node.targets[0].id] = node.value.value
    return out


def test_phase_constants_match_the_code_that_enforces_them():
    """The pinned sources: each constant equals the code's own (read without importing, so
    both environments check it)."""
    runner = REPO_ROOT / "runners" / "chutes_sandboxes_runner"
    client = _constants(REPO_ROOT / "src" / "chutes_sandboxes" / "client.py")
    lifecycle = _constants(REPO_ROOT / "src" / "chutes_sandboxes" / "lifecycle.py")
    harbor = _constants(runner / "harbor_run.py")
    child = _constants(runner / "child.py")
    gate = _constants(runner / "gate.py")
    assert child["DEFAULT_CAPACITY_WAIT_SECONDS"] == b.CAPACITY_WAIT_SECONDS
    assert client["DEFAULT_CAPACITY_WAIT_SECONDS"] == b.CAPACITY_WAIT_SECONDS
    assert harbor["START_BUDGET_SEC"] == b.GRADER_START_SECONDS
    assert harbor["FINALIZE_ALLOWANCE_SEC"] == b.FINALIZE_ALLOWANCE_SECONDS
    assert harbor["TERMINUS_SETUP_SEC"] == b.SETUP_SECONDS
    assert gate["CALL_DEADLINE"] == b.MODEL_CALL_DEADLINE_SECONDS
    assert client["RESULT_POST_TIMEOUT_SECONDS"] == b.RESULT_POST_SECONDS
    assert harbor["MAX_LIFETIME"] == b.LIFETIME_SECONDS
    # A session's start = capacity wait + create request + the 960 s running wait + one 60 s
    # mkdir exec.
    assert (
        b.SESSION_START_SECONDS
        == b.phase_budgets()["session_start"]
        == (b.CAPACITY_WAIT_SECONDS + b.CREATE_REQUEST_SECONDS + lifecycle["START_BUDGET_SEC"] + 60)
    )


# ------------------------------------------------------------------------- the vectors


def test_vector_file_regenerates_byte_for_byte():
    assert VECTORS.read_text(encoding="utf-8") == b.vectors_text()


def test_vector_cli_check():
    ok = subprocess.run(
        [
            sys.executable,
            "-m",
            "chutes_sandboxes_runner.budgets",
            "--vectors",
            "--check",
            str(VECTORS),
        ],
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0, ok.stderr
    printed = subprocess.run(
        [sys.executable, "-m", "chutes_sandboxes_runner.budgets", "--vectors"],
        capture_output=True,
        text=True,
    )
    assert printed.returncode == 0 and printed.stdout == VECTORS.read_text(encoding="utf-8")


def test_vector_cli_check_fails_on_a_difference(tmp_path):
    changed = json.loads(VECTORS.read_text(encoding="utf-8"))
    changed["runs"][0]["worst_case_seconds"] += 1
    path = tmp_path / "run_budget_v1.json"
    path.write_text(json.dumps(changed, indent=1) + "\n", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "chutes_sandboxes_runner.budgets",
            "--vectors",
            "--check",
            str(path),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1


def test_vectors_hold_the_brief_rows():
    document = json.loads(VECTORS.read_text(encoding="utf-8"))
    runs = {run["name"]: run for run in document["runs"]}
    assert runs["swe-model-13-p3"]["worst_case_seconds"] == 85_780
    assert runs["swe-model-13-p3"]["run_deadline_seconds"] == 83_500
    assert runs["swe-model-20"]["parallel_trials"] == 6
    assert runs["swe-model-20"]["max_sandbox_members"] == 18
    assert runs["swe-model-20"]["admitted"] is True
    assert runs["swe-model-20-p20"]["worst_case_seconds"] == 33_780
    assert runs["swe-model-20-p20"]["max_sandbox_members"] == 60
    assert runs["swe-oracle-7"]["worst_case_seconds"] == 86_280
    assert runs["swe-oracle-7"]["max_sandbox_members"] == 6
    assert runs["swe-oracle-8"]["worst_case_seconds"] == 95_580
    assert document["phase_budgets"]["run_overhead_seconds"] == 2580
    assert document["limits"]["max_parallel_trials"] == 20
    assert document["members_per_trial"] == {
        "shared": 1,
        "patch_transfer": 2,
        "separate_verifier": 1,
    }
    assert document["deleting_slack"] == 1
    for run in document["runs"]:
        bound = b.run_bound(
            run["tasks"],
            agent=run["agent"],
            harness=run["harness"],
            grading_mode=run["grading_mode"],
            parallel=run["parallel_trials_requested"],
            agent_timeout=run.get("agent_timeout_seconds"),
        )
        assert bound.worst_case_seconds == run["worst_case_seconds"]
        assert run["parallel_trials"] == bound.parallel_trials
        assert run["max_sandbox_members"] == b.max_sandbox_members(
            run["grading_mode"], bound.parallel_trials
        )
    splits = {split["name"]: split for split in document["splits"]}
    assert [r["size"] for r in splits["swe-oracle-9"]["runs"]] == [7, 2]
    assert [r["parallel_trials"] for r in splits["swe-model-45-p20"]["runs"]] == [20, 20, 5]
    for case in document["refused"]:
        with pytest.raises(b.BudgetError):
            b.run_parallel_trials(
                case["agent"],
                case["harness"],
                case["grading_mode"],
                case["tasks"],
                case["parallel_trials_requested"],
            )


# ------------------------------------------------------------------------ a task's timeouts


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        ({}, {"build": 600, "setup": 360, "agent": 3600, "verifier": 600}),
        (
            {
                "environment": {"build_timeout_sec": 1800.0},
                "agent": {"timeout_sec": 900.0},
                "verifier": {"timeout_sec": 3000},
            },
            {"build": 1800, "setup": 360, "agent": 900, "verifier": 3000},
        ),
        (
            {"agent": {"timeout_sec": 0}},
            {"build": 600, "setup": 360, "agent": 3600, "verifier": 600},
        ),
    ],
)
def test_harbor_timeouts_read_task_toml_with_harbors_defaults(config, expected):
    assert b.harbor_timeouts(config) == expected


@pytest.mark.parametrize(
    "config",
    [
        {"agent": {"timeout_sec": 900.5}},
        {"verifier": {"timeout_sec": 0}},
        {"environment": {"build_timeout_sec": "600"}},
        {"environment": {"build_timeout_sec": True}},
        {"verifier": {"timeout_sec": float("inf")}},
    ],
)
def test_harbor_timeouts_refuse_what_the_record_cannot_carry(config):
    with pytest.raises(b.BudgetError):
        b.harbor_timeouts(config)


def test_the_task_reading_defaults_are_the_runners():
    """The record's timeouts and the runner's agree: ``harbor_run`` reads them with
    ``harbor_timeouts`` (no default of its own)."""
    harbor = _constants(REPO_ROOT / "runners" / "chutes_sandboxes_runner" / "harbor_run.py")
    assert "DEFAULT_AGENT_TIMEOUT_SEC" not in harbor
    source = (REPO_ROOT / "runners" / "chutes_sandboxes_runner" / "harbor_run.py").read_text()
    assert "budgets.harbor_timeouts(task_cfg)" in source
    for config in ({}, {"agent": {"timeout_sec": 120.0}}):
        timeouts = b.harbor_timeouts(config)
        assert b.task_budget(
            timeouts, 2, agent="terminus-2", harness="harbor", grading_mode="shared"
        )


# -------------------------------------------------------------- Harbor's separate verifier

TB34_8H = {"build": 600, "setup": 360, "agent": 28800, "verifier": 3600}


@pytest.mark.parametrize("agent", ["terminus-2", "oracle"])
def test_a_separate_verifiers_grader_starts_after_the_agent(agent):
    """The separate verifier's row: its two sandboxes run one after the other, so the grader's
    capacity wait, create and start follow the agent phase (in ``d_t``) and a pre-start attempt
    never reaches them (``f_t`` is shared's); no install exec, the oracle's included."""
    sv = b.task_budget(TB34_8H, 2, agent=agent, harness="harbor", grading_mode="separate_verifier")
    shared = b.task_budget(TB34_8H, 2, agent=agent, harness="harbor", grading_mode="shared")
    grader = b.CAPACITY_WAIT_SECONDS + b.CREATE_REQUEST_SECONDS + b.GRADER_START_SECONDS
    assert sv.attempt_seconds == shared.attempt_seconds + grader == 36_900
    assert sv.failed_attempt_seconds == shared.failed_attempt_seconds == 2_070
    assert sv.work_seconds == 36_900 + 2_070


def test_a_run_holds_three_eight_hour_separate_verifier_tasks_at_p_3():
    assert w(TB34_8H, 3, "terminus-2", "harbor", "separate_verifier", 3) == 80_520
    assert w(TB34_8H, 4, "terminus-2", "harbor", "separate_verifier", 3) == 93_510
    runs = b.split_runs(
        tasks(TB34_8H, 7),
        agent="terminus-2",
        harness="harbor",
        grading_mode="separate_verifier",
        parallel=3,
    )
    assert [len(run) for run in runs] == [3, 3, 1]
    assert b.max_sandbox_members("separate_verifier", 3) == b.max_sandbox_members("shared", 3)


def test_the_vectors_carry_the_separate_verifier():
    doc = json.loads(VECTORS.read_text())
    names = {run["name"] for run in doc["runs"] if run["grading_mode"] == "separate_verifier"}
    assert {"tb34-model-8h-3-p3", "tb34-model-8h-4-p3", "deepswe-model-10-p3"} <= names
    assert {
        (row["agent"], row["parallel_trials"])
        for row in doc["parallel_trials"]
        if row["grading_mode"] == "separate_verifier"
    } == {("terminus-2", 6), ("oracle", 4)}


# ------------------------------------------------------------------ the run's agent timeout

POVRAY = {"build": 600, "setup": 360, "agent": 12000, "verifier": 12000}


def test_the_agent_timeout_is_every_tasks_a_t():
    """A run's ``limits.agent_timeout_seconds`` replaces each task's own agent timeout in ``d_t``
    (``f_t`` has no agent phase), so in ``w_t`` and ``W``; the task's other timeouts stay."""
    own = b.task_budget(TB2_900, 2, agent="terminus-2", harness="harbor", grading_mode="shared")
    flat = b.task_budget(
        TB2_900,
        2,
        agent="terminus-2",
        harness="harbor",
        grading_mode="shared",
        agent_timeout=14_400,
    )
    assert flat.attempt_seconds - own.attempt_seconds == 14_400 - 900
    assert flat.failed_attempt_seconds == own.failed_attempt_seconds
    assert (flat.attempt_seconds, flat.work_seconds) == (17_970, 20_040)
    longest = b.task_budget(
        POVRAY, 2, agent="terminus-2", harness="harbor", grading_mode="shared", agent_timeout=14_400
    )
    assert (longest.attempt_seconds, longest.work_seconds) == (29_070, 31_140)
    shorter = b.task_budget(
        POVRAY, 2, agent="terminus-2", harness="harbor", grading_mode="shared", agent_timeout=60
    )
    assert shorter.attempt_seconds == longest.attempt_seconds - (14_400 - 60)
    for n, worst, admitted in ((15, 82_740, True), (16, 86_748, False)):
        bound = b.run_bound(
            tasks(TB2_900, n),
            agent="terminus-2",
            harness="harbor",
            grading_mode="shared",
            parallel=5,
            agent_timeout=14_400,
        )
        assert (bound.worst_case_seconds, bound.admitted) == (worst, admitted)
    parts = b.split_runs(
        tasks(TB2_900, 89),
        agent="terminus-2",
        harness="harbor",
        grading_mode="shared",
        parallel=5,
        agent_timeout=14_400,
    )
    assert [len(part) for part in parts] == [15, 15, 15, 15, 15, 14]


@pytest.mark.parametrize("value", [59, 14_401, 0, True, 900.0, "900"])
def test_an_agent_timeout_outside_60_to_14400_is_refused(value):
    with pytest.raises(b.BudgetError):
        b.check_agent_timeout(value)
    with pytest.raises(b.BudgetError):
        b.task_budget(
            TB2_900,
            2,
            agent="terminus-2",
            harness="harbor",
            grading_mode="shared",
            agent_timeout=value,
        )


def test_the_vectors_carry_runs_and_splits_at_an_agent_timeout():
    """The cases that name ``agent_timeout_seconds`` carry it after ``grading_mode``; every other
    case renders as before (no key)."""
    document = json.loads(VECTORS.read_text(encoding="utf-8"))
    named = [run for run in document["runs"] if "agent_timeout_seconds" in run]
    assert {run["agent_timeout_seconds"] for run in named} >= {60, 14_400}
    assert {run["admitted"] for run in named} == {True, False}
    for run in named:
        keys = list(run)
        assert keys[keys.index("grading_mode") + 1] == "agent_timeout_seconds"
    splits = [split for split in document["splits"] if "agent_timeout_seconds" in split]
    assert {split["name"] for split in splits} >= {"tb21-model-4h-89-p5"}
    assert "agent_timeout_seconds" in document["rules"]


def test_mini_swe_agent_is_a_named_model_agent_of_patch_transfer():
    assert "mini-swe-agent" in b.NAMED_MODEL_AGENTS["harbor"]
    assert b.NAMED_AGENT_MODES == {"mini-swe-agent": "patch_transfer"}
    timed = b.task_budget(
        SWE, 2, agent="mini-swe-agent", harness="harbor", grading_mode="patch_transfer"
    )
    assert timed == b.task_budget(
        SWE, 2, agent="terminus-2", harness="harbor", grading_mode="patch_transfer"
    )
