"""Oracle runs sized with ``budgets.py``. Every expected size here is computed by ``budgets.py``
itself or read from the shared vectors the sandbox API's ``run_budget.py`` is checked against; no
``W`` or run size is written down."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from chutes_sandboxes_runner import budgets
from chutes_sandboxes_runner import seed as seed_mod

from chutes_sandboxes.client import ApiError
from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.anyio
VECTORS = json.loads((REPO_ROOT / budgets.VECTORS_PATH).read_text())
SWE = {"build": 1800, "setup": 360, "agent": 3000, "verifier": 3000}
TB2_900 = {"build": 600, "setup": 360, "agent": 900, "verifier": 900}
SETS = {
    "harbor": ("swebench-verified", "patch_transfer", SWE),
    "tb2": ("terminal-bench-2", "shared", TB2_900),
}


def _record(set_id: str, harness: str, timeouts: dict, n: int, attempts: int = 2) -> dict:
    return {
        "harness": harness,
        "phase_budgets": budgets.phase_budgets(),
        "tasks": [
            {
                "set_id": set_id,
                "task_id": f"t{i:02d}",
                "tree_sha256": f"{i:064x}",
                "timeouts": dict(timeouts),
                "attempts_allowed": attempts,
            }
            for i in range(1, n + 1)
        ],
    }


def _largest_prefixes(entries: list[dict], *, agent: str, harness: str, mode: str) -> list[int]:
    """The run sizes by ``budgets.run_bound`` on every prefix: each run the longest prefix of
    what is left with ``W`` at most the lifetime and at most 20 tasks."""
    sizes, left = [], list(entries)
    while left:
        size = 0
        for n in range(1, min(len(left), budgets.MAX_RUN_TASKS) + 1):
            bound = budgets.run_bound(left[:n], agent=agent, harness=harness, grading_mode=mode)
            if bound.worst_case_seconds <= budgets.LIFETIME_SECONDS:
                size = n
        sizes.append(size)
        left = left[size:]
    return sizes


def test_a_nine_task_swe_selection_splits_at_budgets_own_largest_prefixes() -> None:
    record = _record("swebench-verified", "harbor", SWE, 9)
    tasks = [t["task_id"] for t in record["tasks"]]
    runs = seed_mod.size_runs(
        record, "swebench-verified", tasks, harness="harbor", grading_mode="patch_transfer"
    )
    expected = _largest_prefixes(
        record["tasks"], agent="oracle", harness="harbor", mode="patch_transfer"
    )
    assert [len(run) for run in runs] == expected
    assert [t for run in runs for t in run] == tasks  # in order, each task once
    for run in runs:
        bound = budgets.run_bound(
            [t for t in record["tasks"] if t["task_id"] in run],
            agent="oracle",
            harness="harbor",
            grading_mode="patch_transfer",
        )
        assert bound.admitted and bound.parallel_trials == budgets.parallel_trials(
            "oracle", "harbor", "patch_transfer"
        )
    # One task more in the first run is over the bound: the split is the largest.
    over = budgets.run_bound(
        record["tasks"][: len(runs[0]) + 1],
        agent="oracle",
        harness="harbor",
        grading_mode="patch_transfer",
    )
    assert not over.admitted


def test_a_twenty_task_tb2_selection_of_900_second_tasks_stays_one_run() -> None:
    record = _record("terminal-bench-2", "harbor", TB2_900, 20)
    tasks = [t["task_id"] for t in record["tasks"]]
    assert seed_mod.size_runs(
        record, "terminal-bench-2", tasks, harness="harbor", grading_mode="shared"
    ) == [tasks]


@pytest.mark.parametrize(
    "vector",
    [v for v in VECTORS["splits"] if v["parallel_trials_requested"] is None],
    ids=lambda v: v["name"],
)
def test_the_split_equals_the_shared_vectors(vector: dict[str, Any]) -> None:
    """``p`` is the run kind's default for each run's size (a selection at ``min(6, tasks)`` for
    the model agent; the tool's runs name no ``parallel_trials``), and the split equals the vector
    the sandbox API's computation is checked against."""
    harness = vector["harness"]
    set_id = "x-set"
    record = _record(
        set_id, harness, vector["timeouts"], vector["tasks"], vector["attempts_allowed"]
    )
    tasks = [t["task_id"] for t in record["tasks"]]
    runs = seed_mod.size_runs(
        record,
        set_id,
        tasks,
        harness=harness,
        grading_mode=vector["grading_mode"],
        agent=vector["agent"],
    )
    assert [len(run) for run in runs] == [r["size"] for r in vector["runs"]]
    for run, expected in zip(runs, vector["runs"], strict=True):
        bound = budgets.run_bound(
            [t for t in record["tasks"] if t["task_id"] in run],
            agent=vector["agent"],
            harness=harness,
            grading_mode=vector["grading_mode"],
        )
        assert bound.worst_case_seconds == expected["worst_case_seconds"]


def test_the_tool_sizes_in_candidate_order_from_the_runner_record(tmp_path) -> None:
    record = _record("terminal-bench-2", "harbor", TB2_900, 3)
    ctx = _ctx(tmp_path, record, ["t03", "t01", "t02"])
    assert seed_mod.budget_sizing(ctx, ["t01", "t02", "t03"]) == [["t03", "t01", "t02"]]


def test_the_tool_sizes_each_grader_plan_apart(tmp_path) -> None:
    """The sandbox API refuses a run whose tasks' grader plans differ (``grading_network_mixed``),
    so the tool's runs each hold tasks of one grader plan (the one the served signed list gives the
    task: a listed or an excluded grading_needs_network entry's ``grading_network``, else the
    ``none`` plan), the groups in candidate order; a set of offline tasks is one group."""
    record = _record("terminal-bench-2", "harbor", TB2_900, 4)
    ctx = _ctx(tmp_path, record, ["t01", "t02", "t03", "t04"])
    ctx.cset["grading_mode"] = "patch_transfer"
    tasks = ["t01", "t02", "t03", "t04"]
    assert seed_mod.budget_sizing(ctx, tasks) == [tasks]
    network = {
        "label": "online_grading",
        "hosts": [{"host": "httpbin.org", "ports": [80, 443]}],
        "reason": "the tests call httpbin.org",
    }
    ctx.served_set = {
        "set_id": ctx.set_id,
        "tasks": [{"task_id": "t02", "grading_network": dict(network)}, {"task_id": "t03"}],
        "excluded_tasks": [
            {"task_id": "t04", "reason": "grading_needs_network", "grading_network": dict(network)}
        ],
    }
    assert seed_mod.budget_sizing(ctx, tasks) == [["t01", "t03"], ["t02", "t04"]]
    # t01 now leads the networked group (excluded grading_needs_network, with signed hosts).
    ctx.served_set["excluded_tasks"].append(
        {"task_id": "t01", "reason": "grading_needs_network", "grading_network": dict(network)}
    )
    assert seed_mod.budget_sizing(ctx, tasks) == [["t01", "t02", "t04"], ["t03"]]
    # A candidate task's own field (never a run's source of hosts) changes nothing.
    ctx.cset["tasks"][2]["grading_network"] = dict(network)
    assert seed_mod.budget_sizing(ctx, tasks) == [["t01", "t02", "t04"], ["t03"]]


@pytest.mark.parametrize(
    "change, code",
    [
        ("unlisted", "task_not_in_runner_record"),
        ("other_set", "task_not_in_runner_record"),
        ("other_harness", "runner_record_mismatch"),
        ("too_long", "run_over_bound"),
        ("phases", "runner_record_invalid"),
    ],
)
def test_a_run_the_sizing_does_not_admit_is_refused_locally(tmp_path, change, code) -> None:
    record = _record("terminal-bench-2", "harbor", TB2_900, 2)
    if change == "unlisted":
        record["tasks"].pop()
    elif change == "other_set":
        record["tasks"][1]["set_id"] = "swebench-verified"
    elif change == "other_harness":
        record["harness"] = "qa"
    elif change == "too_long":
        record["tasks"][1]["timeouts"]["agent"] = budgets.LIFETIME_SECONDS
    else:
        record["phase_budgets"]["run_overhead_seconds"] = 2520  # only 2,580
    ctx = _ctx(tmp_path, record, ["t01", "t02"])
    with pytest.raises(seed_mod.SeedRefused) as info:
        seed_mod.budget_sizing(ctx, ["t01", "t02"])
    assert info.value.code == code


class _FakeApi:
    """A fake sandbox API refusing every run as over the lifetime bound (the two computations
    disagree)."""

    def __init__(self) -> None:
        self.posts = 0

    async def whoami(self) -> dict:
        return {"capacity": {"sandbox_role_free": 6, "run_active": False}}

    async def request(self, method: str, path: str, **_: Any) -> Any:
        assert (method, path) == ("POST", "/v1/runs")
        self.posts += 1
        raise ApiError(
            400,
            "invalid_request",
            "worst case exceeds the lifetime",
            details={"reason": "worst_case_exceeds_lifetime"},
        )

    async def start_run(self, body: dict, *, idempotency_key: str, tee: Any = None) -> Any:
        """``SandboxClient.start_run``, which the tool sends its runs through."""
        return await self.request("POST", "/v1/runs", json=body, idempotency_key=idempotency_key)


async def test_the_api_refusing_worst_case_exceeds_lifetime_stops_the_tool(tmp_path) -> None:
    """A ``SeedStop``: the tool stops and never retries a smaller split."""
    record = _record("terminal-bench-2", "harbor", TB2_900, 3)
    ctx = _ctx(tmp_path, record, ["t01", "t02", "t03"])
    sandbox_api = _FakeApi()
    ctx.client = sandbox_api  # type: ignore[assignment]
    with pytest.raises(seed_mod.SeedStop, match="lifetime bound"):
        await seed_mod.seed_oracle_runs(ctx, ["t01", "t02", "t03"], seed_mod.budget_sizing)
    assert sandbox_api.posts == 1


def _ctx(tmp_path: Path, record: dict, order: list[str]) -> seed_mod.SeedContext:
    from chutes_sandboxes.canonical import canonical_sha256

    allow = [{"host": "pypi.org", "ports": [443]}]
    cset = {
        "set_id": "terminal-bench-2",
        "harness": "harbor",
        "grading_mode": "shared",
        "recommended_allow": allow,
        "tasks": [
            {
                "task_id": task_id,
                "tree_sha256": "1" * 64,
                "images": {
                    "agent_ready": {
                        "kind": "build",
                        "repository": f"sandbox/tasks/terminal-bench-2/{task_id}/agent_ready",
                        "manifest_digest": "sha256:" + "2" * 64,
                        "build_record_sha256": "3" * 64,
                    },
                    "grader_ready": None,
                },
            }
            for task_id in order
        ],
    }
    return seed_mod.SeedContext(
        mode="oracle-run",
        sweep="accepting",
        set_id="terminal-bench-2",
        cset=cset,
        candidate_sha256="b" * 64,
        client=None,  # type: ignore[arg-type]
        out=seed_mod.Output(tmp_path / "out", "accepting"),
        api_url="https://sandbox.test",
        runner_record=record,
        runner_record_sha256=canonical_sha256(record),
    )
