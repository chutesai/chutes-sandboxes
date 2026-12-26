"""A card_mode run's sandbox creates wait for capacity ``budgets.CARD_CAPACITY_WAIT_SECONDS``
(1,800 s) instead of 600 s: the runner's client takes it once the claimed spec is a card_mode
run's, its siblings too, and every other run's client keeps its wait. The phase budgets stay as
signed (c = 600): the agent sandbox's create waits inside Harbor's environment start (bounded by
S_t), and a patch-transfer grader's create takes any wait past c + r from its own running wait,
so its create and start stay within c + r + g."""

from __future__ import annotations

import asyncio
import types
from typing import Any

import pytest
from chutes_sandboxes_runner import budgets, child, harbor_run

from tests.fakes.runner_td import trial_result
from tests.unit.test_runner_root_mode import _clear_holder, _root_td  # noqa: F401 (autouse)
from tests.unit.test_td_main import _process_state, make_td  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
SHARE = (
    budgets.PHASE_BUDGETS["capacity_wait"]
    + budgets.PHASE_BUDGETS["create_request"]
    + budgets.PHASE_BUDGETS["grader_start"]
)


def test_the_card_capacity_wait_is_a_card_mode_runs_and_no_phase_budget() -> None:
    assert budgets.CARD_CAPACITY_WAIT_SECONDS == 1800
    assert budgets.PHASE_BUDGETS["capacity_wait"] == budgets.CAPACITY_WAIT_SECONDS == 600
    assert child.capacity_wait_of(True) == child.CARD_CAPACITY_WAIT_SECONDS == 1800.0
    assert child.capacity_wait_of(False) == child.DEFAULT_CAPACITY_WAIT_SECONDS == 600.0
    # Within the client's bound (0-3600 s).
    from chutes_sandboxes.credentials import MAX_CAPACITY_WAIT_SECONDS

    assert child.CARD_CAPACITY_WAIT_SECONDS <= MAX_CAPACITY_WAIT_SECONDS


@pytest.mark.parametrize("took", [0.0, 300.0, 630.0, 900.0, 1500.0, 1829.0])
def test_a_graders_create_and_start_stay_within_their_budget(took) -> None:
    budget = harbor_run.grader_start_budget(took)
    if took <= 630.0:
        assert budget == harbor_run.START_BUDGET_SEC  # an ordinary create: unchanged
    assert 0 < budget <= harbor_run.START_BUDGET_SEC
    assert took + budget <= SHARE == 1830


def test_a_create_that_took_the_whole_share_leaves_no_start() -> None:
    assert harbor_run.grader_start_budget(float(SHARE)) <= 0
    assert harbor_run.grader_start_budget(float(budgets.CARD_CAPACITY_WAIT_SECONDS) + 60) <= 0


class GraderClient:
    """A sandbox client whose grader create takes ``took`` seconds on the test's clock."""

    def __init__(self, clock: list[float], took: float) -> None:
        self.clock = clock
        self.took = took
        self.budgets: list[float] = []

    async def create_sandbox(self, body: dict[str, Any], *, idempotency_key: str) -> dict:
        self.clock[0] += self.took
        return {"id": "grader-1"}

    async def wait_running(self, sandbox_id: str, *, budget_seconds: float) -> dict:
        self.budgets.append(budget_seconds)
        return {"id": sandbox_id, "state": "running"}


@pytest.mark.parametrize(("took", "budget"), [(5.0, 1200.0), (1000.0, 830.0)])
async def test_the_graders_running_wait_is_what_its_create_left(took, budget) -> None:
    clock = [0.0]
    client = GraderClient(clock, took)
    spec = types.SimpleNamespace(
        images={"grader": ("build_ref", "ab" * 32)},
        grader_plan={"allow": []},
        console=False,
        run_id="run-1",
        trial_id="trial-1",
    )
    sandboxes: list[dict[str, str]] = []
    grader = await harbor_run._create_grader(
        client,  # type: ignore[arg-type]
        spec,  # type: ignore[arg-type]
        3600,
        sandboxes,
        clock=lambda: clock[0],
    )
    assert grader == "grader-1" and client.budgets == [budget]


async def test_a_grader_create_that_took_its_share_fails_before_any_wait() -> None:
    clock = [0.0]
    client = GraderClient(clock, float(SHARE))
    spec = types.SimpleNamespace(
        images={"grader": ("build_ref", "ab" * 32)},
        grader_plan={"allow": []},
        console=False,
        run_id="run-1",
        trial_id="trial-1",
    )
    sandboxes: list[dict[str, str]] = []
    with pytest.raises(harbor_run.GraderAllocationFailed):
        await harbor_run._create_grader(
            client,  # type: ignore[arg-type]
            spec,  # type: ignore[arg-type]
            3600,
            sandboxes,
            clock=lambda: clock[0],
        )
    assert client.budgets == [] and sandboxes == [{"sandbox_id": "grader-1", "role": "grader"}]


async def test_a_card_mode_runs_client_waits_1800_s_and_its_siblings_too(tmp_path) -> None:
    held: dict[str, Any] = {}

    async def runner(ctx):
        held["wait"] = ctx.client.capacity_wait_seconds
        held["sibling"] = ctx.client._kwargs.get("capacity_wait_seconds")
        held["card"] = ctx.card_mode
        return trial_result(ctx, "failed")

    td, _root = await _root_td(tmp_path, runner=runner)
    await asyncio.wait_for(td.start(), 30)
    assert held == {"wait": 1800.0, "sibling": 1800.0, "card": True}


async def test_every_other_runs_client_keeps_its_wait(tmp_path) -> None:
    held: dict[str, Any] = {}

    async def runner(ctx):
        held["wait"] = ctx.client.capacity_wait_seconds
        held["card"] = ctx.card_mode
        return trial_result(ctx, "failed")

    td = await make_td(tmp_path, runner=runner)
    await asyncio.wait_for(td.start(), 30)
    assert held == {"wait": 600.0, "card": False}
