"""The seeding tool's mode P. Admission's oracle runs use the free runner slots, at most
``--runner-slots`` (the stack's ``SANDBOX_RUNNER_SLOTS``) in flight, instead of waiting for
``run_active`` false stack-wide; console trials go beside the runs. Mode S (no ``--runner-slots``)
admits one run at a time. A fake sandbox API here bounds its own runs by its runner slots (409
``runner_busy`` past them), as the sandbox API's admission does."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from chutes_sandboxes_runner import seed as seed_mod

from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.client import ApiError

pytestmark = pytest.mark.anyio


class _Response:
    def __init__(self, doc: dict[str, Any]) -> None:
        self._doc = doc

    def json(self) -> dict[str, Any]:
        return self._doc


class _FakeApi:
    """A fake sandbox API's runs as the tool sees them: whoami's capacity (``capacity_script``
    first, then ``run_active`` while any run is active), ``POST /v1/runs`` bounded by its own
    ``slots`` (409 ``runner_busy`` past them, ``after_unknown`` as set), and each run's view read
    ``polls`` times (default 2) before it is completed, which frees its slot."""

    def __init__(self, *, slots: int = 8, polls: dict[str, int] | None = None) -> None:
        self.slots = slots
        self.polls = polls or {}
        self.capacity_script: list[dict[str, Any]] = []
        self.active: dict[str, int] = {}
        self.peak = 0
        self.admitted: list[tuple[str, list[str]]] = []  # (run id, tasks)
        self.keys: list[str] = []  # every POST's Idempotency-Key
        self.whoamis = 0
        self.busy = 0
        self.after_unknown = False
        self.max_posts: int | None = None  # a POST past it fails the test at once

    async def whoami(self) -> dict[str, Any]:
        self.whoamis += 1
        if self.capacity_script:
            return {"capacity": self.capacity_script.pop(0)}
        return {"capacity": {"sandbox_role_free": 6, "run_active": bool(self.active)}}

    async def start_run(
        self, body: dict[str, Any], *, idempotency_key: str, tee: str | None = None
    ) -> dict[str, Any]:
        self.keys.append(idempotency_key)
        if self.max_posts is not None and len(self.keys) > self.max_posts:
            raise AssertionError(f"POST {len(self.keys)} of at most {self.max_posts}")
        if len(self.active) >= self.slots:
            self.busy += 1
            error = ApiError(409, "runner_busy", "A run is queued or running")
            error.after_unknown = self.after_unknown
            raise error
        run_id = f"run-{len(self.admitted) + 1}"
        self.admitted.append((run_id, list(body["tasks"])))
        self.active[run_id] = self.polls.get(run_id, 2)
        self.peak = max(self.peak, len(self.active))
        return {"id": run_id, "state": "queued"}

    async def request(self, method: str, path: str, **_: Any) -> _Response:
        assert method == "GET" and path.startswith("/v1/runs/"), (method, path)
        run_id = path.rsplit("/", 1)[1]
        left = self.active.get(run_id, 0)
        if left <= 1:
            self.active.pop(run_id, None)
            return _Response({"id": run_id, "state": "completed"})
        self.active[run_id] = left - 1
        return _Response({"id": run_id, "state": "running"})


def _ctx(
    tmp_path: Path, sandbox_api: _FakeApi, n: int, slots: int | None
) -> tuple[seed_mod.SeedContext, list]:
    """A TB2 candidate of ``n`` tasks with a runner record, on ``sandbox_api``; the sleeps it
    took."""
    tasks = [f"t{i:02d}" for i in range(1, n + 1)]
    record = {
        "harness": "harbor",
        "tasks": [{"set_id": "terminal-bench-2", "task_id": t} for t in tasks],
    }
    cset = {
        "set_id": "terminal-bench-2",
        "harness": "harbor",
        "grading_mode": "shared",
        "recommended_allow": [{"host": "pypi.org", "ports": [443]}],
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
            for task_id in tasks
        ],
    }
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        await asyncio.sleep(0)

    ctx = seed_mod.SeedContext(
        mode="oracle-run",
        sweep="discovery",
        set_id="terminal-bench-2",
        cset=cset,
        candidate_sha256="b" * 64,
        client=sandbox_api,  # type: ignore[arg-type]
        out=seed_mod.Output(tmp_path / "out", "discovery"),
        api_url="https://sandbox.test",
        runner_record=record,
        runner_record_sha256=canonical_sha256(record),
        sleep=sleep,
        poll_seconds=7.0,
        runner_slots=slots,
    )
    return ctx, slept


def _pairs(ctx: seed_mod.SeedContext, pending: list[str]) -> list[list[str]]:
    """A sizer of two tasks a run, in the pending order."""
    return [pending[i : i + 2] for i in range(0, len(pending), 2)]


def _processing(monkeypatch, script: dict[str, Any] | None = None) -> list[tuple[str, list[str]]]:
    """``process_run`` and ``fetch_export`` stubbed: each run's export is its id, and processing
    it answers ``script[run id]`` (the tasks it queues, or an exception it raises). Returns the
    runs processed, in order: (run id, the tasks the request named)."""
    processed: list[tuple[str, list[str]]] = []

    def process_run(ctx, view, data, request):
        assert data == str(view["id"]).encode() and view["state"] == "completed"
        processed.append((str(view["id"]), list(request["tasks"])))
        outcome = (script or {}).get(str(view["id"]), [])
        if isinstance(outcome, Exception):
            raise outcome
        return list(outcome)

    async def fetch_export(ctx, run_id: str) -> bytes:
        return run_id.encode()

    monkeypatch.setattr(seed_mod, "process_run", process_run)
    monkeypatch.setattr(seed_mod, "fetch_export", fetch_export)
    return processed


async def test_mode_p_keeps_at_most_runner_slots_runs_in_flight_beside_active_runs(
    tmp_path, monkeypatch
) -> None:
    """Five runs, three slots: three admitted at once while ``run_active`` reads true (mode P
    never waits for it), the next ones as slots free; every task in exactly one run, each run
    after its own capacity read."""
    sandbox_api = _FakeApi(polls={"run-1": 1, "run-2": 3, "run-3": 5})
    processed = _processing(monkeypatch)
    ctx, slept = _ctx(tmp_path, sandbox_api, 10, slots=3)
    tasks = [f"t{i:02d}" for i in range(1, 11)]
    await seed_mod.seed_oracle_runs(ctx, tasks, _pairs)
    assert sandbox_api.peak == 3 and sandbox_api.busy == 0
    assert sandbox_api.whoamis == 5  # one capacity read per admission, no pause
    assert [tasks for _id, tasks in sandbox_api.admitted] == [
        tasks[i : i + 2] for i in range(0, 10, 2)
    ]
    assert sorted(run for run, _tasks in processed) == [f"run-{n}" for n in range(1, 6)]
    assert processed[0][0] == "run-1"  # the first to end is processed first
    assert len(slept) == 1 + 3 + 5 + 2 + 2  # one per run poll: no capacity pause


async def test_mode_s_is_unchanged_one_run_at_a_time_after_run_active_reads_false(
    tmp_path, monkeypatch
) -> None:
    """Mode S (no ``--runner-slots``): one run in flight, and each admission waits until
    ``run_active`` reads false (here another caller's run is active at first)."""
    sandbox_api = _FakeApi()
    sandbox_api.capacity_script = [{"sandbox_role_free": 6, "run_active": True}]
    processed = _processing(monkeypatch)
    ctx, slept = _ctx(tmp_path, sandbox_api, 6, slots=None)
    await seed_mod.seed_oracle_runs(ctx, [f"t{i:02d}" for i in range(1, 7)], _pairs)
    assert sandbox_api.peak == 1 and len(sandbox_api.admitted) == 3
    assert sandbox_api.whoamis == 4  # the first read paused (run_active true), then one per run
    assert [run for run, _tasks in processed] == ["run-1", "run-2", "run-3"]
    assert len(slept) == 1 + 3 * 2  # the pause, then each run's two polls


@pytest.mark.parametrize("slots", [None, 3])
async def test_low_sandbox_role_capacity_still_pauses_in_both_modes(
    tmp_path, monkeypatch, slots
) -> None:
    """The capacity pause stands in mode P: below 2 free sandbox-role members the admission
    pauses."""
    sandbox_api = _FakeApi()
    sandbox_api.capacity_script = [
        {"sandbox_role_free": 1, "run_active": False},
        {"sandbox_role_free": "2", "run_active": False},  # not an integer: no capacity
    ]
    _processing(monkeypatch)
    ctx, slept = _ctx(tmp_path, sandbox_api, 2, slots=slots)
    await seed_mod.seed_oracle_runs(ctx, ["t01", "t02"], _pairs)
    assert sandbox_api.whoamis == 3 and len(sandbox_api.admitted) == 1
    assert slept[:2] == [ctx.poll_seconds] * 2


async def test_mode_p_pauses_on_runner_busy_and_submits_again_under_a_new_key(
    tmp_path, monkeypatch
) -> None:
    """The sandbox API has fewer free slots than ``--runner-slots`` (another caller's runs hold
    some): its 409 ``runner_busy`` is paused out and the run submitted again, each POST under its
    own Idempotency-Key; the API's bound holds and every run is processed."""
    sandbox_api = _FakeApi(slots=1)
    processed = _processing(monkeypatch)
    ctx, _slept = _ctx(tmp_path, sandbox_api, 6, slots=3)
    await seed_mod.seed_oracle_runs(ctx, [f"t{i:02d}" for i in range(1, 7)], _pairs)
    assert (
        sandbox_api.peak == 1 and sandbox_api.busy > 0 and ctx.runner_busy_waits == sandbox_api.busy
    )
    assert len(sandbox_api.keys) == len(set(sandbox_api.keys)) == 3 + sandbox_api.busy
    assert sorted(run for run, _tasks in processed) == ["run-1", "run-2", "run-3"]


async def test_runner_busy_is_a_refusal_in_mode_s_and_after_an_unknown_outcome(
    tmp_path, monkeypatch
) -> None:
    """Mode S refuses ``runner_busy``. In mode P a ``runner_busy`` whose request may
    have been admitted by an earlier attempt (``after_unknown``) is a refusal too: submitting
    again under a new key could run the same tasks twice."""
    for slots in (None, 3):
        sandbox_api = _FakeApi(slots=0)
        sandbox_api.after_unknown = slots is not None
        sandbox_api.max_posts = 1
        _processing(monkeypatch)
        ctx, _slept = _ctx(tmp_path / str(slots), sandbox_api, 2, slots=slots)
        with pytest.raises(seed_mod.SeedRefused) as info:
            await seed_mod.seed_oracle_runs(ctx, ["t01", "t02"], _pairs)
        assert info.value.code == "runner_busy"
        assert len(sandbox_api.keys) == 1 and ctx.runner_busy_waits == 0


async def test_requeued_tasks_are_submitted_again_in_mode_p(tmp_path, monkeypatch) -> None:
    """A task a run queues (an established cut, an incomplete trial) joins the pending tasks and
    is submitted in a later run, once."""
    sandbox_api = _FakeApi(polls={"run-1": 1, "run-2": 4})
    processed = _processing(monkeypatch, {"run-1": ["t02"]})
    ctx, _slept = _ctx(tmp_path, sandbox_api, 4, slots=2)
    await seed_mod.seed_oracle_runs(ctx, ["t01", "t02", "t03", "t04"], _pairs)
    assert [tasks for _id, tasks in sandbox_api.admitted] == [
        ["t01", "t02"],
        ["t03", "t04"],
        ["t02"],
    ]
    assert sorted(run for run, _tasks in processed) == ["run-1", "run-2", "run-3"]


async def test_a_stop_starts_no_further_run_and_finishes_the_runs_in_flight(
    tmp_path, monkeypatch, capsys
) -> None:
    """A ``SeedStop`` in mode P: the run that raised it stops the admissions; the two runs already
    in flight are polled to their end and processed (their lines and records written), the last
    two runs never start, and the tool raises the stop."""
    sandbox_api = _FakeApi(polls={"run-1": 1, "run-2": 3, "run-3": 4})
    processed = _processing(monkeypatch, {"run-1": seed_mod.SeedStop("run run-1: a failing rule")})
    ctx, _slept = _ctx(tmp_path, sandbox_api, 10, slots=3)
    with pytest.raises(seed_mod.SeedStop, match="run-1: a failing rule"):
        await seed_mod.seed_oracle_runs(ctx, [f"t{i:02d}" for i in range(1, 11)], _pairs)
    assert [run for run, _tasks in sandbox_api.admitted] == ["run-1", "run-2", "run-3"]
    assert [run for run, _tasks in processed] == ["run-1", "run-2", "run-3"]
    assert sandbox_api.active == {}  # nothing left running unwatched
    assert "no further run starts; waiting for 2 run(s) in flight" in capsys.readouterr().err


async def test_a_stop_while_an_admission_waits_for_capacity_starts_no_further_run(
    tmp_path, monkeypatch
) -> None:
    """The next admission pauses on low sandbox-role capacity while the run in flight ends with
    a ``SeedStop``: that admission reads no further capacity and sends no POST, so the stopped run
    stays the only one."""
    sandbox_api = _FakeApi(polls={"run-1": 1})
    sandbox_api.capacity_script = [{"sandbox_role_free": 6, "run_active": False}] + [
        {"sandbox_role_free": 1, "run_active": True}
    ] * 6
    processed = _processing(monkeypatch, {"run-1": seed_mod.SeedStop("run run-1: a failing rule")})
    ctx, _slept = _ctx(tmp_path, sandbox_api, 4, slots=2)
    with pytest.raises(seed_mod.SeedStop, match="run-1: a failing rule"):
        await seed_mod.seed_oracle_runs(ctx, ["t01", "t02", "t03", "t04"], _pairs)
    assert [run for run, _tasks in sandbox_api.admitted] == ["run-1"] and len(sandbox_api.keys) == 1
    assert processed == [("run-1", ["t01", "t02"])]
    assert sandbox_api.capacity_script  # the pause ended at the stop, before the capacity freed


async def test_a_stop_while_an_admission_waits_on_runner_busy_starts_no_further_run(
    tmp_path, monkeypatch
) -> None:
    """The same while the next admission pauses on the sandbox API's ``runner_busy`` (another caller
    holds the other slots): once the run in flight has stopped, no POST is sent again."""
    sandbox_api = _FakeApi(slots=1, polls={"run-1": 2})
    processed = _processing(monkeypatch, {"run-1": seed_mod.SeedStop("run run-1: a failing rule")})
    ctx, _slept = _ctx(tmp_path, sandbox_api, 4, slots=2)
    with pytest.raises(seed_mod.SeedStop, match="run-1: a failing rule"):
        await seed_mod.seed_oracle_runs(ctx, ["t01", "t02", "t03", "t04"], _pairs)
    assert [run for run, _tasks in sandbox_api.admitted] == ["run-1"]
    assert sandbox_api.busy > 0 and len(sandbox_api.keys) == 1 + sandbox_api.busy
    assert processed == [("run-1", ["t01", "t02"])] and sandbox_api.active == {}


async def test_a_refusal_while_runs_are_in_flight_finishes_them_first(
    tmp_path, monkeypatch
) -> None:
    """A refusal at an admission (here the sandbox API's ``tee_not_offered``) is a stop as in mode
    S; the run already in flight is still finished and processed before the refusal is raised."""
    sandbox_api = _FakeApi(polls={"run-1": 3})
    real = sandbox_api.start_run

    async def start_run(body, *, idempotency_key, tee=None):
        if sandbox_api.admitted:
            raise ApiError(400, "tee_not_offered", "no such TEE")
        return await real(body, idempotency_key=idempotency_key, tee=tee)

    sandbox_api.start_run = start_run  # type: ignore[method-assign]
    processed = _processing(monkeypatch)
    ctx, _slept = _ctx(tmp_path, sandbox_api, 4, slots=2)
    with pytest.raises(seed_mod.SeedRefused) as info:
        await seed_mod.seed_oracle_runs(ctx, ["t01", "t02", "t03", "t04"], _pairs)
    assert info.value.code == "tee_not_offered"
    assert processed == [("run-1", ["t01", "t02"])]


async def test_several_stops_raise_the_seed_stop_naming_the_others(tmp_path, monkeypatch) -> None:
    sandbox_api = _FakeApi(polls={"run-1": 2, "run-2": 2})
    _processing(
        monkeypatch,
        {"run-1": seed_mod.SeedStop("first"), "run-2": seed_mod.SeedStop("second")},
    )
    ctx, _slept = _ctx(tmp_path, sandbox_api, 4, slots=2)
    with pytest.raises(seed_mod.SeedStop) as info:
        await seed_mod.seed_oracle_runs(ctx, ["t01", "t02", "t03", "t04"], _pairs)
    assert str(info.value) == "first (also: SeedStop: second)"


def test_the_stop_puts_a_seed_stop_before_any_other(capsys) -> None:
    refused = seed_mod.SeedRefused("tee_not_offered", "no such TEE")
    stop = seed_mod.SeedStop("a failing rule")
    other = RuntimeError("lost")
    assert seed_mod.the_stop([refused]) is refused
    first = seed_mod.the_stop([refused, stop])
    assert isinstance(first, seed_mod.SeedStop)
    assert str(first) == "a failing rule (also: SeedRefused: tee_not_offered: no such TEE)"
    assert seed_mod.the_stop([refused, other]) is refused
    assert "also stopped: RuntimeError: lost" in capsys.readouterr().err


@pytest.mark.parametrize("slots", [None, 3])
async def test_console_trials_go_beside_active_runs_only_in_mode_p(tmp_path, slots) -> None:
    """A console trial's capacity read: mode S waits while a run is active, mode P does not."""
    sandbox_api = _FakeApi()
    sandbox_api.capacity_script = [
        {"sandbox_role_free": 6, "run_active": True},
        {"sandbox_role_free": 6, "run_active": False},
    ]
    ctx, slept = _ctx(tmp_path, sandbox_api, 1, slots=slots)
    ctx.mode = "console"
    capacity = await seed_mod.wait_for_capacity(ctx)
    assert capacity["run_active"] is (slots is not None)
    assert sandbox_api.whoamis == (1 if slots is not None else 2)
    assert len(slept) == (0 if slots is not None else 1)


@pytest.mark.parametrize("value", [str(n) for n in range(1, seed_mod.RUNNER_SLOTS_MAX + 1)])
def test_runner_slots_takes_the_stacks_slot_count(value) -> None:
    assert seed_mod.runner_slots(value) == int(value)


@pytest.mark.parametrize("value", ["0", "17", "06", " 6", "6 ", "+6", "-1", "six", ""])
def test_runner_slots_refuses_any_other_spelling(value, tmp_path, capsys) -> None:
    with pytest.raises(SystemExit):
        seed_mod.parser().parse_args(
            [
                "--mode",
                "oracle-run",
                "--sweep",
                "discovery",
                "--candidate",
                "c.json",
                "--candidate-sha256",
                "0" * 64,
                "--set",
                "s",
                "--tasks",
                "t",
                "--platform-endpoints",
                "p.json",
                "--api-url",
                "https://sandbox.test",
                "--password-file",
                "pw",
                "--out-dir",
                str(tmp_path),
                "--runner-slots",
                value,
            ]
        )
    assert "--runner-slots" in capsys.readouterr().err


async def test_a_full_stack_member_cap_is_waited_out_in_either_mode(tmp_path, monkeypatch) -> None:
    """The sandbox API's retryable 503 ``capacity_unavailable`` ``stack_members`` (its stack member
    cap has no room for the run now; nothing was created) is paused out in mode S and mode P, and
    the run submitted again under a new key; after an unknown outcome it is a refusal."""

    class _Full(_FakeApi):
        def __init__(self, full: int, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            self.full = full

        async def start_run(self, body, *, idempotency_key, tee=None):
            if self.full:
                self.full -= 1
                self.keys.append(idempotency_key)
                error = ApiError(
                    503,
                    "capacity_unavailable",
                    "no room",
                    details={"reason": "stack_members"},
                )
                error.after_unknown = self.after_unknown
                raise error
            return await super().start_run(body, idempotency_key=idempotency_key, tee=tee)

    for slots in (None, 3):
        sandbox_api = _Full(2)
        _processing(monkeypatch)
        ctx, _slept = _ctx(tmp_path / f"ok-{slots}", sandbox_api, 2, slots=slots)
        await seed_mod.seed_oracle_runs(ctx, ["t01", "t02"], _pairs)
        assert ctx.runner_busy_waits == 2 and len(sandbox_api.admitted) == 1
        assert len(sandbox_api.keys) == len(set(sandbox_api.keys)) == 3
    sandbox_api = _Full(1)
    sandbox_api.after_unknown = True
    _processing(monkeypatch)
    ctx, _slept = _ctx(tmp_path / "unknown", sandbox_api, 2, slots=3)
    with pytest.raises(seed_mod.SeedRefused) as info:
        await seed_mod.seed_oracle_runs(ctx, ["t01", "t02"], _pairs)
    assert info.value.code == "capacity_unavailable"
