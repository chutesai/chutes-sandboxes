"""A run's limits beyond the four every spec signs: ``limits.agent_timeout_seconds`` (every task's
agent timeout, 60 to 14,400 s), ``limits.card_mode`` with ``limits.call_deadline_seconds`` (a
card_mode run's per-call model deadline, 540 to 1,800 s), and a model run's ``budget.trial``
within the sandbox API's trial-cap settings.

* The runner recomputes the spec's budgets at its agent timeout and refuses limits the API would
  not sign (``td_main.run_limit_problems``): on an oracle run or a qa run, out of bounds, card_mode
  without its deadline or the deadline without card_mode.
* The trial context carries them as plain values (``child.run_limits``: ``call_deadline``,
  ``card_mode``, ``agent_timeout``); a card_mode run's gate takes the deadline
  (``td_main.call_deadline_of``).
* Run spec v6 and v7 take the keys (optional; v6 also the agent mini-swe-agent, which runs only a
  patch-transfer set that names it).
* The client sets them on a run request or a batch's run settings (``with_run_limits``).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from chutes_sandboxes_runner import budgets, child, td_main
from chutes_sandboxes_runner.results import validate_run_spec

from chutes_sandboxes import batch
from chutes_sandboxes.client import with_run_limits
from tests.unit.test_td_main import make_run

V6 = "chutes.sandbox-run-spec.v6"
SCHEMAS = Path(batch.__file__).parent / "schemas"


def _v6(spec: dict[str, Any]) -> dict[str, Any]:
    """A ``make_run`` spec (run spec v8) in run spec v6's form: the isolated boundary, and the QA
    fields null."""
    out = copy.deepcopy(spec)
    out["schema"] = V6
    out["boundary"] = {"mode": "isolated"}
    out["set"]["qa"] = None
    out["qa"] = None
    return out


def _at_timeout(spec: dict[str, Any], record: dict[str, Any], timeout: int) -> None:
    """``spec`` with ``limits.agent_timeout_seconds`` and its budgets, W and deadline at it."""
    agent = td_main.budget_agent(spec["set"]["harness"], spec["agent"])
    harness, mode = spec["set"]["harness"], spec["set"]["grading_mode"]
    for task in spec["tasks"]:
        budget = budgets.task_budget(
            task["timeouts"],
            task["attempts_allowed"],
            agent=agent,
            harness=harness,
            grading_mode=mode,
            agent_timeout=timeout,
        )
        task["budget"] = {
            "attempt_seconds": budget.attempt_seconds,
            "failed_attempt_seconds": budget.failed_attempt_seconds,
        }
    bound = budgets.run_bound(
        record["tasks"],
        agent=agent,
        harness=harness,
        grading_mode=mode,
        parallel=spec["parallel_trials"],
        agent_timeout=timeout,
    )
    spec["limits"]["agent_timeout_seconds"] = timeout
    spec["limits"]["worst_case_seconds"] = bound.worst_case_seconds
    spec["limits"]["run_deadline_seconds"] = bound.run_deadline_seconds


@pytest.mark.parametrize("version", [6, 7, 8, 9])
def test_every_run_spec_version_takes_a_tasks_storage_class(version) -> None:
    """``tasks[].storage_class``: optional, ``scratch`` or absent, in each version's own schema,
    whose task takes no key it does not name."""
    schema = json.loads((SCHEMAS / f"run-spec.v{version}.json").read_text())
    task = schema["properties"]["tasks"]["items"]
    if "oneOf" in task:  # v6: a Harbor task or a QA item
        task = schema["$defs"]["task"]
    assert task["additionalProperties"] is False and "storage_class" not in task["required"]
    assert task["properties"]["storage_class"]["enum"] == ["scratch"]


@pytest.mark.parametrize("form", ["v8", "v6"])
def test_a_spec_with_a_storage_class_validates(form) -> None:
    spec, _ = _model_run()
    spec = _v6(spec) if form == "v6" else spec
    validate_run_spec(spec)
    spec["tasks"][1]["storage_class"] = "scratch"
    validate_run_spec(spec)
    for key, value in (
        ("storage_class", None),
        ("storage_class", "disk"),
        ("storage_klass", "scratch"),
    ):
        bad = copy.deepcopy(spec)
        bad["tasks"][0][key] = value
        with pytest.raises(jsonschema.ValidationError):
            validate_run_spec(bad)


def _model_run(task_ids=("t1", "t2", "t3")) -> tuple[dict[str, Any], dict[str, Any]]:
    spec, record = make_run("GT-01", task_ids=list(task_ids))
    assert spec["agent"] != "oracle" and spec["budget"] is not None
    return spec, record


# ------------------------------------------------------------------ the recomputation


@pytest.mark.parametrize("timeout", [60, 900, 14_400])
def test_the_budgets_are_recomputed_at_the_specs_agent_timeout(timeout) -> None:
    spec, record = _model_run()
    _at_timeout(spec, record, timeout)
    assert td_main.recompute_spec(spec, record) == []
    assert td_main.run_limit_problems(spec) == []
    # The tasks' timeouts stay the record's; a spec whose budgets are at the task's own agent
    # timeout while it names another is a mismatch.
    assert spec["tasks"][0]["timeouts"] == record["tasks"][0]["timeouts"]
    stale, _ = _model_run()
    stale["limits"]["agent_timeout_seconds"] = timeout
    problems = td_main.recompute_spec(stale, record)
    if timeout != record["tasks"][0]["timeouts"]["agent"]:
        assert "t1.budget" in problems and "worst_case_seconds" in problems


@pytest.mark.parametrize(
    ("edit", "problem"),
    [
        (lambda s: s["limits"].update(agent_timeout_seconds=59), "limits.agent_timeout_seconds"),
        (
            lambda s: s["limits"].update(agent_timeout_seconds=14_401),
            "limits.agent_timeout_seconds",
        ),
        (lambda s: s["limits"].update(agent_timeout_seconds=True), "limits.agent_timeout_seconds"),
        (lambda s: s["limits"].update(card_mode=True), "limits.card_mode"),
        (lambda s: s["limits"].update(call_deadline_seconds=1_800), "limits.card_mode"),
        (
            lambda s: s["limits"].update(card_mode=False, call_deadline_seconds=1_800),
            "limits.card_mode",
        ),
        (
            lambda s: s["limits"].update(card_mode=True, call_deadline_seconds=539),
            "limits.card_mode",
        ),
        (
            lambda s: s["limits"].update(card_mode=True, call_deadline_seconds=1_801),
            "limits.card_mode",
        ),
        (lambda s: s["budget"]["trial"].update(requests=0), "budget.trial"),
        (lambda s: s["budget"]["trial"].update(requests=10_001), "budget.trial"),
        (lambda s: s["budget"]["trial"].update(tokens=400_000_001), "budget.trial"),
        (lambda s: s["budget"]["trial"].update(tokens="20000000"), "budget.trial"),
    ],
)
def test_limits_the_api_would_not_sign_are_refused(edit, problem) -> None:
    spec, _record = _model_run()
    edit(spec)
    assert problem in td_main.run_limit_problems(spec)


@pytest.mark.parametrize(
    "trial",
    [
        {"requests": 500, "tokens": 20_000_000},
        {"requests": 2_000, "tokens": 40_000_000},
        {"requests": 1, "tokens": 1},
        {"requests": 10_000, "tokens": 400_000_000},
    ],
)
def test_a_trial_budget_within_the_settings_bounds_is_taken(trial) -> None:
    spec, record = _model_run()
    spec["budget"]["trial"] = dict(trial)
    assert td_main.run_limit_problems(spec) == []
    assert td_main.recompute_spec(spec, record) == []


def test_the_limits_are_a_harbor_model_runs_only() -> None:
    spec, _record = _model_run()
    card = {"card_mode": True, "call_deadline_seconds": 1_800}
    for edit in ({"agent_timeout_seconds": 900}, card):
        oracle = copy.deepcopy(spec)
        oracle["agent"] = "oracle"
        oracle["limits"].update(edit)
        assert td_main.run_limit_problems(oracle) != []
        qa = copy.deepcopy(spec)
        qa["set"]["harness"] = "qa"
        qa["limits"].update(edit)
        assert td_main.run_limit_problems(qa) != []
        model = copy.deepcopy(spec)
        model["limits"].update(edit)
        assert td_main.run_limit_problems(model) == []


def test_the_call_deadline_is_a_card_mode_runs_only() -> None:
    spec, _record = _model_run()
    assert td_main.call_deadline_of(spec) is None
    spec["limits"].update(card_mode=True, call_deadline_seconds=1_800)
    assert td_main.call_deadline_of(spec) == 1_800
    spec["limits"]["card_mode"] = False
    assert td_main.call_deadline_of(spec) is None


def test_mini_swe_agent_runs_only_a_patch_transfer_set_that_names_it() -> None:
    spec, _record = _model_run()
    spec["agent"] = "mini-swe-agent"
    for mode, agents, refused in (
        ("patch_transfer", ["mini-swe-agent", "terminus-2"], False),
        ("patch_transfer", ["terminus-2"], True),
        ("shared", ["mini-swe-agent"], True),
    ):
        named = copy.deepcopy(spec)
        named["set"]["grading_mode"] = mode
        named["set"]["agents"] = agents
        assert (td_main.agent_problems(named) == [td_main.AGENT_NOT_ALLOWED]) is refused
    unnamed = copy.deepcopy(spec)
    unnamed["set"]["grading_mode"] = "patch_transfer"
    assert td_main.agent_problems(unnamed) == [td_main.AGENT_NOT_ALLOWED]
    assert td_main.budget_agent("harbor", "mini-swe-agent") == "terminus-2"


# ------------------------------------------------------------------ the trial context


def test_the_trial_context_carries_the_run_limits() -> None:
    spec, _record = _model_run()
    assert child.run_limits(spec) == {
        "call_deadline": None,
        "card_mode": False,
        "agent_timeout": None,
    }
    spec["limits"].update(agent_timeout_seconds=14_400, card_mode=True, call_deadline_seconds=1_800)
    assert child.run_limits(spec) == {
        "call_deadline": 1_800.0,
        "card_mode": True,
        "agent_timeout": 14_400,
    }
    fields = child.TrialContext.__dataclass_fields__
    assert (fields["call_deadline"].default, fields["card_mode"].default) == (None, False)
    assert fields["agent_timeout"].default is None


# ------------------------------------------------------------------ the schemas


def test_run_spec_v6_takes_the_optional_limits() -> None:
    spec, record = _model_run()
    plain = _v6(spec)
    validate_run_spec(plain)
    card = copy.deepcopy(plain)
    _at_timeout(card, record, 14_400)
    card["limits"].update(card_mode=True, call_deadline_seconds=1_800)
    validate_run_spec(card)
    for edit in (
        lambda s: s["limits"].pop("call_deadline_seconds"),
        lambda s: s["limits"].pop("card_mode"),
        lambda s: s["limits"].update(card_mode=False),
        lambda s: s["limits"].update(agent_timeout_seconds=14_401),
        lambda s: s["limits"].update(call_deadline_seconds=1_801),
        lambda s: s["limits"].update(other=1),
    ):
        changed = copy.deepcopy(card)
        edit(changed)
        with pytest.raises(jsonschema.ValidationError):
            validate_run_spec(changed)
    mini = copy.deepcopy(plain)
    mini["agent"] = "mini-swe-agent"
    validate_run_spec(mini)


def test_run_specs_v8_and_v9_take_none_of_them() -> None:
    spec, _record = _model_run()
    spec["limits"]["agent_timeout_seconds"] = 900
    with pytest.raises(jsonschema.ValidationError):
        validate_run_spec(spec)


# ------------------------------------------------------------------ the client


def test_the_client_sets_the_limits_only_when_given() -> None:
    body = {"set_id": "s", "tasks": ["t"]}
    assert with_run_limits(body) == body
    assert with_run_limits(body, agent_timeout_seconds=14_400, card_mode=True) == {
        **body,
        "agent_timeout_seconds": 14_400,
        "card_mode": True,
    }
    for bad in (59, 14_401, True, 900.0):
        with pytest.raises(ValueError):
            with_run_limits(body, agent_timeout_seconds=bad)
    request = {"selection": {"set_id": "s"}, "run": {"agent": "terminus-2"}}
    assert batch.with_run_limits(request) == request
    assert batch.with_run_limits(request, agent_timeout_seconds=900)["run"] == {
        "agent": "terminus-2",
        "agent_timeout_seconds": 900,
    }
    assert batch.with_run_limits(request, card_mode=True)["run"]["card_mode"] is True
    assert request == {"selection": {"set_id": "s"}, "run": {"agent": "terminus-2"}}


@pytest.mark.anyio
async def test_start_run_and_the_batch_calls_send_them() -> None:
    sent: list[tuple[str, str, dict[str, Any]]] = []

    class Response:
        status_code = 200
        headers: dict[str, str] = {}

        def json(self) -> dict[str, Any]:
            return {}

    class Client:
        async def request(self, method, path, *, json=None, idempotency_key=None):
            sent.append((method, path, json))
            return Response()

    from chutes_sandboxes.client import SandboxClient

    client = Client()
    await SandboxClient.start_run(
        client,  # type: ignore[arg-type]
        {"set_id": "s", "tasks": ["t"]},
        idempotency_key="k",
        agent_timeout_seconds=14_400,
        card_mode=True,
    )
    await batch.estimate_batch(client, {"run": {}}, agent_timeout_seconds=900)
    await batch.create_batch(client, {"run": {}}, idempotency_key="k", card_mode=True)
    assert sent[0][2] == {
        "set_id": "s",
        "tasks": ["t"],
        "agent_timeout_seconds": 14_400,
        "card_mode": True,
    }
    assert sent[1][2]["run"] == {"agent_timeout_seconds": 900}
    assert sent[2][2]["run"] == {"card_mode": True}


def test_the_relays_request_bound_is_the_specs_trial_requests() -> None:
    """A variant run's relay counts each trial's requests up to the spec's ``budget.trial``
    requests (the sandbox API's trial-cap setting), not a fixed 500."""
    from chutes_sandboxes_runner import relay, variant

    spec, _record = _model_run()
    assert variant.trial_request_bound(spec) == spec["budget"]["trial"]["requests"]
    spec["budget"]["trial"]["requests"] = 2_000
    assert variant.trial_request_bound(spec) == 2_000
    for budget in (None, {}, {"trial": {"requests": 0}}, {"trial": {"requests": True}}):
        assert variant.trial_request_bound({**spec, "budget": budget}) == relay.TRIAL_REQUEST_BOUND
