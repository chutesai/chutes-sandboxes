"""Requests per step of a scripted, model-like Harbor agent on one listed TB2 task, counted from the
client's per-attempt debug log. Run in envs/harbor. The agent does not solve the task; the test
measures the requests and checks the trial ends with a verifier result and a closed, verified
sandbox.
"""

from __future__ import annotations

import statistics

import pytest

from tests.stack.harness import build_timeout_multiplier, count_attempts, per_step_requests

pytestmark = [pytest.mark.stack, pytest.mark.anyio, pytest.mark.usefixtures("harbor_env")]


async def test_requests_per_step_of_a_scripted_agent(stack, canary, client_log, tmp_path) -> None:
    from harbor.models.trial.config import AgentConfig, EnvironmentConfig, TaskConfig, TrialConfig
    from harbor.trial.trial import Trial

    from tests.stack.scripted_agent import STEP_MARK, STEPS

    task = stack.path_value("tb2_dataset", "tasks") / list(stack.task("tb2"))[0]
    config = TrialConfig(
        task=TaskConfig(path=task),
        trials_dir=tmp_path / "trials",
        agent=AgentConfig(import_path="tests.stack.scripted_agent:ScriptedAgent"),
        environment=EnvironmentConfig(
            import_path="chutes_sandboxes.harbor:ChutesEnvironment",
            kwargs={"catalog_set": "terminal-bench-2"},
        ),
        environment_build_timeout_multiplier=build_timeout_multiplier([task]),
        verifier_timeout_multiplier=2.0,
    )
    first = len(client_log.lines)
    trial = await Trial.create(config)
    result = await trial.run()
    lines = client_log.lines[first:]  # this trial's lines only
    canary.add_path(tmp_path / "trials")
    clean = result.exception_info is None
    assert clean, canary.safe(result.exception_info)
    assert result.verifier_result is not None
    counts = per_step_requests(lines, STEP_MARK, STEPS)
    assert len(counts) == STEPS and all(c >= 3 for c in counts), counts
    canary.evidence.update(
        task=task.name,
        steps=STEPS,
        requests_per_step={
            "min": min(counts),
            "max": max(counts),
            "mean": round(statistics.fmean(counts), 2),
        },
        requests_trial=count_attempts(lines),
    )
