"""Direct ``ChutesEnvironment`` use on the stack with Harbor in process. Run in envs/harbor and
in envs/harbor-current with ``-m stack --stack-config``.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tests.stack.harness import (
    StackPassword,
    build_timeout_multiplier,
    count_attempts,
    token_env,
    transcript_records,
)

pytestmark = [pytest.mark.stack, pytest.mark.anyio, pytest.mark.usefixtures("harbor_env")]

IMPORT = "chutes_sandboxes.harbor:ChutesEnvironment"
READ_PYPI = (
    "python3 -c 'from urllib.request import urlopen; "
    'urlopen("https://pypi.org/simple/six/", timeout=30)\''
)


def _client(stack, password: StackPassword):
    from chutes_sandboxes.client import SandboxClient

    return SandboxClient(stack.url, environ=token_env(password))


async def _trial(task: Path, trials: Path, *, kwargs: dict | None = None, agent=None):
    from harbor.models.trial.config import AgentConfig, EnvironmentConfig, TaskConfig, TrialConfig
    from harbor.trial.trial import Trial

    config = TrialConfig(
        task=TaskConfig(path=task),
        trials_dir=trials,
        agent=agent or AgentConfig(name="oracle"),
        environment=EnvironmentConfig(import_path=IMPORT, kwargs=kwargs or {}),
        # A start budget of at least 1,800 s, and room for the barrier (as harbor run is given
        # in test_harbor_job_live.py).
        environment_build_timeout_multiplier=build_timeout_multiplier([task]),
        verifier_timeout_multiplier=2.0,
    )
    trial = await Trial.create(config)
    return trial, await trial.run()


async def _egress(client, sandbox_id: str) -> tuple[dict, list[str]]:
    """The sandbox's plan and the phases it went into, from its transcript."""
    plan = (await client.egress(sandbox_id)).get("plan") or {}
    advances = [
        (r.get("data") or {}).get("to")
        for r in await transcript_records(client, sandbox_id)
        if r.get("op") == "egress_advance"
        and r.get("stage") == "outcome"
        and (r.get("data") or {}).get("status", "completed") == "completed"
    ]
    return plan, advances


async def test_an_oracle_trial_on_a_listed_tb2_task_through_catalog_set(
    stack, stack_password, canary, client_log, tmp_path
) -> None:
    """``-e`` semantics on TB2 ``regex-log`` through ``catalog_set``, the oracle
    agent; the create carries the listed record sha; the reward returns only after the
    barrier (a complete transcript) and is bound to the file the sandbox served."""
    task = stack.path_value("tb2_dataset", "tasks") / "regex-log"
    first = len(client_log.lines)
    trial, result = await _trial(
        task, tmp_path / "trials", kwargs={"catalog_set": "terminal-bench-2"}
    )
    requests = count_attempts(client_log.lines[first:])  # this trial's requests only
    canary.add_path(tmp_path / "trials")
    clean = result.exception_info is None
    assert clean, canary.safe(result.exception_info)
    assert result.verifier_result is not None
    assert result.verifier_result.rewards == {"reward": 1.0}
    env = trial.agent_environment
    host = trial.paths.reward_text_path.read_bytes()
    assert env.reward_binding["sha256"] == hashlib.sha256(host).hexdigest()
    async with _client(stack, stack_password) as client:
        listed = next(
            entry
            for entry in (await client.sets())["sets"]
            if entry["set_id"] == "terminal-bench-2"
        )
        view = await client.get_sandbox(env.sandbox_id)
    entry = next(t for t in listed["tasks"] if t["task_id"] == "regex-log")
    record_sha = entry["image"]["build_record_sha256"]
    assert view["image"]["build_record_sha256"] == record_sha, view["image"]
    assert (view.get("transcript") or {}).get("state") == "complete"  # the barrier waited
    canary.evidence.update(
        items=[2, 9],
        task="regex-log",
        environment_name=env.environment_name,
        record_sha256=record_sha,
        requests_per_trial=requests,  # this oracle trial
    )


async def test_an_executable_upload_reads_back_as_0755(stack, stack_password, canary, tmp_path):
    """Harbor's upload of an executable file sends mode 0o755 (wire ``mode=493``); the
    sandbox's stat reads it back as 0755, and it runs."""
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    import chutes_sandboxes.harbor as ch
    from tests.fakes.harbor_tasks import make_task

    paths = TrialPaths(tmp_path / "trial")
    paths.mkdir()
    env = ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / "tasks") / "environment",
        environment_name="stack-upload",
        session_id="stack-upload__env",
        trial_paths=paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[NetworkPolicy()] * 2,
    )
    script = tmp_path / "run.sh"
    script.write_text("#!/bin/sh\necho upload-ok\n")
    script.chmod(0o755)
    await env.start(force_build=False)
    try:
        await env.upload_file(script, "/app/run.sh")
        async with _client(stack, stack_password) as client:
            stat = await client.stat(env.sandbox_id, "/app/run.sh")
        assert stat["mode"] & 0o7777 == 0o755, stat
        ran = await env.exec("/app/run.sh")
        ran_ok = ran.return_code == 0 and (ran.stdout or "").strip() == "upload-ok"
        assert ran_ok, canary.safe(ran)
    finally:
        await env.stop(delete=True)
    canary.evidence["items"] = [3]


async def test_a_local_task_whose_verifier_policy_differs_from_the_baseline(
    stack, stack_password, canary, tmp_path
) -> None:
    """A local single-step task with a no-network verifier and a public environment: the
    plan's grading phase has no egress, the sandbox's last advance is to grading, and the
    oracle's reward returns after the barrier."""
    from tests.fakes.harbor_tasks import make_task

    task = make_task(tmp_path / "tasks", "stack-t1", verifier='network_mode = "no-network"\n')
    trial, result = await _trial(task, tmp_path / "trials")
    canary.add_path(tmp_path / "trials")
    clean = result.exception_info is None
    assert clean, canary.safe(result.exception_info)
    assert result.verifier_result is not None
    assert result.verifier_result.rewards == {"reward": 1.0}
    sandbox_id = trial.agent_environment.sandbox_id
    async with _client(stack, stack_password) as client:
        plan, advances = await _egress(client, sandbox_id)
    assert plan.get("grading") == {"allow": []}, plan
    assert advances and advances[-1] == "grading", advances
    canary.evidence.update(items=["T1"], advances=advances)


async def test_only_the_agent_phase_of_a_separately_verified_task_has_a_network(
    stack, stack_password, canary, tmp_path
) -> None:
    """The environment has no network, the agent may reach pypi.org, and a separate verifier grades
    on the task's image. The agent's sandbox starts in a setup phase without network, its solution
    reads pypi.org, and the tests in the grader give no reward if they can read it too."""
    from tests.fakes.harbor_tasks import make_task

    task = make_task(
        tmp_path / "tasks",
        "stack-phases",
        environment='network_mode = "no-network"\n',
        agent='network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n',
        verifier='environment_mode = "separate"\n',
        top='artifacts = ["/app/answer.txt"]\n',
        solve_sh=f"#!/bin/bash\nset -e\n{READ_PYPI}\necho 42 > /app/answer.txt\n",
        test_sh="#!/bin/bash\nmkdir -p /logs/verifier\necho 0 > /logs/verifier/reward.txt\n"
        f"{READ_PYPI} && exit\n"
        '[ "$(cat /app/answer.txt)" = 42 ] && echo 1 > /logs/verifier/reward.txt\n',
    )
    _, result = await _trial(task, tmp_path / "trials")
    canary.add_path(tmp_path / "trials")
    clean = result.exception_info is None
    assert clean, canary.safe(result.exception_info)
    assert result.verifier_result is not None
    assert result.verifier_result.rewards == {"reward": 1.0}
    agent, grader = canary.owned_ids()
    async with _client(stack, stack_password) as client:
        plan, advances = await _egress(client, agent)
        grader_plan, _ = await _egress(client, grader)
    assert plan.get("setup") == plan.get("grading") == {"allow": []}, plan
    assert [rule["host"] for rule in plan["agent"]["allow"]] == ["pypi.org"], plan
    assert advances == ["agent", "grading"]
    assert grader_plan.get("agent") == {"allow": []}, grader_plan
    canary.evidence.update(items=["T2"], advances=advances)


async def test_each_step_of_a_task_is_graded_in_a_sandbox_of_its_own(
    stack, canary, tmp_path
) -> None:
    """Two steps with separate verifiers: the agent's sandbox stays for both, and each step has its
    own grader."""
    from tests.fakes.harbor_tasks import make_multi_step_task

    task = make_multi_step_task(tmp_path / "tasks", "stack-steps")
    _, result = await _trial(task, tmp_path / "trials")
    canary.add_path(tmp_path / "trials")
    clean = result.exception_info is None
    assert clean, canary.safe(result.exception_info)
    steps = [step.verifier_result and step.verifier_result.rewards for step in result.step_results]
    assert steps == [{"reward": 1.0}] * 2, canary.safe(
        [s.exception_info for s in result.step_results]
    )
    assert result.verifier_result is not None
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert len(canary.owned_ids()) == 3
    canary.evidence["items"] = ["T3"]
