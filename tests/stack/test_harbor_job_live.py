"""``harbor run -e chutes_sandboxes.harbor:ChutesEnvironment`` as a child process,
the way a direct Harbor user runs it: the oracle on two listed TB2 tasks with ``-n 2``, and on
one listed SWE-bench Verified task. Run in envs/harbor. The password reaches the child only
through its ``env`` mapping; every output of the child (stdout, stderr, the job and trial
directories) is scanned.

Also records whether Harbor's ``environment_name`` equals the catalog task id for these tasks, the
requests per trial from the child's client debug log, and the ``tar_put /logs/agent`` upload
sizes.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.stack.harness import (
    REPORT_CREATED,
    StackPassword,
    build_timeout_multiplier,
    child_env,
    count_attempts,
    token_env,
    transcript_records,
)

pytestmark = [pytest.mark.stack, pytest.mark.usefixtures("harbor_env")]

JOB_TIMEOUT_SECONDS = 4 * 3600
CLIENT_PREFIX = "STACK-CLIENT "
# Harbor's own console script, with the client's per-attempt debug lines (method, route template,
# status; no header or body) on stderr behind CLIENT_PREFIX; the child reports the sandboxes its
# creates returned or recovered (REPORT_CREATED).
HARBOR = REPORT_CREATED + (
    "import logging, sys\n"
    "handler = logging.StreamHandler(sys.stderr)\n"
    f"handler.setFormatter(logging.Formatter({CLIENT_PREFIX!r} + '%(message)s'))\n"
    "client = logging.getLogger('chutes_sandboxes.client')\n"
    "client.setLevel(logging.DEBUG)\n"
    "client.addHandler(handler)\n"
    "from harbor.cli.main import app\n"
    "sys.argv[0] = 'harbor'\n"
    "sys.exit(app())\n"
)


def _client(stack, password: StackPassword):
    from chutes_sandboxes.client import SandboxClient

    return SandboxClient(stack.url, environ=token_env(password))


async def _uploads(stack, password: StackPassword, ids: list[str]) -> list[dict]:
    """Per sandbox: its start and end and the bytes of each ``tar_put`` to ``/logs/agent``."""
    out = []
    async with _client(stack, password) as client:
        for sandbox_id in ids:
            view = await client.get_sandbox(sandbox_id)
            records = await transcript_records(client, sandbox_id)
            sizes = [
                ((r.get("data") or {}).get("archive") or {}).get("bytes")
                for r in records
                if r.get("op") == "tar_put"
                and r.get("stage") == "outcome"
                and (r.get("data") or {}).get("path") == "/logs/agent"
            ]
            out.append(
                {
                    "sandbox_id": sandbox_id,
                    "started_at": view.get("started_at"),
                    "ended_at": view.get("ended_at"),
                    "tar_put_logs_agent_bytes": sizes,
                }
            )
    return out


def _harbor_run(
    stack, password: StackPassword, canary, tmp_path: Path, name: str, tasks: list[Path], args
):
    jobs = tmp_path / "jobs"
    argv = [
        sys.executable,
        "-c",
        HARBOR,
        "run",
        *args,
        "-a",
        "oracle",
        "-e",
        "chutes_sandboxes.harbor:ChutesEnvironment",
        "--environment-build-timeout-multiplier",
        f"{build_timeout_multiplier(tasks):g}",
        "--verifier-timeout-multiplier",
        "2",
        "-o",
        str(jobs),
        "--job-name",
        name,
    ]
    proc = subprocess.run(
        argv,
        env=child_env(password, stack.url, canary.created_file),
        cwd=tmp_path,
        capture_output=True,
        timeout=JOB_TIMEOUT_SECONDS,
    )
    canary.add("harbor argv", "\0".join(argv))
    canary.add("harbor stdout", proc.stdout)
    canary.add("harbor stderr", proc.stderr)
    canary.add_path(jobs)
    exited_ok = proc.returncode == 0
    assert exited_ok, canary.safe(proc.stderr)
    results = []
    for path in sorted((jobs / name).rglob("result.json")):
        data = json.loads(path.read_text())
        if "verifier_result" in data:
            results.append(data)
    client_lines = [
        line[len(CLIENT_PREFIX) :]
        for line in proc.stderr.decode(errors="replace").splitlines()
        if line.startswith(CLIENT_PREFIX)
    ]
    requests = count_attempts(client_lines)
    assert requests > 0, "the child logged no client request lines"
    return argv, results, requests


def _rewards(results: list[dict]) -> dict[str, float | None]:
    return {
        r["task_name"]: ((r.get("verifier_result") or {}).get("rewards") or {}).get("reward")
        for r in results
    }


def _clean(results: list[dict]) -> bool:
    return all(r.get("exception_info") is None for r in results)


def test_two_listed_tb2_tasks_with_two_concurrent_trials(
    stack, stack_password, canary, tmp_path
) -> None:
    dataset = stack.path_value("tb2_dataset", "tasks")
    tasks = list(stack.task("tb2"))
    assert len(tasks) == 2
    assert stack.max_members >= 2, "-n 2 needs two members"
    selection = [arg for task in tasks for arg in ("-i", task)]
    argv, results, requests = _harbor_run(
        stack,
        stack_password,
        canary,
        tmp_path,
        "stack-tb2",
        [dataset / task for task in tasks],
        ["-p", str(dataset), *selection, "--ek", "catalog_set=terminal-bench-2", "-n", "2"],
    )
    rewards = _rewards(results)
    assert len(results) == len(tasks) and set(rewards.values()) == {1.0}, rewards
    clean = _clean(results)
    assert clean, canary.safe([r.get("exception_info") for r in results])
    uploads = asyncio.run(_uploads(stack, stack_password, canary.owned_ids()))
    # catalog_set looks each task up by Harbor's environment_name; a name that is not the
    # catalog's task id is refused task_not_listed, so these rewards show the names equal.
    canary.evidence.update(
        job="stack-tb2",
        argv=argv[3:],
        rewards=rewards,
        task_names_equal_catalog_ids=set(rewards) == set(tasks),
        # Two concurrent trials share the child's log; their total and mean.
        requests_total=requests,
        requests_per_trial_mean=round(requests / len(results), 1),
        uploads=uploads,  # tar_put /logs/agent per sandbox
    )


def test_one_listed_swebench_verified_task(stack, stack_password, canary, tmp_path) -> None:
    dataset = stack.path_value("swe_dataset", "tasks")
    (task,) = list(stack.task("swe"))[:1]
    argv, results, requests = _harbor_run(
        stack,
        stack_password,
        canary,
        tmp_path,
        "stack-swe",
        [dataset / task],
        ["-p", str(dataset), "-i", task, "--ek", "catalog_set=swebench-verified", "-n", "1"],
    )
    rewards = _rewards(results)
    assert len(results) == 1 and set(rewards.values()) == {1.0}, rewards
    clean = _clean(results)
    assert clean, canary.safe([r.get("exception_info") for r in results])
    canary.evidence.update(
        job="stack-swe",
        argv=argv[3:],
        rewards=rewards,
        task_names_equal_catalog_ids=set(rewards) == {task},
        requests_per_trial=requests,  # the one trial's requests
    )
