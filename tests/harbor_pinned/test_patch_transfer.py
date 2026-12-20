"""Patch transfer to a clean grader TD, with pinned Harbor against the fake API."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import pytest
from harbor.agents.base import BaseAgent
from harbor.models.trial.config import (
    AgentConfig,
    EnvironmentConfig,
    TaskConfig,
    TrialConfig,
    VerifierConfig,
)
from harbor.trial.trial import Trial

from chutes_sandboxes.client import SandboxClient, new_key
from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes.harbor import PatchTransferVerifier
from tests.fakes.fake_api import PASSWORD
from tests.fakes.harbor_tasks import make_task

pytestmark = pytest.mark.anyio
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
TEST_SH = """#!/bin/bash
set -uo pipefail
mkdir -p /logs/verifier
cd /testbed
if grep -q "return 2" calc.py; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
"""
SOLVE_SH = "#!/bin/bash\nsed -i 's/return 1/return 2/' /testbed/calc.py\n"


def _seed_repo(root: Path) -> None:
    repo = root / "testbed"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "calc.py").write_text("def f():\n    return 1\n")
    env = dict(os.environ, **GIT_ENV)
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-q", "-m", "base"]):
        subprocess.run(cmd, cwd=repo, env=env, check=True)


def _seed_environment_image(root: Path) -> None:
    """An SWE-bench image's /testbed: the base commit, then the image's own setup
    left uncommitted: an edit of a tracked file (astropy's setuptools pin), every file's mode
    changed (astropy-12907's 755) and an untracked file. Agent and grader images start from it."""
    repo = root / "testbed"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "calc.py").write_text("def f():\n    return 1\n")
    (repo / "pyproject.toml").write_text('[build-system]\nrequires = ["setuptools"]\n')
    env = dict(os.environ, **GIT_ENV)
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-q", "-m", "base"]):
        subprocess.run(cmd, cwd=repo, env=env, check=True)
    (repo / "pyproject.toml").write_text('[build-system]\nrequires = ["setuptools==68.0.0"]\n')
    for name in ("calc.py", "pyproject.toml"):
        (repo / name).chmod(0o755)
    (repo / "env-setup.log").write_text("installed\n")


def _base_commit(stack, seed=_seed_repo) -> str:
    probe = stack.base_dir / "probe"
    seed(probe)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=probe / "testbed",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


async def _grader(stack) -> str:
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=stack.transport(),
    )
    view = await client.create_sandbox(
        {"image": "python:3.12-slim", "egress": "none"}, idempotency_key=new_key()
    )
    view = await client.wait_running(view["id"], budget_seconds=30)
    assert view["state"] == "running"
    await client.aclose()
    return view["id"]


async def _run(
    stack, tmp_path, *, solve=SOLVE_SH, test_sh=TEST_SH, seed=_seed_repo, env_kwargs=None
):
    stack.on_create = seed
    base = _base_commit(stack, seed)
    task = make_task(
        tmp_path / "tasks",
        name="swe-task",
        solve_sh=solve,
        test_sh=test_sh,
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )
    grader_id = await _grader(stack)
    config = TrialConfig(
        task=TaskConfig(path=task),
        trials_dir=tmp_path / "trials",
        agent=AgentConfig(name="oracle"),
        environment=EnvironmentConfig(
            import_path="chutes_sandboxes.harbor:ChutesEnvironment",
            kwargs={"patch_baseline": True} if env_kwargs is None else env_kwargs,
        ),
        verifier=VerifierConfig(
            import_path="chutes_sandboxes.harbor:PatchTransferVerifier",
            kwargs={"grader_sandbox_id": grader_id},
        ),
    )
    trial = await Trial.create(config)
    result = await trial.run()
    return trial, result, grader_id


def _agent_id(stack, grader_id):
    return next(s for s in stack.sandboxes if s != grader_id)


async def test_chain_grades_in_the_grader(chutes_env, tmp_path) -> None:
    trial, result, grader_id = await _run(chutes_env, tmp_path)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    agent_id = _agent_id(chutes_env, grader_id)
    # the tests never enter the agent sandbox
    agent_tar_puts = [
        r
        for r in chutes_env.calls("PUT", "/v1/sandboxes/{id}/tar")
        if agent_id in r["path"] and "tests" in r["query"]
    ]
    assert agent_tar_puts == []
    assert not (chutes_env.sandboxes[agent_id].root / "tests" / "test.sh").exists()
    grader = chutes_env.sandboxes[grader_id]
    patch = (grader.root / "tmp/chutes/patch.diff").read_bytes()
    assert b"return 2" in patch
    # both sandboxes deleted; the agent sandbox before grading
    assert chutes_env.sandboxes[agent_id].deleted and grader.deleted
    order = [(r["method"], r["path"]) for r in chutes_env.requests]
    agent_delete = order.index(("DELETE", f"/v1/sandboxes/{agent_id}"))
    grader_tests = next(
        i for i, (m, p) in enumerate(order) if m == "PUT" and p == f"/v1/sandboxes/{grader_id}/tar"
    )
    assert agent_delete < grader_tests


async def test_the_grader_patch_transfer_stays_the_sandboxs_file_put(chutes_env, tmp_path):
    """Harbor's other uploads go through PUT /tar, but the patch's transfer into the grader stays
    one ``PUT /files`` (the sandbox API binds ``grader_file_put_seq`` to a ``file_put`` record),
    and no archive carries the patch."""
    _trial, result, grader_id = await _run(chutes_env, tmp_path)
    assert result.exception_info is None, result.exception_info
    puts = [
        r
        for r in chutes_env.calls("PUT", "/v1/sandboxes/{id}/files")
        if r["path"] == f"/v1/sandboxes/{grader_id}/files"
    ]
    assert [r["query"] for r in puts] == ["path=%2Ftmp%2Fchutes%2Fpatch.diff"]
    assert not [
        r
        for r in chutes_env.calls("PUT", "/v1/sandboxes/{id}/tar")
        if r["path"] == f"/v1/sandboxes/{grader_id}/tar" and "chutes" in r["query"]
    ]
    grader_records = chutes_env.sandboxes[grader_id].records
    uploads = [r for r in grader_records if r["op"] in ("file_put", "tar_put")]
    patch_puts = [r for r in uploads if r.get("path") == "/tmp/chutes/patch.diff"]
    assert [(r["op"], r["stage"]) for r in patch_puts] == [("file_put", "outcome")]


async def test_patch_is_the_agent_edit_over_the_image_state(chutes_env, tmp_path) -> None:
    """Both images' /testbed start with an uncommitted environment edit, every file's mode changed
    and an untracked file. The baseline is recorded before the agent acts, without touching the real
    index; the patch holds only the agent's edit, and the grader's first apply step takes it with
    exit 0, so no fallback runs (none can revert the fix)."""
    stack = chutes_env
    seeded: dict[Path, bytes] = {}

    def seed(root: Path) -> None:
        _seed_environment_image(root)
        seeded[root] = (root / "testbed/.git/index").read_bytes()

    steps: list[tuple[str, str, int | None]] = []

    async def hook(sbx, argv, cwd, env, timeout):
        outcome = await stack.executor.run(sbx.root, argv, cwd=cwd, env=env, timeout=timeout)
        steps.append((sbx.id, argv[-1], outcome.exit_code))
        return outcome

    stack.exec_hook = hook
    _, result, grader_id = await _run(stack, tmp_path, seed=seed)
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    patch = (stack.sandboxes[grader_id].root / "tmp/chutes/patch.diff").read_bytes()
    assert re.findall(rb"^diff --git (.+)$", patch, re.M) == [b"a/calc.py b/calc.py"]
    assert b"return 2" in patch and b"old mode" not in patch and b"new mode" not in patch
    applies = [
        (command, code)
        for sid, command, code in steps
        if sid == grader_id and ("git apply" in command or "patch --batch" in command)
    ]
    assert applies == [("cd /testbed && git apply --verbose /tmp/chutes/patch.diff", 0)]
    agent_id = _agent_id(stack, grader_id)
    agent_commands = [command for sid, command, _ in steps if sid == agent_id]
    baseline = next(i for i, c in enumerate(agent_commands) if "git write-tree" in c)
    assert baseline < next(i for i, c in enumerate(agent_commands) if "solve.sh" in c)
    agent_root = stack.sandboxes[agent_id].root
    assert (agent_root / "testbed/.git/index").read_bytes() == seeded[agent_root]


async def test_failed_baseline_stops_before_the_agent(chutes_env, tmp_path) -> None:
    """Without a baseline no patch can be computed: the start fails before the agent
    acts, and nothing reaches the grader."""
    commands: list[str] = []

    async def hook(sbx, argv, cwd, env, timeout):
        commands.append(argv[-1])
        if "git write-tree" in argv[-1]:
            from tests.fakes.executor import ExecOutcome

            return ExecOutcome(128, None, False, b"", b"fatal: not a git repository", 1)
        return None

    chutes_env.exec_hook = hook
    _, result, grader_id = await _run(chutes_env, tmp_path)
    assert "could not record the /testbed baseline" in result.exception_info.exception_message
    assert result.verifier_result is None
    assert not any("solve.sh" in c or "git diff" in c or "git apply" in c for c in commands)
    assert chutes_env.sandboxes[_agent_id(chutes_env, grader_id)].deleted


async def test_verifier_without_a_baseline_is_a_scored_failure(chutes_env, tmp_path) -> None:
    """No fallback to another reference: an agent environment that recorded no
    baseline gives a scored ``patch_chain`` failure and no patch exec."""
    _, result, _ = await _run(chutes_env, tmp_path, env_kwargs={})
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesScoredFailure"
    assert "no /testbed baseline" in result.exception_info.exception_message
    bodies = [r["body"] for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")]
    assert not any(b"git diff" in body or b"write-tree" in body for body in bodies)


@pytest.mark.parametrize("succeed_at", [1, 2, 3])
async def test_apply_fallbacks(chutes_env, tmp_path, succeed_at) -> None:
    seen: list[str] = []

    async def hook(sbx, argv, cwd, env, timeout):
        command = argv[-1]
        for index, marker in enumerate(
            ("git apply --verbose /", "git apply --verbose --reject", "patch --batch"), start=1
        ):
            if marker in command:
                seen.append(marker)
                if index < succeed_at:
                    from tests.fakes.executor import ExecOutcome

                    return ExecOutcome(1, None, False, b"", b"forced failure", 1)
        return None

    chutes_env.exec_hook = hook
    _, result, _ = await _run(chutes_env, tmp_path)
    assert len(seen) == succeed_at
    assert result.verifier_result.rewards == {"reward": 1.0}


async def test_all_fallbacks_fail(chutes_env, tmp_path) -> None:
    async def hook(sbx, argv, cwd, env, timeout):
        if "git apply" in argv[-1] or "patch --batch" in argv[-1]:
            from tests.fakes.executor import ExecOutcome

            return ExecOutcome(1, None, False, b"", b"no", 1)
        return None

    chutes_env.exec_hook = hook
    _, result, _ = await _run(chutes_env, tmp_path)
    assert result.verifier_result is None
    assert "patch did not apply" in result.exception_info.exception_message


async def test_empty_patch_grades_unchanged_tree(chutes_env, tmp_path) -> None:
    _, result, grader_id = await _run(chutes_env, tmp_path, solve="#!/bin/bash\ntrue\n")
    assert result.verifier_result.rewards == {"reward": 0.0}
    applies = [
        r for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") if b"git apply" in r["body"]
    ]
    assert applies == []


async def test_non_utf8_patch_transfers_byte_for_byte(chutes_env, tmp_path) -> None:
    solve = (
        "#!/bin/bash\nsed -i 's/return 1/return 2/' /testbed/calc.py\n"
        "printf 'caf\\xe9 \\xff\\n' > /testbed/latin1.txt\n"
    )
    trial, result, grader_id = await _run(chutes_env, tmp_path, solve=solve)
    agent_id = _agent_id(chutes_env, grader_id)
    patch = (chutes_env.sandboxes[grader_id].root / "tmp/chutes/patch.diff").read_bytes()
    assert b"caf\xe9 \xff" in patch
    exec_bodies = [
        r
        for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")
        if agent_id in r["path"] and b"git diff --cached" in r["body"]
    ]
    assert len(exec_bodies) == 1
    assert hashlib.sha256(patch).hexdigest() in chutes_env.outputs
    assert result.verifier_result.rewards == {"reward": 1.0}
    assert (
        chutes_env.sandboxes[grader_id].root / "testbed/latin1.txt"
    ).read_bytes() == b"caf\xe9 \xff\n"


async def test_digest_mismatch_is_scored_failure(chutes_env, tmp_path) -> None:
    stack = chutes_env

    class Tamper(dict):
        def __setitem__(self, key, value):
            if value and b"diff --git" in value:
                value = value + b"tampered"
            super().__setitem__(key, value)

    stack.outputs = Tamper()
    _, result, _ = await _run(stack, tmp_path)
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesScoredFailure"


async def test_non_chutes_environment_refused(tmp_path) -> None:
    class Dummy:
        pass

    with pytest.raises(ChutesRequestError):
        PatchTransferVerifier(
            grader_sandbox_id="g", task=None, trial_paths=None, environment=Dummy()
        )


# ---------------------------------------------------------------- the submission as the patch

SUBMITTED = (
    "diff --git a/calc.py b/calc.py\n"
    "--- a/calc.py\n"
    "+++ b/calc.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def f():\n"
    "-    return 1\n"
    "+    return 2\n"
)


class SubmitAgent(BaseAgent):
    """An agent that edits /testbed (the fix and a stray file) and submits a patch of the fix only,
    as mini-swe-agent's SWE-bench runner submits ``patch.txt``: the hosted adapter's own
    ``_put_submission`` puts it in the sandbox and prints it."""

    def __init__(self, logs_dir, model_name=None, *, mode: str = "submit", **kwargs):
        super().__init__(logs_dir, model_name, **kwargs)
        self.mode = mode

    @staticmethod
    def name() -> str:
        return "submit-test"

    def version(self) -> str | None:
        return "1"

    async def setup(self, environment) -> None:
        return None

    async def run(self, instruction, environment, context) -> None:
        from chutes_sandboxes_runner.mini_agent import MiniSweAgent

        await environment.exec(
            "sed -i 's/return 1/return 2/' /testbed/calc.py && echo stray > /testbed/repro.py"
        )
        if self.mode == "empty":
            environment.submission_record = {"empty": True}
        elif self.mode == "submit":
            environment.submission_record = await MiniSweAgent._put_submission(
                None, environment, SUBMITTED
            )


async def _run_submission(stack, tmp_path, mode: str):
    stack.on_create = _seed_repo
    base = _base_commit(stack, _seed_repo)
    task = make_task(
        tmp_path / "tasks",
        name="swe-task",
        solve_sh=SOLVE_SH,
        test_sh=TEST_SH,
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )
    grader_id = await _grader(stack)
    config = TrialConfig(
        task=TaskConfig(path=task),
        trials_dir=tmp_path / "trials",
        agent=AgentConfig(
            import_path="tests.harbor_pinned.test_patch_transfer:SubmitAgent", kwargs={"mode": mode}
        ),
        environment=EnvironmentConfig(
            import_path="chutes_sandboxes.harbor:ChutesEnvironment",
            kwargs={"patch_baseline": True},
        ),
        verifier=VerifierConfig(
            import_path="chutes_sandboxes.harbor:PatchTransferVerifier",
            kwargs={"grader_sandbox_id": grader_id, "patch_source": "submission"},
        ),
    )
    trial = await Trial.create(config)
    result = await trial.run()
    return result, grader_id


async def test_the_submission_is_the_patch_not_the_testbed_diff(chutes_env, tmp_path) -> None:
    result, grader_id = await _run_submission(chutes_env, tmp_path, "submit")
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    patch = (chutes_env.sandboxes[grader_id].root / "tmp/chutes/patch.diff").read_bytes()
    assert patch == SUBMITTED.encode()  # the stray repro.py is not transferred
    agent_id = _agent_id(chutes_env, grader_id)
    diffs = [
        r
        for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")
        if agent_id in r["path"] and b"git diff --cached" in r["body"]
    ]
    assert diffs == []


async def test_an_empty_submission_transfers_an_empty_patch(chutes_env, tmp_path) -> None:
    result, grader_id = await _run_submission(chutes_env, tmp_path, "empty")
    assert result.verifier_result.rewards == {"reward": 0.0}
    assert (chutes_env.sandboxes[grader_id].root / "tmp/chutes/patch.diff").read_bytes() == b""
    applies = [
        r for r in chutes_env.calls("POST", "/v1/sandboxes/{id}/exec") if b"git apply" in r["body"]
    ]
    assert applies == []


async def test_no_submission_record_is_a_scored_failure(chutes_env, tmp_path) -> None:
    result, _ = await _run_submission(chutes_env, tmp_path, "none")
    assert result.verifier_result is None
    assert result.exception_info.exception_type == "ChutesScoredFailure"


def test_the_patch_sources() -> None:
    from chutes_sandboxes.harbor import PATCH_SOURCES

    assert PATCH_SOURCES == ("diff", "submission")
