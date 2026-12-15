"""Synthetic Harbor tasks for the pinned-Harbor tests (single-step, or multi-step)."""

from __future__ import annotations

from pathlib import Path

DEFAULT_TEST = """#!/bin/bash
set -euo pipefail
mkdir -p /logs/verifier
if [[ -f /app/answer.txt ]] && [[ "$(cat /app/answer.txt)" == "42" ]]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
"""
DEFAULT_SOLVE = """#!/bin/bash
set -euo pipefail
source /dev/null
echo 42 | cat > /app/answer.txt
"""


def make_task(
    root: Path,
    name: str = "hello-world",
    *,
    environment: str = "",
    agent: str = "",
    verifier: str = "",
    extra: str = "",
    test_sh: str = DEFAULT_TEST,
    solve_sh: str = DEFAULT_SOLVE,
    docker_image: str | None = "python:3.12-slim",
    dockerfile: str | None = None,
    tests_extra: dict[str, bytes] | None = None,
    top: str = "",
) -> Path:
    task = root / name
    (task / "environment").mkdir(parents=True)
    (task / "tests").mkdir()
    (task / "solution").mkdir()
    image_line = f'docker_image = "{docker_image}"\n' if docker_image else ""
    (task / "task.toml").write_text(
        f'schema_version = "1.4"\n{top}\n'
        f'[environment]\n{image_line}workdir = "/app"\nbuild_timeout_sec = 600.0\n{environment}\n'
        f"[agent]\ntimeout_sec = 120.0\n{agent}\n"
        f"[verifier]\ntimeout_sec = 120.0\n{verifier}\n{extra}"
    )
    (task / "instruction.md").write_text("Write 42 to /app/answer.txt.\n")
    if dockerfile is not None:
        (task / "environment/Dockerfile").write_text(dockerfile)
    else:
        (task / "environment/.keep").write_text("")
    (task / "tests/test.sh").write_text(test_sh)
    (task / "tests/test.sh").chmod(0o755)
    for rel, data in (tests_extra or {}).items():
        (task / "tests" / rel).write_bytes(data)
    (task / "solution/solve.sh").write_text(solve_sh)
    (task / "solution/solve.sh").chmod(0o755)
    return task


def step_test(name: str) -> str:
    return (
        "#!/bin/bash\nset -euo pipefail\nmkdir -p /logs/verifier\n"
        f'if [[ "$(cat /app/{name}.txt 2>/dev/null)" == "{name}" ]]; then\n'
        "  echo 1 > /logs/verifier/reward.txt\nelse\n  echo 0 > /logs/verifier/reward.txt\nfi\n"
    )


def make_multi_step_task(
    root: Path,
    name: str = "two-steps",
    *,
    steps: tuple[str, ...] = ("one", "two"),
    environment: str = "",
    agent: str = "",
    verifier: str = 'environment_mode = "separate"\n',
    extra: str = "",
    solve: dict[str, str] | None = None,
    strategy: str | None = "final",
    min_reward: dict[str, float] | None = None,
) -> Path:
    """A multi-step task (Harbor's ``[[steps]]``): step ``s`` writes ``/app/<s>.txt`` and its
    tests check it; ``/app`` is the task's artifact, so a separate verifier receives it.
    ``strategy`` is its ``multi_step_reward_strategy`` (``None``: unset, Harbor's ``mean``);
    ``min_reward`` maps a step name to that step's ``min_reward``."""
    top = 'artifacts = ["/app"]\n'
    if strategy is not None:
        top = f'multi_step_reward_strategy = "{strategy}"\n' + top
    gates = min_reward or {}
    task = make_task(
        root,
        name,
        environment=environment,
        agent=agent,
        verifier=verifier,
        extra=extra
        + "".join(
            f'\n[[steps]]\nname = "{s}"\n' + (f"min_reward = {gates[s]}\n" if s in gates else "")
            for s in steps
        ),
        top=top,
    )
    for s in steps:
        step = task / "steps" / s
        (step / "tests").mkdir(parents=True)
        (step / "solution").mkdir()
        (step / "instruction.md").write_text(f"Write {s} to /app/{s}.txt.\n")
        (step / "tests/test.sh").write_text(step_test(s))
        (step / "tests/test.sh").chmod(0o755)
        script = (solve or {}).get(s, f"#!/bin/bash\necho {s} > /app/{s}.txt\n")
        (step / "solution/solve.sh").write_text(script)
        (step / "solution/solve.sh").chmod(0o755)
    return task
