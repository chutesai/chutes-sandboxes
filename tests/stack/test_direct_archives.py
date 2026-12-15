"""Hostile filesystem content made inside a real sandbox, downloaded
through each of Harbor's three download paths, is refused or sanitized as the unit tests
define (tests/harbor_pinned/test_harbor_env.py): a refusal is ``archive_refused``; otherwise
only regular files and directories are written, all inside the target, with no setuid,
setgid or sticky bit, and no link of any kind. Run in envs/harbor.

sandboxd serves a gzip tar in podman's order (hard links kept as links), so a refusal (the
sparse file trips the expansion-ratio cap) can come after earlier members were written; the
written files are checked in both outcomes.
"""

from __future__ import annotations

import stat as stat_mod
from pathlib import Path

import pytest

pytestmark = [pytest.mark.stack, pytest.mark.anyio, pytest.mark.usefixtures("harbor_env")]

HOSTILE = r"""
set -e
mkdir -p /app/hostile/sub && cd /app/hostile
echo ok > plain.txt
ln -s /etc/passwd absolute-link
ln -s ../../../../../etc/passwd relative-escape
ln -s / root-link
ln plain.txt hard-link
printf 'x\n' > setuid.sh && chmod 4755 setuid.sh
printf 'y\n' > setgid.txt && chmod 2644 setgid.txt
printf 'z\n' > 'odd name with spaces'
printf 'n\n' > "$(printf 'new\nline')"
printf 'd\n' > -leading-dash
printf 'u\n' > "$(printf '\303\251t\303\251')"
truncate -s 32M sparse.bin
echo deep > sub/deep.txt
"""
PATHS = ("download_dir", "exclusions", "filtered")


async def _environment(tmp_path: Path, name: str):
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    import chutes_sandboxes.harbor as ch
    from tests.fakes.harbor_tasks import make_task

    paths = TrialPaths(tmp_path / f"trial-{name}")
    paths.mkdir()
    env = ch.ChutesEnvironment(
        environment_dir=make_task(tmp_path / f"tasks-{name}") / "environment",
        environment_name=f"stack-archives-{name}",
        session_id=f"stack-archives-{name}__env",
        trial_paths=paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[NetworkPolicy()] * 2,
    )
    await env.start(force_build=False)
    return env


def _check_written(base: Path, target: Path) -> list[str]:
    outside = [p for p in base.rglob("*") if not p.is_relative_to(target) and p != target]
    assert outside == [], outside
    written = []
    for path in target.rglob("*"):
        info = path.lstat()
        assert stat_mod.S_ISDIR(info.st_mode) or stat_mod.S_ISREG(info.st_mode), path
        assert not info.st_mode & (stat_mod.S_ISUID | stat_mod.S_ISGID | stat_mod.S_ISVTX), path
        if stat_mod.S_ISREG(info.st_mode):
            written.append(path.relative_to(target).as_posix())
    return sorted(written)


@pytest.mark.parametrize("path", PATHS)
async def test_hostile_content_is_refused_or_sanitized(canary, tmp_path, path) -> None:
    from chutes_sandboxes.errors import ChutesSandboxError

    env = await _environment(tmp_path, path)
    base = tmp_path / f"out-{path}"
    target = base / "inner"
    target.mkdir(parents=True)
    outcome = "written"
    try:
        made = await env.exec(HOSTILE)
        made_ok = made.return_code == 0
        assert made_ok, canary.safe(made)
        try:
            if path == "download_dir":
                await env.download_dir("/app/hostile", target)
            elif path == "exclusions":
                await env.download_dir_with_exclusions(
                    source_dir="/app/hostile", target_dir=target, exclude=["*.nothing"]
                )
            else:
                await env.download_dir_filtered(
                    source_dir="/app/hostile", target_dir=target, include=["*", "**/*"]
                )
        except ChutesSandboxError as exc:
            assert exc.error_code == "archive_refused", exc
            outcome = "archive_refused"
    finally:
        try:
            await env.stop(delete=True)
        except ChutesSandboxError as exc:  # a recorded refusal is raised after the DELETE
            assert outcome == "archive_refused", exc
    written = _check_written(base, target)
    if outcome == "written":
        # (plain.txt and hard-link share an inode: whichever podman lists second is a link.)
        assert (target / "sub/deep.txt").read_text() == "deep\n"
        assert "sparse.bin" in written
    canary.add_path(base)
    canary.evidence.update(items=[10], path=path, outcome=outcome, written=written)
