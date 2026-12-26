"""The uncommitted setup's step in one generated swebench-verified tree's grader_ready
(``recipes.UNCOMMITTED_SETUP_TASKS``, ``recipes.uncommitted_setup_step``): the one task that takes
it, that no other render changes, and what the step does to a repository of the task image's form.

The fixtures are test_builder_owned_build_tree's (tests/fixtures/swebench-verified/):
``identities.tsv``, the 500 tasks' rows, and ``renders-baseline.tsv``, their renders before either
step."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from chutes_sandboxes_builder import recipes
from chutes_sandboxes_builder.recipes import (
    UNCOMMITTED_SETUP_TASKS,
    Grade41Parser,
    Overlay,
    grader_ready,
    uncommitted_setup_base,
    uncommitted_setup_step,
)
from chutes_sandboxes_builder.recipes.swebench_offline import identity_from_config

from tests.unit.test_builder_owned_build_tree import ZERO, _old, _owned, _rows, _sha

SET = "swebench-verified"
TASK = "sphinx-doc__sphinx-9711"
FORMS = {
    "grader_ready.plain": {},
    "grader_ready.reference": {"context": (("gold.patch", b"diff"),)},
    "grader_ready.wheelhouse_2": {"wheelhouse_2": True},
}


def _render(row: dict[str, str], form: str) -> Overlay:
    """The grader_ready the batch makes of a generated tree, in one of the fixture's forms."""
    setup = uncommitted_setup_base(SET, row["task_id"], row["base_commit"])
    return grader_ready(
        SET,
        f"sandbox/tasks/{SET}/{row['task_id']}/base@sha256:{ZERO}",
        ".",
        identity_from_config(row),
        prefetch=Grade41Parser(setup_base=setup),
        **FORMS[form],
    )


def test_one_task_takes_the_step_at_its_own_base_commit() -> None:
    rows = {row["task_id"]: row for row in _rows()}
    assert UNCOMMITTED_SETUP_TASKS == {TASK: rows[TASK]["base_commit"]}
    found = {t: uncommitted_setup_base(SET, t, row["base_commit"]) for t, row in rows.items()}
    assert {task for task, base in found.items() if base is not None} == {TASK}
    assert uncommitted_setup_base("swebench-pro-v2", TASK, rows[TASK]["base_commit"]) is None
    assert TASK not in _owned()


@pytest.mark.parametrize("base", ["a" * 40, "", None, 7])
def test_the_task_at_another_base_commit_is_refused(base) -> None:
    with pytest.raises(ValueError, match="not the reviewed one"):
        uncommitted_setup_base(SET, TASK, base)


def test_the_step_is_the_only_change_and_the_tasks_alone() -> None:
    """The task's three forms are the baseline's with the step after the FROM line, six versions
    on (7-9 for 1-3); every other task's renders are as they were."""
    old = _old()
    owned = _owned()
    seen = 0
    for row in _rows():
        task = row["task_id"]
        for form in FORMS:
            overlay = _render(row, form)
            recipe, version, digest = old[(task, form)]
            seen += 1
            if task != TASK:
                assert "reset" not in overlay.dockerfile
                assert overlay.recipe_version == version + (3 if task in owned else 0)
                if task not in owned:
                    assert (overlay.recipe_id, _sha(overlay)) == (recipe, digest)
                continue
            step = uncommitted_setup_step(row["base_commit"])
            head = overlay.dockerfile.split("\n", 1)[0] + "\n"
            assert overlay.dockerfile.startswith(head + step)
            assert (overlay.recipe_id, overlay.recipe_version) == (recipe, version + 6)
            without = Overlay(
                recipe,
                version,
                overlay.dockerfile.replace(step, "", 1),
                dict(overlay.build_args),
                overlay.context,
            )
            assert _sha(without) == digest and _sha(overlay) != digest
    assert seen == 1500


def test_a_grader_takes_one_repair_only_and_no_other_source_takes_it() -> None:
    rows = {row["task_id"]: row for row in _rows()}
    owned = sorted(_owned())[0]
    with pytest.raises(ValueError, match="one repair"):
        grader_ready(
            SET,
            f"x/base@sha256:{ZERO}",
            ".",
            identity_from_config(rows[owned]),
            prefetch=Grade41Parser(setup_base="a" * 40),
        )
    for bad in ("a" * 39, "A" * 40, "a" * 40 + "\n", "$(id)", ""):
        with pytest.raises(ValueError, match="base commit"):
            uncommitted_setup_step(bad)
    # The pinned (not generated) tree's grader has no such parser, so never the step.
    pinned = grader_ready(SET, f"x/base@sha256:{ZERO}", ".", identity_from_config(rows[TASK]))
    assert pinned.recipe_id == "grader_ready.swebench" and "reset" not in pinned.dockerfile


# --- the step on a repository --------------------------------------------------------------------

ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/nonexistent",
    "GIT_CONFIG_NOSYSTEM": "1",
    **{f"GIT_{who}_{what}": "t@t" for who in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")},
}


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=repo, env=ENV, check=True, capture_output=True, text=True
    )
    return done.stdout.strip()


@pytest.fixture
def testbed(tmp_path) -> tuple[Path, str]:
    """A repository as the task images carry it: the base commit over some history, then the
    setup (setup.py, tox.ini) as one commit."""
    repo = tmp_path / "testbed"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "setup.py").write_text("requires = ['a']\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "history")
    (repo / "tox.ini").write_text("commands = pytest\n")
    (repo / "extension.py").write_text("broken = True\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "setup.py").write_text("requires = ['a==1']\n")
    (repo / "tox.ini").write_text("commands = pytest -rA\n")
    _git(repo, "commit", "-qam", "SWE-bench")
    return repo, base


def _run_step(repo: Path, base: str, path: str | None = None) -> int:
    """The step's RUN line under /bin/sh, as a build runs it, on ``repo`` instead of /testbed;
    ``path``: a directory whose commands come first."""
    line = uncommitted_setup_step(base)
    assert line.startswith("RUN ") and line.endswith("\n") and line.count("\n") == 1
    script = line[len("RUN ") :].replace("cd /testbed;", f"cd '{repo}';", 1)
    env = ENV if path is None else {**ENV, "PATH": f"{path}:{ENV['PATH']}"}
    return subprocess.run(["/bin/sh", "-c", script], env=env, capture_output=True).returncode


def _files(repo: Path) -> dict[str, str]:
    return {p.name: p.read_text() for p in sorted(repo.iterdir()) if p.is_file()}


def test_the_setup_survives_the_eval_scripts_checkout_only_after_the_step(testbed) -> None:
    repo, base = testbed
    before = _files(repo)
    assert _run_step(repo, base) == 0
    assert _files(repo) == before and _git(repo, "rev-parse", "HEAD") == base
    assert _git(repo, "diff", "--cached", "--name-only").split() == ["setup.py", "tox.ini"]
    assert _git(repo, "diff", "--name-only") == ""
    # A patch applies, and the checkout with no file list keeps patch and setup.
    (repo / "extension.py").write_text("broken = False\n")
    _git(repo, "checkout", base)
    assert "-rA" in (repo / "tox.ini").read_text()
    assert _files(repo) == {**before, "extension.py": "broken = False\n"}


def test_without_the_step_the_checkout_discards_the_setup(testbed) -> None:
    repo, base = testbed
    _git(repo, "checkout", base)
    assert "-rA" not in (repo / "tox.ini").read_text()


def test_the_step_fails_on_a_repository_of_another_form(testbed) -> None:
    repo, base = testbed
    # not the setup's parent: another commit, or a second commit over the setup
    assert _run_step(repo, _git(repo, "rev-parse", "HEAD~2")) != 0
    assert _run_step(repo, _git(repo, "rev-parse", "HEAD")) != 0
    (repo / "extension.py").write_text("x = 1\n")
    _git(repo, "commit", "-qam", "another")
    assert _run_step(repo, base) != 0
    assert _git(repo, "log", "-1", "--format=%s") == "another"


def test_the_step_fails_when_the_index_is_not_the_one_before_it(testbed, tmp_path) -> None:
    """A ``git`` whose soft reset also drops one file from the index: the setup still differs from
    the base and HEAD is the base, so only the comparison of the two trees sees it."""
    repo, base = testbed
    real = shutil.which("git", path=ENV["PATH"])
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    wrapper = bin_dir / "git"
    wrapper.write_text(
        f'#!/bin/sh\n"{real}" "$@" || exit $?\n'
        f'if [ "$1" = reset ]; then "{real}" rm -q --cached extension.py; fi\n'
    )
    wrapper.chmod(0o755)
    assert _run_step(repo, base, str(bin_dir)) != 0
    assert _git(repo, "rev-parse", "HEAD") == base
    assert _git(repo, "diff", "--cached", "--name-only") != ""


def test_the_step_fails_when_the_setup_changes_nothing(testbed) -> None:
    repo, base = testbed
    _git(repo, "reset", "-q", "--hard", base)
    _git(repo, "commit", "-q", "--allow-empty", "-m", "SWE-bench")
    assert _run_step(repo, base) != 0


def test_the_reason_is_recorded_with_the_step() -> None:
    source = Path(recipes.__file__).read_text()
    above = source[: source.index("UNCOMMITTED_SETUP_TASKS = {")].rsplit("\n\n", 1)[1]
    assert "with no file list" in above and "the reference" in above.replace("\n# ", " ")
