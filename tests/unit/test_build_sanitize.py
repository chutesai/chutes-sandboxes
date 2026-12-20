"""swebench-verified's agent_ready version 3: the sanitize step (recipes/swebench_sanitize.py and
its script, run here on a fixture repository shaped like an SWE-bench instance image)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from chutes_sandboxes_builder.recipes import _TMUX, agent_ready, swebench_sanitize

BASE_REF = "registry.test/base@sha256:" + "0" * 64
BASE = "a" * 40


def ctx(repo="psf/requests", base=BASE):
    return swebench_sanitize.context({"repo": repo, "base_commit": base})


def test_version_3_is_version_2_then_the_step():
    v2 = agent_ready("swebench-verified", BASE_REF)
    v3 = agent_ready("swebench-verified", BASE_REF, context=ctx())
    assert (v2.recipe_id, v2.recipe_version) == ("agent_ready.harbor", 2)
    assert (v3.recipe_id, v3.recipe_version) == ("agent_ready.swebench_verified", 3)
    assert v3.dockerfile == f"FROM {BASE_REF}\n" + _TMUX + swebench_sanitize.step()
    assert v3.dockerfile.startswith(v2.dockerfile)
    assert [name for name, _ in v3.context] == list(swebench_sanitize.FILES)
    assert dict(v3.context)["distribution"] == b"requests"
    # the context is recipe bytes: another base commit is another recipe
    assert v3.bytes != agent_ready("swebench-verified", BASE_REF, context=ctx(base="b" * 40)).bytes


def test_a_non_root_base_keeps_the_context():
    v3 = agent_ready("swebench-verified", BASE_REF, base_user="app", context=ctx())
    assert v3.dockerfile.splitlines()[1] == "USER 0" and v3.dockerfile.endswith("USER app\n")
    assert v3.context == ctx()


@pytest.mark.parametrize(
    "config",
    [
        {"repo": "other/repo", "base_commit": BASE},
        {"repo": "psf/requests", "base_commit": "abc"},
        {"repo": "psf/requests"},
        [],
    ],
)
def test_bad_rows_are_refused(config):
    with pytest.raises(ValueError):
        swebench_sanitize.context(config)


def test_context_only_for_swebench_verified_and_only_its_files():
    with pytest.raises(ValueError):
        agent_ready("swebench-multilingual", BASE_REF, context=ctx())
    tampered = tuple((n, b"x" if n == "sanitize.sh" else v) for n, v in ctx())
    with pytest.raises(ValueError):
        agent_ready("swebench-verified", BASE_REF, context=tampered)


def _git(repo: Path, *args: str, date: str | None = None, email: str = "a@b") -> str:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="a",
        GIT_AUTHOR_EMAIL=email,
        GIT_COMMITTER_NAME="a",
        GIT_COMMITTER_EMAIL=email,
    )
    if date:
        env.update(GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
    out = subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)
    return out.stdout.decode().strip()


def _fixture(root: Path) -> dict[str, str]:
    """A clone reset to its base commit with newer tags, branch, remote-tracking ref, stash,
    ORIG_HEAD and reflogs, the setup commit, uncommitted state; a newer copy of the package in a
    base env, the testbed's own install and a pip-vendored copy; a pip cache."""
    tb = root / "testbed"
    tb.mkdir(parents=True)
    _git(tb, "init", "-q", "-b", "main")
    (tb / "f.txt").write_text("1\n")
    _git(tb, "add", "f.txt")
    _git(tb, "commit", "-qm", "c1", date="2020-01-01T00:00:00Z")
    _git(tb, "tag", "v0.9")
    (tb / "f.txt").write_text("2\n")
    _git(tb, "commit", "-qam", "base", date="2020-06-01T00:00:00Z")
    base = _git(tb, "rev-parse", "HEAD")
    (tb / "fix.py").write_text("fix\n")
    _git(tb, "add", "fix.py")
    _git(tb, "commit", "-qm", "later fix", date="2021-01-01T00:00:00Z")
    later = _git(tb, "rev-parse", "HEAD")
    _git(tb, "tag", "-a", "v1.0", "-m", "rel", date="2021-01-02T00:00:00Z")
    _git(tb, "branch", "feature", later)
    _git(tb, "update-ref", "refs/remotes/origin/main", later)
    (tb / "f.txt").write_text("wip\n")
    _git(tb, "stash", "-q", date="2022-02-01T00:00:00Z")
    _git(tb, "reset", "-q", "--hard", base)
    _git(
        tb,
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "SWE-bench",
        date="2024-05-01T00:00:00Z",
        email="setup@swebench.config",
    )
    setup = _git(tb, "rev-parse", "HEAD")
    (tb / "f.txt").write_text("edited\n")
    sp = root / "opt/miniconda3/lib/python3.11/site-packages"
    (sp / "requests").mkdir(parents=True)
    (sp / "requests/__init__.py").write_text("x\n")
    info = sp / "requests-2.32.3.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n")
    (info / "RECORD").write_text("requests/__init__.py,,\nrequests-2.32.3.dist-info/METADATA,,\n")
    (sp / "pip/_vendor/requests").mkdir(parents=True)
    tsp = root / "opt/miniconda3/envs/testbed/lib/python3.9/site-packages/requests-2.0.0.dist-info"
    tsp.mkdir(parents=True)
    (tsp / "METADATA").write_text("Metadata-Version: 2.1\nName: requests\nVersion: 2.0.0\n")
    (tsp / "direct_url.json").write_text(json.dumps({"url": f"file://{tb}"}))
    (root / "root/.cache/pip").mkdir(parents=True)
    return {"base": base, "later": later, "setup": setup}


def _sanitize(root: Path, base: str, roots: str | None = None) -> subprocess.CompletedProcess:
    env = dict(
        os.environ,
        SANITIZE_TESTBED=str(root / "testbed"),
        SANITIZE_CONDA=str(root / "opt/miniconda3"),
        SANITIZE_SCAN_ROOTS=roots or str(root / "opt"),
        SANITIZE_CACHES=str(root / "root/.cache/pip"),
        SANITIZE_BASHRC=str(root / "root/.bashrc"),
        SANITIZE_PY="python3",
        SANITIZE_SKIP_IMPORT="1",
    )
    return subprocess.run(
        ["bash", str(swebench_sanitize.SCRIPT_PATH), base, "requests"],
        env=env,
        capture_output=True,
        text=True,
    )


def test_the_step_leaves_no_history_after_the_base_and_no_newer_copy(tmp_path):
    ids = _fixture(tmp_path)
    tb = tmp_path / "testbed"
    done = _sanitize(tmp_path, ids["base"])
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout.strip().splitlines()[-1].split(" ", 1)[1])
    assert subprocess.run(["git", "cat-file", "-e", ids["later"]], cwd=tb).returncode != 0
    assert _git(tb, "rev-parse", "HEAD") == ids["setup"]
    assert _git(tb, "tag", "-l") == "v0.9"
    refs = _git(tb, "for-each-ref", "--format=%(refname)").split()
    assert sorted(refs) == ["refs/heads/main", "refs/tags/v0.9"]
    assert not (tb / ".git/ORIG_HEAD").exists()
    assert (tb / "f.txt").read_text() == "edited\n" and not (tb / "fix.py").exists()
    sp = tmp_path / "opt/miniconda3/lib/python3.11/site-packages"
    assert not (sp / "requests").exists() and not (sp / "requests-2.32.3.dist-info").exists()
    assert (report["tags_deleted"], report["refs_deleted"]) == (1, 3)
    assert [c["version"] for c in report["package"]["kept"]] == ["2.0.0"]
    assert report["package"]["vendored_removed"] == [str(sp / "pip/_vendor/requests")]
    assert not (sp / "pip/_vendor/requests").exists() and (sp / "pip/_vendor").is_dir()
    assert not (tmp_path / "root/.cache/pip").exists()


def test_a_head_past_the_base_is_refused(tmp_path):
    ids = _fixture(tmp_path)
    # the upstream fix (its parent is the base) is not SWE-bench's setup commit
    _git(tmp_path / "testbed", "reset", "-q", "--hard", ids["later"])
    assert _sanitize(tmp_path, ids["base"]).returncode == 1


def test_a_head_two_past_the_base_is_refused(tmp_path):
    ids = _fixture(tmp_path)
    tb = tmp_path / "testbed"
    _git(tb, "reset", "-q", "--hard", ids["later"])
    _git(tb, "commit", "-q", "--allow-empty", "-m", "SWE-bench", email="setup@swebench.config")
    assert _sanitize(tmp_path, ids["base"]).returncode == 1


def test_egg_forms_of_a_newer_copy_are_removed(tmp_path):
    ids = _fixture(tmp_path)
    sp = tmp_path / "opt/miniconda3/lib/python3.11/site-packages"
    egg = sp / "requests-2.31.0-py3.11.egg"
    (egg / "EGG-INFO").mkdir(parents=True)
    (egg / "EGG-INFO/PKG-INFO").write_text(
        "Metadata-Version: 1.1\nName: requests\nVersion: 2.31.0\n"
    )
    (egg / "requests").mkdir()
    flat = tmp_path / "usr/lib/python3/dist-packages"
    flat.mkdir(parents=True)
    (flat / "requests-2.25.1.egg-info").write_text(
        "Metadata-Version: 1.1\nName: requests\nVersion: 2.25.1\n"
    )
    (flat / "requests").mkdir()
    (flat / "requests/__init__.py").write_text("x\n")
    done = _sanitize(tmp_path, ids["base"], roots=f"{tmp_path / 'opt'} {tmp_path / 'usr'}")
    assert done.returncode == 0, done.stderr
    assert not egg.exists() and not (flat / "requests-2.25.1.egg-info").exists()
    assert not (flat / "requests").exists()


def test_pip_still_runs_after_its_vendored_copy_is_removed(tmp_path):
    """A real environment with pip (its pip/_vendor/requests is a released requests): the copy
    is removed and pip's version, list, show, freeze and check still run (checked by the step)."""
    ids = _fixture(tmp_path)
    env = tmp_path / "opt/miniconda3/envs/other"
    base_python = Path(sys.base_prefix) / "bin" / "python3"
    subprocess.run([str(base_python), "-m", "venv", str(env)], check=True, capture_output=True)
    vendored = next(env.glob("lib/python3*/site-packages/pip/_vendor/requests"))
    done = _sanitize(tmp_path, ids["base"])
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout.strip().splitlines()[-1].split(" ", 1)[1])
    assert str(vendored) in report["package"]["vendored_removed"] and not vendored.exists()
    assert report["package"]["pip_checked"] == [str(env / "bin/python")]
    ran = subprocess.run([str(env / "bin/python"), "-m", "pip", "list"], capture_output=True)
    assert ran.returncode == 0


def _pip_env(root: Path, name: str, main_py: str) -> Path:
    """A real environment (a venv without pip) holding a minimal pip whose start-up imports
    ``main_py``'s modules, with a vendored requests: pip 24.0's layout, where pip's exceptions
    module imports pip._vendor.requests at start-up."""
    env = root / f"opt/miniconda3/envs/{name}"
    base_python = Path(sys.base_prefix) / "bin" / "python3"
    subprocess.run(
        [str(base_python), "-m", "venv", "--without-pip", str(env)], check=True, capture_output=True
    )
    pip = next(env.glob("lib/python3*/site-packages")) / "pip"
    for package in ("", "_internal", "_internal/cli", "_vendor", "_vendor/requests"):
        (pip / package).mkdir(parents=True, exist_ok=True)
        (pip / package / "__init__.py").write_text("")
    (pip / "_vendor/requests/models.py").write_text("class Request: pass\n")
    (pip / "__main__.py").write_text(
        "import sys\nfrom pip._internal.cli.main import main\nsys.exit(main())\n"
    )
    (pip / "_internal/cli/main.py").write_text(main_py)
    return env


PIP_24_MAIN = (
    "from pip._vendor.requests.models import Request\n"
    "def main():\n    print('pip 24.0')\n    return 0\n"
)


def test_a_pip_that_needs_its_vendored_requests_to_start_is_recorded_non_functional(tmp_path):
    ids = _fixture(tmp_path)
    env = _pip_env(tmp_path, "old", PIP_24_MAIN)
    py = str(env / "bin/python")
    assert subprocess.run([py, "-m", "pip", "--version"], capture_output=True).returncode == 0
    done = _sanitize(tmp_path, ids["base"])
    assert done.returncode == 0, done.stderr
    line = done.stdout.strip().splitlines()[-1]
    report = json.loads(line.split(" ", 1)[1])
    assert report["package"]["pip_checked"] == [py]
    assert report["pip_nonfunctional"] == [
        {"python": py, "command": "--version", "reason": "vendored requests removed"}
    ]
    ran = subprocess.run([py, "-m", "pip", "--version"], capture_output=True, text=True)
    assert ran.returncode != 0 and "pip._vendor.requests" in ran.stderr
    message = swebench_sanitize.summary(line)
    assert "pip_checked=1 pip_nonfunctional=1 pip: non-functional (vendored requests removed)" in (
        message
    )


def test_any_other_pip_failure_still_stops_the_step(tmp_path):
    ids = _fixture(tmp_path)
    # pip fails at start-up on another missing module (not the removed vendored copy)
    _pip_env(tmp_path, "broken", "import pip._vendor.rich_missing\n" + PIP_24_MAIN)
    done = _sanitize(tmp_path, ids["base"])
    assert done.returncode == 1 and "pip --version fails" in done.stderr
    # the tail of pip's own error output says why
    assert "No module named 'pip._vendor.rich_missing'" in done.stderr


def _lazy_pip(failing_list: str) -> str:
    """A pip that starts, then runs ``failing_list`` for every command but --version."""
    return (
        "import sys\n"
        "def main():\n"
        "    if sys.argv[1:] == ['--version']:\n        print('pip 19'); return 0\n"
        + "".join(f"    {line}\n" for line in failing_list.splitlines())
        + "    return 0\n"
    )


@pytest.mark.parametrize(
    ("failing", "reason"),
    [
        # Python 3: the command imports the removed copy lazily
        ("from pip._vendor.requests.models import Request", "vendored requests removed"),
        # Python 2's form of the same failure (pip 19 under Python 2.7)
        (
            "sys.stderr.write('Traceback (most recent call last):\\n"
            "ImportError: cannot import name requests\\n'); return 1",
            "vendored requests removed",
        ),
        # pip imports the task's own checkout from /testbed, which breaks it
        ("import requests", "pip imports the task's checkout of requests"),
    ],
)
def test_a_pip_that_starts_and_then_fails_on_the_removed_copy_is_non_functional(
    tmp_path, failing, reason
):
    ids = _fixture(tmp_path)
    broken = tmp_path / "testbed/requests"
    broken.mkdir()
    (broken / "__init__.py").write_text("raise AttributeError('no MutableMapping')\n")
    env = _pip_env(tmp_path, "lazy", _lazy_pip(failing))
    done = _sanitize(tmp_path, ids["base"])
    assert done.returncode == 0, done.stderr
    assert _report(done)["pip_nonfunctional"] == [
        {"python": str(env / "bin/python"), "command": "list", "reason": reason}
    ]
    assert f"pip: non-functional ({reason})" in swebench_sanitize.summary(done.stdout)


def test_a_pip_that_starts_and_fails_for_another_reason_stops_with_its_error(tmp_path):
    ids = _fixture(tmp_path)
    _pip_env(tmp_path, "lazy", _lazy_pip("raise RuntimeError('the index is unreadable')"))
    done = _sanitize(tmp_path, ids["base"])
    assert done.returncode == 1 and "pip list fails" in done.stderr
    assert "RuntimeError: the index is unreadable" in done.stderr


def _setup_commit(root: Path, base: str, change) -> str:
    """HEAD reset to the base, then ``change(testbed)`` and the environment build's setup commit
    (``git commit --allow-empty -am``) as SWE-bench's images carry it."""
    tb = root / "testbed"
    _git(tb, "reset", "-q", "--hard", base)
    change(tb)
    _git(
        tb,
        "commit",
        "-q",
        "--allow-empty",
        "-am",
        "SWE-bench",
        date="2026-08-15T06:20:10Z",
        email="setup@swebench.com",
    )
    return _git(tb, "rev-parse", "HEAD")


def _report(done: subprocess.CompletedProcess) -> dict:
    return json.loads(done.stdout.strip().splitlines()[-1].split(" ", 1)[1])


def test_a_setup_commit_with_mode_changes_or_packaging_edits_is_the_images_own(tmp_path):
    """The images' setup commit (any author): mode changes anywhere, and content changes in the
    root packaging files the build's install steps edit, recorded in ``setup_content``."""
    ids = _fixture(tmp_path)
    tb = tmp_path / "testbed"

    def modes_and_tox(tb: Path) -> None:
        (tb / "f.txt").chmod(0o755)
        (tb / "tox.ini").write_text("[testenv]\ncommands = pytest\n")
        _git(tb, "add", "tox.ini")
        _git(tb, "commit", "-q", "-m", "tox", date="2020-07-01T00:00:00Z")

    # tox.ini is part of the base here; the setup commit then edits it, as a pre-install sed does
    _git(tb, "reset", "-q", "--hard", ids["base"])
    modes_and_tox(tb)
    base = _git(tb, "rev-parse", "HEAD")

    def edit(tb: Path) -> None:
        (tb / "f.txt").chmod(0o755)
        (tb / "tox.ini").write_text("[testenv]\ncommands = pytest -rA\n")

    setup = _setup_commit(tmp_path, base, edit)
    done = _sanitize(tmp_path, base)
    assert done.returncode == 0, done.stderr
    report = _report(done)
    assert report["setup_commit"] == setup and report["setup_content"] == ["tox.ini"]
    message = swebench_sanitize.summary(done.stdout)
    assert "setup_commit=" + setup[:12] in message and "setup_content=1" in message


@pytest.mark.parametrize(
    ("change", "named"),
    [
        (lambda tb: (tb / "f.txt").write_text("the fix\n"), "M:f.txt"),
        (lambda tb: (_git_add_new(tb)), "A:new.py"),
    ],
)
def test_a_head_that_changes_source_or_adds_a_file_is_refused_by_name(tmp_path, change, named):
    ids = _fixture(tmp_path)
    head = _setup_commit(tmp_path, ids["base"], change)
    done = _sanitize(tmp_path, ids["base"])
    assert done.returncode == 1
    # the refusal names HEAD (%H %ae %an %s) and what it changes
    assert f"{head} setup@swebench.com a SWE-bench" in done.stderr and named in done.stderr


def _git_add_new(tb: Path) -> None:
    (tb / "new.py").write_text("x = 1\n")
    _git(tb, "add", "new.py")


def test_a_removal_that_leaves_conda_broken_is_refused_by_name(tmp_path):
    """psf/requests: the conda base environment imports requests itself; removing its copy would
    leave conda and ``conda activate`` broken, so the step stops and names the removed copy."""
    ids = _fixture(tmp_path)
    conda = tmp_path / "opt/miniconda3/bin/conda"
    conda.parent.mkdir(parents=True, exist_ok=True)
    conda.write_text("#!/bin/sh\nexit 0\n")
    conda.chmod(0o755)
    done = _sanitize(tmp_path, ids["base"])  # its Python here has no conda package to import
    assert done.returncode == 1
    assert "conda no longer runs once the copies of requests are removed" in done.stderr
    assert "requests-2.32.3.dist-info" in done.stderr


def test_a_broken_conda_gets_the_testbeds_static_activation(tmp_path):
    """psf/requests: conda no longer runs once its copy of requests is removed, so /root/.bashrc's
    `conda activate testbed` line becomes the activation captured before the removal."""
    ids = _fixture(tmp_path)
    conda = tmp_path / "opt/miniconda3"
    prefix = conda / "envs/testbed"
    (prefix / "bin").mkdir(parents=True, exist_ok=True)
    (conda / "bin").mkdir(parents=True, exist_ok=True)
    (conda / "bin/conda").write_text("#!/bin/sh\nexit 0\n")
    (conda / "bin/conda").chmod(0o755)
    (conda / "etc/profile.d").mkdir(parents=True)
    (conda / "etc/profile.d/conda.sh").write_text(
        f"export CONDA_EXE={conda}/bin/conda\n"
        "conda() {\n"
        '  if [ "$1" = activate ] && [ "$2" = testbed ]; then\n'
        f"    export CONDA_PREFIX={prefix} CONDA_DEFAULT_ENV=testbed\n"
        '    export PATH="$CONDA_PREFIX/bin:$PATH"\n'
        "  fi\n"
        "}\n"
    )
    line = f"source {conda}/etc/profile.d/conda.sh && conda activate testbed"
    bashrc = tmp_path / "root/.bashrc"
    bashrc.parent.mkdir(parents=True, exist_ok=True)
    bashrc.write_text(line + "\n")
    done = _sanitize(tmp_path, ids["base"])  # its Python has no conda package: conda "breaks"
    assert done.returncode == 0, done.stderr
    assert _report(done)["conda_static_activation"] == 1
    assert "conda_static_activation=1" in swebench_sanitize.summary(done.stdout)
    text = bashrc.read_text()
    assert "conda activate" not in text and f"export CONDA_PREFIX={prefix}" in text
    assert f"export PATH={prefix}/bin:" + '"$PATH"' in text
    shell = subprocess.run(
        ["bash", "-c", f"source {bashrc} && echo $CONDA_PREFIX && command -v python3 >/dev/null"],
        capture_output=True,
        text=True,
    )
    assert shell.stdout.strip() == str(prefix) and shell.stderr == ""


def test_without_the_activation_line_a_broken_conda_still_stops_the_step(tmp_path):
    ids = _fixture(tmp_path)
    conda = tmp_path / "opt/miniconda3"
    (conda / "envs/testbed").mkdir(parents=True, exist_ok=True)
    (conda / "bin").mkdir(parents=True, exist_ok=True)
    (conda / "bin/conda").write_text("#!/bin/sh\nexit 0\n")
    (conda / "bin/conda").chmod(0o755)
    (conda / "etc/profile.d").mkdir(parents=True)
    (conda / "etc/profile.d/conda.sh").write_text("conda() { :; }\n")
    (tmp_path / "root").mkdir(exist_ok=True)
    (tmp_path / "root/.bashrc").write_text("echo another shell setup\n")
    done = _sanitize(tmp_path, ids["base"])
    assert done.returncode == 1 and "conda no longer runs" in done.stderr
