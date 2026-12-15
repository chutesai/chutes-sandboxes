"""materialize.py: the local parts (classification and image references)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from tests.conftest import REPO_ROOT

spec = importlib.util.spec_from_file_location("materialize", REPO_ROOT / "catalog/materialize.py")
materialize = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(materialize)


def _task(tmp_path: Path, toml: str, dockerfile: str | None = None) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "task.toml").write_text(toml)
    if dockerfile is not None:
        (tmp_path / "environment").mkdir()
        (tmp_path / "environment/Dockerfile").write_text(dockerfile)
    return tmp_path


def test_classify(tmp_path: Path) -> None:
    ok = _task(tmp_path / "a", "[verifier]\ntimeout_sec = 60.0\n")
    assert materialize.classify_task(ok) == "ok"
    multi = _task(tmp_path / "b", '[[steps]]\nname = "one"\n')
    assert materialize.classify_task(multi) == "multi_step"
    sep = _task(tmp_path / "c", '[verifier]\nenvironment_mode = "separate"\n')
    assert materialize.classify_task(sep) == "separate_verifier"


def test_upstream_images(tmp_path: Path) -> None:
    t = _task(
        tmp_path / "a",
        "[environment]\n",
        "FROM python:3.12-slim AS b\nFROM b\nFROM ghcr.io/x/y:1\nFROM scratch\n",
    )
    assert materialize.upstream_images(t) == ["python:3.12-slim", "ghcr.io/x/y:1"]
    img = _task(tmp_path / "b", '[environment]\ndocker_image = "ubuntu:24.04"\n')
    assert materialize.upstream_images(img) == ["ubuntu:24.04"]


def test_publish_refuses_chained_links_and_links_escaping_in_the_copy(tmp_path: Path) -> None:
    """publish_task refuses a link chain resolving out of the fetched tree, and a
    chain that only stays inside by re-entering the source directory's own name; nothing is
    left at the consumer path."""
    import os

    import pytest

    from chutes_sandboxes.archives import ArchiveRefused

    def deep_hop(task: Path) -> str:
        deep = "/".join(f"d{i}" for i in range(30))
        (task / deep).mkdir(parents=True)
        os.symlink("/".join([".."] * 30), task / deep / "sl")
        return f"{deep}/sl"

    host = tmp_path / "host-secret"
    host.write_text("x")
    out_task = _task(tmp_path / "fetched" / "out", "[verifier]\ntimeout_sec = 60.0\n")
    os.symlink(f"{deep_hop(out_task)}/" + "/".join([".."] * 30) + str(host), out_task / "inst")
    dest = tmp_path / "tasks-root" / "set" / "out"
    with pytest.raises(ArchiveRefused):
        materialize.publish_task(out_task, dest)
    assert not dest.exists()

    named = _task(tmp_path / "fetched" / "named", "[verifier]\ntimeout_sec = 60.0\n")
    (named / "real.md").write_text("ok")
    os.symlink(f"{deep_hop(named)}/../named/real.md", named / "inst")
    dest = tmp_path / "tasks-root" / "set" / "task-id"  # the consumer path's own name
    with pytest.raises(ArchiveRefused):
        materialize.publish_task(named, dest)
    assert not dest.exists()


# ------------------------------------------------------------ one fetch per set

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


def _set_repo(tmp_path: Path, names: list[str]) -> tuple[str, str]:
    import os
    import subprocess

    repo = tmp_path / "upstream"
    for name in names:
        task = repo / "datasets/set" / name
        (task / "tests").mkdir(parents=True)
        (task / "task.toml").write_text("[verifier]\ntimeout_sec = 60.0\n")
        (task / "tests/test.sh").write_text(f"#!/bin/bash\necho {name}\n")
        (task / "tests/test.sh").chmod(0o755)
    (repo / "README.md").write_text("not a task\n")
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "set"],
    ):
        subprocess.run(cmd, cwd=repo, env=env, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()
    return f"file://{repo}", commit


def _per_task_tree(url: str, commit: str, path: str, dest: Path) -> str:
    """The reference: a per-task sparse fetch, materialize.py's earlier form."""
    import subprocess
    import sys

    sys.path.insert(0, str(REPO_ROOT / "builder"))
    from chutes_sandboxes.tree import tree_sha256

    git = ["git", "-C", str(dest)]
    for cmd in (
        ["git", "init", "-q", str(dest)],
        [*git, "remote", "add", "origin", url],
        [*git, "sparse-checkout", "set", "--no-cone", path],
        [*git, "fetch", "-q", "--depth=1", "--filter=blob:none", "origin", commit],
        [*git, "checkout", "-q", "FETCH_HEAD"],
    ):
        subprocess.run(cmd, check=True, capture_output=True)
    return tree_sha256(dest / path)


def test_harbor_materialize_fetches_the_set_once(tmp_path: Path, monkeypatch) -> None:
    """One fetch of the set's repository at its pin for 20 tasks, sparse over their
    paths; every published tree equals a per-task fetch's."""
    names = [f"task-{i:02d}" for i in range(20)]
    url, commit = _set_repo(tmp_path, names)
    set_doc = {
        "set_id": "terminal-bench-2",
        "source": {"kind": "git", "name": url, "pin": commit, "path": "datasets/set"},
        "tasks": [{"task_id": name} for name in names],
    }
    real_run = materialize.subprocess.run
    fetches: list[list[str]] = []

    def run(argv, *args, **kwargs):
        if "fetch" in argv:
            fetches.append(list(argv))
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(materialize.subprocess, "run", run)
    rows = materialize.materialize_harbor(set_doc, tmp_path / "tasks-root")
    assert len(fetches) == 1 and fetches[0][-1] == commit
    assert [row["task_id"] for row in rows] == names
    monkeypatch.setattr(materialize.subprocess, "run", real_run)
    for row in rows:
        published = tmp_path / "tasks-root/terminal-bench-2" / row["task_id"]
        assert (published / "task.toml").is_file()
        path = f"datasets/set/{row['task_id']}"
        reference = _per_task_tree(url, commit, path, tmp_path / "ref" / row["task_id"])
        assert row["tree_sha256"] == reference
    # a subset is one fetch too
    fetches.clear()
    monkeypatch.setattr(materialize.subprocess, "run", run)
    subset = materialize.materialize_harbor(set_doc, tmp_path / "root2", tasks=names[:3])
    assert len(fetches) == 1 and [row["task_id"] for row in subset] == names[:3]


def test_concurrent_harbor_materializations_on_one_tasks_root(tmp_path: Path) -> None:
    """Two staged batches materialize disjoint tasks of one set into one tasks
    root at once, with the real fetch. The second fetch lands while the first has fetched and
    not yet published; each invocation fetches once into a directory of its own, so both
    publish every task, and no fetch directory is left behind."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    names = [f"task-{i:02d}" for i in range(6)]
    url, commit = _set_repo(tmp_path, names)
    set_doc = {
        "set_id": "terminal-bench-2",
        "source": {"kind": "git", "name": url, "pin": commit, "path": "datasets/set"},
        "tasks": [{"task_id": name} for name in names],
    }
    root = tmp_path / "tasks-root"
    first_fetched, second_fetched = threading.Event(), threading.Event()
    dests: list[Path] = []

    def first(repository, pin, paths, dest):
        checkout = materialize.fetch_paths(repository, pin, paths, dest)
        dests.append(dest)
        first_fetched.set()
        assert second_fetched.wait(120)  # publish only after the other batch has fetched
        return checkout

    def second(repository, pin, paths, dest):
        assert first_fetched.wait(120)
        checkout = materialize.fetch_paths(repository, pin, paths, dest)
        dests.append(dest)
        second_fetched.set()
        return checkout

    with ThreadPoolExecutor(2) as pool:
        batch_a = pool.submit(
            materialize.materialize_harbor, set_doc, root, fetch=first, tasks=names[:3]
        )
        batch_b = pool.submit(
            materialize.materialize_harbor, set_doc, root, fetch=second, tasks=names[3:]
        )
        rows = batch_a.result(timeout=300) + batch_b.result(timeout=300)
    assert [row["task_id"] for row in rows] == names
    assert len(dests) == 2 and dests[0] != dests[1]
    for name in names:
        assert (root / "terminal-bench-2" / name / "task.toml").is_file()
    assert list((root / materialize.FETCH_CACHE).iterdir()) == []
