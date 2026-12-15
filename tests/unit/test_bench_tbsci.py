"""tbsci: Terminal-Bench-Science 0.1's nested task directories and its data.

- nested task discovery (``tasks/<domain>/<field>/<slug>``): the task id is the leaf, unique; the
  catalog path stays ``<set path>/<task_id>``; the fetch reads the task's own directory by one
  sparse pattern (materialize.py, generate.py candidate, the builder's SetCheckout), and the task
  is published at the flat consumer path the runner and the seeding tool read;
- every existing (flat) set is unchanged: the same ids, paths, fetch arguments and trees;
- catalog/bench_tbsci.py and the committed data in TB34's forms, and the 5 multi_container facts.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from chutes_sandboxes_builder import batch

from chutes_sandboxes.catalog import LABELS, evidence_tree, harbor_task_path, validate_candidate
from chutes_sandboxes.tree import tree_sha256
from tests.conftest import REPO_ROOT


def _load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


materialize = _load("tbsci_materialize", "catalog/materialize.py")
generate = _load("tbsci_generate", "catalog/generate.py")
bench_tbsci = _load("tbsci_bench_tbsci", "catalog/bench_tbsci.py")

SET = "terminal-bench-science"
DATA = REPO_ROOT / "catalog/bench/tbsci"
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
NESTED = {
    "leaf-a": "earth/hydrology/leaf-a",
    "leaf-b": "life/biology/leaf-b",
    "z-c": "life/neuro/z-c",
}
INPUT = b"station,temp\n" + b"A,1.0\n" * 60  # >= 256 B: an input the verifier keeps a copy of


def _task(task_dir: Path, name: str, *, compose: bool = False, shared: bytes | None = None) -> None:
    (task_dir / "tests").mkdir(parents=True)
    (task_dir / "environment").mkdir()
    (task_dir / "task.toml").write_text(
        '[verifier]\ntimeout_sec = 60.0\nenvironment_mode = "separate"\n\n'
        '[verifier.environment]\nnetwork_mode = "no-network"\n\n'
        "[agent]\ntimeout_sec = 28800.0\n\n"
        '[environment]\nnetwork_mode = "public"\ncpus = 4\nmemory_mb = 16384\nstorage_mb = 10240\n'
    )
    (task_dir / "tests/test.sh").write_text(f"#!/bin/bash\necho {name}\n")
    (task_dir / "tests/Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /tests/\n")
    (task_dir / "environment/Dockerfile").write_text("FROM python:3.12-slim\nCOPY data /app/data\n")
    if compose:
        (task_dir / "environment/docker-compose.yaml").write_text("services: {}\n")
    if shared is not None:
        (task_dir / "environment/data").mkdir()
        (task_dir / "environment/data/input.csv").write_bytes(shared)
        (task_dir / "tests/reference.csv").write_bytes(shared)


def _nested_tree(root: Path) -> Path:
    """A Terminal-Bench-Science-like ``tasks/`` (three levels), with what discovery must skip."""
    tasks = root / "tasks"
    for task_id, relative in NESTED.items():
        _task(tasks / relative, task_id, compose=task_id == "z-c", shared=INPUT)
    (tasks / "dataset.toml").write_text("[[tasks]]\n")
    (tasks / "earth/hydrology/notes").mkdir()  # no task.toml: not a task
    (tasks / "earth/README.md").write_text("not a task\n")
    return tasks


def _repo(root: Path, build) -> tuple[str, str]:
    build(root)
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "set"],
    ):
        subprocess.run(cmd, cwd=root, env=env, check=True, capture_output=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()
    return f"file://{root}", commit


def _flat_reference(set_dir: Path) -> list[str]:
    """``harbor_task_ids`` for a flat layout (every flat set's rule)."""
    return [
        child.name
        for child in sorted(set_dir.iterdir(), key=lambda c: c.name)
        if not child.is_symlink() and child.is_dir() and (child / "task.toml").is_file()
    ]


def _flat_tree(root: Path) -> Path:
    """A flat set with decoys a nested walk would find: a task.toml below a non-task directory,
    a task directory nested in a task, a link to a task, a file."""
    set_dir = root / "datasets/set"
    for name in ("task-01", "task-02", "task.three"):
        _task(set_dir / name, name)
    _task(set_dir / "docs/inner/decoy", "decoy")
    _task(set_dir / "task-01/sub/also", "also")
    (set_dir / "link").symlink_to("task-02")
    (set_dir / "README.md").write_text("x\n")
    return set_dir


# ------------------------------------------------------------------ the nested table


def test_the_nested_table_is_terminal_bench_science_only_and_agrees() -> None:
    assert materialize.NESTED_TASK_SETS == {SET: 3}
    assert batch.NESTED_TASK_SETS == materialize.NESTED_TASK_SETS
    listed = set()
    for name in ("sets.json", "sets.vms.json", "sets.vms-base.json"):
        listed |= {
            s["set_id"] for s in json.loads((REPO_ROOT / "catalog" / name).read_text())["sets"]
        }
    # The base list carries Terminal-Bench-Science, the one nested set; every other set in the
    # three lists is flat.
    assert listed and listed & set(materialize.NESTED_TASK_SETS) == {SET}
    for set_id in listed - {SET}:
        assert materialize.task_depth(set_id) == 1


# ------------------------------------------------------------- discovery: flat unchanged


def test_flat_discovery_is_unchanged(tmp_path) -> None:
    set_dir = _flat_tree(tmp_path)
    expected = _flat_reference(set_dir)
    assert expected == ["task-01", "task-02", "task.three"]
    assert materialize.harbor_task_ids(set_dir) == expected
    assert materialize.harbor_task_dirs(set_dir) == {t: t for t in expected}
    (set_dir / "Bad_").mkdir()
    (set_dir / "_bad").mkdir()
    (set_dir / "_bad/task.toml").write_text("")
    with pytest.raises(ValueError, match="not a catalog task id"):
        materialize.harbor_task_ids(set_dir)


@pytest.mark.parametrize("set_path", ["", "tasks", "datasets/swebench-verified/", "a/b"])
@pytest.mark.parametrize("set_id", ["terminal-bench-2", "swebench-verified", "terminal-bench-4-1"])
def test_flat_fetch_paths_are_the_catalog_path(set_path, set_id, tmp_path) -> None:
    for task_id in ("t1", "astropy__astropy-8872", "x.y"):
        path = harbor_task_path(set_path, task_id)
        assert materialize.task_fetch_path(set_id, set_path, task_id) == path
        assert materialize.resolve_task_dir(tmp_path, set_id, set_path, task_id) == tmp_path / path
        assert batch.fetch_pattern(set_id, path) == path
        assert batch.task_source(tmp_path, set_id, path) == (tmp_path / path if path else tmp_path)


# ------------------------------------------------------------------ discovery: nested


def test_nested_discovery_takes_the_leaf_and_keeps_the_path(tmp_path) -> None:
    tasks = _nested_tree(tmp_path)
    assert materialize.harbor_task_dirs(tasks, 3) == NESTED
    assert materialize.harbor_task_ids(tasks, 3) == sorted(NESTED)
    assert materialize.harbor_task_ids(tasks) == []  # flat rule: no direct child is a task
    assert materialize.task_fetch_path(SET, "tasks", "leaf-a") == "tasks/*/*/leaf-a"
    assert (
        materialize.resolve_task_dir(tmp_path, SET, "tasks", "leaf-b") == tasks / NESTED["leaf-b"]
    )
    assert batch.fetch_pattern(SET, "tasks/leaf-a") == "tasks/*/*/leaf-a"
    assert batch.task_source(tmp_path, SET, "tasks/z-c") == tasks / NESTED["z-c"]
    (tasks / "life/linked").symlink_to(tasks / "earth/hydrology")  # a link is never followed
    assert materialize.harbor_task_dirs(tasks, 3) == NESTED
    assert (
        materialize.resolve_task_dir(tmp_path, SET, "tasks", "leaf-a") == tasks / NESTED["leaf-a"]
    )


def test_nested_discovery_refuses_a_repeated_leaf_and_a_shallow_task(tmp_path) -> None:
    tasks = _nested_tree(tmp_path)
    _task(tasks / "physics/optics/leaf-a", "leaf-a")
    with pytest.raises(ValueError, match="names two task directories"):
        materialize.harbor_task_dirs(tasks, 3)
    with pytest.raises(ValueError, match="2 task directories"):
        materialize.resolve_task_dir(tmp_path, SET, "tasks", "leaf-a")
    with pytest.raises(batch.BuildRefused, match="2 task directories"):
        batch.task_source(tmp_path, SET, "tasks/leaf-a")
    with pytest.raises(ValueError, match="0 task directories"):
        materialize.resolve_task_dir(tmp_path, SET, "tasks", "missing")
    other = _nested_tree(tmp_path / "o")
    (other / "earth/task.toml").write_text("")
    with pytest.raises(ValueError, match="above the set's task depth"):
        materialize.harbor_task_dirs(other, 3)


# ------------------------------------------------------------------ materialize.py harbor


def _capture_fetches(monkeypatch, module) -> list[list[str]]:
    real = module.subprocess.run
    seen: list[list[str]] = []

    def run(argv, *args, **kwargs):
        if "sparse-checkout" in argv or "fetch" in argv:
            seen.append(list(argv))
        return real(argv, *args, **kwargs)

    monkeypatch.setattr(module.subprocess, "run", run)
    return seen


def test_materialize_fetches_and_publishes_a_nested_set(tmp_path, monkeypatch) -> None:
    url, commit = _repo(tmp_path / "upstream", _nested_tree)
    set_doc = {
        "set_id": SET,
        "source": {"kind": "git", "name": url, "pin": commit, "path": "tasks"},
        "tasks": [{"task_id": t} for t in sorted(NESTED)],
    }
    seen = _capture_fetches(monkeypatch, materialize)
    rows = materialize.materialize_harbor(set_doc, tmp_path / "root", tasks=["leaf-b", "z-c"])
    sparse = [argv for argv in seen if "sparse-checkout" in argv]
    assert len([a for a in seen if "fetch" in a]) == 1
    assert sparse[0][-2:] == ["tasks/*/*/leaf-b", "tasks/*/*/z-c"]
    for row in rows:
        relative = NESTED[row["task_id"]]
        assert row["source_path"] == f"tasks/{relative}"
        published = tmp_path / "root" / SET / row["task_id"]
        assert row["tree_sha256"] == tree_sha256(tmp_path / "upstream/tasks" / relative)
        assert row["tree_sha256"] == tree_sha256(published)
        # the seeding tool's and the runner's path: <tasks-root>/<set>/<task_id>
        assert evidence_tree("harbor", SET, task_dir=published) == row["tree_sha256"]
    assert [row["kind"] for row in rows] == ["separate_verifier", "separate_verifier"]
    assert not (tmp_path / "root" / SET / "leaf-a").exists()


def test_materialize_of_a_flat_set_is_unchanged(tmp_path, monkeypatch) -> None:
    url, commit = _repo(tmp_path / "upstream", _flat_tree)
    names = ["task-01", "task-02", "task.three"]
    set_doc = {
        "set_id": "terminal-bench-2",
        "source": {"kind": "git", "name": url, "pin": commit, "path": "datasets/set"},
        "tasks": [{"task_id": t} for t in names],
    }
    seen = _capture_fetches(monkeypatch, materialize)
    rows = materialize.materialize_harbor(set_doc, tmp_path / "root")
    sparse = [argv for argv in seen if "sparse-checkout" in argv]
    assert sparse[0][-3:] == [f"datasets/set/{n}" for n in names]
    assert [sorted(row) for row in rows] == [
        ["kind", "set_id", "task_id", "tree_sha256", "upstream_references"]
    ] * 3
    for row in rows:
        assert row["tree_sha256"] == tree_sha256(
            tmp_path / "upstream/datasets/set" / row["task_id"]
        )


# -------------------------------------------------------------- generate.py candidate


def _list_set(set_id: str, url: str, commit: str, path: str, mode: str) -> dict:
    return {
        "set_id": set_id,
        "harness": "harbor",
        "harness_version": "0.25.0",
        "status": "in_progress",
        "grading": {"mode": mode, "label": LABELS[mode]},
        "pass_threshold_micros": 1_000_000,
        "recommended_allow": [],
        "grading_hosts": [],
        "source": {"kind": "git", "name": url, "pin": commit, "path": path},
        "tasks": [],
        "excluded": {"multi_step": None, "separate_verifier": None, "other": 0},
        "excluded_tasks": [],
    }


def test_the_candidate_lists_a_nested_set_by_leaf_and_a_flat_set_unchanged(tmp_path) -> None:
    nested_url, nested_commit = _repo(tmp_path / "nested", _nested_tree)
    flat_url, flat_commit = _repo(tmp_path / "flat", _flat_tree)
    task_list = {
        "schema": "chutes.sandbox-task-list.v1",
        "reviewed_at": "2026-12-02T00:00:00Z",
        "source_commit": None,
        "sets": [
            _list_set(SET, nested_url, nested_commit, "tasks", "separate_verifier"),
            _list_set("terminal-bench-2", flat_url, flat_commit, "datasets/set", "shared"),
        ],
    }
    doc = generate.generate_candidate(task_list, work=tmp_path / "work")
    validate_candidate(doc)
    nested, flat = doc["sets"]
    assert [t["task_id"] for t in nested["tasks"]] == sorted(NESTED)
    for task in nested["tasks"]:
        relative = NESTED[task["task_id"]]
        assert task["path"] == f"tasks/{task['task_id']}"  # the catalog path: <set path>/<task_id>
        assert task["tree_sha256"] == tree_sha256(tmp_path / "nested/tasks" / relative)
        assert task["tests_tree_sha256"] == tree_sha256(
            tmp_path / "nested/tasks" / relative / "tests"
        )
    assert [t["task_id"] for t in flat["tasks"]] == _flat_reference(tmp_path / "flat/datasets/set")
    for task in flat["tasks"]:
        assert task["path"] == f"datasets/set/{task['task_id']}"
        assert task["tree_sha256"] == tree_sha256(tmp_path / "flat/datasets/set" / task["task_id"])


# ------------------------------------------------------------------ the builder's fetch


class _Recorder(batch.SubprocessExecutor):
    def __init__(self) -> None:
        self.argv: list[list[str]] = []

    def run(self, argv, **kw):
        self.argv.append(list(argv))
        return super().run(argv, **kw)


def _inp(set_id: str, url: str, commit: str, path: str, task_id: str) -> dict:
    return {
        "set_id": set_id,
        "task_id": task_id,
        "harness": "harbor",
        "kind": "git",
        "repository": url,
        "commit": commit,
        "path": path,
        "tree_sha256": None,
    }


def test_the_builder_checkout_reads_a_nested_task_and_a_flat_one_unchanged(tmp_path) -> None:
    url, commit = _repo(tmp_path / "nested", _nested_tree)
    ex = _Recorder()
    paths = ["tasks/leaf-a", "tasks/z-c"]
    checkout = batch.SetCheckout(ex, paths, tmp_path / ".set")
    for task_id in ("leaf-a", "z-c"):
        got = checkout.task_dir(
            _inp(SET, url, commit, f"tasks/{task_id}", task_id), tmp_path / "src" / task_id
        )
        assert tree_sha256(got) == tree_sha256(tmp_path / "nested/tasks" / NESTED[task_id])
    assert checkout.fetches == 1
    sparse = [a for a in ex.argv if "sparse-checkout" in a]
    assert sparse[0][-2:] == ["tasks/*/*/leaf-a", "tasks/*/*/z-c"]
    with pytest.raises(batch.BuildRefused, match="has no"):
        checkout.task_dir(_inp(SET, url, commit, "tasks/leaf-b", "leaf-b"), tmp_path / "x")

    flat_url, flat_commit = _repo(tmp_path / "flat", _flat_tree)
    ex = _Recorder()
    flat = ["datasets/set/task-01", "datasets/set/task.three"]
    checkout = batch.SetCheckout(ex, flat, tmp_path / ".flat")
    got = checkout.task_dir(
        _inp("terminal-bench-2", flat_url, flat_commit, flat[0], "task-01"), tmp_path / "f1"
    )
    assert tree_sha256(got) == tree_sha256(tmp_path / "flat/datasets/set/task-01")
    assert [a for a in ex.argv if "sparse-checkout" in a][0][-2:] == flat


# ------------------------------------------------------------- bench_tbsci.py and the data


def test_bench_tbsci_writes_tb34s_forms_from_a_nested_tree(tmp_path, monkeypatch) -> None:
    tasks = _nested_tree(tmp_path)
    monkeypatch.setattr(bench_tbsci, "EXPECTED_TASKS", len(NESTED))
    files, facts = bench_tbsci.build(tasks)
    again, _ = bench_tbsci.build(tasks)
    assert files == again
    resources = json.loads(files["task-resources.json"])
    rows = {row["task_id"]: row for row in resources["sets"][0]["tasks"]}
    assert {t: r["path"] for t, r in rows.items()} == {t: f"tasks/{p}" for t, p in NESTED.items()}
    assert rows["z-c"]["class"] == "multi_container" and rows["leaf-a"]["class"] == "ok"
    assert rows["leaf-a"]["exceeds_standard"] == ["cpus", "memory_mb", "storage_mb"]
    leaks = json.loads(files["leak-exceptions.json"])["sets"][0]["entries"]
    assert [(e["task_id"], e["environment_path"]) for e in leaks] == [
        ("leaf-a", "environment/data/input.csv"),
        ("leaf-b", "environment/data/input.csv"),
    ]
    assert leaks[0]["sha256"] == hashlib.sha256(INPUT).hexdigest()
    assert [(f["match"]["task_id"], f["reason"]) for f in facts] == [("z-c", "multi_container")]
    monkeypatch.setattr(bench_tbsci, "EXPECTED_TASKS", 70)
    with pytest.raises(bench_tbsci.DataError, match="3 tasks, not 70"):
        bench_tbsci.build(tasks)


def test_the_committed_data_agree_with_each_other_and_the_facts() -> None:
    resources = json.loads((DATA / "task-resources.json").read_text())
    leaks = json.loads((DATA / "leak-exceptions.json").read_text())
    assert resources["schema"] == "chutes.sandbox-task-resources.v1"
    assert leaks["schema"] == "chutes.sandbox-leak-exceptions.v1" and leaks["min_bytes"] == 256
    (entry,) = resources["sets"]
    assert (entry["set_id"], entry["pin"], entry["path"]) == (
        SET,
        "f81afac4f11048e77a15dfc8fb1dbfb897fea0ce",
        "tasks",
    )
    rows = entry["tasks"]
    ids = [row["task_id"] for row in rows]
    assert len(ids) == 70 and len(set(ids)) == 70 and ids == sorted(ids)
    for row in rows:
        parts = row["path"].split("/")
        assert len(parts) == 4 and parts[0] == "tasks" and parts[-1] == row["task_id"]
        assert row["verifier_mode"] == "separate"
    by_class = {}
    for row in rows:
        by_class.setdefault(row["class"], []).append(row["task_id"])
    assert sorted(by_class) == ["multi_container", "ok"] and len(by_class["ok"]) == 65
    (leak_set,) = leaks["sets"]
    assert leak_set["pin"] == entry["pin"]
    assert {e["task_id"] for e in leak_set["entries"]} <= set(by_class["ok"])
    # 110 tree-derived entries and stereo-dem-icesat2's fetched input.
    assert (
        len(leak_set["entries"]) == 111 and len({e["task_id"] for e in leak_set["entries"]}) == 32
    )
    (fetched,) = [e for e in leak_set["entries"] if "fetched" in e]
    assert (fetched["task_id"], fetched["sha256"]) == (
        "stereo-dem-icesat2",
        "ee01f3f0fe6e479f3116f1eba130334e03e112fa6f0e4c34b4b0dd29b6a33ea1",
    )
    assert "environment_path" not in fetched
    assert fetched["fetched"]["pin_file"] == "environment/data.sha256"
    exclusions = json.loads((REPO_ROOT / "catalog/exclusions.json").read_text())
    facts = [f for f in exclusions["facts"] if f["set_id"] == SET]
    shape = [f for f in facts if f["reason"] == "multi_container"]
    assert sorted(f["match"]["task_id"] for f in shape) == sorted(by_class["multi_container"])
    # The reference-solution runs' facts beside the shape facts (test_bench_int2 checks them).
    assert {f["reason"] for f in facts} == {
        "multi_container",
        "image_too_large",
        "sandbox_restriction",
    }


def test_the_allow_list_is_valid_rules_under_the_phase_cap() -> None:
    """R is TB34's general package hosts (without its two task-specific hosts), the build
    package hosts the research named (Posit, conda-forge, crates) and every named host an oracle's
    agent phase reached (Hugging Face's us.aws CDN, crates and GitHub); exact hosts, explicit
    ports, no address, within the 64-rule cap."""
    import ipaddress

    from chutes_sandboxes import catalog

    allow = json.loads((REPO_ROOT / "catalog/allow-tbsci.vms.json").read_text())
    assert sorted(allow) == [SET]
    rules = allow[SET]
    hosts = [r["host"] for r in rules]
    assert len(rules) <= 64 and len(set(hosts)) == len(hosts)
    catalog._check_rules(rules, "allow", None)
    tb34 = json.loads((REPO_ROOT / "catalog/allow-tb34.vms.json").read_text())["terminal-bench-4"]
    assert [r for r in tb34 if r["host"] != "www.gsea-msigdb.org"] == rules[: len(tb34) - 1]
    assert {"us.aws.cdn.hf.co", "index.crates.io", "static.crates.io", "github.com"} <= set(hosts)
    for host in hosts:
        with pytest.raises(ValueError):
            ipaddress.ip_address(host)
