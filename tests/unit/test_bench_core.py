"""The added benchmarks' core: the ``generated`` task source, the grader install evidence's
scope, listing without reference solutions and the new sets' catalog fields."""

from __future__ import annotations

import copy
import dataclasses
import gzip
import hashlib
import importlib.util
import io
import json
import os
import tarfile
from pathlib import Path

import jsonschema
import pytest

from chutes_sandboxes import catalog as cat
from chutes_sandboxes.catalog import (
    CANDIDATE_SCHEMA,
    LABELS,
    CatalogError,
    GeneratedRefused,
    extract_generated,
    read_generated,
    validate_candidate,
    validate_catalog,
)
from chutes_sandboxes.harbor_install import (
    INSTALL_EVIDENCE_EXEMPT_SETS,
    InstallRefused,
    install_step,
)
from chutes_sandboxes.tree import tree_sha256
from tests.conftest import REPO_ROOT


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"bench_core_{Path(name).stem}", REPO_ROOT / name)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


generate = _load("catalog/generate.py")
materialize = _load("catalog/materialize.py")

SET = "example-gen"
GEN = "chutes-sandboxes:catalog/bench_example.py"
MODULE = "catalog/bench_example.py"
AB = "automationbench-public"
AB_GEN = "chutes-sandboxes:catalog/bench_automationbench.py"
SCHEMA_ERROR = jsonschema.ValidationError
FULL = 1_000_000
REVIEWED_AT = "2026-12-01T00:00:00Z"
SOURCE_COMMIT = "c" * 40
PIN_SET = (
    json.dumps(
        {
            "schema": "chutes.sandbox-pin-set.v2",
            "releases": [
                {"tee_type": "tdx", "release_id": "r2", "pins": [{"measurement_name": "cpu-r2"}]}
            ],
        }
    )
    + "\n"
).encode()


def _h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# ------------------------------------------------------------------ a generated archive


def _files(task_id: str, test_sh: bytes | None = None) -> dict[str, object]:
    """A Harbor task directory: path -> bytes, ("exec", bytes) or ("link", target)."""
    return {
        "task.toml": b'schema_version = "1.4"\n[verifier]\ntimeout_sec = 60.0\n[environment]\n',
        "instruction.md": f"Solve {task_id}.\n".encode(),
        "environment/Dockerfile": b"FROM python:3.12-slim\nWORKDIR /app\n",
        "solution/solve.sh": ("exec", b"#!/bin/bash\ntrue\n"),
        "tests/test.sh": ("exec", test_sh or b"#!/bin/bash\necho 1 > /logs/verifier/reward.txt\n"),
        "tests/data/to-test": ("link", "../test.sh"),
    }


def _write_tree(root: Path, files: dict[str, object]) -> None:
    for rel, value in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(value, tuple) and value[0] == "link":
            os.symlink(value[1], path)
        elif isinstance(value, tuple):
            path.write_bytes(value[1])
            path.chmod(0o755)
        else:
            assert isinstance(value, bytes)
            path.write_bytes(value)
            path.chmod(0o644)


def _info(name: str, kind: bytes = tarfile.REGTYPE, size: int = 0, **fields) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.size = size
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
    for key, value in fields.items():
        setattr(info, key, value)
    return info


def _manifest(set_id: str, module: str, trees: dict[str, str]) -> dict:
    return {
        "schema": cat.GENERATED_TREE_SCHEMA,
        "set_id": set_id,
        "generator": {"module": module, "version": 1},
        "upstream": {"repository": "https://example.invalid/upstream.git", "commit": "a" * 40},
        "tasks": [{"task_id": t, "tree_sha256": trees[t]} for t in sorted(trees)],
    }


def _canonical(doc: dict) -> bytes:
    text = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return (text + "\n").encode()


def _archive(
    tmp_path: Path,
    tasks: tuple[str, ...] = ("t-a", "t-b"),
    *,
    set_id: str = SET,
    module: str = MODULE,
    edit=None,
    manifest_bytes: bytes | None = None,
    extra: tuple[tuple[tarfile.TarInfo, bytes | None], ...] = (),
    drop: tuple[str, ...] = (),
    test_sh: bytes | None = None,
) -> tuple[Path, str, dict[str, str]]:
    """The generated source's archive of ``tasks`` as ``<store>/<sha256>.tar``: an uncompressed PAX
    tar, entries sorted by path, mtime 0, owner 0, no names, directories 0755, files 0644 or 0755.
    ``edit`` changes GENERATED.json, ``manifest_bytes`` replaces it, ``extra`` adds entries and
    ``drop`` removes some. Returns the store, the sha256 and each task's tree."""
    src = tmp_path / "src"
    for task_id in tasks:
        _write_tree(src / "tasks" / task_id, _files(task_id, test_sh))
    trees = {task_id: tree_sha256(src / "tasks" / task_id) for task_id in tasks}
    doc = _manifest(set_id, module, trees)
    if edit is not None:
        edit(doc)
    data = manifest_bytes if manifest_bytes is not None else _canonical(doc)
    entries: list[tuple[tarfile.TarInfo, bytes | None]] = [
        (_info("GENERATED.json", size=len(data)), data)
    ]
    for path in sorted(src.rglob("*"), key=lambda p: p.relative_to(src).as_posix()):
        name = path.relative_to(src).as_posix()
        if path.is_symlink():
            entries.append((_info(name, tarfile.SYMTYPE, linkname=os.readlink(path)), None))
        elif path.is_dir():
            entries.append((_info(name, tarfile.DIRTYPE), None))
        else:
            body = path.read_bytes()
            mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            entries.append((_info(name, size=len(body), mode=mode), body))
    entries = [e for e in entries if e[0].name not in drop] + list(extra)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for info, body in entries:
            tf.addfile(info, io.BytesIO(body) if body is not None else None)
    raw = buffer.getvalue()
    sha = hashlib.sha256(raw).hexdigest()
    store = tmp_path / "store"
    store.mkdir(parents=True, exist_ok=True)
    (store / f"{sha}.tar").write_bytes(raw)
    return store, sha, trees


def test_extract_generated_writes_only_the_requested_tasks_after_every_check(tmp_path) -> None:
    store, sha, trees = _archive(tmp_path)
    tree = read_generated(store, sha, set_id=SET, name=GEN)
    assert tree.sha256 == sha and tree.trees == trees and tree.manifest["set_id"] == SET
    dest = tmp_path / "checkout"
    (dest / "stale").mkdir(parents=True)  # emptied first
    assert extract_generated(store, sha, ["tasks/t-b"], dest, set_id=SET, name=GEN) == dest
    assert sorted(p.name for p in dest.iterdir()) == ["tasks"]
    assert sorted(p.name for p in (dest / "tasks").iterdir()) == ["t-b"]
    task = dest / "tasks" / "t-b"
    assert tree_sha256(task) == trees["t-b"]
    assert os.readlink(task / "tests/data/to-test") == "../test.sh"  # links stay links
    assert os.access(task / "tests/test.sh", os.X_OK)
    assert not os.access(task / "task.toml", os.X_OK)
    for every in (["tasks"], [""]):
        root = extract_generated(store, sha, every, tmp_path / "all", set_id=SET, name=GEN)
        assert sorted(p.name for p in (root / "tasks").iterdir()) == ["t-a", "t-b"]


def _refused(tmp_path: Path, store, sha: str, match: str, paths=("tasks",), name=GEN) -> None:
    dest = tmp_path / "refused"
    with pytest.raises(GeneratedRefused, match=match):
        extract_generated(store, sha, list(paths), dest, set_id=SET, name=name)
    assert not dest.exists()


def _link(name: str, target: str) -> tuple[tuple[tarfile.TarInfo, None], ...]:
    return ((_info(name, tarfile.SYMTYPE, linkname=target), None),)


def _member(name: str, kind: bytes = tarfile.REGTYPE, **fields) -> tuple:
    body = b"x" if kind == tarfile.REGTYPE else None
    return ((_info(name, kind, size=len(body or b""), **fields), body),)


CONTRACT_CASES = {
    "not-canonical": ({"manifest_bytes": "indented"}, "not canonical"),
    "other-set": ({"edit": lambda d: d.update(set_id="other-set")}, "is for 'other-set'"),
    "other-generator": (
        {"edit": lambda d: d["generator"].update(module="catalog/bench_other.py")},
        "generator is not catalog/bench_example.py",
    ),
    "unsorted": ({"edit": lambda d: d["tasks"].reverse()}, "not sorted"),
    "listed-not-held": (
        {"edit": lambda d: d["tasks"].append({"task_id": "t-z", "tree_sha256": "0" * 64})},
        "differ",
    ),
    "held-not-listed": ({"edit": lambda d: d["tasks"].pop()}, "differ"),
    "no-task-toml": ({"drop": ("tasks/t-a/task.toml",)}, "has no task.toml"),
    "wrong-tree": (
        {"edit": lambda d: d["tasks"][0].update(tree_sha256="0" * 64)},
        "GENERATED.json says",
    ),
    "extra-top-level": ({"extra": _member("README")}, "outside GENERATED.json and tasks/"),
    "dotdot": ({"extra": _member("tasks/t-a/../../evil")}, "not a clean relative path"),
    "absolute": ({"extra": _member("/etc/evil")}, "not a clean relative path"),
    "hard-link": (
        {"extra": _member("tasks/t-a/hard", tarfile.LNKTYPE, linkname="tasks/t-a/task.toml")},
        "not a file, directory or symlink",
    ),
    "fifo": ({"extra": _member("tasks/t-a/pipe", tarfile.FIFOTYPE)}, "not a file, directory"),
    "device": (
        {"extra": _member("tasks/t-a/dev", tarfile.CHRTYPE, devmajor=1, devminor=3)},
        "not a file, directory",
    ),
    "link-out": ({"extra": _link("tasks/t-a/e", "../../../../etc/passwd")}, "leads out of"),
    "link-absolute": ({"extra": _link("tasks/t-a/e", "/etc/passwd")}, "leads out of"),
    "link-other-task": ({"extra": _link("tasks/t-a/e", "../t-b/task.toml")}, "leads out of"),
    "link-empty": ({"extra": _link("tasks/t-a/e", "")}, "leads out of"),
    "task-is-link": ({"extra": _link("tasks/t-c", "t-a")}, "is not a directory"),
    "task-is-file": ({"extra": _member("tasks/t-c")}, "is not a directory"),
    "bad-task-id": ({"extra": _member("tasks/-bad", tarfile.DIRTYPE)}, "not a catalog task id"),
    "duplicate": ({"extra": _member("tasks/t-a/instruction.md")}, "appears twice"),
    "under-a-link": (
        {"extra": _link("tasks/t-a/dl", "tests") + _member("tasks/t-a/dl/planted")},
        "lies under a non-directory",
    ),
    "under-a-file": ({"extra": _member("tasks/t-a/task.toml/x")}, "lies under a non-directory"),
    "dangling": ({"extra": _link("tasks/t-a/dangling", "missing")}, "dangles"),
    "no-manifest": ({"drop": ("GENERATED.json",)}, "holds no GENERATED.json"),
    "manifest-extra-key": ({"edit": lambda d: d.update(license="MIT")}, "Additional properties"),
    "manifest-not-json": ({"manifest_bytes": b"{\n"}, "is not JSON"),
}


@pytest.mark.parametrize("case", sorted(CONTRACT_CASES))
def test_a_generated_archive_breaking_the_contract_is_refused(tmp_path, case) -> None:
    """The generated source's format: only regular files, directories and in-task links, in the
    layout; a canonical GENERATED.json for the set and the source's generator, its tasks sorted and
    equal to the archive's task directories, each with a task.toml and the tree it names (checked
    where links resolve, at extraction). Nothing is left under the destination."""
    kw, match = CONTRACT_CASES[case]
    kw = dict(kw)
    if kw.get("manifest_bytes") == "indented":
        trees = _archive(tmp_path / "probe")[2]
        kw["manifest_bytes"] = json.dumps(_manifest(SET, MODULE, trees), indent=2).encode()
    store, sha, _ = _archive(tmp_path, **kw)
    _refused(tmp_path, store, sha, match)


def test_the_archive_is_found_by_its_pin_and_checked_against_it(tmp_path) -> None:
    store, sha, _ = _archive(tmp_path)
    _refused(tmp_path, store, "f" * 64, "has no")  # another pin: no such archive
    _refused(tmp_path, store, sha[:40], "a sha256")
    other = tmp_path / "other"
    other.mkdir()
    (other / f"{'e' * 64}.tar").write_bytes((store / f"{sha}.tar").read_bytes())
    _refused(tmp_path, other, "e" * 64, "its sha256 is")  # the bytes are not the pin
    linked = tmp_path / "linked"
    linked.mkdir()
    os.symlink(store / f"{sha}.tar", linked / f"{sha}.tar")
    _refused(tmp_path, linked, sha, "not a regular file")
    _refused(tmp_path, None, sha, "give --generated-store")
    _refused(tmp_path, store, sha, "names no generator", name="https://example.invalid/x.git")
    _refused(tmp_path, store, sha, "is not tasks or tasks/", paths=("other/t-a",))
    _refused(tmp_path, store, sha, "has no tasks/t-z", paths=("tasks/t-z",))
    # compressed: the spec's archive is an uncompressed tar
    zipped = gzip.compress((store / f"{sha}.tar").read_bytes(), mtime=0)
    zsha = hashlib.sha256(zipped).hexdigest()
    (store / f"{zsha}.tar").write_bytes(zipped)
    _refused(tmp_path, store, zsha, "not an uncompressed tar")


# ----------------------------------------------------------------- the catalog schemas


def _source(**changes) -> dict:
    return {"kind": "generated", "name": GEN, "pin": "a" * 64, "path": "tasks", **changes}


def _list_set(
    set_id: str = SET, *, mode: str = "shared", source: dict | None = None, tasks=()
) -> dict:
    return {
        "set_id": set_id,
        "harness": "harbor",
        "harness_version": "0.25.0",
        "status": "in_progress",
        "grading": {"mode": mode, "label": LABELS[mode]},
        "pass_threshold_micros": FULL,
        "recommended_allow": [],
        "grading_hosts": [],
        "source": source or _source(),
        "tasks": [
            {"task_id": t, "image": None, "grader_image": None, "evidence": None} for t in tasks
        ],
        "excluded": {"multi_step": None, "separate_verifier": None, "other": 0},
        "excluded_tasks": [],
    }


def _list(*sets: dict) -> dict:
    return {
        "schema": "chutes.sandbox-task-list.v1",
        "reviewed_at": REVIEWED_AT,
        "source_commit": None,
        "sets": list(sets),
    }


def _validate(doc: dict) -> None:
    validate_catalog(doc)


def test_a_task_list_takes_a_generated_harbor_source() -> None:
    _validate(_list(_list_set(tasks=["t-a"]), _list_set("other-set", mode="patch_transfer")))
    git = _source(kind="git", name="https://github.com/x/y.git", pin="b" * 40, path="datasets/y")
    _validate(_list(_list_set(source=git)))


@pytest.mark.parametrize(
    "change",
    [
        {"pin": "a" * 40},
        {"pin": "A" * 64},
        {"name": "https://github.com/x/y.git"},
        {"name": "chutes-sandboxes:catalog/generate.py"},
        {"path": "datasets/x"},
        {"kind": "git"},  # a git source keeps its commit pin
    ],
)
def test_a_generated_source_is_pinned_by_its_archive_and_named_by_its_generator(change) -> None:
    doc = _list(_list_set(source=_source(**change)))
    with pytest.raises(SCHEMA_ERROR):
        _validate(doc)
    lax = {"type": "object"}  # a caller's own schema: the client's checks alone
    with pytest.raises(CatalogError):
        validate_catalog(doc, schema=lax)


def test_a_generated_source_is_a_harbor_sets_only() -> None:
    assert cat.source_problem("qa", _source()) == "a generated source is a Harbor set's only"
    assert cat.source_problem("harbor", _source()) is None
    candidate = {"kind": "generated", "repository": GEN, "commit": "a" * 64, "path": "tasks"}
    assert cat.source_problem("harbor", candidate, candidate=True) is None


def _candidate_set(
    set_id: str = SET,
    tasks=("t-a", "t-b"),
    *,
    mode: str = "shared",
    name: str = GEN,
    pin: str = "a" * 64,
    images: bool = False,
) -> dict:
    entries = []
    for task_id in tasks:
        task: dict = {
            "task_id": task_id,
            "path": f"tasks/{task_id}",
            "tree_sha256": _h(f"tree:{task_id}"),
            "tests_tree_sha256": _h(f"tests:{task_id}"),
            "docker_image": None,
            "images": {"agent_ready": None, "grader_ready": None},
        }
        if images:
            task["images"]["agent_ready"] = {
                "kind": "build",
                "repository": f"sandbox/tasks/{set_id}/{task_id}/agent_ready",
                "manifest_digest": "sha256:" + _h(f"digest:{task_id}"),
                "build_record_sha256": _h(f"record:{task_id}"),
            }
        if mode == "patch_transfer":
            task["has_install_step"] = False
        entries.append(task)
    return {
        "set_id": set_id,
        "harness": "harbor",
        "grading_mode": mode,
        "source": {"kind": "generated", "repository": name, "commit": pin, "path": "tasks"},
        "recommended_allow": [],
        "tasks": entries,
    }


def test_a_candidate_takes_a_generated_harbor_source_and_keeps_the_git_rule() -> None:
    doc = {"schema": CANDIDATE_SCHEMA, "sets": [_candidate_set()]}
    validate_candidate(doc)
    for change in ({"commit": "a" * 40}, {"path": "datasets"}, {"repository": "x"}):
        bad = copy.deepcopy(doc)
        bad["sets"][0]["source"].update(change)
        with pytest.raises(SCHEMA_ERROR):
            validate_candidate(bad)
        with pytest.raises(CatalogError):
            validate_candidate(bad, schema={"type": "object"})
    git = copy.deepcopy(doc)
    git["sets"][0]["source"].update(kind="git", commit="b" * 64, repository="https://x/y.git")
    with pytest.raises(SCHEMA_ERROR):  # a git pin stays a 40-hex commit
        validate_candidate(git)
    git["sets"][0]["source"]["commit"] = "b" * 40
    validate_candidate(git)


# -------------------------------------------------- the one fetch: materialize and generate


def _set_doc(sha: str, tasks=("t-a", "t-b"), trees: dict | None = None) -> dict:
    return {
        "set_id": SET,
        "harness": "harbor",
        "source": {"kind": "generated", "name": GEN, "pin": sha, "path": "tasks"},
        "tasks": [{"task_id": t, "tree_sha256": (trees or {}).get(t)} for t in tasks],
    }


def test_fetch_source_dispatches_git_unchanged_and_generated_from_the_store(tmp_path) -> None:
    calls = []

    def fake(repository, commit, paths, dest):
        calls.append((repository, commit, paths, dest))
        return dest

    git = {"set_id": "s", "source": {"kind": "git", "name": "u", "pin": "c" * 40, "path": "d"}}
    assert materialize.fetch_source(git, ["d/x"], tmp_path / "g", fetch=fake) == tmp_path / "g"
    assert calls == [("u", "c" * 40, ["d/x"], tmp_path / "g")]
    store, sha, trees = _archive(tmp_path)
    root = materialize.fetch_source(
        _set_doc(sha), ["tasks/t-a"], tmp_path / "x", store=store, fetch=fake
    )
    assert len(calls) == 1 and tree_sha256(root / "tasks/t-a") == trees["t-a"]


def test_materialize_harbor_publishes_a_generated_sets_tasks(tmp_path) -> None:
    store, sha, trees = _archive(tmp_path)
    root = tmp_path / "tasks-root"
    rows = materialize.materialize_harbor(_set_doc(sha), root, store=store)
    assert [(r["task_id"], r["tree_sha256"], r["kind"]) for r in rows] == [
        ("t-a", trees["t-a"], "ok"),
        ("t-b", trees["t-b"], "ok"),
    ]
    assert (root / SET / "t-a/task.toml").is_file()
    assert list((root / materialize.FETCH_CACHE).iterdir()) == []
    # a candidate's tree that differs is refused and the task removed
    doc = _set_doc(sha, trees={"t-a": "0" * 64})
    with pytest.raises(materialize.TreeMismatch):
        materialize.materialize_harbor(doc, tmp_path / "root2", store=store, tasks=["t-a"])
    assert not (tmp_path / "root2" / SET / "t-a").exists()
    with pytest.raises(GeneratedRefused, match="give --generated-store"):
        materialize.materialize_harbor(_set_doc(sha), tmp_path / "root3")


def test_the_materialize_cli_takes_the_generated_store(tmp_path, capsys) -> None:
    store, sha, trees = _archive(tmp_path)
    cset = _candidate_set(pin=sha)
    for task in cset["tasks"]:
        task["tree_sha256"] = trees[task["task_id"]]
    path = tmp_path / "candidate.json"
    path.write_text(json.dumps({"schema": CANDIDATE_SCHEMA, "sets": [cset]}))
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    argv = ["harbor", "--set", SET, "--tasks-root", str(tmp_path / "r"), "--catalog", str(path)]
    argv += ["--catalog-sha256", pin, "--tasks", "t-b"]
    assert materialize.main(argv) == 1
    assert "give --generated-store" in capsys.readouterr().err
    assert materialize.main([*argv, "--generated-store", str(store)]) == 0
    (row,) = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert (row["task_id"], row["tree_sha256"]) == ("t-b", trees["t-b"])


def test_generate_candidate_reads_a_generated_set_from_the_store(tmp_path) -> None:
    store, sha, trees = _archive(tmp_path)
    task_list = _list(_list_set(source=_source(pin=sha)))

    def never(*args):
        raise AssertionError("a generated set is never fetched")

    doc = generate.generate_candidate(
        task_list, work=tmp_path / "work", fetch=never, generated_store=store
    )
    (item,) = doc["sets"]
    assert item["source"] == {
        "kind": "generated",
        "repository": GEN,
        "commit": sha,
        "path": "tasks",
    }
    assert [(t["task_id"], t["path"], t["tree_sha256"]) for t in item["tasks"]] == [
        ("t-a", "tasks/t-a", trees["t-a"]),
        ("t-b", "tasks/t-b", trees["t-b"]),
    ]
    validate_candidate(doc)
    with pytest.raises(generate.GenerateError, match="give --generated-store"):
        generate.generate_candidate(task_list, work=tmp_path / "w2", fetch=never)
    other = _list(_list_set(source=_source(pin="f" * 64)))
    with pytest.raises(generate.GenerateError, match="has no"):
        generate.generate_candidate(other, work=tmp_path / "w3", fetch=never, generated_store=store)


def test_the_generator_compares_the_source_kind_with_the_task_lists() -> None:
    candidate = {"schema": CANDIDATE_SCHEMA, "sets": [_candidate_set()]}
    listed = _list(_list_set())
    assert generate._check_sources(listed, candidate)
    listed["sets"][0]["source"] = _source(kind="git", name=GEN, pin="a" * 64)
    with pytest.raises(generate.GenerateError, match="not at the task list's pin"):
        generate._check_sources(listed, candidate)


# -------------------------------------------------------------------------- the builder


class _NoCommands:
    def run(self, argv, **kw):
        raise AssertionError(f"no command for a generated set: {argv}")


def test_the_builder_fetch_reads_a_generated_set_from_the_store(tmp_path) -> None:
    from chutes_sandboxes_builder import batch

    store, sha, trees = _archive(tmp_path)
    inp = {
        "set_id": SET,
        "task_id": "t-a",
        "harness": "harbor",
        "kind": "generated",
        "repository": GEN,
        "commit": sha,
        "path": "tasks/t-a",
        "tree_sha256": trees["t-a"],
    }
    checkout = batch.SetCheckout(_NoCommands(), ["tasks/t-a"], tmp_path / ".set", store)
    task = checkout.task_dir(inp, tmp_path / "src" / "t-a")
    assert checkout.fetches == 1 and tree_sha256(task) == trees["t-a"]
    with pytest.raises(batch.BuildRefused, match="give --generated-store"):
        batch.fetch_set(_NoCommands(), inp, ["tasks/t-a"], tmp_path / "none")
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / f"{sha}.tar").write_bytes(b"not the archive")
    with pytest.raises(batch.BuildRefused, match="its sha256 is"):
        batch.fetch_set(_NoCommands(), inp, ["tasks/t-a"], tmp_path / "x", store=bad)
    assert "generated_store" in {f.name for f in dataclasses.fields(batch.BatchSpec)}


# ---------------------------------------------------- the grader install evidence's scope

# SWE-bench Multilingual's test.sh form (harbor-datasets 19fb29e2): the test patch, the tests,
# then the parser's pip fallback, which install_step refuses as an install after the test patch.
MULTILINGUAL_TEST_SH = (
    b"#!/bin/bash\nset -uo pipefail\ncd /testbed\n"
    b"git checkout abc123 -- tests/test_x.py\n"
    b"echo 'diff --git a/tests/test_x.py b/tests/test_x.py\n+x\n' > /tmp/test.patch\n"
    b"git apply --verbose /tmp/test.patch\n"
    b"cargo test --no-fail-fast\n"
    b"pip install swebench==4.1.0 >/dev/null 2>&1 || pip3 install swebench==4.1.0\n"
)
SWEV_TEST_SH = (
    b"#!/bin/bash\nset -uo pipefail -x\ncd /testbed\nsource /opt/miniconda3/bin/activate\n"
    b"conda activate testbed\npython -m pip install -e .\n"
    b"git apply -v - <<'EOF_114329324912'\ndiff --git a/t b/t\nEOF_114329324912\npytest\n"
)


def _task_with(tmp_path: Path, test_sh: bytes) -> Path:
    task = tmp_path / "task"
    (task / "tests").mkdir(parents=True)
    (task / "tests/test.sh").write_bytes(test_sh)
    return task


def test_the_install_evidence_exempts_swebench_multilingual_only(tmp_path) -> None:
    # An exemption list, so any other set (a future one included) keeps the rule
    assert INSTALL_EVIDENCE_EXEMPT_SETS == ("swebench-multilingual",)
    with pytest.raises(InstallRefused, match="installs after its test patch"):
        install_step(MULTILINGUAL_TEST_SH)
    multilingual = _task_with(tmp_path / "m", MULTILINGUAL_TEST_SH)
    swev = _task_with(tmp_path / "v", SWEV_TEST_SH)
    # test.sh's own reading is unchanged: an install line counts, and a refused one still does
    # (fail closed); the candidate's has_install_step takes it on every set but the exempt one
    assert generate._has_install_step(swev, "swebench-verified") is True
    assert generate._has_install_step(multilingual, "swebench-verified") is True
    for set_id in ("swebench-verified", "swebench-pro-v2", "nl2repo-bench", "a-future-set"):
        assert generate._candidate_install_step(set_id, swev) is True
        assert generate._candidate_install_step(set_id, multilingual) is True
    assert generate._candidate_install_step("swebench-multilingual", multilingual) is False
    assert generate._candidate_install_step("swebench-multilingual", swev) is False


@pytest.mark.parametrize(
    ("set_id", "test_sh", "expected"),
    [
        ("swebench-multilingual", MULTILINGUAL_TEST_SH, False),
        ("swebench-multilingual", SWEV_TEST_SH, False),
        ("swebench-verified", MULTILINGUAL_TEST_SH, True),  # fail closed, as before
        ("swebench-verified", SWEV_TEST_SH, True),
        ("nl2repo-bench", SWEV_TEST_SH, True),  # only the exempt set is exempt
    ],
)
def test_generate_candidate_scopes_has_install_step(tmp_path, set_id, test_sh, expected) -> None:
    """``generate.py candidate`` over a patch-transfer set: the same test.sh gives SWE-bench
    Verified's task (and any non-exempt set's) an install step and SWE-bench Multilingual's none
    (its 300 at the pin were all true, fail closed, before)."""
    store, sha, _ = _archive(tmp_path, set_id=set_id, test_sh=test_sh)
    task_list = _list(_list_set(set_id, mode="patch_transfer", source=_source(pin=sha)))
    doc = generate.generate_candidate(task_list, work=tmp_path / "w", generated_store=store)
    assert [t["has_install_step"] for t in doc["sets"][0]["tasks"]] == [expected, expected]
    validate_candidate(doc)


def test_the_oracle_grader_install_exec_skips_the_exempt_set_only(tmp_path) -> None:
    from chutes_sandboxes_runner.harbor_run import grader_install_check

    swev = _task_with(tmp_path / "v", SWEV_TEST_SH)
    multilingual = _task_with(tmp_path / "m", MULTILINGUAL_TEST_SH)
    step = grader_install_check(swev, "patch_transfer", "oracle", "swebench-verified")
    assert step is not None and step.install_line == "python -m pip install -e ."
    with pytest.raises(InstallRefused):  # SWE-V's refusals are unchanged
        grader_install_check(multilingual, "patch_transfer", "oracle", "swebench-verified")
    for task in (swev, multilingual):
        assert (
            grader_install_check(task, "patch_transfer", "oracle", "swebench-multilingual") is None
        )
    for set_id in ("swebench-pro-v2", "nl2repo-bench", "a-future-set"):
        assert grader_install_check(swev, "patch_transfer", "oracle", set_id) is not None
    assert grader_install_check(swev, "patch_transfer", "terminus-2", "swebench-verified") is None
    assert grader_install_check(swev, "shared", "oracle", "swebench-verified") is None


def test_a_generated_swebench_verified_tree_s_install_step_is_its_eval_script_s(tmp_path) -> None:
    """A generated SWE-bench Verified tree (test.sh runs SWE-bench 4.1.0's tests/eval.sh): the
    candidate's has_install_step and the oracle's grader install exec read the eval script's
    install line; the committed runner test.sh has none of its own."""
    from chutes_sandboxes_runner.harbor_run import grader_install_check

    runner = Path(__file__).resolve().parents[2] / "catalog/bench/swebench-verified/test.sh"
    task = _task_with(tmp_path / "g", runner.read_bytes())
    assert install_step(runner.read_bytes()) is None
    assert generate._has_install_step(task, "swebench-verified") is False
    (task / "tests/eval.sh").write_bytes(SWEV_TEST_SH)
    assert generate._has_install_step(task, "swebench-verified") is True
    assert generate._candidate_install_step("swebench-verified", task) is True
    step = grader_install_check(task, "patch_transfer", "oracle", "swebench-verified")
    assert step is not None and step.prefix == install_step(SWEV_TEST_SH).prefix
    # another set's tree never reads an eval script
    assert generate._has_install_step(task, "nl2repo-bench") is False
    assert grader_install_check(task, "patch_transfer", "oracle", "nl2repo-bench") is None


def test_the_committed_candidates_install_steps_are_swebench_verifieds() -> None:
    """The committed candidate fixture holds install steps on SWE-V's tasks only, as the scoped
    generator writes them; the validator's rule is unchanged (an existing fixture renames SWE-V's
    set, ``test_generate.E2eePasses``)."""
    doc = json.loads((REPO_ROOT / "tests/fixtures/catalog/x1/candidate.json").read_text())
    validate_candidate(doc)
    for item in doc["sets"]:
        if item["set_id"] in INSTALL_EVIDENCE_EXEMPT_SETS:
            assert not any(t.get("has_install_step") for t in item["tasks"])


# ----------------------------------------------- listing without reference solutions


def test_the_no_reference_rule_and_note() -> None:
    assert set(generate.NO_REFERENCE_SETS) == {AB}
    assert generate.NO_REFERENCE_SETS[AB] == (
        "AutomationBench carries no reference solutions: a task is listed on its images ready by "
        "digest and a passed per-task self-check, and the set is listed on its hosted pass."
    )
    assert generate._extra_note(AB, {AB: "Fixed clock."}) == (
        generate.AUTOMATIONBENCH_NOTE + " Fixed clock."
    )
    assert generate._extra_note(AB, {}) == generate.AUTOMATIONBENCH_NOTE
    assert generate._extra_note("terminal-bench-2", {"terminal-bench-2": "R2."}) == "R2."


def test_a_long_set_id_and_a_no_reference_note_shorten_the_set_note_cap() -> None:
    assert generate.set_note_max("terminal-bench-2") == generate.SET_NOTE_MAX == 492
    assert generate.set_note_max("terminal-bench-4-1") == generate.SET_NOTE_MAX
    science = "terminal-bench-science"
    assert generate.set_note_max(science) == generate.SET_NOTE_MAX - (len(science) - 18)
    cap = generate.set_note_max(AB)
    assert cap == generate.SET_NOTE_MAX - (len(AB) - 18) - len(generate.AUTOMATIONBENCH_NOTE) - 1
    worst = [{"reason": r} for r in cat.EXCLUSION_REASONS for _ in range(99)]
    for set_id in (science, AB, "nl2repo-bench", "swebench-multilingual"):
        item = {"harness": "harbor", "set_id": set_id, "source": {"pin": "6" * 64}}
        extra = generate._extra_note(set_id, {set_id: "x" * generate.set_note_max(set_id)})
        note = generate._set_note(generate._note_base(item, "x2"), 99, worst, extra)
        assert len(note) <= generate.NOTE_MAX


class _AB:
    """A task list and candidate with the AutomationBench set (generated, shared, no oracle)."""

    def __init__(self, images: bool = True) -> None:
        tasks = ("ab-one", "ab-three", "ab-two")
        cset = _candidate_set(AB, tasks, name=AB_GEN, pin="b" * 64, images=images)
        self.candidate = {"schema": CANDIDATE_SCHEMA, "sets": [cset]}
        self.task_list = _list(_list_set(AB, source=_source(name=AB_GEN, pin="b" * 64)))

    def run(self, mode: str = "x2", **inputs) -> dict:
        return generate.generate_sets(
            generate.SetsInputs(
                mode=mode,
                candidate=self.candidate,
                task_list=self.task_list,
                reviewed_at=REVIEWED_AT,
                source_commit=SOURCE_COMMIT,
                cohort=generate.Cohort.from_bytes(PIN_SET),
                **inputs,
            )
        )


def _pass(task_id: str = "ab-one") -> dict:
    evidence = {"kind": "model", "ref": "trial:t-1", "reward_micros": FULL}
    return {
        AB: {
            "task_id": task_id,
            "evidence": dict(evidence, observed_at=REVIEWED_AT),
            "bundle_sha256": "e" * 64,
        }
    }


def _accept_passes(monkeypatch) -> None:
    monkeypatch.setattr(generate._Decider, "hosted_pass_ok", lambda self, s, e: (True, ""))


def _where(doc: dict, task_id: str) -> tuple[str, dict]:
    (item,) = doc["sets"]
    for task in item["tasks"]:
        if task["task_id"] == task_id:
            return "listed", task
    entry = next(e for e in item["excluded_tasks"] if e["task_id"] == task_id)
    return entry["reason"], entry


SELF_CHECK = {
    "set_id": AB,
    "match": {"task_id": "ab-two"},
    "reason": "upstream_known_oracle_issue",
    "detail": "self-check: every scored objective is met on the initial world",
    "source": "catalog/bench_automationbench.py selfcheck",
}


def test_automationbench_lists_ready_tasks_before_the_hosted_pass(monkeypatch) -> None:
    """A set without reference solutions: without the set's hosted pass a task with its images
    ready by digest is listed, without evidence, and the set stays in_progress (its hosted run
    can only name listed tasks); a failed self-check still excludes its task, and a task
    without its image is not seeded."""
    _accept_passes(monkeypatch)
    doc = _AB().run()
    (item,) = doc["sets"]
    assert item["status"] == "in_progress"
    assert [t["task_id"] for t in item["tasks"]] == ["ab-one", "ab-three", "ab-two"]
    assert all(t["evidence"] is None for t in item["tasks"])
    assert item["excluded_tasks"] == []
    assert item["source"]["note"].endswith(generate.AUTOMATIONBENCH_NOTE)
    _validate(doc)
    doc = _AB().run(exclusions=[SELF_CHECK])
    assert _where(doc, "ab-two")[0] == "upstream_known_oracle_issue"
    assert [t["task_id"] for t in doc["sets"][0]["tasks"]] == ["ab-one", "ab-three"]
    assert doc["sets"][0]["status"] == "in_progress"
    doc = _AB(images=False).run()
    assert {_where(doc, t)[0] for t in ("ab-one", "ab-two", "ab-three")} == {"not_seeded"}
    assert doc["sets"][0]["status"] == "in_progress"


def test_automationbench_lists_the_set_on_its_hosted_pass(monkeypatch) -> None:
    """The set's hosted pass lists the set and gives its task the pass's evidence; no oracle
    line is needed, and a failed oracle record does not decide."""
    from chutes_sandboxes_runner.evidence import record_line

    _accept_passes(monkeypatch)
    ab = _AB()
    failed = record_line(
        "accepting",
        "console",
        set_id=AB,
        task_id="ab-three",
        outcome="finished",
        ref="sandbox:sbx-1",
        decided_class="failed",
        reward_micros=0,
    )
    doc = ab.run(hosted_pass=_pass(), seeding=[failed])
    (item,) = doc["sets"]
    assert item["status"] == "listed"
    assert [t["task_id"] for t in item["tasks"]] == ["ab-one", "ab-three", "ab-two"]
    assert _where(doc, "ab-one")[1]["evidence"] == _pass()[AB]["evidence"]
    assert _where(doc, "ab-two")[1]["evidence"] is None
    assert item["source"]["note"].endswith(generate.AUTOMATIONBENCH_NOTE)
    _validate(doc)


def test_automationbench_facts_are_hard_and_a_failed_self_check_excludes(monkeypatch) -> None:
    _accept_passes(monkeypatch)
    doc = _AB().run(hosted_pass=_pass(), exclusions=[SELF_CHECK])
    reason, entry = _where(doc, "ab-two")
    assert (reason, entry["detail"]) == ("upstream_known_oracle_issue", SELF_CHECK["detail"])
    assert _where(doc, "ab-one")[0] == "listed"
    # without its image a task is not seeded
    doc = _AB(images=False).run(hosted_pass=_pass())
    assert {_where(doc, t)[0] for t in ("ab-one", "ab-two", "ab-three")} == {"not_seeded"}


def test_a_known_oracle_issue_stays_soft_on_a_set_with_references(monkeypatch) -> None:
    """The facts are hard only on a set without reference solutions: on any other Harbor set a
    known oracle issue names an oracle failure only, as before."""
    _accept_passes(monkeypatch)
    ab = _AB()
    cset = ab.candidate["sets"][0]
    cset["set_id"] = "other-gen"
    for task in cset["tasks"]:
        image = task["images"]["agent_ready"]
        image["repository"] = image["repository"].replace(AB, "other-gen")
    ab.task_list["sets"][0]["set_id"] = "other-gen"
    doc = ab.run(exclusions=[dict(SELF_CHECK, set_id="other-gen")])
    reason, entry = _where(doc, "ab-two")
    assert (reason, entry["detail"]) == ("not_seeded", "no accepting-sweep evidence")


def test_a_set_with_references_does_not_list_before_its_evidence(monkeypatch) -> None:
    """Listing without evidence is for sets without reference solutions only: a Harbor set with
    references lists no task without its oracle evidence, with or without a hosted pass."""
    _accept_passes(monkeypatch)
    ab = _AB()
    cset = ab.candidate["sets"][0]
    cset["set_id"] = "other-gen"
    for task in cset["tasks"]:
        image = task["images"]["agent_ready"]
        image["repository"] = image["repository"].replace(AB, "other-gen")
    ab.task_list["sets"][0]["set_id"] = "other-gen"
    passes = {"other-gen": _pass()[AB]}
    for inputs in ({}, {"hosted_pass": passes}):
        doc = ab.run(**inputs)
        (item,) = doc["sets"]
        assert item["tasks"] == [] and item["status"] == "in_progress"
        assert {e["reason"] for e in item["excluded_tasks"]} == {"not_seeded"}


@pytest.mark.parametrize("reward", [0, 1, FULL - 1, FULL])
def test_automationbench_a_completed_pass_lists_the_set_at_any_reward(monkeypatch, reward) -> None:
    """The pass proves the hosted path, not the model, so a completed pass the decider accepts lists
    the set whatever its reward (0 included); its task carries the pass's evidence and the list
    validates."""
    _accept_passes(monkeypatch)
    low = _pass()
    low[AB]["evidence"]["reward_micros"] = reward
    doc = _AB().run(hosted_pass=low)
    (item,) = doc["sets"]
    assert item["status"] == "listed"
    assert _where(doc, "ab-one")[1]["evidence"] == low[AB]["evidence"]
    assert {t["task_id"] for t in item["tasks"]} == {"ab-one", "ab-two", "ab-three"}
    _validate(doc)


def test_automationbench_a_pass_on_an_excluded_task_lists_nothing(monkeypatch) -> None:
    """The pass lists the set only through a listed task: on a task a failed self-check excludes,
    the set stays in_progress and no task carries evidence."""
    _accept_passes(monkeypatch)
    doc = _AB().run(hosted_pass=_pass("ab-two"), exclusions=[SELF_CHECK])
    (item,) = doc["sets"]
    assert item["status"] == "in_progress"
    assert _where(doc, "ab-two")[0] == "upstream_known_oracle_issue"
    assert all(t["evidence"] is None for t in item["tasks"])


@pytest.mark.parametrize(
    "why",
    [
        "refused",
        "the trial was not decided completed as the runner signed it",  # a latched or failed trial
        "the trial was cut by the deadline",
    ],
)
def test_automationbench_a_latched_or_refused_pass_refuses_the_run(monkeypatch, why) -> None:
    """A pass the decider refuses (a latched, failed or cut trial among them) still stops
    generation: neither the ready tasks nor a reward stand in for an accepted completed pass."""
    monkeypatch.setattr(generate._Decider, "hosted_pass_ok", lambda self, s, e: (False, why))
    with pytest.raises(generate.GenerateError, match="--hosted-pass automationbench-public: "):
        _AB().run(hosted_pass=_pass())
    doc = _AB().run()
    assert doc["sets"][0]["status"] == "in_progress"


# --------------------------------------------------------- the new sets' catalog fields

FIXED_CLOCK = {"label": "fixed_clock", "text": "Tasks without their own time run at 2026-07-31."}
PUBLIC = {"label": "public_internet", "reason": "the task downloads model weights at run time"}


def test_the_set_and_task_fields_validate() -> None:
    item = _list_set(tasks=["t-a", "t-b"])
    item["headline"] = "mean_reward"
    item["labels"] = [FIXED_CLOCK]
    item["tasks"][0]["agent_network"] = PUBLIC
    _validate(_list(item))
    item["headline"] = "pass_rate"
    _validate(_list(item))


FIELD_CASES = {
    "headline": lambda s: s.update(headline="median"),
    "labels-empty": lambda s: s.update(labels=[]),
    "label-unknown": lambda s: s.update(labels=[dict(FIXED_CLOCK, label="beta")]),
    "label-text-empty": lambda s: s.update(labels=[dict(FIXED_CLOCK, text="")]),
    "label-text-long": lambda s: s.update(labels=[dict(FIXED_CLOCK, text="x" * 257)]),
    "label-extra-key": lambda s: s.update(labels=[dict(FIXED_CLOCK, since="x")]),
    "network-label": lambda s: s["tasks"][0].update(agent_network=dict(PUBLIC, label="x")),
    "network-no-reason": lambda s: s["tasks"][0].update(agent_network={"label": PUBLIC["label"]}),
    "network-long": lambda s: s["tasks"][0].update(agent_network=dict(PUBLIC, reason="x" * 257)),
    "network-hosts": lambda s: s["tasks"][0].update(agent_network=dict(PUBLIC, hosts=[])),
}


@pytest.mark.parametrize("case", sorted(FIELD_CASES))
def test_the_new_fields_are_refused_out_of_shape(case) -> None:
    """Refused by the schema, and by the client's checks alone (a caller's own schema)."""
    item = _list_set(tasks=["t-a"])
    FIELD_CASES[case](item)
    with pytest.raises(SCHEMA_ERROR):
        _validate(_list(item))
    with pytest.raises(CatalogError):
        validate_catalog(_list(item), schema={"type": "object"})


def test_a_label_appears_once() -> None:
    item = _list_set(tasks=["t-a"])
    item["labels"] = [FIXED_CLOCK, dict(FIXED_CLOCK, text="another")]
    with pytest.raises(CatalogError, match="a label appears twice"):
        _validate(_list(item))


def test_a_qa_sets_task_never_carries_agent_network() -> None:
    item = {"set_id": "gpqa", "harness": "qa", "tasks": [{"task_id": "q1"}]}
    item["tasks"][0]["agent_network"] = PUBLIC
    assert cat.agent_network_problem(item, item["tasks"][0]) == (
        "agent_network is for a Harbor set's task only"
    )


def test_a_candidate_task_never_carries_agent_network() -> None:
    doc = {"schema": CANDIDATE_SCHEMA, "sets": [_candidate_set()]}
    doc["sets"][0]["tasks"][0]["agent_network"] = PUBLIC
    with pytest.raises(SCHEMA_ERROR, match="Additional properties"):
        validate_candidate(doc)


def _facts(tmp_path: Path, **keys) -> tuple[Path, str]:
    doc = json.loads((REPO_ROOT / "catalog/exclusions.json").read_text())
    doc.update(keys)
    path = tmp_path / "exclusions.json"
    path.write_text(json.dumps(doc))
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_reviewed_facts_file_gives_the_fields(tmp_path) -> None:
    fields = {AB: {"labels": [FIXED_CLOCK]}, "nl2repo-bench": {"headline": "mean_reward"}}
    network = [{"set_id": SET, "task_id": "t-a", "reason": PUBLIC["reason"], "source": "b0"}]
    path, sha = _facts(tmp_path, set_fields=fields, agent_network=network)
    assert generate.load_set_fields(path, sha) == fields
    assert generate.load_agent_network(path, sha) == {(SET, "t-a"): PUBLIC["reason"]}
    committed = REPO_ROOT / "catalog/exclusions.json"
    committed_sha = hashlib.sha256(committed.read_bytes()).hexdigest()
    # The committed file carries the new sets' fields (no agent_network yet).
    committed_fields = generate.load_set_fields(committed, committed_sha)
    assert committed_fields == json.loads(committed.read_text())["set_fields"]
    # and the QA sets' headline
    assert sorted(committed_fields) == [
        AB,
        "gpqa",
        "graphwalks",
        "healthbench",
        "hle",
        "nl2repo-bench",
    ]
    assert committed_fields["nl2repo-bench"] == {"headline": "mean_reward"}
    assert generate.load_agent_network(committed, committed_sha) == {}
    # the facts and notes load as before
    assert generate.load_exclusions(path, sha) == generate.load_exclusions(committed, committed_sha)
    assert generate.load_set_notes(path, sha) == generate.load_set_notes(committed, committed_sha)


def _network(**changes) -> list[dict]:
    return [{"set_id": SET, "task_id": "t-a", "reason": "r", "source": "b0", **changes}]


ENTRY_CASES = {
    "fields-list": ({"set_fields": []}, "set_fields is"),
    "fields-empty": ({"set_fields": {AB: {}}}, "holds headline, labels or agents"),
    "fields-other-key": ({"set_fields": {AB: {"note": "x"}}}, "holds headline, labels or agents"),
    "fields-headline": ({"set_fields": {AB: {"headline": "best"}}}, "headline is one of"),
    "fields-twice": (
        {"set_fields": {AB: {"labels": [FIXED_CLOCK, FIXED_CLOCK]}}},
        "a label appears twice",
    ),
    "network-object": ({"agent_network": {}}, "is a list"),
    "network-keys": ({"agent_network": [{"set_id": SET, "task_id": "t", "reason": "r"}]}, "set_id"),
    "network-empty": ({"agent_network": _network(reason="")}, "empty field"),
    "network-long": ({"agent_network": _network(reason="x" * 257)}, "over 256"),
    "network-twice": ({"agent_network": _network() * 2}, "twice"),
}


@pytest.mark.parametrize("case", sorted(ENTRY_CASES))
def test_the_fields_entries_are_refused_out_of_shape(tmp_path, case) -> None:
    keys, match = ENTRY_CASES[case]
    path, sha = _facts(tmp_path, **keys)
    load = generate.load_set_fields if "set_fields" in keys else generate.load_agent_network
    with pytest.raises(generate.GenerateError, match=match):
        load(path, sha)


def test_x2_sets_the_reviewed_fields_and_nothing_else_does(monkeypatch) -> None:
    _accept_passes(monkeypatch)
    ab = _AB()
    ab.task_list["sets"][0]["headline"] = "mean_reward"  # an installed value is not carried
    plain = ab.run(hosted_pass=_pass())
    assert "headline" not in plain["sets"][0] and "labels" not in plain["sets"][0]
    assert not any("agent_network" in t for t in plain["sets"][0]["tasks"])
    doc = ab.run(
        hosted_pass=_pass(),
        set_fields={AB: {"labels": [FIXED_CLOCK], "headline": "pass_rate"}, "absent-set": {}},
        agent_network={(AB, "ab-three"): PUBLIC["reason"], ("absent-set", "x"): "r"},
    )
    (item,) = doc["sets"]
    assert item["labels"] == [FIXED_CLOCK] and item["headline"] == "pass_rate"
    assert _where(doc, "ab-three")[1]["agent_network"] == PUBLIC
    assert "agent_network" not in _where(doc, "ab-one")[1]
    _validate(doc)
    with pytest.raises(generate.GenerateError, match="no candidate task"):
        ab.run(agent_network={(AB, "ab-four"): "r"})
    with pytest.raises(generate.GenerateError, match="x2 only"):
        ab.run(mode="x1", set_fields={AB: {"headline": "pass_rate"}})
