"""``tools/runner_tasks.py``, the runner image's tasks root: every Harbor set of the candidate
through ``materialize.py harbor``, a generated set's with ``--generated-store``, and the
function-calling agent's set files baked
beside the set's tasks. ``materialize.py`` is replaced by a fake runner here (it fetches git sets
from the network); its own tests cover it. Function-based tests, fixture files only."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import REPO_ROOT

spec = importlib.util.spec_from_file_location("runner_tasks", REPO_ROOT / "tools/runner_tasks.py")
assert spec is not None and spec.loader is not None
rt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rt)

PROMPT = "fixture system prompt"
PROMPT_SHA = hashlib.sha256(PROMPT.encode()).hexdigest()


def store(tmp_path: Path) -> Path:
    """A generated-archive store holding the fixture sets' archive (``_set``'s pin)."""
    path = tmp_path / "store"
    path.mkdir(exist_ok=True)
    (path / ("c" * 64 + ".tar")).write_bytes(b"fixture archive")
    return path


def _set(set_id: str, kind: str, harness: str = "harbor") -> dict[str, Any]:
    return {
        "set_id": set_id,
        "harness": harness,
        "source": {"kind": kind, "repository": "r", "commit": "c" * 64, "path": "tasks"},
        "tasks": [{"task_id": "t1"}, {"task_id": "t2"}],
    }


def candidate(tmp_path: Path, sets: list[dict[str, Any]]) -> tuple[Path, str]:
    path = tmp_path / "candidate.json"
    path.write_bytes(json.dumps({"schema": "fixture", "sets": sets}).encode())
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


class FakeMaterialize:
    """``materialize.py harbor``: publishes the set's two tasks, each naming ``prompt_sha``."""

    def __init__(self, tasks_root: Path, prompt_sha: str = PROMPT_SHA, fail: str = "") -> None:
        self.tasks_root, self.prompt_sha, self.fail = tasks_root, prompt_sha, fail
        self.calls: list[list[str]] = []

    def __call__(self, argv) -> subprocess.CompletedProcess:
        argv = list(argv)
        self.calls.append(argv)
        set_id = argv[argv.index("--set") + 1]
        if set_id == self.fail:
            return subprocess.CompletedProcess(argv, 1, "", "refused: the tree differs\n")
        rows = []
        for task in ("t1", "t2"):
            task_dir = self.tasks_root / set_id / task
            task_dir.mkdir(parents=True, exist_ok=True)
            (task_dir / "task.toml").write_text(
                f'schema_version = "1.4"\n[metadata]\nsystem_prompt_sha256 = "{self.prompt_sha}"\n'
            )
            rows.append(json.dumps({"set_id": set_id, "task_id": task}))
        return subprocess.CompletedProcess(argv, 0, "\n".join(rows) + "\n", "")


def bench(tmp_path: Path, set_id: str, files: tuple[str, ...] = rt.AGENT_FILES) -> Path:
    root = tmp_path / "bench"
    (root / set_id).mkdir(parents=True, exist_ok=True)
    for name in files:
        data = PROMPT if name == rt.SYSTEM_PROMPT_FILE else json.dumps({"tools": []})
        (root / set_id / name).write_text(data)
    return root


def test_every_harbor_set_is_materialized_a_generated_one_from_the_store(tmp_path) -> None:
    path, sha = candidate(
        tmp_path,
        [
            _set("swebench-verified", "git"),
            _set("gpqa", "hf_dataset", "qa"),
            _set("ab", "generated"),
        ],
    )
    tasks = tmp_path / "tasks"
    fake = FakeMaterialize(tasks)
    lines: list[str] = []
    done = rt.build(
        candidate=path,
        candidate_sha256=sha,
        tasks_root=tasks,
        generated_store=store(tmp_path),
        python="/opt/py",
        run=fake,
        bench=bench(tmp_path, "ab"),
        out=lines.append,
    )
    assert done == ["swebench-verified", "ab"]  # the QA set is not the Harbor image's
    git, generated = fake.calls
    common = ["--tasks-root", str(tasks), "--catalog", str(path), "--catalog-sha256", sha]
    assert (
        git
        == ["/opt/py", "-B", str(rt.MATERIALIZE), "harbor", "--set", "swebench-verified"] + common
    )
    assert generated == ["/opt/py", "-B", str(rt.MATERIALIZE), "harbor", "--set", "ab"] + common + [
        "--generated-store",
        str(tmp_path / "store"),
    ]
    assert lines == ["swebench-verified rows 2", "ab rows 2", f"ab agent-files {PROMPT_SHA}"]
    baked = tasks / "ab" / rt.AGENT_DIR
    assert sorted(p.name for p in baked.iterdir()) == sorted(rt.AGENT_FILES)
    assert (baked / rt.SYSTEM_PROMPT_FILE).read_text() == PROMPT
    assert all((baked / name).stat().st_mode & 0o777 == 0o644 for name in rt.AGENT_FILES)
    assert not (tasks / "swebench-verified" / rt.AGENT_DIR).exists()


@pytest.mark.parametrize("store", ["none", "without-the-archive"])
def test_a_generated_set_without_its_archive_is_refused_before_anything_runs(
    tmp_path, store
) -> None:
    """The git set listed first is not materialized either."""
    path, sha = candidate(tmp_path, [_set("swebench-verified", "git"), _set("ab", "generated")])
    fake = FakeMaterialize(tmp_path / "tasks")
    given = None if store == "none" else tmp_path / "store"
    if given is not None:
        given.mkdir()
        (given / ("d" * 64 + ".tar")).write_bytes(b"another set's archive")
    match = "generated set: give --generated-store" if given is None else "holds no " + "c" * 64
    with pytest.raises(rt.TasksRefused, match=match):
        rt.build(
            candidate=path,
            candidate_sha256=sha,
            tasks_root=tmp_path / "tasks",
            generated_store=given,
            run=fake,
        )
    assert fake.calls == []


@pytest.mark.parametrize(
    "case, match",
    [
        ("prompt-sha", "its system_prompt_sha256 is not"),
        ("partial", "holds only system-prompt.txt"),
        ("materialize", "materialize.py exited 1: refused: the tree differs"),
        ("sha", "is not the candidate"),
        ("unknown-set", "not Harbor sets of the candidate: nope"),
    ],
)
def test_the_build_refuses(tmp_path, case, match) -> None:
    path, sha = candidate(tmp_path, [_set("ab", "generated")])
    tasks = tmp_path / "tasks"
    fake = FakeMaterialize(
        tasks,
        prompt_sha="0" * 64 if case == "prompt-sha" else PROMPT_SHA,
        fail="ab" if case == "materialize" else "",
    )
    files = (rt.SYSTEM_PROMPT_FILE,) if case == "partial" else rt.AGENT_FILES
    with pytest.raises(rt.TasksRefused, match=match):
        rt.build(
            candidate=path,
            candidate_sha256="f" * 64 if case == "sha" else sha,
            tasks_root=tasks,
            generated_store=store(tmp_path),
            sets=["nope"] if case == "unknown-set" else None,
            run=fake,
            bench=bench(tmp_path, "ab", files),
            out=lambda _line: None,
        )
    assert not (tasks / "ab" / rt.AGENT_DIR).exists()


def test_the_cli_prints_refusals_and_exits_1(tmp_path, capsys) -> None:
    path, sha = candidate(tmp_path, [_set("ab", "generated")])
    code = rt.main(
        ["--candidate", str(path), "--candidate-sha256", sha, "--tasks-root", str(tmp_path / "t")],
        run=FakeMaterialize(tmp_path / "t"),
    )
    assert code == 1
    assert "refused: ab is a generated set" in capsys.readouterr().err


def test_the_agent_dir_is_no_task_and_the_runner_record_reads_past_it(tmp_path) -> None:
    """The baked directory is not a task: ``materialize.py``'s task discovery takes only
    subdirectories holding a ``task.toml`` whose name is a catalog task id."""
    materialize_spec = importlib.util.spec_from_file_location(
        "materialize_for_runner_tasks", REPO_ROOT / "catalog/materialize.py"
    )
    assert materialize_spec is not None and materialize_spec.loader is not None
    materialize = importlib.util.module_from_spec(materialize_spec)
    materialize_spec.loader.exec_module(materialize)
    set_dir = tmp_path / "ab"
    (set_dir / "t1").mkdir(parents=True)
    (set_dir / "t1" / "task.toml").write_text("")
    (set_dir / rt.AGENT_DIR).mkdir(parents=True)
    (set_dir / rt.AGENT_DIR / rt.SYSTEM_PROMPT_FILE).write_text(PROMPT)
    assert materialize.harbor_task_ids(set_dir) == ["t1"]
