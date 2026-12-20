"""The private candidate catalog through the fake pipeline.

One TB2 task and one SWE task that X0 does not list go through the build (fake executor), the
trusted check, registration (the record files), candidate regeneration with the record shas and
materialize with the tree check, while the served ``catalog/sets.json`` stays byte-unchanged.
The generator's ``sets`` leg decides every task of every set of the candidate. The whole chain on
one fixture, through console seeding and ``generate.py sets --mode x2``, is
``tests/harbor_pinned/test_candidate_chain.py``; the seeding legs are also tested
in ``tests/harbor_pinned/test_seed_and_canary.py`` and the generator on candidate fixtures in
``tests/unit/test_generate.py``.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_builder.batch import BatchSpec, run_batch
from chutes_sandboxes_builder.cli import main as builder_cli
from chutes_sandboxes_builder.record import build_record_sha256
from chutes_sandboxes_builder.trusted import ArtifactRefused, verify_artifact

from chutes_sandboxes.catalog import (
    CatalogError,
    load_catalog,
    load_catalog_file,
    validate_candidate,
    validate_catalog,
)
from tests.conftest import EARLIER_TASK_LIST, REPO_ROOT
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.registry import FakeRegistry


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / f"catalog/{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


generate = _load("generate")
materialize = _load("materialize")

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
TB2, SWE = "terminal-bench-2", "swebench-verified"
NEW_TB2, OLD_TB2 = "train-fasttext", "regex-log"
NEW_SWE, OLD_SWE = "astropy__astropy-12907", "pytest-dev__pytest-5809"
SWE_PATH = "datasets/swebench-verified"
SERVED = REPO_ROOT / "catalog/sets.json"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tb2_task(name: str) -> dict[str, bytes]:
    return {
        f"{name}/task.toml": (
            f'version = "1.0"\n[verifier]\ntimeout_sec = 900.0\n[agent]\ntimeout_sec = 900.0\n'
            f'[environment]\nbuild_timeout_sec = 600.0\ndocker_image = "alexgshaw/{name}:20251031"\n'
        ).encode(),
        f"{name}/instruction.md": f"Solve {name}.\n".encode(),
        f"{name}/environment/Dockerfile": b"FROM python:3.12-slim\nRUN true\n",
        f"{name}/solution/solve.sh": b"#!/bin/bash\necho solved\n",
        f"{name}/tests/test.sh": b"#!/bin/bash\n" + f"echo grading {name}\n".encode() * 20,
    }


def _swe_task(name: str, *, install: bool = False) -> dict[str, bytes]:
    base = f"{SWE_PATH}/{name}"
    config = {
        "repo": "pytest-dev/pytest",  # the instance identity grader_ready reads
        "version": "5.0",
        "environment_setup_commit": "c" * 40,
        "base_commit": "a" * 40,
        "test_patch": f"diff --git a/t.py b/t.py\n+{name}\n" * 8,
    }
    setup = b"python -m pip install -e .\n" if install else b""  # the pinned install line
    return {
        f"{base}/task.toml": b"[verifier]\ntimeout_sec = 3000\n[environment]\nbuild_timeout_sec = 1800.0\n",
        f"{base}/instruction.md": f"Fix {name}.\n".encode(),
        f"{base}/environment/Dockerfile": f"FROM swebench/sweb.eval.x86_64.{name}:latest\n".encode(),
        f"{base}/solution/solve.sh": b"#!/bin/bash\ngit apply fix.diff\n",
        f"{base}/tests/test.sh": b"#!/bin/bash\ncd /testbed\n"
        + setup
        + b"python -m pytest -q\n" * 20,
        f"{base}/tests/config.json": json.dumps(config).encode(),
    }


def _git_repo(root: Path, files: dict[str, bytes]) -> tuple[str, str]:
    root.mkdir(parents=True)
    for rel, data in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if rel.endswith(".sh"):
            path.chmod(0o755)
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "tasks"],
    ):
        subprocess.run(cmd, cwd=root, env=env, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()
    return f"file://{root}", commit


class Pins:
    """Local upstream repositories at full commits and a task list that names them."""

    def __init__(self, tmp_path: Path) -> None:
        tb2_files = {**_tb2_task(OLD_TB2), **_tb2_task(NEW_TB2), "docs/README.md": b"not a task\n"}
        swe_files = {**_swe_task(OLD_SWE), **_swe_task(NEW_SWE, install=True)}
        self.tb2_url, self.tb2_commit = _git_repo(tmp_path / "up-tb2", tb2_files)
        self.swe_url, self.swe_commit = _git_repo(tmp_path / "up-swe", swe_files)
        doc = copy.deepcopy(load_catalog())
        for item in doc["sets"]:
            if item["set_id"] == TB2:
                item["source"].update(name=self.tb2_url, pin=self.tb2_commit, path="")
            if item["set_id"] == SWE:
                item["source"].update(name=self.swe_url, pin=self.swe_commit, path=SWE_PATH)
        self.task_list = tmp_path / "sets.json"
        self.task_list.write_text(json.dumps(doc, indent=2) + "\n")
        self.task_list_sha = _sha(self.task_list.read_bytes())
        self.tmp = tmp_path

    def candidate(self, name: str, *extra: str) -> tuple[Path, str]:
        out = self.tmp / f"{name}.json"
        argv = [
            "candidate",
            "--task-list",
            str(self.task_list),
            "--task-list-sha256",
            self.task_list_sha,
            "--work",
            str(self.tmp / f"work-{name}"),
            "--out",
            str(out),
            *extra,
        ]
        assert generate.main(argv) == 0
        return out, _sha(out.read_bytes())


@pytest.fixture
def pins(tmp_path: Path) -> Pins:
    return Pins(tmp_path)


def _spec(tmp_path: Path, catalog: dict, set_id: str, task: str, variant: str) -> BatchSpec:
    return BatchSpec(
        batch="b1",
        set_id=set_id,
        tasks=[task],
        variants=[variant],
        catalog=catalog,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=FakeRegistry().fetch,
        mirror="198.51.100.10:5002",
        clock=lambda: "2026-10-13T00:00:00Z",
    )


def _materialize(path: Path, sha: str, set_id: str, tasks: str, root: Path) -> int:
    return materialize.main(
        [
            "harbor",
            "--set",
            set_id,
            "--tasks-root",
            str(root),
            "--catalog",
            str(path),
            "--catalog-sha256",
            sha,
            "--tasks",
            tasks,
        ]
    )


def _task(doc: dict, set_id: str, task_id: str) -> dict:
    item = next(s for s in doc["sets"] if s["set_id"] == set_id)
    return next(t for t in item["tasks"] if t["task_id"] == task_id)


# ------------------------------------------------------------------- the fake pipeline


def test_new_tasks_go_through_the_pipeline_with_the_served_catalog_unchanged(
    pins: Pins, tmp_path: Path, capsys
) -> None:
    served = SERVED.read_bytes()
    x0 = json.loads(EARLIER_TASK_LIST.read_text())
    listed = {t["task_id"] for s in x0["sets"] for t in s["tasks"]}
    assert NEW_TB2 not in listed and NEW_SWE not in listed

    # C0: every task at each Harbor pin, no image yet (the Harbor-only version).
    c0_path, c0_sha = pins.candidate("c0")
    c0 = load_catalog_file(c0_path, c0_sha)
    assert [s["set_id"] for s in c0["sets"]] == [SWE, TB2]
    tb2_ids = [t["task_id"] for t in next(s for s in c0["sets"] if s["set_id"] == TB2)["tasks"]]
    assert tb2_ids == [OLD_TB2, NEW_TB2]  # docs/ has no task.toml
    assert _task(c0, TB2, NEW_TB2)["docker_image"] == f"alexgshaw/{NEW_TB2}:20251031"
    assert _task(c0, SWE, NEW_SWE)["path"] == f"{SWE_PATH}/{NEW_SWE}"
    assert all(
        t["images"] == {"agent_ready": None, "grader_ready": None}
        for s in c0["sets"]
        for t in s["tasks"]
    )

    # Build (fake executor) from the candidate, then the trusted check against it.
    tasks_root = tmp_path / "tasks-root"
    assert _materialize(c0_path, c0_sha, TB2, NEW_TB2, tasks_root) == 0
    assert _materialize(c0_path, c0_sha, SWE, NEW_SWE, tasks_root) == 0
    records = tmp_path / "out"
    for set_id, task, variant in (
        (TB2, NEW_TB2, "agent_ready"),
        (SWE, NEW_SWE, "agent_ready"),
        (SWE, NEW_SWE, "grader_ready"),
    ):
        (outcome,) = run_batch(_spec(tmp_path, c0, set_id, task, variant), FakeBuildExecutor())
        assert outcome.status == "built", outcome.message
        record = json.loads(Path(outcome.record).read_text())
        assert record["source"]["tree_sha256"] == _task(c0, set_id, task)["tree_sha256"]
        result = verify_artifact(
            catalog=c0,
            set_id=set_id,
            task_id=task,
            variant=variant,
            archive=Path(outcome.archive),
            record_path=Path(outcome.record),
            tests_dir=tasks_root / set_id / task / "tests",
        )
        assert result["manifest_digest"] == record["image"]["manifest_digest"]

    # Registration hands back the record files; the candidate is regenerated with their shas.
    c1_path, c1_sha = pins.candidate("c1", "--records", str(records))
    c1 = load_catalog_file(c1_path, c1_sha)
    for set_id, task, variant in (
        (TB2, NEW_TB2, "agent_ready"),
        (SWE, NEW_SWE, "agent_ready"),
        (SWE, NEW_SWE, "grader_ready"),
    ):
        record = json.loads((records / f"{task}.{variant}.record.json").read_text())
        assert _task(c1, set_id, task)["images"][variant] == {
            "kind": "build",
            "repository": record["image"]["repository"],
            "manifest_digest": record["image"]["manifest_digest"],
            "build_record_sha256": build_record_sha256(record),
        }
    assert _task(c1, TB2, NEW_TB2)["images"]["grader_ready"] is None
    assert _task(c1, TB2, OLD_TB2)["images"] == {"agent_ready": None, "grader_ready": None}

    # Materialize from C1 with the tree check.
    assert _materialize(c1_path, c1_sha, TB2, f"{NEW_TB2},{OLD_TB2}", tmp_path / "root-2") == 0
    assert SERVED.read_bytes() == served

    # sets decides every task of every set, so a candidate that lacks the installed
    # list's tasks is refused.
    out = tmp_path / "x1.json"
    argv = [
        "sets", "--mode", "x1", "--candidate", str(c1_path), "--candidate-sha256", c1_sha,
        "--task-list", str(pins.task_list), "--task-list-sha256", pins.task_list_sha,
        "--reviewed-at", "2026-10-13T00:00:00Z", "--source-commit", "0" * 40,
        "--records", str(records), "--out", str(out),
    ]  # fmt: skip
    capsys.readouterr()
    assert generate.main(argv) == 1 and not out.exists()
    assert "installed tasks outside the candidate" in capsys.readouterr().err
    assert SERVED.read_bytes() == served


def test_a_patch_transfer_entry_carries_its_pinned_install_step(pins: Pins, tmp_path) -> None:
    """Whether support needs the grader install exec comes from the task's test.sh at the pin
    (``install_step``), recorded on every Harbor patch-transfer entry and nowhere else; an install
    line the extraction refuses counts as one."""
    c0 = load_catalog_file(*pins.candidate("c0"))
    assert _task(c0, SWE, NEW_SWE)["has_install_step"] is True
    assert _task(c0, SWE, OLD_SWE)["has_install_step"] is False
    tb2 = next(s for s in c0["sets"] if s["set_id"] == TB2)
    assert all("has_install_step" not in t for t in tb2["tasks"])
    edited = copy.deepcopy(c0)
    del _task(edited, SWE, NEW_SWE)["has_install_step"]
    with pytest.raises(CatalogError, match="has_install_step is required"):
        validate_candidate(edited)
    edited = copy.deepcopy(c0)
    _task(edited, TB2, NEW_TB2)["has_install_step"] = False
    with pytest.raises(CatalogError, match="has_install_step is required"):
        validate_candidate(edited)
    twice = tmp_path / "twice" / "tests" / "test.sh"
    twice.parent.mkdir(parents=True)
    twice.write_text("#!/bin/bash\npython -m pip install -e .\npython -m pip install -e .\n")
    assert generate._has_install_step(twice.parent.parent, SWE) is True
    assert generate._has_install_step(tmp_path / "no-tests", SWE) is False


def test_identical_inputs_give_identical_bytes(pins: Pins) -> None:
    first, sha1 = pins.candidate("one")
    second, sha2 = pins.candidate("two")
    assert first.read_bytes() == second.read_bytes() and sha1 == sha2
    doc = json.loads(first.read_bytes())
    assert {s["harness"] for s in doc["sets"]} == {"harbor"}  # Harbor-only without a manifest


# ------------------------------------------------------------- sha pins at every consumer


def test_a_sha_mismatch_is_refused_at_each_consumer(pins: Pins, tmp_path: Path, capsys) -> None:
    c0_path, c0_sha = pins.candidate("c0")
    wrong = _sha(b"another document")
    common = ["--catalog", str(c0_path), "--catalog-sha256", wrong]
    assert builder_cli(["input", *common, "--set", TB2, "--task", NEW_TB2]) == 3
    assert "sha256 mismatch" in capsys.readouterr().err
    assert (
        builder_cli(
            [
                "run-batch",
                *common,
                *("--batch", "b1", "--set", TB2, "--tasks", NEW_TB2, "--variants", "agent_ready"),
                *("--out", str(tmp_path / "o"), "--work", str(tmp_path / "w")),
                *("--ledger", str(tmp_path / "l"), "--vm", "sbx-tb-1", "--commit", "a" * 40),
                *("--mirror", "198.51.100.10:5002"),
            ]
        )
        == 3
    )
    assert not (tmp_path / "o").exists()
    archive, record = tmp_path / "x.oci.tar", tmp_path / "x.record.json"
    archive.write_bytes(b"x")
    record.write_bytes(b"{}")
    assert (
        builder_cli(
            [
                "verify-artifact",
                *common,
                *("--set", TB2, "--task", NEW_TB2, "--variant", "agent_ready"),
                *("--archive", str(archive), "--record", str(record)),
            ]
        )
        == 3
    )
    root = tmp_path / "tasks-root"
    assert _materialize(c0_path, wrong, TB2, NEW_TB2, root) == 1
    assert not (root / TB2).exists()
    out = tmp_path / "c-bad.json"
    argv = ["candidate", "--task-list", str(pins.task_list), "--task-list-sha256", wrong]
    assert generate.main([*argv, "--work", str(tmp_path / "w2"), "--out", str(out)]) == 1
    assert not out.exists()


def test_load_by_schema_and_the_task_list_refuses_the_candidate(pins: Pins, tmp_path) -> None:
    c0_path, c0_sha = pins.candidate("c0")
    doc = load_catalog_file(c0_path, c0_sha)
    task_list = load_catalog_file(pins.task_list, pins.task_list_sha)
    assert task_list["schema"] == "chutes.sandbox-task-list.v1"
    # This package's task-list model (the schema the sandbox API's parity copy holds) refuses the
    # candidate document.
    with pytest.raises(jsonschema.ValidationError):
        validate_catalog(doc)
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"schema": "chutes.something-else.v1"}))
    with pytest.raises(CatalogError, match="neither a task list nor a candidate"):
        load_catalog_file(other, _sha(other.read_bytes()))
    with pytest.raises(CatalogError, match="64 lower-case hex"):
        load_catalog_file(c0_path, "")


# ------------------------------------------------------------------------ tree checks


def test_a_harbor_record_whose_tree_differs_is_refused(pins: Pins, tmp_path: Path) -> None:
    c0_path, c0_sha = pins.candidate("c0")
    c0 = load_catalog_file(c0_path, c0_sha)
    (outcome,) = run_batch(_spec(tmp_path, c0, TB2, NEW_TB2, "agent_ready"), FakeBuildExecutor())
    record_path = Path(outcome.record)
    record = json.loads(record_path.read_text())
    record["source"]["tree_sha256"] = "f" * 64
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / f"{NEW_TB2}.agent_ready.record.json").write_text(json.dumps(record))
    out = tmp_path / "c1.json"
    argv = [
        "candidate",
        "--task-list",
        str(pins.task_list),
        "--task-list-sha256",
        pins.task_list_sha,
    ]
    argv += ["--work", str(tmp_path / "w"), "--out", str(out), "--records", str(planted)]
    assert generate.main(argv) == 1 and not out.exists()
    # The trusted check refuses the same record against the candidate.
    record_path.write_text(json.dumps(record))
    with pytest.raises(ArtifactRefused, match="differs from the candidate catalog"):
        verify_artifact(
            catalog=c0,
            set_id=TB2,
            task_id=NEW_TB2,
            variant="agent_ready",
            archive=Path(outcome.archive),
            record_path=record_path,
            tests_dir=None,
        )
    # The builder refuses a fetched tree that is not the candidate's.
    edited = copy.deepcopy(c0)
    _task(edited, TB2, NEW_TB2)["tree_sha256"] = "e" * 64
    (refused,) = run_batch(
        _spec(tmp_path / "again", edited, TB2, NEW_TB2, "agent_ready"), FakeBuildExecutor()
    )
    assert refused.status == "refused" and "candidate catalog" in refused.message
    # Materialize refuses a published tree that is not the candidate's and leaves nothing there.
    edited_path = tmp_path / "edited.json"
    edited_path.write_text(json.dumps(edited))
    root = tmp_path / "root"
    assert _materialize(edited_path, _sha(edited_path.read_bytes()), TB2, NEW_TB2, root) == 1
    assert not (root / TB2 / NEW_TB2).exists()


def test_records_must_name_one_candidate_task_and_variant(pins: Pins, tmp_path: Path) -> None:
    c0 = load_catalog_file(*pins.candidate("c0"))
    (one,) = run_batch(_spec(tmp_path, c0, TB2, NEW_TB2, "agent_ready"), FakeBuildExecutor())
    record = json.loads(Path(one.record).read_text())
    other = copy.deepcopy(record)
    other["builder"]["ended_at"] = "2026-10-13T01:00:00Z"
    twice = tmp_path / "twice"
    twice.mkdir()
    (twice / "a.record.json").write_text(json.dumps(record))
    (twice / "b.record.json").write_text(json.dumps(other))
    argv = [
        "candidate",
        "--task-list",
        str(pins.task_list),
        "--task-list-sha256",
        pins.task_list_sha,
    ]
    argv += ["--work", str(tmp_path / "w"), "--out", str(tmp_path / "c.json")]
    assert generate.main([*argv, "--records", str(twice)]) == 1
    # A grader_ready record for a shared-grading TB2 task names no candidate variant.
    grader = tmp_path / "grader"
    (outcome,) = run_batch(
        _spec(tmp_path / "g", c0, SWE, NEW_SWE, "grader_ready"), FakeBuildExecutor()
    )
    stray = json.loads(Path(outcome.record).read_text())
    grader.mkdir()
    (grader / "x.record.json").write_text(json.dumps(stray))
    assert generate.main([*argv, "--records", str(grader)]) == 0
    stray.update(set_id=TB2, task_id=NEW_TB2)
    stray["image"]["repository"] = f"sandbox/tasks/{TB2}/{NEW_TB2}/grader_ready"
    (grader / "x.record.json").write_text(json.dumps(stray))
    assert generate.main([*argv, "--records", str(grader)]) == 1


def test_the_generator_never_runs_on_a_candidate_or_writes_the_served_list(pins, tmp_path):
    c0_path, c0_sha = pins.candidate("c0")
    served = SERVED.read_bytes()
    out = tmp_path / "c.json"
    argv = ["candidate", "--task-list", str(c0_path), "--task-list-sha256", c0_sha]
    assert generate.main([*argv, "--work", str(tmp_path / "w"), "--out", str(out)]) == 1
    assert not out.exists() and SERVED.read_bytes() == served
