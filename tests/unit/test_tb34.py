"""Terminal-Bench 3.0, 4.0 and 4.1 in the catalog and the builder.

- catalog/tb34_data.py: the resource data, the leak-check exception list and 4.0's and 4.1's
  published images, from the pinned trees; the shape facts;
- the committed data agree with each other and with catalog/exclusions.json;
- the catalog's separate_verifier mode and the two new exclusion reasons;
- the builder: a separate verifier's grader_ready is the task's own verifier image (no overlay, no
  leak check, ``tests_included`` true), 4.0/4.1 bases are upstream's images by digest, and the agent
  image keeps the full leak check, on the builder and on the trusted side.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_builder import batch as batch_mod
from chutes_sandboxes_builder.batch import BatchSpec, run_batch
from chutes_sandboxes_builder.record import SEPARATE_VERIFIER_SETS, make_record, validate_record
from chutes_sandboxes_builder.trusted import ArtifactRefused, verify_artifact

from chutes_sandboxes import catalog, plans
from chutes_sandboxes.catalog import (
    CANDIDATE_SCHEMA,
    EXCLUSION_REASONS,
    SEPARATE_VERIFIER_LABEL,
    CatalogError,
    validate_catalog,
)
from chutes_sandboxes.tree import tree_sha256
from tests.conftest import REPO_ROOT
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.registry import FakeRegistry

_spec = importlib.util.spec_from_file_location("tb34_data", REPO_ROOT / "catalog/tb34_data.py")
tb34_data = importlib.util.module_from_spec(_spec)
sys.modules["tb34_data"] = tb34_data
_spec.loader.exec_module(tb34_data)

DATA = REPO_ROOT / "catalog/tb34"
TB_SETS = ("terminal-bench-3", "terminal-bench-4", "terminal-bench-4-1")
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
INPUT = b"station,temp\n" + b"A,1.0\n" * 60  # >= 256 B: an input the verifier keeps a copy of
SEPARATE_TOML = (
    'schema_version = "1.4"\n[verifier]\ntimeout_sec = 600.0\nenvironment_mode = "separate"\n'
    "[agent]\ntimeout_sec = 28800.0\n"
    "[environment]\ncpus = {cpus}\nmemory_mb = {memory}\nstorage_mb = 10240\ngpus = {gpus}\n"
)


def _task(root: Path, name: str, *, cpus=2, memory=4096, gpus=0, compose=False, shared=False):
    task = root / name
    (task / "environment" / "data").mkdir(parents=True)
    (task / "tests" / "data").mkdir(parents=True)
    (task / "task.toml").write_text(SEPARATE_TOML.format(cpus=cpus, memory=memory, gpus=gpus))
    (task / "environment" / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY data /app/data\n")
    (task / "tests" / "Dockerfile").write_text(
        "FROM python:3.12-slim\nCOPY . /tests/\nRUN mkdir -p /app/output\n"
    )
    (task / "tests" / "test.sh").write_text("#!/bin/bash\n" + "echo grading\n" * 30)
    (task / "environment" / "data" / "small.txt").write_text("tiny\n")
    if shared:
        (task / "environment" / "data" / "input.csv").write_bytes(INPUT)
        (task / "tests" / "data" / "input.csv").write_bytes(INPUT)
    if compose:
        (task / "environment" / "docker-compose.yaml").write_text("services:\n  main: {}\n")
    return task


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "tasks"
    _task(root, "plain-task")
    _task(root, "shared-input", cpus=8, memory=16384, shared=True)
    _task(root, "db-task", compose=True)
    _task(root, "gpu-task", gpus=1)
    return root


def _manifest(tmp_path: Path, tag: str, pin: str, tasks: list[str]) -> Path:
    items = []
    for task in tasks:
        images = []
        for kind, context in (("environment", "environment"), ("verifier", "tests")):
            digest = "sha256:" + hashlib.sha256(f"{task}-{kind}".encode()).hexdigest()
            ref = f"harborframework/terminal-bench:{task}-{kind}-0123456789abcdef"
            images.append(
                {
                    "kind": kind,
                    "digest": digest,
                    "ref": ref,
                    "pinned_ref": f"{ref}@{digest}",
                    "dockerfile": f"{context}/Dockerfile",
                }
            )
        items.append({"task": task, "source_sha": pin, "images": images})
    path = tmp_path / f"prebuilt-{tag}.json"
    path.write_text(
        json.dumps(
            {
                "release_tag": tag,
                "image_repository": "harborframework/terminal-bench",
                "tasks": items,
            }
        )
    )
    return path


# ------------------------------------------------------------------ catalog/tb34_data.py


def test_the_data_tool_classifies_and_lists_from_the_pinned_trees(tmp_path) -> None:
    root = _tree(tmp_path)
    pin = tb34_data.SETS["terminal-bench-4"]["pin"]
    manifest = _manifest(tmp_path, "v4.0.0", pin, ["plain-task", "shared-input"])
    files, facts = tb34_data.build(
        {"terminal-bench-3": root, "terminal-bench-4": root}, {"terminal-bench-4": manifest}
    )
    again, _ = tb34_data.build(
        {"terminal-bench-3": root, "terminal-bench-4": root}, {"terminal-bench-4": manifest}
    )
    assert files == again  # deterministic bytes
    resources = json.loads(files["task-resources.json"])
    assert resources["standard"] == {"cpus": 3, "memory_mb": 10240, "storage_mb": 8192, "gpus": 0}
    rows = {r["task_id"]: r for r in resources["sets"][0]["tasks"]}
    assert {t: r["class"] for t, r in rows.items()} == {
        "db-task": "multi_container",
        "gpu-task": "gpu_required",
        "plain-task": "ok",
        "shared-input": "ok",
    }
    assert rows["plain-task"]["exceeds_standard"] == ["storage_mb"]  # 10 GiB declared
    assert rows["shared-input"]["exceeds_standard"] == ["cpus", "memory_mb", "storage_mb"]
    assert rows["shared-input"]["agent_timeout_sec"] == 28800.0
    leaks = json.loads(files["leak-exceptions.json"])
    (entry,) = leaks["sets"][0]["entries"]  # small.txt (5 B) is under the 256 B floor
    assert entry["task_id"] == "shared-input"
    assert entry["environment_path"] == "environment/data/input.csv"
    assert entry["tests_paths"] == ["tests/data/input.csv"]
    assert entry["sha256"] == hashlib.sha256(INPUT).hexdigest() and entry["size"] == len(INPUT)
    upstream = json.loads(files["upstream-images.json"])["sets"]
    assert sorted(upstream) == ["terminal-bench-4"]
    assert sorted(upstream["terminal-bench-4"]["tasks"]) == ["plain-task", "shared-input"]
    assert {(f["set_id"], f["match"]["task_id"], f["reason"]) for f in facts} == {
        (s, "db-task", "multi_container") for s in ("terminal-bench-3", "terminal-bench-4")
    } | {(s, "gpu-task", "gpu_required") for s in ("terminal-bench-3", "terminal-bench-4")}


def test_the_data_tool_refuses_a_manifest_of_another_pin_or_without_digests(tmp_path) -> None:
    root = _tree(tmp_path)
    pin = tb34_data.SETS["terminal-bench-4"]["pin"]
    other = _manifest(tmp_path, "v4.0.0", "f" * 40, ["plain-task", "shared-input"])
    with pytest.raises(tb34_data.DataError, match="names"):
        tb34_data.build({"terminal-bench-4": root}, {"terminal-bench-4": other})
    manifest = _manifest(tmp_path, "v4.0.0", pin, ["plain-task", "shared-input"])
    doc = json.loads(manifest.read_text())
    doc["tasks"][0]["images"][0]["pinned_ref"] = doc["tasks"][0]["images"][0]["ref"]
    manifest.write_text(json.dumps(doc))
    with pytest.raises(tb34_data.DataError, match="not by digest"):
        tb34_data.build({"terminal-bench-4": root}, {"terminal-bench-4": manifest})
    with pytest.raises(tb34_data.DataError, match="give --prebuilt"):
        tb34_data.build({"terminal-bench-4": root}, {})
    assert tb34_data.main(["--set", f"terminal-bench-4:{root}", "--out-dir", str(tmp_path)]) == 1


# --------------------------------------------------------- the committed data, consistent


def _committed(name: str) -> dict:
    return json.loads((DATA / name).read_text())


def test_the_committed_data_cover_the_three_sets_at_their_pins() -> None:
    resources = _committed("task-resources.json")
    assert [s["set_id"] for s in resources["sets"]] == list(TB_SETS)
    counts = {
        s["set_id"]: (
            len(s["tasks"]),
            sum(t["class"] == "ok" for t in s["tasks"]),
            sum(t["class"] == "multi_container" for t in s["tasks"]),
            sum(t["class"] == "gpu_required" for t in s["tasks"]),
        )
        for s in resources["sets"]
    }
    assert counts == {
        "terminal-bench-3": (74, 58, 12, 4),
        "terminal-bench-4": (66, 52, 11, 3),
        "terminal-bench-4-1": (66, 52, 11, 3),
    }
    for item in resources["sets"]:
        assert item["pin"] == tb34_data.SETS[item["set_id"]]["pin"]
        assert all(t["verifier_mode"] == "separate" for t in item["tasks"])
    ok = {
        s["set_id"]: {t["task_id"] for t in s["tasks"] if t["class"] == "ok"}
        for s in resources["sets"]
    }
    leaks = _committed("leak-exceptions.json")
    tasks = {s["set_id"]: {e["task_id"] for e in s["entries"]} for s in leaks["sets"]}
    assert {k: len(v) for k, v in tasks.items()} == {
        "terminal-bench-3": 27,
        "terminal-bench-4": 24,
        "terminal-bench-4-1": 26,
    }
    for set_id, names in tasks.items():
        assert names <= ok[set_id]
    for item in leaks["sets"]:
        for entry in item["entries"]:
            assert len(entry["sha256"]) == 64 and entry["size"] >= 256
            assert entry["environment_path"].startswith("environment/")
            assert entry["tests_paths"] and all(
                p.startswith("tests/") for p in entry["tests_paths"]
            )
    upstream = _committed("upstream-images.json")["sets"]
    assert sorted(upstream) == ["terminal-bench-4", "terminal-bench-4-1"]
    for set_id, item in upstream.items():
        assert set(item["tasks"]) == ok[set_id]
        for images in item["tasks"].values():
            for kind in ("environment", "verifier"):
                ref, digest = images[kind]["reference"], images[kind]["digest"]
                assert ref.startswith("harborframework/terminal-bench:") and ref.endswith(
                    "@" + digest
                )


def test_the_exclusions_facts_are_exactly_the_data_tools_shape_classes() -> None:
    facts = json.loads((REPO_ROOT / "catalog/exclusions.json").read_text())["facts"]
    shape = {
        (f["set_id"], f["match"]["task_id"], f["reason"])
        for f in facts
        # Terminal-Bench-Science's shape facts are its own data's (test_bench_tbsci); these are the
        # three TB34 sets'.
        if f["reason"] in ("multi_container", "gpu_required") and f["set_id"] in TB_SETS
    }
    resources = _committed("task-resources.json")
    expected = {
        (s["set_id"], t["task_id"], t["class"])
        for s in resources["sets"]
        for t in s["tasks"]
        if t["class"] != "ok"
    }
    assert shape == expected and len(shape) == 44


# ------------------------------------------------------- the catalog's mode and reasons


def _separate_set() -> dict:
    base = json.loads((REPO_ROOT / "catalog/sets.vms-base.json").read_text())
    return copy.deepcopy(next(s for s in base["sets"] if s["set_id"] == "terminal-bench-4"))


def _image(variant: str) -> dict:
    return {
        "repository": f"sandbox/tasks/terminal-bench-4/t/{variant}",
        "manifest_digest": "sha256:" + "1" * 64,
        "build_record_sha256": "2" * 64,
        "upstream_reference": None,
    }


def test_a_separate_verifier_set_carries_grader_images_and_grading_hosts() -> None:
    item = _separate_set()
    assert item["grading"] == {"mode": "separate_verifier", "label": SEPARATE_VERIFIER_LABEL}
    item["tasks"] = [
        {
            "task_id": "t",
            "image": _image("agent_ready"),
            "grader_image": _image("grader_ready"),
            "evidence": None,
        }
    ]
    doc = {
        "schema": catalog.TASK_LIST_SCHEMA,
        "reviewed_at": "2026-12-01T00:00:00Z",
        "source_commit": "a" * 40,
        "sets": [item],
    }
    validate_catalog(doc)  # grading hosts and a grader image: allowed
    shared = copy.deepcopy(doc)
    shared["sets"][0]["grading"] = {"mode": "shared", "label": catalog.SHARED_LABEL}
    with pytest.raises(CatalogError, match="grader_image is for patch_transfer and separate"):
        validate_catalog(shared)
    wrong = copy.deepcopy(doc)
    wrong["sets"][0]["grading"]["label"] = catalog.SHARED_LABEL
    with pytest.raises(CatalogError, match="grading label"):
        validate_catalog(wrong)
    # The evidence key's plans are the hosted plans for R (agent, and the grader's).
    allow = item["recommended_allow"]
    assert catalog.expected_plans("harbor", "separate_verifier", allow) == {
        "agent": plans.plan_sha256(
            plans.hosted_plan("harbor", "agent", "separate_verifier", allow)
        ),
        "grader": plans.plan_sha256(
            plans.hosted_plan("harbor", "grader", "separate_verifier", allow)
        ),
    }


def test_the_shape_reasons_are_in_the_schema_and_follow_the_hard_outcome_reasons() -> None:
    schema = json.loads((REPO_ROOT / "catalog/sets.schema.json").read_text())
    enum = schema["$defs"]["excluded_task"]["properties"]["reason"]["enum"]
    assert tuple(enum) == EXCLUSION_REASONS
    assert EXCLUSION_REASONS[5:7] == ("multi_container", "gpu_required")
    candidate = json.loads((REPO_ROOT / "catalog/candidate.schema.json").read_text())
    assert "separate_verifier" in json.dumps(candidate)
    entry = {
        "task_id": "db-task",
        "upstream_reference": None,
        "reason": "multi_container",
        "detail": "x",
    }
    jsonschema.validate(entry, {"$defs": schema["$defs"], "$ref": "#/$defs/excluded_task"})


# ------------------------------------------------------------------------------ builder


def test_only_a_separate_verifiers_grader_ready_record_holds_tests() -> None:
    def record(set_id: str, variant: str) -> dict:
        return make_record(
            set_id=set_id,
            task_id="t",
            variant=variant,
            source={
                "repository": "https://x/y.git",
                "commit": "a" * 40,
                "path": "tasks/t",
                "tree_sha256": "b" * 64,
            },
            recipe_sha256="c" * 64,
            manifest_digest="sha256:" + "d" * 64,
            config_digest="sha256:" + "e" * 64,
            uncompressed_bytes=1,
            vm="sbx-tb-1",
            started_at="2026-12-01T00:00:00Z",
            ended_at="2026-12-01T00:00:01Z",
            commit="f" * 40,
            mirror="198.51.100.10:5002",
        )

    assert SEPARATE_VERIFIER_SETS == TB_SETS
    for set_id in TB_SETS:
        assert record(set_id, "grader_ready")["tests_included"] is True
        assert record(set_id, "agent_ready")["tests_included"] is False
    swe = record("swebench-verified", "grader_ready")
    assert swe["tests_included"] is False
    for planted, value in ((swe, True), (record("terminal-bench-3", "grader_ready"), False)):
        planted["tests_included"] = value
        with pytest.raises(jsonschema.ValidationError, match="tests_included"):
            validate_record(planted)


def _repo(tmp_path: Path, shared: bool) -> tuple[str, str, Path]:
    root = tmp_path / "upstream"
    task = _task(root / "tasks", "lake-task", shared=shared)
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
    return f"file://{root}", commit, task


def _candidate(set_id: str, url: str, commit: str, task: Path) -> dict:
    return {
        "schema": CANDIDATE_SCHEMA,
        "sets": [
            {
                "set_id": set_id,
                "harness": "harbor",
                "grading_mode": "separate_verifier",
                "source": {"kind": "git", "repository": url, "commit": commit, "path": "tasks"},
                "recommended_allow": [],
                "tasks": [
                    {
                        "task_id": task.name,
                        "path": f"tasks/{task.name}",
                        "tree_sha256": tree_sha256(task),
                        "tests_tree_sha256": tree_sha256(task / "tests"),
                        "docker_image": None,
                        "images": {"agent_ready": None, "grader_ready": None},
                    }
                ],
            }
        ],
    }


def _batch(
    tmp_path: Path, set_id: str, cand: dict, task: str, variants, registry=None
) -> BatchSpec:
    return BatchSpec(
        batch="b1",
        set_id=set_id,
        tasks=[task],
        variants=list(variants),
        catalog=cand,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=(registry or FakeRegistry()).fetch,
        mirror="198.51.100.10:5002",
        clock=lambda: "2026-12-01T00:00:00Z",
    )


def test_tb3_grader_ready_is_its_verifier_image_without_a_leak_check(tmp_path) -> None:
    url, commit, task = _repo(tmp_path, shared=False)
    cand = _candidate("terminal-bench-3", url, commit, task)
    ex = FakeBuildExecutor()
    outcomes = run_batch(
        _batch(tmp_path, "terminal-bench-3", cand, task.name, ["agent_ready", "grader_ready"]), ex
    )
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "built"),
        ("grader_ready", "built"),
    ]
    base_file, overlay_file, verifier_file = ex.containerfiles
    assert base_file.startswith("FROM python@sha256:") and "COPY data /app/data" in base_file
    assert overlay_file.startswith("FROM sandbox/tasks/terminal-bench-3/lake-task/base@sha256:")
    assert "tmux" in overlay_file
    # the verifier: tests/Dockerfile, FROM pinned, built from tests/ (its test.sh is in the image)
    assert verifier_file.startswith("FROM python@sha256:") and "COPY . /tests/" in verifier_file
    builds = [c for c in ex.calls if c[:2] == ["buildah", "build"]]
    assert builds[-1][-1] == str(tmp_path / "work" / "src" / task.name / "tests")
    agent = json.loads(Path(outcomes[0].record).read_text())
    grader = json.loads(Path(outcomes[1].record).read_text())
    assert agent["tests_included"] is False and grader["tests_included"] is True
    recipes = {o.variant: json.loads(Path(o.record).read_text())["recipe_sha256"] for o in outcomes}
    assert recipes["grader_ready"] != recipes["agent_ready"]


def test_an_agent_image_holding_a_tests_input_is_still_refused(tmp_path) -> None:
    """The leak-check exception list is data only: the agent side of a task whose
    environment ships a file its tests keep a copy of (here its base image, which the agent image
    is built FROM) is refused by the leak check; its verifier image is not checked."""
    url, commit, task = _repo(tmp_path, shared=True)
    cand = _candidate("terminal-bench-3", url, commit, task)
    outcomes = run_batch(
        _batch(tmp_path, "terminal-bench-3", cand, task.name, ["base", "grader_ready"]),
        FakeBuildExecutor(),
    )
    status = {o.variant: (o.status, o.message) for o in outcomes}
    assert status["base"][0] == "refused" and "leak check" in status["base"][1]
    assert status["grader_ready"][0] == "built"


def test_tb4_builds_over_upstreams_published_images_by_digest(tmp_path, monkeypatch) -> None:
    url, commit, task = _repo(tmp_path, shared=False)
    env_digest = "sha256:" + "4" * 64
    ver_digest = "sha256:" + "5" * 64
    path = tmp_path / "upstream-images.json"
    repo = "harborframework/terminal-bench"
    path.write_text(
        json.dumps(
            {
                "sets": {
                    "terminal-bench-4": {
                        "tasks": {
                            task.name: {
                                "environment": {
                                    "reference": f"{repo}:x-environment-1@{env_digest}",
                                    "digest": env_digest,
                                },
                                "verifier": {
                                    "reference": f"{repo}:x-verifier-1@{ver_digest}",
                                    "digest": ver_digest,
                                },
                            }
                        }
                    }
                }
            }
        )
    )
    monkeypatch.setattr(batch_mod, "UPSTREAM_IMAGES_PATH", path)
    cand = _candidate("terminal-bench-4", url, commit, task)
    ex = FakeBuildExecutor()
    outcomes = run_batch(
        _batch(tmp_path, "terminal-bench-4", cand, task.name, ["agent_ready", "grader_ready"]), ex
    )
    assert all(o.status == "built" for o in outcomes), [o.message for o in outcomes]
    base_file, _overlay, verifier_file = ex.containerfiles
    assert base_file == f"FROM {repo}@{env_digest}\n"
    assert verifier_file == f"FROM {repo}@{ver_digest}\n"
    assert not [c for c in ex.calls if c[:2] == ["buildah", "build"] and c[-1].endswith("/tests")]
    # an entry that is not pinned by digest refuses the task
    doc = json.loads(path.read_text())
    doc["sets"]["terminal-bench-4"]["tasks"][task.name]["verifier"]["reference"] = f"{repo}:x"
    path.write_text(json.dumps(doc))
    with pytest.raises(batch_mod.BuildRefused, match="not pinned by digest"):
        batch_mod.upstream_images("terminal-bench-4", task.name, path)


def test_the_trusted_side_skips_the_leak_check_only_for_a_verifier_image(tmp_path) -> None:
    url, commit, task = _repo(tmp_path, shared=True)
    cand = _candidate("terminal-bench-3", url, commit, task)
    (grader,) = run_batch(
        _batch(tmp_path, "terminal-bench-3", cand, task.name, ["grader_ready"]), FakeBuildExecutor()
    )
    assert grader.status == "built"
    out = verify_artifact(
        catalog=cand,
        set_id="terminal-bench-3",
        task_id=task.name,
        variant="grader_ready",
        archive=Path(grader.archive),
        record_path=Path(grader.record),
        tests_dir=task / "tests",
    )
    assert out["repository"] == f"sandbox/tasks/terminal-bench-3/{task.name}/grader_ready"
    # the same archive under an agent record (tests_included false) is leak-checked and refused
    record = json.loads(Path(grader.record).read_text())
    record.update(variant="agent_ready", tests_included=False)
    record["image"]["repository"] = f"sandbox/tasks/terminal-bench-3/{task.name}/agent_ready"
    planted = tmp_path / "agent.record.json"
    planted.write_text(json.dumps(record))
    with pytest.raises(ArtifactRefused, match="leak check"):
        verify_artifact(
            catalog=cand,
            set_id="terminal-bench-3",
            task_id=task.name,
            variant="agent_ready",
            archive=Path(grader.archive),
            record_path=planted,
            tests_dir=task / "tests",
        )


def test_the_allow_lists_are_valid_rules_under_the_phase_cap() -> None:
    """Each set's R is the general package hosts, Hugging Face's xet names, the npm registry,
    raw.githubusercontent.com (4.1's verifiers) and www.gsea-msigdb.org (gsea-proteomics); exact
    hosts, explicit ports, within the 64-rule cap."""
    allow = json.loads((REPO_ROOT / "catalog/allow-tb34.vms.json").read_text())
    assert sorted(allow) == sorted(TB_SETS)
    rules = allow["terminal-bench-3"]
    assert allow["terminal-bench-4"] == rules == allow["terminal-bench-4-1"]
    assert len(rules) == 22 <= 64 and len({r["host"] for r in rules}) == 22
    catalog._check_rules(rules, "allow", None)
    assert {"raw.githubusercontent.com", "www.gsea-msigdb.org", "registry.npmjs.org"} <= {
        r["host"] for r in rules
    }


# ----------------------------------------------------------------------------------- the drift pins

FONT_ENV = (
    "FROM python:3.11-slim\n"
    "ARG FONT_REV=527de472741cabc95291aff416337569c5d91d6e\n"
    'RUN curl -fsSL "https://huggingface.co/datasets/harborframework/terminal-bench-3.0-lfs/'
    'resolve/${FONT_REV}/layout-config-recreation/google-fonts-regular.tar.xz" -o /tmp/f.tar.xz\n'
)
PIN_BASE = "sandbox/x/base@sha256:" + "0" * 64
TB34_STATEMENT = re.compile(
    r"printf '%s\\n' '(chutes drift pin: [^'\n]*; set 2026-12-01)' >> /etc/chutes/drift-pins\.txt"
)


def test_the_tb34_drift_pins_name_the_proved_tasks_only() -> None:
    from chutes_sandboxes_builder import recipes

    assert set(recipes.TB34_DRIFT_PINS) == {
        ("terminal-bench-3", "cad-model"),
        ("terminal-bench-4", "cad-model"),
        ("terminal-bench-3", "freecad-impeller"),
        ("terminal-bench-3", "freecad-platform-drawing"),
        ("terminal-bench-3", "freecad-spring-clip"),
        ("terminal-bench-3", "layout-config-recreation2"),
    }
    assert len(recipes.TB_DRIFT_PINS) == 10  # TB2/2.1's pins are unchanged
    assert set(batch_mod.TB3_VERIFIER_FROM_TB4) == {
        "freecad-impeller",
        "freecad-platform-drawing",
        "freecad-spring-clip",
    }
    assert set(batch_mod.TB3_SOURCE_EDITS) == {"layout-config-recreation2"}


@pytest.mark.parametrize(
    ("set_id", "task_id"),
    [
        ("terminal-bench-3", "cad-model"),
        ("terminal-bench-4", "cad-model"),
        ("terminal-bench-3", "freecad-impeller"),
        ("terminal-bench-3", "layout-config-recreation2"),
    ],
)
def test_a_pinned_tb34_task_is_version_2_with_one_agent_visible_statement(
    tmp_path, set_id, task_id
) -> None:
    from chutes_sandboxes_builder import recipes
    from chutes_sandboxes_builder.recipes import agent_ready

    v1, v2 = agent_ready(set_id, PIN_BASE), agent_ready(set_id, PIN_BASE, task_id)
    assert (v1.recipe_version, v2.recipe_version) == (1, 2)
    assert v1.bytes == agent_ready("terminal-bench-2", PIN_BASE).bytes  # TB's version 1
    pins = v2.dockerfile[len(v1.dockerfile) :]
    assert (
        v2.dockerfile.startswith(v1.dockerfile)
        and pins == recipes.TB34_DRIFT_PINS[(set_id, task_id)]
    )
    statements = TB34_STATEMENT.findall(pins)
    assert len(statements) == 1 and pins.count(">> /etc/chutes/drift-pins.txt") == 1
    target = tmp_path / "drift-pins.txt"
    command = (
        TB34_STATEMENT.search(pins).group(0).replace("/etc/chutes/drift-pins.txt", str(target))
    )
    done = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert target.read_text().splitlines() == statements
    if task_id == "cad-model":
        assert "'ocp_gordon==0.2.2' > /etc/chutes/drift-constraints.txt" in pins
        assert pins.endswith("ENV PIP_CONSTRAINT=/etc/chutes/drift-constraints.txt\n")
    else:
        assert "ENV " not in pins and "drift-constraints" not in pins


def test_tb41_and_unpinned_tasks_stay_version_1() -> None:
    from chutes_sandboxes_builder.recipes import agent_ready

    for set_id, task_id in (
        ("terminal-bench-4-1", "cad-model"),
        ("terminal-bench-4", "freecad-impeller"),
        ("terminal-bench-4", "layout-config-recreation2"),
        ("terminal-bench-3", "atrx-vep-crispr"),
    ):
        overlay = agent_ready(set_id, PIN_BASE, task_id)
        assert overlay.recipe_version == 1 and "drift" not in overlay.dockerfile


def _upstream_file(tmp_path: Path, task: str) -> Path:
    path = tmp_path / "upstream-images.json"
    repo = "harborframework/terminal-bench"
    entry = {}
    for kind, digit in (("environment", "6"), ("verifier", "7")):
        digest = "sha256:" + digit * 64
        entry[kind] = {"reference": f"{repo}:{task}-{kind}-1@{digest}", "digest": digest}
    path.write_text(json.dumps({"sets": {"terminal-bench-4": {"tasks": {task: entry}}}}))
    return path


def _named_repo(
    tmp_path: Path, name: str, env_dockerfile: str | None = None
) -> tuple[str, str, Path]:
    root = tmp_path / "upstream"
    task = _task(root / "tasks", name)
    if env_dockerfile is not None:
        (task / "environment" / "Dockerfile").write_text(env_dockerfile)
        (task / "tests" / "Dockerfile").write_text(env_dockerfile + "COPY . /tests/\n")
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
    return f"file://{root}", commit, task


def test_tb3_freecad_takes_tb4s_published_verifier_image(tmp_path, monkeypatch) -> None:
    url, commit, task = _named_repo(tmp_path, "freecad-impeller")
    monkeypatch.setattr(batch_mod, "UPSTREAM_IMAGES_PATH", _upstream_file(tmp_path, task.name))
    cand = _candidate("terminal-bench-3", url, commit, task)
    ex = FakeBuildExecutor()
    variants = ["agent_ready", "grader_ready"]
    outcomes = run_batch(_batch(tmp_path, "terminal-bench-3", cand, task.name, variants), ex)
    assert all(o.status == "built" for o in outcomes), [o.message for o in outcomes]
    base_file, overlay_file, verifier_file = ex.containerfiles
    assert base_file.startswith("FROM python@sha256:")  # 3.0's environment, from source
    assert verifier_file == "FROM harborframework/terminal-bench@sha256:" + "7" * 64 + "\n"
    assert "Terminal-Bench 4.0 published verifier image" in overlay_file
    pinned = json.loads(Path(outcomes[1].record).read_text())["recipe_sha256"]
    unpinned = batch_mod.recipe_sha256(
        recipe_id="grader_ready.harbor_separate",
        recipe_version=1,
        dockerfile=verifier_file.encode(),
        overlay=b"",
        build_args={},
    )
    assert pinned != unpinned  # version 2 names the pin in the build key and record


def test_tb3_layout2_builds_both_images_from_the_moved_fonts_url(tmp_path) -> None:
    url, commit, task = _named_repo(tmp_path, "layout-config-recreation2", FONT_ENV)
    cand = _candidate("terminal-bench-3", url, commit, task)
    ex = FakeBuildExecutor()
    variants = ["agent_ready", "grader_ready"]
    outcomes = run_batch(_batch(tmp_path, "terminal-bench-3", cand, task.name, variants), ex)
    assert all(o.status == "built" for o in outcomes), [o.message for o in outcomes]
    base_file, overlay_file, verifier_file = ex.containerfiles
    for text in (base_file, verifier_file):
        assert "harborframework/terminal-bench-lfs/resolve/${FONT_REV}" in text
        assert "ARG FONT_REV=f01fff049773b5a3141538a1f3cb3dd1beadae82" in text
        assert "terminal-bench-3.0-lfs" not in text and "527de472" not in text
    assert "terminal-bench-lfs at f01fff04" in overlay_file
    # the same Dockerfile in any other set, or another task of 3.0, is built as it is
    assert batch_mod.source_edits("terminal-bench-4", task.name) == ()
    assert batch_mod.source_edits("terminal-bench-3", "cad-model") == ()


def test_a_drift_pin_edit_whose_text_moved_refuses_the_task(tmp_path) -> None:
    url, commit, task = _named_repo(
        tmp_path, "layout-config-recreation2", FONT_ENV.replace("527de472", "00000000")
    )
    cand = _candidate("terminal-bench-3", url, commit, task)
    outcomes = run_batch(
        _batch(tmp_path, "terminal-bench-3", cand, task.name, ["agent_ready", "grader_ready"]),
        FakeBuildExecutor(),
    )
    assert {o.status for o in outcomes} == {"refused"}
    assert all("not there exactly once" in o.message for o in outcomes)
