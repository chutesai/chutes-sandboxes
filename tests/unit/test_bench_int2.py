"""DeepSWE v1.1 and Terminal-Bench-Science 0.1 wired in as the earlier sets.

- the base list's two separate_verifier shells (DeepSWE R [], Terminal-Bench-Science the allow list
  of its reference-solution runs), the planner's variants and batch prefixes, the builder's variants
  and tests_included rule;
- Terminal-Bench-Science's agent_ready (Terminal-Bench's overlay version 1, as 3.0) and its base
  drift pin for animal-reid (a uv override for lightglue with an agent-visible statement), through
  a batch on the fake builder for a nested task;
- the reviewed facts and set notes (DeepSWE's eicrud as sandbox_restriction, open files), and
  stereo-dem-icesat2's fetched input on the exact-file list (bench_tbsci.FETCHED_AT_BUILD).
Synthetic fixtures only."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from chutes_sandboxes_builder import batch, recipes
from chutes_sandboxes_builder.batch import BatchSpec, run_batch
from chutes_sandboxes_builder.recipes import agent_ready, base_drift_pin

from chutes_sandboxes.catalog import CANDIDATE_SCHEMA, SEPARATE_VERIFIER_LABEL
from chutes_sandboxes.tree import tree_sha256
from tests.conftest import REPO_ROOT
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.registry import FakeRegistry


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"int2_{name}", REPO_ROOT / f"catalog/{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[f"int2_{name}"] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


generate = _load("generate")
vms_base = _load("vms_base")
bench_tbsci = _load("bench_tbsci")

DSWE, TBSCI = "deepswe-1-1", "terminal-bench-science"
BASE = "sandbox/tasks/x/y/base@sha256:" + "1" * 64
EXCLUSIONS = REPO_ROOT / "catalog/exclusions.json"
INSTALL = (
    "RUN uv venv /opt/venv --python /usr/local/bin/python \\\n"
    "    && uv pip install --python /opt/venv/bin/python --no-cache -r /app/requirements.txt\n"
)
ENV_DOCKERFILE = (
    "FROM python:3.11-slim\nWORKDIR /app\nCOPY requirements.txt ./\n"
    + INSTALL
    + 'CMD ["/bin/bash"]\n'
)
LIGHTGLUE = (
    "lightglue @ git+https://github.com/cvg/LightGlue.git@eb42fee2d71449efb0aa5c10549752b5d75384d8"
)
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


def _facts() -> list[dict]:
    return generate.load_exclusions(EXCLUSIONS, hashlib.sha256(EXCLUSIONS.read_bytes()).hexdigest())


# ------------------------------------------------------------------ the base list and the planner


def test_the_base_list_carries_both_sets_as_separate_verifier_shells() -> None:
    sets = {
        s["set_id"]: s
        for s in json.loads((REPO_ROOT / "catalog/sets.vms-base.json").read_text())["sets"]
    }
    dswe, tbsci = sets[DSWE], sets[TBSCI]
    for item in (dswe, tbsci):
        assert item["grading"] == {"mode": "separate_verifier", "label": SEPARATE_VERIFIER_LABEL}
        assert item["harness"] == "harbor" and item["harness_version"] == "0.25.0"
        assert item["status"] == "in_progress" and item["tasks"] == []
        assert item["grading_hosts"] == []  # every verifier is offline
        assert item["source"]["kind"] == "git" and item["source"]["path"] == "tasks"
    assert dswe["source"]["name"] == "https://github.com/datacurve-ai/deep-swe.git"
    assert dswe["source"]["pin"] == "0b9fabbb63b9104d678fe965e1632f2dd9eaa2ea"
    assert dswe["recommended_allow"] == []  # the agent works offline
    assert tbsci["source"]["name"] == (
        "https://github.com/harbor-framework/terminal-bench-science.git"
    )
    assert tbsci["source"]["pin"] == "f81afac4f11048e77a15dfc8fb1dbfb897fea0ce"
    allow = json.loads((REPO_ROOT / "catalog/allow-tbsci.vms.json").read_text())
    assert tbsci["recommended_allow"] == allow[TBSCI] and len(allow[TBSCI]) == 26
    assert dswe["source"]["note"].startswith("DeepSWE v1.1")
    assert tbsci["source"]["note"].startswith("Terminal-Bench-Science 0.1")


def test_a_bench_allow_file_must_hold_exactly_its_sets_list(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(vms_base, "ROOT", tmp_path)
    (tmp_path / "allow.json").write_text(json.dumps({TBSCI: [], "other": []}))
    with pytest.raises(vms_base.BaseListError, match="exactly"):
        vms_base.bench_allow({"set_id": TBSCI, "allow": "allow.json"})
    (tmp_path / "allow.json").write_text(json.dumps({TBSCI: [{"host": "x.org", "ports": [443]}]}))
    assert vms_base.bench_allow({"set_id": TBSCI, "allow": "allow.json"}) == [
        {"host": "x.org", "ports": [443]}
    ]
    assert vms_base.bench_allow({"set_id": DSWE}) == []


def test_terminal_bench_science_takes_terminal_bench_3s_agent_ready() -> None:
    ours, tb3 = agent_ready(TBSCI, BASE, "animal-reid"), agent_ready("terminal-bench-3", BASE)
    assert (ours.recipe_id, ours.recipe_version, ours.bytes) == (
        "agent_ready.terminal_bench",
        1,
        tb3.bytes,
    )


# ------------------------------------------------------------------ animal-reid's base drift pin


def test_the_animal_reid_pin_overrides_lightglue_with_a_visible_statement() -> None:
    pinned = base_drift_pin(TBSCI, "animal-reid", ENV_DOCKERFILE)
    assert INSTALL not in pinned
    lines = pinned.splitlines()
    statement = next(line for line in lines if "drift-pins.txt" in line)
    assert statement.startswith("RUN set -eux; mkdir -p /etc/chutes; printf ")
    assert f"'{LIGHTGLUE}' > /etc/chutes/drift-overrides.txt" in statement
    assert "'chutes drift pin: uv installs /app/requirements.txt with --override" in statement
    assert statement.endswith("; set 2026-12-02' >> /etc/chutes/drift-pins.txt")
    assert (
        "    && uv pip install --python /opt/venv/bin/python --no-cache --override "
        "/etc/chutes/drift-overrides.txt -r /app/requirements.txt"
    ) in lines
    # the override reaches the build's own install, then the agent's (after it, so only once).
    assert lines.index("ENV UV_OVERRIDE=/etc/chutes/drift-overrides.txt") > lines.index(
        "RUN uv venv /opt/venv --python /usr/local/bin/python \\"
    )
    # Only the pinned text changes.
    assert pinned.replace(recipes.BASE_DRIFT_PINS[(TBSCI, "animal-reid")][1], INSTALL) == (
        ENV_DOCKERFILE
    )


def test_the_pin_applies_to_its_task_only_and_needs_its_text_once() -> None:
    assert base_drift_pin(TBSCI, "other-task", ENV_DOCKERFILE) == ENV_DOCKERFILE
    assert base_drift_pin("terminal-bench-3", "animal-reid", ENV_DOCKERFILE) == ENV_DOCKERFILE
    assert list(recipes.BASE_DRIFT_PINS) == [(TBSCI, "animal-reid")]
    for text in ("FROM python:3.11-slim\n", ENV_DOCKERFILE + INSTALL):
        with pytest.raises(ValueError, match="once"):
            base_drift_pin(TBSCI, "animal-reid", text)


def _nested_repo(tmp_path: Path, dockerfile: str) -> tuple[str, str, dict[str, Path]]:
    root = tmp_path / "upstream"
    tasks = {}
    for task_id, relative in (("animal-reid", "life/ecology"), ("plain-task", "earth/geo")):
        task = root / "tasks" / relative / task_id
        for sub in ("environment", "tests", "solution"):
            (task / sub).mkdir(parents=True)
        (task / "task.toml").write_text(
            '[verifier]\nenvironment_mode = "separate"\ntimeout_sec = 600.0\n'
            '[verifier.environment]\nnetwork_mode = "no-network"\n'
            "[agent]\ntimeout_sec = 3600.0\n[environment]\ncpus = 2\n"
        )
        (task / "instruction.md").write_text("Do the science.\n")
        (task / "environment" / "Dockerfile").write_text(
            dockerfile if task_id == "animal-reid" else ENV_DOCKERFILE
        )
        (task / "environment" / "requirements.txt").write_text(f"{LIGHTGLUE}\n")
        (task / "tests" / "Dockerfile").write_text("FROM python:3.11-slim\nCOPY . /tests/\n")
        (task / "tests" / "test.sh").write_text("#!/bin/bash\n" + "echo grading\n" * 30)
        (task / "solution" / "solve.sh").write_text("#!/bin/bash\ntrue\n")
        tasks[task_id] = task
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "tasks"],
    ):
        subprocess.run(cmd, cwd=root, env=env, check=True, capture_output=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()
    return f"file://{root}", commit, tasks


def _batch(tmp_path: Path, url: str, commit: str, tasks: dict[str, Path], ids: list[str]):
    cand = {
        "schema": CANDIDATE_SCHEMA,
        "sets": [
            {
                "set_id": TBSCI,
                "harness": "harbor",
                "grading_mode": "separate_verifier",
                "source": {"kind": "git", "repository": url, "commit": commit, "path": "tasks"},
                "recommended_allow": [],
                "tasks": [
                    {
                        "task_id": task_id,
                        "path": f"tasks/{task_id}",  # the leaf; the fetch finds the nested path
                        "tree_sha256": tree_sha256(task),
                        "tests_tree_sha256": tree_sha256(task / "tests"),
                        "docker_image": None,
                        "images": {"agent_ready": None, "grader_ready": None},
                    }
                    for task_id, task in tasks.items()
                ],
            }
        ],
    }
    return BatchSpec(
        batch="b1",
        set_id=TBSCI,
        tasks=ids,
        variants=list(batch.SET_VARIANTS[TBSCI]),
        catalog=cand,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=FakeRegistry().fetch,
        mirror="198.51.100.10:5002",
        clock=lambda: "2026-12-02T00:00:00Z",
    )


def test_a_batch_builds_the_pinned_base_the_tb_overlay_and_the_verifier(tmp_path) -> None:
    url, commit, tasks = _nested_repo(tmp_path, ENV_DOCKERFILE)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_batch(tmp_path, url, commit, tasks, ["animal-reid", "plain-task"]), ex)
    assert [(o.task_id, o.variant, o.status) for o in outcomes] == [
        (task_id, variant, "built")
        for task_id in ("animal-reid", "plain-task")
        for variant in ("base", "agent_ready", "grader_ready")
    ], [o.message for o in outcomes]
    reid_base, reid_overlay, reid_verifier, plain_base, _, _ = ex.containerfiles
    assert "--override /etc/chutes/drift-overrides.txt" in reid_base
    assert "chutes drift pin: uv installs /app/requirements.txt" in reid_base
    assert reid_base.startswith("FROM python@sha256:")
    assert "drift" not in plain_base and INSTALL in plain_base
    assert "tmux" in reid_overlay and reid_overlay.startswith(
        f"FROM sandbox/tasks/{TBSCI}/animal-reid/base@sha256:"
    )
    assert reid_verifier.startswith("FROM python@sha256:") and "COPY . /tests/" in reid_verifier
    records = {(o.task_id, o.variant): json.loads(Path(o.record).read_text()) for o in outcomes}
    assert [records[("animal-reid", v)]["tests_included"] for v in batch.SET_VARIANTS[TBSCI]] == [
        False,
        False,
        True,
    ]
    # The pinned definition is the base recipe's input, so the records tell the two bases apart.
    assert (
        records[("animal-reid", "base")]["recipe_sha256"]
        != records[("plain-task", "base")]["recipe_sha256"]
    )


def test_a_task_whose_dockerfile_lost_the_pinned_text_is_refused(tmp_path) -> None:
    url, commit, tasks = _nested_repo(tmp_path, ENV_DOCKERFILE.replace(" --no-cache", ""))
    outcomes = run_batch(_batch(tmp_path, url, commit, tasks, ["animal-reid"]), FakeBuildExecutor())
    assert [(o.variant, o.status) for o in outcomes] == [
        ("base", "refused"),
        ("agent_ready", "refused"),
        ("grader_ready", "refused"),
    ]
    assert "not in the Dockerfile once" in outcomes[0].message


# ------------------------------------------------------------------ the reviewed facts and notes


def test_deepswes_facts_are_four_storage_tasks_and_eicrud_open_files() -> None:
    facts = {f["match"]["task_id"]: f for f in _facts() if f["set_id"] == DSWE}
    assert {t: f["reason"] for t, f in facts.items()} == {
        "boa-hierarchical-evaluation-cancellation": "image_too_large",
        "goreleaser-retry-publish-auditing": "image_too_large",
        "kgateway-consistent-hash-policy": "image_too_large",
        "prometheus-transactional-reload-status": "image_too_large",
        "eicrud-keyset-pagination-cursor": "sandbox_restriction",
    }
    eicrud = facts["eicrud-keyset-pagination-cursor"]
    assert eicrud["detail"].startswith("open files:") and "verifier re-runs" in eicrud["source"]
    assert all(len(f["detail"]) <= 256 for f in facts.values())


def test_terminal_bench_sciences_facts_and_no_drift_fact_for_the_pinned_task() -> None:
    facts = [f for f in _facts() if f["set_id"] == TBSCI]
    by_reason: dict[str, set[str]] = {}
    for fact in facts:
        by_reason.setdefault(fact["reason"], set()).add(fact["match"]["task_id"])
    assert by_reason == {
        "multi_container": {
            "inverse-lithography",
            "longitudinal-clinical-agent",
            "noisy-blackbox-optimization",
            "protein-active-learning",
            "tamp-skill-planning",
        },
        "image_too_large": {
            "finite-free-stam",
            "gen-turan-paths",
            "onsager-ising-lean",
            "regularized-game-proof",
            "cmb-cross-inference",
            "animal-reid",
        },
        "sandbox_restriction": {"masked-spherical-remap"},
    }
    assert len(facts) == 12 and all(len(f["detail"]) <= 256 for f in facts)


@pytest.mark.parametrize("set_id", [DSWE, TBSCI])
def test_both_set_notes_fit_their_caps(set_id: str) -> None:
    notes = generate.load_set_notes(EXCLUSIONS, hashlib.sha256(EXCLUSIONS.read_bytes()).hexdigest())
    assert 0 < len(notes[set_id]) <= generate.set_note_max(set_id)
    if set_id == TBSCI:
        # animal-reid is not listed (image_too_large), so the note states no drift pin for it;
        # the clause returns when a resource class can host it.
        assert "animal-reid" not in notes[set_id]
        assert "built from v0.1.0's sources" in notes[set_id]
    else:
        assert "open files" in notes[set_id]


# ------------------------------------------------------------------ the fetched input on the list


def _tree(root: Path, pin_line: str) -> Path:
    data = b"lon,lat\n" + b"7.9,46.5\n" * 60
    tasks = root / "tasks"
    for task_id, relative in (("leaf-a", "earth/geo"), ("leaf-b", "life/bio")):
        task = tasks / relative / task_id
        (task / "environment").mkdir(parents=True)
        (task / "tests").mkdir()
        (task / "task.toml").write_text('[verifier]\nenvironment_mode = "separate"\n')
        (task / "environment" / "Dockerfile").write_text("FROM python:3.12-slim\n")
        (task / "tests" / "outlines.geojson").write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (tasks / "earth/geo/leaf-a/environment/data.sha256").write_text(pin_line.format(digest=digest))
    return tasks


def test_a_reviewed_fetched_input_is_listed_by_its_pinned_sha256(tmp_path, monkeypatch) -> None:
    tasks = _tree(tmp_path, "{digest}  outlines.geojson\n" + "0" * 64 + "  other.tif\n")
    monkeypatch.setattr(bench_tbsci, "EXPECTED_TASKS", 2)
    monkeypatch.setattr(
        bench_tbsci,
        "FETCHED_AT_BUILD",
        {
            "leaf-a": ("environment/data.sha256", "outlines.geojson", "/root/data/o.geojson"),
            "not-here": ("environment/data.sha256", "x", "/x"),  # absent from the tree: skipped
        },
    )
    files, _ = bench_tbsci.build(tasks)
    (entry,) = json.loads(files["leak-exceptions.json"])["sets"][0]["entries"]
    assert entry["task_id"] == "leaf-a" and "environment_path" not in entry
    assert entry["fetched"] == {
        "pin_file": "environment/data.sha256",
        "name": "outlines.geojson",
        "image_path": "/root/data/o.geojson",
    }
    assert entry["tests_paths"] == ["tests/outlines.geojson"]
    assert (
        entry["sha256"]
        == hashlib.sha256(
            (tasks / "earth/geo/leaf-a/tests/outlines.geojson").read_bytes()
        ).hexdigest()
    )


@pytest.mark.parametrize(
    "pin_line", ["{digest}  renamed.geojson\n", "0000  outlines.geojson\n", ""]
)
def test_a_fetched_input_not_pinned_or_not_a_tests_file_is_refused(
    tmp_path, monkeypatch, pin_line
) -> None:
    tasks = _tree(tmp_path, pin_line)
    monkeypatch.setattr(bench_tbsci, "EXPECTED_TASKS", 2)
    monkeypatch.setattr(
        bench_tbsci,
        "FETCHED_AT_BUILD",
        {"leaf-a": ("environment/data.sha256", "outlines.geojson", "/root/data/o.geojson")},
    )
    with pytest.raises(bench_tbsci.DataError, match="leaf-a"):
        bench_tbsci.build(tasks)
