"""The added sets, wired into the base list, the builder and the facts file.

SWE-bench Multilingual (git, patch_transfer), NL2Repo-Bench and AutomationBench (generated sources; patch
transfer and shared), CWE-bench v2 (generated, shared), DeepSWE v1.1 and Terminal-Bench-Science 0.1 (git,
separate_verifier). The recipes' own behaviour is in test_recipes_swml.py, test_bench_nl2repo.py,
test_bench_automationbench.py, test_bench_cwebench.py, test_bench_deepswe.py, test_bench_tbsci.py and
test_bench_int2.py; these tests cover only the wiring between them and the catalog and builder."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
from chutes_sandboxes_builder import batch
from chutes_sandboxes_builder.batch import BuildRefused
from chutes_sandboxes_builder.recipes import Overlay, agent_ready, grader_ready, nl2repo
from chutes_sandboxes_builder.recipes import swebench_multilingual as swml

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(
        f"bench_wiring_{name}", ROOT / f"catalog/{name}.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


generate = _load("generate")
vms_base = _load("vms_base")

BENCH = (
    "swebench-multilingual",
    "nl2repo-bench",
    "automationbench-public",
    "cwe-bench-2",
    "deepswe-1-1",
    "terminal-bench-science",
)
# The sets whose agent_ready is SWE-bench Verified's plain tmux overlay (Terminal-Bench-Science takes
# Terminal-Bench's overlay, test_bench_int2).
PLAIN = BENCH[:5]
BASE = "sandbox/tasks/x/y/base@sha256:" + "1" * 64


def _base_list() -> dict:
    return json.loads((ROOT / "catalog/sets.vms-base.json").read_text())


def test_the_base_list_carries_the_bench_sets_last_with_their_sources() -> None:
    sets = _base_list()["sets"]
    assert [s["set_id"] for s in sets[-6:]] == list(BENCH)
    by_id = {s["set_id"]: s for s in sets}
    swml_set = by_id["swebench-multilingual"]
    assert swml_set["grading"]["mode"] == "patch_transfer"
    assert swml_set["source"]["kind"] == "git"
    assert swml_set["source"]["pin"] == "19fb29e2b4d1e24615f620541b1a91461c00f5c5"
    assert swml_set["source"]["path"] == "datasets/swebench_multilingual"
    assert by_id["nl2repo-bench"]["grading"]["mode"] == "patch_transfer"
    assert by_id["automationbench-public"]["grading"]["mode"] == "shared"
    assert by_id["cwe-bench-2"]["grading"]["mode"] == "shared"
    assert by_id["deepswe-1-1"]["grading"]["mode"] == "separate_verifier"
    assert by_id["terminal-bench-science"]["grading"]["mode"] == "separate_verifier"
    for set_id in BENCH:
        # Terminal-Bench-Science's R is the allow list of its reference-solution runs
        # (test_bench_int2); every other is [].
        if set_id != "terminal-bench-science":
            assert by_id[set_id]["recommended_allow"] == []
        assert by_id[set_id]["grading_hosts"] == []
        assert by_id[set_id]["harness_version"] == "0.25.0"


@pytest.mark.parametrize("set_id", ["nl2repo-bench", "automationbench-public", "cwe-bench-2"])
def test_a_generated_sets_pin_is_its_committed_archive_digest(set_id: str) -> None:
    item = {s["set_id"]: s for s in _base_list()["sets"]}[set_id]
    manifest = json.loads((ROOT / "catalog/bench" / set_id / "generated.json").read_text())
    assert item["source"]["kind"] == "generated"
    assert item["source"]["pin"] == manifest["archive_sha256"]
    assert item["source"]["path"] == "tasks"
    module = manifest["generated"]["generator"]["module"]
    assert item["source"]["name"] == f"chutes-sandboxes:{module}"
    spec = {s["set_id"]: s for s in vms_base.BENCH_SETS}[set_id]
    assert spec["pin"] == manifest["archive_sha256"]


@pytest.mark.parametrize("set_id", PLAIN)
def test_agent_ready_is_swebench_verifieds_plain_tmux_overlay(set_id: str) -> None:
    ours = agent_ready(set_id, BASE)
    verified = agent_ready("swebench-verified", BASE)
    assert (ours.recipe_id, ours.recipe_version, ours.bytes) == (
        verified.recipe_id,
        verified.recipe_version,
        verified.bytes,
    )


def test_grader_ready_dispatches_to_the_sets_own_recipes() -> None:
    plan = swml.Plan()
    overlay = grader_ready("swebench-multilingual", BASE, prefetch=plan)
    assert isinstance(overlay, Overlay)
    assert overlay.bytes == swml.grader_ready(BASE, plan).bytes
    wheels = nl2repo.Wheelhouse(
        ("setuptools==81.0.0 --hash=sha256:" + "a" * 64, "wheel==0.48.0 --hash=sha256:" + "b" * 64),
        (),
    )
    overlay = grader_ready("nl2repo-bench", BASE, prefetch=wheels)
    assert overlay.bytes == nl2repo.grader_ready(BASE, wheels).bytes
    with pytest.raises(ValueError):
        grader_ready("swebench-multilingual", BASE)  # no plan
    with pytest.raises(ValueError):
        grader_ready("nl2repo-bench", BASE)  # no requirements
    with pytest.raises(ValueError):
        grader_ready("automationbench-public", BASE)  # a shared set has no grader


def _swml_task(tmp_path: Path, from_line: str) -> Path:
    task = tmp_path / "axios__axios-5316"
    (task / "environment").mkdir(parents=True)
    (task / "environment" / "Dockerfile").write_text(f"{from_line}\nWORKDIR /testbed\n")
    return task


def _images(tmp_path: Path) -> Path:
    digest = "sha256:" + "a" * 64
    doc = {
        "tasks": {
            "axios__axios-5316": {
                "dockerfile_from": "swebench/sweb.eval.x86_64.axios_1776_axios-5316:latest",
                "digest": digest,
                "reference": f"swebench/sweb.eval.x86_64.axios_1776_axios-5316@{digest}",
            }
        }
    }
    path = tmp_path / "images.json"
    path.write_text(json.dumps(doc))
    return path


def test_a_multilingual_base_is_pinned_to_the_recorded_digest(tmp_path: Path) -> None:
    task = _swml_task(tmp_path, "FROM swebench/sweb.eval.x86_64.axios_1776_axios-5316:latest")
    text, context = batch.swml_base_definition(task, "axios__axios-5316", _images(tmp_path))
    assert text.splitlines()[0] == (
        "FROM swebench/sweb.eval.x86_64.axios_1776_axios-5316@sha256:" + "a" * 64
    )
    assert context == task / "environment"


def test_a_multilingual_base_refuses_another_from_or_an_unknown_task(tmp_path: Path) -> None:
    task = _swml_task(tmp_path, "FROM swebench/sweb.eval.x86_64.other:latest")
    with pytest.raises(BuildRefused):
        batch.swml_base_definition(task, "axios__axios-5316", _images(tmp_path))
    with pytest.raises(BuildRefused):
        batch.swml_base_definition(task, "not-a-task", _images(tmp_path))


def test_the_committed_image_table_pins_every_task_by_digest() -> None:
    doc = json.loads(batch.SWML_IMAGES_PATH.read_text())
    assert len(doc["tasks"]) == 300
    for task_id, entry in doc["tasks"].items():
        assert entry["reference"].endswith("@" + entry["digest"]), task_id
        assert entry["dockerfile_from"].endswith(":latest"), task_id


def test_the_multilingual_leak_index_holds_the_test_patch(tmp_path: Path) -> None:
    task = tmp_path / "t"
    (task / "tests").mkdir(parents=True)
    (task / "tests" / "config.json").write_text(json.dumps({"test_patch": "diff --git a/x b/x\n"}))
    index = batch.tests_index("swebench-multilingual", task)
    assert index.test_patch == b"diff --git a/x b/x\n"
    (task / "tests" / "config.json").write_text(json.dumps({}))
    with pytest.raises(BuildRefused):
        batch.tests_index("swebench-multilingual", task)


def test_the_facts_file_carries_the_new_sets_notes_fields_and_facts() -> None:
    path = ROOT / "catalog/exclusions.json"
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    facts = generate.load_exclusions(path, sha)
    by_set: dict[str, list[str]] = {}
    for fact in facts:
        by_set.setdefault(fact["set_id"], []).append(str(fact["match"].get("task_id")))
    assert len(by_set["swebench-multilingual"]) == 6
    assert len(by_set["nl2repo-bench"]) == 27
    # CWE-bench: 5 facts from its reference-solution runs and 9 sandbox_restriction facts from
    # its console admission.
    assert len(by_set["cwe-bench-2"]) == 14
    assert len(by_set["deepswe-1-1"]) == 5
    assert len(by_set["terminal-bench-science"]) == 12
    assert "automationbench-public" not in by_set  # every task passed its self-check
    notes = generate.load_set_notes(path, sha)
    for set_id in BENCH:
        assert notes[set_id]
    fields = generate.load_set_fields(path, sha)
    assert fields["nl2repo-bench"]["headline"] == "mean_reward"
    assert [label["label"] for label in fields["automationbench-public"]["labels"]] == [
        "fixed_clock"
    ]


def test_the_reviewed_grading_networks_name_excluded_tasks_only() -> None:
    path = ROOT / "catalog/exclusions.json"
    facts = generate.load_exclusions(path, hashlib.sha256(path.read_bytes()).hexdigest())
    needs = {
        (f["set_id"], f["match"]["task_id"])
        for f in facts
        if f["reason"] == "grading_needs_network"
    }
    doc = json.loads((ROOT / "catalog/bench/grading-network.json").read_text())
    for entry in doc["entries"]:
        assert (entry["set_id"], entry["task_id"]) in needs
        assert entry["label"] == "online_grading"
        assert all(rule["ports"] for rule in entry["hosts"])


def test_automationbench_runs_only_with_its_function_calling_agent() -> None:
    path = ROOT / "catalog/exclusions.json"
    fields = generate.load_set_fields(path, hashlib.sha256(path.read_bytes()).hexdigest())
    assert fields["automationbench-public"]["agents"] == ["automationbench-api"]
    assert "agents" not in fields["nl2repo-bench"]


@pytest.mark.parametrize(
    "agents",
    [[], ["Bad"], ["a", "a"], ["a"] * 9, "automationbench-api", [1]],
)
def test_a_set_agents_field_is_checked(agents) -> None:
    from chutes_sandboxes.catalog import CatalogError, check_set_fields

    with pytest.raises(CatalogError, match="agents"):
        check_set_fields("set", {"agents": agents})
    check_set_fields("set", {"agents": ["automationbench-api", "terminus-2"]})


@pytest.mark.parametrize("set_id", ["swebench-verified", "swebench-multilingual"])
def test_the_trusted_side_searches_the_test_patch_as_the_builder_does(tmp_path, set_id) -> None:
    """The trusted side's leak index for SWE-bench Multilingual carries config.json's test_patch
    text, as the builder's does, and refuses a task without one."""
    from chutes_sandboxes_builder import trusted

    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "config.json").write_text(json.dumps({"test_patch": "diff --git a/t b/t\n+secret\n"}))
    index = trusted._harbor_tests_index(set_id, tests)
    assert index.test_patch == b"diff --git a/t b/t\n+secret\n"
    assert index.test_patch == batch.tests_index(set_id, tmp_path).test_patch
    (tests / "config.json").write_text(json.dumps({}))
    with pytest.raises(trusted.ArtifactRefused, match="test_patch"):
        trusted._harbor_tests_index(set_id, tests)
