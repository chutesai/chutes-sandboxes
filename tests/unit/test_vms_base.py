"""The vms base list (``catalog/sets.vms-base.json``), the seven set shells
the vms content is generated from: dev's five sets' metadata (no task, exclusion or evidence of
dev's) and SWE-bench Pro V2 and Terminal-Bench 2.1, pinned by commit."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys

import pytest

from chutes_sandboxes.catalog import (
    CATALOG_PATH,
    PATCH_TRANSFER_LABEL,
    SEPARATE_VERIFIER_LABEL,
    SHARED_LABEL,
    load_catalog,
    validate_catalog,
)
from tests.conftest import REPO_ROOT

BASE = REPO_ROOT / "catalog/sets.vms-base.json"
_spec = importlib.util.spec_from_file_location("vms_base", REPO_ROOT / "catalog/vms_base.py")
vms_base = importlib.util.module_from_spec(_spec)
sys.modules["vms_base"] = vms_base
_spec.loader.exec_module(vms_base)


@pytest.fixture
def base() -> dict:
    return json.loads(BASE.read_text())


def test_the_committed_base_list_is_the_tools_output_for_its_inputs(tmp_path, base) -> None:
    sha = hashlib.sha256(CATALOG_PATH.read_bytes()).hexdigest()
    out = tmp_path / "base.json"
    code = vms_base.main(
        [
            "--task-list",
            str(CATALOG_PATH),
            "--task-list-sha256",
            sha,
            "--reviewed-at",
            base["reviewed_at"],
            "--source-commit",
            base["source_commit"],
            "--out",
            str(out),
        ]
    )
    assert code == 0 and out.read_bytes() == BASE.read_bytes()
    validate_catalog(base)


def test_seven_sets_dev_metadata_only_and_nothing_decided(base) -> None:
    dev = {item["set_id"]: item for item in load_catalog()["sets"]}
    ids = [item["set_id"] for item in base["sets"]]
    assert ids == [
        *vms_base.DEV_SETS,
        "swebench-pro-v2",
        "terminal-bench-2-1",
        "terminal-bench-3",
        "terminal-bench-4",
        "terminal-bench-4-1",
        "swebench-multilingual",
        "nl2repo-bench",
        "automationbench-public",
        "cwe-bench-2",
        "deepswe-1-1",
        "terminal-bench-science",
    ]
    for item in base["sets"]:
        assert item["status"] == "in_progress"
        assert item["tasks"] == [] and item["excluded_tasks"] == []
        assert item["excluded"] == {"multi_step": None, "separate_verifier": None, "other": 0}
        assert "build_source" not in item
        if item["set_id"] in dev:
            committed = dev[item["set_id"]]
            for key in ("harness", "harness_version", "grading", "pass_threshold_micros"):
                assert item[key] == committed[key], key
            assert item["recommended_allow"] == committed["recommended_allow"]
            assert item["grading_hosts"] == committed["grading_hosts"]
            for key in ("kind", "name", "pin", "path"):
                assert item["source"].get(key) == committed["source"].get(key), key
            assert "no dev evidence" in item["source"]["note"]
    text = BASE.read_text()
    for item in load_catalog()["sets"]:  # nothing of dev's records or evidence carried over
        for task in item["tasks"]:
            for image in (task["image"], task["grader_image"]):
                if image and image.get("build_record_sha256"):
                    assert image["build_record_sha256"] not in text


def test_the_new_sets_are_pinned_by_commit_with_their_protocol(base) -> None:
    by_id = {item["set_id"]: item for item in base["sets"]}
    pro, tb21 = by_id["swebench-pro-v2"], by_id["terminal-bench-2-1"]
    assert pro["source"]["name"] == "https://github.com/scaleapi/SWE-bench_Pro-os.git"
    assert pro["source"]["pin"] == "66f92766bba642462d4bbe5479e83f91f9211862"
    assert pro["source"]["path"] == "v2/tasks"
    assert pro["grading"] == {"mode": "patch_transfer", "label": PATCH_TRANSFER_LABEL}
    assert pro["recommended_allow"] == [] and pro["grading_hosts"] == []
    assert tb21["source"]["name"] == "https://github.com/harbor-framework/terminal-bench-2-1.git"
    assert tb21["source"]["pin"] == "7131e4375048a0e408a8fb404b5f499d726b695b"
    assert tb21["source"]["path"] == "tasks"
    assert tb21["grading"] == {"mode": "shared", "label": SHARED_LABEL}
    r1 = by_id["terminal-bench-2"]["recommended_allow"]
    assert len(r1) == 25 and tb21["recommended_allow"] == r1 and tb21["grading_hosts"] == r1
    for item in (pro, tb21):
        assert item["harness"] == "harbor" and item["harness_version"] == "0.25.0"
        assert item["pass_threshold_micros"] == 1_000_000
    assert "MIT" in pro["source"]["note"] and "Apache-2.0" in tb21["source"]["note"]


def test_the_terminal_bench_3_4_sets_are_pinned_separate_verifier_sets(base) -> None:
    """Terminal-Bench 3.0, 4.0 and 4.1: one repository at three release commits, every task a
    separate verifier, on Terminal-Bench 2's allow list until the candidate's allow file gives each
    set its own list; nothing else of the base changes."""
    by_id = {item["set_id"]: item for item in base["sets"]}
    r1 = by_id["terminal-bench-2"]["recommended_allow"]
    pins = {
        "terminal-bench-3": ("2b0442c3c583b710ca8da14c8e601b99f2f1f244", "Terminal-Bench 3.0"),
        "terminal-bench-4": ("452bf305c6daa62fc59061d22133a7cbc7c1572e", "Terminal-Bench 4.0"),
        "terminal-bench-4-1": ("4070d6cef56a7d20cb5dc98d5e10ada88a6b9440", "Terminal-Bench 4.1"),
    }
    for set_id, (pin, name) in pins.items():
        item = by_id[set_id]
        assert item["source"] == {
            "kind": "git",
            "name": "https://github.com/harbor-framework/terminal-bench.git",
            "pin": pin,
            "path": "tasks",
            "note": item["source"]["note"],
        }
        assert item["source"]["note"].startswith(name) and "Apache-2.0" in item["source"]["note"]
        assert item["grading"] == {"mode": "separate_verifier", "label": SEPARATE_VERIFIER_LABEL}
        assert item["recommended_allow"] == r1 and item["grading_hosts"] == r1
        assert item["harness"] == "harbor" and item["harness_version"] == "0.25.0"
        assert item["pass_threshold_micros"] == 1_000_000


def test_the_tool_refuses_a_list_that_is_not_dev_s_or_bad_inputs(tmp_path) -> None:
    committed = load_catalog()
    kwargs = dict(reviewed_at="2026-11-05T20:00:00Z", source_commit="b" * 40)
    other = copy.deepcopy(committed)
    other["sets"] = other["sets"][:1]
    with pytest.raises(vms_base.BaseListError, match="dev sets"):
        vms_base.base_list(other, **kwargs)
    with pytest.raises(vms_base.BaseListError, match="reviewed-at"):
        vms_base.base_list(committed, reviewed_at="2026-11-05", source_commit="b" * 40)
    with pytest.raises(vms_base.BaseListError, match="source-commit"):
        vms_base.base_list(committed, reviewed_at=kwargs["reviewed_at"], source_commit="b")
    code = vms_base.main(
        [
            "--task-list",
            str(CATALOG_PATH),
            "--task-list-sha256",
            "0" * 64,
            "--reviewed-at",
            kwargs["reviewed_at"],
            "--source-commit",
            kwargs["source_commit"],
            "--out",
            str(tmp_path / "x.json"),
        ]
    )
    assert code == 1 and not (tmp_path / "x.json").exists()
