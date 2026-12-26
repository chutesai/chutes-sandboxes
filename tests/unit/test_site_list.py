"""``catalog/site_list.py`` and the vms site's task list ``catalog/sets.vms.json``.

The committed site list is reproduced byte for byte from the committed task list and the site's
build records (``catalog/vms-records/``); it names only those records' images, carries no evidence
of another stack, passes this package's catalog checks, and decides every task of each committed set
once. Each refusal of the tool is exercised on a copy of the inputs.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from chutes_sandboxes import egress_plan
from chutes_sandboxes.catalog import validate_catalog
from tests.conftest import REPO_ROOT


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / f"catalog/{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


site = _load("site_list")

TASK_LIST = REPO_ROOT / "catalog/sets.json"
SITE_LIST = REPO_ROOT / "catalog/sets.vms.json"
RECORDS = REPO_ROOT / "catalog/vms-records"
MIRROR = "10.80.0.10:5002"
BUILDER_VM = "aff-sbx-tb-1"
BUILDER_COMMIT = "391984cabe04aa0bfacf270c40f09e11f490c139"
REVIEWED_AT = "2026-11-01T14:30:00Z"
SOURCE_COMMIT = "391984cabe04aa0bfacf270c40f09e11f490c139"
# dev's pytest-dev__pytest-7205 agent_ready record (built on a dev builder VM), the
# record the committed list names for that task. It names the same
# mirror address, pin, path and tree as the site's record, so only provenance tells them apart.
DEV_RECORD = {
    "builder": {
        "chutes_sandboxes_commit": "a201437efd4ab730f987a87a9e10bc4b650b95af",
        "ended_at": "2026-10-14T21:41:45Z",
        "started_at": "2026-10-14T21:39:23Z",
        "vm": "aff-sbx-tb-42",
    },
    "image": {
        "config_digest": "sha256:01149f9d1bf1c00f43ff198d70ba486a63cd39308761d56db297615ab7ee22ac",
        "manifest_digest": "sha256:fced9f46b2e7a5320d3fe68b92cf5189d874b6ff5ece25c98722815e193b2bee",
        "mirror": "10.80.0.10:5002",
        "platform": "linux/amd64",
        "repository": "sandbox/tasks/swebench-verified/pytest-dev__pytest-7205/agent_ready",
        "uncompressed_bytes": 2776830464,
    },
    "recipe_sha256": "44c669dd7582fca0382b0adee7c3e93c91d13b65f3c5241e2b84d83422a94710",
    "schema": "chutes.sandbox-build-record.v1",
    "set_id": "swebench-verified",
    "source": {
        "commit": "86723674f04e4209ac479d0fb75d9d9f44b4377e",
        "path": "datasets/swebench-verified/pytest-dev__pytest-7205",
        "repository": "https://github.com/laude-institute/harbor-datasets.git",
        "tree_sha256": "b4a0bd71157a1085ecea43432d554f3c123d4586bf0b7d99aa80af8410938ff8",
    },
    "task_id": "pytest-dev__pytest-7205",
    "tests_included": False,
    "variant": "agent_ready",
}
DEV_RECORD_NAME = "pytest-dev__pytest-7205.agent_ready.record.json"
SETS = {
    "terminal-bench-2": [
        "regex-log",
        "log-summary-date-ranges",
        "openssl-selfsigned-cert",
        "sqlite-db-truncate",
    ],
    "swebench-verified": ["pytest-dev__pytest-6202", "pytest-dev__pytest-7205"],
}
PLATFORM_FIXTURE = REPO_ROOT / "tests/fixtures/shared/sandbox_egress_plan_v1.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _argv(out: Path, records: list[Path] | None = None, sets: dict | None = None) -> list[str]:
    argv = ["--task-list", str(TASK_LIST), "--task-list-sha256", _sha(TASK_LIST)]
    for path in records or [RECORDS / "terminal-bench-2", RECORDS / "swebench-verified"]:
        argv += ["--records", str(path)]
    for set_id, tasks in (sets or SETS).items():
        argv += ["--set", f"{set_id}={','.join(tasks)}"]
    argv += ["--mirror", MIRROR, "--builder-vm", BUILDER_VM, "--builder-commit", BUILDER_COMMIT]
    argv += ["--reviewed-at", REVIEWED_AT, "--source-commit", SOURCE_COMMIT]
    return argv + ["--out", str(out)]


def _copy_records(tmp_path: Path) -> Path:
    dest = tmp_path / "records"
    for path in sorted(RECORDS.glob("*/*.record.json")):
        (dest / path.parent.name).mkdir(parents=True, exist_ok=True)
        (dest / path.parent.name / path.name).write_bytes(path.read_bytes())
    return dest


def _record_dirs(root: Path) -> list[Path]:
    return [root / "terminal-bench-2", root / "swebench-verified"]


def _committed_records() -> dict[str, dict]:
    out = {}
    for path in sorted(RECORDS.glob("*/*.record.json")):
        record = json.loads(path.read_bytes())
        out[site.build_record_sha256(record)] = record
    return out


def test_the_committed_site_list_is_reproduced_byte_for_byte(tmp_path, capsys):
    out = tmp_path / "sets.vms.json"
    assert site.main(_argv(out)) == 0
    assert out.read_bytes() == SITE_LIST.read_bytes()
    assert capsys.readouterr().out == f"ok {_sha(SITE_LIST)} {out}\n"


def test_the_site_list_names_only_site_records_and_carries_no_other_evidence():
    doc = json.loads(SITE_LIST.read_text())
    committed = json.loads(TASK_LIST.read_text())
    records = _committed_records()
    fixture = json.loads(PLATFORM_FIXTURE.read_text())
    validate_catalog(
        doc,
        platform=egress_plan.validate_platform_endpoints(fixture["platform_endpoints"]),
    )
    assert [item["set_id"] for item in doc["sets"]] == ["swebench-verified", "terminal-bench-2"]
    by_id = {item["set_id"]: item for item in committed["sets"]}
    used = set()
    for item in doc["sets"]:
        base = by_id[item["set_id"]]
        assert item["status"] == "in_progress"
        assert [task["task_id"] for task in item["tasks"]] == [
            task["task_id"] for task in base["tasks"] if task["task_id"] in SETS[item["set_id"]]
        ]
        for key in ("harness", "grading", "recommended_allow", "grading_hosts"):
            assert item[key] == base[key]
        base_tasks = {task["task_id"]: task for task in base["tasks"]}
        for task in item["tasks"]:
            assert task["evidence"] is None
            images = [task["image"]] + ([task["grader_image"]] if task["grader_image"] else [])
            assert (task["grader_image"] is not None) == (
                item["grading"]["mode"] == "patch_transfer"
            )
            for image in images:
                record = records[image["build_record_sha256"]]
                used.add(image["build_record_sha256"])
                assert image["repository"] == record["image"]["repository"]
                assert image["manifest_digest"] == record["image"]["manifest_digest"]
                assert record["image"]["mirror"] == MIRROR
            old = base_tasks[task["task_id"]]
            assert task["image"]["build_record_sha256"] != old["image"]["build_record_sha256"]
            assert task["image"]["upstream_reference"] == old["image"]["upstream_reference"]
        # Every task of the committed set exactly once; the committed exclusions unchanged.
        every = [t["task_id"] for t in base["tasks"]] + [
            e["task_id"] for e in base["excluded_tasks"]
        ]
        have = [t["task_id"] for t in item["tasks"]] + [
            e["task_id"] for e in item["excluded_tasks"]
        ]
        assert sorted(have) == sorted(every) and len(set(have)) == len(have)
        assert item["excluded_tasks"][: len(base["excluded_tasks"])] == base["excluded_tasks"]
        added = item["excluded_tasks"][len(base["excluded_tasks"]) :]
        assert {e["reason"] for e in added} == {"not_seeded"}
        assert {e["detail"] for e in added} == {site.SITE_DETAIL}
        assert item["excluded"]["other"] == len(item["excluded_tasks"])
    assert used == set(records)


def test_create_only(tmp_path, capsys):
    out = tmp_path / "sets.vms.json"
    out.write_bytes(b"x")
    assert site.main(_argv(out)) == 1
    assert out.read_bytes() == b"x"
    assert "create-only" in capsys.readouterr().err


def _mutate(tmp_path: Path, name: str, change) -> Path:
    root = _copy_records(tmp_path)
    path = next(root.glob(f"*/{name}"))
    record = json.loads(path.read_bytes())
    change(record)
    path.write_text(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    return root


@pytest.mark.parametrize(
    ("name", "change", "message"),
    [
        (
            "regex-log.agent_ready.record.json",
            lambda r: r["image"].update(mirror="10.80.0.11:5002"),
            "names mirror 10.80.0.11:5002",
        ),
        (
            "regex-log.agent_ready.record.json",
            lambda r: r["source"].update(tree_sha256="0" * 64),
            "not the committed entry's tree",
        ),
        (
            "pytest-dev__pytest-6202.grader_ready.record.json",
            lambda r: r["source"].update(commit="0" * 40),
            "not the set's pin and task path",
        ),
    ],
)
def test_a_record_off_the_pin_mirror_or_tree_is_refused(tmp_path, capsys, name, change, message):
    root = _mutate(tmp_path, name, change)
    out = tmp_path / "out.json"
    assert site.main(_argv(out, _record_dirs(root))) == 1
    assert message in capsys.readouterr().err
    assert not out.exists()


def test_a_missing_grader_record_is_refused(tmp_path, capsys):
    root = _copy_records(tmp_path)
    (root / "swebench-verified/pytest-dev__pytest-7205.grader_ready.record.json").unlink()
    out = tmp_path / "out.json"
    assert site.main(_argv(out, _record_dirs(root))) == 1
    assert "pytest-dev__pytest-7205/grader_ready: no site record" in capsys.readouterr().err
    assert not out.exists()


def test_a_record_for_an_unlisted_task_is_refused(tmp_path, capsys):
    sets = copy.deepcopy(SETS)
    sets["terminal-bench-2"].remove("sqlite-db-truncate")
    out = tmp_path / "out.json"
    assert site.main(_argv(out, sets=sets)) == 1
    assert "terminal-bench-2/sqlite-db-truncate/agent_ready is not for a listed task" in (
        capsys.readouterr().err
    )


@pytest.mark.parametrize(
    ("sets", "message"),
    [
        ({"terminal-bench-2": ["no-such-task"]}, "no-such-task is not a listed task"),
        ({"no-such-set": ["regex-log"]}, "no-such-set is not a set of the committed list"),
    ],
)
def test_a_task_or_set_outside_the_committed_harbor_list_is_refused(
    tmp_path, capsys, sets, message
):
    out = tmp_path / "out.json"
    assert site.main(_argv(out, sets=sets)) == 1
    assert message in capsys.readouterr().err


def test_a_changed_task_list_is_refused_by_its_pin(tmp_path, capsys):
    changed = tmp_path / "sets.json"
    changed.write_bytes(TASK_LIST.read_bytes() + b" ")
    argv = _argv(tmp_path / "out.json")
    argv[argv.index("--task-list") + 1] = str(changed)
    assert site.main(argv) == 1
    assert "refused" in capsys.readouterr().err


def test_the_dev_record_is_the_committed_lists_record():
    committed = json.loads(TASK_LIST.read_text())
    (swe,) = [item for item in committed["sets"] if item["set_id"] == "swebench-verified"]
    (task,) = [task for task in swe["tasks"] if task["task_id"] == "pytest-dev__pytest-7205"]
    assert site.build_record_sha256(DEV_RECORD) == task["image"]["build_record_sha256"]
    shas = site.committed_record_shas(committed)
    assert site.build_record_sha256(DEV_RECORD) in shas
    # Both identities of every committed entry, and nothing else (the runner's record is not a
    # task record).
    named = {
        image["build_record_sha256"]
        for item in committed["sets"]
        for entry in item["tasks"]
        for image in (entry["image"], entry["grader_image"])
        if image is not None and image["build_record_sha256"] is not None
    }
    assert task["grader_image"]["build_record_sha256"] in shas
    assert shas == named


def test_a_committed_record_is_refused_in_place_of_a_site_record(tmp_path, capsys):
    """dev's record passes the pin, path, mirror and tree checks; it refuses
    because the committed list names it."""
    root = _copy_records(tmp_path)
    (root / "swebench-verified" / DEV_RECORD_NAME).write_text(
        json.dumps(DEV_RECORD, sort_keys=True, separators=(",", ":")) + "\n"
    )
    out = tmp_path / "out.json"
    assert site.main(_argv(out, _record_dirs(root))) == 1
    err = capsys.readouterr().err
    assert "swebench-verified/pytest-dev__pytest-7205/agent_ready: the record is one the" in err
    assert "committed list names" in err
    assert not out.exists()


def test_a_committed_record_is_refused_whatever_builder_is_named():
    """The committed-record check does not depend on the builder arguments: with dev's own
    builder named, dev's record still refuses."""
    committed = site.committed_record_shas(json.loads(TASK_LIST.read_text()))
    sha = site.build_record_sha256(DEV_RECORD)
    key = ("swebench-verified", "pytest-dev__pytest-7205", "agent_ready")
    builder = DEV_RECORD["builder"]
    with pytest.raises(site.SiteListError, match="the record is one the committed list names"):
        site.check_provenance(
            {key: (DEV_RECORD, sha)}, committed, builder["vm"], builder["chutes_sandboxes_commit"]
        )


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (
            lambda r: r["builder"].update(vm="aff-sbx-tb-2"),
            "the record's builder is aff-sbx-tb-2, not aff-sbx-tb-1",
        ),
        (
            lambda r: r["builder"].update(chutes_sandboxes_commit="a" * 40),
            f"the record was built at {'a' * 40}, not {BUILDER_COMMIT}",
        ),
        (
            lambda r: r["builder"].update(chutes_sandboxes_commit=BUILDER_COMMIT[:12]),
            f"the record was built at {BUILDER_COMMIT[:12]}, not {BUILDER_COMMIT}",
        ),
    ],
)
def test_a_record_from_another_builder_or_commit_is_refused(tmp_path, capsys, change, message):
    root = _mutate(tmp_path, "sqlite-db-truncate.agent_ready.record.json", change)
    out = tmp_path / "out.json"
    assert site.main(_argv(out, _record_dirs(root))) == 1
    assert f"terminal-bench-2/sqlite-db-truncate/agent_ready: {message}" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize(
    ("flag", "value", "message"),
    [
        ("--builder-vm", "sbx-api", "--builder-vm must be the site's task builder"),
        ("--builder-commit", BUILDER_COMMIT[:12], "--builder-commit must be a full commit id"),
        (
            "--builder-vm",
            "aff-sbx-tb-42",
            "the record's builder is aff-sbx-tb-1, not aff-sbx-tb-42",
        ),
    ],
)
def test_the_builder_arguments_are_checked(tmp_path, capsys, flag, value, message):
    argv = _argv(tmp_path / "out.json")
    argv[argv.index(flag) + 1] = value
    assert site.main(argv) == 1
    assert message in capsys.readouterr().err
    assert not (tmp_path / "out.json").exists()


@pytest.mark.parametrize("flag", ["--builder-vm", "--builder-commit"])
def test_the_builder_arguments_are_required(tmp_path, capsys, flag):
    argv = _argv(tmp_path / "out.json")
    index = argv.index(flag)
    del argv[index : index + 2]
    with pytest.raises(SystemExit) as exc:
        site.main(argv)
    assert exc.value.code == 2
    assert flag in capsys.readouterr().err
    assert not (tmp_path / "out.json").exists()


def test_a_committed_entrys_grading_network_is_carried_into_the_site_list(tmp_path, capsys):
    """A committed patch-transfer entry's ``grading_network`` (its online grading: the grader's plan
    and the label the site shows) and its ``storage_class`` are carried unchanged into the site
    list; the other entries carry neither."""
    network = {
        "label": "online_grading",
        "hosts": [{"host": "httpbin.org", "ports": [80, 443]}],
        "reason": "the tests call httpbin.org while they grade",
    }
    committed = json.loads(TASK_LIST.read_text())
    (swe,) = [item for item in committed["sets"] if item["set_id"] == "swebench-verified"]
    (entry,) = [t for t in swe["tasks"] if t["task_id"] == "pytest-dev__pytest-7205"]
    entry["grading_network"] = network
    entry["storage_class"] = "scratch"
    task_list = tmp_path / "sets.json"
    task_list.write_text(json.dumps(committed, indent=2) + "\n")
    out = tmp_path / "sets.vms.json"
    argv = _argv(out)
    argv[argv.index(str(TASK_LIST))] = str(task_list)
    argv[argv.index(_sha(TASK_LIST))] = _sha(task_list)
    assert site.main(argv) == 0, capsys.readouterr().err
    doc = json.loads(out.read_text())
    (site_swe,) = [item for item in doc["sets"] if item["set_id"] == "swebench-verified"]
    carried = {t["task_id"]: t.get("grading_network") for t in site_swe["tasks"]}
    assert carried == {"pytest-dev__pytest-6202": None, "pytest-dev__pytest-7205": network}
    stored = {t["task_id"]: t.get("storage_class") for t in site_swe["tasks"]}
    assert stored == {"pytest-dev__pytest-6202": None, "pytest-dev__pytest-7205": "scratch"}
    assert not {"grading_network", "storage_class"} & {
        key for t in site_swe["tasks"] if t["task_id"] != "pytest-dev__pytest-7205" for key in t
    }
