"""The leak check's exact-file exception list.

- the list (``chutes.sandbox-leak-exceptions.v1``) is read by path and pinned sha256, validated,
  and applies only at the catalog pin it was made from;
- a listed (set, task, sha256) passes the content match only in that task's agent images (``base``,
  ``agent_ready``); the same bytes at another task or set, in a grader image or under ``/tests``,
  an unlisted tests/ file and the test-patch rule are refused as before; a ``fetched`` entry
  passes only at its image path;
- the build record lists the overlaps (``test_file_overlap``), and the trusted side refuses a
  record whose overlaps are not what its own check let through;
- the CLI passes the list on;
- it composes with the empty-``/tests`` rule.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_builder import batch as batch_mod
from chutes_sandboxes_builder import cli as cli_mod
from chutes_sandboxes_builder import leakcheck
from chutes_sandboxes_builder.batch import BatchSpec, run_batch
from chutes_sandboxes_builder.cli import main as cli_main
from chutes_sandboxes_builder.leakcheck import LeakFound, TaskTestsIndex, check_archive, enforce
from chutes_sandboxes_builder.leakexceptions import (
    AGENT_IMAGE_VARIANTS,
    SCHEMA_ID,
    LeakExceptions,
    LeakExceptionsRefused,
)
from chutes_sandboxes_builder.record import make_record, validate_record
from chutes_sandboxes_builder.trusted import ArtifactRefused, verify_artifact

from chutes_sandboxes.catalog import CANDIDATE_SCHEMA
from chutes_sandboxes.tree import tree_sha256
from tests.conftest import REPO_ROOT
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.oci_archive import make_oci_archive
from tests.fakes.registry import FakeRegistry

TB3 = "terminal-bench-3"
PIN = "2b0442c3c583b710ca8da14c8e601b99f2f1f244"
INPUT = b"station,temp\n" + b"A,1.0\n" * 60  # >= 256 B: an input the verifier keeps a copy of
INPUT_SHA = hashlib.sha256(INPUT).hexdigest()
TEST_SH = b"#!/bin/bash\n" + b"echo grading\n" * 30  # an unlisted tests/ file (>= 256 B)
MIRROR = "198.51.100.10:5002"
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
SEPARATE_TOML = (
    'schema_version = "1.4"\n[verifier]\ntimeout_sec = 600.0\nenvironment_mode = "separate"\n'
    "[agent]\ntimeout_sec = 3600.0\n"
    "[environment]\ncpus = 2\nmemory_mb = 4096\nstorage_mb = 10240\ngpus = 0\n"
)


def _repo(tmp_path: Path) -> tuple[str, str, Path]:
    """A TB 3.0-form task (as test_tb34's) whose environment ships tests/data/input.csv's bytes,
    committed to a local repository: (its URL, the commit, the task directory)."""
    root = tmp_path / "upstream"
    task = root / "tasks" / "lake-task"
    (task / "environment" / "data").mkdir(parents=True)
    (task / "tests" / "data").mkdir(parents=True)
    (task / "task.toml").write_text(SEPARATE_TOML)
    (task / "environment" / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY data /app/data\n")
    (task / "tests" / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /tests/\n")
    (task / "tests" / "test.sh").write_bytes(TEST_SH)
    (task / "environment" / "data" / "input.csv").write_bytes(INPUT)
    (task / "tests" / "data" / "input.csv").write_bytes(INPUT)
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
    return f"file://{root}", commit, task


def _candidate(url: str, commit: str, task: Path) -> dict:
    return {
        "schema": CANDIDATE_SCHEMA,
        "sets": [
            {
                "set_id": TB3,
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


def _entry(set_id: str, task_id: str, data: bytes = INPUT, **form) -> dict:
    entry = {
        "set_id": set_id,
        "task_id": task_id,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "tests_paths": ["tests/data/input.csv"],
        "reason": "an upstream input file the separate verifier keeps a copy of",
    }
    entry.update(form or {"environment_path": "environment/data/input.csv"})
    return entry


def _doc(sets: dict[str, tuple[str, list[dict]]]) -> dict:
    return {
        "schema": SCHEMA_ID,
        "basis": "test",
        "rule": "exact (task, sha256) pairs in the task's agent image",
        "min_bytes": 256,
        "sets": [
            {"set_id": s, "pin": pin, "entries": entries} for s, (pin, entries) in sets.items()
        ],
    }


def _write(directory: Path, doc: dict, name: str = "leak-exceptions.json") -> tuple[Path, str]:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_bytes((json.dumps(doc, indent=2, sort_keys=True) + "\n").encode())
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def _listed(tmp_path: Path, *entries: dict, pin: str = PIN) -> LeakExceptions:
    doc = _doc({TB3: (pin, list(entries) or [_entry(TB3, "lake-task")])})
    return LeakExceptions.load(*_write(tmp_path / "list", doc))


def _tests(tmp_path: Path, patch: bytes | None = None) -> TaskTestsIndex:
    tests = tmp_path / "tests"
    (tests / "data").mkdir(parents=True)
    (tests / "data" / "input.csv").write_bytes(INPUT)
    (tests / "test.sh").write_bytes(TEST_SH)
    return TaskTestsIndex.from_dir(tests, patch)


def _archive(tmp_path: Path, layers: list[dict], name: str = "img.tar", **kw) -> Path:
    path = tmp_path / name
    make_oci_archive(path, layers, **kw)
    return path


# ------------------------------------------------------------------------------ the list


def test_the_committed_tb34_list_loads_at_the_catalog_pins() -> None:
    """catalog/tb34/leak-exceptions.json (content data, read only): every (set, task, sha256) it
    names is an exemption of that task's agent images at the set's catalog pin, and of no grader
    image."""
    path = REPO_ROOT / "catalog/tb34/leak-exceptions.json"
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    listed = LeakExceptions.load(path, sha)
    raw = json.loads(path.read_text())
    pairs = {(e["set_id"], e["task_id"], e["sha256"]) for s in raw["sets"] for e in s["entries"]}
    assert sum(len(f) for f in listed.files.values()) == len(pairs) > 0
    base = json.loads((REPO_ROOT / "catalog/sets.vms-base.json").read_text())
    pins = {s["set_id"]: s["source"]["pin"] for s in base["sets"]}
    tb = ("terminal-bench-3", "terminal-bench-4", "terminal-bench-4-1")
    assert listed.pins == {s: pins[s] for s in tb}
    for set_id, task_id, digest in sorted(pairs):
        for variant in AGENT_IMAGE_VARIANTS:
            exemption = listed.exemption(set_id, task_id, variant, pins[set_id])
            assert exemption is not None and exemption.files[digest] is None  # at any path
        assert listed.exemption(set_id, task_id, "grader_ready", pins[set_id]) is None


def test_a_list_whose_bytes_are_not_the_pinned_sha256_is_refused(tmp_path, monkeypatch) -> None:
    path, sha = _write(tmp_path, _doc({TB3: (PIN, [_entry(TB3, "lake-task")])}))
    assert LeakExceptions.load(path, sha).pins == {TB3: PIN}
    with pytest.raises(LeakExceptionsRefused, match="not the pinned one"):
        LeakExceptions.load(path, "0" * 64)
    tampered = path.read_bytes().replace(b"lake-task", b"lake-tasq")
    path.write_bytes(tampered)
    with pytest.raises(LeakExceptionsRefused, match="not the pinned one"):
        LeakExceptions.load(path, sha)
    for bad in ("", "A" * 64, sha[:40]):
        with pytest.raises(LeakExceptionsRefused, match="64 lowercase hex"):
            LeakExceptions.load(path, bad)
    with pytest.raises(LeakExceptionsRefused, match="cannot be read"):
        LeakExceptions.load(tmp_path / "missing.json", sha)
    monkeypatch.setattr("chutes_sandboxes_builder.leakexceptions.MAX_LIST_BYTES", 100)
    with pytest.raises(LeakExceptionsRefused, match="size cap"):
        LeakExceptions.load(path, hashlib.sha256(tampered).hexdigest())


FETCHED = {"image_path": "/root/data/input.csv", "name": "input.csv", "pin_file": "environment/x"}


@pytest.mark.parametrize(
    "change, needle",
    [
        (lambda d: d.update(schema="chutes.sandbox-leak-exceptions.v2"), "invalid"),
        (lambda d: d.update(min_bytes=128), "invalid"),  # a list never moves the floor
        (lambda d: d["sets"][0]["entries"][0].update(size=255), "invalid"),
        (lambda d: d["sets"][0]["entries"][0].update(sha256="x" * 64), "invalid"),
        (lambda d: d["sets"][0]["entries"][0].update(tests_paths=[]), "invalid"),
        (lambda d: d["sets"][0]["entries"][0].update(extra=1), "invalid"),
        (lambda d: d["sets"][0]["entries"][0].pop("environment_path"), "invalid"),
        (lambda d: d["sets"][0]["entries"][0].update(fetched=dict(FETCHED)), "invalid"),
        (lambda d: d["sets"][0].update(pin="abc"), "invalid"),
        (lambda d: d["sets"][0]["entries"][0].update(set_id="terminal-bench-4"), "names"),
        (lambda d: d["sets"].append(copy.deepcopy(d["sets"][0])), "twice"),
    ],
)
def test_a_list_that_does_not_validate_is_refused(tmp_path, change, needle) -> None:
    doc = _doc({TB3: (PIN, [_entry(TB3, "lake-task")])})
    change(doc)
    path, sha = _write(tmp_path, doc)
    with pytest.raises(LeakExceptionsRefused, match=needle):
        LeakExceptions.load(path, sha)


@pytest.mark.parametrize("key", ["sha256", "schema"])
def test_a_list_that_repeats_a_json_key_is_refused(tmp_path, key) -> None:
    """With a repeated key the last value would win, unseen by a reader of the list
    (here test.sh's sha256 behind input.csv's)."""
    path, _sha = _write(tmp_path, _doc({TB3: (PIN, [_entry(TB3, "lake-task")])}))
    text = path.read_text()
    first = {"sha256": f'"sha256": "{INPUT_SHA}"', "schema": f'"schema": "{SCHEMA_ID}"'}[key]
    second = {"sha256": hashlib.sha256(TEST_SH).hexdigest(), "schema": SCHEMA_ID}[key]
    doubled = text.replace(first, f'{first}, "{key}": "{second}"')
    assert doubled != text
    path.write_text(doubled)
    with pytest.raises(LeakExceptionsRefused, match=f"repeated key '{key}'"):
        LeakExceptions.load(path, hashlib.sha256(path.read_bytes()).hexdigest())


@pytest.mark.parametrize("image_path", ["/tests/data/x", "/root/../tests/x", "/root//x", "/a/./b"])
def test_a_fetched_entry_must_name_a_normalised_path_outside_tests(tmp_path, image_path) -> None:
    fetched = {**FETCHED, "image_path": image_path}
    doc = _doc({TB3: (PIN, [_entry(TB3, "lake-task", fetched=fetched)])})
    path, sha = _write(tmp_path, doc)
    with pytest.raises(LeakExceptionsRefused, match="normalised path outside /tests"):
        LeakExceptions.load(path, sha)


def test_a_list_made_at_another_pin_is_refused_and_another_set_takes_none(tmp_path) -> None:
    listed = _listed(tmp_path)
    with pytest.raises(LeakExceptionsRefused, match="pin 2b0442c3c583, not the catalog's 999"):
        listed.exemption(TB3, "lake-task", "agent_ready", "9" * 40)
    assert listed.exemption("terminal-bench-4", "lake-task", "agent_ready", "9" * 40) is None
    assert listed.exemption(TB3, "other-task", "agent_ready", PIN) is None


# ------------------------------------------------------------------------- the leak check


def test_a_listed_pair_passes_only_in_its_tasks_agent_images(tmp_path) -> None:
    index = _tests(tmp_path)
    archive = _archive(tmp_path, [{"app/data/input.csv": INPUT, "app/main.py": b"print(1)\n"}])
    listed = _listed(tmp_path)
    expected = [{"image_path": "/app/data/input.csv", "sha256": INPUT_SHA}]
    for variant in ("base", "agent_ready"):
        assert enforce(archive, index, listed.exemption(TB3, "lake-task", variant, PIN)) == expected
    # a grader image, another task or another set takes no exemption: the content match refuses
    for exemption in (
        listed.exemption(TB3, "lake-task", "grader_ready", PIN),
        listed.exemption(TB3, "other-task", "agent_ready", PIN),
        listed.exemption("terminal-bench-4", "lake-task", "agent_ready", PIN),
    ):
        assert exemption is None
        with pytest.raises(LeakFound, match="test file content at /app/data/input.csv"):
            enforce(archive, index, exemption)
    with pytest.raises(LeakFound, match="test file content at /app/data/input.csv"):
        enforce(archive, index)  # no list: as before


def test_the_exception_skips_only_the_content_match(tmp_path) -> None:
    """The /tests path rule, a hardlink into /tests, an unlisted tests/ file and the test-patch
    rule stay checked beside a listed file."""
    patch = b"diff --git a/t.py b/t.py\n+assert hidden\n"
    holding = INPUT + b"note: " + patch  # a listed file whose text holds the test patch
    tests = tmp_path / "t"
    (tests / "data").mkdir(parents=True)
    (tests / "data" / "input.csv").write_bytes(INPUT)
    (tests / "data" / "holding.csv").write_bytes(holding)
    (tests / "test.sh").write_bytes(TEST_SH)
    index = TaskTestsIndex.from_dir(tests, patch)
    listed = _listed(tmp_path, _entry(TB3, "lake-task"), _entry(TB3, "lake-task", holding))
    images = tmp_path / "images"
    images.mkdir()

    def findings(layers, **kw) -> list[str]:
        name = f"i{len(list(images.iterdir()))}.tar"
        archive = _archive(images, layers, name=name, **kw)
        return check_archive(archive, index, listed.exemption(TB3, "lake-task", "base", PIN))

    assert findings([{"app/data/input.csv": INPUT}]) == []
    assert findings([{"tests/data/input.csv": INPUT}]) == [
        "layer 0: path under /tests: /tests/data/input.csv"
    ]
    assert findings([{"a/b": b"z"}], links={"opt/x": "tests/data/input.csv"}) == [
        "layer 0: hardlink into /tests: /opt/x"
    ]
    assert findings([{"app/data/input.csv": INPUT, "app/run.sh": TEST_SH}]) == [
        "layer 0: test file content at /app/run.sh"
    ]
    assert findings([{"app/data/holding.csv": holding}]) == [
        "layer 0: test-patch text in /app/data/holding.csv"
    ]


def test_a_fetched_entry_passes_only_at_its_image_path(tmp_path) -> None:
    index = _tests(tmp_path)
    listed = _listed(tmp_path, _entry(TB3, "lake-task", fetched=FETCHED))
    exemption = listed.exemption(TB3, "lake-task", "agent_ready", PIN)
    assert exemption is not None
    assert exemption.files == {INPUT_SHA: frozenset({"/root/data/input.csv"})}
    good = _archive(tmp_path, [{"root/data/input.csv": INPUT}], name="good.tar")
    assert enforce(good, index, exemption) == [
        {"image_path": "/root/data/input.csv", "sha256": INPUT_SHA}
    ]
    moved = _archive(
        tmp_path, [{"root/data/input.csv": INPUT, "app/input.csv": INPUT}], name="moved.tar"
    )
    exemption = listed.exemption(TB3, "lake-task", "agent_ready", PIN)
    assert check_archive(moved, index, exemption) == [
        "layer 0: test file content at /app/input.csv"
    ]
    # an entry valid at any path for the same bytes covers both
    both = _listed(
        tmp_path / "both", _entry(TB3, "lake-task", fetched=FETCHED), _entry(TB3, "lake-task")
    )
    exemption = both.exemption(TB3, "lake-task", "base", PIN)
    assert check_archive(moved, index, exemption) == []
    assert [o["image_path"] for o in exemption.overlap()] == [
        "/app/input.csv",
        "/root/data/input.csv",
    ]


def test_overlaps_are_recorded_once_per_path_from_every_layer(tmp_path) -> None:
    index = _tests(tmp_path)
    layers = [{"app/data/input.csv": INPUT}, {"app/data/input.csv": INPUT, "srv/copy": INPUT}]
    archive = _archive(tmp_path, layers)
    exemption = _listed(tmp_path).exemption(TB3, "lake-task", "agent_ready", PIN)
    assert enforce(archive, index, exemption) == [
        {"image_path": "/app/data/input.csv", "sha256": INPUT_SHA},
        {"image_path": "/srv/copy", "sha256": INPUT_SHA},
    ]


def test_an_environment_entry_passes_at_any_path_outside_tests_and_a_fetched_one_does_not(
    tmp_path,
) -> None:
    """An environment_path entry is a (set, task, sha256) pair, so its bytes pass at any image path
    outside /tests, each copy listed as an overlap; a fetched entry is held to its image_path. A
    change to either is deliberate."""
    index = _tests(tmp_path)
    where = ("usr/local/lib/python3.12/site-packages/x/data.csv", "root/.cache/zz")
    archive = _archive(tmp_path, [{name: INPUT for name in where}])
    env = _listed(tmp_path / "env").exemption(TB3, "lake-task", "agent_ready", PIN)
    assert [o["image_path"] for o in enforce(archive, index, env)] == sorted(f"/{w}" for w in where)
    fetched = _listed(tmp_path / "fetched", _entry(TB3, "lake-task", fetched=FETCHED))
    exemption = fetched.exemption(TB3, "lake-task", "agent_ready", PIN)
    assert check_archive(archive, index, exemption) == [
        f"layer 0: test file content at /{w}" for w in where
    ]


def test_composes_with_the_empty_tests_rule(tmp_path) -> None:
    """Needs the empty-/tests rule: an empty root-owned /tests directory and a listed file pass
    together; the listed bytes inside /tests are still refused."""
    if not hasattr(leakcheck, "is_empty_tests_dir_entry"):
        pytest.skip("needs the leak check's empty-/tests rule")
    index = _tests(tmp_path)
    listed = _listed(tmp_path)
    ok = _archive(tmp_path, [{"tests": None, "app/data/input.csv": INPUT}], name="ok.tar")
    exemption = listed.exemption(TB3, "lake-task", "agent_ready", PIN)
    assert enforce(ok, index, exemption) == [
        {"image_path": "/app/data/input.csv", "sha256": INPUT_SHA}
    ]
    inside = _archive(tmp_path, [{"tests": None, "tests/input.csv": INPUT}], name="in.tar")
    exemption = listed.exemption(TB3, "lake-task", "agent_ready", PIN)
    assert check_archive(inside, index, exemption) == [
        "layer 0: path under /tests: /tests/input.csv"
    ]


# ------------------------------------------------------------------------- the build record


def _record(**kw) -> dict:
    args = dict(
        set_id=TB3,
        task_id="lake-task",
        variant="agent_ready",
        source={
            "repository": "https://github.com/harbor-framework/terminal-bench.git",
            "commit": PIN,
            "path": "tasks/lake-task",
            "tree_sha256": "3" * 64,
        },
        recipe_sha256="4" * 64,
        manifest_digest="sha256:" + "a" * 64,
        config_digest="sha256:" + "b" * 64,
        uncompressed_bytes=1234,
        vm="sbx-tb-1",
        started_at="2026-12-03T00:00:00Z",
        ended_at="2026-12-03T00:10:00Z",
        commit="a" * 40,
        mirror=MIRROR,
    )
    args.update(kw)
    return make_record(**args)


def test_the_record_lists_the_overlaps_sorted_and_only_on_an_agent_image() -> None:
    plain = _record()
    assert "test_file_overlap" not in plain and _record(test_file_overlap=[]) == plain
    overlap = [
        {"image_path": "/srv/b", "sha256": INPUT_SHA},
        {"image_path": "/app/a", "sha256": INPUT_SHA},
    ]
    record = _record(test_file_overlap=overlap)
    assert [o["image_path"] for o in record["test_file_overlap"]] == ["/app/a", "/srv/b"]
    assert _record(variant="base", test_file_overlap=overlap)["test_file_overlap"]
    for mutate, needle in (
        (lambda r: r["test_file_overlap"].reverse(), "sorted"),
        (lambda r: r.update(test_file_overlap=[]), "should be non-empty|too short"),
        (lambda r: r["test_file_overlap"][0].update(image_path="app/a"), "does not match"),
        (lambda r: r["test_file_overlap"][0].update(sha256="x"), "does not match"),
        (lambda r: r["test_file_overlap"][0].update(extra=1), "Additional properties"),
        (lambda r: r["test_file_overlap"].append(dict(r["test_file_overlap"][0])), "unique"),
    ):
        broken = copy.deepcopy(record)
        mutate(broken)
        with pytest.raises(jsonschema.ValidationError, match=needle):
            validate_record(broken)
    with pytest.raises(jsonschema.ValidationError, match="agent image only"):
        _record(variant="grader_ready", test_file_overlap=overlap)


# ------------------------------------------------------------------- the batch and trusted side


def _built(
    tmp_path: Path,
    variants,
    task: str | None = "lake-task",
    pin: str | None = None,
    entry: dict | None = None,
):
    """TB 3.0's lake-task, whose environment ships tests/data/input.csv's bytes, built with an
    exception list naming ``task`` (or holding ``entry``) at ``pin`` (the catalog's commit by
    default), or none."""
    url, commit, task_dir = _repo(tmp_path)
    cand = _candidate(url, commit, task_dir)
    spec = BatchSpec(
        batch="b1",
        set_id=TB3,
        tasks=[task_dir.name],
        variants=list(variants),
        catalog=cand,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=FakeRegistry().fetch,
        mirror=MIRROR,
        clock=lambda: "2026-12-03T00:00:00Z",
    )
    listed = None
    if task is not None:
        entries = [entry or _entry(TB3, task)]
        listed = _write(tmp_path / "list", _doc({TB3: (pin or commit, entries)}))
        spec.leak_exceptions = LeakExceptions.load(*listed)
    return cand, task_dir, listed, run_batch(spec, FakeBuildExecutor())


def test_a_listed_input_builds_and_its_agent_records_list_the_overlap(tmp_path) -> None:
    _cand, _task, _listed_file, outcomes = _built(tmp_path, ("base", "agent_ready", "grader_ready"))
    status = {o.variant: (o.status, o.message) for o in outcomes}
    assert status == {v: ("built", "") for v in ("base", "agent_ready", "grader_ready")}
    records = {o.variant: json.loads(Path(o.record).read_text()) for o in outcomes}
    assert records["base"]["test_file_overlap"] == [
        {"image_path": "/app/data/input.csv", "sha256": INPUT_SHA}
    ]
    # the fake overlay layer holds no input; the verifier image takes no leak check at all
    assert "test_file_overlap" not in records["agent_ready"]
    assert "test_file_overlap" not in records["grader_ready"]
    assert records["grader_ready"]["tests_included"] is True


def test_a_list_for_another_task_or_pin_refuses_the_build(tmp_path) -> None:
    *_, outcomes = _built(tmp_path / "a", ("base",), task="other-task")
    assert [(o.status, "leak check: layer 0" in o.message) for o in outcomes] == [("refused", True)]
    *_, outcomes = _built(tmp_path / "b", ("base", "agent_ready"), pin="9" * 40)
    assert {o.status for o in outcomes} == {"refused"}
    assert all("for pin 999999999999" in o.message for o in outcomes)
    assert not list((tmp_path / "b" / "out").glob("*.oci.tar"))  # refused before any build


def test_an_entry_that_does_not_match_the_task_tree_refuses_the_build(tmp_path) -> None:
    """An entry that names environment/data/input.csv but carries tests/test.sh's sha256 and size
    would let the grading script through at any path. Once the fetched tree equals the catalog's,
    the builder refuses the task, before anything is built, unless the entry's files hash to its
    sha256 and size."""
    test_sh = _entry(TB3, "lake-task", TEST_SH)
    good = _entry(TB3, "lake-task")
    cases = {
        "p7": (test_sh, "tests/data/input.csv does not have the entry's sha256 and size"),
        "p7-tests": (
            {**test_sh, "tests_paths": ["tests/test.sh"]},
            "environment/data/input.csv does not have the entry's sha256 and size",
        ),
        "size": ({**good, "size": len(INPUT) + 1}, "does not have the entry's sha256 and size"),
        "missing": (
            {**good, "environment_path": "environment/data/other.csv"},
            "environment/data/other.csv is not in the task's tree",
        ),
        "escape": (
            {**good, "environment_path": "environment/../tests/data/input.csv"},
            "is not a normalised path under environment/",
        ),
    }
    for label, (entry, needle) in cases.items():
        *_, outcomes = _built(tmp_path / label, ("base", "agent_ready"), entry=entry)
        assert {o.status for o in outcomes} == {"refused"}, label
        for outcome in outcomes:
            assert outcome.message.startswith("leak check: lake-task: "), outcome.message
            assert needle in outcome.message, (label, outcome.message)
        assert not list((tmp_path / label / "out").glob("*.oci.tar")), label


def test_the_tree_check_reads_tests_files_and_a_fetched_entrys_pin_file(tmp_path) -> None:
    task = tmp_path / "task"
    (task / "tests" / "data").mkdir(parents=True)
    (task / "environment").mkdir()
    (task / "tests" / "data" / "input.csv").write_bytes(INPUT)
    fetched = {**FETCHED, "pin_file": "environment/data.sha256"}
    listed = _listed(tmp_path, _entry(TB3, "lake-task", fetched=fetched))
    pins = task / "environment" / "data.sha256"
    for text in (f"{INPUT_SHA}  input.csv\n", f"{'1' * 64}  a.csv\n{INPUT_SHA} *input.csv\n"):
        pins.write_text(text)
        listed.check_tree(TB3, "lake-task", task)
    for text in (f"{'0' * 64}  input.csv\n", f"{INPUT_SHA}  other.csv\n", ""):
        pins.write_text(text)
        with pytest.raises(LeakExceptionsRefused, match="does not pin the entry's sha256"):
            listed.check_tree(TB3, "lake-task", task)
    pins.unlink()
    with pytest.raises(LeakExceptionsRefused, match="environment/data.sha256 is not in the task"):
        listed.check_tree(TB3, "lake-task", task)
    # a tests_paths file that is a link, or missing, is refused; another task has nothing to check
    linked = {**_entry(TB3, "lake-task"), "tests_paths": ["tests/link.csv"]}
    (task / "tests" / "link.csv").symlink_to("data/input.csv")
    with pytest.raises(LeakExceptionsRefused, match="not a regular file"):
        _listed(tmp_path / "l", linked).check_tests(TB3, "lake-task", task / "tests")
    with pytest.raises(LeakExceptionsRefused, match="tests/ is needed"):
        _listed(tmp_path / "n").check_tests(TB3, "lake-task", None)
    _listed(tmp_path / "o").check_tree(TB3, "other-task", tmp_path / "nowhere")


def test_the_trusted_side_takes_the_same_list_and_checks_the_records_overlap(
    tmp_path, capsys
) -> None:
    cand, task, (path, sha), (base,) = _built(tmp_path, ("base",))

    def verify(record: Path | None = None, **kw):
        return verify_artifact(
            catalog=cand,
            set_id=TB3,
            task_id=task.name,
            variant="base",
            archive=Path(base.archive),
            record_path=record or Path(base.record),
            tests_dir=task / "tests",
            **kw,
        )

    out = verify(leak_exceptions=path, leak_exceptions_sha256=sha)
    assert out["repository"] == f"sandbox/tasks/{TB3}/{task.name}/base"
    with pytest.raises(ArtifactRefused, match="leak check: layer 0: test file content"):
        verify()  # without the list
    with pytest.raises(ArtifactRefused, match="not the pinned one"):
        verify(leak_exceptions=path, leak_exceptions_sha256="0" * 64)
    with pytest.raises(ArtifactRefused, match="both its path and its sha256"):
        verify(leak_exceptions=path)
    # a record that hides its overlap, or claims one the check did not let through
    record = json.loads(Path(base.record).read_text())
    hidden = tmp_path / "hidden.record.json"
    hidden.write_text(json.dumps({k: v for k, v in record.items() if k != "test_file_overlap"}))
    with pytest.raises(ArtifactRefused, match="test_file_overlap"):
        verify(hidden, leak_exceptions=path, leak_exceptions_sha256=sha)
    claimed = tmp_path / "claimed.record.json"
    extra = {"image_path": "/app/zz", "sha256": INPUT_SHA}
    record["test_file_overlap"] = [*record["test_file_overlap"], extra]
    claimed.write_text(json.dumps(record))
    with pytest.raises(ArtifactRefused, match="test_file_overlap"):
        verify(claimed, leak_exceptions=path, leak_exceptions_sha256=sha)
    # the same entries made at another pin
    stale, stale_sha = _write(tmp_path / "o", _doc({TB3: ("9" * 40, [_entry(TB3, task.name)])}))
    with pytest.raises(ArtifactRefused, match="pin"):
        verify(leak_exceptions=stale, leak_exceptions_sha256=stale_sha)
    # an entry whose tests_paths file hashes otherwise is refused on the trusted side too
    commit = cand["sets"][0]["source"]["commit"]
    wrong = {**_entry(TB3, task.name), "tests_paths": ["tests/test.sh"]}
    bad, bad_sha = _write(tmp_path / "w", _doc({TB3: (commit, [wrong])}))
    with pytest.raises(ArtifactRefused, match="tests/test.sh does not have the entry's sha256"):
        verify(leak_exceptions=bad, leak_exceptions_sha256=bad_sha)
    # the CLI's verify-artifact passes the list on
    catalog = tmp_path / "candidate.json"
    catalog.write_text(json.dumps(cand))
    argv = ["verify-artifact", "--catalog", str(catalog), "--catalog-sha256"]
    argv += [hashlib.sha256(catalog.read_bytes()).hexdigest(), "--set", TB3, "--task", task.name]
    argv += ["--variant", "base", "--archive", base.archive, "--record", base.record]
    argv += ["--tests", str(task / "tests")]
    assert cli_main([*argv, "--leak-exceptions", str(path), "--leak-exceptions-sha256", sha]) == 0
    assert json.loads(capsys.readouterr().out)["manifest_digest"] == out["manifest_digest"]
    assert cli_main(argv) == 4 and "leak check" in capsys.readouterr().err


# ------------------------------------------------------------------------------ the CLI


def test_the_leakcheck_command_takes_the_list(tmp_path, capsys) -> None:
    _tests(tmp_path)
    archive = _archive(tmp_path, [{"app/data/input.csv": INPUT}])
    path, sha = _write(tmp_path, _doc({TB3: (PIN, [_entry(TB3, "lake-task")])}))
    base = ["leakcheck", "--archive", str(archive), "--tests", str(tmp_path / "tests")]
    named = ["--set", TB3, "--task", "lake-task", "--variant", "agent_ready", "--pin", PIN]
    listed = ["--leak-exceptions", str(path), "--leak-exceptions-sha256", sha]
    assert cli_main(base) == 1 and "test file content" in capsys.readouterr().err
    assert cli_main([*base, *listed, *named]) == 0
    assert capsys.readouterr().out == (
        f"listed test-file overlap: /app/data/input.csv {INPUT_SHA}\nleakcheck: clean\n"
    )
    grader = [*named[:5], "grader_ready", *named[6:]]
    assert cli_main([*base, *listed, *grader]) == 1
    capsys.readouterr()
    other = tmp_path / "other-tests"
    other.mkdir()
    (other / "test.sh").write_bytes(TEST_SH)
    elsewhere = [*base[:4], str(other)]  # tests/ without the entry's tests/data/input.csv
    for argv in (
        [*elsewhere, *listed, *named],
        [*base, *listed[:2], *named],  # the path without its sha256
        [*base, *listed],  # without the image's names
        [*base, *listed[:3], "0" * 64, *named],  # another sha256
    ):
        assert cli_main(argv) == 3 and capsys.readouterr().err.startswith("refused: ")


def test_run_batch_loads_the_list_by_path_and_sha256(tmp_path, monkeypatch, capsys) -> None:
    path, sha = _write(tmp_path, _doc({TB3: (PIN, [_entry(TB3, "lake-task")])}))
    seen = []
    monkeypatch.setattr(cli_mod, "_catalog", lambda args: {})
    monkeypatch.setattr(batch_mod, "run_batch", lambda spec, ex: seen.append(spec) or [])
    argv = ["run-batch", "--batch", "b1", "--set", TB3, "--tasks", "t", "--variants", "base"]
    argv += ["--catalog", "c", "--catalog-sha256", "0" * 64, "--out", str(tmp_path / "o")]
    argv += ["--work", "w", "--ledger", "l", "--vm", "sbx-tb-1", "--commit", "a" * 40]
    argv += ["--mirror", MIRROR]
    cli_main(argv)
    assert seen.pop().leak_exceptions is None
    cli_main([*argv, "--leak-exceptions", str(path), "--leak-exceptions-sha256", sha])
    assert seen.pop().leak_exceptions.pins == {TB3: PIN}
    capsys.readouterr()
    for half in (["--leak-exceptions", str(path)], ["--leak-exceptions-sha256", sha]):
        assert cli_main([*argv, *half]) == 3
        assert "--leak-exceptions needs" in capsys.readouterr().err
    assert (
        cli_main([*argv, "--leak-exceptions", str(path), "--leak-exceptions-sha256", "0" * 64]) == 3
    )
    assert "not the pinned one" in capsys.readouterr().err
    assert seen == []
