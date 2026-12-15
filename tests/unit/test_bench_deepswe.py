"""DeepSWE v1.1 in the builder (``separate_verifier`` with ``verifier.collect``).

- catalog/bench/deepswe-1-1/upstream-images.json pins every task's prebuilt image by digest;
- the base is that digest (no registry read), agent_ready is SWE-bench Verified's plain tmux overlay,
  grader_ready is tests/Dockerfile built from tests/ with its one FROM pinned to the same digest;
- only the verifier image holds tests (``tests_included``), and the agent images keep the full leak
  check (tests/ by sha256, tests/test.patch by text) on the builder and on the trusted side.

Every task here is synthetic: no DeepSWE task content.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_builder import batch
from chutes_sandboxes_builder.batch import BatchSpec, BuildRefused, run_batch
from chutes_sandboxes_builder.recipes import agent_ready
from chutes_sandboxes_builder.record import (
    SEPARATE_VERIFIER_SETS,
    TESTS_INCLUDED_SETS,
    make_record,
    validate_record,
)
from chutes_sandboxes_builder.trusted import ArtifactRefused, verify_artifact

from chutes_sandboxes.catalog import CANDIDATE_SCHEMA
from chutes_sandboxes.tree import tree_sha256
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.registry import FakeRegistry

SET = "deepswe-1-1"
PIN = "0b9fabbb63b9104d678fe965e1632f2dd9eaa2ea"
REPO = "public.ecr.aws/d3j8x8q7/swe-bench-202605"
TASK = "demo-feature-task"
TAG = "public.ecr.aws/example/tasks:demo0001-v1.1"
DIGEST = "sha256:" + "7" * 64
PINNED = f"public.ecr.aws/example/tasks@{DIGEST}"
BASE = "sandbox/tasks/x/y/base@sha256:" + "1" * 64
TEST_PATCH = b"diff --git a/src/new_test.py b/src/new_test.py\n" + b"+assert feature()\n" * 40
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
TASK_TOML = (
    'schema_version = "1.3"\nartifacts = ["/logs/artifacts/model.patch"]\n'
    '[verifier]\nnetwork_mode = "no-network"\nenvironment_mode = "separate"\ntimeout_sec = 1800.0\n'
    "[verifier.environment]\ncpus = 2\nmemory_mb = 8192\nstorage_mb = 20480\n"
    '[[verifier.collect]]\ncommand = "cd /app && git diff --binary abc HEAD > '
    '/logs/artifacts/model.patch"\ntimeout_sec = 300.0\n'
    '[agent]\nnetwork_mode = "no-network"\ntimeout_sec = 10800.0\n'
    '[environment]\ndocker_image = "{image}"\ncpus = 2\nmemory_mb = 8192\nstorage_mb = 20480\n'
)
VERIFIER_DOCKERFILE = (
    "# the task image with the hidden tests\nFROM {image}\n\n"
    "COPY test.sh /tests/test.sh\nCOPY test.patch /tests/test.patch\nRUN chmod +x /tests/test.sh\n"
)


def _task(root: Path, *, image: str = TAG, verifier_from: str = TAG) -> Path:
    task = root / TASK
    for sub in ("environment", "tests", "solution"):
        (task / sub).mkdir(parents=True, exist_ok=True)
    (task / "task.toml").write_text(TASK_TOML.format(image=image))
    (task / "instruction.md").write_text("Add the feature; commit when done.\n")
    (task / "environment" / "Dockerfile").write_text(
        "FROM public.ecr.aws/example/base:latest\nWORKDIR /app\n"
    )
    (task / "tests" / "Dockerfile").write_text(VERIFIER_DOCKERFILE.format(image=verifier_from))
    (task / "tests" / "test.sh").write_text("#!/bin/bash\n" + "echo grading\n" * 30)
    (task / "tests" / "test.patch").write_bytes(TEST_PATCH)
    (task / "solution" / "solve.sh").write_text("#!/bin/bash\ngit apply /solution/solution.patch\n")
    return task


def _table(tmp_path: Path, **environment: str) -> Path:
    entry = {"docker_image": TAG, "digest": DIGEST, "reference": f"{TAG}@{DIGEST}", **environment}
    doc = {
        "schema": "chutes.sandbox-upstream-images.v1",
        "sets": {
            SET: {
                "tasks": {
                    TASK: {
                        "environment": entry,
                        "verifier": {"dockerfile": "tests/Dockerfile", "from": TAG},
                    }
                }
            }
        },
    }
    path = tmp_path / "upstream-images.json"
    path.write_text(json.dumps(doc))
    return path


def _repo(tmp_path: Path) -> tuple[str, str, Path]:
    root = tmp_path / "upstream"
    task = _task(root / "tasks")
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


def _candidate(url: str, commit: str, task: Path) -> dict:
    return {
        "schema": CANDIDATE_SCHEMA,
        "sets": [
            {
                "set_id": SET,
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


def _batch(tmp_path: Path, cand: dict, variants, registry: FakeRegistry) -> BatchSpec:
    return BatchSpec(
        batch="b1",
        set_id=SET,
        tasks=[TASK],
        variants=list(variants),
        catalog=cand,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=registry.fetch,
        mirror="198.51.100.10:5002",
        clock=lambda: "2026-12-02T00:00:00Z",
    )


# ------------------------------------------------------------------ the committed table


def test_the_committed_table_pins_all_113_tasks_by_digest() -> None:
    doc = json.loads(batch.DEEPSWE_IMAGES_PATH.read_text())
    assert doc["schema"] == "chutes.sandbox-upstream-images.v1"
    item = doc["sets"][SET]
    assert item["source"] == {
        "commit": PIN,
        "path": "tasks",
        "repository": "https://github.com/datacurve-ai/deep-swe",
    }
    assert item["image_repository"] == REPO and item["platform"] == "linux/amd64"
    assert len(item["tasks"]) == 113
    tags, digests = set(), set()
    for task_id, entry in item["tasks"].items():
        env = entry["environment"]
        assert env["docker_image"].startswith(REPO + ":"), task_id
        assert env["docker_image"].endswith("-v1.1"), task_id
        assert env["reference"] == f"{env['docker_image']}@{env['digest']}", task_id
        assert entry["verifier"] == {"dockerfile": "tests/Dockerfile", "from": env["docker_image"]}
        tag, pinned = batch.deepswe_image(task_id)
        assert (tag, pinned) == (env["docker_image"], f"{REPO}@{env['digest']}")
        tags.add(env["docker_image"])
        digests.add(env["digest"])
    # one tag per task; tasks of one repository at one base commit share an image (106 digests)
    assert len(tags) == 113 and len(digests) == 106


# ------------------------------------------------------------------ the set's builder entries


def test_the_set_builds_three_variants_and_only_its_grader_holds_tests() -> None:
    assert batch.SET_VARIANTS[SET] == ("base", "agent_ready", "grader_ready")
    assert SET in TESTS_INCLUDED_SETS and SET not in SEPARATE_VERIFIER_SETS
    assert SET not in batch.OWN_GRADER_SETS and SET not in batch.UPSTREAM_IMAGE_SETS
    ours, verified = agent_ready(SET, BASE), agent_ready("swebench-verified", BASE)
    assert (ours.recipe_id, ours.recipe_version, ours.bytes) == (
        "agent_ready.harbor",
        2,
        verified.bytes,
    )

    def record(variant: str) -> dict:
        return make_record(
            set_id=SET,
            task_id=TASK,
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
            started_at="2026-12-02T00:00:00Z",
            ended_at="2026-12-02T00:00:01Z",
            commit="f" * 40,
            mirror="198.51.100.10:5002",
        )

    assert record("grader_ready")["tests_included"] is True
    for variant in ("base", "agent_ready"):
        planted = record(variant)
        assert planted["tests_included"] is False
        planted["tests_included"] = True
        with pytest.raises(jsonschema.ValidationError, match="tests_included"):
            validate_record(planted)


def test_a_batch_builds_from_the_recorded_digest_and_tests_dockerfile(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(batch, "DEEPSWE_IMAGES_PATH", _table(tmp_path))
    url, commit, task = _repo(tmp_path)
    registry, ex = FakeRegistry(), FakeBuildExecutor()
    outcomes = run_batch(
        _batch(tmp_path, _candidate(url, commit, task), batch.SET_VARIANTS[SET], registry), ex
    )
    assert [(o.variant, o.status) for o in outcomes] == [
        ("base", "built"),
        ("agent_ready", "built"),
        ("grader_ready", "built"),
    ], [o.message for o in outcomes]
    assert registry.heads() == []  # the tag is never resolved at build time
    base_file, overlay_file, verifier_file = ex.containerfiles
    assert base_file == f"FROM {PINNED}\n"
    assert overlay_file.startswith(f"FROM sandbox/tasks/{SET}/{TASK}/base@sha256:")
    assert "tmux" in overlay_file
    assert verifier_file == VERIFIER_DOCKERFILE.format(image=PINNED)
    builds = [c for c in ex.calls if c[:2] == ["buildah", "build"]]
    assert builds[-1][-1] == str(tmp_path / "work" / "src" / TASK / "tests")
    records = {o.variant: json.loads(Path(o.record).read_text()) for o in outcomes}
    assert [records[v]["tests_included"] for v in ("base", "agent_ready", "grader_ready")] == [
        False,
        False,
        True,
    ]
    assert (
        records["grader_ready"]["image"]["repository"] == f"sandbox/tasks/{SET}/{TASK}/grader_ready"
    )


def test_the_base_refuses_a_task_image_other_than_the_recorded_tag(tmp_path) -> None:
    table = _table(tmp_path)
    task = _task(tmp_path / "tasks")
    assert batch.deepswe_base_definition(task, TASK, table) == f"FROM {PINNED}\n"
    other = _task(tmp_path / "other", image="public.ecr.aws/example/tasks:demo0002-v1.1")
    with pytest.raises(BuildRefused, match="not the recorded"):
        batch.deepswe_base_definition(other, TASK, table)
    with pytest.raises(BuildRefused, match="no pinned image"):
        batch.deepswe_base_definition(task, "not-a-task", table)


@pytest.mark.parametrize(
    "environment",
    [
        {"digest": "sha256:short"},
        {"reference": TAG},
        {"reference": f"{TAG}@sha256:" + "8" * 64},
        {"docker_image": f"{TAG}@{DIGEST}", "reference": f"{TAG}@{DIGEST}@{DIGEST}"},
        {"digest": 7},
    ],
)
def test_an_entry_not_pinned_by_digest_refuses_the_task(tmp_path, environment) -> None:
    with pytest.raises(BuildRefused):
        batch.deepswe_image(TASK, _table(tmp_path, **environment))


@pytest.mark.parametrize(
    "dockerfile",
    [
        "FROM public.ecr.aws/example/other:x-v1.1\nCOPY test.sh /tests/test.sh\n",
        f"FROM public.ecr.aws/example/tasks@sha256:{'9' * 64}\nCOPY test.sh /tests/test.sh\n",
        f"FROM {TAG} AS one\nFROM {TAG}\nCOPY test.sh /tests/test.sh\n",
        f"FROM --platform=linux/amd64 {TAG}\nCOPY test.sh /tests/test.sh\n",
        "COPY test.sh /tests/test.sh\n",
    ],
)
def test_the_verifier_refuses_any_from_but_the_tasks_image(tmp_path, dockerfile) -> None:
    table = _table(tmp_path)
    task = _task(tmp_path / "tasks")
    assert batch.deepswe_verifier_definition(task, TASK, table) == VERIFIER_DOCKERFILE.format(
        image=PINNED
    )
    (task / "tests" / "Dockerfile").write_text(dockerfile)
    with pytest.raises(BuildRefused):
        batch.deepswe_verifier_definition(task, TASK, table)
    (task / "tests" / "Dockerfile").unlink()
    with pytest.raises(BuildRefused, match="no tests/Dockerfile"):
        batch.deepswe_verifier_definition(task, TASK, table)


def test_a_verifier_from_another_image_refuses_only_grader_ready(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(batch, "DEEPSWE_IMAGES_PATH", _table(tmp_path))
    url, commit, task = _repo(tmp_path)
    (task / "tests" / "Dockerfile").write_text(VERIFIER_DOCKERFILE.format(image="evil/image:1"))
    subprocess.run(
        ["git", "commit", "-qam", "x"],
        cwd=task.parents[1],
        env=dict(os.environ, **GIT_ENV),
        check=True,
    )
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=task.parents[1],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    outcomes = run_batch(
        _batch(
            tmp_path, _candidate(url, commit, task), ["agent_ready", "grader_ready"], FakeRegistry()
        ),
        FakeBuildExecutor(),
    )
    status = {o.variant: (o.status, o.message) for o in outcomes}
    assert status["agent_ready"][0] == "built"
    assert status["grader_ready"][0] == "refused" and "verifier" in status["grader_ready"][1]


# ------------------------------------------------------------------ the leak check


def test_the_leak_index_holds_tests_and_the_test_patch(tmp_path) -> None:
    task = _task(tmp_path / "tasks")
    index = batch.tests_index(SET, task)
    assert index.test_patch == TEST_PATCH
    assert len(index.digests) == 2  # test.sh and test.patch (the Dockerfile is under 256 B)
    (task / "tests" / "test.patch").write_bytes(b"\n")
    with pytest.raises(BuildRefused, match="empty"):
        batch.tests_index(SET, task)
    (task / "tests" / "test.patch").unlink()
    with pytest.raises(BuildRefused, match="test.patch"):
        batch.tests_index(SET, task)


class _Planting(FakeBuildExecutor):
    """Puts ``data`` into every agent-side image's layer (the fake's archives hold no base layers)."""

    def __init__(self, data: bytes) -> None:
        super().__init__()
        self.data = data

    def run(self, argv, *, cwd=None, env=None) -> str:
        out = super().run(argv, cwd=cwd, env=env)
        if argv[:2] == ["buildah", "build"]:
            tag = argv[argv.index("--tag") + 1]
            if not tag.endswith("/grader_ready"):
                self.images[tag][0]["app/vendor/blob.txt"] = self.data
        return out


@pytest.mark.parametrize(
    "data",
    [
        TEST_PATCH,  # a tests/ file by sha256
        b"header\n" + TEST_PATCH + b"trailer\n",  # the test patch's text inside another file
    ],
)
def test_an_agent_image_holding_test_content_is_refused(tmp_path, monkeypatch, data) -> None:
    monkeypatch.setattr(batch, "DEEPSWE_IMAGES_PATH", _table(tmp_path))
    url, commit, task = _repo(tmp_path)
    outcomes = run_batch(
        _batch(tmp_path, _candidate(url, commit, task), batch.SET_VARIANTS[SET], FakeRegistry()),
        _Planting(data),
    )
    status = {o.variant: (o.status, o.message) for o in outcomes}
    assert status["base"][0] == "refused" and "leak check" in status["base"][1]
    assert status["agent_ready"][0] == "refused" and "leak check" in status["agent_ready"][1]
    assert status["grader_ready"][0] == "built"


def test_the_trusted_side_checks_agent_images_and_skips_only_the_verifier(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(batch, "DEEPSWE_IMAGES_PATH", _table(tmp_path))
    url, commit, task = _repo(tmp_path)
    cand = _candidate(url, commit, task)
    outcomes = run_batch(
        _batch(tmp_path, cand, ["agent_ready", "grader_ready"], FakeRegistry()), FakeBuildExecutor()
    )
    by_variant = {o.variant: o for o in outcomes}

    def verify(variant: str, record: Path, tests_dir: Path) -> dict:
        return verify_artifact(
            catalog=cand,
            set_id=SET,
            task_id=TASK,
            variant=variant,
            archive=Path(by_variant[variant].archive),
            record_path=record,
            tests_dir=tests_dir,
        )

    for variant in ("agent_ready", "grader_ready"):
        out = verify(variant, Path(by_variant[variant].record), task / "tests")
        assert out["repository"] == f"sandbox/tasks/{SET}/{TASK}/{variant}"
    # the verifier archive under an agent record is leak-checked and refused (/tests is in it)
    record = json.loads(Path(by_variant["grader_ready"].record).read_text())
    record.update(variant="agent_ready", tests_included=False)
    record["image"]["repository"] = f"sandbox/tasks/{SET}/{TASK}/agent_ready"
    planted = tmp_path / "agent.record.json"
    planted.write_text(json.dumps(record))
    with pytest.raises(ArtifactRefused):
        verify_artifact(
            catalog=cand,
            set_id=SET,
            task_id=TASK,
            variant="agent_ready",
            archive=Path(by_variant["grader_ready"].archive),
            record_path=planted,
            tests_dir=task / "tests",
        )
    # an agent image is never accepted without the task's test patch to search for
    bare = tmp_path / "bare-tests"
    bare.mkdir()
    (bare / "test.sh").write_text("#!/bin/bash\n")
    with pytest.raises(ArtifactRefused, match="test.patch"):
        verify("agent_ready", Path(by_variant["agent_ready"].record), bare)
