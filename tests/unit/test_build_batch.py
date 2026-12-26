"""The catalog-pinned build pipeline through a local command executor, and the trusted side of
a batch: receive and verify-artifact."""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path

import pytest
from chutes_sandboxes_builder import oci, recipes
from chutes_sandboxes_builder.batch import (
    BASE_DIGEST_PLACEHOLDER,
    BatchSpec,
    batch_exit_code,
    run_batch,
    summary,
)
from chutes_sandboxes_builder.build import recipe_sha256
from chutes_sandboxes_builder.recipes import swebench_sanitize
from chutes_sandboxes_builder.record import validate_record
from chutes_sandboxes_builder.trusted import ArtifactRefused, receive, verify_artifact

from chutes_sandboxes.catalog import load_catalog
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.oci_archive import make_oci_archive
from tests.fakes.registry import FakeRegistry, fake_digest

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
TEST_SH = b"#!/bin/bash\n" + b"echo grading the candidate\n" * 20
SET_ID = "terminal-bench-2"
TASK = "fix-git"


def _upstream(tmp_path: Path, extra: tuple[str, ...] = ()) -> tuple[str, str, Path]:
    """A local upstream repository with the task (and ``extra`` tasks) at its root path, like
    terminal-bench-2."""
    repo = tmp_path / "upstream"
    for name in (TASK, *extra):
        task = repo / name
        (task / "environment").mkdir(parents=True)
        (task / "tests").mkdir()
        (task / "task.toml").write_text('schema_version = "1.4"\n[environment]\n')
        (task / "environment" / "Dockerfile").write_text(
            "FROM python:3.12-slim AS build\nRUN true\nFROM build\nCOPY app.py /app/app.py\n"
        )
        (task / "environment" / "app.py").write_text(f"print('{name} app')\n")
        (task / "tests" / "test.sh").write_bytes(TEST_SH)
    task = repo / TASK
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "tasks"],
    ):
        subprocess.run(cmd, cwd=repo, env=env, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()
    return f"file://{repo}", commit, task


def _catalog(url: str, commit: str) -> dict:
    catalog = copy.deepcopy(load_catalog())
    for item in catalog["sets"]:
        if item["set_id"] == SET_ID:
            item["source"] = {"kind": "git", "name": url, "pin": commit, "path": ""}
    return catalog


def _spec(
    tmp_path: Path,
    catalog: dict,
    *,
    tasks=(TASK,),
    variant="agent_ready",
    variants=None,
    registry: FakeRegistry | None = None,
) -> BatchSpec:
    return BatchSpec(
        batch="b1",
        set_id=SET_ID,
        tasks=list(tasks),
        variants=list(variants or [variant]),
        catalog=catalog,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=(registry or FakeRegistry()).fetch,
        mirror="198.51.100.10:5002",
        clock=lambda: "2026-10-09T00:00:00Z",
    )


@pytest.fixture
def upstream(tmp_path):
    url, commit, task = _upstream(tmp_path)
    return _catalog(url, commit), commit, task


def test_agent_ready_batch_builds_pins_overlays_and_records(tmp_path, upstream) -> None:
    catalog, commit, _ = upstream
    ex = FakeBuildExecutor()
    (outcome,) = run_batch(_spec(tmp_path, catalog), ex)
    assert outcome.status == "built", outcome.message
    base_file, overlay_file = ex.containerfiles
    # base: every external FROM pinned to a digest, stage references untouched
    assert base_file.splitlines()[0].startswith("FROM python@sha256:")
    assert "FROM build\n" in base_file
    # overlay: FROM the base's own digest, by its sandbox/tasks name
    archive = Path(outcome.archive)
    record = json.loads(Path(outcome.record).read_text())
    validate_record(record)
    assert overlay_file.startswith(f"FROM sandbox/tasks/{SET_ID}/{TASK}/base@sha256:")
    assert "tmux" in overlay_file
    assert record["image"]["manifest_digest"] == oci.read_image(archive).manifest_digest
    assert record["image"]["repository"] == f"sandbox/tasks/{SET_ID}/{TASK}/agent_ready"
    assert record["source"]["commit"] == commit and record["tests_included"] is False
    assert archive.name == f"{TASK}.agent_ready.oci.tar"
    assert batch_exit_code([outcome]) == 0
    # fetched at exactly the pin, by commit
    fetches = [c for c in ex.calls if c[:1] == ["git"] and "fetch" in c]
    assert fetches and fetches[0][-1] == commit


def test_a_drift_pinned_task_builds_agent_ready_v2_and_only_its_recipe_changes(tmp_path) -> None:
    """The batch gives agent_ready the task id, so a Terminal-Bench task
    with an upstream-drift pin (``recipes.TB_DRIFT_PINS``) builds version 2 and its build key's
    recipe covers the pin; the set's other tasks keep version 1's recipe."""
    pinned = "qemu-startup"
    url, commit, _ = _upstream(tmp_path, extra=(pinned,))
    catalog = _catalog(url, commit)
    (tb2,) = [item for item in catalog["sets"] if item["set_id"] == SET_ID]
    tb2["tasks"].append(dict(next(t for t in tb2["tasks"] if t["task_id"] == TASK), task_id=pinned))
    ex = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, catalog, tasks=(TASK, pinned)), ex)
    assert [(o.task_id, o.status) for o in outcomes] == [(TASK, "built"), (pinned, "built")]
    (base_text,) = {f for f in ex.containerfiles if not f.startswith("FROM sandbox/tasks/")}
    for task_id, version in ((TASK, 1), (pinned, 2)):
        (overlay,) = [
            f for f in ex.containerfiles if f.startswith(f"FROM sandbox/tasks/{SET_ID}/{task_id}/")
        ]
        expected = recipes.agent_ready(
            SET_ID, f"sandbox/tasks/{SET_ID}/{task_id}/base@{BASE_DIGEST_PLACEHOLDER}", task_id
        )
        assert expected.recipe_version == version
        assert overlay.split("\n", 1)[1] == expected.dockerfile.split("\n", 1)[1]
        record = json.loads((tmp_path / "out" / f"{task_id}.agent_ready.record.json").read_text())
        assert record["recipe_sha256"] == recipe_sha256(
            recipe_id="agent_ready.terminal_bench",
            recipe_version=version,
            dockerfile=base_text.encode(),
            overlay=expected.bytes,
            build_args={},
        )
    assert "/etc/chutes/drift-pins.txt" in overlay


def test_rebuild_is_skipped_by_the_build_once_ledger(tmp_path, upstream) -> None:
    catalog, _, _ = upstream
    run_batch(_spec(tmp_path, catalog), FakeBuildExecutor())
    again = FakeBuildExecutor()
    (outcome,) = run_batch(_spec(tmp_path, catalog), again)
    assert outcome.status == "skipped"
    assert not [c for c in again.calls if c[:1] == ["buildah"]]
    assert batch_exit_code([outcome]) == 0


class _PruneWatch(FakeBuildExecutor):
    """Records, at every prune, which archives and records the batch output holds."""

    def __init__(self, out_dir: Path) -> None:
        super().__init__()
        self.out_dir = out_dir
        self.at_prune: list[list[str]] = []

    def run(self, argv, *, cwd=None, env=None) -> str:
        if list(argv[:2]) in (["buildah", "rm"], ["buildah", "rmi"]):
            names = sorted(p.name for p in self.out_dir.iterdir()) if self.out_dir.is_dir() else []
            for name in names:
                if name.endswith(".record.json"):
                    validate_record(json.loads((self.out_dir / name).read_text()))
            self.at_prune.append(names)
        return super().run(argv, cwd=cwd, env=env)


def test_prune_follows_each_task_once_its_archive_and_record_exist(tmp_path) -> None:
    """Local containers and images are pruned after each task, never before that
    task's archive and record are written; a ledger hit is served from its archive."""
    other = "regex-log"
    url, commit, _ = _upstream(tmp_path, extra=(other,))
    catalog = _catalog(url, commit)
    spec = _spec(tmp_path, catalog, tasks=(TASK, other))
    ex = _PruneWatch(spec.out_dir)
    outcomes = run_batch(spec, ex)
    assert [o.status for o in outcomes] == ["built", "built"], outcomes
    prunes = [i for i, c in enumerate(ex.calls) if c[:2] in (["buildah", "rm"], ["buildah", "rmi"])]
    assert [ex.calls[i] for i in prunes] == [
        ["buildah", "rm", "--all"],
        ["buildah", "rmi", "--all", "--force"],
    ] * 2
    first = {f"{TASK}.agent_ready.oci.tar", f"{TASK}.agent_ready.record.json"}
    second = {f"{other}.agent_ready.oci.tar", f"{other}.agent_ready.record.json"}
    assert [set(names) for names in ex.at_prune] == [first, first, first | second, first | second]
    # each task's prune comes after its last build and push, and before the next task's build
    pushes = [i for i, c in enumerate(ex.calls) if c[:2] == ["buildah", "push"]]
    builds = [i for i, c in enumerate(ex.calls) if c[:2] == ["buildah", "build"]]
    assert pushes[1] < prunes[0] < prunes[1] < builds[2] < pushes[2] < pushes[3] < prunes[2]
    assert not ex.images  # nothing is left in local storage
    # a ledger hit is served from its archive: nothing is built, so nothing is pruned
    again = FakeBuildExecutor()
    assert {o.status for o in run_batch(spec, again)} == {"skipped"}
    assert not [c for c in again.calls if c[:1] == ["buildah"]]


def test_no_prune_for_a_task_without_its_archive_and_record(tmp_path, upstream) -> None:
    """A task whose archive is refused (leak check) has no archive or record, so
    no prune runs for it."""
    catalog, _, _ = upstream
    ex = FakeBuildExecutor(leak=True)
    (outcome,) = run_batch(_spec(tmp_path, catalog), ex)
    assert outcome.status == "refused"
    assert not [c for c in ex.calls if c[:2] in (["buildah", "rm"], ["buildah", "rmi"])]


def test_leaking_image_is_refused_and_never_leaves(tmp_path, upstream) -> None:
    catalog, _, _ = upstream
    (outcome,) = run_batch(_spec(tmp_path, catalog), FakeBuildExecutor(leak=True))
    assert outcome.status == "refused" and "leak check" in outcome.message
    assert not list((tmp_path / "out").glob("*.oci.tar"))
    assert not list((tmp_path / "out").glob("*.record.json"))
    assert not list((tmp_path / "ledger").glob("*"))
    assert batch_exit_code([outcome]) == 1


def test_non_catalog_input_is_refused(tmp_path, upstream) -> None:
    catalog, _, _ = upstream
    outcomes = run_batch(_spec(tmp_path, catalog, tasks=["not-a-listed-task"]), FakeBuildExecutor())
    assert outcomes[0].status == "refused"
    unpinned = copy.deepcopy(catalog)
    next(s for s in unpinned["sets"] if s["set_id"] == SET_ID)["source"]["pin"] = "abcdef123456"
    outcomes = run_batch(_spec(tmp_path, unpinned), FakeBuildExecutor())
    assert outcomes[0].status == "refused" and "full commit" in outcomes[0].message


def test_entry_point_fails_clearly_when_no_image_is_produced(tmp_path, upstream) -> None:
    catalog, _, _ = upstream
    outcomes = run_batch(_spec(tmp_path, catalog), FakeBuildExecutor(buildah=False))
    assert outcomes[0].status == "failed"
    assert batch_exit_code(outcomes) == 1
    assert "no image was produced" in summary(outcomes)


def test_ledger_hit_publishes_the_cached_image_into_a_new_batch(tmp_path, upstream) -> None:
    """A build-once hit delivers the archive and record into the requested
    batch output, so the push step finds them there."""
    catalog, _, _ = upstream
    (first,) = run_batch(_spec(tmp_path, catalog), FakeBuildExecutor())
    again = FakeBuildExecutor()
    spec = _spec(tmp_path, catalog)
    spec.out_dir = tmp_path / "out-2"
    (outcome,) = run_batch(spec, again)
    assert outcome.status == "skipped"
    assert not [c for c in again.calls if c[:1] == ["buildah"]]
    archive, record = Path(outcome.archive), Path(outcome.record)
    assert archive.parent == record.parent == tmp_path / "out-2"
    assert archive.read_bytes() == Path(first.archive).read_bytes()
    assert record.read_bytes() == Path(first.record).read_bytes()
    assert outcome.manifest_digest == first.manifest_digest
    assert batch_exit_code([outcome]) == 0


@pytest.mark.parametrize("damage", ["removed", "replaced"])
def test_ledger_hit_without_its_image_is_a_cache_miss(tmp_path, upstream, damage) -> None:
    """A ledger record whose archive is gone (or is another image) is no
    deliverable: the task is built again, never reported skipped without output."""
    catalog, _, _ = upstream
    (first,) = run_batch(_spec(tmp_path, catalog), FakeBuildExecutor())
    if damage == "removed":
        Path(first.archive).unlink()
    else:
        make_oci_archive(Path(first.archive), [{"etc/other": b"another image"}])
    again = FakeBuildExecutor()
    spec = _spec(tmp_path, catalog)
    spec.out_dir = tmp_path / "out-3"
    (outcome,) = run_batch(spec, again)
    assert outcome.status == "built", outcome.message
    assert [c for c in again.calls if c[:2] == ["buildah", "build"]]
    assert Path(outcome.archive).is_file() and Path(outcome.record).is_file()
    validate_record(json.loads(Path(outcome.record).read_text()))


def test_every_catalog_set_has_a_variant_path_with_recipes() -> None:
    """Each listed set (every source kind) names its variant path, and every
    non-base variant on it has an overlay recipe."""
    from chutes_sandboxes_builder.batch import SET_VARIANTS, _overlay
    from chutes_sandboxes_builder.recipes import openshell

    # openshell_ready: over an agent_ready image's WorkingDir, with the pinned tarballs' names.
    for set_doc in load_catalog()["sets"]:
        path = SET_VARIANTS[set_doc["set_id"]]
        assert path[0] == "base"
        for variant in path[1:]:
            shell = variant == "openshell_ready"
            clis = (
                tuple((t.name, b"") for t in openshell.tarballs(set_doc["set_id"])) if shell else ()
            )
            overlay = _overlay(
                set_doc["set_id"],
                variant,
                "sandbox/x/base@sha256:" + "0" * 64,
                identity=SWE_IDENTITY if variant == "grader_ready" else None,
                context=clis,
                workdir="/app" if shell else None,
            )
            assert overlay.dockerfile.startswith("FROM sandbox/x/base@sha256:")


# ------------------------------------------------------------- digests by HEAD, variants

SWE_SET = "swebench-verified"
SWE_TASK = "pytest-dev__pytest-5809"
SWE_BASE = "swebench/sweb.eval.x86_64.pytest-dev_1776_pytest-5809:latest"
SWE_BASE_COMMIT = "8aba863a634f40560e25055d179220f0eefabe9a"
# The instance identity in the task's config.json (a SWE-bench Verified row).
SWE_IDENTITY = {
    "repo": "pytest-dev/pytest",
    "version": "5.0",
    "environment_setup_commit": "c2f762460f4c42547de906d53ea498dd499ea837",
}


def _git_repo(repo: Path) -> str:
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "tasks"],
    ):
        subprocess.run(cmd, cwd=repo, env=env, check=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()


def _swe_upstream(
    tmp_path: Path,
    test_sh: bytes = TEST_SH,
    identity: dict | None = None,
    solve_sh: str | None = None,
    eval_sh: bytes | None = None,
    grade41: bytes | None = None,
) -> tuple[dict, Path]:
    """A local SWE-bench Verified task (Dockerfile only, like the pinned dataset's tasks)."""
    repo = tmp_path / "swe-upstream"
    task = repo / SWE_TASK
    (task / "environment").mkdir(parents=True)
    (task / "tests").mkdir()
    if solve_sh is not None:
        (task / "solution").mkdir()
        (task / "solution" / "solve.sh").write_text(solve_sh)
    (task / "task.toml").write_text("[verifier]\ntimeout_sec = 3000\n[environment]\ncpus = 1\n")
    (task / "environment" / "Dockerfile").write_text(f"FROM {SWE_BASE}\nWORKDIR /testbed\n")
    (task / "tests" / "test.sh").write_bytes(test_sh)
    if eval_sh is not None:
        (task / "tests" / "eval.sh").write_bytes(eval_sh)
    if grade41 is not None:
        (task / "tests" / "grade41.py").write_bytes(grade41)
    (task / "tests" / "config.json").write_text(
        json.dumps(
            {
                **(SWE_IDENTITY if identity is None else identity),
                # every SWE-bench row names its base commit (agent_ready's sanitize step reads it)
                "base_commit": SWE_BASE_COMMIT,
                "test_patch": "diff --git a/t.py b/t.py\n+assert the_fix()\n",
                "FAIL_TO_PASS": '["t.py::test_the_fix"]',
            }
        )
    )
    commit = _git_repo(repo)
    catalog = copy.deepcopy(load_catalog())
    for item in catalog["sets"]:
        if item["set_id"] == SWE_SET:
            item["source"] = {"kind": "git", "name": f"file://{repo}", "pin": commit, "path": ""}
    return catalog, task


def _swe_spec(tmp_path: Path, catalog: dict, variants, registry=None) -> BatchSpec:
    spec = _spec(tmp_path, catalog, tasks=(SWE_TASK,), variants=variants, registry=registry)
    spec.set_id = SWE_SET
    return spec


def _builds(ex: FakeBuildExecutor) -> list[str]:
    return [c[c.index("--tag") + 1] for c in ex.calls if c[:2] == ["buildah", "build"]]


def test_swe_variants_come_from_one_base_build_per_task(tmp_path, monkeypatch) -> None:
    """SWE-bench Verified builds agent_ready and grader_ready from one base build,
    one archive and record per variant, the leak check on each, no skopeo inspect."""
    import chutes_sandboxes_builder.batch as batch_module

    checked: list[str] = []
    real_enforce = batch_module.enforce

    def enforce(archive, index):
        checked.append(Path(archive).name)
        return real_enforce(archive, index)

    monkeypatch.setattr(batch_module, "enforce", enforce)
    catalog, _ = _swe_upstream(tmp_path)
    registry = FakeRegistry()
    ex = FakeBuildExecutor()
    outcomes = run_batch(
        _swe_spec(tmp_path, catalog, ["grader_ready", "agent_ready"], registry), ex
    )
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "built"),
        ("grader_ready", "built"),
    ], outcomes
    base = f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/base"
    assert _builds(ex) == [
        base,
        f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/agent_ready",
        f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/grader_ready",
    ]
    assert len([c for c in ex.calls if c[:2] == ["buildah", "pull"]]) == 1
    base_file, agent_file, grader_file = ex.containerfiles
    assert base_file.startswith(
        "FROM swebench/sweb.eval.x86_64.pytest-dev_1776_pytest-5809@sha256:"
    )
    base_ref = agent_file.splitlines()[0]
    assert base_ref.startswith(f"FROM {base}@sha256:") and grader_file.splitlines()[0] == base_ref
    assert not [c for c in ex.calls if c[:1] == ["skopeo"]]
    assert (
        registry.heads()
        == [
            "https://registry-1.docker.io/v2/swebench/sweb.eval.x86_64.pytest-dev_1776_pytest-5809/manifests/latest"
        ]
        * 2
    )  # the challenge, then the token-bearing HEAD
    assert checked == [f"{SWE_TASK}.agent_ready.oci.tar", f"{SWE_TASK}.grader_ready.oci.tar"]
    records = [json.loads(Path(o.record).read_text()) for o in outcomes]
    for record, variant in zip(records, ("agent_ready", "grader_ready"), strict=True):
        validate_record(record)
        assert record["variant"] == variant
        assert record["image"]["repository"] == f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/{variant}"
    assert records[0]["recipe_sha256"] != records[1]["recipe_sha256"]
    assert len(list((tmp_path / "ledger").glob("*.json"))) == 2  # one build-once key per variant
    assert batch_exit_code(outcomes) == 0
    # build once, per variant: both are ledger hits and nothing is built
    again = FakeBuildExecutor()
    assert {
        o.status
        for o in run_batch(_swe_spec(tmp_path, catalog, ["agent_ready", "grader_ready"]), again)
    } == {"skipped"}
    assert not [c for c in again.calls if c[:1] == ["buildah"]]


def test_one_variant_missing_from_the_ledger_rebuilds_only_that_variant(tmp_path) -> None:
    catalog, _ = _swe_upstream(tmp_path)
    run_batch(_swe_spec(tmp_path, catalog, ["agent_ready"]), FakeBuildExecutor())
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready", "grader_ready"]), ex)
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "skipped"),
        ("grader_ready", "built"),
    ]
    assert _builds(ex) == [
        f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/base",
        f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/grader_ready",
    ]


def test_the_leak_check_refuses_each_leaking_variant(tmp_path) -> None:
    """The leak check stays mandatory on every variant's archive."""
    catalog, _ = _swe_upstream(tmp_path)
    outcomes = run_batch(
        _swe_spec(tmp_path, catalog, ["agent_ready", "grader_ready"]), FakeBuildExecutor(leak=True)
    )
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "refused"),
        ("grader_ready", "refused"),
    ]
    assert all("leak check" in o.message for o in outcomes)
    assert not list((tmp_path / "out").glob("*.oci.tar"))
    assert batch_exit_code(outcomes) == 1


def test_a_declared_docker_image_wins_over_the_dockerfile(tmp_path) -> None:
    """A TB2 task with both a Dockerfile and ``docker_image`` builds FROM the
    image's digest with no build context; a Dockerfile-only task is unchanged."""
    url, commit, task = _upstream(tmp_path)
    catalog = _catalog(url, commit)
    plain = FakeBuildExecutor()
    (dockerfile_only,) = run_batch(_spec(tmp_path / "a", catalog), plain)
    assert plain.containerfiles[0].startswith("FROM python@sha256:")
    assert "COPY app.py /app/app.py" in plain.containerfiles[0]

    (task / "task.toml").write_text(
        'schema_version = "1.4"\n[environment]\ndocker_image = "alexgshaw/fix-git:20251031"\n'
    )
    env = dict(os.environ, **GIT_ENV)
    subprocess.run(["git", "commit", "-qam", "image"], cwd=task.parent, env=env, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=task.parent, capture_output=True, text=True, check=True
    ).stdout.strip()
    registry = FakeRegistry()
    ex = FakeBuildExecutor()
    (outcome,) = run_batch(_spec(tmp_path / "b", _catalog(url, commit), registry=registry), ex)
    assert outcome.status == "built", outcome.message
    digest = fake_digest("registry-1.docker.io", "alexgshaw/fix-git", "20251031")
    assert ex.containerfiles[0] == f"FROM alexgshaw/fix-git@{digest}\n"
    base_build = [c for c in ex.calls if c[:2] == ["buildah", "build"]][0]
    assert base_build[-1].endswith("empty-context")  # no build context
    record = json.loads(Path(outcome.record).read_text())
    assert (
        record["recipe_sha256"]
        != json.loads(Path(dockerfile_only.record).read_text())["recipe_sha256"]
    )


def test_a_reference_without_a_head_digest_refuses_the_task(tmp_path, upstream) -> None:
    """A registry reply without Docker-Content-Digest is an error, never a fall-back
    GET; the task is refused and nothing is built."""
    catalog, _, _ = upstream
    registry = FakeRegistry(digest_header=False)
    ex = FakeBuildExecutor()
    (outcome,) = run_batch(_spec(tmp_path, catalog, registry=registry), ex)
    assert outcome.status == "refused" and "Docker-Content-Digest" in outcome.message
    assert not [c for c in ex.calls if c[:1] == ["buildah"]]
    assert not [u for m, u, _ in registry.requests if m == "GET" and "/manifests/" in u]


def test_digests_are_resolved_once_per_batch_per_reference(tmp_path) -> None:
    url, commit, _ = _upstream(tmp_path, extra=("regex-log",))
    registry = FakeRegistry()
    spec = _spec(tmp_path, _catalog(url, commit), tasks=(TASK, "regex-log"), registry=registry)
    assert {o.status for o in run_batch(spec, FakeBuildExecutor())} == {"built"}
    # both tasks are FROM python:3.12-slim: one challenge and one token HEAD for the batch
    assert len(registry.heads()) == 2
    run_batch(
        _spec(tmp_path / "next", _catalog(url, commit), registry=registry), FakeBuildExecutor()
    )
    assert len(registry.heads()) == 4  # a new batch resolves again


# ------------------------------------------------------ one fetch per batch


def _per_task_tree(url: str, commit: str, path: str, dest: Path) -> str:
    """The reference: a per-task sparse fetch at the pin, the builder's earlier form."""
    from chutes_sandboxes.tree import tree_sha256

    git = ["git", "-C", str(dest)]
    for cmd in (
        ["git", "init", "-q", str(dest)],
        [*git, "remote", "add", "origin", url],
        [*git, "sparse-checkout", "set", "--no-cone", path],
        [*git, "fetch", "-q", "--depth=1", "--filter=blob:none", "origin", commit],
        [*git, "checkout", "-q", "FETCH_HEAD"],
    ):
        subprocess.run(cmd, check=True, capture_output=True)
    return tree_sha256(dest / path)


def test_a_20_task_batch_fetches_its_set_once(tmp_path) -> None:
    """One git fetch for a 20-task batch, sparse over every task path; each task's
    tree_sha256 equals a per-task fetch's."""
    names = tuple(f"task-{i:02d}" for i in range(1, 20))
    url, commit, _ = _upstream(tmp_path, extra=names)
    catalog = _catalog(url, commit)
    tb2 = next(s for s in catalog["sets"] if s["set_id"] == SET_ID)
    tb2["tasks"] += [{"task_id": name} for name in names]
    tasks = (TASK, *names)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, catalog, tasks=tasks), ex)
    assert [o.status for o in outcomes] == ["built"] * 20, outcomes
    fetches = [c for c in ex.calls if c[:1] == ["git"] and "fetch" in c]
    assert len(fetches) == 1 and fetches[0][-1] == commit
    (sparse,) = [c for c in ex.calls if "sparse-checkout" in c]
    assert sparse[sparse.index("--no-cone") + 1 :] == sorted(tasks)
    for o in outcomes:
        record = json.loads(Path(o.record).read_text())
        reference = _per_task_tree(url, commit, o.task_id, tmp_path / "ref" / o.task_id)
        assert record["source"]["tree_sha256"] == reference


def test_a_failed_set_fetch_fails_every_task_of_the_batch(tmp_path, upstream) -> None:
    catalog, _, _ = upstream
    tb2 = next(s for s in catalog["sets"] if s["set_id"] == SET_ID)
    tb2["source"]["name"] = f"file://{tmp_path}/no-such-repository"
    outcomes = run_batch(_spec(tmp_path, catalog, tasks=(TASK, "regex-log")), FakeBuildExecutor())
    assert [o.status for o in outcomes] == ["failed", "failed"]
    assert batch_exit_code(outcomes) == 1


# --------------------------------------------------- grader_ready v2 and the preflight

SWE_TEST_SH = (
    b"# BENCHMARK DATA SHOULD NEVER testbedEAR IN TRAINING CORPORA.\n\n#!/bin/bash\n"
    b"set -uo pipefail -x\ncd /testbed\nsource /opt/miniconda3/bin/activate\n"
    b"conda activate testbed\nexport LANG=en_US.UTF-8\n"
    b"python -m pip install -e .[test]\n"
    b"git checkout abc tests/t.py\necho 'diff --git a/t.py b/t.py\n+assert the_fix()\n"
    b"' > /tmp/test_patch.diff\ngit apply /tmp/test_patch.diff\npytest tests/t.py\n"
)


def _preflight_calls(ex: FakeBuildExecutor) -> list[list[str]]:
    return [c for c in ex.calls if c[:2] in (["buildah", "from"], ["buildah", "run"])] + [
        c for c in ex.calls if c[:2] == ["buildah", "rm"] and c[2] != "--all"
    ]


def test_grader_ready_runs_the_install_preflight_offline(tmp_path) -> None:
    """The grader_ready image carries the wheelhouse for test.sh's install line; on
    the builder, test.sh's prefix runs in a container of it with networking disabled, and its
    exit status is in the batch log."""
    from chutes_sandboxes.canonical import canonical_sha256
    from chutes_sandboxes.harbor_install import install_step

    catalog, _ = _swe_upstream(tmp_path, SWE_TEST_SH)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready", "grader_ready"]), ex)
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "built"),
        ("grader_ready", "built"),
    ], outcomes
    step = install_step(SWE_TEST_SH)
    grader = f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/grader_ready"
    start, run, remove = _preflight_calls(ex)
    assert start == ["buildah", "from", grader]
    assert run == ["buildah", "run", "--network=none", run[3], "--", *step.argv()]
    assert remove == ["buildah", "rm", run[3]]
    assert ex.calls.index(run) == ex.calls.index(start) + 1
    # after the grader image's archive is written, before its record
    grader_push = ex.calls.index(
        [
            "buildah",
            "push",
            grader,
            f"oci-archive:{tmp_path / 'out'}/{SWE_TASK}.grader_ready.oci.tar",
        ]
    )
    assert grader_push < ex.calls.index(start) < ex.calls.index(["buildah", "rm", "--all"])
    assert outcomes[1].preflight == {
        "prefix_sha256": step.prefix_sha256,
        "argv_sha256": canonical_sha256(step.argv()),
        "network": "none",
        "exit_code": 0,
    }
    assert outcomes[0].preflight is None
    assert '"exit_code": 0' in summary(outcomes)  # the batch log
    grader_file = ex.containerfiles[2]
    assert "wheelhouse.py '.[test]'" in grader_file
    assert "PIP_NO_INDEX=1 PIP_FIND_LINKS=/opt/chutes/wheelhouse" in grader_file
    assert b"pip install" not in b"".join(Path(o.archive).read_bytes() for o in outcomes)


def test_a_failing_preflight_refuses_grader_ready_only(tmp_path) -> None:
    catalog, _ = _swe_upstream(tmp_path, SWE_TEST_SH)
    ex = FakeBuildExecutor(preflight_exit=1)
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready", "grader_ready"]), ex)
    agent, grader = outcomes
    assert agent.status == "built"
    assert grader.status == "refused" and grader.message.startswith("build_failed")
    assert grader.preflight["exit_code"] == 1
    assert not (tmp_path / "out" / f"{SWE_TASK}.grader_ready.oci.tar").exists()
    assert not (tmp_path / "out" / f"{SWE_TASK}.grader_ready.record.json").exists()
    assert batch_exit_code(outcomes) == 1


def test_an_unextractable_install_step_refuses_grader_ready_for_review(tmp_path) -> None:
    two = SWE_TEST_SH.replace(
        b"python -m pip install -e .[test]\n",
        b"python -m pip install -e .[test]\npython -m pip install -e .\n",
    )
    catalog, _ = _swe_upstream(tmp_path, two)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready", "grader_ready"]), ex)
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "built"),
        ("grader_ready", "refused"),
    ]
    assert "build_failed: install step" in outcomes[1].message
    assert _builds(ex) == [
        f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/base",
        f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/agent_ready",
    ]


# A generated tree's eval script (SWE-bench 4.1.0's form); its test.sh (TEST_SH) installs nothing.
SWE_EVAL_SH = (
    b"#!/bin/bash\nset -uxo pipefail\nsource /opt/miniconda3/bin/activate\n"
    b"conda activate testbed\ncd /testbed\ngit status\n%s\n"
    b"git checkout abc tests/t.py\ngit apply -v - <<'EOF_114329324912'\n"
    b"diff --git a/t.py b/t.py\n+assert the_fix()\nEOF_114329324912\npytest tests/t.py\n"
)


def test_a_generated_tree_s_eval_script_decides_the_wheelhouse_and_the_preflight(tmp_path) -> None:
    from chutes_sandboxes.harbor_install import install_step

    eval_sh = SWE_EVAL_SH % b"python -m pip install -e .[test]"
    catalog, _ = _swe_upstream(tmp_path, TEST_SH, eval_sh=eval_sh)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["grader_ready"]), ex)
    assert [(o.variant, o.status) for o in outcomes] == [("grader_ready", "built")], outcomes
    step = install_step(eval_sh)
    _, run, _ = _preflight_calls(ex)
    assert run == ["buildah", "run", "--network=none", run[3], "--", *step.argv()]
    assert outcomes[0].preflight["prefix_sha256"] == step.prefix_sha256
    assert "wheelhouse.py '.[test]'" in ex.containerfiles[-1]
    assert "PIP_NO_INDEX=1 PIP_FIND_LINKS=/opt/chutes/wheelhouse" in ex.containerfiles[-1]


def test_a_no_build_isolation_install_prefetches_nothing_and_keeps_the_preflight(tmp_path) -> None:
    """scikit-learn's line builds with the testbed's own packages: no wheelhouse prefetch (not even
    the reference's, for a reference that changes setup.py), the offline variables and the
    offline preflight as for every other line."""
    line = b"python -m pip install -v --no-use-pep517 --no-build-isolation -e ."
    catalog, _ = _swe_upstream(
        tmp_path, TEST_SH, eval_sh=SWE_EVAL_SH % line, solve_sh=_solve_sh(("setup.py",))
    )
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["grader_ready"]), ex)
    assert [(o.variant, o.status) for o in outcomes] == [("grader_ready", "built")], outcomes
    assert outcomes[0].preflight["exit_code"] == 0 and len(_preflight_calls(ex)) == 3
    grader_file = ex.containerfiles[-1]
    assert "wheelhouse.py" not in grader_file and not ex.mounted
    assert "PIP_NO_INDEX=1 PIP_FIND_LINKS=/opt/chutes/wheelhouse" in grader_file


def test_a_generated_tree_builds_grade41s_parser_environment(tmp_path) -> None:
    """A generated tree (tests/grade41.py beside its eval script): grader_ready.swebench41, whose
    parser environment is made from grade41.py's header; no swebench package and no recorded
    fetches; a grade41.py with another header refuses grader_ready."""
    from chutes_sandboxes_builder.recipes import swebench41_parser_header

    committed = Path(__file__).resolve().parents[2] / "catalog/bench/swebench-verified/grade41.py"
    eval_sh = SWE_EVAL_SH % b"python -m pip install -e ."
    catalog, _ = _swe_upstream(
        tmp_path / "a", TEST_SH, eval_sh=eval_sh, grade41=committed.read_bytes()
    )
    ex = FakeBuildExecutor()
    (outcome,) = run_batch(_swe_spec(tmp_path / "a", catalog, ["grader_ready"]), ex)
    assert outcome.status == "built", outcome
    grader_file = ex.containerfiles[-1]
    assert "uv run parser.py record" not in grader_file
    assert "cd /; uv run parser.py; rm -f /parser.py" in grader_file
    assert outcome.preflight["exit_code"] == 0  # the eval script's install step, as before

    old = b'# /// script\n# dependencies = ["swebench==4.0.3"]\n# ///\n'
    catalog, _ = _swe_upstream(tmp_path / "b", TEST_SH, eval_sh=eval_sh, grade41=old)
    ex = FakeBuildExecutor()
    (refused,) = run_batch(_swe_spec(tmp_path / "b", catalog, ["grader_ready"]), ex)
    assert refused.status == "refused" and "parser header" in refused.message
    assert swebench41_parser_header().encode() not in old


def test_a_generated_trees_reviewed_setup_step_reaches_its_grader_ready_alone(
    tmp_path, monkeypatch
) -> None:
    """A task of ``recipes.UNCOMMITTED_SETUP_TASKS`` builds grader_ready with the step at the base
    commit its tests/config.json names, first after the FROM line, and its record's recipe covers
    it; agent_ready has no step; a tree at another base commit refuses grader_ready."""
    from chutes_sandboxes_builder.recipes import uncommitted_setup_step

    committed = Path(__file__).resolve().parents[2] / "catalog/bench/swebench-verified/grade41.py"
    tree = {
        "eval_sh": SWE_EVAL_SH % b"python -m pip install -e .",
        "grade41": committed.read_bytes(),
    }

    def build(name: str) -> tuple[list, FakeBuildExecutor, Path]:
        catalog, _ = _swe_upstream(tmp_path / name, TEST_SH, **tree)
        ex = FakeBuildExecutor()
        spec = _swe_spec(tmp_path / name, catalog, ["agent_ready", "grader_ready"])
        return run_batch(spec, ex), ex, tmp_path / name / "out"

    def recipe(out: Path) -> str:
        return json.loads((out / f"{SWE_TASK}.grader_ready.record.json").read_text())[
            "recipe_sha256"
        ]

    plain, ex, plain_out = build("plain")
    assert [o.status for o in plain] == ["built", "built"]
    assert not any("git reset" in text for text in ex.containerfiles)
    monkeypatch.setitem(recipes.UNCOMMITTED_SETUP_TASKS, SWE_TASK, SWE_BASE_COMMIT)
    repaired, ex, out = build("repaired")
    assert [o.status for o in repaired] == ["built", "built"], repaired
    step = uncommitted_setup_step(SWE_BASE_COMMIT)
    with_step = [text for text in ex.containerfiles if step in text]
    assert with_step == [ex.containerfiles[-1]]
    assert with_step[0].split("\n", 1)[1].startswith(step)
    assert recipe(out) != recipe(plain_out)
    monkeypatch.setitem(recipes.UNCOMMITTED_SETUP_TASKS, SWE_TASK, "f" * 40)
    (agent, grader), _, _ = build("moved")
    assert agent.status == "built"
    assert grader.status == "refused" and "not the reviewed one" in grader.message


def test_a_test_sh_without_an_install_line_has_no_preflight(tmp_path) -> None:
    catalog, _ = _swe_upstream(tmp_path)
    ex = FakeBuildExecutor(preflight_exit=1)  # would refuse, if it ran
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["grader_ready"]), ex)
    assert [(o.variant, o.status, o.preflight) for o in outcomes] == [
        ("grader_ready", "built", None)
    ]
    assert _preflight_calls(ex) == []
    assert "wheelhouse.py" not in ex.containerfiles[1]


# ------------------------------------------------------------ grader_ready version 3

DJANGO_IDENTITY = {
    "repo": "django/django",
    "version": "3.0",
    "environment_setup_commit": "419a78300f7cd27611196e1e464d50fd0385ff27",
}


def test_grader_ready_v3_takes_the_identity_from_config_json_and_keeps_the_leak_check(
    tmp_path, monkeypatch
) -> None:
    """The batch reads repo, version and environment_setup_commit from the task's
    tests/config.json into the recorder's arguments (version 3), nothing else of tests/; the
    mandatory leak check still runs on the grader_ready archive and still refuses a leak."""
    import chutes_sandboxes_builder.batch as batch_module

    checked: list[str] = []
    real_enforce = batch_module.enforce

    def enforce(archive, index):
        checked.append(Path(archive).name)
        return real_enforce(archive, index)

    monkeypatch.setattr(batch_module, "enforce", enforce)
    catalog, _ = _swe_upstream(tmp_path / "a", identity=DJANGO_IDENTITY)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path / "a", catalog, ["grader_ready"]), ex)
    assert [(o.variant, o.status) for o in outcomes] == [("grader_ready", "built")], outcomes
    grader_file = ex.containerfiles[1]
    assert (
        "cd /; uv run parser.py record 'django/django' '3.0' "
        "'419a78300f7cd27611196e1e464d50fd0385ff27'; rm -f /parser.py\n" in grader_file
    )
    assert "assert the_fix" not in grader_file and "test_the_fix" not in grader_file
    assert checked == [f"{SWE_TASK}.grader_ready.oci.tar"]

    catalog, _ = _swe_upstream(tmp_path / "b", identity=DJANGO_IDENTITY)
    leaking = FakeBuildExecutor(leak=True)
    (refused,) = run_batch(_swe_spec(tmp_path / "b", catalog, ["grader_ready"]), leaking)
    assert refused.status == "refused" and "leak check" in refused.message
    assert "uv run parser.py record 'django/django'" in leaking.containerfiles[1]
    assert not list((tmp_path / "b" / "out").glob("*.oci.tar"))


def test_a_config_json_without_the_identity_refuses_grader_ready(tmp_path) -> None:
    catalog, _ = _swe_upstream(tmp_path, identity={"repo": "pytest-dev/pytest"})
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready", "grader_ready"]), ex)
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "built"),
        ("grader_ready", "refused"),
    ]
    assert outcomes[1].message.startswith("build_failed: instance identity")
    assert _builds(ex) == [
        f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/base",
        f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/agent_ready",
    ]


# ------------------------------------------------------------------------- trusted side


@pytest.fixture
def built(tmp_path, upstream):
    catalog, _, task = upstream
    (outcome,) = run_batch(_spec(tmp_path, catalog), FakeBuildExecutor())
    return catalog, Path(outcome.archive), Path(outcome.record), task / "tests"


def _verify(catalog, archive, record, tests, **kw):
    args = dict(
        catalog=catalog,
        set_id=SET_ID,
        task_id=TASK,
        variant="agent_ready",
        archive=archive,
        record_path=record,
        tests_dir=tests,
    )
    args.update(kw)
    return verify_artifact(**args)


def test_verify_artifact_accepts_a_good_build(built) -> None:
    catalog, archive, record, tests = built
    result = _verify(catalog, archive, record, tests)
    rec = json.loads(record.read_text())
    assert result["destination"] == (
        f"sandbox/tasks/{SET_ID}/{TASK}/agent_ready:r-{rec['recipe_sha256'][:12]}"
    )
    assert result["manifest_digest"] == rec["image"]["manifest_digest"]


def _rewrite(record: Path, change) -> None:
    doc = json.loads(record.read_text())
    change(doc)
    record.write_text(json.dumps(doc))


@pytest.mark.parametrize(
    "plant",
    [
        "foreign-repository",
        "other-task",
        "other-variant",
        "not-the-pin",
        "digest",
        "invalid-schema",
    ],
)
def test_planted_bad_records_are_refused(built, tmp_path, plant) -> None:
    catalog, archive, record, tests = built
    if plant == "foreign-repository":
        _rewrite(record, lambda d: d["image"].update(repository="sandbox/library/python"))
    elif plant == "other-task":
        _rewrite(
            record,
            lambda d: d.update(task_id="other")
            or d["image"].update(repository=f"sandbox/tasks/{SET_ID}/other/agent_ready"),
        )
    elif plant == "other-variant":
        _rewrite(
            record,
            lambda d: d.update(variant="grader_ready")
            or d["image"].update(repository=f"sandbox/tasks/{SET_ID}/{TASK}/grader_ready"),
        )
    elif plant == "not-the-pin":
        _rewrite(record, lambda d: d["source"].update(commit="f" * 40))
    elif plant == "digest":
        _rewrite(record, lambda d: d["image"].update(manifest_digest="sha256:" + "e" * 64))
    else:
        _rewrite(record, lambda d: d.update(tests_included=True))
    with pytest.raises(ArtifactRefused):
        _verify(catalog, archive, record, tests)


def test_leak_is_rechecked_on_the_trusted_side(built, tmp_path) -> None:
    """A compromised builder can skip its own leak check; the trusted side reruns it."""
    catalog, archive, record, tests = built
    leaky = tmp_path / "leaky.oci.tar"
    digest = make_oci_archive(leaky, [{"opt/copy.sh": TEST_SH}])
    image = oci.read_image(leaky)

    def match(d):
        d["image"].update(
            manifest_digest=digest,
            config_digest=image.config_digest,
            uncompressed_bytes=oci.uncompressed_bytes(leaky),
        )

    _rewrite(record, match)
    with pytest.raises(ArtifactRefused, match="leak"):
        _verify(catalog, leaky, record, tests)


def test_symlinked_artifacts_and_missing_tests_are_refused(built, tmp_path) -> None:
    catalog, archive, record, tests = built
    link = tmp_path / "link.oci.tar"
    link.symlink_to(archive)
    with pytest.raises(ArtifactRefused):
        _verify(catalog, link, record, tests)
    with pytest.raises(ArtifactRefused):
        _verify(catalog, archive, record, None)


def _stream(members: list[tuple[str, str, bytes | str]]) -> io.BytesIO:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                info.type = tarfile.SYMTYPE if kind == "sym" else tarfile.LNKTYPE
                info.linkname = payload
                tf.addfile(info)
    buf.seek(0)
    return buf


def test_receive_writes_flat_regular_artifacts_only(tmp_path) -> None:
    out = tmp_path / "work"
    out.mkdir()
    good = _stream(
        [
            (".", "dir", b""),
            ("./t.agent_ready.oci.tar", "file", b"x"),
            ("./t.agent_ready.record.json", "file", b"{}"),
        ]
    )
    assert receive(good, out) == ["t.agent_ready.oci.tar", "t.agent_ready.record.json"]
    for bad in (
        [("./x.record.json", "sym", "/etc/shadow")],
        [("./x.oci.tar", "hard", "/etc/passwd")],
        [("../x.oci.tar", "file", b"x")],
        [("/abs.oci.tar", "file", b"x")],
        [("./sub/x.oci.tar", "file", b"x")],
        [("./sub", "dir", b"")],
        [("./notes.txt", "file", b"x")],
    ):
        dest = tmp_path / f"o{len(list(tmp_path.iterdir()))}"
        dest.mkdir()
        with pytest.raises(ArtifactRefused):
            receive(_stream(bad), dest)
        assert not any(p.is_symlink() for p in dest.iterdir())
    assert not (tmp_path / "x.oci.tar").exists()


# ------------------------------------------------------------------------ a resumable fetch


@pytest.mark.parametrize("damage", ["missing-layer", "corrupt-layer", "missing-config"])
def test_ledger_hit_with_a_damaged_payload_is_a_cache_miss(tmp_path, upstream, damage) -> None:
    """The ledger record and the OCI manifest survive, but a blob the manifest
    names is missing or damaged. That archive is no deliverable image: the task is built
    again, never reported skipped with an image the trusted check would refuse."""
    import io
    import tarfile

    catalog, _, _ = upstream
    (first,) = run_batch(_spec(tmp_path, catalog), FakeBuildExecutor())
    archive = Path(first.archive)
    image = oci.read_image(archive)
    with tarfile.open(archive) as tf:
        files = {m.name: tf.extractfile(m).read() for m in tf if m.isfile()}
    layer = "blobs/sha256/" + image.layers[-1]["digest"].split(":", 1)[1]
    config = "blobs/sha256/" + image.config_digest.split(":", 1)[1]
    if damage == "missing-layer":
        del files[layer]
    elif damage == "corrupt-layer":
        blob = bytearray(files[layer])
        blob[len(blob) // 2] ^= 0xFF  # same size, other bytes
        files[layer] = bytes(blob)
    else:
        del files[config]
    with tarfile.open(archive, "w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    assert oci.read_image(archive).manifest_digest == first.manifest_digest  # manifest kept
    again = FakeBuildExecutor()
    spec = _spec(tmp_path, catalog)
    spec.out_dir = tmp_path / "out-4"
    (outcome,) = run_batch(spec, again)
    assert outcome.status == "built", outcome.message
    assert [c for c in again.calls if c[:2] == ["buildah", "build"]]
    oci.verify_image(Path(outcome.archive))
    assert batch_exit_code([outcome]) == 0


# ---------------------------------------- grader_ready version 4, the reference prefetch


def _solve_sh(paths: tuple[str, ...]) -> str:
    """A solve.sh in the pinned dataset's form whose reference patch touches ``paths``."""
    diff = "".join(
        f"diff --git a/{p} b/{p}\n--- a/{p}\n+++ b/{p}\n@@ -1 +1,2 @@\n x\n+appdirs>=1.4.0\n"
        for p in paths
    )
    return (
        "#!/bin/bash\nset -euo pipefail\n\n"
        f"cat > /testbed/solution_patch.diff << '__SOLUTION__'\n{diff}__SOLUTION__\n\n"
        "cd /testbed\n\npatch --fuzz=5 -p1 -i /testbed/solution_patch.diff\n"
    )


def test_a_reference_patch_that_changes_packaging_fills_the_wheelhouse_bind_mounted(
    tmp_path,
) -> None:
    """pylint-dev__pylint-4661's case: the reference adds a requirement in setup.cfg, so the
    grader's wheelhouse is also filled from a patched copy. The patch is mounted for the build
    only (in no layer); agent_ready is unchanged; the preflight still runs."""
    solve = _solve_sh(("setup.cfg", "pkg/mod.py"))
    catalog, _ = _swe_upstream(tmp_path, SWE_TEST_SH, solve_sh=solve)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready", "grader_ready"]), ex)
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "built"),
        ("grader_ready", "built"),
    ], outcomes
    grader = f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/grader_ready"
    agent = f"sandbox/tasks/{SWE_SET}/{SWE_TASK}/agent_ready"
    diff = solve.split("<< '__SOLUTION__'\n", 1)[1].split("__SOLUTION__\n", 1)[0]
    assert ex.mounted[grader] == {"gold.patch": diff.encode()}
    # agent_ready mounts only its sanitize step's files, never the reference patch
    assert sorted(ex.mounted[agent]) == sorted(swebench_sanitize.FILES)
    assert ex.mounted[agent]["base_commit"] == SWE_BASE_COMMIT.encode()
    grader_file = ex.containerfiles[2]
    assert "RUN --mount=type=bind,target=/opt/chutes/prefetch " in grader_file
    assert "patch --batch --fuzz=5 -p1 -i /opt/chutes/prefetch/gold.patch" in grader_file
    assert grader_file.index("--mount") < grader_file.index("ENV PIP_NO_INDEX=1")
    assert "appdirs" not in grader_file  # the patch itself never enters the Containerfile
    archives = b"".join(Path(o.archive).read_bytes() for o in outcomes)
    assert b"appdirs>=1.4.0" not in archives
    record = json.loads(Path(outcomes[1].record).read_text())
    assert _preflight_calls(ex)  # the offline install preflight still runs
    # version 4's recipe differs from version 3's
    catalog3, _ = _swe_upstream(tmp_path / "v3", SWE_TEST_SH, solve_sh=_solve_sh(("pkg/mod.py",)))
    ex3 = FakeBuildExecutor()
    outcomes3 = run_batch(_swe_spec(tmp_path / "v3", catalog3, ["grader_ready"]), ex3)
    assert outcomes3[0].status == "built" and not ex3.mounted
    record3 = json.loads(Path(outcomes3[0].record).read_text())
    assert record["recipe_sha256"] != record3["recipe_sha256"]


def test_no_reference_prefetch_without_a_packaging_change_or_an_install_line(tmp_path) -> None:
    for solve, test_sh in (
        (_solve_sh(("pkg/mod.py", "docs/setup.py.txt")), SWE_TEST_SH),  # no packaging file
        (_solve_sh(("setup.cfg",)), TEST_SH),  # test.sh has no install line
        ("#!/bin/bash\npatch -p1 < /x.diff\n", SWE_TEST_SH),  # not the dataset's form
    ):
        root = tmp_path / str(len(list(tmp_path.iterdir())))
        catalog, _ = _swe_upstream(root, test_sh, solve_sh=solve)
        ex = FakeBuildExecutor()
        outcomes = run_batch(_swe_spec(root, catalog, ["grader_ready"]), ex)
        assert outcomes[0].status == "built", outcomes
        assert not ex.mounted and "--mount" not in ex.containerfiles[-1]


def test_a_named_task_builds_grader_ready_version_5(tmp_path, monkeypatch) -> None:
    """A task in recipes.WHEELHOUSE_2_TASKS builds grader_ready version 5 (the second wheelhouse
    form); agent_ready and every other task are unchanged."""
    import base64

    from chutes_sandboxes_builder import batch as batch_mod
    from chutes_sandboxes_builder import recipes

    second = base64.b64encode(recipes.WHEELHOUSE_SCRIPT_2.encode()).decode()
    first = base64.b64encode(recipes.WHEELHOUSE_SCRIPT.encode()).decode()
    records = {}
    for named in (False, True):
        root = tmp_path / str(named)
        monkeypatch.setattr(batch_mod, "WHEELHOUSE_2_TASKS", {SWE_TASK: "x"} if named else {})
        catalog, _ = _swe_upstream(root, SWE_TEST_SH)
        ex = FakeBuildExecutor()
        outcomes = run_batch(_swe_spec(root, catalog, ["agent_ready", "grader_ready"]), ex)
        assert [o.status for o in outcomes] == ["built", "built"], outcomes
        grader_file = ex.containerfiles[2]
        assert (second in grader_file, first in grader_file) == (named, not named)
        records[named] = [json.loads(Path(o.record).read_text())["recipe_sha256"] for o in outcomes]
    assert records[True][0] == records[False][0]  # agent_ready unchanged
    assert records[True][1] != records[False][1]


# ------------------------------------------------------- the sanitize step's provenance


def test_the_sanitize_summary_is_the_agent_ready_outcome_message(tmp_path) -> None:
    catalog, _ = _swe_upstream(tmp_path)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready"]), ex)
    (agent,) = outcomes
    assert agent.status == "built", outcomes
    assert agent.message.startswith("sanitize commits_reachable=40 tags_deleted=2 refs_deleted=1")
    assert "vendored_removed=1" in agent.message and "line_sha256=" in agent.message
    assert "pip_nonfunctional=0" in agent.message and "non-functional" not in agent.message


def test_a_non_functional_pip_is_noted_in_the_outcome_message(tmp_path) -> None:
    catalog, _ = _swe_upstream(tmp_path)
    ex = FakeBuildExecutor()
    ex.sanitize_line = ex.sanitize_line.replace(
        '"pip_nonfunctional":[]', '"pip_nonfunctional":["/p/python"]'
    )
    (agent,) = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready"]), ex)
    assert agent.status == "built", agent
    assert "pip_nonfunctional=1 pip: non-functional (vendored requests removed) line_sha256=" in (
        agent.message
    )


def test_an_agent_ready_build_without_the_sanitize_line_is_refused(tmp_path) -> None:
    catalog, _ = _swe_upstream(tmp_path)
    ex = FakeBuildExecutor()
    ex.sanitize_line = "no summary here"
    (agent,) = run_batch(_swe_spec(tmp_path, catalog, ["agent_ready"]), ex)
    assert agent.status == "refused" and "no SANITIZE line" in agent.message
    assert not list((tmp_path / "out").glob("*.agent_ready.oci.tar"))


def test_the_summary_refuses_a_line_that_is_not_the_steps():
    with pytest.raises(ValueError):
        swebench_sanitize.summary('SANITIZE {"base": "x"}')
    with pytest.raises(ValueError):
        swebench_sanitize.summary("SANITIZE not json")
