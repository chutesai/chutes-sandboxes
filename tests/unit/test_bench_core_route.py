"""The builder route of a ``generated`` set end to end, dry: the batch builds from the store's
archive, the record names the generator, the archive's sha256 and the task's path, the trusted
side verifies it, the candidate takes it, and the builder CLI passes the store. Uses
``build.catalog_input``, ``record.py`` and ``cli.py``."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from chutes_sandboxes_builder import batch
from chutes_sandboxes_builder.batch import BatchSpec, run_batch
from chutes_sandboxes_builder.build import BuildInputError, catalog_input
from chutes_sandboxes_builder.recipes import Overlay
from chutes_sandboxes_builder.record import validate_record
from chutes_sandboxes_builder.trusted import verify_artifact

from chutes_sandboxes.catalog import CANDIDATE_SCHEMA, validate_candidate
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.registry import FakeRegistry
from tests.unit.test_bench_core import GEN, SET, _archive, _candidate_set, _list, _list_set, _source
from tests.unit.test_bench_core import generate as generate_module


def _overlay(
    set_id: str, base_ref: str, task_id: str | None = None, base_user: str | None = None
) -> Overlay:
    return Overlay("agent_ready.example", 1, f"FROM {base_ref}\nRUN true\n")


@pytest.fixture
def route(tmp_path, monkeypatch):
    """A generated set's candidate (trees from its archive) and a batch spec over its store; the
    set's variant path and agent_ready overlay are this test's (the recipe dispatch is not the
    route under test)."""
    monkeypatch.setitem(batch.SET_VARIANTS, SET, ("base", "agent_ready"))
    monkeypatch.setattr(batch, "agent_ready", _overlay)
    store, sha, trees = _archive(tmp_path)
    cset = _candidate_set(pin=sha)
    for task in cset["tasks"]:
        task["tree_sha256"] = trees[task["task_id"]]
    catalog = {"schema": CANDIDATE_SCHEMA, "sets": [cset]}
    validate_candidate(catalog)
    spec = BatchSpec(
        batch="g1",
        set_id=SET,
        tasks=["t-a", "t-b"],
        variants=["agent_ready"],
        catalog=catalog,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=FakeRegistry().fetch,
        mirror="198.51.100.10:5002",
        clock=lambda: "2026-12-01T00:00:00Z",
        generated_store=store,
    )
    return spec, store, sha, trees


def test_catalog_input_takes_a_generated_source_by_its_archive(route) -> None:
    spec, _store, sha, trees = route
    inp = catalog_input(spec.catalog, SET, "t-a")
    assert (inp["kind"], inp["repository"], inp["commit"], inp["path"]) == (
        "generated",
        GEN,
        sha,
        "tasks/t-a",
    )
    assert inp["tree_sha256"] == trees["t-a"]
    bad = json.loads(json.dumps(spec.catalog))
    bad["sets"][0]["source"]["commit"] = "a" * 40
    with pytest.raises(BuildInputError, match="archive's sha256"):
        catalog_input(bad, SET, "t-a")


def test_a_generated_set_builds_from_its_archive_and_its_record_names_it(route) -> None:
    spec, _store, sha, trees = route
    ex = FakeBuildExecutor()
    outcomes = run_batch(spec, ex)
    assert [(o.task_id, o.variant, o.status) for o in outcomes] == [
        ("t-a", "agent_ready", "built"),
        ("t-b", "agent_ready", "built"),
    ], [o.message for o in outcomes]
    assert not [c for c in ex.calls if c[:1] == ["git"]]  # nothing is fetched
    for outcome in outcomes:
        record = json.loads(Path(outcome.record).read_text())
        validate_record(record)
        assert record["source"] == {
            "repository": GEN,
            "commit": sha,
            "path": f"tasks/{outcome.task_id}",
            "tree_sha256": trees[outcome.task_id],
        }
        tests = spec.work_dir / "src" / outcome.task_id / "tests"
        result = verify_artifact(
            catalog=spec.catalog,
            set_id=SET,
            task_id=outcome.task_id,
            variant="agent_ready",
            archive=Path(outcome.archive),
            record_path=Path(outcome.record),
            tests_dir=tests,
        )
        assert result["manifest_digest"] == record["image"]["manifest_digest"]


def test_a_batch_without_the_store_refuses_every_task(route) -> None:
    spec, *_ = route
    spec.generated_store = None
    outcomes = run_batch(spec, FakeBuildExecutor())
    assert {o.status for o in outcomes} == {"refused"}
    assert all("give --generated-store" in o.message for o in outcomes)


def test_the_candidate_takes_the_generated_sets_records(route, tmp_path) -> None:
    spec, store, sha, _ = route
    outcomes = run_batch(spec, FakeBuildExecutor())
    records = generate_module.load_records([Path(o.record) for o in outcomes])
    task_list = _list(_list_set(source=_source(pin=sha)))
    doc = generate_module.generate_candidate(
        task_list, work=tmp_path / "cw", records=records, generated_store=store
    )
    validate_candidate(doc)
    images = {t["task_id"]: t["images"]["agent_ready"] for t in doc["sets"][0]["tasks"]}
    assert images["t-a"]["repository"] == f"sandbox/tasks/{SET}/t-a/agent_ready"
    assert {i["build_record_sha256"] for i in images.values()} == set(
        sha for _, sha in records.values()
    )


def test_the_builder_cli_passes_the_store(route, tmp_path, monkeypatch) -> None:
    from chutes_sandboxes_builder import cli

    spec, store, *_ = route
    path = tmp_path / "candidate.json"
    path.write_text(json.dumps(spec.catalog))
    seen = []
    monkeypatch.setattr(batch, "run_batch", lambda s, ex: seen.append(s) or [])
    argv = ["run-batch", "--batch", "g1", "--set", SET, "--tasks", "t-a", "--variants", "base"]
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    argv += ["--catalog", str(path), "--catalog-sha256", pin]
    argv += ["--out", str(tmp_path / "o"), "--work", str(tmp_path / "w"), "--ledger", str(tmp_path)]
    argv += ["--vm", "sbx-tb-1", "--commit", "a" * 40, "--mirror", "198.51.100.10:5002"]
    cli.main([*argv, "--generated-store", str(store)])
    cli.main(argv)
    assert [s.generated_store for s in seen] == [store, None]
