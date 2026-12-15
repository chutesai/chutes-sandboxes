"""A Harbor task's ``openshell_image``: the agent image of an OpenShell variant run.

- the task list v1 (``catalog/sets.schema.json``, ``catalog.validate_catalog``): a task's optional
  ``openshell_image``, absent allowed and an explicit null refused. The schema carries the image
  object without its null branch, refused on a task of a set that is not Harbor or is graded
  ``separate_verifier``; the client's rules add a build in the task's own ``openshell_ready``
  repository with ``upstream_reference`` null, only where the task's ``image`` is set
  (``openshell_image_problem``); ``run_agent_image`` picks it for a variant run and ``image`` for
  a standard one;
- the API's closed refusal of a variant run on a task without one (``errors.VARIANT_NOT_AVAILABLE``),
  apart from ``variant_not_offered``;
- the candidate catalog (``catalog/candidate.schema.json``, ``catalog.validate_candidate``): a
  task's optional ``images.openshell_ready`` (keyed by the build record's role variant), a build in
  its own repository, only beside its ``agent_ready`` and never on a separate verifier's set;
- the generator (``catalog/generate.py``): an ``openshell_ready`` record becomes the candidate's
  ``images.openshell_ready``, and a listed task's ``openshell_image`` in x2;
- the seeding tool's oracle runs keep the task's ``agent_ready``.
"""

from __future__ import annotations

import copy

import jsonschema
import pytest
from chutes_sandboxes_runner import seed as seed_mod

from chutes_sandboxes import catalog as cat
from chutes_sandboxes import errors
from chutes_sandboxes.catalog import (
    CANDIDATE_SCHEMA,
    CANDIDATE_VARIANTS,
    OPENSHELL_IMAGE,
    OPENSHELL_READY,
    CatalogError,
    validate_candidate,
    validate_catalog,
)
from tests.unit.test_bench_core import (
    SET,
    _archive,
    _candidate_set,
    _h,
    _list,
    _list_set,
    _source,
    generate,
)
from tests.unit.test_generate import TB2, X2, _accept_passes, _where

SCHEMA_ERROR = jsonschema.ValidationError


def _built(variant: str, set_id: str = SET, task_id: str = "t-a") -> dict:
    return {
        "repository": f"sandbox/tasks/{set_id}/{task_id}/{variant}",
        "manifest_digest": "sha256:" + _h(f"digest:{set_id}/{task_id}/{variant}"),
        "build_record_sha256": _h(f"record:{set_id}/{task_id}/{variant}"),
        "upstream_reference": None,
    }


def _listed(**task_changes) -> dict:
    """A task list with one Harbor set whose task t-a has its agent_ready image and the given
    changes."""
    item = _list_set(tasks=["t-a"])
    item["tasks"][0]["image"] = _built("agent_ready")
    item["tasks"][0].update(task_changes)
    return _list(item)


# --------------------------------------------------------------------------- the task list


def test_a_task_lists_its_openshell_image_or_none() -> None:
    validate_catalog(_listed())  # absent: the task has none
    doc = _listed(openshell_image=_built(OPENSHELL_READY))
    validate_catalog(doc)
    task = doc["sets"][0]["tasks"][0]
    assert cat.openshell_image_problem(doc["sets"][0], task) is None
    assert cat.run_agent_image(task, variant=True) == _built(OPENSHELL_READY)
    assert cat.run_agent_image(task, variant=False) == _built("agent_ready")
    assert cat.run_agent_image(_listed()["sets"][0]["tasks"][0], variant=True) is None


BAD_IMAGES = {
    "null": None,
    "agent-ready-repository": _built("agent_ready"),
    "other-tasks-repository": _built(OPENSHELL_READY, task_id="t-b"),
    "other-sets-repository": _built(OPENSHELL_READY, set_id="other-set"),
    "an-import": dict(_built(OPENSHELL_READY), build_record_sha256=None),
    "an-upstream-reference": dict(_built(OPENSHELL_READY), upstream_reference="docker.io/x/y:1"),
    "a-short-digest": dict(_built(OPENSHELL_READY), manifest_digest="sha256:abc"),
    "an-extra-key": dict(_built(OPENSHELL_READY), kind="build"),
    "a-missing-key": {
        k: v for k, v in _built(OPENSHELL_READY).items() if k != "upstream_reference"
    },
}


# The schema carries the image object's shape without its null branch: these the schema refuses as
# well as the client's rules; every other case has the image object's shape and only the client's
# rules (the task's own openshell_ready repository, a build, upstream_reference null) refuse it.
SCHEMA_REFUSED = ("null", "a-short-digest", "an-extra-key", "a-missing-key")


@pytest.mark.parametrize("case", BAD_IMAGES)
def test_an_openshell_image_is_a_build_in_the_tasks_own_repository(case) -> None:
    doc = _listed(openshell_image=BAD_IMAGES[case])
    lax = {"type": "object"}  # a caller's own schema: the client's checks alone
    with pytest.raises(CatalogError, match="openshell_image is a build in the task's own"):
        validate_catalog(doc, schema=lax)
    with pytest.raises(SCHEMA_ERROR if case in SCHEMA_REFUSED else CatalogError):
        validate_catalog(doc)


def test_an_openshell_image_needs_the_tasks_image() -> None:
    doc = _listed(image=None, openshell_image=_built(OPENSHELL_READY))
    with pytest.raises(CatalogError, match="needs the task's image, over which it is built"):
        validate_catalog(doc)


def test_an_openshell_image_is_a_harbor_sets_tasks_only() -> None:
    item = {"set_id": "gpqa", "harness": "qa", "tasks": [{"task_id": "q1", "image": None}]}
    item["tasks"][0][OPENSHELL_IMAGE] = _built(OPENSHELL_READY, "gpqa", "q1")
    assert cat.openshell_image_problem(item, item["tasks"][0]) == (
        "openshell_image is for a Harbor set's task only"
    )
    assert cat.openshell_image_problem(item, {"task_id": "q1"}) is None


def test_an_openshell_image_is_refused_on_a_separate_verifiers_task() -> None:
    """The variant has no grader TD, and a separate verifier's tests are in its verifier image."""
    item = _list_set(mode="separate_verifier", tasks=["t-a"])
    item["tasks"][0].update(image=_built("agent_ready"), openshell_image=_built(OPENSHELL_READY))
    with pytest.raises(SCHEMA_ERROR):
        validate_catalog(_list(item))
    with pytest.raises(CatalogError, match="openshell_image is not for a task of a separate_"):
        validate_catalog(_list(item), schema={"type": "object"})
    del item["tasks"][0]["openshell_image"]
    validate_catalog(_list(item))
    for mode in ("shared", "patch_transfer"):
        other = _list_set(mode=mode, tasks=["t-a"])
        other["tasks"][0].update(
            image=_built("agent_ready"), openshell_image=_built(OPENSHELL_READY)
        )
        validate_catalog(_list(other))


def test_the_variants_closed_refusal_is_mirrored_apart_from_variant_not_offered() -> None:
    details = {"field": "tasks", "reason": "variant_not_available", "task_id": "t-a"}
    assert errors.VARIANT_NOT_AVAILABLE == "variant_not_available"
    assert errors.VARIANT_NOT_AVAILABLE_MESSAGE == (
        "The OpenShell variant is not available for this set"
    )
    assert errors.is_variant_not_available("invalid_request", details)
    assert not errors.is_variant_not_available("variant_not_offered", {"field": "tee"})
    assert not errors.is_variant_not_available("invalid_request", dict(details, field="tee"))
    assert not errors.is_variant_not_available("invalid_request", None)


# ----------------------------------------------------------------------- the candidate catalog


def _candidate(**images) -> dict:
    cset = _candidate_set(tasks=("t-a",), images=True)
    for variant, identity in images.items():
        cset["tasks"][0]["images"][variant] = identity
    return {"schema": CANDIDATE_SCHEMA, "sets": [cset]}


def _identity(variant: str, **changes) -> dict:
    built = _built(variant)
    del built["upstream_reference"]
    return {"kind": "build", **built, **changes}


def test_a_candidate_task_may_carry_its_openshell_ready_build() -> None:
    assert OPENSHELL_READY in CANDIDATE_VARIANTS
    validate_candidate(_candidate())  # absent: none
    validate_candidate(_candidate(openshell_ready=_identity(OPENSHELL_READY)))


@pytest.mark.parametrize(
    "identity",
    [
        None,
        {
            "kind": "import",
            "repository": "sandbox/docker.io/x/y",
            "manifest_digest": "sha256:" + "1" * 64,
            "source_reference": "docker.io/x/y:1",
        },
    ],
    ids=["null", "an-import"],
)
def test_a_candidates_openshell_ready_build_is_its_own_build(identity) -> None:
    with pytest.raises(SCHEMA_ERROR):
        validate_candidate(_candidate(openshell_ready=identity))


@pytest.mark.parametrize(
    "repository",
    [f"sandbox/tasks/{SET}/t-b/{OPENSHELL_READY}", f"sandbox/tasks/{SET}/t-a/agent_ready"],
    ids=["another-tasks", "another-variants"],
)
def test_a_candidates_openshell_ready_build_is_this_tasks_own_repository(repository) -> None:
    other = _identity(OPENSHELL_READY, repository=repository)
    with pytest.raises(CatalogError, match="openshell_ready is not this task's own build"):
        validate_candidate(_candidate(openshell_ready=other))


def test_a_candidates_openshell_ready_build_is_beside_its_agent_ready() -> None:
    alone = _candidate(agent_ready=None, openshell_ready=_identity(OPENSHELL_READY))
    with pytest.raises(CatalogError, match="built over the task's agent_ready, which it lacks"):
        validate_candidate(alone)
    doc = _candidate(openshell_ready=_identity(OPENSHELL_READY))
    doc["sets"][0]["grading_mode"] = "separate_verifier"
    with pytest.raises(CatalogError, match="not for a task of a separate_verifier set"):
        validate_candidate(doc)


# --------------------------------------------------------------------------- the generator


def _record(source: dict, variant: str, task_id: str) -> tuple[dict, str]:
    image = _built(variant, task_id=task_id)
    record = {
        "set_id": SET,
        "task_id": task_id,
        "variant": variant,
        "source": source,
        "image": {"repository": image["repository"], "manifest_digest": image["manifest_digest"]},
    }
    if variant == OPENSHELL_READY:
        # The builder's record names the agent_ready digest it was built over.
        record["openshell"] = {
            "agent_ready_digest": _built("agent_ready", task_id=task_id)["manifest_digest"]
        }
    return record, image["build_record_sha256"]


def test_generate_candidate_carries_an_openshell_ready_record(tmp_path) -> None:
    store, sha, trees = _archive(tmp_path)
    task_list = _list(_list_set(source=_source(pin=sha)))
    records = {}
    for variant in ("agent_ready", OPENSHELL_READY):
        source = {
            "repository": "chutes-sandboxes:catalog/bench_example.py",
            "commit": sha,
            "path": "tasks/t-a",
            "tree_sha256": trees["t-a"],
        }
        records[(SET, "t-a", variant)] = _record(source, variant, "t-a")

    def never(*args):
        raise AssertionError("a generated set is never fetched")

    doc = generate.generate_candidate(
        task_list, work=tmp_path / "work", records=records, fetch=never, generated_store=store
    )
    a, b = doc["sets"][0]["tasks"]
    assert a["images"][OPENSHELL_READY] == _identity(OPENSHELL_READY)
    assert a["images"]["agent_ready"] == _identity("agent_ready")
    assert OPENSHELL_READY not in b["images"]  # none registered: the key is absent
    validate_candidate(doc)
    # An openshell_ready record whose task has no agent_ready record: the candidate is refused.
    alone = {(SET, "t-a", OPENSHELL_READY): records[(SET, "t-a", OPENSHELL_READY)]}
    with pytest.raises(generate.GenerateError, match="which it lacks"):
        generate.generate_candidate(
            task_list, work=tmp_path / "w2", records=alone, fetch=never, generated_store=store
        )
    # Its source must be the task's pin and tree, as every record's.
    stale = copy.deepcopy(records)
    stale[(SET, "t-a", OPENSHELL_READY)][0]["source"]["tree_sha256"] = "f" * 64
    with pytest.raises(generate.GenerateError, match="differs from the candidate tree"):
        generate.generate_candidate(
            task_list, work=tmp_path / "w3", records=stale, fetch=never, generated_store=store
        )
    # A record built over another agent_ready than the one listed is never paired with it: a stale
    # openshell_ready record beside a rebuilt agent_ready, or one naming no base.
    for index, base in enumerate(("sha256:" + "e" * 64, None)):
        other = copy.deepcopy(records)
        record = other[(SET, "t-a", OPENSHELL_READY)][0]
        if base is None:
            del record["openshell"]
        else:
            record["openshell"]["agent_ready_digest"] = base
        with pytest.raises(generate.GenerateError, match="was built over agent_ready") as info:
            generate.generate_candidate(
                task_list,
                work=tmp_path / f"w4-{index}",
                records=other,
                fetch=never,
                generated_store=store,
            )
        assert _built("agent_ready")["manifest_digest"] in str(info.value)


@pytest.fixture
def x2(tmp_path) -> X2:
    return X2(tmp_path)


def test_x2_lists_a_tasks_openshell_image_beside_its_image(x2, monkeypatch) -> None:
    _accept_passes(monkeypatch)
    harbor = next(item for item in x2.candidate["sets"] if item["set_id"] == TB2)
    task = next(t for t in harbor["tasks"] if t["task_id"] == "regex-log")
    task["images"][OPENSHELL_READY] = x2.build(TB2, "regex-log", OPENSHELL_READY)
    line = x2.line(TB2, "regex-log")
    doc = x2.run(evidence=[line])
    where, listed = _where(doc, TB2, "regex-log")
    assert where == "listed"
    built = task["images"][OPENSHELL_READY]
    assert listed[OPENSHELL_IMAGE] == {
        "repository": built["repository"],
        "manifest_digest": built["manifest_digest"],
        "build_record_sha256": built["build_record_sha256"],
        "upstream_reference": None,
    }
    # The evidence key stays the agent_ready's: the variant image never enters it.
    assert listed["evidence"]["key"]["agent_image"] == task["images"]["agent_ready"]
    assert (
        listed["image"]["build_record_sha256"]
        == task["images"]["agent_ready"]["build_record_sha256"]
    )
    validate_catalog(doc)
    # A task without an openshell_ready build lists without the key.
    other = x2.run(evidence=[x2.line(TB2, "regex-log"), x2.line(TB2, "fix-git")])
    assert OPENSHELL_IMAGE not in _where(other, TB2, "fix-git")[1]


# ------------------------------------------------------------------------- the seeding tool


def test_an_oracle_run_request_keeps_the_agent_ready_beside_an_openshell_ready(tmp_path) -> None:
    doc = _candidate(openshell_ready=_identity(OPENSHELL_READY))
    validate_candidate(doc)
    ctx = seed_mod.SeedContext(
        mode="oracle-run",
        sweep="accepting",
        set_id=SET,
        cset=doc["sets"][0],
        candidate_sha256="c" * 64,
        client=None,  # type: ignore[arg-type]
        out=seed_mod.Output(tmp_path, "accepting"),
        api_url="https://sandbox.test",
    )
    body = seed_mod.build_run_request(ctx, ["t-a"])
    agent = doc["sets"][0]["tasks"][0]["images"]["agent_ready"]["build_record_sha256"]
    assert body["candidate"]["entries"] == {"t-a": {"agent": {"build_ref": agent}, "grader": None}}
