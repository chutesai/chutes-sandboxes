"""Runner build records ``chutes.sandbox-runner-build-record.v2``.


Record v2 is v1 with the phase-budget key ``session_start`` and the harnesses ``harbor`` and
``qa``; this repository owns its schema and the sandbox API copies it. A v1 record is read by its
digest only (``build_record_sha256`` inside the signed chain), never against a field schema.

The schema is ``runner-build-record.v2.json`` beside this module (the sandbox API keeps a byte
copy). ``validate_runner_record`` applies the schema
and the rules the API's ``api/sandbox/runner_builds.py`` applies offline (``runner_builds
validate``), so a record this module accepts is one the API accepts:

* the record is canonical JSON (integers only), at most 16 MiB as a file;
* ``harness`` is ``harbor`` or ``qa`` (the QA runner, ``sandbox/runner/qa``);
* ``image.repository`` is exactly ``sandbox/runner/<harness>``;
* a ``qa`` record's ``tasks`` is empty and every other record's holds at least one (the schema);
* ``phase_budgets`` equals ``budgets.phase_budgets()`` (``run_overhead_seconds`` 2,580);
* each task's ``timeouts`` are Harbor's; no (set, task) repeats;
* ``closure.file_count`` is the number of files and ``files_sha256`` their canonical sha256;
* every closure check is true, and ``caches: "none"`` carries a passing cache probe.

**``tasks[]``.** Generated from the baked trees with the functions
``td_main`` and ``harbor_run`` use: timeouts from ``budgets.harbor_timeouts`` (the task's
``task.toml``), ``attempts_allowed`` 2, and ``tree_sha256`` from
``chutes_sandboxes.catalog.evidence_tree`` (the seeding tool keys oracle evidence
on it): the baked task directory's tree, and ``build_tree_sha256`` the same tree.

Every computed tree must equal the reviewed value the candidate catalog carries for the task, so
a baked tree that differs stops the build.

A QA runner bakes no task, set or task image: a QA run's items come from the API's pack store
(``GET /internal/v1/runs/{id}/qa/files/{sha256}``), so ``task_entries`` gives none for ``qa``.

**The baked view.** The image carries the record at ``/opt/runner/runner-build-record.json``
(``td_main.RECORD_PATH``) without ``image``, ``checks`` and ``builder``, which are known only
after the build and the probe (``baked_view``). The closure manifest therefore excludes that one
file: its bytes are the registered record's canonical subset, recomputable from it
(``check_baked``).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

import jsonschema
from chutes_sandboxes_runner import budgets

from chutes_sandboxes.canonical import NonCanonicalValue, canonical_bytes, canonical_sha256
from chutes_sandboxes.catalog import CatalogError, evidence_tree

SCHEMA_ID = "chutes.sandbox-runner-build-record.v2"
SCHEMA_PATH = Path(__file__).with_name("runner-build-record.v2.json")
RECORD_SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
MAX_RECORD_BYTES = 16 * 1024 * 1024
RUNNER_REPOSITORY_PREFIX = "sandbox/runner/"
HARNESSES = ("harbor", "qa")
QA_HARNESS = "qa"
REQUIRED_CHECKS = (
    "no_local_tools",
    "approved_sets",
    "forbidden_imports",
    "isolated_entry",
    "payloads_not_imported",
    "guard_exceptions_enforced",
    "swesmith_snapshot_only",
)
# The image's paths (td_main.RECORD_PATH, TASKS_ROOT).
IMAGE_ROOT = "/opt/runner"
BAKED_RECORD_PATH = "/opt/runner/runner-build-record.json"
IMAGE_TASKS_ROOT = "/opt/runner/tasks"
# Known only after the build and the probe; absent from the baked view.
POST_BUILD_FIELDS = ("image", "checks", "builder")

_VALIDATOR = jsonschema.Draft202012Validator(RECORD_SCHEMA)


class RunnerRecordError(ValueError):
    pass


# --------------------------------------------------------------------------- the validator


def _where(path: Iterable[Any]) -> str:
    return ".".join(str(part) for part in path) or "$"


def _schema_problems(document: Any) -> list[str]:
    problems = []
    for error in _VALIDATOR.iter_errors(document):
        where = _where(error.absolute_path)
        if error.validator == "additionalProperties" and isinstance(error.instance, dict):
            known = set(error.schema.get("properties") or {})
            for key in sorted(set(error.instance) - known):
                problems.append(f"{'' if where == '$' else where + '.'}{key}: unknown field")
        else:
            problems.append(f"{where}: {error.validator}")
    return sorted(set(problems))


def validate_runner_record(document: Any) -> dict[str, Any]:
    """The closed schema and every content rule (see the module docstring). Returns the
    document; raises ``RunnerRecordError`` naming the first rule it breaks."""
    if not isinstance(document, dict):
        raise RunnerRecordError("the runner build record is not an object")
    try:
        canonical_bytes(document)
    except NonCanonicalValue as exc:
        raise RunnerRecordError(f"the runner build record has no canonical form ({exc})") from None
    problems = _schema_problems(document)
    if problems:
        raise RunnerRecordError("runner build record fails its schema: " + ", ".join(problems))
    harness = document["harness"]
    expected = RUNNER_REPOSITORY_PREFIX + harness
    if document["image"]["repository"] != expected:
        raise RunnerRecordError(f"image.repository must be {expected}")
    try:
        phases = budgets.check_phases(document["phase_budgets"])
    except budgets.BudgetError as exc:
        raise RunnerRecordError(str(exc)) from None
    for key, value in budgets.phase_budgets().items():
        if phases[key] != value:
            raise RunnerRecordError(f"phase_budgets.{key} is {phases[key]}, not {value}")
    keys = set(budgets.HARBOR_TIMEOUT_KEYS)
    seen = set()
    for index, task in enumerate(document["tasks"]):
        if set(task["timeouts"]) != keys:
            raise RunnerRecordError(f"tasks[{index}].timeouts do not fit harness {harness}")
        key = (task["set_id"], task["task_id"])
        if key in seen:
            raise RunnerRecordError(f"tasks[{index}] repeats {key[0]}/{key[1]}")
        seen.add(key)
    closure = document["closure"]
    if closure["file_count"] != len(closure["files"]):
        raise RunnerRecordError("closure.file_count differs from the number of closure files")
    if closure["files_sha256"] != canonical_sha256(closure["files"]):
        raise RunnerRecordError("closure.files_sha256 is not the canonical sha256 of the files")
    failed = [name for name in REQUIRED_CHECKS if not document["checks"][name]]
    if failed:
        raise RunnerRecordError(f"closure checks failed: {failed}")
    if document["caches"] == "none" and not document["checks"]["cache_probe"]:
        raise RunnerRecordError('caches is "none" but the cache probe did not pass')
    if len(record_file_bytes(document)) > MAX_RECORD_BYTES:
        raise RunnerRecordError("the runner build record is over 16 MiB")
    return document


def runner_record_sha256(document: Mapping[str, Any]) -> str:
    """``build_record_sha256``: the sha256 of the record's canonical JSON (the sandbox
    API's ``runner_builds.record_sha256``)."""
    return canonical_sha256(document)


def record_file_bytes(document: Mapping[str, Any]) -> bytes:
    """The record file: its canonical JSON and one LF (the sandbox API's ``read_record_file``
    form)."""
    return canonical_bytes(document) + b"\n"


def read_record_file(path: Path) -> dict[str, Any]:
    """A record file: at most 16 MiB and exactly its canonical JSON (one trailing LF allowed)."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_RECORD_BYTES + 2)
    if len(data) > MAX_RECORD_BYTES:
        raise RunnerRecordError("the runner build record is over 16 MiB")
    body = data[:-1] if data.endswith(b"\n") else data
    try:
        document = json.loads(body)
        canonical = canonical_bytes(document)
    except (ValueError, NonCanonicalValue) as exc:
        raise RunnerRecordError(f"the runner build record is not canonical JSON ({exc})") from None
    if canonical != body:
        raise RunnerRecordError("the runner build record file is not its canonical JSON")
    return document


def baked_view(document: Mapping[str, Any]) -> dict[str, Any]:
    """The record as the image bakes it: without the fields known only after the build."""
    return {key: value for key, value in document.items() if key not in POST_BUILD_FIELDS}


def check_baked(document: Mapping[str, Any], baked: Mapping[str, Any]) -> None:
    """The image's baked record must be exactly the registered record's baked view."""
    if canonical_bytes(baked_view(document)) != canonical_bytes(dict(baked)):
        raise RunnerRecordError("the baked record is not the registered record's baked view")


# ------------------------------------------------------------------- the closure manifest


def _entry(path: Path, image_path: str) -> dict[str, Any]:
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode):
        target = os.readlink(path).encode("utf-8", "surrogateescape")
        return {
            "path": image_path,
            "sha256": hashlib.sha256(target).hexdigest(),
            "mode": st.st_mode & 0o177777,
            "size": len(target),
        }
    if not stat.S_ISREG(st.st_mode):
        raise RunnerRecordError(f"special file in the runner image: {image_path}")
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return {
        "path": image_path,
        "sha256": digest.hexdigest(),
        "mode": stat.S_IMODE(st.st_mode),
        "size": st.st_size,
    }


def closure_manifest(
    rootfs: Path, roots: Sequence[str], *, exclude: Iterable[str] = (BAKED_RECORD_PATH,)
) -> dict[str, Any]:
    """``closure``: every file at or under each of ``roots`` (image paths) in the extracted
    image ``rootfs``, as ``{path, sha256, mode, size}`` sorted by path. A regular file carries
    its content digest and permission bits; a symbolic link its target text's digest and size
    and its full mode (``0o120777``); directories are implied. ``exclude`` names image paths
    left out (the baked record)."""
    skip = set(exclude)
    files: dict[str, dict[str, Any]] = {}
    for root in roots:
        top = rootfs / root.lstrip("/")
        if top.is_symlink() or top.is_file():
            if root not in skip:
                files[root] = _entry(top, root)
            continue
        if not top.is_dir():
            raise RunnerRecordError(f"the runner image has no {root}")
        for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
            dirnames.sort()
            links = [d for d in dirnames if (Path(dirpath) / d).is_symlink()]
            for name in sorted(filenames + links):
                path = Path(dirpath) / name
                image_path = "/" + path.relative_to(rootfs).as_posix()
                if image_path not in skip:
                    files[image_path] = _entry(path, image_path)
    listed = [files[key] for key in sorted(files)]
    return {"file_count": len(listed), "files_sha256": canonical_sha256(listed), "files": listed}


def closure_file(closure: Mapping[str, Any], image_path: str) -> dict[str, Any]:
    for item in closure["files"]:
        if item["path"] == image_path:
            return item
    raise RunnerRecordError(f"{image_path} is not in the closure manifest")


# ---------------------------------------------------------------------------- tasks[]


def _candidate_set(candidate: Mapping[str, Any], set_id: str) -> dict[str, Any]:
    for item in candidate["sets"]:
        if item["set_id"] == set_id:
            return item
    raise RunnerRecordError(f"the candidate catalog has no set {set_id!r}")


def harbor_entries(
    candidate: Mapping[str, Any],
    set_id: str,
    tasks_root: Path,
    *,
    image_tasks_root: str = IMAGE_TASKS_ROOT,
) -> list[dict[str, Any]]:
    """One entry per task of the Harbor set at its pin (every candidate task): the baked
    directory ``<tasks_root>/<set>/<task>`` must hash to the candidate's tree."""
    cset = _candidate_set(candidate, set_id)
    if cset["harness"] != "harbor":
        raise RunnerRecordError(f"{set_id} is not a Harbor set")
    entries = []
    for task in cset["tasks"]:
        task_id = task["task_id"]
        task_dir = tasks_root / set_id / task_id
        try:
            tree = evidence_tree("harbor", set_id, task_dir=task_dir)
        except CatalogError as exc:
            raise RunnerRecordError(f"{set_id}/{task_id}: {exc}") from None
        if tree != task["tree_sha256"]:
            raise RunnerRecordError(f"{set_id}/{task_id}: the baked tree differs from the pin")
        try:
            config = tomllib.loads((task_dir / "task.toml").read_text(encoding="utf-8"))
            timeouts = budgets.harbor_timeouts(config)
        except (OSError, tomllib.TOMLDecodeError, budgets.BudgetError) as exc:
            raise RunnerRecordError(f"{set_id}/{task_id}: task.toml: {exc}") from None
        entries.append(
            {
                "set_id": set_id,
                "task_id": task_id,
                "path": f"{image_tasks_root}/{set_id}/{task_id}",
                "tree_sha256": tree,
                "build_tree_sha256": tree,
                "timeouts": timeouts,
                "attempts_allowed": budgets.HOSTED_ATTEMPTS_ALLOWED,
            }
        )
    return entries


def task_entries(
    candidate: Mapping[str, Any],
    harness: str,
    tasks_root: Path,
    *,
    image_tasks_root: str = IMAGE_TASKS_ROOT,
) -> list[dict[str, Any]]:
    """Every set of the harness in the candidate catalog, in catalog order; none for ``qa`` (a QA
    runner bakes no task)."""
    if harness == QA_HARNESS:
        return []
    entries: list[dict[str, Any]] = []
    for cset in candidate["sets"]:
        if cset["harness"] == harness:
            entries += harbor_entries(
                candidate, cset["set_id"], tasks_root, image_tasks_root=image_tasks_root
            )
    return entries


# ------------------------------------------------------------------------- the record


def make_runner_record(
    *,
    harness: str,
    image: Mapping[str, Any],
    source: Mapping[str, str],
    base: Mapping[str, str],
    interpreter_version: str,
    locks: Sequence[Mapping[str, str]],
    inputs: Sequence[Mapping[str, Any]],
    tasks: Sequence[Mapping[str, Any]],
    payloads: Sequence[Mapping[str, str]],
    guard_exceptions: Sequence[Mapping[str, Any]],
    caches: str,
    ca_bundle_sha256: str,
    closure: Mapping[str, Any],
    checks: Mapping[str, bool],
    builder: Mapping[str, str],
) -> dict[str, Any]:
    """The full record (``phase_budgets`` from ``budgets.py``), validated."""
    if harness not in HARNESSES:
        raise RunnerRecordError(f"unknown harness {harness!r}")
    record = {
        "schema": SCHEMA_ID,
        "harness": harness,
        "image": dict(image),
        "source": dict(source),
        "base": dict(base),
        "interpreter": {"implementation": "cpython", "version": interpreter_version},
        "locks": [dict(item) for item in locks],
        "inputs": [dict(item) for item in inputs],
        "tasks": [dict(item) for item in tasks],
        "phase_budgets": budgets.phase_budgets(),
        "payloads": [dict(item) for item in payloads],
        "guard_exceptions": [dict(item) for item in guard_exceptions],
        "caches": caches,
        "ca_bundle_sha256": ca_bundle_sha256,
        "closure": dict(closure),
        "checks": dict(checks),
        "builder": dict(builder),
    }
    return validate_runner_record(record)
