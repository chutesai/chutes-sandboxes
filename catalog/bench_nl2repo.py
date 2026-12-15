"""NL2Repo-Bench (set ``nl2repo-bench``): the generated task source's generator (the
``generated`` source kind's archive form).

Upstream is multimodal-art-projection/NL2RepoBench at ``UPSTREAM_COMMIT`` (no tags; the repository
states no license). It is not a Harbor benchmark: an OpenHands agent writes a whole Python
project into ``/workspace`` from ``test_files/<task>/start.md``, and
``openhands/post_processor.py`` grades it inside the task's grading image
``ghcr.io/multimodal-art-projection/nl2repobench/<task>:1.0``, which holds the hidden tests and the
original packaging files (and, in 83 images, the upstream project in a lower layer).

This module writes one Harbor task directory per upstream task, graded under ``patch_transfer``:

* ``environment/``: a **deps-only base**, ``FROM python:<the grading image's Python>-slim-<its Debian
  release>@<digest>``, git, the grading image's own ``pip freeze`` minus the target project
  (``requirements.lock``: every requirement with the sha256 of each distribution file pip may
  select for it, installed with ``--no-deps --require-hashes``), and ``/workspace`` a git
  repository whose first commit holds ``start.md``; ``/testbed`` is a link to ``/workspace`` (patch
  transfer works in /testbed). No layer carries a hidden test or the upstream source, so the
  builder's leak check over every layer holds. A requirement pip would build from source (an
  sdist, or a direct-URL archive) is a **prebuilt wheel** instead (``wheels.json``): built once
  for the task's Python and platform in a throwaway container of the base's own recipe, from the
  reviewed sdist, with a reviewed hash-pinned build-requirements list and no network, and shipped in
  ``environment/wheels/``. Such a base installs ``wheels.lock`` (each wheel's sha256) from that
  directory first, bind-mounted (in no layer), ``--network=none --no-index --only-binary :all:
  --require-hashes``, then ``requirements.lock`` with ``--only-binary :all:``, so its build fetches
  no build tool and builds nothing from source.
* ``instruction.md``: upstream's instruction (``openhands/openhands_app.py``, checked byte for byte at
  generation) and one factual paragraph (the workspace, no network, the Python version, the installed
  dependencies).
* ``tests/``: ``test.sh`` runs ``chutes/grade.py`` (upstream's post-processor steps after the platform
  applied the agent's diff in /testbed): delete the submission's packaging files (upstream's
  ``remove_package_files`` names), its hook files (conftest.py, sitecustomize and usercustomize,
  .pth files, pytest's configuration files, distribution metadata) and its copies of the hidden
  paths, restore the grading image's ``/workspace`` files from ``tests/workspace/`` (the hidden
  tests, the original packaging files and the image's other workspace files, minus the upstream
  project source a few images left there), run ``test_commands.json`` in bash with
  ``PYTHONPATH=/workspace`` as upstream does, count the passed cases of the hidden test files only
  (a pytest plugin, ``chutes/plugin/chutes_nl2repo_count.py``, loaded under a per-run random name),
  and write ``/logs/verifier/reward.json`` ``{"reward": min(passed / test_case_count, 1), "passed",
  "count"}``. ``tests/meta.json`` also holds the grader wheelhouse (exact versions with their
  hashes, which the grader_ready recipe downloads with ``--require-hashes``) and names the task's
  target distributions (``drop``), which the recipe refuses in that wheelhouse. A restored file outside the hidden
  paths may not equal the oracle's file at the same path unless it is a packaging file or the task's
  reviewed ``restore_same_as_oracle`` names it; a reviewed ``hidden_from_oracle`` file (test
  infrastructure the image's tests need and the image lacks) is the oracle's, graded as hidden.
* ``solution/``: the oracle, the upstream project at the version the counts were made with (the
  copy in the grading image's own layer, or the upstream git commit matched to the image's tests),
  copied into /workspace by ``solve.sh``.

Inputs (``--inputs <dir>``; the generator never fetches):

* ``<dir>/upstream``: a git clone holding ``UPSTREAM_COMMIT`` (read with ``git archive`` at that
  commit, so the checkout does not matter);
* ``<dir>/bundle.tar``: the extraction bundle made from the 104 grading images by digest
  (per task ``probe.json``, ``workspace/``, ``oracle/``, ``source.json``), verified by its sha256 in
  ``catalog/bench/nl2repo-bench/pins.json``;
* ``<dir>/wheels.tar``: the prebuilt wheels, ``<task_id>/<wheel file>``, each verified by its
  sha256 in ``wheels.json`` (pinned in ``pins.json``); exactly the wheels ``wheels.json`` names.

The distribution hashes come from ``catalog/bench/nl2repo-bench/hashes.json`` (beside ``pins.json``,
which names it with its sha256), a reviewed file written by a separate networked tool: per index
(PyPI, and the PyTorch CPU index two tasks name), per pinned ``name==version``, the sha256 of every
distribution file pip may select on linux/amd64; the direct-URL archives' sha256; and per task the
grader wheelhouse's exact versions. A requirement without a reviewed hash is refused.
``catalog/bench/nl2repo-bench/wheels.json`` (also pinned in ``pins.json``) names, per task and
distribution, the lock line a prebuilt wheel replaces, the sdist it was built from (its sha256, a
reviewed file of hashes.json, or the direct URL's own hash), the build: pip's mode, the hash-pinned
build-requirements list, ``SOURCE_DATE_EPOCH``, and the wheel's file name, sha256 and size.

Reviewed per-task decisions are in ``catalog/bench/nl2repo-bench/tasks.json`` (pins, the target
distributions dropped from the lock, command fixes, apt packages, the grader wheelhouse, the
restored files that may equal the oracle's, the oracle files graded as hidden); the
manifest of the last generation is ``generated.json``. The archive is deterministic (the generated tree's form):

    python3 catalog/bench_nl2repo.py generate --inputs <dir> --out <archive.tar> [--manifest-out <f>]
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath
from typing import Any

from chutes_sandboxes.tree import tree_sha256

SET_ID = "nl2repo-bench"
GENERATOR_MODULE = "catalog/bench_nl2repo.py"
GENERATOR_VERSION = 4
# The base Dockerfile's own version (its first line): unchanged by generator changes that leave the
# base's bytes alone (version 2 changed only tests/ and the grader_ready recipe), so a base is not
# rebuilt for them. Version 2 (generator 3): the lock carries hashes, installed with
# ``--require-hashes``. Version 3 (generator 4; only a task with prebuilt wheels, whose base
# changes): the prebuilt wheels' step, then the lock with ``--only-binary :all:``. A task without
# prebuilt wheels keeps version 2's bytes.
BASE_VERSION = 2
PREBUILT_BASE_VERSION = 3
SCHEMA = "chutes.sandbox-generated-tree.v1"
DATA_DIR = Path(__file__).resolve().parent / "bench" / SET_ID
PINS_FILE = DATA_DIR / "pins.json"
TASKS_FILE = DATA_DIR / "tasks.json"
MANIFEST_FILE = DATA_DIR / "generated.json"
HASHES_FILE = DATA_DIR / "hashes.json"
WHEELS_FILE = DATA_DIR / "wheels.json"
# Where a base's build sees its prebuilt wheels (a read-only bind mount of environment/wheels/).
WHEELS_TARGET = "/opt/chutes/nl2repo/wheels"
# The default package index pip reads in every base and grader (hashes.json's PyPI section).
PYPI_INDEX = "https://pypi.org/simple"

UPSTREAM_REPOSITORY = "https://github.com/multimodal-art-projection/NL2RepoBench"
UPSTREAM_COMMIT = "781a1da1ee41fb8edb0bed22f586d69111610edf"
# The one instruction upstream's runner sends (openhands/openhands_app.py at UPSTREAM_COMMIT).
INSTRUCTION = (
    "According to the start.md in the workspace, implement the entire project as per the "
    "requirements specified in the document, ensuring that the final product can be directly run "
    "in the current directory. The running requirements should comply with the <API Usage Guide> "
    "section of the document. Please complete this task step by step."
)
# upstream post_processor.remove_package_files: exact file names, at any depth of the submission.
PACKAGE_FILES = (
    "setup.py",
    "pyproject.toml",
    "setup.cfg",
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-test.txt",
    "tox.ini",
    "pytest.ini",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    "environment.yml",
    "conda-env.yaml",
    "manifest.in",
    "MANIFEST.in",
)
# Never transferred from the agent's /workspace (patch transfer's `git add -A` honours it).
GIT_EXCLUDE = ("__pycache__/", "*.pyc", ".pytest_cache/", "*.egg-info/", ".venv/", "venv/")
# The base's start commit (fixed identity and dates: the same tree and commit in every build).
GIT_IDENTITY = ("NL2Repo-Bench", "nl2repo-bench@chutes.invalid", "2025-12-15T00:00:00+00:00")
TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
IMAGE_REF = re.compile(r"^[a-z0-9][a-z0-9./_-]*(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
PY_VERSION = re.compile(r"^3\.(?:[7-9]|1[0-9])\.[0-9]+$")
DEBIAN = ("buster", "bullseye", "bookworm", "trixie")
REQUIREMENT = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,.-]+\])?(?:[<>=!~]=?[A-Za-z0-9.*+!-]+(?:,[<>=!~]=?[A-Za-z0-9.*+!-]+)*)?$"
)
APT_PACKAGE = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")
# A distribution name (the ``drop`` list; builder recipes/nl2repo.py DIST_NAME).
DIST_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?")
# The grader recipe's requirement form (builder recipes/nl2repo.py REQUIREMENT).
WHEEL_REQUIREMENT = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,.-]+\])?"
    r"(?:\s*(?:===|==|!=|~=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_-]+"
    r"(?:\s*,\s*(?:===|==|!=|~=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_-]+)*)?"
)
INDEX_URL = re.compile(r"^https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._~-]+)*/?$")
# A pinned requirement (a lock line, a hashes.json key; the key's name is normalized, PEP 503).
PIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9.!+_-]+")
HASH_KEY = re.compile(r"[a-z0-9][a-z0-9-]*==[A-Za-z0-9.!+_-]+")
# A grader wheelhouse line as the generator writes it and the recipe takes it (builder
# recipes/nl2repo.py REQUIREMENT): an exact version and the sha256 of each file pip may select.
WHEEL_PIN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9.!+_-]+(?: --hash=sha256:[0-9a-f]{64})+"
)
# A direct-URL lock line (a grading image's freeze of an archive installed by URL), hash fragment kept.
URL_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*) @ (https?://[^\s#]+#sha256=([0-9a-f]{64}))$")
# A built wheel's file name (PEP 427: name-version[-build]-python-abi-platform.whl).
WHEEL_FILE = re.compile(
    r"([A-Za-z0-9_.]+)-([A-Za-z0-9_.!+]+)(?:-[0-9][A-Za-z0-9_.]*)?"
    r"-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+\.whl"
)
# A build requirement of a prebuilt wheel: an exact version and the one file pip installed.
BUILD_PIN = re.compile(r"[a-z0-9][a-z0-9-]*==[A-Za-z0-9.!+_-]+ --hash=sha256:[0-9a-f]{64}")

# The task shape (the platform's standard sandbox: 3 vCPUs, 10 GiB, 8 GiB tmpfs).
AGENT_TIMEOUT_SEC = 7200.0
VERIFIER_TIMEOUT_SEC = 1800.0
BUILD_TIMEOUT_SEC = 1800.0
CPUS = 3
MEMORY_MB = 8192
STORAGE_MB = 8192
# The grader wheelhouse's setuptools bound (``build_requires``): an upstream-drift pin, stated.
SETUPTOOLS_PIN = "setuptools<82"
# grade.py stops starting work this long before the verifier timeout, so its reward is written.
GRADE_MARGIN_SEC = 120

# Oracle trees: what never belongs to the project's source (a copy's tooling and caches).
ORACLE_PRUNE_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".venv",
        "venv",
        "node_modules",
        "htmlcov",
        ".eggs",
        ".hypothesis",
        ".idea",
        ".vscode",
    }
)
ORACLE_PRUNE_SUFFIXES = (".pyc", ".pyo", ".egg-info")
ORACLE_MAX_FILE_BYTES = 16 * 1024 * 1024
# Junk the grading images' /workspace carries (pytest caches, coverage data and reports left by the
# image's own test run); never restored. A coverage report holds coverage's own asset files, which
# the leak check would match against the agent image's site-packages.
WORKSPACE_PRUNE_DIRS = frozenset({".pytest_cache", "__pycache__", ".git", "htmlcov"})
TEST_NAME = re.compile(r"^(?:test_.*\.py|.*_test\.py|conftest\.py)$")


class GenerateError(ValueError):
    pass


# ----------------------------------------------------------------------------------- inputs


def canonical_json(obj: Any) -> bytes:
    """The generated tree's canonical JSON: sorted keys, compact, UTF-8, one final newline."""
    return (
        json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")


def pretty_json(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def file_sha256(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def load_pins(path: Path = PINS_FILE) -> dict[str, Any]:
    pins = json.loads(path.read_text())
    if pins.get("schema") != "chutes.nl2repo-pins.v1":
        raise GenerateError("pins.json: unknown schema")
    upstream = pins.get("upstream") or {}
    if (
        upstream.get("commit") != UPSTREAM_COMMIT
        or upstream.get("repository") != UPSTREAM_REPOSITORY
    ):
        raise GenerateError("pins.json: the upstream pin differs from the generator's")
    bundle = pins.get("bundle") or {}
    if not SHA256.match(str(bundle.get("sha256", ""))) or not isinstance(bundle.get("bytes"), int):
        raise GenerateError("pins.json: the bundle needs its sha256 and size")
    hashes = pins.get("hashes") or {}
    if (
        not SHA256.match(str(hashes.get("sha256", "")))
        or not isinstance(hashes.get("bytes"), int)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", str(hashes.get("file", "")))
    ):
        raise GenerateError(
            "pins.json: the hash file needs its name (beside pins.json), sha256 and size"
        )
    wheels = pins.get("wheels") or {}
    if (
        not SHA256.match(str(wheels.get("sha256", "")))
        or not isinstance(wheels.get("bytes"), int)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", str(wheels.get("file", "")))
    ):
        raise GenerateError(
            "pins.json: the wheels file needs its name (beside pins.json), sha256 and size"
        )
    return pins


def load_hashes(pins: dict[str, Any], path: Path = HASHES_FILE) -> dict[str, Any]:
    """The reviewed hash file, refused unless its sha256 and size are the ones ``pins.json`` names;
    every entry checked for form (``indexes``: {index URL: {"name==version": {file: sha256}}},
    ``urls``: {direct URL: sha256}, ``wheelhouse``: {task_id: ["name==version", ...]})."""
    digest, size = file_sha256(path)
    if digest != pins["hashes"]["sha256"] or size != pins["hashes"]["bytes"]:
        raise GenerateError(f"hashes.json: sha256 {digest} ({size} B) is not the pinned hash file")
    doc = json.loads(path.read_text())
    if doc.get("schema") != "chutes.nl2repo-hashes.v1":
        raise GenerateError("hashes.json: unknown schema")
    indexes = doc.get("indexes")
    if not isinstance(indexes, dict) or PYPI_INDEX not in indexes:
        raise GenerateError("hashes.json: no PyPI section")
    for index, entries in indexes.items():
        if not INDEX_URL.match(index) or not isinstance(entries, dict):
            raise GenerateError(f"hashes.json: index {index!r}")
        for pin, files in entries.items():
            if (
                not HASH_KEY.fullmatch(pin)
                or not isinstance(files, dict)
                or not files
                or not all(
                    isinstance(f, str) and "/" not in f and SHA256.match(str(h))
                    for f, h in files.items()
                )
            ):
                raise GenerateError(f"hashes.json: {index} {pin}")
    urls = doc.get("urls", {})
    if not isinstance(urls, dict) or not all(SHA256.match(str(h)) for h in urls.values()):
        raise GenerateError("hashes.json: urls")
    wheelhouse = doc.get("wheelhouse")
    if not isinstance(wheelhouse, dict) or not all(
        isinstance(versions, list)
        and versions
        and all(HASH_KEY.fullmatch(str(v)) for v in versions)
        for versions in wheelhouse.values()
    ):
        raise GenerateError("hashes.json: wheelhouse")
    return doc


def load_wheels(pins: dict[str, Any], path: Path = WHEELS_FILE) -> dict[str, Any]:
    """The reviewed prebuilt wheels, refused unless the file's sha256 and size are ``pins.json``'s;
    every entry checked for form: ``tasks``: {task_id: {normalized name: {"requirement": the lock
    line it replaces, "sdist": {"file", "sha256"}, "build": {"mode", "pip", "requirements":
    [name==version --hash=sha256:...]}, "wheel": {"file", "sha256", "bytes"}}}}. The wheel's name
    is the entry's and, for a pinned requirement, its version the requirement's; a direct-URL
    requirement's hash is the sdist's."""
    digest, size = file_sha256(path)
    if digest != pins["wheels"]["sha256"] or size != pins["wheels"]["bytes"]:
        raise GenerateError(
            f"wheels.json: sha256 {digest} ({size} B) is not the pinned wheels file"
        )
    doc = json.loads(path.read_text())
    if doc.get("schema") != "chutes.nl2repo-wheels.v1":
        raise GenerateError("wheels.json: unknown schema")
    if not isinstance(doc.get("source_date_epoch"), int) or not isinstance(doc.get("tasks"), dict):
        raise GenerateError("wheels.json: source_date_epoch and tasks")
    for task_id, entries in doc["tasks"].items():
        if not TASK_ID.match(task_id) or not isinstance(entries, dict) or not entries:
            raise GenerateError(f"wheels.json: task {task_id!r}")
        for key, entry in entries.items():
            where = f"wheels.json {task_id} {key}"
            requirement = str(entry.get("requirement", ""))
            url = URL_LINE.match(requirement)
            if not (url or PIN.fullmatch(requirement)):
                raise GenerateError(f"{where}: requirement {requirement!r}")
            name = url.group(1) if url else requirement.split("==", 1)[0]
            sdist = entry.get("sdist") or {}
            build = entry.get("build") or {}
            wheel = entry.get("wheel") or {}
            match = WHEEL_FILE.fullmatch(str(wheel.get("file", "")))
            if (
                _norm(name) != key
                or not SHA256.match(str(sdist.get("sha256", "")))
                or not isinstance(sdist.get("file"), str)
                or "/" in sdist["file"]
                or not isinstance(build.get("mode"), str)
                or not isinstance(build.get("pip"), str)
                or not isinstance(build.get("requirements"), list)
                or not build["requirements"]
                or not all(BUILD_PIN.fullmatch(str(r)) for r in build["requirements"])
                or not match
                or _norm(match.group(1)) != key
                or not SHA256.match(str(wheel.get("sha256", "")))
                or not isinstance(wheel.get("bytes"), int)
                or wheel["bytes"] <= 0
            ):
                raise GenerateError(f"{where}: entry form")
            if url and url.group(3) != sdist["sha256"]:
                raise GenerateError(f"{where}: the sdist is not the direct URL's archive")
            if not url and match.group(2) != requirement.split("==", 1)[1]:
                raise GenerateError(f"{where}: the wheel's version is not the requirement's")
    return doc


def extract_wheels(path: Path, dest: Path, doc: dict[str, Any]) -> None:
    """Unpack ``wheels.tar`` into ``dest/<task_id>/<file>``: regular files and directories only,
    exactly the wheels ``doc`` names, each with its reviewed sha256 and size."""
    wanted = {
        f"{task_id}/{entry['wheel']['file']}": entry["wheel"]
        for task_id, entries in doc["tasks"].items()
        for entry in entries.values()
    }
    if not path.is_file():
        if wanted:
            raise GenerateError("wheels.tar: missing (wheels.json names prebuilt wheels)")
        return
    seen: set[str] = set()
    with tarfile.open(path) as archive:
        for member in archive:
            if member.isdir():
                continue
            if not member.isfile() or member.name not in wanted or member.name in seen:
                raise GenerateError(f"wheels.tar: unexpected member {member.name}")
            seen.add(member.name)
            target = dest.joinpath(*PurePosixPath(member.name).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            handle = archive.extractfile(member)
            assert handle is not None
            with open(target, "wb") as out:
                shutil.copyfileobj(handle, out)
            digest, size = file_sha256(target)
            if digest != wanted[member.name]["sha256"] or size != wanted[member.name]["bytes"]:
                raise GenerateError(f"wheels.tar: {member.name} is not the reviewed wheel")
    if set(wanted) - seen:
        raise GenerateError(f"wheels.tar: missing {sorted(set(wanted) - seen)[0]}")


def load_tasks(path: Path = TASKS_FILE) -> dict[str, dict[str, Any]]:
    """The reviewed per-task decisions, keyed by upstream task directory, each checked strictly."""
    doc = json.loads(path.read_text())
    if doc.get("schema") != "chutes.nl2repo-tasks.v1":
        raise GenerateError("tasks.json: unknown schema")
    tasks = doc["tasks"]
    ids: set[str] = set()
    for name, row in tasks.items():
        where = f"tasks.json {name}"
        task_id = row.get("task_id")
        if not isinstance(task_id, str) or not TASK_ID.match(task_id) or task_id in ids:
            raise GenerateError(f"{where}: bad or duplicate task_id")
        ids.add(task_id)
        if not IMAGE_REF.match(str(row.get("grading_image", ""))):
            raise GenerateError(f"{where}: grading_image is not pinned by digest")
        if not IMAGE_REF.match(str(row.get("base_image", ""))):
            raise GenerateError(f"{where}: base_image is not pinned by digest")
        if not PY_VERSION.match(str(row.get("python", ""))) or row.get("debian") not in DEBIAN:
            raise GenerateError(f"{where}: python or debian release")
        if f":{row['python']}-slim-{row['debian']}@" not in row["base_image"]:
            raise GenerateError(f"{where}: base_image is not python:<python>-slim-<debian>")
        for key in (
            "drop",
            "apt",
            "lock_add",
            "wheelhouse",
            "strip",
            "hidden_extra",
            "hidden_from_oracle",
            "index_urls",
            "locales",
        ):
            value = row.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise GenerateError(f"{where}: {key} is not a list of strings")
        if not all(DIST_NAME.fullmatch(name) for name in row.get("drop", [])):
            raise GenerateError(f"{where}: drop names a distribution")
        same = row.get("restore_same_as_oracle", {})
        if not isinstance(same, dict) or not all(
            isinstance(v, str) and v.strip() and _relpath(k, where) == k for k, v in same.items()
        ):
            raise GenerateError(f"{where}: restore_same_as_oracle is {{path: reason}}")
        if not all(
            re.fullmatch(r"[a-z]{2}_[A-Z]{2}\.UTF-8", loc) for loc in row.get("locales", [])
        ):
            raise GenerateError(f"{where}: locales")
        if not all(INDEX_URL.match(u) for u in row.get("index_urls", [])):
            raise GenerateError(f"{where}: index_urls")
        if not all(APT_PACKAGE.match(p) for p in row.get("apt", [])):
            raise GenerateError(f"{where}: apt package name")
        for spec in row.get("lock_add", []) + row.get("wheelhouse", []):
            if not REQUIREMENT.match(spec):
                raise GenerateError(f"{where}: requirement {spec!r}")
        for rel in row.get("strip", []) + row.get("hidden_extra", []):
            _relpath(rel, where)
        for rel in row.get("hidden_from_oracle", []):
            if _relpath(rel, where) != rel:
                raise GenerateError(f"{where}: hidden_from_oracle path {rel!r}")
        timeout = row.get("verifier_timeout_sec", VERIFIER_TIMEOUT_SEC)
        if not isinstance(timeout, int | float) or not VERIFIER_TIMEOUT_SEC <= timeout <= 7200:
            raise GenerateError(f"{where}: verifier_timeout_sec")
        added = row.get("oracle_add", {})
        if not isinstance(added, dict) or not all(
            isinstance(v, str) and _relpath(k, where) for k, v in added.items()
        ):
            raise GenerateError(f"{where}: oracle_add")
        fixes = row.get("command_fixes", [])
        if not isinstance(fixes, list):
            raise GenerateError(f"{where}: command_fixes")
        for fix in fixes:
            if set(fix) - {"index", "from", "to", "reason"} or not isinstance(
                fix.get("reason"), str
            ):
                raise GenerateError(f"{where}: command fix form")
        env = row.get("env", {})
        if not isinstance(env, dict) or not all(
            re.fullmatch(r"[A-Z_][A-Z0-9_]*", k) and isinstance(v, str) for k, v in env.items()
        ):
            raise GenerateError(f"{where}: env")
    return tasks


def _relpath(rel: str, where: str) -> str:
    path = PurePosixPath(rel)
    if path.is_absolute() or ".." in path.parts or not path.parts or str(path) != rel.rstrip("/"):
        raise GenerateError(f"{where}: path {rel!r}")
    return str(path)


def read_upstream(clone: Path, commit: str = UPSTREAM_COMMIT) -> dict[str, Any]:
    """Upstream's task files at ``commit`` (``git archive``; the clone's checkout does not matter):
    per task directory its start.md bytes, test commands, test paths and test case count; the
    difficulty table; and the runner's instruction, which must equal ``INSTRUCTION``."""
    if not COMMIT.match(commit):
        raise GenerateError("upstream commit")
    kind = subprocess.run(
        ["git", "-C", str(clone), "cat-file", "-t", commit], capture_output=True, text=True
    )
    if kind.returncode != 0 or kind.stdout.strip() != "commit":
        raise GenerateError(f"the upstream clone does not hold commit {commit}")
    data = subprocess.run(
        [
            "git",
            "-C",
            str(clone),
            "archive",
            "--format=tar",
            commit,
            "--",
            "test_files",
            "openhands",
        ],
        capture_output=True,
        check=True,
    ).stdout
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            if member.isfile():
                handle = archive.extractfile(member)
                assert handle is not None
                files[member.name] = handle.read()
    runner = files.get("openhands/openhands_app.py", b"").decode("utf-8")
    if f"'{INSTRUCTION}'" not in runner:
        raise GenerateError("upstream's instruction differs from INSTRUCTION")
    difficulty: dict[str, str] = {}
    for line in files["test_files/task_difficulty.csv"].decode("utf-8").splitlines()[1:]:
        if line.strip():
            name, level = line.strip().split(",", 1)
            difficulty[name] = level
    tasks: dict[str, Any] = {}
    for path in files:
        parts = path.split("/")
        if len(parts) == 3 and parts[0] == "test_files" and parts[2] == "start.md":
            name = parts[1]
            base = f"test_files/{name}/"
            count_text = files[base + "test_case_count.txt"].decode("utf-8").strip()
            tasks[name] = {
                "start_md": files[base + "start.md"],
                "test_commands": json.loads(files[base + "test_commands.json"]),
                "test_files": json.loads(files[base + "test_files.json"]),
                "test_case_count": int(count_text),
                "difficulty": difficulty.get(name) or difficulty.get(name.lower()),
            }
    return {"tasks": tasks, "difficulty": difficulty}


def verify_bundle(path: Path, pins: dict[str, Any]) -> None:
    digest, size = file_sha256(path)
    if digest != pins["bundle"]["sha256"] or size != pins["bundle"]["bytes"]:
        raise GenerateError(f"bundle.tar: sha256 {digest} ({size} B) is not the pinned bundle")


def extract_bundle(path: Path, dest: Path) -> None:
    """Unpack the verified bundle: regular files and directories only, every name relative and
    inside ``dest`` (symlinks and other types are skipped; the bundle tool writes none)."""
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path) as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise GenerateError(f"bundle member outside the bundle: {member.name}")
            target = dest.joinpath(*name.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                handle = archive.extractfile(member)
                assert handle is not None
                with open(target, "wb") as out:
                    shutil.copyfileobj(handle, out)
                os.chmod(target, 0o755 if member.mode & 0o111 else 0o644)


# ------------------------------------------------------------------------------ per task


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def lock_lines(freeze: list[str], row: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The base's requirements lock: the grading image's ``pip freeze --all`` (pip, setuptools and
    wheel included, at the image's versions) minus editable and local (``@ file://``) entries, and the task's target distributions (``drop``), plus the
    reviewed additions (``lock_add``), after the reviewed extra package indexes (``index_urls``, as
    ``--extra-index-url`` lines). Returns (lines, dropped)."""
    drop = {_norm(name) for name in row.get("drop", [])}
    keep: list[str] = []
    dropped: list[str] = []
    for raw in freeze:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-e "):
            dropped.append(line)
            continue
        name = re.split(r"[\s=<>!~@\[;]", line, maxsplit=1)[0]
        if _norm(name) in drop or " @ file:" in line:
            dropped.append(line)
            continue
        if "==" not in line and " @ " not in line:
            raise GenerateError(f"unpinned freeze line {line!r}")
        keep.append(line)
    added = list(row.get("lock_add", []))
    names = {_norm(re.split(r"[\s=<>!~@\[;]", line, maxsplit=1)[0]) for line in keep}
    for spec in added:
        if _norm(re.split(r"[\s=<>!~@\[;]", spec, maxsplit=1)[0]) in names:
            raise GenerateError(f"lock_add {spec!r} is already in the freeze")
    indexes = [f"--extra-index-url {url}" for url in row.get("index_urls", [])]
    return indexes + keep + added, dropped


def pin_hashes(
    name: str, version: str, indexes: Iterable[str], hashes: dict[str, Any]
) -> list[str]:
    """The reviewed sha256s of ``name==version``: PyPI's files and those of every extra index the
    task's lock names (pip may select a file from any of them), sorted. None: refused."""
    key = f"{_norm(name)}=={version}"
    found: set[str] = set()
    for index in (PYPI_INDEX, *(url.rstrip("/") for url in indexes)):
        found.update(hashes["indexes"].get(index, {}).get(key, {}).values())
    if not found:
        raise GenerateError(f"hashes.json has no reviewed hash for {key}")
    return sorted(found)


def hashed_lock(lines: list[str], row: dict[str, Any], hashes: dict[str, Any]) -> str:
    """``requirements.lock``'s text: ``lock_lines`` with ``--hash=sha256:`` for every requirement
    (pip's hash-checking mode then installs no file without a reviewed hash). An extra index line is
    kept; a direct-URL line keeps its hash fragment and gets the same hash, which hashes.json must
    hold for that URL; any other line must be ``name==version``."""
    indexes = row.get("index_urls", [])
    out = []
    for line in lines:
        if line.startswith("--extra-index-url "):
            out.append(f"{line}\n")
            continue
        url = URL_LINE.match(line)
        if url:
            if hashes.get("urls", {}).get(url.group(2)) != url.group(3):
                raise GenerateError(f"hashes.json does not confirm the hash of {line!r}")
            digests = [url.group(3)]
        elif PIN.fullmatch(line):
            name, version = line.split("==", 1)
            digests = pin_hashes(name, version, indexes, hashes)
        else:
            raise GenerateError(f"lock line {line!r} is neither pinned nor a hashed URL")
        out.append(line + "".join(f" \\\n    --hash=sha256:{d}" for d in digests) + "\n")
    return "".join(out)


def split_prebuilt(
    lines: list[str], row: dict[str, Any], prebuilt: dict[str, Any], hashes: dict[str, Any]
) -> tuple[list[str], str]:
    """Move the requirements ``prebuilt`` names (``wheels.json``'s entries for the task) from the
    lock to ``wheels.lock``: returns (the remaining lock lines, ``wheels.lock``'s text, each
    ``name==version`` with its wheel's sha256, in lock order). Each entry's ``requirement`` must be
    exactly its lock line, and a pinned one's sdist a reviewed file of that version (hashes.json);
    every entry must be used."""
    keep: list[str] = []
    out: list[str] = []
    used: set[str] = set()
    for line in lines:
        url = URL_LINE.match(line)
        name = url.group(1) if url else line.split("==", 1)[0]
        entry = None if line.startswith("--") else prebuilt.get(_norm(name))
        if entry is None:
            keep.append(line)
            continue
        if line != entry["requirement"]:
            raise GenerateError(f"wheels.json names {entry['requirement']!r}, the lock {line!r}")
        if not url and entry["sdist"]["sha256"] not in pin_hashes(
            name, line.split("==", 1)[1], row.get("index_urls", []), hashes
        ):
            raise GenerateError(f"{line}: the prebuilt wheel's sdist is not a reviewed file")
        used.add(_norm(name))
        wheel = WHEEL_FILE.fullmatch(entry["wheel"]["file"])
        if wheel is None:
            raise GenerateError(f"{line}: wheel file name {entry['wheel']['file']!r}")
        out.append(f"{name}=={wheel.group(2)} \\\n    --hash=sha256:{entry['wheel']['sha256']}\n")
    unused = sorted(set(prebuilt) - used)
    if unused:
        raise GenerateError(f"wheels.json names {unused[0]}, which the lock does not hold")
    return keep, "".join(out)


def dockerfile(task_id: str, row: dict[str, Any], prebuilt: bool = False) -> str:
    """The deps-only base (module docstring). Debian 10 images read the archived release from
    archive.debian.org; an apt install that fails is sent once more with the image's own release
    as the target, as the platform's tmux overlay does. ``prebuilt``: the task has prebuilt
    wheels (version ``PREBUILT_BASE_VERSION``); otherwise version ``BASE_VERSION``'s bytes."""
    locales = row.get("locales", [])
    packages = " ".join(["git", *row.get("apt", []), *(["locales"] if locales else [])])
    generate = "".join(
        f"sed -i 's/^# *\\({loc.replace('.', '[.]')} \\)/\\1/' /etc/locale.gen; " for loc in locales
    ) + ("locale-gen; " if locales else "")
    install = "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends"
    archive = ""
    if row["debian"] == "buster":
        archive = (
            "sed -i -e 's|deb.debian.org|archive.debian.org|g' "
            "-e 's|security.debian.org|archive.debian.org|g' -e '/buster-updates/d' "
            "/etc/apt/sources.list; "
        )
    name, email, date = GIT_IDENTITY
    exclude = " ".join(f"'{line}'" for line in GIT_EXCLUDE)
    pip = "python -m pip install --no-cache-dir --no-deps --disable-pip-version-check"
    if prebuilt:
        pip_steps = (
            "COPY requirements.lock /opt/chutes/nl2repo/requirements.lock\n"
            "COPY wheels.lock /opt/chutes/nl2repo/wheels.lock\n"
            f"RUN --network=none --mount=type=bind,source=wheels,target={WHEELS_TARGET} set -eux; "
            f"{pip} --no-index --find-links {WHEELS_TARGET} --only-binary :all: --require-hashes "
            "-r /opt/chutes/nl2repo/wheels.lock\n"
            f"RUN set -eux; {pip} --only-binary :all: --require-hashes "
            "-r /opt/chutes/nl2repo/requirements.lock\n"
        )
    else:
        pip_steps = (
            "COPY requirements.lock /opt/chutes/nl2repo/requirements.lock\n"
            f"RUN set -eux; {pip} --require-hashes -r /opt/chutes/nl2repo/requirements.lock\n"
        )
    version = PREBUILT_BASE_VERSION if prebuilt else BASE_VERSION
    return (
        f"# NL2Repo-Bench {task_id}: the deps-only agent base ({GENERATOR_MODULE} v{version}).\n"
        f"FROM {row['base_image']}\n"
        f"RUN set -eux; {archive}apt-get update; "
        f'{install} {packages} || {{ release="$(. /etc/os-release && echo "$VERSION_CODENAME")"; '
        f'{install} -t "$release" {packages}; }}; {generate}rm -rf /var/lib/apt/lists/*\n'
        f"{pip_steps}"
        "COPY start.md /workspace/start.md\n"
        "RUN set -eux; cd /workspace; git init -q; "
        f"printf '%s\\n' {exclude} > .git/info/exclude; git add start.md; "
        f"GIT_AUTHOR_DATE='{date}' GIT_COMMITTER_DATE='{date}' "
        f"git -c user.name='{name}' -c user.email='{email}' commit -q -m start.md; "
        "ln -s /workspace /testbed\n"
        "WORKDIR /workspace\n"
    )


def instruction(row: dict[str, Any]) -> str:
    return (
        f"{INSTRUCTION}\n\n"
        "The workspace is /workspace (also reachable as /testbed), a git repository whose first "
        "commit holds start.md; the files in it when you finish are graded, except those git ignores "
        "(.gitignore files and .git/info/exclude). The sandbox has no network access. Python "
        f"{row['python']} is installed, with the dependencies that start.md lists already installed.\n"
    )


def verifier_timeout(row: dict[str, Any]) -> float:
    """The task's verifier timeout: ``VERIFIER_TIMEOUT_SEC``, or a reviewed longer one for a suite
    that needs it (``verifier_timeout_sec``)."""
    return float(row.get("verifier_timeout_sec", VERIFIER_TIMEOUT_SEC))


def task_toml(task_id: str, name: str, upstream: dict[str, Any], row: dict[str, Any]) -> str:
    difficulty = (upstream.get("difficulty") or "medium").lower()
    return (
        'schema_version = "1.4"\n'
        f'source = "NL2Repo-Bench {UPSTREAM_COMMIT} test_files/{name}"\n'
        "\n[metadata]\n"
        'benchmark = "NL2Repo-Bench"\n'
        f'upstream_task = "{name}"\n'
        f'difficulty = "{difficulty}"\n'
        'category = "repository-generation"\n'
        'tags = ["nl2repo", "python"]\n'
        f"test_case_count = {upstream['test_case_count']}\n"
        "\n[agent]\n"
        f"timeout_sec = {AGENT_TIMEOUT_SEC}\n"
        'network_mode = "no-network"\n'
        "\n[verifier]\n"
        f"timeout_sec = {verifier_timeout(row)}\n"
        "\n[environment]\n"
        f"build_timeout_sec = {BUILD_TIMEOUT_SEC}\n"
        f"cpus = {CPUS}\n"
        f"memory_mb = {MEMORY_MB}\n"
        f"storage_mb = {STORAGE_MB}\n"
    )


def commands(
    upstream: dict[str, Any], row: dict[str, Any]
) -> tuple[list[str], list[dict[str, Any]]]:
    """The commands grade.py runs: upstream's ``test_commands.json``, with the reviewed fixes
    applied by index (each fix names the exact upstream text it replaces; ``to`` null drops it)."""
    original = list(upstream["test_commands"])
    out: list[str | None] = list(original)
    applied = []
    for fix in row.get("command_fixes", []):
        index = fix["index"]
        if not 0 <= index < len(original) or original[index] != fix["from"]:
            raise GenerateError(f"command fix {fix!r} does not match upstream")
        out[index] = fix["to"]
        applied.append(fix)
    return [c for c in out if c is not None], applied


def workspace_files(root: Path) -> list[str]:
    """The grading image's /workspace files (POSIX paths), caches and coverage output pruned."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in WORKSPACE_PRUNE_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if (
                path.is_symlink()
                or not path.is_file()
                or name.endswith((".pyc", ".pyo"))
                or name == ".coverage"
                or name.startswith(".coverage.")
            ):
                continue
            out.append(path.relative_to(root).as_posix())
    return out


def _under(rel: str, paths: Iterable[str]) -> bool:
    return any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in paths)


def classify_workspace(
    files: list[str], test_paths: list[str], row: dict[str, Any]
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Split the image's /workspace files into (restored, hidden, hidden test files, stripped).

    ``hidden`` paths are deleted from the submission and restored from the image, as upstream does
    for ``test_files.json`` paths. They are those paths, the reviewed ``hidden_extra`` and
    ``hidden_from_oracle`` paths, the image's test-named files outside them (``test_*.py``,
    ``*_test.py``, ``conftest.py``; tests that the image keeps outside its listed paths, which
    upstream let a submission overwrite), and every other file under a top-level directory that
    holds listed tests (test helpers and data). ``stripped`` files (the reviewed ``strip`` paths:
    upstream project source left in the image's /workspace) are not restored. Every other file is
    restored only where the submission has none, as upstream's ``COPY workspace /workspace`` over
    the image's /workspace did. ``files`` includes the ``hidden_from_oracle`` files."""
    strip = row.get("strip", [])
    stripped = [f for f in files if _under(f, strip)]
    kept = [f for f in files if not _under(f, strip)]
    listed = [_relpath(p, "test_files.json") for p in test_paths] + list(
        row.get("hidden_extra", [])
    )
    tops = {PurePosixPath(p).parts[0] for p in listed if len(PurePosixPath(p).parts) > 1}
    tops |= {p for p in listed if any(f.startswith(p + "/") for f in kept)}
    hidden: list[str] = []
    for path in listed + list(row.get("hidden_from_oracle", [])):
        hidden.append(path)
    for f in kept:
        name = PurePosixPath(f).name
        top = PurePosixPath(f).parts[0]
        if _under(f, hidden):
            continue
        if TEST_NAME.match(name) or (len(PurePosixPath(f).parts) > 1 and top in tops):
            if name not in PACKAGE_FILES:
                hidden.append(f)
    hidden = sorted(set(hidden))
    hidden_tests = sorted(f for f in kept if _under(f, hidden))
    return kept, hidden, hidden_tests, stripped


def build_requires(workspace: Path) -> list[str]:
    """The original packaging's build requirements, for the grader's wheelhouse: pyproject's
    ``[build-system] requires`` (else setuptools and wheel, pip's legacy default), plus wheel and
    editables (an editable build asks for them through its backend's hooks) and always
    ``SETUPTOOLS_PIN``: setuptools 82.0.0 (2026-02-08) removed ``pkg_resources``, which projects'
    setup.py files import, and upstream graded these tasks before it existed."""
    reqs: list[str] = []
    pyproject = workspace / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            data = {}
        listed = (data.get("build-system") or {}).get("requires")
        if isinstance(listed, list):
            reqs = [str(r) for r in listed]
    for extra in ("wheel", "editables"):
        if not any(_norm(re.split(r"[\s=<>!~@\[;]", r, maxsplit=1)[0]) == extra for r in reqs):
            reqs.append(extra)
    if SETUPTOOLS_PIN not in reqs:
        reqs.append(SETUPTOOLS_PIN)
    return reqs


def wheelhouse(
    workspace: Path, row: dict[str, Any], name: str, hashes: dict[str, Any]
) -> list[str]:
    """The grader's wheelhouse: the exact versions a reference build's wheelhouse held for the task
    (``hashes.json`` ``wheelhouse``), each with its reviewed PyPI hashes (``WHEEL_PIN``). They
    serve ``build_requires`` and the reviewed extra installs, each a plain requirement
    (``WHEEL_REQUIREMENT``) whose distribution the versions must name; neither side may name a
    target distribution."""
    reqs = build_requires(workspace)
    reqs += [r for r in row.get("wheelhouse", []) if r not in reqs]
    drop = {_norm(d) for d in row.get("drop", [])}
    for req in reqs:
        if not WHEEL_REQUIREMENT.fullmatch(req):
            raise GenerateError(f"{name}: wheelhouse requirement {req!r}")
        if _norm(re.split(r"[\s=<>!~\[;]", req, maxsplit=1)[0]) in drop:
            raise GenerateError(f"{name}: the wheelhouse names a target distribution: {req!r}")
    pins = hashes["wheelhouse"].get(row["task_id"])
    if not pins:
        raise GenerateError(f"{name}: hashes.json has no wheelhouse versions for the task")
    pinned = [pin.split("==", 1) for pin in pins]
    names = {_norm(dist) for dist, _ in pinned}
    if len(names) != len(pinned):
        raise GenerateError(f"{name}: two versions of one distribution in the wheelhouse")
    for req in reqs:
        if _norm(re.split(r"[\s=<>!~\[;]", req, maxsplit=1)[0]) not in names:
            raise GenerateError(f"{name}: no wheelhouse version for {req!r}")
    out = []
    for dist, version in pinned:
        if _norm(dist) in drop:
            raise GenerateError(f"{name}: the wheelhouse names a target distribution: {dist}")
        line = f"{dist}=={version}" + "".join(
            f" --hash=sha256:{d}" for d in pin_hashes(dist, version, (), hashes)
        )
        if not WHEEL_PIN.fullmatch(line):
            raise GenerateError(f"{name}: wheelhouse line {line!r}")
        out.append(line)
    return out


def oracle_files(root: Path, hidden: list[str]) -> tuple[list[str], list[str]]:
    """The oracle tree's files (POSIX paths): the project copy minus tooling, caches, oversized
    files, the hidden paths (grading replaces them) and ``.gitignore`` files (patch transfer's
    ``git add -A`` honours them, so a project's own ignore rules would keep files it needs, such as
    a generated ``_version.py``, out of the transferred diff). Returns (kept, pruned)."""
    kept: list[str] = []
    pruned: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for d in sorted(dirnames):
            rel = d if rel_dir == "." else f"{rel_dir}/{d}"
            if d in ORACLE_PRUNE_DIRS or d.endswith(ORACLE_PRUNE_SUFFIXES):
                pruned.append(rel + "/")
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in ORACLE_PRUNE_DIRS and not d.endswith(ORACLE_PRUNE_SUFFIXES)
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if (
                path.is_symlink()
                or not path.is_file()
                or name.endswith(ORACLE_PRUNE_SUFFIXES)
                or name in (".harborignore", ".gitignore")
                or path.stat().st_size > ORACLE_MAX_FILE_BYTES
                or _under(rel, hidden)
            ):
                pruned.append(rel)
                continue
            kept.append(rel)
    return kept, pruned


# Restored files that may equal the reference's file at the same path without a per-task entry: the
# packaging files. grade.py always replaces the submission's with the grading image's (upstream's
# remove_package_files and COPY workspace), so the project's own packaging is graded by design; it
# holds no implementation.
RESTORE_SAME_AS_ORACLE_NAMES = frozenset(PACKAGE_FILES)


def check_restore_against_oracle(
    name: str,
    row: dict[str, Any],
    ws_root: Path,
    restore: list[str],
    hidden: list[str],
    oracle: dict[str, Path],
) -> None:
    """Refuse a non-hidden restored file whose bytes equal the oracle file at the same path
    (``solution/repo/<path>``): grading would hand a submission that lacks it the reference's file.
    A packaging file (``RESTORE_SAME_AS_ORACLE_NAMES``) passes; any other needs the task's reviewed
    ``restore_same_as_oracle`` entry (``{path: reason}``), and every entry must name such a file."""
    reviewed = row.get("restore_same_as_oracle", {})
    same = [
        rel
        for rel in restore
        if not _under(rel, hidden)
        and rel in oracle
        and (ws_root / rel).read_bytes() == oracle[rel].read_bytes()
    ]
    unreviewed = [
        rel
        for rel in same
        if PurePosixPath(rel).name not in RESTORE_SAME_AS_ORACLE_NAMES and rel not in reviewed
    ]
    if unreviewed:
        raise GenerateError(
            f"{name}: restored files equal the oracle's at the same path: {', '.join(unreviewed)}"
        )
    stale = sorted(
        rel
        for rel in reviewed
        if rel not in same or PurePosixPath(rel).name in RESTORE_SAME_AS_ORACLE_NAMES
    )
    if stale:
        raise GenerateError(
            f"{name}: restore_same_as_oracle names no unreviewed equal file: {', '.join(stale)}"
        )


def _copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o755 if src.stat().st_mode & 0o111 else 0o644)


def _write(path: Path, data: bytes | str, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    os.chmod(path, 0o755 if executable else 0o644)


SOLVE_SH = """#!/bin/bash
# NL2Repo-Bench oracle: the upstream project at the version the task's test counts were made with
# (generated by catalog/bench_nl2repo.py); its hidden test paths are left out (grading restores them).
set -euo pipefail
cp -a /solution/repo/. /workspace/
"""

TEST_SH = """#!/bin/bash
# NL2Repo-Bench grading (generated by catalog/bench_nl2repo.py): upstream's post-processor steps,
# run by grade.py with the grader's own Python, isolated from the submission's modules.
mkdir -p /logs/verifier
PY="$(command -v python3 || command -v python)"
exec "$PY" -I /tests/chutes/grade.py
"""

GRADE_PY = Path(__file__).resolve().parent / "bench" / SET_ID / "grade.py"
COUNT_PLUGIN = Path(__file__).resolve().parent / "bench" / SET_ID / "chutes_nl2repo_count.py"


def write_task(
    out: Path,
    name: str,
    row: dict[str, Any],
    upstream: dict[str, Any],
    bundle_task: Path,
    hashes: dict[str, Any],
    prebuilt: dict[str, Any] | None = None,
    wheel_dir: Path | None = None,
) -> dict[str, Any]:
    """Write one task directory; return its facts for the manifest's per-task data. ``prebuilt``:
    the task's ``wheels.json`` entries, their files in ``wheel_dir``."""
    task_id = row["task_id"]
    probe = json.loads((bundle_task / "probe.json").read_text())
    if probe.get("python") != row["python"]:
        raise GenerateError(f"{name}: the bundle's Python {probe.get('python')} is not the pin's")
    if (probe.get("os_release") or {}).get("VERSION_CODENAME") != row["debian"]:
        raise GenerateError(f"{name}: the bundle's Debian release is not the pin's")
    source = json.loads((bundle_task / "source.json").read_text())
    if source.get("grading_image") != row["grading_image"]:
        raise GenerateError(f"{name}: the bundle was not extracted from the pinned grading image")
    task = out / task_id
    lock, dropped = lock_lines(probe["freeze"], row)
    prebuilt = prebuilt or {}
    lock, wheels_lock = split_prebuilt(lock, row, prebuilt, hashes)
    _write(task / "environment" / "Dockerfile", dockerfile(task_id, row, bool(prebuilt)))
    _write(task / "environment" / "requirements.lock", hashed_lock(lock, row, hashes))
    if prebuilt:
        assert wheel_dir is not None
        _write(task / "environment" / "wheels.lock", wheels_lock)
        for entry in prebuilt.values():
            _copy(
                wheel_dir / entry["wheel"]["file"],
                task / "environment" / "wheels" / entry["wheel"]["file"],
            )
    _write(task / "environment" / "start.md", upstream["start_md"])
    _write(task / "instruction.md", instruction(row))
    _write(task / "task.toml", task_toml(task_id, name, upstream, row))
    # tests/ and solution/
    ws_root = bundle_task / "workspace"
    oracle_root = bundle_task / "oracle"
    files = workspace_files(ws_root)
    from_oracle = row.get("hidden_from_oracle", [])
    for rel in from_oracle:
        if rel in files or not (oracle_root / rel).is_file() or (oracle_root / rel).is_symlink():
            raise GenerateError(
                f"{name}: hidden_from_oracle {rel} is not an oracle file the image lacks"
            )
    kept, hidden, hidden_tests, stripped = classify_workspace(
        files + list(from_oracle), upstream["test_files"], row
    )
    okept, opruned = oracle_files(oracle_root, hidden)
    if not okept:
        raise GenerateError(f"{name}: the oracle tree is empty")
    oracle = {rel: oracle_root / rel for rel in okept}
    for rel in sorted(row.get("oracle_add", {})):
        if (oracle_root / rel).exists():
            raise GenerateError(f"{name}: oracle_add {rel} is already in the oracle tree")
    check_restore_against_oracle(name, row, ws_root, kept, hidden, oracle)
    # A reviewed oracle_add file (the oracle's, not compared above) is never also a restored one.
    for rel in kept:
        if rel in row.get("oracle_add", {}) and not _under(rel, hidden):
            raise GenerateError(f"{name}: oracle_add {rel} is a restored file")
    for rel in kept:
        src = oracle_root / rel if rel in from_oracle else ws_root / rel
        _copy(src, task / "tests" / "workspace" / rel)
    cmds, fixes = commands(upstream, row)
    meta = {
        "task_id": task_id,
        "upstream_task": name,
        "upstream_commit": UPSTREAM_COMMIT,
        "test_case_count": upstream["test_case_count"],
        "test_commands": upstream["test_commands"],
        "commands": cmds,
        "command_fixes": fixes,
        "env": row.get("env", {}),
        "package_files": list(PACKAGE_FILES),
        "hidden": hidden,
        "hidden_tests": hidden_tests,
        "restore": kept,
        "stripped": stripped,
        "deadline_sec": int(verifier_timeout(row)) - GRADE_MARGIN_SEC,
        "wheelhouse": wheelhouse(ws_root, row, name, hashes),
        "drop": list(row.get("drop", [])),
    }
    _write(task / "tests" / "meta.json", pretty_json(meta))
    _write(task / "tests" / "test.sh", TEST_SH, executable=True)
    _write(task / "tests" / "chutes" / "grade.py", GRADE_PY.read_bytes())
    _write(task / "tests" / "chutes" / "plugin" / COUNT_PLUGIN.name, COUNT_PLUGIN.read_bytes())
    for rel in okept:
        _copy(oracle_root / rel, task / "solution" / "repo" / rel)
    # Files the project's build generated where the counts were made (a reviewed list, e.g. a
    # hatch-vcs _version.py), which a source copy lacks.
    for rel, text in sorted(row.get("oracle_add", {}).items()):
        _write(task / "solution" / "repo" / rel, text)
    _write(task / "solution" / "solve.sh", SOLVE_SH, executable=True)
    return {
        "lock": len(lock),
        "prebuilt_wheels": len(prebuilt),
        "dropped": dropped,
        "hidden_tests": len(hidden_tests),
        "restored": len(kept),
        "stripped": stripped,
        "oracle_files": len(okept),
        "oracle_pruned": len(opruned),
        "oracle_source": source.get("oracle"),
    }


# ------------------------------------------------------------------------------ archive


def _entries(root: Path) -> Iterator[tuple[str, Path]]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            path = Path(dirpath) / name
            yield path.relative_to(root).as_posix(), path


def write_archive(stage: Path, out: Path) -> tuple[str, int]:
    """The deterministic archive (the generated tree's form): PAX, entries sorted by path, mtime 0, owner
    0/0 with empty names, directories 0o755, files 0o644 or 0o755, no other entry type."""
    entries = sorted(_entries(stage), key=lambda item: item[0])
    tmp = out.with_name(out.name + ".partial")
    with (
        open(tmp, "wb") as handle,
        tarfile.open(fileobj=handle, mode="w", format=tarfile.PAX_FORMAT) as archive,
    ):
        for rel, path in entries:
            st = path.lstat()
            info = tarfile.TarInfo(rel)
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if stat.S_ISDIR(st.st_mode):
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            elif stat.S_ISREG(st.st_mode):
                info.type = tarfile.REGTYPE
                info.mode = 0o755 if st.st_mode & 0o111 else 0o644
                info.size = st.st_size
                with open(path, "rb") as data:
                    archive.addfile(info, data)
            else:
                raise GenerateError(f"not a file or directory: {rel}")
    os.replace(tmp, out)
    return file_sha256(out)


def generate(
    inputs: Path,
    out: Path,
    work: Path | None = None,
    pins_file: Path = PINS_FILE,
    tasks_file: Path = TASKS_FILE,
) -> dict[str, Any]:
    """Generate the set's archive at ``out`` from the pinned inputs (module docstring); return the
    manifest (``archive_sha256``, ``archive_bytes``, ``generated``) and per-task facts."""
    pins = load_pins(pins_file)
    rows = load_tasks(tasks_file)
    hashes = load_hashes(pins, pins_file.parent / pins["hashes"]["file"])
    if set(hashes["wheelhouse"]) != {row["task_id"] for row in rows.values()}:
        raise GenerateError("hashes.json's wheelhouse does not cover exactly the tasks")
    wheels = load_wheels(pins, pins_file.parent / pins["wheels"]["file"])
    if not set(wheels["tasks"]) <= {row["task_id"] for row in rows.values()}:
        raise GenerateError("wheels.json names a task that is not in tasks.json")
    bundle = inputs / "bundle.tar"
    verify_bundle(bundle, pins)
    upstream = read_upstream(inputs / "upstream", pins["upstream"]["commit"])
    if set(upstream["tasks"]) != set(rows):
        raise GenerateError("tasks.json does not cover exactly upstream's task directories")
    scratch = Path(tempfile.mkdtemp(prefix="nl2repo-gen-", dir=work))
    try:
        extract_bundle(bundle, scratch / "bundle")
        extract_wheels(inputs / "wheels.tar", scratch / "wheels", wheels)
        stage = scratch / "stage"
        tasks_dir = stage / "tasks"
        facts: dict[str, Any] = {}
        listing = []
        for name in sorted(rows, key=lambda n: rows[n]["task_id"]):
            row = rows[name]
            facts[row["task_id"]] = write_task(
                tasks_dir,
                name,
                row,
                upstream["tasks"][name],
                scratch / "bundle" / name,
                hashes,
                wheels["tasks"].get(row["task_id"]),
                scratch / "wheels" / row["task_id"],
            )
            listing.append(
                {"task_id": row["task_id"], "tree_sha256": tree_sha256(tasks_dir / row["task_id"])}
            )
        generated = {
            "schema": SCHEMA,
            "set_id": SET_ID,
            "generator": {"module": GENERATOR_MODULE, "version": GENERATOR_VERSION},
            "upstream": {
                "repository": UPSTREAM_REPOSITORY,
                "commit": UPSTREAM_COMMIT,
                "bundle_sha256": pins["bundle"]["sha256"],
                "hashes_sha256": pins["hashes"]["sha256"],
                "wheels_sha256": pins["wheels"]["sha256"],
                "grading_images": {
                    rows[n]["task_id"]: rows[n]["grading_image"] for n in sorted(rows)
                },
                "base_images": {rows[n]["task_id"]: rows[n]["base_image"] for n in sorted(rows)},
                "oracle_sources": {t: facts[t]["oracle_source"] for t in sorted(facts)},
            },
            "tasks": listing,
        }
        _write(stage / "GENERATED.json", canonical_json(generated))
        digest, size = write_archive(stage, out)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return {"archive_sha256": digest, "archive_bytes": size, "generated": generated, "facts": facts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="write the set's archive from the pinned inputs")
    gen.add_argument("--inputs", type=Path, required=True)
    gen.add_argument("--out", type=Path, required=True)
    gen.add_argument(
        "--work", type=Path, default=None, help="scratch parent (default: system temp)"
    )
    gen.add_argument("--manifest-out", type=Path, default=None)
    gen.add_argument("--facts-out", type=Path, default=None)
    args = parser.parse_args(argv)
    result = generate(args.inputs, args.out, args.work)
    manifest = {k: result[k] for k in ("archive_sha256", "archive_bytes", "generated")}
    if args.manifest_out:
        args.manifest_out.write_bytes(pretty_json(manifest))
    if args.facts_out:
        args.facts_out.write_bytes(pretty_json(result["facts"]))
    print(
        f"{result['archive_sha256']} {result['archive_bytes']} {len(result['generated']['tasks'])} tasks"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
