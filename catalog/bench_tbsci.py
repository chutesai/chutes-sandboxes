"""Terminal-Bench-Science 0.1's catalog data, in the forms of the Terminal-Bench 3.0, 4.0 and 4.1
data (``catalog/tb34_data.py``), written from the pinned tree:

    python3 catalog/bench_tbsci.py --tasks-dir <repository's tasks/ at v0.1.0> \\
        --out-dir catalog/bench/tbsci [--facts-out <json>]

The set's tasks sit three levels below ``tasks/`` (``tasks/<domain>/<field>/<slug>``,
``materialize.NESTED_TASK_SETS``): the task id is the leaf (unique: checked), and each row keeps
its directory as ``path`` (from the repository root). Two files, deterministic for their input
(sorted keys, two-space indent, final newline):

- ``task-resources.json`` (``chutes.sandbox-task-resources.v1``, as ``tb34_data.py`` writes it):
  every task's requested resources from its ``task.toml`` (the agent environment, the separate
  verifier's own environment, the timeouts), its class and what exceeds the standard isolated
  sandbox.
- ``leak-exceptions.json`` (``chutes.sandbox-leak-exceptions.v1``, the exact-file list of
  ``tb34_data.py``, extended to this set): for every single-container CPU task, each regular
  ``environment/`` file of at least 256 bytes whose sha256 equals a regular ``tests/`` file; and
  the reviewed inputs the environment build fetches (``FETCHED_AT_BUILD``): no ``environment/``
  file holds them, so their entry names the in-tree file that pins the fetched file's sha256 and
  where the build puts it (``fetched``) instead of an ``environment_path``. The leak check is
  unchanged otherwise.

Every task is classified as the Terminal-Bench 3.0, 4.0 and 4.1 tasks are (``multi_container``,
``gpu_required`` or ``ok``); ``--facts-out`` writes the ``catalog/exclusions.json`` facts for the
first two.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import sys
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SET_ID = "terminal-bench-science"
SOURCE = {
    "repository": "https://github.com/harbor-framework/terminal-bench-science.git",
    "pin": "f81afac4f11048e77a15dfc8fb1dbfb897fea0ce",
    "tag": "v0.1.0",
    "path": "tasks",
}
EXPECTED_TASKS = 70  # tasks/dataset.toml and the release notes at the tag
BASIS = (
    "Written by catalog/bench_tbsci.py from the pinned Terminal-Bench-Science tree, in the forms "
    "of catalog/tb34_data.py"
)


FETCHED_REASON = (
    "an upstream input file the environment build fetches at a sha256 pinned in the task's tree; "
    "the task's separate verifier keeps a byte-identical copy in tests/ as its untampered reference"
)
# The reviewed fetched inputs (a leak scan over the built agent images found exactly this one
# outside the tree-derived entries): task id -> (the tree's file
# pinning the sha256, in ``sha256sum`` form; the fetched file's name there; its path in the image).
FETCHED_AT_BUILD = {
    "stereo-dem-icesat2": (
        "environment/data.sha256",
        "glacier_outlines.geojson",
        "/root/data/glacier_outlines.geojson",
    ),
}


class DataError(ValueError):
    pass


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        f"bench_tbsci_{name}", ROOT / f"catalog/{name}.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tb34 = _load("tb34_data")
materialize = _load("materialize")


def task_dirs(tasks_dir: Path) -> dict[str, str]:
    """task id -> its directory below ``tasks_dir`` (materialize's nested discovery)."""
    try:
        found = materialize.harbor_task_dirs(tasks_dir, materialize.task_depth(SET_ID))
    except ValueError as exc:
        raise DataError(f"{tasks_dir}: {exc}") from None
    if len(found) != EXPECTED_TASKS:
        raise DataError(f"{tasks_dir}: {len(found)} tasks, not {EXPECTED_TASKS}")
    return found


def task_resources(tasks_dir: Path, found: dict[str, str]) -> list[dict[str, Any]]:
    rows = []
    for task_id, relative in found.items():
        task_dir = tasks_dir / relative
        config = tomllib.loads((task_dir / "task.toml").read_text())
        verifier = config.get("verifier") or {}
        agent_env = tb34._resources(config.get("environment") or {})
        own = verifier.get("environment")
        verifier_env = tb34._resources(own) if own else None
        exceeds = sorted(
            set(tb34.over_standard(agent_env)) | set(tb34.over_standard(verifier_env or {}))
        )
        rows.append(
            {
                "set_id": SET_ID,
                "task_id": task_id,
                "path": f"{SOURCE['path']}/{relative}",
                "class": tb34.classify(task_dir, config),
                "agent_environment": agent_env,
                "verifier_environment": verifier_env,
                "verifier_mode": verifier.get("environment_mode"),
                "agent_timeout_sec": (config.get("agent") or {}).get("timeout_sec"),
                "verifier_timeout_sec": verifier.get("timeout_sec"),
                "build_timeout_sec": (config.get("environment") or {}).get("build_timeout_sec"),
                "exceeds_standard": exceeds,
            }
        )
    return rows


def leak_entries(tasks_dir: Path, found: dict[str, str], tasks: list[str]) -> list[dict[str, Any]]:
    """TB34's rule (``tb34_data.leak_entries``) over each task's own directory."""
    entries = []
    for task_id in tasks:
        task_dir = tasks_dir / found[task_id]
        tests: dict[str, list[str]] = {}
        for path in tb34._regular_files(task_dir / "tests"):
            data = path.read_bytes()
            if len(data) >= tb34.MIN_CONTENT_MATCH_BYTES:
                rel = path.relative_to(task_dir).as_posix()
                tests.setdefault(hashlib.sha256(data).hexdigest(), []).append(rel)
        for path in tb34._regular_files(task_dir / "environment"):
            data = path.read_bytes()
            if len(data) < tb34.MIN_CONTENT_MATCH_BYTES:
                continue
            digest = hashlib.sha256(data).hexdigest()
            if digest in tests:
                entries.append(
                    {
                        "set_id": SET_ID,
                        "task_id": task_id,
                        "sha256": digest,
                        "size": len(data),
                        "environment_path": path.relative_to(task_dir).as_posix(),
                        "tests_paths": sorted(tests[digest]),
                        "reason": tb34.LEAK_REASON,
                    }
                )
    entries.sort(key=lambda e: (e["task_id"], e["environment_path"]))
    return entries


def _tests_by_digest(task_dir: Path) -> dict[str, tuple[int, list[str]]]:
    out: dict[str, tuple[int, list[str]]] = {}
    for path in tb34._regular_files(task_dir / "tests"):
        data = path.read_bytes()
        if len(data) >= tb34.MIN_CONTENT_MATCH_BYTES:
            digest = hashlib.sha256(data).hexdigest()
            size, paths = out.get(digest, (len(data), []))
            out[digest] = (size, [*paths, path.relative_to(task_dir).as_posix()])
    return out


def fetched_entries(
    tasks_dir: Path, found: dict[str, str], tasks: list[str]
) -> list[dict[str, Any]]:
    """The reviewed ``FETCHED_AT_BUILD`` entries of the tasks present: each must be pinned by name in
    its pin file and equal a ``tests/`` file of at least 256 bytes, else ``DataError``."""
    entries = []
    for task_id, (pin_file, name, image_path) in sorted(FETCHED_AT_BUILD.items()):
        if task_id not in tasks:
            continue
        task_dir = tasks_dir / found[task_id]
        pins: dict[str, str] = {}
        for line in (task_dir / pin_file).read_text().splitlines():
            digest, _, listed = line.partition("  ")
            if listed:
                pins[listed.lstrip("*")] = digest
        digest = pins.get(name, "")
        tests = _tests_by_digest(task_dir)
        if digest not in tests:
            raise DataError(f"{task_id}: {name}'s sha256 in {pin_file} is not a tests/ file's")
        size, tests_paths = tests[digest]
        entries.append(
            {
                "set_id": SET_ID,
                "task_id": task_id,
                "sha256": digest,
                "size": size,
                "fetched": {"pin_file": pin_file, "name": name, "image_path": image_path},
                "tests_paths": sorted(tests_paths),
                "reason": FETCHED_REASON,
            }
        )
    return entries


def _entry_order(entry: dict[str, Any]) -> tuple[str, str]:
    """Entries by task, then by the environment file (or, for a fetched input, its pin file)."""
    return entry["task_id"], entry.get("environment_path") or entry["fetched"]["pin_file"]


def facts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        if row["class"] == "ok":
            continue
        if row["class"] == "multi_container":
            detail = (
                "a multi-container task (environment/docker-compose.yaml); a sandbox is one "
                "container"
            )
        else:
            detail = "needs a GPU; sandboxes are CPU only"
        out.append(
            {
                "set_id": SET_ID,
                "match": {"task_id": row["task_id"]},
                "reason": row["class"],
                "detail": detail,
                "source": (
                    f"task.toml and environment/ at {SOURCE['tag']} ({SOURCE['pin'][:12]}); "
                    "catalog/bench_tbsci.py"
                ),
            }
        )
    return out


def build(tasks_dir: Path) -> tuple[dict[str, bytes], list[dict[str, Any]]]:
    found = task_dirs(tasks_dir)
    rows = task_resources(tasks_dir, found)
    ok = [row["task_id"] for row in rows if row["class"] == "ok"]
    resources = {
        "schema": tb34.RESOURCES_SCHEMA,
        "basis": BASIS,
        "standard": tb34.STANDARD,
        "sets": [{"set_id": SET_ID, **SOURCE, "tasks": rows}],
    }
    leaks = {
        "schema": tb34.LEAK_SCHEMA,
        "basis": BASIS,
        "rule": (
            "An exception skips the leak check's content match for exactly these (task, sha256) "
            "pairs in the task's agent image; the /tests path rule and every other file stay "
            "checked. Single-container CPU tasks only."
        ),
        "min_bytes": tb34.MIN_CONTENT_MATCH_BYTES,
        "sets": [
            {
                "set_id": SET_ID,
                "pin": SOURCE["pin"],
                "entries": sorted(
                    leak_entries(tasks_dir, found, ok) + fetched_entries(tasks_dir, found, ok),
                    key=_entry_order,
                ),
            }
        ],
    }
    return {
        "task-resources.json": tb34.dump(resources),
        "leak-exceptions.json": tb34.dump(leaks),
    }, facts(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench_tbsci.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--tasks-dir", required=True, help="the repository's tasks/ at the pin")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--facts-out", help="write the multi_container / gpu_required facts here")
    args = ap.parse_args(argv)
    try:
        files, found = build(Path(args.tasks_dir))
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"bench_tbsci.py: refused: {exc}", file=sys.stderr)
        return 1
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (out / name).write_bytes(data)
        print(f"ok {hashlib.sha256(data).hexdigest()} {out / name}")
    if args.facts_out:
        Path(args.facts_out).write_bytes(tb34.dump(found))
        print(f"facts {len(found)} {args.facts_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
