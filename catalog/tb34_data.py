"""The Terminal-Bench 3.0, 4.0 and 4.1 catalog data, written from each set's pinned tree and, for
4.0 and 4.1, upstream's release manifest of published images:

    python3 catalog/tb34_data.py \\
        --set terminal-bench-3:<tasks dir at v3.0.0> \\
        --set terminal-bench-4:<tasks dir at v4.0.0> \\
        --set terminal-bench-4-1:<tasks dir at v4.1.0> \\
        --prebuilt terminal-bench-4:<v4.0.0 prebuilt-images.json> \\
        --prebuilt terminal-bench-4-1:<v4.1.0 prebuilt-images.json> \\
        --out-dir catalog/tb34

``<tasks dir>`` is the repository's ``tasks/`` at the set's pin (``SETS``). Three files, each
deterministic for its inputs (sorted keys, two-space indent, final newline):

- ``task-resources.json``: every task's requested resources from its ``task.toml`` (the agent
  environment, a separate verifier environment of its own, the timeouts) and which of them exceed
  the standard isolated sandbox (``STANDARD``); the sandbox API's per-task resource class reads it.
- ``leak-exceptions.json`` (an exact-file list): for every single-container CPU task, each
  regular ``environment/`` file of at least 256 bytes (the leak check's ``MIN_CONTENT_MATCH_BYTES``)
  whose sha256 equals a regular ``tests/`` file: upstream inputs that the separate verifier keeps
  an untampered copy of. The leak check is unchanged otherwise.
- ``upstream-images.json``: for 4.0 and 4.1, each single-container CPU task's
  published environment and verifier images by digest, from the release manifest (its sha256
  recorded), which must name the set's pin.

Every task is also classified (``classify``): ``multi_container`` (an environment compose file),
``gpu_required`` (the agent or verifier environment asks for GPUs) or ``ok``; ``facts`` prints the
``catalog/exclusions.json`` facts for the first two (``--facts-out``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tomllib
from pathlib import Path
from typing import Any

SETS = {
    "terminal-bench-3": {
        "repository": "https://github.com/harbor-framework/terminal-bench.git",
        "pin": "2b0442c3c583b710ca8da14c8e601b99f2f1f244",
        "tag": "v3.0.0",
        "path": "tasks",
    },
    "terminal-bench-4": {
        "repository": "https://github.com/harbor-framework/terminal-bench.git",
        "pin": "452bf305c6daa62fc59061d22133a7cbc7c1572e",
        "tag": "v4.0.0",
        "path": "tasks",
    },
    "terminal-bench-4-1": {
        "repository": "https://github.com/harbor-framework/terminal-bench.git",
        "pin": "4070d6cef56a7d20cb5dc98d5e10ada88a6b9440",
        "tag": "v4.1.0",
        "path": "tasks",
    },
}
UPSTREAM_IMAGE_SETS = ("terminal-bench-4", "terminal-bench-4-1")
# The standard isolated sandbox (the shared module's RUNTIME_POLICIES_V2 tmpfs policy on the
# isolated shapes of SHAPES_V4): 3 CPUs, 10 GiB of memory, 8 GiB for the image and its writes.
STANDARD = {"cpus": 3, "memory_mb": 10240, "storage_mb": 8192, "gpus": 0}
MIN_CONTENT_MATCH_BYTES = 256  # builder leakcheck.MIN_CONTENT_MATCH_BYTES
COMPOSE_FILES = ("docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml")
LEAK_REASON = (
    "an upstream input file shipped to the agent; the task's separate verifier keeps a "
    "byte-identical copy in tests/ as its untampered reference"
)
RESOURCES_SCHEMA = "chutes.sandbox-task-resources.v1"
LEAK_SCHEMA = "chutes.sandbox-leak-exceptions.v1"
UPSTREAM_SCHEMA = "chutes.sandbox-upstream-images.v1"
BASIS = (
    "Written by catalog/tb34_data.py from the pinned Terminal-Bench 3.0, 4.0 and 4.1 trees and "
    "the 4.0 and 4.1 release assets prebuilt-images.json"
)


class DataError(ValueError):
    pass


def task_ids(tasks_dir: Path) -> list[str]:
    ids = sorted(p.name for p in tasks_dir.iterdir() if p.is_dir() and (p / "task.toml").is_file())
    if not ids:
        raise DataError(f"{tasks_dir}: no task")
    return ids


def _resources(env: dict[str, Any]) -> dict[str, Any]:
    return {
        "cpus": env.get("cpus"),
        "memory_mb": env.get("memory_mb"),
        "storage_mb": env.get("storage_mb"),
        "gpus": env.get("gpus") or 0,
        "gpu_types": list(env.get("gpu_types") or []),
    }


def classify(task_dir: Path, config: dict[str, Any]) -> str:
    """``multi_container``, ``gpu_required`` or ``ok`` (the first that applies)."""
    if any((task_dir / "environment" / name).is_file() for name in COMPOSE_FILES):
        return "multi_container"
    env = config.get("environment") or {}
    verifier_env = (config.get("verifier") or {}).get("environment") or {}
    if (env.get("gpus") or 0) > 0 or (verifier_env.get("gpus") or 0) > 0:
        return "gpu_required"
    return "ok"


def over_standard(res: dict[str, Any]) -> list[str]:
    out = []
    for key in ("cpus", "memory_mb", "storage_mb", "gpus"):
        value = res.get(key)
        if value is not None and value > STANDARD[key]:
            out.append(key)
    return out


def task_resources(set_id: str, tasks_dir: Path) -> list[dict[str, Any]]:
    rows = []
    for task_id in task_ids(tasks_dir):
        task_dir = tasks_dir / task_id
        config = tomllib.loads((task_dir / "task.toml").read_text())
        verifier = config.get("verifier") or {}
        agent_env = _resources(config.get("environment") or {})
        own = verifier.get("environment")
        verifier_env = _resources(own) if own else None
        exceeds = sorted(set(over_standard(agent_env)) | set(over_standard(verifier_env or {})))
        rows.append(
            {
                "set_id": set_id,
                "task_id": task_id,
                "class": classify(task_dir, config),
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


def _regular_files(root: Path):
    if not root.is_dir():
        return
    for dirpath, _dirs, names in os.walk(root, onerror=_raise):
        for name in sorted(names):
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                yield path


def _raise(exc: OSError) -> None:
    raise exc


def leak_entries(set_id: str, tasks_dir: Path, tasks: list[str]) -> list[dict[str, Any]]:
    entries = []
    for task_id in tasks:
        task_dir = tasks_dir / task_id
        tests: dict[str, list[str]] = {}
        for path in _regular_files(task_dir / "tests"):
            data = path.read_bytes()
            if len(data) >= MIN_CONTENT_MATCH_BYTES:
                rel = path.relative_to(task_dir).as_posix()
                tests.setdefault(hashlib.sha256(data).hexdigest(), []).append(rel)
        for path in _regular_files(task_dir / "environment"):
            data = path.read_bytes()
            if len(data) < MIN_CONTENT_MATCH_BYTES:
                continue
            digest = hashlib.sha256(data).hexdigest()
            if digest in tests:
                entries.append(
                    {
                        "set_id": set_id,
                        "task_id": task_id,
                        "sha256": digest,
                        "size": len(data),
                        "environment_path": path.relative_to(task_dir).as_posix(),
                        "tests_paths": sorted(tests[digest]),
                        "reason": LEAK_REASON,
                    }
                )
    entries.sort(key=lambda e: (e["task_id"], e["environment_path"]))
    return entries


def upstream_images(set_id: str, manifest_path: Path, tasks: list[str]) -> dict[str, Any]:
    raw = manifest_path.read_bytes()
    doc = json.loads(raw)
    pin = SETS[set_id]["pin"]
    if doc.get("release_tag") != SETS[set_id]["tag"]:
        raise DataError(
            f"{manifest_path}: release_tag {doc.get('release_tag')} is not {SETS[set_id]['tag']}"
        )
    by_task = {}
    for item in doc["tasks"]:
        if item.get("source_sha") != pin:
            raise DataError(
                f"{manifest_path}: {item.get('task')} names {item.get('source_sha')}, not {pin}"
            )
        by_task[item["task"]] = item
    out = {}
    for task_id in tasks:
        item = by_task.get(task_id)
        if item is None:
            raise DataError(f"{manifest_path}: no images for {task_id}")
        images = {}
        for kind in ("environment", "verifier"):
            found = [i for i in item["images"] if i["kind"] == kind]
            if len(found) != 1:
                raise DataError(f"{manifest_path}: {task_id} has {len(found)} {kind} images")
            image = found[0]
            ref, digest = image["pinned_ref"], image["digest"]
            if not ref.endswith("@" + digest) or not digest.startswith("sha256:"):
                raise DataError(f"{manifest_path}: {task_id} {kind}: pinned_ref is not by digest")
            images[kind] = {"reference": ref, "digest": digest, "dockerfile": image["dockerfile"]}
        out[task_id] = images
    return {
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "manifest": f"{SETS[set_id]['tag']} release asset prebuilt-images.json",
        "image_repository": doc.get("image_repository"),
        "tasks": out,
    }


def facts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        if row["class"] == "ok":
            continue
        set_id = row["set_id"]
        if row["class"] == "multi_container":
            detail = "a multi-container task (environment/docker-compose.yaml); a sandbox is one container"
        else:
            types = sorted(
                set(row["agent_environment"]["gpu_types"])
                | set((row["verifier_environment"] or {}).get("gpu_types") or [])
            )
            detail = f"needs a GPU ({', '.join(types) or 'any'}); sandboxes are CPU only"
        out.append(
            {
                "set_id": set_id,
                "match": {"task_id": row["task_id"]},
                "reason": row["class"],
                "detail": detail,
                "source": (
                    f"task.toml and environment/ at {SETS[set_id]['tag']} "
                    f"({SETS[set_id]['pin'][:12]}); catalog/tb34_data.py"
                ),
            }
        )
    return out


def dump(doc: Any) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def build(
    sets: dict[str, Path], prebuilt: dict[str, Path]
) -> tuple[dict[str, bytes], list[dict[str, Any]]]:
    for set_id in sets:
        if set_id not in SETS:
            raise DataError(f"unknown set {set_id}")
    if set(prebuilt) - set(UPSTREAM_IMAGE_SETS):
        raise DataError("--prebuilt is for terminal-bench-4 and terminal-bench-4-1 only")
    resources, leaks, upstream, all_facts = [], [], {}, []
    for set_id in sorted(sets):
        rows = task_resources(set_id, sets[set_id])
        ok = [row["task_id"] for row in rows if row["class"] == "ok"]
        resources.append(
            {
                "set_id": set_id,
                **{k: SETS[set_id][k] for k in ("repository", "pin", "tag", "path")},
                "tasks": rows,
            }
        )
        leaks.append(
            {
                "set_id": set_id,
                "pin": SETS[set_id]["pin"],
                "entries": leak_entries(set_id, sets[set_id], ok),
            }
        )
        all_facts += facts(rows)
        if set_id in UPSTREAM_IMAGE_SETS:
            if set_id not in prebuilt:
                raise DataError(f"{set_id} takes upstream's published images: give --prebuilt")
            upstream[set_id] = upstream_images(set_id, prebuilt[set_id], ok)
    return {
        "task-resources.json": dump(
            {"schema": RESOURCES_SCHEMA, "basis": BASIS, "standard": STANDARD, "sets": resources}
        ),
        "leak-exceptions.json": dump(
            {
                "schema": LEAK_SCHEMA,
                "basis": BASIS,
                "rule": (
                    "An exception skips the leak check's content match for exactly these (task, sha256) "
                    "pairs in the task's agent image; the /tests path rule and every other file stay "
                    "checked. Single-container CPU tasks only."
                ),
                "min_bytes": MIN_CONTENT_MATCH_BYTES,
                "sets": leaks,
            }
        ),
        "upstream-images.json": dump({"schema": UPSTREAM_SCHEMA, "basis": BASIS, "sets": upstream}),
    }, all_facts


def _pairs(values: list[str], what: str) -> dict[str, Path]:
    out = {}
    for value in values:
        set_id, _, path = value.partition(":")
        if not path or set_id in out:
            raise DataError(f"{what}: give <set_id>:<path> once per set")
        out[set_id] = Path(path)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tb34_data.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--set", action="append", required=True)
    ap.add_argument("--prebuilt", action="append", default=[])
    ap.add_argument("--out-dir", required=True)
    ap.add_argument(
        "--facts-out", help="write the multi_container / gpu_required facts (JSON) here"
    )
    args = ap.parse_args(argv)
    try:
        files, found = build(_pairs(args.set, "--set"), _pairs(args.prebuilt, "--prebuilt"))
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"tb34_data.py: refused: {exc}", file=sys.stderr)
        return 1
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (out / name).write_bytes(data)
        print(f"ok {hashlib.sha256(data).hexdigest()} {out / name}")
    if args.facts_out:
        Path(args.facts_out).write_bytes(dump(found))
        print(f"facts {len(found)} {args.facts_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
