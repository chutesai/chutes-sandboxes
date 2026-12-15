"""Materialize the static list's sources (an authorized networked step).

For Harbor sets it fetches the set's repository once at its pinned commit (git, sparse over the task
paths, by commit) into a fetch directory of the invocation's own under ``<tasks-root>/.fetch/``
(removed at its end, so concurrent invocations never share one), then publishes each task tree at
exactly the path the runner and the seeding tool read, ``<tasks-root>/<set_id>/<task_id>/``, records
the published tree's sha256, classifies multi-step and separate-verifier tasks (counted in
``excluded``) and emits each task's upstream image references for the sandbox API's import CLI. A
task holding a link that leaves its tree is refused.

    python catalog/materialize.py harbor --set terminal-bench-2 --tasks-root <dir> \
        --catalog <file> --catalog-sha256 <sha256> [--tasks t1,t2] \
        [--generated-store <dir>]                                              # networked (git)
    python catalog/materialize.py classify --task-dir <dir>                    # local

The catalog is a task list or the private candidate catalog, pinned by sha256 and told apart by
``schema``. From a candidate catalog every published task's ``tree_sha256`` must equal the catalog's
(which ``generate.py candidate`` bound to the build records' trees), else the task is removed from
the consumer path and the step fails. ``fetch_source`` is the one fetch of a set's source at its pin
that this step and ``generate.py candidate`` use: for a git source ``fetch_paths`` (the repository
at its commit), for a ``generated`` source ``chutes_sandboxes.catalog.extract_generated`` from
``<--generated-store>/<sha256>.tar``, a local store that is never fetched from a network (the
archive's sha256, its entries, its ``GENERATED.json`` and every task's tree are checked; the
builder's ``batch.fetch_set`` uses the same function).

A set of ``NESTED_TASK_SETS`` (Terminal-Bench-Science's ``tasks/<domain>/<field>/<slug>``) keeps its
tasks that many levels below the set path. Its task id is the leaf directory's name (unique in the
set: checked), its catalog path stays ``<set path>/<task_id>`` (``harbor_task_path``, as every
consumer and check reads it), and only the fetch reaches the task's own directory:
``task_fetch_path`` gives one sparse pattern per task and ``resolve_task_dir`` the one directory it
matched (the row's ``source_path``). The task is published at the same flat consumer path. Every
other set is flat and unchanged.

The networked subcommands run only as an authorized step; nothing here runs at import.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def classify_task(task_dir: Path) -> str:
    """``ok``, ``multi_step`` or ``separate_verifier`` from the task's ``task.toml``."""
    config = tomllib.loads((task_dir / "task.toml").read_text())
    if config.get("steps"):
        return "multi_step"
    verifier = config.get("verifier") or {}
    if verifier.get("environment_mode") == "separate" or verifier.get("environment"):
        return "separate_verifier"
    return "ok"


def upstream_images(task_dir: Path) -> list[str]:
    """Image references the task needs imported (``docker_image``, else its FROM lines)."""
    config = tomllib.loads((task_dir / "task.toml").read_text())
    image = (config.get("environment") or {}).get("docker_image")
    if image:
        return [image]
    dockerfile = task_dir / "environment" / "Dockerfile"
    if not dockerfile.is_file():
        return []
    stages: set[str] = set()
    refs: list[str] = []
    for match in re.finditer(
        r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?",
        dockerfile.read_text(),
        re.IGNORECASE | re.MULTILINE,
    ):
        ref, alias = match.group(1), match.group(2)
        if ref not in stages and ref.lower() != "scratch" and ref not in refs:
            refs.append(ref)
        if alias:
            stages.add(alias)
    return refs


FETCH_CACHE = ".fetch"  # under the tasks root; never a set id (set ids start alphanumeric)


def fetch_paths(repository: str, commit: str, paths: list[str], dest: Path) -> Path:
    """Networked (for a remote): one fetch of ``repository`` at exactly ``commit`` into ``dest``,
    sparse over ``paths`` (the whole tree when a path is ``""``); return ``dest``."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("a full commit id is required")
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    git = ["git", "-C", str(dest)]
    subprocess.run(["git", "init", "-q", str(dest)], check=True)
    subprocess.run([*git, "remote", "add", "origin", repository], check=True)
    if all(paths):
        subprocess.run([*git, "sparse-checkout", "set", "--no-cone", *paths], check=True)
    subprocess.run(
        [*git, "fetch", "-q", "--depth=1", "--filter=blob:none", "origin", commit], check=True
    )
    subprocess.run([*git, "checkout", "-q", "FETCH_HEAD"], check=True)
    head = subprocess.run(
        [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    if head != commit:
        raise RuntimeError("fetched commit differs from the pin")
    return dest


# Harbor sets whose tasks sit below intermediate directories of the set path, set id -> the depth of
# a task directory below it. Terminal-Bench-Science 0.1 lays its tasks out as
# ``tasks/<domain>/<field>/<slug>``. Any other set is flat (depth 1) and unchanged. The builder's
# batch.py carries the same table (tests/unit/test_bench_tbsci.py checks they agree).
NESTED_TASK_SETS: dict[str, int] = {"terminal-bench-science": 3}


def task_depth(set_id: str) -> int:
    """The depth of the set's task directories below its set path (1: flat)."""
    return NESTED_TASK_SETS.get(set_id, 1)


def _real_subdirs(directory: Path) -> list[Path]:
    """The directories directly in ``directory``, no link followed, sorted by name."""
    return sorted(
        (c for c in Path(directory).iterdir() if c.is_dir() and not c.is_symlink()),
        key=lambda c: c.name,
    )


def harbor_task_dirs(set_dir: Path, depth: int = 1) -> dict[str, str]:
    """Every Harbor task of a fetched set directory, task id -> its directory relative to the set
    directory, sorted by task id: each directory exactly ``depth`` levels below it holding a
    ``task.toml``, reached without following a link, whose name is the task id. Depth 1 is the
    flat layout (each subdirectory with a ``task.toml``, as before). A task id outside the
    catalog's task_id class, two task directories with one name, or (nested) a ``task.toml`` in an
    intermediate directory is refused."""
    schema = json.loads((ROOT / "catalog/sets.schema.json").read_text())
    pattern = schema["$defs"]["task"]["properties"]["task_id"]["pattern"]
    if depth < 1:
        raise ValueError("a task depth is at least 1")
    level = [Path(set_dir)]
    for _ in range(depth - 1):
        deeper = []
        for directory in level:
            for child in _real_subdirs(directory):
                if (child / "task.toml").exists():
                    raise ValueError(f"a task.toml above the set's task depth: {child.name!r}")
                deeper.append(child)
        level = deeper
    found: dict[str, str] = {}
    for directory in level:
        for child in _real_subdirs(directory):
            if not (child / "task.toml").is_file():
                continue
            if not re.fullmatch(pattern, child.name):
                raise ValueError(f"task directory {child.name!r} is not a catalog task id")
            if child.name in found:
                raise ValueError(f"task id {child.name!r} names two task directories")
            found[child.name] = child.relative_to(set_dir).as_posix()
    return {task_id: found[task_id] for task_id in sorted(found)}


def harbor_task_ids(set_dir: Path, depth: int = 1) -> list[str]:
    """Every Harbor task of a fetched set directory (``harbor_task_dirs``), sorted by name."""
    return list(harbor_task_dirs(set_dir, depth))


def task_fetch_path(set_id: str, set_path: str, task_id: str) -> str:
    """What one fetch reads for a task: the catalog path ``<set path>/<task_id>`` for a flat set;
    for a nested set the sparse pattern ``<set path>/*/.../<task_id>`` at its depth (git's
    non-cone patterns: a ``*`` never crosses a ``/``)."""
    depth = task_depth(set_id)
    return f"{set_path.rstrip('/')}/{'*/' * (depth - 1)}{task_id}".lstrip("/")


def resolve_task_dir(checkout: Path, set_id: str, set_path: str, task_id: str) -> Path:
    """A fetched task's directory in ``checkout``: the catalog path for a flat set; for a nested
    set the one directory at the set's depth named ``task_id`` with a ``task.toml``, reached
    without following a link (none, or more than one, is refused)."""
    depth = task_depth(set_id)
    if depth == 1:
        return Path(checkout) / task_fetch_path(set_id, set_path, task_id)
    base = Path(checkout) / set_path if set_path else Path(checkout)
    level = [base] if base.is_dir() and not base.is_symlink() else []
    for _ in range(depth - 1):
        level = [child for directory in level for child in _real_subdirs(directory)]
    hits = [
        directory / task_id
        for directory in level
        if (directory / task_id).is_dir()
        and not (directory / task_id).is_symlink()
        and (directory / task_id / "task.toml").is_file()
    ]
    if len(hits) != 1:
        raise ValueError(f"{set_id}: {len(hits)} task directories named {task_id!r} at the pin")
    return hits[0]


def set_source(set_doc: dict[str, Any]) -> tuple[str, str, str]:
    """``(repository, commit, path)`` of a set in a task list or a candidate catalog. For a
    generated source: the generator's name, the archive's sha256 and ``tasks``."""
    source = set_doc["source"]
    if "repository" in source:  # chutes.sandbox-candidate-catalog.v1
        return source["repository"], source["commit"], source.get("path") or ""
    return source["name"], source["pin"], source.get("path") or ""


def fetch_source(
    set_doc: dict[str, Any],
    paths: list[str],
    dest: Path,
    *,
    store: Path | None = None,
    fetch: Callable[[str, str, list[str], Path], Path] = fetch_paths,
) -> Path:
    """The one fetch of a set's source at its pin into ``dest`` (returned): a git source by
    ``fetch`` (``fetch_paths``: networked for a remote), unchanged; a ``generated`` source from
    ``<store>/<sha256>.tar`` by ``catalog.extract_generated``, which checks the archive and each
    extracted task's tree. ``paths`` are the set's task paths (``<set path>/<task_id>``, or the set
    path for every task)."""
    repository, commit, _ = set_source(set_doc)
    sys.path.insert(0, str(ROOT / "src"))
    from chutes_sandboxes.catalog import GENERATED, extract_generated

    if set_doc["source"].get("kind") == GENERATED:
        return extract_generated(
            store, commit, paths, dest, set_id=set_doc["set_id"], name=repository
        )
    return fetch(repository, commit, paths, dest)


class TreeMismatch(ValueError):
    """A published task's tree differs from the candidate catalog's."""


def task_dir_for(tasks_root: Path, set_id: str, task_id: str) -> Path:
    """The one layout the runner (``child.default_runner``) and the seeding tool read."""
    return Path(tasks_root) / set_id / task_id


def publish_task(source_dir: Path, dest: Path) -> None:
    """Copy a fetched task tree to its consumer path; links stay links and none may leave."""
    sys.path.insert(0, str(ROOT / "src"))
    from chutes_sandboxes.archives import check_tree_links

    check_tree_links(source_dir)
    if not (source_dir / "task.toml").is_file():
        raise FileNotFoundError(f"no task.toml in the fetched tree: {source_dir}")
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source_dir, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    try:
        check_tree_links(dest)  # where the consumer resolves them
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def materialize_harbor(
    set_doc: dict[str, Any],
    tasks_root: Path,
    *,
    fetch: Callable[[str, str, list[str], Path], Path] = fetch_paths,
    tasks: list[str] | None = None,
    store: Path | None = None,
) -> list[dict[str, Any]]:
    """Publish the set's tasks (or ``tasks``) at ``<tasks-root>/<set>/<task>`` from one fetch
    of the set's source at its pin (``fetch_source``: a repository sparse over the task paths,
    or a generated set's archive from ``store``); each task's directory is copied
    out of it and its ``tree_sha256`` computed as before. A candidate catalog entry carries its
    ``tree_sha256``: a published tree that differs is removed and refused (``TreeMismatch``)."""
    sys.path.insert(0, str(ROOT / "src"))
    from chutes_sandboxes.tree import tree_sha256

    _repository, _commit, set_path = set_source(set_doc)
    expected = {task["task_id"]: task.get("tree_sha256") for task in set_doc["tasks"]}
    wanted = list(expected) if tasks is None else list(tasks)
    unknown = [task_id for task_id in wanted if task_id not in expected]
    if unknown:
        raise ValueError(f"not tasks of {set_doc['set_id']}: {', '.join(unknown)}")
    paths = {task_id: task_fetch_path(set_doc["set_id"], set_path, task_id) for task_id in wanted}
    # A fetch directory of this invocation's own (one fetch of the set in it),
    # so concurrent staged batches on one tasks root never remove each other's checkout; it is
    # removed when the invocation ends.
    parent = Path(tasks_root) / FETCH_CACHE
    parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f"{set_doc['set_id']}-", dir=parent))
    rows = []
    try:
        checkout = (
            fetch_source(
                set_doc, sorted(set(paths.values())), work / "checkout", store=store, fetch=fetch
            )
            if wanted
            else work
        )
        for task_id in wanted:
            fetched = resolve_task_dir(checkout, set_doc["set_id"], set_path, task_id)
            task_dir = task_dir_for(tasks_root, set_doc["set_id"], task_id)
            publish_task(fetched, task_dir)
            tree = tree_sha256(task_dir)
            if expected[task_id] is not None and tree != expected[task_id]:
                shutil.rmtree(task_dir, ignore_errors=True)
                raise TreeMismatch(
                    f"{set_doc['set_id']}/{task_id}: the tree is {tree}, the candidate "
                    f"catalog's is {expected[task_id]}"
                )
            row = {
                "set_id": set_doc["set_id"],
                "task_id": task_id,
                "tree_sha256": tree,
                "kind": classify_task(task_dir),
                "upstream_references": upstream_images(task_dir),
            }
            if task_depth(set_doc["set_id"]) > 1:  # the task's own directory at the pin
                row["source_path"] = fetched.relative_to(checkout).as_posix()
            rows.append(row)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("classify")
    p.add_argument("--task-dir", required=True)
    p = sub.add_parser("harbor")
    p.add_argument("--set", required=True)
    p.add_argument("--tasks-root", required=True)
    p.add_argument("--catalog", required=True)
    p.add_argument("--catalog-sha256", required=True)
    p.add_argument("--tasks", help="comma-separated subset of the set's tasks")
    p.add_argument(
        "--generated-store", help="a generated set: the local store of <sha256>.tar archives"
    )
    args = ap.parse_args(argv)
    if args.cmd == "classify":
        task_dir = Path(args.task_dir)
        print(
            json.dumps(
                {"kind": classify_task(task_dir), "upstream_references": upstream_images(task_dir)}
            )
        )
        return 0
    sys.path.insert(0, str(ROOT / "src"))
    from chutes_sandboxes.catalog import CatalogError, find_set, load_catalog_file

    try:
        catalog = load_catalog_file(Path(args.catalog), args.catalog_sha256)
        set_doc = find_set(catalog, args.set)
        if set_doc["harness"] != "harbor":
            raise CatalogError(f"{args.set} is not a Harbor set")
        tasks = [t for t in args.tasks.split(",") if t] if args.tasks else None
        store = Path(args.generated_store) if args.generated_store else None
        rows = materialize_harbor(set_doc, Path(args.tasks_root), tasks=tasks, store=store)
    except (CatalogError, TreeMismatch, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    for row in rows:
        print(json.dumps(row, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
