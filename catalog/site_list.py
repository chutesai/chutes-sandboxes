"""A site's task list from the committed list and the site's own build records:
``catalog/sets.vms.json`` for the vms site.

A site stack serves only task images rebuilt for it on its own builder; no image of another stack
enters it. Its task list is then the committed ``catalog/sets.json`` only if the rebuilt build
records equal the committed ones byte for byte. Otherwise this tool writes the site's list:

    python catalog/site_list.py --task-list catalog/sets.json --task-list-sha256 <sha> \\
        --records <file|dir> [--records ...] --set <set_id>=<task,task,...> [--set ...] \\
        --mirror <host:port> --builder-vm <sbx-tb-N> --builder-commit <sha> \\
        --reviewed-at <UTC> --source-commit <sha> --out catalog/sets.vms.json

For each ``--set`` (a Harbor set of the committed list, kept in the committed list's order; the
other sets are left out):

- **Listed:** exactly the named tasks, each a listed task of the committed set, in the committed
  order. Its ``image`` is the site record's identity (repository, manifest digest, record sha256),
  and on a patch-transfer set its ``grader_image`` too; ``upstream_reference`` is the committed
  entry's. ``evidence`` is null: the committed evidence names the other stack's images and never
  carries over. A committed entry's ``grading_network`` (online grading), ``grading_unanswered``,
  ``storage_class`` and ``security_profile`` are carried unchanged.
  The set's ``status`` is therefore ``in_progress`` until the site's own evidence is added in a
  later list.
- **Excluded:** the committed ``excluded_tasks`` unchanged, then every other committed listed task
  as ``not_seeded`` (``SITE_DETAIL``). Every task of the committed set appears exactly once.
- **Records:** one per listed task and variant (``agent_ready``, plus ``grader_ready`` on a
  patch-transfer set), and no other. No record may be one the committed list names: a record
  whose sha256 is any committed ``image`` or ``grader_image`` ``build_record_sha256`` is the other
  stack's build and refuses. Each record's ``builder`` must be the site's task builder
  (``--builder-vm``) at the site's commit (``--builder-commit``). Each must pass the SL-14 schema
  and name its set, task, variant and repository; its source must be the set's pin and the task's
  path; its image must name ``--mirror``; and where the committed entry carries an evidence key,
  its source tree must be that key's tree (the reviewed task tree).
- R (``recommended_allow``), ``grading_hosts``, grading and harness are the committed list's.

The output passes this package's schema and ``validate_catalog`` before it is written; it is written
only if the target does not exist, and identical inputs give identical bytes (``generate.py``'s
task-list form). Prints ``ok <sha256> <path>``. Exit 0 on success, 1 when refused, 2 on usage
errors.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "builder"))

import jsonschema  # noqa: E402
from chutes_sandboxes_builder.record import (  # noqa: E402
    build_record_sha256,
    repository_for,
    validate_record,
)

from chutes_sandboxes.catalog import (  # noqa: E402
    SECURITY_PROFILE,
    STORAGE_CLASS,
    CatalogError,
    harbor_task_path,
    load_catalog_file,
    validate_catalog,
)
from chutes_sandboxes.plans import GRADING_UNANSWERED  # noqa: E402

TASK_LIST_SCHEMA = "chutes.sandbox-task-list.v1"
SITE_DETAIL = "site list: no image built for this site yet"
TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
MIRROR = re.compile(r"^[A-Za-z0-9.-]+:[0-9]{1,5}$")
BUILDER_VM = re.compile(r"^(sbx-tb|aff-sbx-tb)-[0-9]{1,4}$")
SET_ARG = re.compile(r"^([a-z0-9][a-z0-9_-]{0,63})=([A-Za-z0-9_.,-]+)$")


class SiteListError(ValueError):
    """The inputs do not give a site list; nothing is written."""


def load_records(paths: list[str]) -> dict[tuple[str, str, str], tuple[dict[str, Any], str]]:
    """``(set, task, variant) -> (record, sha256)`` from record files (a directory contributes its
    ``*.record.json``). Two records for one key refuse."""
    files: list[Path] = []
    for item in paths:
        path = Path(item)
        files += sorted(path.glob("*.record.json")) if path.is_dir() else [path]
    out: dict[tuple[str, str, str], tuple[dict[str, Any], str]] = {}
    for path in files:
        try:
            record = json.loads(path.read_bytes())
            validate_record(record)
            sha = build_record_sha256(record)
        except (OSError, ValueError, jsonschema.ValidationError) as exc:
            raise SiteListError(f"record {path.name}: {str(exc)[:200]}") from None
        key = (record["set_id"], record["task_id"], record["variant"])
        if key in out:
            raise SiteListError(f"two records for {'/'.join(key)}")
        out[key] = (record, sha)
    return out


def parse_sets(values: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for value in values:
        match = SET_ARG.fullmatch(value)
        if not match:
            raise SiteListError(f"--set {value!r}: <set_id>=<task,task,...>")
        set_id, tasks = match.group(1), match.group(2).split(",")
        if set_id in out:
            raise SiteListError(f"--set {set_id} given twice")
        if not all(tasks) or len(set(tasks)) != len(tasks):
            raise SiteListError(f"--set {set_id}: empty or repeated task")
        out[set_id] = tasks
    if not out:
        raise SiteListError("no --set given")
    return out


def _image(record: dict[str, Any], sha: str, committed: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "repository": record["image"]["repository"],
        "manifest_digest": record["image"]["manifest_digest"],
        "build_record_sha256": sha,
        "upstream_reference": (committed or {}).get("upstream_reference"),
    }


def committed_record_shas(task_list: dict[str, Any]) -> set[str]:
    """Every ``build_record_sha256`` the committed list names on an ``image`` or ``grader_image``."""
    out: set[str] = set()
    for set_doc in task_list["sets"]:
        for task in set_doc["tasks"]:
            for name in ("image", "grader_image"):
                sha = (task.get(name) or {}).get("build_record_sha256")
                if sha is not None:
                    out.add(sha)
    return out


def check_provenance(
    records: dict[tuple[str, str, str], tuple[dict[str, Any], str]],
    committed: set[str],
    builder_vm: str,
    builder_commit: str,
) -> None:
    """No record is one of the committed list's (the other stack's builds), and every record is
    the site builder's at the site commit."""
    for key in sorted(records):
        record, sha = records[key]
        where = "/".join(key)
        if sha in committed:
            raise SiteListError(
                f"{where}: the record is one the committed list names (build_record_sha256 "
                f"{sha[:12]}), not a site build"
            )
        builder = record["builder"]
        if builder["vm"] != builder_vm:
            raise SiteListError(
                f"{where}: the record's builder is {builder['vm']}, not {builder_vm}"
            )
        if builder["chutes_sandboxes_commit"] != builder_commit:
            raise SiteListError(
                f"{where}: the record was built at {builder['chutes_sandboxes_commit']}, "
                f"not {builder_commit}"
            )


def _check_record(
    record: dict[str, Any], set_doc: dict[str, Any], task: dict[str, Any], variant: str, mirror: str
) -> None:
    where = f"{set_doc['set_id']}/{task['task_id']}/{variant}"
    source = set_doc["source"]
    want = (
        source["name"],
        source["pin"],
        harbor_task_path(source.get("path") or "", task["task_id"]),
    )
    got = (record["source"]["repository"], record["source"]["commit"], record["source"]["path"])
    if got != want:
        raise SiteListError(f"{where}: the record's source is not the set's pin and task path")
    if record["image"]["repository"] != repository_for(set_doc["set_id"], task["task_id"], variant):
        raise SiteListError(f"{where}: the record names another repository")
    if record["image"]["mirror"] != mirror:
        raise SiteListError(f"{where}: the record names mirror {record['image']['mirror']}")
    key = (task.get("evidence") or {}).get("key")
    if key is not None and record["source"]["tree_sha256"] != key["tree_sha256"]:
        raise SiteListError(f"{where}: the record's tree is not the committed entry's tree")


def site_set(
    set_doc: dict[str, Any],
    names: list[str],
    records: dict[tuple[str, str, str], tuple[dict[str, Any], str]],
    used: set[tuple[str, str, str]],
    mirror: str,
) -> dict[str, Any]:
    set_id = set_doc["set_id"]
    if set_doc["harness"] != "harbor":
        raise SiteListError(f"{set_id}: only a Harbor set's images are built by the batch route")
    by_id = {task["task_id"]: task for task in set_doc["tasks"]}
    unknown = [name for name in names if name not in by_id]
    if unknown:
        raise SiteListError(f"{set_id}: {unknown[0]} is not a listed task of the committed set")
    patch = set_doc["grading"]["mode"] == "patch_transfer"
    variants = ("agent_ready", "grader_ready") if patch else ("agent_ready",)
    tasks, excluded = [], copy.deepcopy(set_doc["excluded_tasks"])
    for task in set_doc["tasks"]:
        if task["task_id"] not in names:
            excluded.append(
                {
                    "task_id": task["task_id"],
                    "upstream_reference": None,
                    "reason": "not_seeded",
                    "detail": SITE_DETAIL,
                }
            )
            continue
        found = {}
        for variant in variants:
            key = (set_id, task["task_id"], variant)
            if key not in records:
                raise SiteListError(f"{'/'.join(key)}: no site record")
            record, sha = records[key]
            _check_record(record, set_doc, task, variant, mirror)
            used.add(key)
            found[variant] = (record, sha)
        entry = {
            "task_id": task["task_id"],
            "image": _image(*found["agent_ready"], task["image"]),
            "grader_image": _image(*found["grader_ready"], task["grader_image"]) if patch else None,
            "evidence": None,
        }
        if "grading_network" in task:
            # The task's online grading: its grader plan and its label, carried unchanged into the
            # list the site shows.
            entry["grading_network"] = copy.deepcopy(task["grading_network"])
        if GRADING_UNANSWERED in task:  # the address its grader leaves unanswered, likewise
            entry[GRADING_UNANSWERED] = copy.deepcopy(task[GRADING_UNANSWERED])
        if STORAGE_CLASS in task:  # the storage its sandboxes run on, reviewed with the task
            entry[STORAGE_CLASS] = task[STORAGE_CLASS]
        if SECURITY_PROFILE in task:  # the profile its agent sandbox runs in, likewise
            entry[SECURITY_PROFILE] = copy.deepcopy(task[SECURITY_PROFILE])
        tasks.append(entry)
    out = {key: copy.deepcopy(value) for key, value in set_doc.items()}
    out["status"] = "in_progress"
    out["source"]["note"] = (
        f"Harbor {set_id} at {set_doc['source']['pin'][:12]}; site task list "
        f"(catalog/site_list.py): listed {len(tasks)} on images rebuilt for the site, without site "
        f"evidence yet; excluded {len(excluded)} ({len(set_doc['excluded_tasks'])} as in the "
        f"committed list, {len(excluded) - len(set_doc['excluded_tasks'])} not_seeded; see "
        "excluded_tasks)."
    )
    out["tasks"] = tasks
    out["excluded"] = dict(set_doc["excluded"], other=len(excluded))
    out["excluded_tasks"] = excluded
    every = [task["task_id"] for task in set_doc["tasks"]] + [
        entry["task_id"] for entry in set_doc["excluded_tasks"]
    ]
    have = [task["task_id"] for task in tasks] + [entry["task_id"] for entry in excluded]
    if sorted(every) != sorted(have) or len(set(have)) != len(have):
        raise SiteListError(f"{set_id}: not every task of the committed set appears exactly once")
    return out


def site_list(
    task_list: dict[str, Any],
    sets: dict[str, list[str]],
    records: dict[tuple[str, str, str], tuple[dict[str, Any], str]],
    *,
    mirror: str,
    builder_vm: str,
    builder_commit: str,
    reviewed_at: str,
    source_commit: str,
) -> dict[str, Any]:
    if task_list.get("schema") != TASK_LIST_SCHEMA:
        raise SiteListError("--task-list must be the committed task list")
    if not TIMESTAMP.fullmatch(reviewed_at):
        raise SiteListError("--reviewed-at must be UTC, YYYY-MM-DDTHH:MM:SSZ")
    if not COMMIT.fullmatch(source_commit):
        raise SiteListError("--source-commit must be a full commit id")
    if not MIRROR.fullmatch(mirror):
        raise SiteListError("--mirror must be host:port")
    if not BUILDER_VM.fullmatch(builder_vm):
        raise SiteListError(
            "--builder-vm must be the site's task builder, sbx-tb-<n> (or the earlier builders' name)"
        )
    if not COMMIT.fullmatch(builder_commit):
        raise SiteListError("--builder-commit must be a full commit id")
    check_provenance(records, committed_record_shas(task_list), builder_vm, builder_commit)
    known = {item["set_id"] for item in task_list["sets"]}
    missing = sorted(set(sets) - known)
    if missing:
        raise SiteListError(f"{missing[0]} is not a set of the committed list")
    used: set[tuple[str, str, str]] = set()
    out_sets = [
        site_set(item, sets[item["set_id"]], records, used, mirror)
        for item in task_list["sets"]
        if item["set_id"] in sets
    ]
    unused = sorted(set(records) - used)
    if unused:
        raise SiteListError(f"record {'/'.join(unused[0])} is not for a listed task")
    doc = {
        "schema": TASK_LIST_SCHEMA,
        "reviewed_at": reviewed_at,
        "source_commit": source_commit,
        "sets": out_sets,
    }
    try:
        validate_catalog(doc)
    except (CatalogError, jsonschema.ValidationError) as exc:
        message = exc.message if isinstance(exc, jsonschema.ValidationError) else str(exc)
        raise SiteListError(f"the site list is invalid: {message}") from None
    return doc


def sets_bytes(doc: dict[str, Any]) -> bytes:
    """The task list's file form: two-space indent and a final newline (as catalog/sets.json)."""
    return (json.dumps(doc, indent=2) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="site_list.py", description=__doc__.split("\n\n")[0])
    ap.add_argument(
        "--task-list", required=True, help="the committed task list (catalog/sets.json)"
    )
    ap.add_argument("--task-list-sha256", required=True)
    ap.add_argument("--records", action="append", required=True, help="record file or directory")
    ap.add_argument("--set", action="append", required=True, help="<set_id>=<task,task,...>")
    ap.add_argument("--mirror", required=True, help="the site's :5002 endpoint the records name")
    ap.add_argument("--builder-vm", required=True, help="the site's task builder the records name")
    ap.add_argument(
        "--builder-commit", required=True, help="the chutes-sandboxes commit the site built at"
    )
    ap.add_argument("--reviewed-at", required=True)
    ap.add_argument("--source-commit", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        task_list = load_catalog_file(Path(args.task_list), args.task_list_sha256)
        doc = site_list(
            task_list,
            parse_sets(args.set),
            load_records(args.records),
            mirror=args.mirror,
            builder_vm=args.builder_vm,
            builder_commit=args.builder_commit,
            reviewed_at=args.reviewed_at,
            source_commit=args.source_commit,
        )
        out = Path(args.out)
        data = sets_bytes(doc)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except FileExistsError:
        print(f"site_list.py: {args.out} exists (create-only)", file=sys.stderr)
        return 1
    except (CatalogError, SiteListError) as exc:
        print(f"site_list.py: refused: {exc}", file=sys.stderr)
        return 1
    print(f"ok {hashlib.sha256(data).hexdigest()} {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
