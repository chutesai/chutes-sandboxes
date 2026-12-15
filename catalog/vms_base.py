"""The vms base list: the ten set shells the vms sandbox component's content is generated from
(the five dev sets plus the current sets).

    python catalog/vms_base.py --task-list catalog/sets.json --task-list-sha256 <sha> \\
        --reviewed-at <UTC> --source-commit <sha> --out catalog/sets.vms-base.json

- **The five dev sets**, in the committed list's order: each set's metadata from the committed
  list (harness, harness_version, grading, pass threshold, R and grading hosts, and its source's
  kind, name, pin and path). Nothing of its tasks, exclusions or evidence is
  carried: every task image is rebuilt on the vms task builder and every reference solution is
  re-run under the vms pins, so no dev evidence or record carries over.
- **The two new sets** (``NEW_SETS``), after them: SWE-bench Pro V2 (scaleapi/SWE-bench_Pro-os at
  ``66f92766`` ``v2/tasks``, MIT) under its locked protocol as ``patch_transfer`` with R ``[]``
  and no grading host (the agent phase offline, the verifier in a clean offline grader; the
  builder's grader_ready prefetches what grading fetches), and Terminal-Bench 2.1
  (harbor-framework/terminal-bench-2-1 at ``7131e437`` ``tasks``, Apache-2.0), shared, on
  Terminal-Bench 2's R as its R and grading hosts. Both name Harbor 0.25.0, the runner's.
- **The three Terminal-Bench sets**, after those: 3.0, 4.0 and 4.1 (harbor-framework/terminal-bench
  at the v3.0.0, v4.0.0 and v4.1.0 commits, ``tasks``, Apache-2.0), ``separate_verifier`` (every
  task has Harbor's separate verifier), on Terminal-Bench 2's R as their R and grading hosts until
  the candidate's allow file gives each its own; Harbor 0.25.0.
- **The added benchmark sets**, after those: SWE-bench Multilingual (harbor-datasets at
  ``19fb29e2``, ``patch_transfer``, R ``[]``), NL2Repo-Bench (a ``generated`` source,
  ``patch_transfer``, R ``[]``), AutomationBench's public set (a ``generated`` source, ``shared``,
  R ``[]``), CWE-bench v2 (a ``generated`` source, ``shared``, R ``[]``), DeepSWE v1.1
  (datacurve-ai/deep-swe at ``0b9fabbb``, ``separate_verifier``, R ``[]``) and
  Terminal-Bench-Science 0.1 (harbor-framework/terminal-bench-science at ``f81afac4``,
  ``separate_verifier``, R from catalog/allow-tbsci.vms.json, no grading host); Harbor 0.25.0. A
  generated set's pin is its archive's sha256 (catalog/bench/<set>/generated.json).
- Every set is ``in_progress`` with no listed task and no exclusion. The base list is never
  installed or signed: ``generate.py candidate --task-list`` takes each set's pin from it (every
  task at the pin), and ``generate.py sets --mode x2 --task-list`` its shells, deciding every
  candidate task (listed on vms evidence, or excluded with its reason; ``not_seeded`` without an
  outcome).

The output passes this package's schema and ``validate_catalog`` before it is written; identical
inputs give identical bytes (the task list's file form). Prints ``ok <sha256> <path>``. Exit 0 on
success, 1 when refused, 2 on usage errors.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import jsonschema  # noqa: E402

from chutes_sandboxes.catalog import (  # noqa: E402
    LABELS,
    PATCH_TRANSFER_LABEL,
    SEPARATE_VERIFIER,
    SEPARATE_VERIFIER_LABEL,
    SHARED_LABEL,
    TASK_LIST_SCHEMA,
    CatalogError,
    load_catalog_file,
    validate_catalog,
)

DEV_SETS = (
    "swebench-verified",
    "terminal-bench-2",
)
HARBOR_VERSION = "0.25.0"  # the runner's Harbor (chutes_sandboxes_runner)
PRO_V2 = {
    "set_id": "swebench-pro-v2",
    "name": "https://github.com/scaleapi/SWE-bench_Pro-os.git",
    "pin": "66f92766bba642462d4bbe5479e83f91f9211862",
    "path": "v2/tasks",
    "note": (
        "SWE-bench Pro V2 (scaleapi/SWE-bench_Pro-os v2.0.0 at 66f92766bba6, v2/tasks, 642 tasks; "
        "MIT) under its locked protocol: agent phase offline (R []), the verifier in a clean "
        "offline grader TD (patch_transfer); grader_ready prefetches at build what grading "
        "fetches (npm, Go modules, apt). vms base list: every task is decided at generation."
    ),
}
TB_2_1 = {
    "set_id": "terminal-bench-2-1",
    "name": "https://github.com/harbor-framework/terminal-bench-2-1.git",
    "pin": "7131e4375048a0e408a8fb404b5f499d726b695b",
    "path": "tasks",
    "note": (
        "Terminal-Bench 2.1 (harbor-framework/terminal-bench-2-1 at 7131e4375048, tasks; "
        "Apache-2.0), graded in the agent's sandbox on Terminal-Bench 2's R (R1). vms base list: "
        "every task is decided at generation."
    ),
}
# Terminal-Bench 3.0, 4.0 and 4.1: one repository, three release tags; every task has Harbor's
# separate verifier, so the sets grade separate_verifier. R and grading hosts are Terminal-Bench 2's
# R here; the candidate's allow file carries each set's own list (catalog/allow-tb34.vms.json, from
# the reference-solution runs).
TB_REPOSITORY = "https://github.com/harbor-framework/terminal-bench.git"
TB_3 = {
    "set_id": "terminal-bench-3",
    "name": TB_REPOSITORY,
    "pin": "2b0442c3c583b710ca8da14c8e601b99f2f1f244",
    "path": "tasks",
    "note": (
        "Terminal-Bench 3.0 (harbor-framework/terminal-bench v3.0.0 at 2b0442c3c583, tasks; "
        "Apache-2.0): each task's own verifier image grades its declared artifacts in a separate "
        "grader TD; images built from the v3.0.0 sources. vms base list: every task is decided "
        "at generation."
    ),
}
TB_4 = {
    "set_id": "terminal-bench-4",
    "name": TB_REPOSITORY,
    "pin": "452bf305c6daa62fc59061d22133a7cbc7c1572e",
    "path": "tasks",
    "note": (
        "Terminal-Bench 4.0 (harbor-framework/terminal-bench v4.0.0 at 452bf305c6da, tasks; "
        "Apache-2.0): each task's own verifier image grades its declared artifacts in a separate "
        "grader TD; images from upstream's published v4.0.0 images by digest. vms base list: "
        "every task is decided at generation."
    ),
}
TB_4_1 = {
    "set_id": "terminal-bench-4-1",
    "name": TB_REPOSITORY,
    "pin": "4070d6cef56a7d20cb5dc98d5e10ada88a6b9440",
    "path": "tasks",
    "note": (
        "Terminal-Bench 4.1 (harbor-framework/terminal-bench v4.1.0 at 4070d6cef56a, tasks; "
        "Apache-2.0): 4.0's tasks with fixed and hardened verifiers; each task's own verifier "
        "image grades its declared artifacts in a separate grader TD; images from upstream's "
        "published v4.1.0 images by digest. vms base list: every task is decided at generation."
    ),
}
TB34_SETS = (TB_3, TB_4, TB_4_1)
# The added benchmark sets. SWE-bench Multilingual is harbor-datasets' Harbor tree at the commit
# Harbor's registry resolves, graded patch_transfer with R [] as SWE-bench Verified. NL2Repo-Bench
# and AutomationBench are ``generated`` sources: the pin is the sha256 of the archive the set's
# generator writes from pinned upstream inputs (catalog/bench/<set>/generated.json), kept in private
# storage, never in git.
SWML = {
    "set_id": "swebench-multilingual",
    "kind": "git",
    "name": "https://github.com/laude-institute/harbor-datasets.git",
    "pin": "19fb29e2b4d1e24615f620541b1a91461c00f5c5",
    "path": "datasets/swebench_multilingual",
    "mode": "patch_transfer",
    "note": (
        "SWE-bench Multilingual (harbor-datasets at 19fb29e2b4d1, datasets/swebench_multilingual, 300 "
        "tasks; MIT): agent phase offline (R []), the patch graded in a clean offline grader TD "
        "(patch_transfer); grader_ready fetches at build what grading fetches. vms base list: every "
        "task is decided at generation."
    ),
}
NL2REPO = {
    "set_id": "nl2repo-bench",
    "kind": "generated",
    "name": "chutes-sandboxes:catalog/bench_nl2repo.py",
    "pin": "5fe6756d81d6a64ab972f34b1a61544591d70718ac9f88708319e8ecd859b25d",
    "path": "tasks",
    "mode": "patch_transfer",
    "note": (
        "NL2Repo-Bench (multimodal-art-projection/NL2RepoBench at 781a1da1ee41; the repository states "
        "no license; each upstream project keeps its own), 104 tasks generated by "
        "catalog/bench_nl2repo.py: agent phase offline (R []), the repository graded in a clean "
        "offline grader TD (patch_transfer). vms base list: every task is decided at generation."
    ),
}
AUTOMATIONBENCH = {
    "set_id": "automationbench-public",
    "kind": "generated",
    "name": "chutes-sandboxes:catalog/bench_automationbench.py",
    "pin": "73e9a99e5e4ec9e2a6d71f2015cd6d9b2f7c0bdf997d35fd1b5f5a371c403a20",
    "path": "tasks",
    "mode": "shared",
    "note": (
        "AutomationBench public set (zapier/AutomationBench 1.0.6 at 6d210543b7a0; MIT), the 600 "
        "scored public tasks generated by catalog/bench_automationbench.py: no network (R []), "
        "graded in the agent's sandbox by upstream's rubric. vms base list: every task is decided at "
        "generation."
    ),
}
# CWE-bench v2: a gated dataset hosted from a private mirror; its generated archive
# (catalog/bench_cwebench.py) holds the task trees, never git. Graded in the agent's sandbox (every
# task's verifier is shared), R [].
CWE_BENCH = {
    "set_id": "cwe-bench-2",
    "kind": "generated",
    "name": "chutes-sandboxes:catalog/bench_cwebench.py",
    "pin": "78a8c449d7fc4693575bf83c0c764f734245f16a50114c79fceaa85b4cd6da11",
    "path": "tasks",
    "mode": "shared",
    "note": (
        "CWE-bench 2.0.1 (collinear-ai/cwe-bench at d80ebe1014b4; Apache-2.0; gated, hosted from a "
        "private copy), 100 tasks generated by catalog/bench_cwebench.py: no network (R []), graded "
        "in the agent's sandbox by the task's deterministic verifier. vms base list: every task is "
        "decided at generation."
    ),
}
# DeepSWE v1.1 and Terminal-Bench-Science 0.1: Harbor's separate verifier on every task, so
# separate_verifier. DeepSWE's agent and verifier phases are both offline (R [], no grading host).
# Terminal-Bench-Science's R is its reviewed allow list (``allow``: catalog/allow-tbsci.vms.json;
# the package hosts, not the open internet); its verifiers are offline (no grading host).
DEEPSWE = {
    "set_id": "deepswe-1-1",
    "kind": "git",
    "name": "https://github.com/datacurve-ai/deep-swe.git",
    "pin": "0b9fabbb63b9104d678fe965e1632f2dd9eaa2ea",
    "path": "tasks",
    "mode": "separate_verifier",
    "note": (
        "DeepSWE v1.1 (datacurve-ai/deep-swe at 0b9fabbb63b9, tasks, 113 tasks; Apache-2.0 for "
        "Datacurve's work, each upstream project keeps its own licence): the agent works offline "
        "(R []) in the task's published image, pinned by digest, and commits its work; the task's "
        "collect hook takes the committed changes and the task's own verifier image grades them "
        "offline in a separate grader TD. vms base list: every task is decided at generation."
    ),
}
TBSCI = {
    "set_id": "terminal-bench-science",
    "kind": "git",
    "name": "https://github.com/harbor-framework/terminal-bench-science.git",
    "pin": "f81afac4f11048e77a15dfc8fb1dbfb897fea0ce",
    "path": "tasks",
    "mode": "separate_verifier",
    "allow": "catalog/allow-tbsci.vms.json",
    "note": (
        "Terminal-Bench-Science 0.1 (harbor-framework/terminal-bench-science v0.1.0 at "
        "f81afac4f110, tasks, 70 tasks in tasks/<domain>/<field>/<task>, listed by their leaf "
        "name; Apache-2.0): each task's own verifier image grades its declared artifacts offline "
        "in a separate grader TD; images built from the v0.1.0 sources; agents reach package "
        "hosts (R). vms base list: every task is decided at generation."
    ),
}
BENCH_SETS = (SWML, NL2REPO, AUTOMATIONBENCH, CWE_BENCH, DEEPSWE, TBSCI)
NEW_SETS = (PRO_V2, TB_2_1, *TB34_SETS)
_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")


class BaseListError(ValueError):
    pass


def _shell(
    set_id: str,
    harness: str,
    harness_version: str,
    grading: dict[str, str],
    threshold: int,
    allow: list[dict[str, Any]],
    grading_hosts: list[dict[str, Any]],
    source: dict[str, Any],
) -> dict[str, Any]:
    return {
        "set_id": set_id,
        "harness": harness,
        "harness_version": harness_version,
        "status": "in_progress",
        "grading": grading,
        "pass_threshold_micros": threshold,
        "recommended_allow": allow,
        "grading_hosts": grading_hosts,
        "source": source,
        "tasks": [],
        "excluded": {"multi_step": None, "separate_verifier": None, "other": 0},
        "excluded_tasks": [],
    }


def dev_shell(item: dict[str, Any]) -> dict[str, Any]:
    """A committed set's shell: its metadata, nothing of its tasks or evidence."""
    source = {
        key: item["source"][key] for key in ("kind", "name", "pin", "path") if key in item["source"]
    }
    source["note"] = (
        f"Harbor {item['set_id']} at "
        f"{item['source']['pin'][:12]}, as the committed list; vms base list: every task is "
        "rebuilt and decided at generation, with no dev evidence."
    )
    return _shell(
        item["set_id"],
        item["harness"],
        item["harness_version"],
        copy.deepcopy(item["grading"]),
        item["pass_threshold_micros"],
        copy.deepcopy(item["recommended_allow"]),
        copy.deepcopy(item["grading_hosts"]),
        source,
    )


def new_shells(r1: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def source(spec: dict[str, str]) -> dict[str, str]:
        return {
            "kind": "git",
            "name": spec["name"],
            "pin": spec["pin"],
            "path": spec["path"],
            "note": spec["note"],
        }

    return [
        _shell(
            PRO_V2["set_id"],
            "harbor",
            HARBOR_VERSION,
            {"mode": "patch_transfer", "label": PATCH_TRANSFER_LABEL},
            1_000_000,
            [],
            [],
            source(PRO_V2),
        ),
        _shell(
            TB_2_1["set_id"],
            "harbor",
            HARBOR_VERSION,
            {"mode": "shared", "label": SHARED_LABEL},
            1_000_000,
            copy.deepcopy(r1),
            copy.deepcopy(r1),
            source(TB_2_1),
        ),
        *(
            _shell(
                spec["set_id"],
                "harbor",
                HARBOR_VERSION,
                {"mode": SEPARATE_VERIFIER, "label": SEPARATE_VERIFIER_LABEL},
                1_000_000,
                copy.deepcopy(r1),
                copy.deepcopy(r1),
                source(spec),
            )
            for spec in TB34_SETS
        ),
        *(
            _shell(
                spec["set_id"],
                "harbor",
                HARBOR_VERSION,
                {"mode": spec["mode"], "label": LABELS[spec["mode"]]},
                1_000_000,
                bench_allow(spec),
                [],
                {
                    "kind": spec["kind"],
                    "name": spec["name"],
                    "pin": spec["pin"],
                    "path": spec["path"],
                    "note": spec["note"],
                },
            )
            for spec in BENCH_SETS
        ),
    ]


def bench_allow(spec: dict[str, Any]) -> list[dict[str, Any]]:
    """An added set's R: ``[]``, or its reviewed allow file's list for the set (``allow``)."""
    if "allow" not in spec:
        return []
    doc = json.loads((ROOT / spec["allow"]).read_text())
    if not isinstance(doc, dict) or sorted(doc) != [spec["set_id"]]:
        raise BaseListError(f"{spec['allow']} must hold exactly the {spec['set_id']} list")
    return copy.deepcopy(doc[spec["set_id"]])


def base_list(task_list: dict[str, Any], *, reviewed_at: str, source_commit: str) -> dict[str, Any]:
    if task_list.get("schema") != TASK_LIST_SCHEMA:
        raise BaseListError("--task-list must be the committed task list")
    if not _TIMESTAMP.fullmatch(reviewed_at):
        raise BaseListError("--reviewed-at is a UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    if not _COMMIT.fullmatch(source_commit):
        raise BaseListError("--source-commit must be a full commit id")
    by_id = {item["set_id"]: item for item in task_list["sets"]}
    if tuple(by_id) != DEV_SETS:
        raise BaseListError(f"the committed list's sets are not the dev sets: {tuple(by_id)}")
    sets = [dev_shell(by_id[set_id]) for set_id in DEV_SETS]
    sets += new_shells(by_id["terminal-bench-2"]["recommended_allow"])
    doc = {
        "schema": TASK_LIST_SCHEMA,
        "reviewed_at": reviewed_at,
        "source_commit": source_commit,
        "sets": sets,
    }
    try:
        validate_catalog(doc)
    except (CatalogError, jsonschema.ValidationError) as exc:
        message = exc.message if isinstance(exc, jsonschema.ValidationError) else str(exc)
        raise BaseListError(f"the base list is invalid: {message}") from None
    return doc


def list_bytes(doc: dict[str, Any]) -> bytes:
    """The task list's file form: two-space indent and a final newline (as catalog/sets.json)."""
    return (json.dumps(doc, indent=2) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vms_base.py", description=__doc__.split("\n\n")[0])
    ap.add_argument(
        "--task-list", required=True, help="the committed task list (catalog/sets.json)"
    )
    ap.add_argument("--task-list-sha256", required=True)
    ap.add_argument("--reviewed-at", required=True)
    ap.add_argument("--source-commit", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        task_list = load_catalog_file(Path(args.task_list), args.task_list_sha256)
        data = list_bytes(
            base_list(
                task_list,
                reviewed_at=args.reviewed_at,
                source_commit=args.source_commit,
            )
        )
        Path(args.out).write_bytes(data)
    except (CatalogError, BaseListError, OSError) as exc:
        print(f"vms_base.py: refused: {exc}", file=sys.stderr)
        return 1
    print(f"ok {hashlib.sha256(data).hexdigest()} {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
