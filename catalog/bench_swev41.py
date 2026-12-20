"""swebench-verified graded by SWE-bench 4.1.0 and scored twice: the set's generated tree.

    python -I catalog/bench_swev41.py --tasks <harbor-datasets>/datasets/swebench-verified \\
        --swebench <site-packages holding swebench 4.1.0> --out <dir>/<name>.tar \\
        [--config-fallback <dir with <task>/tests/config.json>]

Run with an interpreter that has swebench 4.1.0 installed (its own wheel, sha256
``SWEBENCH_WHEEL_SHA256``); offline. Each task is the pinned Harbor task directory with:

- ``tests/eval.sh``: SWE-bench 4.1.0's eval script for the row in ``tests/config.json``
  (``make_test_spec(instance).eval_script`` bytes, built by ``make_eval_script_list`` without the
  requirement fetches the env/repo scripts need), and ``tests/eval41.sha256`` naming it;
- ``tests/test.sh`` and ``tests/grade41.py`` from ``catalog/bench/swebench-verified/``: the grader
  runs eval.sh twice from the same post-patch tree (1,800 s each, 4.1.0's default) and grades
  each run with 4.1.0's own ``get_eval_report``; resolved only when both runs are; an empty patch
  is unresolved without a run;
- ``tests/swebench41/``: the 4.1.0 files the grading imports (``VENDOR_FILES``), each equal to
  the 4.1.0 wheel's RECORD entry;
- ``instruction.md``: the row's ``problem_statement`` byte for byte;
- ``task.toml``: ``[verifier] timeout_sec`` ``VERIFIER_TIMEOUT_SEC``, every other byte kept.

Writes the deterministic archive (``bench_nl2repo.write_archive``'s form: ``GENERATED.json`` and
``tasks/<task_id>/``) and prints ``ok <sha256> <bytes> <tasks>``.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "catalog"))

from bench_nl2repo import canonical_json, write_archive  # noqa: E402

from chutes_sandboxes.tree import tree_sha256  # noqa: E402

SET_ID = "swebench-verified"
GENERATOR_MODULE = "catalog/bench_swev41.py"
GENERATOR_VERSION = 1
UPSTREAM_REPOSITORY = "https://github.com/laude-institute/harbor-datasets.git"
UPSTREAM_COMMIT = "86723674f04e4209ac479d0fb75d9d9f44b4377e"
SWEBENCH_WHEEL_SHA256 = "1243776f720047cc9e20a427f7a52b75c13a07abda6154fb60fe77f82ec8af57"
DATA = ROOT / "catalog" / "bench" / SET_ID
VERIFIER_TIMEOUT_SEC = 4200
VENDOR_FILES = tuple(
    f"swebench/{p}"
    for p in (
        *(
            f"harness/constants/{n}.py"
            for n in ("__init__", "c", "go", "java", "javascript", "php", "python", "ruby", "rust")
        ),
        *(
            f"harness/dockerfiles/{n}.py"
            for n in ("__init__", "c", "go", "java", "javascript", "php", "python", "ruby", "rust")
        ),
        "harness/grading.py",
        *(
            f"harness/log_parsers/{n}.py"
            for n in ("__init__", "c", "go", "java", "javascript", "php", "python", "ruby", "rust")
        ),
        *(
            f"harness/test_spec/{n}.py"
            for n in ("create_scripts", "javascript", "python", "test_spec", "utils")
        ),
        "harness/utils.py",
        "resources/__init__.py",
    )
)


class GenerateError(Exception):
    pass


def record_hashes(site: Path) -> dict[str, str]:
    """swebench 4.1.0's RECORD: path -> sha256 hex."""
    records = list(site.glob("swebench-4.1.0.dist-info/RECORD"))
    if len(records) != 1:
        raise GenerateError("no swebench-4.1.0.dist-info/RECORD")
    out = {}
    for line in records[0].read_text().splitlines():
        path, digest, _size = line.rsplit(",", 2)
        if digest.startswith("sha256="):
            raw = digest[7:]
            out[path] = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).hex()
    return out


def set_verifier_timeout(toml: str, value: int) -> str:
    new, n = re.subn(
        r"(\[verifier\][^\[]*?\ntimeout_sec = )[0-9.]+", rf"\g<1>{value}", toml, count=1, flags=re.S
    )
    if n != 1:
        raise GenerateError("task.toml has no [verifier] timeout_sec")
    return new


def eval_script(instance: dict[str, Any]) -> bytes:
    from swebench.harness.constants import MAP_REPO_VERSION_TO_SPECS
    from swebench.harness.test_spec.create_scripts import make_eval_script_list

    specs = MAP_REPO_VERSION_TO_SPECS[instance["repo"]][instance["version"]]
    lines = make_eval_script_list(
        instance, specs, "testbed", "/testbed", instance["base_commit"], instance["test_patch"]
    )
    return ("\n".join(["#!/bin/bash", "set -uxo pipefail", *lines]) + "\n").encode()


def build_task(src: Path, dst: Path, config: Path, site: Path) -> None:
    shutil.copytree(src, dst, symlinks=False)
    instance = json.loads(config.read_text(encoding="utf-8"))
    tests = dst / "tests"
    shutil.copyfile(config, tests / "config.json")
    script = eval_script(instance)
    (tests / "eval.sh").write_bytes(script)
    (tests / "eval41.sha256").write_text(hashlib.sha256(script).hexdigest() + "\n")
    shutil.copyfile(DATA / "test.sh", tests / "test.sh")
    (tests / "test.sh").chmod(0o755)
    shutil.copyfile(DATA / "grade41.py", tests / "grade41.py")
    for rel in VENDOR_FILES:
        target = tests / "swebench41" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(site / rel, target)
    (dst / "instruction.md").write_bytes(instance["problem_statement"].encode("utf-8"))
    toml = (src / "task.toml").read_text(encoding="utf-8")
    (dst / "task.toml").write_text(set_verifier_timeout(toml, VERIFIER_TIMEOUT_SEC))


def generate(tasks_dir: Path, site: Path, out: Path, fallback: Path | None) -> dict[str, Any]:
    hashes = record_hashes(site)
    for rel in VENDOR_FILES:
        if hashes.get(rel) != hashlib.sha256((site / rel).read_bytes()).hexdigest():
            raise GenerateError(f"{rel} is not the swebench 4.1.0 wheel's")
    sys.path.insert(0, str(site))
    scratch = Path(tempfile.mkdtemp(prefix="bench-swev41-"))
    try:
        stage = scratch / "stage"
        listing = []
        for task in sorted(p.name for p in tasks_dir.iterdir() if p.is_dir()):
            config = tasks_dir / task / "tests" / "config.json"
            if not config.is_file() and fallback is not None:
                config = fallback / task / "tests" / "config.json"
            if not config.is_file():
                raise GenerateError(f"{task}: no tests/config.json")
            dst = stage / "tasks" / task
            build_task(tasks_dir / task, dst, config, site)
            listing.append({"task_id": task, "tree_sha256": tree_sha256(dst)})
        generated = {
            "schema": "chutes.sandbox-generated-tree.v1",
            "set_id": SET_ID,
            "generator": {"module": GENERATOR_MODULE, "version": GENERATOR_VERSION},
            "upstream": {
                "repository": UPSTREAM_REPOSITORY,
                "commit": UPSTREAM_COMMIT,
                "swebench_wheel_sha256": SWEBENCH_WHEEL_SHA256,
                "test_sh_sha256": hashlib.sha256((DATA / "test.sh").read_bytes()).hexdigest(),
                "grade41_sha256": hashlib.sha256((DATA / "grade41.py").read_bytes()).hexdigest(),
            },
            "tasks": listing,
        }
        (stage / "GENERATED.json").write_bytes(canonical_json(generated))
        digest, size = write_archive(stage, out)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return {"archive_sha256": digest, "archive_bytes": size, "tasks": len(listing)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--tasks", required=True)
    parser.add_argument("--swebench", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--config-fallback")
    args = parser.parse_args(argv)
    try:
        result = generate(
            Path(args.tasks),
            Path(args.swebench),
            Path(args.out),
            Path(args.config_fallback) if args.config_fallback else None,
        )
    except GenerateError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"ok {result['archive_sha256']} {result['archive_bytes']} {result['tasks']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
