"""The runner image's closure checks.

Run by the runner recipe (``builder/chutes_sandboxes_builder/recipes/runner.py``) on the builder,
over the image's inputs before the record is written:

    python tools/check_runner_closure.py --harness harbor --rootfs DIR --tasks-root DIR
    python tools/check_runner_closure.py --harness qa --rootfs DIR --tasks-root DIR

It prints one canonical JSON document ``{checks, payloads, guard_exceptions, problems}`` (the
record's seven closure checks; ``cache_probe`` is ``tools/runner_cache_probe.py``'s) and exits 1
when any check fails.

* **isolated_entry:** ``/usr/local/bin/chutes-runner-td`` is exactly
  ``deploy/runner-image/chutes-runner-td`` (``exec … python -I -B -m
  chutes_sandboxes_runner.td_main``), mode 0755.
* **approved_sets:** a QA image bakes no task at all, so its tasks root holds nothing.
  A Harbor image's tasks root holds the candidate's task trees, each checked against its pin by
  the record's ``tasks[]`` (``runner_record.task_entries``).
* The record's other checks (``no_local_tools``, ``forbidden_imports``, ``payloads_not_imported``,
  ``guard_exceptions_enforced``, ``swesmith_snapshot_only``) keep their record v1 names in record
  v2. A Harbor or QA image loads no set's own code, payload or guarded site, so they hold, and
  the report's ``payloads`` and ``guard_exceptions`` are empty.
"""

from __future__ import annotations

import argparse
import stat
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from chutes_sandboxes.canonical import canonical_bytes  # noqa: E402

HARNESSES = ("harbor", "qa")
ENTRY = "/usr/local/bin/chutes-runner-td"
ENTRY_SOURCE = ROOT / "deploy/runner-image/chutes-runner-td"
ENTRY_EXEC = "exec /opt/runner/.venv/bin/python -I -B -m chutes_sandboxes_runner.td_main"
CHECKS = (
    "no_local_tools",
    "approved_sets",
    "forbidden_imports",
    "isolated_entry",
    "payloads_not_imported",
    "guard_exceptions_enforced",
    "swesmith_snapshot_only",
)


@dataclass
class Report:
    checks: dict[str, bool]
    payloads: list[dict[str, str]]
    guard_exceptions: list[dict[str, Any]]
    problems: list[str]

    @property
    def ok(self) -> bool:
        return all(self.checks.values()) and not self.problems

    def document(self) -> dict[str, Any]:
        return {
            "schema": "chutes.sandbox-runner-closure-check.v1",
            "checks": self.checks,
            "payloads": self.payloads,
            "guard_exceptions": self.guard_exceptions,
            "problems": self.problems,
        }


def check_entry(rootfs: Path) -> list[str]:
    path = rootfs / ENTRY.lstrip("/")
    want = ENTRY_SOURCE.read_bytes()
    if ENTRY_EXEC not in want.decode("utf-8").splitlines():
        return [f"isolated_entry: {ENTRY_SOURCE.name} does not exec the isolated interpreter"]
    if path.is_symlink() or not path.is_file():
        return [f"isolated_entry: {ENTRY} is not a regular file"]
    problems = []
    if path.read_bytes() != want:
        problems.append(f"isolated_entry: {ENTRY} differs from {ENTRY_SOURCE.name}")
    if stat.S_IMODE(path.lstat().st_mode) != 0o755:
        problems.append(f"isolated_entry: {ENTRY} is not mode 0755")
    return problems


def run_checks(*, harness: str, rootfs: Path, tasks_root: Path) -> Report:
    if harness not in HARNESSES:
        raise ValueError(f"unknown harness {harness!r}")
    problems: dict[str, list[str]] = {name: [] for name in CHECKS}
    problems["isolated_entry"] += check_entry(rootfs)
    if harness == "qa":
        baked = sorted(path.name for path in tasks_root.iterdir())
        if baked:
            problems["approved_sets"].append(f"a QA image bakes no task, but has {baked[:8]}")
    return Report(
        checks={name: not problems[name] for name in CHECKS},
        payloads=[],
        guard_exceptions=[],
        problems=[line for name in CHECKS for line in problems[name]],
    )


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="check_runner_closure.py")
    ap.add_argument("--harness", required=True, choices=HARNESSES)
    ap.add_argument("--rootfs", required=True, type=Path)
    ap.add_argument("--tasks-root", required=True, type=Path)
    args = ap.parse_args(list(argv) if argv is not None else None)
    try:
        report = run_checks(harness=args.harness, rootfs=args.rootfs, tasks_root=args.tasks_root)
    except (ValueError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(canonical_bytes(report.document()).decode("ascii") + "\n")
    for line in report.problems:
        print(line, file=sys.stderr)
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
