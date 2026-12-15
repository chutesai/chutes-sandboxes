"""The runner image's tasks root (the runner recipe's ``tasks/``).

The Harbor runner image bakes every candidate task at its pin under ``/opt/runner/tasks``
(``builder/chutes_sandboxes_builder/recipes/runner.py`` copies the tree this tool writes). Each
Harbor set of the pinned candidate catalog is published by ``catalog/materialize.py harbor``, a
``generated`` set (AutomationBench, NL2Repo-Bench, CWE-bench) from the staged
archive store (``--generated-store``, the ``<sha256>.tar`` archives the builder already stages;
never fetched from a network; every generated set's archive is checked to be there before any set
is materialized), a ``git`` set from its repository at its pin as before. Then the
set-level files a runner agent reads, which are not in any task (Harbor hands an agent only the
instruction): the function-calling agent's system prompt and tools (``AGENT_FILES``), from this
source tree's ``catalog/bench/<set>/``, at ``<tasks root>/<set>/AGENT_DIR``, mode 0644, once
every task of the set names that system prompt's sha256 in its ``[metadata]`` (a task that names
another refuses the build; the runner checks it again per trial, ``tool_agent``). The baked files
are in the runner build record's closure with the tasks.

    python -B tools/runner_tasks.py --candidate <file> --candidate-sha256 <sha256> \\
        --tasks-root <dir> [--generated-store <dir>] [--sets s1,s2] [--python <interpreter>]

Run with the Harbor environment's interpreter on the builder; it runs ``materialize.py harbor`` for
each of the candidate's own Harbor sets. Prints one line per set (``<set> rows <n>``,
``<set> agent-files <sha256 of the prompt>``) and exits 1 on the first refusal (``refused: ...``
on stderr).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MATERIALIZE = ROOT / "catalog/materialize.py"
BENCH = ROOT / "catalog/bench"
GENERATED = "generated"
# The function-calling agent's files (``chutes_sandboxes_runner.tool_agent``: AGENT_DIR,
# SYSTEM_PROMPT_FILE, TOOLS_FILE; tests/unit/test_runner_tasks.py checks they agree).
AGENT_DIR = ".agents/automationbench-api"
SYSTEM_PROMPT_FILE = "system-prompt.txt"
AGENT_FILES = (SYSTEM_PROMPT_FILE, "tools.json")

Runner = Callable[[Sequence[str]], subprocess.CompletedProcess]


class TasksRefused(Exception):
    pass


def subprocess_runner(argv: Sequence[str]) -> subprocess.CompletedProcess:
    return subprocess.run(list(argv), capture_output=True, text=True, check=False)


def load_candidate(path: Path, sha256: str) -> dict[str, Any]:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise TasksRefused(f"{path} is not the candidate {sha256}")
    doc = json.loads(data)
    if not isinstance(doc, dict) or not isinstance(doc.get("sets"), list):
        raise TasksRefused(f"{path} is not a candidate catalog")
    return doc


def harbor_sets(candidate: dict[str, Any], only: Sequence[str] | None) -> list[dict[str, Any]]:
    """The candidate's Harbor sets in catalog order, or exactly ``only`` (each must be one)."""
    sets = [s for s in candidate["sets"] if s.get("harness") == "harbor"]
    if only is None:
        return sets
    by_id = {s["set_id"]: s for s in sets}
    missing = [set_id for set_id in only if set_id not in by_id]
    if missing:
        raise TasksRefused(f"not Harbor sets of the candidate: {', '.join(missing)}")
    return [by_id[set_id] for set_id in only]


def materialize_command(
    python: str,
    cset: dict[str, Any],
    *,
    tasks_root: Path,
    candidate: Path,
    candidate_sha256: str,
    generated_store: Path | None,
) -> list[str]:
    """``materialize.py harbor`` for one set; a generated set's with ``--generated-store`` (refused
    without one), a git set's as before."""
    argv = [
        python,
        "-B",
        str(MATERIALIZE),
        "harbor",
        "--set",
        cset["set_id"],
        "--tasks-root",
        str(tasks_root),
        "--catalog",
        str(candidate),
        "--catalog-sha256",
        candidate_sha256,
    ]
    if (cset.get("source") or {}).get("kind") == GENERATED:
        if generated_store is None:
            raise TasksRefused(f"{cset['set_id']} is a generated set: give --generated-store")
        argv += ["--generated-store", str(generated_store)]
    return argv


def check_generated(sets: Sequence[dict[str, Any]], store: Path | None) -> None:
    """Before anything is materialized: every generated set has the store and its archive
    (``<store>/<sha256>.tar``, the set's pin) in it; ``materialize.py`` checks the bytes."""
    for cset in sets:
        source = cset.get("source") or {}
        if source.get("kind") != GENERATED:
            continue
        if store is None:
            raise TasksRefused(f"{cset['set_id']} is a generated set: give --generated-store")
        archive = store / f"{source.get('commit')}.tar"
        if not archive.is_file():
            raise TasksRefused(f"{cset['set_id']}: the store holds no {archive.name}")


def bake_agent_files(set_dir: Path, source: Path) -> str | None:
    """The set's agent files from ``source`` (``catalog/bench/<set>``) into ``set_dir/AGENT_DIR``
    when ``source`` holds all of them (None, nothing written, when it holds none); every task of
    the set must name the system prompt's sha256 in its ``[metadata]``. Returns that sha256."""
    present = [name for name in AGENT_FILES if (source / name).is_file()]
    if not present:
        return None
    if len(present) != len(AGENT_FILES):
        raise TasksRefused(f"{source} holds only {', '.join(present)} of {', '.join(AGENT_FILES)}")
    prompt_sha = hashlib.sha256((source / SYSTEM_PROMPT_FILE).read_bytes()).hexdigest()
    tasks = sorted(p.parent for p in set_dir.glob("*/task.toml"))
    if not tasks:
        raise TasksRefused(f"{set_dir.name}: no tasks to bake the agent files beside")
    for task in tasks:
        metadata = tomllib.loads((task / "task.toml").read_text(encoding="utf-8")).get("metadata")
        if (metadata or {}).get("system_prompt_sha256") != prompt_sha:
            raise TasksRefused(
                f"{set_dir.name}/{task.name}: its system_prompt_sha256 is not {SYSTEM_PROMPT_FILE}'s"
            )
    target = set_dir / AGENT_DIR
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    for name in AGENT_FILES:
        shutil.copyfile(source / name, target / name)
        (target / name).chmod(0o644)
    return prompt_sha


def build(
    *,
    candidate: Path,
    candidate_sha256: str,
    tasks_root: Path,
    generated_store: Path | None = None,
    sets: Sequence[str] | None = None,
    python: str = sys.executable,
    run: Runner = subprocess_runner,
    bench: Path = BENCH,
    out: Callable[[str], None] = print,
) -> list[str]:
    """Materialize the sets and bake their agent files (module docstring); the set ids done."""
    doc = load_candidate(candidate, candidate_sha256)
    chosen = harbor_sets(doc, sets)
    check_generated(chosen, generated_store)
    done = []
    for cset in chosen:
        set_id = cset["set_id"]
        argv = materialize_command(
            python,
            cset,
            tasks_root=tasks_root,
            candidate=candidate,
            candidate_sha256=candidate_sha256,
            generated_store=generated_store,
        )
        result = run(argv)
        if result.returncode != 0:
            tail = (result.stderr or "").strip().splitlines()[-1:] or ["no output"]
            raise TasksRefused(f"{set_id}: materialize.py exited {result.returncode}: {tail[0]}")
        rows = [line for line in (result.stdout or "").splitlines() if line.strip()]
        out(f"{set_id} rows {len(rows)}")
        baked = bake_agent_files(tasks_root / set_id, bench / set_id)
        if baked is not None:
            out(f"{set_id} agent-files {baked}")
        done.append(set_id)
    return done


def main(argv: list[str] | None = None, *, run: Runner = subprocess_runner) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidate", required=True, type=Path)
    ap.add_argument("--candidate-sha256", required=True)
    ap.add_argument("--tasks-root", required=True, type=Path)
    ap.add_argument("--generated-store", type=Path)
    ap.add_argument("--sets", help="comma-separated Harbor sets (default: every Harbor set)")
    ap.add_argument("--python", default=sys.executable, help="materialize.py's interpreter")
    args = ap.parse_args(argv)
    try:
        build(
            candidate=args.candidate,
            candidate_sha256=args.candidate_sha256,
            tasks_root=args.tasks_root,
            generated_store=args.generated_store,
            sets=[s for s in args.sets.split(",") if s] if args.sets else None,
            python=args.python,
            run=run,
        )
    except (TasksRefused, OSError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
