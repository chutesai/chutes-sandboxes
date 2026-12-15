"""The runner image's cache probe (writable caches).

Run by the runner recipe in a container of the cache-free stage image, networking disabled,
with the runner's offline settings (``HF_HUB_OFFLINE``, ``HF_DATASETS_OFFLINE``) and
``HF_HOME``/``HF_DATASETS_CACHE`` on an empty writable directory:

    /opt/runner/.venv/bin/python -I -B /probe/runner_cache_probe.py --harness qa

It records, through a Python audit hook, every file opened under the cache directories and every
network attempt (``socket.connect``, ``socket.getaddrinfo`` and the other socket events) while
its workload runs. It prints one JSON line ``{schema, passed, cache_reads, network_attempts,
sets}``; ``passed`` holds when no cache file was read, no network attempt was made and every
entry completed with the reward its workload earns (``EXPECTED_REWARD``). A QA image
(``--harness qa``) installs no agent harness: its probe imports the QA run's modules
(``QA_MODULES``) under the hook, one entry ``qa`` in ``sets``, so a module the image lacks stops
the build rather than the first QA run. A Harbor image's trials run in their own sandboxes, so
its probe has nothing to run and passes on the same rule.

If it passes the record says ``caches: "none"`` and ``td_main`` copies nothing; otherwise the
recipe stops for the operator.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Callable, Iterable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA = "chutes.sandbox-runner-cache-probe.v1"
NETWORK_EVENTS = frozenset(
    {
        "socket.connect",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
        "socket.sendto",
        "socket.sendmsg",
    }
)
CACHE_VARIABLES = ("HF_HOME", "HF_DATASETS_CACHE", "HF_HUB_CACHE", "XDG_CACHE_HOME")
OFFLINE = {
    "HF_HUB_OFFLINE": "1",
    "HF_DATASETS_OFFLINE": "1",
    "LITELLM_LOCAL_MODEL_COST_MAP": "True",
}
HARNESSES = ("harbor", "qa")
# Each completed entry earns the full reward.
EXPECTED_REWARD = 1.0
# The QA image's run path (td_main's QA branch, the QA engine and graders, a billed
# run's token renewal), imported in the stage image.
QA_ENTRY = "qa"
QA_MODULES = (
    "chutes_sandboxes_runner.td_main",
    "chutes_sandboxes_runner.qa_trials",
    "chutes_sandboxes_runner.qa_run",
    "chutes_sandboxes_runner.renewal",
    "chutes_sandboxes.qa.graders",
    "chutes_sandboxes.qa.pack",
)


@dataclass
class Recorder:
    """An audit hook's findings: file opens under ``cache_roots`` and network attempts. Audit
    hooks cannot be removed, so the hook records only while ``active``."""

    cache_roots: Sequence[Path]
    active: bool = False
    cache_reads: list[str] = field(default_factory=list)
    network_attempts: list[str] = field(default_factory=list)

    def __call__(self, event: str, args: tuple[Any, ...]) -> None:
        if not self.active:
            return
        if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
            path = os.fsdecode(args[0])
            resolved = os.path.realpath(path)
            for root in self.cache_roots:
                if resolved == str(root) or resolved.startswith(str(root) + os.sep):
                    self.cache_reads.append(path)
                    break
        elif event in NETWORK_EVENTS:
            self.network_attempts.append(
                f"{event} {args[1:2] if event == 'socket.connect' else args[:1]}"
            )

    def install(self) -> None:
        sys.addaudithook(self)


def posture(work: Path, environ: MutableMapping[str, str]) -> list[Path]:
    """The runner's offline settings and empty cache directories under ``work``; returns the
    cache roots to watch."""
    hf = work / "cache" / "hf"
    hf.mkdir(parents=True, exist_ok=True)
    environ.update(OFFLINE)
    environ["HF_HOME"] = str(hf)
    environ["HF_DATASETS_CACHE"] = str(hf / "datasets")
    roots = {hf.resolve()}
    for name in CACHE_VARIABLES:
        if environ.get(name):
            roots.add(Path(environ[name]).resolve())
    home = environ.get("HOME")
    if home:
        roots.add((Path(home) / ".cache" / "huggingface").resolve())
    return sorted(roots)


@dataclass
class SetResult:
    completed: bool
    reward: float | None = None
    error: str | None = None


Workload = Callable[[str, Mapping[str, Any]], SetResult]


def run_probe(
    specs: Mapping[str, Mapping[str, Any]],
    make_workload: Callable[[], Workload],
    *,
    work: Path,
    environ: MutableMapping[str, str],
    recorder: Recorder | None = None,
) -> dict[str, Any]:
    """The posture first, then the workload's imports and every row, all under the hook."""
    roots = posture(work, environ)
    rec = recorder or Recorder(roots)
    rec.cache_roots = roots
    if recorder is None:
        rec.install()
    sets: dict[str, dict[str, Any]] = {}
    rec.active = True
    try:
        workload = make_workload() if specs else None
        for set_id, spec in specs.items():
            assert workload is not None
            try:
                result = workload(set_id, spec)
            except Exception as exc:  # noqa: BLE001 - a failed row fails the probe, recorded
                result = SetResult(False, error=f"{type(exc).__name__}: {exc}"[:400])
            sets[set_id] = {
                "completed": result.completed,
                "reward": result.reward,
                "error": result.error,
            }
    finally:
        rec.active = False
    passed = (
        not rec.cache_reads
        and not rec.network_attempts
        and all(item["completed"] and item["reward"] == EXPECTED_REWARD for item in sets.values())
    )
    return {
        "schema": SCHEMA,
        "passed": passed,
        "cache_reads": sorted(set(rec.cache_reads)),
        "network_attempts": sorted(set(rec.network_attempts)),
        "sets": sets,
    }


def qa_workload() -> Workload:
    """The QA image's entry: every module of ``QA_MODULES`` imports (an ImportError fails it)."""
    import importlib

    def run(set_id: str, spec: Mapping[str, Any]) -> SetResult:
        for name in QA_MODULES:
            importlib.import_module(name)
        return SetResult(True, reward=EXPECTED_REWARD)

    return run


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="runner_cache_probe.py")
    ap.add_argument("--harness", required=True, choices=HARNESSES)
    args = ap.parse_args(list(argv) if argv is not None else None)
    specs: dict[str, dict[str, Any]] = {}  # Harbor: nothing to run
    if args.harness == QA_ENTRY:
        specs = {QA_ENTRY: {}}
    with tempfile.TemporaryDirectory(prefix="probe-") as work:
        report = run_probe(specs, qa_workload, work=Path(work), environ=os.environ)
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
