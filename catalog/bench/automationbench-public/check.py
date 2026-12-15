# SPDX-License-Identifier: MIT
"""Grader for an ``automationbench-public`` task (the task's ``tests/check.py``; run by
``tests/test.sh`` in the agent's own container after the agent ends, Harbor's shared verifier).

It scores the final world with AutomationBench's own rubric, unchanged, from the image
(``automationbench.rubric`` at the pin): ``partial_credit`` with ``state = {"info": {"assertions":
...}, "world": <final WorldState>, "initial_state": <the task's initial state>}``, exactly the state
upstream's harness scores, then ``task_completed_correctly``. The assertions and the grader's own
copy of the initial state come from ``tests/grading.json``, which the agent never sees.

The final world is /var/lib/ab/world.json, written by the ``ab`` executor after each tool call; a
task in which no tool ran is scored on the initial world, built as the executor builds it from
/opt/ab/task/world-init.json.

``AUTOMATIONBENCH_STRICT_ASSERTIONS`` is set to ``1``, upstream's default (registry.py), so an
assertion handler that raises ``AttributeError``, ``TypeError`` or ``KeyError`` ends scoring. As in
upstream's harness (verifiers scores a raising reward function 0.0, and ``task_completed_correctly``
then finds no ``partial_credit``), such a task scores 0 on every number, and ``assertion_error`` is
1. Any other exception in a handler is treated the same way.

``/logs/verifier/reward.json`` holds numbers only:

- ``reward``: ``task_completed_correctly`` (1 when every scored assertion passes, else 0), Zapier's
  headline pass/fail metric;
- ``partial_credit``: upstream's ``partial_credit`` (passed / counted; 0 when nothing is counted);
- ``aa_score``: Artificial Analysis's form: 0 when a guardrail is broken, else objectives met /
  objectives (0 when there is no objective);
- ``objectives`` / ``objectives_met``: scored assertions that fail on the initial world (or are
  marked ``"excluded": false``), and those of them that pass on the final world;
- ``guardrails`` / ``guardrails_broken``: scored assertions that already pass on the initial world,
  and those of them that fail on the final world;
- ``assertion_error``: 1 when scoring raised;
- ``classification_mismatch``: 1 when the objective/guardrail split (recomputed here, since
  upstream's function does not return it) does not reproduce ``partial_credit``; ``reward`` and
  ``partial_credit`` stay upstream's and ``aa_score`` is 0.

``/logs/verifier/automationbench.json`` lists each assertion's index, type and outcome (no
parameters). If the final world cannot be read or does not validate, nothing is written and the
exit status is 1: that is an executor fault, never a scored 0.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from pathlib import Path
from typing import Any

os.environ["AUTOMATIONBENCH_STRICT_ASSERTIONS"] = "1"
os.environ.pop("OPENAI_API_KEY", None)

INIT_SCHEMA = "chutes.automationbench-world-init.v1"
GRADING_SCHEMA = "chutes.automationbench-grading.v1"


class WorldUnavailable(Exception):
    """The final world cannot be read: an executor fault, not a score."""


def final_world(world_state_cls: Any, world_file: Path, init_file: Path) -> Any:
    try:
        if world_file.exists():
            return world_state_cls.model_validate(json.loads(world_file.read_text("utf-8")))
        init = json.loads(init_file.read_text("utf-8"))
        if init.get("schema") != INIT_SCHEMA:
            raise ValueError(f"{init_file} is not a {INIT_SCHEMA} file")
        world = world_state_cls(**init["initial_state"])
        world.meta.allowed_services = init["allowed_services"]
        return world
    except Exception as exc:
        raise WorldUnavailable(f"{type(exc).__name__}: {exc}") from None


def counted(assertion: dict[str, Any]) -> bool:
    """upstream partial_credit: ``scored: false`` and ``excluded: true`` are never counted."""
    return not (assertion.get("scored") is False or assertion.get("excluded") is True)


def classify(
    registry: Any, world: Any, initial_world: Any, assertions: list[dict[str, Any]]
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    """Objectives and guardrails, by upstream partial_credit's own split (an assertion that passes
    on the initial world is "free" unless it is marked ``"excluded": false``)."""
    counts = {"objectives": 0, "objectives_met": 0, "guardrails": 0, "guardrails_broken": 0}
    rows: list[dict[str, Any]] = []
    for index, assertion in enumerate(assertions):
        row: dict[str, Any] = {"index": index, "type": assertion["type"]}
        if not counted(assertion):
            row["counted"] = False
            rows.append(row)
            continue
        passed = bool(registry.check(world, assertion))
        initially = bool(registry.check(initial_world, assertion)) if initial_world else False
        guardrail = initially and assertion.get("excluded") is not False
        row.update(counted=True, kind="guardrail" if guardrail else "objective", passed=passed)
        if guardrail:
            counts["guardrails"] += 1
            counts["guardrails_broken"] += int(not passed)
        else:
            counts["objectives"] += 1
            counts["objectives_met"] += int(passed)
        rows.append(row)
    return counts, rows


def grade(grading: dict[str, Any], world: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    from automationbench.rubric import partial_credit, task_completed_correctly
    from automationbench.rubric.registry import AssertionRegistry
    from automationbench.schema.world import WorldState

    assertions = grading["assertions"]
    initial_state = copy.deepcopy(grading["initial_state"])
    state: dict[str, Any] = {
        "info": {"assertions": assertions},
        "world": world,
        "initial_state": initial_state,
    }
    zero = {
        "reward": 0.0,
        "partial_credit": 0.0,
        "aa_score": 0.0,
        "objectives": 0,
        "objectives_met": 0,
        "guardrails": 0,
        "guardrails_broken": 0,
        "assertion_error": 1,
        "classification_mismatch": 0,
    }
    try:
        partial = float(partial_credit(state))
        strict = float(task_completed_correctly(state))
        initial_world = WorldState(**copy.deepcopy(initial_state)) if initial_state else None
        counts, rows = classify(AssertionRegistry, world, initial_world, assertions)
    except Exception as exc:
        print(f"assertion error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return zero, []
    total = counts["objectives"] + counts["guardrails_broken"]
    expected = counts["objectives_met"] / total if total else 0.0
    # The split is recomputed outside upstream's function, so it must reproduce upstream's
    # number; if it does not, upstream's reward and partial credit stand and aa_score is 0.
    mismatch = int(abs(partial - expected) > 1e-12)
    if mismatch:
        print("classification mismatch: the split disagrees with partial_credit", file=sys.stderr)
    if counts["guardrails_broken"] or mismatch:
        aa = 0.0
    else:
        aa = counts["objectives_met"] / counts["objectives"] if counts["objectives"] else 0.0
    reward = {"reward": strict, "partial_credit": partial, "aa_score": aa, **counts}
    reward["assertion_error"] = 0
    reward["classification_mismatch"] = mismatch
    return reward, rows


def _write(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--grading", type=Path, default=Path("/tests/grading.json"))
    parser.add_argument("--world", type=Path, default=Path("/var/lib/ab/world.json"))
    parser.add_argument("--init", type=Path, default=Path("/opt/ab/task/world-init.json"))
    parser.add_argument("--out-dir", type=Path, default=Path("/logs/verifier"))
    args = parser.parse_args(argv)
    grading = json.loads(args.grading.read_text("utf-8"))
    if grading.get("schema") != GRADING_SCHEMA:
        print(f"{args.grading} is not a {GRADING_SCHEMA} file", file=sys.stderr)
        return 1
    from automationbench.schema.world import WorldState

    try:
        world = final_world(WorldState, args.world, args.init)
    except WorldUnavailable as exc:
        print(f"executor fault: the final world is unavailable: {exc}", file=sys.stderr)
        return 1
    reward, rows = grade(grading, world)
    _write(args.out_dir / "automationbench.json", {"task": grading["task"], "assertions": rows})
    _write(args.out_dir / "reward.json", reward)
    print(json.dumps(reward, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
