"""Regenerate tests/fixtures/sandbox_hosted_plans_v1.json.

The hosted plans and the separate verifier's two (``plans.hosted_plan``) x R in {[], concrete,
with *}, each with its plan_sha256, each passing the copied validator and rules_within(rules, R).
``--check`` compares instead of writing.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from chutes_sandboxes import plans  # noqa: E402
from chutes_sandboxes.plans import hosted_plan, plan_sha256  # noqa: E402

OUT = ROOT / "tests/fixtures/sandbox_hosted_plans_v1.json"
RUN_ALLOWLISTS = {
    "empty": [],
    "concrete": [
        {"host": "pypi.org", "ports": [443]},
        {"host": "*.pythonhosted.org", "ports": [443]},
        {"host": "github.com", "ports": [80, 443]},
    ],
    "public": [{"host": "*", "ports": [80, 443]}],
}
SHAPES = [
    ("harbor", "agent", "shared"),
    ("harbor", "agent", "patch_transfer"),
    ("harbor", "grader", "patch_transfer"),
    ("harbor", "agent", "separate_verifier"),
    ("harbor", "grader", "separate_verifier"),
]


def build() -> dict:
    vectors = []
    for harness, role, mode in SHAPES:
        for name, allow in RUN_ALLOWLISTS.items():
            plan = hosted_plan(harness, role, mode, allow)
            assert plans.validate(plan) == plan
            for phase in plans.PHASES:
                if plan.get(phase) is not None:
                    assert plans.rules_within(plan[phase]["allow"], allow)
            assert "set_hosts" not in json.dumps(plan)
            vectors.append(
                {
                    "name": f"{harness}_{mode}_{role}/{name}",
                    "harness": harness,
                    "role": role,
                    "grading_mode": mode,
                    "run_allow": name,
                    "plan": plan,
                    "plan_sha256": plan_sha256(plan),
                    "public_egress": plans.plan_is_public(plan),
                }
            )
    return {
        "schema": "chutes.sandbox-hosted-plans.v1",
        "owner": "chutes-sandboxes",
        "note": (
            "Hosted plans this repository's runner sends. "
            "Each passes the SL-12 validator, grading_not_contained included, and lies within "
            "the run allowlist R. No plan holds set_hosts. The patch-transfer grader's "
            'plan is the expanded "none"; a separate verifier\'s grader runs its tests in its '
            "agent phase on R after a setup phase of [] (the none plan for an empty R)."
        ),
        "run_allowlists": RUN_ALLOWLISTS,
        "vectors": vectors,
    }


def render(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    data = render(build())
    if args.check:
        if not OUT.is_file() or OUT.read_bytes() != data:
            print(f"fixture differs: {OUT.relative_to(ROOT)}")
            return 1
        return 0
    OUT.write_bytes(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
