"""Regenerate the SL-05 fixture set under tests/fixtures/trial_result_v1/.

Deterministic: fixed ids and timestamps. ``--check`` compares instead of writing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "runners"))

from chutes_sandboxes_runner.results import (  # noqa: E402
    PATCH_TRANSFER_LABEL,
    SHARED_LABEL,
    Claim,
    build_result,
    detail,
)

OUT = ROOT / "tests/fixtures/trial_result_v1"
T0, T1 = "2026-10-08T12:00:00Z", "2026-10-08T12:05:00Z"
REWARD_TXT = b"1\n"
REWARD_SHA = hashlib.sha256(REWARD_TXT).hexdigest()
MODEL = {
    "provider": "openrouter",
    "model": "qwen/qwen3-coder",
    "calls": 7,
    "failed_calls": 0,
    "prompt_tokens": 51234,
    "completion_tokens": 2048,
}


def _base(**kw):
    args = dict(
        run_id="run-0001",
        trial_id="trial-0001",
        task_id="hello-world",
        set_id="terminal-bench-2",
        attempt=1,
        harness={"name": "harbor", "version": "0.24.0"},
        grading={"mode": "shared", "label": SHARED_LABEL},
        sandboxes=[{"sandbox_id": "sbx-agent-0001", "role": "agent"}],
        binding=None,
        parser=None,
        patch=None,
        model_calls=MODEL,
        started_at=T0,
        ended_at=T1,
    )
    args.update(kw)
    return args


HARBOR_BINDING = {
    "sandbox_id": "sbx-agent-0001",
    "seq": 41,
    "op": "file_get",
    "path": "/logs/verifier/reward.txt",
    "stream": None,
    "sha256": REWARD_SHA,
    "bytes": len(REWARD_TXT),
}


def vectors() -> dict[str, dict]:
    out: dict[str, dict] = {}
    out["completed_harbor_shared.json"] = build_result(
        **_base(
            claim=Claim(
                "completed",
                1_000_000,
                {"reward": 1_000_000},
                [],
                "harbor_reward_file",
                "chutes_sandboxes.rewards:harbor_reward_file@1",
            ),
            binding=HARBOR_BINDING,
        )
    )
    patch_sha = hashlib.sha256(b"diff --git a/x b/x\n").hexdigest()
    out["completed_patch_transfer.json"] = build_result(
        **_base(
            set_id="swebench-verified",
            task_id="django__django-11099",
            grading={"mode": "patch_transfer", "label": PATCH_TRANSFER_LABEL},
            sandboxes=[
                {"sandbox_id": "sbx-agent-0002", "role": "agent"},
                {"sandbox_id": "sbx-grader-0002", "role": "grader"},
            ],
            claim=Claim(
                "completed",
                1_000_000,
                {"reward": 1_000_000},
                [],
                "harbor_reward_file",
                "chutes_sandboxes.rewards:harbor_reward_file@1",
            ),
            binding=dict(HARBOR_BINDING, sandbox_id="sbx-grader-0002", seq=17),
            patch={"agent_exec_seq": 88, "grader_file_put_seq": 9, "sha256": patch_sha},
        )
    )
    out["failed_gate_latched.json"] = build_result(
        **_base(
            claim=Claim(
                "failed",
                None,
                {"reward": 1_000_000},
                [detail("runner", "model_provider_error", message="the model gate latched")],
                "harbor_reward_file",
                "chutes_sandboxes.rewards:harbor_reward_file@1",
            ),
            binding=HARBOR_BINDING,
        )
    )
    out["platform_fault_pre_start.json"] = build_result(
        **_base(
            claim=Claim("platform_fault", None, {}, [detail("runner", "model_budget_unavailable")])
        )
    )
    out["cancelled.json"] = build_result(**_base(claim=Claim("cancelled", None, {}, [])))
    claim = build_result(
        **_base(
            claim=Claim(
                "completed",
                1_000_000,
                {"reward": 1_000_000},
                [],
                "harbor_reward_file",
                "chutes_sandboxes.rewards:harbor_reward_file@1",
            ),
            binding=HARBOR_BINDING,
        )
    )
    out["downgraded_positive.json"] = {
        "schema": "chutes.sandbox-trial-result-vector.v1",
        "name": "downgraded_positive",
        "note": (
            "A completed claim with reward_micros 1,000,000 that the sandbox API downgrades to "
            "failed; it must count as no pass (SL-06 n_passed counts completed final attempts "
            "only)."
        ),
        "pass_threshold_micros": 1_000_000,
        "claim": claim,
        "validated": {
            "class": "failed",
            "downgraded_from": "completed",
            "reason": "transcript_incomplete",
        },
        "expected_summary": {
            "n_tasks": 1,
            "n_completed": 0,
            "n_failed": 1,
            "n_platform_fault": 0,
            "n_cancelled": 0,
            "n_scored": 1,
            "n_passed": 0,
            "score_micros": 0,
            "pass_rate_ppm": 0,
        },
    }
    return out


def render(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    bad = 0
    for name, doc in vectors().items():
        path = OUT / name
        data = render(doc)
        if args.check:
            if not path.is_file() or path.read_bytes() != data:
                print(f"fixture differs: {path.relative_to(ROOT)}")
                bad += 1
        else:
            OUT.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
