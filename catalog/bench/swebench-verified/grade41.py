# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "datasets==2.16.1",
#     "fastcore==1.10.5",
#     "python-dotenv==1.2.4",
#     "requests==2.34.2",
#     "unidiff==1.0.1",
#     "chardet==7.7.0",
# ]
# ///
"""SWE-bench 4.1.0 grading of one task, scored twice (the grader TD's test.sh runs this).

The header above is the parser environment's metadata, byte for byte the grader_ready build's
(``grader_ready.swebench41``): test.sh copies this file to /parser.py and runs ``cd / && uv run
parser.py``, so uv selects the offline environment that build made for that path from this
header. It names the third-party modules SWE-bench 4.1.0's grading code imports (datasets,
python-dotenv, requests and unidiff, with chardet and fastcore as the 4.0.3 environment had them),
each pinned, and no swebench package: the grading code is SWE-bench 4.1.0's own, loaded from the
wheel's files vendored beside this script (``swebench41/``, each file's sha256 equal to the 4.1.0
wheel's RECORD), and no installed copy of it is in the image. The package ``__init__`` files of
``swebench``, ``swebench.harness`` and ``swebench.harness.test_spec`` are not run (they import the
Docker and Modal runners); their submodules are imported from the vendored tree.

Inputs: /tests/config.json (the SWE-bench Verified row), /tests/eval.sh (4.1.0's eval script,
whose sha256 is in /tests/eval41.sha256), the patch the grader applied (/tmp/chutes/patch.diff),
and the two scoring runs' combined output /logs/verifier/test_output.{1,2}.txt with their states
(/logs/verifier/eval_state.{1,2}: ``rc=<n>`` or ``timeout``).

Each scoring run is 4.1.0's ``get_eval_report(test_spec, prediction, log, True)``; a run that timed
out is unresolved (4.1.0 raises EvaluationError before grading). An empty patch is unresolved
without a scoring run (4.1.0 skips empty predictions). The task is resolved only when both runs
are. Writes /logs/verifier/report.json (4.1.0's report shape for the instance, ``resolved`` the
combined verdict, ``scoring_runs`` both runs) and /logs/verifier/reward.json: ``reward`` (1 or
0, the verdict) and, for each scoring run that ran, ``scoring_run_<k>`` (1 or 0), so the trial
result's rewards carry both runs. Exit 0 when resolved, else 1.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import types

TESTS = os.environ.get("SWEV_TESTS_DIR", "/tests")
OUT = os.environ.get("SWEV_VERIFIER_DIR", "/logs/verifier")
PATCH = os.environ.get("SWEV_PATCH_PATH", "/tmp/chutes/patch.diff")  # noqa: S108 - the grader TD's
VENDOR = os.path.join(TESTS, "swebench41")
STUB_PACKAGES = (
    ("swebench", "swebench"),
    ("swebench.harness", "swebench/harness"),
    ("swebench.harness.test_spec", "swebench/harness/test_spec"),
)
RUNS = (1, 2)


def load_swebench41(vendor: str = VENDOR):
    """SWE-bench 4.1.0's grading functions from the vendored files (never an installed copy)."""
    for name in list(sys.modules):
        if name == "swebench" or name.startswith("swebench."):
            del sys.modules[name]
    for name, sub in STUB_PACKAGES:
        module = types.ModuleType(name)
        module.__path__ = [os.path.join(vendor, sub)]
        sys.modules[name] = module
    from swebench.harness import constants, grading
    from swebench.harness.test_spec import test_spec

    for mod in (constants, grading, test_spec):
        if not os.path.realpath(mod.__file__).startswith(os.path.realpath(vendor) + os.sep):
            raise SystemExit(f"grade41: {mod.__name__} was not loaded from {vendor}")
    return constants, grading, test_spec


def make_spec(instance: dict, constants, test_spec_mod):
    """4.1.0's TestSpec for grading: the fields get_eval_report reads (instance id, repo, version,
    FAIL_TO_PASS, PASS_TO_PASS, language); the setup scripts are not needed to grade."""

    def listed(key: str) -> list:
        value = instance.get(key, [])
        return json.loads(value) if isinstance(value, str) else list(value)

    repo = instance["repo"]
    return test_spec_mod.TestSpec(
        instance_id=instance[constants.KEY_INSTANCE_ID],
        repo=repo,
        version=instance["version"],
        repo_script_list=[],
        eval_script_list=[],
        env_script_list=[],
        arch="x86_64",
        FAIL_TO_PASS=listed("FAIL_TO_PASS"),
        PASS_TO_PASS=listed("PASS_TO_PASS"),
        language=constants.MAP_REPO_TO_EXT[repo],
        docker_specs={},
        namespace=None,
    )


def read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def grade(
    tests: str = TESTS, out: str = OUT, patch_path: str = PATCH, vendor: str = VENDOR
) -> dict:
    constants, grading, test_spec_mod = load_swebench41(vendor)
    with open(os.path.join(tests, "config.json"), encoding="utf-8") as handle:
        instance = json.load(handle)
    spec = make_spec(instance, constants, test_spec_mod)
    iid = spec.instance_id
    eval_sh = open(os.path.join(tests, "eval.sh"), "rb").read()
    pinned = (read(os.path.join(tests, "eval41.sha256")) or "").split()[:1]
    eval_ok = pinned == [hashlib.sha256(eval_sh).hexdigest()]
    patch = read(patch_path)
    prediction = {
        constants.KEY_INSTANCE_ID: iid,
        "model_name_or_path": "hosted-sandbox",
        constants.KEY_PREDICTION: patch if patch else "",
    }
    runs = []
    if not patch:
        state = "empty_patch"
    elif not eval_ok:
        state = "eval_script_mismatch"
    else:
        state = "scored"
        for k in RUNS:
            log = os.path.join(out, f"test_output.{k}.txt")
            run_state = (read(os.path.join(out, f"eval_state.{k}")) or "missing").strip()
            if run_state == "timeout" or not os.path.isfile(log):
                runs.append({"run": k, "state": run_state, "resolved": False})
                continue
            report = grading.get_eval_report(spec, prediction, log, True)[iid]
            runs.append({"run": k, "state": run_state, **report})
    resolved = state == "scored" and len(runs) == len(RUNS) and all(r["resolved"] for r in runs)
    first = runs[0] if runs else {}
    entry = {
        "patch_is_None": False,
        "patch_exists": bool(patch),
        "patch_successfully_applied": bool(runs)
        and all(r.get("patch_successfully_applied") for r in runs),
        "resolved": resolved,
        "harness": "swebench 4.1.0",
        "state": state,
        "scoring_runs": runs,
    }
    if "tests_status" in first:
        entry["tests_status"] = first["tests_status"]
    report = {iid: entry}
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=1)
    rewards = {"reward": 1 if resolved else 0}
    for run in runs:
        rewards[f"scoring_run_{run['run']}"] = 1 if run.get("resolved") else 0
    with open(os.path.join(out, "reward.json"), "w", encoding="utf-8") as handle:
        json.dump(rewards, handle, sort_keys=True)
    return report


def main() -> int:
    report = grade()
    entry = next(iter(report.values()))
    print("SWEBench results starts here")
    print("PASSED" if entry["resolved"] else "FAILED")
    print("SWEBench results ends here")
    return 0 if entry["resolved"] else 1


if __name__ == "__main__":
    sys.exit(main())
