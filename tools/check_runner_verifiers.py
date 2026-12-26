"""The runner environment's in-TD verifiers.

A Chutes TEE run needs, in the runner TD, chutes-attest and dcap-qvl (I3: the instance's TDX
quote under Intel's DCAP, offline), PyJWT and the packaged nv-attest policy (I7: NRAS's tokens)
and pqcrypto (the envelope's ML-KEM-768): the e2ee extra, which envs/harbor and envs/qa
install. Without them every TEE run stops ``model_attestation_unavailable`` before any call. This
check runs the runner's own loader (``chutes_sandboxes_runner.attest.load_verifiers``) with the
environment's interpreter, as the runner TD would:

    <env>/bin/python -I -B tools/check_runner_verifiers.py

the runner recipe in a container of the stage image (``/opt/runner/.venv``, networking disabled)
and ``scripts/check.sh`` in a ``uv sync --frozen --no-dev --no-editable`` environment of each
runner env (the Containerfile's install). It prints one JSON line ``{schema, passed, modules,
distributions, policy_sha256, policy_sha256s, problems}`` (the policy for claims 3.0, and every
packaged one by its claims version) and exits 1 unless ``passed``.
"""

from __future__ import annotations

import importlib
import json
import sys
from importlib import metadata
from typing import Any

SCHEMA = "chutes.sandbox-runner-verifiers.v1"
# The import names the runner reads, and the distributions that provide them (the e2ee extra).
MODULES = ("chutes_attest", "dcap_qvl", "jwt", "pqcrypto")
DISTRIBUTIONS = ("chutes-attest", "dcap-qvl", "pyjwt", "pqcrypto")


def check() -> dict[str, Any]:
    problems: list[str] = []
    modules: dict[str, bool] = {}
    for name in MODULES:
        try:
            importlib.import_module(name)
        except ImportError as exc:
            modules[name] = False
            problems.append(f"{name} does not import ({type(exc).__name__})")
        else:
            modules[name] = True
    distributions: dict[str, str | None] = {}
    for name in DISTRIBUTIONS:
        try:
            distributions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            distributions[name] = None
            problems.append(f"{name} is not installed")
    policy_sha256s: dict[str, str] = {}
    try:
        from chutes_sandboxes_runner import attest
    except ImportError as exc:
        problems.append(f"the runner package does not import ({type(exc).__name__})")
    else:
        try:
            _, policies = attest.load_verifiers()
        except attest.AttestationStop as exc:
            problems.append(exc.reason)
        else:
            policy_sha256s = {version: policy.sha256 for version, policy in policies.items()}
    return {
        "schema": SCHEMA,
        "passed": not problems,
        "modules": modules,
        "distributions": distributions,
        "policy_sha256": policy_sha256s.get("3.0"),
        "policy_sha256s": policy_sha256s,
        "problems": problems,
    }


def main() -> int:
    report = check()
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
