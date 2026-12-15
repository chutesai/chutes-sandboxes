"""Shared module revision 2: our byte copy of the shared OpenShell compiler,
``chutes_sandboxes.shared_openshell_policy`` (``tools/sync_shared.py`` holds it equal to sek8s
``chutes_sandbox_common/openshell_policy.py``), gives every result of the shared vectors
(``tests/fixtures/shared/sandbox_openshell_compiler_v1.json``, also a byte copy). It imports our
egress plan copy. It is the one compiler of this package: the client's create and seal
(``openshell``), the verifier's OS2-OS4 (``verify_openshell``) and the runner's pre-use check and
relay profiles (``chutes_sandboxes_runner.agents``, ``binding``) all run it; the client's earlier
compiler and its vectors are retired (their 27 inputs are among the shared vectors' cases). The
runner builds ``hosted-policy-v1`` and the ``run-relay`` profile with it: those are the digests run
spec v4 signs."""

from __future__ import annotations

import json

import pytest

from chutes_sandboxes import egress_plan
from chutes_sandboxes import shared_openshell_policy as op
from tests.conftest import REPO_ROOT

VECTORS = json.loads(
    (REPO_ROOT / "tests/fixtures/shared/sandbox_openshell_compiler_v1.json").read_text()
)
PLATFORM = VECTORS["platform_endpoints"]


def _refusal(exc: Exception) -> dict:
    code = (
        "openshell_outside_fence"
        if isinstance(exc, op.OutsideFence)
        else "openshell_policy_invalid"
    )
    return {"code": code, **exc.details()}


def test_the_copy_imports_our_egress_plan_copy() -> None:
    assert op.plans is egress_plan


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_every_shared_vector(case) -> None:
    expected = case["expected"]
    try:
        compiled = op.compile_policy(
            case["policy"].encode("utf-8"), case["providers"], hosted=case["relay"] is not None
        )
        plan = op.derive_fence(
            compiled,
            PLATFORM,
            explicit=case["egress"],
            relay=case["relay"],
            grading=case["grading"],
        )
    except (op.PolicyInvalid, op.OutsideFence) as exc:
        assert expected == {"refused": _refusal(exc)}
        return
    assert "refused" not in expected, expected
    assert compiled.compiled == expected["compiled"]
    assert compiled.compiled_sha256 == expected["compiled_sha256"]
    assert compiled.received_sha256 == expected["received_sha256"]
    assert compiled.providers_document == expected["providers"]
    assert compiled.endpoints == expected["endpoints"]
    assert compiled.policy_entries == expected["policy_entries"]
    assert compiled.audit_endpoints == expected["audit_endpoints"]
    assert plan == expected["plan"]
    assert op.fence_sha256(plan) == expected["plan_sha256"]


@pytest.mark.parametrize("case", VECTORS["revisions"], ids=lambda case: case["name"])
def test_every_shared_revision(case) -> None:
    base = op.compile_policy(case["base"].encode("utf-8"), case["providers"])
    plan = op.derive_fence(base, PLATFORM)
    try:
        revision = op.check_revision(base, case["revision"].encode("utf-8"), plan, PLATFORM)
    except (op.PolicyInvalid, op.OutsideFence) as exc:
        assert case["expected"] == {"refused": _refusal(exc)}
        return
    assert {
        "compiled_sha256": revision.compiled.compiled_sha256,
        "added": revision.added,
        "removed": revision.removed,
        "audit_endpoints": revision.audit_endpoints,
    } == case["expected"]


@pytest.mark.parametrize("case", VECTORS["hosted"]["runs"], ids=lambda case: case["name"])
def test_every_shared_hosted_run(case) -> None:
    expected = case["expected"]
    assert op.hosted_policy(case["agent"], case["allow"]) == expected["policy"]
    if "refused" in expected:
        with pytest.raises((op.PolicyInvalid, op.OutsideFence)):
            op.hosted_fence(case["agent"], case["allow"], case["grading"], case["relay"], PLATFORM)
        return
    compiled, plan = op.hosted_fence(
        case["agent"], case["allow"], case["grading"], case["relay"], PLATFORM
    )
    assert compiled.received_sha256 == expected["base_policy_sha256"]
    assert compiled.compiled_sha256 == expected["compiled_sha256"]
    assert plan == expected["plan"]
    assert op.fence_sha256(plan) == expected["plan_sha256"]


def test_the_hosted_digests_are_pinned() -> None:
    hosted = VECTORS["hosted"]
    assert op.RELAY_NAME == hosted["relay_name"]
    for agent in op.INSTALLED_AGENTS:
        assert op.policy_template_sha256(agent) == hosted["templates"][agent]
        for port, digest in hosted["profiles"][agent].items():
            assert op.run_relay_profile_sha256(agent, int(port)) == digest


@pytest.mark.parametrize("case", VECTORS["decisions"], ids=lambda case: case["name"])
def test_every_shared_decision_label(case) -> None:
    assert (
        op.decision_enforcement(case["entries"], case["rule"], case["host"], case["port"])
        == case["expected"]
    )
