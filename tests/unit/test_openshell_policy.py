"""The OpenShell policy compiler and the fence derivation ``openshell-endpoints-v1`` as this package
runs them: the shared compiler's byte copy ``chutes_sandboxes.shared_openshell_policy``, whose every
result the shared vectors pin (``tests/unit/test_shared_openshell_policy.py``; their inputs include
the vectors of the client's earlier compiler, which it replaces). Here, the properties the client
and the verifier rely on, over the client's fixtures: YAML 1.2's core schema with the YAML 1.1 forms
refused, the compiled policy a fixed point of the compiler, the labels, the ``allowed_ips``
additions, the revision rules, an explicit egress as a containment check and the hosted agent's plan
v2."""

from __future__ import annotations

import json

import pytest

from chutes_sandboxes import shared_openshell_policy as op
from tests.fakes import evidence_v5 as e5

PLATFORM = e5.PLATFORM


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("a: yes", "yes"),
        ("a: on", "on"),
        ("a: true", True),
        ("a: ~", None),
        ("a: -1", -1),
        ("a: '1'", "1"),
        ('a: "true"', "true"),
    ],
)
def test_plain_scalars_are_yaml_1_2_core_schema(text, value) -> None:
    assert op.parse_policy((text + "\n").encode()) == {"a": value}


@pytest.mark.parametrize("text", ["a: 0777", "a: 0o17", "a: 0x1f", "a: 1_000", "a: +1"])
def test_a_scalar_yaml_1_1_reads_another_way_is_refused(text) -> None:
    with pytest.raises(op.PolicyInvalid) as raised:
        op.parse_policy((text + "\n").encode())
    assert raised.value.reason == "yaml"


def test_the_compiled_policy_is_canonical_json_and_compiles_to_itself() -> None:
    compiled = op.compile_policy(e5.POLICY, e5.PROVIDERS)
    document = json.loads(compiled.compiled_bytes)
    npm = document["network_policies"]["npm_audit"]["endpoints"][0]
    assert npm["enforcement"] == "audit"  # OpenShell's default, written explicitly
    assert compiled.compiled_bytes == op.canonical(document)
    again = op.compile_policy(compiled.compiled_bytes, e5.PROVIDERS)
    assert again.compiled_bytes == compiled.compiled_bytes
    assert again.audit_endpoints == compiled.audit_endpoints
    assert compiled.received_sha256 == op.sha256_hex(e5.POLICY.encode())


def test_a_wildcard_and_the_exact_hosts_it_can_match_get_the_synthetic_range() -> None:
    text = (
        'version: 1\nprocess: {run_as_user: "1000", run_as_group: "1000"}\n'
        "network_policies:\n  r:\n    endpoints:\n"
        '      - {host: "*.example.com", port: 443, protocol: rest, access: full}\n'
        "      - {host: api.example.com, port: 443, protocol: rest, access: full}\n"
        "      - {host: api.example.com, port: 8443, protocol: rest, access: full}\n"
        "      - {host: other.org, port: 443, protocol: rest, access: full}\n"
    )
    endpoints = op.compile_policy(text).compiled["network_policies"]["r"]["endpoints"]
    assert [e.get("allowed_ips") for e in endpoints] == [
        ["198.18.0.0/16"],
        ["198.18.0.0/16"],
        None,  # another port: no wildcard endpoint matches it there
        None,
    ]


def test_a_revision_inside_the_fence_gives_its_diff_and_one_outside_is_refused() -> None:
    base = op.compile_policy(e5.POLICY, e5.PROVIDERS)
    plan = op.derive_fence(base, PLATFORM)
    revision = op.check_revision(base, e5.REVISION_1, plan, PLATFORM)
    assert revision.added == [
        {
            "enforcement": "enforce",
            "host": "registry.npmjs.org",
            "ports": [443],
            "rule": "npm_audit",
        }
    ]
    assert revision.removed == [
        {"enforcement": "audit", "host": "registry.npmjs.org", "ports": [443], "rule": "npm_audit"}
    ]
    assert revision.audit_endpoints == []
    with pytest.raises(op.OutsideFence) as raised:
        op.check_revision(base, e5.OUTSIDE, plan, PLATFORM)
    assert (raised.value.reason, raised.value.host) == ("outside", "example.com")
    changed = e5.POLICY.replace("read_write: [/tmp]", "read_write: [/tmp, /var]")
    with pytest.raises(op.PolicyInvalid) as refused:
        op.check_revision(base, changed, plan, PLATFORM)
    assert refused.value.reason == "static_section_changed"


def test_a_providers_reach_is_its_own_rule_a_revision_cannot_narrow() -> None:
    base = op.compile_policy(e5.POLICY, e5.PROVIDERS)
    rows = {row["rule"]: row for row in base.endpoints}
    assert rows["_provider_echo"]["host"] == "echo.example.org"
    assert all(not row["rule"].startswith("_provider_") for row in base.policy_entries)
    plan = op.derive_fence(base, PLATFORM)
    assert {"host": "echo.example.org", "ports": [443]} in plan["agent"]["allow"]
    revision = op.check_revision(base, e5.REVISION_1, plan, PLATFORM)
    assert all(not row["rule"].startswith("_provider_") for row in revision.removed)


def test_an_explicit_egress_is_a_containment_check() -> None:
    base = op.compile_policy(e5.POLICY, e5.PROVIDERS)
    plan = op.derive_fence(base, PLATFORM)
    rules = plan["agent"]["allow"]
    wider = {**plan, "agent": {"allow": [{"host": "*.github.com", "ports": [443]}, *rules[1:]]}}
    assert op.derive_fence(base, PLATFORM, explicit=wider) == plan  # the derived plan, never wider
    narrow = {**plan, "agent": {"allow": rules[1:]}}
    with pytest.raises(op.OutsideFence) as raised:
        op.derive_fence(base, PLATFORM, explicit=narrow)
    assert raised.value.reason == "outside" and raised.value.host == rules[0]["host"]


def test_the_relay_is_the_hosted_plans_own_rule() -> None:
    compiled, plan = op.hosted_fence(e5.HOSTED_AGENT, e5.HOSTED_ALLOW, [], e5.RELAY, PLATFORM)
    assert plan["schema"] == "chutes.sandbox-egress-plan.v2"
    assert plan["agent"] == {"allow": e5.HOSTED_ALLOW, "relay": e5.RELAY}
    assert plan["grading"] == {"allow": []}
    assert compiled.provider_names == ["run-relay"]
    assert compiled.received_sha256 == op.sha256_hex(e5.HOSTED_POLICY.encode())
    with pytest.raises(op.PolicyInvalid):
        op.check_revision(compiled, e5.HOSTED_POLICY, plan, PLATFORM)  # set by its run


def test_a_policy_over_four_mib_or_with_a_nul_is_refused() -> None:
    with pytest.raises(op.PolicyInvalid) as raised:
        op.parse_policy(b"a: " + b"x" * (op.POLICY_MAX_BYTES))
    assert raised.value.reason in ("yaml", "schema")
    with pytest.raises(op.PolicyInvalid):
        op.parse_policy(b"a: \x00\n")
