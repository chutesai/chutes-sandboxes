"""The deny-all pair through the real pinned NetworkPolicyConfig."""

from __future__ import annotations

import pytest
from verifiers.v1.configs.runtime import NetworkPolicyConfig

from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes.plans import PUBLIC_RULE, verifiers_rules


def _rules(**kw):
    cfg = NetworkPolicyConfig(**kw)
    return verifiers_rules(cfg.allow, cfg.block)


def test_empty_allow_normalises_to_deny_all() -> None:
    assert NetworkPolicyConfig(allow=[]).block == ["*"]
    assert _rules(allow=[]) == []


def test_default_is_public() -> None:
    assert _rules() == [PUBLIC_RULE]


def test_wildcard_maps_to_suffix_and_apex() -> None:
    assert [r["host"] for r in _rules(allow=["*.example.com"])] == ["*.example.com", "example.com"]


def test_concrete_block_is_refused() -> None:
    with pytest.raises(ChutesRequestError):
        _rules(allow=["*"], block=["evil.com"])


@pytest.mark.parametrize(
    ("allow", "expected"),
    [
        (["http://example.com", "https://example.com"], {"example.com": [80, 443]}),
        (["https://example.com", "http://example.com"], {"example.com": [443, 80]}),
        (
            ["*.example.com", "https://example.com:8443"],
            {"*.example.com": [80, 443], "example.com": [80, 443, 8443]},
        ),
        (
            ["https://example.com:8443", "*.example.com"],
            {"example.com": [8443, 80, 443], "*.example.com": [80, 443]},
        ),
    ],
    ids=["http-then-https", "https-then-http", "wildcard-then-apex", "apex-then-wildcard"],
)
def test_same_host_origins_merge_their_ports(allow, expected) -> None:
    """Every declared origin of one host keeps its port, whatever the order."""
    from chutes_sandboxes.runtime import ChutesConfig, compile_plan

    rules = compile_plan(ChutesConfig(allow=allow), environ={})["agent"]["allow"]
    assert {r["host"]: r["ports"] for r in rules} == expected
    assert len(rules) == len(expected)  # still one rule per host
