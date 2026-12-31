"""Egress plans, harness mappings and hosted plans (SL-12).

``src/chutes_sandboxes/egress_plan.py`` and ``tests/fixtures/shared/sandbox_egress_plan_v1.json``
are byte copies of the shared module and fixture (sek8s d901c0d1); every shared vector runs here
through the copy and this package's ``plans`` adapter.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from chutes_sandboxes import plans
from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes.plans import (
    PUBLIC_RULE,
    PhaseRuntime,
    compile_harbor_direct,
    harbor_rules,
    hosted_plan,
    narrow,
    parse_egress_env,
    simulate_harbor_calls,
    validate,
    verifiers_rules,
)
from tests.conftest import REPO_ROOT

R = lambda h, p=(80, 443): {"host": h, "ports": list(p)}  # noqa: E731
VECTORS = json.loads((REPO_ROOT / "tests/fixtures/shared/sandbox_egress_plan_v1.json").read_text())
# The module's tests run as a configured client with the shared fixture document; the
# unconfigured cases below clear it.
pytestmark = pytest.mark.usefixtures("configured_platform")


# ---------------------------------------------------------- the shared SL-12 vectors (copied)


def test_configured_document_is_the_shared_fixture_and_shapes_match() -> None:
    assert plans.platform_endpoints() == VECTORS["platform_endpoints"]
    assert plans.SCHEMA == VECTORS["plan_schema"]
    assert plans.NONE_PLAN == VECTORS["shorthand_none"]


# ------------------------------------------------------------- platform endpoints as configuration


def _platform_fqdn() -> str:
    """A valid platform FQDN from the configured fixture's names (at least two labels)."""
    return next(n for n in VECTORS["platform_endpoints"]["names"] if "." in n)


def _write(path: Path, document) -> Path:
    path.write_text(json.dumps(document))
    return path


def test_unconfigured_uses_the_raw_empty_document_and_the_validator_stays_strict() -> None:
    plans.set_platform_endpoints(None)
    raw = plans.platform_endpoints()
    assert raw == {"schema": "chutes.sandbox-platform-endpoints.v1", "names": [], "cidrs": []}
    with pytest.raises(ValueError, match="non-empty"):
        plans.ep.validate_platform_endpoints(raw)


def test_the_client_package_carries_no_stack_document() -> None:
    assert not hasattr(plans, "PLATFORM_ENDPOINTS")


def test_env_variable_and_setter_load_a_validated_document(tmp_path, monkeypatch) -> None:
    plans.set_platform_endpoints(None)
    other = {
        "schema": "chutes.sandbox-platform-endpoints.v1",
        "names": ["api.example"],
        "cidrs": ["192.0.2.0/24"],
    }
    monkeypatch.setenv(plans.PLATFORM_ENDPOINTS_ENV, str(_write(tmp_path / "env.json", other)))
    assert plans.platform_endpoints() == other
    # The setter wins over the variable.
    fixture = _write(tmp_path / "set.json", VECTORS["platform_endpoints"])
    assert plans.set_platform_endpoints(fixture) == VECTORS["platform_endpoints"]
    assert plans.platform_endpoints() == VECTORS["platform_endpoints"]


@pytest.mark.parametrize(
    "document",
    [
        {"schema": "chutes.sandbox-platform-endpoints.v1", "names": [], "cidrs": []},
        {
            "schema": "chutes.sandbox-platform-endpoints.v1",
            "names": ["b.x", "a.x"],
            "cidrs": ["192.0.2.0/24"],
        },
        {"schema": "chutes.sandbox-platform-endpoints.v1", "names": ["a.x"], "cidrs": []},
        {"schema": "other", "names": ["a.x"], "cidrs": ["192.0.2.0/24"]},
        "not json",
    ],
    ids=["empty", "unsorted", "no-cidrs", "schema", "malformed"],
)
def test_an_invalid_configured_document_is_refused(tmp_path, monkeypatch, document) -> None:
    path = tmp_path / "doc.json"
    path.write_text(document if isinstance(document, str) else json.dumps(document))
    with pytest.raises(plans.PlatformEndpointsError):
        plans.set_platform_endpoints(path)
    with pytest.raises(plans.PlatformEndpointsError):
        plans.set_platform_endpoints(tmp_path / "missing.json")
    plans.set_platform_endpoints(None)
    monkeypatch.setenv(plans.PLATFORM_ENDPOINTS_ENV, str(path))
    with pytest.raises(plans.PlatformEndpointsError):
        plans.platform_endpoints()


def test_a_platform_fqdn_is_refused_locally_only_when_configured() -> None:
    """At the plan level: a valid platform FQDN (two labels or more, from the fixture's names) in a
    plan rule is refused with reason ``platform_endpoint`` by a configured client; an unconfigured
    client's local check passes it on for the sandbox API to decide."""
    plan = plans.make_plan(None, [R(_platform_fqdn(), (443,))], None)
    with pytest.raises(ChutesRequestError) as info:
        validate(plan)
    assert info.value.error_code == "egress_policy_invalid"
    assert info.value.details == {"reason": "platform_endpoint", "path": "agent.allow[0].host"}
    plans.set_platform_endpoints(None)
    assert validate(plan) == plan


@pytest.mark.parametrize("vec", VECTORS["valid"], ids=lambda v: v["name"])
def test_shared_valid_vectors(vec) -> None:
    assert validate(vec["plan"]) == vec["plan"]
    assert plans.plan_sha256(vec["plan"]) == vec["plan_sha256"]
    assert plans.first_phase(vec["plan"]) == vec["first_phase"]
    assert plans.plan_is_public(vec["plan"]) is vec["public_egress"]


@pytest.mark.parametrize("vec", VECTORS["invalid"], ids=lambda v: v["name"])
def test_shared_invalid_vectors_surface_as_request_errors(vec) -> None:
    with pytest.raises(ChutesRequestError) as info:
        validate(vec["plan"])
    assert info.value.error_code == "egress_policy_invalid"
    assert info.value.details == {"reason": vec["reason"], "path": vec["path"]}


@pytest.mark.parametrize("vec", VECTORS["containment"], ids=lambda v: v["name"])
def test_shared_containment_vectors(vec) -> None:
    assert plans.rules_within(vec["inner"], vec["outer"]) is vec["within"]


@pytest.mark.parametrize("vec", VECTORS["transitions"], ids=lambda v: f"{v['from']}->{v['to']}")
def test_shared_transition_vectors(vec) -> None:
    assert plans.can_advance(vec["plan"], vec["from"], vec["to"]) is vec["allowed"]


@pytest.mark.parametrize("vec", VECTORS["match"], ids=lambda v: v["name"])
def test_shared_match_vectors(vec) -> None:
    allowed = plans.match(vec["plan"], vec["phase"], vec["name_queried"], vec["port"])
    assert allowed is (vec["rule_index"] is not None)


def test_star_contains_everything_and_plan_is_public() -> None:
    plan = {
        "schema": plans.SCHEMA,
        "setup": None,
        "agent": {"allow": [dict(PUBLIC_RULE)]},
        "grading": {"allow": [R("pypi.org", (443,))]},
    }
    assert validate(plan) == plan
    assert plans.plan_is_public(plan)
    assert plans.match(plan, "agent", "example.org", 443)
    assert not plans.match(plan, "agent", "sandbox-api.us-central1-a.c.x.internal", 443)


def test_plan_sha256_is_canonical() -> None:
    plan = hosted_plan("harbor", "agent", "shared", [R("pypi.org", (443,))])
    reordered = json.loads(json.dumps(plan, sort_keys=False))
    assert plans.plan_sha256(plan) == plans.plan_sha256(reordered)
    assert len(plans.plan_sha256(plan)) == 64


# ---------------------------------------------------------------------------- harness mappings


def test_harbor_mappings() -> None:
    assert harbor_rules("no-network", []) == []
    assert harbor_rules("public", []) == [PUBLIC_RULE]
    assert harbor_rules("allowlist", ["PyPI.org", "*.github.com"]) == [
        R("pypi.org"),
        R("*.github.com"),
    ]
    with pytest.raises(ChutesRequestError) as info:
        harbor_rules("allowlist", ["10.1.2.3"])
    assert info.value.details["reason"] == "not_hostname"


def test_verifiers_mappings() -> None:
    assert verifiers_rules(["*"], []) == [PUBLIC_RULE]
    assert verifiers_rules([], ["*"]) == []
    assert verifiers_rules(["*.example.com"], []) == [R("*.example.com"), R("example.com")]
    assert verifiers_rules(["https://api.x.com", "http://y.com", "z.com:8443", "w.com"], []) == [
        R("api.x.com", (443,)),
        R("y.com", (80,)),
        R("z.com", (8443,)),
        R("w.com"),
    ]
    with pytest.raises(ChutesRequestError) as info:
        verifiers_rules(["a.com"], ["b.com"])
    assert info.value.error_code == "egress_policy_invalid"


@pytest.mark.parametrize(
    ("entry", "why"),
    [
        ("pypi.org:notaport", "unparseable entry; write a host name such as pypi.org"),
        ("https://pypi.org/simple", "the entry carries a path; allow the whole host, 'pypi.org'"),
        ("ftp://pypi.org", "unsupported scheme; write the host name alone"),
    ],
    ids=["unparseable", "path", "scheme"],
)
def test_a_malformed_entry_is_refused_at_its_own_path(entry, why) -> None:
    """``_verifiers_entry``'s own refusals (an unparseable entry, one with a path, an unsupported
    scheme) name the caller's entry, ``grading_allow[i]`` or ``allow[i]``, whichever field the
    entry came from."""
    agent = verifiers_rules(["pypi.org"], [])
    with pytest.raises(ChutesRequestError) as info:
        plans.grading_rules(["pypi.org", entry], agent)
    assert info.value.error_code == "egress_policy_invalid"
    assert info.value.details == {"reason": "not_hostname", "path": "grading_allow[1]"}
    assert info.value.message == f"grading_allow[1]: {why}"
    with pytest.raises(ChutesRequestError) as info:
        verifiers_rules(["pypi.org", "github.com", entry], [])
    assert info.value.details == {"reason": "not_hostname", "path": "allow[2]"}
    assert info.value.message == f"allow[2]: {why}"


def test_egress_env_and_narrowing() -> None:
    assert parse_egress_env("none") == []
    assert parse_egress_env(None) is None
    assert parse_egress_env("pypi.org, *.github.com") == [R("pypi.org"), R("*.github.com")]
    # It replaces *, narrows, never widens.
    assert narrow([PUBLIC_RULE], []) == []
    assert narrow([PUBLIC_RULE], [R("pypi.org")]) == [R("pypi.org")]
    assert narrow([R("a.github.com")], [R("*.github.com")]) == [R("a.github.com")]
    with pytest.raises(ChutesRequestError) as info:
        narrow([R("evil.com")], [R("pypi.org")])
    assert info.value.error_code == "egress_not_narrowed"
    with pytest.raises(ChutesRequestError):
        narrow([R("evil.com")], [])
    with pytest.raises(ChutesRequestError):
        parse_egress_env("*")


# ------------------------------------------------------------------------------ hosted plans


CONCRETE = [R("pypi.org", (443,)), R("*.pythonhosted.org", (443,))]


@pytest.mark.parametrize(
    "run_allow", [[], CONCRETE, [dict(PUBLIC_RULE)]], ids=["empty", "concrete", "star"]
)
def test_hosted_plans(run_allow) -> None:
    shared = hosted_plan("harbor", "agent", "shared", run_allow)
    assert shared == {
        "schema": plans.SCHEMA,
        "setup": {"allow": []},
        "agent": {"allow": run_allow},
        "grading": {"allow": run_allow},
    }
    pt_agent = hosted_plan("harbor", "agent", "patch_transfer", run_allow)
    assert pt_agent["grading"] == {"allow": []} and pt_agent["setup"] == {"allow": []}
    assert hosted_plan("harbor", "grader", "patch_transfer", run_allow) == plans.NONE_PLAN
    for plan in (shared, pt_agent):
        assert "set_hosts" not in json.dumps(plan)
        for phase in plans.PHASES:
            if plan[phase] is not None:
                assert plans.rules_within(plan[phase]["allow"], run_allow)


@pytest.mark.parametrize(
    "run_allow", [[], CONCRETE, [dict(PUBLIC_RULE)]], ids=["empty", "concrete", "star"]
)
def test_separate_verifier_hosted_plans(run_allow) -> None:
    """The agent's plan is patch transfer's (nothing while Harbor collects the artifacts) and the
    direct compile's for a non-empty R; the grader's is ``compile_harbor_verifier([], R)``: no
    egress while the artifacts are uploaded, then the test run in its agent phase on R; the ``none``
    plan for an empty R. A grading phase must lie within its agent phase, so ``{setup: [], agent:
    [], grading: R}`` is no plan."""
    agent = hosted_plan("harbor", "agent", "separate_verifier", run_allow)
    assert agent == hosted_plan("harbor", "agent", "patch_transfer", run_allow)
    if run_allow:
        assert agent == plans.compile_harbor_agent([], [run_allow], harbor_version="0.25.0")
    grader = hosted_plan("harbor", "grader", "separate_verifier", run_allow)
    assert grader == plans.compile_harbor_verifier([], run_allow)
    if run_allow:
        assert grader == {
            "schema": plans.SCHEMA,
            "setup": {"allow": []},
            "agent": {"allow": run_allow},
            "grading": None,
        }
        with pytest.raises(ChutesRequestError) as info:
            validate(plans.make_plan([], [], run_allow))
        assert info.value.details["reason"] == "grading_not_contained"
    else:
        assert grader == plans.NONE_PLAN
    for plan in (agent, grader):
        assert validate(plan) == plan
        for phase in plans.PHASES:
            if plan[phase] is not None:
                assert plans.rules_within(plan[phase]["allow"], run_allow)


def test_hosted_plan_fixture_is_current_and_valid() -> None:
    doc = json.loads((REPO_ROOT / "tests/fixtures/sandbox_hosted_plans_v1.json").read_text())
    assert len(doc["vectors"]) == 15
    for vec in doc["vectors"]:
        assert validate(vec["plan"]) == vec["plan"]
        assert plans.plan_sha256(vec["plan"]) == vec["plan_sha256"]
        allow = doc["run_allowlists"][vec["run_allow"]]
        for phase in plans.PHASES:
            if vec["plan"][phase] is not None:
                assert plans.rules_within(vec["plan"][phase]["allow"], allow)
    proc = subprocess.run(
        [sys.executable, "tools/make_hosted_plans_fixture.py", "--check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout


# ---------------------------------------------------------------- direct-mode compile cases

NONE: list = []
B_NARROW = [R("pypi.org")]
A_WIDE = [R("pypi.org"), R("github.com")]


def _compile(b, a, v, version="0.24.0"):
    plan = compile_harbor_direct(b, a, v, harbor_version=version)
    return plan, simulate_harbor_calls(plan, b, a, v)


def test_case_b_subset_a_v_equals_b() -> None:
    plan, calls = _compile(B_NARROW, A_WIDE, B_NARROW)
    assert plan["setup"] == {"allow": B_NARROW} and plan["grading"] == {"allow": B_NARROW}
    assert calls == ["advance:agent", "advance:grading"]


def test_case_b_superset_a_v_subset_a_restore_held() -> None:
    plan, calls = _compile(A_WIDE, B_NARROW, NONE)
    assert calls == ["advance:agent", "noop", "advance:grading"]


def test_case_a_equals_b_v_subset_a_no_setup() -> None:
    plan, calls = _compile(A_WIDE, A_WIDE, B_NARROW)
    assert plan["setup"] is None
    assert calls == ["advance:grading"]


def test_case_two_different_narrowings_refused() -> None:
    plan = compile_harbor_direct(B_NARROW, A_WIDE, [R("github.com")], harbor_version="0.24.0")
    with pytest.raises(ChutesRequestError) as info:
        simulate_harbor_calls(plan, B_NARROW, A_WIDE, [R("github.com")])
    assert info.value.error_code == "harbor_policy_unsupported"


def test_case_v_not_within_a_refused() -> None:
    with pytest.raises(ChutesRequestError) as info:
        compile_harbor_direct(NONE, B_NARROW, [R("evil.com")], harbor_version="0.24.0")
    assert info.value.details["reason"] == "grading_not_contained"


def test_case_public_everywhere_direct() -> None:
    star = [dict(PUBLIC_RULE)]
    plan, calls = _compile(star, star, star)
    assert plan == {
        "schema": plans.SCHEMA,
        "setup": None,
        "agent": {"allow": star},
        "grading": None,
    }
    assert calls == []


def test_case_public_with_explicit_allowlist() -> None:
    star = [dict(PUBLIC_RULE)]
    u = [R("pypi.org")]
    plan, _ = _compile(narrow(star, u), narrow(star, u), narrow(star, u))
    assert plan["agent"] == {"allow": u}


def test_case_other_harbor_version_has_no_setup() -> None:
    plan, calls = _compile(B_NARROW, A_WIDE, B_NARROW, version="0.23.1")
    assert plan["setup"] is None
    assert calls[0] == "noop"  # set(A) while already in agent (equal) is a recorded no-op


def test_narrower_request_is_never_noop() -> None:
    plan = compile_harbor_direct(NONE, A_WIDE, A_WIDE, harbor_version="0.24.0")
    runtime = PhaseRuntime(plan)
    assert runtime.phase == "setup"
    assert runtime.apply(A_WIDE) == "advance:agent"
    with pytest.raises(ChutesRequestError):
        runtime.apply(B_NARROW)


def test_harbor_0_25_makes_the_same_calls_so_its_setup_phase_stays() -> None:
    plan, calls = _compile(B_NARROW, A_WIDE, B_NARROW, version="0.25.0")
    assert plan["setup"] == {"allow": B_NARROW}
    assert calls == ["advance:agent", "advance:grading"]
    assert all(map(plans.follows_harbor_calls, ("0.24.0", "0.32.0", "0.32.1.dev1")))
    assert not any(map(plans.follows_harbor_calls, ("0.23.9", "0.33.0", "unknown")))


# ------------------------------------- Harbor 0.25: the agent sandbox of a separate verifier


@pytest.mark.parametrize(
    ("b", "a", "steps", "expected"),
    [
        (A_WIDE, A_WIDE, 1, (None, A_WIDE, None)),
        (NONE, A_WIDE, 1, (NONE, A_WIDE, NONE)),  # B within A: the restore advances to grading
        (A_WIDE, B_NARROW, 1, (A_WIDE, B_NARROW, None)),  # A within B: the restore is held
        (A_WIDE, B_NARROW, 3, (A_WIDE, B_NARROW, None)),
        (A_WIDE, A_WIDE, 3, (None, A_WIDE, None)),
    ],
    ids=["equal", "b-within-a", "a-within-b", "a-within-b-steps", "equal-steps"],
)
def test_agent_sandbox_compile(b, a, steps, expected) -> None:
    plan = plans.compile_harbor_agent(b, [a] * steps, harbor_version="0.25.0")
    assert plan == plans.make_plan(*expected)


def test_agent_sandbox_without_known_calls_starts_in_the_agent_phase() -> None:
    plan = plans.compile_harbor_agent(NONE, [A_WIDE], harbor_version="0.33.0")
    assert plan == plans.make_plan(None, A_WIDE, NONE)


@pytest.mark.parametrize(
    ("b", "agents", "reason"),
    [
        (NONE, [A_WIDE, A_WIDE], "wider than the baseline"),  # cannot return from B to A
        (A_WIDE, [A_WIDE, B_NARROW], "different rules"),
        (B_NARROW, [[R("github.com")]], "cannot be enforced"),  # two different narrowings
    ],
    ids=["b-within-a-steps", "steps-differ", "incomparable"],
)
def test_agent_sandbox_refusals(b, agents, reason) -> None:
    with pytest.raises(ChutesRequestError, match=reason) as info:
        plans.compile_harbor_agent(b, agents, harbor_version="0.25.0")
    assert info.value.error_code == "harbor_policy_unsupported"


def test_agent_sandbox_follows_harbors_own_policy_comparison() -> None:
    """Harbor calls set(A) only when its policies differ; equal rules under different policies
    (an explicit allowlist) are no-ops."""
    plan = plans.compile_harbor_agent(
        B_NARROW, [B_NARROW, B_NARROW], harbor_version="0.25.0", agent_differs=[True, True]
    )
    assert plan == plans.make_plan(None, B_NARROW, None)


# --------------------------------------------- Harbor 0.25: a separate verifier's grader


@pytest.mark.parametrize(
    ("vb", "v", "expected", "advance"),
    [
        (A_WIDE, A_WIDE, (None, A_WIDE, None), None),
        (A_WIDE, NONE, (None, A_WIDE, NONE), "advance:grading"),  # V within VB: grading = V
        (NONE, A_WIDE, (NONE, A_WIDE, None), "advance:agent"),  # VB within V: setup = VB
    ],
    ids=["equal", "v-within-vb", "vb-within-v"],
)
def test_grader_compile(vb, v, expected, advance) -> None:
    """The grader holds VB for the uploads and exactly V once Harbor sets it; a set(V) that
    never comes leaves it in VB, never in the wider V (no version gate: no candidate runs)."""
    plan = plans.compile_harbor_verifier(vb, v)
    assert plan == plans.make_plan(*expected)
    runtime = PhaseRuntime(plan)
    assert runtime.rules == vb
    if advance is not None:
        assert runtime.apply(v) == advance
        assert runtime.rules == v


def test_grader_compile_refuses_two_different_narrowings() -> None:
    with pytest.raises(ChutesRequestError) as info:
        plans.compile_harbor_verifier(B_NARROW, [R("github.com")])
    assert info.value.error_code == "harbor_policy_unsupported"


# ------------------------------------------------------------------------------- sync check


def test_one_byte_edit_of_copy_fails_sync_check(tmp_path: Path) -> None:
    owner = tmp_path / "sek8s"
    (owner / "src/chutes-sandbox-common/chutes_sandbox_common").mkdir(parents=True)
    (owner / "tests/fixtures").mkdir(parents=True)
    module = owner / "src/chutes-sandbox-common/chutes_sandbox_common/sandbox_egress_plan.py"
    module.write_bytes(b"# module\n")
    (owner / "tests/fixtures/sandbox_egress_plan_v1.json").write_bytes(b"{}\n")
    # The shared module and the runner corpus tree.
    (owner / "src/chutes-sandbox-common/chutes_sandbox_common/sandbox_session.py").write_bytes(
        b"# session\n"
    )
    (owner / "tests/fixtures/sandbox_runner_v1").mkdir(parents=True)
    (owner / "tests/fixtures/sandbox_runner_v1/intake_lines.jsonl").write_bytes(b"\n")
    # The v3 runner corpus tree.
    (owner / "tests/fixtures/sandbox_runner_v3/golden").mkdir(parents=True)
    (owner / "tests/fixtures/sandbox_runner_v3/golden/GR-08.json").write_bytes(b"{}\n")
    # The shared-VM member vectors.
    (owner / "tests/fixtures/sandbox_member_v1.json").write_bytes(b"{}\n")
    # Shared module revision 2: the shared OpenShell compiler and its vectors.
    (owner / "src/chutes-sandbox-common/chutes_sandbox_common/openshell_policy.py").write_bytes(
        b"# compiler\n"
    )
    (owner / "tests/fixtures/sandbox_openshell_compiler_v1.json").write_bytes(b"{}\n")
    # Shared module revision 4.1: the I7 vectors of the one-GPU Blackwell form.
    (owner / "tests/fixtures/sandbox_gpu_spt_v1.json").write_bytes(b"{}\n")
    repo = tmp_path / "repo"
    (repo / "src/chutes_sandboxes").mkdir(parents=True)
    (repo / "runners/chutes_sandboxes_runner").mkdir(parents=True)
    (repo / "tests/fixtures/shared").mkdir(parents=True)
    tool = [sys.executable, str(REPO_ROOT / "tools/sync_shared.py")]
    base = ["--sek8s", str(owner), "--repo-root", str(repo)]
    # Missing copy fails (never skips).
    assert subprocess.run(tool + ["--check", *base], capture_output=True).returncode == 1
    assert subprocess.run(tool + ["--sync", *base], capture_output=True).returncode == 0
    assert subprocess.run(tool + ["--check", *base], capture_output=True).returncode == 0
    copy = repo / "src/chutes_sandboxes/egress_plan.py"
    copy.write_bytes(b"# modulf\n")
    assert subprocess.run(tool + ["--check", *base], capture_output=True).returncode == 1
    shutil.rmtree(owner / "tests")
    assert subprocess.run(tool + ["--check", *base], capture_output=True).returncode == 1


# ------------------------------------------------------------------------ the grader plan of a task

# A task's ``grading_network`` object; the grader plan's one phase is its hosts.
NETWORK = [R("httpbin.org", (80, 443)), R("www.google.com", (443,))]
OBJECT = {"label": "online_grading", "hosts": NETWORK, "reason": "the tests call httpbin.org"}


def _object(**changes) -> dict:
    return {**OBJECT, **changes}


def test_a_task_without_a_grading_network_has_the_none_plan_as_before() -> None:
    """No ``grading_network`` gives the ``none`` plan, the bytes the hosted grader had
    (``hosted_plan``'s grader plan); the generator's evidence-key digest is unchanged."""
    before = hosted_plan("harbor", "grader", "patch_transfer", [R("pypi.org")])
    assert plans.grader_plan({"task_id": "t"}) == before == plans.NONE_PLAN
    assert plans.plan_sha256(plans.grader_plan({})) == plans.plan_sha256(before)


def test_a_task_with_a_grading_network_has_one_agent_phase_of_exactly_its_hosts() -> None:
    plan = plans.grader_plan({plans.GRADING_NETWORK: OBJECT})
    assert plan == {
        "schema": plans.SCHEMA,
        "setup": None,
        "agent": {"allow": NETWORK},
        "grading": None,
    }
    assert validate(plan) == plan and plans.first_phase(plan) == "agent"
    assert not plans.can_advance(plan, "agent", "grading")  # the grader never advances
    assert plans.match(plan, "agent", "httpbin.org", 80)
    assert not plans.match(plan, "agent", "pypi.org", 443)
    assert plans.grading_network_of(plan) == NETWORK
    assert plans.grading_network_of(plans.NONE_PLAN) is None
    for bad in ({}, {"hosts": []}, "x", [R("httpbin.org")]):
        with pytest.raises(ValueError, match="names no hosts"):
            plans.grader_plan({plans.GRADING_NETWORK: bad})


def test_line_2s_grading_phase_plan_is_refused_by_the_shared_validator() -> None:
    """``make_plan([], [], hosts)`` (hosts in the grading phase only) is
    refused (``grading_not_contained``), so the grader plan's one phase is the agent's."""
    with pytest.raises(ChutesRequestError) as caught:
        validate(plans.make_plan([], [], NETWORK))
    assert caught.value.details["reason"] == "grading_not_contained"


def test_a_grading_network_object_is_exactly_label_hosts_and_reason() -> None:
    assert plans.grading_network_problem(OBJECT) is None
    assert plans.grading_network_problem(_object(reason="r" * 256)) is None
    for value, needle in (
        (NETWORK, "exactly {label, hosts, reason}"),
        ({k: v for k, v in OBJECT.items() if k != "reason"}, "exactly {label, hosts, reason}"),
        ({**OBJECT, "extra": 1}, "exactly {label, hosts, reason}"),
        (_object(label="online"), "label is 'online_grading'"),
        (_object(reason=""), "reason is 1 to 256 characters"),
        (_object(reason="r" * 257), "reason is 1 to 256 characters"),
        (_object(reason=None), "reason is 1 to 256 characters"),
        (_object(hosts=[]), "1 to 16 rules"),
    ):
        assert needle in (plans.grading_network_problem(value) or ""), value


@pytest.mark.parametrize(
    ("rules", "needle"),
    [
        ([], "1 to 16 rules"),
        ({"host": "httpbin.org", "ports": [443]}, "1 to 16 rules"),
        ([R(f"h{n:02d}.example.com", (443,)) for n in range(17)], "1 to 16 rules"),
        ([R("*.example.com")], "an exact host name only"),
        ([{"host": "*", "ports": [443]}], "an exact host name only"),
        ([R("10.0.0.1")], "not_hostname"),
        ([R("localhost")], "an exact host name only"),
        ([R("Httpbin.org")], "an exact host name only"),
        ([R("-a.example.com")], "an exact host name only"),
        ([{"host": "httpbin.org"}], "exactly {host, ports}"),
        ([{"host": "httpbin.org", "ports": [443], "path": "/"}], "exactly {host, ports}"),
        ([R("httpbin.org", ())], "ports are 1 to 4"),
        ([R("httpbin.org", (80, 443, 8080, 8443, 9000))], "ports are 1 to 4"),
        ([R("httpbin.org", (443, 80))], "ports are 1 to 4"),
        ([R("httpbin.org", (443, 443))], "ports are 1 to 4"),
        ([R("httpbin.org", (0,))], "ports are 1 to 4"),
        ([{"host": "httpbin.org", "ports": [True]}], "ports are 1 to 4"),
        ([R("httpbin.org"), R("httpbin.org", (443,))], "names a host twice"),
        ([R("www.google.com"), R("httpbin.org")], "canonical order"),
    ],
    ids=[
        "empty",
        "not-a-list",
        "17-rules",
        "suffix-rule",
        "star",
        "ip-literal",
        "one-label",
        "upper-case",
        "leading-hyphen",
        "default-ports",
        "unknown-key",
        "no-ports",
        "5-ports",
        "ports-descending",
        "port-twice",
        "port-0",
        "port-bool",
        "host-twice",
        "unsorted",
    ],
)
def test_a_grading_networks_hosts_are_1_to_16_exact_hosts_with_explicit_ports(rules, needle):
    assert needle in (plans.grading_hosts_problem(rules) or ""), rules
    assert needle in (plans.grading_network_problem(_object(hosts=rules)) or ""), rules
    if rules == []:
        return  # an agent phase of no rule is the none plan itself (offline grading)
    plan = plans.make_plan(None, rules, None) if isinstance(rules, list) else rules
    with pytest.raises(ChutesRequestError) as caught:
        plans.grading_network_of(plan)
    assert caught.value.error_code == "egress_policy_invalid"
    assert caught.value.details["reason"] == plans.GRADER_PLAN_REFUSED


def test_a_grading_network_takes_16_rules_of_up_to_4_ports() -> None:
    sixteen = [R(f"h{n:02d}.example.com", (443,)) for n in range(16)]
    assert plans.grading_hosts_problem(sixteen) is None
    assert plans.grading_hosts_problem([R("httpbin.org", (80, 443, 8080, 8443))]) is None


def test_a_grading_network_never_names_a_platform_endpoint() -> None:
    assert "platform_endpoint" in (plans.grading_hosts_problem([R(_platform_fqdn())]) or "")


@pytest.mark.parametrize(
    "plan",
    [
        None,
        "none",
        hosted_plan("harbor", "agent", "patch_transfer", [R("httpbin.org")]),
        plans.make_plan([], NETWORK, None),
        plans.make_plan(None, NETWORK, NETWORK),
        plans.make_plan(None, NETWORK, []),
        {**plans.grader_plan({plans.GRADING_NETWORK: OBJECT}), "extra": 1},
        {**plans.NONE_PLAN, "agent": {"allow": [], "relay": {}}},
        {**plans.NONE_PLAN, "schema": "chutes.sandbox-egress-plan.v2"},
    ],
    ids=[
        "null",
        "shorthand",
        "agent-plan",
        "setup-phase",
        "grading-phase",
        "empty-grading-phase",
        "extra-key",
        "relay",
        "plan-v2",
    ],
)
def test_the_runner_refuses_a_grader_plan_of_any_other_shape(plan) -> None:
    """A plan that is neither the ``none`` plan nor one agent phase of the task's hosts is
    refused before any create."""
    with pytest.raises(ChutesRequestError) as caught:
        plans.grading_network_of(plan)
    assert caught.value.error_code == "egress_policy_invalid"


def test_the_grader_plan_is_not_held_to_the_run_allowlist() -> None:
    """The run's allowlist is the agent's network. A grading network outside it (a
    SWE-bench set's R is []) is the grader's plan as given; ``check_within_run`` would refuse it."""
    plan = plans.grader_plan({plans.GRADING_NETWORK: OBJECT})
    assert plans.grading_network_of(plan) == NETWORK
    with pytest.raises(ChutesRequestError, match="outside the run allowlist"):
        plans.check_within_run(plan, [])


@pytest.mark.parametrize(
    "agent",
    [{"allow": [], "extra": 1}, {"allow": NETWORK, "extra": 1}, {}],
    ids=["none-extra-key", "network-extra-key", "no-allow"],
)
def test_the_shape_check_alone_refuses_an_agent_phase_with_another_key(agent) -> None:
    """An agent phase that is not exactly ``{allow}`` is refused by the shape
    check itself (``grader_plan_shape``), before the shared validator sees it."""
    plan = {"schema": plans.SCHEMA, "setup": None, "agent": agent, "grading": None}
    with pytest.raises(ChutesRequestError) as caught:
        plans.grading_network_of(plan)
    assert caught.value.details["reason"] == plans.GRADER_PLAN_REFUSED


# The hosts that can serve a task project's own later source.


# sha256 of the names joined by newlines: chutes-api's ``tasklist.SOURCE_SERVING_HOSTS`` test pins the
# same one, so a name added on one side only fails there or here.
SOURCE_HOSTS_SHA256 = "94f753efb386f9ecfaddf206a707efaeb52fdc906362001537926f4913d06910"


def test_the_source_serving_hosts_are_the_contracts() -> None:
    """One constant, equal to chutes-api's: code hosts, package registries, distributions,
    documentation sites that publish their projects' modules, and archives of these. Exact lower-case
    names, none below another."""
    names = plans.SOURCE_SERVING_HOSTS
    assert hashlib.sha256("\n".join(names).encode()).hexdigest() == SOURCE_HOSTS_SHA256
    assert len(set(names)) == len(names) == 37
    for name in names:
        assert plans.GRADING_HOST.fullmatch(name)
        assert not any(name.endswith(f".{other}") for other in names)
    assert plans.INELIGIBLE_SOURCE_SERVING == "grading_host_can_serve_source"


@pytest.mark.parametrize(
    "host",
    [
        "github.com",
        "raw.githubusercontent.com",
        "codeload.github.com",
        "files.pythonhosted.org",
        "pypi.org",
        "registry.npmjs.org",
        "packages.nodebb.org",
        "a.b.matplotlib.org",
        "sphinx-doc.org",
        "www.sphinx-doc.org",
        "proxy.golang.org",
        "repo.maven.apache.org",
        "docs.rs",
    ],
)
def test_a_name_stands_for_every_host_below_it(host) -> None:
    assert plans.serves_source(host) and plans.source_serving_hosts([R(host, (443,))]) == [host]


@pytest.mark.parametrize(
    "host",
    [
        "notgithub.com",
        "github.com.example.org",
        "pypi.org.untrusted.example",
        "nodebb.org",
        "apache.org",
        "org",
        "www.google.com",
        "www.python.org",
        "www.w3.org",
        "postman-echo.com",
        "GitHub.com",
        "github.com.",
        "",
        None,
        5,
    ],
)
def test_only_whole_labels_match(host) -> None:
    assert not plans.serves_source(host)


def test_source_serving_hosts_names_exactly_those_among_the_rules() -> None:
    """The rules' own names, sorted, each once; a plan's rules of every phase (``plan_rules``);
    anything that is not a rule list names none."""
    rules = [
        R("registry.npmjs.org", (443,)),
        R("httpbin.org", (80, 443)),
        R("raw.githubusercontent.com", (443,)),
    ]
    assert plans.source_serving_hosts(rules) == ["raw.githubusercontent.com", "registry.npmjs.org"]
    assert plans.source_serving_hosts(NETWORK) == []
    assert plans.source_serving_hosts([R("packages.nodebb.org", (443,))] * 2) == [
        "packages.nodebb.org"
    ]
    assert plans.source_serving_hosts(None) == []
    assert plans.source_serving_hosts([{"host": ["unhashable"]}, "x"]) == []
    plan = {"schema": plans.SCHEMA, "setup": None, "agent": {"allow": rules}, "grading": None}
    assert plans.plan_rules(plan) == rules
    assert plans.source_serving_hosts(plans.plan_rules(plan)) == [
        "raw.githubusercontent.com",
        "registry.npmjs.org",
    ]
    assert plans.plan_rules(plans.NONE_PLAN) == []
    assert plans.plan_rules("not a plan") == []
