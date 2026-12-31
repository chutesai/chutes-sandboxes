"""Egress plans and harness mappings (SL-12).

All plans are checked with the shared module copy (``egress_plan``). SL-12 refusal reasons
surface as ``ChutesRequestError`` ``egress_policy_invalid`` with the same reason and path.

**Platform endpoints are configuration** (SL-12). The package
carries no stack's document. A caller supplies one with ``set_platform_endpoints(<path>)`` or
``CHUTES_SANDBOX_PLATFORM_ENDPOINTS=<path>`` (the setter wins); it is validated by the shared
``validate_platform_endpoints``, unchanged (non-empty, sorted, strict). Without one the local
check uses the raw document ``{schema, names: [], cidrs: []}``, which is never passed to that
validator: it names no platform endpoint, and the API's create-time check against its own document
decides. Like the capacity wait, the setting sits outside ``runtime.configure()``.
"""

from __future__ import annotations

import copy
import json
import os
import re
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from chutes_sandboxes import egress_plan as ep
from chutes_sandboxes.errors import ChutesRequestError

Rule = dict[str, Any]
Plan = dict[str, Any]

SCHEMA = ep.PLAN_SCHEMA
PHASES = ep.PHASES
PlanError = ep.EgressPlanError
PLATFORM_ENDPOINTS_ENV = "CHUTES_SANDBOX_PLATFORM_ENDPOINTS"
NONE_PLAN = ep.expand_shorthand(ep.SHORTHAND_NONE)
rules_within = ep.rules_within

MAPPED_PORTS = [80, 443]  # SL-12 harness mappings
PUBLIC_RULE: Rule = {"host": "*", "ports": [80, 443]}
EGRESS_ENV = "CHUTES_SANDBOX_EGRESS"
HOST_ROUTES_ENV = "CHUTES_SANDBOX_HOST_ROUTES"
ROUTE_PORT = 443  # a host route is an https URL on 443
# The first and the last Harbor release whose network-policy calls the direct-mode compile follows,
# so that a setup phase is safe: all between make the same calls (hb:trial/trial.py
# ``_run_agent_phase``, ``_run_shared_verifier``). Any other version compiles without one. The last
# moves with envs/harbor-current.
HARBOR_CALLS = ((0, 24), (0, 32))


def follows_harbor_calls(version: str) -> bool:
    try:
        minor = tuple(int(part) for part in version.split(".")[:2])
    except ValueError:
        return False
    return HARBOR_CALLS[0] <= minor <= HARBOR_CALLS[1]


_PLATFORM_LOCK = threading.Lock()
_PLATFORM: dict[str, Any] | None = None  # set_platform_endpoints' validated document


class PlatformEndpointsError(ValueError):
    """A configured platform-endpoints document is missing, unreadable or invalid."""


def unconfigured_platform_endpoints() -> dict[str, Any]:
    """The raw fallback: no platform endpoint is named locally (never validated; the API
    decides)."""
    return {"schema": ep.PLATFORM_ENDPOINTS_SCHEMA, "names": [], "cidrs": []}


def load_platform_endpoints(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read a ``chutes.sandbox-platform-endpoints.v1`` document and validate it with the shared
    validator (an empty name or CIDR list is refused)."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PlatformEndpointsError(
            f"platform endpoints {str(path)!r}: {type(exc).__name__}"
        ) from None
    try:
        return ep.validate_platform_endpoints(document)
    except ValueError as exc:
        raise PlatformEndpointsError(f"platform endpoints {str(path)!r}: {exc}") from None


def set_platform_endpoints(path: str | os.PathLike[str] | None) -> dict[str, Any] | None:
    """Install the process's platform-endpoints document from ``path`` (``None`` clears it).
    Returns the validated document; raises ``PlatformEndpointsError``."""
    global _PLATFORM
    document = None if path is None else load_platform_endpoints(path)
    with _PLATFORM_LOCK:
        _PLATFORM = document
    return copy.deepcopy(document)


def platform_endpoints(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """The document the local checks use: the setter's, else ``CHUTES_SANDBOX_PLATFORM_
    ENDPOINTS`` (read and validated on each call), else the raw unconfigured value."""
    with _PLATFORM_LOCK:
        document = _PLATFORM
    if document is not None:
        return copy.deepcopy(document)
    source: Mapping[str, str] = os.environ if environ is None else environ
    path = source.get(PLATFORM_ENDPOINTS_ENV)
    if path:
        return load_platform_endpoints(path)
    return unconfigured_platform_endpoints()


# Each reason a plan is refused with (``egress_plan.REFUSAL_REASONS``, and the adapters' own
# ``block``), as the words that follow the entry it is about.
REFUSAL_TEXTS = {
    "not_hostname": "is not a host name: write a name such as pypi.org, or *.pypi.org for its "
    "subdomains (no IP address, and no * inside a name)",
    "port": f"needs ports from 1 to 65535, at most {ep.MAX_PORTS_PER_RULE} for one host and each "
    "listed once",
    "too_many_rules": f"has too many hosts: at most {ep.MAX_RULES_PER_PHASE} in one phase, each "
    "listed once; *.example.org covers every subdomain of example.org",
    "platform_endpoint": "is an address of the sandbox service itself, which a sandbox cannot "
    "reach: leave it out",
    "grading_not_contained": "is outside the agent phase's hosts: list the host there as well",
    "unknown_field": "has a missing field, an unknown field or a value of the wrong type",
    "block": "is not supported: list the hosts to allow instead",
}


def refusal_text(reason: Any, path: Any, host: str | None = None) -> str:
    """A refused egress plan in one sentence: the entry (``allow[1]``), the host written there
    when it is known, and what is wrong with it."""
    where = str(path or "the network allowlist") + (f" ({host!r})" if host else "")
    return f"{where} {REFUSAL_TEXTS.get(str(reason), f'is refused ({reason})')}"


def _request_error(exc: ep.EgressPlanError, host: str | None = None) -> ChutesRequestError:
    return ChutesRequestError(
        "egress_policy_invalid",
        refusal_text(exc.reason, exc.path, host),
        details={"reason": exc.reason, "path": exc.path},
    )


def validate(plan: Any) -> Plan:
    """Validate with the shared module; refusals become ``ChutesRequestError``."""
    try:
        return ep.validate_plan(ep.expand_shorthand(copy.deepcopy(plan)), platform_endpoints())
    except ep.EgressPlanError as exc:
        raise _request_error(exc) from None


def validate_rule(rule: Rule, path: str = "$", platform: Mapping[str, Any] | None = None) -> None:
    """Check one rule with the shared validator (grammar, ports, platform endpoints), against
    ``platform`` or, by default, the configured document."""
    probe = {"schema": SCHEMA, "setup": None, "agent": {"allow": [rule]}, "grading": None}
    try:
        ep.validate_plan(probe, platform if platform is not None else platform_endpoints())
    except ep.EgressPlanError as exc:
        raise ep.EgressPlanError(exc.reason, path, str(exc)) from None


def plan_sha256(plan: Any) -> str:
    return ep.plan_sha256(ep.expand_shorthand(plan))


def plan_is_public(plan: Any) -> bool:
    return ep.plan_is_public(ep.expand_shorthand(plan))


def first_phase(plan: Any) -> str:
    return ep.first_phase(ep.expand_shorthand(plan))


def can_advance(plan: Any, current: str, to: str) -> bool:
    return ep.allowed_advance(ep.expand_shorthand(plan), current, to)


def match(plan: Any, phase: str, name: str, port: int) -> bool:
    rule_index, _ = ep.match(ep.expand_shorthand(plan), phase, name, port, platform_endpoints())
    return rule_index is not None


def make_plan(setup: list[Rule] | None, agent: list[Rule], grading: list[Rule] | None) -> Plan:
    return {
        "schema": SCHEMA,
        "setup": None if setup is None else {"allow": copy.deepcopy(setup)},
        "agent": {"allow": copy.deepcopy(agent)},
        "grading": None if grading is None else {"allow": copy.deepcopy(grading)},
    }


def _dedupe(rules: list[Rule]) -> list[Rule]:
    """One rule per host, in first-seen order, with the union of the declared ports
    (``http://x`` and ``https://x`` keep both 80 and 443). The shared validator still bounds
    the port count per rule."""
    out: list[Rule] = []
    by_host: dict[str, Rule] = {}
    for rule in rules:
        existing = by_host.get(rule["host"])
        if existing is None:
            merged = dict(rule)
            if "ports" in rule:
                merged["ports"] = list(rule["ports"])
            by_host[rule["host"]] = merged
            out.append(merged)
            continue
        for port in rule.get("ports", ep.DEFAULT_PORTS):
            ports = existing.setdefault("ports", list(ep.DEFAULT_PORTS))
            if port not in ports:
                ports.append(port)
    return out


def _host_rule(host: str, ports: Sequence[int] | None = None, path: str = "$") -> Rule:
    """One mapped rule, checked where it came from (``path`` names the caller's entry, so a
    refusal reports the rule's own path)."""
    host = host.strip().lower().rstrip(".")
    rule = {"host": host, "ports": list(ports) if ports else list(MAPPED_PORTS)}
    try:
        validate_rule(rule, path)
    except ep.EgressPlanError as exc:
        raise _request_error(exc, host) from None
    return rule


# ---------------------------------------------------------------- harness mappings (direct mode)


def harbor_rules(network_mode: str, allowed_hosts: Sequence[str] | None) -> list[Rule]:
    """Map a Harbor ``NetworkPolicy``: ``no-network`` -> ``[]``; ``public`` -> one ``*`` rule
    (``public_egress``); ``allowlist`` -> one rule per host or ``*.suffix`` with [80, 443]."""
    mode = str(getattr(network_mode, "value", network_mode))
    if mode == "no-network":
        return []
    if mode == "public":
        return [dict(PUBLIC_RULE)]
    if mode == "allowlist":
        return _dedupe(
            [_host_rule(h, path=f"allowed_hosts[{i}]") for i, h in enumerate(allowed_hosts or [])]
        )
    raise ChutesRequestError("harbor_policy_unsupported", f"unknown network mode {mode!r}")


def _verifiers_entry(entry: str, path: str = "allow") -> list[Rule]:
    """One verifiers allow entry (a host, ``*.suffix``, scheme or port) as rules; every refusal
    names ``path``, the caller's entry (``allow[i]``, ``grading_allow[i]``)."""
    value = entry.strip().lower().rstrip("/")
    if value == "*":
        return [dict(PUBLIC_RULE)]
    try:
        parsed = urlsplit(value if "://" in value else f"//{value}")
        port = parsed.port
    except ValueError:
        raise ChutesRequestError(
            "egress_policy_invalid",
            f"{path}: unparseable entry; write a host name such as pypi.org",
            details={"reason": "not_hostname", "path": path},
        ) from None
    host = (parsed.hostname or "").rstrip(".")
    if parsed.path or parsed.query or parsed.fragment:
        raise ChutesRequestError(
            "egress_policy_invalid",
            f"{path}: the entry carries a path; allow the whole host, {host!r}",
            details={"reason": "not_hostname", "path": path},
        )
    if port is not None:
        ports: list[int] | None = [port]
    elif parsed.scheme == "https":
        ports = [443]
    elif parsed.scheme == "http":
        ports = [80]
    elif parsed.scheme:
        raise ChutesRequestError(
            "egress_policy_invalid",
            f"{path}: unsupported scheme; write the host name alone",
            details={"reason": "not_hostname", "path": path},
        )
    else:
        ports = None
    if host.startswith("*."):
        # verifiers' `*.x` also matches the apex; SL-12's does not.
        return [_host_rule(host, ports, path), _host_rule(host[2:], ports, path)]
    return [_host_rule(host, ports, path)]


def verifiers_rules(allow: Sequence[str], block: Sequence[str]) -> list[Rule]:
    """Map verifiers' normalised ``NetworkPolicyConfig``."""
    allow, block = list(allow), list(block)
    if not allow and block == ["*"]:
        return []
    if block:
        raise ChutesRequestError(
            "egress_policy_invalid",
            "block lists are not supported (allowlist only, D5)",
            details={"reason": "block", "path": "block"},
        )
    if allow == ["*"]:
        return [dict(PUBLIC_RULE)]
    rules: list[Rule] = []
    for index, entry in enumerate(allow):
        rules.extend(_verifiers_entry(entry, f"allow[{index}]"))
    return _dedupe(rules)


def parse_egress_env(value: str | None) -> list[Rule] | None:
    """``CHUTES_SANDBOX_EGRESS``: ``none`` or comma-separated hosts / ``*.suffix`` ([80, 443])."""
    if value is None:
        return None
    value = value.strip()
    if value == "":
        return None
    if value.lower() == "none":
        return []
    items = [item for item in value.split(",") if item.strip()]
    rules = [_host_rule(item, path=f"{EGRESS_ENV}[{i}]") for i, item in enumerate(items)]
    if any(rule["host"] == "*" for rule in rules):
        raise ChutesRequestError("egress_not_narrowed", f"{EGRESS_ENV} may not contain '*'")
    return _dedupe(rules)


def egress_from_environ(environ: Mapping[str, str] | None = None) -> list[Rule] | None:
    source: Mapping[str, str] = os.environ if environ is None else environ
    return parse_egress_env(source.get(EGRESS_ENV))


def parse_host_routes(value: str | None) -> list[str]:
    """``CHUTES_SANDBOX_HOST_ROUTES``: a comma-separated list of hosts or ``*.suffix`` entries."""
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def host_route_rules(routes: Sequence[str]) -> list[Rule]:
    """``ChutesConfig.host_routes``: one port-443 rule per exact host or ``*.suffix``
    entry, for the agent phase only. SL-12 matching: a suffix never covers its apex. Never
    ``*``."""
    rules: list[Rule] = []
    for index, entry in enumerate(routes):
        path = f"host_routes[{index}]"
        if entry.strip().rstrip(".") == "*":
            raise ChutesRequestError(
                "egress_policy_invalid",
                "host_routes may not contain '*': name the route's host or *.suffix",
                details={"reason": "not_hostname", "path": path},
            )
        rules.append(_host_rule(entry, [ROUTE_PORT], path))
    return rules


def grading_rules(entries: Sequence[str], agent: list[Rule]) -> list[Rule]:
    """``ChutesConfig.grading_allow``: entries as in ``allow`` (a host, ``*.suffix``,
    scheme or port), for the grading phase only. Never ``*``, and each within ``agent``, the
    agent phase's rules: egress never widens once the agent may have run, so a grading
    phase can only keep or narrow what the agent phase declared (``grading_not_contained``)."""
    rules: list[Rule] = []
    for index, entry in enumerate(entries):
        path = f"grading_allow[{index}]"
        mapped = _verifiers_entry(entry, path)
        if any(rule["host"] == "*" for rule in mapped):
            raise ChutesRequestError(
                "egress_policy_invalid",
                "grading_allow may not contain '*': name each host the grading reaches",
                details={"reason": "not_hostname", "path": path},
            )
        if not ep.rules_within(mapped, agent):
            raise ChutesRequestError(
                "egress_policy_invalid",
                f"{path} {entry!r} is outside the agent phase's allowlist (allow and "
                "host_routes): egress never widens once the agent may have run, so declare it "
                "in allow too, or grade in a separate sandbox",
                details={"reason": "grading_not_contained", "path": path},
            )
        rules.extend(mapped)
    return _dedupe(rules)


def with_rules(rules: list[Rule], extra: list[Rule]) -> list[Rule]:
    """``rules`` then ``extra``, one rule per host (the union of the ports)."""
    return _dedupe([*rules, *extra])


def narrow(rules: list[Rule], allowlist: list[Rule] | None) -> list[Rule]:
    """Apply an explicit allowlist: it replaces a ``*`` rule and refuses a concrete rule
    outside it (``egress_not_narrowed``). It never widens."""
    if allowlist is None:
        return copy.deepcopy(rules)
    if any(rule["host"] == "*" for rule in rules):
        return copy.deepcopy(allowlist)
    for rule in rules:
        if not ep.rules_within([rule], allowlist):
            raise ChutesRequestError(
                "egress_not_narrowed",
                f"rule {rule['host']!r} lies outside the explicit allowlist",
            )
    return copy.deepcopy(rules)


# ------------------------------------------------------------------------------- hosted plans


# The grading mode ``catalog.SEPARATE_VERIFIER`` names (catalog imports this module, so the value
# is repeated here; a test holds the two equal).
SEPARATE_VERIFIER = "separate_verifier"


def hosted_plan(harness: str, role: str, grading_mode: str, run_allow: list[Rule]) -> Plan:
    """The runner's plans. ``run_allow`` is
    ``spec.egress.allow``. Harbor's setup needs no egress.

    Harbor's separate verifier (``separate_verifier``): the agent
    ``{setup: [], agent: R, grading: []}`` (nothing while Harbor collects the artifacts, as patch
    transfer's agent); the grader ``compile_harbor_verifier([], R)``: ``{setup: [], agent: R,
    grading: null}`` (nothing while the artifacts are uploaded, then the test run on R, the set's
    grading hosts as for TB 2/2.1's shared grading), and the ``none`` plan for an empty R. A
    grading phase must lie within its agent phase, so the grader's test run is its agent phase."""
    r = copy.deepcopy(run_allow)
    if harness == "harbor" and role == "agent" and grading_mode == "shared":
        plan = make_plan([], r, r)
    elif harness == "harbor" and role == "agent" and grading_mode == "patch_transfer":
        plan = make_plan([], r, [])
    elif harness == "harbor" and role == "grader" and grading_mode == "patch_transfer":
        plan = copy.deepcopy(NONE_PLAN)
    elif harness == "harbor" and role == "agent" and grading_mode == SEPARATE_VERIFIER:
        plan = make_plan([], r, [])
    elif harness == "harbor" and role == "grader" and grading_mode == SEPARATE_VERIFIER:
        plan = compile_harbor_verifier([], r)
    else:
        raise ChutesRequestError(
            "harness_unsupported", f"no hosted plan for {harness}/{role}/{grading_mode}"
        )
    check_within_run(plan, run_allow)
    return plan


def check_within_run(plan: Plan, run_allow: list[Rule]) -> None:
    """Every hosted plan passes the validator and every phase lies within ``R``."""
    plan = validate(plan)
    for name in ep.PHASES:
        phase = plan.get(name)
        if phase is not None and not ep.rules_within(phase["allow"], run_allow):
            raise ChutesRequestError(
                "egress_policy_invalid",
                f"{name} lies outside the run allowlist",
                details={"reason": "outside_run_allowlist", "path": f"$.{name}"},
            )


# ------------------------------------------------------------------ the grader plan of a task

# A patch-transfer task's online grading: the signed task list's
# optional task key ``grading_network``, ``{label: "online_grading", hosts: [{host, ports}],
# reason}``: the exact hosts its tests call while they grade, and the disclosure text. Its grader
# reaches exactly those hosts; every other grader has the ``none`` plan. The names are
# provisional: each is this one constant.
GRADING_NETWORK = "grading_network"
ONLINE_GRADING = "online_grading"
GRADING_NETWORK_KEYS = frozenset({"label", "hosts", "reason"})
GRADING_NETWORK_MAX_RULES = 16
GRADING_NETWORK_MAX_PORTS = 4
GRADING_NETWORK_MAX_REASON = 256
# An exact DNS name: no ``*`` or ``*.suffix``; the shared validator also refuses
# an IP literal and a platform endpoint.
GRADING_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
# Why the runner refuses a run spec's grader plan (``grading_network_of``).
GRADER_PLAN_REFUSED = "grader_plan_shape"
# The leaderboard-eligibility exception: hosts that can serve a task project's own later
# source. Egress rules are host and port only, so a grader that reaches one, while it runs the
# agent's patch, could fetch the fix: such a trial or task is listed and runs, but is not
# leaderboard-eligible. Each name stands for itself and every host below it (``serves_source``). One
# constant, equal to chutes-api's. A project's documentation site counts when it publishes the
# project's modules (matplotlib.org each release's, www.sphinx-doc.org the current ones).
SOURCE_SERVING_HOSTS = (
    # code hosts, and what serves their files and project pages
    "bitbucket.org",
    "codeberg.org",
    "docs.rs",
    "github.com",
    "github.io",
    "githubusercontent.com",
    "gitlab.com",
    "gitlab.io",
    "googlesource.com",
    "sourceforge.net",
    # package registries and their mirrors
    "anaconda.org",
    "crates.io",
    "golang.org",
    "jsdelivr.net",
    "maven.apache.org",
    "maven.org",
    "npmjs.com",
    "npmjs.org",
    "nuget.org",
    "packages.nodebb.org",
    "packagist.org",
    "pypi.org",
    "pythonhosted.org",
    "rubygems.org",
    "unpkg.com",
    "yarnpkg.com",
    # distributions, whose source and binary packages carry the projects' code
    "debian.org",
    "launchpad.net",
    "launchpadcontent.net",
    "ubuntu.com",
    # documentation sites that publish the documented modules
    "matplotlib.org",
    "readthedocs.io",
    "readthedocs.org",
    "sphinx-doc.org",
    # archives and dataset hosts that keep copies of the above, or of the benchmark itself
    "archive.org",
    "huggingface.co",
    "softwareheritage.org",
)
INELIGIBLE_SOURCE_SERVING = "grading_host_can_serve_source"


def plan_rules(plan: Any) -> list[Rule]:
    """Every rule of every phase of ``plan``, each once, in plan order (``[]`` for anything that
    is not a plan)."""
    rules: list[Rule] = []
    for phase in ep.PHASES:
        value = plan.get(phase) if isinstance(plan, Mapping) else None
        allow = value.get("allow") if isinstance(value, Mapping) else None
        for rule in allow if isinstance(allow, list) else []:
            if rule not in rules:
                rules.append(rule)
    return rules


def serves_source(host: Any) -> bool:
    """Whether a rule's host is one of ``SOURCE_SERVING_HOSTS`` or below one, by whole labels:
    ``codeload.github.com`` is below ``github.com``, ``notgithub.com`` is not."""
    if not isinstance(host, str):
        return False
    return any(host == name or host.endswith(f".{name}") for name in SOURCE_SERVING_HOSTS)


def source_serving_hosts(rules: Any) -> list[str]:
    """The hosts among ``rules`` (egress rules, or a grading network's ``hosts``) that can serve a
    task project's own later source (``serves_source``), sorted; ``[]`` for none."""
    listed = rules if isinstance(rules, list) else []
    hosts = [rule.get("host") for rule in listed if isinstance(rule, Mapping)]
    return sorted({str(host) for host in hosts if serves_source(host)})


def grading_hosts_problem(rules: Any, platform: Mapping[str, Any] | None = None) -> str | None:
    """Why ``rules`` are not a grading network's ``hosts``, or None: 1 to 16 rules, each exactly
    ``{host, ports}`` with an exact DNS name (``GRADING_HOST``, at most 255 characters) and
    explicit ports (1 to 4 distinct integers in 1..65535, ascending), each accepted by the shared
    rule validator (against ``platform``, by default the configured document), no host twice, in
    canonical order (sorted by host). An empty list is refused: absence is the one form of offline
    grading."""
    path = f"{GRADING_NETWORK}.hosts"
    if not isinstance(rules, list) or not 1 <= len(rules) <= GRADING_NETWORK_MAX_RULES:
        return f"{path} is a list of 1 to {GRADING_NETWORK_MAX_RULES} rules"
    for index, rule in enumerate(rules):
        where = f"{path}[{index}]"
        if not isinstance(rule, Mapping) or set(rule) != {"host", "ports"}:
            return f"{where} is exactly {{host, ports}}"
        host, ports = rule["host"], rule["ports"]
        if not isinstance(host, str) or len(host) > 255 or not GRADING_HOST.fullmatch(host):
            return f"{where}: an exact host name only (no *, *.suffix or IP address)"
        if (
            not isinstance(ports, list)
            or not 1 <= len(ports) <= GRADING_NETWORK_MAX_PORTS
            or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
            or ports != sorted(set(ports))
        ):
            return (
                f"{where}: ports are 1 to {GRADING_NETWORK_MAX_PORTS} distinct ports in "
                "1..65535, ascending"
            )
        try:
            validate_rule(dict(rule), where, platform)
        except PlanError as exc:
            return f"{where}: {exc.reason}"
    hosts = [rule["host"] for rule in rules]
    if len(set(hosts)) != len(hosts):
        return f"{path} names a host twice"
    if hosts != sorted(hosts):
        return f"{path} is not in canonical order (by host)"
    return None


def grading_network_problem(value: Any, platform: Mapping[str, Any] | None = None) -> str | None:
    """Why ``value`` is not a task's ``grading_network``, or None: exactly ``{label, hosts,
    reason}``, ``label`` ``"online_grading"``, ``hosts`` a grading network's
    (``grading_hosts_problem``), ``reason`` 1 to 256 characters."""
    if not isinstance(value, Mapping) or set(value) != GRADING_NETWORK_KEYS:
        return f"{GRADING_NETWORK} is exactly {{label, hosts, reason}}"
    if value["label"] != ONLINE_GRADING:
        return f"{GRADING_NETWORK}.label is {ONLINE_GRADING!r}"
    reason = value["reason"]
    if not isinstance(reason, str) or not 1 <= len(reason) <= GRADING_NETWORK_MAX_REASON:
        return f"{GRADING_NETWORK}.reason is 1 to {GRADING_NETWORK_MAX_REASON} characters"
    return grading_hosts_problem(value["hosts"], platform)


# A patch-transfer task whose tests need one address that never answers (client 0.8.13): the signed
# task list's optional task key ``grading_unanswered``, ``{address, port, reason}``. Its grader runs
# offline, and its sandbox's firewall leaves a connection to that destination unanswered, so it
# times out, where the broker would accept it and then refuse it. The destination is one of the
# shared module's ``UNANSWERED``; nothing leaves the sandbox for it.
GRADING_UNANSWERED = "grading_unanswered"


def grading_unanswered_problem(value: Any) -> str | None:
    """Why ``value`` is not a task's ``grading_unanswered``, or None: exactly ``{address, port,
    reason}``, a destination of the shared module's ``UNANSWERED`` and 1 to 256 characters of
    reason."""
    if not isinstance(value, Mapping) or set(value) != {"address", "port", "reason"}:
        return f"{GRADING_UNANSWERED} is exactly {{address, port, reason}}"
    if ep.unanswered_of(_unanswered_plan(value)) is None:
        known = ", ".join(f"{d['address']}:{d['port']}" for d in ep.UNANSWERED)
        return f"{GRADING_UNANSWERED} is one of {known}"
    reason = value["reason"]
    if not isinstance(reason, str) or not 1 <= len(reason) <= GRADING_NETWORK_MAX_REASON:
        return f"{GRADING_UNANSWERED}.reason is 1 to {GRADING_NETWORK_MAX_REASON} characters"
    return None


def _unanswered_plan(value: Mapping[str, Any]) -> Plan:
    """The ``none`` plan with ``value``'s destination left unanswered (the shared module's plan
    v3)."""
    return {
        **copy.deepcopy(NONE_PLAN),
        "schema": ep.PLAN_SCHEMA_V3,
        "unanswered": {"address": value.get("address"), "port": value.get("port")},
    }


def grader_plan(task: Mapping[str, Any]) -> Plan:
    """A patch-transfer task's grader plan, from its task-list or candidate
    entry: without ``grading_network`` the ``none`` plan, exactly as before; with it ``{schema,
    setup: null, agent: {allow: grading_network.hosts}, grading: null}``: the grader keeps its one
    phase and never advances. With ``grading_unanswered`` the ``none`` plan that leaves its
    destination unanswered (``_unanswered_plan``). One function for the generator (the evidence
    key's ``plans.grader``), the seeding tool, the runner and the verifier. Raises ``ValueError``
    for a ``grading_network`` that names no hosts, a ``grading_unanswered`` that names no known
    destination, and an entry with both (an unchecked entry)."""
    network, unanswered = task.get(GRADING_NETWORK), task.get(GRADING_UNANSWERED)
    if unanswered is not None:
        problem = grading_unanswered_problem(unanswered)
        if network is not None or problem is not None:
            raise ValueError(problem or f"{GRADING_NETWORK} and {GRADING_UNANSWERED}")
        return _unanswered_plan(unanswered)
    if network is None:
        return copy.deepcopy(NONE_PLAN)
    hosts = network.get("hosts") if isinstance(network, Mapping) else None
    if not isinstance(hosts, list) or not hosts:
        raise ValueError(f"{GRADING_NETWORK} names no hosts")
    return make_plan(None, hosts, None)


def grading_network_of(plan: Any) -> list[Rule] | None:
    """The runner's check of a run spec's ``egress.plans.grader``: None for
    the ``none`` plan, with a destination left unanswered or not, the hosts for the grading-network
    shape (``setup`` and ``grading`` null, ``agent.allow`` a grading network's ``hosts``); either
    must pass the shared validator.
    Anything else is refused (``egress_policy_invalid``, reason ``grader_plan_shape``). No
    run-allowlist check: the run's allowlist is the agent's network, not the grader's."""
    problem = "not the none plan or a grading network's plan"
    unanswered = ep.unanswered_of(plan)
    if unanswered is not None and plan == _unanswered_plan(unanswered):
        return None
    if (
        isinstance(plan, Mapping)
        and set(plan) == {"schema", *ep.PHASES}
        and plan["setup"] is None
        and plan["grading"] is None
        and isinstance(plan["agent"], Mapping)
        and set(plan["agent"]) == {"allow"}
    ):
        rules = plan["agent"]["allow"]
        found = None if rules == [] else grading_hosts_problem(rules)
        if found is None:
            validate(plan)
            return None if rules == [] else copy.deepcopy(rules)
        problem = found
    raise ChutesRequestError(
        "egress_policy_invalid",
        f"the run spec's grader plan is refused: {problem}",
        details={"reason": GRADER_PLAN_REFUSED, "path": "$.egress.plans.grader"},
    )


# ------------------------------------------------------------------ Harbor direct-mode compiler


class PhaseRuntime:
    """Simulates (and, in the adapter, drives) the runtime rule for direct mode.

    ``apply(rules)`` returns ``"advance:<phase>"`` or ``"noop"``; it raises
    ``ChutesRequestError('harbor_policy_unsupported')`` when the request cannot be enforced.
    A narrower request is never a no-op.
    """

    def __init__(self, plan: Plan) -> None:
        self.plan = plan
        self.phase = ep.first_phase(plan)

    def _rules(self, phase: str) -> list[Rule]:
        return self.plan[phase]["allow"]

    @property
    def rules(self) -> list[Rule]:
        """The rules the sandbox holds in the current phase."""
        return self._rules(self.phase)

    def next_phase(self) -> str | None:
        order = [p for p in ep.PHASES if self.plan.get(p) is not None]
        index = order.index(self.phase)
        return order[index + 1] if index + 1 < len(order) else None

    def apply(self, rules: list[Rule]) -> str:
        nxt = self.next_phase()
        if nxt is not None and _same_rules(rules, self._rules(nxt)):
            self.phase = nxt
            return f"advance:{nxt}"
        if ep.rules_within(self._rules(self.phase), rules):
            return "noop"
        raise ChutesRequestError(
            "harbor_policy_unsupported",
            f"a network-policy change from {self.phase!r} cannot be enforced",
        )


def _same_rules(a: list[Rule], b: list[Rule]) -> bool:
    return ep.rules_within(a, b) and ep.rules_within(b, a)


def compile_harbor_direct(
    baseline: list[Rule],
    agent: list[Rule],
    verifier: list[Rule],
    *,
    harbor_version: str,
) -> Plan:
    """The direct-mode compile. Inputs are already mapped (and narrowed) rule lists."""
    setup = (
        baseline
        if not _same_rules(agent, baseline) and follows_harbor_calls(harbor_version)
        else None
    )
    grading = verifier if not _same_rules(verifier, agent) else None
    if grading is not None and not ep.rules_within(grading, agent):
        raise ChutesRequestError(
            "egress_policy_invalid",
            "grading is not contained in agent",
            details={"reason": "grading_not_contained", "path": "$.grading"},
        )
    plan = validate(make_plan(setup, agent, grading))
    return plan


def simulate_harbor_calls(
    plan: Plan,
    baseline: list[Rule],
    agent: list[Rule],
    verifier: list[Rule],
    *,
    agent_differs: bool | None = None,
    verifier_differs: bool | None = None,
) -> list[str]:
    """Simulate Harbor's call sequence for a single-step, shared-verifier task
    (``hb:trial/trial.py:342-357``): ``set(A)``/``restore(B)`` when A != B, then ``set(V)``
    when V != B (its restore follows the barrier and is a local no-op). Raises when any step
    would be refused (the constructor maps that to ``harbor_policy_unsupported``).

    ``agent_differs``/``verifier_differs`` carry Harbor's own policy comparison (Harbor compares
    ``NetworkPolicy`` objects, not mapped rules); when omitted they are derived from the rules.
    """
    if agent_differs is None:
        agent_differs = not _same_rules(agent, baseline)
    if verifier_differs is None:
        verifier_differs = not _same_rules(verifier, baseline)
    runtime = PhaseRuntime(plan)
    outcomes = []
    if agent_differs:
        outcomes.append(runtime.apply(agent))
        outcomes.append(runtime.apply(baseline))
    if verifier_differs:
        outcomes.append(runtime.apply(verifier))
    return outcomes


def compile_harbor_agent(
    baseline: list[Rule],
    agents: Sequence[list[Rule]],
    *,
    harbor_version: str,
    agent_differs: Sequence[bool] | None = None,
) -> Plan:
    """The agent sandbox of a trial whose verification runs elsewhere (Harbor 0.25: a separate
    verifier, or none), single- or multi-step. Harbor's calls are ``set(A)`` and
    ``restore(B)`` around each step's agent phase (``hb:trial/trial.py`` ``_run_agent_phase``).

    Every step's agent phase must map to the same rules A. After the agent phase the sandbox
    holds B when B lies within A (``grading`` = B, in which Harbor collects the artifacts and
    stops it), else A. Each ``set(A)`` must hold exactly A: a multi-step task whose B is narrower
    than A is refused, since the sandbox cannot return from B to A for the next step. Raises
    ``ChutesRequestError`` (``harbor_policy_unsupported``, or ``egress_policy_invalid``)."""
    agent = agents[0]
    if any(not _same_rules(rules, agent) for rules in agents[1:]):
        raise ChutesRequestError(
            "harbor_policy_unsupported", "the steps' agent phases map to different rules"
        )
    after = baseline if ep.rules_within(baseline, agent) else agent
    plan = compile_harbor_direct(baseline, agent, after, harbor_version=harbor_version)
    if agent_differs is None:
        agent_differs = [not _same_rules(rules, baseline) for rules in agents]
    runtime = PhaseRuntime(plan)
    for differs in agent_differs:
        if not differs:
            continue
        runtime.apply(agent)
        if not _same_rules(runtime.rules, agent):
            raise ChutesRequestError(
                "harbor_policy_unsupported",
                "a later step's agent phase is wider than the baseline the sandbox holds",
            )
        runtime.apply(baseline)
    return plan


def compile_harbor_verifier(baseline: list[Rule], verifier: list[Rule]) -> Plan:
    """A separate verifier's grader sandbox (Harbor 0.25). Harbor uploads the artifacts under
    the verifier environment's baseline VB, then calls ``set(V)`` around the verification (which
    uploads the tests, unless the image holds them, and runs them); its restore follows the
    barrier and is a local no-op. V within VB: ``agent`` = VB, ``grading`` = V. VB within V:
    ``setup`` = VB, ``agent`` = V, whatever the Harbor version: no candidate runs in a grader, so
    a ``set(V)`` that never came would leave it in the narrower VB. Two different narrowings are
    refused (``harbor_policy_unsupported``)."""
    if _same_rules(verifier, baseline):
        plan = make_plan(None, baseline, None)
    elif ep.rules_within(verifier, baseline):
        plan = make_plan(None, baseline, verifier)
    elif ep.rules_within(baseline, verifier):
        plan = make_plan(baseline, verifier, None)
    else:
        raise ChutesRequestError(
            "harbor_policy_unsupported",
            "the verifier phase and its environment's baseline are different narrowings",
        )
    return validate(plan)
