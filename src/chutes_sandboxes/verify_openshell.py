"""The offline checks OS1-OS9 of an OpenShell variant TD, which
``python -m chutes_sandboxes.verify`` adds to D1-D15 for every TD whose session is
``chutes.sandbox-session.v5``. Every check reads only what D12 verified (the chain walked by the
shared ``check_bundle_v5``: its records and the walk's ``openshell`` result), the session D1
verified, the client's pin table (``openshell_pins``), the export's OpenShell blobs and, for a
hosted agent sandbox, the run's runner chain as its own D12 verified it. The policy compiler, the
fence, the revision check and the decision labels are the shared OpenShell compiler's (our byte
copy ``shared_openshell_policy``), the bytes sandboxd and sandbox-api run.

**Blobs** (bundle v4): ``tds/<sandbox_id>/openshell/<sha256>``, each file named by the sha256 of
its bytes: every received and compiled policy (create and each revision) and each revision's note,
every provider profile (canonical JSON), the capture files ``supervisor-stderr.log`` and
``gateway-ocsf.jsonl`` and the OTLP capture files, the posture read-back projections (and the
grader's), the gateway TOML, the Podman service's ``containers.conf`` and hook files and, for a
hosted agent sandbox, the relay CA bundle. A blob whose name is not its digest fails every check.

- **OS1**: ``openshell.release`` and ``binaries`` are the pin table's row for its version, and
  telemetry is off and checked with the row's denied names (``openshell_ready`` agrees: its shape
  is the shared validator's). Under a v12 pin set (client 0.7.0) the denied names are instead
  exactly the ``platform_names`` the TD's variant release names (signed pin set data, which D8-D11
  bind), with no fallback to the row: a TD whose release names none is unverifiable; under pin
  sets v11 and earlier they stay the row's.
- **OS2**: the base policy blob hashes to ``base_policy_sha256``; compiling it with the exported
  profiles gives ``compiled_policy_sha256``; the fence it derives (``derive_fence``) is the
  session's plan (for a hosted agent, compiled as one and its plan v2 with the session's relay and
  grading rules, which J5 holds to the run spec); ``openshell_ready.base.audit_endpoints`` are the
  base policy's audit endpoints.
- **OS3**: every revision (the walk holds their order and outcomes) passes the shared
  ``check_revision`` against the revision in force at its accept: its bytes hash to its
  ``policy_sha256``, it compiles to its ``compiled_sha256``, its static sections are unchanged, its
  derived rules lie within the session's fence, and its ``added``, ``removed`` and
  ``audit_endpoints`` are the check's. A hosted agent sandbox's policy takes no revision.
- **OS4**: every decision under its revision (the walk's rule); an ``allow`` or ``audit`` names a
  host the fence admits (``fence_admits``: an agent-phase rule, or a hosted agent's relay name and
  port); its ``enforcement`` is ``decision_enforcement`` over that revision's endpoints (null for a
  refusal). Audit-labelled decisions are counted apart ("Audit, not enforced"), cuts are not
  denials.
- **OS5**: credential records carry names, the envelope digest and the recipient only (the shared
  validator's closed shape). With the owner's values (``--openshell-values-fd``,
  ``--openshell-values-env``) every member of the export is scanned for each value, its base64,
  base64url and percent-encoded forms; without them the claim is the structural check only.
- **OS6**: the posture read-backs as the session holds them (the shared validator fixes the
  ``podman-service-v1`` values: no capability, device or privilege, the workload non-root with
  ``network_mode`` none and the runtime policy's resources, the supervisor in the egress netns
  from the pinned image), and the export carries both read-back projections.
- **OS7**: each capture file hashes to its ``ocsf_files`` (or ``otlp_files``) entry with its
  size; every recorded decision's ``source_line_sha256`` is a line of a capture file, and that
  line maps (the shared ``openshell_line_decision``) to the recorded fields; gaps are listed.
- **OS8** (hosted): (a) ``openshell.relay`` is the plan v2's relay and names the trial's runner
  (``issuer_spki_sha256`` equals the runner session's ``keys.relay_root_spki_sha256``, the relay
  root of shared module revision 3.1, and the export carries a relay CA bundle that is that root, as
  ``ss.check_relay_root(bundle, session=runner)`` holds it); (b) the agent TD's relay ``allow`` decisions for ``POST`` to a
  model path and the runner's ``relay_call`` accepts for the trial (``relay_call_requests`` over
  the runner chain D12 verified: record v5, a v5 runner session) are equal as multisets of
  ``(method, path)``. A difference is excused only where the agent TD's chain reports an OpenShell
  log gap and only in the direction a lost log line gives (runner calls the agent's best-effort log
  lacks), and it is reported; a gap's count does not bound the lines it lost, so the excuse is
  unbounded and the detail says so. A decision the runner did not record always fails. Without a
  verified runner chain the parity is unverifiable.
- **OS9** (hosted): a completed ``grade_handoff`` before the advance to ``grading`` (the walk's
  rule), naming the OpenShell pair, the gateway and the Podman service as stopped, its grader
  root with the standard ten capabilities, and the grader's read-back exported.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.parse
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from chutes_sandboxes import egress_plan, openshell_pins, plans
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import shared_openshell_policy as op
from chutes_sandboxes.trust import Check, failed, not_applicable, passed, unverifiable

CHECKS = tuple(f"OS{n}" for n in range(1, 10))
BLOB_DIR = "openshell"
MODEL_PATHS = ("/v1/messages", "/v1/responses", "/v1/chat/completions")
AUDIT_LABEL = "Audit, not enforced"
GRADER_CAPABILITIES = (
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_NET_BIND_SERVICE",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
)
_HEX64 = re.compile(r"[0-9a-f]{64}")
# The fields of a recorded decision the OCSF line gives (OS7); ``binary`` when its source is the
# event itself.
MAPPED_FIELDS = (
    "host",
    "port",
    "protocol",
    "method",
    "path",
    "engine",
    "decision",
    "policy",
    "reason",
    "ocsf_time_ms",
)
TRUST_CLAIMS = (
    "OpenShell, NVIDIA’s agent sandbox, ran inside the attested variant TD with the binaries "
    "above: we attest code identity, not behaviour.",
    "Per-binary rules and the credential-to-endpoint binding hold only while OpenShell's "
    "enforcement holds; the bound that does not depend on OpenShell is the fence.",
    "A binary rule matches the executable or any ancestor: the processes an allowed binary starts "
    "match it too.",
    "OpenShell does not scrub responses: a service that echoes a credential returns it to the "
    "agent.",
    "OpenShell's decision log is best effort (gaps are listed); the broker's connection records "
    "are complete.",
    "The TD-local gateway drives the per-sandbox rootful Podman API: it is part of the variant "
    "TD's trusted base.",
)


class BlobError(ValueError):
    pass


def blob_members(members: Mapping[str, bytes], sandbox_id: str) -> dict[str, bytes]:
    """The TD's OpenShell blobs by sha256; ``BlobError`` when one is not named by its digest."""
    prefix = f"tds/{sandbox_id}/{BLOB_DIR}/"
    out = {}
    for path, data in members.items():
        if not path.startswith(prefix):
            continue
        name = path[len(prefix) :]
        if not _HEX64.fullmatch(name) or hashlib.sha256(data).hexdigest() != name:
            raise BlobError(f"the export's OpenShell blob {path} is not named by its sha256")
        out[name] = data
    return out


@dataclass
class VariantEvidence:
    """What OS1-OS9 read for one variant TD."""

    sandbox_id: str
    session: dict[str, Any]
    records: list[dict[str, Any]]
    chain: dict[str, Any] | None
    members: Mapping[str, bytes]
    table: Mapping[str, Any] | None = None
    # The ``platform_names`` of the TD's variant release in a v12 pin set (OS1), None under pin
    # sets v11 and earlier; ``v12_pin_set``: the export's pin set is of v12's form, so OS1 takes
    # no names from the table.
    platform_names: list[str] | None = None
    v12_pin_set: bool = False
    runner_session: dict[str, Any] | None = None
    # The run's runner chain as its D12 verified it (records in chain order), None when the export
    # carries none that verified: OS8's parity reads its ``relay_call`` accepts.
    runner_records: list[dict[str, Any]] | None = None
    owner_values: Mapping[str, Mapping[str, str]] | None = None
    blobs: dict[str, bytes] = field(default_factory=dict)
    blob_error: str | None = None
    profiles: dict[str, Any] | None = None
    base: op.Compiled | None = None
    revisions: dict[int, op.Compiled] = field(default_factory=dict)

    def __post_init__(self) -> None:
        try:
            self.blobs = blob_members(self.members, self.sandbox_id)
        except BlobError as exc:
            self.blob_error = str(exc)

    @property
    def shell(self) -> dict[str, Any]:
        return self.session["openshell"]

    @property
    def agent(self) -> bool:
        return self.session.get("role") == "agent"

    def ops(self, op: str, stage: str | None = None) -> list[dict[str, Any]]:
        return [
            r
            for r in self.records
            if r.get("op") == op and (stage is None or r.get("stage") == stage)
        ]

    def blob_json(self, digest: str) -> Any:
        data = self.blobs.get(digest)
        if data is None:
            return None
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        return value if ss.canonical(value) == data else None


def _walk(evidence: VariantEvidence) -> Mapping[str, Any] | None:
    chain = evidence.chain
    if not isinstance(chain, Mapping) or chain.get("state") not in ("complete", "incomplete"):
        return None
    shell = chain.get("openshell")
    return shell if isinstance(shell, Mapping) else None


def _profiles(evidence: VariantEvidence) -> tuple[dict[str, Any] | None, str | None]:
    if evidence.profiles is not None:
        return evidence.profiles, None
    out = {}
    for provider in evidence.shell["providers"]:
        profile = evidence.blob_json(provider["profile_sha256"])
        if not isinstance(profile, dict):
            return None, f"the export carries no profile of provider {provider['name']}"
        out[provider["name"]] = profile
    evidence.profiles = out
    return out, None


# The platform endpoints document the offline checks derive fences with: none named. The fence's
# rules do not depend on it (it only refuses a platform name, which the TD refused at start), so
# the derived plan is the TD's whenever the TD derived one.
OFFLINE_PLATFORM = plans.unconfigured_platform_endpoints()


def _providers(profiles: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [{"name": name, "profile": profiles[name]} for name in sorted(profiles)]


def _base(evidence: VariantEvidence) -> tuple[op.Compiled | None, str | None]:
    if evidence.base is not None:
        return evidence.base, None
    profiles, problem = _profiles(evidence)
    if profiles is None:
        return None, problem
    raw = evidence.blobs.get(evidence.shell["base_policy_sha256"])
    if raw is None:
        return None, "the export carries no base policy"
    try:
        compiled = op.compile_policy(raw, _providers(profiles), hosted=evidence.agent)
    except (op.PolicyInvalid, op.OutsideFence) as exc:
        return None, f"the base policy does not compile: {exc}"
    evidence.base = compiled
    evidence.revisions[0] = compiled
    return compiled, None


def _plan(evidence: VariantEvidence) -> dict[str, Any]:
    return evidence.session["egress"]["plan"]


def _relay_route(evidence: VariantEvidence) -> dict[str, Any] | None:
    relay = evidence.shell.get("relay")
    if not isinstance(relay, Mapping):
        return None
    return {name: relay[name] for name in ("address", "name", "port")}


def _gate(evidence: VariantEvidence, check_id: str) -> Check | None:
    if evidence.blob_error is not None:
        return failed(check_id, evidence.blob_error)
    if _walk(evidence) is None:
        return unverifiable(check_id, "the TD's chain did not verify (D12)")
    return None


# ------------------------------------------------------------------ OS1-OS3


def os1(evidence: VariantEvidence) -> Check:
    gate = _gate(evidence, "OS1")
    if gate is not None:
        return gate
    if evidence.v12_pin_set and evidence.platform_names is None:
        return unverifiable(
            "OS1",
            "the pin set is of v12's form, but the TD's release in it names no platform_names "
            "(D8 says which release the TD's measurement names)",
        )
    problem = openshell_pins.release_problem(
        evidence.shell, evidence.table, platform_names=evidence.platform_names
    )
    if problem is not None:
        return failed("OS1", problem)
    if not evidence.ops("openshell_ready"):
        return unverifiable("OS1", "the chain carries no openshell_ready (the TD never began)")
    shell = evidence.shell
    source = (
        "the platform names of the pin set's variant release"
        if evidence.platform_names is not None
        else "the pin table's names"
    )
    return passed(
        "OS1",
        f"OpenShell {shell['version']}: NVIDIA's release tarballs and checksum files and the "
        "gateway, sandbox and supervisor binaries are the client's pin table's; telemetry off and "
        f"checked, {', '.join(shell['telemetry']['denied_names'])} denied under every rule "
        f"({source})",
    )


def os2(evidence: VariantEvidence) -> Check:
    gate = _gate(evidence, "OS2")
    if gate is not None:
        return gate
    compiled, problem = _base(evidence)
    if compiled is None:
        return failed("OS2", problem or "the base policy cannot be read")
    shell = evidence.shell
    if compiled.received_sha256 != shell["base_policy_sha256"]:
        return failed("OS2", "the base policy does not hash to base_policy_sha256")
    if compiled.compiled_sha256 != shell["compiled_policy_sha256"]:
        return failed("OS2", "the base policy does not compile to compiled_policy_sha256")
    profiles = evidence.profiles or {}
    plan = _plan(evidence)
    try:
        if evidence.agent:
            derived = op.derive_fence(
                compiled,
                OFFLINE_PLATFORM,
                relay=_relay_route(evidence),
                grading=list((plan.get("grading") or {}).get("allow") or []),
            )
        else:
            derived = op.derive_fence(compiled, OFFLINE_PLATFORM)
    except (op.PolicyInvalid, op.OutsideFence, ValueError) as exc:
        return failed("OS2", f"the fence cannot be derived: {exc}")
    if op.fence_sha256(derived) != evidence.session["egress"]["plan_sha256"]:
        return failed("OS2", "the fence the base policy derives is not the session's plan")
    ready = evidence.ops("openshell_ready")
    if ready and ready[0]["data"]["base"]["audit_endpoints"] != compiled.audit_endpoints:
        return failed("OS2", "openshell_ready's audit endpoints are not the base policy's")
    audits = len(compiled.audit_endpoints)
    return passed(
        "OS2",
        f"the base policy compiles to the session's compiled policy; with {len(profiles)} "
        f"profile(s) it derives the session's fence ({len(derived['agent']['allow'])} rules, "
        f'never widened); {audits} audit endpoint(s) labelled "{AUDIT_LABEL}" from the base '
        "policy on",
    )


def os3(evidence: VariantEvidence) -> Check:
    gate = _gate(evidence, "OS3")
    if gate is not None:
        return gate
    base, problem = _base(evidence)
    if base is None:
        return failed("OS3", problem or "the base policy cannot be read")
    plan = _plan(evidence)
    outcomes = {r["request_id"]: r for r in evidence.ops("openshell_policy", "outcome")}
    current = base
    count = completed = 0
    for accept in evidence.ops("openshell_policy", "accept"):
        data = accept["data"]
        number = data["revision"]
        raw = evidence.blobs.get(data["policy_sha256"])
        if raw is None:
            return failed("OS3", f"the export carries no policy of revision {number}")
        if data["note_sha256"] is not None and data["note_sha256"] not in evidence.blobs:
            return failed("OS3", f"the export carries no note of revision {number}")
        if ss.sha256_hex(raw) != data["policy_sha256"]:
            return failed("OS3", f"revision {number}'s policy does not hash to its digest")
        try:
            checked = op.check_revision(current, raw, plan, OFFLINE_PLATFORM)
        except op.OutsideFence as exc:
            return failed("OS3", f"revision {number} lies outside the fence: {exc}")
        except op.PolicyInvalid as exc:
            return failed("OS3", f"revision {number} is refused: {exc}")
        compiled = checked.compiled
        if compiled.compiled_sha256 != data["compiled_sha256"]:
            return failed("OS3", f"revision {number} does not compile to its compiled_sha256")
        diff = {
            "added": checked.added,
            "removed": checked.removed,
            "audit_endpoints": checked.audit_endpoints,
        }
        for name in ("added", "removed", "audit_endpoints"):
            if data[name] != diff[name]:
                return failed("OS3", f"revision {number}'s {name} are not the revision's")
        count += 1
        outcome = outcomes.get(accept["request_id"])
        if outcome is not None and outcome["data"]["status"] == "completed":
            completed += 1
            current = compiled
            evidence.revisions[number] = compiled
    return passed(
        "OS3",
        f"{count} revision(s), {completed} loaded: each in sequence with one outcome, its bytes "
        "hashing to its digest, its static sections the base's, within the fence",
    )


# ------------------------------------------------------------------ OS4-OS6


def _decisions(evidence: VariantEvidence) -> list[dict[str, Any]]:
    return [r["data"] for r in evidence.ops("openshell_decision")]


def os4(evidence: VariantEvidence) -> Check:
    gate = _gate(evidence, "OS4")
    if gate is not None:
        return gate
    base, problem = _base(evidence)
    if base is None:
        return failed("OS4", problem or "the base policy cannot be read")
    os3(evidence)  # fills the loaded revisions' compiled policies
    plan = _plan(evidence)
    labels: Counter[str] = Counter()
    for index, decision in enumerate(_decisions(evidence)):
        compiled = evidence.revisions.get(decision["revision"])
        if compiled is None:
            return unverifiable(
                "OS4", f"decision {index} names revision {decision['revision']}, not loaded here"
            )
        host = decision["host"]
        if decision["decision"] in ("allow", "audit") and host is not None:
            if not op.fence_admits(plan, host, decision["port"]):
                return failed("OS4", f"decision {index} allows {host}, outside the fence")
        expected = op.decision_enforcement(
            compiled.endpoints, decision["policy"], host, decision["port"]
        )
        if decision["enforcement"] != expected:
            return failed(
                "OS4",
                f"decision {index} is labelled {decision['enforcement']!r}; its endpoint under "
                f"revision {decision['revision']} is {expected!r}",
            )
        if ss.openshell_audit_labelled(decision):
            labels["audit"] += 1
        elif ss.openshell_enforced_allow(decision):
            labels["enforced"] += 1
        if decision["decision"] == "deny":
            labels["deny"] += 1
        elif decision["decision"] == "cut":
            labels["cut"] += 1
    total = sum(1 for _ in _decisions(evidence))
    return passed(
        "OS4",
        f"{total} decision(s) under the revision in force, every allow inside the fence, each "
        f"labelled as its endpoint: {labels['enforced']} enforced allow(s), {labels['audit']} "
        f'"{AUDIT_LABEL}", {labels["deny"]} denial(s), {labels["cut"]} revision cut(s)',
    )


def _forms(value: str) -> list[bytes]:
    raw = value.encode("utf-8")
    forms = {
        raw,
        base64.b64encode(raw),
        base64.b64encode(raw).rstrip(b"="),
        base64.urlsafe_b64encode(raw),
        base64.urlsafe_b64encode(raw).rstrip(b"="),
        urllib.parse.quote(value, safe="").encode("ascii"),
        urllib.parse.quote_plus(value, safe="").encode("ascii"),
    }
    return [form for form in forms if form]


def os5(evidence: VariantEvidence) -> Check:
    gate = _gate(evidence, "OS5")
    if gate is not None:
        return gate
    accepts = evidence.ops("openshell_credentials", "accept")
    names = sorted({name for r in accepts for name in r["data"]["providers"]})
    if evidence.owner_values is None:
        return passed(
            "OS5",
            f"{len(accepts)} credential release(s) for {', '.join(names) or 'no provider'}: "
            "names, envelope digests and the recipient only (structural; no one but the owner "
            "can scan for the values: pass --openshell-values-fd)",
        )
    for provider, entries in sorted(evidence.owner_values.items()):
        for key, value in sorted(entries.items()):
            for form in _forms(value):
                for path, data in evidence.members.items():
                    if form in data:
                        return failed(
                            "OS5", f"the owner's value {provider}.{key} is in export member {path}"
                        )
    count = sum(len(entries) for entries in evidence.owner_values.values())
    return passed(
        "OS5",
        f"{len(accepts)} credential release(s), names and digests only; the owner's scan of every "
        f"member for {count} value(s) (raw, base64, base64url, percent-encoded) finds none",
    )


def os6(evidence: VariantEvidence) -> Check:
    gate = _gate(evidence, "OS6")
    if gate is not None:
        return gate
    posture = evidence.session["posture"]
    missing = [
        side
        for side in ("workload", "supervisor")
        if posture[side]["readback_sha256"] not in evidence.blobs
    ]
    if missing:
        return unverifiable(
            "OS6", f"the export carries no {' or '.join(missing)} read-back projection"
        )
    workload = posture["workload"]
    return passed(
        "OS6",
        f"workload {workload['user']} with no capabilities and network_mode none, "
        f"{workload['memory_bytes']} bytes and {workload['nano_cpus'] // 10**6} millicpu as the "
        f"runtime policy; supervisor with no capabilities in the egress netns; read back before "
        f"the first exec ({evidence.shell['placement']}; cgroup parent "
        f"{workload['cgroup_parent'] or 'Podman default'}: the accepted deviation)",
    )


# ------------------------------------------------------------------ OS7-OS9


def os7(evidence: VariantEvidence) -> Check:
    gate = _gate(evidence, "OS7")
    if gate is not None:
        return gate
    summaries = evidence.ops("openshell_decision_summary")
    if not summaries:
        return unverifiable("OS7", "the chain carries no decision summary (it did not close)")
    summary = summaries[0]["data"]
    files: dict[str, bytes] = {}
    for item in summary["ocsf_files"]:
        data = evidence.blobs.get(item["sha256"])
        if data is None or len(data) != item["bytes"]:
            return failed("OS7", f"the export carries no {item['name']} of the summary's digest")
        files[item["source"]] = data
    for item in summary["otlp_files"]:
        data = evidence.blobs.get(item["sha256"])
        if data is None or len(data) != item["bytes"]:
            return failed("OS7", f"the export carries no OTLP file {item['name']}")
    lines: dict[str, tuple[str, bytes]] = {}
    for source, data in files.items():
        for line in data.split(b"\n"):
            if line:
                lines.setdefault(ss.sha256_hex(line), (source, line))
    for index, decision in enumerate(_decisions(evidence)):
        found = lines.get(decision["source_line_sha256"])
        if found is None:
            return failed("OS7", f"decision {index} is backed by no line of the capture files")
        try:
            mapped = ss.openshell_line_decision(*found)
        except ss.SessionError as exc:
            return failed("OS7", f"decision {index}'s line does not parse: {exc}")
        if mapped is None:
            return failed("OS7", f"decision {index}'s line is no decision")
        fields = list(MAPPED_FIELDS)
        if decision["binary_source"] == "event":
            fields.append("binary")
        for name in fields:
            if mapped.get(name) != decision[name]:
                return failed("OS7", f"decision {index}'s {name} is not its line's")
    gaps = Counter(
        (r["data"]["source"], r["data"]["kind"]) for r in evidence.ops("openshell_log_gap")
    )
    listed = ", ".join(f"{source} {kind} x{n}" for (source, kind), n in sorted(gaps.items()))
    return passed(
        "OS7",
        f"{len(files)} capture file(s) and {len(summary['otlp_files'])} OTLP file(s) hash to "
        f"the summary; every decision maps from its line; gaps: {listed or 'none'} (best effort; "
        "the broker's records are complete)",
    )


def _is_relay_root(data: bytes, runner: Mapping[str, Any]) -> bool:
    """Whether an exported certificate blob is the relay root the runner session names, as the
    shared ``check_relay_root`` holds it (exactly that one certificate, a P-256 CA of path length
    0 name-constrained to the relay name, within the session)."""
    try:
        ss.check_relay_root(data, session=runner)
    except ss.SessionError:
        return False
    return True


def relay_requests(decisions: Sequence[Mapping[str, Any]]) -> list[tuple[str, str]]:
    """OS8(b)'s agent side: the sorted multiset ``[(method, path)]`` of the agent TD's relay
    ``allow`` decisions for ``POST`` to a model path."""
    return sorted(
        (d["method"], d["path"])
        for d in decisions
        if d["relay"]
        and d["decision"] == "allow"
        and d["method"] == "POST"
        and d["path"] in MODEL_PATHS
    )


def os8(evidence: VariantEvidence) -> Check:
    if not evidence.agent:
        return not_applicable("OS8", "a direct sandbox has no relay")
    gate = _gate(evidence, "OS8")
    if gate is not None:
        return gate
    relay = evidence.shell["relay"]
    if _relay_route(evidence) != egress_plan.relay_of(_plan(evidence)):
        return failed("OS8", "the session's relay is not its plan v2's relay rule")
    runner = evidence.runner_session
    if not isinstance(runner, Mapping):
        return unverifiable("OS8", "the export carries no runner session to bind the relay to")
    root_spki = (runner.get("keys") or {}).get("relay_root_spki_sha256")
    if not root_spki or relay["issuer_spki_sha256"] != root_spki:
        return failed("OS8", "the relay is not bound to the relay root of the trial's runner")
    if not any(
        _is_relay_root(data, runner)
        for data in evidence.blobs.values()
        if data.startswith(b"-----BEGIN CERTIFICATE-----")
    ):
        return failed(
            "OS8", "the export carries no relay CA bundle that is the runner's relay root"
        )
    agent = relay_requests(_decisions(evidence))
    if evidence.runner_records is None:
        return unverifiable(
            "OS8",
            f"the relay is the trial's runner's ({relay['name']}:{relay['port']}); "
            f"{len(agent)} relay model call(s) in the agent TD, and the export carries no "
            "verified runner chain, so parity is not established",
        )
    runner_calls = ss.relay_call_requests(evidence.runner_records, evidence.session["trial_id"])
    left, right = Counter(agent), Counter(runner_calls)
    if left == right:
        return passed(
            "OS8",
            f"{len(agent)} relay model call(s), each a recorded relay_call of the trial's runner",
        )
    unrecorded = left - right
    if unrecorded:
        method, path = sorted(unrecorded)[0]
        return failed(
            "OS8",
            f"{sum(unrecorded.values())} relay call(s) of the agent TD ({method} {path}) are no "
            "relay_call of the trial's runner",
        )
    gaps = gaps_by_kind(evidence.records)
    missing = sum((right - left).values())
    if not gaps:
        return failed(
            "OS8",
            f"{missing} relay_call(s) of the trial's runner are in no decision of the agent TD, "
            "whose chain reports no OpenShell log gap",
        )
    listed = ", ".join(f"{kind} x{count}" for kind, count in sorted(gaps.items()))
    return passed(
        "OS8",
        f"{len(agent)} relay model call(s), each a recorded relay_call of the trial's runner; "
        f"{missing} more relay_call(s) of the runner are not in the agent TD's decisions, whose "
        f"chain reports OpenShell log gaps ({listed}). A gap does not bound how many lines it "
        "lost, so any number of runner calls missing from the agent TD's best-effort log passes "
        "once one is reported",
    )


def os9(evidence: VariantEvidence) -> Check:
    if not evidence.agent:
        return not_applicable("OS9", "a direct sandbox has no grade handoff")
    gate = _gate(evidence, "OS9")
    if gate is not None:
        return gate
    walk = _walk(evidence) or {}
    handoff = walk.get("grade_handoff")
    graded = any(
        r["stage"] == "outcome"
        and r["data"].get("status") == "completed"
        and r["data"].get("to") == "grading"
        for r in evidence.ops("egress_advance")
    )
    if not graded:
        if handoff is not None and handoff.get("status") == "completed":
            return failed("OS9", "a completed handoff without the advance to grading")
        return passed("OS9", "the agent sandbox never reached grading (no handoff)")
    if handoff is None or handoff.get("status") != "completed":
        return failed("OS9", "the advance to grading has no completed grade handoff")
    outcome = next(
        r for r in evidence.ops("grade_handoff", "outcome") if r["data"]["status"] == "completed"
    )
    grader = outcome["data"]["grader_posture"]
    if sorted(grader["capabilities"]) != list(GRADER_CAPABILITIES):
        return failed("OS9", "the grader does not run with the standard ten capabilities")
    if grader["network_mode"] in ("none", "host"):
        return failed("OS9", "the grader is not in the grading phase's egress netns")
    if grader["readback_sha256"] not in evidence.blobs:
        return unverifiable("OS9", "the export carries no grader read-back projection")
    return passed(
        "OS9",
        "graded in the agent's TD, in a fresh container from its final filesystem (protected "
        "from the agent by container boundaries only), after the OpenShell pair, the gateway and "
        "the Podman service stopped; the grader root with the standard capabilities",
    )


def checks(evidence: VariantEvidence) -> list[Check]:
    """OS1-OS9 of one variant TD, in order."""
    return [check(evidence) for check in (os1, os2, os3, os4, os5, os6, os7, os8, os9)]


# ------------------------------------------------------------------ the --openshell view


def view_lines(evidence: VariantEvidence) -> list[str]:
    """``--openshell``: the version and binaries, the revisions, the decisions by binary, host,
    method and path (audit marked "Audit, not enforced"), the gaps and the trust claims."""
    shell = evidence.shell
    out = [
        f"OpenShell v{str(shell['version']).removeprefix('v')}, NVIDIA’s agent sandbox, on "
        f"sandbox {evidence.sandbox_id} ({evidence.session['role']}, {shell['placement']})",
    ]
    for name in sorted(shell["binaries"]):
        out.append(f"  binary {name}: {shell['binaries'][name]}")
    out.append(f"  base policy {shell['base_policy_sha256']}")
    for accept in evidence.ops("openshell_policy", "accept"):
        data = accept["data"]
        audits = ", ".join(e["host"] for e in data["audit_endpoints"]) or "none"
        out.append(
            f"  revision {data['revision']}: {data['policy_sha256']} by "
            f"{data['requester']['caller_kind']} (audit endpoints: {audits})"
        )
    grouped = Counter(
        (
            d["binary"] or "(unknown binary)",
            d["host"] or "(no host)",
            d["method"] or "-",
            d["path"] or "-",
            AUDIT_LABEL if ss.openshell_audit_labelled(d) else d["decision"],
        )
        for d in _decisions(evidence)
    )
    out.append("  decisions (binary, host, method, path, decision: count):")
    for key, count in sorted(grouped.items()):
        out.append("    " + ", ".join(key) + f": {count}")
    for gap in evidence.ops("openshell_log_gap"):
        data = gap["data"]
        out.append(f"  log gap: {data['source']} {data['kind']} x{data['count']}")
    out.append("  trust claims:")
    out += [f"    - {claim}" for claim in TRUST_CLAIMS]
    return out


def owner_values(document: Any) -> dict[str, dict[str, str]]:
    """``{"providers": {name: {KEY: value}}}`` as the owner's scan takes it."""
    providers = document.get("providers") if isinstance(document, Mapping) else None
    if not isinstance(providers, Mapping):
        raise ValueError('the values are {"providers": {name: {KEY: value}}}')
    out: dict[str, dict[str, str]] = {}
    for name, entries in providers.items():
        if not isinstance(entries, Mapping) or not all(
            isinstance(value, str) and value for value in entries.values()
        ):
            raise ValueError(f"provider {name!r}'s values are KEY: string")
        out[str(name)] = {str(key): value for key, value in entries.items()}
    return out


def runner_session_of(members: Mapping[str, bytes], document: Mapping[str, Any]) -> Any:
    sid = (document.get("terminal") or {}).get("runner_sandbox_id")
    data = members.get(f"tds/{sid}/session.json") if isinstance(sid, str) else None
    if data is None:
        return None
    try:
        return json.loads(data)
    except ValueError:
        return None


def gaps_by_kind(records: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    out: Counter = Counter()
    for record in records:
        if record.get("op") == "openshell_log_gap":
            out[record["data"]["kind"]] += record["data"]["count"]
    return dict(out)
