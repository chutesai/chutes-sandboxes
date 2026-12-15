"""OpenShell variant evidence for the client's tests (records ``openshell/EVIDENCE.md``, client
0.5.0): a signed ``chutes.sandbox-session.v5`` of a direct (console) variant sandbox on TDX, built
from the isolated v4 session of ``tests/fakes/evidence_v3.py``; its record v5 chain with real
OCSF capture lines (so every decision maps from its line, OS7); and the bundle v4 export with the
OpenShell blobs at ``tds/<id>/openshell/<sha256>``.

Everything a verifier recomputes is computed here with the client's own code: the base policy's
compiled form and fence (the shared compiler's copy ``shared_openshell_policy``; a hosted agent
sandbox's policy is ``hosted-policy-v1`` with the ``run-relay`` profile), the release digests (a
row of the packaged pin table: 0.1.9 unless ``openshell_version`` names another), the decisions
(the shared ``openshell_line_decision`` over the capture lines, plus the labels sandboxd adds).
Keys derive from fixed labels (no private key is committed); provider values are dummies.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric import x25519

from chutes_sandboxes import openshell_pins, plans
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import shared_openshell_policy as op
from tests.fakes import evidence_v2 as e2
from tests.fakes import evidence_v3 as e3
from tests.fakes import tee

BUNDLE_SCHEMA_V4 = "chutes.sandbox-evidence-bundle.v4"
AGENT_IDS = (1000, 1000)
SUPERVISOR_RESOURCES = {"cpu_millis": 500, "memory_bytes": 536870912, "pids_max": 512}
UID_MAP = "0 200000 65536"
SECCOMP_OCI = hashlib.sha256(b"fixture seccomp OCI form").hexdigest()

POLICY = """version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /etc]
  read_write: [/tmp]
landlock:
  compatibility: hard_requirement
process:
  run_as_user: "1000"
  run_as_group: "1000"
network_policies:
  github_ro:
    name: github-ro
    endpoints:
      - {host: api.github.com, port: 443, protocol: rest, enforcement: enforce, access: read-only}
    binaries: [{path: /usr/bin/curl}]
  npm_audit:
    endpoints:
      - {host: registry.npmjs.org, port: 443, protocol: rest, access: read-only}
    binaries: [{path: /usr/bin/curl}]
"""
# Revision 1: python joins github_ro and the npm endpoint is enforced (within the fence).
REVISION_1 = POLICY.replace(
    "    binaries: [{path: /usr/bin/curl}]\n  npm_audit:",
    "    binaries: [{path: /usr/bin/curl}, {path: /usr/local/bin/python3.12}]\n  npm_audit:",
).replace(
    "{host: registry.npmjs.org, port: 443, protocol: rest, access: read-only}",
    "{host: registry.npmjs.org, port: 443, protocol: rest, enforcement: enforce, access: read-only}",
)
OUTSIDE = POLICY.replace("api.github.com", "example.com")
ECHO_PROFILE = {
    "id": "echo",
    "display_name": "echo",
    "description": "fixture profile (dummy values only)",
    "category": "other",
    "credentials": [
        {
            "name": "key",
            "description": "dummy",
            "env_vars": ["ECHO_TOKEN"],
            "required": True,
            "auth_style": "bearer",
            "header_name": "authorization",
        }
    ],
    "endpoints": [
        {
            "host": "echo.example.org",
            "port": 443,
            "protocol": "rest",
            "access": "read-write",
            "enforcement": "enforce",
        }
    ],
    "binaries": ["/usr/bin/curl"],
}
PROFILES = {"echo": ECHO_PROFILE}
PROVIDERS = [{"name": "echo", "profile": ECHO_PROFILE}]
PLATFORM = plans.unconfigured_platform_endpoints()
DUMMY_VALUE = "os-fixture-dummy-echo-value-not-a-key"
T0 = 1794974053000  # the OCSF clock (ms) of the first decision
GATEWAY_TOML = b'[openshell.gateway]\nlisten = "127.0.0.1:18443"\n'
CONTAINERS_CONF = b'[containers]\nseccomp_profile = "/etc/chutes-agent/workload-seccomp.json"\n'
# Shared module revision 3: every file the export carries is named by its own digest.
STORAGE_CONF = b'[storage]\ndriver = "overlay"\n'
HOOK_JSON = b'{"version": "1.0.0", "stages": ["precreate"]}'
HOOK_CONFIG = b'{"masks": []}'
HOOK_PROGRAM = b"#!/usr/bin/python3\n"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def release_key(label: str = "variant") -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"openshell fixture {label} key release".encode()).digest()
    )


@dataclass
class Variant:
    """A signed v5 session, its keys, chain entries and blobs."""

    vm: e3.Boot
    transcript: Any
    session: dict[str, Any]
    signature: str
    serving_pem: str
    release: x25519.X25519PrivateKey
    compiled: op.Compiled
    blobs: dict[str, bytes] = field(default_factory=dict)
    entries: list[dict[str, Any]] = field(default_factory=list)

    @property
    def sandbox_id(self) -> str:
        return self.session["sandbox_id"]

    def add_blob(self, data: bytes) -> str:
        digest = sha(data)
        self.blobs[digest] = data
        return digest


def projection(side: str, sandbox_id: str) -> bytes:
    return ss.canonical({"projection": side, "sandbox_id": sandbox_id, "fixture": True})


def readback(side: str, session: dict[str, Any], digest: str) -> dict[str, Any]:
    resources = session["resources"]
    workload = side == "workload"
    memory = resources["memory"]["max_bytes"] if workload else SUPERVISOR_RESOURCES["memory_bytes"]
    return {
        "apparmor": "containers-default-0.66.0",
        "binds_sha256": sha(f"{side} binds".encode()),
        "capabilities": [],
        "cgroup_parent": "",
        "container": f"openshell-{side}-{session['sandbox_id'][:8]}",
        "cpuset": resources["cpu"]["cpuset"] if workload else "0",
        "devices": [],
        "gid_map": UID_MAP if workload else "",
        "image_id": "sha256:" + sha(f"image {side}".encode()),
        "masked_paths_sha256": sha(f"{side} masks".encode()),
        "memory_bytes": memory,
        "memory_swap_bytes": memory,
        "nano_cpus": (
            resources["cpu"]["quota_millis"] if workload else SUPERVISOR_RESOURCES["cpu_millis"]
        )
        * 1000000,
        "network_mode": "none" if workload else "host",
        "no_new_privileges": True,
        "pids_limit": resources["pids_max"] if workload else SUPERVISOR_RESOURCES["pids_max"],
        "privileged": False,
        "readback_sha256": digest,
        "readonly_paths_sha256": sha(f"{side} readonly".encode()),
        "seccomp_oci_sha256": SECCOMP_OCI,
        "uid_map": UID_MAP if workload else "",
        "user": f"{AGENT_IDS[0]}:{AGENT_IDS[1]}",
    }


def variant(
    *, label: str = "variant", policy: str = POLICY, openshell_version: str = "0.1.9"
) -> Variant:
    """The direct variant sandbox's signed v5 session (and its blobs: the policy, its compiled
    form, the profile, the posture projections, the gateway TOML and containers.conf)."""
    vm = e3.boot(f"openshell {label}")
    transcript = e3.ed(f"openshell transcript {label}")
    session, leaf = e3.session_v4(
        "tdx", vm, boundary=dict(ss.ISOLATED_BOUNDARY), transcript=transcript
    )
    compiled = op.compile_policy(policy, PROVIDERS)
    plan = op.derive_fence(compiled, PLATFORM)
    key = release_key(label)
    session["schema"] = ss.SESSION_SCHEMA_V5
    session["egress"]["plan"] = plan
    session["egress"]["plan_sha256"] = op.fence_sha256(plan)
    session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
    session["keys"]["key_release_x25519"] = ss.x25519_public_hex(key)
    session["sandbox_variant"] = ss.OPENSHELL_VARIANT
    # Shared module revision 3 amends v5 in place: the variant names no OCI runtime.
    session["oci_runtime"] = None
    row = openshell_pins.row(openshell_version)
    assert row is not None
    built = Variant(vm, transcript, session, "", leaf, key, compiled)
    workload_sha = built.add_blob(projection("workload", session["sandbox_id"]))
    supervisor_sha = built.add_blob(projection("supervisor", session["sandbox_id"]))
    built.add_blob(policy.encode())
    built.add_blob(compiled.compiled_bytes)
    profile_sha = built.add_blob(ss.canonical(ECHO_PROFILE))
    hook_json_sha = built.add_blob(HOOK_JSON)
    hook_config_sha = built.add_blob(HOOK_CONFIG)
    hook_program_sha = built.add_blob(HOOK_PROGRAM)
    session["openshell"] = {
        "advisor": "off",
        "base_policy_sha256": compiled.received_sha256,
        "binaries": dict(row["binaries"]),
        "compiled_policy_sha256": compiled.compiled_sha256,
        "fence": {
            "derivation": ss.OPENSHELL_FENCE_DERIVATION,
            "plan_sha256": session["egress"]["plan_sha256"],
        },
        "gateway_config_sha256": built.add_blob(GATEWAY_TOML),
        "gateway_policy": {
            "policy_hash": sha(b"gateway policy hash v2"),
            "supervisor_policy_hash": sha(b"supervisor policy hash v2"),
            "version": 2,
        },
        "hook_config_sha256": hook_config_sha,
        "hook_json_sha256": hook_json_sha,
        "hook_program_sha256": hook_program_sha,
        # The canonical list of the three hook files.
        "hooks_sha256": built.add_blob(
            ss.openshell_hooks_list(hook_json_sha, hook_config_sha, hook_program_sha)
        ),
        "images": {
            "runtime": "sha256:" + sha(b"image runtime"),
            "supervisor": "sha256:" + sha(b"image supervisor"),
        },
        "otlp": {"sink": ss.OPENSHELL_OTLP_SINK},
        "placement": "podman-service-v1",
        "podman_conf_sha256": built.add_blob(CONTAINERS_CONF),
        "providers": [{"name": "echo", "profile_sha256": profile_sha}],
        "rego_sha256": None,
        "relay": None,
        "release": {
            "checksum_files": dict(row["checksum_files"]),
            "tarballs": dict(row["tarballs"]),
        },
        "storage_conf_sha256": built.add_blob(STORAGE_CONF),
        "supervisor": {
            "capabilities": [],
            "gid": AGENT_IDS[1],
            "network": "egress",
            "resources": dict(SUPERVISOR_RESOURCES),
            "uid": AGENT_IDS[0],
        },
        "telemetry": {
            "checked": True,
            "denied_names": list(row["denied_names"]),
            "enabled": False,
            "setting": ss.OPENSHELL_TELEMETRY_SETTING,
        },
        "version": openshell_version,
        "workload": {
            "capabilities": [],
            "gid": AGENT_IDS[1],
            "landlock": "hard_requirement",
            "network": "none",
            "seccomp_oci_sha256": SECCOMP_OCI,
            "seccomp_sha256": session["posture"]["seccomp_sha256"],
            "uid": AGENT_IDS[0],
        },
    }
    session["posture"] = {
        "maintenance_access": False,
        "supervisor": readback("supervisor", session, supervisor_sha),
        "version": ss.OPENSHELL_POSTURE_VERSION,
        "workload": readback("workload", session, workload_sha),
    }
    ss.validate_session_v5(session)
    built.signature = e3.sign_session(session, vm)
    return built


# ------------------------------------------------------------------ OCSF lines


def stderr_line(event: dict[str, Any]) -> bytes:
    return (
        b"2026-11-18T03:54:13.515Z" + ss.OCSF_JSON_MARK + json.dumps(event, sort_keys=True).encode()
    )


def connect_allow(host: str, policy: str, moment: int) -> dict[str, Any]:
    return {
        "class_uid": 4001,
        "activity_id": 1,
        "action_id": 1,
        "disposition_id": 1,
        "time": moment,
        "message": f"CONNECT_L7 allowed {host}:443",
        "actor": {"process": {"name": "/usr/bin/curl", "pid": 41}},
        "dst_endpoint": {"domain": host, "port": 443},
        "firewall_rule": {"name": policy, "type": "opa"},
    }


def l7_audit(moment: int) -> dict[str, Any]:
    return {
        "class_uid": 4002,
        "activity_id": 99,
        "action_id": 1,
        "disposition_id": 1,
        "severity_id": 1,
        "time": moment,
        "message": "L7_REQUEST audit PUT registry.npmjs.org:443/-/user/x reason=PUT /-/user/x "
        "not permitted by policy",
        "metadata": {"correlation_uid": "c-1"},
        "dst_endpoint": {"domain": "registry.npmjs.org", "port": 443},
        "firewall_rule": {"name": "npm_audit", "type": "l7"},
        "http_request": {
            "http_method": "PUT",
            "url": {"hostname": "registry.npmjs.org", "path": "/-/user/x", "port": 443},
        },
    }


def relay_allow(moment: int, path: str, *, host: str | None = None, port: int = 18443) -> dict:
    """OpenShell's L7 allow of one model request to a hosted agent's relay (the ``run-relay``
    profile's rule ``_provider_run-relay``), as the supervisor logs it."""
    name = host or op.RELAY_NAME
    return {
        "class_uid": 4002,
        "activity_id": 99,
        "action_id": 1,
        "disposition_id": 1,
        "severity_id": 1,
        "time": moment,
        "message": f"L7_REQUEST allow POST {name}:{port}{path} reason=allowed by policy",
        "metadata": {"correlation_uid": f"relay-{moment}"},
        "dst_endpoint": {"domain": name, "port": port},
        "firewall_rule": {"name": "_provider_run-relay", "type": "l7"},
        "http_request": {
            "http_method": "POST",
            "url": {"hostname": name, "path": path, "port": port},
        },
    }


def binary_refusal(moment: int) -> dict[str, Any]:
    return {
        "class_uid": 4001,
        "activity_id": 1,
        "action_id": 2,
        "disposition_id": 2,
        "time": moment,
        "message": "Transparent TCP denied before relay: binary '/usr/local/bin/python3.12' not "
        "allowed in policy 'github_ro'",
        "actor": {"process": {"name": "/usr/local/bin/python3.12", "pid": 42}},
        "dst_endpoint": {"domain": "api.github.com", "ip": "198.18.0.2", "port": 443},
    }


def dns_refusal(moment: int) -> dict[str, Any]:
    return {
        "class_uid": 4001,
        "activity_id": 5,
        "action_id": 2,
        "disposition_id": 2,
        "time": moment,
        "message": "Policy DNS refused example.com",
        "status_detail": "policy_dns_ineligible",
        "dst_endpoint": {"domain": "example.com"},
    }


def policy_load(moment: int, version: int) -> dict[str, Any]:
    return {
        "class_uid": 5019,
        "activity_id": 1,
        "time": moment,
        "message": f"Policy reloaded successfully [policy_hash:{sha(b'v%d' % version)}]",
        "unmapped": {"policy_hash": sha(b"v%d" % version), "version": version},
    }


def decision_data(
    line: bytes, built: Variant, compiled: op.Compiled, revision: int, *, relay: bool = False
) -> dict[str, Any]:
    """``openshell_decision.data`` as sandboxd writes it from one capture line (the label is the
    shared ``decision_enforcement`` over the revision's endpoints)."""
    fields = ss.openshell_line_decision("supervisor", line)
    assert fields is not None
    fields.pop("correlation_uid", None)
    return {
        **fields,
        "binary_sha256": None,
        "enforcement": op.decision_enforcement(
            compiled.endpoints, fields["policy"], fields["host"], fields["port"]
        ),
        "relay": relay,
        "revision": revision,
        "revision_window": False,
    }


# ------------------------------------------------------------------ the chain


def summary_counts(decided: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts: dict[tuple, dict[str, Any]] = {}
    for item in decided:
        key = ss.summary_count_key(item)
        entry = counts.setdefault(
            key,
            {
                "binary": item["binary"],
                "count": 0,
                "decision": item["decision"],
                "enforcement": item["enforcement"],
                "host": item["host"],
                "method": item["method"],
            },
        )
        entry["count"] += 1
    return [counts[key] for key in sorted(counts)]


class Chain:
    """A record v5 chain of ``built``'s session, linked and signed as sandboxd writes it."""

    def __init__(self, built: Variant) -> None:
        self.built = built
        self.session = built.session
        self.records: list[dict[str, Any]] = []
        self.revision = 0
        self.unknown = 0

    def add(self, op: str, stage: str, data: dict[str, Any], **envelope: Any) -> dict[str, Any]:
        seq = len(self.records)
        record = {
            "schema": ss.RECORD_SCHEMA_V5,
            "sandbox_id": self.session["sandbox_id"],
            "session_sha256": "",
            "seq": seq,
            "prev_sha256": "",
            "op": op,
            "stage": stage,
            "request_id": None,
            "caller_kind": None,
            "egress_phase": "agent" if seq >= 3 else "bootstrap",
            "egress_revision": self.revision,
            "candidate_started": seq >= 3,
            "observer": "sandboxd",
            "mono_start_ns": 1_000_000_000 + seq * 1_000_000,
            "mono_end_ns": 1_000_000_000 + seq * 1_000_000 + 500,
            "wall_time": f"2026-10-08T12:{seq // 60:02d}:{seq % 60:02d}.000000Z",
            "data": data,
        }
        record.update(envelope)
        self.records.append(record)
        return record

    def resummarize(self) -> None:
        """The decision summary's counts again over the chain's decisions (after an edit)."""
        decided = [r["data"] for r in self.records if r["op"] == "openshell_decision"]
        for record in self.records:
            if record["op"] == "openshell_decision_summary":
                record["data"]["counts"] = summary_counts(decided)

    def entries(self) -> list[dict[str, Any]]:
        digest = ss.session_sha256(self.session)
        prev = ss.ZERO_SHA256
        out = []
        for record in copy.deepcopy(self.records):
            record.update(prev_sha256=prev, session_sha256=digest)
            if record["op"] == "begin" and record["stage"] == "accept":
                record["data"]["if_session_sha256"] = digest
            if record["op"] == "close" and record["stage"] == "outcome":
                record["data"].update(
                    records=record["seq"], head_sha256=prev, unknown_outcomes=self.unknown
                )
            signature = ss.sign_record(record, self.built.transcript)
            out.append({"record": record, "signature": signature})
            prev = ss.record_link(record, signature)
        return out


def direct_chain(
    built: Variant,
    *,
    revise: bool = True,
    relay_paths: tuple[str, ...] = (),
    gap: bool = True,
) -> tuple[list[dict[str, Any]], dict]:
    """The direct variant sandbox's complete chain: open, begin, openshell_ready, a credential
    release, decisions of each label (an enforced allow, an audit, a binary refusal, a policy-DNS
    refusal), one revision and a decision under it, a gap, the close with the decision summary.
    Returns the entries and the capture files written into ``built.blobs``. For a hosted agent
    sandbox (``hosted_variant``, ``revise=False``) ``relay_paths`` adds one relay L7 allow per
    model path (outside the decision cap, ``relay`` true); ``gap`` False leaves the log gap out."""
    template = e2.sessions_v3()["tdx"]["records"]
    sid = built.sandbox_id
    caller = built.session["caller_kind"]
    open_record = copy.deepcopy(template[0]["record"])
    chain = Chain(built)
    chain.add("open", "outcome", {**open_record["data"], "boundary": {"mode": "isolated"}})
    chain.add(
        "egress_health",
        "outcome",
        {"dot_failures": 0, "fenced": False, "restarts": 0},
        observer="egress",
    )
    begin_id = f"begin:{sid}"
    chain.add(
        "begin", "accept", {"if_session_sha256": ""}, request_id=begin_id, caller_kind="service"
    )
    chain.revision = 1
    chain.add(
        "begin",
        "outcome",
        {"candidate_started": True, "error_code": None, "phase": "agent", "status": "completed"},
        request_id=begin_id,
        caller_kind="service",
    )
    shell, posture = built.session["openshell"], built.session["posture"]
    chain.add(
        "openshell_ready",
        "outcome",
        {
            "base": {
                "audit_endpoints": built.compiled.audit_endpoints,
                "compiled_sha256": shell["compiled_policy_sha256"],
                "gateway_policy_hash": shell["gateway_policy"]["policy_hash"],
                "gateway_version": shell["gateway_policy"]["version"],
                "policy_sha256": shell["base_policy_sha256"],
                "supervisor_policy_hash": shell["gateway_policy"]["supervisor_policy_hash"],
            },
            "ocsf_sources": [
                {"path_kind": "gateway-ocsf-file", "source": "gateway"},
                {"path_kind": "k8s-file-stderr", "source": "supervisor"},
            ],
            "posture": {
                "supervisor": posture["supervisor"]["readback_sha256"],
                "workload": posture["workload"]["readback_sha256"],
            },
            "probe": {
                "landlock_abi": 8,
                "qualified": True,
                "stages": ["landlock", "seccomp-notify"],
            },
            "telemetry": {"checked": True, "enabled": False},
        },
    )
    credential_id = "key:" + sha(b"credentials")
    names = [provider["name"] for provider in shell["providers"]]
    chain.add(
        "openshell_credentials",
        "accept",
        {
            "envelope_sha256": sha(b"fixture envelope"),
            "providers": names,
            "recipient_x25519": built.session["keys"]["key_release_x25519"],
            "replace": False,
        },
        request_id=credential_id,
        caller_kind=caller,
    )
    chain.add(
        "openshell_credentials",
        "outcome",
        {"error_code": None, "installed": names, "refusal": None, "status": "completed"},
        request_id=credential_id,
        caller_kind=caller,
    )
    lines = [b"2026-11-18T03:54:13.000Z INFO supervisor session established"]
    decided: list[dict[str, Any]] = []
    for event in (
        connect_allow("api.github.com", "github_ro", T0),
        l7_audit(T0 + 10),
        binary_refusal(T0 + 20),
        dns_refusal(T0 + 30),
    ):
        line = stderr_line(event)
        lines.append(line)
        data = decision_data(line, built, built.compiled, 0)
        decided.append(data)
        chain.add("openshell_decision", "outcome", data)
    relayed = 0
    for index, path in enumerate(relay_paths):
        line = stderr_line(relay_allow(T0 + 40 + index, path))
        lines.append(line)
        data = decision_data(line, built, built.compiled, 0, relay=True)
        decided.append(data)
        relayed += 1
        chain.add("openshell_decision", "outcome", data)
    if revise:
        checked = op.check_revision(
            built.compiled, REVISION_1, built.session["egress"]["plan"], PLATFORM
        )
        revised = checked.compiled
        diff = {
            "added": checked.added,
            "removed": checked.removed,
            "audit_endpoints": checked.audit_endpoints,
        }
        built.add_blob(REVISION_1.encode())
        built.add_blob(revised.compiled_bytes)
        policy_id = "key:" + sha(b"revision 1")
        chain.add(
            "openshell_policy",
            "accept",
            {
                "added": diff["added"],
                "audit_endpoints": diff["audit_endpoints"],
                "compiled_sha256": revised.compiled_sha256,
                "note_sha256": None,
                "policy_sha256": sha(REVISION_1.encode()),
                "removed": diff["removed"],
                "requester": {"caller_kind": caller, "owner": "user-fixture"},
                "revision": 1,
                "within_fence": True,
            },
            request_id=policy_id,
            caller_kind=caller,
        )
        loaded = T0 + 100
        lines.append(stderr_line(policy_load(loaded, 3)))
        chain.add(
            "openshell_policy",
            "outcome",
            {
                "connections_closed": 0,
                "error_code": None,
                "gateway_policy_hash": sha(b"gateway policy hash v3"),
                "gateway_version": 3,
                "loaded_at_ms": loaded,
                "status": "completed",
                "supervisor_policy_hash": sha(b"v3"),
            },
            request_id=policy_id,
            caller_kind=caller,
        )
        line = stderr_line(connect_allow("api.github.com", "github_ro", T0 + 200))
        lines.append(line)
        data = decision_data(line, built, revised, 1)
        decided.append(data)
        chain.add("openshell_decision", "outcome", data)
    if gap:
        chain.add(
            "openshell_log_gap",
            "outcome",
            {"count": 1, "detail": None, "kind": "restarted", "source": "supervisor"},
        )
    close_id = f"close:{sid}"
    chain.add("close", "accept", {"reason": "deleted"}, request_id=close_id, caller_kind=caller)
    supervisor = b"\n".join(lines) + b"\n"
    gateway = (
        json.dumps({"class_uid": 6003, "activity_id": 1, "time": T0, "message": "api"}).encode()
        + b"\n"
    )
    otlp = b"\x0a\x00fixture otlp span"
    chain.add(
        "openshell_decision_summary",
        "outcome",
        {
            "beyond_cap": 0,
            "counts": summary_counts(decided),
            "ocsf_files": [
                {
                    "bytes": len(gateway),
                    "name": "gateway-ocsf.jsonl",
                    "sha256": sha(gateway),
                    "source": "gateway",
                    "truncated": False,
                },
                {
                    "bytes": len(supervisor),
                    "name": "supervisor-stderr.log",
                    "sha256": sha(supervisor),
                    "source": "supervisor",
                    "truncated": False,
                },
            ],
            "otlp_files": [
                {
                    "bytes": len(otlp),
                    "name": "otlp-0001.bin",
                    "sha256": sha(otlp),
                    "truncated": False,
                }
            ],
            "recorded": len(decided) - relayed,
            "relay_recorded": relayed,
        },
    )
    for blob in (supervisor, gateway, otlp):
        built.add_blob(blob)
    chain.add(
        "egress_summary",
        "outcome",
        {
            "accepted": 0,
            "denied": [],
            "denied_total": 0,
            "icmp_drops": 0,
            "phase": "agent",
            "udp_drops": 0,
        },
        observer="egress",
    )
    chain.add(
        "egress_health",
        "outcome",
        {"dot_failures": 0, "fenced": False, "restarts": 0},
        observer="egress",
    )
    chain.add(
        "close",
        "outcome",
        {
            "egress": {"accepted": 0, "denied_total": 0, "icmp_drops": 0, "udp_drops": 0},
            "head_sha256": "",
            "reason": "deleted",
            "records": 0,
            "status": "completed",
            "unknown_outcomes": 0,
            "work_events": {"enospc": 0, "oom_kill": 0, "pids_max": 0},
        },
        request_id=close_id,
        caller_kind=caller,
    )
    built.entries = chain.entries()
    return built.entries, {"supervisor": supervisor, "gateway": gateway}


# ------------------------------------------------------------------ the export


def member_release(built: Variant) -> dict[str, Any]:
    """The pin table's member release row the synthetic quote of ``built`` matches: its one
    firmware entry the synthetic build (``e2.tdx_firmware``), keyed by TEE and measurement name
    (no release id), accepting sealing."""
    _, uefi, rtmr0 = e2.tdx_firmware()
    session = built.session
    return {
        "tee_type": "tdx",
        "measurement_name": session["measurement_name"],
        "machine_type": session["platform"]["machine_type"],
        "vcpus": session["platform"]["vcpus"],
        "firmware": [{"build": uefi, "mrtd": e2.TDX_MRTD.lower(), "rtmr0": [rtmr0.lower()]}],
        "rtmr1": e2.TDX_RTMRS[0].lower(),
        "rtmr2": e2.TDX_RTMRS[1].lower(),
        "rtmr3": e2.TDX_RTMRS[2].lower(),
        "sealing": True,
    }


def table_with(built: Variant) -> dict[str, Any]:
    """The packaged pin table with ``built``'s variant release admitted."""
    table = copy.deepcopy(openshell_pins.packaged())
    version = built.session["openshell"]["version"]
    table["releases"][version]["member_releases"] = [member_release(built)]
    return openshell_pins.validate(table)


def td(synthetic: tee.SyntheticRoots, built: Variant) -> e2.Td:
    return e3.vm_td(
        synthetic,
        built.sandbox_id,
        built.session,
        built.signature,
        built.serving_pem,
        built.entries,
    )


def attestation_view(synthetic: tee.SyntheticRoots, built: Variant) -> dict[str, Any]:
    """The live ``GET /v1/sandboxes/{id}/attestation`` view of ``built``, with the collateral
    sandbox-api captured for its quote at admission (SL-10's ``{fetched_at, source,
    documents_sha256, label}`` and the documents themselves, which the runner's seal reads)."""
    held = td(synthetic, built)
    return {
        "sandbox_id": built.sandbox_id,
        "session": {
            "document": built.session,
            "signature": built.signature,
            "issuer_cert_pem": built.session["keys"]["issuer_cert_pem"],
            "serving_cert_pem": built.serving_pem,
        },
        "quote": held.quote,
        "verdict": {"result": "pass"},
        "pin_set_sha256": "0" * 64,
        "collateral": captured_collateral(held.documents),
    }


def captured_collateral(documents: dict[str, Any]) -> dict[str, Any]:
    """An attestation view's ``collateral`` for ``documents`` as sandbox-api captured them."""
    return {
        "fetched_at": e2.FETCHED_AT,
        "source": "fixture",
        "documents_sha256": ss.canonical_sha256(documents),
        "label": e2.COLLATERAL_LABEL,
        "documents": copy.deepcopy(documents),
    }


def requoted_view(
    synthetic: tee.SyntheticRoots, built: Variant, *, issued: bool = True, **fields: Any
) -> dict[str, Any]:
    """``built``'s attestation view with another TDX quote: the variant release's MRTD and RTMRs
    (or ``mrtd`` and ``rtmrs``, RTMR0-3, when given), ``fields`` replacing the quote's others
    (``report_data`` the session's binding by default); signed by synthetic Intel unless
    ``issued`` is False (a quote of other bytes than the view's then: the view's own is
    issued)."""
    view = attestation_view(synthetic, built)
    _, _, rtmr0 = e2.tdx_firmware()
    fields.setdefault("report_data", e2._expected(built.session, built.signature))
    fields.setdefault("mr_owner", e2.TDX_MR_OWNER)
    fields.setdefault("mrtd", e2.TDX_MRTD)
    fields.setdefault("rtmrs", [rtmr0, *e2.TDX_RTMRS])
    raw = tee.tdx_quote(**fields)
    if issued:
        raw = synthetic.intel.issue(raw)
    view["quote"] = dict(view["quote"], quote_b64=e2.b64(raw), sha256=e2.sha256(raw))
    return view


def foreign_collateral() -> dict[str, Any]:
    """DCAP collateral whose TCB Info and QE Identity chains are not under Intel's root."""
    root_key = tee.p256_key("not intel root")
    root = tee.intel_cert("Intel SGX Root CA", root_key, None, root_key, ca=True)
    signing = tee.intel_cert(
        tee.TCB_SIGNING_CN, tee.p256_key("not intel signing"), root, root_key, ca=False
    )
    chain = tee.pem_chain(signing, root)
    return {
        **tee.SYNTHETIC_COLLATERAL,
        "tcb_info_issuer_chain": chain,
        "qe_identity_issuer_chain": chain,
    }


def variant_members(
    synthetic: tee.SyntheticRoots,
    built: Variant | None = None,
    *,
    environment: str = "vms",
    blobs: bool = True,
) -> dict[str, bytes]:
    """A sandbox bundle v4 of the direct variant sandbox: bundle v3's isolated members plus the
    OpenShell blobs."""
    if built is None:
        built = variant()
        direct_chain(built)
    held = td(synthetic, built)
    out: dict[str, bytes] = {
        "sandbox/view.json": e2.canonical({"id": built.sandbox_id, "tee_type": "tdx"})
    }
    pin_set = e3.release_members(out, [built.session], environment=environment)
    held.members(out, pin_set_sha256=e2.sha256(pin_set))
    if blobs:
        for digest, data in built.blobs.items():
            out[f"tds/{built.sandbox_id}/openshell/{digest}"] = data
    out["README.md"] = b"# Evidence bundle (chutes.sandbox-evidence-bundle.v4)\n"
    document = e3.sandbox_document(
        "tdx",
        built.sandbox_id,
        built.entries,
        environment=environment,
        boundaries=["isolated"],
        members=[],
    )
    document["schema"] = BUNDLE_SCHEMA_V4
    return e3.finish(out, document)


# ------------------------------------------------------------------ a hosted agent sandbox

# A hosted run's agent sandbox (CONTRACT.md "Hosted runs"): the task's hosts (the run spec v4 agent
# plan's ``agent.allow``), the relay sandbox-api names (the runner TD's VPC address and the relay
# port setting) and the CLI.
HOSTED_AGENT = "claude-code"
HOSTED_ALLOW = [{"host": "pypi.org", "ports": [443]}]
RELAY = {"address": "10.128.0.7", "name": op.RELAY_NAME, "port": 18443}
HOSTED_POLICY = op.hosted_policy(HOSTED_AGENT, HOSTED_ALLOW)
HOSTED_PROFILE = op.relay_profile(HOSTED_AGENT, RELAY["port"])


def hosted_spec_plan(grading: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """The run spec v4 agent plan the runner posts for ``hosted_variant``'s trial."""
    return {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": [dict(rule) for rule in HOSTED_ALLOW]},
        "grading": {"allow": [dict(rule) for rule in (grading or [])]},
    }


def hosted_variant(
    *,
    label: str = "hosted",
    relay_root_spki: str | None = None,
    relay: dict[str, Any] | None = None,
    trial_id: str = "trial-1",
    run_id: str = "run-fixture",
    openshell_version: str = "0.1.9",
) -> Variant:
    """A hosted Claude Code agent sandbox's signed v5 session: role agent, ``hosted-policy-v1``
    over the task's hosts with the agent's ``run-relay`` profile, plan v2 with the relay rule and
    an empty grading phase (``hosted_fence``). Its relay's ``issuer_spki_sha256`` is
    ``relay_root_spki``, the SPKI of the relay root the trial's runner session names (shared
    module revision 3.1), never the runner's boot SPKI."""
    route = dict(relay or RELAY)
    profile = op.relay_profile(HOSTED_AGENT, route["port"], route["name"])
    built = variant(label=label, openshell_version=openshell_version)
    session = built.session
    session.update(role="agent", caller_kind="runner", run_id=run_id, trial_id=trial_id)
    compiled, plan = op.hosted_fence(HOSTED_AGENT, HOSTED_ALLOW, [], route, PLATFORM)
    assert plan == ss.variant_agent_plan(hosted_spec_plan(), route)
    session["egress"]["plan"] = plan
    session["egress"]["plan_sha256"] = op.fence_sha256(plan)
    session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
    shell = session["openshell"]
    shell.update(
        base_policy_sha256=compiled.received_sha256,
        compiled_policy_sha256=compiled.compiled_sha256,
        fence={
            "derivation": ss.OPENSHELL_FENCE_DERIVATION,
            "plan_sha256": session["egress"]["plan_sha256"],
        },
        providers=[{"name": "run-relay", "profile_sha256": op.profile_sha256(profile)}],
        relay={**route, "issuer_spki_sha256": relay_root_spki or sha(b"fixture relay root")},
    )
    built.compiled = compiled
    built.add_blob(op.hosted_policy(HOSTED_AGENT, HOSTED_ALLOW).encode())
    built.add_blob(compiled.compiled_bytes)
    built.add_blob(ss.canonical(profile))
    ss.validate_session_v5(session)
    built.signature = e3.sign_session(session, built.vm)
    return built
