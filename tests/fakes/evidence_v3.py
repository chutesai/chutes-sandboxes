"""Evidence bundles v3 (``chutes.sandbox-evidence-bundle.v3``) for the offline verifier's tests
(client 0.4.0), laid out as sandbox-api's bundle writer exports them: bundle v2 holding v4
sessions, with ``members/<member_id>/`` for each
shared VM a TD ran in (the member session v1, its signature and certificates, the member quote's
attestation view, enrollment and collateral, ``ledger.jsonl`` and ``trust_domain.json``), a
shared TD's ``tds/<id>/attestation.json`` with ``quote: null`` and its ``member_id``, and
``bundle.json``'s ``boundaries`` and ``members``.

**Sandbox bundles** are built here from the TEE's v3 console vector (``sessions_v3.json``): its
session and chain become a v4 session and record-v4 chain, re-signed under test keys derived from
fixed labels (no private key is committed): a boot key per VM (P-256, its self-signed certificate
the issuer), the sandbox's serving leaf and memberd's, a transcript key and the member ledger key
(Ed25519). ``isolated_members`` is a sandbox in an Isolated VM (the 4-vCPU shape). ``shared_members``
is a console sandbox ``T`` in a Shared VM of a direct trust domain (``c3-standard-8`` or
``n2d-standard-32``) whose member ledger opens, in order: a predecessor ``P`` that closes
``released`` before ``T`` opens, ``Q`` that closes ``teardown_failed`` (quarantined) before ``T``
opens, ``D`` (live when ``T`` opens), ``T`` itself, ``E`` (opened while ``T`` ran), then, after
``T``'s container was killed and its ``cotenancy`` head ``b`` read, ``X``. ``T``'s co-tenants are
``P`` (before), ``Q``, ``D`` and ``E`` (during); ``X`` is not one.

**Run bundles** (``run_members``) are the shared member fixture's J14 run views over run spec v3
(``tests/fixtures/shared/sandbox_member_v1.json``, a byte copy of sek8s's, signed there), written
with the run members of ``tests/fakes/bundle.py``: the runner TD's synthetic quote binds its
session; each member's synthetic quote binds its member session; the shared TDs carry
``quote: null``. Those views carry no serving certificates and their specs bind no catalog
statement, so D2 and R3 are unverifiable (as for ``evidence_v2.run_members``).

The TEE artefacts are synthetic (``tests/fakes/tee.py``), with one release per TEE holding a pin
per shape: the isolated shape's and the shared shape's (TDX RTMR0 over the ``pd1`` platform
profile; SEV-SNP the launch measurement Google endorses for 32 vCPUs).

**Member v2 and gVisor** (client 0.5.0; shared module revision 3, sek8s
``tests/fixtures/sandbox_gvisor_vectors.py`` as the model): ``Shared(runtime="runc")`` makes the VM
a runc member v2 (member session v2 with ``runc_member_block``, member record v2, member v2's shape
and reserves; ``T`` a v4 session with member v2's control reserve); ``Shared(runtime="gvisor")`` a
gVisor member v2 (the runtime block of ``RUNTIME_FILE``, a test runtime file whose digests are
labels') and ``T`` a gVisor sandbox's v5 session (``sandbox_variant: "standard"``, the gVisor
posture, the runtime block) with a record v5 chain whose ``begin`` outcome carries
``runtime_probe``; its release provenance signs ``sandbox_oci_runtimes`` and its shared pin names
``oci_runtimes: ["gvisor", "runc"]``. The export of either member v2 is a bundle v4."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import functools
import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.trust import roots
from tests.conftest import REPO_ROOT
from tests.fakes import bundle as v1
from tests.fakes import evidence_v2 as e2
from tests.fakes import tee

BUNDLE_SCHEMA_V3 = "chutes.sandbox-evidence-bundle.v3"
BUNDLE_SCHEMA_V4 = "chutes.sandbox-evidence-bundle.v4"
MEMBER_VECTORS = REPO_ROOT / "tests/fixtures/shared/sandbox_member_v1.json"
TEES = ("tdx", "sev-snp")
SHARED_MACHINES = {"tdx": "c3-standard-8", "sev-snp": "n2d-standard-32"}
# MemTotal at about 97.5% of nominal, and the scratch filesystem after encryption and mkfs
# (above scratch_min_bytes): the shared member fixture's values.
PLATFORMS_V4 = {
    "tdx": {
        "clocksource": "tsc",
        "machine_type": "c3-standard-8",
        "mem_total_bytes": 33479016448,
        "tsc_protection": "tdx-module",
        "vcpus": 8,
    },
    "sev-snp": {
        "clocksource": "kvm-clock",
        "machine_type": "n2d-standard-32",
        "mem_total_bytes": 134003212288,
        "tsc_protection": "none",
        "vcpus": 32,
    },
}
SCRATCH_TOTAL = {"tdx": 98402902016, "sev-snp": 354334801920}
# One image per TEE carries both classes: the shared shape's measurement name.
SHARED_NAMES = {
    "tdx": "cpu-gcp-tdx-1.15.0-8vcpu-pd1",
    "sev-snp": "cpu-gcp-snp-milan-sbx-1.15.0-32vcpu",
}
# A CPU group per class inside each shared shape's app CPUs.
GROUPS = {"tdx": {"small": "1", "medium": "2"}, "sev-snp": {"small": "2", "medium": "3"}}
DOMAIN_UUID = "3f2a6c1e-5b7d-4e8f-9a0b-1c2d3e4f5a6b"
DOMAIN_NAME = "fixture-graders"
DOMAIN_CREATED = "2026-10-08T11:58:00.000000Z"
ISSUED_AT = "2026-10-08T12:00:00.000000Z"
ANCHOR_NS = 1_000_000_000
NOT_BEFORE = dt.datetime(2026, 10, 1, tzinfo=dt.UTC)
NOT_AFTER = dt.datetime(2027, 10, 1, tzinfo=dt.UTC)
IMAGE = "sha256:" + hashlib.sha256(b"fixture co-tenant image").hexdigest()


def _w3(label: str) -> str:
    return hashlib.sha256(f"w3 fixture/{label}".encode()).hexdigest()


# A gVisor runtime file as the image's role writes it (shared module revision 3's fixture: every
# digest is a label's; ``release-20261116.0``, the gVisor release it pins).
GVISOR_RELEASE = "release-20261116.0"
GVISOR_PROFILE_SHA256 = _w3("workload-seccomp-gvisor.json")
RUNTIME_DOCUMENT: dict[str, Any] = {
    "binaries": {
        "runsc": _w3("bin/runsc"),
        **{
            name: _w3(f"bin/{name.split('/', 1)[1]}")
            for name in ss.GVISOR_BINARIES
            if name.startswith("gvisor-bin/")
        },
    },
    "exec_wrapper": {"path": ss.GVISOR_EXEC_WRAPPER_PATH, "sha256": _w3("bin/runsc-exec")},
    "files_helper": {"path": ss.GVISOR_FILES_HELPER_PATH, "sha256": _w3("bin/busybox")},
    "flags": list(ss.GVISOR_FLAGS),
    "host_pids": {
        "base": ss.GVISOR_HOST_PIDS_BASE,
        "per_process": ss.GVISOR_HOST_PIDS_PER_PROCESS,
    },
    "masks": ss.GVISOR_MASKS,
    "name": ss.GVISOR_RUNTIME,
    "release": GVISOR_RELEASE,
    "runtime_path": ss.GVISOR_RUNSC_PATH,
    "schema": ss.OCI_RUNTIME_SCHEMA_V1,
    "seccomp_oci_sha256": _w3("seccomp-oci-gvisor"),
    "seccomp_profile": {"path": ss.GVISOR_SECCOMP_PROFILE_PATH, "sha256": GVISOR_PROFILE_SHA256},
    "tarball": {"sha256": _w3("tarball"), "sha512": "c8" * 64},
}
RUNTIME_FILE = ss.canonical(RUNTIME_DOCUMENT)
# The sysfs masks a gVisor slot mounts as empty read-only tmpfs.
GVISOR_MASKS = (
    "/sys/block",
    "/sys/bus/acpi",
    "/sys/bus/pci",
    "/sys/bus/pnp",
    "/sys/bus/virtio",
    "/sys/class/block",
    "/sys/class/rtc",
    "/sys/dev",
    "/sys/devices/pnp0",
    "/sys/firmware",
)
PASSING_PROBE: dict[str, Any] = {
    "inside": {"masks_empty": True, "proc_masks_absent": True, "seccomp": 2, "unshare": "refused"},
    "sentry": {"cgroup": "slot", "netns": "slot", "no_new_privs": 1, "seccomp": 2, "uid": "slot"},
}


def runtime_file(**changes: Any) -> bytes:
    """``RUNTIME_FILE`` with top-level ``changes`` (another release, another binary)."""
    document = copy.deepcopy(RUNTIME_DOCUMENT)
    document.update(changes)
    return ss.canonical(document)


def sha(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def uuid4(label: str) -> str:
    """A lowercase uuid4 derived from a label."""
    return str(uuid.UUID(bytes=hashlib.sha256(label.encode()).digest()[:16], version=4))


def p256(label: str) -> ec.EllipticCurvePrivateKey:
    value = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big")
    return ec.derive_private_key(value % (2**255) + 1, ec.SECP256R1())


def ed(label: str) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


def pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def raw_hex(key: ed25519.Ed25519PrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )


# ------------------------------------------------------------------ a VM's boot key and leaves


@dataclass(frozen=True)
class Boot:
    """A VM's boot key (the attestation service's per-boot TLS key) and its self-signed
    certificate, the issuer every session of that VM names."""

    key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate

    @property
    def pem(self) -> str:
        return pem(self.certificate)

    @property
    def spki_sha256(self) -> str:
        return ss.spki_sha256(self.certificate)

    def leaf(self, label: str, oid: str, claims: bytes) -> tuple[str, str]:
        """A ``serverAuth`` end-entity leaf of this boot key carrying ``claims`` under ``oid``
        (the sandbox's serving leaf, or memberd's); ``(pem, spki_sha256)``."""
        key = p256(f"leaf {label}")
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
        leaf = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(self.certificate.subject)
            .public_key(key.public_key())
            .serial_number(int(sha(label)[:15], 16))
            .not_valid_before(dt.datetime(2026, 10, 8, 11, 55, tzinfo=dt.UTC))
            .not_valid_after(NOT_AFTER)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(label)]), critical=False)
            .add_extension(
                x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), claims), critical=False
            )
            .sign(self.key, hashes.SHA256())
        )
        return pem(leaf), ss.spki_sha256(leaf)


@functools.cache
def boot(label: str) -> Boot:
    key = p256(f"boot {label}")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attestation-service")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(int(sha(f"boot {label}")[:15], 16))
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("attestation-service")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return Boot(key, certificate)


# ------------------------------------------------------------------ sessions and chains v4


def vector(tee_type: str) -> dict[str, Any]:
    return copy.deepcopy(e2.sessions_v3()[tee_type])


def session_v4(
    tee_type: str,
    vm: Boot,
    *,
    boundary: dict[str, Any],
    transcript: ed25519.Ed25519PrivateKey,
    slot_class: str | None = None,
    cpuset: str | None = None,
    template: dict[str, Any] | None = None,
    member_version: int = 1,
) -> tuple[dict[str, Any], str]:
    """A v3 session (``template``, by default the TEE's console vector's) as a v4 session of
    ``boundary`` (isolated, or a shared slot of ``slot_class`` on ``cpuset``), with ``vm``'s boot
    certificate as its issuer and a serving leaf of that boot key; ``(session, serving leaf
    pem)``."""
    session = copy.deepcopy(template) if template is not None else vector(tee_type)["session"]
    session.update(
        schema=ss.SESSION_SCHEMA_V4,
        agent_version="sandbox-agent-v4",
        sandboxd_version="sandboxd-v4",
        boundary=copy.deepcopy(boundary),
    )
    if boundary["mode"] == "isolated":
        session["resources"]["storage"]["quota_bytes"] = None
    else:
        assert slot_class is not None and cpuset is not None
        index = boundary["slot"]["index"]
        session["measurement_name"] = SHARED_NAMES[tee_type]
        session["platform"] = dict(PLATFORMS_V4[tee_type])
        session["runtime"] = ss.slot_runtime(slot_class)
        session["resources"] = ss.slot_resources(
            tee_type,
            SHARED_MACHINES[tee_type],
            slot_class,
            cpuset=cpuset,
            scratch_total_bytes=SCRATCH_TOTAL[tee_type],
            member_version=member_version,
        )
        session["posture"]["uid_map"] = session["posture"]["gid_map"] = ss.slot_id_map(index)
    leaf_pem, leaf_spki = vm.leaf(
        f"sandbox-{session['sandbox_id']}",
        ss.SANDBOX_SERVING_LEAF_OID,
        ss.serving_leaf_claims(
            session["sandbox_id"], session["start_request_sha256"], vm.spki_sha256
        ),
    )
    session["keys"] = {
        **session["keys"],
        "issuer_cert_pem": vm.pem,
        "issuer_spki_sha256": vm.spki_sha256,
        "serving_leaf_spki_sha256": leaf_spki,
        "transcript_ed25519": raw_hex(transcript),
    }
    ss.validate_session_v4(session)
    return session, leaf_pem


def gvisor_session(session: dict[str, Any], raw: bytes = RUNTIME_FILE) -> dict[str, Any]:
    """A shared v4 session of a member v2 (``session_v4(..., member_version=2)``) as a gVisor
    sandbox's v5 session (shared module revision 3): the three v5 keys, the gVisor posture and the
    runtime block of the runtime file ``raw``."""
    out = copy.deepcopy(session)
    slot_class = out["boundary"]["slot"]["class"]
    out.update(
        schema=ss.SESSION_SCHEMA_V5,
        sandbox_variant=ss.STANDARD_VARIANT,
        openshell=None,
        oci_runtime=ss.gvisor_session_block(
            raw,
            pids_max=ss.RUNTIME_POLICIES_V3[slot_class]["app"]["pids_max"],
            masks=GVISOR_MASKS,
        ),
    )
    out["posture"] = {
        **out["posture"],
        "version": ss.GVISOR_POSTURE_VERSION,
        "seccomp_sha256": ss.check_oci_runtime_file(raw)["seccomp_profile"]["sha256"],
    }
    ss.validate_session_v5(out)
    return out


def sign_session(session: dict[str, Any], vm: Boot) -> str:
    return ss.sign_session(session, vm.key, deterministic=True)


def chain_v4(
    tee_type: str,
    session: dict[str, Any],
    transcript: ed25519.Ed25519PrivateKey,
    *,
    open_boundary: dict[str, Any],
    cotenancy: dict[str, Any] | None,
    template: list[dict[str, Any]] | None = None,
    runtime_probe: Any = ...,
) -> list[dict[str, Any]]:
    """A v3 chain (``template``, by default the TEE's console vector's) as a record-v4 chain of
    ``session``: the ``open`` record's boundary, a ``cotenancy`` event (shared) as the record
    before the close outcome, relinked and signed under ``transcript``. For a gVisor session
    (client 0.5.0) the chain is record v5 and each completed or failed ``begin`` outcome carries
    ``runtime_probe`` (``PASSING_PROBE`` by default; ``None`` a null probe)."""
    gvisor = ss.is_gvisor_session(session)
    probe = PASSING_PROBE if runtime_probe is ... else runtime_probe
    entries_in = template if template is not None else vector(tee_type)["records"]
    records = [copy.deepcopy(entry["record"]) for entry in entries_in]
    out: list[dict[str, Any]] = []
    for record in records:
        record["schema"] = ss.RECORD_SCHEMA_V5 if gvisor else ss.RECORD_SCHEMA_V4
        if (
            gvisor
            and record["op"] == "begin"
            and record["stage"] == "outcome"
            and record["data"].get("status") in ("completed", "failed")
        ):
            record["data"] = {**record["data"], "runtime_probe": copy.deepcopy(probe)}
        if record["op"] == "open":
            record["data"] = {**record["data"], "boundary": copy.deepcopy(open_boundary)}
        if record["op"] == "close" and record["stage"] == "outcome" and cotenancy is not None:
            before = out[-1]
            out.append(
                {
                    **copy.deepcopy(before),
                    "op": "cotenancy",
                    "observer": "sandboxd",
                    "stage": "outcome",
                    "request_id": None,
                    "caller_kind": None,
                    "mono_start_ns": before["mono_end_ns"],
                    "mono_end_ns": before["mono_end_ns"],
                    "data": copy.deepcopy(cotenancy),
                }
            )
        out.append(record)
    digest = ss.session_sha256(session)
    prev = ss.ZERO_SHA256
    entries = []
    for seq, record in enumerate(out):
        record.update(seq=seq, prev_sha256=prev, session_sha256=digest)
        if record["op"] == "begin" and record["stage"] == "accept":
            record["data"]["if_session_sha256"] = digest
        if record["op"] == "close" and record["stage"] == "outcome":
            record["data"].update(records=seq, head_sha256=prev)
        signature = ss.sign_record(record, transcript)
        entries.append({"record": record, "signature": signature})
        prev = ss.record_link(record, signature)
    return entries


def close_head(entries: list[dict[str, Any]]) -> dict[str, Any]:
    last = entries[-1]
    return {
        "seq": last["record"]["seq"],
        "sha256": ss.record_link(last["record"], last["signature"]),
    }


# ------------------------------------------------------------------ the member ledger


class Ledger:
    """A member ledger signed by the ledger key L: each record linked as a transcript is."""

    def __init__(self, session: dict[str, Any], key: ed25519.Ed25519PrivateKey):
        self.session, self.key = session, key
        # Member record v2 for a member session v2 (client 0.5.0): member_open, every slot_open
        # and every slot_prepare name the member session's runtime.
        self.v2 = session["schema"] == ss.MEMBER_SESSION_SCHEMA_V2
        # A hook on each record's data before it is signed (a VM's agent signing another runtime).
        self.edit: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None
        self.entries: list[dict[str, Any]] = []
        self.prev = ss.ZERO_SHA256

    def append(self, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        seq = len(self.entries)
        if self.v2 and kind in ss.MEMBER_RUNTIME_KINDS and "oci_runtime" not in data:
            runtime = self.session["oci_runtime"]
            data = {
                **data,
                "oci_runtime": (
                    {"config_sha256": runtime["config_sha256"], "name": runtime["name"]}
                    if kind == "member_open"
                    else runtime["name"]
                ),
            }
        if self.edit is not None:
            data = self.edit(kind, data)
        record = {
            "schema": ss.MEMBER_RECORD_SCHEMA_V2 if self.v2 else ss.MEMBER_RECORD_SCHEMA_V1,
            "member_id": self.session["member_id"],
            "member_session_sha256": ss.session_sha256(self.session),
            "seq": seq,
            "prev_sha256": self.prev,
            "kind": kind,
            "mono_ns": ANCHOR_NS + 1000 * (seq + 1),
            "wall_time": f"2026-10-08T12:00:{seq:02d}.000000Z",
            "data": data,
        }
        signature = ss.sign_member_record(record, self.key)
        self.entries.append({"record": record, "signature": signature})
        self.prev = ss.record_link(record, signature)
        return self.head

    @property
    def head(self) -> dict[str, Any]:
        return {"seq": len(self.entries) - 1, "sha256": self.prev}


def slot_open(
    index: int,
    slot_class: str,
    cpuset: str,
    sandbox_id: str,
    domain_id: str,
    *,
    tee_type: str,
    session_sha256: str | None = None,
    start_request_sha256: str | None = None,
    role: str = "console",
    run_id: str | None = None,
    trial_id: str | None = None,
    image: str = IMAGE,
    control_cpus: dict[str, str] | None = None,
) -> dict[str, Any]:
    """A ``slot_open``'s data (with the slot's inode limit and the control and egress slices'
    effective CPUs, by default the shape's control CPUs)."""
    row = ss.SHAPES_V4[(tee_type, SHARED_MACHINES[tee_type])]
    return {
        "class": slot_class,
        "control_cpus_effective": control_cpus
        or {"control_slice": row["control_cpus"], "egress_slice": row["control_cpus"]},
        "cpuset": cpuset,
        "image_manifest_digest": image,
        "inode_limit": ss.slot_inode_limit(row, slot_class),
        "port": ss.slot_port(index),
        "project_quota_id": ss.slot_project_quota_id(index),
        "role": role,
        "run_id": run_id,
        "sandbox_id": sandbox_id,
        "session_sha256": session_sha256 or sha(f"session {sandbox_id}"),
        "slot": index,
        "start_request_sha256": start_request_sha256 or sha(f"start {sandbox_id}"),
        "trial_id": trial_id,
        "trust_domain_id": domain_id,
        "uid_base": ss.slot_uid_base(index),
    }


def slot_prepare(
    index: int,
    slot_class: str,
    cpuset: str,
    domain_id: str,
    generation: int = 0,
    container_image: str | None = IMAGE,
    images: list[str] | None = None,
    container_reference: Any = ...,
    reference_prefix: str = "198.51.100.10:5002/sandbox/library/python",
) -> dict[str, Any]:
    """A prepared (warm) slot's ``slot_prepare`` (client 0.4.2), holding ``images`` (by
    default one image) and (client 0.4.3) a created container of ``container_image``, created
    from ``container_reference`` (by default ``<reference_prefix>@<container_image>``, null
    with no container)."""
    if container_reference is ...:
        container_reference = (
            None if container_image is None else f"{reference_prefix}@{container_image}"
        )
    return {
        "class": slot_class,
        "container_image": container_image,
        "container_reference": container_reference,
        "cpuset": cpuset,
        "images": list(images) if images is not None else [IMAGE],
        "port": ss.slot_port(index),
        "project_quota_id": ss.slot_project_quota_id(index),
        "slot": index,
        "token": f"slot-{index}-{generation}",
        "trust_domain_id": domain_id,
        "uid_base": ss.slot_uid_base(index),
    }


def slot_close(index: int, sandbox_id: str, status: str, close: Any = None) -> dict[str, Any]:
    teardown = {name: "removed" for name in ss.SLOT_TEARDOWN_KEYS}
    if status == "teardown_failed":
        teardown["storage"] = "failed"
    return {
        "close": close,
        "egress_slice_oom": {"local_oom": 0, "oom": 0, "oom_kill": 0},
        "sandbox_id": sandbox_id,
        "slot": index,
        "status": status,
        "teardown": teardown,
    }


def thread_siblings(vcpus: int) -> list[str]:
    """GCP's SMT pairs as ``thread_siblings_list`` reads them: CPU i with i +- vcpus/2."""
    half = vcpus // 2
    return [ss.cpuset_text({cpu % half, cpu % half + half}) for cpu in range(vcpus)]


# ------------------------------------------------------------------ pins and releases


TDX_TEMPLATE_PD1 = {
    **e2.TDX_TEMPLATE,
    "profile_id": "tdx-c3-standard-8-pd1",
    # One attached data disk adds a boot option and changes BootOrder (the pd1 topology).
    "after_cfv": [*e2.TDX_TEMPLATE["after_cfv"][:9], e2.hex96("pd1 boot order")],
}
TDX_ALTERNATIVE_PD1 = {
    **TDX_TEMPLATE_PD1,
    "profile_id": "tdx-c3-standard-8-acpi3-pd1",
    "after_cfv": [
        *TDX_TEMPLATE_PD1["after_cfv"][:6],
        e2.hex96("acpi3 dsdt"),
        e2.hex96("acpi3 facp"),
        e2.hex96("acpi3 apic"),
        *TDX_TEMPLATE_PD1["after_cfv"][9:],
    ],
}
SNP_MEASUREMENT_32 = e2.hex96("synthetic SEV-SNP launch, 32 vCPUs")


@functools.lru_cache(maxsize=1)
def tdx_rtmr0_pd1() -> str:
    cfv = b"synthetic CFV " * 64
    return tee.evaluate_rtmr0_template(TDX_ALTERNATIVE_PD1, tee.cfv_sha384(cfv))


@functools.lru_cache(maxsize=1)
def snp_endorsement() -> bytes:
    """Google's (synthetic) endorsement of the SEV-SNP build, listing its launch measurement for 4
    and for 32 vCPUs."""
    return tee.endorsement(
        uefi_sha384=bytes.fromhex(e2.SNP_UEFI),
        snp_measurements={4: e2.SNP_MEASUREMENT, 32: SNP_MEASUREMENT_32},
    )


def pin_for(session: dict[str, Any]) -> dict[str, Any]:
    """The pin of a session's measurement: the isolated shape's as ``evidence_v2`` makes it, or
    the shared shape's (the TDX ``pd1`` RTMR0 profile; the SEV-SNP 32-vCPU measurement)."""
    tee_type = session["tee_type"]
    machine = session["platform"]["machine_type"]
    pin = e2.tdx_pin(session) if tee_type == "tdx" else e2.snp_pin(session)
    if machine == pin["machine_type"]:
        return pin
    vcpus, memory = {"c3-standard-8": (8, 32768), "n2d-standard-32": (32, 131072)}[machine]
    pin.update(machine_type=machine, vcpus=vcpus, memory_mib=memory)
    pin["pin_version"] = pin["pin_version"].replace("4vcpu", f"{vcpus}vcpu")
    if tee_type == "tdx":
        pin["firmware_policy"]["rtmr0_template"] = copy.deepcopy(TDX_TEMPLATE_PD1)
        pin["firmware_policy"]["rtmr0_alternatives"] = [copy.deepcopy(TDX_ALTERNATIVE_PD1)]
    else:
        pin["firmware_policy"].update(vcpus=vcpus, reference_measurement=SNP_MEASUREMENT_32)
    return pin


def lower_layers_block(mode: str) -> dict[str, Any]:
    """A release provenance's ``sandbox_lower_layers`` (client 0.4.3): the mode
    the build measured from the image's own podman (5.7.0's answer)."""
    return {
        "mode": mode,
        "podman_version": "5.7.0",
        "supports_shifting": "true" if mode == "idmapped_shared" else "false",
    }


def release_members(
    out: dict[str, bytes],
    sessions: list[dict[str, Any]],
    *,
    environment: str,
    edit_pin: Callable[[dict[str, Any]], None] | None = None,
    lower_layers: str = "idmapped_shared",
    oci_runtimes: dict[str, Any] | None = None,
) -> bytes:
    """``pins/pin-set.json`` (one release per TEE, a pin per distinct measurement the sessions
    name) and each release's provenance and statement at ``release/<release_id>/``; returns the
    pin set's bytes. A shared shape's pin declares ``lower_layers``, which its release's
    provenance signs (client 0.4.3); with ``oci_runtimes`` (client 0.5.0: a provenance's
    ``sandbox_oci_runtimes`` block) the provenance of a release with a shared pin signs it and
    that pin names ``oci_runtimes: ["gvisor", "runc"]``; ``edit_pin`` edits a pin after that."""
    by_tee: dict[str, dict[str, dict[str, Any]]] = {}
    release_ids: dict[str, str] = {}
    for session in sessions:
        tee_type = session["tee_type"]
        release_ids[tee_type] = session["release_id"]
        by_tee.setdefault(tee_type, {})
        if session["measurement_name"] not in by_tee[tee_type]:
            pin = pin_for(session)
            if pin["machine_type"] in SHARED_MACHINES.values():
                pin["lower_layers"] = lower_layers
                if oci_runtimes:
                    pin["oci_runtimes"] = sorted({*oci_runtimes, "runc"})
            if edit_pin is not None:
                edit_pin(pin)
            by_tee[tee_type][session["measurement_name"]] = pin
    entries, payloads = [], {}
    for tee_type, pins in sorted(by_tee.items()):
        rows = []
        for pin in pins.values():
            if tee_type == "tdx":
                rtmr0 = tdx_rtmr0_pd1() if pin["machine_type"] == "c3-standard-8" else None
                rows.append(e2.provenance_row(pin, rtmr0=rtmr0 or e2.tdx_firmware()[2]))
            else:
                rows.append(e2.provenance_row(pin))
        image = e2.sha256(f"image {tee_type}".encode())
        payload = e2.provenance_bytes(tee_type, rows, image)
        if any(pin["machine_type"] in SHARED_MACHINES.values() for pin in pins.values()):
            document = json.loads(payload)
            document["sandbox_lower_layers"] = lower_layers_block(lower_layers)
            if oci_runtimes:
                document["sandbox_oci_runtimes"] = copy.deepcopy(oci_runtimes)
            payload = (
                json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                + "\n"
            ).encode()
        payloads[tee_type] = payload
        entries.append(
            {
                "tee_type": tee_type,
                "release_id": release_ids[tee_type],
                "image_sha256": image,
                "provenance_sha256": e2.sha256(payload),
                "pins": list(pins.values()),
            }
        )
    pin_set = e2.pin_set_bytes(entries, roots.RELEASE_CHANNELS[environment])
    out["pins/pin-set.json"] = pin_set
    for entry in entries:
        prefix = f"release/{entry['release_id']}/"
        payload = payloads[entry["tee_type"]]
        out[prefix + "provenance.json"] = payload
        out[prefix + "provenance.sig"] = e2.cosign(payload, e2.keys().provenance)
        out[prefix + "statement.json"] = e2.canonical(
            e2.release_statement(pin_set=pin_set, release=entry, environment=environment)
        )
    return pin_set


# ------------------------------------------------------------------ the TEE evidence of a VM


def vm_td(
    synthetic: tee.SyntheticRoots,
    ident: str,
    session: dict[str, Any],
    signature: str,
    serving_pem: str | None,
    records: list[dict[str, Any]],
) -> e2.Td:
    """``evidence_v2``'s Td (the quote object, collateral documents and enrollment binding of
    one VM) bound to ``session`` (a TD session, or a member session): a shared shape's quote
    carries the shared shape's RTMR0 (TDX) or 32-vCPU launch measurement (SEV-SNP)."""
    shared = session["platform"]["machine_type"] in SHARED_MACHINES.values()
    if session["tee_type"] == "tdx":
        td = e2.tdx_td(synthetic, ident, session, signature, serving_pem, records)
        if shared:
            quote = synthetic.intel.issue(
                tee.tdx_quote(
                    report_data=e2._expected(session, signature),
                    mrtd=e2.TDX_MRTD,
                    rtmrs=[tdx_rtmr0_pd1(), *e2.TDX_RTMRS],
                    mr_owner=e2.TDX_MR_OWNER,
                )
            )
            td.quote.update(quote_b64=e2.b64(quote), sha256=e2.sha256(quote))
        return td
    td = e2.snp_td(synthetic, ident, session, signature, serving_pem, records)
    endorsement = snp_endorsement()
    td.documents["gcp_launch_endorsements"] = [
        {
            "file": f"{e2.SNP_UEFI}.binarypb",
            "sha256": e2.sha256(endorsement),
            "body_b64": e2.b64(endorsement),
        }
    ]
    if shared:
        report = tee.snp_chain().sign(
            tee.snp_report_body(
                report_data=e2._expected(session, signature),
                measurement=SNP_MEASUREMENT_32,
                policy=0x30000,
            )
        )
        td.quote.update(report_b64=e2.b64(report), sha256=e2.sha256(report))
    return td


def verdict_v3(td: e2.Td, *, member_id: str | None, scope: str) -> dict[str, Any]:
    return {
        "schema": "chutes.sandbox-verdict.v3",
        "tee_type": td.session["tee_type"],
        "result": "pass",
        "verified_at": e2.FETCHED_AT,
        "measurement_name": td.session["measurement_name"],
        "pin_version": "fixture",
        "tcb_status": None,
        "advisories": [],
        "boundary": {
            "mode": "isolated" if member_id is None else "shared_vm",
            "member_id": member_id,
            "member_verified_at": None if member_id is None else e2.FETCHED_AT,
        },
        "checks": [
            {"id": "instance_identity", "label": "fixture", "result": "pass", "scope": scope}
        ],
    }


def collateral_members(out: dict[str, bytes], prefix: str, td: e2.Td) -> None:
    """``<prefix>collateral/{collateral.json, documents.json}`` as sandbox-api's bundle writer
    writes a TD's (the launch endorsements by file, their bytes under ``firmware/``), and the
    TDX binaries."""
    out[prefix + "collateral/collateral.json"] = e2.canonical(
        {
            "fetched_at": e2.FETCHED_AT,
            "source": "fixture",
            "documents_sha256": ss.canonical_sha256(td.documents),
        }
    )
    documents = copy.deepcopy(td.documents)
    for item in documents.get("gcp_launch_endorsements") or []:
        out[f"firmware/{item['file']}"] = base64.b64decode(item.pop("body_b64"))
    out[prefix + "collateral/documents.json"] = e2.canonical(
        {"label": e2.COLLATERAL_LABEL, "documents": documents}
    )
    for name, body in td.firmware.items():
        out[f"firmware/{name}"] = body


@dataclass
class Member:
    """One shared VM as bundle v3 carries it."""

    member_id: str
    session: dict[str, Any]
    signature: str
    leaf_pem: str | None
    td: e2.Td
    ledger: list[dict[str, Any]]
    document: dict[str, Any] | None

    def members(self, out: dict[str, bytes], *, pin_set_sha256: str) -> None:
        prefix = f"members/{self.member_id}/"
        out[prefix + "session.json"] = e2.canonical(self.session)
        out[prefix + "session.sig"] = self.signature.encode("ascii")
        out[prefix + "issuer.crt"] = self.session["keys"]["issuer_cert_pem"].encode("ascii")
        if self.leaf_pem is not None:
            out[prefix + "serving.crt"] = self.leaf_pem.encode("ascii")
        out[prefix + "attestation.json"] = e2.canonical(
            {
                "member_id": self.member_id,
                "session": {
                    "document": self.session,
                    "signature": self.signature,
                    "issuer_cert_pem": self.session["keys"]["issuer_cert_pem"],
                    "serving_cert_pem": self.leaf_pem,
                },
                "quote": self.td.quote,
                "verdict": verdict_v3(self.td, member_id=self.member_id, scope="member"),
                "pin_set_sha256": pin_set_sha256,
                "collateral": None,
            }
        )
        out[prefix + "enrollment.json"] = e2.canonical(
            {
                "label": "service-asserted",
                "member_id": self.member_id,
                "tee_type": self.session["tee_type"],
                "enrollment_generation": self.session["enrollment_generation"],
                "binding": self.td.binding,
                "checks": [{"id": "instance_identity", "result": "pass"}],
            }
        )
        collateral_members(out, prefix, self.td)
        out[prefix + "ledger.jsonl"] = b"".join(
            e2.canonical(entry) + b"\n" for entry in self.ledger
        )
        if self.document is not None:
            out[prefix + "trust_domain.json"] = e2.canonical(self.document)


def shared_td_members(
    out: dict[str, bytes],
    sandbox_id: str,
    session: dict[str, Any],
    signature: str,
    serving_pem: str | None,
    records: list[dict[str, Any]],
    *,
    member_id: str,
    pin_set_sha256: str,
) -> None:
    """A shared TD's ``tds/<id>/``: its session and chain, and sandbox-api's attestation view
    with ``quote: null`` and its ``member_id`` (its quote-stage checks are its member's)."""
    prefix = f"tds/{sandbox_id}/"
    out[prefix + "session.json"] = e2.canonical(session)
    out[prefix + "session.sig"] = signature.encode("ascii")
    out[prefix + "issuer.crt"] = session["keys"]["issuer_cert_pem"].encode("ascii")
    if serving_pem is not None:
        out[prefix + "serving.crt"] = serving_pem.encode("ascii")
    td = e2.Td(sandbox_id, session, signature, serving_pem, records, {}, {}, {})
    out[prefix + "attestation.json"] = e2.canonical(
        {
            "sandbox_id": sandbox_id,
            "session": {
                "document": session,
                "signature": signature,
                "issuer_cert_pem": session["keys"]["issuer_cert_pem"],
                "serving_cert_pem": serving_pem,
            },
            "quote": None,
            "member_id": member_id,
            "verdict": verdict_v3(td, member_id=member_id, scope="sandbox"),
            "pin_set_sha256": pin_set_sha256,
            "collateral": None,
        }
    )
    out[prefix + "records.jsonl"] = b"".join(
        e2.canonical({"record": e["record"], "signature": e["signature"]}) + b"\n" for e in records
    )
    out[prefix + "egress.json"] = e2.canonical({"sandbox_id": sandbox_id})


# ------------------------------------------------------------------ bundle.json


def required(path: str) -> bool:
    """The bundle writer's ``_required`` with bundle v3's member files."""
    if path.startswith("members/"):
        return path.endswith(
            (
                "/session.json",
                "/session.sig",
                "/attestation.json",
                "/ledger.jsonl",
                "/trust_domain.json",
                "/collateral/collateral.json",
                "/collateral/documents.json",
            )
        )
    if path.startswith("tds/") and path.endswith("/attestation.json"):
        return True
    return e2.required(path)


def finish(out: dict[str, bytes], document: dict[str, Any]) -> dict[str, bytes]:
    document = dict(document)
    document["files"] = [
        {"path": path, "sha256": e2.sha256(data), "bytes": len(data)}
        for path, data in sorted(out.items())
    ]
    document["required"] = sorted(path for path in out if required(path))
    out["bundle.json"] = e2.canonical(document)
    return out


def relist(members: dict[str, bytes]) -> dict[str, bytes]:
    """``bundle.json`` rewritten over the members as they now are (a tamperer's export)."""
    document = json.loads(members.pop("bundle.json"))
    return finish(members, document)


def sandbox_document(
    tee_type: str,
    sandbox_id: str,
    entries: list[dict[str, Any]],
    *,
    environment: str,
    boundaries: list[str],
    members: list[str],
    unavailable: list[dict[str, Any]] | None = None,
    schema: str = BUNDLE_SCHEMA_V3,
) -> dict[str, Any]:
    last = entries[-1]
    return {
        "schema": schema,
        "kind": "sandbox",
        "environment": environment,
        "tee_types": [tee_type],
        "sandbox_id": sandbox_id,
        "created_at": "2026-10-08T13:00:00.000000Z",
        "producer": {"component": "sandbox-api", "commit": "f" * 40},
        "digest_only": [],
        "missing": [],
        "tds_without_transcript": [],
        "unavailable": list(unavailable or []),
        "completeness": {"complete": True, "public_artifacts_available": False, "redacted": False},
        "terminal": {
            "sandbox_id": sandbox_id,
            "close_seq": last["record"]["seq"],
            "chain_sha256": ss.record_link(last["record"], last["signature"]),
        },
        "boundaries": boundaries,
        "members": members,
    }


# ------------------------------------------------------------------ sandbox bundles v3


def self_closed(tee_type: str, reason: str) -> list[dict[str, Any]]:
    """The TEE's console vector with its requested close (``close:<id>``, ``deleted``) made a
    self close of ``reason`` (``self:<id>``, no caller kind), as sandboxd writes after a
    completed begin, e.g. ``container_exited`` (shared module revision 4: the container's main
    process ended by itself) or ``monitor_lost``. A template for ``chain_v4``."""
    entries = copy.deepcopy(vector(tee_type)["records"])
    for entry in entries:
        record = entry["record"]
        if record["op"] == "close":
            record["request_id"] = f"self:{record['sandbox_id']}"
            record["caller_kind"] = None
            record["data"]["reason"] = reason
    return entries


def isolated_members(
    tee_type: str,
    synthetic: tee.SyntheticRoots,
    *,
    environment: str = "vms",
    template: list[dict[str, Any]] | None = None,
) -> dict[str, bytes]:
    """A sandbox bundle v3 of the TEE's console sandbox in an Isolated VM (a v4 session on the
    4-vCPU shape, ``boundary.mode`` ``isolated``; no ``cotenancy`` event); its chain from
    ``template`` when given (``chain_v4``'s), e.g. ``self_closed``'s."""
    vm = boot(f"isolated {tee_type}")
    transcript = ed(f"transcript isolated {tee_type}")
    session, leaf = session_v4(
        tee_type, vm, boundary=dict(ss.ISOLATED_BOUNDARY), transcript=transcript
    )
    signature = sign_session(session, vm)
    entries = chain_v4(
        tee_type,
        session,
        transcript,
        open_boundary={"mode": "isolated"},
        cotenancy=None,
        template=template,
    )
    sandbox_id = session["sandbox_id"]
    td = vm_td(synthetic, sandbox_id, session, signature, leaf, entries)
    out: dict[str, bytes] = {
        "sandbox/view.json": e2.canonical({"id": sandbox_id, "tee_type": tee_type})
    }
    pin_set = release_members(out, [session], environment=environment)
    td.members(out, pin_set_sha256=e2.sha256(pin_set))
    out["README.md"] = b"# Evidence bundle (chutes.sandbox-evidence-bundle.v3)\n"
    return finish(
        out,
        sandbox_document(
            tee_type,
            sandbox_id,
            entries,
            environment=environment,
            boundaries=["isolated"],
            members=[],
        ),
    )


# The shared fixture's sandboxes (their relations to T: module docstring).
NAMES = ("P", "Q", "D", "T", "E", "X")


@dataclass
class Shared:
    """The shared fixture's knobs (``shared_members``): what ``T``'s ``cotenancy`` event states,
    how much of the ledger the bundle carries, and hooks that change members before
    ``bundle.json`` lists them (sandbox-api writing something else)."""

    container_stopped: bool = True
    ledger_head: bool = True
    ledger_records: int | None = None  # carry only this many ledger records
    document: Callable[[dict[str, Any]], None] | None = None
    unavailable: list[dict[str, Any]] = field(default_factory=list)
    leaf: bool = True
    edit: Callable[[dict[str, bytes]], None] | None = None
    # T's session boundary before T's session is signed (the VM's agent stating something else).
    boundary: Callable[[dict[str, Any]], None] | None = None
    # T's whole session before it is signed (the agent's own readings at the slot's start, such
    # as a clocksource or MemTotal other than at the claim); it must still validate as v4.
    session: Callable[[dict[str, Any]], None] | None = None
    # A pin before its release's provenance is signed (a release that publishes that pin).
    edit_pin: Callable[[dict[str, Any]], None] | None = None
    # P's slot_open's control and egress slice CPUs as the VM's agent read them; None: the
    # shape's control CPUs.
    control_cpus: dict[str, str] | None = None
    # Client 0.4.2: T's slot was prepared ahead (``slot_prepare`` of index 3 before T's
    # session), and T's ``slot_open`` takes it.
    prepared: bool = False
    # The trust domain id that ``slot_prepare`` names (the VM's own by default).
    prepared_domain_id: str | None = None
    # The lower-layer mode the VM's member_open signs (client 0.4.3);
    # None: member_open names none (an agent before that change).
    lower_layers: Any = "idmapped_shared"
    # Client 0.4.3: the mode the VM's release declares for its shape (its shared
    # pin's ``lower_layers``, which the release provenance signs).
    release_lower_layers: str = "idmapped_shared"
    # Client 0.4.3: the image of the container ``slot_prepare`` names (its one image by default;
    # None: it holds no container), and the images it holds (None: that one image).
    prepared_container_image: Any = IMAGE
    prepared_images: list[str] | None = None
    # Client 0.4.3: that container's image reference (``...``: the
    # session template's mirror and repository at its digest).
    prepared_container_reference: Any = ...
    # Client 0.5.0 (shared module revision 3): the VM's member version and runtime: None a member v1
    # (as before), "runc" a runc member v2, "gvisor" a gVisor member v2 with T a gVisor sandbox.
    runtime: str | None = None
    # A gVisor T's begin probe (``PASSING_PROBE`` by default; None a null probe).
    runtime_probe: Any = ...
    # The runtime file the member session and T's session name, and the one the release
    # provenance signs (None: the same file).
    runtime_file: bytes = RUNTIME_FILE
    provenance_runtime_file: bytes | None = None
    # The member session before it is signed (it must still validate).
    member: Callable[[dict[str, Any]], None] | None = None
    # Each member ledger record's data (kind, data) before the ledger key signs it.
    ledger_data: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None
    # T's session after it validates and before the boot key signs it (a VM's agent signing a
    # session that does not validate).
    session_raw: Callable[[dict[str, Any]], None] | None = None


def sandbox_ids(tee_type: str) -> dict[str, str]:
    """The shared fixture's sandbox ids: ``T`` is the console vector's own."""
    ids = {name: uuid4(f"{tee_type} sandbox {name}") for name in NAMES}
    ids["T"] = e2.sessions_v3()[tee_type]["session"]["sandbox_id"]
    return ids


def member_id(tee_type: str) -> str:
    return uuid4(f"{tee_type} member")


def domain_id() -> str:
    return ss.trust_domain_id("direct", DOMAIN_UUID)


def shared_members(
    tee_type: str,
    synthetic: tee.SyntheticRoots,
    *,
    environment: str = "vms",
    options: Shared | None = None,
) -> dict[str, bytes]:
    """A sandbox bundle v3 of console sandbox ``T`` in a Shared VM of the direct trust domain
    ``fixture-graders`` (module docstring: its member ledger and co-tenants)."""
    options = options or Shared()
    vm = boot(f"shared {tee_type}")
    ids, mid, did = sandbox_ids(tee_type), member_id(tee_type), domain_id()
    small, medium = GROUPS[tee_type]["small"], GROUPS[tee_type]["medium"]
    machine = SHARED_MACHINES[tee_type]
    template = vector(tee_type)["session"]
    ledger_key = ed(f"ledger {tee_type}")
    leaf_pem, leaf_spki = vm.leaf(
        f"member-{mid}",
        ss.SANDBOX_MEMBER_LEAF_OID,
        ss.member_leaf_claims(mid, sha(f"claim {tee_type}"), vm.spki_sha256),
    )
    member = {
        "schema": ss.MEMBER_SESSION_SCHEMA_V1,
        "member_id": mid,
        "claim_request_sha256": sha(f"claim {tee_type}"),
        "service_nonce": sha(f"member nonce {tee_type}"),
        "server_id": template["server_id"],
        "measurement_name": SHARED_NAMES[tee_type],
        "enrollment_generation": template["enrollment_generation"],
        "release_id": template["release_id"],
        "provider": "gcp",
        "tee_type": tee_type,
        "platform": dict(PLATFORMS_V4[tee_type]),
        "shape": ss.member_shape(tee_type, machine, scratch_total_bytes=SCRATCH_TOTAL[tee_type]),
        "trust_domain": {"id": did, "kind": "direct"},
        "keys": {
            "ledger_ed25519": raw_hex(ledger_key),
            "serving_leaf_spki_sha256": leaf_spki,
            "client_spki_sha256": template["keys"]["client_spki_sha256"],
            "issuer_spki_sha256": vm.spki_sha256,
            "issuer_cert_pem": vm.pem,
        },
        "agent_version": "sandbox-agent-v4",
        "memberd_version": "memberd-v1",
        "issued_at": ISSUED_AT,
        "monotonic_anchor_ns": ANCHOR_NS,
        "lifetime_max_seconds": 86400,
    }
    if options.runtime is not None:
        member.update(
            schema=ss.MEMBER_SESSION_SCHEMA_V2,
            shape=ss.member_shape(
                tee_type, machine, scratch_total_bytes=SCRATCH_TOTAL[tee_type], member_version=2
            ),
            oci_runtime=(
                ss.gvisor_member_block(options.runtime_file)
                if options.runtime == ss.GVISOR_RUNTIME
                else ss.runc_member_block()
            ),
        )
    if options.member is not None:
        options.member(member)
    ss.validate_any_member_session(member)
    member_signature = ss.sign_member_session(member, vm.key, deterministic=True)
    ledger = Ledger(member, ledger_key)
    ledger.edit = options.ledger_data
    open_record = vector(tee_type)["records"][0]["record"]["data"]
    opened = {
        "cpu_siblings": thread_siblings(PLATFORMS_V4[tee_type]["vcpus"]),
        "isolation": {**copy.deepcopy(open_record["isolation"]), "ksm": "off"},
        "shape": copy.deepcopy(member["shape"]),
        "trust_domain": {"id": did, "kind": "direct"},
    }
    if options.lower_layers is not None:
        opened["lower_layers"] = options.lower_layers
    ledger.append("member_open", opened)
    ledger.append(
        "slot_open",
        slot_open(
            0, "small", small, ids["P"], did, tee_type=tee_type, control_cpus=options.control_cpus
        ),
    )
    ledger.append("slot_close", slot_close(0, ids["P"], "released", {"seq": 9, "sha256": sha("P")}))
    ledger.append("slot_open", slot_open(1, "small", small, ids["Q"], did, tee_type=tee_type))
    ledger.append("slot_close", slot_close(1, ids["Q"], "teardown_failed"))
    start = ledger.append(
        "slot_open", slot_open(2, "small", small, ids["D"], did, tee_type=tee_type)
    )
    if options.prepared:
        start = ledger.append(
            "slot_prepare",
            slot_prepare(
                3,
                "medium",
                medium,
                options.prepared_domain_id or did,
                container_image=options.prepared_container_image,
                images=options.prepared_images,
                container_reference=options.prepared_container_reference,
                reference_prefix=(
                    f"{template['task_image']['mirror']}/{template['task_image']['repository']}"
                ),
            ),
        )
    transcript = ed(f"transcript shared {tee_type}")
    boundary = {
        "member": {
            "cotenants_at_start": 1,
            "ledger_head_at_start": dict(start),
            "member_id": mid,
            "member_session_sha256": ss.session_sha256(member),
        },
        "mode": "shared_vm",
        "slot": ss.slot_block(3, "medium"),
        "trust_domain": {"id": did, "kind": "direct"},
    }
    if options.boundary is not None:
        options.boundary(boundary)
    session, serving_pem = session_v4(
        tee_type,
        vm,
        boundary=boundary,
        transcript=transcript,
        slot_class="medium",
        cpuset=medium,
        member_version=1 if options.runtime is None else 2,
    )
    if options.runtime == ss.GVISOR_RUNTIME:
        session = gvisor_session(session, options.runtime_file)
    if options.session is not None:
        options.session(session)
        ss.validate_any_session(session)
    if options.session_raw is not None:
        options.session_raw(session)
    signature = sign_session(session, vm)
    a = ledger.append(
        "slot_open",
        slot_open(
            3,
            "medium",
            medium,
            ids["T"],
            did,
            tee_type=tee_type,
            session_sha256=ss.session_sha256(session),
            start_request_sha256=session["start_request_sha256"],
            image=session["task_image"]["manifest_digest"],
        ),
    )
    b = ledger.append("slot_open", slot_open(4, "small", small, ids["E"], did, tee_type=tee_type))
    cotenancy = {
        "container_stopped": options.container_stopped,
        "ledger_head": dict(b) if options.ledger_head else None,
    }
    entries = chain_v4(
        tee_type,
        session,
        transcript,
        open_boundary={"mode": "shared_vm", "ledger_head": dict(a)},
        cotenancy=cotenancy,
        runtime_probe=options.runtime_probe,
    )
    ledger.append("slot_open", slot_open(5, "small", small, ids["X"], did, tee_type=tee_type))
    ledger.append("slot_close", slot_close(3, ids["T"], "released", close_head(entries)))
    ledger.append("slot_close", slot_close(2, ids["D"], "released", {"seq": 4, "sha256": sha("D")}))
    carried = ledger.entries[: options.ledger_records] if options.ledger_records else ledger.entries
    document = {
        "schema": ss.TRUST_DOMAIN_SCHEMA_V1,
        "id": did,
        "kind": "direct",
        "uuid": DOMAIN_UUID,
        "name": DOMAIN_NAME,
        "run_id": None,
        "trial_id": None,
        "tee_type": tee_type,
        "created_at": DOMAIN_CREATED,
    }
    if options.document is not None:
        options.document(document)
    vm_member = Member(
        member_id=mid,
        session=member,
        signature=member_signature,
        leaf_pem=leaf_pem if options.leaf else None,
        td=vm_td(synthetic, mid, member, member_signature, None, []),
        ledger=list(carried),
        document=document,
    )
    sandbox_id = ids["T"]
    out: dict[str, bytes] = {
        "sandbox/view.json": e2.canonical({"id": sandbox_id, "tee_type": tee_type})
    }
    gvisor = options.runtime == ss.GVISOR_RUNTIME
    signed_file = options.provenance_runtime_file or options.runtime_file
    pin_set = release_members(
        out,
        [member, session],
        environment=environment,
        edit_pin=options.edit_pin,
        lower_layers=options.release_lower_layers,
        oci_runtimes=(
            {ss.GVISOR_RUNTIME: ss.gvisor_provenance_entry(signed_file)} if gvisor else None
        ),
    )
    vm_member.members(out, pin_set_sha256=e2.sha256(pin_set))
    shared_td_members(
        out,
        sandbox_id,
        session,
        signature,
        serving_pem,
        entries,
        member_id=mid,
        pin_set_sha256=e2.sha256(pin_set),
    )
    # A member v2 (either runtime) comes only in a bundle v4.
    schema = BUNDLE_SCHEMA_V3 if options.runtime is None else BUNDLE_SCHEMA_V4
    out["README.md"] = f"# Evidence bundle ({schema})\n".encode()
    if options.edit is not None:
        options.edit(out)
    return finish(
        out,
        sandbox_document(
            tee_type,
            sandbox_id,
            entries,
            environment=environment,
            boundaries=["shared_vm"],
            members=[mid],
            unavailable=options.unavailable,
            schema=schema,
        ),
    )


def cotenants(tee_type: str) -> dict[str, str]:
    """``T``'s co-tenants in the shared fixture: ``{name: sandbox id}``."""
    ids = sandbox_ids(tee_type)
    return {name: ids[name] for name in ("P", "Q", "D", "E")}


# ------------------------------------------------------------------ run bundles v3


@functools.lru_cache(maxsize=1)
def member_vectors() -> dict[str, Any]:
    return json.loads(MEMBER_VECTORS.read_text())


def run_view(name: str) -> dict[str, Any]:
    """The shared member fixture's J14 run view ``name`` (a fresh copy) and its expected J14 row."""
    for item in member_vectors()["runs"]["views"]:
        if item["name"] == name:
            return copy.deepcopy(item)
    raise KeyError(name)


def run_members(
    synthetic: tee.SyntheticRoots,
    name: str,
    *,
    environment: str = "vms",
    edit: Callable[[dict[str, bytes]], None] | None = None,
) -> dict[str, bytes]:
    """A run bundle v3 of the shared member fixture's J14 run view ``name``: the run members of
    ``tests/fakes/bundle.py``; the runner TD (and any isolated TD) with its own synthetic quote;
    each shared TD's members with ``quote: null`` and no collateral of its own (its member's is
    its collateral, as chutes-api exports it); each member
    with its synthetic quote over its member session, its ledger as the view carries it and the
    trust-domain document of its run or trial domain. ``bundle.json``'s report and flags are the
    shared evaluator's over the view as exported."""
    view = run_view(name)["view"]
    shared = {
        sandbox_id: entry
        for sandbox_id, entry in view["sandboxes"].items()
        if entry.get("session") is not None
        and (entry["session"].get("boundary") or {}).get("mode") == "shared_vm"
    }
    members_by_id: dict[str, Member] = {}
    for member_id_, entry in (view.get("members") or {}).items():
        session = entry["session"]
        domain = session["trust_domain"]
        sessions = [s["session"] for s in shared.values()]
        run_id = view["run_id"]
        trial_id = None
        if domain["kind"] == "trial":
            trial_id = next(
                s["trial_id"]
                for s in sessions
                if s["boundary"]["member"]["member_id"] == member_id_
            )
        document = {
            "schema": ss.TRUST_DOMAIN_SCHEMA_V1,
            "id": domain["id"],
            "kind": domain["kind"],
            "uuid": None,
            "name": None,
            "run_id": run_id,
            "trial_id": trial_id,
            "tee_type": session["tee_type"],
            "created_at": DOMAIN_CREATED,
        }
        members_by_id[member_id_] = Member(
            member_id=member_id_,
            session=session,
            signature=entry["session_signature"],
            leaf_pem=None,
            td=vm_td(synthetic, member_id_, session, entry["session_signature"], None, []),
            ledger=list(entry["records"]),
            document=document,
        )
    return write_run(synthetic, view, members_by_id, {}, environment=environment, edit=edit)


def shared_run_members(
    synthetic: tee.SyntheticRoots,
    *,
    opt_in: bool = True,
    tee_type: str = "tdx",
    environment: str = "vms",
    edit: Callable[[dict[str, bytes]], None] | None = None,
    plain_model: bool = True,
    runner_edit: RunnerEdit | None = None,
    spec_edit: Callable[[dict[str, Any]], None] | None = None,
    grader_session_plan: dict[str, Any] | None = None,
) -> dict[str, bytes]:
    """A run bundle v3 of the complete shared run (``shared_run``, with its ``plain_model``,
    ``runner_edit``, ``spec_edit`` and ``grader_session_plan``), every TD's serving leaf and
    memberd's included."""
    run = shared_run(
        synthetic,
        opt_in=opt_in,
        tee_type=tee_type,
        plain_model=plain_model,
        runner_edit=runner_edit,
        spec_edit=spec_edit,
        grader_session_plan=grader_session_plan,
    )
    return write_run(
        synthetic,
        run.view,
        {run.member.member_id: run.member},
        run.serving,
        environment=environment,
        edit=edit,
    )


def write_run(
    synthetic: tee.SyntheticRoots,
    view: dict[str, Any],
    members_by_id: dict[str, Member],
    serving: dict[str, str],
    *,
    environment: str,
    edit: Callable[[dict[str, bytes]], None] | None,
) -> dict[str, bytes]:
    """A run bundle v3 of ``view``: ``tests/fakes/bundle.py``'s run members, every TD's and
    member's members (``serving``: the TDs' serving leaves carried), and ``bundle.json``."""
    shared = {
        sandbox_id: entry
        for sandbox_id, entry in view["sandboxes"].items()
        if entry.get("session") is not None
        and (entry["session"].get("boundary") or {}).get("mode") == "shared_vm"
    }
    # The sandbox API's statements are over the view as exported: every TD's collateral is
    # captured, a shared TD's being its member's (``members/<member_id>/collateral/``; the TD
    # has no quote and no ``tds/<id>/collateral/`` of its own, as sandbox-api writes it).
    stated = copy.deepcopy(view)
    labels: dict[str, Any] = {}
    out = v1.members(stated)
    for path in [p for p in out if p.startswith("tds/") or p == "bundle.json"]:
        del out[path]
    tds_sessions = [view["runner"]["session"]] + [
        e["session"] for e in view["sandboxes"].values() if e.get("session") is not None
    ]
    sessions = tds_sessions + [m.session for m in members_by_id.values()]
    # the run's members sign per_slot_copy (their member_open below), as their release declares
    pin_set = release_members(out, sessions, environment=environment, lower_layers="per_slot_copy")
    pin_sha = e2.sha256(pin_set)
    isolated = [(view["runner"]["sandbox_id"], view["runner"])] + [
        (sid, e)
        for sid, e in view["sandboxes"].items()
        if e.get("session") is not None and sid not in shared
    ]
    for sandbox_id, entry in isolated:
        td = vm_td(
            synthetic,
            sandbox_id,
            entry["session"],
            entry["session_signature"],
            serving.get(sandbox_id),
            entry["records"],
        )
        td.members(out, pin_set_sha256=pin_sha)
        labels[sandbox_id] = json.loads(out[f"tds/{sandbox_id}/collateral/collateral.json"])
    for vm_member in members_by_id.values():
        vm_member.members(out, pin_set_sha256=pin_sha)
    for sandbox_id, entry in shared.items():
        mid = entry["session"]["boundary"]["member"]["member_id"]
        shared_td_members(
            out,
            sandbox_id,
            entry["session"],
            entry["session_signature"],
            serving.get(sandbox_id),
            entry["records"],
            member_id=mid,
            pin_set_sha256=pin_sha,
        )
    stated["runner"]["collateral"] = labels.get(view["runner"]["sandbox_id"])
    for sandbox_id, entry in stated["sandboxes"].items():
        if sandbox_id in labels:
            entry["collateral"] = labels[sandbox_id]
    for member_id, entry in (stated.get("members") or {}).items():
        label = out.get(f"members/{member_id}/collateral/collateral.json")
        entry["collateral"] = json.loads(label) if label is not None else None
    out["run/crosscheck.json"] = e2.canonical(ss.crosscheck(stated))
    if edit is not None:
        edit(out)
    flags = ss.evidence_flags(stated)
    entries = view["runner"]["records"]
    last = entries[-1]
    modes = sorted({(s.get("boundary") or {}).get("mode", "isolated") for s in tds_sessions})
    return finish(
        out,
        {
            "schema": BUNDLE_SCHEMA_V3,
            "kind": "run",
            "environment": environment,
            "tee_types": sorted({s["tee_type"] for s in tds_sessions}),
            "run_id": view["run_id"],
            "client_nonce": (view.get("spec") or {}).get("client_nonce"),
            "created_at": "2026-10-08T13:00:00.000000Z",
            "producer": {"component": "sandbox-api", "commit": "f" * 40},
            "digest_only": [],
            "missing": flags["missing"],
            "tds_without_transcript": [],
            "unavailable": [],
            "body_refs": list(view.get("body_refs") or []),
            "completeness": {
                "execution_evidence_complete": flags["execution_evidence_complete"],
                "complete": flags["execution_evidence_complete"] and not flags["missing"],
                "public_artifacts_available": False,
                "redacted": False,
            },
            "trials": flags["trials"],
            "terminal": {
                "runner_sandbox_id": view["runner"]["sandbox_id"],
                "close_seq": last["record"]["seq"],
                "chain_sha256": ss.record_link(last["record"], last["signature"]),
            },
            "boundaries": modes,
            "members": sorted(
                {
                    s["boundary"]["member"]["member_id"]
                    for s in tds_sessions
                    if (s.get("boundary") or {}).get("mode") == "shared_vm"
                }
            ),
        },
    )


# ------------------------------------------------------------------ a complete shared run


def _substitute(value: Any, names: dict[str, str]) -> Any:
    """``value`` with every string equal to a key of ``names`` replaced by its value."""
    if isinstance(value, str):
        return names.get(value, value)
    if isinstance(value, list):
        return [_substitute(item, names) for item in value]
    if isinstance(value, dict):
        return {key: _substitute(item, names) for key, item in value.items()}
    return value


# A model id of the same length as GT-02's ``moonshotai/Kimi-K2.6-TEE`` that the golden's model list
# carries without ``confidential_compute`` and that does not end in ``-TEE``: not a Chutes TEE model.
PLAIN_MODEL = "moonshotai/Kimi-K2.6-OSS"


def _plain_model(view: dict[str, Any], names: dict[str, str]) -> None:
    """GT-02 calls ``moonshotai/Kimi-K2.6-TEE`` in plaintext. Under run spec v3 that fails J13 (a
    Chutes TEE model's calls are end-to-end encrypted to an attested instance),
    so the converted run calls ``PLAIN_MODEL`` instead: the spec's model, ``run_open``'s (through
    ``names``), the recorded models answer (the same length; its new digest through ``names``) and
    the claims (their new digests, which ``trial_result`` signs, through ``names``). J13 is then
    ``not_applicable``."""
    old = view["spec"]["model"]["model"]
    assert len(old) == len(PLAIN_MODEL) and not PLAIN_MODEL.endswith("-TEE")
    names[old] = PLAIN_MODEL
    view["spec"] = {**view["spec"], "model": {**view["spec"]["model"], "model": PLAIN_MODEL}}
    outcomes = {
        entry["record"]["data"]["call_id"]: entry["record"]["data"]
        for entry in view["runner"]["records"]
        if entry["record"]["op"] == "model_call" and entry["record"]["stage"] == "outcome"
    }
    lookups = [
        outcomes[entry["record"]["data"]["call_id"]]["response_sha256"]
        for entry in view["runner"]["records"]
        if entry["record"]["op"] == "model_call"
        and entry["record"]["stage"] == "accept"
        and entry["record"]["data"]["purpose"] == "models"
    ]
    for digest in lookups:
        raw = base64.b64decode(view["bodies"][digest])
        swapped = raw.replace(old.encode(), PLAIN_MODEL.encode())
        assert len(swapped) == len(raw)
        new = hashlib.sha256(swapped).hexdigest()
        names[digest] = new
        view["bodies"][new] = base64.b64encode(swapped).decode("ascii")
        del view["bodies"][digest]
        view["blobs"] = {names.get(key, key): size for key, size in view["blobs"].items()}
        view["body_refs"] = [
            {**ref, "sha256": names.get(ref["sha256"], ref["sha256"])} for ref in view["body_refs"]
        ]
    for trial_id, claim in list(view["claims"].items()):
        changed = _substitute(claim, {old: PLAIN_MODEL})
        names[ss.canonical_sha256(claim)] = ss.canonical_sha256(changed)
        view["claims"][trial_id] = changed


@dataclass
class SharedRun:
    """The converted run (``shared_run``): its view (run spec v3, a v4 isolated runner, the
    trial's agent and grader in one Shared VM of the trial domain, the member's session and
    ledger), its member, and the serving leaves of its TDs."""

    view: dict[str, Any]
    member: Member
    serving: dict[str, str]


def _on_tee(session: dict[str, Any], tee_type: str) -> dict[str, Any]:
    """A TDX golden session moved to ``tee_type``: the TEE, the 4-vCPU shape's platform, the
    measurement and release of that TEE's console vector."""
    if tee_type == "tdx":
        return session
    template = e2.sessions_v3()[tee_type]["session"]
    return {
        **session,
        **{name: copy.deepcopy(template[name]) for name in ("tee_type", "platform")},
        "measurement_name": template["measurement_name"],
        "release_id": template["release_id"],
    }


# ``runner_edit(records, view, manifest, runner_session) -> (records, moved)``: edits the runner's
# records (unsigned, digests already substituted) before they are signed, and returns them with
# ``moved``, each kept record's old seq mapped to its new one (``tests/fakes/e2ee_run.py``).
RunnerEdit = Callable[
    [list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any]],
    tuple[list[dict[str, Any]], dict[int, int]],
]


def _with_plan(
    session: dict[str, Any], plan: dict[str, Any], names: dict[str, str]
) -> dict[str, Any]:
    """``session`` with the egress plan ``plan``, its plan digest and network-policy digest
    recomputed; ``names`` maps the old plan digest to the new one (the runner's create and
    ``sandbox_bound`` records name it)."""
    if session["egress"]["plan"] == plan:
        return session
    out = copy.deepcopy(session)
    out["egress"]["plan"] = copy.deepcopy(plan)
    out["egress"]["plan_sha256"] = ss.canonical_sha256(plan)
    out["egress"]["policy_sha256"] = ss.egress_policy_sha256(out)
    names[session["egress"]["plan_sha256"]] = out["egress"]["plan_sha256"]
    return out


def shared_run(
    synthetic: tee.SyntheticRoots,
    *,
    opt_in: bool = True,
    tee_type: str = "tdx",
    plain_model: bool = True,
    runner_edit: RunnerEdit | None = None,
    spec_edit: Callable[[dict[str, Any]], None] | None = None,
    grader_session_plan: dict[str, Any] | None = None,
) -> SharedRun:
    """The sandbox runtime's golden run GT-02 (Harbor patch transfer, ``terminus-2``, TDX),
    complete and passing, converted to the shared-VM formats under test keys (and, for
    ``tee_type`` ``sev-snp``, moved to that TEE: its sessions' TEE, platform, measurement and
    release, and the spec's resolved ``tee_type``): run spec v3 with ``boundary
    {mode: shared_vm, scope: trial, slot_class: small, agent_grader_opt_in}``; the runner session
    v4 (isolated) and its chain as records v4, re-signed, with every digest it names that changed
    (the spec's, the runner's and the TDs' sessions', the manifest's chain head and digest)
    replaced; the agent and grader sessions v4 in slots 0 and 1 of one ``c3-standard-8`` member
    claimed for the trial's domain, their chains with their ``cotenancy`` events; the member
    session and its ledger (member_open, the agent's and the grader's slot_open, the agent's
    container killed with the grader's slot open, then each slot_close). The run calls a model
    that is not a Chutes TEE model (``_plain_model``), unless ``plain_model`` is False: then it
    keeps GT-02's Chutes TEE model, and ``runner_edit`` (``RunnerEdit``) makes its calls the
    attested ones (``tests/fakes/e2ee_run.py``). ``spec_edit(spec)`` edits the run spec v3 before
    it is bound (client 0.5.1: its catalog and its grader plan); a grader plan it
    sets is the grader session's plan, and the runner's records name its digest, unless
    ``grader_session_plan`` gives the grader session another plan (a grader TD that ran a plan
    the spec does not sign; the runner's records name that one)."""
    golden = json.loads(
        (REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-02.json").read_text()
    )["view"]
    view = copy.deepcopy(golden)
    names: dict[str, str] = {}
    golden_spec = ss.canonical_sha256(view["spec"])
    if plain_model:
        _plain_model(view, names)
    spec = dict(view["spec"], schema=ss.RUN_SPEC_SCHEMA_V9, tee_type=tee_type)
    spec["boundary"] = {
        "agent_grader_opt_in": opt_in,
        "mode": "shared_vm",
        "scope": "trial",
        "slot_class": "small",
    }
    if spec_edit is not None:
        spec_edit(spec)
    names[golden_spec] = ss.canonical_sha256(spec)
    view["spec"] = spec
    serving: dict[str, str] = {}
    # The member: one c3-standard-8 VM claimed for the trial's domain.
    (agent_id, agent), (grader_id, grader) = sorted(
        view["sandboxes"].items(), key=lambda item: item[1]["session"]["role"]
    )
    run_id, trial_id = view["run_id"], agent["session"]["trial_id"]
    did = ss.trust_domain_id("trial", run_id, trial_id)
    mid = uuid4(f"shared run member {tee_type}")
    vm = boot(f"shared run member {tee_type}")
    ledger_key = ed(f"shared run ledger {tee_type}")
    leaf_pem, leaf_spki = vm.leaf(
        f"member-{mid}",
        ss.SANDBOX_MEMBER_LEAF_OID,
        ss.member_leaf_claims(mid, sha("shared run claim"), vm.spki_sha256),
    )
    template = _on_tee(agent["session"], tee_type)
    member = {
        "schema": ss.MEMBER_SESSION_SCHEMA_V1,
        "member_id": mid,
        "claim_request_sha256": sha("shared run claim"),
        "service_nonce": sha("shared run member nonce"),
        "server_id": template["server_id"],
        "measurement_name": SHARED_NAMES[tee_type],
        "enrollment_generation": template["enrollment_generation"],
        "release_id": template["release_id"],
        "provider": "gcp",
        "tee_type": tee_type,
        "platform": dict(PLATFORMS_V4[tee_type]),
        "shape": ss.member_shape(
            tee_type, SHARED_MACHINES[tee_type], scratch_total_bytes=SCRATCH_TOTAL[tee_type]
        ),
        "trust_domain": {"id": did, "kind": "trial"},
        "keys": {
            "ledger_ed25519": raw_hex(ledger_key),
            "serving_leaf_spki_sha256": leaf_spki,
            "client_spki_sha256": template["keys"]["client_spki_sha256"],
            "issuer_spki_sha256": vm.spki_sha256,
            "issuer_cert_pem": vm.pem,
        },
        "agent_version": "sandbox-agent-v4",
        "memberd_version": "memberd-v1",
        "issued_at": ISSUED_AT,
        "monotonic_anchor_ns": ANCHOR_NS,
        "lifetime_max_seconds": 86400,
    }
    ss.validate_member_session_v1(member)
    member_signature = ss.sign_member_session(member, vm.key, deterministic=True)
    ledger = Ledger(member, ledger_key)
    open_data = agent["records"][0]["record"]["data"]
    ledger.append(
        "member_open",
        {
            "cpu_siblings": thread_siblings(PLATFORMS_V4[tee_type]["vcpus"]),
            "isolation": {**copy.deepcopy(open_data["isolation"]), "ksm": "off"},
            "lower_layers": "per_slot_copy",
            "shape": copy.deepcopy(member["shape"]),
            "trust_domain": {"id": did, "kind": "trial"},
        },
    )
    built: dict[str, dict[str, Any]] = {}
    for index, (sandbox_id, entry) in enumerate(((agent_id, agent), (grader_id, grader))):
        start = dict(ledger.head)
        boundary = {
            "member": {
                "cotenants_at_start": index,
                "ledger_head_at_start": start,
                "member_id": mid,
                "member_session_sha256": ss.session_sha256(member),
            },
            "mode": "shared_vm",
            "slot": ss.slot_block(index, "small"),
            "trust_domain": {"id": did, "kind": "trial"},
        }
        transcript = ed(f"shared run transcript {index}")
        template = _on_tee(entry["session"], tee_type)
        if template["role"] == "grader":
            ran = spec["egress"]["plans"]["grader"]
            template = _with_plan(
                template, ran if grader_session_plan is None else grader_session_plan, names
            )
        session, serving[sandbox_id] = session_v4(
            tee_type,
            vm,
            boundary=boundary,
            transcript=transcript,
            slot_class="small",
            cpuset=GROUPS[tee_type]["small"],
            template=template,
        )
        names[ss.session_sha256(entry["session"])] = ss.session_sha256(session)
        a = ledger.append(
            "slot_open",
            slot_open(
                index,
                "small",
                GROUPS[tee_type]["small"],
                sandbox_id,
                did,
                tee_type=tee_type,
                session_sha256=ss.session_sha256(session),
                start_request_sha256=session["start_request_sha256"],
                role=session["role"],
                run_id=run_id,
                trial_id=trial_id,
                image=session["task_image"]["manifest_digest"],
            ),
        )
        built[sandbox_id] = {"session": session, "transcript": transcript, "a": a}
    # The agent's container is killed while the grader's slot is open; the grader's after the
    # agent's slot closed.
    heads = {agent_id: dict(ledger.head)}
    for sandbox_id, entry in ((agent_id, agent), (grader_id, grader)):
        item = built[sandbox_id]
        if sandbox_id == grader_id:
            heads[grader_id] = dict(ledger.head)
        records = chain_v4(
            tee_type,
            item["session"],
            item["transcript"],
            open_boundary={"mode": "shared_vm", "ledger_head": dict(item["a"])},
            cotenancy={"container_stopped": True, "ledger_head": heads[sandbox_id]},
            template=entry["records"],
        )
        session = item["session"]
        view["sandboxes"][sandbox_id].update(
            session=session,
            session_signature=sign_session(session, vm),
            records=records,
        )
        ledger.append(
            "slot_close",
            slot_close(
                built[sandbox_id]["session"]["boundary"]["slot"]["index"],
                sandbox_id,
                "released",
                close_head(records),
            ),
        )
    # The runner: an Isolated VM of its own; its chain re-signed with the digests replaced.
    runner_vm = boot(f"shared run runner {tee_type}")
    runner_transcript = ed(f"shared run runner transcript {tee_type}")
    runner = view["runner"]
    runner_session, serving[runner["sandbox_id"]] = session_v4(
        tee_type,
        runner_vm,
        boundary=dict(ss.ISOLATED_BOUNDARY),
        transcript=runner_transcript,
        template=dict(
            _on_tee(runner["session"], tee_type), run_spec_sha256=ss.canonical_sha256(spec)
        ),
    )
    names[ss.session_sha256(runner["session"])] = ss.session_sha256(runner_session)
    manifest = _substitute(view["manifest"], names)
    head_seq = manifest["chain_head"]["seq"]
    digest = ss.session_sha256(runner_session)
    prev = ss.ZERO_SHA256
    entries = []
    records = [_substitute(copy.deepcopy(entry["record"]), names) for entry in runner["records"]]
    if runner_edit is not None:
        records, moved = runner_edit(records, view, manifest, runner_session)
        head_seq = moved.get(head_seq, head_seq)
        manifest["chain_head"]["seq"] = head_seq
    for record in records:
        record.update(schema=ss.RECORD_SCHEMA_V4, prev_sha256=prev, session_sha256=digest)
        if record["op"] == "open" and record["observer"] == "sandboxd":
            record["data"] = {**record["data"], "boundary": {"mode": "isolated"}}
        if record["op"] == "close" and record["stage"] == "outcome":
            record["data"].update(head_sha256=prev)
        if record["op"] == "run_finish":
            record["data"]["manifest_sha256"] = ss.canonical_sha256(manifest)
        signature = ss.sign_record(record, runner_transcript)
        entries.append({"record": record, "signature": signature})
        prev = ss.record_link(record, signature)
        if record["seq"] == head_seq:
            manifest["chain_head"]["chain_sha256"] = prev
    view["manifest"] = manifest
    view["runner"].update(
        session=runner_session,
        session_signature=sign_session(runner_session, runner_vm),
        records=entries,
    )
    view["members"] = {
        mid: {
            "session": member,
            "session_signature": member_signature,
            "records": list(ledger.entries),
        }
    }
    document = {
        "schema": ss.TRUST_DOMAIN_SCHEMA_V1,
        "id": did,
        "kind": "trial",
        "uuid": None,
        "name": None,
        "run_id": run_id,
        "trial_id": trial_id,
        "tee_type": tee_type,
        "created_at": DOMAIN_CREATED,
    }
    vm_member = Member(
        member_id=mid,
        session=member,
        signature=member_signature,
        leaf_pem=leaf_pem,
        td=vm_td(synthetic, mid, member, member_signature, None, []),
        ledger=list(ledger.entries),
        document=document,
    )
    return SharedRun(view=view, member=vm_member, serving=serving)
