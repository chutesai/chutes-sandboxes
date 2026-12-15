"""Evidence bundles v2 (``chutes.sandbox-evidence-bundle.v2``) for the offline verifier's tests,
laid out as sandbox-api's bundle writer writes them (``api/sandbox/bundle.py``: ``td_members``,
``release_members``, ``firmware_members`` and ``firmware_documents``, the sandbox kind's
``_build_sandbox`` and the run kind's ``_build``, and the keyed release layout
``release/<release_id>/<tee_type>/<sequence>/``).

The sessions and records are signed fixtures: the sandbox kind's are sek8s's v3 console vectors
(``tests/fixtures/verify/sessions_v3.json``: ``console_tdx`` and ``console_sev-snp`` with a
complete chain each, their serving certificates included), the run kind's the shared v3 golden
run ``GT-01`` (runner and agent TDs, TDX). Every TEE artefact is synthetic and bound to those
sessions (``tests/fakes/tee.py``), and so are the release provenance (an ECDSA P-256 test
provenance key), the sandbox release statements (an Ed25519 test release key) and the catalog
statement (an ECDSA P-256 test catalog key). ``Keys.files`` writes their public halves for the
command's ``--provenance-key``, ``--receipt-key`` and ``--catalog-key``.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import functools
import hashlib
import io
import json
import tarfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.trust import roots
from tests.conftest import REPO_ROOT
from tests.fakes import bundle as v1
from tests.fakes import tee

FIXTURES = REPO_ROOT / "tests/fixtures/verify"
SESSIONS_V3 = FIXTURES / "sessions_v3.json"
GOLDENS_V3 = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden"
FETCHED_AT = "2026-10-08T12:00:05.000000Z"
COLLATERAL_LABEL = "fetched by sandbox-api at admission"
STATEMENT_ISSUED = int(dt.datetime(2026, 10, 1, tzinfo=dt.UTC).timestamp())


def canonical(value: Any) -> bytes:
    return ss.canonical(value)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hex96(label: str) -> str:
    return hashlib.sha384(label.encode()).hexdigest().upper()


@functools.lru_cache(maxsize=1)
def sessions_v3() -> dict[str, Any]:
    return json.loads(SESSIONS_V3.read_text())


@dataclass(frozen=True)
class Keys:
    """Test signing keys: the release provenance key, a sandbox release key and the catalog key."""

    provenance: ec.EllipticCurvePrivateKey
    release: ed25519.Ed25519PrivateKey
    catalog: ec.EllipticCurvePrivateKey

    @staticmethod
    def pem(public_key: Any) -> bytes:
        return public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def files(self, directory: Path) -> dict[str, Path]:
        directory.mkdir(parents=True, exist_ok=True)
        out = {}
        for name, key in (
            ("provenance", self.provenance),
            ("release", self.release),
            ("catalog", self.catalog),
        ):
            path = directory / f"{name}.pem"
            path.write_bytes(self.pem(key.public_key()))
            out[name] = path
        return out

    def argv(self, directory: Path) -> list[str]:
        files = self.files(directory)
        return [
            "--provenance-key",
            str(files["provenance"]),
            "--receipt-key",
            str(files["release"]),
            "--catalog-key",
            str(files["catalog"]),
        ]

    def trust(self, environment: str = "vms") -> roots.TrustInputs:
        return roots.default_trust(environment).with_key_files(
            provenance=[self.pem(self.provenance.public_key())],
            catalog=[self.pem(self.catalog.public_key())],
            release=[self.pem(self.release.public_key())],
        )


@functools.lru_cache(maxsize=1)
def keys() -> Keys:
    def p256(label: str) -> ec.EllipticCurvePrivateKey:
        value = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big")
        return ec.derive_private_key(value % (2**255) + 1, ec.SECP256R1())

    release = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"release").digest())
    return Keys(provenance=p256("provenance"), release=release, catalog=p256("catalog"))


# ------------------------------------------------------------------ the TDX and SEV-SNP pins


TDX_TEMPLATE = {
    "profile_id": "tdx-c3-standard-4",
    "profile_sha256": "0" * 64,
    "before_cfv": hex96("before cfv"),
    "after_cfv": [hex96(f"after cfv {n}") for n in range(10)],
}
TDX_ALTERNATIVE = {
    **TDX_TEMPLATE,
    "profile_id": "tdx-c3-standard-4-acpi3",
    "after_cfv": [
        *TDX_TEMPLATE["after_cfv"][:6],
        hex96("acpi3 dsdt"),
        hex96("acpi3 facp"),
        hex96("acpi3 apic"),
        *TDX_TEMPLATE["after_cfv"][9:],
    ],
}
TDX_MRTD = hex96("synthetic MRTD")
TDX_RTMRS = [hex96(f"RTMR{n}") for n in (1, 2, 3)]
TDX_MR_OWNER = hex96("MROWNER")
SNP_MEASUREMENT = hex96("synthetic SEV-SNP launch")
SNP_POLICY = {
    "processor_model": "Milan",
    "policy": 0x30000,
    "expected_vmpl": 0,
    "min_tcb": {"bootloader": 4, "tee": 0, "snp": 29, "microcode": 222},
}


@functools.lru_cache(maxsize=1)
def tdx_firmware() -> tuple[bytes, str, str]:
    """``(binary, uefi_sha384, rtmr0)``: a synthetic OVMF, its digest, and the acpi3 template's
    RTMR0 at its CFV (every current host presents acpi3)."""
    cfv = b"synthetic CFV " * 64
    binary = tee.synthetic_tdvf(cfv)
    rtmr0 = tee.evaluate_rtmr0_template(TDX_ALTERNATIVE, tee.cfv_sha384(cfv))
    return binary, hashlib.sha384(binary).hexdigest(), rtmr0


@functools.lru_cache(maxsize=1)
def tdx_endorsement() -> bytes:
    """Google's (synthetic) endorsement of the TDX build: one blob, as every TD of a stack
    captures the same file."""
    return tee.endorsement(uefi_sha384=bytes.fromhex(tdx_firmware()[1]), tdx_mrtds=[TDX_MRTD])


SNP_UEFI = hashlib.sha384(b"synthetic SEV-SNP OVMF").hexdigest()


@functools.lru_cache(maxsize=1)
def snp_endorsement() -> bytes:
    return tee.endorsement(
        uefi_sha384=bytes.fromhex(SNP_UEFI), snp_measurements={4: SNP_MEASUREMENT}
    )


def snp_pcrs(pcr7: bytes) -> dict[int, bytes]:
    pcrs = {index: hashlib.sha256(f"PCR{index}".encode()).digest() for index in range(10)}
    pcrs[0] = bytes.fromhex(tee.gce_pcr0(2, "sev-snp"))
    pcrs[7] = pcr7
    return pcrs


def tdx_pin(session: dict[str, Any]) -> dict[str, Any]:
    return {
        "tee_type": "tdx",
        "measurement_name": session["measurement_name"],
        "pin_version": "1.15.0-tdx-4vcpu",
        "machine_type": "c3-standard-4",
        "vcpus": 4,
        "memory_mib": 16384,
        "values": {"rtmr1": TDX_RTMRS[0], "rtmr2": TDX_RTMRS[1], "rtmr3": TDX_RTMRS[2]},
        "firmware_policy": {
            "acceptance": "endorsed",
            "min_svn": 2,
            "reference_mrtd": TDX_MRTD,
            "rtmr0_template": dict(TDX_TEMPLATE),
            "rtmr0_alternatives": [dict(TDX_ALTERNATIVE)],
        },
        "identity": {"rule": "gcp-tdx-mrowner-first-enrollment"},
    }


def snp_pin(session: dict[str, Any]) -> dict[str, Any]:
    _log, pcr7 = tee.event_log()
    pcrs = snp_pcrs(pcr7)
    return {
        "tee_type": "sev-snp",
        "measurement_name": session["measurement_name"],
        "pin_version": "1.15.0-snp-4vcpu",
        "machine_type": "n2d-standard-4",
        "vcpus": 4,
        "memory_mib": 16384,
        "values": {"vtpm_pcrs": {str(i): pcrs[i].hex().upper() for i in (4, 7, 8, 9)}},
        "platform_policy": copy.deepcopy(SNP_POLICY),
        "vtpm_security_flags": {"2": True, "3": False, "4": False, "5": False},
        "secure_boot": True,
        "firmware_policy": {
            "acceptance": "endorsed",
            "min_svn": 2,
            "vcpus": 4,
            "reference_svn": 2,
            "reference_measurement": SNP_MEASUREMENT,
        },
        "identity": {"rule": "gcp-ak-first-enrollment"},
    }


def provenance_row(pin: dict[str, Any], rtmr0: str | None = None) -> dict[str, Any]:
    """The signed provenance row the pin maps to."""
    firmware = pin["firmware_policy"]
    if pin["tee_type"] == "tdx":
        rtmrs = {
            "RTMR0": rtmr0 or "0" * 96,
            "RTMR1": pin["values"]["rtmr1"],
            "RTMR2": pin["values"]["rtmr2"],
            "RTMR3": pin["values"]["rtmr3"],
        }
        values = {
            "mrtd": firmware["reference_mrtd"],
            "boot_rtmrs": dict(rtmrs),
            "runtime_rtmrs": dict(rtmrs),
            "gcp_firmware": {"acceptance": "endorsed", "min_svn": firmware["min_svn"]},
            "gcp_rtmr0_template": firmware["rtmr0_template"],
            "gcp_rtmr0_alternatives": firmware["rtmr0_alternatives"],
        }
    else:
        values = {
            "measurement": firmware["reference_measurement"],
            "vtpm_pcrs": pin["values"]["vtpm_pcrs"],
            "vtpm_security_flags": pin["vtpm_security_flags"],
            "gcp_firmware": {
                key: firmware[key] for key in ("acceptance", "min_svn", "vcpus", "reference_svn")
            },
            "snp_platform_policy": pin["platform_policy"],
        }
    return {"name": pin["measurement_name"], "vcpus": pin["vcpus"], "values": copy.deepcopy(values)}


def provenance_bytes(tee_type: str, rows: list[dict[str, Any]], image_sha256: str) -> bytes:
    document = {
        "schema_version": 1,
        "tee_type": tee_type,
        "provider": "gcp",
        "role": "chute",
        "version": "1.15.0",
        "image": {"filename": "1.15.0.qcow2", "sha256": image_sha256},
        "measurements": rows,
    }
    return (
        json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        + b"\n"
    )


def cosign(payload: bytes, key: ec.EllipticCurvePrivateKey) -> bytes:
    return b64(key.sign(payload, ec.ECDSA(hashes.SHA256()))).encode() + b"\n"


# The platform names a v12 pin set's OpenShell variant release names (the variant image's added
# platform endpoint name, NVIDIA's telemetry name its sessions deny).
VARIANT_PLATFORM_NAMES = ["telemetry.data.nvidia.com"]


def pin_set_bytes(
    releases: list[dict[str, Any]], channel: str = "vms-sbx", *, v12: bool = False
) -> bytes:
    """A pin set v2 of ``releases`` with the fixed statements of pin sets v11 and earlier, or with
    ``v12`` pin set v12's, where a variant release without ``platform_names`` is given
    ``VARIANT_PLATFORM_NAMES`` (client 0.7.0)."""
    from chutes_sandboxes.trust.releases import STATEMENTS, STATEMENTS_V11

    fixed = STATEMENTS if v12 else STATEMENTS_V11
    if v12:
        releases = [
            dict(r, platform_names=list(VARIANT_PLATFORM_NAMES))
            if r.get("sandbox_variant", "standard") != "standard" and "platform_names" not in r
            else r
            for r in releases
        ]
    document = {
        "schema": "chutes.sandbox-pin-set.v2",
        "channel": channel,
        "trust_set_fingerprint": "f" * 64,
        "releases": releases,
        "statements": {r["tee_type"]: fixed[r["tee_type"]] for r in releases},
    }
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()


def release_statement(
    *,
    pin_set: bytes,
    release: dict[str, Any],
    environment: str = "vms",
    sequence: int = 1,
    issued_at: int = STATEMENT_ISSUED,
    lifetime: int = 30 * 86400,
    key: ed25519.Ed25519PrivateKey | None = None,
) -> dict[str, str]:
    document = {
        "environment": environment,
        "expires_at": issued_at + lifetime,
        "issued_at": issued_at,
        "measurement_name": release["pins"][0]["measurement_name"],
        "pin_set_sha256": sha256(pin_set),
        "provenance_sha256": release["provenance_sha256"],
        "release_id": release["release_id"],
        "schema": "chutes.sandbox-release-statement.v1",
        "sequence": sequence,
        "tee_type": release["tee_type"],
    }
    # A variant release's statement names its variant (a standard one's never does).
    if "sandbox_variant" in release:
        document["sandbox_variant"] = release["sandbox_variant"]
    payload = canonical(document)
    signature = (key or keys().release).sign(payload)
    return {"payload": b64(payload), "signature": b64(signature)}


# ------------------------------------------------------------------ one TD's evidence


@dataclass
class Td:
    """One TD's members as sandbox-api's bundle writer writes them, before ``bundle.json``."""

    sandbox_id: str
    session: dict[str, Any]
    signature: str
    serving_pem: str | None
    records: list[dict[str, Any]]
    quote: dict[str, Any]
    documents: dict[str, Any]
    binding: dict[str, Any]
    firmware: dict[str, bytes] = field(default_factory=dict)

    def members(self, out: dict[str, bytes], *, pin_set_sha256: str) -> None:
        prefix = f"tds/{self.sandbox_id}/"
        keys_ = self.session["keys"]
        out[prefix + "session.json"] = canonical(self.session)
        out[prefix + "session.sig"] = self.signature.encode("ascii")
        out[prefix + "issuer.crt"] = keys_["issuer_cert_pem"].encode("ascii")
        if self.serving_pem is not None:
            out[prefix + "serving.crt"] = self.serving_pem.encode("ascii")
        attestation = {
            "sandbox_id": self.sandbox_id,
            "session": {
                "document": self.session,
                "signature": self.signature,
                "issuer_cert_pem": keys_["issuer_cert_pem"],
                "serving_cert_pem": self.serving_pem,
            },
            "quote": self.quote,
            "verdict": {
                "schema": "chutes.sandbox-verdict.v2",
                "tee_type": self.quote["tee_type"],
                "result": "pass",
                "verified_at": FETCHED_AT,
                "measurement_name": self.session["measurement_name"],
                "pin_version": "fixture",
                "tcb_status": None,
                "advisories": [],
                "checks": [
                    {"id": "instance_identity", "label": "fixture", "result": "pass", "detail": ""}
                ],
            },
            "pin_set_sha256": pin_set_sha256,
            "collateral": None,
        }
        out[prefix + "attestation.json"] = canonical(attestation)
        out[prefix + "enrollment.json"] = canonical(
            {
                "label": "service-asserted",
                "sandbox_id": self.sandbox_id,
                "tee_type": self.quote["tee_type"],
                "enrollment_generation": self.session.get("enrollment_generation"),
                "binding": self.binding,
                "checks": attestation["verdict"]["checks"],
            }
        )
        out[prefix + "collateral/collateral.json"] = canonical(
            {
                "fetched_at": FETCHED_AT,
                "source": "fixture",
                "documents_sha256": ss.canonical_sha256(self.documents),
            }
        )
        # Bundle v2 (``firmware_documents``): endorsements by file, bytes under firmware/.
        documents = copy.deepcopy(self.documents)
        for item in documents.get("gcp_launch_endorsements") or []:
            body = base64.b64decode(item.pop("body_b64"))
            out[f"firmware/{item['file']}"] = body
        out[prefix + "collateral/documents.json"] = canonical(
            {"label": COLLATERAL_LABEL, "documents": documents}
        )
        for name, body in self.firmware.items():
            out[f"firmware/{name}"] = body
        out[prefix + "records.jsonl"] = b"".join(
            canonical({"record": e["record"], "signature": e["signature"]}) + b"\n"
            for e in self.records
        )
        out[prefix + "egress.json"] = canonical({"sandbox_id": self.sandbox_id})


def _expected(session: dict[str, Any], signature: str) -> bytes:
    issuer = x509.load_pem_x509_certificate(session["keys"]["issuer_cert_pem"].encode())
    return ss.report_data(ss.quote_nonce(session, signature), ss.spki_der(issuer.public_key()))


def tdx_td(
    synthetic: tee.SyntheticRoots,
    sandbox_id: str,
    session: dict[str, Any],
    signature: str,
    serving_pem: str | None,
    records: list[dict[str, Any]],
) -> Td:
    binary, uefi, rtmr0 = tdx_firmware()
    quote = synthetic.intel.issue(
        tee.tdx_quote(
            report_data=_expected(session, signature),
            mrtd=TDX_MRTD,
            rtmrs=[rtmr0, *TDX_RTMRS],
            mr_owner=TDX_MR_OWNER,
        )
    )
    endorsement = tdx_endorsement()
    documents = {
        "tee_type": "tdx",
        "dcap": dict(tee.SYNTHETIC_COLLATERAL),
        "gcp_launch_endorsements": [
            {
                "file": f"{uefi}.binarypb",
                "sha256": sha256(endorsement),
                "body_b64": b64(endorsement),
            }
        ],
        "gcp_firmware_binaries": [{"file": f"{uefi}.fd", "sha256": sha256(binary), "sha384": uefi}],
    }
    return Td(
        sandbox_id=sandbox_id,
        session=session,
        signature=signature,
        serving_pem=serving_pem,
        records=records,
        quote={
            "tee_type": "tdx",
            "quote_b64": b64(quote),
            "sha256": sha256(quote),
            "nonce_hex": ss.quote_nonce(session, signature),
            "fetched_at": FETCHED_AT,
        },
        documents=documents,
        binding={"td_mr_owner": TDX_MR_OWNER},
        firmware={f"{uefi}.fd": binary},
    )


def snp_td(
    synthetic: tee.SyntheticRoots,
    sandbox_id: str,
    session: dict[str, Any],
    signature: str,
    serving_pem: str | None,
    records: list[dict[str, Any]],
) -> Td:
    expected = _expected(session, signature)
    chain = tee.snp_chain()
    report = chain.sign(
        tee.snp_report_body(report_data=expected, measurement=SNP_MEASUREMENT, policy=0x30000)
    )
    google = tee.google_ak()
    log, pcr7 = tee.event_log()
    pcrs = snp_pcrs(pcr7)
    message = tee.tpms_attest(hashlib.sha256(expected[:32] + expected[32:]).digest(), pcrs)
    ak_der = tee.der(google.ak)
    endorsement = snp_endorsement()
    uefi = SNP_UEFI
    documents = {
        "tee_type": "sev-snp",
        "amd": {
            "processor_model": "Milan",
            "crl": {
                "source": "https://kdsintf.amd.com/vcek/v1/Milan/crl",
                "fetched_at": FETCHED_AT,
                "der_b64": b64(chain.crl()),
            },
        },
        "google": {
            "ak_intermediate": {
                "source": "http://privateca-content.example/intermediate.crt",
                "der_b64": b64(tee.der(google.intermediate)),
            },
            "crls": [],
        },
        "gcp_launch_endorsements": [
            {
                "file": f"{uefi}.binarypb",
                "sha256": sha256(endorsement),
                "body_b64": b64(endorsement),
            }
        ],
    }
    return Td(
        sandbox_id=sandbox_id,
        session=session,
        signature=signature,
        serving_pem=serving_pem,
        records=records,
        quote={
            "tee_type": "sev-snp",
            "report_b64": b64(report),
            "sha256": sha256(report),
            "cert_chain_b64": b64(chain.ghcb_table()),
            "vtpm": {
                "ak_cert": b64(ak_der),
                "quote_msg": b64(message),
                "quote_sig": b64(tee.tpmt_signature(google.ak_key, message)),
                "pcrs": {str(i): value.hex() for i, value in pcrs.items()},
                "event_log": b64(log),
                "event_log_sha256": sha256(log),
            },
            "nonce_hex": ss.quote_nonce(session, signature),
            "fetched_at": FETCHED_AT,
        },
        documents=documents,
        binding={
            "instance_id": google.identity["instance_id"],
            "project_number": google.identity["project_number"],
            "zone": google.identity["zone"],
            "ak_cert_sha256": sha256(ak_der),
        },
    )


# ------------------------------------------------------------------ releases


@dataclass
class Release:
    """A TEE's release: its pin set entry, provenance and statement (``edit`` hooks change them
    before they are signed or written)."""

    tee_type: str
    pin: dict[str, Any]
    row: dict[str, Any]
    image_sha256: str
    release_id: str
    # A variant release's ``sandbox_variant`` (None: the TEE's standard release).
    sandbox_variant: str | None = None


def release_for(tee_type: str, session: dict[str, Any]) -> Release:
    if tee_type == "tdx":
        pin = tdx_pin(session)
        row = provenance_row(pin, rtmr0=tdx_firmware()[2])
    else:
        pin = snp_pin(session)
        row = provenance_row(pin)
    return Release(tee_type, pin, row, sha256(f"image {tee_type}".encode()), session["release_id"])


def release_members(
    out: dict[str, bytes],
    releases: list[Release],
    *,
    environment: str,
    channel: str = "vms-sbx",
    provenance_key: ec.EllipticCurvePrivateKey | None = None,
    statement: Callable[..., dict[str, str]] = release_statement,
    keyed: dict[str, list[dict[str, Any]]] | None = None,
) -> bytes:
    """``pins/pin-set.json`` and ``release/<id>/{statement.json, provenance.json,
    provenance.sig}``; returns the pin set's bytes.

    ``keyed`` (``{tee_type: [statement keyword arguments, ...]}``) writes the keyed layout for a
    release whose TDs took more than one statement (``api/sandbox/bundle.py``
    ``release_members``): each statement of a TEE at ``release/<id>/<tee_type>/<sequence>/`` with
    its own ``provenance.json`` and ``provenance.sig``, and nothing at ``release/<id>/``."""
    entries = []
    payloads = []
    for release in releases:
        payload = provenance_bytes(release.tee_type, [release.row], release.image_sha256)
        payloads.append(payload)
        entry = {
            "tee_type": release.tee_type,
            "release_id": release.release_id,
            "image_sha256": release.image_sha256,
            "provenance_sha256": sha256(payload),
            "pins": [release.pin],
        }
        if release.sandbox_variant is not None:
            entry["sandbox_variant"] = release.sandbox_variant
        entries.append(entry)
    pin_set = pin_set_bytes(entries, channel)
    out["pins/pin-set.json"] = pin_set
    for entry, payload in zip(entries, payloads, strict=True):
        plain = f"release/{entry['release_id']}/"
        written = [(plain, {})]
        if keyed is not None:
            written = [
                (f"{plain}{entry['tee_type']}/{changes.get('sequence', 1)}/", changes)
                for changes in keyed.get(entry["tee_type"], [])
            ]
        for prefix, changes in written:
            out[prefix + "provenance.json"] = payload
            out[prefix + "provenance.sig"] = cosign(payload, provenance_key or keys().provenance)
            out[prefix + "statement.json"] = canonical(
                statement(pin_set=pin_set, release=entry, environment=environment, **changes)
            )
    return pin_set


# ------------------------------------------------------------------ bundle.json and the archive


def required(path: str) -> bool:
    """The ``_required`` of sandbox-api's bundle writer."""
    if path in ("request/spec.json", "run/manifest.json", "pins/pin-set.json"):
        return True
    if path.startswith(("bodies/", "builds/", "imports/", "release/", "catalog/")):
        return True
    if path.startswith("firmware/"):
        return path != "firmware/index.json"
    if path.startswith("run/trials/"):
        return path.endswith(("/claim.json", "/result.json"))
    if path.startswith("tds/") and "/outputs/" not in path:
        return path.endswith(
            ("/session.json", "/session.sig", "/attestation.json", "/records.jsonl")
        ) or path.endswith(("/collateral/collateral.json", "/collateral/documents.json"))
    return False


def finish(out: dict[str, bytes], document: dict[str, Any]) -> dict[str, bytes]:
    document = dict(document)
    document["files"] = [
        {"path": path, "sha256": sha256(data), "bytes": len(data)}
        for path, data in sorted(out.items())
    ]
    document["required"] = sorted(path for path in out if required(path))
    out["bundle.json"] = canonical(document)
    return out


def relist(members: dict[str, bytes]) -> dict[str, bytes]:
    """``bundle.json`` rewritten over the members as they now are (a tamperer's export: every
    member listed with its new digest)."""
    document = json.loads(members.pop("bundle.json"))
    return finish(members, document)


def sandbox_members(
    tee_type: str,
    synthetic: tee.SyntheticRoots,
    *,
    environment: str = "vms",
    edit_release: Callable[[Release], None] | None = None,
    edit_td: Callable[[Td], None] | None = None,
    statement: Callable[..., dict[str, str]] = release_statement,
    keyed: dict[str, list[dict[str, Any]]] | None = None,
    twin: bool = False,
    variant: str | None = None,
) -> dict[str, bytes]:
    """A sandbox bundle (``kind: "sandbox"``) of the TEE's v3 console vector. ``keyed``: the
    release evidence in the keyed layout (``release_members``). ``twin``: the pin set also
    holds the other TEE's release (its console vector's pin) under this TD's release id.
    ``variant``: the TD's release is its TEE's release of that variant, listed after a
    standard release of the same TEE (another release id, image and measurement name)."""
    vector = copy.deepcopy(sessions_v3()[tee_type])
    session = vector["session"]
    sandbox_id = session["sandbox_id"]
    build = tdx_td if tee_type == "tdx" else snp_td
    td = build(
        synthetic,
        sandbox_id,
        session,
        vector["signature"],
        vector["serving_cert_pem"],
        vector["records"],
    )
    if edit_td is not None:
        edit_td(td)
    release = release_for(tee_type, session)
    if edit_release is not None:
        edit_release(release)
    releases = [release]
    if variant is not None:
        standard = release_for(tee_type, session)
        standard.release_id = "standard-" + release.release_id
        standard.image_sha256 = sha256(f"standard image {tee_type}".encode())
        standard.pin = dict(standard.pin, measurement_name="cpu-gcp-standard-4vcpu")
        standard.row = dict(standard.row, name="cpu-gcp-standard-4vcpu")
        release.sandbox_variant = variant
        releases = [standard, release]
    if twin:
        other = "sev-snp" if tee_type == "tdx" else "tdx"
        shared = release_for(other, sessions_v3()[other]["session"])
        shared.release_id = release.release_id
        releases.append(shared)
    out: dict[str, bytes] = {
        "sandbox/view.json": canonical({"id": sandbox_id, "tee_type": tee_type})
    }
    pin_set = release_members(
        out,
        releases,
        environment=environment,
        # an environment without a built-in channel (the retired sandbox-dev): its old one
        channel=roots.RELEASE_CHANNELS.get(environment, "aff-sbx"),
        statement=statement,
        keyed=keyed,
    )
    td.members(out, pin_set_sha256=sha256(pin_set))
    out["README.md"] = b"# Evidence bundle (chutes.sandbox-evidence-bundle.v2)\n"
    last = vector["records"][-1]
    return finish(
        out,
        {
            "schema": "chutes.sandbox-evidence-bundle.v2",
            "kind": "sandbox",
            "environment": environment,
            "tee_types": [tee_type],
            "sandbox_id": sandbox_id,
            "created_at": "2026-10-08T13:00:00.000000Z",
            "producer": {"component": "sandbox-api", "commit": "f" * 40},
            "digest_only": [],
            "missing": [],
            "tds_without_transcript": [],
            "unavailable": [],
            "completeness": {
                "complete": True,
                "public_artifacts_available": False,
                "redacted": False,
            },
            "terminal": {
                "sandbox_id": sandbox_id,
                "close_seq": last["record"]["seq"],
                "chain_sha256": ss.record_link(last["record"], last["signature"]),
            },
        },
    )


def run_members(
    synthetic: tee.SyntheticRoots,
    golden: str = "GT-01",
    *,
    environment: str = "vms",
    edit: Callable[[dict[str, bytes]], None] | None = None,
    keyed: dict[str, list[dict[str, Any]]] | None = None,
    unavailable: list[dict[str, Any]] | None = None,
) -> dict[str, bytes]:
    """A run bundle (``kind: "run"``) of a shared v3 golden run (TDX): the v1 writer's run
    members (``tests/fakes/bundle.py``) with each TD's v2 members, the release evidence
    (``keyed``: in the keyed layout, ``release_members``) and ``bundle.json`` v2 (with
    ``unavailable``). The goldens carry no serving certificates and their run spec names no
    catalog statement, so D2 and R3 are unverifiable."""
    view = json.loads((GOLDENS_V3 / f"{golden}.json").read_text())["view"]
    out = v1.members(view)
    for path in [p for p in out if p.startswith("tds/") or p == "bundle.json"]:
        del out[path]
    tds = [(view["runner"]["sandbox_id"], view["runner"])] + [
        (sid, entry) for sid, entry in view["sandboxes"].items() if entry.get("session") is not None
    ]
    session = view["runner"]["session"]
    release = release_for("tdx", session)
    pin_set = release_members(out, [release], environment=environment, keyed=keyed)
    for sandbox_id, entry in tds:
        td = tdx_td(
            synthetic,
            sandbox_id,
            entry["session"],
            entry["session_signature"],
            None,
            entry["records"],
        )
        td.members(out, pin_set_sha256=sha256(pin_set))
    if edit is not None:
        edit(out)
    flags = ss.evidence_flags(view)
    entries = view["runner"]["records"]
    last = entries[-1]
    return finish(
        out,
        {
            "schema": "chutes.sandbox-evidence-bundle.v2",
            "kind": "run",
            "environment": environment,
            "tee_types": ["tdx"],
            "run_id": view["run_id"],
            "client_nonce": (view.get("spec") or {}).get("client_nonce"),
            "created_at": "2026-10-08T13:00:00.000000Z",
            "producer": {"component": "sandbox-api", "commit": "f" * 40},
            "digest_only": [],
            "missing": flags["missing"],
            "tds_without_transcript": [],
            "unavailable": list(unavailable or []),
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
        },
    )


def view_members(
    synthetic: tee.SyntheticRoots,
    view: dict[str, Any],
    *,
    environment: str = "vms",
    edit: Callable[[dict[str, bytes]], None] | None = None,
    stated: Callable[[dict[str, Any]], None] | None = None,
    latched: bool = False,
) -> dict[str, bytes]:
    """A run bundle v2 (``kind: "run"``) of any run view whose TDs hold sessions before v4 (the
    seed runs, ``tests/fixtures/seed_runs/``, and the shared v3 goldens): the v1 writer's run
    members (``edit`` and ``latched`` as there) with each TD's v2 members, its synthetic quote
    (TDX or SEV-SNP, its session's TEE), one release per TEE, and ``bundle.json`` v2
    (``stated`` edits it before it is written). The sandbox API's statements
    (``run/crosscheck.json``, the flags) are over the view as exported: a TD whose view carries
    collateral has the collateral written here, and one whose view carries none has none."""
    entries = [(view["runner"]["sandbox_id"], view["runner"])] + [
        (sid, entry) for sid, entry in view["sandboxes"].items() if entry.get("session") is not None
    ]
    tds: list[Td] = []
    for sandbox_id, entry in entries:
        make = tdx_td if entry["session"]["tee_type"] == "tdx" else snp_td
        tds.append(
            make(
                synthetic,
                sandbox_id,
                entry["session"],
                entry["session_signature"],
                None,
                entry["records"],
            )
        )
    exported = copy.deepcopy(view)
    labels: dict[str, dict[str, Any] | None] = {}
    for (sandbox_id, entry), td in zip(entries, tds, strict=True):
        labels[sandbox_id] = (
            None
            if entry.get("collateral") is None
            else {
                "fetched_at": FETCHED_AT,
                "source": "fixture",
                "documents_sha256": ss.canonical_sha256(td.documents),
            }
        )
    exported["runner"]["collateral"] = labels[view["runner"]["sandbox_id"]]
    for sandbox_id, entry in exported["sandboxes"].items():
        if sandbox_id in labels:
            entry["collateral"] = labels[sandbox_id]
    out = v1.members(exported, latched=latched)
    document = json.loads(out["bundle.json"])
    for path in [p for p in out if p.startswith("tds/") or p == "bundle.json"]:
        del out[path]
    by_tee: dict[str, dict[str, Any]] = {}
    for _, entry in entries:
        by_tee.setdefault(entry["session"]["tee_type"], entry["session"])
    releases = [release_for(tee_type, session) for tee_type, session in sorted(by_tee.items())]
    pin_set = release_members(out, releases, environment=environment)
    for td in tds:
        td.members(out, pin_set_sha256=sha256(pin_set))
        if labels[td.sandbox_id] is None:
            del out[f"tds/{td.sandbox_id}/collateral/collateral.json"]
            del out[f"tds/{td.sandbox_id}/collateral/documents.json"]
    if edit is not None:
        edit(out)
    for name in ("files", "required"):
        del document[name]
    document.update(
        schema="chutes.sandbox-evidence-bundle.v2",
        kind="run",
        environment=environment,
        tee_types=sorted(by_tee),
        unavailable=[],
    )
    if stated is not None:
        stated(document)
    return finish(out, document)


def tar(members: dict[str, bytes], format: int = tarfile.PAX_FORMAT) -> bytes:
    """The archive: sorted members, mtime 0, uid and gid 0, no compression, ustar headers, with
    a pax extended header for a name that does not fit (``tarfile.PAX_FORMAT`` writes exactly
    that). A ``firmware/<uefi_sha384>.binarypb`` member's 105-byte basename does not fit
    ustar's 100-byte name field: ``format=tarfile.USTAR_FORMAT`` refuses it, as a ustar-only
    writer does."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=format) as archive:
        for path in sorted(members):
            info = tarfile.TarInfo(path)
            info.size = len(members[path])
            info.mtime = 0
            archive.addfile(info, io.BytesIO(members[path]))
    return buffer.getvalue()
