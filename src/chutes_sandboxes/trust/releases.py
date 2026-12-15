"""Pin sets and the sandbox release statement, offline (checks D8, D10 and D11).

**Pin sets.** ``parse_pin_set`` reads ``chutes.sandbox-pin-set.v2`` exactly as chutes-api's
``api/sandbox/pins.py`` validates it (closed keys and strict types at every level, at most one
release per TEE and none with a ``receipt_id``, unique measurement names, the member shapes, the
fixed statements of exactly the TEEs present (from client 0.7.0 the TDX identity text of pin set
v12 or the one of v11 and earlier, ``PinSet.v12``), a sandbox TDX pin's 1..8 RTMR0
alternatives, an SEV-SNP pin's platform policy and vCPU-matched firmware policy, a shared
shape's pin's ``lower_layers``: client 0.4.3), and
``chutes.sandbox-pin-set.v1`` (one TDX release; bundle v1) as far as the checks read it.

**Variant releases**: beside a TEE's standard
release a pin set v2 may list that TEE's release of a sandbox variant, ``sandbox_variant:
"openshell"`` (``VARIANT_TEE_TYPES``: TDX only), as chutes-api does: at most one release per (TEE,
variant), a variant release only beside its TEE's standard one and under a release id and image no
other release has, its pins of its TEE's isolated shape only (so no ``lower_layers`` or
``oci_runtimes``), and, as for every release, measurement names the pin set names once (a variant
pin never names the standard release's measurement). A release without the key, or with
``"standard"``, is its TEE's standard release; an unknown variant, a variant on a TEE the table
does not name and two releases of one (TEE, variant) are refused. A variant release is activated
by its own release statement, which names its ``sandbox_variant`` (only a variant statement
carries the key); ``check_entry`` holds each statement to the pin set's release of its TEE and
variant. In a v12 pin set every variant release names ``platform_names`` (client 0.7.0,
``PLATFORM_NAMES_KEY``); no other release carries the key.

**Release statements** (``verify_statement``, ``check_entry``): chutes-api's
``api/sandbox/release_statement.py`` checks, in its order. The envelope ``{payload, signature}``
(each base64, the payload at most 64 KiB, the signature 16 KiB); the signature (Ed25519, ECDSA
P-256 SHA-256 or RSA PKCS#1 v1.5 SHA-256) under a key of the environment's release key registry;
``schema`` (``chutes.sandbox-release-statement.v1``) before anything else of the payload is used;
the canonical form and the closed key set; ``environment`` the chosen one; the TEE, release,
measurement and digests' forms; integer times with ``0 < expires_at - issued_at <= 30 days`` and
``issued_at <= now``; the sequence's range. Then against the pin set: the TEE's release is the
statement's (``release_id``, ``provenance_sha256``), ``measurement_name`` one of its pins,
``pin_set_sha256`` the pin set file's, the pin set's ``channel`` the environment's release stream,
and the release's provenance passes ``provenance.check_release``. An expired statement passes:
expiry refuses only new member creation (``ReleaseStatement.expired`` is reported).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.canonical import NonCanonicalValue, canonical_bytes
from chutes_sandboxes.trust import provenance
from chutes_sandboxes.trust.roots import ENVIRONMENTS, RELEASE_CHANNELS

PIN_SET_SCHEMA_V1 = "chutes.sandbox-pin-set.v1"
PIN_SET_SCHEMA_V2 = "chutes.sandbox-pin-set.v2"
TEE_TYPES = ("tdx", "sev-snp")
MAX_PIN_SET = 4 * 1024 * 1024
# The member shapes per TEE: machine type -> (vCPUs, memory MiB) (chutes-api pins.MACHINE_SHAPES).
# Client 0.4.0: one release per TEE carries a pin per
# shape, the 4-vCPU isolated shapes and the shared ones.
MACHINE_SHAPES = {
    "tdx": {"c3-standard-4": (4, 16384), "c3-standard-8": (8, 32768)},
    "sev-snp": {"n2d-standard-4": (4, 16384), "n2d-standard-32": (32, 131072)},
}
FIRMWARE_STATEMENT = (
    "RTMR1–3 equal the published pin; MRTD and RTMR0 are checked against Google's endorsed "
    "firmware under the pin's firmware policy."
)
# Client 0.7.0: the TDX identity text of pin set v12 and later. Pin sets v11 and earlier state
# TD_IDENTITY_STATEMENT_V11, which stays accepted for them; a pin set states one of the two, never
# a third (``parse_pin_set``), and the text it states is its form (``PinSet.v12``).
TD_IDENTITY_STATEMENT = (
    "MRCONFIGID and MROWNERCONFIG are zero; MROWNER is non-zero and equals the value bound to the "
    "machine at its first verified enrollment."
)
TD_IDENTITY_STATEMENT_V11 = (
    "MRCONFIGID and MROWNERCONFIG are zero; MROWNER is non-zero and equals the value bound to the "
    "machine at its first verified enrollment (GCP TDX rule, chutes-api TEE F25)."
)
SNP_FIRMWARE_STATEMENT = (
    "PCR4, 7, 8 and 9 equal the published pin; the launch measurement is checked against Google's "
    "endorsed firmware for the pin's vCPU count under its firmware policy, and PCR0 against that "
    "firmware's version."
)
SNP_IDENTITY_STATEMENT = (
    "The vTPM quote is signed by Google's attestation key for this instance (project, zone and "
    "instance id), and that key is the one bound to the machine at its first verified enrollment. "
    "Image identity on SEV-SNP is Google-rooted (the GCE vTPM); the AMD report roots the "
    "confidential VM and Google's firmware. Timestamps on N2D (AMD Milan) come from a guest clock "
    "without a protected TSC."
)
STATEMENTS = {
    "tdx": {"firmware": FIRMWARE_STATEMENT, "identity": TD_IDENTITY_STATEMENT},
    "sev-snp": {"firmware": SNP_FIRMWARE_STATEMENT, "identity": SNP_IDENTITY_STATEMENT},
}
# The fixed texts of pin sets v11 and earlier (only the TDX identity text differs).
STATEMENTS_V11 = {
    "tdx": {"firmware": FIRMWARE_STATEMENT, "identity": TD_IDENTITY_STATEMENT_V11},
    "sev-snp": STATEMENTS["sev-snp"],
}
# Client 0.4.3: a shared shape's pin declares its release's lower-layer mode
# (``lower_layers``, required there, refused on an isolated pin), which the release provenance
# signs (``provenance.release_lower_layers``) and a member's signed ``member_open`` must equal
# (D13; chutes-api refuses such a member at its claim).
SHARED_MACHINE_TYPES = {"tdx": ("c3-standard-8",), "sev-snp": ("n2d-standard-32",)}
LOWER_LAYER_MODES = ("idmapped_shared", "per_slot_copy")
# Client 0.5.0: a shared shape's pin may name the container
# runtimes its release offers (``oci_runtimes``: a sorted list of ``gvisor`` and ``runc``, runc
# included; absent means runc only), refused on an isolated pin; the release provenance must sign
# a gVisor runtime the pin names (``provenance.check_release``).
OCI_RUNTIMES = ("gvisor", "runc")
SNP_PROCESSOR_MODELS = ("Milan", "Genoa")
SNP_MIN_TCB_KEYS = ("bootloader", "tee", "snp", "microcode")
SNP_PCRS = ("4", "7", "8", "9")
SNP_SECURITY_FLAGS = ("2", "3", "4", "5")
RTMR0_ALTERNATIVES_MAX = 8
POLICY_DEBUG_BIT = 19

# The sandbox variants other than ``standard`` and the TEEs each may hold a release of
# (chutes-api ``pins.VARIANT_TEE_TYPES``, the shared module's ``OPENSHELL_TEE_TYPES``).
STANDARD_VARIANT = ss.STANDARD_VARIANT
VARIANT_TEE_TYPES = {ss.OPENSHELL_VARIANT: tuple(ss.OPENSHELL_TEE_TYPES)}
VARIANT_KEY = "sandbox_variant"
# Each TEE's isolated shape (chutes-api ``shapes.ISOLATED_MACHINE_TYPES``), the one a variant
# release pins: its member shape that is not a shared one.
ISOLATED_MACHINE_TYPES = {
    tee: next(machine for machine in shapes if machine not in SHARED_MACHINE_TYPES[tee])
    for tee, shapes in MACHINE_SHAPES.items()
}
# At most one release per TEE and one per (TEE, variant) of the variant table.
MAX_RELEASES = len(TEE_TYPES) + sum(len(tees) for tees in VARIANT_TEE_TYPES.values())
RELEASE_KEYS = frozenset({"tee_type", "release_id", "image_sha256", "provenance_sha256", "pins"})
# Client 0.7.0: a variant release of a v12 pin set names the platform endpoint names its member
# image adds to the stack's (``platform_names``: a sorted list of distinct host names). The set is
# exact (for render_pin_set, the API and the client alike): the
# variant's added names are its denied names, so OS1 requires the TD's denied telemetry names to
# equal them (``verify_openshell``). Only a variant release
# carries the key, only in a v12 pin set, and every variant release of a v12 pin set carries it;
# a v11 pin set's variant TDs keep the client's OpenShell table (``openshell_pins``). Clients
# before 0.7.0 refuse a pin set with the key (their release keys are closed).
PLATFORM_NAMES_KEY = "platform_names"
PLATFORM_NAMES_MAX = 64
_PLATFORM_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")  # egress_plan's label grammar
_PLATFORM_NAME_MAX = 253

STATEMENT_SCHEMA = "chutes.sandbox-release-statement.v1"
STATEMENT_KEYS = frozenset(
    {
        "environment",
        "expires_at",
        "issued_at",
        "measurement_name",
        "pin_set_sha256",
        "provenance_sha256",
        "release_id",
        "schema",
        "sequence",
        "tee_type",
    }
)
VARIANT_STATEMENT_KEYS = STATEMENT_KEYS | {VARIANT_KEY}
MAX_LIFETIME_SECONDS = 30 * 86400
MAX_SEQUENCE = 2**31 - 1
MAX_PAYLOAD = 64 * 1024
MAX_STATEMENT_SIGNATURE = 16 * 1024
_HEX64 = frozenset("0123456789abcdef")


class PinSetError(ValueError):
    """A pin set this verifier does not accept."""


class StatementError(ValueError):
    """A release statement that does not verify; the message names the check."""


# ------------------------------------------------------------------ pin sets


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex(value: Any, length: int, *, upper: bool | None = None) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    alphabet = "0123456789ABCDEF" if upper else "0123456789abcdef" if upper is False else None
    if alphabet is None:
        return all(c in "0123456789abcdefABCDEF" for c in value)
    return all(c in alphabet for c in value)


def _keys(value: Any, expected: set[str], where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise PinSetError(f"{where} is not exactly {sorted(expected)}")
    return value


def _str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise PinSetError(f"{where} is not a string")
    return value


def _shared(pin: Mapping[str, Any]) -> set[str]:
    """``{"lower_layers"}`` for a pin of a shared shape (and ``oci_runtimes`` when it names
    them, client 0.5.0), else nothing (its closed key set's addition)."""
    shared_types: tuple[str, ...] = SHARED_MACHINE_TYPES.get(str(pin.get("tee_type")), ())
    if pin.get("machine_type") not in shared_types:
        return set()
    return {"lower_layers"} | ({"oci_runtimes"} if "oci_runtimes" in pin else set())


def _check_lower_layers(pin: Mapping[str, Any], where: str) -> None:
    if "lower_layers" in pin and pin["lower_layers"] not in LOWER_LAYER_MODES:
        raise PinSetError(f"{where}.lower_layers is idmapped_shared or per_slot_copy")
    runtimes = pin.get("oci_runtimes", ["runc"])
    if not (
        isinstance(runtimes, list)
        and all(isinstance(item, str) for item in runtimes)
        and runtimes == sorted(set(runtimes))
        and set(runtimes) <= set(OCI_RUNTIMES)
        and "runc" in runtimes
    ):
        raise PinSetError(
            f"{where}.oci_runtimes is a sorted list of gvisor and runc, runc included"
        )


def _check_tdx_pin(pin: Any, where: str) -> None:
    _keys(
        pin,
        {
            "tee_type",
            "measurement_name",
            "pin_version",
            "machine_type",
            "vcpus",
            "memory_mib",
            "values",
            "firmware_policy",
            "identity",
        }
        | _shared(pin),
        where,
    )
    _check_lower_layers(pin, where)
    for name in ("measurement_name", "pin_version", "machine_type"):
        _str(pin[name], f"{where}.{name}")
    if not _int(pin["vcpus"]) or not _int(pin["memory_mib"]):
        raise PinSetError(f"{where}: vcpus and memory_mib are integers")
    for name, value in _keys(pin["values"], {"rtmr1", "rtmr2", "rtmr3"}, f"{where}.values").items():
        _str(value, f"{where}.values.{name}")
    firmware = _keys(
        pin["firmware_policy"],
        {"acceptance", "min_svn", "reference_mrtd", "rtmr0_template", "rtmr0_alternatives"},
        f"{where}.firmware_policy",
    )
    if firmware["acceptance"] != "endorsed" or not _int(firmware["min_svn"]):
        raise PinSetError(f"{where}.firmware_policy is not an endorsed policy")
    _str(firmware["reference_mrtd"], f"{where}.firmware_policy.reference_mrtd")
    alternatives = firmware["rtmr0_alternatives"]
    if not isinstance(firmware["rtmr0_template"], dict) or not (
        isinstance(alternatives, list)
        and 1 <= len(alternatives) <= RTMR0_ALTERNATIVES_MAX
        and all(isinstance(item, dict) for item in alternatives)
    ):
        raise PinSetError(f"{where}: a template and 1..8 RTMR0 alternatives")
    identity = _keys(pin["identity"], {"rule"}, f"{where}.identity")
    if identity["rule"] != "gcp-tdx-mrowner-first-enrollment":
        raise PinSetError(f"{where}.identity is not the GCP TDX MROWNER rule")


def check_platform_policy(value: Any, where: str) -> None:
    """``{processor_model, policy, expected_vmpl, min_tcb}``: Milan or Genoa, a uint64 policy with
    the DEBUG bit clear, VMPL 0..3, the four TCB components 0..255 (chutes-api
    ``validate_snp_platform_policy``)."""
    policy = _keys(value, {"processor_model", "policy", "expected_vmpl", "min_tcb"}, where)
    min_tcb = _keys(policy["min_tcb"], set(SNP_MIN_TCB_KEYS), f"{where}.min_tcb")
    if (
        policy["processor_model"] not in SNP_PROCESSOR_MODELS
        or not _int(policy["policy"])
        or not 0 <= policy["policy"] < 2**64
        or policy["policy"] & (1 << POLICY_DEBUG_BIT)
        or not _int(policy["expected_vmpl"])
        or not 0 <= policy["expected_vmpl"] <= 3
        or not all(_int(level) and 0 <= level <= 255 for level in min_tcb.values())
    ):
        raise PinSetError(f"{where} is not a valid SEV-SNP platform policy")


def _check_snp_pin(pin: Any, where: str) -> None:
    _keys(
        pin,
        {
            "tee_type",
            "measurement_name",
            "pin_version",
            "machine_type",
            "vcpus",
            "memory_mib",
            "values",
            "platform_policy",
            "vtpm_security_flags",
            "secure_boot",
            "firmware_policy",
            "identity",
        }
        | _shared(pin),
        where,
    )
    _check_lower_layers(pin, where)
    for name in ("measurement_name", "pin_version", "machine_type"):
        _str(pin[name], f"{where}.{name}")
    if not _int(pin["vcpus"]) or not _int(pin["memory_mib"]):
        raise PinSetError(f"{where}: vcpus and memory_mib are integers")
    pcrs = _keys(
        _keys(pin["values"], {"vtpm_pcrs"}, f"{where}.values")["vtpm_pcrs"],
        set(SNP_PCRS),
        f"{where}.values.vtpm_pcrs",
    )
    if not all(_hex(value, 64, upper=True) for value in pcrs.values()):
        raise PinSetError(f"{where}.values.vtpm_pcrs: 64 upper-case hex each")
    check_platform_policy(pin["platform_policy"], f"{where}.platform_policy")
    flags = _keys(
        pin["vtpm_security_flags"], set(SNP_SECURITY_FLAGS), f"{where}.vtpm_security_flags"
    )
    if not all(isinstance(value, bool) for value in flags.values()):
        raise PinSetError(f"{where}.vtpm_security_flags are booleans")
    if pin["secure_boot"] is not True:
        raise PinSetError(f"{where}.secure_boot must be true")
    firmware = _keys(
        pin["firmware_policy"],
        {"acceptance", "min_svn", "vcpus", "reference_svn", "reference_measurement"},
        f"{where}.firmware_policy",
    )
    if (
        firmware["acceptance"] != "endorsed"
        or not all(_int(firmware[k]) for k in ("min_svn", "vcpus", "reference_svn"))
        or firmware["vcpus"] != pin["vcpus"]
    ):
        raise PinSetError(f"{where}.firmware_policy is not an endorsed policy for the pin's vCPUs")
    _str(firmware["reference_measurement"], f"{where}.firmware_policy.reference_measurement")
    identity = _keys(pin["identity"], {"rule"}, f"{where}.identity")
    if identity["rule"] != "gcp-ak-first-enrollment":
        raise PinSetError(f"{where}.identity is not the GCP AK rule")


def release_variant(release: Mapping[str, Any]) -> str:
    """A pin set release's sandbox variant: its ``sandbox_variant``, ``standard`` without one."""
    return str(release.get(VARIANT_KEY, STANDARD_VARIANT))


def release_label(tee: str, variant: str = STANDARD_VARIANT) -> str:
    """``tdx`` for a TEE's standard release, ``tdx openshell`` for its variant release."""
    return tee if variant == STANDARD_VARIANT else f"{tee} {variant}"


@dataclass(frozen=True)
class PinSet:
    """A parsed pin set: its bytes (``sha256`` names it), its schema, its channel (v2) and its
    releases, each ``{tee_type, release_id, image_sha256, provenance_sha256, pins}`` and, for a
    variant release, ``sandbox_variant`` (and in a v12 pin set ``platform_names``; a v1 pin set
    is one TDX release). ``v12``: the pin set states pin set v12's TDX identity text
    (``TD_IDENTITY_STATEMENT``), not the text of v11 and earlier."""

    raw: bytes
    schema: str
    channel: str | None
    releases: tuple[dict[str, Any], ...]
    v12: bool = False

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    @property
    def version(self) -> int:
        return 2 if self.schema == PIN_SET_SCHEMA_V2 else 1

    def release(self, tee_type: str) -> dict[str, Any] | None:
        """The TEE's standard release (at most one)."""
        return self.release_of(tee_type, STANDARD_VARIANT)

    def release_of(self, tee_type: str, variant: str) -> dict[str, Any] | None:
        """The TEE's release of ``variant`` (at most one)."""
        return next(
            (
                r
                for r in self.releases
                if r["tee_type"] == tee_type and release_variant(r) == variant
            ),
            None,
        )

    def entry(self, measurement_name: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """``(release, pin)`` of a measurement name, or None."""
        for release in self.releases:
            for pin in release["pins"]:
                if pin["measurement_name"] == measurement_name:
                    return release, pin
        return None


def _parse_v1(document: Mapping[str, Any], raw: bytes) -> PinSet:
    pins = document.get("pins")
    if not isinstance(pins, list) or not pins:
        raise PinSetError("pin set v1 holds no pins")
    for index, pin in enumerate(pins):
        where = f"pins[{index}]"
        if not isinstance(pin, dict) or pin.get("tee_type") != "tdx":
            raise PinSetError(f"{where} is not a TDX pin")
        _str(pin.get("measurement_name"), f"{where}.measurement_name")
        values = pin.get("values")
        firmware = pin.get("firmware_policy")
        if not isinstance(values, dict) or not isinstance(firmware, dict):
            raise PinSetError(f"{where} lacks its values or firmware policy")
        for name in ("rtmr1", "rtmr2", "rtmr3"):
            _str(values.get(name), f"{where}.values.{name}")
        if not isinstance(firmware.get("rtmr0_template"), dict):
            raise PinSetError(f"{where} lacks its RTMR0 template")
    release = {
        "tee_type": "tdx",
        "release_id": _str(document.get("release_id"), "release_id"),
        "image_sha256": document.get("image_sha256"),
        "provenance_sha256": document.get("provenance_sha256"),
        "pins": [dict(pin, vcpus=pin.get("vcpus", 4)) for pin in pins],
    }
    return PinSet(raw=raw, schema=PIN_SET_SCHEMA_V1, channel=None, releases=(release,))


def parse_pin_set(raw: bytes) -> PinSet:
    """A pin set v2 (as chutes-api validates it) or v1 (bundle v1); ``PinSetError`` otherwise."""
    if not isinstance(raw, bytes) or len(raw) > MAX_PIN_SET:
        raise PinSetError("the pin set is over its bound")
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError):
        raise PinSetError("the pin set is not JSON") from None
    if not isinstance(document, dict):
        raise PinSetError("the pin set is not an object")
    if document.get("schema") == PIN_SET_SCHEMA_V1:
        return _parse_v1(document, raw)
    if document.get("schema") != PIN_SET_SCHEMA_V2:
        raise PinSetError(f"the pin set is not {PIN_SET_SCHEMA_V2} or {PIN_SET_SCHEMA_V1}")
    _keys(
        document,
        {"schema", "channel", "trust_set_fingerprint", "releases", "statements"},
        "pin set",
    )
    _str(document["channel"], "channel")
    _str(document["trust_set_fingerprint"], "trust_set_fingerprint")
    releases = document["releases"]
    if not isinstance(releases, list) or not 1 <= len(releases) <= MAX_RELEASES:
        raise PinSetError(f"the pin set holds one to {MAX_RELEASES} releases")
    names: list[str] = []
    for index, release in enumerate(releases):
        where = f"releases[{index}]"
        _keys(release, set(RELEASE_KEYS) | _variant_keys(release), where)
        if release["tee_type"] not in TEE_TYPES:
            raise PinSetError(f"{where}.tee_type is not tdx or sev-snp")
        if VARIANT_KEY in release and not (
            isinstance(release[VARIANT_KEY], str)
            and release[VARIANT_KEY] in (STANDARD_VARIANT, *VARIANT_TEE_TYPES)
        ):
            raise PinSetError(f"{where}.sandbox_variant is not a sandbox variant")
        for name in ("release_id", "image_sha256", "provenance_sha256"):
            _str(release[name], f"{where}.{name}")
        if not isinstance(release["pins"], list) or not release["pins"]:
            raise PinSetError(f"{where} holds no pins")
        for pin_index, pin in enumerate(release["pins"]):
            pin_where = f"{where}.pins[{pin_index}]"
            if not isinstance(pin, dict) or pin.get("tee_type") != release["tee_type"]:
                raise PinSetError(f"{pin_where} is not a {release['tee_type']} pin")
            (_check_tdx_pin if pin["tee_type"] == "tdx" else _check_snp_pin)(pin, pin_where)
            shape = MACHINE_SHAPES[pin["tee_type"]].get(pin["machine_type"])
            if shape is None or (pin["vcpus"], pin["memory_mib"]) != shape:
                raise PinSetError(f"{pin_where} names no {pin['tee_type']} member shape")
            names.append(pin["measurement_name"])
    tees = [release["tee_type"] for release in releases]
    standard = [
        release["tee_type"] for release in releases if release_variant(release) == "standard"
    ]
    if len(set(standard)) != len(standard):
        raise PinSetError("the pin set holds at most one release per TEE")
    kinds = [(release["tee_type"], release_variant(release)) for release in releases]
    if len(set(kinds)) != len(kinds):
        raise PinSetError("the pin set holds at most one release per TEE and variant")
    for index, release in enumerate(releases):
        _check_variant_release(release, releases, standard, f"releases[{index}]")
    if len(set(names)) != len(names):
        raise PinSetError("the pin set names each measurement once")
    statements = document["statements"]
    if not isinstance(statements, dict) or set(statements) != set(tees):
        raise PinSetError("the pin set's statements cover exactly its releases' TEEs")
    for tee in tees:
        if statements[tee] not in (STATEMENTS[tee], STATEMENTS_V11[tee]):
            raise PinSetError(f"the pin set's {tee} statements differ from the fixed texts")
    v12 = statements.get("tdx") == STATEMENTS["tdx"]
    for index, release in enumerate(releases):
        _check_platform_names(release, v12, f"releases[{index}]")
    return PinSet(
        raw=raw,
        schema=PIN_SET_SCHEMA_V2,
        channel=document["channel"],
        releases=tuple(dict(release) for release in releases),
        v12=v12,
    )


def _variant_keys(release: Any) -> set[str]:
    """The keys a release adds to ``RELEASE_KEYS``: ``sandbox_variant`` when it names one, and
    ``platform_names`` when that variant is not ``standard``."""
    if not isinstance(release, dict) or VARIANT_KEY not in release:
        return set()
    if release[VARIANT_KEY] == STANDARD_VARIANT or PLATFORM_NAMES_KEY not in release:
        return {VARIANT_KEY}
    return {VARIANT_KEY, PLATFORM_NAMES_KEY}


def _check_platform_names(release: Mapping[str, Any], v12: bool, where: str) -> None:
    """``PLATFORM_NAMES_KEY`` (its comment): a sorted list of 1..64 distinct host names, on every
    variant release of a v12 pin set and on no release of an earlier one."""
    if release_variant(release) == STANDARD_VARIANT:
        return  # _variant_keys refused the key on a standard release
    names = release.get(PLATFORM_NAMES_KEY)
    if names is None:
        if v12:
            raise PinSetError(f"{where}: a v12 pin set's variant release names its platform_names")
        return
    if not v12:
        raise PinSetError(
            f"{where}.platform_names comes with pin set v12's statements, not the earlier ones"
        )
    if not (
        isinstance(names, list)
        and 1 <= len(names) <= PLATFORM_NAMES_MAX
        and all(_platform_name(name) for name in names)
        and names == sorted(set(names))
    ):
        raise PinSetError(
            f"{where}.platform_names is a sorted list of 1 to {PLATFORM_NAMES_MAX} distinct "
            "host names"
        )


def _platform_name(name: Any) -> bool:
    return (
        isinstance(name, str)
        and 0 < len(name) <= _PLATFORM_NAME_MAX
        and all(_PLATFORM_LABEL.fullmatch(label) for label in name.split("."))
    )


def platform_names(release: Mapping[str, Any] | None) -> list[str] | None:
    """A v12 variant release's ``platform_names``; None for any other release (and for none)."""
    names = (release or {}).get(PLATFORM_NAMES_KEY)
    return list(names) if isinstance(names, list) else None


def _check_variant_release(
    release: Mapping[str, Any], releases: list, standard: list[str], where: str
) -> None:
    """Variant releases (module docstring): a variant release is of a TEE its variant names,
    beside that TEE's standard release, under its own release id and of its own image (never
    another release's ``image_sha256``), and pins only its TEE's isolated shape."""
    variant = release_variant(release)
    if variant == STANDARD_VARIANT:
        return
    tee = release["tee_type"]
    if tee not in VARIANT_TEE_TYPES[variant]:
        raise PinSetError(f"{where}: the {variant} variant has no {tee} release")
    if tee not in standard:
        raise PinSetError(f"{where}: a variant release is listed beside its TEE's standard release")
    if any(
        other is not release and other["release_id"] == release["release_id"] for other in releases
    ):
        raise PinSetError(f"{where}: the {tee} {variant} release's id is another release's")
    if any(
        other is not release and other["image_sha256"] == release["image_sha256"]
        for other in releases
    ):
        raise PinSetError(
            f"{where}: the {tee} {variant} release's image is another release's (a variant "
            "release is its own image)"
        )
    isolated = ISOLATED_MACHINE_TYPES[tee]
    if any(pin["machine_type"] != isolated for pin in release["pins"]):
        raise PinSetError(
            f"{where}: the {tee} {variant} release pins only the isolated shape {isolated}"
        )


# ------------------------------------------------------------------ release statements


@dataclass(frozen=True)
class ReleaseStatement:
    """A verified release statement's values, the payload's sha256 and the key that verified it."""

    tee_type: str
    release_id: str
    measurement_name: str
    provenance_sha256: str
    pin_set_sha256: str
    environment: str
    issued_at: int
    expires_at: int
    sequence: int
    payload_sha256: str
    key_id: str
    # The release's variant (``standard`` for a statement that names none).
    sandbox_variant: str = STANDARD_VARIANT

    @property
    def label(self) -> str:
        return release_label(self.tee_type, self.sandbox_variant)

    def expired(self, now: float) -> bool:
        return now >= self.expires_at


def _member(value: Any, name: str, bound: int) -> bytes:
    if not isinstance(value, str) or len(value) > 2 * bound:
        raise StatementError(f"the release statement's {name} is not bounded base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise StatementError(f"the release statement's {name} is not base64") from None
    if not decoded or len(decoded) > bound:
        raise StatementError(f"the release statement's {name} is empty or exceeds its bound")
    return decoded


def _verify_under(pem: bytes, payload: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return False
    try:
        if isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, payload)
        elif isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
            key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
    except (InvalidSignature, ValueError):
        return False
    return True


def verify_statement(
    envelope: Any, *, keys: Mapping[str, bytes], environment: str, now: float
) -> ReleaseStatement:
    """The statement's own checks (module docstring), under ``keys`` (``{key id: public PEM}``).
    An expired statement is returned."""
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise StatementError("the release statement is not {payload, signature}")
    payload = _member(envelope["payload"], "payload", MAX_PAYLOAD)
    signature = _member(envelope["signature"], "signature", MAX_STATEMENT_SIGNATURE)
    signer = next(
        (key_id for key_id, pem in keys.items() if _verify_under(pem, payload, signature)), None
    )
    if signer is None:
        raise StatementError(
            "the release statement's signature does not verify under a sandbox release key"
        )
    try:
        document = json.loads(payload)
    except (ValueError, RecursionError):
        raise StatementError("the release statement's payload is not JSON") from None
    if not isinstance(document, dict) or document.get("schema") != STATEMENT_SCHEMA:
        raise StatementError(f"the release statement's payload is not {STATEMENT_SCHEMA}")
    try:
        canonical = canonical_bytes(document) == payload
    except (NonCanonicalValue, RecursionError):
        canonical = False
    if not canonical:
        raise StatementError("the release statement's payload is not canonical JSON")
    if set(document) not in (STATEMENT_KEYS, VARIANT_STATEMENT_KEYS):
        raise StatementError("the release statement's payload keys are not the statement's")
    variant = document.get(VARIANT_KEY, STANDARD_VARIANT)
    if VARIANT_KEY in document and not (isinstance(variant, str) and variant in VARIANT_TEE_TYPES):
        raise StatementError(
            "the release statement's sandbox_variant is not a sandbox variant (a standard "
            "release's statement names none)"
        )
    if document["environment"] not in ENVIRONMENTS or document["environment"] != environment:
        raise StatementError(f"the release statement is not for environment {environment}")
    if document["tee_type"] not in TEE_TYPES:
        raise StatementError("the release statement's tee_type is not tdx or sev-snp")
    if variant != STANDARD_VARIANT and document["tee_type"] not in VARIANT_TEE_TYPES[variant]:
        raise StatementError(
            f"the release statement's {variant} variant has no {document['tee_type']} release"
        )
    for name in ("release_id", "measurement_name"):
        if not isinstance(document[name], str) or not 1 <= len(document[name]) <= 256:
            raise StatementError(f"the release statement's {name} is not a string")
    for name in ("pin_set_sha256", "provenance_sha256"):
        value = document[name]
        if not isinstance(value, str) or len(value) != 64 or not set(value) <= _HEX64:
            raise StatementError(f"the release statement's {name} is not a sha256")
    issued_at, expires_at = document["issued_at"], document["expires_at"]
    if not _int(issued_at) or not _int(expires_at):
        raise StatementError("the release statement's issued_at and expires_at are not integers")
    if not 0 < expires_at - issued_at <= MAX_LIFETIME_SECONDS:
        raise StatementError("the release statement's lifetime is not within 30 days")
    if not issued_at <= now:
        raise StatementError("the release statement is not yet valid (issued_at is after now)")
    sequence = document["sequence"]
    if not _int(sequence) or not 1 <= sequence <= MAX_SEQUENCE:
        raise StatementError("the release statement's sequence is not an integer from 1")
    return ReleaseStatement(
        tee_type=document["tee_type"],
        release_id=document["release_id"],
        measurement_name=document["measurement_name"],
        provenance_sha256=document["provenance_sha256"],
        pin_set_sha256=document["pin_set_sha256"],
        environment=document["environment"],
        issued_at=issued_at,
        expires_at=expires_at,
        sequence=sequence,
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        key_id=signer,
        sandbox_variant=variant,
    )


def check_entry(statement: ReleaseStatement, provenance_payload: bytes, pin_set: PinSet) -> dict:
    """The statement against the pin set and the release's provenance (module docstring): the
    pin set's release of the statement's TEE and variant. Returns that release."""
    label = statement.label
    release = pin_set.release_of(statement.tee_type, statement.sandbox_variant)
    if release is None:
        raise StatementError(f"the pin set holds no {label} release")
    if statement.release_id != release["release_id"]:
        raise StatementError(
            f"the {label} release statement is for release {statement.release_id}, "
            f"not the pin set's {release['release_id']}"
        )
    if statement.provenance_sha256 != release["provenance_sha256"]:
        raise StatementError(
            f"the {label} release statement's provenance_sha256 is not the pin set's"
        )
    if statement.measurement_name not in {pin["measurement_name"] for pin in release["pins"]}:
        raise StatementError(
            f"the {label} release statement's measurement_name is not a pin of "
            f"release {release['release_id']}"
        )
    if statement.pin_set_sha256 != pin_set.sha256:
        raise StatementError(
            f"the {label} release statement is for another pin set "
            f"(pin_set_sha256 {statement.pin_set_sha256[:12]}...)"
        )
    channel = RELEASE_CHANNELS.get(statement.environment)
    if pin_set.channel != channel:
        raise StatementError(
            f"the pin set's channel {pin_set.channel} is not environment "
            f"{statement.environment}'s release stream {channel}"
        )
    try:
        provenance.check_release(release, provenance_payload)
    except provenance.ProvenanceError as exc:
        raise StatementError(str(exc)) from None
    return release
