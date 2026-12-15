"""Google's GCE firmware endorsements, offline (check D6): chutes-attest's
``gce_endorsement.verify_launch_endorsement`` (a byte copy of chutes-api's verifier: the signer
chain to Google's GCE confidential-computing TCB root, the payload signature, the provenance
rule), evaluated at the TD's instant, and the admission rules of chutes-api's
``gce_firmware_bundle``:

- **TDX** (``tdx_admissions``): a RAM-independent entry (``ram_gib == 0``, not early-accept) of a
  verified endorsement lists the quote's MRTD, at an SVN of at least ``max(2, min_svn)``;
- **SEV-SNP** (``snp_admissions``): a verified endorsement of Google's UEFI family lists the
  report's MEASUREMENT under the pin's vCPU count (never key 0 or 1: key 1 selects Google's SVSM
  value), at an SVN of at least ``max(2, min_svn)``.

The endorsement bytes are the bundle's ``firmware/<uefi_sha384>.binarypb`` (bundle v2; the TD's
``collateral/documents.json`` names them) or the documents' ``body_b64`` (bundle v1).

**The firmware floor** (client 0.6.0; sandbox-api's firmware floor, the vms site's model). A
build that admits the value must also pass ``Floor.refusal``:

- **the client's code floor**, for every build: the endorsement names a changelist (``cl_spec``)
  of at least 919307640 and was signed no earlier than 2026-05-21 (Google's build 53c558fe, the
  oldest any stack has run: chutes-api's and the site client's code floors), with the SVN floor
  above;
- **the export's policy**, when its ``firmware/index.json`` is a merged index
  (``chutes.gce-firmware-merged-index.v1``: sandbox-api runs a firmware policy and admits
  Google-endorsed builds at or above its floors without an index edit): no build in the policy's
  ``denied_builds``, whatever part lists it (the revocation signal); and a build the export names
  as automatically admitted (its ``auto`` part, not its mounted ``curated`` one) has the same
  endorsement's sha256 there, a changelist of at least ``max(919307640, min_cl_spec)`` and an SVN
  of at least ``max(2, min_svn)`` of the policy for the TD's TEE (``export_floor``). A build in
  neither part (one pruned from the mounted index after its TD's admission, say) is judged by the
  code floor and the deny list only. A merged index that does not have its schema refuses every
  build.

What this trusts: Google's endorsement, verified to the GCE TCB root chutes-attest pins at the
TD's instant, is the anchor; the pin's firmware policy is signed (D10); the code floor is the
client's own. The merged index and its policy are sandbox-api's statements: they can only refuse
more, never admit a build the client's own rules refuse. An export without a merged index states
no firmware policy and is judged on the client's rules alone.

**Where this differs from sandbox-api's admission** (chutes-api ``gce_firmware_policy``):

- the API applies the policy's floors to mounted builds too, at every lookup; the client applies
  them only to the builds the export names as automatically admitted (the deny list applies to
  every build on both sides);
- with no policy configured, the API holds no changelist or signing-date floor (only the pin's
  SVN); the client always holds its code floor. A stack running a firmware policy, as every stack
  from this release does, makes that case one of older exports only;
- the API judges at admission; the client judges an automatically admitted build against the
  policy the export carries, which is the one in force when the export was built (exports are
  built on first request): a floor raised or a build denied between a TD's admission and its
  export's build fails that TD's D6.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

SVN_CODE_FLOOR = 2
# The client's code floor (module docstring): chutes-api's ``gce_firmware_policy`` constants.
CL_SPEC_CODE_FLOOR = 919307640
ENDORSED_AT_CODE_FLOOR = dt.datetime(2026, 5, 21, tzinfo=dt.UTC)
MERGED_INDEX_SCHEMA = "chutes.gce-firmware-merged-index.v1"
INDEX_SCHEMA = "chutes.gce-firmware-index.v1"
POLICY_SCHEMA = "chutes.gce-firmware-policy.v1"
_POLICY_KEYS = {"sev-snp": "sev_snp", "tdx": "tdx"}
_HEX96 = re.compile(r"[0-9a-f]{96}")
_HEX64 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Admission:
    """An endorsed build admitting the TD's launch value: its UEFI SHA-384, its SVN and, for
    SEV-SNP, the vCPU key it lists the value under; the endorsement's changelist and signing
    time (the floors')."""

    uefi_sha384: str
    svn: int
    vcpus: int | None
    endorsement_sha256: str
    cl_spec: int = 0
    endorsed_at: dt.datetime | None = None


def floor(min_svn: int) -> int:
    return max(SVN_CODE_FLOOR, int(min_svn))


def _day(when: dt.datetime | None) -> str:
    return "an unstated time" if when is None else when.astimezone(dt.UTC).strftime("%Y-%m-%d")


@dataclass(frozen=True)
class Floor:
    """The firmware floor D6 holds an admitting build to (module docstring). ``mounted`` is the
    merged index's mounted builds (None: the export states no firmware policy, so only the code
    floor applies); ``auto`` its automatically admitted builds not mounted, with their
    endorsements' sha256; ``minimums`` the policy's ``(tee, min_cl_spec, min_svn)``; ``denied``
    its denied builds (every build); ``problem`` why a merged index cannot be read (every build is
    then refused)."""

    mounted: frozenset[str] | None = None
    auto: tuple[tuple[str, str], ...] = ()
    minimums: tuple[tuple[str, int, int], ...] = ()
    denied: frozenset[str] = frozenset()
    policy_sha256: str | None = None
    problem: str | None = None

    def automatic(self, uefi_sha384: str) -> bool:
        """Whether the export names ``uefi_sha384`` as automatically admitted (its ``auto`` part,
        not its mounted one)."""
        return uefi_sha384 in dict(self.auto)

    def minimum(self, tee: str) -> tuple[int, int]:
        """The effective ``(changelist, SVN)`` floor of an automatically admitted build of
        ``tee``: the export policy's, never below the code floors."""
        for name, cl_spec, svn in self.minimums:
            if name == tee:
                return max(CL_SPEC_CODE_FLOOR, cl_spec), max(SVN_CODE_FLOOR, svn)
        return CL_SPEC_CODE_FLOOR, SVN_CODE_FLOOR

    def refusal(self, tee: str, admission: Admission) -> str | None:
        """Why the floor refuses an admitting build of ``tee``, else None."""
        build = admission.uefi_sha384[:12]
        if (
            type(admission.cl_spec) is not int
            or admission.cl_spec < CL_SPEC_CODE_FLOOR
            or admission.endorsed_at is None
            or admission.endorsed_at < ENDORSED_AT_CODE_FLOOR
        ):
            return (
                f"build {build} (changelist {admission.cl_spec}, signed "
                f"{_day(admission.endorsed_at)}) is below the client's firmware code floor "
                f"(changelist {CL_SPEC_CODE_FLOOR}, signed no earlier than "
                f"{_day(ENDORSED_AT_CODE_FLOOR)})"
            )
        if self.problem is not None:
            return self.problem
        if admission.uefi_sha384 in self.denied:
            return f"the export's firmware policy denies build {build}"
        if not self.automatic(admission.uefi_sha384):
            return None  # mounted, or in neither part (pruned): the code floor and the deny list
        if dict(self.auto)[admission.uefi_sha384] != admission.endorsement_sha256:
            return f"the export's firmware index names another endorsement of build {build}"
        cl_spec, svn = self.minimum(tee)
        if admission.cl_spec < cl_spec or admission.svn < svn:
            return (
                f"automatically admitted build {build} (changelist {admission.cl_spec}, SVN "
                f"{admission.svn}) is below the export's firmware floor (changelist {cl_spec}, "
                f"SVN {svn})"
            )
        return None

    def note(self, tee: str, admission: Admission) -> str:
        """A passing check's words on how the build cleared the floor."""
        if not self.automatic(admission.uefi_sha384):
            return ""
        cl_spec, svn = self.minimum(tee)
        return (
            f"; admitted automatically by sandbox-api's firmware floor: changelist "
            f"{admission.cl_spec} >= {cl_spec}, SVN {admission.svn} >= {svn}"
        )


CODE_FLOOR = Floor()


def _canonical_sha256(document: Any) -> str:
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _builds(part: Any, where: str) -> list[dict[str, Any]]:
    """The ``builds`` of a merged index's ``curated`` or ``auto`` part, whose ``sha256`` must be
    the canonical digest of its ``index`` (``chutes.gce-firmware-index.v1``)."""
    if not isinstance(part, dict) or set(part) != {"sha256", "index"}:
        raise ValueError(f"its {where} part is not {{sha256, index}}")
    index = part["index"]
    if not isinstance(index, dict) or index.get("schema") != INDEX_SCHEMA:
        raise ValueError(f"its {where} index is not {INDEX_SCHEMA}")
    if part["sha256"] != _canonical_sha256(index):
        raise ValueError(f"its {where} sha256 is not its index's")
    builds = index.get("builds")
    if not isinstance(builds, list) or not all(
        isinstance(build, dict)
        and isinstance(build.get("uefi_sha384"), str)
        and _HEX96.fullmatch(build["uefi_sha384"])
        and isinstance(build.get("endorsement_sha256"), str)
        and _HEX64.fullmatch(build["endorsement_sha256"])
        for build in builds
    ):
        raise ValueError(f"its {where} index lists a build without its digests")
    return builds


def _policy(value: Any) -> tuple[tuple[tuple[str, int, int], ...], frozenset[str], str]:
    if not isinstance(value, dict) or set(value) != {"sha256", "document"}:
        raise ValueError("its policy is not {sha256, document}")
    document, sha256 = value["document"], value["sha256"]
    if not isinstance(sha256, str) or not _HEX64.fullmatch(sha256):
        raise ValueError("its policy names no sha256")
    if not isinstance(document, dict) or document.get("schema") != POLICY_SCHEMA:
        raise ValueError(f"its policy is not {POLICY_SCHEMA}")
    minimums = []
    for tee, key in _POLICY_KEYS.items():
        block = document.get(key)
        cl_spec = block.get("min_cl_spec") if isinstance(block, dict) else None
        svn = block.get("min_svn") if isinstance(block, dict) else None
        if type(cl_spec) is not int or type(svn) is not int or cl_spec < 0 or svn < 0:
            raise ValueError(f"its policy states no {key} floor")
        minimums.append((tee, cl_spec, svn))
    denied = document.get("denied_builds")
    if not isinstance(denied, list) or not all(
        isinstance(item, str) and _HEX96.fullmatch(item) for item in denied
    ):
        raise ValueError("its policy's denied_builds is not a list of UEFI digests")
    return tuple(minimums), frozenset(denied), sha256


def export_floor(raw: bytes | None) -> Floor:
    """The floor an export's ``firmware/index.json`` states (module docstring): the code floor
    alone for no index or one that is not a merged index; for a merged index its mounted and
    automatically admitted builds and its policy, or, when it does not have that schema, a floor
    that refuses every build."""
    try:
        document = json.loads(raw) if raw is not None else None
    except (ValueError, UnicodeDecodeError, RecursionError):
        return CODE_FLOOR
    if not isinstance(document, dict) or document.get("schema") != MERGED_INDEX_SCHEMA:
        return CODE_FLOOR
    try:
        if set(document) != {"schema", "policy", "curated", "auto"}:
            raise ValueError("its keys are not schema, policy, curated and auto")
        minimums, denied, sha256 = _policy(document["policy"])
        mounted = frozenset(
            build["uefi_sha384"] for build in _builds(document["curated"], "curated")
        )
        auto = (
            ()
            if document["auto"] is None
            else tuple(
                sorted(
                    (build["uefi_sha384"], build["endorsement_sha256"])
                    for build in _builds(document["auto"], "auto")
                    if build["uefi_sha384"] not in mounted
                )
            )
        )
    except ValueError as exc:
        return Floor(
            mounted=frozenset(),
            problem=f"the export's merged firmware index cannot be read: {exc}",
        )
    return Floor(mounted=mounted, auto=auto, minimums=minimums, denied=denied, policy_sha256=sha256)


def verified(
    blobs: Iterable[bytes], *, at: dt.datetime, root_der: bytes | None = None
) -> tuple[list[Any], list[str]]:
    """``(endorsements, errors)``: each blob verified at ``at`` (chutes-attest's
    ``VerifiedGceEndorsement``), and why the others did not verify."""
    from chutes_attest import gce_endorsement

    good, errors = [], []
    for blob in blobs:
        try:
            good.append(
                gce_endorsement.verify_launch_endorsement(blob, now=at, trusted_root_der=root_der)
            )
        except (gce_endorsement.GceEndorsementError, ValueError, TypeError) as exc:
            errors.append(str(exc))
    return good, errors


def tdx_admissions(endorsements: Iterable[Any], mrtd: str, *, min_svn: int) -> list[Admission]:
    """The verified endorsements admitting ``mrtd`` (hex, either case) under an endorsed pin."""
    out = []
    for item in endorsements:
        if item.tdx is None or item.tdx.svn < floor(min_svn):
            continue
        if any(
            entry.ram_gib == 0 and not entry.early_accept and entry.mrtd == mrtd.lower()
            for entry in item.tdx.measurements
        ):
            out.append(
                Admission(
                    item.uefi_sha384,
                    item.tdx.svn,
                    None,
                    item.endorsement_sha256,
                    cl_spec=item.cl_spec,
                    endorsed_at=item.timestamp,
                )
            )
    return out


def tdx_listed(endorsements: Iterable[Any], mrtd: str) -> list[Any]:
    """The verified endorsements whose RAM-independent entries list ``mrtd`` at any SVN."""
    return [
        item
        for item in endorsements
        if item.tdx is not None
        and any(
            entry.ram_gib == 0 and not entry.early_accept and entry.mrtd == mrtd.lower()
            for entry in item.tdx.measurements
        )
    ]


def snp_admissions(
    endorsements: Iterable[Any], measurement: str, *, vcpus: int, min_svn: int
) -> list[Admission]:
    """The verified endorsements admitting ``measurement`` under ``vcpus`` (at least 2)."""
    from chutes_attest.gce_endorsement import GCE_UEFI_FAMILY_ID

    out: list[Admission] = []
    if vcpus < 2:
        return out
    for item in endorsements:
        snp = item.snp
        if snp is None or snp.family_id != GCE_UEFI_FAMILY_ID or snp.svn < floor(min_svn):
            continue
        if snp.measurement(vcpus) == measurement.lower():
            out.append(
                Admission(
                    item.uefi_sha384,
                    snp.svn,
                    vcpus,
                    item.endorsement_sha256,
                    cl_spec=item.cl_spec,
                    endorsed_at=item.timestamp,
                )
            )
    return out


def snp_listed(endorsements: Iterable[Any], measurement: str) -> list[tuple[Any, int]]:
    """``(endorsement, vcpus)`` of every verified endorsement listing ``measurement`` (vcpus
    keys of at least 2), at any SVN."""
    out = []
    for item in endorsements:
        if item.snp is None:
            continue
        for count, value in item.snp.measurements:
            if count >= 2 and value == measurement.lower():
                out.append((item, count))
    return out
