"""AMD SEV-SNP checks, offline (the SEV-SNP column of D3-D6), over
chutes-attest (the ``verify`` extra):

- **D3 binding** (``binding``, with ``vtpm.binding``): the report's REPORT_DATA equals the report
  data for the session and its signature (``sandbox_session.report_data``);
- **D4 hardware** (``hardware``): ``chutes_attest.offline.verify_snp_report_offline`` with the
  stored GHCB certificate table and AMD CRL at the TD's instant: VCEK, ASK and the ARK pinned for
  the pin's ``platform_policy.processor_model`` (never the evidence's), each valid at that
  instant; the VCEK's productName family the model's; not a VLEK; the ECDSA-P384 report
  signature; ``reported_tcb`` the VCEK's TCB; debug off; the CRL signed by the ARK or the ASK,
  current at that instant, listing neither the ASK nor the VCEK. An empty certificate table fails
  (GCP always serves one); no CRL, or one not current at that instant, is unverifiable;
- **D5 policy** (``policy``): chutes-attest's ``snp_policy.evaluate_snp_policy`` for the pin's
  platform policy (``policy``, ``expected_vmpl``, the TCB at least ``max(min_tcb, the code
  baseline)`` for every TCB the report states, the processor model, the signing key, the
  mitigation and platform-info rows of the baseline). Its ``measurement`` row is D6's;
- **D6 firmware** (``firmware``): a Google endorsement verified to the GCE TCB root lists the
  MEASUREMENT under the pin's vCPU count at an SVN of at least ``max(2, min_svn)``, the build
  clears the firmware floor (``gce.Floor``: the client's code floor, and the export's for a build
  sandbox-api admitted automatically), and the vTPM PCR0 is ``gce_pcr0(svn, "sev-snp")`` for that
  SVN (the quote that covers PCR0 is D7's).
"""

from __future__ import annotations

import datetime as dt
import warnings
from collections.abc import Sequence
from typing import Any

from chutes_sandboxes.trust import Check, failed, gce, passed, unverifiable

# The one warning D4 silences (client 0.7.0): GCP's GHCB certificate table carries an AMD
# certificate whose serial is not positive, and cryptography 50 warns when chutes-attest's
# ``snp_verify.parse_ghcb_cert_table`` loads it. No check reads that serial, so the verdict is
# the same with or without the warning. The filter names cryptography's category, the warning's
# own text and the module that loads the table, and holds only for the D4 call; every other
# warning still reaches the user. cryptography stays below 51 (the verify extra), since a later
# release refuses the certificate instead of warning. ``warnings.catch_warnings`` is process-wide:
# the verify command runs D4 on one thread, and verify-batch's workers are processes.
_SERIAL_WARNING = r"Parsed a serial number which wasn't positive"
_CERT_TABLE_MODULE = r"chutes_attest\.snp_verify\Z"


def parse(report: bytes) -> Any:
    """chutes-attest's ``ParsedSnpReport`` (``QuoteParseError`` when it is not a report)."""
    from chutes_attest.snp_quote import parse_snp_report

    return parse_snp_report(report)


def binding(parsed: Any, expected: bytes) -> tuple[bool, str]:
    if parsed.report_data.lower() == expected.hex():
        return True, "the report's REPORT_DATA binds this session, its signature and the boot key"
    return False, (
        f"the report's REPORT_DATA {parsed.report_data[:16].lower()}... is not this session's "
        f"binding {expected.hex()[:16]}..."
    )


def hardware(
    report: bytes,
    cert_chain: bytes | None,
    *,
    model: str,
    crl_der: bytes | None,
    at: dt.datetime,
) -> tuple[Check, Any]:
    """D4 (module docstring): the check and chutes-attest's ``SnpVerifyResult``."""
    from chutes_attest import offline
    from cryptography.utils import CryptographyDeprecationWarning

    if not cert_chain:
        return failed(
            "D4", "the bundle carries no GHCB certificate table (GCP always serves one)"
        ), None
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=_SERIAL_WARNING,
            category=CryptographyDeprecationWarning,
            module=_CERT_TABLE_MODULE,
        )
        result = offline.verify_snp_report_offline(
            report, cert_chain, model=model, crl_der=crl_der, at=at
        )
    status = result.revocation_status.get("amd_vcek")
    if result.valid:
        return (
            passed(
                "D4",
                f"the report is signed by this chip's VCEK, chained to the {model} ARK; the "
                f"stored AMD CRL, current at {_iso(at)}, lists neither the ASK nor the VCEK",
            ),
            result,
        )
    errors = "; ".join(result.errors)
    if status == offline.CRL_NOT_SUPPLIED:
        return unverifiable(
            "D4", f"the chain verifies, but the bundle carries no AMD CRL: {errors}"
        ), result
    if status == offline.REVOCATION_NOT_CURRENT:
        return unverifiable(
            "D4",
            f"the chain verifies, but the stored AMD CRL is not current at {_iso(at)}: {errors}",
        ), result
    return failed("D4", errors or "the report does not verify"), result


def policy(parsed: Any, pin: dict[str, Any], result: Any) -> Check:
    """D5 (module docstring); ``result`` is D4's (the matched model and the VCEK's productName)."""
    from chutes_attest.snp_policy import (
        SNP_PLATFORM_BASELINES,
        SnpPinPolicy,
        evaluate_snp_policy,
    )

    platform = pin["platform_policy"]
    model = platform["processor_model"]
    if result is None or result.vcek_product_name is None:
        return unverifiable(
            "D5", "the report's chain did not verify (D4), so its policy is not judged"
        )
    rule = SnpPinPolicy(
        measurement=parsed.measurement,  # D6 judges the launch measurement
        policy=platform["policy"],
        min_tcb=dict(platform["min_tcb"]),
        expected_vmpl=platform["expected_vmpl"],
        id_key_digest=None,
        processor_model=model,
    )
    checks = evaluate_snp_policy(
        parsed.fields,
        rule,
        SNP_PLATFORM_BASELINES.get(model),
        matched_model=result.matched_model,
        vcek_product_name=result.vcek_product_name,
    )
    bad = [f"{c.name}: {c.detail}" for c in checks if not c.passed and c.name != "measurement"]
    if bad:
        return failed("D5", "; ".join(bad))
    return passed(
        "D5",
        f"guest policy {hex(platform['policy'])} and VMPL {platform['expected_vmpl']} as pinned; "
        f"TCB meets max(pin floor, the {model} code baseline)",
    )


def firmware(
    parsed: Any,
    pin: dict[str, Any],
    endorsements: Sequence[bytes],
    pcr0: str | None,
    *,
    at: dt.datetime,
    root_der: bytes | None,
    firmware_floor: gce.Floor = gce.CODE_FLOOR,
) -> Check:
    """D6 (module docstring); ``pcr0`` is the vTPM quote's PCR0 (hex), when stored;
    ``firmware_floor`` the floor the admitting build must also clear (``gce.Floor``)."""
    from chutes_attest.gce_firmware import gce_pcr0

    policy = pin["firmware_policy"]
    vcpus = policy["vcpus"]
    if not endorsements:
        return failed("D6", "the TD's collateral names no Google endorsement of its MEASUREMENT")
    good, errors = gce.verified(endorsements, at=at, root_der=root_der)
    listed = gce.snp_listed(good, parsed.measurement)
    if not listed:
        why = f" ({'; '.join(errors)})" if errors else ""
        return failed(
            "D6",
            f"no endorsement verified to Google's GCE root at {_iso(at)} lists MEASUREMENT "
            f"{parsed.measurement[:16]}...{why}",
        )
    admissions = gce.snp_admissions(
        good, parsed.measurement, vcpus=vcpus, min_svn=policy["min_svn"]
    )
    if not admissions:
        keys = sorted({count for _item, count in listed})
        return failed(
            "D6",
            f"MEASUREMENT is endorsed under vCPU keys {keys} or below the SVN floor "
            f"{gce.floor(policy['min_svn'])}, not under the pin's {vcpus} at that floor",
        )
    refusals = [firmware_floor.refusal("sev-snp", admission) for admission in admissions]
    if all(refusals):
        reasons = dict.fromkeys(refusal for refusal in refusals if refusal is not None)
        return failed("D6", f"MEASUREMENT {parsed.measurement[:16]}...: {'; '.join(reasons)}")
    admissions = [
        admission for admission, refusal in zip(admissions, refusals, strict=True) if not refusal
    ]
    if pcr0 is None:
        return unverifiable("D6", "MEASUREMENT endorsed; the bundle carries no vTPM PCR0")
    for admission in admissions:
        if gce_pcr0(admission.svn, "sev-snp") == pcr0.upper():
            return passed(
                "D6",
                f"MEASUREMENT endorsed by Google for {vcpus} vCPUs (build "
                f"{admission.uefi_sha384[:12]}, SVN {admission.svn} >= "
                f"{gce.floor(policy['min_svn'])}); vTPM PCR0 states that SVN"
                + firmware_floor.note("sev-snp", admission),
            )
    return failed(
        "D6",
        "the vTPM PCR0 states no SVN of an endorsement admitting the MEASUREMENT "
        f"({', '.join(str(a.svn) for a in admissions)})",
    )


def _iso(at: dt.datetime) -> str:
    return at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
