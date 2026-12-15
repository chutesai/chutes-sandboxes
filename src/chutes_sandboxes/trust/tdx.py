"""Intel TDX checks, offline (the TDX column of D3-D7), over chutes-attest
(the ``verify`` extra; dcap-qvl 0.5.3 for the quote signature):

- **D3 binding** (``binding``): the quote's REPORTDATA equals the report data for the session
  and its signature (``sandbox_session.report_data`` of ``quote_nonce`` and the boot key's SPKI);
- **D4 hardware** (``hardware``): ``chutes_attest.offline.verify_tdx_quote_offline`` over the
  stored DCAP collateral at the TD's instant: Intel's signature chain to the pinned SGX root CA,
  the collateral's freshness and the shared TCB policy (``TdxVerdict``). Before it, the
  collateral's TCB Info and QE Identity must each come with Intel's TCB signing certificate, issued
  by that root (``collateral_signers``); collateral under any other signer is a failure. No
  collateral, or collateral stale at that instant, is unverifiable; a refusal is a failure;
- **D5 policy** (``policy``): MRCONFIGID and MROWNERCONFIG zero, MROWNER non-zero, TD attributes
  valid and not debug (chutes-attest ``tdx_policy``);
- **D6 firmware** (``firmware``): a Google endorsement verified to the GCE TCB root lists the
  MRTD (RAM-independent entry) at an SVN of at least ``max(2, min_svn)``; the build's binary
  ``firmware/<uefi_sha384>.fd`` hashes (SHA-384) to the endorsed UEFI digest; and RTMR0 is
  ``evaluate_rtmr0_template(t, derive_cfv_sha384(.fd))`` for the pin's template or one of its
  ACPI alternatives (chutes-attest ``gce_firmware``). Without the binary the RTMR0 half is
  unverifiable. The build also clears the firmware floor (``gce.Floor``: the client's code floor,
  and the export's for a build sandbox-api admitted automatically);
- **D7 image** (``image``): RTMR1-3 equal the pin.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from chutes_sandboxes.trust import (
    VERIFY_EXTRA,
    Check,
    MissingExtra,
    failed,
    gce,
    passed,
    require_attest,
    unverifiable,
)

ZERO48 = "0" * 96
# TDATTRIBUTES in the TD report body (TD10): bytes 120..128; the body starts at quote offset 48.
_TD_ATTRIBUTES = slice(48 + 120, 48 + 128)
# The subject common name of the certificate Intel signs TCB Info and QE Identity with.
TCB_SIGNING_CN = "Intel SGX TCB Signing"
_SIGNED_COLLATERAL = (
    ("tcb_info_issuer_chain", "TCB Info"),
    ("qe_identity_issuer_chain", "QE Identity"),
)
# An issuer chain is exactly two ``CERTIFICATE`` blocks of canonical base64 with only whitespace
# around them: dcap-qvl takes the first PEM block of the chain text, whatever its label, as the
# signer, while other PEM readers skip a block of another label, so none may reach it.
_SIGNER_CHAIN = re.compile(
    r"\s*-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----"
    r"\s*-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----\s*",
    re.ASCII,
)


def require_dcap() -> None:
    """``MissingExtra`` unless chutes-attest and the audited dcap-qvl are installed."""
    require_attest()
    from chutes_attest import tdx_verify

    try:
        tdx_verify._library()
    except tdx_verify.VerifierUnavailable as exc:
        raise MissingExtra(
            f"a TDX quote needs dcap-qvl 0.5.3 (the verify extra: install {VERIFY_EXTRA}): {exc}"
        ) from None


def parse(raw: bytes) -> Any:
    """chutes-attest's ``ParsedQuote`` of a TDX quote v4 (``QuoteParseError`` when it is not)."""
    from chutes_attest.quote import parse_quote

    return parse_quote(raw)


def td_attributes(raw: bytes) -> str:
    """The TD's TDATTRIBUTES as dcap-qvl serializes them (hex, memory order)."""
    return raw[_TD_ATTRIBUTES].hex()


def binding(parsed: Any, expected: bytes) -> tuple[bool, str]:
    """Whether the quote's REPORTDATA is ``expected`` (64 bytes)."""
    if parsed.report_data.lower() == expected.hex():
        return True, "the quote's REPORTDATA binds this session, its signature and the boot key"
    return False, (
        f"the quote's REPORTDATA {parsed.report_data[:16].lower()}... is not this session's "
        f"binding {expected.hex()[:16]}..."
    )


def collateral_document(collateral: Any) -> dict[str, Any] | None:
    """dcap-qvl's collateral JSON (a mapping, or its text or UTF-8 bytes) as a mapping, or None
    when it is not that document: not a JSON object, or one without the TCB Info's and the QE
    Identity's issuer chains as text (dcap-qvl reads no such document either). The verifier is
    handed this mapping, never the text, so it reads exactly the chains ``collateral_signers``
    judged."""
    if isinstance(collateral, (bytes, bytearray, str)):
        try:
            if not isinstance(collateral, str):
                collateral = bytes(collateral).decode("utf-8")
            collateral = json.loads(collateral)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None
    if not isinstance(collateral, Mapping):
        return None
    if not all(isinstance(collateral.get(member), str) for member, _what in _SIGNED_COLLATERAL):
        return None
    return dict(collateral)


def _certificate_der(body: str) -> bytes:
    """The DER of one PEM block's base64 ``body``; ``ValueError`` unless it is canonical base64,
    so the bytes judged here are the bytes any other decoder reads."""
    text = "".join(body.split())
    der = base64.b64decode(text, validate=True)
    if base64.b64encode(der).decode("ascii") != text:
        raise ValueError("not canonical base64")
    return der


def collateral_signers(document: Mapping[str, Any]) -> str | None:
    """Why the collateral's TCB Info or QE Identity is not signed as Intel signs them, or None
    when both are: each issuer chain is exactly two PEM certificates, the second the Intel SGX
    root CA chutes-attest pins (``chutes_attest.intel_root``, byte for byte) and the first a
    certificate whose subject common name is ``TCB_SIGNING_CN`` and whose signature verifies
    under that root's key.

    dcap-qvl 0.5.3 checks the signer of TCB Info and of QE Identity only as a certificate that
    chains to the root, which every platform's PCK certificate does: the holder of one PCK key
    could sign collateral that calls its own platform up to date. chutes-attest's wheel is
    vendored, so the rule is applied here, before the collateral reaches it. It is the rule of
    chutes-attest's later source (``tdx_verify.check_collateral_signers``) without its validity
    dates: dcap-qvl itself refuses a signer that has expired, or is not yet valid, at the instant
    it judges, and the pinned root's own validity period is not judged."""
    from chutes_attest import intel_root
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.x509.oid import NameOID

    root_der = intel_root.INTEL_SGX_ROOT_CA_DER
    root = x509.load_der_x509_certificate(root_der)
    for member, what in _SIGNED_COLLATERAL:
        chain = document.get(member)
        match = _SIGNER_CHAIN.fullmatch(chain) if isinstance(chain, str) else None
        if match is None:
            return f"the {what} issuer chain is not exactly two PEM certificates"
        try:
            signer_der, issuer_der = (_certificate_der(body) for body in match.groups())
            signer = x509.load_der_x509_certificate(signer_der)
            common = signer.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        except ValueError:
            return f"the {what} issuer chain holds a certificate that does not parse"
        if issuer_der != root_der:
            return f"the {what} issuer chain does not end at the pinned Intel SGX root CA"
        names = [str(attribute.value) for attribute in common]
        if names != [TCB_SIGNING_CN]:
            named = ", ".join(repr(name[:64]) for name in names) or "no common name"
            return f"the {what} is signed by {named}, not by {TCB_SIGNING_CN!r}"
        try:
            signer.verify_directly_issued_by(root)
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
            return f"the {what} signer was not issued by the pinned Intel SGX root CA"
    return None


def hardware(raw: bytes, collateral: Any, *, at: dt.datetime) -> Check:
    """D4 (module docstring)."""
    from chutes_attest import offline
    from chutes_attest.tdx_verify import TdxQuoteRejected, VerifierUnavailable

    if collateral is None:
        return unverifiable("D4", "the bundle carries no DCAP collateral for this quote")
    document = collateral_document(collateral)
    if document is None:
        return unverifiable(
            "D4",
            f"Intel DCAP could not judge the quote at {_iso(at)}: the stored DCAP collateral is "
            "not dcap-qvl's collateral document",
        )
    refused = collateral_signers(document)
    if refused is not None:
        return failed("D4", f"the stored DCAP collateral is not Intel's: {refused}")
    try:
        verdict = offline.verify_tdx_quote_offline(raw, document, now=at)
    except VerifierUnavailable as exc:
        return unverifiable("D4", f"Intel DCAP could not judge the quote at {_iso(at)}: {exc}")
    except TdxQuoteRejected as exc:
        return failed("D4", f"Intel DCAP refuses the quote: {exc}")
    if not verdict.passed:
        bad = [f"{c.name} ({c.detail})" for c in verdict.checks if not c.passed]
        return failed("D4", f"the TDX policy refuses the quote: {'; '.join(bad)}")
    return passed(
        "D4",
        f"Intel DCAP verifies the quote over the stored collateral at {_iso(at)} (pinned SGX "
        f"root CA); TCB status {verdict.status}",
    )


def policy(parsed: Any, raw: bytes) -> Check:
    """D5 (module docstring)."""
    from chutes_attest.tdx_policy import debug_enabled, td_attributes_valid

    attributes = td_attributes(raw)
    problems = []
    if parsed.mr_config_id.upper() != ZERO48:
        problems.append("MRCONFIGID is not zero")
    if parsed.mr_owner_config.upper() != ZERO48:
        problems.append("MROWNERCONFIG is not zero")
    if parsed.mr_owner.upper() == ZERO48:
        problems.append("MROWNER is zero")
    if debug_enabled(attributes):
        problems.append("the TD attributes have DEBUG set")
    elif not td_attributes_valid(attributes):
        problems.append(f"the TD attributes {attributes} are not a production TD's")
    if problems:
        return failed("D5", "; ".join(problems))
    return passed(
        "D5",
        f"MRCONFIGID and MROWNERCONFIG zero; MROWNER {parsed.mr_owner[:16]}... set; TD "
        f"attributes {attributes} not debug",
    )


def firmware(
    parsed: Any,
    pin: dict[str, Any],
    endorsements: Sequence[bytes],
    binary: Callable[[str], bytes | None],
    *,
    at: dt.datetime,
    root_der: bytes | None,
    binaries_carried: bool,
    firmware_floor: gce.Floor = gce.CODE_FLOOR,
) -> Check:
    """D6 (module docstring). ``binary(uefi_sha384)`` is the bundle's ``.fd`` of a build, or None;
    ``binaries_carried`` False for a bundle v1 (its format carries no binary);
    ``firmware_floor`` the floor the admitting build must also clear (``gce.Floor``: the
    client's code floor, and the export's when it states one)."""
    from chutes_attest.gce_firmware import (
        GceFirmwareError,
        derive_cfv_sha384,
        evaluate_rtmr0_template,
    )

    policy = pin["firmware_policy"]
    if not endorsements:
        return failed("D6", "the TD's collateral names no Google endorsement of its MRTD")
    good, errors = gce.verified(endorsements, at=at, root_der=root_der)
    listed = gce.tdx_listed(good, parsed.mrtd)
    if not listed:
        why = f" ({'; '.join(errors)})" if errors else ""
        return failed(
            "D6",
            f"no endorsement verified to Google's GCE root at {_iso(at)} lists MRTD "
            f"{parsed.mrtd[:16]}...{why}",
        )
    admissions = gce.tdx_admissions(good, parsed.mrtd, min_svn=policy["min_svn"])
    if not admissions:
        return failed(
            "D6",
            f"MRTD {parsed.mrtd[:16]}... is endorsed only below the SVN floor "
            f"{gce.floor(policy['min_svn'])}",
        )
    refusals = [firmware_floor.refusal("tdx", admission) for admission in admissions]
    if all(refusals):
        reasons = dict.fromkeys(refusal for refusal in refusals if refusal is not None)
        return failed("D6", f"MRTD {parsed.mrtd[:16]}...: {'; '.join(reasons)}")
    admissions = [
        admission for admission, refusal in zip(admissions, refusals, strict=True) if not refusal
    ]
    templates = [policy["rtmr0_template"], *(policy.get("rtmr0_alternatives") or [])]
    missing, mismatched = [], []
    for admission in admissions:
        body = binary(admission.uefi_sha384)
        if body is None:
            missing.append(admission)
            continue
        if hashlib.sha384(body).hexdigest() != admission.uefi_sha384:
            return failed(
                "D6",
                f"firmware/{admission.uefi_sha384}.fd does not hash to the endorsed UEFI digest",
            )
        try:
            cfv = derive_cfv_sha384(body)
        except GceFirmwareError as exc:
            return failed("D6", f"firmware/{admission.uefi_sha384}.fd: {exc}")
        for template in templates:
            if evaluate_rtmr0_template(template, cfv) == parsed.rtmr0.upper():
                return passed(
                    "D6",
                    f"MRTD endorsed by Google (build {admission.uefi_sha384[:12]}, SVN "
                    f"{admission.svn} >= {gce.floor(policy['min_svn'])}); the build's binary "
                    f"hashes to it; RTMR0 is the {template.get('profile_id')} template at its "
                    "CFV" + firmware_floor.note("tdx", admission),
                )
        mismatched.append(admission)
    builds = ", ".join(a.uefi_sha384[:12] for a in missing)
    if missing:
        return unverifiable(
            "D6",
            f"MRTD endorsed by Google (SVN {admissions[0].svn}); RTMR0 not checked: the bundle "
            f"carries no firmware binary for build {builds}",
            carried=binaries_carried,
        )
    return failed(
        "D6",
        "RTMR0 is not the pin's template or an alternative at the CFV of build "
        + ", ".join(a.uefi_sha384[:12] for a in mismatched),
    )


def image(parsed: Any, pin: dict[str, Any]) -> Check:
    """D7: RTMR1-3 equal the pin."""
    differing = [
        name
        for name in ("rtmr1", "rtmr2", "rtmr3")
        if getattr(parsed, name).upper() != str(pin["values"][name]).upper()
    ]
    if differing:
        return failed("D7", f"{', '.join(n.upper() for n in differing)} differ from the pin")
    return passed("D7", f"RTMR1-3 equal pin {pin['measurement_name']}")


def _iso(at: dt.datetime) -> str:
    return at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
