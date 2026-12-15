"""Instance checks I1-I7 and the reply check I8, and the per-instance verdict.

A call to a Chutes TEE model is encrypted only to an instance whose checks I1-I7 all pass, and
each decrypted reply passes I8 before it is used. The runner TD runs these before the first byte
is encrypted to a key; the offline verifier (R7) recomputes them from the recorded bodies.

| Check | Rule |
|---|---|
| I1 listing | the instance and its key are in a recorded listing for the ``chute_id`` the recorded model list gives the run's model; the key is 1,184 bytes; evidence naming an instance names this one; evidence from the chute-wide route (``chute_evidence``) was asked for that ``chute_id`` and names this instance |
| I2 nonce | the evidence was requested with the expected nonce (hosted: derived from the run, ``nonce.evidence_nonce``) |
| I3 hardware | a TDX quote (v4, or v5 with a TD report) that Intel DCAP verifies over the stored collateral at the evidence instant, to the pinned Intel root, under the shared TDX policy (chutes-attest offline over dcap-qvl): TCB status, production attributes; the collateral's TCB Info and QE Identity each under Intel's TCB signing certificate, issued by that root; TDATTRIBUTES DEBUG clear |
| I4 key binding | REPORTDATA[0:32] = sha256(nonce + e2e_pubkey), over the expected nonce and the listed key text |
| I5 responder | REPORTDATA[32:64] = sha256(DER SPKI(certificate)); the certificate's key is RSA and its RSA-PKCS1v15-SHA256 signature over ``attested_body`` verifies (a missing signature fails); the signed body names the expected nonce and carries the same quote bytes (as ``tdx_quote``, or ``quote`` from VM version 1.5.0: ``evidence.parse_attested_body``) and GPU evidence as the outer fields, so every other check reads what was signed |
| I6 measurement | MRTD and RTMR0-3 equal one row (``mrtd``, ``runtime_rtmrs``) of the run's recorded measurement list (``measurements``: Chutes' list as fetched for the run) |
| I7 GPU | ``1 <= n <= row.gpu_count`` GPU entries (a TEE model runs on GPUs); each entry's architecture is one of the row's ``expected_gpus`` families (``ARCHITECTURE_GPUS``); NVIDIA's answer to the recorded request (exactly these GPU reports under REPORTDATA[0:32]) verifies under the recorded key set and passes nv-attest's appraisal and the rule for the GPUs' architecture with the row's ``gpu_count`` (``nras.appraise``: HOPPER sets ``ppcie-per-gpu``, every GPU Protected-PCIe; BLACKWELL sets ``nvle``, every GPU signing MPT; both exactly that many, distinct device certificates, switch evidence absent; or, for BLACKWELL only, exactly one GPU signing SPT, the one-GPU form, its verdict naming ``nvle`` and the row's count); any other count or mode, any other architecture, or entries naming more than one, fail |
| I8 response | the decrypted reply is a JSON object with ``object`` ``chat.completion`` and ``model`` equal to the comparand the caller takes from the recorded model list (``ModelEntry.id`` or ``.root``) |

Each check is ``pass``, ``fail`` (a decided negative) or ``unproven`` (no decision: no collateral,
no measurement list, no NVIDIA answer or no key set recorded, an NRAS answer other than HTTP 200,
or a verifier that could not judge). GPUs of an architecture without a rule (neither HOPPER nor
BLACKWELL), or entries naming more than one, are refused: I7 fails.
``verify_instance`` computes all of I1-I7 without short-circuiting; its verdict is ``pass`` when
all pass, ``fail`` when any fails, else ``unavailable``. Only ``pass`` admits an instance (fail
closed). Every check is recomputed from recorded bytes, so the offline verifier (R7) reaches the
same results from an export, I7 included (the GPU verdict is not a labelled input).

I3 needs chutes-attest and dcap-qvl, and I7 PyJWT (the ``e2ee`` extra); without them
``check_hardware`` and ``check_gpu`` raise ``chutes_sandboxes.trust.MissingExtra``, an input error,
never a verdict.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from chutes_sandboxes.e2ee import E2EE_EXTRA, E2EEError, load_json
from chutes_sandboxes.e2ee.evidence import (
    AttestedBody,
    Evidence,
    TdxQuote,
    parse_attested_body,
    parse_evidence,
)
from chutes_sandboxes.e2ee.listing import MLKEM768_PUBLIC_KEY_BYTES, Listing, ModelEntry
from chutes_sandboxes.e2ee.measurements import MeasurementList, MeasurementRow
from chutes_sandboxes.e2ee.nonce import NONCE_HEX, key_binding
from chutes_sandboxes.e2ee.nras import GpuAnswer, GpuVerdict, appraise

PASS = "pass"  # noqa: S105 - a check result, not a password
FAIL = "fail"
UNPROVEN = "unproven"
RESULTS = (PASS, FAIL, UNPROVEN)
INSTANCE_CHECKS = ("I1", "I2", "I3", "I4", "I5", "I6", "I7")
VERDICTS = ("pass", "fail", "unavailable")
CHAT_COMPLETION = "chat.completion"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_DETAIL = 2000
# The Chutes GPU types (chutes-api ``api/gpu.py`` ``SUPPORTED_GPUS`` keys, as a measurement row's
# ``expected_gpus`` names them, lower case) of each NVIDIA architecture a GPU evidence entry names
# (its ``arch``). From chutes-api 3b5609f4: compute capability 9.0 for h100, h100_nvl, h100_sxm,
# h800 and h200, 12.0 for 5090; h20 (Hopper) and b200, b300 and pro_6000 (Blackwell) carry no
# compute capability there and are placed by NVIDIA's product line. Production evidence names
# HOPPER for the H200s and BLACKWELL for the B300s. An architecture missing here has no GPU rule
# (``nras.GPU_MODE_BY_ARCHITECTURE`` has the same two) and fails I7. The shared module's
# ``ARCHITECTURE_GPUS`` is equal.
ARCHITECTURE_GPUS = {
    "HOPPER": frozenset({"h100", "h100_nvl", "h100_sxm", "h800", "h200", "h20"}),
    "BLACKWELL": frozenset({"b200", "b300", "pro_6000", "5090"}),
}


@dataclass(frozen=True)
class Check:
    """One check: ``id`` (I1-I8), ``result`` (``RESULTS``) and a one-line ``detail``."""

    id: str
    result: str
    detail: str

    def __post_init__(self) -> None:
        if self.result not in RESULTS:
            raise ValueError(f"unknown check result {self.result!r}")


def _passed(id: str, detail: str) -> Check:
    return Check(id, PASS, detail)


def _failed(id: str, detail: str) -> Check:
    return Check(id, FAIL, detail)


def _unproven(id: str, detail: str) -> Check:
    return Check(id, UNPROVEN, detail)


# ------------------------------------------------------------------------------------ I1-I8


def check_listing(
    model: ModelEntry,
    listing: Listing,
    instance_id: str,
    evidence: Evidence | None,
    *,
    chute_id_asked: str | None = None,
) -> Check:
    """I1 (module docstring). ``chute_id_asked``: for evidence from the chute-wide route, the
    chute the request named (``ChuteEvidence.chute_id``); None for the per-instance route."""
    if model.chute_id is None:
        return _failed("I1", f"the model list names no chute for {model.id[:200]!r}")
    if listing.chute_id != model.chute_id:
        return _failed(
            "I1",
            f"the listing is for chute {listing.chute_id}, not the model's chute {model.chute_id}",
        )
    listed = listing.instance(instance_id)
    if listed is None:
        return _failed("I1", f"instance {instance_id} is not in the recorded listing")
    if len(listed.public_key) != MLKEM768_PUBLIC_KEY_BYTES:  # pragma: no cover - parse refuses
        return _failed("I1", "the listed key is not an ML-KEM-768 public key")
    if evidence is not None and evidence.instance_id not in (None, instance_id):
        return _failed(
            "I1", f"the evidence names instance {evidence.instance_id}, not {instance_id}"
        )
    route = ""
    if chute_id_asked is not None:
        if chute_id_asked != model.chute_id:
            return _failed(
                "I1",
                f"the chute evidence was asked for chute {chute_id_asked}, not the model's chute "
                f"{model.chute_id}",
            )
        if evidence is not None and evidence.instance_id != instance_id:
            return _failed("I1", "the chute evidence's entry does not name the instance")
        route = "; its evidence is the entry naming it in the model's chute's evidence"
    return _passed(
        "I1",
        f"instance {instance_id} and its key (sha256 {listed.e2e_pubkey_sha256[:16]}...) are in "
        f"the listing for chute {model.chute_id}, the model's{route}",
    )


def check_nonce(requested: str, expected: str) -> Check:
    """I2 (module docstring)."""
    if not isinstance(expected, str) or not NONCE_HEX.fullmatch(expected):
        return _failed("I2", "the expected nonce is not 64 lowercase hex characters")
    if requested != expected:
        return _failed("I2", "the evidence was requested with another nonce than the expected one")
    return _passed("I2", f"the evidence was requested with the expected nonce {expected[:16]}...")


class QuoteUnverifiable(Exception):
    """The quote verifier could not judge (no usable collateral, stale collateral, no verifier):
    I3 is ``unproven``."""


class QuoteRejected(Exception):
    """The quote verifier refused the quote (Intel's signature chain, its structure): I3 fails."""


# ``verify(raw, collateral, *, now) -> verdict``: raises ``QuoteUnverifiable`` or
# ``QuoteRejected``; the verdict has chutes-attest ``TdxVerdict``'s ``status``, ``passed`` and
# ``checks`` (each with ``name``, ``passed`` and ``detail``).
QuoteVerifier = Callable[..., Any]


def offline_quote_verifier() -> QuoteVerifier:
    """chutes-attest's ``verify_tdx_quote_offline`` (Intel DCAP over dcap-qvl 0.5.3, the pinned
    Intel root, the shared TDX policy), with its two outcomes raised as ``QuoteUnverifiable`` and
    ``QuoteRejected``. Before it, the collateral's TCB Info and QE Identity must each come with
    Intel's TCB signing certificate, issued by that root (``trust.tdx.collateral_signers``, which
    says why dcap-qvl's own check does not suffice): collateral under another signer is
    ``QuoteRejected``. Raises ``chutes_sandboxes.trust.MissingExtra`` without the extra."""
    from chutes_sandboxes.trust import MissingExtra, tdx

    try:
        from chutes_attest import offline, tdx_verify
    except ImportError as exc:
        raise MissingExtra(
            f"I3 needs chutes-attest's offline entry and dcap-qvl (install {E2EE_EXTRA} with the "
            f"chutes-attest wheel; {type(exc).__name__}: {exc})"
        ) from None
    try:
        tdx_verify._library()
    except tdx_verify.VerifierUnavailable as exc:
        raise MissingExtra(f"I3 needs dcap-qvl 0.5.3 (install {E2EE_EXTRA}): {exc}") from None

    def verify(raw: bytes, collateral: Any, *, now: dt.datetime) -> Any:
        document = tdx.collateral_document(collateral)
        if document is None:
            raise QuoteUnverifiable(
                "the stored DCAP collateral is not dcap-qvl's collateral document"
            )
        refused = tdx.collateral_signers(document)
        if refused is not None:
            raise QuoteRejected(f"the stored DCAP collateral is not Intel's: {refused}")
        try:
            return offline.verify_tdx_quote_offline(raw, document, now=now)
        except tdx_verify.VerifierUnavailable as exc:
            raise QuoteUnverifiable(str(exc)) from None
        except tdx_verify.TdxQuoteRejected as exc:
            raise QuoteRejected(str(exc)) from None

    return verify


def check_hardware(
    quote: TdxQuote,
    collateral: Any,
    *,
    at: dt.datetime,
    verify_quote: QuoteVerifier | None = None,
) -> tuple[Check, str | None]:
    """I3 (module docstring): the check and the TCB status Intel's verifier reported (None when
    it gave none). ``collateral`` is dcap-qvl's collateral JSON (a mapping, text or bytes) or
    None; ``at`` the evidence instant (timezone-aware). ``verify_quote`` defaults to
    ``offline_quote_verifier()``."""
    if at.tzinfo is None:
        raise ValueError("the evidence instant must be timezone-aware")
    if quote.debug:
        return _failed("I3", "the TD's attributes have DEBUG set"), None
    if collateral is None:
        return _unproven("I3", "no DCAP collateral is stored for this quote"), None
    verifier = verify_quote or offline_quote_verifier()
    when = at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        verdict = verifier(quote.raw, collateral, now=at)
    except QuoteUnverifiable as exc:
        return _unproven("I3", f"Intel DCAP could not judge the quote at {when}: {exc}"), None
    except QuoteRejected as exc:
        return _failed("I3", f"Intel DCAP refuses the quote: {exc}"), None
    status = verdict.status
    if not verdict.passed:
        bad = "; ".join(f"{c.name} ({c.detail})" for c in verdict.checks if not c.passed)
        return _failed("I3", f"the TDX policy refuses the quote: {bad}"), status
    return (
        _passed(
            "I3",
            f"Intel DCAP verifies the TDX quote v{quote.version} over the stored collateral at "
            f"{when} (pinned Intel root); TCB status {status}; DEBUG clear",
        ),
        status,
    )


def _text(value: Any) -> str | None:
    return value[:64] if isinstance(value, str) else None


def collateral_dates(collateral: Any) -> dict[str, Any] | None:
    """What an evidence outcome records of the DCAP collateral I3 used: the TCB
    Info's and the QE Identity's ``issueDate``, ``nextUpdate`` and ``tcbEvaluationDataNumber``,
    read from dcap-qvl's collateral JSON (its ``tcb_info`` and ``qe_identity`` texts). None when
    there is no collateral or it is not that JSON; a missing field is None."""
    try:
        if isinstance(collateral, (bytes, bytearray)):
            collateral = json.loads(bytes(collateral).decode("utf-8"))
        elif isinstance(collateral, str):
            collateral = json.loads(collateral)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(collateral, Mapping):
        return None
    out: dict[str, Any] = {}
    for name in ("tcb_info", "qe_identity"):
        text = collateral.get(name)
        try:
            document = json.loads(text) if isinstance(text, str) else None
        except (ValueError, RecursionError):
            document = None
        if not isinstance(document, dict):
            return None
        number = document.get("tcbEvaluationDataNumber")
        out[name] = {
            "issue_date": _text(document.get("issueDate")),
            "next_update": _text(document.get("nextUpdate")),
            "evaluation_data_number": number if type(number) is int else None,
        }
    return out


def check_key_binding(quote: TdxQuote, nonce: str, e2e_pubkey_b64: str) -> Check:
    """I4 (module docstring)."""
    expected = key_binding(nonce, e2e_pubkey_b64)
    if quote.report_data[:32] != expected:
        return _failed(
            "I4",
            f"REPORTDATA[0:32] {quote.report_data[:8].hex()}... is not sha256(nonce + "
            f"e2e_pubkey) {expected[:8].hex()}...",
        )
    return _passed("I4", "REPORTDATA[0:32] binds the expected nonce and the listed key")


def _spki_sha256(certificate: bytes) -> tuple[bytes, Any]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_der_x509_certificate(certificate)
    key = cert.public_key()
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).digest(), key


def check_responder(
    evidence: Evidence,
    attested: AttestedBody | None,
    attested_error: str | None,
    expected_nonce: str,
) -> Check:
    """I5 (module docstring). ``attested`` is ``parse_attested_body(evidence.attested_body)``, or
    None with ``attested_error`` saying why."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    try:
        digest, key = _spki_sha256(evidence.certificate)
    except ValueError as exc:
        return _failed("I5", f"the evidence certificate is not a DER certificate: {str(exc)[:200]}")
    if evidence.quote.report_data[32:] != digest:
        return _failed("I5", "REPORTDATA[32:64] is not the sha256 of the certificate's public key")
    if evidence.signature is None or evidence.attested_body is None:
        return _failed("I5", "the evidence carries no key-possession signature (attested_body)")
    if not isinstance(key, rsa.RSAPublicKey):
        return _failed("I5", f"the certificate's key is {type(key).__name__}, not RSA")
    try:
        key.verify(evidence.signature, evidence.attested_body, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return _failed(
            "I5", "the signature over attested_body does not verify with the certificate"
        )
    if attested is None:
        return _failed("I5", f"the signed attested body is refused: {attested_error}")
    if attested.nonce != expected_nonce:
        named = "names no nonce" if attested.nonce is None else "names another nonce"
        return _failed("I5", f"the signed attested body {named}")
    if attested.quote != evidence.quote.raw:
        return _failed("I5", "the signed attested body carries another quote")
    if attested.gpu_evidence != list(evidence.gpu_evidence):
        return _failed("I5", "the signed attested body carries other GPU evidence")
    return _passed(
        "I5",
        "REPORTDATA[32:64] binds the certificate's RSA key, whose signature covers an attested "
        f"body naming the expected nonce, with the same quote (as {attested.quote_field}) and GPU "
        "evidence",
    )


def check_measurement(
    quote: TdxQuote, measurements: MeasurementList | None
) -> tuple[Check, MeasurementRow | None]:
    """I6 (module docstring): the check and the first matching row."""
    if measurements is None:
        return _unproven("I6", "no measurement list is recorded for this run"), None
    rows = measurements.matches(quote)
    if not rows:
        return (
            _failed(
                "I6",
                f"MRTD {quote.mrtd[:16]}... and RTMR0-3 match no row of the recorded list "
                f"(sha256 {measurements.sha256[:16]}..., {len(measurements.rows)} rows, via "
                f"{measurements.via})",
            ),
            None,
        )
    row = rows[0]
    return (
        _passed(
            "I6",
            f"MRTD and RTMR0-3 equal row {row.name!r} version {row.version!r} of the recorded list "
            f"(sha256 {measurements.sha256[:16]}..., via {measurements.via})",
        ),
        row,
    )


def gpu_report_sha256s(evidence: Evidence) -> list[str] | None:
    """The sha256 of each GPU entry's decoded report (its ``evidence``), in order; None when an
    entry carries no base64 report."""
    out = []
    for entry in evidence.gpu_evidence:
        report = entry.get("evidence")
        if not isinstance(report, str):
            return None
        try:
            out.append(hashlib.sha256(base64.b64decode(report, validate=True)).hexdigest())
        except (binascii.Error, ValueError):
            return None
    return out


def check_gpu(
    evidence: Evidence,
    row: MeasurementRow | None,
    answer: GpuAnswer | None,
    *,
    policy: Any = None,
) -> tuple[Check, GpuVerdict | None]:
    """I7 (module docstring): the check and ``nras.appraise``'s verdict (None when no appraisal
    was asked for). ``answer`` is the instance's ``gpu_verdict`` call and the run's key set as
    recorded; ``policy`` defaults to the packaged appraisal policy (tests pass one with a test
    anchor). ``nras.appraise`` takes the row's ``gpu_count`` as the expected count for every rule:
    a Blackwell instance passes with exactly that many GPUs signing MPT, or with exactly one GPU
    signing SPT (the one-GPU form, client 0.5.2: a pod on 1 of its TDX VM's GPUs, whose other GPUs
    and other chutes' pods are not checked); the verdict names ``nvle`` and the row's count either
    way."""
    count = len(evidence.gpu_evidence)
    if row is None:
        return _unproven("I7", "no measurement row matched (I6), so no GPU rule to apply"), None
    if count == 0:
        return _failed("I7", "the evidence carries no GPU: a TEE model runs on GPUs"), None
    if count > row.gpu_count:
        return (
            _failed("I7", f"the evidence has {count} GPUs; row {row.name!r} has {row.gpu_count}"),
            None,
        )
    expected = {gpu.lower() for gpu in row.expected_gpus}
    for index, entry in enumerate(evidence.gpu_evidence):
        architecture = entry.get("arch")
        if not isinstance(architecture, str):
            return _failed("I7", f"GPU {index} names no architecture"), None
        family = ARCHITECTURE_GPUS.get(architecture.upper())
        if family is None:
            return (
                _failed(
                    "I7",
                    f"GPU {index}'s architecture {architecture[:40]!r} has no GPU rule (HOPPER: "
                    "ppcie-per-gpu, BLACKWELL: nvle)",
                ),
                None,
            )
        if not family & expected:
            return (
                _failed(
                    "I7",
                    f"GPU {index} is {architecture[:40]!r}, none of the GPU types "
                    f"{sorted(expected)} of row {row.name!r}",
                ),
                None,
            )
    if len({entry.get("arch") for entry in evidence.gpu_evidence}) != 1:
        return (
            _failed("I7", "the GPU entries name more than one architecture: a mix has no GPU rule"),
            None,
        )
    if gpu_report_sha256s(evidence) is None:
        return _failed("I7", "a GPU entry carries no base64 report"), None
    if answer is None:
        return _unproven("I7", f"{count} GPUs and no NVIDIA answer recorded for them"), None
    verdict = appraise(
        evidence.gpu_evidence,
        evidence.quote.report_data[:32].hex(),
        answer,
        expected_gpu_count=row.gpu_count,
        policy=policy,
    )
    said = f"{verdict.label}: {verdict.detail[:900]}"
    if verdict.result == "pass":
        return (
            _passed("I7", f"{count} GPUs (row {row.name!r} has {row.gpu_count}); {said}"),
            verdict,
        )
    if verdict.result == "fail":
        return _failed("I7", said), verdict
    return _unproven("I7", said), verdict


def check_response(body: bytes, model: str) -> tuple[Check, str | None]:
    """I8 (module docstring): the check and the reply's ``model`` (None when it names none).
    ``model`` is the comparand from the run's recorded model list (``ModelEntry.id`` or
    ``.root``, whichever replies name), never a value from elsewhere."""
    try:
        value = load_json(body, "the decrypted reply", MAX_RESPONSE_BYTES, E2EEError)
    except E2EEError as exc:
        return _failed("I8", str(exc)), None
    if not isinstance(value, dict):
        return _failed("I8", "the decrypted reply is not a JSON object"), None
    named = value.get("model")
    response_model = named if isinstance(named, str) else None
    if value.get("object") != CHAT_COMPLETION:
        return _failed("I8", f"the decrypted reply is not a {CHAT_COMPLETION}"), response_model
    if response_model != model:
        shown = repr(response_model[:200]) if response_model is not None else "no model"
        return _failed("I8", f"the reply names {shown}, not the run's model"), response_model
    return _passed("I8", f"a {CHAT_COMPLETION} naming the run's model"), response_model


# ------------------------------------------------------------------------------- the verdict


@dataclass(frozen=True)
class InstanceVerdict:
    """I1-I7 for one instance of a run, and what its evidence outcome records."""

    instance_id: str
    verdict: str
    checks: dict[str, Check]
    quote_sha256: str | None
    tcb_status: str | None
    measurement: dict[str, Any] | None
    gpu_count: int | None
    detail: str
    collateral: dict[str, Any] | None = field(default=None)
    gpu: GpuVerdict | None = field(default=None)

    @property
    def admitted(self) -> bool:
        return self.verdict == "pass"

    def outcome(self) -> dict[str, Any]:
        """The evidence outcome's ``e2ee`` fields, without the call ids and digests the caller
        adds (the shared module's ``INSTANCE_VERDICT_KEYS``: ``listing_call_id``,
        ``collateral_call_ids``, ``collateral_sha256``, ``measurements_call_id``, ``gpu_call_id``,
        ``gpu_keys_call_id``). ``gpu`` is the GPU appraisal's ``GPU_VERDICT_KEYS`` form."""
        return {
            "verdict": self.verdict,
            "checks": {id: self.checks[id].result for id in INSTANCE_CHECKS},
            "quote_sha256": self.quote_sha256,
            "tcb_status": self.tcb_status,
            "collateral": self.collateral,
            "measurement": self.measurement,
            "gpu_count": self.gpu_count,
            "gpu": self.gpu.record() if self.gpu is not None else None,
            "detail": self.detail,
        }


def _verdict(checks: dict[str, Check]) -> tuple[str, str]:
    failing = [c for c in checks.values() if c.result == FAIL]
    open_ = [c for c in checks.values() if c.result == UNPROVEN]
    if failing:
        verdict, named = "fail", failing
    elif open_:
        verdict, named = "unavailable", open_
    else:
        return "pass", "I1-I7 pass"
    detail = "; ".join(f"{c.id}: {c.detail}" for c in named)
    return verdict, detail[:MAX_DETAIL]


def verify_instance(
    *,
    model: ModelEntry,
    listing: Listing,
    instance_id: str,
    evidence_body: bytes | None = None,
    evidence: Evidence | None = None,
    chute_id_asked: str | None = None,
    requested_nonce: str,
    expected_nonce: str,
    collateral: Any,
    measurements: MeasurementList | None,
    gpu: GpuAnswer | None,
    at: dt.datetime,
    verify_quote: QuoteVerifier | None = None,
    nvidia_policy: Any = None,
) -> InstanceVerdict:
    """I1-I7 for ``instance_id`` (module docstring). The evidence is either ``evidence_body``,
    the per-instance answer's exact bytes, or ``evidence``, the entry naming the instance in a
    chute-wide answer (``chute_evidence``; ``chute_id_asked`` its ``chute_id``, for I1).
    ``requested_nonce`` is the nonce its request carried; ``expected_nonce`` the one the caller
    derived or drew; ``at`` the evidence instant; ``gpu`` the instance's ``gpu_verdict`` call and
    the run's key set (``nras.GpuAnswer``); ``nvidia_policy`` the GPU appraisal policy (default:
    the packaged one)."""
    if (evidence_body is None) == (evidence is None):
        raise ValueError("verify_instance takes evidence_body or evidence, exactly one")
    if evidence is not None and chute_id_asked is None:
        raise ValueError("an entry of a chute-wide answer needs chute_id_asked (I1)")
    checks: dict[str, Check] = {}
    listed = listing.instance(instance_id)
    refused = ""
    if evidence_body is not None:
        try:
            evidence = parse_evidence(evidence_body)
        except E2EEError as exc:
            evidence, refused = None, f"the evidence document is refused: {exc}"
    checks["I1"] = check_listing(
        model, listing, instance_id, evidence, chute_id_asked=chute_id_asked
    )
    if evidence is None:
        for id in INSTANCE_CHECKS[1:]:
            checks[id] = _failed(id, refused)
        verdict, detail = _verdict(checks)
        return InstanceVerdict(instance_id, verdict, checks, None, None, None, None, detail)
    attested: AttestedBody | None = None
    attested_error: str | None = None
    if evidence.attested_body is not None:
        try:
            attested = parse_attested_body(evidence.attested_body)
        except E2EEError as exc:
            attested_error = str(exc)
    checks["I2"] = check_nonce(requested_nonce, expected_nonce)
    checks["I3"], tcb_status = check_hardware(
        evidence.quote, collateral, at=at, verify_quote=verify_quote
    )
    if listed is None:
        checks["I4"] = _failed("I4", "no listed key to bind (I1)")
    else:
        checks["I4"] = check_key_binding(evidence.quote, expected_nonce, listed.e2e_pubkey)
    checks["I5"] = check_responder(evidence, attested, attested_error, expected_nonce)
    checks["I6"], row = check_measurement(evidence.quote, measurements)
    checks["I7"], gpu_verdict = check_gpu(evidence, row, gpu, policy=nvidia_policy)
    verdict, detail = _verdict(checks)
    if verdict == "pass" and gpu_verdict is not None and gpu_verdict.shared_vm:
        # The recorded detail names the shared VM of a passed one-GPU form;
        # the mode stays nvle.
        detail = f"{detail}; I7 {gpu_verdict.mode}, {gpu_verdict.shared_vm} (SPT)"
    return InstanceVerdict(
        instance_id=instance_id,
        verdict=verdict,
        checks=checks,
        quote_sha256=evidence.quote.sha256,
        tcb_status=tcb_status,
        measurement=row.identity() if row is not None else None,
        gpu_count=len(evidence.gpu_evidence),
        detail=detail,
        collateral=collateral_dates(collateral),
        gpu=gpu_verdict,
    )
