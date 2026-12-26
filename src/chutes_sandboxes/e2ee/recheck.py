"""R7: a hosted run's attested model calls, re-checked offline from its export (fail closed,
against Chutes' live measurement list as recorded, the evidence the runner VM fetched itself,
NVIDIA's per-GPU verdict for Hopper and the policy's Blackwell mode).

A Chutes TEE model run's runner VM checked every instance before it encrypted a byte to its key
(I1-I7), checked every decrypted reply (I8), and recorded every byte it checked as a stored body
of a signed ``model_call`` record. ``recheck_run`` recomputes those checks from the verified
runner records and the export's bodies, with this package's own code and no network:

- **the model list** (the run's completed ``models`` call): the model's ``chute_id`` and whether it
  is a Chutes TEE model (``listing.attestation_required``);
- **the measurement list as recorded**: the one ``measurements`` call ``run_limits``
  ``model_attestation`` names (a run-level GET of ``sandbox_session.MEASUREMENTS_URL`` whose answer
  has the digest and size ``run_limits`` names), parsed with Chutes' row shape;
- **for every instance the runner passed**, from its evidence outcome's verdict: I1 (the
  listing the verdict names), I2 (the evidence call's fixed URL, and its nonce derived from the
  runner session and the chute, or the instance), **I3** (Intel DCAP over the collateral
  document rebuilt from the recorded Intel PCS bodies with their issuer chains,
  ``collateral.assemble``, at the recorded time of the verdict, by chutes-attest's offline
  verifier under the shared TDX policy), I4, I5 (the key hash and the signature over the attested
  body), I6 (against the recorded list) and **I7** (nv-attest's whole appraisal of NVIDIA's
  recorded answer under the recorded key set at the recorded time of the answer, and the rule
  for the GPUs' architecture, ``ppcie-per-gpu`` for Hopper or ``nvle`` for Blackwell, with the
  matched row's GPU count: ``nras.appraise``; for Blackwell the row's count signing MPT, or from
  client 0.5.2 exactly one GPU signing SPT, the one-GPU form, its verdict naming ``nvle`` and the
  row's count, which client 0.5.1 refuses: a pod on 1 of its TDX VM's GPUs, whose other GPUs and
  other chutes' pods are not checked, named "shared VM: 1 of N GPUs attested"), all with
  ``checks.verify_instance``; then the verdict's recorded fields against the recomputation (the
  key, quote, TCB status, collateral dates and document digest, measurement row, GPU count and
  GPU verdict);
- **for every chat call**: end-to-end encrypted at Chutes' invoke URL to the model's chute, to an
  instance the runner passed before the call, under that instance's key; a completed one decrypted
  to a stored reply that passes I8 (a ``chat.completion`` naming the model list's ``id``). In a
  QA run a decrypted reply the export withholds by rule (``replies_visible`` ``none``
  or ``owner``: ``qa.recheck.withheld_by_rule``) is ``withheld``: every other check of the call
  runs, I8 cannot, and the reason counts those calls; R7 does not fail or pass them.

The result is ``pass``, ``fail`` (a decided negative: a check or a recorded field that does not
recompute, a plaintext chat call, a call to an instance not passed), ``unverifiable`` (a body the
export does not carry, collateral Intel's verifier cannot judge at that time) or
``not_applicable`` (not a Chutes TEE model run, or one that made no model call). J13, the shared
evaluator's rule, re-reads the same records; R7 adds I3, the whole GPU appraisal and the
recomputation with this package's checks.

``online_measurements`` and ``online_gpu`` compare the recorded evidence with today's list and
today's NRAS answer (the verifier's ``--online-measurements`` and ``--online-gpu``): the caller
fetches the bytes. Their results are reported as checks against today's state, never as proof for
the run's time, and never change R7.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.e2ee import E2EEError, checks, nonce, nras
from chutes_sandboxes.e2ee.chute_evidence import ChuteEvidenceError, parse_chute_evidence
from chutes_sandboxes.e2ee.collateral import CollateralError, assemble
from chutes_sandboxes.e2ee.evidence import BOUND_FORM, Evidence, EvidenceError, parse_evidence
from chutes_sandboxes.e2ee.listing import (
    Listing,
    ListingError,
    ModelEntry,
    attestation_required,
    model_entry,
    parse_listing,
)
from chutes_sandboxes.e2ee.measurements import (
    MeasurementList,
    MeasurementListError,
    MeasurementRow,
    parse_measurements,
)

PASS, FAIL, UNPROVEN = checks.PASS, checks.FAIL, checks.UNPROVEN
WITHHELD = "withheld"  # a chat call whose decrypted reply a QA export withholds by rule
RESULTS = ("pass", "fail", "unverifiable", "not_applicable")
WALL_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
MAX_DETAIL = 600
# The recorded verdict's fields the recomputation must give (``INSTANCE_VERDICT_KEYS``).
COMPARED = ("e2e_pubkey_sha256", "quote_sha256", "tcb_status", "collateral", "measurement")
# The GPU verdict's fields compared; the policy is the verifier's own (a different one is named).
GPU_COMPARED = tuple(k for k in ss.GPU_VERDICT_KEYS if k != "policy_sha256")

Body = Callable[[str], bytes | None]
Withheld = Callable[[Any], bool]  # whether a reply's sha256 is withheld by rule from the export


def wall_time(record: Mapping[str, Any]) -> dt.datetime:
    """A record's ``wall_time`` as an aware datetime (the records' one format)."""
    return dt.datetime.strptime(str(record["wall_time"]), WALL_FORMAT).replace(tzinfo=dt.UTC)


def _short(text: str, limit: int = MAX_DETAIL) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


class _Calls:
    """The runner's ``model_call`` records by call id: the first accept and the runner's
    outcome. A QA run's judge calls (shared module revision 5: purpose ``judge``, or a ``models`` or
    attestation call with ``model_role`` ``judge``; ``sandbox_session.judge_call``) are not the
    run model's: R7 leaves them out, as J13 does (the judge's attestation is not rechecked here)."""

    def __init__(self, records: Sequence[Mapping[str, Any]]) -> None:
        self.records = list(records)
        self.accepts: dict[str, Mapping[str, Any]] = {}
        self.outcomes: dict[str, Mapping[str, Any]] = {}
        judged: set[str] = set()
        for record in self.records:
            if record.get("op") != "model_call":
                continue
            data = record.get("data") or {}
            call_id = data.get("call_id")
            if not isinstance(call_id, str):
                continue
            if record.get("stage") == "accept" and record.get("observer") == "runner":
                if ss.judge_call(data):
                    judged.add(call_id)
                    continue
                self.accepts.setdefault(call_id, record)
            elif (
                record.get("stage") == "outcome"
                and record.get("observer") == "runner"
                and call_id not in judged
            ):
                self.outcomes.setdefault(call_id, record)

    def of(self, purpose: str) -> list[Mapping[str, Any]]:
        return sorted(
            (a for a in self.accepts.values() if a["data"].get("purpose") == purpose),
            key=lambda a: a["seq"],
        )

    def completed(
        self, call_id: Any, purpose: str, *, before: int | None = None
    ) -> tuple[Mapping[str, Any], Mapping[str, Any]] | None:
        """``(accept, outcome)`` of a completed call of ``purpose`` answered HTTP 200 (before seq
        ``before`` when given), else None."""
        accept = self.accepts.get(call_id) if isinstance(call_id, str) else None
        outcome = self.outcomes.get(call_id) if accept is not None else None
        if accept is None or outcome is None or accept["data"].get("purpose") != purpose:
            return None
        data = outcome["data"]
        if (
            data.get("status") != "completed"
            or data.get("http_status") != 200
            or not isinstance(data.get("response_sha256"), str)
            or (before is not None and outcome["seq"] >= before)
        ):
            return None
        return accept, outcome

    def trial_opened(self) -> bool:
        return any(
            r.get("observer") == "runner" and r.get("op") == "trial_open" for r in self.records
        )

    def first_event(self, op: str) -> Mapping[str, Any] | None:
        for record in self.records:
            if record.get("observer") == "runner" and record.get("op") == op:
                return record
        return None


@dataclass
class InstanceRecheck:
    """One instance the runner passed, re-checked: ``checks`` ``{I1..I7: (result, detail)}``,
    ``result`` (``pass``, ``fail`` or ``unproven``), what the recomputation found (TCB status,
    measurement row, GPU count and verdict, collateral digest and dates) and ``mismatches``
    (recorded fields that do not recompute). The GPU exchange (request, evidence, nonce, row
    count) is kept for ``online_gpu``; the matched row for ``online_measurements``;
    ``gpu_page_text`` the page sentence of the GPU rule the recomputation applied
    (``nras.GpuVerdict.page_text``: the one-GPU form's for one Blackwell GPU signing SPT that
    passed) and ``gpu_shared_vm`` the shared VM a passed one-GPU form names
    (``nras.GpuVerdict.shared_vm``)."""

    instance_id: str
    evidence_call_id: str
    seq: int
    e2e_pubkey_sha256: Any
    at: dt.datetime | None = None
    checks: dict[str, tuple[str, str]] = field(default_factory=dict)
    mismatches: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    result: str = UNPROVEN
    tcb_status: str | None = None
    collateral_sha256: str | None = None
    collateral: dict[str, Any] | None = None
    measurement: dict[str, Any] | None = None
    row: MeasurementRow | None = None
    gpu_count: int | None = None
    gpu: dict[str, Any] | None = None
    gpu_detail: str | None = None
    gpu_page_text: str | None = None
    gpu_shared_vm: str | None = None
    gpu_request: bytes | None = None
    gpu_evidence: tuple[Mapping[str, Any], ...] = ()
    gpu_nonce: str | None = None

    def failing(self) -> list[str]:
        return [f"{n}: {d}" for n, (r, d) in self.checks.items() if r == FAIL] + list(
            self.mismatches
        )

    def unproven(self) -> list[str]:
        return [f"{n}: {d}" for n, (r, d) in self.checks.items() if r == UNPROVEN]

    def to_json(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "evidence_call_id": self.evidence_call_id,
            "result": self.result,
            "checks": {n: {"result": r, "detail": d} for n, (r, d) in self.checks.items()},
            "mismatches": list(self.mismatches),
            "notes": list(self.notes),
            "at": self.at.strftime("%Y-%m-%dT%H:%M:%SZ") if self.at else None,
            "tcb_status": self.tcb_status,
            "collateral_sha256": self.collateral_sha256,
            "collateral": self.collateral,
            "measurement": self.measurement,
            "gpu_count": self.gpu_count,
            "gpu": self.gpu,
        }


@dataclass
class ChatRecheck:
    """One chat call: its trial, the instance and evidence call it names, its status, and the
    re-check's ``result`` (``pass``, ``fail``, ``unproven`` or, in a QA export, ``withheld``) with
    why."""

    call_id: str
    trial_id: Any
    seq: int
    instance_id: Any
    status: Any
    result: str
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "trial_id": self.trial_id,
            "instance_id": self.instance_id,
            "status": self.status,
            "result": self.result,
            "detail": self.detail,
        }


@dataclass
class Recheck:
    """R7 over one run (module docstring)."""

    result: str
    reason: str
    model: Any = None
    chute_id: str | None = None
    required: bool | None = None
    measurements: dict[str, Any] | None = None
    instances: list[InstanceRecheck] = field(default_factory=list)
    chats: list[ChatRecheck] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)

    @property
    def applies(self) -> bool:
        return self.result != "not_applicable"

    def failing(self) -> list[str]:
        out = [text for result, text in self.problems if result == FAIL]
        for item in self.instances:
            out += [f"instance {item.instance_id}: {line}" for line in item.failing()]
        out += [f"chat call {c.call_id}: {c.detail}" for c in self.chats if c.result == FAIL]
        return out

    def unproven(self) -> list[str]:
        out = [text for result, text in self.problems if result == UNPROVEN]
        for item in self.instances:
            out += [f"instance {item.instance_id}: {line}" for line in item.unproven()]
        out += [f"chat call {c.call_id}: {c.detail}" for c in self.chats if c.result == UNPROVEN]
        return out

    def withheld(self) -> list[str]:
        """The chat calls whose decrypted reply the QA export withholds by rule."""
        return [str(c.call_id) for c in self.chats if c.result == WITHHELD]

    def to_json(self) -> dict[str, Any]:
        return {
            "result": self.result,
            "reason": self.reason,
            "model": self.model,
            "chute_id": self.chute_id,
            "required": self.required,
            "measurements": self.measurements,
            "instances": [item.to_json() for item in self.instances],
            "chats": [item.to_json() for item in self.chats],
            "failing": self.failing(),
            "unproven": self.unproven(),
        }


def _not_applicable(reason: str, **fields: Any) -> Recheck:
    return Recheck(result="not_applicable", reason=reason, **fields)


def recheck_run(
    records: Sequence[Mapping[str, Any]],
    body: Body,
    *,
    model: Mapping[str, Any] | None,
    session_sha256: str | None,
    verify_quote: checks.QuoteVerifier | None = None,
    nvidia_policy: Any = None,
    withheld: Withheld | None = None,
) -> Recheck:
    """R7 over the verified runner ``records`` of a run whose spec names ``model`` (module
    docstring). ``body(sha256)`` gives a stored body's bytes (None when the export does not carry
    it); ``session_sha256`` is the runner session's (the evidence nonce's input). ``verify_quote``
    defaults to chutes-attest's offline DCAP verifier (I3) and ``nvidia_policy`` to the packaged
    GPU appraisal policy (I7); both need the ``verify`` extra (``trust.MissingExtra``).
    ``withheld(sha256)`` (a QA run's export) says a decrypted reply is withheld by rule."""
    if not isinstance(model, Mapping):
        return _not_applicable("the run names no model (an oracle run): it made no model call")
    provider, name = model.get("provider"), model.get("model")
    if provider != "chutes":
        return _not_applicable(
            f"the run's model is an {provider} model: its calls are not attested", model=name
        )
    calls = _Calls(records)
    chats = calls.of("chat")
    lookup = next(
        (
            pair
            for pair in (
                calls.completed(a["data"]["call_id"], "models")
                for a in calls.of("models")
                if a["data"].get("trial_id") is None
            )
            if pair is not None
        ),
        None,
    )
    progressed = bool(chats) or calls.trial_opened()
    if lookup is None:
        if progressed:
            return Recheck(
                "fail",
                "no completed models call records whether the model needs attestation",
                model=name,
            )
        return _not_applicable("the run made no model call (no models answer is recorded)")
    listed = body(lookup[1]["data"]["response_sha256"])
    if listed is None:
        return Recheck(
            "unverifiable", "the models answer's bytes are not in the export", model=name
        )
    try:
        entry = model_entry(listed, str(name))
        required = attestation_required(entry)
    except ListingError as exc:
        if progressed:
            return Recheck(
                "fail", f"the recorded model list does not decide the model: {exc}", model=name
            )
        return _not_applicable(f"the run made no model call ({exc})", model=name)
    if not required:
        stray = [
            a
            for a in calls.accepts.values()
            if "e2ee" in a["data"] or a["data"].get("purpose") in ss.ATTESTATION_PURPOSES
        ]
        if stray:
            return Recheck(
                "fail",
                "attestation or end-to-end encrypted calls for a model the recorded list does "
                "not mark TEE",
                model=name,
                chute_id=entry.chute_id,
                required=False,
            )
        return _not_applicable(
            "a Chutes model the recorded model list does not mark TEE: its calls are not attested",
            model=name,
            chute_id=entry.chute_id,
            required=False,
        )
    return _required(
        calls,
        body,
        entry,
        session_sha256,
        verify_quote=verify_quote,
        nvidia_policy=nvidia_policy,
        withheld=withheld,
    )


def _measurements(
    calls: _Calls, body: Body, out: Recheck
) -> tuple[MeasurementList | None, str | None]:
    """The run's one recorded list: ``(list, its call id)``; problems go to ``out``."""
    limits = calls.first_event("run_limits")
    attestation = (limits["data"].get("model_attestation") if limits else None) or None
    if limits is None or not isinstance(attestation, Mapping):
        out.problems.append(
            (FAIL, "run_limits names no model attestation for a model that needs it")
        )
        return None, None
    call_id = attestation.get("measurements_call_id")
    pair = calls.completed(call_id, "measurements")
    if pair is None:
        out.problems.append(
            (FAIL, "run_limits names no completed measurements call (no list was recorded)")
        )
        return None, None
    accept, answer = pair
    done = [
        a for a in calls.of("measurements") if calls.completed(a["data"]["call_id"], "measurements")
    ]
    if accept["data"].get("url") != ss.MEASUREMENTS_URL or accept["data"].get("trial_id"):
        out.problems.append((FAIL, "the measurements call is not a run-level GET of Chutes' list"))
    if len(done) != 1:
        out.problems.append((FAIL, "the run completed more than one measurements call"))
    data = answer["data"]
    if (data["response_sha256"], data.get("response_bytes")) != (
        attestation.get("measurements_sha256"),
        attestation.get("measurements_bytes"),
    ):
        out.problems.append((FAIL, "run_limits names another list than its call's answer"))
    raw = body(data["response_sha256"])
    out.measurements = {
        "call_id": call_id,
        "url": accept["data"].get("url"),
        "sha256": data["response_sha256"],
        "bytes": data.get("response_bytes"),
        "rows": None,
        "via": "direct",
        "fetched_at": answer.get("wall_time"),
    }
    if raw is None:
        out.problems.append((UNPROVEN, "the measurement list's bytes are not in the export"))
        return None, call_id
    try:
        listing = parse_measurements(raw, via="direct")
    except MeasurementListError as exc:
        out.problems.append((FAIL, f"the recorded measurement list is refused: {exc}"))
        return None, call_id
    out.measurements["rows"] = len(listing.rows)
    return listing, call_id


def _required(
    calls: _Calls,
    body: Body,
    entry: ModelEntry,
    session_sha256: str | None,
    *,
    verify_quote: checks.QuoteVerifier | None,
    nvidia_policy: Any,
    withheld: Withheld | None = None,
) -> Recheck:
    out = Recheck("pass", "", model=entry.id, chute_id=entry.chute_id, required=True)
    chats = calls.of("chat")
    verdicts = []
    for accept in calls.of("evidence"):
        outcome = calls.outcomes.get(accept["data"]["call_id"])
        if outcome is None:
            continue
        form = outcome["data"].get("e2ee") or {}
        for verdict in form.get("instances") or []:
            if isinstance(verdict, Mapping):
                verdicts.append((accept, outcome, verdict))
    passed = [item for item in verdicts if item[2].get("verdict") == "pass"]
    if not chats and not passed:
        return _not_applicable(
            "the run made no model call: no instance passed and no chat call was made (the run "
            "stopped before any model call)",
            model=entry.id,
            chute_id=entry.chute_id,
            required=True,
        )
    measurements, list_call = _measurements(calls, body, out)
    if session_sha256 is None:
        out.problems.append((FAIL, "the runner session gives no evidence nonce"))
    for accept, outcome, verdict in passed:
        out.instances.append(
            _instance(
                calls,
                body,
                entry,
                accept,
                outcome,
                verdict,
                measurements=measurements,
                list_call=list_call,
                session_sha256=session_sha256,
                verify_quote=verify_quote,
                nvidia_policy=nvidia_policy,
            )
        )
    by_key = {(i.evidence_call_id, i.instance_id): i for i in out.instances}
    for accept in chats:
        out.chats.append(_chat(calls, body, entry, accept, by_key, withheld))
    failing, open_ = out.failing(), out.unproven()
    if failing:
        out.result = "fail"
    elif open_:
        out.result = "unverifiable"
    out.reason = _summary(out)
    return out


def _summary(out: Recheck) -> str:
    rows = sorted({repr(i.measurement["name"]) for i in out.instances if i.measurement})
    tcb = sorted({str(i.tcb_status) for i in out.instances if i.tcb_status})
    gpus = sorted({i.gpu_count for i in out.instances if i.gpu_count})
    shared = sorted({i.gpu_shared_vm for i in out.instances if i.gpu_shared_vm})
    completed = sum(1 for c in out.chats if c.status == "completed")
    held = len(out.withheld())
    listed = out.measurements or {}
    parts = [
        f"{len(out.instances)} instance{'' if len(out.instances) == 1 else 's'} the runner VM "
        "passed, re-checked",
        f"{completed} completed encrypted chat call{'' if completed == 1 else 's'}"
        + (
            f" ({held} with a decrypted reply withheld by rule from this QA export: I8 not "
            "re-derived)"
            if held
            else ""
        ),
    ]
    if listed.get("sha256"):
        parts.append(
            f"Chutes' measurement list as fetched for this run (sha256 "
            f"{str(listed['sha256'])[:16]}..., {listed.get('bytes')} bytes)"
        )
    if rows:
        parts.append(f"measurement {', '.join(rows)}")
    if tcb:
        parts.append(f"TCB {', '.join(tcb)}")
    if gpus:
        parts.append(f"NVIDIA's verdict on each of {', '.join(map(str, gpus))} GPUs")
    if shared:
        parts.append(f"{', '.join(shared)} (SPT)")
    return "; ".join(parts)


def _evidence(
    calls: _Calls,
    body: Body,
    accept: Mapping[str, Any],
    outcome: Mapping[str, Any],
    instance_id: str,
) -> tuple[bytes | None, Evidence | None, str | None, tuple[str, str] | None]:
    """``(evidence_body, evidence entry, chute asked, problem)`` of the verdict's evidence call:
    the per-instance answer's bytes, or the chute-wide answer's entry naming the instance."""
    e2ee = accept["data"].get("e2ee") or {}
    raw = body(outcome["data"].get("response_sha256"))
    if raw is None:
        return None, None, None, (UNPROVEN, "the evidence bytes are not in the export")
    if e2ee.get("instance_id") is not None:
        return raw, None, None, None
    chute = e2ee.get("chute_id")
    try:
        answer = parse_chute_evidence(raw, str(chute))
    except ChuteEvidenceError as exc:
        return None, None, None, (FAIL, f"the recorded chute evidence is refused: {exc}")
    found = answer.entry(instance_id)
    if found is None:
        return None, None, None, (FAIL, "the chute evidence has no entry naming the instance")
    return None, found, str(chute), None


def _expected_nonce(e2ee: Mapping[str, Any], session_sha256: str | None) -> str:
    if session_sha256 is None:
        return ""
    try:
        if e2ee.get("instance_id") is None:
            return nonce.chute_evidence_nonce(session_sha256, str(e2ee.get("chute_id")))
        return nonce.evidence_nonce(session_sha256, str(e2ee.get("instance_id")))
    except E2EEError:
        return ""


def _instance(
    calls: _Calls,
    body: Body,
    entry: ModelEntry,
    accept: Mapping[str, Any],
    outcome: Mapping[str, Any],
    verdict: Mapping[str, Any],
    *,
    measurements: MeasurementList | None,
    list_call: str | None,
    session_sha256: str | None,
    verify_quote: checks.QuoteVerifier | None,
    nvidia_policy: Any,
) -> InstanceRecheck:
    instance_id = str(verdict.get("instance_id"))
    data = accept["data"]
    e2ee = data.get("e2ee") or {}
    item = InstanceRecheck(
        instance_id=instance_id,
        evidence_call_id=str(data["call_id"]),
        seq=int(outcome["seq"]),
        e2e_pubkey_sha256=verdict.get("e2e_pubkey_sha256"),
        at=wall_time(outcome),
    )
    structural: dict[str, list[tuple[str, str]]] = {name: [] for name in checks.INSTANCE_CHECKS}
    before = int(outcome["seq"])
    # I1's and I2's record: the evidence call asked the model's chute at its fixed URL.
    if e2ee.get("chute_id") != entry.chute_id:
        structural["I1"].append((FAIL, "the evidence was asked for another chute than the model's"))
    nonce_sent = e2ee.get("nonce")
    if e2ee.get("instance_id") is None:
        url = ss.chute_evidence_url(str(e2ee.get("chute_id")), str(nonce_sent))
    else:
        url = ss.instance_evidence_url(str(e2ee.get("instance_id")), str(nonce_sent))
        if e2ee.get("instance_id") != instance_id:
            structural["I1"].append(
                (FAIL, "the per-instance evidence was asked for another instance")
            )
    if data.get("url") != url:
        structural["I2"].append(
            (FAIL, "the evidence call's URL is not the fixed one with its nonce")
        )
    # The listing the verdict names.
    listing: Listing | None = None
    listing_open = False
    pair = calls.completed(verdict.get("listing_call_id"), "e2e_instances", before=before)
    if pair is None:
        structural["I1"].append(
            (FAIL, "the verdict's listing is not a completed e2e_instances call before it")
        )
    else:
        listing_accept, listing_answer = pair
        asked = (listing_accept["data"].get("e2ee") or {}).get("chute_id")
        if (
            entry.chute_id is None
            or listing_accept["data"].get("url") != ss.e2e_instances_url(entry.chute_id)
            or asked != entry.chute_id
        ):
            structural["I1"].append(
                (FAIL, "the listing was asked for another chute than the model's")
            )
        raw = body(listing_answer["data"]["response_sha256"])
        if raw is None:
            listing_open = True
            structural["I1"].append((UNPROVEN, "the listing's bytes are not in the export"))
            structural["I4"].append(
                (UNPROVEN, "no listed key to bind (the listing's bytes are not in the export)")
            )
        else:
            try:
                listing = parse_listing(raw, str(asked))
            except ListingError as exc:
                structural["I1"].append((FAIL, f"the recorded listing is refused: {exc}"))
    # The evidence.
    evidence_body, evidence, chute_asked, problem = _evidence(
        calls, body, accept, outcome, instance_id
    )
    # The collateral the verdict names, assembled from its bodies only.
    collateral_document = None
    collateral_bodies: list[bytes] = []
    collateral_problem: tuple[str, str] | None = None
    for call_id in verdict.get("collateral_call_ids") or []:
        found = calls.completed(call_id, "collateral", before=before)
        if found is None:
            collateral_problem = (
                FAIL,
                f"collateral call {call_id} is not a completed call before the verdict",
            )
            break
        raw = body(found[1]["data"]["response_sha256"])
        if raw is None:
            collateral_problem = collateral_problem or (
                UNPROVEN,
                f"collateral call {call_id}'s body is not in the export",
            )
            continue
        try:
            answer = ss.parse_collateral_response(raw)
        except ss.SessionError as exc:
            collateral_problem = (FAIL, f"collateral call {call_id}'s body is refused: {exc}")
            break
        if answer["url"] != found[0]["data"].get("url"):
            collateral_problem = (FAIL, f"collateral call {call_id}'s body is another call's")
            break
        collateral_bodies.append(raw)
    if collateral_problem is None:
        try:
            assembled = assemble(collateral_bodies)
        except CollateralError as exc:
            collateral_problem = (
                FAIL,
                f"the collateral the verdict names does not assemble into Intel's collateral: {exc}",
            )
        else:
            collateral_document = assembled.document
            item.collateral_sha256 = assembled.sha256
            if assembled.sha256 != verdict.get("collateral_sha256"):
                item.mismatches.append(
                    "the verdict names collateral document "
                    f"{str(verdict.get('collateral_sha256'))[:16]}..., the recorded bodies "
                    f"assemble {assembled.sha256[:16]}..."
                )
    if collateral_problem is not None:
        structural["I3"].append(collateral_problem)
    # NVIDIA's recorded exchange and key set.
    gpu_answer: nras.GpuAnswer | None = None
    gpu_pair = calls.completed(verdict.get("gpu_call_id"), "gpu_verdict", before=before)
    keys_pair = calls.completed(verdict.get("gpu_keys_call_id"), "gpu_keys", before=before)
    if gpu_pair is None or keys_pair is None:
        structural["I7"].append(
            (FAIL, "the verdict's NRAS or key set call is not a completed call before it")
        )
    else:
        sent, answered = gpu_pair
        if (
            sent["data"].get("url") != ss.NRAS_ATTEST_URL
            or keys_pair[0]["data"].get("url") != ss.NRAS_JWKS_URL
        ):
            structural["I7"].append((FAIL, "the NRAS calls are not at NVIDIA's fixed URLs"))
        named = sent["data"].get("e2ee") or {}
        if (
            named.get("chute_id") != e2ee.get("chute_id")
            or named.get("instance_id") != instance_id
            or named.get("evidence_call_id") != data["call_id"]
        ):
            structural["I7"].append(
                (FAIL, "the NRAS call does not name this instance and evidence call")
            )
        request = body(sent["data"].get("request_sha256"))
        reply = body(answered["data"]["response_sha256"])
        keys_raw = body(keys_pair[1]["data"]["response_sha256"])
        if request is None or reply is None or keys_raw is None:
            structural["I7"].append(
                (UNPROVEN, "the NRAS request, answer or key set is not in the export")
            )
        else:
            try:
                keys = nras.parse_gpu_keys(keys_raw)
            except nras.GpuVerdictError as exc:
                structural["I7"].append((FAIL, f"the recorded NRAS key set is refused: {exc}"))
            else:
                item.gpu_request = request
                gpu_answer = nras.GpuAnswer(
                    request=request,
                    status=answered["data"].get("http_status"),
                    body=reply,
                    answered_at=int(wall_time(answered).timestamp()),
                    keys=keys,
                )
                item.gpu_nonce = named.get("nonce")
    # The recomputation.
    expected = _expected_nonce(e2ee, session_sha256)
    if listing is None:
        # A listing that is missing or refused: I1 says why; the other checks still run on an
        # empty listing of the model's chute (I4 then has no key to bind).
        listing = Listing(str(entry.chute_id or "unknown"), (), 0, 0, "")
    if evidence_body is None and evidence is None:
        problem = problem or (FAIL, "no evidence to check")
        for name in checks.INSTANCE_CHECKS:
            item.checks[name] = problem
        _merge(item, structural)
        item.result = _result(item)
        return item
    verdict_object = checks.verify_instance(
        model=entry,
        listing=listing,
        instance_id=instance_id,
        evidence_body=evidence_body,
        evidence=evidence,
        chute_id_asked=chute_asked,
        requested_nonce=str(nonce_sent),
        expected_nonce=expected,
        collateral=collateral_document,
        measurements=measurements,
        gpu=gpu_answer,
        at=item.at or dt.datetime.now(dt.UTC),
        verify_quote=verify_quote,
        nvidia_policy=nvidia_policy,
    )
    for name, check in verdict_object.checks.items():
        item.checks[name] = (check.result, check.detail)
    parsed = evidence if evidence is not None else _parsed(evidence_body)
    bound = parsed is not None and checks.evidence_form(parsed).form == BOUND_FORM
    if listing_open:
        # Checked against no listing, I1 and I4 fail; the listing is only not in the export. In
        # the bound form I7 also needs the listed key (n is the GPU nonce), so it is unproven too.
        for name in ("I1", "I4", *(("I7",) if bound else ())):
            item.checks[name] = (UNPROVEN, "the listing's bytes are not in the export")
    if verdict_object.gpu is not None and verdict_object.gpu.unconfirmed:
        # Open for the runner VM, which may ask again in another run; here it passed the instance.
        structural["I7"].append(
            (
                FAIL,
                "the runner VM passed an instance on an answer that gives no verdict: "
                f"{verdict_object.gpu.detail}",
            )
        )
    _merge(item, structural)
    item.tcb_status = verdict_object.tcb_status
    item.collateral = verdict_object.collateral
    item.measurement = verdict_object.measurement
    item.gpu_count = verdict_object.gpu_count
    if parsed is not None:
        item.gpu_evidence = tuple(parsed.gpu_evidence)
        listed_key = listing.instance(instance_id)
        if listed_key is not None:
            rd0: str | None = checks.gpu_nonce(parsed, expected, listed_key.e2e_pubkey)
        else:
            # Without the listed key the bound form has no n to compare (I7 took I1's result).
            rd0 = None if bound else parsed.quote.report_data[:32].hex()
        if rd0 is not None and item.gpu_nonce is not None and item.gpu_nonce != rd0:
            item.checks["I7"] = (
                FAIL,
                "the NRAS call names another nonce than REPORTDATA[0:32]"
                if rd0 == parsed.quote.report_data[:32].hex()
                else "the NRAS call names another nonce than n (the VM image 1.6.0 form)",
            )
        if rd0 is not None:
            item.gpu_nonce = rd0
    if measurements is not None and parsed is not None:
        rows = measurements.matches(parsed.quote)
        item.row = rows[0] if rows else None
    if verdict_object.gpu is not None:
        item.gpu = verdict_object.gpu.record()
        item.gpu_detail = verdict_object.gpu.detail
        item.gpu_page_text = verdict_object.gpu.page_text
        item.gpu_shared_vm = verdict_object.gpu.shared_vm
    # The recorded fields against the recomputation.
    listed = listing.instance(instance_id)
    found_fields = {
        "e2e_pubkey_sha256": listed.e2e_pubkey_sha256 if listed is not None else None,
        "quote_sha256": verdict_object.quote_sha256,
        "tcb_status": verdict_object.tcb_status,
        "collateral": verdict_object.collateral,
        "measurement": verdict_object.measurement,
    }
    if verdict_object.verdict == "pass":
        for name in COMPARED:
            if verdict.get(name) != found_fields[name]:
                item.mismatches.append(f"the verdict's {name} is not the recomputed one")
        if verdict.get("gpu_count") != verdict_object.gpu_count:
            item.mismatches.append("the verdict's gpu_count is not the evidence's")
        if verdict.get("measurements_call_id") != list_call:
            item.mismatches.append("the verdict names another measurement list than the run's")
        named_gpu = verdict.get("gpu")
        recorded_gpu: Mapping[str, Any] = named_gpu if isinstance(named_gpu, Mapping) else {}
        if item.gpu is not None:
            for name in GPU_COMPARED:
                if recorded_gpu.get(name) != item.gpu.get(name):
                    item.mismatches.append(f"the verdict's GPU {name} is not the recomputed one")
            if recorded_gpu.get("policy_sha256") != item.gpu.get("policy_sha256"):
                item.notes.append(
                    f"the runner VM applied GPU policy {str(recorded_gpu.get('policy_sha256'))[:16]}"
                    f"...; this verifier applied {str(item.gpu.get('policy_sha256'))[:16]}..."
                )
    item.result = _result(item)
    return item


def _parsed(evidence_body: bytes | None) -> Evidence | None:
    if evidence_body is None:
        return None
    try:
        return parse_evidence(evidence_body)
    except EvidenceError:
        return None


def _merge(item: InstanceRecheck, structural: Mapping[str, list[tuple[str, str]]]) -> None:
    """A finding on the records overrides the check's own result: a failure always, an open
    finding (a body the export does not carry) unless the check already failed."""
    for name, found in structural.items():
        for result, detail in found:
            current = item.checks.get(name, (PASS, ""))
            if result == FAIL or current[0] != FAIL:
                item.checks[name] = (result, detail)


def _result(item: InstanceRecheck) -> str:
    results = {result for result, _ in item.checks.values()}
    if FAIL in results or item.mismatches:
        return FAIL
    if UNPROVEN in results or set(checks.INSTANCE_CHECKS) - set(item.checks):
        return UNPROVEN
    return PASS


def _chat(
    calls: _Calls,
    body: Body,
    entry: ModelEntry,
    accept: Mapping[str, Any],
    instances: Mapping[tuple[str, str], InstanceRecheck],
    withheld: Withheld | None = None,
) -> ChatRecheck:
    data = accept["data"]
    e2ee = data.get("e2ee")
    outcome = calls.outcomes.get(data["call_id"])
    status = outcome["data"].get("status") if outcome is not None else None

    def done(result: str, detail: str) -> ChatRecheck:
        return ChatRecheck(
            call_id=str(data["call_id"]),
            trial_id=data.get("trial_id"),
            seq=int(accept["seq"]),
            instance_id=(e2ee or {}).get("instance_id"),
            status=status,
            result=result,
            detail=detail,
        )

    if not isinstance(e2ee, Mapping):
        return done(FAIL, "a chat call went on the plaintext route in a TEE model run")
    if data.get("url") != ss.E2EE_INVOKE_URL:
        return done(FAIL, "an encrypted chat call not sent to Chutes' invoke URL")
    if e2ee.get("chute_id") != entry.chute_id:
        return done(FAIL, "an encrypted chat call to another chute than the model's")
    instance = instances.get((str(e2ee.get("evidence_call_id")), str(e2ee.get("instance_id"))))
    if instance is None or instance.seq >= int(accept["seq"]):
        return done(FAIL, "encrypted to an instance the runner VM did not pass before the call")
    if instance.e2e_pubkey_sha256 != e2ee.get("e2e_pubkey_sha256"):
        return done(FAIL, "encrypted to another key than the instance's verified one")
    if instance.result == FAIL:
        return done(FAIL, "encrypted to an instance whose evidence does not re-check")
    if instance.result == UNPROVEN:
        return done(UNPROVEN, "encrypted to an instance whose evidence is not fully re-checked")
    if status != "completed":
        return done(PASS, f"encrypted to instance {instance.instance_id}; no reply ({status})")
    if outcome is None:  # pragma: no cover - a completed status comes from an outcome
        return done(UNPROVEN, "the call's outcome is not recorded")
    form = outcome["data"].get("e2ee")
    if not isinstance(form, Mapping) or form.get("aead") != "ok":
        return done(FAIL, "a completed encrypted chat call that was not decrypted")
    if form.get("response_model") != entry.id:
        return done(FAIL, "the reply's recorded model is not the run's (I8)")
    reply = body(outcome["data"].get("response_sha256"))
    if reply is None and withheld is not None and withheld(outcome["data"].get("response_sha256")):
        return done(
            WITHHELD,
            f"encrypted to instance {instance.instance_id}; the decrypted reply is withheld by "
            "rule from this QA export: I8 not re-derived",
        )
    if reply is None:
        return done(UNPROVEN, "the decrypted reply is not in the export")
    i8, named = checks.check_response(reply, entry.id)
    if i8.result != PASS:
        return done(FAIL, f"I8: {i8.detail}")
    return done(
        PASS,
        f"encrypted to instance {instance.instance_id}; I8: {i8.detail} ({named})",
    )


# ------------------------------------------------------------------------- today's state


def online_measurements(current: bytes, recheck: Recheck) -> list[dict[str, Any]]:
    """``--online-measurements``: for each measurement row the run's instances matched, whether
    today's list (``current``, Chutes' answer now) still carries it: ``still published`` (a row
    with the same MRTD and runtime RTMR0-3), else ``no longer published (may be retired)``. A
    check against today's list, not proof for the run's time. ``MeasurementListError`` for an
    answer that is not a list."""
    today = parse_measurements(current, via="direct")
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for item in recheck.instances:
        row = item.row
        if row is None:
            continue
        key = (row.mrtd, *(row.runtime_rtmrs[n] for n in sorted(row.runtime_rtmrs)))
        if key in seen:
            continue
        seen.add(key)
        same = [
            other
            for other in today.rows
            if other.mrtd == row.mrtd and dict(other.runtime_rtmrs) == dict(row.runtime_rtmrs)
        ]
        out.append(
            {
                "row": row.identity(),
                "status": "still published" if same else "no longer published (may be retired)",
                "today": [other.identity() for other in same],
                "list_sha256": today.sha256,
            }
        )
    return out


def online_gpu(
    item: InstanceRecheck,
    *,
    status: int | None,
    answer: bytes,
    keys: bytes | None,
    now: int,
    error: str | None = None,
    policy: Any = None,
) -> nras.GpuVerdict | None:
    """``--online-gpu``: NVIDIA's answer today to the instance's recorded request, appraised as at
    the run (``nras.appraise``) at ``now`` under today's key set. None when the run recorded no
    request to ask again. A check of today's answer, not proof for the run's time."""
    if item.gpu_request is None or item.gpu_nonce is None or item.row is None:
        return None
    parsed_keys = None
    if keys is not None:
        try:
            parsed_keys = nras.parse_gpu_keys(keys)
        except nras.GpuVerdictError:
            parsed_keys = None
    return nras.appraise(
        item.gpu_evidence,
        item.gpu_nonce,
        nras.GpuAnswer(
            request=item.gpu_request,
            status=status,
            body=answer,
            answered_at=now,
            keys=parsed_keys,
            error=error,
        ),
        expected_gpu_count=item.row.gpu_count,
        policy=policy,
    )


__all__ = [
    "ChatRecheck",
    "InstanceRecheck",
    "Recheck",
    "online_gpu",
    "online_measurements",
    "recheck_run",
    "wall_time",
]
