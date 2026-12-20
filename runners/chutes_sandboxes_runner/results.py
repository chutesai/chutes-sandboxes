"""Trial results and the runner's claim (owns SL-05).

The sandbox API validates every claim and only ever downgrades it (SL-06), except under its
rule 3a: a Harbor ``failed`` claim whose only runner failure is the gate's latch from Harbor's
agent-timeout cut is decided by its verifier reward, with the API detail ``agent_timeout``. The
claim is checked in order:
``cancelled``; ``platform_fault`` (no agent-role sandbox, or its ``candidate_started`` known
``False``; a grader's flag is ignored); ``completed`` (every condition below); else ``failed``.

The run-deadline and binding codes are codes only: ``run_deadline`` is a runner code and
``runner_unbound``, ``api_refused`` and ``run_deadline`` are API codes, all in the one ``Detail``
object. A trial cut by the run deadline is claimed ``platform_fault`` with runner detail
``run_deadline`` (``deadline_cut_claim``, SL-06 rule 2a), whether or not its candidate started.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from importlib import resources
from typing import Any

import jsonschema

from chutes_sandboxes.canonical import NonCanonicalValue, canonical_bytes
from chutes_sandboxes.catalog import PATCH_TRANSFER_LABEL as PATCH_TRANSFER_LABEL
from chutes_sandboxes.catalog import SEPARATE_VERIFIER as SEPARATE_VERIFIER
from chutes_sandboxes.catalog import SHARED_LABEL as SHARED_LABEL
from chutes_sandboxes.errors import UNSET
from chutes_sandboxes.rewards import (
    HARBOR_PARSER,
    VERIFIER_FAILURE_MESSAGE,
    RewardParseError,
    parse_harbor_reward,
    primary_reward,
    to_micros,
    verifier_failure,
)
from chutes_sandboxes_runner import sandbox_session as ss

SCHEMA_ID = "chutes.sandbox-trial-result.v1"
# Shared module revision 5: trial result v2 adds ``artifacts`` (a separate verifier's artifact
# transfers, J16) and the qa harness. The runner writes v2 for a ``separate_verifier`` trial (run
# spec v5 only) and v1 for every other trial.
SCHEMA_V2_ID = "chutes.sandbox-trial-result.v2"
# The patch-transfer claim's full wording, as the docs carry it.
PATCH_TRANSFER_CLAIM = (
    "Only the candidate's patch crosses into a clean grader TD. The candidate's processes, files "
    "outside the diff and session state cannot affect grading. The patch itself runs under the "
    "benchmark's own evaluation in that TD, as root, before the verdict is read there: a patch "
    "can game weak tests, as with the official harness, and its code can act on the TD it is "
    "graded in."
)

TD_CODES = frozenset(
    {
        "oom_kill",
        "pids_max",
        "enospc",
        "timed_out",
        "output_limit_exceeded",
        "monitor_lost",
        "transcript_incomplete",
        "egress_fenced",
    }
)
RUNNER_CODES = frozenset(
    {
        "model_provider_error",
        "model_budget_exceeded",
        "model_budget_unavailable",
        "harness_error",
        "agent_error",
        "run_deadline",  # a run-deadline cut (rule 2a, claim path)
    }
)
API_CODES = frozenset(
    {
        "runner_lost",
        "runner_restarted",
        "post_start",
        "verdict_unbound",
        # rule 5's binding failure; an operation refused before any TD record (detail
        # sandbox_id = the runner TD, seq = the runner's refused outcome); rule 2a's API path.
        "runner_unbound",
        "api_refused",
        "run_deadline",
        # rule 3a: Harbor's agent timeout cut the agent phase with a model call in flight
        # and the verifier's reward decides the trial. The sandbox API writes it; the runner
        # never does.
        "agent_timeout",
    }
)


# The run specs a runner takes, each validated against its field schema
# (``schemas/run-spec.<version>.json``): the versions producers emit, by the shared module's one
# table (``RUN_SPEC_VERSIONS``): v6 (v5's shape: the standard and QA runs), v7 (v4's: the
# OpenShell variant), v8 (v2's) and v9 (v3's), each with the phase-budget key ``session_start``.
# A run spec v1-v5 is never re-validated: it is verified as stored, by its sha256 in the run's
# signed chain. Every rule that depends on a spec's version reads its shape
# (``ss.run_spec_shape``), so a new version is an edit of that table and these files.
RUN_SPEC_SCHEMA_IDS = ss.RUN_SPEC_SCHEMAS_EMITTED
RUN_MANIFEST_SCHEMA_ID = "chutes.sandbox-run-manifest.v1"
# Shared module revision 5: trial result v2 (v1 plus the qa harness, qa_runner and
# separate_verifier grading, the artifact transfers and the qa_grade verdict); a QA trial's result
# is v2 (``build_qa_result``).
SCHEMA_V2_ID = "chutes.sandbox-trial-result.v2"
SCHEMA_FILES = {
    SCHEMA_ID: "trial-result.v1.json",
    SCHEMA_V2_ID: "trial-result.v2.json",
    **{schema: f"run-spec.{schema.rsplit('.', 1)[-1]}.json" for schema in RUN_SPEC_SCHEMA_IDS},
    RUN_MANIFEST_SCHEMA_ID: "run-manifest.v1.json",
}


@cache
def schema_document(schema_id: str) -> dict[str, Any]:
    """One of the package's JSON Schemas (``src/chutes_sandboxes/schemas/``; the sandbox API
    keeps byte copies of them)."""
    text = (
        resources.files("chutes_sandboxes")
        .joinpath(f"schemas/{SCHEMA_FILES[schema_id]}")
        .read_text(encoding="utf-8")
    )
    return json.loads(text)


def trial_result_schema() -> dict[str, Any]:
    return schema_document(SCHEMA_ID)


def _validate_canonical(doc: Any, schema_id: str) -> None:
    jsonschema.validate(doc, schema_document(schema_id), cls=jsonschema.Draft202012Validator)
    try:
        canonical_bytes(doc)
    except NonCanonicalValue as exc:
        raise jsonschema.ValidationError(f"not canonical JSON: {exc}") from exc


def validate_run_spec(doc: Any) -> None:
    """Raise ``jsonschema.ValidationError`` unless ``doc`` is a run spec of a version producers
    emit (``RUN_SPEC_SCHEMA_IDS``: v6, v7, v8 or v9), valid against its own ``schema``'s field
    schema, in canonical-JSON form (integers only). A v1-v5 spec is refused here: those are
    verified as stored, by digest."""
    schema = doc.get("schema") if isinstance(doc, dict) else None
    if schema not in RUN_SPEC_SCHEMA_IDS:
        raise jsonschema.ValidationError(f"not a run spec: schema {str(schema)[:64]!r}")
    _validate_canonical(doc, str(schema))


def validate_run_manifest(doc: Any) -> None:
    """Raise ``jsonschema.ValidationError`` unless ``doc`` is a ``chutes.sandbox-run-manifest.v1``
    document in canonical-JSON form."""
    _validate_canonical(doc, RUN_MANIFEST_SCHEMA_ID)


def validate_result(doc: dict[str, Any]) -> None:
    """Raise ``jsonschema.ValidationError`` when ``doc`` is not a valid SL-05 result: v1, or v2
    when its ``schema`` names v2.

    JSON Schema's ``integer`` admits ``1.0``; SL-05 results are canonical JSON (integers only),
    so any float is refused as well.
    """
    schema = doc.get("schema") if isinstance(doc, dict) else None
    _validate_canonical(doc, SCHEMA_V2_ID if schema == SCHEMA_V2_ID else SCHEMA_ID)


def _verdict_valid(verdict: dict[str, Any]) -> bool:
    schema = trial_result_schema()
    sub = {"$defs": schema["$defs"], **schema["properties"]["verdict"]}
    return jsonschema.Draft202012Validator(sub).is_valid(verdict)


def detail(
    source: str,
    code: str,
    *,
    sandbox_id: str | None = None,
    seq: int | None = None,
    message: str | None = None,
) -> dict[str, Any]:
    allowed = {"td": TD_CODES, "runner": RUNNER_CODES, "api": API_CODES}[source]
    if code not in allowed:
        raise ValueError(f"{code!r} is not a {source} detail code")
    return {
        "source": source,
        "code": code,
        "sandbox_id": sandbox_id,
        "seq": seq,
        "message": message[:1024] if message else None,
    }


@dataclass
class ClaimInputs:
    harness: str  # "harbor"
    cancelled: bool = False
    agent_created: bool = False
    agent_candidate_started: Any = UNSET  # True | False | None | UNSET (unreadable)
    binding: dict[str, Any] | None = None
    # Harbor: the bound reward file's name and bytes (exactly what Harbor parsed).
    bound_name: str | None = None
    bound_bytes: bytes | None = None
    # Harbor: Harbor's own VerifierResult rewards (required for `completed`).
    harbor_verifier_rewards: dict[str, Any] | None = None
    harbor_error: str | None = None  # e.g. the barrier code, or VerifierTimeoutError
    # The kind of the failure that ended a trial before its agent sandbox existed: the exception's
    # class, and a ChutesRequestError's code (never its message, which may quote task files).
    harbor_error_kind: str | None = None
    # The kind of the failure that ended a trial whose agent sandbox was created and whose
    # candidate never started (``unstarted_kind``): codes and the failure's class only.
    agent_unstarted_kind: str | None = None
    gate_latched: bool = False
    gate_detail: str | None = None  # model_provider_error | model_budget_exceeded
    # The model attestation's cause of the latch (``gate.GateState.latch_note``), in the
    # detail's message: model_attestation_failed | model_attestation_unavailable.
    gate_note: str | None = None
    # The latch's cause when Chutes' 529 "overloaded" gave it (``gate.GateState.
    # overloaded_cause``, e.g. "upstream 529 after 9"), in the detail's message after the
    # ``gate_note`` if any, or an
    # instance failure did (``instance_failure_cause``, e.g. "instance failure: no reply by the
    # call's deadline"), or a 429, 502, 503 or 504 did (``resent_cause``, e.g.
    # "upstream 503 after 12"), or the cause the attestation note came with
    # (``attestation_cause``, e.g. "attestation_budget_exhausted: 24 evidence requests"):
    # ``gate.GateState.named_cause``.
    gate_cause: str | None = None
    # The refused instances (I1-I7 failed; never called) the listing named when the gate latched
    # ``model_attestation_unavailable`` (``gate.GateState.latch_refusals``): a second
    # ``model_provider_error`` detail after the latch's, its message this text.
    # The latch's own message is unchanged.
    gate_refusals: str | None = None
    all_deleted: bool = False
    extra_detail: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Claim:
    cls: str
    reward_micros: int | None
    rewards_micros: dict[str, int]
    detail: list[dict[str, Any]]
    verdict_kind: str | None = None
    parser: str | None = None


def unstarted_kind(
    unadmitted: Mapping[str, Any] | None,
    failure_class: str | None = None,
    error_code: str | None = None,
) -> str | None:
    """What a claim names when the agent sandbox was created and its candidate never started:
    the runner's ``sandbox_unadmitted`` record for it (``unadmitted``, ``binding.Bindings.
    unadmitted``'s entry: its reason, the observed state and error code, and the start failure's
    ``td_code`` and ``reason`` from the API's view), then the failure's class and its error code.
    Each part is a code or a class name; a missing one is left out. None when nothing is
    known."""
    parts: list[str] = []
    seen = unadmitted or {}
    if seen.get("reason"):
        record = [f"sandbox_unadmitted {seen['reason']}"]
        if seen.get("state"):
            record.append(f"state {seen['state']}")
        if seen.get("error_code"):
            record.append(str(seen["error_code"]))
        for key, label in (("td_code", "td_code"), ("td_reason", "reason")):
            if seen.get(key):
                record.append(f"{label} {seen[key]}")
        parts.append(", ".join(record))
    failure = " ".join(item for item in (failure_class, error_code) if item)
    if failure:
        parts.append(failure)
    return "; ".join(parts)[:400] if parts else None


def _harbor_rewards_match(parsed: dict[str, int], harbor: dict[str, Any]) -> bool:
    if set(parsed) != set(harbor):
        return False
    for key, micros in parsed.items():
        try:
            if to_micros(harbor[key]) != micros:
                return False
        except RewardParseError:
            return False
    return True


def compute_claim(inp: ClaimInputs) -> Claim:
    details = list(inp.extra_detail)
    if inp.cancelled:
        return Claim("cancelled", None, {}, details)
    if not inp.agent_created or inp.agent_candidate_started is False:
        if not inp.agent_created and inp.harbor_error_kind:
            # No agent sandbox: the claim names why (a runner harness_error), so the trial's
            # detail codes are never empty for a failure before any create.
            details.append(
                detail(
                    "runner",
                    "harness_error",
                    message=f"no agent sandbox: {inp.harbor_error_kind}",
                )
            )
        elif inp.agent_created and inp.agent_unstarted_kind:
            # The agent sandbox was created and its candidate never started: the claim names why
            # (the admission record's codes and the failure's class and code), never a message.
            details.append(
                detail(
                    "runner",
                    "harness_error",
                    message=f"agent sandbox created, candidate never started: "
                    f"{inp.agent_unstarted_kind}",
                )
            )
        return Claim("platform_fault", None, {}, details)

    failures: list[dict[str, Any]] = []
    rewards: dict[str, int] = {}
    reward: int | None = None
    kind: str | None = None
    parser: str | None = None

    if inp.gate_latched:
        cause = "; ".join(item for item in (inp.gate_note, inp.gate_cause) if item)
        failures.append(
            detail(
                "runner",
                inp.gate_detail or "model_provider_error",
                message=(f"the model gate latched: {cause}" if cause else "the model gate latched"),
            )
        )
        if inp.gate_refusals:
            failures.append(detail("runner", "model_provider_error", message=inp.gate_refusals))
    if not inp.all_deleted:
        failures.append(
            detail(
                "runner",
                "harness_error",
                message="a sandbox of the trial was not deleted before posting",
            )
        )
    if inp.binding is None:
        failures.append(detail("runner", "harness_error", message="no verdict binding"))

    if inp.harness == "harbor":
        kind, parser = "harbor_reward_file", HARBOR_PARSER
        if inp.harbor_error:
            failures.append(detail("runner", "harness_error", message=inp.harbor_error))
        elif inp.harbor_verifier_rewards is None:
            failures.append(
                detail("runner", "harness_error", message="Harbor returned no verifier_result")
            )
        if inp.binding is not None and inp.bound_bytes is not None and inp.bound_name:
            try:
                rewards = parse_harbor_reward(inp.bound_name, inp.bound_bytes)
                reward = primary_reward(rewards)
                if verifier_failure(reward):
                    # -1 is the verifier's failure value, never a score.
                    failures.append(
                        detail("runner", "harness_error", message=VERIFIER_FAILURE_MESSAGE)
                    )
                    reward = None
            except RewardParseError as exc:
                failures.append(detail("runner", "harness_error", message=str(exc)))
                reward = None
            except Exception as exc:  # noqa: BLE001 - never crash the child
                failures.append(
                    detail("runner", "harness_error", message=f"reward: {type(exc).__name__}")
                )
                rewards, reward = {}, None
            if (
                reward is not None
                and inp.harbor_verifier_rewards is not None
                and not _harbor_rewards_match(rewards, inp.harbor_verifier_rewards)
            ):
                failures.append(
                    detail(
                        "runner",
                        "harness_error",
                        message="bound bytes differ from Harbor's parsed reward",
                    )
                )
        elif inp.binding is not None:
            failures.append(detail("runner", "harness_error", message="bound bytes missing"))
    else:
        raise ValueError(f"unknown harness {inp.harness!r}")

    if failures or reward is None:
        return Claim("failed", None, rewards, details + failures, kind, parser)
    return Claim("completed", reward, rewards, details, kind, parser)


def deadline_cut_claim(extra_detail: list[dict[str, Any]] | None = None) -> Claim:
    """SL-06 rule 2a, the runner's claim: a trial cut by the run deadline is ``platform_fault``
    with runner detail ``run_deadline`` first, whether or not its candidate started, never
    scored and never ``cancelled``. Its ``trial_result`` record follows the run's
    ``run_deadline`` record."""
    return Claim(
        "platform_fault", None, {}, [detail("runner", "run_deadline")] + list(extra_detail or [])
    )


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def model_calls_aggregate(provider: str, model: str, records: list[dict[str, Any]]) -> dict:
    """SL-05's aggregate from the gate's per-call records (no bodies)."""
    return {
        "provider": provider,
        "model": model,
        "calls": len(records),
        "failed_calls": sum(1 for r in records if r.get("status") != "ok"),
        "prompt_tokens": sum(int(r.get("prompt_tokens") or 0) for r in records),
        "completion_tokens": sum(int(r.get("completion_tokens") or 0) for r in records),
    }


def build_result(
    *,
    run_id: str,
    trial_id: str,
    task_id: str,
    set_id: str,
    attempt: int,
    harness: dict[str, str],
    grading: dict[str, str],
    sandboxes: list[dict[str, str]],
    claim: Claim,
    binding: dict[str, Any] | None,
    parser: str | None,
    patch: dict[str, Any] | None,
    model_calls: dict[str, Any],
    started_at: str,
    ended_at: str,
    artifacts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble and validate an SL-05 result. ``grading`` is the set's SL-13 object, copied.

    A ``separate_verifier`` trial's result is trial result v2 with ``artifacts``: its grader's
    artifact transfers (``path``, ``agent_download_seq``, ``grader_upload_seq``, ``sha256``,
    ``bytes``; none when its grader received none), which the shared module's J16 holds to the
    TDs' records. So is an attempt 3 to 5 (an in-run re-run, shared module revision 6: trial
    result v1 holds attempts 1 and 2), its ``artifacts`` null for every other mode. Every other
    trial's result is v1.

    A verdict is included only when it is schema-valid (a binding without an integer
    ``seq`` is dropped); a ``completed`` claim without a valid verdict becomes ``failed``.

    SL-05's ``model_calls`` is ``null | {…}``: ``null`` is the form of a result the API
    finalizes itself, which ``validate_result`` accepts when reading one. A runner's result always
    carries the gate's object, so this builder refuses anything else."""
    if not isinstance(model_calls, dict):
        raise ValueError("a runner result carries the gate's model_calls object")
    verdict = None
    cls, reward_micros, details = claim.cls, claim.reward_micros, list(claim.detail)
    if binding is not None and claim.verdict_kind is not None:
        verdict = {
            "kind": claim.verdict_kind,
            "binding": dict(binding),
            "parser": parser or claim.parser,
        }
        if not _verdict_valid(verdict):
            verdict = None
            details.append(
                detail("runner", "harness_error", message="verdict binding incomplete; dropped")
            )
            if cls == "completed":
                cls, reward_micros = "failed", None
    verifier = (grading or {}).get("mode") == SEPARATE_VERIFIER
    v2 = verifier or attempt > 2
    doc = {
        "schema": SCHEMA_V2_ID if v2 else SCHEMA_ID,
        "run_id": run_id,
        "trial_id": trial_id,
        "task_id": task_id,
        "set_id": set_id,
        "attempt": attempt,
        "harness": dict(harness),
        "grading": dict(grading),
        "sandboxes": [dict(s) for s in sandboxes],
        "class": cls,
        "reward_micros": reward_micros,
        "rewards_micros": dict(claim.rewards_micros),
        "verdict": verdict,
        "patch": patch,
        "detail": details[:64],
        "model_calls": model_calls,
        "started_at": started_at,
        "ended_at": ended_at,
    }
    if v2:
        doc["artifacts"] = [dict(item) for item in artifacts or []] if verifier else None
    validate_result(doc)
    return doc


# ------------------------------------------------------------------ QA trial results

# The runner detail codes of a QA trial (trial result v2): the runner's, and the QA harness's
# (``qa_run``: a key in a request, an unparseable judge, a judge call before the samples were
# final, an unexpected per-item error).
QA_RUNNER_CODES = frozenset(
    {"answer_key_in_prompt", "judge_unparseable", "judge_before_final", "runner_error"}
)
QA_RESULT_CODES = RUNNER_CODES | QA_RUNNER_CODES


def qa_detail(code: str, message: str | None = None) -> dict[str, Any]:
    """A QA trial's runner detail (trial result v2's form); ``code`` one of ``QA_RESULT_CODES``."""
    if code not in QA_RESULT_CODES:
        raise ValueError(f"{code!r} is not a QA trial's runner detail code")
    return {
        "source": "runner",
        "code": code,
        "sandbox_id": None,
        "seq": None,
        "message": message[:1024] if message else None,
    }


def validate_result_v2(doc: dict[str, Any]) -> None:
    """Raise ``jsonschema.ValidationError`` when ``doc`` is not a valid trial result v2 in
    canonical-JSON form."""
    _validate_canonical(doc, SCHEMA_V2_ID)


def build_qa_result(
    *,
    run_id: str,
    trial_id: str,
    task_id: str,
    set_id: str,
    attempt: int,
    harness: dict[str, str],
    grading: dict[str, str],
    cls: str,
    reward_micros: int | None,
    rewards_micros: dict[str, int],
    verdict: dict[str, Any] | None,
    detail: list[dict[str, Any]],
    model_calls: dict[str, Any],
    started_at: str,
    ended_at: str | None = None,
) -> dict[str, Any]:
    """A QA trial's SL-05 result, trial result v2 (shared module revision 5): no sandboxes, no
    patch, no artifacts, no reply text; ``verdict`` the ``qa_grade`` binding of a completed trial (a
    completed claim without one is refused by the schema). Validated before it is returned."""
    if not isinstance(model_calls, dict):
        raise ValueError("a runner result carries the gate's model_calls object")
    doc = {
        "schema": SCHEMA_V2_ID,
        "run_id": run_id,
        "trial_id": trial_id,
        "task_id": task_id,
        "set_id": set_id,
        "attempt": attempt,
        "harness": dict(harness),
        "grading": dict(grading),
        "sandboxes": [],
        "class": cls,
        "reward_micros": reward_micros,
        "rewards_micros": dict(rewards_micros),
        "verdict": verdict,
        "patch": None,
        "detail": list(detail)[:64],
        "model_calls": model_calls,
        "started_at": started_at,
        "ended_at": ended_at or utc_now(),
        "artifacts": None,
    }
    validate_result_v2(doc)
    return doc
