"""The signed run manifest ``chutes.sandbox-run-manifest.v1``.

The manifest is signed by reference: ``run_finish.manifest_sha256`` is the sha256 of its canonical
bytes (``records.run_finish``), appended before the finish call, and ``chain_head`` names the
runner chain just before ``run_finish``.

- **Counts are the chain's.** ``tasks[].attempts`` and ``model_calls`` are derived from the
  runner records this TD appended, never from separate counters, so they equal what a reader
  of the verified chain derives (J8). Every task of the spec is listed, a never-started one with
  no attempts. An attempt's ``state`` is the sandbox API's trial state, as the runner corpus
  writes it: ``finished`` once the chain holds its ``trial_result``, else ``running``; its
  sandboxes are those its creates allocated (``trial_sandboxes``). ``model_calls`` follows the
  runner corpus (``model_call_counts``). Both reproduce every manifest of the runtime's golden
  runs from their chains.
- **``stopped``.** One cause, the first one recorded wins: ``cancelled``,
  ``budget``, ``spec_mismatch``, ``closure_violation``, ``model_context_unknown``,
  ``trial_fault``, ``result_post_failed``, ``trial_upsert_refused``, and a Chutes TEE model's
  ``model_attestation_failed`` and ``model_attestation_unavailable`` (no instance passed I1-I7
  before any trial). ``stopped_detail`` is the
  exception's class name only (never its message or a body), at most 256 characters.
  ``deadline`` is never a cause one sets: once the chain holds the ``run_deadline`` record,
  ``stopped`` is ``deadline``, ``deadline`` is ``{source, elapsed_seconds}`` copied from that
  record, and any earlier cause moves into ``stopped_detail`` (``<cause>`` or
  ``<cause>:<ExceptionClass>``). Without the record ``deadline`` is null. So ``deadline`` is set
  iff ``stopped == "deadline"`` iff the record exists (J8 (c)). ``cancel_not_stopped`` is not in
  the enum (that case is a run with no ``run_finish``).
- **``client_nonce``** is the spec's. A spec whose nonce is not the contract's (the manifest
  schema's: null or lowercase hex, 32 to 128 characters) fails the run spec schema, so the runner
  refused it (``spec_mismatch``); that run's manifest carries null, so the run still ends with its
  signed manifest and the runner never signs a nonce outside the contract.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import jsonschema

from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner.results import (
    RUN_MANIFEST_SCHEMA_ID,
    schema_document,
    validate_run_manifest,
)

SCHEMA_ID = "chutes.sandbox-run-manifest.v1"
STOPPED = (
    "deadline",
    "cancelled",
    "budget",
    "spec_mismatch",
    "closure_violation",
    "model_context_unknown",
    "trial_fault",
    "result_post_failed",
    "trial_upsert_refused",
    "model_attestation_failed",
    "model_attestation_unavailable",
)
# What a runner may set; ``deadline`` comes only from the chain's run_deadline record.
CAUSES = STOPPED[1:]
ATTEMPT_STATES = ("running", "finished")  # the sandbox API's sandbox.trials.state
RUN_STATUSES = ("completed", "failed", "cancelled")
MAX_STOPPED_DETAIL = 256
_CLASS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
_DETAIL = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*(:[A-Za-z_][A-Za-z0-9_.]*)?")


class ManifestError(ValueError):
    """A manifest that cannot be stated from the chain (a cause outside the enum, a second
    ``run_deadline`` record, an attempt of a task the spec does not list)."""


def exception_detail(exc: BaseException) -> str:
    """``stopped_detail`` for an exception: its class name only, never ``str(exc)`` (a message
    can carry a body or a secret), at most 256 characters."""
    name = type(exc).__name__
    if _CLASS_NAME.fullmatch(name) is None:
        return "Exception"
    return name[:MAX_STOPPED_DETAIL]


@dataclass
class StopState:
    """The run's stop cause as the runner learns it; ``resolve`` applies the precedence the
    module docstring states. ``stopped`` is set with the first cause, so a wait (an in-run
    re-run's backoff, shared module revision 6) ends at once when another trial stops the run; an
    abandoned run sets it with no cause."""

    cause: str | None = None
    detail: str | None = None
    stopped: asyncio.Event = field(default_factory=asyncio.Event, repr=False, compare=False)

    def stop(self, cause: str, exc: BaseException | None = None) -> None:
        """Record a stop cause; the first one wins. ``deadline`` is refused: it is set only by
        the chain's ``run_deadline`` record."""
        if cause not in CAUSES:
            raise ManifestError(f"{cause!r} is not a stop cause a runner sets")
        if self.cause is None:
            self.cause = cause
            self.detail = exception_detail(exc) if exc is not None else None
            self.stopped.set()

    def resolve(
        self, deadline_record: Mapping[str, Any] | None
    ) -> tuple[str | None, str | None, dict[str, Any] | None]:
        """``(stopped, stopped_detail, deadline)`` given the chain's ``run_deadline`` data."""
        if deadline_record is None:
            return self.cause, self.detail, None
        deadline = {
            "source": deadline_record["source"],
            "elapsed_seconds": deadline_record["elapsed_seconds"],
        }
        if self.cause is None:
            return "deadline", None, deadline
        detail = self.cause if self.detail is None else f"{self.cause}:{self.detail}"
        return "deadline", detail[:MAX_STOPPED_DETAIL], deadline


def manifest_nonce(spec: Mapping[str, Any], stop: StopState) -> Any:
    """``client_nonce`` (module docstring): the spec's, or null when the spec's is not the
    contract's and the runner refused the spec (``spec_mismatch``). With any other cause, or
    none, such a nonce is kept and ``validate_run_manifest`` refuses it."""
    nonce = spec.get("client_nonce")
    contract = schema_document(RUN_MANIFEST_SCHEMA_ID)["properties"]["client_nonce"]
    if stop.cause == "spec_mismatch" and not jsonschema.Draft202012Validator(contract).is_valid(
        nonce
    ):
        return None
    return nonce


# ------------------------------------------------------------------ derived from the chain


def _runner(records: Iterable[Mapping[str, Any]], kind: str, stage: str | None = None) -> list:
    return [
        record
        for record in records
        if record.get("op") == kind
        and record.get("observer", "runner") == "runner"
        and (stage is None or record.get("stage") == stage)
        and isinstance(record.get("data"), Mapping)
    ]


def _outcomes(records: Sequence[Mapping[str, Any]], kind: str) -> dict[str, Mapping[str, Any]]:
    outcomes: dict[str, Mapping[str, Any]] = {}
    for record in _runner(records, kind, "outcome"):
        outcomes.setdefault(record["data"]["call_id"], record["data"])
    return outcomes


def deadline_record(records: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """The data of the chain's ``run_deadline`` record (at most one), else None."""
    found = _runner(records, "run_deadline")
    if len(found) > 1:
        raise ManifestError("the chain holds more than one run_deadline record")
    return found[0]["data"] if found else None


def model_call_counts(records: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """``model_calls`` from the runner's ``model_call`` records, as the runner corpus states them:
    ``logical`` calls (per trial, by ``logical_call_id``), ``completed`` those with a completed
    wire attempt and ``failed`` the others (SL-05's ``failed_calls``, ``model_calls_aggregate``'s
    rule), ``wire_attempts`` the ``chat`` accepts, ``unknown`` the ``chat`` wire attempts whose
    outcome is unknown or absent, ``withheld`` every withheld response (a ``models`` lookup's
    included), the tokens of completed attempts' ``usage``, and ``metadata_calls`` the
    ``models`` lookups."""
    outcomes = _outcomes(records, "model_call")
    counts = dict.fromkeys(
        (
            "logical",
            "wire_attempts",
            "completed",
            "failed",
            "unknown",
            "withheld",
            "prompt_tokens",
            "completion_tokens",
            "metadata_calls",
        ),
        0,
    )
    logical: dict[tuple[Any, Any], bool] = {}
    for accept in _runner(records, "model_call", "accept"):
        data = accept["data"]
        if data.get("purpose") == "models":
            counts["metadata_calls"] += 1
            continue
        counts["wire_attempts"] += 1
        key = (data.get("trial_id"), data.get("logical_call_id"))
        logical.setdefault(key, False)
        outcome = outcomes.get(data["call_id"])
        status = outcome.get("status") if outcome is not None else None
        if outcome is not None and status == "completed":
            logical[key] = True
            usage = outcome.get("usage")
            if isinstance(usage, Mapping):
                counts["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
                counts["completion_tokens"] += int(usage.get("completion_tokens") or 0)
        elif status != "failed":
            counts["unknown"] += 1
    counts["withheld"] = sum(1 for data in outcomes.values() if data.get("withheld") is not None)
    counts["logical"] = len(logical)
    counts["completed"] = sum(1 for done in logical.values() if done)
    counts["failed"] = counts["logical"] - counts["completed"]
    return counts


def trial_sandboxes(
    records: Sequence[Mapping[str, Any]], sessions: Mapping[str, str] | None = None
) -> dict[str, list[dict[str, Any]]]:
    """Per trial, the sandboxes its create calls allocated (a ``completed`` create outcome
    naming them), in allocation order, each with its role (the create's run binding) and its
    session's sha256: the ``sandbox_bound`` record's, else ``sessions`` (a session the runner
    read for a sandbox it never bound, ``sandbox_unadmitted``). A sandbox with no known session
    (its TD never acknowledged its start: no transcript) is not listed."""
    accepts = {
        record["data"]["call_id"]: record["data"]
        for record in _runner(records, "sandbox_call", "accept")
        if record["data"].get("op") == "create"
    }
    bound = {
        record["data"]["sandbox_id"]: record["data"]["session_sha256"]
        for record in _runner(records, "sandbox_bound")
    }
    known = dict(sessions or {})
    out: dict[str, list[dict[str, Any]]] = {}
    seen: set[str] = set()
    for record in _runner(records, "sandbox_call", "outcome"):
        data = record["data"]
        accept = accepts.get(data.get("call_id"))
        sandbox_id = data.get("sandbox_id")
        if accept is None or data.get("status") != "completed" or not sandbox_id:
            continue
        if sandbox_id in seen:
            continue  # a create recovery naming the same sandbox
        seen.add(sandbox_id)
        session = bound.get(sandbox_id) or known.get(sandbox_id)
        if session is None:
            continue
        out.setdefault(accept["trial_id"], []).append(
            {
                "sandbox_id": sandbox_id,
                "role": accept["params"]["run"]["role"],
                "session_sha256": session,
            }
        )
    return out


def task_attempts(
    spec: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
    sessions: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """``tasks`` in the spec's order, each with its attempts as the chain records them."""
    results: dict[str, Mapping[str, Any]] = {}
    for record in _runner(records, "trial_result"):
        results.setdefault(record["data"]["trial_id"], record["data"])
    sandboxes = trial_sandboxes(records, sessions)
    ordered = sorted(spec["tasks"], key=lambda task: task["order"])
    attempts: dict[str, list[dict[str, Any]]] = {task["task_id"]: [] for task in ordered}
    for record in _runner(records, "trial_open"):
        data = record["data"]
        if data["task_id"] not in attempts:
            raise ManifestError("a trial of a task the spec does not list")
        trial_id = data["trial_id"]
        result = results.get(trial_id)
        state = "running" if result is None else "finished"
        attempts[data["task_id"]].append(
            {
                "trial_id": trial_id,
                "attempt": data["attempt"],
                "state": state,
                "result_sha256": result["result_sha256"] if result else None,
                "class": result["class"] if result else None,
                "reward_micros": result["reward_micros"] if result else None,
                "sandboxes": sandboxes.get(trial_id, []),
            }
        )
    return [{"task_id": task["task_id"], "attempts": attempts[task["task_id"]]} for task in ordered]


def run_limits(
    spec: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
    max_input_tokens: int | None = None,
) -> dict[str, Any]:
    """``max_input_tokens`` is the limit the runner applied: the chain's ``run_limits`` record
    (Harbor model runs), else ``max_input_tokens`` (the context window the runner took from
    its recorded ``models`` lookup for any other model run; null for an oracle run);
    ``max_output_tokens`` from the spec's model; the spec's ``max_sandbox_members``."""
    found = _runner(records, "run_limits")
    if found:
        recorded = found[0]["data"]["max_input_tokens"]
        if max_input_tokens is not None and max_input_tokens != recorded:
            raise ManifestError("max_input_tokens differs from the run_limits record")
        max_input_tokens = recorded
    model = spec.get("model") or {}
    return {
        "max_input_tokens": max_input_tokens,
        "max_output_tokens": model.get("max_output_tokens"),
        "max_sandbox_members": spec["limits"]["max_sandbox_members"],
    }


def build_manifest(
    *,
    spec: Mapping[str, Any],
    runner: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
    bodies: Mapping[str, int],
    chain_head: rec.Appended | Mapping[str, Any],
    stop: StopState,
    status: str,
    finished_at: str,
    sessions: Mapping[str, str] | None = None,
    max_input_tokens: int | None = None,
) -> dict[str, Any]:
    """The manifest for ``spec`` from the runner chain ``records`` (the runner-observed records
    this TD appended, in order, each ``{op, stage, data}``), validated against
    ``run-manifest.v1.json``. ``chain_head`` is sandboxd's answer to the last append before
    ``run_finish``; ``bodies`` the gate's stored body count and bytes; ``sessions`` the session
    digests of allocated sandboxes the runner never bound (``trial_sandboxes``);
    ``max_input_tokens`` as ``run_limits`` reads it."""
    if status not in RUN_STATUSES:
        raise ManifestError(f"{status!r} is not a run status")
    if isinstance(chain_head, rec.Appended):
        head = {"seq": chain_head.seq, "chain_sha256": chain_head.chain_sha256}
    else:
        head = {"seq": chain_head["seq"], "chain_sha256": chain_head["chain_sha256"]}
    stopped, stopped_detail, deadline = stop.resolve(deadline_record(records))
    if stopped_detail is not None and _DETAIL.fullmatch(stopped_detail) is None:
        raise ManifestError("stopped_detail is a class name")
    doc = {
        "schema": SCHEMA_ID,
        "run_id": spec["run_id"],
        "run_spec_sha256": rec.sha256_hex(rec.canonical_body(spec)),
        "client_nonce": manifest_nonce(spec, stop),
        "runner": {
            name: runner[name]
            for name in ("sandbox_id", "session_sha256", "image_digest", "build_record_sha256")
        },
        "limits": run_limits(spec, records, max_input_tokens),
        "tasks": task_attempts(spec, records, sessions),
        "model_calls": model_call_counts(records),
        "bodies": {"count": bodies["count"], "bytes": bodies["bytes"]},
        "chain_head": head,
        "stopped": stopped,
        "stopped_detail": stopped_detail,
        "deadline": deadline,
        "status": status,
        "finished_at": finished_at,
    }
    validate_run_manifest(doc)
    return doc


def finish_record(manifest: Mapping[str, Any]) -> rec.Rec:
    """The ``run_finish`` record committing to ``manifest`` (appended before the finish
    ``run_call``)."""
    return rec.run_finish(run_id=manifest["run_id"], status=manifest["status"], manifest=manifest)
