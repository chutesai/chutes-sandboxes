"""Seeding evidence: the line and record formats and the evidence key.


- **Evidence lines** (``chutes.sandbox-seeding-evidence.v1``): ``{schema, sweep, mode,
  evidence}``, where ``evidence`` is the SL-13 object the generator copies into a task list.
  Accepting and discovery lines go to separate files; the generator refuses any line whose
  ``sweep`` is not ``accepting``.
- **Trial records** (``chutes.sandbox-seeding-record.v1``): one JSONL record per trial (or per
  local refusal), the outcomes the generator's exclusion reasons come from.
- **The evidence key** is built from verified evidence only: a console sandbox's stored session
  and attestation view (console mode), or an oracle run's SL-20 export after the shared
  evaluator verified it (oracle-run mode). The key's ``tree_sha256`` is ``evidence_tree``'s
  value: the tree the console trial used, or the runner build record's ``tasks[].tree_sha256``
  for the task.
- **The SL-20 reader** is the client package's
  ``chutes_sandboxes.evidence`` since client 0.3.8 (``python -m
  chutes_sandboxes.verify`` wraps it); its names are re-exported here unchanged.
"""

from __future__ import annotations

from typing import Any

from chutes_sandboxes.evidence import BUNDLE_SCHEMA as BUNDLE_SCHEMA
from chutes_sandboxes.evidence import FULL_REWARD as FULL_REWARD
from chutes_sandboxes.evidence import MAX_EXPORT_BYTES as MAX_EXPORT_BYTES
from chutes_sandboxes.evidence import MAX_MEMBER_BYTES as MAX_MEMBER_BYTES
from chutes_sandboxes.evidence import STATES as STATES
from chutes_sandboxes.evidence import EvidenceError as EvidenceError
from chutes_sandboxes.evidence import Export as Export
from chutes_sandboxes.evidence import TrialEvidence as TrialEvidence
from chutes_sandboxes.evidence import VerifiedRun as VerifiedRun
from chutes_sandboxes.evidence import conservative as conservative
from chutes_sandboxes.evidence import crosscheck_view as crosscheck_view
from chutes_sandboxes.evidence import read_export as read_export
from chutes_sandboxes.evidence import verify_export as verify_export
from chutes_sandboxes.harbor_install import InstallRefused, install_step
from chutes_sandboxes_runner import sandbox_session as ss

EVIDENCE_SCHEMA = "chutes.sandbox-seeding-evidence.v1"
RECORD_SCHEMA = "chutes.sandbox-seeding-record.v1"
SWEEPS = ("discovery", "accepting")
MODES = ("console", "oracle-run")


# ------------------------------------------------------------------------- lines and keys


def evidence_line(sweep: str, mode: str, evidence: dict[str, Any]) -> dict[str, Any]:
    if sweep not in SWEEPS or mode not in MODES:
        raise EvidenceError(f"sweep {sweep!r} / mode {mode!r}")
    return {"schema": EVIDENCE_SCHEMA, "sweep": sweep, "mode": mode, "evidence": evidence}


# The trial record's outcomes: a decided trial; a first pre-start failure, rerun once; a
# pre-start failure after its one rerun (also a requeued task's second failure); a task queued
# once more; a deadline cut (neither support nor an oracle failure); a local refusal; a run
# stopped (``seed.SeedStop``).
OUTCOMES = ("finished", "rerun", "start_failed", "requeued", "deadline_cut", "refused", "stop27")
REQUEUE_REASONS = ("incomplete", "unproven", "never_started")


def record_line(
    sweep: str,
    mode: str,
    *,
    set_id: str,
    task_id: str,
    ref: str | None,
    outcome: str,
    decided_class: str | None = None,
    reward_micros: int | None = None,
    has_install_step: bool = False,
    install_record: dict[str, Any] | None = None,
    grading_denied: list[dict[str, Any]] | None = None,
    agent_denied: list[dict[str, Any]] | None = None,
    start_error_code: str | None = None,
    requeue_reason: str | None = None,
    detail: str = "",
    facts: dict[str, Any] | None = None,
    observations: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """One trial record (``chutes.sandbox-seeding-record.v1``), the outcome facts the
    exclusion reasons come from. Denied names are ``{host, port}`` as the sandbox API's egress
    records them; ``install_record`` is the grader install exec's ``{exit_code, timed_out, ...}``;
    ``ref`` is ``sandbox:<id>`` (console) or ``trial:<id>`` (oracle run).
    ``facts`` holds the trial's other observations (plan digests, sandbox, run and trial ids,
    the computed tree, durations, the run's ``stopped`` and cross-check, the trial's own
    completeness and J10, the requeue count), which no listing rule reads. ``observations``
    holds, per sandbox role, the facts read from the verified views and records (the SL-10
    summary, allowed and denied contacts per phase, the storage mode and the start-ack time),
    each fact or ``{"unavailable": <why>}``; ``None`` when no trial ran."""
    if sweep not in SWEEPS or mode not in MODES or outcome not in OUTCOMES:
        raise EvidenceError(f"sweep {sweep!r} / mode {mode!r} / outcome {outcome!r}")
    if requeue_reason is not None and requeue_reason not in REQUEUE_REASONS:
        raise EvidenceError(f"requeue reason {requeue_reason!r}")
    return {
        "schema": RECORD_SCHEMA,
        "sweep": sweep,
        "mode": mode,
        "set_id": set_id,
        "task_id": task_id,
        "ref": ref,
        "outcome": outcome,
        "class": decided_class,
        "reward_micros": reward_micros,
        "has_install_step": has_install_step,
        "install_record": install_record,
        "grading_denied": list(grading_denied or []),
        "agent_denied": list(agent_denied or []),
        "start_error_code": start_error_code,
        "requeue_reason": requeue_reason,
        "detail": detail[:256],
        "facts": dict(facts or {}),
        "observations": observations,
    }


def identity_from_task_image(
    task_image: dict[str, Any], imports: dict[tuple[str, str], dict[str, Any]] | None = None
) -> dict[str, Any]:
    """The image identity from a verified session's ``task_image``: a build by its record
    sha; an import by ``repository@manifest_digest`` with its ``source_reference`` and
    ``import_id`` (from the export's ``imports/`` member, or the candidate identity in console
    mode). An import whose row id is unknown is refused: the key would not be complete."""
    repository, digest = str(task_image["repository"]), str(task_image["manifest_digest"])
    sha = task_image.get("build_record_sha256")
    if sha:
        return {
            "kind": "build",
            "repository": repository,
            "manifest_digest": digest,
            "build_record_sha256": str(sha),
        }
    found = (imports or {}).get((repository, digest))
    if not found or found.get("import_id") in (None, ""):
        raise EvidenceError(f"import {repository}@{digest}: its import row id is unknown")
    return {
        "kind": "import",
        "repository": repository,
        "manifest_digest": digest,
        "source_reference": str(found["source_reference"]),
        "import_id": found["import_id"],
    }


def runtime_from(session: dict[str, Any], attestation: dict[str, Any]) -> dict[str, Any]:
    """The key's runtime cohort from a TD's verified session and the sandbox API's attestation
    view; a TD whose verdict did not pass carries no cohort. ``tee_type`` is the verified
    session's: every session version signs it, and v1 and v2 sessions are TDX."""
    verdict = attestation.get("verdict") or {}
    if verdict.get("result") != "pass":
        raise EvidenceError(f"sandbox {session.get('sandbox_id')}: attestation did not pass")
    tee_type = session.get("tee_type")
    if tee_type not in ss.TEE_TYPES_V3:
        raise EvidenceError(f"sandbox {session.get('sandbox_id')}: the session names no TEE")
    return {
        "release_id": str(session["release_id"]),
        "measurement_name": str(session["measurement_name"]),
        "pin_set_sha256": str(attestation["pin_set_sha256"]),
        "tee_type": str(tee_type),
    }


def make_key(
    *,
    task_id: str,
    tree_sha256: str,
    agent: dict[str, Any],
    grader: dict[str, Any] | None,
    runtime: dict[str, Any],
    plans: dict[str, Any],
    runner_record_sha256: str | None,
    bundle_sha256: str | None,
) -> dict[str, Any]:
    """The evidence key: ``runner`` and ``bundle_sha256`` are
    null for console-mode evidence and both set for oracle-run evidence."""
    if (runner_record_sha256 is None) != (bundle_sha256 is None):
        raise EvidenceError("runner and bundle_sha256 are set together (oracle runs) or not")
    return {
        "task_id": task_id,
        "tree_sha256": tree_sha256,
        "agent_image": agent,
        "grader_image": grader,
        "runtime": runtime,
        "plans": plans,
        "runner": None
        if runner_record_sha256 is None
        else {"build_record_sha256": runner_record_sha256},
        "bundle_sha256": bundle_sha256,
    }


def task_tree(run: VerifiedRun, trial: TrialEvidence) -> str:
    """The tree an oracle-run trial's key names, from the verified export only:
    the verified spec's one ``tasks[]`` entry for the
    trial's task, bound by the runner build record the verified runner session names (the
    export's copy, its canonical sha256 that name): the record's one entry for the set and task
    has the spec entry's tree as its ``build_tree_sha256``, and its ``tree_sha256`` is
    the key's tree. Raises ``EvidenceError`` for a missing or duplicate entry on either side, a
    record the export does not carry, or a spec tree the record does not bind."""
    spec = run.spec
    set_id = (spec.get("set") or {}).get("set_id")
    rows = [t for t in spec.get("tasks") or [] if t.get("task_id") == trial.task_id]
    if len(rows) != 1:
        raise EvidenceError(f"{trial.task_id}: {len(rows)} spec entries for the task, not one")
    record = run.runner_record()
    if record is None:
        raise EvidenceError("the export does not carry the runner record its session names")
    entries = [
        e
        for e in record.get("tasks") or []
        if e.get("set_id") == set_id and e.get("task_id") == trial.task_id
    ]
    if len(entries) != 1:
        raise EvidenceError(f"{trial.task_id}: {len(entries)} runner record entries, not one")
    if "build_tree_sha256" not in entries[0] or (
        entries[0]["build_tree_sha256"] != rows[0].get("tree_sha256")
    ):
        raise EvidenceError(f"{trial.task_id}: the runner record does not bind the spec's tree")
    tree = entries[0].get("tree_sha256")
    if not ss.is_hex64(tree):
        raise EvidenceError(f"{trial.task_id}: the runner record gives no tree")
    return str(tree)


def oracle_key(
    run: VerifiedRun, trial: TrialEvidence, *, tree_sha256: str, runner_record_sha256: str
) -> dict[str, Any]:
    """The evidence key of an oracle-run trial from the verified export: identities from the
    sessions that verified (imports by the export's ``imports/`` rows), runtime and plans from
    those sessions and the sandbox API's attestation views, ``tree_sha256`` the runner record's
    for the task, ``bundle_sha256`` the export's."""
    roles = {str(s["role"]): str(s["sandbox_id"]) for s in trial.sandboxes}
    if "agent" not in roles:
        raise EvidenceError(f"{trial.trial_id}: the manifest names no agent sandbox")
    imports = run.imports()

    def side(sid: str) -> tuple[dict[str, Any], dict[str, Any]]:
        session = run.session(sid)
        if session is None:
            raise EvidenceError(f"sandbox {sid}: no verified session")
        return session, identity_from_task_image(session["task_image"], imports)

    agent_doc, agent = side(roles["agent"])
    grader, grader_plan = None, None
    if roles.get("grader"):
        grader_doc, grader = side(roles["grader"])
        grader_plan = grader_doc["egress"]["plan_sha256"]
    return make_key(
        task_id=trial.task_id,
        tree_sha256=tree_sha256,
        agent=agent,
        grader=grader,
        runtime=runtime_from(agent_doc, run.attestation(roles["agent"]) or {}),
        plans={"agent": agent_doc["egress"]["plan_sha256"], "grader": grader_plan},
        runner_record_sha256=runner_record_sha256,
        bundle_sha256=run.sha256,
    )


def install_record(run: VerifiedRun, trial: TrialEvidence) -> dict[str, Any] | None:
    """The grader install exec's record from the grader TD's verified, complete
    chain: the one exec whose argv is ``bash -c <prefix>`` for a test.sh prefix ending at its
    install line (``install_step`` of the prefix is the prefix itself), with its outcome's exit
    code and timeout. ``None`` (never support) without a grader, a complete chain, exactly one
    such exec, or its outcome."""
    grader = next((s for s in trial.sandboxes if s.get("role") == "grader"), None)
    if grader is None:
        return None
    read = run.td_records(str(grader["sandbox_id"]))
    if read is None or read[0] != "complete":
        return None
    records = read[1]
    found = []
    for record in records:
        if record.get("op") != "exec" or record.get("stage") != "accept":
            continue
        argv = record["data"].get("argv")
        if not (isinstance(argv, list) and len(argv) == 3 and argv[:2] == ["bash", "-c"]):
            continue
        prefix = str(argv[2]).encode()
        try:
            step = install_step(prefix)
        except InstallRefused:
            continue
        if step is not None and step.prefix == prefix:
            found.append((record, step))
    if len(found) != 1:
        return None
    accept, step = found[0]
    outcome = next(
        (
            r
            for r in records
            if r.get("op") == "exec"
            and r.get("stage") == "outcome"
            and r.get("request_id") == accept.get("request_id")
        ),
        None,
    )
    if outcome is None:
        return None
    return {
        "prefix_sha256": step.prefix_sha256,
        "argv_sha256": ss.canonical_sha256(accept["data"]["argv"]),
        "exit_code": outcome["data"].get("exit_code"),
        "timed_out": bool(outcome["data"].get("timed_out")),
        "outcome_seq": outcome["seq"],
    }
