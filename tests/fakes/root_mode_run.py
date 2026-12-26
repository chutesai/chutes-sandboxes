"""A run in installed-CLI root mode as the shared evaluator reads it: the golden run GT-02
(Harbor patch transfer, TDX, one trial with its agent and grader) converted to root mode under
test keys, as ``evidence_v3.shared_run`` converts it to a shared-VM run.

- **The spec** is run spec v6 (run spec v5's shape) naming ``agent_mode: "installed_cli_root"``
  with the installed agent CLI ``claude-code``, isolated, on TDX, a card-mode run
  (``limits.card_mode`` with ``limits.call_deadline_seconds``), calling ``evidence_v3.PLAIN_MODEL``
  (``_plain_model``: a model that is not a Chutes TEE model, so J13 is ``not_applicable``).
- **The runner TD** is the model relay's runner: GT-02's runner session as v5 with
  ``sandbox_variant: "openshell"``, ``openshell`` and ``oci_runtime`` null and the relay root it
  names (``tests.fakes.relay_root``, spanning the session's lifetime), its chain record v5 with
  every digest it names that changed replaced, re-signed.
- **The agent TD** is a v4 isolated session naming ``agent_mode`` whose plan is the plan v2
  ``root_mode_agent_plan`` makes of the spec's agent plan with the relay (``RELAY``); the
  runner's create still names the spec's plan v1 and its ``sandbox_bound`` the session's plan.
- **The grader TD** is a v4 isolated session with the spec's grader plan and no ``agent_mode``.

``edit`` changes a converted session before it is signed and named in the runner's records,
``spec_edit`` the spec before it is bound, and ``relay_runner`` False keeps the runner a standard
v4 runner session (record v4), so a negative fails only the rules it breaks."""

from __future__ import annotations

import copy
import datetime as dt
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from chutes_sandboxes import sandbox_session as ss
from tests.conftest import REPO_ROOT
from tests.fakes import evidence_v3 as e3
from tests.fakes import relay_root as rr

GOLDEN = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-02.json"
RELAY = {"address": "10.128.0.7", "name": ss.RELAY_ROOT_NAME, "port": 18443}
ROOT = ss.INSTALLED_CLI_ROOT
CALL_DEADLINE_SECONDS = 1800
LABEL = "root-mode run"

# ``edit(role, session) -> session``: the converted session of ``role`` (``agent``, ``grader``
# or ``runner``) before it is signed.
SessionEdit = Callable[[str, dict[str, Any]], dict[str, Any]]


def spec_plan(role: str) -> dict[str, Any]:
    """The converted spec's egress plan of ``role`` (GT-02's: the conversion keeps both)."""
    return copy.deepcopy(json.loads(GOLDEN.read_text())["view"]["spec"]["egress"]["plans"][role])


def root_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """GT-02's spec (its model made plain) as a root-mode run spec v6."""
    out = copy.deepcopy(spec)
    out.update(
        schema=ss.RUN_SPEC_SCHEMA_V6,
        agent="claude-code",
        tee_requested="tdx",
        tee_type="tdx",
        boundary={"mode": "isolated"},
    )
    out[ss.AGENT_MODE_KEY] = ROOT
    out["limits"] = {
        **out["limits"],
        "card_mode": True,
        "call_deadline_seconds": CALL_DEADLINE_SECONDS,
    }
    return out


def _replan(session: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    """``session`` with the egress plan ``plan``, its plan and network-policy digests
    recomputed."""
    out = copy.deepcopy(session)
    out["egress"]["plan"] = copy.deepcopy(plan)
    out["egress"]["plan_sha256"] = ss.canonical_sha256(plan)
    out["egress"]["policy_sha256"] = ss.egress_policy_sha256(out)
    return out


def root_agent_session(session: dict[str, Any], spec_plan: dict[str, Any], relay=None) -> dict:
    """A v4 agent session in root mode: ``agent_mode`` and the plan v2 of ``spec_plan`` with
    ``relay`` (``RELAY`` by default)."""
    out = _replan(session, ss.root_mode_agent_plan(spec_plan, relay or RELAY))
    out[ss.AGENT_MODE_KEY] = ROOT
    return out


def relay_runner_session(session: dict[str, Any], label: str = LABEL) -> dict[str, Any]:
    """A v4 runner session as the model relay's v5 runner: ``sandbox_variant`` openshell,
    ``openshell`` and ``oci_runtime`` null, and a relay root spanning its lifetime."""
    out = copy.deepcopy(session)
    out.update(
        schema=ss.SESSION_SCHEMA_V5,
        sandbox_variant=ss.OPENSHELL_VARIANT,
        openshell=None,
        oci_runtime=None,
    )
    issued = dt.datetime.strptime(out["issued_at"], rr.WALL).replace(tzinfo=dt.UTC)
    root = rr.RelayRoot(
        issued=issued,
        lifetime=out["lifetime_max_seconds"],
        key=e3.p256(f"{label} relay root"),
    )
    out["keys"] = {**out["keys"], **root.keys()}
    return out


def root_mode_run(
    *,
    edit: SessionEdit | None = None,
    spec_edit: Callable[[dict[str, Any]], None] | None = None,
    relay_runner: bool = True,
    label: str = LABEL,
) -> dict[str, Any]:
    """The converted run's crosscheck view (module docstring)."""
    return isolated_run(
        GOLDEN,
        root_spec,
        root_agent_session,
        edit=edit,
        spec_edit=spec_edit,
        relay_runner=relay_runner,
        label=label,
    )


def isolated_run(
    golden_path: Path,
    to_spec: Callable[[dict[str, Any]], dict[str, Any]],
    to_agent: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]],
    *,
    edit: SessionEdit | None = None,
    spec_edit: Callable[[dict[str, Any]], None] | None = None,
    record_edit: Callable[[str, dict[str, Any]], None] | None = None,
    relay_runner: bool = False,
    label: str,
    serving: dict[str, str] | None = None,
    golden_edit: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """The golden run at ``golden_path`` (its view first edited by ``golden_edit``) with a plain model (``evidence_v3._plain_model``) as an
    isolated run of v4 sessions under test keys: its spec ``to_spec`` makes, its agent sessions
    ``to_agent(session, the spec's agent plan)``; the runner's records re-signed over what
    changed. ``record_edit(role, record)`` edits a sandbox's records before they are signed.
    ``serving`` is given each sandbox's serving leaf."""
    leaves = {} if serving is None else serving
    golden = json.loads(golden_path.read_text())["view"]
    if golden_edit is not None:
        golden_edit(golden)
    view = copy.deepcopy(golden)
    names: dict[str, str] = {}
    golden_spec = ss.canonical_sha256(view["spec"])
    e3._plain_model(view, names)
    spec = to_spec(view["spec"])
    if spec_edit is not None:
        spec_edit(spec)
    names[golden_spec] = ss.canonical_sha256(spec)
    view["spec"] = spec
    plans = spec["egress"]["plans"]
    tee_type = spec["tee_type"]
    vm = e3.boot(f"{label} sandboxes")
    bound_plans: dict[str, str] = {}
    for sandbox_id, entry in view["sandboxes"].items():
        role = entry["session"]["role"]
        transcript = e3.ed(f"{label} transcript {role}")
        session, leaves[sandbox_id] = e3.session_v4(
            tee_type,
            vm,
            boundary=dict(ss.ISOLATED_BOUNDARY),
            transcript=transcript,
            template=entry["session"],
        )
        if role == "agent":
            session = to_agent(session, plans["agent"])
        else:
            session = _replan(session, plans[role])
        if edit is not None:
            session = edit(role, session)
        names[ss.session_sha256(entry["session"])] = ss.session_sha256(session)
        bound_plans[sandbox_id] = session["egress"]["plan_sha256"]
        for item in entry["records"] if record_edit is not None else ():
            record_edit(role, item["record"])
        records = e3.chain_v4(
            tee_type,
            session,
            transcript,
            open_boundary={"mode": "isolated"},
            cotenancy=None,
            template=entry["records"],
        )
        entry.update(
            session=session,
            session_signature=e3.sign_session(session, vm),
            records=records,
        )
    runner_vm = e3.boot(f"{label} runner")
    runner_transcript = e3.ed(f"{label} runner transcript")
    runner = view["runner"]
    runner_session, leaves[runner["sandbox_id"]] = e3.session_v4(
        tee_type,
        runner_vm,
        boundary=dict(ss.ISOLATED_BOUNDARY),
        transcript=runner_transcript,
        template=dict(runner["session"], run_spec_sha256=ss.canonical_sha256(spec)),
    )
    if relay_runner:
        runner_session = relay_runner_session(runner_session, label)
    if edit is not None:
        runner_session = edit("runner", runner_session)
    names[ss.session_sha256(runner["session"])] = ss.session_sha256(runner_session)
    manifest = e3._substitute(view["manifest"], names)
    head_seq = manifest["chain_head"]["seq"]
    digest = ss.session_sha256(runner_session)
    schema = ss.RECORD_SCHEMA_V5 if runner_session["schema"] == ss.SESSION_SCHEMA_V5 else None
    prev = ss.ZERO_SHA256
    entries = []
    for entry in runner["records"]:
        record = e3._substitute(copy.deepcopy(entry["record"]), names)
        record.update(schema=schema or ss.RECORD_SCHEMA_V4, prev_sha256=prev, session_sha256=digest)
        if record["op"] == "open" and record["observer"] == "sandboxd":
            record["data"] = {**record["data"], "boundary": {"mode": "isolated"}}
        if record["op"] == "run_open":
            record["data"] = {**record["data"], "agent": spec["agent"]}
        if (record["op"], record["data"].get("op")) == ("sandbox_call", "create"):
            # A create names the plan the spec signs for the sandbox's role.
            params = record["data"]["params"]
            named = ss.canonical_sha256(plans[params["run"]["role"]])
            record["data"] = {**record["data"], "params": {**params, "plan_sha256": named}}
        if record["op"] == "sandbox_bound":
            # The runner binds the plan the session signs (the agent's plan v2); its create
            # named the spec's plan.
            record["data"] = {
                **record["data"],
                "plan_sha256": bound_plans[record["data"]["sandbox_id"]],
            }
        if record["op"] == "close" and record["stage"] == "outcome":
            record["data"].update(head_sha256=prev)
        if record["op"] == "run_finish":
            record["data"]["manifest_sha256"] = ss.canonical_sha256(manifest)
        signature = ss.sign_record(record, runner_transcript)
        entries.append({"record": record, "signature": signature})
        prev = ss.record_link(record, signature)
        if record["seq"] == head_seq:
            manifest["chain_head"]["chain_sha256"] = prev
    view["manifest"] = manifest
    runner.update(
        session=runner_session,
        session_signature=e3.sign_session(runner_session, runner_vm),
        records=entries,
    )
    return view
