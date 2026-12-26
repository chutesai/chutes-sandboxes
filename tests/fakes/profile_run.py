"""A run with a task in a named security profile, whole and exported.

The golden run GT-01 (Harbor, graded in the agent's sandbox, one trial) as an isolated TDX run of v4
sessions under test keys (``root_mode_run.isolated_run``). Every session has real posture values:
the runner's and a standard agent's the standard profile's (``standard_posture``), an agent's in a
profile that profile's (``named_posture``). ``members`` writes the run's export with a signed task
list whose one task carries ``signed``, its ``security_profile`` (``UNSET``: no key). The trial's
claim binds its reward to the read of a reward file after the verifier's exec (``reward_read``), as
a runner's does.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable
from typing import Any

from chutes_sandboxes import sandbox_session as ss
from tests.conftest import REPO_ROOT
from tests.fakes import evidence_v3 as e3
from tests.fakes import online_grading as og
from tests.fakes import root_mode_run as rm
from tests.fakes import tee

GOLDEN = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-01.json"
TASK = "regex-log"
UNSET = og.UNSET
CHROOT = ss.CHROOT_PROFILE
REASON = "The task's server changes its root directory."
SessionEdit = Callable[[str, dict[str, Any]], dict[str, Any]]
# The verifier's exec and the read of its reward file in the sandbox's chain (their outcomes' sequence
# numbers), and the runner's calls of them.
VERIFIER_SEQ, VERIFIER_CALL = 15, "c0012"
READ_SEQ, READ_CALL = 17, "c0008"
REWARD_FILE = "/logs/verifier/reward.txt"


def standard_posture(posture: dict[str, Any]) -> dict[str, Any]:
    """``posture`` (a workload's or a runner's, v1) with the standard profile's values."""
    values = ss.WORKLOAD_PROFILES[ss.STANDARD_PROFILE]
    runner = posture["version"] == ss.RUNNER_POSTURE_VERSION
    return {
        **posture,
        "capabilities": [] if runner else list(values["capabilities"]),
        "seccomp_sha256": values["seccomp_sha256s"][-1],
    }


def named_posture(posture: dict[str, Any], profile: str) -> dict[str, Any]:
    """A workload's ``posture`` as the v2 one of ``profile``."""
    values = ss.WORKLOAD_PROFILES[profile]
    return {
        **posture,
        "version": ss.POSTURE_VERSION_V2,
        "capabilities": list(values["capabilities"]),
        "seccomp_sha256": values["seccomp_sha256s"][-1],
        "profile": profile,
        "apparmor": ss.POSTURE_APPARMOR_LABELS[0],
        "ptrace_scope": ss.POSTURE_PTRACE_SCOPE,
    }


def _spec(spec: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(spec)
    out.update(
        schema=ss.RUN_SPEC_SCHEMA_V9,
        tee_requested="tdx",
        tee_type="tdx",
        boundary={"mode": "isolated"},
    )
    return out


def _moved(entries: list[dict[str, Any]], first: int, last: int) -> dict[int, int]:
    """Move the two records at ``first`` behind the one at ``last``, each place keeping its number and
    its times; returns each record's new number by its old one."""
    clock = ("seq", "wall_time", "mono_start_ns", "mono_end_ns")
    places = [{key: entry["record"][key] for key in clock} for entry in entries]
    entries[first : last + 1] = [
        *entries[first + 2 : last + 1],
        *entries[first : first + 2],
    ]
    seqs = {}
    for entry, place in zip(entries, places, strict=True):
        seqs[entry["record"]["seq"]] = place["seq"]
        entry["record"].update(place)
    return seqs


def _reordered(view: dict[str, Any], records: tuple[int, int], calls: tuple[int, int]) -> None:
    """``_moved`` in the sandbox's chain and, for the same operation, in the runner's; the runner's
    calls name the sandbox's records by their new numbers."""
    ((_, entry),) = view["sandboxes"].items()
    seqs = _moved(entry["records"], *records)
    _moved(view["runner"]["records"], *calls)
    for item in view["runner"]["records"]:
        numbers = item["record"]["data"].get("records")
        if item["record"]["op"] == "sandbox_call" and numbers:
            numbers.update({key: seqs[seq] for key, seq in numbers.items() if seq is not None})


def _call_outcome(view: dict[str, Any], call_id: str, op: str, data: dict[str, Any]) -> None:
    """The runner's record of a call, with the digest of the outcome ``data`` it read."""
    for item in view["runner"]["records"]:
        record = item["record"]
        if (record["stage"], record["data"].get("call_id")) == ("outcome", call_id):
            record["data"]["result_sha256"] = ss.canonical_sha256(ss.outcome_view(op, data))


def reward_read(view: dict[str, Any], outcome: dict[str, Any]) -> None:
    """Give the golden trial a reward as a runner reads one. The golden sandbox's file read comes
    after its last exec, the verifier's, and is of ``REWARD_FILE``; the trial's claim names it.
    ``outcome`` updates the verifier exec's outcome data."""
    ((sandbox_id, entry),) = view["sandboxes"].items()
    (claim,) = view["claims"].values()
    _reordered(view, (8, 17), (32, 41))
    for item in view["runner"]["records"]:
        if (item["record"]["stage"], item["record"]["data"].get("call_id")) == (
            "accept",
            READ_CALL,
        ):
            item["record"]["data"]["params"]["path"] = REWARD_FILE
    records = {item["record"]["seq"]: item["record"]["data"] for item in entry["records"]}
    records[VERIFIER_SEQ].update(outcome)
    _call_outcome(view, VERIFIER_CALL, "exec", records[VERIFIER_SEQ])
    records[READ_SEQ - 1]["path"] = records[READ_SEQ]["path"] = REWARD_FILE
    _call_outcome(view, READ_CALL, "file_get", records[READ_SEQ])
    claim["verdict"] = {
        "kind": "harbor_reward_file",
        "parser": "chutes_sandboxes.rewards:parse_harbor_reward@test",
        "binding": {
            "sandbox_id": sandbox_id,
            "seq": READ_SEQ,
            "op": "file_get",
            "stream": None,
            "path": REWARD_FILE,
            "sha256": records[READ_SEQ]["sha256"],
            "bytes": records[READ_SEQ]["size"],
        },
    }
    sign_claim(view)


def read_before_verifier(view: dict[str, Any]) -> None:
    """The same run (after ``reward_read``) with the reward file read before the verifier ran, and
    the claim naming that read."""
    _reordered(view, (14, 17), (38, 41))
    (claim,) = view["claims"].values()
    claim["verdict"]["binding"]["seq"] = READ_SEQ - 2
    sign_claim(view)


def sign_claim(view: dict[str, Any]) -> None:
    """The trial's result names the digest of its claim as it is."""
    (claim,) = view["claims"].values()
    for item in view["runner"]["records"]:
        if item["record"]["op"] == "trial_result":
            item["record"]["data"]["result_sha256"] = ss.canonical_sha256(claim)


def view(
    *,
    spec_profile: Any = UNSET,
    ran: str | None = None,
    edit: SessionEdit | None = None,
    spec_edit: Callable[[dict[str, Any]], None] | None = None,
    label: str = "profile run",
    serving: dict[str, str] | None = None,
    verifier: dict[str, Any] | None = None,
    golden_edit: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """The run's crosscheck view: its spec's task names ``spec_profile`` and its agent sandbox ran
    in ``ran`` (None: the standard profile). ``serving`` is given each sandbox's serving leaf.
    ``verifier``: ``reward_read``'s outcome; ``golden_edit`` then edits the golden view."""

    def named(spec: dict[str, Any]) -> None:
        if spec_profile is not UNSET:
            for task in spec["tasks"]:
                task[ss.SECURITY_PROFILE_KEY] = spec_profile
        if spec_edit is not None:
            spec_edit(spec)

    def posture(role: str, session: dict[str, Any]) -> dict[str, Any]:
        out = copy.deepcopy(session)
        out["posture"] = (
            named_posture(out["posture"], ran)
            if role == "agent" and ran is not None
            else standard_posture(out["posture"])
        )
        return out if edit is None else edit(role, out)

    def rewarded(golden: dict[str, Any]) -> None:
        reward_read(golden, verifier or {})
        if golden_edit is not None:
            golden_edit(golden)

    return rm.isolated_run(
        GOLDEN,
        _spec,
        rm._replan,
        edit=posture,
        spec_edit=named,
        label=label,
        serving=serving,
        golden_edit=rewarded,
    )


def signed_list(signed: Any = UNSET, *, excluded: str | None = None) -> tuple[bytes, bytes]:
    """The run's set as a signed served list, and its catalog statement: its one task listed with
    ``signed`` as its ``security_profile``, or excluded with the reason ``excluded``."""
    spec = json.loads(GOLDEN.read_text())["view"]["spec"]
    (task,) = spec["tasks"]
    item: dict[str, Any] = {
        "task_id": task["task_id"],
        "image": og._entry_image(task["images"]["agent"]),
        "grader_image": None,
        "evidence": None,
    }
    if excluded is not None:
        item = {
            "task_id": task["task_id"],
            "upstream_reference": None,
            "reason": excluded,
            "detail": "",
        }
    if signed is not UNSET:
        item[ss.SECURITY_PROFILE_KEY] = signed
    document = {
        **og.LIST_HEAD,
        "sets": [
            {
                "set_id": spec["set"]["set_id"],
                "harness": "harbor",
                "grading": {"mode": "shared"},
                "tasks": [item] if excluded is None else [],
                "excluded_tasks": [] if excluded is None else [item],
            }
        ],
    }
    task_list = (json.dumps(document, indent=2) + "\n").encode()
    return task_list, og.statement_of(task_list)


def members(
    synthetic: tee.SyntheticRoots,
    *,
    signed: Any = UNSET,
    spec_profile: Any = UNSET,
    ran: str | None = None,
    candidate: bool = False,
    excluded: str | None = None,
    edit: SessionEdit | None = None,
    verifier: dict[str, Any] | None = None,
    golden_edit: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, bytes]:
    """The run's export (module docstring); a ``candidate`` run's spec names a candidate catalog
    instead of the list (an oracle run's planning)."""
    task_list, statement = signed_list(signed, excluded=excluded)

    def catalog(spec: dict[str, Any]) -> None:
        spec["set"].update(
            catalog_sha256=None if candidate else hashlib.sha256(task_list).hexdigest(),
            candidate_catalog_sha256=og.CANDIDATE_SHA if candidate else None,
            catalog_statement_sha256=hashlib.sha256(statement).hexdigest(),
        )

    def lists(out: dict[str, bytes]) -> None:
        out["catalog/sets.json"] = task_list
        out["catalog/sets.statement.json"] = statement

    serving: dict[str, str] = {}
    run = view(
        spec_profile=spec_profile,
        ran=ran,
        edit=edit,
        spec_edit=catalog,
        serving=serving,
        verifier=verifier,
        golden_edit=golden_edit,
    )
    return e3.write_run(synthetic, run, {}, serving, environment="vms", edit=lists)
