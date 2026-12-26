"""A patch-transfer run whose grader leaves one destination unanswered, whole and exported.

The golden run GT-02 (Harbor patch transfer, one trial) as an isolated TDX run of v4 sessions under
test keys (``root_mode_run.isolated_run``). ``members`` writes the run's export with a signed task
list whose one task carries ``signed``, its ``grading_unanswered`` (``UNSET``: no key), a run spec
that signs the grader plan of ``planned`` and a grader TD that ran the one of ``ran``. A grader with
a plan v3 counts ``packets`` in its close (``UNSET``: it has no count).
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

from chutes_sandboxes import plans
from tests.conftest import REPO_ROOT
from tests.fakes import evidence_v3 as e3
from tests.fakes import online_grading as og
from tests.fakes import profile_run as pr
from tests.fakes import root_mode_run as rm
from tests.fakes import tee

GOLDEN = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-02.json"
UNSET = og.UNSET
VALUE = {"address": "10.255.255.1", "port": 80, "reason": "A graded test needs a timeout."}


def plan_of(value: Any) -> dict[str, Any]:
    """The grader plan of a task's ``grading_unanswered`` (the ``none`` plan for None)."""
    return plans.grader_plan({} if value is None else {plans.GRADING_UNANSWERED: value})


def signed_list(signed: Any = UNSET, *, excluded: str | None = None) -> tuple[bytes, bytes]:
    """GT-02's set as a signed served list, and its catalog statement: its one task, listed or
    excluded with the reason ``excluded``, carries ``signed``."""
    task_list, _statement = og.signed_list(None, excluded)
    document = json.loads(task_list)
    (item,) = document["sets"]
    (entry,) = item["tasks"] or item["excluded_tasks"]
    if signed is not UNSET:
        entry[plans.GRADING_UNANSWERED] = signed
    task_list = (json.dumps(document, indent=2) + "\n").encode()
    return task_list, og.statement_of(task_list)


def members(
    synthetic: tee.SyntheticRoots,
    *,
    signed: Any = UNSET,
    planned: Any = None,
    ran: Any = UNSET,
    packets: Any = 4,
    candidate: bool = False,
    excluded: str | None = None,
) -> dict[str, bytes]:
    """The run's export (module docstring). ``ran`` is ``planned`` unless given; a ``candidate``
    run's spec names a candidate catalog instead of the list (an oracle run's planning)."""
    task_list, statement = signed_list(signed, excluded=excluded)
    grader = plan_of(planned if ran is UNSET else ran)

    def spec_edit(spec: dict[str, Any]) -> None:
        spec["egress"]["plans"]["grader"] = plan_of(planned)
        spec["set"].update(
            catalog_sha256=None if candidate else hashlib.sha256(task_list).hexdigest(),
            candidate_catalog_sha256=og.CANDIDATE_SHA if candidate else None,
            catalog_statement_sha256=hashlib.sha256(statement).hexdigest(),
        )

    def session(role: str, value: dict[str, Any]) -> dict[str, Any]:
        out = copy.deepcopy(value)
        out["posture"] = pr.standard_posture(out["posture"])
        return rm._replan(out, grader) if role == "grader" else out

    def record(role: str, value: dict[str, Any]) -> None:
        counts = "unanswered" in grader and packets is not UNSET
        if role == "grader" and value["op"] == "egress_summary" and counts:
            value["data"]["unanswered"] = packets

    def lists(out: dict[str, bytes]) -> None:
        out["catalog/sets.json"] = task_list
        out["catalog/sets.statement.json"] = statement

    serving: dict[str, str] = {}
    run = rm.isolated_run(
        GOLDEN,
        pr._spec,
        rm._replan,
        edit=session,
        spec_edit=spec_edit,
        record_edit=record,
        label="unanswered run",
        serving=serving,
    )
    return e3.write_run(synthetic, run, {}, serving, environment="vms", edit=lists)
