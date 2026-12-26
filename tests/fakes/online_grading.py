"""Whole run exports with online grading for the offline verifier's tests: GT-02 (a model run's
patch transfer, converted by ``evidence_v3.shared_run``) whose spec binds a signed served list (a
test catalog key) giving its one task a ``grading_network`` (on its listed entry, or on an excluded
entry), and whose grader plan is that network's. The grader TD's own signed plan (J5) and the
runner's create and bound records follow the spec, unless ``grader_ran`` names another plan (a
grader TD that ran a plan the spec does not sign)."""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

from chutes_sandboxes import plans
from chutes_sandboxes import sandbox_session as ss
from tests.conftest import REPO_ROOT
from tests.fakes import evidence_v2 as e2
from tests.fakes import evidence_v3 as e3
from tests.fakes import tee

ONLINE = [{"host": "httpbin.org", "ports": [80, 443]}, {"host": "www.google.com", "ports": [443]}]
ONLINE_TEXT = "online grading: httpbin.org:80/443, www.google.com:443"
REASON = "the tests call httpbin.org and www.google.com while they grade"
CATALOG_CREATED = 1791460740  # GT-02's spec created_at, 2026-10-08T11:59:00Z
CANDIDATE_SHA = hashlib.sha256(b"a candidate catalog").hexdigest()
# A task list's head fields.
LIST_HEAD = {
    "schema": "chutes.sandbox-task-list.v1",
    "reviewed_at": "2026-10-01T00:00:00Z",
    "source_commit": None,
}


def network(hosts: list) -> dict[str, Any]:
    """A task's ``grading_network`` object (label, hosts, reason)."""
    return {"label": "online_grading", "hosts": copy.deepcopy(hosts), "reason": REASON}


def plan_of(hosts: list | None) -> dict[str, Any]:
    """The grader plan of ``hosts`` (the ``none`` plan for None)."""
    return plans.grader_plan({} if hosts is None else {plans.GRADING_NETWORK: network(hosts)})


def label(hosts: list, reason: str | None = REASON) -> dict[str, Any]:
    """The trial's label: the constant, the hosts, the reason, the plan
    digest and the eligibility (not when a host can serve the project's own later source)."""
    source = any(plans.serves_source(rule["host"]) for rule in hosts)
    return {
        "label": "online_grading",
        "hosts": copy.deepcopy(hosts),
        "reason": reason,
        "plan_sha256": ss.canonical_sha256(plan_of(hosts)),
        "leaderboard_eligible": not source,
        "ineligible_reason": "grading_host_can_serve_source" if source else None,
    }


def gt02_spec() -> dict[str, Any]:
    path = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-02.json"
    return json.loads(path.read_text())["view"]["spec"]


def _entry_image(pin: dict[str, Any]) -> dict[str, Any]:
    return {
        "repository": pin["repository"],
        "manifest_digest": pin["manifest_digest"],
        "build_record_sha256": pin["build_record_sha256"],
        "upstream_reference": None,
    }


# A key left out (a ``storage_class`` of None is an explicit null).
UNSET = object()


def signed_list(
    entry: Any, excluded: str | None = None, storage: Any = UNSET
) -> tuple[bytes, bytes]:
    """GT-02's set as a signed served list whose one task carries ``entry``: a hosts list (wrapped
    as ``network``), a whole ``grading_network`` value (a dict), or nothing (None); and its catalog
    statement under the test catalog key. With ``excluded`` (a reason) the task is not listed: its
    excluded entry, of that reason, carries ``entry`` instead. ``storage``: the entry's
    ``storage_class``."""
    spec = gt02_spec()
    (task,) = spec["tasks"]
    item = {
        "task_id": task["task_id"],
        "image": _entry_image(task["images"]["agent"]),
        "grader_image": _entry_image(task["images"]["grader"]),
        "evidence": None,
    }
    if excluded is not None:
        item = {
            "task_id": task["task_id"],
            "upstream_reference": None,
            "reason": excluded,
            "detail": "the tests call third-party hosts while they grade",
        }
    if entry is not None:
        item["grading_network"] = (
            copy.deepcopy(entry) if isinstance(entry, dict) else network(entry)
        )
    if storage is not UNSET:
        item["storage_class"] = storage
    document = {
        **LIST_HEAD,
        "sets": [
            {
                "set_id": spec["set"]["set_id"],
                "harness": "harbor",
                "grading": {"mode": "patch_transfer"},
                "tasks": [item] if excluded is None else [],
                "excluded_tasks": [] if excluded is None else [item],
            }
        ],
    }
    task_list = (json.dumps(document, indent=2) + "\n").encode()
    return task_list, statement_of(task_list)


def statement_of(task_list: bytes) -> bytes:
    """The catalog statement over ``task_list``'s bytes under the test catalog key."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    from chutes_sandboxes.trust import catalog as trust_catalog

    payload = trust_catalog.payload_bytes(
        trust_catalog.build_payload(
            task_list,
            environment="vms",
            audience="https://vms.chutes.ai",
            sequence=6,
            issued_at=CATALOG_CREATED - 86400,
            expires_at=CATALOG_CREATED + 29 * 86400,
        )
    )
    signature = e2.keys().catalog.sign(payload, ec.ECDSA(hashes.SHA256()))
    return trust_catalog.envelope_bytes(payload, signature)


def online_run_members(
    synthetic: tee.SyntheticRoots,
    tee_type: str,
    *,
    entry: Any,
    plan: list | None,
    candidate: bool = False,
    grader_ran: list | None = None,
    excluded: str | None = None,
    storage: Any = UNSET,
    ran_storage: Any = UNSET,
) -> dict[str, bytes]:
    """The run export: its served list gives the task ``entry`` (``signed_list``, on an excluded
    entry of reason ``excluded`` when given), its spec signs the grader plan of ``plan``'s hosts
    (the ``none`` plan for None); a ``candidate`` run's spec names a candidate catalog instead of
    the list (an oracle run's planning). ``grader_ran``: the hosts of the plan the grader TD ran
    instead of the spec's (its session and the runner's records name it). ``storage`` is the signed
    entry's ``storage_class`` and ``ran_storage`` the spec's task's (UNSET: no key; the run's TDs are
    shared slots, whose storage is their class's whatever the task's)."""
    task_list, statement = signed_list(entry, excluded, storage)
    grader = plan_of(plan)

    def spec_edit(spec: dict[str, Any]) -> None:
        spec["egress"]["plans"]["grader"] = grader
        if ran_storage is not UNSET:
            for task in spec["tasks"]:
                task["storage_class"] = ran_storage
        spec["set"]["catalog_sha256"] = None if candidate else hashlib.sha256(task_list).hexdigest()
        spec["set"]["candidate_catalog_sha256"] = CANDIDATE_SHA if candidate else None
        spec["set"]["catalog_statement_sha256"] = hashlib.sha256(statement).hexdigest()

    def edit(out: dict[str, bytes]) -> None:
        out["catalog/sets.json"] = task_list
        out["catalog/sets.statement.json"] = statement

    return e3.shared_run_members(
        synthetic,
        tee_type=tee_type,
        spec_edit=spec_edit,
        edit=edit,
        grader_session_plan=None if grader_ran is None else plan_of(grader_ran),
    )


def grader_session(members: dict[str, bytes]) -> dict[str, Any]:
    sessions = [
        json.loads(data)
        for path, data in members.items()
        if path.startswith("tds/") and path.endswith("/session.json")
    ]
    (grader,) = [s for s in sessions if s.get("role") == "grader"]
    return grader
