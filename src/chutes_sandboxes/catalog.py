"""The static task list ``chutes.sandbox-task-list.v1`` (SL-13).

``validate_catalog`` applies the JSON schema and the rules the schema cannot express:
listed sets need passing evidence, grading labels, ``grading_hosts`` within
``recommended_allow`` (the copied ``rules_within``) and no ``*`` in either list. Passing
evidence is oracle evidence at the set's threshold, or a hosted pass's model evidence at any
reward (the pass proves the hosted path, not the model). A non-empty ``grading_hosts`` is allowed
only on a shared-mode Harbor set (the API's rule; it is only the Run page's
prefill and warning); patch-transfer sets have ``[]``. A task of a patch-transfer Harbor
set may carry ``grading_network`` (``plans.GRADING_NETWORK``):
``{label: "online_grading", hosts, reason}``, the exact hosts its grader may reach
and the disclosure (``plans.grading_network_problem``), refused on any other set's task; it is
independent of the set's ``recommended_allow`` and ``grading_hosts``. An excluded entry
(``excluded_tasks[]``) may carry the same object only when its reason is ``grading_needs_network``
and it names its task (the signed hosts a re-admission oracle run of it grades with); refused
with any other reason. The served list's entry that gives a task's
grader plan is ``grader_entry``'s. A candidate catalog never carries the field: no run takes grader
hosts from the caller.
A Harbor task, listed or excluded with its own ``task_id`` (whatever the reason), may carry
``storage_class`` (``STORAGE_CLASS``; client 0.8.11), ``scratch``: its isolated sandboxes run on
the encrypted disk storage whatever their image's size. Absent means the rule by image size. The
API takes it for model and oracle runs alike from the served list (``storage_class_of``), never
from a request, and a candidate catalog never carries it.
A task of a shared-mode Harbor set, listed or excluded with its own ``task_id``, may carry
``security_profile`` (``SECURITY_PROFILE``; client 0.8.13), ``{name, reason}``: its agent sandbox
runs in that named profile (``SECURITY_PROFILES``) instead of the standard one, and the reason says
why the task needs it. The API takes it as it takes the storage class (``security_profile_of``).
A task of a patch-transfer Harbor set, listed or excluded with its own ``task_id``, may carry
``grading_unanswered`` (``plans.GRADING_UNANSWERED``; client 0.8.13), ``{address, port, reason}``:
its grader's firewall leaves that one destination unanswered (``grader_entry`` gives the plan).

The private candidate catalog ``chutes.sandbox-candidate-catalog.v1`` is read with
``load_catalog_file`` (pinned by sha256, either document told apart by ``schema``) and checked
with ``validate_candidate``.

A Harbor set's source is a git repository at a commit, or a ``generated`` tree:
one uncompressed tar our pinned generator
(``chutes-sandboxes:catalog/bench_<name>.py``) writes from pinned upstream inputs, pinned by the
archive's sha256, its tasks at ``tasks/<task_id>``. Consumers find it as ``<store>/<sha256>.tar``
in a local store (never the network) and read it only through ``extract_generated``, which checks
the bytes against the pin, the archive's layout and entry types, its ``GENERATED.json`` and every
extracted task's tree. Three optional fields go with the new sets (the API reads them): a set's
``headline`` (``pass_rate`` or ``mean_reward``), a set's ``labels`` (``fixed_clock``) and a Harbor
task's ``agent_network`` (``public_internet``: its agent phase has public egress), checked here.
A Harbor task may also carry ``openshell_image``: its own build whose record names the role variant
``openshell_ready``, the agent image of an OpenShell variant run of it (``run_agent_image``).
Absent means it has none, and a variant run of it is refused at create; a standard run takes
``image``. A task of a ``separate_verifier`` set never carries it.

The served task list: ``served_sets`` reads ``GET /v1/sets`` as raw bytes and
the catalog statement ``GET /v1/sets/statement``, verifies the statement over those bytes
(``trust.catalog.verify_statement``) and only then parses them. The highest statement sequence
accepted per origin is remembered in the user's cache directory, and a lower one fails. Any
failure is ``CatalogUnsigned`` (``catalog_unsigned``), a pre-start platform fault.

``trust.catalog`` (and with it ``cryptography``) is imported only when a statement is checked:
this module's other readers include the builder VM's batch pipeline, whose venv holds only
jsonschema's closure. Without ``cryptography`` the check is refused as ``catalog_unsigned``,
naming the package, before any request.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import posixpath
import re
import shutil
import stat
import sys
import tarfile
import threading
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema

from chutes_sandboxes import plans
from chutes_sandboxes.errors import ChutesPlatformFault, ChutesRequestError
from chutes_sandboxes.reference import InvalidReference, normalize

LOG = logging.getLogger("chutes_sandboxes.catalog")

SHARED_LABEL = "graded in the agent's sandbox"
PATCH_TRANSFER_LABEL = "patch graded in a clean grader TD by the benchmark's own evaluation"
# Harbor's separate verifier (Terminal-Bench 3.0 and later):
# the agent's declared artifacts graded in a separate grader TD
# from the task's own verifier image. Hosted runs take it with run spec v5; its hosted
# plans are ``plans.hosted_plan``'s (``expected_plans``).
SEPARATE_VERIFIER = "separate_verifier"
SEPARATE_VERIFIER_LABEL = (
    "artifacts graded in a separate grader TD from the benchmark's own verifier image"
)
# The QA harness: each item's reply graded in the runner TD against the set's answer key, which
# never reaches the model.
QA_HARNESS = "qa"
QA_RUNNER = "qa_runner"
QA_RUNNER_LABEL = (
    "replies graded in the runner TD by the set's method; a judged set names its judge"
)
LABELS = {
    "shared": SHARED_LABEL,
    "patch_transfer": PATCH_TRANSFER_LABEL,
    SEPARATE_VERIFIER: SEPARATE_VERIFIER_LABEL,
    QA_RUNNER: QA_RUNNER_LABEL,
}
# The modes whose task carries a grader image: patch transfer's grader_ready and a separate
# verifier's (its verifier image, registered as the task's grader_ready).
GRADER_IMAGE_MODES = ("patch_transfer", SEPARATE_VERIFIER)

REPO_ROOT = Path(__file__).resolve().parents[2]
CATALOG_PATH = REPO_ROOT / "catalog/sets.json"
SCHEMA_PATH = REPO_ROOT / "catalog/sets.schema.json"


class CatalogError(ValueError):
    pass


def load_schema(path: Path = SCHEMA_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _check_rules(rules: list[dict[str, Any]], where: str, platform: dict[str, Any] | None) -> None:
    for index, rule in enumerate(rules):
        if rule.get("host") == "*":
            raise CatalogError(f"{where}[{index}]: '*' is never added by us (B4)")
        try:
            plans.validate_rule(rule, f"{where}[{index}]", platform)
        except plans.PlanError as exc:
            raise CatalogError(f"{where}[{index}]: {exc.reason}") from None


def validate_catalog(
    doc: dict[str, Any],
    *,
    schema: dict[str, Any] | None = None,
    platform: dict[str, Any] | None = None,
) -> None:
    """Raise ``CatalogError`` (or ``jsonschema.ValidationError``) when ``doc`` is invalid.

    Rules are checked against ``platform`` (the stack's platform-endpoints document), by default
    the configured one.
    """
    jsonschema.validate(doc, schema or load_schema(), cls=jsonschema.Draft202012Validator)
    seen_sets: set[str] = set()
    for set_index, item in enumerate(doc["sets"]):
        where = f"sets[{set_index}] ({item['set_id']})"
        if item["set_id"] in seen_sets:
            raise CatalogError(f"{where}: duplicate set_id")
        seen_sets.add(item["set_id"])
        mode = item["grading"]["mode"]
        if item["grading"]["label"] != LABELS[mode]:
            raise CatalogError(f"{where}: grading label must be {LABELS[mode]!r}")
        if mode in GRADER_IMAGE_MODES and item["harness"] != "harbor":
            raise CatalogError(f"{where}: {mode} is Harbor only")
        problem = source_problem(item["harness"], item["source"])
        if problem is not None:
            raise CatalogError(f"{where}: {problem}")
        check_set_fields(where, item)
        if item["harness"] == QA_HARNESS:
            _check_qa(where, item)
        _check_rules(item["recommended_allow"], f"{where}.recommended_allow", platform)
        _check_rules(item["grading_hosts"], f"{where}.grading_hosts", platform)
        if item["grading_hosts"] and not (
            item["harness"] == "harbor" and mode in ("shared", SEPARATE_VERIFIER)
        ):
            raise CatalogError(
                f"{where}: grading_hosts must be [] unless the set is shared-mode or "
                "separate-verifier Harbor"
            )
        if not plans.rules_within(item["grading_hosts"], item["recommended_allow"]):
            raise CatalogError(f"{where}: grading_hosts must lie within recommended_allow")
        task_ids: set[str] = set()
        passing = False
        for task in item["tasks"]:
            if task["task_id"] in task_ids:
                raise CatalogError(f"{where}: duplicate task_id {task['task_id']!r}")
            task_ids.add(task["task_id"])
            if mode not in GRADER_IMAGE_MODES and task["grader_image"] is not None:
                raise CatalogError(
                    f"{where}: grader_image is for patch_transfer and separate_verifier sets only"
                )
            _check_grading_network(where, item, task, platform)
            _check_grading_unanswered(where, item, task)
            _check_agent_network(where, item, task)
            _check_openshell_image(where, item, task)
            _check_storage_class(where, item, task)
            _check_security_profile(where, item, task)
            _check_evidence(where, task)
            ev = task["evidence"]
            # Model evidence in a list is a set's hosted pass (a set without reference solutions):
            # it counts at any reward, the pass proving the hosted path.
            if ev is not None and (
                ev["kind"] == "model" or ev["reward_micros"] >= item["pass_threshold_micros"]
            ):
                passing = True
        if item["status"] == "listed" and not passing and item["harness"] != QA_HARNESS:
            # A QA set has no tasks: its admission is the oracle run and the judge's calibration
            # over its signed pack.
            raise CatalogError(f"{where}: a listed set needs a task with passing evidence")
        _check_exclusions(where, item)
        for entry in item["excluded_tasks"]:
            _check_grading_network(where, item, entry, platform, excluded=True)
            _check_grading_unanswered(where, item, entry)
            _check_storage_class(where, item, entry)
            _check_security_profile(where, item, entry)


def _check_grading_network(
    where: str,
    item: dict[str, Any],
    task: dict[str, Any],
    platform: dict[str, Any] | None,
    *,
    excluded: bool = False,
) -> None:
    """The grading-network rule: ``grading_network`` only on a task of a
    patch-transfer Harbor set, listed, or excluded with the reason ``grading_needs_network`` and
    its own ``task_id``; and then a grading network (``plans.grading_network_problem``)."""
    if plans.GRADING_NETWORK not in task:
        return
    name = f"{where} {'excluded ' if excluded else ''}task {task['task_id']}"
    if excluded and task.get("reason") != GRADING_NEEDS_NETWORK:
        raise CatalogError(
            f"{name}: {plans.GRADING_NETWORK} is on an excluded entry only with the reason "
            f"{GRADING_NEEDS_NETWORK}"
        )
    if excluded and task["task_id"] is None:
        raise CatalogError(f"{name}: an excluded entry with {plans.GRADING_NETWORK} names its task")
    if not (item["harness"] == "harbor" and item["grading"]["mode"] == "patch_transfer"):
        raise CatalogError(
            f"{name}: {plans.GRADING_NETWORK} is for a patch-transfer Harbor set's task only"
        )
    problem = plans.grading_network_problem(task[plans.GRADING_NETWORK], platform)
    if problem is not None:
        raise CatalogError(f"{name}: {problem}")


def grading_unanswered_problem(item: Any, task: Any) -> str | None:
    """Why a task's or an excluded entry's ``grading_unanswered`` is one the list's rules refuse, or
    None (no key, or a valid one): only on a patch-transfer Harbor set's entry that names its task,
    listed or excluded with any reason, without a ``grading_network``, and then
    ``plans.grading_unanswered_problem``. The offline verifier applies it to the signed entries it
    reads too."""
    if not isinstance(task, Mapping) or plans.GRADING_UNANSWERED not in task:
        return None
    grading = item.get("grading") if isinstance(item, Mapping) else None
    if (
        not isinstance(item, Mapping)
        or item.get("harness") != "harbor"
        or not isinstance(grading, Mapping)
        or grading.get("mode") != "patch_transfer"
    ):
        return f"{plans.GRADING_UNANSWERED} is for a patch-transfer Harbor set's task only"
    if not isinstance(task.get("task_id"), str):
        return f"{plans.GRADING_UNANSWERED} is only on an entry that names its task"
    if plans.GRADING_NETWORK in task:
        return f"an entry has {plans.GRADING_NETWORK} or {plans.GRADING_UNANSWERED}, not both"
    return plans.grading_unanswered_problem(task[plans.GRADING_UNANSWERED])


def _check_grading_unanswered(where: str, item: dict[str, Any], task: dict[str, Any]) -> None:
    problem = grading_unanswered_problem(item, task)
    if problem is not None:
        raise CatalogError(f"{where} task {task.get('task_id')}: {problem}")


def grading_network_entry_problem(
    item: Any, task: Any, platform: dict[str, Any] | None = None, *, excluded: bool = False
) -> str | None:
    """Why a set's task entry's ``grading_network`` is one the list's rules refuse (its place and
    its shape, ``_check_grading_network``; ``excluded`` for an ``excluded_tasks`` entry), or None
    (no key, or a valid one). The offline verifier applies it to the signed entries it reads
    (defence in depth: the publisher's ``validate_catalog`` ran it before signing); an unreadable
    set or entry is refused too."""
    if not isinstance(task, Mapping) or plans.GRADING_NETWORK not in task:
        return None
    try:
        _check_grading_network("entry", item, dict(task), platform, excluded=excluded)
    except CatalogError as exc:
        return str(exc)
    except (KeyError, TypeError, AttributeError):
        return (
            f"entry: its set's harness or grading mode, or its {plans.GRADING_NETWORK}, is "
            "unreadable"
        )
    return None


def grader_entry(set_doc: Any, task_id: Any) -> dict[str, Any] | None:
    """The served signed list's entry that gives a task's grader plan (``plans.grader_plan``):
    the task's listed entry, else its excluded entry whose reason is
    ``grading_needs_network`` or that carries ``grading_unanswered``; None when the set names
    neither (the ``none`` plan). Every run, model or oracle, takes its grader hosts from here,
    never from the caller. Malformed input gives None."""
    if not isinstance(set_doc, Mapping):
        return None
    for key in ("tasks", "excluded_tasks"):
        entries = set_doc.get(key)
        for entry in entries if isinstance(entries, list) else []:
            if (
                isinstance(entry, dict)
                and entry.get("task_id") == task_id
                and (
                    key == "tasks"
                    or entry.get("reason") == GRADING_NEEDS_NETWORK
                    or plans.GRADING_UNANSWERED in entry
                )
            ):
                return entry
    return None


# ------------------------------------- the new sets' fields

# What a set's page and batch summary lead with; absent means the pass rate. A set whose
# reward is a fraction (NL2Repo-Bench: passed hidden tests / their count) leads with the mean
# reward, shown beside the pass rate.
HEADLINES = ("pass_rate", "mean_reward")
# A set's visible labels, each with its text: ``fixed_clock`` (AutomationBench: the world's
# current time of every task without its own is fixed at the dataset's release date; records the
# tools create carry the time they are created).
SET_LABELS = ("fixed_clock",)
# A Harbor task whose agent phase runs with public egress (``*`` on 80 and 443), from a
# reviewed generator input only, never inferred. The API gives
# such a task's agent phase that plan and labels the task and its trials; the run's R does not
# change any other task's plan.
AGENT_NETWORK = "agent_network"
PUBLIC_INTERNET = "public_internet"
LABEL_TEXT_MAX = 256
# The agents a set's model runs may use, when the set's grading
# holds only for them (AutomationBench: graded in the agent's sandbox, sound only with the
# function-calling agent that has no shell). Absent: no restriction. The API and the runner refuse a
# model run of such a set with any other agent; oracle runs are unaffected.
AGENT_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
SET_AGENTS_MAX = 8


def check_set_fields(where: str, item: dict[str, Any]) -> None:
    """A known ``headline``; ``labels`` known, each with 1 to 256 characters of text,
    none twice (the schema's rules, kept here for a caller's own schema)."""
    if "headline" in item and item["headline"] not in HEADLINES:
        raise CatalogError(f"{where}: headline is one of {', '.join(HEADLINES)}")
    if "agents" in item:
        agents = item["agents"]
        if (
            not isinstance(agents, list)
            or not 1 <= len(agents) <= SET_AGENTS_MAX
            or not all(isinstance(a, str) and AGENT_NAME.fullmatch(a) for a in agents)
            or len(set(agents)) != len(agents)
        ):
            raise CatalogError(f"{where}: agents is 1 to {SET_AGENTS_MAX} distinct agent names")
    if "labels" not in item:
        return
    labels = item["labels"]
    if not isinstance(labels, list) or not labels:
        raise CatalogError(f"{where}: labels is a non-empty list when present")
    names = []
    for label in labels:
        text = label.get("text") if isinstance(label, dict) else None
        if (
            not isinstance(label, dict)
            or set(label) != {"label", "text"}
            or label["label"] not in SET_LABELS
            or not isinstance(text, str)
            or not 1 <= len(text) <= LABEL_TEXT_MAX
        ):
            raise CatalogError(f"{where}: a label is {{label: {'|'.join(SET_LABELS)}, text}}")
        names.append(label["label"])
    if len(set(names)) != len(names):
        raise CatalogError(f"{where}: a label appears twice")


def agent_network_problem(item: Any, task: Any) -> str | None:
    """Why a task's ``agent_network`` is one the list's rules refuse, or None (no key, or a
    valid one): only on a Harbor set's task, exactly ``{label: public_internet, reason}`` with 1
    to 256 characters of reason."""
    if not isinstance(task, Mapping) or AGENT_NETWORK not in task:
        return None
    if not isinstance(item, Mapping) or item.get("harness") != "harbor":
        return f"{AGENT_NETWORK} is for a Harbor set's task only"
    value = task[AGENT_NETWORK]
    reason = value.get("reason") if isinstance(value, Mapping) else None
    if (
        not isinstance(value, Mapping)
        or set(value) != {"label", "reason"}
        or value["label"] != PUBLIC_INTERNET
        or not isinstance(reason, str)
        or not 1 <= len(reason) <= LABEL_TEXT_MAX
    ):
        return f"{AGENT_NETWORK} is {{label: {PUBLIC_INTERNET}, reason}}"
    return None


def _check_agent_network(where: str, item: dict[str, Any], task: dict[str, Any]) -> None:
    problem = agent_network_problem(item, task)
    if problem is not None:
        raise CatalogError(f"{where} task {task['task_id']}: {problem}")


# A Harbor task's storage class (the shared module's ``STORAGE_CLASS_KEY`` and
# ``STORAGE_CLASSES``): the storage its isolated sandboxes run on, whatever their image's size, on a
# listed task or on an excluded entry that names its task (its re-admission oracle run then uses
# it). Optional, and absent (never null) means the rule by image size. From a reviewed generator
# input only.
STORAGE_CLASS = "storage_class"
STORAGE_CLASSES = ("scratch",)


def storage_class_problem(item: Any, task: Any) -> str | None:
    """Why a task's or an excluded entry's ``storage_class`` is one the list's rules refuse, or
    None (no key, or a valid one): only on a Harbor set's entry that names its task, one of
    ``STORAGE_CLASSES``. The offline verifier applies it to the signed entries it reads too."""
    if not isinstance(task, Mapping) or STORAGE_CLASS not in task:
        return None
    if not isinstance(item, Mapping) or item.get("harness") != "harbor":
        return f"{STORAGE_CLASS} is for a Harbor set's task only"
    if not isinstance(task.get("task_id"), str):
        return f"{STORAGE_CLASS} is only on an entry that names its task"
    value = task[STORAGE_CLASS]
    if not isinstance(value, str) or value not in STORAGE_CLASSES:
        return f"{STORAGE_CLASS} is one of {', '.join(STORAGE_CLASSES)}"
    return None


def _check_storage_class(where: str, item: dict[str, Any], task: dict[str, Any]) -> None:
    problem = storage_class_problem(item, task)
    if problem is not None:
        raise CatalogError(f"{where} task {task.get('task_id')}: {problem}")


def _signed_entry(set_doc: Any, task_id: Any) -> Mapping[str, Any] | None:
    """The signed set's entry of a task: the listed one, else the excluded one, or None."""
    if not isinstance(set_doc, Mapping):
        return None
    for key in ("tasks", "excluded_tasks"):
        entries = set_doc.get(key)
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, Mapping) and entry.get("task_id") == task_id:
                return entry
    return None


def storage_class_of(set_doc: Any, task_id: Any) -> str | None:
    """The storage class the signed set gives a task: its listed entry's, else its excluded
    entry's; None for a task without one or that the set does not name. ``CatalogError`` for a
    value the list's rules refuse."""
    entry = _signed_entry(set_doc, task_id)
    if entry is None:
        return None
    problem = storage_class_problem(set_doc, entry)
    if problem is not None:
        raise CatalogError(problem)
    return entry.get(STORAGE_CLASS)


# A task's security profile (the shared module's ``SECURITY_PROFILE_KEY`` and
# ``SECURITY_PROFILES``): the named profile its agent sandbox runs in, and why. On a listed task or
# an excluded entry that names its task (its re-admission oracle run then uses it), of a set whose
# grading runs in the agent's own sandbox. Optional, and absent (never null) means the standard
# profile. From a reviewed generator input only.
SECURITY_PROFILE = "security_profile"
SECURITY_PROFILES = ("chroot-v1", "traceme-v1")


def security_profile_problem(item: Any, task: Any) -> str | None:
    """Why a task's or an excluded entry's ``security_profile`` is one the list's rules refuse, or
    None (no key, or a valid one): only on a shared-mode Harbor set's entry that names its task,
    exactly ``{name, reason}`` with a name of ``SECURITY_PROFILES`` and 1 to 256 characters of
    reason. The offline verifier applies it to the signed entries it reads too."""
    if not isinstance(task, Mapping) or SECURITY_PROFILE not in task:
        return None
    grading = item.get("grading") if isinstance(item, Mapping) else None
    if (
        not isinstance(item, Mapping)
        or item.get("harness") != "harbor"
        or not isinstance(grading, Mapping)
        or grading.get("mode") != "shared"
    ):
        return f"{SECURITY_PROFILE} is for a shared-mode Harbor set's task only"
    if not isinstance(task.get("task_id"), str):
        return f"{SECURITY_PROFILE} is only on an entry that names its task"
    value = task[SECURITY_PROFILE]
    reason = value.get("reason") if isinstance(value, Mapping) else None
    if (
        not isinstance(value, Mapping)
        or set(value) != {"name", "reason"}
        or not isinstance(value["name"], str)
        or value["name"] not in SECURITY_PROFILES
        or not isinstance(reason, str)
        or not 1 <= len(reason) <= LABEL_TEXT_MAX
    ):
        return f"{SECURITY_PROFILE} is {{name: {'|'.join(SECURITY_PROFILES)}, reason}}"
    return None


def _check_security_profile(where: str, item: dict[str, Any], task: dict[str, Any]) -> None:
    problem = security_profile_problem(item, task)
    if problem is not None:
        raise CatalogError(f"{where} task {task.get('task_id')}: {problem}")


def security_profile_of(set_doc: Any, task_id: Any) -> dict[str, str] | None:
    """The security profile the signed set gives a task, ``{name, reason}``: its listed entry's,
    else its excluded entry's; None for a task without one or that the set does not name.
    ``CatalogError`` for a value the list's rules refuse."""
    entry = _signed_entry(set_doc, task_id)
    if entry is None:
        return None
    problem = security_profile_problem(set_doc, entry)
    if problem is not None:
        raise CatalogError(problem)
    value = entry.get(SECURITY_PROFILE)
    return dict(value) if value is not None else None


# A Harbor task's image for the agent of an OpenShell variant run (``sandbox_variant:
# "openshell"``): the task's own build whose record names the role variant ``openshell_ready``,
# made over its ``agent_ready``. Optional, and absent (never null) on a task without one: a variant
# run of such a task is refused at create (``errors.VARIANT_NOT_AVAILABLE``). Never on a task of a
# set that is not Harbor or is graded ``separate_verifier`` (the variant has no grader TD). A
# standard run never reads it, and it never enters an evidence key (oracle evidence comes from
# standard runs only). The candidate catalog keys the build by its role variant,
# ``images.openshell_ready``, as it keys ``agent_ready`` and ``grader_ready``.
OPENSHELL_READY = "openshell_ready"
OPENSHELL_IMAGE = "openshell_image"
_OPENSHELL_IMAGE_KEYS = {
    "repository",
    "manifest_digest",
    "build_record_sha256",
    "upstream_reference",
}
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def openshell_image_problem(item: Any, task: Any) -> str | None:
    """Why a task's ``openshell_image`` is one the list's rules refuse, or None (no key, or a
    valid one): only on a task of a Harbor set not graded ``separate_verifier``, whose ``image``
    is set; exactly ``{repository,
    manifest_digest, build_record_sha256, upstream_reference}``, a build (by its record sha) in
    the task's own ``sandbox/tasks/<set>/<task>/openshell_ready`` repository, with a null
    ``upstream_reference`` (its base is the task's ``agent_ready``, which its build record
    names)."""
    if not isinstance(task, Mapping) or OPENSHELL_IMAGE not in task:
        return None
    if not isinstance(item, Mapping) or item.get("harness") != "harbor":
        return f"{OPENSHELL_IMAGE} is for a Harbor set's task only"
    grading = item.get("grading")
    if isinstance(grading, Mapping) and grading.get("mode") == SEPARATE_VERIFIER:
        return f"{OPENSHELL_IMAGE} is not for a task of a {SEPARATE_VERIFIER} set"
    if task.get("image") is None:
        return f"{OPENSHELL_IMAGE} needs the task's image, over which it is built"
    value = task[OPENSHELL_IMAGE]
    set_id, task_id = item.get("set_id"), task.get("task_id")
    wanted = (
        build_repository(set_id, task_id, OPENSHELL_READY)
        if isinstance(set_id, str) and isinstance(task_id, str)
        else None
    )
    if (
        not isinstance(value, Mapping)
        or set(value) != _OPENSHELL_IMAGE_KEYS
        or wanted is None
        or value["repository"] != wanted
        or not isinstance(value["manifest_digest"], str)
        or not _DIGEST.fullmatch(value["manifest_digest"])
        or not isinstance(value["build_record_sha256"], str)
        or not _SHA256.fullmatch(value["build_record_sha256"])
        or value["upstream_reference"] is not None
    ):
        return (
            f"{OPENSHELL_IMAGE} is a build in the task's own {OPENSHELL_READY} repository: "
            "{repository, manifest_digest, build_record_sha256, upstream_reference: null}"
        )
    return None


def _check_openshell_image(where: str, item: dict[str, Any], task: dict[str, Any]) -> None:
    problem = openshell_image_problem(item, task)
    if problem is not None:
        raise CatalogError(f"{where} task {task['task_id']}: {problem}")


def run_agent_image(task: Mapping[str, Any], *, variant: bool) -> Any:
    """A listed task's image entry for a run's agent: its ``openshell_image`` for an
    OpenShell variant run or one in installed-CLI root mode (``variant``: a run whose agent is an
    installed CLI the image holds; None when the task has none), else its ``image``."""
    return task.get(OPENSHELL_IMAGE) if variant else task.get("image")


# ------------------------------------------- SL-13 exclusion reasons

# The precise reasons a reviewed fact gives (catalog/exclusions.json):
# the task needs what the hosted sandbox posture refuses
# (chroot, ptrace); it fails at its pin because an unpinned upstream input changed; its own tests
# call live third-party hosts at grading and it has no grading network. The names are
# provisional: each is this one constant.
SANDBOX_RESTRICTION = "sandbox_restriction"
# Terminal-Bench 3.0/4.0/4.1:
# a task the sandbox cannot host by its shape, from reviewed facts only: several
# containers (an environment compose file) or a GPU.
MULTI_CONTAINER = "multi_container"
GPU_REQUIRED = "gpu_required"
UPSTREAM_DRIFT = "upstream_drift"
GRADING_NEEDS_NETWORK = "grading_needs_network"
# The exclusion reasons, in the generator's precedence: the first five are hard
# (``generate.py`` takes them over any evidence); the reviewed facts' reasons sit where a fact
# names the cause of a failure more precisely than the outcome-derived reason after them.
EXCLUSION_REASONS = (
    "leak_check_refused",
    "image_too_large",
    "payload_too_large",
    "build_failed",
    "hub_tree_differs_from_pin",
    MULTI_CONTAINER,
    GPU_REQUIRED,
    "pending_image_roll",
    "start_failed",
    "install_offline_failed",
    "grading_host_denied",
    GRADING_NEEDS_NETWORK,
    "oracle_host_not_folded",
    SANDBOX_RESTRICTION,
    UPSTREAM_DRIFT,
    "upstream_known_oracle_issue",
    "oracle_failed",
    "not_seeded",
)


def _check_exclusions(where: str, item: dict[str, Any]) -> None:
    """As the API's start checks it: exactly one id per entry, no task both listed
    and excluded, none excluded twice, and ``excluded.other`` (when set) equal to the number of
    entries."""
    for entry in item["excluded_tasks"]:
        if (entry["task_id"] is None) == (entry["upstream_reference"] is None):
            raise CatalogError(
                f"{where}: an excluded_tasks entry needs exactly one of task_id and "
                "upstream_reference"
            )
    listed = {task["task_id"] for task in item["tasks"]}
    both = sorted(listed & {entry["task_id"] for entry in item["excluded_tasks"]})
    if both:
        raise CatalogError(f"{where}: task {both[0]} is both listed and excluded")
    ids = Counter(e["task_id"] or e["upstream_reference"] for e in item["excluded_tasks"])
    twice = sorted(task for task, times in ids.items() if times > 1)
    if twice:
        raise CatalogError(f"{where}: task {twice[0]} is excluded twice")
    other = item["excluded"]["other"]
    if other is not None and other != len(item["excluded_tasks"]):
        raise CatalogError(f"{where}: excluded.other differs from the excluded_tasks count")


def same_identity(image: dict[str, Any] | None, identity: dict[str, Any] | None) -> bool:
    """Whether an evidence key's identity names a task-list image entry: the same record sha for
    a build entry, the same ``repository@manifest_digest`` (import branch) for an import entry
    (the API's start check)."""
    if image is None or identity is None:
        return image is None and identity is None
    if (image["repository"], image["manifest_digest"]) != (
        identity["repository"],
        identity["manifest_digest"],
    ):
        return False
    if image.get("build_record_sha256") is not None:
        return (
            identity["kind"] == "build"
            and identity["build_record_sha256"] == image["build_record_sha256"]
        )
    return identity["kind"] == "import"


def _check_evidence(where: str, task: dict[str, Any]) -> None:
    """The key is required on oracle evidence and absent otherwise, and
    it names its own entry (task id and identities). The full comparison with the expected key
    (cohort, plans, tree) is the generator's."""
    evidence = task["evidence"]
    if evidence is None:
        return
    name = f"{where} task {task['task_id']}"
    if evidence["kind"] != "oracle":
        if "key" in evidence:
            raise CatalogError(f"{name}: only oracle evidence carries a key")
        return
    key = evidence.get("key")
    if key is None:
        raise CatalogError(f"{name}: oracle evidence needs its key")
    if key["task_id"] != task["task_id"]:
        raise CatalogError(f"{name}: the evidence key names another task")
    if not same_identity(task["image"], key["agent_image"]):
        raise CatalogError(f"{name}: the evidence key's agent image is not the entry's image")
    if not same_identity(task["grader_image"], key["grader_image"]):
        raise CatalogError(f"{name}: the evidence key's grader image is not the entry's")


def expected_plans(
    harness: str,
    grading_mode: str,
    allow: list[dict[str, Any]],
    task: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The evidence key's ``plans`` for a set's R: the hosted plans' digests (no
    phase is widened for the oracle). The grader of a patch-transfer task has the task's grader
    plan (``plans.grader_plan``: the ``none`` plan, or its ``grading_network``'s),
    whatever R is; ``task`` is the entry, and without it (the generator's call
    before it lists networked tasks) the ``none`` plan, as before. A separate verifier's grader
    has the hosted grader plan for R (``plans.hosted_plan``: setup ``[]`` while the artifacts are
    uploaded, then the test run on R; the ``none`` plan for an empty R)."""
    agent = plans.plan_sha256(plans.hosted_plan(harness, "agent", grading_mode, allow))
    grader = None
    if grading_mode == "patch_transfer":
        grader = plans.plan_sha256(plans.grader_plan(task or {}))
    elif grading_mode == SEPARATE_VERIFIER:
        grader = plans.plan_sha256(plans.hosted_plan(harness, "grader", grading_mode, allow))
    return {"agent": agent, "grader": grader}


# ------------------------------------------------ before a list is signed

# The Harbor sets whose benchmark has no reference solutions: their tasks list without a reference
# run (each set's note says so).
SETS_WITHOUT_REFERENCES = ("automationbench-public",)


# ------------------------------------------------ the evidence tree


def evidence_tree(harness: str, set_id: str, *, task_dir: str | Path | None = None) -> str:
    """The evidence key's ``tree_sha256`` and the runner build record's ``tasks[].tree_sha256``:
    one function for the seeding tool, the generator and the
    runner record. A Harbor set: the tree of the task directory the trial uses (equal to its
    build record's ``source.tree_sha256``)."""
    if harness != "harbor":
        raise CatalogError(f"{set_id}: a {harness} set has no evidence tree")
    if task_dir is None:
        raise CatalogError(f"{set_id}: the evidence tree needs the task directory")
    from chutes_sandboxes.tree import TreeError, tree_sha256

    try:
        return str(tree_sha256(Path(task_dir)))
    except TreeError as exc:
        raise CatalogError(f"{set_id}: {exc}") from None


def load_catalog(path: Path = CATALOG_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def find_set(doc: dict[str, Any], set_id: str) -> dict[str, Any]:
    for item in doc["sets"]:
        if item["set_id"] == set_id:
            return item
    raise CatalogError(f"task_not_listed: set {set_id!r} is absent from the static list")


def find_task(set_doc: dict[str, Any], task_id: str) -> dict[str, Any]:
    for task in set_doc["tasks"]:
        if task["task_id"] == task_id:
            return task
    raise CatalogError(f"task_not_listed: task {task_id!r} is absent from {set_doc['set_id']!r}")


# ------------------------------------------------ the private candidate catalog

# The build, verify, materialize and seeding stages take a catalog by path and sha256 and accept
# either document, told apart by ``schema``. The candidate catalog lists every task at each
# Harbor set's pin; the API's task-list model refuses its schema, so it can never be installed.
TASK_LIST_SCHEMA = "chutes.sandbox-task-list.v1"
CANDIDATE_SCHEMA = "chutes.sandbox-candidate-catalog.v1"
CANDIDATE_SCHEMA_PATH = REPO_ROOT / "catalog/candidate.schema.json"
CANDIDATE_VARIANTS = ("agent_ready", "grader_ready", OPENSHELL_READY)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def is_candidate(doc: Any) -> bool:
    return isinstance(doc, dict) and doc.get("schema") == CANDIDATE_SCHEMA


def harbor_task_path(set_path: str, task_id: str) -> str:
    """A Harbor task's path in its set's repository: ``<set path>/<task_id>``."""
    return f"{set_path.rstrip('/')}/{task_id}".lstrip("/")


def install_required(cset: dict[str, Any], task: dict[str, Any]) -> bool:
    """Whether support needs the grader install exec's exit
    0 without a timeout. Decided from the pinned candidate entry (``has_install_step``, from the
    task's test.sh at the pin), never from whether install evidence exists. Only a Harbor
    patch-transfer task has the exec; a flag that is not ``False`` counts as required."""
    return (
        cset["harness"] == "harbor"
        and cset["grading_mode"] == "patch_transfer"
        and task.get("has_install_step") is not False
    )


def build_repository(set_id: str, task_id: str, variant: str) -> str:
    """The registry repository of a task build (the builder's ``repository_for``)."""
    return f"sandbox/tasks/{set_id.lower()}/{task_id.lower()}/{variant}"


def load_catalog_file(
    path: str | Path, sha256: str, *, platform: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Read a task list or a candidate catalog pinned by ``sha256``. The file's bytes
    must hash to the pin; its ``schema`` must name one of the two documents; a candidate catalog
    is validated in full. Any refusal is a ``CatalogError``."""
    if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
        raise CatalogError("the catalog sha256 pin must be 64 lower-case hex characters")
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise CatalogError(f"catalog {path}: {type(exc).__name__}") from None
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        raise CatalogError(f"catalog sha256 mismatch: {path} is {actual}, the pin is {sha256}")
    try:
        doc = json.loads(data)
    except ValueError as exc:
        raise CatalogError(f"catalog {path}: not JSON ({exc})") from None
    if is_candidate(doc):
        try:
            validate_candidate(doc, platform=platform)
        except jsonschema.ValidationError as exc:
            raise CatalogError(f"candidate catalog {path}: {exc.message}") from None
    elif not isinstance(doc, dict) or doc.get("schema") != TASK_LIST_SCHEMA:
        raise CatalogError(f"{path} is neither a task list nor a candidate catalog")
    return doc


def validate_candidate(
    doc: dict[str, Any],
    *,
    schema: dict[str, Any] | None = None,
    platform: dict[str, Any] | None = None,
) -> None:
    """Raise ``CatalogError`` (or ``jsonschema.ValidationError``) when ``doc`` is not a valid
    candidate catalog.

    Beyond the schema: unique set and task ids; rules by the shared validator, never ``*``;
    Harbor tasks at ``<set path>/<task_id>`` whose images are builds in their own
    ``sandbox/tasks/<set>/<task>/<variant>`` repository; a grader image only on a
    patch-transfer set; ``has_install_step`` on every task of a Harbor patch-transfer set and
    nowhere else (``generate.py candidate`` writes it false on a set of
    ``harbor_install.INSTALL_EVIDENCE_EXEMPT_SETS``); a source by ``source_problem`` (a generated source: a
    Harbor set's, pinned by its archive's sha256, at ``tasks``); an ``openshell_ready`` image (optional,
    a build in its own repository) only beside the task's ``agent_ready``, over which it is built,
    and never on a ``separate_verifier`` set."""
    jsonschema.validate(
        doc, schema or load_schema(CANDIDATE_SCHEMA_PATH), cls=jsonschema.Draft202012Validator
    )
    by_id: dict[str, dict[str, Any]] = {}
    for set_index, item in enumerate(doc["sets"]):
        set_id = item["set_id"]
        where = f"sets[{set_index}] ({set_id})"
        if set_id in by_id:
            raise CatalogError(f"{where}: duplicate set_id")
        by_id[set_id] = item
        _check_rules(item["recommended_allow"], f"{where}.recommended_allow", platform)
        problem = source_problem(item["harness"], item["source"], candidate=True)
        if problem is not None:
            raise CatalogError(f"{where}: {problem}")
        seen: set[str] = set()
        for task in item["tasks"]:
            task_id = task["task_id"]
            if task_id in seen:
                raise CatalogError(f"{where}: duplicate task_id {task_id!r}")
            seen.add(task_id)
            images = task["images"]
            if (
                item["grading_mode"] not in GRADER_IMAGE_MODES
                and images["grader_ready"] is not None
            ):
                raise CatalogError(
                    f"{where}: {task_id}: a grader image is for patch_transfer and "
                    "separate_verifier sets"
                )
            if OPENSHELL_READY in images and images["agent_ready"] is None:
                raise CatalogError(
                    f"{where}: {task_id}: an {OPENSHELL_READY} image is built over the task's "
                    "agent_ready, which it lacks"
                )
            if OPENSHELL_READY in images and item["grading_mode"] == SEPARATE_VERIFIER:
                raise CatalogError(
                    f"{where}: {task_id}: an {OPENSHELL_READY} image is not for a task of a "
                    f"{SEPARATE_VERIFIER} set"
                )
            patch_harbor = item["harness"] == "harbor" and item["grading_mode"] == "patch_transfer"
            if patch_harbor != ("has_install_step" in task):
                raise CatalogError(
                    f"{where}: {task_id}: has_install_step is required on a Harbor "
                    "patch-transfer task, and only there"
                )
            if item["harness"] != "harbor":
                continue
            if task["path"] != harbor_task_path(item["source"]["path"], task_id):
                raise CatalogError(f"{where}: {task_id}: path is not <set path>/<task_id>")
            for variant, identity in images.items():
                if identity is not None and (
                    identity["kind"] != "build"
                    or identity["repository"] != build_repository(set_id, task_id, variant)
                ):
                    raise CatalogError(
                        f"{where}: {task_id}: {variant} is not this task's own build"
                    )


# --------------------------------------- the generated task source

# A Harbor set whose task directories our pinned generator writes from pinned upstream inputs
# (AutomationBench, NL2Repo-Bench, the CWE-bench mirror): ``source.kind`` ``generated``, ``name``
# the generator, ``pin`` the sha256 of the one archive it writes, ``path`` ``tasks``. The archive
# is an uncompressed tar holding ``GENERATED.json`` (canonical JSON, schema
# ``GENERATED_TREE_SCHEMA``) and ``tasks/<task_id>/`` Harbor task directories, of regular files,
# directories and symlinks that stay inside their task. It lives in private storage only and is
# found as ``<store>/<sha256>.tar``; no consumer fetches it from a network.
GENERATED = "generated"
GENERATED_TREE_SCHEMA = "chutes.sandbox-generated-tree.v1"
GENERATED_MANIFEST = "GENERATED.json"
GENERATED_PATH = "tasks"
GENERATED_NAME = re.compile(r"^chutes-sandboxes:(catalog/bench_[a-z0-9_]+\.py)$")
GENERATED_MANIFEST_MAX = 8 * 1024**2
_GIT_PIN = re.compile(r"^[0-9a-f]{12,40}$")
_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_FILE_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE)
GENERATED_TREE_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": GENERATED_TREE_SCHEMA,
    "type": "object",
    "additionalProperties": False,
    "required": ["schema", "set_id", "generator", "upstream", "tasks"],
    "properties": {
        "schema": {"const": GENERATED_TREE_SCHEMA},
        "set_id": {"type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,63}$"},
        "generator": {
            "type": "object",
            "additionalProperties": False,
            "required": ["module", "version"],
            "properties": {
                "module": {"type": "string", "pattern": r"^catalog/bench_[a-z0-9_]+\.py$"},
                "version": {"type": "integer", "minimum": 0},
            },
        },
        "upstream": {"type": "object"},
        "tasks": {
            "type": "array",
            "minItems": 1,
            "maxItems": 1000,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["task_id", "tree_sha256"],
                "properties": {
                    "task_id": {"type": "string", "pattern": _TASK_ID.pattern},
                    "tree_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                },
            },
        },
    },
}


# The QA methods graded by code (no judge); a QA dataset's source kind.
QA_CODE_METHODS = ("mcq_letter", "graphwalks_f1")
HF_DATASET = "hf_dataset"


def _check_qa(where: str, item: dict[str, Any]) -> None:
    """A ``qa`` set (beside the schema's shape): an ``hf_dataset`` source names the dataset its
    ``qa.source`` pins (the repository and revision); the configuration ids are distinct; the
    default samples are at most the maximum; a judge exactly for a judged method."""
    qa = item["qa"]
    source, pinned = item["source"], qa["source"]
    if source["kind"] == HF_DATASET and (source["name"], source["pin"]) != (
        pinned["name"],
        pinned["revision"],
    ):
        raise CatalogError(f"{where}: an hf_dataset source is the set's qa.source (name@revision)")
    ids = [config["id"] for config in qa["configs"]]
    if len(set(ids)) != len(ids):
        raise CatalogError(f"{where}: a qa configuration id appears twice")
    if qa["samples"]["default"] > qa["samples"]["max"]:
        raise CatalogError(f"{where}: qa.samples.default is at most qa.samples.max")
    method, judge = qa["grading"]["method"], qa["grading"]["judge"]
    if (method in QA_CODE_METHODS) != (judge is None):
        raise CatalogError(f"{where}: a judge exactly for a judged method ({method})")


def source_problem(
    harness: str, source: Mapping[str, Any], *, candidate: bool = False
) -> str | None:
    """Why a set's source is refused, or None. A ``generated`` source is a Harbor set's, pinned
    by its archive's sha256 (64 lower-case hex), named by its generator
    (``chutes-sandboxes:catalog/bench_<name>.py``) and at ``tasks``; a git source keeps its
    commit pin (12 to 40 hex). ``candidate``: the candidate catalog's field names
    (``repository``, ``commit``) instead of the task list's (``name``, ``pin``)."""
    kind = source.get("kind")
    name = source.get("repository" if candidate else "name")
    pin = source.get("commit" if candidate else "pin")
    if kind == HF_DATASET and harness != QA_HARNESS:
        return "an hf_dataset source is a qa set's only"
    if kind == GENERATED:
        if harness != "harbor":
            return "a generated source is a Harbor set's only"
        if not isinstance(pin, str) or not _SHA256.fullmatch(pin):
            return "a generated source is pinned by its archive's sha256 (64 lower-case hex)"
        if not isinstance(name, str) or not GENERATED_NAME.fullmatch(name):
            return (
                "a generated source names its generator, chutes-sandboxes:catalog/bench_<name>.py"
            )
        if source.get("path") != GENERATED_PATH:
            return f"a generated source's path is {GENERATED_PATH!r}"
        return None
    if not isinstance(pin, str) or not _GIT_PIN.fullmatch(pin):
        return f"a {kind} source is pinned to a commit (12 to 40 lower-case hex)"
    return None


class GeneratedRefused(CatalogError):
    """A generated source's archive is missing, is not the pinned bytes, or breaks the archive
    contract; nothing of it is used."""


@dataclass(frozen=True)
class GeneratedTree:
    """A checked archive: its path and sha256, its ``GENERATED.json`` and each task's tree."""

    archive: Path
    sha256: str
    manifest: dict[str, Any]
    trees: dict[str, str]


def generated_module(name: str) -> str:
    """The generator module a generated source names (``catalog/bench_<name>.py``)."""
    match = GENERATED_NAME.fullmatch(name) if isinstance(name, str) else None
    if match is None:
        raise GeneratedRefused(
            f"{name!r} names no generator (chutes-sandboxes:catalog/bench_<name>.py)"
        )
    return match.group(1)


def generated_archive(store: str | Path | None, pin: str) -> Path:
    """``<store>/<pin>.tar``, a regular file (not a link); the store is a local directory given
    by the caller (each tool's ``--generated-store``), never a network location."""
    if store is None:
        raise GeneratedRefused("a generated source is read from its store: give --generated-store")
    if not isinstance(pin, str) or not _SHA256.fullmatch(pin):
        raise GeneratedRefused("a generated source's pin is a sha256 (64 lower-case hex)")
    path = Path(store) / f"{pin}.tar"
    try:
        mode = path.lstat().st_mode
    except OSError:
        raise GeneratedRefused(f"the generated store {store} has no {pin}.tar") from None
    if not stat.S_ISREG(mode):
        raise GeneratedRefused(f"{path} is not a regular file")
    return path


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _generated_parts(member: tarfile.TarInfo) -> tuple[tuple[str, ...], str]:
    """An archive entry's path parts and kind (``file``, ``dir`` or ``link``), or a refusal: a
    clean relative name inside the layout (``GENERATED.json``, ``tasks``, ``tasks/<task_id>``
    and what lies under it), a regular file, a directory, or a symlink under a task whose target,
    as written, stays inside that task."""
    name = member.name
    parts = tuple(name.split("/"))
    if not name or name.startswith("/") or any(part in ("", ".", "..") for part in parts):
        raise GeneratedRefused(f"archive entry {name!r} is not a clean relative path")
    if member.type in _FILE_TYPES and member.sparse is None:
        kind = "file"
    elif member.type == tarfile.DIRTYPE:
        kind = "dir"
    elif member.type == tarfile.SYMTYPE:
        kind = "link"
    else:
        raise GeneratedRefused(f"archive entry {name!r} is not a file, directory or symlink")
    if parts == (GENERATED_MANIFEST,):
        if kind != "file":
            raise GeneratedRefused(f"{GENERATED_MANIFEST} is not a regular file")
        return parts, kind
    if parts[0] != GENERATED_PATH:
        raise GeneratedRefused(f"archive entry {name!r} is outside {GENERATED_MANIFEST} and tasks/")
    if len(parts) >= 2 and not _TASK_ID.fullmatch(parts[1]):
        raise GeneratedRefused(f"tasks/{parts[1]} is not a catalog task id")
    if len(parts) <= 2 and kind != "dir":
        raise GeneratedRefused(f"archive entry {name!r} is not a directory")
    if kind == "link":
        target = member.linkname
        inner = posixpath.join(*parts[2:-1]) if len(parts) > 3 else ""
        joined = posixpath.normpath(posixpath.join(inner, target)) if target else ".."
        if posixpath.isabs(target) or joined == ".." or joined.startswith("../"):
            raise GeneratedRefused(f"symlink {name!r} leads out of its task")
    return parts, kind


def _safe_dir(root: Path, path: Path) -> None:
    """Create ``path`` under ``root`` component by component, never through a link or a file."""
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if current.is_symlink() or (current.exists() and not current.is_dir()):
            raise GeneratedRefused(f"{current.relative_to(root)} is not a directory")
        current.mkdir(mode=0o755, exist_ok=True)


def _write_member(
    tf: tarfile.TarFile, member: tarfile.TarInfo, root: Path, parts: tuple[str, ...], kind: str
) -> None:
    target = root.joinpath(*parts)
    try:
        if kind == "dir":
            _safe_dir(root, target)
            return
        _safe_dir(root, target.parent)
        if kind == "link":
            os.symlink(member.linkname, target)
            return
        source = tf.extractfile(member)
        if source is None:
            raise GeneratedRefused(f"{member.name!r} has no data")
        mode = 0o755 if member.mode & 0o111 else 0o644
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(target, flags, mode), "wb") as out:
            shutil.copyfileobj(source, out, 1 << 20)
        os.chmod(target, mode)
    except OSError as exc:
        raise GeneratedRefused(f"{member.name!r} cannot be written: {type(exc).__name__}") from None


def _generated_manifest(data: bytes, set_id: str, module: str) -> dict[str, Any]:
    """``GENERATED.json``: canonical JSON with its final newline, the schema, the set's id, the
    source's generator, and its tasks sorted by id, each once."""
    try:
        doc = json.loads(data.decode("utf-8"))
        canonical = json.dumps(
            doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (UnicodeDecodeError, ValueError):
        raise GeneratedRefused(f"{GENERATED_MANIFEST} is not JSON") from None
    if (canonical + "\n").encode("utf-8") != data:
        raise GeneratedRefused(f"{GENERATED_MANIFEST} is not canonical JSON with a final newline")
    try:
        jsonschema.validate(doc, GENERATED_TREE_JSON_SCHEMA, cls=jsonschema.Draft202012Validator)
    except jsonschema.ValidationError as exc:
        raise GeneratedRefused(f"{GENERATED_MANIFEST}: {exc.message}") from None
    if doc["set_id"] != set_id:
        raise GeneratedRefused(f"{GENERATED_MANIFEST} is for {doc['set_id']!r}, not {set_id!r}")
    if doc["generator"]["module"] != module or type(doc["generator"]["version"]) is not int:
        raise GeneratedRefused(f"{GENERATED_MANIFEST}'s generator is not {module}")
    ids = [task["task_id"] for task in doc["tasks"]]
    if ids != sorted(set(ids)):
        raise GeneratedRefused(f"{GENERATED_MANIFEST}'s tasks are not sorted by task_id, each once")
    return doc


def _wanted_tasks(paths: Iterable[str]) -> frozenset[str] | None:
    """The task ids ``paths`` ask for: ``tasks/<task_id>`` each; ``tasks`` or ``""`` all (None)."""
    wanted: set[str] = set()
    for path in paths:
        if path in ("", GENERATED_PATH):
            return None
        head, _, task_id = path.partition("/")
        if head != GENERATED_PATH or not _TASK_ID.fullmatch(task_id):
            raise GeneratedRefused(f"{path!r} is not tasks or tasks/<task_id>")
        wanted.add(task_id)
    return frozenset(wanted)


def _scan_generated(
    archive: Path,
    pin: str,
    *,
    set_id: str,
    name: str,
    extract_to: Path | None = None,
    wanted: frozenset[str] | None = None,
) -> GeneratedTree:
    module = generated_module(name)
    # One open file for the digest and the read: the bytes extracted are the
    # bytes hashed, even if the store's file is replaced meanwhile.
    try:
        handle = archive.open("rb")
    except OSError as exc:
        raise GeneratedRefused(f"{archive.name} cannot be read ({exc})") from None
    with handle:
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
        actual = digest.hexdigest()
        if actual != pin:
            raise GeneratedRefused(f"{archive.name}: its sha256 is {actual}, not the pin")
        handle.seek(0)
        return _scan_open_generated(
            handle,
            archive,
            actual,
            set_id=set_id,
            module=module,
            extract_to=extract_to,
            wanted=wanted,
        )


def _scan_open_generated(
    fileobj: Any,
    archive: Path,
    actual: str,
    *,
    set_id: str,
    module: str,
    extract_to: Path | None,
    wanted: frozenset[str] | None,
) -> GeneratedTree:
    kinds: dict[tuple[str, ...], str] = {}
    manifest: bytes | None = None
    try:
        tf = tarfile.open(fileobj=fileobj, mode="r:")
    except (tarfile.TarError, OSError) as exc:
        raise GeneratedRefused(f"{archive.name} is not an uncompressed tar ({exc})") from None
    with tf:
        try:
            for member in tf:
                parts, kind = _generated_parts(member)
                if parts in kinds:
                    raise GeneratedRefused(f"archive entry {member.name!r} appears twice")
                for depth in range(1, len(parts)):
                    if kinds.get(parts[:depth], "dir") != "dir":
                        raise GeneratedRefused(f"{member.name!r} lies under a non-directory")
                kinds[parts] = kind
                if parts == (GENERATED_MANIFEST,):
                    if member.size > GENERATED_MANIFEST_MAX:
                        raise GeneratedRefused(f"{GENERATED_MANIFEST} is over its size cap")
                    handle = tf.extractfile(member)
                    manifest = handle.read() if handle is not None else b""
                elif (
                    extract_to is not None
                    and len(parts) >= 2
                    and (wanted is None or parts[1] in wanted)
                ):
                    _write_member(tf, member, extract_to, parts, kind)
        except (tarfile.TarError, EOFError) as exc:
            raise GeneratedRefused(f"{archive.name}: unreadable tar ({exc})") from None
    for parts in kinds:  # an entry listed before the link or file it lies under
        if any(kinds.get(parts[:depth], "dir") != "dir" for depth in range(1, len(parts))):
            raise GeneratedRefused(f"{'/'.join(parts)!r} lies under a non-directory")
    if manifest is None:
        raise GeneratedRefused(f"{archive.name} holds no {GENERATED_MANIFEST}")
    doc = _generated_manifest(manifest, set_id, module)
    trees = {task["task_id"]: task["tree_sha256"] for task in doc["tasks"]}
    held = {parts[1] for parts in kinds if len(parts) >= 2 and parts[0] == GENERATED_PATH}
    if held != set(trees):
        extra, missing = sorted(held - set(trees)), sorted(set(trees) - held)
        raise GeneratedRefused(
            f"{GENERATED_MANIFEST} and tasks/ differ (unlisted {extra[:3]}, absent {missing[:3]})"
        )
    for task_id in trees:
        if kinds.get((GENERATED_PATH, task_id, "task.toml")) != "file":
            raise GeneratedRefused(f"tasks/{task_id} has no task.toml")
    return GeneratedTree(archive=archive, sha256=actual, manifest=doc, trees=trees)


def read_generated(store: str | Path | None, pin: str, *, set_id: str, name: str) -> GeneratedTree:
    """Check a generated source's archive without extracting it (``extract_generated``'s
    checks before any write): its bytes against the pin, every entry, ``GENERATED.json`` (the
    set's id, the source's generator) and the task directories it names."""
    return _scan_generated(generated_archive(store, pin), pin, set_id=set_id, name=name)


def extract_generated(
    store: str | Path | None,
    pin: str,
    paths: Iterable[str],
    dest: str | Path,
    *,
    set_id: str,
    name: str,
) -> Path:
    """The one read of a generated source (``materialize.fetch_source``, ``generate.py
    candidate``, ``materialize.py harbor`` and the builder's ``batch.fetch_set``): the archive
    ``<store>/<pin>.tar``, its sha256 equal to the pin, its entries regular files, directories and
    symlinks that stay inside their task (nothing else), ``GENERATED.json`` for ``set_id`` and
    the generator ``name`` names; only the requested ``tasks/<task_id>`` paths (``tasks`` or
    ``""``: every task) are written under ``dest`` (emptied first), each task's links checked
    where they resolve and its ``tree_sha256`` equal to ``GENERATED.json``'s. Returns ``dest``,
    the checkout root (``dest/tasks/<task_id>``); any refusal leaves nothing under it."""
    wanted = _wanted_tasks(paths)
    archive = generated_archive(store, pin)
    root = Path(dest)
    if root.is_symlink():
        root.unlink()
    elif root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    from chutes_sandboxes.tree import TreeError, tree_sha256

    try:
        tree = _scan_generated(
            archive, pin, set_id=set_id, name=name, extract_to=root.resolve(), wanted=wanted
        )
        missing = sorted((wanted or frozenset()) - set(tree.trees))
        if missing:
            raise GeneratedRefused(f"the archive has no tasks/{missing[0]}")
        for task_id in sorted(tree.trees if wanted is None else wanted):
            try:
                got = tree_sha256(root / GENERATED_PATH / task_id)
            except TreeError as exc:
                raise GeneratedRefused(f"tasks/{task_id}: {exc}") from None
            if got != tree.trees[task_id]:
                raise GeneratedRefused(
                    f"tasks/{task_id}: the tree is {got}, {GENERATED_MANIFEST} says "
                    f"{tree.trees[task_id]}"
                )
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return root


# ------------------------------------------------------------ image identities

# A create's exact image identity: ("build_ref", "<build record sha256>") for a build, or
# ("image", "<repository>@<manifest_digest>") for an SL-18 import. Every consumer sends one of
# these, never ``{set_id, task_id, variant}`` (which the API resolves to the latest
# registration), so a newer registration never changes what a listed task runs.
ImageSource = tuple[str, str]
SOURCE_KINDS = ("build_ref", "image")


def image_source(entry: dict[str, Any] | None) -> ImageSource | None:
    """The identity of a task-list image entry: a build by its record sha, an import by
    ``repository@manifest_digest``, ``None`` for a null entry."""
    if not entry:
        return None
    sha = entry.get("build_record_sha256")
    if sha:
        return ("build_ref", str(sha))
    return ("image", f"{entry['repository']}@{entry['manifest_digest']}")


def create_fields(source: ImageSource) -> dict[str, str]:
    """The create body's image field for a source: ``{"build_ref": sha}`` or ``{"image": ref}``."""
    kind, value = source
    if kind not in SOURCE_KINDS or not isinstance(value, str) or not value:
        raise ValueError(f"not an image source: {source!r}")
    return {kind: value}


def task_images(set_doc: dict[str, Any], task_id: str) -> dict[str, ImageSource | None]:
    """A listed task's agent and grader identities from a task list (the runner's installed
    catalog, or the seeding tool's)."""
    task = find_task(set_doc, task_id)
    return {
        "agent": image_source(task.get("image")),
        "grader": image_source(task.get("grader_image")),
    }


def listed_task_source(doc: dict[str, Any], set_id: str, task_id: str) -> ImageSource:
    """Direct Harbor's ``catalog_set``: the task's agent identity from ``GET /v1/sets``. A name
    that is not a task of the set, or a task whose image is null, is refused before any sandbox
    exists."""
    try:
        task = find_task(find_set(doc, set_id), task_id)
    except CatalogError as exc:
        raise ChutesRequestError("task_not_listed", str(exc)) from None
    source = image_source(task.get("image"))
    if source is None:
        raise ChutesRequestError(
            "image_build_required", f"task {task_id!r} of {set_id!r} has no registered image"
        )
    return source


def upstream_build_source(doc: dict[str, Any], image: str) -> ImageSource | None:
    """Direct use: the record sha of the listed **build** whose ``upstream_reference``
    equals ``image`` normalised as the API normalises it; ``None`` when none does. Two listed builds
    with that reference and different record shas are refused (``image_ambiguous``)."""
    try:
        wanted = normalize(image)
    except InvalidReference:
        return None
    shas = sorted(
        {
            str(entry["build_record_sha256"])
            for item in doc.get("sets") or []
            for task in item.get("tasks") or []
            for entry in [task.get("image") or {}]
            if entry.get("build_record_sha256") and entry.get("upstream_reference") == wanted
        }
    )
    if len(shas) > 1:
        raise ChutesRequestError(
            "image_ambiguous", f"{image!r} is the upstream reference of {len(shas)} listed builds"
        )
    return ("build_ref", shas[0]) if shas else None


# ------------------------------------------------- the served task list and its statement

# A set's identity or allowlist from ``GET /v1/sets`` is used only after the
# catalog statement (``GET /v1/sets/statement``) verifies over the reply's raw bytes.


class CatalogUnsigned(ChutesPlatformFault):
    """``catalog_unsigned``: the served task list is not one the catalog statement signs for this
    stack (no trust inputs, no statement, a statement that does not verify over the raw bytes, or
    a lower sequence than this user has accepted). A pre-start platform fault, never a scored
    failure."""

    def __init__(self, message: str) -> None:
        super().__init__("catalog_unsigned", message)


@dataclass(frozen=True)
class ServedCatalog:
    """A verified ``GET /v1/sets``: the task list parsed from the signed bytes, with the
    statement's envelope sha256 and sequence and the trust it verified under."""

    document: dict[str, Any]
    statement_sha256: str
    sequence: int
    environment: str
    audience: str


_SERVED: dict[str, ServedCatalog] = {}
_SERVED_LOCK = threading.Lock()


async def served_catalog(
    client: Any, *, environ: Mapping[str, str] | None = None, now: float | None = None
) -> ServedCatalog:
    """``GET /v1/sets`` once per process and API base URL (the API serves the task list it loaded at
    start), verified by its catalog statement: the trust inputs (``trust.catalog.catalog_trust``,
    from ``environ``, by default the process environment) before any request; the raw reply
    bytes (``sets_raw``) and the statement (``sets_statement``); ``verify_statement`` over those
    bytes at ``now``; the remembered sequence. Only then are the bytes parsed and cached.

    Raises ``CatalogUnsigned`` for a statement that is absent (404) or does not verify, or when
    ``cryptography`` is not installed, and the client's ``ApiError`` or ``TransportFailure`` for
    a failed read."""
    from chutes_sandboxes.client import ApiError

    with _SERVED_LOCK:
        cached = _SERVED.get(client.base_url)
    if cached is not None:
        return cached
    try:
        # Here, not at module load (the module docstring): it imports cryptography.
        from chutes_sandboxes.trust import catalog as trust_catalog
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] != "cryptography":
            raise
        raise CatalogUnsigned(str(exc)) from None
    try:
        trust = trust_catalog.catalog_trust(client.base_url, environ)
    except trust_catalog.StatementError as exc:
        raise CatalogUnsigned(str(exc)) from None
    raw = await client.sets_raw()
    try:
        envelope = await client.sets_statement()
    except ApiError as exc:
        if exc.status == 404:
            raise CatalogUnsigned("the API serves no catalog statement for GET /v1/sets") from None
        raise
    try:
        verified = trust_catalog.verify_statement(
            envelope,
            raw,
            key_pem=trust.key_pem,
            environment=trust.environment,
            audience=trust.audience,
            now=time.time() if now is None else now,
        )
    except trust_catalog.StatementError as exc:
        raise CatalogUnsigned(f"GET /v1/sets ({trust.key_source} key): {exc}") from None
    remember_sequence(trust.audience, verified.sequence, environ=environ)
    served = ServedCatalog(
        document=verified.task_list,
        statement_sha256=verified.sha256,
        sequence=verified.sequence,
        environment=verified.environment,
        audience=verified.audience,
    )
    with _SERVED_LOCK:
        _SERVED[client.base_url] = served
    return served


async def served_sets(
    client: Any, *, environ: Mapping[str, str] | None = None, now: float | None = None
) -> dict[str, Any]:
    """The verified ``GET /v1/sets`` document (``served_catalog``)."""
    return (await served_catalog(client, environ=environ, now=now)).document


def forget_served_sets() -> None:
    with _SERVED_LOCK:
        _SERVED.clear()


# The highest statement sequence this user has accepted per origin (the statement's audience),
# kept best effort in ``<user cache dir>/chutes-sandboxes/catalog-sequence.json``. A lower one is
# a rollback and fails; a file that cannot be read or written is ignored with a warning.
SEQUENCE_SCHEMA = "chutes.sandbox-catalog-sequence.v1"
SEQUENCE_PATH = ("chutes-sandboxes", "catalog-sequence.json")
_SEQUENCE_LOCK = threading.Lock()


def user_cache_dir(environ: Mapping[str, str] | None = None) -> Path | None:
    """The user's cache directory: ``XDG_CACHE_HOME`` (absolute) or ``~/.cache``,
    ``~/Library/Caches`` on macOS, ``%LOCALAPPDATA%`` on Windows; ``None`` when there is none."""
    source: Mapping[str, str] = os.environ if environ is None else environ
    if sys.platform == "win32":
        local = source.get("LOCALAPPDATA")
        return Path(local) if local else None
    try:
        home = Path.home()
    except (RuntimeError, KeyError):
        home = None
    if sys.platform == "darwin":
        return home / "Library" / "Caches" if home else None
    xdg = source.get("XDG_CACHE_HOME")
    if xdg and os.path.isabs(xdg):
        return Path(xdg)
    return home / ".cache" if home else None


def sequence_file(environ: Mapping[str, str] | None = None) -> Path | None:
    base = user_cache_dir(environ)
    return None if base is None else base.joinpath(*SEQUENCE_PATH)


def _read_sequences(path: Path, *, quiet: bool = False) -> dict[str, int] | None:
    """The file's floors; ``{}`` when it does not exist or is not a sequence file (it is then
    replaced); ``None`` when it cannot be read. ``quiet`` logs nothing (the re-read before a
    write)."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        if not quiet:
            LOG.warning(
                "catalog sequence file %s cannot be read (%s); the rollback check is skipped",
                path,
                type(exc).__name__,
            )
        return None
    try:
        doc = json.loads(data)
        origins = doc["origins"] if doc["schema"] == SEQUENCE_SCHEMA else None
        if not isinstance(origins, dict) or not all(
            isinstance(k, str) and type(v) is int and v >= 1 for k, v in origins.items()
        ):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        if not quiet:
            LOG.warning("catalog sequence file %s is not a sequence file; it is replaced", path)
        return {}
    return dict(origins)


def _write_sequences(path: Path, floors: dict[str, int]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Another process may have accepted a higher sequence since this one read the file.
        for origin, sequence in (_read_sequences(path, quiet=True) or {}).items():
            floors[origin] = max(sequence, floors.get(origin, 0))
        doc = {"origins": dict(sorted(floors.items())), "schema": SEQUENCE_SCHEMA}
        temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}")
        temporary.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    except OSError as exc:
        LOG.warning(
            "catalog sequence file %s cannot be written (%s); the sequence is not remembered",
            path,
            type(exc).__name__,
        )


def remember_sequence(
    origin: str, sequence: int, *, environ: Mapping[str, str] | None = None
) -> None:
    """Refuse (``CatalogUnsigned``) a sequence lower than the highest accepted for ``origin``,
    else remember it when it is higher."""
    path = sequence_file(environ)
    if path is None:
        LOG.warning("no user cache directory; the catalog statement sequence is not remembered")
        return
    with _SEQUENCE_LOCK:
        floors = _read_sequences(path)
        if floors is None:
            return
        accepted = floors.get(origin)
        if accepted is not None and sequence < accepted:
            raise CatalogUnsigned(
                f"catalog statement sequence {sequence} for {origin} is older than the "
                f"accepted {accepted}"
            )
        if accepted is not None and sequence == accepted:
            return
        floors[origin] = sequence
        _write_sequences(path, floors)
