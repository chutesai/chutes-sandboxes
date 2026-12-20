"""Batches of hosted runs: the definitions the API and the client share.

A batch selects tasks by catalog reference and runs them as a queue of ordinary hosted runs
("children"), each within one run's limits. This module is the one definition of what both sides
compute from the same inputs; chutes-api holds a byte copy (``api/sandbox/batch_rules.py``) and
both run the shared vectors ``batch_rules_v1.json`` against it:

* ``resolve(selection, task_list_bytes)``: the selection's task ids, in catalog order (a pasted
  list in its own order);
* the batch descriptor (``chutes.sandbox-batch.v1``), its digest, and each child run's
  ``client_nonce``, ``sha256("chutes.sandbox-batch-child.v1\\n" + descriptor sha256 + "\\n" +
  index)``: the run spec signs it, so every child's place in its batch is in TD-signed data;
* the re-run rule over a trial: ``one_rerun_v1`` (one re-run for a platform fault, a runner lost
  or restarted during the trial, a provider or instance failure the runner names, never for a
  wrong answer, an agent timeout, a budget cap or an attestation failure), ``one_rerun_v2``
  (``one_rerun_v1`` and, in the same forms as a 529's, a call still answered 429, 502, 503 or 504
  at its deadline, an encrypted call whose connection ended before a reply, and the provider
  faults the runner resends and then names: a request that could not be sent, and a plaintext
  5xx other than 502, 503, 504 and 529; and a call
  that found no attested instance once the runner's on-demand attestation was exhausted: the
  run's evidence budget spent, or the call's deadline), ``provider_rerun_v3`` (every trial
  that is not scored for a provider cause, ``not_scored_cause``, re-run up to
  ``PROVIDER_RERUNS`` times, and a graded trial with provider latency once) or ``none`` (strict
  one-shot). A batch's rule is in its descriptor, which its runs' nonces bind, so a rule's
  meaning never changes: a new reading is a new rule. The API applies it to the trial as it
  decided it; verify-batch to the trial as the runner signed it (its ``trial_result`` and the
  claim that result binds), never to the API's published result;
* whether a trial is scored (``not_scored_cause``): a trial counts against the model only when the
  benchmark's verifier graded the model's work; a provider or platform failure before that is
  not scored, with its cause;
* each task's scored trial and the score over the whole selection (under ``provider_rerun_v3``
  over the tasks that are scored);
* a batch of QA runs: its selection over a QA configuration's item ids
  (``resolve_items``), its descriptor's ``settings.qa`` (``qa_settings``), the rules it may name
  (``QA_RERUN_RULES``) and the result keys every rules view keeps (``SCORED_RESULT_KEYS``).

Standard library only: the module is copied byte for byte.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, TypeGuard

RULES_VERSION = "chutes.sandbox-batch-rules.v1"
DESCRIPTOR_SCHEMA = "chutes.sandbox-batch.v1"
MANIFEST_SCHEMA = "chutes.sandbox-batch-manifest.v1"
CHILD_NONCE_PREFIX = "chutes.sandbox-batch-child.v1"

KIND_ALL = "all"
KIND_FILTER = "filter"
KIND_SAMPLE = "sample"
KIND_LIST = "list"
KINDS = (KIND_ALL, KIND_FILTER, KIND_SAMPLE, KIND_LIST)
# A filter key and the task ``meta`` key that answers it. ``repos`` is also answered by the id
# rule of the SWE-bench sets (``task_repo``); the others only by ``meta``.
FILTER_KEYS = {
    "repos": "repo",
    "categories": "category",
    "difficulties": "difficulty",
    "languages": "language",
}
META_KEYS = tuple(FILTER_KEYS.values())
MAX_SET_TASKS = 1000
# A batch of QA runs selects among a QA configuration's items (a set with harness
# ``qa`` lists no tasks; its items are in its pack's index), at most this many.
MAX_QA_ITEMS = 5000
MAX_FILTER_VALUES = 256
MAX_VALUE_CHARS = 128
MAX_SEQUENCE = 2**31 - 1

SET_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
TASK_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
SHA256 = re.compile(r"[0-9a-f]{64}")
# A sample's seed: 32 to 128 lowercase hex characters, an even count (a run's client_nonce form).
SEED = re.compile(r"(?:[0-9a-f]{2}){16,64}")
CLIENT_NONCE = SEED
WALL_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")

# The repository of a SWE-bench task from its id (the documented id rule, the site picker's
# ``taskRepo`` exactly): SWE-bench Pro's ``instance_<owner>__<repo>-<40 hex>[-v...]``, tried
# first, and SWE-bench Verified's ``<owner>__<repo>-<number>``. Other ids name none.
PRO_ID = re.compile(
    r"instance_([A-Za-z0-9][A-Za-z0-9_.-]*?)__([A-Za-z0-9][A-Za-z0-9_.-]*?)"
    r"-[0-9a-f]{40}(?:-v[0-9A-Za-z]+)?"
)
VERIFIED_ID = re.compile(r"([A-Za-z0-9][A-Za-z0-9_.-]*?)__([A-Za-z0-9][A-Za-z0-9_.-]*)-[0-9]+")

RERUN_ONE = "one_rerun_v1"
RERUN_TWO = "one_rerun_v2"
RERUN_THREE = "provider_rerun_v3"
RERUN_NONE = "none"
RERUN_RULES = (RERUN_ONE, RERUN_TWO, RERUN_THREE, RERUN_NONE)
# The rules a batch of QA runs may name (the earlier two do not read a QA trial's
# latch, which lacks the gate's prefix).
QA_RERUN_RULES = (RERUN_THREE, RERUN_NONE)
CHILD_FIRST = "first"
CHILD_RERUN = "rerun"
CHILD_RESUBMIT = "resubmit"
CHILD_KINDS = (CHILD_FIRST, CHILD_RERUN, CHILD_RESUBMIT)
# Among them, the QA harness's ``direct`` agent, AutomationBench's function-calling
# agent ``automationbench-api`` and mini-swe-agent's own agent loop ``mini-swe-agent`` (the shared
# module's ``RUN_AGENTS``).
AGENTS = (
    "terminus-2",
    "oracle",
    "claude-code",
    "codex",
    "direct",
    "automationbench-api",
    "mini-swe-agent",
)
QA_AGENT = "direct"
TEE_REQUESTS = ("tdx", "sev-snp", "any")
VARIANTS = ("standard", "openshell")
DEFAULT_PORTS = (443,)

SETTINGS_KEYS = (
    "agent",
    "model",
    "egress_allow_sha256",
    "tee_requested",
    "boundary",
    "sandbox_variant",
    "candidate_catalog_sha256",
)
# A batch of QA runs (``settings.agent`` ``direct``) also names, in ``settings.qa``,
# what every child's run spec v5 signs of its QA blocks (``qa_settings``); the key is optional, so
# every earlier descriptor keeps its form and meaning.
QA_SETTINGS_KEY = "qa"
QA_SETTINGS_KEYS = ("config_id", "pack_sha256", "samples", "sampling", "judge")
DESCRIPTOR_KEYS = (
    "schema",
    "batch_id",
    "created_at",
    "selection",
    "catalog_statement_sha256",
    "tasks_sha256",
    "n_tasks",
    "settings",
    "rerun_rule",
    "client_nonce",
)


class SelectionError(ValueError):
    """A selection this definition refuses: ``reason`` names the rule, ``details`` its values."""

    def __init__(self, reason: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.reason = reason
        self.details = {"reason": reason, **details}


class DescriptorError(ValueError):
    """A batch descriptor that is not of the closed form."""


# ------------------------------------------------------------------ canonical JSON


def _check_canonical(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (bool, str, int)):
        return
    if isinstance(value, float):
        raise ValueError(f"{path}: floats have no canonical form")
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _check_canonical(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"{path}: object keys must be strings")
            _check_canonical(item, f"{path}.{key}")
        return
    raise ValueError(f"{path}: {type(value).__name__} has no canonical form")


def canonical_bytes(value: Any) -> bytes:
    """Sorted keys, compact separators, ASCII only, integers only (the house canonical form)."""
    _check_canonical(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


# ------------------------------------------------------------------ selection


def _int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _closed(value: Any, keys: Sequence[str], required: Sequence[str], path: str) -> dict:
    if not isinstance(value, dict):
        raise SelectionError("selection_invalid", f"{path} must be an object", path=path)
    extra = sorted(set(value) - set(keys))
    if extra:
        raise SelectionError(
            "selection_invalid", f"{path} has an unknown key {extra[0]}", path=f"{path}.{extra[0]}"
        )
    missing = [key for key in required if key not in value]
    if missing:
        raise SelectionError(
            "selection_invalid", f"{path} needs {missing[0]}", path=f"{path}.{missing[0]}"
        )
    return value


def _strings(value: Any, path: str, *, pattern: re.Pattern | None, maximum: int) -> list[str]:
    if not isinstance(value, list) or not value or len(value) > maximum:
        raise SelectionError(
            "selection_invalid", f"{path} must be a list of 1 to {maximum} strings", path=path
        )
    for index, item in enumerate(value):
        good = isinstance(item, str) and 1 <= len(item) <= MAX_VALUE_CHARS
        if good and pattern is not None:
            good = pattern.fullmatch(item) is not None
        if not good:
            raise SelectionError(
                "selection_invalid",
                f"{path}[{index}] is not a valid value",
                path=f"{path}[{index}]",
            )
    if len(set(value)) != len(value):
        raise SelectionError("selection_invalid", f"{path} repeats a value", path=path)
    return list(value)


def _filter(value: Any, path: str) -> dict:
    keys = tuple(FILTER_KEYS)
    _closed(value, keys, (), path)
    if not value:
        raise SelectionError("selection_invalid", f"{path} needs at least one key", path=path)
    return {
        key: sorted(_strings(value[key], f"{path}.{key}", pattern=None, maximum=MAX_FILTER_VALUES))
        for key in keys
        if key in value
    }


def parse_selection(
    value: Any, *, require_seed: bool = True, max_tasks: int = MAX_SET_TASKS
) -> dict:
    """The selection in its closed, normalized form (filter values sorted), or ``SelectionError``
    (reason ``selection_invalid``). A sample without a seed is refused unless ``require_seed`` is
    false (the API fills a generated seed before anything is resolved or signed). ``max_tasks``
    bounds a sample's ``n`` and a list's length (``MAX_QA_ITEMS`` for a QA selection)."""
    _closed(value, ("set_id", "catalog", "select"), ("set_id", "catalog", "select"), "selection")
    set_id = value["set_id"]
    if not isinstance(set_id, str) or SET_ID.fullmatch(set_id) is None:
        raise SelectionError(
            "selection_invalid", "selection.set_id is not a set id", path="selection.set_id"
        )
    catalog = _closed(
        value["catalog"],
        ("sequence", "task_list_sha256"),
        ("sequence", "task_list_sha256"),
        "selection.catalog",
    )
    sequence, sha = catalog["sequence"], catalog["task_list_sha256"]
    if not _int(sequence) or not 1 <= sequence <= MAX_SEQUENCE:
        raise SelectionError(
            "selection_invalid",
            "selection.catalog.sequence must be an integer from 1",
            path="selection.catalog.sequence",
        )
    if not isinstance(sha, str) or SHA256.fullmatch(sha) is None:
        raise SelectionError(
            "selection_invalid",
            "selection.catalog.task_list_sha256 must be a sha256",
            path="selection.catalog.task_list_sha256",
        )
    select = value["select"]
    if not isinstance(select, dict) or select.get("kind") not in KINDS:
        raise SelectionError(
            "selection_invalid",
            f"selection.select.kind must be one of {', '.join(KINDS)}",
            path="selection.select.kind",
        )
    kind = select["kind"]
    path = "selection.select"
    if kind == KIND_ALL:
        _closed(select, ("kind",), ("kind",), path)
        normalized: dict[str, Any] = {"kind": kind}
    elif kind == KIND_FILTER:
        rest = {key: item for key, item in select.items() if key != "kind"}
        normalized = {"kind": kind, **_filter(rest, path)}
    elif kind == KIND_SAMPLE:
        _closed(select, ("kind", "n", "seed", "within"), ("kind", "n"), path)
        n = select["n"]
        if not _int(n) or not 1 <= n <= max_tasks:
            raise SelectionError(
                "selection_invalid",
                f"{path}.n must be an integer from 1 to {max_tasks}",
                path=f"{path}.n",
            )
        seed = select.get("seed")
        if seed is None:
            if require_seed:
                raise SelectionError(
                    "selection_invalid", f"{path}.seed is required", path=f"{path}.seed"
                )
        elif not isinstance(seed, str) or SEED.fullmatch(seed) is None:
            raise SelectionError(
                "selection_invalid",
                f"{path}.seed must be 32 to 128 lowercase hex characters, an even count",
                path=f"{path}.seed",
            )
        within = select.get("within")
        normalized = {
            "kind": kind,
            "n": n,
            "seed": seed,
            "within": None if within is None else _filter(within, f"{path}.within"),
        }
    else:
        _closed(select, ("kind", "tasks"), ("kind", "tasks"), path)
        tasks = select["tasks"]
        if not isinstance(tasks, list) or not tasks or len(tasks) > max_tasks:
            raise SelectionError(
                "selection_invalid",
                f"{path}.tasks must list 1 to {max_tasks} task ids",
                path=f"{path}.tasks",
            )
        for index, item in enumerate(tasks):
            if not isinstance(item, str) or TASK_ID.fullmatch(item) is None:
                raise SelectionError(
                    "selection_invalid",
                    f"{path}.tasks[{index}] is not a task id",
                    path=f"{path}.tasks[{index}]",
                )
        repeated = sorted({task for task in tasks if tasks.count(task) > 1})
        if repeated:
            raise SelectionError(
                "task_repeated", "A pasted task id is listed twice", tasks=repeated[:20]
            )
        normalized = {"kind": kind, "tasks": list(tasks)}
    return {
        "set_id": set_id,
        "catalog": {"sequence": sequence, "task_list_sha256": sha},
        "select": normalized,
    }


def with_seed(selection: Mapping[str, Any], seed: str) -> dict:
    """The selection with ``seed`` filled in a sample that has none (any other unchanged)."""
    out = json.loads(json.dumps(selection))
    select = out.get("select") or {}
    if select.get("kind") == KIND_SAMPLE and select.get("seed") is None:
        select["seed"] = seed
    return out


def id_repo(task_id: str) -> str | None:
    """The repository a SWE-bench task id names (``owner/repo``), or None."""
    for rule in (PRO_ID, VERIFIED_ID):
        found = rule.fullmatch(task_id)
        if found is not None:
            return f"{found.group(1)}/{found.group(2)}"
    return None


def task_repo(task: Mapping[str, Any]) -> str | None:
    """A task's repository: its catalog ``meta.repo`` when present, else the id rule
    (``id_repo``), else None."""
    meta = task.get("meta")
    if isinstance(meta, dict) and isinstance(meta.get("repo"), str):
        return meta["repo"]
    task_id = task.get("task_id")
    return id_repo(task_id) if isinstance(task_id, str) else None


def set_repos(tasks: Sequence[Mapping[str, Any]]) -> list[dict] | None:
    """A set's repositories with their task counts, sorted by name ignoring case (the site
    picker's ``setRepos``): None unless every task names one and there are at least two. A repo
    filter is answerable only for a set that has them."""
    counts: dict[str, int] = {}
    for task in tasks:
        repo = task_repo(task)
        if repo is None:
            return None
        counts[repo] = counts.get(repo, 0) + 1
    if len(counts) < 2:
        return None
    return [{"repo": repo, "count": counts[repo]} for repo in sorted(counts, key=str.lower)]


def task_attribute(task: Mapping[str, Any], key: str) -> str | None:
    """The value a filter key reads of a task (``repos``: ``task_repo``; others: ``meta``)."""
    if key == "repos":
        return task_repo(task)
    meta = task.get("meta")
    if isinstance(meta, dict):
        value = meta.get(FILTER_KEYS[key])
        if isinstance(value, str):
            return value
    return None


def _apply_filter(tasks: Sequence[Mapping[str, Any]], spec: Mapping[str, list[str]]) -> list[str]:
    chosen = []
    for key in spec:
        unanswerable = (
            set_repos(tasks) is None
            if key == "repos"
            else any(task_attribute(task, key) is None for task in tasks)
        )
        if unanswerable:
            raise SelectionError(
                "filter_unanswerable",
                f"The pinned catalog gives this set no {FILTER_KEYS[key]} filter",
                key=key,
            )
    wanted = {key: set(values) for key, values in spec.items()}
    for task in tasks:
        if all(task_attribute(task, key) in values for key, values in wanted.items()):
            chosen.append(task["task_id"])
    return chosen


def sample_rank(seed: str, task_id: str) -> str:
    """A task's place in a sample: ``sha256(seed + "\\n" + task_id)`` (hex)."""
    return hashlib.sha256(f"{seed}\n{task_id}".encode()).hexdigest()


def sample(pool: Sequence[str], size: int, seed: str) -> list[str]:
    """The site picker's seeded sample (``sampleTasks``): the pool's ids ranked by
    ``sample_rank`` (ties by their place in the pool), the first ``size`` taken, returned in the
    pool's order."""
    ranked = sorted(range(len(pool)), key=lambda index: (sample_rank(seed, pool[index]), index))
    return [pool[index] for index in sorted(ranked[:size])]


def _set_entry(task_list_bytes: bytes, set_id: str) -> dict:
    """The task list's entry of ``set_id`` (``set_not_listed`` if absent)."""
    try:
        document = json.loads(task_list_bytes)
    except ValueError:
        raise SelectionError("catalog_unreadable", "The task list is not JSON") from None
    sets = document.get("sets") if isinstance(document, dict) else None
    for item in sets if isinstance(sets, list) else []:
        if isinstance(item, dict) and item.get("set_id") == set_id:
            return item
    raise SelectionError("set_not_listed", "The set is not in the pinned catalog", set_id=set_id)


def set_tasks(task_list_bytes: bytes, set_id: str) -> list[dict]:
    """The listed tasks of ``set_id`` in catalog order (``set_not_listed`` if absent)."""
    tasks = _set_entry(task_list_bytes, set_id).get("tasks")
    if not isinstance(tasks, list) or not all(
        isinstance(task, dict) and isinstance(task.get("task_id"), str) for task in tasks
    ):
        raise SelectionError("catalog_unreadable", "The set's tasks are not readable")
    return tasks


def resolve(selection: Any, task_list_bytes: bytes) -> list[str]:
    """The selection's task ids from the task list's exact bytes (``GET /v1/sets``, or an
    export's ``catalog/sets.json``): in catalog order, a pasted list in its own order (as the site
    picker resolves it). The bytes' sha256 must be the selection's pin (``catalog_changed``
    otherwise). Refusals: ``selection_invalid``, ``catalog_changed``, ``set_not_listed``,
    ``filter_unanswerable``, ``selection_empty``, ``sample_too_large``, ``task_not_listed``,
    ``task_repeated``."""
    chosen_selection = parse_selection(selection, require_seed=True)
    pinned = chosen_selection["catalog"]["task_list_sha256"]
    digest = hashlib.sha256(task_list_bytes).hexdigest()
    if digest != pinned:
        raise SelectionError(
            "catalog_changed",
            "The task list's sha256 is not the selection's pin",
            task_list_sha256=digest,
        )
    tasks = set_tasks(task_list_bytes, chosen_selection["set_id"])
    order = [task["task_id"] for task in tasks]
    select = chosen_selection["select"]
    kind = select["kind"]
    if kind == KIND_ALL:
        out = order
    elif kind == KIND_FILTER:
        spec = {key: value for key, value in select.items() if key != "kind"}
        out = _apply_filter(tasks, spec)
    elif kind == KIND_SAMPLE:
        pool = order if select["within"] is None else _apply_filter(tasks, select["within"])
        if select["n"] > len(pool):
            raise SelectionError(
                "sample_too_large",
                "The sample asks for more tasks than the set (or the filter) holds",
                available=len(pool),
            )
        out = sample(pool, select["n"], select["seed"])
    else:
        listed = set(order)
        unknown = [task_id for task_id in select["tasks"] if task_id not in listed]
        if unknown:
            raise SelectionError(
                "task_not_listed",
                "A pasted task id is not listed in the set",
                tasks=unknown[:20],
                count=len(unknown),
            )
        out = list(select["tasks"])
    if not out:
        raise SelectionError("selection_empty", "The selection holds no task")
    return list(out)


def resolve_items(selection: Any, task_list_bytes: bytes, item_ids: Sequence[str]) -> list[str]:
    """A QA batch's selection over its configuration's item ids, ``item_ids`` in
    the configuration's index order (the API: its pack store's index; an export: the items its
    runs signed): the task list's exact bytes pinned as for ``resolve``, the set listed with
    harness ``qa``, then ``all`` (every item, in index order), ``sample`` (without ``within``) or
    ``list`` (in its own order), at most ``MAX_QA_ITEMS``. Refusals: ``resolve``'s, and
    ``set_not_qa`` (a set of another harness) and ``filter_not_for_qa`` (a ``filter``, or a
    sample ``within``: QA items carry no catalog meta)."""
    chosen = parse_selection(selection, require_seed=True, max_tasks=MAX_QA_ITEMS)
    pinned = chosen["catalog"]["task_list_sha256"]
    digest = hashlib.sha256(task_list_bytes).hexdigest()
    if digest != pinned:
        raise SelectionError(
            "catalog_changed",
            "The task list's sha256 is not the selection's pin",
            task_list_sha256=digest,
        )
    entry = _set_entry(task_list_bytes, chosen["set_id"])
    if entry.get("harness") != "qa":
        raise SelectionError("set_not_qa", "The set is not a QA set", set_id=chosen["set_id"])
    order = list(item_ids)
    if (
        len(order) > MAX_QA_ITEMS
        or len(set(order)) != len(order)
        or not all(isinstance(item, str) and TASK_ID.fullmatch(item) for item in order)
    ):
        raise SelectionError("catalog_unreadable", "The configuration's item ids are not readable")
    select = chosen["select"]
    kind = select["kind"]
    if kind == KIND_FILTER or (kind == KIND_SAMPLE and select["within"] is not None):
        raise SelectionError(
            "filter_not_for_qa", "A QA selection takes all, a sample or a list of item ids"
        )
    if kind == KIND_ALL:
        out = order
    elif kind == KIND_SAMPLE:
        if select["n"] > len(order):
            raise SelectionError(
                "sample_too_large",
                "The sample asks for more items than the configuration holds",
                available=len(order),
            )
        out = sample(order, select["n"], select["seed"])
    else:
        listed = set(order)
        unknown = [item for item in select["tasks"] if item not in listed]
        if unknown:
            raise SelectionError(
                "task_not_listed",
                "A pasted item id is not in the configuration",
                tasks=unknown[:20],
                count=len(unknown),
            )
        out = list(select["tasks"])
    if not out:
        raise SelectionError("selection_empty", "The selection holds no item")
    return list(out)


# ------------------------------------------------------------------ descriptor and nonces


def tasks_sha256(tasks: Sequence[str]) -> str:
    """The resolved task list's digest: sha256 of its canonical JSON array."""
    return canonical_sha256(list(tasks))


def allowlist_sha256(allow: Sequence[Mapping[str, Any]]) -> str:
    """A run's allowlist digest, as ``RunView.egress_plan_sha256``: sha256 of canonical
    ``{"allow": [{host, ports}]}`` with an omitted ``ports`` as [443]."""
    return canonical_sha256(
        {
            "allow": [
                {"host": rule["host"], "ports": list(rule.get("ports", DEFAULT_PORTS))}
                for rule in allow
            ]
        }
    )


def settings_of(
    *,
    agent: str,
    model: Mapping[str, Any] | None,
    egress_allow_sha256: str,
    tee_requested: str,
    boundary: Mapping[str, Any],
    sandbox_variant: str,
    candidate_catalog_sha256: str | None,
    qa: Mapping[str, Any] | None = None,
) -> dict:
    """The descriptor's ``settings``: what every child's signed run spec must carry; ``qa`` (a
    batch of QA runs, ``qa_settings``) only when given."""
    out = {
        "agent": agent,
        "model": None if model is None else {"provider": model["provider"], "name": model["name"]},
        "egress_allow_sha256": egress_allow_sha256,
        "tee_requested": tee_requested,
        "boundary": json.loads(json.dumps(dict(boundary))),
        "sandbox_variant": sandbox_variant,
        "candidate_catalog_sha256": candidate_catalog_sha256,
    }
    if qa is not None:
        out[QA_SETTINGS_KEY] = json.loads(json.dumps(dict(qa)))
    return out


def qa_settings(spec: Mapping[str, Any]) -> dict:
    """A QA child's ``settings.qa`` from its run spec v5: the configuration (``set.qa``'s
    ``config_id`` and ``pack_sha256``) and the run's ``qa`` ``samples``, ``sampling`` and
    ``judge``, as signed. Every child of a QA batch signs the same."""
    set_qa = (spec.get("set") or {}).get("qa") or {}
    run_qa = spec.get("qa") or {}
    return json.loads(
        json.dumps(
            {
                "config_id": set_qa.get("config_id"),
                "pack_sha256": set_qa.get("pack_sha256"),
                "samples": run_qa.get("samples"),
                "sampling": run_qa.get("sampling"),
                "judge": run_qa.get("judge"),
            }
        )
    )


def _check_qa_settings(value: Any) -> None:
    if not isinstance(value, dict) or set(value) != set(QA_SETTINGS_KEYS):
        raise DescriptorError("settings.qa's keys are not the QA batch's")
    if not isinstance(value["config_id"], str) or not SET_ID.fullmatch(value["config_id"]):
        raise DescriptorError("settings.qa.config_id is not a configuration id")
    if not isinstance(value["pack_sha256"], str) or not SHA256.fullmatch(value["pack_sha256"]):
        raise DescriptorError("settings.qa.pack_sha256 is not a sha256")
    if not _int(value["samples"]) or not 1 <= value["samples"] <= 10:
        raise DescriptorError("settings.qa.samples is not 1 to 10")
    if not isinstance(value["sampling"], dict):
        raise DescriptorError("settings.qa.sampling is not an object")
    judge = value["judge"]
    if judge is not None and (
        not isinstance(judge, dict)
        or set(judge) != {"provider", "model", "settings", "template_sha256"}
        or judge["provider"] not in ("chutes", "openrouter")
    ):
        raise DescriptorError("settings.qa.judge is not null or a judge")


def descriptor(
    *,
    batch_id: str,
    created_at: str,
    selection: Mapping[str, Any],
    catalog_statement_sha256: str,
    tasks: Sequence[str],
    settings: Mapping[str, Any],
    rerun_rule: str,
    client_nonce: str | None,
) -> dict:
    """The batch descriptor ``chutes.sandbox-batch.v1`` (checked by ``check_descriptor``)."""
    qa = QA_SETTINGS_KEY in settings
    document = {
        "schema": DESCRIPTOR_SCHEMA,
        "batch_id": batch_id,
        "created_at": created_at,
        "selection": parse_selection(
            selection, require_seed=True, max_tasks=MAX_QA_ITEMS if qa else MAX_SET_TASKS
        ),
        "catalog_statement_sha256": catalog_statement_sha256,
        "tasks_sha256": tasks_sha256(tasks),
        "n_tasks": len(tasks),
        "settings": dict(settings),
        "rerun_rule": rerun_rule,
        "client_nonce": client_nonce,
    }
    check_descriptor(document)
    return document


def check_descriptor(document: Any) -> dict:
    """``document`` when it is a descriptor of the closed form, else ``DescriptorError``.
    ``settings.qa`` names a batch of QA runs (only with ``settings.agent`` ``direct``; the
    API writes it for every such batch), whose selection and ``n_tasks`` go to ``MAX_QA_ITEMS``
    and whose rule is one of ``QA_RERUN_RULES``. A descriptor without it reads as before."""
    if not isinstance(document, dict) or set(document) != set(DESCRIPTOR_KEYS):
        raise DescriptorError("the descriptor's keys are not chutes.sandbox-batch.v1's")
    if document["schema"] != DESCRIPTOR_SCHEMA:
        raise DescriptorError("the descriptor's schema is not chutes.sandbox-batch.v1")
    if not isinstance(document["batch_id"], str) or not 1 <= len(document["batch_id"]) <= 64:
        raise DescriptorError("batch_id is not an id")
    if not isinstance(document["created_at"], str) or not WALL_TIME.fullmatch(
        document["created_at"]
    ):
        raise DescriptorError("created_at is not a UTC wall time with microseconds")
    settings = document["settings"]
    qa = isinstance(settings, dict) and QA_SETTINGS_KEY in settings
    limit = MAX_QA_ITEMS if qa else MAX_SET_TASKS
    try:
        if parse_selection(document["selection"], max_tasks=limit) != document["selection"]:
            raise DescriptorError("the selection is not in its normalized form")
    except SelectionError as exc:
        raise DescriptorError(f"the selection is refused: {exc}") from None
    for key in ("catalog_statement_sha256", "tasks_sha256"):
        if not isinstance(document[key], str) or not SHA256.fullmatch(document[key]):
            raise DescriptorError(f"{key} is not a sha256")
    if not _int(document["n_tasks"]) or not 1 <= document["n_tasks"] <= limit:
        raise DescriptorError("n_tasks is out of range")
    if not isinstance(settings, dict) or set(settings) - {QA_SETTINGS_KEY} != set(SETTINGS_KEYS):
        raise DescriptorError("the settings' keys are not the descriptor's")
    if settings["agent"] not in AGENTS:
        raise DescriptorError("settings.agent is not an agent")
    if qa and settings["agent"] != QA_AGENT:
        raise DescriptorError("settings.qa is a batch of QA runs' (agent direct) only")
    if qa:
        _check_qa_settings(settings[QA_SETTINGS_KEY])
        if document["rerun_rule"] not in QA_RERUN_RULES:
            raise DescriptorError("a batch of QA runs takes provider_rerun_v3 or none")
    model = settings["model"]
    if model is not None and (
        not isinstance(model, dict)
        or set(model) != {"provider", "name"}
        or model["provider"] not in ("chutes", "openrouter")
        or not isinstance(model["name"], str)
    ):
        raise DescriptorError("settings.model is not {provider, name}")
    if (model is None) != (settings["agent"] == "oracle"):
        raise DescriptorError("settings.model is null exactly for an oracle batch")
    if not isinstance(settings["egress_allow_sha256"], str) or not SHA256.fullmatch(
        settings["egress_allow_sha256"]
    ):
        raise DescriptorError("settings.egress_allow_sha256 is not a sha256")
    if settings["tee_requested"] not in TEE_REQUESTS:
        raise DescriptorError("settings.tee_requested is not a TEE choice")
    if not isinstance(settings["boundary"], dict) or settings["boundary"].get("mode") not in (
        "isolated",
        "shared_vm",
    ):
        raise DescriptorError("settings.boundary is not a run boundary")
    if settings["sandbox_variant"] not in VARIANTS:
        raise DescriptorError("settings.sandbox_variant is not a variant")
    candidate = settings["candidate_catalog_sha256"]
    if candidate is not None and (
        not isinstance(candidate, str) or not SHA256.fullmatch(candidate)
    ):
        raise DescriptorError("settings.candidate_catalog_sha256 is not a sha256")
    if (candidate is None) != (settings["agent"] != "oracle"):
        raise DescriptorError(
            "settings.candidate_catalog_sha256 is set exactly for an oracle batch"
        )
    if document["rerun_rule"] not in RERUN_RULES:
        raise DescriptorError(
            "rerun_rule is not one_rerun_v1, one_rerun_v2, provider_rerun_v3 or none"
        )
    nonce = document["client_nonce"]
    if nonce is not None and (not isinstance(nonce, str) or not CLIENT_NONCE.fullmatch(nonce)):
        raise DescriptorError("client_nonce is not 32 to 128 lowercase hex characters")
    return document


def descriptor_sha256(document: Mapping[str, Any]) -> str:
    return canonical_sha256(dict(document))


def child_nonce(descriptor_digest: str, index: int) -> str:
    """Child ``index``'s ``client_nonce``: 64 lowercase hex characters."""
    if not isinstance(descriptor_digest, str) or not SHA256.fullmatch(descriptor_digest):
        raise ValueError("the descriptor digest must be a sha256")
    if not _int(index) or index < 0:
        raise ValueError("a child index is an integer from 0")
    text = f"{CHILD_NONCE_PREFIX}\n{descriptor_digest}\n{index}"
    return hashlib.sha256(text.encode("ascii")).hexdigest()


# ------------------------------------------------------------------ the re-run rule

# The runner's named latch forms (chutes-sandboxes gate.py; K3's select-rerun.py, the K3 fix
# runner d3f4b88f): <N> >= 1 wire attempts; <S> a 5xx other than 502, 503, 504 and 529 (an
# instance failure); <R> one of 429, 502, 503, 504.
_N = r"[1-9][0-9]*"
_S = r"(?:50[015-9]|51[0-9]|52[0-8]|5[3-9][0-9])"
RERUN_529 = re.compile(
    r"the model gate latched: (?:"
    rf"upstream 529 after {_N}(?:; the deadline passed before the send)?"
    rf"|model_attestation_unavailable; upstream 529 after {_N}; "
    r"(?:the call's deadline passed before an instance|the instance listing could not be refreshed: upstream 529)"
    r")"
)
RERUN_INSTANCE = re.compile(
    r"the model gate latched: (?:"
    r"instance failure: no reply by the call's deadline"
    rf"|instance failure: upstream {_S} after {_N}(?:; the deadline passed before the send|; no other attested instance)?"
    rf"|model_attestation_unavailable; instance failure: upstream {_S} after {_N}; "
    r"(?:the call's deadline passed before an instance|the instance listing could not be refreshed: upstream 529)"
    r")"
)
RERUN_RESENT = re.compile(
    r"the model gate latched: model_attestation_unavailable; "
    rf"upstream (?:429|502|503|504) after {_N}; the instance listing could not be refreshed: upstream 529"
)
# ``one_rerun_v2`` takes v1's forms and three more kinds the runner names. First, the 529
# rule's other three forms with the call still standing on <R> at its deadline (gate.py
# ``resent_cause``; v1 takes only the fourth, ``RERUN_RESENT``). Their finals stay
# final, as the 529's do: the trial ended during the retry wait, the listing's own bound, another
# attestation reason.
_R = r"(?:429|502|503|504)"
RERUN_RESENT_V2 = re.compile(
    r"the model gate latched: (?:"
    rf"upstream {_R} after {_N}(?:; the deadline passed before the send)?"
    rf"|model_attestation_unavailable; upstream {_R} after {_N}; "
    r"the call's deadline passed before an instance"
    r")"
)
# Second, an instance failure the runner names (gate.py ``CONNECTION_ENDED``): an encrypted
# call whose connection the far end ended before any reply, beside "no reply by the call's
# deadline".
RERUN_INSTANCE_V2 = re.compile(
    r"the model gate latched: instance failure: the connection ended before a reply"
)
# Third, the provider faults the runner names (instance failures count like a 529), each resent
# inside its call's deadline and the runner's resend bound, then named: a request
# that could not be sent (the connect or a write of it failed, so it never reached the provider;
# gate.py ``NOT_SENT``), on either path in the same form (on the encrypted path the failure is at
# Chutes' gateway, not an instance failure), there also with the 529's tails for
# why the next attempt was not sent; and on the plaintext path (non-TEE Chutes models, OpenRouter)
# a 5xx other than 502, 503, 504 and 529 (<S>). Their finals stay final, as the 529's: the trial
# ended during the retry wait, another attestation reason, trailing text, after 0.
_NOT_SENT = "the request could not be sent"
REQUEST_NOT_SENT = "request_not_sent"  # the error code of such an attempt's outcome_unknown
RERUN_FAULT_V2 = re.compile(
    r"the model gate latched: (?:"
    rf"{_NOT_SENT} after {_N}(?:; the deadline passed before the send)?"
    rf"|model_attestation_unavailable; {_NOT_SENT} after {_N}; "
    r"(?:the call's deadline passed before an instance|the instance listing could not be refreshed: upstream 529)"
    rf"|upstream {_S} after {_N}"
    r")"
)
# Fourth, a Chutes TEE model's call that found no attested instance once the
# runner's on-demand attestation was exhausted (gate.py ``ATTESTATION_BUDGET_EXHAUSTED``,
# ``DEADLINE_BEFORE_INSTANCE``): the run's evidence budget spent, or the call's deadline passed
# before an instance, with the attestation's note ``model_attestation_unavailable`` (the runner
# names its cause in the result; an earlier runner's result named only the note, which stays
# final). Bare, or after the refusal the call stood on: a 529 or <R>, an instance failure, a request
# not sent, a refused nonce or an instance gone. A ``model_attestation_failed`` latch stays a stop
# (``stop_reason``). Its finals stay final: another reason, trailing text, after 0.
_STOOD = (
    rf"(?:upstream (?:529|{_R}) after {_N}; "
    rf"|instance failure: upstream {_S} after {_N}; "
    rf"|{_NOT_SENT} after {_N}; "
    rf"|upstream 403: the invocation nonce was refused after {_N}; "
    rf"|upstream (?:404|409|410): the instance is gone after {_N}; )?"
)
RERUN_ATTESTATION_V2 = re.compile(
    r"the model gate latched: model_attestation_unavailable; "
    + _STOOD
    + rf"(?:attestation_budget_exhausted: {_N} evidence requests"
    r"|the call's deadline passed before an instance)"
)
ATTESTATION_FAILED = "the model gate latched: model_attestation_failed"
STOP_CODES = ("runner_unbound", "model_unattested")
RESENT_SHARED = (429, 502, 503, 504, 529)
INSTANCE_FAILURE_STATUSES = frozenset(range(500, 600)) - set(RESENT_SHARED)
RESENT_R12 = RESENT_SHARED + tuple(sorted(INSTANCE_FAILURE_STATUSES))
STOP_ATTESTATION = "model_attestation_failed"
STOP_E2EE = "e2ee_stop"
# A trial the runner opened and never finished because the runner was lost or restarted: the
# API's finalization (source ``api``) or verify-batch's reading of the signed chain (source
# ``runner_chain``: a signed ``trial_open`` without a signed ``trial_result``). A platform fault.
RUNNER_LOSS_CODES = ("runner_lost", "runner_restarted")
RUNNER_LOSS_SOURCES = ("api", "runner_chain")

# A trial counts against the model only when the benchmark's verifier graded the model's work. A
# trial that ended before that on a cause outside the model's work is not scored, with that cause
# (``not_scored_cause``).
NOT_SCORED_CAUSES = (
    "model_unavailable",
    "provider_overloaded",
    "provider_error",
    "billing",
    "attestation_failed",
    "platform_fault",
)
# The model provider's own causes: what ``provider_rerun_v3`` re-runs (kind ``provider``) and what
# a batch's ``model_unavailable`` pause counts.
PROVIDER_CAUSES = ("model_unavailable", "provider_overloaded", "provider_error")
NOT_SCORED = "not_scored"
# The runner's message for a trial its run's attempt deadline ended (``child.attempt_deadline_result``).
ATTEMPT_DEADLINE = "attempt_deadline"
# The runner's latch messages (gate.py; results.py ``compute_claim``): "the model gate latched: "
# then the attestation or billing note and the named cause, joined by "; ". The notes open the
# message, so each is read by its prefix whatever cause follows: ``credential_expired`` and
# ``billing_refused`` (also the fail-fast "...; an earlier call of the run was refused"),
# ``model_attestation_failed``, ``model_attestation_unavailable`` (every cause, among them "no
# listed instance is attested with an unused nonce", alone or at the call's deadline after a wait).
# Without a note the cause is the gate's ``named_cause``: a refusal the call stood on when it latched.
# A QA trial's message (``qa_trials.TrialPort.call``) is "<note>; <cause>" without the prefix (but
# for the billing notes): it is read with the prefix (``not_scored_cause``).
_LATCHED = "the model gate latched: "
_LATCH_WORDS = "the model gate latched"
# Two causes under the unavailable note are the platform's own failure, not the provider's: an
# attestation record the runner could not append, a request it could not encrypt.
_PLATFORM_NOTE = re.compile(
    _LATCHED
    + r"model_attestation_unavailable; "
    + r"(?:an attestation record was not appended|the request was not encrypted) \([^()]*\)"
)
# Two more of the platform's own failures, not scored and re-run as platform causes. A model_call
# record the runner could not append (gate.py's "accept not appended (...)" and "outcome not
# appended (...)", named in the trial's message by later runners), and a first wire attempt whose
# run hold or QA rate turn fell past the call's deadline (gate.py's ``DEADLINE_MESSAGE``, a 504
# without a latch; a QA trial's message is that text, a later Harbor trial's latch names it). No
# earlier runner wrote either text in a latch message, so no earlier trial reads differently.
RECORD_NOT_APPENDED = re.compile(_LATCHED + r"(?:accept|outcome) not appended \([^()]*\)")
DEADLINE_PASSED = "model gate: the call's deadline passed"
_DEADLINE_FORM = re.compile(r"(?:" + _LATCHED + r")?" + re.escape(DEADLINE_PASSED))
_NOTE_CAUSES = (
    (re.compile(_LATCHED + r"(?:credential_expired|billing_refused)(?:; .+)?", re.S), "billing"),
    (re.compile(_LATCHED + r"model_attestation_failed(?:; .+)?", re.S), "attestation_failed"),
    (re.compile(_LATCHED + r"model_attestation_unavailable(?:; .+)?", re.S), "model_unavailable"),
)
# The refusals that name the instance unusable (gate.py: a 403's "the invocation nonce was
# refused", a 404, 409 or 410's "the instance is gone"), anywhere in a cause: with the note, or
# (``GateState.provider_cause``) named alone when the call's deadline passed while it stood on one,
# "upstream 404: the instance is gone after 2" with or without "; the deadline passed before the
# send".
_GONE_CAUSE = re.compile(
    r"upstream 403: the invocation nonce was refused"
    r"|upstream (?:404|409|410): the instance is gone"
)
# How a resent refusal ended: after N attempts (when the deadline left no room for another, also
# "; the deadline passed before the send"), or the trial ended while the call waited to resend.
_ENDED = rf"(?: after {_N}(?:; the deadline passed before the send)?|; the trial ended during the retry wait)"
_OVERLOADED_LATCH = re.compile(_LATCHED + rf"upstream (?:429|529){_ENDED}")
_PROVIDER_ERROR_LATCH = re.compile(
    _LATCHED
    + r"(?:"
    + rf"upstream (?:50[2-4]|{_S}){_ENDED}"
    + r"|instance failure: .+"
    + rf"|{_NOT_SENT}(?: after {_N}(?:; .+)?|; the trial ended during the retry wait)"
    # The plaintext path's call without a reply by its deadline (no instance to name), and a
    # reply cut after its head, not HTTP, or the client's own timeout, on either path; and a 200
    # whose body is not a usable completion (the gate's reply faults are the provider's).
    + r"|no reply by the call's deadline"
    + r"|(?:reply cut after headers|malformed reply|no complete reply) \([A-Za-z_][A-Za-z0-9_]*\)"
    + r"|upstream 200: .+"
    + r")",
    re.S,
)
# A graded trial sealed while its encrypted call waited for an instance (the runner's seal cause
# under the unavailable note, after the refusal the call stood on when it had one): the seconds the
# call had waited (``provider_latency``).
_SEAL_WAIT = re.compile(
    _LATCHED
    + r"model_attestation_unavailable; (?:.+; )?"
    + r"the trial ended while the call waited ([0-9]+) s for an instance",
    re.S,
)
# provider_rerun_v3's re-run kinds: ``platform_fault`` and ``runner_lost`` (as v1's) and
# ``provider`` (a provider cause, ``PROVIDER_CAUSES``) draw on the task's ``PROVIDER_RERUNS``;
# ``provider_latency`` (a graded trial the provider slowed) on its ``LATENCY_RERUNS``.
KIND_PROVIDER = "provider"
KIND_LATENCY = "provider_latency"
V3_KINDS = ("platform_fault", "runner_lost", KIND_PROVIDER, KIND_LATENCY)
PROVIDER_RERUNS = 3
LATENCY_RERUNS = 1
RERUN_BUDGETS = {KIND_PROVIDER: PROVIDER_RERUNS, KIND_LATENCY: LATENCY_RERUNS}
# The wait before a task's 1st, 2nd and 3rd provider re-run starts (the scheduler's; not verified).
PROVIDER_RERUN_BACKOFF = (60, 300, 900)
# Provider latency: a call in flight this long when the agent's time ran out, or the retry waits of
# its calls at least this share (parts per million) of the agent phase.
LATENCY_IN_FLIGHT_SECONDS = 300
LATENCY_HOLD_SHARE_PPM = 100_000
# How ``provider_latency`` counts a call left waiting at the cut. ``any`` is
# ``provider_rerun_v3``'s published reading (every batch run under it verifies by it): a call
# whose last answer is one the gate may resend on counts to the cut. ``sealed`` is the reading the
# API grants re-runs by from then on (and the shared module's in-run rule): only while the gate
# still held the call, that is when the trial's first latch is a seal-time form (it ends "; the
# trial ended during the retry wait", or names the seconds the call waited for an instance), and
# a 403, 404, 409 or 410 only on the encrypted path (the plaintext path latches on them). A
# ``sealed`` re-run is always an ``any`` re-run, so verify-batch's reading accepts it.
OPEN_WAITS_ANY = "any"
OPEN_WAITS_SEALED = "sealed"
OPEN_WAITS = (OPEN_WAITS_ANY, OPEN_WAITS_SEALED)
# The result keys the rules read of a trial (``{id, attempt, state, result, sandboxes}``): every
# view a caller builds for them keeps these (a QA trial is known by ``harness``).
SCORED_RESULT_KEYS = ("class", "reward_micros", "detail", "verdict", "harness")
_RETRY_WAIT_END = "; the trial ended during the retry wait"
_ENCRYPTED_WAIT_STATUSES = frozenset({403, 404, 409, 410})


def _details(trial: Mapping[str, Any]) -> list[dict]:
    result = trial.get("result") or {}
    return [d for d in result.get("detail") or [] if isinstance(d, dict)]


def _latch_messages(trial: Mapping[str, Any]) -> list[str]:
    return [
        d["message"]
        for d in _details(trial)
        if d.get("source") == "runner"
        and d.get("code") == "model_provider_error"
        and isinstance(d.get("message"), str)
    ]


def runner_loss(trial: Mapping[str, Any]) -> bool:
    """The trial is ``failed`` only because its runner was lost or restarted before its result."""
    return (trial.get("result") or {}).get("class") == "failed" and any(
        d.get("code") in RUNNER_LOSS_CODES and d.get("source") in RUNNER_LOSS_SOURCES
        for d in _details(trial)
    )


def runner_loss_trial(trial_id: str, attempt: int, source: str = "runner_chain") -> dict:
    """A trial opened and never finished, as the rules read it (``runner_loss``)."""
    return {
        "id": trial_id,
        "attempt": attempt,
        "state": "finished",
        "result": {
            "class": "failed",
            "reward_micros": None,
            "detail": [{"source": source, "code": "runner_lost"}],
        },
        "sandboxes": [],
    }


def _read_messages(trial: Mapping[str, Any]) -> list[str]:
    """``_latch_messages``, a QA trial's ("<note>; <cause>", without the gate's prefix but for the
    billing notes) read with the prefix."""
    messages = _latch_messages(trial)
    if ((trial.get("result") or {}).get("harness") or {}).get("name") != "qa":
        return messages
    return [m if m.startswith(_LATCH_WORDS) else _LATCHED + m for m in messages]


def stop_reason(trial: Mapping[str, Any]) -> str | None:
    """Why the trial stops its batch: ``model_attestation_failed`` (a mid-trial attestation
    failure latch; a QA trial's read with the prefix), ``e2ee_stop`` (an API
    ``runner_unbound`` or ``model_unattested`` detail), or None."""
    if any(d.get("code") in STOP_CODES for d in _details(trial)):
        return STOP_E2EE
    if any(message.startswith(ATTESTATION_FAILED) for message in _read_messages(trial)):
        return STOP_ATTESTATION
    return None


def fault_kind(trial: Mapping[str, Any]) -> str | None:
    """``platform`` for a platform fault or a runner loss (``runner_loss``), ``provider`` for a
    failed trial with a runner ``model_provider_error`` latch, None otherwise."""
    klass = (trial.get("result") or {}).get("class")
    if klass == "platform_fault" or runner_loss(trial):
        return "platform"
    if klass == "failed" and _latch_messages(trial):
        return "provider"
    return None


def latch_cause(message: str) -> str | None:
    """The not-scored cause a runner ``model_provider_error`` message names (the class table of
    ``not_scored_cause``), or None for a form it does not name: the model's own refusals the
    runner names ("upstream 400", "the reply was withheld (secret_in_body)"), a budget, or any
    text the runner does not write. A bare "the model gate latched" is ``provider_error``: the
    runner names every latch of the model's own, so a latch it does not name is a gate-level fault
    (a trial cut while a call was in flight, a record the runner could not append)."""
    if message == _LATCH_WORDS:
        return "provider_error"
    if (
        _PLATFORM_NOTE.fullmatch(message)
        or RECORD_NOT_APPENDED.fullmatch(message)
        or _DEADLINE_FORM.fullmatch(message)
    ):
        return "platform_fault"
    for form, cause in _NOTE_CAUSES:
        if form.fullmatch(message):
            return cause
    if not message.startswith(_LATCHED):
        return None
    if _GONE_CAUSE.search(message):
        return "model_unavailable"
    if _OVERLOADED_LATCH.fullmatch(message):
        return "provider_overloaded"
    if _PROVIDER_ERROR_LATCH.fullmatch(message):
        return "provider_error"
    return None


def platform_cause(trial: Mapping[str, Any]) -> str:
    """Which platform failure a trial ``not_scored_cause`` names ``platform_fault`` for (the
    re-run's reason; not served): the run's attempt deadline, a record the runner did not append,
    a hold or rate turn past the call's deadline, or a request it did not encrypt."""
    if _attempt_deadline(trial):
        return "the run's attempt deadline ended the trial"
    messages = _read_messages(trial)
    message = messages[0] if messages else ""
    if _DEADLINE_FORM.fullmatch(message):
        return "a hold or rate turn passed the call's deadline"
    if RECORD_NOT_APPENDED.fullmatch(message) or "attestation record was not appended" in message:
        return "a record the runner did not append"
    if _PLATFORM_NOTE.fullmatch(message):
        return "a request the runner did not encrypt"
    return "a platform fault"


def _attempt_deadline(trial: Mapping[str, Any]) -> bool:
    return any(
        d.get("source") == "runner"
        and d.get("code") == "harness_error"
        and d.get("message") == ATTEMPT_DEADLINE
        for d in _details(trial)
    )


def not_scored_cause(trial: Mapping[str, Any]) -> str | None:
    """Why the trial is not scored (one of ``NOT_SCORED_CAUSES``), or None when it is scored. A
    trial is scored when the benchmark's verifier graded the model's work: any trial with a
    verdict, whatever its latch. Not scored: a platform fault, a runner loss (``runner_loss``) or
    a run's attempt deadline (``harness_error`` ``attempt_deadline``, no verdict):
    ``platform_fault``; a ``failed`` trial without a verdict whose first runner
    ``model_provider_error`` message names a cause (``latch_cause``; a QA trial's message read with
    the prefix it lacks): ``billing``, ``attestation_failed``, ``model_unavailable``,
    ``provider_overloaded``, ``provider_error``, or ``platform_fault`` (an attestation record not
    appended, a request not encrypted, a model_call record not appended, a hold or
    rate turn past the call's deadline). A bare latch is ``provider_error``. Every other trial is
    scored (a wrong answer, an agent error, a budget cap, a request refused, a reply withheld)."""
    result = trial.get("result") or {}
    klass = result.get("class")
    if klass == "platform_fault" or runner_loss(trial):
        return "platform_fault"
    if klass != "failed" or result.get("verdict") is not None:
        return None
    if _attempt_deadline(trial):
        return "platform_fault"
    messages = _read_messages(trial)
    return latch_cause(messages[0]) if messages else None


def rerun_budget(kind: str | None) -> str | None:
    """The budget a ``provider_rerun_v3`` re-run of ``kind`` draws on: ``provider`` (a platform
    fault, a runner loss or a provider cause; ``PROVIDER_RERUNS``) or ``provider_latency``
    (``LATENCY_RERUNS``); None for any other kind."""
    if kind in ("platform_fault", "runner_lost", KIND_PROVIDER):
        return KIND_PROVIDER
    if kind == KIND_LATENCY:
        return KIND_LATENCY
    return None


def provider_backoff(used: int) -> int:
    """Seconds before a task's next provider re-run starts, after ``used`` of them
    (``PROVIDER_RERUN_BACKOFF``)."""
    return PROVIDER_RERUN_BACKOFF[min(max(used, 0), len(PROVIDER_RERUN_BACKOFF) - 1)]


def max_reruns(rule: str) -> int:
    """The most re-runs a task can have under ``rule``: ``PROVIDER_RERUNS + LATENCY_RERUNS``
    under ``provider_rerun_v3``, one under ``one_rerun_v1`` and ``one_rerun_v2``, none under
    ``none`` (a batch's nonce bound and its estimate's ceilings count them)."""
    if rule == RERUN_THREE:
        return PROVIDER_RERUNS + LATENCY_RERUNS
    return 0 if rule == RERUN_NONE else 1


def agent_timeout_cut(records, trial_id, agent_sandbox_id, resent=RESENT_SHARED, not_sent=False):
    """The shared module's ``agent_timeout_cut`` with its resent statuses a parameter:
    ``{seq, calls}`` of the cut, or None. ``not_sent`` (``one_rerun_v2``'s reading in ``_r12``):
    an attempt whose request could not be sent (``outcome_unknown`` with ``REQUEST_NOT_SENT``)
    followed by the next wire attempt of its logical call counts as resent too, as the shared
    module's rule 3a counts it. The re-run rules keep their own
    fixed readings of it (``_r12``): a batch's rule is in its descriptor, so its meaning does not
    follow the module."""
    if agent_sandbox_id is None:
        return None
    advance = None
    accepts: dict = {}
    outcomes: dict = {}
    attempts = set()
    for record in records:
        op, stage, data = record.get("op"), record.get("stage"), record.get("data") or {}
        if op == "trial_latch" and data.get("trial_id") == trial_id:
            return None
        if record.get("observer") == "runner" and data.get("trial_id") == trial_id:
            if op == "sandbox_call" and stage == "accept" and advance is None:
                params = data.get("params") or {}
                if (
                    data.get("op") == "egress_advance"
                    and data.get("sandbox_id") == agent_sandbox_id
                    and (params.get("from"), params.get("to")) == ("agent", "grading")
                ):
                    advance = record
            elif op == "model_call" and stage == "accept" and data.get("purpose") == "chat":
                accepts[data.get("call_id")] = record
                attempts.add((data.get("logical_call_id"), data.get("wire_attempt")))
        if op == "model_call" and stage == "outcome" and data.get("call_id") in accepts:
            outcomes.setdefault(data["call_id"], record)
    if advance is None:
        return None
    cut = []
    for call_id, accept in sorted(accepts.items(), key=lambda item: item[1]["seq"]):
        outcome = outcomes.get(call_id)
        if outcome is None:
            return None
        status, data = outcome["data"].get("status"), accept["data"]
        if status == "completed":
            continue
        following = (data.get("logical_call_id"), (data.get("wire_attempt") or 0) + 1) in attempts
        if (
            not_sent
            and status == "outcome_unknown"
            and outcome["data"].get("error_code") == REQUEST_NOT_SENT
            and following
        ):
            continue
        if status == "outcome_unknown" and accept["seq"] < advance["seq"] < outcome["seq"]:
            cut.append(data.get("logical_call_id"))
            continue
        if status == "failed" and outcome["data"].get("http_status") in resent and following:
            continue
        return None
    if not cut:
        return None
    return {"seq": advance["seq"], "calls": cut}


def established_cut(records, trial_id) -> bool:
    """The shared module's ``established_cut``: a run-deadline cut of the trial."""
    deadline_seq: Any = None
    in_flight: list = []
    results: list = []
    for record in records:
        if record.get("observer") != "runner" or not isinstance(record.get("data"), dict):
            continue
        if record.get("op") == "run_deadline" and deadline_seq is None:
            deadline_seq = record.get("seq")
            in_flight = record["data"].get("in_flight") or []
        elif record.get("op") == "trial_result" and record["data"].get("trial_id") == trial_id:
            results.append(record)
    if deadline_seq is None or trial_id not in in_flight or len(results) > 1:
        return False
    return all(
        r["data"].get("class") == "platform_fault"
        and "run_deadline" in (r["data"].get("detail_codes") or [])
        for r in results
    )


def instance_failure_resends(records, trial_id, not_sent=False) -> list[str]:
    """The trial's chat attempts that failed with an instance-failure status and were followed by
    the next wire attempt of their logical call: their call ids. ``not_sent`` (``one_rerun_v2``):
    also those whose request could not be sent (``outcome_unknown`` with ``REQUEST_NOT_SENT``)."""
    accepts: dict = {}
    attempts = set()
    out = []
    for record in records:
        data = record.get("data") or {}
        if (
            record.get("observer") == "runner"
            and record.get("op") == "model_call"
            and record.get("stage") == "accept"
            and data.get("trial_id") == trial_id
            and data.get("purpose") == "chat"
        ):
            accepts[data.get("call_id")] = data
            attempts.add((data.get("logical_call_id"), data.get("wire_attempt")))
    for record in records:
        data = record.get("data") or {}
        if (
            record.get("op") == "model_call"
            and record.get("stage") == "outcome"
            and data.get("call_id") in accepts
        ):
            accept = accepts[data["call_id"]]
            resent = (
                data.get("status") == "failed"
                and data.get("http_status") in INSTANCE_FAILURE_STATUSES
            ) or (
                not_sent
                and data.get("status") == "outcome_unknown"
                and data.get("error_code") == REQUEST_NOT_SENT
            )
            if (
                resent
                and (accept.get("logical_call_id"), (accept.get("wire_attempt") or 0) + 1)
                in attempts
            ):
                out.append(data["call_id"])
    return sorted(set(out))


def _r12(trial: Mapping[str, Any], records, rule: str = RERUN_ONE) -> tuple[bool, str]:
    """An agent-timeout cut with a call in flight after a resent instance failure, which the
    shared rule 3a did not decide. Under ``one_rerun_v2`` a request that could not be sent and
    was sent again counts as such a resend too. "The shared rule" is a fixed reading here
    (``RESENT_SHARED``, without the instance failures or the not-sent resends the module's later
    readings count), so each rule decides as it did when its batches ran."""
    not_sent = rule == RERUN_TWO
    result = trial.get("result") or {}
    details = _details(trial)
    runner = [d.get("code") for d in details if d.get("source") == "runner"]
    if not (
        (result.get("harness") or {}).get("name") == "harbor"
        and result.get("verdict") is not None
        and runner
        and all(code == "model_provider_error" for code in runner)
    ):
        return False, "not an agent-timeout claim (Harbor, a verdict, only model_provider_error)"
    sandboxes = trial.get("sandboxes") or []
    agents = [
        s.get("sandbox_id") for s in sandboxes if isinstance(s, dict) and s.get("role") == "agent"
    ]
    if len(agents) != 1:
        return False, f"{len(agents)} agent sandboxes, not one"
    trial_id = trial.get("id")
    if established_cut(records, trial_id):
        return False, "a run-deadline cut holds for the trial"
    wide = agent_timeout_cut(records, trial_id, agents[0], RESENT_R12, not_sent=not_sent)
    if wide is None:
        return False, "no agent-timeout cut with a call in flight"
    resends = instance_failure_resends(records, trial_id, not_sent=not_sent)
    if not resends:
        return False, "an agent-timeout cut, but no instance-failure resend"
    if agent_timeout_cut(records, trial_id, agents[0], RESENT_SHARED) is not None:
        return False, "the shared agent-timeout cut holds (the API decided it)"
    if not_sent and resends != instance_failure_resends(records, trial_id):
        return (
            True,
            f"an agent-timeout cut (runner seq {wide['seq']}) after a resent instance failure or "
            "a request resent that could not be sent",
        )
    return True, f"an agent-timeout cut (runner seq {wide['seq']}) after a resent instance failure"


def _wall(record: Mapping[str, Any] | None) -> datetime | None:
    value = (record or {}).get("wall_time")
    if not isinstance(value, str) or WALL_TIME.fullmatch(value) is None:
        return None
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")


def _micros(start: Mapping[str, Any] | None, end: Mapping[str, Any] | None) -> int | None:
    """Microseconds from ``start`` to ``end``: their ``mono_end_ns`` when both are the runner's (one
    TD's monotonic clock, which a step of the wall clock does not move), else their
    ``wall_time`` (None when either has neither)."""
    first, last = start or {}, end or {}
    if (
        first.get("observer") == last.get("observer") == "runner"
        and _int(first.get("mono_end_ns"))
        and _int(last.get("mono_end_ns"))
    ):
        return (last["mono_end_ns"] - first["mono_end_ns"]) // 1000
    begin, finish = _wall(start), _wall(end)
    if begin is None or finish is None:
        return None
    return (finish - begin) // timedelta(microseconds=1)


def _latency_candidate(trial: Mapping[str, Any]) -> str | None:
    """Rule 3a's candidate (``_r12``'s first test): a Harbor trial with a verdict whose runner
    details are all ``model_provider_error``, as the runner claimed it (at least one) or as the
    API decided it (rule 3a's ``agent_timeout`` detail in their place). The problem, or None."""
    result = trial.get("result") or {}
    details = _details(trial)
    runner = [d.get("code") for d in details if d.get("source") == "runner"]
    decided = any(d.get("source") == "api" and d.get("code") == "agent_timeout" for d in details)
    if not (
        (result.get("harness") or {}).get("name") == "harbor"
        and result.get("verdict") is not None
        and all(code == "model_provider_error" for code in runner)
        and (runner or decided)
    ):
        return "not an agent-timeout claim (Harbor, a verdict, only model_provider_error)"
    return None


def _seal_wait(trial: Mapping[str, Any]) -> int | None:
    """The seconds a sealed trial's encrypted call had waited for an instance (``_SEAL_WAIT`` on its
    first runner latch message), or None."""
    messages = _latch_messages(trial)
    found = _SEAL_WAIT.fullmatch(messages[0]) if messages else None
    return int(found.group(1)) if found else None


def provider_latency(
    trial: Mapping[str, Any], records, open_waits: str = OPEN_WAITS_ANY
) -> tuple[bool, str]:
    """``provider_rerun_v3``'s ``provider_latency``: a graded trial whose agent's time ran out while
    a model call was open or waiting for the model provider, from the run's verified runner records
    and the trial's latch. Rule 3a's candidate (``_latency_candidate``) outside a run-deadline cut
    when one call had waited at least ``LATENCY_IN_FLIGHT_SECONDS``, or the trial's waits were at
    least ``LATENCY_HOLD_SHARE_PPM`` of the agent phase (the runner's ``egress_advance`` of the
    agent sandbox to ``agent``, to its ``egress_advance`` from ``agent`` to ``grading``).

    A call's wait: in flight at an agent-timeout cut (``agent_timeout_cut`` with ``RESENT_R12`` and
    ``not_sent``; its accept to the cut's ``egress_advance``); open at the cut (a logical call whose
    last wire attempt ended ``failed`` or ``request_not_sent`` before the cut and was not sent again:
    that outcome to the cut's ``egress_advance``; ``open_waits`` ``sealed``: only with a seal-time
    first latch, a 403, 404, 409 or 410 only on an encrypted attempt, ``OPEN_WAITS``); or sealed
    while it waited for an instance (the
    latch's "the trial ended while the call waited N s for an instance", ``_SEAL_WAIT``). The
    trial's waits: its retry waits (a ``failed`` or ``request_not_sent`` outcome to the next wire
    attempt's accept), plus the larger of its open waits and the sealed wait (the same wait when the
    sealed call stood on a refusal). Durations are the records' ``mono_end_ns`` (``_micros``), their
    ``wall_time`` without it; a record with neither counts nothing."""
    if open_waits not in OPEN_WAITS:
        raise ValueError(f"unknown open-wait reading {open_waits!r}")
    problem = _latency_candidate(trial)
    if problem is not None:
        return False, problem
    agents = [
        s.get("sandbox_id")
        for s in trial.get("sandboxes") or []
        if isinstance(s, dict) and s.get("role") == "agent"
    ]
    if len(agents) != 1:
        return False, f"{len(agents)} agent sandboxes, not one"
    trial_id, agent = trial.get("id"), agents[0]
    if established_cut(records, trial_id):
        return False, "a run-deadline cut holds for the trial"
    to_agent = to_grading = None
    accepts: dict = {}
    outcomes: dict = {}
    by_attempt: dict = {}
    for record in records:
        op, stage, data = record.get("op"), record.get("stage"), record.get("data") or {}
        if record.get("observer") != "runner" or data.get("trial_id") != trial_id:
            if op == "model_call" and stage == "outcome" and data.get("call_id") in accepts:
                outcomes.setdefault(data["call_id"], record)
            continue
        if op == "sandbox_call" and stage == "accept" and data.get("op") == "egress_advance":
            params = data.get("params") or {}
            if data.get("sandbox_id") == agent and params.get("to") == "agent" and to_agent is None:
                to_agent = record
            if (
                data.get("sandbox_id") == agent
                and (params.get("from"), params.get("to")) == ("agent", "grading")
                and to_grading is None
            ):
                to_grading = record
        elif op == "model_call" and stage == "accept" and data.get("purpose") == "chat":
            accepts[data.get("call_id")] = record
            by_attempt[(data.get("logical_call_id"), data.get("wire_attempt"))] = record
        elif op == "model_call" and stage == "outcome" and data.get("call_id") in accepts:
            outcomes.setdefault(data["call_id"], record)
    longest = 0
    why = ""
    cut = agent_timeout_cut(records, trial_id, agent, RESENT_R12, not_sent=True)
    if cut is not None and to_grading is not None:
        for call_id, accept in accepts.items():
            outcome = outcomes.get(call_id)
            if (
                outcome is not None
                and outcome["data"].get("status") == "outcome_unknown"
                and accept["seq"] < to_grading["seq"] < outcome["seq"]
            ):
                held = _micros(accept, to_grading)
                if held is not None and held > longest:
                    longest, why = (
                        held,
                        f"in flight when the agent's time ran out (runner seq {cut['seq']})",
                    )
    closed = 0
    last: dict = {}
    for call_id, accept in accepts.items():
        data = accept["data"]
        key = data.get("logical_call_id")
        if key not in last or (data.get("wire_attempt") or 0) > (
            last[key]["data"].get("wire_attempt") or 0
        ):
            last[key] = accept
        outcome = outcomes.get(call_id)
        if outcome is None or not _resent(outcome):
            continue
        following = by_attempt.get((key, (data.get("wire_attempt") or 0) + 1))
        if following is not None:
            wait = _micros(outcome, following)
            if wait is not None and wait > 0:
                closed += wait
    sealed_only = open_waits == OPEN_WAITS_SEALED
    first = (_latch_messages(trial) or [""])[0]
    seal_form = first.endswith(_RETRY_WAIT_END) or _SEAL_WAIT.fullmatch(first) is not None
    open_total = 0
    for accept in last.values():
        outcome = outcomes.get(accept["data"].get("call_id"))
        if (
            outcome is not None
            and _resent(outcome, waiting=True)
            and to_grading is not None
            and outcome["seq"] < to_grading["seq"]
            and (
                not sealed_only
                or (
                    seal_form
                    and (
                        (outcome.get("data") or {}).get("http_status")
                        not in _ENCRYPTED_WAIT_STATUSES
                        or "e2ee" in (accept.get("data") or {})
                    )
                )
            )
        ):
            wait = _micros(outcome, to_grading)
            if wait is not None and wait > 0:
                open_total += wait
                if wait > longest:
                    longest, why = wait, "waiting to be sent again when the agent's time ran out"
    sealed = _seal_wait(trial)
    sealed_micros = sealed * 1_000_000 if sealed is not None else 0
    if sealed_micros > longest:
        longest, why = sealed_micros, "waiting for an instance when the trial ended"
    if longest >= LATENCY_IN_FLIGHT_SECONDS * 1_000_000:
        return True, f"a chat call {why}: {longest // 1_000_000} s"
    phase = _micros(to_agent, to_grading)
    if phase is None or phase <= 0:
        return False, "no call waited that long, and no agent phase to weigh the waits by"
    waited = closed + max(open_total, sealed_micros)
    if waited * 1_000_000 >= LATENCY_HOLD_SHARE_PPM * phase:
        return (
            True,
            f"waits of {waited // 1_000_000} s, {waited * 100 // phase} % of the agent phase",
        )
    return False, "no call waited that long and the waits are under the share of the agent phase"


# The answers after which the gate holds a call to send it again (a resent status, an instance
# failure, a refused nonce or an instance gone): a call left on one at the cut was waiting.
WAITED_STATUSES = frozenset(RESENT_R12) | {403, 404, 409, 410}


def _resent(outcome: Mapping[str, Any], waiting: bool = False) -> bool:
    """An outcome after which the call was sent again (``failed``, or ``request_not_sent``); with
    ``waiting``, one the gate holds a call on to send it again (``WAITED_STATUSES``, or
    ``request_not_sent``)."""
    data = outcome.get("data") or {}
    if data.get("status") == "outcome_unknown":
        return data.get("error_code") == REQUEST_NOT_SENT
    if data.get("status") != "failed":
        return False
    return not waiting or data.get("http_status") in WAITED_STATUSES


def _rerun_v3(
    trial: Mapping[str, Any], records, open_waits: str = OPEN_WAITS_ANY
) -> tuple[bool, str | None, str]:
    """``provider_rerun_v3`` after the stops (``rerun_decision``)."""
    if (trial.get("result") or {}).get("class") == "platform_fault":
        return True, "platform_fault", "a platform fault"
    if runner_loss(trial):
        return True, "runner_lost", "the runner was lost or restarted during the trial"
    cause = not_scored_cause(trial)
    if cause == "platform_fault":
        if _attempt_deadline(trial):
            return True, "platform_fault", "the run's attempt deadline ended the trial"
        return True, "platform_fault", f"not scored: {platform_cause(trial)}"
    if cause in PROVIDER_CAUSES:
        return True, KIND_PROVIDER, f"not scored: {cause}"
    if cause is not None:
        return False, None, f"not scored: {cause}, never re-run"
    if records is None:
        return False, None, "scored (no runner records read)"
    rerun, why = provider_latency(trial, records, open_waits)
    return (True, KIND_LATENCY, why) if rerun else (False, None, f"scored; {why}")


def rerun_decision(
    trial: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]] | None = None,
    rule: str = RERUN_ONE,
    open_waits: str = OPEN_WAITS_ANY,
) -> tuple[bool, str | None, str]:
    """``(rerun, kind, reason)`` for a task's scored trial of its first run (``{id, state, result,
    sandboxes}``; ``records`` the run's verified runner records, or None). Kinds:
    ``platform_fault``, ``runner_lost``, ``529``, ``instance_failure``, ``retry_status``,
    ``attestation_exhausted``, ``r1_2``. ``one_rerun_v2`` decides as ``one_rerun_v1`` and also
    re-runs the forms of ``RERUN_RESENT_V2`` (``retry_status``), ``RERUN_INSTANCE_V2`` and
    ``RERUN_FAULT_V2`` (``instance_failure``) and ``RERUN_ATTESTATION_V2``
    (``attestation_exhausted``). A task gets at most one re-run; the caller applies that.

    ``provider_rerun_v3`` stops as the others do and re-runs a platform fault (``platform_fault``,
    a run's attempt deadline included), a runner loss (``runner_lost``) and a trial not scored
    for a provider cause (``not_scored_cause`` in ``PROVIDER_CAUSES``; ``provider``), never one
    not scored for ``billing``; with ``records``, a graded trial the provider slowed
    (``provider_latency``). The caller applies its budgets (``rerun_budget``: ``PROVIDER_RERUNS``
    and ``LATENCY_RERUNS`` a task) and the provider re-runs' backoff (``provider_backoff``).
    ``open_waits`` (``OPEN_WAITS``): the latency rule's reading of a call left waiting at the cut;
    verify-batch keeps ``any``, the API grants by ``sealed``."""
    if rule not in RERUN_RULES:
        raise ValueError(f"unknown re-run rule {rule!r}")
    if rule == RERUN_NONE:
        return False, None, "strict one-shot: no re-run"
    if trial.get("state") != "finished":
        return False, None, f"not final (state {trial.get('state')})"
    stop = stop_reason(trial)
    if stop == STOP_E2EE:
        return False, None, "an E2EE stop detail: never re-run"
    if stop == STOP_ATTESTATION:
        return False, None, "a model_attestation_failed latch: never re-run"
    if rule == RERUN_THREE:
        return _rerun_v3(trial, records, open_waits)
    klass = (trial.get("result") or {}).get("class")
    if klass == "platform_fault":
        return True, "platform_fault", "a platform fault"
    if runner_loss(trial):
        return True, "runner_lost", "the runner was lost or restarted during the trial"
    if klass != "failed":
        return False, None, f"class {klass}"
    messages = _latch_messages(trial)
    if not messages:
        return False, None, "failed without a runner model_provider_error"
    for message in messages:
        if RERUN_529.fullmatch(message):
            return True, "529", f"529 latch after the call deadline: {message!r}"
        if RERUN_INSTANCE.fullmatch(message):
            return True, "instance_failure", f"instance failure latch: {message!r}"
        if RERUN_RESENT.fullmatch(message):
            return (
                True,
                "retry_status",
                f"429/502/503/504 latch after the call deadline: {message!r}",
            )
        if rule == RERUN_TWO and RERUN_RESENT_V2.fullmatch(message):
            return (
                True,
                "retry_status",
                f"429/502/503/504 latch after the call deadline: {message!r}",
            )
        if rule == RERUN_TWO and RERUN_INSTANCE_V2.fullmatch(message):
            return True, "instance_failure", f"instance failure latch: {message!r}"
        if rule == RERUN_TWO and RERUN_FAULT_V2.fullmatch(message):
            return (
                True,
                "instance_failure",
                f"provider fault latch (resent, then named): {message!r}",
            )
        if rule == RERUN_TWO and RERUN_ATTESTATION_V2.fullmatch(message):
            return (
                True,
                "attestation_exhausted",
                f"on-demand attestation exhausted (the evidence budget or the deadline): {message!r}",
            )
    final = f"another latch: {messages[0]!r}"
    if records is None:
        return False, None, final + " (no runner records read)"
    rerun, why = _r12(trial, records, rule)
    return (True, "r1_2", why) if rerun else (False, None, f"{final}; {why}")


# ------------------------------------------------------------------ outcomes and the score


def final_trial(trials: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """One task's final trial within one run: the highest finished attempt, except that attempt 1
    stays final whenever its class is not ``platform_fault`` (the API's ``final_attempts``).
    Each trial is ``{attempt, state, result: {class}}``."""
    finished = {
        trial["attempt"]: trial
        for trial in trials
        if trial.get("state") == "finished" and _int(trial.get("attempt"))
    }
    if not finished:
        return None
    first = finished.get(1)
    if first is not None and (first.get("result") or {}).get("class") != "platform_fault":
        return first
    return finished[max(finished)]


def resolved(trial: Mapping[str, Any] | None, threshold_micros: int) -> bool:
    """A task is resolved when its scored trial completed with a reward at the set's pass
    threshold or above."""
    if trial is None:
        return False
    result = trial.get("result") or {}
    reward = result.get("reward_micros")
    return result.get("class") == "completed" and _int(reward) and reward >= threshold_micros


def task_outcome(
    appearances: Sequence[Mapping[str, Any]], threshold_micros: int, rule: str = RERUN_ONE
) -> dict:
    """One task's outcome over its child runs, in index order: each appearance is ``{index,
    kind, trial}`` (``trial`` the run's final trial of the task, None when the task never
    started there). The scored trial is the last one that exists. ``cause``: ``resolved``,
    ``failed``, ``platform_fault`` (a runner loss included), ``cancelled`` or ``not_run``.
    Under ``provider_rerun_v3`` the outcome also names ``not_scored_cause``
    (``not_scored_cause`` of the scored trial, None when it is scored), and a task whose scored
    trial is not scored has the cause ``not_scored``."""
    scored = None
    scored_index = None
    for appearance in appearances:
        if appearance.get("trial") is not None:
            scored, scored_index = appearance["trial"], appearance["index"]
    if scored is None:
        out: dict[str, Any] = {
            "index": None,
            "trial_id": None,
            "class": None,
            "reward_micros": None,
            "resolved": False,
            "cause": "not_run",
        }
        if rule == RERUN_THREE:
            out["not_scored_cause"] = None
        return out
    result = scored.get("result") or {}
    klass = result.get("class")
    done = resolved(scored, threshold_micros)
    if done:
        cause = "resolved"
    elif runner_loss(scored):
        cause = "platform_fault"
    elif klass in ("completed", "failed"):
        cause = "failed"
    elif klass in ("platform_fault", "cancelled"):
        cause = klass
    else:
        cause = "not_run"
    reward = result.get("reward_micros")
    out = {
        "index": scored_index,
        "trial_id": scored.get("id"),
        "class": klass,
        "reward_micros": reward if _int(reward) else None,
        "resolved": done,
        "cause": cause,
    }
    if rule == RERUN_THREE:
        why = None if done else not_scored_cause(scored)
        if why is not None:
            out["cause"] = NOT_SCORED
        out["not_scored_cause"] = why
    return out


def score(
    outcomes: Mapping[str, Mapping[str, Any]], tasks: Sequence[str], rule: str = RERUN_ONE
) -> dict:
    """The score over the selection: ``resolved / n_tasks`` in parts per million, every task not
    run, faulted or stopped counted as not resolved and listed by cause; and the finished-only
    figure over the tasks whose scored trial completed or failed. Under ``provider_rerun_v3`` a
    task that is not scored (cause ``not_scored``) is outside the score: ``score_ppm`` is
    ``resolved / (n_tasks - n_not_scored)``, and the score also names ``n_not_scored``,
    ``not_scored_causes`` (``{cause: n}``) and ``incomplete``: whether any task is not scored, not
    run or cancelled (those two stay in the score as not resolved)."""
    causes = {"resolved": 0, "failed": 0, "platform_fault": 0, "cancelled": 0, "not_run": 0}
    v3 = rule == RERUN_THREE
    if v3:
        causes[NOT_SCORED] = 0
    why: dict[str, int] = {}
    for task_id in tasks:
        outcome = outcomes.get(task_id) or {}
        cause = outcome.get("cause") or "not_run"
        causes[cause] += 1
        named = outcome.get("not_scored_cause")
        if v3 and cause == NOT_SCORED and isinstance(named, str):
            why[named] = why.get(named, 0) + 1
    n_tasks = len(tasks)
    finished = causes["resolved"] + causes["failed"]
    out = {
        "n_tasks": n_tasks,
        "n_resolved": causes["resolved"],
        "n_finished": finished,
        "score_ppm": causes["resolved"] * 1_000_000 // n_tasks if n_tasks else None,
        "finished_score_ppm": causes["resolved"] * 1_000_000 // finished if finished else None,
        "by_cause": causes,
    }
    if v3:
        n_not_scored = causes[NOT_SCORED]
        counted = n_tasks - n_not_scored
        out["score_ppm"] = causes["resolved"] * 1_000_000 // counted if counted else None
        out["n_not_scored"] = n_not_scored
        out["not_scored_causes"] = {cause: why[cause] for cause in sorted(why)}
        out["incomplete"] = n_not_scored + causes["not_run"] + causes["cancelled"] > 0
    return out


def _started(appearance: Mapping[str, Any]) -> bool:
    started = appearance.get("started")
    return appearance.get("trial") is not None if started is None else started is True


def check_appearances(appearances: Sequence[Mapping[str, Any]], rule: str) -> str | None:
    """A task's child appearances against the batch rules (verify-batch B4 and B5): one
    ``first`` appearance, first; a ``resubmit`` only after an appearance where the task never
    started; at most one ``rerun``, only after an appearance whose trial the rule re-runs (its
    ``rerun_ok``), and none under ``none``. Each appearance is ``{index, kind, trial, started,
    rerun_ok}``: ``started`` whether the run opened a trial of the task (verify-batch: a signed
    ``trial_open``), by default whether ``trial`` is set. Returns the problem, or None.

    Under ``provider_rerun_v3`` a ``rerun`` follows an appearance whose trial the rule re-runs
    with the kind it decided (its ``rerun_kind``, or ``rerun_ok`` given as the kind), and the
    re-runs are counted per budget (``rerun_budget``): at most ``PROVIDER_RERUNS`` provider and
    ``LATENCY_RERUNS`` latency re-runs."""
    if not appearances:
        return "the task is in no child"
    if appearances[0].get("kind") != CHILD_FIRST:
        return "the task's first appearance is not a first child"
    reruns = 0
    used = {budget: 0 for budget in RERUN_BUDGETS}
    for previous, current in zip(appearances, appearances[1:], strict=False):
        kind = current.get("kind")
        if kind == CHILD_FIRST:
            return f"the task is in two first children ({previous['index']}, {current['index']})"
        if kind == CHILD_RESUBMIT and _started(previous):
            return f"child {current['index']} resubmits a task that started in child {previous['index']}"
        if kind == CHILD_RERUN and rule == RERUN_THREE:
            if not _started(previous):
                return f"child {current['index']} re-runs a task that never started"
            ok = previous.get("rerun_ok")
            decided = previous.get("rerun_kind") or (ok if isinstance(ok, str) else None)
            budget = rerun_budget(decided) if ok else None
            if budget is None:
                return (
                    f"child {current['index']} re-runs a task whose trial in child "
                    f"{previous['index']} the rule does not re-run"
                )
            used[budget] += 1
            if used[budget] > RERUN_BUDGETS[budget]:
                return (
                    f"child {current['index']} re-runs the task beyond its "
                    f"{RERUN_BUDGETS[budget]} {budget} re-runs"
                )
            continue
        if kind == CHILD_RERUN:
            reruns += 1
            if rule == RERUN_NONE:
                return f"child {current['index']} re-runs a task under strict one-shot"
            if reruns > 1:
                return f"child {current['index']} re-runs the task a second time"
            if not _started(previous):
                return f"child {current['index']} re-runs a task that never started"
            if not previous.get("rerun_ok"):
                return (
                    f"child {current['index']} re-runs a task whose trial in child "
                    f"{previous['index']} the rule does not re-run"
                )
    return None
