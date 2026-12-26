"""The runner TD's entry point.

``/usr/local/bin/chutes-runner-td`` execs ``python -I -B -m chutes_sandboxes_runner.td_main``.
One run per TD life:

1. **Handover** (SL-19): the session, the API URL and CA, the platform endpoints, the run
   credential and the provider key, once. The credential goes into the process holder, the key
   into the gate only; neither is ever written, logged or put in the environment.
   For a run spec v5 with ``billing`` the provider key is the signed-in user's Chutes
   credential, renewed in memory for the run's life through the TD's renewal key (``renewal``,
   channel v2; ``billing_renewal``), each generation a secret of the run like the first.
2. **Claim** (SL-04): ``claim.sent_ns`` on CLOCK_MONOTONIC before sending, ``received_ns`` on the
   reply, both in ``run_open``, the chain's first runner record. The heartbeat task
   (every 15 s) starts with the claim.
3. **Spec recomputation** against the runner build record baked in the image: the spec's digest
   is the session's; a v4 session takes a run spec v3 and a v3 session a run spec v2, whose
   ``tee_type`` is the session's and is allowed by its ``tee_requested`` (a v2 session a run
   spec v1); a run spec v3's ``boundary`` passes R9, R10 and R13 and a v4 runner session is an
   isolated VM's (J14 rules 1 and 2);
   ``phase_budgets``, every task's timeouts, attempts, tree and ``budget`` and the run's
   ``limits`` are recomputed with ``budgets.py`` at the spec's ``parallel_trials``, which must be
   from 1 to ``min(20, tasks)`` (the run's own choice; an installed agent CLI is timed
   as its harness's model agent, as the sandbox API times it) and at the spec's
   ``limits.agent_timeout_seconds`` when it carries one (every task's ``A_t``); the run limits
   (``run_limit_problems``): ``limits.agent_timeout_seconds`` (60 to 14,400 s), ``limits.card_mode``
   with ``limits.call_deadline_seconds`` (540 to 1,800 s) are a Harbor model run's only, and a
   model run's ``budget.trial`` lies within the sandbox API's trial-cap bounds; a Harbor
   patch-transfer spec's
   grader plan is the ``none`` plan or a grading network's (``grader_plan_problems``);
   a model run of a set that names ``agents`` uses one of them (``agent_problems``; an
   oracle run is unaffected). Any difference stops the run ``spec_mismatch`` before any trial
   (``stopped_detail`` ``AgentNotAllowed`` when the agent is the set's refusal).
4. **Closure**: the cache copy only when the record says ``caches: "baked"``, each file
   checked against the record's closure manifest (``closure_violation``).
5. **The recorded metadata lookup** (Harbor model runs and every Chutes model run): ``run_limits``
   with ``max_input_tokens = min(cap, context_length)`` (Harbor; unknown → ``model_context_unknown``,
   no trial) and ``source_call_id`` the lookup. For a Chutes run the lookup's bytes give the TEE
   decision (J13's); a TEE model's instances are attested before any trial (``attest``)
   and ``run_limits`` names the run's measurement list
   (``model_attestation``); no instance passed → ``model_attestation_failed`` or
   ``model_attestation_unavailable``, no trial; then every chat call is end-to-end encrypted. A
   variant run's Chutes model that the list does not mark TEE stops the run
   ``model_attestation_unavailable`` (``stopped_detail`` ``VariantModelNotTee``), no trial.
6. **The trials** (``child.run_trials``) with attempt deadlines (the spec's ``budget``) and the
   **run-deadline cut** on the first of the runner's own clock (``received_ns +
   run_deadline_seconds + 60 s``), ``deadline_run_id`` or a ``run_deadline_passed`` refusal: the
   ``run_deadline`` record first, then the cut through the per-trial cancel path.
   **The OpenShell variant** (a v5 runner session runs a run spec v4: ``variant``): the spec's
   variant fields against this image (``variant.spec_problems``: a model, a variant TEE, a Harbor
   set, the installed CLI, the template and ``run-relay`` profile digests it pins, no setup phase,
   no grader plan, isolated), then, after a Chutes TEE model's attestation (``gate.e2ee``, as for
   a run spec v3), the model relay listening with the handover's ``relay`` (the runner TD's VPC
   address and a TLS leaf for the relay name under the runner session's issuer,
   ``variant.relay_material``, ``relay_ssl_context``; the key joins every secret scan) on the
   listening socket the handover passed (sandboxd's, on that address and the relay port:
   ``take_relay_listener``); without them the run stops
   ``spec_mismatch`` (``RelayUnavailable``) before any trial, and an unused listener is closed
   with the run. The relay records
   each call in this chain (record v5) and each trial's token is sealed at its agent TD's binding
   (``binding``).
   **Installed-CLI root mode** (a v5 runner session runs a run spec of v5's shape naming
   ``agent_mode``: ``root_mode``): the spec and the runner session against this image
   (``root_mode.spec_problems``: a Harbor card-mode model run of Claude Code, isolated, on TDX,
   a runner session hosting the relay), then the model relay as the variant's starts with root
   mode's options (private addresses only, each token bound to its first address, a trial's own
   token replaced in its request bodies); each trial's token is minted at its agent TD's binding
   and placed only in that agent's Claude Code exec (``root_mode``). The trials are otherwise the
   standard Harbor path.
   **A QA run** (a run spec v5 with ``set.harness`` ``qa``, ``qa_trials``): the QA
   spec checks (``qa_trials.spec_problems`` instead of the budget recomputation, which needs the
   pack's judge counts) and the judge's credential (``JudgeKeyUnavailable``); the pack fetched
   from the sandbox API's pack route by the spec's digests (``qa_trials.fetch_pack``; a pack that
   cannot be fetched or checked stops the run ``spec_mismatch`` before any trial); for a model
   run the run's
   gate ``concurrent`` with the spec's call deadline, the run's rate share, the pack's key scan
   and the request digests, and the judge's gate (``ModelGate.judge_gate``), attested for a
   Chutes TEE judge as the run's model is (``model_role`` ``judge``; the run's evidence pacer
   shared); then the trials, one per item (``child.default_runner``'s ``qa`` branch). A
   judge on the other provider (``qa_trials.dual_provider``) has a gate on its own
   provider with the matching credential: the release's key is the user's OpenRouter key (the
   handover's ``provider`` ``openrouter``), and the run's Chutes side (the model's gate or the
   judge's) takes the user's Chutes token from the billing renewal channel, the first before any
   Chutes call (none: ``spec_mismatch``, ``ChutesCredentialUnavailable``); a Chutes judge on an
   OpenRouter model's run makes its own recorded ``models`` lookup (``model_role`` ``judge``)
   for its TEE decision. The rate share covers every Chutes call of the run.
7. **The manifest** (``deadline`` copied from the record), ``run_finish``, then ``finish``
   ``{state, reason, manifest}`` in one ``run_call``: resent with identical bytes (backoff ≤ 15 s,
   heartbeats every 15 s) until the sandbox API answers, or until the earliest of 600 s after the
   first send, the TD's remaining lifetime falling to 300 s, and ``claim.sent_ns +
   run_deadline_seconds + 960 s``. A failed result ``POST`` is never resent.

The image paths (``RECORD_PATH``, ``TASKS_ROOT``, ``CACHE_SOURCE``) are where the
runner image bakes its inputs [I]; ``TASKS_ROOT/task-images.json`` holds the task
images' build records and import rows the pre-use check derives each runtime block from.

"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
from collections.abc import Awaitable, Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from chutes_sandboxes import client as client_mod
from chutes_sandboxes import plans
from chutes_sandboxes.catalog import LABELS
from chutes_sandboxes.client import RUNNER_POOL, ApiError, TransportFailure
from chutes_sandboxes.credentials import HOLDER
from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes_runner import agents, budgets, root_mode
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner import variant as variant_mod
from chutes_sandboxes_runner.binding import Bindings, RunnerClient
from chutes_sandboxes_runner.child import (
    Clock,
    Deadline,
    MonotonicClock,
    RunContext,
    RunReport,
    TrialRunner,
    capacity_wait_of,
    default_runner,
    install_redaction,
    install_stream_redaction,
    run_limits,
    run_trials,
)
from chutes_sandboxes_runner.manifest import StopState, build_manifest, finish_record
from chutes_sandboxes_runner.results import utc_now, validate_run_spec

LOG = logging.getLogger("chutes_sandboxes_runner.td_main")
RECORD_PATH = Path("/opt/runner/runner-build-record.json")
TASKS_ROOT = Path("/opt/runner/tasks")
CACHE_SOURCE = Path("/opt/runner/cache/hf")
WORK_DIR = Path("/work")
HEARTBEAT_SECONDS = 15.0
CLAIM_WINDOW_SECONDS = 120.0  # SL-04: a claim within 120 s of begin
CLAIM_RETRY_SECONDS = 2.0
FINISH_WINDOW_SECONDS = 600  # the finish resend's window from its first send
FINISH_LIFETIME_FLOOR_SECONDS = 300  # ... and it stops when 300 s of the TD's lifetime remain
FINISH_BACKOFF_CAP = 15.0
ROUTE_TIMEOUT = 30.0
TASK_IMAGES_FILE = "task-images.json"  # under the tasks root (recipes/runner.py bakes it)
NS = 10**9
# The harness versions the runner environments pin (envs/harbor: harbor 0.25.0; envs/qa: no
# harness, the runner's own QA engine), as the catalog names them.
HARNESS_VERSIONS = {"harbor": "0.25.0", "qa": "chutes-qa-1"}


class SpecMismatch(Exception):
    """The claimed spec differs from what the runner recomputes (``spec_mismatch``)."""


class ClosureViolation(Exception):
    """The closure rules refuse the run (``closure_violation``)."""


class AgentNotAllowed(SpecMismatch):
    """A model run of a set that names ``agents`` with another agent: the run stops
    ``spec_mismatch`` with this class as its ``stopped_detail`` (``AGENT_NOT_ALLOWED``)."""


# The set's ``agents``: a model run of
# a set that names them takes only those agents; the name of the refusal, as the API's 400 and the
# shared module's ``run_spec_v5_refusal`` give it.
AGENT_NOT_ALLOWED = "agent_not_allowed"
# A set's ``agents``: 1 to 8 distinct agent names (the client catalog's ``SET_AGENTS_MAX`` and
# ``AGENT_NAME``, run spec v5's schema and the shared module's ``run_spec_v5_refusal``).
SET_AGENTS_MAX = 8
SET_AGENT = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


# ------------------------------------------------------------- the sandbox API's routes


async def send(
    client: RunnerClient,
    method: str,
    path: str,
    body: bytes | None,
    *,
    content_type: str = "application/json",
    timeout: float = ROUTE_TIMEOUT,
) -> httpx.Response:
    """One SL-04 request carrying exactly ``body``; ``ApiError`` for an error answer and
    ``TransportFailure`` without one. Never resent here: each route's caller decides."""
    headers = client._headers(None)
    if body is not None:
        headers["Content-Type"] = content_type
    try:
        response = await client._http.request(
            method,
            path,
            content=body,
            headers=headers,
            timeout=httpx.Timeout(timeout, connect=10.0),
        )
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
        raise TransportFailure(f"connect failed: {type(exc).__name__}", sent=False) from None
    except httpx.HTTPError as exc:
        raise TransportFailure(f"reply lost: {type(exc).__name__}", sent=True) from None
    if response.status_code >= 400:
        error, _ = client_mod._envelope(response)
        raise error
    return response


def _json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        raise TransportFailure("reply undecodable", sent=True) from None


class RunApi:
    """SL-04's runner routes: heartbeat, claim, trial upsert, result, bodies, finish, on the
    run's own client (credential and CA from the handover)."""

    def __init__(self, client: RunnerClient) -> None:
        self.client = client
        self.run_id: str | None = None

    async def heartbeat(self, body: Mapping[str, Any]) -> dict[str, Any]:
        response = await send(
            self.client, "POST", "/internal/v1/runner/heartbeat", ss.canonical(body)
        )
        return _json(response)

    async def claim(self) -> dict[str, Any] | None:
        response = await send(self.client, "POST", "/internal/v1/runner/claim", ss.canonical({}))
        if response.status_code == 204 or not response.content:
            return None
        return _json(response)

    async def put_trial(self, run_id: str, trial_id: str, body: bytes) -> None:
        await send(self.client, "PUT", f"/internal/v1/runs/{run_id}/trials/{trial_id}", body)

    async def post_result(self, run_id: str, trial_id: str, body: bytes) -> dict[str, Any]:
        response = await send(
            self.client,
            "POST",
            f"/internal/v1/runs/{run_id}/trials/{trial_id}/result",
            body,
            timeout=client_mod.RESULT_POST_TIMEOUT_SECONDS,
        )
        return _json(response)

    async def put_body(self, kind: str, data: bytes) -> None:
        assert self.run_id is not None
        path = f"/internal/v1/runs/{self.run_id}/bodies/{kind}/{rec.sha256_hex(data)}"
        response = await send(
            self.client, "PUT", path, data, content_type="application/octet-stream"
        )
        if response.status_code not in (200, 201):
            raise TransportFailure(f"body PUT answered {response.status_code}", sent=True)

    async def finish(self, run_id: str, body: bytes) -> httpx.Response:
        return await send(self.client, "POST", f"/internal/v1/runs/{run_id}/finish", body)

    async def credential(self, after: int) -> Any:
        """A billed run's renewal after ``after`` from the sandbox API's runner-only route
        (``renewal.CREDENTIAL_ROUTE``; the JSON document), None for its 204,
        ``renewal.RenewalKeyUnknown`` for its 409 ``renewal_key_unknown``."""
        from chutes_sandboxes_runner import renewal

        assert self.run_id is not None
        path = renewal.CREDENTIAL_ROUTE.format(run_id=self.run_id) + f"?after={int(after)}"
        try:
            response = await send(self.client, "GET", path, None)
        except ApiError as exc:
            if exc.status == 409 and exc.error_code == renewal.KEY_UNKNOWN:
                raise renewal.RenewalKeyUnknown from None
            raise
        if response.status_code == 204 or not response.content:
            return None
        return renewal.route_document(response.content)

    async def publish_renewal_key(self, epoch: int, x25519_hex: str) -> None:
        """The TD's renewal public key of ``epoch`` on the sandbox API's runner-only route
        (``renewal.KEY_ROUTE``; 204 held)."""
        from chutes_sandboxes_runner import renewal

        assert self.run_id is not None
        path = renewal.KEY_ROUTE.format(run_id=self.run_id)
        await send(
            self.client, "PUT", path, ss.canonical({"epoch": int(epoch), "x25519": x25519_hex})
        )


class BodyPut:
    """The gate's body store: the sandbox API's bodies route."""

    def __init__(self, api: RunApi) -> None:
        self.api = api

    async def put(self, kind: str, data: bytes) -> None:
        await self.api.put_body(kind, data)


# ------------------------------------------------------------ the spec recomputation


def record_task(record: Mapping[str, Any], set_id: str, task_id: str) -> Mapping[str, Any]:
    for entry in record.get("tasks") or []:
        if entry.get("set_id") == set_id and entry.get("task_id") == task_id:
            return entry
    raise SpecMismatch(f"task {task_id!r} is not in the runner record")


def recompute_spec(spec: Mapping[str, Any], record: Mapping[str, Any]) -> list[str]:
    """The fields of ``spec`` that differ from what the runner recomputes from its build record
    (``budgets.py``). Empty when it agrees."""
    problems: list[str] = []

    def need(ok: bool, name: str) -> None:
        if not ok:
            problems.append(name)

    harness = spec["set"]["harness"]
    mode = spec["set"]["grading_mode"]
    agent = budget_agent(harness, spec["agent"])
    set_id = spec["set"]["set_id"]
    phases = record.get("phase_budgets")
    # The run's agent timeout (A_t of every task), checked by ``run_limit_problems``.
    override = (spec.get("limits") or {}).get(AGENT_TIMEOUT_KEY)
    need(record.get("harness") == harness, "harness")
    need(phases == budgets.phase_budgets(), "record.phase_budgets")
    need(spec.get("phase_budgets") == phases, "phase_budgets")
    try:
        # The run's own parallel_trials, from 1 to min(20, its tasks)
        # (budgets.run_parallel_trials); W below is recomputed at it.
        parallel = spec.get("parallel_trials")
        try:
            budgets.run_parallel_trials(agent, harness, mode, len(spec["tasks"]), parallel)
        except budgets.BudgetError:
            problems.append("p")
            parallel = None
        computed = []
        for task in spec["tasks"]:
            entry = record_task(record, set_id, task["task_id"])
            need(task.get("timeouts") == entry.get("timeouts"), f"{task['task_id']}.timeouts")
            need(
                task.get("attempts_allowed") == entry.get("attempts_allowed"),
                f"{task['task_id']}.attempts_allowed",
            )
            need(
                task.get("tree_sha256") == entry.get("build_tree_sha256"),
                f"{task['task_id']}.tree_sha256",
            )
            budget = budgets.task_budget(
                entry["timeouts"],
                entry["attempts_allowed"],
                agent=agent,
                harness=harness,
                grading_mode=mode,
                phases=phases or budgets.PHASE_BUDGETS,
                agent_timeout=override,
            )
            need(
                task.get("budget")
                == {
                    "attempt_seconds": budget.attempt_seconds,
                    "failed_attempt_seconds": budget.failed_attempt_seconds,
                },
                f"{task['task_id']}.budget",
            )
            computed.append(entry)
        bound = budgets.run_bound(
            computed,
            agent=agent,
            harness=harness,
            grading_mode=mode,
            phases=phases or budgets.PHASE_BUDGETS,
            parallel=parallel,
            agent_timeout=override,
        )
        limits = spec.get("limits") or {}
        need(limits.get("worst_case_seconds") == bound.worst_case_seconds, "worst_case_seconds")
        need(limits.get("run_deadline_seconds") == bound.run_deadline_seconds, "run_deadline")
    except (budgets.BudgetError, SpecMismatch, KeyError, TypeError) as exc:
        problems.append(f"recompute: {type(exc).__name__}")
    return problems


# A run's limits beyond the four every spec signs (the sandbox API's ``runner_td.RUN_LIMIT_KEYS``),
# present only when the run names them.
AGENT_TIMEOUT_KEY = "agent_timeout_seconds"
CARD_MODE_KEY = "card_mode"
CALL_DEADLINE_KEY = "call_deadline_seconds"


def _bounded(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def run_limit_problems(spec: Mapping[str, Any]) -> list[str]:
    """The run limits the spec signs, bounded exactly as the sandbox API bounds them; empty when
    they agree. ``limits.agent_timeout_seconds`` (60 to 14,400) and ``limits.card_mode`` (true,
    with ``limits.call_deadline_seconds`` from 540 to 1,800, and only with it) belong to a Harbor
    model run only; a model run's ``budget.trial`` is 1 to 10,000 requests and 1 to 400,000,000
    tokens (the API's trial-cap settings; no longer only their defaults)."""
    problems: list[str] = []
    item = spec.get("set") if isinstance(spec.get("set"), Mapping) else {}
    limits = spec.get("limits") if isinstance(spec.get("limits"), Mapping) else {}
    harbor_model = item.get("harness") == "harbor" and spec.get("agent") != "oracle"
    if AGENT_TIMEOUT_KEY in limits and not (
        harbor_model
        and _bounded(
            limits[AGENT_TIMEOUT_KEY],
            budgets.AGENT_TIMEOUT_MIN_SECONDS,
            budgets.AGENT_TIMEOUT_MAX_SECONDS,
        )
    ):
        problems.append(f"limits.{AGENT_TIMEOUT_KEY}")
    if (CARD_MODE_KEY in limits or CALL_DEADLINE_KEY in limits) and not (
        harbor_model
        and limits.get(CARD_MODE_KEY) is True
        and _bounded(
            limits.get(CALL_DEADLINE_KEY),
            budgets.CALL_DEADLINE_MIN_SECONDS,
            budgets.CALL_DEADLINE_MAX_SECONDS,
        )
    ):
        problems.append(f"limits.{CARD_MODE_KEY}")
    budget = spec.get("budget")
    if isinstance(budget, Mapping):
        trial = budget.get("trial") if isinstance(budget.get("trial"), Mapping) else {}
        if not all(
            _bounded(trial.get(unit), 1, budgets.TRIAL_BUDGET_MAX[unit])
            for unit in budgets.TRIAL_BUDGET_MAX
        ):
            problems.append("budget.trial")
    return problems


def call_deadline_of(spec: Mapping[str, Any]) -> int | None:
    """A card_mode run's per-call model deadline (``limits.call_deadline_seconds``); None for every
    other run (its gate keeps the 540 s ``model_call_deadline``)."""
    limits = spec.get("limits") if isinstance(spec.get("limits"), Mapping) else {}
    if limits.get(CARD_MODE_KEY) is not True:
        return None
    value = limits.get(CALL_DEADLINE_KEY)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def agent_problems(spec: Mapping[str, Any]) -> list[str]:
    """``[AGENT_NOT_ALLOWED]`` when the run's set names ``agents`` (run spec v5's ``set.agents``,
    the installed list's set entry copied) and a model run's ``agent`` is not among them, else
    ``[]``. An oracle run is unaffected; a set without ``agents`` restricts nothing but a set's own
    agent (``budgets.NAMED_MODEL_AGENTS``), which runs only a set that names it; a malformed
    ``agents`` (not 1 to 8 distinct names) is refused for any agent, as the shared module's
    ``run_spec_v5_refusal`` does; a named agent of one grading mode (``budgets.NAMED_AGENT_MODES``:
    mini-swe-agent, patch transfer) on a set of another is refused. Checked first at intake, so
    such a run stops before any trial with the cause named (``AgentNotAllowed``)."""
    item = spec.get("set") if isinstance(spec.get("set"), Mapping) else {}
    agent = spec.get("agent")
    mode = budgets.NAMED_AGENT_MODES.get(agent) if isinstance(agent, str) else None
    if mode is not None and item.get("grading_mode") != mode:
        # mini-swe-agent runs only a patch-transfer set, as the API refuses it elsewhere.
        return [AGENT_NOT_ALLOWED]
    if "agents" not in item:
        # A set's own agent (the function-calling ``automationbench-api``, mini-swe-agent) runs
        # only a set that names it, as the API refuses it elsewhere (``runs.check_agent``).
        own = {name for names in budgets.NAMED_MODEL_AGENTS.values() for name in names}
        return [AGENT_NOT_ALLOWED] if agent in own else []
    allowed = item["agents"]
    if not (
        isinstance(allowed, list)
        and 1 <= len(allowed) <= SET_AGENTS_MAX
        and all(isinstance(name, str) and SET_AGENT.fullmatch(name) for name in allowed)
        and len(set(allowed)) == len(allowed)
    ):
        return [AGENT_NOT_ALLOWED]  # malformed, for any agent (the shared module's rule)
    if spec.get("agent") != "oracle" and spec.get("agent") not in allowed:
        return [AGENT_NOT_ALLOWED]
    return []


def grader_plan_problems(spec: Mapping[str, Any]) -> list[str]:
    """``["grader_plan"]`` when a Harbor patch-transfer spec's ``egress.plans.grader`` is neither
    the ``none`` plan nor a grading network's (``plans.grading_network_of``, against the platform
    endpoints of the handover), else ``[]``: the run then stops ``spec_mismatch`` at intake
    instead of failing each trial before its creates."""
    item = spec.get("set") if isinstance(spec.get("set"), Mapping) else {}
    if item.get("harness") != "harbor" or item.get("grading_mode") != "patch_transfer":
        return []
    egress = spec.get("egress") if isinstance(spec.get("egress"), Mapping) else {}
    found = egress.get("plans") if isinstance(egress.get("plans"), Mapping) else {}
    try:
        plans.grading_network_of(found.get("grader"))
    except ChutesRequestError:
        return ["grader_plan"]
    return []


def budget_agent(harness: str, agent: str) -> str:
    """The agent the run's budgets time (the sandbox API's ``runner_td.budget_agent``): an
    installed agent CLI of a variant run, and a model agent a set names
    (``budgets.NAMED_MODEL_AGENTS``: the function-calling ``automationbench-api`` and
    mini-swe-agent), are timed as their harness's model agent (the same task timeouts)."""
    if agent in agents.AGENTS or agent in budgets.NAMED_MODEL_AGENTS.get(harness, ()):
        return budgets.MODEL_AGENTS.get(harness, agent)
    return agent


# ----------------------------------------------------------------------------- closure


def prepare_caches(
    record: Mapping[str, Any],
    *,
    source: Path,
    work: Path,
    environ: MutableMapping[str, str],
) -> bool:
    """``HF_HOME`` and ``HF_DATASETS_CACHE`` under ``work``; when the record says
    ``caches: "baked"``, the baked caches are copied there first, each file checked against the
    closure manifest. Returns whether a copy ran."""
    target = work / "cache" / "hf"
    copied = False
    if record.get("caches") == "baked":
        manifest = {
            item["path"]: item["sha256"]
            for item in (record.get("closure") or {}).get("files") or []
        }
        for path in sorted(p for p in source.rglob("*") if p.is_file()):
            want = manifest.get(str(path))
            data = path.read_bytes()
            if want is None or hashlib.sha256(data).hexdigest() != want:
                raise ClosureViolation(f"cache file {path} is not in the closure manifest")
            out = target / path.relative_to(source)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
        copied = True
    target.mkdir(parents=True, exist_ok=True)
    environ["HF_HOME"] = str(target)
    environ["HF_DATASETS_CACHE"] = str(target / "datasets")
    return copied


# -------------------------------------------------------------------- the TD's process


def package_version() -> str:
    """The installed ``chutes-sandboxes`` distribution's version (the runner image installs the
    project non-editably): ``runner_version.version``."""
    from importlib.metadata import version

    return version("chutes-sandboxes")


@dataclass
class TdEnv:
    """What one TD life uses; tests replace the socket, the clock, the transports and the
    trial runner."""

    sink: Any  # RunnerSocket: handover() once, append()
    clock: Clock = field(default_factory=MonotonicClock)
    record_path: Path = RECORD_PATH
    tasks_root: Path = TASKS_ROOT
    cache_source: Path = CACHE_SOURCE
    work_dir: Path = WORK_DIR
    transport: httpx.AsyncBaseTransport | None = None  # the sandbox API's
    provider_transport: Any = None  # the gate's (tests); None: one TLS connection per attempt
    runner: TrialRunner | None = None
    environ: MutableMapping[str, str] = field(default_factory=lambda: os.environ)
    version: str = field(default_factory=package_version)
    # A variant run's relay (tests only): its TLS context instead of the handover's material, its
    # listen address when the sink passes no listener, the address a passed listener is bound to
    # instead of the handover's and the relay port, the pin table.
    relay_context: Any = None
    relay_listen: tuple[str, int] | None = None
    relay_bound: tuple[str, int] | None = None
    openshell_table: Mapping[str, Any] | None = None
    # A Chutes TEE model's attestation (``attest.Deps``: the clocks, the quote verifier, the GPU
    # policy, the quote reader); None: the real ones. ``wall``: the gate's wall clock.
    attestation: Any = None
    wall: Callable[[], datetime] | None = None


@dataclass
class TdResult:
    exit_code: int
    run_id: str | None = None
    manifest: dict[str, Any] | None = None
    report: RunReport | None = None
    finish_status: str | None = None


def set_doc_of(spec: Mapping[str, Any]) -> dict[str, Any]:
    """The run's set metadata from its spec: the set,
    the harness and its version, and ``grading`` (the mode and its fixed label). The
    availability catalog is not baked into the runner image, so nothing is
    read from a repository path at run time; ``prepare`` validates the spec before any trial."""
    item = spec.get("set") or {}
    mode = item.get("grading_mode")
    return {
        "set_id": item.get("set_id"),
        "harness": item.get("harness"),
        "harness_version": HARNESS_VERSIONS.get(str(item.get("harness")), "unknown"),
        "grading": {"mode": mode, "label": LABELS.get(str(mode), "")},
    }


def runner_version(record: Mapping[str, Any], version: str) -> dict[str, str]:
    commit = str((record.get("source") or {}).get("commit") or "unknown")
    return {"version": version, "commit": commit}


async def claim_run(api: RunApi, clock: Clock) -> tuple[dict[str, Any], int, int]:
    """The claim: ``sent_ns`` before the first attempt that may have committed it,
    ``received_ns`` at its reply. A 204 commits nothing, so the next attempt's send time
    counts; a lost reply may have, so the earlier send time is kept."""
    start = clock.mono_ns()
    sent_ns: int | None = None
    while True:
        attempt_ns = clock.mono_ns()
        if sent_ns is None:
            sent_ns = attempt_ns
        try:
            claim = await api.claim()
        except TransportFailure:
            claim = None
        except ApiError:
            claim, sent_ns = None, None
        else:
            if claim is None:
                sent_ns = None
        if claim is not None:
            assert sent_ns is not None
            return claim, sent_ns, clock.mono_ns()
        if clock.mono_ns() - start > CLAIM_WINDOW_SECONDS * NS:
            raise TransportFailure("no claim within the window", sent=False)
        await clock.sleep(CLAIM_RETRY_SECONDS)


async def heartbeats(
    api: RunApi, clock: Clock, run: RunContext, version: Mapping[str, str]
) -> None:
    """Every 15 s: ``{active_run_id, runner_version}``; ``cancel_run_id`` cancels the run and
    ``deadline_run_id`` is the ``api_signal`` deadline. A failed heartbeat is retried at the next
    tick."""
    run_id = run.spec["run_id"]
    while True:
        try:
            reply = await api.heartbeat({"active_run_id": run_id, "runner_version": dict(version)})
        except (ApiError, TransportFailure):
            reply = {}
        received = clock.mono_ns()
        if isinstance(reply, Mapping):
            if reply.get("deadline_run_id") == run_id:
                run.deadline.signal("api_signal", received)
            if reply.get("cancel_run_id") == run_id:
                run.cancel.set()
        await clock.sleep(HEARTBEAT_SECONDS)


# The run spec shapes a runner session runs, by the spec's shape (``ss.run_spec_shape``: v6
# carries v5's, v7 v4's, v8 v2's and v9 v3's): a v5 session only v4's shape, a v4 session v3's
# or (shared module revision 5) v5's, a v3 session only v2's; any other (v2) only v1's.
SHAPES_OF_SESSION = {
    ss.SESSION_SCHEMA_V5: (ss.RUN_SPEC_SCHEMA_V4,),
    ss.SESSION_SCHEMA_V4: (ss.RUN_SPEC_SCHEMA_V3, ss.RUN_SPEC_SCHEMA_V5),
    ss.SESSION_SCHEMA_V3: (ss.RUN_SPEC_SCHEMA_V2,),
}
# The shapes that sign ``boundary`` (J14's rules 1 and 2 from the runner's side).
BOUNDARY_SHAPES = (ss.RUN_SPEC_SCHEMA_V3, ss.RUN_SPEC_SCHEMA_V4, ss.RUN_SPEC_SCHEMA_V5)


def tee_problems(spec: Mapping[str, Any], session: Mapping[str, Any]) -> list[str]:
    """The run spec's version against the runner session's: a v4 session runs a run spec v3 or
    v5 and a v3 session only a run spec v2, whose resolved TEE is the session's own and is allowed
    by the request (J12); a v2 session runs only a run spec v1. A v5 session runs a run spec v4,
    or one of v5's shape in installed-CLI root mode (``root_mode``), and no other. Names of the
    failed checks."""
    schema = str(session.get("schema"))
    if root_mode.is_root_spec(spec):
        # Installed-CLI root mode: a run of v5's shape on the relay's v5 runner session only.
        if schema != ss.SESSION_SCHEMA_V5:
            return ["spec version"]
    elif ss.run_spec_shape(spec) not in SHAPES_OF_SESSION.get(schema, (ss.RUN_SPEC_SCHEMA,)):
        return ["spec version"]
    if schema not in SHAPES_OF_SESSION:
        return []
    problems = []
    if spec.get("tee_type") != session.get("tee_type"):
        problems.append("tee_type")
    if spec.get("tee_requested") not in (spec.get("tee_type"), "any"):
        problems.append("tee_requested")
    return problems


def boundary_problems(spec: Mapping[str, Any], session: Mapping[str, Any]) -> list[str]:
    """A run spec v3's boundary against the shared rules, and the runner TD's own (J14 rules 1
    and 2): the spec's ``boundary`` passes R9, R10 and R13
    (``run_boundary_refusal`` over its ``agent`` and ``set.grading_mode``, the function J14
    evaluates), and a v4 runner session is an isolated VM's (the runner TD never shares a
    VM). Names of the failed checks; none for a run spec v1 or v2, whose TDs are all
    isolated VMs."""
    problems = []
    shape = ss.run_spec_shape(spec)
    if shape in BOUNDARY_SHAPES:
        refusal = ss.run_boundary_refusal(
            spec.get("boundary"),
            agent=spec.get("agent"),
            grading_mode=(spec.get("set") or {}).get("grading_mode"),
        )
        if refusal is not None:
            problems.append(f"boundary: {refusal}")
    if shape == ss.RUN_SPEC_SCHEMA_V5:
        # Shared module revision 5: run spec v5's own coherence (J14's rule for it).
        refusal = ss.run_spec_v5_refusal(spec)
        if refusal is not None:
            problems.append(f"run spec v5: {refusal}")
        if root_mode.is_root_spec(spec):
            # Installed-CLI root mode against this image and the relay's runner session.
            problems += [f"root mode: {name}" for name in root_mode.spec_problems(spec, session)]
    if shape == ss.RUN_SPEC_SCHEMA_V4:
        # The OpenShell variant (J14's run spec v4 rules from the runner's side): isolated, the
        # variant, an installed CLI with the digests this image pins; a v5 runner session.
        problems += [f"variant: {name}" for name in variant_mod.spec_problems(spec)]
        if session.get("sandbox_variant") != ss.OPENSHELL_VARIANT:
            problems.append("runner variant")
    if (
        session.get("schema") in (ss.SESSION_SCHEMA_V4, ss.SESSION_SCHEMA_V5)
        and session.get("boundary") != ss.ISOLATED_BOUNDARY
    ):
        problems.append("runner boundary")
    return problems


def lifetime_end_ns(session: Mapping[str, Any]) -> int | None:
    """The TD's lifetime end on CLOCK_MONOTONIC: the session's anchor plus its lifetime [I]."""
    anchor, lifetime = session.get("monotonic_anchor_ns"), session.get("lifetime_max_seconds")
    if type(anchor) is not int or type(lifetime) is not int:
        return None
    return anchor + lifetime * NS


async def send_finish(
    api: RunApi,
    clock: Clock,
    run_id: str,
    body: bytes,
    *,
    claim_sent_ns: int,
    run_deadline_seconds: int,
    lifetime_end: int | None,
) -> tuple[str, int | None]:
    """The finish resend: identical bytes until the sandbox API answers; backoff at most 15 s;
    stops at the earliest of 600 s after the first send, the TD's remaining lifetime at 300 s, and
    ``claim.sent_ns + run_deadline_seconds + 960 s``. Returns the run_call status and HTTP
    status."""
    first = clock.mono_ns()
    stops = [
        first + FINISH_WINDOW_SECONDS * NS,
        claim_sent_ns + (run_deadline_seconds + budgets.HARD_DEADLINE_GRACE_SECONDS) * NS,
    ]
    if lifetime_end is not None:
        stops.append(lifetime_end - FINISH_LIFETIME_FLOOR_SECONDS * NS)
    stop_at = min(stops)
    backoff = 1.0
    while True:
        try:
            response = await api.finish(run_id, body)
        except ApiError as exc:
            if exc.status < 500 and exc.status != 429:
                return "failed", exc.status
        except TransportFailure:
            pass
        else:
            return "completed", response.status_code
        now = clock.mono_ns()
        if now >= stop_at:
            return "outcome_unknown", None
        await clock.sleep(min(backoff, FINISH_BACKOFF_CAP, max((stop_at - now) / NS, 0.001)))
        backoff = min(backoff * 2, FINISH_BACKOFF_CAP)


def run_status(stop: StopState, deadline: Mapping[str, Any] | None) -> tuple[str, str | None]:
    """``(state, reason)`` of the finish body: ``failed``/``run_deadline`` after a cut,
    ``cancelled`` after the creator's cancel, ``failed`` with the stop cause, else completed."""
    if deadline is not None:
        return "failed", "run_deadline"
    if stop.cause == "cancelled":
        return "cancelled", None
    if stop.cause is not None:
        return "failed", stop.cause
    return "completed", None


def load_record(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_task_images(tasks_root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """The baked ``{builds, imports}`` (``TASK_IMAGES_FILE``). A missing or malformed file gives
    none, so no runtime block can be established and every sandbox is refused
    ``binding_mismatch`` before use (fail closed)."""
    try:
        doc = json.loads((tasks_root / TASK_IMAGES_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, {}
    if not isinstance(doc, dict):
        return {}, {}
    builds, imports = doc.get("builds"), doc.get("imports")
    return (
        dict(builds) if isinstance(builds, dict) else {},
        dict(imports) if isinstance(imports, dict) else {},
    )


async def run_td(env: TdEnv) -> TdResult:
    """One TD life: handover, claim, the run, the finish."""
    handover = await env.sink.handover()
    credential, provider_key = handover["credential"], handover["provider_key"] or ""
    # Log records, stdout, stderr and every uncaught exception's traceback.
    redactor = install_redaction([credential, provider_key])
    install_stream_redaction(redactor)
    HOLDER.set_token(credential)
    if provider_key:
        HOLDER.register_secret(provider_key)
    session = handover["session"]
    env.work_dir.mkdir(parents=True, exist_ok=True)
    endpoints = env.work_dir / "platform-endpoints.json"
    endpoints.write_text(json.dumps(handover["platform_endpoints"]))
    plans.set_platform_endpoints(endpoints)
    recorder = rec.Recorder(env.sink, record_schema=rec.record_schema(session))
    record = load_record(env.record_path)
    version = runner_version(record, env.version)
    secrets = tuple(s.encode() for s in (credential, provider_key) if s)
    # The run's client: HOLDER's credential, so HOLDER.clear() stops stuck work too.
    builds, imports = load_task_images(env.tasks_root)
    bindings = Bindings(
        spec={},
        runner_sandbox_id=str(session["sandbox_id"]),
        secrets=secrets,
        builds=builds,
        imports=imports,
    )
    api_doc = handover["api"]
    client = RunnerClient(
        api_doc["url"],
        ca_pem=api_doc["ca_pem"],
        holder=HOLDER,
        environ={},
        recorder=recorder,
        limits=RUNNER_POOL,
        transport=env.transport,
        bindings=bindings,
    )
    api = RunApi(client)
    claim, sent_ns, received_ns = await claim_run(api, env.clock)
    spec, run_id = claim["spec"], claim["run_id"]
    api.run_id = run_id
    bindings.spec = spec
    # A card_mode run's sandbox creates wait longer for capacity (``child.capacity_wait_of``);
    # every other run's client keeps the wait it was built with.
    if run_limits(spec)["card_mode"]:
        client.set_capacity_wait(capacity_wait_of(True))
    model = spec.get("model") or None
    await recorder.append(
        rec.run_open(
            run_id=run_id,
            run_spec_sha256=handover["run_spec_sha256"],
            version=version["version"],
            commit=version["commit"],
            harness=spec["set"]["harness"],
            agent=spec["agent"],
            provider=model["provider"] if model else None,
            model=model["model"] if model else None,
            claim_sent_ns=sent_ns,
            claim_received_ns=received_ns,
        )
    )
    deadline = Deadline(
        env.clock,
        claim_sent_ns=sent_ns,
        claim_received_ns=received_ns,
        run_deadline_seconds=int(spec["limits"]["run_deadline_seconds"]),
    )
    run = RunContext(
        spec=spec,
        set_doc=set_doc_of(spec),
        recorder=recorder,
        client=client,
        routes=api,
        gate=None,
        config={
            "tasks_root": str(env.tasks_root),
            "trials_dir": str(env.work_dir / "trials"),
            "api_url": api_doc["url"],
            "redactor": redactor,
        },
        deadline=deadline,
        bindings=bindings,
    )
    beat = asyncio.ensure_future(heartbeats(api, env.clock, run, version))
    clock_cut = asyncio.ensure_future(deadline.watch_clock())
    report: RunReport | None = None
    try:
        await prepare(env, run, handover, record, recorder, api)
        if run.stop.cause is None:
            report = await run_trials(run, env.runner or default_runner(run.config))
        if report is not None and report.abandoned:
            # Trial work that may still act is never acknowledged: no run_finish.
            return TdResult(2, run_id, None, report)
        return await finish(env, run, handover, session, recorder, api, sent_ns, report)
    finally:
        clock_cut.cancel()
        beat.cancel()
        unused = take_relay_listener(env.sink)  # a run that never started its relay
        if unused is not None:
            unused.close()
        if bindings.variant is not None:
            await bindings.variant.aclose()
        judge_gate = run.config.get("judge_gate")
        if judge_gate is not None and judge_gate.renewal is not None:
            judge_gate.renewal.stop()  # a Chutes judge's own; stop is idempotent
        if run.gate is not None:
            if run.gate.renewal is not None:
                run.gate.renewal.stop()
            await run.gate.aclose()
        with contextlib.suppress(Exception):
            await client.aclose()


async def prepare(
    env: TdEnv,
    run: RunContext,
    handover: Mapping[str, Any],
    record: Mapping[str, Any],
    recorder: rec.Recorder,
    api: RunApi,
) -> None:
    """Steps 3-5: the recomputation, the closure, the caches, the gate and its lookup. A refusal
    sets the run's stop cause; no trial starts."""
    spec = run.spec
    harness = spec["set"]["harness"]
    model = spec.get("model") or None
    problems: list[str] = agent_problems(spec)
    try:
        validate_run_spec(spec)
    except Exception as exc:  # noqa: BLE001 - jsonschema's errors and any other
        problems.append(f"schema: {type(exc).__name__}")
    if ss.canonical_sha256(spec) != handover["run_spec_sha256"]:
        problems.append("run_spec_sha256")
    session = handover["session"]
    problems += tee_problems(spec, session)
    problems += boundary_problems(spec, session)
    # Shared module revision 6: the runner TD's egress plan is its spec's (``runner_plan_refusal``,
    # the rule J8 holds offline): a dual-provider plan only for a QA run whose judge is on the other
    # provider, so a run whose TD cannot reach every provider it calls stops before any call.
    egress = session.get("egress")
    plan = egress.get("plan") if isinstance(egress, Mapping) else None
    if plan is not None and ss.runner_plan_refusal(plan, spec) is not None:
        problems.append("runner plan")
    if ss.trial_rerun_rule(spec) is not None:
        # Under the in-run re-run rule a task has one trial per attempt, attempt 1 included (J10):
        # a spec naming a task twice would make the runner open two of its attempt 1.
        ids = [
            str(task.get("task_id"))
            for task in spec.get("tasks") or []
            if isinstance(task, Mapping)
        ]
        if len(ids) != len(set(ids)):
            problems.append("tasks repeated")
    problem = variant_mod.handover_problem(handover)
    if problem is not None:
        problems.append(problem)
    image = session.get("task_image") or {}
    runner_image = spec.get("runner_image") or {}
    for name in ("repository", "manifest_digest", "build_record_sha256"):
        if image.get(name) != runner_image.get(name):
            problems.append(f"runner_image.{name}")
    from chutes_sandboxes_runner import qa_trials

    # A QA run whose judge is on the other provider carries the user's OpenRouter key
    # in its release (``qa_trials.judge_key_problem`` checks that handover) and its Chutes token
    # only through the renewal channel.
    dual = qa_trials.dual_provider(spec)
    if not dual and (model or {}).get("provider") != handover.get("provider"):
        problems.append("provider")
    if spec.get("billing") is not None and not dual:
        # A billed run's first token is a bearer, or no call is made.
        from chutes_sandboxes_runner import renewal

        if not renewal.is_bearer(handover.get("provider_key")):
            problems.append("billing credential")
    problems += run_limit_problems(spec)
    if harness == ss.QA_HARNESS:
        problems += qa_trials.spec_problems(spec, record)
    else:
        problems += recompute_spec(spec, record)
    problems += grader_plan_problems(spec)
    if problems:
        LOG.warning("spec_mismatch: %s", ", ".join(problems)[:512])
        named = AgentNotAllowed() if AGENT_NOT_ALLOWED in problems else SpecMismatch()
        run.stop.stop("spec_mismatch", named)
        return
    try:
        # The caches first: before any datasets module is imported.
        prepare_caches(record, source=env.cache_source, work=env.work_dir, environ=env.environ)
    except ClosureViolation as exc:
        LOG.warning("closure_violation: %s", exc)
        run.stop.stop("closure_violation", exc)
        return
    pack = None
    if harness == ss.QA_HARNESS:
        pack = await prepare_qa_pack(env, run, api, handover)
        if pack is None:
            return
    if model is None:
        if pack is not None:
            from chutes_sandboxes_runner import qa_trials

            run.config["qa"] = qa_trials.QAEngine(
                spec=spec,
                pack=pack,
                recorder=recorder,
                runner_sandbox_id=str(handover["session"]["sandbox_id"]),
            )
        return
    from chutes_sandboxes_runner.gate import ModelGate, RateShare, grant_of

    trial_cap, grant = grant_of(spec)
    qa = spec.get("qa") if pack is not None else None
    judge = qa.get("judge") if qa is not None else None
    judge_provider = judge["provider"] if isinstance(judge, Mapping) else None
    # The run's share of the QA call rate: every Chutes call of the run, the model's and a Chutes
    # judge's (the judge may be on Chutes when the model is not).
    rate = (
        RateShare(int(qa["calls_per_minute"]))
        if qa is not None and "chutes" in (model["provider"], judge_provider)
        else None
    )
    gate = ModelGate(
        provider=model["provider"],
        model=model["model"],
        key=provider_key_for(model["provider"], spec, handover),
        recorder=recorder,
        store=BodyPut(api),
        grant=grant,
        trial_cap=trial_cap,
        secrets=(handover["credential"],),
        max_output_tokens=int(model["max_output_tokens"]),
        transport=env.provider_transport,
        wall=env.wall,
        # A QA run's gate (``qa_trials``): its calls at once, the spec's call deadline,
        # the run's rate share, the pack's key scan and the accepts' request digests. A card_mode
        # run's gate takes its spec's ``limits.call_deadline_seconds``; every other run's the 540 s
        # ``CALL_DEADLINE``.
        call_deadline=(
            spec["set"]["qa"]["call_deadline_seconds"] if qa is not None else call_deadline_of(spec)
        ),
        rate=rate if model["provider"] == "chutes" else None,
        key_scan=pack.scan if pack is not None else None,
        request_digests=qa is not None,
        concurrent=qa is not None,
    )
    run.gate = gate
    billing = spec.get("billing")
    if billing is not None and billing["provider"] == model["provider"]:
        # The signed-in user's credential (the handover's provider key, sealed as an
        # OpenRouter key is) renewed through the run's chain; every gate of the run shares it.
        gate.renewal = billing_renewal(env, run, handover, api, gate)
        gate.renewal.start()
    judge_gate = None
    if isinstance(judge, Mapping):
        judge_gate = gate.judge_gate(
            model=judge["model"],
            max_output_tokens=int((judge.get("settings") or {}).get("max_tokens") or 8192),
            rate=rate if judge_provider == "chutes" else None,
            provider=judge_provider,
            key=provider_key_for(str(judge_provider), spec, handover) if dual else None,
        )
        run.config["judge_gate"] = judge_gate
        if dual and billing is not None and billing["provider"] == judge_provider:
            # A Chutes judge on an OpenRouter model's run: the user's Chutes token
            # through the run's renewal channel, into the judge's own key cell.
            judge_gate.renewal = billing_renewal(env, run, handover, api, judge_gate)
            judge_gate.renewal.start()
        if dual:
            chutes_side = gate if model["provider"] == "chutes" else judge_gate
            if not await first_token(chutes_side, env.clock.sleep):
                LOG.warning("spec_mismatch: no Chutes credential came through the renewal channel")
                run.stop.stop("spec_mismatch", ChutesCredentialUnavailable())
                return
    limit, source, attestation = None, None, None
    stopped: str | None = None
    stopped_by: BaseException | None = None  # the stop's named cause (its class), when it has one
    body: bytes | None = None
    if harness == "harbor" or model["provider"] == "chutes":
        body, source = await gate.lookup_models()
        if body is not None and harness == "harbor":
            window = ss.parse_context_length(body, model["model"])
            cap = model.get("max_input_tokens")
            limit = None if window is None else (window if cap is None else min(cap, window))
        if model["provider"] == "chutes":
            stopped, attestation = await attest_model(env, run, handover, gate, body)
            if stopped is None and attestation is None and root_mode.relay_run(spec):
                # The TD's own list does not mark the model TEE (the API admitted it on its id
                # or the catalog): a run through the model relay (the variant's, a root-mode
                # run's) calls a Chutes model only end to end encrypted, so it stops here,
                # before any trial, rather than run trials whose every call the relay refuses.
                LOG.warning(
                    "model_attestation_unavailable: the run's own model list does not mark the "
                    "variant run's Chutes model TEE"
                )
                from chutes_sandboxes_runner import attest

                stopped, stopped_by = attest.UNAVAILABLE, VariantModelNotTee()
    if judge_gate is not None and judge_provider == "chutes" and stopped is None:
        judge_body = body
        if model["provider"] != "chutes":
            # The run made no Chutes lookup; the judge's own (``model_role`` judge).
            judge_body, _ = await judge_gate.lookup_models()
        stopped, stopped_by = await attest_judge(env, handover, gate, judge_gate, judge_body)
    await recorder.append(
        rec.run_limits(
            max_input_tokens=limit,
            max_output_tokens=int(model["max_output_tokens"]),
            source_call_id=source,
            model_attestation=attestation,
        )
    )
    if stopped is not None:
        run.stop.stop(stopped, stopped_by)
        return
    if harness == "harbor":
        if limit is None:
            run.stop.stop("model_context_unknown")
            return
        gate.context_window = limit
        if root_mode.relay_run(spec):
            # The installed agent CLI reaches the gate through the model relay only.
            await start_variant_relay(env, run, handover, recorder, api, model["model"])
            return
        await gate.serve()
    elif pack is not None:
        from chutes_sandboxes_runner import qa_trials

        run.config["qa"] = qa_trials.QAEngine(
            spec=spec,
            pack=pack,
            recorder=recorder,
            runner_sandbox_id=str(handover["session"]["sandbox_id"]),
            run_gate=gate,
            judge_gate=judge_gate,
        )
    elif root_mode.relay_run(spec):
        run.stop.stop("spec_mismatch", variant_mod.RelayUnavailable())


async def prepare_qa_pack(
    env: TdEnv, run: RunContext, api: RunApi, handover: Mapping[str, Any]
) -> Any:
    """A QA run's pack (``qa_trials.fetch_pack``) once the spec checks passed, or None after the
    run's stop: ``spec_mismatch`` with ``JudgeKeyUnavailable`` when the run does not carry its
    judge's credential (``qa_trials.judge_key_problem``), with the pack's refusal
    (``QAPackUnavailable``, ``PackError``) when the pack cannot be fetched or is not the signed
    one, or when an item is not in it."""
    from chutes_sandboxes.qa.pack import PackError
    from chutes_sandboxes_runner import qa_trials

    spec = run.spec
    if qa_trials.judge_key_problem(spec, handover):
        LOG.warning("spec_mismatch: the run does not carry its judge's credential")
        run.stop.stop("spec_mismatch", qa_trials.JudgeKeyUnavailable())
        return None
    try:
        pack = await qa_trials.fetch_pack(
            api.client, spec["run_id"], spec["set"]["qa"], env.work_dir / qa_trials.PACK_DIR
        )
        problem = qa_trials.items_problem(pack, spec)
        if problem is not None:
            raise PackError(problem)
    except (qa_trials.QAPackUnavailable, PackError, OSError, ValueError, KeyError) as exc:
        LOG.warning("spec_mismatch: the QA pack (%s)", type(exc).__name__)
        run.stop.stop("spec_mismatch", exc)
        return None
    return pack


async def attest_judge(
    env: TdEnv, handover: Mapping[str, Any], gate: Any, judge_gate: Any, body: bytes | None
) -> tuple[str | None, BaseException | None]:
    """A QA run's Chutes judge: the TEE decision from the
    run's recorded model list for the judge's model and, for a TEE judge, its own attestation on
    the judge's gate (its calls ``model_role`` ``judge``, so J13 reads the run model's only),
    sharing the run's evidence pacer (one budget and rate per run). The judge's gate then
    encrypts every judge call. Returns the run's stop cause and its named cause, or (None, None).
    Fail closed as for the run's model: an undecidable list or no attested instance stops the run
    before any trial; a Chutes judge the list does not mark TEE is refused (``spec_mismatch``,
    ``JudgeNotAttested``: a QA run's Chutes judge is a TEE model)."""
    from chutes_sandboxes_runner import attest

    decided = attest.decision(body, judge_gate.model)
    if decided["required"] is None:
        LOG.warning("model_attestation_unavailable: the model list decides nothing for the judge")
        return attest.UNAVAILABLE, None
    if not decided["required"]:
        from chutes_sandboxes_runner import qa_trials

        LOG.warning("spec_mismatch: the judge's model is not a TEE model")
        return "spec_mismatch", qa_trials.JudgeNotAttested()
    if decided["chute_id"] is None:
        LOG.warning("model_attestation_unavailable: no chute for the judge's model")
        return attest.UNAVAILABLE, None
    attestation = attest.ModelAttestation(
        gate=judge_gate,
        model=judge_gate.model,
        chute_id=decided["chute_id"],
        session_sha256=ss.session_sha256(handover["session"]),
        deps=env.attestation,
    )
    if gate.e2ee is not None:
        attestation.pacer = gate.e2ee.pacer
    try:
        await attestation.prepare()
    except attest.AttestationStop as exc:
        LOG.warning("judge %s: %s", exc.cause, exc.reason)
        return exc.cause, None
    judge_gate.e2ee = attestation
    return None, None


async def start_variant_relay(
    env: TdEnv,
    run: RunContext,
    handover: Mapping[str, Any],
    recorder: rec.Recorder,
    api: RunApi,
    model: str,
) -> None:
    """A variant run's model relay, listening before any trial (module docstring); the run stops
    ``spec_mismatch`` when it cannot serve. The relay's TLS key joins every secret scan first
    (the env guard, the log redaction, the gate's requests and answers, the run's sandbox calls),
    as the credential and the provider key do. The relay listens on the socket the handover
    passed (``take_relay_listener``), which it then owns; closed here when it cannot serve. A
    root-mode run's relay (``root_mode.start_relay``) takes root mode's options, and its trials'
    agents trust the relay root the runner session names (``config["relay_root_pem"]``)."""
    listener = take_relay_listener(env.sink)
    root = root_mode.is_root_spec(run.spec)
    try:
        material = variant_mod.relay_material(handover)
        if material is not None:
            register_secrets(run, variant_mod.relay_secrets(material))
        if root and root_mode.relay_root_pem(handover["session"]) is None:
            raise variant_mod.RelayUnavailable("the runner session names no relay root")
        starter = root_mode.start_relay if root else variant_mod.start_relay
        relay = await starter(
            spec=run.spec,
            session=handover["session"],
            material=material,
            recorder=recorder,
            store=BodyPut(api),
            model=model,
            redactor=run.config.get("redactor"),
            table=env.openshell_table,
            sock=listener,
            listen=env.relay_listen,
            bound=env.relay_bound,
            context=env.relay_context,
        )
    except variant_mod.RelayUnavailable as exc:
        if listener is not None:
            listener.close()
        LOG.warning("spec_mismatch: the model relay cannot serve (%s)", exc)
        run.stop.stop("spec_mismatch", exc)
        return
    run.bindings.variant = relay
    if root:
        run.config["relay_root_pem"] = root_mode.relay_root_pem(handover["session"])


def take_relay_listener(sink: Any) -> Any:
    """The listening socket the variant handover passed (``RunnerSocket.take_relay_listener``),
    now the caller's; None without one (a standard run, or a test's sink)."""
    take = getattr(sink, "take_relay_listener", None)
    return take() if callable(take) else None


def register_secrets(run: RunContext, values: Sequence[str]) -> None:
    """Each value joins the env guard (``HOLDER``), the log redaction, the gate's scan and the
    run's sandbox-call scan."""
    redactor = run.config.get("redactor")
    for value in values:
        HOLDER.register_secret(value)
        if redactor is not None and hasattr(redactor, "canaries"):
            redactor.canaries.append(value)
        if run.gate is not None:
            run.gate.add_secret(value)
        if run.bindings is not None:
            run.bindings.secrets = tuple(run.bindings.secrets) + (value.encode("utf-8"),)


class VariantModelNotTee(Exception):
    """A variant run of a Chutes model whose own recorded model list does not mark the model TEE:
    the relay could only refuse every call, so the run stops ``model_attestation_unavailable``
    before any trial, with this class as its ``stopped_detail``."""


class ChutesCredentialUnavailable(Exception):
    """A QA run with its judge on the other provider takes the user's Chutes token
    only through the renewal channel, and none came before the run's first Chutes call (the run
    stops ``spec_mismatch`` before any call)."""


def provider_key_for(provider: str, spec: Mapping[str, Any], handover: Mapping[str, Any]) -> str:
    """The key a gate on ``provider`` starts with: the handover's provider key, except on the
    Chutes side of a QA run whose judge is on the other provider, whose release
    carries the user's OpenRouter key: that side starts with none and takes the user's Chutes
    token from the renewal channel (``first_token``)."""
    from chutes_sandboxes_runner import qa_trials

    if qa_trials.dual_provider(spec) and provider != handover.get("provider"):
        return ""
    return str(handover["provider_key"])


# The asks of the renewal channel for a dual run's first Chutes
# token at prepare, and the wait after each that brought none, so a passing failure of the sandbox
# API's credential route (the channel's own ask included) does not stop the run: about 4 s at most,
# inside the run start's allowance (``budgets.RUN_OVERHEAD_PARTS``).
FIRST_TOKEN_ASKS = 3
FIRST_TOKEN_WAIT_SECONDS = 2.0


async def first_token(gate: Any, sleep: Callable[[float], Awaitable[Any]]) -> bool:
    """The gate holds a key, asking its renewal channel when it holds none yet (the
    channel's start asked already), at most ``FIRST_TOKEN_ASKS`` times ``FIRST_TOKEN_WAIT_SECONDS``
    apart on the run's clock (``sleep``: ``env.clock.sleep``, as prepare's other waits)."""
    for ask in range(FIRST_TOKEN_ASKS):
        if gate.key_generation > 0 or gate.renewal is None:
            break
        if ask:
            await sleep(FIRST_TOKEN_WAIT_SECONDS)
        await gate.renewal.renew()
    return bool(gate.key_generation > 0)


def billing_renewal(
    env: TdEnv, run: RunContext, handover: Mapping[str, Any], api: RunApi, gate: Any
) -> Any:
    """A billed run's credential channel (``renewal.CredentialRenewal``, channel v2): the
    first token is the handover's provider key (the gate's); each renewed token swaps the gate's
    key (every gate sharing its key cell) and joins the run's secrets (``register_secrets``)
    before it is used. On the Chutes side of a QA run whose judge is on the other
    provider (``gate`` the Chutes model's gate or the Chutes judge's), the first token is the
    channel's first renewal (``first_token``)."""
    from chutes_sandboxes_runner import renewal

    def take(token: str) -> None:
        register_secrets(run, [token])
        gate.set_key(token)

    return renewal.CredentialRenewal(
        fetch=api.credential,
        publish=api.publish_renewal_key,
        run_id=str(api.run_id),
        run_spec_sha256=str(handover["run_spec_sha256"]),
        on_token=take,
        sleep=env.clock.sleep,
    )


async def attest_model(
    env: TdEnv, run: RunContext, handover: Mapping[str, Any], gate: Any, body: bytes | None
) -> tuple[str | None, dict[str, Any] | None]:
    """A Chutes model run's TEE decision and, for a TEE model, the attestation before any trial
    (``attest``): ``(stop cause or None, run_limits.model_attestation or
    None)``. The decision is J13's own reading of the run's recorded ``models`` answer, from the
    TD's own request (``attest.decision``). Fail closed: an undecidable list stops the run
    ``model_attestation_unavailable``; a TEE model under a run spec other than v3 or v4 (no J13
    statement could be made; J13 applies to both, ``j13_applies``) or without a chute in the list
    stops it the same way before any attestation call; an attestation that passes no instance
    stops it ``model_attestation_failed`` or ``_unavailable``. Once an instance passed, the gate
    encrypts every chat call (``gate.e2ee``) and never sends one in plaintext: a variant run's
    (run spec v4) relay calls too, which the API admits only for Chutes TEE models."""
    from chutes_sandboxes_runner import attest

    spec = run.spec
    model = spec["model"]["model"]
    decided = attest.decision(body, model)
    if decided["required"] is None:
        LOG.warning("model_attestation_unavailable: the model list decides nothing")
        return attest.UNAVAILABLE, None
    if not decided["required"]:
        return None, None
    unrecorded = {
        "required": True,
        "measurements_call_id": None,
        "measurements_sha256": None,
        "measurements_bytes": None,
    }
    if ss.run_spec_shape(spec) not in BOUNDARY_SHAPES or decided["chute_id"] is None:
        LOG.warning(
            "model_attestation_unavailable: no run spec v3, v4 or v5, or no chute for the model"
        )
        return attest.UNAVAILABLE, unrecorded
    attestation = attest.ModelAttestation(
        gate=gate,
        model=model,
        chute_id=decided["chute_id"],
        session_sha256=ss.session_sha256(handover["session"]),
        deps=env.attestation,
    )
    try:
        await attestation.prepare()
    except attest.AttestationStop as exc:
        LOG.warning("%s: %s", exc.cause, exc.reason)
        return exc.cause, attestation.record()
    gate.e2ee = attestation
    return None, attestation.record()


async def finish(
    env: TdEnv,
    run: RunContext,
    handover: Mapping[str, Any],
    session: Mapping[str, Any],
    recorder: rec.Recorder,
    api: RunApi,
    sent_ns: int,
    report: RunReport | None,
) -> TdResult:
    """Step 7: the manifest, ``run_finish``, the finish ``run_call`` and its resend window."""
    spec = run.spec
    if run.deadline.event.is_set() and not any(r["op"] == "run_deadline" for r in recorder.records):
        await recorder.append(run.deadline.record([]))
    head = recorder.head
    assert head is not None
    from chutes_sandboxes_runner.manifest import deadline_record

    deadline = deadline_record(recorder.records)
    status, reason = run_status(run.stop, deadline)
    runner_image = spec.get("runner_image") or {}
    manifest = build_manifest(
        spec=spec,
        runner={
            "sandbox_id": session["sandbox_id"],
            "session_sha256": handover["session_sha256"],
            "image_digest": runner_image.get("manifest_digest"),
            "build_record_sha256": runner_image.get("build_record_sha256"),
        },
        records=recorder.records,
        bodies=run.gate.bodies.summary() if run.gate is not None else {"count": 0, "bytes": 0},
        chain_head=head,
        stop=run.stop,
        status=status,
        finished_at=utc_now(),
        sessions=run.bindings.sessions if run.bindings is not None else None,
    )
    await recorder.append(finish_record(manifest))
    body = rec.canonical_body({"state": status, "reason": reason, "manifest": manifest})
    call_id = await recorder.run_call_accept("finish", None, body)
    outcome, http_status = await send_finish(
        api,
        env.clock,
        spec["run_id"],
        body,
        claim_sent_ns=sent_ns,
        run_deadline_seconds=int(spec["limits"]["run_deadline_seconds"]),
        lifetime_end=lifetime_end_ns(session),
    )
    await recorder.run_call_outcome(call_id, outcome, http_status)
    return TdResult(0 if outcome == "completed" else 1, spec["run_id"], manifest, report, outcome)


async def amain() -> int:
    sink = await rec.RunnerSocket.connect()
    try:
        result = await run_td(TdEnv(sink=sink))
    finally:
        await sink.aclose()
    return result.exit_code


def main() -> int:
    # The process environment never carries a credential (the handover does).
    from chutes_sandboxes_runner.child import check_environment

    check_environment()
    shutil.rmtree(WORK_DIR / "trials", ignore_errors=True)
    return asyncio.run(amain())


if __name__ == "__main__":
    raise SystemExit(main())
