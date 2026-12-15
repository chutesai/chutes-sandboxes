"""The QA harness in the runner TD
(the shared module revision 5 names).

A run spec v5 with ``set.harness`` ``qa`` (grading mode ``qa_runner``, agent ``direct`` or
``oracle``, no sandbox members) runs here; ``td_main`` prepares it and ``child`` runs its trials:

1. **The spec** (``spec_problems``, at intake, beside the shared module's
   ``run_spec_v5_refusal``): the runner build record is a QA runner's (``harness`` ``qa``), its
   phase budgets the spec's; one trial lane in the spec (``parallel_trials`` 1: the items' calls
   are the parallelism, ``qa.parallel_calls``); a call deadline of at most ``CALL_DEADLINE_SECONDS``
   (1,800 s); the sampling and the judge's settings in the QA pack's ``check_sampling`` form
   once a spec's ``<name>_micros`` integers are read as numbers (``sampling_from_spec``); the
   judge's credential (``judge_key_problem``). A judge need not be that the judge is on the
   run model's provider: a judge on the other provider (``dual_provider``) takes the matching
   credential. The run's key release then carries the user's OpenRouter key (its ``provider``
   ``openrouter``), and the run's Chutes side, the model's or the judge's, takes the user's Chutes
   token through the billing renewal channel (``billing``); a dual run without both stops
   ``spec_mismatch`` ``JudgeKeyUnavailable`` before any call.
2. **The pack** (``fetch_pack``): every file fetched by its sha256 from the sandbox API's
   runner-only pack route (``PACK_ROUTE``, the run's credential), streamed to a TD-private
   directory under a size bound and its digest checked as it arrives: the header first, by the
   spec's ``set.qa.pack_sha256``; then the four files the header names, whose ``index.json``,
   ``keys.jsonl`` and ``scan.json`` digests must be the spec's. ``load_pack`` always gets the header
   pin and the index pin; the header's configuration and ``replies_visible`` must be the spec's. The
   files are removed once loaded (the pack is held in memory for the run). A pack that cannot be
   fetched or checked stops the run ``spec_mismatch`` (``QAPackUnavailable`` or ``PackError``)
   before any trial.
3. **The gates** (``td_main``): the run's gate is ``concurrent`` with the spec's call deadline,
   the run's rate share (``gate.RateShare``, ``qa.calls_per_minute``, for a Chutes model: every
   wire attempt on the Chutes key, a Chutes judge's included), the pack's scan strings
   (``key_scan``) and the accepts' request digests; the judge's gate (``ModelGate.judge_gate``) is
   bound to the spec's judge, attested on its own (``model_role`` ``judge``) for a Chutes TEE judge.
4. **The trials** (``QAEngine.run_trial``, ``child.default_runner``'s ``qa`` branch): one trial per
   item, its ``trial_open`` and upsert the trial loop's; the loop gives the run
   ``qa.parallel_calls`` trial lanes (``child.trial_lanes``) and ``qa_run.QARunner``'s call slots
   bound the calls to ``qa.parallel_calls`` across them; the item's samples go through the
   trial's run gate (``TrialPort``, purpose ``chat``) and its grades' judge calls through the
   trial's judge gate (purpose ``judge``), refused until every sample's chat call has its final
   outcome (``_ItemOrder`` and the run gate's open calls). The trial result is
   ``chutes.sandbox-trial-result.v2`` (``results.build_qa_result``): grading ``qa_runner``, no
   sandboxes, the verdict ``qa_grade`` bound to the trial's ``qa_grade`` records in the runner
   TD's chain, the reward the mean of the samples' scores, no reply text.

Nothing here logs an item, a key, a prompt, a reply or a judge body: digests, counts and class
names only.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import shutil
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

import httpx

from chutes_sandboxes.qa.pack import PACK_FILES, Pack, PackError, load_pack, sampling_from_spec
from chutes_sandboxes_runner import budgets
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import qa_run as qr
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.gate import BILLING_STATUSES, GateRefused
from chutes_sandboxes_runner.results import QA_RESULT_CODES, build_qa_result, qa_detail

LOG = logging.getLogger("chutes_sandboxes_runner.qa_trials")
BILLING_NOTES = frozenset(BILLING_STATUSES.values())  # credential_expired, billing_refused
# The harness version a QA trial result names (``td_main.HARNESS_VERSIONS``).
QA_HARNESS_VERSION = "chutes-qa-1"
# The sandbox API's runner-only pack route: one pack file's exact bytes by its sha256,
# the run spec's ``set.qa.pack_sha256`` or a file its header names; the run's credential.
PACK_ROUTE = "/internal/v1/runs/{run_id}/qa/files/{sha256}"
PACK_DIR = "qa-pack"
PACK_HEADER_MAX_BYTES = 1024 * 1024
# A pack file's bound: GraphWalks' 256K-1M configuration's prompts are the largest (400 items of up
# to about 1.75M characters each).
PACK_FILE_MAX_BYTES = 2 * 1024**3
PACK_TIMEOUT_SECONDS = 600.0
PACK_CONNECT_SECONDS = 10.0
# A pack file's fetches after a transient answer (429, 5xx, no complete answer): 5 in all, waiting
# 2, 4, 8 and 16 s between them.
PACK_FETCH_ATTEMPTS = 5
PACK_FETCH_BACKOFF_SECONDS = 2.0
CALL_DEADLINE_SECONDS = qr.CALL_DEADLINE_SECONDS
# The judge's output bound when its settings name none (max_tokens 8,192).
JUDGE_MAX_TOKENS = 8192


class QAPackUnavailable(Exception):
    """The pack could not be fetched, or a file is not the pinned one (the run stops
    ``spec_mismatch`` with this class as its detail; the message names no content)."""


class JudgeNotAttested(Exception):
    """The spec's Chutes judge is not a TEE model by the run's recorded model list: a QA run's
    Chutes judge is attested (the run stops ``spec_mismatch`` before any trial)."""


class JudgeKeyUnavailable(Exception):
    """The spec's judge is on another provider than the run's model and the run does not carry
    both credentials (``judge_key_problem``): the run stops ``spec_mismatch`` before any call."""


# --------------------------------------------------------------------------- the spec


def dual_provider(spec: Mapping[str, Any]) -> bool:
    """A model run whose QA judge is on the other provider than its model: the
    shared module's ``dual_provider_run`` (shared module revision 6), whose ``runner_plan_for_spec``
    gives such a run's runner TD both providers' hosts."""
    return ss.dual_provider_run(spec)


def judge_key_problem(spec: Mapping[str, Any], handover: Mapping[str, Any]) -> bool:
    """True when a model run cannot reach its judge's provider with the user's credential: a
    judge on another provider than the model that is not the dual form (``dual_provider``), or a
    dual run whose handover is not the OpenRouter key's (``provider`` ``openrouter`` and a key)
    or whose spec carries no ``billing`` (the user's Chutes token comes only through the billing
    renewal channel). A judge on the run model's provider uses the run's key."""
    qa: Mapping[str, Any] = spec["qa"] if isinstance(spec.get("qa"), Mapping) else {}
    judge = qa.get("judge")
    model = spec.get("model")
    if not isinstance(judge, Mapping) or not isinstance(model, Mapping):
        return False
    if judge.get("provider") == model.get("provider"):
        return False
    if not dual_provider(spec):
        return True
    billing = spec.get("billing")
    return (
        handover.get("provider") != "openrouter"
        or not handover.get("provider_key")
        or not isinstance(billing, Mapping)
        or billing.get("provider") != "chutes"
    )


def spec_problems(spec: Mapping[str, Any], record: Mapping[str, Any]) -> list[str]:
    """What the runner recomputes of a QA run spec (``td_main.recompute_spec``'s QA form): the
    names of the fields that differ, empty when it agrees. The run budget's W
    is the API's: it needs each item's judge calls, which only the pack holds; the runner bounds
    the run by the spec's run deadline and each call by its deadline."""
    problems: list[str] = []

    def need(ok: bool, name: str) -> None:
        if not ok:
            problems.append(name)

    need(record.get("harness") == ss.QA_HARNESS, "harness")
    phases = record.get("phase_budgets")
    need(phases == budgets.phase_budgets(), "record.phase_budgets")
    need(spec.get("phase_budgets") == phases, "phase_budgets")
    need(spec.get("parallel_trials") == 1, "p")
    item = spec.get("set") if isinstance(spec.get("set"), Mapping) else {}
    set_qa = item.get("qa") if isinstance(item.get("qa"), Mapping) else {}
    qa = spec.get("qa") if isinstance(spec.get("qa"), Mapping) else {}
    deadline = set_qa.get("call_deadline_seconds")
    need(
        type(deadline) is int and 1 <= deadline <= CALL_DEADLINE_SECONDS,
        "set.qa.call_deadline_seconds",
    )
    need(set_qa.get("method") in qr.METHODS, "set.qa.method")
    need((spec.get("limits") or {}).get("max_sandbox_members") == 0, "limits.max_sandbox_members")
    judge = qa.get("judge")
    settings = judge.get("settings") if isinstance(judge, Mapping) else {}
    for name, value in (("qa.sampling", qa.get("sampling")), ("qa.judge.settings", settings)):
        try:
            if not isinstance(value, Mapping):
                raise PackError(f"{name} is an object")
            sampling_from_spec(value)
        except PackError:
            problems.append(name)
    tasks = spec.get("tasks") or []
    need(len({task.get("task_id") for task in tasks}) == len(tasks), "tasks")
    return problems


# --------------------------------------------------------------------------- the pack


def pack_path(run_id: str, sha256: str) -> str:
    return PACK_ROUTE.format(run_id=run_id, sha256=sha256)


class _PackRouteFault(QAPackUnavailable):
    """A transient answer of the pack route (429, a 5xx, no complete answer): fetched again."""


async def fetch_file(
    client: Any,
    path: str,
    dest: Path,
    sha256: str,
    *,
    max_bytes: int = PACK_FILE_MAX_BYTES,
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
) -> None:
    """One pack file from the sandbox API's pack route (``_fetch_once``), fetched again after a
    429, a 5xx or no complete answer, at most ``PACK_FETCH_ATTEMPTS`` times with a doubling wait
    (``PACK_FETCH_BACKOFF_SECONDS``); any other answer, a file over its bound or bytes that are
    not the pinned ones end at once. ``QAPackUnavailable`` when it cannot be fetched."""
    for attempt in range(1, PACK_FETCH_ATTEMPTS + 1):
        try:
            await _fetch_once(client, path, dest, sha256, max_bytes=max_bytes)
            return
        except _PackRouteFault as exc:
            if attempt == PACK_FETCH_ATTEMPTS:
                raise QAPackUnavailable(f"{exc} after {attempt} attempts") from None
            LOG.warning("the pack route: %s; fetched again (attempt %d)", exc, attempt + 1)
            await sleep(PACK_FETCH_BACKOFF_SECONDS * 2 ** (attempt - 1))


async def _fetch_once(client: Any, path: str, dest: Path, sha256: str, *, max_bytes: int) -> None:
    """One pack file, streamed to ``dest`` (mode 0600) under ``max_bytes`` and checked against
    ``sha256`` as it arrives; ``QAPackUnavailable`` otherwise (the partial file removed),
    ``_PackRouteFault`` for a transient answer."""
    digest = hashlib.sha256()
    size = 0
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            async with client._http.stream(
                "GET",
                path,
                headers=client._headers(None) | {"Accept": "application/octet-stream"},
                timeout=httpx.Timeout(PACK_TIMEOUT_SECONDS, connect=PACK_CONNECT_SECONDS),
            ) as response:
                if response.status_code != 200:
                    transient = response.status_code == 429 or response.status_code >= 500
                    error = _PackRouteFault if transient else QAPackUnavailable
                    raise error(f"the pack route answered {response.status_code}")
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > max_bytes:
                        raise QAPackUnavailable("a pack file is larger than its bound")
                    digest.update(chunk)
                    out.write(chunk)
    except httpx.HTTPError as exc:
        dest.unlink(missing_ok=True)
        raise _PackRouteFault(f"the pack route: {type(exc).__name__}") from None
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    if digest.hexdigest() != sha256:
        dest.unlink(missing_ok=True)
        raise QAPackUnavailable("a pack file is not the pinned one")


async def fetch_pack(
    client: Any,
    run_id: str,
    pins: Mapping[str, Any],
    directory: Path,
    *,
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
) -> Pack:
    """The run's pack (module docstring, step 2): the header by the spec's pin, then the files
    it names, each by its digest; ``load_pack`` with the header and index pins; the spec's
    configuration and ``replies_visible``. The directory is removed once the pack is loaded."""
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True, mode=0o700)
    try:
        await fetch_file(
            client,
            pack_path(run_id, pins["pack_sha256"]),
            directory / "pack.json",
            pins["pack_sha256"],
            max_bytes=PACK_HEADER_MAX_BYTES,
            sleep=sleep,
        )
        try:
            header = json.loads((directory / "pack.json").read_bytes())
            files = header["files"]
            named = {name: files[name] for name in PACK_FILES}
        except (ValueError, KeyError, TypeError):
            raise PackError("pack.json names no files") from None
        for name, field in (
            ("index.json", "index_sha256"),
            ("keys.jsonl", "keys_sha256"),
            ("scan.json", "scan_sha256"),
        ):
            if named[name] != pins[field]:
                raise PackError(f"the header's {name} is not the spec's {field}")
        for name, sha in named.items():
            await fetch_file(client, pack_path(run_id, sha), directory / name, sha, sleep=sleep)
        pack = load_pack(
            directory,
            expected_pack_sha256=pins["pack_sha256"],
            expected_index_sha256=pins["index_sha256"],
        )
        if pack.header.get("config_id") != pins["config_id"]:
            raise PackError("the pack is not the spec's configuration")
        if pack.replies_visible != pins["replies_visible"]:
            raise PackError("the pack's replies_visible is not the spec's")
        if pack.index.get("config_id") != pins["config_id"]:
            raise PackError("the index is not the spec's configuration")
        return pack
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def items_problem(pack: Pack, spec: Mapping[str, Any]) -> str | None:
    """Why the spec's items cannot run on the pack (an item outside the signed index, a per-sample
    pack with fewer prompts than the samples), else None."""
    known = set(pack.item_ids)
    if any(task.get("task_id") not in known for task in spec.get("tasks") or []):
        return "an item is not in the signed index"
    return None


# --------------------------------------------------------------------------- the trials


class TrialPort:
    """``qa_run.ModelPort`` over one trial's gate: ``purpose`` its calls' (``chat`` for the run's
    gate, ``judge`` for the judge's); ``guard`` (the judge's) refuses a call while the trial's run
    gate has a chat call open. A gate refusal is ``CallFailed`` with the trial's detail code: the
    latch's (``state.latch_detail``) when the trial latched, the refusal's own when it is a trial
    result v2 runner code, else ``model_provider_error``; its cause the latch's named cause and
    attestation note, never a body (a billed run's ``credential_expired`` or ``billing_refused``
    as "the model gate latched: <note>; <cause>", the form the API reads)."""

    def __init__(self, gate: Any, purpose: str, *, guard: Callable[[], bool] | None = None) -> None:
        self.gate = gate
        self.purpose = purpose
        self.guard = guard

    async def call(self, body: dict[str, Any], *, purpose: str, trial_id: str) -> qr.CallResult:
        if purpose != self.purpose or self.gate.state.trial_id != trial_id:
            raise qr.CallFailed("harness_error", f"a {purpose} call on the {self.purpose} gate")
        if self.guard is not None and not self.guard():
            raise qr.CallFailed(qr.FAIL_ORDER, "a judge call before the item's samples were final")
        found: dict[str, Any] = {}
        try:
            reply = await self.gate.complete(body, result=found)
        except GateRefused as exc:
            state = self.gate.state
            code = (
                state.latch_detail
                if state.latched and state.latch_detail in QA_RESULT_CODES
                else exc.code
                if exc.code in QA_RESULT_CODES
                else "model_provider_error"
            )
            cause = "; ".join(
                part for part in (state.latch_note, state.named_cause) if part
            ) or str(exc)
            if state.latch_note in BILLING_NOTES:
                # A billed run's latch in the form the API reads
                # (the vectors' ``latch_messages``), as an agent trial's result gives it.
                cause = f"the model gate latched: {cause}"
            raise qr.CallFailed(code, cause) from None
        return qr.CallResult(reply, found["call_id"], found["response_sha256"])


class _RefusingPort:
    """The runner-wide port ``QARunner`` is built with: every trial passes its own ports."""

    async def call(self, body: dict[str, Any], *, purpose: str, trial_id: str) -> qr.CallResult:
        raise qr.CallFailed("harness_error", "a call outside a trial")


class ChainRecorder:
    """``qa_run.Recorder`` over the runner chain's ``records.Recorder``; keeps each trial's
    ``qa_grade`` seqs (``grades``), so a trial's verdict does not rescan the run's chain."""

    def __init__(self, recorder: rec.Recorder) -> None:
        self.recorder = recorder
        self.grades: dict[str, list[int]] = {}

    async def append(self, kind: str, stage: str, data: dict[str, Any]) -> None:
        appended = await self.recorder.append((kind, stage, data))
        if kind == ss.QA_GRADE_KIND:
            self.grades.setdefault(data["trial_id"], []).append(appended.seq)


def run_config(spec: Mapping[str, Any]) -> qr.QARunConfig:
    """``qa_run.QARunConfig`` from a QA run spec."""
    item, qa = spec["set"], spec["qa"]
    model = spec.get("model")
    judge = qa.get("judge")
    oracle = spec.get("agent") == ss.ORACLE_AGENT
    return qr.QARunConfig(
        run_id=spec["run_id"],
        set_id=item["set_id"],
        config_id=item["qa"]["config_id"],
        method=item["qa"]["method"],
        model=model["model"] if isinstance(model, Mapping) else "",
        provider=model["provider"] if isinstance(model, Mapping) else "none",
        samples=int(qa["samples"]),
        sampling=sampling_from_spec(qa.get("sampling") or {}),
        parallel_calls=int(qa["parallel_calls"]),
        calls_per_minute=int(qa["calls_per_minute"]),
        judge=(
            qr.JudgeSpec(
                judge["provider"], judge["model"], sampling_from_spec(judge.get("settings") or {})
            )
            if isinstance(judge, Mapping) and not oracle
            else None
        ),
        oracle=oracle,
    )


class QAEngine:
    """A QA run's trials (module docstring, step 4): one ``QARunner`` for the run (its call slots
    and rate bucket span every item), the run's gate and the judge's (None for an oracle run, and
    the judge's for a code-graded method)."""

    def __init__(
        self,
        *,
        spec: Mapping[str, Any],
        pack: Pack,
        recorder: rec.Recorder,
        runner_sandbox_id: str,
        run_gate: Any = None,
        judge_gate: Any = None,
    ) -> None:
        self.spec = spec
        self.recorder = recorder
        self.runner_sandbox_id = runner_sandbox_id
        self.run_gate = run_gate
        self.judge_gate = judge_gate
        self.config = run_config(spec)
        if not self.config.oracle and run_gate is None:
            raise ValueError("a QA model run has a run gate")
        if self.config.judge is not None and judge_gate is None:
            raise ValueError("a judged QA run has a judge gate")
        self.chain = ChainRecorder(recorder)
        self.runner = qr.QARunner(
            pack,
            self.config,
            _RefusingPort(),
            self.chain,
            judge_port=_RefusingPort() if self.config.judge is not None else None,
        )

    def item_seconds(self, item_id: str) -> float:
        """One item's worst case, the API's ``qa_item_work`` (``w_i``): its samples' chat calls at
        the set's call deadline, then its judge calls at the gate's ``CALL_DEADLINE`` (HLE one a
        sample, HealthBench one a rubric criterion and sample), one after another. Shared module
        revision 6: the room an in-run re-run of the item needs before the run's deadline (a QA item
        has no ``budget`` of its own); 0 for an oracle run (no call)."""
        config = self.config
        if config.oracle:
            return 0.0
        samples = int(config.samples)
        deadline = float(self.spec["set"]["qa"]["call_deadline_seconds"])
        judge_calls = 0
        if config.method == "hle_judge":
            judge_calls = samples
        elif config.method == "healthbench_rubric":
            rubric = (self.runner.pack.keys.get(item_id) or {}).get("rubric") or []
            judge_calls = samples * len(rubric)
        return samples * deadline + judge_calls * gate_module.CALL_DEADLINE

    async def run_trial(self, ctx: Any) -> dict[str, Any]:
        """One item's trial (``child``'s trial runner): its gates started for the trial, the
        item run, the trial result v2."""
        gate = ctx.gate
        judge = self.judge_gate.for_trial() if self.judge_gate is not None else None
        if gate is not None:
            gate.start_trial(ctx.trial_id, ctx.attempt)
        if judge is not None:
            judge.start_trial(ctx.trial_id, ctx.attempt)

        def chats_final() -> bool:
            return gate is None or (not gate.state.sends and gate.state.open_calls == 0)

        try:
            outcome = await self.runner.run_item(
                ctx.task_id,
                trial_id=ctx.trial_id,
                attempt=ctx.attempt,
                run_port=TrialPort(gate, "chat") if gate is not None else None,
                judge_port=(
                    TrialPort(judge, ss.JUDGE_PURPOSE, guard=chats_final)
                    if judge is not None
                    else None
                ),
                record_open=False,
            )
        finally:
            if judge is not None:
                await judge.finish_trial()
        return self.result(ctx, outcome)

    def grade_seqs(self, trial_id: str) -> list[int]:
        """The trial's ``qa_grade`` records' seqs in the runner chain, in chain order."""
        return sorted(self.chain.grades.get(trial_id, []))

    def result(self, ctx: Any, outcome: qr.TrialOutcome) -> dict[str, Any]:
        """The trial result v2 of an item's outcome: a completed one's verdict binds its
        ``qa_grade`` records (one per sample, in chain order); a failed one has no verdict."""
        seqs = self.grade_seqs(ctx.trial_id)
        cls, verdict = outcome.klass, None
        reward, rewards = outcome.reward_micros, dict(outcome.rewards_micros)
        detail = [qa_detail(item["code"], item.get("message")) for item in outcome.detail]
        if cls == "completed" and len(seqs) == self.config.samples:
            verdict = {
                "kind": ss.QA_GRADE_KIND,
                "binding": {"sandbox_id": self.runner_sandbox_id, "seqs": seqs},
                "parser": qr.PARSERS[self.config.method],
            }
        elif cls == "completed":
            cls, reward, rewards = "failed", None, {}
            detail = [qa_detail(qr.FAIL_RUNNER, "the qa_grade records do not bind the samples")]
        return build_qa_result(
            run_id=ctx.run_id,
            trial_id=ctx.trial_id,
            task_id=ctx.task_id,
            set_id=ctx.set_doc["set_id"],
            attempt=ctx.attempt,
            harness={"name": ss.QA_HARNESS, "version": QA_HARNESS_VERSION},
            grading=dict(ctx.set_doc["grading"]),
            cls=cls,
            reward_micros=reward,
            rewards_micros=rewards,
            verdict=verdict,
            detail=detail,
            model_calls=ss.model_calls_aggregate(self.recorder.records, ctx.trial_id),
            started_at=ctx.started_at,
        )
