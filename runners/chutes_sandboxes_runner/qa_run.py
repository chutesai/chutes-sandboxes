"""The hosted QA harness's run loop: items sent to the run's model, graded in the runner VM.

This module is the loop and
its rules, written against two ports so it is tested offline:

- ``ModelPort.call(body, purpose=..., trial_id=...)``: one logical model call through the runner's
  gate (recorded, stored and, for a Chutes TEE model, end-to-end encrypted to an attested
  instance, as today). ``purpose`` is ``chat`` (the run's model) or ``judge`` (the judge's own
  gate). The runner wires the real gate, the judge's attestation and the records' module fields.
- ``Recorder.append(kind, stage, data)``: the runner's chain (``trial_open``, ``trial_latch``,
  the new ``qa_grade``).

**The rules it keeps:**
- a run-model request is built from the item's prompt record only (``pack.request_body``), its
  messages digest equals the signed index's, and it is scanned for the configuration's key strings
  before it is sent: a hit latches the trial ``answer_key_in_prompt`` and nothing is sent;
- keys enter only judge requests, through the judge port, and only after every sample of the item
  has its final chat outcome (``_ItemOrder``);
- at most ``parallel_calls`` calls at a time (default 16, at most 32), and calls on the Chutes key
  at most ``calls_per_minute`` a minute (``RateBucket``: the run's share of the stack-wide cap);
- an unparseable judge reply is asked again (``judge_retries``), then the item fails
  ``judge_unparseable``: never a 0;
- the evaluated model's replies follow the set's ``replies_visible`` (``qa/sources.json``, in the
  signed pack header): each
  ``qa_grade`` states it; a trial outcome carries reply text only for ``owner`` (HealthBench
  Professional: the signed-in owner only) and ``public`` (GraphWalks), and ``replies_for``
  gives them to an audience only as the rule allows. ``none`` (HLE, HLE-Diamond, GPQA Diamond):
  digest-only for everyone, the owner included. Item text, keys and judge bodies are never
  carried;
- one ``qa_grade`` record per sample: digests, the score, the method, the judge call ids and the
  key's keyed digest (``key_hmac``). No answer text, extracted or otherwise: a correct reply's
  answer is the key, and the records are exported.
  The trial's reward is the item's mean score.

**The runner's wiring** (``qa_trials``): an item's samples are sent at once (the call
slots and the rate bucket bound them across the run's items: call-level parallelism); a trial
driven by the runner's trial loop takes that loop's trial id and attempt and its own trial gates
(``run_item``'s ``trial_id``, ``attempt``, ``run_port``, ``judge_port``, ``record_open``); a
``trial_latch`` names null ``logical_call_id`` and ``sandbox_id`` (shared module revision 5's form);
and an oracle run (``QARunConfig.oracle``: the admission check, no model call) grades each sample's
key against itself (``oracle_grade``), its ``qa_grade`` naming ``ORACLE_CALL_ID`` and
``ORACLE_RESPONSE_SHA256`` for the chat call it did not make.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from chutes_sandboxes.qa import graders as g
from chutes_sandboxes.qa.convert import SourceError
from chutes_sandboxes.qa.convert.hle import question_of
from chutes_sandboxes.qa.pack import (
    Pack,
    PackError,
    check_sampling,
    key_hmac,
    messages_sha256,
    replies_shown,
    request_body,
)

METHODS = ("mcq_letter", "graphwalks_f1", "hle_judge", "healthbench_rubric")
JUDGED = frozenset({"hle_judge", "healthbench_rubric"})
DEFAULT_PARALLEL_CALLS = 16
MAX_PARALLEL_CALLS = 32
MAX_SAMPLES = 10
CALL_DEADLINE_SECONDS = 1800  # a QA call's deadline (the gate's)
JUDGE_RETRIES = 2
GRADING_MODE = "qa_runner"
MAX_VISIBLE_REPLY_CHARS = 65_536  # a visible reply carried in an outcome, at most

LATCH_KEY_IN_PROMPT = "answer_key_in_prompt"
FAIL_JUDGE_UNPARSEABLE = "judge_unparseable"
FAIL_PROVIDER = "model_provider_error"
FAIL_ORDER = "judge_before_final"
FAIL_RUNNER = "runner_error"
# An oracle run's qa_grade (no model call): the chat call id it names and the reply digest, a
# digest of nothing (never of a key-derived text, which a short key could be found from).
ORACLE_CALL_ID = "oracle"
ORACLE_RESPONSE_SHA256 = "0" * 64
# The trial result's ``qa_grade`` verdict parser per method (trial result v2's parser pattern).
PARSER_VERSION = 1
PARSERS = {
    "mcq_letter": f"chutes_sandboxes.qa.graders:grade_mcq_letter@{PARSER_VERSION}",
    "graphwalks_f1": f"chutes_sandboxes.qa.graders:grade_graphwalks@{PARSER_VERSION}",
    "hle_judge": f"chutes_sandboxes.qa.graders:grade_hle@{PARSER_VERSION}",
    "healthbench_rubric": f"chutes_sandboxes.qa.graders:healthbench_score@{PARSER_VERSION}",
}


class CallFailed(Exception):
    """A logical call that returned nothing (the gate latched, refused or gave up); ``code`` is
    the gate's error code and ``cause`` its named cause, carried into the trial's detail."""

    def __init__(self, code: str, cause: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.cause = cause


@dataclass(frozen=True)
class CallResult:
    reply: Mapping[str, Any]
    call_id: str
    response_sha256: str


class ModelPort(Protocol):
    async def call(self, body: dict[str, Any], *, purpose: str, trial_id: str) -> CallResult: ...


class Recorder(Protocol):
    async def append(self, kind: str, stage: str, data: dict[str, Any]) -> None: ...


@dataclass(frozen=True)
class JudgeSpec:
    """The run spec's judge: ``chutes`` (attested; default ``moonshotai/Kimi-K3-TEE``) or
    ``openrouter`` (the user's own key; "judge: not attested"). ``settings`` are fixed by the
    catalog (temperature 0, a seed, max_tokens 8,192)."""

    provider: str
    model: str
    settings: Mapping[str, Any] = field(default_factory=dict)

    @property
    def attested(self) -> bool:
        return self.provider == "chutes"

    @property
    def label(self) -> str:
        return f"judge: {self.model}, " + ("attested" if self.attested else "not attested")


DEFAULT_JUDGE = JudgeSpec(
    "chutes", "moonshotai/Kimi-K3-TEE", {"temperature": 0, "seed": 0, "max_tokens": 8192}
)


@dataclass(frozen=True)
class QARunConfig:
    run_id: str
    set_id: str
    config_id: str
    method: str
    model: str
    provider: str  # the run model's provider: "chutes" or "openrouter"
    samples: int = 1
    sampling: Mapping[str, Any] = field(default_factory=dict)
    parallel_calls: int = DEFAULT_PARALLEL_CALLS
    calls_per_minute: int = 30
    judge: JudgeSpec | None = None
    attempt: int = 1
    judge_retries: int = JUDGE_RETRIES
    oracle: bool = False  # the admission check: each key graded against itself, no model call

    def check(self) -> None:
        if self.method not in METHODS:
            raise ValueError(f"unknown QA method {self.method!r}")
        if not 1 <= self.samples <= MAX_SAMPLES:
            raise ValueError(f"samples is 1-{MAX_SAMPLES}")
        if not 1 <= self.parallel_calls <= MAX_PARALLEL_CALLS:
            raise ValueError(f"parallel_calls is 1-{MAX_PARALLEL_CALLS}")
        if self.calls_per_minute < 1:
            raise ValueError("calls_per_minute is at least 1")
        if self.oracle:
            # No model and no judge call: an oracle run's model is none.
            if self.provider != "none":
                raise ValueError("an oracle run has no model provider")
            check_sampling(self.sampling)
            return
        if (self.method in JUDGED) != (self.judge is not None):
            raise ValueError("a judged method needs a judge, and only a judged method has one")
        if self.provider not in ("chutes", "openrouter"):
            raise ValueError("provider is chutes or openrouter")
        check_sampling(self.sampling)
        if self.judge is not None:
            if self.judge.provider not in ("chutes", "openrouter"):
                raise ValueError("the judge's provider is chutes or openrouter")
            check_sampling(self.judge.settings)


class RateBucket:
    """At most ``per_minute`` acquisitions in any 60 s window: one token every 60/per_minute s,
    no burst (the bucket holds one token), refilled on the monotonic clock. It counts logical
    calls; in the runner the gate enforces the run's share per wire attempt (its resends included), and
    this bucket stays the outer bound."""

    def __init__(
        self,
        per_minute: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.interval = 60.0 / per_minute
        self.capacity = 1.0
        self._tokens = 1.0
        self._clock = clock
        self._sleep = sleep
        self._last = clock()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = self._clock()
                self._tokens = min(self.capacity, self._tokens + (now - self._last) / self.interval)
                self._last = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                await self._sleep((1.0 - self._tokens) * self.interval)


class _ItemOrder:
    """A judge call for an item is refused until the item's samples are final."""

    def __init__(self) -> None:
        self.final = False

    def check_judge(self) -> None:
        if not self.final:
            raise CallFailed(FAIL_ORDER, "a judge call before the item's samples were final")


@dataclass
class _Sample:
    index: int
    messages_sha256: str
    call: CallResult | None = None
    text: str = ""


@dataclass
class TrialOutcome:
    trial_id: str
    item_id: str
    klass: str  # completed | failed
    reward_micros: int | None
    rewards_micros: dict[str, int]
    detail: list[dict[str, str]]
    grades: list[dict[str, Any]]
    replies: list[str] | None = None  # only for a set whose replies_visible is owner or public
    replies_visible: str = "none"

    def replies_for(self, audience: str) -> list[str] | None:
        """The replies ``audience`` (``owner`` or ``public``) may see, or ``None``. The public share
        projection calls it with ``public`` and so never gets ``owner``-level replies."""
        return self.replies if replies_shown(self.replies_visible, audience) else None


def reply_text(reply: Mapping[str, Any]) -> str:
    """The reply's final ``content`` (never its reasoning): a string, or the text parts of a list."""
    try:
        content = reply["choices"][0]["message"].get("content")
    except (KeyError, IndexError, TypeError, AttributeError):
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text"
        )
    return ""


class QARunner:
    def __init__(
        self,
        pack: Pack,
        config: QARunConfig,
        run_port: ModelPort,
        recorder: Recorder,
        *,
        judge_port: ModelPort | None = None,
        bucket: RateBucket | None = None,
    ) -> None:
        config.check()
        if config.method in JUDGED and judge_port is None and not config.oracle:
            raise ValueError("a judged method needs a judge port")
        if pack.header["config_id"] != config.config_id:
            raise PackError("the pack is not the run's configuration")
        if pack.header["per_sample"]:
            for prompt in pack.prompts.values():
                if (prompt.samples_available or 0) < config.samples:
                    raise PackError("the pack has fewer sample prompts than the run's samples")
        if judge_port is not None and judge_port is run_port:
            raise ValueError("the judge has its own port (its own gate)")
        self.pack = pack
        self.config = config
        self.run_port = run_port
        self.judge_port = judge_port
        self.recorder = recorder
        self.replies_visible = pack.replies_visible
        self.bucket = bucket or RateBucket(config.calls_per_minute)
        self._slots = asyncio.Semaphore(config.parallel_calls)
        self._index = {e["item_id"]: e for e in pack.index["items"]}
        # every request a run can send is checked against the signed index before any call
        for item_id, entry in self._index.items():
            prompt = pack.prompts[item_id]
            signed = entry["prompt_sha256"]
            for s in range(config.samples if prompt.per_sample else 1):
                expected = signed[s] if isinstance(signed, list) else signed
                if messages_sha256(prompt.messages_for(s)) != expected:
                    raise PackError(f"item {item_id}: a prompt is not the signed one")

    # ------------------------------------------------------------------------------- calls

    async def _call(
        self, port: ModelPort, body: dict[str, Any], *, purpose: str, trial_id: str, chutes: bool
    ) -> CallResult:
        async with self._slots:
            if chutes:
                await self.bucket.acquire()
            return await port.call(body, purpose=purpose, trial_id=trial_id)

    def _request(self, item_id: str, sample: int) -> tuple[dict[str, Any], str]:
        """A sample's request and its messages digest, checked against the signed prompt and
        scanned for key strings (``_KeyInPrompt``) before anything of the item is sent."""
        prompt = self.pack.prompts[item_id]
        body = request_body(self.config.model, prompt, sample, self.config.sampling)
        digest = messages_sha256(body["messages"])
        signed = self._index[item_id]["prompt_sha256"]
        expected = signed[sample] if isinstance(signed, list) else signed
        if digest != expected:
            raise PackError(f"item {item_id}: the request is not the signed prompt")
        # the messages are the only text a request carries (check_sampling bounds the rest)
        if g.scan_hits(body["messages"], self.pack.scan):
            raise _KeyInPrompt()
        return body, digest

    async def _chat(
        self, trial_id: str, item_id: str, sample: int, port: ModelPort | None = None
    ) -> _Sample:
        body, digest = self._request(item_id, sample)
        call = await self._call(
            port or self.run_port,
            body,
            purpose="chat",
            trial_id=trial_id,
            chutes=self.config.provider == "chutes",
        )
        return _Sample(sample, digest, call, reply_text(call.reply))

    def _judge_body(self, messages: list[dict[str, Any]]) -> dict[str, Any]:
        judge = self.config.judge
        assert judge is not None
        body: dict[str, Any] = {**check_sampling(judge.settings)}
        if self.config.method == "hle_judge":
            # the official judge's structured output; a reply in the template's own lines is
            # parsed too (graders.parse_hle_verdict) where the path does not carry it
            body["response_format"] = g.HLE_RESPONSE_FORMAT
        body.update({"model": judge.model, "messages": messages, "stream": False})
        return body

    async def _judge(
        self,
        order: _ItemOrder,
        trial_id: str,
        messages: list[dict[str, Any]],
        parse: Callable[[str], Any],
        port: ModelPort | None = None,
    ) -> tuple[Any, list[str]]:
        """(the parsed verdict, the judge call ids); ``CallFailed(judge_unparseable)`` after the
        retries."""
        judge = self.config.judge
        judge_port = port or self.judge_port
        assert judge is not None and judge_port is not None
        call_ids: list[str] = []
        for _ in range(1 + self.config.judge_retries):
            order.check_judge()
            call = await self._call(
                judge_port,
                self._judge_body(messages),
                purpose="judge",
                trial_id=trial_id,
                chutes=judge.provider == "chutes",
            )
            call_ids.append(call.call_id)
            verdict = parse(reply_text(call.reply))
            if verdict is not None:
                return verdict, call_ids
        raise CallFailed(
            FAIL_JUDGE_UNPARSEABLE, f"no parseable judge reply in {len(call_ids)} calls"
        )

    # ----------------------------------------------------------------------------- grading

    async def _grade(
        self,
        order: _ItemOrder,
        trial_id: str,
        item_id: str,
        sample: _Sample,
        judge_port: ModelPort | None = None,
    ) -> tuple[g.Grade, list[str]]:
        key = self.pack.keys[item_id]
        method = self.config.method
        if method == "mcq_letter":
            return g.grade_mcq_letter(sample.text, key["letters"][sample.index]), []
        if method == "graphwalks_f1":
            return g.grade_graphwalks(sample.text, key["answer_nodes"]), []
        if method == "hle_judge":
            if not sample.text:
                # The official script judges nothing for a missing reply: it counts as wrong and
                # stays out of the calibration error.
                return g.Grade(0, None, "hle_judge"), []
            question = question_of(self.pack.prompts[item_id].messages_for(sample.index))
            msgs = g.hle_judge_messages(question, sample.text, key["answer"])
            verdict, ids = await self._judge(order, trial_id, msgs, g.parse_hle_verdict, judge_port)
            return g.grade_hle(verdict), ids
        # healthbench_rubric: one judge call per rubric item
        conversation = self.pack.prompts[item_id].messages_for(sample.index)
        met: list[bool] = []
        ids_all: list[str] = []
        for crit in key["rubric"]:
            msgs = g.healthbench_judge_messages(
                conversation, sample.text, crit["criterion"], crit["points"]
            )
            ok, ids = await self._judge(order, trial_id, msgs, g.parse_criteria_met, judge_port)
            met.append(bool(ok))
            ids_all.extend(ids)
        score = g.healthbench_score([c["points"] for c in key["rubric"]], met, sample.text)
        return (
            g.Grade(
                score.adjusted_micros,
                None,
                "healthbench_rubric",
                {
                    "raw": score.raw_micros,
                    "adjusted": score.adjusted_micros,
                    "met": score.met,
                    "criteria": score.total,
                },
            ),
            ids_all,
        )

    # ------------------------------------------------------------------------------- items

    def trial_id(self, item_id: str) -> str:
        return f"{self.config.run_id}.{item_id}.a{self.config.attempt}"

    async def run_item(
        self,
        item_id: str,
        *,
        trial_id: str | None = None,
        attempt: int | None = None,
        run_port: ModelPort | None = None,
        judge_port: ModelPort | None = None,
        record_open: bool = True,
    ) -> TrialOutcome:
        """One item's trial: its samples at once, then their grades. The runner's trial loop
        (``qa_trials``) passes its own ``trial_id``, ``attempt`` and trial ports and has
        appended ``trial_open`` itself (``record_open`` False)."""
        if item_id not in self._index:
            raise PackError(f"item {item_id} is not in the signed index")
        trial_id = trial_id or self.trial_id(item_id)
        if record_open:
            await self.recorder.append(
                "trial_open",
                "event",
                {
                    "trial_id": trial_id,
                    "task_id": item_id,
                    "attempt": attempt or self.config.attempt,
                    "set_id": self.config.set_id,
                    "grading_mode": GRADING_MODE,
                },
            )
        if self.config.oracle:
            return await self._oracle_item(trial_id, item_id)
        order = _ItemOrder()
        try:
            # Every sample's request is checked and scanned before any is sent: a key string in
            # one sends none of the item.
            for s in range(self.config.samples):
                self._request(item_id, s)
        except _KeyInPrompt:
            return await self._key_latch(trial_id, item_id)
        except (PackError, SourceError, KeyError, IndexError, ValueError) as exc:
            return self._failed(trial_id, item_id, FAIL_RUNNER, type(exc).__name__)
        # Every sample at once (the call slots and the bucket bound them across items); the
        # first failure of a sample, a key in a request first of all, decides the trial.
        found = await asyncio.gather(
            *(self._chat(trial_id, item_id, s, run_port) for s in range(self.config.samples)),
            return_exceptions=True,
        )
        failures = [item for item in found if isinstance(item, BaseException)]
        if any(isinstance(item, _KeyInPrompt) for item in failures):
            return await self._key_latch(trial_id, item_id)
        called = [item for item in failures if isinstance(item, CallFailed)]
        if called:
            # A gate's key scan latch names itself; otherwise the first failed call's code.
            keyed = [item for item in called if item.code == LATCH_KEY_IN_PROMPT]
            exc = (keyed or called)[0]
            return self._failed(trial_id, item_id, exc.code or FAIL_PROVIDER, exc.cause)
        for item in failures:
            if isinstance(
                item, (PackError, SourceError, KeyError, IndexError, ValueError, TimeoutError)
            ):
                return self._failed(trial_id, item_id, FAIL_RUNNER, type(item).__name__)
            raise item
        samples = [item for item in found if isinstance(item, _Sample)]
        order.final = True
        key_digest = key_hmac(self.pack.key_salt, self.pack.keys[item_id])
        grades: list[dict[str, Any]] = []
        try:
            for sample in samples:
                grade, judge_ids = await self._grade(order, trial_id, item_id, sample, judge_port)
                assert sample.call is not None
                record = {
                    "trial_id": trial_id,
                    "item_id": item_id,
                    "sample": sample.index,
                    "messages_sha256": sample.messages_sha256,
                    "chat_call_id": sample.call.call_id,
                    "response_sha256": sample.call.response_sha256,
                    "method": grade.method,
                    "score_micros": grade.score_micros,
                    "metrics": dict(grade.metrics),
                    "judge_call_ids": judge_ids,
                    "key_hmac": key_digest,
                    "reply_visible": self.replies_visible,
                }
                await self.recorder.append("qa_grade", "event", record)
                grades.append(record)
        except CallFailed as exc:
            return self._failed(trial_id, item_id, exc.code, exc.cause, grades)
        except (PackError, SourceError, KeyError, IndexError, ValueError, TimeoutError) as exc:
            return self._failed(trial_id, item_id, FAIL_RUNNER, type(exc).__name__, grades)
        return self._completed(trial_id, item_id, grades, [s.text for s in samples])

    async def _key_latch(self, trial_id: str, item_id: str) -> TrialOutcome:
        """A key string in a request of the item: the trial's ``trial_latch`` (shared module
        revision 5's form, the two nulls), and the item fails ``answer_key_in_prompt``; nothing
        was sent."""
        await self.recorder.append(
            "trial_latch",
            "event",
            {
                "trial_id": trial_id,
                "reason": LATCH_KEY_IN_PROMPT,
                "logical_call_id": None,
                "sandbox_id": None,
            },
        )
        return self._failed(
            trial_id,
            item_id,
            LATCH_KEY_IN_PROMPT,
            "a key string was in the request; nothing sent",
        )

    async def _oracle_item(self, trial_id: str, item_id: str) -> TrialOutcome:
        """An oracle trial (the admission check, no model call): each sample's key graded
        against itself (``oracle_grade``), one ``qa_grade`` per sample naming the sample's signed
        prompt digest, ``ORACLE_CALL_ID`` and ``ORACLE_RESPONSE_SHA256``."""
        key = self.pack.keys[item_id]
        signed = self._index[item_id]["prompt_sha256"]
        key_digest = key_hmac(self.pack.key_salt, key)
        grades: list[dict[str, Any]] = []
        try:
            for sample in range(self.config.samples):
                grade = oracle_grade(self.config.method, key, sample)
                record = {
                    "trial_id": trial_id,
                    "item_id": item_id,
                    "sample": sample,
                    "messages_sha256": signed[sample] if isinstance(signed, list) else signed,
                    "chat_call_id": ORACLE_CALL_ID,
                    "response_sha256": ORACLE_RESPONSE_SHA256,
                    "method": grade.method,
                    "score_micros": grade.score_micros,
                    "metrics": dict(grade.metrics),
                    "judge_call_ids": [],
                    "key_hmac": key_digest,
                    "reply_visible": self.replies_visible,
                }
                await self.recorder.append("qa_grade", "event", record)
                grades.append(record)
        except (PackError, SourceError, KeyError, IndexError, ValueError, TypeError) as exc:
            return self._failed(trial_id, item_id, FAIL_RUNNER, type(exc).__name__, grades)
        return self._completed(trial_id, item_id, grades, None)

    def _completed(
        self,
        trial_id: str,
        item_id: str,
        grades: list[dict[str, Any]],
        texts: list[str] | None,
    ) -> TrialOutcome:
        scores = [r["score_micros"] for r in grades]
        rewards = {"avg": g.mean_micros(scores)}
        if self.config.method in ("mcq_letter", "hle_judge"):
            rewards["pass_at_k"] = g.pass_any(scores)
            rewards["pass_all_k"] = g.pass_all(scores)
        if self.config.method == "healthbench_rubric":
            rewards["raw"] = g.mean_micros([r["metrics"]["raw"] for r in grades])
            rewards["adjusted"] = rewards["avg"]
        if self.config.method == "graphwalks_f1":
            rewards["precision"] = g.mean_micros([r["metrics"]["precision"] for r in grades])
            rewards["recall"] = g.mean_micros([r["metrics"]["recall"] for r in grades])
        replies = (
            [text[:MAX_VISIBLE_REPLY_CHARS] for text in texts]
            if texts is not None and self.replies_visible in ("owner", "public")
            else None
        )
        return TrialOutcome(
            trial_id,
            item_id,
            "completed",
            rewards["avg"],
            rewards,
            [],
            grades,
            replies,
            self.replies_visible,
        )

    @staticmethod
    def _failed(
        trial_id: str,
        item_id: str,
        code: str,
        message: str,
        grades: list[dict[str, Any]] | None = None,
    ) -> TrialOutcome:
        return TrialOutcome(
            trial_id,
            item_id,
            "failed",
            None,
            {},
            [{"source": "runner", "code": code, "message": message[:256]}],
            grades or [],
        )

    async def run(self, item_ids: Sequence[str]) -> list[TrialOutcome]:
        """Every item, items concurrently (the call slots bound the calls)."""
        unknown = [i for i in item_ids if i not in self._index]
        if unknown:
            raise PackError(f"{len(unknown)} item(s) are not in the signed index")
        if len(set(item_ids)) != len(item_ids):
            raise PackError("an item is named twice")
        return list(await asyncio.gather(*(self.run_item(i) for i in item_ids)))


class _KeyInPrompt(Exception):
    pass


def oracle_grade(method: str, key: Mapping[str, Any], sample: int) -> g.Grade:
    """The oracle's grade of one sample (the key graded against itself, no model or judge call):
    the code graders on the reply the key implies (GPQA's letter line, GraphWalks' node list);
    a judged method's key is correct by definition (HLE: 1,000,000, no confidence, so it stays
    out of the calibration error; HealthBench: every positive criterion met and no negative one,
    the raw score, no length adjustment without a reply)."""
    if method == "mcq_letter":
        letter = key["letters"][sample]
        return g.grade_mcq_letter(f"Answer: {letter}", letter)
    if method == "graphwalks_f1":
        nodes = list(key["answer_nodes"])
        return g.grade_graphwalks("Final Answer: [" + ", ".join(nodes) + "]", nodes)
    if method == "hle_judge":
        return g.Grade(g.MICROS, None, method)
    if method == "healthbench_rubric":
        points = [int(item["points"]) for item in key["rubric"]]
        met = [p > 0 for p in points]
        score = g.healthbench_score(points, met, "x" * g.HEALTHBENCH_LENGTH_CENTER)
        return g.Grade(
            score.raw_micros,
            None,
            method,
            {
                "raw": score.raw_micros,
                "adjusted": score.raw_micros,
                "met": score.met,
                "criteria": score.total,
            },
        )
    raise ValueError(f"unknown QA method {method!r}")


def summarize(
    method: str,
    outcomes: Sequence[TrialOutcome],
    tags: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run-level scores from the per-item outcomes (completed items only; failed ones counted)."""
    done = [o for o in outcomes if o.klass == "completed"]
    out: dict[str, Any] = {
        "items": len(outcomes),
        "completed": len(done),
        "failed": len(outcomes) - len(done),
    }
    if not done:
        return out
    rewards = [o.reward_micros or 0 for o in done]
    if method == "healthbench_rubric":
        out["score_adjusted_micros"] = g.clipped_mean_micros(
            [o.rewards_micros["adjusted"] for o in done]
        )
        out["score_raw_micros"] = g.clipped_mean_micros([o.rewards_micros["raw"] for o in done])
    else:
        out["score_micros"] = g.mean_micros(rewards)
    if "pass_at_k" in done[0].rewards_micros:
        out["pass_at_k_micros"] = g.mean_micros([o.rewards_micros["pass_at_k"] for o in done])
        out["pass_all_k_micros"] = g.mean_micros([o.rewards_micros["pass_all_k"] for o in done])
    if method == "hle_judge":
        judged = [r for o in done for r in o.grades if "confidence" in r["metrics"]]
        if judged:
            out["calibration_error_micros"] = g.hle_calibration_error_micros(
                [r["metrics"]["confidence"] for r in judged],
                [r["score_micros"] == g.MICROS for r in judged],
            )
    if tags:
        by: dict[str, dict[str, list[int]]] = {}
        for o in done:
            for name, value in tags.get(o.item_id, {}).items():
                if isinstance(value, str) and value:
                    by.setdefault(name, {}).setdefault(value, []).append(o.reward_micros or 0)
        mean = g.clipped_mean_micros if method == "healthbench_rubric" else g.mean_micros
        out["by_tag"] = {
            name: {value: mean(v) for value, v in sorted(groups.items())}
            for name, groups in sorted(by.items())
        }
    return out
