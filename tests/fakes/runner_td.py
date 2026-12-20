"""Fakes for the runner TD's tests: sandboxd's SL-19 side applying the shared intake rules, the
sandbox API's body store, a virtual CLOCK_MONOTONIC, and the sandbox API's SL-04 runner routes.

Synthetic values only: no key or credential here is real.
"""

from __future__ import annotations

import asyncio
import hashlib
import heapq
import inspect
import itertools
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss

KEY = "sk-synthetic-provider-key-0123456789abcdef"
CREDENTIAL = "synthetic-run-credential-abcdefghijklmnopqrstuv"
RUNNER_SID = "2b3f9622-0cda-4289-a983-9985f3ae141e"
HEX = "ab" * 32


class SyntheticSandboxd:
    """sandboxd's SL-19 side: ``handover`` once, then each append through the shared intake
    (envelope, kind and stage, call_id, legal order) with a seq and a chain digest. ``events``
    (when set) receives every append, so a test can order them against sends."""

    def __init__(
        self,
        handover: dict[str, Any] | None = None,
        *,
        first_seq: int = 6,
        clock: Callable[[], int] | None = None,
    ) -> None:
        # ``clock`` (monotonic ns): sandboxd with its change for shared module revision 6, which
        # stamps each record's mono_start_ns, mono_end_ns and wall_time and replies them with the
        # append (the wall time from the same clock). None: an earlier sandboxd (no timing in
        # the reply).
        self.clock = clock
        self.order = ss.RunnerOrder()
        self.records: list[dict[str, Any]] = []
        self.handover_doc = handover
        self.handed_over = False
        self.seq = first_seq
        self.head = "0" * 64
        self.events: list[tuple] | None = None
        self.refuse: Callable[[str, str, dict], str | None] | None = None

    async def handover(self) -> dict[str, Any]:
        if self.handed_over or self.handover_doc is None:
            raise rec.RecordError("handover_taken")
        self.handed_over = True
        return dict(self.handover_doc)

    async def append(self, kind: str, stage: str, data: dict) -> rec.Appended:
        if self.refuse is not None:
            code = self.refuse(kind, stage, data)
            if code:
                raise rec.RecordError(code)
        line = ss.canonical({"op": "append", "kind": kind, "stage": stage, "data": data})
        session = (self.handover_doc or {}).get("session") or {}
        try:
            # The session's runner tables (a v5 runner session's add ``relay_call``).
            ss.intake_line(self.order, line, self.seq, kinds=ss.runner_kind_stages(session))
        except ss.IntakeError as exc:
            raise rec.RecordError(exc.code, exc.detail) from None
        # sandboxd's sequencer stamps the session's record schema (record v3 for a v3 session).
        record = rec.runner_record(
            kind, stage, data, seq=self.seq, schema=rec.record_schema(session)
        )
        timing = None
        if self.clock is not None:
            now = self.clock()
            moment = datetime.fromtimestamp(now / 1e9, UTC)
            timing = {"mono_start_ns": now, "mono_end_ns": now, "wall_time": ss.wall_time(moment)}
            record.update(timing)
        self.records.append(record)
        self.head = hashlib.sha256(self.head.encode() + ss.canonical(record)).hexdigest()
        if self.events is not None:
            self.events.append(("append", kind, stage, data.get("call_id")))
        appended = rec.Appended(self.seq, self.head, timing)
        self.seq += 1
        return appended

    def kinds(self) -> list[tuple[str, str]]:
        return [(r["op"], r["stage"]) for r in self.records]


async def opened(sink: SyntheticSandboxd, recorder: rec.Recorder) -> None:
    """``run_open``: the chain's first runner record (intake's rule 1)."""
    await recorder.append(
        rec.run_open(
            run_id="run-1",
            run_spec_sha256=HEX,
            version="0.0.0",
            commit="c" * 40,
            harness="harbor",
            agent="terminus-2",
            provider="chutes",
            model="m/x",
            claim_sent_ns=1_000,
            claim_received_ns=2_000,
        )
    )


class MemoryStore:
    """The sandbox API's bodies route in memory: ``bodies[(kind, sha256)] = bytes``; ``fail``
    kinds raise."""

    def __init__(self) -> None:
        self.bodies: dict[tuple[str, str], bytes] = {}
        self.fail: set[str] = set()
        self.events: list[tuple] | None = None

    async def put(self, kind: str, data: bytes) -> None:
        if kind in self.fail:
            raise RuntimeError("store refused")
        self.bodies[(kind, rec.sha256_hex(data))] = bytes(data)
        if self.events is not None:
            self.events.append(("put", kind))

    def stored(self) -> dict[str, int]:
        """``{sha256: bytes}`` of every stored blob (``model_call_charges``' ``stored``)."""
        return {sha: len(data) for (_, sha), data in self.bodies.items()}


class VirtualClock:
    """CLOCK_MONOTONIC in virtual time: ``sleep`` parks until the driver advances ``now`` to the
    earliest wake-up, once every runnable task has had its turn."""

    def __init__(self, start_ns: int = 1_000_000_000) -> None:
        self.now = start_ns
        self._heap: list[tuple[int, int, asyncio.Future]] = []
        self._ids = itertools.count()
        self._driver: asyncio.Task | None = None

    def mono_ns(self) -> int:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self._ensure_driver()
        future = asyncio.get_running_loop().create_future()
        wake = self.now + max(1, int(seconds * 1e9))
        heapq.heappush(self._heap, (wake, next(self._ids), future))
        await future

    def advance(self, seconds: float) -> None:
        self.now += int(seconds * 1e9)

    def _ensure_driver(self) -> None:
        if self._driver is None or self._driver.done():
            self._driver = asyncio.ensure_future(self._drive())

    async def _drive(self) -> None:
        while self._heap:
            for _ in range(50):
                await asyncio.sleep(0)
            while self._heap and self._heap[0][2].done():
                heapq.heappop(self._heap)
            if not self._heap:
                return
            wake, _, future = heapq.heappop(self._heap)
            self.now = max(self.now, wake)
            if not future.done():
                future.set_result(None)


def chat_reply(content: str = "ok", usage: dict | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"choices": [{"message": {"role": "assistant", "content": content}}]}
    body["usage"] = usage or {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    return body


MODELS_BODY = json.dumps(
    {
        "data": [
            {"context_length": 163840, "id": "deepseek-ai/DeepSeek-V3.2-TEE"},
            {"context_length": 262144, "id": "moonshotai/Kimi-K2.6-TEE"},
        ]
    }
).encode()


# A Chutes model the provider's list does not mark TEE (no ``-TEE`` suffix, ``confidential_compute``
# false): the runner TD calls it in plaintext and J13 is not applicable. The
# td_main tests run the golden runs on it, so they exercise the unchanged plaintext path; the
# goldens' own model, ``moonshotai/Kimi-K2.6-TEE``, is a TEE model the runner never calls in
# plaintext. The same length as the golden model's id (as ``evidence_v3.PLAIN_MODEL``).
PLAIN_MODEL = "moonshotai/Kimi-K2.6-OSS"
PLAIN_MODELS_BODY = json.dumps(
    {
        "data": [
            {"context_length": 163840, "id": "deepseek-ai/DeepSeek-V3.2-TEE"},
            {
                "chute_id": "0b5e0e5a-7e57-4d1a-9a9a-0000000000f5",
                "confidential_compute": False,
                "context_length": 262144,
                "id": PLAIN_MODEL,
            },
        ]
    }
).encode()


def provider(
    chat: Callable[[httpx.Request], httpx.Response] | None = None,
    models: Callable[[httpx.Request], httpx.Response] | None = None,
    *,
    models_body: bytes = MODELS_BODY,
) -> tuple[httpx.MockTransport, list[httpx.Request]]:
    """A provider transport answering ``GET /v1/models`` (``models_body``) and
    ``POST /v1/chat/completions``; every request is kept."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET" and request.url.path.endswith("/models"):
            if models is not None:
                return models(request)
            return httpx.Response(200, content=models_body)
        if chat is not None:
            return chat(request)
        return httpx.Response(200, json=chat_reply())

    return httpx.MockTransport(handler), seen


def records_of(records: list[dict], kind: str, stage: str | None = None) -> list[dict]:
    return [
        r["data"] for r in records if r["op"] == kind and (stage is None or r["stage"] == stage)
    ]


ROUTES = (
    ("POST", re.compile(r"/v1/sandboxes"), "create"),
    ("GET", re.compile(r"/v1/sandboxes/[^/]+"), "view"),
    ("GET", re.compile(r"/v1/sandboxes/[^/]+/attestation"), "attestation"),
    ("DELETE", re.compile(r"/v1/sandboxes/[^/]+"), "delete"),
    ("POST", re.compile(r"/v1/sandboxes/[^/]+/exec"), "exec"),
    ("PUT", re.compile(r"/v1/sandboxes/[^/]+/files"), "file_put"),
    ("POST", re.compile(r"/internal/v1/runner/heartbeat"), "heartbeat"),
    ("POST", re.compile(r"/internal/v1/runner/claim"), "claim"),
    ("PUT", re.compile(r"/internal/v1/runs/[^/]+/trials/[^/]+"), "trial"),
    ("POST", re.compile(r"/internal/v1/runs/[^/]+/trials/[^/]+/result"), "result"),
    ("PUT", re.compile(r"/internal/v1/runs/[^/]+/bodies/[^/]+/[0-9a-f]{64}"), "body"),
    ("POST", re.compile(r"/internal/v1/runs/[^/]+/finish"), "finish"),
)


def envelope(status: int, code: str, details: dict | None = None) -> httpx.Response:
    body: dict[str, Any] = {"error_code": code, "message": code, "retryable": False}
    body["request_id"] = "r-1"
    if details is not None:
        body["details"] = details
    return httpx.Response(status, json=body)


class RunnerApi:
    """The sandbox API as the runner TD meets it (an ``httpx.MockTransport`` handler): SL-02's
    sandbox routes for the runner's own creates and SL-04's run routes. Each ``(method, route)``
    answers from ``answers`` first (a response, or a callable of the request returning one, possibly
    awaitable), else by default: a create hands out ``ids`` in order (else a uuid4) and answers a
    ``starting`` view; a view reports ``states`` (default ``running``) with ``errors``; the SL-10
    attestation view carries ``session(sandbox_id, create_body)`` with a passing verdict (``None``:
    no verified session, a failed verdict); the run routes answer as the sandbox API does when all
    is well (no cancel, no claim, 201 for a body)."""

    def __init__(self) -> None:
        self.seen: list[httpx.Request] = []
        self.creates: dict[str, dict] = {}
        self.ids: list[str] = []
        self.states: dict[str, str] = {}
        self.errors: dict[str, dict] = {}
        self.session: Callable[[str, dict], dict | None] = lambda sid, body: None
        self.answers: dict[tuple[str, str], list[Any]] = {}
        self.bodies: dict[tuple[str, str], bytes] = {}

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    @staticmethod
    def route(method: str, path: str) -> str:
        for want, pattern, name in ROUTES:
            if want == method and pattern.fullmatch(path):
                return name
        return "unknown"

    def routes(self) -> list[str]:
        return [self.route(r.method, r.url.path) for r in self.seen]

    def answer(self, method: str, route: str, *answers: Any) -> None:
        self.answers.setdefault((method, route), []).extend(answers)

    def view(self, sandbox_id: str, state: str) -> dict[str, Any]:
        return {
            "id": sandbox_id,
            "state": state,
            "error": self.errors.get(sandbox_id),
            "egress": {"phase": "bootstrap", "revision": 0, "candidate_started": False},
            "attestation": {"state": "verified" if state == "running" else "pending"},
            "transcript": {"state": "open", "records": 0},
        }

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        path = request.url.path
        name = self.route(request.method, path)
        queue = self.answers.get((request.method, name))
        if queue:
            answer = queue.pop(0)
            result = answer(request) if callable(answer) else answer
            if inspect.isawaitable(result):
                result = await result
            return result
        parts = path.split("/")
        if name == "create":
            body = json.loads(request.content)
            sandbox_id = self.ids.pop(0) if self.ids else str(uuid.uuid4())
            self.creates[sandbox_id] = body
            return httpx.Response(201, json=self.view(sandbox_id, "starting"))
        if name in ("view", "delete"):
            sandbox_id = parts[3]
            state = self.states.get(sandbox_id, "running") if name == "view" else "closing"
            return httpx.Response(200, json=self.view(sandbox_id, state))
        if name == "attestation":
            sandbox_id = parts[3]
            document = self.session(sandbox_id, self.creates.get(sandbox_id) or {})
            verdict = {"result": "pass" if document is not None else "fail", "checks": []}
            session = None
            if document is not None:
                session = {"document": document, "signature": "", "issuer_cert_pem": ""}
            return httpx.Response(
                200, json={"sandbox_id": sandbox_id, "session": session, "verdict": verdict}
            )
        if name == "heartbeat":
            return httpx.Response(200, json={"cancel_run_id": None, "deadline_run_id": None})
        if name == "claim":
            return httpx.Response(204)
        if name == "trial":
            return httpx.Response(200, json={})
        if name == "result":
            claim = json.loads(request.content)
            answer = {"class": claim.get("class"), "downgraded_from": None, "reason": None}
            return httpx.Response(200, json=answer)
        if name == "body":
            key = (parts[6], parts[7])
            status = 200 if key in self.bodies else 201
            self.bodies[key] = request.content
            return httpx.Response(status)
        if name == "finish":
            return httpx.Response(200, json={})
        return envelope(404, "not_found")


@dataclass
class GateRun:
    """A TD model gate on the fake socket and body store, with its provider's requests."""

    gate: Any
    sink: SyntheticSandboxd
    store: MemoryStore
    seen: list[httpx.Request]

    def accepts(self) -> list[dict]:
        return records_of(self.sink.records, "model_call", "accept")

    def outcomes(self) -> list[dict]:
        return records_of(self.sink.records, "model_call", "outcome")

    def latches(self) -> list[dict]:
        return records_of(self.sink.records, "trial_latch")

    def chats(self) -> list[httpx.Request]:
        return [r for r in self.seen if r.method == "POST"]

    def charges(self, trial_id: str | None = "trial-1") -> dict:
        """The model-call settlement over the chain and the stored bodies."""
        return ss.model_call_charges(self.sink.records, trial_id, stored=self.store.stored())

    def stored_kinds(self) -> list[str]:
        return sorted(kind for kind, _ in self.store.bodies)

    def statuses(self, trial_id: str) -> list[str | None]:
        """The outcome status of each of the trial's wire attempts in order (None: none yet)."""
        return [
            outcome["data"]["status"] if outcome is not None else None
            for _, outcome in ss._model_calls(self.sink.records, trial_id)
        ]

    def reserved(self, trial_id: str) -> list[int]:
        """Each of the trial's wire attempts' reserved tokens, in order."""
        return [
            accept["data"]["reserved"]["tokens"]
            for accept, _ in ss._model_calls(self.sink.records, trial_id)
        ]


async def gate_run(
    chat: Callable[[httpx.Request], Any] | None = None,
    models: Callable[[httpx.Request], Any] | None = None,
    *,
    model: str = "m/x",
    key: str = KEY,
    transport: Any = None,
    grant: Any = None,
    trial_cap: Any = None,
    max_output_tokens: int = 16_384,
    trial: str | None = "trial-1",
    monotonic: Any = None,
    sleep: Any = None,
    jitter: Any = None,
) -> GateRun:
    """The runner TD's gate as ``td_main`` builds it (provider ``chutes``, the synthetic key and
    credential), its records on ``SyntheticSandboxd`` after ``run_open``, its bodies in
    ``MemoryStore``; ``trial`` started when given; ``monotonic`` and ``sleep`` its call path's
    (a test's virtual time; the event loop's by default); ``jitter`` its retry jitter's draw."""
    from chutes_sandboxes_runner import gate as gm

    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await opened(sink, recorder)
    store = MemoryStore()
    mock, seen = provider(chat, models)
    gate = gm.ModelGate(
        provider="chutes",
        model=model,
        key=key,
        recorder=recorder,
        store=store,
        grant=grant or gm.RUN_BUDGET,
        trial_cap=trial_cap or gm.TRIAL_BUDGET,
        secrets=(CREDENTIAL,),
        max_output_tokens=max_output_tokens,
        transport=transport or mock,
        monotonic=monotonic,
        sleep=sleep,
        jitter=jitter,
    )
    if trial is not None:
        gate.start_trial(trial)
    return GateRun(gate, sink, store, seen)


class ManualClock:
    """CLOCK_MONOTONIC that moves only when the test calls ``advance``; each sleeper wakes once
    the clock reaches its wake-up time."""

    def __init__(self, start_ns: int = 1_000_000_000) -> None:
        self.now = start_ns
        self._sleepers: list[tuple[int, asyncio.Future]] = []

    def mono_ns(self) -> int:
        return self.now

    async def sleep(self, seconds: float) -> None:
        future = asyncio.get_running_loop().create_future()
        self._sleepers.append((self.now + max(1, int(seconds * 1e9)), future))
        await future

    def sleeping(self) -> int:
        return sum(1 for _, future in self._sleepers if not future.done())

    def advance(self, seconds: float) -> None:
        self.advance_to(self.now + int(seconds * 1e9))

    def advance_to(self, now: int) -> None:
        self.now = max(self.now, now)
        keep = []
        for wake, future in self._sleepers:
            if future.done():
                continue
            if wake <= self.now:
                future.set_result(None)
            else:
                keep.append((wake, future))
        self._sleepers = keep

    def next_wake(self) -> int | None:
        """The earliest pending sleeper's wake-up time."""
        wakes = [wake for wake, future in self._sleepers if not future.done()]
        return min(wakes) if wakes else None


@dataclass
class Routes:
    """The sandbox API's trial routes (SL-04): every PUT and POST kept with its exact bytes;
    ``put_errors`` and ``post_errors`` raise in turn; ``validate`` answers a posted result."""

    puts: list[dict] = field(default_factory=list)
    put_bodies: list[bytes] = field(default_factory=list)
    attempts: list[dict] = field(default_factory=list)
    posts: list[dict] = field(default_factory=list)
    put_errors: list[BaseException] = field(default_factory=list)
    post_errors: list[BaseException] = field(default_factory=list)
    hang_put: bool = False
    validate: Any = None
    on_post: Any = None

    async def put_trial(self, run_id: str, trial_id: str, body: bytes) -> None:
        self.puts.append(dict(json.loads(body), trial_id=trial_id))
        self.put_bodies.append(body)
        if self.hang_put:
            await asyncio.sleep(3600)
        if self.put_errors:
            raise self.put_errors.pop(0)

    async def post_result(self, run_id: str, trial_id: str, body: bytes) -> dict[str, Any]:
        result = json.loads(body)
        self.attempts.append(result)
        if self.on_post is not None:
            self.on_post(result)
        if self.post_errors:
            raise self.post_errors.pop(0)
        self.posts.append(result)
        answer = self.validate(result) if self.validate is not None else None
        return answer or {"class": result["class"], "downgraded_from": None, "reason": None}


def trial_result(ctx: Any, cls: str) -> dict:
    """A valid SL-05 result of class ``cls`` for the trial (a fake trial runner's)."""
    from chutes_sandboxes_runner.results import ClaimInputs, build_result, compute_claim, utc_now

    claim = compute_claim(ClaimInputs(harness="harbor"))
    claim.cls = cls
    return build_result(
        run_id=ctx.run_id,
        trial_id=ctx.trial_id,
        task_id=ctx.task_id,
        set_id=ctx.set_doc["set_id"],
        attempt=ctx.attempt,
        harness={"name": "harbor", "version": "0.24.0"},
        grading=dict(ctx.set_doc["grading"]),
        sandboxes=[],
        claim=claim,
        binding=None,
        parser=None,
        patch=None,
        model_calls={
            "provider": "chutes",
            "model": "m/x",
            "calls": 0,
            "failed_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
        },
        started_at=utc_now(),
        ended_at=utc_now(),
    )
