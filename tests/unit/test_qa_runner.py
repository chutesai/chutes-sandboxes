"""The QA harness wired into the runner TD (``qa_trials``, ``td_main``, ``child``, ``gate``)
against a fake sandbox API (its pack route included), a fake sandboxd socket (record v4: the
standard runner session) and a fake provider. Synthetic items, keys and replies only: no dataset
text.

What is checked: the gate's admission lock is not held across a call (a QA trial's calls run at
once; an agent's trial still one at a time), each wire attempt takes the run's rate share (resends
included), the QA call deadline is the spec's, the key scan latches before anything is written or
sent and refuses the trial's later attempts, the judge's gate is bound to the judge and the run's
to the run's model, judge calls follow every chat outcome, the ``qa_grade`` records, request
digests and ``model_role`` are the names file's, the trial result is v2 with its grades bound, the
pack is fetched by digest with the header pin, and a whole QA run claims, runs and finishes."""

from __future__ import annotations

import asyncio
import copy
import datetime as dt
import hashlib
import json
import logging
import re
import sys
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import budgets, child, qa_trials, td_main
from chutes_sandboxes_runner import gate as gm
from chutes_sandboxes_runner import qa_run as qr
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.gate import GateRefused
from chutes_sandboxes_runner.results import (
    validate_result_v2,
    validate_run_manifest,
    validate_run_spec,
)
from chutes_sandboxes_runner.td_main import TdEnv

from chutes_sandboxes.credentials import HOLDER
from chutes_sandboxes.qa.convert import hle
from chutes_sandboxes.qa.pack import PackError, PackItem, build_pack, load_pack, write_pack
from tests.fakes.fake_api import PLATFORM_ENDPOINTS
from tests.fakes.runner_td import (
    CREDENTIAL,
    HEX,
    KEY,
    PLAIN_MODEL,
    PLAIN_MODELS_BODY,
    RUNNER_SID,
    ManualClock,
    MemoryStore,
    RunnerApi,
    SyntheticSandboxd,
    chat_reply,
    envelope,
    provider,
    records_of,
)

pytestmark = pytest.mark.anyio
SOURCE = {"repo": "example/qa", "revision": "0" * 40, "path": "x", "sha256": "0" * 64}
# A judge on the other provider's credentials (synthetic).
OPENROUTER_KEY = "sk-or-synthetic-judge-key-0123456789abcdef"
CHUTES_TOKEN = "synthetic-chutes-access-token-0123456789abcdef"
ACCOUNT = "c1:" + "0" * 64
JUDGE = {
    "provider": "chutes",
    "model": PLAIN_MODEL,
    "settings": {"temperature_micros": 0, "seed": 0, "max_tokens": 8192},
    "template_sha256": "3" * 64,
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------------- packs


def _gpqa_files(n: int = 3) -> dict[str, bytes]:
    """A GPQA-like pack: one prompt per sample (the shuffles), letter keys (no scan strings)."""
    items = [
        PackItem(
            f"g{i}",
            [[{"role": "user", "content": f"Synthetic MCQ {i}, shuffle {s}"}] for s in range(2)],
            {"letters": ["A", "C"]},
            per_sample=True,
        )
        for i in range(n)
    ]
    return build_pack(
        set_id="gpqa",
        config_id="gpqa-diamond",
        items=items,
        source=SOURCE,
        converter={"name": "t", "version": 1},
        canary="canary:t",
        replies_visible="none",
    )


def _hle_files(n: int = 2) -> dict[str, bytes]:
    """An HLE-like pack (judged): synthetic questions and answers; the answers are scan strings."""
    rows = [
        {
            "id": f"{i:024d}",
            "question": f"Synthetic HLE question {i}",
            "image": "",
            "answer": f"secret answer {i}",
            "answer_type": "exactMatch",
            "category": "Math",
            "canary": "c",
        }
        for i in range(n)
    ]
    out = hle.convert("hle-text", rows)
    return build_pack(
        set_id="hle",
        config_id="hle-text",
        items=out.items,
        source=SOURCE,
        converter={"name": "t", "version": 1},
        canary="canary:t",
        replies_visible="none",
    )


def _load(tmp_path: Path, files: dict[str, bytes], name: str = "pack") -> Any:
    write_pack(files, tmp_path / name)
    return load_pack(tmp_path / name)


def _qa_spec(
    files: dict[str, bytes],
    *,
    method: str,
    samples: int,
    items: list[str],
    judge: dict[str, Any] | None = None,
    agent: str = "direct",
    model: str = PLAIN_MODEL,
    model_provider: str = "chutes",
    parallel_calls: int = 4,
    sampling: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A run spec v5 for a QA run over the pack ``files`` (schema-valid, the module's refusal
    None)."""
    header = json.loads(files["pack.json"])
    oracle = agent == "oracle"
    spec = {
        "schema": ss.RUN_SPEC_SCHEMA_V6,
        "run_id": "run-1",
        "created_at": "2026-12-03T00:00:00.000000Z",
        "client_nonce": None,
        "set": {
            "set_id": header["set_id"],
            "harness": "qa",
            "grading_mode": "qa_runner",
            "catalog_sha256": None,
            "candidate_catalog_sha256": None,
            "catalog_statement_sha256": None,
            "qa": {
                "config_id": header["config_id"],
                "method": method,
                "pack_sha256": _sha(files["pack.json"]),
                "index_sha256": _sha(files["index.json"]),
                "keys_sha256": _sha(files["keys.jsonl"]),
                "scan_sha256": _sha(files["scan.json"]),
                "replies_visible": header["replies_visible"],
                "call_deadline_seconds": 1800,
            },
        },
        "agent": agent,
        "tasks": [
            {"task_id": item, "order": n, "attempts_allowed": 2} for n, item in enumerate(items)
        ],
        "egress": {"allow": [], "plans": {"agent": None, "grader": None}},
        "model": None
        if oracle
        else {
            "provider": model_provider,
            "model": model,
            "max_turns": None,
            "max_output_tokens": 4096,
            "max_input_tokens": None,
        },
        "budget": None
        if oracle
        else {
            "trial": {"requests": 500, "tokens": 20_000_000},
            "run": {"requests": 20_000, "tokens": 400_000_000},
        },
        "parallel_trials": 1,
        "limits": {
            "max_sandbox_members": 0,
            "lifetime_seconds": 86400,
            "worst_case_seconds": 7200,
            "run_deadline_seconds": 3600,
        },
        "phase_budgets": budgets.phase_budgets(),
        "runner_image": {
            "repository": "sandbox/runner/qa",
            "manifest_digest": "sha256:" + "1" * 64,
            "build_record_sha256": "2" * 64,
        },
        "tee_requested": "any",
        "tee_type": "tdx",
        "boundary": {"mode": "isolated"},
        "qa": {
            "samples": samples,
            "sampling": dict(sampling or {}),
            "judge": copy.deepcopy(judge),
            "parallel_calls": parallel_calls,
            "calls_per_minute": 600,
        },
    }
    validate_run_spec(spec)
    assert ss.run_spec_v5_refusal(spec) is None
    return spec


def _record() -> dict[str, Any]:
    """A QA runner image's build record (harness ``qa``, no tasks)."""
    return {
        "harness": "qa",
        "phase_budgets": budgets.phase_budgets(),
        "tasks": [],
        "source": {"commit": "c" * 40},
        "caches": "none",
        "closure": {"files": []},
        "payloads": [],
        "guard_exceptions": [],
    }


# ------------------------------------------------------------------- the chain and gates


def _session() -> dict[str, Any]:
    return {
        "schema": ss.SESSION_SCHEMA_V4,
        "role": ss.RUNNER_ROLE,
        "sandbox_id": RUNNER_SID,
    }


async def _chain(*, agent: str = "direct", model: str | None = PLAIN_MODEL) -> tuple:
    """sandboxd's side of a v4 runner session (record v4: ``qa_grade`` and the shared module
    revision 5 keys) after the QA run's ``run_open``."""
    sink = SyntheticSandboxd({"session": _session()})
    recorder = rec.Recorder(sink, record_schema=ss.RECORD_SCHEMA_V4)
    await recorder.append(
        rec.run_open(
            run_id="run-1",
            run_spec_sha256=HEX,
            version="0.0.0",
            commit="c" * 40,
            harness="qa",
            agent=agent,
            provider="chutes" if model else None,
            model=model,
            claim_sent_ns=1_000,
            claim_received_ns=2_000,
        )
    )
    return sink, recorder


def _gate(recorder: rec.Recorder, transport: Any, **kw: Any) -> gm.ModelGate:
    """A QA run's gate as td_main builds it (concurrent, request digests), on ``transport``."""
    options: dict[str, Any] = {
        "call_deadline": 1800,
        "request_digests": True,
        "concurrent": True,
    }
    options.update(kw)
    return gm.ModelGate(
        provider="chutes",
        model=PLAIN_MODEL,
        key=KEY,
        recorder=recorder,
        store=MemoryStore(),
        grant=gm.RUN_BUDGET,
        secrets=(CREDENTIAL,),
        max_output_tokens=4096,
        transport=transport,
        **options,
    )


async def _open_trial(recorder: rec.Recorder, trial_id: str, task_id: str, set_id: str) -> None:
    await recorder.append(
        rec.trial_open(
            trial_id=trial_id,
            task_id=task_id,
            attempt=1,
            set_id=set_id,
            grading_mode="qa_runner",
        )
    )


def _ctx(gate: Any, trial_id: str, task_id: str, set_id: str) -> Any:
    return types.SimpleNamespace(
        gate=gate,
        trial_id=trial_id,
        task_id=task_id,
        attempt=1,
        run_id="run-1",
        set_doc=td_main.set_doc_of(
            {"set": {"set_id": set_id, "harness": "qa", "grading_mode": "qa_runner"}}
        ),
        started_at="2026-12-03T00:00:00.000000Z",
    )


def _body(content: str = "hello") -> dict[str, Any]:
    return {"model": PLAIN_MODEL, "messages": [{"role": "user", "content": content}]}


def _verdict(correct: str) -> str:
    return json.dumps(
        {
            "extracted_final_answer": "x",
            "reasoning": "r",
            "correct": correct,
            "confidence": 70,
            "strict": True,
        }
    )


def _is_judge(request: httpx.Request) -> bool:
    return "response_format" in json.loads(request.content)


# ------------------------------------------------------------------------ the gate


async def test_a_concurrent_gate_runs_a_trials_calls_at_once_and_an_agent_gate_one_at_a_time():
    """The admission lock is not held across a call: a QA trial's two calls are at the provider
    together; an agent's trial gate (not concurrent) still sends its second call only after the
    first has its outcome."""
    for concurrent, expected in ((True, 2), (False, 1)):
        release = asyncio.Event()
        seen: list[httpx.Request] = []

        async def handler(
            request: httpx.Request,
            seen: list[httpx.Request] = seen,
            release: asyncio.Event = release,
        ) -> httpx.Response:
            seen.append(request)
            await release.wait()
            return httpx.Response(200, json=chat_reply("ok"))

        sink, recorder = await _chain()
        gate = _gate(recorder, httpx.MockTransport(handler), concurrent=concurrent)
        trial = gate.for_trial()
        await _open_trial(recorder, "t-1", "g0", "gpqa")
        trial.start_trial("t-1")
        calls = [asyncio.ensure_future(trial.complete(_body(f"q{n}"))) for n in range(2)]
        for _ in range(200):
            await asyncio.sleep(0.005)
            if len(seen) >= expected:
                break
        await asyncio.sleep(0.05)
        assert len(seen) == expected
        release.set()
        await asyncio.gather(*calls)
        assert len(seen) == 2


async def test_the_key_scan_latches_first_and_refuses_the_trials_next_attempts():
    """A key string in a request's messages: the trial latches ``answer_key_in_prompt`` before its
    ``trial_latch`` (null ``logical_call_id`` and ``sandbox_id``), nothing of that request is
    stored or sent, and another call of the trial waiting to resend is refused: no accept of the
    trial follows the latch."""
    attempts: list[httpx.Request] = []
    released = asyncio.Event()
    waiting = asyncio.Event()

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(request)
        return httpx.Response(503, headers={"Retry-After": "2"})

    async def sleep(seconds: float) -> None:
        waiting.set()
        await released.wait()

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler), key_scan=["secret answer 7"], sleep=sleep)
    trial = gate.for_trial()
    await _open_trial(recorder, "t-1", "g0", "hle")
    trial.start_trial("t-1")
    first = asyncio.ensure_future(trial.complete(_body("an honest question")))
    await asyncio.wait_for(waiting.wait(), 5)
    with pytest.raises(GateRefused) as info:
        # bounded: a request that is not scanned would wait on the 503's resend instead
        await asyncio.wait_for(trial.complete(_body("this carries the SECRET  answer 7 key")), 5)
    assert info.value.code == ss.ANSWER_KEY_IN_PROMPT
    assert trial.state.latched and trial.state.latch_detail == ss.ANSWER_KEY_IN_PROMPT
    released.set()
    with pytest.raises(GateRefused) as later:
        await first
    assert later.value.status == 401 and len(attempts) == 1
    (latch,) = [r for r in sink.records if r["op"] == "trial_latch"]
    assert latch["data"] == {
        "trial_id": "t-1",
        "reason": ss.ANSWER_KEY_IN_PROMPT,
        "logical_call_id": None,
        "sandbox_id": None,
    }
    accepts = [r for r in sink.records if r["op"] == "model_call" and r["stage"] == "accept"]
    assert len(accepts) == 1 and all(r["seq"] < latch["seq"] for r in accepts)
    stored = [json.loads(v) for (k, _), v in gate.store.bodies.items() if k == "model_request"]
    assert all("SECRET" not in json.dumps(body) for body in stored)


async def test_the_rate_share_spaces_every_wire_attempt_resends_included():
    """6 a minute: one wire attempt every 10 s of the run's clock, a 503's resend included, and
    across two calls; the share is taken before the attempt is written."""
    now = [0.0]
    sent: list[tuple[float, str]] = []
    answers: dict[str, list[int]] = {"a": [503, 200], "b": [200]}

    def handler(request: httpx.Request) -> httpx.Response:
        name = json.loads(request.content)["messages"][0]["content"]
        sent.append((now[0], name))
        status = answers[name].pop(0)
        if status != 200:
            return httpx.Response(status)
        return httpx.Response(200, json=chat_reply("ok"))

    async def sleep(seconds: float) -> None:
        now[0] += seconds
        await asyncio.sleep(0)

    share = gm.RateShare(6)
    sink, recorder = await _chain()
    gate = _gate(
        recorder,
        httpx.MockTransport(handler),
        rate=share,
        monotonic=lambda: now[0],
        sleep=sleep,
    )
    trial = gate.for_trial()
    await _open_trial(recorder, "t-1", "g0", "gpqa")
    trial.start_trial("t-1")
    await trial.complete(_body("a"))
    await trial.complete(_body("b"))
    times = [t for t, _ in sent]
    assert [name for _, name in sent] == ["a", "a", "b"]
    assert all(later - earlier >= 10.0 for earlier, later in zip(times, times[1:], strict=False))
    assert share.taken == 3
    assert gm.RateShare(6).reserve(0.0, 0.0) is None
    with pytest.raises(ValueError):
        gm.RateShare(0)


async def test_a_qa_gates_call_deadline_is_the_specs_not_the_agents():
    """A persistent 503: the agent gate's call ends by its 540 s deadline; the QA gate's call (the
    spec's 1,800 s) keeps resending past 540 s and ends by 1,800 s."""
    elapsed: dict[str, float] = {}
    for name, deadline in (("agent", None), ("qa", 1800)):
        now = [0.0]

        async def sleep(seconds: float, now: list[float] = now) -> None:
            now[0] += seconds
            await asyncio.sleep(0)

        sink, recorder = await _chain()
        gate = _gate(
            recorder,
            httpx.MockTransport(lambda request: httpx.Response(503)),
            call_deadline=deadline,
            monotonic=lambda now=now: now[0],
            sleep=sleep,
        )
        trial = gate.for_trial()
        await _open_trial(recorder, "t-1", "g0", "gpqa")
        trial.start_trial("t-1")
        with pytest.raises(GateRefused):
            await trial.complete(_body())
        elapsed[name] = now[0]
    assert elapsed["agent"] < gm.CALL_DEADLINE < elapsed["qa"] < 1800


async def test_the_judge_gate_is_bound_to_the_judge_and_shares_the_runs_records():
    """The judge's gate forwards only the judge model, records ``judge`` calls (with the request
    digests) and ``model_role`` ``judge`` on its attestation calls; the run's gate refuses the
    judge model; both share the records, the body tally, the hold and a Chutes judge's grant."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(200, content=b"{}")
        return httpx.Response(200, json=chat_reply("ok"))

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler))
    gate.model = "synthetic/run-model"
    judge = gate.judge_gate(model="synthetic/judge-model", max_output_tokens=8192)
    assert judge.bodies is gate.bodies and judge.hold is gate.hold
    assert judge.state.run is gate.state.run and judge.recorder is gate.recorder
    assert judge.purpose == ss.JUDGE_PURPOSE and judge.concurrent and judge.key_scan is None
    run_trial, judge_trial = gate.for_trial(), judge.for_trial()
    await _open_trial(recorder, "t-1", "g0", "hle")
    run_trial.start_trial("t-1")
    judge_trial.start_trial("t-1")
    with pytest.raises(GateRefused) as refused:
        await run_trial.complete({**_body(), "model": "synthetic/judge-model"})
    assert refused.value.code == "model_not_allowed"
    with pytest.raises(GateRefused) as refused:
        await judge_trial.complete({**_body(), "model": "synthetic/run-model"})
    assert refused.value.code == "model_not_allowed"
    found: dict[str, Any] = {}
    await judge_trial.complete({**_body(), "model": "synthetic/judge-model"}, result=found)
    fetched = await judge_trial.fetch(
        purpose="measurements", url=ss.MEASUREMENTS_URL, logical_call_id="measurements-1"
    )
    assert fetched.call_id is not None
    accepts = records_of(sink.records, "model_call", "accept")
    judged, measured = accepts[-2], accepts[-1]
    assert judged["purpose"] == "judge" and judged["call_id"] == found["call_id"]
    assert "model_role" not in judged
    (request,) = [r for r in seen if r.method == "POST"]
    assert json.loads(request.content)["model"] == "synthetic/judge-model"
    digests = ss.request_digests(request.content)
    assert digests is not None
    assert (judged["messages_sha256"], judged["envelope_sha256"]) == (
        digests["messages_sha256"],
        digests["envelope_sha256"],
    )
    assert measured["purpose"] == "measurements" and measured["model_role"] == "judge"
    outcome = records_of(sink.records, "model_call", "outcome")[-2]
    assert outcome["response_sha256"] == found["response_sha256"]


# ------------------------------------------------------------------------- the trials


async def test_a_qa_trial_binds_its_grades_and_its_requests_digests(tmp_path):
    """One item, k = 2, through the trial's gate: the samples' requests carry the signed prompt
    digests (``messages_sha256``) and the envelope digest of the exact bytes; one ``qa_grade`` per
    sample (record v4, the names file's keys); the trial result v2 binds them, its reward the
    mean, and carries no reply text."""
    files = _gpqa_files()
    pack = _load(tmp_path, files)
    spec = _qa_spec(files, method="mcq_letter", samples=2, items=["g1"])

    def handler(request: httpx.Request) -> httpx.Response:
        content = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(
            200, json=chat_reply("Answer: A" if "shuffle 0" in content else "Answer: B")
        )

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler), key_scan=pack.scan)
    engine = qa_trials.QAEngine(
        spec=spec, pack=pack, recorder=recorder, runner_sandbox_id=RUNNER_SID, run_gate=gate
    )
    await _open_trial(recorder, "t-1", "g1", "gpqa")
    result = await engine.run_trial(_ctx(gate.for_trial(), "t-1", "g1", "gpqa"))
    validate_result_v2(result)
    grades = [r for r in sink.records if r["op"] == "qa_grade"]
    assert [g["data"]["sample"] for g in grades] == [0, 1]
    assert all(set(g["data"]) == set(ss.QA_GRADE_KEYS) for g in grades)
    assert result["class"] == "completed" and result["reward_micros"] == 500_000
    assert result["verdict"] == {
        "kind": "qa_grade",
        "binding": {"sandbox_id": RUNNER_SID, "seqs": [g["seq"] for g in grades]},
        "parser": "chutes_sandboxes.qa.graders:grade_mcq_letter@1",
    }
    assert result["sandboxes"] == [] and result["artifacts"] is None
    assert result["model_calls"]["calls"] == 2 and result["model_calls"]["failed_calls"] == 0
    assert "Answer" not in json.dumps(result)
    entry = next(e for e in pack.index["items"] if e["item_id"] == "g1")
    chats = records_of(sink.records, "model_call", "accept")
    assert sorted(c["messages_sha256"] for c in chats) == sorted(entry["prompt_sha256"])
    for accept in chats:
        body = gate.store.bodies[("model_request", accept["request_sha256"])]
        assert ss.request_digests(body) == {
            "messages_sha256": accept["messages_sha256"],
            "envelope_sha256": accept["envelope_sha256"],
        }
        assert set(json.loads(body)) == {"model", "messages", "stream", "max_tokens"}
        # J15(a)'s envelope rule: nothing but the spec's fields and the gate's
        assert ss.qa_envelope_ok(json.loads(body), spec)
    outcomes = {o["call_id"]: o for o in records_of(sink.records, "model_call", "outcome")}
    for grade in grades:
        data = grade["data"]
        assert outcomes[data["chat_call_id"]]["response_sha256"] == data["response_sha256"]
        assert data["key_hmac"] == entry["key_hmac"] and data["reply_visible"] == "none"


async def test_judge_calls_follow_every_chat_outcome_through_the_judges_gate(tmp_path):
    """A judged item, k = 2: every judge accept of the trial follows every chat outcome of it;
    the judge's requests go through the judge's gate (purpose ``judge``) and carry the key, the
    run model's never do; the grades name their judge calls."""
    files = _hle_files()
    pack = _load(tmp_path, files)
    item = pack.item_ids[1]
    spec = _qa_spec(files, method="hle_judge", samples=2, items=[item], judge=JUDGE)

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_judge(request):
            return httpx.Response(200, json=chat_reply(_verdict("yes")))
        return httpx.Response(200, json=chat_reply("Explanation: e\nAnswer: x\nConfidence: 70%"))

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler), key_scan=pack.scan)
    judge = gate.judge_gate(model=PLAIN_MODEL, max_output_tokens=8192)
    engine = qa_trials.QAEngine(
        spec=spec,
        pack=pack,
        recorder=recorder,
        runner_sandbox_id=RUNNER_SID,
        run_gate=gate,
        judge_gate=judge,
    )
    await _open_trial(recorder, "t-1", item, "hle")
    result = await engine.run_trial(_ctx(gate.for_trial(), "t-1", item, "hle"))
    validate_result_v2(result)
    assert result["class"] == "completed" and result["reward_micros"] == 1_000_000
    calls = [r for r in sink.records if r["op"] == "model_call"]
    chat_ids = {
        r["data"]["call_id"]
        for r in calls
        if r["stage"] == "accept" and r["data"]["purpose"] == "chat"
    }
    judge_accepts = [r for r in calls if r["stage"] == "accept" and r["data"]["purpose"] == "judge"]
    chat_outcomes = [
        r for r in calls if r["stage"] == "outcome" and r["data"]["call_id"] in chat_ids
    ]
    assert len(chat_ids) == 2 and len(judge_accepts) == 2
    assert max(r["seq"] for r in chat_outcomes) < min(r["seq"] for r in judge_accepts)
    for accept in judge_accepts:
        body = gate.store.bodies[("model_request", accept["data"]["request_sha256"])]
        assert "secret answer 1" in body.decode()
    for cid in chat_ids:
        accept = next(r for r in calls if r["stage"] == "accept" and r["data"]["call_id"] == cid)
        body = gate.store.bodies[("model_request", accept["data"]["request_sha256"])]
        assert "secret answer" not in body.decode()
    grades = [r["data"] for r in sink.records if r["op"] == "qa_grade"]
    assert sorted(i for g in grades for i in g["judge_call_ids"]) == sorted(
        r["data"]["call_id"] for r in judge_accepts
    )
    assert result["model_calls"]["calls"] == 2  # the run model's calls only


async def test_a_judge_call_is_refused_while_a_chat_call_of_the_trial_is_open():
    """The judge's port refuses a call while the trial's run gate has a chat call in flight
    (``judge_before_final``), whatever ``qa_run``'s own order says."""
    release = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        await release.wait()
        return httpx.Response(200, json=chat_reply("ok"))

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler))
    judge = gate.judge_gate(model=PLAIN_MODEL, max_output_tokens=8192)
    run_trial, judge_trial = gate.for_trial(), judge.for_trial()
    await _open_trial(recorder, "t-1", "g0", "hle")
    run_trial.start_trial("t-1")
    judge_trial.start_trial("t-1")
    chat = asyncio.ensure_future(run_trial.complete(_body()))
    for _ in range(200):
        await asyncio.sleep(0.005)
        if run_trial.state.open_calls:
            break
    port = qa_trials.TrialPort(
        judge_trial,
        ss.JUDGE_PURPOSE,
        guard=lambda: not run_trial.state.sends and run_trial.state.open_calls == 0,
    )
    with pytest.raises(qr.CallFailed) as info:
        await port.call(_body(), purpose=ss.JUDGE_PURPOSE, trial_id="t-1")
    assert info.value.code == qr.FAIL_ORDER
    release.set()
    await chat
    await port.call(_body(), purpose=ss.JUDGE_PURPOSE, trial_id="t-1")


async def test_a_gate_refusal_is_a_v2_detail_and_fails_only_its_item(tmp_path):
    """A provider answer that latches (400) fails the item ``model_provider_error`` with a trial
    result v2 detail; the next item's trial is unaffected (its own trial gate)."""
    files = _gpqa_files()
    pack = _load(tmp_path, files)
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0", "g1"])

    def handler(request: httpx.Request) -> httpx.Response:
        content = json.loads(request.content)["messages"][0]["content"]
        if "MCQ 0" in content:
            return httpx.Response(400, json={"error": "refused"})
        return httpx.Response(200, json=chat_reply("Answer: A"))

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler), key_scan=pack.scan)
    engine = qa_trials.QAEngine(
        spec=spec, pack=pack, recorder=recorder, runner_sandbox_id=RUNNER_SID, run_gate=gate
    )
    results = []
    for n, item in enumerate(("g0", "g1")):
        await _open_trial(recorder, f"t-{n}", item, "gpqa")
        results.append(await engine.run_trial(_ctx(gate.for_trial(), f"t-{n}", item, "gpqa")))
    for result in results:
        validate_result_v2(result)
    assert results[0]["class"] == "failed" and results[0]["verdict"] is None
    assert [d["code"] for d in results[0]["detail"]] == ["model_provider_error"]
    assert results[1]["class"] == "completed" and results[1]["reward_micros"] == 1_000_000


async def test_an_oracle_trial_grades_each_key_against_itself_without_a_call(tmp_path):
    """The oracle QA trial: no model or judge call; one ``qa_grade`` per sample naming the signed
    prompt digest of its sample, the oracle call id and the all-zero reply digest."""
    files = _gpqa_files()
    pack = _load(tmp_path, files)
    spec = _qa_spec(files, method="mcq_letter", samples=2, items=["g2"], agent="oracle")
    sink, recorder = await _chain(agent="oracle", model=None)
    engine = qa_trials.QAEngine(
        spec=spec, pack=pack, recorder=recorder, runner_sandbox_id=RUNNER_SID
    )
    await _open_trial(recorder, "t-1", "g2", "gpqa")
    result = await engine.run_trial(_ctx(None, "t-1", "g2", "gpqa"))
    validate_result_v2(result)
    assert result["class"] == "completed" and result["reward_micros"] == 1_000_000
    assert not [r for r in sink.records if r["op"] == "model_call"]
    entry = next(e for e in pack.index["items"] if e["item_id"] == "g2")
    grades = [r["data"] for r in sink.records if r["op"] == "qa_grade"]
    assert [g["messages_sha256"] for g in grades] == entry["prompt_sha256"]
    assert {g["chat_call_id"] for g in grades} == {qr.ORACLE_CALL_ID}
    assert {g["response_sha256"] for g in grades} == {qr.ORACLE_RESPONSE_SHA256}
    assert result["model_calls"]["provider"] == "none"


@pytest.mark.parametrize("method", ["graphwalks_f1", "hle_judge", "healthbench_rubric"])
def test_the_oracle_grade_of_each_method_is_a_full_score(method) -> None:
    keys = {
        "graphwalks_f1": {"answer_nodes": ["a", "b"]},
        "hle_judge": {"answer": "x", "answer_type": "exactMatch", "question": "q"},
        "healthbench_rubric": {
            "rubric": [{"criterion": "c1", "points": 3}, {"criterion": "c2", "points": -2}]
        },
    }
    grade = qr.oracle_grade(method, keys[method], 0)
    assert grade.score_micros == 1_000_000 and grade.method == method


def test_cancelled_and_cut_qa_trials_post_trial_result_v2(tmp_path) -> None:
    """The trial loop's own claims (cancel, the run-deadline cut, the attempt deadline) of a QA
    trial are trial result v2 (no sandboxes, no verdict)."""
    ctx = types.SimpleNamespace(
        gate=None,
        client=types.SimpleNamespace(recorder=None),
        trial_id="t-1",
        task_id="g0",
        attempt=1,
        run_id="run-1",
        set_doc=td_main.set_doc_of(
            {"set": {"set_id": "gpqa", "harness": "qa", "grading_mode": "qa_runner"}}
        ),
    )
    started = "2026-12-03T00:00:00.000000Z"
    for result, cls in (
        (child.cancelled_result(ctx, [], started), "cancelled"),
        (child.cut_result(ctx, [], started), "platform_fault"),
        (child.attempt_deadline_result(ctx, [], started), "failed"),
    ):
        validate_result_v2(result)
        assert result["class"] == cls and result["harness"]["name"] == "qa"
        assert result["grading"]["mode"] == "qa_runner" and result["grading"]["label"]


def test_a_qa_run_takes_its_call_slots_as_trial_lanes() -> None:
    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"], parallel_calls=7)
    assert child.trial_lanes(spec) == 7
    assert child.trial_lanes({"set": {"harness": "harbor"}, "parallel_trials": 3}) == 3


# ------------------------------------------------------------------------ the pack


class _PackClient:
    """The runner client's HTTP side for the pack route (the sandbox API's answers from
    ``files``)."""

    def __init__(
        self,
        files: dict[str, bytes],
        *,
        tamper: str | None = None,
        faults: dict[str, list[int]] | None = None,
    ) -> None:
        self.files = {_sha(data): data for data in files.values()}
        self.gets: list[str] = []
        self.tamper = tamper
        self.faults = faults or {}

        def handler(request: httpx.Request) -> httpx.Response:
            match = re.fullmatch(
                r"/internal/v1/runs/run-1/qa/files/([0-9a-f]{64})", request.url.path
            )
            if request.method != "GET" or match is None:
                return httpx.Response(404)
            self.gets.append(match.group(1))
            pending = self.faults.get(match.group(1))
            if pending:
                status = pending.pop(0)
                if status == 0:
                    raise httpx.ReadError("reset", request=request)
                return httpx.Response(status)
            data = self.files.get(match.group(1))
            if data is None:
                return httpx.Response(404)
            if self.tamper == match.group(1):
                data = data + b" "
            return httpx.Response(200, content=data)

        self._http = httpx.AsyncClient(
            transport=httpx.MockTransport(handler), base_url="https://sandbox-api.test"
        )

    def _headers(self, key: Any) -> dict[str, str]:
        return {"Authorization": "Bearer run-credential", "Accept": "application/json"}


async def test_the_pack_is_fetched_by_digest_with_the_header_pin(tmp_path) -> None:
    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"])
    pins = spec["set"]["qa"]
    client = _PackClient(files)
    directory = tmp_path / "work" / qa_trials.PACK_DIR
    pack = await qa_trials.fetch_pack(client, "run-1", pins, directory)
    assert client.gets[0] == pins["pack_sha256"] and len(client.gets) == 5
    assert set(client.gets[1:]) == {_sha(files[name]) for name in qa_trials.PACK_FILES}
    assert pack.header["config_id"] == "gpqa-diamond" and not directory.exists()


async def test_a_pack_file_that_is_not_the_pinned_one_is_refused(tmp_path) -> None:
    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"])
    pins = dict(spec["set"]["qa"])
    directory = tmp_path / "work" / qa_trials.PACK_DIR
    with pytest.raises(qa_trials.QAPackUnavailable):
        await qa_trials.fetch_pack(
            _PackClient(files, tamper=_sha(files["keys.jsonl"])), "run-1", pins, directory
        )
    assert not directory.exists()
    with pytest.raises(PackError):
        await qa_trials.fetch_pack(
            _PackClient(files), "run-1", {**pins, "scan_sha256": "9" * 64}, directory
        )
    with pytest.raises(PackError):
        await qa_trials.fetch_pack(
            _PackClient(files), "run-1", {**pins, "replies_visible": "public"}, directory
        )
    with pytest.raises(qa_trials.QAPackUnavailable):
        await qa_trials.fetch_pack(_PackClient({}), "run-1", pins, directory)


def test_the_runners_qa_spec_checks() -> None:
    """``qa_trials.spec_problems``: a QA runner's record, one trial lane, a call deadline of at
    most 1,800 s, no members, the sampling's form; and a v4 runner session takes a v5 spec."""
    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"])
    assert qa_trials.spec_problems(spec, _record()) == []
    for edit, problem in (
        (lambda s: s.__setitem__("parallel_trials", 2), "p"),
        (
            lambda s: s["set"]["qa"].__setitem__("call_deadline_seconds", 1801),
            "set.qa.call_deadline_seconds",
        ),
        (lambda s: s["qa"].__setitem__("sampling", {"stop": ["x"]}), "qa.sampling"),
        (lambda s: s["limits"].__setitem__("max_sandbox_members", 1), "limits.max_sandbox_members"),
    ):
        edited = copy.deepcopy(spec)
        edit(edited)
        assert problem in qa_trials.spec_problems(edited, _record())
    assert "harness" in qa_trials.spec_problems(spec, {**_record(), "harness": "harbor"})
    session = {"schema": ss.SESSION_SCHEMA_V4, "tee_type": "tdx"}
    assert td_main.tee_problems(spec, session) == []
    assert td_main.tee_problems(spec, {"schema": ss.SESSION_SCHEMA_V5, "tee_type": "tdx"}) == [
        "spec version"
    ]
    judged = _qa_spec(_hle_files(), method="hle_judge", samples=1, items=[f"{0:024d}"], judge=JUDGE)
    chutes_release = {"provider": "chutes", "provider_key": KEY}
    assert not qa_trials.dual_provider(judged)
    assert not qa_trials.judge_key_problem(judged, chutes_release)
    judged["qa"]["judge"]["provider"] = "openrouter"
    # A judge on the other provider runs with the release's OpenRouter key and the
    # Chutes side's billing renewal channel; without both the run still stops.
    assert qa_trials.dual_provider(judged)
    assert qa_trials.judge_key_problem(judged, chutes_release)
    openrouter_release = {"provider": "openrouter", "provider_key": OPENROUTER_KEY}
    assert qa_trials.judge_key_problem(judged, openrouter_release)  # no billing
    judged["billing"] = {"provider": "chutes", "account": "c1:" + "0" * 64}
    assert not qa_trials.judge_key_problem(judged, openrouter_release)
    assert qa_trials.judge_key_problem(judged, {**openrouter_release, "provider_key": ""})
    assert qa_trials.judge_key_problem(judged, {**openrouter_release, "provider": "chutes"})


# ------------------------------------------------------------------- a whole QA run


@pytest.fixture(autouse=True)
def _process_state():
    """run_td installs log and stream redaction and the run credential in the process."""
    import threading

    factory = logging.getLogRecordFactory()
    root = logging.getLogger()
    filters = {handler: list(handler.filters) for handler in root.handlers}
    streams = (sys.stdout, sys.stderr, sys.excepthook, threading.excepthook)
    yield
    sys.stdout, sys.stderr, sys.excepthook, threading.excepthook = streams
    logging.setLogRecordFactory(factory)
    for handler, kept in filters.items():
        handler.filters[:] = kept
    logging.captureWarnings(False)
    HOLDER.clear()


def _ca_pem() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic test CA")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


class QAApi(RunnerApi):
    """The fake sandbox API with the runner-only pack route (``qa_trials.PACK_ROUTE``)."""

    def __init__(self, files: dict[str, bytes]) -> None:
        super().__init__()
        self.files = {_sha(data): data for data in files.values()}
        self.pack_gets: list[str] = []

    async def handle(self, request: httpx.Request) -> httpx.Response:
        match = re.fullmatch(r"/internal/v1/runs/[^/]+/qa/files/([0-9a-f]{64})", request.url.path)
        if request.method == "GET" and match is not None:
            self.seen.append(request)
            self.pack_gets.append(match.group(1))
            data = self.files.get(match.group(1))
            if data is None:
                return envelope(404, "not_found")
            return httpx.Response(200, content=data)
        return await super().handle(request)


def _qa_td(tmp_path: Path, spec: dict[str, Any], files: dict[str, bytes], chat: Any) -> tuple:
    session = {
        "sandbox_id": RUNNER_SID,
        "task_image": dict(spec["runner_image"]),
        "monotonic_anchor_ns": 0,
        "lifetime_max_seconds": budgets.LIFETIME_SECONDS,
        "schema": ss.SESSION_SCHEMA_V4,
        "role": ss.RUNNER_ROLE,
        "tee_type": "tdx",
        "boundary": copy.deepcopy(ss.ISOLATED_BOUNDARY),
    }
    handover = {
        "credential": CREDENTIAL,
        "provider_key": KEY if spec.get("model") else None,
        "provider": (spec.get("model") or {}).get("provider"),
        "session": session,
        "session_sha256": HEX,
        "platform_endpoints": PLATFORM_ENDPOINTS,
        "api": {"url": "https://sandbox-api.test", "ca_pem": _ca_pem()},
        "run_spec_sha256": ss.canonical_sha256(spec),
    }
    sink = SyntheticSandboxd(handover)
    sandbox_api = QAApi(files)
    sandbox_api.answer(
        "POST", "claim", httpx.Response(200, json={"run_id": spec["run_id"], "spec": spec})
    )
    record_path = tmp_path / "runner-build-record.json"
    record_path.write_text(json.dumps(_record()))
    mock, seen = provider(chat, models_body=PLAIN_MODELS_BODY)
    env = TdEnv(
        sink=sink,
        clock=ManualClock(10_000 * 10**9),
        record_path=record_path,
        tasks_root=tmp_path / "tasks",
        cache_source=tmp_path / "cache-source",
        work_dir=tmp_path / "work",
        transport=sandbox_api.transport(),
        provider_transport=mock,
        runner=None,
        environ={},
        version="0.0.0-test",
    )
    return env, sink, sandbox_api, seen


def _posted(sandbox_api: QAApi, route: str) -> list[dict[str, Any]]:
    return [
        json.loads(r.content)
        for r in sandbox_api.seen
        if sandbox_api.route(r.method, r.url.path) == route
    ]


async def test_a_qa_model_run_claims_fetches_its_pack_runs_its_items_and_finishes(tmp_path):
    files = _gpqa_files()
    items = ["g0", "g1", "g2"]
    spec = _qa_spec(files, method="mcq_letter", samples=2, items=items)
    env, sink, sandbox_api, seen = _qa_td(
        tmp_path, spec, files, lambda request: httpx.Response(200, json=chat_reply("Answer: A"))
    )
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.exit_code == 0 and result.finish_status == "completed"
    assert result.manifest is not None and result.manifest["stopped"] is None
    validate_run_manifest(result.manifest)
    assert (
        sandbox_api.pack_gets[0] == spec["set"]["qa"]["pack_sha256"]
        and len(sandbox_api.pack_gets) == 5
    )
    assert not (env.work_dir / qa_trials.PACK_DIR).exists()
    posts = _posted(sandbox_api, "result")
    assert sorted(p["task_id"] for p in posts) == items
    for post in posts:
        validate_result_v2(post)
        assert post["class"] == "completed" and post["reward_micros"] == 500_000
    grades = [r for r in sink.records if r["op"] == "qa_grade"]
    assert len(grades) == 6
    chats = [r for r in seen if r.method == "POST"]
    assert len(chats) == 6 and all(r.headers["authorization"] == f"Bearer {KEY}" for r in chats)
    for request in sandbox_api.seen:
        assert KEY.encode() not in request.content
    assert KEY.encode() not in ss.canonical(sink.records)


async def test_a_qa_oracle_run_makes_no_model_call(tmp_path):
    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=2, items=["g0", "g1"], agent="oracle")
    env, sink, sandbox_api, seen = _qa_td(tmp_path, spec, files, None)
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.exit_code == 0 and result.manifest["stopped"] is None
    assert not seen and not [r for r in sink.records if r["op"] == "model_call"]
    posts = _posted(sandbox_api, "result")
    assert [p["class"] for p in posts] == ["completed", "completed"]


@pytest.mark.parametrize("case", ["judge provider", "tampered pack", "item not in the pack"])
async def test_a_qa_run_that_cannot_run_stops_before_any_trial(tmp_path, case):
    if case == "judge provider":
        files = _hle_files()
        spec = _qa_spec(
            files,
            method="hle_judge",
            samples=1,
            items=[f"{0:024d}"],
            judge={**JUDGE, "provider": "openrouter", "model": "synthetic/judge"},
        )
    else:
        files = _gpqa_files()
        spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"])
    served = dict(files)
    if case == "tampered pack":
        served["scan.json"] = b'{"schema":"chutes.qa-scan.v1","strings":["tampered"]}'
    if case == "item not in the pack":
        spec["tasks"][0]["task_id"] = "g9"
    env, sink, sandbox_api, seen = _qa_td(tmp_path, spec, served, None)
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.manifest["stopped"] == "spec_mismatch"
    expected = {
        "judge provider": "JudgeKeyUnavailable",
        "tampered pack": "QAPackUnavailable",
        "item not in the pack": "PackError",
    }[case]
    assert result.manifest["stopped_detail"] == expected
    assert not [r for r in sink.records if r["op"] == "trial_open"] and not seen
    if case == "judge provider":
        assert not sandbox_api.pack_gets


# ------------------------------------------------------------- R9: verify with your own pack


def _view(
    spec: dict[str, Any],
    sink: Any,
    bodies: dict[Any, bytes] | None = None,
    store: dict[tuple[str, str], bytes] | None = None,
) -> dict:
    """A run's crosscheck view as an export gives it: the spec, the runner records, the bodies
    the export carries (none of a QA run's requests; replies as the set allows) and, from the
    runner's ``store``, the ``qa_withheld`` entry for each chat or judge body it leaves out."""
    import base64

    carried = {_sha(data) for data in (bodies or {}).values()}
    view = {
        "spec": spec,
        "runner": {"records": [{"record": r, "signature": ""} for r in sink.records]},
        "bodies": {
            _sha(data): base64.b64encode(data).decode("ascii") for data in (bodies or {}).values()
        },
    }
    if store is not None:
        view["qa_withheld"] = _withheld_entries(sink.records, store, carried)
    return view


def _withheld_entries(
    records: list[dict[str, Any]], store: dict[tuple[str, str], bytes], carried: set[str]
) -> list[dict[str, Any]]:
    """The ``qa_withheld`` entries an export producer writes (``qa_withheld_entry``): each
    chat or judge request, and each reply, the export does not carry."""
    purposes = {
        r["data"]["call_id"]: r["data"]["purpose"]
        for r in records
        if r["op"] == "model_call" and r["stage"] == "accept"
    }
    out = []
    for record in records:
        if record["op"] != "model_call" or purposes.get(record["data"]["call_id"]) not in (
            "chat",
            "judge",
        ):
            continue
        data = record["data"]
        if record["stage"] == "accept":
            kind, sha, size = "model_request", data["request_sha256"], data["request_bytes"]
        elif data.get("response_sha256"):
            kind, sha, size = "model_response", data["response_sha256"], data["response_bytes"]
        else:
            continue
        if sha in carried:
            continue
        request = store[(kind, sha)] if kind == "model_request" else None
        out.append(ss.qa_withheld_entry(kind, data["call_id"], sha, size, request=request))
    return out


class _Rows:
    """The shared evaluator as R9 calls it: the view it got, and the J15 rows it answers."""

    def __init__(self, result: str = "pass") -> None:
        self.result = result
        self.view: dict[str, Any] | None = None

    def __call__(self, view: Any) -> dict[str, Any]:
        self.view = dict(view)
        trials = [
            e["record"]["data"]["trial_id"]
            for e in view["runner"]["records"]
            if e["record"]["op"] == "trial_open"
        ]
        return {
            "crosscheck": {
                "rules": [{"id": "J15", "result": self.result, "trial_id": t} for t in trials]
            }
        }


async def _gpqa_run(tmp_path: Path) -> tuple:
    from chutes_sandboxes.qa import recheck as qa_recheck

    files = _gpqa_files()
    pack = _load(tmp_path, files)
    spec = _qa_spec(files, method="mcq_letter", samples=2, items=["g1"])

    def handler(request: httpx.Request) -> httpx.Response:
        content = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(
            200, json=chat_reply("Answer: A" if "shuffle 0" in content else "Answer: B")
        )

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler), key_scan=pack.scan)
    engine = qa_trials.QAEngine(
        spec=spec, pack=pack, recorder=recorder, runner_sandbox_id=RUNNER_SID, run_gate=gate
    )
    await _open_trial(recorder, "t-1", "g1", "gpqa")
    await engine.run_trial(_ctx(gate.for_trial(), "t-1", "g1", "gpqa"))
    return qa_recheck, files, spec, sink, gate


async def test_r9_rebuilds_the_exact_requests_from_your_pack_and_runs_j15_with_it(tmp_path):
    """Without a request in the export, your pack rebuilds each chat request byte for byte (its
    sha256 the accept's) and J15 runs with your index and scan; a code grade is re-derived where
    the reply is exported and a changed grade fails."""
    qa_recheck, files, spec, sink, gate = await _gpqa_run(tmp_path)
    write_pack(files, tmp_path / "mine")
    rows = _Rows()
    view = _view(spec, sink, store=gate.store.bodies)
    found = qa_recheck.recheck_qa(view, tmp_path / "mine", check=rows)
    assert found.result == "pass" and found.requests == 2 and found.rebuilt == 2
    assert found.regraded == 0 and found.not_regraded == 2
    assert rows.view is not None
    sent = {sha: data for (kind, sha), data in gate.store.bodies.items() if kind == "model_request"}
    import base64

    rebuilt = {sha: base64.b64decode(text) for sha, text in rows.view["bodies"].items()}
    assert rebuilt == sent
    assert ss.canonical_sha256(rows.view["qa"]["index"]) == spec["set"]["qa"]["index_sha256"]
    assert ss.canonical_sha256(rows.view["qa"]["scan"]) == spec["set"]["qa"]["scan_sha256"]
    assert found.summary == {"trials_graded": 1, "score_micros": 500_000}
    replies = {
        sha: data for (kind, sha), data in gate.store.bodies.items() if kind == "model_response"
    }
    shown = _view(spec, sink, replies, gate.store.bodies)
    visible = qa_recheck.recheck_qa(shown, tmp_path / "mine", check=_Rows())
    assert visible.result == "pass" and visible.regraded == 2
    for record in sink.records:
        if record["op"] == "qa_grade" and record["data"]["sample"] == 1:
            record["data"]["score_micros"] = 1_000_000
    shown = _view(spec, sink, replies, gate.store.bodies)
    changed = qa_recheck.recheck_qa(shown, tmp_path / "mine", check=_Rows())
    assert changed.result == "fail" and "trial t-1 sample 1" in changed.reason


async def test_r9_without_your_pack_or_with_another_is_unverifiable_and_names_why(tmp_path):
    qa_recheck, files, spec, sink, gate = await _gpqa_run(tmp_path)
    without = qa_recheck.recheck_qa(_view(spec, sink), None, check=_Rows())
    assert without.result == "unverifiable" and "--qa-pack" in without.reason
    write_pack(_gpqa_files(4), tmp_path / "other")
    other = qa_recheck.recheck_qa(_view(spec, sink), tmp_path / "other", check=_Rows())
    assert other.result == "unverifiable" and "not the configuration the run signed" in other.reason
    write_pack(files, tmp_path / "mine")
    unproven = qa_recheck.recheck_qa(_view(spec, sink), tmp_path / "mine", check=_Rows("unproven"))
    assert unproven.result == "unverifiable"
    failing = qa_recheck.recheck_qa(_view(spec, sink), tmp_path / "mine", check=_Rows("fail"))
    assert failing.result == "fail" and "J15 fails for trial t-1" in failing.reason
    harbor = {**spec, "set": {**spec["set"], "harness": "harbor"}}
    assert qa_recheck.recheck_qa(_view(harbor, sink), None).result == "not_applicable"


async def test_r9_rebuilds_a_judge_request_only_where_the_reply_is_exported(tmp_path):
    from chutes_sandboxes.qa import recheck as qa_recheck

    files = _hle_files()
    pack = _load(tmp_path, files)
    item = pack.item_ids[0]
    spec = _qa_spec(files, method="hle_judge", samples=1, items=[item], judge=JUDGE)

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_judge(request):
            return httpx.Response(200, json=chat_reply(_verdict("no")))
        return httpx.Response(200, json=chat_reply("Explanation: e\nAnswer: x\nConfidence: 70%"))

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler), key_scan=pack.scan)
    judge = gate.judge_gate(model=PLAIN_MODEL, max_output_tokens=8192)
    engine = qa_trials.QAEngine(
        spec=spec,
        pack=pack,
        recorder=recorder,
        runner_sandbox_id=RUNNER_SID,
        run_gate=gate,
        judge_gate=judge,
    )
    await _open_trial(recorder, "t-1", item, "hle")
    await engine.run_trial(_ctx(gate.for_trial(), "t-1", item, "hle"))
    write_pack(files, tmp_path / "mine")
    store = gate.store.bodies
    hidden = qa_recheck.recheck_qa(
        _view(spec, sink, store=store), tmp_path / "mine", check=_Rows("withheld")
    )
    # The chat request is rebuilt; the judge's is over a reply withheld by rule: counted,
    # checked on its envelope by J15 ("withheld"), and R9 passes naming it.
    assert (hidden.requests, hidden.rebuilt, hidden.withheld, hidden.unrebuilt) == (2, 1, 1, 0)
    assert hidden.result == "pass" and "1 trial(s) withheld by rule" in hidden.reason
    assert hidden.envelope_label() == "judge requests checked on their envelopes: 1"
    assert "1 judge requests withheld by rule" in hidden.reason
    replies = {
        sha: data for (kind, sha), data in gate.store.bodies.items() if kind == "model_response"
    }
    rows = _Rows()
    shown = qa_recheck.recheck_qa(_view(spec, sink, replies, store), tmp_path / "mine", check=rows)
    assert shown.requests == 2 and shown.rebuilt == 2 and shown.withheld == 0
    assert shown.envelope_label() is None
    import base64

    judge_accept = next(
        r["data"]
        for r in sink.records
        if r["op"] == "model_call" and r["data"].get("purpose") == "judge"
    )
    sha = judge_accept["request_sha256"]
    assert base64.b64decode(rows.view["bodies"][sha]) == gate.store.bodies[("model_request", sha)]


async def test_a_specs_sampling_micros_reach_the_request_as_numbers_and_r9_rebuilds_them(tmp_path):
    """Run spec v5's ``temperature_micros`` 700000 and ``top_p_micros`` 950000 (integers only in a
    signed spec) reach the model as ``temperature`` 0.7 and ``top_p`` 0.95 beside the integer
    ``seed``; the request passes the shared module's envelope rule, a request one micro off does
    not, and R9 rebuilds the exact bytes from the request's envelope and the user's pack."""
    import base64

    from chutes_sandboxes.qa import recheck as qa_recheck

    files = _gpqa_files()
    pack = _load(tmp_path, files)
    sampling = {"temperature_micros": 700000, "top_p_micros": 950000, "seed": 7}
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"], sampling=sampling)
    assert ss.canonical_sha256(spec)  # integers only: the spec hashes
    assert qa_trials.spec_problems(spec, _record()) == []
    sink, recorder = await _chain()
    gate = _gate(
        recorder,
        httpx.MockTransport(lambda r: httpx.Response(200, json=chat_reply("Answer: A"))),
        key_scan=pack.scan,
    )
    engine = qa_trials.QAEngine(
        spec=spec, pack=pack, recorder=recorder, runner_sandbox_id=RUNNER_SID, run_gate=gate
    )
    await _open_trial(recorder, "t-1", "g0", "gpqa")
    result = await engine.run_trial(_ctx(gate.for_trial(), "t-1", "g0", "gpqa"))
    assert result["class"] == "completed"
    (sent,) = [d for (k, _), d in gate.store.bodies.items() if k == "model_request"]
    request = json.loads(sent)
    assert (request["temperature"], request["top_p"], request["seed"]) == (0.7, 0.95, 7)
    assert b'"temperature":0.7,"top_p":0.95,"seed":7' in sent
    assert ss.qa_envelope_ok(request, spec)
    assert not ss.qa_envelope_ok({**request, "temperature": 0.700001}, spec)
    write_pack(files, tmp_path / "mine")
    rows = _Rows()
    found = qa_recheck.recheck_qa(
        _view(spec, sink, store=gate.store.bodies), tmp_path / "mine", check=rows
    )
    assert found.rebuilt == 1 and found.result == "pass"
    assert rows.view is not None
    assert base64.b64decode(rows.view["bodies"][hashlib.sha256(sent).hexdigest()]) == sent


async def test_a_transient_pack_route_answer_is_fetched_again(tmp_path) -> None:
    """A 503, a reset and a 429 on a pack file are fetched again after a doubling wait (2, 4, 8 s);
    five transient answers in a row end the run's pack as unavailable; a 404 ends it at once."""
    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"])
    pins = spec["set"]["qa"]
    keys = _sha(files["keys.jsonl"])
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    client = _PackClient(files, faults={keys: [503, 0, 429]})
    directory = tmp_path / "work" / qa_trials.PACK_DIR
    pack = await qa_trials.fetch_pack(client, "run-1", pins, directory, sleep=sleep)
    assert pack.header["config_id"] == "gpqa-diamond"
    assert waits == [2.0, 4.0, 8.0] and client.gets.count(keys) == 4
    waits.clear()
    with pytest.raises(qa_trials.QAPackUnavailable, match="after 5 attempts"):
        await qa_trials.fetch_pack(
            _PackClient(files, faults={keys: [502] * 5}), "run-1", pins, directory, sleep=sleep
        )
    assert waits == [2.0, 4.0, 8.0, 16.0] and not directory.exists()
    waits.clear()
    with pytest.raises(qa_trials.QAPackUnavailable):
        await qa_trials.fetch_pack(
            _PackClient(files, faults={keys: [404]}), "run-1", pins, directory, sleep=sleep
        )
    assert waits == []


async def test_r9_names_the_judge_and_needs_a_j15_row_per_trial(tmp_path) -> None:
    """R9 and the verified line name a judged run's judge ("not attested" for a plaintext judge,
    "self-judged" when it is the run's model); a run without one names none; a QA trial without a
    J15 row in the shared check's report is unverifiable."""
    from chutes_sandboxes.qa import recheck as qa_recheck

    files = _hle_files()
    pack = _load(tmp_path, files)
    item = pack.item_ids[0]
    spec = _qa_spec(files, method="hle_judge", samples=1, items=[item], judge=JUDGE)

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_judge(request):
            return httpx.Response(200, json=chat_reply(_verdict("yes")))
        return httpx.Response(200, json=chat_reply("Answer: x"))

    sink, recorder = await _chain()
    gate = _gate(recorder, httpx.MockTransport(handler), key_scan=pack.scan)
    judge = gate.judge_gate(model=PLAIN_MODEL, max_output_tokens=8192)
    engine = qa_trials.QAEngine(
        spec=spec,
        pack=pack,
        recorder=recorder,
        runner_sandbox_id=RUNNER_SID,
        run_gate=gate,
        judge_gate=judge,
    )
    await _open_trial(recorder, "t-1", item, "hle")
    await engine.run_trial(_ctx(gate.for_trial(), "t-1", item, "hle"))
    label = qa_recheck.judge_label(spec, sink.records)
    assert label == f"judge: {PLAIN_MODEL} (chutes), not attested, self-judged"
    other = copy.deepcopy(spec)
    other["qa"]["judge"].update(model="synthetic/judge", provider="openrouter")
    assert qa_recheck.judge_label(other, sink.records) == (
        "judge: synthetic/judge (openrouter), not attested"
    )
    assert qa_recheck.judge_label(other, []) == "judge: synthetic/judge (openrouter), no call made"
    without = qa_recheck.recheck_qa(_view(spec, sink), None, check=_Rows())
    assert without.judge == label and without.reason.endswith(f"graded by hle_judge; {label}")
    assert without.grading == "graded by hle_judge"
    write_pack(files, tmp_path / "mine")

    class NoRows(_Rows):
        def __call__(self, view: Any) -> dict[str, Any]:
            super().__call__(view)
            return {"crosscheck": {"rules": []}}

    rowless = qa_recheck.recheck_qa(_view(spec, sink), tmp_path / "mine", check=NoRows())
    assert rowless.result == "unverifiable" and "no J15 row for 1 trial" in rowless.reason
    code = _qa_spec(_gpqa_files(), method="mcq_letter", samples=1, items=["g0"])
    assert qa_recheck.judge_label(code, sink.records) is None


async def test_a_chutes_judge_that_is_not_a_tee_model_is_refused_before_any_trial(tmp_path):
    """A QA run's Chutes judge is a TEE model: one the run's recorded model list does not mark TEE
    stops the run ``spec_mismatch`` (``JudgeNotAttested``) before any trial."""
    files = _hle_files()
    spec = _qa_spec(files, method="hle_judge", samples=1, items=[f"{0:024d}"], judge=JUDGE)
    env, sink, sandbox_api, seen = _qa_td(tmp_path, spec, files, None)
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.manifest["stopped"] == "spec_mismatch"
    assert result.manifest["stopped_detail"] == "JudgeNotAttested"
    assert not [r for r in sink.records if r["op"] == "trial_open"]
    assert not [r for r in seen if r.method == "POST"]  # the model list only, no model call


async def test_r9_reads_the_rules_withheld_bodies_and_rebuilds_from_their_envelopes(tmp_path):
    """The export lists every request and (``replies_visible`` none) every reply it
    withholds; R9 reads the entries the shared rule holds and rebuilds each request from its
    envelope and your messages. An entry outside the rule (another kind, size or call, an extra
    key, a non-QA run) is not read; an envelope the accept does not bind, or a key order that does
    not give the signed bytes, leaves a request your pack cannot rebuild: unverifiable."""
    qa_recheck, files, spec, sink, gate = await _gpqa_run(tmp_path)
    write_pack(files, tmp_path / "mine")
    store = gate.store.bodies
    view = _view(spec, sink, store=store)
    held = qa_recheck.withheld_by_rule(view, sink.records)
    assert sorted(kind for kind, _ in held) == ["model_request"] * 2 + ["model_response"] * 2
    assert qa_recheck.withheld_by_rule({**view, "spec": {**spec, "set": {}}}, sink.records) == {}
    request, other = [e for e in view["qa_withheld"] if e["kind"] == "model_request"]
    reply = next(e for e in view["qa_withheld"] if e["kind"] == "model_response")
    outside = [
        {**request, "bytes": request["bytes"] + 1},
        {**request, "call_id": other["call_id"]},
        {**reply, "kind": "model_delivered"},
        {**request, "note": "x"},
        {**reply, "envelope": {}},
    ]
    for entry in outside:
        alone = {**view, "qa_withheld": [entry]}
        assert qa_recheck.withheld_by_rule(alone, sink.records) == {}, entry

    def with_entry(changed: dict[str, Any]) -> dict[str, Any]:
        entries = [changed if e is request else e for e in view["qa_withheld"]]
        return {**view, "qa_withheld": entries}

    unbound = with_entry({**request, "envelope": {**request["envelope"], "seed": 8}})
    found = qa_recheck.recheck_qa(unbound, tmp_path / "mine", check=_Rows())
    assert (found.rebuilt, found.unrebuilt, found.result) == (1, 1, "unverifiable")
    assert "does not rebuild to the bytes the runner signed" in found.reason
    order = list(reversed(request["key_order"]))
    reordered = qa_recheck.recheck_qa(
        with_entry({**request, "key_order": order}), tmp_path / "mine", check=_Rows()
    )
    assert (reordered.rebuilt, reordered.unrebuilt, reordered.result) == (1, 1, "unverifiable")
    whole = qa_recheck.recheck_qa(view, tmp_path / "mine", check=_Rows())
    assert (whole.rebuilt, whole.unrebuilt, whole.result) == (2, 0, "pass")


async def _qa_export(
    tmp_path: Path,
    *,
    index: bool = True,
    billing: dict[str, Any] | None = None,
    members: dict[str, bytes] | None = None,
) -> tuple[bytes, dict[str, bytes]]:
    """A synthetic QA run's export, written as the sandbox API writes one: the shared golden run
    GT-02's runner session and chain prefix (start, ``run_open``, the models call, ``run_limits``)
    re-signed under test keys for a run spec v5 QA run on ``PLAIN_MODEL``, then one GPQA-like item's
    trial as this runner's QA engine records it (two chat calls through the gate, each with its
    egress connection, the ``qa_grade`` records, ``trial_result``). The export carries no chat
    request or reply (``replies_visible`` none): ``bundle.json``'s ``qa_withheld`` lists each with
    the module's ``qa_withheld_entry``, and ``qa/index.json`` is the pack's index (unless ``index``
    is False). ``billing``: the spec's ``billing`` (client 0.6.1), if any; ``members``: further
    export members (listed in ``bundle.json``). Returns the export's bytes and the pack's files."""
    from tests.conftest import REPO_ROOT
    from tests.fakes import bundle as fake_bundle
    from tests.fakes import evidence_v3 as e3

    golden = json.loads(
        (REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden/GT-02.json").read_text()
    )["view"]
    view = copy.deepcopy(golden)
    names: dict[str, str] = {}
    e3._plain_model(view, names)  # the models answer lists PLAIN_MODEL, not a TEE model
    files = _gpqa_files()
    pack = _load(tmp_path, files)
    spec = _qa_spec(files, method="mcq_letter", samples=2, items=["g1"])
    spec["run_id"] = golden["run_id"]
    spec["runner_image"] = copy.deepcopy(golden["spec"]["runner_image"])
    if billing is not None:
        spec["billing"] = dict(billing)
    validate_run_spec(spec)
    runner_sid = golden["runner"]["sandbox_id"]

    def handler(request: httpx.Request) -> httpx.Response:
        content = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(
            200, json=chat_reply("Answer: A" if "shuffle 0" in content else "Answer: B")
        )

    sink, recorder = await _chain()
    recorder.calls = 100  # the trial's call ids follow the golden prefix's c0001
    gate = _gate(recorder, httpx.MockTransport(handler), key_scan=pack.scan)
    engine = qa_trials.QAEngine(
        spec=spec, pack=pack, recorder=recorder, runner_sandbox_id=runner_sid, run_gate=gate
    )
    await _open_trial(recorder, "t-1", "g1", "gpqa")
    claim = await engine.run_trial(_ctx(gate.for_trial(), "t-1", "g1", "gpqa"))
    await recorder.append(rec.trial_result(claim=claim))
    # The runner session v4 (isolated) of GT-02's runner, bound to the QA spec, under test keys.
    runner_vm = e3.boot("qa export runner")
    transcript = e3.ed("qa export runner transcript")
    old = golden["runner"]["session"]
    session, _ = e3.session_v4(
        "tdx",
        runner_vm,
        boundary=dict(ss.ISOLATED_BOUNDARY),
        transcript=transcript,
        template=dict(old, run_spec_sha256=ss.canonical_sha256(spec)),
    )
    names[ss.canonical_sha256(golden["spec"])] = ss.canonical_sha256(spec)
    names[ss.session_sha256(old)] = ss.session_sha256(session)
    source = [e["record"] for e in golden["runner"]["records"]]
    records = [e3._substitute(copy.deepcopy(r), names) for r in source[:12]]
    records[6]["data"].update(harness="qa", agent="direct")
    event, accept, outcome = source[12], source[22], source[25]
    connect, end = source[23], source[24]

    def put(template: dict[str, Any], op: str, stage: str, data: dict[str, Any]) -> None:
        records.append({**copy.deepcopy(template), "op": op, "stage": stage, "data": data})

    conn = 100
    for item in sink.records[1:]:  # after the sink's own run_open
        data = copy.deepcopy(item["data"])
        if item["stage"] == "event":
            put(event, item["op"], "event", data)
        elif item["stage"] == "accept":
            put(accept, item["op"], "accept", data)
            conn += 1
            put(connect, "egress_accept", "accept", {**connect["data"], "conn_id": conn})
            put(end, "egress_end", "outcome", {**end["data"], "conn_id": conn})
        else:
            put(outcome, item["op"], "outcome", data)
    # The claim's verdict binds the qa_grade records at their seqs in this chain; trial_result
    # signs that claim.
    grades = [n for n, r in enumerate(records) if r["op"] == ss.QA_GRADE_KIND]
    claim["verdict"]["binding"]["seqs"] = grades
    records[-1]["data"] = rec.trial_result(claim=claim)[2]
    digest, prev, entries = ss.session_sha256(session), ss.ZERO_SHA256, []
    for seq, record in enumerate(records):
        record.update(
            seq=seq,
            schema=ss.RECORD_SCHEMA_V4,
            prev_sha256=prev,
            session_sha256=digest,
            mono_start_ns=1_081_000_000 + seq * 1_000_000,
            mono_end_ns=1_081_000_500 + seq * 1_000_000,
            wall_time=f"2026-10-08T12:00:00.{81 + seq:03d}000Z",
        )
        if record["op"] == "open" and record["observer"] == "sandboxd":
            record["data"] = {**record["data"], "boundary": {"mode": "isolated"}}
        signature = ss.sign_record(record, transcript)
        entries.append({"record": record, "signature": signature})
        prev = ss.record_link(record, signature)
    # The bodies: the models call's carried; every chat request and reply withheld by rule.
    store = gate.store.bodies
    refs: dict[tuple[str, str], int] = {}
    for record in records:
        data = record["data"]
        if record["op"] != "model_call":
            continue
        if record["stage"] == "accept":
            refs[("model_request", data["request_sha256"])] = data["request_bytes"]
        elif data.get("response_received"):
            refs[("model_response", data["response_sha256"])] = data["response_bytes"]
    qa_calls = [r for r in sink.records[1:] if r["op"] == "model_call"]
    withheld = _withheld_entries(qa_calls, store, set())
    listed = {entry["sha256"] for entry in withheld}
    bodies = {sha: view["bodies"][sha] for (_, sha) in refs if sha not in listed}
    view.update(
        spec=spec,
        manifest=None,
        claims={"t-1": claim},
        results={},
        sandboxes={},
        tds_without_transcript=[],
        body_refs=[
            {"kind": kind, "sha256": sha, "bytes": size}
            for (kind, sha), size in sorted(refs.items())
        ],
        bodies=bodies,
        blobs={sha: size for (_, sha), size in refs.items() if sha in bodies},
        qa_withheld=withheld,
    )
    if index:
        view["qa"] = {"index": pack.index}
    view["runner"] = {
        **view["runner"],
        "session": session,
        "session_signature": e3.sign_session(session, runner_vm),
        "records": entries,
    }

    def add_index(out: dict[str, bytes]) -> None:
        if index:
            out["qa/index.json"] = files["index.json"]
        out.update(members or {})  # e.g. the owner's billing disclosure (client 0.6.1)

    data = fake_bundle.export(
        view, stated=lambda doc: doc.update(qa_withheld=withheld), edit=add_index
    )
    return data, files


async def test_r9_over_a_qa_export_through_the_shared_j15(tmp_path):
    """A QA export written as the sandbox API writes it, read by the client's reader and the real
    shared check. Its ``qa/index.json`` is the view's ``qa`` index, so J15 is ``withheld`` (not
    ``unproven``) and the evidence complete, with the bodies withheld by rule counted; without
    ``--qa-pack`` R9 is unverifiable; with your pack it rebuilds each chat request from its envelope
    and J15 passes. An export without the index leaves J15 unproven."""
    from chutes_sandboxes import evidence
    from chutes_sandboxes.qa import recheck as qa_recheck

    data, files = await _qa_export(tmp_path)
    run = evidence.verify_export(evidence.read_export(data))
    assert run.view["qa"]["index"] == json.loads(files["index.json"])
    assert run.rule("J6", "t-1") == "pass" and run.rule("J15", "t-1") == "withheld"
    assert run.report["withheld_by_rule"] == 4
    assert run.flags["trials"]["t-1"]["execution_evidence_complete"] is True
    without = qa_recheck.recheck_qa(run.view, None, records=run.records)
    assert without.result == "unverifiable" and "--qa-pack" in without.reason
    write_pack(files, tmp_path / "mine")
    found = qa_recheck.recheck_qa(run.view, tmp_path / "mine", records=run.records)
    assert found.result == "pass", found.reason
    assert (found.requests, found.rebuilt, found.unrebuilt) == (2, 2, 0)
    assert found.rules == {"t-1": "pass"}
    (tmp_path / "bare").mkdir()
    bare, _ = await _qa_export(tmp_path / "bare", index=False)
    unindexed = evidence.verify_export(evidence.read_export(bare))
    assert "qa" not in unindexed.view
    assert unindexed.rule("J15", "t-1") == "unproven"


# -------------------------------------------------------------- a judge on the other provider


class _Renewal:
    """The run's renewal channel as ``td_main`` uses it (``start``, ``renew``, ``stop``): each ask
    takes the next of ``tokens`` into the gate it was made for, as ``td_main.billing_renewal``'s
    does (the run's secrets first, then the key); a None is an ask that brought none (the route
    failed or had none); the channel itself is tests/unit/test_billing_run.py's."""

    def __init__(self, run: Any, gate: Any, tokens: list[str | None]) -> None:
        self.run, self.gate, self.tokens = run, gate, tokens
        self.asked = 0

    async def renew(self) -> int:
        self.asked += 1
        token = self.tokens.pop(0) if self.tokens else None
        if token is None:
            return 0
        td_main.register_secrets(self.run, [token])
        self.gate.set_key(token)
        return 1

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass


async def _until(condition: Any, seconds: float = 10.0) -> None:
    """Wait (real time, at most ``seconds``) until ``condition()`` holds."""
    loop = asyncio.get_running_loop()
    end = loop.time() + seconds
    while not condition():
        assert loop.time() < end, "timed out"
        await asyncio.sleep(0.005)


def _dual_td(
    tmp_path: Path,
    monkeypatch: Any,
    chat: Any,
    tokens: list[str | None],
    *,
    billing: bool = True,
    plan: dict[str, Any] | None = None,
) -> tuple:
    """A QA run on a Chutes model with an OpenRouter judge (HLE, one item, one sample) as the API
    builds it: the spec bills the user's Chutes account, the release carries the user's
    OpenRouter key (``provider`` ``openrouter``), and the Chutes token comes through the renewal
    channel (``_Renewal``)."""
    files = _hle_files()
    judge = {**JUDGE, "provider": "openrouter", "model": "synthetic/judge"}
    spec = _qa_spec(files, method="hle_judge", samples=1, items=[f"{0:024d}"], judge=judge)
    if billing:
        spec["billing"] = {"provider": "chutes", "account": ACCOUNT}
    assert ss.run_spec_v5_refusal(spec) is None and qa_trials.dual_provider(spec)
    made: list[_Renewal] = []

    def billing_renewal(env: Any, run: Any, handover: Any, api: Any, gate: Any) -> _Renewal:
        made.append(_Renewal(run, gate, tokens))
        return made[-1]

    monkeypatch.setattr(td_main, "billing_renewal", billing_renewal)
    env, sink, sandbox_api, seen = _qa_td(tmp_path, spec, files, chat)
    handover = env.sink.handover_doc
    # Shared module revision 6: the runner session's egress plan (both providers' hosts unless
    # ``plan`` is given).
    session = {**handover["session"], "egress": {"plan": plan or ss.runner_plan_for_spec(spec)}}
    env.sink.handover_doc = {
        **handover,
        "provider": "openrouter",
        "provider_key": OPENROUTER_KEY,
        "session": session,
    }
    return spec, env, sink, sandbox_api, seen, made


async def test_an_openrouter_judge_on_a_chutes_models_run_takes_the_users_openrouter_key(
    tmp_path, monkeypatch
):
    """The run's model calls go to Chutes with the user's Chutes token from the renewal channel
    (asked before the first call), the judge's to OpenRouter with the release's OpenRouter key; each
    call names its provider, each credential reaches only its own provider's Authorization header
    and none is in a record or a sandbox API body."""
    seen_keys: dict[str, set[str]] = {"llm.chutes.ai": set(), "openrouter.ai": set()}

    def chat(request: httpx.Request) -> httpx.Response:
        seen_keys[request.url.host].add(request.headers["authorization"])
        if _is_judge(request):
            return httpx.Response(200, json=chat_reply(_verdict("yes")))
        return httpx.Response(200, json=chat_reply("Explanation: e\nAnswer: x\nConfidence: 70%"))

    spec, env, sink, sandbox_api, seen, made = _dual_td(tmp_path, monkeypatch, chat, [CHUTES_TOKEN])
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.exit_code == 0 and result.manifest["stopped"] is None
    (post,) = _posted(sandbox_api, "result")
    validate_result_v2(post)
    assert post["class"] == "completed"
    assert seen_keys == {
        "llm.chutes.ai": {f"Bearer {CHUTES_TOKEN}"},
        "openrouter.ai": {f"Bearer {OPENROUTER_KEY}"},
    }
    assert [renewal.asked for renewal in made] == [1]  # the run gate's, before its first call
    accepts = [
        r["data"] for r in sink.records if r["op"] == "model_call" and r["stage"] == "accept"
    ]
    chats = [a for a in accepts if a["purpose"] == "chat"]
    judges = [a for a in accepts if a["purpose"] == "judge"]
    assert {a["provider"] for a in chats} == {"chutes"} and len(chats) == 1
    assert {a["provider"] for a in judges} == {"openrouter"} and len(judges) == 1
    for accept in accepts:
        assert ss.model_call_host_ok(accept, ss.call_provider(accept, spec)), accept
    written = ss.canonical(sink.records) + b"".join(r.content for r in sandbox_api.seen)
    for secret in (CHUTES_TOKEN, OPENROUTER_KEY):
        assert secret.encode() not in written


async def test_a_dual_run_without_its_chutes_token_stops_before_any_call(tmp_path, monkeypatch):
    """The Chutes side of a dual run has no key until the renewal channel brings the user's token:
    asked at prepare ``FIRST_TOKEN_ASKS`` times and none came, the run stops
    ``spec_mismatch`` (``ChutesCredentialUnavailable``) before any model call or trial."""
    spec, env, sink, sandbox_api, seen, made = _dual_td(tmp_path, monkeypatch, None, [])
    run = asyncio.ensure_future(td_main.run_td(env))
    await _until(lambda: bool(made) and made[0].asked == 1)
    for ask in (2, 3):
        # The wait between asks is on the run's clock (``env.clock``, as
        # prepare's other waits): nothing until that clock moves, the next ask once it has.
        await asyncio.sleep(0.1)
        assert made[0].asked == ask - 1
        env.clock.advance(td_main.FIRST_TOKEN_WAIT_SECONDS)
        await _until(lambda ask=ask: made[0].asked == ask, 1.0)
    result = await asyncio.wait_for(run, 30)
    assert result.manifest["stopped"] == "spec_mismatch"
    assert result.manifest["stopped_detail"] == "ChutesCredentialUnavailable"
    assert [renewal.asked for renewal in made] == [td_main.FIRST_TOKEN_ASKS] == [3]
    assert not seen and not [r for r in sink.records if r["op"] in ("trial_open", "model_call")]


async def test_a_dual_runs_first_token_outlasts_a_failed_ask(tmp_path, monkeypatch):
    """The renewal channel's first ask at prepare brings no token (a passing failure of the sandbox
    API's credential route); the next ask, a wait later, brings it, and the run goes on and
    completes instead of stopping ``spec_mismatch``."""

    def chat(request: httpx.Request) -> httpx.Response:
        if _is_judge(request):
            return httpx.Response(200, json=chat_reply(_verdict("yes")))
        return httpx.Response(200, json=chat_reply("Explanation: e\nAnswer: x\nConfidence: 70%"))

    spec, env, sink, sandbox_api, seen, made = _dual_td(
        tmp_path, monkeypatch, chat, [None, CHUTES_TOKEN]
    )
    run = asyncio.ensure_future(td_main.run_td(env))
    await _until(lambda: bool(made) and made[0].asked == 1)
    env.clock.advance(td_main.FIRST_TOKEN_WAIT_SECONDS)  # the run's clock moves past the wait
    result = await asyncio.wait_for(run, 60)
    assert result.exit_code == 0 and result.manifest["stopped"] is None
    assert [renewal.asked for renewal in made] == [2]
    (post,) = _posted(sandbox_api, "result")
    assert post["class"] == "completed"
    chutes_calls = [r for r in seen if r.method == "POST" and r.url.host == "llm.chutes.ai"]
    assert chutes_calls and {r.headers["authorization"] for r in chutes_calls} == {
        f"Bearer {CHUTES_TOKEN}"
    }


async def test_a_judge_on_the_other_provider_has_its_own_run_hold() -> None:
    """The run-wide hold is one per provider and key. A Retry-After hold on the OpenRouter side
    does not hold the Chutes judge's next attempt (with one shared hold, one provider's 429 could
    hold, and at a call's deadline end, the other's calls); a judge on the run's own provider still
    shares it."""
    gate = gm.ModelGate(
        provider="openrouter",
        model="synthetic/model",
        key=OPENROUTER_KEY,
        recorder=object(),  # type: ignore[arg-type]
        store=MemoryStore(),
        grant=gm.Budget(10, 100_000),
        max_output_tokens=64,
    )
    judge = gate.judge_gate(
        model="moonshotai/Kimi-K3-TEE", max_output_tokens=64, provider="chutes", key=CHUTES_TOKEN
    )
    same = gate.judge_gate(model="synthetic/judge", max_output_tokens=64)
    assert judge.hold is not gate.hold and judge.for_trial().hold is judge.hold
    assert same.hold is gate.hold and gate.for_trial().hold is gate.hold
    loop = asyncio.get_running_loop()
    gate.hold.extend(loop.time() + 0.5, "upstream 429")  # OpenRouter's Retry-After
    other, own = judge.for_trial(), same.for_trial()
    other.start_trial("t-1")
    own.start_trial("t-2")
    started = loop.time()
    await other._await_turn(other.state, loop.time() + 5.0, 1, "")
    assert loop.time() - started < 0.1
    started = loop.time()
    await own._await_turn(own.state, loop.time() + 5.0, 1, "")
    assert loop.time() - started >= 0.45


async def test_a_dual_runs_release_must_be_the_openrouter_key_with_billing(tmp_path, monkeypatch):
    """A dual spec whose handover is the Chutes key (the one-key form) or whose spec bills no
    Chutes account stops ``spec_mismatch`` ``JudgeKeyUnavailable`` before any call."""
    for case in ("chutes release", "no billing"):
        where = tmp_path / case.replace(" ", "-")
        where.mkdir()
        spec, env, sink, sandbox_api, seen, made = _dual_td(
            where, monkeypatch, None, [CHUTES_TOKEN], billing=case != "no billing"
        )
        if case == "chutes release":
            env.sink.handover_doc = {**env.sink.handover_doc, "provider": "chutes"}
        result = await asyncio.wait_for(td_main.run_td(env), 60)
        assert result.manifest["stopped"] == "spec_mismatch", case
        assert result.manifest["stopped_detail"] == "JudgeKeyUnavailable", case
        assert not seen and not [r for r in sink.records if r["op"] == "trial_open"]


async def test_a_chutes_judge_on_an_openrouter_run_has_its_own_key_cell() -> None:
    """The other direction at the gate (tests/unit/test_qa_runner_e2ee.py runs it whole): an
    OpenRouter model's gate keeps the release's key; its Chutes judge gate starts with no key, takes
    the renewed token in a key cell of its own, is not the run's grant, and its billing latch fails
    the run's later trials; every gate's scan refuses both credentials."""
    from chutes_sandboxes_runner.gate import BILLING_REFUSED

    gate = gm.ModelGate(
        provider="openrouter",
        model="synthetic/model",
        key=OPENROUTER_KEY,
        recorder=object(),  # type: ignore[arg-type]
        store=MemoryStore(),
        grant=gm.Budget(10, 100_000),
        max_output_tokens=64,
        secrets=(CREDENTIAL,),
    )
    judge = gate.judge_gate(
        model="moonshotai/Kimi-K3-TEE", max_output_tokens=8192, provider="chutes", key=""
    )
    assert (judge.provider, judge._key, judge.key_generation, judge.renewal) == (
        "chutes",
        "",
        0,
        None,
    )
    assert judge.state.run is not gate.state.run
    judge.set_key(CHUTES_TOKEN)
    trial, judge_trial = gate.for_trial(), judge.for_trial()
    assert (gate._key, trial._key) == (OPENROUTER_KEY, OPENROUTER_KEY)
    assert (judge._key, judge_trial._key, judge.key_generation) == (CHUTES_TOKEN, CHUTES_TOKEN, 1)
    for each in (gate, trial, judge, judge_trial):
        assert each._secret_in(CHUTES_TOKEN.encode()) and each._secret_in(OPENROUTER_KEY.encode())
    with pytest.raises(ValueError):
        gate.judge_gate(model="m", max_output_tokens=1, key="k")  # same provider: the run's key
    assert await gate.billing_refusal() is None
    judge_trial._billing_latch(judge_trial.state, BILLING_REFUSED, "upstream 402 after 1", 1)
    assert await gate.billing_refusal() == BILLING_REFUSED


@pytest.mark.parametrize(
    "case", ["a dual run, one provider's plan", "a one-provider run, the dual plan"]
)
async def test_a_runner_session_whose_plan_is_not_its_specs_stops_before_any_call(
    tmp_path, monkeypatch, case
):
    """Shared module revision 6: the runner holds its session's egress plan to its spec
    (``runner_plan_refusal``, the rule J8 holds offline). A dual run whose runner TD carries only
    the Chutes hosts could not reach its OpenRouter judge, and a one-provider run carrying both
    providers' hosts reaches more than it calls: either stops ``spec_mismatch`` before any call (the
    dual run with the dual plan runs: the tests above)."""
    if case.startswith("a dual run"):
        spec, env, sink, sandbox_api, seen, made = _dual_td(
            tmp_path, monkeypatch, None, [CHUTES_TOKEN], plan=ss.runner_plan("chutes")
        )
    else:
        files = _hle_files()
        spec = _qa_spec(files, method="hle_judge", samples=1, items=[f"{0:024d}"], judge=JUDGE)
        env, sink, sandbox_api, seen = _qa_td(tmp_path, spec, files, None)
        handover = env.sink.handover_doc
        session = {
            **handover["session"],
            "egress": {"plan": ss.runner_plan("chutes", "openrouter")},
        }
        env.sink.handover_doc = {**handover, "session": session}
    assert ss.runner_plan_refusal(env.sink.handover_doc["session"]["egress"]["plan"], spec)
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.manifest["stopped"] == "spec_mismatch"
    assert result.manifest["stopped_detail"] == "SpecMismatch"
    assert not seen and not [r for r in sink.records if r["op"] in ("trial_open", "model_call")]


async def _qa_rerun(tmp_path: Path) -> tuple[Any, Any, list[tuple[int, float]]]:
    """A QA run whose spec signs ``trial_rerun_rule``: one gpqa item (``mcq_letter``, 1 sample, so
    its worst case, ``QAEngine.item_seconds``, is the set's 1,800 s call deadline) whose first
    attempt fails on a provider fault (the model's reply is not JSON: not scored,
    ``provider_error``), later replies answer. The run's clock moves 5 s every 2 ms of real time;
    the run's result, its fake sandbox API and each ``trial_open``'s (attempt, run clock
    seconds)."""
    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"])
    spec["trial_rerun_rule"] = ss.TRIAL_RERUN_RULE
    spec["tasks"][0]["attempts_allowed"] = 1  # as the API signs a QA item; not read under the rule
    assert "budget" not in spec["tasks"][0]
    replies = iter([httpx.Response(200, content=b"not json")])

    def chat(request: httpx.Request) -> httpx.Response:
        return next(replies, None) or httpx.Response(200, json=chat_reply("Answer: A"))

    env, sink, sandbox_api, _seen = _qa_td(tmp_path, spec, files, chat)
    opened: list[tuple[int, float]] = []
    append = sink.append

    async def stamped(kind: str, stage: str, data: dict) -> Any:
        if kind == "trial_open":
            opened.append((data["attempt"], env.clock.mono_ns() / 1e9))
        return await append(kind, stage, data)

    sink.append = stamped  # type: ignore[method-assign]
    run = asyncio.ensure_future(td_main.run_td(env))

    async def drive() -> None:
        while not run.done():
            await asyncio.sleep(0.002)
            env.clock.advance(5.0)

    driver = asyncio.ensure_future(drive())
    try:
        result = await asyncio.wait_for(run, 60)
    finally:
        driver.cancel()
    return result, sandbox_api, opened


async def test_a_qa_item_is_re_run_inside_the_run_by_the_specs_rule(tmp_path):
    """The item's first attempt fails on a provider fault, and the item (``attempts_allowed`` 1, no
    budget of its own) is re-run as attempt 2 after the first backoff on the run's clock, with room
    for its worst case; attempt 2 completes. Both results are trial result v2."""
    from chutes_sandboxes import batch_rules as br

    result, sandbox_api, opened = await _qa_rerun(tmp_path)
    assert result.manifest["stopped"] is None
    first, second = _posted(sandbox_api, "result")
    trial = {"id": first["trial_id"], "attempt": 1, "state": "finished", "result": first}
    assert br.not_scored_cause(trial) == "provider_error"
    assert (first["attempt"], second["attempt"], second["class"]) == (1, 2, "completed")
    for post in (first, second):
        validate_result_v2(post)
    assert [attempt for attempt, _at in opened] == [1, 2]
    assert opened[1][1] - opened[0][1] >= ss.TRIAL_RERUN_BACKOFF_SECONDS[0]


async def test_no_qa_re_run_opens_without_room_for_the_items_worst_case(tmp_path, monkeypatch):
    """The run's soft deadline leaves the first backoff and less than the item's worst case
    (``QAEngine.item_seconds``, 1,800 s; a QA item has no ``budget``, so a room counted from
    ``attempt_seconds`` would be 0 and let the re-run open): the provider fault stays the item's
    final attempt."""
    worst = 1800.0  # 1 sample at the set's call_deadline_seconds (_qa_spec), no judge call
    left = ss.TRIAL_RERUN_BACKOFF_SECONDS[0] + worst - 1.0
    monkeypatch.setattr(child.Deadline, "soft_left", lambda self: left)
    result, sandbox_api, opened = await _qa_rerun(tmp_path)
    assert result.manifest["stopped"] is None
    assert [attempt for attempt, _at in opened] == [1]
    assert [post["attempt"] for post in _posted(sandbox_api, "result")] == [1]
