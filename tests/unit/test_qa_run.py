"""The hosted QA run loop (runners/chutes_sandboxes_runner/qa_run.py) against fake ports: the key
rules, the judge order and isolation, retries, failures, parallelism and the rate bucket.
Synthetic items only."""

from __future__ import annotations

import asyncio
import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from chutes_sandboxes_runner import qa_run as qr

from chutes_sandboxes.qa import graders as g
from chutes_sandboxes.qa.convert import graphwalks, healthbench, hle
from chutes_sandboxes.qa.pack import Pack, PackItem, build_pack, load_pack, write_pack

SOURCE = {"repo": "example/qa", "revision": "0" * 40, "path": "x", "sha256": "0" * 64}


VISIBLE = {"gpqa": "none", "hle": "none", "healthbench": "owner", "graphwalks": "public"}


def _pack(tmp_path: Path, items: list[PackItem], config_id: str, set_id: str = "s") -> Pack:
    files = build_pack(
        set_id=set_id,
        config_id=config_id,
        items=items,
        source=SOURCE,
        converter={"name": "t", "version": 1},
        canary="canary:t",
        replies_visible=VISIBLE.get(set_id, "none"),
    )
    write_pack(files, tmp_path / config_id)
    return load_pack(tmp_path / config_id)


def _reply(text: str | None) -> dict[str, Any]:
    return {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": text,
                    "reasoning_content": "hidden thoughts",
                }
            }
        ]
    }


class FakePort:
    def __init__(
        self,
        answer: Callable[[dict[str, Any]], str | None],
        log: list[tuple[str, str, dict[str, Any]]],
        name: str,
    ) -> None:
        self.answer = answer
        self.log = log
        self.name = name
        self.active = 0
        self.peak = 0
        self.n = 0

    async def call(self, body: dict[str, Any], *, purpose: str, trial_id: str) -> qr.CallResult:
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(0)
            self.n += 1
            self.log.append((self.name, purpose, body))
            text = self.answer(body)
            if text == "FAIL":
                raise qr.CallFailed("model_provider_error", "upstream 529 after 3")
            return qr.CallResult(_reply(text), f"{self.name}-{self.n}", "f" * 64)
        finally:
            self.active -= 1


class FakeRecorder:
    def __init__(self, log: list[tuple[str, str, dict[str, Any]]]) -> None:
        self.records: list[tuple[str, dict[str, Any]]] = []
        self.log = log

    async def append(self, kind: str, stage: str, data: dict[str, Any]) -> None:
        self.records.append((kind, data))
        self.log.append(("recorder", kind, data))


class NoWaitBucket(qr.RateBucket):
    def __init__(self) -> None:
        super().__init__(60)
        self.acquired = 0

    async def acquire(self) -> None:
        self.acquired += 1


def _gpqa_like(tmp_path: Path) -> Pack:
    items = [
        PackItem(
            f"g{i}",
            [[{"role": "user", "content": f"Synthetic MCQ {i}, shuffle {s}"}] for s in range(2)],
            {"letters": ["A", "C"]},
            per_sample=True,
        )
        for i in range(3)
    ]
    return _pack(tmp_path, items, "gpqa-diamond", "gpqa")


def test_mcq_run_grades_records_and_summarizes(tmp_path: Path) -> None:
    pack = _gpqa_like(tmp_path)
    log: list[Any] = []
    port = FakePort(
        lambda body: "Answer: A" if "shuffle 0" in body["messages"][0]["content"] else "Answer: B",
        log,
        "run",
    )
    rec = FakeRecorder(log)
    bucket = NoWaitBucket()
    cfg = qr.QARunConfig("run1", "gpqa", "gpqa-diamond", "mcq_letter", "m", "chutes", samples=2)
    runner = qr.QARunner(pack, cfg, port, rec, bucket=bucket)
    outcomes = asyncio.run(runner.run(pack.item_ids))
    assert [o.klass for o in outcomes] == ["completed"] * 3
    assert all(
        o.reward_micros == 500_000
        and o.rewards_micros["pass_at_k"] == 1_000_000
        and o.rewards_micros["pass_all_k"] == 0
        for o in outcomes
    )
    grades = [d for k, d in rec.records if k == "qa_grade"]
    assert (
        len(grades) == 6 and sorted(g["score_micros"] for g in grades) == [0] * 3 + [1_000_000] * 3
    )
    assert all("extracted" not in g and g["key_hmac"] in json.dumps(pack.index) for g in grades)
    assert all(g["messages_sha256"] in json.dumps(pack.index) for g in grades)
    assert [k for k, _ in rec.records].count("trial_open") == 3
    assert bucket.acquired == 6
    assert all(
        body["stream"] is False and body["model"] == "m"
        for _, _, body in [x for x in log if x[0] == "run"]
    )
    summary = qr.summarize("mcq_letter", outcomes)
    assert (
        summary["score_micros"] == 500_000
        and summary["pass_at_k_micros"] == 1_000_000
        and summary["failed"] == 0
    )


def test_a_key_in_the_request_latches_and_sends_nothing(tmp_path: Path) -> None:
    pack = _gpqa_like(tmp_path)
    leaky = dataclasses.replace(pack, scan=["synthetic mcq 1, shuffle 0"])
    log: list[Any] = []
    port = FakePort(lambda body: "Answer: A", log, "run")
    rec = FakeRecorder(log)
    cfg = qr.QARunConfig("run1", "gpqa", "gpqa-diamond", "mcq_letter", "m", "chutes", samples=2)
    outcome = asyncio.run(qr.QARunner(leaky, cfg, port, rec, bucket=NoWaitBucket()).run_item("g1"))
    assert outcome.klass == "failed" and outcome.detail[0]["code"] == qr.LATCH_KEY_IN_PROMPT
    assert port.n == 0
    # shared module revision 5's trial_latch form: the two nulls
    assert (
        "trial_latch",
        {
            "trial_id": outcome.trial_id,
            "reason": qr.LATCH_KEY_IN_PROMPT,
            "logical_call_id": None,
            "sandbox_id": None,
        },
    ) in rec.records


def test_a_request_must_be_the_signed_prompt(tmp_path: Path) -> None:
    pack = _gpqa_like(tmp_path)
    index = json.loads(json.dumps(pack.index))
    index["items"][0]["prompt_sha256"][0] = "0" * 64
    forged = dataclasses.replace(pack, index=index)
    cfg = qr.QARunConfig("run1", "gpqa", "gpqa-diamond", "mcq_letter", "m", "chutes", samples=1)
    log: list[Any] = []
    with pytest.raises(qr.PackError):
        asyncio.run(
            qr.QARunner(
                forged,
                cfg,
                FakePort(lambda b: "Answer: A", log, "run"),
                FakeRecorder(log),
                bucket=NoWaitBucket(),
            ).run_item("g0")
        )


def _hle_pack(tmp_path: Path) -> Pack:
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
        for i in range(4)
    ]
    out = hle.convert("hle-text", rows)
    return _pack(tmp_path, out.items, "hle-text", "hle")


def _verdict(correct: str, extracted: str = "secret answer 1") -> str:
    return json.dumps(
        {
            "extracted_final_answer": extracted,
            "reasoning": "r",
            "correct": correct,
            "confidence": 70,
            "strict": True,
        }
    )


def test_hle_judge_order_isolation_and_labels(tmp_path: Path) -> None:
    pack = _hle_pack(tmp_path)
    log: list[Any] = []
    run_port = FakePort(
        lambda body: "Explanation: e\nAnswer: secret answer 1\nConfidence: 70%", log, "run"
    )

    def judge_answer(body: dict[str, Any]) -> str:
        content = body["messages"][0]["content"]
        gold = content.split("[correct_answer]: ", 1)[1].split("\n", 1)[0]
        # this judge "extracts" the gold answer: it must never reach the records
        return _verdict("yes" if gold == "secret answer 1" else "no", extracted=gold)

    judge_port = FakePort(judge_answer, log, "judge")
    rec = FakeRecorder(log)
    bucket = NoWaitBucket()
    cfg = qr.QARunConfig(
        "r",
        "hle",
        "hle-text",
        "hle_judge",
        "eval-model",
        "chutes",
        samples=2,
        judge=qr.DEFAULT_JUDGE,
    )
    outcomes = asyncio.run(
        qr.QARunner(pack, cfg, run_port, rec, judge_port=judge_port, bucket=bucket).run(
            pack.item_ids
        )
    )
    by_item = {o.item_id: o for o in outcomes}
    assert by_item[f"{1:024d}"].reward_micros == 1_000_000
    assert by_item[f"{0:024d}"].reward_micros == 0
    # the run model never saw a key; the judge saw them, with its own model and settings
    for name, purpose, body in log:
        if name == "run":
            assert (
                purpose == "chat"
                and "secret answer" not in json.dumps(body["messages"])
                and body["model"] == "eval-model"
            )
        if name == "judge":
            assert (
                purpose == "judge"
                and body["model"] == "moonshotai/Kimi-K3-TEE"
                and body["temperature"] == 0
                and body["response_format"] == g.HLE_RESPONSE_FORMAT
            )
    # order: per item, every chat call before its first judge call
    for item in pack.item_ids:
        q = f"Synthetic HLE question {int(item)}"
        chats = [i for i, (n, _, b) in enumerate(log) if n == "run" and q in json.dumps(b)]
        judges = [
            i
            for i, (n, _, b) in enumerate(log)
            if n == "judge" and q in b["messages"][0]["content"]
        ]
        assert len(chats) == 2 and len(judges) == 2 and max(chats) < min(judges)
    # no answer text reaches the records (the judge's extraction carried each key)
    assert "secret answer" not in json.dumps([d for k, d in rec.records])
    assert bucket.acquired == 16  # 8 chat + 8 judge calls, both on the Chutes key
    assert qr.DEFAULT_JUDGE.label == "judge: moonshotai/Kimi-K3-TEE, attested"
    summary = qr.summarize("hle_judge", outcomes)
    assert summary["score_micros"] == 250_000 and "calibration_error_micros" in summary


def test_openrouter_judge_is_not_rate_limited_and_is_labelled(tmp_path: Path) -> None:
    pack = _hle_pack(tmp_path)
    log: list[Any] = []
    judge = qr.JudgeSpec("openrouter", "some/model", {"temperature": 0})
    bucket = NoWaitBucket()
    cfg = qr.QARunConfig("r", "hle", "hle-text", "hle_judge", "m", "chutes", judge=judge)
    asyncio.run(
        qr.QARunner(
            pack,
            cfg,
            FakePort(lambda b: "Answer: x", log, "run"),
            FakeRecorder(log),
            judge_port=FakePort(lambda b: _verdict("no"), log, "judge"),
            bucket=bucket,
        ).run(pack.item_ids)
    )
    assert (
        bucket.acquired == 4
        and judge.label == "judge: some/model, not attested"
        and not judge.attested
    )


def test_unparseable_judge_retries_then_fails_never_zero(tmp_path: Path) -> None:
    pack = _hle_pack(tmp_path)
    log: list[Any] = []
    judge_port = FakePort(lambda b: "I think it's right", log, "judge")
    cfg = qr.QARunConfig("r", "hle", "hle-text", "hle_judge", "m", "chutes", judge=qr.DEFAULT_JUDGE)
    out = asyncio.run(
        qr.QARunner(
            pack,
            cfg,
            FakePort(lambda b: "Answer: x", log, "run"),
            FakeRecorder(log),
            judge_port=judge_port,
            bucket=NoWaitBucket(),
        ).run_item(pack.item_ids[0])
    )
    assert (
        out.klass == "failed"
        and out.reward_micros is None
        and out.detail[0]["code"] == qr.FAIL_JUDGE_UNPARSEABLE
    )
    assert judge_port.n == 3


def test_empty_reply_is_wrong_without_a_judge_call(tmp_path: Path) -> None:
    pack = _hle_pack(tmp_path)
    log: list[Any] = []
    judge_port = FakePort(lambda b: _verdict("yes"), log, "judge")
    cfg = qr.QARunConfig("r", "hle", "hle-text", "hle_judge", "m", "chutes", judge=qr.DEFAULT_JUDGE)
    rec = FakeRecorder(log)
    out = asyncio.run(
        qr.QARunner(
            pack,
            cfg,
            FakePort(lambda b: None, log, "run"),
            rec,
            judge_port=judge_port,
            bucket=NoWaitBucket(),
        ).run_item(pack.item_ids[0])
    )
    assert out.klass == "completed" and out.reward_micros == 0 and judge_port.n == 0
    assert qr.summarize("hle_judge", [out]).get("calibration_error_micros") is None


def test_judge_before_final_is_refused() -> None:
    order = qr._ItemOrder()
    with pytest.raises(qr.CallFailed) as err:
        order.check_judge()
    assert err.value.code == qr.FAIL_ORDER
    order.final = True
    order.check_judge()


def test_healthbench_rubric_run(tmp_path: Path) -> None:
    row = {
        "id": "hb1",
        "conversation": {"messages": [{"role": "user", "content": "synthetic health question"}]},
        "rubric_items": [
            {"criterion_text": "Mentions rest", "points": 4},
            {"criterion_text": "Is alarmist", "points": -2},
        ],
        "use_case": "consult",
        "type": "good_faith",
        "difficulty": "typical",
        "physician_response": "ref",
        "canary_string": "hb",
    }
    pack = _pack(
        tmp_path,
        healthbench.convert("healthbench-professional", [row]).items,
        "healthbench-professional",
        "healthbench",
    )
    log: list[Any] = []

    def judge(body: dict[str, Any]) -> str:
        met = "Mentions rest" in body["messages"][0]["content"]
        return json.dumps({"explanation": "e", "criteria_met": met})

    cfg = qr.QARunConfig(
        "r",
        "healthbench",
        "healthbench-professional",
        "healthbench_rubric",
        "m",
        "openrouter",
        judge=qr.DEFAULT_JUDGE,
    )
    reply = "x" * 2500
    bucket = NoWaitBucket()
    out = asyncio.run(
        qr.QARunner(
            pack,
            cfg,
            FakePort(lambda b: reply, log, "run"),
            FakeRecorder(log),
            judge_port=FakePort(judge, log, "judge"),
            bucket=bucket,
        ).run_item("hb1")
    )
    assert out.rewards_micros["raw"] == 1_000_000
    assert out.rewards_micros["adjusted"] == out.reward_micros == 1_000_000 - 14_700
    assert bucket.acquired == 2  # the run model is on OpenRouter: only the two Chutes judge calls
    for name, _, body in log:
        if name == "run":
            assert "Mentions rest" not in json.dumps(body) and "Is alarmist" not in json.dumps(body)
    summary = qr.summarize("healthbench_rubric", [out])
    assert summary["score_adjusted_micros"] == 985_300 and summary["score_raw_micros"] == 1_000_000


def test_provider_failure_fails_the_item_only(tmp_path: Path) -> None:
    rows = [
        {
            "prompt": f"synthetic graph {i}",
            "answer_nodes": ["a"],
            "prompt_chars": 1,
            "problem_type": "bfs",
        }
        for i in range(3)
    ]
    pack = _pack(
        tmp_path,
        graphwalks.convert("graphwalks-le128k", rows).items,
        "graphwalks-le128k",
        "graphwalks",
    )
    log: list[Any] = []
    port = FakePort(
        lambda b: "FAIL" if "graph 1" in b["messages"][0]["content"] else "Final Answer: [a]",
        log,
        "run",
    )
    cfg = qr.QARunConfig("r", "graphwalks", "graphwalks-le128k", "graphwalks_f1", "m", "chutes")
    outcomes = asyncio.run(
        qr.QARunner(pack, cfg, port, FakeRecorder(log), bucket=NoWaitBucket()).run(pack.item_ids)
    )
    assert [o.klass for o in outcomes] == ["completed", "failed", "completed"]
    assert outcomes[1].detail[0] == {
        "source": "runner",
        "code": "model_provider_error",
        "message": "upstream 529 after 3",
    }
    summary = qr.summarize(
        "graphwalks_f1",
        outcomes,
        {i: pack.index["items"][n]["tags"] for n, i in enumerate(pack.item_ids)},
    )
    assert (
        summary["failed"] == 1
        and summary["score_micros"] == 1_000_000
        and summary["by_tag"]["problem_type"] == {"bfs": 1_000_000}
    )


def test_parallel_calls_bound(tmp_path: Path) -> None:
    rows = [
        {
            "prompt": f"synthetic graph {i}",
            "answer_nodes": ["a"],
            "prompt_chars": 1,
            "problem_type": "bfs",
        }
        for i in range(40)
    ]
    pack = _pack(
        tmp_path,
        graphwalks.convert("graphwalks-le128k", rows).items,
        "graphwalks-le128k",
        "graphwalks",
    )
    log: list[Any] = []

    class SlowPort(FakePort):
        async def call(self, body: dict[str, Any], *, purpose: str, trial_id: str) -> qr.CallResult:
            self.active += 1
            self.peak = max(self.peak, self.active)
            await asyncio.sleep(0.001)
            self.active -= 1
            return qr.CallResult(_reply("Final Answer: [a]"), "c", "f" * 64)

    port = SlowPort(lambda b: "", log, "run")
    cfg = qr.QARunConfig(
        "r", "graphwalks", "graphwalks-le128k", "graphwalks_f1", "m", "chutes", parallel_calls=5
    )
    asyncio.run(
        qr.QARunner(pack, cfg, port, FakeRecorder(log), bucket=NoWaitBucket()).run(pack.item_ids)
    )
    assert port.peak == 5


def test_rate_bucket_spaces_calls() -> None:
    now = [0.0]
    sleeps: list[float] = []

    async def sleep(s: float) -> None:
        sleeps.append(s)
        now[0] += s

    bucket = qr.RateBucket(30, clock=lambda: now[0], sleep=sleep)

    async def go() -> None:
        for _ in range(4):
            await bucket.acquire()

    asyncio.run(go())
    assert now[0] == pytest.approx(6.0)  # 30 a minute: the first at once, then one every 2 s


@pytest.mark.parametrize(
    "changes",
    [
        {"method": "other"},
        {"samples": 0},
        {"samples": 11},
        {"parallel_calls": 33},
        {"calls_per_minute": 0},
        {"judge": qr.DEFAULT_JUDGE},  # a code-graded method with a judge
        {"provider": "elsewhere"},
    ],
)
def test_config_refusals(changes: dict[str, Any]) -> None:
    base = {
        "run_id": "r",
        "set_id": "s",
        "config_id": "c",
        "method": "mcq_letter",
        "model": "m",
        "provider": "chutes",
    }
    with pytest.raises(ValueError):
        qr.QARunConfig(**{**base, **changes}).check()


def test_runner_refuses_unknown_and_repeated_items(tmp_path: Path) -> None:
    pack = _gpqa_like(tmp_path)
    cfg = qr.QARunConfig("r", "gpqa", "gpqa-diamond", "mcq_letter", "m", "chutes")
    log: list[Any] = []
    runner = qr.QARunner(
        pack,
        cfg,
        FakePort(lambda b: "Answer: A", log, "run"),
        FakeRecorder(log),
        bucket=NoWaitBucket(),
    )
    with pytest.raises(qr.PackError):
        asyncio.run(runner.run(["nope"]))
    with pytest.raises(qr.PackError):
        asyncio.run(runner.run(["g0", "g0"]))
    with pytest.raises(qr.PackError):
        qr.QARunner(
            pack,
            qr.QARunConfig("r", "gpqa", "gpqa-diamond", "mcq_letter", "m", "chutes", samples=3),
            FakePort(lambda b: "", log, "run"),
            FakeRecorder(log),
        )


def test_reply_text_never_reads_reasoning() -> None:
    assert qr.reply_text(_reply("final")) == "final"
    assert (
        qr.reply_text(
            {
                "choices": [
                    {
                        "message": {
                            "content": [{"type": "text", "text": "a"}, {"type": "x", "text": "b"}]
                        }
                    }
                ]
            }
        )
        == "a"
    )
    assert qr.reply_text({}) == "" and qr.reply_text(_reply(None)) == ""


def test_judge_in_the_templates_line_format(tmp_path: Path) -> None:
    pack = _hle_pack(tmp_path)
    log: list[Any] = []
    lines = "extracted_final_answer: x\n\nreasoning: differs\n\ncorrect: no\n\nconfidence: 30"
    cfg = qr.QARunConfig("r", "hle", "hle-text", "hle_judge", "m", "chutes", judge=qr.DEFAULT_JUDGE)
    out = asyncio.run(
        qr.QARunner(
            pack,
            cfg,
            FakePort(lambda b: "Answer: x", log, "run"),
            FakeRecorder(log),
            judge_port=FakePort(lambda b: lines, log, "judge"),
            bucket=NoWaitBucket(),
        ).run_item(pack.item_ids[0])
    )
    assert out.klass == "completed" and out.reward_micros == 0
    assert out.grades[0]["metrics"] == {"confidence": 30}


def test_scan_reads_only_the_messages(tmp_path: Path) -> None:
    """A scan string that happens to be in the model id never latches a run."""
    pack = _hle_pack(tmp_path)
    log: list[Any] = []
    cfg = qr.QARunConfig(
        "r",
        "hle",
        "hle-text",
        "hle_judge",
        "org/secret answer 2-model",
        "chutes",
        judge=qr.DEFAULT_JUDGE,
    )
    out = asyncio.run(
        qr.QARunner(
            pack,
            cfg,
            FakePort(lambda b: "Answer: y", log, "run"),
            FakeRecorder(log),
            judge_port=FakePort(lambda b: _verdict("no"), log, "judge"),
            bucket=NoWaitBucket(),
        ).run(pack.item_ids)
    )
    assert [o.klass for o in out] == ["completed"] * 4


def test_an_unexpected_error_fails_only_its_item(tmp_path: Path) -> None:
    rows = [
        {
            "prompt": f"synthetic graph {i}",
            "answer_nodes": ["a"],
            "prompt_chars": 1,
            "problem_type": "bfs",
        }
        for i in range(3)
    ]
    pack = _pack(
        tmp_path,
        graphwalks.convert("graphwalks-le128k", rows).items,
        "graphwalks-le128k",
        "graphwalks",
    )
    log: list[Any] = []

    class TimeoutPort(FakePort):
        async def call(self, body: dict[str, Any], *, purpose: str, trial_id: str) -> qr.CallResult:
            if "graph 2" in body["messages"][0]["content"]:
                raise TimeoutError
            return await super().call(body, purpose=purpose, trial_id=trial_id)

    cfg = qr.QARunConfig("r", "graphwalks", "graphwalks-le128k", "graphwalks_f1", "m", "chutes")
    port = TimeoutPort(lambda b: "Final Answer: [a]", log, "run")
    outcomes = asyncio.run(
        qr.QARunner(pack, cfg, port, FakeRecorder(log), bucket=NoWaitBucket()).run(pack.item_ids)
    )
    assert [o.klass for o in outcomes] == ["completed", "completed", "failed"]
    assert outcomes[2].detail[0]["code"] == qr.FAIL_RUNNER


def test_judge_needs_its_own_port_and_fixed_fields(tmp_path: Path) -> None:
    pack = _hle_pack(tmp_path)
    log: list[Any] = []
    port = FakePort(lambda b: "", log, "run")
    cfg = qr.QARunConfig("r", "hle", "hle-text", "hle_judge", "m", "chutes", judge=qr.DEFAULT_JUDGE)
    with pytest.raises(ValueError):
        qr.QARunner(pack, cfg, port, FakeRecorder(log), judge_port=port)
    for settings in ({"model": "other"}, {"messages": []}, {"stop": "x"}):
        bad = qr.QARunConfig(
            "r",
            "hle",
            "hle-text",
            "hle_judge",
            "m",
            "chutes",
            judge=qr.JudgeSpec("chutes", "j", settings),
        )
        with pytest.raises(ValueError):
            bad.check()
    with pytest.raises(ValueError):
        qr.QARunConfig("r", "s", "c", "mcq_letter", "m", "chutes", sampling={"tools": []}).check()


def test_replies_follow_the_sets_rule(tmp_path: Path) -> None:
    """none (GPQA-like): no reply text, for anyone; owner (HealthBench Professional): the owner's
    view only, never the public projection; public (GraphWalks): both. Grades state the rule, and
    no item text is carried."""
    log: list[Any] = []
    gpqa = _gpqa_like(tmp_path)
    cfg = qr.QARunConfig("r", "gpqa", "gpqa-diamond", "mcq_letter", "m", "chutes", samples=2)
    rec = FakeRecorder(log)
    out = asyncio.run(
        qr.QARunner(
            gpqa, cfg, FakePort(lambda b: "Answer: A", log, "run"), rec, bucket=NoWaitBucket()
        ).run_item("g0")
    )
    assert (
        out.replies is None
        and out.replies_for("owner") is None
        and out.replies_for("public") is None
    )
    assert all(d["reply_visible"] == "none" for k, d in rec.records if k == "qa_grade")

    row = {
        "id": "hb1",
        "conversation": {"messages": [{"role": "user", "content": "synthetic health question"}]},
        "rubric_items": [{"criterion_text": "Mentions rest", "points": 4}],
        "use_case": "consult",
        "type": "good_faith",
        "difficulty": "typical",
        "physician_response": "ref",
        "canary_string": "hb",
    }
    hb = _pack(
        tmp_path / "hb",
        healthbench.convert("healthbench-professional", [row]).items,
        "healthbench-professional",
        "healthbench",
    )
    cfg = qr.QARunConfig(
        "r",
        "healthbench",
        "healthbench-professional",
        "healthbench_rubric",
        "m",
        "chutes",
        judge=qr.DEFAULT_JUDGE,
    )
    rec = FakeRecorder(log)
    out = asyncio.run(
        qr.QARunner(
            hb,
            cfg,
            FakePort(lambda b: "Rest, as the question asks.", log, "run"),
            rec,
            judge_port=FakePort(lambda b: '{"criteria_met": true}', log, "judge"),
            bucket=NoWaitBucket(),
        ).run_item("hb1")
    )
    assert out.replies_visible == "owner"
    assert out.replies_for("owner") == ["Rest, as the question asks."]
    assert out.replies_for("public") is None  # the share projection never gets owner-level replies
    assert all(d["reply_visible"] == "owner" for k, d in rec.records if k == "qa_grade")
    assert "synthetic health question" not in json.dumps([out.replies, out.grades])

    rows = [
        {
            "prompt": "synthetic graph 0",
            "answer_nodes": ["a"],
            "prompt_chars": 1,
            "problem_type": "bfs",
        }
    ]
    gw = _pack(
        tmp_path / "gw",
        graphwalks.convert("graphwalks-le128k", rows).items,
        "graphwalks-le128k",
        "graphwalks",
    )
    cfg = qr.QARunConfig("r", "graphwalks", "graphwalks-le128k", "graphwalks_f1", "m", "chutes")
    rec = FakeRecorder(log)
    out = asyncio.run(
        qr.QARunner(
            gw,
            cfg,
            FakePort(lambda b: "thinking\nFinal Answer: [a]", log, "run"),
            rec,
            bucket=NoWaitBucket(),
        ).run_item(gw.item_ids[0])
    )
    assert out.replies_for("public") == out.replies_for("owner") == ["thinking\nFinal Answer: [a]"]
    assert all(d["reply_visible"] == "public" for k, d in rec.records if k == "qa_grade")
    assert "synthetic graph" not in json.dumps([out.replies, out.grades])
