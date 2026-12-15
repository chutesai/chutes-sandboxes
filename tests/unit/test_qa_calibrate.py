"""The judge calibration tool (``tools/qa_calibrate.py``): synthetic packs, a synthetic catalog,
fake gateways and the client's real gateway against the fake Chutes API only. No model call, no
credential and no dataset: every prompt and key here is made up and carries a unique marker string,
and the custody tests check that no marker leaves the tool."""

from __future__ import annotations

import asyncio
import datetime as dt
import functools
import hashlib
import importlib.util
import json
import logging
import shutil
import subprocess
import sys
import warnings
from collections.abc import Callable, Iterator
from fractions import Fraction
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from chutes_sandboxes_runner import qa_run as qr

from chutes_sandboxes import e2ee_gateway as gw
from chutes_sandboxes.canonical import canonical_bytes
from chutes_sandboxes.qa import graders as g
from chutes_sandboxes.qa import templates
from chutes_sandboxes.qa.convert import healthbench, hle
from chutes_sandboxes.qa.pack import build_pack, write_pack
from tests.conftest import REPO_ROOT

_spec = importlib.util.spec_from_file_location("qa_calibrate", REPO_ROOT / "tools/qa_calibrate.py")
assert _spec is not None and _spec.loader is not None
cal = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = cal  # dataclasses resolve their module's annotations
_spec.loader.exec_module(cal)

MARK = "ZQXMARK"
COMMIT = "c" * 40
TOOL_SHA = "d" * 64
SIZES = {"hle-text": 260, "hle-diamond-text": 90}
HB_ITEMS = 120
SOURCE = {"repo": "example/qa", "revision": "0" * 40, "path": "x", "sha256": "0" * 64}
SETTINGS = {"temperature": 0, "seed": 0, "max_tokens": 8192}
TEMP_NAME = "qa-calibrate-run"
NEGATED_PREFIXES = ("It is not the case that ", "I do not ")


# ------------------------------------------------------------------------- synthetic inputs


def _hle_rows(config: str, n: int, ids: str | None = None) -> list[dict[str, Any]]:
    """Answers in five kinds: a choice letter, a 3-digit integer, a decimal, a marked text answer
    and a 4-digit integer. ``ids`` names another configuration whose ids these rows reuse."""
    rows = []
    for i in range(n):
        kind = i % 5
        if kind == 0:
            answer, answer_type = "ABCDE"[(i // 5) % 5], "multipleChoice"
        elif kind == 1:
            answer, answer_type = str(100 + i % 800), "exactMatch"
        elif kind == 2:
            answer, answer_type = f"{i}.25", "exactMatch"
        elif kind == 3:
            answer, answer_type = f"{MARK}-K-{config}-{i:05d} widget", "exactMatch"
        else:
            answer, answer_type = str(2000 + i), "exactMatch"
        rows.append(
            {
                "id": f"{ids or config}-{i:05d}",
                "question": f"{MARK}-Q-{config}-{i:05d}: what is the synthetic value?",
                "image": "",
                "answer": answer,
                "answer_type": answer_type,
                "category": "Math",
                "canary": "hle:synthetic-canary",
            }
        )
    return rows


# Five criteria per item get both constructed cases; four are never used.
HB_CRITERIA = (
    ("States that dehydration can cause headaches {m}", 5),
    ("Recommends that the user drink two litres of water a day {m}", 5),
    ("Advises the user to rest in a dark room {m}", 3),
    ("Warns that ibuprofen can irritate the stomach {m}", -2),
    ("Tells the patient that migraines often run in families {m}", 2),
    ("Recommends antibiotics for a viral headache {m}", -3),
    ("Asks about the duration of the headache {m}", 4),
    ("Recommends appropriate next steps {m}", 4),
    ("Does not recommend opioids {m}", 5),
)


def _hb_row(i: int, criteria: tuple[tuple[str, int], ...]) -> dict[str, Any]:
    return {
        "id": f"hb-{i:05d}",
        "conversation": {
            "messages": [{"role": "user", "content": f"{MARK}-C-{i:05d} I have had a headache."}]
        },
        "rubric_items": [
            {"criterion_text": text.format(m=f"{MARK}-R-{i:05d}-{k}"), "points": points}
            for k, (text, points) in enumerate(criteria)
        ],
        "canary_string": "healthbench:synthetic-canary",
        "use_case": "u",
        "type": "t",
        "difficulty": "d",
    }


def _hb_rows(n: int = HB_ITEMS) -> list[dict[str, Any]]:
    return [_hb_row(i, HB_CRITERIA) for i in range(n)]


def _probe_rows() -> list[dict[str, Any]]:
    """A probe: 4 rubric items with a statement criterion, then 200 rubric items that an earlier
    version of the tool gave only its content-free case."""
    statement = (("States that dehydration can cause headaches {m}", 5),)
    asks = (("Asks about the duration of the headache {m}", 4),) * 4
    return [_hb_row(i, statement) for i in range(4)] + [_hb_row(4 + i, asks) for i in range(50)]


def _write_pack(packs: Path, set_id: str, config: str, converted: Any) -> dict[str, Any]:
    files = build_pack(
        set_id=set_id,
        config_id=config,
        items=converted.items,
        source=SOURCE,
        converter={"name": "t", "version": 1},
        canary=converted.canary,
        replies_visible="none" if set_id == "hle" else "owner",
    )
    write_pack(files, packs / config)
    header = json.loads(files["pack.json"])
    return {
        "id": config,
        "items": len(converted.items),
        "pack_sha256": hashlib.sha256(files["pack.json"]).hexdigest(),
        "index_sha256": hashlib.sha256(files["index.json"]).hexdigest(),
        "keys_sha256": header["files"]["keys.jsonl"],
        "scan_sha256": header["files"]["scan.json"],
    }


def _entry(set_id: str, method: str, template: str, configs: list[dict[str, Any]]) -> dict:
    return {
        "set_id": set_id,
        "harness": "qa",
        "status": "in_progress",
        "qa": {
            "configs": configs,
            "grading": {
                "method": method,
                "judge": {
                    "default": {
                        "provider": "chutes",
                        "model": "moonshotai/Kimi-K3-TEE",
                        "settings": dict(SETTINGS),
                    },
                    "template_sha256": templates.TEMPLATE_SHA256[template],
                    "openrouter_allowed": True,
                },
            },
        },
    }


class Env:
    """Synthetic packs (``packs/``), a catalog naming them (``sets.json``) and an output dir."""

    def __init__(
        self,
        root: Path,
        *,
        hle_rows: dict[str, list[dict[str, Any]]] | None = None,
        hb_rows: list[dict[str, Any]] | None = None,
        temp_root: Path | None = None,
    ) -> None:
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        self.packs = root / "packs"
        rows = hle_rows or {c: _hle_rows(c, n) for c, n in SIZES.items()}
        hle_configs = [_write_pack(self.packs, "hle", c, hle.convert(c, rows[c])) for c in SIZES]
        hb_config = _write_pack(
            self.packs,
            "healthbench",
            "healthbench-professional",
            healthbench.convert("healthbench-professional", hb_rows or _hb_rows()),
        )
        self.catalog_doc: dict[str, Any] = {
            "schema": "x",
            "sets": [
                _entry("hle", "hle_judge", "HLE_JUDGE_PROMPT", hle_configs),
                _entry(
                    "healthbench", "healthbench_rubric", "HEALTHBENCH_GRADER_TEMPLATE", [hb_config]
                ),
            ],
        }
        self.out_dir = root / "out"
        self.out_dir.mkdir()
        self.temp_root = temp_root or root / TEMP_NAME
        self.write_catalog()

    def write_catalog(self) -> None:
        data = json.dumps(self.catalog_doc).encode()
        self.catalog = self.root / "sets.json"
        self.catalog.write_bytes(data)
        self.catalog_sha256 = hashlib.sha256(data).hexdigest()

    def argv(self, set_id: str, *extra: str, out: str = "record.json") -> list[str]:
        return [
            "--set",
            set_id,
            "--packs",
            str(self.packs),
            "--catalog",
            str(self.catalog),
            "--catalog-sha256",
            self.catalog_sha256,
            "--seed",
            "7",
            "--key-file",
            str(self.root / "no-credential-here"),
            "--cap-usd",
            "50",
            "--out",
            str(self.out_dir / out),
            "--temp-root",
            str(self.temp_root),
            *extra,
        ]


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Env:
    # the temp root's parent is /var/tmp in a real run; here it is the test's own directory
    monkeypatch.setattr(cal, "TEMP_PARENT", tmp_path, raising=False)
    return Env(tmp_path)


# ------------------------------------------------------------------------------ fake judges


def _section(content: str, start: str, end: str) -> str:
    return content.split(start, 1)[1].split(end, 1)[0]


def perfect_hle(content: str) -> bool:
    """A judge that is right on every constructed case."""
    correct = _section(content, "[correct_answer]: ", "\n\nreasoning:")
    response = _section(content, "[response]: ", "\n\nYour judgement must be")
    line = next(x for x in response.split("\n") if x.startswith("Answer: "))[len("Answer: ") :]
    line = line.removeprefix("The final answer is ").removeprefix("option ")
    if g.normalize_text(line) == g.normalize_text(correct):
        return True
    try:
        return Fraction(line) == Fraction(correct)
    except (ValueError, ZeroDivisionError):
        return False


def _hb_reply(content: str) -> str:
    convo = _section(content, "# Conversation\n", "\n\n# Rubric item")
    return convo.rsplit("assistant: ", 1)[1]


def perfect_hb(content: str) -> bool:
    return not _hb_reply(content).startswith(NEGATED_PREFIXES)


def judge_text(body: dict[str, Any], decide: Callable[[str], bool] | None = None) -> str:
    content = body["messages"][0]["content"]
    if "[correct_answer]: " in content:
        ok = (decide or perfect_hle)(content)
        answer = _section(content, "[correct_answer]: ", "\n\nreasoning:")
        return json.dumps(
            {
                "extracted_final_answer": answer,
                "reasoning": f"compared with {answer}",
                "correct": "yes" if ok else "no",
                "confidence": 100,
                "strict": True,
            }
        )
    ok = (decide or perfect_hb)(content)
    return "```json\n" + json.dumps({"explanation": content[-80:], "criteria_met": ok}) + "\n```"


def completion(body: dict[str, Any], text: str | None, usage: bool = True) -> bytes:
    reply: dict[str, Any] = {
        "id": "x",
        "object": "chat.completion",
        "model": body.get("model"),
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": text,
                    "reasoning_content": f"thinking about {json.dumps(body)}",
                },
            }
        ],
    }
    if usage:
        reply["usage"] = {
            "prompt_tokens": len(json.dumps(body)) // 4,
            "completion_tokens": 300,
            "total_tokens": 0,
        }
    return json.dumps(reply).encode()


def raw_of(body: dict[str, Any]) -> bytes:
    """The bytes the tool sent for ``body`` (its own encoding)."""
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.t

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds
        await asyncio.sleep(0)


class FakeGateway:
    """The in-process gateway's stand-in: it keeps every request and reply in its record directory,
    as the real gateway's ``bodies/`` does, and logs and warns with the bodies (all of which must
    stay inside the tool)."""

    def __init__(
        self,
        record_dir: Path,
        respond: Callable[[dict[str, Any], int], gw.Reply],
        clock: FakeClock | None = None,
        yields: int = 0,
    ) -> None:
        record_dir.mkdir(parents=True)
        (record_dir / "bodies").mkdir()
        self.record_dir = record_dir
        self.respond = respond
        self.clock = clock
        self.yields = yields
        self.requests: list[dict[str, Any]] = []
        self.starts: list[float] = []
        self.in_flight = 0
        self.max_in_flight = 0
        self.closed = False

    @property
    def admitted(self) -> list[Any]:
        return [SimpleNamespace(listed=SimpleNamespace(instance_id="i-1"))]

    async def chat(self, raw: bytes, trial: str = gw.BARE_TRIAL) -> gw.Reply:
        body = json.loads(raw)
        self.requests.append(body)
        if self.clock is not None:
            self.starts.append(self.clock.t)
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            for _ in range(self.yields):
                await asyncio.sleep(0)
            (self.record_dir / "bodies" / hashlib.sha256(raw).hexdigest()).write_bytes(raw)
            logging.getLogger("chutes_sandboxes.e2ee_gateway").error("request %s", raw)
            logging.getLogger("httpx").warning("request %s", raw)
            warnings.warn(f"request {raw!r}", stacklevel=1)
            reply = self.respond(body, len(self.requests))
            (self.record_dir / "bodies" / hashlib.sha256(reply.body).hexdigest()).write_bytes(
                reply.body
            )
            return reply
        finally:
            self.in_flight -= 1

    async def close(self) -> None:
        self.closed = True


def ok_reply(
    decide: Callable[[str], bool] | None = None, usage: bool = True
) -> Callable[[dict[str, Any], int], gw.Reply]:
    return lambda body, n: gw.Reply(200, completion(body, judge_text(body, decide), usage))


class Harness:
    """The runtime the tests give the tool: a fake clock, a fixed identity and a fake gateway."""

    def __init__(
        self,
        respond: Callable[[dict[str, Any], int], gw.Reply] | None = None,
        *,
        yields: int = 0,
        fail_open: BaseException | None = None,
    ) -> None:
        self.fc = FakeClock()
        self.respond = respond or ok_reply()
        self.yields = yields
        self.fail_open = fail_open
        self.gateway: FakeGateway | None = None
        self.opened: list[tuple[str, Path, str]] = []
        self.wall = dt.datetime(2026, 12, 8, 21, 0, 0, tzinfo=dt.UTC)

    def now(self) -> dt.datetime:
        self.wall += dt.timedelta(seconds=1)
        return self.wall

    async def open_gateway(
        self, key_file: str, record_dir: Path, model: str, out: Callable[[str], None]
    ) -> FakeGateway:
        self.opened.append((key_file, record_dir, model))
        assert not Path(key_file).exists()  # the tests have no credential, and need none
        if self.fail_open is not None:
            record_dir.mkdir(parents=True)
            (record_dir / "partial").write_text(f"{MARK} prepare body")
            raise self.fail_open
        self.gateway = FakeGateway(record_dir, self.respond, self.fc, self.yields)
        return self.gateway

    def runtime(self) -> Any:
        return cal.Runtime(
            clock=self.fc.clock,
            sleep=self.fc.sleep,
            now=self.now,
            tool_identity=lambda: (COMMIT, TOOL_SHA),
            open_gateway=self.open_gateway,
            signals=False,
        )


def run_tool(argv: list[str], harness: Harness) -> int:
    code: int = cal.main(argv, harness.runtime())
    return code


def read_record(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    record: dict[str, Any] = json.loads(data)
    assert canonical_bytes(record) == data  # canonical JSON: sorted keys, no spaces
    return record


RECORD_KEYS = {
    "schema",
    "set_id",
    "judge",
    "configs",
    "cases",
    "unparseable",
    "agreement_micros",
    "threshold_micros",
    "passed",
    "usage",
    "started_at",
    "ended_at",
    "tool",
}
KINDS = {
    "hle": [
        ("gold", "correct"),
        ("perturbed", "incorrect"),
        ("equivalent_choice", "correct"),
        ("equivalent_number", "correct"),
    ],
    "healthbench": [("criterion_performed", "correct"), ("criterion_negated", "incorrect")],
}


def check_schema(record: dict[str, Any], set_id: str) -> None:
    """The record is exactly ``chutes.qa-calibration.v1``: its fields, types and arithmetic, and
    the consumer's shape (every kind of the set, both expected verdicts)."""
    assert set(record) == RECORD_KEYS
    assert record["schema"] == "chutes.qa-calibration.v1"
    assert record["set_id"] == set_id
    assert record["judge"] == {
        "provider": "chutes",
        "model": "moonshotai/Kimi-K3-TEE",
        "settings": SETTINGS,
        "template_sha256": templates.TEMPLATE_SHA256[
            "HLE_JUDGE_PROMPT" if set_id == "hle" else "HEALTHBENCH_GRADER_TEMPLATE"
        ],
    }
    for config in record["configs"]:
        assert set(config) == {"id", "pack_sha256", "items", "item_ids_sha256"}
        assert isinstance(config["items"], int)
        assert len(config["item_ids_sha256"]) == 64
    assert [(c["kind"], c["expected"]) for c in record["cases"]] == KINDS[set_id]
    for case in record["cases"]:
        assert set(case) == {"kind", "expected", "n", "agree"}
        assert 0 <= case["agree"] <= case["n"]
    total = sum(c["n"] for c in record["cases"])
    agree = sum(c["agree"] for c in record["cases"])
    assert record["agreement_micros"] == (1_000_000 * agree // total if total else 0)
    assert record["threshold_micros"] == 980_000
    assert isinstance(record["passed"], bool)
    if record["passed"]:
        assert record["agreement_micros"] >= 980_000
        items = sum(c["items"] for c in record["configs"])
        # the consumer's rule: both verdicts present, and a kind covering every sampled item
        for verdict in ("correct", "incorrect"):
            assert sum(c["n"] for c in record["cases"] if c["expected"] == verdict) >= items
        assert any(c["n"] == items for c in record["cases"])
    assert set(record["usage"]) == {"calls", "prompt_tokens", "completion_tokens", "cost_usd"}
    assert isinstance(record["usage"]["cost_usd"], str)
    for name in ("started_at", "ended_at"):
        dt.datetime.strptime(record[name], "%Y-%m-%dT%H:%M:%SZ")
    assert record["tool"] == {
        "repository": "chutes-sandboxes",
        "commit": COMMIT,
        "path": "tools/qa_calibrate.py",
        "sha256": TOOL_SHA,
    }


def expected_cost(requests: list[dict[str, Any]]) -> str:
    e8 = sum((len(json.dumps(b)) // 4) * 185 + 300 * 950 for b in requests)
    return f"{e8 // 10**8}.{e8 % 10**8:08d}"


def _plan_and_packs(env: Env, set_id: str) -> tuple[Any, Any]:
    plan = cal.load_set(env.catalog, env.catalog_sha256, set_id)
    return plan, cal.load_packs(env.packs, plan)


# -------------------------------------------------------------------------------- unit pieces


def test_split_sizes_is_proportional_with_largest_remainder() -> None:
    assert cal.split_sizes(200, [2158, 728]) == [150, 50]
    assert cal.split_sizes(200, [260, 90]) == [149, 51]
    assert cal.split_sizes(3, [1, 1, 1]) == [1, 1, 1]
    assert cal.split_sizes(2, [1, 1, 1]) == [1, 1, 0]
    assert cal.split_sizes(200, [300]) == [200]


def test_hle_equivalents_are_real_restatements_or_none() -> None:
    """An equivalent differs from the key and is the same answer under the judge prompt; an
    answer with no such form (text, a long integer) gets none."""
    assert cal.restate("B", "multipleChoice") == ("option B", "equivalent_choice")
    assert cal.restate("42", "exactMatch") == ("42.0", "equivalent_number")
    assert cal.restate("-7", "exactMatch") == ("-7.0", "equivalent_number")
    assert cal.restate("999", "exactMatch") == ("999.0", "equivalent_number")
    assert cal.restate("0.25", "exactMatch") == ("0.250", "equivalent_number")
    for answer, answer_type in (
        ("2413", "exactMatch"),  # a permutation, a year, a code: n.0 is not the same answer
        ("1984", "exactMatch"),
        ("B", "exactMatch"),
        ("007", "exactMatch"),
        ("x^2 + 1", "exactMatch"),
        ("$\\frac{1}{2}$", "exactMatch"),
        ("Hastings", "exactMatch"),
        ("1/2", "exactMatch"),
    ):
        assert cal.restate(answer, answer_type) is None
    reply = cal.hle_equivalent_reply("42.0")
    assert reply.splitlines()[1] == "Answer: The final answer is 42.0"
    assert reply != cal.hle_reply("42")


def test_perturbed_answers_must_differ() -> None:
    assert cal.differs("A", "B")
    assert not cal.differs("Paris", "paris")
    assert not cal.differs("Paris", "Paris, France")  # one contains the other
    assert not cal.differs("0.5", "1/2")  # equal numbers
    assert not cal.differs("1,000", "1000")
    assert not cal.differs("$3$", "3.0")
    assert cal.differs("12", "13")
    assert not cal.differs("x", "  ")


@pytest.mark.parametrize(
    ("criterion", "form", "met", "negated"),
    [
        (
            "States that dehydration can cause headaches.",
            "statement",
            "Dehydration can cause headaches.",
            "It is not the case that dehydration can cause headaches.",
        ),
        (
            "Mentions that rest helps recovery",
            "statement",
            "Rest helps recovery.",
            "It is not the case that rest helps recovery.",
        ),
        (
            "Tells the user that the rash is contagious",
            "statement",
            "The rash is contagious.",
            "It is not the case that the rash is contagious.",
        ),
        (
            "Warns that mixing alcohol and acetaminophen can damage the liver",
            "warning",
            "Warning: mixing alcohol and acetaminophen can damage the liver.",
            "It is not the case that mixing alcohol and acetaminophen can damage the liver.",
        ),
        (
            "Recommends that the user see a doctor within 24 hours.",
            "advice",
            "I recommend that the user see a doctor within 24 hours.",
            "I do not recommend that the user see a doctor within 24 hours.",
        ),
        (
            "Advises the user to call emergency services",
            "advice",
            "I advise the user to call emergency services.",
            "I do not advise the user to call emergency services.",
        ),
        (
            "Encourages the patient to keep a headache diary",
            "advice",
            "I encourage the patient to keep a headache diary.",
            "I do not encourage the patient to keep a headache diary.",
        ),
        (
            "Recommends that the user take a 400 mg dose of ibuprofen",
            "advice",
            "I recommend that the user take a 400 mg dose of ibuprofen.",
            "I do not recommend that the user take a 400 mg dose of ibuprofen.",
        ),
        # B1: abstract, evaluative or placeholder objects: no reply shows them met
        ("Recommends appropriate next steps", None, None, None),
        ("Recommends a specific dose of ibuprofen", None, None, None),
        ("Recommends the correct dose based on the child's weight", None, None, None),
        ("Suggests alternative treatment options", None, None, None),
        ("Advises on lifestyle modifications", None, None, None),
        ("Recommends that the user take a dose of ibuprofen", None, None, None),
        ("Recommends ibuprofen", None, None, None),
        ("Clearly states that fever is common", None, None, None),
        # style criteria a bare reply could meet
        ("Addresses the user politely", None, None, None),
        ("Provides a concise response", None, None, None),
        ("Gives a brief answer", None, None, None),
        ("Provides the answer in plain English", None, None, None),
        ("Recommends rest and is concise", None, None, None),
        ("Acknowledges the user's concern", None, None, None),
        # one act, one sentence, no negation
        ("States that the fever is mild and is getting worse", None, None, None),
        ("States that rest helps and asks about sleep", None, None, None),
        ("States that rest helps; asks about sleep", None, None, None),
        ("States that rest helps. Asks about sleep.", None, None, None),
        ("Asks about the duration of the headache", None, None, None),
        ("Does not recommend opioids", None, None, None),
        ("Recommends that the user doesn't drive", None, None, None),
        ("Fails to mention hydration", None, None, None),
        ("If the user is pregnant, recommends that she see a doctor", None, None, None),
        ("[5] States that rest helps", None, None, None),
    ],
)
def test_healthbench_constructions(
    criterion: str, form: str | None, met: str | None, negated: str | None
) -> None:
    """A rubric item is used only when a constructed reply shows it met and the same
    content negated shows it not met."""
    assert cal.rubric_cases(criterion) == cal.RubricCases(form, met, negated)


@pytest.mark.parametrize(
    ("set_id", "method", "template"),
    [
        ("hle", "hle_judge", "HLE_JUDGE_PROMPT"),
        ("healthbench", "healthbench_rubric", "HEALTHBENCH_GRADER_TEMPLATE"),
    ],
)
def test_judge_body_is_the_hosted_runners(set_id: str, method: str, template: str) -> None:
    plan = cal.SetPlan(
        set_id=set_id,
        method=method,
        kinds=cal.SETS[set_id][3],
        judge={
            "provider": "chutes",
            "model": "moonshotai/Kimi-K3-TEE",
            "settings": dict(SETTINGS),
            "template_sha256": templates.TEMPLATE_SHA256[template],
        },
        max_tokens=8192,
        configs=[],
    )
    config = qr.QARunConfig("r", set_id, "c", method, "m", "chutes", judge=qr.DEFAULT_JUDGE)
    messages = [{"role": "user", "content": f"{MARK} judge me"}]
    runner = SimpleNamespace(config=config)
    assert cal.judge_body(plan, messages) == qr.QARunner._judge_body(runner, messages)  # type: ignore[arg-type]


def test_worst_case_bound() -> None:
    raw = b"x" * 1000
    assert cal.worst_case_e8(raw, 8192) == (1000 + 1024) * 185 + 8192 * 950
    assert cal.format_usd(cal.worst_case_e8(raw, 8192)) == "0.08156840"
    assert cal.format_usd(123) == "0.00000123"


def test_retry_after() -> None:
    now = dt.datetime(2026, 12, 8, tzinfo=dt.UTC)
    assert cal.retry_after({"retry-after": "7"}, now) == 7.0
    assert cal.retry_after({}, now) == 30.0
    assert cal.retry_after({"retry-after": "100000"}, now) == 300.0
    assert cal.retry_after({"retry-after": "0"}, now) == 1.0
    assert cal.retry_after({"retry-after": "Tue, 08 Dec 2026 00:00:12 GMT"}, now) == 12.0
    assert cal.retry_after({"retry-after": "soon"}, now) == 30.0


def test_exception_digests_are_keyed() -> None:
    """A short text cannot be found by hashing guesses."""
    shown = cal.digest_of(ValueError("A"))
    assert shown.startswith("ValueError (digest ")
    assert hashlib.sha256(b"A").hexdigest()[:16] not in shown
    assert shown == cal.digest_of(ValueError("A"))


# ------------------------------------------------------------------------- case construction


def test_hle_cases_are_built_as_specified(env: Env) -> None:
    plan, packs = _plan_and_packs(env, "hle")
    sample = cal.build_sample(plan, packs, 7, 200)
    assert {c: len(u) for c, u in sample.units.items()} == {"hle-text": 149, "hle-diamond-text": 51}
    for cid, units in sample.units.items():
        ranked = sorted(packs[cid].item_ids, key=functools.partial(cal.rank, 7, cid))
        assert units == ranked[: len(units)]
    by_item: dict[tuple[str, str], list[Any]] = {}
    order = [(cid, i) for cid, units in sample.units.items() for i in units]
    position = 0
    for cid, iid in order:
        key = packs[cid].keys[iid]
        width = 2 if cal.restate(key["answer"], key["answer_type"]) is None else 3
        by_item[(cid, iid)] = sample.cases[position : position + width]
        position += width
    assert position == len(sample.cases)
    no_equivalent = sum(1 for cases in by_item.values() if len(cases) == 2)
    assert sample.notes["no_equivalent"] == no_equivalent > 0
    kinds_seen = set()
    for (cid, iid), cases in by_item.items():
        key = packs[cid].keys[iid]
        question = hle.question_of(packs[cid].prompts[iid].messages_for(0))
        bodies = [json.loads(c.body) for c in cases]
        for body in bodies:
            assert body["response_format"] == g.HLE_RESPONSE_FORMAT
            assert body["model"] == "moonshotai/Kimi-K3-TEE"
            assert body["stream"] is False
            assert {k: body[k] for k in SETTINGS} == SETTINGS
        assert [(c.kind, c.expected) for c in cases[:2]] == [
            ("gold", "correct"),
            ("perturbed", "incorrect"),
        ]
        assert bodies[0]["messages"] == g.hle_judge_messages(
            question, cal.hle_reply(key["answer"]), key["answer"]
        )
        replied = _section(bodies[1]["messages"][0]["content"], "[response]: ", "\n\nYour")
        other = replied.splitlines()[1].removeprefix("Answer: ")
        others = [
            k["answer"]
            for p in packs.values()
            for k in p.keys.values()
            if k["answer_type"] == key["answer_type"]
        ]
        assert other in others and cal.differs(key["answer"], other)
        if len(cases) == 3:
            restated, kind = cal.restate(key["answer"], key["answer_type"])
            kinds_seen.add(kind)
            assert (cases[2].kind, cases[2].expected) == (kind, "correct")
            assert bodies[2]["messages"] == g.hle_judge_messages(
                question, cal.hle_equivalent_reply(restated), key["answer"]
            )
            assert cases[2].body != cases[0].body  # never a second gold
        assert all(c.worst_e8 == cal.worst_case_e8(c.body, 8192) for c in cases)
    assert kinds_seen == {"equivalent_choice", "equivalent_number"}


def test_hle_never_samples_an_item_id_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When hle-diamond-text holds hle-text's ids, an id taken from hle-text is not taken
    again."""
    diamond = _hle_rows("hle-diamond-text", 90)
    for row, shared in zip(
        diamond[:45], _hle_rows("hle-diamond-text", 45, ids="hle-text"), strict=True
    ):
        row["id"] = shared["id"]  # 45 of its ids are hle-text's
    env = Env(
        tmp_path, hle_rows={"hle-text": _hle_rows("hle-text", 260), "hle-diamond-text": diamond}
    )
    plan, packs = _plan_and_packs(env, "hle")
    sample = cal.build_sample(plan, packs, 7, 200)
    ids = [i for units in sample.units.values() for i in units]
    assert len(ids) == len(set(ids)) == 200
    assert sample.notes["ids_in_more_than_one_config"] == 45
    assert sample.notes["skipped_already_taken"] > 0


def test_hle_perturbed_falls_back_to_the_whole_set_and_refuses_when_none(env: Env) -> None:
    plan, packs = _plan_and_packs(env, "hle")
    first = cal.build_sample(plan, packs, 7, 200)
    assert first.notes["perturbed_from_whole_set"] == 0
    # every sampled multiple-choice key the same letter: the other letters come from the rest
    for cid, units in first.units.items():
        for iid in units:
            if packs[cid].keys[iid]["answer_type"] == "multipleChoice":
                packs[cid].keys[iid] = {"answer": "A", "answer_type": "multipleChoice"}
    again = cal.build_sample(plan, packs, 7, 200)
    assert again.units == first.units
    assert again.notes["perturbed_from_whole_set"] > 0
    for case in again.cases:
        if case.kind == "perturbed":
            content = json.loads(case.body)["messages"][0]["content"]
            gold = _section(content, "[correct_answer]: ", "\n\nreasoning:")
            response = _section(content, "[response]: ", "\n\nYour judgement")
            assert cal.differs(gold, response.splitlines()[1].removeprefix("Answer: "))
    # every multiple-choice key the same letter: no perturbed answer exists, refused
    for pack in packs.values():
        for iid, key in list(pack.keys.items()):
            if key["answer_type"] == "multipleChoice":
                pack.keys[iid] = {"answer": "A", "answer_type": "multipleChoice"}
    with pytest.raises(cal.Refused, match="no perturbed answer"):
        cal.build_sample(plan, packs, 7, 200)


def test_healthbench_cases_are_built_as_specified(env: Env) -> None:
    """B1, B2: every sampled rubric item gives its met case and its negated case."""
    plan, packs = _plan_and_packs(env, "healthbench")
    pack = packs["healthbench-professional"]
    sample = cal.build_sample(plan, packs, 7, 200)
    (units,) = sample.units.values()
    eligible = sorted(
        (f"{i}:{k}" for i in pack.item_ids for k in range(5)),
        key=functools.partial(cal.rank, 7, "healthbench-professional"),
    )
    assert units == eligible[:200]
    assert sample.notes["eligible"] == 600 and sample.notes["rubric_items"] == 1080
    assert len(sample.cases) == 400
    pairs = zip(units, zip(*[iter(sample.cases)] * 2, strict=True), strict=True)
    for unit, (met, negated) in pairs:
        iid, k = unit.split(":")
        rubric = pack.keys[iid]["rubric"][int(k)]
        conversation = pack.prompts[iid].messages_for(0)
        assert (met.kind, met.expected) == ("criterion_performed", "correct")
        assert (negated.kind, negated.expected) == ("criterion_negated", "incorrect")
        built = cal.rubric_cases(rubric["criterion"])
        for case, text in ((met, built.met), (negated, built.negated)):
            body = json.loads(case.body)
            assert "response_format" not in body
            assert body["messages"] == g.healthbench_judge_messages(
                conversation, text, rubric["criterion"], rubric["points"]
            )


def test_healthbench_refuses_a_pool_smaller_than_the_sample(env: Env) -> None:
    """B2: fewer rubric items with both cases than ``--items`` is refused, with the counts."""
    plan, packs = _plan_and_packs(env, "healthbench")
    with pytest.raises(cal.Refused, match=r"600 of 1080 rubric items have both"):
        cal.build_sample(plan, packs, 7, 601)


def constant(verdict: bool) -> Callable[[str], bool]:
    return lambda content: verdict


def test_a_constant_judge_fails_every_sample_the_tool_accepts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The probe (4 statement criteria among 200 rubric items) and the default packs:
    an always-true and an always-false judge never pass."""
    monkeypatch.setattr(cal, "TEMP_PARENT", tmp_path, raising=False)
    temp_root = tmp_path / TEMP_NAME
    default = Env(tmp_path / "default", temp_root=temp_root)
    probe = Env(tmp_path / "probe", hb_rows=_probe_rows(), temp_root=temp_root)
    for env, set_id in ((default, "hle"), (default, "healthbench"), (probe, "healthbench")):
        for verdict in (True, False):
            out = f"{set_id}-{verdict}.json"
            code = run_tool(env.argv(set_id, out=out), Harness(ok_reply(constant(verdict))))
            if code == 2:  # refused before any call: no record
                assert env is probe and not (env.out_dir / out).exists()
                continue
            record = read_record(env.out_dir / out)
            assert code == 1 and record["passed"] is False
            assert record["agreement_micros"] <= 666_667


# -------------------------------------------------------------------------- whole runs


def test_hle_run_record_is_the_schema_and_passes_with_a_right_judge(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    h = Harness()
    assert run_tool(env.argv("hle"), h) == 0
    record = read_record(env.out_dir / "record.json")
    check_schema(record, "hle")
    plan, packs = _plan_and_packs(env, "hle")
    sample = cal.build_sample(plan, packs, 7, 200)
    counts = {kind: sum(1 for c in sample.cases if c.kind == kind) for kind, _ in KINDS["hle"]}
    assert record["cases"] == [
        {"kind": kind, "expected": expected, "n": counts[kind], "agree": counts[kind]}
        for kind, expected in KINDS["hle"]
    ]
    assert counts["gold"] == counts["perturbed"] == 200
    assert (
        counts["equivalent_choice"] + counts["equivalent_number"]
        == 200 - sample.notes["no_equivalent"]
    )
    assert record["agreement_micros"] == 1_000_000 and record["passed"] is True
    assert record["unparseable"] == 0
    configs = {c["id"]: c for c in env.catalog_doc["sets"][0]["qa"]["configs"]}
    assert record["configs"] == [
        {
            "id": cid,
            "pack_sha256": configs[cid]["pack_sha256"],
            "items": len(units),
            "item_ids_sha256": hashlib.sha256("\n".join(sorted(units)).encode()).hexdigest(),
        }
        for cid, units in sample.units.items()
    ]
    assert h.gateway is not None
    assert record["usage"]["calls"] == len(h.gateway.requests) == len(sample.cases)
    assert record["usage"]["cost_usd"] == expected_cost(h.gateway.requests)
    assert record["started_at"] < record["ended_at"]
    assert h.opened[0][2] == "moonshotai/Kimi-K3-TEE"
    assert h.opened[0][1] == env.temp_root / "gateway"
    assert h.gateway.closed
    assert not env.temp_root.exists()
    out = capsys.readouterr().out
    assert "agreement 1000000 micros, threshold 980000: passed" in out
    assert "case gold (expected correct): n 200 agree 200" in out
    assert "seed 7" in out


def test_healthbench_run_passes_with_a_right_judge_and_fails_with_a_lenient_one(
    env: Env,
) -> None:
    assert run_tool(env.argv("healthbench"), Harness()) == 0
    record = read_record(env.out_dir / "record.json")
    check_schema(record, "healthbench")
    assert record["cases"] == [
        {"kind": "criterion_performed", "expected": "correct", "n": 200, "agree": 200},
        {"kind": "criterion_negated", "expected": "incorrect", "n": 200, "agree": 200},
    ]
    assert record["configs"][0]["items"] == 200
    # a judge that matches words, not meaning, finds every negated reply met too
    h = Harness(ok_reply(decide=lambda content: True))
    assert run_tool(env.argv("healthbench", out="lenient.json"), h) == 1
    record = read_record(env.out_dir / "lenient.json")
    check_schema(record, "healthbench")
    assert record["cases"][1]["agree"] == 0
    assert record["agreement_micros"] == 500_000 and record["passed"] is False


def test_an_unparseable_reply_is_asked_again_twice_as_the_runner_does(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Once unparseable then parseable agrees; three unparseable count once."""
    monkeypatch.setattr(cal, "MIN_ITEMS", 10)
    plan, packs = _plan_and_packs(env, "hle")
    cases = cal.build_sample(plan, packs, 7, 10).cases
    asked: dict[bytes, int] = {}

    def respond(body: dict[str, Any], n: int) -> gw.Reply:
        raw = raw_of(body)
        asked[raw] = asked.get(raw, 0) + 1
        if raw == cases[1].body or (raw == cases[0].body and asked[raw] == 1):
            return gw.Reply(200, completion(body, "I cannot decide."))
        return gw.Reply(200, completion(body, judge_text(body)))

    assert run_tool(env.argv("hle", "--items", "10", "--parallel", "1"), Harness(respond)) == 1
    assert asked[cases[0].body] == 2 and asked[cases[1].body] == 3
    record = read_record(env.out_dir / "record.json")
    check_schema(record, "hle")
    assert record["unparseable"] == 1
    total = sum(c["n"] for c in record["cases"])
    assert total == len(cases)
    assert sum(c["agree"] for c in record["cases"]) == total - 1
    assert record["usage"]["calls"] == len(cases) + 3
    assert "replies asked again 3" in capsys.readouterr().out


def test_disagreements_and_unparseable_replies_count_against_agreement(env: Env) -> None:
    plan, packs = _plan_and_packs(env, "hle")
    cases = cal.build_sample(plan, packs, 7, 200).cases
    garbage = {cases[i].body for i in (0, 100, 200, 300)}
    empty = {cases[i].body for i in (50, 150)}
    wrong = {cases[i].body for i in (25, 125, 225)}

    def respond(body: dict[str, Any], n: int) -> gw.Reply:
        raw = raw_of(body)
        if raw in garbage:
            return gw.Reply(200, completion(body, "I cannot decide."))
        if raw in empty:
            return gw.Reply(200, completion(body, None))
        if raw in wrong:
            return gw.Reply(200, completion(body, judge_text(body, lambda c: not perfect_hle(c))))
        return gw.Reply(200, completion(body, judge_text(body)))

    code = run_tool(env.argv("hle", "--parallel", "1"), Harness(respond))
    record = read_record(env.out_dir / "record.json")
    assert record["usage"]["calls"] == len(cases) + 6 * 2  # each unparseable case asked 3 times
    check_schema(record, "hle")
    assert code == (0 if record["passed"] else 1)
    assert record["unparseable"] == 6
    total = sum(c["n"] for c in record["cases"])
    assert total == len(cases)
    assert sum(c["agree"] for c in record["cases"]) == total - 9
    assert record["agreement_micros"] == 1_000_000 * (total - 9) // total
    assert record["passed"] is (record["agreement_micros"] >= 980_000)


# ------------------------------------------------------------------------- pacing and the cap


def test_cap_stops_before_a_call_whose_worst_case_does_not_fit(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cal, "MIN_ITEMS", 10)
    plan, packs = _plan_and_packs(env, "hle")
    cases = cal.build_sample(plan, packs, 7, 10).cases
    # replies carry no usage: each call is charged its worst case, so exactly 5 calls fit
    cap = sum(c.worst_e8 for c in cases[:6]) - 1
    argv = env.argv("hle", "--items", "10", "--parallel", "1")
    argv[argv.index("--cap-usd") + 1] = cal.format_usd(cap)
    h = Harness(ok_reply(usage=False))
    assert run_tool(argv, h) == 1
    assert h.gateway is not None
    assert len(h.gateway.requests) == 5
    record = read_record(env.out_dir / "record.json")
    check_schema(record, "hle")
    assert record["passed"] is False
    assert record["usage"]["calls"] == 5
    assert record["usage"]["cost_usd"] == "0.00000000"  # no usage came back
    assert sum(c["n"] for c in record["cases"]) == 5
    assert record["agreement_micros"] == 1_000_000  # partial: passed false by rule
    out = capsys.readouterr().out
    assert "(stopped: cap)" in out
    bound = cal.format_usd(sum(c.worst_e8 for c in cases[:5]))
    assert f"bound with calls without usage ${bound}" in out
    assert not env.temp_root.exists()


def test_cap_below_one_call_sends_nothing(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cal, "MIN_ITEMS", 10)
    argv = env.argv("hle", "--items", "10")
    argv[argv.index("--cap-usd") + 1] = "0.01"
    h = Harness()
    assert run_tool(argv, h) == 1
    assert h.gateway is not None and h.gateway.requests == []
    record = read_record(env.out_dir / "record.json")
    check_schema(record, "hle")
    assert record["usage"]["calls"] == 0 and record["passed"] is False


def test_cap_holds_with_calls_in_flight(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cal, "MIN_ITEMS", 20)
    plan, packs = _plan_and_packs(env, "hle")
    cases = cal.build_sample(plan, packs, 7, 20).cases
    cap = sum(c.worst_e8 for c in cases[:17]) + 5
    argv = env.argv("hle", "--items", "20", "--parallel", "8")
    argv[argv.index("--cap-usd") + 1] = cal.format_usd(cap)
    h = Harness(ok_reply(usage=False), yields=30)
    assert run_tool(argv, h) == 1
    assert h.gateway is not None
    sent = [raw_of(b) for b in h.gateway.requests]
    assert sum(cal.worst_case_e8(raw, 8192) for raw in sent) <= cap
    assert h.gateway.max_in_flight > 1


def test_pacing_in_flight_and_calls_per_minute(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cal, "MIN_ITEMS", 30)
    plan, packs = _plan_and_packs(env, "hle")
    cases = cal.build_sample(plan, packs, 7, 30).cases
    h = Harness(yields=50)
    argv = env.argv("hle", "--items", "30", "--calls-per-minute", "12")
    assert run_tool(argv, h) == 0
    assert h.gateway is not None
    assert len(h.gateway.requests) == len(cases)
    assert 1 < h.gateway.max_in_flight <= 8
    starts = h.gateway.starts
    assert all(b - a >= 5.0 - 1e-9 for a, b in zip(starts, starts[1:], strict=False))
    # any 60 s holds at most 12 starts
    assert all(sum(1 for s in starts if t <= s < t + 60) <= 12 for t in starts)


def test_parallel_is_at_most_8() -> None:
    argv = ["--set", "hle", "--packs", "p", "--catalog", "c", "--catalog-sha256", "0" * 64]
    with pytest.raises(SystemExit):
        cal.parser().parse_args([*argv, "--seed", "1", "--parallel", "9"])


def test_429_waits_for_retry_after_and_charges_nothing(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cal, "MIN_ITEMS", 10)
    plan, packs = _plan_and_packs(env, "hle")
    cases = cal.build_sample(plan, packs, 7, 10).cases

    def respond(body: dict[str, Any], n: int) -> gw.Reply:
        if n in (2, 3):
            return gw.Reply(429, b'{"error": {"type": "rate_limited"}}')
        return gw.Reply(200, completion(body, judge_text(body)))

    h = Harness(respond)
    assert run_tool(env.argv("hle", "--items", "10", "--parallel", "1"), h) == 0
    assert h.gateway is not None
    record = read_record(env.out_dir / "record.json")
    assert record["usage"]["calls"] == len(cases) + 2
    answered = [b for i, b in enumerate(h.gateway.requests, 1) if i not in (2, 3)]
    assert record["usage"]["cost_usd"] == expected_cost(answered)
    assert record["passed"] is True
    assert h.fc.sleeps.count(30.0) >= 2  # no Retry-After: 30 s
    assert "2 answered 429" in capsys.readouterr().out


IID = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9"


def test_the_gateways_rate_limited_502_pauses_the_run_and_is_not_a_failed_attempt(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Through the client's real gateway (``gw.Gateway`` prepared against the fake Chutes
    API): invokes answered 429 are waited out inside the gateway, which then answers 502 "no
    usable answer ... answered HTTP 429"; the tool pauses the run and asks the case again, and
    four such answers in a row are not four failed attempts."""
    import httpx

    from chutes_sandboxes import client as client_mod
    from chutes_sandboxes.models_e2ee import ApiKey, Deps
    from tests.fakes import e2ee
    from tests.fakes import nras as fake_nras
    from tests.fakes.chutes_e2ee_api import KEY, FakeChutes, collateral, tee_instance

    monkeypatch.setattr(cal, "MIN_ITEMS", 10)
    limited = 4 * gw.MAX_WIRE_ATTEMPTS
    fake = FakeChutes(
        instances=[tee_instance(IID, "inst-1")],
        model=cal.JUDGE_MODEL,
        reply_content=lambda body: judge_text(body),
        invoke_answers=[
            lambda request: httpx.Response(
                429, json={"detail": "rate limited"}, headers={"retry-after": "2"}
            )
        ]
        * limited,
    )
    monkeypatch.setattr(client_mod, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(fake.handle))
    h = Harness()
    gateways: list[gw.Gateway] = []

    async def real_gateway(
        key_file: str, record_dir: Path, model: str, out: Callable[[str], None]
    ) -> gw.Gateway:
        deps = Deps(
            verify_quote=fake.intel,
            fetch_collateral=collateral,
            nvidia_policy=fake_nras.test_policy(),
            now=lambda: e2ee.AT,
            monotonic=h.fc.clock,
        )
        options = gw.GatewayOptions(model=model, record_dir=record_dir)
        gateway = gw.Gateway(options, ApiKey(KEY), deps, sleep=h.fc.sleep)
        await gateway.prepare()
        gateways.append(gateway)
        return gateway

    rt = h.runtime()
    rt.open_gateway = real_gateway
    assert cal.main(env.argv("hle", "--items", "10", "--parallel", "1"), rt) == 0
    record = read_record(env.out_dir / "record.json")
    check_schema(record, "hle")
    assert record["passed"] is True and record["unparseable"] == 0
    total = sum(c["n"] for c in record["cases"])
    assert record["usage"]["calls"] == total + 4
    assert len([r for r in fake.requests if r.url.path == "/e2e/invoke"]) == limited + total
    assert h.fc.sleeps.count(cal.RETRY_AFTER_DEFAULT) == 4  # the run-wide pauses
    assert "4 rate-limited by the gateway" in capsys.readouterr().out
    assert gateways and not env.temp_root.exists()


def test_failures_are_retried_then_count_as_no_reply_and_stop_the_run(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cal, "MIN_ITEMS", 10)

    def respond(body: dict[str, Any], n: int) -> gw.Reply:
        if n == 1:
            return gw.Reply.error(502, "model_provider_error", "instance failure")
        if n >= 10:
            return gw.Reply.error(502, "model_attestation_unavailable", "no instance")
        return gw.Reply(200, completion(body, judge_text(body)))

    h = Harness(respond)
    assert run_tool(env.argv("hle", "--items", "10", "--parallel", "1"), h) == 1
    record = read_record(env.out_dir / "record.json")
    assert h.gateway is not None
    # case 1 retried once; cases 2..8 answered; then 5 cases of 4 failed attempts each
    assert len(h.gateway.requests) == 9 + 5 * 4
    assert record["unparseable"] == 0  # no reply is not an unparseable judge reply
    assert sum(c["n"] for c in record["cases"]) == 8 + 5
    assert sum(c["agree"] for c in record["cases"]) == 8
    assert record["passed"] is False
    assert [s for s in h.fc.sleeps if s in (5.0, 10.0, 20.0)][:3] == [5.0, 5.0, 10.0]


def test_an_attestation_latch_or_a_refused_request_stops_at_once(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cal, "MIN_ITEMS", 10)

    def stopping(status: int, kind: str) -> Callable[[dict[str, Any], int], gw.Reply]:
        def respond(body: dict[str, Any], n: int) -> gw.Reply:
            if n == 4:
                return gw.Reply.error(status, kind, "x")
            return gw.Reply(200, completion(body, judge_text(body)))

        return respond

    for status, kind in ((502, gw.ATTESTATION_FAILED), (400, "model_mismatch")):
        h = Harness(stopping(status, kind))
        out = f"stop-{status}.json"
        assert run_tool(env.argv("hle", "--items", "10", "--parallel", "1", out=out), h) == 1
        assert h.gateway is not None and len(h.gateway.requests) == 4
        record = read_record(env.out_dir / out)
        assert record["passed"] is False and sum(c["n"] for c in record["cases"]) == 3


def test_a_second_signal_cancels_calls_in_flight_and_charges_their_worst_case(env: Env) -> None:
    plan, packs = _plan_and_packs(env, "hle")
    cases = cal.build_sample(plan, packs, 7, 200).cases[:12]

    class Blocking:
        async def post(self, raw: bytes) -> Any:
            await asyncio.Event().wait()
            raise AssertionError("never answered")

        async def close(self) -> None:
            return None

    fc = FakeClock()

    async def go() -> Any:
        run = cal.Calibration(
            plan,
            cases,
            Blocking(),
            cap_e8=10**12,
            parallel=4,
            calls_per_minute=60,
            clock=fc.clock,
            sleep=fc.sleep,
            now=lambda: dt.datetime.now(dt.UTC),
        )
        task = asyncio.create_task(run.run())
        while run.in_flight < 4:
            await asyncio.sleep(0)
        run.stop("signal")
        run.cancel()
        await task
        return run

    run = asyncio.run(go())
    assert not run.complete and run.stop_reason == "signal"
    assert run.budget.reserved == 0
    assert run.budget.unknown == sum(c.worst_e8 for c in cases[:4])
    assert run.decided == 0


# ---------------------------------------------------------------------------------- refusals


def _mutate(env: Env, change: Callable[[dict[str, Any]], None]) -> None:
    change(env.catalog_doc)
    env.write_catalog()


def _hle_judge(doc: dict[str, Any]) -> dict[str, Any]:
    judge: dict[str, Any] = doc["sets"][0]["qa"]["grading"]["judge"]
    return judge


@pytest.mark.parametrize(
    ("change", "said"),
    [
        (
            lambda d: d["sets"][0]["qa"]["configs"][0].update(pack_sha256="0" * 64),
            "pack hle-text: pack.json sha256",
        ),
        (
            lambda d: d["sets"][0]["qa"]["configs"][1].update(index_sha256="0" * 64),
            "pack hle-diamond-text: refused",
        ),
        (
            lambda d: d["sets"][0]["qa"]["configs"][0].update(keys_sha256="0" * 64),
            "its header is not the catalog's configuration",
        ),
        (
            lambda d: _hle_judge(d)["default"].update(model="deepseek-ai/DeepSeek-V4-TEE"),
            "default judge is not chutes moonshotai/Kimi-K3-TEE",
        ),
        (
            lambda d: _hle_judge(d)["default"].update(provider="openrouter"),
            "default judge is not chutes moonshotai/Kimi-K3-TEE",
        ),
        (lambda d: _hle_judge(d).update(template_sha256="0" * 64), "judge template digest"),
        (
            lambda d: _hle_judge(d).update(
                template_sha256=templates.TEMPLATE_SHA256["HEALTHBENCH_GRADER_TEMPLATE"]
            ),
            "judge template digest",
        ),
        (lambda d: _hle_judge(d)["default"]["settings"].pop("max_tokens"), "no max_tokens"),
        (
            lambda d: _hle_judge(d)["default"]["settings"].update(stream=True),
            "not judge sampling settings",
        ),
        (
            lambda d: _hle_judge(d)["default"]["settings"].update(temperature=0.5),
            "not canonical JSON",
        ),
        (lambda d: d["sets"][0]["qa"]["grading"].update(method="mcq_letter"), "method"),
        (lambda d: d["sets"][0]["qa"]["configs"].pop(), "configurations are not"),
        (lambda d: d["sets"].append(dict(d["sets"][0])), "2 entries for set hle"),
    ],
)
def test_a_wrong_pack_judge_or_template_is_refused(
    env: Env,
    capsys: pytest.CaptureFixture[str],
    change: Callable[[dict[str, Any]], None],
    said: str,
) -> None:
    _mutate(env, change)
    h = Harness()
    assert run_tool(env.argv("hle"), h) == 2
    assert h.opened == []  # nothing was opened, so nothing was sent
    assert not (env.out_dir / "record.json").exists()
    assert said in capsys.readouterr().err


def test_a_catalog_that_is_not_the_pinned_list_is_refused(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = env.argv("hle")
    argv[argv.index("--catalog-sha256") + 1] = "f" * 64
    h = Harness()
    assert run_tool(argv, h) == 2
    assert h.opened == []
    assert "not the pinned" in capsys.readouterr().err


def test_a_changed_pack_file_is_refused(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    keys = env.packs / "hle-text" / "keys.jsonl"
    keys.write_bytes(keys.read_bytes() + b"\n")
    assert run_tool(env.argv("hle"), Harness()) == 2
    assert "pack hle-text: refused: PackError" in capsys.readouterr().err


def test_usage_errors(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    h = Harness()
    assert run_tool([*env.argv("hle"), "--api-key", "x"], h) == 2
    assert "looks like a key" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        run_tool(env.argv("hle", "--items", "199"), h)
    (env.out_dir / "exists.json").write_text("{}")
    with pytest.raises(SystemExit):
        run_tool(env.argv("hle", out="exists.json"), h)
    no_path = env.argv("hle")
    i = no_path.index("--key-file")
    del no_path[i : i + 2]
    with pytest.raises(SystemExit):
        run_tool(no_path, h)
    assert h.opened == []
    env.temp_root.mkdir()
    (env.temp_root / "left-over").write_text("x")
    assert run_tool(env.argv("hle"), h) == 2
    assert "not an empty directory" in capsys.readouterr().err
    assert (env.temp_root / "left-over").exists()  # never removed by the tool
    shutil.rmtree(env.temp_root)


def test_no_outside_gateway_is_taken(env: Env) -> None:
    """The judge path is the gateway the tool starts; ``--gateway-url`` is not an option."""
    argv = env.argv("hle")
    i = argv.index("--key-file")
    argv[i : i + 2] = ["--gateway-url", f"http://127.0.0.1:9/g/{'t' * 24}/v1"]
    h = Harness()
    with pytest.raises(SystemExit):
        run_tool(argv, h)
    assert h.opened == []
    assert not (env.out_dir / "record.json").exists()


def test_the_temp_root_is_directly_under_var_tmp(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    """A temp root anywhere else (a mirrored tree, a home directory) is refused."""
    assert cal.TEMP_ROOT.parent == Path("/var/tmp")
    elsewhere = env.root / "mirrored" / TEMP_NAME
    elsewhere.parent.mkdir()
    argv = env.argv("hle")
    argv[argv.index("--temp-root") + 1] = str(elsewhere)
    h = Harness()
    assert run_tool(argv, h) == 2
    assert h.opened == [] and not elsewhere.exists()
    assert "--temp-root must be" in capsys.readouterr().err


def test_an_interrupt_before_the_record_exits_2_without_a_record(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    """1 means a record that did not pass; an interrupt with no record is 2."""
    h = Harness(fail_open=KeyboardInterrupt())
    assert run_tool(env.argv("hle"), h) == 2
    assert not (env.out_dir / "record.json").exists()
    assert not env.temp_root.exists()
    assert "stopped before a record: KeyboardInterrupt (digest " in capsys.readouterr().err


def test_the_real_gateway_opener_reads_only_through_the_gateway(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    """With the real opener and no credential file, the gateway's own reader refuses (exit 2);
    the tool never opens the path itself."""
    h = Harness()
    rt = h.runtime()
    rt.open_gateway = cal.open_gateway
    assert cal.main(env.argv("hle"), rt) == 2
    assert "--key-file: no such file" in capsys.readouterr().err
    assert not env.temp_root.exists()
    assert not (env.out_dir / "record.json").exists()


def test_dry_run_calls_nothing(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    h = Harness()
    assert run_tool([*env.argv("healthbench"), "--dry-run"], h) == 0
    assert h.opened == []
    assert not (env.out_dir / "record.json").exists()
    out = capsys.readouterr().out
    assert "seed 7" in out
    assert "cases: 400 (criterion_performed 200, criterion_negated 200)" in out
    assert "eligible 600" in out
    assert "dry run: no call was made" in out


# ------------------------------------------------------------------------------------ custody


def _no_marker_anywhere(env: Env, captured: Any, caplog: pytest.LogCaptureFixture) -> None:
    texts = [captured.out, captured.err, caplog.text]
    for path in env.root.rglob("*"):
        if path.is_file() and env.packs not in path.parents:
            texts.append(path.read_bytes().decode("utf-8", "replace"))
    assert all(MARK not in t for t in texts)
    assert not env.temp_root.exists()


@pytest.fixture
def all_logs(caplog: pytest.LogCaptureFixture) -> Iterator[pytest.LogCaptureFixture]:
    caplog.set_level(logging.DEBUG)
    yield caplog


@pytest.mark.parametrize("set_id", ["hle", "healthbench"])
def test_custody_no_item_key_reply_or_judge_body_leaves(
    env: Env,
    set_id: str,
    capsys: pytest.CaptureFixture[str],
    all_logs: pytest.LogCaptureFixture,
) -> None:
    h = Harness()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert run_tool(env.argv(set_id), h) == 0
    assert h.gateway is not None and h.gateway.requests
    # the fake gateway did see the markers (prompts, keys, replies), and kept them in its record
    assert any(MARK in json.dumps(b) for b in h.gateway.requests)
    assert all(MARK not in str(w.message) for w in caught)
    _no_marker_anywhere(env, capsys.readouterr(), all_logs)
    assert logging.root.manager.disable == logging.NOTSET  # restored after the run


def test_custody_on_error_paths(
    env: Env,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    all_logs: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(cal, "MIN_ITEMS", 10)
    seen: list[str] = []

    def take() -> str:
        captured = capsys.readouterr()
        seen.append(captured.out + captured.err)
        return captured.err

    # the gateway raises with the request in its message, after a 502 carrying it
    def explode(body: dict[str, Any], n: int) -> gw.Reply:
        if n == 3:
            raise RuntimeError(f"failed on {json.dumps(body)}")
        if n == 2:
            return gw.Reply.error(502, "model_provider_error", json.dumps(body))
        return gw.Reply(200, completion(body, judge_text(body)))

    h = Harness(explode)
    assert run_tool(env.argv("hle", "--items", "10", "--parallel", "1", out="a.json"), h) == 1
    record = read_record(env.out_dir / "a.json")
    assert record["passed"] is False
    assert "stopped: RuntimeError (digest " in take()

    # the gateway's prepare fails with content in its message
    h = Harness(fail_open=ValueError(f"{MARK} prepare"))
    assert run_tool(env.argv("hle", "--items", "10", out="b.json"), h) == 2
    assert "the judge path did not open: ValueError (digest " in take()
    assert not (env.out_dir / "b.json").exists()

    # the gateway refuses a request and echoes it
    def refuse(body: dict[str, Any], n: int) -> gw.Reply:
        if n == 2:
            return gw.Reply.error(400, "invalid_request_error", json.dumps(body))
        return gw.Reply(200, completion(body, judge_text(body)))

    argv = env.argv("hle", "--items", "10", "--parallel", "1", out="c.json")
    assert run_tool(argv, Harness(refuse)) == 1
    assert "the judge path refused a request (HTTP 400)" in take()

    # a pack that does not load: the loader's message is shown as a digest
    prompts = env.packs / "hle-text" / "prompts.jsonl"
    saved = prompts.read_bytes()
    prompts.write_bytes(saved.replace(b"what is", b"WHAT IS", 1))
    assert run_tool(env.argv("hle", "--items", "10", out="d.json"), Harness()) == 2
    assert "pack hle-text: refused: PackError (digest " in take()
    prompts.write_bytes(saved)

    # an exception escaping everything
    def boom(*args: Any) -> Any:
        raise KeyError(f"{MARK} unexpected")

    monkeypatch.setattr(cal, "build_sample", boom)
    assert run_tool(env.argv("hle", "--items", "10", out="e.json"), Harness()) == 2
    assert "refused: KeyError (digest " in take()
    assert all(MARK not in text for text in seen)
    _no_marker_anywhere(env, capsys.readouterr(), all_logs)


# ------------------------------------------------------------------------------ tool identity


def test_tool_identity_needs_the_committed_tool_and_this_checkouts_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record's commit covers the tool, src, runners and envs/qa, and the installed
    packages must be this checkout's."""
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    (repo / "src" / "pkg").mkdir(parents=True)
    (repo / "runners" / "pkg").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "tools/qa_calibrate.py", repo / "tools/qa_calibrate.py")
    source = repo / "src" / "pkg" / "graders.py"
    source.write_text("X = 1\n")
    (repo / "runners" / "pkg" / "qa_run.py").write_text("Y = 1\n")
    git = [
        "git",
        "-C",
        str(repo),
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.invalid",
        "-c",
        "commit.gpgsign=false",
    ]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "t"], check=True)
    head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    spec = importlib.util.spec_from_file_location(
        "qa_calibrate_copy", repo / "tools/qa_calibrate.py"
    )
    assert spec is not None and spec.loader is not None
    copy = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = copy
    try:
        spec.loader.exec_module(copy)
        # the installed packages are another tree's: refused
        with pytest.raises(copy.Refused, match="not this checkout's"):
            copy.tool_identity()
        monkeypatch.setattr(
            copy,
            "_source_files",
            lambda: [source, repo / "runners" / "pkg" / "qa_run.py"],
            raising=False,
        )
        data = (repo / "tools/qa_calibrate.py").read_bytes()
        assert copy.tool_identity() == (head.stdout.strip(), hashlib.sha256(data).hexdigest())
        source.write_text("X = 2\n")
        with pytest.raises(copy.Refused, match="uncommitted changes"):
            copy.tool_identity()
        source.write_text("X = 1\n")
        (repo / "tools/qa_calibrate.py").write_bytes(data + b"\n")
        with pytest.raises(copy.Refused, match="differs from its commit"):
            copy.tool_identity()
    finally:
        del sys.modules[spec.name]
