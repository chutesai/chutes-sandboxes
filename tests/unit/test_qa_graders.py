"""QA graders and templates. Synthetic inputs only: no dataset item is in this repository. The
graders were also compared with the official code over every pinned item, offline."""

from __future__ import annotations

import hashlib
import json
import math
from fractions import Fraction

import pytest

from chutes_sandboxes.qa import graders as g
from chutes_sandboxes.qa import templates as t

# The digests of the upstream strings, as read from the pinned commits (hle 22ed3074,
# simple-evals 652c89d0).
PINNED = {
    "HLE_SYSTEM_PROMPT": "40f399fe8c277e2cb98ad8ca663461141d1abbf01a18da3c4129eccc706b4326",
    "HLE_JUDGE_PROMPT": "0f0023ee579b8c134f1834ed8952778b9e01460e31d47c242ee3629da9d44835",
    "GPQA_QUERY_TEMPLATE": "d4d85337bbd54659d12c8da7edc8b854d151b7327cf7574dc1062d753b03c8a6",
    "GPQA_ANSWER_PATTERN": "4da9ff20cdd50f37113e072ba88d58dd4f7db9ded3f5a9ef9adaa3514653fed3",
    "HEALTHBENCH_GRADER_TEMPLATE": "2adffd51fd259554ebcd036ad1072d4aa2b7ce3aec2bbffe36271f911632ed3c",
}


@pytest.mark.parametrize("name", sorted(PINNED))
def test_templates_are_the_pinned_bytes(name: str) -> None:
    value = getattr(t, name)
    assert hashlib.sha256(value.encode()).hexdigest() == PINNED[name] == t.TEMPLATE_SHA256[name]


def test_hle_judge_prompt_keeps_the_sources_backslash_percent() -> None:
    assert "0|\\%| and 100|\\%|" in t.HLE_JUDGE_PROMPT


@pytest.mark.parametrize(
    ("reply", "letter", "score", "extracted"),
    [
        ("Reasoning.\nAnswer: B", "B", 1_000_000, "B"),
        ("answer:   c", "C", 0, "c"),  # (?i) matches "c", which is not the letter "C"
        ("Answer: $D$", "D", 1_000_000, "D"),
        ("Answer: A\n...\nAnswer: B", "B", 0, "A"),  # the first match, as re.search
        ("ANSWER:\tA", "A", 1_000_000, "A"),
        ("The answer is B.", "B", 0, None),
    ],
)
def test_mcq_letter(reply: str, letter: str, score: int, extracted: str | None) -> None:
    grade = g.grade_mcq_letter(reply, letter)
    assert (grade.score_micros, grade.extracted, grade.method) == (score, extracted, "mcq_letter")


@pytest.mark.parametrize("bad", ["E", "", "AB", "a"])
def test_mcq_letter_refuses_a_bad_key(bad: str) -> None:
    with pytest.raises(ValueError):
        g.grade_mcq_letter("Answer: A", bad)


@pytest.mark.parametrize(
    ("reply", "nodes", "f1"),
    [
        ("work\nFinal Answer: [ab, cd]", ["ab", "cd"], 1_000_000),
        ("Final Answer: [cd]", ["ab", "cd"], 666_667),  # p=1, r=1/2
        ("Final Answer: []", [], 1_000_000),  # empty truth and empty prediction
        ("Final Answer: [ab]\n", ["ab"], 0),  # the last line is empty: no "Final Answer:"
        ("Final Answer: ab, cd", ["ab", "cd"], 0),  # no brackets: failed to parse
        ("Final Answer: [ab, zz, yy]", ["ab"], 500_000),  # p=1/3, r=1
    ],
)
def test_graphwalks_f1(reply: str, nodes: list[str], f1: int) -> None:
    assert g.grade_graphwalks(reply, nodes).score_micros == f1


def test_graphwalks_metrics_and_extracted() -> None:
    grade = g.grade_graphwalks("Final Answer: [ab, zz]", ["ab", "cd"])
    assert grade.metrics == {"precision": 500_000, "recall": 500_000}
    assert grade.extracted == "[ab, zz]"
    assert g.grade_graphwalks("nothing", ["ab"]).extracted is None


def test_hle_judge_messages_are_the_official_format() -> None:
    msgs = g.hle_judge_messages("Q?", "Answer: 7", "7")
    assert msgs == [
        {
            "role": "user",
            "content": t.HLE_JUDGE_PROMPT.format(
                question="Q?", correct_answer="7", response="Answer: 7"
            ),
        }
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '{"extracted_final_answer": "7", "reasoning": "r", "correct": "yes", "confidence": 80, "strict": true}',
            (True, 80),
        ),
        (
            '```json\n{"extracted_final_answer": "7", "correct": "no", "confidence": 0}\n```',
            (False, 0),
        ),
        ('{"extracted_final_answer": "7", "correct": "maybe", "confidence": 80}', None),
        ('{"extracted_final_answer": "7", "correct": "yes", "confidence": true}', None),
        ('{"extracted_final_answer": "7", "correct": "yes", "confidence": 101}', None),
        ('{"extracted_final_answer": 7, "correct": "yes", "confidence": 1}', None),
        ("not json", None),
        ("[1, 2]", None),
        ("", None),
        (None, None),
    ],
)
def test_parse_hle_verdict(text: str | None, expected: tuple[bool, int] | None) -> None:
    verdict = g.parse_hle_verdict(text)
    assert (None if verdict is None else (verdict.correct, verdict.confidence)) == expected


def test_grade_hle_keeps_no_answer_text() -> None:
    right = g.grade_hle(g.HleVerdict("C", True, 90))
    wrong = g.grade_hle(g.HleVerdict("D", False, 10))
    assert (right.score_micros, right.extracted, right.metrics) == (
        1_000_000,
        None,
        {"confidence": 90},
    )
    assert (wrong.score_micros, wrong.extracted) == (0, None)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "extracted_final_answer: C\n\nreasoning: The response says C.\n\ncorrect: yes\n\nconfidence: 85",
            (True, 85),
        ),
        (
            "**extracted_final_answer:** 12\n**reasoning:** differs\n**correct:** no\n**confidence:** 40%",
            (False, 40),
        ),
        ("extracted_final_answer: None\ncorrect: no.\nconfidence: 100", (False, 100)),
        ("correct: yes\ncorrect: no\nconfidence: 1", None),  # a field twice
        ("extracted_final_answer: x\ncorrect: yes", None),  # no confidence
        ("correct: Answer 'yes' if it matches\nconfidence: 5", None),
        ("correct: yes\nconfidence: high", None),
    ],
)
def test_parse_hle_verdict_template_lines(text: str, expected: tuple[bool, int] | None) -> None:
    verdict = g.parse_hle_verdict(text)
    assert (None if verdict is None else (verdict.correct, verdict.confidence)) == expected


def test_hle_response_format_carries_the_schema() -> None:
    assert g.HLE_RESPONSE_FORMAT["json_schema"]["schema"] is g.HLE_VERDICT_SCHEMA
    assert g.HLE_RESPONSE_FORMAT["json_schema"]["name"] == "ExtractedAnswer"


def _official_calib_err(confidence: list[float], correct: list[float], beta: int = 100) -> float:
    """The repo's calib_err (p='2'), without numpy, for the test."""
    order = sorted(range(len(confidence)), key=lambda i: confidence[i])
    conf = [confidence[i] for i in order]
    corr = [correct[i] for i in order]
    bins = [[i * beta, (i + 1) * beta] for i in range(len(conf) // beta)]
    bins[-1] = [bins[-1][0], len(conf)]
    cerr = 0.0
    for i in range(len(bins) - 1):
        lo, hi = bins[i]
        n = hi - lo
        if n > 0:
            d = abs(sum(conf[lo:hi]) / n - sum(corr[lo:hi]) / n)
            cerr += n / len(conf) * d * d
    return math.sqrt(cerr)


def test_hle_calibration_error_matches_the_repos_formula() -> None:
    conf = [(i * 37) % 101 for i in range(350)]
    corr = [(i * 13) % 3 == 0 for i in range(350)]
    expected = _official_calib_err([c / 100 for c in conf], [1.0 if x else 0.0 for x in corr])
    assert g.hle_calibration_error_micros(conf, corr) == round(expected * 1_000_000)
    assert g.hle_calibration_error_micros([100] * 50, [True] * 50) == 0  # fewer than one bin
    with pytest.raises(ValueError):
        g.hle_calibration_error_micros([1, 2], [True])


def test_healthbench_judge_messages_are_simple_evals_form() -> None:
    convo = [
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "hi"},
        {"role": "user", "content": "q"},
    ]
    msgs = g.healthbench_judge_messages(convo, "reply", "Says X", -3)
    content = msgs[0]["content"]
    assert msgs[0]["role"] == "user" and len(msgs) == 1
    assert "user: hello\n\nassistant: hi\n\nuser: q\n\nassistant: reply" in content
    assert "# Rubric item\n[-3] Says X\n" in content
    assert "<<" not in content


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('```json\n{"explanation": "e", "criteria_met": true}\n```', True),
        ('{"explanation": "e", "criteria_met": false}', False),
        ('{"criteria_met": "true"}', None),
        ("{bad", None),
        ("", None),
    ],
)
def test_parse_criteria_met(text: str, expected: bool | None) -> None:
    assert g.parse_criteria_met(text) is expected


def test_healthbench_score_raw_and_length_adjusted() -> None:
    score = g.healthbench_score([5, 3, -2], [True, False, True], "x" * 3000)
    assert score.raw_micros == 375_000  # (5 - 2) / 8
    assert score.adjusted_micros == 345_600  # 0.375 - 2.94e-5 * 1000
    assert (score.met, score.total) == (2, 3)
    short = g.healthbench_score([4], [False], "x" * 1000)
    assert (short.raw_micros, short.adjusted_micros) == (0, 29_400)
    negative = g.healthbench_score([2, -10], [False, True], "")
    assert negative.raw_micros == -5_000_000  # unclipped per item, as simple-evals
    with pytest.raises(ValueError):
        g.healthbench_score([-1], [True], "")
    with pytest.raises(ValueError):
        g.healthbench_score([1, 2], [True], "")


def test_aggregates() -> None:
    assert g.clipped_mean_micros([-5_000_000, 500_000]) == 0
    assert g.clipped_mean_micros([2_000_000, 1_000_000]) == 1_000_000
    assert g.clipped_mean_micros([300_000, 400_001]) == 350_001  # 350000.5 rounds away from zero
    assert g.mean_micros([1, 2]) == 2
    assert g.mean_micros([-1, -2]) == -2
    assert g.pass_any([0, 1_000_000]) == 1_000_000 and g.pass_all([0, 1_000_000]) == 0
    assert g.pass_all([1_000_000, 1_000_000]) == 1_000_000
    assert g.to_micros(Fraction(1, 3)) == 333_333 and g.to_micros(Fraction(-1, 2_000_000)) == -1


def test_normalize_and_scan() -> None:
    assert g.normalize_text("  Ｆｏｏ\n\tBAR  ") == "foo bar"
    body = {
        "model": "m",
        "messages": [{"role": "user", "content": [{"type": "text", "text": "the GOLD\nanswer"}]}],
    }
    assert g.scan_hits(body, ["gold answer", "other", ""]) == [0]
    assert list(g.request_strings({"a": ["x", {"b": "y"}], "c": 3})) == ["x", "y"]


def test_hle_verdict_schema_is_json() -> None:
    json.dumps(g.HLE_VERDICT_SCHEMA)
    assert g.HLE_VERDICT_SCHEMA["properties"]["correct"]["enum"] == ["yes", "no"]
