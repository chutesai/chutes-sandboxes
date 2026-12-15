"""QA graders: pure functions over a model's reply and an item's key (no I/O, no model call).

Each grader follows its benchmark's official method at the pinned commit (``qa/sources.json``):

- ``grade_mcq_letter``: GPQA Diamond, simple-evals 652c89d0 (``re.search`` of its pattern, the first
  match, equal to the sample's shuffled correct letter).
- ``grade_graphwalks``: GraphWalks, the Hugging Face card's parser and F1 at be6cc6ec.
- HLE: ``hle_judge_messages`` builds the official judge request (centerforaisafety/hle 22ed3074);
  ``parse_hle_verdict`` reads the judge's JSON; ``grade_hle`` scores it ("yes" in ``correct``).
- HealthBench Professional: ``healthbench_judge_messages`` builds one request per rubric item
  (simple-evals' ``GRADER_TEMPLATE``); ``parse_criteria_met`` reads the judge's JSON;
  ``healthbench_score`` computes the item score and its length adjustment (the paper's §4.1).

Scores are integers in micros (canonical JSON carries no floats). Fractions are rounded half away
from zero. A judge reply that cannot be parsed is ``None``, never a score: the caller retries it,
then fails the item (never counted as 0).
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

from .templates import (
    GPQA_ANSWER_PATTERN,
    HEALTHBENCH_GRADER_TEMPLATE,
    HLE_JUDGE_PROMPT,
)

MICROS = 1_000_000
EXTRACTED_MAX_CHARS = 256
LETTERS = "ABCD"

# HealthBench Professional's length adjustment (the paper's §4.1): s - 2.94e-5 x (chars - 2,000),
# i.e. 29.4 micros per character, exactly.
HEALTHBENCH_LENGTH_CENTER = 2000
HEALTHBENCH_PENALTY_PER_CHAR = Fraction(294, 10_000_000)

_GPQA_RE = re.compile(GPQA_ANSWER_PATTERN)
_GRAPHWALKS_LIST = re.compile(r"\[.*\]")
_JSON_FENCE = re.compile(r"^```json\s*|\s*```$")


@dataclass(frozen=True)
class Grade:
    """One sample's grade: ``score_micros`` in [0, 1e6] for the code graders (HealthBench's may be
    negative or adjusted, see ``healthbench_score``); ``extracted`` is the model's own answer as the
    grader read it (at most 256 characters), or ``None``."""

    score_micros: int
    extracted: str | None
    method: str
    metrics: Mapping[str, int] = field(default_factory=dict)


def to_micros(value: Fraction | int) -> int:
    """``value`` x 1e6, rounded half away from zero."""
    scaled = Fraction(value) * MICROS
    sign = -1 if scaled < 0 else 1
    magnitude = abs(scaled)
    whole = magnitude.numerator // magnitude.denominator
    if (magnitude - whole) * 2 >= 1:
        whole += 1
    return sign * whole


def _clip_extracted(text: str | None) -> str | None:
    if text is None:
        return None
    return text[:EXTRACTED_MAX_CHARS]


# --------------------------------------------------------------------------------------- GPQA


def grade_mcq_letter(reply: str, correct_letter: str) -> Grade:
    """simple-evals' GPQA rule: the first ``Answer: X`` (case-insensitive) equals the letter."""
    if len(correct_letter) != 1 or correct_letter not in LETTERS:
        raise ValueError("the correct letter is one of ABCD")
    match = _GPQA_RE.search(reply)
    extracted = match.group(1) if match else None
    score = MICROS if extracted == correct_letter else 0
    return Grade(score, extracted, "mcq_letter")


# --------------------------------------------------------------------------------- GraphWalks


def graphwalks_parse(reply: str) -> tuple[list[str], bool]:
    """The card's ``get_list``: the last line must contain ``Final Answer:``, then ``\\[.*\\]``
    split on commas; returns (nodes, failed_to_parse)."""
    line = reply.split("\n")[-1]
    if "Final Answer:" not in line:
        return [], True
    list_part = _GRAPHWALKS_LIST.search(line)
    if not list_part:
        return [], True
    items = list_part.group(0).strip("[]").split(",")
    return [item.strip() for item in items if item.strip()], False


def grade_graphwalks(reply: str, answer_nodes: Sequence[str]) -> Grade:
    """The card's F1 over node sets (empty truth and empty prediction score 1)."""
    sampled, failed = graphwalks_parse(reply)
    sampled_set = set(sampled)
    truth = set(answer_nodes)
    extracted = None if failed else "[" + ", ".join(sampled) + "]"
    if failed:
        precision = recall = f1 = Fraction(0)
    elif len(truth) == len(sampled_set) == 0:
        precision = recall = f1 = Fraction(1)
    else:
        overlap = len(sampled_set & truth)
        recall = Fraction(overlap, len(truth)) if truth else Fraction(0)
        precision = Fraction(overlap, len(sampled_set)) if sampled_set else Fraction(0)
        f1 = (
            2 * recall * precision / (recall + precision) if recall + precision > 0 else Fraction(0)
        )
    return Grade(
        to_micros(f1),
        _clip_extracted(extracted),
        "graphwalks_f1",
        {"precision": to_micros(precision), "recall": to_micros(recall)},
    )


# --------------------------------------------------------------------------------------- HLE


@dataclass(frozen=True)
class HleVerdict:
    extracted_final_answer: str
    correct: bool
    confidence: int


HLE_VERDICT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["extracted_final_answer", "reasoning", "correct", "confidence", "strict"],
    "properties": {
        "extracted_final_answer": {"type": "string"},
        "reasoning": {"type": "string"},
        "correct": {"type": "string", "enum": ["yes", "no"]},
        "confidence": {"type": "integer"},
        "strict": {"type": "boolean", "enum": [True]},
    },
}


def hle_judge_messages(question: str, response: str, correct_answer: str) -> list[dict[str, str]]:
    """The official judge request: one user message, ``JUDGE_PROMPT.format(...)``."""
    prompt = HLE_JUDGE_PROMPT.format(
        question=question, correct_answer=correct_answer, response=response
    )
    return [{"role": "user", "content": prompt}]


def _json_object(text: str) -> dict[str, Any] | None:
    cleaned = _JSON_FENCE.sub("", text.strip())
    try:
        value = json.loads(cleaned)
    except (json.JSONDecodeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


HLE_RESPONSE_FORMAT: dict[str, Any] = {
    "type": "json_schema",
    "json_schema": {"name": "ExtractedAnswer", "strict": True, "schema": HLE_VERDICT_SCHEMA},
}
_HLE_LINE = re.compile(
    r"^\s*\**\s*(extracted_final_answer|reasoning|correct|confidence)\s*\**\s*:\s*\**\s*(.*?)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_CONFIDENCE = re.compile(r"^(\d{1,3})\s*%?$")


def _hle_lines(text: str) -> dict[str, Any] | None:
    """The judge template's own line format (``correct: yes`` …), for a judge path that cannot
    carry ``response_format``. Each field once; ``reasoning`` may be absent or span lines."""
    fields: dict[str, str] = {}
    for match in _HLE_LINE.finditer(text):
        name = match.group(1).lower()
        if name in fields and name != "reasoning":
            return None
        fields.setdefault(name, match.group(2))
    if "correct" not in fields or "confidence" not in fields:
        return None
    confidence = _CONFIDENCE.match(fields["confidence"])
    if confidence is None:
        return None
    return {
        "extracted_final_answer": fields.get("extracted_final_answer", ""),
        "correct": fields["correct"].strip().strip("'\".").lower(),
        "confidence": int(confidence.group(1)),
    }


def parse_hle_verdict(text: str | None) -> HleVerdict | None:
    """The judge's answer: the official ``ExtractedAnswer`` JSON (``response_format``), or the
    judge template's own ``name: value`` lines. ``correct`` "yes"/"no", an integer confidence
    0-100. Anything else is ``None`` (asked again, never a 0)."""
    if not text:
        return None
    data = _json_object(text)
    if data is None:
        data = _hle_lines(text)
    if data is None:
        return None
    correct = data.get("correct")
    confidence = data.get("confidence")
    extracted = data.get("extracted_final_answer")
    if correct not in ("yes", "no") or not isinstance(extracted, str):
        return None
    if isinstance(confidence, bool) or not isinstance(confidence, int):
        return None
    if not 0 <= confidence <= 100:
        return None
    return HleVerdict(extracted, correct == "yes", confidence)


def grade_hle(verdict: HleVerdict) -> Grade:
    """Correct iff the judge said yes. No extracted answer is kept: the judge's extraction can
    carry the key, and a correct reply's own answer is the key (both stay out of the records)."""
    return Grade(
        MICROS if verdict.correct else 0, None, "hle_judge", {"confidence": verdict.confidence}
    )


def hle_calibration_error_micros(confidence: Sequence[int], correct: Sequence[bool]) -> int:
    """The repo's ``calib_err(confidence / 100, correct, p="2", beta=100)`` in micros of its
    0-1 value (the official script prints ``100 * round(value, 2)``). As the original, bins of
    100 after sorting by confidence, the last bin absorbing the remainder, and the loop over
    ``range(len(bins) - 1)`` leaving the last bin out. Ties are sorted stably (numpy's argsort
    is not), so equal confidences keep the items' order."""
    if len(confidence) != len(correct) or not confidence:
        raise ValueError("one confidence per graded item")
    pairs = sorted(zip((c / 100 for c in confidence), correct, strict=True), key=lambda p: p[0])
    conf = [p[0] for p in pairs]
    corr = [1.0 if p[1] else 0.0 for p in pairs]
    beta = 100
    n = len(conf)
    bins = [[i * beta, (i + 1) * beta] for i in range(n // beta)]
    if not bins:
        return 0
    bins[-1] = [bins[-1][0], n]
    cerr = 0.0
    for lo, hi in bins[:-1]:
        size = hi - lo
        if size > 0:
            diff = abs(sum(conf[lo:hi]) / size - sum(corr[lo:hi]) / size)
            cerr += size / n * diff * diff
    return round(math.sqrt(cerr) * MICROS)


# ------------------------------------------------------------------------ HealthBench Professional


def render_rubric_item(criterion: str, points: int) -> str:
    """simple-evals' ``str(RubricItem)``."""
    return f"[{points}] {criterion}"


def healthbench_judge_messages(
    conversation: Sequence[Mapping[str, str]], response: str, criterion: str, points: int
) -> list[dict[str, str]]:
    """simple-evals' grader request for one rubric item: the conversation plus the reply, each
    message ``"role: content"`` joined by blank lines, in ``GRADER_TEMPLATE``."""
    convo = [*conversation, {"role": "assistant", "content": response}]
    convo_str = "\n\n".join(f"{m['role']}: {m['content']}" for m in convo)
    prompt = HEALTHBENCH_GRADER_TEMPLATE.replace("<<conversation>>", convo_str).replace(
        "<<rubric_item>>", render_rubric_item(criterion, points)
    )
    return [{"role": "user", "content": prompt}]


def parse_criteria_met(text: str | None) -> bool | None:
    """simple-evals' ``parse_json_to_dict`` then a boolean ``criteria_met``; ``None`` otherwise."""
    if not text:
        return None
    data = _json_object(text)
    if data is None:
        return None
    value = data.get("criteria_met")
    return value if isinstance(value, bool) else None


@dataclass(frozen=True)
class HealthBenchScore:
    raw_micros: int
    adjusted_micros: int
    met: int
    total: int


def healthbench_score(
    points: Sequence[int], met: Sequence[bool], response: str
) -> HealthBenchScore:
    """Σ points met / Σ positive points (unclipped; negative criteria subtract), and the
    length-adjusted score ``s - 2.94e-5 x (len(response) - 2000)``."""
    if len(points) != len(met) or not points:
        raise ValueError("one verdict per rubric item")
    possible = sum(p for p in points if p > 0)
    if possible <= 0:
        raise ValueError("a HealthBench item has at least one positive criterion")
    achieved = sum(p for p, ok in zip(points, met, strict=True) if ok)
    raw = Fraction(achieved, possible)
    adjusted = raw - HEALTHBENCH_PENALTY_PER_CHAR * (len(response) - HEALTHBENCH_LENGTH_CENTER)
    return HealthBenchScore(to_micros(raw), to_micros(adjusted), sum(met), len(met))


def clipped_mean_micros(values: Sequence[int]) -> int:
    """HealthBench's headline: the mean of per-item scores, clipped to [0, 1] (micros)."""
    if not values:
        raise ValueError("no values")
    mean = Fraction(sum(values), len(values))
    return max(0, min(MICROS, _round_half_away(mean)))


# ------------------------------------------------------------------------------- aggregates


def _round_half_away(value: Fraction) -> int:
    sign = -1 if value < 0 else 1
    magnitude = abs(value)
    whole = magnitude.numerator // magnitude.denominator
    if (magnitude - whole) * 2 >= 1:
        whole += 1
    return sign * whole


def mean_micros(values: Sequence[int]) -> int:
    if not values:
        raise ValueError("no values")
    return _round_half_away(Fraction(sum(values), len(values)))


def pass_any(values: Sequence[int]) -> int:
    """pass@k over one item's k samples of a binary grader: 1 if any sample scored 1."""
    return MICROS if any(v == MICROS for v in values) else 0


def pass_all(values: Sequence[int]) -> int:
    """pass^k: 1 if every sample scored 1."""
    return MICROS if values and all(v == MICROS for v in values) else 0


# ------------------------------------------------------------------------------- key scan


_WS = re.compile(r"\s+")


def normalize_text(text: str) -> str:
    """The scan's normal form: NFKC, case-folded, whitespace runs collapsed to one space, trimmed."""
    return _WS.sub(" ", unicodedata.normalize("NFKC", text).casefold()).strip()


def request_strings(value: Any) -> Iterator[str]:
    """Every string in a decoded JSON request (keys excluded), depth first."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from request_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from request_strings(item)


def scan_hits(body: Any, scan_list: Sequence[str]) -> list[int]:
    """Indexes of ``scan_list`` entries (already normalized) found in the body's strings."""
    haystack = "\x00".join(normalize_text(s) for s in request_strings(body))
    return [i for i, needle in enumerate(scan_list) if needle and needle in haystack]
