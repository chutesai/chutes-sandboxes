"""Humanity's Last Exam (and HLE-Diamond), text-only, as centerforaisafety/hle 22ed3074 runs it.

The official request is the system prompt (``SYSTEM_PROMPT``) and one user message whose content is
a list of parts: the question's text part, plus an image part when ``image`` is not empty. This
round is text-only: rows whose ``image`` is not empty are left out (counted in the stats), so every
prompt is ``[system, user[text]]``. The key is the answer and its type; the judge reads the
question from the prompt record.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from chutes_sandboxes.qa.convert import Converted, SourceError
from chutes_sandboxes.qa.pack import PackItem
from chutes_sandboxes.qa.templates import HLE_SYSTEM_PROMPT

CONFIGS = ("hle-text", "hle-diamond-text")
ANSWER_TYPES = ("exactMatch", "multipleChoice")


def messages(question: str) -> list[dict[str, Any]]:
    return [
        {"role": "system", "content": HLE_SYSTEM_PROMPT},
        {"role": "user", "content": [{"type": "text", "text": question}]},
    ]


def question_of(prompt_messages: list[dict[str, Any]]) -> str:
    """The question text of an HLE prompt (``messages``'s user text part)."""
    user = prompt_messages[-1]
    parts = user["content"]
    if user.get("role") != "user" or not isinstance(parts, list) or len(parts) != 1:
        raise SourceError("not an HLE text prompt")
    text = parts[0].get("text")
    if parts[0].get("type") != "text" or not isinstance(text, str):
        raise SourceError("not an HLE text prompt")
    return text


def convert(config_id: str, rows: list[dict[str, Any]]) -> Converted:
    if config_id not in CONFIGS:
        raise SourceError(f"unknown HLE configuration {config_id!r}")
    canaries = Counter(row.get("canary") for row in rows)
    if len(canaries) != 1:
        raise SourceError("rows carry more than one canary string")
    canary = next(iter(canaries))
    items, skipped_image = [], 0
    for n, row in enumerate(rows):
        if row.get("image"):
            skipped_image += 1
            continue
        question, answer = row.get("question"), row.get("answer")
        if (
            not isinstance(question, str)
            or not question
            or not isinstance(answer, str)
            or not answer
        ):
            raise SourceError(f"row {n + 1}: empty question or answer")
        if row.get("answer_type") not in ANSWER_TYPES:
            raise SourceError(f"row {n + 1}: unknown answer type")
        tags = {"category": row.get("category") or "", "answer_type": row["answer_type"]}
        if row.get("partition"):
            tags["partition"] = row["partition"]
        items.append(
            PackItem(
                item_id=row["id"],
                messages=messages(question),
                key={"answer": answer, "answer_type": row["answer_type"]},
                scan_strings=(answer,),
                tags=tags,
            )
        )
    stats = {"rows": len(rows), "text_only": len(items), "with_image_left_out": skipped_image}
    return Converted(items, canary, stats)
