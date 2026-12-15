"""HealthBench Professional (openai/healthbench-professional at 349962fd), as published.

The prompt is the conversation's messages (role and content only), ending with the user's turn.
The key is the rubric: each criterion's text and points. The physician's reference response is
not carried: grading does not use it, and it must never reach the evaluated model.
"""

from __future__ import annotations

from typing import Any

from chutes_sandboxes.qa.convert import Converted, SourceError
from chutes_sandboxes.qa.pack import PackItem

ROLES = ("user", "assistant", "system")


def convert(config_id: str, rows: list[dict[str, Any]]) -> Converted:
    if config_id != "healthbench-professional":
        raise SourceError(f"unknown HealthBench configuration {config_id!r}")
    canaries = {row.get("canary_string") for row in rows}
    if len(canaries) != 1:
        raise SourceError("rows carry more than one canary string")
    canary = canaries.pop()
    items = []
    for n, row in enumerate(rows):
        msgs = row.get("conversation", {}).get("messages")
        if not isinstance(msgs, list) or not msgs or msgs[-1].get("role") != "user":
            raise SourceError(f"row {n + 1}: the conversation does not end with the user")
        prompt = []
        for m in msgs:
            if m.get("role") not in ROLES or not isinstance(m.get("content"), str):
                raise SourceError(f"row {n + 1}: a message is not text with a known role")
            prompt.append({"role": m["role"], "content": m["content"]})
        rubric = []
        for item in row.get("rubric_items") or []:
            points = item.get("points")
            text = item.get("criterion_text")
            if isinstance(points, bool) or not isinstance(points, int) or not isinstance(text, str):
                raise SourceError(f"row {n + 1}: a rubric item is not text and integer points")
            rubric.append({"criterion": text, "points": points})
        if not any(r["points"] > 0 for r in rubric):
            raise SourceError(f"row {n + 1}: no positive criterion")
        items.append(
            PackItem(
                item_id=row["id"],
                messages=prompt,
                key={"rubric": rubric},
                scan_strings=tuple(r["criterion"] for r in rubric),
                tags={
                    "use_case": row.get("use_case") or "",
                    "type": row.get("type") or "",
                    "difficulty": row.get("difficulty") or "",
                },
            )
        )
    return Converted(
        items, canary, {"rows": len(rows), "rubric_items": sum(len(i.key["rubric"]) for i in items)}
    )
