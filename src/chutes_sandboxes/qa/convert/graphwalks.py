"""GraphWalks (openai/graphwalks at be6cc6ec): the ``prompt`` column as one user message.

Rows have no id, so an item's id is its configuration and its row number in the pinned file. The
key is ``answer_nodes``. Tags: the problem type, the measured prompt length (``prompt_chars`` is
stale at this revision: it predates the rewording) and the upstream length bin.
"""

from __future__ import annotations

from typing import Any

from chutes_sandboxes.qa.convert import Converted, SourceError
from chutes_sandboxes.qa.pack import PackItem

CONFIGS = {"graphwalks-le128k": "le128k", "graphwalks-gt128k": "gt128k"}
PROBLEM_TYPES = ("bfs", "parents")


def length_bin(row: dict[str, Any]) -> str:
    """The upstream length bin, from ``prompt_chars`` (stale by a fixed rewording offset but
    constant within a bin): thousands of characters, rounded down (``"437k-chars"``). Lab
    subsets are unions of these bins (Gemini's "256k to 1M" BFS: the 437k and 1748k bins)."""
    return f"{int(row.get('prompt_chars') or 0) // 1000}k-chars"


def convert(config_id: str, rows: list[dict[str, Any]]) -> Converted:
    if config_id not in CONFIGS:
        raise SourceError(f"unknown GraphWalks configuration {config_id!r}")
    prefix = CONFIGS[config_id]
    items = []
    for n, row in enumerate(rows):
        prompt, nodes = row.get("prompt"), row.get("answer_nodes")
        if not isinstance(prompt, str) or not prompt:
            raise SourceError(f"row {n + 1}: empty prompt")
        if not isinstance(nodes, list) or not all(isinstance(x, str) for x in nodes):
            raise SourceError(f"row {n + 1}: answer_nodes is not a list of strings")
        if row.get("problem_type") not in PROBLEM_TYPES:
            raise SourceError(f"row {n + 1}: unknown problem type")
        scan = (", ".join(nodes),) if len(nodes) >= 2 else ()
        items.append(
            PackItem(
                item_id=f"{prefix}-{n:04d}",
                messages=[{"role": "user", "content": prompt}],
                key={"answer_nodes": list(nodes)},
                scan_strings=scan,
                tags={
                    "problem_type": row["problem_type"],
                    "length_bin": length_bin(row),
                    "type_bin": f"{row['problem_type']}:{length_bin(row)}",
                    "chars": len(prompt),
                    "upstream_bin_chars": int(row.get("prompt_chars") or 0),
                },
            )
        )
    return Converted(items, None, {"rows": len(rows)})
