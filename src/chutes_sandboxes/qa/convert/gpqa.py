"""GPQA Diamond as simple-evals 652c89d0 runs it (``gpqa_eval.py``).

simple-evals keeps the CSV's row order, repeats the list ``n_repeats`` times, and draws one
permutation per entry, in order, from ``random.Random(0)`` (``rng.sample(range(4), 4)``). Sample
``r`` of row ``i`` is entry ``r * rows + i``, so the first k samples are the same draws whatever
``n_repeats`` is. The prompt is ``QUERY_TEMPLATE_MULTICHOICE.format(...)`` as one user message;
the key is each sample's correct letter, found as simple-evals finds it (``choices.index``).
"""

from __future__ import annotations

import random
from typing import Any

from chutes_sandboxes.qa.convert import Converted, SourceError
from chutes_sandboxes.qa.graders import LETTERS
from chutes_sandboxes.qa.pack import PackItem
from chutes_sandboxes.qa.templates import GPQA_QUERY_TEMPLATE

OPTION_COLUMNS = (
    "Correct Answer",
    "Incorrect Answer 1",
    "Incorrect Answer 2",
    "Incorrect Answer 3",
)
MAX_SAMPLES = 10  # simple-evals' command line runs 10 repeats by default


def permutations(rows: int, samples: int, seed: int = 0) -> list[list[int]]:
    """The draws simple-evals makes for ``rows`` rows repeated ``samples`` times, in order."""
    rng = random.Random(seed)  # noqa: S311 - reproduces the benchmark's shuffle, not security
    return [rng.sample(range(4), 4) for _ in range(rows * samples)]


def convert(config_id: str, rows: list[dict[str, Any]], samples: int = MAX_SAMPLES) -> Converted:
    if config_id != "gpqa-diamond":
        raise SourceError(f"unknown GPQA configuration {config_id!r}")
    for n, row in enumerate(rows):
        for column in ("Question", "Record ID", *OPTION_COLUMNS):
            if not isinstance(row.get(column), str) or not row[column]:
                raise SourceError(f"row {n + 1}: empty {column!r}")
    canaries = {row.get("Canary String") for row in rows}
    if len(canaries) != 1:
        raise SourceError("rows carry more than one canary string")
    canary = canaries.pop()
    draws = permutations(len(rows), samples)
    items = []
    for i, row in enumerate(rows):
        options = [row[c] for c in OPTION_COLUMNS]
        prompts, letters = [], []
        for r in range(samples):
            perm = draws[r * len(rows) + i]
            choices = [options[k] for k in perm]
            letters.append(LETTERS[choices.index(row["Correct Answer"])])
            text = GPQA_QUERY_TEMPLATE.format(
                A=choices[0], B=choices[1], C=choices[2], D=choices[3], Question=row["Question"]
            )
            prompts.append([{"role": "user", "content": text}])
        items.append(
            PackItem(
                item_id=row["Record ID"],
                messages=prompts,
                key={"letters": letters},
                per_sample=True,
                scan_strings=(),  # every option is in the prompt; the letters carry no meaning
                tags={"domain": row.get("High-level domain") or ""},
            )
        )
    return Converted(items, canary, {"rows": len(rows), "samples": samples})
