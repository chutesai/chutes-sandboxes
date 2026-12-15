"""Converters: one pinned upstream file in, a pack's items out (``chutes_sandboxes.qa.pack``).

Each converter is a pure function of the rows it is given, in the file's order, so the same
pinned file always gives the same pack. The readers check the file's sha256 against
``qa/sources.json`` before a row is read. Parquet needs ``pyarrow`` (imported only when a parquet
source is read); CSV and JSON lines use the standard library.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from chutes_sandboxes.qa.pack import PackItem


class SourceError(ValueError):
    """A source file that is not the pinned one, or rows a converter refuses."""


@dataclass(frozen=True)
class Converted:
    items: list[PackItem]
    canary: str | None
    stats: dict[str, Any]


def sources() -> dict[str, Any]:
    data = resources.files("chutes_sandboxes.qa").joinpath("sources.json").read_text("utf-8")
    doc: dict[str, Any] = json.loads(data)
    return doc


def config_entry(config_id: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """(set id, the set's entry, the configuration's entry) for a hosted configuration."""
    for set_id, entry in sources()["sets"].items():
        if entry.get("hosted") and config_id in entry.get("configs", {}):
            return set_id, entry, entry["configs"][config_id]
    raise SourceError(f"{config_id!r} is not a hosted QA configuration")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_pinned(path: Path, source: dict[str, Any]) -> None:
    if file_sha256(path) != source["sha256"]:
        raise SourceError(
            f"{path.name} is not the pinned file ({source['repo']}@{source['revision'][:8]})"
        )


def read_csv(path: Path) -> list[dict[str, str]]:
    text = path.read_bytes().decode("utf-8")
    return list(csv.DictReader(io.StringIO(text, newline="")))


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    # split on "\n" only: str.splitlines also splits on U+2028, U+0085 etc., which JSON strings
    # may carry unescaped
    for line in path.read_bytes().decode("utf-8").split("\n"):
        if line.strip():
            rows.append(json.loads(line))
    return rows


def read_parquet(
    path: Path, columns: Sequence[str], optional: Sequence[str] = ()
) -> list[dict[str, Any]]:
    """``columns`` (all required) and those of ``optional`` the file has."""
    try:
        import pyarrow.parquet as pq  # noqa: PLC0415 - optional, only for parquet sources
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise SourceError("reading a parquet source needs pyarrow") from exc
    present = set(pq.read_schema(str(path)).names)
    missing = [c for c in columns if c not in present]
    if missing:
        raise SourceError(f"{path.name} lacks columns {missing}")
    wanted = [*columns, *(c for c in optional if c in present)]
    rows: list[dict[str, Any]] = pq.read_table(str(path), columns=wanted).to_pylist()
    return rows


def converter(name: str) -> Callable[[str, list[dict[str, Any]]], Converted]:
    from chutes_sandboxes.qa.convert import gpqa, graphwalks, healthbench, hle  # noqa: PLC0415

    table: dict[str, Callable[[str, list[dict[str, Any]]], Converted]] = {
        "gpqa": gpqa.convert,
        "hle": hle.convert,
        "healthbench_professional": healthbench.convert,
        "graphwalks": graphwalks.convert,
    }
    if name not in table:
        raise SourceError(f"no converter {name!r}")
    return table[name]


COLUMNS = {
    "hle": ("id", "question", "image", "answer", "answer_type", "category", "canary"),
    "graphwalks": ("prompt", "answer_nodes", "prompt_chars", "problem_type"),
}
OPTIONAL_COLUMNS = {"hle": ("partition",)}


def read_source(name: str, path: Path) -> list[dict[str, Any]]:
    """The rows of one pinned file, for converter ``name``."""
    if name == "gpqa":
        return list(read_csv(path))
    if name == "healthbench_professional":
        return read_jsonl(path)
    if name in COLUMNS:
        return read_parquet(path, COLUMNS[name], OPTIONAL_COLUMNS.get(name, ()))
    raise SourceError(f"no reader for {name!r}")
