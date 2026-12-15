"""The leak check's exact-file exception list, ``chutes.sandbox-leak-exceptions.v1``.


Some tasks ship an input file to the agent whose byte-identical copy the task's separate verifier
keeps in ``tests/`` as its untampered reference. The set's catalog data lists those files per task,
generated from the pinned tree (``catalog/tb34/leak-exceptions.json``, Terminal-Bench-Science's
``catalog/bench/tbsci/leak-exceptions.json``; the Terminal-Bench 2 and 2.1 list takes the same
form).

- The caller gives the list by path and pins its sha256; a file whose bytes hash otherwise is
  refused, and so is a list that does not validate or repeats a JSON key.
- A list's set names the pin it was generated from; it applies only to an image built from that
  same catalog pin.
- Each entry is checked against the task's tree before it is used (``check_tree`` on the builder,
  once the fetched tree equals the catalog's; ``check_tests`` on the trusted side): every
  ``tests_paths`` file, and an ``environment_path`` file or a ``fetched`` entry's ``pin_file`` line,
  must give the entry's sha256 (and size). An entry that names one file but carries another
  file's sha256 refuses the task.
- For an agent image (``base``, ``agent_ready`` or ``openshell_ready``) of a listed task, the
  content match is skipped for exactly that task's listed sha256s:
  - an ``environment_path`` entry is a (set, task, sha256) pair: its bytes pass at any image path
    outside ``/tests`` (the exception is defined by the file's bytes; the v1 form names the source
    path, not where the Dockerfile puts it);
  - a ``fetched`` entry is bound to its ``image_path``: the same bytes at any other path are
    refused, unless an ``environment_path`` entry lists them for the same task.
- Nothing else changes. The ``/tests`` path rule, a hardlink into ``/tests``, the test-patch rule,
  the 256-byte floor and every other file stay checked. A listed sha256 at another set or task, or
  in a grader image (``grader_ready``), is refused.
- Every skipped match is an overlap ``{image_path, sha256}``; the build record lists them as
  ``test_file_overlap``.
"""

from __future__ import annotations

import hashlib
import json
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema

from chutes_sandboxes_builder.leakcheck import (
    MIN_CONTENT_MATCH_BYTES,
    is_under_tests,
    normalise_member,
)

SCHEMA_ID = "chutes.sandbox-leak-exceptions.v1"
# The images an agent works in (record.AGENT_IMAGE_VARIANTS; openshell_ready holds its
# agent_ready's layers); ``grader_ready`` is a grader image and takes no exception.
AGENT_IMAGE_VARIANTS = ("base", "agent_ready", "openshell_ready")
MAX_LIST_BYTES = 8 * 1024 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SET_ID = "^[a-z0-9][a-z0-9_-]{0,63}$"
_TASK_ID = "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"

_ENTRY: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["set_id", "task_id", "sha256", "size", "tests_paths", "reason"],
    "oneOf": [{"required": ["environment_path"]}, {"required": ["fetched"]}],
    "properties": {
        "set_id": {"type": "string", "pattern": _SET_ID},
        "task_id": {"type": "string", "pattern": _TASK_ID},
        "sha256": {"type": "string", "pattern": _SHA256.pattern},
        "size": {"type": "integer", "minimum": MIN_CONTENT_MATCH_BYTES},
        # The file in the task's tree that the environment build copies into the image.
        "environment_path": {"type": "string", "pattern": "^environment/", "maxLength": 1024},
        # A file the environment build fetches at a pinned sha256, and the image path it lands at.
        "fetched": {
            "type": "object",
            "additionalProperties": False,
            "required": ["image_path", "name", "pin_file"],
            "properties": {
                "image_path": {"type": "string", "pattern": "^/", "maxLength": 4096},
                "name": {"type": "string", "minLength": 1, "maxLength": 1024},
                "pin_file": {"type": "string", "pattern": "^environment/", "maxLength": 1024},
            },
        },
        "tests_paths": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "pattern": "^tests/", "maxLength": 1024},
        },
        "reason": {"type": "string", "minLength": 1},
    },
}

LIST_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": SCHEMA_ID,
    "type": "object",
    "additionalProperties": False,
    "required": ["schema", "basis", "rule", "min_bytes", "sets"],
    "properties": {
        "schema": {"const": SCHEMA_ID},
        "basis": {"type": "string"},
        "rule": {"type": "string"},
        # The leak check's floor; a list never moves it.
        "min_bytes": {"const": MIN_CONTENT_MATCH_BYTES},
        "sets": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["set_id", "pin", "entries"],
                "properties": {
                    "set_id": {"type": "string", "pattern": _SET_ID},
                    # A git commit, or a generated set's archive sha256.
                    "pin": {"type": "string", "pattern": "^([0-9a-f]{40}|[0-9a-f]{64})$"},
                    "entries": {"type": "array", "items": _ENTRY},
                },
            },
        },
    },
}


class LeakExceptionsRefused(ValueError):
    """The exception list is not the pinned file, does not validate, or does not fit the build."""


def _no_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``json.loads``'s object hook: a repeated key is refused, never "the last one wins"."""
    doc: dict[str, Any] = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError(f"repeated key {key!r}")
        doc[key] = value
    return doc


def _tree_file(root: Path, listed: str, prefix: str, task_id: str) -> Path:
    """The regular file ``listed`` (``<prefix>...``, relative to the task) names under ``root``:
    a normalised path, no link at its end, and nothing that resolves outside ``root``."""
    rest = listed[len(prefix) :] if listed.startswith(prefix) else ""
    parts = PurePosixPath(rest).parts
    if not parts or "/".join(parts) != rest or any(p in ("..", ".") for p in parts):
        raise LeakExceptionsRefused(
            f"{task_id}: {listed!r} is not a normalised path under {prefix}"
        )
    path = root.joinpath(*parts)
    try:
        if not stat.S_ISREG(path.lstat().st_mode) or not path.resolve(strict=True).is_relative_to(
            root.resolve(strict=True)
        ):
            raise LeakExceptionsRefused(
                f"{task_id}: {listed} is not a regular file of the task's {prefix}"
            )
    except OSError:
        raise LeakExceptionsRefused(f"{task_id}: {listed} is not in the task's tree") from None
    return path


def _file_digest(path: Path) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    try:
        with open(path, "rb") as handle:
            while chunk := handle.read(1 << 20):
                digest.update(chunk)
                size += len(chunk)
    except OSError as exc:
        raise LeakExceptionsRefused(f"{path.name} cannot be read ({type(exc).__name__})") from None
    return digest.hexdigest(), size


def _pinned_in(pin_file: Path, name: str) -> str:
    """The sha256 a ``sha256sum``-form file gives ``name`` ("<sha256>  <name>" or " *<name>")."""
    try:
        text = pin_file.read_text()
    except (OSError, UnicodeDecodeError) as exc:
        raise LeakExceptionsRefused(
            f"{pin_file.name} cannot be read ({type(exc).__name__})"
        ) from None
    found = {
        m.group(2): m.group(1)
        for m in (re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line) for line in text.splitlines())
        if m
    }
    return found.get(name, "")


@dataclass
class Exemption:
    """The exact files one agent image may hold although a ``tests/`` file has the same sha256:
    sha256 -> the image paths it is let through at (``None``: any path outside ``/tests``). Each
    match it lets through is kept as an overlap."""

    files: dict[str, frozenset[str] | None]
    overlaps: set[tuple[str, str]] = field(default_factory=set)

    def allows(self, path: str, digest: str) -> bool:
        if digest not in self.files:
            return False
        paths = self.files[digest]
        if paths is not None and path not in paths:
            return False
        self.overlaps.add((path, digest))
        return True

    def overlap(self) -> list[dict[str, str]]:
        """The build record's ``test_file_overlap``: sorted by image path, then sha256."""
        return [{"image_path": p, "sha256": d} for p, d in sorted(self.overlaps)]


@dataclass(frozen=True)
class LeakExceptions:
    sha256: str
    pins: dict[str, str]  # set_id -> the pin the set's entries were generated from
    files: dict[tuple[str, str], dict[str, frozenset[str] | None]]  # (set, task) -> Exemption.files
    entries: dict[tuple[str, str], tuple[dict[str, Any], ...]]  # (set, task) -> its entries

    @classmethod
    def load(cls, path: Path, sha256: str) -> LeakExceptions:
        """The list at ``path``, whose bytes must hash to the pinned ``sha256``."""
        try:
            with open(path, "rb") as handle:
                data = handle.read(MAX_LIST_BYTES + 1)
        except OSError as exc:
            raise LeakExceptionsRefused(
                f"the exception list cannot be read ({type(exc).__name__})"
            ) from None
        return cls.parse(data, sha256)

    @classmethod
    def parse(cls, data: bytes, sha256: str) -> LeakExceptions:
        if not _SHA256.match(sha256 or ""):
            raise LeakExceptionsRefused("the exception list's sha256 must be 64 lowercase hex")
        if len(data) > MAX_LIST_BYTES:
            raise LeakExceptionsRefused("the exception list is over its size cap")
        if hashlib.sha256(data).hexdigest() != sha256:
            raise LeakExceptionsRefused("the exception list's sha256 is not the pinned one")
        try:
            doc = json.loads(data, object_pairs_hook=_no_repeated_keys)
            jsonschema.validate(doc, LIST_SCHEMA, cls=jsonschema.Draft202012Validator)
        except (ValueError, jsonschema.ValidationError) as exc:
            raise LeakExceptionsRefused(f"invalid exception list: {str(exc)[:200]}") from None
        return cls._from_document(doc, sha256)

    @classmethod
    def _from_document(cls, doc: dict[str, Any], sha256: str) -> LeakExceptions:
        """From a document that validated against LIST_SCHEMA."""
        pins: dict[str, str] = {}
        files: dict[tuple[str, str], dict[str, frozenset[str] | None]] = {}
        entries: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for set_doc in doc["sets"]:
            set_id = set_doc["set_id"]
            if set_id in pins:
                raise LeakExceptionsRefused(f"the exception list names {set_id} twice")
            pins[set_id] = set_doc["pin"]
            for entry in set_doc["entries"]:
                if entry["set_id"] != set_id:
                    raise LeakExceptionsRefused(f"an entry of {set_id} names {entry['set_id']}")
                at: frozenset[str] | None = None
                if "fetched" in entry:
                    image_path = entry["fetched"]["image_path"]
                    if normalise_member(image_path) != image_path or is_under_tests(image_path):
                        raise LeakExceptionsRefused(
                            f"{entry['task_id']}: image path {image_path!r} is not a normalised "
                            "path outside /tests"
                        )
                    at = frozenset({image_path})
                entries.setdefault((set_id, entry["task_id"]), []).append(entry)
                task_files = files.setdefault((set_id, entry["task_id"]), {})
                if entry["sha256"] in task_files:
                    known = task_files[entry["sha256"]]
                    # An entry valid at any path covers the others; otherwise the paths add up.
                    at = None if known is None or at is None else known | at
                task_files[entry["sha256"]] = at
        return cls(
            sha256=sha256,
            pins=pins,
            files=files,
            entries={key: tuple(found) for key, found in entries.items()},
        )

    def check_tree(self, set_id: str, task_id: str, task_dir: Path) -> None:
        """The builder's check, on the fetched task tree that equals the catalog's: each of the
        task's entries names files of this tree that give its sha256 and size (``tests_paths``;
        an ``environment_path``), or, for a ``fetched`` entry, its ``pin_file`` pins that sha256
        for its ``name``. Otherwise ``LeakExceptionsRefused``."""
        self.check_tests(set_id, task_id, task_dir / "tests")
        environment = task_dir / "environment"
        for entry in self.entries.get((set_id, task_id), ()):
            if "environment_path" in entry:
                path = _tree_file(environment, entry["environment_path"], "environment/", task_id)
                if _file_digest(path) != (entry["sha256"], entry["size"]):
                    raise LeakExceptionsRefused(
                        f"{task_id}: {entry['environment_path']} does not have the entry's "
                        "sha256 and size"
                    )
            else:
                fetched = entry["fetched"]
                pin_file = _tree_file(environment, fetched["pin_file"], "environment/", task_id)
                if _pinned_in(pin_file, fetched["name"]) != entry["sha256"]:
                    raise LeakExceptionsRefused(
                        f"{task_id}: {fetched['pin_file']} does not pin the entry's sha256 for "
                        f"{fetched['name']}"
                    )

    def check_tests(self, set_id: str, task_id: str, tests_dir: Path | None) -> None:
        """Each of the task's entries' ``tests_paths`` is a file of ``tests_dir`` (the task's
        ``tests/``) with the entry's sha256 and size (the trusted side's check, and the builder's
        first)."""
        listed = self.entries.get((set_id, task_id), ())
        if not listed:
            return
        if tests_dir is None:
            raise LeakExceptionsRefused(f"{task_id}: the task's tests/ is needed to check the list")
        for entry in listed:
            for tests_path in entry["tests_paths"]:
                path = _tree_file(tests_dir, tests_path, "tests/", task_id)
                if _file_digest(path) != (entry["sha256"], entry["size"]):
                    raise LeakExceptionsRefused(
                        f"{task_id}: {tests_path} does not have the entry's sha256 and size"
                    )

    def exemption(self, set_id: str, task_id: str, variant: str, pin: str) -> Exemption | None:
        """The exemption for one image built from ``pin``, or ``None`` when no entry applies:
        another set or task, or a grader image."""
        if set_id not in self.pins:
            return None
        if self.pins[set_id] != pin:
            raise LeakExceptionsRefused(
                f"the exception list's {set_id} entries are for pin {self.pins[set_id][:12]}, "
                f"not the catalog's {pin[:12]}"
            )
        if variant not in AGENT_IMAGE_VARIANTS:
            return None
        task_files = self.files.get((set_id, task_id))
        return Exemption(dict(task_files)) if task_files else None
