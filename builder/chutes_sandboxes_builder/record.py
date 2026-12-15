"""Build record ``chutes.sandbox-build-record.v1`` (SL-14).

``build_record_sha256 = sha256(canonical(record))``. ``image.mirror`` is the sandbox runtime's
measured ``:5002`` endpoint string (the value the sandbox API sends as ``SANDBOX_IMAGE_MIRROR``),
always given by the caller: no stack's address is a default. ``image.repository`` is
``sandbox/tasks/<set>/<task>/<variant>``.

An ``openshell_ready`` record (a task's agent_ready image made fit for a hosted OpenShell agent
sandbox, ``recipes/openshell.py``) carries ``openshell``, and no other record does: the agent_ready
digest it was built over, the WorkingDir, the identity and each agent CLI with its executable's
sha256 and its tarballs' sha256s. Every other record is unchanged.
"""

from __future__ import annotations

import re
from typing import Any

import jsonschema

from chutes_sandboxes.canonical import canonical_bytes, canonical_sha256

SCHEMA_ID = "chutes.sandbox-build-record.v1"
VARIANTS = ("base", "agent_ready", "grader_ready", "openshell_ready")
# The images an agent works in (``test_file_overlap`` is theirs only).
AGENT_IMAGE_VARIANTS = ("base", "agent_ready", "openshell_ready")
# A separate verifier's image holds its tests by design (Harbor's separate mode: the verifier image
# owns /tests). Such a task's grader_ready is the only record with ``tests_included`` true
# (the
# verifier image is registered as the task's grader image). It never runs as an agent image.
SEPARATE_VERIFIER_SETS = ("terminal-bench-3", "terminal-bench-4", "terminal-bench-4-1")
# DeepSWE v1.1 has Harbor's separate verifier on every task too (its verifier
# image is tests/Dockerfile over the task image), and so has Terminal-Bench-Science 0.1 (its
# tests/Dockerfile, built from tests/). Kept beside TB34's list, which stays as it is.
BENCH_SEPARATE_VERIFIER_SETS = ("deepswe-1-1", "terminal-bench-science")
TESTS_INCLUDED_SETS = SEPARATE_VERIFIER_SETS + BENCH_SEPARATE_VERIFIER_SETS
_SEG = r"[a-z0-9][a-z0-9._-]{0,127}"
_SHA256_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_OPENSHELL: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["agent_ready_digest", "workdir", "identity", "agent_clis"],
    "properties": {
        "agent_ready_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
        "workdir": {"type": "string", "pattern": "^/[^\\x00]*$", "maxLength": 4096},
        "identity": {"const": "1000:1000"},
        "agent_clis": {
            "type": "array",
            "minItems": 1,
            "maxItems": 8,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "version", "binary", "binary_sha256", "tarballs"],
                "properties": {
                    "name": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"},
                    "version": {"type": "string", "pattern": "^[0-9A-Za-z.+-]{1,64}$"},
                    "binary": {"type": "string", "pattern": "^/", "maxLength": 4096},
                    "binary_sha256": _SHA256_HEX,
                    "tarballs": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 8,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["name", "sha256"],
                            "properties": {
                                "name": {
                                    "type": "string",
                                    "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
                                },
                                "sha256": _SHA256_HEX,
                            },
                        },
                    },
                },
            },
        },
    },
}

RECORD_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": SCHEMA_ID,
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema",
        "set_id",
        "task_id",
        "variant",
        "source",
        "recipe_sha256",
        "image",
        "tests_included",
        "builder",
    ],
    "properties": {
        "schema": {"const": SCHEMA_ID},
        "set_id": {"type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,63}$"},
        "task_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"},
        "variant": {"enum": list(VARIANTS)},
        "source": {
            "type": "object",
            "additionalProperties": False,
            "required": ["repository", "commit", "path", "tree_sha256"],
            "properties": {
                "repository": {"type": "string", "minLength": 1, "maxLength": 512},
                # A git commit, or a generated set's archive sha256.
                "commit": {"type": "string", "pattern": "^([0-9a-f]{12,40}|[0-9a-f]{64})$"},
                "path": {"type": "string", "maxLength": 512},
                "tree_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
        },
        "recipe_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "image": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "mirror",
                "repository",
                "manifest_digest",
                "config_digest",
                "platform",
                "uncompressed_bytes",
            ],
            "properties": {
                "mirror": {"type": "string", "pattern": "^[A-Za-z0-9.-]+:[0-9]{1,5}$"},
                "repository": {
                    "type": "string",
                    "pattern": f"^sandbox/tasks/{_SEG}/{_SEG}/({'|'.join(VARIANTS)})$",
                },
                "manifest_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "config_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "platform": {"const": "linux/amd64"},
                "uncompressed_bytes": {"type": "integer", "minimum": 0},
            },
        },
        "tests_included": {"type": "boolean"},
        # An agent image's files that equal a tests/ file and that the exact-file exception list
        # let through (leakexceptions.py): each image path and sha256, sorted. Absent when
        # there is none, so every other record is unchanged.
        "test_file_overlap": {
            "type": "array",
            "minItems": 1,
            "maxItems": 1000,
            "uniqueItems": True,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["image_path", "sha256"],
                "properties": {
                    "image_path": {"type": "string", "pattern": "^/", "maxLength": 4096},
                    "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                },
            },
        },
        # openshell_ready only (``validate_record``).
        "openshell": _OPENSHELL,
        "builder": {
            "type": "object",
            "additionalProperties": False,
            "required": ["vm", "started_at", "ended_at", "chutes_sandboxes_commit"],
            "properties": {
                # sbx-tb-<n>; the second name is the earlier builders' (catalog 10's records),
                # which still validate. A new record takes sbx-tb-<n> only (``make_record``).
                "vm": {"type": "string", "pattern": "^(sbx-tb|aff-sbx-tb)-[0-9]{1,4}$"},
                "started_at": {"type": "string"},
                "ended_at": {"type": "string"},
                "chutes_sandboxes_commit": {"type": "string", "pattern": "^[0-9a-f]{12,40}$"},
            },
        },
    },
}


# The builder of a record made now; the schema also admits the earlier builders' name.
NEW_RECORD_VM = re.compile(r"sbx-tb-[0-9]{1,4}")


def repository_for(set_id: str, task_id: str, variant: str) -> str:
    """``sandbox/tasks/<set>/<task>/<variant>``; registry path segments are lower-case."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant!r}")
    segs = [set_id.lower(), task_id.lower()]
    for seg in segs:
        if not re.fullmatch(_SEG, seg) or ".." in seg:
            raise ValueError(f"unsafe repository segment {seg!r}")
    return f"sandbox/tasks/{segs[0]}/{segs[1]}/{variant}"


def validate_record(record: dict[str, Any]) -> None:
    jsonschema.validate(record, RECORD_SCHEMA, cls=jsonschema.Draft202012Validator)
    canonical_bytes(record)
    _validate_overlap(record)
    expected = repository_for(record["set_id"], record["task_id"], record["variant"])
    if record["image"]["repository"] != expected:
        raise jsonschema.ValidationError(f"image.repository must be {expected!r}")
    if ("openshell" in record) is not (record["variant"] == "openshell_ready"):
        raise jsonschema.ValidationError("openshell is exactly an openshell_ready record's")
    holds_tests = record["variant"] == "grader_ready" and record["set_id"] in TESTS_INCLUDED_SETS
    if record["tests_included"] is not holds_tests:
        raise jsonschema.ValidationError(
            "tests_included is true exactly for a separate verifier's grader_ready "
            f"({', '.join(TESTS_INCLUDED_SETS)})"
        )


def _validate_overlap(record: dict[str, Any]) -> None:
    """``test_file_overlap`` only on an agent image (``AGENT_IMAGE_VARIANTS``), sorted."""
    overlap = record.get("test_file_overlap")
    if overlap is None:
        return
    if record["variant"] not in AGENT_IMAGE_VARIANTS or record["tests_included"]:
        raise jsonschema.ValidationError("test_file_overlap is for an agent image only")
    if overlap != sorted(overlap, key=lambda o: (o["image_path"], o["sha256"])):
        raise jsonschema.ValidationError("test_file_overlap must be sorted by image_path, sha256")


def build_record_sha256(record: dict[str, Any]) -> str:
    validate_record(record)
    return canonical_sha256(record)


def make_record(
    *,
    set_id: str,
    task_id: str,
    variant: str,
    source: dict[str, str],
    recipe_sha256: str,
    manifest_digest: str,
    config_digest: str,
    uncompressed_bytes: int,
    vm: str,
    started_at: str,
    ended_at: str,
    commit: str,
    mirror: str,
    test_file_overlap: list[dict[str, str]] | None = None,
    openshell: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not NEW_RECORD_VM.fullmatch(vm):
        raise ValueError("a new record's builder is sbx-tb-<n>")
    record = {
        "schema": SCHEMA_ID,
        "set_id": set_id,
        "task_id": task_id,
        "variant": variant,
        "source": dict(source),
        "recipe_sha256": recipe_sha256,
        "image": {
            "mirror": mirror,
            "repository": repository_for(set_id, task_id, variant),
            "manifest_digest": manifest_digest,
            "config_digest": config_digest,
            "platform": "linux/amd64",
            "uncompressed_bytes": uncompressed_bytes,
        },
        "tests_included": variant == "grader_ready" and set_id in TESTS_INCLUDED_SETS,
        "builder": {
            "vm": vm,
            "started_at": started_at,
            "ended_at": ended_at,
            "chutes_sandboxes_commit": commit,
        },
    }
    if test_file_overlap:
        record["test_file_overlap"] = sorted(
            (dict(o) for o in test_file_overlap), key=lambda o: (o["image_path"], o["sha256"])
        )
    if openshell is not None:
        record["openshell"] = openshell
    validate_record(record)
    return record
