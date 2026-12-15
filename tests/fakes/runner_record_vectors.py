"""The QA runner record vector (record v2):
``tests/fixtures/runner_build_record/qa_v2.json``, owned
here, the producer of the ``qa`` record form; chutes-api takes a byte copy and holds its own
validator (``api/sandbox/runner_builds.py``) to the same cases.

Derived from the sandbox API's ``harbor`` valid case (``tests/fixtures/api/runner_builds_v2.json``,
the sandbox API's vector) with the QA image's form: ``harness`` ``qa``, ``image.repository``
``sandbox/runner/qa``, no task, no input, the lock ``envs/qa/uv.lock``, no payload. Cases, in the
vector's own form (``valid``: the record and its ``build_record_sha256``; ``invalid``: the record
and a text both validators' refusals contain):

* valid ``qa``;
* invalid ``qa_with_task``: the QA record with one task (a QA runner bakes none);
* invalid ``qa_under_harbor_repository``: the QA record under ``sandbox/runner/harbor``.

    python -m tests.fakes.runner_record_vectors --write   # rewrites the vector file
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
from typing import Any

from chutes_sandboxes.canonical import canonical_sha256

ROOT = Path(__file__).resolve().parents[2]
API_VECTOR = ROOT / "tests/fixtures/api/runner_builds_v2.json"
VECTOR = ROOT / "tests/fixtures/runner_build_record/qa_v2.json"
SCHEMA = "chutes.sandbox-runner-build-record-vectors.v1"
GENERATOR = "python -m tests.fakes.runner_record_vectors --write"
QA_LOCK_SHA256 = "5" * 64


def _harbor() -> dict[str, Any]:
    document = json.loads(API_VECTOR.read_text(encoding="utf-8"))
    (case,) = [c for c in document["valid"] if c["name"] == "harbor"]
    return copy.deepcopy(case["record"])


def qa_record() -> dict[str, Any]:
    record = _harbor()
    record["harness"] = "qa"
    record["image"]["repository"] = "sandbox/runner/qa"
    record["tasks"] = []
    record["inputs"] = []
    record["locks"] = [{"path": "envs/qa/uv.lock", "sha256": QA_LOCK_SHA256}]
    record["payloads"] = []
    record["guard_exceptions"] = []
    return record


def vectors() -> dict[str, Any]:
    valid = qa_record()
    with_task = qa_record()
    with_task["tasks"] = [_harbor()["tasks"][0]]
    other_repository = qa_record()
    other_repository["image"]["repository"] = "sandbox/runner/harbor"
    return {
        "generator": GENERATOR,
        "schema": SCHEMA,
        "rules": {
            "tasks": "a qa record's tasks are empty; every other harness's record holds at least one",
            "repository": "exactly sandbox/runner/<harness>",
        },
        "valid": [
            {"name": "qa", "record": valid, "build_record_sha256": canonical_sha256(valid)},
        ],
        "invalid": [
            {"name": "qa_with_task", "record": with_task, "refusal_contains": "tasks"},
            {
                "name": "qa_under_harbor_repository",
                "record": other_repository,
                "refusal_contains": "sandbox/runner/qa",
            },
        ],
    }


def vectors_text() -> str:
    return json.dumps(vectors(), indent=1, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="rewrite the vector file")
    args = parser.parse_args(argv)
    if args.write:
        VECTOR.parent.mkdir(parents=True, exist_ok=True)
        VECTOR.write_text(vectors_text(), encoding="utf-8")
    else:
        print(vectors_text(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
