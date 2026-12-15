"""Builder VM names: new builds, runner images and records name an ``sbx-tb-<n>`` builder; a
task-image record made earlier names the earlier builders' name and still validates."""

import json
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_builder import record as rec

REPO_ROOT = Path(__file__).resolve().parents[2]
EARLIER = REPO_ROOT / "tests/fixtures/catalog/x1/records/regex-log.agent_ready.record.json"
OLD_NAME = "aff-" + "sbx-tb-1128"


def _new(vm: str) -> dict:
    return rec.make_record(
        set_id="terminal-bench-2",
        task_id="regex-log",
        variant="agent_ready",
        source={
            "repository": "https://example.invalid/r.git",
            "commit": "a" * 40,
            "path": "t",
            "tree_sha256": "f" * 64,
        },
        recipe_sha256="b" * 64,
        manifest_digest="sha256:" + "c" * 64,
        config_digest="sha256:" + "d" * 64,
        uncompressed_bytes=1,
        vm=vm,
        started_at="2026-12-11T00:00:00Z",
        ended_at="2026-12-11T00:01:00Z",
        commit="e" * 40,
        mirror="10.0.0.1:5002",
    )


def test_an_earlier_record_still_validates() -> None:
    record = json.loads(EARLIER.read_text())
    assert record["builder"]["vm"].startswith("aff-")
    rec.validate_record(record)


def test_a_new_record_takes_an_sbx_tb_builder_only() -> None:
    assert _new("sbx-tb-1128")["builder"]["vm"] == "sbx-tb-1128"
    with pytest.raises(ValueError, match="a new record's builder is sbx-tb-<n>"):
        _new(OLD_NAME)


@pytest.mark.parametrize("vm", ["sbx-tb-", "sbx-tb-12345", "tb-1", "sbx-tb-1x"])
def test_a_record_naming_another_builder_is_refused(vm: str) -> None:
    record = json.loads(EARLIER.read_text())
    record["builder"]["vm"] = vm
    with pytest.raises(jsonschema.ValidationError):
        rec.validate_record(record)
