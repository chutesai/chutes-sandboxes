"""Live canary: run on the stack, never simulated.

The stack config (JSON) names the collected evidence (``canary_scan_paths``: the runner journal
export, the trial directories, the posted results, the run's transcripts and outputs). The
canary values reach this process only through an inherited pipe (``canary_fd``) opened by the
memory-only process that holds them, one per line; they are never in a file.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.conftest import StackPrerequisiteMissing


@pytest.mark.stack
def test_live_canary_scan(stack_config: Path) -> None:
    config = json.loads(stack_config.read_text())
    paths = [Path(p) for p in config.get("canary_scan_paths", [])]
    fd = config.get("canary_fd")
    if not paths or fd is None:
        raise StackPrerequisiteMissing("canary_scan_paths and canary_fd are required")
    with os.fdopen(int(fd), "rb", closefd=True) as pipe:
        canaries = [line.rstrip(b"\n") for line in pipe if line.strip()]
    if not canaries:
        raise StackPrerequisiteMissing("no canary values on canary_fd")
    hits = []
    for path in paths:
        if not path.exists():
            raise StackPrerequisiteMissing(f"missing evidence: {path}")
        files = [path] if path.is_file() else [p for p in path.rglob("*") if p.is_file()]
        for item in files:
            data = item.read_bytes()
            hits += [str(item) for canary in canaries if canary in data]
    assert hits == []
