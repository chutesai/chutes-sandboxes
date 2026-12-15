"""openshell_ready's batch wiring: the agent CLI store a builder is given, the stand-in
tarballs under the names their pins give."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from chutes_sandboxes_builder.recipes import openshell

from tests.unit import test_build_openshell as shell_tests


@pytest.fixture
def store(tmp_path, monkeypatch) -> Path:
    """The stand-in tarballs' store, the pins moved to their bytes (test_build_openshell's)."""
    data = shell_tests._tarball_bytes()
    clis = tuple(
        dataclasses.replace(
            cli,
            binary_sha256=shell_tests._sha(shell_tests.BINARY_BYTES[cli.name]),
            tarballs=tuple(
                dataclasses.replace(t, sha256=shell_tests._sha(data[t.name])) for t in cli.tarballs
            ),
        )
        for cli in openshell.AGENT_CLIS
    )
    monkeypatch.setattr(openshell, "AGENT_CLIS", clis)
    root = tmp_path / "agent-clis"
    root.mkdir()
    for raw in data.values():
        (root / f"{shell_tests._sha(raw)}.tgz").write_bytes(raw)
    return root
