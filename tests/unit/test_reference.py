"""This package's reference normaliser runs the cases of the sandbox API's
``test_docker_normalisation`` (chutes-api 0a0c9c62), copied into a fixture here."""

from __future__ import annotations

import json

import pytest

from chutes_sandboxes.reference import InvalidReference, normalize
from tests.conftest import REPO_ROOT

CASES = json.loads((REPO_ROOT / "tests/fixtures/reference_normalisation.json").read_text())


def test_the_fixture_carries_the_apis_six_cases() -> None:
    assert "test_docker_normalisation" in CASES["source"] and len(CASES["cases"]) == 6


@pytest.mark.parametrize(("source", "normalized"), CASES["cases"])
def test_docker_normalisation(source: str, normalized: str) -> None:
    assert normalize(source) == normalized


@pytest.mark.parametrize(
    "bad", ["", " python", "Python:3", "python@sha256:xyz", "python:bad tag", "a" * 513]
)
def test_malformed_references_are_refused(bad: str) -> None:
    with pytest.raises(InvalidReference):
        normalize(bad)
