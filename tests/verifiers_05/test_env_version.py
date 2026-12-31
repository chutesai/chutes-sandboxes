"""The versions this directory runs with, and the word of each adapter about the other's."""

from importlib.metadata import version

import pytest


def test_the_environments_versions() -> None:
    assert version("verifiers") == "0.5.2"
    assert version("harbor") == "0.24.0"


def test_the_adapter_for_0_4_0_names_this_one() -> None:
    with pytest.raises(ImportError, match=r"For verifiers 0\.5 use chutes_sandboxes\.verifiers"):
        import chutes_sandboxes.runtime  # noqa: F401
