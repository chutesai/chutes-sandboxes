"""The current-verifiers environment's version assertion. This directory runs only in
an environment with verifiers 0.4.0 (which pins Harbor 0.24.0); anywhere else this fails."""

from importlib.metadata import version

import pytest


def test_current_verifiers_environment_versions() -> None:
    assert version("verifiers") == "0.4.0"
    assert version("harbor") == "0.24.0"


def test_the_runtime_for_0_5_names_this_one() -> None:
    with pytest.raises(ImportError, match=r"For verifiers 0\.4\.0 use chutes_sandboxes\.runtime"):
        import chutes_sandboxes.verifiers  # noqa: F401
