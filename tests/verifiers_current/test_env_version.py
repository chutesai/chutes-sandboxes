"""VERIF04: the current-verifiers environment's version assertion. This directory runs only in
an environment with verifiers 0.4.0 (which pins Harbor 0.24.0); anywhere else this fails."""

from importlib.metadata import version


def test_current_verifiers_environment_versions() -> None:
    assert version("verifiers") == "0.4.0"
    assert version("harbor") == "0.24.0"
