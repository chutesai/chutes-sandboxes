"""The Harbor environment's runtime version assertion."""

from importlib.metadata import PackageNotFoundError, version

import pytest


def test_harbor_environment_versions() -> None:
    import harbor

    assert version("harbor") == "0.25.0"
    assert harbor.__version__ == "0.25.0"
    with pytest.raises(PackageNotFoundError):
        version("verifiers")
