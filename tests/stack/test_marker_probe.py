"""A minimal stack-marked test used by the marker tests."""

import pytest


@pytest.mark.stack
def test_marker_probe(stack_config) -> None:
    assert stack_config.is_file()
