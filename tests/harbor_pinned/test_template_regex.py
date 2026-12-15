"""This package's template regex equals Harbor's (hb:utils/env.py:4, unchanged in 0.25.0)."""

from harbor.utils import env as harbor_env

from chutes_sandboxes.credentials import HARBOR_TEMPLATE_PATTERN


def test_template_regex_equals_harbor() -> None:
    patterns = [v.pattern for v in vars(harbor_env).values() if hasattr(v, "pattern")]
    assert HARBOR_TEMPLATE_PATTERN in patterns
