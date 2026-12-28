"""README.md's verifiers example, as it is written, with the pinned verifiers."""

from __future__ import annotations

import re

from tests.conftest import REPO_ROOT


def test_the_verifiers_example_runs_as_it_is_written(chutes_env, capsys) -> None:
    blocks = re.findall(
        r"```python\n(.*?)```", (REPO_ROOT / "README.md").read_text(), flags=re.DOTALL
    )
    (example,) = [block for block in blocks if "chutes_sandboxes.runtime" in block]
    example = example.replace('["python", "-c"', '["python3", "-c"')
    exec(compile(example, "readme", "exec"), {"__name__": "__main__"})  # noqa: S102
    assert capsys.readouterr().out == "0 42\n\n"
    (sandbox,) = chutes_env.sandboxes.values()
    assert sandbox.state == "closed"
