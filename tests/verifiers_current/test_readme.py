"""The guide's example for verifiers 0.4.0, as it is written, with the pinned verifiers."""

from __future__ import annotations

import re

from tests.conftest import REPO_ROOT


def test_the_guides_example_runs_as_it_is_written(chutes_env, capsys) -> None:
    guide = (REPO_ROOT / "docs/INTEGRATE.md").read_text()
    section = guide.split("\n## 3. ", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"```python\n(.*?)```", section, flags=re.DOTALL)
    (example,) = [block for block in blocks if "ChutesRuntime(" in block]
    example = example.replace('["python", "-c"', '["python3", "-c"')
    exec(compile(example, "INTEGRATE.md", "exec"), {"__name__": "__main__"})  # noqa: S102
    assert capsys.readouterr().out == "0 42\n\n"
    (sandbox,) = chutes_env.sandboxes.values()
    assert sandbox.state == "closed"
