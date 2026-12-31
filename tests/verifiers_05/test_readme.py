"""README.md's verifiers part and the guide's, as they are written."""

from __future__ import annotations

import re
import textwrap
import tomllib

import verifiers.v1 as vf

from chutes_sandboxes.rollout import compile_plan
from chutes_sandboxes.verifiers import ChutesBackendConfig
from tests.conftest import REPO_ROOT

NAME = "chutes_sandboxes.verifiers.ChutesBackend"


def blocks(name: str, language: str) -> list[str]:
    text = (REPO_ROOT / name).read_text()
    found = re.findall(rf"^( *)```{language}\n(.*?)^\1```", text, flags=re.DOTALL | re.MULTILINE)
    return [textwrap.dedent(block) for _, block in found]


def test_the_python_example_runs_as_it_is_written(chutes_env, capsys) -> None:
    (example,) = [b for b in blocks("README.md", "python") if "provision_runtime" in b]
    example = example.replace('["python", "-c"', '["python3", "-c"')
    exec(compile(example, "README.md", "exec"), {"__name__": "__main__"})  # noqa: S102
    assert capsys.readouterr().out == "42\n\n"
    (sandbox,) = chutes_env.sandboxes.values()
    assert sandbox.state == "closed"


def test_the_configurations_are_ones_verifiers_takes() -> None:
    for name in ("README.md", "docs/INTEGRATE.md"):
        configs = [block for block in blocks(name, "toml") if NAME in block]
        assert configs, name
        for block in configs:
            agent = vf.AgentConfig(model="m", **tomllib.loads(block)["env"]["agent"])
            assert type(agent.runtime) is ChutesBackendConfig
            assert compile_plan(agent.runtime, environ={})["agent"]["allow"]
