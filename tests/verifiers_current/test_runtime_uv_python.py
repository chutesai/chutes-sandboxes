"""``ChutesConfig.uv_python``: the interpreter verifiers' ``prepare_uv_script`` names in the
sandbox (``UV_PYTHON``), given as an absolute path in the image; unset, verifiers' own."""

from __future__ import annotations

import pytest

from chutes_sandboxes.runtime import ChutesConfig, ChutesRuntime
from tests.fakes.executor import ExecOutcome

pytestmark = pytest.mark.anyio
ENV_PYTHON = "/opt/uv-cache/environments-v2/script/bin/python"


def _uv_hook(seen: list):
    """Stands in for uv's script sync in the fake sandbox; records what reached it."""

    async def hook(sbx, argv, cwd, env, timeout):
        if len(argv) > 2 and "uv sync --script" in argv[2]:
            seen.append((argv, dict(env)))
            return ExecOutcome(0, None, False, f"{ENV_PYTHON}\n".encode(), b"", 1)
        return None

    return hook


async def test_uv_python_names_the_image_interpreter_in_verifiers_prepare(chutes_env) -> None:
    seen: list = []
    chutes_env.exec_hook = _uv_hook(seen)
    for uv_python, expected in (("/usr/bin/python3.12", "/usr/bin/python3.12"), (None, "/host")):
        runtime = ChutesRuntime(ChutesConfig(allow=[], uv_python=uv_python))
        await runtime.start()
        argv = await runtime.prepare_uv_script(b"print(1)\n", {"UV_PYTHON": "/host", "K": "v"})
        await runtime.teardown()
        sent, env = seen.pop()
        assert env["UV_PYTHON"] == expected and env["K"] == "v"
        assert "uv sync --script" in sent[2] and "uv python find --script" in sent[2]
        assert argv[-2] == ENV_PYTHON  # verifiers' own argv shape


def test_uv_python_is_an_absolute_path() -> None:
    with pytest.raises(ValueError, match="uv_python"):
        ChutesConfig(allow=[], uv_python="python3.12")
    config = ChutesConfig(allow=[], uv_python="/usr/bin/python3.12")
    assert config.uv_python == "/usr/bin/python3.12"
