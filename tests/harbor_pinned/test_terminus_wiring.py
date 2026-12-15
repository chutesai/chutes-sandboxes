"""Terminus-2 is wired to the gate (loopback api_base, placeholder key, no retries) and its
serialized agent info carries no key. The full Terminus-2 trials against a fake model upstream, on
persistent fake sandboxes, are in test_terminus_e2e.py."""

from __future__ import annotations

import json
from pathlib import Path

from chutes_sandboxes_runner import child as child_mod
from harbor.agents.factory import AgentFactory
from harbor.models.trial.config import AgentConfig

KEY = "sk-or-v1-canary-terminus-wiring-00000000"


class FakeGate:
    provider = "openrouter"
    url = "http://127.0.0.1:43210/v1"
    context_window = 262144


def test_terminus_agent_uses_the_gate(tmp_path: Path) -> None:
    kwargs = child_mod.terminus_kwargs(FakeGate(), 16_384)
    config = AgentConfig(name="terminus-2", model_name="openai/qwen/qwen3-coder", kwargs=kwargs)
    agent = AgentFactory.create_agent_from_config(config, logs_dir=tmp_path)
    llm = agent._llm
    assert llm._model_name == "openai/qwen/qwen3-coder"
    assert llm._api_base == FakeGate.url
    assert llm._llm_kwargs.get("num_retries") == 0 and llm._llm_kwargs.get("api_key") == "gate"
    assert kwargs["llm_kwargs"] == {"num_retries": 0, "api_key": "gate"}
    serialized = config.model_dump_json() + json.dumps(
        agent.to_agent_info().model_dump(mode="json"), default=str
    )
    assert KEY not in serialized and "sk-" not in serialized


def test_terminus_context_limit_is_the_models_context_window(tmp_path: Path) -> None:
    """On the pinned code: Terminus-2 sizes its context (its proactive summarization and unwinding)
    by ``LiteLLM.get_model_context_limit``, which reads the registered ``model_info``'s
    ``max_input_tokens`` and only without it ``max_tokens`` (harbor 0.25.0 ``llms/lite_llm.py``,
    through LiteLLM's ``register_model`` and ``get_model_info``). The wiring passes the run's
    ``run_limits`` context window (the gate's ``context_window``, from the recorded models lookup)
    there, and the spec's ``max_output_tokens`` as the output limit."""
    import inspect

    from harbor.agents.terminus_2.terminus_2 import Terminus2

    kwargs = child_mod.terminus_kwargs(FakeGate(), 8192)
    assert kwargs["model_info"]["max_input_tokens"] == 262144
    assert kwargs["model_info"]["max_output_tokens"] == 8192
    config = AgentConfig(
        name="terminus-2", model_name="openai/moonshotai/Kimi-K2.6-TEE", kwargs=kwargs
    )
    agent = AgentFactory.create_agent_from_config(config, logs_dir=tmp_path)
    assert agent._llm.get_model_context_limit() == 262144
    assert agent._llm.get_model_output_limit() == 8192
    for method in (
        Terminus2._check_proactive_summarization,
        Terminus2._unwind_messages_to_free_tokens,
    ):
        assert "self._llm.get_model_context_limit()" in inspect.getsource(method)
