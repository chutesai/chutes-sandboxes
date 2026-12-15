"""Hosted Claude Code and Codex under OpenShell: their relay profiles and configuration.

- **The ``run-relay`` profile** of each CLI (``relay_profile``) is the shared OpenShell compiler's
  (``chutes_sandboxes.shared_openshell_policy.relay_profile``, the bytes sandbox-api and the TD
  build; its digest is run spec v4's ``run_relay_profile_sha256``): one endpoint, the relay's name
  and port, ``protocol: rest``, ``enforcement: enforce``, rules allowing exactly ``POST`` to the
  three model paths, ``GET /v1/models`` and ``HEAD /api/hello``; the credential placement and
  binary the local qualification held (Claude Code: ``x-api-key`` from ``ANTHROPIC_API_KEY``,
  its native executable as npm installs it; Codex: ``Authorization: Bearer`` from
  ``RUN_RELAY_TOKEN``, its vendored musl executable). OpenShell matches a binary rule against the
  executable or any ancestor, so the processes the CLI starts reach the relay too (EVIDENCE.md
  "Trust claims"). The agent policy is the shared ``hosted-policy-v1`` (``hosted_policy``), its
  template pinned in the same module.
- **The relay's place**: the reserved name ``RELAY_NAME`` and the runner role's relay port
  ``RELAY_PORT`` (18443, sandbox-api's ``SANDBOX_OPENSHELL_RELAY_PORT`` default; 8443 is the
  members' boot port). The runner's pre-use check refuses an agent session naming another.
- **Claude Code** (``claude_code_env``): the relay as ``ANTHROPIC_BASE_URL``; the run's model as
  its main and small models; telemetry, error reporting, auto-update and non-essential traffic off;
  ``API_TIMEOUT_MS`` 600000, above the gate's 540 s call deadline. The agent's environment holds
  only OpenShell's placeholder for ``ANTHROPIC_API_KEY`` (OpenShell sets it, never this code).
- **Codex** (``codex_config``): a model provider at ``<relay>/v1`` with ``wire_api =
  "responses"``, ``env_key = "RUN_RELAY_TOKEN"``, ``stream_idle_timeout_ms`` 600000 (its default
  is below the gate's deadline) and pinned retries; ``--sandbox danger-full-access`` (its
  bubblewrap cannot work in our sandboxes; OpenShell is the sandbox).

A CLI that gave up early and retried would make a new logical call, charged to the trial: the
timeouts here are what the local qualification held each CLI to against a relay whose reply
came after more than 300 s (``tools/qualify_relay_clis.py``).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes import shared_openshell_policy as op

RELAY_PROVIDER = op.RELAY_PROVIDER
RELAY_NAME = op.RELAY_NAME
RELAY_PORT = 18443
TIMEOUT_MS = 600_000
RELAY_PATHS = op.RELAY_RULES


@dataclass(frozen=True)
class AgentCli:
    name: str
    binary: str
    env_var: str
    auth_style: str
    header_name: str
    version: str


def _cli(name: str, version: str) -> AgentCli:
    credential = op.RELAY_CREDENTIALS[name]
    return AgentCli(
        name=name,
        binary=op.AGENT_BINARIES[name],
        env_var=credential["env"],
        auth_style=credential["auth_style"],
        header_name=credential["header"],
        version=version,
    )


CLAUDE_CODE = _cli("claude-code", "2.1.327")
CODEX = _cli("codex", "0.169.1")
AGENTS = {agent.name: agent for agent in (CLAUDE_CODE, CODEX)}


def relay_profile(
    agent: AgentCli, relay_name: str = RELAY_NAME, relay_port: int = RELAY_PORT
) -> dict[str, Any]:
    """The agent's ``run-relay`` provider profile: the shared ``relay_profile`` (its canonical
    digest is the run spec's ``run_relay_profile_sha256``)."""
    return op.relay_profile(agent.name, relay_port, relay_name)


def relay_profile_sha256(agent: AgentCli, relay_port: int = RELAY_PORT) -> str:
    """Run spec v4's ``openshell.run_relay_profile_sha256`` for ``agent`` at ``relay_port``."""
    return op.run_relay_profile_sha256(agent.name, relay_port)


def policy_template_sha256(agent: AgentCli) -> str:
    """Run spec v4's ``openshell.policy_template_sha256`` (the template this runner image pins)."""
    return op.policy_template_sha256(agent.name)


def relay_url(relay_name: str, relay_port: int) -> str:
    return f"https://{relay_name}" + ("" if relay_port == 443 else f":{relay_port}")


def claude_code_env(base_url: str, model: str) -> dict[str, str]:
    """Claude Code's environment for the relay (never the key: OpenShell gives the workload its
    placeholder)."""
    return {
        "ANTHROPIC_BASE_URL": base_url,
        "ANTHROPIC_MODEL": model,
        "ANTHROPIC_SMALL_FAST_MODEL": model,
        "ANTHROPIC_DEFAULT_HAIKU_MODEL": model,
        "ANTHROPIC_DEFAULT_SONNET_MODEL": model,
        "ANTHROPIC_DEFAULT_OPUS_MODEL": model,
        "CLAUDE_CODE_SUBAGENT_MODEL": model,
        "API_TIMEOUT_MS": str(TIMEOUT_MS),
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "DISABLE_TELEMETRY": "1",
        "DISABLE_ERROR_REPORTING": "1",
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_BUG_COMMAND": "1",
    }


def claude_code_argv(prompt: str) -> list[str]:
    """One non-interactive turn, permission prompts off as Harbor's agent runs it."""
    return [CLAUDE_CODE.binary, "-p", prompt, "--dangerously-skip-permissions"]


def _toml(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def codex_config(
    base_url: str,
    model: str,
    *,
    context_window: int | None = None,
    stream_idle_timeout_ms: int | None = TIMEOUT_MS,
) -> str:
    """Codex's ``config.toml`` for the relay. ``stream_idle_timeout_ms`` None leaves Codex's own
    default (the qualification's control)."""
    top: dict[str, Any] = {
        "model": model,
        "model_provider": "chutes-relay",
        "approval_policy": "never",
        "sandbox_mode": "danger-full-access",
    }
    if context_window is not None:
        top["model_context_window"] = context_window
    provider: dict[str, Any] = {
        "name": "Chutes model relay",
        "base_url": base_url.rstrip("/") + "/v1",
        "wire_api": "responses",
        "env_key": CODEX.env_var,
        "request_max_retries": 1,
        "stream_max_retries": 0,
    }
    if stream_idle_timeout_ms is not None:
        provider["stream_idle_timeout_ms"] = stream_idle_timeout_ms
    lines = [f"{key} = {_toml(value)}" for key, value in top.items()]
    lines.append("")
    lines.append("[model_providers.chutes-relay]")
    lines += [f"{key} = {_toml(value)}" for key, value in provider.items()]
    return "\n".join(lines) + "\n"


def codex_argv(prompt: str) -> list[str]:
    return [
        CODEX.binary,
        "exec",
        "--sandbox",
        "danger-full-access",
        "--skip-git-repo-check",
        prompt,
    ]


def placement(agent: AgentCli) -> Mapping[str, str]:
    """Where OpenShell injects the relay token for this CLI (the qualified form)."""
    return {"auth_style": agent.auth_style, "header_name": agent.header_name}
