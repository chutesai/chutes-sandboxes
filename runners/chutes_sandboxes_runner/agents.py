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
- **A card-mode run's call deadline** (the spec's ``limits.call_deadline_seconds``, 1,800 s):
  both timeouts are twice that deadline plus ``TIMEOUT_MARGIN_SECONDS`` instead (``timeout_ms``):
  a card-mode request can be one call past the window and its clamped re-send, each under the
  deadline (``relay``'s "Card mode"), so
  each stays above the trial gate's deadline; every other run's are the 600000 above. A
  card-mode run's Claude Code also compacts at ``CARD_AUTOCOMPACT_PCT`` (45) percent, the model
  card's stated harness setting, of the window it assumes for itself: no
  ``CLAUDE_CODE_AUTO_COMPACT_WINDOW`` is set in card mode, as stock Harbor sets none, so 2.1.126
  takes its 200,000 default and compacts at 45% of (200,000 - 20,000) = 81,000 tokens. It also takes
  ``CARD_SETTINGS`` (``skipWebFetchPreflight``: its WebFetch fetches the page itself instead of
  asking api.anthropic.com first, which the network refuses; no other access).
- **The argv** ends ``-- <prompt>``, as Harbor's own agents end theirs, so a prompt that opens
  with "-" is the prompt, never an option (``claude_code_argv``, ``codex_argv``): always for the
  Claude Code checked offline with it (``DOUBLE_DASH_CHECKED``, 2.1.126), and for any other CLI
  version only when the prompt opens with "-" (otherwise it holds no ``--``).

A CLI that gave up early and retried would make a new logical call, charged to the trial: the
timeouts here are what the local qualification held each CLI to against a relay whose reply
came after more than 300 s (``tools/qualify_relay_clis.py``).
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes import shared_openshell_policy as op

RELAY_PROVIDER = op.RELAY_PROVIDER
RELAY_NAME = op.RELAY_NAME
RELAY_PORT = 18443
TIMEOUT_MS = 600_000
# How far a CLI's timeouts stay above a run's own call deadline (``timeout_ms``).
TIMEOUT_MARGIN_SECONDS = 60
# A card-mode run's Claude Code compacts at this percent of its window
# (``CLAUDE_AUTOCOMPACT_PCT_OVERRIDE``), the model card's stated harness setting (autocompact at
# 45%); in card mode no ``CLAUDE_CODE_AUTO_COMPACT_WINDOW`` is set (module docstring).
CARD_AUTOCOMPACT_PCT = 45
# A card-mode run's Claude Code settings, given with ``--settings`` (module docstring).
CARD_SETTINGS = {"skipWebFetchPreflight": True}
# The Claude Code versions whose argv ``-- <prompt>`` was checked against the pinned binary offline
# (module docstring, "The argv").
DOUBLE_DASH_CHECKED = frozenset({"2.1.126"})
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
# The Claude Code each set's openshell_ready image holds (the builder's recipes.openshell
# AGENT_CLIS; a test holds them equal).
CLAUDE_CODE_VERSIONS = {"terminal-bench-2": "2.1.327", "terminal-bench-2-1": "2.1.126"}


def cli_version(agent: str, set_id: str | None) -> str:
    """The version of ``agent`` the set's image holds (Codex is the same in every set)."""
    if agent == CLAUDE_CODE.name and set_id in CLAUDE_CODE_VERSIONS:
        return CLAUDE_CODE_VERSIONS[set_id]
    return AGENTS[agent].version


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


def timeout_ms(call_deadline: float | None = None) -> int:
    """A CLI's model-call timeout in milliseconds (Claude Code's ``API_TIMEOUT_MS``, Codex's
    ``stream_idle_timeout_ms``): ``TIMEOUT_MS`` (600 s, above the gate's 540 s), or, for a run
    whose calls have a deadline of their own (``call_deadline`` seconds, a card-mode run's), two
    such calls (a reply past the card's window and its clamped re-send, which the relay makes
    for one request) plus ``TIMEOUT_MARGIN_SECONDS``, when longer."""
    if call_deadline is None:
        return TIMEOUT_MS
    return max(TIMEOUT_MS, (2 * math.ceil(call_deadline) + TIMEOUT_MARGIN_SECONDS) * 1000)


def claude_code_env(
    base_url: str,
    model: str,
    *,
    context_window: int | None = None,
    max_output_tokens: int | None = None,
    call_deadline: float | None = None,
    card_mode: bool = False,
) -> dict[str, str]:
    """Claude Code's environment for the relay (never the key: OpenShell gives the workload its
    placeholder). ``context_window`` (the run's, from its recorded models lookup and its model-limit
    cap) becomes its compaction window, ``max_output_tokens`` (the spec's) its output cap, and
    ``call_deadline`` (a card-mode run's) sets ``API_TIMEOUT_MS`` (``timeout_ms``). A card-mode
    run (``card_mode``) sets no compaction window and compacts at ``CARD_AUTOCOMPACT_PCT`` percent
    of the CLI's own default window (module docstring)."""
    env = {
        "ANTHROPIC_BASE_URL": base_url,
        "ANTHROPIC_MODEL": model,
        "ANTHROPIC_SMALL_FAST_MODEL": model,
        "ANTHROPIC_DEFAULT_HAIKU_MODEL": model,
        "ANTHROPIC_DEFAULT_SONNET_MODEL": model,
        "ANTHROPIC_DEFAULT_OPUS_MODEL": model,
        "CLAUDE_CODE_SUBAGENT_MODEL": model,
        "API_TIMEOUT_MS": str(timeout_ms(call_deadline)),
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "DISABLE_TELEMETRY": "1",
        "DISABLE_ERROR_REPORTING": "1",
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_BUG_COMMAND": "1",
    }
    if context_window is not None and not card_mode:
        env["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] = str(int(context_window))
    if max_output_tokens is not None:
        env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = str(int(max_output_tokens))
    if card_mode:
        env["CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"] = str(CARD_AUTOCOMPACT_PCT)
    return env


def claude_code_argv(
    prompt: str, *, card_mode: bool = False, version: str | None = None
) -> list[str]:
    """One non-interactive turn, permission prompts off as Harbor's agent runs it, the prompt
    after ``--`` for a ``version`` in ``DOUBLE_DASH_CHECKED`` or a prompt that opens with "-"
    (module docstring, "The argv"); a card-mode run's also with ``--settings``
    ``CARD_SETTINGS``."""
    if version not in DOUBLE_DASH_CHECKED and not prompt.startswith("-") and not card_mode:
        return [CLAUDE_CODE.binary, "-p", prompt, "--dangerously-skip-permissions"]
    argv = [CLAUDE_CODE.binary, "-p", "--dangerously-skip-permissions"]
    if card_mode:
        argv += ["--settings", json.dumps(CARD_SETTINGS, separators=(",", ":"))]
    return [*argv, "--", prompt]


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
    """One non-interactive Codex turn; a prompt that opens with "-" after ``--`` (module
    docstring, "The argv")."""
    argv = [CODEX.binary, "exec", "--sandbox", "danger-full-access", "--skip-git-repo-check"]
    return [*argv, "--", prompt] if prompt.startswith("-") else [*argv, prompt]


def placement(agent: AgentCli) -> Mapping[str, str]:
    """Where OpenShell injects the relay token for this CLI (the qualified form)."""
    return {"auth_style": agent.auth_style, "header_name": agent.header_name}
