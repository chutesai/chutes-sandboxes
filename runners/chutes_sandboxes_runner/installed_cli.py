"""The installed-CLI Harbor trial driver: hosted Claude Code or Codex in an OpenShell variant agent
TD.

A variant run's trial (run spec v4, ``agent`` ``claude-code`` or ``codex``) is a Harbor trial whose
agent is one of the two classes here, given to Harbor by import path (``harbor_run`` sets
``AgentConfig.import_path``, never Harbor's own ``claude-code`` or ``codex`` agent, which would
install the CLI from the internet and give it a model key):

- **The CLI is the image's own.** The task's ``openshell_ready`` image holds the pinned CLI
  at its pinned path (``agents.AgentCli.binary``, the executable the ``run-relay`` profile names);
  nothing is installed at the trial. ``setup`` checks that the executable is there and, for Codex,
  writes its ``config.toml`` (``agents.codex_config``) into ``CODEX_HOME``.
- **No identity and no key here.** Every exec names no user: the workload's identity is the
  policy's (the TD refuses an exec's ``user`` on a variant sandbox before the grade handoff), so a
  task whose environment names a default user is refused before the CLI runs. The relay token is
  never in this process's hands for the agent: OpenShell gives the agent's processes the
  placeholder ``openshell:resolve:env:<KEY>`` and injects the token the runner sealed to the
  agent TD (``variant.RunnerRelay.admit``) on the way to the relay.
- **The CLI's configuration** is ``agents``' own: Claude Code's environment (the relay as
  ``ANTHROPIC_BASE_URL``, the run's model, timeouts above the gate's 540 s deadline, telemetry and
  updates off), Codex's provider at the relay with its idle timeout and retries pinned. One
  non-interactive turn with the task's instruction as one argument (``claude_code_argv``,
  ``codex_argv``).
- **The end of the agent phase and the grading** are Harbor's and the environment's, unchanged:
  Harbor's network restoration after the agent advances the agent sandbox's egress to grading
  (``ChutesEnvironment``), and on a variant sandbox sandboxd performs the grade handoff at that
  advance (a fresh root container from the agent's final filesystem, in the same TD); the
  verifier's execs then run in it. A handoff that fails refuses the advance (409
  ``egress_transition_refused``, ``grade_handoff_failed``), and the trial's grading fails as a
  platform fault. The runner creates no grader sandbox, so the set's grading mode must be
  ``shared`` (``harbor_run`` refuses another before any create).
- **The outcome.** A non-zero exit raises Harbor's ``NonZeroAgentExitCodeError``, which Harbor
  records and still verifies after (``harbor_run.AGENT_PHASE_TOLERATED``). The CLI's output goes
  to the trial's logs directory, and decides nothing.
"""

from __future__ import annotations

import base64
import shlex
from pathlib import Path
from typing import Any

from harbor.agents.base import BaseAgent
from harbor.agents.installed.base import NonZeroAgentExitCodeError
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

from chutes_sandboxes_runner import agents

# Where Codex reads its configuration in the agent's container (``CODEX_HOME``): a directory of
# its own under /tmp, so the file never depends on the policy identity's home.
CODEX_HOME = "/tmp/chutes-codex"  # noqa: S108 - the agent container's own tmp
# The first cut's agents: the Harbor agent class of each, by import
# path (``harbor_run`` gives Harbor the path, never the name).
IMPORT_PATHS = {
    "claude-code": "chutes_sandboxes_runner.installed_cli:ClaudeCodeCli",
    "codex": "chutes_sandboxes_runner.installed_cli:CodexCli",
}
LABEL_SUFFIX = "+openshell"


class InstalledCliRefused(RuntimeError):
    """The trial cannot run the installed CLI (it is not in the image, or the environment names
    an identity the policy fixes)."""


def agent_kwargs(agent: str, model: str, *, context_window: int | None = None) -> dict[str, Any]:
    """The Harbor ``AgentConfig.kwargs`` of a variant trial's agent: the relay's URL (its reserved
    name and the runner role's port), the run's model and, for Codex, its context window."""
    if agent not in IMPORT_PATHS:
        raise ValueError(f"{agent!r} is not an installed agent CLI")
    out: dict[str, Any] = {
        "relay_url": agents.relay_url(agents.RELAY_NAME, agents.RELAY_PORT),
        "model": model,
    }
    if context_window is not None:
        out["context_window"] = int(context_window)
    return out


class InstalledCli(BaseAgent):
    """One installed agent CLI (module docstring); ``CLI`` names it."""

    CLI: agents.AgentCli

    def __init__(
        self,
        logs_dir: Path,
        model_name: str | None = None,
        *,
        relay_url: str,
        model: str,
        context_window: int | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(logs_dir, model_name, **kwargs)
        self.relay_url = relay_url
        self.model = model
        self.context_window = context_window

    @classmethod
    def label(cls) -> str:
        return cls.CLI.name + LABEL_SUFFIX

    def version(self) -> str | None:
        return self.CLI.version

    def environment(self) -> dict[str, str]:
        """The CLI's environment for this run (never a key)."""
        return {}

    def argv(self, instruction: str) -> list[str]:
        raise NotImplementedError

    async def _exec(
        self, environment: BaseEnvironment, command: str, env: dict[str, str] | None = None
    ) -> Any:
        if getattr(environment, "default_user", None) is not None:
            raise InstalledCliRefused(
                "the environment names a user; a variant trial's identity is its policy's"
            )
        return await environment.exec(command, env=env or None, user=None)

    async def setup(self, environment: BaseEnvironment) -> None:
        result = await self._exec(environment, f"test -x {shlex.quote(self.CLI.binary)}")
        if result.return_code != 0:
            raise InstalledCliRefused(
                f"the image holds no {self.CLI.name} executable at {self.CLI.binary}"
            )

    async def run(
        self, instruction: str, environment: BaseEnvironment, context: AgentContext
    ) -> None:
        result = await self._exec(
            environment, shlex.join(self.argv(instruction)), self.environment()
        )
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        (self.logs_dir / f"{self.CLI.name}.txt").write_text(
            f"$ {self.CLI.name} (exit {result.return_code})\n"
            f"--- stdout\n{result.stdout or ''}\n--- stderr\n{result.stderr or ''}\n"
        )
        if result.return_code != 0:
            raise NonZeroAgentExitCodeError(f"{self.CLI.name} exited {result.return_code}")


class ClaudeCodeCli(InstalledCli):
    CLI = agents.CLAUDE_CODE

    @staticmethod
    def name() -> str:
        return agents.CLAUDE_CODE.name + LABEL_SUFFIX

    def environment(self) -> dict[str, str]:
        return agents.claude_code_env(self.relay_url, self.model)

    def argv(self, instruction: str) -> list[str]:
        return agents.claude_code_argv(instruction)


class CodexCli(InstalledCli):
    CLI = agents.CODEX

    @staticmethod
    def name() -> str:
        return agents.CODEX.name + LABEL_SUFFIX

    def environment(self) -> dict[str, str]:
        return {"CODEX_HOME": CODEX_HOME}

    def argv(self, instruction: str) -> list[str]:
        return agents.codex_argv(instruction)

    async def setup(self, environment: BaseEnvironment) -> None:
        await super().setup(environment)
        config = agents.codex_config(self.relay_url, self.model, context_window=self.context_window)
        encoded = base64.b64encode(config.encode("utf-8")).decode("ascii")
        home = shlex.quote(CODEX_HOME)
        result = await self._exec(
            environment,
            f"mkdir -p {home} && printf %s {shlex.quote(encoded)} | base64 -d > {home}/config.toml",
        )
        if result.return_code != 0:
            raise InstalledCliRefused("Codex's configuration could not be written")
