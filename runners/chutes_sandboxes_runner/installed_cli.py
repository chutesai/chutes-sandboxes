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
  ``ANTHROPIC_BASE_URL``, the run's model, timeouts above the gate's 540 s deadline, or a
  card-mode run's ``call_deadline`` and its compaction point, telemetry and updates off), Codex's provider at the relay
  with its idle timeout (the same rule, ``agents.timeout_ms``) and retries pinned. One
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

**Installed-CLI root mode** (``ClaudeCodeRootCli``, ``ROOT_IMPORT_PATHS``; ``root_mode``): the
same pinned Claude Code, in the trial's own standard agent TD (no OpenShell), calling the run's
model through the runner TD's model relay. The agent image is the task's ``openshell_ready`` image
(the spec's agent identity for a root-mode run, as for the variant): the builder's
``recipes.openshell`` lays the set's pinned Claude Code there at ``agents.CLAUDE_CODE.binary``
(its native executable, mode 0755, without Node), keeps the task image's ``USER`` and gives its
WorkingDir to the policy identity 1000:1000; nothing is installed at the trial.

- ``setup`` checks the executable as root (``test -x``; absent: ``InstalledCliRefused``, the trial
  fails before the CLI runs) and uploads the relay root the runner session names
  (``root_agent_kwargs``'s ``relay_root_pem``, a public certificate) into the workload as the CA
  file ``RELAY_CA_PATH``. It then makes sure ``GITCONFIG_PATH`` holds ``[safe] directory = *``
  (``safe_directory_command``): the image gives the WorkingDir to 1000:1000, and root's git
  refuses a repository another user owns ("dubious ownership"), so without it the CLI's startup
  git snapshot and the agent's and verifier's git calls fail where stock Harbor's, on the task
  image's own ownership, do not. A file, not a git call, so it holds when the agent installs git
  later; a failure is logged, in the exec's records, and never ends the trial. Both run in the
  setup phase, before Harbor starts the agent's timeout.
- ``run`` runs one non-interactive turn as root (``ROOT_USER``, every exec naming it, whatever the
  image's ``USER``; ``HOME`` root's, ``ROOT_HOME``) with ``agents.claude_code_env``
  (the relay's URL, the run's model, its output cap, a card-mode run's timeouts and compaction),
  ``NODE_EXTRA_CA_CERTS`` the CA file (the relay's leaf is the relay root's, a name-constrained
  CA), ``IS_SANDBOX`` 1 (Claude Code takes ``--dangerously-skip-permissions`` as root only with
  it, as Harbor's own Claude Code agent sets it), and ``root_mode.TOKEN_ENV`` the placeholder
  ``root_mode.TOKEN_PLACEHOLDER``: the run's recording client puts the trial's relay token in its
  place for this exec only. This driver never holds the token.
- The rest is the standard trial's: its egress phases, its grader and grading mode.
"""

from __future__ import annotations

import base64
import logging
import shlex
import tempfile
from pathlib import Path
from typing import Any

from harbor.agents.base import BaseAgent
from harbor.agents.installed.base import NonZeroAgentExitCodeError
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

from chutes_sandboxes_runner import agents

LOG = logging.getLogger("chutes_sandboxes_runner.installed_cli")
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
# Installed-CLI root mode's agents (``ClaudeCodeRootCli``), by import path, and their label.
ROOT_IMPORT_PATHS = {"claude-code": "chutes_sandboxes_runner.installed_cli:ClaudeCodeRootCli"}
ROOT_LABEL_SUFFIX = "+root"
ROOT_USER = "root"
ROOT_HOME = "/root"
# Where the relay root reaches the workload: the CA file its CLI trusts for the relay name.
RELAY_CA_PATH = "/etc/chutes-relay/relay-root.pem"
# Root mode's git configuration (``safe_directory_command``): the system file, where every git the
# workload runs as root reads it, whether the image holds git now or the agent installs it later.
GITCONFIG_PATH = "/etc/gitconfig"
SAFE_DIRECTORY_LINE = "\tdirectory = *"


def safe_directory_command(path: str = GITCONFIG_PATH) -> str:
    """The shell command that makes sure ``path`` holds ``[safe] directory = *`` (module docstring,
    "Installed-CLI root mode"): created when missing, appended to when it exists (after a newline
    when its last line has none), left as it is when a ``directory = *`` line is already there.
    Plain POSIX shell, ``grep``, ``tail`` and ``printf``: no git needed."""
    target = shlex.quote(path)
    return (
        f"f={target}; "
        "if ! grep -qsE '^[[:space:]]*directory[[:space:]]*=[[:space:]]*[*][[:space:]]*$' \"$f\"; "
        'then if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then printf \'\\n\' >> "$f"; fi; '
        "printf '[safe]\\n\\tdirectory = *\\n' >> \"$f\"; fi"
    )


class InstalledCliRefused(RuntimeError):
    """The trial cannot run the installed CLI (it is not in the image, or the environment names
    an identity the policy fixes)."""


def agent_kwargs(
    agent: str,
    model: str,
    *,
    context_window: int | None = None,
    max_output_tokens: int | None = None,
    set_id: str | None = None,
    call_deadline: int | None = None,
    card_mode: bool = False,
) -> dict[str, Any]:
    """The Harbor ``AgentConfig.kwargs`` of a variant trial's agent: the relay's URL (its reserved
    name and the runner role's port), the run's model and context window; a
    card-mode trial's ``call_deadline`` (seconds) only when given, and ``card_mode`` only when
    true."""
    if agent not in IMPORT_PATHS:
        raise ValueError(f"{agent!r} is not an installed agent CLI")
    out: dict[str, Any] = {
        "relay_url": agents.relay_url(agents.RELAY_NAME, agents.RELAY_PORT),
        "model": model,
    }
    if context_window is not None:
        out["context_window"] = int(context_window)
    if max_output_tokens is not None:
        out["max_output_tokens"] = int(max_output_tokens)
    if set_id is not None:
        out["set_id"] = set_id
    if call_deadline is not None:
        out["call_deadline"] = int(call_deadline)
    if card_mode:
        out["card_mode"] = True
    return out


def root_agent_kwargs(
    agent: str,
    model: str,
    *,
    relay_root_pem: str,
    context_window: int | None = None,
    max_output_tokens: int | None = None,
    set_id: str | None = None,
    call_deadline: float | None = None,
    card_mode: bool = False,
) -> dict[str, Any]:
    """The Harbor ``AgentConfig.kwargs`` of a root-mode trial's agent: ``agent_kwargs``' and the
    relay root (PEM text, the runner session's ``keys.relay_root_cert_pem``). Never a token."""
    if agent not in ROOT_IMPORT_PATHS:
        raise ValueError(f"{agent!r} has no installed-CLI root mode")
    if not isinstance(relay_root_pem, str) or "BEGIN CERTIFICATE" not in relay_root_pem:
        raise ValueError("a root-mode trial needs the runner session's relay root")
    out = agent_kwargs(
        agent,
        model,
        context_window=context_window,
        max_output_tokens=max_output_tokens,
        set_id=set_id,
        call_deadline=None if call_deadline is None else int(call_deadline),
        card_mode=card_mode,
    )
    out["relay_root_pem"] = relay_root_pem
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
        max_output_tokens: int | None = None,
        set_id: str | None = None,
        call_deadline: int | None = None,
        card_mode: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(logs_dir, model_name, **kwargs)
        self.relay_url = relay_url
        self.model = model
        self.context_window = context_window
        self.max_output_tokens = max_output_tokens
        self.set_id = set_id
        self.call_deadline = call_deadline
        self.card_mode = card_mode is True

    @classmethod
    def label(cls) -> str:
        return cls.CLI.name + LABEL_SUFFIX

    def version(self) -> str | None:
        return agents.cli_version(self.CLI.name, self.set_id)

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
        return agents.claude_code_env(
            self.relay_url,
            self.model,
            context_window=self.context_window,
            max_output_tokens=self.max_output_tokens,
            call_deadline=self.call_deadline,
            card_mode=self.card_mode,
        )

    def argv(self, instruction: str) -> list[str]:
        return agents.claude_code_argv(
            instruction, card_mode=self.card_mode, version=self.version()
        )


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
        config = agents.codex_config(
            self.relay_url,
            self.model,
            context_window=self.context_window,
            stream_idle_timeout_ms=agents.timeout_ms(self.call_deadline),
        )
        encoded = base64.b64encode(config.encode("utf-8")).decode("ascii")
        home = shlex.quote(CODEX_HOME)
        result = await self._exec(
            environment,
            f"mkdir -p {home} && printf %s {shlex.quote(encoded)} | base64 -d > {home}/config.toml",
        )
        if result.return_code != 0:
            raise InstalledCliRefused("Codex's configuration could not be written")


class ClaudeCodeRootCli(ClaudeCodeCli):
    """Claude Code in installed-CLI root mode (module docstring): as root in the trial's own agent
    TD, through the runner TD's model relay, trusting the relay root as its CA file."""

    def __init__(
        self,
        logs_dir: Path,
        model_name: str | None = None,
        *,
        relay_root_pem: str,
        **kwargs: Any,
    ) -> None:
        super().__init__(logs_dir, model_name, **kwargs)
        self.relay_root_pem = relay_root_pem

    @staticmethod
    def name() -> str:
        return agents.CLAUDE_CODE.name + ROOT_LABEL_SUFFIX

    @classmethod
    def label(cls) -> str:
        return cls.CLI.name + ROOT_LABEL_SUFFIX

    async def _exec(
        self, environment: BaseEnvironment, command: str, env: dict[str, str] | None = None
    ) -> Any:
        return await environment.exec(command, env=env or None, user=ROOT_USER)

    def environment(self) -> dict[str, str]:
        from chutes_sandboxes_runner import root_mode

        env = super().environment()
        env.update(
            {
                "HOME": ROOT_HOME,
                "NODE_EXTRA_CA_CERTS": RELAY_CA_PATH,
                "IS_SANDBOX": "1",
                root_mode.TOKEN_ENV: root_mode.TOKEN_PLACEHOLDER,
            }
        )
        return env

    async def setup(self, environment: BaseEnvironment) -> None:
        await super().setup(environment)
        with tempfile.TemporaryDirectory(prefix="chutes-relay-root-") as scratch:
            source = Path(scratch) / "relay-root.pem"
            source.write_text(self.relay_root_pem, encoding="ascii")
            await environment.upload_file(source, RELAY_CA_PATH)
        result = await self._exec(environment, f"test -s {shlex.quote(RELAY_CA_PATH)}")
        if result.return_code != 0:
            raise InstalledCliRefused("the relay root did not reach the workload")
        # Root's git takes the trees the image gave the policy identity (module docstring); a
        # failure is in the exec's records and never ends the trial.
        result = await self._exec(environment, safe_directory_command())
        if result.return_code != 0:
            LOG.warning(
                "root mode: %s was not written (exit %s)", GITCONFIG_PATH, result.return_code
            )
