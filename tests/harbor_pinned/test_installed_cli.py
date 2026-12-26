"""The OpenShell variant's installed-CLI Harbor trial driver
(``chutes_sandboxes_runner.installed_cli``, records ``openshell/RELAY.md`` "Agent configuration",
``CONTRACT.md`` "Hosted runs"): Claude Code
and Codex run as the image installed them, one turn with the task's instruction, under the
policy's identity (no exec user), with ``agents``' configuration and no key; Harbor gets the
driver by import path (never its own agents of those names); the agent create's plan is the run
spec's agent plan; and a set that does not grade in shared mode is refused before any create."""

from __future__ import annotations

import base64
import shlex
from pathlib import Path
from typing import Any

import pytest
from chutes_sandboxes_runner import agents, installed_cli
from chutes_sandboxes_runner.harbor_run import (
    HarborTrialSpec,
    installed_import_path,
    run_harbor_trial,
)
from chutes_sandboxes_runner.results import PATCH_TRANSFER_LABEL, SHARED_LABEL
from harbor.agents.factory import AgentFactory
from harbor.agents.installed.base import NonZeroAgentExitCodeError
from harbor.environments.base import ExecResult
from harbor.models.trial.config import AgentConfig

from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.credentials import HOLDER
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_task

pytestmark = pytest.mark.anyio
MODEL = "chutesai/Fixture-Model-TEE"
RELAY = "https://model-relay.sandbox.chutes.internal:18443"
SHARED_SET = {
    "set_id": "terminal-bench-2",
    "harness": "harbor",
    "harness_version": "0.25.0",
    "grading": {"mode": "shared", "label": SHARED_LABEL},
}
SWE_SET = {**SHARED_SET, "set_id": "swebench-verified"}
SWE_SET["grading"] = {"mode": "patch_transfer", "label": PATCH_TRANSFER_LABEL}


class FakeEnvironment:
    """The agent environment as the driver uses it: each exec recorded, answered in turn."""

    def __init__(self, *codes: int, default_user: Any = None) -> None:
        self.codes = list(codes)
        self.default_user = default_user
        self.calls: list[dict[str, Any]] = []

    async def exec(self, command, cwd=None, env=None, timeout_sec=None, user=None):
        self.calls.append({"command": command, "env": env, "user": user, "cwd": cwd})
        code = self.codes.pop(0) if self.codes else 0
        return ExecResult(stdout="out", stderr="err", return_code=code)


def _driver(cls, tmp_path: Path, **extra: Any):
    kwargs = installed_cli.agent_kwargs(cls.CLI.name, MODEL, **extra)
    return cls(logs_dir=tmp_path / "logs", **kwargs)


def test_the_kwargs_name_the_relay_and_the_runs_model() -> None:
    assert installed_cli.agent_kwargs("claude-code", MODEL) == {"relay_url": RELAY, "model": MODEL}
    assert installed_cli.agent_kwargs("codex", MODEL, context_window=131072) == {
        "relay_url": RELAY,
        "model": MODEL,
        "context_window": 131072,
    }
    with pytest.raises(ValueError):
        installed_cli.agent_kwargs("terminus-2", MODEL)


async def test_claude_code_runs_as_installed_with_agents_environment(tmp_path) -> None:
    driver = _driver(installed_cli.ClaudeCodeCli, tmp_path)
    env = FakeEnvironment()
    await driver.setup(env)
    await driver.run("fix the bug; don't touch tests", env, None)
    setup, run = env.calls
    assert setup["command"] == f"test -x {shlex.quote(agents.CLAUDE_CODE.binary)}"
    assert run["command"] == shlex.join(agents.claude_code_argv("fix the bug; don't touch tests"))
    assert run["env"] == agents.claude_code_env(RELAY, MODEL)
    assert all(call["user"] is None for call in env.calls)  # the policy's identity
    for call in env.calls:
        text = repr(call)
        assert agents.CLAUDE_CODE.env_var not in text  # no key and no placeholder from here
    assert (tmp_path / "logs" / "claude-code.txt").read_text().startswith("$ claude-code (exit 0)")
    assert driver.to_agent_info().name == "claude-code+openshell"
    assert driver.version() == agents.CLAUDE_CODE.version


async def test_codex_gets_its_configuration_in_its_own_home(tmp_path) -> None:
    driver = _driver(installed_cli.CodexCli, tmp_path, context_window=131072)
    env = FakeEnvironment()
    await driver.setup(env)
    await driver.run("do the task", env, None)
    check, write, run = env.calls
    assert check["command"] == f"test -x {shlex.quote(agents.CODEX.binary)}"
    encoded = shlex.split(write["command"])[6]
    assert base64.b64decode(encoded).decode() == agents.codex_config(
        RELAY, MODEL, context_window=131072
    )
    assert write["command"].endswith(f"> {installed_cli.CODEX_HOME}/config.toml")
    assert run["command"] == shlex.join(agents.codex_argv("do the task"))
    assert run["env"] == {"CODEX_HOME": installed_cli.CODEX_HOME}


async def test_a_missing_cli_or_a_named_user_stops_before_the_cli_runs(tmp_path) -> None:
    driver = _driver(installed_cli.ClaudeCodeCli, tmp_path)
    missing = FakeEnvironment(1)
    with pytest.raises(installed_cli.InstalledCliRefused, match="no claude-code executable"):
        await driver.setup(missing)
    named = FakeEnvironment(default_user="agent")
    with pytest.raises(installed_cli.InstalledCliRefused, match="its policy's"):
        await driver.setup(named)
    assert named.calls == []


async def test_a_non_zero_exit_is_harbors_tolerated_agent_error(tmp_path) -> None:
    from chutes_sandboxes_runner.harbor_run import AGENT_PHASE_TOLERATED

    driver = _driver(installed_cli.ClaudeCodeCli, tmp_path)
    with pytest.raises(NonZeroAgentExitCodeError, match="claude-code exited 3"):
        await driver.run("x", FakeEnvironment(3), None)
    assert "NonZeroAgentExitCodeError" in AGENT_PHASE_TOLERATED


def test_harbor_takes_the_driver_by_import_path_never_its_own_agent() -> None:
    for agent, cls in (
        ("claude-code", installed_cli.ClaudeCodeCli),
        ("codex", installed_cli.CodexCli),
    ):
        path = installed_import_path(agent)
        assert path == installed_cli.IMPORT_PATHS[agent] == f"{cls.__module__}:{cls.__name__}"
        config = AgentConfig(name=None, import_path=path)
        assert AgentFactory.get_agent_class_from_config(config) is cls
        # Harbor's own names win over an import path: the reason harbor_run sends none.
        own = AgentFactory.get_agent_class_from_config(AgentConfig(name=agent, import_path=path))
        assert own is not cls
    assert installed_import_path("terminus-2") is None
    assert installed_import_path("oracle") is None


@pytest.fixture
def runner_env(chutes_env, monkeypatch):
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    HOLDER.set_token(RUNNER_TOKEN)
    yield chutes_env
    HOLDER.clear()


def _spec(task: Path, tmp_path: Path, set_doc: dict, agent: str, **kw: Any) -> HarborTrialSpec:
    return HarborTrialSpec(
        run_id="run-1",
        trial_id="trial-0001",
        task_id=task.name,
        set_doc=set_doc,
        task_dir=task,
        run_allow=[],
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        images={"agent": ("build_ref", "a" * 64), "grader": ("build_ref", "b" * 64)},
        agent_name=agent,
        agent_kwargs=installed_cli.agent_kwargs(agent, MODEL),
        **kw,
    )


async def test_a_set_that_does_not_grade_shared_is_refused_before_any_create(
    runner_env, tmp_path
) -> None:
    task = make_task(tmp_path / "tasks", name="swe")
    client = SandboxClient("https://sandbox.test", holder=HOLDER, transport=runner_env.transport())
    out = await run_harbor_trial(
        _spec(task, tmp_path, SWE_SET, "codex"),
        client=client,
        gate=None,
        allowed_agents=frozenset({"codex"}),
    )
    assert out.result["class"] == "platform_fault"
    assert out.result["detail"][0]["message"] == "task_unsupported: refused"
    assert runner_env.sandboxes == {}
    await client.aclose()


async def test_the_trial_config_names_the_driver_and_the_specs_agent_plan(
    runner_env, tmp_path, monkeypatch
) -> None:
    from harbor.trial import trial as harbor_trial

    seen: dict[str, Any] = {}

    async def create(config):
        seen["config"] = config
        raise RuntimeError("stopped before the trial")

    monkeypatch.setattr(harbor_trial.Trial, "create", staticmethod(create))
    plan = {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": [{"host": "pypi.org", "ports": [443]}]},
        "grading": {"allow": []},
    }
    task = make_task(tmp_path / "tasks", name="hello-world")
    client = SandboxClient("https://sandbox.test", holder=HOLDER, transport=runner_env.transport())
    out = await run_harbor_trial(
        _spec(task, tmp_path, SHARED_SET, "claude-code", egress_plan=plan),
        client=client,
        gate=None,
        allowed_agents=frozenset({"claude-code"}),
    )
    config = seen["config"]
    assert config.agent.name is None
    assert config.agent.import_path == installed_cli.IMPORT_PATHS["claude-code"]
    assert config.agent.model_name is None
    assert config.agent.kwargs == {"relay_url": RELAY, "model": MODEL}
    assert config.environment.kwargs["egress_plan"] == plan
    assert config.verifier.import_path is None  # graded in the agent's TD (shared mode)
    assert out.result["class"] == "platform_fault"
    # The trial ended before its agent sandbox existed: its claim names the failure's kind.
    assert [(d["code"], d["message"]) for d in out.result["detail"]] == [
        ("harness_error", "no agent sandbox: RuntimeError")
    ]
    await client.aclose()


@pytest.mark.parametrize("agent", ["claude-code", "codex"])
async def test_the_runner_gives_a_variant_trial_the_driver_and_the_specs_agent_plan(
    tmp_path, monkeypatch, agent
) -> None:
    """``child.default_runner`` for a run spec v4's installed agent: the driver's kwargs (the
    relay, the run's model and the gate's context window), no Terminus kwargs, no model name for
    Harbor, and the spec's agent plan as the agent create's plan."""
    import types

    from chutes_sandboxes_runner import child, harbor_run

    seen: dict[str, Any] = {}

    async def fake_run(spec, *, client, gate, allowed_agents):
        seen.update(spec=spec, allowed=allowed_agents)
        return types.SimpleNamespace(result={"class": "completed"})

    monkeypatch.setattr(harbor_run, "run_harbor_trial", fake_run)
    plan = {"schema": "chutes.sandbox-egress-plan.v1", "setup": None, "agent": {"allow": []}}
    ctx = child.TrialContext(
        run_id="run-1",
        trial_id="trial-1",
        task_id="task-a",
        attempt=1,
        set_doc=SHARED_SET,
        spec={
            "agent": agent,
            "model": {"model": MODEL, "max_output_tokens": 4096},
            "egress": {"allow": [], "plans": {"agent": plan, "grader": None}},
        },
        client=None,  # type: ignore[arg-type]
        gate=types.SimpleNamespace(context_window=131072, url="http://127.0.0.1:1"),
        config={},
    )
    runner = child.default_runner(
        {
            "tasks_root": str(tmp_path),
            "api_url": "https://sandbox.test",
            "trials_dir": str(tmp_path),
        }
    )
    assert await runner(ctx) == {"class": "completed"}
    spec = seen["spec"]
    assert spec.agent_name == agent and seen["allowed"] == frozenset({agent})
    assert spec.agent_kwargs == installed_cli.agent_kwargs(
        agent, MODEL, context_window=131072, max_output_tokens=4096
    )
    assert spec.model_name is None and spec.egress_plan == plan
    # A spec without run spec v7's variant identity gives the trial none: no setup-less plan.
    assert spec.variant is None


SHELL = {"policy_template_sha256": "c" * 64, "run_relay_profile_sha256": "d" * 64}


async def test_the_runner_takes_a_v7_specs_variant_identity_for_its_trial(
    tmp_path, monkeypatch
) -> None:
    """``child.default_runner`` for a run spec v7 (the variant's): the spec's ``sandbox_variant``
    and ``openshell`` go to the trial with its agent plan."""
    import types

    from chutes_sandboxes_runner import child, harbor_run

    seen: dict[str, Any] = {}

    async def fake_run(spec, *, client, gate, allowed_agents):
        seen.update(spec=spec)
        return types.SimpleNamespace(result={"class": "completed"})

    monkeypatch.setattr(harbor_run, "run_harbor_trial", fake_run)
    plan = {"schema": "chutes.sandbox-egress-plan.v1", "setup": None, "agent": {"allow": []}}
    ctx = child.TrialContext(
        run_id="run-1",
        trial_id="trial-1",
        task_id="task-a",
        attempt=1,
        set_doc=SHARED_SET,
        spec={
            "schema": "chutes.sandbox-run-spec.v7",
            "sandbox_variant": "openshell",
            "openshell": SHELL,
            "agent": "claude-code",
            "model": {"model": MODEL, "max_output_tokens": 4096},
            "egress": {"allow": [], "plans": {"agent": plan, "grader": None}},
        },
        client=None,  # type: ignore[arg-type]
        gate=types.SimpleNamespace(context_window=131072, url="http://127.0.0.1:1"),
        config={},
    )
    runner = child.default_runner(
        {
            "tasks_root": str(tmp_path),
            "api_url": "https://sandbox.test",
            "trials_dir": str(tmp_path),
        }
    )
    assert await runner(ctx) == {"class": "completed"}
    assert seen["spec"].egress_plan == plan
    assert seen["spec"].variant == {"sandbox_variant": "openshell", "openshell": SHELL}


@pytest.mark.parametrize(
    "schema",
    ["chutes.sandbox-run-spec.v6", "chutes.sandbox-run-spec.v8", "chutes.sandbox-run-spec.v9"],
)
async def test_a_standard_shape_spec_naming_the_variant_gets_no_setup_less_plan(
    runner_env, tmp_path, monkeypatch, schema
) -> None:
    """``child.default_runner``'s shape guard: a run spec of a standard shape (v6, v8 or v9; their
    schemas refuse both fields, and the runner validates the spec before any trial) that names
    ``sandbox_variant: "openshell"`` and an ``openshell`` block gives its trial no variant identity.
    Through ``run_harbor_trial`` its setup-less agent plan is then refused before any create, and
    the claim names the refusal by class and code, never by its message (negative)."""
    import types

    from chutes_sandboxes_runner import child, harbor_run

    seen: dict[str, Any] = {}

    async def fake_run(spec, *, client, gate, allowed_agents):
        seen.update(spec=spec)
        return types.SimpleNamespace(result={"class": "completed"})

    monkeypatch.setattr(harbor_run, "run_harbor_trial", fake_run)
    plan = {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": [{"host": "pypi.org", "ports": [443]}]},
        "grading": {"allow": []},
    }
    ctx = child.TrialContext(
        run_id="run-1",
        trial_id="trial-1",
        task_id="task-a",
        attempt=1,
        set_doc=SHARED_SET,
        spec={
            "schema": schema,
            "sandbox_variant": "openshell",
            "openshell": SHELL,
            "agent": "claude-code",
            "model": {"model": MODEL, "max_output_tokens": 4096},
            "egress": {"allow": [], "plans": {"agent": plan, "grader": None}},
        },
        client=None,  # type: ignore[arg-type]
        gate=types.SimpleNamespace(context_window=131072, url="http://127.0.0.1:1"),
        config={},
    )
    runner = child.default_runner(
        {
            "tasks_root": str(tmp_path),
            "api_url": "https://sandbox.test",
            "trials_dir": str(tmp_path),
        }
    )
    assert await runner(ctx) == {"class": "completed"}
    assert seen["spec"].egress_plan == plan and seen["spec"].variant is None
    # The trial path itself (this module's import, not the patched name): refused before any create.
    task = make_task(tmp_path / "tasks", name="hello-world")
    client = SandboxClient("https://sandbox.test", holder=HOLDER, transport=runner_env.transport())
    out = await run_harbor_trial(
        _spec(
            task,
            tmp_path,
            SHARED_SET,
            "claude-code",
            egress_plan=plan,
            variant=seen["spec"].variant,
        ),
        client=client,
        gate=None,
        allowed_agents=frozenset({"claude-code"}),
    )
    assert runner_env.sandboxes == {}
    assert out.result["class"] == "platform_fault"
    messages = [d["message"] for d in out.result["detail"]]
    assert messages[-1] == "no agent sandbox: ChutesRequestError harbor_policy_unsupported"
    assert not any("need setup" in (message or "") for message in messages)
    await client.aclose()


async def test_a_variant_trials_environment_gets_its_signed_identity_and_plan_digest(
    runner_env, tmp_path, monkeypatch
) -> None:
    """``run_harbor_trial`` with the signed spec's variant identity: the agent environment gets it
    with the canonical sha256 of the spec's agent plan (``openshell_variant``)."""
    from harbor.trial import trial as harbor_trial

    from chutes_sandboxes.canonical import canonical_sha256

    seen: dict[str, Any] = {}

    async def create(config):
        seen["config"] = config
        raise RuntimeError("stopped before the trial")

    monkeypatch.setattr(harbor_trial.Trial, "create", staticmethod(create))
    plan = {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": [{"host": "pypi.org", "ports": [443]}]},
        "grading": {"allow": []},
    }
    variant = {"sandbox_variant": "openshell", "openshell": SHELL}
    task = make_task(tmp_path / "tasks", name="hello-world")
    client = SandboxClient("https://sandbox.test", holder=HOLDER, transport=runner_env.transport())
    await run_harbor_trial(
        _spec(task, tmp_path, SHARED_SET, "claude-code", egress_plan=plan, variant=variant),
        client=client,
        gate=None,
        allowed_agents=frozenset({"claude-code"}),
    )
    assert seen["config"].environment.kwargs["openshell_variant"] == {
        **variant,
        "agent_plan_sha256": canonical_sha256(plan),
    }
    await client.aclose()


@pytest.mark.parametrize("root", [False, True])
async def test_a_card_mode_trial_gives_claude_code_its_compaction_point(
    tmp_path, monkeypatch, root
) -> None:
    """``child.default_runner`` for a card-mode trial (the trial context's ``card_mode`` and
    ``call_deadline``), in the variant and in installed-CLI root mode: the driver's kwargs carry
    ``card_mode``, so Claude Code compacts at 45 percent of its own default window; an ordinary trial's
    kwargs carry neither, and its Claude Code has no compaction override."""
    import types

    from chutes_sandboxes_runner import child, harbor_run
    from chutes_sandboxes_runner import sandbox_session as ss

    seen: list[Any] = []

    async def fake_run(spec, *, client, gate, allowed_agents):
        seen.append(spec)
        return types.SimpleNamespace(result={"class": "completed"})

    monkeypatch.setattr(harbor_run, "run_harbor_trial", fake_run)
    plan = {"schema": "chutes.sandbox-egress-plan.v1", "setup": None, "agent": {"allow": []}}
    spec: dict[str, Any] = {
        "agent": "claude-code",
        "model": {"model": MODEL, "max_output_tokens": 4096},
        "egress": {"allow": [], "plans": {"agent": plan, "grader": None}},
    }
    if root:
        spec.update(schema="chutes.sandbox-run-spec.v6", agent_mode=ss.INSTALLED_CLI_ROOT)
        assert ss.spec_root_mode(spec)
    pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    runner = child.default_runner(
        {
            "tasks_root": str(tmp_path),
            "api_url": "https://sandbox.test",
            "trials_dir": str(tmp_path),
            "relay_root_pem": pem,
        }
    )
    for card in (True, False):
        ctx = child.TrialContext(
            run_id="run-1",
            trial_id="trial-1",
            task_id="task-a",
            attempt=1,
            set_doc=SHARED_SET,
            spec=spec,
            client=None,  # type: ignore[arg-type]
            gate=types.SimpleNamespace(context_window=131072, url="http://127.0.0.1:1"),
            config={},
            call_deadline=1800.0 if card else None,
            card_mode=card,
        )
        assert await runner(ctx) == {"class": "completed"}
    carded, ordinary = (trial.agent_kwargs for trial in seen)
    assert carded["card_mode"] is True and carded["call_deadline"] == 1800
    assert "card_mode" not in ordinary and "call_deadline" not in ordinary
    cli = installed_cli.ClaudeCodeRootCli if root else installed_cli.ClaudeCodeCli
    env = cli(tmp_path, None, **carded).environment()
    # The card-mode trial's whole environment and argv, exactly: no compaction window (the CLI's
    # own 200,000 default, so 45 percent gives 81,000), the prompt after "--", and the settings.
    expected = {
        "ANTHROPIC_BASE_URL": "https://model-relay.sandbox.chutes.internal:18443",
        "ANTHROPIC_DEFAULT_HAIKU_MODEL": MODEL,
        "ANTHROPIC_DEFAULT_OPUS_MODEL": MODEL,
        "ANTHROPIC_DEFAULT_SONNET_MODEL": MODEL,
        "ANTHROPIC_MODEL": MODEL,
        "ANTHROPIC_SMALL_FAST_MODEL": MODEL,
        "API_TIMEOUT_MS": "3660000",
        "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE": "45",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "4096",
        "CLAUDE_CODE_SUBAGENT_MODEL": MODEL,
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_BUG_COMMAND": "1",
        "DISABLE_ERROR_REPORTING": "1",
        "DISABLE_TELEMETRY": "1",
    }
    if root:
        expected.update(
            {
                "ANTHROPIC_API_KEY": "chutes-relay-trial-token",
                "HOME": "/root",
                "IS_SANDBOX": "1",
                "NODE_EXTRA_CA_CERTS": "/etc/chutes-relay/relay-root.pem",
            }
        )
    assert env == expected
    assert cli(tmp_path, None, **carded).argv("- a task") == [
        "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        "-p",
        "--dangerously-skip-permissions",
        "--settings",
        '{"skipWebFetchPreflight":true}',
        "--",
        "- a task",
    ]
    plain = cli(tmp_path, None, **ordinary).environment()
    assert "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE" not in plain
    assert plain["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] == "131072"
