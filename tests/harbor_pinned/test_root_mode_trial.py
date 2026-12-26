"""A hosted trial in installed-CLI root mode through pinned Harbor on the fake API: the runner TD's
recording client with the run's root-mode relay, the Claude Code root driver
(``installed_cli.ClaudeCodeRootCli``), a root-mode run spec and a patch-transfer task.

- the creates: the agent sandbox's names ``agent_mode`` and posts the spec's agent plan; the
  grader's names none and posts the spec's grader plan;
- the binding: the agent TD's v4 session (``agent_mode``, plan v2: the spec's agent plan with the
  runner's relay) passes the pre-use check, the trial's token is opened on the relay, then the
  sandbox is bound; the grader binds as a standard TD;
- the agent: the relay root reaches the workload as the CA file, and the CLI runs one turn as
  root with the relay's URL, the CA file, ``IS_SANDBOX`` and the trial's token in its environment;
- the token: in that one exec's environment and nowhere else: no other request to the sandbox
  API, no runner record, the trial result, Harbor's trial directory or the logs;
- the verdict: the agent's patch reaches the grader and the bound reward file gives the claim.

The task is synthetic (``tests.fakes.harbor_tasks``), the sessions are the root-mode run's of
``tests.fakes.root_mode_run`` bound to each create, and every value is a dummy. The CLI is a
stand-in script at a path in the sandbox's own root (the fake executor mounts the host's ``/usr``
read-only), which checks its environment without printing it and makes the task's fix."""

from __future__ import annotations

import copy
import dataclasses
import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from chutes_sandboxes_runner import agents, installed_cli, root_mode
from chutes_sandboxes_runner import binding as binding_mod
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.harbor_run import HarborTrialSpec, run_harbor_trial
from chutes_sandboxes_runner.results import PATCH_TRANSFER_LABEL

from chutes_sandboxes import plans
from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.credentials import HOLDER
from tests.fakes import root_mode_run as rm
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_task
from tests.fakes.runner_td import RUNNER_SID, SyntheticSandboxd

pytestmark = pytest.mark.anyio

TRIAL = "trial-0001"
RUN_ID = "run-root-mode"
SWE_SET = {
    "set_id": "swebench-verified",
    "harness": "harbor",
    "harness_version": "0.25.0",
    "grading": {"mode": "patch_transfer", "label": PATCH_TRANSFER_LABEL},
}
VIEW = rm.root_mode_run()
SESSIONS = {entry["session"]["role"]: entry["session"] for entry in VIEW["sandboxes"].values()}
RUNNER_SESSION = VIEW["runner"]["session"]
RELAY_ROOT = RUNNER_SESSION["keys"]["relay_root_cert_pem"]
STAND_IN_CLI = "/opt/fixture-cli/claude.exe"
RELAY_URL = "https://model-relay.sandbox.chutes.internal:18443"
STAND_IN_SCRIPT = f"""#!/bin/bash
set -euo pipefail
test "$(id -u)" = 0
test -n "$ANTHROPIC_API_KEY"
test "$ANTHROPIC_API_KEY" != "{root_mode.TOKEN_PLACEHOLDER}"
test "$ANTHROPIC_BASE_URL" = "{RELAY_URL}"
test "$NODE_EXTRA_CA_CERTS" = "{installed_cli.RELAY_CA_PATH}"
grep -q "BEGIN CERTIFICATE" "$NODE_EXTRA_CA_CERTS"
test "$IS_SANDBOX" = 1
sed -i 's/return 1/return 2/' /testbed/calc.py
"""
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


def _build(role: str) -> dict[str, Any]:
    return {
        "image": {
            "repository": f"sandbox/tasks/swebench-verified/django__django-1/{role}_ready",
            "uncompressed_bytes": 1 << 30,
        }
    }


BUILDS = {canonical_sha256(_build(role)): _build(role) for role in ("agent", "grader")}
AGENT_SHA, GRADER_SHA = BUILDS
IDENTITIES = {
    role: {
        "kind": "build",
        "repository": _build(role)["image"]["repository"],
        "manifest_digest": "sha256:" + sha[:1] * 64,
        "build_record_sha256": sha,
    }
    for role, sha in (("agent", AGENT_SHA), ("grader", GRADER_SHA))
}
AGENT_PLAN = plans.hosted_plan("harbor", "agent", "patch_transfer", [])
GRADER_PLAN = plans.hosted_plan("harbor", "grader", "patch_transfer", [])


def _spec() -> dict[str, Any]:
    spec = copy.deepcopy(VIEW["spec"])
    spec["run_id"] = RUN_ID
    spec["egress"] = {"allow": [], "plans": {"agent": AGENT_PLAN, "grader": GRADER_PLAN}}
    return spec


SPEC = _spec()


@dataclasses.dataclass
class State:
    latched: bool = False
    sealed: bool = False


class TrialGate:
    """The trial's model gate as the trial path and the relay use it (no model call is made: the
    CLI is a stand-in); the end of the agent phase seals it."""

    provider = "openrouter"
    e2ee = None

    def __init__(self, recorder) -> None:
        self.recorder = recorder
        self.secrets: list[str] = []
        self.state = State()
        self.finished = False

    def add_secret(self, value: str) -> None:
        self.secrets.append(value)

    def start_trial(self, trial_id: str, attempt: int) -> None:
        self.trial = (trial_id, attempt)

    def end_agent_phase(self) -> None:
        self.state.sealed = True

    async def finish_trial(self) -> None:
        self.finished = True

    def model_calls(self, trial_id: str) -> dict[str, Any]:
        return ss.model_calls_aggregate(self.recorder.records, trial_id)


def _seed(root: Path) -> None:
    repo = root / "testbed"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "calc.py").write_text("def f():\n    return 1\n")
    env = dict(os.environ, **GIT_ENV)
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-q", "-m", "b"]):
        subprocess.run(cmd, cwd=repo, env=env, check=True)
    cli = root / STAND_IN_CLI.lstrip("/")
    cli.parent.mkdir(parents=True, exist_ok=True)
    cli.write_text(STAND_IN_SCRIPT)
    cli.chmod(0o755)


def _session(sbx) -> dict[str, Any]:
    """The session the sandbox API verified for a create: the root-mode run's of its role, bound
    to this create; an agent create naming ``agent_mode`` gets plan v2 with the relay, as
    sandboxd signs it."""
    params = ss.create_view(sbx.create_body)
    run = params["run"]
    role = run["role"]
    session = copy.deepcopy(SESSIONS[role])
    session.update(
        sandbox_id=sbx.id,
        caller_kind="runner",
        role=role,
        run_id=run["run_id"],
        trial_id=run["trial_id"],
        lifetime_max_seconds=params["lifetime_seconds"],
    )
    session["process"] = dict(session["process"], requested=params["process"])
    identity = IDENTITIES[role]
    session["task_image"] = dict(
        session["task_image"],
        repository=identity["repository"],
        manifest_digest=identity["manifest_digest"],
        build_record_sha256=identity["build_record_sha256"],
        upstream_reference=None,
    )
    session["runtime"] = binding_mod.session_runtime(
        session, identity, spec=SPEC, builds=BUILDS, imports={}
    )
    plan = sbx.create_body["egress"]
    session.pop(ss.AGENT_MODE_KEY, None)
    if sbx.create_body.get("agent_mode") is not None:
        plan = ss.root_mode_agent_plan(plan, rm.RELAY)
        session[ss.AGENT_MODE_KEY] = sbx.create_body["agent_mode"]
    session["egress"] = dict(session["egress"], plan=plan, plan_sha256=canonical_sha256(plan))
    return session


@pytest.fixture
def runner_env(chutes_env, monkeypatch):
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    HOLDER.set_token(RUNNER_TOKEN)
    yield chutes_env
    HOLDER.clear()


async def test_a_root_mode_trial_runs_claude_code_as_root_with_its_token_in_one_place(
    runner_env, tmp_path, monkeypatch, caplog
) -> None:
    caplog.set_level(logging.DEBUG)
    stand_in = dataclasses.replace(agents.CLAUDE_CODE, binary=STAND_IN_CLI)
    monkeypatch.setattr(installed_cli.ClaudeCodeRootCli, "CLI", stand_in)
    monkeypatch.setattr(agents, "CLAUDE_CODE", stand_in)
    runner_env.on_create = _seed
    runner_env.uuid_ids = True
    runner_env.session_document = _session
    probe = tmp_path / "probe"
    _seed(probe)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=probe / "testbed", capture_output=True, text=True
    ).stdout.strip()
    task = make_task(
        tmp_path / "tasks",
        name="django__django-1",
        test_sh=(
            "#!/bin/bash\nmkdir -p /logs/verifier\ncd /testbed\n"
            "if grep -q 'return 2' calc.py; then echo 1; else echo 0; fi "
            "> /logs/verifier/reward.txt\n"
        ),
        tests_extra={"config.json": json.dumps({"base_commit": base}).encode()},
    )

    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink, record_schema=ss.RECORD_SCHEMA_V5)
    await recorder.append(
        rec.run_open(
            run_id=RUN_ID,
            run_spec_sha256=canonical_sha256(SPEC),
            version="0.0.0",
            commit="c" * 40,
            harness="harbor",
            agent="claude-code",
            provider=SPEC["model"]["provider"],
            model=SPEC["model"]["model"],
            claim_sent_ns=1_000,
            claim_received_ns=2_000,
        )
    )
    bindings = binding_mod.Bindings(spec=SPEC, runner_sandbox_id=RUNNER_SID, builds=BUILDS)
    relay = root_mode.RootModeRelay(
        relay=rl.Relay(model="m/x", source_networks=root_mode.PRIVATE_NETWORKS),
        spec=SPEC,
        session=RUNNER_SESSION,
        agent=agents.AGENTS["claude-code"],
        address=rm.RELAY["address"],
    )
    bindings.variant = relay
    gate = TrialGate(recorder)
    bindings.open_trial(TRIAL, {"images": IDENTITIES}, gate=gate)
    client = binding_mod.RunnerClient(
        "https://sandbox.test",
        holder=HOLDER,
        transport=runner_env.transport(),
        recorder=recorder,
        bindings=bindings,
    )
    kwargs = installed_cli.root_agent_kwargs(
        "claude-code",
        "m/x",
        relay_root_pem=RELAY_ROOT,
        context_window=131072,
        max_output_tokens=4096,
        set_id=SWE_SET["set_id"],
        call_deadline=rm.CALL_DEADLINE_SECONDS,
    )
    assert kwargs["relay_url"] == RELAY_URL and kwargs["relay_root_pem"] == RELAY_ROOT
    trial_spec = HarborTrialSpec(
        run_id=RUN_ID,
        trial_id=TRIAL,
        task_id=task.name,
        set_doc=SWE_SET,
        task_dir=task,
        run_allow=[],
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        images={"agent": ("build_ref", AGENT_SHA), "grader": ("build_ref", GRADER_SHA)},
        agent_name="claude-code",
        agent_kwargs=kwargs,
        grader_plan=GRADER_PLAN,
        agent_mode=ss.INSTALLED_CLI_ROOT,
    )
    out = await run_harbor_trial(
        trial_spec, client=client, gate=gate, allowed_agents=frozenset({"claude-code"})
    )

    # The verdict: the agent's fix reached the grader and the bound reward file decides.
    result = out.result
    assert result["class"] == "completed", result["detail"]
    assert result["reward_micros"] == 1_000_000 and result["verdict"] is not None
    assert result["patch"] is not None

    # The creates: agent_mode on the agent's only; each posted the spec's plan of its role.
    by_role = {sbx.create_body["run"]["role"]: sbx for sbx in runner_env.sandboxes.values()}
    agent, grader = by_role["agent"], by_role["grader"]
    assert agent.create_body["agent_mode"] == ss.INSTALLED_CLI_ROOT
    assert "agent_mode" not in grader.create_body
    assert agent.create_body["egress"] == AGENT_PLAN and grader.create_body["egress"] == GRADER_PLAN

    # The binding: each sandbox bound, the agent's to its plan v2; the token served the trial.
    bound = {r["data"]["sandbox_id"]: r["data"] for r in sink.records if r["op"] == "sandbox_bound"}
    assert set(bound) == {agent.id, grader.id}
    assert bound[agent.id]["plan_sha256"] == canonical_sha256(
        ss.root_mode_agent_plan(AGENT_PLAN, rm.RELAY)
    )
    assert bound[grader.id]["plan_sha256"] == canonical_sha256(GRADER_PLAN)
    assert relay.relay.serves(TRIAL) and gate.state.sealed and gate.finished
    ((trial, token),) = relay.tokens.values()
    assert trial == TRIAL and token in gate.secrets

    # The agent: the CA file uploaded to the agent sandbox only; the CLI's turn ran as root with
    # its environment, the token as its key.
    ca_dir = str(Path(installed_cli.RELAY_CA_PATH).parent)
    tar_puts = [
        r for r in sink.records if r["op"] == "sandbox_call" and r["data"].get("op") == "tar_put"
    ]
    assert [r["data"]["sandbox_id"] for r in tar_puts if r["data"]["params"]["path"] == ca_dir] == [
        agent.id
    ]
    cli = [e for e in runner_env.exec_log if STAND_IN_CLI in " ".join(e["argv"])]
    turns = [e for e in cli if "-p" in e["argv"][-1]]
    (turn,) = turns
    assert turn["sandbox_id"] == agent.id and turn["user"] == "root" and turn["phase"] == "agent"
    assert turn["env"][root_mode.TOKEN_ENV] == token
    assert turn["env"]["ANTHROPIC_BASE_URL"] == RELAY_URL
    assert turn["env"]["NODE_EXTRA_CA_CERTS"] == installed_cli.RELAY_CA_PATH
    assert turn["env"]["IS_SANDBOX"] == "1"
    assert turn["env"]["ANTHROPIC_MODEL"] == "m/x"
    assert turn["env"]["API_TIMEOUT_MS"] == str(agents.timeout_ms(rm.CALL_DEADLINE_SECONDS))
    assert all(e["user"] == "root" for e in cli)

    # The token: in that one exec's environment, nowhere else.
    carrying = [r for r in runner_env.requests if token.encode() in (r["body"] or b"")]
    assert [(r["method"], r["path"]) for r in carrying] == [
        ("POST", f"/v1/sandboxes/{agent.id}/exec")
    ]
    assert [e for e in runner_env.exec_log if token in json.dumps(e)] == [turn]
    assert token not in json.dumps(sink.records)
    assert token not in json.dumps(result)
    for path in (tmp_path / "trials").rglob("*"):
        if path.is_file():
            assert token.encode() not in path.read_bytes(), path
    assert token not in caplog.text


def _environment(tmp_path, paths, phases, **kwargs: Any):
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkMode, NetworkPolicy

    from chutes_sandboxes.harbor import ChutesEnvironment

    return ChutesEnvironment(
        environment_dir=tmp_path / "no-task" / "environment",
        environment_name="t",
        session_id="t__env",
        trial_paths=paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
        phase_network_policies=[NetworkPolicy(network_mode=NetworkMode(m)) for m in phases],
        **kwargs,
    )


def test_agent_mode_is_a_runs_agent_sandboxs_never_a_separate_verifiers(
    chutes_env, tmp_path
) -> None:
    """Harbor builds a separate verifier's environment with the agent environment's kwargs: the
    agent's create names ``agent_mode``, the verifier's (role grader) never does; and the
    environment takes only ``installed_cli_root``, for a run's sandbox."""
    from harbor.models.trial.paths import TrialPaths

    from chutes_sandboxes.errors import ChutesRequestError

    (tmp_path / "no-task" / "environment").mkdir(parents=True)
    paths = TrialPaths(tmp_path / "trial")
    paths.mkdir()
    hosted = plans.hosted_plan("harbor", "agent", "separate_verifier", [])
    grader_plan = plans.hosted_plan("harbor", "grader", "separate_verifier", [])
    run = {"run_id": "r", "trial_id": "t", "role": "agent"}
    common = {
        "egress_plan": hosted,
        "run": run,
        "verifier_egress_plan": grader_plan,
        "agent_mode": ss.INSTALLED_CLI_ROOT,
    }
    agent = _environment(tmp_path, paths, ["allowlist", "no-network"], **common)
    verifier = _environment(
        tmp_path, paths, ["no-network"], enable_environment_dir_upload=False, **common
    )
    assert verifier.role == "grader" and agent.verifier_environments[-1] is verifier
    assert agent._create_agent_mode() and not verifier._create_agent_mode()
    other = TrialPaths(tmp_path / "other")
    other.mkdir()
    plain = _environment(tmp_path, other, ["allowlist", "no-network"], egress_plan=hosted, run=run)
    assert not plain._create_agent_mode()
    for bad in ({"agent_mode": "installed_cli", "run": run}, {"agent_mode": ss.INSTALLED_CLI_ROOT}):
        with pytest.raises(ChutesRequestError, match="agent_mode"):
            _environment(tmp_path, other, ["no-network"], **bad)


async def test_a_root_mode_trial_of_a_separate_verifier_set_is_refused_before_any_create(
    runner_env, tmp_path
) -> None:
    """The relay's runner chain records a trial graded shared or by patch transfer only: a root-mode
    trial of a separate verifier's set is refused before any create, its claim naming the refusal
    by code."""
    from chutes_sandboxes.catalog import SEPARATE_VERIFIER_LABEL

    task = make_task(tmp_path / "tasks", name="separate")
    spec = HarborTrialSpec(
        run_id=RUN_ID,
        trial_id=TRIAL,
        task_id=task.name,
        set_doc={
            "set_id": "a-separate-set",
            "harness": "harbor",
            "harness_version": "0.25.0",
            "grading": {"mode": "separate_verifier", "label": SEPARATE_VERIFIER_LABEL},
        },
        task_dir=task,
        run_allow=[],
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        images={"agent": ("build_ref", AGENT_SHA), "grader": ("build_ref", GRADER_SHA)},
        agent_name="claude-code",
        agent_kwargs=installed_cli.root_agent_kwargs(
            "claude-code", "m/x", relay_root_pem=RELAY_ROOT
        ),
        agent_mode=ss.INSTALLED_CLI_ROOT,
    )
    client = binding_mod.RunnerClient(
        "https://sandbox.test",
        holder=HOLDER,
        transport=runner_env.transport(),
        recorder=rec.Recorder(SyntheticSandboxd()),
        bindings=binding_mod.Bindings(spec=SPEC, runner_sandbox_id=RUNNER_SID),
    )
    out = await run_harbor_trial(
        spec, client=client, gate=None, allowed_agents=frozenset({"claude-code"})
    )
    assert not runner_env.sandboxes
    (item,) = out.result["detail"]
    assert (item["code"], item["message"]) == ("harness_error", "task_unsupported: refused")


class _Environment:
    """A Harbor environment as the root driver uses it: each exec's command, env and user, and the
    uploads; ``test -x`` answers ``present``."""

    def __init__(self, present: bool = True) -> None:
        self.present = present
        self.execs: list[tuple[str, dict | None, Any]] = []
        self.uploads: list[tuple[str, bytes]] = []
        self.default_user = "agent"  # an image USER other than root: never used

    async def exec(self, command: str, env: dict | None = None, user: Any = None, **_: Any):
        import types

        self.execs.append((command, env, user))
        code = 0 if self.present or not command.startswith("test -x") else 1
        return types.SimpleNamespace(return_code=code, stdout="", stderr="")

    async def upload_file(self, source, target: str) -> None:
        self.uploads.append((target, Path(source).read_bytes()))


async def test_the_root_driver_runs_the_openshell_ready_recipes_cli_as_root(tmp_path) -> None:
    """The CLI the root driver runs is the one ``recipes.openshell`` lays into each set's
    ``openshell_ready`` image (one path for every set's pinned Claude Code, the image's native
    executable, no Node); every exec names root whatever the image's USER, with root's HOME; the
    relay root reaches the workload as the CA file; an image without the CLI refuses the trial at
    setup, before the CLI runs."""
    from chutes_sandboxes_builder.recipes import openshell

    recipe = {
        cli.binary
        for clis in openshell.AGENT_CLIS.values()
        for cli in clis
        if cli.name == "claude-code"
    }
    assert recipe == {installed_cli.ClaudeCodeRootCli.CLI.binary} == {agents.CLAUDE_CODE.binary}
    for set_id, clis in openshell.AGENT_CLIS.items():
        (claude,) = [cli for cli in clis if cli.name == "claude-code"]
        assert agents.cli_version("claude-code", set_id) == claude.version
    driver = installed_cli.ClaudeCodeRootCli(
        tmp_path / "logs",
        **installed_cli.root_agent_kwargs("claude-code", "m/x", relay_root_pem=RELAY_ROOT),
    )
    assert driver.name() == "claude-code+root"
    environment = _Environment()
    await driver.setup(environment)
    assert [user for _, _, user in environment.execs] == ["root", "root", "root"]
    assert environment.execs[0][0] == f"test -x {agents.CLAUDE_CODE.binary}"
    # Root's git takes the trees the image gave 1000:1000 (``safe_directory_command``), last.
    assert environment.execs[2][0] == installed_cli.safe_directory_command()
    assert environment.uploads == [(installed_cli.RELAY_CA_PATH, RELAY_ROOT.encode())]
    env = driver.environment()
    assert (env["HOME"], env["IS_SANDBOX"]) == ("/root", "1")
    assert env[root_mode.TOKEN_ENV] == root_mode.TOKEN_PLACEHOLDER
    missing = _Environment(present=False)
    with pytest.raises(installed_cli.InstalledCliRefused, match="no claude-code executable"):
        await driver.setup(missing)
    assert len(missing.execs) == 1 and missing.uploads == []
