"""Chutes TEE models in direct Harbor use (``chutes_sandboxes.harbor_e2ee``), with Harbor's own
models, ``Trial`` and ``Job`` against the fake sandbox API and a fake Chutes API
(``tests/fakes/chutes_e2ee_api.py``).

What is shown: the route of each kind of agent configuration (a ``chutes/`` model, an
``api_base`` or ``--base-url`` under ``chutes.ai``, a base URL set only in the environment, an
installed agent, an installed agent's ``--allow-agent-host``, a loopback endpoint, another
provider); the environment refuses a Chutes TEE model around the gateway before any request,
installed agents included, unless ``CHUTES_SANDBOX_MODEL_E2EE=off`` (then recorded "not
attested"), and an agent that would take a host secret into the sandbox; a listed non-TEE Chutes model runs in plaintext, "not attested", and an unlisted model
or an unreadable list is refused; a loopback gateway of the trial's model is "E2EE · attested TEE
instance", another model's is refused, another local server is not attested; and through Harbor's
own plugin loading and ``Job``, ``ChutesE2EEPlugin`` starts the gateway and points Terminus-2 at
it, the trial's calls are end-to-end encrypted to an admitted instance, and
``ChutesEvidencePlugin`` records the route and copies the gateway's record into the trial."""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from harbor.models.trial.config import (
    AgentConfig,
    EnvironmentConfig,
    TaskConfig,
    TrialConfig,
    VerifierConfig,
)

pytest.importorskip("pqcrypto.kem.ml_kem_768", reason="the E2EE tests need pqcrypto (dev group)")

import chutes_sandboxes.harbor as ch  # noqa: E402
from chutes_sandboxes import client as client_mod  # noqa: E402
from chutes_sandboxes import e2ee_gateway as gw  # noqa: E402
from chutes_sandboxes import harbor_e2ee as he  # noqa: E402
from chutes_sandboxes import models_e2ee  # noqa: E402
from chutes_sandboxes.errors import ChutesRequestError  # noqa: E402
from chutes_sandboxes.models_e2ee import ApiKey, Deps  # noqa: E402
from tests.fakes import e2ee  # noqa: E402
from tests.fakes import nras as fake_nras  # noqa: E402
from tests.fakes.chutes_e2ee_api import (  # noqa: E402
    KEY,
    MODEL,
    FakeChutes,
    collateral,
    tee_instance,
)
from tests.fakes.harbor_tasks import make_task  # noqa: E402

pytestmark = pytest.mark.anyio
IMPORT = "chutes_sandboxes.harbor:ChutesEnvironment"
IID1 = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9"
IID2 = "1c2d3e4f-5061-4728-93a4-b5c6d7e8f9a0"
CHUTES_HOSTS = ("llm.chutes.ai", "api.chutes.ai", "nras.attestation.nvidia.com")
ENV_NAMES = ("OPENAI_BASE_URL", "OPENAI_API_BASE", "CHUTES_BASE_URL", "CHUTES_API_BASE")
PREFLIGHT_KEY = "harbor-preflight-placeholder"


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    keys = ("CHUTES_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL")
    keys += ("ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "OPENROUTER_API_KEY")
    for name in (*ENV_NAMES, he.E2EE_ENV, *keys):
        monkeypatch.delenv(name, raising=False)
    he.forget_model_list()
    yield
    he.forget_model_list()
    ch._EVIDENCE.clear()
    ch._EVIDENCE_PLUGINS = 0


class Router(httpx.AsyncBaseTransport):
    """Chutes' and NVIDIA's hosts to the fake Chutes API, the rest to the fake sandbox API."""

    def __init__(self, stack: Any, chutes: FakeChutes) -> None:
        self.stack = stack
        self.chutes = httpx.MockTransport(chutes.handle)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.host in CHUTES_HOSTS:
            return await self.chutes.handle_async_request(request)
        return await self.stack.handle_async_request(request)


@pytest.fixture
def chutes(chutes_env, monkeypatch):
    fake = FakeChutes(instances=[tee_instance(IID1, "inst-1"), tee_instance(IID2, "inst-2")])
    monkeypatch.setattr(
        client_mod, "_TRANSPORT_FACTORY", lambda: Router(chutes_env.transport(), fake)
    )
    return fake


def deps(fake: FakeChutes) -> Deps:
    return Deps(
        verify_quote=fake.intel,
        fetch_collateral=collateral,
        nvidia_policy=fake_nras.test_policy(),
        now=lambda: e2ee.AT,
    )


def _environment(
    tmp_path: Path,
    agent: AgentConfig,
    name: str = "trial",
    *,
    user_agent: Any = None,
    **env_kwargs: Any,
) -> ch.ChutesEnvironment:
    from harbor.models.task.config import EnvironmentConfig as TaskEnv
    from harbor.models.task.config import NetworkPolicy
    from harbor.models.trial.paths import TrialPaths

    paths = TrialPaths(tmp_path / name)
    paths.mkdir()
    task = make_task(tmp_path / f"tasks-{name}")
    config = TrialConfig(
        task=TaskConfig(path=task),
        trials_dir=tmp_path / "trials",
        agent=agent,
        user_agent=user_agent,
        environment=EnvironmentConfig(import_path=IMPORT),
        verifier=VerifierConfig(),
    )
    paths.config_path.write_text(config.model_dump_json(exclude_defaults=True))
    return ch.ChutesEnvironment(
        environment_dir=task / "environment",
        environment_name="hello-world",
        session_id=f"{name}__env",
        trial_paths=paths,
        task_env_config=TaskEnv(docker_image="python:3.12-slim"),
        phase_network_policies=[NetworkPolicy()] * 2,
        **env_kwargs,
    )


def terminus(model: str = f"chutes/{MODEL}", **fields: Any) -> AgentConfig:
    return AgentConfig(name="terminus-2", model_name=model, **fields)


# ------------------------------------------------------------------------------- routes


@pytest.mark.parametrize(
    ("agent", "kind", "installed", "source"),
    [
        (terminus(), "chutes", False, "LiteLLM's default for chutes/ models"),
        (
            terminus(f"openai/{MODEL}", kwargs={"api_base": "https://llm.chutes.ai/v1"}),
            "chutes",
            False,
            "the URL Harbor resolves for the agent",
        ),
        (
            terminus(f"openai/{MODEL}", base_url="https://llm.chutes.ai/v1"),
            "chutes",
            False,
            "the URL Harbor resolves for the agent",
        ),
        (
            terminus(f"openai/{MODEL}", env={"OPENAI_API_BASE": "https://llm.chutes.ai/v1"}),
            "chutes",
            False,
            "OPENAI_API_BASE",
        ),
        (
            terminus(f"openai/{MODEL}", kwargs={"api_base": "http://127.0.0.1:9/v1"}),
            "loopback",
            False,
            "the URL Harbor resolves for the agent",
        ),
        (terminus(f"openrouter/{MODEL}"), "other", False, "Harbor's estimate for the agent"),
        (terminus(f"openai/{MODEL}"), "other", False, "Harbor's estimate for the agent"),
        (
            AgentConfig(name="mini-swe-agent", model_name=f"chutes/{MODEL}"),
            "chutes",
            True,
            "LiteLLM's default for chutes/ models",
        ),
        (
            AgentConfig(
                name="codex",
                model_name=f"openai/{MODEL}",
                env={"OPENAI_BASE_URL": "https://llm.chutes.ai/v1"},
            ),
            "chutes",
            True,
            "OPENAI_BASE_URL",
        ),
        (
            AgentConfig(
                name="claude-code",
                model_name=f"openrouter/{MODEL}",
                extra_allowed_hosts=["llm.chutes.ai"],
            ),
            "chutes",
            True,
            "--allow-agent-host",
        ),
        (AgentConfig(name="oracle"), "none", False, None),
        (AgentConfig(name="nop"), "none", False, None),
    ],
)
def test_each_agent_configuration_has_its_route(agent, kind, installed, source) -> None:
    route = he.agent_route(agent)
    assert (route.kind, route.installed, route.source) == (kind, installed, source)
    if kind != "none":
        assert route.model_id == MODEL  # the model as Chutes names it, whatever the prefix


def _own_client_class() -> type:
    """A custom host-side agent with its own OpenAI client: no Harbor model connection, so the
    base URL variables are read as its client reads them."""
    from harbor.agents.nop import NopAgent

    return type("OwnClient", (NopAgent,), {"name": staticmethod(lambda: "own-client")})


OwnClient = _own_client_class()


@pytest.mark.parametrize(
    ("fields", "environ", "source"),
    [
        ({}, {"OPENAI_BASE_URL": "https://llm.chutes.ai/v1"}, "the environment's OPENAI_BASE_URL"),
        ({}, {"OPENAI_API_BASE": "https://llm.chutes.ai/v1"}, "the environment's OPENAI_API_BASE"),
        (
            {"env": {"OPENAI_API_BASE": "https://llm.chutes.ai/v1"}},
            {"OPENAI_BASE_URL": "https://openrouter.ai/api/v1"},
            "the agent's env OPENAI_API_BASE",
        ),
        ({"kwargs": {"api_base": "https://llm.chutes.ai/v1"}}, {}, "the api_base kwarg"),
    ],
)
def test_an_agent_with_its_own_client_reads_the_base_url_variables(fields, environ, source) -> None:
    agent = AgentConfig(
        import_path="tests.harbor_pinned.test_harbor_e2ee:OwnClient", model_name=MODEL, **fields
    )
    route = he.agent_route(agent, environ)
    assert (route.kind, route.source, route.installed) == ("chutes", source, False)
    assert route.model_id == MODEL
    assert he.agent_route(agent, {}).kind == ("chutes" if fields else "other")


def test_a_base_url_set_only_in_the_environment_is_a_chutes_route(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_BASE_URL", "https://llm.chutes.ai/v1")
    route = he.agent_route(terminus(f"openai/{MODEL}"))
    assert (route.kind, route.source) == ("chutes", "OPENAI_BASE_URL")
    monkeypatch.delenv("OPENAI_BASE_URL")
    monkeypatch.setenv("CHUTES_BASE_URL", "https://llm.chutes.ai/v1")
    assert he.agent_route(terminus(f"openai/{MODEL}")).kind == "other"  # read for chutes/ only
    assert he.agent_route(terminus()).source == "CHUTES_BASE_URL"


# ------------------------------------------------------------------- the refusal at start


@pytest.mark.parametrize(
    ("agent", "says"),
    [
        (terminus(), "without the E2EE gateway"),
        (terminus(f"openai/{MODEL}", kwargs={"api_base": "https://llm.chutes.ai/v1"}), "gateway"),
        (AgentConfig(name="mini-swe-agent", model_name=f"chutes/{MODEL}"), "installed agent"),
        (
            AgentConfig(
                name="claude-code",
                model_name=f"openrouter/{MODEL}",
                extra_allowed_hosts=["llm.chutes.ai"],
            ),
            "installed agent",
        ),
    ],
)
async def test_a_chutes_tee_model_around_the_gateway_is_refused_before_any_request(
    chutes, chutes_env, tmp_path, agent, says
) -> None:
    env = _environment(tmp_path, agent)
    with pytest.raises(ChutesRequestError) as refused:
        await env.start(force_build=False)
    assert refused.value.error_code == "model_e2ee_required"
    assert says in refused.value.message
    assert f"{he.E2EE_ENV}={he.E2EE_OFF}" in refused.value.message
    assert not chutes_env.requests and not chutes.requests  # no request at all (-TEE: no list)


async def test_a_base_url_only_in_the_environment_is_refused_too(
    chutes, chutes_env, tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("OPENAI_BASE_URL", "https://llm.chutes.ai/v1")
    env = _environment(tmp_path, terminus(f"openai/{MODEL}"))
    with pytest.raises(ChutesRequestError, match="OPENAI_BASE_URL"):
        await env.start(force_build=False)
    assert not chutes_env.requests


async def test_the_opt_out_runs_it_recorded_not_attested(
    chutes, chutes_env, tmp_path, monkeypatch, caplog
) -> None:
    monkeypatch.setenv(he.E2EE_ENV, he.E2EE_OFF)
    env = _environment(tmp_path, terminus())
    with caplog.at_level("WARNING", logger="chutes_sandboxes.harbor"):
        await env.start(force_build=False)
    try:
        assert env.sandbox_id is not None
        assert env.model_route is not None
        assert env.model_route["attested"] is False and env.model_route["opt_out"] is True
        assert env.model_route["label"] == f"not attested ({he.E2EE_ENV}={he.E2EE_OFF})"
        assert env.model_route["route"] == "chutes"
        assert any("not attested" in r.getMessage() for r in caplog.records)
    finally:
        await env.stop(delete=True)
    evidence = ch.trial_evidence("t", [env])
    assert evidence["schema"] == "chutes.sandbox-harbor-trial-evidence.v3"
    assert evidence["model"]["label"] == f"not attested ({he.E2EE_ENV}={he.E2EE_OFF})"
    # opt_out marks only a trial the opt-out let through, not every trial run with it.
    other = await he.decide(he.agent_route(terminus(f"openrouter/{MODEL}")))
    assert other["opt_out"] is False and other["label"] == "not attested (not a Chutes route)"


# ---------------------------------------------------- an agent that takes a host secret along

CANARY = "canary-0123456789"


@pytest.mark.parametrize(
    ("agent", "environ", "holders", "works"),
    [
        # Claude Code with a base URL of its own: not a Chutes route, so only the key stands
        # in the way.
        (
            AgentConfig(name="claude-code", model_name=MODEL),
            {"ANTHROPIC_API_KEY": CANARY, "ANTHROPIC_BASE_URL": "https://model.example"},
            "ANTHROPIC_API_KEY",
            "-a terminus-2",
        ),
        (
            AgentConfig(name="claude-code", model_name="anthropic/some-model"),
            {"CLAUDE_CODE_OAUTH_TOKEN": CANARY},
            "CLAUDE_CODE_OAUTH_TOKEN",
            "-a terminus-2",
        ),
        (
            AgentConfig(name="claude-code", model_name="bedrock/some-model"),
            {"AWS_BEARER_TOKEN_BEDROCK": CANARY},
            "AWS_BEARER_TOKEN_BEDROCK",
            "-a terminus-2",
        ),
        (
            AgentConfig(name="claude-code", model_name="anthropic/some-model"),
            {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_SECRET_ACCESS_KEY": CANARY},
            "AWS_SECRET_ACCESS_KEY",
            "-a terminus-2",
        ),
        (
            AgentConfig(name="mini-swe-agent", model_name=f"openrouter/{MODEL}"),
            {"OPENROUTER_API_KEY": CANARY, "ANOTHER_TOKEN": CANARY},
            "OPENROUTER_API_KEY,ANOTHER_TOKEN",
            "-a terminus-2",
        ),
        (
            terminus(f"openrouter/{MODEL}", env={"MODEL_KEY": "${OPENROUTER_API_KEY}"}),
            {"OPENROUTER_API_KEY": CANARY},
            "OPENROUTER_API_KEY",
            "Leave it out of --ae",
        ),
    ],
    ids=[
        "claude-code-key",
        "claude-code-token",
        "claude-code-bedrock-token",
        "claude-code-bedrock-key",
        "mini-swe-agent",
        "agent-env",
    ],
)
async def test_an_agent_that_takes_a_host_secret_along_is_refused_before_any_request(
    chutes, chutes_env, tmp_path, monkeypatch, agent, environ, holders, works
) -> None:
    for name, value in environ.items():
        monkeypatch.setenv(name, value)
    env = _environment(tmp_path, agent)
    with pytest.raises(ChutesRequestError) as refused:
        await env.start(force_build=False)
    assert refused.value.error_code == "secret_env_refused"
    message = refused.value.message
    assert str(agent.name) in message and works in message
    assert f"CHUTES_SANDBOX_ENV_ALLOW={holders}" in message and CANARY not in str(refused.value)
    assert not chutes_env.requests and env.sandbox_id is None
    # The remedy the text names lets the trial start.
    monkeypatch.setenv("CHUTES_SANDBOX_ENV_ALLOW", holders)
    allowed = _environment(tmp_path, agent, "allowed")
    await allowed.start(force_build=False)
    await allowed.stop(delete=True)


async def test_each_refusal_names_the_keys_already_let_in(
    chutes, chutes_env, tmp_path, monkeypatch
) -> None:
    """Two keys, let in one after the other: the second message does not take back the first."""
    agent = AgentConfig(name="claude-code", model_name="bedrock/some-model")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "canary-of-the-key-id")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", CANARY)
    allowed = []
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        with pytest.raises(ChutesRequestError) as refused:
            await _environment(tmp_path, agent, f"after-{len(allowed)}").start(force_build=False)
        allowed.append(name)
        assert refused.value.message.endswith(f"CHUTES_SANDBOX_ENV_ALLOW={','.join(allowed)}")
        monkeypatch.setenv("CHUTES_SANDBOX_ENV_ALLOW", ",".join(allowed))
    env = _environment(tmp_path, agent, "both")
    await env.start(force_build=False)
    await env.stop(delete=True)


async def test_the_sandbox_token_never_goes_along(chutes, chutes_env, tmp_path) -> None:
    agent = terminus(f"openrouter/{MODEL}", env={"SITE_TOKEN": "${CHUTES_SANDBOX_TOKEN}"})
    with pytest.raises(ChutesRequestError, match="SITE_TOKEN. Take that variable out") as refused:
        await _environment(tmp_path, agent).start(force_build=False)
    assert "CHUTES_SANDBOX_ENV_ALLOW" not in refused.value.message
    assert not chutes_env.requests


@pytest.mark.parametrize(
    ("agent", "environ"),
    [
        # Terminus-2 calls the model from this machine with the key.
        (terminus(f"openrouter/{MODEL}"), {"OPENROUTER_API_KEY": CANARY}),
        # Claude Code leaves a subscription's token out for another provider's model.
        (
            AgentConfig(
                name="claude-code",
                model_name=f"openrouter/{MODEL}",
                base_url="https://model.example",
                env={"OPENROUTER_API_KEY": "not-a-host-secret"},
            ),
            {"CLAUDE_CODE_OAUTH_TOKEN": CANARY},
        ),
        (AgentConfig(name="mini-swe-agent", model_name=f"openrouter/{MODEL}"), {}),
        (AgentConfig(name="oracle"), {"ANTHROPIC_API_KEY": CANARY}),
    ],
    ids=["terminus-2", "claude-code-other-provider", "no-key", "oracle"],
)
async def test_a_key_that_stays_on_the_machine_refuses_nothing(
    chutes, chutes_env, tmp_path, monkeypatch, agent, environ
) -> None:
    for name, value in environ.items():
        monkeypatch.setenv(name, value)
    env = _environment(tmp_path, agent)
    await env.start(force_build=False)
    await env.stop(delete=True)
    assert len(chutes_env.sandboxes) == 1


@pytest.mark.parametrize("name", ["claude-code", "codex", "opencode", "mini-swe-agent", "aider"])
async def test_the_env_the_guard_reads_is_the_env_the_agent_sends(
    tmp_path, monkeypatch, name
) -> None:
    """The variables that hold the key on the pinned agent's own commands are among the ones
    ``carried_env`` gives, so a trial refused for its key is one the agent would have ended."""
    from harbor.agents.factory import AgentFactory
    from harbor.environments.base import ExecResult
    from harbor.models.agent.context import AgentContext

    provider = "anthropic" if name == "claude-code" else "openai"
    monkeypatch.setenv(f"{provider.upper()}_API_KEY", CANARY)
    config = AgentConfig(name=name, model_name=f"{provider}/some-model")
    sent: set[str] = set()

    class Environment:
        default_user = None

        async def exec(self, command, env=None, **_: Any) -> ExecResult:
            sent.update(key for key, value in (env or {}).items() if value == CANARY)
            return ExecResult(stdout="CODEX_RUNTIME_ID 1000 1000\n", stderr="", return_code=0)

        async def upload_file(self, *_: Any, **__: Any) -> None: ...

        async def upload_dir(self, *_: Any, **__: Any) -> None: ...

    agent = AgentFactory.create_agent_from_config(config, logs_dir=tmp_path)
    with contextlib.suppress(Exception):
        await agent.run("say hello", Environment(), AgentContext())  # type: ignore[arg-type]
    carried = {key for key, value in he.carried_env(config).items() if value == CANARY}
    assert sent and sent <= carried


async def test_only_off_opts_out(chutes, chutes_env, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv(he.E2EE_ENV, "false")
    with pytest.raises(ChutesRequestError, match="model_e2ee_required"):
        await _environment(tmp_path, terminus()).start(force_build=False)


async def test_a_listed_non_tee_chutes_model_is_plaintext_not_attested(
    chutes, chutes_env, tmp_path
) -> None:
    agent = terminus("chutes/other/model")
    env = _environment(tmp_path, agent)
    await env.start(force_build=False)
    await env.stop(delete=True)
    assert env.model_route is not None
    assert env.model_route["label"] == "not attested (Chutes lists it without confidential compute)"
    lists = [r for r in chutes.requests if r.url.path == "/v1/models"]
    assert len(lists) == 1 and "authorization" not in lists[0].headers
    second = await he.decide(he.agent_route(agent))
    assert second["attested"] is False
    assert len([r for r in chutes.requests if r.url.path == "/v1/models"]) == 1  # kept


async def test_an_unlisted_model_or_an_unreadable_list_is_refused(chutes) -> None:
    with pytest.raises(ChutesRequestError, match="does not carry nobody/x"):
        await he.decide(he.agent_route(terminus("chutes/nobody/x")))
    chutes.status["models"] = 503
    route = he.agent_route(terminus("chutes/other/model"))
    with pytest.raises(ChutesRequestError, match="answered HTTP 503"):
        await he.decide(route)
    chutes.status.clear()
    assert (await he.decide(route))["attested"] is False  # an undecided read is not kept
    assert he.agent_route(terminus(f"openrouter/{MODEL}")).kind == "other"
    assert (await he.decide(he.agent_route(terminus(f"openrouter/{MODEL}"))))["label"] == (
        "not attested (not a Chutes route)"
    )


async def test_an_unreadable_config_fails_closed_and_no_config_is_no_trial(
    chutes, chutes_env, tmp_path, monkeypatch
) -> None:
    env = _environment(tmp_path, terminus())
    env.trial_paths.config_path.write_text("{not json")
    with pytest.raises(ChutesRequestError, match="config.json cannot be read"):
        await env.start(force_build=False)
    folder = env.trial_paths.config_path.parent
    folder.chmod(0)  # a folder that can't be entered: Path.is_file() is False there on Python 3.14
    try:
        with pytest.raises(ChutesRequestError, match="config.json cannot be read"):
            await env.start(force_build=False)
    finally:
        folder.chmod(0o755)
    assert not chutes_env.requests
    env.trial_paths.config_path.unlink()
    await env.start(force_build=False)  # no Harbor trial config: nothing to check
    assert env.model_route is None
    await env.stop(delete=True)
    # Under the opt-out an unreadable config runs, and the evidence says so.
    monkeypatch.setenv(he.E2EE_ENV, he.E2EE_OFF)
    opted = _environment(tmp_path, terminus(), "opted")
    opted.trial_paths.config_path.write_text("{not json")
    await opted.start(force_build=False)
    try:
        assert opted.model_route is not None
        assert opted.model_route["route"] == "unknown" and opted.model_route["opt_out"] is True
        assert ch.trial_evidence("t", [opted])["model"]["label"] == (
            f"not attested ({he.E2EE_ENV}=off)"
        )
    finally:
        await opted.stop(delete=True)


# ---------------------------------------------------------------- loopback endpoints


async def test_loopback_endpoints_the_gateway_another_models_and_another_server(
    chutes, tmp_path
) -> None:
    gateway = gw.Gateway(
        gw.GatewayOptions(model=MODEL, record_dir=tmp_path / "record"), ApiKey(KEY), deps(chutes)
    )
    await gateway.prepare()
    await gateway.start()

    async def plain(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        body = b'{"object": "list", "data": [{"id": "local/model"}]}'
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(plain, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        url = gateway.base_url("trial-1")
        decided = await he.decide(he.agent_route(terminus(f"openai/{MODEL}", base_url=url)))
        assert decided["route"] == "gateway" and decided["attested"] is True
        assert decided["label"] == gw.LABEL
        assert decided["gateway"]["record"] == str(gateway.record.path.resolve())
        assert decided["gateway"]["trial"] == "trial-1"
        assert gateway.token not in json.dumps(decided)  # the path token is never recorded
        with pytest.raises(ChutesRequestError, match="serves moonshotai/Kimi-K2.6-TEE"):
            await he.decide(he.agent_route(terminus("openai/other/model", base_url=url)))
        local = f"http://127.0.0.1:{port}/v1"
        decided = await he.decide(he.agent_route(terminus(f"openai/{MODEL}", base_url=local)))
        assert decided["attested"] is False
        assert decided["label"] == "not attested (a local endpoint, not the E2EE gateway)"
        inside = AgentConfig(name="codex", model_name=f"openai/{MODEL}", base_url=url)
        decided = await he.decide(he.agent_route(inside))
        assert decided["attested"] is False and decided["installed_agent"] is True
        assert "inside the sandbox" in decided["label"]  # the host's gateway is never asked
    finally:
        server.close()
        await gateway.close()


@pytest.mark.parametrize("where", ["host", "agent"])
async def test_a_variable_the_agents_client_does_not_read_never_routes_it(
    chutes, chutes_env, tmp_path, monkeypatch, where
) -> None:
    """Terminus-2's ``chutes/`` route (LiteLLM) reads no ``CHUTES_API_BASE``, so its
    calls go to llm.chutes.ai whatever that variable says. Set to a running gateway of the model,
    it neither labels the trial attested nor lets it through: the trial is refused before any
    request. A ``chutes.ai`` value there still counts."""
    from harbor.agents.agent_auth_resolution import resolve_agent_model_connection

    gateway = gw.Gateway(
        gw.GatewayOptions(model=MODEL, record_dir=tmp_path / "record"), ApiKey(KEY), deps(chutes)
    )
    await gateway.prepare()
    await gateway.start()
    try:
        url = gateway.base_url("trial")
        if where == "host":
            monkeypatch.setenv("CHUTES_API_BASE", url)
            agent = terminus()
        else:
            agent = terminus(env={"CHUTES_API_BASE": url})
        assert resolve_agent_model_connection(agent).execution_base_url is None
        route = he.agent_route(agent)
        assert (route.kind, route.url) == ("chutes", he.LITELLM_CHUTES_BASE)
        assert route.source == "LiteLLM's default for chutes/ models"
        env = _environment(tmp_path, agent)
        with pytest.raises(ChutesRequestError) as refused:
            await env.start(force_build=False)
        assert refused.value.error_code == "model_e2ee_required"
        assert "llm.chutes.ai" in refused.value.message
        assert not chutes_env.requests
        loopback = he.agent_route(terminus(), {"CHUTES_API_BASE": "http://127.0.0.1:9/v1"})
        assert loopback.kind == "chutes"
        chutes_value = he.agent_route(terminus(), {"CHUTES_API_BASE": "https://llm.chutes.ai/v1"})
        assert (chutes_value.kind, chutes_value.source) == (
            "chutes",
            "the environment's CHUTES_API_BASE",
        )
    finally:
        await gateway.close()


async def test_skip_model_parsing_still_reaches_chutes_and_is_refused(
    chutes, chutes_env, tmp_path
) -> None:
    """With ``skip_model_parsing`` Harbor names no provider, but Terminus-2's LiteLLM
    client parses ``chutes/<model>`` itself and calls llm.chutes.ai: a Chutes route, refused
    before any request. With an API format Harbor sends ``openai/<name>`` instead."""
    agent = terminus(skip_model_parsing=True)
    route = he.agent_route(agent, {})
    assert (route.kind, route.model_id, route.url) == ("chutes", MODEL, he.LITELLM_CHUTES_BASE)
    env = _environment(tmp_path, agent)
    with pytest.raises(ChutesRequestError) as refused:
        await env.start(force_build=False)
    assert refused.value.error_code == "model_e2ee_required"
    assert not chutes_env.requests and not chutes.requests
    formatted = terminus(skip_model_parsing=True, model_api_format="openai_chat_completions")
    assert he.agent_route(formatted, {}).kind == "other"
    in_kwargs = terminus(kwargs={"model_api_format": "openai_responses"})
    assert he.agent_route(in_kwargs, {}).model_api_format == "openai_responses"


@pytest.mark.parametrize(
    ("kwargs", "where"),
    [
        ({"llm_call_kwargs": {"api_base": "https://llm.chutes.ai/v1"}}, "llm_call_kwargs.api_base"),
        ({"llm_kwargs": {"base_url": "https://llm.chutes.ai/v1"}}, "llm_kwargs.base_url"),
        ({"llm_call_kwargs": {"custom_llm_provider": "chutes"}}, "custom_llm_provider"),
    ],
)
async def test_a_chutes_url_in_the_agents_nested_kwargs_is_a_chutes_route(
    chutes, chutes_env, tmp_path, kwargs, where
) -> None:
    """Terminus-2 hands ``llm_kwargs`` to LiteLLM (``base_url`` counts when Harbor
    names no URL) and ``llm_call_kwargs`` to each call (its ``api_base`` wins over Harbor's
    ``base_url``, the gateway's included): a Chutes URL there reaches Chutes around the gateway.
    It is a Chutes route, refused before any request, and never labelled attested."""
    route = he.agent_route(terminus(f"openai/{MODEL}", kwargs=kwargs), {})
    assert route.kind == "chutes" and where in (route.source or "")
    env = _environment(tmp_path, terminus(f"openai/{MODEL}", kwargs=kwargs))
    with pytest.raises(ChutesRequestError) as refused:
        await env.start(force_build=False)
    assert refused.value.error_code == "model_e2ee_required"
    assert not chutes_env.requests
    gateway = gw.Gateway(
        gw.GatewayOptions(model=MODEL, record_dir=tmp_path / "record"), ApiKey(KEY), deps(chutes)
    )
    await gateway.prepare()
    await gateway.start()
    try:
        behind = terminus(f"openai/{MODEL}", base_url=gateway.base_url("t"), kwargs=kwargs)
        with pytest.raises(ChutesRequestError, match="model_e2ee_required"):
            await he.decide(he.agent_route(behind, {}))
    finally:
        await gateway.close()
    plain = he.agent_route(terminus(f"openai/{MODEL}", kwargs={"note": "see chutes.ai docs"}), {})
    assert plain.kind == "other"  # only a URL or the provider counts


async def test_the_plugin_refuses_a_chutes_url_it_cannot_replace(
    chutes, tmp_path, monkeypatch
) -> None:
    """The gateway's ``base_url`` does not replace ``llm_call_kwargs.api_base``; the
    plugin refuses the job at its start (no gateway left running)."""
    monkeypatch.setenv("CHUTES_API_KEY", PREFLIGHT_KEY)
    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", lambda: deps(chutes))
    key_file = tmp_path / "chutes-key"
    key_file.write_text(KEY + "\n")
    agent = terminus(kwargs={"llm_call_kwargs": {"api_base": "https://llm.chutes.ai/v1"}})
    plugin = ("chutes_sandboxes.harbor:ChutesE2EEPlugin", {"key_file": str(key_file)})
    with pytest.raises(ChutesRequestError, match="llm_call_kwargs.api_base"):
        await _job(make_task(tmp_path / "tasks"), tmp_path, [agent], [plugin])


async def test_a_simulated_users_model_is_decided_too(
    chutes, chutes_env, tmp_path, monkeypatch
) -> None:
    """Harbor 0.25's simulated user (``--user-agent``, ``--user-model``) calls its own
    model; a Chutes TEE model there is refused before any request, and under the opt-out the
    evidence records it."""
    from harbor.models.bridge import BridgeConfig
    from harbor.models.trial.config import UserAgentConfig

    user = UserAgentConfig(
        name="terminus-2", model_name=f"chutes/{MODEL}", bridge=BridgeConfig(kind="acp")
    )
    env = _environment(tmp_path, AgentConfig(name="nop"), user_agent=user)
    with pytest.raises(ChutesRequestError) as refused:
        await env.start(force_build=False)
    assert refused.value.error_code == "model_e2ee_required"
    assert not chutes_env.requests and not chutes.requests
    monkeypatch.setenv(he.E2EE_ENV, he.E2EE_OFF)
    env = _environment(tmp_path, AgentConfig(name="nop"), "opted", user_agent=user)
    await env.start(force_build=False)
    try:
        assert env.model_route is not None
        assert env.model_route["label"] == "no model calls"
        assert env.model_route["user_agent"]["opt_out"] is True
        assert env.model_route["user_agent"]["label"] == f"not attested ({he.E2EE_ENV}=off)"
    finally:
        await env.stop(delete=True)


async def test_an_attached_sandbox_checks_its_trials_agent_too(
    chutes, chutes_env, tmp_path
) -> None:
    """``--ek attach_sandbox_id`` runs the trial's agent in a sandbox made elsewhere;
    its Chutes TEE model around the gateway is refused all the same, before any request."""
    env = _environment(tmp_path, terminus(), attach_sandbox_id="sbx-1")
    with pytest.raises(ChutesRequestError) as refused:
        await env.start(force_build=False)
    assert refused.value.error_code == "model_e2ee_required"
    assert not chutes_env.requests and not chutes.requests


# ------------------------------------------------------------------------- the plugin


def test_the_plugin_refuses_credentials_and_unknown_options() -> None:
    with pytest.raises(ValueError, match="never a plugin kwarg"):
        he.ChutesE2EEPlugin(api_key="x")
    with pytest.raises(ValueError, match="unknown options"):
        he.ChutesE2EEPlugin(colour="blue")
    with pytest.raises(gw.GatewayConfigError):
        he.ChutesE2EEPlugin(host="0.0.0.0")  # noqa: S104
    assert ch.ChutesE2EEPlugin is he.ChutesE2EEPlugin


async def _job(task: Path, tmp_path: Path, agents: list[AgentConfig], plugins: list[Any]):
    from harbor.cli.job_plugins import PluginConfig, attach_job_plugins
    from harbor.job import Job
    from harbor.models.job.config import JobConfig

    config = JobConfig(
        job_name="e2ee",
        jobs_dir=tmp_path / "jobs",
        tasks=[TaskConfig(path=task)],
        agents=agents,
        environment=EnvironmentConfig(import_path=IMPORT),
    )
    job = await Job.create(config)
    configs = [PluginConfig(import_path=path, kwargs=kwargs) for path, kwargs in plugins]
    return job, await attach_job_plugins(job, configs)


async def test_the_plugin_refuses_an_installed_agent_and_needs_its_key_file(
    chutes, chutes_env, tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("CHUTES_API_KEY", PREFLIGHT_KEY)
    task = make_task(tmp_path / "tasks")
    plugin = ("chutes_sandboxes.harbor:ChutesE2EEPlugin", {})
    with pytest.raises(ChutesRequestError, match="model_e2ee_key_required"):
        await _job(task, tmp_path / "a", [terminus()], [plugin])
    installed = AgentConfig(name="mini-swe-agent", model_name=f"chutes/{MODEL}")
    monkeypatch.setenv("MSWEA_API_KEY", PREFLIGHT_KEY)  # Harbor's preflight for that agent
    with pytest.raises(ChutesRequestError, match="installed agent"):
        await _job(task, tmp_path / "b", [installed], [plugin])
    monkeypatch.setenv(he.E2EE_ENV, he.E2EE_OFF)
    job, plugins = await _job(task, tmp_path / "c", [terminus()], [plugin])
    assert plugins[0].gateways == {} and plugins[0].routed == {}
    assert all(c.agent.base_url is None for c in job._remaining_trial_configs)
    assert not chutes_env.requests and not chutes.requests


async def test_the_plugin_keeps_the_agents_concurrency_pool(chutes, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_API_KEY", PREFLIGHT_KEY)
    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", lambda: deps(chutes))
    key_file = tmp_path / "chutes-key"
    key_file.write_text(KEY + "\n")
    from harbor.job import Job
    from harbor.models.job.config import JobConfig

    task = make_task(tmp_path / "tasks")
    config = JobConfig(
        job_name="pool",
        jobs_dir=tmp_path / "jobs",
        tasks=[TaskConfig(path=task)],
        agents=[terminus(n_concurrent=1)],
        n_attempts=2,
        environment=EnvironmentConfig(import_path=IMPORT),
    )
    job = await Job.create(config)
    before = {c.agent.concurrency_key for c in job._remaining_trial_configs}
    plugin = he.ChutesE2EEPlugin(key_file=str(key_file))
    await plugin.on_job_start(job)
    try:
        configs = job._remaining_trial_configs
        assert len(configs) == 2 and len(before) == 1
        urls = {c.agent.base_url for c in configs}
        assert len(urls) == 2  # each trial its own path of the one gateway
        assert all(
            u.endswith(f"/t/{gw.trial_segment(c.trial_name)}/v1")
            for u, c in zip([c.agent.base_url for c in configs], configs, strict=True)
        )
        keys = {c.agent.concurrency_key for c in configs}
        assert len(keys) == 1 and keys.pop().startswith("group:chutes-e2ee-")
        assert configs[0].agent is not configs[1].agent
    finally:
        await plugin.on_job_end(None)


async def test_a_refused_listing_names_its_cause_in_the_plugins_refusal(
    chutes, tmp_path, monkeypatch
) -> None:
    """Client 0.7.0: a key the instance listing refuses stops the job with the listing's status
    and ``models check``'s wording, then the record's path."""
    monkeypatch.setenv("CHUTES_API_KEY", PREFLIGHT_KEY)
    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", lambda: deps(chutes))
    chutes.status["instances"] = 401
    key_file = tmp_path / "chutes-key"
    key_file.write_text(KEY + "\n")
    from harbor.job import Job
    from harbor.models.job.config import JobConfig

    task = make_task(tmp_path / "tasks")
    config = JobConfig(
        job_name="refused",
        jobs_dir=tmp_path / "jobs",
        tasks=[TaskConfig(path=task)],
        agents=[terminus()],
        environment=EnvironmentConfig(import_path=IMPORT),
    )
    job = await Job.create(config)
    plugin = he.ChutesE2EEPlugin(key_file=str(key_file))
    with pytest.raises(ChutesRequestError) as refused:
        await plugin.on_job_start(job)
    assert refused.value.error_code == "model_attestation_unavailable"
    assert refused.value.message.startswith(
        f"the E2EE gateway for {MODEL} admitted no instance, so no trial starts: no instance "
        "listing: HTTP 401 (the key was refused); record "
    )


def _turn(keystrokes: list[str]) -> str:
    return json.dumps(
        {
            "analysis": "terminal inspected",
            "plan": "write the answer",
            "commands": [{"keystrokes": k, "duration": 0.3} for k in keystrokes],
            "task_complete": True,
        }
    )


async def test_the_plugin_routes_terminus_through_the_gateway_end_to_end(
    chutes, chutes_env, tmp_path, monkeypatch
) -> None:
    """``--plugin chutes_sandboxes.harbor:ChutesE2EEPlugin --plugin-kwarg key_file=<path>`` and
    ``ChutesEvidencePlugin`` through Harbor's own plugin loading and ``Job``: Terminus-2 with
    ``chutes/<model>`` reaches the model only through the gateway, every call end-to-end encrypted
    to an admitted instance and recorded under the trial's name; the trial is graded; its
    evidence names the route and its calls, and its artifacts carry the gateway's record."""
    from harbor.cli.job_plugins import finalize_job_plugins

    chutes_env.executor.persistent = True
    monkeypatch.setenv("CHUTES_API_KEY", PREFLIGHT_KEY)
    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", lambda: deps(chutes))
    turns = iter([_turn(["echo 42 > /app/answer.txt\n"])])
    chutes.reply_content = lambda body: next(turns, _turn([]))
    key_file = tmp_path / "chutes-key"
    key_file.write_text(KEY + "\n")
    agent = terminus(
        kwargs={
            "record_terminal_session": False,
            "llm_kwargs": {"num_retries": 0},
            "model_info": {
                "max_input_tokens": 262144,
                "max_output_tokens": 4096,
                "max_tokens": 4096,
                "input_cost_per_token": 0.0,
                "output_cost_per_token": 0.0,
            },
        }
    )
    job, plugins = await _job(
        make_task(tmp_path / "tasks"),
        tmp_path,
        [agent],
        [
            ("chutes_sandboxes.harbor:ChutesE2EEPlugin", {"key_file": str(key_file)}),
            ("chutes_sandboxes.harbor:ChutesEvidencePlugin", {}),
        ],
    )
    e2ee_plugin = plugins[0]
    (gateway,) = e2ee_plugin.gateways.values()
    job_result = await job.run()
    await finalize_job_plugins(plugins, job_result)
    (result,) = job_result.trial_results
    assert result.exception_info is None, result.exception_info
    assert result.verifier_result.rewards == {"reward": 1.0}
    trial_dir = job.job_dir / result.trial_name
    config = json.loads((trial_dir / "config.json").read_text())
    assert config["agent"]["base_url"] == gateway.base_url(result.trial_name)
    # Every model call went through the gateway, end-to-end encrypted; none in plaintext.
    assert len(chutes.invoked) >= 2
    assert all(call["body"]["model"] == MODEL for call in chutes.invoked)
    assert not [r for r in chutes.requests if r.url.host == "llm.chutes.ai" and r.method == "POST"]
    # The evidence: the route and the record's copy, the trial's calls named.
    evidence = json.loads((trial_dir / "artifacts" / ch.EVIDENCE_FILE).read_text())
    model = evidence["model"]
    assert model["route"] == "gateway" and model["attested"] is True
    assert model["label"] == gw.LABEL and model["opt_out"] is False
    assert gateway.token not in json.dumps(evidence)
    copy = model["gateway"]["record_copy"]
    assert copy["file"] == ch.MODEL_ATTESTATION_FILE
    assert copy["completed_chat_calls"] == len(copy["trial_chat_calls"]) == len(chutes.invoked)
    copied = (trial_dir / "artifacts" / ch.MODEL_ATTESTATION_FILE).read_bytes()
    assert gateway.record.path.read_bytes().startswith(copied)
    chats = [
        json.loads(line)["data"]
        for line in copied.splitlines()
        if json.loads(line)["op"] == "model_call"
        and json.loads(line)["stage"] == "accept"
        and json.loads(line)["data"]["purpose"] == "chat"
    ]
    assert {c["trial_id"] for c in chats} == {gw.trial_segment(result.trial_name)}
    assert all(c["e2ee"]["instance_id"] in (IID1, IID2) for c in chats)
    # The gateway closed with the job, and neither key is anywhere in the job directory.
    assert json.loads(gateway.record.path.read_bytes().splitlines()[-1])["op"] == "gateway_close"
    for path in job.job_dir.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert KEY.encode() not in data, path
            assert PREFLIGHT_KEY.encode() not in data, path
