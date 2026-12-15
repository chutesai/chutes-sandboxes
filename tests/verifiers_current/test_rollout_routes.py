"""verifiers' own ``Rollout`` (0.3.1 here; the file runs unchanged under 0.4.0) with
``ChutesRuntime`` and host routes declared before the create, against the fake API, with no network.

The harness is verifiers' own ``bash``: its setup installs the program with
``prepare_uv_script``, and its launch runs it with ``--base-url`` set to the route. The
interception server is verifiers' own, with ``tunnel: custom`` (bound to loopback here); the model
behind it is a loopback fake that answers ``42``. The fake sandbox has no network, so an exec hook
stands in for the two commands that would reach out:

- the install (``uv sync --script``), which needs PyPI in the phase it runs in;
- the program, which posts one chat completion to its ``--base-url``. The sandbox's egress check
  decides first, as the TD's egress service does (``plans.match`` on the current phase's rules).
  A stand-in for the caller's TLS proxy in front of the custom tunnel then maps the public host
  to the interception server's loopback port.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

import httpx
import pytest

from chutes_sandboxes import errors as core
from chutes_sandboxes import plans
from chutes_sandboxes.runtime import (
    ChutesConfig,
    ChutesRequestError,
    ChutesRuntime,
    ChutesScoredFailure,
)
from tests.fakes.executor import ExecOutcome

PYPI = ["pypi.org", "files.pythonhosted.org"]
EXACT = "https://evals.example.com"
SUFFIX = "https://t7x2k.tunnel.example.net"


def _advances(sbx) -> list[str]:
    return [r["to"] for r in sbx.records if r["op"] == "egress_advance" and r["stage"] == "outcome"]


def _hook(proxies: dict[str, int], seen: list[tuple[str, str]]):
    """The install and the program, each checked against the sandbox's plan in its phase."""

    async def program(sbx, args: dict[str, str]) -> ExecOutcome:
        url = urlsplit(args["--base-url"])
        host, port = url.hostname or "", url.port or 443
        if url.scheme != "https" or not plans.match(sbx.plan, sbx.phase, host, port):
            return ExecOutcome(7, None, False, b"", f"egress denied: {host}:{port}\n".encode(), 1)
        async with httpx.AsyncClient() as client:
            reply = await client.post(
                f"http://127.0.0.1:{proxies[host]}{url.path}/chat/completions",
                headers={"Authorization": f"Bearer {args['--api-key']}"},
                json={
                    "model": args["--model"],
                    "messages": [
                        {"role": "system", "content": args["--system-prompt"]},
                        {"role": "user", "content": args["--prompt"]},
                    ],
                },
            )
        if reply.status_code != 200:
            return ExecOutcome(1, None, False, b"", reply.content, 1)
        answer = reply.json()["choices"][0]["message"]["content"]
        return ExecOutcome(0, None, False, answer.encode(), b"", 1)

    async def hook(sbx, argv, cwd, env, timeout):
        if len(argv) > 2 and "uv sync --script" in argv[2]:
            seen.append(("install", sbx.phase))
            if not all(plans.match(sbx.plan, sbx.phase, host, 443) for host in PYPI):
                return ExecOutcome(1, None, False, b"", b"uv: PyPI unreachable\n", 1)
            return ExecOutcome(0, None, False, b"/usr/bin/python3\n", b"", 1)
        args = dict(a.split("=", 1) for a in argv[2:] if a.startswith("--") and "=" in a)
        if "--base-url" in args:
            seen.append(("program", sbx.phase))
            return await program(sbx, args)
        return None

    return hook


async def _model_server():
    """A loopback OpenAI-compatible model that answers every chat completion with ``42``."""
    from aiohttp import web

    async def completions(request: web.Request) -> web.Response:
        body = await request.json()
        return web.json_response(
            {
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "created": 0,
                "model": body.get("model", "m"),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "42"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        )

    app = web.Application()
    app.router.add_post("/v1/chat/completions", completions)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


def _rollout(chutes_env, monkeypatch, config: ChutesConfig, public_url: str):
    """One verifiers ``Rollout`` (open, step, close, as ``Agent.run`` drives it) of the bash
    harness in a ``ChutesRuntime`` the caller started, through verifiers' custom tunnel at
    ``public_url``. Returns ``(rollout, trace, runtime, seen)``."""
    import verifiers.v1 as vf
    from verifiers.v1.clients import ModelContext
    from verifiers.v1.configs.agent import AgentConfig
    from verifiers.v1.configs.client import EvalClientConfig
    from verifiers.v1.harnesses.bash.harness import BashHarness, BashHarnessConfig
    from verifiers.v1.interception import InterceptionServer, InterceptionServerConfig
    from verifiers.v1.interception.tunnel import CustomTunnel, CustomTunnelConfig
    from verifiers.v1.rollout import Rollout, RolloutTimeouts
    from verifiers.v1.session import RolloutLimits

    # verifiers' custom tunnel binds 0.0.0.0 on its port (custom.py:34); a test listens on
    # loopback only, on an ephemeral port.
    monkeypatch.setattr(CustomTunnel, "bind_host", "127.0.0.1")
    monkeypatch.setattr(CustomTunnel, "bind_port", property(lambda self: 0))

    class AnswerTask(vf.Task[vf.TaskData]):
        @vf.reward(weight=1.0)
        async def answer(self, trace) -> float:
            return 1.0 if trace.last_reply == "42" else 0.0

    proxies: dict[str, int] = {}
    seen: list[tuple[str, str]] = []
    chutes_env.exec_hook = _hook(proxies, seen)

    async def go():
        model, port = await _model_server()
        ctx = ModelContext(
            model="test-model",
            client=EvalClientConfig(
                base_url=f"http://127.0.0.1:{port}/v1", api_key_var="HARNESS_UNSET_KEY"
            ),
        )
        tunnel = CustomTunnelConfig(url=public_url, port=443)
        server = InterceptionServer(InterceptionServerConfig(tunnel=tunnel), requires_tunnel=True)
        try:
            async with server:
                proxies[urlsplit(public_url).hostname or ""] = server.port
                runtime = ChutesRuntime(config)
                await runtime.start()
                try:
                    rollout = Rollout(
                        task=AnswerTask(vf.TaskData(idx=0, prompt="6 x 7?"), vf.TaskConfig()),
                        agent_config=AgentConfig(),
                        harness=BashHarness(BashHarnessConfig()),
                        ctx=ctx,
                        runtime_config=config,
                        timeouts=RolloutTimeouts(),
                        limits=RolloutLimits(),
                        interception=server,
                        runtime=runtime,
                    )
                    if await rollout.open():
                        await rollout.step()
                        if rollout.ok:
                            rollout.trace.stop("agent_completed")
                    trace = await rollout.close()
                finally:
                    await runtime.stop()
        finally:
            await model.cleanup()
        return rollout, trace, runtime

    rollout, trace, runtime = asyncio.run(go())
    return rollout, trace, runtime, seen


@pytest.mark.parametrize(
    ("public_url", "route"),
    [(EXACT, "evals.example.com"), (SUFFIX, "*.tunnel.example.net")],
    ids=["custom-tunnel-exact-host", "suffix-route"],
)
def test_a_remote_harness_reaches_a_declared_route_and_scores(
    chutes_env, monkeypatch, public_url, route
) -> None:
    """Rollout order: the caller's ``start``, then ``prepare_setup``, task and harness setup
    (the install in the setup phase, with PyPI), ``prepare_execution`` with the custom tunnel's
    route, the advance, and the program in the agent phase reaching the model through the route,
    to a score of 1.0. ``host_url`` is the identity for the public URL."""
    config = ChutesConfig(allow=[], setup_allow=PYPI, host_routes=[route])
    rollout, trace, runtime, seen = _rollout(chutes_env, monkeypatch, config, public_url)
    assert rollout.failure is None, rollout.failure
    assert trace.last_reply == "42" and trace.reward == 1.0
    assert seen == [("install", "setup"), ("program", "agent")]
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    assert _advances(sbx) == ["agent"] and sbx.deleted
    assert runtime.host_url(f"{public_url}/v1") == f"{public_url}/v1"


@pytest.mark.parametrize(
    ("public_url", "host_routes"),
    [
        (EXACT, []),
        (EXACT, ["other.example.com"]),
        (EXACT, ["*.evals.example.com"]),
        (SUFFIX, ["*.other.example.net"]),
    ],
    ids=["none-declared", "another-host", "a-suffix-never-covers-its-apex", "another-suffix"],
)
def test_an_undeclared_route_host_is_refused_before_the_agent_starts(
    chutes_env, monkeypatch, public_url, host_routes
) -> None:
    """Nothing advances and the program never runs: a pre-start request error that names the
    host and the setting."""
    host = urlsplit(public_url).hostname
    config = ChutesConfig(allow=[], setup_allow=PYPI, host_routes=host_routes)
    rollout, trace, runtime, seen = _rollout(chutes_env, monkeypatch, config, public_url)
    failure = rollout.failure
    assert isinstance(failure, ChutesRequestError), failure
    assert failure.error_code == "host_route_refused" and not failure.retryable
    assert failure.details == {"hosts": [host], "routes": [], "setting": "host_routes"}
    assert repr(host) in failure.message
    assert "host_routes" in failure.message and plans.HOST_ROUTES_ENV in failure.message
    assert "the agent has not started" in failure.message
    assert seen == [("install", "setup")]  # setup ran; the program did not
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    assert _advances(sbx) == [] and sbx.deleted
    assert trace.ok is False and runtime.candidate_started is False


async def _started(config: ChutesConfig) -> ChutesRuntime:
    runtime = ChutesRuntime(config)
    await runtime.start()
    await runtime.prepare_setup()
    return runtime


def test_routes_none_is_refused_a_single_use_sandbox_has_one_setup_phase(chutes_env) -> None:
    async def go():
        runtime = await _started(
            ChutesConfig(allow=[], setup_allow=[], host_routes=["evals.example.com"])
        )
        with pytest.raises(ChutesScoredFailure) as info:
            await runtime.prepare_execution(None)
        phase = runtime._phase
        await runtime.teardown()
        return runtime, info.value, phase

    runtime, err, phase = asyncio.run(go())
    assert err.error_code == "harness_unsupported"
    assert "single-use sandbox has one setup phase" in err.message
    assert phase == "setup" and _advances(chutes_env.sandboxes[runtime.sandbox_id]) == []


@pytest.mark.parametrize("setup_allow", [[], None], ids=["after-the-advance", "no-setup-phase"])
def test_routes_none_in_the_agent_phase_without_grading_allow_is_refused(
    chutes_env, setup_allow
) -> None:
    """verifiers 0.4.0 grades a shared-box Harbor task after ``prepare_execution(None)``
    (``tasksets/harbor/taskset.py:374``), asking for unrestricted egress. With no grading phase
    declared it is refused, naming ``grading_allow``: nothing advances and no egress widens, and
    the sandbox stays usable (the refusal is not recorded)."""

    async def go():
        runtime = await _started(ChutesConfig(allow=["pypi.org"], setup_allow=setup_allow))
        await runtime.prepare_execution([])
        with pytest.raises(ChutesScoredFailure) as info:
            await runtime.prepare_execution(None)
        phase = runtime._phase
        result = await runtime.run(["true"], {})
        await runtime.teardown()
        return runtime, info.value, phase, result

    runtime, err, phase, result = asyncio.run(go())
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    assert err.error_code == "grading_policy_required" and not err.retryable
    assert "ChutesConfig(grading_allow=[...])" in err.message
    assert err.details == {"setting": "grading_allow"} and err.sandbox_id == runtime.sandbox_id
    assert phase == "agent" and result.exit_code == 0
    assert _advances(sbx) == (["agent"] if setup_allow is not None else [])
    assert sbx.plan["grading"] is None
    assert sbx.plan["agent"]["allow"] == plans.verifiers_rules(["pypi.org"], [])


@pytest.mark.parametrize("setup_allow", [[], None], ids=["after-the-advance", "no-setup-phase"])
def test_routes_none_in_the_agent_phase_advances_to_the_declared_grading_phase(
    chutes_env, setup_allow, caplog
) -> None:
    """With ``grading_allow`` the plan has a grading phase of exactly those hosts, within the
    agent phase; ``prepare_execution(None)`` advances to it, logged, and a second call changes
    nothing more. The advance is a recorded operation the terminal check binds."""
    caplog.set_level("INFO", logger="chutes_sandboxes.runtime")
    config = ChutesConfig(
        allow=[*PYPI, "api.example.com"], setup_allow=setup_allow, grading_allow=PYPI
    )

    async def go():
        runtime = await _started(config)
        await runtime.prepare_execution([])
        await runtime.prepare_execution(None)
        await runtime.prepare_execution(None)
        phase = runtime._phase
        result = await runtime.run(["true"], {})
        await runtime.teardown()
        return runtime, phase, result

    runtime, phase, result = asyncio.run(go())
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    assert phase == "grading" and result.exit_code == 0
    assert _advances(sbx) == (["agent", "grading"] if setup_allow is not None else ["grading"])
    assert sbx.plan["grading"] == {"allow": plans.verifiers_rules(PYPI, [])}
    assert plans.match(sbx.plan, "grading", "pypi.org", 443)
    assert not plans.match(sbx.plan, "grading", "api.example.com", 443)
    assert [e["op"] for e in runtime.call_log()].count("egress_advance") == len(_advances(sbx))
    messages = [r.getMessage() for r in caplog.records if r.name == "chutes_sandboxes.runtime"]
    assert (
        f"prepare_execution(None): sandbox {runtime.sandbox_id} advances to its grading phase "
        "(grading_allow: files.pythonhosted.org, pypi.org)"
    ) in messages
    assert f"prepare_execution(None): sandbox {runtime.sandbox_id} is already grading" in messages


@pytest.mark.parametrize("setup_allow", [[], None], ids=["setup-phase", "no-setup-phase"])
def test_an_empty_route_list_is_unchanged(chutes_env, setup_allow) -> None:
    """``[]`` advances from setup to the agent phase, and is a no-op without a setup phase."""

    async def go():
        config = ChutesConfig(allow=[], setup_allow=setup_allow, host_routes=["evals.example.com"])
        runtime = await _started(config)
        await runtime.prepare_execution([])
        started = runtime.candidate_started
        await runtime.teardown()
        return runtime, started

    runtime, started = asyncio.run(go())
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    assert started is True
    assert _advances(sbx) == (["agent"] if setup_allow is not None else [])


def test_the_create_carries_the_routes_in_the_agent_phase_only(chutes_env, monkeypatch) -> None:
    """``host_routes`` (here from ``CHUTES_SANDBOX_HOST_ROUTES``) are port-443 rules of the
    agent phase; setup keeps its own hosts, and a suffix does not add its apex."""
    monkeypatch.setenv(plans.HOST_ROUTES_ENV, " evals.example.com , *.tunnel.example.net,")
    config = ChutesConfig(allow=["github.com"], setup_allow=PYPI)
    assert config.host_routes == ["evals.example.com", "*.tunnel.example.net"]

    async def go():
        runtime = await _started(config)
        await runtime.teardown()

    asyncio.run(go())
    (body,) = chutes_env.sandbox_bodies()
    routes = [
        {"host": "evals.example.com", "ports": [443]},
        {"host": "*.tunnel.example.net", "ports": [443]},
    ]
    assert body["egress"]["agent"]["allow"] == [*plans.verifiers_rules(["github.com"], []), *routes]
    assert body["egress"]["setup"]["allow"] == plans.verifiers_rules(PYPI, [])
    assert ChutesConfig(allow=[], host_routes=[]).host_routes == []


@pytest.mark.parametrize(
    "entry", ["*", "*.", "https://evals.example.com", "evals.example.com:8443"]
)
def test_a_host_route_is_a_host_or_suffix_never_star(chutes_env, entry) -> None:
    """Refused before any request: ``*``, a URL, or a port."""
    runtime = ChutesRuntime(ChutesConfig(allow=[], host_routes=[entry]))
    with pytest.raises(core.ChutesRequestError) as info:
        asyncio.run(runtime.start())
    assert info.value.error_code == "egress_policy_invalid"
    assert info.value.details["path"] == "host_routes[0]"
    assert chutes_env.requests == []
