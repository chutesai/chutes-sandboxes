"""Whole rollouts of verifiers that build a ``ChutesBackend`` from a config. A hook of the fake API
stands in for the three things that would need the network: uv, the relay and the harness program,
whose one model call goes through verifiers' own interception server."""

from __future__ import annotations

import asyncio
import json
import os
from urllib.parse import urlsplit

import httpx
import pytest
import verifiers.v1 as vf
from aiohttp import web
from verifiers.v1.agent import Agent
from verifiers.v1.interception import InterceptionServer, InterceptionServerConfig
from verifiers.v1.interception.tunnel import CustomTunnel, CustomTunnelConfig
from verifiers.v1.runtimes import make_backend, provision_runtime
from verifiers.v1.utils.artifacts import Artifact

from chutes_sandboxes import lifecycle, plans
from chutes_sandboxes.verifiers import (
    ChutesBackendConfig,
    ChutesPlatformFault,
    ChutesScoredFailure,
    require_final_check,
)
from tests.fakes.executor import ExecOutcome

pytestmark = pytest.mark.anyio

TUNNEL = "evals.example.com"
CLOSED = {"allow": [], "host_routes": [TUNNEL]}


class Answer(vf.Task[vf.TaskData]):
    @vf.reward(weight=1.0)
    async def answer(self, trace) -> float:
        return float(trace.last_reply == "42")


class SharedGrading(Answer):
    @vf.reward(weight=1.0)
    async def graded(self, runtime) -> float:
        await runtime.set_network(vf.NetworkPolicyConfig())  # as verifiers' Harbor tasks do
        return float((await runtime.run(["echo", "1"], {})).stdout)


class IsolatedGrading(Answer):
    async def finalize(self, trace, runtime) -> None:
        await runtime.write("/app/out/answer.txt", trace.last_reply.encode())

    async def stage_verifier(self, runtime) -> None:
        await runtime.write("/tests/expected", b"42")

    @vf.reward(weight=1.0)
    async def graded(self, runtime) -> float:
        compared = await runtime.run(["cmp", "/tests/expected", "/app/out/answer.txt"], {})
        return float(compared.exit_code == 0)


class World:
    """What the sandbox would reach, and what ran in which phase."""

    def __init__(self) -> None:
        self.seen: list[tuple[str, str]] = []
        self.interception = 0

    def done(self, code: int = 0, out: bytes = b"", err: bytes = b"") -> ExecOutcome:
        return ExecOutcome(code, None, False, out, err, 1)

    async def hook(self, sandbox, argv, cwd, env, timeout) -> ExecOutcome | None:
        options = dict(zip(argv, argv[1:], strict=False))
        options.update(arg.split("=", 1) for arg in argv if arg.startswith("--") and "=" in arg)
        if "uv sync --script" in " ".join(argv):
            self.seen.append(("install", sandbox.phase))
            pypi = ("pypi.org", "files.pythonhosted.org")
            if all(plans.match(sandbox.plan, sandbox.phase, host, 443) for host in pypi):
                return self.done(out=b"/usr/bin/python3\n")
            return self.done(1, err=b"PyPI can't be reached")
        if "--ready" in options:
            self.seen.append(("relay", sandbox.phase))
            sandbox.relay = sandbox.root / options["--config"].lstrip("/")
            (sandbox.root / options["--pid"].lstrip("/")).write_text("77")
            (sandbox.root / options["--ready"].lstrip("/")).write_text("4567")
            await asyncio.sleep(3600)
        if len(argv) > 2 and "kill -HUP" in argv[2]:
            os.replace(f"{sandbox.relay}.next", sandbox.relay)
            return self.done()
        if "--base-url" in options:
            self.seen.append(("agent", sandbox.phase))
            return self.done(out=await self.ask(sandbox, options))
        return None

    async def ask(self, sandbox, options) -> bytes:
        assert options["--base-url"] == "http://127.0.0.1:4567/v1"
        relay = json.loads(sandbox.relay.read_bytes())
        assert plans.match(sandbox.plan, sandbox.phase, urlsplit(relay["upstream"]).hostname, 443)
        async with httpx.AsyncClient() as http:
            answer = await http.post(
                f"http://127.0.0.1:{self.interception}/v1/chat/completions",
                headers={"Authorization": f"Bearer {relay['tokens'][options['--api-key']]}"},
                json={
                    "model": options["--model"],
                    "messages": [{"role": "user", "content": "6 x 7?"}],
                },
            )
        assert answer.status_code == 200, answer.text
        return answer.json()["choices"][0]["message"]["content"].encode()


async def model(request: web.Request) -> web.Response:
    choice = {
        "index": 0,
        "message": {"role": "assistant", "content": "42"},
        "finish_reason": "stop",
    }
    usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    completion = {"id": "c", "object": "chat.completion", "created": 0, "model": "m"}
    return web.json_response({**completion, "choices": [choice], "usage": usage})


@pytest.fixture
async def rollout(chutes_env, monkeypatch):
    """``await rollout(runtime, task_class, **data)`` gives the trace; ``rollout.world`` what ran."""
    monkeypatch.setattr(CustomTunnel, "bind_host", "127.0.0.1")
    monkeypatch.setattr(CustomTunnel, "bind_port", property(lambda self: 0))
    world = World()
    chutes_env.exec_hook = world.hook
    app = web.Application()
    app.router.add_post("/v1/chat/completions", model)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    port = runner.addresses[0][1]
    tunnel = CustomTunnelConfig(url=f"https://{TUNNEL}", port=443)
    config = InterceptionServerConfig(tunnel=tunnel)

    async def run(runtime, task_class=Answer, *, lend=None, **data):
        agent = Agent(
            vf.AgentConfig(
                model="m",
                client={
                    "type": "eval",
                    "base_url": f"http://127.0.0.1:{port}/v1",
                    "api_key_var": "UNSET_KEY",
                },
                harness={"id": "bash"},
                runtime={
                    "type": "custom",
                    "import_path": "chutes_sandboxes.verifiers.ChutesBackend",
                    **runtime,
                },
            ),
            interception=server,
        )
        task = task_class(vf.TaskData(idx=0, prompt="6 x 7?", **data), vf.TaskConfig())
        return await agent.run(task, runtime=lend)

    async with InterceptionServer(config, requires_tunnel=True) as server:
        world.interception = server.port
        run.world = world
        yield run
    await runner.cleanup()


def advances(sandbox) -> list[str]:
    done = [r for r in sandbox.records if r["op"] == "egress_advance" and r["stage"] == "outcome"]
    return [record["to"] for record in done]


async def test_a_config_is_enough_for_a_rollout(rollout, chutes_env) -> None:
    trace = await rollout(CLOSED)
    assert trace.ok and trace.reward == 1.0, trace.errors
    assert set(rollout.world.seen) == {("install", "setup"), ("relay", "setup"), ("agent", "agent")}
    (sandbox,) = chutes_env.sandboxes.values()
    assert advances(sandbox) == ["agent"] and sandbox.state == "closed"
    saved = json.loads(trace.model_dump_json())["agent"]["runtime"]
    assert saved["id"] == sandbox.id
    assert saved["chutes"] == {"sandbox_id": sandbox.id, "final_check": "passed"}
    require_final_check(trace)


async def test_an_undeclared_route_stops_before_the_agent(rollout) -> None:
    trace = await rollout({"allow": []})
    assert trace.last_error.type == "ChutesRequestError"
    assert (
        "host_route_refused: the agent phase does not allow the harness's own route "
        f"({TUNNEL}): declare its host in host_routes before the start, exactly or as *.suffix "
        "(https on port 443)"
    ) in trace.last_error.message
    assert ("relay", "setup") in rollout.world.seen
    assert ("agent", "agent") not in rollout.world.seen


async def test_a_rollout_without_a_policy_makes_no_sandbox(rollout, chutes_env) -> None:
    trace = await rollout({"host_routes": [TUNNEL]})
    assert "egress_policy_required" in trace.last_error.message and chutes_env.requests == []
    with pytest.raises(ChutesScoredFailure, match="no sandbox"):
        require_final_check(trace)


async def test_the_tasks_own_policy_is_enough(rollout, chutes_env) -> None:
    policy = vf.NetworkPolicyConfig(allow=["pypi.org"])
    trace = await rollout({"host_routes": [TUNNEL]}, network=policy)
    assert trace.ok, trace.errors
    (sandbox,) = chutes_env.sandboxes.values()
    assert [r["host"] for r in sandbox.plan["agent"]["allow"]] == ["pypi.org", TUNNEL]


async def test_a_failed_final_check_is_in_the_trace(rollout, chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(lifecycle, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.close_transcript = "incomplete"
    trace = await rollout(CLOSED)
    assert trace.ok and trace.reward == 1.0  # verifiers only logs what its own stop raises
    assert trace.agent.runtime.chutes["final_check"] == "failed: transcript_incomplete"
    with pytest.raises(ChutesScoredFailure, match="do not use this result") as info:
        require_final_check(trace)
    assert info.value.error_code == "transcript_incomplete"
    assert info.value.sandbox_id == trace.agent.runtime.id


async def test_an_owner_gets_the_failed_check_raised(chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(lifecycle, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.close_transcript = "incomplete"
    with pytest.raises(ChutesScoredFailure, match="Do not use its results"):
        async with provision_runtime(ChutesBackendConfig(allow=[], setup_allow=None)) as box:
            await box.run(["true"], {})


async def test_the_end_of_the_program_deletes_what_is_still_open(chutes_env) -> None:
    backend = make_backend(ChutesBackendConfig(allow=[]))
    await backend.start()
    await asyncio.to_thread(backend.cleanup)  # verifiers calls it when the interpreter ends
    assert chutes_env.sandboxes[backend.info.id].state == "closed"
    assert backend.info.chutes["final_check"] == "pending"


async def test_nothing_runs_without_a_verified_attestation(rollout, chutes_env) -> None:
    chutes_env.faults.attestation = "failed"
    trace = await rollout(CLOSED)
    assert trace.last_error.type == "ChutesPlatformFault"
    assert "Nothing has run in it: try again" in trace.last_error.message
    (sandbox,) = chutes_env.sandboxes.values()
    assert sandbox.execs == {} and sandbox.state == "closed"
    with pytest.raises(ChutesScoredFailure):
        require_final_check(trace)


async def test_a_sandbox_that_could_not_be_deleted_is_named(chutes_env, caplog) -> None:
    chutes_env.faults.attestation = "failed"
    chutes_env.faults.sequence["DELETE", "/v1/sandboxes/{id}"] = ["500:internal_error"] * 20
    with pytest.raises(ChutesPlatformFault, match="attestation_failed"):
        async with provision_runtime(ChutesBackendConfig(allow=[])):
            pass
    (sandbox,) = chutes_env.sandboxes.values()
    assert sandbox.state != "closed"
    assert (
        f"{sandbox.id} could not be deleted and may still run. Try again with: "
        f"chutes-sandboxes rm {sandbox.id}"
    ) in caplog.messages


async def test_grading_in_the_agents_sandbox_needs_its_hosts(rollout, chutes_env) -> None:
    runtime = {"allow": ["pypi.org"], "host_routes": [TUNNEL]}
    trace = await rollout(runtime, SharedGrading)
    assert trace.last_error.type == "ChutesScoredFailure"
    assert set(trace.rewards.values()) == {None}
    assert "set grading_allow to the hosts the grading reaches" in trace.last_error.message
    trace = await rollout({**runtime, "grading_allow": ["pypi.org"]}, SharedGrading)
    assert trace.ok and trace.reward == 2.0, trace.errors
    refused, graded = chutes_env.sandboxes.values()
    assert advances(refused) == ["agent"] and advances(graded) == ["agent", "grading"]


async def test_an_isolated_grading_has_a_sandbox_of_its_own(rollout, chutes_env) -> None:
    data = {"scoring": {"mode": "isolated"}, "artifacts": [Artifact(source="/app/out")]}
    trace = await rollout(CLOSED, IsolatedGrading, **data)
    assert trace.ok and trace.reward == 2.0, trace.errors
    solver, grader = chutes_env.sandboxes.values()
    assert advances(solver) == ["agent"] == advances(grader)
    assert solver.state == grader.state == "closed"
    assert not (solver.root / "tests/expected").exists()
    assert trace.agent.runtime.id == solver.id


async def test_a_lent_sandbox_takes_one_rollout(rollout) -> None:
    async with provision_runtime(ChutesBackendConfig(**CLOSED)) as box:
        first = await rollout({}, lend=box)
        assert first.ok and first.agent.runtime.chutes["final_check"] == "pending", first.errors
        with pytest.raises(ChutesScoredFailure, match="pending"):
            require_final_check(first)
        second = await rollout({}, lend=box)
        assert "already run a rollout" in second.last_error.message
    require_final_check(first)
