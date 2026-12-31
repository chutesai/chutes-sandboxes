"""The phase a sandbox enters for each network verifiers can ask for. No phase reaches a host that
was not declared for it before the start, nor one that nobody asked for."""

from __future__ import annotations

import pytest
import verifiers.v1 as vf
from verifiers.v1.runtimes import provision_runtime

from chutes_sandboxes import errors as core
from chutes_sandboxes.verifiers import ChutesBackendConfig, ChutesRequestError

pytestmark = pytest.mark.anyio

TUNNEL = "https://evals.example.com/v1"
RELAY = "http://127.0.0.1:4567/v1"
OPEN = vf.NetworkPolicyConfig()


def only(*hosts: str) -> vf.NetworkPolicyConfig:
    return vf.NetworkPolicyConfig(allow=list(hosts))


async def after(chutes_env, config: dict, *asks) -> tuple[str, str | None]:
    """The phase of a new sandbox once each of ``asks`` was made, and the code of a refusal. An ask
    is the routes of the agent's start, or a network and the routes beside it."""
    async with provision_runtime(ChutesBackendConfig(**config)) as box:
        code = None
        for ask in asks:
            try:
                if isinstance(ask, list):
                    await box.backend.prepare_execution(ask)
                else:
                    network, routes = ask
                    await box.set_network(network, routes=routes)
            except core.ChutesSandboxError as refused:
                assert isinstance(refused, vf.SandboxError)
                code = refused.error_code
        return chutes_env.sandboxes[box.info.id].phase, code


A, B = "a.example.com", "b.example.com"
HOSTS = {"allow": [A, B], "host_routes": ["evals.example.com"]}
START = [RELAY, TUNNEL]


@pytest.mark.parametrize(
    "config, asks, phase, code",
    [
        # The agent's start, a tunnel that was replaced by one the suffix covers, and by another.
        (HOSTS, [START], "agent", None),
        (
            {**HOSTS, "host_routes": ["*.example.com"]},
            [START, [RELAY, f"https://{A}"]],
            "agent",
            None,
        ),
        (HOSTS, [START, [RELAY, "https://other.example.com"]], "agent", "host_route_refused"),
        (HOSTS, [["http://evals.example.com"]], "setup", "host_route_refused"),
        (HOSTS, [["https://evals.example.com:8443"]], "setup", "host_route_refused"),
        # A tool server in the sandbox, as verifiers names it, and an address that is none.
        (HOSTS, [[*START, "http://localhost:4567/mcp"]], "agent", None),
        (HOSTS, [["http://[localhost"]], "setup", "host_route_refused"),
        # A validation without an agent, and an isolated grading with the policy it started with.
        (HOSTS, [(OPEN, [])], "setup", None),
        (HOSTS, [(only(A, B), [])], "agent", None),
        ({"allow": ["*"]}, [(OPEN, [])], "agent", None),
        # A sandbox can't take other hosts than it started with.
        (HOSTS, [(only(A), [])], "setup", "harness_unsupported"),
        (HOSTS, [(only(A, B, "c.example.com"), [])], "setup", "harness_unsupported"),
        # Grading in the agent's sandbox: open, and narrower than the agent.
        (HOSTS, [START, (OPEN, [])], "agent", "grading_policy_required"),
        ({**HOSTS, "grading_allow": [A]}, [START, (OPEN, [])], "grading", None),
        ({**HOSTS, "grading_allow": [A]}, [START, (OPEN, []), (OPEN, [])], "grading", None),
        ({**HOSTS, "grading_allow": [A]}, [START, (only(A), [])], "grading", None),
        (
            {**HOSTS, "grading_allow": [A]},
            [START, (only(B), [])],
            "agent",
            "grading_policy_required",
        ),
        ({**HOSTS, "grading_allow": []}, [START, (only(B), [])], "grading", None),
        ({"allow": ["*"]}, [[], (OPEN, [])], "agent", None),
        ({"allow": ["*"], "grading_allow": [A]}, [[], (OPEN, [])], "grading", None),
        # A judge behind the tunnel: with the agent's network, and with a narrower one.
        (HOSTS, [START, (only(A, B), [TUNNEL])], "agent", None),
        (
            {**HOSTS, "grading_allow": [A, "https://evals.example.com"]},
            [START, (only(A), [TUNNEL])],
            "grading",
            None,
        ),
        (
            {**HOSTS, "grading_allow": [A]},
            [START, (only(A), [TUNNEL])],
            "agent",
            "host_route_refused",
        ),
        # Without a setup phase the agent's hosts hold from the start.
        ({**HOSTS, "setup_allow": None}, [], "agent", None),
        ({**HOSTS, "setup_allow": None}, [START], "agent", None),
    ],
)
async def test_each_ask_has_one_answer(chutes_env, config, asks, phase, code) -> None:
    assert await after(chutes_env, config, *asks) == (phase, code)


async def test_a_failed_check_before_the_agent_can_be_tried_again(chutes_env) -> None:
    with pytest.raises(core.ChutesPlatformFault, match="Its agent never started: try again"):
        async with provision_runtime(ChutesBackendConfig(allow=[])) as box:
            await box.run(["true"], {})
            chutes_env.faults.close_transcript = "incomplete"


async def test_a_network_that_no_sandbox_can_enforce_is_refused(chutes_env) -> None:
    async with provision_runtime(ChutesBackendConfig(allow=[A])) as box:
        with pytest.raises(ChutesRequestError, match="block"):
            await box.set_network(vf.NetworkPolicyConfig(block=[B]))
