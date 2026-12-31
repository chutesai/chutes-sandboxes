"""``ChutesBackendConfig``, and what a start refuses before any request."""

from __future__ import annotations

import pytest
import verifiers.v1 as vf
from pydantic import TypeAdapter, ValidationError
from verifiers.v1.errors import SandboxError
from verifiers.v1.runtimes import RuntimeConfig, backend_cls, provision_runtime
from verifiers.v1.utils.compile import resolve_runtime_config

from chutes_sandboxes import plans
from chutes_sandboxes.rollout import compile_plan
from chutes_sandboxes.verifiers import (
    ChutesBackend,
    ChutesBackendConfig,
    ChutesRequestError,
)

NAMED = {"type": "custom", "import_path": "chutes_sandboxes.verifiers.ChutesBackend"}
PYPI = ["pypi.org", "files.pythonhosted.org"]


def task(**data) -> vf.Task:
    return vf.Task(data=vf.TaskData(idx=0, prompt=None, **data))


def hosts(config: ChutesBackendConfig, phase: str) -> list[str]:
    return [rule["host"] for rule in compile_plan(config, environ={})[phase]["allow"]]


async def refusal(config: RuntimeConfig, chutes_env) -> ChutesRequestError:
    with pytest.raises(ChutesRequestError) as info:
        async with provision_runtime(config):
            pass
    assert isinstance(info.value, SandboxError)
    assert chutes_env.requests == []
    return info.value


def test_a_name_in_a_config_finds_the_backend_and_its_options() -> None:
    config = TypeAdapter(RuntimeConfig).validate_python({**NAMED, "allow": [], "tee": "sev-snp"})
    assert type(config) is ChutesBackendConfig and config.tee == "sev-snp"
    assert backend_cls(config) is ChutesBackend
    agent = vf.AgentConfig(model="m", runtime=config)
    loaded = vf.AgentConfig.model_validate_json(agent.model_dump_json()).runtime
    assert type(loaded) is ChutesBackendConfig and loaded == config


@pytest.mark.parametrize(
    "wrong, named",
    [
        ({"alow": []}, "alow"),
        ({"lifetime_seconds": 59}, "lifetime_seconds"),
        ({"tee": "sgx"}, "tee"),
        ({"boundary": "shared_vm"}, "needs the trust domain it joins"),
        ({"trust_domain": "team"}, "only for boundary shared_vm"),
    ],
)
def test_a_wrong_option_is_named(wrong, named) -> None:
    with pytest.raises(ValidationError, match=named):
        TypeAdapter(RuntimeConfig).validate_python({**NAMED, **wrong})


def test_the_environment_gives_two_defaults(monkeypatch) -> None:
    assert (ChutesBackendConfig().tee, ChutesBackendConfig().host_routes) == ("any", [])
    monkeypatch.setenv("CHUTES_SANDBOX_TEE", "tdx")
    monkeypatch.setenv(plans.HOST_ROUTES_ENV, "evals.example.com, *.example.org")
    config = ChutesBackendConfig()
    assert config.tee == "tdx" and config.host_routes == ["evals.example.com", "*.example.org"]


def test_each_phase_has_its_hosts() -> None:
    config = ChutesBackendConfig(
        allow=["pypi.org", "example.org"], host_routes=["evals.example.com"], grading_allow=[]
    )
    assert hosts(config, "setup") == PYPI
    assert hosts(config, "agent") == ["pypi.org", "example.org", "evals.example.com"]
    assert hosts(config, "grading") == []
    assert compile_plan(ChutesBackendConfig(allow=[], setup_allow=None))["setup"] is None


def test_the_tasks_policy_stands_in_for_an_unset_allow() -> None:
    policy = vf.NetworkPolicyConfig(allow=["pypi.org"])
    assert hosts(resolve_runtime_config(ChutesBackendConfig(), task(network=policy)), "agent") == [
        "pypi.org"
    ]
    # Beside an ``allow`` of its own only what both name is left, as with any other runtime.
    own = ChutesBackendConfig(allow=["pypi.org", "example.org"])
    assert hosts(resolve_runtime_config(own, task(network=policy)), "agent") == ["pypi.org"]
    everything = ChutesBackendConfig(allow=["*"])
    assert hosts(resolve_runtime_config(everything, task()), "agent") == ["*"]
    assert hosts(resolve_runtime_config(everything, task(network=policy)), "agent") == ["pypi.org"]


def test_a_tasks_image_and_directory_are_taken() -> None:
    config = resolve_runtime_config(
        ChutesBackendConfig(allow=[]), task(image="example/task:1", workdir="/repo")
    )
    backend = ChutesBackend(config)
    assert (backend.config.image, backend.config.workdir) == ("example/task:1", "/repo")
    assert ChutesBackend(ChutesBackendConfig(allow=[])).config.workdir == "/app"


@pytest.mark.anyio
async def test_no_policy_at_all_is_refused(chutes_env) -> None:
    refused = await refusal(ChutesBackendConfig(), chutes_env)
    assert refused.error_code == "egress_policy_required" and "allow" in refused.message


@pytest.mark.anyio
async def test_a_block_list_is_refused(chutes_env) -> None:
    config = ChutesBackendConfig(allow=["*"], block=["example.com"])
    assert (await refusal(config, chutes_env)).details["reason"] == "block"


@pytest.mark.anyio
async def test_a_gpu_is_refused_for_a_task_too(chutes_env) -> None:
    config = resolve_runtime_config(
        ChutesBackendConfig(allow=[]), task(resources=vf.TaskResources(gpu="A100"))
    )
    refused = await refusal(config, chutes_env)
    assert refused.error_code == "task_unsupported" and "A100" in refused.message


@pytest.mark.anyio
async def test_no_key_says_what_to_do(chutes_env, monkeypatch) -> None:
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN")
    refused = await refusal(ChutesBackendConfig(allow=[]), chutes_env)
    assert refused.error_code == "unauthorized" and "CHUTES_SANDBOX_TOKEN" in refused.message


@pytest.mark.anyio
async def test_an_address_of_no_use_is_refused(chutes_env) -> None:
    config = ChutesBackendConfig(allow=[], api_url="https://sandbox.test/v1")
    refused = await refusal(config, chutes_env)
    assert refused.error_code == "invalid_request" and "/v1" in refused.message


@pytest.mark.anyio
@pytest.mark.parametrize("content", [None, b"no certificate"])
async def test_a_ca_bundle_of_no_use_is_named(chutes_env, tmp_path, content) -> None:
    bundle = tmp_path / "ca.pem"
    if content is not None:
        bundle.write_bytes(content)
    refused = await refusal(ChutesBackendConfig(allow=[], ca_bundle=str(bundle)), chutes_env)
    assert refused.error_code == "invalid_request"
    assert f"ca_bundle ({bundle})" in refused.message
