"""Chutes TEE models in direct Harbor use: the E2EE gateway wiring, and the refusal of a trial that
would call one around it, with an explicit opt-out recorded as "not attested".

**The route of a trial's agent** (``agent_route``), read from the trial's own ``config.json``
with Harbor's model, before any sandbox exists:

- an agent with no model (``oracle``, ``nop``, or no ``model_name``) makes no model call;
- the model as Chutes names it: Harbor's (LiteLLM's) parse of the model name, so
  ``chutes/<model>`` and ``openai/<model>`` both name ``<model>``;
- the endpoint its calls go to, in Harbor's own order: the URL Harbor resolves for the agent
  (``--base-url``, the agent's env, its ``api_base`` kwarg, the host environment), else the base
  URL variables the OpenAI and LiteLLM clients read (``OPENAI_BASE_URL``, ``OPENAI_API_BASE``,
  and ``CHUTES_BASE_URL``/``CHUTES_API_BASE`` for a ``chutes/`` model) in the agent's env, then
  the host environment, else Harbor's estimate for an installed agent, else LiteLLM's own
  default for a ``chutes/`` model (``https://llm.chutes.ai/v1``). For an agent whose model
  connection Harbor resolves (Terminus-2 and Harbor's other agents), a variable Harbor did not
  select is not where its client sends the calls (LiteLLM's ``chutes/`` route reads none of
  them), so there only a ``chutes.ai`` value counts: any other value never stands in for the
  default and never makes the trial look routed through a gateway;
- ``chutes`` when that endpoint is a ``chutes.ai`` host, or an installed agent's run-specific
  hosts (``--allow-agent-host``) name one; ``loopback`` for a loopback URL (the E2EE gateway, or
  another local server); else ``other``.

**The decision** (``decide``):

- ``loopback``: the adapter asks ``<url>/models``. A ``python -m chutes_sandboxes.e2ee serve``
  gateway answers with its model and record: the trial's calls are "E2EE · attested TEE instance
  (verified by your client)"; a gateway of another model is refused. Any other local server is
  "not attested", and so is an installed agent's loopback URL (the sandbox's own, never asked).
- ``chutes``: a model Chutes' model list (``https://llm.chutes.ai/v1/models``, read without a
  key once per process) carries without confidential compute is called in plaintext, "not
  attested". A Chutes TEE model (``confidential_compute`` true or an id ending in ``-TEE``), a
  model the list does not carry, or a list that cannot be read is **refused** before any
  sandbox (``model_e2ee_required``), unless ``CHUTES_SANDBOX_MODEL_E2EE=off`` is set: then the
  trial runs, recorded "not attested (CHUTES_SANDBOX_MODEL_E2EE=off)". An installed agent calls
  the model from inside the sandbox, where a gateway on your machine cannot be reached, so it is
  refused for a Chutes TEE model whatever its configuration (the opt-out aside).
- ``other`` (OpenRouter, another provider): "not attested".

**An installed agent's credential** (``carried_env``): an installed agent runs inside the sandbox
and takes the credential Harbor resolves for it along, from the agent's env or the host
environment. The adapter's secret guard keeps your host's secrets out of the sandbox, so the
adapter refuses such a trial before any sandbox (``secret_env_refused``) and names the variable.

What this cannot see: code inside a sandbox with public egress can still reach
``llm.chutes.ai`` in plaintext, and a local proxy that forwards to Chutes looks like any other
local server.

**``ChutesE2EEPlugin``** (``--plugin chutes_sandboxes.harbor:ChutesE2EEPlugin --plugin-kwarg
key_file=<path>``): at the job's start, for each Chutes TEE model a host-side agent calls on a
Chutes route, it starts one gateway (``chutes_sandboxes.e2ee_gateway``) on loopback with your
key from that file, prepares it (the job does not start when no instance passes I1-I7), and
points each such trial's agent at its own path of the gateway (Harbor's ``base_url``), so the
gateway records each call under the trial's name. The gateways' records are in the job
directory, ``chutes-model-attestation/<model>/``; ``ChutesEvidencePlugin`` copies the record into
each trial's ``artifacts/``. Installed agents are refused at the job's start. With
``CHUTES_SANDBOX_MODEL_E2EE=off`` the plugin starts nothing.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from harbor.models.job.plugin import BaseJobPlugin

from chutes_sandboxes.credentials import ALLOW_ENV, SecretEnvRefused, allowed_names
from chutes_sandboxes.errors import ChutesRequestError

LOG = logging.getLogger("chutes_sandboxes.harbor")

E2EE_ENV = "CHUTES_SANDBOX_MODEL_E2EE"
E2EE_OFF = "off"
CHUTES_MODEL_LIST = "https://llm.chutes.ai/v1/models"
LITELLM_CHUTES_BASE = "https://llm.chutes.ai/v1"
TEE_SUFFIX = "-TEE"
# The base URL variables the OpenAI and LiteLLM clients read, and LiteLLM's (and Harbor's) for a
# ``chutes/`` model.
BASE_URL_ENVS = ("OPENAI_BASE_URL", "OPENAI_API_BASE")
CHUTES_BASE_URL_ENVS = ("CHUTES_BASE_URL", "CHUTES_API_BASE")
NO_MODEL_AGENTS = ("oracle", "nop")
CLAUDE_CODE = "claude-code"
CLAUDE_CODE_TOKEN_ENV = "CLAUDE_CODE_OAUTH_TOKEN"  # noqa: S105 - a variable name, not a value
CLAUDE_CODE_AWS_ENV = (
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
)
REFUSAL = "model_e2ee_required"
NOT_ATTESTED = "not attested"
PROBE_TIMEOUT = 5.0
MODEL_LIST_TIMEOUT = 30.0
_TOKEN = re.compile(r"/g/[A-Za-z0-9_-]+/")
PLUGIN_OPTIONS = ("key_file", "max_instances", "collateral_source", "timeout", "host")
_CREDENTIAL_NAMES = ("token", "password", "secret", "api_key", "apikey", "bearer", "key")
# Decided TEE flags by model id, for the process (a failed or undecided read is not kept).
_TEE_CACHE: dict[str, bool] = {}


def forget_model_list() -> None:
    """Forget the decided TEE flags (a fresh process; tests)."""
    _TEE_CACHE.clear()


def is_chutes_host(host: str | None) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    return host == "chutes.ai" or host.endswith(".chutes.ai")


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _host(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return httpx.URL(url).host or None
    except httpx.InvalidURL:
        return None


def redact(url: str | None) -> str | None:
    """A URL without a gateway's path token."""
    if url is None:
        return None
    return _TOKEN.sub("/g/<token>/", url)


@dataclass(frozen=True)
class ModelRoute:
    """Where a trial's agent sends its model calls (module docstring)."""

    agent: str | None
    model: str | None
    model_id: str | None
    installed: bool
    kind: str  # none | chutes | loopback | other
    url: str | None
    source: str | None
    can_configure_base_url: bool = True
    model_api_format: str | None = None


def _agent_class(agent: Any) -> Any:
    try:
        from harbor.agents.factory import AgentFactory

        return AgentFactory.get_agent_class_from_config(agent)
    except Exception:  # noqa: BLE001 - an agent Harbor cannot load fails the trial anyway
        return None


def _installed(cls: Any) -> bool:
    if cls is None:
        return False
    try:
        from harbor.agents.installed.base import BaseInstalledAgent
    except ImportError:  # pragma: no cover - Harbor 0.25 has it
        return False
    return isinstance(cls, type) and issubclass(cls, BaseInstalledAgent)


def _connection(agent: Any) -> Any:
    try:
        from harbor.agents.agent_auth_resolution import resolve_agent_model_connection

        return resolve_agent_model_connection(agent)
    except Exception:  # noqa: BLE001 - the static reading below still applies
        return None


def _parse_model(agent: Any) -> tuple[str | None, str]:
    model = str(agent.model_name)
    try:
        from harbor.agents.agent_auth_resolution import parse_model_name

        provider, model_id = parse_model_name(
            model, skip_model_parsing=bool(getattr(agent, "skip_model_parsing", False))
        )
    except Exception:  # noqa: BLE001 - unparsed: the name as given
        return None, model
    return provider, model_id or model


def _chutes_in_kwargs(value: Any, path: str, depth: int = 0) -> tuple[str, str] | None:
    """The first Chutes route named in an agent's kwargs, nested ones included: a URL whose
    host is under ``chutes.ai``, or ``custom_llm_provider: chutes`` (LiteLLM's default host).
    ``(kwarg path, URL)``, or None."""
    if depth > 8:
        return None
    if isinstance(value, Mapping):
        for key, item in value.items():
            where = f"{path}.{key}" if path else str(key)
            if key == "custom_llm_provider" and item == "chutes":
                return where, LITELLM_CHUTES_BASE
            found = _chutes_in_kwargs(item, where, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, list | tuple):
        for index, item in enumerate(value):
            found = _chutes_in_kwargs(item, f"{path}[{index}]", depth + 1)
            if found is not None:
                return found
    elif isinstance(value, str) and "://" in value and is_chutes_host(_host(value.strip())):
        return path, value.strip()
    return None


def _api_format(agent: Any) -> str | None:
    """The agent's API format, as a config field or a kwarg (Harbor's ``agent_config_kwargs``)."""
    value = getattr(agent, "model_api_format", None)
    if value is None:
        value = (getattr(agent, "kwargs", None) or {}).get("model_api_format")
    return None if value is None else str(value)


def _as_litellm_routes(agent: Any, provider: str | None, model_id: str) -> tuple[str | None, str]:
    """``skip_model_parsing``: Harbor then names no provider, but with no API format
    the agent's LiteLLM client still parses the name as given, so ``chutes/<model>`` reaches
    ``https://llm.chutes.ai/v1``. The provider and model as that client routes them."""
    if provider == "chutes" or not getattr(agent, "skip_model_parsing", False):
        return provider, model_id
    if _api_format(agent) is not None:
        return provider, model_id  # Harbor then sends ``<transport>/<name>`` (litellm_model_name)
    try:
        from harbor.agents.agent_auth_resolution import parse_model_name

        raw_provider, raw_id = parse_model_name(str(agent.model_name))
    except Exception:  # noqa: BLE001 - unparsed: as Harbor named it
        return provider, model_id
    if raw_provider == "chutes" and raw_id:
        return "chutes", raw_id
    return provider, model_id


def _agent_env(agent: Any) -> dict[str, str]:
    env = dict(getattr(agent, "env", None) or {})
    try:
        from harbor.utils.env import resolve_env_vars

        return resolve_env_vars(env)
    except Exception:  # noqa: BLE001 - an unresolved template is read as written
        return env


def agent_route(agent: Any, environ: Mapping[str, str] | None = None) -> ModelRoute:
    """The route of ``agent`` (a Harbor ``AgentConfig``; module docstring)."""
    environ = os.environ if environ is None else environ
    name = agent.name or agent.import_path
    if not agent.model_name or name in NO_MODEL_AGENTS:
        return ModelRoute(name, agent.model_name, None, False, "none", None, None)
    cls = _agent_class(agent)
    installed = _installed(cls)
    connection = _connection(agent)
    provider, model_id = _parse_model(agent)
    if connection is not None and getattr(connection, "model_id", None):
        provider = connection.provider or provider
        model_id = connection.model_id
    provider, model_id = _as_litellm_routes(agent, provider, model_id)
    names = BASE_URL_ENVS + (CHUTES_BASE_URL_ENVS if provider == "chutes" else ())
    agent_env = _agent_env(agent)
    kwargs = dict(agent.kwargs or {})
    url: str | None = None
    source: str | None = None
    if connection is not None and connection.execution_base_url:
        url = connection.execution_base_url
        source = connection.base_url_source_name or "the URL Harbor resolves for the agent"
    # Harbor resolves this agent's model connection: its client goes where Harbor says, or to
    # its own default when Harbor names no URL.
    harbor_routed = connection is not None and bool(getattr(connection, "model_id", None))
    if url is None:
        candidates: list[tuple[str, Any]] = [("--base-url", agent.base_url)]
        candidates += [(f"the agent's env {n}", agent_env.get(n)) for n in names]
        candidates += [("the api_base kwarg", kwargs.get("api_base"))]
        candidates += [("the base_url kwarg", kwargs.get("base_url"))]
        candidates += [(f"the environment's {n}", environ.get(n)) for n in names]
        for where, value in candidates:
            if not (isinstance(value, str) and value):
                continue
            if harbor_routed and not is_chutes_host(_host(value)):
                # Not read by this agent's client (e.g. CHUTES_API_BASE for Terminus-2's
                # ``chutes/`` route): a loopback or other value here would hide LiteLLM's default.
                continue
            url, source = value, where
            break
    if url is None and connection is not None and connection.inference_base_url:
        url, source = connection.inference_base_url, "Harbor's estimate for the agent"
    if url is None and provider == "chutes":
        url, source = LITELLM_CHUTES_BASE, "LiteLLM's default for chutes/ models"
    host = _host(url)
    if is_chutes_host(host):
        kind = "chutes"
    elif is_loopback_host(host):
        kind = "loopback"
    else:
        kind = "other"
    if kind != "chutes":
        # A Chutes URL or provider anywhere in the agent's kwargs: Terminus-2's ``llm_kwargs``
        # (LiteLLM's ``base_url``) and ``llm_call_kwargs`` (each call's ``api_base``, which wins
        # over Harbor's ``base_url``) reach Chutes around the gateway.
        found = _chutes_in_kwargs(kwargs, "")
        if found is not None:
            kind, url, source = "chutes", found[1], f"the agent's kwarg {found[0]}"
    if installed and kind != "chutes":
        extra = [h for h in (agent.extra_allowed_hosts or []) if is_chutes_host(str(h))]
        if extra:
            kind, url, source = "chutes", f"https://{extra[0]}", "--allow-agent-host"
    configurable = True
    if connection is not None:
        configurable = bool(getattr(connection, "can_configure_base_url", True))
    return ModelRoute(
        name,
        agent.model_name,
        model_id,
        installed,
        kind,
        url,
        source,
        configurable,
        _api_format(agent),
    )


def carried_env(agent: Any) -> dict[str, str]:
    """The env ``agent`` (a Harbor ``AgentConfig``) puts on its commands in the sandbox: its own
    env, which Harbor sets on every command of the agent's phases, and an installed agent's
    credential and endpoint as Harbor resolves them. Claude Code reads more credentials itself: a
    subscription's ``CLAUDE_CODE_OAUTH_TOKEN``, which it leaves out for another provider's model,
    and the AWS ones (``CLAUDE_CODE_AWS_ENV``) for a model on Bedrock. Empty for an agent Harbor
    cannot resolve, whose trial Harbor fails itself."""
    env = _agent_env(agent)
    if (agent.name or agent.import_path) in NO_MODEL_AGENTS or not _installed(_agent_class(agent)):
        return env
    connection = _connection(agent)
    if connection is None:
        return env
    carried = {**env, **{str(k): str(v) for k, v in dict(connection.env or {}).items()}}
    if agent.name == CLAUDE_CODE and connection.provider in (None, "anthropic"):
        # No provider: Harbor runs it with a model on Bedrock.
        bedrock = CLAUDE_CODE_AWS_ENV if connection.provider is None else ()
        for name in (CLAUDE_CODE_TOKEN_ENV, *bedrock):
            if value := env.get(name) or os.environ.get(name):
                carried[name] = value
    return carried


def credential_refusal(agent: Any, refused: SecretEnvRefused) -> ChutesRequestError:
    """``secret_env_refused`` before any sandbox: ``agent`` would take a host secret along."""
    name = agent.name or agent.import_path
    details = {"agent": name, "variable": refused.name, "holders": list(refused.holders)}
    if not refused.holders:
        return ChutesRequestError(
            "secret_env_refused",
            f"agent {name} would take the token of this sandbox client into the sandbox, in "
            f"{refused.name}. Take that variable out of the agent's env",
            details=details,
        )
    holders = ",".join(refused.holders)
    let_in = ",".join(dict.fromkeys([*sorted(allowed_names()), *refused.holders]))
    if _installed(_agent_class(agent)):
        message = (
            f"agent {name} runs inside the sandbox and would take the value of your {holders} "
            f"with it. Use an agent that calls the model from your machine, such as "
            f"-a terminus-2, or let the value in: {ALLOW_ENV}={let_in}"
        )
    else:
        message = (
            f"the env of agent {name} would take the value of your {holders} into the sandbox, in "
            f"{refused.name}. Leave it out of --ae, or let the value in: {ALLOW_ENV}={let_in}"
        )
    return ChutesRequestError("secret_env_refused", message, details=details)


async def chutes_tee(model_id: str) -> tuple[bool | None, str]:
    """Whether Chutes runs ``model_id`` as a TEE model: True (an id ending in ``-TEE``, or
    ``confidential_compute`` true), False (listed without it), or None (unknown: not listed, or
    the list cannot be read), with the reason. Decided answers are kept for the process."""
    from chutes_sandboxes.client import default_transport
    from chutes_sandboxes.e2ee import E2EEError
    from chutes_sandboxes.e2ee.listing import attestation_required, model_entry

    if model_id.endswith(TEE_SUFFIX):
        return True, f"{model_id} ends in {TEE_SUFFIX}"
    if model_id in _TEE_CACHE:
        tee = _TEE_CACHE[model_id]
        return tee, "confidential_compute " + str(tee).lower() + " in Chutes' model list"
    try:
        async with httpx.AsyncClient(
            transport=default_transport(),
            timeout=httpx.Timeout(MODEL_LIST_TIMEOUT),
            follow_redirects=False,
        ) as client:
            response = await client.get(CHUTES_MODEL_LIST, headers={"Accept": "application/json"})
            body = response.content
    except httpx.HTTPError as exc:
        return None, f"Chutes' model list gave no answer ({type(exc).__name__})"
    if response.status_code != 200:
        return None, f"Chutes' model list answered HTTP {response.status_code}"
    try:
        entry = model_entry(body, model_id)
    except E2EEError as exc:
        if exc.code == "model_unlisted":
            return None, f"Chutes' model list does not carry {model_id}"
        return None, f"Chutes' model list was refused ({exc.code})"
    try:
        tee = attestation_required(entry)
    except E2EEError as exc:
        return None, f"{exc} ({exc.code})"
    _TEE_CACHE[model_id] = tee
    return tee, "confidential_compute " + str(tee).lower() + " in Chutes' model list"


async def probe_gateway(url: str) -> dict[str, Any] | None:
    """The ``chutes_e2ee`` member a gateway's ``<url>/models`` answers (None: not a gateway)."""
    target = url.rstrip("/") + "/models"
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(PROBE_TIMEOUT), trust_env=False, follow_redirects=False
        ) as client:
            response = await client.get(target)
        value = response.json() if response.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        return None
    data = value.get("data") if isinstance(value, dict) else None
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return None
    from chutes_sandboxes.e2ee_gateway import GATEWAY_SCHEMA

    marker = data[0].get("chutes_e2ee")
    if not isinstance(marker, dict) or marker.get("schema") != GATEWAY_SCHEMA:
        return None
    return marker


def _remedy() -> str:
    return (
        "Attach --plugin chutes_sandboxes.harbor:ChutesE2EEPlugin --plugin-kwarg "
        "key_file=<the file holding your Chutes key>, or point the agent at a running "
        "`python -m chutes_sandboxes.e2ee serve` gateway; "
        f"{E2EE_ENV}={E2EE_OFF} calls it in plaintext anyway, recorded as {NOT_ATTESTED}"
    )


def refusal(route: ModelRoute, why: str) -> ChutesRequestError:
    """``model_e2ee_required``: a Chutes TEE model reached around the E2EE gateway."""
    where = f"{_host(route.url)} ({route.source})"
    if route.installed:
        message = (
            f"agent {route.agent} is an installed agent: it calls {route.model_id} from inside "
            f"the sandbox ({where}), where the E2EE gateway on your machine cannot be reached; "
            f"{why}. Use an agent that calls the model from your machine, such as "
            f"-a terminus-2. {_remedy()}"
        )
    else:
        message = (
            f"agent {route.agent} calls {route.model_id} at {where} without the E2EE gateway; "
            f"{why}. A Chutes TEE model is called only end-to-end encrypted to an instance "
            f"whose attestation was checked. {_remedy()}"
        )
    return ChutesRequestError(
        REFUSAL,
        message,
        details={"agent": route.agent, "model": route.model_id, "installed": route.installed},
    )


async def decide(route: ModelRoute, environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """The trial's model route as the evidence records it, or ``model_e2ee_required`` raised
    (module docstring)."""
    environ = os.environ if environ is None else environ
    opt_out = environ.get(E2EE_ENV) == E2EE_OFF
    decision: dict[str, Any] = {
        "agent": route.agent,
        "model": route.model,
        "model_id": route.model_id,
        "route": route.kind,
        "endpoint": redact(route.url),
        "endpoint_source": route.source,
        "installed_agent": route.installed,
        "attested": False,
        "label": f"{NOT_ATTESTED} (not a Chutes route)",
        # True only for a trial the opt-out let through, not whenever it is set.
        "opt_out": False,
        "gateway": None,
    }
    if route.kind == "none":
        decision.update(attested=None, label="no model calls")
        return decision
    if route.kind == "loopback" and route.installed:
        decision["label"] = (
            f"{NOT_ATTESTED} (an installed agent's local endpoint is inside the sandbox)"
        )
        return decision
    if route.kind == "loopback":
        marker = await probe_gateway(route.url or "")
        if marker is None:
            decision["label"] = f"{NOT_ATTESTED} (a local endpoint, not the E2EE gateway)"
            return decision
        if marker.get("model") != route.model_id:
            raise ChutesRequestError(
                REFUSAL,
                f"the E2EE gateway at {redact(route.url)} serves {marker.get('model')}, and "
                f"agent {route.agent} calls {route.model_id}",
            )
        from chutes_sandboxes.e2ee_gateway import LABEL

        decision.update(
            route="gateway",
            attested=True,
            label=LABEL,
            gateway={
                "record": marker.get("record"),
                "chute_id": marker.get("chute_id"),
                "admitted": marker.get("admitted"),
                "trial": marker.get("trial"),
            },
        )
        return decision
    if route.kind == "other":
        return decision
    assert route.model_id is not None
    tee, why = await chutes_tee(route.model_id)
    if tee is False:
        decision["label"] = f"{NOT_ATTESTED} (Chutes lists it without confidential compute)"
        return decision
    if opt_out:
        LOG.warning(
            "%s=%s: %s is called at %s without end-to-end encryption to an attested instance "
            "(%s; %s)",
            E2EE_ENV,
            E2EE_OFF,
            route.model_id,
            _host(route.url),
            NOT_ATTESTED,
            why,
        )
        decision.update(label=f"{NOT_ATTESTED} ({E2EE_ENV}={E2EE_OFF})", opt_out=True)
        return decision
    reason = (
        f"it is a Chutes TEE model ({why})"
        if tee
        else f"whether it is a Chutes TEE model is unknown ({why})"
    )
    raise refusal(route, reason)


def record_summary(path: Path, trial: str | None) -> dict[str, Any] | None:
    """A gateway record as of now (its complete lines): the bytes, their digest, the number of
    records and the trial's own chat calls; None when it cannot be read."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    data = data[: data.rfind(b"\n") + 1]
    outcomes: dict[str, str] = {}
    calls: list[str] = []
    for raw in data.splitlines():
        try:
            line = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(line, dict) or line.get("op") != "model_call":
            continue
        body = line.get("data") or {}
        call_id = body.get("call_id")
        if not isinstance(call_id, str):
            continue
        if line.get("stage") == "accept":
            if body.get("purpose") == "chat" and body.get("trial_id") == trial:
                calls.append(call_id)
        elif line.get("stage") == "outcome":
            outcomes[call_id] = str(body.get("status"))
    completed = sum(1 for c in calls if outcomes.get(c) == "completed")
    return {
        "bytes": data,
        "sha256": hashlib.sha256(data).hexdigest(),
        "records": len(data.splitlines()),
        "trial_chat_calls": calls,
        "completed_chat_calls": completed,
    }


# ---------------------------------------------------------------------------- the plugin


def _slug(model: str) -> str:
    return re.sub(r"[^A-Za-z0-9.]+", "-", model).strip("-")[:80] or "model"


class ChutesE2EEPlugin(BaseJobPlugin):
    """The E2EE gateway for a Harbor job (module docstring):
    ``harbor run ... --plugin chutes_sandboxes.harbor:ChutesE2EEPlugin --plugin-kwarg
    key_file=<path>``. Options: ``key_file`` (required when a trial calls a Chutes TEE model),
    ``max_instances`` (default 2), ``collateral_source`` (default ``intel-pcs``), ``timeout``
    (seconds, default 30), ``host`` (a loopback address, default ``127.0.0.1``)."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__()
        for name in kwargs:
            if name not in PLUGIN_OPTIONS and any(m in name.lower() for m in _CREDENTIAL_NAMES):
                raise ValueError(
                    f"ChutesE2EEPlugin: a credential is never a plugin kwarg ({name}); name the "
                    "file that holds your Chutes key with key_file=<path>"
                )
        unknown = sorted(set(kwargs) - set(PLUGIN_OPTIONS))
        if unknown:
            raise ValueError(f"ChutesE2EEPlugin: unknown options {', '.join(unknown)}")
        from chutes_sandboxes import e2ee_gateway as gw

        self._key_file = kwargs.get("key_file")
        try:
            self._max_instances = int(kwargs.get("max_instances", gw.DEFAULT_MAX_INSTANCES))
            self._timeout = float(kwargs.get("timeout", gw.DEFAULT_TIMEOUT))
        except (TypeError, ValueError):
            raise ValueError("ChutesE2EEPlugin: max_instances and timeout are numbers") from None
        if not 1 <= self._max_instances <= 64 or not 0 < self._timeout <= 600:
            raise ValueError("ChutesE2EEPlugin: max_instances is 1 to 64, timeout 0 to 600 s")
        self._source = str(kwargs.get("collateral_source", gw.DEFAULT_COLLATERAL_SOURCE))
        self._host = gw.check_loopback(str(kwargs.get("host", "127.0.0.1")))
        self.gateways: dict[str, Any] = {}
        self.routed: dict[str, str] = {}

    async def on_job_start(self, job: Any) -> None:
        if os.environ.get(E2EE_ENV) == E2EE_OFF:
            LOG.warning(
                "%s=%s: ChutesE2EEPlugin starts no gateway; Chutes TEE models are called in "
                "plaintext, recorded as %s",
                E2EE_ENV,
                E2EE_OFF,
                NOT_ATTESTED,
            )
            return
        configs = getattr(job, "_remaining_trial_configs", None)
        if configs is None:
            raise ChutesRequestError(
                "task_unsupported",
                "ChutesE2EEPlugin found no trial list in this Harbor's Job. Install a Harbor release "
                "that the guide names",
            )
        groups: dict[str, list[Any]] = {}
        for config in configs:
            route = agent_route(config.agent)
            if route.kind != "chutes":
                continue
            assert route.model_id is not None
            tee, why = await chutes_tee(route.model_id)
            if tee is False:
                continue
            if tee is None:
                raise refusal(route, f"whether it is a Chutes TEE model is unknown ({why})")
            if route.installed:
                raise refusal(route, f"it is a Chutes TEE model ({why})")
            if not route.can_configure_base_url:
                raise ChutesRequestError(
                    REFUSAL,
                    f"agent {route.agent} cannot take a base URL, so its calls to "
                    f"{route.model_id} cannot go through the E2EE gateway",
                )
            if route.model_api_format not in (None, "openai_chat_completions"):
                raise ChutesRequestError(
                    REFUSAL,
                    f"agent {route.agent} speaks {route.model_api_format}; the E2EE gateway "
                    "serves OpenAI chat completions only",
                )
            groups.setdefault(route.model_id, []).append(config)
        if not groups:
            return
        await self._start(job, groups)

    async def _start(self, job: Any, groups: dict[str, list[Any]]) -> None:
        from chutes_sandboxes import e2ee_gateway as gw
        from chutes_sandboxes import models_e2ee
        from chutes_sandboxes.trust import MissingExtra

        if not self._key_file:
            raise ChutesRequestError(
                "model_e2ee_key_required",
                f"ChutesE2EEPlugin needs key_file=<path> for {', '.join(sorted(groups))}",
            )
        try:
            key = models_e2ee.read_key_file(str(self._key_file))
            dependencies = models_e2ee.deps()
        except models_e2ee.E2EECheckError as exc:
            raise ChutesRequestError("model_e2ee_key_required", str(exc)) from None
        except MissingExtra as exc:
            raise ChutesRequestError(
                "model_e2ee_extra_missing",
                f"ChutesE2EEPlugin needs the e2ee extra ({models_e2ee.E2EE_EXTRA}): {exc}",
            ) from None
        root = Path(job.job_dir) / "chutes-model-attestation"
        try:
            for model_id, configs in sorted(groups.items()):
                gateway = gw.Gateway(
                    gw.GatewayOptions(
                        model=model_id,
                        record_dir=root / _slug(model_id),
                        collateral_source=self._source,
                        max_instances=self._max_instances,
                        timeout=self._timeout,
                    ),
                    key,
                    dependencies,
                    emit=lambda line: LOG.info("e2ee gateway: %s", line),
                )
                self.gateways[model_id] = gateway
                try:
                    await gateway.prepare()
                except gw.GatewayRefused as exc:
                    # Client 0.7.0: the message names the cause as ``models check`` does (for a
                    # refused listing its status and meaning, "HTTP 401 (the key was refused)").
                    raise ChutesRequestError(
                        exc.code,
                        f"the E2EE gateway for {model_id} admitted no instance, so no trial "
                        f"starts: {exc.message}; record {gateway.record.path}",
                    ) from None
                await gateway.start(self._host)
                for config in configs:
                    self._route(config, gateway)
                LOG.info(
                    "e2ee gateway for %s: %d trials; record %s",
                    model_id,
                    len(configs),
                    gateway.record.path,
                )
        except BaseException:
            await self.close()
            raise

    def _route(self, config: Any, gateway: Any) -> None:
        """Point one trial's agent at its own path of ``gateway`` (Harbor's ``base_url``, which
        takes precedence over the agent's env, its ``api_base`` and the host environment). The
        agent's concurrency pool is kept: an agent with ``n_concurrent`` and no group of its own
        gets a group named after its configuration before the change."""
        agent = config.agent.model_copy(deep=True)
        if agent.n_concurrent is not None and agent.concurrency_group is None:
            digest = hashlib.sha256(config.agent.concurrency_key.encode("utf-8")).hexdigest()
            agent.concurrency_group = f"chutes-e2ee-{digest[:16]}"
        url = gateway.base_url(config.trial_name)
        agent.base_url = url
        if "api_base" in agent.kwargs:
            agent.kwargs["api_base"] = url
        left = _chutes_in_kwargs(agent.kwargs, "")
        if left is not None:
            # A Chutes URL the gateway's base_url does not replace (for example
            # Terminus-2's ``llm_call_kwargs.api_base``, which wins at each call).
            raise ChutesRequestError(
                REFUSAL,
                f"agent {agent.name or agent.import_path}'s kwarg {left[0]} sends its calls to "
                f"{_host(left[1])} around the E2EE gateway; remove it",
            )
        config.agent = agent
        self.routed[config.trial_name] = gateway.model

    async def close(self) -> None:
        gateways, self.gateways = self.gateways, {}
        for gateway in gateways.values():
            try:
                await gateway.close()
            except Exception as exc:  # noqa: BLE001 - every gateway is closed
                LOG.warning("an e2ee gateway did not close cleanly (%s)", type(exc).__name__)

    async def on_job_end(self, job_result: Any) -> None:
        await self.close()


__all__ = [
    "E2EE_ENV",
    "E2EE_OFF",
    "REFUSAL",
    "ChutesE2EEPlugin",
    "ModelRoute",
    "agent_route",
    "chutes_tee",
    "decide",
    "forget_model_list",
    "probe_gateway",
    "record_summary",
    "redact",
]
