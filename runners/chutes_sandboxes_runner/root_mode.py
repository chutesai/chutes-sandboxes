"""The runner TD's side of installed-CLI root mode.

A root-mode run (a run spec of v5's shape naming ``agent_mode: "installed_cli_root"``, the shared
module's ``spec_root_mode``) is a standard Harbor run whose agent is the installed Claude Code CLI
running as root in each trial's own agent TD, the task image's standard posture, calling the
run's model through this runner TD's model relay (``relay.Relay``, the one the OpenShell variant
uses). Everything else of the trial is the standard Harbor path: the agent TD, a grader TD for
patch transfer, the set's grading mode, which is ``shared`` or ``patch_transfer``
(``GRADING_MODES``: the modes the relay's runner chain records; the shared module refuses another
as ``agent_mode_mismatch``).

- **The runner TD** is the relay's runner, as an OpenShell variant run's: a v5 runner session
  with ``sandbox_variant: "openshell"`` and its relay root (``keys.relay_root_cert_pem``,
  ``keys.relay_root_spki_sha256``), the handover's ``relay`` and the listening socket it passes.
  ``spec_problems`` holds the spec and the runner session to that before any trial; the relay
  starts as the variant's does (``variant.start_relay``) with root mode's three options
  (``relay`` module docstring): connections from private addresses only (``PRIVATE_NETWORKS``,
  the RFC 1918 space the shared module's ``RELAY_ADDRESS_NETWORKS`` names; the limit to the
  member subnet is the runner TD's measured firewall and the project's VPC rule), each trial's
  token bound to the first address that presents it (another address presenting it ends the
  trial, not scored), and a trial's own token replaced in the request bodies it admits.
- **The agent TD** of each trial is created with ``agent_mode`` (``harbor_run``); its signed v4
  session names the same ``agent_mode`` and carries plan v2, the spec's agent plan with this
  runner's relay (``ss.root_mode_agent_plan``): ``RootModeRelay.problems`` is the pre-use check
  of it, J5's rule from the runner's side. A grader TD names no ``agent_mode`` and carries the
  spec's grader plan, as in every standard run (``binding.pre_use_problems``).
- **The trial's relay token** (``RootModeRelay.admit``, once the agent TD passed the pre-use
  check, before ``sandbox_bound``): minted for the trial (``relay.mint_token``) and opened on the
  relay with the trial's gate, so its calls are bounded by the trial caps (the relay's request
  bound, the spec's ``budget.trial``; the gate's token cap and, for a card-mode run, its call
  deadline). It joins every secret scan before anything else sees it: the env guard (``HOLDER``),
  the log redaction, the gate's requests and replies, and the run's sandbox calls (an exec's argv
  and env, every upload), so a sandbox call carrying it is refused and latches the trial. The
  relay replaces the trial's own token in the request bodies it admits before the gate reads them
  (``relay.Relay.redact_own_token``), so a tool result that carries it reaches neither the stored
  ``relay_request`` body nor the model, and the trial goes on; any other trial's token still
  latches.
- **Its one place** (``RootModeRelay.place_token``): the environment of an exec on that trial's
  own agent TD whose ``TOKEN_ENV`` is exactly ``TOKEN_PLACEHOLDER`` (the installed-CLI driver's
  Claude Code exec, ``installed_cli.ClaudeCodeRootCli``), substituted by the run's recording
  client after its secret scan, while the trial is open and its gate neither sealed nor latched.
  The driver, Harbor and the runner's records hold only the placeholder: the exec's records name
  its env by names and digest only, and the runner puts it in no argv and no upload. The exec's
  request carries it to the sandbox API, which passes it to the agent TD, and the workload holds
  it in the CLI's environment: what the workload's own processes write (a file, a log, its
  output) can hold it, and the TD records what they print.
- **The trial's end** (``end_trial``): the relay closes the trial (its token is refused from then
  on, 403) once each of its calls has its ``relay_call`` outcome, and the token is dropped.

What the token opens is bounded as above: the relay, from a private address (the first that
presented it), for this trial only, within the trial's caps, until the trial ends.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from chutes_sandboxes_runner import agents, variant
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss

LOG = logging.getLogger("chutes_sandboxes_runner.root_mode")
AGENT_MODE = ss.INSTALLED_CLI_ROOT
# The variable Claude Code reads its key from, which it sends as ``x-api-key``, one of the two
# headers the relay reads a trial's token from (``relay.Relay``).
TOKEN_ENV = agents.CLAUDE_CODE.env_var
# What the driver puts there; the run's recording client puts the trial's token in its place.
TOKEN_PLACEHOLDER = "chutes-relay-trial-token"  # noqa: S105 - a marker, not a credential
# The networks the relay takes a root-mode run's connections from: RFC 1918 space (the member
# subnet's limit is the runner TD's measured firewall and the project's VPC rule).
PRIVATE_NETWORKS = ss.RELAY_ADDRESS_NETWORKS
REFUSED = "relay token"
# The grading modes of a root-mode run: those the relay's runner chain (record v5) records.
GRADING_MODES = ss.GRADING_MODES_V3


def is_root_spec(spec: Any) -> bool:
    """Whether a run spec asks for installed-CLI root mode (``ss.spec_root_mode``)."""
    return ss.spec_root_mode(spec)


def relay_run(spec: Any) -> bool:
    """Whether a run's runner TD hosts the model relay: an OpenShell variant run (run spec v4's
    shape) or a root-mode run."""
    return isinstance(spec, Mapping) and (variant.is_variant_spec(spec) or is_root_spec(spec))


def spec_problems(spec: Mapping[str, Any], session: Mapping[str, Any]) -> list[str]:
    """A root-mode run spec against this runner image and its runner session (the sandbox API's
    rules for the run, ``agent_mode_scope``): a Harbor model run of an installed agent CLI this
    image carries (``ROOT_MODE_AGENTS``), isolated, on a TEE whose runner hosts the relay, a
    card-mode run, no OpenShell variant fields, a standard agent plan; and a runner session that
    hosts the relay (v5, ``sandbox_variant: "openshell"``, its relay root); a set graded
    ``shared`` or by patch transfer (``GRADING_MODES``). Names of the failed checks; the shared
    ``run_spec_v5_refusal`` is ``td_main.boundary_problems``'."""
    problems: list[str] = []

    def need(ok: bool, name: str) -> None:
        if not ok:
            problems.append(name)

    item = spec.get("set") if isinstance(spec.get("set"), Mapping) else {}
    limits = spec.get("limits") if isinstance(spec.get("limits"), Mapping) else {}
    plans = (spec.get("egress") or {}).get("plans") or {}
    agent_plan = plans.get("agent")
    need(spec.get(ss.AGENT_MODE_KEY) == AGENT_MODE, "agent_mode")
    need(
        spec.get("agent") in ss.ROOT_MODE_AGENTS and spec.get("agent") in agents.AGENTS,
        "agent",
    )
    need(item.get("harness") == "harbor", "harness")
    need(item.get("grading_mode") in GRADING_MODES, "grading_mode")
    need(isinstance(spec.get("model"), Mapping), "model")
    need(spec.get("tee_type") in ss.RELAY_TEE_TYPES, "tee_type")
    need(spec.get("boundary") == {"mode": "isolated"}, "boundary")
    need(limits.get("card_mode") is True, "card_mode")
    need("sandbox_variant" not in spec and "openshell" not in spec, "sandbox_variant")
    need(
        isinstance(agent_plan, Mapping) and agent_plan.get("schema") == ss.EGRESS_PLAN_SCHEMA_V1,
        "agent plan",
    )
    keys = session.get("keys") if isinstance(session.get("keys"), Mapping) else {}
    need(
        session.get("schema") == ss.SESSION_SCHEMA_V5
        and session.get("sandbox_variant") == ss.OPENSHELL_VARIANT
        and ss.is_hex64(keys.get("relay_root_spki_sha256"))
        and isinstance(keys.get("relay_root_cert_pem"), str),
        "runner relay",
    )
    return problems


def relay_root_pem(session: Mapping[str, Any]) -> str | None:
    """The relay root the runner session names (``keys.relay_root_cert_pem``): the CA file each
    agent TD's CLI trusts for the relay name."""
    value = (session.get("keys") or {}).get("relay_root_cert_pem")
    return value if isinstance(value, str) and value else None


@dataclass
class RootModeRelay(variant.RunnerRelay):
    """The run's model relay serving root-mode agent TDs (module docstring). ``tokens`` maps an
    agent sandbox to its trial and the trial's token while the trial is served."""

    tokens: dict[str, tuple[str, str]] = field(default_factory=dict)
    gates: dict[str, Any] = field(default_factory=dict)

    def own_route(self) -> dict[str, Any]:
        """The relay a root-mode agent session's plan v2 must name: the relay name, this runner
        TD's VPC address (the handover's) and the relay port."""
        return {"address": self.address, "name": ss.RELAY_ROOT_NAME, "port": self.port}

    def problems(self, session: Mapping[str, Any], params: Mapping[str, Any]) -> list[str]:
        """The runner's pre-use check of a root-mode agent TD (the names of the checks it fails;
        empty when it binds): a v4 agent session naming the spec's ``agent_mode``; its plan the
        plan v2 ``ss.root_mode_agent_plan`` makes of the spec's agent plan with this runner's
        relay (its name, the handover's address, the relay port), signed by its digest; the
        create posted the spec's agent plan; and this runner session names a relay root."""
        problems: list[str] = []

        def need(ok: bool, name: str) -> None:
            if not ok:
                problems.append(name)

        need(
            ss.root_mode_session(session)
            and session.get(ss.AGENT_MODE_KEY) == self.spec.get(ss.AGENT_MODE_KEY),
            "agent_mode",
        )
        spec_plan = self.spec_plan()
        need(
            spec_plan is not None and params.get("plan_sha256") == ss.canonical_sha256(spec_plan),
            "create plan",
        )
        egress = session.get("egress") if isinstance(session.get("egress"), Mapping) else {}
        try:
            expected = (
                ss.root_mode_agent_plan(spec_plan, self.own_route())
                if spec_plan is not None and self.address is not None
                else None
            )
        except (KeyError, TypeError):
            expected = None
        need(
            expected is not None
            and egress.get("plan") == expected
            and egress.get("plan_sha256") == ss.canonical_sha256(expected),
            "plan",
        )
        need(ss.is_hex64(self.issuer_spki_sha256), "relay root")
        return problems

    async def admit(
        self,
        client: Any,
        *,
        trial_id: str,
        sandbox_id: str,
        view: Mapping[str, Any],
        gate: Any,
        bindings: Any,
    ) -> list[str]:
        """Mint the trial's token, register it with every secret scan and open the trial on the
        relay with its gate (module docstring); the names of the checks that failed (empty when
        the trial is served). Nothing is sent: the token's one place is its agent's exec."""
        del client, view
        if gate is None or self.address is None or self.relay.serves(trial_id):
            return [REFUSED]
        if any(trial == trial_id for trial, _ in self.tokens.values()):
            return [f"{REFUSED}: one agent sandbox per trial"]
        token = rl.mint_token()
        self._register(token, bindings, gate)
        self.relay.open_trial(trial_id, token, gate)
        self.tokens[sandbox_id] = (trial_id, token)
        self.gates[trial_id] = gate
        return []

    def place_token(
        self, sandbox_id: str, env: Mapping[str, str] | None
    ) -> Mapping[str, str] | None:
        """``env`` with the trial's token as ``TOKEN_ENV`` when the exec is on a served trial's
        agent sandbox and ``env`` names ``TOKEN_PLACEHOLDER`` there, while that trial is open
        and its gate neither sealed nor latched; else ``env`` as it is (an exec anywhere else, or
        after the trial, keeps the placeholder, which the relay refuses)."""
        if not env or env.get(TOKEN_ENV) != TOKEN_PLACEHOLDER:
            return env
        held = self.tokens.get(sandbox_id)
        if held is None:
            return env
        trial_id, token = held
        state = getattr(self.gates.get(trial_id), "state", None)
        if (
            not self.relay.serves(trial_id)
            or state is None
            or getattr(state, "sealed", False)
            or getattr(state, "latched", False)
        ):
            return env
        return {**env, TOKEN_ENV: token}

    async def end_trial(self, trial_id: str) -> None:
        """Close the trial on the relay (its token refused from now on) once its calls have their
        ``relay_call`` outcomes, and drop its token."""
        await super().end_trial(trial_id)
        self.relay.close_trial(trial_id)
        for sandbox_id, (trial, _token) in list(self.tokens.items()):
            if trial == trial_id:
                del self.tokens[sandbox_id]
        self.gates.pop(trial_id, None)


async def start_relay(**kwargs: Any) -> RootModeRelay:
    """The run's relay as the variant's starts (``variant.start_relay``, the same arguments) with
    root mode's options (connections from ``PRIVATE_NETWORKS``, each token bound to its first
    address, a trial's own token replaced in its request bodies), serving root-mode agent TDs.
    ``variant.RelayUnavailable`` when it cannot serve."""
    started = await variant.start_relay(
        **kwargs,
        source_networks=PRIVATE_NETWORKS,
        bind_token_source=True,
        redact_own_token=True,
    )
    return RootModeRelay(
        relay=started.relay,
        spec=started.spec,
        session=started.session,
        agent=started.agent,
        address=started.address,
        port=started.port,
        table=started.table,
        redactor=started.redactor,
        server=started.server,
    )
