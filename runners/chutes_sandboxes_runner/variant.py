"""The runner TD's side of the OpenShell variant's hosted runs.


A variant run (run spec v4, a v5 runner session) runs an installed agent CLI (``claude-code`` or
``codex``) under OpenShell in each trial's agent TD; its model calls reach the run's model gate
only through this runner's model relay (``relay.Relay``).

- **The listener** (``start_relay``): the relay on the runner role's relay port
  (``agents.RELAY_PORT``) in the runner's network namespace, which the runner TD reaches on its VPC
  address, HTTP/1.1 over TLS with a leaf for the relay name (``ss.RELAY_ROOT_NAME``) issued by the
  relay root the runner session names (shared module revision 3.1: ``keys.relay_root_cert_pem`` and
  ``keys.relay_root_spki_sha256``, a P-256 CA of path length 0 name-constrained to the relay
  name, made in the runner TD's memory, its key dropped once it signed the leaf). The SL-19
  handover of a variant run's runner carries ``relay = {address, chain_pem, key_pem}``
  (``relay_material``): the TD's VPC address (RFC 1918 IPv4, as sandbox-api names it in each agent
  session) and the TLS material, which ``relay_ssl_context`` accepts only as the leaf, then the
  session's relay root, held to the shared ``check_relay_leaf(chain_pem, session=...,
  name=RELAY_ROOT_NAME)``, its key the leaf's. The CA bundle sandbox-api gives each agent TD's
  supervisor is that root, which a standard TLS client accepts as an issuer (the boot certificate
  is no CA). Without it the run stops before any trial (``spec_mismatch``, ``RelayUnavailable``):
  nothing falls back. The handover and the chain are held to the shared module's rules, the ones
  the producer (the runner TD's agent, sek8s) holds them to: ``check_relay_handover`` (exactly
  ``{address, chain_pem, key_pem}``, the address in RFC 1918 space, PEM text within its bounds)
  and ``check_relay_leaf`` (the root as ``check_relay_root`` holds it; a P-256 ``serverAuth``
  leaf naming only the relay, signed by the root and carrying its authorityKeyIdentifier, within
  the root's validity and ending no later than the runner session, carrying no other leaf's
  claims). **The inbound relay port**: the runner's own network
  namespace holds only ``lo``, so the listener is the one listening socket the runner TD's
  sandboxd makes in the TD's network namespace on the handover's address and the relay port
  (``agents.RELAY_PORT``, 18443) and passes with the variant handover (``SCM_RIGHTS``;
  ``records.RunnerSocket.take_relay_listener``). The relay accepts on it (``check_listener``
  first: a TCP listener on exactly that address and port), so each connection's peer is its
  agent TD's own VPC address, which the per-source bound counts; without it the run stops before
  any trial (``RelayUnavailable``). The ingress rule and the member firewall rule are the TD's and
  the project's, not this process's. The listener's read bounds and per-trial connection cap are
  ``relay.Relay``'s.
- **The pre-use check** of an agent TD (``RunnerRelay.problems``,
  with ``binding.pre_use_problems``'s other checks): the session is v5 with
  ``sandbox_variant: "openshell"`` and role ``agent``; its base and compiled policy digests are
  the runner's own ``hosted-policy-v1`` build over the spec's agent plan and its compile
  (``hosted_fence`` of the shared compiler); its one provider is ``run-relay`` with the spec's
  profile digest (the runner image's own ``relay_profile``); its plan is the plan v2 that build
  derives with its relay (also J5's ``variant_agent_plan``); its OpenShell version, release assets,
  binaries and telemetry are a row of the runner's own pin table (``openshell_pins``); its relay
  names this runner: the relay name, the TD's VPC address the handover names, the relay port and
  the SPKI of the relay root the runner session names.
- **The relay token** (``RunnerRelay.admit``, after that check, before ``sandbox_bound``): the
  runner checks the agent TD's live attestation itself (the sealing steps 1-6 with the
  runner's own pin table, ``openshell.seal_relay_token``: D1-D5 over Intel's collateral for the
  quote, the variant release a ``member_releases`` row; the relay this runner's own; sandbox-api's
  verdict is never the anchor), mints the trial's token (``relay.mint_token``), seals it as
  provider ``run-relay`` to the session's key-release key, sends the envelope (``PUT...
  /openshell/credentials``; the runner's credential is the one ``require_owner`` admits on a
  run-owned sandbox) and only then opens the trial on the relay with the trial's gate. Any failure
  seals or sends nothing more and the sandbox is refused ``binding_mismatch`` before use. The
  token joins every secret scan (the run's sandbox calls, the gate's requests, the env guard, the
  log redaction); it exists in this process and the agent TD's gateway and supervisor only, never
  in a record or a digest.
- **The trial's end** (``end_trial``): the trial's gate is sealed first, then the relay closes the
  trial and waits for each of its calls' ``relay_call`` outcome.

**Intel's collateral** for the agent TD's quote is the one sandbox-api captured for that quote at
admission, read from the same attestation view (``openshell.view_collateral``: the view's
``collateral.documents``, whose canonical sha256 is its ``documents_sha256``, the documents the
TD's export carries). Its source needs no trust: D4 checks that Intel's keys under the pinned
Intel root signed it and judges the quote under it at the seal's moment. This process makes no
connection for it: a runner's plan reaches only its provider's hosts (an OpenRouter run's,
``openrouter.ai`` alone), and J6 refuses any connection of the runner no ``model_call`` names.
A view without the documents seals nothing.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import ipaddress
import logging
import os
import socket
import ssl
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from chutes_sandboxes import openshell as osh
from chutes_sandboxes import openshell_pins, plans
from chutes_sandboxes import shared_openshell_policy as op
from chutes_sandboxes.credentials import HOLDER
from chutes_sandboxes_runner import agents
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss

LOG = logging.getLogger("chutes_sandboxes_runner.variant")
RELAY_TLS_KEYS = ("chain_pem", "key_pem")
RELAY_HANDOVER_KEYS = ("address",) + RELAY_TLS_KEYS
DRAIN_SECONDS = 10.0
SEAL_REFUSED = "relay credential"


class RelayUnavailable(Exception):
    """The run's model relay cannot serve: no TLS material that binds the relay name to this
    runner TD's issuer, or the listener did not start."""


def is_variant_spec(spec: Mapping[str, Any]) -> bool:
    return ss.run_spec_shape(spec) == ss.RUN_SPEC_SCHEMA_V4


def relay_material(handover: Mapping[str, Any]) -> dict[str, Any] | None:
    """The handover's ``relay`` (a variant run's runner only): ``{address, chain_pem, key_pem}``
    with the address an IPv4 address in canonical form in RFC 1918 space (the shared module's
    ``RELAY_ADDRESS_NETWORKS``, the one rule a session's relay is held to); None without one;
    ``RelayUnavailable`` for anything else."""
    material = handover.get("relay")
    if material is None:
        return None
    if not isinstance(material, Mapping) or set(material) != set(RELAY_HANDOVER_KEYS):
        raise RelayUnavailable("the handover's relay is {address, chain_pem, key_pem}")
    try:
        ss.check_relay_handover(material)
    except ss.SessionError as exc:
        raise RelayUnavailable(f"the handover's relay: {exc}") from None
    address = material["address"]
    try:
        parsed = ipaddress.IPv4Address(address)
    except (ipaddress.AddressValueError, ValueError, TypeError):
        raise RelayUnavailable("the relay's address is an IPv4 address") from None
    if str(parsed) != address or not any(
        parsed in network for network in ss.RELAY_ADDRESS_NETWORKS
    ):
        raise RelayUnavailable("the relay's address is the runner TD's VPC address (RFC 1918)")
    return dict(material)


def relay_secrets(material: Mapping[str, Any]) -> tuple[str, ...]:
    """The relay key's forms every secret scan refuses: the PEM text as handed
    over and its base64 body on one line."""
    key_pem = material.get("key_pem")
    if not isinstance(key_pem, str) or not key_pem:
        return ()
    body = "".join(
        line.strip() for line in key_pem.splitlines() if line.strip() and "-----" not in line
    )
    return tuple(value for value in (key_pem, body) if value)


# ------------------------------------------------------------------ the TLS material


def relay_ssl_context(
    material: Mapping[str, Any], session: Mapping[str, Any], *, now: dt.datetime | None = None
) -> ssl.SSLContext:
    """The relay's server context from ``{chain_pem, key_pem}`` (PEM text): the leaf, then the
    relay root the runner ``session`` names (shared module revision 3.1). Refused
    (``RelayUnavailable``) unless the chain meets the shared
    ``check_relay_leaf(chain_pem, session=session, name=RELAY_ROOT_NAME)`` (the root is the
    session's and passes ``check_relay_root``; the leaf is a P-256 ``serverAuth`` end entity naming
    only the relay, signed by the root, valid now, within the root and the session) and the key is
    the leaf's. The key is loaded from an anonymous memory file, never written to a path."""
    from cryptography.hazmat.primitives import serialization

    if not isinstance(material, Mapping) or not set(RELAY_TLS_KEYS) <= set(material):
        raise RelayUnavailable("the relay's TLS material is {chain_pem, key_pem}")
    chain_pem, key_pem = material["chain_pem"], material["key_pem"]
    if not isinstance(chain_pem, str) or not isinstance(key_pem, str):
        raise RelayUnavailable("the relay's TLS material is PEM text")
    moment = now or dt.datetime.now(dt.UTC)
    try:
        leaf = ss.check_relay_leaf(chain_pem, session=session, name=ss.RELAY_ROOT_NAME, now=moment)
    except ss.SessionError as exc:
        raise RelayUnavailable(f"the relay's chain: {exc}") from None
    try:
        key = serialization.load_pem_private_key(key_pem.encode("ascii"), password=None)
    except (ValueError, TypeError, UnicodeError):
        raise RelayUnavailable("the relay's key does not parse") from None
    public = serialization.PublicFormat.SubjectPublicKeyInfo
    encoding = serialization.Encoding.DER
    if key.public_key().public_bytes(encoding, public) != leaf.public_key().public_bytes(
        encoding, public
    ):
        raise RelayUnavailable("the relay's key is not its leaf's")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_COMPRESSION
    key_bytes = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = memfd("relay-tls")
    try:
        os.write(fd, chain_pem.encode("ascii") + b"\n" + key_bytes)
        context.load_cert_chain(f"/proc/self/fd/{fd}")
    except (OSError, ssl.SSLError):
        raise RelayUnavailable("the relay's TLS material does not load") from None
    finally:
        os.close(fd)
    return context


def memfd(name: str) -> int:
    """An anonymous memory file (close-on-exec): ``os.memfd_create`` where the interpreter has
    it, else glibc's ``memfd_create`` (some standalone CPython builds lack the os function).
    ``RelayUnavailable`` when neither exists: the key is never written to a named path."""
    if hasattr(os, "memfd_create"):
        return os.memfd_create(name, os.MFD_CLOEXEC)
    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        create = libc.memfd_create
    except (OSError, AttributeError):
        raise RelayUnavailable("no anonymous memory file for the relay's key") from None
    create.argtypes = (ctypes.c_char_p, ctypes.c_uint)
    create.restype = ctypes.c_int
    fd = create(name.encode("ascii"), 1)  # MFD_CLOEXEC
    if fd < 0:
        raise RelayUnavailable("no anonymous memory file for the relay's key")
    return fd


# ------------------------------------------------------------------ the run's relay


@dataclass
class RunnerRelay:
    """The run's model relay and what binds it to this runner: the run spec, the runner session,
    the agent CLI, the runner TD's VPC address (the handover's), the pin table (None: the packaged
    one) and the log redaction."""

    relay: rl.Relay
    spec: Mapping[str, Any]
    session: Mapping[str, Any]
    agent: agents.AgentCli
    address: str | None = None
    port: int = agents.RELAY_PORT
    table: Mapping[str, Any] | None = None
    redactor: Any = None
    server: Any = None
    sealed: dict[str, str] = field(default_factory=dict)  # trial -> sandbox

    @property
    def issuer_spki_sha256(self) -> str | None:
        """The SPKI of the relay root this runner session names (shared module revision 3.1:
        ``keys.relay_root_spki_sha256``), the issuer every agent TD's supervisor trusts for the
        relay; never the boot key's ``keys.issuer_spki_sha256``."""
        return (self.session.get("keys") or {}).get("relay_root_spki_sha256")

    def own_relay(self) -> dict[str, Any]:
        """The relay an agent session must name to be this runner's: its name, this runner TD's
        VPC address, the relay port and the SPKI of the relay root this runner session names."""
        return {
            "address": self.address,
            "issuer_spki_sha256": self.issuer_spki_sha256,
            "name": agents.RELAY_NAME,
            "port": self.port,
        }

    def spec_plan(self) -> Mapping[str, Any] | None:
        plan = ((self.spec.get("egress") or {}).get("plans") or {}).get("agent")
        return plan if isinstance(plan, Mapping) else None

    def hosted(self, relay: Mapping[str, Any]) -> tuple[op.Compiled, dict[str, Any]]:
        """The runner's own ``hosted-policy-v1`` build for a trial's agent TD with ``relay``
        (``{name, address, port}``): its compile and plan v2 (``hosted_fence``)."""
        plan = self.spec_plan() or {}
        allow = list((plan.get("agent") or {}).get("allow") or [])
        grading = list(((plan.get("grading") or {}).get("allow")) or [])
        return op.hosted_fence(self.agent.name, allow, grading, relay, plans.platform_endpoints())

    def problems(self, session: Mapping[str, Any], params: Mapping[str, Any]) -> list[str]:
        """The runner's pre-use check for a v5 agent TD (the names of the checks it
        fails; empty when it binds)."""
        problems: list[str] = []

        def need(ok: bool, name: str) -> None:
            if not ok:
                problems.append(name)

        need(session.get("schema") == ss.SESSION_SCHEMA_V5, "session v5")
        need(session.get("sandbox_variant") == ss.OPENSHELL_VARIANT, "sandbox_variant")
        need(session.get("role") == "agent", "variant role")
        shell = session.get("openshell")
        spec_plan = self.spec_plan()
        if not isinstance(shell, Mapping) or spec_plan is None:
            return problems + ["openshell"]
        relay = shell.get("relay")
        if not isinstance(relay, Mapping):
            return problems + ["relay"]
        address = relay.get("address")
        need(self.address is not None and dict(relay) == self.own_relay(), "relay")
        route = {"address": address, "name": relay.get("name"), "port": relay.get("port")}
        try:
            compiled, plan = self.hosted(route)
        except (op.PolicyInvalid, op.OutsideFence, ValueError, KeyError, TypeError):
            return problems + ["hosted policy"]
        need(shell.get("base_policy_sha256") == compiled.received_sha256, "base policy")
        need(shell.get("compiled_policy_sha256") == compiled.compiled_sha256, "compiled policy")
        openshell = self.spec.get("openshell") or {}
        need(
            shell.get("providers")
            == [
                {
                    "name": op.RELAY_PROVIDER,
                    "profile_sha256": openshell.get("run_relay_profile_sha256"),
                }
            ]
            and openshell.get("run_relay_profile_sha256")
            == agents.relay_profile_sha256(self.agent, self.port),
            "providers",
        )
        egress = session.get("egress") or {}
        try:
            joined = ss.variant_agent_plan(spec_plan, route)
        except (KeyError, TypeError):
            joined = None
        need(
            egress.get("plan") == plan == joined
            and egress.get("plan_sha256") == op.fence_sha256(plan)
            and (shell.get("fence") or {}).get("plan_sha256") == op.fence_sha256(plan),
            "plan",
        )
        need(params.get("plan_sha256") == ss.canonical_sha256(spec_plan), "create plan")
        need(openshell_pins.release_problem(shell, self.table) is None, "openshell release")
        return problems

    def hosted_spec(self, relay: Mapping[str, Any]) -> osh.OpenShellSpec:
        """The agent TD's ``OpenShellSpec`` as this runner builds it (its seal checks the session
        against it)."""
        plan = self.spec_plan() or {}
        allow = list((plan.get("agent") or {}).get("allow") or [])
        profile = agents.relay_profile(self.agent, str(relay["name"]), int(relay["port"]))
        return osh.OpenShellSpec(
            op.hosted_policy(self.agent.name, allow),
            (osh.Provider(op.RELAY_PROVIDER, profile),),
            hosted=True,
        )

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
        """Seal the trial's relay token to the agent TD and open the trial on the relay (module
        docstring); the names of the checks that failed (empty when the trial is served)."""
        if gate is None or self.relay.serves(trial_id) or self.address is None:
            return [SEAL_REFUSED]
        session = ((view.get("session") or {}).get("document")) or {}
        if session.get("sandbox_id") != sandbox_id:
            return [f"{SEAL_REFUSED}: session"]
        own = self.own_relay()
        plan = self.spec_plan() or {}
        try:
            spec = self.hosted_spec(own)
            document = osh.view_collateral(view)
            token = rl.mint_token()
            self._register(token, bindings, gate)
            envelope = osh.seal_relay_token(
                view,
                spec,
                token,
                env_var=self.agent.env_var,
                collateral=document,
                expect_relay=own,
                grading=list(((plan.get("grading") or {}).get("allow")) or []),
                table=self.table,
            )
        except osh.SealRefused as exc:
            LOG.warning("relay token not sealed for trial %s: %s", trial_id, exc.step)
            return [f"{SEAL_REFUSED}: {exc.step}"]
        except (osh.op.PolicyInvalid, osh.op.OutsideFence, ValueError, KeyError, TypeError):
            return [f"{SEAL_REFUSED}: hosted policy"]
        try:
            answer = await client.openshell_credentials(sandbox_id, envelope)
        except Exception as exc:  # noqa: BLE001 - an error answer or a lost reply: not served
            LOG.warning("relay token not installed for trial %s: %s", trial_id, type(exc).__name__)
            return [f"{SEAL_REFUSED}: not installed"]
        if not isinstance(answer, Mapping) or answer.get("envelope_sha256") != ss.sha256_hex(
            envelope
        ):
            return [f"{SEAL_REFUSED}: another envelope"]
        self.relay.open_trial(trial_id, token, gate)
        self.sealed[trial_id] = sandbox_id
        return []

    def _register(self, token: str, bindings: Any, gate: Any) -> None:
        """The token joins every secret scan before it is sealed or sent anywhere."""
        HOLDER.register_secret(token)
        if self.redactor is not None and hasattr(self.redactor, "canaries"):
            self.redactor.canaries.append(token)
        if bindings is not None:
            bindings.secrets = tuple(bindings.secrets) + (token.encode("utf-8"),)
        add = getattr(gate, "add_secret", None)
        if callable(add):
            add(token)

    async def end_trial(self, trial_id: str) -> None:
        """The trial's gate is sealed (the caller's ``finish_trial``): close the trial on the relay
        and wait for its calls' ``relay_call`` outcomes."""
        if self.relay.serves(trial_id) and not await self.relay.drain(trial_id, DRAIN_SECONDS):
            LOG.warning("model relay: trial %s still has a call without its outcome", trial_id)

    async def aclose(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()


def check_listener(sock: Any, bound: tuple[str, int]) -> None:
    """The handed-over relay listener (module docstring) is a listening TCP socket over IPv4
    bound to exactly ``bound`` (the handover's address and the relay port); ``RelayUnavailable``
    otherwise."""
    try:
        ok = (
            sock.family == socket.AF_INET
            and sock.type == socket.SOCK_STREAM
            and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
            and sock.getsockname() == tuple(bound)
        )
    except (OSError, AttributeError, TypeError):
        ok = False
    if not ok:
        raise RelayUnavailable(
            "the handed-over relay listener is not a TCP listener on the relay's address and port"
        )


def spec_problems(spec: Mapping[str, Any], *, port: int = agents.RELAY_PORT) -> list[str]:
    """A run spec v4 against this runner image: the variant, a model
    (the installed CLI calls it through the relay), a variant TEE
    (``OPENSHELL_TEE_TYPES``: TDX in the first cut), a Harbor set, an installed agent CLI it
    carries, the template and ``run-relay`` profile digests it pins for that CLI and its relay
    port, the agent plan without a setup phase and no grader plan."""
    problems: list[str] = []
    agent = agents.AGENTS.get(str(spec.get("agent")))
    if spec.get("sandbox_variant") != ss.OPENSHELL_VARIANT:
        problems.append("sandbox_variant")
    if not isinstance(spec.get("model"), Mapping):
        problems.append("model")
    if spec.get("tee_type") not in ss.OPENSHELL_TEE_TYPES:
        problems.append("tee_type")
    if (spec.get("set") or {}).get("harness") != "harbor":
        problems.append("harness")
    if agent is None:
        return problems + ["agent"]
    expected = {
        "policy_template_sha256": agents.policy_template_sha256(agent),
        "run_relay_profile_sha256": agents.relay_profile_sha256(agent, port),
    }
    if spec.get("openshell") != expected:
        problems.append("openshell")
    plans_ = (spec.get("egress") or {}).get("plans") or {}
    agent_plan = plans_.get("agent")
    if not isinstance(agent_plan, Mapping) or agent_plan.get("setup") is not None:
        problems.append("agent plan")
    if plans_.get("grader") is not None:
        problems.append("grader plan")
    if spec.get("boundary") != {"mode": "isolated"}:
        problems.append("boundary")
    return problems


def trial_request_bound(spec: Mapping[str, Any]) -> int:
    """The relay's per-trial request bound: the spec's ``budget.trial`` requests (the sandbox
    API's ``SANDBOX_TRIAL_BUDGET_REQUESTS``, checked at intake), else the relay's default."""
    trial = (spec.get("budget") or {}).get("trial") or {}
    requests = trial.get("requests") if isinstance(trial, Mapping) else None
    if isinstance(requests, int) and not isinstance(requests, bool) and requests >= 1:
        return requests
    return rl.TRIAL_REQUEST_BOUND


async def start_relay(
    *,
    spec: Mapping[str, Any],
    session: Mapping[str, Any],
    material: Mapping[str, Any] | None,
    recorder: Any,
    store: Any,
    model: str,
    redactor: Any = None,
    table: Mapping[str, Any] | None = None,
    sock: socket.socket | None = None,
    listen: tuple[str, int] | None = None,
    bound: tuple[str, int] | None = None,
    context: ssl.SSLContext | None = None,
    source_networks: Any = None,
    bind_token_source: bool = False,
    redact_own_token: bool = False,
) -> RunnerRelay:
    """The run's relay, listening (module docstring): ``material`` the handover's ``relay``
    (``relay_material``), ``sock`` the listening socket the handover passed, which the relay
    then owns. Tests only: ``listen``, a listener of their own when no socket is passed;
    ``bound``, the address the passed socket is bound to instead of the handover's address and
    the relay port; ``context``, a context of their own instead of the material's TLS.
    ``source_networks``, ``bind_token_source``, ``redact_own_token``: the relay's options
    (``relay.Relay``; off for the variant, root mode's own). ``RelayUnavailable`` when it cannot serve (the caller closes
    ``sock``)."""
    agent = agents.AGENTS.get(str(spec.get("agent")))
    if agent is None:
        raise RelayUnavailable("the run's agent is not an installed agent CLI")
    if material is None:
        raise RelayUnavailable("the runner TD's handover names no relay address and TLS material")
    if sock is None and listen is None:
        raise RelayUnavailable("the runner TD's handover passed no relay listener")
    if sock is not None:
        check_listener(sock, bound or (str(material["address"]), agents.RELAY_PORT))
    if context is None:
        context = relay_ssl_context(material, session)
    relay = rl.Relay(
        model=model,
        log=rl.RecordRelayLog(recorder, store),
        request_bound=trial_request_bound(spec),
        source_networks=source_networks,
        bind_token_source=bind_token_source,
        redact_own_token=redact_own_token,
    )
    try:
        if sock is not None:
            server = await rl.start(relay, sock=sock, ssl_context=context)
        else:
            assert listen is not None
            server = await rl.start(relay, *listen, ssl_context=context)
    except OSError as exc:
        raise RelayUnavailable(
            f"the relay's listener did not start ({type(exc).__name__})"
        ) from None
    return RunnerRelay(
        relay=relay,
        spec=spec,
        session=session,
        agent=agent,
        address=str(material["address"]),
        table=table,
        redactor=redactor,
        server=server,
    )


def handover_problem(handover: Mapping[str, Any]) -> str | None:
    """``relay`` comes only with a v5 runner session (a variant run's runner)."""
    if (
        "relay" in handover
        and (handover.get("session") or {}).get("schema") != ss.SESSION_SCHEMA_V5
    ):
        return "a relay in a handover of a standard run"
    return None
