"""``ChutesRuntime`` for verifiers 0.3.1 and 0.4.0.

Direct use and verifiers' ``Rollout`` run on 0.3.1 and on 0.4.0, the current release, whose runtime
contract adds capped binary reads (``_read(path, max_bytes)``), per-rollout views
(``with_env``, ``with_user``), a host-loopback default for ``expose``, and a
``prepare_execution(None)`` before Harbor's shared-box grading (the grading phase
``grading_allow`` declares, or refused). Inside ``verifiers_provisioning()`` verifiers' own
provisioning (``provision_runtime``: Harbor's separate verifier box) builds one.
Nothing here carries a credential: the bearer comes from the process holder,
``CHUTES_SANDBOX_TOKEN`` or ``CHUTES_VMS_API_KEY``. The create, the checks, commands, files and the
teardown are ``lifecycle.SandboxLifecycle``'s, as ``chutes_sandboxes.Sandbox``'s are.

``ChutesConfig(tee=...)`` chooses a direct sandbox's TEE, which
the start and the terminal check hold it to (``tee_mismatch``); a background process's log is
read as sandboxd captured it once the API has stored its streams.

Client 0.4.0: ``ChutesConfig(boundary="shared_vm", trust_domain=<name>,
slot_class=...)`` puts a direct sandbox in a shared VM of that direct trust domain, which the start
joins (or creates) before the create; ``isolated`` stays the default. The view and the signed
session must name that boundary (``boundary_mismatch``). The session is checked before the
sandbox's first use when the attestation reads ``verified`` at the start, and in a shared VM
always. Else the sandbox is used and the terminal check makes the check, which fails without a
verified attestation.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import logging
import os
import posixpath
import threading
from collections.abc import Callable, Iterator, Mapping
from typing import Any, Literal, Self
from urllib.parse import urlsplit

try:
    from pydantic import Field, model_validator
    from verifiers.v1.configs.runtime import NetworkPolicyConfig
    from verifiers.v1.errors import SandboxError
    from verifiers.v1.runtimes.base import BaseRuntimeInfo, ProgramResult, Runtime
except ImportError as exc:
    raise type(exc)(
        "chutes_sandboxes.runtime is the adapter for verifiers 0.4.0: "
        "python -m pip install verifiers==0.4.0. For a sandbox without verifiers, use "
        "chutes_sandboxes.Sandbox",
        name=exc.name,
        path=exc.path,
    ) from exc

from chutes_sandboxes import errors as core
from chutes_sandboxes import plans
from chutes_sandboxes.client import (
    BOUNDARY_REFUSED,
    ISOLATED,
    PROCESS_VIEW_READS,
    TRANSCRIPT_UNAVAILABLE,
    ApiError,
    Boundary,
    SandboxClient,
    TransportFailure,
    new_key,
    requested_boundary,
    tee_from_environ,
)
from chutes_sandboxes.errors import UNSET
from chutes_sandboxes.lifecycle import DEFAULT_LIFETIME, SandboxLifecycle

LOG = logging.getLogger("chutes_sandboxes.runtime")


class ChutesSandboxError(core.ChutesSandboxError, SandboxError):
    """verifiers-flavoured base: recorded on the trace as a ``SandboxError``."""


class ChutesPlatformFault(core.ChutesPlatformFault, SandboxError):
    pass


class ChutesScoredFailure(core.ChutesScoredFailure, SandboxError):
    pass


class ChutesRequestError(core.ChutesRequestError, SandboxError):
    pass


VF_CLASSES: dict[str, type[core.ChutesSandboxError]] = {
    "ChutesPlatformFault": ChutesPlatformFault,
    "ChutesScoredFailure": ChutesScoredFailure,
    "ChutesRequestError": ChutesRequestError,
}

# Process-wide defaults that an integrator may set once for direct ``ChutesConfig`` use. Never
# holds a credential.
_DEFAULTS: dict[str, Any] = {}
_DEFAULTS_LOCK = threading.Lock()


def configure(**defaults: Any) -> None:
    """Set process defaults for ``ChutesConfig`` fields (``allow``, ``setup_allow``,
    ``api_url``, ``ca_bundle``, ``lifetime_seconds``, ``tee``, and the shared-VM ``boundary``,
    ``trust_domain`` and ``slot_class``: in code only, never from the environment). Credentials
    are refused."""
    forbidden = {k for k in defaults if "token" in k.lower() or "key" in k.lower()}
    if forbidden:
        raise ValueError(f"credentials are never configuration: {sorted(forbidden)}")
    with _DEFAULTS_LOCK:
        _DEFAULTS.clear()
        _DEFAULTS.update(defaults)


def _default(name: str, fallback: Any) -> Any:
    with _DEFAULTS_LOCK:
        value = _DEFAULTS.get(name, fallback)
    return list(value) if isinstance(value, list) else value


def _default_tee() -> Any:
    """``ChutesConfig.tee``'s default: ``configure(tee=...)``, else ``CHUTES_SANDBOX_TEE``
    (checked), else ``any``. The field checks the value either way."""
    return _default("tee", None) or tee_from_environ()


class ChutesConfig(NetworkPolicyConfig):
    type: Literal["chutes"] = "chutes"  # type: ignore[assignment]
    # No default egress: with no ``allow`` (and no hosted plan) the start
    # refuses before any create. Pass ``allow=[]`` (no egress) or the hosts.
    allow: list[str] | None = Field(  # type: ignore[assignment]
        default_factory=lambda: _default("allow", None)
    )
    image: str = "python:3.12-slim"
    workdir: str = "/app"
    # DockerConfig's resource fields: accepted and ignored (one static shape, SL-07).
    cpu: float | None = None
    memory: float | None = None
    disk: float | None = None
    gpu: str | None = None
    api_url: str | None = Field(default_factory=lambda: _default("api_url", None))
    ca_bundle: str | None = Field(default_factory=lambda: _default("ca_bundle", None))
    # A build record sha or the ``{set_id, task_id, variant}`` form.
    build_ref: dict[str, str] | str | None = None
    setup_allow: list[str] | None = Field(default_factory=lambda: _default("setup_allow", None))
    # The hosts (exact or ``*.suffix``) of the routes verifiers' ``Rollout`` passes to
    # ``prepare_execution`` (its tunnel's). Added to the agent phase at create, never to setup.
    host_routes: list[str] = Field(
        default_factory=lambda: plans.parse_host_routes(os.environ.get(plans.HOST_ROUTES_ENV))
    )
    # The grading phase, for a harness that grades in this sandbox after asking for
    # unrestricted egress (``prepare_execution(None)``: verifiers 0.4.0's Harbor shared-box
    # grading). Entries as in ``allow``, never ``*``, each within the agent phase (``allow`` or
    # ``host_routes``); ``[]`` grades with no egress. Unset: no grading phase, and that call is
    # refused (``grading_policy_required``).
    grading_allow: list[str] | None = None
    lifetime_seconds: int = Field(
        default_factory=lambda: _default("lifetime_seconds", DEFAULT_LIFETIME), ge=1, le=86400
    )
    run: dict[str, str] | None = None  # hosted only: {run_id, trial_id, role}
    egress_plan: dict[str, Any] | None = None  # hosted only: the runner's plan
    # The image's interpreter for verifiers' PEP 723 scripts. A task's ``UV_PYTHON``
    # names the controller's interpreter (a task may pass ``sys.executable``), which
    # does not exist in the sandbox; when this is set, ``prepare_uv_script`` names this one instead.
    uv_python: str | None = None
    # The TEE of a direct sandbox, ``tdx``, ``sev-snp`` or ``any`` (the API's
    # choice); default ``configure(tee=...)``, else ``CHUTES_SANDBOX_TEE``, else ``any``. A
    # hosted sandbox (``run``) binds its run's TEE and ignores it.
    tee: Literal["tdx", "sev-snp", "any"] = Field(default_factory=_default_tee)
    # The boundary of a direct sandbox. ``isolated`` (the default) is a VM
    # of its own; ``shared_vm`` joins the direct trust domain ``trust_domain`` (created with the
    # API's defaults when your account holds none of that name) in a slot of ``slot_class``
    # (``None``: the API's default, ``medium``). ``configure(boundary=..., trust_domain=...)``
    # may set them for the process, in code only: no environment variable sets the boundary. A
    # hosted sandbox (``run``) takes its run's boundary and none of these.
    boundary: Literal["isolated", "shared_vm"] = Field(
        default_factory=lambda: _default("boundary", ISOLATED)
    )
    trust_domain: str | None = Field(default_factory=lambda: _default("trust_domain", None))
    slot_class: Literal["small", "medium", "large"] | None = Field(
        default_factory=lambda: _default("slot_class", None)
    )

    @model_validator(mode="after")
    def _check_boundary(self) -> ChutesConfig:
        """The boundary rules before any request: ``shared_vm`` names its domain, ``isolated`` takes
        no domain or slot class, and a hosted sandbox none of the three (``boundary_refused``)."""
        if self.run is not None and (
            self.boundary != ISOLATED or self.trust_domain is not None or self.slot_class
        ):
            raise ChutesRequestError(
                BOUNDARY_REFUSED,
                "a hosted sandbox takes its run's boundary; ChutesConfig sets none",
                details={"reason": "set_by_run"},
            )
        try:
            requested_boundary(self.boundary, self.trust_domain, self.slot_class)
        except core.ChutesRequestError as exc:
            raise _vf(exc) from None
        return self

    @property
    def boundary_request(self) -> Boundary:
        """The ``Boundary`` this config asks for (``isolated`` for a hosted sandbox)."""
        return requested_boundary(self.boundary, self.trust_domain, self.slot_class)

    @model_validator(mode="after")
    def _absolute_uv_python(self) -> ChutesConfig:
        if self.uv_python is not None and not posixpath.isabs(self.uv_python):
            raise ValueError("ChutesConfig: uv_python must be an absolute path in the image")
        return self

    @model_validator(mode="after")
    def validate_network_policy(self) -> Self:
        """verifiers' normalisation of a given ``allow``; an unset one stays unset."""
        if self.allow is None:
            return self
        return NetworkPolicyConfig.validate_network_policy(self)

    @model_validator(mode="after")
    def _refuse_gpu(self) -> ChutesConfig:
        if self.gpu:
            raise ValueError("ChutesConfig: gpu is not supported (CPU sandboxes only)")
        return self


class ChutesRuntimeInfo(ChutesConfig, BaseRuntimeInfo):
    pass


def compile_plan(config: ChutesConfig, environ: Mapping[str, str] | None = None) -> dict:
    """The sandbox's SL-12 plan: the runner's plan in hosted mode, else the harness mapping, with a
    grading phase when ``grading_allow`` is set."""
    if config.egress_plan is not None:
        return plans.validate(config.egress_plan)
    if config.allow is None:
        raise core.ChutesRequestError(
            "egress_policy_required",
            "ChutesConfig has no allow: pass allow=[] (no egress) or the hosts; nothing "
            "defaults to '*'",
            details={"path": "allow"},
        )
    narrowing = plans.egress_from_environ(environ)
    agent = plans.narrow(
        plans.with_rules(
            plans.verifiers_rules(config.allow, config.block),
            plans.host_route_rules(config.host_routes),
        ),
        narrowing,
    )
    setup = None
    if config.setup_allow is not None:
        setup = plans.narrow(
            plans.verifiers_rules(config.setup_allow, []) if config.setup_allow else [], narrowing
        )
    # Within the (narrowed) agent phase, so within any narrowing too.
    grading = (
        None if config.grading_allow is None else plans.grading_rules(config.grading_allow, agent)
    )
    return plans.validate(plans.make_plan(setup, agent, grading))


def _vf(err: core.ChutesSandboxError) -> core.ChutesSandboxError:
    return core.retyped(err, VF_CLASSES)


def _refused_for_good(exc: ApiError) -> bool:
    """Whether the API's refusal of a background process's view or stream (left after the
    client's own resends) would answer a later read the same: a 4xx other than 429 (an API
    without the route, 405; an unknown process or stream, 404; 403), or the 502
    ``transcript_unavailable`` of a sandboxd before background capture. Not a retryable
    refusal, a 429 or any other 5xx, which can pass."""
    if exc.retryable or exc.status == 429:
        return False
    return 400 <= exc.status < 500 or (
        exc.status == 502 and exc.error_code == TRANSCRIPT_UNAVAILABLE
    )


class ChutesRuntime(SandboxLifecycle, Runtime):
    is_local = False
    platform_fault = ChutesPlatformFault
    scored_failure = ChutesScoredFailure
    request_error = ChutesRequestError
    config: ChutesConfig

    def __init__(
        self, config: ChutesConfig, name: str | None = None, *, owns_domain: bool = False
    ) -> None:
        """``owns_domain``: ``SandboxLifecycle``'s."""
        Runtime.__init__(self, name)
        SandboxLifecycle.__init__(
            self, config, boundary=config.boundary_request, owns_domain=owns_domain
        )
        self.info = ChutesRuntimeInfo(**config.model_dump())
        self._setup_calls = 0
        # Each background process's log path (as ``_path`` resolves it) and its process id;
        # ``None`` for a path read only from the file: more than one process logs to it, a start
        # gave no id, the API refused the process's view or a stream, or a stream was cut.
        self._background: dict[str, str | None] = {}
        # The background processes whose streams stayed unstored over one read's full poll: a
        # later read reads their view once, without waiting.
        self._unstored: set[str] = set()

    # ------------------------------------------------------------------------- helpers

    def _role(self) -> str:
        return (self.config.run or {}).get("role", "agent")

    def _compile_plan(self) -> dict[str, Any]:
        return compile_plan(self.config)

    # ------------------------------------------------------------------------------ run

    async def run(self, argv: list[str], env: dict[str, str]) -> ProgramResult:
        result = await self.execute(argv, self.process_env(env))
        if hint := self.network_hint(result, "ChutesConfig(allow=['pypi.org'])"):
            LOG.warning("sandbox %s: %s", self.sandbox_id, hint)
        return ProgramResult(exit_code=result.exit_code, stdout=result.stdout, stderr=result.stderr)

    async def _make_directory(self, directory: str) -> None:
        await self.run(["mkdir", "-p", directory], {})

    async def prepare_uv_script(
        self,
        script: str | bytes,
        env: dict[str, str] | None = None,
        *,
        activate: bool = True,
    ) -> list[str]:
        """verifiers' own preparation, with ``UV_PYTHON`` naming the image's interpreter when
        ``uv_python`` is set; otherwise exactly verifiers'."""
        if self.config.uv_python is not None:
            env = {**(env or {}), "UV_PYTHON": self.config.uv_python}
        return await super().prepare_uv_script(script, env, activate=activate)

    async def run_background(self, argv: list[str], env: dict[str, str], log: str) -> None:
        """``POST .../processes`` with ``log`` as its ``log_path``, resolved as every path of this
        runtime is (``_path``): a relative log, as verifiers' MCP tool launcher gives
        (``vf_tool_<server>.log``), is joined to the workdir, since sandboxd takes only an absolute
        log path, and it is sent in sandboxd's form. sandboxd captures the
        process's standard output and standard error outside the container, records them in its
        ``process_exit`` record when the process ends, and also appends them to ``log`` in the
        container. A later ``read`` of ``log`` returns the captured streams once the API has
        stored them uncut (``_background_output``), else the file; a log path two processes
        share is always read from the file, which holds both. A 429 ``too_many_operations`` is
        sent again under the same key, as any retryable refusal."""
        merged = self.process_env(env)
        self._guard(merged)
        path = self._path(log)
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        try:
            started = await self._client_or_new().start_process(
                sandbox_id,
                list(argv),
                idempotency_key=new_key(),
                env=merged or None,
                cwd=self.config.workdir,
                log_path=path,
            )
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        process_id = started.get("process_id") if isinstance(started, dict) else None
        shared = path in self._background
        self._background[path] = None if shared or not isinstance(process_id, str) else process_id

    async def _background_output(
        self,
        client: SandboxClient,
        sandbox_id: str,
        process_id: str,
        path: str,
        max_bytes: int | None,
    ) -> bytes | None:
        """A background process's log as sandboxd captured it: its standard
        output, then its standard error, read by digest (``GET .../outputs/{sha256}``) once
        ``GET .../processes/{id}`` shows it exited with both streams stored. Those digests are
        in its signed ``process_exit`` record, whose seq the call log keeps; the log file in the
        container is a copy the workload can write. ``None`` while the process runs, while its
        streams are not stored, when either stream was cut at sandboxd's 64 MiB (``truncated``:
        the file holds every byte), or when the view or a stream cannot be read: the caller then
        reads the log file. A cut stream or the API's refusal of the view or a stream for good
        (``_refused_for_good``: an API without the route answers 405; a sandboxd before capture,
        502 ``transcript_unavailable``) sends every later read of ``path`` to the file; any other
        refusal, as a lost reply, sends only this read there. Streams that stayed unstored over
        one read's full poll are asked for once on a later read, without waiting. Streams past
        ``max_bytes`` together are refused before any transfer, as a capped file read."""
        reads = 1 if process_id in self._unstored else PROCESS_VIEW_READS
        try:
            view = await client.poll_process(sandbox_id, process_id, reads=reads)
            if view["state"] != "exited":
                return None
            if not view["outputs_stored"]:
                self._unstored.add(process_id)
                return None
            streams = [view["exit"]["stdout"], view["exit"]["stderr"]]
            if any(s["truncated"] or s["total_bytes"] > s["bytes"] for s in streams):
                LOG.info(
                    "background process %s: sandboxd stored only part of its output; reading %s",
                    process_id,
                    path,
                )
                self._background[path] = None
                return None
            if max_bytes is not None and sum(int(s["bytes"]) for s in streams) > max_bytes:
                raise self._over_cap(path, max_bytes)
            parts = [
                await client.outputs(sandbox_id, s["sha256"]) if s["bytes"] else b""
                for s in streams
            ]
        except ApiError as exc:
            LOG.info(
                "background process %s: the API refused its stored output (%s); reading %s",
                process_id,
                exc.error_code,
                path,
            )
            if _refused_for_good(exc):
                self._background[path] = None
            return None
        except TransportFailure as exc:
            LOG.info(
                "background process %s: its stored output is unavailable (%s); reading %s",
                process_id,
                exc.reason,
                path,
            )
            return None
        data = b"".join(parts)
        self._calls.append(
            {
                "op": "process_exit",
                "seq": view["records"]["exit_seq"],
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "argv": None,
                "path": path,
            }
        )
        return data

    # ---------------------------------------------------------------------------- files

    async def _read(self, path: str, max_bytes: int | None = None) -> bytes:
        """The file, by ``GET /files``. verifiers 0.4.0's capped ``read`` passes ``max_bytes``
        (its cap plus one byte) and wants it enforced before the transfer: a file whose
        ``GET /stat`` size is larger is refused without a transfer, and one that grew past it
        since is refused after it. ``payload_too_large``, raised but never recorded: the
        sandbox stays usable, as for a missing file. verifiers 0.3.1 never passes it.

        The log of a background process this runtime started is read as sandboxd captured it
        once the API has stored it (``_background_output``), else from the file."""
        path = self._path(path)
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        client = self._client_or_new()
        process_id = self._background.get(path)
        if process_id:
            output = await self._background_output(client, sandbox_id, process_id, path, max_bytes)
            if output is not None:
                return output
        return await self.fetch(path, max_bytes)

    # --------------------------------------------------------------------------- egress

    async def advance(self, phase: str) -> dict[str, Any]:
        """An explicit ``egress/advance``."""
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        client = self._client_or_new()
        key = new_key()
        previous = self._candidate_started
        if phase == "agent":
            self._candidate_started = UNSET  # in flight: unknown until the reply settles it
        # The phase this advance leaves: a recorded advance's accept names it.
        leaving = self._phase
        try:
            result = await client.advance(
                sandbox_id,
                phase,
                if_revision=self._revision,
                idempotency_key=key,
                from_phase=leaving,
            )
        except ApiError as exc:
            if exc.error_code == "egress_revision_conflict":
                try:
                    view = await client.get_sandbox(sandbox_id)
                except (ApiError, TransportFailure) as unread:
                    raise await self._api_failure(unread) from None
                self._revision = int((view.get("egress") or {}).get("revision") or 0)
                leaving = (view.get("egress") or {}).get("phase") or leaving
                try:
                    result = await client.advance(
                        sandbox_id,
                        phase,
                        if_revision=self._revision,
                        idempotency_key=new_key(),
                        from_phase=leaving,
                    )
                except (ApiError, TransportFailure) as again:
                    raise await self._api_failure(again) from None
            else:
                if phase == "agent" and exc.status < 500:
                    self._candidate_started = previous
                raise await self._api_failure(exc) from None
        except TransportFailure as exc:
            raise await self._api_failure(exc) from None
        self._phase = result.get("phase", phase)
        self._revision = int(result.get("revision", self._revision))
        self._candidate_started = result.get("candidate_started", UNSET)
        records = result.get("records") or {}
        self._calls.append(
            {
                "op": "egress_advance",
                "seq": records.get("outcome_seq"),
                "sha256": None,
                "bytes": 0,
                "argv": None,
                "path": None,
            }
        )
        return result

    async def prepare_setup(self) -> None:
        self._setup_calls += 1
        if self._setup_calls > 1:
            raise ChutesScoredFailure(
                "harness_unsupported", "prepare_setup may run once (single-use sandbox)"
            )

    def _refused_routes(self, routes: list[str]) -> tuple[list[str], list[str]]:
        """``(hosts, routes)``: the hosts the agent phase's allowlist does not cover, and the
        routes that are not https URLs on port 443 (named by scheme, host and port only)."""
        plan = self._plan if self._plan is not None else plans.NONE_PLAN
        hosts: list[str] = []
        refused: list[str] = []
        for route in routes:
            try:
                parts = urlsplit(str(route))
                port = parts.port
            except ValueError:
                refused.append("<unparseable route>")
                continue
            host = (parts.hostname or "").rstrip(".")
            if parts.scheme != "https" or port not in (None, plans.ROUTE_PORT) or not host:
                refused.append(f"{parts.scheme}://{host}" + (f":{port}" if port else ""))
            elif not plans.match(plan, "agent", host, plans.ROUTE_PORT) and host not in hosts:
                hosts.append(host)
        return hosts, refused

    async def prepare_execution(self, routes: list[str] | None) -> None:
        """verifiers' last setup step (``rollout.py:280``), with the routes its harness reaches
        Each must be an https URL on port 443 whose host the agent phase's
        allowlist covers, exactly or by a ``*.suffix`` rule: ``allow`` or ``host_routes``, fixed
        at create. Then the sandbox advances to the agent phase; ``[]`` only advances.
        Otherwise nothing advances and the agent never starts: a ``ChutesRequestError``
        naming each host and the setting, as for the other pre-create refusals.

        ``None`` asks to restore unrestricted egress. Before the agent phase it would be
        another trusted setup phase, refused (one setup phase per sandbox). In the agent phase
        it is verifiers 0.4.0's shared-box Harbor grading (``tasksets/harbor/taskset.py:374``).
        Egress never widens once the agent may have run and never becomes ``*``: the sandbox
        advances to the grading phase that ``grading_allow`` declared at create, exactly that
        allowlist; without one the call is refused (``grading_policy_required``, naming
        ``grading_allow``) and nothing changes. In the grading phase it changes nothing more."""
        if routes is None:
            await self._enter_grading()
            return
        hosts, refused = self._refused_routes(list(routes))
        if hosts or refused:
            problems = []
            if hosts:
                problems.append(
                    "route hosts not in the sandbox's agent-phase allowlist: "
                    f"{', '.join(map(repr, hosts))}; declare each before the create in "
                    f"ChutesConfig(host_routes=[...]) or {plans.HOST_ROUTES_ENV} (an exact "
                    "host or *.suffix, port 443)"
                )
            if refused:
                problems.append(
                    f"routes that are not https URLs on port 443: {', '.join(map(repr, refused))}"
                )
            raise ChutesRequestError(
                "host_route_refused",
                "; ".join(problems) + "; the agent has not started",
                sandbox_id=self.sandbox_id,
                details={"hosts": hosts, "routes": refused, "setting": "host_routes"},
            )
        if (
            self._plan is not None
            and self._plan.get("setup") is not None
            and (self._phase == "setup")
        ):
            await self.advance("agent")

    async def _enter_grading(self) -> None:
        """``prepare_execution(None)``: the grading phase ``grading_allow`` declared, or a
        refusal that names it (an undeclared ``None`` is refused: fail closed)."""
        if self._phase == "grading":
            LOG.info("prepare_execution(None): sandbox %s is already grading", self.sandbox_id)
            return
        if self._phase != "agent":
            raise ChutesScoredFailure(
                "harness_unsupported",
                "prepare_execution(None) asks for another trusted setup phase; a single-use "
                "sandbox has one setup phase",
                sandbox_id=self.sandbox_id,
            )
        grading = (self._plan or {}).get("grading")
        if grading is None:
            raise ChutesScoredFailure(
                "grading_policy_required",
                "prepare_execution(None) asks for unrestricted egress to grade in this sandbox, "
                "and egress never widens once the agent may have run: declare the hosts the "
                "grading reaches before the create in ChutesConfig(grading_allow=[...]), each "
                "within allow, or grading_allow=[] for none",
                sandbox_id=self.sandbox_id,
                details={"setting": "grading_allow"},
            )
        hosts = sorted({rule["host"] for rule in grading["allow"]})
        LOG.info(
            "prepare_execution(None): sandbox %s advances to its grading phase (grading_allow: %s)",
            self.sandbox_id,
            ", ".join(hosts) if hosts else "no egress",
        )
        await self.advance("grading")

    async def expose(self, port: int) -> str:
        """Refused: a sandbox publishes no inbound port. verifiers 0.4.0's default would name
        port ``port`` on this host's loopback (0.3.1's returned ``None``); a server in the
        sandbox is reached only from inside it (a colocated tool server)."""
        raise ChutesRequestError(
            "harness_unsupported",
            f"a sandbox publishes no inbound port (asked for {port}); colocate the server with "
            "the harness in the sandbox, or run it on this host",
            sandbox_id=self.sandbox_id,
        )

    # ------------------------------------------------------------------------- teardown


# ------------------------------------------------------------------ verifiers' selection

# verifiers' ``_runtime_cls`` is swapped only under this lock (re-entrant).
SELECTION_LOCK = threading.RLock()
_SELECTION = {"installed": False}
# True inside ``verifiers_provisioning()``: in the task that entered it and the tasks it starts.
_PROVISIONING: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "chutes_sandboxes_verifiers_provisioning", default=False
)


class UnscopedChutesRuntime:
    """What verifiers' selection names for a ``ChutesConfig`` outside
    ``verifiers_provisioning()``, once that has installed the selection. Not local
    (``runtime_is_local`` reads only that), and its constructor refuses before any sandbox
    exists: a ``Rollout`` that builds its own runtime only logs a failed teardown (0.4.0
    ``rollout.py:652-658``), so its reward would stand without the sandbox's terminal evidence."""

    is_local = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise ChutesRequestError(
            "harness_unsupported",
            "verifiers builds a ChutesRuntime from a ChutesConfig only inside "
            "chutes_sandboxes.runtime.verifiers_provisioning(), for a box it provisions and "
            "stops (Harbor's separate verifier); start a ChutesRuntime yourself and pass it to "
            "Rollout as runtime=",
        )


def _picking_chutes(runtime_cls: Callable[[Any], type]) -> Callable[[Any], type]:
    """verifiers' ``_runtime_cls`` with a ``ChutesConfig`` picking ``ChutesRuntime`` inside
    ``verifiers_provisioning()`` and ``UnscopedChutesRuntime`` outside it."""
    if getattr(runtime_cls, "picks_chutes", False):
        return runtime_cls

    def pick(config: Any) -> type:
        if isinstance(config, ChutesConfig):
            return ChutesRuntime if _PROVISIONING.get() else UnscopedChutesRuntime
        return runtime_cls(config)

    pick.picks_chutes = True  # type: ignore[attr-defined]
    return pick


@contextlib.contextmanager
def verifiers_provisioning() -> Iterator[None]:
    """Inside this block, and only in the task that entered it and the tasks it starts, never
    in other concurrent ones, verifiers' own selection (``make_runtime``,
    ``provision_runtime``, ``runtime_is_local``) builds a ``ChutesRuntime`` for a
    ``ChutesConfig``. Harbor's separate verifier box is provisioned that way
    (``IsolatedVerifierEnv.grade`` in 0.4.0), and ``provision_runtime`` stops it in its own
    ``finally``, so a failed terminal check reaches the grade: wrap ``HarborEnv.finalize``, not
    a whole run, since a ``Rollout`` that builds its own runtime only logs a failed teardown.

    The first use installs the selection process-wide: every other config keeps verifiers'
    choice, and outside the block a
    ``ChutesConfig`` is refused at construction (``UnscopedChutesRuntime``). Without it, 0.3.1
    picks its ``SubprocessRuntime`` (this host) for a ``ChutesConfig`` and 0.4.0 refuses the
    type."""
    import verifiers.v1.runtimes as vr

    with SELECTION_LOCK:
        _SELECTION["installed"] = True
        vr._runtime_cls = _picking_chutes(vr._runtime_cls)  # type: ignore[attr-defined]
    token = _PROVISIONING.set(True)
    try:
        yield
    finally:
        _PROVISIONING.reset(token)
