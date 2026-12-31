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
import logging
import os
import posixpath
import threading
from collections.abc import Callable, Iterator
from typing import Any, Literal, Self

try:
    from pydantic import Field, model_validator
    from verifiers.v1.configs.runtime import NetworkPolicyConfig
    from verifiers.v1.runtimes.base import BaseRuntimeInfo, ProgramResult, Runtime
except ImportError as exc:
    raise type(exc)(
        "chutes_sandboxes.runtime is the adapter for verifiers 0.4.0: "
        "python -m pip install verifiers==0.4.0. For verifiers 0.5 use chutes_sandboxes.verifiers. "
        "For a sandbox without verifiers, use chutes_sandboxes.Sandbox",
        name=exc.name,
        path=exc.path,
    ) from exc

from chutes_sandboxes import errors as core
from chutes_sandboxes import plans
from chutes_sandboxes.client import (
    BOUNDARY_REFUSED,
    ISOLATED,
    Boundary,
    requested_boundary,
    tee_from_environ,
)
from chutes_sandboxes.lifecycle import DEFAULT_LIFETIME
from chutes_sandboxes.rollout import (  # noqa: F401 - the unused ones are imported from here
    VF_CLASSES,
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesSandboxError,
    ChutesScoredFailure,
    RolloutSandbox,
    _vf,
    compile_plan,
)

LOG = logging.getLogger("chutes_sandboxes.runtime")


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


class ChutesRuntime(RolloutSandbox, Runtime):
    is_local = False
    config: ChutesConfig

    def __init__(
        self, config: ChutesConfig, name: str | None = None, *, owns_domain: bool = False
    ) -> None:
        """``owns_domain``: ``SandboxLifecycle``'s."""
        Runtime.__init__(self, name)
        RolloutSandbox.__init__(
            self, config, boundary=config.boundary_request, owns_domain=owns_domain
        )
        self.info = ChutesRuntimeInfo(**config.model_dump())
        self._setup_calls = 0

    # ------------------------------------------------------------------------- helpers

    def _role(self) -> str:
        return (self.config.run or {}).get("role", "agent")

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
        await self.start_background(argv, self.process_env(env), log)

    # ---------------------------------------------------------------------------- files

    async def _read(self, path: str, max_bytes: int | None = None) -> bytes:
        """verifiers 0.4.0's capped ``read`` passes ``max_bytes``; 0.3.1 never does."""
        return await self.read_file(path, max_bytes)

    # --------------------------------------------------------------------------- egress

    async def prepare_setup(self) -> None:
        self._setup_calls += 1
        if self._setup_calls > 1:
            raise ChutesScoredFailure(
                "harness_unsupported", "prepare_setup may run once (single-use sandbox)"
            )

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
