"""``ChutesRuntime`` for verifiers 0.3.1 and 0.4.0.

Direct use and verifiers' ``Rollout`` run on 0.3.1 and on 0.4.0, the current release, whose runtime
contract adds capped binary reads (``_read(path, max_bytes)``), per-rollout views
(``with_env``, ``with_user``), a host-loopback default for ``expose``, and a
``prepare_execution(None)`` before Harbor's shared-box grading (the grading phase
``grading_allow`` declares, or refused). Inside ``verifiers_provisioning()`` verifiers' own
provisioning (``provision_runtime``: Harbor's separate verifier box) builds one.
Nothing here carries a credential: the bearer comes from the process holder,
``CHUTES_SANDBOX_TOKEN`` or ``CHUTES_VMS_API_KEY``.

``ChutesConfig(tee=...)`` chooses a direct sandbox's TEE, which
the start and the terminal check hold it to (``tee_mismatch``); a background process's log is
read as sandboxd captured it once the API has stored its streams.

Client 0.4.0: ``ChutesConfig(boundary="shared_vm", trust_domain=<name>,
slot_class=...)`` puts a direct sandbox in a shared VM of that direct trust domain, which the start
joins (or creates) before the create; ``isolated`` stays the default. The view and, before the
sandbox's first use, its signed session must name that boundary (``boundary_mismatch``).
"""

from __future__ import annotations

import asyncio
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

from pydantic import Field, model_validator
from verifiers.v1.configs.runtime import NetworkPolicyConfig
from verifiers.v1.errors import SandboxError
from verifiers.v1.runtimes.base import BaseRuntimeInfo, ProgramResult, Runtime
from verifiers.v1.utils.aio import run_shielded

from chutes_sandboxes import errors as core
from chutes_sandboxes import plans
from chutes_sandboxes.archives import sandbox_path, write_archive
from chutes_sandboxes.catalog import CatalogUnsigned, served_sets, upstream_build_source
from chutes_sandboxes.client import (
    ANY_TEE,
    BOUNDARY_MISMATCH,
    BOUNDARY_REFUSED,
    DOMAIN_LIFETIME_SECONDS,
    ISOLATED,
    PROCESS_VIEW_READS,
    TEE_MISMATCH,
    TRANSCRIPT_UNAVAILABLE,
    ApiError,
    Boundary,
    CreateRecovery,
    SandboxClient,
    TransportFailure,
    boundary_refused,
    create_outcome_unknown,
    domain_refusal,
    landed_in_replacement,
    new_key,
    requested_boundary,
    tee_from_environ,
    view_boundary_problem,
    view_tee_problem,
)
from chutes_sandboxes.credentials import (
    HOLDER,
    SecretEnvRefused,
    active_bearer,
    refuse_secret_env,
)
from chutes_sandboxes.errors import REQUEST_SCOPED_CODES, UNSET, reclassify
from chutes_sandboxes.reference import InvalidReference
from chutes_sandboxes.reference import parse as parse_reference

LOG = logging.getLogger("chutes_sandboxes.runtime")
FINALIZE_POLL_SEC = 120  # the same constant as the Harbor barrier
START_BUDGET_SEC = 960  # the API waits up to 960 s for the TD start (SL-07)
# Create refusals that are request errors (no sandbox exists): ChutesRequestError.
_REQUEST_STATUSES = frozenset({400, 401, 403, 409, 413})
DEFAULT_LIFETIME = 7200  # SL-01 default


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
    cls = VF_CLASSES.get(type(err).__name__)
    if cls is None or isinstance(err, SandboxError):
        return err
    new = cls(
        err.error_code,
        err.message,
        sandbox_id=err.sandbox_id,
        request_id=err.request_id,
        details=err.details,
    )
    return new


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


class ChutesRuntime(Runtime):
    is_local = False

    def __init__(
        self, config: ChutesConfig, name: str | None = None, *, owns_domain: bool = False
    ) -> None:
        """``owns_domain``: the shared ``trust_domain`` is one the caller derives rather than one
        named by its user, so the start may close
        and replace it once its remaining life no longer covers this sandbox's
        (``join_trust_domain``'s ``replace``)."""
        super().__init__(name)
        self.config = config
        self._owns_domain = owns_domain
        self.info = ChutesRuntimeInfo(**config.model_dump())
        self.sandbox_id: str | None = None
        self._client: SandboxClient | None = None
        self._plan: dict | None = None
        self._revision = 0
        self._phase = "bootstrap"
        self._candidate_started: Any = False
        self._calls: list[dict[str, Any]] = []
        self._failure: core.ChutesSandboxError | None = None
        self._deleted = False
        self._checked = False
        self._setup_calls = 0
        self._started_at: float | None = None
        self._create_key: str | None = None
        self._create_body: dict | None = None
        self._listed_build_ref: str | None = None
        self._admitted_image: str | None = None
        # The shared-VM boundary asked for, with its domain's id once ``start`` has joined it,
        # and whether the signed session has passed its TEE and boundary check (before use).
        self._boundary: Boundary = config.boundary_request
        self._session_checked = False
        # Each background process's log path (as ``_path`` resolves it) and its process id;
        # ``None`` for a path read only from the file: more than one process logs to it, a start
        # gave no id, the API refused the process's view or a stream, or a stream was cut.
        self._background: dict[str, str | None] = {}
        # The background processes whose streams stayed unstored over one read's full poll: a
        # later read reads their view once, without waiting.
        self._unstored: set[str] = set()
        # True when a create's outcome stayed unknown after the same-key replay.
        self.create_unresolved = False

    # ------------------------------------------------------------------------- helpers

    @property
    def candidate_started(self) -> bool | None:
        """The last known agent-role flag: ``True``, ``False`` or ``None`` (unknown)."""
        return None if self._candidate_started is UNSET else self._candidate_started

    def call_log(self) -> list[dict[str, Any]]:
        """``(op, seq, sha256, bytes, argv or path)`` for each recorded operation."""
        return [dict(entry) for entry in self._calls]

    def _client_or_new(self) -> SandboxClient:
        if self._client is None:
            self._client = SandboxClient(
                self.config.api_url, ca_bundle=self.config.ca_bundle, holder=HOLDER
            )
        return self._client

    def _bearer(self) -> str | None:
        try:
            return active_bearer(HOLDER)
        except Exception:  # noqa: BLE001 - the client raises the real error on use
            return None

    def _guard(self, env: Mapping[str, str] | None) -> None:
        try:
            refuse_secret_env(env, bearer=self._bearer(), registered=HOLDER.registered_secrets())
        except SecretEnvRefused as exc:
            if self.sandbox_id is None:
                raise ChutesRequestError("secret_env_refused", str(exc)) from None
            failure = ChutesScoredFailure(
                "secret_env_refused", str(exc), sandbox_id=self.sandbox_id
            )
            self._failure = self._failure or failure
            raise failure from None

    def _fail(
        self, code: str, message: str, *, request_id: str | None = None, record: bool = True
    ) -> core.ChutesSandboxError:
        """Classify the failure: only the agent sandbox's known-false flag is a platform fault.
        ``record=False`` raises without making it the sandbox's failure (request-scoped)."""
        err = core.make_failure(
            code,
            message,
            agent_created=self.sandbox_id is not None,
            agent_candidate_started=self._candidate_started,
            sandbox_id=self.sandbox_id,
            request_id=request_id,
            classes=VF_CLASSES,
        )
        if record:
            self._failure = self._failure or err
        return err

    def _recorded(self) -> core.ChutesSandboxError:
        """The recorded failure, re-checked against the latest flag."""
        assert self._failure is not None
        self._failure = reclassify(
            self._failure, agent_candidate_started=self._candidate_started, classes=VF_CLASSES
        )
        return self._failure

    def _refuse_after_failure(self) -> None:
        """After a recorded lifecycle failure nothing more runs in the sandbox."""
        if self._failure is not None:
            raise self._recorded()

    def _role(self) -> str:
        return (self.config.run or {}).get("role", "agent")

    async def _refresh_flag(self) -> None:
        if self.sandbox_id is None:
            return
        # Unknown until this read settles it: a read cut short or unusable never leaves an
        # earlier false standing.
        self._candidate_started = UNSET
        try:
            view = await self._client_or_new().get_sandbox(self.sandbox_id)
            egress = view.get("egress") or {}
            self._candidate_started = (
                egress["candidate_started"] if ("candidate_started" in egress) else UNSET
            )
        except Exception:  # noqa: BLE001 - unreadable means fail-safe (scored)
            self._candidate_started = UNSET

    def _remaining(self) -> int:
        loop = asyncio.get_running_loop()
        elapsed = loop.time() - (self._started_at or loop.time())
        return max(1, int(self.config.lifetime_seconds - elapsed))

    def _require_sandbox(self) -> str:
        if self.sandbox_id is None or self._deleted:
            raise ChutesScoredFailure("sandbox_not_running", "the sandbox is not running")
        return self.sandbox_id

    async def _api_failure(self, exc: Exception) -> core.ChutesSandboxError:
        if isinstance(exc, ApiError):
            code, message, request_id = exc.error_code, exc.message, exc.request_id
        else:
            code, message, request_id = "transport_error", str(exc), None
        await self._refresh_flag()
        # Request-scoped refusals (a missing file, process or output) leave the sandbox usable:
        # raised, never recorded, so a caller that tolerates them keeps its sample.
        return self._fail(
            code, message, request_id=request_id, record=code not in REQUEST_SCOPED_CODES
        )

    # --------------------------------------------------------------------------- start

    def _create_body_for(self) -> dict[str, Any]:
        body: dict[str, Any] = {}
        build_ref = self.config.build_ref
        if isinstance(build_ref, dict):
            body["build_ref"] = dict(build_ref)
        elif build_ref is not None:
            body["build_ref"] = str(build_ref)
        elif self._listed_build_ref is not None:
            body["build_ref"] = self._listed_build_ref
        else:
            body["image"] = self._admitted_image or self.config.image
        # No workdir, direct or hosted: the TD starts in the image's WorkingDir or /, a workdir
        # the image lacks fails the start (public images often lack /app), and ``start``
        # makes it before anything runs.
        if self.env:
            body["env"] = dict(self.env)
        body["egress"] = self._plan
        body["lifetime_seconds"] = int(self.config.lifetime_seconds)
        if self.config.run is not None:
            body["run"] = dict(self.config.run)
        elif self.config.tee != ANY_TEE:
            body["tee"] = self.config.tee
        body.update(self._boundary.body_fields())  # none for isolated
        return body

    async def _join_domain(
        self, client: SandboxClient, *, closed: str | None = None, short: str | None = None
    ) -> None:
        """Before any create: the direct domain ``trust_domain`` names, joined
        as it stands or, when your account holds no open one of that name (none, or closing,
        closed or expired), created with the API's longest lifetime (``DOMAIN_LIFETIME_SECONDS``),
        so that it admits this sandbox's lifetime and the later ones' (``join_trust_domain``). A
        domain the caller derives (``owns_domain``) is also replaced once its remaining life no
        longer covers this sandbox's lifetime plus the margin. ``closed`` and ``short`` name the
        domain a create was just refused in (closed, or ending too soon). One whose TEE is not
        the one this config names is refused before any sandbox exists; a failed read or create
        is a pre-start fault, retryable."""
        if not self._boundary.shared:
            return
        name = str(self._boundary.trust_domain)
        tee = None if self.config.tee == ANY_TEE else self.config.tee
        owned = self._owns_domain
        try:
            domain = await client.join_trust_domain(
                name,
                tee=tee,
                lifetime_seconds=DOMAIN_LIFETIME_SECONDS,
                sandbox_lifetime_seconds=int(self.config.lifetime_seconds) if owned else None,
                replace=owned,
                closed=closed,
                short=short,
            )
        except (core.ChutesRequestError, core.ChutesScoredFailure) as exc:
            # A refusal, or a domain whose view names another container runtime than the one
            # asked for (a trust failure, never retried), as verifiers' own types.
            raise _vf(exc) from None
        except ApiError as exc:
            if exc.status in _REQUEST_STATUSES:
                raise ChutesRequestError(
                    exc.error_code, exc.message, request_id=exc.request_id, details=exc.details
                ) from None
            raise ChutesPlatformFault(
                exc.error_code, f"trust domain {name}: {exc.message}", request_id=exc.request_id
            ) from None
        except TransportFailure as exc:
            raise ChutesPlatformFault("transport_error", f"trust domain {name}: {exc}") from None
        if domain["state"] != "open":
            raise ChutesRequestError(
                "trust_domain_closed", f"trust domain {name} is {domain['state']}"
            )
        if tee is not None and domain["tee_type"] != tee:
            raise _vf(
                boundary_refused(
                    "tee_differs_from_domain",
                    f"trust domain {name} is in {domain['tee_type']}, and this config names {tee}",
                )
            )
        self._boundary = self._boundary.joined(domain)

    async def _resolve_image(self, client: SandboxClient) -> None:
        """Direct use, before any create. With no ``build_ref``: an ``image`` that equals
        (normalised as the API normalises it) the ``upstream_reference`` of a
        listed build in ``GET /v1/sets`` is sent as that build's record sha (two such builds
        with different shas: ``image_ambiguous``). Otherwise a tagless or tagged reference
        resolves only to a unique digest already admitted: the SL-18 imports in
        ``GET /v1/images`` whose source reference names its repository (and its tag, when it has
        one), sent as ``repository@digest``. No match is ``image_not_allowed`` and more than one
        digest ``image_ambiguous``; nothing is pulled or imported. A digest reference goes as
        given. A failed read, or a ``GET /v1/sets`` its catalog statement does not sign
        (``catalog_unsigned``), is a pre-start, retryable fault. A hosted runtime (``run`` set)
        is given its identity by the runner and looks nothing up."""
        self._listed_build_ref = None
        self._admitted_image = None
        if self.config.run is not None or self.config.build_ref is not None:
            return
        image = self.config.image
        try:
            doc = await served_sets(client)
        except (ApiError, TransportFailure) as exc:
            code = exc.error_code if isinstance(exc, ApiError) else "transport_error"
            raise ChutesPlatformFault(code, "GET /v1/sets failed before the create") from None
        except CatalogUnsigned as exc:
            raise ChutesPlatformFault(exc.error_code, exc.message) from None
        try:
            source = upstream_build_source(doc, image)
        except core.ChutesRequestError as exc:
            raise ChutesRequestError(exc.error_code, exc.message) from None
        if source is not None:
            self._listed_build_ref = source[1]
            return
        if "@" in image:
            return  # a digest reference: the API admits it or refuses it
        try:
            wanted = parse_reference(image)
        except InvalidReference:
            raise ChutesRequestError(
                "image_not_allowed", f"{image!r} is not an image reference"
            ) from None
        tagged = ":" in image.rsplit("/", 1)[-1]
        try:
            rows = (await client.images()).get("images") or []
        except (ApiError, TransportFailure) as exc:
            code = exc.error_code if isinstance(exc, ApiError) else "transport_error"
            raise ChutesPlatformFault(code, "GET /v1/images failed before the create") from None
        digests: dict[str, str] = {}
        for row in rows:
            try:
                named = parse_reference(str(row.get("source_reference")))
            except InvalidReference:
                continue
            if named.repository == wanted.repository and (not tagged or named.tag == wanted.tag):
                digest = str(row["manifest_digest"])
                digests.setdefault(digest, f"{row['repository']}@{digest}")
        if not digests:
            raise ChutesRequestError(
                "image_not_allowed",
                f"no admitted import names {image!r}; nothing is pulled or imported",
            )
        if len(digests) > 1:
            raise ChutesRequestError(
                "image_ambiguous",
                f"{image!r} names {len(digests)} admitted digests: {sorted(digests)}",
            )
        (self._admitted_image,) = digests.values()

    async def start(self) -> None:
        self._guard(self.env)
        self._plan = compile_plan(self.config)
        client = self._client_or_new()
        await self._resolve_image(client)
        await self._join_domain(client)
        self._create_body = self._create_body_for()
        self._create_key = new_key()
        try:
            view = await self._create(client)
        except asyncio.CancelledError:
            await run_shielded(self._orphan_cleanup())
            raise
        except ApiError as exc:
            if create_outcome_unknown(exc):
                # An attempt may have committed, whatever the last answer was.
                outcome = await run_shielded(self._orphan_cleanup())
                if outcome.view is None and outcome.resolved and exc.status in _REQUEST_STATUSES:
                    raise ChutesRequestError(
                        exc.error_code, exc.message, request_id=exc.request_id, details=exc.details
                    ) from None
                raise self._after_recovery(outcome, exc.error_code, exc.message) from None
            if exc.status in _REQUEST_STATUSES:
                raise ChutesRequestError(
                    exc.error_code, exc.message, request_id=exc.request_id, details=exc.details
                ) from None
            raise ChutesPlatformFault(
                exc.error_code, exc.message, request_id=exc.request_id
            ) from None
        except TransportFailure as exc:
            if not exc.sent:
                raise ChutesPlatformFault("transport_error", str(exc)) from None
            outcome = await run_shielded(self._orphan_cleanup())
            raise self._after_recovery(outcome, "transport_error", str(exc)) from None
        self.sandbox_id = view["id"]
        # The create's own view seeds the flag: a sandbox without a setup phase may already be
        # started (or unknown) before the running poll returns.
        self._candidate_started = (view.get("egress") or {}).get("candidate_started", UNSET)
        self._started_at = asyncio.get_running_loop().time()
        try:
            # A direct sandbox bound in another TEE than the one asked for is
            # closed before anything runs in it (``tee_mismatch``, pre-start by its create's flag).
            if self.config.run is None and (problem := view_tee_problem(self.config.tee, view)):
                raise self._fail(TEE_MISMATCH, problem)
            # So is one whose view names another boundary (``boundary_mismatch``).
            if self.config.run is None and (
                problem := view_boundary_problem(view, None, self._boundary)
            ):
                raise self._closed_before_use(BOUNDARY_MISMATCH, problem)
            view = await client.wait_running(self.sandbox_id, budget_seconds=START_BUDGET_SEC)
            egress = view.get("egress") or {}
            self._candidate_started = egress.get("candidate_started", UNSET)
            self._phase = egress.get("phase", self._phase)
            self._revision = int(egress.get("revision") or 0)
            if view.get("state") != "running":
                error = view.get("error") or {}
                raise self._fail(
                    error.get("error_code") or "start_timeout",
                    error.get("message") or f"sandbox state {view.get('state')}",
                )
            await self._check_before_use(client, view)
            # The workdir first, with no cwd (it may not exist yet); every later exec and
            # process runs in it as its cwd, and file paths are absolute.
            result = await client.exec(
                self.sandbox_id, ["mkdir", "-p", self.config.workdir], timeout_seconds=60
            )
            self._log_exec(["mkdir", "-p", self.config.workdir], result)
            if result.get("exit_code") != 0:
                raise self._fail("start_failed", "could not create the workdir")
        except asyncio.CancelledError:
            # The start was cut short: delete, then read the authoritative flag so a caller
            # deciding on a retry never sees a stale pre-start value.
            await run_shielded(self._delete_then_refresh())
            raise
        except core.ChutesSandboxError:
            await run_shielded(self._delete())
            raise
        except (ApiError, TransportFailure) as exc:
            failure = await self._api_failure(exc)
            await run_shielded(self._delete())
            raise failure from None

    async def _delete_then_refresh(self) -> None:
        await self._delete()
        await self._refresh_flag()

    def _deletes_deferred(self) -> bool:
        """Whether a hosted cancel leaves every DELETE to the runner child, which posts
        ``cancelled`` first. Never in direct use."""
        return False

    async def _orphan_cleanup(self) -> CreateRecovery:
        """Replay the same body and key, then DELETE whatever it names. The named
        sandbox's identity and final flag are kept. Under a hosted cancel the replay
        only names it: the runner child posts ``cancelled``, then deletes."""
        if self._create_body is None or self._create_key is None:
            return CreateRecovery(None, True, False)
        outcome = await self._client_or_new().recover_create(
            self._create_body,
            idempotency_key=self._create_key,
            # Asked after the replay: a cancel during it defers the DELETE too.
            delete=lambda: not self._deletes_deferred(),
        )
        if outcome.view is not None:
            self.sandbox_id = str(outcome.view["id"])
            self._deleted = outcome.deleted
            self._candidate_started = outcome.flag
        elif not outcome.resolved:
            self.create_unresolved = True
            self._candidate_started = UNSET
        return outcome

    def _after_recovery(
        self, outcome: CreateRecovery, code: str, message: str
    ) -> core.ChutesSandboxError:
        """Classify a create failure by what the replay established: a named sandbox
        by its final flag; a proven absence is pre-start; an unresolved outcome is scored."""
        if outcome.view is not None:
            if not outcome.deleted:
                self._failure = self._failure or ChutesScoredFailure(
                    "delete_failed", "the sandbox could not be deleted", sandbox_id=self.sandbox_id
                )
            return self._fail(code, message)
        if outcome.resolved:
            return ChutesPlatformFault(code, message)
        failure = ChutesScoredFailure(code, f"create outcome unresolved: {message}")
        self._failure = self._failure or failure
        return failure

    # ------------------------------------------------------------------------------ run

    def _log_exec(self, argv: list[str], result: dict[str, Any]) -> None:
        records = result.get("records") or {}
        self._calls.append(
            {
                "op": "exec",
                "seq": records.get("outcome_seq"),
                "sha256": result.get("stdout_sha256"),
                "bytes": result.get("stdout_bytes_total"),
                "argv": list(argv),
                "path": None,
                "exit_code": result.get("exit_code"),
                "stdout": result.get("stdout"),
            }
        )

    async def run(self, argv: list[str], env: dict[str, str]) -> ProgramResult:
        merged = self.process_env(env)
        self._guard(merged)
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        client = self._client_or_new()
        exec_id = new_key().replace("-", "")
        try:
            result = await client.exec(
                sandbox_id,
                list(argv),
                env=merged or None,
                cwd=self.config.workdir,
                timeout_seconds=self._remaining(),
                exec_id=exec_id,
            )
        except asyncio.CancelledError:
            await run_shielded(self._kill(exec_id))
            raise
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        self._log_exec(list(argv), result)
        if result.get("signal"):
            code = 128 + int(result["signal"])
        elif result.get("timed_out"):
            code = 124
        else:
            raw_code = result.get("exit_code")
            code = int(raw_code) if raw_code is not None else 1
        return ProgramResult(
            exit_code=code, stdout=result.get("stdout") or "", stderr=result.get("stderr") or ""
        )

    async def _kill(self, exec_id: str) -> None:
        with contextlib.suppress(Exception):
            await self._client_or_new().kill(self._require_sandbox(), exec_id)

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

    def _path(self, path: str) -> str:
        """A relative path resolves against the workdir, never against ``/``, and
        the result is sent in sandboxd's form (``archives.sandbox_path``): ``/app/data//x.txt/``
        as ``/app/data/x.txt``. A path that names the root, whose ``..`` climbs above it, or that
        sandboxd refuses is refused with ``invalid_request`` before any request and not recorded
        as the sandbox's failure: nothing was sent and the sandbox stays usable."""
        joined = path if path.startswith("/") else posixpath.join(self.config.workdir, path)
        try:
            return sandbox_path(joined)
        except core.ChutesRequestError as exc:
            raise self._fail(exc.error_code, exc.message, record=False) from None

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
        try:
            if max_bytes is not None:
                info = await client.stat(sandbox_id, path)
                if info.get("is_file") and int(info.get("size") or 0) > max_bytes:
                    raise self._over_cap(path, max_bytes)
            fetched = await client.get_file(sandbox_id, path)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        self._calls.append(
            {
                "op": "file_get",
                "seq": fetched.seq,
                "sha256": fetched.sha256,
                "bytes": len(fetched.data),
                "argv": None,
                "path": path,
            }
        )
        if max_bytes is not None and len(fetched.data) > max_bytes:
            raise self._over_cap(path, max_bytes)
        return fetched.data

    def _over_cap(self, path: str, max_bytes: int) -> core.ChutesSandboxError:
        return self._fail(
            "payload_too_large",
            f"read {path!r}: the file is larger than the read's limit of {max_bytes} B",
            record=False,
        )

    async def write(self, path: str, data: bytes) -> None:
        """``PUT /tar`` of ``write_archive``'s one-member body to the parent:
        the same ``podman cp -`` as sandboxd's ``file_put``, without the record padding that
        fails it for some sizes (``SandboxClient.put_file`` and Harbor's ``upload_file`` too)."""
        path = self._path(path)
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        try:
            directory, body = write_archive(path, data)
        except core.ChutesRequestError as exc:
            raise self._fail(exc.error_code, exc.message) from None
        # sandboxd answers 404 under a missing directory; verifiers' DockerRuntime runs
        # `mkdir -p` of the parent first. One recorded exec.
        await self.run(["mkdir", "-p", directory], {})
        try:
            result = await self._client_or_new().put_tar(sandbox_id, directory, body)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        records = result.get("records") or {}
        self._calls.append(
            {
                "op": "tar_put",
                "seq": records.get("outcome_seq"),
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "argv": None,
                "path": path,
                "archive_sha256": (result.get("archive") or {}).get("sha256"),
            }
        )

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

    async def _delete(self) -> None:
        if self.sandbox_id is None or self._deleted:
            return
        try:
            await self._client_or_new().delete_sandbox(self.sandbox_id)
            self._deleted = True
        except Exception as exc:  # noqa: BLE001 - recorded, raised by teardown
            LOG.debug("delete failed for %s: %s", self.sandbox_id, type(exc).__name__)
            self._failure = self._failure or ChutesScoredFailure(
                "delete_failed", "the sandbox could not be deleted", sandbox_id=self.sandbox_id
            )

    async def _terminal_check(self) -> None:
        """Poll <= 120 s for a terminal transcript; require complete, verified, bound; and
        for a direct sandbox the TEE and the shared-VM boundary asked for
        (``_session_failure``), unless they were checked before its first use."""
        client = self._client_or_new()
        assert self.sandbox_id is not None
        try:
            view = await client.wait_terminal(self.sandbox_id, budget_seconds=FINALIZE_POLL_SEC)
        except (ApiError, TransportFailure):
            view = {}
        transcript = view.get("transcript") or {}
        attestation = view.get("attestation") or {}
        egress = view.get("egress") or {}
        flag = egress.get("candidate_started", UNSET) if view else UNSET
        # The exposed tri-state flag follows the final view, readable or not.
        self._candidate_started = flag
        head = int(transcript.get("records") or 0) - 1
        bound = all(entry.get("seq") is not None and entry["seq"] <= head for entry in self._calls)
        detail: str | None = None
        if (
            transcript.get("state") == "complete"
            and attestation.get("state") == "verified"
            and bound
        ):
            failure = await self._session_failure(client, view)
            if failure is None:
                return
            code, detail = failure
        else:
            code = (
                "verdict_unbound"
                if transcript.get("state") == "complete" and attestation.get("state") != "verified"
                else "transcript_incomplete"
            )
        if flag is False:
            raise ChutesPlatformFault(
                code,
                detail or "terminal evidence missing before the start",
                sandbox_id=self.sandbox_id,
            )
        raise ChutesScoredFailure(
            code, detail or "terminal evidence check failed", sandbox_id=self.sandbox_id
        )

    async def _session_failure(
        self, client: SandboxClient, view: dict[str, Any]
    ) -> tuple[str, str] | None:
        """The TEE and boundary check where a verified attestation is read (before the
        sandbox's first use, and at the terminal check): a direct sandbox's view must name the
        TEE and the boundary asked for, and its signed session the view's (``tee_mismatch``,
        ``boundary_mismatch``; ``SandboxClient.session_problem``, one read). An attestation view
        that cannot be read leaves the verdict unbound. A sandbox that has passed the check is
        not read again. A hosted sandbox is held to its run's TEE and boundary by the run's own
        rules."""
        if self.config.run is not None or self._session_checked:
            return None
        assert self.sandbox_id is not None
        try:
            problem = await client.session_problem(
                self.sandbox_id, self.config.tee, view, self._boundary
            )
        except (ApiError, TransportFailure):
            return "verdict_unbound", "the attestation view could not be read for its TEE"
        if problem is None:
            self._session_checked = True
        return problem

    async def _check_before_use(self, client: SandboxClient, view: dict[str, Any]) -> None:
        """The TEE and boundary check, before anything runs in a direct sandbox: its
        signed session must name its view's TEE and the boundary asked for, from one read of the
        attestation view, which the terminal check then does not repeat. A mismatch closes the
        sandbox first. A shared sandbox whose attestation view cannot be read is closed too; an
        isolated one's, or one whose attestation is not verified yet, is left to the terminal
        check, which fails closed."""
        if self.config.run is not None:
            return
        shared = self._boundary.shared
        if not shared and (view.get("attestation") or {}).get("state") != "verified":
            return
        failure = await self._session_failure(client, view)
        if failure is None or (failure[0] == "verdict_unbound" and not shared):
            return
        raise self._closed_before_use(*failure)

    def _closed_before_use(self, code: str, message: str) -> core.ChutesSandboxError:
        """A mismatch found before the sandbox's first use (it is then deleted):
        ``boundary_mismatch`` is a pre-start ``ChutesPlatformFault`` whatever the flag says
        (nothing has run in it, and nothing a candidate does can cause it), and a
        container-runtime mismatch a ``ChutesScoredFailure`` (a trust failure, never retried;
        ``core.closed_before_use``); any other code is classified by the flag, as the
        view's TEE check is."""
        if code != BOUNDARY_MISMATCH:
            return self._fail(code, message)
        err = core.closed_before_use(message, sandbox_id=self.sandbox_id, classes=VF_CLASSES)
        self._failure = self._failure or err
        return err

    async def _create(self, client: SandboxClient) -> dict[str, Any]:
        """The create (the caller handles its failures), sent once more for its domain as
        ``_create_in_domain`` says. A direct shared create that landed in the domain that
        replaced the one joined (``landed_in_replacement``: another grader in another event
        loop or process, or the user of a named domain, closed it and opened a new one of that
        name after this join) is deleted before its first use; the runtime joins again and sends
        the create once more under a new key. A sandbox whose delete fails is returned, and the start closes it as
        ``boundary_mismatch``, as it does one that lands in a replacement again."""
        view = await self._create_in_domain(client)
        if self.config.run is not None or not landed_in_replacement(view, self._boundary):
            return view
        try:
            await run_shielded(client.delete_sandbox(str(view["id"])))
        except (ApiError, TransportFailure):
            return view
        LOG.debug("a shared create landed in a replaced trust domain; sent once more")
        await self._join_domain(client, closed=self._boundary.domain_id)
        assert self._create_body is not None
        self._create_key = new_key()
        return await client.create_sandbox(self._create_body, idempotency_key=self._create_key)

    async def _create_in_domain(self, client: SandboxClient) -> dict[str, Any]:
        """The create. A shared create the API refused because its domain takes no more
        sandboxes (409 ``trust_domain_closed``: closing, closed or expired; or, in a
        domain this runtime owns, ``boundary_refused`` because it ends too soon) joins again,
        which opens a new domain of that name, and is sent once more under a new key: the
        refusal came before any effect
        (``domain_refusal``)."""
        assert self._create_body is not None and self._create_key is not None
        try:
            return await client.create_sandbox(self._create_body, idempotency_key=self._create_key)
        except ApiError as exc:
            refusal = domain_refusal(exc) if self._boundary.shared else None
            if refusal is None or (refusal == "short" and not self._owns_domain):
                raise
        stale = self._boundary.domain_id
        await self._join_domain(
            client,
            closed=stale if refusal == "closed" else None,
            short=stale if refusal == "short" else None,
        )
        self._create_key = new_key()
        return await client.create_sandbox(self._create_body, idempotency_key=self._create_key)

    async def _teardown(self) -> None:
        if self.sandbox_id is None:
            if self._failure is not None:
                raise self._recorded()
            return
        if not self._deleted:
            await self._delete()
        if self._failure is not None:
            # Re-check a retained failure against the final flag before exposing it, so a
            # pre-start fault recorded before a later start is never raised as retryable.
            if isinstance(self._failure, core.ChutesPlatformFault):
                await self._refresh_flag()
            raise self._recorded()
        if not self._checked:
            self._checked = True
            await self._terminal_check()

    async def teardown(self) -> None:
        """Shielded: DELETE is always attempted, then a recorded failure is raised;
        otherwise the terminal-evidence check."""
        await run_shielded(self._teardown())

    def cleanup(self) -> None:
        """A synchronous DELETE that never raises (verifiers' atexit backstop)."""
        if self.sandbox_id is None or self._deleted:
            return
        sandbox_id = self.sandbox_id

        def _go() -> None:
            async def _delete() -> None:
                client = SandboxClient(
                    self.config.api_url,
                    ca_bundle=self.config.ca_bundle,
                    holder=HOLDER,
                    max_attempts=2,
                )
                try:
                    await client.delete_sandbox(sandbox_id)
                finally:
                    await client.aclose()

            with contextlib.suppress(Exception):
                asyncio.run(_delete())

        thread = threading.Thread(target=_go, daemon=True)
        thread.start()
        thread.join(timeout=60)
        self._deleted = True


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
