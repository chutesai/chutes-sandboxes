"""Outcome error types (SL-06 rule 1).

``ChutesPlatformFault`` is the only retryable type. It is raised only when the agent-role
sandbox's ``egress.candidate_started`` is known ``False`` (or no agent-role sandbox was
created). A grader's flag never counts. Everything else during or after the agent sandbox's
life is ``ChutesScoredFailure``, including an unknown (``None``) or unreadable flag.
``ChutesRequestError`` covers refusals before any sandbox exists.

Messages never carry secret values: callers name variables, never values.
"""

from __future__ import annotations

from typing import Any

# Local refusal codes plus the ones the adapters add.
LOCAL_REQUEST_CODES = frozenset(
    {
        "task_unsupported",
        "harbor_policy_unsupported",
        "egress_not_narrowed",
        "secret_env_refused",
        "harness_unsupported",
        "host_route_refused",
        "egress_policy_invalid",
        "image_build_required",
        "image_ambiguous",
        "model_budget_unavailable",
        # Client 0.4.0: an unsafe or meaningless boundary, refused before
        # any request with the API's code; ``details.reason`` names the rule.
        "boundary_refused",
        # A direct Harbor trial whose agent would call a Chutes
        # TEE model around the local E2EE gateway, and ``ChutesE2EEPlugin`` without its key file
        # or the e2ee extra (``harbor_e2ee``).
        "model_e2ee_required",
        "model_e2ee_key_required",
        "model_e2ee_extra_missing",
    }
)
# The reasons the client and the adapters give ``boundary_refused`` themselves, before any
# request: the API's boundary rules for a create, and the adapters' own rules.
# ``boundary_mismatch`` (the sandbox's view or signed session names another boundary) is a fault
# after the create, as ``tee_mismatch`` is, never a refusal.
LOCAL_BOUNDARY_REASONS = frozenset(
    {
        "trust_domain_required",
        "trust_domain_without_shared",
        "tee_differs_from_domain",
        "set_by_run",
        # Harbor: share=job for a trial whose agent is not oracle, and a model agent in a shared
        # VM without agent_grader=opt_in.
        "share_job_needs_oracle",
        "agent_grader_needs_opt_in",
    }
)

# The API's closed refusal of an OpenShell variant run naming a task the variant cannot run: a set
# outside the variant's scope, or a task whose signed entry has no ``openshell_image``. 400
# ``invalid_request``, ``details`` ``{field: "tasks", reason: VARIANT_NOT_AVAILABLE, task_id}``,
# with ``VARIANT_NOT_AVAILABLE_MESSAGE``; nothing is created. It is not ``variant_not_offered``
# (``details.field`` ``tee``: the stack does not offer the variant on the TEE asked for).
VARIANT_NOT_AVAILABLE = "variant_not_available"
VARIANT_NOT_AVAILABLE_MESSAGE = "The OpenShell variant is not available for this set"


def is_variant_not_available(error_code: Any, details: Any) -> bool:
    """Whether an API refusal is the variant's closed refusal above (its code, field and reason)."""
    return (
        error_code == "invalid_request"
        and isinstance(details, dict)
        and details.get("field") == "tasks"
        and details.get("reason") == VARIANT_NOT_AVAILABLE
    )


# The API's closed refusal of a request that would bill Chutes models to the account from a caller
# the site says may not (a vms API key minted without Chutes models): 403 ``forbidden``, ``details``
# ``{field, reason: CHUTES_BILLING_NOT_GRANTED}`` with ``CHUTES_BILLING_NOT_GRANTED_MESSAGE``;
# nothing is created or stored. ``field`` is ``model_credential`` for a run, batch or batch estimate
# carrying ``model_credential``, the resume of a billed batch and a billed batch's model key, and
# ``credential`` for the Chutes credential PUT (``CHUTES_BILLING_FIELDS``). Beside it, the site's own
# ``key_chutes_models_not_allowed`` refuses the same key on the creates the site sees.
CHUTES_BILLING_NOT_GRANTED = "chutes_billing_not_granted"
CHUTES_BILLING_NOT_GRANTED_MESSAGE = "This caller may not bill Chutes models to the account"
CHUTES_BILLING_FIELDS = ("model_credential", "credential")


def is_chutes_billing_not_granted(error_code: Any, details: Any) -> bool:
    """Whether an API refusal is the Chutes-billing refusal above (its code, field and reason)."""
    return (
        error_code == "forbidden"
        and isinstance(details, dict)
        and details.get("field") in CHUTES_BILLING_FIELDS
        and details.get("reason") == CHUTES_BILLING_NOT_GRANTED
    )


# The API's refusal of a run, a batch or an estimate naming ``agent_mode`` outside its scope
# (installed-CLI root mode): 422 ``agent_mode_scope``, not retryable, ``details {field, reason}``
# with the message of its reason; nothing is created. A batch names ``run.<field>``, and
# ``selection`` for its set (``AGENT_MODE_SCOPE_BATCH_FIELDS``).
AGENT_MODE_SCOPE = "agent_mode_scope"
AGENT_MODE_SCOPE_STATUS = 422
# reason -> (field, message), the sandbox API's rows.
AGENT_MODE_SCOPE_REASONS: dict[str, tuple[str, str]] = {
    "variant_not_standard": (
        "sandbox_variant",
        "Installed-CLI root mode is a standard run: it takes no sandbox variant",
    ),
    "harness_not_harbor": ("set_id", "Installed-CLI root mode runs Harbor sets only"),
    "agent_not_root_mode": ("agent", "Installed-CLI root mode runs the claude-code agent only"),
    "model_run_only": ("model", "Installed-CLI root mode is for a model run"),
    "model_not_tee": (
        "model",
        "Installed-CLI root mode calls Chutes TEE models only "
        "(or an OpenRouter model with your OpenRouter key)",
    ),
    "boundary_not_isolated": ("boundary", "Installed-CLI root mode runs in isolated VMs only"),
    "tee_not_relay": ("tee", "Installed-CLI root mode runs on TDX only (tee tdx or any)"),
    "card_mode_required": ("card_mode", "Installed-CLI root mode needs card_mode true"),
    "spec_v6_only": (
        "agent_mode",
        "Installed-CLI root mode is offered only while this stack signs run spec v6",
    ),
    "relay_plan_refused": (
        "egress",
        "The run's agent network cannot take the model relay that installed-CLI root mode needs",
    ),
    "task_no_cli_image": (
        "set_id",
        "Installed-CLI root mode needs each task's image that holds the agent CLI",
    ),
    "grading_not_relay": (
        "set_id",
        "Installed-CLI root mode runs sets graded in the trial's own grader VM "
        "(shared or patch transfer) only",
    ),
}
# A batch's fields: ``run.<field>``, its set's ``selection``.
AGENT_MODE_SCOPE_BATCH_FIELDS = {"set_id": "selection"}
# The API's refusals of a sandbox create (the runner's), 400 ``invalid_request`` with
# ``details.reason``: ``agent_mode`` on a create that is not a root-mode run's agent sandbox, a
# root-mode run's agent create without it, or with an ``egress`` other than its run spec's agent
# plan (``egress`` is the spec's ``egress.plans.agent``, byte-equal; the sandbox's plan is then that
# plan with the relay).
AGENT_MODE_CREATE_REASONS = ("agent_mode_not_allowed", "agent_mode_required", "agent_plan_mismatch")


def agent_mode_scope_field(reason: str, *, batch: bool = False) -> str | None:
    """The ``details.field`` the API names for an ``agent_mode_scope`` ``reason`` (a run's, or with
    ``batch`` a batch's or an estimate's), or None for a reason it does not give."""
    row = AGENT_MODE_SCOPE_REASONS.get(reason)
    if row is None:
        return None
    field = row[0]
    if not batch:
        return field
    return AGENT_MODE_SCOPE_BATCH_FIELDS.get(field, f"run.{field}")


def agent_mode_scope_message(details: Any) -> str | None:
    """The message of an ``agent_mode_scope`` refusal's ``details`` (its ``reason``'s), or None."""
    reason = details.get("reason") if isinstance(details, dict) else None
    row = AGENT_MODE_SCOPE_REASONS.get(reason) if isinstance(reason, str) else None
    return row[1] if row is not None else None


def is_agent_mode_scope(error_code: Any, details: Any = None) -> bool:
    """Whether an API refusal is the root-mode scope refusal above: its code and, when
    ``details`` is given, one of its reasons."""
    if error_code != AGENT_MODE_SCOPE:
        return False
    if details is None:
        return True
    return isinstance(details, dict) and details.get("reason") in AGENT_MODE_SCOPE_REASONS


class ChutesSandboxError(Exception):
    """Base class: ``{error_code, message, sandbox_id, request_id, retryable}``."""

    default_retryable = False

    def __init__(
        self,
        error_code: str,
        message: str = "",
        *,
        sandbox_id: str | None = None,
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"{error_code}: {message}" if message else error_code)
        self.error_code = error_code
        self.message = message
        self.sandbox_id = sandbox_id
        self.request_id = request_id
        self.details = dict(details or {})

    @property
    def retryable(self) -> bool:
        return self.default_retryable

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(error_code={self.error_code!r}, message={self.message!r}, "
            f"sandbox_id={self.sandbox_id!r})"
        )


class ChutesPlatformFault(ChutesSandboxError):
    """Pre-start platform failure: the agent-role sandbox never started the candidate."""

    default_retryable = True


class ChutesScoredFailure(ChutesSandboxError):
    """A failure during or after the agent sandbox's life, and a container-runtime mismatch
    (``RuntimeMismatch``) wherever it is found. Never retried."""


class ChutesRequestError(ChutesSandboxError):
    """A refusal before any sandbox exists (invalid plan, unsupported task, secret env, auth)."""


UNSET: Any = object()


def failure_class(
    *, agent_created: bool, agent_candidate_started: bool | None | Any = UNSET
) -> type[ChutesSandboxError]:
    """Return the failure type for a failure in a sandbox lifecycle (SL-06 rule 1).

    ``agent_candidate_started`` is the agent-role sandbox's tri-state flag. ``UNSET`` (or any
    value that is not exactly ``True``/``False``/``None``) is treated as unreadable, which is
    fail-safe: it gives ``ChutesScoredFailure``. The grader's state is deliberately not an input.
    """
    if not agent_created:
        return ChutesPlatformFault
    if agent_candidate_started is False:
        return ChutesPlatformFault
    return ChutesScoredFailure


def make_failure(
    error_code: str,
    message: str = "",
    *,
    agent_created: bool,
    agent_candidate_started: bool | None | Any = UNSET,
    sandbox_id: str | None = None,
    request_id: str | None = None,
    classes: dict[str, type[ChutesSandboxError]] | None = None,
) -> ChutesSandboxError:
    """Build the outcome exception for a failure, using ``classes`` (by base-class name) when
    given, so the verifiers-flavoured subclasses (``runtime.py``) are raised there."""
    cls = failure_class(
        agent_created=agent_created, agent_candidate_started=agent_candidate_started
    )
    if classes is not None:
        cls = classes.get(cls.__name__, cls)
    return cls(error_code, message, sandbox_id=sandbox_id, request_id=request_id)


def retyped(
    err: ChutesSandboxError, classes: dict[str, type[ChutesSandboxError]]
) -> ChutesSandboxError:
    """``err`` as ``classes``' type of its name (the verifiers-flavoured subclasses); ``err``
    itself when it is one already or has no type there."""
    cls = classes.get(type(err).__name__)
    if cls is None or isinstance(err, cls):
        return err
    return cls(
        err.error_code,
        err.message,
        sandbox_id=err.sandbox_id,
        request_id=err.request_id,
        details=err.details,
    )


# A sandbox whose view or signed session names another boundary than the
# one asked for is closed before its first use, and that is a pre-start ``ChutesPlatformFault``
# whatever the agent's flag says: nothing has run in the sandbox, and nothing a candidate does can
# cause it. ``details.closed_before_use`` marks it so ``reclassify`` keeps it so. A mismatch of the
# container runtime is a trust failure instead (``RuntimeMismatch``): ``ChutesScoredFailure``.
BOUNDARY_MISMATCH = "boundary_mismatch"
CLOSED_BEFORE_USE = "closed_before_use"
CONTAINER_RUNTIME_FIELD = {"field": "container_runtime"}


class RuntimeMismatch(str):
    """Why a sandbox's view or signed session, or a trust domain's view, names another container
    runtime than the one asked for (client 0.5.0). A trust failure, not a placement one:
    the service ran,
    or says it runs, the containers under another runtime than the domain's, so its
    ``boundary_mismatch`` is a ``ChutesScoredFailure``, never retried, whatever the agent's flag
    says. A plain ``str`` to every other reader."""


def runtime_mismatch(
    message: str,
    *,
    sandbox_id: str | None = None,
    classes: dict[str, type[ChutesSandboxError]] | None = None,
    details: dict[str, Any] | None = None,
) -> ChutesSandboxError:
    """The ``boundary_mismatch`` of a container-runtime mismatch: ``ChutesScoredFailure``."""
    cls: type[ChutesSandboxError] = ChutesScoredFailure
    if classes is not None:
        cls = classes.get(cls.__name__, cls)
    return cls(
        BOUNDARY_MISMATCH,
        str(message),
        sandbox_id=sandbox_id,
        details={**(details or {}), **CONTAINER_RUNTIME_FIELD},
    )


def closed_before_use(
    message: str,
    *,
    sandbox_id: str | None = None,
    classes: dict[str, type[ChutesSandboxError]] | None = None,
) -> ChutesSandboxError:
    """The ``boundary_mismatch`` of a sandbox closed before its first use: a pre-start fault,
    except a container-runtime mismatch (``RuntimeMismatch``), which is never retried."""
    if isinstance(message, RuntimeMismatch):
        return runtime_mismatch(
            message, sandbox_id=sandbox_id, classes=classes, details={CLOSED_BEFORE_USE: True}
        )
    cls: type[ChutesSandboxError] = ChutesPlatformFault
    if classes is not None:
        cls = classes.get(cls.__name__, cls)
    return cls(BOUNDARY_MISMATCH, message, sandbox_id=sandbox_id, details={CLOSED_BEFORE_USE: True})


# SL-02 codes that refuse one request and leave the sandbox usable. A harness may tolerate them
# (Harbor's best-effort artifact download, a taskset probing for a file), so the adapters raise
# them without recording them as the sandbox's failure.
REQUEST_SCOPED_CODES = frozenset({"file_not_found", "process_not_found", "output_not_found"})


def reclassify(
    err: ChutesSandboxError,
    *,
    agent_candidate_started: bool | None | Any,
    classes: dict[str, type[ChutesSandboxError]] | None = None,
) -> ChutesSandboxError:
    """A retained failure is re-checked against the agent's latest flag before it is exposed:
    a ``ChutesPlatformFault`` recorded before the start becomes ``ChutesScoredFailure`` once the
    flag is no longer known ``False``. The other direction never happens. A
    ``boundary_mismatch`` closed before the sandbox's first use (``closed_before_use``) stays a
    pre-start fault."""
    if not isinstance(err, ChutesPlatformFault) or agent_candidate_started is False:
        return err
    if err.error_code == BOUNDARY_MISMATCH and err.details.get(CLOSED_BEFORE_USE) is True:
        return err
    cls: type[ChutesSandboxError] = ChutesScoredFailure
    if classes is not None:
        cls = classes.get(cls.__name__, cls)
    return cls(
        err.error_code,
        err.message,
        sandbox_id=err.sandbox_id,
        request_id=err.request_id,
        details=err.details,
    )
