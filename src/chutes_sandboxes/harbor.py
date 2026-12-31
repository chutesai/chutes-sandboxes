"""``ChutesEnvironment``, ``PatchTransferVerifier`` and ``ChutesEvidencePlugin`` for Harbor
(``TESTED_HARBOR``).

Load with ``-e chutes_sandboxes.harbor:ChutesEnvironment``. Single-step tasks with a shared
verifier, and single- or multi-step tasks with a separate verifier (a multi-step task's reward is
its last step's, ``multi_step_reward_strategy = "final"``): Harbor's separate verifier
environment is a fresh grader sandbox that receives only what Harbor hands it (the artifacts it
sanitized and, unless the verifier image holds them, the tests), and the tests never enter the
agent sandbox. Every exec runs as ``["bash", "-c", command]`` in its compiled egress phase.
Downloads extract only through ``archives.safe_extract``. The verifier-directory download binds
the reward file to its ``file_get`` record and runs the finalization barrier
before Harbor parses the reward. Every path a file, stat or archive request names is sent in
sandboxd's own form (``archives.sandbox_path``: an artifact Harbor declares as ``/app/evalbench/``
is sent as ``/app/evalbench``). The bearer comes from the client's credential sources, never
``--ek``.

``--ek tee=tdx|sev-snp|any`` (else ``CHUTES_SANDBOX_TEE``, else ``any``) chooses the TEE of the
sandboxes an environment creates in direct use. A sandbox bound in another TEE
is closed before anything runs in it, and so is one whose signed session names another TEE than
its view (``tee_mismatch``). The session is read before the first use when the attestation reads
``verified`` at the start. Else the sandbox is used and the barrier makes the check, which fails
without a verified attestation. Hosted sandboxes bind their run's TEE.

The trust boundary (client 0.4.0): every sandbox is an isolated VM unless
``--ek boundary=shared_vm``. Then ``share=trial`` (the default) puts a trial's agent sandbox and
its separate verifier's in the trial's own trust domain, ``harbor-<sha256(job_id || "\\0" ||
trial_name || "\\0" || trial_id)[:16]>`` (``trial_id``: Harbor's id of this attempt, so a retry
never joins an earlier attempt's VM), closed at the trial's end, and ``share=job`` every trial of
the job in ``harbor-<sha256(job_id)[:16]>``; ``trust_domain=<name>`` names the domain instead,
and ``slot_class=small|medium|large`` the slot. Every domain the environment creates asks for the
API's longest lifetime; one that has closed or expired is replaced by a new domain of its name,
and a job's domain also once its remaining life no longer covers a sandbox's. Before any
create the environment reads the trial's own agent from Harbor's ``config.json`` with Harbor's
model (an absent agent is the oracle): ``share=job`` and a named domain are for the ``oracle``
agent only (``share_job_needs_oracle``), any other agent shares its trial's VM only with
``agent_grader=opt_in`` (``agent_grader_needs_opt_in``), and a config that cannot be read counts
as another agent. A sandbox whose view names another boundary than the one asked for, isolated or
shared, is closed before it is used (``boundary_mismatch``, a pre-start fault), and so is one whose
signed session does, where that is read before the first use: a shared sandbox's always is, an
isolated one's as said for its TEE.
``ChutesEvidencePlugin`` records each trial's boundaries, the agent it checked, its grading
placement and ``leaderboard_eligible``.

Chutes TEE models (``chutes_sandboxes.harbor_e2ee``): before any
request, the agent environment of a direct trial reads its agent's model route from the trial's
``config.json`` and refuses (``model_e2ee_required``) a trial whose agent would call a Chutes TEE
model around the local E2EE gateway, an installed agent's included, unless
``CHUTES_SANDBOX_MODEL_E2EE=off`` is set (then it is recorded "not attested").
``ChutesE2EEPlugin`` starts the gateway and points each such trial at it; ``ChutesEvidencePlugin``
records each trial's model route and copies the gateway's record into the trial's artifacts.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import copy
import hashlib
import inspect
import json
import logging
import os
import posixpath
import shlex
import tempfile
import weakref
from collections.abc import Callable
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath
from typing import Any

import harbor
from harbor.environments.base import BaseEnvironment, ExecResult
from harbor.environments.capabilities import EnvironmentCapabilities
from harbor.models.job.plugin import BaseJobPlugin
from harbor.models.task.config import NetworkPolicy
from harbor.models.verifier.result import VerifierResult
from harbor.utils.path_filter import filter_paths_by_patterns
from harbor.verifier.base import BaseVerifier

from chutes_sandboxes import harbor_e2ee, hints, plans
from chutes_sandboxes.archives import (
    UPLOAD_BODY_MAX_BYTES,
    ArchiveRefused,
    forward_problem,
    has_members,
    make_tar_gz,
    member_sizes,
    safe_extract,
    sandbox_path,
    tar_parts,
    upload_caps_problem,
    write_archive,
)
from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.catalog import CatalogUnsigned, listed_task_source, served_sets
from chutes_sandboxes.client import (
    AGENT_MODES,
    ANY_TEE,
    BOUNDARY_MISMATCH,
    BOUNDARY_MODES,
    DOMAIN_LIFETIME_SECONDS,
    GRADING_PLACEMENTS,
    ISOLATED,
    ISOLATED_BOUNDARY,
    NOT_FOR_LEADERBOARD,
    SHARED_VM,
    SLOT_CLASSES,
    TEE_MISMATCH,
    ApiError,
    Boundary,
    CreateRecovery,
    SandboxClient,
    TransportFailure,
    boundary_label,
    boundary_refused,
    create_outcome_unknown,
    domain_refusal,
    landed_in_replacement,
    new_key,
    requested_tee,
    trust_domain_name,
    view_boundary_problem,
    view_tee_problem,
)
from chutes_sandboxes.credentials import (
    HOLDER,
    SecretEnvRefused,
    refuse_secret_env,
    refuse_secret_templates,
)
from chutes_sandboxes.credentials import capacity_wait_seconds as capacity_wait_value
from chutes_sandboxes.errors import (
    REQUEST_SCOPED_CODES,
    UNSET,
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesSandboxError,
    ChutesScoredFailure,
    RuntimeMismatch,
    closed_before_use,
    make_failure,
    reclassify,
)
from chutes_sandboxes.first_use import usable_image
from chutes_sandboxes.harbor_e2ee import ChutesE2EEPlugin as ChutesE2EEPlugin
from chutes_sandboxes.harbor_install import InstallStep
from chutes_sandboxes.lifecycle import shielded
from chutes_sandboxes.rewards import REWARD_NAMES

LOG = logging.getLogger("chutes_sandboxes.harbor")
# The first and the last tested release: envs/harbor, which the hosted runner installs, and
# envs/harbor-current.
TESTED_HARBOR = ("0.25.0", "0.32.0")
# Separate verifiers and multi-step tasks need the Harbor that sanitizes the artifacts it hands
# a verifier (0.25.0, ``hb:trial/artifact_handler.py`` ``upload_artifacts``).
SEPARATE_MIN_HARBOR = (0, 25)
FINALIZE_POLL_SEC = 120  # the barrier's poll budget
START_BUDGET_SEC = 960
# Hosted cancellation (post `cancelled`, then delete, then exit). The runner sets its cancel
# event here for the trial; once the event is set, Harbor's own cleanup stops the work but every
# DELETE is left to the runner child, which posts first. Unset in direct use.
DEFER_DELETE: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "chutes_sandboxes_defer_delete", default=None
)


def deletes_deferred() -> bool:
    event = DEFER_DELETE.get()
    return event is not None and event.is_set()


DEFAULT_LIFETIME = 7200
VERIFIER_DIR = "/logs/verifier"
TESTS_DIR = "/tests"
MAX_DOWNLOAD_FILE = 1024**3
VERIFIER_IMAGE_REQUIRED = (
    "this task's verifier has an image of its own (tests/Dockerfile), which a sandbox does not "
    f"build. Build it, upload it with {hints.IMAGES} upload, and name it with "
    "--ek verifier_image=<reference>"
)
# What ``ChutesEnvironment.last_exec`` keeps of an exec's answer (the API's operations.py): the
# stdout's digest and size over all its bytes, and whether it was cut (stored cap, output limit).
EXEC_OUTPUT_KEYS = (
    "stdout_sha256",
    "stdout_bytes_total",
    "stdout_truncated",
    "output_limit_exceeded",
    "exit_code",
)
# The arguments of the installed Harbor's own constructor, and the one it takes without effect.
_HARBOR_KWARGS = frozenset(inspect.signature(BaseEnvironment.__init__).parameters) - {
    "args",
    "kwargs",
} | {"suppress_override_warnings"}
# Harbor's trial gives these itself, so an ``--ek`` of the name would be lost.
_TRIAL_KWARGS = frozenset({"auto_mounts", "mounts", "network_policy", "phase_network_policies"})
_CREDENTIAL_KWARGS = ("token", "password", "secret", "api_key", "apikey", "bearer")
# The agent environment's shapes: the agent sandbox also runs a shared verifier, or the trial's
# verification runs elsewhere (a separate verifier, or none).
SHARED, AGENT_ONLY = "shared", "agent_only"
# Harbor 0.25 builds a separate verifier's environment with the trial's own ``TrialPaths``
# object, after the trial's agent environment (``hb:trial/trial.py`` ``_separate_verifier_env``):
# a later environment built with the same object is that trial's separate verifier.
_TRIAL_AGENTS: weakref.WeakValueDictionary[int, ChutesEnvironment] = weakref.WeakValueDictionary()
# ChutesEvidencePlugin: each trial's environments by Harbor's trial id (their ``context_id``),
# kept only while a plugin is attached.
EVIDENCE_FILE = "chutes-evidence.json"
# v2 (client 0.4.0): each sandbox's boundary, and the trial's checked agent,
# grading placement and ``leaderboard_eligible``. v3: the trial's model
# route (``model``: its agent, model, endpoint, whether its calls went through the E2EE gateway,
# its label and the opt-out), and with the gateway the copy of its record in ``artifacts/``
# (``MODEL_ATTESTATION_FILE``).
EVIDENCE_SCHEMA = "chutes.sandbox-harbor-trial-evidence.v3"
MODEL_ATTESTATION_FILE = "chutes-model-attestation.jsonl"
NOT_GRADED = "not_graded"  # the grading placement of a trial without a grader
# The ``--ek`` settings of the boundary, the ``share`` scopes and the oracle
# agent's Harbor name. Every domain the environment creates asks for the API's longest lifetime
# (``DOMAIN_LIFETIME_SECONDS``): a domain refuses a sandbox whose lifetime runs past its own.
BOUNDARY_KWARGS = ("boundary", "share", "slot_class", "agent_grader", "trust_domain")
SHARES = ("trial", "job")
ORACLE = "oracle"
_EVIDENCE: dict[str, list[ChutesEnvironment]] = {}
_EVIDENCE_PLUGINS = 0
# A hosted separate verifier (``separate_verifier``, run spec v5; the shared module's J16): the
# command of the one recorded exec the agent sandbox runs when Harbor starts collecting the
# artifacts, after the agent's last exec and its ``verifier.collect`` hooks, so that the artifact
# downloads are exactly the agent sandbox's downloads after its last exec.
COLLECTION_MARK = "true"
# The detail code a refused artifact transfer fails the trial with (trial result v2's API code
# for a failed artifact binding).
ARTIFACTS_UNBOUND = "artifacts_unbound"


def _policy_sha(policy: NetworkPolicy) -> str:
    return canonical_sha256(json.loads(policy.model_dump_json()))


def _harbor_version() -> str:
    return getattr(harbor, "__version__", "unknown")


def _at_least(version: str, minimum: tuple[int, int]) -> bool:
    try:
        return tuple(int(part) for part in version.split(".")[:2]) >= minimum
    except ValueError:
        return False


def _refuse_compose(directory: Path) -> None:
    if any((directory / f"docker-compose.{end}").exists() for end in ("yaml", "yml")):
        raise ChutesRequestError("task_unsupported", "compose tasks are refused")


def _under_tests(path: str) -> bool:
    return PurePosixPath(posixpath.normpath("/" + str(path).lstrip("/"))).is_relative_to(TESTS_DIR)


class ChutesEnvironment(BaseEnvironment):
    """A Harbor environment backed by one single-use attested CPU sandbox.

    The first environment of a trial is its agent environment. A later one built with the same
    ``trial_paths`` is a separate verifier's (Harbor 0.25): a new grader sandbox with its own
    image and egress plan, whose barrier also covers the agent sandbox."""

    # The verifier's per-test report files read after the reward file (``_read_test_reports``):
    # none here; the hosted runner's environment names them (chutes_sandboxes_runner.harbor_run).
    test_reports: tuple[str, ...] = ()
    test_report_max_bytes: int = 0

    def __init__(
        self,
        environment_dir: Path,
        environment_name: str,
        session_id: str,
        trial_paths: Any,
        task_env_config: Any,
        logger: logging.Logger | None = None,
        *args: Any,
        api_url: str | None = None,
        ca_bundle: str | None = None,
        run: dict[str, str] | None = None,
        egress_plan: dict[str, Any] | None = None,
        build_ref: dict[str, str] | str | None = None,
        image: str | None = None,
        catalog_set: str | None = None,
        verifier_build_ref: dict[str, str] | str | None = None,
        verifier_image: str | None = None,
        verifier_egress_plan: dict[str, Any] | None = None,
        verifier_lifetime_seconds: int | None = None,
        lifetime_seconds: int | None = None,
        grading_exec_timeout_sec: float | None = None,
        egress_allow: list[str] | str | None = None,
        attach_sandbox_id: str | None = None,
        barrier_also: list[str] | None = None,
        capacity_wait_seconds: float | str | None = None,
        patch_baseline: bool = False,
        tee: str | None = None,
        boundary: str | None = None,
        share: str | None = None,
        slot_class: str | None = None,
        agent_grader: str | None = None,
        trust_domain: str | None = None,
        openshell_variant: dict[str, Any] | None = None,
        agent_mode: str | None = None,
        verifier_exit_required: bool = False,
        **kwargs: Any,
    ) -> None:
        for name in kwargs:
            if any(marker in name.lower() for marker in _CREDENTIAL_KWARGS):
                raise ChutesRequestError(
                    "secret_env_refused", f"credentials are never --ek kwargs ({name})"
                )
        if unknown := sorted(kwargs.keys() - _HARBOR_KWARGS):
            raise ChutesRequestError(
                "invalid_request", f"unknown --ek for ChutesEnvironment: {', '.join(unknown)}"
            )
        try:
            refuse_secret_templates(getattr(task_env_config, "env", None) or {})
        except SecretEnvRefused as exc:
            raise ChutesRequestError("secret_env_refused", str(exc)) from None
        # The agent image is an exact identity. ``build_ref`` is a build record
        # sha (or the dict form); ``image`` an import's ``repository@manifest_digest`` (the
        # hosted runner and the seeding tool send one of the two); ``catalog_set`` resolves the
        # task's identity from ``GET /v1/sets`` at start (direct use). At most one of them.
        given = [name for name, v in (("build_ref", build_ref), ("image", image)) if v]
        if catalog_set is not None and given:
            raise ChutesRequestError(
                "invalid_request", f"catalog_set cannot be combined with {given[0]}"
            )
        if len(given) > 1:
            raise ChutesRequestError("invalid_request", "give build_ref or image, not both")
        # A separate verifier's own image (Harbor 0.25), for a verifier environment that does
        # not run on the agent's definition: a record sha (or the dict form) or an import's
        # reference; else the verifier environment's docker_image.
        if verifier_build_ref and verifier_image:
            raise ChutesRequestError(
                "invalid_request", "give verifier_build_ref or verifier_image, not both"
            )
        self._verifier_build_ref: dict[str, str] | str | None = (
            dict(verifier_build_ref)
            if isinstance(verifier_build_ref, dict)
            else verifier_build_ref or None
        )
        self._verifier_image = verifier_image or None
        # On the agent environment: the images its trial's separate verifiers name, each with the
        # reference their creates send once ``start`` has found it.
        self._verifier_images: dict[str, str | None] = {}
        # Harbor's --ek capacity_wait_seconds=<s> (0-3600) for this environment's
        # client; unset means the module setting. Checked here, before any request.
        self._capacity_wait: float | None = None
        if capacity_wait_seconds is not None:
            try:
                self._capacity_wait = capacity_wait_value(
                    capacity_wait_seconds, source="capacity_wait_seconds"
                )
            except ValueError as exc:
                raise ChutesRequestError("invalid_request", str(exc)) from None
        # Harbor's --ek tee=tdx|sev-snp|any for the sandbox this environment
        # creates in direct use; unset means CHUTES_SANDBOX_TEE, else any. Checked here, before
        # any request. A hosted sandbox (``run``) binds its run's TEE and an attached one was
        # created elsewhere: neither asks for a TEE here (``None``).
        self._tee: str | None = None
        if run is None and attach_sandbox_id is None:
            try:
                self._tee = requested_tee(tee)
            except ValueError as exc:
                raise ChutesRequestError("invalid_request", str(exc)) from None
        # Set once this environment's sandbox has passed the signed-session TEE check, and
        # with a shared boundary its boundary check too (one read; before the sandbox's use).
        self._tee_checked = False
        # The --ek boundary settings, checked here before any request. A
        # hosted sandbox takes its run spec's boundary and an attached one was created elsewhere:
        # neither takes any of them (``set_by_run``).
        self._share: str | None = None
        self._agent_grader_opt_in = False
        self._named_domain: str | None = None
        self._slot_class: str | None = None
        self._boundary: Boundary = ISOLATED_BOUNDARY
        self._boundary_settings(
            run, attach_sandbox_id, boundary, share, slot_class, agent_grader, trust_domain
        )
        # Set at start for a shared boundary: the agent the trial's config names (``None``: none
        # could be read), the trial's domain view, and the separate verifiers the trial still
        # has to run before its domain closes (``share=trial``, a derived domain).
        self.checked_agent: str | None = None
        self._domain: dict[str, Any] | None = None
        self._closes_domain = False
        self._verifiers_expected = 0
        self._verifiers_done = 0
        self._verifier_counted = False
        self._domain_closed = False
        self._trial: Any = None
        self._api_url = api_url
        self._ca_bundle = ca_bundle
        self._run = dict(run) if run else None
        self._hosted_plan = egress_plan
        # The hosted runner's variant agent environment: its signed run spec's variant identity
        # (``sandbox_variant``, ``openshell``) and the digest of that spec's agent plan
        # (``_signed_variant_plan``).
        self._openshell_variant = (
            dict(openshell_variant) if isinstance(openshell_variant, dict) else None
        )
        # The hosted runner's installed-CLI root mode (``AGENT_MODES``): the agent sandbox's
        # create names it; a run's agent sandbox only, never a grader's or a separate
        # verifier's (``_create_agent_mode``).
        if agent_mode is not None and (agent_mode not in AGENT_MODES or run is None):
            raise ChutesRequestError(
                "invalid_request", "agent_mode is installed_cli_root, for a run's agent sandbox"
            )
        self._agent_mode = agent_mode
        # Whether the verifier's own exec must have ended by an exit for its reward to be read
        # (``_check_verifier_exit``): the hosted runner sets it for a task in the security profile
        # ``traceme-v1``.
        self._verifier_exit_required = bool(verifier_exit_required)
        self._build_ref: dict[str, str] | str | None = (
            dict(build_ref) if isinstance(build_ref, dict) else build_ref or None
        )
        self._image = image or None
        self._catalog_set = catalog_set
        self._lifetime = int(lifetime_seconds or DEFAULT_LIFETIME)
        self._grading_timeout = grading_exec_timeout_sec
        if isinstance(egress_allow, str):
            egress_allow = [h for h in egress_allow.split(",") if h.strip()]
        self._egress_allow = egress_allow
        self._attach = attach_sandbox_id
        self._barrier_also = list(barrier_also or [])
        self.sandbox_id: str | None = attach_sandbox_id
        self._client: SandboxClient | None = None
        self._plan: dict[str, Any] | None = None
        self._phase_runtime: plans.PhaseRuntime | None = None
        self._calls: list[dict[str, Any]] = []
        # The last ``exec``'s stdout as the API stated it (``EXEC_OUTPUT_KEYS``), None until an exec
        # answered: a caller that hands the output on whole (the runner's function-calling agent)
        # checks the text it got against it.
        self.last_exec: dict[str, Any] | None = None
        self._policy_calls = 0
        # A variant agent sandbox's Harbor mount directories, made after its grade handoff
        # (``_variant_before_handoff``): pending from the start until the advance into grading.
        self._mount_dirs_pending = False
        self._phase = "agent" if attach_sandbox_id else "bootstrap"
        self._revision = 0
        self._candidate_started: Any = UNSET if attach_sandbox_id else False
        self._failure: ChutesSandboxError | None = None
        self._deleted = False
        self._barrier_done = False
        self._tests_uploaded = False
        self._started_at: float | None = None
        self._create_body: dict[str, Any] | None = None
        self._create_key: str | None = None
        # Direct use: the task workdir once ``start`` has made it, for execs without a cwd.
        self._default_cwd: str | None = None
        # True when a create's outcome stayed unknown after the same-key replay.
        self.create_unresolved = False
        # Called, synchronously and before anything is awaited, at the adapter's first agent-exit
        # operation: the hosted runner seals its model gate there.
        self.on_agent_exit: Callable[[], None] | None = None
        self.reward_binding: dict[str, Any] | None = None
        self.patch_record: dict[str, Any] | None = None
        # Patch transfer: the tree of /testbed's working state that ``start`` records
        # before any agent action; PatchTransferVerifier diffs the final state against it.
        self._patch_baseline = patch_baseline
        self.patch_baseline_tree: str | None = None
        # The grader install exec's record, set by PatchTransferVerifier.
        self.install_record: dict[str, Any] | None = None
        self.bound_bytes: bytes | None = None
        self.bound_name: str | None = None
        # Harbor 0.25's separate verifier: the trial's agent environment, whose sandbox this
        # environment's barrier also covers. Harbor uploads the environment directory only when
        # the verifier runs on the agent's own definition (no verifier image of its own).
        linked = attach_sandbox_id is None and trial_paths is not None
        agent = _TRIAL_AGENTS.get(id(trial_paths)) if linked else None
        self._verifier_of = (
            agent if agent is not None and agent.trial_paths is trial_paths else None
        )
        self._own_verifier_image = not kwargs.get("enable_environment_dir_upload", True)
        self._shape = SHARED
        self._steps, self._separate = 1, False
        # A hosted separate verifier (``separate_verifier``; the hosted runner and the seeding
        # tool give the agent environment's kwargs to Harbor, which builds the verifier's
        # environment with the same ones): the grader's own plan, lifetime and run role. The
        # agent environment keeps what it downloads while Harbor collects the artifacts
        # (``_collected``, by path) and the verifier environments Harbor built after it; the
        # grader's environment lists each artifact it received (``artifact_transfers``).
        self._hosted = egress_plan is not None
        self._collecting = False
        self._collected: dict[str, dict[str, Any]] = {}
        self._stat_modes: dict[str, int] = {}
        self.verifier_environments: list[ChutesEnvironment] = []
        self.artifact_transfers: list[dict[str, Any]] = []
        self._forwarded: list[tuple[str, str]] = []
        if self._verifier_of is not None:
            self._hosted_plan = verifier_egress_plan if self._hosted else None
            if self._run is not None:
                self._run = {**self._run, "role": "grader"}
            if verifier_lifetime_seconds:
                self._lifetime = int(verifier_lifetime_seconds)
            self._verifier_of.verifier_environments.append(self)
        # Every sandbox state this environment read at a barrier, by sandbox id (the plugin's).
        self.final_views: dict[str, dict[str, Any]] = {}
        # The trial's model route as the start decided it (``harbor_e2ee.decide``; direct use).
        self.model_route: dict[str, Any] | None = None
        super().__init__(
            environment_dir,
            environment_name,
            session_id,
            trial_paths,
            task_env_config,
            logger,
            *args,
            **kwargs,
        )
        if attach_sandbox_id is None and self._verifier_of is not None:
            self._compile_verifier()
        elif attach_sandbox_id is None:
            self._check_task_shape()
            self._compile()
            if linked:
                _TRIAL_AGENTS[id(trial_paths)] = self

    def _boundary_settings(
        self,
        run: dict[str, str] | None,
        attach_sandbox_id: str | None,
        boundary: str | None,
        share: str | None,
        slot_class: str | None,
        agent_grader: str | None,
        trust_domain: str | None,
    ) -> None:
        """The boundary settings: ``boundary=isolated|shared_vm`` (default isolated),
        ``share=trial|job`` (default trial), ``slot_class``, ``agent_grader=opt_in`` and
        ``trust_domain=<name>``; the last four only with ``shared_vm``
        (``trust_domain_without_shared`` otherwise)."""
        given = {
            name: value
            for name, value in zip(
                BOUNDARY_KWARGS,
                (boundary, share, slot_class, agent_grader, trust_domain),
                strict=True,
            )
            if value is not None
        }
        if (run is not None or attach_sandbox_id is not None) and given:
            raise boundary_refused(
                "set_by_run",
                "a hosted or attached sandbox takes its run's boundary; --ek "
                f"{', '.join(sorted(given))} are for direct use",
            )
        mode = boundary or ISOLATED
        if mode not in BOUNDARY_MODES:
            raise ChutesRequestError(
                "invalid_request", f"boundary must be isolated or shared_vm (got {boundary!r})"
            )
        if share is not None and share not in SHARES:
            raise ChutesRequestError("invalid_request", f"share must be trial or job ({share!r})")
        if agent_grader is not None and agent_grader != "opt_in":
            raise ChutesRequestError(
                "invalid_request", f"agent_grader takes only opt_in (got {agent_grader!r})"
            )
        if slot_class is not None and slot_class not in SLOT_CLASSES:
            raise ChutesRequestError(
                "invalid_request", f"slot_class must be small, medium or large ({slot_class!r})"
            )
        if trust_domain is not None:
            try:
                trust_domain_name(trust_domain)
            except ValueError as exc:
                raise ChutesRequestError("invalid_request", str(exc)) from None
        if mode == ISOLATED:
            if given.keys() - {"boundary"}:
                raise boundary_refused(
                    "trust_domain_without_shared",
                    f"--ek {', '.join(sorted(given.keys() - {'boundary'}))} need boundary="
                    "shared_vm; an isolated sandbox has a VM of its own",
                )
            return
        self._share = share or "trial"
        self._agent_grader_opt_in = agent_grader == "opt_in"
        self._named_domain = trust_domain
        self._slot_class = slot_class
        self._boundary = Boundary(SHARED_VM, None, slot_class)

    # ------------------------------------------------------------------------- identity

    @staticmethod
    def type() -> str:
        return "chutes"

    @property
    def capabilities(self) -> EnvironmentCapabilities:
        return EnvironmentCapabilities(
            disable_internet=True,
            network_allowlist=True,
            network_allowlist_hostnames=True,
            network_allowlist_wildcard_hostnames=True,
            dynamic_network_policy=True,
            network_allowlist_ipv4_addresses=False,
            network_allowlist_ipv6_addresses=False,
            network_allowlist_ipv4_cidrs=False,
            network_allowlist_ipv6_cidrs=False,
            docker_compose=False,
            gpus=False,
            tpus=False,
            mounted=False,
            windows=False,
        )

    @property
    def role(self) -> str:
        if self._attach is not None or self._verifier_of is not None:
            return "grader"
        return (self._run or {}).get("role", "agent")

    @property
    def evidence_role(self) -> str:
        """``agent``, ``verifier`` (a separate verifier's sandbox) or ``grader`` (patch
        transfer's), as ChutesEvidencePlugin names the trial's sandboxes."""
        return "verifier" if self._verifier_of is not None else self.role

    @property
    def _grades_here(self) -> bool:
        """Whether a verifier runs in this sandbox: a shared verifier's agent sandbox, a separate
        verifier's or patch transfer's grader. The tests never enter any other sandbox."""
        return self._shape == SHARED or self._attach is not None or self._verifier_of is not None

    @property
    def candidate_started(self) -> bool | None:
        return None if self._candidate_started is UNSET else self._candidate_started

    def call_log(self) -> list[dict[str, Any]]:
        return [dict(entry) for entry in self._calls]

    # ---------------------------------------------------------------- definition checks

    def _validate_definition(self) -> None:
        if self._attach is not None:
            return
        _refuse_compose(Path(self.environment_dir))
        if self._verifier_of is not None and self._own_verifier_image:
            if (
                self.task_env_config.docker_image
                or self._verifier_build_ref is not None
                or self._verifier_image is not None
            ):
                return
            raise ChutesRequestError("image_build_required", VERIFIER_IMAGE_REQUIRED)
        if (
            self.task_env_config.docker_image
            or self._build_ref is not None
            or self._image is not None
            or self._catalog_set is not None
        ):
            return
        raise ChutesRequestError(
            "image_build_required",
            "a prebuilt image is required: the task's docker_image (a stack import) or build_ref",
        )

    def _check_task_shape(self) -> None:
        """The agent environment's phases (Harbor 0.25, ``hb:trial/trial.py``
        ``_init_agent_environment``): ``[A, V]`` for a single-step task with a shared verifier;
        one agent phase per step when the verification runs elsewhere (a separate verifier, or
        none). A multi-step task needs a separate verifier on every step: a shared one would
        grade in the agent sandbox between steps, which the forward-only egress phases and the
        barrier cannot follow. A task of several steps also needs a trial reward that is its
        last step's alone (``_check_step_rewards``)."""
        phases = len(self._phase_network_policies)
        steps, separate = 1, False
        task_toml = Path(self.environment_dir).parent / "task.toml"
        if task_toml.is_file():
            from harbor.models.task.config import TaskConfig
            from harbor.models.task.verifier_mode import (
                task_has_any_separate_verifier,
                task_has_any_shared_verifier,
            )

            config = TaskConfig.model_validate_toml(task_toml.read_text())
            if config.steps:
                steps = len(config.steps)
                if task_has_any_shared_verifier(config):
                    raise ChutesRequestError(
                        "task_unsupported",
                        "multi-step tasks need a separate verifier on every step",
                    )
                if steps > 1:
                    self._check_step_rewards(config)
            separate = task_has_any_separate_verifier(config)
        self._steps, self._separate = steps, separate
        if steps == 1 and phases == 2 and not separate:
            self._shape = SHARED
        elif phases == steps and phases >= 1:
            self._shape = AGENT_ONLY
        else:
            raise ChutesRequestError(
                "task_unsupported", f"unsupported trial shape ({steps} steps, {phases} phases)"
            )
        version = _harbor_version()
        if (separate or steps > 1) and not _at_least(version, SEPARATE_MIN_HARBOR):
            raise ChutesRequestError(
                "task_unsupported",
                f"separate verifiers and multi-step tasks need Harbor 0.25 or later ({version})",
            )

    def _check_options(self) -> None:
        trial = self._trial_config()
        if trial and (lost := sorted(trial.environment.kwargs.keys() & _TRIAL_KWARGS)):
            raise ChutesRequestError(
                "invalid_request", f"--ek does not set {', '.join(lost)}: Harbor sets it itself"
            )

    def _check_verifier_image(self) -> None:
        """Before the agent's sandbox exists: a separate verifier that brings an image definition
        of its own needs a prebuilt image, and any one needs network policies that compile, unless
        the trial's verification is off. Harbor builds the verifier's environment only after the
        agent has run. ``start`` looks up the images named here."""
        if not self._separate:
            return
        trial = self._trial_config()
        if trial is None or trial.verifier.disable:
            return
        from harbor.models.task.config import TaskConfig
        from harbor.models.task.paths import TaskPaths
        from harbor.models.task.verifier_mode import (
            VerifierEnvironmentMode,
            resolve_verifier_environment_definition,
        )
        from harbor.trial.network_policy import resolve_trial_network_plan

        paths = TaskPaths(Path(self.environment_dir).parent)
        task = TaskConfig.model_validate_toml(paths.config_path.read_text())
        for step in task.steps or [None]:
            definition = resolve_verifier_environment_definition(task, paths, step)
            if definition is None:
                continue
            network = resolve_trial_network_plan(
                task,
                trial.agent,
                trial.environment,
                trial.verifier,
                step,
                verifier_mode=VerifierEnvironmentMode.SEPARATE,
                env_config=definition.config,
            )
            assert network.verifier_env_baseline is not None
            plans.compile_harbor_verifier(
                self._rules(network.verifier_env_baseline), self._rules(network.verifier_phase)
            )
            if not definition.bundled_tests:
                continue
            _refuse_compose(definition.directory)
            if self._verifier_build_ref is not None:
                continue
            image = self._verifier_image or definition.config.docker_image
            if not image:
                raise ChutesRequestError("image_build_required", VERIFIER_IMAGE_REQUIRED)
            self._verifier_images[image] = None

    @staticmethod
    def _check_step_rewards(config: Any) -> None:
        """A task of several steps runs only when its trial reward is its last step's alone, so
        that a failed barrier at any step withholds the trial's reward (Harbor 0.25,
        ``hb:trial/multi_step.py``): a step whose barrier fails has no ``verifier_result``,
        Harbor stops the task at that step, and the trial reward is that step's (none). The last
        step's grader starts after Harbor has stopped the agent environment, so its barrier
        reads the agent sandbox's final transcript.

        - ``multi_step_reward_strategy`` must be ``final``. Under ``mean`` (also the default
          when it is unset) Harbor averages only the steps that have a ``verifier_result``, so a
          later step's failed barrier would leave the earlier steps' rewards standing.
        - Only the last step may set ``min_reward``: an earlier one would end the trial on that
          step's reward, before the agent sandbox's final transcript is read."""
        from harbor.models.task.config import MultiStepRewardStrategy

        if config.multi_step_reward_strategy is not MultiStepRewardStrategy.FINAL:
            raise ChutesRequestError(
                "task_unsupported",
                'multi-step tasks need multi_step_reward_strategy = "final": under "mean" (the'
                " default) a later step's failed barrier would leave the earlier rewards standing",
            )
        gated = [step.name for step in config.steps[:-1] if step.min_reward is not None]
        if gated:
            raise ChutesRequestError(
                "task_unsupported",
                f"only the last step of a multi-step task may set min_reward ({', '.join(gated)})",
            )

    def _narrowing(self) -> list[dict[str, Any]] | None:
        if self._egress_allow is not None:
            return plans.harbor_rules("allowlist", list(self._egress_allow))
        return plans.egress_from_environ()

    def _rules(self, policy: NetworkPolicy) -> list[dict[str, Any]]:
        mapped = plans.harbor_rules(policy.network_mode, policy.allowed_hosts)
        return plans.narrow(mapped, self._narrowing())

    @property
    def _hosted_separate(self) -> bool:
        """The agent environment of a hosted single-step trial with a separate verifier."""
        return (
            self._hosted
            and self._verifier_of is None
            and self._attach is None
            and self._shape == AGENT_ONLY
            and self._separate
            and self._steps == 1
        )

    def _signed_variant_plan(self) -> bool:
        """Whether the hosted plan is an OpenShell variant run's agent plan exactly as its signed
        run spec carries it. The runner TD gives the agent environment the verified spec's
        ``sandbox_variant`` and ``openshell`` block, which only a run spec of v4's shape carries
        (run spec v4, verified as stored, and v7, the id producers emit for the variant; the v6,
        v8 and v9 schemas refuse both, and the runner runs only the emitted ids), with the
        canonical sha256 of that spec's ``egress.plans.agent`` (``openshell_variant``): the plan
        given must be that one, for a run's agent sandbox. The API holds the agent's create to the
        same plan (J5: ``create.plan_sha256`` of the spec's)."""
        variant = self._openshell_variant
        if variant is None or (self._run or {}).get("role") != "agent":
            return False
        shell = variant.get("openshell")
        digests = (
            [shell.get(key) for key in ("policy_template_sha256", "run_relay_profile_sha256")]
            if isinstance(shell, dict)
            else []
        )
        return (
            variant.get("sandbox_variant") == "openshell"
            and len(digests) == 2
            and all(
                isinstance(digest, str)
                and len(digest) == 64
                and set(digest) <= set("0123456789abcdef")
                for digest in digests
            )
            and variant.get("agent_plan_sha256") == canonical_sha256(self._hosted_plan)
        )

    def _create_agent_mode(self) -> bool:
        """Whether this environment's create names ``agent_mode``: a run's agent sandbox in
        installed-CLI root mode, never a grader or a separate verifier's environment (which Harbor
        builds with the agent environment's kwargs)."""
        return (
            self._agent_mode is not None
            and self._verifier_of is None
            and self._attach is None
            and (self._run or {}).get("role") == "agent"
        )

    def _variant_before_handoff(self) -> bool:
        """Whether this is an OpenShell variant run's agent sandbox before its grade handoff.
        The API refuses an exec ``user`` there (400 ``invalid_request``, reason
        ``identity_from_policy``): the workload's identity is the policy's process section, and
        the policy's filesystem lets it write only its workdir and /tmp, so the environment's own
        directory creation names none there. sandboxd performs the handoff at the advance into
        grading (a fresh root container from the agent's final filesystem, in the same TD; a failed
        handoff refuses the advance), so from the grading phase on an exec may name a user again."""
        return self._signed_variant_plan() and self._phase != "grading"

    async def _make_mount_dirs(self) -> None:
        """Harbor's writable mount directories, made as root (``ensure_dirs``). A variant agent
        sandbox makes them after its grade handoff, in the grader's root container: before it,
        no exec may name a user and the policy's filesystem holds no /logs."""
        if self._variant_before_handoff():
            self._mount_dirs_pending = True
            return
        self._mount_dirs_pending = False
        await self.ensure_dirs(self._mount_targets(writable_only=True))

    def _compile(self) -> None:
        baseline = self._network_policy
        if self._hosted_plan is not None and self._hosted_separate:
            # A hosted separate verifier's agent sandbox: Harbor's set(A) and restore(B) around
            # the agent phase are its advances into agent and grading (``plans.hosted_plan``),
            # and Harbor collects the artifacts in grading.
            (agent,) = self._phase_network_policies
            plan = plans.validate(self._hosted_plan)
            if plan.get("setup") is None or plan.get("grading") is None:
                raise ChutesRequestError(
                    "harbor_policy_unsupported", "hosted Harbor plans need setup and grading"
                )
            if agent == baseline:
                raise ChutesRequestError(
                    "harbor_policy_unsupported",
                    "hosted Harbor tasks must be rewritten so that A != B",
                )
            self._plan = plan
            return
        if self._hosted_plan is not None:
            if self._shape != SHARED:
                raise ChutesRequestError(
                    "harbor_policy_unsupported",
                    "hosted Harbor tasks are single-step with a shared verifier, or with a "
                    "separate verifier",
                )
            agent, verifier = self._phase_network_policies
            plan = plans.validate(self._hosted_plan)
            # Every hosted plan names its grading phase. Only an OpenShell variant's agent plan,
            # exactly as its signed run spec carries it (``_signed_variant_plan``), leaves out the
            # setup phase: its sandbox starts in the agent phase, Harbor's set(A) is that phase and
            # only its restore advances (into grading).
            if plan.get("grading") is None or (
                plan.get("setup") is None and not self._signed_variant_plan()
            ):
                raise ChutesRequestError(
                    "harbor_policy_unsupported", "hosted Harbor plans need setup and grading"
                )
            if not (agent != baseline and verifier == baseline):
                raise ChutesRequestError(
                    "harbor_policy_unsupported",
                    "hosted Harbor tasks must be rewritten so that A != B and V == B",
                )
            self._plan = plan
            return
        version = self._known_calls_version()
        policies = self._phase_network_policies
        b_rules = self._rules(baseline)
        rules = [self._rules(policy) for policy in policies]
        if self._shape == SHARED:
            (agent, verifier), (a_rules, v_rules) = policies, rules
            plan = plans.compile_harbor_direct(b_rules, a_rules, v_rules, harbor_version=version)
            try:
                plans.simulate_harbor_calls(
                    plan,
                    b_rules,
                    a_rules,
                    v_rules,
                    agent_differs=agent != baseline,
                    verifier_differs=verifier != baseline,
                )
            except ChutesRequestError as exc:
                raise ChutesRequestError("harbor_policy_unsupported", exc.message) from None
        else:
            # A separate verifier's trial, or one without verification: the agent phases only.
            plan = plans.compile_harbor_agent(
                b_rules,
                rules,
                harbor_version=version,
                agent_differs=[policy != baseline for policy in policies],
            )
        self._plan = plan
        self._phase_runtime = plans.PhaseRuntime(plan)

    def _compile_verifier(self) -> None:
        """A separate verifier's grader sandbox (Harbor 0.25): Harbor gives its environment the
        verifier baseline VB and the one phase ``[V]``. A hosted one takes the grader plan it is
        given (``verifier_egress_plan``: ``plans.hosted_plan``'s, the run spec's
        ``egress.plans.grader``) and runs from its own verifier image only (the task's
        ``grader_ready``, which holds the tests)."""
        if self._hosted:
            self._compile_hosted_verifier()
            return
        version = self._known_calls_version()
        if not _at_least(version, SEPARATE_MIN_HARBOR):
            raise ChutesRequestError(
                "task_unsupported", f"separate verifiers need Harbor 0.25 or later ({version})"
            )
        if len(self._phase_network_policies) != 1:
            raise ChutesRequestError(
                "task_unsupported", "a separate verifier's environment has one phase"
            )
        (verifier,) = self._phase_network_policies
        plan = plans.compile_harbor_verifier(
            self._rules(self._network_policy), self._rules(verifier)
        )
        self._plan = plan
        self._phase_runtime = plans.PhaseRuntime(plan)

    def _compile_hosted_verifier(self) -> None:
        """A hosted separate verifier's grader: the given plan, validated, and its own verifier
        image (Harbor's ``bundled_tests``: the verifier definition holds the tests, so nothing
        but the artifacts is uploaded). Harbor sets its verifier phase V once, around the test
        run, when V differs from the environment's baseline VB (the runner's rewrite makes VB
        ``no-network`` and V the plan's test-run network): a plan with a setup phase takes that
        one advance into ``agent``; one without a setup phase takes none, so V must equal VB."""
        if self._hosted_plan is None:
            raise ChutesRequestError(
                "task_unsupported",
                "a hosted separate verifier needs its grader plan (verifier_egress_plan)",
            )
        if not self._own_verifier_image:
            raise ChutesRequestError(
                "task_unsupported",
                "a hosted separate verifier runs from its own verifier image, which holds the "
                "tests",
            )
        if not _at_least(_harbor_version(), SEPARATE_MIN_HARBOR):
            raise ChutesRequestError(
                "task_unsupported",
                f"separate verifiers need Harbor 0.25 or later ({_harbor_version()})",
            )
        if len(self._phase_network_policies) != 1:
            raise ChutesRequestError(
                "task_unsupported", "a separate verifier's environment has one phase"
            )
        (verifier,) = self._phase_network_policies
        plan = plans.validate(self._hosted_plan)
        if plan.get("grading") is not None:
            raise ChutesRequestError(
                "harbor_policy_unsupported", "a hosted grader runs its tests in its agent phase"
            )
        if (verifier != self._network_policy) != (plan.get("setup") is not None):
            raise ChutesRequestError(
                "harbor_policy_unsupported",
                "the grader plan's phases are not the verifier's network-policy calls",
            )
        self._plan = plan

    @staticmethod
    def _known_calls_version() -> str:
        version = _harbor_version()
        if not plans.follows_harbor_calls(version):
            first, last = (".".join(map(str, minor)) for minor in plans.HARBOR_CALLS)
            LOG.warning(
                "Harbor %s is not %s to %s: compiling without a setup phase (fail-safe)",
                version,
                first,
                last,
            )
        return version

    @property
    def compiled_plan(self) -> dict[str, Any] | None:
        return self._plan

    # ----------------------------------------------------------------------- helpers

    def _client_or_new(self) -> SandboxClient:
        if self._client is None:
            self._client = SandboxClient(
                self._api_url,
                ca_bundle=self._ca_bundle,
                holder=HOLDER,
                capacity_wait_seconds=self._capacity_wait,
            )
        return self._client

    def _refuse_secrets(self, env: dict[str, str] | None) -> None:
        bearer: str | None
        try:
            bearer = self._client_or_new().bearer()
        except Exception:  # noqa: BLE001 - the client raises the real error on use
            bearer = None
        refuse_secret_env(env, bearer=bearer, registered=HOLDER.registered_secrets())

    def _guard(self, env: dict[str, str] | None) -> None:
        try:
            self._refuse_secrets(env)
        except SecretEnvRefused as exc:
            if self.sandbox_id is None:
                raise ChutesRequestError("secret_env_refused", str(exc)) from None
            failure = ChutesScoredFailure(
                "secret_env_refused", str(exc), sandbox_id=self.sandbox_id
            )
            self._failure = self._failure or failure
            raise failure from None

    def _fail(
        self, code: str, message: str, request_id: str | None = None, *, record: bool = True
    ) -> ChutesSandboxError:
        """Classify by SL-06 rule 1 (``errors.make_failure``). ``record=False`` raises without
        making it the sandbox's failure (a request-scoped refusal a harness may tolerate)."""
        if self.role == "grader":
            err: ChutesSandboxError = ChutesScoredFailure(code, message, sandbox_id=self.sandbox_id)
        else:
            err = make_failure(
                code,
                message,
                agent_created=self.sandbox_id is not None,
                agent_candidate_started=self._candidate_started,
                sandbox_id=self.sandbox_id,
                request_id=request_id,
            )
        if record:
            self._failure = self._failure or err
        return err

    def _recorded(self) -> ChutesSandboxError:
        """The recorded failure, re-checked against the latest agent flag."""
        assert self._failure is not None
        if self.role != "grader":
            self._failure = reclassify(
                self._failure, agent_candidate_started=self._candidate_started
            )
        return self._failure

    async def _refresh_flag(self) -> None:
        if self.sandbox_id is None:
            return
        # Unknown until this read settles it: a read cut short or unusable never leaves an
        # earlier false standing.
        self._candidate_started = UNSET
        try:
            view = await self._client_or_new().get_sandbox(self.sandbox_id)
            egress = view.get("egress") or {}
            self._candidate_started = egress.get("candidate_started", UNSET)
        except Exception:  # noqa: BLE001 - unreadable is fail-safe (scored)
            self._candidate_started = UNSET

    async def _api_failure(self, exc: Exception) -> ChutesSandboxError:
        if isinstance(exc, ApiError):
            code, message, request_id = exc.error_code, exc.message, exc.request_id
        else:
            code, message, request_id = "transport_error", str(exc), None
        await self._refresh_flag()
        # A missing file, process or output refuses one request; Harbor's best-effort artifact
        # download tolerates it, so it is raised but never recorded.
        return self._fail(code, message, request_id, record=code not in REQUEST_SCOPED_CODES)

    def _path(self, path: str, *, root: bool = False) -> str:
        """``sandbox_path`` for a request of this environment. A refused path is raised before
        any request and is not recorded as the sandbox's failure: nothing was sent and the sandbox
        stays usable, as for a missing file (Harbor's best-effort artifact download goes on)."""
        try:
            return sandbox_path(path, root=root)
        except ChutesRequestError as exc:
            raise self._fail(exc.error_code, exc.message, record=False) from None

    def _live(self) -> str:
        if self.sandbox_id is None or self._deleted:
            raise self._fail("sandbox_not_running", "the sandbox is not running")
        if self._failure is not None:
            # After a recorded lifecycle failure nothing more runs in the sandbox.
            raise self._recorded()
        return self.sandbox_id

    def _remaining(self) -> int:
        loop = asyncio.get_running_loop()
        elapsed = loop.time() - (self._started_at or loop.time())
        return max(1, int(self._lifetime - elapsed))

    # --------------------------------------------------------------------------- start

    async def start(self, force_build: bool) -> None:
        if force_build:
            raise ChutesRequestError(
                "task_unsupported", "force_build is not supported (prebuilt images only)"
            )
        if self._attach is not None:
            # ``--ek attach_sandbox_id`` runs a trial's agent in a sandbox made elsewhere; its
            # model route is checked all the same. The
            # adapter's own attached grader is never started.
            await self._check_model_route()
            return
        if self._run is None:
            agent = self._verifier_of
            if agent is None:
                self._check_options()
                self._check_verifier_image()
            elif agent._failure is not None:
                # The barrier would withhold the reward, so no grader is started for it.
                raise agent._recorded()
        startup_env = self._startup_env()
        self._guard(startup_env)
        if self._boundary.shared:
            self._check_trial_agent()  # the trial's own agent, before any request
        await self._check_model_route()  # the agent's model route, before any request
        body: dict[str, Any] = await self._image_fields()
        for image in self._verifier_images:
            self._verifier_images[image] = (await self._named_image(image))["image"]
        if self.task_env_config.workdir and self._run is not None:
            # Hosted only: the runner's images are built with their workdir. In direct use the
            # create carries none (a workdir the image lacks fails the TD's start); it is made
            # after ``running`` and every exec then defaults to it.
            body["workdir"] = self.task_env_config.workdir
        if startup_env:
            body["env"] = dict(startup_env)
        body["egress"] = self._plan
        body["lifetime_seconds"] = self._lifetime
        if self._run is not None:
            body["run"] = dict(self._run)
        if self._create_agent_mode():
            body["agent_mode"] = self._agent_mode
        if self._tee is not None and self._tee != ANY_TEE:
            body["tee"] = self._tee
        if self._boundary.shared:
            await self._join_domain()
            body.update(self._boundary.body_fields())
        self._create_body, self._create_key = body, new_key()
        client = self._client_or_new()
        try:
            view = await self._create(client)
        except asyncio.CancelledError:
            await shielded(self._orphan_cleanup())
            raise
        except ApiError as exc:
            if create_outcome_unknown(exc):
                # An attempt may have committed, whatever the last answer was.
                outcome = await shielded(self._orphan_cleanup())
                if (
                    outcome.view is None
                    and outcome.resolved
                    and exc.status in hints.REQUEST_STATUSES
                ):
                    raise self._refused(exc) from None
                raise self._after_recovery(outcome, exc.error_code, exc.message) from None
            if exc.status in hints.REQUEST_STATUSES:
                raise self._refused(exc) from None
            raise self._pre_start(exc.error_code, exc.message, exc.request_id) from None
        except TransportFailure as exc:
            if not exc.sent:
                raise self._pre_start("transport_error", str(exc)) from None
            outcome = await shielded(self._orphan_cleanup())
            raise self._after_recovery(outcome, "transport_error", str(exc)) from None
        self.sandbox_id = view["id"]
        self._register_evidence()
        # The create's own view seeds the flag: a sandbox without a setup phase may already be
        # started (or unknown) before the running poll returns.
        self._candidate_started = (view.get("egress") or {}).get("candidate_started", UNSET)
        self._started_at = asyncio.get_running_loop().time()
        try:
            # A sandbox bound in another TEE than the one asked for is closed
            # before anything runs in it (``tee_mismatch``, pre-start by its create's flag).
            if self._tee is not None and (problem := view_tee_problem(self._tee, view)):
                raise self._fail(TEE_MISMATCH, problem)
            # So is one whose view names another boundary (``boundary_mismatch``).
            # Hosted sandboxes are held to their run spec's boundary by the runner.
            if self._tee is not None and (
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
            if self._phase_runtime is not None:
                self._phase_runtime.phase = self._phase
            await self._check_before_use(client, view)
            workdir = self.task_env_config.workdir
            if workdir and self._run is None:
                # The workdir first (as root, as Docker makes a missing WORKDIR); then
                # every exec without its own cwd runs there, as Harbor's docker environment does.
                made = await self.exec(f"mkdir -p {shlex.quote(workdir)}", user="root")
                if made.return_code != 0:
                    raise self._fail("start_failed", "could not create the workdir")
                self._default_cwd = workdir
            await self._make_mount_dirs()
            await self._upload_environment_dir_after_start()
            if self._patch_baseline:
                await self._record_patch_baseline()
        except asyncio.CancelledError:
            # The start was cut short: delete, then read the authoritative flag so a caller
            # deciding on a retry never sees a stale pre-start value.
            await shielded(self._delete_then_refresh())
            raise
        except ChutesSandboxError:
            await shielded(self._delete())
            raise
        except (ApiError, TransportFailure) as exc:
            failure = await self._api_failure(exc)
            await shielded(self._delete())
            raise failure from None

    # ------------------------------------------------------------------- Chutes TEE models

    async def _check_model_route(self) -> None:
        """Before any request, a direct trial's agent environment decides its agent's model
        route (``harbor_e2ee``): a trial that would call a Chutes TEE model around the E2EE
        gateway is refused (``model_e2ee_required``) unless ``CHUTES_SANDBOX_MODEL_E2EE=off``.
        So is one whose agent would take a host secret into the sandbox (``secret_env_refused``).
        The agent, and a simulated user's agent, are read from the trial's ``config.json``;
        without one there is no Harbor trial to check, and one that cannot be read fails closed.
        A separate verifier's environment and hosted sandboxes run no agent of their own."""
        if self._run is not None or self._verifier_of is not None:
            return
        path = getattr(self.trial_paths, "config_path", None)
        if path is None:
            return
        from harbor.models.trial.config import TrialConfig

        try:
            config = TrialConfig.model_validate_json(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except Exception:  # noqa: BLE001 - unreadable fails closed
            if os.environ.get(harbor_e2ee.E2EE_ENV) == harbor_e2ee.E2EE_OFF:
                # The opt-out let an unknown route through: recorded as such.
                LOG.warning(
                    "%s=%s: the trial's config.json cannot be read; its model calls are %s",
                    harbor_e2ee.E2EE_ENV,
                    harbor_e2ee.E2EE_OFF,
                    harbor_e2ee.NOT_ATTESTED,
                )
                self.model_route = {
                    "agent": None,
                    "model": None,
                    "model_id": None,
                    "route": "unknown",
                    "endpoint": None,
                    "endpoint_source": None,
                    "installed_agent": None,
                    "attested": False,
                    "label": f"{harbor_e2ee.NOT_ATTESTED} "
                    f"({harbor_e2ee.E2EE_ENV}={harbor_e2ee.E2EE_OFF})",
                    "opt_out": True,
                    "gateway": None,
                }
                return
            raise ChutesRequestError(
                harbor_e2ee.REFUSAL,
                "the trial's config.json cannot be read, so whether its agent calls a Chutes "
                "TEE model is unknown",
            ) from None
        route = await harbor_e2ee.decide(harbor_e2ee.agent_route(config.agent))
        if config.user_agent is not None:
            # Harbor 0.25's simulated user (``--user-agent``/``--user-model``) is an agent of the
            # trial with its own model: decided the same way.
            route["user_agent"] = await harbor_e2ee.decide(
                harbor_e2ee.agent_route(config.user_agent)
            )
        for agent in (config.agent, config.user_agent):
            if agent is not None:
                self._refuse_carried_secrets(agent)
        self.model_route = route

    def _refuse_carried_secrets(self, agent: Any) -> None:
        """The secret guard on what the trial's agent would put on its commands
        (``harbor_e2ee.carried_env``), so a trial it would end does not get a sandbox first."""
        try:
            self._refuse_secrets(harbor_e2ee.carried_env(agent))
        except SecretEnvRefused as exc:
            raise harbor_e2ee.credential_refusal(agent, exc) from None

    # ------------------------------------------------------------------ the trust boundary

    def _trial_config(self) -> Any:
        """The trial's own config, read with Harbor's model from the ``config.json`` Harbor writes
        before it starts the environment (``Trial.run``: ``_init_result``, then ``_prepare``).
        Harbor 0.25 leaves the oracle, its default agent, out of the file, and the model puts it
        back. ``None`` when it cannot be read or validated."""
        from harbor.models.trial.config import TrialConfig

        try:
            text = Path(self.trial_paths.config_path).read_text(encoding="utf-8")
            return TrialConfig.model_validate_json(text)
        except Exception:  # noqa: BLE001 - unreadable fails closed: not the oracle
            LOG.info("the trial's config.json could not be read: its agent is not the oracle")
            return None

    def _check_trial_agent(self) -> None:
        """The agent rule, enforced before any request: a domain that spans
        trials (``share=job``, or a domain named by ``trust_domain``) is for the ``oracle`` agent
        only (``share_job_needs_oracle``); in a trial's own domain any other agent needs
        ``agent_grader=opt_in`` (``agent_grader_needs_opt_in``). An agent given only by its
        import path, and a config that cannot be read, count as not the oracle."""
        config = self._trial_config()
        agent = config.agent.name if config is not None else None
        self.checked_agent = agent
        oracle = agent == ORACLE
        if (self._share == "job" or self._named_domain is not None) and not oracle:
            raise boundary_refused(
                "share_job_needs_oracle",
                f"a shared VM across trials (share={self._share}"
                + (", trust_domain" if self._named_domain else "")
                + f") is for the oracle agent only; this trial's agent is {agent or 'not known'}",
                agent=agent,
            )
        if not oracle and not self._agent_grader_opt_in:
            raise boundary_refused(
                "agent_grader_needs_opt_in",
                f"agent {agent or 'not known'} shares its trial's VM with the grader only with "
                "--ek agent_grader=opt_in; such a trial is labelled 'Grader shared a VM with the "
                "agent' and is not counted for leaderboard claims",
                agent=agent,
            )
        if config is None:
            raise ChutesRequestError(
                "invalid_request", "the trial's config.json, which names its trial, is unreadable"
            )
        if self._share == "job" and self._named_domain is None and config.job_id is None:
            raise ChutesRequestError(
                "invalid_request", "share=job needs a Harbor job: this trial names no job_id"
            )
        self._trial = config
        if self._verifier_of is None:
            # The trial's agent environment closes the trial's derived domain once the trial's
            # last environment has stopped: itself, or the last of its separate verifiers.
            self._closes_domain = self._share == "trial" and self._named_domain is None
            separate = self._separate and not config.verifier.disable and self._shape != SHARED
            self._verifiers_expected = self._steps if separate else 0

    def _domain_name(self) -> str:
        """The domain name: ``trust_domain``, else ``harbor-<sha256(job_id || "\\0" ||
        trial_name || "\\0" || trial_id)[:16]>`` for ``share=trial`` and
        ``harbor-<sha256(job_id)[:16]>`` for ``share=job``. A trial outside a job has the empty
        job id. ``trial_id`` is Harbor's id of this attempt of the trial (the environments'
        ``context_id``): Harbor's retry runs the same trial config again as a new attempt, which
        so never joins the domain, and the VM, of the attempt before it."""
        if self._named_domain is not None:
            return self._named_domain
        job = "" if self._trial.job_id is None else str(self._trial.job_id)
        if self._share == "job":
            seed = job
        else:
            seed = f"{job}\0{self._trial.trial_name}"
            if self.context_id is not None:
                seed += f"\0{self.context_id}"
        return "harbor-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

    @property
    def _replaces_domain(self) -> bool:
        """A job's derived domain, which this environment may close and replace once its
        remaining life no longer covers a sandbox's (``join_trust_domain``'s ``replace``). A
        trial's domain is new for each attempt, and a named domain is its user's."""
        return self._share == "job" and self._named_domain is None

    async def _join_domain(self, *, closed: str | None = None, short: str | None = None) -> None:
        """Create or join the domain before the first create (``join_trust_domain``): one that
        takes no more sandboxes (closing, closed or expired; ``closed``, the domain a create was
        just refused in with ``trust_domain_closed``) is replaced by a new domain of that name,
        created with the API's longest lifetime, and so is a job's domain once its remaining life
        no longer covers this sandbox's (``short``, the domain a create was just refused in with
        ``lifetime_exceeds_domain``). A domain whose TEE is not the one asked for is refused
        before any sandbox."""
        name = self._domain_name()
        tee = None if self._tee in (None, ANY_TEE) else self._tee
        replace = self._replaces_domain
        try:
            domain = await self._client_or_new().join_trust_domain(
                name,
                tee=tee,
                lifetime_seconds=DOMAIN_LIFETIME_SECONDS,
                sandbox_lifetime_seconds=self._lifetime if replace else None,
                replace=replace,
                closed=closed,
                short=short,
            )
        except ApiError as exc:
            if exc.status in hints.REQUEST_STATUSES:
                raise self._refused(exc) from None
            raise self._pre_start(exc.error_code, f"trust domain {name}: {exc.message}") from None
        except TransportFailure as exc:
            raise self._pre_start("transport_error", f"trust domain {name}: {exc}") from None
        if domain["state"] != "open":
            raise ChutesRequestError(
                "trust_domain_closed", f"trust domain {name} is {domain['state']}"
            )
        if tee is not None and domain["tee_type"] != tee:
            raise boundary_refused(
                "tee_differs_from_domain",
                f"trust domain {name} is in {domain['tee_type']}, and this trial asks for {tee}",
            )
        self._domain = domain
        self._boundary = Boundary(SHARED_VM, name, self._slot_class).joined(domain)

    async def _check_before_use(self, client: SandboxClient, view: dict[str, Any]) -> None:
        """The TEE and boundary checks before the first use of a sandbox this environment
        created in direct use: its signed session must name its view's TEE and the boundary
        asked for (for a shared VM, its view's trust domain, member and slot class), from one
        attestation read, which the barrier then does not repeat. A mismatch closes it first, and
        so does a shared sandbox's attestation view that cannot be read. An isolated sandbox whose
        attestation view cannot be read, or whose attestation does not read ``verified`` at its
        start, is used all the same: the barrier makes the check then, and fails without a
        verified attestation. Hosted and attached sandboxes are checked by their run's own
        rules."""
        if self._tee is None:
            return
        assert self.sandbox_id is not None
        shared = self._boundary.shared
        if not shared and (view.get("attestation") or {}).get("state") != "verified":
            return
        try:
            problem = await client.session_problem(self.sandbox_id, self._tee, view, self._boundary)
        except (ApiError, TransportFailure):
            if not shared:
                return
            raise self._fail("verdict_unbound", "the attestation view could not be read") from None
        if problem is not None:
            raise self._closed_before_use(*problem)
        self._tee_checked = True

    def _closed_before_use(self, code: str, message: str) -> ChutesSandboxError:
        """A mismatch found before the sandbox's first use (it is then deleted). For the agent
        environment ``boundary_mismatch`` is a pre-start ``ChutesPlatformFault`` whatever the
        flag says (nothing has run in the sandbox, and nothing a candidate does
        can cause it); a separate verifier's starts after the agent's candidate, so it is
        classified as its other pre-start faults are (``_pre_start``). A container-runtime
        mismatch (``RuntimeMismatch``) is a trust failure: ``ChutesScoredFailure`` in either
        environment, never retried. Any other code is classified by the flag, as the
        view's TEE check is."""
        if code != BOUNDARY_MISMATCH:
            return self._fail(code, message)
        if self._verifier_of is not None and not isinstance(message, RuntimeMismatch):
            err = self._pre_start(code, message)
        else:
            err = closed_before_use(message, sandbox_id=self.sandbox_id)
        self._failure = self._failure or err
        return err

    async def _create(self, client: SandboxClient) -> dict[str, Any]:
        """The create (the caller handles its failures), sent once more for its domain as
        ``_create_in_domain`` says. A direct shared create that landed in the domain that
        replaced the one joined (``landed_in_replacement``: another Harbor process of the job,
        or the user of a named domain, closed it and opened a new one of that name after this
        join) is deleted before its first use; the environment joins again and sends the create
        once more under a new key. A sandbox whose delete fails is returned, and the start closes it
        as ``boundary_mismatch``, as it does one that lands in a replacement again."""
        view = await self._create_in_domain(client)
        if self._tee is None or not landed_in_replacement(view, self._boundary):
            return view
        try:
            await shielded(client.delete_sandbox(str(view["id"])))
        except (ApiError, TransportFailure):
            return view
        LOG.debug("a shared create landed in a replaced trust domain; sent once more")
        await self._join_domain(closed=self._boundary.domain_id)
        assert self._create_body is not None
        self._create_body.update(self._boundary.body_fields())
        self._create_key = new_key()
        return await client.create_sandbox(self._create_body, idempotency_key=self._create_key)

    async def _create_in_domain(self, client: SandboxClient) -> dict[str, Any]:
        """The create. A shared create the API refused because its domain takes no more
        sandboxes (409 ``trust_domain_closed``: closing, closed or expired; or, in a job's
        derived domain, ``lifetime_exceeds_domain``: it ends too soon) joins again, which opens a
        new domain of that name, and is sent once more under a new key: the refusal came before
        any effect (``domain_refusal``)."""
        assert self._create_body is not None and self._create_key is not None
        try:
            return await client.create_sandbox(self._create_body, idempotency_key=self._create_key)
        except ApiError as exc:
            refusal = domain_refusal(exc) if self._boundary.shared else None
            if refusal is None or (refusal == "short" and not self._replaces_domain):
                raise
        stale = self._boundary.domain_id
        await self._join_domain(
            closed=stale if refusal == "closed" else None,
            short=stale if refusal == "short" else None,
        )
        self._create_body.update(self._boundary.body_fields())
        self._create_key = new_key()
        return await client.create_sandbox(self._create_body, idempotency_key=self._create_key)

    async def _domain_done(self) -> None:
        """At this environment's stop: a trial's derived domain is closed once the trial's
        agent environment has deleted its sandbox and each separate verifier it expects has
        stopped. Best effort: a failed close is logged, and the domain's idle release frees its
        members; a trial that ends early leaves its domain to that release."""
        agent = self._verifier_of or self
        if self._verifier_of is not None and self._boundary.shared and not self._verifier_counted:
            self._verifier_counted = True
            agent._verifiers_done += 1
        if (
            not agent._closes_domain
            or agent._domain is None
            or agent._domain_closed
            or not agent._deleted
            or agent._verifiers_done < agent._verifiers_expected
        ):
            return
        agent._domain_closed = True
        name = str(agent._domain["name"])
        try:
            await agent._client_or_new().close_trust_domain(name)
        except Exception as exc:  # noqa: BLE001 - best effort; never masks the trial's outcome
            LOG.info("trust domain %s was not closed (%s)", name, type(exc).__name__)

    def _register_evidence(self) -> None:
        """Keep this environment for ChutesEvidencePlugin while one is attached (by Harbor's
        trial id, the ``context_id`` Harbor sets on every environment of the trial)."""
        if _EVIDENCE_PLUGINS and self.context_id is not None:
            _EVIDENCE.setdefault(str(self.context_id), []).append(self)

    async def _record_patch_baseline(self) -> None:
        """Patch transfer: before any agent action, one recorded exec writes the tree of
        /testbed's full working state (tracked edits, untracked files, modes) through a temporary
        index, leaving the real index and worktree untouched. The grader's image starts from the
        same state, so the patch diffed against this tree is the agent's changes alone."""
        result = await self._client_or_new().exec(
            self._live(),
            ["bash", "-c", BASELINE_COMMAND],
            timeout_seconds=PATCH_STEP_TIMEOUT,
            exec_id=new_key().replace("-", ""),
        )
        tree = (result.get("stdout") or "").strip()
        if (
            result.get("timed_out")
            or result.get("exit_code") != 0
            or len(tree) not in (40, 64)
            or not all(c in "0123456789abcdef" for c in tree)
        ):
            raise self._fail("start_failed", "could not record the /testbed baseline")
        self.patch_baseline_tree = tree

    async def _image_fields(self) -> dict[str, Any]:
        """The create's image field: the given record sha (or dict) or import
        reference; under ``catalog_set``, the listed task's identity from ``GET /v1/sets`` (the
        task id is Harbor's ``environment_name``), refused before any sandbox when the task is
        not listed (``task_not_listed``) or has no image (``image_build_required``); else the
        task's own ``docker_image``. A ``GET /v1/sets`` the site refuses is a refusal
        (``hints.failed_read``); one that fails, or that its catalog statement does not sign
        (``catalog_unsigned``), is a pre-start fault (``_pre_start``).

        A separate verifier's sandbox with an image of its own (Harbor 0.25: the verifier
        environment's image, which holds the tests) takes ``verifier_build_ref``, else
        ``verifier_image``, else that environment's ``docker_image``; never the agent's
        identities. One that runs on the agent's definition starts from the image the agent's create
        named."""
        agent = self._verifier_of
        if agent is not None and self._own_verifier_image:
            if isinstance(self._verifier_build_ref, dict):
                return {"build_ref": dict(self._verifier_build_ref)}
            if self._verifier_build_ref is not None:
                return {"build_ref": self._verifier_build_ref}
            image = self._verifier_image or self.task_env_config.docker_image
            # Not there: a hosted sandbox's, or the trial's config.json could not be read.
            found = agent._verifier_images.get(image)
            return {"image": found} if found else await self._named_image(image)
        if agent is not None:
            sent = agent._create_body
            assert sent is not None
            return {key: sent[key] for key in ("build_ref", "image") if key in sent}
        if isinstance(self._build_ref, dict):
            return {"build_ref": dict(self._build_ref)}
        if self._build_ref is not None:
            return {"build_ref": self._build_ref}
        if self._image is not None:
            return await self._named_image(self._image)
        if self._catalog_set is not None:
            try:
                doc = await served_sets(self._client_or_new())
            except (ApiError, TransportFailure) as exc:
                refused, code, message = hints.failed_read(
                    exc, "GET /v1/sets", self._client_or_new()
                )
                if refused:
                    raise ChutesRequestError(code, message) from None
                raise self._pre_start(code, message) from None
            except CatalogUnsigned as exc:
                raise self._pre_start(exc.error_code, exc.message) from None
            kind, value = listed_task_source(doc, self._catalog_set, self.environment_name)
            return {kind: value}
        return await self._named_image(self.task_env_config.docker_image)

    async def _named_image(self, image: str) -> dict[str, Any]:
        """The create's image field for a named image. In direct use the account's image of that
        name, imported first when it has none (``usable_image``). A hosted sandbox's is the
        runner's, as given."""
        if self._run is not None:
            return {"image": image}
        try:
            return {"image": await usable_image(self._client_or_new(), image)}
        except ChutesSandboxError as exc:
            if self._verifier_of is None:
                raise
            raise self._pre_start(exc.error_code, exc.message, exc.request_id) from None

    def _refused(self, exc: ApiError) -> ChutesSandboxError:
        """The API's refusal of a request before the sandbox exists, with what to do next
        (``hints.refused``) in direct use. A separate verifier's image that was deleted while the
        agent ran fails its trial (``_pre_start``)."""
        message = exc.message
        if self._run is None:
            image = (self._create_body or {}).get("image")
            message = hints.refused(
                exc, self._client_or_new(), image=image if isinstance(image, str) else None
            )
            if self._verifier_of is not None and exc.error_code == "image_not_allowed":
                return self._pre_start(exc.error_code, message, exc.request_id)
        return ChutesRequestError(
            exc.error_code, message, request_id=exc.request_id, details=exc.details
        )

    async def _delete_then_refresh(self) -> None:
        await self._delete()
        await self._refresh_flag()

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
            delete=lambda: not deletes_deferred(),
        )
        if outcome.view is not None:
            self.sandbox_id = str(outcome.view["id"])
            self._deleted = outcome.deleted
            self._candidate_started = outcome.flag
        elif not outcome.resolved:
            self.create_unresolved = True
            self._candidate_started = UNSET
        return outcome

    def _after_recovery(self, outcome: CreateRecovery, code: str, message: str) -> Exception:
        """Classify a create failure by what the replay established: a named sandbox
        by its final flag; a proven absence is pre-start; an unresolved outcome is scored."""
        if outcome.view is not None:
            if not outcome.deleted:
                self._failure = self._failure or ChutesScoredFailure(
                    "delete_failed", "the sandbox could not be deleted", sandbox_id=self.sandbox_id
                )
            return self._fail(code, message)
        if outcome.resolved:
            return self._pre_start(code, message)
        failure = ChutesScoredFailure(code, f"create outcome unresolved: {message}")
        self._failure = self._failure or failure
        return failure

    def _pre_start(
        self, code: str, message: str, request_id: str | None = None
    ) -> ChutesSandboxError:
        """A fault before this environment's sandbox exists: the create refused (capacity wait
        exhausted included), a transport failure before sending, a failed ``GET /v1/sets``.
        ``ChutesPlatformFault`` (retryable) only while the trial's candidate is known not to have
        run. A separate verifier's environment starts after the agent's, so there it is
        ``ChutesScoredFailure`` unless the agent sandbox's ``candidate_started`` is known
        ``False``: Harbor's retry settings never re-run a trial whose candidate ran."""
        agent = self._verifier_of
        if agent is not None and agent._candidate_started is not False:
            return ChutesScoredFailure(code, message, request_id=request_id)
        return ChutesPlatformFault(code, message, request_id=request_id)

    # ---------------------------------------------------------------------------- exec

    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> ExecResult:
        self.last_exec = None
        merged = self._merge_env(env)
        self._guard(merged)
        sandbox_id = self._live()
        resolved_user = self._resolve_user(user)
        if timeout_sec:
            timeout = int(timeout_sec)
        elif (self._tests_uploaded or self._verifier_of is not None) and self._grading_timeout:
            # A separate verifier's sandbox grades from its start, its image may hold the tests.
            timeout = int(self._grading_timeout)
        else:
            timeout = self._remaining()
        argv = ["bash", "-c", command]
        exec_id = new_key().replace("-", "")
        try:
            result = await self._client_or_new().exec(
                sandbox_id,
                argv,
                cwd=cwd or self._default_cwd,
                env=merged,
                user=None if resolved_user is None else str(resolved_user),
                timeout_seconds=max(1, timeout),
                exec_id=exec_id,
            )
        except asyncio.CancelledError:
            with contextlib.suppress(Exception):
                await shielded(self._client_or_new().kill(sandbox_id, exec_id))
            raise
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        records = result.get("records") or {}
        last = {key: result.get(key) for key in EXEC_OUTPUT_KEYS}
        last["outcome_seq"] = records.get("outcome_seq")
        self.last_exec = last
        self._calls.append(
            {
                "op": "exec",
                "seq": records.get("outcome_seq"),
                "sha256": result.get("stdout_sha256"),
                "bytes": result.get("stdout_bytes_total"),
                "argv": argv,
                "phase": self._phase,
            }
        )
        if result.get("timed_out"):
            raise self._fail("timed_out", f"command timed out after {timeout} seconds")
        if result.get("signal"):
            code = 128 + int(result["signal"])
        else:
            raw = result.get("exit_code")
            code = int(raw) if raw is not None else 1
        return ExecResult(
            stdout=result.get("stdout"), stderr=result.get("stderr"), return_code=code
        )

    # ------------------------------------------------------------------- path checks

    async def is_dir(self, path: str, user: str | int | None = None) -> bool:
        """In a trial with a separate verifier: ``GET /stat``, never an exec (Harbor's default
        runs ``test -d``). Harbor asks before each artifact download, and an exec between two of
        them would make the earlier one precede the agent sandbox's last exec (the shared
        module's J16). Every other trial keeps Harbor's own check."""
        if not self._separate:
            return await super().is_dir(path, user=user)
        return await self._stat_kind(path, "is_dir")

    async def is_file(self, path: str, user: str | int | None = None) -> bool:
        """As ``is_dir``: ``GET /stat`` in a trial with a separate verifier."""
        if not self._separate:
            return await super().is_file(path, user=user)
        return await self._stat_kind(path, "is_file")

    async def _stat_kind(self, path: str, kind: str) -> bool:
        path = self._path(path)
        await self._start_collection()
        sandbox_id = self._live()
        try:
            stat = await self._client_or_new().stat(sandbox_id, path)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        mode = stat.get("mode")
        if isinstance(mode, str):
            with contextlib.suppress(ValueError):
                mode = int(mode, 8)
        if type(mode) is int:
            self._stat_modes[path] = mode
        return bool(stat.get("exists") and stat.get(kind))

    async def _start_collection(self) -> None:
        """A hosted separate verifier's agent sandbox, once its agent phase has ended: Harbor's
        first path check is the start of its artifact collection, after the agent's last exec and
        the task's ``verifier.collect`` hooks. One recorded exec (``COLLECTION_MARK``) marks it,
        so that the artifact downloads are exactly the downloads after the sandbox's last exec
        (the agent logs Harbor downloaded before then are not), and every download from then on
        is kept for the grader (``_collected``)."""
        if not self._hosted_separate or self._collecting or self._phase != "grading":
            return
        self._collecting = True
        result = await self.exec(COLLECTION_MARK, timeout_sec=60)
        if result.return_code != 0:
            raise self._fail("harness_error", "the artifact collection mark failed")

    def _keep_download(self, op: str, path: str, fetched: Any) -> None:
        """Keep a download made during the artifact collection, by its path as sent
        (``sandbox_path``): its op, bytes (only while they fit one upload), outcome seq, sha256
        and size."""
        if not self._collecting:
            return
        data = fetched.data
        self._collected[path] = {
            "op": op,
            "data": data if len(data) <= UPLOAD_BODY_MAX_BYTES else None,
            "seq": fetched.seq,
            "sha256": fetched.sha256,
            "bytes": len(data),
        }

    def _after_agent_phase(self) -> bool:
        """Whether this is a hosted separate verifier's agent sandbox after its agent phase:
        nothing enters it from then on (Harbor's put-back of the agent's logs is not sent), so
        the artifacts the grader receives are the agent sandbox's own bytes."""
        return self._hosted_separate and self._phase == "grading"

    # -------------------------------------------------------------------------- uploads

    async def _make_dir(self, path: str) -> ExecResult:
        """sandboxd answers 404 to PUT /files and PUT /tar under a missing directory; Harbor's
        docker environment creates it first (docker_unix.py ``_extract_tar``: ``mkdir -p`` as
        root). One recorded exec, its failure mapped as any exec's. A variant agent sandbox before
        its grade handoff names no user: the directory is made as the policy's identity, which
        may write under its workdir and /tmp only."""
        user = None if self._variant_before_handoff() else "root"
        return await self.exec(f"mkdir -p {shlex.quote(path)}", user=user)

    async def upload_file(self, source_path: Path | str, target_path: str) -> None:
        """``PUT /tar`` of ``write_archive``'s one-member archive (mode 0755 for an executable
        source, else 0644) to the target's directory, after its ``mkdir -p``:
        the archive the sandbox's file upload builds, without the padding that fails some
        sizes. The writer's refusals come before any request. A hosted separate verifier's
        sandboxes: see ``_forward`` (the grader) and ``_after_agent_phase`` (the agent)."""
        if self._after_agent_phase():
            LOG.info("%s is not sent: the agent phase has ended", target_path)
            return
        if self._hosted_grader:
            await self._forward(target_path, directory=False, source=Path(source_path))
            return
        target_path = self._path(target_path)
        sandbox_id = self._live()
        self._refuse_tests(target_path)
        source = Path(source_path)
        data = source.read_bytes()
        mode = 0o755 if source.stat().st_mode & 0o111 else 0o644
        try:
            directory, body = write_archive(target_path, data, mode=mode)
        except ChutesRequestError as exc:
            raise self._fail(exc.error_code, exc.message) from None
        await self._make_dir(directory)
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
                "path": target_path,
                "archive_sha256": (result.get("archive") or {}).get("sha256"),
            }
        )

    def _refuse_tests(self, target: str) -> None:
        """The tests never enter a sandbox no verifier runs in: the agent sandbox of a trial with
        a separate verifier (Harbor uploads them to the verifier's sandbox only)."""
        if not self._grades_here and _under_tests(target):
            raise self._fail(
                "task_unsupported", "the tests never enter the agent sandbox of this trial"
            )

    async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        """``PUT /tar`` of ``make_tar_gz``'s archive of the directory, after the target's
        ``mkdir -p``. An archive over 30 MiB, the site's limit, goes as tar parts in order
        (``archives.tar_parts``; client 0.5.1), each its own upload and call; a file that alone
        cannot fit a part is refused before any request (``payload_too_large``). A hosted
        separate verifier's sandboxes: see ``_forward`` (the grader) and ``_after_agent_phase``
        (the agent)."""
        if self._after_agent_phase():
            LOG.info("%s is not sent: the agent phase has ended", target_dir)
            return
        if self._hosted_grader:
            await self._forward(target_dir, directory=True, source=Path(source_dir))
            return
        target_dir = self._path(target_dir, root=True)
        sandbox_id = self._live()
        self._refuse_tests(target_dir)
        data = make_tar_gz(source_dir)
        try:
            parts = tar_parts(data)
        except ChutesRequestError as exc:
            raise self._fail(exc.error_code, exc.message) from None
        made = await self._make_dir(target_dir)
        # sandboxd answers file_not_found to an archive with no members, so an empty
        # directory's upload is the created target alone, as with Docker. When the target could
        # not be created, the archive is still sent, so the refusal is classified as before.
        if has_members(data) or made.return_code != 0:
            for part in parts:
                try:
                    result = await self._client_or_new().put_tar(sandbox_id, target_dir, part)
                except (ApiError, TransportFailure) as exc:
                    raise await self._api_failure(exc) from None
                records = result.get("records") or {}
                self._calls.append(
                    {
                        "op": "tar_put",
                        "seq": records.get("outcome_seq"),
                        "sha256": (result.get("archive") or {}).get("sha256"),
                        "bytes": len(part),
                        "path": target_dir,
                    }
                )
        if PurePosixPath(target_dir) == PurePosixPath(TESTS_DIR):
            self._tests_uploaded = True  # the verifier's marker

    @property
    def _hosted_grader(self) -> bool:
        """A hosted separate verifier's grader environment."""
        agent = self._verifier_of
        return agent is not None and agent._hosted_separate

    async def _forward(self, target: str, *, directory: bool, source: Path) -> None:
        """A hosted separate verifier's grader receives the agent sandbox's artifact downloads
        byte for byte, at the path each came from (the shared module's J16 binds every upload
        into the grader to the download whose bytes it carries): ``PUT /tar`` of the archive
        ``GET /tar`` returned for an artifact directory, ``PUT /files`` of the bytes ``GET
        /files`` returned for an artifact file. Harbor hands the grader the copies it made of
        those downloads; the adapter sends the downloaded bytes instead. An archive holds only
        what Harbor's ``data`` filter passes unchanged in substance
        (``archives.forward_problem``) and fits one upload (30 MiB, sandboxd's caps; no tar
        parts), else the trial fails before any upload.

        A file inside an artifact directory already sent is in the grader with it. Harbor
        empties a directory before it uploads one (``empty_dirs``), so a directory upload
        without a download of its own whose copy holds only paths already sent (an artifact
        declared inside another, or one holding another, each collected on its own) sends those
        artifacts again, the same bytes, so the grader holds them as Harbor's copy does. A
        directory nothing was downloaded into is created empty (the runner then fails the trial:
        no artifact, or not every one, reached the grader). Anything else is refused
        (``artifacts_unbound``): no other bytes enter the grader. Each transfer is listed in
        ``artifact_transfers`` (trial result v2's ``artifacts``). Paths are compared and sent in
        ``sandbox_path``'s form."""
        key = self._path(target)
        agent = self._verifier_of
        assert agent is not None
        self._live()
        if not self._forwarded:
            self._check_collected(agent)
        kept = agent._collected.get(key)
        if kept is None or any(key == path for path, _ in self._forwarded):
            if not directory and self._sent(key):
                LOG.info("%s is in the grader with the artifact sent before it", target)
                return
            if directory and (self._sent(key) or self._covered(key, source)):
                for path, op in list(self._forwarded):
                    inside = PurePosixPath(path).is_relative_to(key)
                    holds = op == "tar_get" and PurePosixPath(key).is_relative_to(path)
                    if inside or holds:
                        await self._send(path, agent._collected[path], op == "tar_get")
                return
            if kept is None and directory and source.is_dir() and not any(source.iterdir()):
                made = await self._make_dir(key)
                if made.return_code != 0:
                    raise self._fail("file_not_found", f"could not create {key}")
                return
            raise self._fail(
                ARTIFACTS_UNBOUND,
                f"{target}: the grader receives only the agent sandbox's artifact downloads",
            )
        if kept["op"] != ("tar_get" if directory else "file_get"):
            raise self._fail(
                ARTIFACTS_UNBOUND, f"{target}: the artifact was downloaded as {kept['op']}"
            )
        await self._send(key, kept, directory)

    async def _send(self, key: str, kept: dict[str, Any], directory: bool) -> None:
        """One upload of a kept artifact download's bytes to its path (``_forward``)."""
        agent = self._verifier_of
        assert agent is not None
        sandbox_id = self._live()
        data = kept["data"]
        if data is None:
            raise self._fail(
                "payload_too_large",
                f"{key}: the artifact ({kept['bytes']} B) does not fit one upload of at most "
                f"{UPLOAD_BODY_MAX_BYTES:,} B (30 MiB)",
            )
        client = self._client_or_new()
        if directory:
            problem = forward_problem(data)
            if problem is not None:
                raise self._fail(ARTIFACTS_UNBOUND, f"{key}: {problem}")
            await self._make_dir(key)
            try:
                result = await client.put_tar(sandbox_id, key, data)
            except (ApiError, TransportFailure) as exc:
                raise await self._api_failure(exc) from None
            answered = result.get("archive") or {}
            sha, size, op = answered.get("sha256"), answered.get("bytes"), "tar_put"
        else:
            await self._make_dir(posixpath.dirname(key) or "/")
            mode = agent._stat_modes.get(key)
            try:
                result = await client.file_put(
                    sandbox_id,
                    key,
                    data,
                    mode=0o755 if mode is not None and mode & 0o111 else 0o644,
                )
            except (ApiError, TransportFailure) as exc:
                raise await self._api_failure(exc) from None
            sha, size, op = result.get("sha256"), result.get("size"), "file_put"
        seq = (result.get("records") or {}).get("outcome_seq")
        if (
            sha != kept["sha256"]
            or size != kept["bytes"]
            or type(seq) is not int
            or type(kept["seq"]) is not int
        ):
            raise self._fail(
                ARTIFACTS_UNBOUND,
                f"{key}: the upload's record does not name the downloaded bytes",
            )
        if (key, kept["op"]) not in self._forwarded:
            self._forwarded.append((key, kept["op"]))
        self.artifact_transfers.append(
            {
                "path": key,
                "agent_download_seq": kept["seq"],
                "grader_upload_seq": seq,
                "sha256": sha,
                "bytes": size,
            }
        )
        self._calls.append({"op": op, "seq": seq, "sha256": sha, "bytes": size, "path": key})

    def _sent(self, path: str) -> bool:
        """Whether ``path`` is in the grader with an artifact already sent: that artifact's own
        path, or a path inside an artifact directory sent."""
        return any(
            path == sent or (op == "tar_get" and PurePosixPath(path).is_relative_to(sent))
            for sent, op in self._forwarded
        )

    def _covered(self, target: str, source: Path) -> bool:
        """Whether Harbor's copy of a directory nothing was downloaded into (it holds artifacts
        declared inside it, which Harbor collected on their own) holds only paths already sent,
        at least one."""
        if not source.is_dir():
            return False
        paths = [
            posixpath.join(target, item.relative_to(source).as_posix())
            for item in source.rglob("*")
            if item.is_symlink() or not item.is_dir()
        ]
        return bool(paths) and all(self._sent(sandbox_path(path)) for path in paths)

    def _check_collected(self, agent: ChutesEnvironment) -> None:
        """Before the grader's first upload: every artifact the agent sandbox downloaded must
        reach the grader (the shared module's J16), so one that cannot be sent (over one upload,
        or an archive Harbor's data filter would change) fails the trial before any upload."""
        for path, kept in sorted(agent._collected.items()):
            if kept["data"] is None:
                raise self._fail(
                    "payload_too_large",
                    f"{path}: the artifact ({kept['bytes']} B) does not fit one upload of at most "
                    f"{UPLOAD_BODY_MAX_BYTES:,} B (30 MiB)",
                )
            if kept["op"] != "tar_get":
                continue
            if problem := forward_problem(kept["data"]):
                raise self._fail(ARTIFACTS_UNBOUND, f"{path}: {problem}")
            if problem := upload_caps_problem(kept["data"]):
                # sandboxd's per-upload caps (256 MiB expanded, 65,536 members): refused here,
                # before any upload, never split into tar parts.
                raise self._fail("payload_too_large", f"{path}: {problem}")

    # ------------------------------------------------------------------------ downloads

    async def download_file(self, source_path: str, target_path: Path | str) -> None:
        source_path = self._path(source_path)
        sandbox_id = self._live()
        try:
            fetched = await self._client_or_new().get_file(sandbox_id, source_path)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        if len(fetched.data) > MAX_DOWNLOAD_FILE:
            raise self._fail("payload_too_large", "download over the per-file cap")
        self._keep_download("file_get", source_path, fetched)
        target = Path(target_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(fetched.data)

    async def _fetch_tar(self, source_dir: str, exclude: list[str] | None = None) -> bytes:
        source_dir = self._path(source_dir)
        sandbox_id = self._live()
        try:
            fetched = await self._client_or_new().get_tar(sandbox_id, source_dir, exclude=exclude)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        self._keep_download("tar_get", source_dir, fetched)
        return fetched.data

    def _extract(self, data: bytes, target: Path | str, select: Any = None) -> None:
        try:
            safe_extract(data, target, select=select)
        except (ArchiveRefused, OSError, ValueError) as exc:
            raise self._fail("archive_refused", str(exc)) from None

    async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        data = await self._fetch_tar(source_dir)
        self._extract(data, target_dir)
        await self._after_download(source_dir, target_dir)

    async def _download_dir_with_exclusions_impl(
        self,
        *,
        source_dir: str,
        target_dir: Path | str,
        exclude: list[str],
        service: str | None,
    ) -> None:
        if not self.is_main_service(service):
            raise ChutesRequestError("task_unsupported", "compose services are refused")
        data = await self._fetch_tar(source_dir, exclude=list(exclude))
        self._extract(data, target_dir)
        await self._after_download(source_dir, target_dir)

    async def download_dir_filtered(
        self,
        *,
        source_dir: str,
        target_dir: Path | str,
        include: Any = None,
        exclude: Any = None,
        protect: Any = None,
        max_nested_file_bytes: int | None = None,
        size_exempt: Any = None,
    ) -> None:
        """Harbor's filters on one ``GET /tar``. ``max_nested_file_bytes`` leaves out larger files
        below the top level, except the ``protect`` paths and the ``size_exempt`` patterns."""
        data = await self._fetch_tar(source_dir)
        try:
            sizes = member_sizes(data)
        except ArchiveRefused as exc:
            raise self._fail("archive_refused", str(exc)) from None
        protected = sizes.keys() & set(protect or ())
        names = [
            name
            for name, size in sizes.items()
            if not max_nested_file_bytes
            or "/" not in name
            or size <= max_nested_file_bytes
            or any(fnmatch(name, pattern) for pattern in size_exempt or ())
        ]
        selected = protected.union(
            filter_paths_by_patterns(names, include=include, exclude=exclude)
        )
        self._extract(data, target_dir, select=lambda name: name in selected)
        await self._after_download(source_dir, target_dir)

    async def _after_download(self, source_dir: str, target_dir: Path | str) -> None:
        if self._path(source_dir) != VERIFIER_DIR or not self._grades_here:
            return
        self._check_verifier_exit()
        await self._bind_reward(Path(target_dir))
        await self._barrier()

    def _check_verifier_exit(self) -> None:
        """With ``verifier_exit_required``, no reward is read unless the last exec, the verifier's
        (Harbor reads the reward right after it and never its status), ended by its own exit. In
        ``traceme-v1`` a process can be reported as ended while it is still there: sandboxd kills it
        and records a signal, or an unknown outcome, which the exec itself raised."""
        if not self._verifier_exit_required:
            return
        if self.last_exec is None or self.last_exec.get("exit_code") is None:
            raise self._fail(
                "harness_error", "the verifier did not end by its own exit: no reward is read"
            )

    async def _bind_reward(self, target: Path) -> None:
        """Replace the host copies with exactly the file_get bytes; then the
        per-test report files ``test_reports`` names (``_read_test_reports``)."""
        await self._bind_reward_file(target)
        await self._read_test_reports(target)

    async def _read_test_reports(self, target: Path) -> None:
        """The verifier's per-test report files ``test_reports`` names (none by default; the
        hosted runner's environment names Terminal-Bench's ``ctrf.json`` and the SWE-bench
        harness's ``report.json``), each read by ``file_get`` when it is a file of at most
        ``test_report_max_bytes``, its host copy replaced with exactly those bytes. They are
        never the verdict: the reward file stays the binding. So the read is best effort:
        a report whose ``stat`` or ``file_get`` fails is skipped and
        logged (its code only), and the trial keeps its graded outcome; a lifecycle failure
        surfaces at the next call that needs the sandbox."""
        if not self.test_reports:
            return
        client = self._client_or_new()
        sandbox_id = self._live()
        for name in self.test_reports:
            path = f"{VERIFIER_DIR}/{name}"
            try:
                stat = await client.stat(sandbox_id, path)
                size = stat.get("size")
                if not stat.get("exists") or not stat.get("is_file"):
                    continue
                if type(size) is not int or size > self.test_report_max_bytes:
                    continue
                fetched = await client.get_file(sandbox_id, path)
            except (ApiError, TransportFailure) as exc:
                code = exc.error_code if isinstance(exc, ApiError) else "transport_error"
                LOG.warning("per-test report %s not read (%s); skipped", name, code)
                continue
            target.mkdir(parents=True, exist_ok=True)
            (target / name).write_bytes(fetched.data)
            self._calls.append(
                {
                    "op": "file_get",
                    "seq": fetched.seq,
                    "sha256": fetched.sha256,
                    "bytes": len(fetched.data),
                    "path": path,
                }
            )

    async def _bind_reward_file(self, target: Path) -> None:
        """The reward file (``REWARD_NAMES``, reward.json before reward.txt) as the binding."""
        client = self._client_or_new()
        sandbox_id = self._live()
        for name in REWARD_NAMES:
            with contextlib.suppress(FileNotFoundError):
                (target / name).unlink()
        bound = False
        for name in REWARD_NAMES:
            path = f"{VERIFIER_DIR}/{name}"
            try:
                stat = await client.stat(sandbox_id, path)
                if not stat.get("exists") or not stat.get("is_file"):
                    continue
                fetched = await client.get_file(sandbox_id, path)
            except (ApiError, TransportFailure) as exc:
                raise await self._api_failure(exc) from None
            target.mkdir(parents=True, exist_ok=True)
            (target / name).write_bytes(fetched.data)
            self._calls.append(
                {
                    "op": "file_get",
                    "seq": fetched.seq,
                    "sha256": fetched.sha256,
                    "bytes": len(fetched.data),
                    "path": path,
                }
            )
            if not bound:
                bound = True  # reward.json before reward.txt (hb:verifier/verifier.py:257)
                self.reward_binding = {
                    "sandbox_id": sandbox_id,
                    "seq": fetched.seq,
                    "op": "file_get",
                    "path": path,
                    "stream": None,
                    "sha256": fetched.sha256,
                    "bytes": len(fetched.data),
                }
                self.bound_bytes = fetched.data
                self.bound_name = name

    async def _barrier(self) -> None:
        """The finalization barrier: DELETE, wait <= 120 s for a terminal transcript, then
        require complete, verified and the bound record at or below the head; else no
        verifier_result.

        A separate verifier's barrier also covers the agent sandbox: the agent environment must
        have no recorded failure, and once Harbor has stopped it (a single-step task, or a
        multi-step task's last step) its transcript must be complete and verified. Before then
        (an earlier step of a multi-step task) its evidence so far must be: attestation
        verified, transcript not ``incomplete``."""
        client = self._client_or_new()
        sandbox_id = self.sandbox_id
        assert sandbox_id is not None
        self._barrier_done = True
        await self._delete()
        if self._failure is not None:
            raise self._recorded()
        agent = self._verifier_of
        if agent is not None and agent._failure is not None:
            raise self._fail_barrier(agent._failure.error_code, str(agent.sandbox_id))
        final = [sandbox_id, *self._barrier_also]
        if agent is not None and agent.sandbox_id is not None and agent._deleted:
            final.append(agent.sandbox_id)
        for sid in final:
            try:
                view = await client.wait_terminal(sid, budget_seconds=FINALIZE_POLL_SEC)
            except (ApiError, TransportFailure):
                view = {}
            self.final_views[sid] = view
            transcript = view.get("transcript") or {}
            attestation = view.get("attestation") or {}
            if sid == sandbox_id and self.role != "grader":
                # The exposed flag follows the final view.
                self._candidate_started = (view.get("egress") or {}).get("candidate_started", UNSET)
            if transcript.get("state") != "complete":
                raise self._fail_barrier("transcript_incomplete", sid)
            if attestation.get("state") != "verified":
                raise self._fail_barrier("verdict_unbound", sid)
            await self._check_session_tee(client, sid, view)
            if sid == sandbox_id and self.reward_binding is not None:
                head = int(transcript.get("records") or 0) - 1
                seq = self.reward_binding.get("seq")
                if seq is None or seq > head:
                    raise self._fail_barrier("verdict_unbound", sid)
        if agent is not None and agent.sandbox_id is not None and not agent._deleted:
            await self._agent_so_far(client, agent.sandbox_id)

    async def _agent_so_far(self, client: SandboxClient, sid: str) -> None:
        """A live agent sandbox's evidence so far (an earlier step of a multi-step task)."""
        try:
            view = await client.get_sandbox(sid)
        except (ApiError, TransportFailure):
            view = {}
        self.final_views[sid] = view
        if (view.get("attestation") or {}).get("state") != "verified":
            raise self._fail_barrier("verdict_unbound", sid)
        if (view.get("transcript") or {}).get("state") not in ("open", "complete"):
            raise self._fail_barrier("transcript_incomplete", sid)
        await self._check_session_tee(client, sid, view)

    async def _check_session_tee(
        self, client: SandboxClient, sid: str, view: dict[str, Any]
    ) -> None:
        """The TEE check where the barrier reads a verified attestation: a sandbox this process
        created in direct use (this environment's, or a separate verifier's agent sandbox) must
        be in the TEE its view names, that view in the TEE asked for, and its signed session in
        the same TEE (``tee_mismatch``); an attestation view that cannot be read leaves the
        verdict unbound. Hosted and attached sandboxes are checked by the run's own rules. Once
        per sandbox."""
        owner = next(
            (
                env
                for env in (self, self._verifier_of)
                if env is not None and env.sandbox_id == sid and env._tee is not None
            ),
            None,
        )
        if owner is None or owner._tee_checked:
            return
        assert owner._tee is not None
        try:
            problem = await client.session_problem(sid, owner._tee, view, owner._boundary)
        except (ApiError, TransportFailure):
            raise self._fail_barrier("verdict_unbound", sid, "attestation unreadable") from None
        if problem is not None:
            raise self._fail_barrier(problem[0], sid, problem[1])
        owner._tee_checked = True

    def _fail_barrier(self, code: str, sid: str, detail: str | None = None) -> ChutesSandboxError:
        message = f"finalization barrier failed for {sid}" + (f": {detail}" if detail else "")
        err = ChutesScoredFailure(code, message, sandbox_id=self.sandbox_id)
        self._failure = self._failure or err
        return err

    # --------------------------------------------------------------------- network policy

    async def _advance(self, to: str) -> None:
        sandbox_id = self._live()
        client = self._client_or_new()
        if to == "agent":
            self._candidate_started = UNSET
        try:
            # The phase this advance leaves: a recorded advance's accept names it.
            result = await client.advance(
                sandbox_id,
                to,
                if_revision=self._revision,
                idempotency_key=new_key(),
                from_phase=self._phase,
            )
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        self._phase = result.get("phase", to)
        self._revision = int(result.get("revision", self._revision))
        self._candidate_started = result.get("candidate_started", UNSET)
        records = result.get("records") or {}
        self._calls.append({"op": "egress_advance", "seq": records.get("outcome_seq"), "to": to})
        if to == "grading" and self._mount_dirs_pending:
            # A variant agent sandbox: the handoff is done, so its mount directories are made now.
            await self._make_mount_dirs()

    async def _apply_network_policy(self, network_policy: NetworkPolicy) -> None:
        if self._hosted_plan is not None and self._policy_calls >= 1 and self.on_agent_exit:
            # Harbor's restoration after the agent phase, which maps to the egress/advance into
            # grading, is the adapter's first agent-exit operation: the agent phase ends here,
            # before anything is awaited.
            self.on_agent_exit()
        if self._barrier_done or self._deleted:
            # After the barrier or deletion a restore is a local no-op that
            # sends nothing and never raises.
            self._calls.append(
                {
                    "op": "policy_noop",
                    "policy_sha256": _policy_sha(network_policy),
                    "after_barrier": True,
                }
            )
            return
        self._policy_calls += 1
        if self._hosted_plan is not None:
            if (
                self._policy_calls == 1
                and self._plan is not None
                and self._plan.get("setup") is None
                and self._signed_variant_plan()
            ):
                # The signed variant plan compiled without a setup phase: the sandbox started in
                # the agent phase, so Harbor's set(A) is already in force and sends nothing. Any
                # other hosted plan (direct use's uncompiled one included) advances as before.
                self._calls.append(
                    {"op": "policy_noop", "policy_sha256": _policy_sha(network_policy)}
                )
                return
            if self._policy_calls == 1:
                await self._advance("agent")
            elif self._policy_calls == 2:
                await self._advance("grading")
            else:
                raise self._fail(
                    "harbor_policy_unsupported", "a third network-policy call before the barrier"
                )
            return
        assert self._phase_runtime is not None
        try:
            outcome = self._phase_runtime.apply(self._rules(network_policy))
        except ChutesRequestError as exc:
            raise self._fail("harbor_policy_unsupported", exc.message) from None
        if outcome == "noop":
            self._calls.append({"op": "policy_noop", "policy_sha256": _policy_sha(network_policy)})
            return
        await self._advance(outcome.split(":", 1)[1])

    # ----------------------------------------------------------------------------- stop

    async def _delete(self) -> None:
        if self.sandbox_id is None or self._deleted:
            return
        if deletes_deferred():
            LOG.info("hosted cancel: the runner deletes %s after posting", self.sandbox_id)
            return
        try:
            await self._client_or_new().delete_sandbox(self.sandbox_id)
            self._deleted = True
        except Exception as exc:  # noqa: BLE001 - recorded, raised after the attempt
            LOG.debug("delete failed for %s: %s", self.sandbox_id, type(exc).__name__)
            self._failure = self._failure or ChutesScoredFailure(
                "delete_failed", "the sandbox could not be deleted", sandbox_id=self.sandbox_id
            )

    async def _stop(self) -> None:
        if not self._deleted:
            await self._delete()
        await self._domain_done()
        if self._failure is not None:
            if isinstance(self._failure, ChutesPlatformFault):
                await self._refresh_flag()  # the final flag, from the deleted sandbox's view
            raise self._recorded()

    async def stop(self, delete: bool) -> None:
        if not delete:
            LOG.info("delete=False is ignored: sandboxes are single use")
        await shielded(self._stop())

    async def delete_now(self) -> None:
        """Delete the sandbox (shielded); used by patch transfer once the patch is out."""
        await shielded(self._delete())


# ========================================================================== patch transfer

PATCH_PATH = "/tmp/chutes/patch.diff"  # noqa: S108 - a path inside the grader TD
PATCH_STEP_TIMEOUT = 60  # seconds: each patch step's timeout
# /testbed's working state goes through a temporary index, so the real index and
# worktree stay untouched: a tree at the agent environment's start (the baseline), then the diff
# from that tree to the final state.
TEMP_INDEX = 't="$(mktemp -d)" && trap \'rm -rf "$t"\' EXIT && export GIT_INDEX_FILE="$t/index"'
BASELINE_COMMAND = (
    f"cd /testbed && {TEMP_INDEX} && git read-tree HEAD && git add -A && git write-tree"
)
# Harbor's verifier timeout when a task sets none: the grader install exec's bound when the
# runner passes no task verifier timeout.
DEFAULT_VERIFIER_TIMEOUT_SEC = 600
# Where a patch-transfer trial's patch comes from: the /testbed diff from the baseline tree, or the
# agent's submission (``submission``: an agent that submits its patch, as mini-swe-agent's
# SWE-bench runner takes ``submission`` as the prediction). A submission is put in the agent
# sandbox by the agent and printed by one recorded exec (``agent_env.submission_record``: that
# exec's outcome seq, the bytes' sha256 and length; ``{"empty": True}`` when the agent ended
# without one, which transfers an empty patch).
PATCH_SOURCES = ("diff", "submission")
EMPTY_PATCH_COMMAND = ":"
APPLY_COMMANDS = (
    "git apply --verbose {p}",
    "git apply --verbose --reject {p}",
    "patch --batch --fuzz=5 -p1 -i {p}",
)


class PatchTransferVerifier(BaseVerifier):
    """Patch transfer to a clean grader TD.

    Only the candidate's patch crosses into the grader: the patch is the raw stdout of one
    recorded ``git diff`` exec in the agent sandbox, from the /testbed baseline tree the agent
    environment recorded at start (``patch_baseline``) to the final working state, so
    it holds the agent's changes alone, never the image's own uncommitted environment edits,
    which the grader's image already holds. It is fetched by digest, PUT into the grader,
    applied with SWE-bench's fallback sequence, and graded by Harbor's standard ``Verifier`` on
    a ``ChutesEnvironment`` attached to the grader (binding and barrier apply). The tests never
    enter the agent sandbox.

    **Grader install evidence** (oracle trials only, ``install_check``): after the
    patch applies and before Harbor's ``Verifier`` runs, one recorded exec in the grader runs
    test.sh's own bytes through its install line, ``["bash", "-c", <prefix>]``, in the grader's
    cwd, interpreter and patched tree, bounded by the task's verifier timeout (never
    ``PATCH_STEP_TIMEOUT``). Its ``install_record`` (prefix and argv digests, exit code, timeout,
    outcome seq) is kept beside ``patch_record``; test.sh then runs unchanged.
    """

    def __init__(
        self,
        *,
        grader_sandbox_id: str,
        api_url: str | None = None,
        ca_bundle: str | None = None,
        grading_exec_timeout_sec: float | None = None,
        install_check: InstallStep | dict[str, Any] | None = None,
        patch_source: str = "diff",
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        if not isinstance(self.environment, ChutesEnvironment):
            raise ChutesRequestError(
                "task_unsupported", "patch transfer runs only on a ChutesEnvironment"
            )
        if patch_source not in PATCH_SOURCES:
            raise ChutesRequestError("task_unsupported", "unknown patch source")
        self._patch_source = patch_source
        self.grader_sandbox_id = grader_sandbox_id
        self._api_url = api_url
        self._ca_bundle = ca_bundle
        self._grading_timeout = grading_exec_timeout_sec
        # The runner passes the step as a dict: verifier kwargs travel in Harbor's JSON config.
        self._install_check = (
            InstallStep.from_dict(install_check)
            if isinstance(install_check, dict)
            else install_check
        )
        self.patch_record: dict[str, Any] | None = None
        self.install_record: dict[str, Any] | None = None
        self.grader_env: ChutesEnvironment | None = None

    async def verify(self) -> VerifierResult:
        from harbor.verifier.verifier import Verifier

        agent: ChutesEnvironment = self.environment  # type: ignore[assignment]
        agent_id = agent.sandbox_id
        if agent_id is None:
            raise ChutesScoredFailure("patch_chain", "no agent sandbox")
        client = agent._client_or_new()
        if self._patch_source == "submission":
            digest, agent_exec_seq = await self._submission_exec(client, agent, agent_id)
        else:
            digest, agent_exec_seq = await self._diff_exec(client, agent, agent_id)
        try:
            patch = await client.outputs(agent_id, digest)
        except (ApiError, TransportFailure) as exc:
            raise ChutesScoredFailure("patch_chain", f"stored output unavailable: {exc}") from None
        if hashlib.sha256(patch).hexdigest() != digest:
            raise ChutesScoredFailure("patch_chain", "patch digest mismatch")
        # 2. Transfer into the grader, then delete the agent sandbox. The PUT needs the patch's
        # directory, which grader images lack: one exec creates it.
        patch_dir = shlex.quote(str(PurePosixPath(PATCH_PATH).parent))
        try:
            await client.exec(
                self.grader_sandbox_id,
                ["bash", "-c", f"mkdir -p {patch_dir}"],
                timeout_seconds=PATCH_STEP_TIMEOUT,
            )
        except (ApiError, TransportFailure) as exc:
            raise ChutesScoredFailure("patch_chain", f"patch directory failed: {exc}") from None
        # The sandbox's own file upload: the API's cross-check binds this transfer as a
        # file_put (grader_file_put_seq), so it stays one.
        try:
            put = await client.file_put(self.grader_sandbox_id, PATCH_PATH, patch)
        except (ApiError, TransportFailure, ChutesRequestError) as exc:
            raise ChutesScoredFailure("patch_chain", f"patch transfer failed: {exc}") from None
        if put.get("sha256") != digest:
            raise ChutesScoredFailure("patch_chain", "grader file_put digest differs")
        grader_put_seq = (put.get("records") or {}).get("outcome_seq")
        await agent.delete_now()
        self.patch_record = {
            "agent_exec_seq": agent_exec_seq,
            "grader_file_put_seq": grader_put_seq,
            "sha256": digest,
        }
        agent.patch_record = dict(self.patch_record)
        # 3. Apply in /testbed, stopping at the first success.
        if patch:
            applied = False
            for template in APPLY_COMMANDS:
                command = "cd /testbed && " + template.format(p=shlex.quote(PATCH_PATH))
                try:
                    attempt = await client.exec(
                        self.grader_sandbox_id,
                        ["bash", "-c", command],
                        timeout_seconds=PATCH_STEP_TIMEOUT,
                    )
                except (ApiError, TransportFailure) as exc:
                    raise ChutesScoredFailure("patch_chain", f"apply failed: {exc}") from None
                if attempt.get("exit_code") == 0 and not attempt.get("timed_out"):
                    applied = True
                    break
            if not applied:
                raise ChutesScoredFailure("agent_error", "patch did not apply")
        # 3b. The grader install evidence, in the grading phase.
        if self._install_check is not None:
            await self._install_exec(client, agent)
        # 4. Grade with Harbor's standard Verifier on the grader (binding and barrier apply).
        grader = ChutesEnvironment(
            environment_dir=Path(tempfile.gettempdir()),
            environment_name=f"{agent.environment_name}-grader",
            session_id=f"{agent.session_id}__grader",
            trial_paths=self.trial_paths,
            task_env_config=agent.task_env_config,
            logger=self.logger,
            api_url=self._api_url or agent._api_url,
            ca_bundle=self._ca_bundle or agent._ca_bundle,
            attach_sandbox_id=self.grader_sandbox_id,
            barrier_also=[agent_id],
            grading_exec_timeout_sec=self._grading_timeout,
            lifetime_seconds=agent._lifetime,
            enable_environment_dir_upload=False,
        )
        grader.default_user = agent.default_user
        # The hosted runner's per-test report files (``RunnerEnvironment``) come from the grader.
        grader.test_reports = agent.test_reports
        grader.test_report_max_bytes = agent.test_report_max_bytes
        # The grader's operations go through the agent environment's client: one client per
        # trial, the runner's recording one in the runner TD.
        grader._client = client
        grader.context_id = agent.context_id
        grader._register_evidence()
        self.grader_env = grader
        # Harbor's providers create the verifier log directory at start; the grader was
        # created by the caller, so it is created here before the standard Verifier runs.
        await grader.ensure_dirs([VERIFIER_DIR])
        verifier = Verifier(
            task=self.task,
            trial_paths=self.trial_paths,
            environment=grader,
            override_env=self.override_env,
            logger=self.logger,
            verifier_env=self.verifier_env,
            step_name=self.step_name,
        )
        try:
            result = await verifier.verify()
        except BaseException:
            self._copy_binding(agent, grader)
            with contextlib.suppress(Exception):
                await grader.stop(delete=True)
            raise
        self._copy_binding(agent, grader)
        await grader.stop(delete=True)
        return result

    async def _diff_exec(
        self, client: SandboxClient, agent: ChutesEnvironment, agent_id: str
    ) -> tuple[str, Any]:
        """The diff from the baseline tree to /testbed's final state, one recorded exec: its
        stdout's digest and outcome seq (raw bytes by digest, never the inline UTF-8 text)."""
        tree = agent.patch_baseline_tree
        if tree is None:
            raise ChutesScoredFailure("patch_chain", "no /testbed baseline was recorded at start")
        argv = [
            "bash",
            "-c",
            f"cd /testbed && {TEMP_INDEX} && git read-tree {tree} && git add -A"
            f" && git diff --cached --binary {tree}",
        ]
        return await self._patch_exec(client, agent_id, argv)

    async def _submission_exec(
        self, client: SandboxClient, agent: ChutesEnvironment, agent_id: str
    ) -> tuple[str, Any]:
        """The agent's submission: the exec the agent ran to print it (``submission_record``),
        or, for an agent that ended without one, one recorded exec that prints nothing (an empty
        patch, graded unresolved without running the tests)."""
        record = getattr(agent, "submission_record", None)
        if not isinstance(record, dict):
            raise ChutesScoredFailure("patch_chain", "the agent left no submission record")
        if record.get("empty") is True:
            return await self._patch_exec(client, agent_id, ["bash", "-c", EMPTY_PATCH_COMMAND])
        digest, seq = record.get("sha256"), record.get("exec_seq")
        if not isinstance(digest, str) or len(digest) != 64 or not isinstance(seq, int):
            raise ChutesScoredFailure("patch_chain", "the submission record is malformed")
        return digest, seq

    async def _patch_exec(
        self, client: SandboxClient, agent_id: str, argv: list[str]
    ) -> tuple[str, Any]:
        try:
            result = await client.exec(
                agent_id,
                argv,
                timeout_seconds=PATCH_STEP_TIMEOUT,
                exec_id=new_key().replace("-", ""),
            )
        except (ApiError, TransportFailure) as exc:
            raise ChutesScoredFailure("patch_chain", f"patch exec failed: {exc}") from None
        if (
            result.get("timed_out")
            or result.get("output_limit_exceeded")
            or result.get("exit_code") != 0
        ):
            raise ChutesScoredFailure("patch_chain", "the patch exec did not complete")
        return result["stdout_sha256"], (result.get("records") or {}).get("outcome_seq")

    async def _install_exec(self, client: SandboxClient, agent: ChutesEnvironment) -> None:
        """One recorded exec of test.sh's prefix in the grader, as test.sh's user; the task's
        verifier timeout bounds it. A non-zero exit or a timeout is recorded, never raised:
        test.sh still runs, and support is decided from the record (``install_supports``)."""
        step = self._install_check
        assert step is not None
        argv = step.argv()
        timeout = int(self._grading_timeout or DEFAULT_VERIFIER_TIMEOUT_SEC)
        user = agent.default_user
        try:
            result = await client.exec(
                self.grader_sandbox_id,
                argv,
                timeout_seconds=max(1, timeout),
                user=None if user is None else str(user),
                exec_id=new_key().replace("-", ""),
            )
        except (ApiError, TransportFailure) as exc:
            raise ChutesScoredFailure("patch_chain", f"install exec failed: {exc}") from None
        self.install_record = {
            "prefix_sha256": step.prefix_sha256,
            "argv_sha256": canonical_sha256(argv),
            "exit_code": result.get("exit_code"),
            "timed_out": bool(result.get("timed_out")),
            "outcome_seq": (result.get("records") or {}).get("outcome_seq"),
        }
        agent.install_record = dict(self.install_record)

    @staticmethod
    def _copy_binding(agent: ChutesEnvironment, grader: ChutesEnvironment) -> None:
        """The verdict binding is the grader's reward file; the runner reads it from the agent
        environment Harbor holds."""
        agent.reward_binding = grader.reward_binding
        agent.bound_bytes = grader.bound_bytes
        agent.bound_name = grader.bound_name


# ============================================================================ evidence plugin


def _boundary_entry(env: ChutesEnvironment, view: dict[str, Any]) -> dict[str, Any]:
    """A sandbox's boundary in the evidence: its mode and label, and for
    a shared VM its trust domain's name and id and the member and slot class its view named."""
    boundary = env._boundary
    raw = view.get("boundary")
    block: dict[str, Any] = raw if isinstance(raw, dict) else {}
    member: dict[str, Any] = block["member"] if isinstance(block.get("member"), dict) else {}
    return {
        "mode": boundary.mode,
        "label": boundary_label(boundary.mode, boundary.trust_domain),
        "trust_domain": boundary.trust_domain,
        "trust_domain_id": boundary.domain_id,
        "member_id": member.get("member_id") if boundary.shared else None,
        "slot_class": member.get("slot_class") if boundary.shared else None,
    }


def grading_placement(envs: list[ChutesEnvironment]) -> str:
    """How the trial was graded: ``shared_vm_grader`` when a separate
    verifier's sandbox joined the trial's shared domain, ``isolated_grader`` for a separate
    verifier or patch transfer's grader in a VM of its own, ``not_graded`` when neither started and
    the agent's sandbox grades nothing, else ``agent_sandbox`` (the verifier in the agent's
    sandbox)."""
    graders = [env for env in envs if env.evidence_role in ("verifier", "grader")]
    if any(env._boundary.shared for env in graders):
        return "shared_vm_grader"
    if graders:
        return "isolated_grader"
    return NOT_GRADED if any(env._shape == AGENT_ONLY for env in envs) else "agent_sandbox"


def trial_evidence(trial_id: str, envs: list[ChutesEnvironment]) -> dict[str, Any]:
    """ChutesEvidencePlugin's document for one trial: each sandbox the trial's environments
    created or attached, with its role, Harbor's session handle and its egress plan digest, its
    session and transcript digests as the adapter last read them at a barrier (``null`` where no
    barrier read it) and its boundary; each reward binding; the patch-transfer record; and
    the agent the shared boundary's rule checked (``null`` when none was), the
    grading placement with its label, and ``leaderboard_eligible``, ``false`` for a trial with
    any sandbox in a shared VM. References only: the evidence itself is the stack's
    export of each sandbox."""
    from chutes_sandboxes import __version__

    views: dict[str, dict[str, Any]] = {}
    for env in envs:  # in start order, so a later barrier's read wins
        views.update(env.final_views)
    sandboxes: list[dict[str, Any]] = []
    bindings: list[dict[str, Any]] = []
    patch = None
    for env in envs:
        sid = env.sandbox_id
        if sid is not None and all(item["sandbox_id"] != sid for item in sandboxes):
            view = views.get(sid) or {}
            attestation = view.get("attestation") or {}
            transcript = view.get("transcript") or {}
            local = plans.plan_sha256(env.compiled_plan) if env.compiled_plan else None
            sandboxes.append(
                {
                    "sandbox_id": sid,
                    "role": env.evidence_role,
                    "harbor_session_id": env.session_id,
                    "plan_sha256": (view.get("egress") or {}).get("plan_sha256") or local,
                    "attestation_state": attestation.get("state"),
                    "session_sha256": attestation.get("session_sha256"),
                    "transcript_state": transcript.get("state"),
                    "transcript_records": transcript.get("records"),
                    "transcript_head_sha256": transcript.get("head_sha256"),
                    "boundary": _boundary_entry(env, view),
                }
            )
        binding = env.reward_binding
        if binding is not None and binding not in bindings:
            bindings.append(dict(binding))
        patch = patch or env.patch_record
    placement = grading_placement(envs)
    label = "Not graded" if placement == NOT_GRADED else GRADING_PLACEMENTS[placement]
    if placement == "shared_vm_grader":
        label = f"{label}, {NOT_FOR_LEADERBOARD}"
    checked = next((env.checked_agent for env in envs if env._boundary.shared), None)
    route = next((env.model_route for env in envs if env.model_route is not None), None)
    return {
        "schema": EVIDENCE_SCHEMA,
        "trial_id": trial_id,
        "harbor_version": _harbor_version(),
        "chutes_sandboxes_version": __version__,
        "sandboxes": sandboxes,
        "reward_bindings": bindings,
        "patch": dict(patch) if patch else None,
        "agent_checked": checked,
        "grading_placement": placement,
        "grading_label": label,
        "leaderboard_eligible": not any(env._boundary.shared for env in envs),
        "model": copy.deepcopy(route) if route is not None else None,
    }


class ChutesEvidencePlugin(BaseJobPlugin):
    """A Harbor job plugin that attaches each trial's evidence reference to the trial:
    ``harbor run ... --plugin chutes_sandboxes.harbor:ChutesEvidencePlugin``.

    At the end of every trial that ran on ``ChutesEnvironment`` it writes
    ``<trial>/artifacts/chutes-evidence.json`` (``trial_evidence``): the trial's sandbox ids
    (agent, separate verifiers, patch transfer's grader), their session and transcript digests
    and boundaries, the reward bindings, and the trial's grading placement and
    ``leaderboard_eligible``. ``artifacts/`` is part of Harbor's trial archive, so the file travels
    with the trial, a Harbor Hub upload included. It runs before Harbor's own Hub upload, whose
    plugin attaches after the ``--plugin`` ones."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._attached = False

    async def on_job_start(self, job: Any) -> None:
        global _EVIDENCE_PLUGINS
        if not self._attached:
            self._attached = True
            _EVIDENCE_PLUGINS += 1
        job.on_trial_ended(self._trial_ended)

    async def on_job_end(self, job_result: Any) -> None:
        global _EVIDENCE_PLUGINS
        if self._attached:
            self._attached = False
            _EVIDENCE_PLUGINS -= 1
            if not _EVIDENCE_PLUGINS:
                _EVIDENCE.clear()

    async def _trial_ended(self, event: Any) -> None:
        envs = _EVIDENCE.pop(str(event.trial_id), [])
        if not envs:
            return
        document = trial_evidence(str(event.trial_id), envs)
        document["trial_name"] = event.trial_name
        document["task_name"] = event.task_name
        target = Path(event.config.trials_dir) / event.config.trial_name / "artifacts"
        target.mkdir(parents=True, exist_ok=True)
        _copy_model_record(document.get("model"), target)
        (target / EVIDENCE_FILE).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")


def _copy_model_record(route: dict[str, Any] | None, target: Path) -> None:
    """A trial whose calls went through the E2EE gateway: the gateway's record as of the trial's
    end (its complete lines) is copied to ``artifacts/chutes-model-attestation.jsonl``, and the
    evidence names the copy's digest, its record count and the trial's own chat calls (the
    bodies stay in the gateway's record directory, which the evidence names)."""
    gateway = (route or {}).get("gateway")
    if not isinstance(gateway, dict) or not gateway.get("record"):
        return
    summary = harbor_e2ee.record_summary(Path(str(gateway["record"])), gateway.get("trial"))
    if summary is None:
        gateway["record_copy"] = None
        return
    (target / MODEL_ATTESTATION_FILE).write_bytes(summary.pop("bytes"))
    gateway["record_copy"] = {"file": MODEL_ATTESTATION_FILE, **summary}
