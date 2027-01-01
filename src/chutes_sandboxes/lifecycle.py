"""One sandbox, from its create to its checked end: the lifecycle ``ChutesRuntime`` (verifiers) and
``Sandbox`` share.

``SandboxLifecycle`` finds the image, creates the sandbox, checks its signed session, runs
commands, moves files, deletes it and checks its final transcript. A create or a delete that is cut
short still ends with the sandbox deleted. It needs neither verifiers nor pydantic. Every failure is
one of the package's three outcome types (``errors``), by the candidate's own flag.

The signed session is checked before the first use when the attestation reads ``verified`` by then,
else at the terminal check. ``Sandbox`` waits for ``verified`` and lets nothing in without it
(``_require_verified``).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import posixpath
import socket
import threading
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from chutes_sandboxes import errors as core
from chutes_sandboxes import hints
from chutes_sandboxes.archives import sandbox_path, write_archive
from chutes_sandboxes.catalog import CatalogUnsigned, served_sets, upstream_build_source
from chutes_sandboxes.client import (
    ANY_TEE,
    BOUNDARY_MISMATCH,
    DOMAIN_LIFETIME_SECONDS,
    ISOLATED_BOUNDARY,
    TEE_MISMATCH,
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
    view_boundary_problem,
    view_tee_problem,
)
from chutes_sandboxes.credentials import (
    HOLDER,
    CredentialHolder,
    SecretEnvRefused,
    refuse_secret_env,
)
from chutes_sandboxes.errors import REQUEST_SCOPED_CODES, UNSET, reclassify
from chutes_sandboxes.first_use import usable_image

LOG = logging.getLogger("chutes_sandboxes.lifecycle")
FINALIZE_POLL_SEC = 120  # the same constant as the Harbor barrier
START_BUDGET_SEC = 960  # the API waits up to 960 s for the TD start (SL-07)
DEFAULT_LIFETIME = 7200  # SL-01 default
INLINE_OUTPUT_BYTES = 16 * 1024 * 1024  # what an exec's answer holds of each stream
# How long a started sandbox may take until its attestation reads ``verified``. The API reports a
# sandbox as running once it has appraised it, so the first view reads so.
ATTESTATION_WAIT_SECONDS = 60.0
ATTESTATION_POLL_SECONDS = 1.0


@dataclass(frozen=True)
class CommandResult:
    """A finished command: its exit code and its output as text. ``stdout_truncated`` and
    ``stderr_truncated`` say that the stream was longer than the text here."""

    exit_code: int
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False


async def shielded[T](coro: Awaitable[T]) -> T:
    """Run ``coro`` to its end even if the surrounding task is cancelled meanwhile, then raise the
    cancellation, with ``coro``'s own error as its cause."""
    task = asyncio.ensure_future(coro)
    cancelled: asyncio.CancelledError | None = None
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as exc:
            cancelled = exc
        except BaseException:  # noqa: BLE001, S110 - raised below
            pass
    if cancelled is not None:
        raise cancelled from (None if task.cancelled() else task.exception())
    return task.result()


def _truncated(result: Mapping[str, Any], name: str) -> bool:
    """Whether an exec's answer holds less of the stream ``name`` than the command wrote: the
    answer's own flag, or more bytes in all than an answer holds."""
    total = int(result.get(f"{name}_bytes_total") or 0)
    return bool(result.get(f"{name}_truncated")) or total > INLINE_OUTPUT_BYTES


class InlineNamesLoop(asyncio.SelectorEventLoop):
    """An event loop that looks host names up in its own thread. asyncio's own uses a thread pool,
    which takes no work once the interpreter is exiting, when an open sandbox is still deleted."""

    async def getaddrinfo(  # type: ignore[override]
        self,
        host: Any,
        port: Any,
        *,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> Any:
        return socket.getaddrinfo(host, port, family, type, proto, flags)


def _terminal_problem(transcript: Mapping[str, Any], attestation: Mapping[str, Any]) -> str:
    """What the final view of a deleted sandbox lacks."""
    if transcript.get("state") != "complete":
        state = transcript.get("state") or "unreadable"
        return f"the deleted sandbox's transcript is not complete (its state: {state})"
    if attestation.get("state") != "verified":
        state = attestation.get("state") or "unreadable"
        return f"the deleted sandbox's attestation is not verified (its state: {state})"
    return "the deleted sandbox's transcript does not hold every operation this client made"


class SandboxLifecycle:
    """One sandbox. ``config`` names it: ``image`` or ``build_ref``, ``tee``, ``lifetime_seconds``,
    ``workdir`` (``None``: the image's own), ``run`` (hosted only), ``api_url`` and
    ``ca_bundle``. ``holder`` gives the bearer; ``boundary`` is the boundary asked for."""

    platform_fault: ClassVar[type[core.ChutesSandboxError]] = core.ChutesPlatformFault
    scored_failure: ClassVar[type[core.ChutesSandboxError]] = core.ChutesScoredFailure
    request_error: ClassVar[type[core.ChutesSandboxError]] = core.ChutesRequestError

    env: dict[str, str]

    def __init__(
        self,
        config: Any,
        *,
        holder: CredentialHolder = HOLDER,
        boundary: Boundary = ISOLATED_BOUNDARY,
        owns_domain: bool = False,
    ) -> None:
        """``owns_domain``: the shared ``trust_domain`` is one the caller derives rather than one
        named by its user, so the start may close and replace it once its remaining life no longer
        covers this sandbox's (``join_trust_domain``'s ``replace``)."""
        self.config = config
        self.env = {}
        self._holder = holder
        self._owns_domain = owns_domain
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
        self._started_at: float | None = None
        self._create_key: str | None = None
        self._create_body: dict | None = None
        self._image_named = False
        self._listed_build_ref: str | None = None
        self._admitted_image: str | None = None
        # The shared-VM boundary asked for, with its domain's id once ``start`` has joined it,
        # and whether the signed session has passed its TEE and boundary check (before use).
        self._boundary = boundary
        self._session_checked = False
        self._network_hinted = False
        # What the user is told while an image is imported.
        self.say: Callable[[str], object] = LOG.warning
        # The sandbox's view as the terminal check read it.
        self.final_view: dict[str, Any] = {}
        # True when a create's outcome stayed unknown after the same-key replay.
        self.create_unresolved = False

    # ------------------------------------------------------------------------- helpers

    @property
    def classes(self) -> dict[str, type[core.ChutesSandboxError]]:
        """The outcome types this lifecycle raises, by their names in ``errors``."""
        return {
            "ChutesPlatformFault": self.platform_fault,
            "ChutesScoredFailure": self.scored_failure,
            "ChutesRequestError": self.request_error,
        }

    @property
    def _directory(self) -> str:
        """The directory a relative path resolves against."""
        return self.config.workdir or "/"

    def _typed(self, err: core.ChutesSandboxError) -> core.ChutesSandboxError:
        """``err`` as this lifecycle's own type of its name."""
        return core.retyped(err, self.classes)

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
                self.config.api_url, ca_bundle=self.config.ca_bundle, holder=self._holder
            )
        return self._client

    def _bearer(self) -> str | None:
        try:
            return self._client_or_new().bearer()
        except Exception:  # noqa: BLE001 - the client raises the real error on use
            return None

    def _guard(self, env: Mapping[str, str] | None) -> None:
        try:
            refuse_secret_env(
                env, bearer=self._bearer(), registered=self._holder.registered_secrets()
            )
        except SecretEnvRefused as exc:
            if self.sandbox_id is None:
                raise self.request_error("secret_env_refused", str(exc)) from None
            failure = self.scored_failure(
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
            classes=self.classes,
        )
        if record:
            self._failure = self._failure or err
        return err

    def _recorded(self) -> core.ChutesSandboxError:
        """The recorded failure, re-checked against the latest flag."""
        assert self._failure is not None
        self._failure = reclassify(
            self._failure, agent_candidate_started=self._candidate_started, classes=self.classes
        )
        return self._failure

    def _refuse_after_failure(self) -> None:
        """After a recorded lifecycle failure nothing more runs in the sandbox."""
        if self._failure is not None:
            raise self._recorded()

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
            raise self.scored_failure("sandbox_not_running", "the sandbox is not running")
        return self.sandbox_id

    async def _api_failure(
        self, exc: Exception, *, read: str | None = None
    ) -> core.ChutesSandboxError:
        """The failure of an operation; ``read`` is the path of a file that was asked for."""
        if isinstance(exc, ApiError):
            code, message, request_id = exc.error_code, exc.message, exc.request_id
            if code == "file_not_found" and read is not None:
                message = f"there is no file {read!r} in the sandbox"
        else:
            code, message, request_id = "transport_error", str(exc), None
        await self._refresh_flag()
        # Request-scoped refusals (a missing file, process or output) leave the sandbox usable:
        # raised, never recorded, so a caller that tolerates them keeps its sample.
        return self._fail(
            code, message, request_id=request_id, record=code not in REQUEST_SCOPED_CODES
        )

    # --------------------------------------------------------------------------- start

    def _compile_plan(self) -> dict[str, Any]:
        """The sandbox's egress plan, before any request."""
        raise NotImplementedError

    def _refused(self, exc: ApiError) -> core.ChutesSandboxError:
        """The API's refusal of a request before the sandbox exists, with what to do next
        (``hints.refused``) in direct use."""
        message = exc.message
        if self.config.run is None:
            image = self.config.image if self._image_named else None
            message = hints.refused(exc, self._client_or_new(), image=image)
        return self.request_error(
            exc.error_code, message, request_id=exc.request_id, details=exc.details
        )

    def _read_failure(self, exc: ApiError | TransportFailure, read: str) -> core.ChutesSandboxError:
        """A read before the create that failed: a refusal, or a pre-start, retryable fault
        (``hints.failed_read``)."""
        refused, code, message = hints.failed_read(exc, read, self._client_or_new())
        kind = self.request_error if refused else self.platform_fault
        return kind(code, message, request_id=getattr(exc, "request_id", None))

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
            raise self._typed(exc) from None
        except ApiError as exc:
            if exc.status in hints.REQUEST_STATUSES:
                raise self._refused(exc) from None
            raise self.platform_fault(
                exc.error_code, f"trust domain {name}: {exc.message}", request_id=exc.request_id
            ) from None
        except TransportFailure as exc:
            raise self.platform_fault("transport_error", f"trust domain {name}: {exc}") from None
        if domain["state"] != "open":
            raise self.request_error(
                "trust_domain_closed", f"trust domain {name} is {domain['state']}"
            )
        if tee is not None and domain["tee_type"] != tee:
            raise self._typed(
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
        with different shas: ``image_ambiguous``). Any other is found among the account's images,
        or imported (``first_use.usable_image``). A read the site refuses is a refusal
        (``_read_failure``); one that fails, or a ``GET /v1/sets`` its catalog statement does not
        sign (``catalog_unsigned``), is a pre-start, retryable fault. A hosted runtime (``run`` set)
        is given its identity by the runner and looks nothing up."""
        self._listed_build_ref = None
        self._admitted_image = None
        if self.config.run is not None or self.config.build_ref is not None:
            return
        image = self.config.image
        try:
            doc = await served_sets(client)
        except (ApiError, TransportFailure) as exc:
            raise self._read_failure(exc, "GET /v1/sets") from None
        except CatalogUnsigned as exc:
            raise self.platform_fault(exc.error_code, exc.message) from None
        try:
            source = upstream_build_source(doc, image)
        except core.ChutesRequestError as exc:
            raise self.request_error(exc.error_code, exc.message) from None
        if source is not None:
            self._listed_build_ref = source[1]
            return
        try:
            self._admitted_image = await usable_image(client, image, say=self.say)
        except core.ChutesSandboxError as exc:
            raise self._typed(exc) from None

    async def start(self) -> None:
        self._guard(self.env)
        self._plan = self._compile_plan()
        client = self._client_or_new()
        await self._resolve_image(client)
        await self._join_domain(client)
        self._create_body = self._create_body_for()
        self._image_named = "image" in self._create_body
        self._create_key = new_key()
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
            raise self.platform_fault(
                exc.error_code, exc.message, request_id=exc.request_id
            ) from None
        except TransportFailure as exc:
            if not exc.sent:
                raise self.platform_fault("transport_error", str(exc)) from None
            outcome = await shielded(self._orphan_cleanup())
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
            if self.config.workdir is not None:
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
            await shielded(self._delete_then_refresh())
            raise
        except core.ChutesSandboxError:
            await shielded(self._delete())
            raise
        except (ApiError, TransportFailure) as exc:
            failure = await self._api_failure(exc)
            await shielded(self._delete())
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
                self._failure = self._failure or self.scored_failure(
                    "delete_failed", "the sandbox could not be deleted", sandbox_id=self.sandbox_id
                )
            return self._fail(code, message)
        if outcome.resolved:
            return self.platform_fault(code, message)
        failure = self.scored_failure(code, f"create outcome unresolved: {message}")
        self._failure = self._failure or failure
        return failure

    # ------------------------------------------------------------------------------------ run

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

    async def execute(
        self, argv: list[str], env: Mapping[str, str], *, timeout: int | None = None
    ) -> CommandResult:
        """Run ``argv`` in the workdir (the image's own when the config names none), with ``env``
        and nothing merged into it, for at most ``timeout`` seconds and the sandbox's remaining
        life. A command cut at ``timeout`` exits 124, one a signal ended 128 plus the signal."""
        self._guard(env)
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        client = self._client_or_new()
        exec_id = new_key().replace("-", "")
        remaining = self._remaining()
        try:
            result = await client.exec(
                sandbox_id,
                list(argv),
                env=env or None,
                cwd=self.config.workdir,
                timeout_seconds=remaining if timeout is None else min(timeout, remaining),
                exec_id=exec_id,
            )
        except asyncio.CancelledError:
            await shielded(self._kill(exec_id))
            raise
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        self._log_exec(list(argv), result)
        if result.get("signal") and not (timeout is not None and result.get("timed_out")):
            code = 128 + int(result["signal"])
        elif result.get("timed_out"):
            code = 124
        else:
            raw_code = result.get("exit_code")
            code = int(raw_code) if raw_code is not None else 1
        return CommandResult(
            code,
            result.get("stdout") or "",
            result.get("stderr") or "",
            stdout_truncated=_truncated(result, "stdout"),
            stderr_truncated=_truncated(result, "stderr"),
        )

    def network_hint(self, result: CommandResult, form: str) -> str | None:
        """What to do when a failed command could not look up a host name (``hints.no_network``;
        ``form`` shows where hosts are allowed): once for a sandbox, its first time."""
        if self._network_hinted or result.exit_code == 0:
            return None
        text = hints.no_network(result.stderr + result.stdout, self._plan, self._phase, form)
        self._network_hinted = text is not None
        return text

    async def _kill(self, exec_id: str) -> None:
        with contextlib.suppress(Exception):
            await self._client_or_new().kill(self._require_sandbox(), exec_id)

    # ---------------------------------------------------------------------------------- files

    def _path(self, path: str) -> str:
        """A relative path resolves against the workdir (``_directory``), never against ``/``, and
        the result is sent in sandboxd's form (``archives.sandbox_path``): ``/app/data//x.txt/``
        as ``/app/data/x.txt``. A path that names the root, whose ``..`` climbs above it, or that
        sandboxd refuses is refused with ``invalid_request`` before any request and not recorded
        as the sandbox's failure: nothing was sent and the sandbox stays usable."""
        joined = path if path.startswith("/") else posixpath.join(self._directory, path)
        try:
            return sandbox_path(joined)
        except core.ChutesRequestError as exc:
            raise self._fail(exc.error_code, exc.message, record=False) from None

    async def fetch(self, path: str, max_bytes: int | None = None) -> bytes:
        """The file at ``path`` (as ``_path`` resolves it), by ``GET /files``. With ``max_bytes``,
        a file whose ``GET /stat`` size is larger is refused without a transfer, and one that grew
        past it since is refused after it: ``payload_too_large``, raised but never recorded, so
        the sandbox stays usable, as for a missing file."""
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        client = self._client_or_new()
        try:
            if max_bytes is not None:
                info = await client.stat(sandbox_id, path)
                if info.get("is_file") and int(info.get("size") or 0) > max_bytes:
                    raise self._over_cap(path, max_bytes)
            fetched = await client.get_file(sandbox_id, path)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc, read=path) from None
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

    async def _make_directory(self, directory: str) -> None:
        await self.execute(["mkdir", "-p", directory], {})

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
        await self._make_directory(directory)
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

    # ------------------------------------------------------------------------------- teardown

    async def _delete(self) -> None:
        if self.sandbox_id is None or self._deleted:
            return
        try:
            # The key that made a sandbox finds it, ended or not, so a 404 does not say it is gone.
            self._deleted = await self._client_or_new().delete_sandbox(self.sandbox_id) is not None
        except Exception as exc:  # noqa: BLE001 - recorded, raised by teardown
            LOG.debug("delete failed for %s: %s", self.sandbox_id, type(exc).__name__)
        if not self._deleted:
            self._failure = self._failure or self.scored_failure(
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
        self.final_view = view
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
            detail = _terminal_problem(transcript, attestation)
        if flag is False:
            # A setup phase has its own commands.
            setup = (self._plan or {}).get("setup") is not None
            unused = "Its agent never started" if setup else "No command ran in it"
            raise self.platform_fault(
                code, f"{detail}. {unused}: try again", sandbox_id=self.sandbox_id
            )
        raise self.scored_failure(
            code, f"{detail}. Do not use its results", sandbox_id=self.sandbox_id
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
        """The TEE and boundary check before a direct sandbox's first use: its signed session
        must name its view's TEE and the boundary asked for, from one read of the attestation
        view, which the terminal check then does not repeat. A mismatch closes the sandbox first,
        and so does an attestation view of a shared sandbox that cannot be read. An isolated
        sandbox whose attestation view cannot be read, or whose attestation does not read
        ``verified`` at its start, is used all the same: the terminal check makes the check then,
        and fails without a verified attestation."""
        if self.config.run is not None:
            return
        shared = self._boundary.shared
        if not shared and (view.get("attestation") or {}).get("state") != "verified":
            return
        failure = await self._session_failure(client, view)
        if failure is None or (failure[0] == "verdict_unbound" and not shared):
            return
        raise self._closed_before_use(*failure)

    async def _require_verified(self, client: SandboxClient, view: dict[str, Any]) -> None:
        """Hold the sandbox to a ``verified`` attestation, then to its signed session, before
        anything runs in it; the start deletes one that is refused here. A state that is not final
        is read again for ``ATTESTATION_WAIT_SECONDS``."""
        assert self.sandbox_id is not None
        now = asyncio.get_running_loop().time
        deadline = now() + ATTESTATION_WAIT_SECONDS
        while (state := (view.get("attestation") or {}).get("state")) != "verified":
            if state == "failed":
                raise self._unused("attestation_failed", "the sandbox's attestation failed")
            if now() >= deadline:
                raise self._unused(
                    "verdict_unbound",
                    f"the sandbox's attestation was not verified within {ATTESTATION_WAIT_SECONDS:g}"
                    f" seconds of its start (it reads {state!r})",
                )
            await asyncio.sleep(ATTESTATION_POLL_SECONDS)
            view = await client.get_sandbox(self.sandbox_id)
        failure = await self._session_failure(client, view)
        if failure is None:
            return
        if failure[0] == "verdict_unbound":
            raise self._unused(*failure)
        raise self._closed_before_use(*failure)

    def _unused(self, code: str, problem: str) -> core.ChutesSandboxError:
        """The refusal of a sandbox in which nothing has run: another one may be created."""
        err = self.platform_fault(
            code,
            f"{problem}. Nothing has run in it: try again",
            sandbox_id=self.sandbox_id,
        )
        self._failure = self._failure or err
        return err

    def _closed_before_use(self, code: str, message: str) -> core.ChutesSandboxError:
        """A mismatch found before the sandbox's first use (it is then deleted):
        ``boundary_mismatch`` is a pre-start ``ChutesPlatformFault`` whatever the flag says
        (nothing has run in it, and nothing a candidate does can cause it), and a
        container-runtime mismatch a ``ChutesScoredFailure`` (a trust failure, never retried;
        ``core.closed_before_use``); any other code is classified by the flag, as the
        view's TEE check is."""
        if code != BOUNDARY_MISMATCH:
            return self._fail(code, message)
        err = core.closed_before_use(message, sandbox_id=self.sandbox_id, classes=self.classes)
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
            await shielded(client.delete_sandbox(str(view["id"])))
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
        await self._delete()
        await self._verdict()

    async def _verdict(self) -> None:
        """Raise the recorded failure, else make the terminal-evidence check, once."""
        if self._failure is not None:
            # Re-check a retained failure against the final flag before exposing it, so a
            # pre-start fault recorded before a later start is never raised as retryable.
            if isinstance(self._failure, core.ChutesPlatformFault):
                await self._refresh_flag()
            raise self._recorded()
        if self.sandbox_id is not None and not self._checked:
            self._checked = True
            await self._terminal_check()

    async def teardown(self) -> None:
        """Shielded: DELETE is always attempted, then a recorded failure is raised;
        otherwise the terminal-evidence check."""
        await shielded(self._teardown())

    def cleanup(self) -> None:
        """A synchronous DELETE that never raises (verifiers' atexit backstop)."""
        if self.sandbox_id is None or self._deleted:
            return
        sandbox_id = self.sandbox_id

        def _go() -> None:
            async def _delete() -> None:
                # The first client's address and credential: the key saved on this computer may be
                # another one now.
                used, holder = self._client_or_new(), CredentialHolder()
                holder.set_token(used.bearer())
                client = SandboxClient(
                    used.base_url,
                    ca_bundle=self.config.ca_bundle,
                    holder=holder,
                    max_attempts=2,
                )
                try:
                    await client.delete_sandbox(sandbox_id)
                finally:
                    await client.aclose()

            with contextlib.suppress(Exception):
                asyncio.run(_delete(), loop_factory=InlineNamesLoop)

        thread = threading.Thread(target=_go, daemon=True)
        thread.start()
        thread.join(timeout=60)
        self._deleted = True
