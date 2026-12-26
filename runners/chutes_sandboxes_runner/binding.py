"""A sandbox's life from the runner TD's side.

``RunnerClient`` is the run's recording client (the recorder hook, base URL and CA
from the SL-19 handover). Over its calls it adds four stages for every sandbox a create
allocates, each with its own runner record:

1. **Allocation**: the create call (accept, outcome; a recovery its own pair). The create's
   ``Idempotency-Key`` is 32 lowercase hex (``request_id: "create:<key>"``).
2. **Admission and binding**: after the running wait (view reads, not operations), the session is
   read from the sandbox API's attestation view (a passing verdict only) and the **pre-use
   check** runs: the session's ``caller_kind``, ``role``, ``run_id`` and ``trial_id``, the image
   identity against the spec's task identity and the create's image field, the plan digest
   against the create's and the spec's plan, ``process.requested`` and the lifetime against the
   create, and the whole ``runtime`` block against the one the shared rule (``expected_runtime``)
   derives from the task image's verified build record or import row, as the runner image bakes
   them (J5's checks), in the runtime policy set of the session's version (v2 for a v3 or
   isolated v4 session; a shared v4 session's slot class's runtime policy v3), and under a run
   spec v2 or v3 the session's version and TEE against the spec's ``tee_type`` (J12); under a run
   spec v3 also the session's signed ``boundary`` against the spec's: its mode (the class of its
   shape), and for a shared VM its slot class and its trust domain, the spec's run or the
   runner's trial (J14 rules 3 and 4). Under a run spec v4 (the OpenShell variant) an agent TD is
   a v5 session and its plan is the plan v2 the runner derives itself:
   ``variant.RunnerRelay.problems`` (the hosted policy, the ``run-relay`` provider, the pin
   table's OpenShell release, the relay naming this runner), and the trial's relay token is
   sealed to it and installed (``RunnerRelay.admit``: the runner's own live attestation check)
   before ``sandbox_bound``; either failing is ``binding_mismatch``. Under a run spec in
   installed-CLI root mode (``root_mode``) an agent TD is a v4 session naming the spec's
   ``agent_mode`` whose plan is the plan v2 of the spec's agent plan with this runner's relay
   (``root_mode.RootModeRelay.problems``), and the trial's relay token is minted and opened on the
   relay (``RootModeRelay.admit``) before ``sandbox_bound``; every other TD of any run names no
   ``agent_mode``. It passes:
   ``sandbox_bound``, once, before the first operation (the recorder refuses an SL-08 operation
   on a sandbox before it). It fails: ``trial_latch {binding_mismatch, sandbox_id}``, then
   ``sandbox_unadmitted {binding_mismatch}``, and the sandbox is refused pre-start
   (``BindingRefused``), so the adapters delete it. A sandbox that does not reach ``running``:
   ``sandbox_unadmitted {not_running}`` right after the wait, with the API's view state and error
   code as received.
3. **Failure**: an allocated sandbox with neither record gets ``sandbox_unadmitted {abandoned}``
   immediately before its first delete (a recovered create included).
4. **Cleanup**: the runner's delete (``close:<sandbox_id>``).

The secret scan of sandbox calls: an upload's body and an exec's or process's argv and
env values are scanned for the provider key and the run credential (and a root-mode trial's relay
token) before the accept; a hit appends ``trial_latch {secret_in_body}`` and sends nothing. After
that scan, the one exec a root-mode trial's token is placed in gets it
(``root_mode.RootModeRelay.place_token``: its agent TD's Claude Code exec, whose env names the
placeholder). ``api_refused_details`` names, for a
trial's claim, the runner TD and the seq of each refused outcome (J7). ``LoopBridge`` lets
another event loop (a session's own thread) append through the run's one recorder.
"""

from __future__ import annotations

import asyncio
import inspect
import re
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from chutes_sandboxes.archives import UPLOAD_EXPANDED_MAX_BYTES
from chutes_sandboxes.client import ApiError, SandboxClient, TransportFailure
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.results import detail

BINDING_MISMATCH = "binding_mismatch"
# A code the runner keeps from the sandbox API's view of a sandbox it did not admit (its error
# code, and the start failure's ``details.td_code`` and ``details.reason``): a short lowercase
# code, never text.
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def view_code(value: Any) -> str | None:
    """``value`` when it is a code (``_CODE``), else None."""
    return value if isinstance(value, str) and _CODE.fullmatch(value) else None


class BindingRefused(ApiError):
    """The pre-use check refused a sandbox (local; no request is sent). The adapters treat it
    like the sandbox API's refusal of the start: pre-start, and the sandbox is deleted."""

    def __init__(self, sandbox_id: str, problems: Sequence[str]) -> None:
        super().__init__(409, BINDING_MISMATCH, "the sandbox's session does not bind to the run")
        self.sandbox_id = sandbox_id
        self.problems = list(problems)


class SecretRefused(ApiError):
    """A sandbox call whose body, argv or env carries the provider key or the run credential;
    nothing is sent."""

    def __init__(self) -> None:
        super().__init__(400, "secret_env_refused", "a run secret in the request")


def tar_plain(data: bytes) -> bytes:
    """What sandboxd expands from a ``PUT /tar`` body: a gzip body's plain tar, else the body
    itself. The SDK's writers gzip a file or directory that does not fit one plain upload, so
    the secret scan reads the plain tar, where a file's bytes are contiguous. A
    body that is not valid gzip, or expands past sandboxd's 256 MiB cap, is refused as sandboxd
    would refuse it, before anything is sent."""
    if not data.startswith(b"\x1f\x8b"):
        return data
    plain, rest = bytearray(), data
    try:
        while rest:
            stream = zlib.decompressobj(wbits=31)
            plain += stream.decompress(rest, UPLOAD_EXPANDED_MAX_BYTES + 1 - len(plain))
            if stream.unconsumed_tail or len(plain) > UPLOAD_EXPANDED_MAX_BYTES:
                raise ApiError(413, "payload_too_large", "the archive expands past 256 MiB")
            if not stream.eof:
                raise ApiError(400, "invalid_request", "the gzip body is truncated")
            rest = stream.unused_data
    except zlib.error:
        raise ApiError(400, "invalid_request", "the body is not valid gzip") from None
    return bytes(plain)


@dataclass
class Bindings:
    """Run-wide binding state, shared by every client of the run (a sibling client on
    another event loop included). ``tasks`` maps a trial to its spec task (``open_trial``); ``bodies`` a
    sandbox to its create body; ``observed`` to the last view state read; ``disposed`` the
    sandboxes with ``sandbox_bound`` or ``sandbox_unadmitted``; ``sessions`` the session digest
    of a sandbox the runner read but never bound (the manifest lists it). ``builds`` (by record
    sha256) and ``imports`` (by import id) are the task images' metadata the runtime block is
    derived from. ``unadmitted`` maps a sandbox with ``sandbox_unadmitted`` to that record's
    reason, observed state and error code, and the start failure's ``td_code`` and ``reason``
    from the sandbox API's view (``error.details``), each a code or None (``view_code``): what a
    trial's claim names when its agent sandbox was created and its candidate never started."""

    spec: Mapping[str, Any]
    runner_sandbox_id: str
    secrets: tuple[bytes, ...] = ()
    pre_use_check: bool = True
    builds: Mapping[str, Any] = field(default_factory=dict)
    imports: Mapping[str, Any] = field(default_factory=dict)
    tasks: dict[str, Mapping[str, Any]] = field(default_factory=dict)
    bodies: dict[str, Mapping[str, Any]] = field(default_factory=dict)
    observed: dict[str, str] = field(default_factory=dict)
    disposed: set[str] = field(default_factory=set)
    sessions: dict[str, str] = field(default_factory=dict)
    unadmitted: dict[str, dict[str, str | None]] = field(default_factory=dict)
    # A variant run's relay (``variant.RunnerRelay``) and each trial's gate it serves.
    variant: Any = None
    gates: dict[str, Any] = field(default_factory=dict)

    def open_trial(self, trial_id: str, task: Mapping[str, Any], gate: Any = None) -> None:
        self.tasks[trial_id] = task
        if gate is not None:
            self.gates[trial_id] = gate

    def secret_in(self, *parts: Any) -> bool:
        blobs = [p if isinstance(p, bytes) else str(p).encode() for p in parts if p is not None]
        return any(secret in blob for secret in self.secrets for blob in blobs)


def verified_document(view: Mapping[str, Any]) -> dict[str, Any] | None:
    """The session document of an SL-10 attestation view whose verdict passed (never the session
    the sandbox API retained from a failed verification)."""
    verdict = view.get("verdict")
    if not isinstance(verdict, Mapping) or verdict.get("result") != "pass":
        return None
    document = (view.get("session") or {}).get("document")
    return document if isinstance(document, dict) else None


def pre_use_problems(
    session: Mapping[str, Any],
    *,
    params: Mapping[str, Any],
    spec: Mapping[str, Any],
    trial_id: str,
    task: Mapping[str, Any] | None,
    builds: Mapping[str, Any],
    imports: Mapping[str, Any],
    variant: Any = None,
) -> list[str]:
    """The pre-use check (stage 2): the names of the checks ``session`` fails against the
    create's recorded ``params`` (``create_view``), the run's spec, the trial's task and the
    runtime block the shared rule derives from the identity's build record or import row
    (``builds``, ``imports``). Empty when it binds. The same checks as J5, the runtime
    as J5 derives it (``session_runtime``), under a run spec v2 or v3 J12's: a session of the
    spec's version (v3, v4) whose ``tee_type`` is the spec's, and under a run spec v3 the
    boundary check (``boundary_problems``). Under a run spec v4 (the OpenShell variant, J12's v5
    sessions) the boundary check too, and the session's plan and
    OpenShell block are the variant's (``variant``: the run's ``RunnerRelay``; without one the
    check fails). A runtime that cannot be established is a failed check. The session's signed
    posture is exactly the standard profile's, or for an agent sandbox of a task whose spec entry
    names a security profile exactly that profile's (``posture_ok``)."""
    problems: list[str] = []

    def need(ok: bool, name: str) -> None:
        if not ok:
            problems.append(name)

    run = params.get("run") or {}
    role = run.get("role")
    identity = ((task or {}).get("images") or {}).get(role)
    plans = (spec.get("egress") or {}).get("plans") or {}
    image = session.get("task_image") or {}
    egress = session.get("egress") or {}
    need(session.get("caller_kind") == "runner", "caller_kind")
    need(session.get("role") == role, "role")
    need(session.get("run_id") == spec.get("run_id"), "run_id")
    need(session.get("trial_id") == trial_id, "trial_id")
    need(
        dict(run) == {"run_id": spec.get("run_id"), "trial_id": trial_id, "role": role},
        "run binding",
    )
    shape = ss.run_spec_shape(spec)
    if shape == ss.RUN_SPEC_SCHEMA_V4:
        # The variant: the session's plan is the plan v2 the runner derives (the create posted
        # the spec's plan), and its OpenShell block binds to this runner's relay.
        problems += variant.problems(session, params) if variant is not None else ["relay"]
    elif role == "agent" and ss.spec_root_mode(spec):
        # Installed-CLI root mode: the spec's agent plan with this runner's relay, and the
        # spec's agent_mode (the run's relay: ``root_mode.RootModeRelay``).
        problems += variant.problems(session, params) if variant is not None else ["relay"]
    else:
        need(egress.get("plan_sha256") == params.get("plan_sha256"), "plan_sha256")
        need(
            plans.get(role) is not None
            and ss.canonical_sha256(plans[role]) == egress.get("plan_sha256"),
            "spec plan",
        )
        need(ss.AGENT_MODE_KEY not in session, "agent_mode")
    need(params.get("process") == (session.get("process") or {}).get("requested"), "process")
    need(params.get("lifetime_seconds") == session.get("lifetime_max_seconds"), "lifetime")
    session_of_spec = ss.RUN_SESSION_SCHEMAS.get(str(spec.get("schema")))
    if session_of_spec is not None:
        # J12's rule for a TD of a run spec of v2's shape or later: a session of the spec's
        # version (the shared module's RUN_SESSION_SCHEMAS) in the spec's TEE.
        need(
            session.get("schema") == session_of_spec
            and session.get("tee_type") == spec.get("tee_type"),
            "tee_type",
        )
    if shape in (ss.RUN_SPEC_SCHEMA_V3, ss.RUN_SPEC_SCHEMA_V4, ss.RUN_SPEC_SCHEMA_V5):
        problems += boundary_problems(session, spec=spec, trial_id=trial_id)
    if not isinstance(identity, Mapping):
        problems.append("image identity")
        return problems
    need(image.get("repository") == identity.get("repository"), "image repository")
    need(image.get("manifest_digest") == identity.get("manifest_digest"), "image digest")
    if identity.get("kind") == "build":
        brs = identity.get("build_record_sha256")
        need(image.get("build_record_sha256") == brs, "build record")
        need(params.get("image") == {"build_ref": brs}, "create image")
    else:
        need(image.get("build_record_sha256") is None, "build record")
        need(image.get("upstream_reference") == identity.get("source_reference"), "source")
        reference = f"{identity.get('repository')}@{identity.get('manifest_digest')}"
        need(params.get("image") == {"image": reference}, "create image")
    expected = session_runtime(
        session, identity, spec=spec, task=task, builds=builds, imports=imports
    )
    need(expected is not None and session.get("runtime") == expected, "runtime")
    need(posture_ok(session, role=role, task=task), "posture")
    return problems


def posture_ok(session: Mapping[str, Any], *, role: Any, task: Mapping[str, Any] | None) -> bool:
    """Whether a session's posture is exactly the one its role and the spec's ``task`` give it
    (``ss.posture_problem``): the task's security profile for an agent sandbox, else the standard
    profile. An unknown profile, an explicit null included, is no match."""
    try:
        profile = ss.task_security_profile(task) if role == "agent" else None
    except ss.SessionError:
        return False
    return ss.posture_problem(session, profile) is None


def boundary_problems(
    session: Mapping[str, Any], *, spec: Mapping[str, Any], trial_id: str
) -> list[str]:
    """The runner's boundary check of one TD of a run spec v3 (J14 rules 3 and 4 for
    the TD): the names of the checks the session's signed ``boundary`` fails against
    the spec's. Empty when it binds.

    * ``boundary``: the session's mode is the spec's and the class of the session's shape
      (``SHAPES_V4``); an isolated session names no member, slot or trust domain;
    * ``slot class``: a shared session's slot class is the spec's;
    * ``trust domain``: a shared session's trust domain is of the spec's scope, and its id is
      ``trust_domain_id`` over the spec's run (and, in trial scope, the runner's own trial).

    The co-tenants of a shared TD (J14 rule 5) are the member ledger's, which the runner never
    reads: the shared evaluator checks them against the run's dispositions, and the runner gives
    every sandbox it allocates one (``sandbox_bound`` or ``sandbox_unadmitted``)."""
    problems: list[str] = []
    boundary = spec.get("boundary")
    signed = session.get("boundary")
    mode = boundary.get("mode") if isinstance(boundary, Mapping) else None
    platform = session.get("platform")
    machine = platform.get("machine_type") if isinstance(platform, Mapping) else None
    shape = ss.SHAPES_V4.get((str(session.get("tee_type")), str(machine)))
    if (
        mode not in ss.BOUNDARY_MODES
        or not isinstance(signed, Mapping)
        or signed.get("mode") != mode
        or shape is None
        or shape["class"] != mode
    ):
        return ["boundary"]
    if mode == "isolated":
        if signed != ss.ISOLATED_BOUNDARY:
            problems.append("boundary")
        return problems
    assert isinstance(boundary, Mapping)
    slot, domain = signed.get("slot"), signed.get("trust_domain")
    slot_class = slot.get("class") if isinstance(slot, Mapping) else None
    if slot_class != boundary.get("slot_class"):
        problems.append("slot class")
    scope = boundary.get("scope")
    run_id = spec.get("run_id")
    try:
        parts = (run_id,) if scope == "run" else (run_id, trial_id)
        expected: str | None = ss.trust_domain_id(scope, *parts)
    except ss.SessionError:
        expected = None
    if (
        not isinstance(domain, Mapping)
        or domain.get("kind") != scope
        or expected is None
        or domain.get("id") != expected
    ):
        problems.append("trust domain")
    return problems


def session_runtime(
    session: Mapping[str, Any],
    identity: Mapping[str, Any],
    *,
    spec: Mapping[str, Any],
    task: Mapping[str, Any] | None = None,
    builds: Mapping[str, Any],
    imports: Mapping[str, Any],
) -> dict | None:
    """The ``runtime`` block the spec implies for a TD, as J5 reads it: a shared v4 TD's is the
    runtime policy v3 of the run spec v3 boundary's slot class (none when the spec names no
    shared boundary), whatever storage class the spec's ``task`` names; any other TD's is
    ``expected_runtime`` of its image, in that storage class (``ss.task_storage_class``), in the
    runtime policy set of its session's version (``runtime_schema``). None when it cannot be
    established, and for either when the task names a class the shared module does not know, an
    explicit null included."""
    try:
        storage_class = ss.task_storage_class(task)
    except ss.SessionError:
        return None
    signed = session.get("boundary")
    if session.get("schema") == ss.SESSION_SCHEMA_V4 and (
        isinstance(signed, Mapping) and signed.get("mode") == "shared_vm"
    ):
        boundary = spec.get("boundary")
        if not isinstance(boundary, Mapping) or boundary.get("mode") != "shared_vm":
            return None
        slot_class = boundary.get("slot_class")
        if not isinstance(slot_class, str) or slot_class not in ss.RUNTIME_POLICIES_V3:
            return None
        return ss.slot_runtime(slot_class)
    return ss.expected_runtime(
        identity, builds, imports, schema=runtime_schema(session), storage_class=storage_class
    )


def runtime_schema(session: Mapping[str, Any]) -> str:
    """The runtime policy set a session's ``runtime`` block names, as J5 reads it: runtime
    policy v2 for a v3 session and an isolated v4 one (a shared v4 session names its slot
    class's runtime policy v3, ``session_runtime``) and a v5 one (the OpenShell variant's
    isolated TD: its workload's runtime), v1 for a v1 session."""
    if session.get("schema") in (ss.SESSION_SCHEMA_V3, ss.SESSION_SCHEMA_V4, ss.SESSION_SCHEMA_V5):
        return ss.RUNTIME_SCHEMA_V2
    return ss.RUNTIME_SCHEMA


def bound_data(
    session: Mapping[str, Any], *, sandbox_id: str, trial_id: str, role: str, identity: Any
) -> rec.Rec:
    """``sandbox_bound`` for a session: its own caller kind, digest and plan digest, the spec's
    identity for the role."""
    return rec.sandbox_bound(
        trial_id=trial_id,
        sandbox_id=sandbox_id,
        role=role,
        caller_kind=session.get("caller_kind"),  # type: ignore[arg-type]
        session_sha256=ss.session_sha256(session),
        image=identity,
        plan_sha256=(session.get("egress") or {}).get("plan_sha256"),  # type: ignore[arg-type]
    )


class RunnerClient(SandboxClient):
    """The run's recording client with the binding and lifecycle stages."""

    def __init__(self, *args: Any, bindings: Bindings, **kwargs: Any) -> None:
        self._args, self._kwargs = args, dict(kwargs)
        super().__init__(*args, **kwargs)
        self.bindings = bindings
        if self.recorder is None:
            raise ValueError("the runner's client records every call")

    def set_capacity_wait(self, seconds: float) -> None:
        """This client's capacity wait for every later create, its siblings' too
        (``child.capacity_wait_of``: a card_mode run's longer wait)."""
        self.capacity_wait_seconds = float(seconds)
        self._kwargs["capacity_wait_seconds"] = float(seconds)

    def sibling(self, recorder: Any) -> RunnerClient:
        """The same client for another event loop (a session's own thread), appending through
        ``recorder`` (a ``LoopBridge`` to the run's recorder) and sharing the bindings."""
        kwargs = dict(self._kwargs, recorder=recorder)
        return RunnerClient(*self._args, bindings=self.bindings, **kwargs)

    @property
    def _rec(self) -> Any:
        recorder = self.recorder
        assert recorder is not None
        return recorder

    # -- stage 1: allocation

    async def create_sandbox(
        self, body: dict[str, Any], *, idempotency_key: str, wait_for_capacity: bool = True
    ) -> dict:
        view = await super().create_sandbox(
            body, idempotency_key=idempotency_key, wait_for_capacity=wait_for_capacity
        )
        sandbox_id = str(view["id"])
        self.bindings.bodies.setdefault(sandbox_id, body)
        self.bindings.observed[sandbox_id] = str(view.get("state") or "starting")
        return view

    async def get_sandbox(
        self, sandbox_id: str, *, wait_for: str | None = None, timeout_seconds: int | None = None
    ) -> dict[str, Any]:
        view = await super().get_sandbox(
            sandbox_id, wait_for=wait_for, timeout_seconds=timeout_seconds
        )
        if isinstance(view.get("state"), str):
            self.bindings.observed[sandbox_id] = view["state"]
        return view

    # -- stage 2: admission and binding

    async def wait_running(self, sandbox_id: str, *, budget_seconds: float) -> dict[str, Any]:
        view = await super().wait_running(sandbox_id, budget_seconds=budget_seconds)
        if sandbox_id in self.bindings.disposed:
            return view
        trial_id = self._rec.trial_of.get(sandbox_id)
        if trial_id is None:
            return view
        if view.get("state") != "running":
            error = view.get("error") if isinstance(view.get("error"), Mapping) else {}
            details = error.get("details") if isinstance(error.get("details"), Mapping) else {}
            await self._unadmitted(
                trial_id,
                sandbox_id,
                "not_running",
                view.get("state"),
                error.get("error_code"),
                td_code=details.get("td_code"),
                td_reason=details.get("reason"),
            )
            return view
        await self._bind(trial_id, sandbox_id)
        return view

    async def _unadmitted(
        self,
        trial_id: str,
        sandbox_id: str,
        reason: str,
        state: Any,
        error_code: Any,
        *,
        td_code: Any = None,
        td_reason: Any = None,
    ) -> None:
        await self._rec.append(
            rec.sandbox_unadmitted(
                trial_id=trial_id,
                sandbox_id=sandbox_id,
                reason=reason,
                observed_state=state if isinstance(state, str) else None,
                error_code=error_code if isinstance(error_code, str) else None,
            )
        )
        self.bindings.unadmitted[sandbox_id] = {
            "reason": view_code(reason),
            "state": view_code(state),
            "error_code": view_code(error_code),
            "td_code": view_code(td_code),
            "td_reason": view_code(td_reason),
        }
        # Disposed once its record is in the chain: a sandbox whose record was not appended
        # still has neither, so its delete is preceded by ``abandoned`` (stage 3).
        self.bindings.disposed.add(sandbox_id)

    async def _bind(self, trial_id: str, sandbox_id: str) -> None:
        bindings = self.bindings
        body = bindings.bodies.get(sandbox_id) or {}
        task = bindings.tasks.get(trial_id)
        params: Mapping[str, Any] = {}
        try:
            params = ss.create_view(body)
        except ss.SessionError:
            params = {}
        role = (params.get("run") or {}).get("role")
        identity = ((task or {}).get("images") or {}).get(role)
        view: Mapping[str, Any] = {}
        try:
            view = await self.attestation(sandbox_id)
            document = verified_document(view)
        except (ApiError, TransportFailure):
            document = None
        if document is None:
            problems = ["no verified session"]
        elif bindings.pre_use_check:
            problems = pre_use_problems(
                document,
                params=params,
                spec=bindings.spec,
                trial_id=trial_id,
                task=task,
                builds=bindings.builds,
                imports=bindings.imports,
                variant=bindings.variant,
            )
        else:
            problems = []
        if (
            not problems
            and document is not None
            and document.get("role") == "agent"
            and (document.get("schema") == ss.SESSION_SCHEMA_V5 or ss.root_mode_session(document))
        ):
            # The variant's agent TD: the trial's relay token, sealed by this runner to the
            # session it checked itself, installed before any use. A root-mode agent TD: the
            # trial's token minted and served (``root_mode.RootModeRelay.admit``).
            problems = (
                await bindings.variant.admit(
                    self,
                    trial_id=trial_id,
                    sandbox_id=sandbox_id,
                    view=view,
                    gate=bindings.gates.get(trial_id),
                    bindings=bindings,
                )
                if bindings.variant is not None
                else ["relay"]
            )
        if problems:
            if document is not None:
                bindings.sessions[sandbox_id] = ss.session_sha256(document)
            await self._rec.append(
                rec.trial_latch(trial_id=trial_id, reason=BINDING_MISMATCH, sandbox_id=sandbox_id)
            )
            await self._unadmitted(
                trial_id, sandbox_id, BINDING_MISMATCH, bindings.observed.get(sandbox_id), None
            )
            raise BindingRefused(sandbox_id, problems)
        assert document is not None and isinstance(role, str)
        await self._rec.append(
            bound_data(
                document, sandbox_id=sandbox_id, trial_id=trial_id, role=role, identity=identity
            )
        )
        bindings.disposed.add(sandbox_id)

    # -- stage 3 and 4: failure and cleanup

    async def delete_sandbox(self, sandbox_id: str) -> dict[str, Any] | None:
        trial_id = self._rec.trial_of.get(sandbox_id)
        if trial_id is not None and sandbox_id not in self.bindings.disposed:
            await self._unadmitted(
                trial_id,
                sandbox_id,
                "abandoned",
                self.bindings.observed.get(sandbox_id, "starting"),
                None,
            )
        return await super().delete_sandbox(sandbox_id)

    # -- the secret scan of sandbox calls

    async def _scan(self, sandbox_id: str, *parts: Any) -> None:
        if not self.bindings.secret_in(*parts):
            return
        trial_id = self._rec.trial_of.get(sandbox_id)
        if trial_id is not None:
            await self._rec.append(
                rec.trial_latch(trial_id=trial_id, reason="secret_in_body", sandbox_id=sandbox_id)
            )
        raise SecretRefused()

    async def exec(
        self, sandbox_id: str, argv: list[str], *, env: Mapping[str, str] | None = None, **kw: Any
    ) -> dict[str, Any]:
        await self._scan(sandbox_id, *argv, *(env or {}).values())
        # A root-mode trial's token, in its agent's Claude Code exec only (after the scan).
        place = getattr(self.bindings.variant, "place_token", None)
        if callable(place):
            env = place(sandbox_id, env)
        return await super().exec(sandbox_id, argv, env=env, **kw)

    async def start_process(
        self,
        sandbox_id: str,
        argv: list[str],
        *,
        env: Mapping[str, str] | None = None,
        **kw: Any,
    ) -> dict[str, Any]:
        await self._scan(sandbox_id, *argv, *(env or {}).values())
        return await super().start_process(sandbox_id, argv, env=env, **kw)

    async def put_file(
        self, sandbox_id: str, path: str, data: bytes, *, mode: int | None = None
    ) -> dict[str, Any]:
        await self._scan(sandbox_id, data)
        return await super().put_file(sandbox_id, path, data, mode=mode)

    async def file_put(
        self, sandbox_id: str, path: str, data: bytes, *, mode: int | None = None
    ) -> dict[str, Any]:
        await self._scan(sandbox_id, data)
        return await super().file_put(sandbox_id, path, data, mode=mode)

    async def put_tar(self, sandbox_id: str, path: str, data: bytes) -> dict[str, Any]:
        await self._scan(sandbox_id, data, tar_plain(data))
        return await super().put_tar(sandbox_id, path, data)


def api_refused_details(
    records: Sequence[Mapping[str, Any]], trial_id: str, runner_sandbox_id: str
) -> list[dict[str, Any]]:
    """The ``api_refused`` details for a trial's claim: one per ``refused`` sandbox-call outcome
    of the trial (the sandbox API refused before any TD record), naming the runner TD and that
    outcome's seq (J7)."""
    trial_of = {
        record["data"]["call_id"]: record["data"]["trial_id"]
        for record in records
        if record.get("op") == "sandbox_call" and record.get("stage") == "accept"
    }
    return [
        detail("api", "api_refused", sandbox_id=runner_sandbox_id, seq=record["seq"])
        for record in records
        if record.get("op") == "sandbox_call"
        and record.get("stage") == "outcome"
        and record["data"].get("status") == "refused"
        and trial_of.get(record["data"].get("call_id")) == trial_id
    ]


class LoopBridge:
    """The run's recorder seen from another thread's event loop: each coroutine method runs on
    the recorder's own loop (one append order, one socket), other attributes are read through."""

    def __init__(self, target: Any, loop: asyncio.AbstractEventLoop) -> None:
        self._target = target
        self._loop = loop

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._target, name)
        if not inspect.iscoroutinefunction(value):
            return value

        async def call(*args: Any, **kwargs: Any) -> Any:
            future = asyncio.run_coroutine_threadsafe(value(*args, **kwargs), self._loop)
            return await asyncio.wrap_future(future)

        return call
