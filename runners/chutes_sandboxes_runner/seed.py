"""The seeding tool: oracle evidence in two modes under one contract.

    python -m chutes_sandboxes_runner.seed --mode console|oracle-run \\
        --sweep discovery|accepting [--cohort-tee tdx|sev-snp --cohort-release-id <release>] \\
        --candidate <candidate.json> --candidate-sha256 <sha> --set <id> --tasks <t1,t2,...> \\
        --platform-endpoints <path> --api-url <origin> --password-file <path> --out-dir <dir> \\
        [--tasks-root <dir>] [--records <file|dir> ...] \\
        [--runner-record <json> --runner-record-sha256 <sha>] [--route worker|other] \\
        [--ca-bundle <pem>] [--trials-dir <dir>] [--runner-slots <1-16>]

Run from the workstation; the password is read by path into memory and never leaves it except as
the bearer of the workstation's own requests: it is in no request body, run spec, argv, log or
JSONL line, and it never enters a TD.

- **Mode and sweep** are required, with no default. ``--sweep accepting`` needs
  ``--cohort-tee`` and ``--cohort-release-id`` and is refused before any other request unless
  the pin set v2 the sandbox API serves (``GET /v1/pins``) names that release as that TEE's
  (``releases[].release_id`` of its ``tee_type``). Every line written carries
  mode and sweep, and its key's ``runtime.tee_type`` is the verified session's. An accepting
  line is written only when that TEE and the session's release are the cohort's, and in a
  console patch-transfer trial the grader session's too. An accepting sweep's oracle run asks
  for the cohort's TEE (``tee``); console creates ask for none
  (``CHUTES_SANDBOX_TEE`` reaches the agent's, not the patch-transfer grader's), so the API may
  bind one on the other TEE (admission runs on TDX), and a pins-reload may change the release.
  Such a trial gets its record with ``facts.outside_cohort`` (role, TEE and release) and no
  line, and the tool prints the count.
- **R** is the candidate set's ``recommended_allow`` exactly; plans are the hosted plans for R,
  with no per-task oracle hosts.
- **A separate verifier's set** (``separate_verifier``): console
  mode runs Harbor's separate path through ``run_harbor_trial``: after the agent trial the grader
  sandbox starts from the task's ``grader_ready`` on the hosted grader plan for R and receives the
  agent sandbox's artifact downloads byte for byte, as in a hosted run; the key's ``plans`` are the
  agent's and the grader's sessions' (the hosted plans for R). Oracle-run mode submits each task's
  ``grader_ready`` and checks the export's grader plan against the hosted one; a record carries
  no install record (only patch transfer's grader runs an install exec).
- **Capacity.** Before each console trial and each oracle run, ``GET /v1/auth/whoami``; the tool
  pauses while ``capacity.sandbox_role_free < 2``, and in mode S also while a run is active.
  Console mode keeps at most 4 shared or 2 patch-transfer trials in flight (4 sandbox-role
  members).
- **Modes S and P**. ``run_active`` is
  any run queued or running on the whole stack, so mode S (no ``--runner-slots``, the default)
  admits serially: one oracle run at a time, and no console trial beside any run. Mode P
  (``--runner-slots N``: the stack's ``SANDBOX_RUNNER_SLOTS``, 1 to 16; the API serves no slot
  count, so it is configured) uses the free runner slots: at most N of the tool's oracle runs in
  flight, each submitted after its own capacity read (``sandbox_role_free`` only), and console
  trials beside the runs. The API answers a run past its slots (some held by another caller's
  runs) with 409 ``runner_busy``: mode P pauses and submits the run again under a new key (unless
  the refused request's outcome is unknown, ``after_unknown``: then it is a refusal, since an
  earlier attempt may have been admitted), and mode S refuses as before. The API's retryable 503
  ``capacity_unavailable`` ``stack_members`` (its stack member cap has no room for the run now)
  is waited out the same way in either mode (``stack_members_full``). A stop (a refusal or any
  other error) starts no further run, also when it comes from a run in flight while an admission
  waits for capacity or a runner slot: that admission sends no further request; the runs already
  in flight are waited for, and their lines and records written by the same rules, without
  submitting the tasks they requeue; then the tool exits with the stop, a ``SeedStop`` before any
  other.
- **Requests.** The tool counts its own requests per UTC day and pauses at 50,000 when its route
  is the Worker (``--route worker``, the default).
- **Console mode**. Before any create the task's
  ``evidence_tree`` is computed over the content the trial uses and must equal the candidate
  entry's (and, for a Harbor build, the record's ``source.tree_sha256``). Harbor sets run
  Harbor's oracle agent through ``run_harbor_trial`` on console sandboxes. The key comes from the
  sandboxes' verified sessions, each an isolated VM's
  (any other is no evidence), and attestation views and the computed tree,
  with ``runner`` and ``bundle_sha256`` null and ``ref: sandbox:<id>``. A pre-start
  ``platform_fault`` is rerun once; a second records ``start_failed``. Every trial
  record carries, per sandbox role, the SL-10 attestation summary, the allowed and denied
  contacts per egress phase from the verified transcript records, and the verified session's
  storage mode and start-ack time (``issued_at``); what cannot be read is
  ``{"unavailable": <why>}``. The set's entry (its metadata, R and tasks) comes
  from the pinned candidate only, never from the repository's own ``catalog/sets.json``.
- **Refusals are lines.** A ``CatalogError`` is never a traceback: before any request (the
  candidate, its pin, or a set it does not have) each requested task gets a ``refused`` record
  line and the tool exits 1; in console mode a task's refusal (a task the set does not list, or a
  ``CatalogError`` while its trial is prepared) is that task's line, and the other tasks go on.
- **Oracle-run mode**. ``POST /v1/runs``, one run at a time in
  mode S and up to ``--runner-slots`` in mode P, each with an ``Idempotency-Key``; each entry's
  ref is the candidate identity. Refused locally before
  any request: a model or key on an oracle run, ``candidate`` on any other agent, an R other than
  the candidate's, and a run the sizing does not admit.
- **Sizing.** The selected tasks, in candidate order, are
  partitioned with ``budgets.py``: each run is the longest prefix whose ``W``
  (``budgets.run_bound`` over the runner build record's ``tasks[]`` entries and
  ``phase_budgets``, with the oracle run's default ``p``, ``min(budgets.parallel_trials("oracle",
  harness, grading_mode), its tasks)``, which the API gives a run that names none) is at most the
  lifetime and that holds at most 20 tasks. Nothing here states a run size or
  ``W``. A run the API nevertheless refuses ``worst_case_exceeds_lifetime`` is a ``SeedStop``.
- **A run's evidence.** After the run is terminal the tool reads its SL-20 export and
  accepts it only through the shared ``check_run_bundle`` (``evidence.verify_export``): trials
  from the signed chain, cuts by the shared ``established_cut``, flags, J8 and J11 from the
  shared evaluation. The run view must name the runner record the run was sized with, and the
  export must be the run submitted (its id, set, oracle agent, tasks and runner record, and a
  run spec v3's isolated boundary), else a ``SeedStop``. A run whose J8 or J11 fails, whose runner
  chain is not complete, or with any failing rule (the API's ``runner_unbound``) is a ``SeedStop``
  and lists nothing. A deadline cut counts only when the shared predicate establishes it: neither
  evidence nor an oracle failure, its task queued once into a later run; a reported deadline
  without the signed record, a second cut of a task or a second deadline-stopped run is a
  ``SeedStop``. An incomplete trial (its own
  flags) or an attempt 2 whose J10 is not ``pass`` is queued once, then ``start_failed``; tasks
  an established deadline left unstarted likewise. Any other ``stopped`` cause is a ``SeedStop``:
  complete trials keep their lines, nothing is queued. Every trial record carries the
  observations from the export (the SL-10 summary, allowed and denied contacts per phase from
  the verified chain, storage mode and start-ack time of the verified session, each fact or
  ``{"unavailable": <why>}``); a patch-transfer trial's record carries the grader install
  record from the grader's verified chain (``evidence.install_record``), and whether the task
  needs one comes from the candidate's ``has_install_step``.

Output: ``<out-dir>/<sweep>.evidence.jsonl`` (``chutes.sandbox-seeding-evidence.v1`` lines) and
``<out-dir>/<sweep>.records.jsonl`` (``chutes.sandbox-seeding-record.v1``), so accepting and
discovery files stay apart. In oracle-run mode, also ``<out-dir>/bundles/<bundle_sha256>.tar``:
the exact bytes of each verified export whose ``bundle_sha256`` the lines and records name, written
atomically (the API rebuilds each export, so no later fetch has these bytes). That directory is
the generator's ``--bundles``, and the tool prints it as ``bundles: <dir>``. Exit status 0,
1 on a refusal, 3 on a ``SeedStop``.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import hashlib
import json
import os
import ssl
import sys
import tempfile
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from chutes_sandboxes import plans
from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.catalog import (
    CANDIDATE_SCHEMA,
    SEPARATE_VERIFIER,
    CatalogError,
    evidence_tree,
    grader_entry,
    install_required,
    load_catalog_file,
)
from chutes_sandboxes.client import (
    ISOLATED_BOUNDARY,
    ApiError,
    SandboxClient,
    TransportFailure,
    view_boundary_problem,
)
from chutes_sandboxes.credentials import HOLDER
from chutes_sandboxes.trust.releases import VARIANT_TEE_TYPES
from chutes_sandboxes_runner import budgets
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.evidence import (
    EvidenceError,
    TrialEvidence,
    VerifiedRun,
    evidence_line,
    identity_from_task_image,
    install_record,
    make_key,
    oracle_key,
    read_export,
    record_line,
    runtime_from,
    verify_export,
)
from chutes_sandboxes_runner.harbor_run import HarborTrialSpec, run_harbor_trial
from chutes_sandboxes_runner.results import utc_now
from chutes_sandboxes_runner.td_main import set_doc_of

MODES = ("console", "oracle-run")
SWEEPS = ("discovery", "accepting")
ORACLE = frozenset({"oracle"})
MAX_CONSOLE_TASKS = 20
MEMBER_LIMIT = 4
FREE_MIN = 2
# Mode P's bound: chutes-api's RUNNER_SLOTS_MAX (SANDBOX_RUNNER_SLOTS is an integer from 1 to 16).
RUNNER_SLOTS_MAX = 16
WORKER_DAILY_REQUESTS = 50_000
TERMINAL_RUN_STATES = ("completed", "failed", "cancelled")
# The sandbox API's finishing phases (``runner_td.FINISHING``): a terminal run in one of them has
# not stored its runner close yet, so its export would hold an incomplete runner chain. The bound
# is the API's 600 s finish bound plus its 120 s self-close wait, with margin for the finisher's
# step spacing.
FINISHING_PHASES = ("manifest_stored", "close_requested", "collecting", "close_stored")
RETIRE_WAIT_SECONDS = 1200
EXIT_REFUSED, EXIT_STOPPED = 1, 3
# A run created without a boundary is isolated, and the tool never asks for
# another, so a run spec v3 of a seeding run names this boundary (seeding evidence comes from
# isolated VMs only, as every console sandbox's verified session must be one).
ISOLATED_RUN = {"mode": "isolated"}


class SeedRefused(Exception):
    """A local refusal before any (further) request: ``code`` and a reason."""

    def __init__(self, code: str, reason: str = "") -> None:
        super().__init__(f"{code}: {reason}" if reason else code)
        self.code = code


class SeedStop(Exception):
    """An oracle-run anomaly: the tool stops; the operator decides."""


# ------------------------------------------------------------------ the request budget


class RequestBudget:
    """The tool's own requests per UTC day; at ``limit`` it pauses until the next UTC day.
    ``limit=None`` (another route) counts without pausing."""

    def __init__(
        self,
        limit: int | None,
        *,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.limit, self._clock, self._sleep = limit, clock, sleep
        self.day: str | None = None
        self.count = 0
        self.pauses: list[float] = []

    def _today(self) -> tuple[str, float]:
        now = dt.datetime.fromtimestamp(self._clock(), tz=dt.UTC)
        midnight = (now + dt.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return now.date().isoformat(), (midnight - now).total_seconds()

    async def take(self) -> None:
        day, until_midnight = self._today()
        if day != self.day:
            self.day, self.count = day, 0
        if self.limit is not None and self.count >= self.limit:
            self.pauses.append(until_midnight)
            await self._sleep(until_midnight)
            self.day, self.count = self._today()[0], 0
        self.count += 1


class CountingTransport(httpx.AsyncBaseTransport):
    def __init__(self, budget: RequestBudget, inner: httpx.AsyncBaseTransport) -> None:
        self.budget, self.inner = budget, inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await self.budget.take()
        return await self.inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self.inner.aclose()


def install_request_budget(budget: RequestBudget, ca_bundle: str | None) -> Callable[[], None]:
    """Route every ``SandboxClient`` of this process (the Harbor environment's included) through
    the budget; returns the function that restores the factory."""
    from chutes_sandboxes import client as client_mod

    previous = client_mod._TRANSPORT_FACTORY

    def factory() -> httpx.AsyncBaseTransport:
        inner = previous() if previous is not None else None
        if inner is None:
            verify: Any = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else True
            inner = httpx.AsyncHTTPTransport(verify=verify)
        return CountingTransport(budget, inner)

    client_mod.set_transport_factory(factory)
    return lambda: client_mod.set_transport_factory(previous)


# --------------------------------------------------------------------------- the context


class Output:
    """The two JSONL files of one sweep, each line flushed as it is written, and the exports
    whose ``bundle_sha256`` they name."""

    def __init__(self, out_dir: Path, sweep: str) -> None:
        out_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_path = out_dir / f"{sweep}.evidence.jsonl"
        self.records_path = out_dir / f"{sweep}.records.jsonl"
        self.bundles_dir = out_dir / "bundles"
        self.kept: list[str] = []

    def bundle(self, data: bytes) -> str:
        """Keep an export's exact bytes as ``<bundles>/<sha256>.tar``, where the generator's
        ``--bundles`` reads them: a temporary file in that directory, synced, then renamed.
        Returns the sha256."""
        digest = hashlib.sha256(data).hexdigest()
        self.bundles_dir.mkdir(parents=True, exist_ok=True)
        fd, partial = tempfile.mkstemp(prefix=f".{digest}.", dir=self.bundles_dir)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(partial, self.bundles_dir / f"{digest}.tar")
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(partial)
            raise
        self.kept.append(digest)
        return digest

    @staticmethod
    def _append(path: Path, doc: dict[str, Any]) -> None:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(doc, sort_keys=True) + "\n")

    def evidence(self, line: dict[str, Any]) -> None:
        self._append(self.evidence_path, line)

    def record(self, line: dict[str, Any]) -> None:
        self._append(self.records_path, line)


@dataclass(frozen=True)
class SeedCohort:
    """An accepting sweep's cohort: the TEE and release ``--cohort-tee`` and
    ``--cohort-release-id`` name (a set's admission runs once, on TDX)."""

    tee_type: str
    release_id: str


@dataclass
class SeedContext:
    mode: str
    sweep: str
    set_id: str
    cset: dict[str, Any]  # the candidate catalog's set entry
    candidate_sha256: str
    client: SandboxClient
    out: Output
    api_url: str
    cohort: SeedCohort | None = None  # an accepting sweep's; None writes no accepting line
    outside_cohort: int = 0  # accepting lines not written: the TD was outside the cohort
    ca_bundle: str | None = None
    tasks_root: Path | None = None
    trials_dir: Path = Path("/tmp/chutes-sandboxes-seed")  # noqa: S108
    records: dict[str, dict[str, Any]] = field(default_factory=dict)  # build record sha -> doc
    runner_record: dict[str, Any] | None = None
    runner_record_sha256: str | None = None
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    poll_seconds: float = 30.0
    requeues: dict[str, int] = field(default_factory=dict)  # task -> queued-once count
    cut_tasks: set[str] = field(default_factory=set)  # tasks with an established cut
    deadline_runs: int = 0  # runs that ended stopped: deadline
    # Mode P (--runner-slots): the stack's SANDBOX_RUNNER_SLOTS, the tool's oracle runs in flight
    # at most; None is mode S (the module docstring's "Modes S and P").
    runner_slots: int | None = None
    runner_busy_waits: int = 0  # mode P's pauses for the API's runner_busy
    # Oracle-run mode: the served list's set (GET /v1/sets, read once by ``served_set_of``), from
    # which the sandbox API gives each task its grader plan (a listed task's grading_network, or
    # an excluded grading_needs_network entry's). The tool only plans runs with
    # it; what a run ran under is the signed list its export carries (``run_mismatch``).
    served_set: dict[str, Any] | None = None

    @property
    def allow(self) -> list[dict[str, Any]]:
        return list(self.cset["recommended_allow"])

    @property
    def harness(self) -> str:
        return str(self.cset["harness"])

    @property
    def patch_transfer(self) -> bool:
        return self.cset["grading_mode"] == "patch_transfer"

    @property
    def separate_verifier(self) -> bool:
        """A Harbor separate verifier's set: a grader TD from the
        task's ``grader_ready`` after the agent trial, on the hosted grader plan for R."""
        return self.cset["grading_mode"] == SEPARATE_VERIFIER

    @property
    def two_sandboxes(self) -> bool:
        """Whether a trial of the set has a grader TD beside its agent TD."""
        return self.patch_transfer or self.separate_verifier

    def served_grader_plan(self, task_id: str) -> dict[str, Any]:
        """The grader plan the sandbox API gives ``task_id`` from the served list
        (``catalog.grader_entry``; the ``none`` plan when the list gives it no hosts or was not
        read)."""
        return plans.grader_plan(grader_entry(self.served_set, task_id) or {})

    def task(self, task_id: str) -> dict[str, Any]:
        for task in self.cset["tasks"]:
            if task["task_id"] == task_id:
                return task
        raise SeedRefused("task_not_in_candidate", f"{self.set_id}/{task_id}")

    def record(self, task_id: str, outcome: str, **fields: Any) -> dict[str, Any]:
        line = record_line(
            self.sweep, self.mode, set_id=self.set_id, task_id=task_id, outcome=outcome, **fields
        )
        self.out.record(line)
        return line

    def evidence(
        self,
        *,
        ref: str | None,
        reward_micros: int | None,
        key: dict[str, Any],
        facts: dict[str, Any],
        grader_runtime: dict[str, Any] | None = None,
    ) -> None:
        """The oracle evidence line of a decided trial with its key. On an accepting sweep every
        TD the trial used must be in the named cohort: the key's runtime (the agent session's)
        and, for a console patch-transfer trial, ``grader_runtime`` (the grader session's). The
        sandbox API may bind a console create that names no TEE on the other TEE, and a
        pins-reload may land between a trial's two creates (or before a run's); the line would then
        list admission evidence under the cohort's release that ran elsewhere. Such a line is not
        written; the trial's record carries the first TD outside the cohort as
        ``facts["outside_cohort"] = {role, tee_type, release_id}``, and the tool reports the
        count. (An oracle run needs no grader runtime: J12 binds all its TDs to one TEE.)"""
        facts["plans"] = key["plans"]
        if self.sweep == "accepting":
            tds = [("agent", key.get("runtime") or {})]
            if grader_runtime is not None:
                tds.append(("grader", grader_runtime))
            for role, runtime in tds:
                found = {
                    "tee_type": runtime.get("tee_type"),
                    "release_id": runtime.get("release_id"),
                }
                cohort = self.cohort
                if cohort is None or found != {
                    "tee_type": cohort.tee_type,
                    "release_id": cohort.release_id,
                }:
                    facts["outside_cohort"] = {"role": role, **found}
                    self.outside_cohort += 1
                    return
        self.out.evidence(
            evidence_line(
                self.sweep,
                self.mode,
                {
                    "kind": "oracle",
                    "ref": ref,
                    "reward_micros": reward_micros,
                    "observed_at": observed_now(),
                    "key": key,
                },
            )
        )


def image_ref(identity: dict[str, Any] | None) -> dict[str, str] | None:
    """A candidate identity as the run request's ``<ref>``."""
    if identity is None:
        return None
    if identity["kind"] == "build":
        return {"build_ref": identity["build_record_sha256"]}
    return {"image": f"{identity['repository']}@{identity['manifest_digest']}"}


def image_source(identity: dict[str, Any] | None) -> tuple[str, str] | None:
    """A candidate identity as a create's exact image source."""
    ref = image_ref(identity)
    if ref is None:
        return None
    return ("build_ref", ref["build_ref"]) if "build_ref" in ref else ("image", ref["image"])


def observed_now() -> str:
    return utc_now()[:19] + "Z"


# ------------------------------------------------------------------ capacity and cohort


class AdmissionHalted(Exception):
    """A run in flight has stopped while an oracle run's admission waited (``halted``): the
    admission sends no further request, so no further run starts (the module docstring's "Modes
    S and P")."""


async def wait_for_capacity(
    ctx: SeedContext, halted: Callable[[], bool] | None = None
) -> dict[str, Any]:
    """Pause while ``sandbox_role_free < 2`` or, in mode S, a run is
    active anywhere on the stack. Mode P does not wait for ``run_active``: its runs take free runner
    slots, which the sandbox API bounds (``runner_busy``), and console trials go beside them. Raises
    ``AdmissionHalted`` before any read once ``halted()`` is true."""
    while True:
        if halted is not None and halted():
            raise AdmissionHalted
        who = await ctx.client.whoami()
        capacity = who.get("capacity") or {}
        free = capacity.get("sandbox_role_free")
        idle = ctx.runner_slots is not None or capacity.get("run_active") is False
        if isinstance(free, int) and free >= FREE_MIN and idle:
            return dict(capacity)
        await ctx.sleep(ctx.poll_seconds)


async def read_pin_set(client: SandboxClient) -> bytes:
    response = await client.request("GET", "/v1/pins")
    return response.content


PIN_SET_SCHEMA = "chutes.sandbox-pin-set.v2"
COHORT_TEES = ("tdx", "sev-snp")


def pin_set_release(document: Any, tee: str) -> str | None:
    """The release id pin set v2 names for ``tee`` (its one standard ``releases[]`` entry of that
    ``tee_type``), or ``None``: another schema, no such release, more than one, or a release of an
    unknown ``sandbox_variant``. A TEE's OpenShell variant release (listed
    beside its standard one) is never the cohort: a variant run is no accepting evidence."""
    if not isinstance(document, dict) or document.get("schema") != PIN_SET_SCHEMA:
        return None
    releases = document.get("releases")
    if not isinstance(releases, list):
        return None
    variants = [r.get("sandbox_variant", "standard") for r in releases if isinstance(r, dict)]
    if any(variant not in ("standard", *VARIANT_TEE_TYPES) for variant in variants):
        return None
    found = [
        r
        for r in releases
        if isinstance(r, dict)
        and r.get("tee_type") == tee
        and r.get("sandbox_variant", "standard") == "standard"
    ]
    if len(found) != 1 or not isinstance(found[0].get("release_id"), str):
        return None
    return str(found[0]["release_id"])


async def check_sweep(
    client: SandboxClient,
    sweep: str,
    cohort_release_id: str | None,
    cohort_tee: str | None,
) -> None:
    """``--sweep accepting`` only on the named cohort (a guard that keeps an accepting line
    from carrying an older cohort): the release pin set v2 names for the cohort's
    TEE; the first request of an accepting run."""
    if sweep != "accepting":
        return
    if not cohort_release_id or cohort_tee not in COHORT_TEES:
        raise SeedRefused(
            "cohort_required", "--sweep accepting needs --cohort-tee and --cohort-release-id"
        )
    try:
        document = json.loads(await read_pin_set(client))
    except ValueError:
        raise SeedRefused("pin_set_unreadable") from None
    release = pin_set_release(document, cohort_tee)
    if release != cohort_release_id:
        raise SeedRefused(
            "cohort_mismatch",
            f"the API serves {cohort_tee} release {release!r}, not {cohort_release_id!r}",
        )


# ------------------------------------------------------------------- console: the tree


def console_tree(ctx: SeedContext, task: dict[str, Any]) -> str:
    """The evidence tree over the content the trial will use, checked before any
    create; the value goes into the key."""
    if ctx.tasks_root is None:
        raise SeedRefused("tasks_root_required", "console mode needs --tasks-root")
    task_id = task["task_id"]
    try:
        tree = evidence_tree(
            ctx.harness, ctx.set_id, task_dir=ctx.tasks_root / ctx.set_id / task_id
        )
        identity = task["images"]["agent_ready"]
        record = ctx.records.get(identity["build_record_sha256"]) if identity else None
        if record is not None and record["source"]["tree_sha256"] != tree:
            raise SeedRefused("tree_mismatch", f"{task_id}: the build record's tree differs")
    except (CatalogError, OSError, KeyError, ValueError) as exc:
        if isinstance(exc, SeedRefused):
            raise
        raise SeedRefused("tree_unreadable", f"{task_id}: {exc}") from None
    if tree != task["tree_sha256"]:
        raise SeedRefused(
            "tree_mismatch", f"{task_id}: the task content differs from the candidate"
        )
    return tree


def verified_document(view: dict[str, Any]) -> dict[str, Any] | None:
    """The session document of an SL-10 attestation view whose verdict passed. The sandbox API also
    serves the session it retained from a failed verification; that one is never evidence."""
    verdict = view.get("verdict")
    if not isinstance(verdict, dict) or verdict.get("result") != "pass":
        return None
    document = (view.get("session") or {}).get("document")
    return document if isinstance(document, dict) else None


# --------------------------------------------------------------- console: key and egress


async def console_key(
    ctx: SeedContext,
    task: dict[str, Any],
    tree: str,
    agent_sid: str,
    grader_sid: str | None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """The key from the console sandboxes' verified sessions and attestation views, and the
    grader session's runtime cohort (``None`` without a grader sandbox). The key's runtime is
    the agent's; the grader's is checked against the accepting cohort beside it
    (``SeedContext.evidence``), since the sandbox API may bind the two creates on different
    TEEs."""
    imports = {}
    for variant in ("agent_ready", "grader_ready"):
        identity = task["images"][variant]
        if identity is not None and identity["kind"] == "import":
            imports[(identity["repository"], identity["manifest_digest"])] = identity

    async def side(sid: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        view = await ctx.client.attestation(sid)
        document = verified_document(view)
        if document is None:
            raise EvidenceError(f"sandbox {sid}: no verified session")
        # The client's isolated rule for a signed session: no boundary block
        # before v4, or a v4 session whose boundary is isolated. There is no view to compare.
        if problem := view_boundary_problem({}, document, ISOLATED_BOUNDARY):
            raise EvidenceError(f"sandbox {sid}: not an isolated VM's session: {problem}")
        identity = identity_from_task_image(document["task_image"], imports)
        return document, view, identity

    agent_doc, agent_view, agent = await side(agent_sid)
    grader, grader_plan, grader_runtime = None, None, None
    if grader_sid is not None:
        grader_doc, grader_view, grader = await side(grader_sid)
        grader_plan = grader_doc["egress"]["plan_sha256"]
        grader_runtime = runtime_from(grader_doc, grader_view)
    key = make_key(
        task_id=task["task_id"],
        tree_sha256=tree,
        agent=agent,
        grader=grader,
        runtime=runtime_from(agent_doc, agent_view),
        plans={"agent": agent_doc["egress"]["plan_sha256"], "grader": grader_plan},
        runner_record_sha256=None,
        bundle_sha256=None,
    )
    return key, grader_runtime


def denied_by_phase(records: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Denied names per egress phase from verified ``egress_summary`` records."""
    out: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        if record.get("op") != "egress_summary":
            continue
        data = record.get("data") if isinstance(record.get("data"), dict) else record
        for entry in data.get("denied") or []:
            if entry.get("dest") and entry.get("port"):
                name = {"host": str(entry["dest"]), "port": int(entry["port"])}
                bucket = out.setdefault(str(data.get("phase")), [])
                if name not in bucket:
                    bucket.append(name)
    return out


async def transcript_records(
    client: SandboxClient, sid: str
) -> tuple[str | None, list[dict[str, Any]]]:
    """The SL-10 transcript's verified records and its last page's ``state``."""
    records: list[dict[str, Any]] = []
    state: str | None = None
    from_seq: int | None = 0
    while from_seq is not None:
        page = await client.transcript(sid, from_seq)
        records += [item["record"] for item in page.get("records") or []]
        state = page.get("state")
        from_seq = page.get("next_from_seq")
    return state, records


# --------------------------------------------- console: observations

SL10_VERDICT_KEYS = (
    "result",
    "verified_at",
    "measurement_name",
    "pin_version",
    "tcb_status",
    "advisories",
)


def unavailable(why: str) -> dict[str, str]:
    """An observation that could not be read: the reason, never a default value."""
    return {"unavailable": why[:200]}


def sl10_summary(view: dict[str, Any]) -> dict[str, Any]:
    """The SL-10 attestation view's verdict: its fields as served, each check's id and result,
    and the pin set's sha256."""
    verdict = view.get("verdict")
    if not isinstance(verdict, dict):
        return unavailable("the attestation view has no verdict")
    summary = {key: verdict[key] for key in SL10_VERDICT_KEYS if key in verdict}
    if isinstance(verdict.get("checks"), list):
        summary["checks"] = [
            {"id": check.get("id"), "result": check.get("result")}
            for check in verdict["checks"]
            if isinstance(check, dict)
        ]
    if "pin_set_sha256" in view:
        summary["pin_set_sha256"] = view["pin_set_sha256"]
    return summary


def contacts_by_phase(state: str | None, records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Allowed contacts (``egress_accept``: ``{host, port}``) and denied names
    (``egress_summary``: ``{host, port, reason, count}``) per egress phase, from the verified
    transcript records. A phase with no summary has no ``denied`` entry; a summary whose denied
    names are unknown (``null``) is ``unavailable``. ``transcript_state`` says whether the
    transcript was complete when read."""
    allowed: dict[str, list[dict[str, Any]]] = {}
    denied: dict[str, Any] = {}
    for record in records:
        op = record.get("op")
        data = record.get("data") if isinstance(record.get("data"), dict) else record
        if op == "egress_accept":
            name = {"host": str(data.get("name")), "port": data.get("port")}
            bucket = allowed.setdefault(str(data.get("phase")), [])
            if name not in bucket:
                bucket.append(name)
        elif op == "egress_summary":
            phase, entries = str(data.get("phase")), data.get("denied")
            if entries is None or not isinstance(denied.get(phase, []), list):
                denied[phase] = unavailable("the egress_summary's denied names are unknown")
                continue
            names = denied.setdefault(phase, [])
            for entry in entries:
                names.append(
                    {
                        "host": str(entry.get("dest")),
                        "port": entry.get("port"),
                        "reason": entry.get("reason"),
                        "count": entry.get("count"),
                    }
                )
    return {"transcript_state": state, "allowed": allowed, "denied": denied}


def session_facts(observed: dict[str, Any], document: dict[str, Any] | None) -> None:
    """The verified session's storage mode and start-ack time (``issued_at``) into
    ``observed``; each ``unavailable`` without a verified session or the field."""
    if document is None:
        observed["storage"] = observed["start_ack"] = unavailable("no verified session")
        return
    runtime = document.get("runtime")
    if isinstance(runtime, dict) and "storage_mode" in runtime:
        observed["storage"] = {
            "mode": runtime["storage_mode"],
            "tmpfs_bytes": runtime.get("tmpfs_bytes"),
        }
    else:
        observed["storage"] = unavailable("the session has no runtime.storage_mode")
    issued = document.get("issued_at")
    observed["start_ack"] = (
        {"at": issued, "source": "session.issued_at"}
        if isinstance(issued, str)
        else unavailable("the session has no issued_at")
    )


async def observe_sandbox(
    ctx: SeedContext, role: str, sid: str | None
) -> tuple[dict[str, Any], list[dict[str, Any]] | None]:
    """One sandbox's observations from its SL-10 attestation view (the verdict summary; the
    verified session's ``runtime.storage_mode`` and ``issued_at``, the TD's start-ack time) and
    its verified transcript (contacts), with the records for the denied-name split; ``None``
    records when the transcript could not be read."""
    if sid is None:
        return unavailable(f"no {role} sandbox"), None
    observed: dict[str, Any] = {"sandbox_id": sid}
    try:
        view = await ctx.client.attestation(sid)
    except (ApiError, TransportFailure) as exc:
        why = f"attestation view: {exc}"
        observed.update(sl10=unavailable(why), storage=unavailable(why), start_ack=unavailable(why))
    else:
        observed["sl10"] = sl10_summary(view)
        session_facts(observed, verified_document(view))
    try:
        state, records = await transcript_records(ctx.client, sid)
    except (ApiError, TransportFailure) as exc:
        observed["contacts"] = unavailable(f"transcript: {exc}")
        return observed, None
    observed["contacts"] = contacts_by_phase(state, records)
    return observed, records


async def console_observations(
    ctx: SeedContext, run: ConsoleRun
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]] | None]]:
    """Per role (``agent``, and ``grader`` on a patch-transfer set): the observations and the
    transcript records read for them."""
    roles = {"agent": run.agent_sid}
    if ctx.two_sandboxes or run.grader_sid is not None:
        roles["grader"] = run.grader_sid
    observations: dict[str, Any] = {}
    records: dict[str, list[dict[str, Any]] | None] = {}
    for role, sid in roles.items():
        observations[role], records[role] = await observe_sandbox(ctx, role, sid)
    return observations, records


def split_denied(
    agent: dict[str, list[dict[str, Any]]], grader: dict[str, list[dict[str, Any]]] | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """``(grading_denied, agent_denied)``: the agent sandbox's grading phase and every phase of a
    patch-transfer grader are grading; the agent sandbox's other phases are the oracle agent's."""
    grading = list(agent.get("grading") or [])
    for names in (grader or {}).values():
        grading += [n for n in names if n not in grading]
    oracle: list[dict[str, Any]] = []
    for phase, names in agent.items():
        if phase != "grading":
            oracle += [n for n in names if n not in oracle]
    return grading, oracle


# ---------------------------------------------------------------- console: the trials


@dataclass
class ConsoleRun:
    decided_class: str
    reward_micros: int | None
    agent_sid: str | None
    grader_sid: str | None
    detail_codes: list[str]
    install_record: dict[str, Any] | None = None
    has_install_step: bool = False
    facts: dict[str, Any] = field(default_factory=dict)

    @property
    def pre_start_fault(self) -> bool:
        return self.decided_class == "platform_fault"


def _set_doc(ctx: SeedContext) -> dict[str, Any]:
    """The set's entry from the pinned candidate the run is given (its tasks, source and R), with
    the metadata a Harbor trial reads derived as the runner TD derives it from a run spec's set
    (``td_main.set_doc_of``: the set, the harness and its version, and ``grading``, the mode and
    its fixed label). Never the repository's own ``catalog/sets.json``: that is a dev list, which
    need not have the set."""
    doc = dict(ctx.cset)
    doc.update(set_doc_of({"set": ctx.cset}))
    doc["recommended_allow"] = ctx.allow
    return doc


async def _harbor_console(ctx: SeedContext, task: dict[str, Any]) -> ConsoleRun:
    assert ctx.tasks_root is not None
    task_dir = ctx.tasks_root / ctx.set_id / task["task_id"]
    spec = HarborTrialSpec(
        run_id=f"seed-{uuid.uuid4().hex[:12]}",
        trial_id=str(uuid.uuid4()),
        task_id=task["task_id"],
        set_doc=_set_doc(ctx),
        task_dir=task_dir,
        run_allow=ctx.allow,
        attempt=1,
        api_url=ctx.api_url,
        ca_bundle=ctx.ca_bundle,
        trials_dir=ctx.trials_dir,
        images={
            "agent": image_source(task["images"]["agent_ready"]),
            "grader": image_source(task["images"]["grader_ready"]) if ctx.two_sandboxes else None,
        },
        agent_name="oracle",
        console=True,
        **(
            # The grader TD of a separate verifier: from the task's grader_ready after the agent
            # trial, on the hosted grader plan for R; it receives the artifacts as in a hosted run.
            {"grader_plan": plans.hosted_plan("harbor", "grader", SEPARATE_VERIFIER, ctx.allow)}
            if ctx.separate_verifier
            else {}
        ),
    )
    started = time.monotonic()
    outcome = await run_harbor_trial(spec, client=ctx.client, gate=None, allowed_agents=ORACLE)
    result = outcome.result
    sids = {s["role"]: s["sandbox_id"] for s in result.get("sandboxes") or []}
    return ConsoleRun(
        decided_class=str(result["class"]),
        reward_micros=result.get("reward_micros"),
        agent_sid=sids.get("agent"),
        grader_sid=sids.get("grader"),
        detail_codes=[str(d.get("code")) for d in result.get("detail") or []],
        install_record=outcome.install_record,
        # From the pinned candidate entry, never from the evidence.
        has_install_step=install_required(ctx.cset, task),
        facts={"trial_id": spec.trial_id, "seconds": round(time.monotonic() - started, 3)},
    )


async def console_task(ctx: SeedContext, task_id: str) -> None:
    """One task in console mode: the tree check, at most one rerun of a pre-start fault, then
    the evidence line and the trial record. A refusal of the task (one the candidate's set does
    not list, a ``SeedRefused`` or a ``CatalogError`` before its creates) is its record line,
    and the other tasks go on: it never ends the invocation while their trials are in flight."""
    try:
        task = ctx.task(task_id)
    except SeedRefused as exc:
        ctx.record(task_id, "refused", ref=None, detail=str(exc))
        return
    try:
        tree = console_tree(ctx, task)
    except SeedRefused as exc:
        ctx.record(task_id, "refused", ref=None, detail=str(exc))
        return
    for attempt in (1, 2):
        await wait_for_capacity(ctx)
        try:
            run = await _harbor_console(ctx, task)
        except (SeedRefused, CatalogError) as exc:
            # A CatalogError comes only from the trial's preparation (the set's entry), before
            # any create: run_harbor_trial raises none.
            ctx.record(task_id, "refused", ref=None, detail=str(exc))
            return
        if run.pre_start_fault:
            code = run.detail_codes[0] if run.detail_codes else None
            observations, _records = await console_observations(ctx, run)
            outcome = "rerun" if attempt == 1 else "start_failed"
            ctx.record(
                task_id,
                outcome,
                ref=None,
                start_error_code=code,
                facts=run.facts,
                observations=observations,
            )
            if attempt == 1:
                continue
            return
        break
    await finish_console(ctx, task, tree, run)


async def finish_console(
    ctx: SeedContext, task: dict[str, Any], tree: str, run: ConsoleRun
) -> None:
    ref = f"sandbox:{run.agent_sid}" if run.agent_sid else None
    grading_denied: list[dict[str, Any]] = []
    agent_denied: list[dict[str, Any]] = []
    facts = dict(run.facts, tree_sha256=tree, detail_codes=run.detail_codes)
    observations, records = await console_observations(ctx, run)
    if run.agent_sid:
        unread = [
            observations[role]["contacts"]["unavailable"]
            for role, sid in (("agent", run.agent_sid), ("grader", run.grader_sid))
            if sid and records.get(role) is None
        ]
        if unread:
            facts["egress_unread"] = unread[0]
        else:
            agent = denied_by_phase(records["agent"] or [])
            grader = denied_by_phase(records.get("grader") or []) if run.grader_sid else None
            grading_denied, agent_denied = split_denied(agent, grader)
    if run.decided_class == "completed" and isinstance(run.reward_micros, int) and run.agent_sid:
        try:
            key, grader_runtime = await console_key(ctx, task, tree, run.agent_sid, run.grader_sid)
        except (EvidenceError, ApiError, TransportFailure, KeyError) as exc:
            facts["key_error"] = str(exc)[:200]
        else:
            ctx.evidence(
                ref=ref,
                reward_micros=run.reward_micros,
                key=key,
                facts=facts,
                grader_runtime=grader_runtime,
            )
    ctx.record(
        task["task_id"],
        "finished",
        ref=ref,
        decided_class=run.decided_class,
        reward_micros=run.reward_micros,
        has_install_step=run.has_install_step,
        install_record=run.install_record,
        grading_denied=grading_denied,
        agent_denied=agent_denied,
        facts=facts,
        observations=observations,
    )


async def seed_console(ctx: SeedContext, tasks: list[str]) -> None:
    if len(tasks) > MAX_CONSOLE_TASKS:
        raise SeedRefused("too_many_tasks", f"console mode takes at most {MAX_CONSOLE_TASKS}")
    in_flight = asyncio.Semaphore(MEMBER_LIMIT // 2 if ctx.two_sandboxes else MEMBER_LIMIT)

    async def one(task_id: str) -> None:
        async with in_flight:
            await console_task(ctx, task_id)

    await asyncio.gather(*(one(task_id) for task_id in tasks))


# ------------------------------------------------------------------- oracle-run mode

Sizer = Callable[[SeedContext, list[str]], list[list[str]]]


def runner_tasks(
    runner_record: dict[str, Any], set_id: str, tasks: list[str]
) -> list[dict[str, Any]]:
    """The runner build record's ``tasks[]`` entries of ``set_id`` for ``tasks``, in order."""
    entries = {
        str(entry.get("task_id")): entry
        for entry in runner_record.get("tasks") or []
        if entry.get("set_id") == set_id
    }
    missing = [task_id for task_id in tasks if task_id not in entries]
    if missing:
        raise SeedRefused(
            "task_not_in_runner_record", f"{set_id}: {', '.join(missing[:4])} not in the record"
        )
    return [entries[task_id] for task_id in tasks]


def size_runs(
    runner_record: dict[str, Any],
    set_id: str,
    tasks: list[str],
    *,
    harness: str,
    grading_mode: str,
    agent: str = "oracle",
) -> list[list[str]]:
    """``tasks`` partitioned, in order, into runs with ``budgets.split_runs`` over
    the runner build record's entries and ``phase_budgets``; each run's ``p`` is the default the
    sandbox API gives a run that names none, ``min(budgets.parallel_trials(agent, harness,
    grading_mode), its tasks)``. A task that fits no run alone is refused locally."""
    if runner_record.get("harness") != harness:
        raise SeedRefused(
            "runner_record_mismatch",
            f"the runner record is for {runner_record.get('harness')!r}, the set is {harness!r}",
        )
    entries = runner_tasks(runner_record, set_id, tasks)
    try:
        phases = budgets.check_phases(runner_record.get("phase_budgets") or {})
    except budgets.BudgetError as exc:
        raise SeedRefused("runner_record_invalid", f"phase_budgets: {exc}") from None
    try:
        runs = budgets.split_runs(
            entries, agent=agent, harness=harness, grading_mode=grading_mode, phases=phases
        )
    except budgets.BudgetError as exc:
        raise SeedRefused("run_over_bound", str(exc)) from None
    return [[tasks[index] for index in run] for run in runs]


def grader_plan_groups(ctx: SeedContext, ordered: list[str]) -> list[list[str]]:
    """``ordered`` split by the grader plan the sandbox API gives each task from the served list
    (``SeedContext.served_grader_plan``), each group in order, the groups in the order their first
    task comes: the API refuses a run whose tasks' grader plans differ (``grading_network_mixed``).
    A set without patch transfer, or without a task the list
    gives hosts, is one group."""
    if not ctx.patch_transfer:
        return [list(ordered)] if ordered else []
    groups: dict[str, list[str]] = {}
    for task_id in ordered:
        groups.setdefault(canonical_sha256(ctx.served_grader_plan(task_id)), []).append(task_id)
    return list(groups.values())


async def served_set_of(client: SandboxClient, set_id: str) -> dict[str, Any] | None:
    """The served list's entry for ``set_id`` (``GET /v1/sets``'s bytes parsed; None when it does
    not name the set or is no task list). Planning only (``SeedContext.served_set``)."""
    try:
        document = json.loads(await client.sets_raw())
    except ValueError:
        return None
    sets = document.get("sets") if isinstance(document, dict) else None
    for item in sets if isinstance(sets, list) else []:
        if isinstance(item, dict) and item.get("set_id") == set_id:
            return item
    return None


def budget_sizing(ctx: SeedContext, tasks: list[str]) -> list[list[str]]:
    """The tool's sizer: the selection in candidate order, split by grader plan
    (``grader_plan_groups``), each group sized by ``size_runs``."""
    if ctx.runner_record is None:
        raise SeedRefused("runner_record_required", "oracle-run mode needs --runner-record")
    wanted = set(tasks)
    ordered = [t["task_id"] for t in ctx.cset["tasks"] if t["task_id"] in wanted]
    runs: list[list[str]] = []
    for group in grader_plan_groups(ctx, ordered):
        runs += size_runs(
            ctx.runner_record,
            ctx.set_id,
            group,
            harness=ctx.harness,
            grading_mode=str(ctx.cset["grading_mode"]),
        )
    return runs


def new_client_nonce() -> str:
    """A fresh ``client_nonce`` for each submitted run; its export must carry it."""
    return uuid.uuid4().hex


def build_run_request(
    ctx: SeedContext,
    tasks: list[str],
    *,
    agent: str = "oracle",
    model: dict[str, Any] | None = None,
    model_key: str | None = None,
    allow: list[dict[str, Any]] | None = None,
    client_nonce: str | None = None,
) -> dict[str, Any]:
    """The run request, with the sandbox API's checks made locally first."""
    if agent == "oracle" and (model or model_key):
        raise SeedRefused("invalid_request", "an oracle run takes no model and no key")
    if agent != "oracle":
        raise SeedRefused("invalid_request", "only an oracle run carries candidate")
    rules = ctx.allow if allow is None else allow
    if rules != ctx.allow:
        raise SeedRefused("egress_policy_invalid", "R must equal the candidate's R")
    if not 1 <= len(tasks) <= 20:
        raise SeedRefused("invalid_request", "a run holds 1-20 tasks")
    entries = {}
    grader_plans = set()
    for task_id in tasks:
        task = ctx.task(task_id)
        agent_ref = image_ref(task["images"]["agent_ready"])
        if agent_ref is None:
            raise SeedRefused("image_build_required", f"{task_id}: no registered image")
        grader_ref = image_ref(task["images"]["grader_ready"]) if ctx.two_sandboxes else None
        if ctx.two_sandboxes and grader_ref is None:
            raise SeedRefused("image_build_required", f"{task_id}: no registered grader image")
        # An entry never names grader hosts; the sandbox API takes the run's grader plan from
        # the served signed list.
        entries[task_id] = {"agent": agent_ref, "grader": grader_ref}
        if ctx.patch_transfer:
            grader_plans.add(canonical_sha256(ctx.served_grader_plan(task_id)))
    if len(grader_plans) > 1:
        raise SeedRefused(
            "invalid_request",
            "the run's tasks have different grader networks (grading_network_mixed): a run takes "
            "tasks of one grader plan",
        )
    return {
        "set_id": ctx.set_id,
        "tasks": list(tasks),
        "agent": "oracle",
        "egress": {"allow": rules},
        "candidate": {
            "catalog_sha256": ctx.candidate_sha256,
            "recommended_allow": rules,
            "entries": entries,
        },
        "client_nonce": client_nonce or new_client_nonce(),
    }


async def admit_run(
    ctx: SeedContext, body: dict[str, Any], halted: Callable[[], bool] | None = None
) -> dict[str, Any]:
    """``POST /v1/runs`` after the capacity read: the admitted run's view. An accepting sweep's
    run asks for the cohort's TEE, so the sandbox API binds all its TDs there (J12 checks it)
    or refuses it (``tee_not_offered``). In mode P a ``runner_busy`` refusal (every runner slot
    held, some by another caller's runs) is paused out and the run submitted again under a new
    key, unless that refusal's request may have been admitted by an earlier attempt
    (``after_unknown``); every other refusal, and any refusal in mode S, is the tool's. Once
    ``halted()`` is true (a run in flight has stopped) it raises ``AdmissionHalted`` instead of
    sending another capacity read or POST."""
    while True:
        await wait_for_capacity(ctx, halted)
        if halted is not None and halted():
            raise AdmissionHalted
        try:
            return dict(
                await ctx.client.start_run(
                    body,
                    idempotency_key=str(uuid.uuid4()),
                    tee=ctx.cohort.tee_type if ctx.cohort is not None else None,
                )
            )
        except ApiError as exc:
            if exc.details.get("reason") == "worst_case_exceeds_lifetime":
                raise SeedStop(
                    "the API refused the run as over the lifetime bound (the sizes disagree)"
                ) from None
            busy = exc.error_code == "runner_busy" and not exc.after_unknown
            if busy and ctx.runner_slots is not None:
                ctx.runner_busy_waits += 1
                await ctx.sleep(ctx.poll_seconds)
                continue
            if stack_members_full(exc):
                # The API's stack member cap has no room for this run now (nothing was
                # created): wait, as for a busy slot, and submit again under a new key.
                ctx.runner_busy_waits += 1
                await ctx.sleep(ctx.poll_seconds)
                continue
            raise SeedRefused(exc.error_code, exc.message) from None


def stack_members_full(exc: ApiError) -> bool:
    """The sandbox API's retryable 503 ``capacity_unavailable`` ``stack_members``: the stack member
    cap has no room for the run now; nothing was created."""
    return (
        exc.error_code == "capacity_unavailable"
        and exc.details.get("reason") == "stack_members"
        and not exc.after_unknown
    )


async def wait_terminal(ctx: SeedContext, view: dict[str, Any]) -> dict[str, Any]:
    """The run's view, polled until its state is terminal."""
    while view.get("state") not in TERMINAL_RUN_STATES:
        await ctx.sleep(ctx.poll_seconds)
        view = dict((await ctx.client.request("GET", f"/v1/runs/{view['id']}")).json())
    return view


async def submit_run(ctx: SeedContext, body: dict[str, Any]) -> dict[str, Any]:
    """``admit_run``, then the run polled until terminal."""
    return await wait_terminal(ctx, await admit_run(ctx, body))


async def wait_retired(ctx: SeedContext, view: dict[str, Any]) -> dict[str, Any]:
    """The terminal run's view once it has left the sandbox API's finishing phases: the export is
    fetched only after the runner's close is stored and the run retired. A run that never
    entered finishing (no runner claim) is returned at once."""
    step = ctx.poll_seconds if ctx.poll_seconds > 0 else 1.0
    waited = 0.0
    while view.get("finish_phase") in FINISHING_PHASES:
        if waited >= RETIRE_WAIT_SECONDS:
            raise SeedStop(
                f"run {view['id']}: still finishing after {RETIRE_WAIT_SECONDS} s "
                f"(finish_phase {view.get('finish_phase')})"
            )
        await ctx.sleep(ctx.poll_seconds)
        waited += step
        view = dict((await ctx.client.request("GET", f"/v1/runs/{view['id']}")).json())
    return view


async def fetch_export(ctx: SeedContext, run_id: str) -> bytes:
    """The run's SL-20 export (``GET /v1/runs/{id}/evidence``), as bytes."""
    response = await ctx.client.request("GET", f"/v1/runs/{run_id}/evidence")
    return bytes(response.content)


def trial_observations(
    run: VerifiedRun, trial: TrialEvidence
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]] | None]]:
    """The observations of an oracle-run trial's sandboxes, per role, from the verified
    export: the sandbox API's SL-10 summary, the verified session's storage mode and start-ack
    time, and the allowed and denied contacts per phase from the TD's verified records
    (``transcript_state`` ``complete`` only for a chain verified to its close); each
    ``unavailable`` when the export cannot show it. Returns the records read, per role, for the
    denied-name split."""
    roles = {str(s["role"]): str(s["sandbox_id"]) for s in trial.sandboxes}
    if "agent" not in roles:
        roles["agent"] = ""
    observations: dict[str, Any] = {}
    records: dict[str, list[dict[str, Any]] | None] = {}
    for role, sid in roles.items():
        if not sid:
            observations[role], records[role] = unavailable(f"no {role} sandbox"), None
            continue
        observed: dict[str, Any] = {"sandbox_id": sid}
        view = run.attestation(sid)
        if view is None:
            why = "the export has no attestation view"
            observed.update(
                sl10=unavailable(why), storage=unavailable(why), start_ack=unavailable(why)
            )
        else:
            observed["sl10"] = sl10_summary(view)
            session_facts(observed, run.session(sid))
        read = run.td_records(sid)
        if read is None:
            observed["contacts"] = unavailable("the export has no verified transcript")
            records[role] = None
        else:
            state, chain = read
            observed["contacts"] = contacts_by_phase(
                "complete" if state == "complete" else "incomplete", chain
            )
            records[role] = chain
        observations[role] = observed
    return observations, records


def _requeue(ctx: SeedContext, task_id: str, reason: str, ref: str | None, **kw: Any) -> bool:
    """Queue once; the same outcome again records ``start_failed``."""
    ctx.requeues[task_id] = ctx.requeues.get(task_id, 0) + 1
    count = ctx.requeues[task_id]
    facts = dict(kw.pop("facts", {}), requeue_count=count)
    outcome = "requeued" if count == 1 else "start_failed"
    ctx.record(task_id, outcome, ref=ref, requeue_reason=reason, facts=facts, **kw)
    return count == 1


def is_submitted_image(ref: Any, identity: Any, named: Any) -> bool:
    """Whether a spec task's resolved ``identity`` for a role is the ``ref`` the run submitted
    for it (the run-owned rule): ``build_ref`` names a build by its record
    sha256; ``image`` an import by ``repository@manifest_digest``, with the import id of the
    candidate identity the reference came from (``named``) when that names one; no reference,
    no image."""
    if ref is None or identity is None:
        return ref is None and identity is None
    if not isinstance(ref, dict) or not isinstance(identity, dict):
        return False
    if set(ref) == {"build_ref"}:
        return (
            identity.get("kind") == "build"
            and identity.get("build_record_sha256") == ref["build_ref"]
        )
    if set(ref) != {"image"} or identity.get("kind") != "import":
        return False
    if f"{identity.get('repository')}@{identity.get('manifest_digest')}" != ref["image"]:
        return False
    import_id = named.get("import_id") if isinstance(named, dict) else None
    return import_id is None or str(identity.get("import_id")) == str(import_id)


def _export_set(run: VerifiedRun, set_id: Any) -> dict[str, Any] | None:
    """The export's ``catalog/sets.json`` entry for ``set_id`` (None without one)."""
    raw = run.export.members.get("catalog/sets.json")
    try:
        document = json.loads(raw) if raw is not None else None
    except ValueError:
        return None
    sets = document.get("sets") if isinstance(document, dict) else None
    for entry in sets if isinstance(sets, list) else []:
        if isinstance(entry, dict) and entry.get("set_id") == set_id:
            return entry
    return None


def run_mismatch(
    ctx: SeedContext, view: dict[str, Any], run: VerifiedRun, request: dict[str, Any]
) -> str | None:
    """Why the verified export is not the run the tool submitted (``request``, the body it
    sent) and sized, or ``None``: the spec and the signed manifest carry the request's
    ``client_nonce`` (an authentic export of an older run never stands in for this one),
    and the spec the request's set, oracle agent,
    tasks, R, candidate catalog digest and, for every task and role, the image the request
    referenced, and,
    for a run spec v3, the isolated boundary the request asked for by naming none."""
    spec, manifest = run.spec, run.manifest
    runner = ctx.runner_record_sha256
    nonce = request.get("client_nonce")
    item = spec.get("set") or {}
    candidate = request.get("candidate") or {}
    if run.run_id != str(view.get("id")):
        return f"the export is run {run.run_id}, not {view.get('id')}"
    if not nonce or spec.get("client_nonce") != nonce:
        return "the export's spec does not carry the client_nonce the run was submitted with"
    if manifest.get("client_nonce") != nonce:
        return "the export's signed manifest does not carry the submitted client_nonce"
    if spec.get("agent") != "oracle" or item.get("set_id") != ctx.set_id:
        return "the export's spec is not an oracle run of the set"
    if (spec.get("agent"), item.get("set_id")) != (request.get("agent"), request.get("set_id")):
        return "the export's spec names another set or agent than the run submitted"
    if sorted(t.get("task_id") for t in spec.get("tasks") or []) != sorted(request["tasks"]):
        return "the export's spec lists other tasks than the run submitted"
    if (spec.get("egress") or {}).get("allow") != (request.get("egress") or {}).get("allow"):
        return "the export's spec names another R than the run submitted"
    if (
        ss.run_spec_shape(spec) in (ss.RUN_SPEC_SCHEMA_V3, ss.RUN_SPEC_SCHEMA_V5)
        and spec.get("boundary") != ISOLATED_RUN
    ):
        return "the export's spec names another boundary than the isolated VMs the run asked for"
    pinned = candidate.get("catalog_sha256")
    if not pinned or item.get("candidate_catalog_sha256") != pinned:
        return "the export's spec names another candidate catalog than the run submitted"
    entries = candidate.get("entries") or {}
    if ctx.patch_transfer and request["tasks"]:
        # The grader plan the export's signed list gives the run's tasks (one per run): the
        # evidence key's plans.grader names the grader sessions'
        # plan, to which J5 binds this spec's.
        wanted = plans.grader_plan(
            grader_entry(_export_set(run, item.get("set_id")), request["tasks"][0]) or {}
        )
        granted = ((spec.get("egress") or {}).get("plans") or {}).get("grader")
        if canonical_sha256(granted) != canonical_sha256(wanted):
            return "the export's spec names another grader plan than its signed task list gives"
    if ctx.separate_verifier:
        # A separate verifier's grader plan is the hosted grader plan for the run's R.
        wanted = plans.hosted_plan("harbor", "grader", SEPARATE_VERIFIER, ctx.allow)
        granted = ((spec.get("egress") or {}).get("plans") or {}).get("grader")
        if canonical_sha256(granted) != canonical_sha256(wanted):
            return "the export's spec names another grader plan than the separate verifier's"
    for task in spec.get("tasks") or []:
        task_id = str(task.get("task_id"))
        submitted = entries.get(task_id) or {}
        images = task.get("images") or {}
        pinned_task = next((t for t in ctx.cset["tasks"] if t["task_id"] == task_id), {})
        for role in ("agent", "grader"):
            if not is_submitted_image(
                submitted.get(role),
                images.get(role),
                (pinned_task.get("images") or {}).get(f"{role}_ready"),
            ):
                return (
                    f"the export's spec resolves {task_id}'s {role} image to another than the "
                    "run submitted"
                )
    named = {
        "runner session": run.runner_record_sha256,
        "spec": (spec.get("runner_image") or {}).get("build_record_sha256"),
        "manifest": (manifest.get("runner") or {}).get("build_record_sha256"),
    }
    for where, sha in named.items():
        if sha != runner:
            return f"the export's {where} names runner record {sha}, not the one sized with"
    if "stopped" in view and view.get("stopped") != manifest.get("stopped"):
        return "the run view's stopped differs from the signed manifest's"
    return None


def process_run(
    ctx: SeedContext, view: dict[str, Any], data: bytes, request: dict[str, Any]
) -> list[str]:
    """Lines and records of one terminal run from its verified export, checked against the
    request the tool submitted; returns the tasks queued into a later run. Raises ``SeedStop``
    after writing what the run allows."""
    run_id = str(view.get("id"))
    submitted = [str(t) for t in request["tasks"]]
    named = (view.get("runner") or {}).get("build_record_sha256")
    if named != ctx.runner_record_sha256:
        raise SeedStop(f"run {run_id} names runner record {named}, not the one sized with")
    try:
        run = verify_export(read_export(data))
    except EvidenceError as exc:
        for task_id in submitted:
            ctx.record(task_id, "stop27", ref=None, detail=str(exc), facts={"run_id": run_id})
        raise SeedStop(f"run {run_id}: the export is not verifiable ({exc})") from None
    # The sandbox API rebuilds each export, so the generator can check only these bytes.
    ctx.out.bundle(data)
    stopped = run.manifest.get("stopped")
    run_facts: dict[str, Any] = {
        "run_id": run_id,
        "stopped": stopped,
        "deadline": run.manifest.get("deadline"),
        "bundle_sha256": run.sha256,
        "crosscheck": {
            "state": run.report.get("state"),
            "J8": run.rule("J8"),
            "J11": run.rule("J11"),
            "failed": [f"{r['id']}:{r['trial_id']}" for r in run.failed_rules()],
        },
        "chain_complete": run.chain_complete,
        "execution_evidence_complete": run.flags.get("execution_evidence_complete"),
        "p1_flags_differ": run.api_flags_differ(),
    }
    trials = run.trials()

    def stop_all(why: str) -> SeedStop:
        for trial in trials.values():
            ctx.record(trial.task_id, "stop27", ref=f"trial:{trial.trial_id}", facts=run_facts)
        started = {trial.task_id for trial in trials.values()}
        for task_id in submitted:
            if task_id not in started:
                ctx.record(task_id, "stop27", ref=None, facts=run_facts)
        return SeedStop(f"run {run_id}: {why}")

    mismatch = run_mismatch(ctx, view, run, request)
    if mismatch is not None:
        raise stop_all(mismatch)
    if not run.run_checks_pass():
        raise stop_all("J8, J11, the runner chain or a failing rule (runner_unbound)")
    deadline_reported = (
        stopped == "deadline"
        or view.get("failure_reason") == "run_deadline"
        or any("run_deadline" in trial.detail_codes for trial in trials.values())
    )
    if deadline_reported and run.deadline_record() is None:
        raise stop_all("a deadline reported without the signed run_deadline record")
    other_stop = stopped not in (None, "deadline")
    stop: str | None = f"run {run_id} stopped {stopped!r}" if other_stop else None
    queued: list[str] = []
    for tid, trial in trials.items():
        ref = f"trial:{tid}"
        observations, chains = trial_observations(run, trial)
        facts = dict(
            run_facts,
            trial_id=tid,
            attempt=trial.attempt,
            execution_evidence_complete=trial.complete,
            j10=trial.j10,
            input_unverified=list(trial.flags.get("input_unverified") or []),
            allocation_unverified=list(trial.flags.get("allocation_unverified") or []),
            deadline_cut=trial.deadline_cut,
            detail_codes=trial.detail_codes,
        )
        common = {"facts": facts, "observations": observations}
        if trial.deadline_cut:
            ctx.record(trial.task_id, "deadline_cut", ref=ref, **common)
            if trial.task_id in ctx.cut_tasks:
                stop = stop or f"{trial.task_id}: a second established deadline cut"
                continue
            ctx.cut_tasks.add(trial.task_id)
            if not other_stop:  # queued once into a later run (a new run: no attempt-2 rule)
                queued.append(trial.task_id)
            continue
        if "run_deadline" in trial.detail_codes:
            ctx.record(trial.task_id, "stop27", ref=ref, **common)
            stop = stop or f"{tid}: a run_deadline detail on a trial the record did not cut"
            continue
        later = [
            t for t in trials.values() if t.task_id == trial.task_id and t.attempt > trial.attempt
        ]
        if later:
            ctx.record(
                trial.task_id,
                "finished",
                ref=ref,
                decided_class=trial.decided_class,
                reward_micros=trial.reward_micros,
                **common,
            )
            continue
        retry = None
        # J10 holds every attempt after the first (an in-run re-run's 2 to 5 under a run spec's
        # ``trial_rerun_rule``, shared module revision 6; attempt 2 otherwise).
        if trial.attempt >= 2 and trial.j10 != "pass":
            retry = "unproven"
        elif not trial.complete:
            retry = "incomplete"
        if retry is not None:
            if other_stop:  # nothing is queued; the operator decides any rerun
                ctx.record(trial.task_id, "stop27", ref=ref, requeue_reason=retry, **common)
            elif _requeue(ctx, trial.task_id, retry, ref, **common):
                queued.append(trial.task_id)
            continue
        grading_denied, agent_denied = split_denied(
            denied_by_phase(chains.get("agent") or []),
            denied_by_phase(chains["grader"] or []) if "grader" in chains else None,
        )
        task = ctx.task(trial.task_id)
        if trial.scored_completed:
            try:
                entry = runner_tasks(ctx.runner_record or {}, ctx.set_id, [trial.task_id])[0]
                assert ctx.runner_record_sha256 is not None
                key = oracle_key(
                    run,
                    trial,
                    tree_sha256=str(entry["tree_sha256"]),
                    runner_record_sha256=ctx.runner_record_sha256,
                )
            except (EvidenceError, SeedRefused, KeyError) as exc:
                ctx.record(trial.task_id, "stop27", ref=ref, detail=f"key: {exc}"[:256], **common)
                stop = stop or f"{tid}: the export does not give a complete key"
                continue
            ctx.evidence(ref=ref, reward_micros=trial.reward_micros, key=key, facts=facts)
        ctx.record(
            trial.task_id,
            "finished",
            ref=ref,
            decided_class=trial.decided_class,
            reward_micros=trial.reward_micros,
            # From the pinned candidate entry, never from the evidence.
            has_install_step=install_required(ctx.cset, task),
            # Only patch transfer's grader runs an install exec: a separate verifier's chain is
            # the verifier image's test run alone.
            install_record=install_record(run, trial) if ctx.patch_transfer else None,
            grading_denied=grading_denied,
            agent_denied=agent_denied,
            **common,
        )
    if stopped == "deadline":
        ctx.deadline_runs += 1
        started = {trial.task_id for trial in trials.values()}
        for task_id in submitted:
            if task_id not in started and _requeue(
                ctx, task_id, "never_started", None, facts=run_facts
            ):
                queued.append(task_id)
        if ctx.deadline_runs >= 2:
            stop = stop or "two runs in one window ended stopped: deadline"
    if stop is not None:
        raise SeedStop(stop)
    return queued


async def finish_run(
    ctx: SeedContext, view: dict[str, Any], batch: list[str], body: dict[str, Any]
) -> list[str]:
    """One admitted run to its end: polled until terminal and retired, its export fetched
    and processed (``process_run``); returns the tasks it queued into a later run."""
    view = await wait_terminal(ctx, view)
    run_id = str(view["id"])
    try:
        view = await wait_retired(ctx, view)
    except SeedStop as exc:
        for task_id in batch:
            ctx.record(task_id, "stop27", ref=None, detail=str(exc)[:256], facts={"run_id": run_id})
        raise
    try:
        data = await fetch_export(ctx, run_id)
    except (ApiError, TransportFailure) as exc:
        # A terminal run without its export: nothing of it is evidence.
        for task_id in batch:
            ctx.record(task_id, "stop27", ref=None, detail=str(exc)[:256], facts={"run_id": run_id})
        raise SeedStop(f"run {run_id}: the export could not be fetched ({exc})") from None
    return process_run(ctx, view, data, body)


def the_stop(stops: list[Exception]) -> Exception:
    """What a stopped oracle-run sweep raises: its one stop; of several, a ``SeedStop`` before any
    other (exit 3, the stop rule's), naming the others, else the first (the others printed)."""
    if len(stops) == 1:
        return stops[0]
    first = next((stop for stop in stops if isinstance(stop, SeedStop)), stops[0])
    others = "; ".join(f"{type(stop).__name__}: {stop}" for stop in stops if stop is not first)
    if isinstance(first, SeedStop):
        return SeedStop(f"{first} (also: {others})")
    print(f"also stopped: {others}", file=sys.stderr)
    return first


async def seed_oracle_runs(ctx: SeedContext, tasks: list[str], sizer: Sizer) -> None:
    """The oracle runs over ``tasks`` (the module docstring's "Modes S and P"): each run sized
    from the pending tasks in order, admitted (``admit_run``) and finished (``finish_run``), its
    requeued tasks pending again. Mode S keeps one run in flight, mode P at most
    ``ctx.runner_slots``. A stop (any exception of a sizing, a request, an admission or a run)
    starts no further run, also one from a run in flight while an admission waits for capacity
    or a runner slot (``halted``); the runs in flight are finished, then the stop is raised."""
    if ctx.runner_record is None or ctx.runner_record_sha256 is None:
        raise SeedRefused("runner_record_required", "oracle-run mode needs --runner-record")
    slots = ctx.runner_slots or 1
    pending = list(tasks)
    flying: dict[asyncio.Task[list[str]], list[str]] = {}
    stops: list[Exception] = []
    noted = False

    def halted() -> bool:
        """A run in flight has ended with a stop that is not collected yet."""
        return any(
            task.done() and not task.cancelled() and task.exception() is not None for task in flying
        )

    try:
        while True:
            while pending and not stops and len(flying) < slots:
                try:
                    batch = sizer(ctx, pending)[0]
                    body = build_run_request(ctx, batch)
                    pending = [t for t in pending if t not in batch]
                    view = await admit_run(ctx, body, halted)
                except AdmissionHalted:
                    break  # this run never started; the stop is collected below
                except Exception as exc:  # noqa: BLE001 - a stop: raised once the runs end
                    stops.append(exc)
                    break
                flying[asyncio.create_task(finish_run(ctx, view, batch, body))] = batch
            if stops and flying and not noted:
                noted = True
                print(
                    f"stopped ({type(stops[0]).__name__}: {stops[0]}): no further run starts;"
                    f" waiting for {len(flying)} run(s) in flight",
                    file=sys.stderr,
                )
            if not flying:
                break
            done, _ = await asyncio.wait(flying, return_when=asyncio.FIRST_COMPLETED)
            for task in [task for task in flying if task in done]:  # in submission order
                del flying[task]
                try:
                    queued = task.result()
                except Exception as exc:  # noqa: BLE001 - a stop: raised once the runs end
                    stops.append(exc)
                    continue
                pending += [t for t in queued if t not in pending]
    finally:
        for task in flying:  # only when this coroutine itself is interrupted
            task.cancel()
        if flying:
            await asyncio.gather(*flying, return_exceptions=True)
    if stops:
        raise the_stop(stops)


# ------------------------------------------------------------------------------ the CLI


def configure_platform_endpoints(path: str | Path | None) -> dict[str, Any]:
    """The seeding tool requires the stack's platform-endpoints document and refuses to start
    without a valid one (fail closed)."""
    if not path:
        raise SystemExit("refusing to run: --platform-endpoints <path> is required")
    try:
        document = plans.set_platform_endpoints(str(path))
    except plans.PlatformEndpointsError as exc:
        raise SystemExit(f"refusing to run: {exc}") from None
    assert document is not None
    return document


def load_records(paths: Iterable[str]) -> dict[str, dict[str, Any]]:
    from chutes_sandboxes_builder.record import build_record_sha256

    out = {}
    for item in paths:
        path = Path(item)
        for file in sorted(path.glob("*.record.json")) if path.is_dir() else [path]:
            record = json.loads(file.read_bytes())
            out[build_record_sha256(record)] = record
    return out


def candidate_set(candidate: dict[str, Any], set_id: str) -> dict[str, Any]:
    """The pinned candidate's entry for ``set_id``, the one source of the set's metadata, R and
    tasks (``_set_doc``); a set the candidate does not have is a ``CatalogError``."""
    for item in candidate["sets"]:
        if item["set_id"] == set_id:
            return item
    raise CatalogError(f"task_not_listed: set {set_id!r} is absent from the candidate catalog")


def refuse_tasks(args: argparse.Namespace, tasks: list[str], exc: CatalogError) -> int:
    """A ``CatalogError`` before any request (the candidate, its pin or the set): a refusal line
    per requested task in the sweep's records file, then the refusal on stderr; exit 1."""
    out = Output(Path(args.out_dir), args.sweep)
    for task_id in tasks:
        out.record(
            record_line(
                args.sweep,
                args.mode,
                set_id=args.set,
                task_id=task_id,
                ref=None,
                outcome="refused",
                detail=str(exc),
            )
        )
    print(f"refused: {exc}", file=sys.stderr)
    return EXIT_REFUSED


def runner_slots(value: str) -> int:
    """``--runner-slots``: the stack's ``SANDBOX_RUNNER_SLOTS``, written as an integer from 1 to
    RUNNER_SLOTS_MAX (no sign, space or leading zero)."""
    if value not in {str(n) for n in range(1, RUNNER_SLOTS_MAX + 1)}:
        raise argparse.ArgumentTypeError(f"an integer from 1 to {RUNNER_SLOTS_MAX}, not {value!r}")
    return int(value)


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="chutes_sandboxes_runner.seed")
    ap.add_argument("--mode", required=True, choices=MODES)
    ap.add_argument("--sweep", required=True, choices=SWEEPS)
    ap.add_argument("--cohort-tee", choices=COHORT_TEES)
    ap.add_argument("--cohort-release-id")
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--candidate-sha256", required=True)
    ap.add_argument("--set", required=True)
    ap.add_argument("--tasks", required=True, help="comma-separated task ids")
    ap.add_argument("--platform-endpoints", required=True)
    ap.add_argument("--api-url", required=True)
    ap.add_argument("--password-file", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--ca-bundle")
    ap.add_argument("--tasks-root")
    ap.add_argument("--records", action="append", default=[])
    ap.add_argument("--runner-record")
    ap.add_argument("--runner-record-sha256")
    ap.add_argument("--route", choices=("worker", "other"), default="worker")
    ap.add_argument("--trials-dir", default="/tmp/chutes-sandboxes-seed")  # noqa: S108
    ap.add_argument(
        "--runner-slots",
        type=runner_slots,
        help="mode P: the stack's SANDBOX_RUNNER_SLOTS (1-16), at most that many oracle runs in"
        " flight and no wait for run_active; without it, mode S (one run at a time)",
    )
    return ap


async def run_seed(
    args: argparse.Namespace,
    *,
    sizer: Sizer = budget_sizing,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    clock: Callable[[], float] = time.time,
    poll_seconds: float = 30.0,
) -> int:
    """The tool after argument parsing and the password load; returns the exit status."""
    tasks = [t for t in args.tasks.split(",") if t]
    try:
        candidate = load_catalog_file(Path(args.candidate), args.candidate_sha256)
        if candidate.get("schema") != CANDIDATE_SCHEMA:
            raise CatalogError("--candidate is not the candidate catalog")
        cset = candidate_set(candidate, args.set)
    except CatalogError as exc:
        return refuse_tasks(args, tasks, exc)
    runner_record, runner_sha = None, None
    if args.mode == "oracle-run":
        if not args.runner_record or not args.runner_record_sha256:
            print("refused: oracle-run mode needs --runner-record and its sha256", file=sys.stderr)
            return EXIT_REFUSED
        runner_record = json.loads(Path(args.runner_record).read_bytes())
        runner_sha = args.runner_record_sha256
        # The record's digest is its canonical sha256 (SL-14).
        if canonical_sha256(runner_record) != runner_sha:
            print("refused: the runner record's sha256 differs", file=sys.stderr)
            return EXIT_REFUSED
    budget = RequestBudget(
        WORKER_DAILY_REQUESTS if args.route == "worker" else None, clock=clock, sleep=sleep
    )
    restore = install_request_budget(budget, args.ca_bundle)
    client = SandboxClient(args.api_url, ca_bundle=args.ca_bundle, holder=HOLDER, sleep=sleep)
    ctx = SeedContext(
        mode=args.mode,
        sweep=args.sweep,
        set_id=args.set,
        cset=cset,
        candidate_sha256=args.candidate_sha256,
        client=client,
        out=Output(Path(args.out_dir), args.sweep),
        api_url=args.api_url,
        cohort=SeedCohort(args.cohort_tee, args.cohort_release_id)
        if args.sweep == "accepting" and args.cohort_tee and args.cohort_release_id
        else None,
        ca_bundle=args.ca_bundle,
        tasks_root=Path(args.tasks_root) if args.tasks_root else None,
        trials_dir=Path(args.trials_dir),
        records=load_records(args.records),
        runner_record=runner_record,
        runner_record_sha256=runner_sha,
        sleep=sleep,
        poll_seconds=poll_seconds,
        runner_slots=args.runner_slots,
    )
    try:
        await check_sweep(client, args.sweep, args.cohort_release_id, args.cohort_tee)
        if args.mode == "console":
            await seed_console(ctx, tasks)
        else:
            if ctx.patch_transfer:
                ctx.served_set = await served_set_of(client, ctx.set_id)
            await seed_oracle_runs(ctx, tasks, sizer)
    except SeedRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except SeedStop as exc:
        print(f"seeding stopped: {exc}", file=sys.stderr)
        return EXIT_STOPPED
    finally:
        await client.aclose()
        restore()
        if ctx.out.kept:
            print(f"bundles: {ctx.out.bundles_dir}")
        if ctx.runner_busy_waits:
            print(
                f"runner_busy: {ctx.runner_busy_waits} pause(s) for a free runner slot (mode P)",
                file=sys.stderr,
            )
        if ctx.outside_cohort:
            print(
                f"outside the cohort: {ctx.outside_cohort} accepting line(s) not written, their"
                " TD's TEE or release is not --cohort-tee/--cohort-release-id (records:"
                " facts.outside_cohort)",
                file=sys.stderr,
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.sweep == "accepting" and not (args.cohort_release_id and args.cohort_tee):
        print(
            "refused: --sweep accepting needs --cohort-tee and --cohort-release-id",
            file=sys.stderr,
        )
        return EXIT_REFUSED
    configure_platform_endpoints(args.platform_endpoints)
    HOLDER.set_token(Path(args.password_file).read_text().rstrip(" \t\r\n"))
    try:
        return asyncio.run(run_seed(args))
    finally:
        HOLDER.clear()


if __name__ == "__main__":
    sys.exit(main())
