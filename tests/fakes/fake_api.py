"""In-memory fake of the sandbox API's ``/v1`` and ``/internal/v1`` routes (SL-01, SL-02,
SL-04). Test double only.

It covers phase state, the tri-state ``candidate_started`` flag, record sequence headers,
content digests, transcript and attestation states, seeded file trees, exec by ``exec_id`` with
202 long-polls, idempotency keys, transport faults, and the runner routes. Commands run for real
under bubblewrap in a per-sandbox root (``tests/fakes/executor.py``) or through a scripted hook.

The shapes follow SL-01.
"""

from __future__ import annotations

import asyncio
import contextlib
import fnmatch
import gzip
import hashlib
import io
import itertools
import json
import math
import os
import posixpath
import re
import shutil
import tarfile
import tempfile
import threading
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import TypeAdapter, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from chutes_sandboxes import egress_plan as ep
from chutes_sandboxes import plans
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.reference import InvalidReference
from chutes_sandboxes.reference import parse as parse_reference
from chutes_sandboxes.trust import catalog as trust_catalog
from tests.fakes.executor import BwrapExecutor, ExecOutcome, prepare_root

PASSWORD = "fake-site-password-0123456789"
RUNNER_TOKEN = "f" * 64
SITE_PREFIX = "/api/sandbox"  # the path under which vms.chutes.ai serves the sandbox API
INLINE_LIMIT = 16 * 1024 * 1024  # what an exec's answer holds of each stream
# The kinds the sandbox API's bodies route stores (api/sandbox/bodies.py KINDS).
BODY_KINDS = ("model_request", "model_response", "model_delivered", "scoring_input")
# Each TEE's shared shape (a shared member's machine type, ``SHAPES_V4``).
SHARED_MACHINE_TYPES = {"tdx": "c3-standard-8", "sev-snp": "n2d-standard-32"}
# The fake API's own platform-endpoints document, as the sandbox API holds its own: the one
# inside the runtime's shared fixture (byte copy, tests/fixtures/shared), never the client's
# deploy asset.
PLATFORM_ENDPOINTS: dict[str, Any] = json.loads(
    (
        Path(__file__).resolve().parents[1] / "fixtures/shared/sandbox_egress_plan_v1.json"
    ).read_text()
)["platform_endpoints"]


def write_platform_endpoints(path: Path) -> Path:
    """Write the shared fixture's platform-endpoints document to ``path`` (a configured
    client's file)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(PLATFORM_ENDPOINTS, sort_keys=True))
    return path


# The fake API signs the task list it serves with this throwaway catalog
# publisher key (made per test process, never written except as its public half), and every test
# client trusts it (tests/conftest.py ``_catalog_publisher``).
CATALOG_PUBLISHER = ec.generate_private_key(ec.SECP256R1())


def write_catalog_publisher(path: Path) -> Path:
    """Write the fake publisher's public key (PEM) to ``path``, a client's
    ``CHUTES_SANDBOX_CATALOG_KEY``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        CATALOG_PUBLISHER.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


_INT = TypeAdapter(int)  # the sandbox API's FastAPI query parsing of an ``int`` parameter

Handler = Callable[
    ["FakeSandbox", list[str], str | None, dict[str, str], float], Awaitable[ExecOutcome | None]
]


# The sandbox API's nine SL-10 attestation checks, in SL-10 order.
SL10_CHECKS = (
    "serving_chain",
    "boot_spki_registered",
    "session_signature",
    "session_matches_start",
    "quote_signature_dcap",
    "quote_report_data",
    "measurements_match_pin",
    "gcp_firmware_endorsed",
    "td_identity",
)


def _now(later: float = 0.0) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + later))


def _err(
    status: int,
    code: str,
    message: str = "",
    retryable: bool = False,
    headers: dict[str, str] | None = None,
    details: dict | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "error_code": code,
        "message": message,
        "retryable": retryable,
        "request_id": "req-" + uuid.uuid4().hex[:12],
    }
    if details:
        body["details"] = details
    return JSONResponse(
        body, status_code=status, headers={"Cache-Control": "no-store", **(headers or {})}
    )


def _ok(body: Any, status: int = 200, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        body, status_code=status, headers={"Cache-Control": "no-store", **(headers or {})}
    )


@dataclass
class FakeSandbox:
    id: str
    owner: dict[str, Any]
    plan: dict[str, Any]
    image: dict[str, Any]
    workdir: str | None
    user: str | None
    env: dict[str, str]
    lifetime_seconds: int
    root: Path
    create_body: dict[str, Any]
    state: str = "starting"
    phase: str = "bootstrap"
    revision: int = 0
    candidate_started: bool | None = False
    attestation_state: str = "pending"
    pending_views: int = 0  # of a running sandbox (``faults.attestation_pending_polls``)
    transcript_state: str = "open"
    records: list[dict[str, Any]] = field(default_factory=list)
    execs: dict[str, dict[str, Any]] = field(default_factory=dict)
    processes: dict[str, dict[str, Any]] = field(default_factory=dict)
    polls: int = 0
    error: dict[str, Any] | None = None
    created_at: str = field(default_factory=_now)
    deleted: bool = False
    hide_candidate_started: bool = False
    close_polls_left: int = 0
    # The verified session's runtime and issuance (SL-09 ``runtime.storage_mode``, ``issued_at``).
    storage_mode: str = "tmpfs"
    issued_at: str = field(default_factory=_now)
    # The TEE of the member it bound (the view's ``tee_type``), and the TEE its
    # signed session names when a test makes it differ (``None``: the bound one).
    tee_type: str | None = None
    signed_tee: str | None = None
    # The view's ``boundary`` block (``{"mode": "isolated"}``, or a shared
    # sandbox's mode, trust domain, member and co-tenant counts), and the signed session's v4
    # ``boundary`` when a test makes it differ (``None``: the one the view names).
    boundary: dict[str, Any] = field(default_factory=lambda: {"mode": "isolated"})
    signed_boundary: dict[str, Any] | None = None
    # The sandbox API's ``started_at`` and ``lifetime_deadline_at`` (set when the sandbox is
    # running), its ``ended_at`` (``removed_at``, the time its VM is gone, some time after the
    # delete and its complete transcript: until then a view reads ``closing`` and names no end)
    # and its retirement: set at the delete here, to ``Faults.retirement_after_delete`` (proven by
    # default; the sandbox API proves it once the VM, or for a shared sandbox the slot, is
    # released, and marks it failed when it cannot).
    started_at: str | None = None
    lifetime_deadline_at: str | None = None
    ended_at: str | None = None
    removed_at: float = 0.0
    retirement_state: str = "pending"
    retired_at: str | None = None

    def record(self, op: str, **fields: Any) -> int:
        accept_seq = len(self.records)
        base = {
            "op": op,
            "egress_phase": self.phase,
            "egress_revision": self.revision,
            "candidate_started": self.candidate_started,
        }
        self.records.append(dict(base, seq=accept_seq, stage="accept"))
        self.records.append(dict(base, seq=accept_seq + 1, stage="outcome", **fields))
        return accept_seq + 1

    @property
    def head(self) -> int:
        return len(self.records) - 1

    def view(self) -> dict[str, Any]:
        egress: dict[str, Any] = {
            "plan_sha256": plans.plan_sha256(self.plan),
            "phase": self.phase,
            "revision": self.revision,
            "candidate_started": self.candidate_started,
            "public_egress": plans.plan_is_public(self.plan),
        }
        if self.hide_candidate_started:
            del egress["candidate_started"]
        removing = time.time() < self.removed_at
        return {
            "id": self.id,
            "tee_type": self.tee_type,
            "boundary": json.loads(json.dumps(self.boundary)),
            "state": "closing" if removing else self.state,
            "error": self.error,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "ended_at": None if removing else self.ended_at,
            "lifetime_deadline_at": self.lifetime_deadline_at,
            "owner": self.owner,
            "image": self.image,
            "workdir": self.workdir,
            "user": self.user,
            "storage_mode": self.storage_mode,
            "egress": egress,
            "attestation": {
                "state": self.attestation_state,
                "measurement_name": "fake",
                "session_sha256": "0" * 64,
                "verified_at": None,
            },
            "transcript": {
                "state": self.transcript_state,
                "records": len(self.records),
                "head_sha256": hashlib.sha256(str(self.head).encode()).hexdigest(),
            },
            "retirement": self._retirement(),
        }

    def _retirement(self) -> dict[str, Any]:
        """The sandbox API's ``RetirementView``: an isolated sandbox's VM deleted (its instance
        and disk 404), or a shared sandbox's slot released."""
        isolated = self.boundary.get("mode") != "shared_vm"
        return {
            "state": self.retirement_state,
            "kind": "vm_deleted" if isolated else "slot_released",
            "instance_404_at": self.retired_at if isolated else None,
            "disk_404_at": self.retired_at if isolated else None,
        }


@dataclass
class Faults:
    """Behaviour switches the tests set. Keys of the ``*_once`` maps are (method, route)."""

    connect_error_once: dict[tuple[str, str], int] = field(default_factory=dict)
    drop_reply_once: dict[tuple[str, str], int] = field(default_factory=dict)
    status_once: dict[tuple[str, str], list[tuple[int, str, bool, dict]]] = field(
        default_factory=dict
    )
    corrupt_content_once: dict[tuple[str, str], int] = field(default_factory=dict)
    create_refusal: dict[str, tuple[int, str]] = field(default_factory=dict)  # image -> err
    start_failure: str | None = None  # e.g. "attestation_failed"
    # The failed view's ``error.details`` (the API's start failure: ``{td_code, reason}``), if any.
    start_failure_details: dict[str, Any] | None = None
    running_after_polls: int = 0
    exec_202_polls: int = 0
    close_transcript: str = "complete"  # complete | incomplete | open (never terminal)
    attestation: str = "verified"
    # So many views of a running sandbox still read ``pending``, then ``attestation``'s state.
    attestation_pending_polls: int = 0
    candidate_started_unreadable: bool = False
    output_missing: bool = False
    grader_never_running: bool = False
    create_delay_once: float = 0.0
    close_polls_open: int = 0  # GETs after DELETE that still show transcript "open"
    begin_on_create: bool = False  # the sandbox is running (begin recorded) when created
    omit_record_seq: bool = False  # GET files answers without X-Sandbox-Record-Seq
    # (method, route) -> [status]: a proxy answers this bare (non-SL-02) status before the
    # request reaches the origin, e.g. nginx's HTML 502 while sandbox-api restarts.
    bare_status_once: dict[tuple[str, str], list[int]] = field(default_factory=dict)
    # (method, route) -> seconds: the origin's reply is delayed (a slow or hanging GET).
    reply_delay: dict[tuple[str, str], float] = field(default_factory=dict)
    get_delay_after_delete: float = 0.0  # the next GET of a deleted sandbox's view hangs
    # (method, route) -> [(status, error_code)]: the origin processes the request, then the
    # edge answers this status instead of the origin's reply (a 502/504 after commit).
    edge_status_after_once: dict[tuple[str, str], list[tuple[int, str]]] = field(
        default_factory=dict
    )
    # (method, route) -> per-attempt script, consumed before every other fault: "connect" (a
    # connect error; the origin never sees it), "lost" (the origin processes it, the reply is
    # lost), "<status>:<error_code>" (the edge answers this SL-02 envelope, retryable false,
    # without reaching the origin) or "pass". A mixed history, e.g. ["lost", "connect"].
    # "malformed" / "noid": the origin processes it, and its status arrives with a body that is
    # not JSON / a JSON object without an id. "hold": processed, and the reply never arrives.
    # "badgzip" / "badgzip-502": processed, and its status (or an edge 502) arrives with a body
    # its Content-Encoding cannot decode (httpx DecodingError).
    # "unreadable:<status>:<kind>": processed, and the reply (status "origin": the origin's own;
    # else this status) arrives with a body that cannot be decoded, ``kind`` one of
    # UNREADABLE_KINDS. "view:<kind>": the origin answers a sandbox view, which arrives as
    # UNUSABLE_VIEWS[kind].
    sequence: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    # One of UNUSABLE_VIEWS: every GET of a sandbox's view is answered by the origin, then
    # arrives as a body that decodes but is no usable view; with
    # ``unusable_view_after_delete`` only once the sandbox is deleted (the terminal poll).
    unusable_view: str | None = None
    unusable_view_after_delete: bool = False
    # The TEE every create binds whatever it asked for (a misbehaving API), and
    # the TEE every signed session names whatever the sandbox bound (``None``: the bound one).
    bind_tee: str | None = None
    session_tee: str | None = None
    # A misbehaving API: every create's view names this ``boundary`` block,
    # and every signed session this v4 ``boundary`` block, whatever the sandbox bound (``None``:
    # the bound one).
    bind_boundary: dict[str, Any] | None = None
    session_boundary: dict[str, Any] | None = None
    # This many process views of an exited process answer
    # ``outputs_stored`` false before its streams are stored.
    process_outputs_unstored: int = 0
    # sandboxd's stored cap per background stream (64 MiB there): a longer stream keeps only
    # its first this many bytes (``truncated``), while the log file still receives every byte.
    process_stream_cap: int | None = None
    # The retirement as a delete leaves it: "proven" (the VM or slot is gone at once), "failed"
    # (the sandbox API gave up proving the instance and disk gone, ``_delete_member``) or
    # "pending" (never proven while the test runs).
    retirement_after_delete: str = "proven"
    # How long after its delete a sandbox's VM is gone, which ends it. The service takes about
    # half a minute.
    removal_seconds: float = 30.0


# Bodies no decoder can read: JSON nested past the decoder's recursion bound, a bad
# Content-Encoding, a bad text encoding, invalid JSON.
UNREADABLE_KINDS = ("deep", "gzip", "utf8", "json")


def unreadable_reply(status: int, kind: str, request: httpx.Request) -> httpx.Response:
    headers = {"content-type": "application/json"}
    if kind == "gzip":
        headers["content-encoding"] = "gzip"
        return httpx.Response(
            status, headers=headers, stream=httpx.ByteStream(b"not gzip at all"), request=request
        )
    content = {
        "deep": b'{"error_code":"internal_error","details":'
        + b"[" * 100_000
        + b"]" * 100_000
        + b"}",
        "utf8": b'{"error_code":"internal_error","message":"\xff\xfe"}',
        "json": b'{"error_code":"internal_error",',
    }[kind]
    return httpx.Response(status, headers=headers, content=content, request=request)


def _with(view: dict[str, Any], **fields: Any) -> dict[str, Any]:
    return dict(view, **fields)


# Bodies that decode but are no usable SandboxView: not an object, or a malformed egress,
# candidate_started or transcript.
UNUSABLE_VIEWS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "list": lambda view: [],
    "null": lambda view: None,
    "string": lambda view: "running",
    "number": lambda view: 7,
    "egress": lambda view: _with(view, egress=[view["egress"]]),
    "flag": lambda view: _with(
        view,
        egress=dict(view["egress"], candidate_started=str(view["egress"]["candidate_started"])),
    ),
    "transcript": lambda view: _with(view, transcript=view["transcript"]["state"]),
}


class FakeStack:
    """State shared by the ASGI app; also serves the tests' assertions."""

    def __init__(self, base_dir: Path | None = None, *, executor: Handler | None = None) -> None:
        self._tmp = None
        if base_dir is None:
            self._tmp = tempfile.mkdtemp(prefix="fake-api-")
            base_dir = Path(self._tmp)
        self.base_dir = Path(base_dir)
        self.sandboxes: dict[str, FakeSandbox] = {}
        self.idempotency: dict[tuple, tuple[str, Any]] = {}
        self.outputs: dict[str, bytes] = {}
        self.requests: list[dict[str, Any]] = []
        # What ``GET /usage`` of the site says a sandbox of each TEE costs an hour (``None``: no
        # price).
        self.hourly: dict[str, float | None] = {"tdx": 0.2225, "sev-snp": 0.186}
        # Further bearers of the console account, such as a vms API key of the site's form.
        self.site_keys: set[str] = set()
        self.faults = Faults()
        self.executor = BwrapExecutor()
        self.exec_hook = executor
        self.images = [
            {
                "import_id": 1,
                "source_reference": "python:3.12-slim",
                "repository": "sandbox/library/python",
                "manifest_digest": "sha256:" + "1" * 64,
                "imported_at": "2026-10-08T00:00:00Z",
            }
        ]
        self.builds: set[tuple[str, str, str]] = set()
        # Registered build records, in registration order: {sha, set_id, task_id, variant}. As
        # in the sandbox API: a record-sha build_ref resolves exactly that record; the dict form
        # resolves the newest registration of {set, task, variant}. Empty: builds unchecked.
        self.registrations: list[dict[str, str]] = []
        # GET /v1/sets serves this document (the API serves the task list it loaded at start).
        self.task_list: dict[str, Any] = json.loads(
            (Path(__file__).resolve().parents[2] / "catalog/sets.json").read_text()
        )
        # GET /v1/sets/statement signs the bytes GET /v1/sets serves for the request's own
        # origin (``catalog_audience`` replaces it), with ``CATALOG_PUBLISHER``. ``sets_body``
        # and ``statement_body``, when set, are served instead (a test's re-serialisation or
        # foreign statement).
        self.catalog_environment = "vms"
        self.catalog_audience: str | None = None
        self.catalog_sequence = 1
        self.catalog_lifetime = 90 * 86400
        self.sets_body: bytes | None = None
        self.statement_body: bytes | None = None
        # One entry per accepted file PUT: the query's ``mode`` text and the octal text the API
        # forwards to sandboxd (``None`` without a mode).
        self.file_modes: list[dict[str, Any]] = []
        self.seed_files: dict[str, bytes] = {}
        self.counter = itertools.count(1)
        self.lock = threading.Lock()
        # runner side (SL-04)
        self.runs: list[dict[str, Any]] = []
        self.claimed: dict[str, dict[str, Any]] = {}
        self.heartbeats: list[dict[str, Any]] = []
        self.trials: dict[str, list[dict[str, Any]]] = {}
        self.results: dict[str, list[dict[str, Any]]] = {}
        self.finished: dict[str, dict[str, Any]] = {}
        self.bodies: dict[tuple[str, str, str], bytes] = {}  # (run_id, kind, sha256) -> bytes
        self.cancel_run_id: str | None = None
        self.validate: Callable[[dict], dict] | None = None
        self.tar_override: dict[str, bytes] = {}
        # sandboxd's GET /tar archives the directory itself first (``tar -c -C <parent> --
        # <name>``, re-rooted at ``.``): True adds that ``.`` member, so an empty directory's
        # archive is not empty (off by default: the earlier tests' archives keep their bytes).
        self.tar_root_member = False
        self.on_create: Callable[[Path], None] | None = None
        # Each new sandbox's storage mode and session issuance (None: its
        # creation time), and a hook that may append wire-shaped transcript records to it.
        self.storage_mode = "tmpfs"
        self.issued_at: str | None = None
        self.on_sandbox: Callable[[FakeSandbox], None] | None = None
        # whoami's capacity (``capacity_script`` answers first, one per call), the
        # SL-11 pin set ``GET /v1/pins`` serves, the release and measurement every session
        # names, and the public runs (``POST /v1/runs``; each takes the next ``run_scripts``
        # entry: ``{view: {...}, trials: [...], bundle: bytes, polls: int}``).
        self.capacity: dict[str, Any] = {
            "sandbox_role_live": 0,
            "sandbox_role_free": 6,
            "runner_role_live": 0,
            "run_active": False,
        }
        self.capacity_script: list[dict[str, Any]] = []
        # At most this many sandboxes open at once (None: no cap). A create past it is the
        # sandbox API's 429 ``sandbox_quota_exceeded`` (no free sandbox-role slot), and whoami's
        # ``sandbox_role_free`` counts the slots left; ``peak_open`` is the most ever open.
        self.capacity_cap: int | None = None
        self.peak_open = 0
        self.release_id = "r2"
        self.measurement_name = "cpu-r2"
        # ``GET /v1/pins`` serves pin set v2, one release per TEE;
        # the verified sessions here are the TDX release's (``tee_type``).
        self.tee_type = "tdx"
        # The TEEs a create or run may name (else 400 ``tee_not_offered``). A
        # create with ``any`` (or a run-owned one) binds ``tee_type``, or the TEE
        # ``session_runtime`` names for it; a named TEE binds that TEE.
        self.offered_tees: tuple[str, ...] = ("tdx", "sev-snp")
        self.pin_set: bytes = (
            json.dumps(
                {
                    "schema": "chutes.sandbox-pin-set.v2",
                    "releases": [
                        {
                            "tee_type": "tdx",
                            "release_id": "r2",
                            "pins": [{"measurement_name": "cpu-r2"}],
                        }
                    ],
                }
            )
            + "\n"
        ).encode()
        self.public_runs: dict[str, dict[str, Any]] = {}
        self.run_scripts: list[dict[str, Any]] = []
        self.export_phases: list[str | None] = []  # the finish phase at each export fetch
        self.run_requests: list[dict[str, Any]] = []  # bodies that passed every check
        # The runner TD's client: sandbox ids as the sandbox API issues them (uuid4), and the
        # session document a sandbox's attestation view carries (``None``: the default one).
        self.uuid_ids = False
        self.session_document: Callable[[FakeSandbox], dict[str, Any]] | None = None
        # A hosted OpenShell variant trial (tests/harbor_pinned/test_variant_trial.py): the next
        # sandbox ids the API issues, one sandbox's whole attestation view (``None``: the default
        # one) and the TD's answer to a credential install (``None``: the route is not served).
        self.next_ids: list[str] = []
        self.attestation_view: Callable[[FakeSandbox], dict[str, Any] | None] | None = None
        self.openshell_credentials: Callable[[FakeSandbox, bytes], dict[str, Any]] | None = None
        # The run ids whose agent sandboxes are OpenShell variant sandboxes (chutes-api's run row
        # names the variant): an exec ``user`` on one is refused before its grade handoff, which
        # here is the advance into grading (the fake makes no grader container).
        self.variant_run_ids: set[str] = set()
        # Every exec request as the API saw it: the sandbox, its phase, the user and whether the
        # identity rule refused it.
        self.exec_log: list[dict[str, Any]] = []
        # The default session document as one sandbox's view would carry it, edited (``None``: as
        # it is), so a test can change one sandbox's signed session and keep the others'.
        self.session_edit: Callable[[FakeSandbox, dict[str, Any]], dict[str, Any]] | None = None
        # The ``(tee_type, release_id)`` one sandbox's default session names (``None``: the
        # stack's ``tee_type`` and ``release_id`` for every sandbox), so that the API can bind the
        # two creates of a console patch-transfer trial on different TEEs or releases.
        self.session_runtime: Callable[[FakeSandbox], tuple[str, str]] | None = None
        # Bring your own image: import jobs and upload sessions, each owned by the caller's
        # account (``X-Chutes-Sandbox-Account`` on a password request, else ``operator``; runner
        # callers have none). A job reads ``running`` for ``image_job_polls`` GETs, then ends:
        # failed with ``image_failures[<source reference, or "upload">]`` (error_code, message)
        # when scripted, or by the fake's own archive-layout check, else admitted. Shapes,
        # statuses and codes are the sandbox API's; a session's parts are ``upload_part_bytes``
        # long (the vms stack's ``SANDBOX_UPLOAD_PART_BYTES``, 30 MiB; the sandbox API's default
        # is 32 MiB; a test may make them small); an admitted image gets the next ``import_ids``
        # number.
        self.image_jobs: dict[str, dict[str, Any]] = {}
        self.uploads: dict[str, dict[str, Any]] = {}
        self.image_job_polls = 1
        self.image_failures: dict[str, tuple[str, str]] = {}
        self.upload_part_bytes = 30 * 1024 * 1024
        self.import_ids = itertools.count(1001)
        # Shared VMs (the trust-domain routes as the sandbox API answers them: a domain's
        # default lifetime is a default sandbox's plus 600 s, and a name whose domain is
        # closing, closed or expired is free for a new domain): the
        # boundaries the stack offers (``SANDBOX_BOUNDARIES``); every direct trust domain by id
        # (its account and name, its members with ``member_slots`` live slots each, packed in
        # creation order, never shared between domains, and its ``created``/``expires`` epoch
        # seconds); every domain create's body; each shared sandbox's member; and whether the
        # isolated sessions are v4 (images TDX r5 and SNP r2) or earlier (no boundary block).
        self.boundaries_offered: tuple[str, ...] = ("isolated", "shared_vm")
        self.trust_domains: dict[str, dict[str, Any]] = {}
        self.member_slots = 4
        # The member version its shared VMs sign (shared module revision 3): 1 for the earlier
        # images, 2 from shared module revision 3 on (shared module revision 3.2's rows: 240 MiB
        # control and 256 MiB egress per slot, 17 or 81 slots). A gVisor
        # domain's members are member v2 whatever this says.
        self.member_version = 1
        self.domain_requests: list[dict[str, Any]] = []
        self.member_of: dict[str, dict[str, Any]] = {}
        self.session_v4 = False
        self.domain_seq = itertools.count()
        # The gVisor runtime (client 0.5.0): the TEEs whose
        # release offers ``gvisor`` (a domain asking for it elsewhere is 400
        # ``runtime_not_offered``) and the runsc release a gVisor domain's views and sessions
        # name. A gVisor sandbox's signed session is v5 (``sandbox_variant: "standard"``).
        self.gvisor_tees: tuple[str, ...] = ()
        self.gvisor_release = "release-20261116.0"
        # The request rate limit of the create class (chutes-api ``ratelimit``, the scale driver's
        # tests): ``(per_minute, burst)`` tokens per account for ``POST /v1/sandboxes`` and ``POST
        # /v1/trust-domains`` (``None``: no limit). A request past it is 429 ``rate_limited`` with
        # ``Retry-After`` and takes no token; each refusal is kept in ``rate_refusals``.
        self.rate_limit: tuple[int, int] | None = None
        self.rate_buckets: dict[str, tuple[float, float]] = {}
        self.rate_refusals: list[dict[str, Any]] = []

    def take_create_token(self, account: str | None, route: str) -> int | None:
        """One create-class token of ``account`` (chutes-api ``RateLimiter.take`` for one
        account bucket): ``None`` when taken, else the ``Retry-After`` seconds (at least 1). A
        caller without an account (the runner) takes none."""
        if self.rate_limit is None or account is None:
            return None
        per_minute, burst = self.rate_limit
        if not per_minute:
            return None
        now = time.monotonic()
        with self.lock:
            tokens, at = self.rate_buckets.get(account, (float(burst), now))
            tokens = min(float(burst), tokens + (now - at) * per_minute / 60)
            if tokens < 1:
                self.rate_buckets[account] = (tokens, now)
                wait = max(1, math.ceil((1 - tokens) * 60 / per_minute))
                self.rate_refusals.append({"account": account, "route": route, "wait": wait})
                return wait
            self.rate_buckets[account] = (tokens - 1, now)
        return None

    def close(self) -> None:
        for sbx in self.sandboxes.values():
            self.executor.stop_persistent(sbx.root)
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)

    # ------------------------------------------------------------------ helpers for tests

    def open_count(self) -> int:
        """Sandboxes created and not yet deleted (the caller holds ``lock``)."""
        return sum(1 for sbx in self.sandboxes.values() if not sbx.deleted)

    def sandbox_bodies(self) -> list[dict[str, Any]]:
        return [s.create_body for s in self.sandboxes.values()]

    def find_domain(self, account: str | None, name: str) -> dict[str, Any] | None:
        """The sandbox API's ``trust_domains.find``: the account's domain of that name that is
        not closed (the newest), else the newest closed one; ``None`` for none."""
        named = [
            d for d in self.trust_domains.values() if d["account"] == account and d["name"] == name
        ]
        live = [d for d in named if d["state"] != "closed"]
        pool = live or named
        return max(pool, key=lambda d: (d["created"], d["seq"])) if pool else None

    @staticmethod
    def domain_open(domain: dict[str, Any]) -> bool:
        """The sandbox API's ``is_open``: ``open`` and not past its ``expires_at``."""
        return domain["state"] == "open" and domain["expires"] > time.time()

    def pass_time(self, seconds: float) -> None:
        """Time passes for the trust domains: every domain's creation and expiry move ``seconds``
        into the past (the client and the fake keep reading the same wall clock)."""
        for domain in self.trust_domains.values():
            domain["created"] -= seconds
            domain["expires"] -= seconds

    def close_finished(self) -> list[str]:
        """The sandbox API's pool-loop step: every closing domain, and every open one past its
        expiry, with no live sandbox (its members released at once here) becomes ``closed``. A
        released member is marked so (``released``): the domain's view lists only members whose
        claim is held, as chutes-api's ``trust_domains.view`` does."""
        closed = []
        for domain in self.trust_domains.values():
            ended = domain["state"] == "closing" or (
                domain["state"] == "open" and domain["expires"] <= time.time()
            )
            if ended and not any(m["live"] for m in domain["members"]):
                domain["state"] = "closed"
                for member in domain["members"]:
                    member["released"] = True
                closed.append(domain["id"])
        return closed

    def task_list_bytes(self) -> bytes:
        """The bytes the sandbox API serves as ``GET /v1/sets`` for the current ``task_list``."""
        return bytes(JSONResponse(self.task_list).body)

    def catalog_statement(self, audience: str) -> bytes:
        """The envelope the sandbox API serves as ``GET /v1/sets/statement``: the current task
        list signed by ``CATALOG_PUBLISHER`` for ``audience``, issued a minute ago."""
        issued_at = int(time.time()) - 60
        payload = trust_catalog.payload_bytes(
            trust_catalog.build_payload(
                self.task_list_bytes(),
                environment=self.catalog_environment,
                audience=audience,
                sequence=self.catalog_sequence,
                issued_at=issued_at,
                expires_at=issued_at + self.catalog_lifetime,
            )
        )
        signature = CATALOG_PUBLISHER.sign(payload, ec.ECDSA(hashes.SHA256()))
        return trust_catalog.envelope_bytes(payload, signature)

    def calls(self, method: str | None = None, route: str | None = None) -> list[dict]:
        return [
            r
            for r in self.requests
            if (method is None or r["method"] == method) and (route is None or r["route"] == route)
        ]

    def write_file(self, sandbox_id: str, path: str, data: bytes) -> None:
        target = self.sandboxes[sandbox_id].root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def read_file(self, sandbox_id: str, path: str) -> bytes:
        return (self.sandboxes[sandbox_id].root / path.lstrip("/")).read_bytes()

    def add_run(self, spec: dict[str, Any], model_key: str | None = None) -> str:
        run_id = "run-" + uuid.uuid4().hex[:8]
        self.runs.append({"run_id": run_id, "spec": spec, "model_key": model_key})
        return run_id

    def transport(self) -> FaultTransport:
        return FaultTransport(self, httpx.ASGITransport(app=build_app(self)))


def route_of(path: str) -> str:
    parts = path.split("/")
    out = []
    for index, part in enumerate(parts):
        previous = parts[index - 1] if index else ""
        out.append("{id}" if previous in ID_PARENTS else part)
    return "/".join(out)


# The path segments an id follows (your own images: an upload session, an import job and a
# part number).
ID_PARENTS = (
    "sandboxes",
    "exec",
    "processes",
    "outputs",
    "runs",
    "trials",
    "uploads",
    "jobs",
    "parts",
    "trust-domains",
    "members",
)


class FaultTransport(httpx.AsyncBaseTransport):
    """Wraps the ASGI transport with connect errors, lost replies and corrupted digests."""

    def __init__(self, stack: FakeStack, inner: httpx.AsyncBaseTransport) -> None:
        self.stack = stack
        self.inner = inner

    @staticmethod
    def _take(table: dict, key: tuple[str, str]) -> bool:
        if table.get(key, 0) > 0:
            table[key] -= 1
            return True
        return False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith(f"{SITE_PREFIX}/"):
            path = request.url.path.removeprefix(SITE_PREFIX)
            request.url = request.url.copy_with(path=path)
        key = (request.method, route_of(request.url.path))
        faults = self.stack.faults
        step = faults.sequence[key].pop(0) if faults.sequence.get(key) else None
        if step == "connect":
            raise httpx.ConnectError("fake connect error", request=request)
        if step == "lost":
            response = await self.inner.handle_async_request(request)
            await response.aread()
            raise httpx.ReadError("fake lost reply", request=request)
        if step in ("malformed", "noid"):
            # The origin processes it; its success arrives with an unusable body.
            response = await self.inner.handle_async_request(request)
            await response.aread()
            return httpx.Response(
                response.status_code,
                headers={"content-type": "application/json"},
                content=b"{" if step == "malformed" else b'{"state": "starting"}',
                request=request,
            )
        if step in ("badgzip", "badgzip-502"):
            # The origin processes it; its reply (or the edge's 502) arrives with a body its
            # Content-Encoding cannot decode: httpx raises DecodingError.
            response = await self.inner.handle_async_request(request)
            await response.aread()
            return httpx.Response(
                response.status_code if step == "badgzip" else 502,
                headers={"content-type": "application/json", "content-encoding": "gzip"},
                stream=httpx.ByteStream(b"not gzip at all"),
                request=request,
            )
        if step is not None and step.startswith("unreadable:"):
            _, status, kind = step.split(":")
            response = await self.inner.handle_async_request(request)
            await response.aread()
            code = response.status_code if status == "origin" else int(status)
            return unreadable_reply(code, kind, request)
        if step is not None and step.startswith("view:"):
            # The origin answers this view; it arrives as UNUSABLE_VIEWS[kind].
            response = await self.inner.handle_async_request(request)
            return self._unusable(step.split(":", 1)[1], await response.aread(), request)
        if step == "hold":
            # The origin processes it; the reply never arrives (a cancel lands meanwhile).
            response = await self.inner.handle_async_request(request)
            await response.aread()
            await asyncio.Event().wait()
        if step is not None and ":" in step:
            status, code = step.split(":", 1)
            return httpx.Response(
                int(status),
                json={"error_code": code, "message": "edge", "retryable": False},
                request=request,
            )
        if self._take(faults.connect_error_once, key):
            raise httpx.ConnectError("fake connect error", request=request)
        bare = faults.bare_status_once.get(key)
        if bare:
            status = bare.pop(0)
            return httpx.Response(
                status,
                headers={"content-type": "text/html"},
                content=b"<html><body><h1>%d Bad Gateway</h1></body></html>" % status,
                request=request,
            )
        if faults.reply_delay.get(key):
            await asyncio.sleep(faults.reply_delay[key])
        if faults.get_delay_after_delete and key == ("GET", "/v1/sandboxes/{id}"):
            sbx = self.stack.sandboxes.get(request.url.path.rsplit("/", 1)[-1])
            if sbx is not None and sbx.deleted:
                delay, faults.get_delay_after_delete = faults.get_delay_after_delete, 0.0
                await asyncio.sleep(delay)
        response = await self.inner.handle_async_request(request)
        if self._take(faults.drop_reply_once, key):
            await response.aread()
            raise httpx.ReadError("fake lost reply", request=request)
        edge = faults.edge_status_after_once.get(key)
        if edge:
            status, code = edge.pop(0)
            await response.aread()
            return httpx.Response(
                status,
                json={"error_code": code, "message": "edge", "retryable": False},
                request=request,
            )
        if self._take(faults.corrupt_content_once, key):
            body = await response.aread()
            headers = dict(response.headers)
            headers["x-sandbox-content-sha256"] = "0" * 64
            return httpx.Response(
                response.status_code, headers=headers, content=body, request=request
            )
        if faults.unusable_view is not None and key == ("GET", "/v1/sandboxes/{id}"):
            sbx = self.stack.sandboxes.get(request.url.path.rsplit("/", 1)[-1])
            if sbx is not None and (sbx.deleted or not faults.unusable_view_after_delete):
                body = await response.aread()
                if response.status_code == 200:
                    return self._unusable(faults.unusable_view, body, request)
        return response

    @staticmethod
    def _unusable(kind: str, body: bytes, request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(UNUSABLE_VIEWS[kind](json.loads(body))).encode(),
            request=request,
        )


def _caller(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:]
    if token == PASSWORD:
        return "password"
    if token == RUNNER_TOKEN:
        return "runner"
    return None


def _account(request: Request, caller: str | None) -> str | None:
    """Bring your own image: the account of a password request, from the site's trusted header
    (the sandbox API reads it only on the site's credential); without it, the operator. Runner
    callers have no account."""
    if caller != "password":
        return None
    return request.headers.get("x-chutes-sandbox-account") or "operator"


def _no_account(caller: str | None) -> JSONResponse:
    return _err(401, "unauthorized") if caller is None else _err(403, "forbidden")


# The sandbox API's upload limit (4 GiB of layers with the archive's own files) and its
# docker-archive refusal (image_jobs.ACCEPTED_ARCHIVE, oci_archive.DOCKER_ARCHIVE): it names the
# accepted format and the guide's section, and no producer command.
UPLOAD_LIMIT = 4 * 1024**3 + 64 * 1024**2
DOCKER_ARCHIVE = (
    "this is a Docker v1 docker-archive, not an OCI image layout: an OCI image-layout archive "
    "holds only the regular files oci-layout, index.json and blobs/sha256/<hex> and the "
    "directories blobs/ and blobs/sha256/; Docker's manifest.json and repositories are tolerated "
    'as regular files of at most 4 MiB and never interpreted; see "Bring your own image" in the '
    "Integrate guide"
)


def _digest_of(image_ref: str | None) -> str | None:
    if image_ref and "@sha256:" in image_ref:
        return image_ref.rsplit("@", 1)[1]
    return None


def _repository_of(image_ref: str | None) -> str | None:
    if image_ref and "@sha256:" in image_ref:
        return image_ref.rsplit("@", 1)[0]
    return image_ref


def normalised(reference: str) -> str:
    """An image's name as the sandbox API compares it; an upload's source is no name."""
    try:
        return str(parse_reference(reference))
    except InvalidReference:
        return f"not a reference: {reference}"


def _fingerprint(body: Any) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def build_app(stack: FakeStack) -> Starlette:  # noqa: C901 - one fake, many routes
    async def logged(request: Request) -> tuple[bytes, str | None]:
        body = await request.body()
        stack.requests.append(
            {
                "method": request.method,
                "path": request.url.path,
                "route": route_of(request.url.path),
                "query": str(request.url.query),
                "url": str(request.url),
                "body": body,
                "idempotency_key": request.headers.get("idempotency-key"),
            }
        )
        caller = _caller(request)
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        if caller is None and bearer in stack.site_keys:
            caller = "password"
        return body, caller

    def scripted_status(request: Request) -> JSONResponse | None:
        key = (request.method, route_of(request.url.path))
        queue = stack.faults.status_once.get(key)
        if queue:
            # (status, code, retryable, headers[, details]): a stack_members refusal
            # carries its details.
            status, code, retryable, headers, *rest = queue.pop(0)
            details = rest[0] if rest else None
            return _err(status, code, "scripted", retryable, headers, details)
        return None

    def rate_limited(request: Request, caller: str | None) -> JSONResponse | None:
        """chutes-api ``router.limited`` for the create class: 429 ``rate_limited`` before the
        route runs, when the caller's account holds no token (``FakeStack.rate_limit``)."""
        wait = stack.take_create_token(_account(request, caller), route_of(request.url.path))
        if wait is None:
            return None
        return _err(
            429,
            "rate_limited",
            "The request rate limit is reached; send it again after Retry-After seconds",
            True,
            headers={"Retry-After": str(wait)},
            details={"rate_class": "create", "scope": "account"},
        )

    def get_sbx(request: Request, caller: str) -> FakeSandbox | JSONResponse:
        sbx = stack.sandboxes.get(request.path_params["sid"])
        if sbx is None:
            return _err(404, "sandbox_not_found")
        if sbx.owner["kind"] == "run" and caller != "runner":
            return _err(403, "run_owned_sandbox")
        if sbx.owner["kind"] == "console" and caller != "password":
            return _err(403, "forbidden")
        return sbx

    def running(sbx: FakeSandbox) -> JSONResponse | None:
        if sbx.state != "running":
            return _err(409, "sandbox_not_running")
        return None

    def path_of(sbx: FakeSandbox, path: str) -> Path:
        rel = os.path.normpath("/" + path).lstrip("/")
        return sbx.root / rel

    def _boundary_refused(reason: str, field: str | None = None) -> JSONResponse:
        details: dict[str, Any] = {"reason": reason}
        if field is not None:
            details["field"] = field
        return _err(400, "boundary_refused", reason, details=details)

    def _place(domain: dict[str, Any], sid: str, slot_class: str) -> dict[str, Any] | None:
        """Best fit as the fake has it (the caller holds ``lock``): the domain's first member
        with a free slot, else a new member while the domain holds fewer than ``max_members``;
        ``None`` when it is full (429 ``trust_domain_full``). Members never serve another domain.
        The view's block names the slot, its class and the co-tenant counts."""
        member = next((m for m in domain["members"] if len(m["live"]) < stack.member_slots), None)
        if member is None:
            if len(domain["members"]) >= domain["params"]["max_members"]:
                return None
            member = {"member_id": str(uuid.uuid4()), "live": [], "history": [], "slots": {}}
            domain["members"].append(member)
        index = len(member["history"])
        member["slots"][sid] = (index, slot_class, len(member["live"]))
        member["live"].append(sid)
        member["history"].append(sid)
        stack.member_of[sid] = member
        block = {
            "mode": "shared_vm",
            "trust_domain": {"id": domain["id"], "name": domain["name"], "kind": "direct"},
            "member": {"member_id": member["member_id"], "slot": index, "slot_class": slot_class},
            "cotenants": {"live": len(member["live"]) - 1, "before_or_during_life": index},
        }
        runtime = domain["params"]["container_runtime"]
        block["container_runtime"] = runtime
        block["container_runtime_release"] = stack.gvisor_release if runtime == "gvisor" else None
        return block

    def _signed_boundary(sbx: FakeSandbox) -> dict[str, Any] | None:
        """The v4 session's ``boundary`` for the sandbox's view block: a shared
        sandbox's always, an isolated one's only on a v4 stack (``session_v4``)."""
        signed = stack.faults.session_boundary or sbx.signed_boundary
        if signed is not None:
            return signed
        member = stack.member_of.get(sbx.id)
        if member is None:
            if not stack.session_v4:
                return None
            return {"member": None, "mode": "isolated", "slot": None, "trust_domain": None}
        index, slot_class, live = member["slots"][sbx.id]
        return {
            "member": {
                "cotenants_at_start": live,
                "ledger_head_at_start": {"seq": index, "sha256": "0" * 64},
                "member_id": member["member_id"],
                "member_session_sha256": "1" * 64,
            },
            "mode": "shared_vm",
            "slot": {
                "class": slot_class,
                "index": index,
                "port": 8100 + index,
                "project_quota_id": 1000 + index,
                "uid_base": 1000000 + 65536 * index,
            },
            "trust_domain": {"id": sbx.boundary["trust_domain"]["id"], "kind": "direct"},
        }

    def _slot_session_fields(sbx: FakeSandbox) -> dict[str, Any]:
        """A shared sandbox's v4 session ``platform`` and ``resources``: its
        TEE's shared shape, a MemTotal of 97.5% of the shape's nominal memory, and the slot
        class's resources (``ss.slot_resources``) with a CPU group of the class in the shape's
        app CPUs; ``{}`` for an isolated sandbox."""
        member = stack.member_of.get(sbx.id)
        if member is None or sbx.tee_type is None:
            return {}
        index, slot_class, _ = member["slots"][sbx.id]
        machine_type = SHARED_MACHINE_TYPES[sbx.tee_type]
        row = ss.SHAPES_V4[(sbx.tee_type, machine_type)]
        cpus = sorted(ss.cpuset_cpus(row["app_cpus"]))
        if slot_class == "large":
            first = (3 * index) % (len(cpus) - 2)
            group = cpus[first : first + 3]
        else:
            group = [cpus[(index // 4 if slot_class == "small" else index) % len(cpus)]]
        return {
            "platform": {
                "clocksource": "kvm-clock",
                "machine_type": machine_type,
                "mem_total_bytes": row["vcpus"] * 4 * 1024**3 * 39 // 40,
                "tsc_protection": ss.TSC_PROTECTION_V3[sbx.tee_type],
                "vcpus": row["vcpus"],
            },
            "resources": ss.slot_resources(
                sbx.tee_type,
                machine_type,
                slot_class,
                cpuset=ss.cpuset_text(group),
                scratch_total_bytes=row["scratch_min_bytes"],
                member_version=(
                    2
                    if (sbx.boundary or {}).get("container_runtime") == "gvisor"
                    else stack.member_version
                ),
            ),
        }

    async def create(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := rate_limited(request, caller)) is not None:
            return resp
        if (resp := scripted_status(request)) is not None:
            return resp
        key = request.headers.get("idempotency-key")
        if not key:
            return _err(400, "invalid_request", "Idempotency-Key required")
        body = json.loads(raw)
        if stack.faults.create_delay_once:
            delay, stack.faults.create_delay_once = stack.faults.create_delay_once, 0.0
            await asyncio.sleep(delay)
        scope = (caller, "POST", "/v1/sandboxes", key)
        fp = _fingerprint(body)
        with stack.lock:
            if scope in stack.idempotency:
                old_fp, sid = stack.idempotency[scope]
                if old_fp != fp:
                    return _err(409, "idempotency_key_reused")
                return _ok(stack.sandboxes[sid].view(), 200)
        allowed = {
            "image",
            "build_ref",
            "workdir",
            "user",
            "env",
            "egress",
            "lifetime_seconds",
            "run",
            "tee",
            "boundary",
            "trust_domain",
            "slot_class",
            # Installed-CLI root mode: a run's agent sandbox (chutes-api's create takes it).
            "agent_mode",
        }
        extra = set(body) - allowed
        if extra:
            return _err(400, "invalid_request", f"unknown field {sorted(extra)[0]}")
        if ("image" in body) == ("build_ref" in body):
            return _err(400, "invalid_request", "exactly one of image, build_ref")
        if "agent_mode" in body and (
            body["agent_mode"] != "installed_cli_root"
            or (body.get("run") or {}).get("role") != "agent"
        ):
            return _err(422, "agent_mode_scope", "agent_mode is a run's agent sandbox's")
        tee = body.get("tee", "any")
        if tee not in ("tdx", "sev-snp", "any"):
            return _err(400, "invalid_request", "tee", details={"field": "tee"})
        if tee != "any" and tee not in stack.offered_tees:
            return _err(400, "tee_not_offered", f"{tee} is not offered", details={"field": "tee"})
        # The boundary refusals before any effect, and the slot class.
        domain, slot_class = None, body.get("slot_class")
        if body.get("boundary", "isolated") not in ("isolated", "shared_vm"):
            return _err(400, "invalid_request", "boundary", details={"field": "boundary"})
        if slot_class is not None and slot_class not in ("small", "medium", "large"):
            return _err(400, "invalid_request", "slot_class", details={"field": "slot_class"})
        if body.get("run") is not None and {"boundary", "trust_domain", "slot_class"} & set(body):
            return _boundary_refused("set_by_run")
        if body.get("boundary", "isolated") == "isolated":
            if "trust_domain" in body or slot_class is not None:
                return _boundary_refused("trust_domain_without_shared")
        else:
            if "shared_vm" not in stack.boundaries_offered:
                return _err(
                    400, "boundary_not_offered", "", details={"field": "boundary", "tee": tee}
                )
            if body.get("trust_domain") is None:
                return _boundary_refused("trust_domain_required")
            # The sandbox API's ``admit_shared_create``: no domain of that name, then a closing,
            # closed or expired one, then a TEE other than the domain's, then a lifetime (counted
            # from now) that ends after the domain's.
            domain = stack.find_domain(_account(request, caller), body["trust_domain"])
            if domain is None:
                return _err(404, "trust_domain_not_found", details={"field": "trust_domain"})
            if not stack.domain_open(domain):
                return _err(409, "trust_domain_closed", details={"field": "trust_domain"})
            if tee != "any" and tee != domain["tee_type"]:
                return _boundary_refused("tee_differs_from_domain", "tee")
            slot_class = slot_class or "medium"
            if time.time() + int(body.get("lifetime_seconds", 7200)) > domain["expires"]:
                return _boundary_refused("lifetime_exceeds_domain", "lifetime_seconds")
        image_ref = body.get("image")
        if image_ref is not None:
            refusal = stack.faults.create_refusal.get(image_ref)
            if refusal:
                return _err(refusal[0], refusal[1])
            # As the sandbox API: the newest import whose normalised name is the create's.
            if not image_ref.startswith("sandbox/") and normalised(image_ref) not in {
                normalised(row["source_reference"]) for row in stack.images
            }:
                return _err(400, "image_not_allowed")
        resolved_build: str | None = None
        resolved_image: dict[str, str] = {}
        build_ref = body.get("build_ref")
        if build_ref is not None and stack.registrations:
            if isinstance(build_ref, str):
                hits = [r for r in stack.registrations if r["sha"] == build_ref]
            else:
                key = (build_ref.get("set_id"), build_ref.get("task_id"), build_ref.get("variant"))
                hits = [
                    r
                    for r in stack.registrations
                    if (r["set_id"], r["task_id"], r["variant"]) == key
                ]
            if not hits:
                return _err(400, "image_not_allowed", "not a registered build")
            resolved_build = hits[-1]["sha"]
            resolved_image = hits[-1]
        run = body.get("run")
        if run is not None and caller != "runner":
            return _err(403, "forbidden")
        if run is None and caller != "password":
            return _err(403, "forbidden")
        plan = ep.expand_shorthand(body.get("egress", "none"))
        try:
            plan = ep.validate_plan(plan, PLATFORM_ENDPOINTS)
        except ep.EgressPlanError as exc:
            return _err(
                400,
                "egress_policy_invalid",
                str(exc),
                details={"reason": exc.reason, "path": exc.path},
            )
        lifetime = int(body.get("lifetime_seconds", 7200))
        if not 1 <= lifetime <= 86400:
            return _err(400, "invalid_request", "lifetime_seconds")
        sid = f"sbx-{next(stack.counter):04d}-{uuid.uuid4().hex[:6]}"
        if stack.uuid_ids:
            sid = str(uuid.uuid4())
        if stack.next_ids:
            sid = stack.next_ids.pop(0)
        root = stack.base_dir / sid
        prepare_root(root)
        if stack.on_create is not None:
            stack.on_create(root)
        for path, data in stack.seed_files.items():
            target = root / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        owner = (
            {
                "kind": "run",
                "run_id": run["run_id"],
                "trial_id": run["trial_id"],
                "role": run["role"],
            }
            if run
            else {"kind": "console", "run_id": None, "trial_id": None, "role": "console"}
        )
        sbx = FakeSandbox(
            id=sid,
            owner=owner,
            plan=plan,
            image={
                "reference": image_ref or json.dumps(body.get("build_ref")),
                "manifest_digest": resolved_image.get("manifest_digest")
                or _digest_of(image_ref)
                or "sha256:" + "2" * 64,
                "build_record_sha256": resolved_build,
                "repository": resolved_image.get("repository") or _repository_of(image_ref),
            },
            workdir=body.get("workdir"),
            user=body.get("user"),
            env=body.get("env") or {},
            lifetime_seconds=lifetime,
            root=root,
            create_body=body,
        )
        if stack.faults.candidate_started_unreadable:
            sbx.hide_candidate_started = True
        sbx.storage_mode = stack.storage_mode
        sbx.issued_at = stack.issued_at or sbx.created_at
        if stack.faults.bind_tee is not None:
            sbx.tee_type = stack.faults.bind_tee
        elif domain is not None:
            sbx.tee_type = domain["tee_type"]
        elif tee != "any" and run is None:
            sbx.tee_type = tee
        elif stack.session_runtime is not None:
            sbx.tee_type = stack.session_runtime(sbx)[0]
        else:
            sbx.tee_type = stack.tee_type
        if stack.on_sandbox is not None:
            stack.on_sandbox(sbx)
        with stack.lock:
            if stack.capacity_cap is not None and stack.open_count() >= stack.capacity_cap:
                shutil.rmtree(root, ignore_errors=True)
                return _err(
                    429, "sandbox_quota_exceeded", "No sandbox-role member slot is free", True
                )
            if domain is not None:
                placed = _place(domain, sid, str(slot_class))
                if placed is None:
                    shutil.rmtree(root, ignore_errors=True)
                    return _err(429, "trust_domain_full", "No member of the domain fits", True)
                sbx.boundary = placed
            if stack.faults.bind_boundary is not None:
                sbx.boundary = json.loads(json.dumps(stack.faults.bind_boundary))
            stack.sandboxes[sid] = sbx
            stack.idempotency[scope] = (fp, sid)
            stack.peak_open = max(stack.peak_open, stack.open_count())
        if stack.faults.begin_on_create:
            _begin(sbx)
        return _ok(sbx.view(), 201)

    def settle_attestation(sbx: FakeSandbox) -> None:
        sbx.attestation_state = "verified" if stack.faults.attestation == "verified" else "failed"

    def _begin(sbx: FakeSandbox) -> None:
        sbx.state = "running"
        sbx.started_at = _now()
        sbx.lifetime_deadline_at = _now(sbx.lifetime_seconds)
        if not stack.faults.attestation_pending_polls:
            settle_attestation(sbx)
        first = plans.first_phase(sbx.plan)
        sbx.phase = first
        sbx.revision = 1
        if first == "agent":
            sbx.candidate_started = True
        sbx.record("begin", status="ok", phase=first)

    async def get_one(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        _poll(sbx)
        return _ok(sbx.view())

    def _poll(sbx: FakeSandbox) -> None:
        """One read of a sandbox's view (its GET, or a list naming it): the fake's start and
        close move on by reads, as the sandbox API's lifecycle moves them on in time."""
        if sbx.deleted and sbx.close_polls_left > 0:
            sbx.close_polls_left -= 1
            if sbx.close_polls_left == 0 and stack.faults.close_transcript != "open":
                sbx.transcript_state = stack.faults.close_transcript
        if sbx.state == "running" and sbx.attestation_state == "pending":
            sbx.pending_views += 1
            if sbx.pending_views >= stack.faults.attestation_pending_polls:
                settle_attestation(sbx)
        if sbx.state == "starting":
            sbx.polls += 1
            grader_stuck = stack.faults.grader_never_running and sbx.owner["role"] == "grader"
            if stack.faults.start_failure and sbx.owner["role"] != "grader":
                sbx.state = "failed"
                sbx.error = {
                    "error_code": stack.faults.start_failure,
                    "message": "fake",
                    "retryable": False,
                    "request_id": None,
                }
                if stack.faults.start_failure_details is not None:
                    sbx.error["details"] = dict(stack.faults.start_failure_details)
                sbx.candidate_started = False
                sbx.transcript_state = "complete"
                sbx.ended_at = _now()
            elif not grader_stuck and sbx.polls > stack.faults.running_after_polls:
                _begin(sbx)

    async def list_sandboxes(request: Request) -> Response:
        """``GET /v1/sandboxes?limit=&offset=`` (chutes-api ``sandboxes.list_``): the password
        caller's sandboxes, newest first, ``limit`` 1-100 (default 50) from ``offset``, and
        ``has_more``. Each view listed is a read of that sandbox (``_poll``)."""
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if caller != "password":
            return _err(403, "forbidden")
        if (resp := scripted_status(request)) is not None:
            return resp
        try:
            limit = _INT.validate_python(request.query_params.get("limit", "50"))
            offset = _INT.validate_python(request.query_params.get("offset", "0"))
        except ValidationError:
            return _err(400, "invalid_request", "limit and offset are integers")
        if not 1 <= limit <= 100 or offset < 0:
            return _err(400, "invalid_request", "limit is 1-100 and offset at least 0")
        with stack.lock:
            rows = [s for s in reversed(stack.sandboxes.values()) if s.owner["kind"] == "console"]
        page = rows[offset : offset + limit]
        for sbx in page:
            _poll(sbx)
        return _ok({"sandboxes": [s.view() for s in page], "has_more": len(rows) > offset + limit})

    async def usage(request: Request) -> Response:
        """The site's own route beside the API's, in its shape. Its refusals are FastAPI's."""
        _, caller = await logged(request)
        if caller != "password":
            return _ok({"detail": "Sign in to continue."}, 401)
        if (resp := scripted_status(request)) is not None:
            return resp
        with stack.lock:
            bound = [s.tee_type for s in stack.sandboxes.values()]
        return _ok(
            {
                "currency": "USD",
                "items": [
                    {
                        "tee_type": tee,
                        "sandboxes": bound.count(tee),
                        "hourly": stack.hourly.get(tee),
                    }
                    for tee in ("tdx", "sev-snp", "none")
                ],
            }
        )

    async def delete(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if not sbx.deleted:
            sbx.deleted = True
            member = stack.member_of.get(sbx.id)
            if member is not None and sbx.id in member["live"]:
                member["live"].remove(sbx.id)
            for proc in sbx.processes.values():
                task = proc.get("task")
                if task is not None:
                    task.cancel()
            stack.executor.stop_persistent(sbx.root)
            if sbx.state in ("starting",):
                sbx.candidate_started = False
            sbx.record("close", reason="deleted")
            sbx.phase = "closed"
            sbx.state = "closed"
            if sbx.ended_at is None:
                sbx.removed_at = time.time() + stack.faults.removal_seconds
                sbx.ended_at = _now(stack.faults.removal_seconds)
            sbx.retirement_state = stack.faults.retirement_after_delete
            sbx.retired_at = _now() if sbx.retirement_state == "proven" else None
            if stack.faults.close_polls_open > 0:
                sbx.close_polls_left = stack.faults.close_polls_open
                sbx.transcript_state = "open"
            else:
                sbx.transcript_state = stack.faults.close_transcript
        return _ok({"id": sbx.id, "state": sbx.state}, 202)

    async def run_exec(
        sbx: FakeSandbox, body: dict, raw: dict[str, bytes] | None = None, log: Path | None = None
    ) -> dict[str, Any]:
        argv = body["argv"]
        env = {**sbx.env, **(body.get("env") or {})}
        cwd = body.get("cwd") or sbx.workdir
        timeout = float(body.get("timeout_seconds", 60))
        outcome = None
        if stack.exec_hook is not None:
            outcome = await stack.exec_hook(sbx, argv, cwd, env, timeout)
        if outcome is None:
            logged_to = {} if log is None else {"log": log}
            outcome = await stack.executor.run(
                sbx.root, argv, cwd=cwd, env=env, timeout=timeout, **logged_to
            )
        elif log is not None:
            with log.open("ab") as handle:
                handle.write(outcome.stdout + outcome.stderr)
        if outcome.unknown:
            sbx.record("exec", status="outcome_unknown")
            return {"outcome_unknown": True}
        out_sha = hashlib.sha256(outcome.stdout).hexdigest()
        err_sha = hashlib.sha256(outcome.stderr).hexdigest()
        if raw is not None:
            raw.update(stdout=outcome.stdout, stderr=outcome.stderr)
        if not stack.faults.output_missing:
            stack.outputs[out_sha] = outcome.stdout
            stack.outputs[err_sha] = outcome.stderr
        exit_code = outcome.exit_code
        seq = sbx.record(
            "exec",
            status="timed_out" if outcome.timed_out else "completed",
            exit_code=exit_code,
            stdout={"sha256": out_sha, "bytes": len(outcome.stdout)},
        )
        return {
            "exec_id": body["exec_id"],
            "state": "completed",
            "exit_code": exit_code,
            "signal": outcome.signal,
            "timed_out": outcome.timed_out,
            "output_limit_exceeded": False,
            # At most INLINE_LIMIT bytes of each stream; the flags speak of the stored streams.
            "stdout": outcome.stdout[:INLINE_LIMIT].decode("utf-8", "replace"),
            "stderr": outcome.stderr[:INLINE_LIMIT].decode("utf-8", "replace"),
            "stdout_sha256": out_sha,
            "stderr_sha256": err_sha,
            "stdout_bytes_total": len(outcome.stdout),
            "stderr_bytes_total": len(outcome.stderr),
            "stdout_truncated": False,
            "stderr_truncated": False,
            "duration_ms": outcome.duration_ms,
            "records": {"accept_seq": seq - 1, "outcome_seq": seq},
        }

    def variant_before_handoff(sbx: FakeSandbox) -> bool:
        """chutes-api openshell_ops.variant_sandbox and handed_off: a variant run's sandbox (not
        its runner's) before its grade handoff, which sandboxd performs at the advance into
        grading."""
        run = sbx.create_body.get("run") or {}
        return (
            run.get("run_id") in stack.variant_run_ids
            and run.get("role") != "runner"
            and sbx.phase != "grading"
        )

    async def exec_post(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if (resp := running(sbx)) is not None:
            return resp
        body = json.loads(raw)
        refused = body.get("user") is not None and variant_before_handoff(sbx)
        stack.exec_log.append(
            {
                "sandbox_id": sbx.id,
                "phase": sbx.phase,
                "user": body.get("user"),
                "argv": body.get("argv"),
                "env": dict(body.get("env") or {}),
                "refused": refused,
            }
        )
        if refused:
            # chutes-api operations.py (POST .../exec) calls openshell_ops.check_operation before
            # forwarding: on a variant sandbox before a completed grade handoff a user is 400
            # invalid_request {field: user, reason: identity_from_policy}; nothing is recorded.
            return _err(
                400,
                "invalid_request",
                "The workload identity is the policy's process section",
                details={"field": "user", "reason": "identity_from_policy"},
            )
        exec_id = body.get("exec_id") or uuid.uuid4().hex
        body["exec_id"] = exec_id
        fp = _fingerprint({k: v for k, v in body.items() if k != "wait_seconds"})
        existing = sbx.execs.get(exec_id)
        if existing is not None:
            if existing["fp"] != fp:
                return _err(409, "exec_id_reused")
        else:
            existing = {
                "fp": fp,
                "body": body,
                "result": None,
                "polls_left": stack.faults.exec_202_polls,
                "runs": 0,
            }
            sbx.execs[exec_id] = existing

            async def _go() -> None:
                existing["runs"] += 1
                existing["result"] = await run_exec(sbx, body)

            existing["task"] = asyncio.ensure_future(_go())
            sbx.processes[exec_id] = existing
        return await exec_answer(sbx, existing, float(body.get("wait_seconds", 25)))

    async def exec_answer(sbx: FakeSandbox, entry: dict, wait: float) -> Response:
        if entry["polls_left"] > 0:
            entry["polls_left"] -= 1
            return _ok(
                {
                    "exec_id": entry["body"]["exec_id"],
                    "state": "running",
                    "records": {"accept_seq": sbx.head},
                },
                202,
            )
        task = entry["task"]
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=min(wait, 30))
        except TimeoutError:
            return _ok(
                {
                    "exec_id": entry["body"]["exec_id"],
                    "state": "running",
                    "records": {"accept_seq": sbx.head},
                },
                202,
            )
        except asyncio.CancelledError:
            if task.cancelled():
                return _err(409, "sandbox_not_running", "cancelled")
            raise
        if entry["result"].get("outcome_unknown"):
            return _err(502, "transcript_unavailable", "the exec's outcome is unknown")
        return _ok(entry["result"])

    async def exec_get(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        entry = sbx.execs.get(request.path_params["xid"])
        if entry is None:
            return _err(404, "process_not_found")
        wait = float(request.query_params.get("wait_seconds", 25))
        return await exec_answer(sbx, entry, wait)

    async def proc_delete(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        entry = sbx.processes.get(request.path_params["pid"])
        if entry is None:
            return _err(404, "process_not_found")
        task = entry.get("task")
        if task is not None and not task.done():
            task.cancel()
            if entry.get("background"):
                # sandboxd kills the tree, then records its process_exit (``killed``).
                entry["exit_seq"] = sbx.record("process_exit", process_id=entry["body"]["exec_id"])
        entry["killed"] = True
        return _ok({"killed": True}, 202)

    async def proc_get(request: Request) -> Response:
        """The sandbox API's ``ProcessView``: a background process's state, its exit
        data and stream digests, and whether both streams are stored at the outputs route; 404
        ``process_not_found`` for an unknown or exec id."""
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        pid = request.path_params["pid"]
        entry = sbx.processes.get(pid)
        if entry is None or not entry.get("background"):
            return _err(404, "process_not_found")
        records = {"start_seq": entry["start_seq"], "exit_seq": entry["exit_seq"]}
        if entry["exit_seq"] is None:
            return _ok(
                {
                    "process_id": pid,
                    "state": "running",
                    "exit": None,
                    "records": records,
                    "outputs_stored": False,
                }
            )
        result = entry["result"] or {}
        empty = hashlib.sha256(b"").hexdigest()

        def stream(name: str) -> dict[str, Any]:
            if name in entry.get("streams", {}):
                return dict(entry["streams"][name])
            digest = result.get(f"{name}_sha256", empty)
            size = int(result.get(f"{name}_bytes_total", 0))
            return {"sha256": digest, "bytes": size, "total_bytes": size, "truncated": False}

        exit_data = {
            "drained": True,
            "duration_ms": int(result.get("duration_ms") or 0),
            "exit_code": None if entry.get("killed") else result.get("exit_code"),
            "process_id": pid,
            "signal": 9 if entry.get("killed") else result.get("signal"),
            "status": "killed" if entry.get("killed") else "exited",
            "stderr": stream("stderr"),
            "stdout": stream("stdout"),
        }
        stored = all(
            exit_data[name]["bytes"] == 0 or exit_data[name]["sha256"] in stack.outputs
            for name in ("stdout", "stderr")
        )
        if stack.faults.process_outputs_unstored > 0:
            stack.faults.process_outputs_unstored -= 1
            stored = False
        return _ok(
            {
                "process_id": pid,
                "state": "exited",
                "exit": exit_data,
                "records": records,
                "outputs_stored": stored,
            }
        )

    async def proc_post(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if (resp := running(sbx)) is not None:
            return resp
        # As the sandbox API: the key header is required; a repeated key with the same body is
        # answered from the stored result (one process), with another body it is a conflict;
        # the body is the sandbox API's ProcessRequest (argv non-empty, no other fields).
        key = request.headers.get("idempotency-key")
        if not key:
            return _err(400, "invalid_request", "Idempotency-Key required")
        body = json.loads(raw)
        argv = body.get("argv") if isinstance(body, dict) else None
        if (
            not isinstance(argv, list)
            or not argv
            or set(body) - {"argv", "cwd", "env", "user", "log_path"}
        ):
            return _err(400, "invalid_request")
        scope = (caller, "POST", request.url.path, key)
        fp = _fingerprint(body)
        with stack.lock:
            if scope in stack.idempotency:
                old_fp, stored = stack.idempotency[scope]
                if old_fp != fp:
                    return _err(409, "idempotency_key_reused")
                return _ok(stored)
        pid = "proc-" + uuid.uuid4().hex[:8]
        entry = {
            "fp": fp,
            "body": dict(body, argv=argv, exec_id=pid, timeout_seconds=86400),
            "result": None,
            "polls_left": 0,
            "runs": 0,
            "background": True,
            "exit_seq": None,
        }

        async def _go() -> None:
            raw: dict[str, bytes] = {}
            # As sandboxd: the streams are captured outside the container and stored, a copy of
            # each byte goes to log_path in the container, and process_exit is recorded.
            log = None
            if (log_path := body.get("log_path")) is not None:
                cwd = body.get("cwd") or sbx.workdir or "/"
                target = path_of(sbx, posixpath.join(cwd, log_path))
                with contextlib.suppress(OSError):
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.touch()
                    log = target
            result = await run_exec(sbx, entry["body"], raw, log)
            cap = stack.faults.process_stream_cap
            if cap is not None:
                streams = {}
                for name in ("stdout", "stderr"):
                    kept = raw[name][:cap]
                    digest = hashlib.sha256(kept).hexdigest()
                    if not stack.faults.output_missing:
                        stack.outputs[digest] = kept
                    streams[name] = {
                        "sha256": digest,
                        "bytes": len(kept),
                        "total_bytes": len(raw[name]),
                        "truncated": len(kept) < len(raw[name]),
                    }
                entry["streams"] = streams
            entry["result"] = result
            entry["exit_seq"] = sbx.record("process_exit", process_id=pid)

        entry["task"] = asyncio.ensure_future(_go())
        sbx.processes[pid] = entry
        seq = sbx.record("process_start")
        entry["start_seq"] = seq
        result = {"process_id": pid, "records": {"accept_seq": seq - 1, "outcome_seq": seq}}
        with stack.lock:
            stack.idempotency[scope] = (fp, result)
        return _ok(result)

    async def files_put(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if (resp := running(sbx)) is not None:
            return resp
        path = request.query_params["path"]
        # As the sandbox API (SL-01): ``mode`` is an integer 0-4095 parsed by pydantic from the
        # decimal query text, else 400 invalid_request before anything is forwarded; the API
        # forwards it to sandboxd as octal text, which sandboxd parses as octal.
        forwarded: str | None = None
        if "mode" in request.query_params:
            try:
                mode = _INT.validate_python(request.query_params["mode"])
            except ValidationError:
                return _err(400, "invalid_request", "mode")
            if not 0 <= mode <= 0o7777:
                return _err(400, "invalid_request", "mode")
            forwarded = format(mode, "o")
        target = path_of(sbx, path)
        if not target.parent.is_dir():
            # As sandboxd: a missing parent directory is 404, never created.
            sbx.record("file_put", path=path, error_code="file_not_found")
            return _err(404, "file_not_found")
        target.write_bytes(raw)
        stack.file_modes.append(
            {
                "sandbox_id": sbx.id,
                "path": path,
                "query": request.query_params.get("mode"),
                "forwarded": forwarded,
            }
        )
        if forwarded is not None:
            target.chmod(int(forwarded, 8))
        digest = hashlib.sha256(raw).hexdigest()
        seq = sbx.record("file_put", path=path, size=len(raw), sha256=digest)
        return _ok(
            {
                "path": path,
                "size": len(raw),
                "sha256": digest,
                "records": {"accept_seq": seq - 1, "outcome_seq": seq},
            }
        )

    async def files_get(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if (resp := running(sbx)) is not None:
            return resp
        path = request.query_params["path"]
        target = path_of(sbx, path)
        if not target.is_file():
            sbx.record("file_get", path=path, error_code="file_not_found")
            return _err(404, "file_not_found")
        data = target.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        seq = sbx.record("file_get", path=path, size=len(data), sha256=digest)
        if len(data) <= 1024 * 1024:
            stack.outputs[digest] = data
        headers = {
            "X-Sandbox-Record-Seq": str(seq),
            "X-Sandbox-Content-Sha256": digest,
            "Cache-Control": "no-store",
        }
        if stack.faults.omit_record_seq:
            del headers["X-Sandbox-Record-Seq"]
        return Response(data, headers=headers)

    async def stat(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if (resp := running(sbx)) is not None:
            return resp
        target = path_of(sbx, request.query_params["path"])
        exists = target.exists() or target.is_symlink()
        seq = sbx.record("stat", path=request.query_params["path"])
        return _ok(
            {
                "records": {"accept_seq": seq - 1, "outcome_seq": seq},
                "exists": exists,
                "is_file": target.is_file(),
                "is_dir": target.is_dir(),
                "size": target.stat().st_size if target.is_file() else 0,
                "mode": oct(target.stat().st_mode & 0o7777) if exists else None,
            }
        )

    async def tar_put(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if (resp := running(sbx)) is not None:
            return resp
        path = request.query_params["path"]
        target = path_of(sbx, path)
        if not target.is_dir():
            # As sandboxd: a missing target directory is 404, never created.
            sbx.record("tar_put", path=path, error_code="file_not_found")
            return _err(404, "file_not_found")
        members = 0
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            for member in tf.getmembers():
                name = os.path.normpath(member.name)
                if name.startswith("..") or os.path.isabs(member.name) or member.isdev():
                    return _err(400, "invalid_request", "unsafe member")
                if (member.issym() or member.islnk()) and (
                    os.path.isabs(member.linkname) or ".." in member.linkname.split("/")
                ):
                    return _err(400, "invalid_request", "link leaves the root")
                members += 1
            if members == 0:
                # As sandboxd: ``podman cp -`` of an archive with no members fails.
                sbx.record("tar_put", path=path, error_code="file_not_found")
                return _err(404, "file_not_found")
            tf.extractall(target, filter="data")
        digest = hashlib.sha256(raw).hexdigest()
        seq = sbx.record("tar_put", path=path, archive={"sha256": digest, "bytes": len(raw)})
        return _ok(
            {
                "path": path,
                "archive": {"sha256": digest, "bytes": len(raw)},
                "member_manifest_sha256": "0" * 64,
                "members": members,
                "records": {"accept_seq": seq - 1, "outcome_seq": seq},
            }
        )

    async def tar_get(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if (resp := running(sbx)) is not None:
            return resp
        path = request.query_params["path"]
        excludes = request.query_params.getlist("exclude")
        source = path_of(sbx, path)
        override = stack.tar_override.get(sbx.id)
        if override is None and not source.is_dir():
            return _err(404, "file_not_found")
        if override is not None:
            data = override
        else:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
                if stack.tar_root_member:
                    tf.add(source, arcname=".", recursive=False)
                for item in sorted(source.rglob("*")):
                    rel = item.relative_to(source).as_posix()
                    if any(
                        fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(item.name, pat)
                        for pat in excludes
                    ):
                        continue
                    tf.add(item, arcname="./" + rel, recursive=False)
            data = gzip.compress(buf.getvalue(), mtime=0)
        digest = hashlib.sha256(data).hexdigest()
        seq = sbx.record("tar_get", path=path, archive={"sha256": digest, "bytes": len(data)})
        return Response(
            data,
            headers={
                "X-Sandbox-Record-Seq": str(seq),
                "X-Sandbox-Content-Sha256": digest,
                "Cache-Control": "no-store",
            },
        )

    async def outputs(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        sbx = stack.sandboxes.get(request.path_params["sid"])
        if sbx is None:
            return _err(404, "sandbox_not_found")
        digest = request.path_params["sha"]
        if digest not in stack.outputs:
            return _err(404, "output_not_found")
        return Response(stack.outputs[digest], headers={"Cache-Control": "no-store"})

    async def advance(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        sbx = get_sbx(request, caller)
        if isinstance(sbx, JSONResponse):
            return sbx
        if (resp := running(sbx)) is not None:
            return resp
        body = json.loads(raw)
        key = request.headers.get("idempotency-key")
        scope = (caller, "POST", request.url.path, key)
        if key and scope in stack.idempotency:
            return _ok(stack.idempotency[scope][1])
        if body.get("if_revision") != sbx.revision:
            return _err(409, "egress_revision_conflict")
        if not plans.can_advance(sbx.plan, sbx.phase, body["to"]):
            return _err(409, "egress_transition_refused")
        before = sbx.candidate_started
        sbx.phase = body["to"]
        sbx.revision += 1
        if body["to"] == "agent":
            sbx.candidate_started = True
        seq = sbx.record("egress_advance", to=body["to"], before=before)
        result = {
            "phase": sbx.phase,
            "revision": sbx.revision,
            "candidate_started": sbx.candidate_started,
            "cut_connections": 0,
            "records": {"accept_seq": seq - 1, "outcome_seq": seq},
        }
        if key:
            stack.idempotency[scope] = ("", result)
        return _ok(result)

    async def simple_view(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        sbx = stack.sandboxes.get(request.path_params["sid"])
        if sbx is None:
            return _err(404, "sandbox_not_found")
        kind = request.url.path.rsplit("/", 1)[-1]
        if kind == "egress":
            view = sbx.view()["egress"]
            return _ok(
                dict(
                    view,
                    plan=sbx.plan,
                    allowed=[],
                    denied=[],
                    denied_total=0,
                    plan_in_verified_session=True,
                    complete=sbx.transcript_state == "complete",
                )
            )
        if kind == "transcript":
            return _ok(
                {
                    "state": sbx.transcript_state,
                    "head": {"seq": sbx.head, "sha256": "0" * 64},
                    "records": [{"record": r, "signature": ""} for r in sbx.records],
                    "next_from_seq": None,
                }
            )
        if kind == "attestation" and stack.attestation_view is not None:
            whole = stack.attestation_view(sbx)
            if whole is not None:
                return _ok(whole)
        verified = sbx.attestation_state == "verified"
        tee_type, release_id = (
            stack.session_runtime(sbx)
            if stack.session_runtime is not None
            else (stack.tee_type, stack.release_id)
        )
        # The member's TEE (the one it bound), unless a test makes the signed session differ.
        tee_type = stack.faults.session_tee or sbx.signed_tee or sbx.tee_type or tee_type
        document = {
            "release_id": release_id,
            "measurement_name": stack.measurement_name,
            "tee_type": tee_type,
            "task_image": {
                "mirror": "mirror.test",
                "repository": sbx.image.get("repository"),
                "manifest_digest": sbx.image["manifest_digest"],
                "platform": "linux/amd64",
                "mirror_ca_sha256": "0" * 64,
                "build_record_sha256": sbx.image["build_record_sha256"],
                "upstream_reference": None,
            },
            "egress": {"plan": sbx.plan, "plan_sha256": plans.plan_sha256(sbx.plan)},
            "runtime": {
                "runtime_policy_sha256": "0" * 64,
                "storage_mode": sbx.storage_mode,
                "tmpfs_bytes": 8 << 30 if sbx.storage_mode == "tmpfs" else 0,
            },
            "issued_at": sbx.issued_at,
        }
        if (signed := _signed_boundary(sbx)) is not None:
            document = dict(document, schema="chutes.sandbox-session.v4", boundary=signed)
            document.update(_slot_session_fields(sbx))
            if (sbx.boundary or {}).get("container_runtime") == "gvisor":
                # A gVisor sandbox's session (shared module revision 3): v5, the standard variant,
                # its runtime block (the fields the client compares).
                document.update(
                    schema="chutes.sandbox-session.v5",
                    sandbox_variant="standard",
                    openshell=None,
                    oci_runtime={"name": "gvisor", "release": stack.gvisor_release},
                )
        if stack.session_document is not None:
            document = stack.session_document(sbx)
        elif stack.session_edit is not None:
            document = stack.session_edit(sbx, document)
        return _ok(
            {
                "sandbox_id": sbx.id,
                "session": {
                    "document": document,
                    "signature": "",
                    "issuer_cert_pem": "",
                    "serving_cert_pem": "",
                }
                if verified
                else None,
                "quote": None,
                "verdict": {
                    "result": "pass" if verified else "fail",
                    "verified_at": sbx.issued_at if verified else None,
                    "measurement_name": stack.measurement_name if verified else None,
                    "pin_version": "fake-pins-1" if verified else None,
                    "tcb_status": "UpToDate" if verified else None,
                    "advisories": [],
                    "checks": [
                        {"id": check, "result": "pass" if verified else "not_run", "detail": ""}
                        for check in SL10_CHECKS
                    ],
                    # the fake's own state word, kept for the earlier tests' reads
                    "state": sbx.attestation_state,
                },
                "pin_set_sha256": hashlib.sha256(stack.pin_set).hexdigest(),
            }
        )

    async def openshell_credentials(request: Request) -> Response:
        body, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        sbx = stack.sandboxes.get(request.path_params["sid"])
        if sbx is None:
            return _err(404, "sandbox_not_found")
        if stack.openshell_credentials is None:
            return _err(404, "not_found")
        return _ok(stack.openshell_credentials(sbx, body))

    async def images(request: Request) -> Response:
        """The shared rows (no owner) and the caller's own, each with its visibility."""
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        account = _account(request, caller)
        rows = [
            dict(
                {k: v for k, v in row.items() if k != "owner_account"},
                visibility="private" if row.get("owner_account") else "shared",
            )
            for row in stack.images
            if row.get("owner_account") in (None, account)
        ]
        return _ok({"images": rows})

    # -------------------------------------------------------------------- your own images
    # The sandbox API's routes, shapes, statuses and codes (chutes-api api/sandbox/router.py
    # and image_jobs.py; the byte copies in tests/fixtures/api/).

    def _owned(table: dict[str, dict[str, Any]], key: str, account: str) -> dict | None:
        """An upload session or job, only for its owner: anyone else gets 404 as for none."""
        entry = table.get(key)
        return entry if entry is not None and entry["owner_account"] == account else None

    def _job_view(job: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in job.items() if k not in ("owner_account", "archive", "polls")}

    def _upload_view(upload: dict[str, Any]) -> dict[str, Any]:
        """The sandbox API's ``UploadView``: parts 1 to ``parts_total``, ``part_bytes`` long but
        the last."""
        return {
            "id": upload["id"],
            "state": upload["state"],
            "bytes": upload["bytes"],
            "sha256": upload["sha256"],
            "part_bytes": upload["part_bytes"],
            "parts_total": -(-upload["bytes"] // upload["part_bytes"]),
            "parts_received": sorted(upload["parts"]),
            "job_id": upload["job_id"],
            "created_at": upload["created_at"],
            "expires_at": upload["expires_at"],
        }

    def _quota(quota: str, limit: int, message: str) -> JSONResponse:
        return _err(
            429,
            "sandbox_quota_exceeded",
            message,
            True,
            details={"reason": "quota_exceeded", "quota": quota, "limit": limit},
        )

    def _new_job(account: str, **fields: Any) -> JSONResponse | dict[str, Any]:
        active = [
            j
            for j in stack.image_jobs.values()
            if j["owner_account"] == account and j["state"] in ("queued", "running")
        ]
        if len(active) >= 2:
            return _quota("active_jobs", 2, "2 image jobs of this account are active")
        job = {
            "id": str(uuid.uuid4()),
            "owner_account": account,
            "kind": "reference",
            "state": "queued",
            "source_reference": None,
            "upload_id": None,
            "progress": {"bytes_done": 0, "bytes_total": 0},
            "error_code": None,
            "error_message": None,
            "import_id": None,
            "reference": None,
            "created_at": _now(),
            "updated_at": _now(),
            "polls": 0,
            "archive": b"",
            **fields,
        }
        stack.image_jobs[job["id"]] = job
        return job

    def _job_outcome(job: dict[str, Any]) -> tuple[str, str, str, str]:
        """``("failed", error_code, message, "")`` or ``("admitted", repository, digest,
        source_reference)``, named as the sandbox API names them: ``sandbox/u/<32 hex of the
        account's sha256>/`` and the reference's host and path, or the upload's id."""
        account_dir = "sandbox/u/" + hashlib.sha256(job["owner_account"].encode()).hexdigest()[:32]
        scripted = stack.image_failures.get(job["source_reference"] or "upload")
        if scripted is not None:
            return ("failed", *scripted, "")
        if job["kind"] == "reference":
            ref = parse_reference(job["source_reference"])  # the route parsed it
            digest = ref.digest or "sha256:" + hashlib.sha256(str(ref).encode()).hexdigest()
            return ("admitted", f"{account_dir}/{ref.domain}/{ref.path}", digest, str(ref))
        try:
            with tarfile.open(fileobj=io.BytesIO(job["archive"]), mode="r:") as tf:
                names = set(tf.getnames())
                index = tf.extractfile("index.json") if "index.json" in names else None
                manifests = json.loads(index.read()).get("manifests") if index else None
        except (tarfile.TarError, ValueError, KeyError):
            names, manifests = set(), None
        if "manifest.json" in names and "oci-layout" not in names:
            return ("failed", "unsupported_archive", DOCKER_ARCHIVE, "")
        if "oci-layout" not in names or not isinstance(manifests, list) or len(manifests) != 1:
            return ("failed", "unsupported_archive", "not an OCI image layout with one image", "")
        source = "oci-archive:sha256:" + hashlib.sha256(job["archive"]).hexdigest()
        return ("admitted", f"{account_dir}/{job['upload_id']}", manifests[0]["digest"], source)

    def _advance(job: dict[str, Any]) -> None:
        """One GET's worth of the import worker: running for ``image_job_polls`` reads, then
        the job ends (an admission adds the caller's private row)."""
        if job["state"] not in ("queued", "running"):
            return
        total = job["progress"]["bytes_total"] or 4096
        if job["polls"] < stack.image_job_polls:
            job["polls"] += 1
            job.update(state="running", progress={"bytes_done": total // 2, "bytes_total": total})
            return
        state, first, second, source = _job_outcome(job)
        job["updated_at"] = _now()
        if state == "failed":
            job.update(state="failed", error_code=first, error_message=second)
        else:
            repository, digest = first, second
            row = {
                "import_id": next(stack.import_ids),
                "source_reference": source,
                "repository": repository,
                "manifest_digest": digest,
                "imported_at": _now(),
                "owner_account": job["owner_account"],
            }
            stack.images.append(row)
            job.update(
                state="admitted",
                progress={"bytes_done": total, "bytes_total": total},
                import_id=row["import_id"],
                reference=f"{repository}@{digest}",
            )
        stack.uploads.pop(job["upload_id"] or "", None)  # the session and its staged archive

    async def image_import(request: Request) -> Response:
        raw, caller = await logged(request)
        account = _account(request, caller)
        if account is None:
            return _no_account(caller)
        if (resp := scripted_status(request)) is not None:
            return resp
        body = json.loads(raw or b"null")
        reference = body.get("source_reference") if isinstance(body, dict) else None
        if not isinstance(reference, str) or set(body) != {"source_reference"}:
            return _err(400, "invalid_request", "source_reference")
        try:
            ref = parse_reference(reference)
        except InvalidReference:
            return _err(
                400,
                "invalid_request",
                "source_reference is not an image reference",
                details={"field": "source_reference"},
            )
        if ref.domain not in ("docker.io", "ghcr.io"):
            return _err(
                400,
                "invalid_request",
                "Only docker.io and ghcr.io references are imported",
                details={"field": "source_reference", "reason": "registry_not_supported"},
            )
        job = _new_job(account, source_reference=str(ref))
        return job if isinstance(job, JSONResponse) else _ok(_job_view(job), 202)

    async def upload_open(request: Request) -> Response:
        raw, caller = await logged(request)
        account = _account(request, caller)
        if account is None:
            return _no_account(caller)
        if (resp := scripted_status(request)) is not None:
            return resp
        body = json.loads(raw or b"null")
        if not isinstance(body, dict):
            return _err(400, "invalid_request", "bytes and sha256")
        size, digest = body.get("bytes"), body.get("sha256")
        if (
            set(body) != {"bytes", "sha256"}
            or not isinstance(size, int)
            or isinstance(size, bool)
            or size < 1
            or not isinstance(digest, str)
            or len(digest) != 64
            or set(digest) - set("0123456789abcdef")
        ):
            return _err(400, "invalid_request", "bytes and sha256")
        if size > UPLOAD_LIMIT:
            return _err(
                413,
                "payload_too_large",
                "An archive is at most 4 GiB of layers (UPLOAD_LIMIT bytes)",
                details={"reason": "too_large", "limit": UPLOAD_LIMIT},
            )
        upload_id = str(uuid.uuid4())
        stack.uploads[upload_id] = {
            "id": upload_id,
            "owner_account": account,
            "state": "open",
            "bytes": size,
            "sha256": digest,
            "part_bytes": stack.upload_part_bytes,
            "parts": {},
            "job_id": None,
            "created_at": _now(),
            "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400)),
        }
        return _ok(_upload_view(stack.uploads[upload_id]), 201)

    async def upload_get(request: Request) -> Response:
        """The resume route: the session and the parts it has received (owner only)."""
        _, caller = await logged(request)
        account = _account(request, caller)
        if account is None:
            return _no_account(caller)
        if (resp := scripted_status(request)) is not None:
            return resp
        upload = _owned(stack.uploads, request.path_params["uid"], account)
        if upload is None:
            return _err(404, "not_found", "No such upload")
        return _ok(_upload_view(upload))

    async def upload_part(request: Request) -> Response:
        """Part ``n`` (1 to ``parts_total``), exactly ``part_bytes`` long but the last; the same
        part sent again replaces it."""
        raw, caller = await logged(request)
        account = _account(request, caller)
        if account is None:
            return _no_account(caller)
        if (resp := scripted_status(request)) is not None:
            return resp
        upload = _owned(stack.uploads, request.path_params["uid"], account)
        if upload is None:
            return _err(404, "not_found", "No such upload")
        try:
            part = _INT.validate_python(request.path_params["n"])
        except ValidationError:
            return _err(400, "invalid_request", "The request does not match the contract")
        if upload["state"] != "open":
            return _err(
                400,
                "invalid_request",
                "The upload is completed",
                details={"field": "id", "reason": "upload_completed"},
            )
        total = -(-upload["bytes"] // upload["part_bytes"])
        if not 1 <= part <= total:
            return _err(
                400,
                "invalid_request",
                "No such part of this upload",
                details={"field": "n", "parts_total": total},
            )
        expected = upload["bytes"] - upload["part_bytes"] * (total - 1)
        if part < total:
            expected = upload["part_bytes"]
        if len(raw) != expected:
            upload["parts"].pop(part, None)
            return _err(
                400,
                "invalid_request",
                "The part's length is not its expected length",
                details={"field": "n", "reason": "part_length", "expected": expected},
            )
        upload["parts"][part] = raw
        return _ok(_upload_view(upload))

    async def upload_complete(request: Request) -> Response:
        """Every part, then the archive's sha256; then the job (202). A session already
        completed answers 200 with its job."""
        _, caller = await logged(request)
        account = _account(request, caller)
        if account is None:
            return _no_account(caller)
        if (resp := scripted_status(request)) is not None:
            return resp
        upload = _owned(stack.uploads, request.path_params["uid"], account)
        if upload is None:
            return _err(404, "not_found", "No such upload")
        if upload["state"] == "completed":
            return _ok(_job_view(stack.image_jobs[upload["job_id"]]), 200)
        parts = upload["parts"]
        total = -(-upload["bytes"] // upload["part_bytes"])
        missing = [n for n in range(1, total + 1) if n not in parts]
        if missing:
            return _err(
                400,
                "invalid_request",
                "Parts are missing",
                details={"field": "id", "reason": "parts_missing", "missing": missing[:16]},
            )
        archive = b"".join(parts[n] for n in range(1, total + 1))
        if hashlib.sha256(archive).hexdigest() != upload["sha256"]:
            return _err(
                400,
                "invalid_request",
                "The archive's sha256 is not the session's",
                details={"field": "sha256", "reason": "digest_mismatch"},
            )
        job = _new_job(account, kind="upload", upload_id=upload["id"], archive=archive)
        if isinstance(job, JSONResponse):
            return job
        upload.update(state="completed", job_id=job["id"])
        return _ok(_job_view(job), 202)

    async def image_job(request: Request) -> Response:
        _, caller = await logged(request)
        account = _account(request, caller)
        if account is None:
            return _no_account(caller)
        if (resp := scripted_status(request)) is not None:
            return resp
        job = _owned(stack.image_jobs, request.path_params["jid"], account)
        if job is None:
            return _err(404, "not_found", "No such image job")
        _advance(job)
        return _ok(_job_view(job))

    async def image_delete(request: Request) -> Response:
        """The caller's own private image: its row (and, in the sandbox API, its registry
        manifest); 202 with the sandbox API's ``ImageDeleted``."""
        _, caller = await logged(request)
        account = _account(request, caller)
        if account is None:
            return _no_account(caller)
        if (resp := scripted_status(request)) is not None:
            return resp
        rows = [
            r
            for r in stack.images
            if r.get("owner_account") == account
            and str(r.get("import_id")) == request.path_params["iid"]
        ]
        if not rows:
            return _err(404, "not_found", "No such private image")
        stack.images.remove(rows[0])
        return _ok(
            {
                "import_id": rows[0]["import_id"],
                "reference": f"{rows[0]['repository']}@{rows[0]['manifest_digest']}",
                "state": "deleted",
            },
            202,
        )

    async def sets(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        body = stack.task_list_bytes() if stack.sets_body is None else stack.sets_body
        return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})

    async def sets_statement(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        body = stack.statement_body
        if body is None:
            origin = f"{request.url.scheme}://{request.url.netloc}"
            body = stack.catalog_statement(stack.catalog_audience or origin)
        return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})

    async def whoami(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        capacity = stack.capacity_script.pop(0) if stack.capacity_script else dict(stack.capacity)
        if stack.capacity_cap is not None:
            with stack.lock:
                live = stack.open_count()
            capacity = dict(
                capacity,
                sandbox_role_live=live,
                sandbox_role_free=max(stack.capacity_cap - live, 0),
            )
        if any(run["polls"] > 0 for run in stack.public_runs.values()):
            capacity = dict(capacity, run_active=True)
        return _ok(
            {
                "caller_kind": caller,
                "model_providers": ["openrouter"],
                "runner_available": True,
                "capacity": capacity,
            }
        )

    # --------------------------------------------------------------- direct trust domains

    DOMAIN_KEYS = {
        "name",
        "tee",
        "max_members",
        "max_per_vm",
        "idle_release_seconds",
        "lifetime_seconds",
        "warm",
        "container_runtime",
    }
    # A domain's default lifetime is a default sandbox's (7200 s) plus 600 s.
    DOMAIN_LIFETIME_DEFAULT = 7800

    def _stamp(epoch: float) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))

    def _domain_view(domain: dict[str, Any]) -> dict[str, Any]:
        params = domain["params"]
        live = sum(len(m["live"]) for m in domain["members"])
        total = sum(len(m["history"]) for m in domain["members"])
        return {
            "id": domain["id"],
            "uuid": domain["uuid"],
            "name": domain["name"],
            "kind": "direct",
            "tee_type": domain["tee_type"],
            "state": domain["state"],
            "created_at": _stamp(domain["created"]),
            "expires_at": _stamp(domain["expires"]),
            "max_members": params["max_members"],
            "max_per_vm": params["max_per_vm"],
            "idle_release_seconds": params["idle_release_seconds"],
            "warm": params["warm"],
            "container_runtime": params["container_runtime"],
            "container_runtime_release": (
                stack.gvisor_release if params["container_runtime"] == "gvisor" else None
            ),
            "members": [
                {
                    "member_id": m["member_id"],
                    "machine_type": SHARED_MACHINE_TYPES[domain["tee_type"]],
                    "slots_live": len(m["live"]),
                    "slots_max": stack.member_slots,
                    "free": {"small": stack.member_slots - len(m["live"]), "medium": 0, "large": 0},
                }
                for m in domain["members"]
                if not m.get("released")
            ],
            "sandboxes": {"live": live, "total": total},
        }

    def _domain_of(request: Request, caller: str | None) -> dict[str, Any] | JSONResponse:
        """The sandbox API's GET and DELETE lookup (``find``): the domain that is not closed,
        else the newest closed one; 404 for a name the account holds no domain of."""
        if caller is None:
            return _err(401, "unauthorized")
        if caller != "password":
            return _err(403, "forbidden")
        domain = stack.find_domain(_account(request, caller), request.path_params["name"])
        if domain is None:
            return _err(404, "trust_domain_not_found", details={"field": "trust_domain"})
        return domain

    async def domains_post(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if caller != "password":
            return _err(403, "forbidden")  # a runner credential never creates a domain
        if (resp := rate_limited(request, caller)) is not None:
            return resp
        if (resp := scripted_status(request)) is not None:
            return resp
        body = json.loads(raw)
        if set(body) - DOMAIN_KEYS:
            return _err(
                400, "invalid_request", f"unknown field {sorted(set(body) - DOMAIN_KEYS)[0]}"
            )
        name = body.get("name")
        if not isinstance(name, str) or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name) is None:
            return _err(400, "invalid_request", "name", details={"field": "name"})
        tee = body.get("tee", "any")
        if tee not in ("tdx", "sev-snp", "any"):
            return _err(400, "invalid_request", "tee", details={"field": "tee"})
        if tee != "any" and tee not in stack.offered_tees:
            return _err(400, "tee_not_offered", f"{tee} is not offered", details={"field": "tee"})
        if "shared_vm" not in stack.boundaries_offered:
            return _err(400, "boundary_not_offered", "", details={"field": "boundary", "tee": tee})
        lifetime = body.get("lifetime_seconds", DOMAIN_LIFETIME_DEFAULT)
        if not isinstance(lifetime, int) or not 60 <= lifetime <= 86400:
            return _err(400, "invalid_request", "lifetime_seconds")
        runtime = body.get("container_runtime", "runc")
        if runtime not in ("runc", "gvisor"):
            return _err(400, "invalid_request", "container_runtime")
        if runtime == "gvisor":
            resolved = tee if tee != "any" else next(iter(stack.gvisor_tees), stack.tee_type)
            if resolved not in stack.gvisor_tees:
                return _err(
                    400,
                    "runtime_not_offered",
                    "no gVisor runtime for this TEE",
                    details={"field": "container_runtime", "tee": resolved},
                )
        params = {
            "max_members": body.get("max_members", 4),
            "max_per_vm": body.get("max_per_vm"),
            "idle_release_seconds": body.get("idle_release_seconds", 300),
            "lifetime_seconds": lifetime,
            "warm": body.get("warm"),
            "container_runtime": runtime,
        }
        account = _account(request, caller)
        with stack.lock:
            stack.domain_requests.append({"account": account, **body})
            existing = stack.find_domain(account, name)
            # The open domain of that name answers 200 with equal parameters (``tee: any``
            # matches its TEE) and 409 ``trust_domain_exists`` with others; a closing or expired
            # one's name is free, so a new domain is made.
            if existing is not None and stack.domain_open(existing):
                if tee not in ("any", existing["tee_type"]) or existing["params"] != params:
                    return _err(409, "trust_domain_exists", f"{name} is open with other parameters")
                return _ok(_domain_view(existing), 200)
            domain_uuid = str(uuid.uuid4())
            now = time.time()
            domain = {
                "id": hashlib.sha256(
                    b"chutes-sandbox-trust-domain-v1\0direct\0" + domain_uuid.encode()
                ).hexdigest(),
                "uuid": domain_uuid,
                "account": account,
                "name": name,
                "params": params,
                "tee_type": tee if tee != "any" else stack.tee_type,
                "state": "open",
                "created": now,
                "expires": now + lifetime,
                "seq": next(stack.domain_seq),
                "members": [],
            }
            stack.trust_domains[domain["id"]] = domain
        return _ok(_domain_view(domain), 201)

    async def domain_get(request: Request) -> Response:
        _, caller = await logged(request)
        if (resp := scripted_status(request)) is not None:
            return resp
        domain = _domain_of(request, caller)
        return domain if isinstance(domain, JSONResponse) else _ok(_domain_view(domain))

    async def domain_delete(request: Request) -> Response:
        """The sandbox API's ``close``: an open domain (expired or not) moves to ``closing``; a
        closing or closed one is answered as it is (202, idempotent)."""
        _, caller = await logged(request)
        if (resp := scripted_status(request)) is not None:
            return resp
        domain = _domain_of(request, caller)
        if isinstance(domain, JSONResponse):
            return domain
        if domain["state"] == "open":
            domain["state"] = "closing"
        return _ok(_domain_view(domain), 202)

    async def pins(request: Request) -> Response:
        _, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        return Response(stack.pin_set, media_type="application/json")

    def _check_run(body: dict[str, Any]) -> JSONResponse | None:
        """The checks before dispatch, as the sandbox API makes them."""
        agent = body.get("agent", "terminus-2")
        candidate = body.get("candidate")
        tee = body.get("tee", "any")
        if tee not in ("tdx", "sev-snp", "any"):
            return _err(400, "invalid_request", "tee", details={"field": "tee"})
        if tee != "any" and tee not in stack.offered_tees:
            return _err(400, "tee_not_offered", f"{tee} is not offered", details={"field": "tee"})
        if agent == "oracle" and (body.get("model") or body.get("model_key")):
            return _err(400, "invalid_request", "an oracle run takes no model or key")
        if candidate is not None and agent != "oracle":
            return _err(400, "invalid_request", "only an oracle run carries candidate")
        if agent != "oracle":
            # A hosted run: the API runs only listed tasks of the task list it loaded at start.
            listed = next(
                (s for s in stack.task_list["sets"] if s["set_id"] == body.get("set_id")), None
            )
            if listed is None:
                return _err(400, "task_not_listed", "The set is not in the task list")
            names = {task["task_id"] for task in listed["tasks"]}
            if any(task_id not in names for task_id in body.get("tasks") or []):
                return _err(400, "task_not_listed", "A task is not in the task list")
            return None
        if candidate is None:
            return _err(400, "invalid_request", "an oracle run carries candidate")
        allow = (body.get("egress") or {}).get("allow")
        try:
            ep.validate_plan(plans.make_plan([], list(allow or []), []), PLATFORM_ENDPOINTS)
        except (ep.EgressPlanError, TypeError):
            return _err(400, "egress_policy_invalid", "R")
        if allow != candidate.get("recommended_allow"):
            return _err(400, "egress_policy_invalid", "R differs from the candidate's")
        set_id = body.get("set_id")
        for task_id in body.get("tasks") or []:
            entry = (candidate.get("entries") or {}).get(task_id)
            if not entry or not entry.get("agent"):
                return _err(400, "image_build_required", task_id)
            for role, variant in (("agent", "agent_ready"), ("grader", "grader_ready")):
                ref = entry.get(role)
                if ref is None:
                    continue
                if "build_ref" in ref:
                    hits = [r for r in stack.registrations if r["sha"] == ref["build_ref"]]
                    wanted = {(set_id, task_id, variant)}
                    if (
                        not hits
                        or (hits[-1]["set_id"], hits[-1]["task_id"], hits[-1]["variant"])
                        not in wanted
                    ):
                        return _err(400, "image_not_allowed", f"{task_id}: not this task's record")
                else:
                    image = str(ref.get("image") or "")
                    known = {f"{i['repository']}@{i['manifest_digest']}" for i in stack.images}
                    if image not in known:
                        return _err(400, "image_not_allowed", f"{task_id}: not a registered import")
        return None

    def _run_view(run: dict[str, Any]) -> dict[str, Any]:
        state = "running" if run["polls"] > 0 else run["view"].get("state", "completed")
        view = {
            "id": run["id"],
            "state": state,
            "failure_reason": None,
            "set_id": run["body"]["set_id"],
            "tasks": run["body"]["tasks"],
            "tee_requested": run["body"].get("tee", "any"),
            "tee_type": None,
            "stopped": None,
            "runner": None,
        }
        if state != "running":
            view.update({k: v for k, v in run["view"].items() if k != "state"})
            # The sandbox API retires a claimed run after its finishing phases; a script's
            # ``finish_phases`` lists the phases successive GETs show (the last one stays).
            if run["finish_phases"]:
                view["finish_phase"] = run["finish_phases"][0]
        return view

    async def runs_post(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller is None:
            return _err(401, "unauthorized")
        if caller != "password":
            return _err(403, "forbidden")
        if (resp := scripted_status(request)) is not None:
            return resp
        key = request.headers.get("idempotency-key")
        if not key:
            return _err(400, "invalid_request", "Idempotency-Key required")
        body = json.loads(raw)
        scope = (caller, "POST", "/v1/runs", key)
        with stack.lock:
            if scope in stack.idempotency:
                return _ok(_run_view(stack.public_runs[stack.idempotency[scope][1]]), 201)
        refusal = _check_run(body)
        if refusal is not None:
            return refusal
        if any(run["polls"] > 0 for run in stack.public_runs.values()):
            return _err(409, "runner_busy")
        script = stack.run_scripts.pop(0) if stack.run_scripts else {}
        run_id = str(script.get("id") or "run-" + uuid.uuid4().hex[:8])
        run = {
            "id": run_id,
            "body": body,
            "view": dict(script.get("view") or {}),
            "trials": list(script.get("trials") or []),
            "bundle": script.get("bundle", b""),
            "polls": int(script.get("polls", 0)),
            "finish_phases": list(script.get("finish_phases") or []),
        }
        with stack.lock:
            stack.public_runs[run_id] = run
            stack.idempotency[scope] = ("", run_id)
            stack.run_requests.append(body)
        return _ok(_run_view(run), 201)

    def _public_run(request: Request, caller: str | None) -> dict[str, Any] | JSONResponse:
        if caller is None:
            return _err(401, "unauthorized")
        run = stack.public_runs.get(request.path_params["rid"])
        if run is None:
            return _err(404, "run_not_found")
        return run

    async def runs_get(request: Request) -> Response:
        _, caller = await logged(request)
        run = _public_run(request, caller)
        if isinstance(run, JSONResponse):
            return run
        view = _run_view(run)
        if run["polls"] > 0:
            run["polls"] -= 1
        elif len(run["finish_phases"]) > 1:
            run["finish_phases"].pop(0)
        return _ok(view)

    async def runs_trials(request: Request) -> Response:
        _, caller = await logged(request)
        run = _public_run(request, caller)
        if isinstance(run, JSONResponse):
            return run
        return _ok({"trials": run["trials"]})

    async def runs_evidence(request: Request) -> Response:
        _, caller = await logged(request)
        run = _public_run(request, caller)
        if isinstance(run, JSONResponse):
            return run
        # chutes-api: an export still being built answers 503 evidence_building.
        if (resp := scripted_status(request)) is not None:
            return resp
        if run["bundle"] is None:  # a script with ``bundle: None``: the export is not served
            return _err(404, "not_found")
        stack.export_phases.append(run["finish_phases"][0] if run["finish_phases"] else None)
        return Response(run["bundle"], media_type="application/x-tar")

    # --------------------------------------------------------------------- runner routes

    async def heartbeat(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller != "runner":
            return _err(401, "unauthorized")
        stack.heartbeats.append(json.loads(raw))
        return _ok({"cancel_run_id": stack.cancel_run_id})

    async def claim(request: Request) -> Response:
        _, caller = await logged(request)
        if caller != "runner":
            return _err(401, "unauthorized")
        for run in stack.runs:
            if run["run_id"] not in stack.claimed:
                stack.claimed[run["run_id"]] = run
                return _ok(
                    {"run_id": run["run_id"], "spec": run["spec"], "model_key": run["model_key"]}
                )
        await asyncio.sleep(0.05)
        return Response(status_code=204)

    async def put_trial(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller != "runner":
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        body = json.loads(raw)
        run_id = request.path_params["rid"]
        history = stack.trials.setdefault(run_id, [])
        if body["attempt"] == 2:
            first = [
                r
                for r in stack.results.get(run_id, [])
                if r["task_id"] == body["task_id"] and r["attempt"] == 1
            ]
            if not first or first[-1]["validated"]["class"] != "platform_fault":
                return _err(409, "retry_not_allowed")
        history.append(dict(body, trial_id=request.path_params["tid"]))
        return _ok({})

    async def post_result(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller != "runner":
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        result = json.loads(raw)
        validated = (
            stack.validate(result)
            if stack.validate
            else {"class": result["class"], "downgraded_from": None, "reason": None}
        )
        stack.results.setdefault(request.path_params["rid"], []).append(
            dict(result, validated=validated)
        )
        return _ok(validated)

    async def finish(request: Request) -> Response:
        raw, caller = await logged(request)
        if caller != "runner":
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        stack.finished[request.path_params["rid"]] = json.loads(raw)
        return _ok({})

    async def put_body(request: Request) -> Response:
        """The runner TD's body store: the sandbox API's checks, a known kind and bytes that
        hash to the path; 201 for a new reference, 200 for an existing one."""
        raw, caller = await logged(request)
        if caller != "runner":
            return _err(401, "unauthorized")
        if (resp := scripted_status(request)) is not None:
            return resp
        run_id, kind, sha = (request.path_params[name] for name in ("rid", "kind", "sha"))
        if kind not in BODY_KINDS or hashlib.sha256(raw).hexdigest() != sha:
            return _err(400, "invalid_request")
        status = 200 if (run_id, kind, sha) in stack.bodies else 201
        stack.bodies[(run_id, kind, sha)] = raw
        return _ok({"run_id": run_id, "kind": kind, "sha256": sha, "bytes": len(raw)}, status)

    routes = [
        Route("/v1/auth/whoami", whoami, methods=["GET"]),
        Route("/v1/pins", pins, methods=["GET"]),
        Route("/v1/runs", runs_post, methods=["POST"]),
        Route("/v1/runs/{rid}", runs_get, methods=["GET"]),
        Route("/v1/runs/{rid}/trials", runs_trials, methods=["GET"]),
        Route("/v1/runs/{rid}/evidence", runs_evidence, methods=["GET"]),
        Route("/v1/images", images, methods=["GET"]),
        Route("/v1/images", image_import, methods=["POST"]),
        Route("/v1/images/uploads", upload_open, methods=["POST"]),
        Route("/v1/images/uploads/{uid}", upload_get, methods=["GET"]),
        Route("/v1/images/uploads/{uid}/parts/{n}", upload_part, methods=["PUT"]),
        Route("/v1/images/uploads/{uid}/complete", upload_complete, methods=["POST"]),
        Route("/v1/images/jobs/{jid}", image_job, methods=["GET"]),
        Route("/v1/images/{iid}", image_delete, methods=["DELETE"]),
        Route("/v1/sets", sets, methods=["GET"]),
        Route("/v1/sets/statement", sets_statement, methods=["GET"]),
        Route("/v1/trust-domains", domains_post, methods=["POST"]),
        Route("/v1/trust-domains/{name}", domain_get, methods=["GET"]),
        Route("/v1/trust-domains/{name}", domain_delete, methods=["DELETE"]),
        Route("/v1/sandboxes", create, methods=["POST"]),
        Route("/v1/sandboxes", list_sandboxes, methods=["GET"]),
        Route("/usage", usage, methods=["GET"]),
        Route("/v1/sandboxes/{sid}", get_one, methods=["GET"]),
        Route("/v1/sandboxes/{sid}", delete, methods=["DELETE"]),
        Route("/v1/sandboxes/{sid}/exec", exec_post, methods=["POST"]),
        Route("/v1/sandboxes/{sid}/exec/{xid}", exec_get, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/processes", proc_post, methods=["POST"]),
        Route("/v1/sandboxes/{sid}/processes/{pid}", proc_delete, methods=["DELETE"]),
        Route("/v1/sandboxes/{sid}/processes/{pid}", proc_get, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/files", files_put, methods=["PUT"]),
        Route("/v1/sandboxes/{sid}/files", files_get, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/stat", stat, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/tar", tar_put, methods=["PUT"]),
        Route("/v1/sandboxes/{sid}/tar", tar_get, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/outputs/{sha}", outputs, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/egress/advance", advance, methods=["POST"]),
        Route("/v1/sandboxes/{sid}/egress", simple_view, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/transcript", simple_view, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/attestation", simple_view, methods=["GET"]),
        Route("/v1/sandboxes/{sid}/openshell/credentials", openshell_credentials, methods=["PUT"]),
        Route("/internal/v1/runner/heartbeat", heartbeat, methods=["POST"]),
        Route("/internal/v1/runner/claim", claim, methods=["POST"]),
        Route("/internal/v1/runs/{rid}/trials/{tid}", put_trial, methods=["PUT"]),
        Route("/internal/v1/runs/{rid}/trials/{tid}/result", post_result, methods=["POST"]),
        Route("/internal/v1/runs/{rid}/finish", finish, methods=["POST"]),
        Route("/internal/v1/runs/{rid}/bodies/{kind}/{sha}", put_body, methods=["PUT"]),
    ]
    return Starlette(routes=routes)
