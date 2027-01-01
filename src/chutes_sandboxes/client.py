"""The ``/v1`` client (SL-01, SL-02, SL-03, SL-04).

- **Base URL**: explicit, else ``CHUTES_SANDBOX_URL``, without ``/v1``: the address the site
  serves the API at, with its path prefix (``https://vms.chutes.ai/api/sandbox``; every request
  keeps the prefix, as httpx joins ``base_url`` and the route), else that address itself for a
  credential of its form or none (``credentials.default_address``); the hosted runner uses its
  configured private listener with ``ca_bundle``.
- **Idempotency**: one ``Idempotency-Key`` per logical operation, reused on every resend; exec
  carries a client-chosen ``exec_id``.
- **Resends**: a connect error before any byte was sent -> any request; an envelope
  with ``retryable: true`` and a known code -> any request, honouring ``Retry-After``; a 502, a
  504 (with or without an SL-02 envelope), or a reset, a read timeout or an
  undecodable reply after sending (an error reply whose body cannot be decoded
  too) -> only what the API's published idempotent list
  allows (GET and HEAD, and keyed requests on the
  routes whose OpenAPI requires ``Idempotency-Key``), exec POSTs with ``exec_id``, and
  the DELETEs SL-01 makes idempotent. Every other request (``PUT .../files|tar`` and the runner
  routes) is never resent after sending. An unknown ``error_code`` is non-retryable. A directory
  download (``get_tar``) refused 429 ``too_many_operations`` is resent past ``max_attempts``, for
  up to ``TAR_BUSY_WAIT_SECONDS`` (120 s) in all (client 0.7.1).
- **Evidence downloads** (client 0.8.11; ``EVIDENCE_ROUTES``): the API states an export's size and
  sha256 in headers of its own (``X-Sandbox-Export-Bytes``, ``X-Sandbox-Export-Sha256``), which a
  proxy that drops or rewrites ``Content-Length`` leaves alone. A body that is not exactly those
  bytes (cut short, or changed) is a failed transfer like a lost reply: the GET is sent again, up
  to ``max_attempts`` in all, then raises ``TransportFailure`` saying so. The body is hashed as it
  comes in, and ``SandboxClient.download_evidence`` writes it to a file meanwhile, so a download
  of any size takes no more memory than a small one; ``request`` returns the bytes. A reply without the
  headers is not compared. A 429 ``rate_limited`` there is waited out past ``max_attempts``, by
  its ``Retry-After``, for up to ``EVIDENCE_RATE_WAIT_SECONDS`` (15 minutes) in all, and uses up
  no transfer attempt.
- **Edge blocks** (client 0.5.2): a 403
  whose body is not JSON and that carries a ``cf-ray`` header is read as the site's web firewall
  (Cloudflare) refusing the request: ``ApiError`` ``edge_blocked`` (``EDGE_BLOCKED``), not
  retryable, its message and ``details.cf_ray`` naming the ray id. It is never sent again (before
  0.5.2 it was read as an undecodable reply and an exec was sent four more times, then raised as
  ``http_403``); ``openshell_credentials`` reports it the same way. A JSON 403 is read as before.
- **Content check**: ``GET .../files|tar`` bodies must hash to
  ``X-Sandbox-Content-Sha256``; ``GET .../outputs/{sha256}`` to its digest. A mismatch is a
  transport error: the GET is resent, then fails. No unchecked bytes are returned.
- **Undecodable bodies**: after dispatch, a reply body that cannot be
  decoded (a bad Content-Encoding or text encoding, invalid JSON, nesting deeper than the decoder
  allows), success or error, is a delivered outcome that is unknown: an error reply raises
  ``ApiError`` with ``after_unknown`` once no resend is allowed, a success ``TransportFailure``
  with ``sent``. No decoder error passes the client's boundary.
- **Unusable views**: a ``SandboxView`` (or an ``egress/advance``
  reply) that decodes but lacks the shape its readers act on (not an object, a malformed
  ``egress`` or ``candidate_started``) is a delivered unknown too: ``TransportFailure`` with
  ``sent``. It never proves pre-start.
- **Logging**: method, route, status and ids only. Never bodies or headers.
- **Recorder hook**: ``recorder`` is
  ``None`` in direct use, which is unchanged. The runner TD passes its recorder: each
  runner-level sandbox call (``create``, ``delete`` and the SL-08 operations) is bracketed by one
  ``call_accept`` before its first HTTP attempt and one ``call_outcome`` after its final answer;
  the resends inside the call (lost replies, retryable refusals, the create's capacity resends,
  an exec's polls) append nothing. A create recovery is its own call. A refused accept raises
  and nothing is sent. With a recorder, every run-owned SL-08 operation carries a request key
  (``Idempotency-Key``; exec its ``exec_id``), an exec's streams are the bytes the runner
  verified (the raw output is fetched when the text the API rendered is not lossless), a
  malformed error envelope reaches the loop as ``transcript_unavailable`` and an answer the
  recorder cannot state as an outcome as a delivered unknown. ``from_handover`` builds the
  runner's client: base URL and CA from the SL-19 handover, a keep-alive pool of at most 8
  connections.
- **Your own images**: ``import_image`` (a public
  Docker Hub or GHCR reference), ``upload_image`` (an OCI image-layout archive, in the session's
  parts of at most 30 MiB numbered from 1; ``upload_id`` resumes a session), ``image_job``,
  ``wait_image`` (polls the job until it is admitted, then returns it with its ``reference``; a
  failed job raises ``ImageJobFailed``), ``list_images`` and ``delete_image`` (by ``import_id``),
  as the API's contract has them. ``python -m chutes_sandboxes.images`` is their CLI.
- **TEE choice**: a direct create's body and ``start_run`` take ``tee``
  (``tdx``, ``sev-snp`` or ``any``, the default, which is sent as no ``tee``).
  ``view_tee_problem`` (the create's answer) and ``SandboxClient.session_tee_problem`` (the
  signed session, where the attestation state is read) are the client-side ``tee_mismatch``
  checks the adapters apply to the sandboxes they create in direct use.
- **Trust boundary** (client 0.4.0): a direct create's body may name
  ``boundary: "shared_vm"`` with the ``trust_domain`` it joins and a ``slot_class``
  (``Boundary.body_fields``); ``isolated``, the default, is sent as no field, and no environment
  variable sets it. ``create_trust_domain``, ``trust_domain``, ``join_trust_domain`` (create or
  join: a closing, closed or expired domain counts as none, and one the caller derives is replaced
  once it ends too soon for a sandbox) and ``close_trust_domain`` are the domain routes; the
  adapters create domains with ``DOMAIN_LIFETIME_SECONDS``. ``view_boundary_problem`` (the view,
  and the signed session) and ``SandboxClient.session_problem`` (the TEE and the boundary in one
  attestation read, before the sandbox's first use) are the client-side ``boundary_mismatch``
  checks the adapters apply. A shared create that landed in the domain that replaced the one
  joined (``landed_in_replacement``) is deleted before its first use and sent once more.
- **Container runtime** (client 0.5.0): ``create_trust_domain`` takes
  ``container_runtime`` (``runc``, the default, or ``gvisor``), fixed for the domain's life. A
  joined ``Boundary`` carries its domain's runtime, and ``view_boundary_problem`` is a
  ``boundary_mismatch`` when the view or the signed session names another one. The labels and
  sentences shown to users are this module's constants (``CONTAINER_RUNTIME_LABEL``,
  ``CONTAINER_RUNTIME_OPTIONS``, ``GVISOR_CREATE_HELP``, ``RUNC_ONLY_NOTICE``,
  ``DOMAIN_RUNTIME_TEXTS``, ``GVISOR_VIEW_SENTENCES``, ``GVISOR_DOMAIN_SENTENCE``).
- **Background process output**: ``process`` reads
  ``GET .../processes/{id}``; ``poll_process`` reads it again while an exited process's streams
  are not stored and returns the last view; ``stored_process`` returns it once the process has
  exited and both streams are stored, whose bytes ``outputs`` then reads by digest.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import decimal
import hashlib
import io
import json
import logging
import math
import os
import random
import re
import secrets
import ssl
import sys
import urllib.parse
import uuid
import weakref
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Protocol, TypeVar

import httpx

from chutes_sandboxes import archives
from chutes_sandboxes.archives import UPLOAD_BODY_MAX_BYTES, tar_parts, write_archive
from chutes_sandboxes.credentials import (
    BEARER_START,
    HOLDER,
    KEY_ENV,
    URL_ENV,
    BearerUnavailable,
    CredentialHolder,
    active_bearer,
    bearer_name,
    capacity_wait_from_environ,
    default_address,
    environ_bearer,
    no_key,
    saved_key,
)
from chutes_sandboxes.credentials import capacity_wait_seconds as parse_capacity_wait
from chutes_sandboxes.errors import (
    BOUNDARY_MISMATCH,
    UNSET,
    ChutesRequestError,
    RuntimeMismatch,
    runtime_mismatch,
)

LOG = logging.getLogger("chutes_sandboxes.client")
T = TypeVar("T")

KNOWN_CODES = frozenset(
    {
        "invalid_request",
        "image_not_allowed",
        "image_build_required",
        "egress_policy_invalid",
        "task_not_listed",
        "unauthorized",
        "forbidden",
        "run_owned_sandbox",
        "sandbox_not_found",
        "run_not_found",
        "trial_not_found",
        "file_not_found",
        "process_not_found",
        "output_not_found",
        "sandbox_not_running",
        "idempotency_key_reused",
        "exec_id_reused",
        "egress_transition_refused",
        "egress_revision_conflict",
        "runner_busy",
        "retry_not_allowed",
        "payload_too_large",
        "sandbox_quota_exceeded",
        "too_many_operations",
        "image_pull_failed",
        "attestation_failed",
        "start_timeout",
        "transcript_unavailable",
        "capacity_unavailable",
        "runner_unavailable",
        "model_provider_unavailable",
        "edge_upstream_unavailable",
        "edge_api_not_open",
        "edge_upstream_timeout",
        # Published by the API's error-codes.json beyond SL-02:
        "internal_error",
        "method_not_allowed",
        "not_found",
        "sandbox_start_failed",
        # Published by the API:
        "model_budget_unavailable",
        "bundle_secret_hit",
        # Published by the API: the request rate limit, 429 with Retry-After, refused before the
        # route runs.
        "rate_limited",
        # Published by the API (client 0.5.0): the batch
        # routes' answers, none retryable: an unknown batch, a catalog pin that is not the one in
        # force, a batch above the confirmation threshold without a current confirmation, the
        # account's batch limit, and an action the batch's state does not allow.
        "batch_not_found",
        "catalog_changed",
        "confirmation_required",
        "account_limit",
        "batch_conflict",
        # Published by the API (TEE choice): a create or run
        # naming a TEE the stack does not offer (400), and a run refused while the catalog
        # statement in force has expired (503, before anything is created). Neither is
        # retryable. The allocator's ``invalid_tee_type`` and ``tee_not_configured`` never reach
        # a client.
        "tee_not_offered",
        "catalog_unsigned",
        # Published by the API: a sandbox's evidence export
        # asked for before the sandbox is final (409, not retryable; nothing is built).
        "evidence_not_final",
        # Published by the API (client 0.4.4): a run's or a
        # sandbox's evidence export still being built when the request's wait ended, or the build
        # queue full (503, retryable): sent again after its Retry-After.
        "evidence_building",
        # Shared VMs (the shared module's SL02_CODES): a shared boundary the
        # stack does not offer, an unsafe or meaningless combination (``details.reason``), and
        # the trust-domain answers. Only ``trust_domain_full`` (429) is retryable.
        "boundary_not_offered",
        "boundary_refused",
        "trust_domain_not_found",
        "trust_domain_closed",
        "trust_domain_exists",
        "trust_domain_full",
        # Published by the API (the shared module's SL02_CODES from the
        # E2EE integration): a run of a Chutes TEE model refused while the stack signs run spec
        # v2 (503, not retryable), before anything is created and after a same-key replay is
        # answered. Its runs need run spec v3 (end-to-end encrypted, attested model calls).
        "model_attestation_unavailable",
        # The OpenShell variant (client 0.5.0),
        # none retryable: a policy or profile the compiler refuses, a derived rule outside the
        # fence, the variant on a shared VM or where it is not offered, an envelope the TD
        # refused, a stale revision or one in flight, and the TD-local gateway not serving.
        "openshell_policy_invalid",
        "openshell_outside_fence",
        "variant_isolated_only",
        "variant_not_offered",
        "credential_release_refused",
        "openshell_revision_conflict",
        "openshell_unavailable",
        # The gVisor runtime (the shared module's SL02_CODES from
        # shared module revision 3; client 0.5.0): a trust domain asking for gVisor where the stack
        # offers no gVisor runtime for its TEE (400, not retryable; details {field, tee}).
        "runtime_not_offered",
        # Shared module revision 4 (the shared module's SL02_CODES, published by the API): an
        # operation refused before any record because the sandbox's transcript is full (409, not
        # retryable: transcript room is never freed).
        "transcript_full",
        # Published by the API's QA runs: a qa run's configuration pack is not in the
        # stack's pack store, or the stored pack is not the catalog's digests (503, not retryable).
        "qa_pack_unavailable",
        # Published by the API's billing (client 0.6.1; none retryable as sent): a
        # hosted Chutes-model run or batch billed to the signed-in user refused before it starts:
        # the user's Chutes credential expired or was withdrawn (401; sign in again), the account
        # cannot pay (402), the credential lacks the permission to invoke Chutes models (403;
        # consent again), or the run would not be signed as run spec v5 (400). And the runner-only
        # renewal route's 409 (the API holds no renewal key for the run: the runner publishes a
        # new one).
        "credential_expired",
        "chutes_balance_required",
        "chutes_scope_required",
        "billing_needs_spec_v5",
        "renewal_key_unknown",
        # A billed create whose Chutes user id is not the canonical
        # lowercase UUID the account's commitment is made over (400, not retryable).
        "chutes_account_invalid",
        # A run, batch or estimate on a Chutes
        # model without the signed-in user's credential, or the owner's resume of a batch paused
        # for it while the account holds none (400, not retryable: sign in with Chutes again).
        "chutes_credential_required",
        # Installed-CLI root mode (client 0.8.6): a run, batch or estimate naming
        # ``agent_mode`` outside its scope (422, not retryable; ``errors.AGENT_MODE_SCOPE``).
        "agent_mode_scope",
        # Answered by the site itself, not the API, for a vms API key (``cvk_``) as the bearer
        # (credentials.KEY_ENV): the key unknown, expired or revoked (401); without the sandbox
        # scope, its account not admitted, or minted without Chutes models on a billed create or
        # resume (403); and the key's own request rate limit (429). Nothing was sent to the API.
        "key_invalid",
        "key_expired",
        "key_revoked",
        "key_scope_missing",
        "key_account_not_admitted",
        "chutes_billing_not_granted",
        "api_key_rate_limited",
        # Answered by the site itself for any bearer, and nothing was sent to the API: a sandbox
        # token that was revoked (401); a direct create while the account has as many live sandboxes
        # or Shared VMs as the site allows (429); and a create, an import or an upload while the
        # account's balance cannot be read (503).
        "token_revoked",
        "account_sandbox_cap",
        "chutes_balance_unavailable",
    }
)
# The site-originated codes of a vms API key, by HTTP status.
VMS_KEY_CODES = {
    "key_invalid": 401,
    "key_expired": 401,
    "key_revoked": 401,
    "key_scope_missing": 403,
    "key_account_not_admitted": 403,
    "chutes_billing_not_granted": 403,
    "api_key_rate_limited": 429,
}
# The client's own code for a request the site's web firewall refused (module docstring, "Edge
# blocks"): never an API answer, so not one of the published ``KNOWN_CODES``.
EDGE_BLOCKED = "edge_blocked"
_RAY = re.compile(r"[A-Za-z0-9-]{1,64}")
EDGE_RETRY_SCHEMA = "chutes.sandbox-edge-retry-routes.v1"


def load_edge_retry_routes() -> tuple[frozenset[str], frozenset[tuple[str, str]]]:
    """The API's published idempotent method/path list, consumed from
    the byte copy ``contracts/edge-retry-routes.json`` (``tools/sync_shared.py`` keeps it equal
    to the API's file): every method in ``methods`` (GET, HEAD), and the ``routes`` whose OpenAPI
    requires ``Idempotency-Key``. Any other shape fails loudly rather than widening resends."""
    from importlib import resources

    doc = json.loads(
        resources.files("chutes_sandboxes")
        .joinpath("contracts/edge-retry-routes.json")
        .read_text(encoding="utf-8")
    )
    if doc.get("schema") != EDGE_RETRY_SCHEMA:
        raise ValueError("edge-retry-routes.json: unexpected schema")
    methods = frozenset(str(m).upper() for m in doc["methods"])
    routes = frozenset((str(r["method"]).upper(), str(r["path"])) for r in doc["routes"])
    if not methods <= {"GET", "HEAD"}:
        raise ValueError("edge-retry-routes.json: only safe methods may be listed as methods")
    return methods, routes


# The API honours Idempotency-Key only on these routes and ignores it on every other one, so a
# key elsewhere never makes a request resendable: PUT .../files|tar and the runner
# routes get no resend after sending.
API_RETRY_METHODS, API_KEYED_ROUTES = load_edge_retry_routes()
EXEC_WAIT_SECONDS = 25
# The OpenShell credentials route's body bound (96 KiB, the shared module's
# MAX_CREDENTIAL_ENVELOPE).
OPENSHELL_ENVELOPE_MAX = 98304
START_POLL_SECONDS = 30
# How far back ``list_sandboxes`` reads, and the most views the API puts on one page.
LIST_HOURS = 25
LIST_PAGE = 100
# The trial-result POST's timeout: SL-04's 120 s wait for each close and
# record sync before the API validates, plus a 30 s margin.
RESULT_POST_TIMEOUT_SECONDS = 150.0
TERMINAL_TRANSCRIPT = ("complete", "incomplete")
# Every sandbox this process created, once each, with the role and trial from its create body's
# ``run`` binding (``None`` for a console sandbox). The runner child posts and deletes a
# trial's on cancel (by trial, as trials run concurrently).
CREATED_SANDBOXES: list[dict[str, str | None]] = []
# A create refused at capacity (the member cap reached, or no member
# free within the create deadline) leaves no resource and no key row, and so does one refused at
# the request rate limit (``rate_limited``, before the route runs). A client sends the same
# create again, pre-start, for up to its capacity wait: a client setting, not a
# ``configure()`` field. Its value is, in order, the client's own ``capacity_wait_seconds``,
# ``set_capacity_wait``, ``CHUTES_SANDBOX_CAPACITY_WAIT`` (0-3600 s, read when a client is
# constructed), else 600 s. The hosted runner child sets its own value from its configuration.
DEFAULT_CAPACITY_WAIT_SECONDS = 600.0
CAPACITY_POLL_SECONDS = 10.0
_CAPACITY_WAIT: float | None = None


def set_capacity_wait(seconds: float | None) -> None:
    """Set the process's capacity wait (0-3600 s) for clients constructed afterwards; it wins
    over ``CHUTES_SANDBOX_CAPACITY_WAIT``. ``None`` clears it."""
    global _CAPACITY_WAIT
    _CAPACITY_WAIT = None if seconds is None else parse_capacity_wait(seconds)


def capacity_wait(environ: Mapping[str, str] | None = None) -> float:
    """The module setting a new client takes: the setter's value, else the variable, else 600."""
    if _CAPACITY_WAIT is not None:
        return _CAPACITY_WAIT
    from_env = capacity_wait_from_environ(environ)
    return DEFAULT_CAPACITY_WAIT_SECONDS if from_env is None else from_env


# Your own images: an upload part is at most the site's body limit, ``UPLOAD_BODY_MAX_BYTES``,
# 30 MiB. The session names its ``part_bytes``, the stack's ``SANDBOX_UPLOAD_PART_BYTES``: 30 MiB
# on the vms stack, equal to its edge's limit (the API's default and maximum, 32 MiB, is over
# it). A session that names more is not used. A job is followed up to its 30 min bound plus a
# margin.
PART_BYTES = UPLOAD_BODY_MAX_BYTES
IMAGE_WAIT_SECONDS = 35 * 60.0
IMAGE_POLL_SECONDS = 5.0

# A shared create into a domain at its ``max_members`` whose members have no slot
# that fits is refused 429 ``trust_domain_full`` before any effect, and its domain's sandboxes free
# slots as they end, so it waits like the member cap's refusal. So does a create at the site's cap
# for the account (``account_sandbox_cap``): a sandbox that ends makes room.
CAPACITY_CODES = frozenset(
    {
        "capacity_unavailable",
        "sandbox_quota_exceeded",
        "trust_domain_full",
        "account_sandbox_cap",
    }
)
# The request rate limit: refused before the route runs, so nothing is
# created and no key row is written; ``Retry-After`` names the whole seconds until it fits.
RATE_LIMITED = "rate_limited"
# An isolated sandbox runs at most two directory downloads (GET /tar) at once and refuses another,
# before any record, 429 ``too_many_operations``. ``get_tar`` keeps sending such a refused download
# again with the usual backoff, past ``max_attempts``, for up to this long in all, then raises the
# refusal (client 0.7.1).
TOO_MANY_OPERATIONS = "too_many_operations"
TAR_BUSY_WAIT_SECONDS = 120.0
# The evidence exports' routes (a run's, which a batch's exports are fetched from too, and a
# sandbox's), and the headers in which the API states an export's size and sha256: the archive's,
# before any transfer encoding. Both, one or neither may be there.
EVIDENCE_ROUTES = frozenset({"/v1/runs/{id}/evidence", "/v1/sandboxes/{id}/evidence"})
EXPORT_BYTES_HEADER = "X-Sandbox-Export-Bytes"
EXPORT_SHA256_HEADER = "X-Sandbox-Export-Sha256"
# How long an evidence download refused at the request rate limit is sent again, in all.
EVIDENCE_RATE_WAIT_SECONDS = 900.0
# Origin refusals of a same-key create replay that prove the key names no sandbox: a validation
# refusal of the same body, or capacity_unavailable (the API leaves no resource and no key
# row). The member cap's sandbox_quota_exceeded proves it for a run-owned body only
# (recover_create). rate_limited is not one: the API refuses it before the route runs, so the
# replay's key is never read and the refusal says nothing about the original create. Neither is
# account_sandbox_cap, which the site answers before the API sees the request.
_ABSENT_ON_REPLAY = frozenset(
    {
        "capacity_unavailable",
        "invalid_request",
        "image_not_allowed",
        "image_build_required",
        "egress_policy_invalid",
        "task_not_listed",
        "payload_too_large",
        # The API answers a same-key replay before it resolves the TEE.
        "tee_not_offered",
    }
)


# ``catalog_unsigned`` and ``model_attestation_unavailable`` refuse a run before anything is
# created (and after a same-key replay is answered), so like the other two they say the request
# committed nothing. The site answers ``chutes_balance_unavailable`` before it sends anything on.
_NO_RESOURCE_5XX = frozenset(
    {
        "capacity_unavailable",
        "edge_api_not_open",
        "catalog_unsigned",
        "model_attestation_unavailable",
        "chutes_balance_unavailable",
    }
)

# The TEE a create or a run asks for. ``any`` (the default) lets the API bind the
# first of the stack's TEEs, in its preference order, with a member ready; ``tdx`` or ``sev-snp``
# binds only that pool, and one the stack does not offer is refused 400 ``tee_not_offered``. Only
# a named TEE is sent, so the default request is unchanged. A run-owned create names none: the API
# binds every sandbox of a run in the run's own TEE.
TEE_ENV = "CHUTES_SANDBOX_TEE"
ANY_TEE = "any"
TEE_TYPES = ("tdx", "sev-snp")
TEE_CHOICES = (*TEE_TYPES, ANY_TEE)
# The client-side TEE fault (the API never sends it): the sandbox's TEE, as its view or its
# signed session names it, is not the one the create asked for.
TEE_MISMATCH = "tee_mismatch"


# A Harbor model run's agent timeout (the sandbox API's bounds, ``run_budget``).
AGENT_TIMEOUT_MIN_SECONDS = 60
AGENT_TIMEOUT_MAX_SECONDS = 14_400
# A run's agent modes (``agent_mode``): installed-CLI root mode, a Harbor model run's installed
# Claude Code running as root in each trial's own standard agent sandbox and calling the run's
# model through the runner's model relay. The API takes it only for a Harbor ``claude-code``
# model run, isolated, on TDX, with ``card_mode``, and no variant (else 422
# ``agent_mode_scope``: ``errors.AGENT_MODE_SCOPE_REASONS``).
INSTALLED_CLI_ROOT = "installed_cli_root"
AGENT_MODES = (INSTALLED_CLI_ROOT,)


def with_run_limits(
    body: Mapping[str, Any],
    *,
    agent_timeout_seconds: int | None = None,
    card_mode: bool = False,
    agent_mode: str | None = None,
) -> dict[str, Any]:
    """``body`` (a run request, or a batch's ``run`` settings) with ``agent_timeout_seconds``,
    ``card_mode`` and ``agent_mode`` set when given: a Harbor model run's agent timeout (60 to
    14,400 s, every task's in place of its own), card_mode (true: each model call takes the
    stack's longer per-call deadline) and its agent mode (``AGENT_MODES``). The API refuses
    the first two on an oracle run or a qa set's run, and ``agent_mode`` outside its scope
    (``AGENT_MODES``). Nothing given: ``body`` as it is."""
    out = dict(body)
    if agent_mode is not None:
        if agent_mode not in AGENT_MODES:
            raise ValueError(f"agent_mode is one of {', '.join(AGENT_MODES)}")
        out["agent_mode"] = agent_mode
    if agent_timeout_seconds is not None:
        if (
            isinstance(agent_timeout_seconds, bool)
            or not isinstance(agent_timeout_seconds, int)
            or not AGENT_TIMEOUT_MIN_SECONDS <= agent_timeout_seconds <= AGENT_TIMEOUT_MAX_SECONDS
        ):
            raise ValueError(
                f"agent_timeout_seconds is an integer from {AGENT_TIMEOUT_MIN_SECONDS} to "
                f"{AGENT_TIMEOUT_MAX_SECONDS}"
            )
        out["agent_timeout_seconds"] = agent_timeout_seconds
    if card_mode:
        out["card_mode"] = True
    return out


def tee_choice(value: Any, *, source: str = "tee") -> str:
    """``value`` when it is ``tdx``, ``sev-snp`` or ``any``; anything else raises
    ``ValueError`` naming ``source``."""
    if not isinstance(value, str) or value not in TEE_CHOICES:
        raise ValueError(f"{source} must be tdx, sev-snp or any (got {value!r})")
    return value


def tee_from_environ(environ: Mapping[str, str] | None = None) -> str:
    """``CHUTES_SANDBOX_TEE`` checked, or ``any`` when it is unset or empty."""
    source = os.environ if environ is None else environ
    raw = (source.get(TEE_ENV) or "").strip()
    return tee_choice(raw, source=TEE_ENV) if raw else ANY_TEE


def requested_tee(value: Any = None, environ: Mapping[str, str] | None = None) -> str:
    """A direct create's TEE: ``value`` when given, else ``CHUTES_SANDBOX_TEE``, else ``any``.
    ``ValueError`` for anything that is not a TEE choice."""
    return tee_from_environ(environ) if value is None else tee_choice(value)


def view_tee_problem(requested: str, view: Mapping[str, Any]) -> str | None:
    """After a create: why the sandbox ``view`` (the create's answer) is not in the TEE
    ``requested`` named, else ``None``. ``any`` accepts every view; a view that names no TEE
    (``tee_type`` null or absent) never satisfies a named one."""
    if requested == ANY_TEE:
        return None
    bound = view.get("tee_type")
    if bound == requested:
        return None
    return f"the create asked for {requested}, and the API bound {bound or 'no named TEE'}"


def signed_session(attestation: Any) -> dict[str, Any] | None:
    """The signed session document the attestation view carries (``session.document``), or
    ``None`` when it carries none."""
    session = attestation.get("session") if isinstance(attestation, dict) else None
    document = session.get("document") if isinstance(session, dict) else None
    return document if isinstance(document, dict) else None


def signed_tee(attestation: Any) -> Any:
    """The TEE the attestation view's signed session names (``session.document.tee_type``), or
    ``None`` when the view carries no session document."""
    document = signed_session(attestation)
    return document.get("tee_type") if document is not None else None


# --------------------------------------------------------------------------- the trust boundary

# A direct create's boundary. ``isolated`` (the default: one VM per
# sandbox, ever) sends no boundary field, so the default request is unchanged; ``shared_vm``
# names the trust domain the sandbox joins and optionally its slot class (else the API's default,
# ``medium``). No environment variable sets the boundary, and none makes ``shared_vm`` a default.
ISOLATED = "isolated"
SHARED_VM = "shared_vm"
BOUNDARY_MODES = (ISOLATED, SHARED_VM)
SLOT_CLASSES = ("small", "medium", "large")
# A client-side fault (the API never sends it), as ``tee_mismatch``: the sandbox's
# boundary, as its view or its signed session names it, is not the one the create asked for
# (``errors.BOUNDARY_MISMATCH``, a pre-start fault when found before the sandbox's first use; a
# container-runtime mismatch, ``errors.RuntimeMismatch``, is a trust failure, never retried).
# The API's 400 code, which the adapters also raise client-side with their own reasons
# (``details.reason``) before any request.
BOUNDARY_REFUSED = "boundary_refused"
SESSION_SCHEMA_V4 = "chutes.sandbox-session.v4"
# A gVisor sandbox's session (shared module revision 3): v5 with ``sandbox_variant: "standard"``.
SESSION_SCHEMA_V5 = "chutes.sandbox-session.v5"
# A direct domain's id, sha256("chutes-sandbox-trust-domain-v1\0direct\0" || uuid), the
# shared module's ``trust_domain_id("direct", uuid)`` (which the client package does not import).
TRUST_DOMAIN_TAG = b"chutes-sandbox-trust-domain-v1\0"
TRUST_DOMAIN_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
TRUST_DOMAIN_STATES = ("open", "closing", "closed")
# The API's answers about a domain that takes no more sandboxes: 409 ``trust_domain_closed`` (a
# domain closing, closed or past its ``expires_at``) and the reason ``lifetime_exceeds_domain``
# (400 ``boundary_refused``: a create whose lifetime, counted from the create, ends after the
# domain expires).
TRUST_DOMAIN_CLOSED = "trust_domain_closed"
LIFETIME_EXCEEDS_DOMAIN = "lifetime_exceeds_domain"
# Every domain an adapter creates asks for the API's longest lifetime, so it
# takes sandboxes for as long as it can. A domain an adapter derives (and so may close) is
# replaced once its remaining life no longer covers a sandbox's lifetime plus
# ``DOMAIN_MARGIN_SECONDS``, the margin of the default domain lifetime over the default sandbox
# lifetime (7800 = 7200 + 600 s): it covers clock skew and the time to the create.
DOMAIN_LIFETIME_SECONDS = 86400
DOMAIN_MARGIN_SECONDS = 600
_UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
# The two labels of every user-facing text, the sentence every shared view carries, and the
# three grading placements; the last always comes with ``NOT_FOR_LEADERBOARD``.
BOUNDARY_LABELS = {ISOLATED: "Isolated VM", SHARED_VM: "Shared VM"}
ESCAPE_SENTENCE = (
    "This sandbox shared one VM with other sandboxes of its trust domain: {others} others ran in "
    "that VM before or during its life. If any of them escaped its container, it could reach all "
    "of them, including later ones; the VM's attestation shows what booted, not that no escape "
    "happened."
)
GRADING_PLACEMENTS = {
    "agent_sandbox": "Verifier in the agent's sandbox",
    "isolated_grader": "Isolated grader",
    "shared_vm_grader": "Grader shared a VM with the agent",
}
NOT_FOR_LEADERBOARD = "not counted for leaderboard claims"
# The OpenShell variant: a
# hosted variant trial is graded after its grade handoff, in a fresh root container from the
# agent's final filesystem in the agent's TD, with the caveat of docs/INTEGRATE.md section 7 for
# graders beside the agent.
# Kept beside ``GRADING_PLACEMENTS`` (the API's ``trust_domains.VARIANT_GRADING_PLACEMENT`` and
# ``VARIANT_GRADING_LABEL`` hold the same values); such runs are kept off the boards where
# standard runs are compared.
VARIANT_GRADING_PLACEMENT = "agent_td_fresh_container"
VARIANT_GRADING_LABEL = (
    "Graded in the agent's TD, in a fresh container from its final filesystem; protected from "
    "the agent by container boundaries only"
)
# The container runtime of a direct trust domain
# (client 0.5.0): ``runc`` (the default) or ``gvisor``, fixed when the domain is created and run
# by every container in its VMs. A view without ``container_runtime`` (a stack before gVisor) is a
# runc domain. The site and the docs show the labels below word for word, and the offline
# verifier's lines use the runtime words.
RUNC, GVISOR = "runc", "gvisor"
CONTAINER_RUNTIMES = (RUNC, GVISOR)
CONTAINER_RUNTIME_LABEL = "Container runtime"
CONTAINER_RUNTIME_OPTIONS = {RUNC: "runc (default)", GVISOR: "gVisor (runsc)"}
GVISOR_CREATE_HELP = (
    "Every container in this trust domain's VMs runs on gVisor, a user-space kernel: it "
    "implements the system calls a container makes, and itself makes a narrower set of calls to "
    "the VM's kernel. It adds a layer of defence inside a Shared VM. It does not make the "
    "containers of a domain safe from each other: a Shared VM is still not a boundary against "
    "untrusted code, and an escape still reaches every container in the VM. Network connections "
    "are still made by the VM's kernel, through the same egress allowlist. Work runs slower, most "
    "with many short processes or many small files; the docs give measured figures for each TEE. "
    "Some software sees a different system: the kernel version reads 4.19.0-gvisor, /proc and "
    "/sys show less, AMX is not available on Intel TDX, and Docker does not run inside the "
    "sandbox. The runtime is fixed when the domain is created."
)
RUNC_ONLY_NOTICE = "This TEE's Shared VMs offer only runc."
DOMAIN_RUNTIME_TEXTS = {
    GVISOR: "Container runtime: gVisor (runsc), for every container in this domain's VMs.",
    RUNC: "Container runtime: runc.",
}
# The sandbox page's two gVisor sentences, shown above the escape sentence in a gVisor domain
# ({release}: the runsc release the sandbox's signed session names), and the trust-domain page's
# form of the first.
GVISOR_VIEW_SENTENCES = (
    "Each container in this VM ran under gVisor (runsc {release}), a user-space kernel between the "
    "container's processes and the VM's kernel. It narrows what a container can reach in the VM's "
    "kernel. A Shared VM is still not a boundary against untrusted code.",
    "The offline verifier checks the runtime of every container in this VM from the VM's signed "
    "records.",
)
GVISOR_DOMAIN_SENTENCE = (
    "Each container in this trust domain's VMs runs under gVisor (runsc {release}), a user-space "
    "kernel between the container's processes and the VM's kernel. It narrows what a container "
    "can reach in the VM's kernel. A Shared VM is still not a boundary against untrusted code."
)


def runtime_choice(value: Any) -> str:
    """``value`` when it is a container runtime (``runc`` or ``gvisor``); ``ValueError``
    otherwise."""
    if not isinstance(value, str) or value not in CONTAINER_RUNTIMES:
        raise ValueError(f"container_runtime must be runc or gvisor (got {value!r})")
    return value


def container_runtime_fact(runtime: str, release: str | None = None) -> str:
    """The facts row "Container runtime": "gVisor (runsc <release>)" or "runc"."""
    if runtime == GVISOR:
        return f"gVisor (runsc {release})" if release else CONTAINER_RUNTIME_OPTIONS[GVISOR]
    return RUNC


def view_container_runtime(view: Mapping[str, Any]) -> Any:
    """The runtime a ``TrustDomainView`` or a ``SandboxView``'s ``boundary`` block names; a view
    that names none (a stack before gVisor) is runc's."""
    value = view.get("container_runtime")
    return RUNC if value is None else value


def signed_container_runtime(session: Mapping[str, Any]) -> str:
    """The runtime a signed session names: ``gvisor`` for a gVisor sandbox's session (v5, not a
    runner, ``sandbox_variant: "standard"``, its ``oci_runtime`` naming gVisor), else ``runc``
    (every v1-v4 session, the OpenShell variant and its runner)."""
    if (
        session.get("schema") == SESSION_SCHEMA_V5
        and session.get("role") != "runner"
        and session.get("sandbox_variant") == "standard"
        and _dig(session, "oci_runtime", "name") == GVISOR
    ):
        return GVISOR
    return RUNC


def boundary_label(mode: str, trust_domain: str | None = None) -> str:
    """The boundary label: "Isolated VM", or "Shared VM (trust domain `<name>`)"."""
    if mode != SHARED_VM:
        return BOUNDARY_LABELS[ISOLATED]
    return f"{BOUNDARY_LABELS[SHARED_VM]} (trust domain `{trust_domain}`)"


def boundary_refused(reason: str, message: str, **details: Any) -> ChutesRequestError:
    """A client-side ``boundary_refused``, before any request: ``details.reason``
    names the rule (the API's reasons, and the adapters' own)."""
    return ChutesRequestError(BOUNDARY_REFUSED, message, details={"reason": reason, **details})


def trust_domain_name(value: Any, *, source: str = "trust_domain") -> str:
    """``value`` when it is a domain name (``^[a-z0-9][a-z0-9-]{0,63}$``); anything else
    raises ``ValueError`` naming ``source``. A name is checked before it goes into a path."""
    if not isinstance(value, str) or TRUST_DOMAIN_NAME.fullmatch(value) is None:
        raise ValueError(
            f"{source} must be 1-64 characters of a-z, 0-9 and '-', starting with a letter or "
            f"digit (got {value!r})"
        )
    return value


def direct_trust_domain_id(domain_uuid: str) -> str:
    """The id of the direct domain sandbox-api issued ``domain_uuid`` for."""
    return hashlib.sha256(TRUST_DOMAIN_TAG + b"direct\0" + domain_uuid.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Boundary:
    """The boundary a direct create asks for: ``mode``, and for ``shared_vm`` the trust
    domain's name, the slot class (``None``: the API's default) and, once the domain is joined,
    its id (``TrustDomainView.id``) and its container runtime (``TrustDomainView``'s
    ``container_runtime``, client 0.5.0), which the view and the signed session must name."""

    mode: str = ISOLATED
    trust_domain: str | None = None
    slot_class: str | None = None
    domain_id: str | None = None
    container_runtime: str | None = None

    @property
    def shared(self) -> bool:
        return self.mode == SHARED_VM

    def body_fields(self) -> dict[str, Any]:
        """The create body's boundary fields: none for ``isolated``."""
        if not self.shared:
            return {}
        fields: dict[str, Any] = {"boundary": SHARED_VM, "trust_domain": self.trust_domain}
        if self.slot_class is not None:
            fields["slot_class"] = self.slot_class
        return fields

    def joined(self, domain: Mapping[str, Any]) -> Boundary:
        """This boundary with the id and the container runtime of ``domain``, the
        ``TrustDomainView`` it joins (a view naming no runtime is a runc domain's)."""
        return Boundary(
            self.mode,
            self.trust_domain,
            self.slot_class,
            str(domain["id"]),
            str(view_container_runtime(domain)),
        )


ISOLATED_BOUNDARY = Boundary()


def requested_boundary(
    mode: Any = None, trust_domain: Any = None, slot_class: Any = None
) -> Boundary:
    """A direct create's boundary from its settings: ``mode`` ``isolated`` (the
    default, also for ``None``) or ``shared_vm``; ``shared_vm`` needs a ``trust_domain`` name,
    and ``isolated`` takes neither a domain nor a slot class. Raises ``boundary_refused`` (a
    ``ChutesRequestError``) with the API's reason, or ``ValueError`` for a value that is no
    mode, slot class or domain name."""
    mode = ISOLATED if mode is None else mode
    if not isinstance(mode, str) or mode not in BOUNDARY_MODES:
        raise ValueError(f"boundary must be isolated or shared_vm (got {mode!r})")
    if slot_class is not None and (
        not isinstance(slot_class, str) or slot_class not in SLOT_CLASSES
    ):
        raise ValueError(f"slot_class must be small, medium or large (got {slot_class!r})")
    if mode == ISOLATED:
        if trust_domain is not None or slot_class is not None:
            raise boundary_refused(
                "trust_domain_without_shared",
                "a trust domain or slot class is only for boundary shared_vm; an isolated "
                "sandbox has a VM of its own",
            )
        return ISOLATED_BOUNDARY
    if trust_domain is None:
        raise boundary_refused(
            "trust_domain_required", "boundary shared_vm needs the trust domain it joins"
        )
    return Boundary(SHARED_VM, trust_domain_name(trust_domain), slot_class)


def trust_domain_view_problem(view: Any, name: str | None = None) -> str | None:
    """Why a ``TrustDomainView`` lacks the shape the adapters act on, else ``None``: an object
    with the domain's name (``name`` when given), a ``direct`` kind, a uuid4 and the id that
    recomputes from it, a state, a TEE and an ``expires_at`` timestamp with its zone."""
    if not isinstance(view, dict):
        return "no domain object"
    if not isinstance(view.get("name"), str) or TRUST_DOMAIN_NAME.fullmatch(view["name"]) is None:
        return "no domain name"
    if name is not None and view["name"] != name:
        return f"another domain's view ({view['name']!r})"
    if view.get("kind") != "direct":
        return "not a direct domain"
    domain_uuid = view.get("uuid")
    if not isinstance(domain_uuid, str) or _UUID4.fullmatch(domain_uuid) is None:
        return "no domain uuid"
    if not _is_sha256(view.get("id")) or view["id"] != direct_trust_domain_id(domain_uuid):
        return "a domain id that is not its uuid's"
    if view.get("state") not in TRUST_DOMAIN_STATES:
        return "no domain state"
    if view.get("tee_type") not in TEE_TYPES:
        return "no domain TEE"
    if domain_expires_at(view) is None:
        return "no domain expiry"
    if view_container_runtime(view) not in CONTAINER_RUNTIMES:
        return "no container runtime"
    return None


def domain_expires_at(view: Mapping[str, Any]) -> datetime.datetime | None:
    """The ``expires_at`` of a ``TrustDomainView`` (ISO 8601 with a zone), else ``None``."""
    value = view.get("expires_at")
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def domain_remaining_seconds(view: Mapping[str, Any]) -> float:
    """How long the domain has before it expires, by this host's clock (0 for none)."""
    expires = domain_expires_at(view)
    if expires is None:
        return 0.0
    return (expires - datetime.datetime.now(datetime.UTC)).total_seconds()


def domain_refusal(exc: ApiError) -> str | None:
    """What a create's refusal says about its trust domain: ``"closed"`` for 409
    ``trust_domain_closed`` (closing, closed or expired), ``"short"`` for 400
    ``boundary_refused`` ``lifetime_exceeds_domain``, else ``None``. Both are answered before
    any effect, so only a refusal no earlier attempt of the request may have overtaken counts."""
    if exc.after_unknown:
        return None
    if exc.error_code == TRUST_DOMAIN_CLOSED:
        return "closed"
    if exc.error_code == BOUNDARY_REFUSED and exc.details.get("reason") == LIFETIME_EXCEEDS_DOMAIN:
        return "short"
    return None


# One lock per event loop, API and domain name: the joins of one event loop that may replace a
# domain (``join_trust_domain``) do it one at a time, so two never close each other's new one.
# Joins in other event loops or processes are not serialized: a create sent after one of them
# replaced the domain joined lands in its replacement, which the adapters handle
# (``landed_in_replacement``), and one refused because it closed it reads as ``"closed"``
# (``domain_refusal``).
_JOIN_LOCKS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, dict[tuple[str, str], asyncio.Lock]
] = weakref.WeakKeyDictionary()


def _join_lock(base_url: str, name: str) -> asyncio.Lock:
    locks = _JOIN_LOCKS.setdefault(asyncio.get_running_loop(), {})
    return locks.setdefault((base_url, name), asyncio.Lock())


def _dig(value: Any, *path: str) -> Any:
    for name in path:
        if not isinstance(value, Mapping):
            return None
        value = value.get(name)
    return value


def view_boundary_problem(
    view: Mapping[str, Any], signed_session: Mapping[str, Any] | None, requested: Boundary
) -> str | None:
    """Why the sandbox's ``view`` (its ``SandboxView``) or its ``signed_session``
    (the attestation view's ``session.document``; ``None`` when not read) names another boundary
    than ``requested``, else ``None``.

    - Isolated: a view without ``boundary`` (a stack before shared mode) or with mode
      ``isolated``; a session with no ``boundary`` block before v4 (its VM took one start), or a
      v4 session whose ``boundary.mode`` is ``isolated``.
    - Shared: the view's mode ``shared_vm``, the domain's name and id (when joined) and the slot
      class asked for (when one was); a v4 session, or a gVisor sandbox's v5 session, whose
      boundary is ``shared_vm`` in the view's member and slot class, in the ``direct`` domain of
      that id.
    - The container runtime (client 0.5.0): the joined domain's (``Boundary.container_runtime``)
      is the one the view's ``boundary.container_runtime`` names (none: runc) and the one the
      signed session runs (a gVisor session: ``gvisor``; any other: ``runc``), and a view's
      ``container_runtime_release`` is the signed session's runsc release. A runtime problem is a
      ``RuntimeMismatch`` (a trust failure: the adapters raise it as ``ChutesScoredFailure``)."""
    block = view.get("boundary")
    mode = block.get("mode") if isinstance(block, Mapping) else None
    if not requested.shared:
        if block is not None and mode != ISOLATED:
            return f"the create asked for an isolated VM, and the view names {mode or 'no mode'}"
        if signed_session is None:
            return None
        signed = signed_session.get("boundary")
        if signed is None and signed_session.get("schema") != SESSION_SCHEMA_V4:
            return None
        if _dig(signed, "mode") != ISOLATED:
            return (
                "the create asked for an isolated VM, and its signed session names "
                f"{_dig(signed, 'mode') or 'no boundary'}"
            )
        return None
    if mode != SHARED_VM:
        return f"the create asked for a shared VM, and the view names {mode or 'no boundary'}"
    domain = _dig(block, "trust_domain")
    member = _dig(block, "member")
    if _dig(domain, "name") != requested.trust_domain:
        return (
            f"the create asked for trust domain {requested.trust_domain}, and the view names "
            f"{_dig(domain, 'name') or 'none'}"
        )
    if requested.domain_id is not None and _dig(domain, "id") != requested.domain_id:
        return f"the view names another id for trust domain {requested.trust_domain}"
    bound_class = _dig(member, "slot_class")
    if bound_class not in SLOT_CLASSES or (
        requested.slot_class is not None and bound_class != requested.slot_class
    ):
        return (
            f"the create asked for slot class {requested.slot_class or 'the default'}, and the "
            f"view names {bound_class or 'none'}"
        )
    # The mode is shared_vm, so the view's block is an object.
    shared_block: Mapping[str, Any] = block if isinstance(block, Mapping) else {}
    view_runtime = view_container_runtime(shared_block)
    if requested.container_runtime is not None and view_runtime != requested.container_runtime:
        return RuntimeMismatch(
            f"the create joined a {requested.container_runtime} trust domain, and the view names "
            f"container runtime {view_runtime}"
        )
    if signed_session is None:
        return None
    signed = signed_session.get("boundary")
    signed_runtime = signed_container_runtime(signed_session)
    shared_schema = signed_session.get("schema") == SESSION_SCHEMA_V4 or signed_runtime == GVISOR
    if not shared_schema or _dig(signed, "mode") != SHARED_VM:
        return (
            "the create asked for a shared VM, and its signed session names "
            f"{_dig(signed, 'mode') or 'no boundary'}"
        )
    if signed_runtime != view_runtime or (
        requested.container_runtime is not None and signed_runtime != requested.container_runtime
    ):
        return RuntimeMismatch(
            f"the view names container runtime {view_runtime}, and its signed session "
            f"{signed_runtime}"
        )
    release = shared_block.get("container_runtime_release")
    if signed_runtime == GVISOR and release is not None:
        if release != _dig(signed_session, "oci_runtime", "release"):
            return RuntimeMismatch("the view names another runsc release than its signed session")
    if _dig(signed, "trust_domain", "kind") != "direct" or _dig(signed, "trust_domain", "id") != (
        requested.domain_id or _dig(domain, "id")
    ):
        return f"its signed session names another trust domain than {requested.trust_domain}"
    if _dig(signed, "slot", "class") != bound_class:
        return (
            f"the view names slot class {bound_class}, and its signed session "
            f"{_dig(signed, 'slot', 'class') or 'none'}"
        )
    if _dig(signed, "member", "member_id") != _dig(member, "member_id"):
        return "its signed session names another member than the view"
    return None


def landed_in_replacement(view: Mapping[str, Any], requested: Boundary) -> bool:
    """Whether a shared create's ``view`` names another domain id than the one
    ``requested`` joined, and nothing else of the boundary differs. A create names its domain
    only by name, so one sent after another caller (another event loop or process, or the
    domain's user) closed the joined domain and opened a new one of that name lands in the new
    one. The adapters delete such a sandbox before its first use, join again and send the
    create once more; every other mismatch is ``boundary_mismatch``."""
    if not requested.shared or requested.domain_id is None:
        return False
    landed = _dig(view.get("boundary"), "trust_domain", "id")
    if not _is_sha256(landed) or landed == requested.domain_id:
        return False
    unjoined = Boundary(requested.mode, requested.trust_domain, requested.slot_class)
    return view_boundary_problem(view, None, unjoined) is None


# GET .../processes/{id}: a process whose exit is recorded but whose
# streams the API could not read from the TD yet (``outputs_stored`` false) may be stored by a
# later read of the view, so the view is read again this many times, this far apart.
# ------------------------------------------------------------------ QA runs (client 0.6.0)
# A hosted QA run (docs/INTEGRATE.md "QA runs"): one configuration of a qa
# set, its items (all by default), k samples per item, the optional sampling, the judge (the
# set's default, named or not, as the service's QAJudgeChoice takes it, or an OpenRouter model on
# the run's own OpenRouter key; since shared module revision 6, on either provider, whatever the run
# model's) and the calls at once.
QA_MAX_SAMPLES = 10
QA_MAX_PARALLEL_CALLS = 32
QA_DEFAULT_PARALLEL_CALLS = 16


def qa_run_block(
    config_id: str,
    *,
    samples: int | None = None,
    sampling: Mapping[str, Any] | None = None,
    judge: Mapping[str, Any] | None = None,
    parallel_calls: int | None = None,
) -> dict[str, Any]:
    """The ``qa`` block of a QA run's ``POST /v1/runs`` body (its items are the body's ``tasks``:
    1 to 2,500 item ids, or none for every item of the configuration): ``config_id`` (one of the
    set's ``qa.configs``), ``samples`` (1-10; None: the set's default), ``sampling`` (the QA pack's
    form: numbers for temperature, top_p, top_k, min_p, max_tokens, seed and the penalties, and
    ``reasoning_effort`` by name; nothing that carries text), ``judge`` (None: the set's default
    judge; else ``{"provider": "openrouter", "model": ...}``, on the run's own OpenRouter key, or
    ``{"provider": "chutes", "model": ...}`` naming the set's default Chutes judge, the form the
    service's ``QAJudgeChoice`` takes, which refuses any other Chutes judge with
    ``judge_not_offered``; since shared module revision 6 the judge's provider may differ from the
    run model's, a run that then calls both) and ``parallel_calls`` (1-32; None: 16). Refuses a
    malformed block before anything is sent (``ChutesRequestError``, ``invalid_request``)."""
    from chutes_sandboxes.qa.pack import PackError, check_sampling

    def refuse(field: str, message: str) -> ChutesRequestError:
        return ChutesRequestError("invalid_request", message, details={"field": f"qa.{field}"})

    if not isinstance(config_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", config_id):
        raise refuse("config_id", "config_id names one of the set's configurations")
    if samples is not None and (
        isinstance(samples, bool)
        or not isinstance(samples, int)
        or not 1 <= samples <= QA_MAX_SAMPLES
    ):
        raise refuse("samples", f"samples is 1 to {QA_MAX_SAMPLES}")
    try:
        chosen = check_sampling(dict(sampling or {}))
    except PackError as exc:
        raise refuse("sampling", str(exc)) from None
    for name, value in chosen.items():
        # The signed spec carries a fraction as an integer of millionths: at most 6 places.
        exponent = (
            decimal.Decimal(repr(value)).as_tuple().exponent
            if isinstance(value, float) and math.isfinite(value)
            else 0
        )
        if isinstance(value, float) and (
            not math.isfinite(value) or not isinstance(exponent, int) or exponent < -6
        ):
            raise refuse("sampling", f"sampling {name} has at most 6 decimal places")
    if judge is not None and not (
        isinstance(judge, Mapping)
        and set(judge) == {"provider", "model"}
        and judge["provider"] in ("chutes", "openrouter")
        and isinstance(judge["model"], str)
        and 1 <= len(judge["model"]) <= 256
    ):
        raise refuse(
            "judge", 'judge is None (the set\'s) or {"provider": "chutes" or "openrouter", "model"}'
        )
    calls = QA_DEFAULT_PARALLEL_CALLS if parallel_calls is None else parallel_calls
    if (
        isinstance(calls, bool)
        or not isinstance(calls, int)
        or not 1 <= calls <= QA_MAX_PARALLEL_CALLS
    ):
        raise refuse("parallel_calls", f"parallel_calls is 1 to {QA_MAX_PARALLEL_CALLS}")
    return {
        "config_id": config_id,
        "samples": samples,
        "sampling": chosen,
        "judge": dict(judge) if judge is not None else None,
        "parallel_calls": calls,
    }


PROCESS_VIEW_READS = 3
PROCESS_VIEW_POLL_SECONDS = 1.0


def _reply_outcome_unknown(status: int, error_code: str) -> bool:
    """A 5xx answer that is not a known no-resource answer: the origin may have committed."""
    return status >= 500 and error_code not in _NO_RESOURCE_5XX


def _retry_after_seconds(value: str | None) -> float | None:
    """``Retry-After`` as delta-seconds (the API's form), at least 1 s; ``None`` when absent or not
    a finite, non-negative number."""
    try:
        seconds = float(value) if value else None
    except ValueError:
        return None
    if seconds is None or not (0 <= seconds < float("inf")):
        return None
    return max(seconds, 1.0)


def _capacity_loop_wait(exc: ApiError, left: float) -> float | None:
    """How long the create's capacity loop waits before it sends a refused create again under
    its key, or ``None`` to raise. Both refusals it waits on are pre-start
    (no resource, no key row): one at capacity, polled every ``CAPACITY_POLL_SECONDS``; one at
    the request rate limit, sent again after its ``Retry-After`` (else the poll interval), and
    raised at once when that is past the wait left. Neither after an attempt whose outcome is
    unknown."""
    if exc.after_unknown or left <= 0:
        return None
    if exc.error_code in CAPACITY_CODES:
        return min(CAPACITY_POLL_SECONDS, left)
    return _rate_limit_wait(exc, left)


def _rate_limit_wait(exc: ApiError, left: float) -> float | None:
    """How long a request refused at the request rate limit (``rate_limited``, before its route
    runs) waits before it is sent again: its ``Retry-After``, else ``CAPACITY_POLL_SECONDS``;
    ``None`` for another refusal, or when that is past the ``left`` seconds of its wait."""
    if exc.error_code != RATE_LIMITED or left <= 0:
        return None
    after = _retry_after_seconds(exc.retry_after)
    if after is None:
        return min(CAPACITY_POLL_SECONDS, left)
    return after if after <= left else None


@dataclass(frozen=True)
class SavedExport:
    """An evidence export ``download_evidence`` wrote: its size in bytes and its sha256."""

    size: int
    sha256: str


def new_part(target: Path) -> tuple[Path, BinaryIO]:
    """A new empty file beside ``target``, open for writing: ``<name>.<16 hex>.part``, which no
    other download uses. Opened exclusively (an existing file or link of the name is refused), with
    the permissions any new file gets."""
    path = target.with_name(f"{target.name}.{secrets.token_hex(8)}.part")
    return path, open(path, "xb")


def _stated(headers: httpx.Headers, name: str) -> str | None:
    """A header's value in lower case, None when it is absent. One repeated with the same value (in
    its own line, or joined with commas by a proxy) counts as one; with different values it is all
    of them, which no size or sha256 equals."""
    values = [v.strip().lower() for v in headers.get_list(name, split_commas=True)]
    return ", ".join(dict.fromkeys(values)) if values else None


def export_problem(headers: httpx.Headers, received: SavedExport) -> str | None:
    """Why an evidence download's body, as ``received``, is not the export its reply's headers
    state (``EXPORT_BYTES_HEADER``, ``EXPORT_SHA256_HEADER``), or None: each header that is there
    must hold (a value that is no size or sha256 holds for nothing), and a reply without them is
    not compared."""
    size, digest = _stated(headers, EXPORT_BYTES_HEADER), _stated(headers, EXPORT_SHA256_HEADER)
    if size is not None and size != str(received.size):
        return f"{received.size} bytes received, {size[:32]} stated"
    if digest is not None and digest != received.sha256:
        return f"sha256 {received.sha256} received, {digest[:64]} stated"
    return None


def _with_body(response: httpx.Response, body: bytes) -> httpx.Response:
    """A streamed reply with the body read from it, as ``httpx`` returns one it read itself: the
    transfer's encoding is undone, so the headers that name it are left out."""
    headers = [
        (name, value)
        for name, value in response.headers.multi_items()
        if name.lower() not in ("content-encoding", "content-length", "transfer-encoding")
    ]
    return httpx.Response(
        response.status_code,
        headers=headers,
        content=body,
        request=response.request,
        extensions=response.extensions,
    )


def _not_whole(attempts: int, why: str) -> str:
    """The message of an evidence download that failed for good."""
    return f"the evidence export was not received whole in {attempts} attempts: {why}"


def create_outcome_unknown(exc: Exception) -> bool:
    """Whether a failed create may still have made a sandbox, so a same-key replay must settle
    it: a lost reply after sending, or a 5xx that is not a known no-resource answer,
    in **any** attempt of the logical request, not only the last one:
    a later connect error or refusal never erases an earlier attempt that may have committed."""
    if isinstance(exc, TransportFailure):
        return exc.sent
    if isinstance(exc, ApiError):
        return exc.after_unknown or _reply_outcome_unknown(exc.status, exc.error_code)
    return False


def sandbox_view_problem(view: Any) -> str | None:
    """Why a create (or replay) answer is not a usable ``SandboxView``, else ``None``: the id
    and the start flag are what the callers act on, so both must have SL-01's types."""
    if not isinstance(view, dict):
        return "no view object"
    sandbox_id = view.get("id")
    if not isinstance(sandbox_id, str) or not sandbox_id:
        return "no sandbox id"
    egress = view.get("egress")
    if egress is not None and not isinstance(egress, dict):
        return "a malformed egress"
    flag = egress.get("candidate_started") if isinstance(egress, dict) else None
    if not (flag is None or flag is True or flag is False):
        return "a malformed candidate_started"
    return None


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_sha256(value: Any) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


def egress_problem(egress: Any) -> str | None:
    """Why a sandbox's egress state (a view's ``egress``, or an ``egress/advance`` reply) lacks
    the shape the adapters read the start flag from, else ``None``:
    an object whose ``candidate_started`` is ``true``, ``false`` or ``null``, whose ``phase``
    is a string and ``revision`` a count when present, and whose ``records`` is an object."""
    if not isinstance(egress, dict):
        return "a malformed egress"
    flag = egress.get("candidate_started")
    if not (flag is None or flag is True or flag is False):
        return "a malformed candidate_started"
    if "phase" in egress and not isinstance(egress["phase"], str):
        return "a malformed egress phase"
    if "revision" in egress and not _is_count(egress["revision"]):
        return "a malformed egress revision"
    if not isinstance(egress.get("records") or {}, dict):
        return "malformed egress records"
    return None


def read_view_problem(view: Any) -> str | None:
    """Why a ``SandboxView`` read by GET (the running and terminal polls, a flag refresh) lacks
    the shape its readers act on, else ``None``: an object whose
    ``egress`` passes ``egress_problem``, whose ``error``, ``attestation`` and ``transcript``
    are objects (or null), and whose ``transcript.records`` is a count when present."""
    if not isinstance(view, dict):
        return "no view object"
    egress = view.get("egress")
    if egress is not None and (problem := egress_problem(egress)) is not None:
        return problem
    for name in ("error", "attestation", "transcript"):
        if not isinstance(view.get(name) or {}, dict):
            return f"a malformed {name}"
    records = (view.get("transcript") or {}).get("records")
    if records is not None and not _is_count(records):
        return "a malformed transcript records"
    return None


def _created_at(view: Mapping[str, Any]) -> datetime.datetime:
    return datetime.datetime.fromisoformat(view["created_at"])


def sandbox_list_problem(page: Any) -> str | None:
    """Why a page of ``GET /v1/sandboxes`` lacks what ``list_sandboxes`` reads, else ``None``."""
    if not isinstance(page, dict) or not isinstance(page.get("has_more"), bool):
        return "no page object"
    if not isinstance(page.get("sandboxes"), list):
        return "no sandboxes"
    for view in page["sandboxes"]:
        if (problem := read_view_problem(view)) is not None:
            return problem
        try:
            aware = _created_at(view).tzinfo is not None
        except (KeyError, TypeError, ValueError):
            aware = False
        if not aware or not isinstance(view.get("id"), str):
            return "a view without its id or creation time"
    return None


IMAGE_JOB_STATES = ("queued", "running", "admitted", "failed")


def image_job_problem(job: Any) -> str | None:
    """Why an import job reply lacks the shape ``wait_image`` acts on, else ``None``: an object
    with a non-empty string ``id`` and one of the four states."""
    if not isinstance(job, dict):
        return "no job object"
    if not isinstance(job.get("id"), str) or not job["id"]:
        return "no job id"
    if job.get("state") not in IMAGE_JOB_STATES:
        return "no job state"
    return None


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _stream_problem(stream: Any) -> bool:
    """A ``StreamDigest`` lacks its digest, its byte counts or its ``truncated`` flag."""
    return (
        not isinstance(stream, dict)
        or not _is_sha256(stream.get("sha256"))
        or not _count(stream.get("bytes"))
        or not _count(stream.get("total_bytes"))
        or not isinstance(stream.get("truncated"), bool)
    )


def process_view_problem(view: Any) -> str | None:
    """Why a ``GET .../processes/{id}`` reply (the API's ``ProcessView``) lacks the shape its
    reader acts on, else ``None``: its id, ``running`` or ``exited``, ``outputs_stored`` a
    boolean, and an exited process's exit record seq and two stream digests, each with its stored
    and total byte counts and its ``truncated`` flag."""
    if not isinstance(view, dict):
        return "no view object"
    if not isinstance(view.get("process_id"), str) or not view["process_id"]:
        return "no process id"
    if view.get("state") not in ("running", "exited"):
        return "no process state"
    if not isinstance(view.get("outputs_stored"), bool):
        return "no outputs_stored"
    if view["state"] == "running":
        return None
    exit_data = view.get("exit")
    records = view.get("records")
    if not isinstance(exit_data, dict) or not isinstance(records, dict):
        return "an exited process without its exit"
    if not _count(records.get("exit_seq")):
        return "an exited process without its exit seq"
    if _stream_problem(exit_data.get("stdout")) or _stream_problem(exit_data.get("stderr")):
        return "an exited process without its stream digests"
    return None


def upload_session_problem(session: Any) -> str | None:
    """Why an upload session reply (the API's ``UploadView``) lacks the shape ``upload_image`` acts
    on, else ``None``: its id, state, archive length and sha256, a part size of 1 byte to
    ``PART_BYTES`` (30 MiB) and the part numbers it has received."""
    if not isinstance(session, dict):
        return "no session object"
    if not isinstance(session.get("id"), str) or not session["id"]:
        return "no session id"
    if session.get("state") not in ("open", "completed"):
        return "no session state"
    if not _count(session.get("bytes")) or not isinstance(session.get("sha256"), str):
        return "no archive length or sha256"
    if not _count(session.get("part_bytes")) or not 0 < session["part_bytes"] <= PART_BYTES:
        return "no usable part size"
    received = session.get("parts_received")
    if not isinstance(received, list) or not all(_count(n) for n in received):
        return "no parts received"
    return None


def _file_sha256(path: str | os.PathLike[str]) -> tuple[int, str]:
    """The length and sha256 of a file, read in 1 MiB blocks."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
            size += len(block)
    return size, digest.hexdigest()


def record_created(view: Mapping[str, Any], body: Mapping[str, Any]) -> None:
    """Add a created sandbox to ``CREATED_SANDBOXES`` once (a replay names the same id)."""
    sandbox_id = str(view["id"])
    if any(entry["sandbox_id"] == sandbox_id for entry in CREATED_SANDBOXES):
        return
    run = body.get("run") or {}
    CREATED_SANDBOXES.append(
        {"sandbox_id": sandbox_id, "role": run.get("role"), "trial_id": run.get("trial_id")}
    )


@dataclass
class CreateRecovery:
    """What a same-key replay established about a create whose outcome was unknown.

    ``view`` is the sandbox the replay named (then deleted), ``flag`` its ``candidate_started``
    read after the delete (``UNSET`` when unreadable), ``resolved`` whether we know if the
    create made a sandbox at all."""

    view: dict[str, Any] | None
    resolved: bool
    flag: Any
    deleted: bool = False


class ApiError(Exception):
    """An SL-02 error envelope (or an unparseable error response)."""

    def __init__(
        self,
        status: int,
        error_code: str,
        message: str = "",
        *,
        retryable: bool = False,
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"HTTP {status} {error_code}" + (f": {message}" if message else ""))
        self.status = status
        self.error_code = error_code
        self.message = message
        self.retryable = retryable
        self.request_id = request_id
        self.details = dict(details or {})
        # True when an attempt of the same logical request may have been delivered and committed
        # (an earlier lost reply, or a 5xx other than a no-resource answer; or this reply, when its
        # body cannot be decoded); set by request().
        self.after_unknown = False
        # The reply's exact body bytes (None when none was read): the recorder hook classifies
        # them with the shared ``classify_answer``. Never logged.
        self.body: bytes | None = None
        # The reply's Retry-After header, as received (None without one); set by request().
        self.retry_after: str | None = None

    @property
    def operation(self) -> dict[str, Any] | None:
        """The envelope's ``details.operation`` (``disposition``, ``records``, ``td_status``,
        ``td_error_code``) as received, when the envelope carries one."""
        operation = self.details.get("operation")
        return operation if isinstance(operation, dict) else None


class TransportFailure(Exception):
    """The request could not be completed (connect, lost reply, or a content-hash mismatch).

    ``sent`` is true when bytes may have reached the server in **any** attempt of the logical
    request (a lost reply now or earlier; sticky across resends)."""

    def __init__(self, reason: str, *, sent: bool) -> None:
        super().__init__(reason)
        self.reason = reason
        self.sent = sent


class ImageJobFailed(Exception):
    """An image import job that ended ``failed``: its ``error_code`` (``unsupported_archive``,
    ``platform_not_amd64``, ``too_large``, ``digest_mismatch``, ``registry_not_supported``,
    ``reference_not_found``, ``quota_exceeded``, ``timeout`` or ``push_failed``), its
    ``error_message`` as ``message``, and the job view."""

    def __init__(self, job: Mapping[str, Any]) -> None:
        self.job = dict(job)
        self.job_id = str(job.get("id") or "")
        self.error_code = str(job.get("error_code") or "import_failed")
        self.message = str(job.get("error_message") or "")
        super().__init__(
            f"image job {self.job_id} failed: {self.error_code}"
            + (f": {self.message}" if self.message else "")
        )


class UploadInterrupted(Exception):
    """An upload that stopped before its import job was created. Its session stays open (24 h),
    so ``upload_image(path, upload_id=upload_id)`` resumes it and sends only the parts the
    session has not received. ``next_part`` is the part it stopped at (from 1), or ``None`` when
    it stopped at the completion; ``cause`` is the ``ApiError`` or ``TransportFailure`` that
    stopped it."""

    def __init__(
        self,
        upload_id: str,
        next_part: int | None,
        parts: int,
        cause: ApiError | TransportFailure,
    ) -> None:
        where = "its completion" if next_part is None else f"part {next_part} of {parts}"
        super().__init__(f"upload {upload_id} stopped at {where}: {cause}")
        self.upload_id = upload_id
        self.next_part = next_part
        self.parts = parts
        self.cause = cause


@dataclass
class Fetched:
    """A content-checked body with its record binding headers."""

    data: bytes
    sha256: str
    seq: int | None


# ------------------------------------------------------------------------ the recorder hook

# What ``CallRecorder.call_outcome`` may return instead of ``None``: the loop receives SL-02
# ``transcript_unavailable`` instead of the API's code (a malformed envelope), or the answer is
# a delivered unknown (``TransportFailure`` with ``sent``) because the recorder could not state
# it as an outcome view.
TRANSCRIPT_UNAVAILABLE = "transcript_unavailable"
UNUSABLE_ANSWER = "unusable"
# The runner TD's one keep-alive pool to the API (nginx keeps 8 upstream connections and
# closes an idle client connection after 75 s).
RUNNER_POOL = httpx.Limits(max_connections=8, max_keepalive_connections=8, keepalive_expiry=60.0)


@dataclass(frozen=True)
class RunnerCall:
    """A runner-level sandbox call as the recorder sees it: ``op`` (``create``, ``delete`` or
    an SL-08 operation), the sandbox (None for a create), the HTTP method and concrete path
    (the API derives ``key:`` request ids from them), ``request`` in the form the shared module's
    ``create_view`` / ``accept_data`` read (a create's body; an advance names its ``from``),
    the request key, and an upload's exact bytes."""

    op: str
    sandbox_id: str | None
    method: str
    path: str
    request: Mapping[str, Any]
    idempotency_key: str | None = None
    body: bytes | None = None


@dataclass
class CallAnswer:
    """A call's final answer: ``http_status`` None for a lost or unusable reply; ``body`` the
    reply's exact bytes (None for a download, whose body is the content); ``result`` what the
    loop consumes (a decoded answer, or the downloaded bytes); ``streams`` an exec's verified
    stream bytes; ``after_unknown`` the client's sticky flag."""

    http_status: int | None
    body: bytes | None = None
    result: Any = None
    streams: Mapping[str, bytes] | None = None
    after_unknown: bool = False


class CallRecorder(Protocol):
    """The runner's records (``chutes_sandboxes_runner.records.Recorder``): ``call_accept`` is
    appended before the call's first HTTP attempt (raising refuses the call, nothing is sent);
    ``call_outcome`` before the loop gets the answer, returning ``None``,
    ``TRANSCRIPT_UNAVAILABLE`` or ``UNUSABLE_ANSWER``."""

    async def call_accept(self, call: RunnerCall) -> Any: ...

    async def call_outcome(
        self, token: Any, call: RunnerCall, answer: CallAnswer
    ) -> str | None: ...


def new_key() -> str:
    """A request key: 32 lowercase hex characters, the form a runner create key must have
    (``request_id: "create:<key>"``)."""
    return uuid.uuid4().hex


def new_exec_id() -> str:
    return uuid.uuid4().hex


def _route_template(path: str) -> str:
    parts = path.split("/")
    out = []
    for index, part in enumerate(parts):
        previous = parts[index - 1] if index else ""
        # A trust domain's name and a member's id are logged as ids are: not at all.
        if previous in (
            "sandboxes",
            "exec",
            "processes",
            "outputs",
            "runs",
            "trials",
            "trust-domains",
            "members",
        ):
            out.append("{id}")
        else:
            out.append(part)
    return "/".join(out)


def secret_forms(value: str) -> tuple[str, ...]:
    """``value`` and the encoded forms OS5's owner scan looks for (``verify_openshell._forms``):
    base64 and base64url, padded and not, and percent-encoded (``quote``, ``quote_plus``)."""
    raw = value.encode("utf-8")
    forms = {
        value,
        base64.b64encode(raw).decode("ascii"),
        base64.b64encode(raw).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(raw).decode("ascii"),
        base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
        urllib.parse.quote(value, safe=""),
        urllib.parse.quote_plus(value, safe=""),
    }
    return tuple(sorted(form for form in forms if form))


def address_problem(value: str) -> str | None:
    """Why ``value`` is not a sandbox API's address, as the end of a sentence that begins with
    where it was given; ``None`` for one that can be used."""
    if not isinstance(value, str):
        return "is not an http(s) address"
    if BEARER_START.search(value):
        return "holds a token, not an address"
    try:
        parts, url = urllib.parse.urlsplit(value), httpx.URL(value)
    except (ValueError, httpx.InvalidURL):
        return "is not an http(s) address"
    if "@" in parts.netloc:
        return "holds a user name or a password, and a sandbox API takes neither"
    if url.scheme not in ("http", "https") or not url.host or any(c.isspace() for c in value):
        return "is not an http(s) address"
    if parts.query or parts.fragment:
        return "goes on after its path: leave out the ? or # and what follows"
    if parts.path.rstrip("/").endswith("/v1"):
        return "ends in /v1: leave that off"
    return None


class SandboxClient:
    def __init__(
        self,
        base_url: str | None = None,
        *,
        ca_bundle: str | None = None,
        holder: CredentialHolder | None = None,
        environ: Mapping[str, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 75.0,
        max_attempts: int = 5,
        backoff_base: float = 0.5,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        keyed_routes: frozenset[tuple[str, str]] = API_KEYED_ROUTES,
        retry_methods: frozenset[str] = API_RETRY_METHODS,
        capacity_wait_seconds: float | None = None,
        clock: Callable[[], float] | None = None,
        ca_pem: str | None = None,
        recorder: CallRecorder | None = None,
        limits: httpx.Limits | None = None,
    ) -> None:
        """``environ`` replaces the process's environment, and then neither the default address
        nor the key saved on this computer is used."""
        source = os.environ if environ is None else environ
        url = base_url or source.get(URL_ENV)
        given = (HOLDER if holder is None else holder).token() or environ_bearer(source)
        self._default_address = not url and source is os.environ
        if self._default_address:
            url = default_address(given)
        if not url:
            raise ValueError(f"set {URL_ENV} or pass base_url")
        if (problem := address_problem(url)) is not None:
            raise ValueError(f"the address in {'base_url' if base_url else URL_ENV} {problem}")
        # This client's capacity wait; an out-of-range value (given here or in
        # CHUTES_SANDBOX_CAPACITY_WAIT) is refused before any request.
        if capacity_wait_seconds is None:
            self.capacity_wait_seconds = capacity_wait(source)
        else:
            self.capacity_wait_seconds = _checked_wait(capacity_wait_seconds)
        self._clock = clock
        self.base_url = url.rstrip("/")
        if source is os.environ and not given and (saved := saved_key(self.base_url)) is not None:
            holder = CredentialHolder()
            holder.set_token(saved[0], source=saved[1])
        self._holder = holder
        self._environ = environ
        self.max_attempts = max_attempts
        self.backoff_base = backoff_base
        self._sleep = sleep or asyncio.sleep
        self._keyed = keyed_routes
        self._retry_methods = retry_methods
        self._recorder = recorder
        if ca_bundle and ca_pem:
            raise ValueError("pass ca_bundle or ca_pem, not both")
        verify: Any = True
        if ca_bundle:
            verify = ssl.create_default_context(cafile=ca_bundle)
        elif ca_pem:
            verify = ssl.create_default_context(cadata=ca_pem)
        if transport is None:
            transport = default_transport()
        options: dict[str, Any] = {}
        if limits is not None:
            options["limits"] = limits
        self._http = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout, connect=10.0),
            verify=verify,
            transport=transport,
            follow_redirects=False,
            **options,
        )

    @classmethod
    def from_handover(
        cls,
        api: Mapping[str, Any],
        credential: str,
        *,
        recorder: CallRecorder | None,
        **kwargs: Any,
    ) -> SandboxClient:
        """The runner TD's client: base URL and CA from the SL-19
        handover's ``api {url, ca_pem}``, the run credential in a holder of its own (never the
        process environment), the recorder, and the keep-alive pool."""
        holder = CredentialHolder()
        holder.set_token(credential)
        kwargs.setdefault("limits", RUNNER_POOL)
        return cls(
            api["url"],
            ca_pem=api["ca_pem"],
            holder=holder,
            environ={},
            recorder=recorder,
            **kwargs,
        )

    def __repr__(self) -> str:
        return f"SandboxClient(base_url={self.base_url!r})"

    def bearer_name(self) -> str | None:
        """The variable or file this client's bearer comes from (``credentials.bearer_name``)."""
        return bearer_name(self._holder, self._environ)

    def bearer(self) -> str:
        """What this client signs in with. ``BearerUnavailable`` says what to do without one, and
        when the variable or the holder has another site's credential since the default address was
        taken."""
        holder = HOLDER if self._holder is None else self._holder
        if not (holder.token() or environ_bearer(self._environ)):
            raise BearerUnavailable(no_key(self.base_url))
        bearer = active_bearer(holder, self._environ)
        if self._default_address and default_address(bearer) is None:
            raise BearerUnavailable(
                f"this client was made for {self.base_url}, and the credential set since is "
                f"another site's. Set {URL_ENV} or pass base_url, and make another client"
            )
        return bearer

    @property
    def recorder(self) -> CallRecorder | None:
        return self._recorder

    def _run_key(self, idempotency_key: str | None) -> str | None:
        """The request key of a run-owned SL-08 operation: the caller's, else a fresh one with
        a recorder (the API derives the runner's ``key:`` request id from it); direct use
        sends none, as before."""
        if idempotency_key is None and self._recorder is not None:
            return new_key()
        return idempotency_key

    async def _call(
        self, call: RunnerCall, perform: Callable[[], Awaitable[tuple[T, CallAnswer | None]]]
    ) -> T:
        """One runner-level call. Without a recorder, ``perform``'s value as is.
        With one: the accept first (a refusal raises and nothing is sent), then ``perform()``
        with every resend inside it, then the outcome of its final answer, then the value."""
        recorder = self._recorder
        if recorder is None:
            value, _ = await perform()
            return value
        token = await recorder.call_accept(call)
        try:
            value, answer = await perform()
        except ApiError as exc:
            override = await recorder.call_outcome(
                token, call, CallAnswer(exc.status, exc.body, after_unknown=exc.after_unknown)
            )
            if override == TRANSCRIPT_UNAVAILABLE:
                raise _transcript_unavailable(exc) from None
            raise
        except TransportFailure as exc:
            await recorder.call_outcome(token, call, CallAnswer(None, after_unknown=exc.sent))
            raise
        except BaseException:
            # Cancelled (a deadline cut, a trial cancel) or failed after the accept: nothing
            # reached the loop, so the outcome is unknown. Best effort; sandboxd settles an
            # accept left open at runner exit or close.
            with contextlib.suppress(Exception):
                await asyncio.shield(
                    recorder.call_outcome(token, call, CallAnswer(None, after_unknown=True))
                )
            raise
        if answer is None:
            raise RuntimeError(f"{call.op}: no answer for the recorder")
        override = await recorder.call_outcome(token, call, answer)
        if override == UNUSABLE_ANSWER:
            LOG.debug("%s %s answer has no outcome view", call.method, _route_template(call.path))
            raise TransportFailure(f"{call.op} reply unusable", sent=True)
        return value

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> SandboxClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # ------------------------------------------------------------------ transport and retries

    def _headers(self, idempotency_key: str | None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.bearer()}",
            "Accept": "application/json",
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        return headers

    def _resendable_after_send(self, method: str, path: str, *, keyed: bool, exec_id: bool) -> bool:
        """The resend rule after sending: the API's published methods and keyed routes, exec by its
        exec_id, and the DELETEs SL-01 makes idempotent; nothing else."""
        if method in self._retry_methods or exec_id:
            return True
        template = _route_template(path)
        if keyed and (method, template) in self._keyed:
            return True
        return method == "DELETE" and (
            template == "/v1/sandboxes/{id}" or template.startswith("/v1/sandboxes/{id}/processes/")
        )

    def _backoff_delay(self, attempt: int, retry_after: str | None) -> float:
        delay = self.backoff_base * (2 ** (attempt - 1)) * (1 + random.random() / 4)
        if retry_after:
            try:
                delay = max(delay, float(retry_after))
            except ValueError:
                pass
        return min(delay, 60.0)

    async def _backoff(self, attempt: int, retry_after: str | None) -> None:
        await self._sleep(self._backoff_delay(attempt, retry_after))

    def _now(self) -> float:
        return (self._clock or asyncio.get_running_loop().time)()

    def _busy_wait(self, attempt: int, error: ApiError, left: float) -> float | None:
        """How long a request with a busy budget (``request``'s ``busy_wait``) waits before it
        sends a 429 ``too_many_operations`` again: the usual backoff, at most the ``left`` seconds
        of its budget (a wait that takes all of them makes the next send the last); ``None`` to
        raise, when the budget is spent or the refusal's ``Retry-After`` is past it."""
        after = _retry_after_seconds(error.retry_after)
        if left <= 0 or (after is not None and after > left):
            return None
        return min(self._backoff_delay(attempt, error.retry_after), left)

    async def request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        content: bytes | None = None,
        params: Any = None,
        idempotency_key: str | None = None,
        exec_id: bool = False,
        expect_sha256: str | None = None,
        content_header: bool = False,
        timeout: float | None = None,
        busy_wait: float | None = None,
        raise_quota: str | None = None,
        raise_code: str | None = None,
    ) -> httpx.Response:
        """Send with the client's resend rule. Raises ``ApiError`` or ``TransportFailure``.
        ``timeout`` replaces the client's own for this request (the connect timeout stays).
        ``busy_wait``: a 429 ``too_many_operations`` (retryable) is sent again with the usual
        backoff past ``max_attempts``, until this many seconds have passed since the first send
        (``_busy_wait``); then it is raised. ``raise_quota``: a refusal for this quota
        (``details.quota``) is raised at once and not sent again, and so is one with
        ``raise_code``. A GET of ``EVIDENCE_ROUTES``
        compares its body with the size and sha256 the reply states and waits out the request rate
        limit (module docstring, "Evidence downloads"); its whole body is then in memory
        (``download_evidence`` writes it to a file instead)."""
        response, _ = await self._request(
            method,
            path,
            json=json,
            content=content,
            params=params,
            idempotency_key=idempotency_key,
            exec_id=exec_id,
            expect_sha256=expect_sha256,
            content_header=content_header,
            timeout=timeout,
            busy_wait=busy_wait,
            raise_quota=raise_quota,
            raise_code=raise_code,
        )
        return response

    async def download_evidence(
        self, path: str, to: str | os.PathLike[str], *, expect_sha256: str | None = None
    ) -> SavedExport:
        """``GET`` an evidence export (``path``, one of ``EVIDENCE_ROUTES``) into the file ``to``,
        written and hashed as it comes in, under every rule ``request`` has for such a download.
        It goes to a new file of its own beside ``to`` (``new_part``), which takes ``to``'s place
        only once it was received whole: a download that fails leaves ``to`` as it was, and two
        downloads to one ``to`` never mix. A symbolic link at ``to`` is replaced, never written
        through. ``expect_sha256``: the only export that may take ``to``'s place. Raises what
        ``request`` raises, ``TransportFailure`` for an answer that is not a 200, ``ValueError`` for
        another export than ``expect_sha256`` or another route, and ``OSError`` when the file cannot
        be written."""
        if _route_template(path) not in EVIDENCE_ROUTES:
            raise ValueError("path is not an evidence export's")
        target = Path(to)
        partial, file = new_part(target)
        try:
            with file:
                response, saved = await self._request("GET", path, into=file)
                if response.status_code != 200:
                    raise TransportFailure(
                        f"HTTP {response.status_code} is not an evidence export", sent=True
                    )
            assert saved is not None  # an evidence route's
            if expect_sha256 is not None and saved.sha256 != expect_sha256:
                raise ValueError(f"the export is sha256 {saved.sha256}, not {expect_sha256}")
            os.replace(partial, target)
        except BaseException:
            partial.unlink(missing_ok=True)
            raise
        return saved

    async def _receive(self, response: httpx.Response, file: BinaryIO) -> SavedExport:
        """An open reply's body written over ``file`` from its start, hashed on the way."""
        file.seek(0)
        file.truncate()
        size, digest = 0, hashlib.sha256()
        async for chunk in response.aiter_bytes():
            file.write(chunk)
            digest.update(chunk)
            size += len(chunk)
        return SavedExport(size, digest.hexdigest())

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        content: bytes | None = None,
        params: Any = None,
        idempotency_key: str | None = None,
        exec_id: bool = False,
        expect_sha256: str | None = None,
        content_header: bool = False,
        timeout: float | None = None,
        busy_wait: float | None = None,
        raise_quota: str | None = None,
        raise_code: str | None = None,
        into: BinaryIO | None = None,
    ) -> tuple[httpx.Response, SavedExport | None]:
        """``request``, and for an evidence download what was received (else None). ``into``: the
        file its body goes to, which the response then does not hold."""
        per_request: Any = httpx.USE_CLIENT_DEFAULT
        if timeout is not None:
            per_request = httpx.Timeout(timeout, connect=self._http.timeout.connect)
        busy_deadline = None if busy_wait is None else self._now() + busy_wait
        # Set once a wait has taken all that was left of the budget: the next refusal is raised.
        busy_spent = False
        resendable = self._resendable_after_send(
            method, path, keyed=idempotency_key is not None, exec_id=exec_id
        )
        route = _route_template(path)
        evidence = method == "GET" and route in EVIDENCE_ROUTES
        rate_waited = 0.0  # what an evidence download has waited at the request rate limit
        received: SavedExport | None = None
        attempt = 0
        # Whether an earlier attempt may have been delivered and committed. Sticky: a later
        # connect error or refusal never makes the logical request's outcome known.
        delivered = False
        while True:
            attempt += 1
            last = attempt >= self.max_attempts
            # An evidence body goes to ``into``, or to one buffer an attempt starts empty: a
            # failed transfer's bytes are never kept beside the next one's.
            body = into if into is not None else io.BytesIO()
            try:
                sent = self._http.build_request(
                    method,
                    path,
                    json=json,
                    content=content,
                    params=params,
                    headers=self._headers(idempotency_key),
                    timeout=per_request,
                )
                response = await self._http.send(sent, stream=evidence)
                if evidence:
                    try:
                        if response.status_code >= 400:
                            await response.aread()
                        else:
                            received = await self._receive(response, body)
                    finally:
                        await response.aclose()
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
                LOG.debug("%s %s connect failure (attempt %d)", method, route, attempt)
                if last:
                    raise TransportFailure(
                        f"connect failed: {type(exc).__name__}", sent=delivered
                    ) from None
                await self._backoff(attempt, None)
                continue
            except httpx.HTTPError as exc:
                # After dispatch: a lost reply (a reset or a read timeout), or a reply whose body
                # cannot be decoded (a bad Content-Encoding: httpx's DecodingError, which is not a
                # TransportError). Either way the request may have been delivered and committed,
                # so its outcome is unknown.
                LOG.debug("%s %s lost reply (attempt %d)", method, route, attempt)
                delivered = True
                if resendable and not last:
                    await self._backoff(attempt, None)
                    continue
                lost = f"reply lost: {type(exc).__name__}"
                if evidence:
                    lost = _not_whole(attempt, lost)
                raise TransportFailure(lost, sent=True) from None
            LOG.debug("%s %s -> %d", method, route, response.status_code)
            if response.status_code >= 400:
                error, readable = _envelope(response)
                error.after_unknown = delivered
                error.retry_after = response.headers.get("Retry-After")
                blocked = None if readable else _edge_blocked(response, error)
                if blocked is not None:
                    # Read as the site's web firewall's refusal (module docstring, "Edge blocks"):
                    # never sent again.
                    LOG.debug("%s %s -> 403 edge blocked", method, route)
                    blocked.after_unknown = delivered
                    raise blocked
                if not readable:
                    # An error reply whose body cannot be decoded (deep nesting, a bad encoding,
                    # invalid JSON) was read after sending, like a lost reply: the request may
                    # have been delivered and committed, so its outcome is unknown. It is resent
                    # only where the resend rule allows, so a keyed create recovers under its key.
                    LOG.debug("%s %s -> %d undecodable", method, route, response.status_code)
                    delivered = True
                    error.after_unknown = True
                    if resendable and not last:
                        await self._backoff(attempt, response.headers.get("Retry-After"))
                        continue
                    raise error
                if _reply_outcome_unknown(response.status_code, error.error_code):
                    delivered = True
                known = error.error_code in KNOWN_CODES
                if (
                    busy_deadline is not None
                    and response.status_code == 429
                    and error.error_code == TOO_MANY_OPERATIONS
                    and error.retryable
                ):
                    left = busy_deadline - self._now()
                    wait = None if busy_spent else self._busy_wait(attempt, error, left)
                    if wait is None:
                        raise error
                    busy_spent = wait >= left
                    LOG.debug("%s %s busy (attempt %d); sent again", method, route, attempt)
                    await self._sleep(wait)
                    continue
                if evidence and error.error_code == RATE_LIMITED:
                    # Refused before the route ran: no transfer attempt is used up.
                    wait = _rate_limit_wait(error, EVIDENCE_RATE_WAIT_SECONDS - rate_waited)
                    if wait is None:
                        raise error
                    LOG.debug("%s %s rate limited; sent again in %.0f s", method, route, wait)
                    attempt -= 1
                    rate_waited += wait
                    await self._sleep(wait)
                    continue
                if raise_quota is not None and error.details.get("quota") == raise_quota:
                    raise error
                if raise_code is not None and error.error_code == raise_code:
                    raise error
                if error.retryable and known and not last:
                    await self._backoff(attempt, response.headers.get("Retry-After"))
                    continue
                # A 502 or 504 is resent by method and route alone, envelope or not: a proxy
                # answers these without SL-02's body.
                if response.status_code in (502, 504) and resendable and not last:
                    await self._backoff(attempt, response.headers.get("Retry-After"))
                    continue
                if not known:
                    error.retryable = False
                raise error
            if expect_sha256 is not None or content_header:
                want = expect_sha256 or response.headers.get("X-Sandbox-Content-Sha256", "")
                got = hashlib.sha256(response.content).hexdigest()
                if not want or got != want.lower():
                    LOG.debug("%s %s content hash mismatch (attempt %d)", method, route, attempt)
                    if not last:
                        await self._backoff(attempt, None)
                        continue
                    raise TransportFailure("content hash mismatch", sent=True)
            if received is not None:
                problem = export_problem(response.headers, received)
                if problem is not None:
                    LOG.debug("%s %s not the stated export (attempt %d)", method, route, attempt)
                    del body
                    if not last:
                        await self._backoff(attempt, None)
                        continue
                    raise TransportFailure(_not_whole(attempt, problem), sent=True)
                if isinstance(body, io.BytesIO):
                    response = _with_body(response, body.getvalue())
            return response, received

    # ---------------------------------------------------------------------------- readers

    async def whoami(self) -> dict[str, Any]:
        return _decoded(await self.request("GET", "/v1/auth/whoami"))

    async def images(self) -> dict[str, Any]:
        return _decoded(await self.request("GET", "/v1/images"))

    async def sets(self) -> dict[str, Any]:
        return _decoded(await self.request("GET", "/v1/sets"))

    async def sets_raw(self) -> bytes:
        """``GET /v1/sets``: the reply body exactly as received, for the catalog statement's
        digest (``catalog.served_sets`` verifies these bytes before parsing them)."""
        return (await self.request("GET", "/v1/sets")).content

    async def sets_statement(self) -> bytes:
        """``GET /v1/sets/statement``: the signed catalog statement envelope over ``GET
        /v1/sets``, exactly as received."""
        return (await self.request("GET", "/v1/sets/statement")).content

    async def models(self) -> dict[str, Any]:
        """``GET /v1/models``: the Chutes models a hosted run can name, each with its ``id``
        (``python -m chutes_sandboxes.models check`` reads it)."""
        return _decoded(await self.request("GET", "/v1/models"))

    # ----------------------------------------------------------------- your own images (BYOI)

    async def import_image(
        self, reference: str, *, raise_quota: str | None = None
    ) -> dict[str, Any]:
        """Import a public image from Docker Hub or GHCR by reference (``POST /v1/images``,
        anonymous pulls, linux/amd64). Returns the import job; ``wait_image`` follows it.
        ``raise_quota``: as ``request`` has it."""
        response = await self.request(
            "POST", "/v1/images", json={"source_reference": reference}, raise_quota=raise_quota
        )
        return _shaped(_decoded(response), image_job_problem, "image job")

    async def upload_image(
        self, path: str | os.PathLike[str], *, upload_id: str | None = None
    ) -> dict[str, Any]:
        """Upload an OCI image-layout archive and return its import job, as the API has it.
        One session (``POST /v1/images/uploads`` with the archive's length and
        sha256) names the part size ``part_bytes`` (at most ``PART_BYTES``, 30 MiB; a session
        that names more is refused before any part); part ``n``, from 1, is the archive's
        bytes from ``(n - 1) * part_bytes``, exactly ``part_bytes`` long except the last
        (``PUT .../parts/{n}``); then ``POST .../complete`` checks the whole archive's sha256 and
        creates the job (202), or names the job of a session already completed (200).

        The API accepts a part again (it replaces it) and a completion again (it names the same
        job), so either one whose reply was lost (or an edge 502 or 504) is sent again, up to
        ``max_attempts`` times. Anything else that stops the upload after its session opened
        raises ``UploadInterrupted``; ``upload_id`` resumes that session: its
        ``GET /v1/images/uploads/{id}`` names the parts received, and only the others are sent.
        A session of another archive (another length or sha256) is refused (``ValueError``)."""
        size, digest = await asyncio.to_thread(_file_sha256, path)
        if size == 0:
            raise ValueError(f"{os.fspath(path)} is empty")
        if upload_id is None:
            response = await self.request(
                "POST", "/v1/images/uploads", json={"bytes": size, "sha256": digest}
            )
        else:
            response = await self.request("GET", f"/v1/images/uploads/{upload_id}")
        session = _shaped(_decoded(response), upload_session_problem, "upload session")
        upload_id = str(session["id"])
        if (session["bytes"], session["sha256"]) != (size, digest):
            raise ValueError(f"upload {upload_id} is not a session of {os.fspath(path)}")
        part_bytes = int(session["part_bytes"])
        parts = -(-size // part_bytes)
        received = set(session["parts_received"])
        part: int | None = None
        try:
            if session["state"] == "open":
                with open(path, "rb") as handle:  # one part in memory at a time
                    for part in range(1, parts + 1):
                        if part not in received:
                            handle.seek((part - 1) * part_bytes)
                            await self._sent_again_if_unknown(
                                "PUT",
                                f"/v1/images/uploads/{upload_id}/parts/{part}",
                                handle.read(part_bytes),
                            )
            part = None
            response = await self._sent_again_if_unknown(
                "POST", f"/v1/images/uploads/{upload_id}/complete"
            )
            return _shaped(_decoded(response), image_job_problem, "image job")
        except (ApiError, TransportFailure) as exc:
            raise UploadInterrupted(upload_id, part, parts, exc) from exc

    async def _sent_again_if_unknown(
        self,
        method: str,
        path: str,
        content: bytes | None = None,
        *,
        json_body: Any = None,
    ) -> httpx.Response:
        """An upload part or completion, which the API accepts again, or a trust-domain create or
        close, which the API answers the same again: one whose outcome is unknown (a lost reply,
        an undecodable error, an edge 502 or 504) is sent again."""
        attempt = 0
        while True:
            attempt += 1
            try:
                return await self.request(method, path, content=content, json=json_body)
            except (ApiError, TransportFailure) as exc:
                if isinstance(exc, TransportFailure):
                    unknown = exc.sent
                else:
                    unknown = exc.after_unknown or exc.status in (502, 504)
                if not unknown or attempt >= self.max_attempts:
                    raise
                LOG.debug("%s %s sent again (attempt %d)", method, path, attempt)
                await self._backoff(attempt, None)

    async def image_job(self, job_id: str) -> dict[str, Any]:
        """An import job (``GET /v1/images/jobs/{id}``): ``state`` (``queued``, ``running``,
        ``admitted`` or ``failed``), ``progress``, ``error_code`` and ``error_message``, and
        ``reference`` once admitted."""
        response = await self.request("GET", f"/v1/images/jobs/{job_id}")
        return _shaped(_decoded(response), image_job_problem, "image job")

    async def wait_image(
        self,
        job_id: str,
        *,
        timeout_seconds: float = IMAGE_WAIT_SECONDS,
        poll_seconds: float = IMAGE_POLL_SECONDS,
        on_update: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Poll an import job until it ends. Returns the admitted job, whose ``reference``
        (``sandbox/<repository>@sha256:<digest>``) a create can name; a failed job raises
        ``ImageJobFailed``, and a job still running at ``timeout_seconds`` ``TimeoutError``.
        ``on_update`` sees every view read."""
        now = self._clock or asyncio.get_running_loop().time
        deadline = now() + timeout_seconds
        while True:
            job = await self.image_job(job_id)
            if on_update is not None:
                on_update(job)
            if job["state"] == "admitted":
                reference = job.get("reference")
                if not isinstance(reference, str) or "@sha256:" not in reference:
                    raise TransportFailure(
                        "image job unusable: admitted without a reference", sent=True
                    )
                return job
            if job["state"] == "failed":
                raise ImageJobFailed(job)
            left = deadline - now()
            if left <= 0:
                raise TimeoutError(f"image job {job_id} is still {job['state']}")
            await self._sleep(min(poll_seconds, left))

    async def list_images(self) -> list[dict[str, Any]]:
        """``GET /v1/images``: the shared images and your own, each with its ``import_id`` and
        ``visibility`` (``shared`` or ``private``)."""
        listing = await self.images()
        rows = listing.get("images") if isinstance(listing, dict) else None
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise TransportFailure("image list unusable", sent=True)
        return rows

    async def delete_image(self, import_id: int | str) -> dict[str, Any]:
        """``DELETE /v1/images/{import_id}``: remove one of your own private images (its row and
        registry manifest); the API answers 202 ``{import_id, reference, state: "deleted"}``. A
        sandbox already running from it keeps its copy."""
        return _decoded(await self.request("DELETE", f"/v1/images/{import_id}"))

    # -------------------------------------------------------------------------- sandboxes

    async def create_sandbox(
        self, body: dict[str, Any], *, idempotency_key: str, wait_for_capacity: bool = True
    ) -> dict:
        """Create (or same-key replay). A success whose body is not a sandbox view (not JSON,
        no ``id``, a malformed ``egress``) arrived after the origin may have committed, so it is
        a delivered outcome that is unknown, never a known absence: the
        callers replay the key to settle it. A refusal at capacity is sent again, every
        ``CAPACITY_POLL_SECONDS``, and one at the request rate limit (``rate_limited``) after
        its ``Retry-After``, for up to this client's ``capacity_wait_seconds``
        unless an earlier attempt's outcome is unknown (``_capacity_loop_wait``).

        With a recorder the whole loop is one call: one accept before the first attempt, one
        outcome after the final answer.

        The TEE is the body's ``tee``: ``tdx`` or ``sev-snp`` binds only that
        pool, and without it (``any``) the API binds the first of its TEEs with a member ready.
        The answer's ``tee_type`` names the TEE bound; ``view_tee_problem`` compares it with the
        request, and the adapters close the sandbox on a mismatch (``tee_mismatch``).

        The boundary is the body's ``boundary``, ``trust_domain`` and
        ``slot_class`` (``Boundary.body_fields``; none for ``isolated``). A domain at its
        ``max_members`` with no slot free (429 ``trust_domain_full``) waits like the member cap;
        ``view_boundary_problem`` compares the answer's ``boundary`` with the request
        (``boundary_mismatch``)."""

        async def perform() -> tuple[dict, CallAnswer]:
            now = self._clock or asyncio.get_running_loop().time
            deadline = now() + (self.capacity_wait_seconds if wait_for_capacity else 0.0)
            while True:
                try:
                    response = await self.request(
                        "POST",
                        "/v1/sandboxes",
                        json=body,
                        idempotency_key=idempotency_key,
                        raise_code=None if wait_for_capacity else "capacity_unavailable",
                    )
                    break
                except ApiError as exc:
                    wait = _capacity_loop_wait(exc, deadline - now())
                    if wait is None:
                        raise
                    LOG.debug("POST /v1/sandboxes refused (%s); sent again", exc.error_code)
                    await self._sleep(wait)
            try:
                view = response.json()
            except Exception:  # noqa: BLE001 - any undecodable body (a RecursionError too)
                view = None
            problem = sandbox_view_problem(view)
            if problem is not None:
                LOG.debug("POST /v1/sandboxes -> %d with %s", response.status_code, problem)
                raise TransportFailure(f"create reply unusable: {problem}", sent=True)
            # Kept for the cancel path before the outcome is appended, so a sandbox the API
            # named is deleted even when the record cannot be written.
            record_created(view, body)
            return view, CallAnswer(response.status_code, response.content, view)

        call = RunnerCall("create", None, "POST", "/v1/sandboxes", body, idempotency_key)
        return await self._call(call, perform)

    async def recover_create(
        self,
        body: dict[str, Any],
        *,
        idempotency_key: str,
        delete: bool | Callable[[], bool] = True,
    ) -> CreateRecovery:
        """Replay the same body and key once, then DELETE whatever it names and read
        the sandbox's final ``candidate_started``. Never raises.

        No DELETE under a hosted cancel (post ``cancelled``, then delete): the replay only
        names the sandbox, which ``create_sandbox`` has recorded in ``CREATED_SANDBOXES``, and
        the runner child deletes it after its post. A callable
        ``delete`` is asked once the replay has returned, so a cancel that lands during the
        replay is honoured too."""
        try:
            # A refusal at capacity settles the replay (absent): sent again, it could make one.
            view = await self.create_sandbox(
                body, idempotency_key=idempotency_key, wait_for_capacity=False
            )
        except ApiError as exc:
            # A refusal proves absence only when no earlier attempt of the replay itself may
            # have committed; otherwise the outcome stays unresolved (scored).
            absent = not exc.after_unknown and (
                exc.error_code in _ABSENT_ON_REPLAY
                # The member cap's 429 only for a run-owned body, whose key the API reads again
                # under the trial lock before the cap. A console create's overlapping original
                # may commit after its replay's only read.
                or (exc.error_code == "sandbox_quota_exceeded" and body.get("run") is not None)
            )
            return CreateRecovery(None, absent, False if absent else UNSET)
        except Exception:  # noqa: BLE001 - unresolved: the key may still name a sandbox
            return CreateRecovery(None, False, UNSET)
        sandbox_id = str(view["id"])
        egress = view.get("egress") or {}
        flag: Any = egress["candidate_started"] if "candidate_started" in egress else UNSET
        deleted = False
        if delete() if callable(delete) else delete:
            try:
                deleted = await self.delete_sandbox(sandbox_id) is not None
            except Exception:  # noqa: BLE001 - the caller records the failed delete
                LOG.debug("DELETE after create replay failed for %s", sandbox_id)
        try:
            final = (await self.get_sandbox(sandbox_id)).get("egress") or {}
            flag = final["candidate_started"] if "candidate_started" in final else UNSET
        except Exception:  # noqa: BLE001 - unreadable is fail-safe (scored)
            flag = UNSET
        return CreateRecovery(view, True, flag, deleted)

    async def get_sandbox(
        self, sandbox_id: str, *, wait_for: str | None = None, timeout_seconds: int | None = None
    ) -> dict[str, Any]:
        """A ``SandboxView``. One that decodes but lacks the shape its readers act on (not an
        object, a malformed ``egress`` or ``candidate_started``) is never proof of anything: it
        is a delivered unknown, ``TransportFailure`` with ``sent``."""
        params: dict[str, Any] = {}
        if wait_for:
            params = {"wait_for": wait_for, "timeout_seconds": timeout_seconds or 30}
        response = await self.request("GET", f"/v1/sandboxes/{sandbox_id}", params=params)
        return _shaped(_decoded(response), read_view_problem, "sandbox view")

    async def list_sandboxes(self) -> list[dict[str, Any]]:
        """``GET /v1/sandboxes``: the account's sandboxes created in the last ``LIST_HOURS``, newest
        first. None lives longer than 24 hours, so every one that still runs is among them."""
        oldest = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=LIST_HOURS)
        rows: dict[str, dict[str, Any]] = {}
        read = 0
        while True:
            response = await self.request(
                "GET", "/v1/sandboxes", params={"limit": LIST_PAGE, "offset": read}
            )
            page = _shaped(_decoded(response), sandbox_list_problem, "sandbox list")
            views = page["sandboxes"]
            read += len(views)
            recent = [view for view in views if _created_at(view) >= oldest]
            # A sandbox made between two pages moves the others on, so one can be read twice.
            rows.update((view["id"], view) for view in recent)
            if not page["has_more"] or not views or len(recent) < len(views):
                return list(rows.values())

    async def hourly_prices(self) -> dict[str, float]:
        """What a sandbox costs an hour in USD, by TEE: ``GET /usage`` of the site, beside the
        sandbox API's own routes. ``TransportFailure`` when it names no price."""
        usage = _decoded(await self.request("GET", "/usage"))
        items = usage.get("items") if isinstance(usage, dict) else None
        prices: dict[str, float] = {}
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            tee, hourly = item.get("tee_type"), item.get("hourly")
            # JSON's true is an int here. The bounds leave out NaN, infinity and an integer that no
            # float holds.
            if (
                isinstance(tee, str)
                and isinstance(hourly, int | float)
                and hourly is not True
                and 0 < hourly <= sys.float_info.max
            ):
                prices[tee] = float(hourly)
        if not prices:
            raise TransportFailure("the site's usage names no price", sent=True)
        return prices

    async def wait_running(self, sandbox_id: str, *, budget_seconds: float) -> dict[str, Any]:
        """Poll ``?wait_for=running`` under the caller's budget; return the last view. An
        unusable view raises ``TransportFailure``, so no stale flag is kept from it."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + budget_seconds
        while True:
            remaining = max(1, min(START_POLL_SECONDS, int(deadline - loop.time())))
            view = await self.get_sandbox(sandbox_id, wait_for="running", timeout_seconds=remaining)
            if view.get("state") in ("running", "failed", "closing", "closed"):
                return view
            if loop.time() >= deadline:
                return view

    async def delete_sandbox(self, sandbox_id: str) -> dict[str, Any] | None:
        path = f"/v1/sandboxes/{sandbox_id}"

        async def perform() -> tuple[dict[str, Any] | None, CallAnswer]:
            response = await self.request("DELETE", path)
            result = _decoded(response) if response.content else None
            return result, CallAnswer(response.status_code, response.content, result)

        try:
            return await self._call(RunnerCall("delete", sandbox_id, "DELETE", path, {}), perform)
        except ApiError as exc:
            if exc.error_code == "sandbox_not_found":
                return None
            raise

    async def wait_terminal(
        self, sandbox_id: str, *, budget_seconds: float, poll_seconds: float = 2.0
    ) -> dict[str, Any]:
        """Poll the view until ``transcript.state`` is terminal or the budget ends.

        The budget is an absolute deadline over every request, resend and sleep: a
        slow or hanging GET is cancelled at the deadline, and the last view seen (``{}`` if
        none) is returned, which the callers' checks treat as not terminal. An unusable view
        raises ``TransportFailure``; the callers treat it as no view (flag unknown)."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + budget_seconds
        view: dict[str, Any] = {}
        try:
            async with asyncio.timeout_at(deadline):
                while True:
                    view = await self.get_sandbox(sandbox_id)
                    if (view.get("transcript") or {}).get("state") in TERMINAL_TRANSCRIPT:
                        return view
                    if loop.time() + poll_seconds > deadline:
                        return view
                    await self._sleep(poll_seconds)
        except TimeoutError:
            LOG.debug("terminal poll for %s reached its deadline", sandbox_id)
        return view

    # ------------------------------------------------------------------------------- exec

    async def exec(
        self,
        sandbox_id: str,
        argv: list[str],
        *,
        timeout_seconds: int,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
        exec_id: str | None = None,
        wait_seconds: int = EXEC_WAIT_SECONDS,
    ) -> dict[str, Any]:
        exec_id = exec_id or new_exec_id()
        body: dict[str, Any] = {
            "argv": list(argv),
            "timeout_seconds": int(timeout_seconds),
            "exec_id": exec_id,
            "wait_seconds": wait_seconds,
        }
        if cwd is not None:
            body["cwd"] = cwd
        if env:
            body["env"] = dict(env)
        if user is not None:
            body["user"] = str(user)
        path = f"/v1/sandboxes/{sandbox_id}/exec"

        async def perform() -> tuple[dict[str, Any], CallAnswer | None]:
            response = await self.request("POST", path, json=body, exec_id=True)
            while response.status_code == 202:
                response = await self.request(
                    "GET",
                    f"/v1/sandboxes/{sandbox_id}/exec/{exec_id}",
                    params={"wait_seconds": wait_seconds},
                )
            result = _decoded(response)
            if self._recorder is None:
                result.setdefault("exec_id", exec_id)
                return result, None
            if not isinstance(result, dict):
                raise TransportFailure("exec answer unusable: no object", sent=True)
            result.setdefault("exec_id", exec_id)
            streams = await self._exec_streams(sandbox_id, result)
            return result, CallAnswer(response.status_code, response.content, result, streams)

        return await self._call(RunnerCall("exec", sandbox_id, "POST", path, body), perform)

    async def _exec_streams(self, sandbox_id: str, result: dict[str, Any]) -> dict[str, bytes]:
        """The exec streams the runner consumes. The API renders each stream as text
        (``errors="replace"``, cut at 16 MiB) beside the stored bytes' ``<name>_sha256``. When
        the text encoded as UTF-8 hashes to that digest it is lossless and those are the bytes;
        otherwise the raw stream is fetched from ``outputs/{sha256}`` (the digest checked) and
        the loop consumes a decoding of the verified bytes. A failed fetch leaves the exec's
        answer a delivered unknown."""
        streams: dict[str, bytes] = {}
        for name in ("stdout", "stderr"):
            text, digest = result.get(name), result.get(f"{name}_sha256")
            if not isinstance(text, str) or not isinstance(digest, str) or not _is_sha256(digest):
                raise TransportFailure(f"exec answer unusable: no {name} digest", sent=True)
            try:
                rendered: bytes | None = text.encode("utf-8")
            except UnicodeEncodeError:  # a lone surrogate: not a rendering of any bytes
                rendered = None
            if rendered is not None and hashlib.sha256(rendered).hexdigest() == digest:
                streams[name] = rendered
                continue
            try:
                raw = await self.outputs(sandbox_id, digest)
            except (ApiError, TransportFailure):
                raise TransportFailure(f"exec {name} unavailable", sent=True) from None
            streams[name] = raw
            result[name] = raw.decode("utf-8", errors="replace")
        return streams

    async def kill(
        self, sandbox_id: str, process_or_exec_id: str, *, idempotency_key: str | None = None
    ) -> None:
        path = f"/v1/sandboxes/{sandbox_id}/processes/{process_or_exec_id}"
        key = self._run_key(idempotency_key)

        async def perform() -> tuple[None, CallAnswer | None]:
            response = await self.request("DELETE", path, idempotency_key=key)
            if self._recorder is None:
                return None, None
            result = _decoded(response)
            return None, CallAnswer(response.status_code, response.content, result)

        call = RunnerCall(
            "process_stop", sandbox_id, "DELETE", path, {"process_id": process_or_exec_id}, key
        )
        try:
            await self._call(call, perform)
        except ApiError as exc:
            if exc.error_code not in ("process_not_found", "sandbox_not_found"):
                raise

    async def start_process(
        self,
        sandbox_id: str,
        argv: list[str],
        *,
        idempotency_key: str,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
        log_path: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"argv": list(argv)}
        for name, value in (("cwd", cwd), ("user", user), ("log_path", log_path)):
            if value is not None:
                body[name] = value
        if env:
            body["env"] = dict(env)
        path = f"/v1/sandboxes/{sandbox_id}/processes"

        async def perform() -> tuple[Any, CallAnswer]:
            response = await self.request("POST", path, json=body, idempotency_key=idempotency_key)
            result = _decoded(response)
            return result, CallAnswer(response.status_code, response.content, result)

        call = RunnerCall("process_start", sandbox_id, "POST", path, body, idempotency_key)
        return await self._call(call, perform)

    # ------------------------------------------------------------------------------ files

    async def put_file(
        self, sandbox_id: str, path: str, data: bytes, *, mode: int | None = None
    ) -> dict[str, Any]:
        """One file through ``PUT /tar``: ``write_archive``'s one-member archive
        (mode ``mode``, else 0644) to the file's directory, which must exist, as for
        ``PUT /files``. It avoids the padding of the sandbox's file upload, which fails some
        sizes. Refused before any request: a ``mode`` that is not an integer 0-4095
        (``ValueError``), and an upload ``write_archive`` refuses (``ChutesRequestError``
        ``payload_too_large`` or ``invalid_request``). Returns the ``PUT /tar`` answer."""
        _check_mode(mode)
        directory, body = write_archive(path, data, mode=0o644 if mode is None else mode)
        return await self.put_tar(sandbox_id, directory, body)

    async def file_put(
        self, sandbox_id: str, path: str, data: bytes, *, mode: int | None = None
    ) -> dict[str, Any]:
        """The sandbox's own file upload, ``PUT /files``. Only the hosted SWE grader's patch
        transfer uses it: the API's cross-check binds that transfer as a ``file_put``
        (``grader_file_put_seq``). ``mode`` is the file's mode bits as an integer 0-4095
        (``0o755``), sent in decimal (``mode=493``); the API forwards it to sandboxd as octal text
        (SL-01). Any other value, a string included, is refused before a
        request is sent, and so is a body over 30 MiB, the site's limit
        (``archives.UPLOAD_BODY_MAX_BYTES``; ``ChutesRequestError`` ``payload_too_large``): the
        file upload is one request and has no parts (``put_file`` sends a file gzipped when that
        fits)."""
        params: dict[str, Any] = {"path": path}
        _check_mode(mode)
        if len(data) > archives.UPLOAD_BODY_MAX_BYTES:
            raise ChutesRequestError(
                "payload_too_large",
                f"{len(data)} B do not fit one upload of at most "
                f"{archives.UPLOAD_BODY_MAX_BYTES:,} B (30 MiB)",
            )
        if mode is not None:
            params["mode"] = mode
        route = f"/v1/sandboxes/{sandbox_id}/files"
        key = self._run_key(None)

        async def perform() -> tuple[dict[str, Any], CallAnswer]:
            response = await self.request(
                "PUT", route, content=data, params=params, idempotency_key=key
            )
            result = _decoded(response)
            if result.get("sha256") != hashlib.sha256(data).hexdigest():
                raise TransportFailure("file_put digest differs from the bytes sent", sent=True)
            return result, CallAnswer(response.status_code, response.content, result)

        call = RunnerCall("file_put", sandbox_id, "PUT", route, dict(params), key, data)
        return await self._call(call, perform)

    async def get_file(self, sandbox_id: str, path: str) -> Fetched:
        route = f"/v1/sandboxes/{sandbox_id}/files"
        key = self._run_key(None)

        async def perform() -> tuple[Fetched, CallAnswer]:
            response = await self.request(
                "GET", route, params={"path": path}, content_header=True, idempotency_key=key
            )
            fetched = _fetched(response)
            # A download's body is the content, never an answer document.
            return fetched, CallAnswer(response.status_code, None, fetched.data)

        call = RunnerCall("file_get", sandbox_id, "GET", route, {"path": path}, key)
        return await self._call(call, perform)

    async def stat(self, sandbox_id: str, path: str) -> dict[str, Any]:
        route = f"/v1/sandboxes/{sandbox_id}/stat"
        key = self._run_key(None)

        async def perform() -> tuple[Any, CallAnswer]:
            response = await self.request("GET", route, params={"path": path}, idempotency_key=key)
            result = _decoded(response)
            return result, CallAnswer(response.status_code, response.content, result)

        call = RunnerCall("stat", sandbox_id, "GET", route, {"path": path}, key)
        return await self._call(call, perform)

    async def put_tar(self, sandbox_id: str, path: str, data: bytes) -> dict[str, Any]:
        """``PUT /v1/sandboxes/{id}/tar``: extract the archive ``data`` (tar, gzip, bzip2 or xz)
        into the directory ``path``. A body is at most 30 MiB through the site
        (``archives.UPLOAD_BODY_MAX_BYTES``): a larger archive is sent as tar parts, in order,
        each its own upload of at most 30 MiB (``put_tar_parts``), and the last part's answer is
        returned. A member that alone cannot fit a part is refused before any request
        (``ChutesRequestError`` ``payload_too_large``)."""
        parts = tar_parts(data)
        if len(parts) > 1 or parts[0] is not data:
            return (await self._put_parts(sandbox_id, path, parts))[-1]
        route = f"/v1/sandboxes/{sandbox_id}/tar"
        key = self._run_key(None)

        async def perform() -> tuple[dict[str, Any], CallAnswer]:
            response = await self.request(
                "PUT", route, content=data, params={"path": path}, idempotency_key=key
            )
            result = _decoded(response)
            archive = result.get("archive") or {}
            if archive.get("sha256") != hashlib.sha256(data).hexdigest():
                raise TransportFailure("tar_put digest differs from the bytes sent", sent=True)
            return result, CallAnswer(response.status_code, response.content, result)

        call = RunnerCall("tar_put", sandbox_id, "PUT", route, {"path": path}, key, data)
        return await self._call(call, perform)

    async def put_tar_parts(self, sandbox_id: str, path: str, data: bytes) -> list[dict[str, Any]]:
        """The archive ``data`` into ``path`` as ``archives.tar_parts`` splits it (one part when
        it fits 30 MiB), each part through ``put_tar`` in order (its own ``PUT /tar``, its own
        answer and, in a hosted run, its own recorded call); every part's answer, in order. The
        refusals of ``tar_parts`` come before any request."""
        return await self._put_parts(sandbox_id, path, tar_parts(data))

    async def _put_parts(
        self, sandbox_id: str, path: str, parts: list[bytes]
    ) -> list[dict[str, Any]]:
        return [await self.put_tar(sandbox_id, path, part) for part in parts]

    async def get_tar(
        self, sandbox_id: str, path: str, *, exclude: list[str] | None = None
    ) -> Fetched:
        """``GET /v1/sandboxes/{id}/tar``: the directory ``path`` as an archive, its bytes checked
        against ``X-Sandbox-Content-Sha256``. A download refused 429 ``too_many_operations`` (the
        sandbox's downloads at their limit) is sent again with the usual backoff for up to
        ``TAR_BUSY_WAIT_SECONDS`` in all, honouring ``Retry-After``, then raised."""
        params: list[tuple[str, str]] = [("path", path)]
        for pattern in exclude or []:
            params.append(("exclude", pattern))
        route = f"/v1/sandboxes/{sandbox_id}/tar"
        key = self._run_key(None)

        async def perform() -> tuple[Fetched, CallAnswer]:
            response = await self.request(
                "GET",
                route,
                params=params,
                content_header=True,
                idempotency_key=key,
                busy_wait=TAR_BUSY_WAIT_SECONDS,
            )
            fetched = _fetched(response)
            return fetched, CallAnswer(response.status_code, None, fetched.data)

        request = {"path": path, "exclude": list(exclude or [])}
        call = RunnerCall("tar_get", sandbox_id, "GET", route, request, key)
        return await self._call(call, perform)

    async def outputs(self, sandbox_id: str, sha256: str) -> bytes:
        response = await self.request(
            "GET", f"/v1/sandboxes/{sandbox_id}/outputs/{sha256}", expect_sha256=sha256
        )
        return response.content

    async def process(self, sandbox_id: str, process_id: str) -> dict[str, Any]:
        """``GET /v1/sandboxes/{id}/processes/{process_id}``: a background process started with
        ``start_process``, from the sandbox's verified records: ``state`` (``running`` or
        ``exited``), ``exit`` (its ``process_exit`` record's data: exit code or signal, and the
        stdout and stderr digests sandboxd captured outside the container), ``records``
        (``start_seq``, ``exit_seq``) and ``outputs_stored`` (both streams readable at
        ``outputs``). A reply without that shape is a delivered unknown (``TransportFailure``)."""
        response = await self.request("GET", f"/v1/sandboxes/{sandbox_id}/processes/{process_id}")
        return _shaped(_decoded(response), process_view_problem, "process view")

    async def poll_process(
        self,
        sandbox_id: str,
        process_id: str,
        *,
        reads: int = PROCESS_VIEW_READS,
        poll_seconds: float = PROCESS_VIEW_POLL_SECONDS,
    ) -> dict[str, Any]:
        """The process view (``process``), read again while the process has exited with its
        streams not stored, up to ``reads`` reads ``poll_seconds`` apart: the last view read.
        The API reads the streams from the TD when it records the exit, on a later read of the
        view (not while all the sandbox's operation slots are busy) and at the sandbox's close,
        so ``reads=1`` still lets it store them, without waiting."""
        view = await self.process(sandbox_id, process_id)
        for _ in range(1, reads):
            if view["state"] != "exited" or view["outputs_stored"]:
                break
            await self._sleep(poll_seconds)
            view = await self.process(sandbox_id, process_id)
        return view

    async def stored_process(
        self,
        sandbox_id: str,
        process_id: str,
        *,
        reads: int = PROCESS_VIEW_READS,
        poll_seconds: float = PROCESS_VIEW_POLL_SECONDS,
    ) -> dict[str, Any] | None:
        """The process view once the process has exited and both its streams are stored, else
        ``None``: still running, or exited with its streams still not stored after ``reads``
        reads ``poll_seconds`` apart (``poll_process``). Each stream's bytes are then
        ``outputs(sandbox_id, exit[<stream>]["sha256"])``; a stream whose ``truncated`` is true
        holds only the first ``bytes`` of the ``total_bytes`` the TD read."""
        view = await self.poll_process(
            sandbox_id, process_id, reads=reads, poll_seconds=poll_seconds
        )
        return view if view["state"] == "exited" and view["outputs_stored"] else None

    # ----------------------------------------------------------------------------- egress

    async def advance(
        self,
        sandbox_id: str,
        to: str,
        *,
        if_revision: int,
        idempotency_key: str,
        from_phase: str | None = None,
    ) -> dict[str, Any]:
        """The advance's egress state; one without the shape the start flag is read from is a
        delivered unknown, like an unusable view. With a recorder, ``from_phase`` (the
        phase the runner advances from, which the TD's accept records) is required; it is not
        sent."""
        if self._recorder is not None and from_phase is None:
            raise ValueError("a recorded egress advance names the phase it leaves (from_phase)")
        path = f"/v1/sandboxes/{sandbox_id}/egress/advance"
        body = {"to": to, "if_revision": if_revision}

        async def perform() -> tuple[dict[str, Any], CallAnswer]:
            response = await self.request("POST", path, json=body, idempotency_key=idempotency_key)
            result = _shaped(_decoded(response), egress_problem, "egress/advance reply")
            return result, CallAnswer(response.status_code, response.content, result)

        request = {"from": from_phase, **body}
        call = RunnerCall("egress_advance", sandbox_id, "POST", path, request, idempotency_key)
        return await self._call(call, perform)

    async def egress(self, sandbox_id: str) -> dict[str, Any]:
        return _decoded(await self.request("GET", f"/v1/sandboxes/{sandbox_id}/egress"))

    async def transcript(self, sandbox_id: str, from_seq: int = 0) -> dict[str, Any]:
        return _decoded(
            await self.request(
                "GET", f"/v1/sandboxes/{sandbox_id}/transcript", params={"from_seq": from_seq}
            )
        )

    async def attestation(self, sandbox_id: str) -> dict[str, Any]:
        return _decoded(await self.request("GET", f"/v1/sandboxes/{sandbox_id}/attestation"))

    # ------------------------------------------------------------- the OpenShell variant

    async def openshell_policy(
        self,
        sandbox_id: str,
        policy: str,
        *,
        if_revision: int,
        idempotency_key: str,
        note: str | None = None,
    ) -> dict[str, Any]:
        """``POST /v1/sandboxes/{id}/openshell/policy``: a live
        network-policy revision of a direct variant sandbox, keyed. The policy is compiled here
        first against the sandbox's own fence by the TD and sandbox-api; this client sends the
        bytes as given. A stale ``if_revision`` or a revision in flight is 409
        ``openshell_revision_conflict`` (``details.current``); a load past the route's 30 s is
        503 ``openshell_unavailable`` (``load_timeout``) while the TD keeps waiting."""
        if not isinstance(if_revision, int) or isinstance(if_revision, bool) or if_revision < 0:
            raise ValueError("if_revision is the current revision, an integer >= 0")
        if note is not None and (not isinstance(note, str) or len(note) > 256):
            raise ValueError("note is at most 256 characters")
        if note is not None and self._carries_secret(note):
            # The note becomes the gateway's annotation, its digest
            # is recorded and its bytes exported, so it must carry no secret: one this client
            # holds (the token, a provider value it sealed) is refused before any request.
            raise ValueError("note carries a secret value; a note is recorded and exported")
        body = {"policy": policy, "if_revision": if_revision, "note": note}
        response = await self.request(
            "POST",
            f"/v1/sandboxes/{sandbox_id}/openshell/policy",
            json=body,
            idempotency_key=idempotency_key,
        )
        return _decoded(response)

    def _carries_secret(self, text: str) -> bool:
        """Whether ``text`` holds a secret this client holds: its bearer, the vms API key in
        ``CHUTES_VMS_API_KEY`` whether or not it is the bearer (as the secret-env guard covers
        it), or a value registered with its credential holder or the process's (``HOLDER``: the
        provider values the OpenShell commands sealed), raw or in a form OS5's owner scan looks
        for (base64 and base64url, padded or not, and percent-encoded), also in the text
        percent-decoded. Values under 8 characters are not matched."""
        secrets = list(HOLDER.registered_secrets())
        if self._holder is not None and self._holder is not HOLDER:
            secrets += self._holder.registered_secrets()
        with contextlib.suppress(Exception):
            secrets.append(self.bearer())
        key = (os.environ if self._environ is None else self._environ).get(KEY_ENV)
        if key:
            secrets.append(key)
        texts = {text, urllib.parse.unquote(text), urllib.parse.unquote_plus(text)}
        return any(
            form in candidate
            for value in secrets
            if isinstance(value, str) and len(value) >= 8
            for form in secret_forms(value)
            for candidate in texts
        )

    async def openshell_credentials(self, sandbox_id: str, envelope: bytes) -> dict[str, Any]:
        """``PUT /v1/sandboxes/{id}/openshell/credentials`` with one canonical
        ``chutes.sandbox-credential-release.v1`` envelope (at most 96 KiB). The TD answers an
        envelope it has already opened from its stored outcome, so a request whose outcome is
        unknown (a lost reply, an edge 502 or 504) is sent again with the same bytes. A 403 the
        site's web firewall gives is ``edge_blocked`` and is not sent again."""
        if not isinstance(envelope, bytes) or not 0 < len(envelope) <= OPENSHELL_ENVELOPE_MAX:
            raise ValueError(f"an envelope is 1 to {OPENSHELL_ENVELOPE_MAX} bytes")
        path = f"/v1/sandboxes/{sandbox_id}/openshell/credentials"
        attempt = 0
        while True:
            attempt += 1
            try:
                response = await self._http.request(
                    "PUT",
                    path,
                    content=envelope,
                    headers={**self._headers(None), "Content-Type": "application/json"},
                )
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
                if attempt >= self.max_attempts:
                    raise TransportFailure("connect failed", sent=False) from None
                await self._backoff(attempt, None)
                continue
            except httpx.HTTPError as exc:
                if attempt >= self.max_attempts:
                    raise TransportFailure(f"reply lost: {type(exc).__name__}", sent=True) from None
                await self._backoff(attempt, None)
                continue
            if response.status_code in (502, 504) and attempt < self.max_attempts:
                await self._backoff(attempt, response.headers.get("Retry-After"))
                continue
            if response.status_code >= 400:
                error, readable = _envelope(response)
                # A web-firewall block is ``edge_blocked`` here too (module docstring, "Edge
                # blocks"), and like every 403 it is not sent again.
                blocked = None if readable else _edge_blocked(response, error)
                raise blocked if blocked is not None else error
            return _decoded(response)

    async def openshell_view(self, sandbox_id: str) -> dict[str, Any]:
        """``GET /v1/sandboxes/{id}/openshell``: the version, binaries, revisions, provider names
        (and whether each is sealed), the decision summary and the audit endpoints, from verified
        records only."""
        return _decoded(await self.request("GET", f"/v1/sandboxes/{sandbox_id}/openshell"))

    async def session_tee_problem(
        self, sandbox_id: str, requested: str, view: Mapping[str, Any]
    ) -> str | None:
        """Where the attestation state is read: why the verified sandbox's TEE is
        not the one asked for, else ``None``. Its view's ``tee_type`` must be ``requested`` when
        that names a TEE, and the TEE its signed session names (the attestation view's
        ``session.document.tee_type``) must be the view's. With ``any`` and a view that names no
        TEE (a stack before TEE choice, or a sandbox bound before it) nothing is compared and
        nothing is read. A failed read raises ``ApiError`` or ``TransportFailure``."""
        bound = view.get("tee_type")
        if requested != ANY_TEE and bound != requested:
            return f"the create asked for {requested}, and the sandbox view names {bound or 'none'}"
        if bound is None:
            return None
        signed = signed_tee(await self.attestation(sandbox_id))
        if signed != bound:
            return f"the sandbox view names {bound}, and its signed session {signed or 'none'}"
        return None

    async def session_problem(
        self,
        sandbox_id: str,
        requested_tee: str,
        view: Mapping[str, Any],
        boundary: Boundary = ISOLATED_BOUNDARY,
    ) -> tuple[str, str] | None:
        """``session_tee_problem`` and the boundary check in one read: ``(code, why)`` when the
        verified sandbox is not in the TEE (``tee_mismatch``) or the boundary
        (``boundary_mismatch``, ``view_boundary_problem``) asked for, else ``None``. The
        attestation view is read once, when the view names a TEE or the boundary is shared, and
        otherwise not at all; a shared sandbox whose attestation view carries no signed session
        is a mismatch. A failed read raises ``ApiError`` or ``TransportFailure``."""
        bound = view.get("tee_type")
        if requested_tee != ANY_TEE and bound != requested_tee:
            return (
                TEE_MISMATCH,
                f"the create asked for {requested_tee}, and the sandbox view names "
                f"{bound or 'none'}",
            )
        if (problem := view_boundary_problem(view, None, boundary)) is not None:
            return BOUNDARY_MISMATCH, problem
        if bound is None and not boundary.shared:
            return None
        attestation = await self.attestation(sandbox_id)
        if bound is not None and (signed := signed_tee(attestation)) != bound:
            return (
                TEE_MISMATCH,
                f"the sandbox view names {bound}, and its signed session {signed or 'none'}",
            )
        document = signed_session(attestation)
        if document is None and boundary.shared:
            return BOUNDARY_MISMATCH, "the attestation view carries no signed session"
        problem = view_boundary_problem(view, document, boundary)
        return None if problem is None else (BOUNDARY_MISMATCH, problem)

    # ---------------------------------------------------------------------------- trust domains

    async def create_trust_domain(
        self,
        name: str,
        *,
        tee: str | None = None,
        max_members: int | None = None,
        max_per_vm: int | None = None,
        idle_release_seconds: int | None = None,
        lifetime_seconds: int | None = None,
        warm: Mapping[str, Any] | None = None,
        container_runtime: str | None = None,
    ) -> dict[str, Any]:
        """``POST /v1/trust-domains``: a direct trust domain of your account,
        its ``TrustDomainView``. Only the parameters given are sent (the API's defaults otherwise),
        and ``tee`` ``any`` is sent as none. The API answers the same name with equal parameters
        with the open domain and other ones with 409 ``trust_domain_exists``, so a reply whose
        outcome is unknown is sent again. The route is in the API's create rate class: a create
        refused at the request rate limit (``rate_limited``, before the route runs) is sent again
        after its ``Retry-After`` for up to this client's ``capacity_wait_seconds``, as a sandbox
        create is. A name that is not a domain name is refused before any request
        (``ValueError``); a reply without the view's shape is a delivered unknown
        (``TransportFailure``).

        ``container_runtime`` (client 0.5.0): ``runc`` (the API's default)
        or ``gvisor``, fixed for the domain's life; every container in the domain's VMs runs under
        it. A stack that offers no gVisor for the domain's TEE answers 400 ``runtime_not_offered``.
        A view naming another runtime than the one asked for (none: runc) is ``boundary_mismatch``
        as a ``ChutesScoredFailure``, never retried: a container-runtime mismatch is a trust
        failure (``errors.RuntimeMismatch``), as for a sandbox's view or signed session."""
        body: dict[str, Any] = {"name": trust_domain_name(name, source="name")}
        if tee is not None and tee_choice(tee) != ANY_TEE:
            body["tee"] = tee
        if container_runtime is not None:
            body["container_runtime"] = runtime_choice(container_runtime)
        for field, value in (
            ("max_members", max_members),
            ("max_per_vm", max_per_vm),
            ("idle_release_seconds", idle_release_seconds),
            ("lifetime_seconds", lifetime_seconds),
            ("warm", None if warm is None else dict(warm)),
        ):
            if value is not None:
                body[field] = value
        now = self._clock or asyncio.get_running_loop().time
        deadline = now() + self.capacity_wait_seconds
        while True:
            try:
                response = await self._sent_again_if_unknown(
                    "POST", "/v1/trust-domains", json_body=body
                )
                break
            except ApiError as exc:
                # Idempotent by name, so it is sent again whatever an earlier attempt did.
                wait = _rate_limit_wait(exc, deadline - now())
                if wait is None:
                    raise
                LOG.debug("POST /v1/trust-domains refused (%s); sent again", exc.error_code)
                await self._sleep(wait)
        view = _shaped(
            _decoded(response), lambda view: trust_domain_view_problem(view, name), "domain view"
        )
        asked = RUNC if container_runtime is None else container_runtime
        if view_container_runtime(view) != asked:
            raise runtime_mismatch(
                RuntimeMismatch(
                    f"trust domain {name} was asked for with container runtime {asked}, and its "
                    f"view names {view_container_runtime(view)}"
                )
            )
        return view

    async def trust_domain(self, name: str) -> dict[str, Any]:
        """``GET /v1/trust-domains/{name}``: the domain's ``TrustDomainView`` (404
        ``trust_domain_not_found`` for a name your account holds no domain of)."""
        path = f"/v1/trust-domains/{trust_domain_name(name, source='name')}"
        response = await self.request("GET", path)
        return _shaped(
            _decoded(response), lambda view: trust_domain_view_problem(view, name), "domain view"
        )

    async def join_trust_domain(
        self,
        name: str,
        *,
        tee: str | None = None,
        sandbox_lifetime_seconds: int | None = None,
        replace: bool = False,
        closed: str | None = None,
        short: str | None = None,
        **params: Any,
    ) -> dict:
        """The domain the adapters' creates join ("create or join"): your
        account's open domain of that name, else a new one with ``tee`` and ``params``
        (``create_trust_domain``'s). One that another caller opened in between with other
        parameters (409 ``trust_domain_exists``) is read again and joined.

        A domain that takes no more sandboxes counts as none, and a new domain (a new uuid and
        id, so no VM carries over) is created under its name, which the API frees once the
        domain is closing, closed or expired: a name the read answers 404
        ``trust_domain_not_found`` or 409 ``trust_domain_closed`` for, a view that is not
        ``open`` or whose ``expires_at`` has passed, and the domain of id ``closed`` (one a create
        was just refused in with ``trust_domain_closed``, whatever its view says).

        With ``sandbox_lifetime_seconds``, a domain whose remaining life does not cover it plus
        ``DOMAIN_MARGIN_SECONDS`` (by this host's clock), and the domain of id ``short`` (one a
        create was just refused in with ``lifetime_exceeds_domain``), cannot take the sandbox.
        With ``replace`` (a domain the caller derives, and so may close) it is closed, its live
        sandboxes running on, and replaced; otherwise that is ``boundary_refused``
        ``lifetime_exceeds_domain``. A
        domain created here is returned as the API made it. The replacements of one event loop
        happen one at a time per name; those of other event loops and processes are not
        serialized, so a create sent after one of them may land in its new domain
        (``landed_in_replacement``).

        With ``container_runtime`` among ``params`` (client 0.5.0), a domain of another runtime
        is refused as the API refuses a create of it (``trust_domain_exists``, ``details.field``
        ``container_runtime``): a join never puts a sandbox under another runtime than the one
        asked for."""
        view = await self._join_trust_domain(
            name,
            tee=tee,
            sandbox_lifetime_seconds=sandbox_lifetime_seconds,
            replace=replace,
            closed=closed,
            short=short,
            params=params,
        )
        asked = params.get("container_runtime")
        if asked is not None and view_container_runtime(view) != asked:
            raise ChutesRequestError(
                "trust_domain_exists",
                f"trust domain {name} is open with container runtime "
                f"{view_container_runtime(view)}, not {asked}; use another domain",
                details={"field": "container_runtime"},
            )
        return view

    async def _join_trust_domain(
        self,
        name: str,
        *,
        tee: str | None,
        sandbox_lifetime_seconds: int | None,
        replace: bool,
        closed: str | None,
        short: str | None,
        params: dict[str, Any],
    ) -> dict:
        view = await self._open_domain(name, closed)
        if view is None:
            return await self._new_domain(name, tee, params)
        if not self._domain_short(view, sandbox_lifetime_seconds, short):
            return view
        if not replace:
            raise boundary_refused(
                LIFETIME_EXCEEDS_DOMAIN,
                f"trust domain {name} expires at {view['expires_at']}, before a sandbox of "
                f"{sandbox_lifetime_seconds} s would end; use another domain",
                field="lifetime_seconds",
            )
        async with _join_lock(self.base_url, name):
            # Read again under the lock: another join may have replaced it meanwhile.
            view = await self._open_domain(name, closed)
            if view is not None and not self._domain_short(view, sandbox_lifetime_seconds, short):
                return view
            if view is not None:
                await self.close_trust_domain(name)
            return await self._new_domain(name, tee, params)

    async def _new_domain(self, name: str, tee: str | None, params: dict[str, Any]) -> dict:
        """A new domain of that name, or the one another caller opened in between with other
        parameters (409 ``trust_domain_exists``), read again."""
        try:
            return await self.create_trust_domain(name, tee=tee, **params)
        except ApiError as exc:
            if exc.error_code != "trust_domain_exists":
                raise
        return await self.trust_domain(name)

    async def _open_domain(self, name: str, closed: str | None) -> dict[str, Any] | None:
        """The account's domain of that name while it takes sandboxes, else ``None``."""
        try:
            view = await self.trust_domain(name)
        except ApiError as exc:
            if exc.error_code in ("trust_domain_not_found", TRUST_DOMAIN_CLOSED):
                return None
            raise
        if view["state"] != "open" or view["id"] == closed or domain_remaining_seconds(view) <= 0:
            return None
        return view

    @staticmethod
    def _domain_short(view: Mapping[str, Any], lifetime: int | None, short: str | None) -> bool:
        if view["id"] == short:
            return True
        if lifetime is None:
            return False
        return domain_remaining_seconds(view) < lifetime + DOMAIN_MARGIN_SECONDS

    async def close_trust_domain(self, name: str) -> dict[str, Any] | None:
        """``DELETE /v1/trust-domains/{name}``: the domain moves to ``closing`` (no new creates;
        its live sandboxes run to their lifetime, its members are released when empty, then it is
        ``closed``). Its answer (a domain already closing or closed is answered as it is), or
        ``None`` when your account holds none of that name. A reply whose outcome is unknown is
        sent again."""
        path = f"/v1/trust-domains/{trust_domain_name(name, source='name')}"
        try:
            response = await self._sent_again_if_unknown("DELETE", path)
        except ApiError as exc:
            if exc.error_code in (TRUST_DOMAIN_CLOSED, "trust_domain_not_found"):
                return None
            raise
        return _decoded(response) if response.content else None

    # ------------------------------------------------------------------------ hosted runs

    async def start_run(
        self,
        body: dict[str, Any],
        *,
        idempotency_key: str,
        tee: str | None = None,
        agent_timeout_seconds: int | None = None,
        card_mode: bool = False,
        agent_mode: str | None = None,
    ) -> dict[str, Any]:
        """``POST /v1/runs`` under ``idempotency_key``, which a lost reply is sent again under:
        the run's view. ``tee``, when given, replaces the body's own: ``tdx``
        or ``sev-snp`` runs every trial in that TEE, and ``any`` (the API's default, sent as no
        ``tee``) in the TEE of the first runner ready in the stack's order. The run spec signs
        the TEE asked for and the TEE bound (``tee_requested``, ``tee_type`` in the view), and
        the offline check holds every TD of the run to them.

        ``agent_timeout_seconds`` (60 to 14,400) and ``card_mode``, when given, set the body's
        own (a Harbor model run's): the run's agent timeout replaces every task's own, and a
        card_mode run's model calls each take the stack's longer per-call deadline; the spec
        signs them in ``limits``. ``agent_mode`` (``AGENT_MODES``), when given, sets the body's
        own: installed-CLI root mode, which the spec signs as ``agent_mode``. Without them the
        body is sent as it is."""
        body = with_run_limits(
            body,
            agent_timeout_seconds=agent_timeout_seconds,
            card_mode=card_mode,
            agent_mode=agent_mode,
        )
        if tee is not None:
            body = {name: value for name, value in body.items() if name != "tee"}
            if tee_choice(tee) != ANY_TEE:
                body["tee"] = tee
        response = await self.request(
            "POST", "/v1/runs", json=body, idempotency_key=idempotency_key
        )
        return _decoded(response)

    # ------------------------------------------------------------- batches (0.5.0)
    # A whole benchmark, or any selection larger than one run, as a queue of hosted runs
    # (``chutes_sandboxes.batch``; docs/INTEGRATE.md section 16).

    async def estimate_batch(
        self,
        body: dict[str, Any],
        *,
        agent_timeout_seconds: int | None = None,
        card_mode: bool = False,
        agent_mode: str | None = None,
    ) -> dict[str, Any]:
        from chutes_sandboxes import batch

        return await batch.estimate_batch(
            self,
            body,
            agent_timeout_seconds=agent_timeout_seconds,
            card_mode=card_mode,
            agent_mode=agent_mode,
        )

    async def create_batch(
        self,
        body: dict[str, Any],
        *,
        idempotency_key: str,
        confirm: str | None = None,
        agent_timeout_seconds: int | None = None,
        card_mode: bool = False,
        agent_mode: str | None = None,
    ) -> dict[str, Any]:
        from chutes_sandboxes import batch

        return await batch.create_batch(
            self,
            body,
            idempotency_key=idempotency_key,
            confirm=confirm,
            agent_timeout_seconds=agent_timeout_seconds,
            card_mode=card_mode,
            agent_mode=agent_mode,
        )

    async def batch_status(self, batch_id: str) -> dict[str, Any]:
        from chutes_sandboxes import batch

        return await batch.batch_status(self, batch_id)

    async def stop_batch(self, batch_id: str, *, mode: str = "drain") -> dict[str, Any]:
        from chutes_sandboxes import batch

        return await batch.stop_batch(self, batch_id, mode=mode)

    async def batch_manifest(self, batch_id: str) -> dict[str, Any]:
        from chutes_sandboxes import batch

        return await batch.batch_manifest(self, batch_id)

    # ------------------------------------------------------------------- runner (SL-04)

    async def runner_heartbeat(self, body: dict[str, Any]) -> dict[str, Any]:
        return _decoded(await self.request("POST", "/internal/v1/runner/heartbeat", json=body))

    async def runner_claim(self, wait_seconds: int = 25) -> dict[str, Any] | None:
        response = await self.request(
            "POST",
            "/internal/v1/runner/claim",
            json={"wait_seconds": wait_seconds},
            idempotency_key=None,
        )
        if response.status_code == 204 or not response.content:
            return None
        return _decoded(response)

    # The three runner routes carry no Idempotency-Key: the API ignores it there, so a lost
    # reply is never resent; the caller decides what an unknown outcome means.

    async def runner_put_trial(self, run_id: str, trial_id: str, body: dict[str, Any]) -> dict:
        response = await self.request(
            "PUT", f"/internal/v1/runs/{run_id}/trials/{trial_id}", json=body
        )
        return _decoded(response) if response.content else {}

    async def runner_post_result(self, run_id: str, trial_id: str, result: dict) -> dict:
        """The API waits up to 120 s for the trial's closes before it answers (SL-04), so this
        POST waits ``RESULT_POST_TIMEOUT_SECONDS``."""
        return _decoded(
            await self.request(
                "POST",
                f"/internal/v1/runs/{run_id}/trials/{trial_id}/result",
                json=result,
                timeout=RESULT_POST_TIMEOUT_SECONDS,
            )
        )

    async def runner_finish(self, run_id: str, state: str, reason: str | None) -> dict:
        response = await self.request(
            "POST", f"/internal/v1/runs/{run_id}/finish", json={"state": state, "reason": reason}
        )
        return _decoded(response) if response.content else {}


def _check_mode(mode: Any) -> None:
    """A file mode is ``None`` or an integer 0-4095; anything else is refused before a request."""
    if mode is None:
        return
    if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o7777:
        raise ValueError("mode must be an integer 0-4095, for example 0o755")


def _checked_wait(seconds: float) -> float:
    return parse_capacity_wait(seconds, source="capacity_wait_seconds")


def _envelope(response: httpx.Response) -> tuple[ApiError, bool]:
    """An error reply's SL-02 envelope, and whether its body could be read. A body that cannot
    be decoded or processed (a bad encoding, invalid JSON, nesting deeper than the decoder
    allows: ``RecursionError`` and decoder errors alike) gives a generic ``http_<status>``
    error and ``False``. Either way the error keeps the
    body's exact bytes for the recorder hook."""
    raw: bytes | None
    try:
        raw = response.content
    except Exception:  # noqa: BLE001 - a body that was never read
        raw = None
    try:
        body = response.json()
        if not isinstance(body, dict):
            body = {}
        error = ApiError(
            response.status_code,
            str(body.get("error_code") or f"http_{response.status_code}"),
            str(body.get("message") or "")[:512],
            retryable=bool(body.get("retryable")),
            request_id=body.get("request_id"),
            details=body.get("details") if isinstance(body.get("details"), dict) else None,
        )
    except Exception:  # noqa: BLE001 - whatever decoding or reading the body raises
        error = ApiError(response.status_code, f"http_{response.status_code}")
        error.body = raw
        return error, False
    error.body = raw
    return error, True


def _edge_blocked(response: httpx.Response, error: ApiError) -> ApiError | None:
    """The ``edge_blocked`` error (module docstring, "Edge blocks") for an undecodable 403 reply
    carrying a ``cf-ray`` header, else None. The ray id is kept as sent (at most 64 letters,
    digits and hyphens; another value is named ``unknown``)."""
    raw = response.headers.get("cf-ray")
    if response.status_code != 403 or raw is None:
        return None
    ray = raw.strip()
    ray = ray if _RAY.fullmatch(ray) else "unknown"
    blocked = ApiError(
        403,
        EDGE_BLOCKED,
        f"the site's web firewall (Cloudflare) refused the request (ray {ray}); it was not sent "
        "again",
        retryable=False,
        details={"cf_ray": ray},
    )
    blocked.body = error.body
    blocked.retry_after = error.retry_after
    return blocked


def _transcript_unavailable(exc: ApiError) -> ApiError:
    """What the loop receives for a malformed error envelope: SL-02
    ``transcript_unavailable`` (502), never the API's code, details or message; the outcome is
    unknown."""
    error = ApiError(502, TRANSCRIPT_UNAVAILABLE, "malformed error envelope")
    error.after_unknown = True
    error.body = exc.body
    return error


def _decoded(response: httpx.Response) -> Any:
    """A success reply's JSON body. One that cannot be decoded arrived after sending, so the
    request's outcome is unknown: ``TransportFailure`` with ``sent``, never a raw
    decoder error."""
    try:
        return response.json()
    except Exception as exc:  # noqa: BLE001 - RecursionError and decoder errors alike
        raise TransportFailure(f"reply undecodable: {type(exc).__name__}", sent=True) from None


def _shaped(data: Any, problem_of: Callable[[Any], str | None], what: str) -> dict[str, Any]:
    """``data`` when it has the shape ``problem_of`` checks. A decoded reply without it arrived
    after sending, so it is a delivered unknown: ``TransportFailure`` with ``sent``, never a raw
    ``AttributeError`` or ``TypeError`` in its reader."""
    problem = problem_of(data)
    if problem is not None:
        LOG.debug("%s unusable: %s", what, problem)
        raise TransportFailure(f"{what} unusable: {problem}", sent=True)
    return data


def _fetched(response: httpx.Response) -> Fetched:
    seq = response.headers.get("X-Sandbox-Record-Seq")
    return Fetched(
        data=response.content,
        sha256=hashlib.sha256(response.content).hexdigest(),
        seq=int(seq) if seq is not None and seq.isdigit() else None,
    )


# Tests install a fake transport here (the fake API); production uses httpx's default.
_TRANSPORT_FACTORY: Callable[[], httpx.AsyncBaseTransport | None] | None = None


def default_transport() -> httpx.AsyncBaseTransport | None:
    return _TRANSPORT_FACTORY() if _TRANSPORT_FACTORY is not None else None


def set_transport_factory(
    factory: Callable[[], httpx.AsyncBaseTransport | None] | None,
) -> None:
    global _TRANSPORT_FACTORY
    _TRANSPORT_FACTORY = factory
