"""The local E2EE gateway: ``python -m chutes_sandboxes.e2ee serve`` (the client fetches
everything it checks itself).

A loopback, OpenAI-compatible chat-completions endpoint for one Chutes TEE model. An agent on
your machine (Harbor's Terminus-2, any OpenAI or LiteLLM client) sends it plaintext; the gateway
encrypts each call end to end to a Chutes TEE instance whose attestation it checked itself, with
your Chutes key, and hands back the decrypted reply. It makes the hosted runner's checks and
writes the runner's records, in this process:

**Prepare** (once, before the first call; every call recorded, every body stored):

1. ``models``: ``GET https://llm.chutes.ai/v1/models`` (no key): the model's ``chute_id``,
   ``confidential_compute`` flag and context length. A model that is not a Chutes TEE model
   (``listing.attestation_required``) is refused: the gateway serves TEE models only.
2. ``measurements``: ``GET https://api.chutes.ai/servers/tee/measurements`` (no key): Chutes'
   published TEE measurement list as fetched now (the live list, recorded
   per run), then the ``run_limits`` record naming it.
3. ``evidence``: ``GET https://api.chutes.ai/chutes/{chute_id}/evidence?nonce=<64 hex>`` (no key):
   every instance's evidence in one call, under one random nonce (local runs draw it at random).
4. ``e2e_instances``: ``GET https://api.chutes.ai/e2e/instances/{chute_id}`` (your key): the
   E2E-capable instances, their ML-KEM-768 keys and single-use invocation nonces.
5. For each listed instance with an entry in step 3's answer, at most ``max_instances`` (an
   instance named nowhere there gets its own keyed evidence call): ``collateral`` (Intel's DCAP
   collateral for its quote, through chutes-attest's collateral seam) and ``gpu_verdict``
   (``POST https://nras.attestation.nvidia.com/v4/attest/gpu``, no key: NVIDIA's verdict on its
   GPUs under the GPU nonce: REPORTDATA[0:32], or n for VM image 1.6.0's bound evidence).
6. ``gpu_keys``: NVIDIA's key set, once, after the answers it verifies.
7. I1-I7 per instance (``checks.verify_instance``: Intel DCAP to the pinned root, the key bound to
   the nonce, the attestation key's signature, a row of the recorded list, and NVIDIA's answer
   appraised in this process under the rule for the GPUs' architecture: ``ppcie-per-gpu`` for
   Hopper, ``nvle`` for Blackwell, any other refused), recorded as the evidence
   call's outcome. At least one instance must pass; otherwise the gateway does not serve
   (``model_attestation_failed`` when every check decided a refusal, else
   ``model_attestation_unavailable``): fail closed, never plaintext.

**Each call** (``POST <base>/chat/completions``): the request names the gateway's model and
carries no part of your key; its exact bytes are stored (a ``stream: true`` request is sent with
``stream`` false and no ``stream_options``, and its reply comes back as one synthesized SSE
stream); a nonce of an admitted instance is taken (the listing is fetched again, recorded, when
its nonces ran out or expired, and an instance it names for the first time is checked as above,
over its own keyed evidence call, before any byte is encrypted to its key); the accept names the
instance, the evidence call that admitted it and the blob's digest; ``POST /e2e/invoke`` goes with
your key; the reply is decrypted and must be a ``chat.completion`` naming the model (I8). Retries
follow these rules: 403 fetches the listing again, 404 and 410 drop the instance, 502 goes to
another instance, 429, 503 and 504 wait (``Retry-After``) within the call's deadline, and 400, an
answer that does not decrypt (AEAD) or a reply naming another model latch the trial: that trial's
later calls are refused. Each invoke waits up to the call's own bound (``CHAT_TIMEOUT``, within
the call's deadline) for its reply; only the connect is bounded by ``--timeout``, which bounds the
attestation calls (client 0.5.2: before it, every invoke was cut at that 30 s and resent). A call
is never sent again once its request was sent: a reply that does not come within the bound, or a
connection that ends before a reply, is an instance failure named in the 502 (``instance
failure: ...``); only a request that could not be sent (the connect failed, or a write of it did)
is sent again, after the backoff, within the deadline. The agent gets a 502 with an OpenAI-shaped
``error`` (its ``type`` ``model_attestation_failed``, ``model_attestation_unavailable`` or
``model_provider_error``), never a plaintext call.

**The record** (``<record dir>/chutes-model-attestation.jsonl`` and ``bodies/<sha256>``): one
canonical JSON line per record, ``{schema, seq, prev_sha256, wall_time, op, stage, data}``, each
naming the sha256 of the line before it. ``gateway_open`` names the gateway; every other record's
``data`` is exactly the hosted runner's (the shared module's ``validate_runner_record`` accepts
it): ``model_call`` accepts and outcomes with their ``e2ee`` fields and ``run_limits`` with
``model_attestation``. Local meanings: ``trial_id`` is the trial named in the request's path
(``gateway`` for the bare path) and ``attempt`` is 1 (the gateway cannot tell a harness's retries
apart); ``reserved`` is zero (there is no run budget); ``tls_peer_spki_sha256`` is not recorded;
the collateral is chutes-attest's fetch (dcap-qvl's own requests to the source), recorded as one
``collateral`` call per quote whose ``url`` names the source, whose request names the quote and
whose response is the collateral document (``http_status`` 200: the fetch returned one); the
hosted runner records each Intel PCS request instead. The bodies hold every answer
and the plaintext requests and replies (on your machine); never the request as encrypted (it
carries the response key), a secret key, a shared secret, or your key: a body that carries the
key is not stored (``withheld: secret_in_body``), and a request that carries it is refused before
it is sent. It is labelled "verified by your client": the evidence re-verifies offline from the
bodies, and which instance answered each call is this process's own account.

**The endpoint** listens on loopback only, under a random path token:
``http://127.0.0.1:<port>/g/<token>/v1`` (calls recorded for trial ``gateway``) and
``http://127.0.0.1:<port>/g/<token>/t/<trial>/v1`` (calls recorded for ``<trial>``). Anything
else answers 404. ``GET <base>/models`` lists the model with a ``chutes_e2ee`` member (the record
path, the admitted instances and the trial) that the Harbor adapter reads.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from chutes_sandboxes.canonical import canonical_bytes
from chutes_sandboxes.client import default_transport
from chutes_sandboxes.e2ee import E2EEError, load_json, nras
from chutes_sandboxes.e2ee.checks import (
    INSTANCE_CHECKS,
    InstanceVerdict,
    check_response,
    gpu_nonce,
    verify_instance,
)
from chutes_sandboxes.e2ee.chute_evidence import (
    CHUTE_EVIDENCE_PATH,
    MAX_CHUTE_EVIDENCE_BYTES,
    ChuteEvidence,
    parse_chute_evidence,
)
from chutes_sandboxes.e2ee.evidence import Evidence, parse_evidence
from chutes_sandboxes.e2ee.listing import (
    MAX_LISTING_BYTES,
    MAX_MODEL_LIST_BYTES,
    ListedInstance,
    Listing,
    ModelEntry,
    attestation_required,
    model_entry,
    parse_listing,
)
from chutes_sandboxes.e2ee.measurements import (
    MAX_MEASUREMENTS_BYTES,
    MEASUREMENTS_PATH,
    MeasurementList,
    parse_measurements,
)
from chutes_sandboxes.models_e2ee import ApiKey, Deps, Line, status_meaning

LOG = logging.getLogger("chutes_sandboxes.e2ee_gateway")

DEFAULT_API_BASE = "https://llm.chutes.ai/v1"
DEFAULT_E2E_BASE = "https://api.chutes.ai"
DEFAULT_COLLATERAL_SOURCE = "intel-pcs"
# The hosted runner checks up to 2 instances at prepare.
DEFAULT_MAX_INSTANCES = 2
DEFAULT_TIMEOUT = 30.0
# A logical call's deadline, the hosted gate's (540 s), and its wire attempts.
CALL_DEADLINE = 540.0
MAX_WIRE_ATTEMPTS = 8
EVIDENCE_TIMEOUT = 60.0
# An invoke's own bound (client 0.5.2): its read and write wait, within the call's deadline; its
# connect is bounded by the attestation timeout (``GatewayOptions.timeout``).
CHAT_TIMEOUT = 560.0
GPU_TIMEOUT = 120.0
COLLATERAL_TIMEOUT = 60.0
# A request that could not be sent (the hosted gate's rule): the connect
# failed or timed out, no pooled connection was had, or a write of the request failed (raised as
# such, or httpcore's ``send_request_*`` trace event ``failed``), and no response head was read.
# It was never wholly sent, so sending it again never duplicates a delivered call. Anything else
# after the send (a read timeout, a connection ended before a reply) may have been delivered.
_NOT_SENT_ERRORS = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.WriteError,
    httpx.WriteTimeout,
)
_SEND_FAILED = ("send_request_headers.failed", "send_request_body.failed")
NOT_ANSWERED = "Server disconnected without sending a response"
CONNECTION_ENDED = "the connection ended before a reply"
INSTANCE_FAILURE = "instance failure"
NONCE_MARGIN = 10.0
MAX_BACKOFF = 30.0
E2E_PATH = "/v1/chat/completions"
MAX_REQUEST_BYTES = 16 * 1024 * 1024
MAX_REPLY_BYTES = 16 * 1024 * 1024
MAX_HEAD_BYTES = 64 * 1024
READ_TIMEOUT = 60.0

RECORD_FILE = "chutes-model-attestation.jsonl"
BODIES_DIR = "bodies"
RECORD_SCHEMA = "chutes.sandbox-local-model-attestation.v1"
GATEWAY_SCHEMA = "chutes.sandbox-e2ee-gateway.v1"
GATEWAY_TOOL = "python -m chutes_sandboxes.e2ee serve"
LABEL = "E2EE · attested TEE instance (verified by your client)"
ZERO = "0" * 64
BARE_TRIAL = "gateway"
# A trial named in the path, as the record's ``trial_id`` takes it (the shared module's ``_ID``).
TRIAL_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
PATH = re.compile(
    r"/g/(?P<token>[A-Za-z0-9_-]{16,64})(?:/t/(?P<trial>[^/]{1,128}))?/v1/"
    r"(?P<route>chat/completions|models)"
)
# Where chutes-attest's collateral seam fetches from (the record's ``url`` of a collateral call).
COLLATERAL_URLS = {
    "intel-pcs": "https://api.trustedservices.intel.com/tdx/certification/v4",
    "phala-pccs": "https://pccs.phala.network",
}
# Outcome codes a chat outcome carries (the shared module's ``error_code`` form).
AEAD_FAILED = "aead_failed"
RESPONSE_UNATTESTED = "response_model_mismatch"
PROVIDER_ERROR = "model_provider_error"
# The error ``type`` the agent receives.
ATTESTATION_FAILED = "model_attestation_failed"
ATTESTATION_UNAVAILABLE = "model_attestation_unavailable"
REASONS = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    411: "Length Required",
    413: "Payload Too Large",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    502: "Bad Gateway",
}


class GatewayConfigError(Exception):
    """A usage or configuration error (the CLI's exit 2). Never carries the key."""


class GatewayRefused(Exception):
    """Prepare did not admit an instance, or the model is not a Chutes TEE model: the gateway
    does not serve. ``code``: ``model_not_tee``, ``model_attestation_failed`` or
    ``model_attestation_unavailable``."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def trial_segment(trial: str) -> str:
    """The path segment and record ``trial_id`` of a trial name: the name itself when it has the
    record's id form, else ``h-`` and 24 hex characters of its sha256."""
    if TRIAL_SEGMENT.fullmatch(trial) and trial != BARE_TRIAL:
        return trial
    return "h-" + hashlib.sha256(trial.encode("utf-8")).hexdigest()[:24]


def check_loopback(host: str) -> str:
    """``host`` if it names a loopback address (``localhost``, 127.0.0.0/8, ``::1``); the gateway
    never listens anywhere else."""
    if host == "localhost":
        return host
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise GatewayConfigError(f"--host must be a loopback address, not {host[:100]!r}") from None
    if not address.is_loopback:
        raise GatewayConfigError(f"--host must be a loopback address, not {host!r}")
    return host


def _iso(at: dt.datetime) -> str:
    return at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------------- the record


class Record:
    """The gateway's record (module docstring): the JSON lines file and the bodies directory."""

    def __init__(self, directory: Path, key: ApiKey, now: Callable[[], dt.datetime]) -> None:
        directory = Path(directory)
        if directory.exists():
            if not directory.is_dir():
                raise GatewayConfigError("the record directory exists and is not a directory")
            if any(directory.iterdir()):
                raise GatewayConfigError("the record directory is not empty")
        else:
            directory.mkdir(parents=True)
        (directory / BODIES_DIR).mkdir()
        self.directory = directory
        self.path = directory / RECORD_FILE
        self.path.touch()
        self._key = key
        self._now = now
        self.seq = 0
        self.head = ZERO
        self._calls = 0
        self._logical = 0

    def call_id(self) -> str:
        self._calls += 1
        return f"call-{self._calls:05d}"

    def logical_id(self, prefix: str) -> str:
        self._logical += 1
        return f"{prefix}-{self._logical:05d}"

    def store(self, data: bytes) -> bool:
        """Keep ``data`` as ``bodies/<sha256>``; False (nothing written) when it carries the key."""
        if self._key.appears_in(data):
            return False
        target = self.directory / BODIES_DIR / _sha(data)
        if not target.exists():
            partial = target.with_name(target.name + ".partial")
            partial.write_bytes(data)
            os.replace(partial, target)
        return True

    def append(self, op: str, stage: str, data: Mapping[str, Any]) -> dict[str, Any]:
        line = {
            "schema": RECORD_SCHEMA,
            "seq": self.seq,
            "prev_sha256": self.head,
            "wall_time": _iso(self._now()),
            "op": op,
            "stage": stage,
            "data": dict(data),
        }
        raw = canonical_bytes(line)
        if self._key.appears_in(raw):  # pragma: no cover - nothing recorded carries it
            raise RuntimeError("a record would carry the key; it was not written")
        with open(self.path, "ab") as handle:
            handle.write(raw + b"\n")
        self.head = _sha(raw)
        self.seq += 1
        return line


# --------------------------------------------------------------------------- exchanges


@dataclass
class Exchange:
    """One recorded call: its id, HTTP status (None: no answer), body, headers, the instant of
    the answer, and why there was none; ``unsent`` when no answer came because the request could
    not be sent (the connect failed, or a write of it did, before any response head: never
    processed, so it may be sent again)."""

    call_id: str
    status: int | None
    body: bytes
    headers: dict[str, str]
    at: dt.datetime
    seconds: float
    error: str | None = None
    too_large: bool = False
    unsent: bool = False

    @property
    def ok(self) -> bool:
        return self.status == 200 and not self.too_large


def _listing_failure(exchange: Exchange) -> str:
    """An instance listing call that gave no listing, worded as ``models check`` words it:
    ``HTTP 401 (the key was refused)``, the error when nothing answered."""
    if exchange.status is None:
        return str(exchange.error)
    if exchange.too_large:
        return f"HTTP {exchange.status}: an answer over its bound"
    return f"HTTP {exchange.status} ({status_meaning('instances', exchange.status)})"


@dataclass(frozen=True)
class GatewayOptions:
    """What the gateway serves and how it checks (module docstring)."""

    model: str
    record_dir: Path
    api_base: str = DEFAULT_API_BASE
    e2e_base: str = DEFAULT_E2E_BASE
    collateral_source: str = DEFAULT_COLLATERAL_SOURCE
    max_instances: int = DEFAULT_MAX_INSTANCES
    timeout: float = DEFAULT_TIMEOUT
    call_deadline: float = CALL_DEADLINE


@dataclass
class Admitted:
    """An instance the gateway checked (admitted or not), and the calls its verdict names."""

    listed: ListedInstance
    verdict: InstanceVerdict
    evidence_call_id: str
    listing_call_id: str
    collateral_sha256: str | None
    collateral_call_ids: list[str]
    gpu_call_id: str | None
    gpu_keys_call_id: str | None

    @property
    def admitted(self) -> bool:
        return self.verdict.admitted


@dataclass
class _Check:
    """One instance between its evidence and its verdict."""

    listed: ListedInstance
    nonce: str
    evidence_call_id: str
    at: dt.datetime
    route: str  # chute | instance
    listing_call_id: str
    evidence: Evidence | None = None
    evidence_body: bytes | None = None
    chute_id_asked: str | None = None
    collateral: Any = None
    collateral_sha256: str | None = None
    collateral_call_ids: list[str] = field(default_factory=list)
    gpu_request: bytes | None = None
    gpu_exchange: Exchange | None = None


@dataclass
class Reply:
    """What the endpoint answers the agent."""

    status: int
    body: bytes
    content_type: str = "application/json"

    @classmethod
    def error(cls, status: int, kind: str, message: str) -> Reply:
        body = {"error": {"message": message, "type": kind, "code": kind}}
        return cls(status, json.dumps(body).encode("utf-8"))


@dataclass
class _Attempt:
    """One wire attempt's result for the call loop: ``kind`` ``ok`` (``reply``), ``latch``,
    ``relist``, ``drop``, ``avoid``, ``wait`` (``delay``; also a request that could not be sent)
    or ``fail`` (also a sent request with no reply: never sent again)."""

    kind: str
    detail: str
    reply: Reply | None = None
    delay: float = 0.0


def _version() -> str:
    from chutes_sandboxes import __version__

    return __version__


def _pair(listed: ListedInstance) -> tuple[str, str]:
    return listed.instance_id, listed.e2e_pubkey


def _page_texts(verdicts: Iterable[InstanceVerdict]) -> list[str]:
    """The GPU sentence of each rule the admitted instances' GPUs were checked under, once each
    in the order first met (``nras.PAGE_TEXTS``: Hopper's and Blackwell's say what was and was
    not checked)."""
    texts: list[str] = []
    for verdict in verdicts:
        text = verdict.gpu.page_text if verdict.gpu is not None else None
        if text is not None and text not in texts:
            texts.append(text)
    return texts


def _e2ee(**fields: Any) -> dict[str, Any]:
    """A ``model_call`` accept's ``e2ee`` (the shared module's ``ACCEPT_E2EE_KEYS``): the named
    fields set, the others null."""
    value: dict[str, Any] = {
        "chute_id": None,
        "instance_id": None,
        "e2e_pubkey_sha256": None,
        "evidence_call_id": None,
        "nonce": None,
        "ciphertext_sha256": None,
        "ciphertext_bytes": None,
        "e2e_path": None,
    }
    unknown = set(fields) - set(value)
    if unknown:  # pragma: no cover - a programming error
        raise ValueError(f"not e2ee fields: {sorted(unknown)}")
    value.update(fields)
    return value


def _chat_e2ee(aead: str | None, blob: bytes | None, response_model: str | None) -> dict[str, Any]:
    """A chat outcome's ``e2ee`` (``CHAT_OUTCOME_E2EE_KEYS``)."""
    return {
        "aead": aead,
        "ciphertext_sha256": _sha(blob) if blob is not None else None,
        "ciphertext_bytes": len(blob) if blob is not None else None,
        "response_model": response_model,
    }


def _collateral_url(source: str) -> str:
    named = COLLATERAL_URLS.get(source)
    if named is not None:
        return named
    url = httpx.URL(source)
    return str(url.copy_with(host=(url.host or "").lower()))


def _usage(plaintext: bytes) -> dict[str, int] | None:
    try:
        value = json.loads(plaintext.decode("utf-8"))
        usage = value.get("usage")
        out = {name: usage[name] for name in ("prompt_tokens", "completion_tokens", "total_tokens")}
    except (UnicodeDecodeError, ValueError, AttributeError, KeyError, TypeError, RecursionError):
        return None
    if all(type(v) is int and v >= 0 for v in out.values()):
        return out
    return None


def _retry_after(headers: Mapping[str, str], wire: int) -> float:
    value = headers.get("retry-after", "")
    try:
        seconds = float(value)
    except ValueError:
        seconds = float(2 ** min(wire, 5))
    if not seconds >= 0:  # NaN
        seconds = 1.0
    return min(seconds, MAX_BACKOFF)


def sse_from_completion(plaintext: bytes) -> bytes:
    """A whole ``chat.completion`` as one ``chat.completion.chunk`` event and ``[DONE]``: what a
    ``stream: true`` caller receives (the call itself is never streamed)."""
    value = json.loads(plaintext.decode("utf-8"))
    choices = []
    for index, choice in enumerate(value.get("choices") or []):
        message = dict(choice.get("message") or {})
        if isinstance(message.get("tool_calls"), list):
            message["tool_calls"] = [
                {"index": position, **call} if isinstance(call, dict) else call
                for position, call in enumerate(message["tool_calls"])
            ]
        item: dict[str, Any] = {
            "index": choice.get("index", index),
            "delta": message,
            "finish_reason": choice.get("finish_reason"),
        }
        if "logprobs" in choice:
            item["logprobs"] = choice["logprobs"]
        choices.append(item)
    chunk: dict[str, Any] = {
        "id": value.get("id"),
        "object": "chat.completion.chunk",
        "created": value.get("created"),
        "model": value.get("model"),
        "choices": choices,
    }
    for name in ("usage", "system_fingerprint"):
        if name in value:
            chunk[name] = value[name]
    return b"data: " + json.dumps(chunk).encode("utf-8") + b"\n\ndata: [DONE]\n\n"


# ----------------------------------------------------------------------------- the gateway


class Gateway:
    """One model's gateway (module docstring): ``prepare``, then ``start`` (or ``chat``
    directly), then ``close``."""

    def __init__(
        self,
        options: GatewayOptions,
        key: ApiKey,
        dependencies: Deps,
        *,
        emit: Callable[[Line], None] | None = None,
        sleep: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        if not 1 <= options.max_instances <= 64:
            raise GatewayConfigError("max_instances must be 1 to 64")
        self.options = options
        self.key = key
        self.deps = dependencies
        self.emit_line = emit or (lambda line: None)
        self.sleep = sleep
        self.record = Record(options.record_dir, key, dependencies.now)
        self.token = secrets.token_urlsafe(24)
        self.entry: ModelEntry | None = None
        self.measurements: MeasurementList | None = None
        self.measurements_call_id: str | None = None
        self.listing: Listing | None = None
        self.listing_call_id: str | None = None
        # Why the last instance listing gave no listing (client 0.7.0): the refusal names it.
        self.listing_failure: str | None = None
        self.listed_at = 0.0
        self.used_nonces: set[str] = set()
        self.instances: dict[tuple[str, str], Admitted] = {}
        self.unverifiable: set[tuple[str, str]] = set()
        self.dropped: set[tuple[str, str]] = set()
        self.latched: dict[str, str] = {}
        self.prepared = False
        self.calls = 0
        self._pending: dict[str, Exchange] = {}
        self._client: httpx.AsyncClient | None = None
        self._server: asyncio.AbstractServer | None = None
        self._host = "127.0.0.1"
        self.port: int | None = None
        self._relist = asyncio.Lock()
        self._closed = False

    # ------------------------------------------------------------------------- plumbing

    @property
    def model(self) -> str:
        return self.options.model

    @property
    def admitted(self) -> list[Admitted]:
        return [a for a in self.instances.values() if a.admitted]

    def emit(self, check: str, outcome: str, detail: str) -> None:
        self.emit_line(Line(check, outcome, detail))

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                transport=default_transport(),
                timeout=httpx.Timeout(self.options.timeout),
                follow_redirects=False,
            )
        return self._client

    @staticmethod
    def _get_request(url: str) -> bytes:
        """A GET's canonical request (the hosted gate's form for the ``models`` lookup: method
        and path, no transport headers; with the query when the URL has one)."""
        parsed = httpx.URL(url)
        value: dict[str, Any] = {"method": "GET", "path": parsed.path}
        query = parsed.query.decode("ascii")
        if query:
            value["query"] = query
        return canonical_bytes(value)

    def _accept(
        self,
        call_id: str,
        *,
        purpose: str,
        method: str,
        logical: str,
        wire: int,
        trial: str | None,
        url: str,
        request: bytes,
        e2ee: dict[str, Any] | None = None,
    ) -> None:
        data: dict[str, Any] = {
            "call_id": call_id,
            "purpose": purpose,
            "method": method,
            "logical_call_id": logical,
            "wire_attempt": wire,
            "trial_id": trial,
            "attempt": None if trial is None else 1,
            "provider": "chutes",
            "url": url,
            "request_sha256": _sha(request),
            "request_bytes": len(request),
            "reserved": {"requests": 0, "tokens": 0},
        }
        if e2ee is not None:
            data["e2ee"] = e2ee
        self.record.append("model_call", "accept", data)

    def _outcome(
        self,
        exchange: Exchange,
        *,
        response: bytes | None = None,
        status: str | None = None,
        error_code: str | None = None,
        usage: Mapping[str, int] | None = None,
        delivered: bytes | None = None,
        e2ee: dict[str, Any] | None = None,
    ) -> None:
        """The outcome of ``exchange``; ``response`` replaces its body (a decrypted reply)."""
        received = exchange.status is not None
        body = exchange.body if response is None else response
        withheld: str | None = None
        if received and exchange.too_large:
            withheld = "body_too_large"
        elif received and not self.record.store(body):
            withheld = "secret_in_body"
        if not received:
            status = "outcome_unknown"
        elif status is None:
            status = "completed" if exchange.ok and withheld is None else "failed"
        if status != "completed" and error_code is None:
            if not received:
                error_code = PROVIDER_ERROR
            elif withheld is not None:
                error_code = withheld
            else:
                error_code = f"upstream_{exchange.status}"
        data: dict[str, Any] = {
            "call_id": exchange.call_id,
            "status": status,
            "http_status": exchange.status if received else None,
            "response_received": received,
            "response_sha256": (_sha(body) if received and withheld != "secret_in_body" else None),
            "response_bytes": len(body) if received else None,
            "withheld": withheld,
            "delivered": (
                {"sha256": _sha(delivered), "bytes": len(delivered)}
                if delivered is not None and received
                else None
            ),
            "usage": dict(usage) if usage is not None and received else None,
            "tls_peer_spki_sha256": None,
            "error_code": None if status == "completed" else error_code,
        }
        if e2ee is not None:
            data["e2ee"] = e2ee
        self.record.append("model_call", "outcome", data)

    async def _send(
        self,
        call_id: str,
        method: str,
        url: str,
        *,
        auth: bool,
        cap: int,
        timeout: float,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
        own_timeout: bool = False,
    ) -> Exchange:
        """One wire exchange, bounded by ``timeout`` as a whole. ``own_timeout`` (an invoke): the
        request's read, write and pool waits are ``timeout`` too, and its connect the attestation
        timeout, in place of the client's (the attestation calls keep the client's)."""
        sent = {"Accept": "application/json", **(headers or {})}
        if auth:
            sent.update(self.key.headers())
        client = self._http()
        write_failed = False  # a write of the request failed (httpcore's trace)

        async def trace(event: str, info: Mapping[str, Any]) -> None:
            nonlocal write_failed
            if event.endswith(_SEND_FAILED):
                write_failed = True

        request = client.build_request(
            method,
            url,
            headers=sent,
            content=content,
            timeout=(
                httpx.Timeout(timeout, connect=min(self.options.timeout, timeout))
                if own_timeout
                else httpx.USE_CLIENT_DEFAULT
            ),
            extensions={"trace": trace},
        )
        started = time.monotonic()
        status: int | None = None
        body = b""
        answer: dict[str, str] = {}
        error: str | None = None
        too_large = False
        head = False  # the response's status line and headers were read
        unsent = False
        try:
            async with asyncio.timeout(timeout):
                response = await client.send(request, stream=True)
                head = True
                try:
                    status = response.status_code
                    answer = {k.lower(): v for k, v in response.headers.items()}
                    chunks: list[bytes] = []
                    size = 0
                    async for chunk in response.aiter_bytes():
                        if size + len(chunk) > cap:
                            too_large = True
                            chunks.append(chunk[: cap - size])
                            break
                        size += len(chunk)
                        chunks.append(chunk)
                    body = b"".join(chunks)
                finally:
                    await response.aclose()
        except (TimeoutError, httpx.TimeoutException) as exc:
            status, body, error = None, b"", f"no answer within {timeout:g} s"
            unsent = not head and (write_failed or isinstance(exc, _NOT_SENT_ERRORS))
        except httpx.HTTPError as exc:
            status, body, error = None, b"", f"no answer ({type(exc).__name__})"
            unsent = not head and (write_failed or isinstance(exc, _NOT_SENT_ERRORS))
            ended = isinstance(exc, httpx.ReadError) or (
                isinstance(exc, httpx.RemoteProtocolError) and str(exc).startswith(NOT_ANSWERED)
            )
            if ended and not head and not unsent:
                error = CONNECTION_ENDED
        return Exchange(
            call_id,
            status,
            body,
            answer,
            self.deps.now(),
            time.monotonic() - started,
            error,
            too_large,
            unsent,
        )

    async def _call(
        self,
        *,
        purpose: str,
        method: str,
        url: str,
        auth: bool,
        cap: int,
        timeout: float,
        trial: str | None,
        logical: str | None = None,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        e2ee: dict[str, Any] | None = None,
        defer: bool = False,
    ) -> Exchange:
        """One recorded attestation call: its request stored and its accept appended before it
        is sent, its outcome after (``defer``: a 200 evidence answer's outcome waits for the
        verdicts)."""
        request = content if content is not None else self._get_request(url)
        self.record.store(request)
        call_id = self.record.call_id()
        self._accept(
            call_id,
            purpose=purpose,
            method=method,
            logical=logical or self.record.logical_id(purpose),
            wire=1,
            trial=trial,
            url=url,
            request=request,
            e2ee=e2ee,
        )
        exchange = await self._send(
            call_id,
            method,
            url,
            auth=auth,
            cap=cap,
            timeout=timeout,
            headers=headers,
            content=content,
        )
        if defer and exchange.ok:
            self._pending[call_id] = exchange
        else:
            self._outcome(exchange)
        return exchange

    def _close_pending(self, call_id: str, verdicts: list[dict[str, Any]] | None) -> None:
        """A deferred evidence outcome: its verdicts, or (None) none when no check ran."""
        exchange = self._pending.pop(call_id, None)
        if exchange is None:
            return
        if verdicts is None:
            self._outcome(exchange)
        else:
            self._outcome(exchange, e2ee={"instances": verdicts})

    def _failed(self, check: str, exchange: Exchange) -> None:
        if exchange.status is None:
            self.emit(check, "fail", str(exchange.error))
        elif exchange.too_large:
            self.emit(check, "fail", f"HTTP {exchange.status}: an answer over its bound")
        else:
            self.emit(check, "fail", f"HTTP {exchange.status} in {exchange.seconds:.2f} s")

    # -------------------------------------------------------------------------- prepare

    async def prepare(self) -> None:
        """Prepare (module docstring). Raises ``GatewayRefused``; the record keeps every call."""
        o = self.options
        self.record.append(
            "gateway_open",
            "event",
            {
                "tool": GATEWAY_TOOL,
                "version": _version(),
                "model": o.model,
                "api_base": o.api_base,
                "e2e_base": o.e2e_base,
                "collateral_source": o.collateral_source,
                "max_instances": o.max_instances,
                "key": "your Chutes key, read from a file; never recorded",
                "label": LABEL,
                "started_at": _iso(self.deps.now()),
            },
        )
        entry = await self._model_entry()
        assert entry.chute_id is not None
        await self._measurement_list(entry)
        # The chute's evidence: one keyless call under one random nonce; its outcome waits for
        # the verdicts.
        chute_nonce = self.deps.new_nonce()
        chute_url = (
            f"{o.e2e_base}{CHUTE_EVIDENCE_PATH.format(chute_id=entry.chute_id)}?nonce={chute_nonce}"
        )
        evidence = await self._call(
            purpose="evidence",
            method="GET",
            url=chute_url,
            auth=False,
            cap=MAX_CHUTE_EVIDENCE_BYTES,
            timeout=max(o.timeout, EVIDENCE_TIMEOUT),
            trial=None,
            e2ee=_e2ee(chute_id=entry.chute_id, nonce=chute_nonce),
            defer=True,
        )
        parsed: ChuteEvidence | None = None
        if evidence.ok:
            try:
                parsed = parse_chute_evidence(evidence.body, entry.chute_id)
            except E2EEError as exc:
                self._pending.pop(evidence.call_id, None)
                self._outcome(evidence, status="failed", error_code="evidence_refused")
                self.emit("chute evidence", "fail", f"refused: {exc} ({exc.code})")
        else:
            self._failed("chute evidence", evidence)
        checks: list[_Check] = []
        try:
            listing = await self._fetch_listing(None)
            if listing is None:
                raise GatewayRefused(
                    ATTESTATION_UNAVAILABLE, f"no instance listing: {self.listing_failure}"
                )
            if parsed is None:
                raise GatewayRefused(
                    ATTESTATION_UNAVAILABLE, "the chute's evidence could not be read"
                )
            self.emit(
                "chute evidence",
                "ok",
                f"{len(parsed.entries)} entries for chute {entry.chute_id} "
                f"({len(parsed.failed_instance_ids)} failed, "
                f"{len(parsed.excluded_instance_ids)} excluded)",
            )
            for listed in listing.instances:
                if len(checks) >= o.max_instances:
                    break
                status = parsed.status(listed.instance_id)
                if status in ("failed", "excluded"):
                    self.emit(
                        f"instance {listed.instance_id}",
                        "unavailable",
                        f"Chutes names it {status} in the chute's evidence; not checked",
                    )
                    continue
                if status == "missing":
                    check = await self._instance_evidence(listed, None)
                else:
                    check = _Check(
                        listed=listed,
                        nonce=chute_nonce,
                        evidence_call_id=evidence.call_id,
                        at=evidence.at,
                        route="chute",
                        listing_call_id=self.listing_call_id or "",
                        evidence=parsed.entry(listed.instance_id),
                        chute_id_asked=parsed.chute_id,
                    )
                await self._gather(check, None)
                checks.append(check)
            keys_call, keys = await self._gpu_keys(checks, None)
            for check in checks:
                await self._decide(check, keys_call, keys)
        finally:
            if evidence.call_id in self._pending:
                self._close_pending(
                    evidence.call_id,
                    [
                        self._verdict_record(self.instances[_pair(c.listed)])
                        for c in checks
                        if c.route == "chute" and _pair(c.listed) in self.instances
                    ],
                )
            for call_id in list(self._pending):
                self._close_pending(call_id, None)
        admitted_now = self.admitted
        if not admitted_now:
            verdicts = [a.verdict.verdict for a in self.instances.values()]
            code = (
                ATTESTATION_FAILED
                if verdicts and all(v == "fail" for v in verdicts)
                else ATTESTATION_UNAVAILABLE
            )
            reasons = "; ".join(
                f"{a.listed.instance_id}: {a.verdict.verdict}" for a in self.instances.values()
            )
            said = f"no instance passed I1-I7 ({reasons or 'none checked'})"
            self.emit("prepared", "fail", said)
            raise GatewayRefused(code, said)
        self.prepared = True
        self.emit(
            "prepared",
            "ok",
            f"{len(admitted_now)} instance(s) admitted "
            f"({', '.join(a.listed.instance_id for a in admitted_now)}); GPUs: "
            + " ".join(_page_texts(a.verdict for a in admitted_now)),
        )

    async def _model_entry(self) -> ModelEntry:
        """Step 1: the recorded model list and the model's entry."""
        o = self.options
        listed = await self._call(
            purpose="models",
            method="GET",
            url=f"{o.api_base}/models",
            auth=False,
            cap=MAX_MODEL_LIST_BYTES,
            timeout=o.timeout,
            trial=None,
            logical="models",
        )
        self._models_call_id = listed.call_id
        if not listed.ok:
            self._failed("model", listed)
            raise GatewayRefused(ATTESTATION_UNAVAILABLE, "Chutes' model list could not be read")
        try:
            entry = model_entry(listed.body, o.model)
            required = attestation_required(entry)
        except E2EEError as exc:
            self.emit("model", "fail", f"{exc} ({exc.code})")
            code = (
                ATTESTATION_FAILED
                if exc.code == "model_tee_inconsistent"
                else ATTESTATION_UNAVAILABLE
            )
            raise GatewayRefused(code, str(exc)) from None
        if not required:
            self.emit("model", "fail", f"{o.model} is not a Chutes TEE model")
            raise GatewayRefused(
                "model_not_tee",
                f"{o.model} is not a Chutes TEE model (confidential_compute "
                f"{str(entry.confidential_compute).lower()}): the gateway serves TEE models "
                "only; call it at the Chutes API directly (not attested)",
            )
        self.entry = entry
        self.emit(
            "model",
            "ok",
            f"{o.model} is chute {entry.chute_id} (confidential_compute true, context "
            f"{entry.context_length}): E2EE with attestation required",
        )
        return entry

    async def _measurement_list(self, entry: ModelEntry) -> None:
        """Step 2: the recorded measurement list, then ``run_limits`` naming it."""
        o = self.options
        fetched = await self._call(
            purpose="measurements",
            method="GET",
            url=f"{o.e2e_base}{MEASUREMENTS_PATH}",
            auth=False,
            cap=MAX_MEASUREMENTS_BYTES,
            timeout=o.timeout,
            trial=None,
            logical="measurements",
        )
        problem = "the call did not answer 200"
        if fetched.ok:
            try:
                self.measurements = parse_measurements(fetched.body, via="direct")
                self.measurements_call_id = fetched.call_id
            except E2EEError as exc:
                problem = f"{exc} ({exc.code})"
        listed = self.measurements
        self.record.append(
            "run_limits",
            "event",
            {
                "max_input_tokens": entry.context_length,
                "max_output_tokens": None,
                "source_call_id": self._models_call_id,
                "model_attestation": {
                    "required": True,
                    "measurements_call_id": self.measurements_call_id,
                    "measurements_sha256": listed.sha256 if listed else None,
                    "measurements_bytes": len(listed.raw) if listed else None,
                },
            },
        )
        if listed is None:
            self.emit("measurements", "fail", problem)
            raise GatewayRefused(
                ATTESTATION_UNAVAILABLE, f"Chutes' measurement list is unavailable: {problem}"
            )
        self.emit(
            "measurements",
            "ok",
            f"{len(listed.rows)} rows, sha256 {listed.sha256[:16]}..., via direct",
        )

    async def _fetch_listing(self, trial: str | None) -> Listing | None:
        """A recorded ``e2e_instances`` call; the new listing replaces the old one."""
        entry = self.entry
        assert entry is not None and entry.chute_id is not None
        fetched = await self._call(
            purpose="e2e_instances",
            method="GET",
            url=f"{self.options.e2e_base}/e2e/instances/{entry.chute_id}",
            auth=True,
            cap=MAX_LISTING_BYTES,
            timeout=self.options.timeout,
            trial=trial,
            e2ee=_e2ee(chute_id=entry.chute_id),
        )
        if not fetched.ok:
            self._failed("instances", fetched)
            self.listing_failure = _listing_failure(fetched)
            return None
        try:
            listing = parse_listing(fetched.body, entry.chute_id)
        except E2EEError as exc:
            self.emit("instances", "fail", f"{exc} ({exc.code})")
            self.listing_failure = f"{exc} ({exc.code})"
            return None
        if not listing.instances:
            self.listing_failure = "the listing names no E2E-capable instance"
            self.emit("instances", "fail", self.listing_failure)
            return None
        self.listing_failure = None
        self.listing = listing
        self.listing_call_id = fetched.call_id
        self.listed_at = self.deps.monotonic()
        self.used_nonces = set()
        self.emit(
            "instances",
            "ok",
            f"{len(listing.instances)} E2E-capable instances "
            f"({', '.join(i.instance_id for i in listing.instances)}), valid "
            f"{listing.nonce_expires_in} s",
        )
        return listing

    async def _instance_evidence(self, listed: ListedInstance, trial: str | None) -> _Check:
        """An instance's own evidence (the keyed per-instance route, a random nonce); its
        outcome waits for the verdict."""
        entry = self.entry
        assert entry is not None and entry.chute_id is not None
        nonce = self.deps.new_nonce()
        url = f"{self.options.e2e_base}/instances/{listed.instance_id}/evidence?nonce={nonce}"
        exchange = await self._call(
            purpose="evidence",
            method="GET",
            url=url,
            auth=True,
            cap=MAX_REPLY_BYTES,
            timeout=max(self.options.timeout, EVIDENCE_TIMEOUT),
            trial=trial,
            e2ee=_e2ee(chute_id=entry.chute_id, nonce=nonce, instance_id=listed.instance_id),
            defer=True,
        )
        check = _Check(
            listed=listed,
            nonce=nonce,
            evidence_call_id=exchange.call_id,
            at=exchange.at,
            route="instance",
            listing_call_id=self.listing_call_id or "",
        )
        if exchange.ok:
            check.evidence_body = exchange.body
            try:
                check.evidence = parse_evidence(exchange.body)
            except E2EEError as exc:
                self.emit(f"evidence {listed.instance_id}", "fail", f"refused: {exc}")
        else:
            self._failed(f"evidence {listed.instance_id}", exchange)
        return check

    async def _gather(self, check: _Check, trial: str | None) -> None:
        """An instance with evidence: its collateral, then NVIDIA's answer on its GPUs."""
        iid = check.listed.instance_id
        evidence = check.evidence
        if evidence is None:
            return
        source = self.options.collateral_source
        request = canonical_bytes(
            {
                "method": "GET",
                "fetch": "chutes-attest collateral",
                "source": source,
                "quote_sha256": evidence.quote.sha256,
            }
        )
        self.record.store(request)
        call_id = self.record.call_id()
        self._accept(
            call_id,
            purpose="collateral",
            method="GET",
            logical=self.record.logical_id("collateral"),
            wire=1,
            trial=trial,
            url=_collateral_url(source),
            request=request,
        )
        started = time.monotonic()
        try:
            async with asyncio.timeout(COLLATERAL_TIMEOUT):
                collateral, data = await self.deps.fetch_collateral(evidence.quote.raw, source)
        except Exception as exc:  # noqa: BLE001 - any failure leaves I3 unproven, never passed
            failed = Exchange(
                call_id,
                None,
                b"",
                {},
                self.deps.now(),
                time.monotonic() - started,
                type(exc).__name__,
            )
            self._outcome(failed, error_code="collateral_unavailable")
            self.emit(
                f"collateral {iid}",
                "unavailable",
                f"no collateral from {source} ({type(exc).__name__}); I3 stays unproven",
            )
        else:
            got = Exchange(
                call_id, 200, bytes(data), {}, self.deps.now(), time.monotonic() - started
            )
            self._outcome(got)
            check.collateral = collateral
            check.collateral_sha256 = _sha(bytes(data))
            check.collateral_call_ids = [call_id]
            self.emit(f"collateral {iid}", "ok", f"from {source}")
        entry = self.entry
        assert entry is not None and entry.chute_id is not None
        # The GPU reports' nonce: REPORTDATA[0:32], or n in the VM image 1.6.0 form.
        report_nonce = gpu_nonce(evidence, check.nonce, check.listed.e2e_pubkey)
        try:
            body = nras.gpu_request(evidence.gpu_evidence, report_nonce)
        except E2EEError as exc:
            self.emit(f"gpu {iid}", "fail", f"not asked: the GPU evidence is refused: {exc}")
            return
        exchange = await self._call(
            purpose="gpu_verdict",
            method="POST",
            url=nras.NRAS_ATTEST_URL,
            auth=False,
            cap=nras.MAX_ANSWER_BYTES,
            timeout=GPU_TIMEOUT,
            trial=trial,
            content=body,
            headers={"Content-Type": "application/json"},
            e2ee=_e2ee(
                chute_id=entry.chute_id,
                instance_id=iid,
                evidence_call_id=check.evidence_call_id,
                nonce=report_nonce,
            ),
        )
        check.gpu_request = body
        check.gpu_exchange = exchange
        if exchange.ok:
            self.emit(f"gpu {iid}", "ok", f"NRAS answered HTTP 200 in {exchange.seconds:.2f} s")
        else:
            self._failed(f"gpu {iid}", exchange)

    async def _gpu_keys(
        self, checks: list[_Check], trial: str | None
    ) -> tuple[str | None, nras.GpuKeys | None]:
        """NVIDIA's key set, once, after the answers it verifies (none: I7 stays unproven)."""
        if not any(c.gpu_exchange is not None and c.gpu_exchange.ok for c in checks):
            return None, None
        exchange = await self._call(
            purpose="gpu_keys",
            method="GET",
            url=nras.NRAS_JWKS_URL,
            auth=False,
            cap=nras.MAX_KEYS_BYTES,
            timeout=self.options.timeout,
            trial=trial,
        )
        if not exchange.ok:
            self._failed("gpu keys", exchange)
            return exchange.call_id, None
        try:
            keys = nras.parse_gpu_keys(exchange.body)
        except E2EEError as exc:
            self.emit("gpu keys", "fail", f"{exc} ({exc.code})")
            return exchange.call_id, None
        self.emit("gpu keys", "ok", f"{keys.count} keys, sha256 {keys.sha256[:16]}...")
        return exchange.call_id, keys

    async def _decide(
        self, check: _Check, keys_call: str | None, keys: nras.GpuKeys | None
    ) -> Admitted | None:
        """I1-I7 for one instance with evidence, kept (admitted or not); a per-instance evidence
        call's outcome then carries its verdict. None when there was no evidence."""
        iid = check.listed.instance_id
        entry, listing = self.entry, self.listing
        assert entry is not None and listing is not None
        if check.evidence is None and check.evidence_body is None:
            self.unverifiable.add(_pair(check.listed))
            return None
        answer = None
        gpu = check.gpu_exchange
        if gpu is not None and check.gpu_request is not None:
            answer = nras.GpuAnswer(
                request=check.gpu_request,
                status=gpu.status,
                body=gpu.body,
                answered_at=int(gpu.at.timestamp()),
                keys=keys,
                error=gpu.error,
            )
        own = check.route == "instance"
        verdict = await asyncio.to_thread(
            verify_instance,
            model=entry,
            listing=listing,
            instance_id=iid,
            evidence_body=check.evidence_body if own else None,
            evidence=None if own else check.evidence,
            chute_id_asked=check.chute_id_asked,
            requested_nonce=check.nonce,
            expected_nonce=check.nonce,
            collateral=check.collateral,
            measurements=self.measurements,
            gpu=answer,
            at=check.at,
            verify_quote=self.deps.verify_quote,
            nvidia_policy=self.deps.nvidia_policy,
        )
        admitted = Admitted(
            listed=check.listed,
            verdict=verdict,
            evidence_call_id=check.evidence_call_id,
            listing_call_id=check.listing_call_id,
            collateral_sha256=check.collateral_sha256,
            collateral_call_ids=list(check.collateral_call_ids),
            gpu_call_id=gpu.call_id if gpu is not None else None,
            gpu_keys_call_id=keys_call if answer is not None else None,
        )
        self.instances[_pair(check.listed)] = admitted
        for check_id in INSTANCE_CHECKS:
            item = verdict.checks[check_id]
            self.emit(f"{check_id} {iid}", item.result, item.detail)
        self.emit(f"instance {iid}", verdict.verdict, verdict.detail)
        if own:
            self._close_pending(check.evidence_call_id, [self._verdict_record(admitted)])
        return admitted

    def _verdict_record(self, admitted: Admitted) -> dict[str, Any]:
        """One instance's verdict on its evidence outcome (``INSTANCE_VERDICT_KEYS``)."""
        outcome = admitted.verdict.outcome()
        return {
            "instance_id": admitted.listed.instance_id,
            "e2e_pubkey_sha256": admitted.listed.e2e_pubkey_sha256,
            "listing_call_id": admitted.listing_call_id,
            "verdict": outcome["verdict"],
            "checks": outcome["checks"],
            "quote_sha256": outcome["quote_sha256"],
            "tcb_status": outcome["tcb_status"],
            "collateral": outcome["collateral"],
            "collateral_sha256": admitted.collateral_sha256,
            "collateral_call_ids": list(admitted.collateral_call_ids),
            "measurements_call_id": self.measurements_call_id,
            "measurement": outcome["measurement"],
            "gpu_count": outcome["gpu_count"],
            "gpu": outcome["gpu"],
            "gpu_call_id": admitted.gpu_call_id,
            "gpu_keys_call_id": admitted.gpu_keys_call_id,
            "detail": outcome["detail"],
        }

    # ----------------------------------------------------------------------------- calls

    def _expired(self, listing: Listing) -> bool:
        return self.deps.monotonic() >= self.listed_at + listing.nonce_expires_in - NONCE_MARGIN

    def _free(self, avoid: set[str]) -> tuple[Admitted, str, Listing] | None:
        """An admitted instance of the current listing with an unused nonce (taken)."""
        listing = self.listing
        if listing is None or self._expired(listing):
            return None
        for listed in listing.instances:
            pair = _pair(listed)
            admitted = self.instances.get(pair)
            if (
                admitted is None
                or not admitted.admitted
                or pair in self.dropped
                or listed.instance_id in avoid
            ):
                continue
            for token in listed.nonces:
                if token not in self.used_nonces:
                    self.used_nonces.add(token)
                    return admitted, token, listing
        return None

    async def _pick(self, trial: str, avoid: set[str]) -> tuple[Admitted, str, Listing] | None:
        """A nonce of an admitted instance; the listing fetched again when none is left, and an
        instance it names for the first time checked before any byte is encrypted to it."""
        got = self._free(avoid)
        if got is not None:
            return got
        async with self._relist:
            got = self._free(avoid)
            if got is not None:
                return got
            if await self._fetch_listing(trial) is None:
                return None
            got = self._free(avoid)
            if got is not None:
                return got
            await self._check_new(trial, avoid)
            return self._free(avoid)

    async def _check_new(self, trial: str, avoid: set[str]) -> None:
        """Instances the current listing names for the first time (or with another key), at most
        ``max_instances``, until one is admitted: each over its own keyed evidence call."""
        listing = self.listing
        assert listing is not None
        checked = 0
        for listed in listing.instances:
            pair = _pair(listed)
            if (
                pair in self.instances
                or pair in self.unverifiable
                or pair in self.dropped
                or listed.instance_id in avoid
            ):
                continue
            if checked >= self.options.max_instances:
                break
            checked += 1
            check = await self._instance_evidence(listed, trial)
            await self._gather(check, trial)
            keys_call, keys = await self._gpu_keys([check], trial)
            admitted = await self._decide(check, keys_call, keys)
            for call_id in list(self._pending):
                self._close_pending(call_id, None)
            if admitted is not None and admitted.admitted:
                return

    def _expire(self, listing: Listing) -> None:
        if self.listing is listing:
            self.listed_at = float("-inf")

    async def chat(self, raw: bytes, trial: str = BARE_TRIAL) -> Reply:
        """One call (module docstring): the decrypted reply, or a 4xx or 502 error."""
        if not self.prepared or self._closed:
            return Reply.error(502, ATTESTATION_UNAVAILABLE, "the gateway is not serving")
        if trial in self.latched:
            return Reply.error(
                502,
                ATTESTATION_FAILED,
                f"this trial's calls are refused after an unattested reply: {self.latched[trial]}",
            )
        try:
            value = load_json(raw, "the request", MAX_REQUEST_BYTES, E2EEError)
        except E2EEError as exc:
            return Reply.error(400, "invalid_request_error", str(exc))
        if not isinstance(value, dict):
            return Reply.error(400, "invalid_request_error", "the request is not a JSON object")
        if value.get("model") != self.model:
            named = value.get("model")
            shown = repr(named[:200]) if isinstance(named, str) else "no model"
            return Reply.error(
                400,
                "model_mismatch",
                f"this gateway serves {self.model}; the request names {shown}",
            )
        if self.key.appears_in(raw):
            return Reply.error(
                400, "secret_in_body", "the request carries your Chutes key; it was not sent"
            )
        stream = value.get("stream")
        if stream not in (None, True, False):
            return Reply.error(400, "invalid_request_error", "stream is not a boolean")
        body = bytes(raw)
        if stream is True or "stream_options" in value:
            changed = {k: v for k, v in value.items() if k != "stream_options"}
            changed["stream"] = False
            body = json.dumps(changed, ensure_ascii=False).encode("utf-8")
        self.calls += 1
        logical = self.record.logical_id("chat")
        deadline = self.deps.monotonic() + self.options.call_deadline
        avoid: set[str] = set()
        problem = "no attempt was made"
        for wire in range(1, MAX_WIRE_ATTEMPTS + 1):
            if self.deps.monotonic() >= deadline:
                break
            picked = await self._pick(trial, avoid)
            if picked is None:
                return Reply.error(
                    502,
                    ATTESTATION_UNAVAILABLE,
                    "no attested instance is available (the instance listing could not be "
                    "fetched, or none of its instances passed I1-I7); nothing was sent in "
                    "plaintext",
                )
            admitted, token, listing = picked
            result = await self._attempt(
                body, trial, logical, wire, admitted, token, deadline, stream is True
            )
            problem = result.detail
            if result.kind == "ok":
                assert result.reply is not None
                return result.reply
            if result.kind == "latch":
                self.latched[trial] = result.detail
                return Reply.error(502, ATTESTATION_FAILED, result.detail)
            if result.kind == "fail":
                return Reply.error(502, PROVIDER_ERROR, result.detail)
            if result.kind == "relist":
                self._expire(listing)
            elif result.kind == "drop":
                self.dropped.add(_pair(admitted.listed))
            elif result.kind == "avoid":
                avoid.add(admitted.listed.instance_id)
            elif result.kind == "wait":
                remaining = deadline - self.deps.monotonic()
                if remaining <= 0:
                    break
                await self.sleep(min(result.delay, remaining))
        return Reply.error(
            502, PROVIDER_ERROR, f"no usable answer within the call's bounds ({problem})"
        )

    async def _attempt(
        self,
        body: bytes,
        trial: str,
        logical: str,
        wire: int,
        admitted: Admitted,
        token: str,
        deadline: float,
        stream: bool,
    ) -> _Attempt:
        from chutes_sandboxes.e2ee import crypto

        entry = self.entry
        assert entry is not None and entry.chute_id is not None
        listed = admitted.listed
        iid = listed.instance_id
        try:
            request = crypto.build_request(listed.e2e_pubkey, body)
        except E2EEError as exc:
            return _Attempt("fail", f"the request could not be encrypted: {exc} ({exc.code})")
        self.record.store(body)
        call_id = self.record.call_id()
        url = f"{self.options.e2e_base}/e2e/invoke"
        self._accept(
            call_id,
            purpose="chat",
            method="POST",
            logical=logical,
            wire=wire,
            trial=trial,
            url=url,
            request=body,
            e2ee=_e2ee(
                chute_id=entry.chute_id,
                instance_id=iid,
                e2e_pubkey_sha256=listed.e2e_pubkey_sha256,
                evidence_call_id=admitted.evidence_call_id,
                nonce=token,
                ciphertext_sha256=request.ciphertext_sha256,
                ciphertext_bytes=request.ciphertext_bytes,
                e2e_path=E2E_PATH,
            ),
        )
        timeout = max(1.0, min(CHAT_TIMEOUT, deadline - self.deps.monotonic()))
        exchange = await self._send(
            call_id,
            "POST",
            url,
            auth=True,
            cap=crypto.MAX_BLOB_BYTES,
            timeout=timeout,
            headers={
                "Accept": "application/octet-stream",
                "Content-Type": "application/octet-stream",
                "X-Chute-Id": entry.chute_id,
                "X-Instance-Id": iid,
                "X-E2E-Nonce": token,
                "X-E2E-Stream": "false",
                "X-E2E-Path": E2E_PATH,
            },
            content=request.blob,
            own_timeout=True,
        )
        plain = _chat_e2ee(None, None, None)
        if exchange.status is None:
            self._outcome(exchange, e2ee=plain)
            if exchange.unsent:
                # Never wholly sent, so never processed: sent again after the backoff.
                return _Attempt(
                    "wait",
                    f"instance {iid}: the request could not be sent ({exchange.error})",
                    delay=_retry_after({}, wire),
                )
            # Sent, and no reply: it may have been delivered, so it is never sent again.
            return _Attempt(
                "fail",
                f"{INSTANCE_FAILURE}: instance {iid}: {exchange.error} after the request was "
                "sent; the call is not sent again",
            )
        status = exchange.status
        if status != 200 or exchange.too_large:
            self._outcome(exchange, e2ee=plain)
            said = f"instance {iid} answered HTTP {status}"
            if exchange.too_large:
                return _Attempt("avoid", f"{said} over the reply bound")
            if status == 403:
                return _Attempt("relist", f"{said} (invocation nonce refused)")
            if status in (404, 410):
                return _Attempt("drop", f"{said} (instance gone)")
            if status == 502:
                return _Attempt("avoid", f"{said} (instance failed)")
            if status in (429, 503, 504):
                return _Attempt("wait", said, delay=_retry_after(exchange.headers, wire))
            if status == 400:
                return _Attempt(
                    "latch",
                    f"{said}: the API or the instance refused the encrypted request (decryption, "
                    "or an instance of another chute)",
                )
            return _Attempt("fail", f"{said}")
        blob = exchange.body
        try:
            plaintext = request.decrypt(blob)
        except E2EEError as exc:
            self._outcome(
                exchange,
                response=blob,
                status="failed",
                error_code=AEAD_FAILED,
                e2ee=_chat_e2ee("failed", blob, None),
            )
            return _Attempt(
                "latch",
                f"the reply of instance {iid} does not decrypt under this call's key: {exc} "
                f"({exc.code})",
            )
        i8, reply_model = check_response(plaintext, self.model)
        if i8.result != "pass":
            self._outcome(
                exchange,
                response=plaintext,
                status="failed",
                error_code=RESPONSE_UNATTESTED,
                usage=_usage(plaintext),
                e2ee=_chat_e2ee("ok", blob, reply_model),
            )
            return _Attempt("latch", f"I8 of instance {iid}'s reply: {i8.detail}")
        delivered = sse_from_completion(plaintext) if stream else None
        self._outcome(
            exchange,
            response=plaintext,
            usage=_usage(plaintext),
            delivered=delivered,
            e2ee=_chat_e2ee("ok", blob, reply_model),
        )
        if delivered is not None:
            return _Attempt("ok", "", Reply(200, delivered, "text/event-stream"))
        return _Attempt("ok", "", Reply(200, plaintext))

    # -------------------------------------------------------------------------- endpoint

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> str:
        """Listen on ``host`` (loopback only); the bare base URL."""
        if not self.prepared:
            raise RuntimeError("prepare the gateway before it listens")
        self._host = check_loopback(host)
        self._server = await asyncio.start_server(self._serve, host, port, limit=MAX_HEAD_BYTES)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self.base_url()

    @property
    def origin(self) -> str:
        host = f"[{self._host}]" if ":" in self._host else self._host
        return f"http://{host}:{self.port}"

    def base_url(self, trial: str | None = None) -> str:
        """The base URL an agent takes: the bare one, or one trial's (by its name)."""
        part = "" if trial is None else f"/t/{trial_segment(trial)}"
        return f"{self.origin}/g/{self.token}{part}/v1"

    def models_reply(self, trial: str) -> Reply:
        entry = self.entry
        assert entry is not None
        listed: dict[str, Any] = {
            "id": self.model,
            "object": "model",
            "owned_by": "chutes",
            "root": entry.root,
            "context_length": entry.context_length,
            "chutes_e2ee": {
                "schema": GATEWAY_SCHEMA,
                "model": self.model,
                "chute_id": entry.chute_id,
                "record": str(self.record.path.resolve()),
                "admitted": [a.listed.instance_id for a in self.admitted],
                "label": LABEL,
                "trial": trial,
            },
        }
        return Reply(200, json.dumps({"object": "list", "data": [listed]}).encode("utf-8"))

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            reply = await self._answer(reader)
        except Exception:  # noqa: BLE001 - one request's failure never stops the gateway
            LOG.exception("the gateway failed on a request")
            reply = Reply.error(500, "gateway_error", "the gateway failed on this request")
        head = (
            f"HTTP/1.1 {reply.status} {REASONS.get(reply.status, 'Error')}\r\n"
            f"Content-Type: {reply.content_type}\r\n"
            f"Content-Length: {len(reply.body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        )
        try:
            writer.write(head.encode("ascii") + reply.body)
            await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    async def _answer(self, reader: asyncio.StreamReader) -> Reply:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), READ_TIMEOUT)
        except asyncio.LimitOverrunError:
            return Reply.error(431, "invalid_request_error", "the request head is too large")
        except (asyncio.IncompleteReadError, TimeoutError):
            return Reply.error(400, "invalid_request_error", "no complete request head")
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            return Reply.error(400, "invalid_request_error", "not an HTTP/1.x request")
        method, target = parts[0], parts[1]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            name, sep, value = line.partition(":")
            if not sep:
                return Reply.error(400, "invalid_request_error", "a malformed header")
            headers[name.strip().lower()] = value.strip()
        match = PATH.fullmatch(target.split("?", 1)[0])
        if match is None or not secrets.compare_digest(match["token"], self.token):
            return Reply.error(404, "not_found", "no such route")
        trial = match["trial"]
        if trial is not None and (not TRIAL_SEGMENT.fullmatch(trial) or trial == BARE_TRIAL):
            return Reply.error(404, "not_found", "no such route")
        trial = trial or BARE_TRIAL
        if match["route"] == "models":
            if method != "GET":
                return Reply.error(405, "invalid_request_error", "GET only")
            return self.models_reply(trial)
        if method != "POST":
            return Reply.error(405, "invalid_request_error", "POST only")
        if "chunked" in headers.get("transfer-encoding", "").lower():
            return Reply.error(411, "invalid_request_error", "a Content-Length is required")
        length = headers.get("content-length", "")
        if not length.isdigit():
            return Reply.error(411, "invalid_request_error", "a Content-Length is required")
        size = int(length)
        if size > MAX_REQUEST_BYTES:
            return Reply.error(413, "invalid_request_error", "the request is over 16 MiB")
        try:
            body = await asyncio.wait_for(reader.readexactly(size), READ_TIMEOUT)
        except (asyncio.IncompleteReadError, TimeoutError):
            return Reply.error(400, "invalid_request_error", "the request body is incomplete")
        return await self.chat(body, trial)

    async def close(self) -> None:
        """Stop listening, close the upstream client and end the record."""
        if self._closed:
            return
        self._closed = True
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), 10)
        if self._client is not None:
            await self._client.aclose()
        self.record.append(
            "gateway_close",
            "event",
            {
                "calls": self.calls,
                "admitted": [a.listed.instance_id for a in self.admitted],
                "latched_trials": sorted(self.latched),
                "finished_at": _iso(self.deps.now()),
            },
        )


__all__ = [
    "BARE_TRIAL",
    "DEFAULT_API_BASE",
    "DEFAULT_COLLATERAL_SOURCE",
    "DEFAULT_E2E_BASE",
    "DEFAULT_MAX_INSTANCES",
    "GATEWAY_SCHEMA",
    "LABEL",
    "RECORD_FILE",
    "RECORD_SCHEMA",
    "Gateway",
    "GatewayConfigError",
    "GatewayOptions",
    "GatewayRefused",
    "Record",
    "Reply",
    "check_loopback",
    "sse_from_completion",
    "trial_segment",
]
