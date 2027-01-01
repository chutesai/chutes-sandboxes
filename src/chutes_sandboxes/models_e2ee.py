"""``models check MODEL --e2ee --key-file PATH``: an attested, end-to-end encrypted check of a
Chutes TEE model. It is also a probe tool (``--probe``, step 11).

The steps, one line each on standard output:

1. ``model``: ``GET <api base>/models`` (``https://llm.chutes.ai/v1/models``, no key): the
   model's ``chute_id`` and ``confidential_compute`` flag. A model that is not a Chutes TEE model
   stops here.
2. ``measurements``: ``GET <e2e base>/servers/tee/measurements`` (no key): Chutes' published TEE
   measurement list as fetched now, kept with its sha256 (Chutes' live
   list, recorded per check; ``via direct``: this client's own TLS).
3. ``instances``: ``GET <e2e base>/e2e/instances/{chute_id}`` (the key): the E2E-capable
   instances, their ML-KEM-768 keys and single-use invocation nonces.
4. ``chute evidence`` (``--evidence-route chute``, the default): ``GET <e2e base>/chutes/
   {chute_id}/evidence?nonce=<64 hex>`` (no key): every instance's evidence in one call, under
   one fresh random nonce, which each listed key is bound to (I4;
   ``chutes_sandboxes.e2ee.chute_evidence`` maps the entries to the listed
   instances). ``--evidence-route instance`` asks each instance's own route instead.
5. For each listed instance (at most ``--max-instances``):
   - ``evidence``: the entry naming it in the chute's evidence; for an instance the chute's
     evidence does not name at all (it appeared later), or with ``--evidence-route instance``,
     ``GET <e2e base>/instances/{instance_id}/evidence?nonce=<64 hex>`` (the key), with a fresh
     random nonce per instance. An instance Chutes names as failed or excluded is unavailable;
   - ``collateral``: Intel's DCAP collateral for the quote (chutes-attest's collateral seam,
     ``--collateral-source``, Intel PCS by default);
   - ``gpu``: NVIDIA's verdict on the instance's GPUs, asked of NVIDIA's Remote Attestation
     Service directly: ``POST https://nras.attestation.nvidia.com/v4/attest/gpu`` (no key) with
     every GPU's evidence under the GPU nonce (``chutes_sandboxes.e2ee.nras``): REPORTDATA[0:32]
     of the quote, or n for VM image 1.6.0's bound evidence (``checks.gpu_nonce``).
6. ``gpu keys``: ``GET https://nras.attestation.nvidia.com/.well-known/jwks.json`` (no key), once,
   after every instance's NRAS call: NVIDIA's key set, which the answers are verified under (a set
   fetched after them names every key they were signed with).
7. For each instance with evidence, ``I1`` .. ``I7`` and ``instance``: the instance checks,
   computed offline from the bytes above (``chutes_sandboxes.e2ee.checks``), and the instance's
   verdict. I7 checks NVIDIA's answer in this process with chutes-api nv-attest's own code under
   the rule for the GPUs' architecture (``ppcie-per-gpu`` for Hopper, ``nvle`` for Blackwell,
   any other refused) and the matched measurement row's GPU count.
8. ``chat``: one non-streaming chat completion (the message "ok", ``max_tokens`` 1) end-to-end
   encrypted to the first instance whose verdict is ``pass``, sent as
   ``POST <e2e base>/e2e/invoke`` (the key), and its reply decrypted. When no instance passed,
   nothing is encrypted to any key (fail closed), unless
   ``--allow-unattested-call`` names the call "NOT ATTESTED". ``--no-call`` skips it.
9. ``I8``: the decrypted reply is a ``chat.completion`` naming the model: the model list's ``id``
   or its ``root`` (the line says which).
10. ``attested``: the summary.
11. With ``--probe``, these questions, one line each, after the
    check: whether ``llm.chutes.ai`` serves the measurement list (and the same bytes), the
    instance listing and the evidence, the chute-wide evidence route with and without the ``llm``
    host (on ``api.chutes.ai`` only with ``--evidence-route instance``: otherwise step 4 asked
    it), and evidence ``schema=2``. They never change the verdict or the exit status.

The key comes from the file ``--key-file`` names, never from the command line or the
environment; it is sent only as the ``Authorization`` header of the keyed requests above, and is
never printed, logged or saved. ``--save DIR`` writes every response body (and the decrypted
reply, the plaintext requests, the collateral and the verdicts) to DIR with an
``index.json`` naming each call; no request ``Authorization`` header and no key are written.
``--dry-run`` prints the exact URLs and steps and does nothing else.

Exit status: 0 when an instance passed I1-I7 and its encrypted call answered with a reply that
passed I8 (with ``--no-call``: when an instance passed), 1 otherwise, 2 for a usage or
configuration error (among them a key on the command line or the e2ee extra missing).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import os
import re
import stat
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from chutes_sandboxes.client import default_transport
from chutes_sandboxes.credentials import SITE_API_URL, URL_ENV, no_key
from chutes_sandboxes.e2ee import E2EE_EXTRA, E2EEError, nras
from chutes_sandboxes.e2ee.checks import (
    INSTANCE_CHECKS,
    InstanceVerdict,
    QuoteVerifier,
    binds_key,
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
    ListedInstance,
    Listing,
    ModelEntry,
    attestation_required,
    model_entry,
    parse_listing,
)
from chutes_sandboxes.e2ee.measurements import (
    MEASUREMENTS_PATH,
    MeasurementList,
    parse_measurements,
)
from chutes_sandboxes.e2ee.nonce import random_nonce

DEFAULT_E2E_BASE = "https://api.chutes.ai"
E2E_PATH = "/v1/chat/completions"
PROBE_MESSAGE = "ok"
# Where the instances' evidence comes from (module docstring, step 4): the chute-wide route, one
# keyless call for all instances, or each instance's own keyed route.
EVIDENCE_ROUTES = ("chute", "instance")
DEFAULT_EVIDENCE_ROUTE = "chute"
DEFAULT_COLLATERAL_SOURCE = "intel-pcs"
DEFAULT_MAX_INSTANCES = 5
EVIDENCE_TIMEOUT_FLOOR = 60.0  # the relay's evidence bound
CHAT_TIMEOUT_FLOOR = 180.0
GPU_TIMEOUT = 120.0  # the bound on one gpu_verdict call
# Re-list before the call when the listing's nonces are this close to expiring.
NONCE_MARGIN = 10.0
MAX_BODY = 16 * 1024 * 1024
MAX_KEY_FILE_BYTES = 4096
MAX_KEY_CHARS = 512
KEY_GRAMMAR = re.compile(r"^[\x21-\x7E]+$")
# What a Chutes API key or OAuth token looks like (chutes-api ``api/api_key/schemas.py``:
# ``cpk_<32 hex>.<32 hex>.<32 alnum>``; ``cak_`` OAuth tokens), anywhere in an argument.
KEY_LIKE = re.compile(r"(?i)(?:cpk|cak)_[A-Za-z0-9]|[0-9a-f]{32}\.[0-9a-f]{32}\.")
KEY_OPTIONS = ("--key", "--api-key", "--apikey", "--token", "--chutes-api-key")
RESPONSE_HEADERS_DROPPED = ("set-cookie",)
OK, FAIL, SKIPPED, INFO = "ok", "fail", "skipped", "info"


@dataclass(frozen=True)
class Line:
    """One check's result: ``<check>: <outcome>: <detail>``."""

    check: str
    outcome: str
    detail: str

    def __str__(self) -> str:
        return f"{self.check}: {self.outcome}: {self.detail}"


class E2EECheckError(Exception):
    """A usage or configuration error of the E2EE check (exit 2). The message never carries the
    key or a key file's contents."""


# ------------------------------------------------------------------------------------ the key


class ApiKey:
    """The Chutes API key read from ``--key-file``. Its repr and str never show it, and it is
    never pickled or copied into a record."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._value}"}

    def appears_in(self, data: bytes | str) -> bool:
        if isinstance(data, str):
            return self._value in data
        return self._value.encode("ascii") in data

    def __repr__(self) -> str:
        return "ApiKey(<not shown>)"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("an API key is never serialized")


def key_on_command_line(argv: Sequence[str]) -> int | None:
    """The 1-based position of the first argument that looks like a key or names a key option
    (``--key``, ``--api-key``, ...); None when there is none. The argument itself is never shown
    (argparse would echo an unknown argument)."""
    for index, arg in enumerate(argv, start=1):
        if KEY_LIKE.search(arg):
            return index
        name = arg.split("=", 1)[0].lower()
        if name in KEY_OPTIONS:
            return index
    return None


def read_key_file(path: str) -> ApiKey:
    """The key in ``path``: one line of printable ASCII without spaces (a trailing newline is
    allowed). Raises ``E2EECheckError`` saying what is wrong, never what the file holds."""
    try:
        info = os.stat(path)
    except FileNotFoundError:
        raise E2EECheckError("--key-file: no such file") from None
    except OSError as exc:
        raise E2EECheckError(f"--key-file: cannot be read ({type(exc).__name__})") from None
    if not stat.S_ISREG(info.st_mode):
        raise E2EECheckError("--key-file: not a regular file")
    if info.st_size > MAX_KEY_FILE_BYTES:
        raise E2EECheckError(f"--key-file: larger than {MAX_KEY_FILE_BYTES} bytes, not a key")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_KEY_FILE_BYTES + 1)
    except OSError as exc:
        raise E2EECheckError(f"--key-file: cannot be read ({type(exc).__name__})") from None
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise E2EECheckError("--key-file: not ASCII text") from None
    value = text.strip()
    if not value:
        raise E2EECheckError("--key-file: empty")
    if len(value) > MAX_KEY_CHARS or not KEY_GRAMMAR.match(value):
        raise E2EECheckError("--key-file: not one key (one line of printable ASCII without spaces)")
    return ApiKey(value)


# --------------------------------------------------------------------------- dependencies


CollateralFetcher = Callable[[bytes, str], Awaitable[tuple[Any, bytes]]]


@dataclass
class Deps:
    """What the check calls besides the HTTP transport (``client.default_transport``):
    ``verify_quote`` (None: chutes-attest's offline DCAP, check I3), ``fetch_collateral``
    (``(quote, source) -> (collateral JSON, its bytes)``), ``nvidia_policy`` (None: the packaged
    GPU appraisal policy, check I7), the clocks and the evidence nonce source."""

    verify_quote: QuoteVerifier | None
    fetch_collateral: CollateralFetcher
    nvidia_policy: Any = None
    now: Callable[[], dt.datetime] = field(default=lambda: dt.datetime.now(dt.UTC))
    monotonic: Callable[[], float] = field(default=time.monotonic)
    new_nonce: Callable[[], str] = field(default=random_nonce)


async def intel_collateral(quote: bytes, source: str) -> tuple[Any, bytes]:
    """Intel's DCAP collateral for ``quote`` through chutes-attest's one collateral seam
    (``tdx_verify._fetch_collateral``: Intel PCS, Phala's PCCS or an https:// PCCS), as the JSON
    document check I3 reads and its exact bytes."""
    from chutes_attest import tdx_verify

    collateral = await tdx_verify._fetch_collateral(
        quote, tdx_verify.resolve_collateral_source(source)
    )
    text = collateral.to_json()
    data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    return json.loads(data), data


def default_deps() -> Deps:
    """The real dependencies. Raises ``chutes_sandboxes.trust.MissingExtra`` when the e2ee extra
    is missing: pqcrypto for the envelope, chutes-attest and dcap-qvl for I3 and the collateral,
    PyJWT for I7's appraisal (whose packaged policy is loaded and its digest checked here)."""
    from chutes_sandboxes.e2ee import crypto
    from chutes_sandboxes.e2ee.checks import offline_quote_verifier
    from chutes_sandboxes.trust import MissingExtra

    try:
        crypto._mlkem()
    except E2EEError as exc:
        raise MissingExtra(str(exc)) from None
    offline_quote_verifier()
    nras.load_policies()
    return Deps(verify_quote=None, fetch_collateral=intel_collateral)


_DEPS_FACTORY: Callable[[], Deps] = default_deps


def deps() -> Deps:
    return _DEPS_FACTORY()


# ------------------------------------------------------------------------------ the saver


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9.]+", "-", text).strip("-")[:80] or "body"


class Saver:
    """``--save DIR``: each body as ``NN-<step>.<ext>`` and ``index.json`` naming every call.
    A body that carries the key is withheld (its digest and size are still named)."""

    def __init__(self, directory: Path | None, key: ApiKey) -> None:
        self.directory = directory
        self.key = key
        self.entries: list[dict[str, Any]] = []
        self.files = 0
        self._seq = 0

    @property
    def active(self) -> bool:
        return self.directory is not None

    def write(self, step: str, data: bytes, ext: str) -> dict[str, Any]:
        """Write ``data``; return what the index names of it."""
        self._seq += 1
        named: dict[str, Any] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "file": None,
        }
        if self.directory is None:
            return named
        if self.key.appears_in(data):
            named["withheld"] = "the body carries the API key"
            return named
        name = f"{self._seq:02d}-{_slug(step)}.{ext}"
        (self.directory / name).write_bytes(data)
        self.files += 1
        named["file"] = name
        return named

    def entry(self, **fields: Any) -> None:
        self.entries.append(fields)

    def finish(self, summary: dict[str, Any]) -> None:
        if self.directory is None:
            return
        text = json.dumps({**summary, "calls": self.entries}, indent=2, sort_keys=True)
        if self.key.appears_in(text):  # pragma: no cover - nothing written above carries it
            raise E2EECheckError("the index would carry the key; it was not written")
        (self.directory / "index.json").write_text(text + "\n", encoding="utf-8")
        self.files += 1


def prepare_save_dir(path: str) -> Path:
    """``--save DIR``: created when missing; refused when it exists and is not an empty
    directory (nothing is overwritten)."""
    target = Path(path)
    if target.exists():
        if not target.is_dir():
            raise E2EECheckError("--save: exists and is not a directory")
        if any(target.iterdir()):
            raise E2EECheckError("--save: the directory is not empty")
    else:
        target.mkdir(parents=True)
    return target


# ------------------------------------------------------------------------------ fetching


@dataclass
class Fetched:
    """One HTTP exchange: status (None when no answer), body, headers, timing, error."""

    step: str
    method: str
    url: str
    status: int | None
    body: bytes
    headers: dict[str, str]
    seconds: float
    at: dt.datetime
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == 200

    def url_for_line(self) -> str:
        """The URL without its query (a nonce)."""
        return self.url.split("?", 1)[0]

    def summary(self) -> str:
        if self.status is None:
            return f"{self.error} after {self.seconds:.2f} s"
        return f"HTTP {self.status} in {self.seconds:.2f} s, {len(self.body):,} bytes"


class _TooLarge(Exception):
    pass


STATUS_MEANINGS: dict[str, dict[int, str]] = {
    "default": {
        400: "refused as malformed",
        401: "the key was refused",
        402: "payment or quota refused",
        403: "the key has no access",
        404: "not found",
        429: "rate limited",
        502: "the provider's upstream failed",
        503: "the provider is unavailable",
        504: "the provider's upstream timed out",
    },
    "instances": {
        404: "chute not found, or no active E2E-capable instance",
    },
    "evidence": {
        400: "bad nonce, or not a TEE instance (evidence needs chutes >= 0.6.0)",
        403: "the key has no access to this instance",
        404: "instance not found",
        429: "rate limited (the evidence routes allow 60 a minute for all Chutes users together)",
        502: "the instance's attestation service did not answer",
    },
    "chute-evidence": {
        400: "bad nonce, or the chute is not TEE (evidence needs chutes >= 0.6.0)",
        404: "chute not found, or not public (the route is keyless only for a public chute)",
        429: "rate limited (the evidence routes allow 60 a minute for all Chutes users together)",
        502: "Chutes' attestation proxy could not be reached",
    },
    "nras": {
        400: "NRAS refused the request as malformed",
        404: "NRAS has no such route",
        429: "NRAS rate limited the request",
        500: "NRAS failed",
        502: "NRAS's upstream failed",
        503: "NRAS is unavailable",
    },
    "invoke": {
        400: "refused by the API or the instance (decryption, instance not of the chute, or "
        "chutes < 0.5.27 for a non-streaming call)",
        403: "the invocation nonce was refused (invalid, expired or used)",
        404: "instance or chute not found",
        410: "the instance is no longer active",
        429: "the instance is at capacity",
        502: "the instance failed or requires another key exchange",
        503: "the chute is disabled",
    },
}


def status_meaning(kind: str, status: int) -> str:
    if 200 <= status < 300:
        return "answered"
    meaning = STATUS_MEANINGS.get(kind, {}).get(status) or STATUS_MEANINGS["default"].get(status)
    if meaning:
        return meaning
    return "provider error" if status >= 500 else "unexpected status"


class Http:
    """The check's HTTP side: one client over ``client.default_transport()``, no redirects, the
    key only where asked, every exchange saved and indexed."""

    def __init__(self, client: httpx.AsyncClient, key: ApiKey, saver: Saver) -> None:
        self.client = client
        self.key = key
        self.saver = saver

    async def call(
        self,
        step: str,
        method: str,
        url: str,
        *,
        auth: bool,
        timeout: float,
        cap: int,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        ext: str = "json",
    ) -> Fetched:
        sent = {"Accept": "application/json", **(headers or {})}
        request = self.client.build_request(
            method,
            url,
            params=params,
            headers={**sent, **(self.key.headers() if auth else {})},
            content=content,
            timeout=httpx.Timeout(timeout, connect=self.client.timeout.connect),
        )
        at = dt.datetime.now(dt.UTC)
        started = time.monotonic()
        status: int | None = None
        body = b""
        answer_headers: dict[str, str] = {}
        error: str | None = None
        try:
            async with asyncio.timeout(timeout):
                response = await self.client.send(request, stream=True)
                try:
                    status = response.status_code
                    answer_headers = {
                        k.lower(): v
                        for k, v in response.headers.items()
                        if k.lower() not in RESPONSE_HEADERS_DROPPED
                    }
                    chunks: list[bytes] = []
                    size = 0
                    async for chunk in response.aiter_bytes():
                        size += len(chunk)
                        if size > cap:
                            raise _TooLarge
                        chunks.append(chunk)
                    body = b"".join(chunks)
                finally:
                    await response.aclose()
        except (TimeoutError, httpx.TimeoutException):
            status, error = None, f"no answer within {timeout:g} s"
        except _TooLarge:
            status, body, error = None, b"", f"an answer over {cap:,} bytes"
        except httpx.HTTPError as exc:
            status, error = None, f"no answer ({type(exc).__name__})"
        seconds = time.monotonic() - started
        fetched = Fetched(
            step, method, str(request.url), status, body, answer_headers, seconds, at, error
        )
        if any(self.key.appears_in(v) for v in answer_headers.values()):
            answer_headers = {k: "<withheld: carries the API key>" for k in answer_headers}
        saved = self.saver.write(step, body, ext) if status is not None else None
        self.saver.entry(
            step=step,
            kind="http",
            method=method,
            url=fetched.url,
            auth="key from --key-file" if auth else "none",
            request_headers={k: v for k, v in sent.items()},
            request_body=(
                {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
                if content is not None
                else None
            ),
            started_at=_iso(at),
            seconds=round(seconds, 3),
            status=status,
            error=error,
            response_headers=answer_headers,
            response_body=saved,
        )
        return fetched


def _iso(at: dt.datetime) -> str:
    return at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _printable(text: str, limit: int = 200) -> str:
    cleaned = "".join(ch if 0x20 <= ord(ch) < 0x7F else " " for ch in text)
    return " ".join(cleaned.split())[:limit]


def error_detail(fetched: Fetched, key: ApiKey) -> str:
    """The provider's ``detail`` (FastAPI) or message, short and printable; never the key."""
    try:
        value = json.loads(fetched.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        value = None
    detail = value.get("detail") if isinstance(value, dict) else None
    if detail is None and isinstance(value, dict):
        detail = value.get("message") or value.get("error")
    text = detail if isinstance(detail, str) else (json.dumps(detail) if detail else "")
    if not text:
        return ""
    if key.appears_in(text):
        return "<detail withheld: it carries the API key>"
    return _printable(text)


def failed_line(check: str, kind: str, fetched: Fetched, key: ApiKey) -> Line:
    if fetched.status is None:
        return Line(check, FAIL, f"{fetched.error} ({fetched.url_for_line()})")
    detail = error_detail(fetched, key)
    said = f": {detail}" if detail else ""
    return Line(
        check,
        FAIL,
        f"HTTP {fetched.status} ({status_meaning(kind, fetched.status)}{said}) in "
        f"{fetched.seconds:.2f} s",
    )


# ------------------------------------------------------------------------------ the check


@dataclass
class Options:
    """What the E2EE check was asked to do (``models._parser``'s ``check`` options)."""

    model: str
    api_base: str
    e2e_base: str
    timeout: float
    no_call: bool = False
    evidence_route: str = DEFAULT_EVIDENCE_ROUTE
    collateral_source: str = DEFAULT_COLLATERAL_SOURCE
    max_instances: int = DEFAULT_MAX_INSTANCES
    probe: bool = False
    allow_unattested_call: bool = False
    save: str | None = None
    key_file: str | None = None

    @property
    def llm_origin(self) -> str:
        url = httpx.URL(self.api_base)
        port = f":{url.port}" if url.port else ""
        return f"{url.scheme}://{url.host}{port}"

    @property
    def evidence_timeout(self) -> float:
        return max(self.timeout, EVIDENCE_TIMEOUT_FLOOR)

    @property
    def chat_timeout(self) -> float:
        return max(self.timeout, CHAT_TIMEOUT_FLOOR)


def chat_body(model: str) -> bytes:
    """The plaintext request the check encrypts: one user message "ok", one output token."""
    return json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": PROBE_MESSAGE}],
            "max_tokens": 1,
            "stream": False,
        }
    ).encode("utf-8")


def dry_run_lines(options: Options, site: str | None) -> list[str]:
    """The exact URLs and steps of an E2EE check, with nothing sent, written or read."""
    e2e, llm = options.e2e_base, options.llm_origin
    gpu = (
        f"POST {nras.NRAS_ATTEST_URL} (no key, Content-Type: application/json) for each instance "
        "with evidence: every GPU's evidence and certificate under the GPU nonce (REPORTDATA[0:32] "
        "of its quote, or n for VM image 1.6.0's bound evidence), "
        f"claims version {nras.CLAIMS_VERSION} (NVIDIA SDK 2.7.3's request form), or "
        f"{nras.VERSIONED_CLAIMS_VERSION} when their reports have NVIDIA's versioned layout; then GET "
        f"{nras.NRAS_JWKS_URL} (no key) once, after the last of them: NVIDIA's key set"
    )
    own_route = (
        f"GET {e2e}/instances/<instance_id>/evidence?nonce=<64 hex, fresh for each instance> (key)"
    )
    evidence = (
        f"GET {e2e}{CHUTE_EVIDENCE_PATH.format(chute_id='<chute_id from step 1>')}?nonce=<64 hex, "
        "fresh> (no key): every instance's evidence in one call; a listed instance it names "
        f"nowhere gets {own_route}; at most {options.max_instances} listed instances are checked"
        if options.evidence_route == "chute"
        else f"{own_route}, for each listed instance, at most {options.max_instances}"
    )
    call = (
        "skipped (--no-call)"
        if options.no_call
        else f"POST {e2e}/e2e/invoke (key) with X-Chute-Id: <chute_id>, X-Instance-Id: "
        "<instance_id>, X-E2E-Nonce: <a listed nonce>, X-E2E-Stream: false, X-E2E-Path: "
        f"{E2E_PATH}, Content-Type: application/octet-stream; body: the E2EE blob of "
        f"{chat_body(options.model).decode()} to the first instance that passed I1-I7 "
        + (
            "(when none passed, the instance closest to passing, a no-verdict before a "
            "refusal, labelled NOT ATTESTED: --allow-unattested-call)"
            if options.allow_unattested_call
            else "(none passed: nothing is sent)"
        )
        + "; the listing is fetched again first when its nonces are within "
        f"{NONCE_MARGIN:g} s of expiring"
    )
    lines = [
        "dry-run: nothing is sent, no file is written and the key file is not read",
        "step 0 listing: "
        + (
            f"GET {site}/v1/models (CHUTES_SANDBOX_TOKEN, CHUTES_VMS_API_KEY or your saved key): "
            "the site lists the model"
            if site
            else f"skipped ({no_key(os.environ.get(URL_ENV) or SITE_API_URL)})"
        ),
        f"step 1 model: GET {options.api_base}/models (no key): the model's chute_id and "
        "confidential_compute (a model that is not a Chutes TEE model stops here)",
        f"step 2 measurements: GET {e2e}{MEASUREMENTS_PATH} (no key): Chutes' published TEE "
        "measurement list, recorded with its sha256, via direct",
        f"step 3 instances: GET {e2e}/e2e/instances/<chute_id from step 1> (key)",
        f"step 4 evidence: {evidence}",
        f"step 5 collateral: Intel DCAP collateral for each quote from "
        f"{options.collateral_source} (chutes-attest's collateral seam, dcap-qvl)",
        f"step 6 gpu: {gpu}",
        "step 7 checks: I1-I7 for each instance, offline (I3: chutes-attest offline DCAP over "
        "the step-5 collateral; I6: the step-2 list; I7: NVIDIA's step-6 answer verified under "
        f"its key set and appraised with chutes-api nv-attest's policy (sha256 "
        f"{nras.POLICY_SHA256[:16]}..., or {nras.VERSIONED_POLICY_SHA256[:16]}... for claims "
        f"{nras.VERSIONED_CLAIMS_VERSION}) under the rule for the GPUs' architecture (HOPPER: "
        f"{nras.PPCIE_PER_GPU_MODE}, BLACKWELL: {nras.NVLE_MODE}), the matched row's GPU count, "
        "switch evidence absent)",
        f"step 8 chat: {call}",
        "step 9 I8: the decrypted reply is a chat.completion naming the model (the list's id or "
        "its root)",
    ]
    if options.probe:
        chute_probe = (
            f"GET {e2e}/chutes/<chute_id>/evidence?nonce=<fresh> (no key); "
            if options.evidence_route == "instance"
            else ""
        )
        lines.append(
            f"step 10 probe: GET {llm}{MEASUREMENTS_PATH} (no key); GET "
            f"{llm}/e2e/instances/<chute_id> (key); GET {llm}/instances/<instance_id>/evidence?"
            f"nonce=<fresh> (key); {chute_probe}"
            f"GET {llm}/chutes/<chute_id>/evidence?nonce=<fresh> (no key); GET "
            f"{e2e}/instances/<instance_id>/evidence?nonce=<fresh>&schema=2 (key)"
        )
    if options.save:
        lines.append(
            f"save: every response body, the plaintext requests, the decrypted reply, the "
            f"collateral and the verdicts to {options.save} (index.json); "
            "never the key or an Authorization header"
        )
    if options.key_file:
        exists = "exists" if os.path.isfile(options.key_file) else "missing"
        lines.append(f"key file: {options.key_file} ({exists}; not read)")
    return lines


@dataclass
class InstanceResult:
    """One listed instance's evidence and checks. ``route``: ``chute`` (an entry of the chute's
    evidence, ``nonce`` that call's) or ``instance`` (its own route, ``evidence`` that answer).
    Between steps 5 and 7 it holds what the checks read: the evidence instant ``at``, the
    collateral, the NRAS exchange (``gpu_request``, ``gpu_fetched`` and ``gpu_answered_at``, the
    check's clock when NRAS answered: a token must not have expired by then) and, for the chute
    route, the chute the evidence was asked for (``chute_id_asked``). ``checked``: whether it goes
    to step 7 (it has evidence)."""

    listed: ListedInstance
    nonce: str
    evidence: Fetched | None = None
    parsed: Evidence | None = None
    verdict: InstanceVerdict | None = None
    gpu: nras.GpuVerdict | None = None
    route: str = "instance"
    checked: bool = False
    at: dt.datetime | None = None
    collateral: Any = None
    gpu_request: bytes | None = None
    gpu_fetched: Fetched | None = None
    gpu_answered_at: dt.datetime | None = None
    chute_id_asked: str | None = None

    @property
    def admitted(self) -> bool:
        return self.verdict is not None and self.verdict.admitted


@dataclass
class ChuteCall:
    """The chute-wide evidence call: its nonce, its answer, when it answered, and the parsed
    answer (None when it failed or was refused)."""

    nonce: str
    fetched: Fetched
    at: dt.datetime
    parsed: ChuteEvidence | None = None


def _price(body: bytes, model: str) -> tuple[float | None, float | None]:
    """The model list entry's price per million input and output tokens in USD (chutes-api
    ``get_and_store_llm_details``), when it carries one."""
    try:
        value = json.loads(body.decode("utf-8"))
        entry = next(e for e in value["data"] if isinstance(e, dict) and e.get("id") == model)
        price = entry.get("price") or {}
        out = []
        for side in ("input", "output"):
            usd = (price.get(side) or {}).get("usd")
            out.append(
                float(usd) if isinstance(usd, (int, float)) and not isinstance(usd, bool) else None
            )
        return out[0], out[1]
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, StopIteration, AttributeError):
        return None, None


def _gpu_architectures(evidence: Evidence) -> str:
    names = sorted({str(g.get("arch")) for g in evidence.gpu_evidence})
    return ", ".join(names) if names else "none"


class Check:
    """One E2EE check run (module docstring)."""

    def __init__(
        self,
        options: Options,
        key: ApiKey,
        dependencies: Deps,
        emit: Callable[[Line], None],
    ) -> None:
        self.options = options
        self.key = key
        self.deps = dependencies
        self.emit_line = emit
        self.lines: list[Line] = []
        self.saver = Saver(prepare_save_dir(options.save) if options.save else None, key)
        self._http: Http | None = None
        self.price: tuple[float | None, float | None] = (None, None)
        self.measurements_fetched: Fetched | None = None
        self.listed_at = 0.0
        self.used_nonces: set[str] = set()
        self.summary: dict[str, Any] = {
            "tool": "python -m chutes_sandboxes.models check --e2ee",
            "model": options.model,
            "api_base": options.api_base,
            "e2e_base": options.e2e_base,
            "started_at": _iso(dependencies.now()),
            "nonces": {},
            "verdicts": {},
            "gpu": {},
        }

    @property
    def http(self) -> Http:
        assert self._http is not None, "the HTTP client exists only while run() runs"
        return self._http

    def emit(self, check: str, outcome: str, detail: str) -> Line:
        return self.put(Line(check, outcome, detail))

    def put(self, line: Line) -> Line:
        self.lines.append(line)
        self.emit_line(line)
        return line

    def derived(self, step: str, data: bytes, ext: str, **fields: Any) -> dict[str, Any]:
        saved = self.saver.write(step, data, ext)
        self.saver.entry(step=step, kind="derived", body=saved, **fields)
        return saved

    async def run(self) -> bool:
        async with httpx.AsyncClient(
            transport=default_transport(),
            timeout=httpx.Timeout(self.options.timeout),
            follow_redirects=False,
        ) as client:
            self._http = Http(client, self.key, self.saver)
            try:
                return await self._run()
            finally:
                self.summary["finished_at"] = _iso(self.deps.now())
                self.summary["lines"] = [str(line) for line in self.lines]
                self.saver.finish(self.summary)
                if self.saver.active:
                    self.emit(
                        "saved",
                        OK,
                        f"{self.saver.files} files in {self.options.save} (index.json names "
                        "each call; no key, no Authorization header)",
                    )

    def _not_attested(self, reason: str) -> bool:
        self.emit("attested", "no", reason)
        self.summary["attested"] = False
        return False

    async def _run(self) -> bool:
        o = self.options
        # 1. The model list.
        listed = await self.http.call(
            "model-list", "GET", f"{o.api_base}/models", auth=False, timeout=o.timeout, cap=MAX_BODY
        )
        if not listed.ok:
            self.put(failed_line("model", "default", listed, self.key))
            return self._not_attested("Chutes' model list could not be read")
        try:
            entry = model_entry(listed.body, o.model)
            required = attestation_required(entry)
        except E2EEError as exc:
            self.emit("model", FAIL, f"{exc} ({exc.code})")
            return self._not_attested("the model's entry in Chutes' model list was refused")
        if not required:
            self.emit(
                "model",
                FAIL,
                f"{o.model} is not a Chutes TEE model (confidential_compute "
                f"{str(entry.confidential_compute).lower()}): --e2ee checks TEE models only",
            )
            return self._not_attested("not a Chutes TEE model")
        price_in, price_out = _price(listed.body, o.model)
        self.price = (price_in, price_out)
        price = (
            f", ${price_in:g} in / ${price_out:g} out per million tokens"
            if price_in is not None and price_out is not None
            else ""
        )
        self.emit(
            "model",
            OK,
            f"{o.model} is chute {entry.chute_id} (confidential_compute "
            f"{str(entry.confidential_compute).lower()}, root {entry.root!r}, context "
            f"{entry.context_length}{price}): E2EE with attestation required",
        )
        self.summary["model_entry"] = {
            "id": entry.id,
            "chute_id": entry.chute_id,
            "confidential_compute": entry.confidential_compute,
            "root": entry.root,
            "context_length": entry.context_length,
        }
        # 2. Chutes' measurement list.
        measurements = await self._measurements()
        # 3. The instance listing.
        assert entry.chute_id is not None  # attestation_required refuses a TEE model without one
        listing = await self._listing(entry.chute_id, "instances")
        if listing is None:
            return self._not_attested("no instance listing")
        # 4. The evidence: the chute's, one keyless call for all instances, or each instance's.
        # 5. Each instance's evidence, collateral and NVIDIA's answer on its GPUs.
        results = []
        checked = listing.instances[: o.max_instances]
        if o.evidence_route == "chute":
            call = await self._chute_evidence(entry.chute_id, listing, checked)
            for listed_instance in checked:
                results.append(await self._from_chute(listed_instance, call))
        else:
            for listed_instance in checked:
                results.append(await self._instance(listed_instance))
        # 6. NVIDIA's key set, once, after every answer it verifies.
        keys = await self._gpu_keys(results)
        # 7. Each instance's checks.
        for result in results:
            if result.checked:
                self._decide(entry, listing, result, measurements, keys)
        admitted = [r for r in results if r.admitted]
        # 8. The call.
        chosen: InstanceResult | None = admitted[0] if admitted else None
        attested = chosen is not None
        if chosen is None and o.allow_unattested_call and results and not o.no_call:
            ranked = sorted(
                results,
                key=lambda r: {"unavailable": 0, "fail": 1}.get(
                    r.verdict.verdict if r.verdict else "", 2
                ),
            )
            chosen = ranked[0]
        reply_ok = False
        if o.no_call:
            self.emit("chat", SKIPPED, "--no-call")
        elif chosen is None:
            self.emit(
                "chat",
                FAIL,
                "no instance passed I1-I7, so nothing was encrypted to any key (fail closed; "
                "--allow-unattested-call sends the call anyway, labelled NOT ATTESTED)",
            )
        else:
            reply_ok = await self._chat(entry, listing, chosen, attested)
        # 10. The summary.
        if chosen is not None and attested:
            ok = reply_ok or o.no_call
            self._attested_line(chosen, measurements, called=not o.no_call, reply_ok=reply_ok)
        else:
            reasons = "; ".join(
                f"{r.listed.instance_id}: {r.verdict.verdict if r.verdict else 'no evidence'}"
                for r in results
            )
            self._not_attested(f"no instance passed I1-I7 ({reasons or 'none listed'})")
            ok = False
        if o.probe:
            await self._probe(entry, listing, measurements)
        return ok

    async def _measurements(self) -> MeasurementList | None:
        o = self.options
        fetched = await self.http.call(
            "measurements",
            "GET",
            f"{o.e2e_base}{MEASUREMENTS_PATH}",
            auth=False,
            timeout=o.timeout,
            cap=MAX_BODY,
        )
        self.measurements_fetched = fetched
        if not fetched.ok:
            self.put(failed_line("measurements", "default", fetched, self.key))
            return None
        try:
            measurements = parse_measurements(fetched.body, via="direct")
        except E2EEError as exc:
            self.emit("measurements", FAIL, f"{exc} ({exc.code}); I6 cannot pass")
            return None
        self.summary["measurements"] = measurements.record()
        self.emit(
            "measurements",
            OK,
            f"{len(measurements.rows)} rows, sha256 {measurements.sha256[:16]}..., "
            f"{len(measurements.raw):,} bytes, via {measurements.via} ({fetched.url}) in "
            f"{fetched.seconds:.2f} s",
        )
        return measurements

    async def _listing(self, chute_id: str, step: str) -> Listing | None:
        o = self.options
        fetched = await self.http.call(
            step,
            "GET",
            f"{o.e2e_base}/e2e/instances/{chute_id}",
            auth=True,
            timeout=o.timeout,
            cap=MAX_BODY,
        )
        if not fetched.ok:
            self.put(failed_line(step, "instances", fetched, self.key))
            return None
        try:
            listing = parse_listing(fetched.body, chute_id)
        except E2EEError as exc:
            self.emit(step, FAIL, f"{exc} ({exc.code})")
            return None
        if not listing.instances:
            self.emit(step, FAIL, "the listing names no E2E-capable instance")
            return None
        self.listed_at = self.deps.monotonic()
        self.used_nonces = set()
        nonces = sorted({len(i.nonces) for i in listing.instances})
        self.emit(
            step,
            OK,
            f"{len(listing.instances)} E2E-capable instances "
            f"({', '.join(i.instance_id for i in listing.instances)}), "
            f"{'/'.join(map(str, nonces))} nonces each, valid {listing.nonce_expires_in} s, in "
            f"{fetched.seconds:.2f} s",
        )
        return listing

    async def _chute_evidence(
        self, chute_id: str, listing: Listing, checked: Sequence[ListedInstance]
    ) -> ChuteCall:
        """Step 4: the chute's evidence, one keyless call under one fresh nonce."""
        o = self.options
        nonce = self.deps.new_nonce()
        self.summary["nonces"]["chute"] = nonce
        fetched = await self.http.call(
            "chute-evidence",
            "GET",
            f"{o.e2e_base}{CHUTE_EVIDENCE_PATH.format(chute_id=chute_id)}",
            auth=False,
            timeout=o.evidence_timeout,
            cap=MAX_CHUTE_EVIDENCE_BYTES,
            params={"nonce": nonce},
        )
        call = ChuteCall(nonce=nonce, fetched=fetched, at=self.deps.now())
        if not fetched.ok:
            self.put(failed_line("chute evidence", "chute-evidence", fetched, self.key))
            return call
        try:
            call.parsed = parse_chute_evidence(fetched.body, chute_id)
        except E2EEError as exc:
            self.emit("chute evidence", FAIL, f"{fetched.summary()}, refused: {exc} ({exc.code})")
            return call
        parsed = call.parsed
        statuses = [parsed.status(item.instance_id) for item in checked]
        unlisted = parsed.unlisted(listing)
        self.summary["chute_evidence"] = parsed.record()
        missing = statuses.count("missing")
        others = statuses.count("failed") + statuses.count("excluded")
        detail = (
            f"{fetched.summary()}, no key; {len(parsed.entries)} entries for chute {chute_id} "
            f"({len(parsed.failed_instance_ids)} failed, {len(parsed.excluded_instance_ids)} "
            f"excluded); {statuses.count('entry')} of the {len(checked)} listed instances checked "
            "are covered"
        )
        if others:
            detail += f", {others} named failed or excluded (unavailable)"
        if missing:
            detail += f", {missing} named nowhere (their own evidence follows)"
        if unlisted:
            detail += f"; {len(unlisted)} entries name instances the listing does not (not used)"
        self.emit("chute evidence", OK, detail)
        return call

    async def _from_chute(self, listed: ListedInstance, call: ChuteCall) -> InstanceResult:
        """Step 5 for one listed instance over the chute's evidence (``chute_evidence``'s
        mapping): its entry, else unavailable (failed, excluded, or no usable answer), else (named
        nowhere) its own route."""
        iid = listed.instance_id
        result = InstanceResult(listed=listed, nonce=call.nonce, route="chute")
        parsed = call.parsed
        status = parsed.status(iid) if parsed is not None else None
        if status == "missing":
            return await self._instance(listed, note="not in the chute's evidence")
        if parsed is None or status in ("failed", "excluded"):
            said = {
                None: "no chute evidence",
                "failed": "Chutes could not fetch its evidence (failed_instance_ids)",
                "excluded": "Chutes left it out of the chute's evidence (excluded_instance_ids)",
            }[status]
            if parsed is not None:
                self.emit(f"evidence {iid}", "unavailable", said)
            self.emit(f"instance {iid}", "unavailable", f"{said}, so no check ran")
            self.summary["verdicts"][iid] = {"verdict": "unavailable", "detail": said}
            return result
        evidence = parsed.entry(iid)
        position = parsed.index(iid)
        assert evidence is not None and position is not None
        result.parsed = evidence
        self.emit(
            f"evidence {iid}",
            OK,
            f"entry {position + 1} of the chute's evidence; {self._evidence_said(evidence, iid)}",
        )
        result.chute_id_asked = parsed.chute_id
        return await self._gather(result, at=call.at)

    @staticmethod
    def _evidence_said(ev: Evidence, iid: str) -> str:
        signed = (
            "a signed attested body" if ev.attested_body is not None else "no signed attested body"
        )
        named = "names" if ev.instance_id == iid else f"names {ev.instance_id!r}, not"
        return (
            f"TDX quote v{ev.quote.version}, {len(ev.gpu_evidence)} GPUs "
            f"({_gpu_architectures(ev)}), {signed}; the document {named} the instance"
        )

    async def _instance(self, listed: ListedInstance, *, note: str = "") -> InstanceResult:
        """Step 5 for one listed instance over its own evidence route (the key, a fresh nonce)."""
        o = self.options
        iid = listed.instance_id
        result = InstanceResult(listed=listed, nonce=self.deps.new_nonce())
        self.summary["nonces"][iid] = result.nonce
        fetched = await self.http.call(
            f"evidence-{iid}",
            "GET",
            f"{o.e2e_base}/instances/{iid}/evidence",
            auth=True,
            timeout=o.evidence_timeout,
            cap=MAX_BODY,
            params={"nonce": result.nonce},
        )
        at = self.deps.now()
        result.evidence = fetched
        why = f" ({note}: its own route)" if note else ""
        if not fetched.ok:
            failed = failed_line(f"evidence {iid}", "evidence", fetched, self.key)
            self.put(Line(failed.check, failed.outcome, failed.detail + why))
            self.emit(f"instance {iid}", "unavailable", "no evidence, so no check ran")
            self.summary["verdicts"][iid] = {"verdict": "unavailable", "detail": "no evidence"}
            return result
        try:
            result.parsed = parse_evidence(fetched.body)
        except E2EEError as exc:
            self.emit(
                f"evidence {iid}",
                FAIL,
                f"{fetched.summary()}{why}, refused: {exc} ({exc.code})",
            )
        if result.parsed is not None:
            self.emit(
                f"evidence {iid}",
                OK,
                f"{fetched.summary()}{why}; {self._evidence_said(result.parsed, iid)}",
            )
        return await self._gather(result, at=at)

    async def _gather(self, result: InstanceResult, *, at: dt.datetime) -> InstanceResult:
        """The rest of step 5 for an instance with evidence: the collateral and NVIDIA's answer
        on its GPUs, kept for step 7."""
        iid = result.listed.instance_id
        result.checked = True
        result.at = at
        result.collateral = await self._collateral(iid, result.parsed)
        if result.parsed is not None:
            await self._gpu(iid, result)
        return result

    def _decide(
        self,
        entry: ModelEntry,
        listing: Listing,
        result: InstanceResult,
        measurements: MeasurementList | None,
        keys: nras.GpuKeys | None,
    ) -> None:
        """Step 7 for one instance: I1-I7 over its evidence, the per-instance answer's bytes
        (``result.evidence``) or the chute's entry (``result.parsed``, ``chute_id_asked``)."""
        iid = result.listed.instance_id
        assert result.at is not None
        own_route = result.route == "instance" and result.evidence is not None
        verdict = verify_instance(
            model=entry,
            listing=listing,
            instance_id=iid,
            evidence_body=result.evidence.body if own_route and result.evidence else None,
            evidence=None if own_route else result.parsed,
            chute_id_asked=result.chute_id_asked,
            requested_nonce=result.nonce,
            expected_nonce=result.nonce,
            collateral=result.collateral,
            measurements=measurements,
            gpu=self._gpu_answer(result, keys),
            at=result.at,
            verify_quote=self.deps.verify_quote,
            nvidia_policy=self.deps.nvidia_policy,
        )
        result.verdict = verdict
        result.gpu = verdict.gpu
        for check_id in INSTANCE_CHECKS:
            item = verdict.checks[check_id]
            self.emit(f"{check_id} {iid}", item.result, item.detail)
        self.emit(f"instance {iid}", verdict.verdict, verdict.detail)
        outcome = verdict.outcome()
        outcome["evidence_route"] = result.route
        self.summary["verdicts"][iid] = outcome
        self.derived(
            f"verdict-{iid}",
            json.dumps(outcome, indent=2, sort_keys=True).encode(),
            "json",
            instance_id=iid,
        )

    @staticmethod
    def _gpu_answer(result: InstanceResult, keys: nras.GpuKeys | None) -> nras.GpuAnswer | None:
        """The instance's NRAS exchange as I7 reads it; None when none was asked."""
        fetched, answered = result.gpu_fetched, result.gpu_answered_at
        if fetched is None or result.gpu_request is None or answered is None:
            return None
        return nras.GpuAnswer(
            request=result.gpu_request,
            status=fetched.status,
            body=fetched.body,
            answered_at=int(answered.timestamp()),
            keys=keys,
            error=fetched.error,
        )

    async def _collateral(self, iid: str, evidence: Evidence | None) -> Any:
        if evidence is None:
            return None
        o = self.options
        started = time.monotonic()
        try:
            async with asyncio.timeout(o.timeout):
                collateral, data = await self.deps.fetch_collateral(
                    evidence.quote.raw, o.collateral_source
                )
        except TimeoutError:
            self.emit(
                f"collateral {iid}",
                "unavailable",
                f"no collateral from {o.collateral_source} within {o.timeout:g} s; I3 stays unproven",
            )
            return None
        except Exception as exc:  # noqa: BLE001 - any failure leaves I3 unproven, never passed
            self.emit(
                f"collateral {iid}",
                "unavailable",
                f"no collateral from {o.collateral_source} ({type(exc).__name__}: "
                f"{_printable(str(exc))}); I3 stays unproven",
            )
            return None
        seconds = time.monotonic() - started
        self.derived(
            f"collateral-{iid}",
            data,
            "json",
            instance_id=iid,
            source=o.collateral_source,
            seconds=round(seconds, 3),
        )
        from chutes_sandboxes.e2ee.checks import collateral_dates

        dates = collateral_dates(collateral) or {}
        tcb = dates.get("tcb_info") or {}
        self.emit(
            f"collateral {iid}",
            OK,
            f"from {o.collateral_source} in {seconds:.2f} s; TCB info issued "
            f"{tcb.get('issue_date')}, next update {tcb.get('next_update')}, evaluation data "
            f"number {tcb.get('evaluation_data_number')}",
        )
        return collateral

    async def _gpu(self, iid: str, result: InstanceResult) -> None:
        """Step 5's ``gpu``: NVIDIA's answer on the instance's GPUs (``nras``), asked under the
        GPU reports' nonce (``checks.gpu_nonce``: REPORTDATA[0:32] of its quote, or n in the VM
        image 1.6.0 form); I7 checks it in step 7."""
        evidence = result.parsed
        assert evidence is not None
        nonce = gpu_nonce(evidence, result.nonce, result.listed.e2e_pubkey)
        try:
            request = nras.gpu_request(evidence.gpu_evidence, nonce)
        except E2EEError as exc:
            self.emit(f"gpu {iid}", FAIL, f"not asked: the GPU evidence is refused: {exc}")
            self.summary["gpu"][iid] = {"asked": False, "detail": str(exc)[:300]}
            return
        self.derived(
            f"gpu-request-{iid}",
            request,
            "json",
            instance_id=iid,
            note="the NRAS request body sent below",
        )
        fetched = await self.http.call(
            f"gpu-{iid}",
            "POST",
            nras.NRAS_ATTEST_URL,
            auth=False,
            timeout=GPU_TIMEOUT,
            cap=nras.MAX_ANSWER_BYTES,
            headers={"Content-Type": "application/json"},
            content=request,
        )
        result.gpu_request = request
        result.gpu_fetched = fetched
        result.gpu_answered_at = self.deps.now()
        self.summary["gpu"][iid] = {
            "asked": True,
            "nonce": nonce,
            "status": fetched.status,
            "request_sha256": hashlib.sha256(request).hexdigest(),
        }
        gpus = len(evidence.gpu_evidence)
        where = (
            "REPORTDATA[0:32]"
            if nonce == evidence.quote.report_data[:32].hex()
            else "n (the VM image 1.6.0 form)"
        )
        if not fetched.ok:
            failed = failed_line(f"gpu {iid}", "nras", fetched, self.key)
            self.put(Line(failed.check, "unavailable", failed.detail + "; I7 stays unproven"))
            return
        self.emit(
            f"gpu {iid}",
            OK,
            f"NRAS answered {fetched.summary()} for {gpus} GPUs under {where} "
            f"{nonce[:16]}... (no key; checked in step 7)",
        )

    async def _gpu_keys(self, results: Sequence[InstanceResult]) -> nras.GpuKeys | None:
        """Step 6: NVIDIA's key set, once, after the answers (None when there is no answer to
        verify, or the set could not be read: I7 then stays unproven)."""
        if not any(r.gpu_fetched is not None and r.gpu_fetched.ok for r in results):
            self.emit("gpu keys", SKIPPED, "no NRAS answer to verify")
            return None
        fetched = await self.http.call(
            "gpu-keys",
            "GET",
            nras.NRAS_JWKS_URL,
            auth=False,
            timeout=self.options.timeout,
            cap=nras.MAX_KEYS_BYTES,
        )
        if not fetched.ok:
            failed = failed_line("gpu keys", "default", fetched, self.key)
            self.put(Line(failed.check, "unavailable", failed.detail + "; I7 stays unproven"))
            return None
        try:
            keys = nras.parse_gpu_keys(fetched.body)
        except E2EEError as exc:
            self.emit("gpu keys", "unavailable", f"{exc} ({exc.code}); I7 stays unproven")
            return None
        self.summary["gpu_keys"] = {
            "sha256": keys.sha256,
            "bytes": len(keys.raw),
            "keys": keys.count,
        }
        self.emit(
            "gpu keys",
            OK,
            f"NVIDIA's key set: {keys.count} keys, {len(keys.raw):,} bytes, sha256 "
            f"{keys.sha256[:16]}... ({fetched.url}) in {fetched.seconds:.2f} s",
        )
        return keys

    def _nonce_for(self, listing: Listing, iid: str) -> str | None:
        listed = listing.instance(iid)
        if listed is None:
            return None
        for token in listed.nonces:
            if token not in self.used_nonces:
                return token
        return None

    async def _chat(
        self, entry: ModelEntry, listing: Listing, chosen: InstanceResult, attested: bool
    ) -> bool:
        from chutes_sandboxes.e2ee import crypto

        o = self.options
        iid = chosen.listed.instance_id
        assert entry.chute_id is not None
        expires = self.listed_at + listing.nonce_expires_in - NONCE_MARGIN
        token = self._nonce_for(listing, iid)
        if self.deps.monotonic() >= expires or token is None:
            fresh = await self._listing(entry.chute_id, "instances-again")
            again = fresh.instance(iid) if fresh is not None else None
            if again is None or again.e2e_pubkey != chosen.listed.e2e_pubkey:
                self.emit(
                    "chat",
                    FAIL,
                    f"the listing's nonces expired and a fresh listing does not name instance "
                    f"{iid} with the key its evidence bound; nothing was sent",
                )
                return False
            assert fresh is not None
            listing = fresh
            token = self._nonce_for(listing, iid)
            if token is None:
                self.emit("chat", FAIL, f"the fresh listing gives instance {iid} no nonce")
                return False
        self.used_nonces.add(token)
        body = chat_body(o.model)
        self.derived(
            "chat-request-plaintext",
            body,
            "json",
            note="the plaintext request before "
            "encryption; the response key is added inside the encryption only",
        )
        try:
            request = crypto.build_request(chosen.listed.e2e_pubkey, body)
        except E2EEError as exc:
            self.emit("chat", FAIL, f"the request could not be encrypted: {exc} ({exc.code})")
            return False
        label = "attested" if attested else "NOT ATTESTED: --allow-unattested-call"
        fetched = await self.http.call(
            "invoke",
            "POST",
            f"{o.e2e_base}/e2e/invoke",
            auth=True,
            timeout=o.chat_timeout,
            cap=crypto.MAX_BLOB_BYTES,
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
            ext="bin",
        )
        if not fetched.ok:
            self.put(failed_line("chat", "invoke", fetched, self.key))
            return False
        try:
            plaintext = request.decrypt(fetched.body)
        except E2EEError as exc:
            self.emit(
                "chat",
                FAIL,
                f"HTTP 200 in {fetched.seconds:.2f} s from instance {iid} ({label}), but the reply "
                f"was refused: {exc} ({exc.code})",
            )
            return False
        self.derived("chat-reply-decrypted", plaintext, "json", instance_id=iid)
        usage = self._usage(plaintext)
        self.emit(
            "chat",
            OK,
            f"HTTP 200 in {fetched.seconds:.2f} s from instance {iid} ({label}); request blob "
            f"{request.ciphertext_bytes:,} bytes (sha256 {request.ciphertext_sha256[:16]}...), "
            f"reply blob {len(fetched.body):,} bytes, decrypted (AEAD ok) to {len(plaintext):,} "
            f"bytes{usage}",
        )
        return self._i8(entry, plaintext)

    def _usage(self, plaintext: bytes) -> str:
        try:
            usage = json.loads(plaintext.decode("utf-8")).get("usage") or {}
            prompt, completion = int(usage["prompt_tokens"]), int(usage["completion_tokens"])
        except (UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError):
            return ""
        price_in, price_out = self.price
        cost = ""
        if price_in is not None and price_out is not None:
            dollars = (prompt * price_in + completion * price_out) / 1_000_000
            cost = f", about ${dollars:.6f} at the listed price"
        return f"; usage {prompt} prompt and {completion} completion tokens{cost}"

    def _i8(self, entry: ModelEntry, plaintext: bytes) -> bool:
        by_id, reply_model = check_response(plaintext, entry.id)
        self.summary["reply_model"] = reply_model
        if by_id.result == "pass":
            self.emit("I8", "pass", f"a chat.completion naming the list's id {entry.id!r}")
            return True
        if entry.root and entry.root != entry.id:
            by_root, _ = check_response(plaintext, entry.root)
            if by_root.result == "pass":
                self.emit(
                    "I8",
                    "pass",
                    f"a chat.completion naming the list's root {entry.root!r}, not its id "
                    f"{entry.id!r} (I8's comparand is the root)",
                )
                return True
        self.emit("I8", "fail", by_id.detail)
        return False

    def _attested_line(
        self,
        chosen: InstanceResult,
        measurements: MeasurementList | None,
        *,
        called: bool,
        reply_ok: bool,
    ) -> None:
        verdict = chosen.verdict
        assert verdict is not None
        row = verdict.measurement or {}
        gpu = chosen.gpu
        gpu_text = f"{gpu.label}: {gpu.result}" if gpu is not None else "no GPU verdict"
        call = (
            f"the reply decrypted from instance {chosen.listed.instance_id}"
            if called and reply_ok
            else ("no call (--no-call)" if not called else "the call did not pass (chat, I8)")
        )
        sha = measurements.sha256[:16] if measurements is not None else "?"
        via = measurements.via if measurements is not None else "?"
        self.summary["attested"] = bool(reply_ok or not called)
        self.emit(
            "attested",
            "yes" if (reply_ok or not called) else "no",
            f"Intel TDX (TCB {verdict.tcb_status}, debug off), the key bound to this check's "
            f"nonce, measurement {row.get('name')!r} version {row.get('version')!r} in Chutes' "
            f"list (sha256 {sha}..., via {via}), {verdict.gpu_count} GPUs ({gpu_text}); {call}; "
            "the weights are not attested",
        )

    # ------------------------------------------------------------------------- the probe

    async def _probe(
        self, entry: ModelEntry, listing: Listing, measurements: MeasurementList | None
    ) -> None:
        o = self.options
        llm, e2e = o.llm_origin, o.e2e_base
        chute = entry.chute_id
        first = listing.instances[0]
        # The measurement list on the llm host.
        fetched = await self.http.call(
            "probe-llm-measurements",
            "GET",
            f"{llm}{MEASUREMENTS_PATH}",
            auth=False,
            timeout=o.timeout,
            cap=MAX_BODY,
        )
        same = ""
        if fetched.ok:
            ours = self.measurements_fetched
            if ours is not None and ours.ok:
                same = (
                    ", the same bytes as the measurement list above"
                    if fetched.body == ours.body
                    else f", other bytes than the list above (sha256 "
                    f"{hashlib.sha256(fetched.body).hexdigest()[:16]}...)"
                )
        self.emit("probe llm measurements", INFO, f"{self._said(fetched)}{same}")
        # The instance listing on the llm host.
        fetched = await self.http.call(
            "probe-llm-instances",
            "GET",
            f"{llm}/e2e/instances/{chute}",
            auth=True,
            timeout=o.timeout,
            cap=MAX_BODY,
        )
        parsed = ""
        if fetched.ok:
            try:
                assert chute is not None
                parse_listing(fetched.body, chute)
                parsed = ", a listing"
            except E2EEError as exc:
                parsed = f", not a listing ({exc.code})"
        self.emit("probe llm instances", INFO, f"{self._said(fetched)}{parsed}")
        # Instance evidence on the llm host.
        await self._probe_instance_evidence(
            "probe llm evidence", f"{llm}/instances/{first.instance_id}/evidence", first, {}
        )
        # The chute-wide evidence route, without a key, on both hosts (on the e2e
        # host only when step 4 used the instances' own routes: otherwise it asked it already).
        hosts = [("probe llm chute evidence", llm)]
        if o.evidence_route == "instance":
            hosts.insert(0, ("probe chute evidence", e2e))
        for name, origin in hosts:
            await self._probe_chute_evidence(name, f"{origin}/chutes/{chute}/evidence", listing)
        # Evidence v2.
        await self._probe_instance_evidence(
            "probe evidence schema=2",
            f"{e2e}/instances/{first.instance_id}/evidence",
            first,
            {"schema": "2"},
        )

    def _said(self, fetched: Fetched) -> str:
        if fetched.status is None:
            return f"{fetched.error} ({fetched.url_for_line()})"
        detail = "" if fetched.ok else error_detail(fetched, self.key)
        return f"{fetched.summary()} ({status_meaning('default', fetched.status)}" + (
            f": {detail})" if detail else ")"
        )

    async def _probe_instance_evidence(
        self, name: str, url: str, listed: ListedInstance, extra: dict[str, str]
    ) -> None:
        nonce = self.deps.new_nonce()
        self.summary["nonces"][name] = nonce
        fetched = await self.http.call(
            _slug(name),
            "GET",
            url,
            auth=True,
            timeout=self.options.evidence_timeout,
            cap=MAX_BODY,
            params={"nonce": nonce, **extra},
        )
        detail = ""
        if fetched.ok:
            keys = self._top_keys(fetched.body)
            try:
                evidence = parse_evidence(fetched.body)
                bound = binds_key(evidence, nonce, listed.e2e_pubkey)
                detail = (
                    f", v1 evidence (keys {keys}); REPORTDATA binds this nonce and the listed key: "
                    f"{'yes' if bound else 'no'}"
                )
            except E2EEError as exc:
                detail = f", not v1 evidence ({exc.code}; keys {keys})"
        self.emit(name, INFO, f"{self._said(fetched)}{detail}")

    async def _probe_chute_evidence(self, name: str, url: str, listing: Listing) -> None:
        nonce = self.deps.new_nonce()
        self.summary["nonces"][name] = nonce
        fetched = await self.http.call(
            _slug(name),
            "GET",
            url,
            auth=False,
            timeout=self.options.evidence_timeout,
            cap=MAX_CHUTE_EVIDENCE_BYTES,
            params={"nonce": nonce},
        )
        detail = ""
        if fetched.ok:
            try:
                parsed = parse_chute_evidence(fetched.body, listing.chute_id)
            except E2EEError as exc:
                detail = f", not the chute evidence shape ({exc.code})"
            else:
                bound = 0
                covered = 0
                for listed in listing.instances:
                    item = parsed.entry(listed.instance_id)
                    if item is None:
                        continue
                    covered += 1
                    if binds_key(item, nonce, listed.e2e_pubkey):
                        bound += 1
                detail = (
                    f", {len(parsed.entries)} evidence entries "
                    f"({len(parsed.failed_instance_ids)} failed instances); {covered} of the "
                    f"{len(listing.instances)} listed instances covered, {bound} bind this nonce "
                    "and the listed key"
                )
        self.emit(name, INFO, f"{self._said(fetched)}{detail}")

    @staticmethod
    def _top_keys(body: bytes) -> str:
        try:
            value = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return "not JSON"
        if not isinstance(value, dict):
            return type(value).__name__
        return ", ".join(sorted(str(k)[:40] for k in value)[:20])


async def run_check(
    options: Options, key: ApiKey, dependencies: Deps, emit: Callable[[Line], None]
) -> tuple[list[Line], bool]:
    """The E2EE check (module docstring): its lines and whether it passed."""
    check = Check(options, key, dependencies, emit)
    passed = await check.run()
    return check.lines, passed


__all__ = [
    "DEFAULT_E2E_BASE",
    "DEFAULT_EVIDENCE_ROUTE",
    "E2EE_EXTRA",
    "EVIDENCE_ROUTES",
    "ApiKey",
    "Deps",
    "E2EECheckError",
    "Line",
    "Options",
    "dry_run_lines",
    "key_on_command_line",
    "read_key_file",
    "run_check",
]
