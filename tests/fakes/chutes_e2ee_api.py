"""A fake Chutes API for ``models check --e2ee``. Test-only: nothing here is hardware evidence
or a real Chutes answer (the probe, ``--probe``, saves real ones).

- ``llm.chutes.ai``: ``GET /v1/models`` (keyless; ``id``, ``chute_id``, ``confidential_compute``,
  ``root``, ``price``, as chutes-api ``get_and_store_llm_details`` writes them).
- ``api.chutes.ai``: ``GET /servers/tee/measurements`` (keyless), ``GET /e2e/instances/{chute_id}``
  (key; chutes-api ``api/e2e/router.py``), ``GET /instances/{id}/evidence?nonce=`` (key; the
  synthetic evidence of ``tests.fakes.e2ee``), ``GET /chutes/{id}/evidence?nonce=`` (keyless; every
  instance's entry, as production answers it with ``tee_type`` and ``excluded_instance_ids``,
  less those named in ``chute_failed``, ``chute_excluded`` or ``chute_omit``) and
  ``POST /e2e/invoke`` (key; single-use nonces per instance, then the instance side).
- The instance side of ``/e2e/invoke`` is the chutes SDK's ``CpuE2EHandle`` (the byte copy
  ``tests/fixtures/e2ee/sdk_cpu_e2e.py.txt`` that the crypto tests run as the oracle), driven
  as the chute's middleware drives it: decrypt, gunzip, pop ``e2e_response_pk``, seal
  ``gzip(reply)`` to it. Each instance's listed key is that handle's real ML-KEM-768 key.
- A streamed invoke (``X-E2E-Stream: true`` and a body with ``"stream": true``; the route answers
  a mismatch 500, as its whole read of a streamed answer fails) is answered as the middleware and
  the route stream it: the handle's ``e2e_stream_begin`` ciphertext as ``data: {"e2e_init": ...}``,
  then each line of the model server's event stream (``stream_lines``: a vLLM-shaped
  ``chat.completion.chunk`` per piece of the reply, its usage on every event as the middleware's
  forced ``continuous_usage_stats`` gives, the usage event, ``data: [DONE]``) sealed by
  ``e2e_stream_chunk`` as ``data: {"e2e": ...}``, each relayed line ending in a newline.
  ``stream_edit`` changes the event lines before they are sealed; ``stream_relay`` the relayed
  lines (``RelayStream``: cut, delayed or changed in flight).
- ``nras.attestation.nvidia.com``: ``POST /v4/attest/gpu`` answers each request with
  ``tests.fakes.nras``'s synthetic tokens (``nras_changes`` changes them, ``status["nras"]``
  replaces the answer, ``on_nras`` runs per call: the tests' clock) and ``GET /.well-known/jwks.json`` with
  the test key set (``jwks`` replaces it, ``status["jwks"]`` its status). The tokens verify only
  under ``tests.fakes.nras.test_policy()``.
- Intel's collateral (``collateral``) is a stand-in with the shape the check reads; ``FakeIntel``
  verifies the quotes this fake issued.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import sys
import types
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from tests.conftest import REPO_ROOT
from tests.fakes import e2ee
from tests.fakes import nras as fake_nras
from tests.fakes.e2ee import CHUTE, COLLATERAL, MODEL, FakeIntel, Instance

ORACLE = REPO_ROOT / "tests/fixtures/e2ee/sdk_cpu_e2e.py.txt"
ORACLE_SHA256 = "d8096482df4d633424c9cbff90abee7f4e0451565deb1858ae6dc885382eea51"
KEY = "cpk_" + "0a" * 16 + "." + "1b" * 16 + "." + "Cc" * 16  # a fake key in Chutes' shape
ROOT = "moonshotai/Kimi-K2.6"
LLM = "https://llm.chutes.ai"
API = "https://api.chutes.ai"
_ORACLE: types.ModuleType | None = None


class _Logger:
    def warning(self, message: str) -> None:  # pragma: no cover - the oracle's error path
        pass


def oracle() -> types.ModuleType:
    """The chutes SDK's ``cpu_e2e`` module from its checked byte copy (loaded once)."""
    global _ORACLE
    if _ORACLE is None:
        data = ORACLE.read_bytes()
        assert hashlib.sha256(data).hexdigest() == ORACLE_SHA256, "the oracle is not the copy"
        module = types.ModuleType("sdk_cpu_e2e")
        module.__file__ = str(ORACLE)
        stub = types.ModuleType("loguru")
        stub.logger = _Logger()  # type: ignore[attr-defined]
        saved = sys.modules.get("loguru")
        sys.modules["loguru"] = stub
        try:
            exec(compile(data, str(ORACLE), "exec"), module.__dict__)
        finally:
            if saved is None:
                del sys.modules["loguru"]
            else:
                sys.modules["loguru"] = saved
        _ORACLE = module
    return _ORACLE


@dataclass
class TeeInstance(Instance):
    """A fake TEE instance whose listed key is a real ML-KEM-768 key held by the SDK's handle."""

    handle: Any = None
    pubkey_b64: str = ""

    @property
    def public_key(self) -> bytes:
        return base64.b64decode(self.pubkey_b64)

    @property
    def e2e_pubkey(self) -> str:
        return self.pubkey_b64


def tee_instance(instance_id: str, label: str, **kwargs: Any) -> TeeInstance:
    handle = oracle().CpuE2EHandle()
    pubkey = handle.e2e_init()
    assert isinstance(pubkey, str)
    return TeeInstance(
        instance_id=instance_id, label=label, handle=handle, pubkey_b64=pubkey, **kwargs
    )


def reply_body(model: str, content: str = "ok") -> bytes:
    return json.dumps(
        {
            "id": "chatcmpl-e2ee-1",
            "object": "chat.completion",
            "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 9, "completion_tokens": 1, "total_tokens": 10},
        }
    ).encode()


def stream_lines(reply: bytes, piece: int = 3) -> list[bytes]:
    """The model server's event stream of ``reply`` (a ``chat.completion``), as vLLM writes it
    under the middleware's forced ``include_usage`` and ``continuous_usage_stats``: a role event,
    the content (and reasoning) in pieces of ``piece`` characters, each tool call's name then its
    arguments, the finish event, the usage event and ``data: [DONE]``, each event a ``data:``
    line and a blank line (one item each, as the chute's passthrough iterates lines)."""
    value = json.loads(reply)
    (choice,) = value["choices"]
    message = choice["message"]
    usage = value["usage"]
    base = {"id": value["id"], "object": "chat.completion.chunk", "created": 0}
    base["model"] = value["model"]
    out: list[bytes] = []

    def event(delta: dict[str, Any], finish: Any = None, done: int = 0) -> None:
        running = {
            "prompt_tokens": usage["prompt_tokens"],
            "completion_tokens": done,
            "total_tokens": usage["prompt_tokens"] + done,
        }
        data = {
            **base,
            "choices": [{"index": 0, "delta": delta, "logprobs": None, "finish_reason": finish}],
            "usage": running,
        }
        out.extend([b"data: " + json.dumps(data).encode() + b"\n", b"\n"])

    event({"role": "assistant", "content": ""})
    for name in ("reasoning_content", "reasoning", "content"):
        text = message.get(name)
        if isinstance(text, str):
            for start in range(0, len(text), piece):
                event({name: text[start : start + piece]}, done=1)
    for index, call in enumerate(message.get("tool_calls") or []):
        head = {"index": index, "id": call["id"], "type": "function"}
        head["function"] = {"name": call["function"]["name"], "arguments": ""}
        event({"tool_calls": [head]}, done=1)
        arguments = call["function"]["arguments"]
        for start in range(0, len(arguments), piece):
            part = {"index": index, "function": {"arguments": arguments[start : start + piece]}}
            event({"tool_calls": [part]}, done=1)
    event({}, choice.get("finish_reason") or "stop", done=usage["completion_tokens"])
    final = {**base, "choices": [], "usage": usage}
    out.extend([b"data: " + json.dumps(final).encode() + b"\n", b"\n"])
    out.extend([b"data: [DONE]\n", b"\n"])
    return out


class RelayStream(httpx.AsyncByteStream):
    """The invoke route's relayed lines as a response body: each yielded in turn; ``cut_after``
    lines then the connection closed (httpcore's ``RemoteProtocolError``) or reset (``reset``),
    also when that is every line (a cut after the answer's end); ``delay`` seconds before each
    line; ``stall`` seconds after the last before the close; ``started`` set once the first line is
    out; ``closed`` set when the reader stops reading (the route's disconnect check, which aborts
    the instance's call)."""

    def __init__(
        self,
        lines: list[bytes],
        *,
        cut_after: int | None = None,
        reset: bool = False,
        delay: float = 0.0,
        stall: float = 0.0,
    ) -> None:
        import asyncio

        self.lines = lines
        self.cut_after = cut_after
        self.reset = reset
        self.delay = delay
        self.stall = stall
        self.sent = 0
        self.started = asyncio.Event()
        self.closed = asyncio.Event()

    async def __aiter__(self):
        import asyncio

        for line in self.lines:
            if self.cut_after is not None and self.sent >= self.cut_after:
                self._cut()
            if self.delay:
                await asyncio.sleep(self.delay)
            self.sent += 1
            yield line
            self.started.set()
        if self.cut_after is not None and self.sent >= self.cut_after:
            self._cut()
        if self.stall:
            await asyncio.sleep(self.stall)

    def _cut(self) -> None:
        if self.reset:
            raise httpx.ReadError("[Errno 104] Connection reset by peer")
        raise httpx.RemoteProtocolError(
            "peer closed connection without sending complete message body (incomplete chunked read)"
        )

    async def aclose(self) -> None:
        self.closed.set()


@dataclass
class FakeChutes:
    """The fake API (module docstring). ``status`` overrides a route's answer by name
    (``models``, ``measurements``, ``instances``, ``evidence``, ``invoke``, ``nras``, ``jwks``
    and the ``llm-*`` probe routes); ``evidence_for`` replaces one instance's evidence
    document."""

    instances: list[TeeInstance]
    intel: FakeIntel = field(default_factory=FakeIntel)
    model: str = MODEL
    chute_id: str = CHUTE
    confidential: Any = True
    root: str | None = ROOT
    reply_model: str | None = None
    # The reply's message content: a text, or a callable of the decrypted request body (the
    # local gateway's Terminus-2 trial scripts its turns with it).
    reply_content: Any = "ok"
    rows: list[dict[str, Any]] | None = None
    status: dict[str, int] = field(default_factory=dict)
    evidence_for: dict[str, Any] = field(default_factory=dict)
    seal_to_other_key: bool = False
    listing_ids: list[str] | None = None  # which instances a listing names (default: all)
    # Or, when set, the instances listing number n (1, 2, ...) names (a rotating pool).
    listing_pick: Callable[[int], list[str]] | None = None
    # The chute-wide answer: instances it names as failed or excluded, or leaves out entirely.
    chute_failed: set[str] = field(default_factory=set)
    chute_excluded: set[str] = field(default_factory=set)
    chute_omit: set[str] = field(default_factory=set)
    nonces_per_instance: int = 3
    requests: list[httpx.Request] = field(default_factory=list)
    issued: dict[str, str] = field(default_factory=dict)  # invocation nonce -> instance id
    used: set[str] = field(default_factory=set)
    invoked: list[dict[str, Any]] = field(default_factory=list)  # decrypted request bodies
    listings: int = 0
    # NRAS: changes to its answers (``tests.fakes.nras.answer_body``'s keywords), per instance
    # label or for all ("*"); the key set's bytes; a callable run per attest call.
    nras_changes: dict[str, dict[str, Any]] = field(default_factory=dict)
    jwks: bytes | None = None
    on_nras: Callable[[], None] | None = None
    nras_requests: list[dict[str, Any]] = field(default_factory=list)
    # The program key the keyed routes take (the runner TD's tests hand over their own).
    key: str = KEY
    # Invoke answers to give before the instance side, in turn (``httpx.Response`` or a callable
    # of the request returning one; the runner TD's retry tests).
    invoke_answers: list[Any] = field(default_factory=list)
    # A streamed answer's changes (module docstring): of the model server's event lines before
    # they are sealed, and of the relayed lines (returning them, or a ``RelayStream`` of them).
    stream_edit: Callable[[list[bytes]], list[bytes]] | None = None
    stream_relay: Callable[[list[bytes]], Any] | None = None
    streams: list[RelayStream] = field(default_factory=list)  # every streamed answer's body
    # VM image 1.6.0's bound evidence form (``tests.fakes.e2ee.evidence_document(bound=True)``),
    # its listing giving each instance ``e2ee.CONFIG_ID``; ``bound_changes``: the document's
    # keyword arguments for it (``switch_text``, ``load``, ``signed_changes``, ...).
    bound: bool = False
    bound_changes: dict[str, Any] = field(default_factory=dict)

    def instance(self, iid: str) -> TeeInstance | None:
        return next((i for i in self.instances if i.instance_id == iid), None)

    def model_list(self) -> bytes:
        entry: dict[str, Any] = {
            "id": self.model,
            "object": "model",
            "chute_id": self.chute_id,
            "confidential_compute": self.confidential,
            "root": self.root,
            "context_length": 262144,
            "price": {"input": {"usd": 0.6}, "output": {"usd": 2.5}},
        }
        other = {"id": "other/model", "chute_id": "c-other", "confidential_compute": False}
        return json.dumps({"object": "list", "data": [other, entry]}).encode()

    def measurements(self) -> bytes:
        rows = self.rows if self.rows is not None else [e2ee.measurement_row(self.instances[0])]
        return json.dumps(rows).encode()

    def listing(self) -> bytes:
        self.listings += 1
        ids = (
            self.listing_pick(self.listings)
            if self.listing_pick is not None
            else self.listing_ids
            if self.listing_ids is not None
            else [i.instance_id for i in self.instances]
        )
        out = []
        for iid in ids:
            inst = self.instance(iid)
            assert inst is not None
            tokens = [
                f"{inst.label}-l{self.listings}-n{n:02d}-padding-token"
                for n in range(self.nonces_per_instance)
            ]
            for token in tokens:
                self.issued[token] = iid
            item: dict[str, Any] = {
                "instance_id": iid,
                "e2e_pubkey": inst.e2e_pubkey,
                "nonces": tokens,
            }
            if self.bound:
                item["config_id"] = e2ee.CONFIG_ID
            out.append(item)
        return json.dumps(
            {"instances": out, "nonce_expires_in": 60, "nonce_expires_at": 1_762_603_260}
        ).encode()

    def evidence(self, inst: TeeInstance, nonce: str) -> dict[str, Any]:
        override = self.evidence_for.get(inst.instance_id)
        if override is not None:
            return json.loads(override(inst, nonce))
        built = e2ee.evidence_document(
            inst,
            nonce,
            intel=self.intel,
            instance_id=inst.instance_id,
            bound=self.bound,
            **(self.bound_changes if self.bound else {}),
        )
        return json.loads(built.body)

    def _authorized(self, request: httpx.Request) -> bool:
        return request.headers.get("authorization") == f"Bearer {self.key}"

    def _status(self, name: str) -> httpx.Response | None:
        code = self.status.get(name)
        if code is None:
            return None
        return httpx.Response(code, json={"detail": f"fake {name} answer {code}"})

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host, path, method = request.url.host, request.url.path, request.method
        llm = host == "llm.chutes.ai"
        prefix = "llm-" if llm else ""
        if (method, host, path) == ("GET", "llm.chutes.ai", "/v1/models"):
            return self._status("models") or httpx.Response(200, content=self.model_list())
        if method == "GET" and path == "/servers/tee/measurements":
            return self._status(prefix + "measurements") or httpx.Response(
                200, content=self.measurements()
            )
        if method == "GET" and path == f"/e2e/instances/{self.chute_id}":
            if not self._authorized(request):
                return httpx.Response(401, json={"detail": "unauthorized"})
            return self._status(prefix + "instances") or httpx.Response(200, content=self.listing())
        if method == "GET" and path.startswith("/instances/") and path.endswith("/evidence"):
            if not self._authorized(request):
                return httpx.Response(401, json={"detail": "unauthorized"})
            if request.url.params.get("schema") == "2":
                return self._status("schema2") or httpx.Response(
                    400, json={"detail": "fake: schema 2 is not served"}
                )
            answered = self._status(prefix + "evidence")
            if answered is not None:
                return answered
            inst = self.instance(path.split("/")[2])
            if inst is None:
                return httpx.Response(404, json={"detail": "Instance not found"})
            return httpx.Response(200, json=self.evidence(inst, request.url.params["nonce"]))
        if method == "GET" and path == f"/chutes/{self.chute_id}/evidence":
            assert "authorization" not in request.headers, "the chute route is probed keyless"
            answered = self._status(prefix + "chute-evidence")
            if answered is not None:
                return answered
            nonce = request.url.params["nonce"]
            left_out = self.chute_failed | self.chute_excluded | self.chute_omit
            items = [
                {**self.evidence(inst, nonce), "tee_type": "tdx"}
                for inst in self.instances
                if inst.instance_id not in left_out
            ]
            return httpx.Response(
                200,
                json={
                    "evidence": items,
                    "failed_instance_ids": sorted(self.chute_failed),
                    "excluded_instance_ids": sorted(self.chute_excluded),
                },
            )
        if (method, host, path) == ("POST", "api.chutes.ai", "/e2e/invoke"):
            return self.invoke(request)
        if (method, host, path) == ("POST", "nras.attestation.nvidia.com", "/v4/attest/gpu"):
            return self.attest(request)
        if (method, host, path) == ("GET", "nras.attestation.nvidia.com", "/.well-known/jwks.json"):
            assert "authorization" not in request.headers, "NRAS is asked without a key"
            return self._status("jwks") or httpx.Response(
                200, content=self.jwks if self.jwks is not None else fake_nras.jwks_body()
            )
        return httpx.Response(404, json={"detail": f"fake: no route {method} {host}{path}"})

    def attest(self, request: httpx.Request) -> httpx.Response:
        """NRAS: the request is the GPU evidence of one instance this fake issued, under the
        nonce its GPU reports carry (its quote's REPORTDATA[0:32], or n in the bound form); the
        answer is ``tests.fakes.nras``'s, under the request's nonce."""
        assert "authorization" not in request.headers, "NRAS is asked without a key"
        assert request.headers["content-type"] == "application/json"
        if self.on_nras is not None:
            self.on_nras()
        sent = json.loads(request.content)
        label = next(
            (
                inst.label
                for inst in self.instances
                if sent["evidence_list"][0]["certificate"] == inst.gpu_evidence(1)[0]["certificate"]
            ),
            None,
        )
        self.nras_requests.append({"label": label, "body": sent, "raw": request.content})
        answered = self._status("nras")
        if answered is not None:
            return answered
        changes = self.nras_changes.get(label or "", self.nras_changes.get("*", {}))
        return httpx.Response(
            200,
            content=fake_nras.answer_body(request.content, **changes),
            headers={"content-type": "application/json"},
        )

    def invoke(self, request: httpx.Request) -> httpx.Response:
        if not self._authorized(request):
            return httpx.Response(401, json={"detail": "unauthorized"})
        answered = self._status("invoke")
        if answered is not None:
            return answered
        if self.invoke_answers:
            queued = self.invoke_answers.pop(0)
            return queued(request) if callable(queued) else queued
        iid = request.headers["x-instance-id"]
        token = request.headers["x-e2e-nonce"]
        if self.issued.get(token) != iid or token in self.used:
            return httpx.Response(403, json={"detail": "Invalid, expired, or already-used nonce"})
        self.used.add(token)
        if request.headers["x-chute-id"] != self.chute_id:
            return httpx.Response(
                400, json={"detail": "Instance does not belong to the specified chute"}
            )
        inst = self.instance(iid)
        assert inst is not None
        handle = inst.handle
        ctx = handle.e2e_new_ctx()
        compressed = handle.e2e_decrypt_request(ctx, request.content)
        if compressed is None:
            return httpx.Response(400, json={"detail": "decryption failed"})
        body = json.loads(gzip.decompress(compressed))
        response_pk = base64.b64decode(body.pop("e2e_response_pk"))
        self.invoked.append({"instance_id": iid, "body": body, "headers": dict(request.headers)})
        if self.seal_to_other_key:
            from pqcrypto.kem import ml_kem_768

            response_pk, _sk = ml_kem_768.generate_keypair()
        assert handle.e2e_set_client_pk(ctx, response_pk)
        content = self.reply_content(body) if callable(self.reply_content) else self.reply_content
        reply = reply_body(self.reply_model or self.model, content)
        streamed = request.headers.get("x-e2e-stream", "false").lower() == "true"
        if streamed != (body.get("stream") is True):
            # The route reads the instance's answer in the other form than it was sent.
            return httpx.Response(500, json={"detail": "Internal error during E2E invocation"})
        if streamed:
            return self.stream(handle, ctx, reply)
        sealed = handle.e2e_encrypt_response(ctx, gzip.compress(reply))
        return httpx.Response(
            200, content=sealed, headers={"content-type": "application/octet-stream"}
        )

    def stream(self, handle: Any, ctx: Any, reply: bytes) -> httpx.Response:
        """A streamed answer (module docstring): sealed line by line as the middleware does,
        relayed as the route does."""
        lines = stream_lines(reply)
        if self.stream_edit is not None:
            lines = self.stream_edit(lines)
        init = handle.e2e_stream_begin(ctx)
        assert init is not None
        relayed = [_relay_event({"e2e_init": base64.b64encode(init).decode()})]
        for line in lines:
            if not line:
                continue  # the middleware skips an empty chunk
            sealed = handle.e2e_stream_chunk(ctx, line)
            relayed.append(_relay_event({"e2e": base64.b64encode(sealed).decode()}))
        handle.e2e_stream_end(ctx)
        relay = self.stream_relay(relayed) if self.stream_relay is not None else relayed
        body = relay if isinstance(relay, RelayStream) else RelayStream(relay)
        self.streams.append(body)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=body)

    def model_refusal(self, request: httpx.Request) -> httpx.Response:
        """An ``invoke_answers`` entry: the chute refuses a request its instance decrypted with
        400 (a vLLM validation error, ``REFUSAL_MESSAGE``). The chutes SDK's middleware answers a
        non-streaming end-to-end call of any status with the chute's document sealed to the call's
        response key in an envelope ``{"e2e": <base64>}``; an instance whose transport is TLS
        alone sends the envelope base64 encoded as it is, and chutes-api's invoke route passes an
        instance's 400 on as ``{"detail": <that text>}``."""
        return self._refusal(request, "envelope")

    def model_refusal_sealed(self, request: httpx.Request) -> httpx.Response:
        """As ``model_refusal``, from an instance with a transport cipher of its own: the
        envelope under that cipher (here a keyed stand-in of the same length plus a nonce and a
        tag, which the runner cannot open), base64 encoded."""
        return self._refusal(request, "sealed")

    def model_refusal_other_key(self, request: httpx.Request) -> httpx.Response:
        """As ``model_refusal``, with the answer sealed to another response key than the call's:
        an envelope that does not open."""
        return self._refusal(request, "other_key")

    def _refusal(self, request: httpx.Request, form: str) -> httpx.Response:
        iid = request.headers["x-instance-id"]
        inst = self.instance(iid)
        assert inst is not None
        handle = inst.handle
        ctx = handle.e2e_new_ctx()
        compressed = handle.e2e_decrypt_request(ctx, request.content)
        assert compressed is not None, "the refused request was sealed to its instance"
        body = json.loads(gzip.decompress(compressed))
        response_pk = base64.b64decode(body.pop("e2e_response_pk"))
        self.invoked.append(
            {"instance_id": iid, "body": body, "headers": dict(request.headers), "refused": True}
        )
        if form == "other_key":
            from pqcrypto.kem import ml_kem_768

            response_pk, _sk = ml_kem_768.generate_keypair()
        assert handle.e2e_set_client_pk(ctx, response_pk)
        error = {
            "detail": {
                "error": {
                    "message": REFUSAL_MESSAGE,
                    "type": "BadRequestError",
                    "param": None,
                    "code": 400,
                }
            }
        }
        sealed = handle.e2e_encrypt_response(ctx, gzip.compress(json.dumps(error).encode()))
        envelope = json.dumps({"e2e": base64.b64encode(sealed).decode("ascii")}).encode()
        if form == "sealed":
            stream = hashlib.shake_256(b"fake transport key" + envelope).digest(len(envelope))
            envelope = bytes(12) + bytes(a ^ b for a, b in zip(envelope, stream, strict=True))
            envelope += bytes(16)
        return httpx.Response(400, json={"detail": base64.b64encode(envelope).decode("ascii")})


def _relay_event(value: dict[str, Any]) -> bytes:
    """One relayed event: its ``data:`` line and the blank line after it."""
    return b"data: " + json.dumps(value, separators=(",", ":")).encode() + b"\n\n"


# The fake chute's 400 message (``FakeChutes.model_refusal``).
REFUSAL_MESSAGE = "fake: at most 2 images may be provided in one request"


async def collateral(quote: bytes, source: str) -> tuple[Any, bytes]:
    """Stands in for ``models_e2ee.intel_collateral``: FakeIntel's collateral."""
    return COLLATERAL, json.dumps(COLLATERAL).encode()


__all__ = [
    "API",
    "CHUTE",
    "KEY",
    "LLM",
    "MODEL",
    "REFUSAL_MESSAGE",
    "ROOT",
    "FakeChutes",
    "RelayStream",
    "TeeInstance",
    "collateral",
    "oracle",
    "reply_body",
    "stream_lines",
    "tee_instance",
]
