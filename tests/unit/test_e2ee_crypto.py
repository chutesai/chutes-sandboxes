"""The Chutes E2EE envelope (``chutes_sandboxes.e2ee.crypto``) against the instance side it must
interoperate with: the chutes SDK's ``CpuE2EHandle`` (``tests/fixtures/e2ee/sdk_cpu_e2e.py.txt``, a
byte copy run as the oracle), driven as the chute's middleware drives it (chutes SDK ``run.py``:
decrypt, gunzip, pop ``e2e_response_pk``, seal ``gzip(reply)`` to it). Then the refusals: truncated
and oversized blobs, a reply sealed to another key, tampering, gzip bounds, request bodies the
envelope cannot carry, and keys that never leave the request object."""

from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import json
import os
import pickle
import sys
import types
from pathlib import Path

import pytest

from chutes_sandboxes.e2ee import crypto
from chutes_sandboxes.e2ee.crypto import CryptoError, build_request
from tests.conftest import REPO_ROOT

ORACLE = REPO_ROOT / "tests/fixtures/e2ee/sdk_cpu_e2e.py.txt"
ORACLE_SHA256 = "d8096482df4d633424c9cbff90abee7f4e0451565deb1858ae6dc885382eea51"
BODY = (
    b'{"model": "moonshotai/Kimi-K2.6-TEE", "messages": [{"role": "user", "content": "ok"}], '
    b'"max_tokens": 1, "stream": false}'
)
REPLY = json.dumps(
    {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "moonshotai/Kimi-K2.6-TEE",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": 9, "completion_tokens": 1, "total_tokens": 10},
    }
).encode()


class _Logger:
    def __init__(self) -> None:
        self.warnings: list[str] = []

    def warning(self, message: str) -> None:
        self.warnings.append(message)


@pytest.fixture(scope="module")
def oracle() -> types.ModuleType:
    data = ORACLE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == ORACLE_SHA256, "the oracle is not the byte copy"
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
    return module


@pytest.fixture
def instance(oracle):
    handle = oracle.CpuE2EHandle()
    public_key = handle.e2e_init()
    assert public_key is not None
    return handle, public_key


def _open(handle, blob: bytes) -> tuple[object, bytes]:
    """The chute middleware's request half: the decrypted, decompressed request bytes."""
    ctx = handle.e2e_new_ctx()
    compressed = handle.e2e_decrypt_request(ctx, blob)
    assert compressed is not None, "the instance could not decrypt the request"
    return ctx, gzip.decompress(compressed)


def _serve(handle, blob: bytes, reply: bytes = REPLY, *, to_pk: bytes | None = None) -> bytes:
    """The middleware's whole exchange: decrypt, pop ``e2e_response_pk``, seal ``gzip(reply)``
    to it (or to ``to_pk``)."""
    ctx, plaintext = _open(handle, blob)
    body = json.loads(plaintext)
    response_pk = base64.b64decode(body.pop("e2e_response_pk"))
    assert handle.e2e_set_client_pk(ctx, to_pk or response_pk)
    sealed = handle.e2e_encrypt_response(ctx, gzip.compress(reply))
    assert sealed is not None
    return sealed


def _seal_raw(handle, blob: bytes, compressed: bytes) -> bytes:
    """A reply whose sealed bytes are ``compressed`` as given (not necessarily gzip)."""
    ctx, plaintext = _open(handle, blob)
    response_pk = base64.b64decode(json.loads(plaintext)["e2e_response_pk"])
    assert handle.e2e_set_client_pk(ctx, response_pk)
    return handle.e2e_encrypt_response(ctx, compressed)


# ------------------------------------------------------------------ byte compatibility


def test_a_request_and_its_reply_round_trip_through_the_sdk_instance_side(instance) -> None:
    handle, public_key = instance
    request = build_request(public_key, BODY)
    _ctx, plaintext = _open(handle, request.blob)
    value = json.loads(plaintext)
    response_pk = base64.b64decode(value.pop("e2e_response_pk"))
    assert value == json.loads(BODY)
    assert len(response_pk) == crypto.MLKEM768_PUBLIC_KEY_BYTES
    # The recorded body's bytes are kept; the response key is one more member at the end.
    member = b'"e2e_response_pk":' + json.dumps(base64.b64encode(response_pk).decode()).encode()
    assert plaintext == BODY[:-1] + b"," + member + b"}"
    assert request.decrypt(_serve(handle, request.blob)) == REPLY


def test_the_blob_layout_is_the_wire_formats(instance) -> None:
    handle, public_key = instance
    request = build_request(public_key, BODY)
    compressed = handle.e2e_decrypt_request(handle.e2e_new_ctx(), request.blob)
    assert request.ciphertext_bytes == len(request.blob) == 1088 + 12 + len(compressed) + 16
    assert request.ciphertext_sha256 == hashlib.sha256(request.blob).hexdigest()
    # Deterministic gzip: no sender clock in the header (mtime 0).
    assert compressed[:2] == b"\x1f\x8b" and compressed[4:8] == bytes(4)


def test_each_request_has_its_own_response_key_and_blob(instance) -> None:
    handle, public_key = instance
    first, second = build_request(public_key, BODY), build_request(public_key, BODY)
    assert first.blob != second.blob
    keys = [json.loads(_open(handle, r.blob)[1])["e2e_response_pk"] for r in (first, second)]
    assert keys[0] != keys[1]


def test_the_key_schedule_is_the_instance_sides(oracle) -> None:
    for _ in range(3):
        secret, ciphertext = os.urandom(32), os.urandom(1088)
        for info in (crypto.INFO_REQ, crypto.INFO_RESP):
            assert crypto.derive_key(secret, ciphertext, info) == oracle._derive_key(
                secret, ciphertext, info
            )
    assert (crypto.INFO_REQ, crypto.INFO_RESP) == (oracle.INFO_REQ, oracle.INFO_RESP)
    assert (crypto.MLKEM_CT_SIZE, crypto.NONCE_SIZE, crypto.TAG_SIZE) == (
        oracle.MLKEM_CT_SIZE,
        oracle.NONCE_SIZE,
        oracle.TAG_SIZE,
    )


@pytest.mark.parametrize(
    "body",
    [
        b"{}",
        b'{"a": 1}\n',
        b'  {"messages": [], "nested": {"x": "}"}}  \r\n',
        '{"é": "ü"}'.encode(),
    ],
)
def test_bodies_keep_their_bytes_and_round_trip(instance, body: bytes) -> None:
    handle, public_key = instance
    request = build_request(public_key, body)
    _ctx, plaintext = _open(handle, request.blob)
    value = json.loads(plaintext)
    value.pop("e2e_response_pk")
    assert value == json.loads(body)
    assert plaintext.startswith(body.rstrip()[:-1])
    assert request.decrypt(_serve(handle, request.blob, b'{"ok":true}')) == b'{"ok":true}'


# ------------------------------------------------------------------ refusals of a reply


def _code(exc: pytest.ExceptionInfo) -> str:
    return exc.value.code


def test_a_reply_sealed_to_another_requests_key_fails_authentication(instance) -> None:
    handle, public_key = instance
    mine, other = build_request(public_key, BODY), build_request(public_key, BODY)
    other_pk = base64.b64decode(json.loads(_open(handle, other.blob)[1])["e2e_response_pk"])
    reply = _serve(handle, mine.blob, to_pk=other_pk)
    with pytest.raises(CryptoError) as exc:
        mine.decrypt(reply)
    assert _code(exc) == "aead_failed"
    assert other.decrypt(reply) == REPLY  # it was sealed for the other request


@pytest.mark.parametrize("length", [0, 1, 1088, 1088 + 12, crypto.MIN_BLOB_BYTES - 1])
def test_a_blob_shorter_than_its_minimum_is_truncated(instance, length: int) -> None:
    _handle, public_key = instance
    request = build_request(public_key, BODY)
    with pytest.raises(CryptoError) as exc:
        request.decrypt(os.urandom(length))
    assert _code(exc) == "blob_truncated"
    with pytest.raises(CryptoError) as exc:
        request.decrypt("not bytes")  # type: ignore[arg-type]
    assert _code(exc) == "blob_truncated"


def test_a_truncated_or_extended_reply_fails_authentication(instance) -> None:
    handle, public_key = instance
    request = build_request(public_key, BODY)
    reply = _serve(handle, request.blob)
    for broken in (reply[:-1], reply[: crypto.MIN_BLOB_BYTES], reply + b"\x00"):
        with pytest.raises(CryptoError) as exc:
            request.decrypt(broken)
        assert _code(exc) == "aead_failed"


def test_a_blob_over_the_bound_is_refused_before_any_decryption(instance, monkeypatch) -> None:
    _handle, public_key = instance
    request = build_request(public_key, BODY)

    def never(*_args):
        raise AssertionError("an oversized blob reached ML-KEM")

    monkeypatch.setattr(crypto, "_mlkem", never)
    with pytest.raises(CryptoError) as exc:
        request.decrypt(bytes(crypto.MAX_BLOB_BYTES + 1))
    assert _code(exc) == "blob_too_large"


@pytest.mark.parametrize("offset", [0, 1087, 1088, 1099, 1100, -17, -1])
def test_a_tampered_reply_fails_authentication(instance, offset: int) -> None:
    handle, public_key = instance
    request = build_request(public_key, BODY)
    reply = bytearray(_serve(handle, request.blob))
    reply[offset] ^= 0x01
    with pytest.raises(CryptoError) as exc:
        request.decrypt(bytes(reply))
    assert _code(exc) == "aead_failed"


def test_an_inflating_reply_stops_at_the_plaintext_bound(instance) -> None:
    handle, public_key = instance
    request = build_request(public_key, BODY)
    bomb = gzip.compress(bytes(crypto.MAX_PLAINTEXT_BYTES + 1))
    with pytest.raises(CryptoError) as exc:
        request.decrypt(_seal_raw(handle, request.blob, bomb))
    assert _code(exc) == "plaintext_too_large"
    exact = gzip.compress(bytes(crypto.MAX_PLAINTEXT_BYTES))
    request = build_request(public_key, BODY)
    assert (
        len(request.decrypt(_seal_raw(handle, request.blob, exact))) == crypto.MAX_PLAINTEXT_BYTES
    )


@pytest.mark.parametrize(
    "sealed",
    [
        b"not gzip at all",
        gzip.compress(REPLY)[:-4],  # no complete trailer
        gzip.compress(REPLY) + gzip.compress(b"second member"),
        gzip.compress(REPLY) + b"\x00",
        b"",
    ],
)
def test_a_reply_that_is_not_one_complete_gzip_member_is_refused(instance, sealed: bytes) -> None:
    handle, public_key = instance
    request = build_request(public_key, BODY)
    with pytest.raises(CryptoError) as exc:
        request.decrypt(_seal_raw(handle, request.blob, sealed))
    assert _code(exc) == "decompress_failed"


def test_gunzip_bounded_holds_its_limit_exactly() -> None:
    data = os.urandom(64)
    assert crypto.gunzip_bounded(gzip.compress(data), limit=64) == data
    with pytest.raises(CryptoError) as exc:
        crypto.gunzip_bounded(gzip.compress(data), limit=63)
    assert _code(exc) == "plaintext_too_large"
    corrupt = bytearray(gzip.compress(data))
    corrupt[-8] ^= 0xFF  # the CRC
    with pytest.raises(CryptoError) as exc:
        crypto.gunzip_bounded(bytes(corrupt))
    assert _code(exc) == "decompress_failed"


def test_gunzip_bounded_stops_inflating_at_its_limit() -> None:
    """A gzip bomb is not inflated past the bound and then measured: inflation stops there."""
    import tracemalloc

    bomb = gzip.compress(bytes(64 * 1024 * 1024))
    tracemalloc.start()
    try:
        with pytest.raises(CryptoError) as exc:
            crypto.gunzip_bounded(bomb, limit=1024)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert _code(exc) == "plaintext_too_large"
    assert peak < 4 * 1024 * 1024, peak


# ------------------------------------------------------------------ refusals of a request


@pytest.mark.parametrize(
    "body",
    [
        b"[]",
        b'"text"',
        b'{"a": 1, "a": 2}',
        b'{"a": NaN}',
        b"\xff{}",
        b"{",
        b"",
    ],
)
def test_a_body_the_envelope_cannot_carry_is_refused(instance, body: bytes) -> None:
    _handle, public_key = instance
    with pytest.raises(CryptoError) as exc:
        build_request(public_key, body)
    assert _code(exc) in ("request_refused", "e2ee_crypto_refused")


@pytest.mark.parametrize(
    "body", [b'{"e2e_response_pk": "theirs"}', b'{"a": 1, "e2e_response_pk": ""}']
)
def test_a_body_that_already_names_a_response_key_is_refused(instance, body: bytes) -> None:
    """A second key would let the reply be sealed to someone else's key."""
    _handle, public_key = instance
    with pytest.raises(CryptoError, match="already carries e2e_response_pk") as exc:
        build_request(public_key, body)
    assert _code(exc) == "request_refused"


def test_a_body_over_the_bound_is_refused(instance) -> None:
    _handle, public_key = instance
    body = b'{"x": "' + b"a" * crypto.MAX_REQUEST_BYTES + b'"}'
    with pytest.raises(CryptoError) as exc:
        build_request(public_key, body)
    assert _code(exc) == "too_large"


@pytest.mark.parametrize(
    "key",
    [
        base64.b64encode(bytes(1183)).decode(),
        base64.b64encode(bytes(1185)).decode(),
        "not base64!",
        base64.b64encode(bytes(1184)).decode()[:-1],
        "",
    ],
)
def test_a_key_that_is_not_an_ml_kem_768_public_key_is_refused(key: str) -> None:
    with pytest.raises(CryptoError) as exc:
        build_request(key, BODY)
    assert _code(exc) == "key_refused"


def test_without_pqcrypto_the_envelope_says_which_extra(monkeypatch, instance) -> None:
    _handle, public_key = instance
    monkeypatch.setitem(sys.modules, "pqcrypto.kem", None)
    with pytest.raises(CryptoError) as exc:
        build_request(public_key, BODY)
    assert _code(exc) == "e2ee_extra_missing" and "chutes-sandboxes[e2ee]" in str(exc.value)


# ------------------------------------------------------------------ the keys stay inside


def test_the_request_object_shows_and_serializes_no_key(instance) -> None:
    handle, public_key = instance
    request = build_request(public_key, BODY)
    secret = request._response_sk
    shown = repr(request) + str(request)
    for form in (secret.hex(), base64.b64encode(secret).decode(), secret[:16].hex()):
        assert form not in shown
    assert str(request.ciphertext_bytes) in shown
    for serialize in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError, match="secret key"):
            serialize(request)
    # Only the blob and the secret key are kept: the augmented request (it carries the response
    # public key, with which a reply could be forged) is not.
    assert not hasattr(request, "__dict__")
    assert type(request).__slots__ == ("_response_sk", "blob")
    response_pk = json.loads(_open(handle, request.blob)[1])["e2e_response_pk"]
    assert response_pk not in shown


def test_errors_never_carry_key_material(instance) -> None:
    handle, public_key = instance
    request = build_request(public_key, BODY)
    other = build_request(public_key, BODY)
    other_pk = base64.b64decode(json.loads(_open(handle, other.blob)[1])["e2e_response_pk"])
    with pytest.raises(CryptoError) as exc:
        request.decrypt(_serve(handle, request.blob, to_pk=other_pk))
    text = str(exc.value) + repr(exc.value)
    for secret in (request._response_sk, other_pk, base64.b64decode(public_key)):
        assert secret.hex()[:32] not in text and base64.b64encode(secret).decode()[:32] not in text
    assert exc.value.__cause__ is None and exc.value.__suppress_context__


def test_the_e2ee_package_has_no_network_logging_or_output_code() -> None:
    """The E2EE package holds no transport: callers fetch the bytes. Nothing logs or prints (no key
    material can reach a log)."""
    package = Path(crypto.__file__).parent
    sources = sorted(package.glob("*.py"))
    assert {p.name for p in sources} >= {
        "__init__.py",
        "crypto.py",
        "listing.py",
        "evidence.py",
        "checks.py",
        "nonce.py",
        "measurements.py",
        "nras.py",
        # Client 0.4.5's R7: the collateral assembly and the offline re-check open nothing either.
        "collateral.py",
        "recheck.py",
        # The streamed reply's reader takes the bytes its caller reads.
        "stream.py",
    }
    for path in sources:
        text = path.read_text()
        for needle in (
            "import logging",
            "print(",
            "import httpx",
            "import socket",
            "import urllib",
            "import requests",
            "import ssl",
            "open(",
            "os.environ",
        ):
            assert needle not in text, f"{path.name}: {needle}"
