# Ported from chutes-e2ee-transport src/chutes_e2ee/crypto.py at
# 874061f0089b0024b0bd8e3baaeeebec215c1415, under its license:
#
# MIT License
#
# Copyright (c) 2025 Chutes AI
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""The Chutes E2EE envelope: ML-KEM-768, HKDF-SHA256 and ChaCha20-Poly1305.

Ported from chutes-e2ee-transport ``src/chutes_e2ee/crypto.py`` at 874061f (MIT License,
Copyright (c) 2025 Chutes AI: the notice above, and in THIRD_PARTY_NOTICES). The wire format is
unchanged and byte-compatible with the instance side (chutes SDK ``chutes/entrypoint/cpu_e2e.py``
``CpuE2EHandle``, the test oracle, and the e2ee-proxy's ``lua/e2ee_crypto.lua``):

    blob = mlkem_ct (1088) || nonce (12) || ciphertext || tag (16)

    request:   ML-KEM-768 encapsulation to the instance's key; key = HKDF-SHA256(shared secret,
               salt = mlkem_ct[:16], info = "e2e-req-v1"); ChaCha20-Poly1305 with a random
               nonce and no AAD over gzip(the JSON body with "e2e_response_pk" added: the base64
               of a fresh ML-KEM-768 public key made for this request);
    response:  the same shape, encapsulated to that response key, info "e2e-resp-v1", gzip
               inside.
    stream:    an ``e2e_init`` event carries an ML-KEM-768 ciphertext (1,088 bytes) encapsulated
               to that response key; the stream key is HKDF-SHA256(shared secret, salt =
               mlkem_ct[:16], info = "e2e-stream-v1"); each chunk is nonce (12) || ciphertext ||
               tag (16), ChaCha20-Poly1305 under the stream key with a random nonce and no AAD,
               over the chunk's bytes as the instance's server wrote them (no gzip).

What the port changes, none of it on the wire:

- **Bytes in, bytes out.** ``build_request`` takes the exact request body the caller recorded
  and adds ``e2e_response_pk`` as one more member of its top-level object, without re-serializing
  the rest (the instance pops it before use: chutes SDK ``run.py``). ``E2EERequest.decrypt``
  returns the exact decompressed reply bytes, for the caller to store before parsing.
- **Lengths are checked before slicing.** A blob shorter than 1,116 bytes, or longer than
  ``MAX_BLOB_BYTES``, is refused; the decompressed reply is bounded by ``MAX_PLAINTEXT_BYTES`` (a
  gzip bomb stops there) and must be one complete gzip member with nothing after it.
- **Keys stay inside.** The response secret key lives only in the ``E2EERequest`` (its repr
  shows sizes and the blob's digest, never a key); no key, shared secret or derived key is
  returned, logged or put in an error. The augmented request (it carries the response public key,
  with which anyone could forge a reply) exists only inside ``build_request`` and is never
  returned.
- **gzip is deterministic** (``mtime=0``), so the blob does not carry the sender's clock.
- **The stream envelope** (``E2EERequest.open_stream``, ``E2EEStream``): the stream key stays in
  its ``E2EEStream``, which opens one chunk at a time. Its chunks carry no counter: each
  authenticates as sealed under the stream key, and which of them arrive, and in what order,
  rests on the relay. ``chutes_sandboxes.e2ee.stream`` refuses a repeated chunk and an answer
  without its sealed end.

Failures raise ``CryptoError`` with a ``code``: ``key_refused``, ``request_refused`` (and
``e2ee_crypto_refused`` or ``too_large`` for a body that is not strict JSON or is over its bound),
``blob_truncated``, ``blob_too_large``, ``aead_failed`` (the reply, or a stream chunk, does not
authenticate under this request's key: tampered, or sealed to another key),
``decompress_failed``, ``plaintext_too_large``, ``stream_init_refused`` (an ``e2e_init`` that is
not 1,088 bytes), or ``e2ee_extra_missing`` (pqcrypto is not installed).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import zlib
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from chutes_sandboxes.e2ee import E2EE_EXTRA, E2EEError, load_json
from chutes_sandboxes.e2ee.listing import MLKEM768_PUBLIC_KEY_BYTES

MLKEM_CT_SIZE = 1088
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
MIN_BLOB_BYTES = MLKEM_CT_SIZE + NONCE_SIZE + TAG_SIZE
# The relay's invoke bound and the gate's per-body bound.
MAX_BLOB_BYTES = 16 * 1024 * 1024
MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024
MAX_REQUEST_BYTES = 16 * 1024 * 1024

INFO_REQ = b"e2e-req-v1"
INFO_RESP = b"e2e-resp-v1"
INFO_STREAM = b"e2e-stream-v1"
RESPONSE_PK_FIELD = "e2e_response_pk"
# The smallest stream chunk: a nonce and a tag around no bytes.
MIN_CHUNK_BYTES = NONCE_SIZE + TAG_SIZE


class CryptoError(E2EEError):
    code = "e2ee_crypto_refused"


def _mlkem() -> Any:
    try:
        from pqcrypto.kem import ml_kem_768
    except ImportError as exc:
        raise CryptoError(
            f"Chutes E2EE needs pqcrypto (install {E2EE_EXTRA}): {type(exc).__name__}",
            code="e2ee_extra_missing",
        ) from None
    return ml_kem_768


def derive_key(shared_secret: bytes, mlkem_ct: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 with salt ``mlkem_ct[:16]``, 32 bytes."""
    return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=mlkem_ct[:16], info=info).derive(
        shared_secret
    )


def split_blob(blob: bytes) -> tuple[bytes, bytes, bytes]:
    """``(mlkem_ct, nonce, ciphertext || tag)`` of a blob whose length is in bounds."""
    if not isinstance(blob, (bytes, bytearray)):
        raise CryptoError("an E2EE blob is bytes", code="blob_truncated")
    if len(blob) < MIN_BLOB_BYTES:
        raise CryptoError(
            f"the E2EE blob is {len(blob)} bytes, shorter than its {MIN_BLOB_BYTES}-byte minimum",
            code="blob_truncated",
        )
    if len(blob) > MAX_BLOB_BYTES:
        raise CryptoError(
            f"the E2EE blob is {len(blob)} bytes, over the {MAX_BLOB_BYTES}-byte bound",
            code="blob_too_large",
        )
    data = bytes(blob)
    return (
        data[:MLKEM_CT_SIZE],
        data[MLKEM_CT_SIZE : MLKEM_CT_SIZE + NONCE_SIZE],
        data[MLKEM_CT_SIZE + NONCE_SIZE :],
    )


def gunzip_bounded(data: bytes, limit: int = MAX_PLAINTEXT_BYTES) -> bytes:
    """One complete gzip member, decompressed to at most ``limit`` bytes, with nothing after it."""
    inflater = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    try:
        out = inflater.decompress(data, limit + 1)
    except zlib.error:
        raise CryptoError("the decrypted reply is not gzip", code="decompress_failed") from None
    if len(out) > limit:
        raise CryptoError(
            f"the decrypted reply inflates past the {limit}-byte bound", code="plaintext_too_large"
        )
    if not inflater.eof:
        raise CryptoError(
            "the decrypted reply's gzip stream is incomplete", code="decompress_failed"
        )
    if inflater.unused_data:
        raise CryptoError(
            "the decrypted reply has bytes after its gzip member", code="decompress_failed"
        )
    return out


def with_response_pk(body: bytes, response_pk: bytes) -> bytes:
    """``body`` (a JSON object, as the caller recorded it) with ``e2e_response_pk`` added as its
    last member; the other bytes are kept as they are. Refuses a body that is not a strict JSON
    object or already carries the field (a second key would let the reply go elsewhere)."""
    value = load_json(body, "the request body", MAX_REQUEST_BYTES, CryptoError)
    if not isinstance(value, dict):
        raise CryptoError("the request body is not a JSON object", code="request_refused")
    if RESPONSE_PK_FIELD in value:
        raise CryptoError(
            f"the request body already carries {RESPONSE_PK_FIELD}", code="request_refused"
        )
    text = bytes(body).rstrip(b" \t\r\n")
    if not text.endswith(b"}"):
        raise CryptoError("the request body does not end its object", code="request_refused")
    member = (
        json.dumps(RESPONSE_PK_FIELD).encode()
        + b":"
        + json.dumps(base64.b64encode(response_pk).decode("ascii")).encode()
    )
    separator = b"" if not value else b","
    augmented = text[:-1] + separator + member + b"}"
    check = load_json(augmented, "the request body", MAX_REQUEST_BYTES + 4096, CryptoError)
    if set(check) != set(value) | {RESPONSE_PK_FIELD}:  # pragma: no cover - defensive
        raise CryptoError(
            "the request body could not take the response key", code="request_refused"
        )
    return augmented


class E2EERequest:
    """One request's blob and the secret key its reply is sealed to (module docstring). The
    blob is what is sent; ``ciphertext_sha256`` and ``ciphertext_bytes`` what a record names."""

    __slots__ = ("_response_sk", "blob")

    def __init__(self, blob: bytes, response_sk: bytes) -> None:
        self.blob = blob
        self._response_sk = response_sk

    @property
    def ciphertext_sha256(self) -> str:
        return hashlib.sha256(self.blob).hexdigest()

    @property
    def ciphertext_bytes(self) -> int:
        return len(self.blob)

    def __repr__(self) -> str:
        return f"E2EERequest(blob={self.ciphertext_bytes} bytes, sha256={self.ciphertext_sha256[:16]}...)"

    def __reduce__(self) -> Any:
        raise TypeError("an E2EERequest holds a secret key and is never serialized")

    def decrypt(self, blob: bytes) -> bytes:
        """The reply's decompressed bytes. Raises ``CryptoError`` (module docstring)."""
        mlkem_ct, nonce, sealed = split_blob(blob)
        shared_secret = _mlkem().decrypt(self._response_sk, mlkem_ct)
        key = derive_key(shared_secret, mlkem_ct, INFO_RESP)
        try:
            compressed = ChaCha20Poly1305(key).decrypt(nonce, sealed, None)
        except InvalidTag:
            raise CryptoError(
                "the reply does not authenticate under this request's response key",
                code="aead_failed",
            ) from None
        return gunzip_bounded(compressed)

    def open_stream(self, mlkem_ct: bytes) -> E2EEStream:
        """The stream key of a streamed reply whose ``e2e_init`` carries ``mlkem_ct``, the
        ML-KEM-768 ciphertext encapsulated to this request's response key (module docstring).
        Raises ``CryptoError`` ``stream_init_refused`` for a ciphertext that is not 1,088 bytes;
        one sealed to another key gives a key under which no chunk opens (``aead_failed``)."""
        if not isinstance(mlkem_ct, (bytes, bytearray)) or len(mlkem_ct) != MLKEM_CT_SIZE:
            raise CryptoError(
                f"the stream's e2e_init is not a {MLKEM_CT_SIZE}-byte ML-KEM-768 ciphertext",
                code="stream_init_refused",
            )
        data = bytes(mlkem_ct)
        shared_secret = _mlkem().decrypt(self._response_sk, data)
        return E2EEStream(derive_key(shared_secret, data, INFO_STREAM))


class E2EEStream:
    """One streamed reply's key (``E2EERequest.open_stream``): opens its chunks one at a time.
    The key lives only here; the repr shows nothing of it."""

    __slots__ = ("_aead",)

    def __init__(self, key: bytes) -> None:
        self._aead = ChaCha20Poly1305(key)

    def __repr__(self) -> str:
        return "E2EEStream()"

    def __reduce__(self) -> Any:
        raise TypeError("an E2EEStream holds a key and is never serialized")

    def unseal(self, chunk: bytes) -> bytes:
        """The bytes of one chunk (nonce || ciphertext || tag). Raises ``CryptoError``
        ``blob_truncated`` for a chunk shorter than ``MIN_CHUNK_BYTES`` and ``aead_failed`` for
        one that does not authenticate under the stream key."""
        if not isinstance(chunk, (bytes, bytearray)) or len(chunk) < MIN_CHUNK_BYTES:
            raise CryptoError(
                f"a stream chunk is shorter than its {MIN_CHUNK_BYTES}-byte minimum",
                code="blob_truncated",
            )
        data = bytes(chunk)
        try:
            return self._aead.decrypt(data[:NONCE_SIZE], data[NONCE_SIZE:], None)
        except InvalidTag:
            raise CryptoError(
                "a stream chunk does not authenticate under this reply's stream key",
                code="aead_failed",
            ) from None


def public_key_bytes(e2e_pubkey_b64: str) -> bytes:
    """The instance key's 1,184 bytes from its listed base64 text."""
    try:
        key = base64.b64decode(e2e_pubkey_b64, validate=True)
    except (ValueError, TypeError):
        raise CryptoError("the instance key is not standard base64", code="key_refused") from None
    if len(key) != MLKEM768_PUBLIC_KEY_BYTES:
        raise CryptoError(
            f"the instance key is {len(key)} bytes, not ML-KEM-768's {MLKEM768_PUBLIC_KEY_BYTES}",
            code="key_refused",
        )
    return key


def build_request(e2e_pubkey_b64: str, body: bytes) -> E2EERequest:
    """The E2EE blob of ``body`` for the instance whose listed key is ``e2e_pubkey_b64``, with a
    fresh response key (module docstring)."""
    instance_key = public_key_bytes(e2e_pubkey_b64)
    mlkem = _mlkem()
    response_pk, response_sk = mlkem.generate_keypair()
    plaintext = gzip.compress(with_response_pk(body, response_pk), mtime=0)
    mlkem_ct, shared_secret = mlkem.encrypt(instance_key)
    key = derive_key(shared_secret, mlkem_ct, INFO_REQ)
    nonce = os.urandom(NONCE_SIZE)
    blob = mlkem_ct + nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)
    if len(blob) > MAX_BLOB_BYTES:
        raise CryptoError(
            f"the E2EE blob would be {len(blob)} bytes, over the {MAX_BLOB_BYTES}-byte bound",
            code="blob_too_large",
        )
    return E2EERequest(blob, response_sk)
