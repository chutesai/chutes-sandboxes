"""``ChutesRuntime.write`` through ``PUT /tar`` with sandboxd's own
one-member archive cut at its end-of-archive blocks, and relative paths against the workdir."""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import posixpath
import tarfile
from urllib.parse import parse_qs

import pytest
from verifiers.v1.errors import SandboxError

from chutes_sandboxes import archives
from chutes_sandboxes import runtime as rt
from chutes_sandboxes.archives import UPLOAD_BODY_MAX_BYTES
from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes.runtime import ChutesConfig, ChutesRuntime

pytestmark = pytest.mark.anyio

MiB = 1024 * 1024
# Sizes that fail through PUT /files.
BAND_SIZES = [30_000, 31_000, 62_000, 29_252]


def _sandboxd_file_put_tar(path: str, mode: int, body: bytes) -> bytes:
    """A byte copy of the archive sandboxd's ``Operations.file_put`` builds (``operations.py``):
    the tar ``podman cp -`` receives, record padding included."""
    path = posixpath.normpath(path)
    _directory, name = posixpath.split(path)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo(name)
        info.size = len(body)
        info.mode = mode & 0o7777
        info.mtime = 0
        tar.addfile(info, io.BytesIO(body))
    return buffer.getvalue()


def _ends_at_its_end_blocks(body: bytes) -> bool:
    """Exactly the two zero end-of-archive blocks follow the last member: no padding after."""
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:") as tf:
        tf.getmembers()
        end = tf.offset
    return len(body) == end + 1024 and body[end:] == bytes(1024)


def _tar_puts(stack) -> list[dict]:
    return stack.calls("PUT", "/v1/sandboxes/{id}/tar")


def _query_path(call: dict) -> str:
    return parse_qs(call["query"])["path"][0]


async def _runtime(**config) -> ChutesRuntime:
    runtime = ChutesRuntime(ChutesConfig(allow=[], workdir="/app", **config))
    await runtime.start()
    return runtime


@pytest.mark.parametrize("size", BAND_SIZES)
async def test_band_sizes_are_written_through_put_tar(chutes_env, size) -> None:
    """The body is sandboxd's own member cut at its end blocks, sent to the parent after the
    ``mkdir -p``; the file arrives intact and ``PUT /files`` is never used."""
    data = os.urandom(size)
    runtime = await _runtime()
    await runtime.write(f"/app/data/f-{size}.bin", data)
    sbx = chutes_env.sandboxes[runtime.sandbox_id]
    assert (sbx.root / f"app/data/f-{size}.bin").read_bytes() == data
    (call,) = _tar_puts(chutes_env)
    assert _query_path(call) == "/app/data"
    body = call["body"]
    assert _ends_at_its_end_blocks(body)
    padded = _sandboxd_file_put_tar(f"/app/data/f-{size}.bin", 0o644, data)
    assert padded[: len(body)] == body and not padded[len(body) :].strip(b"\0")
    assert len(padded) > len(body)  # sandboxd's own archive has bytes after its end blocks
    assert not chutes_env.calls("PUT", "/v1/sandboxes/{id}/files")
    made, put = runtime.call_log()[-2:]
    assert made["argv"] == ["mkdir", "-p", "/app/data"] and put["seq"] > made["seq"]
    assert put == {
        "op": "tar_put",
        "seq": put["seq"],
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": size,
        "argv": None,
        "path": f"/app/data/f-{size}.bin",
        "archive_sha256": hashlib.sha256(body).hexdigest(),
    }
    await runtime.teardown()
    assert sbx.deleted


async def test_an_overwrite_replaces_the_file_with_mode_0644(chutes_env) -> None:
    runtime = await _runtime()
    await runtime.write("/app/x.sh", b"old contents, longer than the new ones\n")
    assert (await runtime.run(["chmod", "755", "/app/x.sh"], {})).exit_code == 0
    await runtime.write("/app/x.sh", b"new\n")
    assert await runtime.read("/app/x.sh") == b"new\n"
    target = chutes_env.sandboxes[runtime.sandbox_id].root / "app/x.sh"
    assert target.stat().st_mode & 0o7777 == 0o644
    await runtime.teardown()


async def test_a_relative_path_resolves_against_the_workdir(chutes_env) -> None:
    """Never against ``/``."""
    runtime = await _runtime()
    await runtime.write("rel/test_fail_to_pass.py", b"assert True\n")
    root = chutes_env.sandboxes[runtime.sandbox_id].root
    assert (root / "app/rel/test_fail_to_pass.py").read_bytes() == b"assert True\n"
    assert not (root / "rel").exists()
    assert await runtime.read("rel/test_fail_to_pass.py") == b"assert True\n"
    (call,) = _tar_puts(chutes_env)
    assert _query_path(call) == "/app/rel"
    (get,) = chutes_env.calls("GET", "/v1/sandboxes/{id}/files")
    assert _query_path(get) == "/app/rel/test_fail_to_pass.py"
    made, put, read = runtime.call_log()[-3:]
    assert made["argv"] == ["mkdir", "-p", "/app/rel"]
    assert put["path"] == read["path"] == "/app/rel/test_fail_to_pass.py"
    await runtime.teardown()


async def test_a_missing_file_stays_request_scoped(chutes_env) -> None:
    """The error mapping is kept: sandboxd's ``file_not_found`` is raised for the one request
    and never recorded, so the sandbox stays usable and teardown passes."""
    runtime = await _runtime()
    chutes_env.faults.status_once[("PUT", "/v1/sandboxes/{id}/tar")] = [
        (404, "file_not_found", False, {})
    ]
    with pytest.raises(SandboxError) as info:
        await runtime.write("/app/x.txt", b"x")
    assert info.value.error_code == "file_not_found"
    await runtime.write("/app/x.txt", b"x")
    assert await runtime.read("/app/x.txt") == b"x"
    await runtime.teardown()


def test_the_plain_edge_is_30_mib_minus_1536_bytes() -> None:
    """A body is at most the site's 30 MiB. The largest plain one at a short name carries
    30 MiB - 1,536 B (one header block and two end blocks) and is exactly the cap; one byte more
    goes gzip."""
    assert UPLOAD_BODY_MAX_BYTES == 30 * MiB == 31_457_280
    directory, body = rt.write_archive("/workspace/db.sqlite", bytes(30 * MiB - 1536))
    assert directory == "/workspace" and len(body) == UPLOAD_BODY_MAX_BYTES
    assert _ends_at_its_end_blocks(body)
    _directory, gz = rt.write_archive("/workspace/db.sqlite", bytes(30 * MiB - 1535))
    plain = gzip.decompress(gz)
    assert len(plain) > UPLOAD_BODY_MAX_BYTES and _ends_at_its_end_blocks(plain)


def test_an_incompressible_body_over_the_cap_is_payload_too_large() -> None:
    """One byte past the plain edge, incompressible data fits neither plain nor gzip."""
    with pytest.raises(ChutesRequestError) as info:
        rt.write_archive("/workspace/db.sqlite", os.urandom(30 * MiB - 1535))
    assert info.value.error_code == "payload_too_large"


def test_archive_size_is_the_built_archives_length() -> None:
    """``archive_size`` is computed without building the archive and equals the plain body's
    length: the header blocks (a PAX header for a long or non-ASCII name included), the data in
    whole blocks and the two end blocks."""
    for path in ("/w/a", "/w/" + "n" * 120, "/w/é-ü.json", "/w/" + "ü" * 60):
        for size in (0, 1, 511, 512, 513, 10_000):
            _directory, body = archives.write_archive(path, bytes(size))
            assert archives.archive_size(path, size) == len(body), (path, size)


def _never(*args, **kwargs):
    raise AssertionError("the archive was built or compressed")


def test_an_archive_over_the_expanded_cap_is_refused_before_it_is_built(monkeypatch) -> None:
    """sandboxd expands a body to at most 256 MiB (its ``upload.py``). The
    largest data at a short name makes exactly that archive; one byte more (one block more) is
    refused locally although it would compress to almost nothing, before the archive is built
    or compressed."""
    assert archives.UPLOAD_EXPANDED_MAX_BYTES == 268_435_456
    largest = archives.UPLOAD_EXPANDED_MAX_BYTES - 3 * 512  # one header block, two end blocks
    size = archives.archive_size("/workspace/db.sqlite", largest)
    assert size == archives.UPLOAD_EXPANDED_MAX_BYTES
    monkeypatch.setattr(archives.tarfile, "open", _never)
    monkeypatch.setattr(archives.gzip, "compress", _never)
    with pytest.raises(ChutesRequestError) as info:
        archives.write_archive("/workspace/db.sqlite", bytes(largest + 1))
    assert info.value.error_code == "payload_too_large"


@pytest.mark.parametrize("path", ["/w/db.sqlite", "/w/" + "n" * 150])
def test_the_expanded_cap_counts_the_whole_archive(monkeypatch, path) -> None:
    """At a scaled cap (4 MiB expanded, 1 MiB on the wire), compressible data whose archive
    (a long name's PAX header and the end blocks included) is exactly the cap goes gzip and
    expands to exactly the cap; one byte more is refused."""
    monkeypatch.setattr(archives, "UPLOAD_EXPANDED_MAX_BYTES", 4 * MiB)
    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", MiB)
    header = archives.archive_size(path, 0) - 1024
    largest = 4 * MiB - header - 1024
    _directory, body = archives.write_archive(path, bytes(largest))
    assert body[:2] == b"\x1f\x8b" and len(gzip.decompress(body)) == 4 * MiB
    with pytest.raises(ChutesRequestError) as info:
        archives.write_archive(path, bytes(largest + 1))
    assert info.value.error_code == "payload_too_large"


def test_a_path_without_a_name_is_refused() -> None:
    with pytest.raises(ChutesRequestError) as info:
        rt.write_archive("/", b"x")
    assert info.value.error_code == "invalid_request"


async def test_a_compressible_body_over_the_plain_edge_goes_gzip(chutes_env) -> None:
    data = bytes(64 * MiB - 1)
    runtime = await _runtime()
    await runtime.write("/app/big.bin", data)
    (call,) = _tar_puts(chutes_env)
    assert call["body"][:2] == b"\x1f\x8b" and len(call["body"]) <= UPLOAD_BODY_MAX_BYTES
    root = chutes_env.sandboxes[runtime.sandbox_id].root
    assert (root / "app/big.bin").stat().st_size == len(data)
    await runtime.teardown()


async def test_an_upload_that_cannot_fit_is_refused_before_any_request(chutes_env) -> None:
    runtime = await _runtime()
    execs = len(chutes_env.calls("POST", "/v1/sandboxes/{id}/exec"))
    with pytest.raises(SandboxError) as info:
        await runtime.write("/app/big.bin", os.urandom(30 * MiB - 1535))
    assert info.value.error_code == "payload_too_large"
    assert len(chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")) == execs
    assert not _tar_puts(chutes_env)
    assert not chutes_env.calls("PUT", "/v1/sandboxes/{id}/files")
    with pytest.raises(SandboxError):
        await runtime.teardown()  # recorded, as an over-cap 413 from the API is


async def test_the_one_new_refusal_is_raised_like_any_api_failure(chutes_env) -> None:
    """A 503 ``transcript_unavailable`` from ``PUT /tar`` (the upload could not finish within
    the sandbox's own budget, before any record) is raised and recorded like any API failure."""
    runtime = await _runtime()
    runtime._client_or_new().max_attempts = 1
    chutes_env.faults.status_once[("PUT", "/v1/sandboxes/{id}/tar")] = [
        (503, "transcript_unavailable", False, {})
    ]
    with pytest.raises(SandboxError) as info:
        await runtime.write("/app/x.txt", b"x")
    assert info.value.error_code == "transcript_unavailable"
    with pytest.raises(SandboxError):
        await runtime.teardown()
