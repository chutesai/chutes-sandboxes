"""Evidence downloads (``chutes_sandboxes.client``, "Evidence downloads"; client 0.8.11).

* A GET of an evidence export (``EVIDENCE_ROUTES``) compares its body with the size and the sha256
  the API states in its own headers. A body that is not those bytes is a failed transfer: sent
  again, at most ``max_attempts`` in all, then a ``TransportFailure`` that says so.
* A reply without the headers (an earlier API) is taken as it is, and no other route reads them.
* A 429 ``rate_limited`` there waits by its ``Retry-After`` past ``max_attempts``, for at most 15
  minutes in all, and uses up no transfer attempt.
* ``download_evidence`` writes the body to a file as it comes in, under the same rules, and
  ``batch fetch`` takes each export so: no file is left of one not received whole, and memory stays
  flat whatever the size.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import os
import stat
import tarfile
import tracemalloc

import httpx
import pytest

from chutes_sandboxes import batch
from chutes_sandboxes import client as client_mod
from chutes_sandboxes import evidence as ev
from chutes_sandboxes.client import (
    EVIDENCE_RATE_WAIT_SECONDS,
    EXPORT_BYTES_HEADER,
    EXPORT_SHA256_HEADER,
    ApiError,
    SandboxClient,
    TransportFailure,
)

pytestmark = pytest.mark.anyio

RUN = "/v1/runs/00000000-0000-4000-8000-000000000001/evidence"
SANDBOX = "/v1/sandboxes/7a3f0000-0000-4000-8000-000000000002/evidence"
EXPORT = bytes(range(256)) * 40  # 10,240 bytes
SHA = hashlib.sha256(EXPORT).hexdigest()


class Clock:
    """Time moves only when the client sleeps."""

    def __init__(self) -> None:
        self.now, self.sleeps = 0.0, []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class Api:
    """Replies in order: a response, or an exception to raise; the last one repeats."""

    def __init__(self, *replies) -> None:
        self.replies, self.asked = list(replies), []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(request.url.path)
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return httpx.Response(reply.status_code, headers=reply.headers, content=reply.content)


def export(
    body: bytes = EXPORT, *, size: str | None = str(len(EXPORT)), sha: str | None = SHA
) -> httpx.Response:
    """The export's reply: ``body`` under the stated ``size`` and ``sha`` (None: no header)."""
    headers = {"Content-Type": "application/x-tar"}
    if size is not None:
        headers[EXPORT_BYTES_HEADER] = size
    if sha is not None:
        headers[EXPORT_SHA256_HEADER] = sha
    return httpx.Response(200, headers=headers, content=body)


def refusal(retry_after: str | None = None, code: str = "rate_limited") -> httpx.Response:
    body = {"error_code": code, "message": "m", "retryable": True, "request_id": "r"}
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    return httpx.Response(429, headers=headers, json=body)


def client_of(api: Api, clock: Clock, **kwargs) -> SandboxClient:
    return SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "tok_" + "a" * 40},
        transport=httpx.MockTransport(api),
        sleep=clock.sleep,
        clock=clock,
        **kwargs,
    )


async def download(*replies, path: str = RUN, **kwargs) -> tuple[httpx.Response, Api, Clock]:
    api, clock = Api(*replies), Clock()
    async with client_of(api, clock, **kwargs) as client:
        return await client.request("GET", path), api, clock


async def failing(error: type[Exception], *replies, path: str = RUN, **kwargs):
    api, clock = Api(*replies), Clock()
    async with client_of(api, clock, **kwargs) as client:
        with pytest.raises(error) as info:
            await client.request("GET", path)
    return info.value, api, clock


# --- the stated size and sha256 --------------------------------------------------------------


@pytest.mark.parametrize("path", [RUN, SANDBOX])
@pytest.mark.parametrize("stated", [{}, {"size": None}, {"sha": None}])
async def test_a_whole_export_is_taken_at_once(path, stated) -> None:
    response, api, clock = await download(export(**stated), path=path)
    assert response.content == EXPORT and api.asked == [path] and clock.sleeps == []


CUT = EXPORT[:4096]
CHANGED = EXPORT[:-1] + b"?"
BAD = {
    "short": export(CUT),
    "short, size only": export(CUT, sha=None),
    "short, sha256 only": export(CUT, size=None),
    "long": export(EXPORT + b"\0"),
    "empty": export(b""),
    "same size, other bytes": export(CHANGED),
    "same size, other bytes, sha256 only": export(CHANGED, size=None),
    "a size that is none": export(size="10240 bytes"),
    "an empty size": export(size=""),
    "a sha256 that is none": export(sha="abc"),
}


@pytest.mark.parametrize("path", [RUN, SANDBOX])
@pytest.mark.parametrize("name", BAD)
async def test_a_body_that_is_not_the_stated_export_is_sent_again(name, path) -> None:
    response, api, clock = await download(BAD[name], BAD[name], export(), path=path)
    assert response.content == EXPORT
    assert api.asked == [path] * 3 and len(clock.sleeps) == 2  # the usual backoff between them


@pytest.mark.parametrize("name", BAD)
async def test_an_export_never_received_whole_fails_after_the_attempts(name) -> None:
    error, api, _clock = await failing(TransportFailure, BAD[name])
    assert len(api.asked) == 5 and error.sent
    assert str(error).startswith("the evidence export was not received whole in 5 attempts: ")
    assert "stated" in str(error)


async def test_the_failure_names_what_came_and_what_was_stated() -> None:
    error, _, _ = await failing(TransportFailure, export(CUT), max_attempts=2)
    assert str(error) == (
        "the evidence export was not received whole in 2 attempts: 4096 bytes received, 10240 stated"
    )
    error, _, _ = await failing(TransportFailure, export(CHANGED), max_attempts=1)
    got = hashlib.sha256(CHANGED).hexdigest()
    assert str(error).endswith(f"1 attempts: sha256 {got} received, {SHA} stated")


async def test_a_cut_connection_counts_as_the_same_failed_transfer() -> None:
    cut = httpx.RemoteProtocolError("peer closed connection without sending complete message body")
    response, api, _ = await download(cut, export(CUT), cut, export(CHANGED), export())
    assert response.content == EXPORT and len(api.asked) == 5
    error, api, _ = await failing(TransportFailure, cut)
    assert len(api.asked) == 5 and error.sent
    assert str(error) == (
        "the evidence export was not received whole in 5 attempts: reply lost: RemoteProtocolError"
    )


async def test_the_stated_bytes_are_the_exports_before_any_transfer_encoding() -> None:
    zipped = export()
    encoded = httpx.Response(
        200, headers={**zipped.headers, "Content-Encoding": "gzip"}, content=gzip.compress(EXPORT)
    )

    class Raw(Api):
        def __call__(self, request):
            self.asked.append(request.url.path)
            headers = {k: v for k, v in encoded.headers.items() if k.lower() != "content-length"}
            return httpx.Response(
                200, headers=headers, stream=httpx.ByteStream(gzip.compress(EXPORT))
            )

    api, clock = Raw(encoded), Clock()
    async with client_of(api, clock) as client:
        assert (await client.request("GET", RUN)).content == EXPORT
    assert len(api.asked) == 1


def repeated(*pairs: tuple[str, str], body: bytes = EXPORT) -> httpx.Response:
    return httpx.Response(
        200, headers=[("Content-Type", "application/x-tar"), *pairs], content=body
    )


@pytest.mark.parametrize(
    "pairs, whole",
    [
        ([(EXPORT_BYTES_HEADER, "10240")] * 2 + [(EXPORT_SHA256_HEADER, SHA)], True),
        ([(EXPORT_BYTES_HEADER, "10240"), (EXPORT_SHA256_HEADER, f"{SHA}, {SHA.upper()}")], True),
        ([(EXPORT_SHA256_HEADER, SHA)] * 3, True),
        ([(EXPORT_BYTES_HEADER, "10240"), (EXPORT_BYTES_HEADER, "10241")], False),
        ([(EXPORT_SHA256_HEADER, SHA), (EXPORT_SHA256_HEADER, "0" * 64)], False),
        ([(EXPORT_SHA256_HEADER, f"{SHA}, {'0' * 64}")], False),
    ],
)
async def test_a_repeated_identical_header_counts_as_one(pairs, whole) -> None:
    class Same(Api):
        def __call__(self, request):
            self.asked.append(request.url.path)
            return repeated(*pairs)

    api = Same(refusal())
    async with client_of(api, Clock()) as client:
        if whole:
            assert (await client.request("GET", RUN)).content == EXPORT and len(api.asked) == 1
        else:
            with pytest.raises(TransportFailure, match="stated"):
                await client.request("GET", RUN)


# --- what stays as it was -----------------------------------------------------------------------


async def test_an_api_without_the_headers_is_read_as_before() -> None:
    for body in (EXPORT, CUT, b""):
        response, api, clock = await download(export(body, size=None, sha=None))
        assert response.content == body and len(api.asked) == 1 and clock.sleeps == []


@pytest.mark.parametrize(
    "path", [RUN.removesuffix("/evidence"), RUN + "/x", "/v1/sets", SANDBOX.replace("ev", "Ev")]
)
async def test_no_other_route_compares_the_headers(path) -> None:
    response, api, _ = await download(export(CUT), path=path)
    assert response.content == CUT and len(api.asked) == 1


async def test_a_lost_reply_of_another_route_keeps_its_message() -> None:
    lost = httpx.ReadError("lost")
    error, api, _ = await failing(TransportFailure, lost, path="/v1/sets")
    assert str(error) == "reply lost: ReadError" and len(api.asked) == 5


# --- the request rate limit --------------------------------------------------------------------


@pytest.mark.parametrize("path", [RUN, SANDBOX])
async def test_a_rate_limited_download_waits_past_its_attempts(path) -> None:
    replies = [refusal("30") for _ in range(12)]
    response, api, clock = await download(*replies, export(), path=path)
    assert response.content == EXPORT and len(api.asked) == 13
    assert clock.sleeps == [30.0] * 12


async def test_the_rate_limit_uses_up_no_transfer_attempt() -> None:
    limited = [refusal("5") for _ in range(9)]
    response, api, _ = await download(
        *limited, export(CUT), *limited, export(CUT), export(CUT), export(CUT), export()
    )
    assert response.content == EXPORT and len(api.asked) == 23
    error, api, _ = await failing(TransportFailure, *limited, export(CUT))
    assert len(api.asked) == 9 + 5 and "in 5 attempts" in str(error)


async def test_the_rate_limit_is_waited_out_for_15_minutes_in_all() -> None:
    assert EVIDENCE_RATE_WAIT_SECONDS == 900
    error, api, clock = await failing(ApiError, refusal("60"))
    assert (error.status, error.error_code) == (429, "rate_limited") and error.retryable
    assert clock.now == 900 and len(clock.sleeps) == 15 and len(api.asked) == 16
    # Without a Retry-After: every 10 s, to the same bound.
    error, api, clock = await failing(ApiError, refusal())
    assert clock.now == 900 and set(clock.sleeps) == {10.0} and len(api.asked) == 91


async def test_a_retry_after_past_what_is_left_is_raised_at_once() -> None:
    error, api, clock = await failing(ApiError, refusal("901"))
    assert error.error_code == "rate_limited" and len(api.asked) == 1 and clock.sleeps == []
    error, api, clock = await failing(ApiError, refusal("800"), refusal("101"))
    assert len(api.asked) == 2 and clock.sleeps == [800.0]


async def test_the_bound_holds_for_a_clock_that_never_moves() -> None:
    """The bound is on the time waited, so a caller's own ``sleep`` cannot make it endless."""
    api, clock = Api(refusal("60")), Clock()

    async def no_sleep(_seconds: float) -> None:
        return None

    async with SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "tok_" + "a" * 40},
        transport=httpx.MockTransport(api),
        sleep=no_sleep,
        clock=clock,
    ) as client:
        with pytest.raises(ApiError):
            await client.request("GET", RUN)
    assert len(api.asked) == 16


async def test_other_routes_and_other_refusals_keep_their_attempts() -> None:
    error, api, _ = await failing(ApiError, refusal("1"), path="/v1/sets")
    assert error.error_code == "rate_limited" and len(api.asked) == 5
    error, api, _ = await failing(ApiError, refusal("1", code="too_many_operations"))
    assert error.error_code == "too_many_operations" and len(api.asked) == 5


# --- a batch's exports --------------------------------------------------------------------------


def batch_api(evidence: Api):
    manifest = {
        "schema": "chutes.sandbox-batch-manifest.v1",
        "batch_id": "b1",
        "children": [{"index": 0, "run_id": "r0", "export_sha256": SHA}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/manifest"):
            return httpx.Response(200, json=manifest)
        return evidence(request)

    return handler


async def test_a_batchs_export_is_fetched_whole_or_not_written(tmp_path) -> None:
    out = tmp_path / "runs" / batch.export_name(0, "r0")
    api, clock = Api(export(CUT)), Clock()
    async with client_of(batch_api(api), clock) as client:
        with pytest.raises(TransportFailure, match="not received whole in 5 attempts"):
            await batch.fetch_batch(client, "b1", tmp_path)
    assert list((tmp_path / "runs").iterdir()) == []
    api, clock = Api(refusal("30"), export(CUT), export()), Clock()
    async with client_of(batch_api(api), clock) as client:
        done = await batch.fetch_batch(client, "b1", tmp_path)
    assert done["fetched"] == [0] and out.read_bytes() == EXPORT
    assert json.loads((tmp_path / "manifest.json").read_text())["batch_id"] == "b1"
    assert len(api.asked) == 3


# --- to a file --------------------------------------------------------------------------------


@pytest.mark.parametrize("path", [RUN, SANDBOX])
async def test_an_export_goes_to_the_file_under_the_same_rules(tmp_path, path) -> None:
    out = tmp_path / "e.tar"
    out.write_bytes(b"an older file, longer than nothing" * 1000)
    cut = httpx.ReadError("cut")
    api = Api(refusal("30"), export(EXPORT + b"\0"), cut, export(CHANGED), export())
    async with client_of(api, Clock()) as client:
        saved = await client.download_evidence(path, out)
    assert (saved.size, saved.sha256) == (len(EXPORT), SHA) and out.read_bytes() == EXPORT
    assert len(api.asked) == 5


@pytest.mark.parametrize(
    "reply, error",
    [
        (export(CUT), TransportFailure),
        (httpx.ReadError("cut"), TransportFailure),
        (refusal("901"), ApiError),
        (httpx.Response(404, json={"error_code": "run_not_found", "message": "m"}), ApiError),
        (httpx.Response(302, headers={"Location": "/login"}, content=b"sign in"), TransportFailure),
    ],
)
async def test_a_download_that_fails_leaves_the_target_as_it_was(tmp_path, reply, error) -> None:
    out = tmp_path / "e.tar"
    async with client_of(Api(reply), Clock()) as client:
        with pytest.raises(error):
            await client.download_evidence(RUN, out)
        assert list(tmp_path.iterdir()) == []
        out.write_bytes(EXPORT)  # a good older file stays
        with pytest.raises(error):
            await client.download_evidence(RUN, out)
    assert [p.name for p in tmp_path.iterdir()] == ["e.tar"] and out.read_bytes() == EXPORT


@pytest.mark.parametrize("whole", [True, False])
async def test_a_link_at_the_target_is_replaced_and_never_written_through(tmp_path, whole) -> None:
    other, out = tmp_path / "other", tmp_path / "e.tar"
    other.write_bytes(b"precious")
    out.symlink_to(other)
    async with client_of(Api(export() if whole else export(CUT)), Clock()) as client:
        if whole:
            await client.download_evidence(RUN, out)
            assert not out.is_symlink() and out.read_bytes() == EXPORT
        else:
            with pytest.raises(TransportFailure):
                await client.download_evidence(RUN, out)
            assert out.is_symlink()
    assert other.read_bytes() == b"precious"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["e.tar", "other"]


async def test_the_file_is_a_new_one_with_ordinary_permissions(tmp_path, monkeypatch) -> None:
    old = os.umask(0o027)
    try:
        async with client_of(Api(export()), Clock()) as client:
            await client.download_evidence(RUN, tmp_path / "e.tar")
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "e.tar").stat().st_mode) == 0o640
    # Its name is opened exclusively: a file or a link already there is refused, not used.
    monkeypatch.setattr(client_mod.secrets, "token_hex", lambda _n: "0" * 16)
    planted, other = tmp_path / ("x.tar." + "0" * 16 + ".part"), tmp_path / "other"
    other.write_bytes(b"precious")
    planted.symlink_to(other)
    async with client_of(Api(export()), Clock()) as client:
        with pytest.raises(FileExistsError):
            await client.download_evidence(RUN, tmp_path / "x.tar")
    assert planted.is_symlink() and other.read_bytes() == b"precious"


class Paced(httpx.AsyncByteStream):
    """``body`` in ten pieces, each after ``turns`` turns of the event loop."""

    def __init__(self, body: bytes, turns: int) -> None:
        self.body, self.turns = body, turns

    async def __aiter__(self):
        size = len(self.body) // 10
        for n in range(10):
            for _ in range(self.turns):
                await asyncio.sleep(0)
            yield self.body[n * size : (n + 1) * size if n < 9 else None]


@pytest.mark.parametrize("second", [EXPORT, CUT, CHANGED])
@pytest.mark.parametrize("turns", [(1, 5), (5, 1), (3, 3)])
@pytest.mark.parametrize("how", ["download_evidence", "fetch_batch"])
async def test_two_downloads_to_one_target_never_mix(tmp_path, how, turns, second) -> None:
    """At once, whichever ends first and whether the other is whole: each that says it is fetched
    leaves the export there, and nothing else stays."""
    headers = {EXPORT_BYTES_HEADER: str(len(EXPORT)), EXPORT_SHA256_HEADER: SHA}

    def api(body: bytes, pace: int):
        def evidence(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers=headers, stream=Paced(body, pace))

        return batch_api(evidence)

    out = tmp_path / "runs" / batch.export_name(0, "r0")
    out.parent.mkdir()

    async def one(body: bytes, pace: int) -> bool:
        async with client_of(api(body, pace), Clock(), max_attempts=1) as client:
            try:
                if how == "fetch_batch":
                    assert (await batch.fetch_batch(client, "b1", tmp_path))["fetched"] == [0]
                else:
                    assert (await client.download_evidence(RUN, out)).sha256 == SHA
            except TransportFailure:
                return False
            assert out.read_bytes() == EXPORT
            return True

    done = await asyncio.gather(one(EXPORT, turns[0]), one(second, turns[1]))
    assert done == [True, second == EXPORT]
    assert out.read_bytes() == EXPORT and list(out.parent.iterdir()) == [out]


async def test_a_batchs_older_export_stays_when_its_new_one_is_not_the_manifests(tmp_path) -> None:
    out = tmp_path / "runs" / batch.export_name(0, "r0")
    out.parent.mkdir()
    out.write_bytes(b"older")
    another = hashlib.sha256(CHANGED).hexdigest()
    for reply, error in (
        (export(CUT), TransportFailure),
        (export(CHANGED, sha=another), ValueError),
    ):
        async with client_of(batch_api(Api(reply)), Clock()) as client:
            with pytest.raises(error):
                await batch.fetch_batch(client, "b1", tmp_path)
        assert out.read_bytes() == b"older" and list(out.parent.iterdir()) == [out]


async def test_only_the_expected_export_takes_the_targets_place(tmp_path) -> None:
    out = tmp_path / "e.tar"
    out.write_bytes(b"older")
    async with client_of(Api(export()), Clock()) as client:
        with pytest.raises(ValueError, match=f"sha256 {SHA}, not {'0' * 64}"):
            await client.download_evidence(RUN, out, expect_sha256="0" * 64)
        assert out.read_bytes() == b"older" and len(list(tmp_path.iterdir())) == 1
        await client.download_evidence(RUN, out, expect_sha256=SHA)
    assert out.read_bytes() == EXPORT and len(list(tmp_path.iterdir())) == 1


async def test_only_an_exports_route_is_downloaded(tmp_path) -> None:
    api = Api(export())
    async with client_of(api, Clock()) as client:
        with pytest.raises(ValueError, match="not an evidence export's"):
            await client.download_evidence("/v1/sets", tmp_path / "x")
    assert api.asked == [] and list(tmp_path.iterdir()) == []


MIB = 1024 * 1024


class Large(httpx.AsyncByteStream):
    """``mib`` MiB, one at a time; ``cut`` of them never come."""

    def __init__(self, mib: int, cut: int = 0) -> None:
        self.mib = mib - cut

    async def __aiter__(self):
        for n in range(self.mib):
            yield bytes([n % 251]) * MIB


def large_sha(mib: int) -> str:
    digest = hashlib.sha256()
    for n in range(mib):
        digest.update(bytes([n % 251]) * MIB)
    return digest.hexdigest()


def large_api(mib: int, fails: int):
    """A batch of one run whose export is ``mib`` MiB, cut short ``fails`` times first."""
    asked: list[str] = []
    sha = large_sha(mib)
    manifest = {
        "schema": "chutes.sandbox-batch-manifest.v1",
        "batch_id": "b1",
        "children": [{"index": 0, "run_id": "r0", "export_sha256": sha}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/manifest"):
            return httpx.Response(200, json=manifest)
        asked.append(request.url.path)
        headers = {EXPORT_BYTES_HEADER: str(mib * MIB), EXPORT_SHA256_HEADER: sha}
        return httpx.Response(
            200, headers=headers, stream=Large(mib, 1 if len(asked) <= fails else 0)
        )

    return handler, asked


async def test_memory_stays_flat_whatever_the_size_and_the_failures(tmp_path) -> None:
    """48 MiB, whole at the fifth attempt: a fetch into a directory, again over the files it wrote,
    and the read of one member take a few MiB; the bytes, asked for, take one copy."""
    handler, asked = large_api(48, 4)
    async with client_of(handler, Clock()) as client:
        tracemalloc.start()
        try:
            done = await batch.fetch_batch(client, "b1", tmp_path)
            again = await batch.fetch_batch(client, "b1", tmp_path)
            flat = tracemalloc.get_traced_memory()[1]
            tracemalloc.reset_peak()
            asked.clear()
            response = await client.request("GET", RUN)
            held = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    assert (done["fetched"], again["fetched"], again["kept"]) == ([0], [], [0])
    (written,) = (tmp_path / "runs").iterdir()
    assert written.stat().st_size == 48 * MIB == len(response.content)
    assert flat < 8 * MIB, flat
    assert held < 48 * MIB * 1.5, held


def test_one_member_is_read_without_the_rest(tmp_path) -> None:
    path = tmp_path / "e.tar"
    with tarfile.open(path, "w") as archive:
        for name, data in (("a", b"1"), ("request/spec.json", b"{}"), ("big", b"\0" * MIB)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        archive.addfile(tarfile.TarInfo("dir/"))
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "a"
        archive.addfile(link)
    assert ev.file_member(path, "request/spec.json") == b"{}"
    assert ev.file_member(path, "none") is None
    with pytest.raises(ev.EvidenceError, match="link is refused"):
        ev.file_member(path, "link")
    path.write_bytes(b"not a tar" * 100)
    with pytest.raises(ev.NotAnExport):
        ev.file_member(path, "a")


async def test_the_routes_and_names() -> None:
    assert client_mod.EVIDENCE_ROUTES == {"/v1/runs/{id}/evidence", "/v1/sandboxes/{id}/evidence"}
    assert (EXPORT_BYTES_HEADER, EXPORT_SHA256_HEADER) == (
        "X-Sandbox-Export-Bytes",
        "X-Sandbox-Export-Sha256",
    )
