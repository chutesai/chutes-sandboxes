"""``SandboxClient``'s image methods and the ``python -m chutes_sandboxes.images`` CLI against the
fake API's image routes: an upload in parts of one resumable session, an import, the job's status
polling, the errors surfaced, and the CLI printing the usable reference.

The client, the CLI and the fake follow the sandbox API's contract (the byte copies in
``tests/fixtures/api/``): parts numbered from 1 and exactly the session's ``part_bytes`` long
except the last, ``import_id`` in the listing, the sandbox API's job view, status codes and
refusal codes, the resume route ``GET /v1/images/uploads/{id}``, and the two operations the
sandbox API accepts again (a part, and a completion that names the same job)."""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

import httpx
import jsonschema
import pytest

from chutes_sandboxes import images as cli
from chutes_sandboxes.client import (
    PART_BYTES,
    ApiError,
    ImageJobFailed,
    SandboxClient,
    TransportFailure,
    UploadInterrupted,
)
from chutes_sandboxes.credentials import SITE_API_URL, no_key
from tests.conftest import REPO_ROOT
from tests.fakes.fake_api import PASSWORD
from tests.fakes.oci_archive import make_oci_archive

SESSION = ("POST", "/v1/images/uploads")
RESUME = ("GET", "/v1/images/uploads/{id}")
PART = ("PUT", "/v1/images/uploads/{id}/parts/{id}")
COMPLETE = ("POST", "/v1/images/uploads/{id}/complete")
JOB = ("GET", "/v1/images/jobs/{id}")
# The job errors the contract names, each surfaced with its code.
JOB_ERRORS = (
    "unsupported_archive",
    "platform_not_amd64",
    "too_large",
    "digest_mismatch",
    "registry_not_supported",
    "reference_not_found",
    "quota_exceeded",
    "timeout",
    "push_failed",
)
SMALL_PARTS = 2048
OPENAPI = json.loads((REPO_ROOT / "tests/fixtures/api/openapi.json").read_text())
ERROR_STATUS = {
    c["error_code"]: c["http_status"]
    for c in json.loads((REPO_ROOT / "tests/fixtures/api/error-codes.json").read_text())["codes"]
}


def _archive(tmp_path: Path, name: str = "tools.tar") -> tuple[Path, str]:
    """An OCI image-layout archive of a few KiB (three parts of 2 KiB), and its manifest digest."""
    path = tmp_path / name
    payload = bytes(range(256)) * 16
    digest = make_oci_archive(path, [{"usr/local/bin/tool": payload, "etc/tool.conf": b"x=1\n"}])
    assert path.stat().st_size > 4096
    return path, digest


def _docker_archive(tmp_path: Path) -> Path:
    """The Docker v1 "docker-archive" layout (``manifest.json``, no ``oci-layout``)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in (("manifest.json", b"[]"), ("repositories", b"{}")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    path = tmp_path / "docker.tar"
    path.write_bytes(buf.getvalue())
    return path


def _parts(stack) -> list[tuple[int, int]]:
    """(part number, bytes) of every part PUT, in order."""
    return [(int(r["path"].rsplit("/", 1)[1]), len(r["body"])) for r in stack.calls(*PART)]


def _exact_parts(size: int, part_bytes: int) -> list[tuple[int, int]]:
    """The sandbox API's parts of an archive: 1 to n, each ``part_bytes`` long except the last."""
    count = -(-size // part_bytes)
    return [(n, min(part_bytes, size - (n - 1) * part_bytes)) for n in range(1, count + 1)]


# ----------------------------------------------------------------------- the client methods


@pytest.mark.anyio
async def test_an_upload_goes_in_parts_of_one_session_and_is_admitted(
    fake_client, fake_stack, tmp_path
) -> None:
    fake_stack.upload_part_bytes = SMALL_PARTS
    path, manifest_digest = _archive(tmp_path)
    size = path.stat().st_size
    job = await fake_client.upload_image(path)
    assert job["state"] == "queued" and job["kind"] == "upload"
    (session,) = [json.loads(r["body"]) for r in fake_stack.calls(*SESSION)]
    assert session == {"bytes": size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    assert _parts(fake_stack) == _exact_parts(size, SMALL_PARTS)
    assert len(fake_stack.calls(*COMPLETE)) == 1
    admitted = await fake_client.wait_image(job["id"])
    reference = admitted["reference"]
    assert reference.startswith("sandbox/u/") and reference.endswith(f"@{manifest_digest}")
    rows = await fake_client.list_images()
    (mine,) = [r for r in rows if r["visibility"] == "private"]
    assert f"{mine['repository']}@{mine['manifest_digest']}" == reference
    assert isinstance(mine["import_id"], int) and mine["import_id"] == admitted["import_id"]
    assert mine["source_reference"] == "oci-archive:sha256:" + session["sha256"]
    assert {r["visibility"] for r in rows} == {"shared", "private"}


@pytest.mark.anyio
async def test_the_part_size_is_the_sessions(fake_client, fake_stack, tmp_path) -> None:
    """The stack's session names ``part_bytes`` (30 MiB on the vms stack): the client sends
    exactly that, so the small archive is one part, number 1. A session whose part size is over
    30 MiB, the site's body limit, is not used."""
    path, _ = _archive(tmp_path)
    assert PART_BYTES == 30 * 1024 * 1024 == fake_stack.upload_part_bytes
    job = await fake_client.upload_image(path)
    assert job["state"] == "queued"
    assert _parts(fake_stack) == [(1, path.stat().st_size)]
    fake_stack.upload_part_bytes = PART_BYTES + 1
    with pytest.raises(TransportFailure, match="part size"):
        await fake_client.upload_image(path)
    assert len(fake_stack.calls(*PART)) == 1


@pytest.mark.anyio
async def test_a_part_whose_reply_is_lost_is_sent_again_in_the_same_session(
    fake_client, fake_stack, tmp_path
) -> None:
    fake_stack.upload_part_bytes = SMALL_PARTS
    path, _ = _archive(tmp_path)
    # Part 2's reply is lost after the origin stored it; part 3 first meets an edge 504.
    fake_stack.faults.sequence[PART] = ["pass", "lost", "pass", "504:edge_upstream_timeout"]
    job = await fake_client.upload_image(path)
    count = -(-path.stat().st_size // SMALL_PARTS)
    assert count >= 4 and fake_stack.faults.sequence[PART] == []
    assert [n for n, _ in _parts(fake_stack)] == [1, 2, *range(2, count + 1)]
    assert len(fake_stack.calls(*SESSION)) == 1
    assert (await fake_client.wait_image(job["id"]))["state"] == "admitted"


@pytest.mark.anyio
async def test_an_interrupted_upload_resumes_in_its_session_with_only_its_missing_parts(
    fake_client, fake_stack, tmp_path
) -> None:
    fake_stack.upload_part_bytes = SMALL_PARTS
    path, manifest_digest = _archive(tmp_path)
    fake_stack.faults.sequence[PART] = ["pass", "pass", "503:edge_upstream_unavailable"]
    with pytest.raises(UploadInterrupted) as info:
        await fake_client.upload_image(path)
    stopped = info.value
    count = -(-path.stat().st_size // SMALL_PARTS)
    assert stopped.next_part == 3 and stopped.parts == count
    assert isinstance(stopped.cause, ApiError) and stopped.cause.status == 503
    assert fake_stack.calls(*COMPLETE) == []
    job = await fake_client.upload_image(path, upload_id=stopped.upload_id)
    assert len(fake_stack.calls(*SESSION)) == 1 and len(fake_stack.calls(*RESUME)) == 1
    # Parts 1 and 2 reached the origin; the edge's 503 for part 3 did not; the resume read the
    # session's parts_received and sent only 3 on.
    assert [n for n, _ in _parts(fake_stack)] == [1, 2, *range(3, count + 1)]
    admitted = await fake_client.wait_image(job["id"])
    assert admitted["reference"].endswith(f"@{manifest_digest}")


@pytest.mark.anyio
async def test_a_resume_names_the_archive_of_its_session(fake_client, fake_stack, tmp_path) -> None:
    fake_stack.upload_part_bytes = SMALL_PARTS
    path, _ = _archive(tmp_path)
    (tmp_path / "other").mkdir()
    other, _ = _archive(tmp_path / "other")
    other.write_bytes(other.read_bytes() + b"\0" * 512)
    fake_stack.faults.sequence[PART] = ["503:edge_upstream_unavailable"]
    with pytest.raises(UploadInterrupted) as info:
        await fake_client.upload_image(path)
    with pytest.raises(ValueError, match=info.value.upload_id):
        await fake_client.upload_image(other, upload_id=info.value.upload_id)
    assert _parts(fake_stack) == [] and fake_stack.calls(*COMPLETE) == []


@pytest.mark.anyio
async def test_a_completion_whose_reply_is_lost_is_sent_again_and_names_the_same_job(
    fake_client, fake_stack, tmp_path
) -> None:
    """The sandbox API answers a second completion 200 with the job of the first, so a
    completion whose outcome is unknown is sent again: one job, never a second."""
    path, manifest_digest = _archive(tmp_path)
    fake_stack.faults.sequence[COMPLETE] = ["lost"]
    job = await fake_client.upload_image(path)
    assert len(fake_stack.calls(*COMPLETE)) == 2 and len(fake_stack.image_jobs) == 1
    assert job["id"] == next(iter(fake_stack.image_jobs))
    # Resuming the completed session sends no part and names the same job again.
    again = await fake_client.upload_image(path, upload_id=job["upload_id"])
    assert again["id"] == job["id"] and len(fake_stack.image_jobs) == 1
    assert _parts(fake_stack) == [(1, path.stat().st_size)]
    admitted = await fake_client.wait_image(job["id"])
    assert admitted["reference"].endswith(f"@{manifest_digest}")


@pytest.mark.anyio
async def test_an_import_is_followed_through_its_states_to_its_reference(
    fake_client, fake_stack
) -> None:
    fake_stack.image_job_polls = 2
    job = await fake_client.import_image("ghcr.io/example/tools:1.0")
    assert job["state"] == "queued" and job["source_reference"] == "ghcr.io/example/tools:1.0"
    assert job["progress"] == {"bytes_done": 0, "bytes_total": 0} and job["import_id"] is None
    seen: list[str] = []
    admitted = await fake_client.wait_image(
        job["id"], poll_seconds=3.0, on_update=lambda view: seen.append(view["state"])
    )
    assert seen == ["running", "running", "admitted"]
    assert len(fake_stack.calls(*JOB)) == 3 and fake_client.sleeps == [3.0, 3.0]
    assert admitted["reference"].startswith("sandbox/u/")
    assert admitted["reference"].split("@")[0].endswith("/ghcr.io/example/tools")
    assert admitted["progress"]["bytes_done"] == admitted["progress"]["bytes_total"]
    assert isinstance(admitted["import_id"], int)
    assert (await fake_client.image_job(job["id"]))["state"] == "admitted"
    short = await fake_client.import_image("python:3.12-slim")
    assert short["source_reference"] == "docker.io/library/python:3.12-slim"


@pytest.mark.anyio
async def test_a_job_still_running_at_the_wait_limit_raises_timeout(
    fake_client, fake_stack
) -> None:
    fake_stack.image_job_polls = 5
    job = await fake_client.import_image("python:3.12-slim")
    with pytest.raises(TimeoutError, match=job["id"]):
        await fake_client.wait_image(job["id"], timeout_seconds=0)


@pytest.mark.anyio
@pytest.mark.parametrize("code", JOB_ERRORS)
async def test_a_failed_job_surfaces_its_code_and_message(fake_client, fake_stack, code) -> None:
    fake_stack.image_failures["docker.io/library/alpine:3.20"] = (code, f"the {code} message")
    job = await fake_client.import_image("docker.io/library/alpine:3.20")
    with pytest.raises(ImageJobFailed) as info:
        await fake_client.wait_image(job["id"])
    assert info.value.error_code == code and info.value.message == f"the {code} message"
    assert info.value.job_id == job["id"] and code in str(info.value)


@pytest.mark.anyio
async def test_the_apis_refusals_reach_the_caller(fake_client, fake_stack, tmp_path) -> None:
    """The sandbox API's codes: an unsupported registry is refused by the route (400
    ``invalid_request``, ``reason: registry_not_supported``); a docker-archive fails its job naming
    the accepted format and the guide, and no producer command; a third active import is 429
    ``sandbox_quota_exceeded`` (``reason: quota_exceeded``); an unknown job or image is 404
    ``not_found``; a completion with a part missing is 400 ``parts_missing``."""
    with pytest.raises(ApiError) as registry:
        await fake_client.import_image("quay.io/example/tools:1.0")
    assert (registry.value.status, registry.value.error_code) == (400, "invalid_request")
    assert registry.value.details["reason"] == "registry_not_supported"
    job = await fake_client.upload_image(_docker_archive(tmp_path))
    with pytest.raises(ImageJobFailed) as info:
        await fake_client.wait_image(job["id"])
    assert info.value.error_code == "unsupported_archive"
    assert "not an OCI image layout" in info.value.message
    assert 'see "Bring your own image" in the Integrate guide' in info.value.message
    assert not re.search(r"docker save|buildx|podman|skopeo", info.value.message)
    await fake_client.import_image("python:3.12-slim")
    await fake_client.import_image("python:3.13-slim")
    with pytest.raises(ApiError) as refused:
        await fake_client.import_image("python:3.14-slim")
    assert (refused.value.status, refused.value.error_code) == (429, "sandbox_quota_exceeded")
    assert refused.value.details["reason"] == "quota_exceeded"
    with pytest.raises(ApiError) as missing:
        await fake_client.image_job("00000000-0000-4000-8000-000000000000")
    assert (missing.value.status, missing.value.error_code) == (404, "not_found")
    with pytest.raises(ApiError) as other:
        await fake_client.delete_image(999999)
    assert (other.value.status, other.value.error_code) == (404, "not_found")
    fake_stack.upload_part_bytes = SMALL_PARTS
    path, _ = _archive(tmp_path)
    fake_stack.faults.sequence[PART] = ["pass", "503:edge_upstream_unavailable"]
    with pytest.raises(UploadInterrupted) as stopped:
        await fake_client.upload_image(path)
    upload_id = stopped.value.upload_id
    with pytest.raises(ApiError) as incomplete:
        await fake_client.request("POST", f"/v1/images/uploads/{upload_id}/complete")
    assert (incomplete.value.status, incomplete.value.error_code) == (400, "invalid_request")
    assert incomplete.value.details["reason"] == "parts_missing"


@pytest.mark.anyio
async def test_delete_removes_only_the_callers_image(fake_client, fake_stack) -> None:
    admitted = await fake_client.wait_image(
        (await fake_client.import_image("docker.io/example/tools:2"))["id"]
    )
    deleted = await fake_client.delete_image(admitted["import_id"])
    assert deleted == {
        "import_id": admitted["import_id"],
        "reference": admitted["reference"],
        "state": "deleted",
    }
    assert all(r["import_id"] != admitted["import_id"] for r in await fake_client.list_images())
    assert [r["visibility"] for r in await fake_client.list_images()] == ["shared"]


class _Recorder(httpx.AsyncBaseTransport):
    """Every exchange on the fake's transport: method, path, request body, status, reply."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.exchanges: list[tuple[str, str, bytes, int, bytes]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self.inner.handle_async_request(request)
        body = await response.aread()
        self.exchanges.append(
            (request.method, request.url.path, request.content, response.status_code, body)
        )
        return httpx.Response(
            response.status_code, headers=response.headers, content=body, request=request
        )


def _api_operation(method: str, path: str) -> tuple[dict, dict[str, str]]:
    """The sandbox API's operation for a request, literal routes first, and its path parameters."""
    for template in sorted(OPENAPI["paths"], key=lambda t: t.count("{")):
        names = re.findall(r"\{([^}]+)\}", template)
        match = re.fullmatch(re.sub(r"\{[^}]+\}", "([^/]+)", template), path)
        operation = OPENAPI["paths"][template].get(method.lower())
        if match and operation:
            return operation, dict(zip(names, match.groups(), strict=True))
    raise AssertionError(f"not an API route: {method} {path}")


def _valid(instance, schema: dict) -> None:
    jsonschema.validate(
        instance,
        {**schema, "components": OPENAPI["components"]},
        cls=jsonschema.Draft202012Validator,
    )


@pytest.mark.anyio
async def test_every_image_request_and_reply_is_the_apis_contract(fake_stack, tmp_path) -> None:
    """Every request the image methods send, and every reply the fake gives them, is the sandbox
    API's contract: a published route and method, path parameters and JSON bodies of its schemas, a
    declared status with a body of its schema, and refusal codes at their published status."""

    async def no_sleep(seconds: float) -> None:
        return None

    recorder = _Recorder(fake_stack.transport())
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=recorder,
        sleep=no_sleep,
    )
    fake_stack.upload_part_bytes = SMALL_PARTS
    path, _ = _archive(tmp_path)
    fake_stack.faults.sequence[PART] = ["pass", "503:edge_upstream_unavailable"]
    async with client:
        with pytest.raises(UploadInterrupted) as stopped:
            await client.upload_image(path)
        job = await client.upload_image(path, upload_id=stopped.value.upload_id)
        await client.upload_image(path, upload_id=stopped.value.upload_id)
        uploaded = await client.wait_image(job["id"], poll_seconds=0)
        imported = await client.wait_image(
            (await client.import_image("ghcr.io/example/tools:1.0"))["id"], poll_seconds=0
        )
        await client.list_images()
        await client.delete_image(imported["import_id"])
        await client.delete_image(uploaded["import_id"])
        for refused in (
            client.import_image("quay.io/example/tools:1.0"),
            client.image_job("00000000-0000-4000-8000-000000000000"),
            client.delete_image(imported["import_id"]),
        ):
            with pytest.raises(ApiError):
                await refused
    statuses = set()
    for method, url_path, sent, status, reply in recorder.exchanges:
        if status == 503:  # the edge's scripted answer, not the origin's
            continue
        operation, params = _api_operation(method, url_path)
        for param in operation.get("parameters") or []:
            if param["in"] == "path":
                value = params[param["name"]]
                if param["schema"].get("type") == "integer":
                    assert value.isdigit(), (url_path, param["name"])
                    _valid(int(value), param["schema"])
                else:
                    _valid(value, param["schema"])
        content = (operation.get("requestBody") or {}).get("content") or {}
        if "application/json" in content:
            _valid(json.loads(sent), content["application/json"]["schema"])
        assert str(status) in operation["responses"], (method, url_path, status)
        declared = operation["responses"][str(status)].get("content") or {}
        body = json.loads(reply)
        _valid(body, declared["application/json"]["schema"])
        if status >= 400:
            assert ERROR_STATUS[body["error_code"]] == status, body
        statuses.add((method, status))
    assert {("POST", 201), ("PUT", 200), ("POST", 202), ("POST", 200), ("GET", 200)} <= statuses
    assert {("DELETE", 202), ("POST", 400), ("GET", 404), ("DELETE", 404)} <= statuses


# ------------------------------------------------------------------------------ the CLI


def test_the_wheel_names_the_format_and_the_guide_and_no_producer_command(capsys) -> None:
    """The CLI's docstring and help say "an OCI image-layout archive" and
    point to INTEGRATE's "Bring your own image" section; no file of the wheel's package names a
    command that writes an archive (the live check decides which ones INTEGRATE names)."""
    texts = [cli.__doc__ or ""]
    for argv in (["--help"], ["upload", "--help"]):
        with pytest.raises(SystemExit):
            cli.main(argv)
        texts.append(capsys.readouterr().out)
    for text in texts:
        flat = " ".join(text.split())
        assert "an OCI image-layout archive" in flat
        assert 'see "Bring your own image" in the Integrate guide' in flat
    producer = re.compile(r"docker save|buildx|podman save|skopeo|oci-archive", re.IGNORECASE)
    package = REPO_ROOT / "src/chutes_sandboxes"
    files = [p for p in package.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    assert files
    for path in files:
        assert not producer.search(path.read_text(errors="replace")), path


@pytest.fixture
def cli_env(chutes_env, monkeypatch):
    monkeypatch.setattr(cli, "POLL_SECONDS", 0.0)
    return chutes_env


def test_the_cli_upload_prints_only_the_reference(cli_env, tmp_path, capsys) -> None:
    path, manifest_digest = _archive(tmp_path)
    assert cli.main(["upload", str(path)]) == 0
    out, err = capsys.readouterr()
    (reference,) = out.splitlines()
    assert reference.startswith("sandbox/u/") and reference.endswith(f"@{manifest_digest}")
    (job_id,) = list(cli_env.image_jobs)
    assert f"import job {job_id}: queued" in err and f"import job {job_id}: admitted" in err
    assert cli.main(["status", job_id]) == 0
    assert capsys.readouterr().out == f"{reference}\n"


def test_the_cli_import_prints_the_reference_and_list_shows_it(cli_env, capsys) -> None:
    assert cli.main(["import", "ghcr.io/example/tools:1.0"]) == 0
    reference = capsys.readouterr().out.strip()
    assert reference.startswith("sandbox/u/") and "@sha256:" in reference
    assert cli.main(["list"]) == 0
    rows = [line.split("\t") for line in capsys.readouterr().out.splitlines()]
    (mine,) = [row for row in rows if row[1] == "private"]
    assert mine[2:] == [reference, "ghcr.io/example/tools:1.0"]
    assert [len(row) for row in rows] == [4, 4]
    (row,) = [r for r in cli_env.images if r.get("owner_account")]
    assert mine[0] == str(row["import_id"])
    assert cli.main(["delete", mine[0]]) == 0
    assert cli.main(["list"]) == 0
    assert reference not in capsys.readouterr().out


def test_the_cli_names_the_command_that_resumes_an_interrupted_upload(
    cli_env, tmp_path, capsys
) -> None:
    path, _ = _archive(tmp_path)
    size = path.stat().st_size
    # The stack's parts are 30 MiB, so the archive is one part: it stops at part 1.
    cli_env.faults.sequence[PART] = ["503:edge_upstream_unavailable"]
    assert cli.main(["upload", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    (upload_id,) = list(cli_env.uploads)
    assert f"upload {upload_id} stopped at part 1 of 1" in err
    assert f"resume with: {cli.PROG} upload {path} --resume {upload_id}\n" in err
    assert cli.main(["upload", str(path), "--resume", upload_id]) == 0
    assert capsys.readouterr().out.startswith("sandbox/u/")
    # The edge's 503 never reached the origin: the one part it stored is the resume's.
    assert len(cli_env.calls(*SESSION)) == 1 and _parts(cli_env) == [(1, size)]


def test_the_cli_reports_a_failed_import_and_prints_no_reference(cli_env, capsys) -> None:
    cli_env.image_failures["docker.io/library/alpine:3.20"] = ("reference_not_found", "gone")
    assert cli.main(["import", "alpine:3.20"]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "import failed: reference_not_found: gone" in err
    assert cli.main(["import", "quay.io/example/tools:1.0"]) == 1
    assert "refused: invalid_request" in capsys.readouterr().err
    assert cli.main(["delete", "999999"]) == 1
    assert "refused: not_found" in capsys.readouterr().err


def test_the_cli_refuses_from_part_and_a_missing_url(
    cli_env, tmp_path, capsys, monkeypatch
) -> None:
    """A resume reads its session's parts from the sandbox API, so there is no ``--from-part``."""
    path, _ = _archive(tmp_path)
    with pytest.raises(SystemExit) as info:
        cli.main(["upload", str(path), "--resume", "x", "--from-part", "1"])
    assert info.value.code == 2
    monkeypatch.delenv("CHUTES_SANDBOX_URL")
    assert cli.main(["list"]) == 2
    assert "CHUTES_SANDBOX_URL" in capsys.readouterr().err


def test_the_cli_says_what_to_do_without_a_key(cli_env, capsys, monkeypatch) -> None:
    monkeypatch.delenv("CHUTES_SANDBOX_URL")
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN")
    monkeypatch.delenv("CHUTES_VMS_API_KEY", raising=False)
    assert cli.main(["list"]) == 2
    out, err = capsys.readouterr()
    assert (out, err) == ("", f"{cli.PROG}: {no_key(SITE_API_URL)}\n") and cli_env.requests == []


def test_the_cli_names_the_token_page_for_a_refused_token(cli_env, capsys, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.canary")
    assert cli.main(["list"]) == 1
    err = capsys.readouterr().err
    assert "refused: unauthorized: the sandbox API does not accept the token in " in err
    assert "Create one at your site's token page" in err and "canary" not in err
