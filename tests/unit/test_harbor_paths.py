"""The sandbox paths the Harbor environment sends (client 0.7.2): every path a file, stat or
archive request names is in sandboxd's own form (``harbor.sandbox_path``, the shared module's
``normalise_path``), which sandboxd reports back in its records and the service compares with
the request. A task's artifact declared as ``/app/evalbench/`` is sent as ``/app/evalbench``.

* The normalised forms, each equal to the shared module's and unchanged when normalised again.
* The refusals before any request: not absolute, the root, a ``..`` above the root, and what
  sandboxd refuses (a NUL, over 4,096 characters).
* The environment's requests, direct (a scripted API) and in the runner (``RunnerEnvironment``
  on the run's recording client): ``GET /stat``, ``GET /tar``, ``GET /files`` and ``PUT /tar``
  carry the normalised path, the call log and the runner's recorded call name it, and a refused
  path sends nothing and leaves the sandbox usable.
* A hosted separate verifier's grader: Harbor's upload of an artifact it names with a trailing or
  doubled ``/`` finds the agent sandbox's kept download, is sent to the normalised path and is
  listed under it in ``artifact_transfers`` (a directory and a file).
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import harbor_run as hr

import chutes_sandboxes.harbor as ch
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.errors import ChutesRequestError, ChutesSandboxError
from tests.unit.test_client import SID, ScriptedApi, _archive, _runner_client, _sha

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize(
    ("given", "sent"),
    [
        ("/app/evalbench/", "/app/evalbench"),
        ("/app//evalbench//", "/app/evalbench"),
        ("//app/evalbench", "/app/evalbench"),
        ("///app/./evalbench/.", "/app/evalbench"),
        ("/app/x/../evalbench", "/app/evalbench"),
        ("/logs/artifacts/model.patch", "/logs/artifacts/model.patch"),
        ("/a", "/a"),
    ],
)
def test_a_sandbox_path_is_sent_in_sandboxds_form(given: str, sent: str) -> None:
    assert ch.sandbox_path(given) == sent
    assert ss.normalise_path(given) == sent
    assert ch.sandbox_path(sent) == sent


@pytest.mark.parametrize(
    ("given", "reason"),
    [
        ("app/evalbench", "is not an absolute path"),
        ("./app", "is not an absolute path"),
        ("", "is not an absolute path"),
        (None, "is not an absolute path"),
        ("/", "names the root"),
        ("//", "names the root"),
        ("/./", "names the root"),
        ("/app/..", "names the root"),
        ("/../etc", "leaves the root"),
        ("/app/../../etc", "leaves the root"),
        ("/app/\0x", "is not a path a sandbox takes"),
        ("/" + "a" * 4096, "is not a path a sandbox takes"),
        ("/app/\udcffx", "is not a path a sandbox takes"),
    ],
    ids=[
        "relative",
        "dot-relative",
        "empty",
        "not-a-string",
        "root",
        "double-slash-root",
        "dot-root",
        "dotdot-to-root",
        "above-the-root",
        "above-the-root-deeper",
        "nul",
        "too-long",
        "lone-surrogate",
    ],
)
def test_a_path_not_absolute_the_root_or_above_it_is_refused(given: Any, reason: str) -> None:
    with pytest.raises(ChutesRequestError) as refused:
        ch.sandbox_path(given)
    assert refused.value.error_code == "invalid_request"
    assert reason in refused.value.message


# ------------------------------------------------------------------ the environment's requests


def _tar(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _env(cls: type, client: SandboxClient | None) -> Any:
    """An agent environment of a trial with a separate verifier, its sandbox ``SID`` running, on
    ``client`` (the runner's comes from ``RUN_CLIENT``); its mkdir exec answered 0 and listed."""
    env = cls.__new__(cls)
    env.sandbox_id = SID
    env._client = client
    env._deleted = False
    env._failure = None
    env._attach = None
    env._run = None
    env._hosted = False
    env._verifier_of = None
    env._shape = ch.AGENT_ONLY
    env._separate = True
    env._steps = 1
    env._phase = "agent"
    env._collecting = False
    env._collected = {}
    env._stat_modes = {}
    env._candidate_started = False
    env._calls = []
    env._tests_uploaded = False
    env._forwarded = []
    env.artifact_transfers = []
    env.made = []

    async def make_dir(path: str):
        env.made.append(path)
        return type("Made", (), {"return_code": 0})()

    env._make_dir = make_dir
    return env


def _direct_client(sandbox_api: ScriptedApi) -> SandboxClient:
    return SandboxClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": "tok_" + "a" * 40},
        transport=sandbox_api.transport(),
    )


def _stat_reply(path: str, *, is_dir: bool) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "path": path,
            "exists": True,
            "is_dir": is_dir,
            "is_file": not is_dir,
            "size": 0,
            "mode": 0o755,
            "records": {"accept_seq": 1, "outcome_seq": 2},
        },
    )


def _put_reply(body: bytes) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "archive": {"sha256": _sha(body), "bytes": len(body)},
            "records": {"accept_seq": 3, "outcome_seq": 4},
        },
    )


def _paths(sandbox_api: ScriptedApi) -> list[tuple[str, str, str | None]]:
    return [
        (r.method, r.url.path.rsplit("/", 1)[-1], r.url.params.get("path"))
        for r in sandbox_api.seen
    ]


async def test_the_environment_sends_each_artifact_path_normalised(tmp_path: Path) -> None:
    """Direct use: the stat, the directory and file downloads, and the directory and file
    uploads of a path Harbor gives with a trailing or doubled ``/`` each send the normalised
    path, and the call log names it."""
    sandbox_api = ScriptedApi()
    env = _env(ch.ChutesEnvironment, _direct_client(sandbox_api))
    tar = _tar({"result.json": b"{}"})
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/stat", _stat_reply("/app/evalbench", is_dir=True))
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/tar", _archive(tar))
    sandbox_api.add(
        "GET",
        f"/v1/sandboxes/{SID}/files",
        httpx.Response(200, content=b"x", headers={"X-Sandbox-Content-Sha256": _sha(b"x")}),
    )
    assert await env.is_dir("/app/evalbench/") is True
    await env.download_dir("/app/evalbench/", tmp_path / "out")
    await env.download_file("/app//evalbench//result.json", tmp_path / "file")
    assert (tmp_path / "out/result.json").read_bytes() == b"{}"
    assert env._stat_modes == {"/app/evalbench": 0o755}

    source = tmp_path / "src"
    source.mkdir()
    (source / "a.txt").write_text("a")

    async def answer_put() -> httpx.Response:
        return _put_reply(sandbox_api.seen[-1].content)

    sandbox_api.add("PUT", f"/v1/sandboxes/{SID}/tar", answer_put, answer_put)
    await env.upload_dir(source, "/app/evalbench/")
    await env.upload_file(source / "a.txt", "/app/evalbench//a.txt")
    assert _paths(sandbox_api) == [
        ("GET", "stat", "/app/evalbench"),
        ("GET", "tar", "/app/evalbench"),
        ("GET", "files", "/app/evalbench/result.json"),
        ("PUT", "tar", "/app/evalbench"),
        ("PUT", "tar", "/app/evalbench"),
    ]
    assert env.made == ["/app/evalbench", "/app/evalbench"]
    assert [call["path"] for call in env.call_log()] == ["/app/evalbench", "/app/evalbench/a.txt"]


async def test_the_kept_artifact_downloads_are_keyed_by_the_path_sent(tmp_path: Path) -> None:
    """A hosted separate verifier's collection keeps each download under the path it sent, so
    the grader's upload of ``/app/evalbench/`` finds the download of ``/app/evalbench/`` and
    the trial's binding compares one form on both sides."""
    sandbox_api = ScriptedApi()
    env = _env(ch.ChutesEnvironment, _direct_client(sandbox_api))
    env._collecting = True
    tar = _tar({"result.json": b"{}"})
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/tar", _archive(tar))
    await env.download_dir("//app/evalbench/", tmp_path / "out")
    assert list(env._collected) == ["/app/evalbench"]
    assert env._collected["/app/evalbench"]["sha256"] == _sha(tar)


@pytest.mark.parametrize("path", ["app/evalbench", "/", "/../etc"])
async def test_a_refused_path_sends_nothing_and_leaves_the_sandbox_usable(
    tmp_path: Path, path: str
) -> None:
    sandbox_api = ScriptedApi()
    env = _env(ch.ChutesEnvironment, _direct_client(sandbox_api))
    (tmp_path / "file").write_bytes(b"x")
    calls = [
        env.is_dir(path),
        env.download_dir(path, tmp_path / "out"),
        env.download_file(path, tmp_path / "file"),
        env.upload_file(tmp_path / "file", path),
    ]
    if path != "/":  # a folder's upload may go to the root
        calls.append(env.upload_dir(tmp_path, path))
    for call in calls:
        with pytest.raises(ChutesSandboxError) as refused:
            await call
        assert refused.value.error_code == "invalid_request"
    assert sandbox_api.seen == [] and env.made == [] and env._failure is None
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/stat", _stat_reply("/app", is_dir=True))
    assert await env.is_dir("/app/") is True


@pytest.mark.parametrize("path", ["/", "//", "/app/.."])
def test_only_a_folders_upload_may_name_the_root(path: str) -> None:
    assert ch.sandbox_path(path, root=True) == "/"
    with pytest.raises(ChutesRequestError, match="names the root"):
        ch.sandbox_path(path)
    for bad in ("/../etc", "app", "/app/\0x"):
        with pytest.raises(ChutesRequestError):
            ch.sandbox_path(bad, root=True)


GRADER = "11111111-2222-4333-8444-555555555555"


def _hosted_pair(sandbox_api: ScriptedApi) -> tuple[Any, Any]:
    """A hosted separate verifier's agent environment, collecting its artifacts in the grading
    phase, and its grader environment (sandbox ``GRADER``), on one direct client."""
    client = _direct_client(sandbox_api)
    agent = _env(ch.ChutesEnvironment, client)
    agent._hosted = True
    agent._phase = "grading"
    agent._collecting = True
    grader = _env(ch.ChutesEnvironment, client)
    grader.sandbox_id = GRADER
    grader._verifier_of = agent
    return agent, grader


def _seq(data: bytes, seq: int) -> httpx.Response:
    return httpx.Response(
        200,
        content=data,
        headers={"X-Sandbox-Content-Sha256": _sha(data), "X-Sandbox-Record-Seq": str(seq)},
    )


async def test_the_grader_forwards_an_artifact_directory_named_with_a_trailing_slash(
    tmp_path: Path,
) -> None:
    """Harbor uploads the artifact ``/app/evalbench/`` into the grader as it declared it: the
    grader finds the agent sandbox's kept download of the same artifact and forwards its bytes
    to ``/app/evalbench``, listed under that path; nothing is recorded as a failure."""
    sandbox_api = ScriptedApi()
    agent, grader = _hosted_pair(sandbox_api)
    tar = _tar({"result.json": b"{}"})
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/tar", _seq(tar, 7))
    await agent.download_dir("/app/evalbench/", tmp_path / "copy")

    async def answer_put() -> httpx.Response:
        body = sandbox_api.seen[-1].content
        return httpx.Response(
            200,
            json={
                "archive": {"sha256": _sha(body), "bytes": len(body)},
                "records": {"accept_seq": 8, "outcome_seq": 9},
            },
        )

    sandbox_api.add("PUT", f"/v1/sandboxes/{GRADER}/tar", answer_put)
    await grader.upload_dir(tmp_path / "copy", "/app/evalbench/")
    put = sandbox_api.seen[-1]
    assert (put.method, put.url.path, put.url.params.get("path")) == (
        "PUT",
        f"/v1/sandboxes/{GRADER}/tar",
        "/app/evalbench",
    )
    assert put.content == tar
    assert grader.made == ["/app/evalbench"]
    assert grader.artifact_transfers == [
        {
            "path": "/app/evalbench",
            "agent_download_seq": 7,
            "grader_upload_seq": 9,
            "sha256": _sha(tar),
            "bytes": len(tar),
        }
    ]
    assert grader._forwarded == [("/app/evalbench", "tar_get")]
    assert agent._failure is None and grader._failure is None


async def test_the_grader_forwards_an_artifact_file_named_with_a_doubled_slash(
    tmp_path: Path,
) -> None:
    """The same for an artifact file Harbor names ``/app//out/answer.txt``: the agent sandbox's
    stat (its mode) and download are kept under ``/app/out/answer.txt``, and the grader sends the
    bytes there with that mode."""
    sandbox_api = ScriptedApi()
    agent, grader = _hosted_pair(sandbox_api)
    sandbox_api.add(
        "GET", f"/v1/sandboxes/{SID}/stat", _stat_reply("/app/out/answer.txt", is_dir=False)
    )
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/files", _seq(b"42", 5))
    assert await agent.is_file("/app//out/answer.txt") is True
    await agent.download_file("/app//out/answer.txt", tmp_path / "answer.txt")

    async def answer_put() -> httpx.Response:
        body = sandbox_api.seen[-1].content
        return httpx.Response(
            200,
            json={
                "sha256": _sha(body),
                "size": len(body),
                "records": {"accept_seq": 10, "outcome_seq": 11},
            },
        )

    sandbox_api.add("PUT", f"/v1/sandboxes/{GRADER}/files", answer_put)
    await grader.upload_file(tmp_path / "answer.txt", "/app//out/answer.txt")
    put = sandbox_api.seen[-1]
    assert (put.method, put.url.path) == ("PUT", f"/v1/sandboxes/{GRADER}/files")
    assert put.url.params.get("path") == "/app/out/answer.txt"
    assert put.url.params.get("mode") == str(0o755)
    assert grader.made == ["/app/out"]
    assert grader.artifact_transfers == [
        {
            "path": "/app/out/answer.txt",
            "agent_download_seq": 5,
            "grader_upload_seq": 11,
            "sha256": _sha(b"42"),
            "bytes": 2,
        }
    ]
    assert agent._failure is None and grader._failure is None


async def test_the_runners_requests_carry_the_normalised_path(tmp_path: Path) -> None:
    """The runner's ``RunnerEnvironment`` on the run's recording client: its stat and its
    artifact download of ``/app/evalbench/`` go out as ``/app/evalbench``, and the runner's
    recorded calls name that path."""
    client, sandbox_api, sink, recorder = _runner_client()
    recorder.bind(SID, "trial-1")
    env = _env(hr.RunnerEnvironment, None)
    tar = _tar({"result.json": b"{}"})
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/stat", _stat_reply("/app/evalbench", is_dir=True))
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/tar", _archive(tar))
    token = hr.RUN_CLIENT.set(client)
    try:
        assert await env.is_dir("/app/evalbench/") is True
        await env.download_dir("/app/evalbench/", tmp_path / "out")
    finally:
        hr.RUN_CLIENT.reset(token)
    assert _paths(sandbox_api) == [
        ("GET", "stat", "/app/evalbench"),
        ("GET", "tar", "/app/evalbench"),
    ]
    accepts = [data for stage, data in sink.calls() if stage == "accept"]
    assert [(a["op"], a["params"]["path"]) for a in accepts] == [
        ("stat", "/app/evalbench"),
        ("tar_get", "/app/evalbench"),
    ]
