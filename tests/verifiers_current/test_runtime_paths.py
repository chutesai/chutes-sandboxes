"""The sandbox paths the verifiers runtime sends (client 0.7.2): ``ChutesRuntime``'s ``read``, capped
read and ``write`` name their paths in sandboxd's own form (``archives.sandbox_path``, the one the
Harbor environment uses), after a relative path is joined to the workdir as before. The call log
and a background process's log path use the same form: the process is started with it (a relative
log, as verifiers' MCP tool launcher gives, joined to the workdir) and ``read`` looks it up by it.
A path that names the root, climbs above it, or that sandboxd refuses is refused before any
request, is not recorded as the sandbox's failure, and leaves the runtime usable. On a scripted
API (no sandbox, no fake stack)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from verifiers.v1.errors import SandboxError

from chutes_sandboxes import archives
from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.runtime import ChutesConfig, ChutesRuntime
from tests.unit.test_client import SID, ScriptedApi, _sha

pytestmark = pytest.mark.anyio
FILES = f"/v1/sandboxes/{SID}/files"
STAT = f"/v1/sandboxes/{SID}/stat"
TAR = f"/v1/sandboxes/{SID}/tar"
PROCESSES = f"/v1/sandboxes/{SID}/processes"


def _runtime(sandbox_api: ScriptedApi) -> Any:
    """A runtime whose sandbox ``SID`` runs, on a direct client to the scripted API; its
    ``mkdir -p`` exec is answered 0 and listed in ``runtime.made``."""
    runtime = ChutesRuntime(ChutesConfig(allow=[], workdir="/app"))
    runtime.sandbox_id = SID
    runtime._client = SandboxClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": "tok_" + "a" * 40},
        transport=sandbox_api.transport(),
    )
    runtime.made = []

    async def run(argv: list[str], env: dict[str, str]) -> None:
        runtime.made.append(list(argv))

    runtime.run = run
    return runtime


def _file(data: bytes) -> httpx.Response:
    return httpx.Response(200, content=data, headers={"X-Sandbox-Content-Sha256": _sha(data)})


def _stat(size: int) -> httpx.Response:
    return httpx.Response(
        200, json={"exists": True, "is_file": True, "is_dir": False, "size": size, "mode": 0o644}
    )


async def _answer_put(sandbox_api: ScriptedApi) -> httpx.Response:
    body = sandbox_api.seen[-1].content
    return httpx.Response(
        200,
        json={
            "archive": {"sha256": _sha(body), "bytes": len(body)},
            "records": {"accept_seq": 3, "outcome_seq": 4},
        },
    )


def _sent(sandbox_api: ScriptedApi) -> list[tuple[str, str, str | None]]:
    return [
        (r.method, r.url.path.rsplit("/", 1)[-1], r.url.params.get("path"))
        for r in sandbox_api.seen
    ]


async def test_the_runtime_sends_each_path_normalised() -> None:
    """``write``, ``read``, a capped read and a relative read of paths with ``//``, ``/./``, a
    trailing ``/`` or ``..`` send the normalised path; the ``mkdir -p`` target and the call log
    name it too."""
    sandbox_api = ScriptedApi()
    runtime = _runtime(sandbox_api)
    sandbox_api.add("PUT", TAR, lambda: _answer_put(sandbox_api))
    sandbox_api.add("GET", FILES, _file(b"x"), _file(b"x"), _file(b"x"))
    sandbox_api.add("GET", STAT, _stat(1))
    await runtime.write("/app//data/./x.txt", b"x")
    assert await runtime.read("/app/data//x.txt") == b"x"
    assert await runtime._read("/app/data/sub/../x.txt", max_bytes=10) == b"x"
    assert await runtime.read("data/x.txt") == b"x"
    assert _sent(sandbox_api) == [
        ("PUT", "tar", "/app/data"),
        ("GET", "files", "/app/data/x.txt"),
        ("GET", "stat", "/app/data/x.txt"),
        ("GET", "files", "/app/data/x.txt"),
        ("GET", "files", "/app/data/x.txt"),
    ]
    assert runtime.made == [["mkdir", "-p", "/app/data"]]
    assert [call["path"] for call in runtime.call_log()] == ["/app/data/x.txt"] * 4
    assert archives.sandbox_path("/app//data/./x.txt") == "/app/data/x.txt"


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("/", "names the root"),
        ("/app/..", "names the root"),
        ("..", "names the root"),
        ("/../etc", "leaves the root"),
        ("../../etc", "leaves the root"),
        ("/app/\0x", "is not a path a sandbox takes"),
        ("/" + "a" * 4096, "is not a path a sandbox takes"),
        ("/app/\udcffx", "is not a path a sandbox takes"),
    ],
    ids=[
        "root",
        "dotdot-to-root",
        "relative-to-root",
        "above-root",
        "relative-above-root",
        "nul",
        "long",
        "lone-surrogate",
    ],
)
async def test_a_refused_path_sends_nothing_and_the_runtime_stays_usable(path, reason) -> None:
    sandbox_api = ScriptedApi()
    runtime = _runtime(sandbox_api)
    for call in (runtime.write(path, b"x"), runtime.read(path), runtime._read(path, max_bytes=1)):
        with pytest.raises(SandboxError) as refused:
            await call
        assert refused.value.error_code == "invalid_request"
        assert reason in refused.value.message
    with pytest.raises(SandboxError) as refused:
        await runtime.run_background(["true"], {}, path)
    assert refused.value.error_code == "invalid_request"
    assert sandbox_api.seen == [] and runtime.made == [] and runtime._failure is None
    sandbox_api.add("GET", FILES, _file(b"y"))
    assert await runtime.read("/app/y.txt") == b"y"


async def test_a_background_log_is_sent_and_looked_up_by_its_normalised_path() -> None:
    """The process starts with its log path in sandboxd's form, and ``read`` finds it by that
    path, from any spelling of it."""
    sandbox_api = ScriptedApi()
    runtime = _runtime(sandbox_api)
    sandbox_api.add("POST", PROCESSES, httpx.Response(200, json={"process_id": "p-1"}))
    await runtime.run_background(["true"], {}, "/app//logs/run.log/")
    assert json.loads(sandbox_api.seen[0].content)["log_path"] == "/app/logs/run.log"
    assert runtime._background == {"/app/logs/run.log": "p-1"}
    assert runtime._path("logs/./run.log") == "/app/logs/run.log"


async def test_a_relative_background_log_as_verifiers_mcp_launcher_gives_it_is_absolute() -> None:
    """verifiers' MCP tool launcher starts its tool server with a relative log
    (``vf_tool_<server>.log``) and the workdir as its directory; sandboxd takes only an absolute
    log path. The process is started with the log joined to the workdir, under which ``read``
    finds it."""
    sandbox_api = ScriptedApi()
    runtime = _runtime(sandbox_api)
    sandbox_api.add("POST", PROCESSES, httpx.Response(200, json={"process_id": "p-2"}))
    await runtime.run_background(["python", "-m", "server"], {}, "vf_tool_server.log")
    body = json.loads(sandbox_api.seen[0].content)
    assert (body["log_path"], body["cwd"]) == ("/app/vf_tool_server.log", "/app")
    assert runtime._background == {"/app/vf_tool_server.log": "p-2"}
    assert runtime._path("vf_tool_server.log") in runtime._background
