"""``chutes-sandboxes mcp`` as a coding agent runs it: a process, one JSON object a line. The rules
that need a moment of their own run on ``Server`` itself."""

from __future__ import annotations

import array
import asyncio
import datetime
import fcntl
import json
import os
import signal
import subprocess
import sys
import termios
import time
from pathlib import Path

import jsonschema
import pytest

from chutes_sandboxes import __version__, commands, credentials, mcp_server
from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.kept import WAITING
from chutes_sandboxes.mcp_server import Server
from tests.conftest import REPO_ROOT
from tests.fakes import serve
from tests.fakes.fake_api import build_app

IMAGE = "python:3.12-slim"
KEY = "cvk_0123456789abcdef_" + "k" * 43
MODERN = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}
CREATE = ("POST", "/v1/sandboxes")
DELETE = ("DELETE", "/v1/sandboxes/{id}")
EXEC = ("POST", "/v1/sandboxes/{id}/exec")
VIEW = ("GET", "/v1/sandboxes/{id}")
TOOLS = REPO_ROOT / "tests/fixtures/mcp_tools.json"


def _until(true, seconds: float = 30) -> None:
    ends = time.monotonic() + seconds
    while not true():
        assert time.monotonic() < ends
        time.sleep(0.01)


def _gone(process: str) -> bool:
    try:
        return "State:\tZ" in Path(f"/proc/{process}/status").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return True


def _states(stack) -> list[str]:
    return [sandbox.state for sandbox in stack.sandboxes.values()]


class Agent:
    """A client that starts the server and talks to it."""

    def __init__(self) -> None:
        self.process = subprocess.Popen(
            [sys.executable, "-m", "chutes_sandboxes", "mcp"],
            cwd=REPO_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
        self.number = 0

    def send(self, method: str, params: dict | None = None) -> int:
        self.number += 1
        message = {"jsonrpc": "2.0", "id": self.number, "method": method, "params": params or {}}
        self.write(json.dumps(message).encode())
        return self.number

    def write(self, line: bytes) -> None:
        self.process.stdin.write(line + b"\n")
        self.process.stdin.flush()

    def read(self) -> dict:
        answer = json.loads(self.process.stdout.readline())
        assert answer["jsonrpc"] == "2.0"
        return answer

    def ask(self, method: str, params: dict | None = None) -> dict:
        number = self.send(method, params)
        answer = self.read()
        assert answer["id"] == number
        return answer

    def tool(self, name: str, **given) -> dict:
        answer = self.ask("tools/call", {"name": name, "arguments": given})["result"]
        (item,) = answer["content"]
        document = json.loads(item["text"])
        failed = "error" in document or any("error" in i for i in document.get("items", ()))
        assert item["type"] == "text" and answer["isError"] is failed
        return document


DELETES = {"seconds": 0.0}  # how long the fake API takes for a delete


@pytest.fixture
def served(chutes_env, monkeypatch):
    def app(stack):
        answers = build_app(stack)

        async def slowed(scope, receive, send):
            if scope.get("method") == "DELETE":
                await asyncio.sleep(DELETES["seconds"])
            await answers(scope, receive, send)

        return slowed

    monkeypatch.setattr(serve, "build_app", app)
    monkeypatch.setitem(DELETES, "seconds", 0.0)
    with serve.LoopbackFake(chutes_env) as server:
        monkeypatch.setenv("CHUTES_SANDBOX_URL", server.url)
        yield chutes_env


@pytest.fixture
def agent(served):
    agent = Agent()
    yield agent
    agent.process.kill()
    agent.process.stdin.close()
    agent.process.stdout.close()
    agent.process.wait()


# -------------------------------------------------------------------------------- the protocol


def test_both_ways_to_open(agent) -> None:
    opened = agent.ask("initialize", {"protocolVersion": "2025-06-18"})["result"]
    assert opened == {
        "protocolVersion": "2025-06-18",
        "serverInfo": {"name": "chutes-sandboxes", "version": __version__},
        "capabilities": {"tools": {}},
        "instructions": mcp_server.INSTRUCTIONS,
    }
    newest = agent.ask("initialize", {"protocolVersion": "2031-01-01"})["result"]
    assert newest["protocolVersion"] == "2025-11-25"
    agent.write(b'{"jsonrpc": "2.0", "method": "notifications/initialized"}')
    found = agent.ask("server/discover", MODERN)["result"]
    assert found["supportedVersions"] == [
        "2026-07-28",
        "2025-11-25",
        "2025-06-18",
        "2025-03-26",
        "2024-11-05",
    ]
    assert found["resultType"] == "complete" and found["instructions"] == opened["instructions"]
    about = found["_meta"]["io.modelcontextprotocol/serverInfo"]
    assert about == opened["serverInfo"]
    wrong = {"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}}
    error = agent.ask("tools/list", wrong)["error"]
    assert error["code"] == -32022 and error["data"]["requested"] == "1900-01-01"
    assert agent.ask("ping")["result"] == {}
    listed = agent.ask("tools/list", MODERN)["result"]
    assert listed["resultType"] == "complete" and listed["cacheScope"] == "public"
    assert agent.ask("tools/list")["result"] == {"tools": listed["tools"]}


def test_what_is_no_request_is_refused(agent) -> None:
    for line, code in (
        (b"{", -32700),
        (b"[]", -32600),
        (b'{"id": 1}', -32600),
        (b'{"id": [], "method": "ping"}', -32600),
        (b'{"id": 1, "method": "resources/list"}', -32601),
        (b'{"id": 1, "method": "tools/call", "params": {"name": "sandbox_get"}}', -32602),
        (b'{"id": 1, "method": "tools/call", "params": {"name": []}}', -32602),
    ):
        agent.write(line)
        assert agent.read()["error"]["code"] == code
    agent.write(b'{"method": "notifications/cancelled", "params": {"requestId": 99}}')
    agent.write(b"")
    assert agent.ask("ping")["result"] == {}


def test_a_batch_has_an_answer_for_each_request(agent) -> None:
    """Revision 2025-03-26 asks a server to take one."""
    pings = [{"jsonrpc": "2.0", "id": number, "method": "ping"} for number in (1, 2)]
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    agent.write(json.dumps([pings[0], note, 7, pings[1]]).encode())
    for number, part in ((1, "result"), (None, "error"), (2, "result")):
        answer = agent.read()
        assert answer["id"] == number and part in answer


def test_every_answer_is_written_when_the_input_ends_after_the_questions(agent) -> None:
    for number in range(200):
        agent.process.stdin.write(b'{"id": %d, "method": "tools/list"}\n' % number)
    agent.process.stdin.close()
    answers = [json.loads(line) for line in agent.process.stdout]
    assert [answer["id"] for answer in answers] == list(range(200))
    assert agent.process.wait(20) == 0


def test_the_tools_are_the_fixed_ones() -> None:
    """A change of a tool is a change of an interface: it goes into the file too."""
    assert mcp_server.TOOLS == json.loads(TOOLS.read_text())
    for tool in mcp_server.TOOLS:
        jsonschema.Draft202012Validator.check_schema(tool["inputSchema"])
        assert tool["inputSchema"]["additionalProperties"] is False
        assert tool["name"] == "sandbox_wait" or callable(getattr(Server, tool["name"]))
    assert set(mcp_server.WORDS) == {tool["name"] for tool in mcp_server.TOOLS}


# ----------------------------------------------------------------------------------- the tools


def test_a_run_and_the_steps(agent, served, tmp_path) -> None:
    (tmp_path / "in").write_text("hi")
    served.faults.removal_seconds = 0
    ran = agent.tool(
        "sandbox_run",
        image=IMAGE,
        command="cat in > out; cat in; exit 3",
        workdir="/work",
        upload=[{"local_path": str(tmp_path / "in"), "sandbox_path": "/work/in"}],
        download=[{"local_path": str(tmp_path / "out"), "sandbox_path": "/work/out"}],
    )
    assert (ran["command"], ran["stdout"], ran["exit_code"], ran["ok"], ran["verified"]) == (
        "run", "hi", 3, False, True
    )  # fmt: skip
    assert (tmp_path / "out").read_text() == "hi"
    assert served.sandboxes[ran["id"]].create_body["lifetime_seconds"] == 600 + 900
    made = agent.tool("sandbox_create", image=IMAGE, allow=["pypi.org"])
    name = made["id"]
    assert served.sandboxes[name].lifetime_seconds == 3600 and made["command"] == "create"
    copy = {"id": name, "local_path": str(tmp_path / "in"), "sandbox_path": "/work/in"}
    assert agent.tool("sandbox_copy", direction="upload", **copy)["bytes"] == 2
    seen = agent.tool("sandbox_exec", id=name, command="cat in; exit 1", workdir="/work")
    assert (seen["command"], seen["stdout"], seen["exit_code"]) == ("exec", "hi", 1)
    error = agent.tool("sandbox_copy", direction="download", **copy)["error"]
    assert (error["code"], error["exit_code"]) == ("destination_exists", 6)
    assert error["message"] == (
        f"{tmp_path / 'in'} exists on this computer. Set overwrite to replace it"
    )
    assert agent.tool("sandbox_copy", direction="download", overwrite=True, **copy)["ok"]
    (item,) = agent.tool("sandbox_list")["items"]
    assert item["id"] == name and item["made_here"]
    (item,) = agent.tool("sandbox_delete", ids=[name])["items"]
    assert item["verified"] and item["operations_checked"] >= 3
    assert set(_states(served)) == {"closed"}


@pytest.mark.parametrize(
    ("tool", "given"),
    [
        ("sandbox_run", {"image": IMAGE}),
        ("sandbox_run", {"image": IMAGE, "command": "x", "timeout_seconds": 85_501}),
        ("sandbox_run", {"image": IMAGE, "command": "x", "env": {}}),
        ("sandbox_run", {"image": IMAGE, "command": "x", "upload": [{"local_path": "/x"}]}),
        ("sandbox_create", {"image": IMAGE, "ttl_minutes": 0}),
        ("sandbox_delete", {"ids": []}),
        ("sandbox_wait", {"call": "call-9"}),
    ],
)
def test_an_input_that_does_not_fit_is_a_usage_error(agent, served, tool, given) -> None:
    error = agent.tool(tool, **given)["error"]
    assert (error["code"], error["exit_code"]) == ("usage", 2)
    assert served.requests == []


def test_an_agent_can_choose_the_hardware(agent, served) -> None:
    agent.tool("sandbox_create", image=IMAGE, tee="sev-snp")
    agent.tool("sandbox_run", image=IMAGE, command="true", tee="tdx")
    agent.tool("sandbox_create", image=IMAGE)
    bodies = [json.loads(call["body"]) for call in served.calls("POST", "/v1/sandboxes")]
    assert [body.get("tee") for body in bodies] == ["sev-snp", "tdx", None]


def test_a_failed_check_is_an_error_and_a_failed_command_is_not(agent, served) -> None:
    assert agent.tool("sandbox_run", image=IMAGE, command="exit 1")["exit_code"] == 1
    name = agent.tool("sandbox_create", image=IMAGE)["id"]
    served.faults.close_transcript = "incomplete"
    (item,) = agent.tool("sandbox_delete", ids=[name])["items"]  # the item alone has an error
    assert (item["error"]["exit_code"], item["deleted"]) == (10, True)
    error = agent.tool("sandbox_run", image=IMAGE, command="echo hidden-output")["error"]
    assert error["exit_code"] == 10 and "hidden-output" not in json.dumps(error)


def test_long_output_keeps_its_beginning_and_its_end(agent) -> None:
    ran = agent.tool("sandbox_run", image=IMAGE, command="seq 1 20000; echo short >&2")
    text = "".join(f"{number}\n" for number in range(1, 20001))
    left = f"\n[{len(text) - 16_000} characters left out]\n"
    assert ran["stdout"] == text[:8000] + left + text[-8000:]
    assert (ran["stdout_truncated"], ran["stderr_truncated"]) == (True, False)
    assert ran["stderr"] == "short\n"


def test_a_failed_download_comes_with_the_output(agent, tmp_path) -> None:
    pair = {"local_path": str(tmp_path / "x"), "sandbox_path": "/none"}
    ran = agent.tool("sandbox_run", image=IMAGE, command="seq 1 20000", download=[pair])
    result = ran["error"]["details"]["result"]
    assert ran["error"]["code"] == "file_not_found" and result["verified"]
    assert result["stdout"].startswith("1\n2\n") and result["stdout_truncated"]
    assert len(result["stdout"]) < 17_000


def test_what_this_session_did_not_make_needs_a_confirmation(agent, served) -> None:
    ours = agent.tool("sandbox_create", image=IMAGE)["id"]
    other = Agent()
    try:
        name = other.tool("sandbox_create", image=IMAGE)["id"]
        error = agent.tool("sandbox_delete", ids=[ours, name])["error"]
        assert (error["code"], error["exit_code"]) == ("confirmation_required", 2)
        assert error["message"] == (
            f"this session did not make {name}: nothing was deleted. Ask the user, then call "
            "again with confirm: true"
        )
        assert _states(served) == ["running", "running"]
        assert agent.tool("sandbox_delete", ids=[ours, name], confirm=True)["ok"]
    finally:
        other.process.stdin.close()
        other.process.wait(20)
        other.process.stdout.close()


def test_an_id_of_a_wrong_form_deletes_nothing(agent, served) -> None:
    name = agent.tool("sandbox_create", image=IMAGE)["id"]
    sent = len(served.requests)
    error = agent.tool("sandbox_delete", ids=[name, "the build sandbox"], confirm=True)["error"]
    assert (error["code"], error["exit_code"]) == ("invalid_request", 2)
    assert error["message"] == ("'the build sandbox' is not a sandbox's id: nothing was deleted")
    assert len(served.requests) == sent and _states(served) == ["running"]


def test_the_servers_own_environment_is_not_copied(agent, served) -> None:
    """It holds the token."""
    name = agent.tool("sandbox_create", image=IMAGE)["id"]
    pair = {"local_path": "/proc/self/environ", "sandbox_path": "/e"}
    for document in (
        agent.tool("sandbox_copy", id=name, direction="upload", **pair),
        agent.tool("sandbox_run", image=IMAGE, command="true", upload=[pair]),
    ):
        assert document["error"]["code"] == "path_refused"
    assert served.calls("PUT", "/v1/sandboxes/{id}/tar") == []


def test_the_keys_of_this_computer_are_not_copied(agent, served, tmp_path) -> None:
    home = Path(os.environ["HOME"])
    (tmp_path / "home").symlink_to(home)
    (home / ".aws").mkdir()
    (home / "work").mkdir()
    name = agent.tool("sandbox_create", image=IMAGE)["id"]
    agent.tool("sandbox_exec", id=name, command=f"mkdir -p /x/.ssh /x/{home.name}/.ssh; touch /f")
    sent = len(served.requests)

    def refused(direction: str, local: str, remote: str) -> str:
        pair = {"local_path": local, "sandbox_path": remote}
        first = agent.tool("sandbox_copy", id=name, direction=direction, overwrite=True, **pair)
        both = [first, agent.tool("sandbox_run", image=IMAGE, command="x", **{direction: [pair]})]
        for document in both:
            assert (document["error"]["code"], document["error"]["exit_code"]) == (
                "path_refused",
                2,
            )
        return first["error"]["message"]

    assert refused("upload", "~/.ssh/id", "/x") == "~/.ssh/id is not an absolute path"
    for local in (home, home.parent, tmp_path / "home", home / ".aws", home / ".netrc"):
        assert refused("upload", str(local), "/y") == f"{local} holds keys of this computer"
    for folder in mcp_server.PRIVATE:
        refused("upload", str(home / folder / "file"), "/y")
        refused("download", str(home / folder), "/f")
    # What is written counts, with the name that the copy gets.
    assert refused("download", str(home), "/x/.ssh") == f"{home}/.ssh holds keys of this computer"
    refused("download", str(tmp_path / "home"), "/x/.ssh")
    refused("download", str(home.parent), f"/x/{home.name}")
    assert len(served.requests) == sent
    copy = {"id": name, "direction": "download", "sandbox_path": "/f"}
    for local in (home, home / "work"):
        assert agent.tool("sandbox_copy", local_path=str(local), **copy)["ok"]
        assert (local / "f").exists()


# ------------------------------------------------------------------------- calls that take long


class Client:
    """Talks to a ``Server`` in this process."""

    def __init__(self) -> None:
        self.server = Server(self._take)
        self.answers: dict[int, dict] = {}
        self.number = 0

    def _take(self, message: dict) -> None:
        document = json.loads(message["result"]["content"][0]["text"])
        self.answers[message["id"]] = document

    def send(self, name: str, **given) -> int:
        self.number += 1
        params = {"name": name, "arguments": given}
        message = {"id": self.number, "method": "tools/call", "params": params}
        self.server.receive(json.dumps(message).encode())
        return self.number

    def cancel(self, number: int) -> None:
        message = {"method": "notifications/cancelled", "params": {"requestId": number}}
        self.server.receive(json.dumps(message).encode())

    async def answer(self, number: int) -> dict:
        async with asyncio.timeout(20):
            while number not in self.answers:
                await asyncio.sleep(0.01)
        return self.answers.pop(number)

    async def tool(self, name: str, **given) -> dict:
        return await self.answer(self.send(name, **given))


@pytest.fixture
async def session(chutes_env, monkeypatch):
    client = Client()
    yield client
    await client.server.end()


def _never_ready(stack) -> None:
    """A create waits for its machine, and each look at it takes a moment, as the API's does."""
    stack.faults.running_after_polls = 10**6
    stack.faults.reply_delay[VIEW] = 0.02


async def _until_called(stack, route: tuple[str, str], number: int = 1) -> None:
    async with asyncio.timeout(20):
        while len(stack.calls(*route)) < number:
            await asyncio.sleep(0.01)


@pytest.mark.anyio
async def test_a_long_call_is_pending_until_sandbox_wait_has_its_answer(
    session, chutes_env, monkeypatch
) -> None:
    monkeypatch.setattr(mcp_server, "ANSWER_SECONDS", 1.5)
    line = "while [ ! -e /go ]; do sleep 0.05; done; echo done"
    first = await session.tool("sandbox_run", image=IMAGE, command=line)
    (name,) = chutes_env.sandboxes
    assert first == {
        "schema": "chutes.cli.v1",
        "pending": True,
        "call": "call-1",
        "tool": "sandbox_run",
        "id": name,
        "progress": f"Started {name} on Intel TDX, attestation verified",
        "message": "It goes on. Call sandbox_wait with this call for its answer, and do not start "
        "it again",
    }
    assert await session.tool("sandbox_wait", call="call-1") == first
    waited = session.send("sandbox_wait", call="call-1")
    await asyncio.sleep(0.05)
    session.cancel(waited)  # ends the waiting alone
    async with asyncio.timeout(20):
        while session.server.requests:
            await asyncio.sleep(0.01)
    assert waited not in session.answers and _states(chutes_env) == ["running"]
    chutes_env.write_file(name, "/go", b"")
    monkeypatch.setattr(mcp_server, "ANSWER_SECONDS", 20)
    ran = await session.tool("sandbox_wait", call="call-1")
    assert (ran["stdout"], ran["verified"]) == ("done\n", True)
    assert (await session.tool("sandbox_wait", call="call-1"))["error"]["code"] == "usage"


@pytest.mark.anyio
async def test_a_pending_create_says_what_it_waits_for(session, chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(mcp_server, "ANSWER_SECONDS", 1.5)
    monkeypatch.setattr("chutes_sandboxes.kept.WAITING_SECONDS", 0.05)
    chutes_env.faults.status_once[CREATE] = [(429, "account_sandbox_cap", True, {})] * 99
    first = await session.tool("sandbox_create", image=IMAGE)
    assert first["pending"] and first["id"] is None and first["progress"] == WAITING
    chutes_env.faults.status_once.clear()  # the end asks what came of it


@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["sandbox_run", "sandbox_create", "sandbox_exec"])
async def test_a_call_that_is_taken_back(session, chutes_env, tool) -> None:
    """Its sandbox is deleted, and a command of sandbox_exec ends while its sandbox stays."""
    if tool == "sandbox_exec":
        name = (await session.tool("sandbox_create", image=IMAGE))["id"]
        number = session.send(tool, id=name, command="sleep 60")
        await _until_called(chutes_env, EXEC)
    elif tool == "sandbox_run":
        number = session.send(tool, image=IMAGE, command="sleep 60")
        await _until_called(chutes_env, EXEC)
    else:
        _never_ready(chutes_env)
        number = session.send(tool, image=IMAGE)
        await _until_called(chutes_env, VIEW)
    session.cancel(number)
    await asyncio.sleep(0)
    async with asyncio.timeout(20):
        while session.server.requests or session.server.undoing:
            await asyncio.sleep(0.01)
    assert session.answers == {} and session.server.calls == {}
    assert _states(chutes_env) == ["running" if tool == "sandbox_exec" else "closed"]
    if tool == "sandbox_exec":
        (command,) = chutes_env.sandboxes[name].execs.values()
        assert command["killed"]


@pytest.mark.anyio
async def test_a_create_that_was_ready_when_it_was_taken_back(
    session, chutes_env, monkeypatch
) -> None:
    create = commands.create

    async def ready(*args, **options):
        answer = await create(*args, **options)
        session.cancel(1)
        return answer

    monkeypatch.setattr(commands, "create", ready)
    session.send("sandbox_create", image=IMAGE)
    async with asyncio.timeout(20):
        while _states(chutes_env) != ["closed"]:
            await asyncio.sleep(0.01)
    assert session.server.made == {} and session.answers == {}


@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["sandbox_run", "sandbox_create"])
async def test_a_taken_back_call_is_deleted_until_it_works(
    session, chutes_env, monkeypatch, tool
) -> None:
    monkeypatch.setattr(mcp_server, "DELETE_AGAIN_SECONDS", 0.01)
    chutes_env.faults.sequence[DELETE] = ["503:edge_upstream_unavailable"] * 4
    if tool == "sandbox_create":
        create = commands.create

        async def ready(*args, **options):
            answer = await create(*args, **options)
            session.cancel(1)
            return answer

        monkeypatch.setattr(commands, "create", ready)
        session.send(tool, image=IMAGE)
    else:
        number = session.send(tool, image=IMAGE, command="sleep 60")
        await _until_called(chutes_env, EXEC)
        session.cancel(number)
    async with asyncio.timeout(20):
        while _states(chutes_env) != ["closed"] or session.server.undoing:
            await asyncio.sleep(0.01)
    assert session.server.made == {} and session.answers == {}


@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["sandbox_run", "sandbox_create", "sandbox_exec"])
async def test_sandbox_delete_ends_a_pending_call(session, chutes_env, monkeypatch, tool) -> None:
    given = {"image": IMAGE}
    if tool == "sandbox_exec":
        given = {"id": (await session.tool("sandbox_create", image=IMAGE))["id"]}
    monkeypatch.setattr(mcp_server, "ANSWER_SECONDS", 1.5)
    if tool == "sandbox_create":
        _never_ready(chutes_env)
    else:
        given["command"] = "sleep 60"
    first = await session.tool(tool, **given)
    (name,) = chutes_env.sandboxes
    assert first["pending"] and first["id"] == name
    monkeypatch.setattr(mcp_server, "ANSWER_SECONDS", 20)
    (item,) = (await session.tool("sandbox_delete", ids=[name]))["items"]
    assert item["ok"] and item["deleted"] and item["verified"] is (tool != "sandbox_create")
    assert _states(chutes_env) == ["closed"] and session.server.made == {}
    ended = await session.tool("sandbox_wait", call=first["call"])
    assert ended["error"]["code"] == "stopped"


@pytest.mark.anyio
async def test_a_failed_delete_is_tried_again_at_the_end(session, chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(mcp_server, "DELETE_AGAIN_SECONDS", 0.01)
    chutes_env.faults.sequence[DELETE] = ["503:edge_upstream_unavailable"] * 4
    ran = await session.tool("sandbox_run", image=IMAGE, command="true")
    (name,) = chutes_env.sandboxes
    assert (ran["error"]["code"], ran["error"]["details"]["sandbox_id"]) == ("delete_failed", name)
    assert list(session.server.made) == [name]
    await session.server.end()
    assert _states(chutes_env) == ["closed"] and session.server.made == {}


@pytest.mark.anyio
async def test_the_end_deletes_what_a_create_in_flight_has_made(
    session, chutes_env, monkeypatch
) -> None:
    monkeypatch.setattr(mcp_server, "DELETE_AGAIN_SECONDS", 0.01)
    chutes_env.faults.sequence[CREATE] = ["hold"]
    session.send("sandbox_create", image=IMAGE)
    async with asyncio.timeout(20):
        while not chutes_env.sandboxes:
            await asyncio.sleep(0.01)
    assert session.server.made == {}
    chutes_env.faults.sequence[DELETE] = ["503:edge_upstream_unavailable"] * 3
    await session.server.end()
    assert _states(chutes_env) == ["closed"]


@pytest.mark.anyio
@pytest.mark.parametrize("when", ["in flight", "earlier"])
async def test_the_end_settles_a_create_of_unknown_outcome(
    session, chutes_env, monkeypatch, when
) -> None:
    """The connection is broken for longer than a create is asked again."""
    monkeypatch.setattr(mcp_server, "DELETE_AGAIN_SECONDS", 0.01)
    monkeypatch.setattr(SandboxClient, "__init__", _quick)
    chutes_env.faults.sequence[CREATE] = [
        "hold" if when == "in flight" else "lost",
        *["connect"] * 25,
    ]
    number = session.send("sandbox_create", image=IMAGE)
    async with asyncio.timeout(20):
        while not chutes_env.sandboxes:
            await asyncio.sleep(0.01)
    if when == "earlier":
        error = (await session.answer(number))["error"]
        assert error["exit_code"] == 10 and chutes_env.faults.sequence[CREATE]
        assert _states(chutes_env) == ["starting"] and len(session.server.unsettled) == 1
    await session.server.end()
    assert _states(chutes_env) == ["closed"] and session.server.unsettled == {}


@pytest.mark.anyio
async def test_what_the_last_moment_of_the_end_makes_is_deleted(
    session, chutes_env, monkeypatch
) -> None:
    """The account was full, and the create is asked again as the end's time runs out."""
    monkeypatch.setattr(mcp_server, "END_SECONDS", 0.5)
    chutes_env.faults.sequence[CREATE] = ["429:account_sandbox_cap"] * 2
    session.send("sandbox_create", image=IMAGE)
    async with asyncio.timeout(20):
        while len(chutes_env.faults.sequence[CREATE]) == 2:
            await asyncio.sleep(0.01)
    create = SandboxClient.create_sandbox

    async def slow(self, *args, **options):
        view = await create(self, *args, **options)
        await asyncio.sleep(1)  # its answer is on its way
        return view

    monkeypatch.setattr(SandboxClient, "create_sandbox", slow)
    await session.server.end()
    assert _states(chutes_env) == ["closed"]


def _quick(self, *args, _init=SandboxClient.__init__, **options) -> None:
    _init(self, *args, **options)
    self.backoff_base = 0.001


@pytest.mark.anyio
async def test_one_that_cannot_be_deleted_holds_up_no_other_at_the_end(
    session, chutes_env, monkeypatch
) -> None:
    monkeypatch.setattr(mcp_server, "DELETE_AGAIN_SECONDS", 0.01)
    monkeypatch.setattr(mcp_server, "END_SECONDS", 3.0)
    first = (await session.tool("sandbox_create", image=IMAGE))["id"]
    remove = session.server._remove

    async def refused(sandbox_id: str) -> None:
        if sandbox_id == first:
            raise OSError("no connection")
        await remove(sandbox_id)

    monkeypatch.setattr(session.server, "_remove", refused)
    chutes_env.faults.sequence[CREATE] = ["hold"]
    session.send("sandbox_create", image=IMAGE)
    async with asyncio.timeout(20):
        while len(chutes_env.sandboxes) < 2:
            await asyncio.sleep(0.01)
    chutes_env.faults.sequence[DELETE] = ["503:edge_upstream_unavailable"] * 3
    await session.server.end()
    assert _states(chutes_env) == ["running", "closed"]


@pytest.mark.anyio
async def test_a_delete_without_an_answer_holds_up_no_other_at_the_end(
    session, chutes_env, monkeypatch
) -> None:
    monkeypatch.setattr(mcp_server, "DELETE_AGAIN_SECONDS", 0.01)
    first = (await session.tool("sandbox_create", image=IMAGE))["id"]
    await session.tool("sandbox_create", image=IMAGE)
    delete, tries = SandboxClient.delete_sandbox, []

    async def scripted(self, sandbox_id: str):
        if sandbox_id == first:
            await asyncio.Event().wait()
        tries.append(sandbox_id)
        if len(tries) == 1:
            raise OSError("no connection")
        return await delete(self, sandbox_id)

    with monkeypatch.context() as broken:
        broken.setattr(mcp_server, "END_SECONDS", 1.0)
        broken.setattr(SandboxClient, "delete_sandbox", scripted)
        await session.server.end()
    assert _states(chutes_env) == ["running", "closed"]


@pytest.mark.anyio
async def test_a_wrong_404_is_no_delete_at_the_end(session, chutes_env, monkeypatch) -> None:
    """The key that made a sandbox finds it."""
    monkeypatch.setattr(mcp_server, "DELETE_AGAIN_SECONDS", 0.01)
    await session.tool("sandbox_create", image=IMAGE)
    chutes_env.faults.sequence[DELETE] = ["404:sandbox_not_found"] * 2
    await session.server.end()
    assert _states(chutes_env) == ["closed"] and session.server.made == {}


@pytest.mark.anyio
@pytest.mark.parametrize("account", ["the same", "another"])
async def test_the_end_after_another_login(session, chutes_env, monkeypatch, account) -> None:
    """The key a sandbox was made with is revoked. The one saved since may delete it, and a 404
    with that one proves nothing: it can be another account's."""
    monkeypatch.setattr(mcp_server, "DELETE_AGAIN_SECONDS", 0.05)
    monkeypatch.setattr(mcp_server, "END_SECONDS", 2.0)
    for name in ("CHUTES_SANDBOX_URL", "CHUTES_SANDBOX_TOKEN"):
        monkeypatch.delenv(name)
    ends = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30)
    facts = {"scopes": ["sandbox"], "username": "me", "expires_at": ends.isoformat()}
    credentials.save_key({**facts, "api_key": KEY})
    chutes_env.site_keys = {KEY}
    name = (await session.tool("sandbox_create", image=IMAGE))["id"]
    other = "cvk_fedcba9876543210_" + "o" * 43
    credentials.save_key({**facts, "api_key": other})
    chutes_env.site_keys = {other}
    if account == "another":
        chutes_env.faults.sequence[DELETE] = ["pass", "404:sandbox_not_found"] * 99
    await session.server.end()
    assert _states(chutes_env) == ["closed" if account == "the same" else "running"]
    assert list(session.server.made) == ([] if account == "the same" else [name])


@pytest.mark.anyio
async def test_the_end_uses_the_key_a_sandbox_was_made_with(
    session, chutes_env, monkeypatch
) -> None:
    for name in ("CHUTES_SANDBOX_URL", "CHUTES_SANDBOX_TOKEN"):
        monkeypatch.delenv(name)
    ends = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30)
    facts = {"api_key": KEY, "scopes": ["sandbox"], "username": "me"}
    assert (await session.tool("sandbox_list"))["error"]["exit_code"] == 3
    credentials.save_key({**facts, "expires_at": ends.isoformat()})  # after the server's start
    chutes_env.site_keys = {KEY}
    assert (await session.tool("sandbox_create", image=IMAGE))["ok"]
    credentials.forget_key()
    await session.server.end()
    assert _states(chutes_env) == ["closed"]


# ------------------------------------------------------------------------- the end of a session


@pytest.mark.parametrize(
    "end", ["as Claude Code does", "input", "its process group killed", "the worker's signal"]
)
def test_nothing_runs_after_the_session(agent, served, monkeypatch, end) -> None:
    """One open sandbox, a run in flight and a create that waits for a machine. A delete takes
    three seconds, longer than the client leaves the process that it started."""
    agent.tool("sandbox_create", image=IMAGE)
    agent.send("tools/call", {"name": "sandbox_run", "arguments": {"image": IMAGE, "command": "sleep 60"}})  # fmt: skip
    _until(lambda: served.calls(*EXEC))
    served.faults.running_after_polls = 10**6
    agent.send("tools/call", {"name": "sandbox_create", "arguments": {"image": IMAGE}})
    _until(lambda: len(served.sandboxes) == 3)
    first = agent.process.pid
    (worker,) = Path(f"/proc/{first}/task/{first}/children").read_text().split()
    monkeypatch.setitem(DELETES, "seconds", 3.0)
    began = time.monotonic()
    if end == "as Claude Code does":
        for number, wait in ((signal.SIGINT, 0.1), (signal.SIGTERM, 0.4), (signal.SIGKILL, 0)):
            agent.process.send_signal(number)
            time.sleep(wait)
        assert agent.process.wait(5) == 130
        agent.process.stdin.close()
        agent.process.stdout.close()
    elif end == "input":
        agent.process.stdin.close()
        assert agent.process.wait(30) == 0
        assert time.monotonic() - began >= 3
    elif end == "its process group killed":
        os.killpg(agent.process.pid, signal.SIGKILL)
    else:
        os.kill(int(worker), signal.SIGTERM)
        assert agent.process.wait(30) == 0
    _until(lambda: _states(served) == ["closed"] * 3)
    _until(lambda: _gone(worker))
    assert len(served.sandboxes) == 3 and list(credentials.folder().glob("*.jsonl")) != []


@pytest.mark.parametrize("end", ["input", "its process group killed", "the worker's signal"])
def test_an_unread_answer_holds_up_neither_the_work_nor_the_end(agent, served, end) -> None:
    name = agent.tool("sandbox_create", image=IMAGE)["id"]
    first = agent.process.pid
    (worker,) = Path(f"/proc/{first}/task/{first}/children").read_text().split()

    def execute(command: str) -> None:
        agent.send("tools/call", {"name": "sandbox_exec", "arguments": {"id": name, "command": command}})  # fmt: skip

    execute("printf '\\342\\224\\200%.0s' $(seq 20000)")  # each character is 6 bytes in JSON
    waiting = array.array("i", [0])

    def full() -> bool:
        fcntl.ioctl(agent.process.stdout, termios.FIONREAD, waiting)
        return waiting[0] == fcntl.fcntl(agent.process.stdout, fcntl.F_GETPIPE_SZ)

    _until(full)
    execute("true")
    _until(lambda: len(served.calls(*EXEC)) == 2)
    if end == "input":
        agent.process.stdin.close()
    elif end == "its process group killed":
        os.killpg(first, signal.SIGKILL)
    else:
        os.kill(int(worker), signal.SIGTERM)
    _until(lambda: _states(served) == ["closed"])
    _until(lambda: _gone(worker))
