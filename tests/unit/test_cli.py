"""The command ``chutes-sandboxes`` against the fake API: what it prints where, its exit codes, and
what a signal leaves behind."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from chutes_sandboxes import __version__, archives, cli, client, commands, credentials, hints, kept
from chutes_sandboxes.kept import Record
from tests.conftest import REPO_ROOT
from tests.fakes.serve import LoopbackFake

IMAGE = "python:3.12-slim"
CREATE = ("POST", "/v1/sandboxes")
DELETE = ("DELETE", "/v1/sandboxes/{id}")
EXEC = ("POST", "/v1/sandboxes/{id}/exec")


@pytest.fixture(autouse=True)
def _interruptible():
    """SIGINT and SIGHUP are not ignored here and in the programs these tests start, also when the
    test run was started with one ignored, as a shell's background job or by nohup."""
    before = [
        (signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler)),
        (signal.SIGHUP, signal.signal(signal.SIGHUP, signal.SIG_DFL)),
    ]
    yield
    for number, handler in before:
        signal.signal(number, handler)


@pytest.fixture
def create(chutes_env, capsys):
    def make(*options: str) -> str:
        assert cli.main(["create", IMAGE, *options]) == 0
        return capsys.readouterr().out.strip()

    return make


@pytest.fixture
def served(chutes_env, monkeypatch):
    """The fake API on loopback, for commands that are processes of their own or that leave one
    running in the sandbox."""
    with LoopbackFake(chutes_env) as server:
        monkeypatch.setattr(client, "_TRANSPORT_FACTORY", None)
        monkeypatch.setenv("CHUTES_SANDBOX_URL", server.url)
        yield chutes_env


def _one(stack):
    (sandbox,) = stack.sandboxes.values()
    return sandbox


def _error(capsys) -> dict:
    """The document of a failure: nothing else is on standard output."""
    out, err = capsys.readouterr()
    assert out == ""
    document = json.loads(err.splitlines()[-1])
    assert (document["schema"], document["ok"]) == ("chutes.cli.v1", False)
    return document["error"]


# --------------------------------------------------------------------------------------- run


def test_run_prints_the_output_and_exits_with_the_commands_code(chutes_env, capsys) -> None:
    assert cli.main(["run", IMAGE, "--", "sh", "-c", "echo out; echo err >&2; exit 3"]) == 3
    out, err = capsys.readouterr()
    name = _one(chutes_env).id
    assert out == "out\n" and err.splitlines() == [
        f"Starting {IMAGE}",
        f"Started {name} on Intel TDX, attestation verified",
        "err",
        "Deleted and checked",
    ]
    assert _one(chutes_env).state == "closed" and not Record(name).path.exists()


def test_run_passes_every_option_on(chutes_env, capsys, tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path("in.txt").write_text("in")
    line = "cat in.txt > out.txt; echo $A $B; pwd"
    words = ["run", "--json", IMAGE, "--allow", "pypi.org", "--allow", "*.example.org"]
    words += ["--upload", "in.txt", "--upload", "in.txt:/x/y", "--download", "/work/out.txt"]
    words += ["--download", "/none:here", "--env", "A=1", "--env", "B=2=3", "--workdir", "/work"]
    words += ["--timeout", "20m", "--tee", "tdx", "--", "sh", "-c", line + "; exit 1"]
    assert cli.main(words) == 1
    document = json.loads(capsys.readouterr().out)
    assert document["stdout"] == "1 2=3\n/work\n" and document["tee"] == "tdx"
    assert (document["downloaded"], document["missing"]) == (["out.txt"], ["/none"])
    assert Path("out.txt").read_text() == "in"
    body = _one(chutes_env).create_body
    assert body["tee"] == "tdx" and body["lifetime_seconds"] == 1200 + 900
    hosts = [rule["host"] for rule in body["egress"]["agent"]["allow"]]
    assert {"pypi.org", "*.example.org"} <= set(hosts)


def test_output_is_passed_on_byte_for_byte(chutes_env, capfdbinary) -> None:
    assert cli.main(["run", IMAGE, "--", "printf", r"\377\000x"]) == 0
    assert capfdbinary.readouterr().out == b"\xff\x00x"


def test_a_failed_check_leaves_standard_output_empty(chutes_env, capsys) -> None:
    chutes_env.faults.close_transcript = "incomplete"
    assert cli.main(["run", IMAGE, "--", "sh", "-c", "echo out; echo err >&2"]) == 125
    out, err = capsys.readouterr()
    assert out == "" and err.splitlines()[2:] == [
        "chutes-sandboxes run: the deleted sandbox's transcript is not complete (its state: "
        "incomplete). Do not use its results",
        "The output of the unchecked sandbox follows",
        "err",
        "out",
    ]
    assert cli.main(["run", IMAGE, "--json", "--", "echo", "out"]) == 125
    error = _error(capsys)
    assert (error["code"], error["exit_code"]) == ("transcript_incomplete", 10)


def test_a_delete_that_fails_ends_with_the_way_to_try_again(chutes_env, capsys) -> None:
    chutes_env.faults.sequence[DELETE] = ["503:edge_upstream_unavailable"] * 20
    assert cli.main(["run", IMAGE, "--", "echo", "out"]) == 125
    out, err = capsys.readouterr()
    name = _one(chutes_env).id
    assert out == "" and err.splitlines()[2:] == [
        "The output of the unchecked sandbox follows",
        "out",
        f"chutes-sandboxes run: {name} could not be deleted and may still run. Try again with: "
        f"chutes-sandboxes rm {name}",
    ]
    assert cli.main(["run", IMAGE, "--json", "--", "true"]) == 125
    error = _error(capsys)
    assert error["code"] == "delete_failed" and error["exit_code"] == 12
    assert error["details"]["sandbox_id"] in chutes_env.sandboxes


def test_a_missing_download(chutes_env, capsys) -> None:
    assert cli.main(["run", IMAGE, "--download", "/none", "--", "sh", "-c", "exit 9"]) == 9
    assert "there is no /none in the sandbox\nDeleted and checked\n" in capsys.readouterr().err
    assert cli.main(["run", IMAGE, "--download", "/none", "--json", "--", "true"]) == 125
    assert _error(capsys)["code"] == "file_not_found"


def test_the_output_is_shown_when_a_download_fails(chutes_env, capsys) -> None:
    words = ["run", IMAGE, "--download", "/none"]
    assert cli.main([*words, "--", "sh", "-c", "echo err >&2; printf out"]) == 125
    out, err = capsys.readouterr()
    assert out == "" and err.splitlines()[2:] == [
        "Deleted and checked",
        "err",
        "out",
        "chutes-sandboxes run: there is no /none in the sandbox",
    ]
    assert cli.main([*words, "--json", "--", "echo", "out"]) == 125
    assert _error(capsys)["details"]["result"]["stdout"] == "out\n"


def test_a_long_output_says_that_it_is_cut(chutes_env, capsys, monkeypatch) -> None:
    stream = kept.KeptSandbox.stream

    async def cut(self, name):
        data, _ = await stream(self, name)
        return data[:4], name == "stdout"

    monkeypatch.setattr(kept.KeptSandbox, "stream", cut)
    assert cli.main(["run", IMAGE, "--", "echo", "0123456789"]) == 0
    out, err = capsys.readouterr()
    assert out == "0123" and "stdout is longer and cut after 4 bytes\n" in err


def test_a_reader_that_stops_early_changes_no_exit_code(served, monkeypatch) -> None:
    line = f"{sys.executable} -m chutes_sandboxes run {IMAGE} -- "
    line += "sh -c 'head -c 300000 /dev/zero; exit 7' | head -c 1 | wc -c; echo ${PIPESTATUS[0]}"
    done = subprocess.run(
        ["bash", "-c", line], cwd=REPO_ROOT, capture_output=True, text=True, timeout=60
    )
    assert done.stdout.split() == ["1", "7"] and "Broken" not in done.stderr


@pytest.mark.parametrize("closed", ["2>&-", ">&-"])
def test_a_closed_stream_takes_nothing_and_changes_no_exit_code(served, closed) -> None:
    line = f"{sys.executable} -m chutes_sandboxes run {IMAGE} -- "
    line += f"sh -c 'echo out; echo err >&2; exit 7' {closed}"
    done = subprocess.run(
        ["bash", "-c", line], cwd=REPO_ROOT, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 7 and done.stdout == ("out\n" if closed == "2>&-" else "")
    assert ("Deleted and checked\n" in done.stderr) is (closed == ">&-")


# ---------------------------------------------------------------------------- several commands


def test_the_steps_from_create_to_rm(chutes_env, capsys, tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path("src").mkdir()
    Path("src/main.sh").write_text("cat; echo $1")
    Path("src/link").symlink_to("main.sh")
    assert cli.main(["create", IMAGE, "--ttl", "90m"]) == 0
    out, err = capsys.readouterr()
    name = out.strip()
    assert name == _one(chutes_env).id and err.splitlines()[-1] == (
        f"It ends by itself in 1 h 30 min. Delete it with: chutes-sandboxes rm {name}"
    )
    assert cli.main(["cp", "./src", f"{name}:/work/src"]) == 0
    assert capsys.readouterr() == ("", "1 link was left out\n")
    assert cli.main(["exec", name, "--workdir", "/work", "--", "sh", "src/main.sh", "-x"]) == 0
    assert capsys.readouterr().out == "-x\n"
    assert cli.main(["cp", f"{name}:/work/src", "./out"]) == 0
    assert Path("out/main.sh").exists() and capsys.readouterr() == ("", "")
    assert cli.main(["cp", f"{name}:/work/src", "./json", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["local_path"] == "json"
    assert cli.main(["rm", name]) == 0
    assert capsys.readouterr() == ("", f"Deleted {name} and checked it\n")


def test_exec_exits_with_the_commands_code_and_125_without_one(chutes_env, create, capsys) -> None:
    name = create()
    for code in (0, 2, 124, 125):
        assert cli.main(["exec", name, "--json", "--", "sh", "-c", f"exit {code}"]) == code
        document = json.loads(capsys.readouterr().out)
        assert (document["exit_code"], document["ok"]) == (code, code == 0)
    assert cli.main(["exec", name, "--timeout", "1s", "--", "sleep", "9"]) == 124
    capsys.readouterr()
    chutes_env.faults.status_once[EXEC] = [(400, "invalid_request", False, {})]
    assert cli.main(["exec", name, "--json", "--", "true"]) == 125
    assert _error(capsys)["exit_code"] == 2
    assert cli.main(["exec", "sbx-9999-000000", "--", "true"]) == 125
    assert capsys.readouterr().err.startswith("chutes-sandboxes exec: ")


def test_commands_at_the_same_time_are_all_in_the_record(served, create, capsys) -> None:
    name = create()
    started = [_started(["exec", name, "--", "echo", str(number)]) for number in range(8)]
    assert [process.communicate(timeout=60)[0] for process in started] == [
        f"{number}\n" for number in range(8)
    ]
    assert cli.main(["rm", name, "--json"]) == 0
    (item,) = json.loads(capsys.readouterr().out)["items"]
    assert item["verified"] and item["operations_checked"] == 8


def test_a_detached_command_and_wait(served, create, capsys) -> None:
    name = create()
    line = "echo done; while [ ! -e /go ]; do sleep 0.05; done; exit 8"
    assert cli.main(["exec", name, "--detach", "--", "sh", "-c", line]) == 0
    out, err = capsys.readouterr()
    process = out.strip()
    result, log = err.splitlines()
    assert result == f"Its result: chutes-sandboxes wait {name} {process}"
    prefix = "Its output so far: chutes-sandboxes "
    assert log.startswith(f"{prefix}exec {name} -- cat /tmp/chutes-")
    assert cli.main(log.removeprefix(prefix).split()) == 0
    assert capsys.readouterr().out == "done\n"
    assert cli.main(["wait", name, process, "--timeout", "1", "--json"]) == 125
    error = _error(capsys)
    assert (error["code"], error["exit_code"], error["retryable"]) == ("wait_timeout", 8, True)
    served.write_file(name, "/go", b"")
    assert cli.main(["wait", name, process]) == 8
    assert capsys.readouterr() == ("done\n", "")


def test_rm_exits_by_its_worst_item(chutes_env, create, capsys) -> None:
    good, bad = create(), create()
    Record(bad).add({"failure": ["transport_error", "reply lost"]})
    assert cli.main(["rm", good, "sbx-9999-000000"]) == 5
    out, err = capsys.readouterr()
    assert out == "" and err.splitlines() == [
        f"Deleted {good} and checked it",
        "chutes-sandboxes rm: your account has no sandbox sbx-9999-000000",
    ]
    third = create()
    chutes_env.faults.status_once[DELETE] = [(429, "rate_limited", False, {})]
    assert cli.main(["rm", third]) == 11
    assert capsys.readouterr().err == (
        f"chutes-sandboxes rm: {third} was not deleted and may still run: scripted\n"
    )
    chutes_env.faults.sequence[DELETE] = ["pass", "503:edge_upstream_unavailable"]
    assert cli.main(["rm", "--json", bad, good]) == 10
    document = json.loads(capsys.readouterr().out)
    assert document["ok"] is False
    assert sorted(item["error"]["exit_code"] for item in document["items"]) == [10, 12]


def test_ps_prints_a_table_and_the_sum_beside_it(chutes_env, create, capsys, monkeypatch) -> None:
    assert cli.main(["ps"]) == 0
    assert capsys.readouterr() == ("", "0 running\n")
    name = create()
    monkeypatch.setattr(credentials, "SITE_API_URL", "https://sandbox.test")
    monkeypatch.setattr(commands, "SITE_API_URL", "https://sandbox.test")
    sandboxes = client.SandboxClient.list_sandboxes

    async def listed(self):
        views = await sandboxes(self)
        run = {"id": "sbx-run", "state": "running", "owner": {"kind": "run"}}
        old = {**views[0], "id": "sbx-0000-ended", "state": "closed", "tee_type": None}
        gone = {**old, "id": "sbx-0000-going", "state": "closing"}
        return [*views, old, gone, *[run] * 4]

    monkeypatch.setattr(client.SandboxClient, "list_sandboxes", listed)
    assert cli.main(["ps", "--all"]) == 0
    out, err = capsys.readouterr()
    head, first, second, third = out.splitlines()
    assert re.split(" {2,}", head) == [
        "ID", "IMAGE", "STATE", "TEE", "ENDS IN", "PER HOUR", "SO FAR", "FROM"
    ]  # fmt: skip
    cells = re.split(" {2,}", first)
    assert cells[:4] == [name, IMAGE, "running", "tdx"] and cells[4].startswith("1 h 5")
    assert cells[5] == "$0.2225" and cells[6].startswith("$0.00") and cells[7] == "here"
    assert re.split(" {2,}", second) == [
        "sbx-0000-ended", "sandbox/library/python", "closed", "-", "-", "-", "-", "-"
    ]  # fmt: skip
    assert re.split(" {2,}", third)[2:5] == ["closing", "-", "-"]
    assert err.splitlines() == [
        "2 running, $0.2225 an hour together",
        "4 more belong to hosted runs, which end them",
    ]


def test_evidence_prints_the_file_and_how_to_check_it(chutes_env, capsys, monkeypatch) -> None:
    async def saved(client, sandbox_id, path, *, say):
        return commands.Answer({"path": str(path), "bytes": 1})

    monkeypatch.setattr(commands, "evidence", saved)
    assert cli.main(["evidence", "sbx-0001-000000", "my file.tar"]) == 0
    assert capsys.readouterr() == (
        "my file.tar\n",
        "Check it with: chutes-sandboxes verify 'my file.tar'\n",
    )


# ------------------------------------------------------------------------- a wrong command line


@pytest.mark.parametrize(
    ("words", "text"),
    [
        (
            ["run", IMAGE, "python", "-c", "1"],
            "put the command after --, as in: chutes-sandboxes run python:3.12-slim -- python -V",
        ),
        (["run", IMAGE, "--"], "put the command after --"),
        (["run", IMAGE, "stray", "--", "true"], "unrecognized arguments: stray"),
        (["run", IMAGE, "--time", "1m", "--", "true"], "unrecognized arguments"),
        (["run", IMAGE, "--timeout", "24h", "--", "true"], "not from 1 s to 23 h 45 min"),
        (["run", IMAGE, "--timeout", "0", "--", "true"], "not from 1 s"),
        (["run", IMAGE, "--upload", ":/x", "--", "true"], "is not LOCAL or LOCAL:PATH"),
        (["run", IMAGE, "--tee", "sgx", "--", "true"], "invalid choice"),
        (["exec", "sbx-0001-000000"], "exec sbx-0001-000000 -- python -V"),
        (["exec", "sbx-0001-000000", "--detach", "--timeout", "1m", "--", "true"], "not allowed"),
        (["exec", "a/b", "--", "true"], "is not a sandbox's id"),
        (["create", IMAGE, "--ttl", "59"], "not from 1 min to 24 h"),
        (["create", IMAGE, "--ttl", "25h"], "not from 1 min to 24 h"),
        (["create", IMAGE, "--ttl", "soon"], "is not a time such as 90s, 10m or 2h"),
        (["cp", "a", "b"], "one of SOURCE and TARGET is ID:PATH"),
        (["cp", "sbx-0001-000000:/a", "sbx-0001-000000:/b"], "one of SOURCE and TARGET"),
        (["cp", "sbx-0001-000000:", "b"], "one of SOURCE and TARGET is ID:PATH"),
        (["rm"], "required: ID"),
        (["get", "sbx-0001-000000"], "invalid choice"),
        (["--stray", "images", "list"], "unrecognized arguments: --stray"),
        ([], "required: COMMAND"),
    ],
)
def test_a_wrong_command_line_prints_its_usage(chutes_env, capsys, words, text) -> None:
    for more in ([], ["--json"]):
        with pytest.raises(SystemExit) as info:
            cli.main([*words[:1], *(more if words[:1] else []), *words[1:]])
        out, err = capsys.readouterr()
        assert info.value.code == 2 and out == ""
        assert err.startswith("usage: chutes-sandboxes") and text in err
    assert chutes_env.requests == []


def test_a_secret_is_not_repeated_in_a_wrong_command_line(capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(["run", IMAGE, "--env", "=hidden-value", "--", "true"])
    assert "hidden-value" not in capsys.readouterr().err


def test_a_shell_without_a_network_gets_an_answer(chutes_env, capsys, monkeypatch) -> None:
    """In the sandbox of an agent's shell no socket can be made, and asyncio never wakes up."""

    from chutes_sandboxes import images, mcp_server, verify

    for module in (images, verify):
        monkeypatch.setattr(module, "PROG", module.PROG)
    monkeypatch.setattr(mcp_server, "main", lambda: 0)

    def refused(*_):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(cli.socket, "socket", refused)
    assert cli.main(["ps", "--json"]) == 12
    error = _error(capsys)
    assert error["message"] == (
        "this shell may not use the network. Run the command outside its sandbox"
    )
    assert cli.main(["run", IMAGE, "--", "true"]) == 125
    for words in (["login"], ["mcp"], ["images", "list"]):
        assert cli.main(words) == 12
    assert capsys.readouterr().err.endswith("Run the command outside its sandbox\n")
    with pytest.raises(SystemExit) as info:
        cli.main(["images", "--help"])
    assert info.value.code == 0 and cli.main(["verify", "/no/file"]) == 2


def test_a_fault_of_the_program_is_no_result_either(chutes_env, capsys, monkeypatch) -> None:
    async def broken(*_, **__):
        raise RuntimeError("a fault")

    monkeypatch.setattr(commands, "run", broken)
    monkeypatch.setattr(commands, "list_", broken)
    assert cli.main(["run", IMAGE, "--", "true"]) == 125
    assert capsys.readouterr().err == "chutes-sandboxes run: RuntimeError: a fault\n"
    assert cli.main(["ps", "--json"]) == 1
    assert _error(capsys)["code"] == "unexpected_error"


def test_a_command_inside_keeps_its_own_options(chutes_env, capsys) -> None:
    assert cli.main(["run", IMAGE, "--", "echo", "--json", "--", "-h"]) == 0
    assert capsys.readouterr().out == "--json -- -h\n"


def test_local_names_with_a_colon_and_a_home_folder(monkeypatch) -> None:
    monkeypatch.setenv("HOME", "/users/me")
    assert cli._remote("./sbx-0001-000000:x") is None
    assert cli._remote("sbx-0001-000000:/a:b") == ("sbx-0001-000000", "/a:b")
    assert cli._upload("a:b:/x") == (Path("a:b"), "/x")
    assert cli._upload("~/a:/x") == (Path("/users/me/a"), "/x")
    assert cli._upload("src") == (Path.cwd() / "src", "./")
    assert cli._download("/x:~/a") == ("/x", Path("/users/me/a"))
    assert cli._download("/x") == ("/x", Path())


def test_version(capsys) -> None:
    with pytest.raises(SystemExit) as info:
        cli.main(["--version"])
    assert info.value.code == 0
    assert capsys.readouterr().out == f"chutes-sandboxes {__version__}\n"


def test_a_missing_key_is_exit_3_or_125(chutes_env, capsys, monkeypatch) -> None:
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN")
    monkeypatch.delenv("CHUTES_SANDBOX_URL")
    assert cli.main(["ps"]) == 3
    assert capsys.readouterr().err == (
        "chutes-sandboxes ps: no key for sandboxes on this computer. Run chutes-sandboxes login, "
        "or set CHUTES_SANDBOX_TOKEN to a token from https://vms.chutes.ai/sandboxes/token/\n"
    )
    assert cli.main(["run", IMAGE, "--json", "--", "true"]) == 125
    assert (_error(capsys)["exit_code"], chutes_env.requests) == (3, [])


# ------------------------------------------------------------------------------------- signals


def _started(words: list[str]) -> subprocess.Popen:
    command = [sys.executable, "-m", "chutes_sandboxes", *words]
    return subprocess.Popen(
        command, cwd=REPO_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )


def _until(stack, route: tuple[str, str], number: int = 1) -> None:
    ends = time.monotonic() + 30
    while len(stack.calls(*route)) < number:
        assert time.monotonic() < ends, f"no {route}"
        time.sleep(0.01)


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_signal_in_run_deletes_the_sandbox_at_once(served, number) -> None:
    process = _started(["run", IMAGE, "--", "sleep", "60"])
    _until(served, EXEC)
    process.send_signal(number)
    out, err = process.communicate(timeout=20)
    assert process.returncode == 128 + number and out == ""
    assert err.splitlines()[-1] == (
        "chutes-sandboxes run: Stopped. The sandbox is deleted and nothing was checked"
    )
    routes = [(request["method"], request["route"]) for request in served.requests]
    assert routes[routes.index(EXEC) + 1 :] == [DELETE]
    assert _one(served).state == "closed" and not Record(_one(served).id).path.exists()


def test_a_signal_while_a_large_upload_is_packed(served, monkeypatch, tmp_path) -> None:
    (tmp_path / "in").write_text("x")
    split, deleted = archives.tar_parts, []

    def slow(data):
        os.kill(os.getpid(), signal.SIGTERM)
        ends = time.monotonic() + 5
        while not served.calls(*DELETE) and time.monotonic() < ends:
            time.sleep(0.01)
        deleted.append(bool(served.calls(*DELETE)))
        return split(data)

    for module in (kept, client):
        monkeypatch.setattr(module, "tar_parts", slow, raising=False)
    words = ["run", IMAGE, "--upload", f"{tmp_path / 'in'}:/in", "--", "true"]
    assert cli.main(words) == 143
    assert deleted == [True] and _one(served).state == "closed"


def test_a_signal_while_a_sandbox_starts(served) -> None:
    served.faults.running_after_polls = 10**6
    for words, text in (
        (["create", IMAGE], "No sandbox is left"),
        (["run", IMAGE, "--", "true"], "The sandbox is deleted and nothing was checked"),
    ):
        before = len(served.calls("GET", "/v1/sandboxes/{id}"))
        process = _started(words)
        _until(served, ("GET", "/v1/sandboxes/{id}"), before + 1)
        process.send_signal(signal.SIGTERM)
        _, err = process.communicate(timeout=20)
        assert process.returncode == 143 and err.splitlines()[-1].endswith(f": Stopped. {text}")
    assert {sandbox.state for sandbox in served.sandboxes.values()} == {"closed"}


def test_a_signal_while_no_machine_is_free_ends_the_wait_and_makes_none(served) -> None:
    refusal = (503, "capacity_unavailable", True, {})
    served.faults.status_once[("POST", "/v1/sandboxes")] = [refusal] * 20
    process = _started(["run", IMAGE, "--", "true"])
    _until(served, ("POST", "/v1/sandboxes"))
    process.send_signal(signal.SIGTERM)
    _, err = process.communicate(timeout=20)
    assert process.returncode == 143
    assert err.splitlines()[-1].startswith("chutes-sandboxes run: Stopped. ")
    assert len(served.calls("POST", "/v1/sandboxes")) <= 3 and served.sandboxes == {}


def test_a_signal_while_a_machine_is_on_its_way_says_what_it_waits_for(served) -> None:
    served.faults.create_delay_once = 1.0
    process = _started(["run", IMAGE, "--", "true"])
    _until(served, ("POST", "/v1/sandboxes"))
    process.send_signal(signal.SIGTERM)
    _, err = process.communicate(timeout=20)
    assert process.returncode == 143 and err.splitlines()[-2:] == [
        kept.STOPPING,
        "chutes-sandboxes run: Stopped. The sandbox is deleted and nothing was checked",
    ]
    assert {sandbox.state for sandbox in served.sandboxes.values()} <= {"closed"}


def test_a_signal_while_an_image_is_imported(served) -> None:
    served.image_job_polls = 10**6
    process = _started(["run", "alpine:3.22", "--", "true"])
    _until(served, ("GET", "/v1/images/jobs/{id}"))
    process.send_signal(signal.SIGTERM)
    _, err = process.communicate(timeout=20)
    (job,) = served.image_jobs
    assert process.returncode == 143 and err.splitlines()[-2:] == [
        "the import of docker.io/library/alpine:3.22 goes on. Its state: chutes-sandboxes images "
        f"status {job}",
        "chutes-sandboxes run: Stopped. No sandbox is left",
    ]
    assert served.sandboxes == {}


def test_a_signal_while_the_create_has_no_answer(served) -> None:
    served.faults.status_once[CREATE] = [(429, "account_sandbox_cap", True, {})] * 99
    process = _started(["create", IMAGE, "--json"])
    _until(served, CREATE)
    process.send_signal(signal.SIGINT)
    out, err = process.communicate(timeout=30)
    assert process.returncode == 130 and out == ""
    error = json.loads(err.splitlines()[-1])["error"]
    assert (error["code"], error["exit_code"]) == ("stopped", 130)
    assert error["message"] == (
        "Stopped. The site did not say whether a sandbox was made. Look with: chutes-sandboxes ps"
    )


def test_a_signal_in_exec_ends_the_command_alone(served, create) -> None:
    name = create()
    process = _started(["exec", name, "--", "sleep", "60"])
    _until(served, EXEC)
    process.send_signal(signal.SIGTERM)
    _, err = process.communicate(timeout=20)
    assert process.returncode == 143 and err.splitlines()[-1] == (
        "chutes-sandboxes exec: Stopped. The command was ended and the sandbox still runs"
    )
    (command,) = served.sandboxes[name].execs.values()
    assert command["killed"] and served.sandboxes[name].state == "running"


def test_a_signal_in_wait_leaves_everything_as_it_is(served, create) -> None:
    name = create()
    assert cli.main(["exec", name, "--detach", "--", "sleep", "60"]) == 0
    (background,) = served.sandboxes[name].processes
    process = _started(["wait", name, background])
    _until(served, ("GET", "/v1/sandboxes/{id}/processes/{id}"))
    process.send_signal(signal.SIGINT)
    _, err = process.communicate(timeout=20)
    assert process.returncode == 130 and err == "chutes-sandboxes wait: Stopped\n"
    assert "killed" not in served.sandboxes[name].processes[background]


def test_repeated_ctrl_c_does_not_cut_the_delete_short(chutes_env, capsys) -> None:
    chutes_env.faults.reply_delay[DELETE] = 1.0

    async def endless(*_):
        await asyncio.Event().wait()

    chutes_env.exec_hook = endless

    def press() -> None:
        _until(chutes_env, EXEC)
        for _ in range(3):
            time.sleep(0.2)
            os.kill(os.getpid(), signal.SIGINT)

    presses = threading.Thread(target=press)
    presses.start()
    assert cli.main(["run", IMAGE, "--", "sleep", "60"]) == 130
    presses.join()
    assert _one(chutes_env).state == "closed"


def test_a_failed_delete_after_a_signal_names_the_sandbox(served, capsys) -> None:
    served.faults.status_once[DELETE] = [(503, "edge_upstream_unavailable", False, {})] * 20

    def press() -> None:
        _until(served, EXEC)
        os.kill(os.getpid(), signal.SIGTERM)

    presses = threading.Thread(target=press)
    presses.start()
    assert cli.main(["run", IMAGE, "--", "sleep", "3"]) == 143
    presses.join()
    name = _one(served).id
    assert capsys.readouterr().err.splitlines()[-1] == (
        f"chutes-sandboxes run: {name} could not be deleted and may still run. Try again with: "
        f"chutes-sandboxes rm {name}"
    )


def test_a_signal_that_is_ignored_stays_ignored(served) -> None:
    line = f"nohup {sys.executable} -m chutes_sandboxes run {IMAGE} -- sleep 1"
    process = subprocess.Popen(
        ["bash", "-c", f"exec {line}"],
        cwd=REPO_ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _until(served, EXEC)
    process.send_signal(signal.SIGHUP)
    assert process.wait(30) == 0


# --------------------------------------------------------------------------- the other commands


@pytest.mark.parametrize("word", cli.MODULES)
def test_a_module_command_answers_the_same_in_both_forms(word, capsys, monkeypatch) -> None:
    if word == "openshell":
        pytest.importorskip("yaml")  # of the verify extra
    module = importlib.import_module(cli.MODULES[word])
    monkeypatch.setattr(module, "PROG", module.PROG)
    old = module.PROG
    printed = []
    for form in (module.main, lambda words: cli.main([word, *words])):
        with pytest.raises(SystemExit) as info:
            form(["--help"])
        printed.append((info.value.code, capsys.readouterr().out))
    (_, before), (code, now) = printed
    assert code == 0 and now.startswith(f"usage: chutes-sandboxes {word}")
    squeezed = [re.sub(r"\s+", " ", text) for text in (before, now)]
    assert squeezed[0].replace(old, f"chutes-sandboxes {word}", 1).split() == squeezed[1].split()


def test_a_module_command_without_its_extra_says_how_to_install_it(capsys, monkeypatch) -> None:
    from chutes_sandboxes import verify

    def missing(words):
        raise ModuleNotFoundError("No module named 'yaml'", name="yaml")

    monkeypatch.setattr(verify, "PROG", verify.PROG)
    monkeypatch.setattr(verify, "main", missing)
    assert cli.main(["verify", "x.tar"]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err == (
        "chutes-sandboxes verify: this needs the Python package yaml, which comes with the verify "
        f"extra. Install it with: {hints.EXTRAS_INSTALL}\n"
    )
    assert hints.EXTRAS_INSTALL in cli.guide()


def test_python_m_is_the_same_command() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "chutes_sandboxes", "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.startswith("usage: chutes-sandboxes")
    listed = re.findall(r"^    ([a-z0-9-]+)(?: |$)", done.stdout, re.M)
    assert set(listed) == {*cli._WORK, *cli.MODULES, "login", "logout", "mcp", "skill"}


# --------------------------------------------------------------------------------- the guide


def _guide_commands() -> list[list[str]]:
    """The words after ``chutes-sandboxes`` of each command in the guide."""
    text = cli.guide().replace("\\\n", " ")
    blocks = re.findall(r"```sh\n(.*?)```", text, re.S)
    inline = re.findall(r"`([^`]+)`", re.sub(r"```.*?```", "", text, flags=re.S))
    lines = [line for block in blocks for line in block.splitlines()] + inline
    commands = []
    for line in lines:
        line = line.replace('"$ID"', "sbx-0001-000000").replace("\n", " ")
        if found := re.match(r"(?:ID=\$\(|.* -- )?chutes-sandboxes (.+?)\)?$", line):
            commands.append(shlex.split(found[1]))
    return commands


def test_every_command_of_the_guide_parses(capsys, tmp_path, monkeypatch) -> None:
    found = _guide_commands()
    assert {words[0] for words in found} == {
        "--version", "ps", "login", "run", "create", "cp", "exec", "rm", "wait", "mcp",
        "evidence", "verify",
    }  # fmt: skip
    for words in found:
        if words == ["--version"]:
            continue
        assert words[0] in cli.MODULES or cli._parsed(words).word == words[0], words


def test_the_guides_table_has_the_codes_own_numbers() -> None:
    rows = re.findall(r"^  \| (\d+) \| (.+?) \|", cli.guide(), re.M)
    numbers = {*commands.EXIT_CODES.values(), commands.UNVERIFIED, commands.PLATFORM}
    assert [int(number) for number, _ in rows] == sorted(numbers)
    assert f"{cli.NO_RESULT}:" in cli.guide() and "124:" in cli.guide()


def test_the_guide_names_the_tools_and_fits_an_agents_window() -> None:
    from chutes_sandboxes.mcp_server import TOOLS

    named = set(re.findall(r"`(sandbox_[a-z]+)`", cli.guide()))
    assert named == {tool["name"] for tool in TOOLS}
    assert len(cli.guide().splitlines()) <= 95


def test_skill_prints_the_guide_and_installs_it(chutes_env, capsys) -> None:
    assert cli.main(["skill"]) == 0
    assert capsys.readouterr().out == cli.guide()
    home = Path(os.environ["HOME"])
    paths = [
        home / folder / "skills/chutes-sandboxes/SKILL.md" for folder in (".claude", ".agents")
    ]
    for _ in range(2):  # it replaces its own file
        assert cli.main(["skill", "install"]) == 0
        assert capsys.readouterr().out.splitlines() == [str(path) for path in paths]
        assert [path.read_text() for path in paths] == [cli.guide()] * 2
        paths[0].write_text("---\nname: chutes-sandboxes\n---\nan older one")
    paths[1].write_text("---\nname: my-own\n---\n")
    assert cli.main(["skill", "install"]) == 6
    assert "is another skill's" in capsys.readouterr().err
    assert "my-own" in paths[1].read_text() and "an older one" in paths[0].read_text()
