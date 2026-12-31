"""``ChutesProcess``: a live process over recorded commands. The programs run for real, in the fake
sandbox."""

from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
import types

import pytest
from verifiers.v1.acp import ACPConfig, ACPHarnessSession, _turn_result
from verifiers.v1.runtimes import provision_runtime

from chutes_sandboxes import verifiers as adapter
from chutes_sandboxes.verifiers import ChutesBackendConfig, ChutesScoredFailure

pytestmark = pytest.mark.anyio


def box(**config):
    return provision_runtime(ChutesBackendConfig(allow=[], **config))


async def everything(stream) -> bytes:
    return b"".join([chunk async for chunk in stream])


async def test_1_mb_in_and_12_mb_out(chutes_env) -> None:
    data = bytes(range(256)) * 4096
    echo = f"import sys; d = sys.stdin.buffer.read({len(data)}); sys.stdout.buffer.write(d * 12)"
    async with box() as view:
        process = await view.exec(["python3", "-c", echo], {})
        await process.write(data)
        out = await everything(process.stdout)
        assert await process.wait() == 0
        calls = view.backend.box.call_log()
    assert hashlib.sha256(out).digest() == hashlib.sha256(data * 12).digest()
    # The workdir, the pipes, the part's directory, the feed, and the 12 MB in two answers of 8 MiB
    # at most.
    assert len([call for call in calls if call["op"] == "exec"]) <= 8
    assert not [call for call in calls if call.get("stdout")]


async def test_both_streams_at_once(chutes_env) -> None:
    script = "for i in $(seq 2000); do echo out $i; echo err $i >&2; done; exit 5"
    async with box() as view:
        process = await view.exec(["sh", "-c", script], {})
        out, err = await asyncio.gather(everything(process.stdout), everything(process.stderr))
        assert await process.wait() == 5 == await process.poll()
    assert out == b"".join(b"out %d\n" % i for i in range(1, 2001))
    assert err == out.replace(b"out", b"err")


REOPENED = """echo a; echo one >&2; echo b > /dev/stdout; echo two > /dev/stderr; echo c
for i in 1 2 3; do echo $i | tee /dev/stderr; done; exit 4"""


@pytest.mark.parametrize(
    "argv",
    [
        ["sh", "-c", REOPENED],
        ["echo", r"C:\new\table"],  # a word of the shell as well
        ["printf", "%q", "a b"],
        ["printenv", "d", "c", "i"],
        ["grep", "SigIgn", "/proc/self/status"],
        ["sh", "-c", "sleep 600 & echo now"],  # the child holds the output open
    ],
)
async def test_a_live_process_gives_what_a_run_gives(chutes_env, argv) -> None:
    env = {"d": "one", "c": "two", "i": "three"}
    async with box() as view, asyncio.timeout(20):
        ran = await view.run(argv, env)
        process = await view.exec(argv, env)
        out, err = await asyncio.gather(everything(process.stdout), everything(process.stderr))
        assert (await process.wait(), out.decode(), err.decode()) == (
            ran.exit_code,
            ran.stdout,
            ran.stderr,
        )


def test_a_signal_to_the_process_group_loses_nothing(tmp_path) -> None:
    """Without the fake sandbox, whose own process is in the group."""
    for name in "abcde":
        directory = tmp_path / name
        subprocess.run(["sh", "-c", adapter._PREPARE, "sh", directory], check=True)
        program = ["sh", "-c", "echo bye; kill 0"]
        command = ["sh", "-c", adapter._START, directory, *program]
        assert subprocess.run(command, start_new_session=True).returncode == 143
        assert (directory / "out").read_text() == "bye\n" and (directory / "done").exists()


async def test_a_program_that_clears_tmp_loses_nothing(chutes_env) -> None:
    script = "echo before; sleep 1.5; rm -rf /tmp/*; echo after; exit 5"
    async with box() as view, asyncio.timeout(20):
        process = await view.exec(["sh", "-c", script], {})
        assert await everything(process.stdout) == b"before\nafter\n"
        assert await process.wait() == 5


@pytest.mark.parametrize(
    "script",
    [
        "echo x; sleep 1.5; rm -rf /tmp/.chutes-process-*; echo lost; sleep 600",
        "rm -rf /tmp/.chutes-process-*; echo lost",
        "echo x; sleep 1.5; for f in /tmp/.chutes-process-*/out; do : >$f; done; sleep 600",
    ],
)
async def test_lost_output_is_an_error(chutes_env, script) -> None:
    async with box() as view, asyncio.timeout(20):
        process = await view.exec(["sh", "-c", script], {})
        with pytest.raises(ChutesScoredFailure, match="process_unreadable"):
            await everything(process.stdout)


async def test_output_that_does_not_fit_the_disk_is_an_error(chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(adapter, "_START", "ulimit -f 1\n" + adapter._START)
    async with box() as view, asyncio.timeout(20):
        process = await view.exec(["seq", "10000"], {})
        with pytest.raises(ChutesScoredFailure, match="process_unreadable"):
            await everything(process.stdout)
        while await process.poll() is None:
            await asyncio.sleep(0.1)


async def test_a_sandbox_that_takes_no_pipes_says_so_at_once(chutes_env) -> None:
    async with box() as view:
        (sandbox,) = chutes_env.sandboxes.values()
        (sandbox.root / "tmp").rmdir()
        (sandbox.root / "tmp").write_text("a file")
        with pytest.raises(ChutesScoredFailure, match="process_not_started: .*Not a directory"):
            await view.exec(["echo", "x"], {})


async def test_input_goes_in_order_and_in_parts(chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(adapter, "_PART_BYTES", 1000)
    data = bytes(range(256)) * 10
    async with box() as view:
        process = await view.exec(["head", "-c", str(len(data) + 4)], {"UNUSED": "1"})
        await asyncio.gather(process.write(data), process.write(b"last"))
        await process.write(b"")
        assert await everything(process.stdout) == data + b"last"
        assert await process.wait() == 0


async def test_kill_before_the_first_output(chutes_env) -> None:
    async with box() as view:
        process = await view.exec(["sleep", "600"], {})
        assert await process.poll() is None
        async with asyncio.timeout(20):
            await process.kill()
            assert await process.wait() == 137
            assert await everything(process.stdout) == b"" == await everything(process.stderr)
            await process.terminate()  # nothing is left to stop


@pytest.mark.parametrize(
    "argv, code, says",
    [
        (["sh", "-c", "kill -TERM $$"], 143, b""),
        (["no-such-program"], 127, b"no-such-program"),
    ],
)
async def test_the_exit_code_is_the_programs(chutes_env, argv, code, says) -> None:
    async with box() as view:
        process = await view.exec(argv, {})
        assert says in await everything(process.stderr)
        assert await process.wait() == code


async def test_the_last_output_of_a_process_that_left_no_mark(chutes_env, monkeypatch) -> None:
    """The process writes and is gone while the reader asks about it."""
    monkeypatch.setattr(adapter, "_VIEW_EVERY_SECONDS", 0.2)
    real = adapter.ChutesProcess.poll

    async def poll(self) -> int | None:
        while (code := await real(self)) is None:
            await asyncio.sleep(0.05)
        return code

    monkeypatch.setattr(adapter.ChutesProcess, "poll", poll)
    script = "sleep 1; echo late; sleep 0.1; kill -KILL $PPID"
    async with box() as view, asyncio.timeout(20):
        process = await view.exec(["sh", "-c", script], {})
        assert await everything(process.stdout) == b"late\n"


async def test_an_end_that_cannot_be_marked_is_an_error(chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(adapter, "_VIEW_EVERY_SECONDS", 0.2)
    monkeypatch.setattr(adapter, "_MARK_ENDED", "exit 1")
    async with box() as view, asyncio.timeout(20):
        process = await view.exec(["sh", "-c", "kill -KILL $PPID"], {})
        with pytest.raises(ChutesScoredFailure, match="process_unreadable"):
            await process.wait()


async def test_input_after_the_end_is_refused(chutes_env) -> None:
    async with box() as view:
        process = await view.exec(["true"], {})
        assert await process.wait() == 0
        with pytest.raises(ChutesScoredFailure, match="process_not_running"):
            await process.write(b"late")
        assert (await view.run(["echo", "usable"], {})).stdout == "usable\n"


async def test_a_write_ends_with_the_process(chutes_env, monkeypatch) -> None:
    """A program can leave a child behind that holds the pipe open and never reads it."""
    monkeypatch.setattr(adapter, "_LAST_FEED_SECONDS", 0.2)
    async with box() as view:
        process = await view.exec(["sleep", "1"], {})
        hold = f"until [ -p {process._directory}/in ]; do sleep 0.1; done; exec sleep 600 0<>"
        await view.run_background(["sh", "-c", f"{hold}{process._directory}/in"], {}, "child.log")
        async with asyncio.timeout(20):
            with pytest.raises(ChutesScoredFailure, match="process_not_running"):
                await process.write(b"x" * 1_000_000)


async def test_a_cancelled_read_loses_nothing(chutes_env) -> None:
    async with box() as view:
        process = await view.exec(["sh", "-c", 'read line; echo "got $line"'], {})
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(anext(process.stdout), 0.5)
        await process.write(b"ping\n")
        assert await everything(process.stdout) == b"got ping\n"
        assert await everything(process.stdout) == b""  # an ended stream stays ended
        assert await process.wait() == 0


async def test_a_read_that_fails_reaches_every_reader(chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(adapter, "_READ", "exit 1")
    async with box() as view:
        process = await view.exec(["cat"], {})
        for waiting in (anext(process.stdout), anext(process.stderr), process.wait()):
            with pytest.raises(ChutesScoredFailure, match="process_unreadable"):
                await waiting


async def test_a_process_left_running_does_not_spoil_the_final_check(chutes_env) -> None:
    async with box() as view:
        process = await view.exec(["cat"], {})
        await process.write(b"x")
        assert await anext(process.stdout) == b"x"
        evidence = view.info.chutes
    assert evidence["final_check"] == "passed" and process.pump.cancelled()


async def test_a_stuck_read_holds_up_the_delete_for_a_moment_only(chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(adapter, "_STOP_READS_SECONDS", 0.2)
    async with asyncio.timeout(2):
        async with box() as view:
            process = await view.exec(["cat"], {})
            await asyncio.sleep(0.3)
            # The answer to the stop of the held read is late.
            chutes_env.faults.reply_delay["DELETE", "/v1/sandboxes/{id}/processes/{id}"] = 3.0
    (sandbox,) = chutes_env.sandboxes.values()
    assert sandbox.state == "closed" and view.info.chutes["final_check"] == "passed"
    await asyncio.wait({process.pump})


# Speaks the packets of verifiers' runner: an 8-byte length, then JSON.
RUNNER = """import json, sys
def read():
    return json.loads(sys.stdin.buffer.read(int.from_bytes(sys.stdin.buffer.read(8), "big")))
def reply(message, result):
    data = json.dumps({"id": message["id"], "ok": True, "result": result}).encode()
    sys.stdout.buffer.write(len(data).to_bytes(8, "big") + data)
    sys.stdout.buffer.flush()
while True:
    message = read()
    print("got", message["operation"], file=sys.stderr, flush=True)
    if message["operation"] == "shutdown":
        reply(message, {"response_metadata": {"turns": 2}})
        sys.exit(0)
    reply(message, {"reply": message["config"]["text"] * message["config"]["times"]})
"""


async def test_verifiers_packet_session_runs_over_it(chutes_env) -> None:
    """The host side of verifiers' ACP harnesses, Claude Code's and Codex's among them. The runner
    in the sandbox is a stand-in."""
    async with box() as view:
        await view.write("/tmp/runner.py", RUNNER.encode())

        async def prepare(script, env=None, *, activate=True) -> list[str]:
            return ["python3", "/tmp/runner.py"]

        runtime = types.SimpleNamespace(exec=view.exec, run=view.run, prepare_uv_script=prepare)
        trace = types.SimpleNamespace(id="trace", calls=[])
        config = ACPConfig(env={}, command=[], prompt="x")
        session = ACPHarnessSession(None, None, trace, runtime, "", "", {}, None, config)
        await session._start()
        (sandbox,) = chutes_env.sandboxes.values()

        def commands() -> int:
            return len(
                [r for r in sandbox.records if r["op"] == "exec" and r["stage"] == "outcome"]
            )

        before = commands()
        for text, times in (("a", 3), ("b" * 1_000_000, 12)):
            response = await session._request("prompt", config={"text": text, "times": times})
            assert _turn_result(response).reply == text * times
        assert commands() - before <= 10
        assert await session._stop(graceful=True) == {"turns": 2}
        assert "got prompt" in session._stderr() and "got shutdown" in session._stderr()
        assert json.loads(view.info.model_dump_json())["chutes"]["final_check"] == "pending"
    assert view.info.chutes["final_check"] == "passed"
