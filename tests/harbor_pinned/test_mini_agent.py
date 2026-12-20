"""The hosted mini-swe-agent (``chutes_sandboxes_runner.mini_agent``) with mini-swe-agent 2.4.6's
own agent loop, against a scripted gate route (HTTP on 127.0.0.1) and a local stand-in for the
agent sandbox (each exec runs ``bash -c`` in a scratch git repository standing for /testbed)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import subprocess
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from chutes_sandboxes_runner import mini_agent

pytestmark = pytest.mark.anyio
MODEL = "example/Example-Model-TEE"
PROBLEM = "Fix the greeting.\r\nThe function `hello` returns the wrong word.\r\n"
SUBMIT = "echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT && cat patch.txt"
EDIT = "sed -i \"s/'bye'/'hello'/\" hello.py"
PATCH = "git diff -- hello.py > patch.txt"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def _mswea(tmp_path, monkeypatch):
    monkeypatch.setenv("MSWEA_GLOBAL_CONFIG_DIR", str(tmp_path / "mswea"))
    monkeypatch.setenv("MSWEA_MODEL_RETRY_STOP_AFTER_ATTEMPT", "2")


def reply(*commands: str, content: str = "THOUGHT: next", prompt: int = 1000) -> dict:
    calls = [
        {
            "id": f"call_{i}",
            "type": "function",
            "function": {"name": "bash", "arguments": json.dumps({"command": c})},
        }
        for i, c in enumerate(commands)
    ]
    message = {"role": "assistant", "content": content, "tool_calls": calls or None}
    return {
        "id": "x",
        "object": "chat.completion",
        "created": 0,
        "model": MODEL,
        "choices": [
            {"index": 0, "message": message, "finish_reason": "tool_calls" if calls else "stop"}
        ],
        "usage": {"prompt_tokens": prompt, "completion_tokens": 50, "total_tokens": prompt + 50},
    }


class Gate:
    def __init__(self, script):
        self.script = script
        self.requests: list[dict] = []
        gate = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                gate.requests.append(body)
                status, data = gate.script(len(gate.requests), body)
                raw = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()


@dataclass
class Result:
    stdout: str
    stderr: str
    return_code: int


class LocalSandbox:
    """The agent sandbox's stand-in: exec is ``bash -c`` here; /testbed and /tmp/chutes map to
    scratch directories."""

    def __init__(self, root: Path):
        self.root = root
        self.testbed = root / "testbed"
        self.last_exec = None
        self.seq = 0
        self.submission_record = None

    def _map(self, text: str) -> str:
        text = re.sub(r"(?<![\w/.-])/testbed(?=$|[/\s'\"])", str(self.testbed), text)
        return re.sub(r"(?<![\w/.-])/tmp/chutes(?=$|[/\s'\"])", str(self.root / "chutes"), text)

    async def exec(self, command, cwd=None, env=None, timeout_sec=None, user=None):
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "-c",
            self._map(command),
            cwd=self._map(cwd or "/testbed"),
            env={**os.environ, **(env or {})},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout_sec)
        except BaseException:
            proc.kill()
            raise
        self.seq += 1
        self.last_exec = {
            "outcome_seq": self.seq,
            "stdout_sha256": hashlib.sha256(out).hexdigest(),
            "stdout_bytes_total": len(out),
        }
        return Result(out.decode("utf-8", "replace"), err.decode(), proc.returncode)

    async def upload_file(self, source, target):
        dest = Path(self._map(str(target)))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(Path(source).read_bytes())


def sandbox(root: Path) -> LocalSandbox:
    tb = root / "testbed"
    tb.mkdir(parents=True)
    (tb / "hello.py").write_text("def hello():\n    return 'bye'\n")
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t")
    env.update(GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-qm", "base"]):
        subprocess.run(cmd, cwd=tb, check=True, env=env)
    (root / "bashrc").write_text("export SANDBOX_BASHRC_SEEN=yes\n")
    return LocalSandbox(root)


async def run(tmp_path, script, *, timeout=None, cancel_after=None, context_tokens=None):
    box = sandbox(tmp_path / "box")
    gate = Gate(script)
    agent = mini_agent.MiniSweAgent(
        tmp_path / "logs",
        **mini_agent.agent_kwargs(
            gate.url, MODEL, 32768, context_tokens=context_tokens, call_deadline=None
        ),
        problem_statement=PROBLEM,
    )
    env_cfg = agent.config["environment"]
    env_cfg["env"]["BASH_ENV"] = str(box.root / "bashrc")
    if timeout:
        env_cfg["timeout"] = timeout
    raised = None
    try:
        task = asyncio.ensure_future(agent.run(PROBLEM, box, None))
        if cancel_after:
            await asyncio.sleep(cancel_after)
            task.cancel()
        await task
    except BaseException as exc:  # noqa: BLE001
        raised = exc
    await asyncio.sleep(0.3)
    gate.close()
    return box, gate, agent, raised


def test_the_config_is_the_pinned_swebench_yaml() -> None:
    config, digest = mini_agent.load_swebench_config()
    assert digest == mini_agent.SWEBENCH_CONFIG_SHA256
    assert config["agent"]["step_limit"] == 250
    assert config["environment"]["timeout"] == 60
    assert config["environment"]["interpreter"] == ["bash", "-c"]


def test_agent_kwargs_wait_above_the_call_deadline() -> None:
    kwargs = mini_agent.agent_kwargs(
        "http://g", MODEL, 32768, context_tokens=None, call_deadline=1800
    )
    assert kwargs["call_timeout"] == 1860.0 and kwargs["context_tokens"] is None
    with pytest.raises(ValueError):
        mini_agent.agent_kwargs(None, MODEL, 1, context_tokens=None, call_deadline=None)


async def test_a_submission_is_put_and_printed(tmp_path) -> None:
    steps = {
        1: reply("echo $SANDBOX_BASHRC_SEEN; pwd"),
        2: reply(EDIT),
        3: reply(PATCH),
        4: reply(SUBMIT),
    }
    box, gate, agent, raised = await run(tmp_path, lambda n, b: (200, steps[n]))
    assert raised is None and agent.log["exit_status"] == "Submitted"
    patch = (box.testbed / "patch.txt").read_bytes()
    assert box.submission_record["sha256"] == hashlib.sha256(patch).hexdigest() and patch
    first = gate.requests[0]
    assert PROBLEM in [m for m in first["messages"] if m["role"] == "user"][0]["content"]
    assert sorted(first) == ["messages", "model", "parallel_tool_calls", "tools"]
    assert first["model"] == MODEL
    observation = gate.requests[1]["messages"][-1]["content"]
    assert "yes" in observation and str(box.testbed.resolve()) in observation
    assert (agent.logs_dir / "mini-swe-agent.trajectory.json").is_file()


async def test_the_step_limit_ends_without_a_submission(tmp_path) -> None:
    box, gate, agent, _ = await run(tmp_path, lambda n, b: (200, reply("true")))
    assert agent.log["exit_status"] == "LimitsExceeded" and len(gate.requests) == 250
    assert box.submission_record["bytes"] == 0


async def test_a_command_past_its_timeout_returns_minus_one(tmp_path) -> None:
    steps = {
        1: reply("echo start; sleep 6; echo never"),
        2: reply(EDIT),
        3: reply(PATCH),
        4: reply(SUBMIT),
    }
    _, gate, agent, _ = await run(tmp_path, lambda n, b: (200, steps[n]), timeout=2)
    observation = gate.requests[1]["messages"][-1]["content"]
    assert "<returncode>-1</returncode>" in observation
    assert (
        "timed out after 2 seconds" in observation and "<output>\nstart\n</output>" in observation
    )
    assert agent.log["exit_status"] == "Submitted" and agent.log["command_timeouts"] == 1


async def test_a_prompt_that_fills_the_window_ends_the_agent(tmp_path) -> None:
    script = lambda n, b: (200, reply("true", prompt=1000 if n < 3 else 131_072))  # noqa: E731
    box, gate, agent, _ = await run(tmp_path, script, context_tokens=131_072)
    assert agent.log["exit_status"] == "ContextWindowExceededError" and len(gate.requests) == 3
    assert box.submission_record["bytes"] == 0


def _long(prompt: int, completion: int) -> dict:
    body = reply("true", prompt=prompt)
    body["usage"].update(completion_tokens=completion, total_tokens=prompt + completion)
    return body


async def test_a_completion_past_the_window_is_sent_again_clamped(tmp_path) -> None:
    steps = {
        1: _long(130_000, 1_500),  # past the window: discarded
        2: _long(130_000, 900),  # the clamped re-send
        3: reply(EDIT),
        4: reply(PATCH),
        5: reply(SUBMIT),
    }
    _, gate, agent, _ = await run(tmp_path, lambda n, b: (200, steps[n]), context_tokens=131_072)
    assert agent.log["exit_status"] == "Submitted" and agent.log["clamped_resends"] == 1
    assert "max_tokens" not in gate.requests[0] and gate.requests[1]["max_tokens"] == 1_072
    assert gate.requests[1]["messages"] == gate.requests[0]["messages"]
    assert "max_tokens" not in gate.requests[2]


async def test_a_completion_within_the_window_is_kept(tmp_path) -> None:
    steps = {1: _long(98_400, 32_000), 2: reply(EDIT), 3: reply(PATCH), 4: reply(SUBMIT)}
    _, gate, agent, _ = await run(tmp_path, lambda n, b: (200, steps[n]), context_tokens=131_072)
    assert agent.log["exit_status"] == "Submitted" and agent.log["clamped_resends"] == 0
    assert len(gate.requests) == 4


async def test_no_window_rule_without_card_mode(tmp_path) -> None:
    steps = {1: reply("true", prompt=200_000), 2: reply(EDIT), 3: reply(PATCH), 4: reply(SUBMIT)}
    _, _, agent, _ = await run(tmp_path, lambda n, b: (200, steps[n]))
    assert agent.log["exit_status"] == "Submitted"


async def test_repeated_format_errors_end_the_agent(tmp_path) -> None:
    box, gate, agent, _ = await run(tmp_path, lambda n, b: (200, reply(content="no tool")))
    assert agent.log["exit_status"] == "RepeatedFormatError" and len(gate.requests) == 3
    assert box.submission_record["bytes"] == 0


async def test_a_gate_refusal_is_a_model_fault(tmp_path) -> None:
    script = lambda n, b: (401, {"error": {"code": "model_provider_error"}})  # noqa: E731
    box, gate, _, raised = await run(tmp_path, script)
    assert isinstance(raised, mini_agent.ModelCallFailed) and len(gate.requests) == 1
    assert box.submission_record is None


async def test_parallel_tool_calls_run_in_order(tmp_path) -> None:
    steps = {
        1: reply("echo one > a.txt", "cat a.txt; echo two"),
        2: reply(EDIT),
        3: reply(PATCH),
        4: reply(SUBMIT),
    }
    _, gate, _, _ = await run(tmp_path, lambda n, b: (200, steps[n]))
    tools = [m for m in gate.requests[1]["messages"] if m["role"] == "tool"]
    assert len(tools) == 2 and "one" in tools[1]["content"] and "two" in tools[1]["content"]


async def test_a_long_output_is_elided_by_the_config(tmp_path) -> None:
    steps = {
        1: reply("python3 -c \"print('x'*30000)\""),
        2: reply(EDIT),
        3: reply(PATCH),
        4: reply(SUBMIT),
    }
    _, gate, _, _ = await run(tmp_path, lambda n, b: (200, steps[n]))
    observation = gate.requests[1]["messages"][-1]["content"]
    assert "characters elided" in observation and len(observation) < 12_000


async def test_a_cancel_stops_the_agent(tmp_path) -> None:
    box, gate, _, raised = await run(
        tmp_path, lambda n, b: (200, reply("sleep 3")), cancel_after=1.5
    )
    calls = len(gate.requests)
    await asyncio.sleep(4)
    assert isinstance(raised, asyncio.CancelledError) and len(gate.requests) == calls
    assert box.submission_record == {"empty": True}


async def test_more_trials_than_the_default_executor_all_start_at_once(tmp_path) -> None:
    """Each trial's agent loop has a thread of its own: with the loop's default executor held to
    2 threads, 12 trials whose first command takes 2 s still all reach the gate at once."""
    import concurrent.futures
    import time

    loop = asyncio.get_running_loop()
    loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(max_workers=2))
    steps = {1: reply("sleep 2"), 2: reply(EDIT), 3: reply(PATCH), 4: reply(SUBMIT)}
    firsts: list[float] = []
    began = time.monotonic()

    def script(n, body):
        if n == 1:
            firsts.append(time.monotonic() - began)
        return 200, steps[n]

    results = await asyncio.gather(*(run(tmp_path / f"t{i}", script) for i in range(12)))
    # all twelve first calls together (with 2 shared threads they would come 2 s apart in pairs)
    assert len(firsts) == 12 and max(firsts) - min(firsts) < 1.0, firsts
    assert [agent.log["exit_status"] for _, _, agent, _ in results] == ["Submitted"] * 12


async def test_the_dollar_limit_is_off(tmp_path) -> None:
    steps = {1: reply(EDIT), 2: reply(PATCH), 3: reply(SUBMIT)}
    _, _, agent, _ = await run(tmp_path, lambda n, b: (200, steps[n]))
    traj = json.loads((agent.logs_dir / "mini-swe-agent.trajectory.json").read_text())
    assert traj["info"]["config"]["agent"]["cost_limit"] == 0
    assert traj["info"]["config"]["agent"]["step_limit"] == 250


def test_the_exit_goes_into_the_trial_result() -> None:
    from chutes_sandboxes_runner.harbor_run import mini_exit_detail

    assert mini_exit_detail("Submitted") is None and mini_exit_detail(None) is None
    found = mini_exit_detail("LimitsExceeded")
    assert (found["source"], found["code"]) == ("runner", "agent_error")
    assert found["message"] == "mini-swe-agent exit LimitsExceeded: no submission"


async def test_the_exit_status_is_left_on_the_environment(tmp_path) -> None:
    box, _, _, _ = await run(tmp_path, lambda n, b: (200, reply(content="no tool")))
    assert box.agent_exit_status == "RepeatedFormatError"
