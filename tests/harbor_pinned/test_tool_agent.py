"""The function-calling agent ``automationbench-api``
(``chutes_sandboxes_runner.tool_agent``).

The agent gives the model the set's three API-mode tools as function tools with the set's system
prompt, runs each tool call as one recorded ``ab call`` exec in the task's sandbox, stops at the
first response without tool calls or at the 50th response, and ends the trial without a reward on
an executor fault. Its model calls go through the run's gate route. Tests use a fake gate (an
``httpx.MockTransport``), the real gate on a fake provider, a fixture world of their own behind a
fake ``ab`` (never AutomationBench's content), and the fake sandbox API for whole hosted trials.
Function-based tests."""

from __future__ import annotations

import base64
import hashlib
import json
import shlex
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import budgets, harbor_run, td_main, tool_agent
from chutes_sandboxes_runner.harbor_run import HarborTrialSpec, run_harbor_trial
from chutes_sandboxes_runner.results import PATCH_TRANSFER_LABEL, SHARED_LABEL
from harbor.agents.factory import AgentFactory
from harbor.environments.base import ExecResult
from harbor.models.agent.context import AgentContext
from harbor.models.trial.config import AgentConfig

from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.credentials import HOLDER
from tests.fakes.executor import ExecOutcome
from tests.fakes.fake_api import RUNNER_TOKEN
from tests.fakes.harbor_tasks import make_task
from tests.fakes.runner_td import KEY, gate_run

pytestmark = pytest.mark.anyio
MODEL = "m/x"
SET_ID = "fixture-api-set"
SYSTEM_PROMPT = "You are a fixture assistant. Use the tools to change the world."
SHARED = {
    "set_id": SET_ID,
    "harness": "harbor",
    "harness_version": "0.25.0",
    "grading": {"mode": "shared", "label": SHARED_LABEL},
}
PATCH_SET = {**SHARED, "grading": {"mode": "patch_transfer", "label": PATCH_TRANSFER_LABEL}}
IMAGES = {"agent": ("build_ref", "a" * 64), "grader": ("build_ref", "b" * 64)}


def _tool(name: str, params: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": f"fixture {name}",
            "parameters": {
                "type": "object",
                "properties": params,
                "required": sorted(params),
                "additionalProperties": False,
            },
            "strict": True,
        },
    }


TOOLS = [
    _tool("api_search", {"query": {"type": "string"}, "top_k": {"type": "integer"}}),
    _tool(
        "api_fetch",
        {
            "method": {"type": "string"},
            "url": {"type": "string"},
            "params": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "body": {"anyOf": [{"type": "string"}, {"type": "null"}]},
        },
    ),
    _tool("base64_encode", {"text": {"type": "string"}}),
]


def agent_dir(root: Path) -> Path:
    """The set's baked agent files (a fixture): ``<tasks root>/<set>/AGENT_DIR``."""
    path = root / SET_ID / tool_agent.AGENT_DIR
    path.mkdir(parents=True, exist_ok=True)
    (path / tool_agent.SYSTEM_PROMPT_FILE).write_text(SYSTEM_PROMPT, encoding="utf-8")
    (path / tool_agent.TOOLS_FILE).write_text(
        json.dumps({"schema": "fixture", tool_agent.TOOLS_KEY: TOOLS}), encoding="utf-8"
    )
    return path


PROMPT_SHA = hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest()
METADATA = (
    f'[metadata]\nsystem_prompt_sha256 = "{PROMPT_SHA}"\ntoolset = "api"\nmax_responses = 50\n'
)


def task_config(**metadata: Any) -> dict[str, Any]:
    return {"metadata": {"system_prompt_sha256": PROMPT_SHA, **metadata}, "verifier": {}}


# ---------------------------------------------------------------------- the fixture world


class World:
    """A fixture world behind a fake ``ab``: ``api_search`` lists fixed endpoints, ``api_fetch``
    reads or appends records, ``base64_encode`` encodes; errors are tool messages (exit 0), the
    tool ``__fault__`` is an executor fault (exit 2)."""

    def __init__(self) -> None:
        self.records: list[str] = []
        self.calls: list[tuple[str, str]] = []

    def run(self, command: str) -> tuple[int, bytes]:
        argv = shlex.split(command)
        assert argv[:3] == ["ab", "call", "--b64"] and len(argv) == 5, argv
        name, arguments = argv[3], base64.b64decode(argv[4], validate=True).decode("utf-8")
        self.calls.append((name, arguments))
        if name == "__fault__":
            return 2, b""
        try:
            args = json.loads(arguments)
        except ValueError as exc:
            return 0, str(exc).encode()
        if name == "api_search":
            return 0, json.dumps([{"url": "https://world.test/records"}]).encode()
        if name == "api_fetch":
            if args.get("method") == "POST":
                self.records.append(args.get("body") or "")
                return 0, b'{"ok": true}'
            return 0, json.dumps(self.records).encode()
        if name == "base64_encode":
            return 0, base64.urlsafe_b64encode(args["text"].encode()).decode().encode()
        return 0, repr(name).encode()


class FakeEnvironment:
    """The agent's environment as the agent uses it: ``exec`` answered by the world, with the
    exec's stated output (``last_exec``) as ``ChutesEnvironment`` keeps it."""

    def __init__(self, world: World, *, cut: bool = False, lie: bool = False) -> None:
        self.world = world
        self.commands: list[str] = []
        self.last_exec: dict[str, Any] | None = None
        self.cut, self.lie = cut, lie

    async def exec(self, command, cwd=None, env=None, timeout_sec=None, user=None):
        self.commands.append(command)
        assert timeout_sec == tool_agent.EXEC_TIMEOUT_SEC and user is None
        code, out = self.world.run(command)
        stated = out + b"x" if self.lie else out
        self.last_exec = {
            "stdout_sha256": hashlib.sha256(stated).hexdigest(),
            "stdout_bytes_total": len(stated),
            "stdout_truncated": self.cut,
            "output_limit_exceeded": False,
            "exit_code": code,
            "outcome_seq": len(self.commands),
        }
        return ExecResult(stdout=out.decode("utf-8"), stderr="", return_code=code)


def reply(content: str | None = None, calls: list[tuple[str, str]] = (), **extra: Any) -> dict:
    message: dict[str, Any] = {"role": "assistant", "content": content, **extra}
    if calls:
        message["tool_calls"] = [
            {"id": f"call_{i}", "type": "function", "function": {"name": n, "arguments": a}}
            for i, (n, a) in enumerate(calls)
        ]
    return {
        "choices": [
            {"index": 0, "finish_reason": "tool_calls" if calls else "stop", "message": message}
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 3, "total_tokens": 13},
    }


class FakeGate:
    """The trial's gate route: answers each POST in turn (a dict: 200; an int: that status with
    the gate's error envelope) and keeps every request body."""

    def __init__(self, answers: list[Any]) -> None:
        self.answers = list(answers)
        self.bodies: list[dict[str, Any]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/t/trial/v1/chat/completions"
        self.bodies.append(json.loads(request.content))
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, int):
            return httpx.Response(
                answer, json={"error": {"message": "x", "code": "model_provider_error"}}
            )
        return httpx.Response(200, json=answer)


def make_agent(tmp_path: Path, gate: FakeGate) -> tool_agent.AutomationBenchApi:
    kwargs = tool_agent.agent_kwargs("http://127.0.0.1:9/t/trial/v1", MODEL, agent_dir(tmp_path))
    kwargs = tool_agent.trial_kwargs(task_config(), kwargs)
    return tool_agent.AutomationBenchApi(
        logs_dir=tmp_path / "logs", transport=httpx.MockTransport(gate.handler), **kwargs
    )


# ---------------------------------------------------------------------------- the parts


def test_one_tool_call_is_one_ab_command_with_the_arguments_exactly() -> None:
    arguments = '{"query":  "inbox messages",\n "top_k": 5, "x": "é\\u00e9"}'
    command = tool_agent.ab_command("api_search", arguments)
    argv = shlex.split(command)
    assert argv[:4] == ["ab", "call", "--b64", "api_search"]
    assert base64.b64decode(argv[4]).decode("utf-8") == arguments  # never re-serialized
    hostile = "x'; touch /pwned; echo '"
    argv = shlex.split(tool_agent.ab_command(hostile, "{}"))
    assert argv[3] == hostile and len(argv) == 5  # the name is one quoted word


def test_the_sets_files_are_read_and_checked_against_the_task(tmp_path) -> None:
    files = tool_agent.load_agent_files(agent_dir(tmp_path))
    assert files.system_prompt == SYSTEM_PROMPT and files.system_prompt_sha256 == PROMPT_SHA
    assert files.tools == TOOLS
    tool_agent.check_task(task_config(), files)
    with pytest.raises(tool_agent.ToolAgentRefused, match="system_prompt_sha256"):
        tool_agent.check_task({"metadata": {"system_prompt_sha256": "0" * 64}}, files)
    with pytest.raises(tool_agent.ToolAgentRefused, match="system_prompt_sha256"):
        tool_agent.check_task({}, files)  # a task that names none is refused too
    with pytest.raises(tool_agent.ToolAgentRefused, match="toolset"):
        tool_agent.check_task(task_config(toolset="zapier"), files)
    with pytest.raises(tool_agent.ToolAgentRefused, match="max_responses"):
        tool_agent.check_task(task_config(max_responses=20), files)
    separate = {**task_config(), "verifier": {"environment_mode": "separate"}}
    with pytest.raises(tool_agent.ToolAgentRefused, match="its own sandbox"):
        tool_agent.check_task(separate, files)
    with pytest.raises(tool_agent.ToolAgentRefused, match="not in the image"):
        tool_agent.load_agent_files(tmp_path / "missing")
    bad = agent_dir(tmp_path / "bad")
    (bad / tool_agent.TOOLS_FILE).write_text(
        json.dumps({tool_agent.TOOLS_KEY: TOOLS[:2] + [_tool("run_shell", {})]})
    )
    with pytest.raises(tool_agent.ToolAgentRefused, match="three API-mode function tools"):
        tool_agent.load_agent_files(bad)


@pytest.mark.parametrize("field", ["reasoning_content", "reasoning"])
def test_the_assistant_turn_sent_back_keeps_the_calls_and_the_reasoning_field(field) -> None:
    message = reply("thinking aloud", [("api_search", '{"query":"a","top_k":5}')], **{field: "r"})
    turn = tool_agent.assistant_message(message["choices"][0]["message"])
    assert turn == {
        "role": "assistant",
        "content": "thinking aloud",
        "tool_calls": [
            {
                "id": "call_0",
                "type": "function",
                "function": {"name": "api_search", "arguments": '{"query":"a","top_k":5}'},
            }
        ],
        field: "r",
    }


def test_an_output_that_did_not_arrive_whole_is_named() -> None:
    out = '{"ok": true}'
    sha = hashlib.sha256(out.encode()).hexdigest()
    whole = {"stdout_sha256": sha, "stdout_bytes_total": len(out)}
    assert tool_agent.output_problem(out, whole) is None
    assert tool_agent.output_problem(out, None) == "the exec's output was not stated"
    assert tool_agent.output_problem(out, {**whole, "stdout_truncated": True}) == (
        "the exec's output was cut"
    )
    assert tool_agent.output_problem(out, {**whole, "output_limit_exceeded": True}) == (
        "the exec's output was cut"
    )
    assert tool_agent.output_problem(out[:-1], whole) == "the exec's output did not arrive whole"


# --------------------------------------------------------------------------- the loop


async def test_the_loop_sends_upstreams_messages_and_runs_each_call_as_one_exec(tmp_path) -> None:
    """Two parallel tool calls in the first response run in order, one exec each; their outputs
    go back as tool messages exactly; the second response has no tool calls and ends the loop."""
    calls = [
        (
            "api_fetch",
            '{"method":"POST","url":"https://world.test/records","params":null,"body":"42"}',
        ),
        (
            "api_fetch",
            '{"method":"GET","url":"https://world.test/records","params":null,"body":null}',
        ),
    ]
    gate = FakeGate([reply(None, calls, reasoning="plan"), reply("All done.")])
    agent = make_agent(tmp_path, gate)
    world = World()
    env = FakeEnvironment(world)
    context = AgentContext()
    await agent.run("Record 42 in the world.", env, context)
    first, second = gate.bodies
    assert first == {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Record 42 in the world."},
        ],
        "tools": TOOLS,
    }
    assert "tool_choice" not in first and "parallel_tool_calls" not in first
    assert second["messages"][2] == {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {"id": f"call_{i}", "type": "function", "function": {"name": n, "arguments": a}}
            for i, (n, a) in enumerate(calls)
        ],
        "reasoning": "plan",
    }
    assert second["messages"][3:] == [
        {"role": "tool", "tool_call_id": "call_0", "content": '{"ok": true}'},
        {"role": "tool", "tool_call_id": "call_1", "content": '["42"]'},
    ]
    assert env.commands == [tool_agent.ab_command(n, a) for n, a in calls]
    assert world.calls == calls and world.records == ["42"]
    log = json.loads((tmp_path / "logs" / tool_agent.LOG_NAME).read_text())
    assert (log["stop_reason"], log["responses"]) == ("no_tool_calls", 2)
    assert [s["reasoning"] for s in log["steps"]] == [True, False]  # gate.reasoning_of
    assert log["system_prompt_sha256"] == PROMPT_SHA
    assert [(c["step"], c["index"], c["name"], c["exit_code"]) for c in log["tool_calls"]] == [
        (1, 0, "api_fetch", 0),
        (1, 1, "api_fetch", 0),
    ]
    assert log["tool_calls"][1]["stdout_sha256"] == hashlib.sha256(b'["42"]').hexdigest()
    assert context.metadata["stop_reason"] == "no_tool_calls" and context.n_input_tokens == 20


async def test_the_50th_responses_tool_calls_are_not_run(tmp_path) -> None:
    gate = FakeGate([reply(None, [("api_search", '{"query":"x","top_k":1}')])])
    agent = make_agent(tmp_path, gate)
    env = FakeEnvironment(World())
    await agent.run("search forever", env, AgentContext())
    assert len(gate.bodies) == tool_agent.MAX_RESPONSES == 50
    assert len(env.commands) == 49
    assert agent.log["stop_reason"] == "max_responses" and agent.log["responses"] == 50
    # No history is cut: the last request holds every turn (system, user, 49 x (call, result)).
    assert len(gate.bodies[-1]["messages"]) == 2 + 49 * 2


@pytest.mark.parametrize(
    "case, match",
    [
        ("exit-2", "ab exited 2 \\(an executor fault\\)"),
        ("cut", "the exec's output was cut"),
        ("lie", "did not arrive whole"),
    ],
)
async def test_an_executor_fault_ends_the_trial_without_showing_the_model(
    tmp_path, case, match
) -> None:
    name = "__fault__" if case == "exit-2" else "api_search"
    gate = FakeGate([reply(None, [(name, "{}")]), reply("never asked")])
    agent = make_agent(tmp_path, gate)
    env = FakeEnvironment(World(), cut=case == "cut", lie=case == "lie")
    with pytest.raises(tool_agent.ToolExecutorFault, match=match):
        await agent.run("go", env, AgentContext())
    assert len(gate.bodies) == 1  # nothing more reached the model
    assert agent.log["stop_reason"] == "executor_fault"
    assert json.loads((tmp_path / "logs" / tool_agent.LOG_NAME).read_text())["stop_reason"] == (
        "executor_fault"
    )


async def test_a_tool_error_is_a_tool_message_not_a_fault(tmp_path) -> None:
    gate = FakeGate([reply(None, [("api_search", "{not json")]), reply("ok")])
    agent = make_agent(tmp_path, gate)
    await agent.run("go", FakeEnvironment(World()), AgentContext())
    tool_message = gate.bodies[1]["messages"][-1]
    assert tool_message["content"].startswith("Expecting property name enclosed in double quotes")


async def test_a_gate_refusal_ends_the_loop_as_a_model_error(tmp_path) -> None:
    gate = FakeGate([502])
    agent = make_agent(tmp_path, gate)
    env = FakeEnvironment(World())
    with pytest.raises(tool_agent.ModelCallFailed, match="502"):
        await agent.run("go", env, AgentContext())
    assert agent.log["stop_reason"] == "model_error" and env.commands == []


# ------------------------------------------------------------------- through the gate


async def test_through_the_runs_gate_the_records_carry_the_tools(tmp_path) -> None:
    """The real gate on a fake provider: each response is one recorded model call whose stored
    request carries the tools unchanged; the reply's reasoning reaches the agent."""
    answers = [
        reply(None, [("api_search", '{"query":"q","top_k":2}')], reasoning_content="r"),
        reply("done"),
    ]
    sent: list[dict] = []

    def provider(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=answers[len(sent) - 1])

    run = await gate_run(provider, model=MODEL)
    url = await run.gate.serve()
    kwargs = tool_agent.trial_kwargs(
        task_config(), tool_agent.agent_kwargs(url, MODEL, agent_dir(tmp_path))
    )
    agent = tool_agent.AutomationBenchApi(logs_dir=tmp_path / "logs", **kwargs)
    await agent.run("go", FakeEnvironment(World()), AgentContext())
    await run.gate.aclose()
    assert agent.log["stop_reason"] == "no_tool_calls"
    assert [o["status"] for o in run.outcomes()] == ["completed", "completed"]
    requests = [json.loads(d) for (k, _), d in run.store.bodies.items() if k == "model_request"]
    assert len(requests) == 2 and all(r["tools"] == TOOLS for r in requests)
    assert sent[1]["messages"][2]["reasoning_content"] == "r"  # sent back as the provider named it
    assert sent[1]["messages"][3]["role"] == "tool"


def test_harbor_takes_the_agent_by_import_path() -> None:
    assert harbor_run.FUNCTION_AGENTS == {tool_agent.AGENT: tool_agent.IMPORT_PATH}
    assert tool_agent.AGENT in harbor_run.ALLOWED_AGENTS
    config = AgentConfig(name=None, import_path=tool_agent.IMPORT_PATH)
    assert AgentFactory.get_agent_class_from_config(config) is tool_agent.AutomationBenchApi
    assert harbor_run.installed_import_path(tool_agent.AGENT) is None  # not an installed CLI


def test_the_agent_is_timed_as_the_harbor_model_agent() -> None:
    timeouts = {"build": 600, "setup": 360, "agent": 3600, "verifier": 300}
    mine = budgets.task_budget(
        timeouts, 2, agent=tool_agent.AGENT, harness="harbor", grading_mode="shared"
    )
    terminus = budgets.task_budget(
        timeouts, 2, agent="terminus-2", harness="harbor", grading_mode="shared"
    )
    assert mine == terminus
    assert td_main.budget_agent("harbor", tool_agent.AGENT) == "terminus-2"


# ------------------------------------------------------------------- hosted trials


@pytest.fixture
def runner_env(chutes_env, monkeypatch):
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    HOLDER.set_token(RUNNER_TOKEN)
    HOLDER.register_secret(KEY)
    yield chutes_env
    HOLDER.clear()


def _spec(task: Path, tmp_path: Path, set_doc: dict, url: str | None) -> HarborTrialSpec:
    return HarborTrialSpec(
        run_id="run-1",
        trial_id="trial-0001",
        task_id=task.name,
        set_doc=set_doc,
        task_dir=task,
        run_allow=[],
        attempt=1,
        api_url="https://sandbox.test",
        ca_bundle=None,
        trials_dir=tmp_path / "trials",
        images=dict(IMAGES),
        agent_name=tool_agent.AGENT,
        agent_kwargs=tool_agent.agent_kwargs(
            url or "http://127.0.0.1:9/v1",
            MODEL,
            tmp_path / "tasks" / SET_ID / tool_agent.AGENT_DIR,
        ),
    )


async def test_a_hosted_trial_runs_each_tool_call_as_one_recorded_exec(
    runner_env, tmp_path
) -> None:
    """A whole hosted trial on the fake sandbox API: the model asks for one ``api_fetch`` that
    records 42 (the fixture world writes the task's answer file), then stops; the tool call is one
    exec of the agent sandbox's chain in the agent phase, the verifier grades the world in the
    same sandbox, and the trial completes with its reward."""
    tasks = tmp_path / "tasks"
    task = make_task(tasks / SET_ID, name="record-42", extra=METADATA)
    agent_dir(tasks)
    seen: list[list[str]] = []

    async def hook(sbx, argv, cwd, env, timeout):
        if len(argv) == 3 and argv[2].startswith("ab call"):
            seen.append(list(argv))
            name, arguments = shlex.split(argv[2])[3:]
            body = json.loads(base64.b64decode(arguments))["body"]
            (sbx.root / "app").mkdir(parents=True, exist_ok=True)
            (sbx.root / "app/answer.txt").write_text(body)
            return ExecOutcome(0, None, False, b'{"ok": true}', b"", 900)
        return None

    runner_env.exec_hook = hook
    fetch = '{"method":"POST","url":"https://world.test/answer","params":null,"body":"42"}'
    answers = [reply(None, [("api_fetch", fetch)]), reply("done")]

    def provider(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=answers.pop(0))

    run = await gate_run(provider, model=MODEL, trial=None)
    url = await run.gate.serve()
    client = SandboxClient("https://sandbox.test", holder=HOLDER, transport=runner_env.transport())
    out = await run_harbor_trial(
        _spec(task, tmp_path, SHARED, url),
        client=client,
        gate=run.gate,
        allowed_agents=frozenset({tool_agent.AGENT}),
    )
    await run.gate.aclose()
    await client.aclose()
    result = out.result
    assert result["class"] == "completed", result["detail"]
    assert result["reward_micros"] == 1_000_000
    assert len(seen) == 1 and seen[0][:2] == ["bash", "-c"]
    assert seen[0][2] == tool_agent.ab_command("api_fetch", fetch)
    (sbx,) = runner_env.sandboxes.values()
    agent_execs = [
        r
        for r in sbx.records
        if r["op"] == "exec" and r["stage"] == "outcome" and r["egress_phase"] == "agent"
    ]
    assert len(agent_execs) >= 1
    chats = [a for a in run.accepts() if a["purpose"] == "chat"]
    assert len(chats) == 2 and {a["trial_id"] for a in chats} == {"trial-0001"}
    requests = [json.loads(d) for (k, _), d in run.store.bodies.items() if k == "model_request"]
    assert len(requests) == 2 and all(r["tools"] == TOOLS for r in requests)
    log = json.loads(next((tmp_path / "trials").rglob(tool_agent.LOG_NAME)).read_text())
    assert (log["stop_reason"], len(log["tool_calls"])) == ("no_tool_calls", 1)


@pytest.mark.parametrize(
    "case",
    ["system-prompt", "no-files", "patch-transfer"],
)
async def test_a_trial_the_agent_cannot_run_is_refused_before_any_create(
    runner_env, tmp_path, case
) -> None:
    tasks = tmp_path / "tasks"
    extra = METADATA.replace(PROMPT_SHA, "0" * 64) if case == "system-prompt" else METADATA
    task = make_task(tasks / SET_ID, name="record-42", extra=extra)
    if case != "no-files":
        agent_dir(tasks)
    client = SandboxClient("https://sandbox.test", holder=HOLDER, transport=runner_env.transport())
    out = await run_harbor_trial(
        _spec(task, tmp_path, PATCH_SET if case == "patch-transfer" else SHARED, None),
        client=client,
        gate=None,
        allowed_agents=frozenset({tool_agent.AGENT}),
    )
    await client.aclose()
    assert runner_env.sandboxes == {}
    message = out.result["detail"][0]["message"]
    expected = {
        "system-prompt": "task_unsupported: the task's system_prompt_sha256 is not the agent's",
        "no-files": "task_unsupported: the set's agent files are not in the image",
        "patch-transfer": "task_unsupported: refused",
    }[case]
    assert message.startswith(expected), message


async def test_the_runner_gives_the_trial_its_gate_route_and_the_sets_files(
    tmp_path, monkeypatch
) -> None:
    """``child.default_runner`` for a run of ``automationbench-api``: the agent's kwargs name the
    trial's gate route, the run's model and the set's baked files; Harbor gets no model name;
    the allowed agent is the spec's."""
    import types

    from chutes_sandboxes_runner import child

    seen: dict[str, Any] = {}

    async def fake_run(spec, *, client, gate, allowed_agents):
        seen.update(spec=spec, allowed=allowed_agents)
        return types.SimpleNamespace(result={"class": "completed"})

    monkeypatch.setattr(harbor_run, "run_harbor_trial", fake_run)
    ctx = child.TrialContext(
        run_id="run-1",
        trial_id="trial-1",
        task_id="task-a",
        attempt=1,
        set_doc=SHARED,
        spec={
            "agent": tool_agent.AGENT,
            "model": {"model": MODEL, "max_output_tokens": 4096},
            "egress": {"allow": [], "plans": {"agent": None, "grader": None}},
        },
        client=None,  # type: ignore[arg-type]
        gate=types.SimpleNamespace(context_window=131072, url="http://127.0.0.1:7/t/abc/v1"),
        config={},
    )
    runner = child.default_runner(
        {
            "tasks_root": str(tmp_path),
            "api_url": "https://sandbox.test",
            "trials_dir": str(tmp_path),
        }
    )
    assert await runner(ctx) == {"class": "completed"}
    spec = seen["spec"]
    assert seen["allowed"] == frozenset({tool_agent.AGENT})
    assert spec.agent_kwargs == {
        "api_base": "http://127.0.0.1:7/t/abc/v1",
        "model": MODEL,
        "agent_dir": str(tmp_path / SET_ID / tool_agent.AGENT_DIR),
    }
    assert spec.model_name is None and spec.egress_plan is None


def test_the_runner_tasks_tool_bakes_the_files_where_the_agent_reads_them() -> None:
    """tools/runner_tasks.py (the image's tasks root) names the agent's directory and files."""
    import importlib.util

    from tests.conftest import REPO_ROOT

    spec = importlib.util.spec_from_file_location(
        "runner_tasks", REPO_ROOT / "tools/runner_tasks.py"
    )
    assert spec is not None and spec.loader is not None
    runner_tasks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner_tasks)
    assert runner_tasks.AGENT_DIR == tool_agent.AGENT_DIR
    assert runner_tasks.AGENT_FILES == tool_agent.AGENT_FILES
    assert runner_tasks.SYSTEM_PROMPT_FILE == tool_agent.SYSTEM_PROMPT_FILE


async def test_an_exec_the_environment_could_not_run_ends_with_its_own_error(tmp_path) -> None:
    """The environment's failure (here the sandbox gone) propagates as it is, so harbor_run
    classes the trial as any trial whose exec failed; the agent's log names it."""

    class SandboxGone(RuntimeError):
        pass

    class Gone(FakeEnvironment):
        async def exec(self, command, cwd=None, env=None, timeout_sec=None, user=None):
            self.commands.append(command)
            raise SandboxGone("the sandbox closed")

    gate = FakeGate([reply(None, [("api_search", "{}")]), reply("never asked")])
    agent = make_agent(tmp_path, gate)
    with pytest.raises(SandboxGone):
        await agent.run("go", Gone(World()), AgentContext())
    assert len(gate.bodies) == 1
    assert (agent.log["stop_reason"], agent.log["executor_fault"]) == (
        "executor_fault",
        "SandboxGone",
    )
    assert agent.log["tool_calls"][0]["error"] == "SandboxGone"


# --------------------------------------------------------------------- empty arguments


@pytest.mark.parametrize("missing", [False, True], ids=["empty", "absent"])
async def test_empty_or_absent_arguments_get_upstreams_json_error_and_the_loop_goes_on(
    tmp_path, missing
) -> None:
    """An empty (or absent) ``arguments`` is a word of its own in the exec (``''``), so ``ab``
    answers upstream's JSON error as the tool message (verifiers: ``str(error)``) and the loop
    goes on; it is not an executor fault."""
    first = reply(None, [("api_search", "")])
    if missing:
        del first["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    gate = FakeGate([first, reply("done")])
    agent = make_agent(tmp_path, gate)
    env = FakeEnvironment(World())
    await agent.run("go", env, AgentContext())
    assert env.commands == ["ab call --b64 api_search ''"]
    assert gate.bodies[1]["messages"][-1] == {
        "role": "tool",
        "tool_call_id": "call_0",
        "content": "Expecting value: line 1 column 1 (char 0)",
    }
    assert agent.log["stop_reason"] == "no_tool_calls" and agent.log["responses"] == 2


def test_bash_keeps_the_empty_arguments_word() -> None:
    """Through a real ``bash -c``: the command's last word is there even when empty (``ab`` gets
    its four words), as ``ab``'s parser needs."""
    import subprocess

    command = tool_agent.ab_command("api_search", "")
    shown = subprocess.run(
        ["bash", "-c", f'ab() {{ printf "%s|" "$#" "$@"; }}; {command}'],
        capture_output=True,
        text=True,
        check=True,
    )
    assert shown.stdout == "4|call|--b64|api_search||"


async def test_arguments_past_the_exec_bound_are_refused_back_to_the_model(tmp_path) -> None:
    """Arguments whose command no exec can carry (``MAX_COMMAND_BYTES``) are not run: the model
    gets a tool message saying so and the loop goes on; the log names the refusal."""
    big = '{"query": "' + "x" * 100_000 + '", "top_k": 5}'
    gate = FakeGate([reply(None, [("api_search", big)]), reply("done")])
    agent = make_agent(tmp_path, gate)
    env = FakeEnvironment(World())
    await agent.run("go", env, AgentContext())
    assert env.commands == []
    message = gate.bodies[1]["messages"][-1]["content"]
    assert message.startswith(f"Error: the tool call's arguments are {len(big)} bytes; at most ")
    assert agent.log["tool_calls"][0]["refused"] == "arguments_too_long"
    assert agent.log["stop_reason"] == "no_tool_calls"


def test_the_bound_is_the_largest_command_an_exec_carries() -> None:
    """The limit the message states is exact (one more byte is refused), and a command of
    ``MAX_COMMAND_BYTES`` goes through execve while one byte more does not (Linux MAX_ARG_STRLEN)."""
    import errno
    import re
    import subprocess

    message = tool_agent.arguments_too_long("api_search", "a" * 200_000)
    assert message is not None
    limit = int(re.search(r"at most (\d+) bytes", message).group(1))
    assert tool_agent.arguments_too_long("api_search", "a" * limit) is None
    assert tool_agent.arguments_too_long("api_search", "a" * (limit + 1)) is not None
    assert len(tool_agent.ab_command("api_search", "a" * limit)) <= tool_agent.MAX_COMMAND_BYTES
    fits = "#" * tool_agent.MAX_COMMAND_BYTES  # a bash comment of exactly the bound
    assert subprocess.run(["bash", "-c", fits], check=False).returncode == 0
    with pytest.raises(OSError) as raised:
        subprocess.run(["bash", "-c", fits + "#"], check=False)
    assert raised.value.errno == errno.E2BIG
