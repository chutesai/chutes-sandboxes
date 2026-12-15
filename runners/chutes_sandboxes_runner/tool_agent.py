"""The function-calling agent ``automationbench-api``: a Harbor agent that
gives the model AutomationBench's API-mode tools as function tools and runs each tool call in the
task's sandbox, as upstream's API mode does (AutomationBench 1.0.6, verifiers 0.2.1
``StatefulToolEnv``), with our harness, grading and evidence.

- **Messages:** the set's system prompt byte for byte, then the task's instruction (Harbor's
  ``instruction``, the task's ``instruction.md``) as the user message; nothing else is added.
- **Tools:** the set's ``tools.json`` ``openai_chat_completions`` array, sent unchanged with every
  request (no ``tool_choice``, no ``parallel_tool_calls``: the provider's defaults, as upstream).
- **Files:** the system prompt and the tools are not in the task (Harbor gives an agent only the
  instruction); the runner image bakes them from the set's directory of the chutes-sandboxes source
  (``catalog/bench/<set>/``) at ``<tasks root>/<set>/AGENT_DIR`` (``tools/runner_tasks.py``).
  ``trial_kwargs`` reads them before any create and refuses the trial (``ToolAgentRefused``) when
  the system prompt's sha256 is not the task's ``[metadata] system_prompt_sha256``, the tools are
  not the three API-mode functions, or the task's metadata names another toolset or response cap.
- **Loop:** one step is one model response. The loop stops at the first of: a response without
  tool calls; the ``MAX_RESPONSES``-th response (its tool calls are not run: verifiers checks the
  turn cap before it runs the previous response's calls); Harbor's agent timeout; a model call the
  gate does not complete (after its own resends). After a response with tool calls each call runs
  in the response's order, one at a time, and one tool message per call is appended
  (``tool_call_id`` the call's id, ``content`` the exec's stdout exactly). The assistant message
  sent back carries the response's ``content``, its tool calls (id, name and arguments as returned)
  and its reasoning under the field the provider used (``gate.REASONING_FIELDS``). No history is
  compressed or cut.
- **One tool call is one recorded exec:** ``ab call --b64 <name> <base64 of the arguments>`` in the
  task's sandbox through the trial's environment (so it is an ``exec`` of the sandbox's chain), the
  name shell-quoted and the arguments the model's text exactly, never re-serialized. Exit 0 is a
  tool message (upstream's error strings included; an empty ``arguments`` is a word of its own, so
  ``ab`` answers upstream's JSON error). A call whose command would pass the exec's argument bound
  (``MAX_COMMAND_BYTES``) is not run: its tool message says the arguments are too long and the
  loop goes on. Any other exit (``ab``'s 2 is an executor fault) or an output that did not arrive
  whole (its text is not the exec's stdout by digest and size) ends the trial as an
  infrastructure failure (``ToolExecutorFault``): no reward, and nothing is shown to the model.
  An exec the environment could not run (the sandbox lost, the exec refused or timed out) ends it
  with the environment's own error, as any trial's exec does.
- **Model calls go through the run's gate** like Terminus-2's: the trial's loopback route
  (``api_base``, the gate's URL), so each is a recorded ``model_call`` whose stored request carries
  the tools, encrypted end to end for a Chutes TEE model. The gate's refusal ends the trial
  (``ModelCallFailed``), as a model error ends Terminus-2's.
- **Records:** the stop reason, the response count, each step (finish reason, tool-call count,
  whether it carried reasoning) and each tool call (step, index, id, name, arguments, exit status,
  stdout digest and size, duration, or the refusal) are written to the trial's agent log
  (``LOG_NAME``) and to Harbor's agent context; the model calls and execs are on the chains.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shlex
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from harbor.agents.base import BaseAgent
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

from chutes_sandboxes_runner.gate import REASONING_FIELDS, reasoning_of

AGENT = "automationbench-api"  # the shared module's sandbox_session.AUTOMATIONBENCH_AGENT
VERSION = "1"
IMPORT_PATH = "chutes_sandboxes_runner.tool_agent:AutomationBenchApi"
# Where the runner image bakes the set's agent files, under the set's directory of the tasks root
# (a name no task id takes: task ids start with a letter or digit).
AGENT_DIR = ".agents/automationbench-api"
SYSTEM_PROMPT_FILE = "system-prompt.txt"
TOOLS_FILE = "tools.json"
AGENT_FILES = (SYSTEM_PROMPT_FILE, TOOLS_FILE)
TOOLS_KEY = "openai_chat_completions"
TOOL_NAMES = ("api_search", "api_fetch", "base64_encode")
TOOLSET = "api"
# Upstream API mode's cap (eval.py --max-steps 50, max_turns=50).
MAX_RESPONSES = 50
# A tool call takes about a second; the bound is the exec's, well above.
EXEC_TIMEOUT_SEC = 300
EXECUTOR_FAULT_EXIT = 2
# The longest ``bash -c`` command one exec can carry: Linux's MAX_ARG_STRLEN (32 pages, 131,072
# bytes with the terminating NUL) bounds each argv string; the API's 1 MiB argv bound is wider.
MAX_COMMAND_BYTES = 131_071
# A model call's HTTP wait on the loopback route: above the gate's 540 s deadline (Terminus-2's
# LiteLLM waits 600 s).
CALL_TIMEOUT_SEC = 600.0
STOP_REASONS = ("no_tool_calls", "max_responses", "agent_timeout", "model_error", "executor_fault")
LOG_NAME = "automationbench-api.json"


class ToolAgentRefused(ValueError):
    """The trial cannot run this agent (its files are missing or are not the task's)."""


class ModelCallFailed(RuntimeError):
    """The gate did not complete a model call (the trial's latch names why)."""


class ToolExecutorFault(RuntimeError):
    """A tool call's exec failed or its output did not arrive whole: an infrastructure failure."""


@dataclass(frozen=True)
class AgentFiles:
    system_prompt: str
    system_prompt_sha256: str
    tools: list[dict[str, Any]]
    tools_sha256: str


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_agent_files(agent_dir: Path) -> AgentFiles:
    """The set's system prompt and tool definitions from the baked ``agent_dir``; refused unless
    both are there and the tools are exactly the three API-mode function tools."""
    try:
        prompt = (agent_dir / SYSTEM_PROMPT_FILE).read_bytes()
        tools_raw = (agent_dir / TOOLS_FILE).read_bytes()
    except OSError as exc:
        raise ToolAgentRefused(f"the set's agent files are not in the image ({exc.strerror})")
    try:
        text = prompt.decode("utf-8")
        doc = json.loads(tools_raw)
    except (UnicodeDecodeError, ValueError):
        raise ToolAgentRefused("the set's agent files are not UTF-8 text and JSON") from None
    tools = doc.get(TOOLS_KEY) if isinstance(doc, dict) else None
    names = [
        (tool.get("function") or {}).get("name") if isinstance(tool, dict) else None
        for tool in tools or []
    ]
    if (
        not isinstance(tools, list)
        or sorted(n for n in names if isinstance(n, str)) != sorted(TOOL_NAMES)
        or len(names) != len(TOOL_NAMES)
        or any(tool.get("type") != "function" for tool in tools)
    ):
        raise ToolAgentRefused(f"{TOOLS_FILE} does not hold the three API-mode function tools")
    return AgentFiles(text, _sha256(prompt), tools, _sha256(tools_raw))


def check_task(task_config: dict[str, Any], files: AgentFiles) -> None:
    """The task's metadata against the agent's files: the system prompt's sha256 (refused when it
    differs or the task names none), the toolset and the response cap when the task names them,
    and a verifier in the agent's sandbox."""
    metadata = task_config.get("metadata") or {}
    if metadata.get("system_prompt_sha256") != files.system_prompt_sha256:
        raise ToolAgentRefused("the task's system_prompt_sha256 is not the agent's system prompt")
    if metadata.get("toolset", TOOLSET) != TOOLSET:
        raise ToolAgentRefused(f"the task's toolset is not {TOOLSET!r}")
    if metadata.get("max_responses", MAX_RESPONSES) != MAX_RESPONSES:
        raise ToolAgentRefused(f"the task's max_responses is not {MAX_RESPONSES}")
    verifier = task_config.get("verifier") or {}
    if verifier.get("environment_mode", "shared") != "shared":
        raise ToolAgentRefused("the agent's trials are graded in its own sandbox")


def agent_kwargs(api_base: str | None, model: str, agent_dir: Path | str) -> dict[str, Any]:
    """The Harbor ``AgentConfig.kwargs`` of a trial: the trial's gate route, the run's model and the
    set's baked agent files (read and checked by ``trial_kwargs`` before any create)."""
    if not api_base:
        raise ValueError("the function-calling agent needs the trial's gate")
    return {"api_base": api_base, "model": model, "agent_dir": str(agent_dir)}


def trial_kwargs(task_config: dict[str, Any], kwargs: dict[str, Any]) -> dict[str, Any]:
    """``kwargs`` with the set's files, read from ``agent_dir`` and checked against the task
    (``load_agent_files``, ``check_task``); ``ToolAgentRefused`` before any create."""
    files = load_agent_files(Path(kwargs["agent_dir"]))
    check_task(task_config, files)
    return {
        **kwargs,
        "system_prompt": files.system_prompt,
        "system_prompt_sha256": files.system_prompt_sha256,
        "tools": files.tools,
        "tools_sha256": files.tools_sha256,
    }


def ab_command(name: str, arguments: str) -> str:
    """The exec of one tool call: ``ab call --b64 <name> <base64 of the arguments>``, the name as
    the model returned it and the encoded arguments each one shell-quoted word (an empty
    ``arguments`` stays a word, ``''``, so ``ab`` answers upstream's JSON error for it)."""
    encoded = base64.b64encode(arguments.encode("utf-8", "surrogatepass")).decode("ascii")
    return f"ab call --b64 {shlex.quote(name)} {shlex.quote(encoded)}"


def arguments_too_long(name: str, arguments: str) -> str | None:
    """The tool message for a call whose command would pass ``MAX_COMMAND_BYTES`` (no exec can
    carry it), else None. The model gets it as the call's result, as it gets any tool error."""
    command = ab_command(name, arguments)
    if len(command.encode("utf-8", "surrogatepass")) <= MAX_COMMAND_BYTES:
        return None
    size = len(arguments.encode("utf-8", "surrogatepass"))
    prefix = len(ab_command(name, "x").encode("utf-8", "surrogatepass")) - 4
    limit = max(0, (MAX_COMMAND_BYTES - prefix) // 4 * 3)
    return f"Error: the tool call's arguments are {size} bytes; at most {limit} bytes are accepted."


def assistant_message(message: dict[str, Any]) -> dict[str, Any]:
    """The assistant turn sent back: the response's content, its tool calls (id, name and
    arguments as returned) and its reasoning under the field the provider used."""
    out: dict[str, Any] = {"role": "assistant", "content": message.get("content")}
    calls = [
        {
            "id": call.get("id"),
            "type": call.get("type") or "function",
            "function": {
                "name": call["function"]["name"],
                "arguments": call["function"].get("arguments", ""),
            },
        }
        for call in message.get("tool_calls") or []
    ]
    if calls:
        out["tool_calls"] = calls
    for name in REASONING_FIELDS:
        if message.get(name) is not None:
            out[name] = message[name]
    return out


def output_problem(stdout: str, last_exec: dict[str, Any] | None) -> str | None:
    """Why an exec's stdout text is not the whole output the exec stated, else None: no statement,
    a cut stream, or a text whose UTF-8 bytes are not the stated digest and size."""
    if not isinstance(last_exec, dict) or not last_exec.get("stdout_sha256"):
        return "the exec's output was not stated"
    if last_exec.get("stdout_truncated") or last_exec.get("output_limit_exceeded"):
        return "the exec's output was cut"
    data = stdout.encode("utf-8", "surrogatepass")
    if len(data) != last_exec.get("stdout_bytes_total") or _sha256(data) != last_exec.get(
        "stdout_sha256"
    ):
        return "the exec's output did not arrive whole"
    return None


class AutomationBenchApi(BaseAgent):
    """The agent (module docstring)."""

    def __init__(
        self,
        logs_dir: Path,
        model_name: str | None = None,
        *,
        api_base: str,
        model: str,
        system_prompt: str,
        tools: list[dict[str, Any]],
        system_prompt_sha256: str,
        tools_sha256: str,
        agent_dir: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(logs_dir, model_name, **kwargs)
        self.api_base = api_base.rstrip("/")
        self.model = model
        self.system_prompt = system_prompt
        self.tools = tools
        self.system_prompt_sha256 = system_prompt_sha256
        self.tools_sha256 = tools_sha256
        self.agent_dir = agent_dir
        self._transport = transport
        self.log: dict[str, Any] = {}

    @staticmethod
    def name() -> str:
        return AGENT

    def version(self) -> str | None:
        return VERSION

    async def setup(self, environment: BaseEnvironment) -> None:
        """Nothing to install: the task image holds ``ab``; its first call shows it."""

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(CALL_TIMEOUT_SEC, connect=10.0),
            trust_env=False,
            follow_redirects=False,
        )

    async def _complete(self, http: httpx.AsyncClient, messages: list[dict[str, Any]]) -> dict:
        body = {"model": self.model, "messages": messages, "tools": self.tools}
        try:
            response = await http.post(f"{self.api_base}/chat/completions", json=body)
        except httpx.HTTPError as exc:
            raise ModelCallFailed(f"the gate did not answer ({type(exc).__name__})") from None
        if response.status_code != 200:
            try:
                code = (response.json().get("error") or {}).get("code")
            except (ValueError, AttributeError):
                code = None
            raise ModelCallFailed(f"the gate answered {response.status_code} ({code})")
        try:
            data = response.json()
            message = data["choices"][0]["message"]
        except (ValueError, KeyError, IndexError, TypeError):
            raise ModelCallFailed("the gate's answer is not a chat completion") from None
        if not isinstance(message, dict):
            raise ModelCallFailed("the gate's answer is not a chat completion")
        return data

    async def _tool_call(
        self, environment: BaseEnvironment, call: dict[str, Any], step: int, index: int
    ) -> str:
        function = call.get("function") or {}
        name = str(function.get("name"))
        arguments = function.get("arguments", "")
        if not isinstance(arguments, str):
            arguments = ""
        entry: dict[str, Any] = {
            "step": step,
            "index": index,
            "id": call.get("id"),
            "name": name,
            "arguments": arguments,
        }
        self.log["tool_calls"].append(entry)
        refused = arguments_too_long(name, arguments)
        if refused is not None:
            # No exec can carry it: the model is told, as for any tool error, and goes on.
            entry["refused"] = "arguments_too_long"
            return refused
        began = time.monotonic()
        try:
            result = await environment.exec(
                ab_command(name, arguments), timeout_sec=EXEC_TIMEOUT_SEC
            )
        except Exception as exc:
            # The environment's own failure (the sandbox lost, the exec refused or timed out)
            # propagates as it is, so the trial is classed as any trial whose exec failed.
            entry["error"] = type(exc).__name__
            raise
        finally:
            entry["duration_ms"] = int((time.monotonic() - began) * 1000)
        stdout = result.stdout or ""
        last = getattr(environment, "last_exec", None)
        entry.update(
            exit_code=result.return_code,
            stdout_sha256=(last or {}).get("stdout_sha256"),
            stdout_bytes=(last or {}).get("stdout_bytes_total"),
        )
        if result.return_code != 0:
            reason = "an executor fault" if result.return_code == EXECUTOR_FAULT_EXIT else "exit"
            raise ToolExecutorFault(
                f"tool call {step}.{index}: ab exited {result.return_code} ({reason})"
            )
        problem = output_problem(stdout, last)
        if problem is not None:
            raise ToolExecutorFault(f"tool call {step}.{index}: {problem}")
        return stdout

    def _write_log(self, context: AgentContext | None) -> None:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        (self.logs_dir / LOG_NAME).write_text(json.dumps(self.log, indent=1, sort_keys=True))
        if context is not None:
            context.n_input_tokens = self.log["usage"]["prompt_tokens"]
            context.n_output_tokens = self.log["usage"]["completion_tokens"]
            context.metadata = {
                key: self.log[key]
                for key in ("stop_reason", "responses", "system_prompt_sha256", "tools_sha256")
            } | {"tool_calls": len(self.log["tool_calls"])}

    async def run(
        self, instruction: str, environment: BaseEnvironment, context: AgentContext
    ) -> None:
        self.log = {
            "agent": AGENT,
            "version": VERSION,
            "model": self.model,
            "system_prompt_sha256": self.system_prompt_sha256,
            "tools_sha256": self.tools_sha256,
            "max_responses": MAX_RESPONSES,
            "responses": 0,
            "stop_reason": "agent_timeout",  # until the loop ends otherwise
            "steps": [],
            "tool_calls": [],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0},
        }
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": instruction},
        ]
        try:
            async with self._client() as http:
                while True:
                    try:
                        data = await self._complete(http, messages)
                    except ModelCallFailed as exc:
                        self.log["stop_reason"] = "model_error"
                        self.log["model_error"] = str(exc)
                        raise
                    self.log["responses"] += 1
                    step = self.log["responses"]
                    choice = data["choices"][0]
                    message = choice["message"]
                    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
                    for key in ("prompt_tokens", "completion_tokens"):
                        if isinstance(usage.get(key), int):
                            self.log["usage"][key] += usage[key]
                    calls = message.get("tool_calls") or []
                    self.log["steps"].append(
                        {
                            "step": step,
                            "finish_reason": choice.get("finish_reason"),
                            "tool_calls": len(calls),
                            "reasoning": reasoning_of(message) is not None,
                        }
                    )
                    if not calls:
                        self.log["stop_reason"] = "no_tool_calls"
                        return
                    if step >= MAX_RESPONSES:
                        self.log["stop_reason"] = "max_responses"
                        return
                    messages.append(assistant_message(message))
                    for index, call in enumerate(calls):
                        try:
                            output = await self._tool_call(environment, call, step, index)
                        except Exception as exc:
                            self.log["stop_reason"] = "executor_fault"
                            self.log["executor_fault"] = (
                                str(exc)
                                if isinstance(exc, ToolExecutorFault)
                                else type(exc).__name__
                            )
                            raise
                        messages.append(
                            {"role": "tool", "tool_call_id": call.get("id"), "content": output}
                        )
        finally:
            self._write_log(context)
