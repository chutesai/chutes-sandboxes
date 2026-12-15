#!/usr/local/bin/python3 -I
# SPDX-License-Identifier: MIT
"""AutomationBench tool executor (``ab``), installed as /usr/local/bin/ab in every
``automationbench-public`` task image (catalog/bench_automationbench.py copies this file into
each task's ``environment/``).

One process per tool call. ``ab call <tool> <json-args>`` runs the unmodified upstream API-mode
tool (``automationbench.tools.api.API_TOOLS`` at the pin: ``api_search``, ``api_fetch``,
``base64_encode``) on the persisted world and writes to stdout exactly the string upstream's
harness gives the model as the tool message, with no trailing newline. Upstream's harness is
verifiers 0.2.1's ``StatefulToolEnv`` with AutomationBench's ``update_tool_args``; this mirrors
it step by step:

1. the arguments are ``json.loads``-ed; a parse error, or a value that is not an object, becomes
   the tool message ``str(error)`` (verifiers' default ``error_formatter``) and nothing runs;
2. an argument whose value is ``{}`` is dropped (upstream's "no value" sentinel), and the world
   is injected for a tool whose signature takes ``world`` (only ``api_fetch``);
3. the tool is looked up by name (an unknown name raises ``KeyError(name)``, so the message is
   ``'<name>'``, as upstream) and called with the arguments as keywords;
4. the result is ``str(result)``; any exception the call raises becomes ``str(error)``.

The world lives in /var/lib/ab/world.json (``WorldState.model_dump(mode="json")``). On the first
call it is built from the task's /opt/ab/task/world-init.json exactly as upstream's
``setup_state`` builds it: ``WorldState(**initial_state)``, then ``meta.allowed_services``. It is
saved after every call that ran a tool, also when the tool raised (upstream keeps the in-memory
world, partial mutations included), by a write to a temporary file, fsync and rename, under an
exclusive flock on /var/lib/ab/lock, so concurrent calls run one at a time in arrival order.
Each call appends one JSON line to /var/lib/ab/journal.jsonl: its sequence number, the tool, the
argument text as received, the output text, whether a tool ran, the world's sha256 after the call
and the UTC start and end times.

The world file and the journal are ASCII JSON (``ensure_ascii``): a string the model's arguments
carry into the world may hold a lone surrogate (``"\\ud83d"`` is valid JSON), which has no UTF-8
form; escaped, it is written, hashed and read back unchanged, as upstream keeps it in memory and
grades it. stdout carries the tool message's own text, a lone surrogate as ``surrogatepass``
bytes.

``OPENAI_API_KEY`` is removed from the environment before any tool runs, so upstream's ChatGPT app
always takes its offline simulated path. Anything upstream code prints during a call goes to
stderr, never into the tool message. Exit status: 0 whenever a tool message was produced
(upstream returns tool errors to the model as messages); 2 for a usage error or an executor fault
(the world or journal cannot be read or written), with the reason on stderr and nothing on stdout.

``ab call --b64 <tool> <base64 of the json-args>`` is the same call with the argument text
base64-encoded (standard alphabet), for a caller that passes a command string through a shell.
``ab call <tool> -`` reads the argument text from stdin.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import datetime
import fcntl
import hashlib
import inspect
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

STATE_DIR = Path(os.environ.get("AB_STATE_DIR", "/var/lib/ab"))
INIT_FILE = Path(os.environ.get("AB_INIT_FILE", "/opt/ab/task/world-init.json"))
INIT_SCHEMA = "chutes.automationbench-world-init.v1"
JOURNAL_SCHEMA = "chutes.automationbench-call.v1"
USAGE = (
    "usage: ab call <tool> <json-args>\n"
    "       ab call <tool> -              (argument text on stdin)\n"
    "       ab call --b64 <tool> <base64 of the json-args>\n"
)


class ExecutorFault(Exception):
    """The executor itself failed (not a tool error): exit 2, nothing on stdout."""


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def load_init(path: Path = INIT_FILE) -> dict[str, Any]:
    try:
        init = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ExecutorFault(f"cannot read the task's initial world {path}: {exc}") from None
    if not isinstance(init, dict) or init.get("schema") != INIT_SCHEMA:
        raise ExecutorFault(f"{path} is not a {INIT_SCHEMA} file")
    return init


def initial_world(world_state_cls: Any, init: dict[str, Any]) -> Any:
    """Upstream's ``setup_state``: ``WorldState(**initial_state)``, then the allowed services."""
    world = world_state_cls(**init["initial_state"])
    world.meta.allowed_services = init["allowed_services"]
    return world


def load_world(world_state_cls: Any, state_dir: Path, init_file: Path) -> Any:
    world_file = state_dir / "world.json"
    if not world_file.exists():
        return initial_world(world_state_cls, load_init(init_file))
    try:
        data = json.loads(world_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ExecutorFault(f"cannot read {world_file}: {exc}") from None
    try:
        return world_state_cls.model_validate(data)
    except Exception as exc:  # a world that no longer validates is an executor fault
        raise ExecutorFault(f"{world_file} does not validate as WorldState: {exc}") from None


def world_bytes(world: Any) -> bytes:
    """The world file's bytes: ASCII JSON, so any string the world holds (a lone surrogate
    included) is written and read back unchanged."""
    return json.dumps(
        world.model_dump(mode="json"), ensure_ascii=True, separators=(",", ":")
    ).encode("ascii")


def _write_atomic(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def parse_arguments(text: str) -> dict[str, Any]:
    """verifiers 0.2.1 ``StatefulToolEnv.env_response``: ``json.loads`` and a dict check."""
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError(
            f"Expected tool arguments to be a dict, got {type(parsed).__name__}: {parsed}"
        )
    return parsed


def update_tool_args(tool_args: dict[str, Any], skipped: list[str], world: Any) -> dict[str, Any]:
    """AutomationBench 1.0.6 ``AutomationBenchEnv.update_tool_args`` (runner.py), verbatim in
    effect: drop every ``{}`` value (type check, so 0, False and "" are kept), then inject the
    world when the tool's skipped arguments name it."""
    updated_args = {k: v for k, v in tool_args.items() if not (isinstance(v, dict) and len(v) == 0)}
    if "world" in skipped:
        updated_args["world"] = world
    return updated_args


def tool_table(api_tools: list[Any]) -> dict[str, tuple[Any, list[str]]]:
    """Name -> (function, skipped args), as AutomationBenchEnv registers API_TOOLS: the name is
    the function's ``__name__``; ``world`` is skipped when the signature takes it."""
    table: dict[str, tuple[Any, list[str]]] = {}
    for tool in api_tools:
        skipped = ["world"] if "world" in inspect.signature(tool).parameters else []
        table[getattr(tool, "__name__", tool.__class__.__name__)] = (tool, skipped)
    return table


def run_tool(
    table: dict[str, tuple[Any, list[str]]], name: str, arguments: str, world: Any
) -> tuple[str, bool]:
    """One upstream tool call. Returns (tool message, whether a tool function ran)."""
    try:
        tool_args = parse_arguments(arguments)
    except Exception as exc:
        return f"{exc}", False
    if name not in table:
        # verifiers' ``self.tool_map[tool_name]`` raises KeyError; nothing runs.
        return f"{KeyError(name)}", False
    call_args = update_tool_args(tool_args, table[name][1], world)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            result = table[name][0](**call_args)
        return str(result), True
    except Exception as exc:
        return f"{exc}", True


def _next_seq(journal: Path) -> int:
    if not journal.exists():
        return 1
    with journal.open("rb") as handle:
        return sum(1 for _ in handle) + 1


def call(
    name: str, arguments: str, state_dir: Path = STATE_DIR, init_file: Path = INIT_FILE
) -> str:
    os.environ.pop("OPENAI_API_KEY", None)
    from automationbench.schema.world import WorldState
    from automationbench.tools.api import API_TOOLS

    table = tool_table(list(API_TOOLS))
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state_dir / "lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        started = _utc_now()
        world = load_world(WorldState, state_dir, init_file)
        output, ran = run_tool(table, name, arguments, world)
        data = world_bytes(world)
        if ran or not (state_dir / "world.json").exists():
            _write_atomic(state_dir / "world.json", data)
        journal = state_dir / "journal.jsonl"
        line = {
            "schema": JOURNAL_SCHEMA,
            "seq": _next_seq(journal),
            "tool": name,
            "arguments": arguments,
            "output": output,
            "tool_ran": ran,
            "world_sha256": hashlib.sha256(data).hexdigest(),
            "started": started,
            "ended": _utc_now(),
        }
        with journal.open("ab") as handle:
            handle.write(
                (json.dumps(line, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
            )
            handle.flush()
            os.fsync(handle.fileno())
    return output


def main(argv: list[str]) -> int:
    args = list(argv)
    if not args or args[0] != "call":
        sys.stderr.write(USAGE)
        return 2
    args = args[1:]
    b64 = bool(args) and args[0] == "--b64"
    if b64:
        args = args[1:]
    if len(args) != 2:
        sys.stderr.write(USAGE)
        return 2
    name, arguments = args
    try:
        if b64:
            arguments = base64.b64decode(arguments.encode("ascii"), validate=True).decode("utf-8")
        elif arguments == "-":
            arguments = sys.stdin.buffer.read().decode("utf-8")
    except (ValueError, binascii.Error, UnicodeError) as exc:
        sys.stderr.write(f"ab: the argument text cannot be decoded: {exc}\n")
        return 2
    try:
        output = call(name, arguments)
    except Exception as exc:  # any failure outside the tool call itself is the executor's
        sys.stderr.write(f"ab: executor fault: {type(exc).__name__}: {exc}\n")
        return 2
    sys.stdout.buffer.write(output.encode("utf-8", "surrogatepass"))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
