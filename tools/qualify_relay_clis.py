"""Qualify the pinned agent CLIs against the model relay (its timeouts and the agents'
configuration): each CLI, configured as ``chutes_sandboxes_runner.agents`` configures it, against
this repository's relay whose gate answers only after ``--delay`` seconds (more than 300 s), must
wait for the reply, print it, and make exactly one request; a control run of Codex with its own
default stream idle timeout shows what the setting prevents.

Run it as root in a network namespace that has only loopback (``unshare -n``), on a disposable
host, never with a real key: the relay token is minted here and the gate is a stub that never
leaves the process.

    unshare -n python -I tools/qualify_relay_clis.py --claude PATH --codex PATH --out DIR
        [--delay 310] [--control]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "runners")]

from chutes_sandboxes_runner import agents  # noqa: E402
from chutes_sandboxes_runner import gate as gate_module  # noqa: E402
from chutes_sandboxes_runner import relay as rl  # noqa: E402

MODEL = "qualification/stub-model"
TEXT = "RELAY-QUALIFIED: stub reply after the delay."


class SlowGate:
    """A trial's gate whose one reply comes after ``delay`` seconds."""

    provider = "openrouter"
    e2ee = None

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.state = gate_module.GateState(trial_id="qualification")
        self.calls: list[float] = []

    async def complete(self, body, *, reply_check=None, logical_call_id=None, via=None):
        self.calls.append(time.monotonic())
        await asyncio.sleep(self.delay)
        reply = {
            "id": "chatcmpl-stub",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": MODEL,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": TEXT},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 8, "total_tokens": 18},
        }
        problem = reply_check(reply) if reply_check is not None else None
        if problem is not None:
            raise gate_module.GateRefused(502, "model_provider_error", problem)
        return reply


def _no_external_route() -> bool:
    try:
        with socket.create_connection(("1.1.1.1", 53), timeout=2):
            return False
    except OSError:
        return True


async def _run(name: str, argv: list[str], env: dict[str, str], cwd: str, limit: float) -> dict:
    started = time.monotonic()
    process = await asyncio.create_subprocess_exec(
        *argv,
        cwd=cwd,
        env=env,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(process.communicate(), timeout=limit)
    except TimeoutError:
        process.kill()
        out, err = await process.communicate()
    return {
        "name": name,
        "exit": process.returncode,
        "seconds": round(time.monotonic() - started, 1),
        "stdout_has_reply": TEXT in out.decode("utf-8", "replace"),
        "stdout_tail": out.decode("utf-8", "replace")[-400:],
        "stderr_tail": err.decode("utf-8", "replace")[-800:],
    }


async def qualify(args: argparse.Namespace) -> dict:
    base_env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "NO_PROXY": "*",
        "OPENSHELL_TELEMETRY_ENABLED": "false",
        "DO_NOT_TRACK": "1",
    }
    runs = []
    work = Path(tempfile.mkdtemp(prefix="relay-qualify-", dir=args.out))
    servers = []

    async def relay_on(name: str) -> tuple[rl.Relay, SlowGate, str, str]:
        gate = SlowGate(args.delay)
        relay = rl.Relay(model=MODEL)
        token = rl.mint_token()
        relay.open_trial(name, token, gate)
        server = await rl.start(relay, "127.0.0.1", 0, ssl_context=None)
        servers.append(server)
        port = server.sockets[0].getsockname()[1]
        return relay, gate, token, f"http://127.0.0.1:{port}"

    jobs = []
    gates = {}
    relays = {}
    if args.claude:
        for label, timeout_ms in (("claude-code", None), ("claude-code-short", 30_000)):
            if label == "claude-code-short" and not args.control:
                continue
            relay, gate, token, url = await relay_on(label)
            home = work / f"{label}-home"
            home.mkdir()
            env = {
                **base_env,
                **agents.claude_code_env(url, MODEL),
                "HOME": str(home),
                "ANTHROPIC_API_KEY": token,
                "IS_SANDBOX": "1",
            }
            if timeout_ms is not None:
                # The control: a short API_TIMEOUT_MS shows the setting is the one Claude Code
                # reads (it gives up and retries before the reply).
                env["API_TIMEOUT_MS"] = str(timeout_ms)
            argv = [args.claude, "-p", "Reply with one short sentence."]
            limit = args.delay + 240 if timeout_ms is None else 200
            jobs.append(_run(label, argv, env, str(home), limit))
            gates[label], relays[label] = gate, relay
    if args.codex:
        for label, idle in (("codex", agents.TIMEOUT_MS), ("codex-default", None)):
            if label == "codex-default" and not args.control:
                continue
            relay, gate, token, url = await relay_on(label)
            home = work / f"{label}-home"
            home.mkdir()
            (home / "config.toml").write_text(
                agents.codex_config(url, MODEL, stream_idle_timeout_ms=idle)
            )
            env = {**base_env, "HOME": str(home), "CODEX_HOME": str(home), "RUN_RELAY_TOKEN": token}
            argv = [
                args.codex,
                "exec",
                "--sandbox",
                "danger-full-access",
                "--skip-git-repo-check",
                "Reply with one short sentence.",
            ]
            jobs.append(_run(label, argv, env, str(home), args.delay + 240))
            gates[label], relays[label] = gate, relay
    results = await asyncio.gather(*jobs)
    for server in servers:
        server.close()
    for result in results:
        name = result["name"]
        log = relays[name].log
        result["relay_requests"] = [
            {"path": a["path"], "stream": a["stream"], "protocol": a["protocol"]}
            for a in log.accepts()
        ]
        result["relay_outcomes"] = [
            r["data"]["status"] for r in log.records if r["stage"] == "outcome"
        ]
        result["gate_calls"] = len(gates[name].calls)
        runs.append(result)
    return {
        "delay_seconds": args.delay,
        "network_isolated": _no_external_route(),
        "settings": {
            "claude_code_env": {k: v for k, v in agents.claude_code_env("<relay>", MODEL).items()},
            "codex_config": agents.codex_config("<relay>", MODEL),
        },
        "runs": runs,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--claude")
    parser.add_argument("--codex")
    parser.add_argument("--out", required=True)
    parser.add_argument("--delay", type=float, default=310.0)
    parser.add_argument("--control", action="store_true")
    args = parser.parse_args()
    if not _no_external_route():
        print("refusing: this host can reach the internet; run under unshare -n", file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    report = asyncio.run(qualify(args))
    print(json.dumps(report, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
