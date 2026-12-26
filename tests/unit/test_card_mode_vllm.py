"""A card-mode trial: Claude Code 2.1.126 as if pointed at vLLM 0.35's Messages
endpoint by stock Harbor (``relay`` module docstring, "Card mode: vLLM's translation"; ``agents``
module docstring).

- The argv ends ``-- <prompt>`` for 2.1.126 (and for any CLI when the prompt opens with "-"), so
  a prompt that opens with "-" is the prompt (pytorch-model-recovery's); a card-mode run's Claude
  Code also takes ``--settings`` with ``skipWebFetchPreflight``. Against the pinned 2.1.126 binary
  when it is present.
- Root mode's ``/etc/gitconfig`` ``[safe] directory = *``: root's git, and Claude Code's startup
  git snapshot, take a repository another user owns (the image gives the WorkingDir to 1000).
- A card-mode trial's Messages requests are translated as vLLM 0.35's
  ``vllm/entrypoints/anthropic/serving.py`` translates them: the text blocks of a turn as one string
  or a list of text parts, empty ones dropped; a tool result unmarked, its texts joined with one
  newline; the effort, then the thinking setting; the tools' ``type`` and ``strict``; and the
  reply's ``stop_reason``, ``stop_sequence`` and empty content. Every other trial's
  translation is the relay's own."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from chutes_sandboxes_runner import agents, installed_cli
from chutes_sandboxes_runner import relay as rl

from tests.unit.test_relay import post
from tests.unit.test_relay_card_mode import CardGate, answer, relay_for
from tests.unit.test_relay_reasoning import FIRST_TURN, cc_request, completion

DASH_PROMPT = "- You are given a PyTorch model's weights; recover the model."
# The pinned Claude Code 2.1.126 native executable (sha256 fce96968...), where this variable names it.
PINNED_CLAUDE = Path(os.environ.get("CHUTES_SANDBOXES_CLAUDE_2_1_126", ""))
CALL = {"id": "call_1", "type": "function", "function": {"name": "Bash", "arguments": '{"a":1}'}}


# ------------------------------------------------------------------------------- the argv


def test_the_prompt_comes_after_a_double_dash_where_it_was_checked_or_needed() -> None:
    """2.1.126 (checked offline) always takes ``-- <prompt>``; another version (2.1.327, Codex)
    takes no ``--`` unless the prompt opens with "-"."""
    binary = agents.CLAUDE_CODE.binary
    for prompt in (DASH_PROMPT, "List the files."):
        assert agents.claude_code_argv(prompt, version="2.1.126") == [
            binary,
            "-p",
            "--dangerously-skip-permissions",
            "--",
            prompt,
        ]
    assert agents.claude_code_argv(DASH_PROMPT, version="2.1.327") == [
        binary,
        "-p",
        "--dangerously-skip-permissions",
        "--",
        DASH_PROMPT,
    ]
    assert agents.claude_code_argv("List the files.", version="2.1.327") == [
        binary,
        "-p",
        "List the files.",
        "--dangerously-skip-permissions",
    ]
    assert installed_cli.ClaudeCodeCli(
        Path("/nonexistent"), None, relay_url="https://r", model="m", set_id="terminal-bench-2"
    ).argv("List the files.") == [binary, "-p", "List the files.", "--dangerously-skip-permissions"]
    assert installed_cli.ClaudeCodeRootCli(
        Path("/nonexistent"),
        None,
        relay_root_pem="-----BEGIN CERTIFICATE-----\n",
        relay_url="https://r",
        model="m",
        set_id="terminal-bench-2-1",
    ).argv("List the files.")[-2:] == ["--", "List the files."]
    assert agents.claude_code_argv(DASH_PROMPT, card_mode=True) == [
        binary,
        "-p",
        "--dangerously-skip-permissions",
        "--settings",
        '{"skipWebFetchPreflight":true}',
        "--",
        DASH_PROMPT,
    ]
    assert agents.codex_argv(DASH_PROMPT) == [
        agents.CODEX.binary,
        "exec",
        "--sandbox",
        "danger-full-access",
        "--skip-git-repo-check",
        "--",
        DASH_PROMPT,
    ]
    assert agents.codex_argv("List the files.") == [
        agents.CODEX.binary,
        "exec",
        "--sandbox",
        "danger-full-access",
        "--skip-git-repo-check",
        "List the files.",
    ]


def _run_pinned(argv: list[str], home: Path) -> subprocess.CompletedProcess[str]:
    """The pinned binary with the argv's options, offline: a relay address that refuses at once,
    no retries, a fresh home (as root it needs ``IS_SANDBOX``, as the runner sets it)."""
    env = {
        "HOME": str(home),
        "PATH": "/usr/bin:/bin",
        "ANTHROPIC_API_KEY": "x",
        "ANTHROPIC_BASE_URL": "http://127.0.0.1:9",
        "CLAUDE_CODE_MAX_RETRIES": "0",
        "DISABLE_TELEMETRY": "1",
        "DISABLE_AUTOUPDATER": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "IS_SANDBOX": "1",
    }
    return subprocess.run(  # noqa: S603 - the pinned binary, a fixed argv
        [str(PINNED_CLAUDE), *argv[1:]],
        cwd=home,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.skipif(not PINNED_CLAUDE.is_file(), reason="the pinned 2.1.126 binary is not here")
def test_the_pinned_binary_takes_a_dash_prompt_only_after_the_double_dash(tmp_path) -> None:
    """The argv ``-p <prompt> --dangerously-skip-permissions`` makes 2.1.126 refuse a
    prompt that opens with "-" as an unknown option, before any model call; ``-- <prompt>``, with
    the card's settings too, gets past its parsing (it then fails to reach the relay)."""
    old = _run_pinned(
        [agents.CLAUDE_CODE.binary, "-p", DASH_PROMPT, "--dangerously-skip-permissions"], tmp_path
    )
    assert old.returncode == 1 and "unknown option" in old.stderr
    for argv in (
        agents.claude_code_argv(DASH_PROMPT, version="2.1.126"),
        agents.claude_code_argv(DASH_PROMPT, card_mode=True, version="2.1.126"),
    ):
        new = _run_pinned(argv, tmp_path)
        assert "unknown option" not in new.stderr + new.stdout
        assert "Invalid JSON provided to --settings" not in new.stderr + new.stdout


# ------------------------------------------------------------------------- the environment


def test_a_card_mode_run_sets_no_compaction_window_and_keeps_45_percent() -> None:
    url = agents.relay_url(agents.RELAY_NAME, agents.RELAY_PORT)
    card = agents.claude_code_env(
        url,
        "m",
        context_window=131_072,
        max_output_tokens=32_768,
        call_deadline=1800,
        card_mode=True,
    )
    assert "CLAUDE_CODE_AUTO_COMPACT_WINDOW" not in card
    assert card["CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"] == "45"
    plain = agents.claude_code_env(url, "m", context_window=131_072, max_output_tokens=32_768)
    assert plain["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] == "131072"
    assert "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE" not in plain


# ------------------------------------------------------------- the request, vLLM's translation


def _tool_turn(*results: dict[str, Any], text: list[str] | None = None) -> dict[str, Any]:
    blocks: list[dict[str, Any]] = list(results)
    blocks += [{"type": "text", "text": item} for item in text or []]
    return {"role": "user", "content": blocks}


def test_a_turns_text_blocks_go_as_vllm_sends_them() -> None:
    """One non-empty text block: a string; two or more: a list of text parts; empty blocks
    dropped; a turn with no content left: no user message. The relay's own translation joins
    them with a blank line."""
    body = cc_request([FIRST_TURN])
    card, _ = rl.messages_to_chat(body, "m", vllm=True)
    user = card["messages"][-1]
    assert user == {
        "role": "user",
        "content": [
            {"type": "text", "text": "<system-reminder>\nskills\n</system-reminder>"},
            {"type": "text", "text": "<system-reminder>\ncontext\n</system-reminder>"},
            {"type": "text", "text": "List the files."},
        ],
    }
    plain, _ = rl.messages_to_chat(body, "m")
    assert plain["messages"][-1]["content"] == "\n\n".join(p["text"] for p in user["content"])
    one = {
        "role": "user",
        "content": [{"type": "text", "text": ""}, {"type": "text", "text": "hi"}],
    }
    assert rl.messages_to_chat(cc_request([one]), "m", vllm=True)[0]["messages"][-1] == {
        "role": "user",
        "content": "hi",
    }
    empty = {"role": "user", "content": [{"type": "text", "text": ""}]}
    chat, _ = rl.messages_to_chat(cc_request([empty]), "m", vllm=True)
    assert [m["role"] for m in chat["messages"]] == ["system"]
    assistant = {
        "role": "assistant",
        "content": [
            {"type": "text", "text": "a"},
            {"type": "text", "text": ""},
            {"type": "text", "text": "b"},
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}},
        ],
    }
    turn = rl.messages_to_chat(cc_request([FIRST_TURN, assistant]), "m", vllm=True)[0]
    assert turn["messages"][-1]["content"] == [
        {"type": "text", "text": "a"},
        {"type": "text", "text": "b"},
    ]
    only_call = {"role": "assistant", "content": assistant["content"][3:]}
    turn = rl.messages_to_chat(cc_request([FIRST_TURN, only_call]), "m", vllm=True)[0]
    assert turn["messages"][-1]["content"] is None


def test_a_tool_result_goes_unmarked_and_joined_with_one_newline() -> None:
    """vLLM 0.35 reads no ``is_error``: no marker. A list's text items joined with one newline,
    empty ones kept; other item types dropped; null content ``""``; a missing id ``""``. The
    relay's own translation marks errors and joins with a blank line."""
    failed = {
        "type": "tool_result",
        "tool_use_id": "t1",
        "is_error": True,
        "content": [
            {"type": "text", "text": "Exit code 1"},
            {"type": "text", "text": ""},
            {"type": "text", "text": "No such file"},
            {"type": "tool_reference", "tool_name": "Bash"},
        ],
    }
    empty = {"type": "tool_result", "content": None}
    chat, _ = rl.messages_to_chat(cc_request([_tool_turn(failed, empty)]), "m", vllm=True)
    assert chat["messages"][1:] == [
        {"role": "tool", "tool_call_id": "t1", "content": "Exit code 1\n\nNo such file"},
        {"role": "tool", "tool_call_id": "", "content": ""},
    ]
    plain_failed = {**failed, "content": failed["content"][:3]}
    plain, _ = rl.messages_to_chat(cc_request([_tool_turn(plain_failed)]), "m")
    assert plain["messages"][1]["content"] == "[tool error] Exit code 1\n\n\n\nNo such file"


@pytest.mark.parametrize(
    ("thinking", "effort", "fields"),
    [
        ({"type": "adaptive"}, "high", {"reasoning_effort": "high"}),
        ({"type": "disabled"}, "high", {"reasoning_effort": "none"}),
        ({"type": "between_tools"}, None, {"reasoning_effort": "none"}),
        (
            {"type": "enabled", "budget_tokens": 2048},
            "low",
            {
                "reasoning_effort": "low",
                "thinking_token_budget": 2048,
            },
        ),
        (None, None, {}),
    ],
)
def test_the_effort_then_the_thinking_setting_as_vllm_reads_them(thinking, effort, fields) -> None:
    body = cc_request([FIRST_TURN])
    body.pop("thinking")
    body.pop("output_config")
    if thinking is not None:
        body["thinking"] = thinking
    if effort is not None:
        body["output_config"] = {"effort": effort}
    chat, ignored = rl.messages_to_chat(body, "m", vllm=True)
    assert {
        k: chat[k] for k in ("reasoning_effort", "thinking_token_budget") if k in chat
    } == fields
    assert "thinking" not in ignored and "output_config" not in ignored
    plain, plain_ignored = rl.messages_to_chat(body, "m")
    assert "reasoning_effort" not in plain and "thinking_token_budget" not in plain
    if thinking is not None:
        assert "thinking" in plain_ignored


@pytest.mark.parametrize(
    "change",
    [
        {"output_config": {"effort": "extreme"}},
        {"thinking": {"type": "sometimes"}},
        {"thinking": "on"},
        {"thinking": {"type": "enabled"}},
        {"thinking": {"type": "enabled", "budget_tokens": 1023}},
        {"thinking": {"type": "enabled", "budget_tokens": 32768}},
    ],
)
def test_what_vllms_validation_refuses_is_refused(change) -> None:
    """An effort or a thinking configuration vLLM 0.35's request validation refuses (another
    type, an ``enabled`` budget below 1,024 or not below ``max_tokens``, 32,768 here) is a 400;
    the ordinary translation ignores both fields."""
    body = {**cc_request([FIRST_TURN]), **change}
    with pytest.raises(rl.RelayError) as info:
        rl.messages_to_chat(body, "m", vllm=True)
    assert info.value.status == 400
    rl.messages_to_chat(body, "m")


def test_a_string_content_goes_as_it_is_even_empty() -> None:
    body = cc_request([{"role": "user", "content": ""}])
    chat, _ = rl.messages_to_chat(body, "m", vllm=True)
    assert chat["messages"][-1] == {"role": "user", "content": ""}
    answered = cc_request([FIRST_TURN, {"role": "assistant", "content": "done"}])
    assert rl.messages_to_chat(answered, "m", vllm=True)[0]["messages"][-1] == {
        "role": "assistant",
        "content": "done",
    }


def test_a_tools_schema_gets_its_object_type_and_strict_passes() -> None:
    tool = {"name": "T", "input_schema": {"properties": {}}, "strict": True}
    body = {**cc_request([FIRST_TURN]), "tools": [tool]}
    (card,) = rl.messages_to_chat(body, "m", vllm=True)[0]["tools"]
    assert card["function"]["parameters"] == {"properties": {}, "type": "object"}
    assert card["function"]["strict"] is True
    (plain,) = rl.messages_to_chat(body, "m")[0]["tools"]
    assert (
        plain["function"]["parameters"] == {"properties": {}} and "strict" not in plain["function"]
    )


# ----------------------------------------------------------------------------- the reply


@pytest.mark.parametrize(
    ("finish", "calls", "stop", "expected"),
    [
        ("stop", [CALL], None, ("tool_use", None)),
        ("tool_calls", [CALL], None, ("tool_use", None)),
        ("length", [], None, ("max_tokens", None)),
        ("stop", [], "</answer>", ("stop_sequence", "</answer>")),
        ("stop", [], None, ("end_turn", None)),
        ("content_filter", [], None, (None, None)),
        ("content_filter", [CALL], None, (None, None)),
        ("tool_calls", [], None, ("tool_use", None)),
        ("stop", [CALL], "</answer>", ("tool_use", None)),
    ],
)
def test_the_stop_reason_is_vllms(finish, calls, stop, expected) -> None:
    data = completion("t", calls=calls, finish=finish)
    if stop is not None:
        data["choices"][0]["stop_reason"] = stop
    reply = rl.read_reply(data)
    card = rl.messages_reply(reply, "m", "l-000000000001", vllm=True)
    assert (card["stop_reason"], card["stop_sequence"]) == expected
    stream = rl.messages_rest(reply, "m", "l-000000000001", vllm=True)
    assert json.dumps({"stop_reason": expected[0], "stop_sequence": expected[1]})[
        1:-1
    ].encode() in (
        stream.replace(b'"stop_reason":', b'"stop_reason": ').replace(
            b',"stop_sequence":', b', "stop_sequence": '
        )
    )


def test_an_empty_whole_reply_carries_one_empty_text_block_only_in_card_mode() -> None:
    reply = rl.read_reply(completion("", reasoning=None))
    assert rl.messages_reply(reply, "m", "l-000000000001", vllm=True)["content"] == [
        {"type": "text", "text": ""}
    ]
    assert rl.messages_reply(reply, "m", "l-000000000001")["content"] == []
    assert b"content_block_start" not in rl.messages_rest(reply, "m", "l-000000000001", vllm=True)


# ------------------------------------------------------------------- through the relay


@pytest.mark.anyio
async def test_a_card_mode_trials_request_reaches_the_gate_in_vllms_form() -> None:
    """Through the relay: a card-mode trial's request goes to its gate as vLLM's translation
    (text parts, an unmarked tool result, the effort); an ordinary trial's in the relay's own."""
    failed = {"type": "tool_result", "tool_use_id": "t1", "is_error": True, "content": "boom"}
    later = [
        FIRST_TURN,
        {
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"c": "x"}}],
        },
        _tool_turn(failed, text=["<system-reminder>\nr\n</system-reminder>", "go on"]),
    ]
    for card in (True, False):
        gate = CardGate(answer("ok", 1000), card=card)
        relay = relay_for(gate)
        response = await post(relay, "/v1/messages", cc_request(later, stream=False))
        assert response.status == 200
        (body,) = gate.bodies
        tool, user = body["messages"][-2:]
        if card:
            assert tool == {"role": "tool", "tool_call_id": "t1", "content": "boom"}
            assert user["content"] == [
                {"type": "text", "text": "<system-reminder>\nr\n</system-reminder>"},
                {"type": "text", "text": "go on"},
            ]
            assert body["reasoning_effort"] == "high"
        else:
            assert tool["content"] == "[tool error] boom"
            assert user["content"] == "<system-reminder>\nr\n</system-reminder>\n\ngo on"
            assert "reasoning_effort" not in body


# --------------------------------------------------------------- root mode's git configuration


def _git(repo: Path, config: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """git as root mode's root runs it in a tree another user owns: only ``config`` as the system
    file, no global one, and git's own switch that makes the repository's owner another user."""
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(repo.parent),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": str(config),
        "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
    }
    return subprocess.run(  # noqa: S603 - git, a fixed argv
        ["git", "-C", str(repo), *args], env=env, capture_output=True, text=True, check=False
    )


def _repo(where: Path) -> Path:
    repo = where / "repo"
    repo.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(where), "GIT_CONFIG_GLOBAL": "/dev/null"}
    for args in (
        ["init", "-q"],
        [
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "first",
        ],
        [
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "second",
        ],
    ):
        subprocess.run(["git", "-C", str(repo), *args], env=env, check=True)  # noqa: S603, S607
    (repo / "untracked.txt").write_text("x")
    return repo


def _write(path: Path, *, tools: Path | None = None) -> None:
    """``safe_directory_command`` for ``path``, run by sh (``tools``: a PATH with no git)."""
    env = {"PATH": str(tools) if tools is not None else "/usr/bin:/bin"}
    subprocess.run(  # noqa: S603 - sh with the driver's own command
        ["/bin/sh", "-c", installed_cli.safe_directory_command(str(path))], env=env, check=True
    )


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not on this host")
def test_roots_git_takes_a_tree_another_user_owns_once_the_file_is_written(tmp_path) -> None:
    """Without the file root's git refuses the repository ("dubious ownership"); with it, status,
    log and commit work."""
    repo = _repo(tmp_path)
    config = tmp_path / "gitconfig"
    refused = _git(repo, config, "status")
    assert refused.returncode != 0 and "dubious ownership" in refused.stderr
    _write(config)
    assert config.read_text() == "[safe]\n\tdirectory = *\n"
    status = _git(repo, config, "status", "--short")
    assert status.returncode == 0 and "?? untracked.txt" in status.stdout
    log = _git(repo, config, "log", "--format=%s")
    assert log.stdout.split() == ["second", "first"]
    committed = _git(
        repo,
        config,
        "-c",
        "user.name=r",
        "-c",
        "user.email=r@r",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "third",
    )
    assert committed.returncode == 0, committed.stderr


def test_the_file_is_appended_to_an_existing_gitconfig_and_written_once(tmp_path) -> None:
    """An image's own /etc/gitconfig keeps its content (a newline first when its last line has
    none); a file that already allows every directory is left as it is; running it again adds
    nothing."""
    ended = tmp_path / "ended"
    ended.write_text("[core]\n\teditor = vi\n")
    _write(ended)
    assert ended.read_text() == "[core]\n\teditor = vi\n[safe]\n\tdirectory = *\n"
    unended = tmp_path / "unended"
    unended.write_text("[core]\n\teditor = vi")
    _write(unended)
    assert unended.read_text() == "[core]\n\teditor = vi\n[safe]\n\tdirectory = *\n"
    _write(unended)
    assert unended.read_text().count("directory = *") == 1
    already = tmp_path / "already"
    already.write_text("[safe]\n    directory = *\n")
    _write(already)
    assert already.read_text() == "[safe]\n    directory = *\n"


def test_the_file_is_written_on_an_image_without_git(tmp_path) -> None:
    """The command needs no git: a PATH with only sh, grep, tail and printf writes it."""
    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("sh", "grep", "tail", "printf"):
        found = shutil.which(name, path="/usr/bin:/bin")
        if found is not None:
            (tools / name).symlink_to(found)
    assert not (tools / "git").exists()
    config = tmp_path / "gitconfig"
    _write(config, tools=tools)
    assert config.read_text() == "[safe]\n\tdirectory = *\n"


@pytest.mark.anyio
async def test_a_gitconfig_that_cannot_be_written_never_ends_the_trial(tmp_path) -> None:
    """Root mode's setup writes the file after the relay root; an exec that fails is logged and
    the setup goes on."""
    import types

    class Environment:
        def __init__(self) -> None:
            self.commands: list[str] = []

        async def exec(self, command: str, env: Any = None, user: Any = None, **_: Any):
            self.commands.append(command)
            failed = command == installed_cli.safe_directory_command()
            return types.SimpleNamespace(return_code=1 if failed else 0, stdout="", stderr="")

        async def upload_file(self, source: Any, target: str) -> None:
            return None

    driver = installed_cli.ClaudeCodeRootCli(
        tmp_path,
        None,
        **installed_cli.root_agent_kwargs(
            "claude-code", "m/x", relay_root_pem="-----BEGIN CERTIFICATE-----\nAA\n"
        ),
    )
    environment = Environment()
    await driver.setup(environment)  # type: ignore[arg-type]
    assert environment.commands[-1] == installed_cli.safe_directory_command()


class _StandIn(BaseHTTPRequestHandler):
    """A loopback Messages stand-in: keeps each POST body, answers 400 so the CLI stops."""

    bodies: list[dict[str, Any]] = []

    def log_message(self, *args: Any) -> None:
        return None

    def do_POST(self) -> None:  # noqa: N802 - http.server's name
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path.startswith("/v1/messages") and "count_tokens" not in self.path:
            type(self).bodies.append(json.loads(raw))
        data = json.dumps(
            {"type": "error", "error": {"type": "invalid_request_error", "message": "stop"}}
        ).encode()
        self.send_response(400)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _snapshot(repo: Path, config: Path, home: Path) -> str:
    """The pinned 2.1.126's first request's text, started in ``repo`` as root mode starts it,
    against a loopback stand-in: its system prompt and first user message, where the CLI puts
    its startup git snapshot."""
    _StandIn.bodies = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _StandIn)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = {
            "HOME": str(home),
            "PATH": "/usr/bin:/bin",
            "ANTHROPIC_API_KEY": "x",
            "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_address[1]}",
            "CLAUDE_CODE_MAX_RETRIES": "0",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_TELEMETRY": "1",
            "DISABLE_AUTOUPDATER": "1",
            "IS_SANDBOX": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": str(config),
            "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
        }
        subprocess.run(  # noqa: S603 - the pinned binary, the runner's argv
            [str(PINNED_CLAUDE), *agents.claude_code_argv("Say Done.", version="2.1.126")[1:]],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        server.shutdown()
    assert _StandIn.bodies, "the CLI sent no request"
    body = _StandIn.bodies[0]
    texts = [block.get("text", "") for block in body.get("system") or []]
    for message in body.get("messages") or []:
        content = message.get("content")
        if isinstance(content, str):
            texts.append(content)
        else:
            texts += [block.get("text", "") for block in content or [] if isinstance(block, dict)]
    return "\n".join(texts)


@pytest.mark.skipif(
    not PINNED_CLAUDE.is_file() or shutil.which("git") is None,
    reason="the pinned 2.1.126 binary or git is not here",
)
def test_claude_codes_startup_snapshot_shows_the_real_status_and_commits(tmp_path) -> None:
    """In a repository another user owns, 2.1.126's startup git snapshot without the file says
    the tree is clean with no commits; with root mode's file it shows the untracked file and both
    commits."""
    repo = _repo(tmp_path)
    (tmp_path / "home").mkdir()
    config = tmp_path / "gitconfig"
    refused = _snapshot(repo, config, tmp_path / "home")
    assert "untracked.txt" not in refused and "second" not in refused
    _write(config)
    shown = _snapshot(repo, config, tmp_path / "home")
    assert "untracked.txt" in shown
    assert "second" in shown and "first" in shown
