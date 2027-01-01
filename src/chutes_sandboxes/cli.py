"""``chutes-sandboxes``: attested sandboxes from the terminal.

    chutes-sandboxes run python:3.12-slim -- python -c 'print(6 * 7)'

``commands`` does the work. This module reads the command line and prints. Standard output has the
result alone, with ``--json`` as one document, and everything else goes to standard error.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import importlib
import json
import os
import re
import shlex
import signal
import socket
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any, NoReturn, TextIO

from chutes_sandboxes import __version__, commands
from chutes_sandboxes.client import TEE_CHOICES, SandboxClient
from chutes_sandboxes.commands import Answer, CommandError, cost_text, span
from chutes_sandboxes.credentials import COMMAND, bearer_name
from chutes_sandboxes.hints import EXTRAS_INSTALL
from chutes_sandboxes.kept import ENDED_STATES, LONGEST_SECONDS, SANDBOX_ID
from chutes_sandboxes.lifecycle import DEFAULT_LIFETIME

PROG = COMMAND
# The package's other commands: the word, and the module whose ``main`` takes the rest of the line.
MODULES = {
    "images": "chutes_sandboxes.images",
    "verify": "chutes_sandboxes.verify",
    "models": "chutes_sandboxes.models",
    "batch": "chutes_sandboxes.batch",
    "verify-batch": "chutes_sandboxes.verify_batch",
    "openshell": "chutes_sandboxes.openshell",
    "e2ee": "chutes_sandboxes.e2ee_serve",
}
OFFLINE = ("verify", "verify-batch")
_MODULE_HELP = {
    "images": "your own images: import, upload, list, delete",
    "verify": "check an evidence export on this computer",
    "models": "check a model before a run",
    "batch": "batches of hosted runs",
    "verify-batch": "check a fetched batch on this computer",
    "openshell": "sandboxes under an OpenShell policy",
    "e2ee": "the local gateway to Chutes TEE models",
}
# The commands that exit with the code of the command inside, and what they exit with without one.
INSIDE, NO_RESULT = ("run", "exec", "wait"), 125
SKILL_FOLDERS = (".claude/skills", ".agents/skills")
_TIME = re.compile(r"([0-9]{1,6})([smh]?)")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600}


# ------------------------------------------------------------------------------------- output


def say(text: str) -> None:
    # A reader that has gone away must not end the work, or a delete on the way out.
    with contextlib.suppress(OSError):
        print(text, file=sys.stderr, flush=True)


def _write(stream: TextIO, data: bytes) -> None:
    try:
        stream.buffer.write(data)
        stream.flush()
    except BrokenPipeError:  # the reader has enough, as in `| head`
        # Python flushes the stream once more at its end.
        os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())


def _print(text: str) -> None:
    _write(sys.stdout, f"{text}\n".encode())


def _table(rows: Sequence[Sequence[str]]) -> str:
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in rows
    )


# ------------------------------------------------------------------------------ the arguments


def _duration(least: int = 1, most: int = LONGEST_SECONDS) -> Callable[[str], int]:
    def seconds(text: str) -> int:
        match = _TIME.fullmatch(text)
        if match is None:
            raise argparse.ArgumentTypeError(f"{text!r} is not a time such as 90s, 10m or 2h")
        value = int(match[1]) * _UNITS[match[2]]
        if not least <= value <= most:
            raise argparse.ArgumentTypeError(f"{text!r} is not from {span(least)} to {span(most)}")
        return value

    return seconds


def _variable(text: str) -> tuple[str, str]:
    name, equals, value = text.partition("=")
    if not name or not equals:
        raise argparse.ArgumentTypeError("write NAME=VALUE")
    return name, value


def _local(text: str) -> Path:
    # A shell leaves the ~ of PATH:~/file as it is.
    return Path(text).expanduser() if text == "~" or text.startswith("~/") else Path(text)


def _upload(text: str) -> tuple[Path, str]:
    local, colon, remote = text.rpartition(":")
    if not colon:
        # Absolute, so that . has a name to go under.
        return Path(os.path.abspath(_local(text))), "./"
    if not local or not remote:
        raise argparse.ArgumentTypeError(f"{text!r} is not LOCAL or LOCAL:PATH")
    return _local(local), remote


def _download(text: str) -> tuple[str, Path]:
    remote, colon, local = text.rpartition(":")
    if not colon:
        return text, Path()
    if not local or not remote:
        raise argparse.ArgumentTypeError(f"{text!r} is not PATH or PATH:LOCAL")
    return remote, _local(local)


def _id(text: str) -> str:
    if not SANDBOX_ID.fullmatch(text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a sandbox's id. {PROG} ps lists them")
    return text


def _remote(text: str) -> tuple[str, str] | None:
    """``ID:PATH`` as its two parts; ``None`` for a name on this computer."""
    sandbox_id, _, path = text.partition(":")
    return (sandbox_id, path) if path and SANDBOX_ID.fullmatch(sandbox_id) else None


def _parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog=PROG,
        description="Attested sandboxes, each in a confidential VM of its own.",
        allow_abbrev=False,
    )
    top.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    words = top.add_subparsers(dest="word", required=True, metavar="COMMAND")

    def add(word: str, does: str, usage: str, json: bool = True) -> argparse.ArgumentParser:
        command = words.add_parser(
            word,
            help=does,
            description=does[0].upper() + does[1:] + ".",
            usage=f"{PROG} {word} {usage}".rstrip(),
            allow_abbrev=False,
        )
        command.set_defaults(parser=command)
        if json:
            command.add_argument("--json", action="store_true", help="answer with a JSON document")
        return command

    def starts(command: argparse.ArgumentParser) -> None:
        command.add_argument("image", metavar="IMAGE", help="such as python:3.12-slim")
        command.add_argument(
            "--allow",
            action="append",
            default=[],
            metavar="HOST",
            help="a host it may reach on ports 80 and 443, also *.suffix or * (repeat)",
        )
        command.add_argument("--tee", choices=TEE_CHOICES, help="default: any")

    def runs(command: argparse.ArgumentParser) -> None:
        command.add_argument(
            "--env",
            action="append",
            default=[],
            type=_variable,
            metavar="NAME=VALUE",
            help="a variable for the command (repeat)",
        )
        command.add_argument("--workdir", metavar="DIR", help="default: the image's own")

    one = add(
        "run",
        "run one command in a new sandbox, delete the sandbox and check it",
        "IMAGE [options] -- COMMAND [ARG]...",
    )
    starts(one)
    runs(one)
    one.add_argument(
        "--upload",
        action="append",
        default=[],
        type=_upload,
        metavar="LOCAL[:PATH]",
        help="copy a file or directory in first, by default under its own name in the working "
        "directory (repeat)",
    )
    one.add_argument(
        "--download",
        action="append",
        default=[],
        type=_download,
        metavar="PATH[:LOCAL]",
        help="copy a file or directory out after the command, by default under its own name in "
        "the current directory. Replaces a local file (repeat)",
    )
    one.add_argument(
        "--timeout",
        type=_duration(most=commands.LONGEST_RUN),
        default=DEFAULT_LIFETIME,
        metavar="TIME",
        help="stop the command after this long, such as 20m (default: 2h)",
    )

    stays = add("create", "start a sandbox that stays, and print its id", "IMAGE [options]")
    starts(stays)
    stays.add_argument(
        "--ttl",
        type=_duration(least=60),
        default=DEFAULT_LIFETIME,
        metavar="TIME",
        help="it ends by itself after this long (default: 2h)",
    )

    inside = add("exec", "run a command in a sandbox", "ID [options] -- COMMAND [ARG]...")
    inside.add_argument("id", type=_id, metavar="ID")
    runs(inside)
    until = inside.add_mutually_exclusive_group()
    until.add_argument(
        "--timeout", type=_duration(), metavar="TIME", help="stop the command after this long"
    )
    until.add_argument(
        "--detach", action="store_true", help="print a process id while the command goes on"
    )

    ended = add("wait", "wait for the result of exec --detach", "ID PROCESS [--timeout TIME]")
    ended.add_argument("id", type=_id, metavar="ID")
    ended.add_argument("process", metavar="PROCESS")
    ended.add_argument(
        "--timeout",
        type=_duration(),
        default=600,
        metavar="TIME",
        help="stop waiting after this long (default: 10m)",
    )

    copy = add("cp", "copy a file or directory in or out", "SOURCE TARGET")
    copy.add_argument("source", metavar="SOURCE", help="ID:PATH, or a path on this computer")
    copy.add_argument("target", metavar="TARGET", help="the other of the two")

    listed = add("ps", "list the running sandboxes and what they cost", "[--all]")
    listed.add_argument("--all", action="store_true", help="also those that ended in 25 hours")

    gone = add("rm", "delete sandboxes and check them", "ID...")
    gone.add_argument("ids", nargs="+", type=_id, metavar="ID")

    proof = add("evidence", "save a deleted sandbox's evidence", "ID FILE")
    proof.add_argument("id", type=_id, metavar="ID")
    proof.add_argument("file", type=_local, metavar="FILE")

    add("login", "sign in to vms.chutes.ai through a browser", "", json=False)
    add("logout", "revoke and remove the key of login", "", json=False)
    add("mcp", "serve these commands to a coding agent (MCP)", "", json=False)
    guide = add(
        "skill", "print the guide for coding agents, or install it", "[install]", json=False
    )
    guide.add_argument("action", nargs="?", choices=["install"])
    for word, does in _MODULE_HELP.items():
        command = words.add_parser(word, add_help=False, help=does)
        command.set_defaults(parser=command)
    return top


def _parsed(words: list[str]) -> argparse.Namespace:
    """The arguments. What stands after ``--`` is the command of ``run`` and ``exec``, as it is."""
    takes = words[:1] in (["run"], ["exec"])
    cut = words.index("--") if takes and "--" in words else len(words)
    args, unknown = _parser().parse_known_args(words[:cut])
    if takes:
        args.command = words[cut + 1 :]
        if not args.command:
            what = "python:3.12-slim" if args.word == "run" else args.id
            args.parser.error(
                f"put the command after --, as in: {PROG} {args.word} {what} -- python -V"
            )
    if unknown:
        args.parser.error(f"unrecognized arguments: {' '.join(unknown)}")
    if args.word == "cp" and (_remote(args.source) is None) == (_remote(args.target) is None):
        args.parser.error("one of SOURCE and TARGET is ID:PATH, the other a path on this computer")
    return args


# ------------------------------------------------------------------- each command, and its text


async def _run(client: SandboxClient, args: argparse.Namespace) -> Answer:
    return await commands.run(
        client,
        args.image,
        args.command,
        allow=args.allow,
        env=dict(args.env),
        workdir=args.workdir,
        timeout=args.timeout,
        tee=args.tee,
        upload=args.upload,
        download=args.download,
        say=say,
    )


def _show_run(args: argparse.Namespace, answer: Answer) -> None:
    _show_output(args, answer)
    for path in answer.document["missing"]:
        say(f"there is no {path} in the sandbox")
    say(f"Deleted and checked{cost_text(answer.document)}")


def _show_output(args: argparse.Namespace, answer: Answer) -> None:
    _write(sys.stderr, answer.stderr)
    _write(sys.stdout, answer.stdout)
    for name, data in (("stdout", answer.stdout), ("stderr", answer.stderr)):
        if answer.document[f"{name}_truncated"]:
            say(f"{name} is longer and cut after {len(data):,} bytes")


async def _create(client: SandboxClient, args: argparse.Namespace) -> Answer:
    return await commands.create(
        client, args.image, allow=args.allow, ttl=args.ttl, tee=args.tee, say=say
    )


async def _exec(client: SandboxClient, args: argparse.Namespace) -> Answer:
    env = dict(args.env)
    if args.detach:
        return await commands.start(client, args.id, args.command, env=env, workdir=args.workdir)
    return await commands.exec_(
        client,
        args.id,
        args.command,
        env=env,
        workdir=args.workdir,
        timeout=args.timeout,
        say=say,
    )


def _show_exec(args: argparse.Namespace, answer: Answer) -> None:
    if not args.detach:
        _show_output(args, answer)
        return
    process, log = answer.document["process"], answer.document["log"]
    _print(process)
    say(f"Its result: {PROG} wait {args.id} {process}")
    say(f"Its output so far: {PROG} exec {args.id} -- cat {log}")


async def _wait(client: SandboxClient, args: argparse.Namespace) -> Answer:
    return await commands.wait(client, args.id, args.process, timeout=args.timeout)


async def _cp(client: SandboxClient, args: argparse.Namespace) -> Answer:
    if (there := _remote(args.target)) is not None:
        return await commands.upload(client, there[0], _local(args.source), there[1])
    source = _remote(args.source)
    assert source is not None
    return await commands.download(client, *source, _local(args.target))


def _show_cp(args: argparse.Namespace, answer: Answer) -> None:
    if links := answer.document["links_left_out"]:
        say(f"{links} {'link was' if links == 1 else 'links were'} left out")


async def _ps(client: SandboxClient, args: argparse.Namespace) -> Answer:
    return await commands.list_(client, ended=args.all)


def _show_ps(args: argparse.Namespace, answer: Answer) -> None:
    listed = answer.document
    if listed["items"]:
        head = ("ID", "IMAGE", "STATE", "TEE", "ENDS IN", "PER HOUR", "SO FAR", "FROM")
        _print(_table([head, *map(_row, listed["items"])]))
    hourly = listed["hourly_usd"]
    say(f"{listed['running']} running" + (f", ${hourly:.4f} an hour together" if hourly else ""))
    if hosted := listed["hosted_run_sandboxes"]:
        say(
            "1 more belongs to a hosted run, which ends it"
            if hosted == 1
            else f"{hosted} more belong to hosted runs, which end them"
        )


def _row(item: Mapping[str, Any]) -> list[str]:
    left = None
    ends = commands.moment(item["ends_at"])
    if ends is not None and item["state"] not in ("closing", *ENDED_STATES):
        left = span((ends - datetime.now(UTC)).total_seconds())
    price, cost = (
        None if usd is None else f"${usd:.4f}" for usd in (item["hourly_usd"], item["cost_usd"])
    )
    image = (item["image"] or "").split("@")[0]
    made = {True: "here", False: "elsewhere"}.get(item["made_here"])
    cells = (item["id"], image, item["state"], item["tee"], left, price, cost, made)
    return [cell or "-" for cell in cells]


async def _rm(client: SandboxClient, args: argparse.Namespace) -> Answer:
    return await commands.delete(client, args.ids, say=say)


def _show_rm(args: argparse.Namespace, answer: Answer) -> None:
    for item in answer.document["items"]:
        if "error" in item:
            say(f"{PROG} rm: {item['error']['message']}")


async def _evidence(client: SandboxClient, args: argparse.Namespace) -> Answer:
    return await commands.evidence(client, args.id, args.file, say=say)


def _show_evidence(args: argparse.Namespace, answer: Answer) -> None:
    _print(answer.document["path"])
    say(f"Check it with: {PROG} verify {shlex.quote(answer.document['path'])}")


_WORK: dict[
    str,
    tuple[
        Callable[[SandboxClient, argparse.Namespace], Awaitable[Answer]],
        Callable[[argparse.Namespace, Answer], None],
    ],
] = {
    "run": (_run, _show_run),
    "create": (_create, lambda args, answer: _print(answer.document["id"])),
    "exec": (_exec, _show_exec),
    "wait": (_wait, _show_output),
    "cp": (_cp, _show_cp),
    "ps": (_ps, _show_ps),
    "rm": (_rm, _show_rm),
    "evidence": (_evidence, _show_evidence),
}


# -------------------------------------------------------------------------------- the program


def _require_sockets() -> None:
    """Refuse a shell that lets no program make a socket, as Codex's shell sandbox does: asyncio
    would wait there for ever."""
    try:
        socket.socket(socket.AF_INET).close()
    except PermissionError:
        raise CommandError(
            "transport_error",
            "this shell may not use the network. Run the command outside its sandbox",
            exit_code=commands.PLATFORM,
        ) from None


def _finish[T](work: Awaitable[T]) -> T:
    """``work``'s result. Ctrl-C, SIGTERM and SIGHUP cancel it, and it cleans up before this ends
    with 130, 143 or 129. A second signal changes nothing, so it cuts no delete short."""
    signals: list[int] = []

    async def watched() -> T:
        loop, task = asyncio.get_running_loop(), asyncio.current_task()
        assert task is not None

        def stop(number: int) -> None:
            signals.append(number)
            if len(signals) == 1:
                task.cancel()

        for number in commands.STOPS:
            if signal.getsignal(number) is not signal.SIG_IGN:  # as nohup sets it
                loop.add_signal_handler(number, stop, number)
        return await work

    try:
        return asyncio.run(watched())
    except (asyncio.CancelledError, KeyboardInterrupt):
        error = CommandError("stopped", "Stopped")
    except CommandError as exc:
        error = exc
    if signals or error.code == "stopped":
        raise _Stopped(error, 128 + (signals or [signal.SIGINT])[0])
    raise error


class _Stopped(Exception):
    """A signal ended the work."""

    def __init__(self, error: CommandError, exit_code: int) -> None:
        super().__init__(error.message)
        self.error, self.exit_code = error, exit_code
        if error.code == "stopped":
            error.exit_code = exit_code


def _failed(word: str, error: CommandError, *, as_json: bool) -> None:
    if as_json:
        say(json.dumps(error.document(word)))
        return
    line = f"{PROG} {word}: {error.message}"
    if error.checked is not None:
        say(f"Deleted and checked{cost_text(error.checked.document)}")
        _show_aside(error.checked)
        say(line)
        return
    if error.unchecked is None:
        say(line)
        return
    if error.code != "delete_failed":
        say(line)
    say("The output of the unchecked sandbox follows")
    _show_aside(error.unchecked)
    if error.code == "delete_failed":  # what is left to do stands last
        say(line)


def _show_aside(answer: Answer) -> None:
    """A command's output on standard error, because its command line has failed. What is said next
    begins a line of its own."""
    data = answer.stderr + answer.stdout
    _write(sys.stderr, data if data.endswith(b"\n") or not data else data + b"\n")


async def _sandboxes(args: argparse.Namespace) -> Answer:
    async with commands.connected() as client:
        return await _WORK[args.word][0](client, args)


def _exit_code(document: Mapping[str, Any]) -> int:
    if "exit_code" in document:
        return int(document["exit_code"])
    codes = [item["error"]["exit_code"] for item in document.get("items", ()) if "error" in item]
    return commands.UNVERIFIED if commands.UNVERIFIED in codes else max(codes, default=0)


def _module(word: str, rest: list[str]) -> int:
    """Hand the line to a module's own command, whose texts then name ``word``."""
    try:
        if word not in OFFLINE and not {"-h", "--help"}.intersection(rest):
            _require_sockets()
        module = importlib.import_module(MODULES[word])
        module.PROG = f"{PROG} {word}"  # type: ignore[attr-defined]
        return int(module.main(rest))
    except CommandError as exc:
        _failed(word, exc, as_json=False)
        return exc.exit_code
    except ModuleNotFoundError as exc:
        if exc.name is None or exc.name.startswith(__package__):
            raise
        say(
            f"{PROG} {word}: this needs the Python package {exc.name}, which comes with the verify "
            f"extra. Install it with: {EXTRAS_INSTALL}"
        )
        return 2


def main(argv: list[str] | None = None) -> int:
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:  # closed by the caller, as `2>&-` does
            setattr(sys, name, open(os.devnull, "w"))
    words = list(sys.argv[1:] if argv is None else argv)
    if words and words[0] in MODULES:
        return _module(words[0], words[1:])
    args = _parsed(words)
    as_json = getattr(args, "json", False)
    try:
        if args.word == "skill":
            _skill(install=args.action == "install")
            return 0
        _require_sockets()
        if args.word == "mcp":
            from chutes_sandboxes import mcp_server

            return mcp_server.main()
        if args.word in ("login", "logout"):
            _finish(_login() if args.word == "login" else _logout())
            return 0
        answer = _finish(_sandboxes(args))
        if as_json:
            _print(json.dumps(answer.document))
        else:
            _WORK[args.word][1](args, answer)
        return _exit_code(answer.document)
    except _Stopped as stopped:
        _failed(args.word, stopped.error, as_json=as_json)
        return stopped.exit_code
    except Exception as exc:  # noqa: BLE001 - none may look like the exit code of a command
        error = commands.command_error(exc)
        _failed(args.word, error, as_json=as_json)
        return NO_RESULT if args.word in INSIDE else error.exit_code


# ------------------------------------------------------------------- the sign-in and the guide


async def _login() -> None:
    from chutes_sandboxes import login

    try:
        facts = await login.login(say)
    except login.LoginFailed as exc:
        _refuse(exc)
    name = f" as {facts['username']}" if facts["username"] else ""
    say(f"Signed in{name} until {facts['expires_at'][:10]}. The key is in {facts['file']}")
    if variable := bearer_name():
        say(f"{variable} is set and comes before this key")


async def _logout() -> None:
    from chutes_sandboxes import login

    try:
        say(await login.logout())
    except login.LoginFailed as exc:
        _refuse(exc)


def _refuse(exc: Any) -> NoReturn:
    fallback = commands.PLATFORM
    if exc.status is not None and exc.status < 500:
        fallback = commands.EXIT_STATUSES.get(exc.status, 1)
    number = commands.EXIT_CODES.get(exc.code, fallback)
    raise CommandError(exc.code, str(exc), exit_code=number) from None


def guide() -> str:
    return resources.files("chutes_sandboxes").joinpath("data/SKILL.md").read_text("utf-8")


def _skill(*, install: bool) -> None:
    """Print the guide for coding agents, or write it where Claude Code and Codex read theirs."""
    if not install:
        _write(sys.stdout, guide().encode())
        return
    paths = [Path.home() / folder / PROG / "SKILL.md" for folder in SKILL_FOLDERS]
    for path in paths:
        if path.exists() and not re.search(rf"^name: *{PROG}$", path.read_text("utf-8"), re.M):
            raise CommandError("destination_exists", f"{path} is another skill's. Move it first")
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(guide(), "utf-8")
        _print(str(path))


if __name__ == "__main__":
    raise SystemExit(main())
