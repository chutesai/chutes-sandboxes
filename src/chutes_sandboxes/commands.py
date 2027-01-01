"""What ``chutes-sandboxes`` and its MCP server do with sandboxes.

Each function answers a document, with a command's output beside it as bytes, or raises
``CommandError``. The command line (``cli``) prints them and the MCP server (``mcp_server``) returns
them, so that both make the same checks: nothing runs in a sandbox before its attestation is
verified, and a sandbox's end is held to its transcript (``kept``).

A cancelled ``run`` or ``create`` deletes its sandbox and a cancelled ``exec`` ends its command
before the error ``stopped`` leaves.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import math
import os
import signal
import tarfile
from collections.abc import AsyncIterator, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from chutes_sandboxes import credentials, errors, hints
from chutes_sandboxes.archives import ArchiveRefused, safe_extract, sandbox_path
from chutes_sandboxes.client import (
    SHARED_VM,
    ApiError,
    SandboxClient,
    SavedExport,
    TransportFailure,
    requested_tee,
)
from chutes_sandboxes.credentials import (
    ALLOW_ENV,
    COMMAND,
    HOLDER,
    SITE_API_URL,
    URL_ENV,
    BearerUnavailable,
    SecretEnvRefused,
    default_address,
    environ_bearer,
    refuse_secret_env,
    saved_key,
)
from chutes_sandboxes.kept import (
    ENDED_STATES,
    LONGEST_SECONDS,
    Download,
    KeptSandbox,
    Record,
    Say,
    known_id,
    own_name,
)
from chutes_sandboxes.lifecycle import DEFAULT_LIFETIME, CommandResult, shielded

SCHEMA = "chutes.cli.v1"
# What the sandbox of ``run`` lives longer than its command may, for the copies and the check.
RUN_MARGIN = 900
# A sandbox is charged until its VM is gone. That takes about half a minute after its end.
REMOVAL_SECONDS = 60
LONGEST_RUN = LONGEST_SECONDS - RUN_MARGIN
SLOW_SECONDS = 10.0
EVIDENCE_SECONDS, EVIDENCE_POLL_SECONDS = 180.0, 3.0
# What ends a command early, after its clean-up.
STOPS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
TEE_NAMES = {"tdx": "Intel TDX", "sev-snp": "AMD SEV-SNP"}
UNCHECKED = ". Do not use its results"
NONE_LEFT = "No sandbox is left"
NOTHING_CHECKED = "The sandbox is deleted and nothing was checked"
NETWORK_FORM = "--allow pypi.org --allow files.pythonhosted.org"
LOOK = f"Look with: {COMMAND} ps"
# This computer's running programs and devices. A program's environment there can hold a key.
NOT_FILES = ("/proc", "/sys", "/dev")

USAGE, UNVERIFIED, PLATFORM = 2, 10, 12
_CODES = {
    USAGE: "usage invalid_request egress_policy_invalid secret_env_refused payload_too_large "
    "archive_refused path_refused confirmation_required image_not_allowed image_ambiguous",
    3: "unauthorized token_revoked key_invalid key_expired key_revoked",
    4: "forbidden key_scope_missing key_account_not_admitted run_owned_sandbox edge_blocked "
    "access_denied",
    5: "sandbox_not_found file_not_found process_not_found output_not_found not_found",
    6: "sandbox_not_running transcript_full evidence_not_final destination_exists",
    7: "chutes_balance_required",
    8: "wait_timeout expired_token",
    9: "capacity_unavailable sandbox_quota_exceeded account_sandbox_cap tee_not_offered",
    11: "rate_limited api_key_rate_limited too_many_operations",
    PLATFORM: "price_unavailable delete_failed",
}
EXIT_CODES = {code: number for number, codes in _CODES.items() for code in codes.split()}
EXIT_STATUSES = {401: 3, 402: 7, 403: 4, 404: 5, 409: 6, 429: 11}
# How the client names a refusal without the API's own error code.
_BARE_CODES = {f"http_{status}": number for status, number in EXIT_STATUSES.items()}


def quiet(text: str) -> None:
    """Say nothing."""


@dataclass(frozen=True)
class Answer:
    document: dict[str, Any]
    stdout: bytes = b""
    stderr: bytes = b""


class CommandError(Exception):
    """A command without a result. ``unchecked`` is what ``run`` got from a sandbox that then
    failed its check, ``checked`` what it got when a download failed after the check had passed.
    ``unsettled`` is the body and the key of a create that may have made a sandbox."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        exit_code: int | None = None,
        retryable: bool = False,
        **details: Any,
    ) -> None:
        super().__init__(message)
        self.code, self.message, self.retryable = code, message, retryable
        self.exit_code = EXIT_CODES.get(code, 1) if exit_code is None else exit_code
        self.request_id: str | None = None
        self.details = {name: value for name, value in details.items() if value is not None}
        self.unchecked: Answer | None = None
        self.checked: Answer | None = None
        self.unsettled: tuple[dict[str, Any], str] | None = None

    def fields(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "exit_code": self.exit_code,
            "request_id": self.request_id,
            "details": self.details or None,
        }

    def document(self, command: str) -> dict[str, Any]:
        return {"schema": SCHEMA, "ok": False, "command": command, "error": self.fields()}


def command_error(exc: BaseException, client: SandboxClient | None = None) -> CommandError:
    """``exc`` as a ``CommandError``. The number comes from the code, else from the error's class,
    else from the HTTP status."""
    if isinstance(exc, CommandError):
        return exc
    if isinstance(exc, errors.ChutesSandboxError):
        kind = _BARE_CODES.get(exc.error_code, USAGE)
        if isinstance(exc, errors.ChutesScoredFailure):
            kind = UNVERIFIED
        elif isinstance(exc, errors.ChutesPlatformFault):
            kind = PLATFORM
        number = EXIT_CODES.get(exc.error_code, kind)
        error = CommandError(
            exc.error_code,
            exc.message or exc.error_code,
            exit_code=number,
            retryable=exc.retryable or number == 11,
        )
        error.request_id = exc.request_id
        error.details = {**exc.details}
        if exc.sandbox_id is not None:
            error.details["sandbox_id"] = exc.sandbox_id
        return error
    if isinstance(exc, ApiError):
        fallback = PLATFORM if exc.status >= 500 else EXIT_STATUSES.get(exc.status, USAGE)
        text = hints.refused(exc, client) if client is not None else exc.message or str(exc)
        if not exc.message and exc.status != 401 and not hints.api_answered(exc):
            text = hints.another_server(exc.status)
        error = CommandError(
            exc.error_code,
            text,
            exit_code=EXIT_CODES.get(exc.error_code, fallback),
            retryable=exc.retryable or exc.status >= 500,
        )
        error.request_id, error.details = exc.request_id, {**exc.details}
        return error
    if isinstance(exc, TransportFailure):
        text = hints.unreachable(exc.reason)
        return CommandError("transport_error", text, exit_code=PLATFORM, retryable=True)
    if isinstance(exc, BearerUnavailable):
        return CommandError("unauthorized", str(exc))
    if isinstance(exc, SecretEnvRefused):
        return CommandError("secret_env_refused", str(exc))
    if isinstance(exc, ArchiveRefused):
        return CommandError("archive_refused", str(exc))
    if isinstance(exc, ValueError | OSError):
        return CommandError("invalid_request", str(exc))
    return CommandError("unexpected_error", f"{type(exc).__name__}: {exc}")


@contextlib.contextmanager
def _about(client: SandboxClient, sandbox_id: str) -> Iterator[None]:
    """The API's refusals in the block name the sandbox."""
    try:
        yield
    except (ApiError, TransportFailure) as exc:
        error = command_error(exc, client)
        error.details["sandbox_id"] = sandbox_id
        raise error from exc


async def _found(client: SandboxClient, sandbox_id: str, workdir: str | None = None) -> KeptSandbox:
    with _about(client, sandbox_id):
        return await KeptSandbox.find(client, sandbox_id, workdir=workdir)


@contextlib.asynccontextmanager
async def connected() -> AsyncIterator[SandboxClient]:
    """A client for one command. Its errors leave as ``CommandError``."""
    client: SandboxClient | None = None
    try:
        given = HOLDER.token() or environ_bearer()
        if not os.environ.get(URL_ENV) and default_address(given) is None:
            raise CommandError(
                "invalid_request",
                f"set {URL_ENV} to your site's sandbox API: this token is not one of vms.chutes.ai",
            )
        client = SandboxClient()
        client.bearer()
        yield client
    except Exception as exc:  # noqa: BLE001 - command_error names each kind
        raise command_error(exc, client) from exc
    finally:
        if client is not None:
            with contextlib.suppress(asyncio.CancelledError):  # nothing is left to stop
                await shielded(client.aclose())


def document(
    command: str, kind: str, id: str | None, *, ok: bool = True, **fields: Any
) -> dict[str, Any]:
    return {"schema": SCHEMA, "ok": ok, "command": command, "kind": kind, "id": id, **fields}


# --------------------------------------------------------------------------- before a request


def holds(path: Path, folder: Path) -> bool:
    """Whether ``path`` is ``folder``, is in it or holds it, also through a link or by another
    spelling of a name."""
    here, there = (Path(os.path.realpath(which)) for which in (path, folder))

    def same(one: Path, other: Path) -> bool:
        try:
            return one.samefile(other)
        except OSError:  # one of them doesn't exist
            return one == other

    return any(same(part, there) for part in (here, *here.parents)) or any(
        same(part, here) for part in there.parents
    )


def _uploadable(local: Path) -> None:
    with contextlib.suppress(RuntimeError):  # no home folder, so no key in it
        if holds(local, credentials.folder().parent):
            raise CommandError(
                "path_refused",
                f"{local} holds this computer's key for sandboxes. Name the files you need",
            )
    if any(holds(local, Path(folder)) for folder in NOT_FILES):
        raise CommandError("path_refused", f"nothing in {', '.join(NOT_FILES)} is copied: {local}")
    if not (local.is_file() or local.is_dir()):
        raise CommandError("invalid_request", f"there is no file or directory {local}")


def _guard(client: SandboxClient, argv: Sequence[str], env: Mapping[str, str]) -> None:
    """Refuse this computer's secrets in a variable, and in the command too: a shell puts ``$KEY``
    into the command, and the sandbox's signed transcript keeps it."""
    bearer, saved = client.bearer(), saved_key(SITE_API_URL)
    registered = [saved[0]] if saved else []
    refuse_secret_env(env, bearer=bearer, registered=registered)

    def words(text: str) -> str:
        return " ".join(text.split())

    command = " ".join(argv)
    # A shell splits a value of several lines at its line ends when it stands unquoted.
    split = {name: words(value) for name, value in os.environ.items()}
    try:
        for text, environ in ((command, None), (words(command), split)):
            refuse_secret_env(
                {"command": text}, bearer=bearer, registered=registered, environ=environ
            )
    except SecretEnvRefused as exc:
        keeps = "and the sandbox's signed transcript keeps every command"
        if not exc.holders:
            text = f"the command holds this computer's key for sandboxes, {keeps}"
        else:
            text = (
                f"the command holds the value of {', '.join(exc.holders)}, {keeps}. Name the "
                f"variable in {ALLOW_ENV} to send it"
            )
        raise CommandError("secret_env_refused", text) from None


def _directory(workdir: str | None) -> str | None:
    return None if workdir is None else sandbox_path(workdir, root=True)


# ------------------------------------------------------------------------------ what it costs


async def _prices(client: SandboxClient, tee: str) -> dict[str, float] | None:
    """USD an hour for each TEE a start may get. ``None`` on another address than the site's, where
    no price is known. An answer of the site's without a price stops the start."""
    if httpx.URL(client.base_url) != httpx.URL(SITE_API_URL):  # in any spelling of the host
        return None
    try:
        hourly = await client.hourly_prices()
    except TransportFailure as exc:
        if not exc.sent:  # no connection to the site, which a text on its price would hide
            raise
        hourly = {}
    except ApiError as exc:
        if exc.status in (401, 403):
            raise
        hourly = {}
    hourly = {name: usd for name, usd in hourly.items() if tee in ("any", name)}
    if not hourly:
        raise CommandError(
            "price_unavailable",
            "the site did not say what a sandbox costs, so none was started. Try again",
            retryable=True,
        )
    return hourly


async def _known_prices(client: SandboxClient) -> dict[str, float]:
    """The prices for what is already there: none when they can't be read."""
    try:
        return await _prices(client, "any") or {}
    except (CommandError, ApiError, TransportFailure):
        return {}


def tee_name(tee: Any) -> str:
    return TEE_NAMES.get(str(tee), str(tee))


def _hourly(view: Mapping[str, Any], prices: Mapping[str, float] | None) -> float | None:
    """A Shared VM's sandbox has no price of its own."""
    if (view.get("boundary") or {}).get("mode") == SHARED_VM:
        return None
    return (prices or {}).get(str(view.get("tee_type")))


def moment(text: Any) -> datetime | None:
    """A time of the site's, ``None`` for one that can't be read or names no zone."""
    try:
        found = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return found if found.tzinfo is not None else None


def _usd(hourly: float | None, began: Any, ended: datetime | None) -> float | None:
    """What the time from ``began`` to ``ended`` costs."""
    start = moment(began)
    if hourly is None or start is None or ended is None:
        return None
    return round(hourly * max(0.0, (ended - start).total_seconds()) / 3600, 4)


def _final_cost(view: Mapping[str, Any], prices: Mapping[str, float] | None) -> dict[str, Any]:
    """The fields of a deleted sandbox's cost. The service charges from ``created_at`` to
    ``ended_at``, which it sets once the VM is gone: until then ``cost_usd`` is ``None``."""
    hourly = _hourly(view, prices)
    cost = _usd(hourly, view.get("created_at"), moment(view.get("ended_at")))
    return {"hourly_usd": hourly, "cost_usd": cost}


def cost_text(document: Mapping[str, Any]) -> str:
    if document["cost_usd"] is not None:
        return f". It cost about ${document['cost_usd']:.4f}"
    if document["hourly_usd"] is None:
        return ""
    return f". In half a minute this shows what it cost: {COMMAND} ps --all"


def span(seconds: float) -> str:
    """``45 s``, ``52 min``, ``2 h`` or ``1 h 30 min``."""
    whole = max(0, int(seconds))
    if whole < 60:
        return f"{whole} s"
    hours, minutes = divmod(whole // 60, 60)
    return " ".join(
        part for part in (f"{hours} h" * bool(hours), f"{minutes} min" * bool(minutes)) if part
    )


# ----------------------------------------------------------------------------- start and end


@contextlib.contextmanager
def _later(seconds: float, say: Say, text: str) -> Iterator[None]:
    """Say ``text`` when the block takes longer than ``seconds``."""
    timer = asyncio.get_running_loop().call_later(seconds, say, text)
    try:
        yield
    finally:
        timer.cancel()


async def _start(box: KeptSandbox, prices: Mapping[str, float] | None) -> None:
    if prices and len(prices) == 1:  # none starts on a TEE without a price
        box.config = replace(box.config, tee=next(iter(prices)))
    config = box.config
    each = sorted((usd, tee_name(tee)) for tee, usd in (prices or {}).items())
    price = " or ".join(f"${usd:.4f} ({name})" for usd, name in each)
    box.say(f"Starting {config.image}" + (f" at {price} an hour" if price else ""))
    try:
        await box.start()
    except errors.ChutesSandboxError as exc:
        error = command_error(exc)
        if box.create_unresolved:
            error.message = f"the site did not say whether a sandbox was made. {LOOK}"
            error.exit_code, error.retryable = UNVERIFIED, False
        elif exc.error_code == "start_failed" and config.workdir is not None:
            error = CommandError(
                "invalid_request", f"{config.workdir} can't be made in the sandbox"
            )
        raise error from None
    box.say(
        f"Started {box.sandbox_id} on {tee_name(box.view.get('tee_type'))}, attestation verified"
    )


async def _discard(box: KeptSandbox, unchecked: Answer | None = None) -> None:
    """Delete the box's sandbox, if it has one, even when this is cancelled meanwhile. A failed
    delete is raised before anything else."""
    left: BaseException | None = None
    try:
        await shielded(box.discard())
    except (errors.ChutesSandboxError, asyncio.CancelledError) as exc:
        left = exc
    if not box.gone:
        error = _delete_failed(str(box.sandbox_id))
        error.unchecked = unchecked
        raise error from None
    if left is not None:
        raise left


def _delete_failed(sandbox_id: str) -> CommandError:
    return CommandError(
        "delete_failed",
        f"{sandbox_id} could not be deleted and may still run. Try again with: "
        f"{COMMAND} rm {sandbox_id}",
        retryable=True,
        sandbox_id=sandbox_id,
    )


async def _undo(box: KeptSandbox, exc: BaseException, stopped: str) -> BaseException:
    """Delete the box's sandbox after ``exc``, and answer the error to raise: ``stopped`` for a
    cancellation."""
    try:
        await _discard(box)
    except asyncio.CancelledError as cut:
        exc = cut
    _forget(box)
    error = _stopped(box, stopped) if isinstance(exc, asyncio.CancelledError) else exc
    if box.create_unresolved and isinstance(error, CommandError):
        assert box._create_body is not None and box._create_key is not None
        error.unsettled = (box._create_body, box._create_key)
    return error


def _forget(box: KeptSandbox) -> None:
    if box.record is not None:
        box.record.forget()


def _stopped(box: KeptSandbox, text: str) -> CommandError:
    if box.create_unresolved:
        text = f"The site did not say whether a sandbox was made. {LOOK}"
    elif box.sandbox_id is None:
        text = NONE_LEFT
    return CommandError("stopped", f"Stopped. {text}", sandbox_id=box.sandbox_id)


async def _execute(
    box: KeptSandbox, argv: list[str], env: Mapping[str, str], timeout: int | None, say: Say
) -> CommandResult:
    box.preparing = False
    with _later(SLOW_SECONDS, say, "Still running. The output comes when the command ends"):
        result: CommandResult = await box.kept(box.execute(argv, env, timeout=timeout))
    if result.exit_code in (126, 127) and len(argv) == 1 and " " in argv[0]:
        say("The command runs without a shell. For one, write: -- sh -c '...'")
    return result


async def _result(box: KeptSandbox, command: str, code: int, **more: Any) -> Answer:
    """The document of a command that has ended, and its streams."""
    (stdout, out_cut), (stderr, err_cut) = await box.stream("stdout"), await box.stream("stderr")
    answer = document(
        command,
        "command",
        box.sandbox_id,
        ok=code == 0,
        exit_code=code,
        timed_out=bool(box.last.get("timed_out")),
        stdout=stdout.decode("utf-8", "replace"),
        stderr=stderr.decode("utf-8", "replace"),
        stdout_truncated=out_cut,
        stderr_truncated=err_cut,
        **more,
    )
    return Answer(answer, stdout, stderr)


# ------------------------------------------------------------------------------ the commands


async def run(
    client: SandboxClient,
    image: str,
    command: Sequence[str],
    *,
    allow: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    workdir: str | None = None,
    timeout: int = DEFAULT_LIFETIME,
    tee: str | None = None,
    upload: Iterable[tuple[Path, str]] = (),
    download: Iterable[tuple[str, Path]] = (),
    overwrite: bool = True,
    say: Say = quiet,
    made: Say = quiet,
) -> Answer:
    """Make a sandbox, run one command and delete the sandbox, whatever happens. The answer is
    given, and a download written, only once the final check has passed."""
    argv, env, uploads = list(command), dict(env or {}), list(upload)
    for local, _ in uploads:
        _uploadable(local)
    downloads = _places(download, overwrite=overwrite)
    _guard(client, argv, env)
    box = KeptSandbox.new(
        client,
        image,
        allow=allow,
        workdir=_directory(workdir),
        seconds=min(timeout + RUN_MARGIN, LONGEST_SECONDS),
        tee=requested_tee(tee),
        say=say,
        made=made,
    )
    prices = await _prices(client, box.config.tee)
    fetched: list[tuple[Path, Download]] = []
    missing: list[str] = []
    try:
        await _start(box, prices)
        with contextlib.suppress(errors.ChutesRequestError, OSError):
            box.write_record()  # for ps, and for rm after a hard kill
        for local, remote in uploads:
            await box.kept(box.upload(local, remote))
        result = await _execute(box, argv, env, timeout, say)
        answer = await _result(box, "run", result.exit_code)
        if hint := box.network_hint(result, NETWORK_FORM):
            say(hint)
        for remote, target in downloads:
            try:
                fetched.append((target, await box.kept(box.download(remote))))
            except errors.ChutesRequestError as exc:
                if exc.error_code != "file_not_found":
                    raise
                missing.append(remote)
    except BaseException as exc:
        raise await _undo(box, exc, NOTHING_CHECKED) from None
    try:
        await _discard(box, answer)
        await box._verdict()
    except asyncio.CancelledError:
        _forget(box)
        raise _stopped(box, NOTHING_CHECKED) from None
    except errors.ChutesSandboxError as failed:
        if box.not_deleted:
            error = _delete_failed(str(box.sandbox_id))
        else:
            error = command_error(failed)
            _forget(box)
        error.unchecked = answer
        raise error from None
    _forget(box)
    view = box.final_view
    downloaded: list[str] = []
    answer.document.update(
        verified=True,
        tee=view.get("tee_type"),
        **_final_cost(view, prices),
        downloaded=downloaded,
        missing=missing,
    )
    try:
        for target, got in fetched:
            await _write(got, target, overwrite=overwrite)
            downloaded.append(str(target))
        if missing and answer.document["exit_code"] == 0:
            raise CommandError("file_not_found", f"there is no {missing[0]} in the sandbox")
    except Exception as exc:  # noqa: BLE001 - whatever it is, the command has its result
        error = command_error(exc)
        error.checked = answer
        error.details.update(sandbox_id=box.sandbox_id, result=answer.document)
        raise error from None
    return answer


async def create(
    client: SandboxClient,
    image: str,
    *,
    allow: Sequence[str] = (),
    ttl: int = DEFAULT_LIFETIME,
    tee: str | None = None,
    say: Say = quiet,
    made: Say = quiet,
) -> Answer:
    """Make a sandbox that stays until it is deleted or its time is up."""
    Record.check_folder()
    box = KeptSandbox.new(
        client,
        image,
        allow=allow,
        workdir=None,
        seconds=ttl,
        tee=requested_tee(tee),
        say=say,
        made=made,
    )
    prices = await _prices(client, box.config.tee)
    try:
        await _start(box, prices)
        box.write_record()
    except BaseException as exc:
        raise await _undo(box, exc, NONE_LEFT) from None
    hourly, ends = _hourly(box.view, prices), moment(box.view.get("lifetime_deadline_at"))
    if ends is not None:
        ends += timedelta(seconds=REMOVAL_SECONDS)
    most = _usd(hourly, box.view.get("created_at"), ends)
    costs = "" if most is None else f" and costs at most ${_cents(most):.2f} until then"
    say(f"It ends by itself in {span(ttl)}{costs}. Delete it with: {COMMAND} rm {box.sandbox_id}")
    return Answer(
        document(
            "create",
            "sandbox",
            box.sandbox_id,
            image=image,
            tee=box.view.get("tee_type"),
            verified=True,
            ends_at=box.view.get("lifetime_deadline_at"),
            hourly_usd=hourly,
            at_most_usd=most,
        )
    )


def _cents(usd: float) -> float:
    """``usd`` in whole cents, never less than it is."""
    return math.ceil(round(usd * 100, 6)) / 100


async def exec_(
    client: SandboxClient,
    sandbox_id: str,
    command: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    workdir: str | None = None,
    timeout: int | None = None,
    say: Say = quiet,
) -> Answer:
    argv, env = list(command), dict(env or {})
    _guard(client, argv, env)
    box = await _found(client, sandbox_id, _directory(workdir))
    try:
        result = await _execute(box, argv, env, timeout, say)
        answer = await box.kept(_result(box, "exec", result.exit_code))
        if hint := box.network_hint(result, NETWORK_FORM):
            say(hint)
        return answer
    except asyncio.CancelledError:
        ended = "The command may still run in the sandbox"
        if not box.kill_failed:
            ended = "The command was ended and the sandbox still runs"
        raise _stopped(box, ended) from None


async def start(
    client: SandboxClient,
    sandbox_id: str,
    command: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    workdir: str | None = None,
) -> Answer:
    """Start a command that goes on by itself (``exec --detach``)."""
    argv, env = list(command), dict(env or {})
    _guard(client, argv, env)
    box = await _found(client, sandbox_id, _directory(workdir))
    process, log = await box.kept(box.background(argv, env))
    return Answer(document("exec", "process", sandbox_id, process=process, log=log))


async def wait(
    client: SandboxClient, sandbox_id: str, process_id: str, *, timeout: float = 600
) -> Answer:
    """The result of a command that ``start`` began, once it has ended."""
    box = await _found(client, sandbox_id)
    try:
        with _about(client, sandbox_id):
            code = await box.kept(box.finished(process_id, timeout))
    except TimeoutError as over:
        again = f"{COMMAND} wait {sandbox_id} {process_id}"
        raise CommandError(
            "wait_timeout",
            f"{process_id} {over}. Wait again with: {again}",
            retryable=True,
            sandbox_id=sandbox_id,
            process=process_id,
        ) from None
    return await box.kept(_result(box, "wait", code, process=process_id))


# ------------------------------------------------------------------------------------- files


def landing(local: Path, remote: str) -> Path:
    """Where ``cp -r`` writes the sandbox's ``remote``: into an existing directory, else under the
    name given."""
    name = own_name(remote)
    return local / name if name and local.is_dir() else local


def _exists(target: Path) -> CommandError:
    return CommandError(
        "destination_exists", f"{target} exists on this computer. Set overwrite to replace it"
    )


def _writable(local: Path, remote: str, *, overwrite: bool) -> Path:
    """The place of a download. What could not be written there is refused before anything is
    sent."""
    target = landing(local, remote)
    if not overwrite and os.path.lexists(target):
        raise _exists(target)
    there = next(path for path in (target, *target.parents) if path.exists())
    if there != target and not there.is_dir():
        raise CommandError("invalid_request", f"{there} on this computer is not a directory")
    if not os.access(there, os.W_OK):
        raise CommandError("invalid_request", f"{there} on this computer can't be written")
    return target


def _places(downloads: Iterable[tuple[str, Path]], *, overwrite: bool) -> list[tuple[str, Path]]:
    """Each download with its place. No two may have the same one, and without ``overwrite`` none may
    lie inside another: the first to be written can be in the way of the second."""
    places = [
        (remote, _writable(local, remote, overwrite=overwrite)) for remote, local in downloads
    ]
    seen: dict[str, Path] = {}
    for _, target in places:
        real = os.path.realpath(target)
        if real in seen:
            raise CommandError("invalid_request", f"two downloads go to {target}")
        for other in () if overwrite else seen.values():
            if holds(target, other):
                raise CommandError(
                    "invalid_request",
                    f"one of the downloads to {other} and {target} lies inside the other. Give each "
                    "a place of its own, or set overwrite",
                )
        seen[real] = target
    return places


async def _write(got: Download, target: Path, *, overwrite: bool) -> tuple[int, int]:
    """Write a download as ``cp -r`` does: how many bytes, and how many links it left out."""

    def write() -> tuple[int, int]:
        target.parent.mkdir(parents=True, exist_ok=True)
        try:  # what has appeared at the place since it was looked at stays too
            if not got.is_directory:
                with target.open("wb" if overwrite else "xb") as file:
                    file.write(got.data)
            elif not overwrite:
                target.mkdir()
        except FileExistsError:
            raise _exists(target) from None
        if not got.is_directory:
            if got.executable:
                target.chmod(target.stat().st_mode | 0o111)
            return len(got.data), 0
        names = safe_extract(got.data, target)
        with tarfile.open(fileobj=io.BytesIO(got.data)) as archive:
            links = sum(member.issym() or member.islnk() for member in archive)
        return sum((target / name).stat().st_size for name in names), links

    return await asyncio.to_thread(write)


async def upload(client: SandboxClient, sandbox_id: str, local: Path, remote: str) -> Answer:
    _uploadable(local)
    box = await _found(client, sandbox_id)
    done = await box.kept(box.upload(local, remote))
    return Answer(document("cp", "copy", sandbox_id, local_path=str(local), **done))


async def download(
    client: SandboxClient, sandbox_id: str, remote: str, local: Path, *, overwrite: bool = True
) -> Answer:
    target = _writable(local, remote, overwrite=overwrite)
    box = await _found(client, sandbox_id)
    got = await box.kept(box.download(remote))
    size, links = await _write(got, target, overwrite=overwrite)
    return Answer(
        document(
            "cp",
            "copy",
            sandbox_id,
            local_path=str(target),
            sandbox_path=remote,
            bytes=size,
            links_left_out=links,
        )
    )


# ----------------------------------------------------------------------------- list and delete


def _head(sandbox_id: str) -> dict[str, Any]:
    """The first line of a sandbox's record, ``{}`` without a readable one."""
    try:
        lines = Record(sandbox_id).lines()
    except errors.ChutesRequestError:
        return {}
    return lines[0] if lines and "failure" not in lines[0] else {}


async def list_(client: SandboxClient, *, ended: bool = False) -> Answer:
    """The account's sandboxes that run, with ``ended`` those of the last 25 hours. The ones of
    hosted runs are only counted: their runs end them."""
    views = await client.list_sandboxes()
    prices = await _known_prices(client)
    items, running, hourly, hosted = [], 0, [], 0
    for view in views:
        state = view.get("state")
        runs = state not in ENDED_STATES
        if (view.get("owner") or {}).get("kind") == "run":
            hosted += runs
            continue
        if not (runs or ended):
            continue
        head = _head(view["id"])
        price = _hourly(view, prices)
        until = moment(view["ended_at"]) if view.get("ended_at") else datetime.now(UTC)
        running += runs
        if runs and price is not None:
            hourly.append(price)
        items.append(
            {
                "kind": "sandbox",
                "id": view["id"],
                "image": head.get("image") or (view.get("image") or {}).get("reference"),
                "state": state,
                "tee": view.get("tee_type"),
                "attestation": (view.get("attestation") or {}).get("state"),
                "transcript": (view.get("transcript") or {}).get("state"),
                "created_at": view.get("created_at"),
                "ends_at": view.get("lifetime_deadline_at"),
                "ended_at": view.get("ended_at"),
                "hourly_usd": price,
                "cost_usd": _usd(price, view.get("created_at"), until),
                # A sandbox has its record from its check to its delete. Outside of that, where it
                # was made is not known.
                "made_here": head.get("made_here", False if state == "running" else None),
            }
        )
    return Answer(
        document(
            "ps",
            "sandbox_list",
            None,
            running=running,
            hourly_usd=round(sum(hourly), 4) if prices else None,
            hosted_run_sandboxes=hosted,
            items=items,
        )
    )


async def delete(client: SandboxClient, sandbox_ids: Sequence[str], *, say: Say = quiet) -> Answer:
    """Delete the sandboxes, all at once and before anything is read, then check each one's end."""
    boxes = [KeptSandbox.to_end(client, known_id(name)) for name in dict.fromkeys(sandbox_ids)]

    async def remove(box: KeptSandbox) -> CommandError | None:
        name = str(box.sandbox_id)
        try:
            if await client.delete_sandbox(name) is not None:
                return None
            return CommandError(
                "sandbox_not_found", f"your account has no sandbox {name}", sandbox_id=name
            )
        except Exception as exc:  # noqa: BLE001 - each sandbox has its own outcome
            if isinstance(exc, ApiError) and exc.status < 500 and not exc.after_unknown:
                error = command_error(exc, client)
                error.message = f"{name} was not deleted and may still run: {error.message}"
                error.details["sandbox_id"] = name
                return error
            return _delete_failed(name)

    removed = await shielded(asyncio.gather(*(remove(box) for box in boxes)))
    prices = await _known_prices(client)

    async def end(box: KeptSandbox, failed: CommandError | None) -> dict[str, Any]:
        item: dict[str, Any] = {"kind": "sandbox", "id": box.sandbox_id, "ok": failed is None}
        if failed is not None:
            return item | {"deleted": False, "error": failed.fields()}
        try:
            return item | {"deleted": True, **await _checked_end(box, prices, say)}
        except Exception as exc:  # noqa: BLE001 - each sandbox has its own outcome
            if box.not_deleted:
                error = _delete_failed(str(box.sandbox_id))
                return item | {"ok": False, "deleted": False, "error": error.fields()}
            error = command_error(exc, client)
            reason = error.message.removesuffix(UNCHECKED)
            error.message = (
                f"{box.sandbox_id} is deleted, but its check failed: {reason}{UNCHECKED}"
            )
            return item | {"ok": False, "deleted": True, "error": error.fields()}

    items = await asyncio.gather(*map(end, boxes, removed))
    ok = all(item["ok"] for item in items)
    return Answer(document("rm", "sandbox_list", None, ok=ok, items=items))


async def _checked_end(box: KeptSandbox, prices: Mapping[str, float], say: Say) -> dict[str, Any]:
    name, known, verified = box.sandbox_id, box.read_record(), True
    try:
        await box._verdict()
    except errors.ChutesSandboxError:
        # The service runs a command only in a sandbox that has started.
        view = box.final_view
        if box._calls or box.not_deleted or not view or view.get("started_at") is not None:
            raise
        verified = False
    _forget(box)
    cost = _final_cost(box.final_view, prices)
    if not verified:
        say(f"Deleted {name}. No command ran in it{cost_text(cost)}")
    elif known:
        say(f"Deleted {name} and checked it{cost_text(cost)}")
    else:
        say(
            f"Deleted {name} and checked its transcript and attestation. This computer has no "
            "record of commands in it"
        )
    return {"verified": verified, "operations_checked": len(box._calls), **cost}


async def evidence(
    client: SandboxClient, sandbox_id: str, path: Path, *, say: Say = quiet
) -> Answer:
    """Save a deleted sandbox's evidence export, which the service builds after the delete."""
    with _about(client, known_id(sandbox_id)):
        saved = await _export(client, sandbox_id, path, say)
    return Answer(
        document(
            "evidence",
            "evidence",
            sandbox_id,
            path=str(path),
            bytes=saved.size,
            sha256=saved.sha256,
        )
    )


async def _export(client: SandboxClient, sandbox_id: str, path: Path, say: Say) -> SavedExport:
    route = f"/v1/sandboxes/{sandbox_id}/evidence"
    now = asyncio.get_running_loop().time
    ends, told = now() + EVIDENCE_SECONDS, False
    while True:
        try:
            return await client.download_evidence(route, path)
        except ApiError as exc:
            if exc.error_code not in ("evidence_not_final", "evidence_building"):
                raise
            if not told:
                view = await client.get_sandbox(sandbox_id)
                if view.get("state") not in (*ENDED_STATES, "closing"):
                    raise CommandError(
                        "evidence_not_final",
                        f"the sandbox still runs. Delete it first with: {COMMAND} rm {sandbox_id}",
                        sandbox_id=sandbox_id,
                    ) from None
                say("Waiting for the evidence. It is ready about half a minute after the delete")
                told = True
            if now() >= ends:
                raise CommandError(
                    exc.error_code,
                    "the evidence is not ready yet. Try again later",
                    retryable=True,
                    sandbox_id=sandbox_id,
                ) from None
            await asyncio.sleep(EVIDENCE_POLL_SECONDS)
