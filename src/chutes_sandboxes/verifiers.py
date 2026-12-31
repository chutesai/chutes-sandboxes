"""``ChutesBackend``: a Chutes sandbox as a custom runtime of verifiers 0.5.

    [env.agent.runtime]
    type = "custom"
    import_path = "chutes_sandboxes.verifiers.ChutesBackend"
    image = "python:3.12-slim"
    allow = []
    host_routes = ["evals.example.com"]

verifiers builds the backend itself, one for each rollout. Nothing runs in the sandbox before its
attestation is verified. ``stop`` deletes it, then checks its transcript. verifiers only logs what a
``stop`` of its own raises, so the result also stands in the trace, as
``agent.runtime.chutes.final_check``: ``passed``, ``pending``, ``no sandbox`` or ``failed: <code>``.
The sandbox of an isolated grading is not in the trace: its failed check is only in the log.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import os
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any, ClassVar, Literal, Self
from urllib.parse import urlsplit

try:
    from pydantic import Field, model_validator
    from verifiers.v1.configs.runtime import CustomRuntimeConfig, NetworkPolicyConfig
    from verifiers.v1.runtimes.backends.custom import CustomRuntimeInfo
    from verifiers.v1.runtimes.base import ProgramResult, RuntimeBackend, RuntimeProcess
except ImportError as exc:
    raise type(exc)(
        "chutes_sandboxes.verifiers is the runtime for verifiers 0.5: "
        "python -m pip install verifiers==0.5.2 'renderers<0.5'. For verifiers 0.4.0 use "
        "chutes_sandboxes.runtime",
        name=exc.name,
        path=exc.path,
    ) from exc

from chutes_sandboxes import errors as core
from chutes_sandboxes import plans
from chutes_sandboxes.client import SandboxClient, requested_boundary, tee_from_environ
from chutes_sandboxes.credentials import COMMAND, BearerUnavailable
from chutes_sandboxes.lifecycle import DEFAULT_LIFETIME, CommandResult
from chutes_sandboxes.rollout import (
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesSandboxError,
    ChutesScoredFailure,
    RolloutSandbox,
    _vf,
)

__all__ = [
    "ChutesBackend",
    "ChutesBackendConfig",
    "ChutesPlatformFault",
    "ChutesProcess",
    "ChutesRequestError",
    "ChutesSandboxError",
    "ChutesScoredFailure",
    "require_final_check",
]

LOG = logging.getLogger("chutes_sandboxes.verifiers")
# verifiers installs its relay and its harness from here in every rollout.
PYPI = ("pypi.org", "files.pythonhosted.org")


class ChutesBackendConfig(CustomRuntimeConfig, NetworkPolicyConfig):
    """The runtime's table. A sandbox starts in its setup phase and reaches ``setup_allow``. When
    verifiers starts the agent it reaches ``allow`` and ``host_routes`` instead. ``allow`` has no
    default: unset, the task's own network policy applies, and without one the start is refused."""

    import_path: str = "chutes_sandboxes.verifiers.ChutesBackend"
    allow: list[str] | None = None  # type: ignore[assignment]
    image: str = "python:3.12-slim"
    workdir: str | None = None
    # ``None``: no setup phase, so ``allow`` holds from the start.
    setup_allow: list[str] | None = Field(default_factory=lambda: list(PYPI))
    # The hosts of verifiers' tunnel to this computer, exact or ``*.suffix``.
    host_routes: list[str] = Field(
        default_factory=lambda: plans.parse_host_routes(os.environ.get(plans.HOST_ROUTES_ENV))
    )
    # The hosts of a grading in the agent's sandbox, each within ``allow`` or ``host_routes``.
    grading_allow: list[str] | None = None
    build_ref: dict[str, str] | str | None = None
    lifetime_seconds: int = Field(default=DEFAULT_LIFETIME, ge=60, le=86400)
    tee: Literal["tdx", "sev-snp", "any"] = Field(
        default_factory=tee_from_environ  # type: ignore[arg-type]
    )
    boundary: Literal["isolated", "shared_vm"] = "isolated"
    trust_domain: str | None = None
    slot_class: Literal["small", "medium", "large"] | None = None
    # verifiers writes a task's request here, and the start refuses it.
    gpu: str | None = None
    api_url: str | None = None
    ca_bundle: str | None = None
    # The lifecycle reads these two, which only the hosted runner sets.
    run: ClassVar[None] = None
    egress_plan: ClassVar[None] = None

    @model_validator(mode="after")
    def validate_network_policy(self) -> Self:
        """verifiers' normalisation of a given ``allow``; an unset one stays unset."""
        return self if self.allow is None else NetworkPolicyConfig.validate_network_policy(self)

    @model_validator(mode="after")
    def _check_boundary(self) -> Self:
        try:
            requested_boundary(self.boundary, self.trust_domain, self.slot_class)
        except core.ChutesRequestError as exc:
            raise ValueError(exc.message) from None
        return self

    @property
    def network_restricted(self) -> bool:
        return self.allow is not None and super().network_restricted

    def with_task_network_policy(self, network: NetworkPolicyConfig) -> Self:
        if self.allow is None:
            return self.model_copy(update={"allow": ["*"]}).with_task_network_policy(network)
        return super().with_task_network_policy(network)


class _Box(RolloutSandbox):
    """The sandbox of a backend. Nothing runs in it before its attestation is verified."""

    async def _check_before_use(self, client: SandboxClient, view: dict[str, Any]) -> None:
        await self._require_verified(client, view)


# The API gives a process no standard input and shows its output only once it has ended. So a live
# process has named pipes in the sandbox, which recorded commands feed and read. Its output needs
# pipes as well: a program that opens /dev/stderr anew would empty a file.
_PREPARE = 'mkdir "$1" && mkfifo "$1/in" "$1/o" "$1/e" && true >"$1/out" 2>"$1/err"'
# $0 is the directory, because a variable set here could be one of the program's own. This shell
# holds the input open while the program runs, so that it never ends. It and the copies outlive a
# signal to the process group, for the last output. They get 2 s for it at the end, because a child
# left behind can hold the output open.
_START = """trap : HUP INT TERM
copy() {
  trap '' HUP INT TERM
  cat <"$0/$1" >"$0/$2" || rm "$0/$2"
  rm "$0/$1"
}
copy o out >/dev/null 2>&1 &
copy e err >/dev/null 2>&1 &
exec 0<>"$0/in"
(exec "$@") >"$0/o" 2>"$0/e"
c=$? i=0
while [ "$i" -lt 20 ] && { [ -p "$0/o" ] || [ -p "$0/e" ]; }; do i=$((i + 1)); sleep 0.1; done
true >"$0/done"
exit "$c"
"""
_FEED = '[ -p "$1/in" ] && [ ! -e "$1/done" ] && cat "$2" >"$1/in" && rm -f "$2"'
_MARK_ENDED = 'true >"$1/done"'
# Answers with what is past the two offsets, at most $5 bytes of each stream, as soon as there is
# something, the process has ended or $4 seconds are over. Exit code 3: nothing more will come.
# 1: output is lost, because a file is gone or shorter than what was read of it.
_READ = """d=$1 o=$2 e=$3 left=$(($4 * 5)) most=$5
while :; do
  last=0; [ ! -e "$d/done" ] || last=3
  so=$(stat -c %s "$d/out") && se=$(stat -c %s "$d/err") || exit 1
  [ "$so" -ge "$o" ] && [ "$se" -ge "$e" ] || exit 1
  if [ "$so" -gt "$o" ] || [ "$se" -gt "$e" ] || [ "$last" = 3 ] || [ "$left" -le 0 ]; then break; fi
  left=$((left - 1)); sleep 0.2
done
tail -c "+$((o + 1))" "$d/out" 2>/dev/null | head -c "$most" | base64 || exit 1
tail -c "+$((e + 1))" "$d/err" 2>/dev/null | head -c "$most" | base64 >&2 || exit 1
if [ $((so - o)) -gt "$most" ] || [ $((se - e)) -gt "$most" ]; then last=0; fi
exit "$last"
"""
_ALL_READ = 3
_HOLD_SECONDS = 300
_VIEW_EVERY_SECONDS = 15  # a look at the process beside a held read; it is not recorded
_READ_EVERY_SECONDS = 1.0  # a process that writes all the time costs one command a second
_CHUNK_BYTES = 8 * 1024 * 1024  # in base64 it fits the 16 MiB an exec's answer holds of a stream
_PART_BYTES = 16 * 1024 * 1024  # fits one upload even when it can't be compressed
_LAST_FEED_SECONDS = 5  # how long a write may still take once the process has ended
_STOP_READS_SECONDS = 10  # how long the end of the reads may hold up a sandbox's delete


class _Stream(AsyncIterator[bytes]):
    """One output stream of a live process. A read that is cancelled loses nothing."""

    def __init__(self) -> None:
        self._chunks: asyncio.Queue[bytes | None] = asyncio.Queue()
        self._error: Exception | None = None

    def add(self, chunk: bytes) -> None:
        self._chunks.put_nowait(chunk)

    def end(self, error: Exception | None) -> None:
        self._error = error
        self._chunks.put_nowait(None)

    async def __anext__(self) -> bytes:
        chunk = await self._chunks.get()
        if chunk is None:
            self._chunks.put_nowait(None)  # for the next read
            raise self._error or StopAsyncIteration
        return chunk


class ChutesProcess(RuntimeProcess):
    """A live process in the sandbox. ``terminate`` stops it and all it started, as ``kill``
    does: the API has one signal."""

    def __init__(self, box: RolloutSandbox, directory: str, process_id: str) -> None:
        self._box, self._directory, self._id = box, directory, process_id
        self.stdout, self.stderr = _Stream(), _Stream()
        self._writing = asyncio.Lock()
        self._parts = 0
        self._code: int | None = None
        self._error: Exception | None = None
        self.pump = asyncio.create_task(self._pump())

    @classmethod
    async def start(cls, box: RolloutSandbox, argv: list[str], env: dict[str, str]) -> Self:
        # The dot keeps it out of the way of a program that clears /tmp/*.
        directory = f"/tmp/.chutes-process-{uuid.uuid4().hex}"  # noqa: S108 - in the sandbox
        made = await box.execute(["sh", "-c", _PREPARE, "sh", directory], {})
        if made.exit_code != 0:
            raise ChutesScoredFailure(
                "process_not_started",
                f"the sandbox's /tmp takes no pipes for a live process: {made.stderr.strip()}",
                sandbox_id=box.sandbox_id,
            )
        process_id = await box.start_background(["sh", "-c", _START, directory, *argv], env, None)
        if process_id is None:
            raise box._fail("transport_error", "the API started a process and did not name it")
        return cls(box, directory, process_id)

    async def _shell(self, script: str, *args: str) -> CommandResult:
        return await self._box.execute(["sh", "-c", script, "sh", self._directory, *args], {})

    async def _pump(self) -> None:
        try:
            await self._read_all()
        except Exception as exc:  # noqa: BLE001 - raised to whoever reads or waits
            self._error = exc
        finally:
            self.stdout.end(self._error)
            self.stderr.end(self._error)

    async def _read(self, offsets: list[int]) -> CommandResult:
        result = await self._shell(_READ, *map(str, (*offsets, _HOLD_SECONDS, _CHUNK_BYTES)))
        # The call log would keep all that the process ever writes.
        self._box._calls[-1]["stdout"] = None
        return result

    def _unreadable(self, result: CommandResult) -> ChutesScoredFailure:
        return ChutesScoredFailure(
            "process_unreadable",
            f"the output of a process could not be read (exit {result.exit_code}): it is kept in "
            f"{self._directory} of the sandbox",
            sandbox_id=self._box.sandbox_id,
        )

    async def _read_all(self) -> None:
        streams, offsets = (self.stdout, self.stderr), [0, 0]
        now = asyncio.get_running_loop().time
        due = 0.0
        while True:
            await asyncio.sleep(max(0.0, due - now()))
            due = now() + _READ_EVERY_SECONDS
            read = asyncio.create_task(self._read(offsets))
            try:
                while not (await asyncio.wait({read}, timeout=_VIEW_EVERY_SECONDS))[0]:
                    if await self.poll() is not None:
                        # The shell around it can have ended with it, without the mark the read
                        # waits for.
                        marked = await self._shell(_MARK_ENDED)
                        if marked.exit_code != 0:
                            raise self._unreadable(marked)
            finally:
                read.cancel()
                await asyncio.wait({read})
            result = read.result()
            if result.exit_code not in (0, _ALL_READ):
                raise self._unreadable(result)
            chunks = [base64.b64decode(text) for text in (result.stdout, result.stderr)]
            for index, chunk in enumerate(chunks):
                if chunk:
                    offsets[index] += len(chunk)
                    streams[index].add(chunk)
            if result.exit_code == _ALL_READ:
                return

    async def write(self, data: bytes) -> None:
        """Send ``data`` to the process's standard input. It returns once the process has taken all
        but what the pipe holds."""
        async with self._writing:
            for start in range(0, len(data), _PART_BYTES):
                self._parts += 1
                part = f"{self._directory}/part-{self._parts}"
                await self._box.write(part, data[start : start + _PART_BYTES])
                await self._feed(part)

    async def _feed(self, part: str) -> None:
        # A pipe that nobody reads any more can hold the command up for good.
        feed = asyncio.create_task(self._shell(_FEED, part))
        try:
            await asyncio.wait({feed, self.pump}, return_when=asyncio.FIRST_COMPLETED)
            await asyncio.wait({feed}, timeout=_LAST_FEED_SECONDS)
        finally:
            feed.cancel()
            await asyncio.wait({feed})
        if feed.cancelled() or feed.result().exit_code != 0:
            raise self._error or ChutesScoredFailure(
                "process_not_running",
                "the process takes no more input: it has ended",
                sandbox_id=self._box.sandbox_id,
            )

    async def poll(self) -> int | None:
        """The exit code from the sandbox's signed record of the process's end."""
        if self._code is None:
            view = await self._box.process_view(self._id)
            if view["state"] == "exited":
                code, signal = view["exit"].get("exit_code"), view["exit"].get("signal")
                self._code = 128 + int(signal) if signal else 1 if code is None else int(code)
        return self._code

    async def wait(self) -> int:
        await asyncio.wait({self.pump})
        if self._error is not None:
            raise self._error
        while (code := await self.poll()) is None:
            await asyncio.sleep(0.5)
        return code

    async def kill(self) -> None:
        if await self.poll() is None:
            await self._box.stop_process(self._id)
            await self._shell(_MARK_ENDED)  # the stopped shell can't, and a read waits for it

    terminate = kill


@contextlib.contextmanager
def _recorded_types() -> Iterator[None]:
    """A refusal of the shared code as the type verifiers records."""
    try:
        yield
    except core.ChutesSandboxError as exc:
        raise _vf(exc) from None


class ChutesBackend(RuntimeBackend):
    """One sandbox, for one rollout or one grading. ``RuntimeBackend`` says what each method is
    for."""

    config_class = ChutesBackendConfig
    SUPPORTS_TASK_IMAGES: ClassVar[bool] = True

    def __init__(self, config: ChutesBackendConfig, name: str | None = None) -> None:
        super().__init__(name)
        # As verifiers' own remote runtime: the task's directory, else /app.
        self.config = config.model_copy(update={"workdir": config.workdir or "/app"})
        self.box = _Box(
            self.config,
            boundary=requested_boundary(config.boundary, config.trust_domain, config.slot_class),
        )
        # The trace has a shallow copy of ``info``, so the teardown still fills this in.
        self.evidence: dict[str, Any] = {"sandbox_id": None, "final_check": "no sandbox"}
        self.info = CustomRuntimeInfo(**self.config.model_dump(), chutes=self.evidence)
        self._processes: list[ChutesProcess] = []

    async def start(self) -> None:
        if self.config.gpu:
            raise ChutesRequestError(
                "task_unsupported", f"a Chutes sandbox has no GPU (gpu: {self.config.gpu})"
            )
        try:
            self.box._client_or_new().bearer()
        except ValueError as exc:  # no key, or an address of no use
            code = "unauthorized" if isinstance(exc, BearerUnavailable) else "invalid_request"
            raise ChutesRequestError(code, str(exc)) from None
        except OSError as exc:
            raise ChutesRequestError(
                "invalid_request",
                f"the certificates of ca_bundle ({self.config.ca_bundle}) can't be read: {exc}",
            ) from None
        self.box.env = dict(self.env)
        try:
            with _recorded_types():
                await self.box.start()
        finally:
            self.info.id = self.box.sandbox_id
            if self.box.sandbox_id is not None:
                self.evidence.update(sandbox_id=self.box.sandbox_id, final_check="pending")

    async def teardown(self) -> None:
        # A read cut off by the delete would count as a failure of the sandbox.
        if pumps := [process.pump for process in self._processes]:
            for pump in pumps:
                pump.cancel()
            await asyncio.wait(pumps, timeout=_STOP_READS_SECONDS)
        try:
            await self.box.teardown()
        except core.ChutesSandboxError as exc:
            self.evidence["final_check"] = f"failed: {exc.error_code}"
            LOG.error("sandbox %s: %s", self.box.sandbox_id, exc.message)
            raise
        finally:
            if (sandbox_id := self.box.sandbox_id) is not None and not self.box._deleted:
                LOG.error(
                    "%s could not be deleted and may still run. Try again with: %s rm %s",
                    sandbox_id,
                    COMMAND,
                    sandbox_id,
                )
        if self.evidence["final_check"] == "pending":
            self.evidence["final_check"] = "passed"

    def cleanup(self) -> None:
        self.box.cleanup()

    # ------------------------------------------------------------------- commands and files

    async def run(self, runtime: Any, argv: list[str], env: dict[str, str]) -> ProgramResult:
        result = await self.box.execute(argv, runtime.process_env(env))
        if self.box._phase == "setup":
            form = f"setup_allow = [{', '.join(map(repr, (*PYPI, 'deb.debian.org')))}]"
        else:
            form = "allow = ['pypi.org']"
        if hint := self.box.network_hint(result, form):
            LOG.warning("sandbox %s: %s", self.box.sandbox_id, hint)
        return ProgramResult(result.exit_code, result.stdout, result.stderr)

    async def exec(self, runtime: Any, argv: list[str], env: dict[str, str]) -> RuntimeProcess:
        process = await ChutesProcess.start(self.box, argv, runtime.process_env(env))
        self._processes.append(process)
        return process

    async def run_background(
        self, runtime: Any, argv: list[str], env: dict[str, str], log: str
    ) -> None:
        await self.box.start_background(argv, runtime.process_env(env), log)

    async def read(self, runtime: Any, path: str, max_bytes: int | None = None) -> bytes:
        return await self.box.read_file(path, max_bytes)

    async def write(self, runtime: Any, path: str, data: bytes) -> None:
        await self.box.write(path, data)

    # -------------------------------------------------------------------------------- phases

    async def prepare_setup(self) -> None:
        self.box.claim()

    async def prepare_execution(
        self, routes: list[str] | None, network: NetworkPolicyConfig | None = None
    ) -> None:
        """``RolloutSandbox.enter`` for the phase verifiers asks for."""
        if routes is not None:
            routes = [url for url in routes if not _in_the_sandbox(url)]
        with _recorded_types():
            asked = None
            if network is not None:
                asked = plans.verifiers_rules(network.allow, network.block)
            await self.box.enter(routes, asked)


def _in_the_sandbox(url: str) -> bool:
    """The relay and tool servers in the sandbox itself need no egress."""
    try:
        return urlsplit(url).hostname in ("127.0.0.1", "localhost")
    except ValueError:
        return False  # refused with the other routes


def require_final_check(trace: Any) -> None:
    """Raise unless the sandbox of ``trace`` passed its final check. In an environment's
    ``finalize`` it makes the episode fail. It says nothing of an isolated grading's own sandbox,
    which is not in the trace: that one's failed check is in the log."""
    runtime = trace.agent.runtime
    result = (getattr(runtime, "chutes", None) or {}).get("final_check", "no sandbox")
    if result == "passed":
        return
    failed = result.startswith("failed: ")
    raise ChutesScoredFailure(
        result.removeprefix("failed: ") if failed else "verdict_unbound",
        f"the sandbox's final check did not pass ({result}): do not use this result",
        sandbox_id=getattr(runtime, "id", None),
    )
