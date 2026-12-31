"""What the two verifiers adapters share: ``runtime.ChutesRuntime`` (verifiers 0.4.0) and
``verifiers.ChutesBackend`` (verifiers 0.5).

``RolloutSandbox`` is one sandbox for one rollout: background processes and their captured output,
the phases declared at the create, and the routes a harness may reach. Its failures are the types
below, which verifiers records on the trace.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from verifiers.v1.errors import SandboxError

from chutes_sandboxes import errors as core
from chutes_sandboxes import plans
from chutes_sandboxes.client import (
    PROCESS_VIEW_READS,
    TRANSCRIPT_UNAVAILABLE,
    ApiError,
    SandboxClient,
    TransportFailure,
    new_key,
)
from chutes_sandboxes.errors import UNSET
from chutes_sandboxes.lifecycle import SandboxLifecycle

LOG = logging.getLogger("chutes_sandboxes.rollout")


class ChutesSandboxError(core.ChutesSandboxError, SandboxError):
    """verifiers-flavoured base: recorded on the trace as a ``SandboxError``."""


class ChutesPlatformFault(core.ChutesPlatformFault, SandboxError):
    pass


class ChutesScoredFailure(core.ChutesScoredFailure, SandboxError):
    pass


class ChutesRequestError(core.ChutesRequestError, SandboxError):
    pass


VF_CLASSES: dict[str, type[core.ChutesSandboxError]] = {
    "ChutesPlatformFault": ChutesPlatformFault,
    "ChutesScoredFailure": ChutesScoredFailure,
    "ChutesRequestError": ChutesRequestError,
}


def compile_plan(config: Any, environ: Mapping[str, str] | None = None) -> dict:
    """The sandbox's egress plan: the runner's plan in hosted mode, else the harness mapping, with a
    grading phase when ``grading_allow`` is set."""
    if config.egress_plan is not None:
        return plans.validate(config.egress_plan)
    if config.allow is None:
        raise core.ChutesRequestError(
            "egress_policy_required",
            f"{type(config).__name__} has no allow: pass allow=[] (no egress) or the hosts; "
            "nothing defaults to '*'",
            details={"path": "allow"},
        )
    narrowing = plans.egress_from_environ(environ)
    agent = plans.narrow(
        plans.with_rules(
            plans.verifiers_rules(config.allow, config.block),
            plans.host_route_rules(config.host_routes),
        ),
        narrowing,
    )
    setup = None
    if config.setup_allow is not None:
        setup = plans.narrow(
            plans.verifiers_rules(config.setup_allow, []) if config.setup_allow else [], narrowing
        )
    # Within the (narrowed) agent phase, so within any narrowing too.
    grading = (
        None if config.grading_allow is None else plans.grading_rules(config.grading_allow, agent)
    )
    return plans.validate(plans.make_plan(setup, agent, grading))


def _vf(err: core.ChutesSandboxError) -> core.ChutesSandboxError:
    return core.retyped(err, VF_CLASSES)


def _refused_for_good(exc: ApiError) -> bool:
    """Whether the API's refusal of a background process's view or stream (left after the
    client's own resends) would answer a later read the same: a 4xx other than 429 (an API
    without the route, 405; an unknown process or stream, 404; 403), or the 502
    ``transcript_unavailable`` of a sandboxd before background capture. Not a retryable
    refusal, a 429 or any other 5xx, which can pass."""
    if exc.retryable or exc.status == 429:
        return False
    return 400 <= exc.status < 500 or (
        exc.status == 502 and exc.error_code == TRANSCRIPT_UNAVAILABLE
    )


class RolloutSandbox(SandboxLifecycle):
    """One sandbox that runs one rollout, or one grading."""

    platform_fault = ChutesPlatformFault
    scored_failure = ChutesScoredFailure
    request_error = ChutesRequestError

    def __init__(self, config: Any, **options: Any) -> None:
        """``options``: ``SandboxLifecycle``'s."""
        SandboxLifecycle.__init__(self, config, **options)
        # Each background process's log path (as ``_path`` resolves it) and its process id;
        # ``None`` for a path read only from the file: more than one process logs to it, a start
        # gave no id, the API refused the process's view or a stream, or a stream was cut.
        self._background: dict[str, str | None] = {}
        # The background processes whose streams stayed unstored over one read's full poll: a
        # later read reads their view once, without waiting.
        self._unstored: set[str] = set()
        self._claimed = False

    def _compile_plan(self) -> dict[str, Any]:
        return compile_plan(self.config)

    # -------------------------------------------------------------------- background processes

    async def start_background(
        self, argv: list[str], env: dict[str, str], log: str | None
    ) -> str | None:
        """``POST .../processes`` with ``env`` as given; the process's id, ``None`` when the answer
        has none. ``log`` is its ``log_path``, resolved as every path is (``_path``). sandboxd
        captures the process's output outside the container and appends a copy to ``log``. A 429
        ``too_many_operations`` is sent again under the same key, as any retryable refusal."""
        self._guard(env)
        path = None if log is None else self._path(log)
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        try:
            started = await self._client_or_new().start_process(
                sandbox_id,
                list(argv),
                idempotency_key=new_key(),
                env=env or None,
                cwd=self.config.workdir,
                log_path=path,
            )
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None
        given = started.get("process_id") if isinstance(started, dict) else None
        process_id = given if isinstance(given, str) else None
        if path is not None:
            self._background[path] = None if path in self._background else process_id
        return process_id

    async def process_view(self, process_id: str) -> dict[str, Any]:
        """Whether a background process runs, and how it ended (``SandboxClient.process``)."""
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        try:
            return await self._client_or_new().process(sandbox_id, process_id)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None

    async def stop_process(self, process_id: str) -> None:
        """Stop a background process and every process it started."""
        sandbox_id = self._require_sandbox()
        try:
            await self._client_or_new().kill(sandbox_id, process_id)
        except (ApiError, TransportFailure) as exc:
            raise await self._api_failure(exc) from None

    async def _background_output(
        self,
        client: SandboxClient,
        sandbox_id: str,
        process_id: str,
        path: str,
        max_bytes: int | None,
    ) -> bytes | None:
        """A background process's log as sandboxd captured it: its standard
        output, then its standard error, read by digest (``GET .../outputs/{sha256}``) once
        ``GET .../processes/{id}`` shows it exited with both streams stored. Those digests are
        in its signed ``process_exit`` record, whose seq the call log keeps; the log file in the
        container is a copy the workload can write. ``None`` while the process runs, while its
        streams are not stored, when either stream was cut at sandboxd's 64 MiB (``truncated``:
        the file holds every byte), or when the view or a stream cannot be read: the caller then
        reads the log file. A cut stream or the API's refusal of the view or a stream for good
        (``_refused_for_good``: an API without the route answers 405; a sandboxd before capture,
        502 ``transcript_unavailable``) sends every later read of ``path`` to the file; any other
        refusal, as a lost reply, sends only this read there. Streams that stayed unstored over
        one read's full poll are asked for once on a later read, without waiting. Streams past
        ``max_bytes`` together are refused before any transfer, as a capped file read."""
        reads = 1 if process_id in self._unstored else PROCESS_VIEW_READS
        try:
            view = await client.poll_process(sandbox_id, process_id, reads=reads)
            if view["state"] != "exited":
                return None
            if not view["outputs_stored"]:
                self._unstored.add(process_id)
                return None
            streams = [view["exit"]["stdout"], view["exit"]["stderr"]]
            if any(s["truncated"] or s["total_bytes"] > s["bytes"] for s in streams):
                LOG.info(
                    "background process %s: sandboxd stored only part of its output; reading %s",
                    process_id,
                    path,
                )
                self._background[path] = None
                return None
            if max_bytes is not None and sum(int(s["bytes"]) for s in streams) > max_bytes:
                raise self._over_cap(path, max_bytes)
            parts = [
                await client.outputs(sandbox_id, s["sha256"]) if s["bytes"] else b""
                for s in streams
            ]
        except ApiError as exc:
            LOG.info(
                "background process %s: the API refused its stored output (%s); reading %s",
                process_id,
                exc.error_code,
                path,
            )
            if _refused_for_good(exc):
                self._background[path] = None
            return None
        except TransportFailure as exc:
            LOG.info(
                "background process %s: its stored output is unavailable (%s); reading %s",
                process_id,
                exc.reason,
                path,
            )
            return None
        data = b"".join(parts)
        self._calls.append(
            {
                "op": "process_exit",
                "seq": view["records"]["exit_seq"],
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "argv": None,
                "path": path,
            }
        )
        return data

    async def read_file(self, path: str, max_bytes: int | None = None) -> bytes:
        """The file, by ``GET /files``. verifiers' capped ``read`` passes ``max_bytes`` (its cap
        plus one byte) and wants it enforced before the transfer: a file whose ``GET /stat`` size
        is larger is refused without a transfer, and one that grew past it since is refused after
        it. ``payload_too_large``, raised but never recorded: the sandbox stays usable, as for a
        missing file.

        The log of a background process started here is read as sandboxd captured it
        once the API has stored it (``_background_output``), else from the file."""
        path = self._path(path)
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        client = self._client_or_new()
        process_id = self._background.get(path)
        if process_id:
            output = await self._background_output(client, sandbox_id, process_id, path, max_bytes)
            if output is not None:
                return output
        return await self.fetch(path, max_bytes)

    # --------------------------------------------------------------------------------- phases

    async def advance(self, phase: str) -> dict[str, Any]:
        """An explicit ``egress/advance``."""
        sandbox_id = self._require_sandbox()
        self._refuse_after_failure()
        client = self._client_or_new()
        key = new_key()
        previous = self._candidate_started
        if phase == "agent":
            self._candidate_started = UNSET  # in flight: unknown until the reply settles it
        # The phase this advance leaves: a recorded advance's accept names it.
        leaving = self._phase
        try:
            result = await client.advance(
                sandbox_id,
                phase,
                if_revision=self._revision,
                idempotency_key=key,
                from_phase=leaving,
            )
        except ApiError as exc:
            if exc.error_code == "egress_revision_conflict":
                try:
                    view = await client.get_sandbox(sandbox_id)
                except (ApiError, TransportFailure) as unread:
                    raise await self._api_failure(unread) from None
                self._revision = int((view.get("egress") or {}).get("revision") or 0)
                leaving = (view.get("egress") or {}).get("phase") or leaving
                try:
                    result = await client.advance(
                        sandbox_id,
                        phase,
                        if_revision=self._revision,
                        idempotency_key=new_key(),
                        from_phase=leaving,
                    )
                except (ApiError, TransportFailure) as again:
                    raise await self._api_failure(again) from None
            else:
                if phase == "agent" and exc.status < 500:
                    self._candidate_started = previous
                raise await self._api_failure(exc) from None
        except TransportFailure as exc:
            raise await self._api_failure(exc) from None
        self._phase = result.get("phase", phase)
        self._revision = int(result.get("revision", self._revision))
        self._candidate_started = result.get("candidate_started", UNSET)
        records = result.get("records") or {}
        self._calls.append(
            {
                "op": "egress_advance",
                "seq": records.get("outcome_seq"),
                "sha256": None,
                "bytes": 0,
                "argv": None,
                "path": None,
            }
        )
        return result

    def _refused_routes(
        self, routes: list[str], phase: str = "agent"
    ) -> tuple[list[str], list[str]]:
        """``(hosts, routes)``: the hosts the phase's allowlist does not cover, and the
        routes that are not https URLs on port 443 (named by scheme, host and port only)."""
        plan = self._plan if self._plan is not None else plans.NONE_PLAN
        hosts: list[str] = []
        refused: list[str] = []
        for route in routes:
            try:
                parts = urlsplit(str(route))
                port = parts.port
            except ValueError:
                refused.append("<unparseable route>")
                continue
            host = (parts.hostname or "").rstrip(".")
            if parts.scheme != "https" or port not in (None, plans.ROUTE_PORT) or not host:
                refused.append(f"{parts.scheme}://{host}" + (f":{port}" if port else ""))
            elif not plans.match(plan, phase, host, plans.ROUTE_PORT) and host not in hosts:
                hosts.append(host)
        return hosts, refused

    def claim(self) -> None:
        """Hold the sandbox to one rollout or one grading."""
        if self._claimed:
            raise self.scored_failure(
                "harness_unsupported",
                "this sandbox has already run a rollout: use a new one for each",
                sandbox_id=self.sandbox_id,
            )
        self._claimed = True

    def _require_routes(self, routes: list[str], phase: str) -> None:
        hosts, refused = self._refused_routes(routes, phase)
        if hosts or refused:
            setting = "host_routes" if phase == "agent" else "host_routes and grading_allow"
            raise self.request_error(
                "host_route_refused",
                f"the {phase} phase does not allow the harness's own route "
                f"({', '.join([*hosts, *refused])}): declare its host in {setting} before the "
                "start, exactly or as *.suffix (https on port 443)",
                sandbox_id=self.sandbox_id,
                details={"hosts": hosts, "routes": refused, "setting": "host_routes"},
            )

    async def enter(self, routes: list[str] | None, asked: list[plans.Rule] | None) -> None:
        """The phase for what verifiers asks: the hosts ``asked`` (``None``: the config's own) and
        the harness's ``routes``, or open egress when ``routes`` is ``None``.

        Egress never widens once the agent may have run, and a phase never reaches a host nobody
        asked for. So any other hosts than the agent phase's are the grading phase that
        ``grading_allow`` declared, or a refusal."""
        self._require_sandbox()
        own = plans.verifiers_rules(self.config.allow, self.config.block)
        reopen = routes is None
        if asked is None:
            asked = own
        if reopen:
            same = own == [plans.PUBLIC_RULE]
        else:
            same = plans.rules_within(asked, own) and plans.rules_within(own, asked)
        grading = (self._plan or {}).get("grading")
        if self._phase == "setup":
            if reopen and not same:
                return  # setup is still open
            if not plans.rules_within(own, asked):
                raise self.request_error(
                    "harness_unsupported",
                    "a sandbox takes its hosts at its start: name in allow what this run may reach",
                    sandbox_id=self.sandbox_id,
                    details={"setting": "allow"},
                )
            self._require_routes(routes or [], "agent")
            await self.advance("agent")
            return
        if self._phase == "agent" and same and not (reopen and grading is not None):
            self._require_routes(routes or [], "agent")
            return
        # The harness's own routes come beside the hosts asked for.
        wanted = [*asked, *plans.host_route_rules(self.config.host_routes)]
        if grading is None or not (reopen or plans.rules_within(grading["allow"], wanted)):
            raise self.scored_failure(
                "grading_policy_required",
                "grading in the agent's sandbox needs its hosts declared before the start: set "
                "grading_allow to the hosts the grading reaches, each also in allow, or to [] "
                "for none",
                sandbox_id=self.sandbox_id,
                details={"setting": "grading_allow"},
            )
        self._require_routes(routes or [], "grading")
        if self._phase == "agent":
            await self.advance("grading")
