"""The runner TD's entry point (``td_main.run_td``) against a fake sandbox API, a fake sandboxd
socket, a fake provider and a manual CLOCK_MONOTONIC.

The run deadline, runner side: a delayed claim reply reads late, never early; the runner's own
clock cuts at +60 s with the ``run_deadline`` record before every cut claim; a failed result post
is not resent; ``finish`` is resent with identical bytes until the sandbox API answers and stops
at each of its three bounds. A ``run_deadline_passed`` refusal is the ``api_signal``.
``spec_mismatch`` for each limit difference in either direction, and ``closure_violation``.
Custody: the synthetic provider key reaches only the provider's ``Authorization`` header; neither
it nor the run credential is written, recorded or sent to the sandbox API.
"""

from __future__ import annotations

import asyncio
import copy
import datetime as dt
import hashlib
import importlib.metadata
import json
import logging
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import budgets, td_main
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.results import validate_run_manifest, validate_run_spec
from chutes_sandboxes_runner.td_main import (
    ClosureViolation,
    TdEnv,
    prepare_caches,
    recompute_spec,
    send_finish,
)

from chutes_sandboxes.client import TransportFailure
from chutes_sandboxes.credentials import HOLDER
from tests.fakes.fake_api import PLATFORM_ENDPOINTS
from tests.fakes.runner_td import (
    CREDENTIAL,
    HEX,
    KEY,
    MODELS_BODY,
    PLAIN_MODEL,
    PLAIN_MODELS_BODY,
    RUNNER_SID,
    ManualClock,
    RunnerApi,
    SyntheticSandboxd,
    envelope,
    provider,
    records_of,
    trial_result,
)

pytestmark = pytest.mark.anyio
# The shared corpus: the runs with v3 sessions and run spec v8, v2's shape (GR-08: SEV-SNP).
GOLDEN_V3 = Path(__file__).resolve().parents[1] / "fixtures/shared/sandbox_runner_v3/golden"
NS = 10**9
START_NS = 10_000 * NS
# Run spec v3's boundaries.
ISOLATED_RUN = {"mode": "isolated"}
SHARED_TRIAL = {
    "mode": "shared_vm",
    "scope": "trial",
    "slot_class": "medium",
    "agent_grader_opt_in": True,
}


def _golden_spec(name: str, corpus: str = "v3") -> dict[str, Any]:
    assert corpus == "v3", corpus
    return copy.deepcopy(json.loads((GOLDEN_V3 / f"{name}.json").read_text())["view"]["spec"])


def _ca_pem() -> str:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic test CA")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def make_run(
    golden: str = "GT-01",
    *,
    task_ids: list[str] | None = None,
    run_id: str = "run-1",
    corpus: str = "v3",
    parallel: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A spec built from a golden's (run spec v8, from the v3 corpus), its budgets,
    parallelism (``parallel``, else the default for its size) and limits recomputed with
    ``budgets.py``, and the runner build record that agrees with it."""
    spec = _golden_spec(golden, corpus)
    spec["run_id"] = run_id
    agent, harness, mode = spec["agent"], spec["set"]["harness"], spec["set"]["grading_mode"]
    base = spec["tasks"][0]
    tasks, entries = [], []
    for index, task_id in enumerate(task_ids or [base["task_id"]]):
        task = copy.deepcopy(base)
        task["task_id"], task["order"] = task_id, index
        budget = budgets.task_budget(
            task["timeouts"],
            task["attempts_allowed"],
            agent=agent,
            harness=harness,
            grading_mode=mode,
        )
        task["budget"] = {
            "attempt_seconds": budget.attempt_seconds,
            "failed_attempt_seconds": budget.failed_attempt_seconds,
        }
        tasks.append(task)
        entries.append(
            {
                "set_id": spec["set"]["set_id"],
                "task_id": task_id,
                "timeouts": task["timeouts"],
                "attempts_allowed": task["attempts_allowed"],
                "build_tree_sha256": task["tree_sha256"],
            }
        )
    spec["tasks"] = tasks
    spec["phase_budgets"] = budgets.phase_budgets()
    spec["parallel_trials"] = budgets.run_parallel_trials(
        agent, harness, mode, len(tasks), parallel
    )
    bound = budgets.run_bound(
        entries, agent=agent, harness=harness, grading_mode=mode, parallel=parallel
    )
    spec["limits"]["worst_case_seconds"] = bound.worst_case_seconds
    spec["limits"]["run_deadline_seconds"] = bound.run_deadline_seconds
    validate_run_spec(spec)
    record = {
        "harness": harness,
        "phase_budgets": budgets.phase_budgets(),
        "tasks": entries,
        "source": {"commit": "c" * 40},
        "caches": "none",
        "closure": {"files": []},
        "payloads": [],
        "guard_exceptions": [],
    }
    return spec, record


def hang() -> Callable[[Any], Any]:
    """A trial runner whose work runs until it is stopped."""

    async def runner(ctx):
        await asyncio.Event().wait()

    return runner


def finishing(cls: str = "failed") -> Callable[[Any], Any]:
    async def runner(ctx):
        return trial_result(ctx, cls)

    return runner


@dataclass
class Td:
    """One TD life under test."""

    spec: dict[str, Any]
    record: dict[str, Any]
    sandbox_api: RunnerApi
    sink: SyntheticSandboxd
    clock: ManualClock
    env: TdEnv
    provider_seen: list[httpx.Request]
    environ: dict[str, str] = field(default_factory=dict)
    task: asyncio.Task | None = None

    @property
    def records(self) -> list[dict]:
        return self.sink.records

    def kinds(self) -> list[str]:
        return [r["op"] for r in self.records]

    def seen(self, route: str) -> list[httpx.Request]:
        return [
            r
            for r in self.sandbox_api.seen
            if self.sandbox_api.route(r.method, r.url.path) == route
        ]

    def start(self) -> asyncio.Task:
        self.task = asyncio.ensure_future(td_main.run_td(self.env))
        return self.task

    async def until(self, condition: Callable[[], bool], seconds: float = 20.0) -> None:
        loop = asyncio.get_running_loop()
        end = loop.time() + seconds
        while not condition():
            if self.task is not None and self.task.done():
                self.task.result()  # raise its error
                raise AssertionError("the TD ended first")
            if loop.time() > end:
                raise AssertionError("timed out")
            await asyncio.sleep(0.01)

    async def settle(self) -> None:
        for _ in range(30):
            await asyncio.sleep(0)

    async def run_clock_to(self, now_ns: int) -> None:
        """Advance the manual clock to ``now_ns``, waking each sleeper at its own time."""
        while True:
            await self.settle()
            wake = self.clock.next_wake()
            if wake is None or wake > now_ns:
                break
            self.clock.advance_to(wake)
        self.clock.advance_to(now_ns)
        await self.settle()

    async def jump_to(self, now_ns: int) -> None:
        """Move the clock to ``now_ns`` at once (each sleeper due by then wakes once)."""
        await self.settle()
        self.clock.advance_to(now_ns)
        await self.settle()

    def finish_body(self) -> dict[str, Any]:
        return json.loads(self.seen("finish")[-1].content)


async def make_td(
    tmp_path: Path,
    *,
    golden: str = "GT-01",
    task_ids: list[str] | None = None,
    runner: Callable[[Any], Any] | None = None,
    models: Callable[[httpx.Request], httpx.Response] | None = None,
    claim: Any = None,
    spec_edit: Callable[[dict], None] | None = None,
    record_edit: Callable[[dict], None] | None = None,
    corpus: str = "v3",
    session_edit: Callable[[dict], None] | None = None,
    boundary: dict[str, Any] | None = None,
    model: str = PLAIN_MODEL,
    models_body: bytes | None = None,
    provider_transport: Any = None,
    attestation: Any = None,
    wall: Any = None,
    parallel: int | None = None,
) -> Td:
    """One TD life. ``corpus="v3"`` (the default): a v3 runner session (the spec's TEE) and run
    spec v8 (v2's shape); ``corpus="v4"``: a v4 runner session (an isolated VM's) and the v3
    corpus's run as a run spec v9 (v3's shape) with ``boundary`` (isolated unless given);
    ``corpus="v5"``: that run as a run spec v6 (v5's shape). ``model``: the spec's model (a model run's;
    ``PLAIN_MODEL`` by default, which the fake provider's list does not mark TEE, so the run
    takes the plaintext path; ``models_body`` defaults to that list for it, else to
    ``MODELS_BODY``). ``provider_transport``, ``attestation``, ``wall``: the TD's (E2EE runs)."""
    spec, record = make_run(
        golden,
        task_ids=task_ids,
        corpus="v3" if corpus in ("v4", "v5") else corpus,
        # A v6 spec's p may pass the v2-v4 shapes' 8: set below, once the spec is v6.
        parallel=None if corpus == "v5" else parallel,
    )
    if spec.get("model"):
        spec["model"]["model"] = model
    tee = spec.get("tee_type")  # the golden's TEE, before any edit
    if corpus in ("v4", "v5"):
        spec["schema"] = ss.RUN_SPEC_SCHEMA_V9
        spec["boundary"] = copy.deepcopy(boundary or ISOLATED_RUN)
        validate_run_spec(spec)
    if corpus == "v5":
        # Run spec v5's shape (v6) is v3's plus set.qa and qa (null outside a QA run).
        spec["schema"] = ss.RUN_SPEC_SCHEMA_V6
        spec["set"]["qa"] = None
        spec["qa"] = None
        if parallel is not None:
            _at_parallel(spec, record, parallel)
        validate_run_spec(spec)
    if spec_edit is not None:
        spec_edit(spec)
    if record_edit is not None:
        record_edit(record)
    clock = ManualClock(START_NS)
    session = {
        "sandbox_id": RUNNER_SID,
        "task_image": dict(spec["runner_image"]),
        "monotonic_anchor_ns": 0,
        "lifetime_max_seconds": budgets.LIFETIME_SECONDS,
    }
    if corpus == "v3":
        session.update(schema=ss.SESSION_SCHEMA_V3, tee_type=tee)
    if corpus in ("v4", "v5"):
        session.update(
            schema=ss.SESSION_SCHEMA_V4, tee_type=tee, boundary=copy.deepcopy(ss.ISOLATED_BOUNDARY)
        )
    if session_edit is not None:
        session_edit(session)
    handover = {
        "credential": CREDENTIAL,
        "provider_key": KEY,
        "provider": (spec.get("model") or {}).get("provider"),
        "session": session,
        "session_sha256": HEX,
        "platform_endpoints": PLATFORM_ENDPOINTS,
        "api": {"url": "https://sandbox-api.test", "ca_pem": _ca_pem()},
        "run_spec_sha256": ss.canonical_sha256(spec),
    }
    sink = SyntheticSandboxd(handover)
    sandbox_api = RunnerApi()
    sandbox_api.answer(
        "POST",
        "claim",
        claim
        if claim is not None
        else httpx.Response(200, json={"run_id": spec["run_id"], "spec": spec}),
    )
    record_path = tmp_path / "runner-build-record.json"
    record_path.write_text(json.dumps(record))
    if models_body is None:
        models_body = PLAIN_MODELS_BODY if model == PLAIN_MODEL else MODELS_BODY
    mock, seen = provider(models=models, models_body=models_body)
    environ: dict[str, str] = {}
    env = TdEnv(
        sink=sink,
        clock=clock,
        record_path=record_path,
        tasks_root=tmp_path / "tasks",
        cache_source=tmp_path / "cache-source",
        work_dir=tmp_path / "work",
        transport=sandbox_api.transport(),
        provider_transport=provider_transport or mock,
        runner=runner or finishing(),
        environ=environ,
        attestation=attestation,
        wall=wall,
    )
    return Td(spec, record, sandbox_api, sink, clock, env, seen, environ)


@pytest.fixture(autouse=True)
def _process_state():
    """run_td installs log and stream redaction and the run credential in the process: each
    test gets them back as they were."""
    import threading

    factory = logging.getLogRecordFactory()
    root = logging.getLogger()
    filters = {handler: list(handler.filters) for handler in root.handlers}
    meta_path = list(sys.meta_path)
    streams = (sys.stdout, sys.stderr, sys.excepthook, threading.excepthook)
    yield
    sys.stdout, sys.stderr, sys.excepthook, threading.excepthook = streams
    logging.setLogRecordFactory(factory)
    for handler, kept in filters.items():
        handler.filters[:] = kept
    logging.captureWarnings(False)
    sys.meta_path[:] = meta_path
    HOLDER.clear()


def _no_secret_left(td: Td) -> None:
    """Custody: the key goes only to the provider, in its Authorization header."""
    for request in td.sandbox_api.seen:
        data = request.content + json.dumps(dict(request.headers)).encode()
        assert KEY.encode() not in data
    assert KEY.encode() not in ss.canonical(td.records)
    assert CREDENTIAL.encode() not in ss.canonical(td.records)
    assert not any(KEY in v or CREDENTIAL in v for v in td.environ.values())
    for path in td.env.work_dir.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert KEY.encode() not in data and CREDENTIAL.encode() not in data
    for request in td.provider_seen:
        assert KEY.encode() not in request.content
        if request.method == "POST":
            assert request.headers["authorization"] == f"Bearer {KEY}"


# ----------------------------------------------------------------------- one honest run


async def test_a_harbor_model_run_claims_looks_up_runs_and_finishes(tmp_path) -> None:
    """Handover, claim (sent and received in ``run_open``), the recorded metadata lookup
    (``run_limits`` = the listed context window), the trial, ``run_finish`` and the finish
    ``run_call`` with the manifest; custody holds throughout."""
    td = await make_td(tmp_path, runner=finishing("failed"))
    result = await asyncio.wait_for(td.start(), 30)
    assert result.exit_code == 0 and result.finish_status == "completed"
    (run_open,) = records_of(td.records, "run_open")
    assert run_open["claim"] == {"sent_ns": START_NS, "received_ns": START_NS}
    # The runner version is the installed distribution's, the commit the record's.
    version = {"version": importlib.metadata.version("chutes-sandboxes"), "commit": "c" * 40}
    assert run_open["runner_version"] == version and version["version"] != "0.0.0"
    beats = [json.loads(r.content) for r in td.seen("heartbeat")]
    assert beats and all(b["runner_version"] == version for b in beats)
    (limits,) = records_of(td.records, "run_limits")
    assert limits["max_input_tokens"] == 262_144 and limits["max_output_tokens"] == 16_384
    assert td.kinds().index("run_limits") < td.kinds().index("trial_open")
    assert td.kinds()[-3:] == ["run_finish", "run_call", "run_call"]
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("completed", None)
    validate_run_manifest(body["manifest"])
    assert body["manifest"]["stopped"] is None and body["manifest"]["deadline"] is None
    finish_accept = records_of(td.records, "run_call", "accept")[-1]
    assert finish_accept["body_sha256"] == hashlib.sha256(td.seen("finish")[0].content).hexdigest()
    _no_secret_left(td)


async def test_an_unknown_context_window_starts_no_trial(tmp_path) -> None:
    """The run's model is listed without a context window: ``run_limits``
    records ``null``, the run stops ``model_context_unknown`` and no trial starts."""
    listed = {"data": [{"id": PLAIN_MODEL, "confidential_compute": False}]}
    td = await make_td(
        tmp_path, models=lambda request: httpx.Response(200, json=listed), runner=hang()
    )
    result = await asyncio.wait_for(td.start(), 30)
    (limits,) = records_of(td.records, "run_limits")
    assert limits["max_input_tokens"] is None and "model_attestation" not in limits
    assert td.seen("trial") == [] and "trial_open" not in td.kinds()
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "model_context_unknown")
    assert body["manifest"]["stopped"] == "model_context_unknown"
    assert result.finish_status == "completed"


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(200, json={"data": []}),
        httpx.Response(503, json={"detail": "unavailable"}),
        httpx.Response(200, content=b"not json"),
    ],
    ids=["unlisted", "503", "not-json"],
)
async def test_a_chutes_run_whose_model_list_decides_nothing_stops_unavailable(
    tmp_path, answer, monkeypatch
) -> None:
    """Fail closed: a Chutes run whose recorded model list cannot say whether the model is a TEE
    model (not listed, no answer, not JSON) stops ``model_attestation_unavailable`` before any
    trial, never in plaintext; ``run_limits`` names the lookup as its source. A 503 is resent first,
    at most ``MAX_FETCH_ATTEMPTS`` wire attempts of the one lookup (waits taken at once here), and
    ``run_limits`` names the last."""
    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.0)
    td = await make_td(tmp_path, models=lambda request: answer, runner=hang())
    await asyncio.wait_for(td.start(), 30)
    (limits,) = records_of(td.records, "run_limits")
    accepts = records_of(td.records, "model_call", "accept")
    attempts = gate_module.MAX_FETCH_ATTEMPTS if answer.status_code == 503 else 1
    assert [(a["purpose"], a["wire_attempt"]) for a in accepts] == [
        ("models", n) for n in range(1, attempts + 1)
    ]
    assert limits["source_call_id"] == accepts[-1]["call_id"] and "model_attestation" not in limits
    assert [r.method for r in td.provider_seen] == ["GET"] * attempts
    assert td.seen("trial") == [] and "trial_open" not in td.kinds()
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "model_attestation_unavailable")
    assert body["manifest"]["stopped"] == "model_attestation_unavailable"
    validate_run_manifest(body["manifest"])


async def test_an_openrouter_run_not_listed_is_still_model_context_unknown(tmp_path) -> None:
    """OpenRouter is unchanged: its listing carries no TEE decision, so a model it does not list
    stops ``model_context_unknown`` as before."""

    def openrouter(spec: dict) -> None:
        spec["model"]["provider"] = "openrouter"

    td = await make_td(
        tmp_path,
        models=lambda request: httpx.Response(200, json={"data": []}),
        runner=hang(),
        spec_edit=openrouter,
    )
    await asyncio.wait_for(td.start(), 30)
    (limits,) = records_of(td.records, "run_limits")
    assert limits["max_input_tokens"] is None and "model_attestation" not in limits
    assert td.provider_seen[0].url.host == "openrouter.ai"
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "model_context_unknown")


# ------------------------------------------------------------ the run deadline (runner side)


LONG_TASKS = [f"task-{index}" for index in range(5)]


def _platform_fault_first(request: httpx.Request) -> httpx.Response:
    """The sandbox API's SL-06 answer: attempt 1 is validated ``platform_fault`` (so attempt 2
    runs)."""
    claim = json.loads(request.content)
    cls = "platform_fault" if claim["attempt"] == 1 else claim["class"]
    return httpx.Response(200, json={"class": cls, "downgraded_from": None, "reason": None})


async def _long_run(td: Td) -> int:
    """Drive a run whose every attempt runs to its attempt deadline, attempt 1 validated
    ``platform_fault``: five tasks, three at a time, take two attempts each, so tasks 3 and 4
    are on attempt 2 when the run deadline comes. Returns the attempt deadline ``d_t``."""
    d_t = td.spec["tasks"][0]["budget"]["attempt_seconds"]
    rds = td.spec["limits"]["run_deadline_seconds"]
    # The budgets make this so; a change to them fails here rather than passing vacuously.
    assert 3 * d_t + 30 < rds + 10 and rds + budgets.DEADLINE_SKEW_SECONDS < 4 * d_t
    td.sandbox_api.answer("POST", "result", *[_platform_fault_first] * 20)
    for puts in (3, 6, 8, 10):
        await td.until(lambda puts=puts: len(td.seen("trial")) == puts)
        if puts < 10:
            await td.jump_to(td.clock.now + d_t * NS)
    return d_t


async def test_a_delayed_claim_reply_never_reads_early(tmp_path) -> None:
    """The sandbox API commits the claim at 0, its reply arrives at 30 s, and it signals
    ``deadline_run_id`` at ``run_deadline_seconds + 10``. The record's ``elapsed_seconds`` (from
    ``claim.sent_ns``) is at least ``run_deadline_seconds + 10`` and the signal is not early;
    the claim latency (30 s) is in ``run_open``. The trials in flight are cut."""
    holder: dict[str, Any] = {}

    async def delayed_claim(request: httpx.Request) -> httpx.Response:
        await holder["td"].clock.sleep(30)
        return httpx.Response(200, json={"run_id": "run-1", "spec": holder["td"].spec})

    td = await make_td(
        tmp_path, task_ids=LONG_TASKS, runner=hang(), claim=delayed_claim, parallel=3
    )
    holder["td"] = td
    rds = td.spec["limits"]["run_deadline_seconds"]
    signal_at = START_NS + (rds + 10) * NS

    def heartbeat(request: httpx.Request) -> httpx.Response:
        reached = td.clock.now >= signal_at
        return httpx.Response(
            200, json={"cancel_run_id": None, "deadline_run_id": "run-1" if reached else None}
        )

    td.sandbox_api.answer("POST", "heartbeat", *[heartbeat] * 1000)
    td.start()
    await td.until(lambda: len(td.seen("claim")) == 1)
    await td.jump_to(START_NS + 30 * NS)
    await _long_run(td)
    await td.jump_to(signal_at - NS)  # a heartbeat: not yet
    assert records_of(td.records, "run_deadline") == []
    beat_at = signal_at - NS + int(td_main.HEARTBEAT_SECONDS * NS)
    await td.run_clock_to(beat_at)  # the next heartbeat carries deadline_run_id
    result = await asyncio.wait_for(td.task, 30)
    (run_open,) = records_of(td.records, "run_open")
    assert run_open["claim"]["received_ns"] - run_open["claim"]["sent_ns"] == 30 * NS
    (record,) = records_of(td.records, "run_deadline")
    assert record["source"] == "api_signal" and record["signal_received_ns"] == beat_at
    assert record["elapsed_seconds"] >= rds + 10
    assert not record["elapsed_seconds"] < rds - budgets.DEADLINE_SKEW_SECONDS  # not early
    assert len(record["in_flight"]) == 2
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "run_deadline")
    assert body["manifest"]["stopped"] == "deadline"
    assert body["manifest"]["deadline"]["source"] == "api_signal"
    assert result.finish_status == "completed"


async def test_the_runners_clock_cuts_through_an_api_outage(tmp_path) -> None:
    """The sandbox API is down across the soft deadline. The runner's own clock cuts at
    ``received_ns + run_deadline_seconds + 60 s``: the ``run_deadline`` record precedes every
    cut claim; each cut claim's failed result POST is sent once, never resent; ``finish`` is
    resent with identical bytes until the sandbox API answers, and the manifest says
    ``deadline`` with the earlier cause as its detail."""
    td = await make_td(tmp_path, task_ids=LONG_TASKS, runner=hang(), parallel=3)
    rds = td.spec["limits"]["run_deadline_seconds"]
    down = {"on": False}
    inner = td.sandbox_api.handle

    async def outage(request: httpx.Request) -> httpx.Response:
        if down["on"]:
            td.sandbox_api.seen.append(request)
            raise httpx.ConnectError("the API is down", request=request)
        return await inner(request)

    td.env.transport = httpx.MockTransport(outage)
    td.start()
    await _long_run(td)
    posted_before = len(td.seen("result"))
    down["on"] = True
    cut_at = START_NS + (rds + budgets.DEADLINE_SKEW_SECONDS) * NS
    await td.jump_to(cut_at - NS)
    assert records_of(td.records, "run_deadline") == []
    await td.jump_to(cut_at)
    await td.until(lambda: len(td.seen("finish")) >= 1)
    await td.run_clock_to(td.clock.now + 40 * NS)  # resends while the API stays down
    sent_down = len(td.seen("finish"))
    down["on"] = False
    await td.run_clock_to(td.clock.now + 20 * NS)
    result = await asyncio.wait_for(td.task, 30)
    (record,) = records_of(td.records, "run_deadline")
    assert record["source"] == "runner_clock" and record["cut_ns"] == cut_at
    assert record["elapsed_seconds"] == rds + budgets.DEADLINE_SKEW_SECONDS
    assert len(record["in_flight"]) == 2
    seqs = {r["op"]: [] for r in td.records}
    for r in td.records:
        seqs[r["op"]].append(r["seq"])
    cut_results = [
        r
        for r in td.records
        if r["op"] == "trial_result" and r["data"]["trial_id"] in record["in_flight"]
    ]
    assert len(cut_results) == 2
    assert all(r["seq"] > seqs["run_deadline"][0] for r in cut_results)  # the record first
    assert all(r["data"]["detail_codes"] == ["run_deadline"] for r in cut_results)
    assert len(td.seen("result")) == posted_before + 2  # one POST per cut claim, never resent
    finishes = td.seen("finish")
    assert sent_down >= 3 and len(finishes) == sent_down + 1
    assert len({r.content for r in finishes}) == 1  # identical bytes
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "run_deadline")
    manifest = body["manifest"]
    assert manifest["stopped"] == "deadline"
    assert manifest["stopped_detail"] == "result_post_failed:TransportFailure"
    assert result.finish_status == "completed" and result.exit_code == 0


async def test_a_run_deadline_passed_refusal_is_the_api_signal(tmp_path) -> None:
    """SL-04: the sandbox API refuses the trial upsert ``run_deadline_passed``: the ``run_deadline``
    record (``api_signal``) is appended, nothing is cut, and the run finishes
    ``failed``/``run_deadline`` with ``stopped: deadline``."""
    td = await make_td(tmp_path, runner=hang())
    td.sandbox_api.answer(
        "PUT",
        "trial",
        envelope(400, "invalid_request", {"field": "run_id", "reason": "run_deadline_passed"}),
    )
    result = await asyncio.wait_for(td.start(), 30)
    (record,) = records_of(td.records, "run_deadline")
    assert record["source"] == "api_signal" and record["in_flight"] == []
    assert record["signal_received_ns"] is not None
    assert "trial_result" not in td.kinds()
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "run_deadline")
    assert body["manifest"]["stopped"] == "deadline" and body["manifest"]["stopped_detail"] is None
    assert result.finish_status == "completed"


# ---------------------------------------------------------------------- the finish resend


class FinishApi:
    def __init__(self, answers: list[Any] | None = None) -> None:
        self.sent: list[tuple[int, bytes]] = []
        self.answers = answers or []
        self.clock: ManualClock | None = None

    async def finish(self, run_id: str, body: bytes) -> httpx.Response:
        assert self.clock is not None
        self.sent.append((self.clock.now, body))
        if self.answers:
            answer = self.answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer
        raise TransportFailure("the API is down", sent=True)


async def _drive(clock: ManualClock, task: asyncio.Task) -> None:
    while not task.done():
        for _ in range(5):
            await asyncio.sleep(0)
        wake = clock.next_wake()
        if wake is not None:
            clock.advance_to(wake)


@pytest.mark.parametrize("bound", ["window", "lifetime", "hard_deadline"])
async def test_the_finish_resend_stops_at_each_of_its_bounds(bound) -> None:
    """Identical bytes, backoff at most 15 s, until the earliest of 600 s after the first
    send, the TD's remaining lifetime falling to 300 s, and ``claim.sent_ns +
    run_deadline_seconds + 960 s``; then ``outcome_unknown``."""
    clock = ManualClock(START_NS)
    api = FinishApi()
    api.clock = clock
    rds = 3600
    first = START_NS
    stop_at = {
        "window": first + 600 * NS,
        "lifetime": first + 200 * NS,
        "hard_deadline": first + 100 * NS,
    }[bound]
    claim_sent = {
        "window": first,
        "lifetime": first,
        "hard_deadline": stop_at - (rds + budgets.HARD_DEADLINE_GRACE_SECONDS) * NS,
    }[bound]
    lifetime_end = stop_at + 300 * NS if bound == "lifetime" else None
    task = asyncio.ensure_future(
        send_finish(
            api,  # type: ignore[arg-type]
            clock,
            "run-1",
            b'{"state":"completed"}',
            claim_sent_ns=claim_sent,
            run_deadline_seconds=rds,
            lifetime_end=lifetime_end,
        )
    )
    await _drive(clock, task)
    assert task.result() == ("outcome_unknown", None)
    times = [at for at, _ in api.sent]
    assert len({body for _, body in api.sent}) == 1  # identical bytes
    assert times[0] == first and times[-1] == stop_at and all(t <= stop_at for t in times)
    gaps = [(b - a) / NS for a, b in zip(times, times[1:], strict=False)]
    assert max(gaps) <= td_main.FINISH_BACKOFF_CAP and gaps[:4] == [1.0, 2.0, 4.0, 8.0]


@pytest.mark.parametrize(
    ("answers", "expected"),
    [
        ([httpx.Response(200, json={})], ("completed", 200)),
        ([TransportFailure("lost", sent=True), httpx.Response(200)], ("completed", 200)),
    ],
)
async def test_the_finish_resend_ends_at_the_apis_answer(answers, expected) -> None:
    clock = ManualClock(START_NS)
    api = FinishApi(list(answers))
    api.clock = clock
    task = asyncio.ensure_future(
        send_finish(
            api,  # type: ignore[arg-type]
            clock,
            "run-1",
            b"{}",
            claim_sent_ns=START_NS,
            run_deadline_seconds=3600,
            lifetime_end=None,
        )
    )
    await _drive(clock, task)
    assert task.result() == expected and len(api.sent) == len(answers)


@pytest.mark.parametrize(
    ("status", "resent"), [(400, False), (409, False), (429, True), (503, True)]
)
async def test_a_refused_finish_is_resent_only_when_the_api_may_answer_later(
    status, resent
) -> None:
    from chutes_sandboxes.client import ApiError

    clock = ManualClock(START_NS)
    api = FinishApi([ApiError(status, "x", "refused"), httpx.Response(200)])
    api.clock = clock
    task = asyncio.ensure_future(
        send_finish(
            api,  # type: ignore[arg-type]
            clock,
            "run-1",
            b"{}",
            claim_sent_ns=START_NS,
            run_deadline_seconds=3600,
            lifetime_end=None,
        )
    )
    await _drive(clock, task)
    assert task.result() == (("completed", 200) if resent else ("failed", status))


# ----------------------------------------------------- spec recomputation (spec_mismatch)


@pytest.mark.parametrize(
    "edit",
    [
        "parallel",
        "attempt_seconds",
        "failed_attempt_seconds",
        "timeouts",
        "attempts",
        "tree",
        "deadline",
        "phases",
        "task",
    ],
)
def test_each_recomputed_field_is_checked(edit) -> None:
    spec, record = make_run("GT-01")
    task = spec["tasks"][0]
    if edit == "parallel":
        spec["parallel_trials"] += 1
    elif edit == "attempt_seconds":
        task["budget"]["attempt_seconds"] -= 1
    elif edit == "failed_attempt_seconds":
        task["budget"]["failed_attempt_seconds"] += 1
    elif edit == "timeouts":
        task["timeouts"]["agent"] += 1
    elif edit == "attempts":
        task["attempts_allowed"] = 1
    elif edit == "tree":
        task["tree_sha256"] = "0" * 64
    elif edit == "deadline":
        spec["limits"]["run_deadline_seconds"] += 1
    elif edit == "phases":
        spec["phase_budgets"]["teardown"] += 1
    else:
        task["task_id"] = "not-in-the-record"
    assert recompute_spec(spec, record) != []


def _at_parallel(spec: dict, record: dict, parallel: int) -> None:
    """``spec`` (a ``make_run`` spec) at ``parallel`` trials, its W and deadline recomputed."""
    agent = td_main.budget_agent(spec["set"]["harness"], spec["agent"])
    bound = budgets.run_bound(
        [td_main.record_task(record, spec["set"]["set_id"], t["task_id"]) for t in spec["tasks"]],
        agent=agent,
        harness=spec["set"]["harness"],
        grading_mode=spec["set"]["grading_mode"],
        parallel=parallel,
    )
    spec["parallel_trials"] = parallel
    spec["limits"]["worst_case_seconds"] = bound.worst_case_seconds
    spec["limits"]["run_deadline_seconds"] = bound.run_deadline_seconds


@pytest.mark.parametrize("parallel", [1, 2, 3, 5])
def test_a_spec_at_any_parallel_trials_up_to_its_tasks_agrees(parallel) -> None:
    """The spec's own ``parallel_trials`` (the user's choice, 1 to min(20, tasks)) is
    taken, and W is recomputed at it."""
    spec, record = make_run("GT-01", task_ids=[f"t{i}" for i in range(5)])
    _at_parallel(spec, record, parallel)
    assert recompute_spec(spec, record) == []
    # The same p with the default's W is a mismatch.
    if parallel != 5:
        spec["limits"]["worst_case_seconds"] += 1
        assert "worst_case_seconds" in recompute_spec(spec, record)


@pytest.mark.parametrize("parallel", [0, 6, 21, True, "3"])
def test_a_spec_parallel_trials_outside_1_to_its_tasks_is_a_mismatch(parallel) -> None:
    spec, record = make_run("GT-01", task_ids=[f"t{i}" for i in range(5)])
    spec["parallel_trials"] = parallel
    assert "p" in recompute_spec(spec, record)


async def test_a_spec_mismatch_stops_the_run_before_any_trial(tmp_path) -> None:
    td = await make_td(
        tmp_path, runner=hang(), record_edit=lambda r: r["tasks"][0]["timeouts"].update(agent=1)
    )
    result = await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and td.provider_seen == []  # no lookup, no trial
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")
    assert body["manifest"]["stopped"] == "spec_mismatch"
    assert body["manifest"]["stopped_detail"] == "SpecMismatch"
    assert result.finish_status == "completed"


async def test_a_spec_whose_digest_is_not_the_sessions_is_a_mismatch(tmp_path) -> None:
    td = await make_td(tmp_path, runner=hang())
    td.sink.handover_doc["run_spec_sha256"] = "0" * 64
    await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == []
    assert td.finish_body()["reason"] == "spec_mismatch"


@pytest.mark.parametrize("corpus", ["v3"])
@pytest.mark.parametrize(
    "nonce",
    ["stg5-t5-" + "0f" * 16, "0F" * 16, "0f" * 15, "0f" * 65],
    ids=["printable", "upper-case", "short", "long"],
)
async def test_a_spec_whose_client_nonce_fails_the_schema_ends_spec_mismatch(
    tmp_path, corpus, nonce
) -> None:
    """A claimed run whose nonce is outside run spec v1 and v2's form (lowercase hex of 32-128;
    the manifest's too), such as any printable nonce of 1-128 characters: the runner refuses the
    spec (``spec_mismatch``) and ends cleanly, with no trial, ``finish`` with ``spec_mismatch`` and
    a valid signed manifest whose ``client_nonce`` is null (the runner signs no nonce outside the
    contract), never an uncaught ``ValidationError`` from ``build_manifest``."""
    td = await make_td(
        tmp_path, corpus=corpus, runner=hang(), spec_edit=lambda s: s.update(client_nonce=nonce)
    )
    result = await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and td.provider_seen == []
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")
    manifest = body["manifest"]
    validate_run_manifest(manifest)
    assert (manifest["stopped"], manifest["stopped_detail"]) == ("spec_mismatch", "SpecMismatch")
    assert manifest["client_nonce"] is None
    assert manifest["run_spec_sha256"] == ss.canonical_sha256(td.spec)
    assert result.exit_code == 0 and result.finish_status == "completed"
    finish = [r for r in td.records if r["op"] == "run_finish"]
    assert len(finish) == 1


# --------------------------------------------------------- run spec v2 and the v3 session


def _spying_recorder(monkeypatch) -> list:
    """The recorders ``run_td`` makes (to read the record schema it keeps the chain in)."""
    made: list = []
    base = td_main.rec.Recorder

    def factory(*args, **kwargs):
        recorder = base(*args, **kwargs)
        made.append(recorder)
        return recorder

    monkeypatch.setattr(td_main.rec, "Recorder", factory)
    return made


@pytest.mark.parametrize("golden, tee", [("GT-01", "tdx"), ("GR-08", "sev-snp")])
async def test_a_v3_runner_session_runs_its_run_spec_v2(tmp_path, monkeypatch, golden, tee):
    """A v3 runner TD (each TEE) takes the claimed run spec v2 whose ``tee_type`` is its own,
    runs the trial and finishes; its records are kept in record v3, the session's schema."""
    made = _spying_recorder(monkeypatch)
    td = await make_td(tmp_path, golden=golden, corpus="v3", runner=finishing("failed"))
    assert (td.spec["schema"], td.spec["tee_type"]) == (ss.RUN_SPEC_SCHEMA_V8, tee)
    result = await asyncio.wait_for(td.start(), 30)
    assert result.exit_code == 0 and result.finish_status == "completed"
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("completed", None)
    assert "trial_open" in td.kinds()
    (recorder,) = made
    assert recorder.record_schema == ss.RECORD_SCHEMA_V3
    assert recorder.records and {r["schema"] for r in recorder.records} == {ss.RECORD_SCHEMA_V3}


def _v1_spec(spec: dict) -> None:
    spec["schema"] = ss.RUN_SPEC_SCHEMA
    del spec["tee_requested"], spec["tee_type"]
    del spec["set"]["catalog_statement_sha256"]
    del spec["phase_budgets"]["session_start"]


@pytest.mark.parametrize(
    "case",
    ["v1-spec-on-v3", "v2-spec-on-v2", "tdx-spec-on-snp", "snp-spec-on-tdx", "named-tee-other"],
)
async def test_a_spec_the_session_does_not_take_stops_the_run_before_any_trial(tmp_path, case):
    """A run spec v1 gets no J12 row, so a v3 runner session refuses a run spec v1 (and a v2 session
    a run spec v2); a run spec v2 whose ``tee_type`` is not the runner TD's own TEE, or that its
    ``tee_requested`` does not allow, is refused too: ``spec_mismatch`` before any trial or model
    call."""
    golden, corpus, spec_edit, session_edit = {
        "v1-spec-on-v3": ("GT-01", "v3", _v1_spec, None),
        "v2-spec-on-v2": ("GT-01", "v3", None, lambda s: s.update(schema=ss.SESSION_SCHEMA_V2)),
        "tdx-spec-on-snp": ("GT-01", "v3", None, lambda s: s.update(tee_type="sev-snp")),
        "snp-spec-on-tdx": ("GR-08", "v3", None, lambda s: s.update(tee_type="tdx")),
        "named-tee-other": (
            "GR-08",
            "v3",
            lambda s: s.update(tee_requested="tdx"),
            None,
        ),
    }[case]
    td = await make_td(
        tmp_path,
        golden=golden,
        corpus=corpus,
        runner=hang(),
        spec_edit=spec_edit,
        session_edit=session_edit,
    )
    result = await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and td.provider_seen == []
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")
    assert result.finish_status == "completed"


@pytest.mark.parametrize(
    "session, spec, expected",
    [
        (
            {"schema": ss.SESSION_SCHEMA_V3, "tee_type": "tdx"},
            {"schema": ss.RUN_SPEC_SCHEMA_V8, "tee_requested": "any", "tee_type": "tdx"},
            [],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V3, "tee_type": "sev-snp"},
            {"schema": ss.RUN_SPEC_SCHEMA_V8, "tee_requested": "sev-snp", "tee_type": "sev-snp"},
            [],
        ),
        ({"schema": ss.SESSION_SCHEMA_V2}, {"schema": ss.RUN_SPEC_SCHEMA}, []),
        (
            {"schema": ss.SESSION_SCHEMA_V3, "tee_type": "tdx"},
            {"schema": ss.RUN_SPEC_SCHEMA},
            ["spec version"],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V2},
            {"schema": ss.RUN_SPEC_SCHEMA_V8, "tee_requested": "any", "tee_type": "tdx"},
            ["spec version"],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V3, "tee_type": "sev-snp"},
            {"schema": ss.RUN_SPEC_SCHEMA_V8, "tee_requested": "any", "tee_type": "tdx"},
            ["tee_type"],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V3, "tee_type": "tdx"},
            {"schema": ss.RUN_SPEC_SCHEMA_V8, "tee_requested": "sev-snp", "tee_type": "tdx"},
            ["tee_requested"],
        ),
        # A v4 session runs a run spec v5 as a v3; no other session does.
        (
            {"schema": ss.SESSION_SCHEMA_V4, "tee_type": "tdx"},
            {"schema": ss.RUN_SPEC_SCHEMA_V6, "tee_requested": "any", "tee_type": "tdx"},
            [],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V4, "tee_type": "tdx"},
            {"schema": ss.RUN_SPEC_SCHEMA_V9, "tee_requested": "any", "tee_type": "tdx"},
            [],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V3, "tee_type": "tdx"},
            {"schema": ss.RUN_SPEC_SCHEMA_V6, "tee_requested": "any", "tee_type": "tdx"},
            ["spec version"],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V5, "tee_type": "tdx"},
            {"schema": ss.RUN_SPEC_SCHEMA_V6, "tee_requested": "any", "tee_type": "tdx"},
            ["spec version"],
        ),
    ],
    ids=[
        "tdx-any",
        "snp-snp",
        "v2-v1",
        "v3-v1",
        "v2-v2",
        "tee-differs",
        "request-differs",
        "v4-v5",
        "v4-v3",
        "v3-v5",
        "v5-v5",
    ],
)
def test_tee_problems(session, spec, expected) -> None:
    assert td_main.tee_problems(spec, session) == expected


# --------------------------------------------------------- run spec v3 and the v4 session


@pytest.mark.parametrize(
    "golden, tee, boundary",
    [
        ("GT-01", "tdx", ISOLATED_RUN),
        ("GR-08", "sev-snp", ISOLATED_RUN),
        ("GT-02", "tdx", SHARED_TRIAL),  # a model run's patch-transfer trials, opted in
    ],
    ids=["tdx-isolated", "snp-isolated", "tdx-shared-trial"],
)
async def test_a_v4_runner_session_runs_its_run_spec_v3(
    tmp_path, monkeypatch, golden, tee, boundary
):
    """A v4 runner TD, an isolated VM's, takes the claimed run spec v3 whose ``tee_type`` is its
    own, with either boundary, runs the trial and finishes; its records are kept in record v4, the
    session's schema."""
    made = _spying_recorder(monkeypatch)
    td = await make_td(
        tmp_path, golden=golden, corpus="v4", boundary=boundary, runner=finishing("failed")
    )
    assert (td.spec["schema"], td.spec["tee_type"]) == (ss.RUN_SPEC_SCHEMA_V9, tee)
    assert td.spec["boundary"] == boundary
    result = await asyncio.wait_for(td.start(), 30)
    assert result.exit_code == 0 and result.finish_status == "completed"
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("completed", None)
    assert "trial_open" in td.kinds()
    (recorder,) = made
    assert recorder.record_schema == ss.RECORD_SCHEMA_V4
    assert recorder.records and {r["schema"] for r in recorder.records} == {ss.RECORD_SCHEMA_V4}


def _r13(spec: dict) -> None:
    spec["boundary"] = dict(SHARED_TRIAL, agent_grader_opt_in=False)


def _run_scope(spec: dict) -> None:
    spec["boundary"] = dict(SHARED_TRIAL, scope="run")


def _v2_spec(spec: dict) -> None:
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V8
    del spec["boundary"]


def _shared_runner(session: dict) -> None:
    session["boundary"] = {
        "member": {
            "cotenants_at_start": 0,
            "ledger_head_at_start": {"seq": 0, "sha256": HEX},
            "member_id": "5d07508e-f270-4cbe-ab45-c8c5a9a9e766",
            "member_session_sha256": HEX,
        },
        "mode": "shared_vm",
        "slot": ss.slot_block(0, "medium"),
        "trust_domain": {"id": HEX, "kind": "run"},
    }


@pytest.mark.parametrize(
    "case, golden, spec_edit, session_edit",
    [
        ("v2-spec-on-v4", "GT-01", _v2_spec, None),
        ("v3-spec-on-v3", "GT-01", None, lambda s: s.update(schema=ss.SESSION_SCHEMA_V3)),
        ("tdx-spec-on-snp", "GT-01", None, lambda s: s.update(tee_type="sev-snp")),
        ("model-agent-without-opt-in", "GT-02", _r13, None),  # R13
        ("model-agent-in-run-scope", "GT-02", _run_scope, None),  # R9
        ("shared-on-shared-grading", "GT-01", lambda s: s.update(boundary=SHARED_TRIAL), None),
        ("runner-in-a-shared-vm", "GT-01", None, _shared_runner),
        ("runner-without-boundary", "GT-01", None, lambda s: s.pop("boundary")),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
async def test_a_v3_spec_or_v4_session_the_runner_does_not_take_stops_the_run(
    tmp_path, case, golden, spec_edit, session_edit
) -> None:
    """A v4 runner session refuses a run spec v2 (and a v3 session a run spec v3); a run spec v3
    whose boundary R9, R10 or R13 refuses (J14 rule 1), or a runner session that is not an
    isolated VM's (J14 rule 2), is refused too: ``spec_mismatch`` before any trial
    or model call."""
    td = await make_td(
        tmp_path,
        golden=golden,
        corpus="v4",
        runner=hang(),
        spec_edit=spec_edit,
        session_edit=session_edit,
    )
    result = await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and td.provider_seen == []
    assert "trial_open" not in td.kinds()
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")
    assert result.finish_status == "completed"


V4_SESSION = {"schema": ss.SESSION_SCHEMA_V4, "tee_type": "tdx", "boundary": ss.ISOLATED_BOUNDARY}


@pytest.mark.parametrize(
    "session, spec, expected",
    [
        (
            V4_SESSION,
            {"schema": ss.RUN_SPEC_SCHEMA_V9, "tee_requested": "any", "tee_type": "tdx"},
            [],
        ),
        (
            dict(V4_SESSION, tee_type="sev-snp"),
            {"schema": ss.RUN_SPEC_SCHEMA_V9, "tee_requested": "sev-snp", "tee_type": "sev-snp"},
            [],
        ),
        (
            V4_SESSION,
            {"schema": ss.RUN_SPEC_SCHEMA_V8, "tee_requested": "any", "tee_type": "tdx"},
            ["spec version"],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V3, "tee_type": "tdx"},
            {"schema": ss.RUN_SPEC_SCHEMA_V9, "tee_requested": "any", "tee_type": "tdx"},
            ["spec version"],
        ),
        (
            {"schema": ss.SESSION_SCHEMA_V2},
            {"schema": ss.RUN_SPEC_SCHEMA_V9, "tee_requested": "any", "tee_type": "tdx"},
            ["spec version"],
        ),
        (
            dict(V4_SESSION, tee_type="sev-snp"),
            {"schema": ss.RUN_SPEC_SCHEMA_V9, "tee_requested": "any", "tee_type": "tdx"},
            ["tee_type"],
        ),
        (
            V4_SESSION,
            {"schema": ss.RUN_SPEC_SCHEMA_V9, "tee_requested": "sev-snp", "tee_type": "tdx"},
            ["tee_requested"],
        ),
    ],
    ids=["tdx-any", "snp-snp", "v4-v2", "v3-v3", "v2-v3", "tee-differs", "request-differs"],
)
def test_tee_problems_of_a_v4_session(session, spec, expected) -> None:
    assert td_main.tee_problems(spec, session) == expected


def _spec_v3(agent: str, mode: str, boundary: Any) -> dict:
    return {
        "schema": ss.RUN_SPEC_SCHEMA_V9,
        "agent": agent,
        "set": {"grading_mode": mode},
        "boundary": boundary,
    }


@pytest.mark.parametrize(
    "spec, session, expected",
    [
        (_spec_v3("terminus-2", "shared", ISOLATED_RUN), V4_SESSION, []),
        (_spec_v3("oracle", "patch_transfer", dict(SHARED_TRIAL, scope="run")), V4_SESSION, []),
        (
            _spec_v3("oracle", "patch_transfer", dict(SHARED_TRIAL, agent_grader_opt_in=False)),
            V4_SESSION,
            [],
        ),
        (_spec_v3("terminus-2", "patch_transfer", SHARED_TRIAL), V4_SESSION, []),
        (
            _spec_v3("terminus-2", "patch_transfer", dict(SHARED_TRIAL, agent_grader_opt_in=False)),
            V4_SESSION,
            ["boundary: agent_grader_needs_opt_in"],
        ),
        (
            _spec_v3("terminus-2", "patch_transfer", dict(SHARED_TRIAL, scope="run")),
            V4_SESSION,
            ["boundary: run_scope_needs_oracle"],
        ),
        (
            _spec_v3("oracle", "shared", SHARED_TRIAL),
            V4_SESSION,
            ["boundary: nothing_to_share"],
        ),
        (
            _spec_v3("oracle", "patch_transfer", {"mode": "shared_vm"}),
            V4_SESSION,
            ["boundary: boundary_malformed"],
        ),
        (_spec_v3("oracle", "patch_transfer", None), V4_SESSION, ["boundary: boundary_malformed"]),
        (
            _spec_v3("oracle", "patch_transfer", ISOLATED_RUN),
            dict(V4_SESSION, boundary=dict(ss.ISOLATED_BOUNDARY, mode="shared_vm")),
            ["runner boundary"],
        ),
        (
            _spec_v3("oracle", "patch_transfer", ISOLATED_RUN),
            {"schema": ss.SESSION_SCHEMA_V4, "tee_type": "tdx"},
            ["runner boundary"],
        ),
        ({"schema": ss.RUN_SPEC_SCHEMA_V8}, {"schema": ss.SESSION_SCHEMA_V3}, []),
        ({"schema": ss.RUN_SPEC_SCHEMA}, {"schema": ss.SESSION_SCHEMA_V2}, []),
    ],
    ids=[
        "isolated",
        "oracle-run-scope",
        "oracle-trial-no-opt-in",
        "model-trial-opted-in",
        "r13",
        "r9",
        "r10",
        "malformed",
        "missing",
        "runner-shared",
        "runner-no-boundary",
        "v2-spec",
        "v1-spec",
    ],
)
def test_boundary_problems(spec, session, expected) -> None:
    """J14 rules 1 and 2 at the runner's start: the spec's boundary passes R9, R10 and R13 (the
    shared ``run_boundary_refusal``), and a v4 runner session is an isolated VM's. A run spec
    v1 or v2 has no boundary to check."""
    assert td_main.boundary_problems(spec, session) == expected


# --------------------------------------------------------------------------- closure


@pytest.mark.parametrize("caches", ["baked", "none"])
def test_the_cache_copy_runs_only_when_the_record_keeps_caches(tmp_path, caches) -> None:
    source = tmp_path / "source"
    (source / "datasets").mkdir(parents=True)
    data = b"cached rows"
    (source / "datasets/rows.arrow").write_bytes(data)
    record = {
        "caches": caches,
        "closure": {
            "files": [
                {
                    "path": str(source / "datasets/rows.arrow"),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            ]
        },
    }
    environ: dict[str, str] = {}
    copied = prepare_caches(record, source=source, work=tmp_path / "work", environ=environ)
    target = tmp_path / "work/cache/hf"
    assert copied is (caches == "baked")
    assert (target / "datasets/rows.arrow").exists() is (caches == "baked")
    assert environ == {"HF_HOME": str(target), "HF_DATASETS_CACHE": str(target / "datasets")}


def test_a_cache_file_outside_the_closure_manifest_is_refused(tmp_path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "extra.bin").write_bytes(b"x")
    with pytest.raises(ClosureViolation):
        prepare_caches(
            {"caches": "baked", "closure": {"files": []}},
            source=source,
            work=tmp_path / "work",
            environ={},
        )


# ----------------------------------------------------------------------------- the claim


async def test_a_claim_answered_204_is_asked_again_with_a_new_send_time(tmp_path) -> None:
    """A 204 commits nothing, so ``sent_ns`` is the send of the attempt the API answered."""
    td = await make_td(tmp_path)
    td.sandbox_api.answers[("POST", "claim")].insert(0, httpx.Response(204))
    td.start()
    await td.until(lambda: len(td.seen("claim")) == 1)
    await td.run_clock_to(START_NS + int(td_main.CLAIM_RETRY_SECONDS * NS))
    await asyncio.wait_for(td.task, 30)
    (run_open,) = records_of(td.records, "run_open")
    sent = START_NS + int(td_main.CLAIM_RETRY_SECONDS * NS)
    assert run_open["claim"] == {"sent_ns": sent, "received_ns": sent}


async def test_a_lost_claim_reply_keeps_the_earlier_send_time(tmp_path) -> None:
    """A lost reply may have committed the claim, so its send time is kept."""
    td = await make_td(tmp_path)

    def lost(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadError("lost", request=request)

    td.sandbox_api.answers[("POST", "claim")].insert(0, lost)
    td.start()
    await td.until(lambda: len(td.seen("claim")) == 1)
    await td.run_clock_to(START_NS + int(td_main.CLAIM_RETRY_SECONDS * NS))
    await asyncio.wait_for(td.task, 30)
    (run_open,) = records_of(td.records, "run_open")
    assert run_open["claim"]["sent_ns"] == START_NS
    assert run_open["claim"]["received_ns"] == START_NS + int(td_main.CLAIM_RETRY_SECONDS * NS)


def test_models_body_lists_the_golden_model() -> None:
    names = [item["id"] for item in json.loads(MODELS_BODY)["data"]]
    assert _golden_spec("GT-01")["model"]["model"] in names


# ------------------------------------------------------------------- the installed runner


REPO_ROOT = Path(__file__).resolve().parents[2]
WHEELHOUSE = REPO_ROOT / "tests/fixtures/wheelhouse"
# What the runner image installs non-editably (envs/<harness>, ``uv sync --no-editable``): the
# project's wheel with its three packages, built offline from the committed wheelhouse. README.md
# is the wheel's description; the image's context, a ``git archive``, holds it.
PROJECT_INPUTS = (
    "pyproject.toml",
    "LICENSE",
    "README.md",
    "src/chutes_sandboxes",
    "runners/chutes_sandboxes_runner",
    "builder/chutes_sandboxes_builder",
    "tools/build-constraints.txt",
)
INSTALLED_ENTRY = """
import asyncio, json, sys
from pathlib import Path
installed, purelib, repo, work, golden = sys.argv[1:6]
# The repository only for tests.* (it holds no runner package); its tests ahead of any
# third-party "tests" package in the environment.
sys.path[:0] = [installed, repo, purelib]
from chutes_sandboxes import catalog
from chutes_sandboxes_runner import td_main
from tests.unit import test_td_main as t

async def main():
    td = await t.make_td(Path(work), golden=golden, runner=t.finishing("failed"))
    result = await asyncio.wait_for(td.start(), 60)
    body = td.finish_body()
    print(json.dumps({
        "td_main": td_main.__file__,
        "catalog_present": catalog.CATALOG_PATH.exists(),
        "exit_code": result.exit_code,
        "finish": [body["state"], body["reason"], body["manifest"]["stopped"]],
        "kinds": td.kinds(),
        "trials": len(td.seen("trial")),
        "classes": [json.loads(r.content)["class"] for r in td.seen("result")],
    }))

asyncio.run(main())
"""


@pytest.fixture(scope="module")
def installed_runner(tmp_path_factory) -> Path:
    """The project's wheel, built offline and unpacked as the image's environment holds it: no
    ``catalog/`` beside it, no repository on the path."""
    import shutil
    import subprocess
    import zipfile

    uv = shutil.which("uv")
    assert uv is not None, "uv builds the runner's wheel"
    base = tmp_path_factory.mktemp("runner-wheel")
    project = base / "project"
    for rel in PROJECT_INPUTS:
        source = REPO_ROOT / rel
        if source.is_dir():
            shutil.copytree(source, project / rel, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            (project / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, project / rel)
    argv = [uv, "build", "--wheel", "--no-config", "--out-dir", str(base / "out")]
    argv += ["--build-constraints", str(project / "tools/build-constraints.txt")]
    argv += ["--require-hashes", "--offline", "--no-index", "--find-links", str(WHEELHOUSE)]
    argv += ["--cache-dir", str(base / "cache"), str(project)]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-2000:]
    (wheel,) = (base / "out").glob("*.whl")
    installed = base / "site"
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        assert "chutes_sandboxes_runner/td_main.py" in names
        assert not [n for n in names if n.endswith(("sets.json", "sets.schema.json"))]
        archive.extractall(installed)
    return installed


@pytest.mark.parametrize("golden", ["GT-01", "GT-04"])
def test_the_installed_runner_runs_a_trial_without_a_catalog(
    installed_runner: Path, tmp_path: Path, golden: str
) -> None:
    """``run_td`` from the installed wheel (Harbor model runs, GT-01 and GT-04), with
    no catalog injected and none at any repository path, claims, runs its trial and finishes
    ``completed``: the set metadata comes from the validated spec."""
    import subprocess
    import sysconfig

    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", INSTALLED_ENTRY, str(installed_runner)]
        + [sysconfig.get_paths()["purelib"], str(REPO_ROOT), str(tmp_path), golden],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stderr[-3000:]
    report = json.loads(proc.stdout.splitlines()[-1])
    assert report["td_main"].startswith(str(installed_runner))
    assert report["catalog_present"] is False
    assert report["exit_code"] == 0 and report["finish"] == ["completed", None, None]
    assert report["trials"] == 1 and report["classes"] == ["failed"]
    assert report["kinds"][0] == "run_open" and "trial_result" in report["kinds"]


async def test_the_baked_task_images_reach_the_pre_use_check(tmp_path) -> None:
    """``run_td`` loads the runner image's baked task images (``<tasks root>/task-images.json``)
    into the run's bindings, where the pre-use check derives each sandbox's runtime block from
    them."""
    seen: dict[str, Any] = {}

    async def runner(ctx):
        bindings = ctx.client.bindings
        seen.update(builds=dict(bindings.builds), imports=dict(bindings.imports))
        return trial_result(ctx, "failed")

    td = await make_td(tmp_path, runner=runner)
    doc = {
        "builds": {"a" * 64: {"image": {"uncompressed_bytes": 1}}},
        "imports": {"7": {"compressed_bytes": 1}},
    }
    td.env.tasks_root.mkdir(parents=True, exist_ok=True)
    (td.env.tasks_root / td_main.TASK_IMAGES_FILE).write_text(json.dumps(doc))
    await asyncio.wait_for(td.start(), 30)
    assert seen == doc


TRACEBACK_ENTRY = """
import asyncio, sys
from pathlib import Path
src, runners, repo, work = sys.argv[1:5]
sys.path[:0] = [src, runners, repo]
import httpx
from chutes_sandboxes_runner import td_main
from tests.unit import test_td_main as t

async def main():
    async def claim(request: httpx.Request) -> httpx.Response:
        raise RuntimeError("the provider echoed " + t.KEY + " and " + t.CREDENTIAL)

    td = await t.make_td(Path(work), claim=claim)
    await td_main.run_td(td.env)

asyncio.run(main())
"""


def test_an_uncaught_exception_carrying_the_key_is_redacted_on_stderr(tmp_path) -> None:
    """``run_td`` installs the stream redaction too. In a fresh interpreter,
    an exception whose text carries the provider key and the run credential escapes the run;
    the traceback the interpreter writes to stderr names the error, never the secrets."""
    import subprocess

    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-c", TRACEBACK_ENTRY]
        + [str(REPO_ROOT / "src"), str(REPO_ROOT / "runners"), str(REPO_ROOT), str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode != 0
    assert "RuntimeError: the provider echoed <redacted> and <redacted>" in proc.stderr
    assert KEY not in proc.stderr + proc.stdout and CREDENTIAL not in proc.stderr + proc.stdout


def test_the_set_metadata_comes_from_the_spec() -> None:
    """The run's set doc: the spec's set, harness and grading mode, the mode's fixed label and
    the environment's harness version."""
    from chutes_sandboxes.catalog import LABELS

    for golden, version in (("GT-01", "0.25.0"), ("GT-02", "0.25.0"), ("GT-04", "0.25.0")):
        spec = _golden_spec(golden)
        doc = td_main.set_doc_of(spec)
        mode = spec["set"]["grading_mode"]
        assert doc == {
            "set_id": spec["set"]["set_id"],
            "harness": spec["set"]["harness"],
            "harness_version": version,
            "grading": {"mode": mode, "label": LABELS[mode]},
        }


# ------------------------------------------------------- the OpenShell variant (run spec v4)


def _variant_spec(spec: dict) -> None:
    """The v4 corpus's run spec v3 as the sandbox API signs a variant run
    (``runner_td.variant_spec``): run spec v4 with the installed CLI, the digests this runner image
    pins, the agent plan without a setup phase (the allowlist in its agent and grading phases) and
    no grader plan."""
    from chutes_sandboxes_runner import agents

    allow = spec["egress"]["plans"]["agent"]["agent"]["allow"]
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V7
    spec["agent"] = "claude-code"
    spec["sandbox_variant"] = "openshell"
    spec["openshell"] = {
        "policy_template_sha256": agents.policy_template_sha256(agents.CLAUDE_CODE),
        "run_relay_profile_sha256": agents.relay_profile_sha256(agents.CLAUDE_CODE),
    }
    spec["egress"]["plans"] = {
        "agent": {
            "schema": "chutes.sandbox-egress-plan.v1",
            "setup": None,
            "agent": {"allow": copy.deepcopy(allow)},
            "grading": {"allow": copy.deepcopy(allow)},
        },
        "grader": None,
    }
    validate_run_spec(spec)


def _openrouter_variant_spec(spec: dict) -> None:
    """``_variant_spec`` of an OpenRouter model: these tests' runs are about the relay, and a
    variant run of a Chutes model the TD's list does not mark TEE stops before any trial
    (``td_main.VariantModelNotTee``)."""
    _variant_spec(spec)
    spec["model"]["provider"] = "openrouter"
    validate_run_spec(spec)


def _variant_runner(root: Any) -> Callable[[dict], None]:
    """A variant run's runner session: v5, the runner role, its boot SPKI and, given a relay root
    (``tests.fakes.relay_root.RelayRoot``; shared module revision 3.1), the root it names, issued
    when the root's session was (an hour ago, for a day: the relay's 12 h leaf ends within both)."""

    def edit(session: dict) -> None:
        keys: dict[str, Any] = {"issuer_spki_sha256": "ab" * 32}
        issued = dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)
        if not isinstance(root, str):
            keys.update(root.keys())
            issued = root.issued
        session.update(
            schema=ss.SESSION_SCHEMA_V5,
            role=ss.RUNNER_ROLE,
            sandbox_variant="openshell",
            openshell=None,
            oci_runtime=None,
            keys=keys,
            issued_at=issued.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            lifetime_max_seconds=86400,
        )

    return edit


def _relay_material() -> tuple[Any, dict[str, str]]:
    """A relay root and the handover's relay: the VPC address and the leaf, then the root."""
    from tests.fakes.relay_root import RelayRoot

    root = RelayRoot()
    return root, {**root.material(), "address": "10.128.0.7"}


async def test_a_variant_runner_serves_its_run_spec_v4_through_the_relay(
    tmp_path, monkeypatch
) -> None:
    """A v5 runner session takes the run spec v4 the sandbox API signs for a variant run (an
    installed CLI, timed as Harbor's model agent), starts the model relay with the handover's TLS
    material before any trial, keeps the chain in record v5 and closes the relay at the end."""
    from chutes_sandboxes_runner import variant

    made = _spying_recorder(monkeypatch)
    started: list = []
    real = variant.start_relay

    async def spy(**kwargs):
        relay = await real(**kwargs)
        started.append(relay)
        return relay

    monkeypatch.setattr(variant, "start_relay", spy)
    served: list = []
    real_serve = gate_module.ModelGate.serve

    async def serve(self, *args, **kwargs):
        served.append(self)
        return await real_serve(self, *args, **kwargs)

    monkeypatch.setattr(gate_module.ModelGate, "serve", serve)
    root, material = _relay_material()
    held: dict[str, Any] = {}

    async def runner(ctx):
        held["secrets"] = HOLDER.registered_secrets()
        held["gate"] = list(ctx.gate._secrets)
        return trial_result(ctx, "failed")

    td = await make_td(
        tmp_path,
        golden="GT-01",
        corpus="v4",
        spec_edit=_openrouter_variant_spec,
        session_edit=_variant_runner(root),
        runner=runner,
    )
    td.sink.handover_doc["relay"] = material
    td.env.relay_listen = ("127.0.0.1", 0)
    result = await asyncio.wait_for(td.start(), 30)
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("completed", None)
    assert result.finish_status == "completed" and "trial_open" in td.kinds()
    (relay,) = started
    # Shared module revision 3.1: the relay's issuer is the runner session's relay root, not
    # its boot key.
    assert relay.agent.name == "claude-code" and relay.issuer_spki_sha256 == root.spki
    assert not relay.server.is_serving()  # closed with the run
    # The installed CLI reaches the gate through the relay only, so the Terminus
    # loopback server is never started for a variant run.
    assert served == []
    # The relay's key, as handed over and as one line, is in every secret scan.
    forms = variant.relay_secrets(material)
    assert len(forms) == 2 and all(form in held["secrets"] for form in forms)
    assert all(form.encode() in held["gate"] for form in forms)
    (recorder,) = made
    assert recorder.record_schema == ss.RECORD_SCHEMA_V5
    assert {r["schema"] for r in recorder.records} == {ss.RECORD_SCHEMA_V5}
    run_open = next(r for r in recorder.records if r["op"] == "run_open")
    assert run_open["data"]["agent"] == "claude-code"


def _passing(td: Any, listener: Any) -> list:
    """The sink passes ``listener`` with the handover, as ``RunnerSocket.take_relay_listener``
    does (once); the takes are counted."""
    taken: list = []

    def take() -> Any:
        taken.append(listener if not taken else None)
        return taken[-1]

    td.sink.take_relay_listener = take
    return taken


async def test_a_variant_runner_serves_on_the_listener_its_handover_passed(
    tmp_path, monkeypatch
) -> None:
    """With no test listen address, the relay serves on the socket the handover passed (sandboxd's,
    in the TD's network namespace), never one of its own, and the socket is closed with the run."""
    import socket

    from chutes_sandboxes_runner import variant

    started: list = []
    real = variant.start_relay

    async def spy(**kwargs):
        relay = await real(**kwargs)
        started.append((relay, kwargs, [s.getsockname() for s in relay.server.sockets]))
        return relay

    async def runner(ctx):
        return trial_result(ctx, "failed")

    monkeypatch.setattr(variant, "start_relay", spy)
    root, material = _relay_material()
    td = await make_td(
        tmp_path,
        golden="GT-01",
        corpus="v4",
        spec_edit=_openrouter_variant_spec,
        session_edit=_variant_runner(root),
        runner=runner,
    )
    td.sink.handover_doc["relay"] = material
    listener = socket.create_server(("127.0.0.1", 0))
    bound = listener.getsockname()
    taken = _passing(td, listener)
    td.env.relay_bound = bound  # the test's loopback listener stands in for <VPC address>:18443
    result = await asyncio.wait_for(td.start(), 30)
    assert result.finish_status == "completed" and "trial_open" in td.kinds()
    ((relay, kwargs, serving),) = started
    assert kwargs["sock"] is listener and kwargs["listen"] is None
    assert serving == [bound]  # the relay served on the passed socket alone
    assert not relay.server.is_serving() and listener.fileno() == -1  # closed with the run
    assert taken[0] is listener


async def test_a_variant_run_whose_handover_passed_no_listener_stops_before_any_trial(
    tmp_path,
) -> None:
    root, material = _relay_material()
    td = await make_td(
        tmp_path,
        golden="GT-01",
        corpus="v4",
        spec_edit=_openrouter_variant_spec,
        session_edit=_variant_runner(root),
        runner=hang(),
    )
    td.sink.handover_doc["relay"] = material
    _passing(td, None)
    await asyncio.wait_for(td.start(), 30)
    assert "trial_open" not in td.kinds()
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")


async def test_a_passed_listener_a_run_never_serves_on_is_closed_with_the_run(tmp_path) -> None:
    """A run that stops before its relay (here a spec the runner does not take) leaves no
    listener open in the runner; one the relay refuses (another address) is closed too."""
    import socket

    root, material = _relay_material()
    for case in ("spec mismatch", "another address"):
        (tmp_path / case.replace(" ", "-")).mkdir()
        td = await make_td(
            tmp_path / case.replace(" ", "-"),
            golden="GT-01",
            corpus="v4",
            spec_edit=(
                (
                    lambda s: (
                        _openrouter_variant_spec(s),
                        s["openshell"].update(run_relay_profile_sha256=HEX),
                    )
                )
                if case == "spec mismatch"
                else _openrouter_variant_spec
            ),
            session_edit=_variant_runner(root),
            runner=hang(),
        )
        td.sink.handover_doc["relay"] = material
        listener = socket.create_server(("127.0.0.1", 0))
        _passing(td, listener)
        await asyncio.wait_for(td.start(), 30)
        assert "trial_open" not in td.kinds(), case
        assert (td.finish_body()["state"], td.finish_body()["reason"]) == (
            "failed",
            "spec_mismatch",
        )
        assert listener.fileno() == -1, case


@pytest.mark.parametrize("case", ["no relay material", "material of another relay root"])
async def test_a_variant_run_whose_relay_cannot_serve_stops_before_any_trial(
    tmp_path, case
) -> None:
    root, material = _relay_material()
    if case == "material of another relay root":
        root, _ = _relay_material()
    td = await make_td(
        tmp_path,
        golden="GT-01",
        corpus="v4",
        spec_edit=_openrouter_variant_spec,
        session_edit=_variant_runner(root),
        runner=hang(),
    )
    if case != "no relay material":
        td.sink.handover_doc["relay"] = material
    td.env.relay_listen = ("127.0.0.1", 0)
    await asyncio.wait_for(td.start(), 30)
    assert "trial_open" not in td.kinds()
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")


@pytest.mark.parametrize(
    "case, spec_edit, session_edit",
    [
        ("relay material for a standard run", None, None),
        (
            "a variant spec this image does not pin",
            lambda s: (_variant_spec(s), s["openshell"].update(run_relay_profile_sha256=HEX)),
            _variant_runner("ab" * 32),
        ),
        (
            "a variant spec on SEV-SNP",
            lambda s: (_variant_spec(s), s.update(tee_requested="any", tee_type="sev-snp")),
            _variant_runner("ab" * 32),
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
async def test_a_variant_spec_or_handover_the_runner_does_not_take_stops_the_run(
    tmp_path, case, spec_edit, session_edit
) -> None:
    td = await make_td(
        tmp_path,
        golden="GT-01",
        corpus="v4",
        spec_edit=spec_edit,
        session_edit=session_edit,
        runner=hang(),
    )
    td.sink.handover_doc["relay"] = _relay_material()[1]
    td.env.relay_listen = ("127.0.0.1", 0)
    await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and "trial_open" not in td.kinds()
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")


@pytest.mark.parametrize(
    "case, spec_edit, session_edit",
    [
        ("a v4 spec on a v4 runner", _variant_spec, None),
        ("a v3 spec on a v5 runner", None, _variant_runner("ab" * 32)),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
async def test_a_chain_that_cannot_record_the_specs_agent_never_starts(
    tmp_path, case, spec_edit, session_edit
) -> None:
    """A run whose agent the chain's record version cannot name (an installed CLI under record
    v4, a standard agent under a v5 runner session's record v5) ends at its ``run_open``: the
    record is refused before it is sent, so no claim follows into any trial or model call (the
    sandbox API never signs either pairing)."""
    from chutes_sandboxes_runner import records as rec

    td = await make_td(
        tmp_path,
        golden="GT-01",
        corpus="v4",
        spec_edit=spec_edit,
        session_edit=session_edit,
        runner=hang(),
    )
    with pytest.raises(rec.RecordError, match="run_open"):
        await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and td.provider_seen == []
    assert "run_open" not in td.kinds()


def test_an_installed_agent_is_timed_as_its_harness_model_agent() -> None:
    assert td_main.budget_agent("harbor", "claude-code") == "terminus-2"
    assert td_main.budget_agent("harbor", "codex") == "terminus-2"
    assert td_main.budget_agent("harbor", "oracle") == "oracle"


def test_boundary_problems_of_a_variant_spec() -> None:
    session = {
        "schema": ss.SESSION_SCHEMA_V5,
        "boundary": ss.ISOLATED_BOUNDARY,
        "sandbox_variant": "openshell",
    }
    spec: dict[str, Any] = {
        "agent": "claude-code",
        "set": {"grading_mode": "shared", "harness": "harbor"},
        "model": {"provider": "chutes", "model": "m/x-TEE"},
        "tee_type": "tdx",
    }
    spec.update(
        egress={"plans": {"agent": {"schema": "x", "setup": None}, "grader": None}},
        boundary={"mode": "isolated"},
    )
    _variant_fields(spec)
    assert td_main.boundary_problems(spec, session) == []
    assert td_main.boundary_problems(spec, dict(session, sandbox_variant="standard")) == [
        "runner variant"
    ]
    assert "runner boundary" in td_main.boundary_problems(
        spec, dict(session, boundary=dict(ss.ISOLATED_BOUNDARY, mode="shared_vm"))
    )
    shared = dict(spec, boundary=SHARED_TRIAL)
    assert "variant: boundary" in td_main.boundary_problems(shared, session)
    # A variant spec without a model, off TDX or on a set of another
    # harness stops the run spec_mismatch with the other checks, before any model, relay or trial.
    assert "variant: model" in td_main.boundary_problems(dict(spec, model=None), session)
    assert "variant: tee_type" in td_main.boundary_problems(dict(spec, tee_type="sev-snp"), session)
    qa = dict(spec, set={"grading_mode": "shared", "harness": "qa"})
    assert "variant: harness" in td_main.boundary_problems(qa, session)


def _variant_fields(spec: dict) -> None:
    from chutes_sandboxes_runner import agents

    spec["schema"] = ss.RUN_SPEC_SCHEMA_V7
    spec["sandbox_variant"] = "openshell"
    spec["openshell"] = {
        "policy_template_sha256": agents.policy_template_sha256(agents.CLAUDE_CODE),
        "run_relay_profile_sha256": agents.relay_profile_sha256(agents.CLAUDE_CODE),
    }


def test_a_v5_runner_session_takes_only_a_run_spec_v4() -> None:
    session = {"schema": ss.SESSION_SCHEMA_V5, "tee_type": "tdx"}
    spec = {"schema": ss.RUN_SPEC_SCHEMA_V7, "tee_requested": "any", "tee_type": "tdx"}
    assert td_main.tee_problems(spec, session) == []
    assert td_main.tee_problems(dict(spec, schema=ss.RUN_SPEC_SCHEMA_V9), session) == [
        "spec version"
    ]
    assert td_main.tee_problems(spec, dict(session, schema=ss.SESSION_SCHEMA_V4)) == [
        "spec version"
    ]


# ------------------------------------------------------------------ the grader plan at intake

ONLINE_NETWORK = {
    "label": "online_grading",
    "hosts": [{"host": "httpbin.org", "ports": [80, 443]}],
    "reason": "the tests call httpbin.org while they grade",
}


def _grader_spec(harness: str, mode: str, grader: Any) -> dict:
    return {
        "set": {"harness": harness, "grading_mode": mode},
        "egress": {"allow": [], "plans": {"agent": {}, "grader": grader}},
    }


def test_grader_plan_problems() -> None:
    """A Harbor patch-transfer spec's grader plan is the none plan or a grading network's
    (``plans.grading_network_of``); any other is refused at intake. Other sets are not read."""
    from chutes_sandboxes import plans

    online = plans.grader_plan({plans.GRADING_NETWORK: ONLINE_NETWORK})
    setup = plans.make_plan([], ONLINE_NETWORK["hosts"], None)
    problems = td_main.grader_plan_problems
    assert problems(_grader_spec("harbor", "patch_transfer", plans.NONE_PLAN)) == []
    assert problems(_grader_spec("harbor", "patch_transfer", online)) == []
    for grader in (setup, None, "none", plans.make_plan(None, [{"host": "httpbin.org"}], None)):
        assert problems(_grader_spec("harbor", "patch_transfer", grader)) == ["grader_plan"]
    assert problems(_grader_spec("harbor", "shared", None)) == []
    assert problems(_grader_spec("qa", "qa_runner", setup)) == []
    assert problems({"set": {"harness": "harbor", "grading_mode": "patch_transfer"}}) == [
        "grader_plan"
    ]


async def test_a_spec_whose_grader_plan_is_refused_stops_the_run_before_any_trial(
    tmp_path, caplog
) -> None:
    """GT-02 (a patch-transfer run) whose spec signs a grader plan with a setup phase: the runner
    refuses the run at intake (``spec_mismatch``, the one problem ``grader_plan``) instead of
    failing each trial before its creates."""
    from chutes_sandboxes import plans

    bad = plans.make_plan([], ONLINE_NETWORK["hosts"], None)
    td = await make_td(
        tmp_path,
        golden="GT-02",
        runner=hang(),
        spec_edit=lambda spec: spec["egress"]["plans"].update(grader=bad),
    )
    with caplog.at_level(logging.WARNING, logger=td_main.LOG.name):
        result = await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and td.provider_seen == []
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")
    assert result.finish_status == "completed"
    assert [r.getMessage() for r in caplog.records if "spec_mismatch" in r.getMessage()] == [
        "spec_mismatch: grader_plan"
    ]


# ---------------------------------- run spec v5 on a v4 runner session, parallel_trials up to 20


async def test_a_v4_runner_session_runs_a_run_spec_v5_at_its_own_parallel_trials(tmp_path) -> None:
    """Run spec v5 (shared module revision 5): a v4 runner TD takes it as it takes v3, with its
    ``parallel_trials`` above v3's cap of 8 (12 of 12 tasks), W recomputed at it; the run starts
    its trials and finishes."""
    td = await make_td(
        tmp_path,
        golden="GT-01",
        corpus="v5",
        task_ids=[f"task-{index}" for index in range(12)],
        parallel=12,
        runner=finishing("failed"),
    )
    assert (td.spec["schema"], td.spec["parallel_trials"]) == (ss.RUN_SPEC_SCHEMA_V6, 12)
    assert td.spec["set"]["qa"] is None and td.spec["qa"] is None
    result = await asyncio.wait_for(td.start(), 60)
    assert result.exit_code == 0 and result.finish_status == "completed"
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("completed", None)
    assert len(td.seen("trial")) >= 12
