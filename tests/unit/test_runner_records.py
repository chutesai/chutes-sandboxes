"""records.py, the SL-19 client and the runner record builders.

The SL-19 peer here is a fake sandboxd on a socket pair that applies the shared intake rules
(``intake_line`` with a ``RunnerOrder``), the rules ``intake_lines.jsonl`` fixes: the fake is first
replayed over every line of that file. Every record a builder makes passes
``validate_runner_record``; a lost create reply gives an ``outcome_unknown`` invocation and its
recovery its own pair (GT-12's shape); nothing is sent before its accept is appended.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
from dataclasses import dataclass
from typing import Any

import pytest
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss

from tests.conftest import REPO_ROOT

CORPUS = REPO_ROOT / "tests" / "fixtures" / "shared" / "sandbox_runner_v1"
INTAKE = [
    json.loads(line) for line in (CORPUS / "intake_lines.jsonl").read_text("ascii").splitlines()
]
SANDBOX = "780c77ab-6461-4bed-8ae1-c2ac0d0fe965"
OTHER = "0d3c4b6a-1e2f-4a5b-8c7d-9e0f1a2b3c4d"
CREATE_KEY = "a" * 32
HEX = "ab" * 32
HANDOVER = {
    "session": {"schema": "chutes.sandbox-session.v2"},
    "session_sha256": HEX,
    "run_spec_sha256": HEX,
    "api": {"url": "https://198.51.100.10:8443", "ca_pem": "-----BEGIN CERTIFICATE-----"},
    "platform_endpoints": {"schema": "x"},
    "credential": "synthetic-runner-credential",
    "provider": "chutes",
    "provider_key": "synthetic-provider-key",
}


class FakeSandboxd:
    """sandboxd's SL-19 side: the shared intake (envelope, kind and stage, call_id form, legal
    order), then a seq and a chain digest. Content is not validated."""

    def __init__(self) -> None:
        self.order = ss.RunnerOrder()
        self.records: list[dict[str, Any]] = []
        self.lines: list[bytes] = []
        self.events: list[tuple[str, Any]] | None = None
        self.handed_over = False
        self.head = "0" * 64
        self.refuse_next: str | None = None

    def handle(self, line: bytes) -> dict[str, Any]:
        self.lines.append(line)
        if self.refuse_next is not None:
            code, self.refuse_next = self.refuse_next, None
            return {"error_code": code, "message": code}
        seq = len(self.records)
        try:
            request = ss.intake_line(self.order, line, seq)
        except ss.IntakeError as exc:
            return {"error_code": exc.code, "message": exc.detail}
        if request["op"] == "handover":
            if self.handed_over:
                return {"error_code": "handover_taken", "message": "taken"}
            self.handed_over = True
            return dict(HANDOVER)
        record = rec.runner_record(request["kind"], request["stage"], request["data"], seq=seq)
        self.records.append(record)
        self.head = hashlib.sha256(self.head.encode() + ss.canonical(record)).hexdigest()
        if self.events is not None:
            self.events.append(("append", (request["kind"], request["stage"], request["data"])))
        return {"seq": seq, "chain_sha256": self.head}


async def connected(fake: FakeSandboxd) -> tuple[rec.RunnerSocket, asyncio.Task]:
    ours, theirs = socket.socketpair()
    reader, writer = await asyncio.open_connection(sock=ours, limit=rec.MAX_REPLY_BYTES)
    peer_reader, peer_writer = await asyncio.open_connection(sock=theirs, limit=2 * 1024 * 1024)

    async def serve() -> None:
        while True:
            line = await peer_reader.readline()
            if not line:
                return
            reply = fake.handle(line.rstrip(b"\n"))
            peer_writer.write(ss.canonical(reply) + b"\n")
            await peer_writer.drain()

    return rec.RunnerSocket(reader, writer), asyncio.create_task(serve())


def run(coro):
    return asyncio.run(coro)


# --------------------------------------------------------------- the fake applies the rules


@pytest.mark.parametrize("case", sorted({step["case"] for step in INTAKE}))
def test_the_fake_applies_the_intake_lines_rules(case):
    fake = FakeSandboxd()
    for step in (item for item in INTAKE if item["case"] == case):
        if step.get("event") == "runner_exit":
            assert [list(item) for item in fake.order.runner_exit()] == step["expect"]
            continue
        line = (
            step["line"].encode("utf-8") if "line" in step else base64.b64decode(step["line_b64"])
        )
        fake.records = [None] * step["step"]  # the step number is the seq an append takes
        reply = fake.handle(line)
        assert reply.get("error_code", "ok") == step["expect"], (case, step["step"])


# ---------------------------------------------------------------------------- the builders

CLAIM = {
    "schema": "chutes.sandbox-trial-result.v1",
    "trial_id": "trial-1",
    "attempt": 1,
    "class": "platform_fault",
    "reward_micros": None,
    "detail": [
        {
            "source": "runner",
            "code": "run_deadline",
            "sandbox_id": None,
            "seq": None,
            "message": None,
        },
        {
            "source": "runner",
            "code": "harness_error",
            "sandbox_id": None,
            "seq": None,
            "message": "x",
        },
    ],
}
IMAGE = {
    "kind": "build",
    "repository": "sandbox/tasks/terminal-bench-2/regex-log",
    "manifest_digest": "sha256:" + "e1" * 32,
    "build_record_sha256": HEX,
}

BUILT = {
    "run_open": rec.run_open(
        run_id="run-1",
        run_spec_sha256=HEX,
        version="0.4.0",
        commit="a" * 40,
        harness="harbor",
        agent="terminus-2",
        provider="chutes",
        model="moonshotai/Kimi-K2.6-TEE",
        claim_sent_ns=2_000_000_000,
        claim_received_ns=2_100_000_000,
    ),
    "run_open_oracle": rec.run_open(
        run_id="run-1",
        run_spec_sha256=HEX,
        version="0.4.0",
        commit="a" * 40,
        harness="harbor",
        agent="oracle",
        provider=None,
        model=None,
        claim_sent_ns=1,
        claim_received_ns=2,
    ),
    "run_limits": rec.run_limits(
        max_input_tokens=262144, max_output_tokens=16384, source_call_id="c0001"
    ),
    "trial_open": rec.trial_open(
        trial_id="trial-1",
        task_id="regex-log",
        attempt=1,
        set_id="terminal-bench-2",
        grading_mode="shared",
    ),
    "sandbox_bound": rec.sandbox_bound(
        trial_id="trial-1",
        sandbox_id=SANDBOX,
        role="agent",
        caller_kind="runner",
        session_sha256=HEX,
        image=IMAGE,
        plan_sha256=HEX,
    ),
    "sandbox_unadmitted": rec.sandbox_unadmitted(
        trial_id="trial-1",
        sandbox_id=SANDBOX,
        reason="abandoned",
        observed_state="starting",
        error_code=None,
    ),
    "model_call_accept": rec.model_call_accept(
        call_id="c0002",
        purpose="chat",
        logical_call_id="l-1",
        wire_attempt=1,
        trial_id="trial-1",
        attempt=1,
        provider="chutes",
        url="https://llm.chutes.ai/v1/chat/completions",
        request=b'{"model":"m"}',
        reserved_requests=1,
        reserved_tokens=20000,
    ),
    "model_call_accept_models": rec.model_call_accept(
        call_id="c0001",
        purpose="models",
        logical_call_id="models",
        wire_attempt=1,
        trial_id=None,
        attempt=None,
        provider="chutes",
        url="https://llm.chutes.ai/v1/models",
        request=b"GET /v1/models",
        reserved_requests=0,
        reserved_tokens=0,
    ),
    "model_call_outcome": rec.model_call_outcome(
        call_id="c0002",
        status="completed",
        http_status=200,
        response=b'{"choices":[]}',
        usage={"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3},
        tls_peer_spki_sha256=HEX,
    ),
    "model_call_outcome_429": rec.model_call_outcome(
        call_id="c0002",
        status="failed",
        http_status=429,
        response=b"slow down",
        tls_peer_spki_sha256=HEX,
        error_code="rate_limited",
    ),
    "model_call_outcome_lost": rec.model_call_outcome(
        call_id="c0002",
        status="outcome_unknown",
        http_status=None,
        response=None,
        error_code="timeout",
    ),
    "model_call_outcome_withheld": rec.model_call_outcome(
        call_id="c0002",
        status="failed",
        http_status=200,
        response=b"has a secret",
        withheld="secret_in_body",
        tls_peer_spki_sha256=HEX,
        error_code="secret_in_body",
    ),
    "model_call_outcome_delivered": rec.model_call_outcome(
        call_id="c0002",
        status="completed",
        http_status=200,
        response=b"raw",
        delivered=b"rewritten",
        tls_peer_spki_sha256=HEX,
    ),
    "trial_latch": rec.trial_latch(
        trial_id="trial-1", reason="binding_mismatch", sandbox_id=SANDBOX
    ),
    "run_call_accept": rec.run_call_accept(
        call_id="c0003", route="trial_upsert", trial_id="trial-1", body=b"{}"
    ),
    "run_call_accept_finish": rec.run_call_accept(
        call_id="c0009", route="finish", trial_id=None, body=b"{}"
    ),
    "run_call_outcome": rec.run_call_outcome(call_id="c0003", status="completed", http_status=200),
    "trial_result": rec.trial_result(claim=CLAIM),
    "run_deadline_signal": rec.run_deadline(
        source="api_signal",
        cut_ns=90_000_000_000,
        claim_sent_ns=1_000_000_000,
        signal_received_ns=89_000_000_000,
        in_flight=["trial-1", "trial-2"],
    ),
    "run_deadline_clock": rec.run_deadline(
        source="runner_clock",
        cut_ns=90_000_000_000,
        claim_sent_ns=1_000_000_000,
        signal_received_ns=None,
        in_flight=[],
    ),
    "run_finish": rec.run_finish(run_id="run-1", status="failed", manifest={"run_id": "run-1"}),
    # The attestation purposes, the e2ee fields and run_limits' attestation.
    "run_limits_attested": rec.run_limits(
        max_input_tokens=262_144,
        max_output_tokens=16_384,
        source_call_id="c0001",
        model_attestation={
            "required": True,
            "measurements_call_id": "c0002",
            "measurements_sha256": HEX,
            "measurements_bytes": 70_791,
        },
    ),
    "model_call_accept_measurements": rec.model_call_accept(
        call_id="c0002",
        purpose="measurements",
        logical_call_id="measurements-1",
        wire_attempt=1,
        trial_id=None,
        attempt=None,
        provider="chutes",
        url=ss.MEASUREMENTS_URL,
        request=b'{"method":"GET","path":"/servers/tee/measurements"}',
        reserved_requests=0,
        reserved_tokens=0,
    ),
    "model_call_accept_gpu_verdict": rec.model_call_accept(
        call_id="c0009",
        purpose="gpu_verdict",
        logical_call_id="gpu_verdict-2",
        wire_attempt=1,
        trial_id="trial-1",
        attempt=1,
        provider="chutes",
        url=ss.NRAS_ATTEST_URL,
        request=b"{}",
        reserved_requests=0,
        reserved_tokens=0,
        e2ee={
            **dict.fromkeys(ss.ACCEPT_E2EE_KEYS),
            "chute_id": "aac09863-35b4-5d9b-9b67-6e6a9d54273a",
            "instance_id": "e0ceff12-df4f-42dd-80f7-d83eff0bd210",
            "evidence_call_id": "c0003",
            "nonce": HEX,
        },
    ),
    "model_call_accept_encrypted_chat": rec.model_call_accept(
        call_id="c0012",
        purpose="chat",
        logical_call_id="l-1",
        wire_attempt=1,
        trial_id="trial-1",
        attempt=1,
        provider="chutes",
        url=ss.E2EE_INVOKE_URL,
        request=b'{"model":"m"}',
        reserved_requests=1,
        reserved_tokens=100,
        e2ee={
            "chute_id": "aac09863-35b4-5d9b-9b67-6e6a9d54273a",
            "instance_id": "e0ceff12-df4f-42dd-80f7-d83eff0bd210",
            "e2e_pubkey_sha256": HEX,
            "evidence_call_id": "c0003",
            "nonce": "invocation-nonce-0001",
            "ciphertext_sha256": HEX,
            "ciphertext_bytes": 2048,
            "e2e_path": ss.E2EE_PATH,
        },
    ),
    "model_call_outcome_encrypted_chat": rec.model_call_outcome(
        call_id="c0012",
        status="completed",
        http_status=200,
        response=b'{"object":"chat.completion"}',
        usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        e2ee={
            "aead": "ok",
            "ciphertext_sha256": HEX,
            "ciphertext_bytes": 2048,
            "response_model": "moonshotai/Kimi-K2.6-TEE",
        },
    ),
}


@pytest.mark.parametrize("name", sorted(BUILT))
def test_every_built_record_passes_validate_runner_record(name):
    kind, stage, data = BUILT[name]
    ss.validate_runner_record(rec.runner_record(kind, stage, data))
    rec.check(kind, stage, data)
    # The same records in a v3 runner chain's envelope.
    record = rec.runner_record(kind, stage, data, schema=ss.RECORD_SCHEMA_V3)
    assert record["schema"] == ss.RECORD_SCHEMA_V3
    ss.validate_runner_record(record)
    rec.check(kind, stage, data, schema=ss.RECORD_SCHEMA_V3)
    # And in a v4 runner chain's (the runner kinds are unchanged).
    record = rec.runner_record(kind, stage, data, schema=ss.RECORD_SCHEMA_V4)
    ss.validate_runner_record(record)
    rec.check(kind, stage, data, schema=ss.RECORD_SCHEMA_V4)


def test_the_method_is_the_purposes_and_optional_fields_are_absent_not_null():
    """The attestation call forms: a GET for every attestation purpose but the NVIDIA POST; an
    ``e2ee`` or ``model_attestation`` only with a value."""
    for purpose, method in ss.MODEL_CALL_METHODS.items():
        _, _, data = rec.model_call_accept(
            call_id="c1",
            purpose=purpose,
            logical_call_id="l",
            wire_attempt=1,
            trial_id=None,
            attempt=None,
            provider="chutes",
            url="https://api.chutes.ai/x",
            request=b"",
            reserved_requests=0,
            reserved_tokens=0,
        )
        assert data["method"] == method and "e2ee" not in data
    _, _, outcome = rec.model_call_outcome(
        call_id="c1", status="completed", http_status=200, response=b""
    )
    assert "e2ee" not in outcome
    _, _, limits = rec.run_limits(max_input_tokens=None, max_output_tokens=1, source_call_id=None)
    assert "model_attestation" not in limits


@pytest.mark.parametrize(
    "session, schema",
    [
        ({"schema": "chutes.sandbox-session.v4", "role": "runner"}, "chutes.sandbox-record.v4"),
        ({"schema": "chutes.sandbox-session.v3", "role": "runner"}, "chutes.sandbox-record.v3"),
        ({"schema": "chutes.sandbox-session.v2"}, "chutes.sandbox-record.v2"),
    ],
)
def test_the_record_schema_is_the_sessions(session, schema):
    """The runner stamps its session's record schema in its local envelope; a v4 runner TD's
    sandboxd serves record v4 only."""
    assert rec.record_schema(session) == schema


def test_a_record_of_another_schema_is_refused_before_it_is_sent():
    """The local envelope is checked as sandboxd's sequencer would stamp it: a schema that is
    neither record v2 nor v3 is refused ``invalid_record``."""
    kind, stage, data = BUILT["run_finish"]
    with pytest.raises(rec.RecordError) as info:
        rec.check(kind, stage, data, schema="chutes.sandbox-record.v1")
    assert info.value.code == "invalid_record"


def test_a_v3_recorder_keeps_its_records_in_record_v3():
    class Sink:
        seq = 0

        async def append(self, kind, stage, data):
            self.seq += 1
            return rec.Appended(self.seq, HEX)

    async def appended() -> list:
        recorder = rec.Recorder(Sink(), record_schema=ss.RECORD_SCHEMA_V3)
        await recorder.append(BUILT["run_open"])
        await recorder.append(BUILT["run_finish"])
        return recorder.records

    assert [r["schema"] for r in run(appended())] == [ss.RECORD_SCHEMA_V3] * 2


def test_the_builders_cover_every_runner_kind():
    """Every runner kind and stage has a builder here; ``sandbox_call`` records are the
    Recorder's (the client's hook), checked by the sandbox-call tests below."""
    kinds = {(kind, stage) for kind, stage, _ in BUILT.values()}
    kinds |= {("sandbox_call", "accept"), ("sandbox_call", "outcome")}
    assert kinds == {(k, s) for k, stages in ss.RUNNER_KIND_STAGES.items() for s in stages}


def test_run_open_carries_the_claim_times():
    _, _, data = BUILT["run_open"]
    assert data["claim"] == {"sent_ns": 2_000_000_000, "received_ns": 2_100_000_000}


def test_trial_result_detail_codes_and_digest():
    """The claim's detail[].code list in order; result_sha256 over the posted bytes."""
    _, _, data = BUILT["trial_result"]
    assert data["detail_codes"] == ["run_deadline", "harness_error"]
    assert data["result_sha256"] == hashlib.sha256(rec.canonical_body(CLAIM)).hexdigest()
    no_detail = rec.trial_result(claim=dict(CLAIM, detail=[]))
    assert no_detail[2]["detail_codes"] == []


def test_run_deadline_elapsed_from_sent_ns():
    """elapsed_seconds = floor((cut_ns - claim.sent_ns) / 10^9)."""
    assert BUILT["run_deadline_signal"][2]["elapsed_seconds"] == 89
    record = rec.run_deadline(
        source="api_signal",
        cut_ns=1_999_999_999,
        claim_sent_ns=0,
        signal_received_ns=1,
        in_flight=["t"],
    )
    assert record[2]["elapsed_seconds"] == 1
    # Claim sent at 0, reply 30 s later, signal 10 s after the sandbox API's soft deadline (its
    # time): measured from sent_ns the record never reads early.
    deadline = 83_500
    cut = (deadline + 10) * 10**9 + 5
    record = rec.run_deadline(
        source="api_signal", cut_ns=cut, claim_sent_ns=0, signal_received_ns=cut, in_flight=["t"]
    )
    assert record[2]["elapsed_seconds"] >= deadline + 10
    with pytest.raises(rec.RecordError):
        rec.deadline_elapsed_seconds(1, 2)


@pytest.mark.parametrize(
    "bad",
    [
        rec.run_deadline(
            source="sideways", cut_ns=2, claim_sent_ns=1, signal_received_ns=None, in_flight=[]
        ),
        rec.run_deadline(
            source="runner_clock", cut_ns=2, claim_sent_ns=1, signal_received_ns=2, in_flight=[]
        ),
        (
            "trial_result",
            "event",
            {k: v for k, v in BUILT["trial_result"][2].items() if k != "detail_codes"},
        ),
        (
            "sandbox_call",
            "accept",
            {
                "call_id": "c1",
                "trial_id": "t",
                "sandbox_id": SANDBOX,
                "op": "exec",
                "request_id": "exec:e1",
                "params": {"argv": ["raw", "list"]},
                "body": None,
            },
        ),
    ],
)
def test_check_refuses_bad_content_before_sending(bad):
    with pytest.raises(rec.RecordError) as caught:
        rec.check(*bad)
    assert caught.value.code == "invalid_record"


# --------------------------------------------------------------------------- the SL-19 client


def test_appends_reach_the_fake_and_pass_validation():
    async def go():
        fake = FakeSandboxd()
        sock, server = await connected(fake)
        recorder = rec.Recorder(sock)
        assert await sock.handover() == HANDOVER
        for name in (
            "run_open",
            "run_limits",
            "trial_open",
            "run_call_accept",
            "run_call_outcome",
            "trial_result",
            "run_deadline_signal",
            "run_finish",
            "run_call_accept_finish",
        ):
            appended = await recorder.append(BUILT[name])
            assert appended.seq == len(fake.records) - 1
            assert appended.chain_sha256 == fake.head
        with pytest.raises(rec.RecordError) as caught:
            await sock.handover()
        assert caught.value.code == "handover_taken"
        await sock.aclose()
        server.cancel()
        return fake

    fake = run(go())
    for record in fake.records:
        ss.validate_runner_record(record)


def test_sandboxd_refusals_raise_their_codes():
    async def go():
        fake = FakeSandboxd()
        sock, server = await connected(fake)
        with pytest.raises(rec.RecordError) as first:
            await sock.append(*BUILT["trial_open"])  # run_open comes first
        await sock.append(*BUILT["run_open"])
        fake.refuse_next = "transcript_unavailable"
        with pytest.raises(rec.RecordError) as full:
            await sock.append(*BUILT["trial_open"])
        server.cancel()
        return first.value.code, full.value.code

    assert run(go()) == ("invalid_record", "transcript_unavailable")


def test_a_line_over_the_bound_is_refused_before_sending():
    async def go():
        fake = FakeSandboxd()
        sock, server = await connected(fake)
        await sock.append(*BUILT["run_open"])
        sent = len(fake.lines)
        big = {
            "trial_id": "t",
            "task_id": "x" * (rec.MAX_LINE_BYTES + 1),
            "attempt": 1,
            "set_id": "s",
            "grading_mode": "shared",
        }
        with pytest.raises(rec.RecordError) as caught:
            await sock.append("trial_open", "event", big)
        server.cancel()
        return caught.value.code, sent, len(fake.lines)

    code, before, after = run(go())
    assert code == "invalid_record" and before == after


# ------------------------------------------------------------------- sandbox calls (the hook)


@dataclass
class Call:
    op: str
    sandbox_id: str | None
    method: str
    path: str
    request: dict
    idempotency_key: str | None = None
    body: bytes | None = None


@dataclass
class Answer:
    http_status: int | None
    body: bytes | None = None
    result: Any = None
    streams: dict | None = None
    after_unknown: bool = False


def create_call(key: str = CREATE_KEY, trial: str = "trial-1") -> Call:
    body = {
        "build_ref": HEX,
        "run": {"run_id": "run-1", "trial_id": trial, "role": "agent"},
        "egress": {
            "schema": "chutes.sandbox-egress-plan.v1",
            "setup": None,
            "agent": {"allow": []},
            "grading": None,
        },
        "lifetime_seconds": 7200,
    }
    return Call("create", None, "POST", "/v1/sandboxes", body, key)


def envelope(code: str, status: int, operation: dict | None = None) -> bytes:
    body: dict[str, Any] = {
        "error_code": code,
        "message": "m",
        "retryable": False,
        "request_id": "r",
    }
    if operation is not None:
        body["details"] = {"operation": operation}
    return json.dumps(body).encode()


class OrderedSink:
    def __init__(self, fake: FakeSandboxd, events: list) -> None:
        self.fake, self.events = fake, events

    async def append(self, kind, stage, data):
        reply = self.fake.handle(
            ss.canonical({"op": "append", "kind": kind, "stage": stage, "data": data})
        )
        if "error_code" in reply:
            raise rec.RecordError(reply["error_code"])
        self.events.append(("append", kind, stage, data.get("call_id")))
        return rec.Appended(reply["seq"], reply["chain_sha256"])


def started_recorder() -> tuple[rec.Recorder, FakeSandboxd, list]:
    fake, events = FakeSandboxd(), []
    recorder = rec.Recorder(OrderedSink(fake, events))
    run(recorder.append(BUILT["run_open"]))
    events.clear()
    return recorder, fake, events


async def perform(recorder: rec.Recorder, events: list, call: Call, answer: Answer):
    """What the client's hook does: accept, send, outcome."""
    token = await recorder.call_accept(call)
    events.append(("send", call.op, token.request_id))
    return token, await recorder.call_outcome(token, call, answer)


def created_and_bound(recorder: rec.Recorder, events: list) -> None:
    """SANDBOX allocated (the create pair) and bound (``sandbox_bound``, the bind stage), so
    SL-08 operations on it may be recorded."""
    run(perform(recorder, events, create_call(), Answer(201, result={"id": SANDBOX})))
    run(recorder.append(BUILT["sandbox_bound"]))


def test_nothing_is_sent_before_its_accept_is_appended():
    recorder, fake, events = started_recorder()
    run(perform(recorder, events, create_call(), Answer(201, result={"id": SANDBOX})))
    assert [e[0] for e in events] == ["append", "send", "append"]
    assert events[0][1:3] == ("sandbox_call", "accept")
    # A refused accept (the store's reserve line): nothing is sent.
    fake.refuse_next = "transcript_unavailable"
    with pytest.raises(rec.RecordError):
        run(
            perform(
                recorder,
                events,
                Call("delete", SANDBOX, "DELETE", f"/v1/sandboxes/{SANDBOX}", {}),
                Answer(200),
            )
        )
    assert [e[0] for e in events] == ["append", "send", "append"]


def test_a_lost_create_reply_and_its_recovery_are_two_pairs():
    """GT-12's shape: the create's reply is lost (``outcome_unknown``); the recovery (the same
    body and key, replayed once) is its own accept and outcome, same request id, refused
    ``capacity_unavailable``. Every record passes validation; the trial's class is
    ``allocation_unverified`` downstream."""
    recorder, fake, events = started_recorder()
    first, _ = run(perform(recorder, events, create_call(), Answer(None, after_unknown=True)))
    second, _ = run(
        perform(
            recorder, events, create_call(), Answer(503, body=envelope("capacity_unavailable", 503))
        )
    )
    calls = [r for r in fake.records if r["op"] == "sandbox_call"]
    assert [(r["stage"], r["data"]["call_id"]) for r in calls] == [
        ("accept", first.call_id),
        ("outcome", first.call_id),
        ("accept", second.call_id),
        ("outcome", second.call_id),
    ]
    assert first.call_id != second.call_id
    assert (
        calls[0]["data"]["request_id"] == calls[2]["data"]["request_id"] == f"create:{CREATE_KEY}"
    )
    assert calls[0]["data"]["params"] == calls[2]["data"]["params"]
    assert calls[1]["data"]["status"] == "outcome_unknown"
    assert calls[1]["data"]["http_status"] is None
    assert calls[3]["data"]["status"] == "refused"
    assert calls[3]["data"]["error"] == {"code": "capacity_unavailable", "disposition": None}
    for record in fake.records:
        ss.validate_runner_record(record)


def test_a_refusal_after_an_uncertain_attempt_stays_unknown():
    """A create whose first HTTP attempt may have committed and whose internal resend got 400
    ``invalid_request``: the outcome is ``outcome_unknown``."""
    recorder, fake, events = started_recorder()
    run(
        perform(
            recorder,
            events,
            create_call(),
            Answer(400, body=envelope("invalid_request", 400), after_unknown=True),
        )
    )
    outcome = fake.records[-1]["data"]
    assert outcome["status"] == "outcome_unknown"
    assert outcome["error"] == {"code": "invalid_request", "disposition": None}
    # The same refusal with no earlier uncertain attempt is a refusal.
    run(
        perform(
            recorder,
            events,
            create_call(key="b" * 32),
            Answer(400, body=envelope("invalid_request", 400)),
        )
    )
    assert fake.records[-1]["data"]["status"] == "refused"


def test_sl08_refusals_follow_the_final_answer():
    """For an SL-08 operation the outcome follows classify_answer of the final answer
    even after an uncertain attempt (J2 checks it against the sandbox's own chain)."""
    recorder, fake, events = started_recorder()
    created_and_bound(recorder, events)
    not_forwarded = {
        "disposition": "not_forwarded",
        "records": None,
        "td_status": None,
        "td_error_code": None,
    }
    call = Call("stat", SANDBOX, "GET", f"/v1/sandboxes/{SANDBOX}/stat", {"path": "/app"}, "k-1")
    run(
        perform(
            recorder,
            events,
            call,
            Answer(
                429, body=envelope("too_many_operations", 429, not_forwarded), after_unknown=True
            ),
        )
    )
    outcome = fake.records[-1]["data"]
    assert outcome["status"] == "refused"
    assert outcome["error"] == {"code": "too_many_operations", "disposition": "not_forwarded"}


def test_completed_outcomes_digest_consumed_bytes():
    recorder, fake, events = started_recorder()
    run(perform(recorder, events, create_call(), Answer(201, result={"id": SANDBOX})))
    created = fake.records[-1]["data"]
    assert created["sandbox_id"] == SANDBOX
    assert created["result_sha256"] == ss.outcome_digest("create", {"sandbox_id": SANDBOX})
    assert recorder.trial_of[SANDBOX] == "trial-1"
    run(recorder.append(BUILT["sandbox_bound"]))

    upload = b"hello"
    put = Call(
        "file_put",
        SANDBOX,
        "PUT",
        f"/v1/sandboxes/{SANDBOX}/files",
        {"path": "/app//a.txt"},
        "k-put",
        upload,
    )
    answer = {
        "path": "/app//a.txt",
        "size": 5,
        "sha256": hashlib.sha256(upload).hexdigest(),
        "records": {"accept_seq": 3, "outcome_seq": 4},
    }
    run(
        perform(recorder, events, put, Answer(200, body=json.dumps(answer).encode(), result=answer))
    )
    accept = fake.records[-2]["data"]
    outcome = fake.records[-1]["data"]
    assert accept["body"] == {"sha256": hashlib.sha256(upload).hexdigest(), "bytes": 5}
    assert accept["params"] == {"path": "/app/a.txt", "mode": 0o644}
    assert accept["request_id"] == "key:" + ss.canonical_sha256(
        ["runner", "PUT", f"/v1/sandboxes/{SANDBOX}/files", "k-put"]
    )
    assert outcome["records"] == {"accept_seq": 3, "outcome_seq": 4}
    assert outcome["result_sha256"] == ss.outcome_digest(
        "file_put", {"path": "/app/a.txt", "size": 5, "sha256": hashlib.sha256(upload).hexdigest()}
    )

    stdout, stderr = b"out\xff", b""
    execute = Call(
        "exec",
        SANDBOX,
        "POST",
        f"/v1/sandboxes/{SANDBOX}/exec",
        {"argv": ["sh", "-c", "true"], "timeout_seconds": 60, "exec_id": "e1", "wait_seconds": 25},
    )
    result = {
        "exit_code": 0,
        "signal": None,
        "timed_out": False,
        "output_limit_exceeded": False,
        "stdout_bytes_total": 4,
        "stderr_bytes_total": 0,
        "stdout_truncated": False,
        "stderr_truncated": False,
    }
    run(
        perform(
            recorder,
            events,
            execute,
            Answer(200, result=result, streams={"stdout": stdout, "stderr": stderr}),
        )
    )
    accept, outcome = fake.records[-2]["data"], fake.records[-1]["data"]
    assert accept["request_id"] == "exec:e1"
    assert accept["params"]["argv"] == ss.argv_view(["sh", "-c", "true"])
    expected = dict(result)
    expected["stdout"] = {
        "sha256": hashlib.sha256(stdout).hexdigest(),
        "bytes": 4,
        "total_bytes": 4,
        "truncated": False,
    }
    expected["stderr"] = {
        "sha256": hashlib.sha256(b"").hexdigest(),
        "bytes": 0,
        "total_bytes": 0,
        "truncated": False,
    }
    assert outcome["result_sha256"] == ss.outcome_digest("exec", expected)

    run(
        perform(
            recorder,
            events,
            Call("delete", SANDBOX, "DELETE", f"/v1/sandboxes/{SANDBOX}", {}),
            Answer(200, result={}),
        )
    )
    accept, outcome = fake.records[-2]["data"], fake.records[-1]["data"]
    assert accept["request_id"] == f"close:{SANDBOX}" and accept["params"] == {"reason": "deleted"}
    assert outcome["result_sha256"] == ss.outcome_digest("delete", {})
    for record in fake.records:
        ss.validate_runner_record(record)


def test_failed_and_unknown_answers_keep_the_apis_fields():
    recorder, fake, events = started_recorder()
    created_and_bound(recorder, events)
    call = Call("file_get", SANDBOX, "GET", f"/v1/sandboxes/{SANDBOX}/files", {"path": "/x"}, "k")
    td_failed = {
        "disposition": "td_failed",
        "records": {"accept_seq": 5, "outcome_seq": 6},
        "td_status": "failed",
        "td_error_code": "file_not_found",
    }
    run(
        perform(
            recorder, events, call, Answer(404, body=envelope("file_not_found", 404, td_failed))
        )
    )
    outcome = fake.records[-1]["data"]
    assert outcome["status"] == "failed"
    assert outcome["td"] == {"status": "failed", "error_code": "file_not_found"}
    assert outcome["records"] == {"accept_seq": 5, "outcome_seq": 6}
    td_unknown = {
        "disposition": "td_unknown",
        "records": {"accept_seq": 7, "outcome_seq": None},
        "td_status": None,
        "td_error_code": None,
    }
    run(
        perform(
            recorder,
            events,
            call,
            Answer(502, body=envelope("transcript_unavailable", 502, td_unknown)),
        )
    )
    assert fake.records[-1]["data"]["status"] == "outcome_unknown"
    for record in fake.records:
        ss.validate_runner_record(record)


def test_a_malformed_envelope_reaches_the_loop_as_transcript_unavailable():
    recorder, fake, events = started_recorder()
    created_and_bound(recorder, events)
    call = Call("stat", SANDBOX, "GET", f"/v1/sandboxes/{SANDBOX}/stat", {"path": "/x"}, "k")
    body = b'{"error_code": "file_not_found", "message": 3}'
    _, override = run(perform(recorder, events, call, Answer(404, body=body)))
    outcome = fake.records[-1]["data"]
    assert override == "transcript_unavailable"
    assert outcome["status"] == "outcome_unknown"
    assert outcome["raw"] == {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
    assert outcome["error"] is None and outcome["td"] is None


def test_an_unusable_success_is_recorded_unknown_and_refused_to_the_loop():
    recorder, fake, events = started_recorder()
    _, override = run(
        perform(recorder, events, create_call(), Answer(201, result={"id": "not-a-uuid"}))
    )
    assert override == rec.UNUSABLE_ANSWER  # the client raises a delivered unknown
    outcome = fake.records[-1]["data"]
    assert outcome["status"] == "outcome_unknown" and outcome["sandbox_id"] is None
    assert "not-a-uuid" not in recorder.trial_of


def test_requests_refused_before_sending():
    recorder, fake, events = started_recorder()
    # A create key that is not 32 lowercase hex (the sandbox API's "create:<key>" grammar).
    with pytest.raises(rec.RecordError):
        run(perform(recorder, events, create_call(key="3f9d-dashed"), Answer(201)))
    # An operation on a sandbox this runner did not create.
    with pytest.raises(rec.RecordError):
        run(
            perform(
                recorder,
                events,
                Call("stat", OTHER, "GET", "/v1/x", {"path": "/"}, "k"),
                Answer(200),
            )
        )
    # A keyed operation without its key (on a bound sandbox).
    created_and_bound(recorder, events)
    with pytest.raises(rec.RecordError):
        run(
            perform(
                recorder, events, Call("stat", SANDBOX, "GET", "/v1/x", {"path": "/"}), Answer(200)
            )
        )
    # An upload without its bytes.
    with pytest.raises(rec.RecordError):
        run(
            perform(
                recorder,
                events,
                Call("tar_put", SANDBOX, "PUT", "/v1/x", {"path": "/"}, "k"),
                Answer(200),
            )
        )
    sends = [e for e in events if e[0] == "send"]
    assert [s[1] for s in sends] == ["create"]


def test_an_operation_before_the_sandboxs_binding_is_refused_before_sending():
    """The bind stage: an SL-08 operation on an allocated sandbox is refused, with
    no accept and no send, until its ``sandbox_bound`` is appended; a delete is never held
    back (it is the cleanup of a sandbox that was refused or abandoned)."""
    recorder, fake, events = started_recorder()
    run(perform(recorder, events, create_call(), Answer(201, result={"id": SANDBOX})))
    before = len(fake.records)
    stat = Call("stat", SANDBOX, "GET", f"/v1/sandboxes/{SANDBOX}/stat", {"path": "/"}, "k-1")
    with pytest.raises(rec.RecordError) as info:
        run(perform(recorder, events, stat, Answer(200, result={})))
    assert info.value.code == "invalid_record" and len(fake.records) == before
    assert [e[1] for e in events if e[0] == "send"] == ["create"]
    run(recorder.append(BUILT["sandbox_bound"]))
    assert recorder.bound == {SANDBOX}
    run(perform(recorder, events, stat, Answer(200, result={"path": "/"})))
    other = create_call(key="c" * 32, trial="trial-2")
    run(perform(recorder, events, other, Answer(201, result={"id": OTHER})))
    delete = Call("delete", OTHER, "DELETE", f"/v1/sandboxes/{OTHER}", {})
    run(perform(recorder, events, delete, Answer(200, result={"id": OTHER})))
    assert [e[1] for e in events if e[0] == "send"] == ["create", "stat", "create", "delete"]


# ------------------------------------------------------------------ cancellation (SL-19)


class _Lines:
    """A writer that keeps the lines written (the peer reads them; replies are fed by hand)."""

    def __init__(self) -> None:
        self.lines: list[dict] = []

    def write(self, data: bytes) -> None:
        self.lines.append(json.loads(data))

    async def drain(self) -> None:
        return None


def _reply(seq: int) -> bytes:
    return ss.canonical({"seq": seq, "chain_sha256": f"{seq % 10}" * 64}) + b"\n"


def test_a_cancelled_append_reads_its_own_reply_before_the_next_append():
    """The first append is cancelled after its line is written, its reply still in flight: the
    reply is read for it, so the second append gets its own (seq 2), never seq 1."""

    async def go():
        reader, writer = asyncio.StreamReader(), _Lines()
        sock = rec.RunnerSocket(reader, writer)  # type: ignore[arg-type]
        first = asyncio.ensure_future(sock.append(*BUILT["run_open"]))
        while not writer.lines:
            await asyncio.sleep(0)
        first.cancel()
        await asyncio.sleep(0)
        reader.feed_data(_reply(1))
        with pytest.raises(asyncio.CancelledError):
            await first
        second = asyncio.ensure_future(sock.append(*BUILT["run_limits"]))
        while len(writer.lines) < 2:
            await asyncio.sleep(0)
        reader.feed_data(_reply(2))
        return await second

    assert run(go()).seq == 2


def test_a_cancellation_before_the_line_is_written_sends_nothing():
    async def go():
        reader, writer = asyncio.StreamReader(), _Lines()
        sock = rec.RunnerSocket(reader, writer)  # type: ignore[arg-type]
        async with sock._lock:  # another exchange holds the socket
            waiting = asyncio.ensure_future(sock.append(*BUILT["run_open"]))
            await asyncio.sleep(0)
            waiting.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiting
        return writer.lines

    assert run(go()) == []


class _SlowSink:
    """sandboxd taking each append into its chain at once and answering only when released (a
    reply in flight when the runner's caller is cancelled)."""

    def __init__(self) -> None:
        self.fake = FakeSandboxd()
        self.release = asyncio.Event()

    async def append(self, kind: str, stage: str, data: dict) -> rec.Appended:
        line = ss.canonical({"op": "append", "kind": kind, "stage": stage, "data": data})
        reply = self.fake.handle(line)
        await self.release.wait()
        return rec.Appended(reply["seq"], reply["chain_sha256"])


def test_a_cancelled_append_is_still_accounted_by_the_recorder():
    """The record is in sandboxd's chain, so it is in the recorder's records and head too, with
    its own seq, before the cancellation goes on; the next append follows it."""

    async def go():
        sink = _SlowSink()
        recorder = rec.Recorder(sink)
        task = asyncio.ensure_future(recorder.append(BUILT["run_open"]))
        while not sink.fake.records:
            await asyncio.sleep(0)
        task.cancel()
        await asyncio.sleep(0)
        sink.release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        await recorder.append(BUILT["run_limits"])
        return recorder, sink.fake

    recorder, fake = run(go())
    assert recorder.records == fake.records
    assert [r["seq"] for r in recorder.records] == [0, 1]
    assert recorder.head == rec.Appended(1, fake.head)


def test_concurrent_appends_with_cancellations_agree_with_the_chain():
    """Many trials append at once over the socket and half are cancelled at once: every record
    sandboxd chained is the recorder's, in its order, with its seq, and the head the manifest
    states (``chain_head``) is the chain's."""

    async def go():
        fake = FakeSandboxd()
        sock, server = await connected(fake)
        recorder = rec.Recorder(sock)
        await recorder.append(BUILT["run_open"])
        tasks = [
            asyncio.ensure_future(
                recorder.append(
                    rec.trial_open(
                        trial_id=f"t{index}",
                        task_id=f"task-{index}",
                        attempt=1,
                        set_id="terminal-bench-2",
                        grading_mode="shared",
                    )
                )
            )
            for index in range(12)
        ]
        await asyncio.sleep(0)
        for task in tasks[::2]:
            task.cancel()
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        await recorder.append(BUILT["run_limits"])
        server.cancel()
        return recorder, fake, outcomes

    recorder, fake, outcomes = run(go())
    assert sum(isinstance(o, asyncio.CancelledError) for o in outcomes) == 6
    assert recorder.records == fake.records
    assert [r["seq"] for r in recorder.records] == list(range(len(fake.records)))
    assert len(fake.records) == 14
    assert recorder.head == rec.Appended(len(fake.records) - 1, fake.head)


@pytest.mark.parametrize("op", ["exec", "file_put", "stat"])
def test_sandboxds_transcript_full_is_recorded_refused_and_reaches_the_loop_as_itself(op):
    """Shared module revision 4: sandboxd refuses an operation before any record when the sandbox's
    transcript is full, and the API answers it 409 ``transcript_full`` with the ``td_unrecorded``
    disposition. The runner records that answer ``refused`` (code and disposition kept), not a
    malformed answer (``outcome_unknown`` with ``raw``), and hands the loop the sandbox API's own
    code, not ``transcript_unavailable``."""
    recorder, fake, events = started_recorder()
    created_and_bound(recorder, events)
    calls = {
        "exec": Call(
            "exec",
            SANDBOX,
            "POST",
            f"/v1/sandboxes/{SANDBOX}/exec",
            {"argv": ["true"], "timeout_seconds": 60, "exec_id": "e9", "wait_seconds": 25},
        ),
        "file_put": Call(
            "file_put",
            SANDBOX,
            "PUT",
            f"/v1/sandboxes/{SANDBOX}/files",
            {"path": "/app/a.txt"},
            "k-full",
            b"x",
        ),
        "stat": Call("stat", SANDBOX, "GET", f"/v1/sandboxes/{SANDBOX}/stat", {"path": "/x"}, "k"),
    }
    unrecorded = {
        "disposition": "td_unrecorded",
        "records": None,
        "td_status": None,
        "td_error_code": None,
    }
    body = envelope("transcript_full", 409, unrecorded)
    _, override = run(perform(recorder, events, calls[op], Answer(409, body=body)))
    outcome = fake.records[-1]["data"]
    assert override is None
    assert outcome["status"] == "refused" and outcome["http_status"] == 409
    assert outcome["error"] == {"code": "transcript_full", "disposition": "td_unrecorded"}
    assert outcome["raw"] is None and outcome["td"] is None
    for record in fake.records:
        ss.validate_runner_record(record)
