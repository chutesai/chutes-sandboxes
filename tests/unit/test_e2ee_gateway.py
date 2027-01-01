"""The local E2EE gateway (``chutes_sandboxes.e2ee_gateway``) against a fake Chutes API behind the
client's transport seam (``tests/fakes/chutes_e2ee_api.py``: synthetic TDX evidence, the chutes
SDK's instance side for ``/e2e/invoke``, NRAS answering with synthetic tokens that verify under
``tests/fakes/nras.py``'s test anchor). Nothing reaches the network; the endpoint tests listen on
loopback.

What is shown: prepare makes the hosted runner's calls in the runner's order and records them as
the runner does (every ``model_call`` and ``run_limits`` record's data passes the shared module's
``validate_runner_record``, the lines chain by sha256, every body is stored by its digest, and no
file carries the key); a call is encrypted only to an admitted instance, its reply decrypted and
checked (I8), and the record names the instance, the evidence call and the blob; fail closed at
prepare (no NVIDIA answer, no list, a refused measurement, a model that is not TEE); the retry
rules (403, 404/410, 502, 429/503/504, 400) and the trial latch on 400, AEAD and
I8; nonces run out and a new instance is checked over its own evidence before any byte is
encrypted to it; a ``stream: true`` request; the evidence re-verifies offline from the stored
bodies; the loopback endpoint under its token; the CLI."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768", reason="the E2EE tests need pqcrypto (dev group)")

from chutes_sandboxes import client as client_mod  # noqa: E402
from chutes_sandboxes import e2ee_gateway as gw  # noqa: E402
from chutes_sandboxes import e2ee_serve as cli  # noqa: E402
from chutes_sandboxes import models_e2ee  # noqa: E402
from chutes_sandboxes import sandbox_session as ss  # noqa: E402
from chutes_sandboxes.e2ee import nras  # noqa: E402
from chutes_sandboxes.e2ee.checks import verify_instance  # noqa: E402
from chutes_sandboxes.e2ee.chute_evidence import parse_chute_evidence  # noqa: E402
from chutes_sandboxes.e2ee.listing import model_entry, parse_listing  # noqa: E402
from chutes_sandboxes.e2ee.measurements import parse_measurements  # noqa: E402
from chutes_sandboxes.models_e2ee import ApiKey, Deps  # noqa: E402
from tests.fakes import e2ee  # noqa: E402
from tests.fakes import nras as fake_nras  # noqa: E402
from tests.fakes.chutes_e2ee_api import (  # noqa: E402
    CHUTE,
    KEY,
    MODEL,
    FakeChutes,
    collateral,
    reply_body,
    tee_instance,
)

pytestmark = pytest.mark.anyio
IID1 = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9"
IID2 = "1c2d3e4f-5061-4728-93a4-b5c6d7e8f9a0"
IID3 = "2d3e4f50-6172-4839-a4b5-c6d7e8f9a0b1"


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class Nonces:
    def __init__(self) -> None:
        self.drawn: list[str] = []

    def __call__(self) -> str:
        value = hashlib.sha256(f"nonce-{len(self.drawn)}".encode()).hexdigest()
        self.drawn.append(value)
        return value


class Env:
    """The fake API, the gateway's dependencies and a sleep that only counts."""

    def __init__(self, fake: FakeChutes, tmp_path: Path) -> None:
        self.fake = fake
        self.tmp = tmp_path
        self.clock = Clock()
        self.nonces = Nonces()
        self.sleeps: list[float] = []
        self.script: list[int] = []  # statuses the next invokes answer before the fake's own
        # What the next invokes do before the fake answers (client 0.5.2): each takes the request
        # and raises (an httpx fault) or returns None to let the fake answer.
        self.effects: list[Any] = []

    def deps(self) -> Deps:
        return Deps(
            verify_quote=self.fake.intel,
            fetch_collateral=collateral,
            nvidia_policy=fake_nras.test_policy(),
            now=lambda: e2ee.AT,
            monotonic=self.clock,
            new_nonce=self.nonces,
        )

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.clock.t += seconds

    async def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/e2e/invoke" and self.effects:
            effect = self.effects.pop(0)
            if effect(request) is not None:  # pragma: no cover - effects raise or pass
                raise AssertionError("an effect raises or returns None")
        if request.url.path == "/e2e/invoke" and self.script:
            status = self.script.pop(0)
            self.fake.requests.append(request)
            headers = {"retry-after": "2"} if status == 429 else {}
            return httpx.Response(status, json={"detail": f"scripted {status}"}, headers=headers)
        return await self.fake.handle(request)

    def gateway(self, name: str = "record", **options: Any) -> gw.Gateway:
        return gw.Gateway(
            gw.GatewayOptions(
                model=options.pop("model", MODEL), record_dir=self.tmp / name, **options
            ),
            ApiKey(KEY),
            self.deps(),
            sleep=self.sleep,
        )

    def invokes(self) -> list[httpx.Request]:
        return [r for r in self.fake.requests if r.url.path == "/e2e/invoke"]


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = FakeChutes(instances=[tee_instance(IID1, "inst-1"), tee_instance(IID2, "inst-2")])
    made = Env(fake, tmp_path)
    monkeypatch.setattr(client_mod, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(made.handle))
    return made


def lines(gateway: gw.Gateway) -> list[dict[str, Any]]:
    return [json.loads(raw) for raw in gateway.record.path.read_bytes().splitlines()]


def ops(gateway: gw.Gateway) -> list[tuple[str, str, str | None]]:
    out = []
    for line in lines(gateway):
        data = line["data"]
        purpose = data.get("purpose") if line["stage"] == "accept" else None
        out.append((line["op"], line["stage"], purpose))
    return out


def by_call(gateway: gw.Gateway) -> dict[str, dict[str, dict[str, Any]]]:
    calls: dict[str, dict[str, dict[str, Any]]] = {}
    for line in lines(gateway):
        if line["op"] == "model_call":
            calls.setdefault(line["data"]["call_id"], {})[line["stage"]] = line["data"]
    return calls


def check_record(gateway: gw.Gateway) -> list[dict[str, Any]]:
    """The record's form: the chain, the runner's data schema for every runner kind, every named
    digest stored as a body, and no key anywhere in the record directory."""
    raw = gateway.record.path.read_bytes().splitlines()
    head = gw.ZERO
    parsed = []
    for seq, line in enumerate(raw):
        value = json.loads(line)
        assert value["schema"] == gw.RECORD_SCHEMA and value["seq"] == seq
        assert value["prev_sha256"] == head
        head = hashlib.sha256(line).hexdigest()
        if value["op"] in ("model_call", "run_limits"):
            ss.validate_runner_record(
                {
                    "schema": ss.RECORD_SCHEMA_V2,
                    "seq": seq,
                    "observer": "runner",
                    "op": value["op"],
                    "stage": value["stage"],
                    "request_id": None,
                    "caller_kind": None,
                    "data": value["data"],
                }
            )
        else:
            assert value["op"] in ("gateway_open", "gateway_close")
        parsed.append(value)
    assert gateway.record.head == head
    bodies = gateway.record.directory / gw.BODIES_DIR
    for value in parsed:
        data = value["data"]
        if value["op"] == "model_call" and value["stage"] == "accept":
            assert (bodies / data["request_sha256"]).is_file()
        if value["op"] == "model_call" and value["stage"] == "outcome" and data["response_sha256"]:
            assert (bodies / data["response_sha256"]).is_file()
    for path in gateway.record.directory.rglob("*"):
        if path.is_file():
            assert KEY.encode() not in path.read_bytes(), path
    return parsed


def chat_body(**extra: Any) -> bytes:
    return json.dumps(
        {"model": MODEL, "messages": [{"role": "user", "content": "hello"}], **extra}
    ).encode()


# ------------------------------------------------------------------------------- prepare


async def test_prepare_makes_the_runners_calls_and_records_them_as_the_runner_does(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    assert [a.listed.instance_id for a in gateway.admitted] == [IID1, IID2]
    assert ops(gateway) == [
        ("gateway_open", "event", None),
        ("model_call", "accept", "models"),
        ("model_call", "outcome", None),
        ("model_call", "accept", "measurements"),
        ("model_call", "outcome", None),
        ("run_limits", "event", None),
        ("model_call", "accept", "evidence"),
        ("model_call", "accept", "e2e_instances"),
        ("model_call", "outcome", None),
        ("model_call", "accept", "collateral"),
        ("model_call", "outcome", None),
        ("model_call", "accept", "gpu_verdict"),
        ("model_call", "outcome", None),
        ("model_call", "accept", "collateral"),
        ("model_call", "outcome", None),
        ("model_call", "accept", "gpu_verdict"),
        ("model_call", "outcome", None),
        ("model_call", "accept", "gpu_keys"),
        ("model_call", "outcome", None),
        ("model_call", "outcome", None),  # the evidence call's, with the verdicts
    ]
    parsed = check_record(gateway)
    limits = next(v["data"] for v in parsed if v["op"] == "run_limits")
    calls = by_call(gateway)
    models_call = next(c for c, s in calls.items() if s["accept"]["purpose"] == "models")
    measurements_call = next(
        c for c, s in calls.items() if s["accept"]["purpose"] == "measurements"
    )
    assert limits["source_call_id"] == models_call and limits["max_input_tokens"] == 262144
    assert limits["model_attestation"]["measurements_call_id"] == measurements_call
    evidence = next(s for s in calls.values() if s["accept"]["purpose"] == "evidence")
    assert evidence["accept"]["e2ee"]["nonce"] == env.nonces.drawn[0]
    assert evidence["accept"]["e2ee"]["instance_id"] is None  # the chute route
    assert evidence["accept"]["url"].endswith(
        f"/chutes/{CHUTE}/evidence?nonce={env.nonces.drawn[0]}"
    )
    verdicts = evidence["outcome"]["e2ee"]["instances"]
    assert [v["instance_id"] for v in verdicts] == [IID1, IID2]
    for verdict in verdicts:
        assert verdict["verdict"] == "pass" and set(verdict["checks"].values()) == {"pass"}
        assert verdict["gpu"]["mode"] == "ppcie-per-gpu" and verdict["gpu"]["token_kid"]
        assert verdict["measurements_call_id"] == measurements_call
        assert (
            calls[verdict["gpu_call_id"]]["accept"]["e2ee"]["instance_id"] == verdict["instance_id"]
        )
    # The hosts and keys: only the listing carries the key.
    asked = [
        (r.method, r.url.host, r.url.path, "authorization" in r.headers) for r in env.fake.requests
    ]
    assert asked == [
        ("GET", "llm.chutes.ai", "/v1/models", False),
        ("GET", "api.chutes.ai", "/servers/tee/measurements", False),
        ("GET", "api.chutes.ai", f"/chutes/{CHUTE}/evidence", False),
        ("GET", "api.chutes.ai", f"/e2e/instances/{CHUTE}", True),
        ("POST", "nras.attestation.nvidia.com", "/v4/attest/gpu", False),
        ("POST", "nras.attestation.nvidia.com", "/v4/attest/gpu", False),
        ("GET", "nras.attestation.nvidia.com", "/.well-known/jwks.json", False),
    ]
    await gateway.close()
    assert lines(gateway)[-1]["op"] == "gateway_close"


async def test_fail_closed_when_nvidia_does_not_answer(env) -> None:
    env.fake.status["nras"] = 503
    gateway = env.gateway()
    with pytest.raises(gw.GatewayRefused) as refused:
        await gateway.prepare()
    assert refused.value.code == "model_attestation_unavailable"
    check_record(gateway)
    reply = await gateway.chat(chat_body())
    assert reply.status == 502 and json.loads(reply.body)["error"]["type"] == (
        "model_attestation_unavailable"
    )
    assert not env.invokes()  # nothing was encrypted to any key


async def test_blackwell_instances_are_admitted_under_nvle_and_the_line_says_so(
    monkeypatch, tmp_path
) -> None:
    """B300 instances whose GPUs sign multi-GPU passthrough mode pass under the
    Blackwell rule; each verdict names ``nvle`` and the prepared line gives the Blackwell sentence
    (what was and was not checked), not the Hopper one."""
    fake = FakeChutes(
        instances=[
            tee_instance(IID1, "inst-1", arch="BLACKWELL"),
            tee_instance(IID2, "inst-2", arch="BLACKWELL"),
        ]
    )
    fake.rows = [e2ee.measurement_row(fake.instances[0], name="b300", expected_gpus=("b300",))]
    made = Env(fake, tmp_path)
    monkeypatch.setattr(client_mod, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(made.handle))
    emitted: list[Any] = []
    gateway = gw.Gateway(
        gw.GatewayOptions(model=MODEL, record_dir=tmp_path / "bw"),
        ApiKey(KEY),
        made.deps(),
        emit=emitted.append,
        sleep=made.sleep,
    )
    await gateway.prepare()
    assert [a.listed.instance_id for a in gateway.admitted] == [IID1, IID2]
    calls = by_call(gateway)
    evidence = next(s for s in calls.values() if s["accept"]["purpose"] == "evidence")
    for verdict in evidence["outcome"]["e2ee"]["instances"]:
        assert verdict["verdict"] == "pass" and verdict["gpu"]["mode"] == "nvle"
        assert verdict["gpu"]["expected_gpu_count"] == 8
    check_record(gateway)
    (prepared,) = [line for line in emitted if line.check == "prepared"]
    assert prepared.outcome == "ok"
    assert prepared.detail.endswith(f"GPUs: {nras.PAGE_TEXTS[nras.NVLE_MODE]}")
    assert nras.PAGE_TEXTS[nras.PPCIE_PER_GPU_MODE] not in prepared.detail
    await gateway.close()


async def test_every_instance_refused_is_a_decided_failure(env) -> None:
    other = dict(e2ee.measurement_row(env.fake.instances[0]), mrtd="C0" * 48)
    env.fake.rows = [other]
    gateway = env.gateway()
    with pytest.raises(gw.GatewayRefused) as refused:
        await gateway.prepare()
    assert refused.value.code == "model_attestation_failed"
    assert all(a.verdict.checks["I6"].result == "fail" for a in gateway.instances.values())
    check_record(gateway)


async def test_no_measurement_list_stops_prepare_and_records_no_list(env) -> None:
    env.fake.status["measurements"] = 500
    gateway = env.gateway()
    with pytest.raises(gw.GatewayRefused) as refused:
        await gateway.prepare()
    assert refused.value.code == "model_attestation_unavailable"
    limits = next(v["data"] for v in check_record(gateway) if v["op"] == "run_limits")
    assert limits["model_attestation"] == {
        "required": True,
        "measurements_call_id": None,
        "measurements_sha256": None,
        "measurements_bytes": None,
    }
    assert not [r for r in env.fake.requests if "evidence" in r.url.path]


@pytest.mark.parametrize(
    ("status", "meaning"),
    [
        (401, "the key was refused"),
        (404, "chute not found, or no active E2E-capable instance"),
        (503, "the provider is unavailable"),
    ],
)
async def test_a_listing_that_gives_no_listing_is_named_as_models_check_names_it(
    env, status, meaning
) -> None:
    """Client 0.7.0: prepare's refusal names the listing's status and its meaning
    in ``models check``'s words (``models_e2ee.status_meaning`` for the instances route), not a
    bare "no instance listing"; the record keeps the call."""
    env.fake.status["instances"] = status
    gateway = env.gateway()
    with pytest.raises(gw.GatewayRefused) as refused:
        await gateway.prepare()
    assert refused.value.code == "model_attestation_unavailable"
    assert refused.value.message == f"no instance listing: HTTP {status} ({meaning})"
    assert gateway.listing_failure == f"HTTP {status} ({meaning})"
    check_record(gateway)


async def test_a_model_that_is_not_a_chutes_tee_model_is_not_served(env) -> None:
    gateway = env.gateway(model="other/model")
    with pytest.raises(gw.GatewayRefused) as refused:
        await gateway.prepare()
    assert refused.value.code == "model_not_tee"
    assert "the gateway serves TEE models only" in refused.value.message
    assert len(env.fake.requests) == 1


async def test_the_evidence_reverifies_offline_from_the_stored_bodies(env) -> None:
    """Labelled "verified by your client": every verdict is recomputed from the bodies the
    record names, with the same checks."""
    gateway = env.gateway()
    await gateway.prepare()
    bodies = gateway.record.directory / gw.BODIES_DIR
    calls = by_call(gateway)

    def body(purpose: str) -> tuple[dict[str, Any], bytes]:
        call = next(s for s in calls.values() if s["accept"]["purpose"] == purpose)
        return call, (bodies / call["outcome"]["response_sha256"]).read_bytes()

    entry = model_entry(body("models")[1], MODEL)
    listing = parse_listing(body("e2e_instances")[1], CHUTE)
    measured = parse_measurements(body("measurements")[1], via="direct")
    evidence_call, evidence_body = body("evidence")
    chute = parse_chute_evidence(evidence_body, CHUTE)
    keys_call, keys_body = body("gpu_keys")
    keys = nras.parse_gpu_keys(keys_body)
    for verdict in evidence_call["outcome"]["e2ee"]["instances"]:
        gpu = calls[verdict["gpu_call_id"]]
        coll = calls[verdict["collateral_call_ids"][0]]
        answer = nras.GpuAnswer(
            request=(bodies / gpu["accept"]["request_sha256"]).read_bytes(),
            status=gpu["outcome"]["http_status"],
            body=(bodies / gpu["outcome"]["response_sha256"]).read_bytes(),
            answered_at=int(e2ee.AT.timestamp()),
            keys=keys,
        )
        again = verify_instance(
            model=entry,
            listing=listing,
            instance_id=verdict["instance_id"],
            evidence=chute.entry(verdict["instance_id"]),
            chute_id_asked=CHUTE,
            requested_nonce=evidence_call["accept"]["e2ee"]["nonce"],
            expected_nonce=evidence_call["accept"]["e2ee"]["nonce"],
            collateral=json.loads((bodies / coll["outcome"]["response_sha256"]).read_bytes()),
            measurements=measured,
            gpu=answer,
            at=e2ee.AT,
            verify_quote=env.fake.intel,
            nvidia_policy=fake_nras.test_policy(),
        )
        assert {k: c.result for k, c in again.checks.items()} == verdict["checks"]
        assert again.verdict == verdict["verdict"] == "pass"
    assert keys_call["outcome"]["status"] == "completed"


# --------------------------------------------------------------------------------- calls


async def test_a_call_is_encrypted_to_an_admitted_instance_and_recorded(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    request = chat_body(max_tokens=16)
    reply = await gateway.chat(request, "hello-world__abc")
    assert reply.status == 200 and reply.content_type == "application/json"
    assert reply.body == reply_body(MODEL)  # the decrypted bytes, exactly
    (invoke,) = env.invokes()
    assert invoke.headers["x-chute-id"] == CHUTE and invoke.headers["x-instance-id"] == IID1
    assert invoke.headers["x-e2e-stream"] == "false"
    assert invoke.headers["x-e2e-path"] == "/v1/chat/completions"
    assert invoke.headers["authorization"] == f"Bearer {KEY}"
    assert env.fake.invoked[0]["body"] == json.loads(request)  # the instance saw this request
    check_record(gateway)
    chat = next(s for s in by_call(gateway).values() if s["accept"]["purpose"] == "chat")
    accept, outcome = chat["accept"], chat["outcome"]
    evidence_call = next(
        c for c, s in by_call(gateway).items() if s["accept"]["purpose"] == "evidence"
    )
    assert accept["trial_id"] == "hello-world__abc" and accept["attempt"] == 1
    assert accept["url"] == "https://api.chutes.ai/e2e/invoke"
    assert accept["request_sha256"] == hashlib.sha256(request).hexdigest()
    assert accept["e2ee"] == {
        "chute_id": CHUTE,
        "instance_id": IID1,
        "e2e_pubkey_sha256": hashlib.sha256(env.fake.instances[0].public_key).hexdigest(),
        "evidence_call_id": evidence_call,
        "nonce": invoke.headers["x-e2e-nonce"],
        "ciphertext_sha256": hashlib.sha256(invoke.content).hexdigest(),
        "ciphertext_bytes": len(invoke.content),
        "e2e_path": "/v1/chat/completions",
    }
    assert outcome["status"] == "completed" and outcome["http_status"] == 200
    assert outcome["response_sha256"] == hashlib.sha256(reply.body).hexdigest()
    assert outcome["usage"] == {"prompt_tokens": 9, "completion_tokens": 1, "total_tokens": 10}
    assert outcome["e2ee"]["aead"] == "ok" and outcome["e2ee"]["response_model"] == MODEL
    bodies = gateway.record.directory / gw.BODIES_DIR
    assert not (bodies / hashlib.sha256(invoke.content).hexdigest()).exists()  # never the blob
    assert (bodies / hashlib.sha256(request).hexdigest()).read_bytes() == request


async def test_a_stream_request_is_sent_whole_and_answered_as_one_sse_stream(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    reply = await gateway.chat(chat_body(stream=True, stream_options={"include_usage": True}))
    assert reply.status == 200 and reply.content_type == "text/event-stream"
    sent = env.fake.invoked[0]["body"]
    assert sent["stream"] is False and "stream_options" not in sent
    events = reply.body.decode().split("\n\n")
    chunk = json.loads(events[0].removeprefix("data: "))
    assert chunk["object"] == "chat.completion.chunk" and chunk["model"] == MODEL
    assert chunk["choices"][0]["delta"] == {"role": "assistant", "content": "ok"}
    assert chunk["usage"]["total_tokens"] == 10
    assert events[1] == "data: [DONE]"
    chat = next(s for s in by_call(gateway).values() if s["accept"]["purpose"] == "chat")
    assert chat["outcome"]["delivered"] == {
        "sha256": hashlib.sha256(reply.body).hexdigest(),
        "bytes": len(reply.body),
    }
    check_record(gateway)


async def test_requests_for_another_model_or_with_the_key_are_refused_unsent(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    other = await gateway.chat(json.dumps({"model": "x/y", "messages": []}).encode())
    assert other.status == 400 and json.loads(other.body)["error"]["type"] == "model_mismatch"
    keyed = await gateway.chat(chat_body(user=KEY))
    assert keyed.status == 400 and json.loads(keyed.body)["error"]["type"] == "secret_in_body"
    assert KEY.encode() not in keyed.body
    for bad in (b"not json", b"[1]", chat_body(stream="yes")):
        assert (await gateway.chat(bad)).status == 400
    assert not env.invokes()
    check_record(gateway)


async def test_an_answer_that_does_not_decrypt_latches_the_trial(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    env.fake.seal_to_other_key = True
    reply = await gateway.chat(chat_body(), "t1")
    error = json.loads(reply.body)["error"]
    assert reply.status == 502 and error["type"] == "model_attestation_failed"
    assert "does not decrypt" in error["message"]
    chat = next(s for s in by_call(gateway).values() if s["accept"]["purpose"] == "chat")
    outcome = chat["outcome"]
    assert outcome["status"] == "failed" and outcome["error_code"] == "aead_failed"
    assert outcome["e2ee"]["aead"] == "failed"
    assert outcome["response_sha256"] == outcome["e2ee"]["ciphertext_sha256"]
    sent = len(env.invokes())
    assert (await gateway.chat(chat_body(), "t1")).status == 502
    assert len(env.invokes()) == sent  # the trial is latched: nothing more is sent for it
    env.fake.seal_to_other_key = False
    assert (await gateway.chat(chat_body(), "t2")).status == 200  # another trial is not
    check_record(gateway)


async def test_a_reply_naming_another_model_latches_the_trial(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    env.fake.reply_model = "someone/else"
    reply = await gateway.chat(chat_body(), "t1")
    assert reply.status == 502 and "I8" in json.loads(reply.body)["error"]["message"]
    chat = next(s for s in by_call(gateway).values() if s["accept"]["purpose"] == "chat")
    assert chat["outcome"]["error_code"] == "response_model_mismatch"
    assert chat["outcome"]["e2ee"] == {
        "aead": "ok",
        "ciphertext_sha256": chat["outcome"]["e2ee"]["ciphertext_sha256"],
        "ciphertext_bytes": chat["outcome"]["e2ee"]["ciphertext_bytes"],
        "response_model": "someone/else",
    }
    assert "t1" in gateway.latched
    check_record(gateway)


@pytest.mark.parametrize(
    ("scripted", "instances", "relists"),
    [
        ([403], [IID1, IID1], 1),  # the nonce refused: the listing again, then resent
        ([404], [IID1, IID2], 0),  # gone: dropped, another instance
        ([410], [IID1, IID2], 0),
        ([502], [IID1, IID2], 0),  # failed: another instance for this call
        ([429], [IID1, IID1], 0),  # waits Retry-After, then the same instance
        ([503, 504], [IID1, IID1, IID1], 0),
    ],
)
async def test_retries_follow_design_10_7(env, scripted, instances, relists) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    listings = env.fake.listings
    env.script = list(scripted)
    reply = await gateway.chat(chat_body(), "t1")
    assert reply.status == 200
    assert [r.headers["x-instance-id"] for r in env.invokes()] == instances
    assert env.fake.listings - listings == relists
    chats = [s for s in by_call(gateway).values() if s["accept"]["purpose"] == "chat"]
    assert [c["accept"]["wire_attempt"] for c in chats] == list(range(1, len(instances) + 1))
    assert len({c["accept"]["logical_call_id"] for c in chats}) == 1
    assert [c["outcome"]["status"] for c in chats] == ["failed"] * len(scripted) + ["completed"]
    nonces = [c["accept"]["e2ee"]["nonce"] for c in chats]
    assert len(set(nonces)) == len(nonces)  # a fresh nonce for every wire attempt
    if 429 in scripted:
        assert env.sleeps == [2.0]
    if relists:
        relisted = [
            s for s in by_call(gateway).values() if s["accept"]["purpose"] == "e2e_instances"
        ][-1]
        assert relisted["accept"]["trial_id"] == "t1" and relisted["accept"]["attempt"] == 1
    check_record(gateway)


async def test_a_400_latches_and_exhausted_attempts_fail_without_plaintext(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    env.script = [400]
    reply = await gateway.chat(chat_body(), "t1")
    assert reply.status == 502 and json.loads(reply.body)["error"]["type"] == (
        "model_attestation_failed"
    )
    assert "t1" in gateway.latched
    env.script = [503] * gw.MAX_WIRE_ATTEMPTS
    reply = await gateway.chat(chat_body(), "t2")
    assert reply.status == 502 and json.loads(reply.body)["error"]["type"] == (
        "model_provider_error"
    )
    assert len(env.invokes()) == 1 + gw.MAX_WIRE_ATTEMPTS
    assert not [
        r for r in env.fake.requests if r.url.host == "llm.chutes.ai" and r.method == "POST"
    ]
    check_record(gateway)


async def test_a_call_past_its_deadline_stops_waiting(env) -> None:
    gateway = env.gateway(call_deadline=3.0)
    await gateway.prepare()
    env.script = [429, 429, 429]
    reply = await gateway.chat(chat_body(), "t1")
    assert (
        reply.status == 502
        and "within the call's bounds" in json.loads(reply.body)["error"]["message"]
    )
    assert env.sleeps == [2.0, 1.0]


# ------------------------------------------- an invoke's own bound, no resend once sent (0.5.2)


def _generating(env: Env, seconds: float):
    """An instance that takes ``seconds`` to answer: as httpcore would, a read timeout below that
    raises ``ReadTimeout`` after the request was sent; otherwise the fake answers, ``seconds``
    later on the gateway's clock."""

    def effect(request: httpx.Request) -> None:
        read = request.extensions["timeout"]["read"]
        if read is not None and read < seconds:
            env.fake.requests.append(request)
            env.clock.t += read
            raise httpx.ReadTimeout("timed out", request=request)
        env.clock.t += seconds

    return effect


def _raising(env: Env, error: type[httpx.HTTPError], message: str = "synthetic"):
    def effect(request: httpx.Request) -> None:
        env.fake.requests.append(request)
        raise error(message, request=request)

    return effect


def _chats(gateway: gw.Gateway) -> list[dict[str, dict[str, Any]]]:
    return [s for s in by_call(gateway).values() if s["accept"]["purpose"] == "chat"]


async def test_a_45_s_generation_completes_in_one_attempt(env) -> None:
    """An invoke waits up to its call's own bound (``CHAT_TIMEOUT`` within the call's deadline),
    not the 30 s attestation timeout, which bounds only its connect. So do the attestation calls:
    the evidence of a chute with many instances can take longer than 30 s."""
    gateway = env.gateway()
    await gateway.prepare()
    env.effects = [_generating(env, 45.0)]
    reply = await gateway.chat(chat_body(), "t1")
    assert reply.status == 200 and reply.body == reply_body(MODEL)
    (invoke,) = env.invokes()
    bound = invoke.extensions["timeout"]
    assert bound["read"] == bound["write"] == min(gw.CHAT_TIMEOUT, gw.CALL_DEADLINE)
    assert bound["connect"] == gw.DEFAULT_TIMEOUT
    (chat,) = _chats(gateway)
    assert chat["accept"]["wire_attempt"] == 1 and chat["outcome"]["status"] == "completed"
    for part, seconds in (
        ("/evidence?nonce=", gw.EVIDENCE_TIMEOUT),
        ("nras.attestation.nvidia.com", gw.GPU_TIMEOUT),
        ("/e2e/instances/", gw.DEFAULT_TIMEOUT),
    ):
        sent = next(r for r in env.fake.requests if part in str(r.url))
        assert (sent.extensions["timeout"]["read"], sent.extensions["timeout"]["connect"]) == (
            seconds,
            gw.DEFAULT_TIMEOUT,
        )
    assert env.sleeps == []
    check_record(gateway)


@pytest.mark.parametrize(
    ("effect", "said"),
    [
        (
            lambda env: _generating(env, 10_000.0),
            "no answer within 540 s after the request was sent",
        ),
        (
            lambda env: _raising(env, httpx.RemoteProtocolError, gw.NOT_ANSWERED),
            "the connection ended before a reply after the request was sent",
        ),
        (
            lambda env: _raising(env, httpx.ReadError, "connection reset"),
            "the connection ended before a reply after the request was sent",
        ),
    ],
    ids=["read-stall", "closed", "reset"],
)
async def test_a_sent_call_without_a_reply_is_one_attempt_and_a_named_failure(
    env, effect, said
) -> None:
    """Once its request was sent, a call that gets no reply may have been delivered: it is never
    sent again (docs/INTEGRATE.md, section 1). The agent gets a 502 naming the instance
    failure; the attempt is recorded ``outcome_unknown``; the trial is not latched."""
    gateway = env.gateway()
    await gateway.prepare()
    env.effects = [effect(env)]
    reply = await gateway.chat(chat_body(), "t1")
    error = json.loads(reply.body)["error"]
    assert reply.status == 502 and error["type"] == "model_provider_error"
    assert error["message"] == (
        f"instance failure: instance {IID1}: {said}; the call is not sent again"
    )
    assert len(env.invokes()) == 1
    (chat,) = _chats(gateway)
    assert chat["outcome"]["status"] == "outcome_unknown"
    assert chat["outcome"]["response_received"] is False
    assert env.sleeps == [] and "t1" not in gateway.latched
    assert (await gateway.chat(chat_body(), "t1")).status == 200  # the next call goes on
    check_record(gateway)


@pytest.mark.parametrize(
    "error", [httpx.ConnectError, httpx.ConnectTimeout, httpx.WriteError, httpx.PoolTimeout]
)
async def test_a_request_that_could_not_be_sent_is_sent_again(env, error) -> None:
    """A connect (or a write of the request) that failed: never wholly sent, never processed, so
    sent again after the backoff, within the deadline, and answered."""
    gateway = env.gateway()
    await gateway.prepare()
    env.effects = [_raising(env, error)]
    reply = await gateway.chat(chat_body(), "t1")
    assert reply.status == 200
    assert len(env.invokes()) == 2
    first, second = _chats(gateway)
    assert [first["accept"]["wire_attempt"], second["accept"]["wire_attempt"]] == [1, 2]
    assert first["accept"]["logical_call_id"] == second["accept"]["logical_call_id"]
    assert first["outcome"]["status"] == "outcome_unknown"
    assert second["outcome"]["status"] == "completed"
    assert env.sleeps == [2.0]
    check_record(gateway)


async def test_a_request_never_sent_exhausts_its_attempts_without_plaintext(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    env.effects = [_raising(env, httpx.ConnectError)] * gw.MAX_WIRE_ATTEMPTS
    reply = await gateway.chat(chat_body(), "t1")
    error = json.loads(reply.body)["error"]
    assert reply.status == 502 and error["type"] == "model_provider_error"
    assert "the request could not be sent (no answer (ConnectError))" in error["message"]
    assert len(env.invokes()) == gw.MAX_WIRE_ATTEMPTS
    assert not [
        r for r in env.fake.requests if r.url.host == "llm.chutes.ai" and r.method == "POST"
    ]
    check_record(gateway)


async def test_new_nonces_and_a_new_instance_checked_before_use(env) -> None:
    """The listing's nonces run out: it is fetched again (recorded for the trial). It names an
    instance never checked: its own keyed evidence (a random nonce), its collateral, NVIDIA's
    answer and key set, and its verdict come before any byte is encrypted to its key."""
    env.fake.instances.append(tee_instance(IID3, "inst-3"))
    env.fake.listing_ids = [IID1]
    env.fake.nonces_per_instance = 1
    gateway = env.gateway()
    await gateway.prepare()
    assert (await gateway.chat(chat_body(), "t1")).status == 200
    env.fake.listing_ids = [IID3]
    assert (await gateway.chat(chat_body(), "t1")).status == 200
    assert [r.headers["x-instance-id"] for r in env.invokes()] == [IID1, IID3]
    calls = by_call(gateway)
    own = [s for s in calls.values() if s["accept"]["purpose"] == "evidence"][-1]
    assert own["accept"]["e2ee"]["instance_id"] == IID3 and own["accept"]["trial_id"] == "t1"
    assert own["accept"]["url"].startswith(
        f"https://api.chutes.ai/instances/{IID3}/evidence?nonce="
    )
    (verdict,) = own["outcome"]["e2ee"]["instances"]
    assert verdict["instance_id"] == IID3 and verdict["verdict"] == "pass"
    second = [s for s in calls.values() if s["accept"]["purpose"] == "chat"][-1]
    assert second["accept"]["e2ee"]["evidence_call_id"] == own["accept"]["call_id"]
    sequence = [s["accept"]["purpose"] for s in calls.values()][-6:]
    assert sequence == [
        "e2e_instances",
        "evidence",
        "collateral",
        "gpu_verdict",
        "gpu_keys",
        "chat",
    ]
    check_record(gateway)


async def test_a_new_instance_that_fails_its_checks_is_never_used(env) -> None:
    env.fake.instances.append(tee_instance(IID3, "inst-3"))
    env.fake.listing_ids = [IID1]
    env.fake.nonces_per_instance = 1
    gateway = env.gateway()
    await gateway.prepare()
    assert (await gateway.chat(chat_body(), "t1")).status == 200
    env.fake.listing_ids = [IID3]
    env.fake.nras_changes["inst-3"] = {"overall": {"x-nvidia-overall-att-result": False}}
    reply = await gateway.chat(chat_body(), "t1")
    assert reply.status == 502 and json.loads(reply.body)["error"]["type"] == (
        "model_attestation_unavailable"
    )
    assert [r.headers["x-instance-id"] for r in env.invokes()] == [IID1]
    check_record(gateway)


# ------------------------------------------------------------------------------ endpoint


async def test_the_endpoint_listens_on_loopback_under_its_token(env) -> None:
    gateway = env.gateway()
    await gateway.prepare()
    base = await gateway.start()
    assert base.startswith("http://127.0.0.1:") and f"/g/{gateway.token}/v1" in base
    trial_base = gateway.base_url("hello-world__Xy7")
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=30) as http:
            answer = await http.post(f"{trial_base}/chat/completions", content=chat_body())
            assert answer.status_code == 200 and answer.json()["model"] == MODEL
            listed = (await http.get(f"{trial_base}/models")).json()["data"][0]
            marker = listed["chutes_e2ee"]
            assert marker["schema"] == gw.GATEWAY_SCHEMA and marker["model"] == MODEL
            assert marker["record"] == str(gateway.record.path.resolve())
            assert marker["trial"] == "hello-world__Xy7" and marker["admitted"] == [IID1, IID2]
            wrong = base.replace(gateway.token, "A" * 32)
            assert (
                await http.post(f"{wrong}/chat/completions", content=chat_body())
            ).status_code == 404
            assert (await http.get(f"{base}/chat/completions")).status_code == 405
            assert (await http.post(f"{base}/models")).status_code == 405
            assert (await http.get(f"{gateway.origin}/v1/models")).status_code == 404
            gw_trial = f"{gateway.origin}/g/{gateway.token}/t/gateway/v1/models"
            assert (await http.get(gw_trial)).status_code == 404  # the bare trial's name
        path = f"/g/{gateway.token}/v1/chat/completions"
        assert gateway.port is not None
        too_big = f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {gw.MAX_REQUEST_BYTES + 1}"
        assert await raw_status(gateway.port, too_big.encode() + b"\r\n\r\n") == 413
        chunked = f"POST {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        assert await raw_status(gateway.port, chunked.encode()) == 411
        unsized = f"POST {path} HTTP/1.1\r\nHost: x\r\n\r\n"
        assert await raw_status(gateway.port, unsized.encode()) == 411
        head = f"GET {path} HTTP/1.1\r\nX: {'a' * gw.MAX_HEAD_BYTES}\r\n\r\n"
        assert await raw_status(gateway.port, head.encode()) == 431
        assert await raw_status(gateway.port, b"NOT HTTP\r\n\r\n") == 400
    finally:
        await gateway.close()
    chat = next(s for s in by_call(gateway).values() if s["accept"]["purpose"] == "chat")
    assert chat["accept"]["trial_id"] == "hello-world__Xy7"
    check_record(gateway)


async def raw_status(port: int, data: bytes) -> int:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(data)
        await writer.drain()
        line = await reader.readline()
    finally:
        writer.close()
    return int(line.split(b" ")[1])


def test_trial_segments_and_loopback_hosts() -> None:
    assert gw.trial_segment("hello-world__Xy7") == "hello-world__Xy7"
    odd = gw.trial_segment("tb/hello world")
    assert odd.startswith("h-") and len(odd) == 26
    assert gw.trial_segment("gateway").startswith("h-")
    for host in ("127.0.0.1", "127.0.0.2", "::1", "localhost"):
        assert gw.check_loopback(host) == host
    for host in ("0.0.0.0", "192.168.1.2", "example.com", "::"):  # noqa: S104
        with pytest.raises(gw.GatewayConfigError):
            gw.check_loopback(host)


async def test_a_record_directory_that_is_not_empty_is_refused(env) -> None:
    (env.tmp / "used").mkdir()
    (env.tmp / "used" / "x").write_text("x")
    with pytest.raises(gw.GatewayConfigError, match="not empty"):
        env.gateway("used")


# ----------------------------------------------------------------------------------- CLI


def test_the_cli_refuses_a_key_on_the_command_line_and_other_usage(capsys, tmp_path) -> None:
    assert cli.main(["serve", "--model", MODEL, "--key", KEY]) == 2
    out, err = capsys.readouterr()
    assert KEY not in out + err and "never taken from the command line" in err
    with pytest.raises(SystemExit) as stopped:
        cli.main(["serve", "--model", MODEL])
    assert stopped.value.code == 2
    key_file = tmp_path / "key"
    key_file.write_text(KEY + "\n")
    with pytest.raises(SystemExit):
        cli.main(["serve", "--model", MODEL, "--key-file", str(key_file), "--host", "0.0.0.0"])  # noqa: S104
    capsys.readouterr()
    assert cli.main(["serve", "--model", MODEL, "--key-file", str(key_file), "--dry-run"]) == 0
    out, _ = capsys.readouterr()
    assert out.startswith("dry-run: nothing is sent") and "(not read)" in out and KEY not in out
    assert "https://api.chutes.ai/chutes/<chute_id>/evidence" in out


def test_python_m_chutes_sandboxes_e2ee_hands_over_to_the_command_line(tmp_path) -> None:
    """``python -m chutes_sandboxes.e2ee serve``: the package's ``__main__`` (which opens, logs
    and prints nothing itself) runs ``chutes_sandboxes.e2ee_serve.main``."""
    import subprocess
    import sys

    from chutes_sandboxes.e2ee import __main__ as entry

    assert entry.main is cli.main
    key_file = tmp_path / "key"
    key_file.write_text(KEY + "\n")
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "chutes_sandboxes.e2ee",
            "serve",
            "--model",
            MODEL,
            "--key-file",
            str(key_file),
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env={"PYTHONPATH": ":".join(sys.path), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        cwd=tmp_path,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("dry-run: nothing is sent") and KEY not in done.stdout


def test_the_cli_exits_1_when_no_instance_passes(env, monkeypatch, capsys) -> None:
    env.fake.status["nras"] = 503
    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", env.deps)
    key_file = env.tmp / "key"
    key_file.write_text(KEY + "\n")
    record = env.tmp / "cli-record"
    code = cli.main(
        ["serve", "--model", MODEL, "--key-file", str(key_file), "--record", str(record)]
    )
    out, err = capsys.readouterr()
    assert code == 1 and err == ""
    assert "serving: no: model_attestation_unavailable" in out and KEY not in out
    assert (record / gw.RECORD_FILE).is_file()


async def test_serve_prints_its_url_and_stops_cleanly(env) -> None:
    printed: list[str] = []
    stop = asyncio.Event()
    options = gw.GatewayOptions(model=MODEL, record_dir=env.tmp / "served")

    def out(text: str) -> None:
        printed.append(text)
        if text.startswith("serving: http"):
            stop.set()

    code = await cli.serve(options, ApiKey(KEY), env.deps(), "127.0.0.1", 0, stop=stop, out=out)
    assert code == 0
    serving = next(p for p in printed if p.startswith("serving: "))
    assert serving.startswith("serving: http://127.0.0.1:") and "/g/" in serving
    assert printed[-1].startswith("stopped: 0 calls")
    assert any(p.startswith("prepared: ok: 2 instance(s) admitted") for p in printed)
    assert all(KEY not in p for p in printed)
