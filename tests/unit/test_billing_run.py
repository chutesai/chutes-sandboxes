"""A billed run's credential in the runner TD (``renewal``, the gate's key cell and
its 401/402 answers, ``td_main.billing_renewal``) and the client's "billed to Chutes account <id>".
Synthetic tokens, keys and accounts only; no network."""

from __future__ import annotations

import asyncio
import base64
import logging
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import gate as gm
from chutes_sandboxes_runner import renewal as rn
from chutes_sandboxes_runner import results, td_main
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.gate import GateRefused
from chutes_sandboxes_runner.results import validate_result_v2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from chutes_sandboxes import batch_rules
from chutes_sandboxes.credentials import HOLDER, RedactingFilter
from tests.fakes.runner_td import KEY, PLAIN_MODEL, chat_reply, envelope
from tests.unit.test_qa_gate import Session, _body, _gate, sealed  # noqa: F401 (a fixture)
from tests.unit.test_qa_runner import _process_state  # noqa: F401 (an autouse fixture: run_td)

pytestmark = pytest.mark.anyio

RUN_ID = "run-billed-1"
ACCOUNT = "0b1c2d3e-4f50-4617-8899-aabbccddeeff"  # a Chutes user id's form (synthetic)
SPEC_SHA = "cd" * 32
TOKENS = [KEY, "synthetic-user-token-1-abcdefghij", "synthetic-user-token-2-klmnopqrst"]


def _x25519(seed: int) -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def _seal(
    runner_public: str,
    token: str,
    *,
    epoch: int,
    n: int,
    run_id: str = RUN_ID,
    seed: int = 9,
    spec_sha: str = SPEC_SHA,
) -> dict[str, Any]:
    """Renewal ``n`` of ``epoch`` as the API writes it: ``token`` sealed to the runner's published
    key under a fresh ephemeral key (``seed``'s)."""
    ephemeral = _x25519(seed)
    eph_public = bytes.fromhex(rn.public_hex(ephemeral))
    runner = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(runner_public))
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(spec_sha),
        info=rn.RENEWAL_INFO + b"|" + eph_public + bytes.fromhex(runner_public),
    ).derive(ephemeral.exchange(runner))
    sealed_token = AESGCM(key).encrypt(b"\0" * 12, token.encode(), rn.renewal_aad(run_id, epoch, n))
    return {
        "schema": rn.RENEWAL_SCHEMA,
        "run_id": run_id,
        "epoch": epoch,
        "n": n,
        "ephemeral_x25519": eph_public.hex(),
        "ciphertext": base64.b64encode(sealed_token).decode(),
    }


class Route:
    """The sandbox API's runner-only renewal routes: ``publish`` keeps the TD's key per epoch;
    ``fetch`` answers renewal ``after + 1`` of the last published epoch from ``tokens`` (each sealed
    to that epoch's key), else 204; ``forget`` drops every key (the API restarted: 409 until a new
    publish)."""

    def __init__(self, tokens: dict[int, list[str]] | None = None) -> None:
        self.tokens = {epoch: list(items) for epoch, items in (tokens or {}).items()}
        self.keys: dict[int, str] = {}
        self.asked: list[tuple[int, int]] = []
        self.fail = False
        self.override: dict[tuple[int, int], Any] = {}

    async def publish(self, epoch: int, x25519_hex: str) -> None:
        self.keys[epoch] = x25519_hex

    async def __call__(self, after: int) -> Any:
        if self.fail:
            raise ConnectionError("synthetic")
        if not self.keys:
            raise rn.RenewalKeyUnknown
        epoch = max(self.keys)
        self.asked.append((epoch, after))
        if (epoch, after) in self.override:
            return self.override[(epoch, after)]
        items = self.tokens.get(epoch, [])
        if after >= len(items):
            return None
        return _seal(self.keys[epoch], items[after], epoch=epoch, n=after + 1, seed=10 + after)

    def forget(self) -> None:
        self.keys.clear()


def _renewal(route: Route, taken: list[str], **kw: Any) -> rn.CredentialRenewal:
    return rn.CredentialRenewal(
        fetch=route,
        publish=route.publish,
        run_id=RUN_ID,
        run_spec_sha256=SPEC_SHA,
        on_token=taken.append,
        **kw,
    )


# ------------------------------------------------------------------------------ the channel


async def test_renewals_are_taken_in_order_only_with_the_tds_key(caplog) -> None:
    """The TD publishes its renewal key, then takes renewal held + 1 of its run and epoch, in
    order, each handed on before the next is asked; a replay, a skip, another run's or epoch's
    renewal, a changed byte, another form or a non-bearer token is refused by its named reason and
    the current token stays. No token or key is logged."""
    caplog.set_level(logging.DEBUG)
    route = Route({0: TOKENS[1:]})
    taken: list[str] = []
    chain = _renewal(route, taken)
    assert await chain.renew() == 2
    assert taken == TOKENS[1:] and (chain.epoch, chain.held) == (0, 2)
    assert route.asked == [(0, 0), (0, 1), (0, 2)] and list(route.keys) == [0]
    assert await chain.renew() == 0 and chain.held == 2
    key = route.keys[0]
    third = "synthetic-user-token-3-uvwxyzabcd"
    refused = {
        "replay": _seal(key, TOKENS[2], epoch=0, n=2),
        "skipped": _seal(key, third, epoch=0, n=4),
        "other_run": _seal(key, third, epoch=0, n=3, run_id="run-billed-2"),
        "other_epoch": _seal(key, third, epoch=1, n=3),
        "form": {**_seal(key, third, epoch=0, n=3), "extra": 1},
        "token": _seal(key, "a token with spaces", epoch=0, n=3),
    }
    relabelled = _seal(key, third, epoch=0, n=3)
    raw = bytearray(base64.b64decode(relabelled["ciphertext"]))
    raw[0] ^= 1
    refused["decrypt"] = {**relabelled, "ciphertext": base64.b64encode(bytes(raw)).decode()}
    for reason, document in refused.items():
        route.override[(0, 2)] = document
        caplog.clear()
        assert await chain.renew() == 0, reason
        assert chain.held == 2 and taken == TOKENS[1:], reason
        assert f"credential renewal refused ({reason})" in caplog.text, reason
    route.override.clear()
    route.tokens[0].append(third)
    route.fail = True
    assert await chain.renew() == 0  # the ask failed: retried at the next ask
    route.fail = False
    assert await chain.renew() == 1 and chain.held == 3
    logged = "\n".join(record.getMessage() for record in caplog.records)
    for token in [*TOKENS, third]:
        assert token not in logged
    assert key not in logged and key not in repr(chain)


async def test_an_api_restart_starts_a_new_epoch_and_the_run_goes_on() -> None:
    """The API restarted (409 ``renewal_key_unknown``): the TD makes a new key pair, publishes it
    with epoch + 1, and takes that epoch's renewals from 1; the current token stays meanwhile."""
    route = Route({0: [TOKENS[1]], 1: [TOKENS[2]]})
    taken: list[str] = []
    chain = _renewal(route, taken)
    assert await chain.renew() == 1 and (chain.epoch, chain.held) == (0, 1)
    first_key = route.keys[0]
    route.forget()
    assert await chain.renew() == 1
    assert (chain.epoch, chain.held) == (1, 1) and taken == TOKENS[1:]
    assert list(route.keys) == [1] and route.keys[1] != first_key


async def test_the_channel_publishes_and_asks_at_once_then_every_poll_interval() -> None:
    route = Route({0: [TOKENS[1]]})
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)
        if len(waits) > 2:
            raise asyncio.CancelledError

    taken: list[str] = []
    chain = _renewal(route, taken, sleep=sleep)
    with pytest.raises(asyncio.CancelledError):
        await chain.run()
    assert waits == [rn.RENEWAL_POLL_SECONDS] * 3 and taken == [TOKENS[1]]
    assert route.asked == [(0, 0), (0, 1), (0, 1), (0, 1)]


VECTORS = Path(__file__).resolve().parents[1] / "fixtures/billing/renewal-vectors.json"
# chutes-api's renewal vectors (its tests/vectors/sandbox_billing/), byte-equal.
VECTORS_SHA256 = "3f6b893ed04b717ab2a6e4ebddf572dc474292fb7c3bd5fcc76bd353d50fd882"


def test_the_channel_is_the_apis_vectors_byte_for_byte() -> None:
    """chutes-api's vectors (``chutes.sandbox-credential-renewal-vectors.v2``, shared byte-equal):
    every runner key's public half, every renewal opened with its epoch's key to its token, each
    refused case refused by its reason, and the whole channel (epoch 0's two renewals, the API's
    restart, epoch 1's renewal) through ``CredentialRenewal`` with the vectors' keys."""
    import hashlib
    import json

    raw = VECTORS.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == VECTORS_SHA256
    doc = json.loads(raw)
    assert doc["schema"] == "chutes.sandbox-credential-renewal-vectors.v2"
    assert doc["hkdf"] == {"hash": "sha256", "length": 32, "info": rn.RENEWAL_INFO.decode()}
    interface = doc["interface"]
    assert interface["renewal_keys"] == list(rn.RENEWAL_KEYS)
    assert interface["renewal_schema"] == rn.RENEWAL_SCHEMA
    assert interface["refusal_reasons"] == list(rn.REFUSAL_REASONS)
    assert interface["api_error_codes"][rn.KEY_UNKNOWN] == 409
    assert interface["latch_code"] == "model_provider_error" and interface["manifest_stopped"] == []
    for name in (gm.CREDENTIAL_EXPIRED, gm.BILLING_REFUSED):
        assert interface["latch_messages"][name].startswith(f"the model gate latched: {name}")
    run_id, spec_sha = doc["run_id"], doc["run_spec_sha256"]
    keys = {}
    for item in doc["runner_keys"]:
        private = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(item["private_x25519"]))
        assert rn.public_hex(private) == item["public_x25519"]
        keys[item["epoch"]] = private
    for item in doc["renewals"]:
        got = rn.open_renewal(
            keys[item["epoch"]],
            item["renewal"],
            run_id=run_id,
            run_spec_sha256=spec_sha,
            epoch=item["epoch"],
            held=item["n"] - 1,
        )
        assert got == (item["n"], item["token"])
    for case in doc["refused"]:
        with pytest.raises(rn.RenewalRefused) as info:
            rn.open_renewal(
                keys[case["open_with_runner_epoch_key"]],
                case["renewal"],
                run_id=case["run_id"],
                run_spec_sha256=case["run_spec_sha256"],
                epoch=case["epoch"],
                held=case["held"],
            )
        assert info.value.reason == case["reason"], case["case"]
    by_epoch: dict[int, list[Any]] = {}
    for item in doc["renewals"]:
        by_epoch.setdefault(item["epoch"], []).append(item["renewal"])
    published: list[tuple[int, str]] = []
    state = {"epoch": None}

    async def publish(epoch: int, x25519_hex: str) -> None:
        published.append((epoch, x25519_hex))
        state["epoch"] = epoch

    async def fetch(after: int) -> Any:
        epoch = state["epoch"]
        renewals = by_epoch.get(epoch, [])
        if epoch == 0 and after >= len(renewals):
            state["epoch"] = None  # the API restarted after epoch 0's renewals
            raise rn.RenewalKeyUnknown
        return renewals[after] if after < len(renewals) else None

    factory = iter(keys[epoch] for epoch in sorted(keys))
    taken: list[str] = []
    chain = rn.CredentialRenewal(
        fetch=fetch,
        publish=publish,
        run_id=run_id,
        run_spec_sha256=spec_sha,
        on_token=taken.append,
        key_factory=lambda: next(factory),
    )
    assert asyncio.run(chain.renew()) == len(doc["renewals"])
    assert taken == [item["token"] for item in doc["renewals"]]
    assert published == [(item["epoch"], item["public_x25519"]) for item in doc["runner_keys"]]


def test_the_route_document_and_the_derivation() -> None:
    assert rn.route_document(b'{"n": 1}') == {"n": 1}
    with pytest.raises(rn.RenewalRefused):
        rn.route_document(b"not json")
    private, ephemeral = _x25519(1), bytes.fromhex(rn.public_hex(_x25519(2)))
    with pytest.raises(ValueError):
        rn.renewal_key(private, ephemeral, "not a digest")
    assert rn.renewal_key(private, ephemeral, SPEC_SHA) != rn.renewal_key(
        private, ephemeral, "ef" * 32
    )
    assert rn.renewal_aad(RUN_ID, 0, 1) != rn.renewal_aad(RUN_ID, 1, 1)
    assert rn.renewal_aad(RUN_ID, 0, 1) != rn.renewal_aad(RUN_ID, 0, 2)
    assert rn.is_bearer(KEY) and not rn.is_bearer("") and not rn.is_bearer(None)


# ------------------------------------------------------------------------------ the gate


def _keyed(statuses: dict[str, int], sent: list[httpx.Request]) -> httpx.MockTransport:
    """Chutes answering by the request's key: ``statuses[token]``, else 200."""

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        token = request.headers["authorization"].removeprefix("Bearer ")
        status = statuses.get(token, 200)
        if status != 200:
            return httpx.Response(status, json={"detail": "synthetic"})
        return httpx.Response(200, json=chat_reply("ok"))

    return httpx.MockTransport(handler)


class FakeRenewal:
    """A billed run's renewal as the gate sees it (``renew``): each ask takes the next entry of
    ``schedule``, a token it swaps into the gate (as ``td_main.billing_renewal``'s does) or None
    (the route had none). The channel itself is ``renewal``'s, tested above."""

    def __init__(self, gate: Any, schedule: list[str | None]) -> None:
        self.gate = gate
        self.schedule = list(schedule)
        self.asked = 0
        self.taken: list[str] = []

    async def renew(self) -> int:
        self.asked += 1
        token = self.schedule.pop(0) if self.schedule else None
        if token is None:
            return 0
        self.taken.append(token)
        self.gate.set_key(token)
        return 1

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass


def _billed(gate: gm.ModelGate, schedule: list[str | None]) -> FakeRenewal:
    gate.renewal = FakeRenewal(gate, schedule)
    return gate.renewal


def _message(state: gm.GateState) -> str:
    claim = results.compute_claim(
        results.ClaimInputs(
            harness="harbor",
            agent_created=True,
            gate_latched=True,
            gate_detail=state.latch_detail,
            gate_note=state.latch_note,
            gate_cause=state.named_cause,
        )
    )
    return claim.detail[0]["message"]


async def test_a_401_sends_the_call_again_with_the_renewed_key() -> None:
    """A billed run's chat attempt answered 401 asks the route: the renewed key is in every gate of
    the run from the next attempt on (a trial gate's swap reaches the run's and the judge's), the
    call is sent again at once and completes, and the scan refuses every generation."""
    sent: list[httpx.Request] = []
    gate, recorder = _gate(_keyed({KEY: 401}, sent), e2ee=False)
    judge = gate.judge_gate(model=PLAIN_MODEL, max_output_tokens=1024)
    taken = _billed(gate, [TOKENS[1]]).taken
    trial = gate.for_trial()
    trial.start_trial("t-1")
    reply = await trial.complete(_body("a question"))
    assert reply["choices"][0]["message"]["content"] == "ok"
    assert [r.headers["authorization"] for r in sent] == [f"Bearer {KEY}", f"Bearer {TOKENS[1]}"]
    assert taken == [TOKENS[1]] and gate._key == judge._key == trial._key == TOKENS[1]
    assert gate._secret_in(TOKENS[1].encode()) and gate._secret_in(KEY.encode())
    assert not trial.state.latched
    outcomes = [
        data for kind, stage, data in recorder.records if (kind, stage) == ("model_call", "outcome")
    ]
    assert [o["http_status"] for o in outcomes] == [401, 200]


async def test_a_renewal_of_the_key_the_run_holds_is_no_swap() -> None:
    """The token the run already holds (an API restart's first push of the same
    token) makes no new generation, so a 401 is not sent again with it and the trial latches
    ``credential_expired``; a different token is still a swap."""
    sent: list[httpx.Request] = []
    gate, _ = _gate(_keyed({KEY: 401}, sent), e2ee=False)
    renewal = _billed(gate, [KEY])
    gate.set_key(KEY)
    assert gate.key_generation == 0
    trial = gate.for_trial()
    trial.start_trial("t-1")
    with pytest.raises(GateRefused):
        await trial.complete(_body("a question"))
    assert len(sent) == 1 and renewal.asked == 1 and renewal.taken == [KEY]
    assert gate.key_generation == 0 and trial.state.latch_note == gm.CREDENTIAL_EXPIRED
    gate.set_key(TOKENS[1])
    assert gate.key_generation == 1 and gate._key == TOKENS[1]


async def test_a_401_without_a_renewal_latches_credential_expired() -> None:
    """No newer key from the route: the trial latches with the note ``credential_expired``, its
    result's message names it, and no batch re-run rule takes it."""
    sent: list[httpx.Request] = []
    gate, _ = _gate(_keyed({KEY: 401}, sent), e2ee=False)
    renewal = _billed(gate, [])
    trial = gate.for_trial()
    trial.start_trial("t-1")
    with pytest.raises(GateRefused):
        await trial.complete(_body("a question"))
    assert len(sent) == 1 and renewal.asked == 1
    assert trial.state.latch_note == gm.CREDENTIAL_EXPIRED
    message = _message(trial.state)
    assert message == "the model gate latched: credential_expired; upstream 401 after 1"
    for pattern in _rerun_patterns():
        assert not pattern.fullmatch(message)


async def test_a_402_latches_billing_refused_and_is_never_sent_again() -> None:
    sent: list[httpx.Request] = []
    gate, _ = _gate(_keyed({KEY: 402}, sent), e2ee=False)
    renewal = _billed(gate, [TOKENS[1]])
    trial = gate.for_trial()
    trial.start_trial("t-1")
    with pytest.raises(GateRefused):
        await trial.complete(_body("a question"))
    assert len(sent) == 1 and renewal.asked == 0  # a 402 asks for no renewal
    assert trial.state.latch_note == gm.BILLING_REFUSED
    message = _message(trial.state)
    assert message == "the model gate latched: billing_refused; upstream 402 after 1"
    for pattern in _rerun_patterns():
        assert not pattern.fullmatch(message)


async def test_without_billing_a_401_latches_as_before() -> None:
    """The program key (no ``billing``): no renewal, no named note."""
    sent: list[httpx.Request] = []
    gate, _ = _gate(_keyed({KEY: 401}, sent), e2ee=False)
    trial = gate.for_trial()
    trial.start_trial("t-1")
    with pytest.raises(GateRefused):
        await trial.complete(_body("a question"))
    assert len(sent) == 1 and trial.state.latch_note is None
    assert trial.state.latch_cause == "upstream 401"


@pytest.mark.usefixtures("sealed")
async def test_the_encrypted_path_renews_on_a_401_and_names_a_402() -> None:
    """On the encrypted path a 401 takes the renewed key with a fresh choice (a new nonce) and a
    402 latches ``billing_refused``; an instance listing answered 401 names
    ``credential_expired``."""
    sent: list[httpx.Request] = []
    gate, _ = _gate(_keyed({KEY: 401, TOKENS[1]: 402}, sent), e2ee=True)
    _billed(gate, [TOKENS[1]])
    trial = gate.for_trial()
    trial.start_trial("t-1")
    with pytest.raises(GateRefused):
        await trial.complete(_body("a question"))
    assert [r.headers["authorization"] for r in sent] == [f"Bearer {KEY}", f"Bearer {TOKENS[1]}"]
    assert gate.e2ee.chosen == 2
    assert trial.state.latch_note == gm.BILLING_REFUSED
    assert _message(trial.state) == "the model gate latched: billing_refused; upstream 402 after 2"

    class Listing401(Session):
        async def choose(self, state: Any, deadline: float, avoid: Any, **kw: Any) -> Any:
            raise gm.AttestationUnavailable(
                "the instance listing could not be refreshed: upstream 401"
            )

    gate2, _ = _gate(_keyed({}, []), e2ee=False)
    gate2.e2ee = Listing401()
    _billed(gate2, [])
    trial2 = gate2.for_trial()
    trial2.start_trial("t-2")
    with pytest.raises(GateRefused):
        await trial2.complete(_body("a question"))
    assert trial2.state.latch_note == gm.CREDENTIAL_EXPIRED
    assert _message(trial2.state) == (
        "the model gate latched: credential_expired; "
        "the instance listing could not be refreshed: upstream 401"
    )


def _rerun_patterns() -> list[Any]:
    return [
        value
        for name, value in vars(batch_rules).items()
        if name.startswith("RERUN_") and hasattr(value, "fullmatch")
    ]


# ------------------------------------------------------------------------------ td_main


async def test_billing_renewal_swaps_the_key_and_registers_each_generation() -> None:
    """``td_main.billing_renewal``: each renewed token joins the log redaction, the env guard, the
    gate's scan and the sandbox calls' scan before the gate sends it."""
    gate, _ = _gate(_keyed({}, []), e2ee=False)
    redactor = RedactingFilter([KEY])
    run = types.SimpleNamespace(
        config={"redactor": redactor},
        gate=gate,
        bindings=types.SimpleNamespace(secrets=(KEY.encode(),)),
    )
    route = Route({0: [TOKENS[1]]})
    api = types.SimpleNamespace(credential=route, publish_renewal_key=route.publish, run_id=RUN_ID)
    env = types.SimpleNamespace(clock=types.SimpleNamespace(sleep=asyncio.sleep))
    handover = {"provider_key": KEY, "run_spec_sha256": SPEC_SHA}
    chain = td_main.billing_renewal(env, run, handover, api, gate)
    assert await chain.renew() == 1
    assert gate._key == TOKENS[1]
    assert TOKENS[1] in redactor.canaries and TOKENS[1] in HOLDER.registered_secrets()
    assert TOKENS[1].encode() in run.bindings.secrets and gate._secret_in(TOKENS[1].encode())
    assert TOKENS[1] not in redactor.clean(f"the token {TOKENS[1]} in a line")


async def test_a_billed_qa_run_renews_its_credential_through_run_td(tmp_path, monkeypatch) -> None:
    """A billed QA run end to end through ``run_td`` against the fake sandbox API and Chutes: the
    spec's ``billing`` makes the TD's renewal key and publishes it on the API's route; Chutes
    answers 401 to the first token, the runner asks the API's credential route, opens the renewal
    sealed to its key and sends every later call with the renewed token; the run completes, and no
    token is in a record or a posted body."""
    import json

    from tests.unit.test_qa_runner import QAApi, _gpqa_files, _posted, _qa_spec, _qa_td

    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=2, items=["g0"])
    spec["billing"] = {"provider": "chutes", "account": ACCOUNT}
    assert ss.billing_ok(spec["billing"], spec) and ss.run_spec_v5_refusal(spec) is None
    renewed = TOKENS[1]

    def chat(request: httpx.Request) -> httpx.Response:
        if request.headers["authorization"] != f"Bearer {renewed}":
            refused["by_chutes"] = True
            return httpx.Response(401, json={"detail": "synthetic"})
        return httpx.Response(200, json=chat_reply("Answer: A"))

    spec_sha = ss.canonical_sha256(spec)
    asked: list[str] = []
    published: dict[int, str] = {}
    refused = {"by_chutes": False}
    handle = QAApi.handle
    base = f"/internal/v1/runs/{spec['run_id']}"

    async def credential_route(self: Any, request: httpx.Request) -> httpx.Response:
        if request.method == "PUT" and request.url.path == f"{base}/renewal-key":
            body = json.loads(request.content)
            published[body["epoch"]] = body["x25519"]
            return httpx.Response(204)
        if request.url.path == f"{base}/credential":
            asked.append(request.url.params["after"])
            if not published:
                return envelope(409, rn.KEY_UNKNOWN)
            epoch = max(published)
            if refused["by_chutes"] and request.url.params["after"] == "0":
                document = _seal(
                    published[epoch],
                    renewed,
                    epoch=epoch,
                    n=1,
                    run_id=spec["run_id"],
                    spec_sha=spec_sha,
                )
                return httpx.Response(200, json=document)
            return httpx.Response(204)
        return await handle(self, request)

    monkeypatch.setattr(QAApi, "handle", credential_route)
    env, sink, sandbox_api, seen = _qa_td(tmp_path, spec, files, chat)
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.exit_code == 0 and result.finish_status == "completed"
    posts = _posted(sandbox_api, "result")
    assert len(posts) == 1
    validate_result_v2(posts[0])
    assert posts[0]["class"] == "completed"
    chats = [r for r in seen if r.method == "POST"]
    keys = [r.headers["authorization"].removeprefix("Bearer ") for r in chats]
    assert keys[0] == KEY and keys[-2:] == [renewed, renewed] and asked[0] == "0"
    assert list(published) == [0]  # the TD's renewal key, published at prepare
    written = json.dumps(sink.records) + "".join(
        r.content.decode("latin-1") for r in sandbox_api.seen
    )
    assert renewed not in written and KEY not in written


# ------------------------------------------------------------------------------ the client


SALT = bytes(range(32))  # synthetic
EXPORT_RUN = "run-gt-02"  # the run id of tests/unit/test_qa_runner.py's synthetic QA export
COMMITMENT_VECTORS = (
    Path(__file__).resolve().parents[1] / "fixtures/billing/commitment-vectors.json"
)
# chutes-api's commitment vectors (its tests/vectors/sandbox_billing/), byte-equal.
COMMITMENT_VECTORS_SHA256 = "c52766b2f5de7feeac83f8aa9c32578f373ff3e0a6802ad56cbb6852894bb150"


def _disclosure(salt: str, account_id: str, run_id: str = EXPORT_RUN) -> dict[str, Any]:
    from chutes_sandboxes import evidence

    return {
        "schema": evidence.DISCLOSURE_SCHEMA,
        "run_id": run_id,
        "salt": salt,
        "account_id": account_id,
    }


def test_the_commitment_is_the_apis_vectors_byte_for_byte() -> None:
    """chutes-api's commitment vectors (``chutes.sandbox-billing-commitment-vectors.v1``, shared
    byte-equal): each valid case recomputes to its ``c1:`` account and its disclosure holds; each
    refused case is refused (``form``: the account or the salt is not the form; ``mismatch``: the
    disclosure does not recompute)."""
    import hashlib
    import json

    from chutes_sandboxes import evidence

    raw = COMMITMENT_VECTORS.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == COMMITMENT_VECTORS_SHA256
    doc = json.loads(raw)
    assert doc["schema"] == "chutes.sandbox-billing-commitment-vectors.v1"
    assert doc["commitment"]["pattern"] == "^" + evidence.BILLING_COMMITMENT.pattern + "$"
    form = doc["disclosure"]
    assert form["route"] == "GET " + evidence.DISCLOSURE_ROUTE
    assert "<export file>" + evidence.DISCLOSURE_SIDECAR in form["form"]
    assert form["schema"] == evidence.DISCLOSURE_SCHEMA
    assert form["keys"] == list(evidence.DISCLOSURE_KEYS)
    example = form["example"]
    for case in doc["valid"]:
        account = evidence.billing_commitment(bytes.fromhex(case["salt"]), case["account_id"])
        assert account == case["account"] and evidence.BILLING_COMMITMENT.fullmatch(account)
        disclosure = {**example, "salt": case["salt"], "account_id": case["account_id"]}
        assert evidence.disclosure_problem(disclosure, account, example["run_id"]) is None
    for case in doc["refused"]:
        disclosure = {**example, "salt": case["salt"], "account_id": case["account_id"]}
        if evidence.BILLING_COMMITMENT.fullmatch(case["account"]) is None:
            assert case["reason"] == "form", case["case"]
            continue
        problem = evidence.disclosure_problem(disclosure, case["account"], example["run_id"])
        expected = (
            "the owner's disclosure does not match the signed commitment"
            if case["reason"] == "mismatch"
            else f"the owner's disclosure is not {evidence.DISCLOSURE_SCHEMA}"
        )
        assert problem == expected, case["case"]


def _report(run: Any) -> Any:
    from chutes_sandboxes import verify

    trust = types.SimpleNamespace(
        environment="dev",
        custom_keys=False,
        provenance_keys=(),
        catalog_keys=(),
        release_keys={},
    )
    report = verify.VerifyReport(
        kind="run",
        id=run.run_id,
        trust=trust,
        bundle_environment="dev",
        bundle_schema="chutes.sandbox-evidence-bundle.v1",
        checks=[("run", verify.passed("R0", "synthetic")), ("run", verify._r10(run))],
        run=run,
    )
    return report


async def _billed_export(
    tmp_path: Path, account: str, disclosure: Any = None, *, member: bool = False
) -> Any:
    """A billed synthetic export, read with ``disclosure`` as its owner's sidecar bytes (or, with
    ``member``, written into the export as a ``billing/disclosure.json`` member, refused)."""
    import json

    from chutes_sandboxes import evidence
    from tests.unit.test_qa_runner import _qa_export

    tmp_path.mkdir(parents=True, exist_ok=True)
    raw = None if disclosure is None else json.dumps(disclosure).encode()
    members = {evidence.DISCLOSURE_MEMBER: raw} if member and raw is not None else {}
    data, _ = await _qa_export(
        tmp_path, billing={"provider": "chutes", "account": account}, members=members
    )
    run = evidence.verify_export(evidence.read_export(data))
    if not member:
        run.disclosure = raw
    return run


async def test_verify_recomputes_the_billed_accounts_commitment_from_the_owners_disclosure(
    tmp_path,
) -> None:
    """Client 0.6.1: the signed ``billing.account`` is ``c1:`` + sha256(salt || user id). The
    owner's export (its disclosure) verifies "billed to Chutes account <id>" (R10 pass, the verified
    line, the details' run line, ``--json``); the public share export (no disclosure) verifies
    "billed account: committed, not disclosed" and names neither the id nor the salt."""
    import json

    from chutes_sandboxes import evidence, verify

    commitment = evidence.billing_commitment(SALT, ACCOUNT)
    assert commitment.startswith("c1:") and len(commitment) == 67
    disclosure = _disclosure(SALT.hex(), ACCOUNT)
    owner = await _billed_export(tmp_path / "owner", commitment, disclosure)
    assert owner.billing_state() == ("disclosed", ACCOUNT) and owner.billed_account == ACCOUNT
    report = _report(owner)
    assert report.verified, report.problems()
    assert [c.result for _s, c in report.checks if c.id == "R10"] == ["pass"]
    assert f"billed to Chutes account {ACCOUNT};" in report.line()
    assert f"billed to Chutes account {ACCOUNT}" in verify._run_details(owner)[0]
    assert report.to_json()["billing"] == {
        "provider": "chutes",
        "commitment": commitment,
        "state": "disclosed",
        "account": ACCOUNT,
    }
    assert SALT.hex() not in report.line() + json.dumps(report.to_json())
    shared = await _billed_export(tmp_path / "share", commitment)
    assert shared.billing_state() == ("committed", None) and shared.billed_account is None
    report = _report(shared)
    assert report.verified and f"{verify.BILLED_COMMITTED};" in report.line()
    assert verify.BILLED_COMMITTED in verify._run_details(shared)[0]
    assert report.to_json()["billing"] == {
        "provider": "chutes",
        "commitment": commitment,
        "state": "committed",
        "account": None,
    }
    for text in (report.line(), json.dumps(report.to_json()), *verify._run_details(shared)):
        assert ACCOUNT not in text and SALT.hex() not in text and KEY not in text
    (tmp_path / "plain").mkdir()
    from tests.unit.test_qa_runner import _qa_export

    plain, _ = await _qa_export(tmp_path / "plain")
    unbilled = evidence.verify_export(evidence.read_export(plain))
    assert unbilled.billing_state() == ("none", None)
    assert "billed" not in verify._run_details(unbilled)[0]


async def test_a_disclosure_that_does_not_recompute_or_another_account_form_fails_r10(tmp_path):
    """R10 fails, named, for a disclosure that does not recompute to the signed commitment (another
    salt, another id), a malformed disclosure, and a ``billing.account`` that is not a ``c1:``
    commitment (a raw id, upper-case hex, no prefix, 63 or 65 hex); the refused value is never
    echoed."""
    import json

    from chutes_sandboxes import evidence, verify

    commitment = evidence.billing_commitment(SALT, ACCOUNT)
    other_id = "0b1c2d3e-4f50-4617-8899-aabbccddeef0"
    good = _disclosure(SALT.hex(), ACCOUNT)
    disclosures = {
        "the owner's disclosure does not match the signed commitment": [
            _disclosure(bytes(32).hex(), ACCOUNT),
            _disclosure(SALT.hex(), other_id),
        ],
        "the owner's disclosure is not chutes.sandbox-billing-disclosure.v1": [
            {k: v for k, v in good.items() if k != "account_id"},
            _disclosure(SALT.hex().upper(), ACCOUNT),
            {**good, "extra": 1},
            {**good, "schema": "other"},
            "not json",
        ],
        "the owner's disclosure names another run": [_disclosure(SALT.hex(), ACCOUNT, "run-x")],
        "the disclosed account id is not a Chutes user id": [
            _disclosure(SALT.hex(), ACCOUNT.upper())
        ],
    }
    n = 0
    for reason, cases in disclosures.items():
        for disclosure in cases:
            n += 1
            run = await _billed_export(tmp_path / f"d{n}", commitment, disclosure)
            assert run.billing_state() == ("refused", reason), disclosure
            report = _report(run)
            assert not report.verified
            assert any(f"billed account: {reason}" in p for p in report.problems())
            assert run.billed_account is None
    digest = commitment[3:]
    refused_forms = [
        ACCOUNT,
        "c1:" + digest.upper(),
        digest,
        "c1:" + digest[:63],
        "c1:" + digest + "0",
        "c2:" + digest,
    ]
    for account in refused_forms:
        n += 1
        run = await _billed_export(tmp_path / f"f{n}", account, good)
        assert run.billing_state() == ("refused", "billing.account is not a c1: commitment")
        report = _report(run)
        assert not report.verified
        shown = verify._run_details(run)[0] + json.dumps(report.to_json()["billing"])
        assert account not in shown


# ------------------------------------------------------------ the QA form and the fail-fast rule


async def test_a_billed_qa_trials_latch_message_is_the_apis_form(tmp_path) -> None:
    """A billed QA trial whose 401 brings no renewal, and one answered
    402, end with the message the API's ``latch_cause`` reads (the vectors' form)."""
    from chutes_sandboxes_runner import qa_trials

    from tests.fakes.runner_td import RUNNER_SID
    from tests.unit.test_qa_runner import _chain, _ctx, _gpqa_files, _load, _open_trial, _qa_spec
    from tests.unit.test_qa_runner import _gate as qa_gate

    files = _gpqa_files()
    pack = _load(tmp_path, files)
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"])
    for status, note in ((401, gm.CREDENTIAL_EXPIRED), (402, gm.BILLING_REFUSED)):
        sink, recorder = await _chain()
        transport = httpx.MockTransport(lambda r, s=status: httpx.Response(s, json={"d": 1}))
        gate = qa_gate(recorder, transport)
        _billed(gate, [])
        engine = qa_trials.QAEngine(
            spec=spec, pack=pack, recorder=recorder, runner_sandbox_id=RUNNER_SID, run_gate=gate
        )
        await _open_trial(recorder, "t-1", "g0", "gpqa")
        result = await engine.run_trial(_ctx(gate.for_trial(), "t-1", "g0", "gpqa"))
        messages = [d["message"] for d in result["detail"] if d["code"] == "model_provider_error"]
        assert messages == [f"the model gate latched: {note}; upstream {status} after 1"], note


def _billed_qa_td(tmp_path, monkeypatch, chat, schedule, *, items=("g0", "g1")) -> tuple:
    """A billed QA run through ``run_td`` (one trial at a time: ``parallel_calls`` 1), its renewal
    a ``FakeRenewal`` on the run's gate (the channel is tested on its own)."""
    from tests.unit.test_qa_runner import _gpqa_files, _qa_spec, _qa_td

    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=list(items), parallel_calls=1)
    spec["billing"] = {"provider": "chutes", "account": ACCOUNT}
    made: list[FakeRenewal] = []

    def billing_renewal(env: Any, run: Any, handover: Any, api: Any, gate: Any) -> FakeRenewal:
        made.append(FakeRenewal(gate, schedule))
        return made[-1]

    monkeypatch.setattr(td_main, "billing_renewal", billing_renewal)
    env, sink, sandbox_api, seen = _qa_td(tmp_path, spec, files, chat)
    return spec, env, sink, sandbox_api, seen, made


def _messages(sandbox_api: Any) -> dict[str, list[str]]:
    from tests.unit.test_qa_runner import _posted

    return {
        post["task_id"]: [d["message"] for d in post["detail"]]
        for post in _posted(sandbox_api, "result")
    }


async def test_after_billing_refused_the_runs_later_trials_fail_fast(tmp_path, monkeypatch):
    """The fail-fast rule: the first trial's 402 latches ``billing_refused``;
    the next trial is opened, then closed ``failed`` at once with the API's form and "an earlier
    call of the run was refused", with no model call; the run itself finishes."""
    sent: list[httpx.Request] = []

    def chat(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(402, json={"detail": "synthetic"})

    spec, env, sink, sandbox_api, seen, made = _billed_qa_td(tmp_path, monkeypatch, chat, [])
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.exit_code == 0 and result.finish_status == "completed"
    assert result.manifest["stopped"] is None
    assert _messages(sandbox_api) == {
        "g0": ["the model gate latched: billing_refused; upstream 402 after 1"],
        "g1": ["the model gate latched: billing_refused; an earlier call of the run was refused"],
    }
    assert len(sent) == 1 and made[0].asked == 0
    opened = [r["data"]["task_id"] for r in sink.records if r["op"] == "trial_open"]
    assert opened == ["g0", "g1"]
    fast = next(
        r["data"]["trial_id"]
        for r in sink.records
        if r["op"] == "trial_open" and r["data"]["task_id"] == "g1"
    )
    calls = [r["data"] for r in sink.records if r["op"] == "model_call"]
    assert not [data for data in calls if data.get("trial_id") == fast]


async def test_after_credential_expired_a_renewed_key_lets_the_next_trial_run(
    tmp_path, monkeypatch
):
    """``credential_expired`` asks the run's renewal once before failing a new trial fast: here the
    first trial's ask brings nothing (latched), the second trial's ask brings a renewed key (a
    re-sign-in's), so that trial runs and completes with it."""
    renewed = TOKENS[1]
    sent: list[str] = []

    def chat(request: httpx.Request) -> httpx.Response:
        token = request.headers["authorization"].removeprefix("Bearer ")
        sent.append(token)
        if token != renewed:
            return httpx.Response(401, json={"detail": "synthetic"})
        return httpx.Response(200, json=chat_reply("Answer: A"))

    spec, env, sink, sandbox_api, seen, made = _billed_qa_td(
        tmp_path, monkeypatch, chat, [None, renewed]
    )
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.exit_code == 0 and result.finish_status == "completed"
    messages = _messages(sandbox_api)
    assert messages["g0"] == ["the model gate latched: credential_expired; upstream 401 after 1"]
    assert messages["g1"] == []
    assert sent == [KEY, renewed] and made[0].asked == 2


async def test_after_credential_expired_without_a_renewal_the_next_trial_fails_fast(
    tmp_path, monkeypatch
):
    sent: list[str] = []

    def chat(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers["authorization"])
        return httpx.Response(401, json={"detail": "synthetic"})

    spec, env, sink, sandbox_api, seen, made = _billed_qa_td(tmp_path, monkeypatch, chat, [])
    result = await asyncio.wait_for(td_main.run_td(env), 60)
    assert result.exit_code == 0
    assert _messages(sandbox_api)["g1"] == [
        "the model gate latched: credential_expired; an earlier call of the run was refused"
    ]
    assert len(sent) == 1 and made[0].asked == 2  # the latch's ask, then the next trial's


async def test_a_billed_run_without_a_bearer_first_token_stops_before_any_call(tmp_path):
    """A billed spec whose handover carries no bearer first token stops ``spec_mismatch``
    before any trial or model call."""
    from tests.unit.test_qa_runner import _gpqa_files, _qa_spec, _qa_td

    files = _gpqa_files()
    spec = _qa_spec(files, method="mcq_letter", samples=1, items=["g0"])
    spec["billing"] = {"provider": "chutes", "account": ACCOUNT}
    for token in ("", "a token with spaces"):
        (tmp_path / f"t{len(token)}").mkdir()
        env, sink, sandbox_api, seen = _qa_td(tmp_path / f"t{len(token)}", spec, files, None)
        env.sink.handover_doc = {**env.sink.handover_doc, "provider_key": token}
        result = await asyncio.wait_for(td_main.run_td(env), 60)
        assert result.manifest["stopped"] == "spec_mismatch"
        assert not [r for r in sink.records if r["op"] == "trial_open"]
        assert not [r for r in seen if r.method == "POST"]


async def test_a_disclosure_inside_an_export_is_refused(tmp_path) -> None:
    """Every export is the stored export; a ``billing/disclosure.json``
    member inside one is never read: R10 fails, named, even when it would recompute."""
    from chutes_sandboxes import evidence

    commitment = evidence.billing_commitment(SALT, ACCOUNT)
    run = await _billed_export(tmp_path, commitment, _disclosure(SALT.hex(), ACCOUNT), member=True)
    state, why = run.billing_state()
    assert state == "refused" and "billing/disclosure.json member" in why
    assert not _report(run).verified
