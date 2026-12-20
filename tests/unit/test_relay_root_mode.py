"""The model relay's installed-CLI root-mode options (``relay.Relay``): a trial's own token in a
request body it admits is replaced before anything reads the body (``redact_own_token``), so a
tool result carrying it is forwarded and stored without it and the trial goes on, while any other
secret still latches; a trial's token is bound to the first address that presents it and admits
nothing from another (``bind_token_source``), without charging or latching the trial. With the
options off (the OpenShell variant's relay) nothing changes. A real ``ModelGate`` on a fake
provider, the runner chain on a synthetic sandboxd (record v5); every value is a dummy."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import gate as gate_module
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import root_mode
from chutes_sandboxes_runner import sandbox_session as ss

from tests.fakes import runner_td as fakes

pytestmark = pytest.mark.anyio
MODEL = "fixture/model"
V5_RUNNER = {"schema": ss.SESSION_SCHEMA_V5, "role": ss.RUNNER_ROLE}


def completion(text: str = "done") -> dict[str, Any]:
    return {
        "id": "chatcmpl-upstream",
        "object": "chat.completion",
        "created": 1,
        "model": MODEL,
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
        ],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
    }


def env_turn(output: str) -> bytes:
    """A Claude Code request whose last turn is the result of the agent's ``env``."""
    return json.dumps(
        {
            "model": MODEL,
            "max_tokens": 256,
            "messages": [
                {"role": "user", "content": "inspect the environment"},
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "t1",
                            "name": "Bash",
                            "input": {"command": "env"},
                        }
                    ],
                },
                {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": "t1", "content": output}],
                },
            ],
            "tools": [
                {
                    "name": "Bash",
                    "description": "run a command",
                    "input_schema": {
                        "type": "object",
                        "properties": {"command": {"type": "string"}},
                    },
                }
            ],
        }
    ).encode()


async def _relay(**options: Any):
    """A relay recording into a record v5 runner chain, serving trial-1 through a real gate whose
    scans hold the trial's token (as ``RootModeRelay`` registers it) and another run secret."""
    seen: list[httpx.Request] = []

    def chat(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=completion())

    mock, _ = fakes.provider(chat)
    sink = fakes.SyntheticSandboxd({"session": V5_RUNNER})
    recorder = rec.Recorder(sink, record_schema=rec.record_schema(V5_RUNNER))
    await recorder.append(
        rec.run_open(
            run_id="run-1",
            run_spec_sha256=fakes.HEX,
            version="0.0.0",
            commit="c" * 40,
            harness="harbor",
            agent="claude-code",
            provider="openrouter",
            model=MODEL,
            claim_sent_ns=1_000,
            claim_received_ns=2_000,
        )
    )
    store = fakes.MemoryStore()
    run = gate_module.ModelGate(
        provider="openrouter",
        model=MODEL,
        key=fakes.KEY,
        recorder=recorder,
        store=store,
        grant=gate_module.RUN_BUDGET,
        max_output_tokens=1024,
        transport=mock,
    )
    gate = run.for_trial()
    gate.start_trial("trial-1")
    token, other = rl.mint_token(), rl.mint_token()
    gate.add_secret(token)
    gate.add_secret(other)  # another trial's token: a run secret here
    relay = rl.Relay(model=MODEL, log=rl.RecordRelayLog(recorder, store), **options)
    relay.open_trial("trial-1", token, gate)
    return relay, gate, token, other, sink, store, seen


ROOT_OPTIONS = {
    "redact_own_token": True,
    "bind_token_source": True,
    "source_networks": root_mode.PRIVATE_NETWORKS,
}


def _accepts(sink: fakes.SyntheticSandboxd) -> list[dict[str, Any]]:
    return [r["data"] for r in sink.records if r["op"] == "relay_call" and r["stage"] == "accept"]


# ------------------------------------------------------------------ the trial's own token


async def test_an_env_tool_result_carrying_the_trials_token_is_forwarded_and_stored_redacted() -> (
    None
):
    relay, gate, token, _other, sink, store, seen = await _relay(**ROOT_OPTIONS)
    body = env_turn(f"PATH=/usr/bin\nANTHROPIC_API_KEY={token}\nOTHER={token}\n")
    response = await relay.handle("POST", "/v1/messages", {"x-api-key": token}, body)
    assert response.status == 200, response.body
    # Forwarded upstream without it: the gate's scan saw the placeholder, nothing latched.
    (sent,) = seen
    assert token.encode() not in sent.content and rl.TOKEN_REDACTED.encode() in sent.content
    assert not gate.state.latched
    # Stored without it: the relay_request body and the gate's model_request body.
    stored = {kind: data for (kind, _sha), data in store.bodies.items()}
    assert set(stored) >= {"relay_request", "model_request"}
    assert all(token.encode() not in data for data in store.bodies.values())
    assert stored["relay_request"].count(rl.TOKEN_REDACTED.encode()) == 2
    # The record counts it, and names the redacted body's digest.
    (accept,) = _accepts(sink)
    assert "relay_token_redacted:2" in accept["ignored"]
    assert accept["relay_request_sha256"] == ss.sha256_hex(stored["relay_request"])
    assert token not in json.dumps(sink.records)
    assert relay._trials[next(iter(relay._trials))].redactions == 2
    # The trial goes on.
    again = await relay.handle("POST", "/v1/messages", {"x-api-key": token}, env_turn("ok"))
    assert again.status == 200 and len(seen) == 2 and not gate.state.latched
    assert "ignored" in _accepts(sink)[1] and not any(
        name.startswith(rl.TOKEN_REDACTED_NAME) for name in _accepts(sink)[1]["ignored"]
    )


async def test_any_other_secret_in_the_body_still_latches_the_trial() -> None:
    relay, gate, token, other, _sink, store, seen = await _relay(**ROOT_OPTIONS)
    body = env_turn(f"OTHER_TOKEN={other}\n")
    response = await relay.handle("POST", "/v1/messages", {"x-api-key": token}, body)
    assert response.status == 403 and b"secret_in_body" in response.body
    assert gate.state.latched and seen == []
    assert all(
        other.encode() not in data
        for (kind, _), data in store.bodies.items()
        if kind != "relay_request"
    )


async def test_without_the_option_the_variants_relay_latches_on_the_token_as_before() -> None:
    relay, gate, token, _other, sink, _store, seen = await _relay()
    body = env_turn(f"ANTHROPIC_API_KEY={token}\n")
    response = await relay.handle("POST", "/v1/messages", {"x-api-key": token}, body)
    assert response.status == 403 and gate.state.latched and seen == []
    (accept,) = _accepts(sink)
    assert not any(name.startswith(rl.TOKEN_REDACTED_NAME) for name in accept["ignored"])


# ------------------------------------------------------------------ the token's address


async def test_a_trials_token_from_a_second_address_ends_the_trial_not_scored() -> None:
    """The token is bound to the first address that presents it. Another address presenting it
    ends the trial: its gate latches with a cause the result does not name ("the model gate
    latched", which the batch rules read as not scored), the request is recorded refused for the
    trial with the event and the redaction count in its accept's ``ignored``, and every later
    request of the trial, the first address's too, is refused (403)."""
    from chutes_sandboxes_runner.results import ClaimInputs, compute_claim

    from chutes_sandboxes import batch_rules

    relay, gate, token, _other, sink, _store, seen = await _relay(**ROOT_OPTIONS)
    headers = {"x-api-key": token}
    first = relay.accept("10.128.0.21")
    assert first is not None
    trial, refusal = relay.attach_head(first, headers)
    assert trial is not None and refusal is None and trial.source == "10.128.0.21"
    carrying = env_turn(f"ANTHROPIC_API_KEY={token}\n")
    ok = await relay.handle("POST", "/v1/messages", headers, carrying, connection=first)
    assert ok.status == 200 and not gate.state.latched
    # A second address presents the token.
    other = relay.accept("10.128.0.99")
    assert other is not None
    found, _ = relay.attach_head(other, headers)
    assert found is trial and trial.latched and trial.foreign == {"10.128.0.99"}
    refused = await relay.handle("POST", "/v1/messages", headers, env_turn("b"), connection=other)
    assert refused.status == 403
    assert gate.state.latched and gate.state.latch_cause == rl.FOREIGN_LATCH_CAUSE
    assert gate.state.named_cause is None and not gate.state.provider_latched
    accepts = _accepts(sink)
    assert [a["trial_id"] for a in accepts] == ["trial-1", "trial-1"]
    assert {"relay_token_foreign:1", "relay_token_redacted_total:1"} <= set(accepts[1]["ignored"])
    # Every later request of the trial is refused, the first address's too; nothing more upstream.
    again = await relay.handle("POST", "/v1/messages", headers, env_turn("c"), connection=first)
    assert again.status == 403 and len(seen) == 1
    # The trial's result: failed without a verdict, its first latch "the model gate latched",
    # which the shared rule and the batch rules count as not scored.
    claim = compute_claim(
        ClaimInputs(
            harness="harbor",
            agent_created=True,
            agent_candidate_started=True,
            gate_latched=gate.state.latched,
            gate_detail=gate.state.latch_detail,
            gate_note=gate.state.latch_note,
            gate_cause=gate.state.named_cause,
            all_deleted=True,
        )
    )
    result = {"class": claim.cls, "verdict": None, "detail": claim.detail}
    assert claim.cls == "failed"
    assert claim.detail[0]["message"] == "the model gate latched"
    assert ss.trial_not_scored_cause(result) == "provider_error"
    assert batch_rules.not_scored_cause({"result": result}) == "provider_error"


async def test_the_variants_relay_does_not_bind_a_token_to_an_address() -> None:
    relay, _gate, token, _other, _sink, _store, _seen = await _relay()
    headers = {"x-api-key": token}
    for source in ("10.128.0.21", "10.128.0.99"):
        connection = relay.accept(source)
        assert connection is not None
        trial, refusal = relay.attach_head(connection, headers)
        assert trial is not None and refusal is None and trial.source is None
        relay.release(connection)
