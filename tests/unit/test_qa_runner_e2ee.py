"""A QA run on a Chutes TEE model with a Chutes TEE judge, through ``td_main.run_td`` against the
fake Chutes (attestation, listings, encrypted invokes), the fake Intel PCS and NVIDIA, and a fake
sandbox API with the pack route. Synthetic items only.

The run model's prepare and the judge's own prepare (``model_role`` ``judge`` on its calls), every
chat and judge call end to end encrypted, the key never in a run-model request, the grades bound,
and the judge label "attested"."""

from __future__ import annotations

import asyncio
import copy
import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import budgets, qa_trials, td_main
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.results import (
    validate_result_v2,
    validate_run_manifest,
    validate_run_spec,
)
from chutes_sandboxes_runner.td_main import TdEnv

from chutes_sandboxes.qa import recheck as qa_recheck
from tests.fakes.e2ee import AT, MODEL
from tests.fakes.fake_api import PLATFORM_ENDPOINTS
from tests.fakes.runner_td import CREDENTIAL, HEX, KEY, RUNNER_SID, ManualClock, SyntheticSandboxd
from tests.unit.test_qa_runner import (  # noqa: F401 (_process_state: an autouse fixture)
    ACCOUNT,
    CHUTES_TOKEN,
    OPENROUTER_KEY,
    QAApi,
    _ca_pem,
    _hle_files,
    _process_state,
    _qa_spec,
    _record,
    _Renewal,
    _verdict,
)
from tests.unit.test_runner_e2ee import deps, make_chutes, transport

pytestmark = pytest.mark.anyio
ATTESTATION = ("measurements", "evidence", "e2e_instances", "collateral", "gpu_verdict", "gpu_keys")


@pytest.fixture(autouse=True)
def _fast_resends(monkeypatch):
    from chutes_sandboxes_runner import gate as gate_module

    monkeypatch.setattr(gate_module, "retry_delay_from", lambda *a, **k: 0.0)


def _reply(body: Any) -> str:
    """The fake instance's answer to a decrypted request: a verdict for the judge (its request
    asks for the structured output), an answer line for the run's model."""
    request = json.loads(body) if isinstance(body, (bytes, str)) else body
    if "response_format" in request:
        return _verdict("yes")
    return "Explanation: e\nAnswer: x\nConfidence: 70%"


async def test_a_qa_run_on_a_tee_model_with_a_tee_judge_attests_both_and_encrypts_every_call(
    tmp_path,
) -> None:
    chutes = make_chutes()
    chutes.reply_content = _reply
    files = _hle_files()
    items = [f"{0:024d}", f"{1:024d}"]
    judge = {
        "provider": "chutes",
        "model": MODEL,
        "settings": {"temperature_micros": 0, "seed": 0, "max_tokens": 8192},
        "template_sha256": "3" * 64,
    }
    spec = _qa_spec(files, method="hle_judge", samples=1, items=items, judge=judge, model=MODEL)
    session = {
        "sandbox_id": RUNNER_SID,
        "task_image": dict(spec["runner_image"]),
        "monotonic_anchor_ns": 0,
        "lifetime_max_seconds": budgets.LIFETIME_SECONDS,
        "schema": ss.SESSION_SCHEMA_V4,
        "role": ss.RUNNER_ROLE,
        "tee_type": "tdx",
        "boundary": copy.deepcopy(ss.ISOLATED_BOUNDARY),
    }
    handover = {
        "credential": CREDENTIAL,
        "provider_key": KEY,
        "provider": "chutes",
        "session": session,
        "session_sha256": HEX,
        "platform_endpoints": PLATFORM_ENDPOINTS,
        "api": {"url": "https://sandbox-api.test", "ca_pem": _ca_pem()},
        "run_spec_sha256": ss.canonical_sha256(spec),
    }
    sink = SyntheticSandboxd(handover)
    sandbox_api = QAApi(files)
    sandbox_api.answer(
        "POST", "claim", httpx.Response(200, json={"run_id": spec["run_id"], "spec": spec})
    )
    record_path = tmp_path / "runner-build-record.json"
    record_path.write_text(json.dumps(_record()))
    env = TdEnv(
        sink=sink,
        clock=ManualClock(10_000 * 10**9),
        record_path=record_path,
        tasks_root=tmp_path / "tasks",
        cache_source=tmp_path / "cache-source",
        work_dir=tmp_path / "work",
        transport=sandbox_api.transport(),
        provider_transport=transport(chutes),
        runner=None,
        environ={},
        version="0.0.0-test",
        attestation=deps(chutes),
        wall=lambda: AT,
    )
    result = await asyncio.wait_for(td_main.run_td(env), 120)
    assert result.exit_code == 0 and result.manifest is not None
    assert result.manifest["stopped"] is None
    validate_run_manifest(result.manifest)
    records = sink.records
    accepts = [r["data"] for r in records if r["op"] == "model_call" and r["stage"] == "accept"]
    # Two prepares, run-level: the run model's, then the judge's own (model_role judge).
    run_level = [a for a in accepts if a["trial_id"] is None]
    judged = [a for a in run_level if a.get("model_role") == "judge"]
    mine = [a for a in run_level if "model_role" not in a and a["purpose"] != "models"]
    assert {a["purpose"] for a in judged} == set(ATTESTATION)
    assert {a["purpose"] for a in mine} == set(ATTESTATION)
    assert run_level.index(mine[-1]) < run_level.index(judged[0])
    # Every chat and judge call encrypted (the E2EE form), each to its provider's hosts.
    chats = [a for a in accepts if a["purpose"] == "chat"]
    judges = [a for a in accepts if a["purpose"] == "judge"]
    assert len(chats) == 2 and len(judges) == 2
    assert all("e2ee" in a and "messages_sha256" in a for a in chats + judges)
    for accept in accepts:
        assert ss.model_call_host_ok(accept, ss.call_provider(accept, spec)), accept
    # The key reached only the judge's requests (the bodies the sandbox API stored).
    stored = {
        sha: data for (kind, sha), data in sandbox_api.bodies.items() if kind == "model_request"
    }
    for accept in chats:
        assert b"secret answer" not in stored[accept["request_sha256"]]
    assert all(b"secret answer" in stored[a["request_sha256"]] for a in judges)
    posts = [
        json.loads(r.content)
        for r in sandbox_api.seen
        if sandbox_api.route(r.method, r.url.path) == "result"
    ]
    assert len(posts) == 2
    for post in posts:
        validate_result_v2(post)
        assert post["class"] == "completed" and post["verdict"]["kind"] == "qa_grade"
    assert qa_recheck.judge_label(spec, records) == (
        f"judge: {MODEL} (chutes), {qa_recheck.ATTESTED_JUDGE}, self-judged"
    )
    assert not (env.work_dir / qa_trials.PACK_DIR).exists()


async def test_a_tee_judge_on_an_openrouter_models_run_attests_with_the_users_chutes_token(
    tmp_path, monkeypatch
) -> None:
    """An OpenRouter model's QA run with the catalog's Chutes TEE judge. The release carries the
    user's OpenRouter key (the run's calls to openrouter.ai); the judge gate starts with no key and
    takes the user's Chutes token from the renewal channel before its first call; the judge makes
    its own recorded ``models`` lookup and its own prepare (``model_role`` judge), every judge call
    is encrypted to an attested instance with that token, and every accept passes J6(a)'s host rule
    for its provider. Shared module revision 6 admits the spec as it is (``billing_ok`` and run spec
    v5's schema name a Chutes provider the run calls), and the runner session carries the
    dual-provider plan, which the runner holds to its spec (``runner_plan_refusal``)."""
    chutes = make_chutes()
    chutes.reply_content = _reply
    chutes.key = CHUTES_TOKEN  # the keyed routes take the user's token
    files = _hle_files()
    items = [f"{0:024d}"]
    judge = {
        "provider": "chutes",
        "model": MODEL,
        "settings": {"temperature_micros": 0, "seed": 0, "max_tokens": 8192},
        "template_sha256": "3" * 64,
    }
    spec = _qa_spec(
        files,
        method="hle_judge",
        samples=1,
        items=items,
        judge=judge,
        model="synthetic/model",
        model_provider="openrouter",
    )
    spec["billing"] = {"provider": "chutes", "account": ACCOUNT}
    assert ss.billing_ok(spec["billing"], spec) and ss.run_spec_v5_refusal(spec) is None
    validate_run_spec(spec)
    plan = ss.runner_plan_for_spec(spec)
    assert ss.dual_provider_run(spec) and plan == ss.runner_plan("openrouter", "chutes")
    made: list[_Renewal] = []

    def billing_renewal(env: Any, run: Any, handover: Any, api: Any, gate: Any) -> _Renewal:
        made.append(_Renewal(run, gate, [CHUTES_TOKEN]))
        return made[-1]

    monkeypatch.setattr(td_main, "billing_renewal", billing_renewal)
    inner = transport(chutes)
    openrouter: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "openrouter.ai":
            openrouter.append(request)
            return httpx.Response(
                200,
                json={
                    "id": "c-1",
                    "object": "chat.completion",
                    "model": "synthetic/model",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": _reply(request.content)},
                        }
                    ],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                },
            )
        return await inner.handle_async_request(request)

    session = {
        "sandbox_id": RUNNER_SID,
        "task_image": dict(spec["runner_image"]),
        "monotonic_anchor_ns": 0,
        "lifetime_max_seconds": budgets.LIFETIME_SECONDS,
        "schema": ss.SESSION_SCHEMA_V4,
        "role": ss.RUNNER_ROLE,
        "tee_type": "tdx",
        "boundary": copy.deepcopy(ss.ISOLATED_BOUNDARY),
        "egress": {"plan": plan},  # the part of the runner session the runner reads here
    }
    handover = {
        "credential": CREDENTIAL,
        "provider_key": OPENROUTER_KEY,
        "provider": "openrouter",
        "session": session,
        "session_sha256": HEX,
        "platform_endpoints": PLATFORM_ENDPOINTS,
        "api": {"url": "https://sandbox-api.test", "ca_pem": _ca_pem()},
        "run_spec_sha256": ss.canonical_sha256(spec),
    }
    sink = SyntheticSandboxd(handover)
    sandbox_api = QAApi(files)
    sandbox_api.answer(
        "POST", "claim", httpx.Response(200, json={"run_id": spec["run_id"], "spec": spec})
    )
    record_path = tmp_path / "runner-build-record.json"
    record_path.write_text(json.dumps(_record()))
    env = TdEnv(
        sink=sink,
        clock=ManualClock(10_000 * 10**9),
        record_path=record_path,
        tasks_root=tmp_path / "tasks",
        cache_source=tmp_path / "cache-source",
        work_dir=tmp_path / "work",
        transport=sandbox_api.transport(),
        provider_transport=httpx.MockTransport(handler),
        runner=None,
        environ={},
        version="0.0.0-test",
        attestation=deps(chutes),
        wall=lambda: AT,
    )
    result = await asyncio.wait_for(td_main.run_td(env), 120)
    assert result.exit_code == 0 and result.manifest is not None
    assert result.manifest["stopped"] is None
    assert [renewal.asked for renewal in made] == [1]
    accepts = [
        r["data"] for r in sink.records if r["op"] == "model_call" and r["stage"] == "accept"
    ]
    run_level = [a for a in accepts if a["trial_id"] is None]
    assert all(a.get("model_role") == "judge" for a in run_level)  # the run made no Chutes call
    assert {a["purpose"] for a in run_level} == {"models", *ATTESTATION}
    chats = [a for a in accepts if a["purpose"] == "chat"]
    judges = [a for a in accepts if a["purpose"] == "judge"]
    assert [a["provider"] for a in chats] == ["openrouter"] and "e2ee" not in chats[0]
    assert [a["provider"] for a in judges] == ["chutes"] and "e2ee" in judges[0]
    for accept in accepts:
        assert ss.model_call_host_ok(accept, ss.call_provider(accept, spec)), accept
    assert {r.headers["authorization"] for r in openrouter} == {f"Bearer {OPENROUTER_KEY}"}
    keyed = [r for r in chutes.requests if "authorization" in r.headers]
    assert keyed and {r.headers["authorization"] for r in keyed} == {f"Bearer {CHUTES_TOKEN}"}
    (post,) = [
        json.loads(r.content)
        for r in sandbox_api.seen
        if sandbox_api.route(r.method, r.url.path) == "result"
    ]
    validate_result_v2(post)
    assert post["class"] == "completed"
    written = ss.canonical(sink.records) + b"".join(r.content for r in sandbox_api.seen)
    assert CHUTES_TOKEN.encode() not in written and OPENROUTER_KEY.encode() not in written
