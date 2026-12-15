"""Contract tests against the sandbox API's openapi.json (a byte copy from chutes-api).

Every request the runner TD sends on SL-04's runner routes (``td_main.RunApi`` with td_main's
own bodies) and the hosted Harbor trial's sandbox requests are checked against the sandbox
API's request schemas; every route used exists.
"""

from __future__ import annotations

import json
import re

import jsonschema
import pytest

from tests.conftest import REPO_ROOT
from tests.unit.test_td_main import _ca_pem, make_run

OPENAPI = json.loads((REPO_ROOT / "tests/fixtures/api/openapi.json").read_text())


def _template(path: str) -> str | None:
    for template in OPENAPI["paths"]:
        pattern = "^" + re.sub(r"\{[^}]+\}", "[^/]+", template) + "$"
        if re.match(pattern, path):
            return template
    return None


def _request_schema(template: str, method: str) -> dict | None:
    op = OPENAPI["paths"][template].get(method.lower()) or {}
    content = (op.get("requestBody") or {}).get("content") or {}
    schema = (content.get("application/json") or {}).get("schema")
    if schema is None:
        return None
    return {**schema, "components": OPENAPI["components"]}


def check_requests(requests: list[dict]) -> int:
    checked = 0
    for request in requests:
        template = _template(request["path"])
        assert template is not None, f"route missing from the API's contract: {request['path']}"
        assert request["method"].lower() in OPENAPI["paths"][template], (
            request["method"],
            template,
        )
        schema = _request_schema(template, request["method"])
        if schema is None or not request["body"]:
            continue
        jsonschema.validate(
            json.loads(request["body"]), schema, cls=jsonschema.Draft202012Validator
        )
        checked += 1
    return checked


pytestmark = pytest.mark.anyio

# SL-04's runner routes as the sandbox API publishes them: td_main sends each one in a model run.
RUNNER_ROUTES = {
    ("POST", "/internal/v1/runner/heartbeat"),
    ("POST", "/internal/v1/runner/claim"),
    ("PUT", "/internal/v1/runs/{run_id}/bodies/{kind}/{sha256}"),
    ("PUT", "/internal/v1/runs/{run_id}/trials/{trial_id}"),
    ("POST", "/internal/v1/runs/{run_id}/trials/{trial_id}/result"),
    ("POST", "/internal/v1/runs/{run_id}/finish"),
}


@pytest.fixture
def td_process_state():
    """``run_td`` installs log and stream redaction and the run credential in the process
    (test_td_main's ``_process_state``): the test gets them back as they were."""
    import logging
    import sys
    import threading

    from chutes_sandboxes.credentials import HOLDER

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


async def test_hosted_harbor_requests_match_the_api_contract(
    chutes_env, tmp_path, monkeypatch, td_process_state
) -> None:
    """The runner TD's own requests (SL-04): ``td_main.run_td`` on the fake API's transport
    claims a hosted Harbor model run and sends the heartbeat, the claim, the gate's body PUTs,
    the trial upsert, the result and the finish with its manifest through ``td_main.RunApi``,
    each with the bytes td_main builds; the trial is the oracle on the hosted Harbor path,
    whose sandbox requests are checked too. The client's VM-era ``runner_*`` methods are
    never sent."""
    from chutes_sandboxes_runner import budgets, td_main
    from chutes_sandboxes_runner import sandbox_session as ss
    from chutes_sandboxes_runner.harbor_run import HarborTrialSpec, run_harbor_trial

    from chutes_sandboxes.client import SandboxClient
    from chutes_sandboxes.credentials import HOLDER
    from tests.fakes.fake_api import PLATFORM_ENDPOINTS, RUNNER_TOKEN
    from tests.fakes.harbor_tasks import make_task
    from tests.fakes.runner_td import (
        HEX,
        KEY,
        PLAIN_MODEL,
        PLAIN_MODELS_BODY,
        RUNNER_SID,
        ManualClock,
        SyntheticSandboxd,
        provider,
    )

    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN", raising=False)
    spec, record = make_run("GT-01", task_ids=["hello-world"])
    # A model the provider's list does not mark TEE: the plaintext path (the goldens' own model,
    # Kimi-K2.6-TEE, is attested first and never called in plaintext).
    spec["model"]["model"] = PLAIN_MODEL
    run_id = spec["run_id"]
    chutes_env.runs.append({"run_id": run_id, "spec": spec, "model_key": None})
    task_dir = make_task(tmp_path / "tasks")
    # The trial's sandbox calls: the SDK client on the same transport, under the run credential
    # td_main puts in the holder.
    client = SandboxClient("https://sandbox.test", holder=HOLDER, transport=chutes_env.transport())

    async def hosted_harbor_trial(ctx) -> dict:
        trial = HarborTrialSpec(
            run_id=ctx.run_id,
            trial_id=ctx.trial_id,
            task_id=ctx.task_id,
            set_doc=ctx.set_doc,
            task_dir=task_dir,
            run_allow=[{"host": "pypi.org", "ports": [443]}],
            attempt=ctx.attempt,
            api_url="https://sandbox.test",
            ca_bundle=None,
            trials_dir=tmp_path / "trials",
            images={"agent": ("build_ref", "a" * 64), "grader": None},
            agent_name="oracle",
        )
        out = await run_harbor_trial(
            trial, client=client, gate=None, allowed_agents=frozenset({"oracle"})
        )
        return out.result

    handover = {
        "credential": RUNNER_TOKEN,
        "provider_key": KEY,
        "provider": spec["model"]["provider"],
        "session": {
            "schema": ss.SESSION_SCHEMA_V3,
            "tee_type": spec["tee_type"],
            "sandbox_id": RUNNER_SID,
            "task_image": dict(spec["runner_image"]),
            "monotonic_anchor_ns": 0,
            "lifetime_max_seconds": budgets.LIFETIME_SECONDS,
        },
        "session_sha256": HEX,
        "platform_endpoints": PLATFORM_ENDPOINTS,
        "api": {"url": "https://sandbox.test", "ca_pem": _ca_pem()},
        "run_spec_sha256": ss.canonical_sha256(spec),
    }
    record_path = tmp_path / "runner-build-record.json"
    record_path.write_text(json.dumps(record))
    models, _ = provider(models_body=PLAIN_MODELS_BODY)
    env = td_main.TdEnv(
        sink=SyntheticSandboxd(handover),
        clock=ManualClock(),
        record_path=record_path,
        tasks_root=tmp_path / "td-tasks",
        cache_source=tmp_path / "cache-source",
        work_dir=tmp_path / "work",
        transport=chutes_env.transport(),
        provider_transport=models,
        runner=hosted_harbor_trial,
        environ={},
    )
    try:
        result = await td_main.run_td(env)
    finally:
        await client.aclose()
    assert check_requests(chutes_env.requests) >= 5
    sent = {(r["method"], _template(r["path"])) for r in chutes_env.requests}
    assert {route for route in sent if route[1].startswith("/internal/")} == RUNNER_ROUTES
    assert ("POST", "/v1/sandboxes") in sent
    assert result.exit_code == 0 and result.finish_status == "completed"
    (posted,) = chutes_env.results[run_id]
    assert posted["class"] == "completed"
    assert chutes_env.finished[run_id]["manifest"] == result.manifest


def test_client_knows_every_published_error_code() -> None:
    from chutes_sandboxes.client import KNOWN_CODES

    codes = json.loads((REPO_ROOT / "tests/fixtures/api/error-codes.json").read_text())
    published = {c["error_code"] for c in codes["codes"]}
    published |= {c["error_code"] for c in codes["edge"]["codes"]}
    assert published <= KNOWN_CODES


# The SL-10 td_identity label, byte for byte. The check is named ``instance_identity`` (it was
# ``td_identity``) and labelled per TEE; the TDX label keeps the td_identity wording, and
# stored verdicts keep the old id.
TD_IDENTITY_LABEL = (
    "instance_identity: MRCONFIGID and MROWNERCONFIG are zero; MROWNER equals the value bound at "
    "this machine's first enrollment."
)


def test_the_td_identity_label_carries_the_published_text() -> None:
    raw = (REPO_ROOT / "tests/fixtures/api/openapi.json").read_text(encoding="utf-8")
    assert raw.count(TD_IDENTITY_LABEL) == 1
    assert "dev carry" not in raw and "TEE F25 pending" not in raw
    check_ids = OPENAPI["components"]["schemas"]["AttestationCheck"]["properties"]["id"]["enum"]
    assert {"instance_identity", "td_identity"} <= set(check_ids)


def test_model_calls_null_is_the_apis_published_form_and_the_client_reads_it() -> None:
    """The sandbox API's published TrialResult keeps `model_calls` required and admits null,
    the form of a result the API finalizes itself; the client's SL-05 schema reads that form
    too. A runner's own result always carries the object."""
    from chutes_sandboxes_runner.results import validate_result

    trial = OPENAPI["components"]["schemas"]["TrialResult"]
    assert "model_calls" in trial["required"]
    assert {"type": "null"} in trial["properties"]["model_calls"]["anyOf"]
    doc = json.loads((REPO_ROOT / "tests/fixtures/trial_result_v1/cancelled.json").read_text())
    doc["model_calls"] = None
    jsonschema.validate(
        doc,
        {"$ref": "#/components/schemas/TrialResult", "components": OPENAPI["components"]},
        cls=jsonschema.Draft202012Validator,
    )
    validate_result(doc)


def test_the_verdict_result_is_pass_or_fail() -> None:
    """`verdict.result` is the enum "pass"|"fail" in the sandbox API's OpenAPI copy."""
    verdict = OPENAPI["components"]["schemas"]["AttestationVerdict"]
    assert verdict["properties"]["result"]["enum"] == ["pass", "fail"]
