"""The batch client calls (``chutes_sandboxes.batch``) against a fake API.

* ``create_batch`` posts to ``/v1/batches`` with its ``Idempotency-Key`` and, when given, the
  confirmation; ``POST /v1/batches`` is in the published keyed routes (the byte copy of chutes-api's
  ``edge-retry-routes.json``), so a lost reply is resent under the same key and finds the same
  batch.
* ``stop_batch`` sends ``drain`` or ``now`` only; ``resume_batch`` its confirmation, or the
  catalog pin it moves a ``catalog_changed`` batch to;
  ``batch_tasks`` follows the cursor to the end.
* ``fetch_batch`` writes the manifest and each created run's export, checks an export
  against the manifest's ``export_sha256``, keeps one already on disk with that sha256 (a resumed
  fetch sends no request for it) and fetches nothing for a run never created.
* The batch routes' codes are known to the client and none is resent.
* ``catalog_pin`` verifies ``GET /v1/sets`` by its statement (as ``served_catalog`` does, the
  sequence floor included) and pins the exact bytes it read.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path

import httpx
import pytest

from chutes_sandboxes import batch
from chutes_sandboxes.client import API_KEYED_ROUTES, KNOWN_CODES, ApiError, SandboxClient

TOKEN = {"CHUTES_SANDBOX_TOKEN": "tok_" + "a" * 40}


def _client(handler) -> SandboxClient:
    async def no_sleep(_seconds: float) -> None:
        return None

    return SandboxClient(
        "https://sandbox.test",
        environ=TOKEN,
        transport=httpx.MockTransport(handler),
        sleep=no_sleep,
    )


def _run(coro):
    return asyncio.run(coro)


def test_post_batches_is_a_keyed_route_and_the_codes_are_known():
    assert ("POST", "/v1/batches") in API_KEYED_ROUTES
    for code in (
        "batch_not_found",
        "catalog_changed",
        "confirmation_required",
        "account_limit",
        "batch_conflict",
    ):
        assert code in KNOWN_CODES


def test_create_batch_sends_its_key_and_confirmation_and_resends_a_lost_reply():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1:
            raise httpx.ReadError("lost", request=request)
        return httpx.Response(201, json={"id": "b1", "state": "queued"})

    async def go():
        async with _client(handler) as client:
            return await client.create_batch(
                {"selection": {}, "run": {}}, idempotency_key="k-1", confirm="ab" * 32
            )

    assert _run(go()) == {"id": "b1", "state": "queued"}
    assert [request.url.path for request in seen] == ["/v1/batches", "/v1/batches"]
    assert {request.headers["Idempotency-Key"] for request in seen} == {"k-1"}
    assert json.loads(seen[1].content)["confirm"] == {"estimate_sha256": "ab" * 32}


def test_a_batch_refusal_is_an_api_error_with_its_details():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            409,
            json={
                "error_code": "confirmation_required",
                "message": "confirm",
                "retryable": False,
                "request_id": "r",
                "details": {"estimate": {"estimate_sha256": "cd" * 32}},
            },
        )

    async def go():
        async with _client(handler) as client:
            await client.create_batch({}, idempotency_key="k")

    with pytest.raises(ApiError) as caught:
        _run(go())
    assert caught.value.error_code == "confirmation_required"
    assert caught.value.details["estimate"]["estimate_sha256"] == "cd" * 32


def test_stop_resume_and_the_task_pages():
    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.url.path, dict(request.url.params), request.content))
        if request.url.path.endswith("/tasks"):
            cursor = request.url.params.get("cursor")
            if cursor is None:
                return httpx.Response(
                    200, json={"tasks": [{"task_id": "a"}, {"task_id": "b"}], "next_cursor": "Mg"}
                )
            return httpx.Response(200, json={"tasks": [{"task_id": "c"}], "next_cursor": None})
        return httpx.Response(200, json={"id": "b1"})

    async def go():
        async with _client(handler) as client:
            await client.stop_batch("b1", mode="now")
            await batch.resume_batch(client, "b1", confirm="ef" * 32)
            await batch.resume_batch(
                client, "b1", catalog={"sequence": 5, "task_list_sha256": "ab" * 32}
            )
            rows = [row async for row in batch.batch_tasks(client, "b1", state="final")]
            with pytest.raises(ValueError):
                await client.stop_batch("b1", mode="later")
            return rows

    rows = _run(go())
    assert [row["task_id"] for row in rows] == ["a", "b", "c"]
    assert json.loads(sent[0][3]) == {"mode": "now"}
    assert json.loads(sent[1][3]) == {"confirm": {"estimate_sha256": "ef" * 32}}
    assert json.loads(sent[2][3]) == {"catalog": {"sequence": 5, "task_list_sha256": "ab" * 32}}
    assert sent[3][2] == {"limit": "100", "state": "final"} and sent[4][2]["cursor"] == "Mg"


def test_fetch_writes_checks_and_resumes(tmp_path: Path):
    exports = {"r0": b"export zero", "r1": b"export one"}
    manifest = {
        "schema": "chutes.sandbox-batch-manifest.v1",
        "batch_id": "b1",
        "children": [
            {
                "index": 0,
                "run_id": "r0",
                "export_sha256": hashlib.sha256(exports["r0"]).hexdigest(),
            },
            {"index": 1, "run_id": "r1", "export_sha256": None},
            {"index": 2, "run_id": None, "export_sha256": None},
        ],
    }
    asked = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        if request.url.path.endswith("/manifest"):
            return httpx.Response(200, json=manifest)
        run_id = request.url.path.split("/")[3]
        return httpx.Response(200, content=exports[run_id])

    async def go():
        async with _client(handler) as client:
            return await batch.fetch_batch(client, "b1", tmp_path)

    first = _run(go())
    assert (first["fetched"], first["kept"]) == ([0, 1], [])
    assert json.loads((tmp_path / "manifest.json").read_text()) == manifest
    assert (tmp_path / "runs" / batch.export_name(0, "r0")).read_bytes() == exports["r0"]
    asked.clear()
    again = _run(go())
    assert (again["fetched"], again["kept"]) == ([1], [0])
    assert "/v1/runs/r0/evidence" not in asked
    exports["r0"] = b"tampered"
    (tmp_path / "runs" / batch.export_name(0, "r0")).unlink()
    with pytest.raises(ValueError, match="export_sha256"):
        _run(go())


def _resolve_all(raw: bytes) -> list[str]:
    from chutes_sandboxes import batch_rules

    set_id = json.loads(raw)["sets"][0]["set_id"]
    digest = hashlib.sha256(raw).hexdigest()
    selection = {
        "set_id": set_id,
        "catalog": {"sequence": 7, "task_list_sha256": digest},
        "select": {"kind": "all"},
    }
    return batch_rules.resolve(selection, raw)


def test_catalog_pin_verifies_the_statement_and_keeps_the_sequence_floor(fake_stack):
    from chutes_sandboxes.catalog import CatalogUnsigned
    from tests.fakes.fake_api import PASSWORD

    async def pin():
        async with SandboxClient(
            "https://sandbox.test",
            environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
            transport=fake_stack.transport(),
        ) as client:
            return await batch.catalog_pin(client)

    fake_stack.catalog_sequence = 7
    pinned, raw = _run(pin())
    assert raw == fake_stack.task_list_bytes()
    assert pinned == {"sequence": 7, "task_list_sha256": hashlib.sha256(raw).hexdigest()}
    assert _resolve_all(raw) == [task["task_id"] for task in json.loads(raw)["sets"][0]["tasks"]]
    fake_stack.catalog_sequence = 6
    with pytest.raises(CatalogUnsigned, match="older than the accepted 7"):
        _run(pin())
    fake_stack.catalog_sequence = 7
    fake_stack.sets_body = json.dumps(json.loads(raw), indent=2).encode()
    with pytest.raises(CatalogUnsigned):
        _run(pin())


def test_estimate_and_create_send_provider_rerun_v3_unless_the_body_names_a_rule():
    """Client 0.5.1: a body that names no ``rerun_rule`` is estimated and created under the
    default rule (``provider_rerun_v3``), the same rule in both, so a
    confirmation of the estimate holds for the create; a body that names one keeps it. The
    caller's body is not changed."""
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        if request.url.path.endswith("/estimate"):
            return httpx.Response(200, json={"estimate_sha256": "ab" * 32})
        return httpx.Response(201, json={"id": "b1", "state": "queued"})

    body = {"selection": {}, "run": {}}

    async def go():
        async with _client(handler) as client:
            await client.estimate_batch(body)
            await client.create_batch(body, idempotency_key="k-1", confirm="ab" * 32)
            await batch.create_batch(client, {**body, "rerun_rule": "none"}, idempotency_key="k-2")
            await batch.estimate_batch(client, {**body, "rerun_rule": "one_rerun_v1"})

    _run(go())
    assert batch.DEFAULT_RERUN_RULE == "provider_rerun_v3"
    assert [sent.get("rerun_rule") for sent in seen] == [
        "provider_rerun_v3",
        "provider_rerun_v3",
        "none",
        "one_rerun_v1",
    ]
    assert body == {"selection": {}, "run": {}}


RUN_UUID = "6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab"


@pytest.mark.parametrize(
    "child",
    [
        {"index": 0, "run_id": "../../outside"},
        {"index": 0, "run_id": "x/../../../outside"},
        {"index": 0, "run_id": "..\\..\\outside"},
        {"index": 0, "run_id": "C:outside"},
        {"index": 0, "run_id": "/abs"},
        {"index": 0, "run_id": "run.tar"},
        {"index": 0, "run_id": "-leading-hyphen"},
        {"index": 0, "run_id": "line\nbreak"},
        {"index": 0, "run_id": "a" * 129},
        {"index": 0, "run_id": 7},
        {"index": -1, "run_id": RUN_UUID},
        {"index": 1_000_000, "run_id": RUN_UUID},
        {"index": True, "run_id": RUN_UUID},
        {"index": "0", "run_id": RUN_UUID},
        {"index": 1.0, "run_id": RUN_UUID},
        {"run_id": RUN_UUID},
    ],
)
def test_fetch_refuses_a_run_that_would_not_be_one_file_in_runs(tmp_path: Path, child) -> None:
    """Client 0.7.1: ``batch fetch`` puts the manifest's ``index`` and ``run_id`` in file names,
    so a created run whose index is not a whole number from 0 to 999,999, or whose run id is not
    1 to 128 letters, digits, ``-`` and ``_`` starting with a letter or digit, refuses the fetch
    (``ValueError``, the CLI's input error) before any export is asked for and before anything
    is written: no manifest, no ``runs``, nothing outside the directory."""
    good = {"index": 1, "run_id": RUN_UUID, "export_sha256": None}
    manifest = {
        "schema": "chutes.sandbox-batch-manifest.v1",
        "batch_id": "b1",
        "children": [good, {**child, "export_sha256": None}],
    }
    asked = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        if request.url.path.endswith("/manifest"):
            return httpx.Response(200, json=manifest)
        return httpx.Response(200, content=b"export")

    async def go():
        async with _client(handler) as client:
            return await batch.fetch_batch(client, "b1", tmp_path / "out" / "dir")

    with pytest.raises(ValueError, match="the manifest"):
        _run(go())
    assert asked == ["/v1/batches/b1/manifest"]
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*")) == []


def test_fetch_names_the_api_s_run_ids_as_before(tmp_path: Path) -> None:
    """A uuid4 run id (the API's), the fixtures' ids (``run-gt-02``) and the index's whole range
    name ``runs/<index>-<run_id>.tar`` as before 0.7.1, the uuid form as ``verify_batch`` reads
    it (``EXPORT_NAME``)."""
    from chutes_sandboxes import verify_batch

    runs = tmp_path / "runs"
    for index, run_id in ((0, RUN_UUID), (3, "run-gt-02"), (999_999, "r0"), (7, "A_" + "b" * 126)):
        path = batch.export_path(runs, {"index": index, "run_id": run_id})
        assert path == runs / batch.export_name(index, run_id)
        assert path.parent == runs
    uuid_name = batch.export_path(runs, {"index": 12, "run_id": RUN_UUID}).name
    assert uuid_name == f"0012-{RUN_UUID}.tar"
    assert verify_batch.EXPORT_NAME.fullmatch(uuid_name)
