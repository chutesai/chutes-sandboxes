"""The /v1 client against the fake API (resends, content checks) and the recorder hook (at the
end)."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import io
import json
import logging
import os
import tarfile
import uuid
from urllib.parse import parse_qs

import httpx
import pytest

from chutes_sandboxes.client import ApiError, SandboxClient, TransportFailure, new_key
from chutes_sandboxes.errors import ChutesRequestError

pytestmark = pytest.mark.anyio
CREATE = {"image": "python:3.12-slim", "workdir": "/app"}
RUN_CREATE = {**CREATE, "run": {"run_id": "run-1", "trial_id": "trial-1", "role": "agent"}}


async def _running(client) -> str:
    view = await client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    view = await client.wait_running(view["id"], budget_seconds=30)
    assert view["state"] == "running"
    return view["id"]


async def test_create_replay_returns_same_sandbox(fake_client, fake_stack) -> None:
    key = new_key()
    first = await fake_client.create_sandbox(dict(CREATE), idempotency_key=key)
    again = await fake_client.create_sandbox(dict(CREATE), idempotency_key=key)
    assert first["id"] == again["id"] and len(fake_stack.sandboxes) == 1
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox({"image": "python:3.12-slim"}, idempotency_key=key)
    assert info.value.error_code == "idempotency_key_reused"


async def test_lost_create_reply_is_recovered_by_key(fake_client, fake_stack) -> None:
    fake_stack.faults.drop_reply_once[("POST", "/v1/sandboxes")] = 1
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert len(fake_stack.sandboxes) == 1 and view["id"] in fake_stack.sandboxes
    assert len(fake_stack.calls("POST", "/v1/sandboxes")) == 2


async def test_exec_across_202_responses(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.exec_202_polls = 2
    result = await fake_client.exec(sid, ["bash", "-c", "echo hi"], timeout_seconds=30)
    assert result["exit_code"] == 0 and result["stdout"] == "hi\n"
    assert len(fake_stack.calls("GET", "/v1/sandboxes/{id}/exec/{id}")) == 2


async def test_lost_exec_reply_runs_exactly_once(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.drop_reply_once[("POST", "/v1/sandboxes/{id}/exec")] = 1
    result = await fake_client.exec(
        sid, ["bash", "-c", "echo x >> /tmp/count; wc -l < /tmp/count"], timeout_seconds=30
    )
    assert result["stdout"].strip() == "1"
    assert fake_stack.read_file(sid, "/tmp/count") == b"x\n"
    entry = next(iter(fake_stack.sandboxes[sid].execs.values()))
    assert entry["runs"] == 1
    assert len(fake_stack.calls("POST", "/v1/sandboxes/{id}/exec")) == 2


async def test_retry_after_is_honoured(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.status_once[("GET", "/v1/sandboxes/{id}")] = [
        (429, "too_many_operations", True, {"Retry-After": "7"})
    ]
    view = await fake_client.get_sandbox(sid)
    assert view["id"] == sid
    assert any(s >= 7 for s in fake_client.sleeps)


async def test_unkeyed_post_is_never_resent_after_sending(fake_client, fake_stack) -> None:
    fake_stack.faults.drop_reply_once[("GET", "/v1/auth/whoami")] = 0
    fake_stack.faults.drop_reply_once[("POST", "/internal/v1/runner/heartbeat")] = 1
    with pytest.raises(TransportFailure) as info:
        await fake_client.runner_heartbeat({"active_run_id": None})
    assert info.value.sent
    assert len(fake_stack.calls("POST", "/internal/v1/runner/heartbeat")) == 1


async def test_unkeyed_put_not_resent_after_502(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.status_once[("PUT", "/v1/sandboxes/{id}/files")] = [
        (502, "edge_upstream_unavailable", False, {})
    ]
    with pytest.raises(ApiError):
        await fake_client.file_put(sid, "/tmp/a", b"abc")
    assert len(fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")) == 1


async def test_unkeyed_put_resent_after_connect_error(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.connect_error_once[("PUT", "/v1/sandboxes/{id}/files")] = 1
    result = await fake_client.file_put(sid, "/tmp/a", b"abc")
    assert result["sha256"] == hashlib.sha256(b"abc").hexdigest()
    assert len(fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")) == 1


async def test_unkeyed_put_lost_reply_fails(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.drop_reply_once[("PUT", "/v1/sandboxes/{id}/files")] = 1
    with pytest.raises(TransportFailure):
        await fake_client.file_put(sid, "/tmp/a", b"abc")
    assert len(fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")) == 1


@pytest.mark.parametrize(("mode", "forwarded"), [(0o755, "755"), (0o644, "644"), (0, "0")])
async def test_file_put_sends_the_mode_as_a_decimal_integer(
    fake_client, fake_stack, mode, forwarded
) -> None:
    """The mode bits go on the wire in decimal (0o755 -> mode=493); the sandbox API (here the
    fake) forwards them to sandboxd as octal text."""
    sid = await _running(fake_client)
    await fake_client.file_put(sid, "/tmp/a", b"abc", mode=mode)
    (call,) = fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")
    assert f"mode={mode}" in call["query"].split("&")
    assert fake_stack.file_modes[-1]["forwarded"] == forwarded
    target = fake_stack.sandboxes[sid].root / "tmp/a"
    assert target.stat().st_mode & 0o7777 == mode


async def test_file_put_without_a_mode_sends_none(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    await fake_client.file_put(sid, "/tmp/a", b"abc")
    (call,) = fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")
    assert "mode" not in call["query"]
    assert fake_stack.file_modes[-1]["forwarded"] is None


@pytest.mark.parametrize("method", ["put_file", "file_put"])
@pytest.mark.parametrize("mode", ["0755", "755", 0o10000, -1, True, 7.0])
async def test_put_file_refuses_a_bad_mode_before_any_request(
    fake_client, fake_stack, mode, method
) -> None:
    """A string mode (the old ``"0755"``) or a value outside 0-4095 is refused locally."""
    sid = await _running(fake_client)
    sent = len(fake_stack.requests)
    with pytest.raises(ValueError, match="mode"):
        await getattr(fake_client, method)(sid, "/tmp/a", b"abc", mode=mode)
    assert len(fake_stack.requests) == sent


# File sizes that failed through PUT /files.
BAND_SIZES = [29_252, 30_000, 31_000, 62_000]


@pytest.mark.parametrize("size", [3, *BAND_SIZES])
async def test_put_file_goes_through_put_tar_with_the_one_member_archive(
    fake_client, fake_stack, size
) -> None:
    """``put_file`` sends ``write_archive``'s archive (the file's own member, cut
    at its end blocks) to the file's directory through ``PUT /tar``, never ``PUT /files``, and
    returns that answer; the file arrives intact."""
    from chutes_sandboxes.archives import write_archive

    sid = await _running(fake_client)
    data = os.urandom(size)
    result = await fake_client.put_file(sid, "/tmp/a.bin", data)
    (call,) = fake_stack.calls("PUT", "/v1/sandboxes/{id}/tar")
    directory, body = write_archive("/tmp/a.bin", data)
    assert parse_qs(call["query"])["path"] == [directory] == ["/tmp"] and call["body"] == body
    assert result["archive"]["sha256"] == hashlib.sha256(body).hexdigest()
    assert not fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")
    assert (fake_stack.sandboxes[sid].root / "tmp/a.bin").read_bytes() == data


@pytest.mark.parametrize(("mode", "expected"), [(None, 0o644), (0o755, 0o755), (0o600, 0o600)])
async def test_put_file_sets_the_mode_in_its_member(fake_client, fake_stack, mode, expected):
    sid = await _running(fake_client)
    await fake_client.put_file(sid, "/tmp/m.sh", b"#!/bin/sh\n", mode=mode)
    (call,) = fake_stack.calls("PUT", "/v1/sandboxes/{id}/tar")
    with tarfile.open(fileobj=io.BytesIO(call["body"])) as archive:
        (member,) = archive.getmembers()
    assert member.mode == expected
    assert (fake_stack.sandboxes[sid].root / "tmp/m.sh").stat().st_mode & 0o7777 == expected


async def test_put_file_refuses_what_the_writer_refuses_before_any_request(
    fake_client, fake_stack
) -> None:
    """The writer's caps and refusals, before any request: an archive past sandboxd's 256 MiB
    expanded cap (however it compresses) and a path without a file name."""
    sid = await _running(fake_client)
    sent = len(fake_stack.requests)
    codes = []
    for path, data in (("/tmp/zeros.bin", bytes(256 * 1024 * 1024)), ("/", b"x")):
        with pytest.raises(ChutesRequestError) as info:
            await fake_client.put_file(sid, path, data)
        codes.append(info.value.error_code)
    assert codes == ["payload_too_large", "invalid_request"]
    assert len(fake_stack.requests) == sent


async def test_delete_resent_after_504(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.status_once[("DELETE", "/v1/sandboxes/{id}")] = [
        (504, "edge_upstream_timeout", False, {})
    ]
    await fake_client.delete_sandbox(sid)
    assert len(fake_stack.calls("DELETE", "/v1/sandboxes/{id}")) == 2
    assert fake_stack.sandboxes[sid].state == "closed"


async def test_unknown_code_is_non_retryable(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.status_once[("GET", "/v1/sandboxes/{id}")] = [
        (503, "brand_new_code", True, {})
    ]
    with pytest.raises(ApiError) as info:
        await fake_client.get_sandbox(sid)
    assert info.value.error_code == "brand_new_code" and not info.value.retryable
    assert len(fake_stack.calls("GET", "/v1/sandboxes/{id}")) == 2  # wait_running + this one


async def test_files_body_hash_mismatch_fails(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.write_file(sid, "/tmp/r", b"payload")
    fake_stack.faults.corrupt_content_once[("GET", "/v1/sandboxes/{id}/files")] = 99
    with pytest.raises(TransportFailure) as info:
        await fake_client.get_file(sid, "/tmp/r")
    assert "content" in info.value.reason
    fake_stack.faults.corrupt_content_once[("GET", "/v1/sandboxes/{id}/files")] = 1
    fetched = await fake_client.get_file(sid, "/tmp/r")
    assert fetched.data == b"payload" and fetched.seq is not None


async def test_tar_body_hash_mismatch_fails(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.write_file(sid, "/logs/verifier/x", b"1")
    fake_stack.faults.corrupt_content_once[("GET", "/v1/sandboxes/{id}/tar")] = 99
    with pytest.raises(TransportFailure):
        await fake_client.get_tar(sid, "/logs/verifier")
    fake_stack.faults.corrupt_content_once.clear()
    fetched = await fake_client.get_tar(sid, "/logs/verifier")
    with tarfile.open(fileobj=io.BytesIO(fetched.data), mode="r:gz") as tf:
        assert "./x" in tf.getnames()


async def test_outputs_digest_mismatch_fails(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    result = await fake_client.exec(sid, ["bash", "-c", "printf abc"], timeout_seconds=30)
    assert await fake_client.outputs(sid, result["stdout_sha256"]) == b"abc"
    fake_stack.outputs[result["stdout_sha256"]] = b"tampered"
    with pytest.raises(TransportFailure):
        await fake_client.outputs(sid, result["stdout_sha256"])


async def test_token_never_in_url_repr_log_or_error(fake_stack, caplog) -> None:
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    caplog.set_level(logging.DEBUG)
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=fake_stack.transport(),
        max_attempts=1,
    )
    view = await client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    fake_stack.faults.status_once[("GET", "/v1/sandboxes/{id}")] = [
        (500, "transcript_unavailable", False, {})
    ]
    with pytest.raises(ApiError) as info:
        await client.get_sandbox(view["id"])
    texts = [repr(client), str(info.value), repr(info.value), caplog.text]
    texts += [r["url"] for r in fake_stack.requests]
    assert all(PASSWORD not in t for t in texts)


async def test_bearer_required(fake_stack) -> None:
    from chutes_sandboxes.client import SandboxClient
    from chutes_sandboxes.credentials import BearerUnavailable

    client = SandboxClient("https://sandbox.test", environ={}, transport=fake_stack.transport())
    with pytest.raises(BearerUnavailable):
        await client.images()


# --------------------------------------------------------- resends and the poll budget


async def test_bare_proxy_502_resends_a_get(fake_client, fake_stack) -> None:
    """nginx's HTML 502 has no SL-02 envelope; a GET is still resent."""
    sid = await _running(fake_client)
    fake_stack.faults.bare_status_once[("GET", "/v1/sandboxes/{id}")] = [502, 504]
    view = await fake_client.get_sandbox(sid)
    assert view["id"] == sid


async def test_bare_proxy_502_never_resends_an_unkeyed_put(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.bare_status_once[("PUT", "/v1/sandboxes/{id}/files")] = [502]
    with pytest.raises(ApiError) as info:
        await fake_client.file_put(sid, "/tmp/a", b"abc")
    assert info.value.status == 502 and not info.value.retryable
    assert not fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")  # never reached the origin


async def test_bare_504_resends_a_keyed_create(fake_client, fake_stack) -> None:
    fake_stack.faults.bare_status_once[("POST", "/v1/sandboxes")] = [504]
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert view["id"] in fake_stack.sandboxes and len(fake_stack.sandboxes) == 1


@pytest.mark.parametrize(
    ("call", "route"),
    [
        ("result", ("POST", "/internal/v1/runs/{id}/trials/{id}/result")),
        ("finish", ("POST", "/internal/v1/runs/{id}/finish")),
        ("trial", ("PUT", "/internal/v1/runs/{id}/trials/{id}")),
    ],
)
async def test_runner_routes_are_never_resent_after_a_lost_reply(fake_stack, call, route) -> None:
    """The sandbox API ignores Idempotency-Key on the runner routes, so a lost
    reply is not resent and no key is sent."""
    from chutes_sandboxes.client import SandboxClient
    from chutes_sandboxes.credentials import CredentialHolder
    from tests.fakes.fake_api import RUNNER_TOKEN

    holder = CredentialHolder()
    holder.set_token(RUNNER_TOKEN)
    client = SandboxClient("https://sandbox.test", holder=holder, transport=fake_stack.transport())
    fake_stack.faults.drop_reply_once[route] = 1
    with pytest.raises(TransportFailure):
        if call == "result":
            await client.runner_post_result("run-1", "trial-1", {"class": "failed"})
        elif call == "finish":
            await client.runner_finish("run-1", "failed", "x")
        else:
            await client.runner_put_trial(
                "run-1", "trial-1", {"task_id": "t", "attempt": 1, "started_at": "x"}
            )
    sent = fake_stack.calls(*route)
    assert len(sent) == 1 and sent[0]["idempotency_key"] is None


def test_keyed_routes_equal_the_apis_required_header_operations() -> None:
    """The client consumes the sandbox API's published route list (byte copy), and its keyed
    routes are exactly the operations whose Idempotency-Key the API's OpenAPI (byte copy) declares
    required; only GET and HEAD are resent by method alone."""
    import json
    import re

    from chutes_sandboxes.client import API_KEYED_ROUTES, API_RETRY_METHODS
    from tests.conftest import REPO_ROOT

    published = json.loads(
        (REPO_ROOT / "src/chutes_sandboxes/contracts/edge-retry-routes.json").read_text()
    )
    assert {(r["method"], r["path"]) for r in published["routes"]} == set(API_KEYED_ROUTES)
    assert set(published["methods"]) == set(API_RETRY_METHODS) == {"GET", "HEAD"}

    openapi = json.loads((REPO_ROOT / "tests/fixtures/api/openapi.json").read_text())
    required = set()
    for path, ops in openapi["paths"].items():
        for method, op in ops.items():
            if not isinstance(op, dict):
                continue
            for param in op.get("parameters") or []:
                if (
                    isinstance(param, dict)
                    and param.get("in") == "header"
                    and param.get("name") == "Idempotency-Key"
                    and param.get("required")
                ):
                    required.add((method.upper(), re.sub(r"\{[^}]+\}", "{id}", path)))
    assert required == set(API_KEYED_ROUTES)


async def test_terminal_poll_budget_is_a_real_deadline(fake_stack) -> None:
    """A slow GET cannot carry the poll past its budget, and a late terminal view is
    not accepted."""
    import asyncio
    import time

    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=fake_stack.transport(),
    )
    sid = await _running(client)
    await client.delete_sandbox(sid)
    fake_stack.faults.reply_delay[("GET", "/v1/sandboxes/{id}")] = 2.0
    started = time.monotonic()
    view = await client.wait_terminal(sid, budget_seconds=0.3, poll_seconds=0.05)
    assert time.monotonic() - started < 1.0
    assert view == {}  # the complete transcript arrived only after the deadline
    fake_stack.faults.reply_delay.clear()
    assert (await client.wait_terminal(sid, budget_seconds=5))["transcript"]["state"] == (
        "complete"
    )
    await asyncio.sleep(0)


def test_route_list_with_an_unsafe_method_is_refused(monkeypatch) -> None:
    """The consumed list can only narrow resends; a listed unsafe method fails loudly."""
    import json as _json
    from importlib import resources

    from chutes_sandboxes import client as client_mod

    bad = {"schema": client_mod.EDGE_RETRY_SCHEMA, "methods": ["GET", "PUT"], "routes": []}

    class _Files:
        def joinpath(self, _name):
            return self

        def read_text(self, encoding="utf-8"):
            return _json.dumps(bad)

    monkeypatch.setattr(resources, "files", lambda _pkg: _Files())
    with pytest.raises(ValueError):
        client_mod.load_edge_retry_routes()


# ------------------------------------------------------------------------- a sticky sent state


async def test_lost_create_then_connect_errors_stays_sent(fake_client, fake_stack) -> None:
    """The first attempt reached the origin (which committed) and its reply was lost; later attempts
    fail to connect. The logical request stays ``sent``, so its outcome is unknown and a same-key
    replay must settle it."""
    from chutes_sandboxes.client import create_outcome_unknown

    fake_client.max_attempts = 3
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["lost", "connect", "connect"]
    with pytest.raises(TransportFailure) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.sent and create_outcome_unknown(info.value)
    assert len(fake_stack.sandboxes) == 1  # the origin did commit


async def test_connect_errors_only_are_not_sent(fake_client, fake_stack) -> None:
    """Negative: when no attempt ever reached the origin the outcome is known (no sandbox)."""
    from chutes_sandboxes.client import create_outcome_unknown

    fake_client.max_attempts = 2
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["connect", "connect"]
    with pytest.raises(TransportFailure) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert not info.value.sent and not create_outcome_unknown(info.value)
    assert fake_stack.sandboxes == {}


async def test_no_resource_answer_after_a_lost_reply_stays_unknown(fake_client, fake_stack) -> None:
    """A later no-resource answer (edge_api_not_open) never hides an earlier
    attempt that may have committed."""
    from chutes_sandboxes.client import create_outcome_unknown

    fake_client.max_attempts = 2
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["lost", "503:edge_api_not_open"]
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.error_code == "edge_api_not_open" and info.value.after_unknown
    assert create_outcome_unknown(info.value)


async def test_plain_no_resource_answer_is_known(fake_client, fake_stack) -> None:
    """Negative: a lone no-resource answer stays a known absence (no replay needed). With no
    capacity wait (the direct default is 600 s) it is raised at once."""
    from chutes_sandboxes.client import create_outcome_unknown

    fake_client.capacity_wait_seconds = 0.0
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [
        (503, "capacity_unavailable", False, {})
    ]
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert not info.value.after_unknown and not create_outcome_unknown(info.value)


async def test_replay_refusal_after_its_own_lost_attempt_is_unresolved(
    fake_client, fake_stack
) -> None:
    """For the replay itself: a refusal that follows a lost replay attempt does not
    prove absence."""
    fake_client.max_attempts = 2
    # The replay's first attempt is a 502 the edge answered after forwarding (unknown), its
    # second a no-resource answer: still unresolved.
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = [
        "502:edge_upstream_unavailable",
        "503:capacity_unavailable",
    ]
    outcome = await fake_client.recover_create(dict(CREATE), idempotency_key=new_key())
    assert outcome.view is None and not outcome.resolved


async def test_replay_plain_refusal_proves_absence(fake_client, fake_stack) -> None:
    """Negative: a lone same-key refusal of the replay still proves absence."""
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["503:capacity_unavailable"]
    outcome = await fake_client.recover_create(dict(CREATE), idempotency_key=new_key())
    assert outcome.view is None and outcome.resolved


# ------------------------------------------------------------------------- an unusable success


@pytest.mark.parametrize("step", ["malformed", "noid"])
async def test_create_success_with_an_unusable_body_is_a_delivered_unknown(
    fake_client, fake_stack, step
) -> None:
    """The origin committed the create but its 2xx body is not JSON, or names no
    sandbox. That is a delivered outcome that is unknown (replay needed), never a known absence
    and never an undecodable crash."""
    from chutes_sandboxes import client as client_mod
    from chutes_sandboxes.client import create_outcome_unknown

    before = len(client_mod.CREATED_SANDBOXES)
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = [step]
    key = new_key()
    with pytest.raises(TransportFailure) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=key)
    assert info.value.sent and create_outcome_unknown(info.value)
    assert len(fake_stack.sandboxes) == 1  # the origin did commit
    assert len(client_mod.CREATED_SANDBOXES) == before  # no identity from an unusable body
    # The same-key replay settles it: the sandbox is named, deleted and its flag read.
    outcome = await fake_client.recover_create(dict(CREATE), idempotency_key=key)
    (sbx,) = fake_stack.sandboxes.values()
    assert outcome.resolved and outcome.view["id"] == sbx.id and outcome.deleted and sbx.deleted


async def test_unusable_replay_leaves_the_create_unresolved(fake_client, fake_stack) -> None:
    """Negative: a replay whose success is unusable too proves nothing (scored by callers)."""
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed"]
    outcome = await fake_client.recover_create(dict(CREATE), idempotency_key=new_key())
    assert outcome.view is None and not outcome.resolved


@pytest.mark.parametrize(
    ("view", "usable"),
    [
        ({"id": "sbx-1", "egress": {"candidate_started": False}}, True),
        ({"id": "sbx-1", "egress": {"candidate_started": None}}, True),
        ({"id": "sbx-1"}, True),
        ([], False),
        ({"id": ""}, False),
        ({"id": 7}, False),
        ({"id": "sbx-1", "egress": "agent"}, False),
        ({"id": "sbx-1", "egress": {"candidate_started": 1}}, False),
        ({"id": "sbx-1", "egress": {"candidate_started": "false"}}, False),
    ],
)
def test_sandbox_view_problem_vectors(view, usable) -> None:
    from chutes_sandboxes.client import sandbox_view_problem

    assert (sandbox_view_problem(view) is None) is usable


# ----------------------------------------------------------------------------- cancel order


async def test_replay_without_delete_names_and_records_the_sandbox(fake_client, fake_stack) -> None:
    """A hosted cancel's replay (``delete=False``) names the sandbox and records it for the
    child, which posts ``cancelled`` and then deletes it; it sends no DELETE itself."""
    from chutes_sandboxes import client as client_mod

    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed"]
    key = new_key()
    with pytest.raises(TransportFailure):
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=key)
    outcome = await fake_client.recover_create(dict(CREATE), idempotency_key=key, delete=False)
    (sbx,) = fake_stack.sandboxes.values()
    assert outcome.resolved and outcome.view["id"] == sbx.id and not outcome.deleted
    assert not sbx.deleted and not fake_stack.calls("DELETE", "/v1/sandboxes/{id}")
    assert any(e["sandbox_id"] == sbx.id for e in client_mod.CREATED_SANDBOXES)
    assert outcome.flag is True  # still read (no setup phase: the fake starts it at once)


# -------------------------------------------------------------------- the trial-result timeout


async def test_result_post_waits_out_the_settle_window() -> None:
    """The trial-result POST's client timeout is 150 s (SL-04's 120 s settle wait plus
    30 s); the other routes keep the client's default (negative), and connect stays 10 s."""
    import httpx

    from chutes_sandboxes.client import RESULT_POST_TIMEOUT_SECONDS, SandboxClient
    from chutes_sandboxes.credentials import CredentialHolder

    seen: dict[str, dict] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen[f"{request.method} {request.url.path}"] = dict(request.extensions["timeout"])
        return httpx.Response(200, json={"class": "completed"})

    holder = CredentialHolder()
    holder.set_token("runner-token-synthetic")
    client = SandboxClient(
        "https://sandbox.test", holder=holder, transport=httpx.MockTransport(handler)
    )
    try:
        await client.runner_post_result("run-1", "trial-1", {"class": "completed"})
        await client.runner_put_trial("run-1", "trial-1", {"attempt": 1})
    finally:
        await client.aclose()
    assert RESULT_POST_TIMEOUT_SECONDS == 150.0
    posted = seen["POST /internal/v1/runs/run-1/trials/trial-1/result"]
    assert posted["read"] == posted["write"] == posted["pool"] == 150.0
    assert posted["connect"] == 10.0
    put = seen["PUT /internal/v1/runs/run-1/trials/trial-1"]
    assert put["read"] == 75.0 and put["connect"] == 10.0


# --------------------------------------------------------------------- an undecodable reply


@pytest.mark.parametrize("step", ["badgzip", "badgzip-502"])
async def test_an_undecodable_create_reply_is_resent_under_its_key(
    fake_client, fake_stack, step
) -> None:
    """The origin committed the create, but its reply (or the edge's 502) carries a body its
    Content-Encoding cannot decode. httpx raises DecodingError, which is no TransportError. It is a
    delivered outcome that is unknown: the keyed create is resent under the same key, which names
    the committed sandbox."""
    from chutes_sandboxes import client as client_mod

    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = [step]
    key = new_key()
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key=key)
    (sbx,) = fake_stack.sandboxes.values()
    assert view["id"] == sbx.id
    creates = fake_stack.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and {c["idempotency_key"] for c in creates} == {key}
    assert any(e["sandbox_id"] == sbx.id for e in client_mod.CREATED_SANDBOXES)


async def test_undecodable_create_replies_on_every_attempt_are_a_delivered_unknown(
    fake_client, fake_stack
) -> None:
    """When no attempt's reply can be decoded, the create fails as a delivered
    outcome that is unknown (TransportFailure, sent), which the callers settle by replay."""
    from chutes_sandboxes.client import create_outcome_unknown

    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["badgzip"] * fake_client.max_attempts
    with pytest.raises(TransportFailure) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.sent and create_outcome_unknown(info.value)
    assert len(fake_stack.calls("POST", "/v1/sandboxes")) == fake_client.max_attempts


async def test_an_undecodable_reply_never_resends_an_unkeyed_put(fake_client, fake_stack) -> None:
    """Negative: an undecodable reply is treated like a lost reply, so a request
    that may not be resent after sending is sent once and fails as delivered."""
    sid = await _running(fake_client)
    fake_stack.faults.sequence[("PUT", "/v1/sandboxes/{id}/files")] = ["badgzip"]
    with pytest.raises(TransportFailure) as info:
        await fake_client.file_put(sid, "/tmp/a", b"abc")
    assert info.value.sent
    assert len(fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")) == 1


async def test_a_create_reply_whose_json_is_too_deep_is_a_delivered_unknown(
    fake_client, monkeypatch
) -> None:
    """The same boundary: a create body that the JSON decoder rejects with an error
    other than ValueError (RecursionError for deep nesting) is an unusable reply, not a crash."""
    import httpx

    from chutes_sandboxes.client import SandboxClient

    async def deep(self, *args, **kwargs):
        request = httpx.Request("POST", "https://sandbox.test/v1/sandboxes")
        return httpx.Response(201, content=b"[" * 200_000 + b"]" * 200_000, request=request)

    monkeypatch.setattr(SandboxClient, "request", deep)
    with pytest.raises(TransportFailure) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.sent


# ----------------------------------------------------------------- a cancel during a replay


@pytest.mark.parametrize("cancelled_during_replay", [True, False])
async def test_the_replay_delete_is_decided_after_the_replay(
    fake_client, fake_stack, monkeypatch, cancelled_during_replay
) -> None:
    """A callable ``delete`` is asked once the replay has returned. A cancel
    that lands during the replay leaves the sandbox to the runner child (no DELETE, recorded in
    CREATED_SANDBOXES); without one the replay deletes as before (negative)."""
    import asyncio

    from chutes_sandboxes import client as client_mod
    from tests.fakes import fake_api

    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["malformed"]
    key = new_key()
    with pytest.raises(TransportFailure):
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=key)
    deferred = {"now": False}
    original = fake_api.FaultTransport.handle_async_request

    async def slow_replay(self, request):
        if request.method == "POST" and request.url.path == "/v1/sandboxes":
            deferred["now"] = cancelled_during_replay  # the cancel lands now
            await asyncio.sleep(0.05)
        return await original(self, request)

    monkeypatch.setattr(fake_api.FaultTransport, "handle_async_request", slow_replay)
    asked: list[bool] = []

    def delete_now() -> bool:
        asked.append(deferred["now"])
        return not deferred["now"]

    outcome = await fake_client.recover_create(dict(CREATE), idempotency_key=key, delete=delete_now)
    (sbx,) = fake_stack.sandboxes.values()
    assert asked == [cancelled_during_replay]  # asked once, after the replay
    assert outcome.resolved and outcome.view["id"] == sbx.id
    deletes = fake_stack.calls("DELETE", "/v1/sandboxes/{id}")
    if cancelled_during_replay:
        assert not outcome.deleted and not sbx.deleted and not deletes
        assert any(e["sandbox_id"] == sbx.id for e in client_mod.CREATED_SANDBOXES)
    else:
        assert outcome.deleted and sbx.deleted and len(deletes) == 1


# --------------------------------------------------------------- an undecodable error reply

UNREADABLE = ("deep", "gzip", "utf8", "json")


@pytest.mark.parametrize("kind", UNREADABLE)
@pytest.mark.parametrize("status", [500, 502, 504, 400])
async def test_an_undecodable_error_reply_resends_a_keyed_create_under_its_key(
    fake_client, fake_stack, status, kind
) -> None:
    """The origin committed the create, and the error reply's body cannot be decoded (JSON nested
    past the decoder's bound, a bad Content-Encoding or text encoding, invalid JSON). Its outcome is
    unknown, like a lost reply, so the keyed create is resent under its key and the resend names the
    committed sandbox."""
    from chutes_sandboxes import client as client_mod

    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = [f"unreadable:{status}:{kind}"]
    key = new_key()
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key=key)
    (sbx,) = fake_stack.sandboxes.values()
    assert view["id"] == sbx.id
    creates = fake_stack.calls("POST", "/v1/sandboxes")
    assert len(creates) == 2 and {c["idempotency_key"] for c in creates} == {key}
    assert creates[0]["body"] == creates[1]["body"]
    assert any(e["sandbox_id"] == sbx.id for e in client_mod.CREATED_SANDBOXES)


@pytest.mark.parametrize("kind", UNREADABLE)
async def test_undecodable_error_replies_on_every_attempt_are_a_delivered_unknown(
    fake_client, fake_stack, kind
) -> None:
    """No attempt's error reply can be decoded, so the create fails as a delivered
    outcome that is unknown, never a known refusal and never a raw decoder error."""
    from chutes_sandboxes.client import create_outcome_unknown

    steps = [f"unreadable:500:{kind}"] * fake_client.max_attempts
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = steps
    with pytest.raises((ApiError, TransportFailure)) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert create_outcome_unknown(info.value)
    if isinstance(info.value, ApiError):
        assert info.value.after_unknown and not info.value.retryable
    assert len(fake_stack.calls("POST", "/v1/sandboxes")) == fake_client.max_attempts


async def test_an_undecodable_4xx_is_never_a_known_refusal(fake_client, fake_stack) -> None:
    """An error reply too: a 4xx whose body cannot be decoded may come after a commit,
    so the create's outcome is unknown and its replay cannot prove absence; a readable 4xx
    envelope is still a known refusal (negative)."""
    from chutes_sandboxes.client import create_outcome_unknown

    steps = ["unreadable:400:json"] * fake_client.max_attempts
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = steps
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.status == 400 and create_outcome_unknown(info.value)
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["400:invalid_request"]
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.error_code == "invalid_request" and not create_outcome_unknown(info.value)


@pytest.mark.parametrize("kind", ["deep", "utf8", "json"])
async def test_an_undecodable_error_reply_never_resends_an_unkeyed_put(
    fake_client, fake_stack, kind
) -> None:
    """Negative: an undecodable error reply is resent only where the resend rules allow, so an
    unkeyed PUT is sent once and fails as a delivered unknown."""
    sid = await _running(fake_client)
    fake_stack.faults.sequence[("PUT", "/v1/sandboxes/{id}/files")] = [f"unreadable:500:{kind}"]
    with pytest.raises(ApiError) as info:
        await fake_client.file_put(sid, "/tmp/a", b"abc")
    assert info.value.status == 500 and info.value.after_unknown
    assert len(fake_stack.calls("PUT", "/v1/sandboxes/{id}/files")) == 1


@pytest.mark.parametrize("kind", ["deep", "utf8", "json"])
async def test_an_undecodable_success_body_is_a_delivered_unknown(
    fake_client, fake_stack, kind
) -> None:
    """A success too: a 2xx body the decoder rejects on any route is a delivered
    outcome that is unknown (TransportFailure, sent), never a raw RecursionError or decoder
    error past the client."""
    sid = await _running(fake_client)
    fake_stack.faults.sequence[("GET", "/v1/sandboxes/{id}")] = [f"unreadable:origin:{kind}"]
    with pytest.raises(TransportFailure) as info:
        await fake_client.get_sandbox(sid)
    assert info.value.sent
    fake_stack.faults.sequence[("PUT", "/v1/sandboxes/{id}/files")] = [f"unreadable:origin:{kind}"]
    with pytest.raises(TransportFailure) as info:
        await fake_client.file_put(sid, "/tmp/a", b"abc")
    assert info.value.sent


# ----------------------------------------------------------------------------- unusable views

VIEW = {
    "id": "sbx-1",
    "state": "running",
    "error": None,
    "egress": {"phase": "agent", "revision": 1, "candidate_started": True},
    "attestation": {"state": "verified"},
    "transcript": {"state": "open", "records": 2},
}


@pytest.mark.parametrize(
    ("view", "usable"),
    [
        (VIEW, True),
        ({**VIEW, "egress": {**VIEW["egress"], "candidate_started": None}}, True),
        ({**VIEW, "egress": {**VIEW["egress"], "candidate_started": False}}, True),
        ({"id": "sbx-1", "state": "starting"}, True),  # no egress: the flag stays unknown
        ({**VIEW, "egress": None, "error": None, "transcript": None}, True),
        ([], False),
        (None, False),
        ("running", False),
        (7, False),
        ({**VIEW, "egress": []}, False),
        ({**VIEW, "egress": "agent"}, False),
        ({**VIEW, "egress": {**VIEW["egress"], "candidate_started": "false"}}, False),
        ({**VIEW, "egress": {**VIEW["egress"], "candidate_started": 0}}, False),
        ({**VIEW, "egress": {**VIEW["egress"], "candidate_started": []}}, False),
        ({**VIEW, "egress": {**VIEW["egress"], "revision": "1"}}, False),
        ({**VIEW, "egress": {**VIEW["egress"], "revision": True}}, False),
        ({**VIEW, "egress": {**VIEW["egress"], "phase": ["agent"]}}, False),
        ({**VIEW, "transcript": "complete"}, False),
        ({**VIEW, "transcript": {"state": "complete", "records": "3"}}, False),
        ({**VIEW, "attestation": ["verified"]}, False),
        ({**VIEW, "error": "start_timeout"}, False),
    ],
)
def test_read_view_problem_vectors(view, usable) -> None:
    """A view that decodes but lacks the shape its readers act on is unusable; a
    well-formed view (null or absent parts included) is not."""
    from chutes_sandboxes.client import read_view_problem

    assert (read_view_problem(view) is None) is usable


@pytest.mark.parametrize(
    "kind", ["list", "null", "string", "number", "egress", "flag", "transcript"]
)
async def test_an_unusable_sandbox_view_is_a_delivered_unknown(
    fake_client, fake_stack, kind
) -> None:
    """A GET of a sandbox's view whose body decodes but is no usable view (a non-object, a malformed
    egress, candidate_started or transcript) raises TransportFailure with ``sent`` from every view
    reader, never a raw AttributeError or TypeError ([] and null are no view)."""
    sid = await _running(fake_client)
    fake_stack.faults.unusable_view = kind
    for read in (
        lambda: fake_client.get_sandbox(sid),
        lambda: fake_client.wait_running(sid, budget_seconds=5),
        lambda: fake_client.wait_terminal(sid, budget_seconds=5, poll_seconds=0.01),
    ):
        with pytest.raises(TransportFailure) as info:
            await read()
        assert info.value.sent
    fake_stack.faults.unusable_view = None
    assert (await fake_client.get_sandbox(sid))["id"] == sid  # negative: a usable view reads


@pytest.mark.parametrize(
    "reply",
    [
        b"[]",
        b"null",
        b'{"phase": "agent", "revision": 2, "candidate_started": "true"}',
        b'{"phase": "agent", "revision": null, "candidate_started": true}',
        b'{"phase": "agent", "revision": 2, "candidate_started": true, "records": [1]}',
    ],
)
async def test_an_unusable_advance_reply_is_a_delivered_unknown(
    fake_client, fake_stack, monkeypatch, reply
) -> None:
    """An egress/advance reply is the egress state the start flag is read from; one
    without that shape is a delivered unknown (TransportFailure, sent)."""
    import httpx

    from chutes_sandboxes.plans import make_plan
    from tests.fakes.fake_api import FaultTransport

    view = await fake_client.create_sandbox(
        {**CREATE, "egress": make_plan([], [], None)}, idempotency_key=new_key()
    )
    sid = view["id"]
    view = await fake_client.wait_running(sid, budget_seconds=30)
    original = FaultTransport.handle_async_request

    async def unusable_advance(self, request):
        response = await original(self, request)
        if request.url.path.endswith("/egress/advance"):
            await response.aread()
            return httpx.Response(
                200, headers={"content-type": "application/json"}, content=reply, request=request
            )
        return response

    monkeypatch.setattr(FaultTransport, "handle_async_request", unusable_advance)
    with pytest.raises(TransportFailure) as info:
        await fake_client.advance(
            sid, "agent", if_revision=view["egress"]["revision"], idempotency_key=new_key()
        )
    assert info.value.sent
    assert fake_stack.sandboxes[sid].candidate_started is True  # the origin did advance


# -------------------------------------------------------------------- parallel trials


@pytest.mark.parametrize(
    ("status", "code"), [(429, "sandbox_quota_exceeded"), (503, "capacity_unavailable")]
)
async def test_a_create_refused_at_capacity_is_sent_again_under_its_key(
    fake_client, fake_stack, monkeypatch, status, code
) -> None:
    """The runner's create refused at capacity, beyond the request's own resends, is sent
    again with the same key and body until a member is free (pre-start)."""
    fake_client.capacity_wait_seconds = 60.0
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [(status, code, True, {})] * 12
    view = await fake_client.create_sandbox(dict(CREATE), idempotency_key="k-capacity")
    creates = fake_stack.calls("POST", "/v1/sandboxes")
    assert len(creates) == 13 and {c["idempotency_key"] for c in creates} == {"k-capacity"}
    assert list(fake_stack.sandboxes) == [view["id"]]


async def test_capacity_refusals_are_raised_when_no_wait_is_left(fake_client, fake_stack) -> None:
    """With a wait of 0 the refusal is raised after the request's own resends."""
    fake_client.capacity_wait_seconds = 0.0
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [
        (503, "capacity_unavailable", True, {})
    ] * 12
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.error_code == "capacity_unavailable"
    assert len(fake_stack.calls("POST", "/v1/sandboxes")) == fake_client.max_attempts


@pytest.mark.parametrize(
    ("status", "code", "calls"),
    [(429, "sandbox_quota_exceeded", 5), (503, "capacity_unavailable", 1)],
)
async def test_a_replay_refused_at_capacity_never_waits(
    fake_client, fake_stack, monkeypatch, status, code, calls
) -> None:
    """A run-owned same-key replay refused at capacity, the member cap reached (429) or no member
    free (503), proves the create left nothing, so the trial stays pre-start (the hosted counterpart
    of the console case below). It is never sent again for capacity, so a replay never makes a
    sandbox later. The first answer that no member is free settles it."""
    fake_client.capacity_wait_seconds = 60.0
    fake_client.max_attempts = 5
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [(status, code, True, {})] * 12
    outcome = await fake_client.recover_create(dict(RUN_CREATE), idempotency_key=new_key())
    assert outcome.view is None and outcome.resolved and outcome.flag is False
    assert len(fake_stack.calls("POST", "/v1/sandboxes")) == calls
    assert fake_stack.sandboxes == {}


async def test_a_console_replay_refused_at_the_member_cap_stays_unresolved(
    fake_client, fake_stack
) -> None:
    """A console create committed and its reply was lost; its same-key
    replay is refused at the member cap. The API reads a console create's key only before the cap,
    so the overlapping original may hold the last member: the 429 proves nothing and the
    outcome stays unresolved (scored), never absent (pre-start)."""
    from chutes_sandboxes.errors import UNSET

    fake_client.max_attempts = 1
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["lost", "429:sandbox_quota_exceeded"]
    key = new_key()
    with pytest.raises(TransportFailure) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=key)
    assert info.value.sent
    outcome = await fake_client.recover_create(dict(CREATE), idempotency_key=key)
    assert outcome.view is None and not outcome.resolved and outcome.flag is UNSET
    assert len(fake_stack.sandboxes) == 1  # the original did commit


async def test_a_capacity_refusal_after_an_unknown_attempt_is_not_waited_on(
    fake_client, fake_stack, monkeypatch
) -> None:
    """A refusal that follows an attempt whose outcome is unknown goes to the caller's replay,
    never into the capacity wait."""
    fake_client.capacity_wait_seconds = 60.0
    key = ("POST", "/v1/sandboxes")
    fake_stack.faults.sequence[key] = ["lost", "503:capacity_unavailable"]
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.error_code == "capacity_unavailable" and info.value.after_unknown
    # The edge's refusal never reached the origin; nothing was sent after it.
    assert fake_stack.faults.sequence[key] == [] and len(fake_stack.calls(*key)) == 1


# ------------------------------------------------------- the direct-mode capacity wait


def _clocked_client(fake_stack, **kwargs):
    """A client with one send per request and a patched clock that its sleeps advance."""
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    now = [1000.0]
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=fake_stack.transport(),
        sleep=sleep,
        clock=lambda: now[0],
        max_attempts=1,
        **kwargs,
    )
    return client, sleeps


async def test_two_capacity_refusals_then_success_make_one_sandbox(fake_stack) -> None:
    """Direct default (600 s): two refusals at capacity, then success -> one sandbox, the same
    Idempotency-Key on all three sends, one poll interval (10 s) between them."""
    client, sleeps = _clocked_client(fake_stack)
    assert client.capacity_wait_seconds == 600.0
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [
        (503, "capacity_unavailable", True, {}),
        (429, "sandbox_quota_exceeded", True, {}),
    ]
    view = await client.create_sandbox(dict(CREATE), idempotency_key="k-wait")
    creates = fake_stack.calls("POST", "/v1/sandboxes")
    assert len(creates) == 3 and {c["idempotency_key"] for c in creates} == {"k-wait"}
    assert list(fake_stack.sandboxes) == [view["id"]]
    assert sleeps == [10.0, 10.0]


async def test_the_wait_is_bounded_on_the_clock(fake_stack) -> None:
    client, sleeps = _clocked_client(fake_stack, capacity_wait_seconds=25)
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [
        (503, "capacity_unavailable", True, {})
    ] * 10
    with pytest.raises(ApiError) as info:
        await client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.error_code == "capacity_unavailable"
    assert sleeps == [10.0, 10.0, 5.0] and len(fake_stack.calls("POST", "/v1/sandboxes")) == 4
    assert fake_stack.sandboxes == {}


async def test_a_create_at_the_sites_cap_waits_until_a_sandbox_has_ended(fake_stack) -> None:
    """The site's own refusal of a 17th sandbox: sent again under the same key every 10 s, and
    raised as it came once the wait is over."""
    client, sleeps = _clocked_client(fake_stack, capacity_wait_seconds=25)
    key = ("POST", "/v1/sandboxes")
    fake_stack.faults.status_once[key] = [(429, "account_sandbox_cap", True, {})] * 2
    view = await client.create_sandbox(dict(CREATE), idempotency_key="k-cap")
    assert {c["idempotency_key"] for c in fake_stack.calls(*key)} == {"k-cap"}
    assert list(fake_stack.sandboxes) == [view["id"]] and sleeps == [10.0, 10.0]

    fake_stack.faults.status_once[key] = [(429, "account_sandbox_cap", True, {})] * 9
    with pytest.raises(ApiError) as info:
        await client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert (info.value.status, info.value.error_code) == (429, "account_sandbox_cap")
    assert sleeps[2:] == [10.0, 10.0, 5.0] and len(fake_stack.sandboxes) == 1


@pytest.mark.parametrize("body", [CREATE, RUN_CREATE])
async def test_the_sites_cap_on_a_replay_proves_nothing(fake_client, fake_stack, body) -> None:
    """The site counts before it passes the replay on, so the sandbox may exist."""
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["429:account_sandbox_cap"]
    outcome = await fake_client.recover_create(dict(body), idempotency_key=new_key())
    assert outcome.view is None and not outcome.resolved


async def test_a_balance_that_cannot_be_read_made_nothing(fake_client, fake_stack) -> None:
    from chutes_sandboxes.client import create_outcome_unknown

    key = ("POST", "/v1/sandboxes")
    fake_stack.faults.status_once[key] = [(503, "chutes_balance_unavailable", True, {})] * 9
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.error_code == "chutes_balance_unavailable" and info.value.retryable
    assert not create_outcome_unknown(info.value)
    assert len(fake_stack.calls(*key)) == fake_client.max_attempts


async def test_a_bound_of_zero_raises_at_once(fake_stack) -> None:
    client, sleeps = _clocked_client(fake_stack, capacity_wait_seconds=0)
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [
        (503, "capacity_unavailable", True, {})
    ]
    with pytest.raises(ApiError):
        await client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert sleeps == [] and len(fake_stack.calls("POST", "/v1/sandboxes")) == 1


# ---------------------------------------------- an export still being built (client 0.4.4)
# The API builds an export at its first request once final, in a build worker; a request whose
# build is not done within its wait, or that finds the build queue full, is answered 503
# ``evidence_building`` (retryable, Retry-After) and the build goes on.


def _building(retry_after: str) -> tuple[int, str, bool, dict]:
    return (503, "evidence_building", True, {"Retry-After": retry_after})


async def test_an_export_still_being_built_is_fetched_again_after_its_retry_after(
    fake_client, fake_stack
) -> None:
    """``evidence_building`` is a known, retryable code (client 0.4.4): the export's GET is sent
    again after each Retry-After (queue full, then still building) and returns the export's bytes;
    0.4.3 knew no such code and raised it at once."""
    from chutes_sandboxes.client import KNOWN_CODES

    assert "evidence_building" in KNOWN_CODES
    run_id = "run-building"
    fake_stack.public_runs[run_id] = {
        "id": run_id,
        "body": {},
        "view": {},
        "trials": [],
        "bundle": b"the export's bytes",
        "polls": 0,
        "finish_phases": [],
    }
    key = ("GET", "/v1/runs/{id}/evidence")
    fake_stack.faults.status_once[key] = [_building("3"), _building("5")]
    response = await fake_client.request("GET", f"/v1/runs/{run_id}/evidence")
    assert response.content == b"the export's bytes"
    assert len(fake_stack.calls(*key)) == 3
    assert [s for s in fake_client.sleeps if s >= 3][:2] == [3.0, 5.0]


async def test_an_export_still_being_built_past_the_attempts_is_raised_retryable(
    fake_client, fake_stack
) -> None:
    """Past the client's attempts the refusal reaches the caller as it came: retryable, with its
    Retry-After, so the caller can fetch it again later."""
    run_id = "run-still-building"
    fake_stack.public_runs[run_id] = {
        "id": run_id,
        "body": {},
        "view": {},
        "trials": [],
        "bundle": b"x",
        "polls": 0,
        "finish_phases": [],
    }
    key = ("GET", "/v1/runs/{id}/evidence")
    fake_stack.faults.status_once[key] = [_building("2")] * fake_client.max_attempts
    with pytest.raises(ApiError) as info:
        await fake_client.request("GET", f"/v1/runs/{run_id}/evidence")
    assert info.value.error_code == "evidence_building" and info.value.retryable
    assert info.value.retry_after == "2"
    assert len(fake_stack.calls(*key)) == fake_client.max_attempts


# ----------------------------------------------------- the request rate limit (429 rate_limited)
# The API refuses before the route runs: nothing forwarded, recorded or created, and no idempotency
# row (the fake's scripted status answers before its key lookup too). Retry-After names the
# whole seconds until the request fits (at least 1).


def _rate_limited(retry_after: str | None = "7") -> tuple[int, str, bool, dict]:
    return (429, "rate_limited", True, {} if retry_after is None else {"Retry-After": retry_after})


async def test_a_rate_limited_request_is_sent_again_after_its_retry_after(
    fake_client, fake_stack
) -> None:
    """``rate_limited`` is a known, retryable code: any request is sent again, honouring
    ``Retry-After`` (an unknown code would be raised at once, non-retryable)."""
    from chutes_sandboxes.client import KNOWN_CODES

    assert "rate_limited" in KNOWN_CODES
    sid = await _running(fake_client)
    fake_stack.faults.status_once[("POST", "/v1/sandboxes/{id}/exec")] = [_rate_limited("3")]
    result = await fake_client.exec(sid, ["bash", "-c", "echo hi"], timeout_seconds=30)
    assert result["stdout"] == "hi\n" and any(s >= 3 for s in fake_client.sleeps)
    assert len(fake_stack.calls("POST", "/v1/sandboxes/{id}/exec")) == 2


async def test_a_rate_limited_create_waits_its_retry_after_and_is_sent_again(fake_stack) -> None:
    """Past the request's own resends, the create's capacity loop treats ``rate_limited`` as a
    pre-start refusal: it sends the same body and key again after each ``Retry-After`` (7 s,
    not the 10 s capacity poll), within the capacity wait, and one sandbox results."""
    client, sleeps = _clocked_client(fake_stack, capacity_wait_seconds=60)
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [_rate_limited("7")] * 2
    view = await client.create_sandbox(dict(CREATE), idempotency_key="k-rate")
    creates = fake_stack.calls("POST", "/v1/sandboxes")
    assert len(creates) == 3 and {c["idempotency_key"] for c in creates} == {"k-rate"}
    assert list(fake_stack.sandboxes) == [view["id"]]
    assert sleeps == [7.0, 7.0]


async def test_a_rate_limit_past_the_wait_left_is_a_pre_start_refusal(fake_stack) -> None:
    """A ``Retry-After`` beyond the capacity wait left is never sent early: the refusal is raised
    at once, known (no replay needed), and nothing exists; without ``Retry-After`` the loop polls
    every 10 s up to the wait."""
    from chutes_sandboxes.client import create_outcome_unknown

    client, sleeps = _clocked_client(fake_stack, capacity_wait_seconds=5)
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [_rate_limited("7")] * 3
    with pytest.raises(ApiError) as info:
        await client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.error_code == "rate_limited" and info.value.retry_after == "7"
    assert not info.value.after_unknown and not create_outcome_unknown(info.value)
    assert sleeps == [] and len(fake_stack.calls("POST", "/v1/sandboxes")) == 1
    assert fake_stack.sandboxes == {}

    client, sleeps = _clocked_client(fake_stack, capacity_wait_seconds=15)
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [_rate_limited(None)] * 5
    with pytest.raises(ApiError):
        await client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert sleeps == [10.0, 5.0] and fake_stack.sandboxes == {}


async def test_a_rate_limit_after_an_unknown_attempt_is_not_waited_on(fake_client, fake_stack):
    """As for capacity: a refusal after an attempt whose outcome is unknown goes to
    the caller's replay, never into the wait."""
    fake_client.capacity_wait_seconds = 60.0
    fake_client.max_attempts = 2
    key = ("POST", "/v1/sandboxes")
    fake_stack.faults.sequence[key] = ["lost"]
    fake_stack.faults.status_once[key] = [_rate_limited("1")] * 3
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert info.value.error_code == "rate_limited" and info.value.after_unknown
    assert len(fake_stack.calls(*key)) == 2


async def test_a_rate_limited_replay_leaves_the_create_unresolved(fake_client, fake_stack) -> None:
    """A console create committed and its reply was lost; its same-key replay is refused at the rate
    limit. The API refuses that before the route runs, so the replay's key was never read and the
    refusal says nothing about the original: the outcome stays unresolved (scored), never absent
    (pre-start), and the committed sandbox is not forgotten as absent."""
    from chutes_sandboxes.client import _ABSENT_ON_REPLAY
    from chutes_sandboxes.errors import UNSET

    assert "rate_limited" not in _ABSENT_ON_REPLAY
    fake_client.max_attempts = 1
    key = ("POST", "/v1/sandboxes")
    fake_stack.faults.sequence[key] = ["lost"]
    create_key = new_key()
    with pytest.raises(TransportFailure) as info:
        await fake_client.create_sandbox(dict(CREATE), idempotency_key=create_key)
    assert info.value.sent and len(fake_stack.sandboxes) == 1  # the original did commit
    fake_stack.faults.status_once[key] = [_rate_limited("1")]
    outcome = await fake_client.recover_create(dict(CREATE), idempotency_key=create_key)
    assert outcome.view is None and not outcome.resolved and outcome.flag is UNSET
    for body in (dict(CREATE), dict(RUN_CREATE)):
        fake_stack.faults.status_once[key] = [_rate_limited("1")]
        outcome = await fake_client.recover_create(body, idempotency_key=new_key())
        assert not outcome.resolved


def test_the_wait_setting_sources_and_precedence(fake_stack, monkeypatch) -> None:
    from chutes_sandboxes import client as client_mod
    from chutes_sandboxes.client import SandboxClient

    def make(environ=None, **kw):
        return SandboxClient("https://x.test", environ=environ or {}, **kw)

    assert make().capacity_wait_seconds == 600.0
    assert make({"CHUTES_SANDBOX_CAPACITY_WAIT": "30"}).capacity_wait_seconds == 30.0
    client_mod.set_capacity_wait(45)
    assert make({"CHUTES_SANDBOX_CAPACITY_WAIT": "30"}).capacity_wait_seconds == 45.0  # setter
    assert make(capacity_wait_seconds=5).capacity_wait_seconds == 5.0  # the client's own value
    client_mod.set_capacity_wait(None)
    monkeypatch.setenv("CHUTES_SANDBOX_CAPACITY_WAIT", "120")
    assert SandboxClient("https://x.test").capacity_wait_seconds == 120.0  # read at construction


@pytest.mark.parametrize("value", ["3601", "-1", "ten", "nan", "inf"])
async def test_an_out_of_range_variable_is_refused_before_any_request(fake_stack, value) -> None:
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    with pytest.raises(ValueError, match="CHUTES_SANDBOX_CAPACITY_WAIT"):
        SandboxClient(
            "https://sandbox.test",
            environ={"CHUTES_SANDBOX_TOKEN": PASSWORD, "CHUTES_SANDBOX_CAPACITY_WAIT": value},
            transport=fake_stack.transport(),
        )
    assert fake_stack.requests == []


@pytest.mark.parametrize("value", [3601, -0.5, True, "x"])
def test_the_setter_and_the_client_value_are_checked(value) -> None:
    from chutes_sandboxes import client as client_mod
    from chutes_sandboxes.client import SandboxClient

    with pytest.raises(ValueError):
        client_mod.set_capacity_wait(value)
    with pytest.raises(ValueError):
        SandboxClient("https://x.test", environ={}, capacity_wait_seconds=value)
    for ok in (0, 3600, "1.5"):
        client_mod.set_capacity_wait(ok)
    client_mod.set_capacity_wait(None)


# ----------------------------------------------------------------------- background processes

PROCESSES = "/v1/sandboxes/{id}/processes"


async def _log_text(fake_stack, sid: str, path: str, expected: str) -> str:
    """The process log once it holds ``expected`` (the fake runs the process for real)."""
    import anyio

    text = ""
    with anyio.fail_after(30):
        while expected not in text:
            await anyio.sleep(0.05)
            target = fake_stack.sandboxes[sid].root / path.lstrip("/")
            text = target.read_text() if target.exists() else ""
    return text


async def _finished(fake_stack, sid: str, process_id: str) -> dict:
    """The process's outcome once it has exited. A test never ends while a process it started
    is still being spawned (the fake's subprocess must not outlive the test's loop)."""
    import anyio

    entry = fake_stack.sandboxes[sid].processes[process_id]
    with anyio.fail_after(30):
        while not entry["task"].done():
            await anyio.sleep(0.05)
    return entry["result"]


async def test_start_process_sends_argv_env_cwd_user_and_log_path(fake_client, fake_stack) -> None:
    import json

    sid = await _running(fake_client)
    key = new_key()
    argv = ["sh", "-c", 'echo "$GREETING from $(pwd)"; echo err >&2']
    started = await fake_client.start_process(
        sid,
        argv,
        idempotency_key=key,
        cwd="/app",
        env={"GREETING": "hello"},
        user="root",
        log_path="/app/bg.log",
    )
    posts = fake_stack.calls("POST", PROCESSES)
    assert len(posts) == 1
    assert posts[0]["path"] == f"/v1/sandboxes/{sid}/processes"
    assert posts[0]["idempotency_key"] == key
    assert json.loads(posts[0]["body"]) == {
        "argv": argv,
        "cwd": "/app",
        "user": "root",
        "log_path": "/app/bg.log",
        "env": {"GREETING": "hello"},
    }
    assert started["process_id"] in fake_stack.sandboxes[sid].processes
    assert set(started["records"]) == {"accept_seq", "outcome_seq"}
    # sandboxd appends the process's stdout and stderr to log_path.
    assert (await _finished(fake_stack, sid, started["process_id"]))["exit_code"] == 0
    assert await _log_text(fake_stack, sid, "/app/bg.log", "err\n") == "hello from /app\nerr\n"


async def test_a_background_log_grows_while_its_process_runs(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    log = fake_stack.sandboxes[sid].root / "tmp/bg.log"
    started = await fake_client.start_process(
        sid,
        ["sh", "-c", "echo one; while [ ! -e /tmp/go ]; do sleep 0.05; done; echo two >&2"],
        idempotency_key=new_key(),
        log_path="/tmp/bg.log",
    )
    async with asyncio.timeout(20):
        while not log.exists() or log.read_bytes() != b"one\n":
            await asyncio.sleep(0.02)
        assert (await fake_client.process(sid, started["process_id"]))["state"] == "running"
        fake_stack.write_file(sid, "/tmp/go", b"")
        while (await fake_client.process(sid, started["process_id"]))["state"] == "running":
            await asyncio.sleep(0.02)
    assert log.read_bytes() == b"one\ntwo\n"


async def test_a_command_has_no_standard_input(fake_client) -> None:
    sid = await _running(fake_client)
    result = await fake_client.exec(sid, ["cat"], timeout_seconds=30)
    assert (result["exit_code"], result["stdout"], result["timed_out"]) == (0, "", False)


async def test_a_stat_names_its_records_and_a_view_its_times(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    records = (await fake_client.stat(sid, "/tmp"))["records"]
    assert records["outcome_seq"] == records["accept_seq"] + 1 == fake_stack.sandboxes[sid].head
    view = await fake_client.get_sandbox(sid)
    started, ends = (
        datetime.datetime.fromisoformat(view[name])
        for name in ("started_at", "lifetime_deadline_at")
    )
    assert abs((ends - started).total_seconds() - 7200) <= 1 and view["ended_at"] is None
    await fake_client.delete_sandbox(sid)
    gone = await fake_client.get_sandbox(sid)
    assert (gone["state"], gone["ended_at"]) == ("closing", None)
    fake_stack.sandboxes[sid].removed_at = 0
    gone = await fake_client.get_sandbox(sid)
    assert gone["state"] == "closed" and gone["ended_at"] >= view["started_at"]


async def test_start_process_omits_unset_fields(fake_client, fake_stack) -> None:
    import json

    sid = await _running(fake_client)
    started = await fake_client.start_process(sid, ["true"], idempotency_key=new_key(), env={})
    (post,) = fake_stack.calls("POST", PROCESSES)
    assert json.loads(post["body"]) == {"argv": ["true"]}
    assert (await _finished(fake_stack, sid, started["process_id"]))["exit_code"] == 0


async def test_a_lost_start_process_reply_is_resent_under_its_key(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.drop_reply_once[("POST", PROCESSES)] = 1
    key = new_key()
    started = await fake_client.start_process(
        sid, ["sh", "-c", "echo once"], idempotency_key=key, log_path="/app/once.log"
    )
    posts = fake_stack.calls("POST", PROCESSES)
    assert [p["idempotency_key"] for p in posts] == [key, key]
    processes = fake_stack.sandboxes[sid].processes
    started_here = [pid for pid in processes if pid.startswith("proc-")]
    assert started_here == [started["process_id"]]  # one process, named by the replayed reply
    assert (await _finished(fake_stack, sid, started["process_id"]))["exit_code"] == 0
    assert await _log_text(fake_stack, sid, "/app/once.log", "once\n") == "once\n"
    with pytest.raises(ApiError) as info:  # the key names that body only
        await fake_client.start_process(sid, ["false"], idempotency_key=key)
    assert info.value.error_code == "idempotency_key_reused"


async def test_a_start_process_refusal_is_raised_with_its_code(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    fake_stack.faults.status_once[("POST", PROCESSES)] = [(409, "sandbox_not_running", False, {})]
    with pytest.raises(ApiError) as info:
        await fake_client.start_process(sid, ["true"], idempotency_key=new_key())
    assert info.value.status == 409 and info.value.error_code == "sandbox_not_running"
    assert not [pid for pid in fake_stack.sandboxes[sid].processes if pid.startswith("proc-")]


async def test_kill_deletes_the_process_by_its_id(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    started = await fake_client.start_process(
        sid, ["sh", "-c", "sleep 30"], idempotency_key=new_key()
    )
    pid = started["process_id"]
    entry = fake_stack.sandboxes[sid].processes[pid]
    await fake_client.kill(sid, pid)
    (delete,) = fake_stack.calls("DELETE", "/v1/sandboxes/{id}/processes/{id}")
    assert delete["path"] == f"/v1/sandboxes/{sid}/processes/{pid}"
    assert entry.get("killed") is True
    await fake_client.kill(sid, "proc-gone")  # an unknown process is already gone: no raise
    assert len(fake_stack.calls("DELETE", "/v1/sandboxes/{id}/processes/{id}")) == 2


async def test_a_process_start_refused_too_many_operations_is_sent_again_under_its_key(
    fake_client, fake_stack
) -> None:
    """429 ``too_many_operations`` refuses a background process start before any record (32 live
    processes, or 16 operations in flight) and is retryable: the start is sent again under the same
    Idempotency-Key, honouring ``Retry-After``, and starts one process."""
    sid = await _running(fake_client)
    fake_stack.faults.status_once[("POST", PROCESSES)] = [
        (429, "too_many_operations", True, {"Retry-After": "2"})
    ]
    key = new_key()
    started = await fake_client.start_process(sid, ["true"], idempotency_key=key)
    assert [p["idempotency_key"] for p in fake_stack.calls("POST", PROCESSES)] == [key, key]
    assert 2 in fake_client.sleeps
    assert [pid for pid in fake_stack.sandboxes[sid].processes if pid.startswith("proc-")] == [
        started["process_id"]
    ]
    await _finished(fake_stack, sid, started["process_id"])


# ---------------------------------------------------------------- background process output

PROCESS = "/v1/sandboxes/{id}/processes/{id}"
OUTPUTS = "/v1/sandboxes/{id}/outputs/{id}"


async def test_the_process_view_names_the_streams_sandboxd_captured(fake_client, fake_stack):
    """``process`` reads ``GET .../processes/{id}``; once the process has exited with both
    streams stored, ``stored_process`` returns that view and each stream's bytes are read by
    digest at the outputs route."""
    sid = await _running(fake_client)
    started = await fake_client.start_process(
        sid, ["sh", "-c", "echo out; echo err >&2; exit 3"], idempotency_key=new_key()
    )
    await _finished(fake_stack, sid, started["process_id"])
    view = await fake_client.process(sid, started["process_id"])
    assert view["state"] == "exited" and view["outputs_stored"] is True
    assert view["exit"]["exit_code"] == 3 and view["exit"]["status"] == "exited"
    assert view["records"]["exit_seq"] > view["records"]["start_seq"]
    assert await fake_client.stored_process(sid, started["process_id"]) == view
    stdout, stderr = view["exit"]["stdout"], view["exit"]["stderr"]
    assert stdout["sha256"] == hashlib.sha256(b"out\n").hexdigest()
    assert await fake_client.outputs(sid, stdout["sha256"]) == b"out\n"
    assert await fake_client.outputs(sid, stderr["sha256"]) == b"err\n"


async def test_a_running_process_has_no_stored_output(fake_client, fake_stack) -> None:
    sid = await _running(fake_client)
    started = await fake_client.start_process(
        sid, ["sh", "-c", "sleep 30"], idempotency_key=new_key()
    )
    try:
        view = await fake_client.process(sid, started["process_id"])
        assert view["state"] == "running" and view["exit"] is None
        assert not view["outputs_stored"]
        assert await fake_client.stored_process(sid, started["process_id"]) is None
        assert len(fake_stack.calls("GET", PROCESS)) == 2 and fake_client.sleeps == []
    finally:  # no process outlives the test's loop
        await fake_client.kill(sid, started["process_id"])
    killed = await fake_client.process(sid, started["process_id"])
    assert killed["state"] == "exited" and killed["exit"]["status"] == "killed"


@pytest.mark.parametrize(("unstored", "stored"), [(1, True), (2, True), (3, False)])
async def test_unstored_streams_are_read_again_later(
    fake_client, fake_stack, unstored, stored
) -> None:
    """``outputs_stored`` false for an exited process (its streams not yet read from the TD,
    or the sandbox's operation slots taken) may turn true on a later read of the view: it is
    read again, ``PROCESS_VIEW_POLL_SECONDS`` apart, up to ``PROCESS_VIEW_READS`` reads."""
    from chutes_sandboxes.client import PROCESS_VIEW_POLL_SECONDS, PROCESS_VIEW_READS

    sid = await _running(fake_client)
    started = await fake_client.start_process(sid, ["true"], idempotency_key=new_key())
    await _finished(fake_stack, sid, started["process_id"])
    fake_stack.faults.process_outputs_unstored = unstored
    view = await fake_client.stored_process(sid, started["process_id"])
    assert (view is not None) is stored
    reads = min(unstored + 1, PROCESS_VIEW_READS)
    assert len(fake_stack.calls("GET", PROCESS)) == reads
    assert fake_client.sleeps == [PROCESS_VIEW_POLL_SECONDS] * (reads - 1)


async def test_poll_process_returns_the_last_view_it_read(fake_client, fake_stack) -> None:
    """``poll_process`` is ``stored_process``'s loop with the last view
    returned, so a caller can tell streams that stayed unstored over the reads from a process
    that still runs. ``reads=1`` reads the view once, without waiting."""
    from chutes_sandboxes.client import PROCESS_VIEW_POLL_SECONDS, PROCESS_VIEW_READS

    sid = await _running(fake_client)
    started = await fake_client.start_process(sid, ["true"], idempotency_key=new_key())
    await _finished(fake_stack, sid, started["process_id"])
    fake_stack.faults.process_outputs_unstored = PROCESS_VIEW_READS + 1
    view = await fake_client.poll_process(sid, started["process_id"])
    assert view["state"] == "exited" and view["outputs_stored"] is False
    assert len(fake_stack.calls("GET", PROCESS)) == PROCESS_VIEW_READS
    assert fake_client.sleeps == [PROCESS_VIEW_POLL_SECONDS] * (PROCESS_VIEW_READS - 1)
    once = await fake_client.poll_process(sid, started["process_id"], reads=1)
    assert once["outputs_stored"] is False  # the fault's last unstored answer
    assert len(fake_stack.calls("GET", PROCESS)) == PROCESS_VIEW_READS + 1
    assert len(fake_client.sleeps) == PROCESS_VIEW_READS - 1
    stored = await fake_client.poll_process(sid, started["process_id"], reads=1)
    assert stored["outputs_stored"] is True


async def test_a_stream_past_the_cap_is_stored_truncated(fake_client, fake_stack) -> None:
    """The fake as sandboxd: a stream longer than the stored cap keeps its first
    bytes under their digest, with ``total_bytes`` all that was read and ``truncated`` true;
    the log file still receives every byte."""
    fake_stack.faults.process_stream_cap = 4
    sid = await _running(fake_client)
    started = await fake_client.start_process(
        sid, ["sh", "-c", "echo 0123456789; echo ab >&2"], idempotency_key=new_key()
    )
    await _finished(fake_stack, sid, started["process_id"])
    view = await fake_client.stored_process(sid, started["process_id"])
    assert view is not None
    stdout, stderr = view["exit"]["stdout"], view["exit"]["stderr"]
    assert stdout == {
        "sha256": hashlib.sha256(b"0123").hexdigest(),
        "bytes": 4,
        "total_bytes": 11,
        "truncated": True,
    }
    assert await fake_client.outputs(sid, stdout["sha256"]) == b"0123"
    assert stderr["bytes"] == stderr["total_bytes"] == 3 and stderr["truncated"] is False


async def test_the_process_view_refuses_an_exec_id_and_an_unknown_id(fake_client, fake_stack):
    sid = await _running(fake_client)
    result = await fake_client.exec(sid, ["true"], timeout_seconds=30)
    for process_id in (result["exec_id"], "proc-unknown"):
        with pytest.raises(ApiError) as info:
            await fake_client.process(sid, process_id)
        assert info.value.status == 404 and info.value.error_code == "process_not_found"


@pytest.mark.parametrize(
    ("view", "problem"),
    [
        ([], "no view object"),
        ({"process_id": "", "state": "running", "outputs_stored": False}, "no process id"),
        ({"process_id": "p", "state": "gone", "outputs_stored": False}, "no process state"),
        ({"process_id": "p", "state": "running", "outputs_stored": None}, "no outputs_stored"),
        (
            {"process_id": "p", "state": "exited", "outputs_stored": True, "exit": None},
            "an exited process without its exit",
        ),
        (
            {
                "process_id": "p",
                "state": "exited",
                "outputs_stored": True,
                "exit": {},
                "records": {"start_seq": 3, "exit_seq": None},
            },
            "an exited process without its exit seq",
        ),
        (
            {
                "process_id": "p",
                "state": "exited",
                "outputs_stored": True,
                "exit": {"stdout": {"sha256": "x", "bytes": 1}, "stderr": {}},
                "records": {"start_seq": 3, "exit_seq": 5},
            },
            "an exited process without its stream digests",
        ),
        # The reader acts on each stream's truncation, so a stream without ``truncated`` and
        # ``total_bytes`` is no usable view either.
        (
            {
                "process_id": "p",
                "state": "exited",
                "outputs_stored": True,
                "exit": {
                    "stdout": {"sha256": "a" * 64, "bytes": 1},
                    "stderr": {"sha256": "b" * 64, "bytes": 0},
                },
                "records": {"start_seq": 3, "exit_seq": 5},
            },
            "an exited process without its stream digests",
        ),
        (
            {
                "process_id": "p",
                "state": "exited",
                "outputs_stored": True,
                "exit": {
                    "stdout": {"sha256": "a" * 64, "bytes": 1, "total_bytes": 1, "truncated": 0},
                    "stderr": {"sha256": "b" * 64, "bytes": 0, "total_bytes": 0, "truncated": 0},
                },
                "records": {"start_seq": 3, "exit_seq": 5},
            },
            "an exited process without its stream digests",
        ),
    ],
)
def test_a_process_view_without_its_shape_is_unusable(view, problem) -> None:
    from chutes_sandboxes.client import process_view_problem

    assert process_view_problem(view) == problem


# ------------------------------------------------------------------------ TEE choice


async def test_tee_not_offered_is_a_request_error_and_proves_a_replay_absent(
    fake_client, fake_stack
) -> None:
    """``tee_not_offered`` (400) is a known, non-retryable code: raised at once. The sandbox API
    answers a same-key replay before it resolves the TEE, so a replay refused with it names no
    sandbox."""
    fake_stack.offered_tees = ("tdx",)
    body = {**CREATE, "tee": "sev-snp"}
    with pytest.raises(ApiError) as info:
        await fake_client.create_sandbox(dict(body), idempotency_key=new_key())
    assert (info.value.status, info.value.error_code) == (400, "tee_not_offered")
    assert not info.value.retryable and len(fake_stack.calls("POST", "/v1/sandboxes")) == 1
    recovery = await fake_client.recover_create(dict(body), idempotency_key=new_key())
    assert recovery.view is None and recovery.resolved and fake_stack.sandboxes == {}


async def test_a_create_binds_the_named_tee_and_any_sends_none(fake_client, fake_stack) -> None:
    from chutes_sandboxes.client import view_tee_problem

    named = await fake_client.create_sandbox(
        {**CREATE, "tee": "sev-snp"}, idempotency_key=new_key()
    )
    assert named["tee_type"] == "sev-snp" and view_tee_problem("sev-snp", named) is None
    default = await fake_client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    assert default["tee_type"] == "tdx" and view_tee_problem("any", default) is None
    fake_stack.faults.bind_tee = "tdx"
    other = await fake_client.create_sandbox(
        {**CREATE, "tee": "sev-snp"}, idempotency_key=new_key()
    )
    assert view_tee_problem("sev-snp", other) == (
        "the create asked for sev-snp, and the API bound tdx"
    )
    assert view_tee_problem("tdx", {"tee_type": None}) == (
        "the create asked for tdx, and the API bound no named TEE"
    )


async def test_a_catalog_unsigned_run_refusal_is_raised_at_once_and_committed_nothing(
    fake_client, fake_stack
) -> None:
    """``catalog_unsigned`` (503) refuses a run before anything is created: known, never
    retryable, and not an outcome left unknown."""
    fake_stack.faults.status_once[("POST", "/v1/runs")] = [(503, "catalog_unsigned", False, {})]
    with pytest.raises(ApiError) as info:
        await fake_client.start_run(_run_body(fake_stack), idempotency_key=new_key())
    assert info.value.error_code == "catalog_unsigned" and not info.value.retryable
    assert not info.value.after_unknown and len(fake_stack.run_requests) == 0


async def test_a_model_attestation_unavailable_run_refusal_is_raised_at_once_and_committed_nothing(
    fake_client, fake_stack
) -> None:
    """``model_attestation_unavailable`` (503) refuses a run of a Chutes TEE model
    while the stack signs run spec v2, before anything is created: known, never retryable, and
    not an outcome left unknown (one request, no resend)."""
    from chutes_sandboxes.client import KNOWN_CODES

    assert "model_attestation_unavailable" in KNOWN_CODES
    fake_stack.faults.status_once[("POST", "/v1/runs")] = [
        (503, "model_attestation_unavailable", False, {})
    ]
    with pytest.raises(ApiError) as info:
        await fake_client.start_run(_run_body(fake_stack), idempotency_key=new_key())
    assert info.value.error_code == "model_attestation_unavailable"
    assert not info.value.retryable and not info.value.after_unknown
    assert len(fake_stack.calls("POST", "/v1/runs")) == 1
    assert len(fake_stack.run_requests) == 0


def _run_body(stack) -> dict:
    listed = stack.task_list["sets"][0]
    return {"set_id": listed["set_id"], "tasks": [listed["tasks"][0]["task_id"]]}


async def test_start_run_sends_a_named_tee_and_never_any(fake_client, fake_stack) -> None:
    body = _run_body(fake_stack)
    view = await fake_client.start_run(body, idempotency_key=new_key(), tee="sev-snp")
    assert view["tee_requested"] == "sev-snp" and fake_stack.run_requests[-1]["tee"] == "sev-snp"
    fake_stack.public_runs.clear()
    view = await fake_client.start_run({**body, "tee": "tdx"}, idempotency_key=new_key(), tee="any")
    assert "tee" not in fake_stack.run_requests[-1] and view["tee_requested"] == "any"
    fake_stack.public_runs.clear()
    await fake_client.start_run({**body, "tee": "tdx"}, idempotency_key=new_key())
    assert fake_stack.run_requests[-1]["tee"] == "tdx"  # no tee argument: the body's own
    sent = len(fake_stack.calls("POST", "/v1/runs"))
    with pytest.raises(ValueError, match="tdx, sev-snp or any"):
        await fake_client.start_run(body, idempotency_key=new_key(), tee="snp")
    assert len(fake_stack.calls("POST", "/v1/runs")) == sent


def test_the_tee_setting_is_checked() -> None:
    from chutes_sandboxes.client import TEE_ENV, requested_tee, tee_from_environ

    assert tee_from_environ({}) == "any" and tee_from_environ({TEE_ENV: " "}) == "any"
    assert tee_from_environ({TEE_ENV: "sev-snp"}) == "sev-snp"
    assert requested_tee(None, {TEE_ENV: "tdx"}) == "tdx"
    assert requested_tee("any", {TEE_ENV: "tdx"}) == "any"  # an explicit value wins
    for bad in ("SNP", "sev_snp", "TDX"):
        with pytest.raises(ValueError, match=TEE_ENV):
            tee_from_environ({TEE_ENV: bad})
    with pytest.raises(ValueError, match="tdx, sev-snp or any"):
        requested_tee(3)


async def test_the_signed_session_must_name_the_views_tee(fake_client, fake_stack) -> None:
    """Where the attestation state is read: the view names the TEE asked for,
    and the attestation view's signed session names the view's TEE. With ``any`` and a view
    that names no TEE nothing is compared, and nothing is read."""
    sid = await _running(fake_client)
    view = await fake_client.get_sandbox(sid)
    assert await fake_client.session_tee_problem(sid, "any", view) is None
    assert await fake_client.session_tee_problem(sid, "tdx", view) is None
    reads = len(fake_stack.calls("GET", "/v1/sandboxes/{id}/attestation"))
    assert reads == 2
    assert await fake_client.session_tee_problem(sid, "sev-snp", view) == (
        "the create asked for sev-snp, and the sandbox view names tdx"
    )
    assert await fake_client.session_tee_problem(sid, "any", {**view, "tee_type": None}) is None
    assert len(fake_stack.calls("GET", "/v1/sandboxes/{id}/attestation")) == reads
    fake_stack.faults.session_tee = "sev-snp"
    assert await fake_client.session_tee_problem(sid, "any", view) == (
        "the sandbox view names tdx, and its signed session sev-snp"
    )
    fake_stack.sandboxes[sid].attestation_state = "failed"  # no session in the view
    assert await fake_client.session_tee_problem(sid, "tdx", view) == (
        "the sandbox view names tdx, and its signed session none"
    )


# ------------------------------------------------------------- the client's recorder hook
#
# Direct use (no recorder) is unchanged: every test above runs without one. Below, a spy recorder on
# the fake API (pairs, resends invisible, nothing sent before the accept), and the runner's real
# recorder over an in-memory sink that validates every record (``validate_runner_record``) against a
# scripted API.

SYNTHETIC_CREDENTIAL = "synthetic-runner-credential"  # noqa: S105 - a synthetic test value
SID = "780c77ab-6461-4bed-8ae1-c2ac0d0fe965"
HEX = "ab" * 32
RUNNER_CREATE = {
    "build_ref": HEX,
    "run": {"run_id": "run-1", "trial_id": "trial-1", "role": "agent"},
    "egress": {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": []},
        "grading": None,
    },
    "lifetime_seconds": 7200,
}
RUNNER_KEY = "c" * 32
VIEW = {"id": SID, "state": "starting", "egress": {"candidate_started": False}}
CLOSED_VIEW = {
    "id": SID,
    "state": "closing",
    "egress": {"candidate_started": False, "phase": "bootstrap", "revision": 0, "records": {}},
}
RECORDS = {"accept_seq": 3, "outcome_seq": 4}


class SpyRecorder:
    """The hook's protocol, recording what it sees and how many requests the fake API had
    received when each accept was appended."""

    def __init__(self, stack=None) -> None:
        self.stack = stack
        self.events: list[tuple] = []
        self.overrides: dict[str, str] = {}

    async def call_accept(self, call):
        sent = len(self.stack.requests) if self.stack is not None else None
        self.events.append(("accept", call.op, call, sent))
        return len(self.events)

    async def call_outcome(self, token, call, answer):
        self.events.append(("outcome", call.op, answer, token))
        return self.overrides.get(call.op)


def _spy_client(fake_stack, **kwargs):
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    async def no_sleep(seconds: float) -> None:
        return None

    recorder = SpyRecorder(fake_stack)
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=fake_stack.transport(),
        sleep=no_sleep,
        recorder=recorder,
        **kwargs,
    )
    return client, recorder


async def test_hook_direct_use_sends_no_runner_keys(fake_client, fake_stack) -> None:
    """No recorder: the file, stat, tar and kill requests carry no Idempotency-Key; the client has
    no recorder."""
    assert fake_client.recorder is None
    sid = await _running(fake_client)
    await fake_client.file_put(sid, "/tmp/a", b"abc")
    await fake_client.get_file(sid, "/tmp/a")
    await fake_client.stat(sid, "/tmp/a")
    await fake_client.put_tar(sid, "/tmp", _tar_of({"b.txt": b"x"}))
    await fake_client.get_tar(sid, "/tmp")
    await fake_client.kill(sid, "proc-gone")
    operations = [
        call
        for call in fake_stack.requests
        if call["route"].endswith(("/files", "/stat", "/tar", "/processes/{id}"))
    ]
    assert len(operations) == 6
    keys = {call["idempotency_key"] for call in operations}
    assert keys == {None}


def _tar_of(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


async def test_hook_one_pair_per_call_resends_invisible(fake_stack) -> None:
    """The create's capacity resends, a lost create reply resent under its key and an
    exec's polls are inside one call each: one accept, one outcome; the accept precedes the
    call's first request."""
    client, spy = _spy_client(fake_stack, capacity_wait_seconds=60.0)
    fake_stack.faults.status_once[("POST", "/v1/sandboxes")] = [
        (503, "capacity_unavailable", True, {})
    ] * 7
    view = await client.create_sandbox(dict(CREATE), idempotency_key="k-hook")
    assert len(fake_stack.calls("POST", "/v1/sandboxes")) == 8
    assert [(e[0], e[1]) for e in spy.events] == [("accept", "create"), ("outcome", "create")]
    accept, outcome = spy.events
    assert accept[3] == 0  # nothing had been sent when the accept was appended
    assert accept[2].idempotency_key == "k-hook" and accept[2].request == CREATE
    assert outcome[2].http_status in (200, 201) and outcome[2].result["id"] == view["id"]

    spy.events.clear()
    fake_stack.faults.drop_reply_once[("POST", "/v1/sandboxes")] = 1
    again = await client.create_sandbox(dict(CREATE), idempotency_key="k-hook-2")
    assert len(fake_stack.calls("POST", "/v1/sandboxes")) == 10
    assert [(e[0], e[1]) for e in spy.events] == [("accept", "create"), ("outcome", "create")]
    assert spy.events[1][2].result["id"] == again["id"]

    view = await client.wait_running(view["id"], budget_seconds=30)
    spy.events.clear()
    fake_stack.faults.exec_202_polls = 2
    before = len(fake_stack.requests)
    result = await client.exec(view["id"], ["bash", "-c", "echo hi"], timeout_seconds=30)
    assert result["stdout"] == "hi\n"
    assert len(fake_stack.calls("GET", "/v1/sandboxes/{id}/exec/{id}")) == 2
    assert [(e[0], e[1]) for e in spy.events] == [("accept", "exec"), ("outcome", "exec")]
    assert spy.events[0][3] == before
    answer = spy.events[1][2]
    assert answer.streams == {"stdout": b"hi\n", "stderr": b""}
    assert answer.result["exit_code"] == 0


async def test_hook_create_recovery_is_its_own_pair_on_the_fake(fake_stack) -> None:
    """A lost create reply (every attempt) is an unknown outcome; its recovery (the same body
    and key, replayed once) is a second invocation with its own pair, then the delete's pair;
    the view reads in between are not operations."""
    client, spy = _spy_client(fake_stack, max_attempts=1)
    fake_stack.faults.sequence[("POST", "/v1/sandboxes")] = ["lost"]
    key = new_key()
    with pytest.raises(TransportFailure):
        await client.create_sandbox(dict(CREATE), idempotency_key=key)
    recovery = await client.recover_create(dict(CREATE), idempotency_key=key)
    assert recovery.resolved and recovery.deleted
    assert [(e[0], e[1]) for e in spy.events] == [
        ("accept", "create"),
        ("outcome", "create"),
        ("accept", "create"),
        ("outcome", "create"),
        ("accept", "delete"),
        ("outcome", "delete"),
    ]
    assert spy.events[1][2].http_status is None
    assert spy.events[3][2].result["id"] == recovery.view["id"]
    assert spy.events[0][2] == spy.events[2][2]  # same body and key: one alias class


async def test_hook_runner_mode_keys_every_sl08_operation_on_the_fake(fake_stack) -> None:
    """With a recorder every run-owned SL-08 operation carries a fresh request key (exec
    its exec_id); the accept names the key that was sent."""
    client, spy = _spy_client(fake_stack)
    sid = await _running(client)
    await client.file_put(sid, "/tmp/a", b"abc")
    await client.get_file(sid, "/tmp/a")
    await client.stat(sid, "/tmp/a")
    await client.put_tar(sid, "/tmp", _tar_of({"b.txt": b"x"}))
    await client.get_tar(sid, "/tmp", exclude=["*.pyc"])
    started = await client.start_process(sid, ["sh", "-c", "sleep 30"], idempotency_key="k-p")
    spy.overrides["process_stop"] = None
    await client.kill(sid, started["process_id"])
    sent = {
        (call["method"], call["route"]): call["idempotency_key"]
        for call in fake_stack.requests
        if call["route"].endswith(("/files", "/stat", "/tar", "/processes", "/processes/{id}"))
    }
    accepts = {e[1]: e[2] for e in spy.events if e[0] == "accept"}
    routes = {
        "file_put": ("PUT", "/v1/sandboxes/{id}/files"),
        "file_get": ("GET", "/v1/sandboxes/{id}/files"),
        "stat": ("GET", "/v1/sandboxes/{id}/stat"),
        "tar_put": ("PUT", "/v1/sandboxes/{id}/tar"),
        "tar_get": ("GET", "/v1/sandboxes/{id}/tar"),
        "process_start": ("POST", "/v1/sandboxes/{id}/processes"),
        "process_stop": ("DELETE", "/v1/sandboxes/{id}/processes/{id}"),
    }
    for op, route in routes.items():
        assert sent[route] and sent[route] == accepts[op].idempotency_key, op
    assert len({sent[route] for route in routes.values()}) == len(routes)
    assert accepts["tar_get"].request == {"path": "/tmp", "exclude": ["*.pyc"]}
    assert accepts["file_put"].body == b"abc"


# --- the runner's real recorder over a validating sink, against a scripted API


class ScriptedApi:
    """(method, path) -> replies in order: an ``httpx.Response``, an exception to raise, or an
    awaitable factory (a reply that never arrives)."""

    def __init__(self) -> None:
        self.script: dict[tuple[str, str], list] = {}
        self.seen: list[httpx.Request] = []

    def add(self, method: str, path: str, *replies) -> None:
        self.script.setdefault((method, path), []).extend(replies)

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        queue = self.script.get((request.method, request.url.path))
        if not queue:
            raise AssertionError(f"unscripted {request.method} {request.url.path}")
        reply = queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        if callable(reply):
            return await reply()
        return reply

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)


class MemorySink:
    """sandboxd's append, in memory: every record is validated with the shared
    ``validate_runner_record`` before it is kept."""

    def __init__(self) -> None:
        self.records: list[dict] = []
        self.refuse: str | None = None
        self.seen_at_append: list[int] = []
        self.sandbox_api: ScriptedApi | None = None

    async def append(self, kind, stage, data):
        from chutes_sandboxes_runner import records
        from chutes_sandboxes_runner import sandbox_session as ss

        if self.refuse is not None:
            raise records.RecordError(self.refuse)
        record = records.runner_record(kind, stage, data, seq=len(self.records))
        ss.validate_runner_record(record)
        self.records.append(record)
        self.seen_at_append.append(
            len(self.sandbox_api.seen) if self.sandbox_api is not None else -1
        )
        return records.Appended(len(self.records) - 1, "0" * 64)

    def calls(self) -> list[tuple[str, dict]]:
        return [(r["stage"], r["data"]) for r in self.records if r["op"] == "sandbox_call"]


def _runner_client(**kwargs):
    from chutes_sandboxes_runner import records

    from chutes_sandboxes.client import SandboxClient

    async def no_sleep(seconds: float) -> None:
        return None

    sandbox_api, sink = ScriptedApi(), MemorySink()
    sink.sandbox_api = sandbox_api
    recorder = records.Recorder(sink)
    client = SandboxClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": SYNTHETIC_CREDENTIAL},
        transport=sandbox_api.transport(),
        sleep=no_sleep,
        recorder=recorder,
        **kwargs,
    )
    return client, sandbox_api, sink, recorder


def _envelope_body(code: str, operation: dict | None = None, **overrides) -> bytes:
    body = {"error_code": code, "message": "m", "retryable": False, "request_id": "r-1"}
    if operation is not None:
        body["details"] = {"operation": operation}
    body.update(overrides)
    return json.dumps(body).encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _key_request_id(method: str, path: str, key: str) -> str:
    from chutes_sandboxes_runner import sandbox_session as ss

    return "key:" + ss.canonical_sha256(["runner", method, path, key])


async def test_hook_records_every_operation_with_predictable_request_ids() -> None:
    """Each runner-level call gives one accept and one outcome that pass
    ``validate_runner_record``; the request id is the one the API derives from what was sent
    (``create:<key>``, ``close:<id>``, ``exec:<id>``, ``key:`` + sha256 of the runner's method,
    concrete path and key); completed outcomes digest the bytes consumed."""
    from chutes_sandboxes_runner import sandbox_session as ss

    client, sandbox_api, sink, recorder = _runner_client()
    base = f"/v1/sandboxes/{SID}"
    tar = _tar_of({"a": b"1"})
    out = b"hi\n"
    sandbox_api.add("POST", "/v1/sandboxes", httpx.Response(201, json=VIEW))
    sandbox_api.add(
        "POST",
        f"{base}/exec",
        httpx.Response(202, json={"exec_id": "e-1", "state": "running", "records": {}}),
    )
    exec_result = {
        "exec_id": "e-1",
        "state": "completed",
        "exit_code": 0,
        "signal": None,
        "timed_out": False,
        "output_limit_exceeded": False,
        "stdout": out.decode(),
        "stderr": "",
        "stdout_sha256": _sha(out),
        "stderr_sha256": _sha(b""),
        "stdout_bytes_total": 3,
        "stderr_bytes_total": 0,
        "stdout_truncated": False,
        "stderr_truncated": False,
        "duration_ms": 5,
        "records": RECORDS,
    }
    sandbox_api.add("GET", f"{base}/exec/e-1", httpx.Response(200, json=exec_result))
    sandbox_api.add(
        "PUT",
        f"{base}/files",
        httpx.Response(
            200, json={"path": "/app/a", "size": 3, "sha256": _sha(b"abc"), "records": RECORDS}
        ),
    )
    sandbox_api.add(
        "GET",
        f"{base}/files",
        httpx.Response(200, content=b"data", headers={"X-Sandbox-Content-Sha256": _sha(b"data")}),
    )
    stat = {"path": "/app", "exists": True, "is_file": False, "is_dir": True, "size": 0}
    sandbox_api.add("GET", f"{base}/stat", httpx.Response(200, json={**stat, "mode": 493}))
    sandbox_api.add(
        "PUT",
        f"{base}/tar",
        httpx.Response(
            200,
            json={
                "path": "/app",
                "archive": {"sha256": _sha(tar), "bytes": len(tar)},
                "member_manifest_sha256": HEX,
                "members": 1,
                "records": RECORDS,
            },
        ),
    )
    sandbox_api.add(
        "GET",
        f"{base}/tar",
        httpx.Response(200, content=tar, headers={"X-Sandbox-Content-Sha256": _sha(tar)}),
    )
    sandbox_api.add("POST", f"{base}/processes", httpx.Response(200, json={"process_id": "p-1"}))
    sandbox_api.add(
        "DELETE",
        f"{base}/processes/p-1",
        httpx.Response(200, json={"process_id": "p-1", "killed": True, "records": RECORDS}),
    )
    advanced = {"phase": "agent", "revision": 1, "candidate_started": True, "cut_connections": []}
    sandbox_api.add("POST", f"{base}/egress/advance", httpx.Response(200, json=advanced))
    sandbox_api.add("DELETE", base, httpx.Response(200, json=CLOSED_VIEW))

    assert (await client.create_sandbox(dict(RUNNER_CREATE), idempotency_key=RUNNER_KEY))["id"]
    recorder.bound.add(SID)  # bound before its first operation
    result = await client.exec(SID, ["sh", "-c", "echo hi"], timeout_seconds=60, exec_id="e-1")
    assert result["stdout"] == "hi\n"
    await client.file_put(SID, "/app//a", b"abc")
    assert (await client.get_file(SID, "/app/a")).data == b"data"
    await client.stat(SID, "/app")
    await client.put_tar(SID, "/app", tar)
    assert (await client.get_tar(SID, "/app")).data == tar
    await client.start_process(SID, ["sleep", "30"], idempotency_key="k-start")
    await client.kill(SID, "p-1")
    await client.advance(SID, "agent", if_revision=0, idempotency_key="k-adv", from_phase="setup")
    await client.delete_sandbox(SID)

    calls = sink.calls()
    ops = [data["op"] for stage, data in calls if stage == "accept"]
    assert ops == [
        "create",
        "exec",
        "file_put",
        "file_get",
        "stat",
        "tar_put",
        "tar_get",
        "process_start",
        "process_stop",
        "egress_advance",
        "delete",
    ]
    assert [stage for stage, _ in calls] == ["accept", "outcome"] * len(ops)
    assert all(data["status"] == "completed" for stage, data in calls if stage == "outcome")
    accepts = [data for stage, data in calls if stage == "accept"]
    outcomes = {data["call_id"]: data for stage, data in calls if stage == "outcome"}
    sent = {(r.method, r.url.path): r.headers.get("idempotency-key") for r in sandbox_api.seen}
    for accept in accepts:
        op, rid = accept["op"], accept["request_id"]
        if op == "create":
            assert rid == f"create:{RUNNER_KEY}" and sent[("POST", "/v1/sandboxes")] == RUNNER_KEY
        elif op == "delete":
            assert rid == f"close:{SID}"
        elif op == "exec":
            assert rid == "exec:e-1" and sent[("POST", f"{base}/exec")] is None
        else:
            (method, path), key = next(
                (route, key)
                for route, key in sent.items()
                if route[1].startswith(base + "/")
                and _key_request_id(route[0], route[1], key or "") == rid
            )
            assert key, op
    # Consumed bytes: upload digests from the bytes sent, downloads from those received.
    by_op = {accept["op"]: outcomes[accept["call_id"]] for accept in accepts}
    assert by_op["create"]["sandbox_id"] == SID
    assert by_op["file_put"]["result_sha256"] == ss.outcome_digest(
        "file_put", {"path": "/app/a", "size": 3, "sha256": _sha(b"abc")}
    )
    assert by_op["file_get"]["result_sha256"] == ss.outcome_digest(
        "file_get", {"path": "/app/a", "size": 4, "sha256": _sha(b"data")}
    )
    assert by_op["stat"]["result_sha256"] == ss.outcome_digest("stat", {**stat, "mode": 493})
    assert by_op["egress_advance"]["result_sha256"] == ss.outcome_digest(
        "egress_advance",
        {"to": "agent", "revision": 1, "candidate_started_after": True, "cut_connections": []},
    )
    assert by_op["exec"]["records"] == RECORDS
    # Write before send: each accept was appended before its call's first request.
    accept_positions = [
        sink.seen_at_append[i]
        for i, r in enumerate(sink.records)
        if r["op"] == "sandbox_call" and r["stage"] == "accept"
    ]
    assert accept_positions == sorted(accept_positions)
    assert accept_positions[0] == 0


async def test_hook_lost_replies_and_capacity_resends_are_inside_the_call() -> None:
    client, sandbox_api, sink, recorder = _runner_client(max_attempts=2, capacity_wait_seconds=60.0)
    recorder.bind(SID, "trial-1")
    lost = httpx.ReadError("reset")
    stat = {"path": "/a", "exists": False, "is_file": False, "is_dir": False, "size": 0}
    sandbox_api.add(
        "GET", f"/v1/sandboxes/{SID}/stat", lost, httpx.Response(200, json={**stat, "mode": None})
    )
    await client.stat(SID, "/a")
    capacity = httpx.Response(503, content=_envelope_body("capacity_unavailable"))
    sandbox_api.add(
        "POST", "/v1/sandboxes", capacity, capacity, capacity, httpx.Response(201, json=VIEW)
    )
    await client.create_sandbox(dict(RUNNER_CREATE), idempotency_key=RUNNER_KEY)
    assert len(sandbox_api.seen) == 6
    calls = sink.calls()
    assert [(stage, data.get("op")) for stage, data in calls] == [
        ("accept", "stat"),
        ("outcome", None),
        ("accept", "create"),
        ("outcome", None),
    ]
    assert calls[1][1]["status"] == calls[3][1]["status"] == "completed"
    keys = {
        r.headers.get("idempotency-key") for r in sandbox_api.seen if r.url.path.endswith("/stat")
    }
    assert len(keys) == 1 and None not in keys  # the resend reuses the call's key


async def test_hook_create_recovery_gets_its_own_pair() -> None:
    """GT-12's shape from the client: the create's reply is lost on every attempt
    (``outcome_unknown``, http_status null); ``recover_create`` replays the same body and key
    once (its own pair, same request id, ``completed``), then deletes (its pair)."""
    client, sandbox_api, sink, _ = _runner_client(max_attempts=2)
    sandbox_api.add("POST", "/v1/sandboxes", httpx.ReadError("reset"), httpx.ReadError("reset"))
    with pytest.raises(TransportFailure) as info:
        await client.create_sandbox(dict(RUNNER_CREATE), idempotency_key=RUNNER_KEY)
    assert info.value.sent
    sandbox_api.add("POST", "/v1/sandboxes", httpx.Response(200, json=VIEW))
    sandbox_api.add("DELETE", f"/v1/sandboxes/{SID}", httpx.Response(200, json=CLOSED_VIEW))
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}", httpx.Response(200, json=CLOSED_VIEW))
    recovery = await client.recover_create(dict(RUNNER_CREATE), idempotency_key=RUNNER_KEY)
    assert recovery.resolved and recovery.deleted and recovery.view["id"] == SID
    calls = sink.calls()
    assert [stage for stage, _ in calls] == ["accept", "outcome"] * 3
    first, lost, second, found, delete, deleted = (data for _, data in calls)
    assert first["request_id"] == second["request_id"] == f"create:{RUNNER_KEY}"
    assert first["params"] == second["params"] and first["call_id"] != second["call_id"]
    assert lost["status"] == "outcome_unknown" and lost["http_status"] is None
    assert found["status"] == "completed" and found["sandbox_id"] == SID
    assert delete["op"] == "delete" and deleted["status"] == "completed"


async def test_hook_sticky_unknown_for_create_only() -> None:
    """A create refused after an earlier attempt may have committed is ``outcome_unknown``; an SL-08
    refusal after a lost attempt stays ``refused`` (it follows the final answer); the loop gets the
    API's code either way."""
    client, sandbox_api, sink, recorder = _runner_client(max_attempts=2)
    sandbox_api.add(
        "POST",
        "/v1/sandboxes",
        httpx.ReadError("reset"),
        httpx.Response(400, content=_envelope_body("invalid_request")),
    )
    with pytest.raises(ApiError) as info:
        await client.create_sandbox(dict(RUNNER_CREATE), idempotency_key=RUNNER_KEY)
    assert info.value.error_code == "invalid_request" and info.value.after_unknown
    assert sink.calls()[-1][1]["status"] == "outcome_unknown"

    recorder.bind(SID, "trial-1")
    not_forwarded = {
        "disposition": "not_forwarded",
        "records": None,
        "td_status": None,
        "td_error_code": None,
    }
    sandbox_api.add(
        "GET",
        f"/v1/sandboxes/{SID}/stat",
        httpx.ReadError("reset"),
        httpx.Response(429, content=_envelope_body("too_many_operations", not_forwarded)),
    )
    with pytest.raises(ApiError) as info:
        await client.stat(SID, "/a")
    assert info.value.error_code == "too_many_operations" and info.value.after_unknown
    outcome = sink.calls()[-1][1]
    assert outcome["status"] == "refused"
    assert outcome["error"] == {"code": "too_many_operations", "disposition": "not_forwarded"}


async def test_hook_failed_outcome_keeps_details_operation_on_api_error() -> None:
    """``details.operation`` is kept on ``ApiError`` (``.operation``) with the reply's
    exact bytes, and the runner records ``failed`` with the TD fields as received."""
    client, sandbox_api, sink, recorder = _runner_client()
    recorder.bind(SID, "trial-1")
    operation = {
        "disposition": "td_failed",
        "records": {"accept_seq": 5, "outcome_seq": 6},
        "td_status": "failed",
        "td_error_code": "file_not_found",
    }
    body = _envelope_body("file_not_found", operation)
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/files", httpx.Response(404, content=body))
    with pytest.raises(ApiError) as info:
        await client.get_file(SID, "/missing")
    assert info.value.error_code == "file_not_found"
    assert info.value.operation == operation and info.value.body == body
    outcome = sink.calls()[-1][1]
    assert outcome["status"] == "failed"
    assert outcome["records"] == {"accept_seq": 5, "outcome_seq": 6}
    assert outcome["td"] == {"status": "failed", "error_code": "file_not_found"}


@pytest.mark.parametrize(
    "body",
    [
        b'{"error_code": "file_not_found", "message": 3, "retryable": false, "request_id": "r"}',
        b"<html>bad gateway</html>",
        _envelope_body("file_not_found"),  # an SL-08 error without details.operation
        _envelope_body("file_not_found", {"disposition": "td_failed"}),
    ],
)
async def test_hook_malformed_envelope_reaches_the_loop_as_transcript_unavailable(body) -> None:
    """The loop never receives a malformed envelope's code: it gets SL-02
    ``transcript_unavailable`` with no details; the record is ``outcome_unknown`` with ``raw``
    only."""
    client, sandbox_api, sink, recorder = _runner_client(max_attempts=1)
    recorder.bind(SID, "trial-1")
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/stat", httpx.Response(404, content=body))
    with pytest.raises(ApiError) as info:
        await client.stat(SID, "/a")
    error = info.value
    assert error.error_code == "transcript_unavailable" and error.status == 502
    assert error.after_unknown and error.details == {} and error.operation is None
    outcome = sink.calls()[-1][1]
    assert outcome["status"] == "outcome_unknown"
    assert outcome["raw"] == {"sha256": _sha(body), "bytes": len(body)}
    assert outcome["error"] is None and outcome["td"] is None and outcome["records"] is None


async def test_hook_tolerated_codes_are_not_swallowed_when_malformed() -> None:
    """kill tolerates ``process_not_found`` and delete ``sandbox_not_found`` only when the
    envelope is grammatical; a malformed one reaches the loop as ``transcript_unavailable``."""
    client, sandbox_api, sink, recorder = _runner_client()
    recorder.bind(SID, "trial-1")
    gone = {
        "disposition": "td_unrecorded",
        "records": None,
        "td_status": None,
        "td_error_code": None,
    }
    sandbox_api.add(
        "DELETE",
        f"/v1/sandboxes/{SID}/processes/p-1",
        httpx.Response(404, content=_envelope_body("process_not_found", gone)),
        httpx.Response(404, content=_envelope_body("process_not_found")),
    )
    await client.kill(SID, "p-1")  # grammatical: tolerated
    assert sink.calls()[-1][1]["status"] == "refused"
    with pytest.raises(ApiError) as info:
        await client.kill(SID, "p-1")
    assert info.value.error_code == "transcript_unavailable"
    sandbox_api.add(
        "DELETE",
        f"/v1/sandboxes/{SID}",
        httpx.Response(404, content=_envelope_body("sandbox_not_found")),
        httpx.Response(404, content=_envelope_body("sandbox_not_found", message=None)),
    )
    assert await client.delete_sandbox(SID) is None
    assert sink.calls()[-1][1]["status"] == "refused"
    with pytest.raises(ApiError) as info:
        await client.delete_sandbox(SID)
    assert info.value.error_code == "transcript_unavailable"


async def test_hook_unusable_success_is_a_delivered_unknown() -> None:
    client, sandbox_api, sink, recorder = _runner_client()
    recorder.bind(SID, "trial-1")
    sandbox_api.add("POST", f"/v1/sandboxes/{SID}/processes", httpx.Response(200, json={"pid": 7}))
    with pytest.raises(TransportFailure) as info:
        await client.start_process(SID, ["true"], idempotency_key="k-1")
    assert info.value.sent
    outcome = sink.calls()[-1][1]
    assert outcome["status"] == "outcome_unknown" and outcome["http_status"] is None
    # A create naming no UUID4 sandbox: unknown, and never bound to the trial.
    sandbox_api.add("POST", "/v1/sandboxes", httpx.Response(201, json={**VIEW, "id": "sbx-1"}))
    with pytest.raises(TransportFailure):
        await client.create_sandbox(dict(RUNNER_CREATE), idempotency_key=RUNNER_KEY)
    assert sink.calls()[-1][1]["status"] == "outcome_unknown"
    assert "sbx-1" not in recorder.trial_of


async def test_hook_refused_accept_sends_nothing() -> None:
    """Write before send: sandboxd refusing the accept raises and no request is sent; nor is
    an operation on a sandbox this runner did not create, or a create key the API cannot echo."""
    from chutes_sandboxes_runner.records import RecordError

    client, sandbox_api, sink, recorder = _runner_client()
    recorder.bind(SID, "trial-1")
    sink.refuse = "transcript_unavailable"
    with pytest.raises(RecordError) as info:
        await client.stat(SID, "/a")
    assert info.value.code == "transcript_unavailable"
    sink.refuse = None
    with pytest.raises(RecordError):
        await client.stat("0d3c4b6a-1e2f-4a5b-8c7d-9e0f1a2b3c4d", "/a")
    with pytest.raises(RecordError):
        # A dashed key (new_key() is 32 lowercase hex).
        await client.create_sandbox(dict(RUNNER_CREATE), idempotency_key=str(uuid.uuid4()))
    with pytest.raises(ValueError):
        await client.advance(SID, "agent", if_revision=0, idempotency_key="k")  # no from_phase
    assert sandbox_api.seen == [] and sink.records == []


def test_new_key_is_a_runner_create_key() -> None:
    """Every generated key is 32 lowercase hex, the create key grammar the API derives
    ``create:<key>`` from, so the adapters' creates are recordable."""
    from chutes_sandboxes_runner import records as rec

    keys = {new_key() for _ in range(50)}
    assert len(keys) == 50
    assert all(len(k) == 32 and set(k) <= set("0123456789abcdef") for k in keys)
    assert all(
        rec.request_id("create", None, "POST", "/v1/sandboxes", {}, k) == f"create:{k}"
        for k in keys
    )


async def test_hook_cancelled_call_appends_an_unknown_outcome() -> None:
    """A call cancelled after its accept (a deadline cut) appends an ``outcome_unknown``
    outcome before the cancellation propagates."""
    client, sandbox_api, sink, recorder = _runner_client()
    recorder.bind(SID, "trial-1")
    arrived = asyncio.Event()

    async def never() -> httpx.Response:
        arrived.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/stat", never)
    task = asyncio.ensure_future(client.stat(SID, "/a"))
    await arrived.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    calls = sink.calls()
    assert [stage for stage, _ in calls] == ["accept", "outcome"]
    assert calls[1][1]["status"] == "outcome_unknown"


async def test_hook_exec_streams_are_the_verified_bytes() -> None:
    """A stream the API rendered losslessly is consumed as its UTF-8 bytes; otherwise the
    raw output is fetched (digest checked), recorded, and the loop consumes its decoding; a
    failed fetch is a delivered unknown, never the exec's answer."""
    from chutes_sandboxes_runner import sandbox_session as ss

    client, sandbox_api, sink, recorder = _runner_client(max_attempts=1)
    recorder.bind(SID, "trial-1")
    raw = b"caf\xe9 \xff\n"
    rendered = raw.decode("utf-8", errors="replace")
    answer = {
        "exec_id": "e-2",
        "state": "completed",
        "exit_code": 1,
        "signal": None,
        "timed_out": False,
        "output_limit_exceeded": False,
        "stdout": rendered,
        "stderr": "ok",
        "stdout_sha256": _sha(raw),
        "stderr_sha256": _sha(b"ok"),
        "stdout_bytes_total": len(raw),
        "stderr_bytes_total": 2,
        "stdout_truncated": False,
        "stderr_truncated": False,
        "duration_ms": 1,
        "records": RECORDS,
    }
    base = f"/v1/sandboxes/{SID}"
    sandbox_api.add("POST", f"{base}/exec", httpx.Response(200, json=answer))
    sandbox_api.add("GET", f"{base}/outputs/{_sha(raw)}", httpx.Response(200, content=raw))
    result = await client.exec(SID, ["sh", "-c", "x"], timeout_seconds=60, exec_id="e-2")
    assert result["stdout"] == rendered and result["stderr"] == "ok"
    outcome = sink.calls()[-1][1]
    expected = {
        "exit_code": 1,
        "signal": None,
        "timed_out": False,
        "output_limit_exceeded": False,
        "stdout": {
            "sha256": _sha(raw),
            "bytes": len(raw),
            "total_bytes": len(raw),
            "truncated": False,
        },
        "stderr": {"sha256": _sha(b"ok"), "bytes": 2, "total_bytes": 2, "truncated": False},
    }
    assert outcome["result_sha256"] == ss.outcome_digest("exec", expected)
    assert [r.url.path for r in sandbox_api.seen][-1] == f"{base}/outputs/{_sha(raw)}"

    sandbox_api.add("POST", f"{base}/exec", httpx.Response(200, json={**answer, "exec_id": "e-3"}))
    sandbox_api.add(
        "GET",
        f"{base}/outputs/{_sha(raw)}",
        httpx.Response(404, content=_envelope_body("output_not_found")),
    )
    with pytest.raises(TransportFailure) as info:
        await client.exec(SID, ["sh", "-c", "x"], timeout_seconds=60, exec_id="e-3")
    assert info.value.sent
    outcome = sink.calls()[-1][1]
    assert outcome["status"] == "outcome_unknown" and outcome["error"] is None


def _synthetic_ca_pem() -> str:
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


async def test_from_handover_reuses_one_keep_alive_pool() -> None:
    """The runner's client, built from the handover's ``api {url, ca_pem}`` and the run
    credential, holds one keep-alive pool: 100 sequential requests open at most 2 connections.
    The bearer is the handover's credential, never the process environment's."""
    from chutes_sandboxes.client import RUNNER_POOL, SandboxClient

    connections = 0
    bearers: set[str] = set()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                headers = dict(
                    line.split(": ", 1) for line in head.decode("latin-1").split("\r\n")[1:] if line
                )
                lowered = {name.lower(): value for name, value in headers.items()}
                bearers.add(lowered.get("authorization", ""))
                length = int(lowered.get("content-length", "0"))
                if length:
                    await reader.readexactly(length)
                body = b'{"caller": "runner"}'
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        api = {"url": f"http://127.0.0.1:{port}", "ca_pem": _synthetic_ca_pem()}
        client = SandboxClient.from_handover(api, SYNTHETIC_CREDENTIAL, recorder=None)
        try:
            assert client.base_url == api["url"] and client.recorder is None
            for _ in range(100):
                assert await client.whoami() == {"caller": "runner"}
        finally:
            await client.aclose()
    finally:
        server.close()
        await server.wait_closed()
    assert connections <= 2
    assert bearers == {f"Bearer {SYNTHETIC_CREDENTIAL}"}
    assert RUNNER_POOL.max_connections == 8 and RUNNER_POOL.keepalive_expiry < 75


def test_ca_bundle_and_ca_pem_are_exclusive() -> None:
    from chutes_sandboxes.client import SandboxClient

    with pytest.raises(ValueError):
        SandboxClient("https://sandbox-api.test", ca_bundle="/x.pem", ca_pem="pem", environ={})


# ---------------------------------------------------------- a base URL with a path prefix

SITE_PREFIX = "/api/sandbox"


class PrefixRouter(httpx.AsyncBaseTransport):
    """The site backend's router as the client sees it: ``/api/sandbox/v1/{path}`` is sent on as
    ``/v1/{path}`` to the sandbox API (here the fake), and any other path gets the site's 404,
    never reaching the API. ``paths`` records every path the client asked for."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.paths: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.paths.append(path)
        if not path.startswith(SITE_PREFIX + "/v1/"):
            return httpx.Response(404, json={"error": "not_found"}, request=request)
        request.url = request.url.copy_with(path=path.removeprefix(SITE_PREFIX))
        return await self.inner.handle_async_request(request)


@pytest.mark.parametrize(
    "base_url", ["https://vms.test/api/sandbox", "https://vms.test/api/sandbox/"]
)
async def test_a_base_url_with_a_path_prefix_reaches_the_prefixed_v1_routes(
    fake_stack, base_url
) -> None:
    """``CHUTES_SANDBOX_URL=https://vms.chutes.ai/api/sandbox``: every request goes to
    ``/api/sandbox/v1/...``, none to the bare ``/v1/...`` at the site's root, the sandbox lifecycle
    and the signed catalog work through the site's router, and the catalog statement's audience is
    the site's origin without the prefix."""
    from chutes_sandboxes.catalog import served_catalog
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    router = PrefixRouter(fake_stack.transport())

    async def no_sleep(seconds: float) -> None:
        return None

    async with SandboxClient(
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD, "CHUTES_SANDBOX_URL": base_url},
        transport=router,
        sleep=no_sleep,
    ) as client:
        assert client.base_url == "https://vms.test/api/sandbox"
        assert (await client.whoami())["caller_kind"]
        served = await served_catalog(client)
        assert served.audience == "https://vms.test"
        await client.list_images()
        sid = await _running(client)
        result = await client.exec(sid, ["bash", "-c", "echo hi"], timeout_seconds=30)
        assert result["exit_code"] == 0 and result["stdout"] == "hi\n"
        await client.put_file(sid, "/tmp/p", b"prefixed")
        assert (await client.get_file(sid, "/tmp/p")).data == b"prefixed"
        assert (await client.transcript(sid))["records"]
        await client.delete_sandbox(sid)
    assert router.paths and all(p.startswith(SITE_PREFIX + "/v1/") for p in router.paths)
    for route in (
        "/auth/whoami",
        "/sets",
        "/sets/statement",
        "/images",
        "/sandboxes",
        f"/sandboxes/{sid}/exec",
        f"/sandboxes/{sid}/tar",
        f"/sandboxes/{sid}/files",
        f"/sandboxes/{sid}/transcript",
        f"/sandboxes/{sid}",
    ):
        assert SITE_PREFIX + "/v1" + route in router.paths, route
    # The API behind the router saw the bare routes, each one the client asked for.
    assert [r["path"] for r in fake_stack.requests] == [
        p.removeprefix(SITE_PREFIX) for p in router.paths
    ]


async def test_without_the_prefix_the_site_root_answers_and_the_api_is_never_reached(
    fake_stack,
) -> None:
    """The control: the site's origin alone sends ``/v1/...`` to the site's root, which the
    router refuses, so the prefix the user configured is what reaches the API."""
    from chutes_sandboxes.client import ApiError, SandboxClient
    from tests.fakes.fake_api import PASSWORD

    router = PrefixRouter(fake_stack.transport())
    async with SandboxClient(
        "https://vms.test", environ={"CHUTES_SANDBOX_TOKEN": PASSWORD}, transport=router
    ) as client:
        with pytest.raises(ApiError) as refused:
            await client.whoami()
    assert refused.value.status == 404
    assert router.paths == ["/v1/auth/whoami"]
    assert fake_stack.requests == []


# ------------------------------- client 0.5.1: uploads within the site's 30 MiB, in tar parts
# Against a MockTransport API (no sandbox), which answers every PUT /tar with the archive's sha256
# and keeps each body.


class TarSink:
    """The API's ``PUT /v1/sandboxes/{id}/tar`` and ``PUT .../files``: each request's path and
    body kept, answered as the API answers (the archive's sha256, the record's seq)."""

    def __init__(self) -> None:
        self.puts: list[tuple[str, str, bytes]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = request.content
        route = request.url.path.rsplit("/", 1)[-1]
        self.puts.append((route, request.url.params.get("path") or "", body))
        digest = hashlib.sha256(body).hexdigest()
        if route == "files":
            return httpx.Response(200, json={"path": "/tmp/a", "size": len(body), "sha256": digest})
        return httpx.Response(
            200,
            json={
                "path": request.url.params.get("path"),
                "archive": {"sha256": digest, "bytes": len(body)},
                "records": {"outcome_seq": len(self.puts)},
            },
        )


def _sink_client(sink: TarSink):
    from chutes_sandboxes.client import SandboxClient

    async def no_sleep(_seconds: float) -> None:
        return None

    return SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "tok_" + "a" * 40},
        transport=httpx.MockTransport(sink.handler),
        sleep=no_sleep,
    )


def _tree_tar(count: int, size: int) -> tuple[dict[str, bytes], bytes]:
    files = {f"d{i % 3}/f{i}.bin": os.urandom(size) for i in range(count)}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return files, buffer.getvalue()


def _extracted(bodies: list[bytes], tmp_path) -> dict[str, bytes]:
    from chutes_sandboxes.archives import safe_extract

    out = tmp_path / "out"
    names: list[str] = []
    for body in bodies:
        names += safe_extract(body, out)
    return {name: (out / name).read_bytes() for name in names}


async def test_put_tar_sends_an_archive_over_the_limit_as_tar_parts(tmp_path, monkeypatch) -> None:
    """Client 0.5.1 (the limit 64 KiB here): ``put_tar`` sends an archive over the limit as tar
    parts, in order, each its own ``PUT /tar`` to the same directory and at most the limit, and
    returns the last part's answer; ``put_tar_parts`` returns every part's answer. The parts
    extract to the archive's files. An archive within the limit is one request of its own
    bytes."""
    from chutes_sandboxes import archives

    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    files, data = _tree_tar(12, 20 * 1024)
    sink = TarSink()
    async with _sink_client(sink) as client:
        last = await client.put_tar("sbx-1", "/app", data)
        parts = len(sink.puts)
        answers = await client.put_tar_parts("sbx-1", "/app", data)
        small = _tree_tar(1, 1024)[1]
        await client.put_tar("sbx-1", "/app", small)
    first = sink.puts[:parts]
    assert parts > 1 and {route for route, _path, _body in sink.puts} == {"tar"}
    assert {path for _route, path, _body in sink.puts} == {"/app"}
    assert all(len(body) <= 64 * 1024 for _route, _path, body in first)
    assert last == {
        "path": "/app",
        "archive": {"sha256": hashlib.sha256(first[-1][2]).hexdigest(), "bytes": len(first[-1][2])},
        "records": {"outcome_seq": parts},
    }
    assert [a["records"]["outcome_seq"] for a in answers] == list(range(parts + 1, 2 * parts + 1))
    assert [body for _r, _p, body in sink.puts[parts : 2 * parts]] == [b for _r, _p, b in first]
    assert _extracted([body for _route, _path, body in first], tmp_path) == files
    assert sink.puts[-1][2] == small and len(sink.puts) == 2 * parts + 1


async def test_put_tar_keeps_every_body_within_30_mib(tmp_path) -> None:
    """At the site's limit: a 40 MiB archive of random files goes in parts, each body at most
    31,457,280 B."""
    files, data = _tree_tar(10, 4 * 1024 * 1024)
    sink = TarSink()
    async with _sink_client(sink) as client:
        await client.put_tar("sbx-1", "/data", data)
    assert len(data) > 31_457_280 and len(sink.puts) == 2
    assert all(len(body) <= 31_457_280 for _route, _path, body in sink.puts)
    assert _extracted([body for _route, _path, body in sink.puts], tmp_path) == files


async def test_uploads_over_the_limit_that_cannot_be_split_are_refused_before_any_request(
    monkeypatch,
) -> None:
    """``file_put`` (the sandbox's file upload, one request) refuses a body over the limit, and
    ``put_tar`` an archive with a member that cannot fit a part, both ``payload_too_large``
    before any request; ``file_put`` at the limit is sent."""
    from chutes_sandboxes import archives

    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    sink = TarSink()
    async with _sink_client(sink) as client:
        with pytest.raises(ChutesRequestError) as over:
            await client.file_put("sbx-1", "/tmp/a", os.urandom(64 * 1024 + 1))
        assert over.value.error_code == "payload_too_large"
        with pytest.raises(ChutesRequestError) as member:
            await client.put_tar("sbx-1", "/app", _tree_tar(1, 80 * 1024)[1])
        assert member.value.error_code == "payload_too_large"
        assert sink.puts == []
        await client.file_put("sbx-1", "/tmp/a", os.urandom(64 * 1024))
    assert [route for route, _path, _body in sink.puts] == ["files"]


def _plain_tar(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


async def test_put_tar_sends_the_one_part_and_never_the_body_over_the_limit(
    tmp_path, monkeypatch
) -> None:
    """The limit is 64 KiB here: a plain archive over the limit that gzips into one part is sent as
    that part, never as itself; and an archive over the limit that holds no member is refused
    ``invalid_request`` before any request."""
    from chutes_sandboxes import archives

    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    files = {"zeros.bin": bytes(100 * 1024)}
    data = _plain_tar(files)
    sink = TarSink()
    async with _sink_client(sink) as client:
        await client.put_tar("sbx-1", "/app", data)
        with pytest.raises(ChutesRequestError) as empty:
            await client.put_tar("sbx-1", "/app", bytes(80 * 1024))
    assert empty.value.error_code == "invalid_request"
    ((route, _path, body),) = sink.puts
    assert route == "tar" and body != data and len(body) <= 64 * 1024
    assert body[:2] == b"\x1f\x8b"
    assert _extracted([body], tmp_path) == files


@pytest.mark.parametrize("form", ["gnu", "1.0"])
async def test_put_tar_refuses_an_archive_to_split_holding_a_sparse_member_before_any_request(
    monkeypatch, form
) -> None:
    """The limit is 64 KiB here: ``put_tar`` and ``put_tar_parts`` of an archive over the limit
    holding a sparse member (GNU's old form, PAX 1.0) are ``invalid_request`` before any request;
    within the limit the archive is sent as it is."""
    from chutes_sandboxes import archives
    from tests.unit.test_archives import _with_sparse

    data = _with_sparse(form)
    sink = TarSink()
    async with _sink_client(sink) as client:
        monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
        for send in (client.put_tar, client.put_tar_parts):
            with pytest.raises(ChutesRequestError) as refused:
                await send("sbx-1", "/app", data)
            assert refused.value.error_code == "invalid_request"
            assert "is a sparse member" in str(refused.value)
        assert sink.puts == []
        monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", len(data))
        await client.put_tar("sbx-1", "/app", data)
    assert sink.puts == [("tar", "/app", data)]


# An isolated sandbox's TD runs at most two GET /tar at once; a third is refused before any record,
# 429 too_many_operations (retryable), which the API passes on with no Retry-After. The directory
# download (``get_tar``: Harbor's ``download_dir`` and the runner's environment) sends it again
# with the client's jittered backoff, each wait at most 60 s and at least the Retry-After, past
# ``max_attempts``, for up to ``TAR_BUSY_WAIT_SECONDS`` (120 s) in all, then raises the refusal.
# Other codes, and too_many_operations on other routes, keep ``max_attempts``.
TAR_GETS_BUSY = {
    "disposition": "td_unrecorded",
    "records": None,
    "td_status": None,
    "td_error_code": None,
}


def _tar_gets_busy(retry_after: str | None = None) -> httpx.Response:
    body = _envelope_body(
        "too_many_operations",
        TAR_GETS_BUSY,
        retryable=True,
        message="2 GET /tar operations are running",
    )
    headers = {"Retry-After": retry_after} if retry_after is not None else {}
    return httpx.Response(429, content=body, headers=headers)


def _archive(tar: bytes) -> httpx.Response:
    return httpx.Response(200, content=tar, headers={"X-Sandbox-Content-Sha256": _sha(tar)})


class FakeClock:
    """The client's clock and sleep: time moves only when the client sleeps."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _direct_client(sandbox_api: ScriptedApi, clock: FakeClock, **kwargs):
    from chutes_sandboxes.client import SandboxClient

    return SandboxClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": "tok_" + "a" * 40},
        transport=sandbox_api.transport(),
        sleep=clock.sleep,
        clock=clock,
        **kwargs,
    )


async def test_a_tar_download_refused_for_the_tds_two_at_once_is_sent_again_after_backoff() -> None:
    sandbox_api, clock = ScriptedApi(), FakeClock()
    client = _direct_client(sandbox_api, clock)
    tar = _tar_of({"a": b"1"})
    sandbox_api.add(
        "GET", f"/v1/sandboxes/{SID}/tar", _tar_gets_busy(), _tar_gets_busy(), _archive(tar)
    )
    assert (await client.get_tar(SID, "/logs/verifier")).data == tar
    assert len(sandbox_api.seen) == 3
    assert all(r.url.params.get("path") == "/logs/verifier" for r in sandbox_api.seen)
    # backoff_base 0.5 s doubled per attempt, each with up to a quarter more at random
    assert len(clock.sleeps) == 2
    assert 0.5 <= clock.sleeps[0] <= 0.625 and 1.0 <= clock.sleeps[1] <= 1.25


async def test_a_tar_download_waits_past_its_attempts_for_a_free_place_within_120_s() -> None:
    """Refused for the first 30 s, then served: the download is sent past ``max_attempts`` (5)
    and completes, each wait at most 60 s, all within the 120 s budget."""
    sandbox_api, clock = ScriptedApi(), FakeClock()
    client = _direct_client(sandbox_api, clock, max_attempts=5)
    tar = _tar_of({"a": b"1"})

    async def busy_for_30_s() -> httpx.Response:
        return _tar_gets_busy() if clock.now < 30 else _archive(tar)

    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/tar", *[busy_for_30_s for _ in range(20)])
    assert (await client.get_tar(SID, "/logs/agent")).data == tar
    assert len(sandbox_api.seen) > 5 and len(clock.sleeps) == len(sandbox_api.seen) - 1
    assert 30 <= clock.now <= 120 and max(clock.sleeps) <= 60


async def test_a_tar_download_refused_to_the_end_of_its_budget_raises_after_120_s() -> None:
    """Always refused: the waits grow by the backoff to its 60 s cap, the last one is cut to
    what is left of the 120 s, and the request sent at 120 s is the last; its refusal is raised,
    retryable, as before the budget."""
    sandbox_api, clock = ScriptedApi(), FakeClock()
    client = _direct_client(sandbox_api, clock, max_attempts=5)
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/tar", *[_tar_gets_busy() for _ in range(30)])
    with pytest.raises(ApiError) as info:
        await client.get_tar(SID, "/logs/verifier")
    assert info.value.status == 429 and info.value.error_code == "too_many_operations"
    assert info.value.retryable and not info.value.after_unknown
    assert clock.now == pytest.approx(120.0)
    assert len(sandbox_api.seen) == 9 and len(clock.sleeps) == 8 and max(clock.sleeps) <= 60


async def test_a_tar_download_waits_its_retry_after_and_never_past_the_budget() -> None:
    sandbox_api, clock = ScriptedApi(), FakeClock()
    client = _direct_client(sandbox_api, clock)
    tar = _tar_of({"a": b"1"})
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/tar", _tar_gets_busy("5"), _archive(tar))
    assert (await client.get_tar(SID, "/logs/agent")).data == tar
    assert clock.sleeps == [5.0]
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/tar", _tar_gets_busy("121"))
    with pytest.raises(ApiError) as info:
        await client.get_tar(SID, "/logs/agent")
    assert info.value.error_code == "too_many_operations" and clock.sleeps == [5.0]


async def test_other_refusals_and_routes_keep_their_attempts() -> None:
    """``rate_limited`` on GET /tar, and ``too_many_operations`` on GET /files, stop after
    ``max_attempts`` as before: the budget is GET /tar's too_many_operations alone."""
    sandbox_api, clock = ScriptedApi(), FakeClock()
    client = _direct_client(sandbox_api, clock, max_attempts=5)
    rate_limited = _envelope_body("rate_limited", retryable=True)
    sandbox_api.add(
        "GET",
        f"/v1/sandboxes/{SID}/tar",
        *[httpx.Response(429, content=rate_limited) for _ in range(10)],
    )
    with pytest.raises(ApiError) as info:
        await client.get_tar(SID, "/logs/agent")
    assert info.value.error_code == "rate_limited" and len(sandbox_api.seen) == 5
    sandbox_api.add("GET", f"/v1/sandboxes/{SID}/files", *[_tar_gets_busy() for _ in range(10)])
    with pytest.raises(ApiError) as info:
        await client.get_file(SID, "/logs/agent/a")
    assert info.value.error_code == "too_many_operations" and len(sandbox_api.seen) == 10


async def test_the_runner_sends_a_refused_tar_download_again_under_its_key_in_one_call() -> None:
    client, sandbox_api, sink, recorder = _runner_client(max_attempts=5)
    recorder.bind(SID, "trial-1")
    tar = _tar_of({"a": b"1"})
    sandbox_api.add(
        "GET",
        f"/v1/sandboxes/{SID}/tar",
        *[_tar_gets_busy() for _ in range(6)],
        _archive(tar),
    )
    assert (await client.get_tar(SID, "/logs/agent")).data == tar
    keys = [r.headers.get("Idempotency-Key") for r in sandbox_api.seen]
    assert len(keys) == 7 and keys[0] and len(set(keys)) == 1
    calls = sink.calls()
    assert [stage for stage, _ in calls] == ["accept", "outcome"]
    assert calls[0][1]["op"] == "tar_get" and calls[1][1]["status"] == "completed"


# ------------------------------------------------------------- the account's list and the prices


def _hours_ago(hours: float) -> str:
    then = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=hours)
    return then.strftime("%Y-%m-%dT%H:%M:%SZ")


async def _made(client, stack, number: int) -> list[str]:
    """``number`` sandboxes, oldest first."""
    for _ in range(number):
        await client.create_sandbox(dict(CREATE), idempotency_key=new_key())
    return list(stack.sandboxes)


async def test_the_list_reads_every_page_and_names_each_sandbox_once(
    fake_client, fake_stack, monkeypatch
) -> None:
    """One is made between the two pages, which moves the last of the first page to the second."""
    from chutes_sandboxes import client as client_mod

    monkeypatch.setattr(client_mod, "LIST_PAGE", 3)
    made = await _made(fake_client, fake_stack, 5)
    request = fake_client.request

    async def between(method, path, **kwargs):
        if kwargs.get("params", {}).get("offset") == 3:
            await _made(fake_client, fake_stack, 1)
        return await request(method, path, **kwargs)

    fake_client.request = between
    views = await fake_client.list_sandboxes()
    assert [view["id"] for view in views] == made[::-1]
    queries = [r["query"] for r in fake_stack.calls("GET", "/v1/sandboxes")]
    assert queries == ["limit=3&offset=0", "limit=3&offset=3"]


async def test_the_list_goes_back_25_hours(fake_client, fake_stack, monkeypatch) -> None:
    from chutes_sandboxes import client as client_mod

    monkeypatch.setattr(client_mod, "LIST_PAGE", 2)
    made = await _made(fake_client, fake_stack, 6)
    for sid, hours in zip(made, (60, 50, 40, 26, 24.5, 1), strict=True):
        fake_stack.sandboxes[sid].created_at = _hours_ago(hours)
    assert [view["id"] for view in await fake_client.list_sandboxes()] == [made[5], made[4]]
    assert len(fake_stack.calls("GET", "/v1/sandboxes")) == 2


@pytest.mark.parametrize(
    "page",
    [
        [],
        {"sandboxes": []},
        {"sandboxes": None, "has_more": False},
        {"sandboxes": [{"id": "sbx-1"}], "has_more": False},
        {"sandboxes": [{"id": "sbx-1", "created_at": "soon"}], "has_more": False},
        {"sandboxes": [{"id": "sbx-1", "created_at": "2026-12-31T00:00:00"}], "has_more": False},
        {"sandboxes": [{"created_at": "2026-12-31T00:00:00Z"}], "has_more": False},
        {"sandboxes": ["sbx-1"], "has_more": False},
    ],
)
async def test_a_list_that_cannot_be_read_is_a_failure(page) -> None:
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "t"},
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=page)),
    )
    with pytest.raises(TransportFailure, match="sandbox list unusable"):
        await client.list_sandboxes()


async def test_the_prices_are_the_sites_by_tee(fake_client, fake_stack) -> None:
    assert await fake_client.hourly_prices() == {"tdx": 0.2225, "sev-snp": 0.186}
    fake_stack.hourly = {"tdx": 0.25, "sev-snp": None}
    assert await fake_client.hourly_prices() == {"tdx": 0.25}
    (first, _) = fake_stack.calls("GET", "/usage")
    assert first["url"] == "https://sandbox.test/usage"


@pytest.mark.parametrize(
    "usage",
    [
        "[]",
        "{}",
        '{"items": []}',
        '{"items": 5}',
        '{"items": [{"hourly": 0.3}]}',
        *(
            pytest.param(f'{{"items": [{{"tee_type": "tdx", "hourly": {value}}}]}}', id=value[:9])
            for value in ("null", "true", "0", "-1", "NaN", "Infinity", '"0.2"', "9" * 400)
        ),
    ],
)
async def test_a_usage_without_a_price_is_a_failure(usage) -> None:
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": "t"},
        transport=httpx.MockTransport(lambda request: httpx.Response(200, content=usage)),
    )
    with pytest.raises(TransportFailure, match="names no price"):
        await client.hourly_prices()
