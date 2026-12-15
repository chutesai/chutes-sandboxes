"""Client 0.5.2: a 403 the site's web firewall answers (Cloudflare's HTML block page, with its
``cf-ray`` header) is the non-retryable ``edge_blocked`` error naming the ray id, after one attempt;
client 0.5.1 read it as an undecodable reply, sent the exec four more times under its ``exec_id``
and raised a bare ``http_403``. A JSON 403 (the /v1 envelope, or the site backend's
``{"detail": ...}``) is read as before, and an HTML 403 without ``cf-ray`` too. The OpenShell
credentials route, which has its own loop, reports the block the same way, after one attempt."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from chutes_sandboxes.client import EDGE_BLOCKED, KNOWN_CODES, ApiError, SandboxClient

pytestmark = pytest.mark.anyio
SID = "13b98565-5086-4dcb-9c60-0fd37afe9082"
RAY = "a6242e4ecc3ff2f9-EWR"
BLOCK_PAGE = (
    b"<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head>"
    b"<body><h1>Sorry, you have been blocked</h1></body></html>"
)
ENVIRON = {"CHUTES_SANDBOX_URL": "https://site.test/api/sandbox", "CHUTES_SANDBOX_TOKEN": "t" * 24}


class Edge:
    """A site whose answers to the exec route are scripted: every request is counted."""

    def __init__(self, answer: httpx.Response) -> None:
        self.answer = answer
        self.requests: list[httpx.Request] = []

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(
            self.answer.status_code, headers=self.answer.headers, content=self.answer.content
        )


def _client(edge: Edge, sleeps: list[float]) -> SandboxClient:
    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    return SandboxClient(environ=ENVIRON, transport=httpx.MockTransport(edge.handle), sleep=sleep)


async def _exec(edge: Edge) -> tuple[ApiError, list[float]]:
    sleeps: list[float] = []
    client = _client(edge, sleeps)
    try:
        with pytest.raises(ApiError) as caught:
            await client.exec(SID, ["bash", "-c", "perl -v"], timeout_seconds=60)
    finally:
        await client.aclose()
    return caught.value, sleeps


async def test_an_html_403_with_a_ray_id_is_edge_blocked_after_one_attempt() -> None:
    edge = Edge(
        httpx.Response(
            403,
            headers={"content-type": "text/html; charset=UTF-8", "cf-ray": RAY},
            content=BLOCK_PAGE,
        )
    )
    error, sleeps = await _exec(edge)
    assert len(edge.requests) == 1 and sleeps == []
    assert (error.status, error.error_code, error.retryable) == (403, EDGE_BLOCKED, False)
    assert error.details == {"cf_ray": RAY}
    # The check is a 403 that is not JSON with a ray id, so the message says who refused it and
    # names the ray id; it does not claim the request never reached the site.
    assert error.message == (
        f"the site's web firewall (Cloudflare) refused the request (ray {RAY}); it was not sent "
        "again"
    )
    assert "reached" not in error.message
    assert RAY in str(error) and error.after_unknown is False
    assert error.body == BLOCK_PAGE
    assert EDGE_BLOCKED not in KNOWN_CODES  # the client's own code, never an API answer


async def test_a_ray_id_that_is_not_one_is_named_unknown() -> None:
    edge = Edge(httpx.Response(403, headers={"cf-ray": "x" * 200 + " <b>"}, content=BLOCK_PAGE))
    error, _sleeps = await _exec(edge)
    assert error.error_code == EDGE_BLOCKED and error.details == {"cf_ray": "unknown"}
    assert len(edge.requests) == 1


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (
            {
                "error_code": "forbidden",
                "message": "not admitted",
                "retryable": False,
                "request_id": "be-1",
            },
            "forbidden",
        ),
        ({"detail": "Request origin is not allowed."}, "http_403"),
    ],
    ids=["envelope", "backend-detail"],
)
async def test_a_json_403_is_read_as_before(body: dict[str, Any], code: str) -> None:
    """Cloudflare puts ``cf-ray`` on every answer it relays: a JSON 403 is the site's own."""
    edge = Edge(
        httpx.Response(
            403,
            headers={"content-type": "application/json", "cf-ray": RAY},
            content=json.dumps(body).encode(),
        )
    )
    error, sleeps = await _exec(edge)
    assert len(edge.requests) == 1 and sleeps == []
    assert error.error_code == code and error.retryable is False
    assert "cf_ray" not in error.details


async def test_an_html_403_without_a_ray_id_is_an_undecodable_reply_as_before() -> None:
    """No ``cf-ray``: not the edge's block, so the undecodable-reply rule stands (an exec is
    resendable under its ``exec_id``, then raised as ``http_403``)."""
    edge = Edge(httpx.Response(403, headers={"content-type": "text/html"}, content=BLOCK_PAGE))
    error, sleeps = await _exec(edge)
    assert error.error_code == "http_403" and error.after_unknown is True
    assert len(edge.requests) == 5 and len(sleeps) == 4


async def _credentials(edge: Edge) -> tuple[ApiError, list[float]]:
    sleeps: list[float] = []
    client = _client(edge, sleeps)
    try:
        with pytest.raises(ApiError) as caught:
            await client.openshell_credentials(SID, b'{"ciphertext":"x","header":{}}')
    finally:
        await client.aclose()
    return caught.value, sleeps


async def test_the_credentials_route_reports_an_edge_block_and_sends_it_once() -> None:
    edge = Edge(
        httpx.Response(
            403,
            headers={"content-type": "text/html; charset=UTF-8", "cf-ray": RAY},
            content=BLOCK_PAGE,
        )
    )
    error, sleeps = await _credentials(edge)
    assert len(edge.requests) == 1 and sleeps == []
    assert (error.status, error.error_code, error.retryable) == (403, EDGE_BLOCKED, False)
    assert error.details == {"cf_ray": RAY} and RAY in error.message
    assert error.body == BLOCK_PAGE


async def test_the_credentials_routes_json_403_is_read_as_before() -> None:
    body = {
        "error_code": "forbidden",
        "message": "not admitted",
        "retryable": False,
        "request_id": "be-1",
    }
    edge = Edge(
        httpx.Response(
            403,
            headers={"content-type": "application/json", "cf-ray": RAY},
            content=json.dumps(body).encode(),
        )
    )
    error, sleeps = await _credentials(edge)
    assert len(edge.requests) == 1 and sleeps == []
    assert error.error_code == "forbidden" and "cf_ray" not in error.details
