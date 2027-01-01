"""The texts of ``chutes_sandboxes.hints``: what a refusal means and what to do next."""

from __future__ import annotations

import pytest

from chutes_sandboxes import hints, plans
from chutes_sandboxes.client import (
    EDGE_BLOCKED,
    ApiError,
    SandboxClient,
    TransportFailure,
    address_problem,
)
from chutes_sandboxes.reference import parse

SITE = "https://vms.chutes.ai/api/sandbox"
TOKEN = "vsbx1.canary"  # noqa: S105 - a test value


def _client(base_url: str = SITE, name: str = "CHUTES_SANDBOX_TOKEN") -> SandboxClient:
    return SandboxClient(base_url, environ={name: TOKEN})


def _row(source: str | None, repository: str = "sandbox/x", char: str = "1") -> dict:
    return {
        "source_reference": source,
        "repository": repository,
        "manifest_digest": "sha256:" + char * 64,
    }


@pytest.mark.parametrize("name", ["CHUTES_SANDBOX_TOKEN", "CHUTES_VMS_API_KEY"])
def test_a_refused_token_names_its_variable_and_the_token_page(name) -> None:
    text = hints.refused(ApiError(401, "unauthorized", "Sign in to continue."), _client(name=name))
    assert f"the sandbox API does not accept the token in {name}" in text
    assert "https://vms.chutes.ai/sandboxes/token/" in text and f"set {name} to it" in text
    assert TOKEN not in text


def test_the_token_page_is_named_only_for_the_site_that_is_known() -> None:
    assert hints.token_page(SITE + "/") == "https://vms.chutes.ai/sandboxes/token/"
    for other in ("http://127.0.0.1:8080", "https://user:canary@vms.chutes.ai/api/sandbox"):
        assert hints.token_page(other) == "your site's token page"


@pytest.mark.parametrize(
    ("address", "problem"),
    [
        (SITE, None),
        (SITE + "/", None),
        ("http://127.0.0.1:8080", None),
        ("vms.chutes.ai", "is not an http"),
        ("ftp://vms.chutes.ai", "is not an http"),
        ("https://", "is not an http"),
        ("https://[::1", "is not an http"),
        ("https://vms.chutes.ai/api sandbox", "is not an http"),
        (SITE + "/v1", "ends in /v1"),
        (SITE + "?key=canary", "goes on after its path"),
        (SITE + "#canary", "goes on after its path"),
        ("https://user:canary@vms.chutes.ai/api/sandbox", "a user name or a password"),
        ("https://canary@vms.chutes.ai", "a user name or a password"),
        ("vsbx1.canary", "holds a token"),
        ("https://VSBX1.canary/", "holds a token"),
        ("cvk_0123456789abcdef_canary", "holds a token"),
    ],
)
def test_an_address_that_cannot_be_used_is_told_without_its_value(address, problem) -> None:
    text = address_problem(address)
    assert (text is None) if problem is None else (text is not None and problem in text)
    assert "canary" not in str(text)


@pytest.mark.parametrize(
    "address",
    ["https://sandbox.test:canary", "https://user:canary@sandbox.test", "https://vsbx1.canary/"],
)
def test_the_client_and_the_images_command_refuse_it_too(address, monkeypatch, capsys) -> None:
    from chutes_sandboxes import images

    with pytest.raises(ValueError, match="the address in base_url (is|holds)") as info:
        SandboxClient(address, environ={})
    assert "canary" not in str(info.value)
    monkeypatch.setenv("CHUTES_SANDBOX_URL", address)
    assert images.main(["list"]) == 2
    printed = capsys.readouterr().err
    assert "the address in CHUTES_SANDBOX_URL" in printed and "canary" not in printed


@pytest.mark.parametrize(
    ("exc", "refused", "says"),
    [
        (ApiError(401, "unauthorized"), True, "does not accept the token"),
        (ApiError(401, "http_401"), True, "does not accept the token"),
        (ApiError(402, "chutes_balance_required", "Add credits."), True, "Add credits."),
        (ApiError(403, "forbidden", "This key may not."), True, "This key may not."),
        (ApiError(403, "forbidden"), True, "refused the request with status 403"),
        (ApiError(404, "not_found", "Not found."), True, "Not found."),
        (ApiError(403, "http_403"), False, f"status 403, and not from a sandbox API.*{SITE}"),
        (ApiError(404, "http_404"), False, f"status 404, and not from a sandbox API.*{SITE}"),
        (ApiError(409, "http_409"), False, "status 409, and not from a sandbox API"),
        (ApiError(403, EDGE_BLOCKED, "The firewall refused it."), False, "The firewall refused"),
        (ApiError(500, "internal_error", "Try again."), False, "GET /v1/sets failed.*Try again"),
        (ApiError(503, "edge_api_not_open"), False, "GET /v1/sets failed.*status 503"),
        (TransportFailure("connect failed: ConnectError", sent=False), False, "CHUTES_SANDBOX_URL"),
    ],
)
def test_a_failed_read_is_a_refusal_only_when_the_site_answered_with_one(
    exc, refused, says
) -> None:
    address = "https://sandbox.test/canary"
    was, code, text = hints.failed_read(exc, "GET /v1/sets", _client(address))
    assert was is refused and code == getattr(exc, "error_code", "transport_error")
    pytest.raises(ValueError, _raise, text).match(says)
    assert "canary" not in text


def _raise(text: str) -> None:
    raise ValueError(text)


def test_a_refused_plan_says_which_entry_and_why() -> None:
    details = {"path": "agent.allow[1]", "reason": "not_hostname"}
    exc = ApiError(400, "egress_policy_invalid", "The egress plan is refused", details=details)
    text = hints.refused(exc, _client())
    assert text.startswith("agent.allow[1] is not a host name: write a name such as pypi.org")
    unknown = ApiError(400, "egress_policy_invalid", "x", details={"reason": "new", "path": "a"})
    assert hints.refused(unknown, _client()) == "a is refused (new)"


def test_every_reason_of_the_shared_plan_module_has_a_text() -> None:
    """The reasons ``egress_plan`` raises are the ones the texts explain."""
    import re
    from pathlib import Path

    source = Path(plans.ep.__file__).read_text()
    raised = set(re.findall(r"EgressPlanError\(\s*\"([a-z_]+)\"", source))
    assert raised and raised <= set(plans.REFUSAL_TEXTS)


def test_an_unknown_image_names_the_command_for_its_registry() -> None:
    text = hints.unknown_image("ghcr.io/example/tools:1.0")
    assert "images import ghcr.io/example/tools:1.0" in text and "Ready to use" not in text
    text = hints.unknown_image("quay.io/example/tools:1.0")
    assert "images upload <archive>" in text and "images import" not in text
    text = hints.unknown_image("sandbox/u/x/tools@sha256:" + "1" * 64)
    assert text.endswith("List them: chutes-sandboxes images list")
    assert "write a name such as python:3.12-slim" in hints.unknown_image("Not An Image")


def test_the_images_there_are_lead_with_the_wanted_repositorys_tags() -> None:
    rows = [
        _row("docker.io/library/alpine:3.20"),
        _row("docker.io/library/python:3.12-slim"),
        _row("docker.io/library/python:3.12-slim", char="2"),
        _row("ghcr.io/example/tools:1.0"),
        _row(None, "sandbox/u/abc/mine", "3"),
        {"source_reference": None},
    ]
    assert hints.image_names(rows, parse("python:3.13")) == [
        "python:3.12-slim",
        "alpine:3.20",
        "ghcr.io/example/tools:1.0",
        "sandbox/u/abc/mine@sha256:" + "3" * 64,
    ]
    many = [_row(f"docker.io/library/i{n}:1") for n in range(hints.IMAGES_NAMED + 3)]
    assert hints.unknown_image("python:3.13", many).endswith(":1 and 3 more")


@pytest.mark.parametrize(
    "output",
    [
        "socket.gaierror: [Errno -3] Temporary failure in name resolution",
        "curl: (6) Could not resolve host: pypi.org",
        "wget: unable to resolve host address 'pypi.org'",
        "wget: bad address 'pypi.org'",
        "Error: getaddrinfo EAI_AGAIN registry.npmjs.org",
        "dial tcp: lookup example.org: no such host",
    ],
)
def test_a_failed_name_lookup_says_what_the_sandbox_may_reach(output) -> None:
    form = "allow=['pypi.org']"
    closed = {"agent": {"allow": []}, "setup": None}
    text = hints.no_network(output, closed, "agent", form)
    assert text is not None and "has no network access" in text and form in text
    some = {"agent": {"allow": [{"host": "pypi.org"}]}, "setup": {"allow": []}}
    assert "may reach only pypi.org" in str(hints.no_network(output, some, "agent", form))
    assert "has no network access" in str(hints.no_network(output, some, "setup", form))
    unknown = str(hints.no_network(output, None, "agent", form))
    assert "only the hosts named when it was created" in unknown and form in unknown
    public = {"agent": {"allow": [{"host": "*"}]}}
    assert hints.no_network(output, public, "agent", form) is None
    assert hints.no_network("exit status 1", closed, "agent", form) is None
