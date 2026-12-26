"""The form of a Chutes invocation nonce: a bare ``secrets.token_urlsafe(24)`` token (32
characters) or the same token after its minute bucket and a dot (``{unix_time // 60}.{token}``,
41 characters today). The instance listing's parse and the shared module's chat check (the client's
and the runner's copies) take both forms and keep the nonce exactly as listed; a nonce that is not
header-safe (it is sent in ``X-E2E-Nonce``) is refused. An instance's ``config_id`` is kept as
the listing gives it, whatever its value, and never refuses the listing (check I4 compares it, in
VM image 1.6.0's bound form only); its ``version`` is not read."""

from __future__ import annotations

import json

import pytest
from chutes_sandboxes_runner import sandbox_session as runner_ss

from chutes_sandboxes import sandbox_session as client_ss
from chutes_sandboxes.e2ee import listing
from tests.fakes import e2ee as fx

BARE = "nonce-for-tests-aaaaaaaaaaaaaaaa"  # 32 URL-safe characters, as token_urlsafe(24) gives
BUCKETED = f"29963249.{BARE}"  # the minute bucket of 2026-12-20, a dot, the token
EXTRA = {
    "config_id": "00000000-0000-4000-8000-0000000000c1",
    "version": "00000000-0000-5000-8000-0000000000e1",
}
NOT_HEADER_SAFE = [
    pytest.param(BUCKETED[:20] + "\r" + BUCKETED[20:], id="cr"),
    pytest.param(BUCKETED[:20] + "\n" + BUCKETED[20:], id="lf"),
    pytest.param(BUCKETED[:20] + " " + BUCKETED[20:], id="space"),
    pytest.param(BUCKETED.replace(".", ":"), id="colon"),
    pytest.param("a" * 129, id="129-characters"),
]


def _listing(nonces: list[str], **extra: object) -> bytes:
    value = json.loads(fx.listing_body(fx.Instance()))
    value["instances"][0].update(nonces=nonces, **extra)
    return json.dumps(value).encode()


def test_the_nonce_forms_are_what_chutes_issues() -> None:
    assert len(BARE) == 32 and len(BUCKETED) == 41 and BUCKETED.index(".") == 8


def test_a_bucketed_and_a_bare_nonce_are_listed_exactly_as_issued() -> None:
    parsed = listing.parse_listing(_listing([BUCKETED, BARE, "a" * 128]), fx.CHUTE)
    (instance,) = parsed.instances
    assert instance.nonces == (BUCKETED, BARE, "a" * 128)


def test_config_id_is_kept_as_it_came_and_version_is_not_read() -> None:
    body = _listing([BUCKETED], **EXTRA)
    parsed = listing.parse_listing(body, fx.CHUTE)
    (instance,) = parsed.instances
    assert instance.nonces == (BUCKETED,) and instance.instance_id == fx.Instance().instance_id
    assert instance.config_id == EXTRA["config_id"]
    assert not hasattr(instance, "version")


@pytest.mark.parametrize("config_id", [7, "", "x" * 300, ["k"], None])
def test_a_malformed_config_id_does_not_refuse_the_listing(config_id) -> None:
    (instance,) = listing.parse_listing(
        _listing([BUCKETED], config_id=config_id), fx.CHUTE
    ).instances
    assert instance.config_id == config_id


@pytest.mark.parametrize("nonce", NOT_HEADER_SAFE)
def test_a_nonce_that_is_not_header_safe_refuses_the_listing(nonce: str) -> None:
    with pytest.raises(listing.ListingError, match="header-safe") as exc:
        listing.parse_listing(_listing([BUCKETED, nonce]), fx.CHUTE)
    assert exc.value.code == "listing_refused"


@pytest.mark.parametrize("module", [client_ss, runner_ss], ids=["client", "runner"])
def test_the_shared_module_copies_take_the_listings_nonce_form(module) -> None:
    assert module._INVOCATION_NONCE.pattern == listing.INVOCATION_NONCE.pattern
    for nonce in (BUCKETED, BARE, "a" * 128):
        assert module._INVOCATION_NONCE.fullmatch(nonce)
    for case in NOT_HEADER_SAFE:
        assert module._INVOCATION_NONCE.fullmatch(case.values[0]) is None
