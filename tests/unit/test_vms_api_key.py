"""A vms API key as the client's bearer (``cvk_<16 hex>_<43 base64url>``): read from
``CHUTES_SANDBOX_TOKEN`` or, when that is unset or empty, ``CHUTES_VMS_API_KEY``; covered by the
secret-env guard whether or not it is the active bearer; redacted from log text; and the site's own
refusals of a key in the client's closed error table, with the API's refusal of Chutes-model
billing for such a caller. Every key here is a synthetic value of the documented shape."""

from __future__ import annotations

import base64
import json
import logging

import httpx
import pytest
from chutes_sandboxes_runner import child

from chutes_sandboxes import client as client_mod
from chutes_sandboxes import errors, models
from chutes_sandboxes.client import KNOWN_CODES, VMS_KEY_CODES, ApiError, SandboxClient
from chutes_sandboxes.credentials import (
    KEY_ENV,
    TOKEN_ENV,
    VMS_API_KEY,
    BearerUnavailable,
    CredentialHolder,
    RedactingFilter,
    SecretEnvRefused,
    active_bearer,
    environ_bearer,
    refuse_secret_env,
)
from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.anyio
KEY = "cvk_0123456789abcdef_" + "Synthetic-Key_Value" + "0" * 24
OTHER_KEY = "cvk_fedcba9876543210_" + "x" * 43
TOKEN = "vsbx1." + "t" * 40
URL = "https://site.test/api/sandbox"


def test_the_synthetic_keys_have_the_documented_shape() -> None:
    assert len(KEY) == len(OTHER_KEY) == 64
    assert VMS_API_KEY.fullmatch(KEY) and VMS_API_KEY.fullmatch(OTHER_KEY)


def test_the_key_variable_is_read_when_the_token_is_unset_or_empty() -> None:
    holder = CredentialHolder()
    assert active_bearer(holder, {KEY_ENV: KEY}) == KEY
    assert active_bearer(holder, {TOKEN_ENV: "", KEY_ENV: KEY}) == KEY
    assert active_bearer(holder, {TOKEN_ENV: TOKEN, KEY_ENV: KEY}) == TOKEN
    assert environ_bearer({}) is None
    holder.set_token("held-token")
    assert active_bearer(holder, {KEY_ENV: KEY}) == "held-token"


def test_a_key_is_accepted_in_the_token_variable() -> None:
    assert active_bearer(CredentialHolder(), {TOKEN_ENV: KEY}) == KEY


def test_no_bearer_names_both_variables_and_never_the_value() -> None:
    with pytest.raises(BearerUnavailable) as info:
        active_bearer(CredentialHolder(), {KEY_ENV: "bad key with spaces"})
    assert TOKEN_ENV in str(info.value) and KEY_ENV in str(info.value)
    assert "bad key" not in str(info.value)


def test_the_guard_refuses_a_value_carrying_the_key() -> None:
    environ = {TOKEN_ENV: TOKEN, KEY_ENV: KEY, "CHUTES_SANDBOX_ENV_ALLOW": KEY_ENV}
    # The key is refused even when it is not the active bearer and its variable is allowed.
    for value in (KEY, f"Bearer {KEY}", f"x{KEY}y"):
        with pytest.raises(SecretEnvRefused) as info:
            refuse_secret_env({"V": value}, bearer=TOKEN, environ=environ)
        assert info.value.name == "V" and KEY not in str(info.value)
    refuse_secret_env({"V": "unrelated"}, bearer=TOKEN, environ=environ)
    # As the active bearer it is refused too.
    with pytest.raises(SecretEnvRefused):
        refuse_secret_env({"V": KEY}, bearer=KEY, environ={KEY_ENV: KEY})


def test_log_text_shaped_like_a_key_is_redacted(caplog) -> None:
    logger = logging.getLogger("test_vms_api_key")
    logger.addFilter(RedactingFilter())
    with caplog.at_level(logging.INFO, logger="test_vms_api_key"):
        logger.info("bearer %s and %s", KEY, OTHER_KEY)
    assert KEY not in caplog.text and OTHER_KEY not in caplog.text
    assert caplog.text.count("<redacted>") == 2


async def test_the_client_sends_the_key_from_the_key_variable_as_its_bearer() -> None:
    seen: list[str] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["authorization"])
        return httpx.Response(200, json={"account": "a"})

    client = SandboxClient(
        environ={"CHUTES_SANDBOX_URL": URL, KEY_ENV: KEY}, transport=httpx.MockTransport(handle)
    )
    try:
        assert await client.whoami() == {"account": "a"}
    finally:
        await client.aclose()
    assert seen == [f"Bearer {KEY}"]
    assert KEY not in repr(client)


def test_the_sites_key_refusals_are_known_codes_with_their_statuses() -> None:
    assert VMS_KEY_CODES == {
        "key_invalid": 401,
        "key_expired": 401,
        "key_revoked": 401,
        "key_scope_missing": 403,
        "key_account_not_admitted": 403,
        "key_chutes_models_not_allowed": 403,
        "api_key_rate_limited": 429,
    }
    assert set(VMS_KEY_CODES) <= KNOWN_CODES


def test_no_key_refusal_proves_a_replayed_create_left_nothing() -> None:
    """The site answers these for the key before the API sees the request, so on a create's
    replay they say nothing about what the first attempt created: none counts as proof that no
    sandbox exists (the replay stays unresolved, fail-safe)."""
    assert not set(VMS_KEY_CODES) & client_mod._ABSENT_ON_REPLAY


async def test_a_policy_note_carrying_the_key_is_refused_when_it_is_not_the_bearer() -> None:
    """The OpenShell revision note is recorded and exported: a note carrying the key in
    CHUTES_VMS_API_KEY, raw or encoded, is refused before any request, as the secret-env guard
    refuses it, also while CHUTES_SANDBOX_TOKEN is the bearer."""
    seen: list[httpx.Request] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"revision": 1, "within_fence": True})

    client = SandboxClient(
        environ={"CHUTES_SANDBOX_URL": URL, TOKEN_ENV: TOKEN, KEY_ENV: KEY},
        transport=httpx.MockTransport(handle),
    )
    try:
        for note in (f"rotate {KEY}", base64.urlsafe_b64encode(KEY.encode()).decode()):
            with pytest.raises(ValueError, match="carries a secret value") as info:
                await client.openshell_policy(
                    "sid", "policy", if_revision=0, idempotency_key="k" * 32, note=note
                )
            assert KEY not in str(info.value)
        assert seen == []
    finally:
        await client.aclose()


@pytest.mark.parametrize("code", sorted(VMS_KEY_CODES))
async def test_a_key_refusal_is_raised_with_its_code_after_one_attempt(code) -> None:
    sent: list[httpx.Request] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        body = {"error_code": code, "message": "refused", "retryable": False, "details": {}}
        return httpx.Response(VMS_KEY_CODES[code], content=json.dumps(body).encode())

    async def sleep(seconds: float) -> None:
        raise AssertionError("not sent again")

    client = SandboxClient(
        environ={"CHUTES_SANDBOX_URL": URL, KEY_ENV: KEY},
        transport=httpx.MockTransport(handle),
        sleep=sleep,
    )
    try:
        with pytest.raises(ApiError) as caught:
            await client.whoami()
    finally:
        await client.aclose()
    assert len(sent) == 1
    assert (caught.value.status, caught.value.error_code) == (VMS_KEY_CODES[code], code)
    assert KEY not in str(caught.value)


async def test_a_retryable_key_rate_limit_is_sent_again_after_its_retry_after() -> None:
    answers = [
        httpx.Response(
            429,
            headers={"Retry-After": "2"},
            content=json.dumps({"error_code": "api_key_rate_limited", "retryable": True}).encode(),
        ),
        httpx.Response(200, json={"account": "a"}),
    ]
    sleeps: list[float] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        return answers.pop(0)

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    client = SandboxClient(
        environ={"CHUTES_SANDBOX_URL": URL, KEY_ENV: KEY},
        transport=httpx.MockTransport(handle),
        sleep=sleep,
    )
    try:
        assert await client.whoami() == {"account": "a"}
    finally:
        await client.aclose()
    assert answers == [] and sleeps and sleeps[0] >= 2


def test_the_runner_refuses_a_key_in_its_environment() -> None:
    with pytest.raises(SystemExit, match=KEY_ENV):
        child.check_environment({KEY_ENV: KEY})
    child.check_environment({"PATH": "/usr/bin"})


def test_the_models_check_reads_the_site_with_the_key_alone() -> None:
    assert models._site({"CHUTES_SANDBOX_URL": URL, KEY_ENV: KEY}) == URL
    assert models._site({"CHUTES_SANDBOX_URL": URL}) is None


def test_the_apis_chutes_billing_refusal_is_mirrored() -> None:
    assert errors.CHUTES_BILLING_NOT_GRANTED == "chutes_billing_not_granted"
    assert errors.CHUTES_BILLING_NOT_GRANTED_MESSAGE == (
        "This caller may not bill Chutes models to the account"
    )
    for field in ("model_credential", "credential"):
        details = {"field": field, "reason": "chutes_billing_not_granted"}
        assert errors.is_chutes_billing_not_granted("forbidden", details)
    reason = {"reason": "chutes_billing_not_granted"}
    assert not errors.is_chutes_billing_not_granted("forbidden", dict(reason, field="model"))
    assert not errors.is_chutes_billing_not_granted(
        "invalid_request", dict(reason, field="credential")
    )
    assert not errors.is_chutes_billing_not_granted("forbidden", None)
    # The published contract copy names it under forbidden.
    codes = json.loads((REPO_ROOT / "tests/fixtures/api/error-codes.json").read_text())["codes"]
    (forbidden,) = [c for c in codes if c["error_code"] == "forbidden"]
    assert "chutes_billing_not_granted" in forbidden["meaning"]
