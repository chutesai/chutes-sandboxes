"""``python -m chutes_sandboxes.models check <model>`` against a fake site (``GET /v1/models``) and
a fake inference API behind the client's transport seam; nothing reaches the network. The listing
check (listed, unlisted with close matches, skipped without the site's variables), the endpoint
check (one POST of one output token, each status class, the timeout, no key, litellm's key order),
the exit status, the usage errors, and that no output line or log record carries a key or the token.

For a Chutes API base the plaintext call goes only for a model Chutes' keyless model list carries
without confidential compute, labelled "not attested"; a Chutes TEE model, an unlisted model or an
unreadable list is refused unless ``CHUTES_SANDBOX_MODEL_E2EE=off``. The ``--e2ee`` check is
``test_models_e2ee.py``'s."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any

import httpx
import jsonschema
import pytest

from chutes_sandboxes import client as client_mod
from chutes_sandboxes import models
from chutes_sandboxes.client import SandboxClient
from chutes_sandboxes.credentials import HOLDER, SITE_API_URL
from tests.conftest import REPO_ROOT

SITE = "https://sandbox.test"
TOKEN = "fake-site-token-0123456789abcdef"  # noqa: S105 - a fake
CHUTES_KEY = "cpk_fake_chutes_key_0123456789abcdef"
OPENAI_KEY = "sk-fake-openai-key-0123456789abcdef"
SECRETS = (TOKEN, CHUTES_KEY, OPENAI_KEY)
MODEL = "moonshotai/Kimi-K2-Instruct-0905"
LISTED = (
    "Qwen/Qwen3-235B-A22B-Instruct-2507",
    "deepseek-ai/DeepSeek-V3.1",
    MODEL,
    "zai-org/GLM-4.6",
)
OPENAPI = json.loads((REPO_ROOT / "tests/fixtures/api/openapi.json").read_text())
TEE_MODEL = "zai-org/GLM-5-FP8"  # confidential_compute true in the fake Chutes list, no -TEE suffix
CHUTES_LIST_URL = "https://llm.chutes.ai/v1/models"
NOT_ATTESTED = "; not attested (Chutes lists it without confidential compute)"


def _chutes_list() -> dict[str, Any]:
    """Chutes' ``GET https://llm.chutes.ai/v1/models`` (chutes-api ``get_and_store_llm_details``):
    each entry's ``id``, ``chute_id`` and ``confidential_compute``."""
    entries = [
        {"id": model_id, "chute_id": f"chute-{n}", "confidential_compute": False, "object": "model"}
        for n, model_id in enumerate(LISTED)
    ]
    entries.append(
        {"id": TEE_MODEL, "chute_id": "chute-tee", "confidential_compute": True, "object": "model"}
    )
    return {"object": "list", "data": entries}


def _model_list() -> dict[str, Any]:
    """A ``GET /v1/models`` reply in the sandbox API's ``ModelList`` shape (each model names its
    ``chute_id`` as Chutes' list does, or null; for display only)."""
    return {
        "provider": "chutes",
        "fetched_at": "2026-10-25T00:00:00Z",
        "required_features": ["tools"],
        "models": [
            {
                "id": model_id,
                "context_length": 131072,
                "max_output_length": 32768,
                "confidential_compute": False,
                "supported_features": ["tools"],
                "input_modalities": ["text"],
                "chute_id": f"00000000-0000-4000-8000-{index:012d}" if index else None,
            }
            for index, model_id in enumerate(LISTED)
        ],
    }


@dataclass
class Wire:
    """The fake site and inference API: what they answer, and every request they saw."""

    status: int = 200
    delay: float = 0.0
    error: type[Exception] | None = None
    site_body: bytes | None = None
    chutes_status: int = 200
    chutes_body: bytes | None = None
    chutes_error: type[Exception] | None = None
    requests: list[httpx.Request] = field(default_factory=list)

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if (request.method, str(request.url)) == ("GET", CHUTES_LIST_URL):
            if self.chutes_error is not None:
                raise self.chutes_error("fake", request=request)
            if self.chutes_body is not None:
                return httpx.Response(self.chutes_status, content=self.chutes_body)
            return httpx.Response(self.chutes_status, json=_chutes_list())
        if request.url.host == "sandbox.test":
            assert (request.method, request.url.path) == ("GET", "/v1/models")
            if request.headers.get("authorization") != f"Bearer {TOKEN}":
                envelope = {"error_code": "unauthorized", "message": "token", "retryable": False}
                return httpx.Response(401, json=envelope)
            if self.site_body is not None:
                return httpx.Response(200, content=self.site_body)
            if self.delay:
                await asyncio.sleep(self.delay)
            return httpx.Response(200, json=_model_list())
        if self.error is not None:
            raise self.error("fake", request=request)
        if self.delay:
            await asyncio.sleep(self.delay)
        body: dict[str, Any] = {"id": "x", "object": "chat.completion", "choices": []}
        if self.status >= 400:
            body = {"detail": "fake provider answer"}
        return httpx.Response(self.status, json=body)

    def posts(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "POST"]

    def gets(self) -> list[httpx.Request]:
        """The site's GETs."""
        return [r for r in self.requests if r.method == "GET" and r.url.host == "sandbox.test"]

    def chutes_gets(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "GET" and r.url.host != "sandbox.test"]


@pytest.fixture
def wire(monkeypatch):
    fake = Wire()
    monkeypatch.setattr(client_mod, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(fake.handle))
    monkeypatch.setenv("CHUTES_SANDBOX_URL", SITE)
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", TOKEN)
    monkeypatch.setenv("CHUTES_API_KEY", CHUTES_KEY)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("CHUTES_VMS_API_KEY", raising=False)
    HOLDER.clear()
    yield fake
    HOLDER.clear()


def _run(capsys, *argv: str) -> tuple[int, list[str], str]:
    code = models.main(["check", *argv])
    out, err = capsys.readouterr()
    return code, out.splitlines(), err


# ----------------------------------------------------------------------------- the listing


def test_a_listed_model_with_a_working_key_passes_both_checks(wire, capsys) -> None:
    code, lines, err = _run(capsys, MODEL)
    assert code == 0, (lines, err)
    assert lines[0] == f"listing: ok: {MODEL} is one of the site's 4 models"
    assert lines[1].startswith("endpoint: ok: HTTP 200 (the key and the model work) in ")
    assert lines[1].endswith(f" s, key from CHUTES_API_KEY{NOT_ATTESTED}")
    assert len(lines) == 2 and err == ""
    (get,) = wire.gets()
    assert str(get.url) == f"{SITE}/v1/models"
    assert get.headers["authorization"] == f"Bearer {TOKEN}"
    # Chutes' model list decides that the plaintext call may go; it is read without a key.
    (chutes,) = wire.chutes_gets()
    assert str(chutes.url) == CHUTES_LIST_URL and "authorization" not in chutes.headers
    (post,) = wire.posts()
    assert str(post.url) == "https://llm.chutes.ai/v1/chat/completions"
    assert post.headers["authorization"] == f"Bearer {CHUTES_KEY}"
    assert json.loads(post.content) == {
        "model": MODEL,
        "messages": [{"role": "user", "content": "ok"}],
        "max_tokens": 1,
    }


def test_the_fakes_listing_is_the_apis_model_list() -> None:
    operation = OPENAPI["paths"]["/v1/models"]["get"]
    schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
    jsonschema.validate(
        _model_list(),
        {**schema, "components": OPENAPI["components"]},
        cls=jsonschema.Draft202012Validator,
    )


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("moonshotai/kimi-k2-instruct-0905", f"; close matches: {MODEL}"),
        ("Kimi-K2-Instruct-0905", f"; close matches: {MODEL}"),
        ("deepseek-ai/DeepSeek-V3", "; close matches: deepseek-ai/DeepSeek-V3.1"),
        ("openai/gpt-oss-120b", "; no close match"),
    ],
)
def test_an_unlisted_name_fails_and_names_close_matches(wire, capsys, name, expected) -> None:
    code, lines, _ = _run(capsys, name)
    assert code == 1
    assert lines[0] == f"listing: fail: {name} is not listed{expected}"
    # Chutes' list does not carry the name either, so whether it is a TEE model is unknown and
    # no plaintext call goes (fail closed); the line names Chutes' close matches.
    hint = expected.replace("; no close match", "")
    assert lines[1] == (
        f"endpoint: fail: {name} is not in Chutes' model list ({CHUTES_LIST_URL}){hint}; no "
        "call was sent (CHUTES_SANDBOX_MODEL_E2EE=off sends it in plaintext anyway, not attested)"
    )
    assert wire.posts() == []


def test_close_matches_prefers_case_then_the_same_name_then_spelling() -> None:
    ids = ["a/Model-X", "b/model-x", "c/Model-Y", "d/other"]
    assert models.close_matches("A/MODEL-X", ids) == ["a/Model-X", "b/model-x", "c/Model-Y"]
    assert models.close_matches("model-x", ids)[:2] == ["a/Model-X", "b/model-x"]
    assert models.close_matches("zzz/unrelated-name", ids) == []


def test_the_listing_is_skipped_without_the_sites_variables(wire, capsys, monkeypatch) -> None:
    monkeypatch.delenv("CHUTES_SANDBOX_URL")
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN")
    code, lines, _ = _run(capsys, MODEL)
    assert lines[0] == (
        "listing: skipped: no key for sandboxes on this computer. Run chutes-sandboxes login, or "
        "set CHUTES_SANDBOX_TOKEN to a token from https://vms.chutes.ai/sandboxes/token/"
    )
    assert code == 0 and lines[1].startswith("endpoint: ok: ")
    assert wire.gets() == [] and len(wire.posts()) == 1
    assert len(wire.chutes_gets()) == 1
    monkeypatch.setenv("CHUTES_SANDBOX_URL", SITE)
    code, lines, _ = _run(capsys, MODEL)
    assert lines[0] == (
        "listing: skipped: no sandbox token. Set CHUTES_SANDBOX_TOKEN to one from your site's "
        "token page"
    )
    _, lines, _ = _run(capsys, MODEL, "--dry-run")
    assert lines[1].startswith("step 0 listing: skipped (no sandbox token. Set CHUTES_SANDBOX_TOK")
    monkeypatch.delenv("CHUTES_SANDBOX_URL")
    _, lines, _ = _run(capsys, MODEL, "--dry-run")
    assert lines[1].startswith("step 0 listing: skipped (no key for sandboxes on this computer. ")


def test_the_listing_needs_no_address_on_the_site(wire, capsys, monkeypatch) -> None:
    monkeypatch.delenv("CHUTES_SANDBOX_URL")
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.canary")
    _, lines, _ = _run(capsys, MODEL, "--dry-run")
    assert f"GET {SITE_API_URL}/v1/models" in lines[1] and wire.requests == []
    _, lines, _ = _run(capsys, MODEL, "--no-call")
    (asked,) = wire.requests
    assert str(asked.url) == f"{SITE_API_URL}/v1/models" and lines[0].startswith("listing: ")
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", TOKEN)  # another site's
    for more in ([], ["--dry-run"], ["--dry-run", "--e2ee", "--key-file", "/none"]):
        code, lines, err = _run(capsys, MODEL, *more)
        assert (code, lines) == (2, []) and "set CHUTES_SANDBOX_URL" in err
    assert len(wire.requests) == 1


def test_a_refused_or_unusable_listing_fails(wire, capsys, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "another-valid-looking-token")
    code, lines, _ = _run(capsys, MODEL, "--no-call")
    assert code == 1
    assert lines[0] == "listing: fail: refused (401 unauthorized: token)"
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", TOKEN)
    wire.site_body = b"<html>not json"
    code, lines, _ = _run(capsys, MODEL, "--no-call")
    assert code == 1
    assert lines[0].startswith("listing: fail: no usable answer from the site (")
    wire.site_body = b'{"models": "none"}'
    code, lines, _ = _run(capsys, MODEL, "--no-call")
    assert (code, lines[0]) == (1, "listing: fail: the site's model list could not be read")


def test_a_site_that_does_not_answer_fails_within_the_timeout(wire, capsys) -> None:
    wire.delay = 5.0
    code, lines, _ = _run(capsys, MODEL, "--no-call", "--timeout", "0.05")
    assert code == 1
    assert lines[0] == "listing: fail: the site did not answer within 0.05 s"


@pytest.mark.anyio
async def test_the_client_reads_the_model_list(wire) -> None:
    async with SandboxClient() as client:
        listing = await client.models()
    assert [m["id"] for m in listing["models"]] == list(LISTED)


# ---------------------------------------------------------------------------- the endpoint


@pytest.mark.parametrize(
    ("status", "outcome", "meaning", "code"),
    [
        (200, "ok", "the key and the model work", 0),
        (401, "fail", "the key was refused", 1),
        (403, "fail", "the key was refused", 1),
        (400, "fail", "the model was refused; check its name", 1),
        (404, "fail", "the model was refused; check its name", 1),
        (429, "fail", "rate limited", 1),
        (500, "fail", "provider error", 1),
        (502, "fail", "provider error", 1),
        (503, "fail", "provider error", 1),
        (402, "fail", "unexpected status", 1),
    ],
)
def test_each_status_class_has_its_meaning_and_is_sent_once(
    wire, capsys, status, outcome, meaning, code
) -> None:
    wire.status = status
    got, lines, _ = _run(capsys, MODEL)
    assert got == code
    prefix = f"endpoint: {outcome}: HTTP {status} ({meaning}) in "
    assert lines[1].startswith(prefix), lines[1]
    latency, source = lines[1][len(prefix) :].split(" s, ", 1)
    assert float(latency) >= 0 and source == f"key from CHUTES_API_KEY{NOT_ATTESTED}"
    assert len(wire.posts()) == 1


def test_an_endpoint_that_does_not_answer_fails_within_the_timeout(wire, capsys) -> None:
    wire.delay = 5.0
    code, lines, _ = _run(capsys, MODEL, "--timeout", "0.05")
    assert code == 1
    assert lines[1] == (
        f"endpoint: fail: no answer within 0.05 s, key from CHUTES_API_KEY{NOT_ATTESTED}"
    )
    assert len(wire.posts()) == 1


@pytest.mark.parametrize(
    ("error", "line"),
    [
        (httpx.ReadTimeout, "endpoint: fail: no answer within 30 s, key from CHUTES_API_KEY"),
        (httpx.ConnectError, "endpoint: fail: no answer (ConnectError), key from CHUTES_API_KEY"),
    ],
)
def test_a_transport_error_is_reported_and_not_sent_again(wire, capsys, error, line) -> None:
    wire.error = error
    code, lines, _ = _run(capsys, MODEL)
    assert (code, lines[1]) == (1, line + NOT_ATTESTED)
    assert len(wire.posts()) == 1


def test_no_key_reports_no_key_and_sends_nothing(wire, capsys, monkeypatch) -> None:
    monkeypatch.delenv("CHUTES_API_KEY")
    code, lines, _ = _run(capsys, MODEL)
    assert code == 1
    assert lines[1] == "endpoint: fail: no key (set CHUTES_API_KEY or OPENAI_API_KEY)"
    assert wire.posts() == []


@pytest.mark.parametrize(
    ("chutes", "openai", "used", "named"),
    [
        (CHUTES_KEY, OPENAI_KEY, CHUTES_KEY, "CHUTES_API_KEY"),
        (CHUTES_KEY, None, CHUTES_KEY, "CHUTES_API_KEY"),
        (None, OPENAI_KEY, OPENAI_KEY, "OPENAI_API_KEY"),
        ("", OPENAI_KEY, OPENAI_KEY, "OPENAI_API_KEY"),
    ],
)
def test_the_key_is_chutes_api_key_else_openai_api_key(
    wire, capsys, monkeypatch, chutes, openai, used, named
) -> None:
    for name, value in (("CHUTES_API_KEY", chutes), ("OPENAI_API_KEY", openai)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    code, lines, _ = _run(capsys, MODEL)
    assert code == 0
    assert lines[1].endswith(f", key from {named}{NOT_ATTESTED}")
    (post,) = wire.posts()
    assert post.headers["authorization"] == f"Bearer {used}"


def test_the_first_key_is_litellms_for_the_chutes_api_base(monkeypatch) -> None:
    """litellm maps the Chutes API base to its "chutes" provider, whose key is
    CHUTES_API_KEY; without one, its OpenAI-compatible path reads OPENAI_API_KEY."""
    from litellm import get_llm_provider

    monkeypatch.setenv("CHUTES_API_KEY", CHUTES_KEY)
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    _, provider, key, _ = get_llm_provider(MODEL, api_base=models.DEFAULT_API_BASE)
    assert (provider, key) == ("chutes", CHUTES_KEY)
    assert models.KEY_ENVS == ("CHUTES_API_KEY", "OPENAI_API_KEY")


def test_a_malformed_key_is_reported_by_name_and_not_sent(wire, capsys, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_API_KEY", f"{CHUTES_KEY} trailing")
    code, lines, _ = _run(capsys, MODEL)
    assert code == 1
    assert lines[1] == (
        "endpoint: fail: the key in CHUTES_API_KEY has spaces or non-ASCII characters"
    )
    assert wire.posts() == []


def test_no_call_skips_the_endpoint(wire, capsys) -> None:
    code, lines, _ = _run(capsys, MODEL, "--no-call")
    assert code == 0
    assert lines[0].startswith("listing: ok: ")
    assert lines[1:] == ["endpoint: skipped: --no-call"]
    assert wire.posts() == []


def test_the_api_base_is_where_the_call_goes(wire, capsys) -> None:
    code, lines, _ = _run(capsys, MODEL, "--api-base", "https://inference.test/v1/")
    assert code == 0
    (post,) = wire.posts()
    assert str(post.url) == "https://inference.test/v1/chat/completions"
    # Not a Chutes API base: no Chutes model list is read and the line is as before.
    assert wire.chutes_gets() == [] and lines[1].endswith(" s, key from CHUTES_API_KEY")


def test_the_defaults_are_the_chutes_api_and_30_seconds() -> None:
    args = models._parser().parse_args(["check", MODEL])
    assert (args.api_base, args.timeout, args.no_call) == ("https://llm.chutes.ai/v1", 30.0, False)


# ----------------------------------------------------------------- exit status and secrets


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["check"],
        ["check", " "],
        ["check", MODEL, "--timeout", "0"],
        ["check", MODEL, "--timeout", "soon"],
        ["check", MODEL, "--api-base", "llm.chutes.ai/v1"],
        ["check", MODEL, "--api-base", "ftp://llm.chutes.ai/v1"],
        ["check", MODEL, "--unknown"],
        # The E2EE check's options need --e2ee, and --e2ee needs --key-file.
        ["check", MODEL, "--save", "/nonexistent/x"],
        ["check", MODEL, "--probe"],
        ["check", MODEL, "--allow-unattested-call"],
        ["check", MODEL, "--max-instances", "2"],
        ["check", MODEL, "--key-file", "/nonexistent/key"],
        ["check", MODEL, "--e2ee"],
        # chutes-nvattest's options are gone (the GPU check runs in the process).
        ["check", MODEL, "--e2ee", "--key-file", "/k", "--gpu-mode", "none"],
        ["check", MODEL, "--e2ee", "--key-file", "/k", "--nvattest", "/nonexistent/nvattest"],
        ["check", MODEL, "--e2ee", "--key-file", "/k", "--max-instances", "0"],
        ["check", MODEL, "--e2ee", "--key-file", "/k", "--collateral-source", "http://pccs"],
        # No abbreviations: --key-f is not --key-file.
        ["check", MODEL, "--e2ee", "--key-f", "/k"],
    ],
)
def test_usage_errors_exit_2(wire, capsys, argv) -> None:
    with pytest.raises(SystemExit) as exc:
        models.main(argv)
    assert exc.value.code == 2
    assert wire.requests == []


def test_a_malformed_site_token_is_a_configuration_error(wire, capsys, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "has a space")
    code, lines, err = _run(capsys, MODEL)
    assert code == 2 and lines == []
    assert err.startswith(f"{models.PROG}: set CHUTES_SANDBOX_TOKEN")
    assert "has a space" not in err


def test_no_output_line_or_log_record_carries_a_key_or_the_token(
    wire, capsys, caplog, monkeypatch
) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    seen: list[str] = []
    for status in (200, 400, 401, 403, 404, 429, 500, 418):
        wire.status = status
        for name in (MODEL, "unlisted/model"):
            _, lines, err = _run(capsys, name)
            seen += [*lines, err]
    wire.status, wire.error = 200, httpx.ConnectError
    seen += _run(capsys, MODEL)[1]
    wire.error, wire.delay = None, 5.0
    seen += _run(capsys, MODEL, "--timeout", "0.05")[1]
    wire.delay = 0.0
    monkeypatch.delenv("CHUTES_API_KEY")
    seen += _run(capsys, MODEL)[1]
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "x" + TOKEN)
    seen += _run(capsys, MODEL)[1]
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", TOKEN + " ")
    seen.append(_run(capsys, MODEL)[2])
    assert len(seen) > 30
    records = [record.getMessage() for record in caplog.records]
    assert records, "the client logs its requests at debug level"
    for text in seen + records:
        for secret in (*SECRETS, "x" + TOKEN):
            assert secret not in text, text


# ------------------------------------------------------------- a Chutes TEE model in plaintext

REFUSE_TEE = (
    "; a plaintext call is refused: check it with --e2ee --key-file PATH (attested), or set "
    "CHUTES_SANDBOX_MODEL_E2EE=off to send it in plaintext (not attested)"
)
REFUSE_UNKNOWN = (
    "; no call was sent (CHUTES_SANDBOX_MODEL_E2EE=off sends it in plaintext anyway, not attested)"
)


def test_a_chutes_tee_model_is_refused_in_plaintext(wire, capsys) -> None:
    code, lines, _ = _run(capsys, TEE_MODEL)
    assert code == 1
    assert lines[1] == (
        f"endpoint: fail: {TEE_MODEL} is a Chutes TEE model (confidential_compute true){REFUSE_TEE}"
    )
    assert wire.posts() == [] and len(wire.chutes_gets()) == 1


def test_a_tee_suffix_is_refused_without_reading_the_list(wire, capsys) -> None:
    code, lines, _ = _run(capsys, "moonshotai/Kimi-K2.6-TEE")
    assert code == 1
    assert lines[1] == (
        f"endpoint: fail: moonshotai/Kimi-K2.6-TEE ends in -TEE, a Chutes TEE model{REFUSE_TEE}"
    )
    assert wire.posts() == [] and wire.chutes_gets() == []


def test_a_tee_suffix_the_list_marks_not_confidential_is_refused(wire, capsys) -> None:
    """``attestation_required``: an id the list marks not confidential but ending in -TEE is
    inconsistent; ``plaintext_allowed`` refuses it before any list is read (the suffix)."""
    wire.chutes_body = json.dumps(
        {"data": [{"id": "x/Model-TEE", "chute_id": "c-1", "confidential_compute": False}]}
    ).encode()
    code, lines, _ = _run(capsys, "x/Model-TEE")
    assert code == 1 and lines[1].startswith("endpoint: fail: x/Model-TEE ends in -TEE")
    assert wire.posts() == []


def test_a_tee_model_with_no_chute_in_the_list_is_refused(wire, capsys) -> None:
    wire.chutes_body = json.dumps(
        {"data": [{"id": TEE_MODEL, "confidential_compute": True}]}
    ).encode()
    code, lines, _ = _run(capsys, TEE_MODEL)
    assert code == 1
    assert lines[1].startswith(f"endpoint: fail: {TEE_MODEL}: ")
    assert "(model_chute_unknown)" in lines[1] and lines[1].endswith(REFUSE_TEE)
    assert wire.posts() == []


@pytest.mark.parametrize(
    ("status", "body", "error", "said"),
    [
        (500, None, None, "answered HTTP 500"),
        (200, b"<html>not json", None, "was refused (listing_refused)"),
        (200, b'{"data": "none"}', None, "was refused (listing_refused)"),
        (200, None, httpx.ConnectError, "gave no answer (ConnectError)"),
        (200, None, httpx.ReadTimeout, "did not answer within 30 s"),
    ],
)
def test_an_unreadable_chutes_list_refuses_the_plaintext_call(
    wire, capsys, status, body, error, said
) -> None:
    wire.chutes_status, wire.chutes_body, wire.chutes_error = status, body, error
    code, lines, _ = _run(capsys, MODEL)
    assert code == 1
    assert lines[1].startswith(f"endpoint: fail: Chutes' model list ({CHUTES_LIST_URL}) {said}")
    assert lines[1].endswith(REFUSE_UNKNOWN)
    assert wire.posts() == []


@pytest.mark.parametrize("model", [TEE_MODEL, "moonshotai/Kimi-K2.6-TEE", "unlisted/model"])
def test_the_opt_out_sends_plaintext_labelled_not_attested(
    wire, capsys, monkeypatch, model
) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_MODEL_E2EE", "off")
    code, lines, _ = _run(capsys, model)
    assert lines[1].startswith("endpoint: ok: HTTP 200 (the key and the model work) in ")
    assert lines[1].endswith(
        ", key from CHUTES_API_KEY; not attested (CHUTES_SANDBOX_MODEL_E2EE=off)"
    )
    assert len(wire.posts()) == 1 and wire.chutes_gets() == []
    # Only "off" opts out.
    monkeypatch.setenv("CHUTES_SANDBOX_MODEL_E2EE", "no")
    code, lines, _ = _run(capsys, TEE_MODEL)
    assert code == 1 and lines[1].endswith(REFUSE_TEE)


def test_the_plaintext_dry_run_prints_the_steps_and_sends_nothing(wire, capsys) -> None:
    code, lines, err = _run(capsys, MODEL, "--dry-run")
    assert (code, err) == (0, "")
    assert lines == [
        "dry-run: nothing is sent",
        f"step 0 listing: GET {SITE}/v1/models (CHUTES_SANDBOX_TOKEN, CHUTES_VMS_API_KEY or your "
        "saved key): the site lists the model",
        f"step 1 model list: GET {CHUTES_LIST_URL} (no key): a Chutes TEE model, an unlisted "
        "model or an unreadable list stops here (use --e2ee)",
        "step 2 endpoint: POST https://llm.chutes.ai/v1/chat/completions (the key from "
        f'CHUTES_API_KEY), body {{"model": "{MODEL}", "messages": [{{"role": "user", "content": '
        '"ok"}], "max_tokens": 1}, sent once',
    ]
    assert json.loads(lines[3].split("body ", 1)[1].rsplit(", sent once", 1)[0])["max_tokens"] == 1
    assert wire.requests == []
    for text in lines:
        assert CHUTES_KEY not in text and TOKEN not in text
    code, lines, _ = _run(capsys, MODEL, "--dry-run", "--no-call")
    assert lines[-1] == "step 1 endpoint: skipped (--no-call)" and wire.requests == []
