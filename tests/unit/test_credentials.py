"""The secret-env guard and the credential holder."""

from __future__ import annotations

import logging

import pytest

from chutes_sandboxes.credentials import (
    BearerUnavailable,
    CredentialHolder,
    RedactingFilter,
    SecretEnvRefused,
    active_bearer,
    refuse_secret_env,
    refuse_secret_templates,
    template_names,
)

BEARER = "dev123"
HOST = {
    "AUTHORIZATION": "Bearer dev123",
    "CHUTES_SANDBOX_TOKEN": BEARER,
    "OPENAI_API_KEY": "sk-abcdefghijklmnop",
    "SHORT_SECRET": "abc",
    "TOKENIZERS_PARALLELISM": "false",
    "HF_HUB_DISABLE_IMPLICIT_TOKEN": "1",
    "KEYTIMEOUT": "1",
    "OPENAI_MAX_TOKENS": "4096",
    "EMPTY_KEY": "",
    "MY_PASSWORD": "correct-horse-battery",
}


def test_value_equal_to_bearer_refused() -> None:
    with pytest.raises(SecretEnvRefused) as info:
        refuse_secret_env({"X": BEARER}, bearer=BEARER, environ=HOST)
    assert info.value.name == "X" and BEARER not in str(info.value)


def test_value_containing_bearer_refused_even_if_allowed() -> None:
    environ = dict(HOST, CHUTES_SANDBOX_ENV_ALLOW="AUTHORIZATION,CHUTES_SANDBOX_TOKEN")
    for value in ("Bearer dev123", "xxdev123yy"):
        with pytest.raises(SecretEnvRefused):
            refuse_secret_env({"X": value}, bearer=BEARER, environ=environ)


def test_one_character_bearer_refuses_any_containing_value() -> None:
    with pytest.raises(SecretEnvRefused):
        refuse_secret_env({"X": "abc!def"}, bearer="!", environ={})


def test_ambient_secret_equal_and_contained_refused() -> None:
    for value in ("sk-abcdefghijklmnop", "prefix-sk-abcdefghijklmnop", "correct-horse-battery"):
        with pytest.raises(SecretEnvRefused):
            refuse_secret_env({"V": value}, bearer=None, environ=HOST)


def test_allowed_name_lets_ambient_secret_through() -> None:
    environ = dict(HOST, CHUTES_SANDBOX_ENV_ALLOW="OPENAI_API_KEY")
    refuse_secret_env({"V": "sk-abcdefghijklmnop"}, bearer=None, environ=environ)


def test_short_ambient_secret_ignored_for_equality_and_containment() -> None:
    refuse_secret_env({"V": "abc"}, bearer=None, environ=HOST)
    refuse_secret_env({"V": "xxabcxx"}, bearer=None, environ=HOST)


def test_false_positive_vectors_pass() -> None:
    refuse_secret_env(
        {"PYTHONUNBUFFERED": "1", "A": "false", "B": "4096"},
        bearer="long-enough-password",
        environ=HOST,
    )


def test_registered_secret_checked_like_bearer() -> None:
    with pytest.raises(SecretEnvRefused):
        refuse_secret_env({"X": "key=pk"}, bearer=None, registered=["pk"], environ={})


def test_template_names_match_harbor_grammar() -> None:
    assert template_names("${AUTHORIZATION}") == ["AUTHORIZATION"]
    assert template_names("${MY_TOKEN:-fallback}") == ["MY_TOKEN"]
    assert template_names("prefix ${A}") == []
    with pytest.raises(SecretEnvRefused):
        refuse_secret_templates({"X": "${CHUTES_SANDBOX_TOKEN}"}, environ={})
    with pytest.raises(SecretEnvRefused):
        refuse_secret_templates({"X": "${OPENROUTER_API_KEY:-}"}, environ={})
    refuse_secret_templates(
        {"X": "${HOME}", "Y": "${OPENROUTER_API_KEY}"},
        environ={"CHUTES_SANDBOX_ENV_ALLOW": "OPENROUTER_API_KEY"},
    )


def test_holder_and_bearer_order() -> None:
    holder = CredentialHolder()
    assert active_bearer(holder, {"CHUTES_SANDBOX_TOKEN": "envtoken"}) == "envtoken"
    holder.set_token("holdertoken")
    assert active_bearer(holder, {"CHUTES_SANDBOX_TOKEN": "envtoken"}) == "holdertoken"
    assert "holdertoken" not in repr(holder)
    with pytest.raises(BearerUnavailable):
        holder.set_token("has space")
    with pytest.raises(BearerUnavailable):
        active_bearer(CredentialHolder(), {})


def test_redacting_filter() -> None:
    record = logging.LogRecord(
        "x",
        logging.INFO,
        "f",
        1,
        "headers %s canary %s",
        ({"Authorization": "Bearer s3cret"}, "CANARY-1"),
        None,
    )
    RedactingFilter(["CANARY-1"]).filter(record)
    assert "s3cret" not in record.getMessage() and "CANARY-1" not in record.getMessage()


@pytest.mark.parametrize("value", ["canary\n", "canary token", "x" * 257, ""])
def test_a_bearer_with_a_line_break_or_a_space_is_no_bearer(value) -> None:
    """A token read from a file keeps the file's last line break."""
    with pytest.raises(BearerUnavailable) as info:
        active_bearer(CredentialHolder(), {"CHUTES_SANDBOX_TOKEN": value})
    assert "canary" not in str(info.value)


def test_a_refused_value_names_the_host_variables_that_hold_it() -> None:
    environ = {"A_KEY": "canary-value", "B_TOKEN": "canary-value", "C_KEY": "another-value"}
    with pytest.raises(SecretEnvRefused) as info:
        refuse_secret_env({"X": "Bearer canary-value"}, bearer=None, environ=environ)
    assert info.value.holders == ("A_KEY", "B_TOKEN") and info.value.name == "X"
    with pytest.raises(SecretEnvRefused) as info:
        refuse_secret_env({"X": "bearer"}, bearer="bearer", environ=environ)
    assert info.value.holders == ()
