"""The secret-env guard, the credential holder, and the address and key a client takes when none is
given."""

from __future__ import annotations

import asyncio
import datetime
import json
import logging
import os
import stat
from pathlib import Path

import pytest

from chutes_sandboxes import Sandbox, batch, credentials, hints, openshell
from chutes_sandboxes.client import ApiError, SandboxClient
from chutes_sandboxes.credentials import (
    HOLDER,
    SITE_API_URL,
    BearerUnavailable,
    CredentialHolder,
    RedactingFilter,
    SecretEnvRefused,
    active_bearer,
    refuse_secret_env,
    refuse_secret_templates,
    save_key,
    saved_key,
    template_names,
)
from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes.lifecycle import SandboxLifecycle
from chutes_sandboxes.sandbox import _Config, _Lifecycle

BEARER = "dev123"
KEY = "cvk_0123456789abcdef_" + "k" * 43
IMAGE = "python:3.12-slim"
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


# ----------------------------------------------- the address and the key when none is given


@pytest.fixture
def unset(chutes_env, monkeypatch):
    """No variable set, on the fake API, which takes ``KEY``."""
    for name in ("CHUTES_SANDBOX_URL", "CHUTES_SANDBOX_TOKEN", "CHUTES_VMS_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    chutes_env.site_keys = {KEY}
    return chutes_env


def _save(**facts) -> str:
    ends = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30)
    known = {"api_key": KEY, "scopes": ["sandbox"], "expires_at": ends.isoformat()}
    return str(save_key({**known, "username": "someone", **facts}))


def test_the_order_of_the_four_credentials(unset, monkeypatch) -> None:
    path = _save()
    assert (SandboxClient().bearer(), SandboxClient().bearer_name()) == (KEY, path)
    for name, value in (("CHUTES_VMS_API_KEY", "vsbx1.key"), ("CHUTES_SANDBOX_TOKEN", "vsbx1.tok")):
        monkeypatch.setenv(name, value)
        assert (SandboxClient().bearer(), SandboxClient().bearer_name()) == (value, name)
    HOLDER.set_token("vsbx1.held")
    assert (SandboxClient().bearer(), SandboxClient().bearer_name()) == ("vsbx1.held", None)
    assert SandboxClient().base_url == SITE_API_URL


def test_the_saved_key_starts_a_sandbox_without_any_variable(unset) -> None:
    path = _save()
    with Sandbox(IMAGE) as sandbox:
        assert sandbox.run("echo hi").stdout == "hi\n"
        assert sandbox._lifecycle._holder.source == path
    assert all(r["url"].startswith("https://vms.chutes.ai/v1/") for r in unset.requests)


def test_the_saved_key_is_refused_in_a_variable(unset) -> None:
    _save()
    config = _Config(image=IMAGE, allow=(), api_url=SITE_API_URL, tee="any")
    with pytest.raises(ChutesRequestError, match="secret_env_refused"):
        SandboxLifecycle(config)._guard({"X": f"key={KEY}"})


def test_the_saved_key_goes_to_the_site_alone(unset, monkeypatch) -> None:
    _save()
    for address in ("https://vms.chutes.ai", "https://other.test/api/sandbox"):
        assert saved_key(address) is None
        with pytest.raises(BearerUnavailable, match="^no sandbox token. Set CHUTES_SANDBOX_TOKEN"):
            SandboxClient(address).bearer()
        with pytest.raises(ChutesRequestError, match="site's token page, or pass token=$"):
            Sandbox(IMAGE, url=address)
    assert saved_key(SITE_API_URL + "/") is not None
    assert unset.requests == []


@pytest.mark.parametrize(
    "facts",
    [
        {"expires_at": "2026-01-01T00:00:00Z"},
        {"expires_at": "2099-01-01T00:00:00"},  # without a time zone
        {"expires_at": None},
        {"scopes": ["compute"]},
        {"scopes": None},
        {"scopes": "sandboxes"},
        {"api_key": "vsbx1.token"},
    ],
)
def test_a_key_that_cannot_be_used_counts_as_none(unset, facts) -> None:
    _save(**facts)
    assert saved_key(SITE_API_URL) is None
    with pytest.raises(ChutesRequestError, match="no key for sandboxes on this computer"):
        Sandbox(IMAGE)
    assert unset.requests == []


@pytest.mark.parametrize("text", ["", "[]", '"x"', "{}", "[" * 9000, '{"schema": "other"}'])
def test_a_file_that_is_no_key_file_counts_as_none(text) -> None:
    Path(_save()).write_text(text)
    assert saved_key(SITE_API_URL) is None


def test_only_ones_own_regular_file_that_others_cannot_read_is_a_key(monkeypatch) -> None:
    path = credentials.folder() / "key.json"
    assert saved_key(SITE_API_URL) is None  # no file
    _save()
    for mode in (0o640, 0o604, 0o620):
        path.chmod(mode)
        assert saved_key(SITE_API_URL) is None
    path.chmod(0o600)
    assert saved_key(SITE_API_URL) == (KEY, str(path))
    with monkeypatch.context() as other:
        other.setattr(os, "getuid", lambda: path.stat().st_uid + 1)
        assert saved_key(SITE_API_URL) is None
    path.rename(path.with_name("elsewhere"))
    path.symlink_to("elsewhere")
    assert saved_key(SITE_API_URL) is None
    path.unlink()
    os.mkfifo(path, 0o600)
    assert saved_key(SITE_API_URL) is None


def test_a_computer_without_a_home_folder_has_no_key(unset, monkeypatch) -> None:
    def folder():
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(credentials, "folder", folder)
    with pytest.raises(BearerUnavailable, match="no key for sandboxes on this computer"):
        SandboxClient().bearer()


def test_a_key_is_kept_where_only_its_user_reads_it(monkeypatch) -> None:
    folder = credentials.folder()
    umask = os.umask(0o002)
    try:
        _save()
    finally:
        os.umask(umask)
    assert stat.S_IMODE(folder.parent.stat().st_mode) == 0o700  # new, so nobody swaps the folder
    folder.chmod(0o755)
    _save(scopes=["compute"])
    path = _save()  # in place of the first
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    kept = json.loads((folder / "key.json").read_text())
    assert kept == {
        "schema": "chutes.sandboxes-key.v1",
        "api_key": KEY,
        "scopes": ["sandbox"],
        "expires_at": kept["expires_at"],
        "username": "someone",
    }

    def full(*_):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as disk, pytest.raises(OSError):
        disk.setattr(json, "dump", full)
        _save(username="other")
    assert [entry.name for entry in folder.iterdir()] == ["key.json"]
    assert saved_key(SITE_API_URL) == (KEY, path)
    credentials.forget_key()
    credentials.forget_key()
    assert list(folder.iterdir()) == []


def test_another_sites_credential_is_refused_without_an_address(unset, monkeypatch) -> None:
    _save()
    for name in ("CHUTES_VMS_API_KEY", "CHUTES_SANDBOX_TOKEN"):
        monkeypatch.setenv(name, "another-sites-password")
        with pytest.raises(ValueError, match="set CHUTES_SANDBOX_URL or pass base_url"):
            SandboxClient()
        with pytest.raises(ChutesRequestError, match="no sandbox API address") as info:
            Sandbox(IMAGE)
        assert "another-sites" not in str(info.value)
        monkeypatch.delenv(name)
    for token in ("another-sites-password", 5):
        with pytest.raises(ChutesRequestError, match="no sandbox API address"):
            Sandbox(IMAGE, token=token)
    with pytest.raises(ChutesRequestError, match="or pass token=$"):
        Sandbox(IMAGE, token="")
    assert unset.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize("first", [None, "vsbx1.token"])
@pytest.mark.parametrize("where", ["variable", "holder"])
async def test_another_sites_credential_set_later_does_not_go_to_the_default_address(
    unset, monkeypatch, first, where
) -> None:
    if first:
        monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", first)
    client = SandboxClient()
    if where == "variable":
        monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "another-sites-password")
        monkeypatch.setenv("CHUTES_SANDBOX_URL", "https://other.test/api/sandbox")
    else:
        HOLDER.set_token("another-sites-password")
    with pytest.raises(BearerUnavailable, match="the credential set since is another site's"):
        await client.whoami()
    assert unset.requests == []
    HOLDER.set_token(KEY)  # one of the site's own is sent
    assert client.bearer() == KEY


@pytest.mark.parametrize(
    ("main", "line", "code"),
    [(batch.main, ["status", "b1"], 1), (openshell.main, ["show", "--sandbox", "sbx-12345678"], 2)],
)
def test_a_command_without_a_key_says_so_in_one_line(unset, capsys, main, line, code) -> None:
    assert main(line) == code
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "no key for sandboxes on this computer. Run chutes-" in err


@pytest.mark.parametrize("since", ["same key", "another key", "no key", "another address"])
def test_the_last_delete_uses_the_key_the_sandbox_was_made_with(unset, monkeypatch, since) -> None:
    _save()
    box = _Lifecycle(_Config(image=IMAGE, allow=(), api_url=None, tee="any"))
    asyncio.run(box.start())
    if since == "another key":
        _save(api_key="cvk_fedcba9876543210_" + "o" * 43)
    elif since == "no key":
        credentials.forget_key()
    elif since == "another address":
        monkeypatch.setenv("CHUTES_SANDBOX_URL", "https://other.test/api/sandbox")
    box.cleanup()
    assert [made.state for made in unset.sandboxes.values()] == ["closed"]
    assert all(r["url"].startswith("https://vms.chutes.ai/v1/") for r in unset.requests)


def test_the_last_delete_does_not_send_another_sites_credential(unset, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", KEY)
    box = _Lifecycle(_Config(image=IMAGE, allow=(), api_url=None, tee="any"))
    asyncio.run(box.start())
    sent = len(unset.requests)
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "another-sites-password")
    box.cleanup()
    assert len(unset.requests) == sent


def test_an_environment_of_ones_own_gives_neither_address_nor_key(unset) -> None:
    _save()
    with pytest.raises(ValueError, match="set CHUTES_SANDBOX_URL or pass base_url"):
        SandboxClient(environ={})
    with pytest.raises(BearerUnavailable, match="no key for sandboxes on this computer"):
        SandboxClient(SITE_API_URL, environ={}).bearer()
    assert SandboxClient(environ=os.environ).bearer() == KEY


def test_a_refused_saved_key_names_its_file_and_the_sign_in(unset) -> None:
    path = _save()
    unset.site_keys = set()
    with pytest.raises(ChutesRequestError) as info:
        Sandbox(IMAGE)
    assert info.value.message == (
        f"the key in {path} is expired or revoked. Run chutes-sandboxes login"
    )
    exc = ApiError(401, "key_expired", "The key has expired.")
    assert hints.refused(exc, SandboxClient()) == info.value.message


def test_the_texts_without_a_key() -> None:
    assert credentials.no_key(SITE_API_URL) == (
        "no key for sandboxes on this computer. Run chutes-sandboxes login, or set "
        "CHUTES_SANDBOX_TOKEN to a token from https://vms.chutes.ai/sandboxes/token/"
    )
    assert credentials.no_key("https://other.test") == (
        "no sandbox token. Set CHUTES_SANDBOX_TOKEN to one from your site's token page"
    )
