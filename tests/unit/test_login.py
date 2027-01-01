"""``chutes-sandboxes login`` and ``logout`` against a scripted vms.chutes.ai."""

from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import json
import os
import signal
import stat
import time

import httpx
import pytest

from chutes_sandboxes import cli, client, credentials, login
from chutes_sandboxes.credentials import SITE_API_URL, saved_key

KEY = "cvk_0123456789abcdef_" + "k" * 43
OTHER = "cvk_fedcba9876543210_" + "o" * 43
ENDS = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30)).isoformat()
DEVICE = {
    "device_code": "d" * 43,
    "user_code": "ABCD-2345",
    "verification_uri": "https://vms.chutes.ai/account/api-keys/approve/",
    "expires_in": 600,
    "interval": 5,
}
APPROVED = {
    "status": "approved",
    "api_key": KEY,
    "key": {"id": "0" * 16, "scopes": ["sandbox"], "expires_at": ENDS},
    "username": "someone",
}


def _refusal(status: int, code: str) -> tuple[int, dict]:
    return status, {"error": {"code": code, "message": f"The site says {code}.", "retryable": True}}


PENDING = _refusal(400, "authorization_pending")
MAY_BE_LOST = (
    "If you have approved the code, revoke its key at https://vms.chutes.ai/account/#api-keys"
)
NOT_REVOKED = (
    "The approved key could not be revoked. Revoke it at https://vms.chutes.ai/account/#api-keys"
)


class Site:
    """Answers in turn: ``(status, body)``, or an exception for a connection that broke."""

    def __init__(self) -> None:
        self.answers: list = []
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        status, body = answer
        if isinstance(body, bytes):
            return httpx.Response(status, content=body)
        return httpx.Response(status, json=body)

    def bodies(self) -> list[dict]:
        return [json.loads(request.content) for request in self.requests if request.content]


@pytest.fixture
def site(monkeypatch):
    for name in ("CHUTES_SANDBOX_URL", "CHUTES_SANDBOX_TOKEN", "CHUTES_VMS_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    site = Site()
    monkeypatch.setattr(client, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(site))
    return site


@pytest.fixture
def waits(monkeypatch) -> list[float]:
    """The waits between two polls, which take no time here."""
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setitem(login.login.__kwdefaults__, "sleep", sleep)
    return waits


def _save(key: str = KEY, **facts) -> None:
    known = {"scopes": ["sandbox"], "expires_at": ENDS, "username": "someone"}
    credentials.save_key({"api_key": key, **known, **facts})


def test_an_approved_code_becomes_the_saved_key(site, waits, capsys) -> None:
    site.answers = [(200, DEVICE), PENDING, PENDING, (200, APPROVED)]
    assert cli.main(["login"]) == 0
    out, err = capsys.readouterr()
    path = credentials.folder() / "key.json"
    assert out == "" and err.splitlines() == [
        "Open https://vms.chutes.ai/account/api-keys/approve/ and approve the code ABCD-2345",
        "Waiting for the approval. The code ends in 10 minutes",
        f"Signed in as someone until {ENDS[:10]}. The key is in {path}",
    ]
    assert waits == [5, 5, 5] and saved_key(SITE_API_URL) == (KEY, str(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    first, *polls = site.bodies()
    assert (first["scopes"], first["lifetime_days"]) == (["sandbox"], 30)
    digest = hashlib.sha256(polls[0]["code_verifier"].encode()).digest()
    assert first["code_challenge"] == base64.urlsafe_b64encode(digest).decode().rstrip("=")
    assert polls == [{"device_code": "d" * 43, "code_verifier": polls[0]["code_verifier"]}] * 3
    urls = [str(request.url) for request in site.requests]
    assert urls[0] == "https://vms.chutes.ai/api/v1/auth/device"
    assert set(urls[1:]) == {"https://vms.chutes.ai/api/v1/auth/device/token"}


@pytest.mark.parametrize(
    ("host", "name"),
    [("laptop", "laptop"), ("h" * 90, "h" * 60), ("", "computer"), ("a\x00\nb", "ab")],
)
def test_the_devices_name_fits_the_site(site, waits, monkeypatch, host, name) -> None:
    monkeypatch.setattr(login.socket, "gethostname", lambda: host)
    site.answers = [(200, DEVICE), (200, APPROVED)]
    assert cli.main(["login"]) == 0
    sent = site.bodies()[0]["device_name"]
    assert sent == f"{name} chutes-sandboxes" and len(sent) <= 80


def test_what_passes_is_asked_again_until_the_code_ends(site, waits, capsys) -> None:
    site.answers = [
        (200, DEVICE),
        httpx.ReadError("lost"),
        _refusal(502, "upstream_unavailable"),
        (503, b"<html>"),
        _refusal(429, "device_rate_limited"),
        _refusal(400, "slow_down"),
        PENDING,
        (200, APPROVED),
    ]
    assert cli.main(["login"]) == 0
    assert waits == [5, 5, 5, 5, 5, 10, 10] and saved_key(SITE_API_URL) is not None


@pytest.mark.parametrize(
    ("answers", "code", "text"),
    [
        ([_refusal(400, "access_denied")], 4, "the sign-in was refused in the browser"),
        (
            [PENDING, _refusal(400, "expired_token")],
            8,
            "the code has ended. Run chutes-sandboxes login again",
        ),
        ([PENDING] * 120, 8, "the code has ended. Run chutes-sandboxes login again"),
        (
            [*[PENDING] * 119, httpx.ReadError("lost")],
            8,
            f"the code has ended. Run chutes-sandboxes login again. {MAY_BE_LOST}",
        ),
        (
            [httpx.ReadError("lost"), PENDING, _refusal(400, "invalid_grant")],
            1,
            "the approved key was lost on its way. Revoke it at "
            "https://vms.chutes.ai/account/#api-keys and run chutes-sandboxes login again",
        ),
        ([PENDING, _refusal(400, "invalid_grant")], 1, "The site says invalid_grant."),
        ([_refusal(409, "too_many_keys")], 6, "The site says too_many_keys."),
        ([(200, {"api_key": "a key of another form"})], 12, "https://vms.chutes.ai gave no key"),
    ],
)
def test_a_sign_in_that_does_not_end_with_a_key(site, waits, capsys, answers, code, text) -> None:
    site.answers = [(200, DEVICE), *answers]
    assert cli.main(["login"]) == code
    assert capsys.readouterr().err.splitlines()[-1].startswith(f"chutes-sandboxes login: {text}")
    assert site.answers == [] and saved_key(SITE_API_URL) is None


@pytest.mark.parametrize(
    ("answer", "code", "text"),
    [
        ((200, {**DEVICE, "verification_uri": "https://vms.chutes.ai.untrusted.example/"}), 12,
         "another approval page than its own"),
        ((200, {**DEVICE, "user_code": "\x1b[2Jabc"}), 12, "no sign-in code"),
        ((200, {"device_code": "d"}), 12, "no sign-in code"),
        ((200, b"<html>"), 12, "answered with status 200"),
        (_refusal(429, "device_rate_limited"), 11, "The site says device_rate_limited."),
        (_refusal(500, "platform_error"), 12, "The site says platform_error."),
        (httpx.ConnectError("no route"), 12, "did not answer (ConnectError)"),
    ],
)  # fmt: skip
def test_a_sign_in_that_does_not_begin(site, waits, capsys, answer, code, text) -> None:
    site.answers = [answer]
    assert cli.main(["login"]) == code
    (line,) = capsys.readouterr().err.splitlines()  # no code was shown
    assert text in line and "\x1b" not in line and waits == []


@pytest.mark.parametrize(
    "ends", [None, "", "2027-01-30T00:00:00", "Sat, 30 Jan 2027", "2026-01-01T00:00:00Z"]
)
def test_a_key_that_this_computer_would_refuse_is_revoked(site, waits, capsys, ends) -> None:
    _save(OTHER)
    approved = {**APPROVED, "key": {**APPROVED["key"], "expires_at": ends}}
    site.answers = [(200, DEVICE), (200, approved), (200, {})]
    assert cli.main(["login"]) == 12
    assert capsys.readouterr().err.splitlines()[-1] == (
        "chutes-sandboxes login: https://vms.chutes.ai gave a key that has already ended, or whose "
        "end can't be read, so the sign-in was stopped"
    )
    assert site.requests[-1].method == "DELETE" and saved_key(SITE_API_URL)[0] == OTHER


def test_no_sign_in_begins_where_others_could_read_the_key(
    site, waits, capsys, monkeypatch
) -> None:
    """A Windows drive under WSL and some network drives give every file the same mode."""
    _save(OTHER)
    fstat = os.fstat

    def open_to_all(descriptor: int) -> os.stat_result:
        mode, *rest = fstat(descriptor)
        return os.stat_result([mode | 0o777, *rest])

    with monkeypatch.context() as drive:
        drive.setattr(credentials.os, "fstat", open_to_all)
        assert cli.main(["login"]) == 2
        with pytest.raises(OSError, match="other users could read a key"):
            _save()
    assert capsys.readouterr().err == (
        f"chutes-sandboxes login: other users could read a key in {credentials.folder()}, so none "
        "is kept there\n"
    )
    assert site.requests == [] and saved_key(SITE_API_URL)[0] == OTHER
    assert [entry.name for entry in credentials.folder().iterdir()] == ["key.json"]


@pytest.mark.anyio
@pytest.mark.parametrize("answer", [(200, APPROVED), PENDING, httpx.ReadError("lost")])
async def test_a_key_on_its_way_when_login_is_stopped_is_revoked(
    site, waits, monkeypatch, answer
) -> None:
    asked, go = asyncio.Event(), asyncio.Event()

    async def slow(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            asked.set()
            await go.wait()
        return site(request)

    monkeypatch.setattr(client, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(slow))
    site.answers = [(200, DEVICE), answer, (200, {})]
    task = asyncio.create_task(login.login(lambda text: None))
    await asked.wait()
    task.cancel()
    await asyncio.sleep(0.01)
    task.cancel()
    go.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    methods = [request.method for request in site.requests]
    assert methods == ["POST", "POST"] + ["DELETE"] * (answer == (200, APPROVED))
    assert saved_key(SITE_API_URL) is None


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        ((200, APPROVED), [NOT_REVOKED]),
        (httpx.ReadError("lost"), [MAY_BE_LOST]),
        (None, [MAY_BE_LOST]),
        (PENDING, []),
    ],
    ids=["the key", "lost", "none", "pending"],
)
def test_ctrl_c_ends_the_login_and_says_which_key_may_be_left(
    site, waits, monkeypatch, capsys, answer, said
) -> None:
    """It arrives while a poll is on its way. The site can't be reached afterwards."""

    async def stopped(request: httpx.Request) -> httpx.Response:
        if len(site.requests) == 1:
            os.kill(os.getpid(), signal.SIGINT)
            await asyncio.sleep(0.05 if answer else 3)
        return site(request)

    monkeypatch.setattr(login, "STOP_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(client, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(stopped))
    site.answers = [(200, DEVICE), answer or PENDING, *[httpx.ConnectError("no route")] * 200]
    began = time.monotonic()
    assert cli.main(["login"]) == 130
    assert time.monotonic() - began < 2
    lines = capsys.readouterr().err.splitlines()
    assert lines[2:] == [*said, "chutes-sandboxes login: Stopped"]
    paths = [request.url.path for request in site.requests[1:]]
    assert set(paths[1:]) == ({"/api/v1/keys/current"} if answer == (200, APPROVED) else set())


def test_ctrl_c_after_a_lost_answer_says_that_a_key_may_be_left(site, monkeypatch, capsys) -> None:
    waits = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)
        if len(waits) == 2:
            os.kill(os.getpid(), signal.SIGINT)
            await asyncio.sleep(3)

    monkeypatch.setitem(login.login.__kwdefaults__, "sleep", sleep)
    site.answers = [(200, DEVICE), httpx.ReadError("lost")]
    assert cli.main(["login"]) == 130
    lines = capsys.readouterr().err.splitlines()
    assert lines[2:] == [MAY_BE_LOST, "chutes-sandboxes login: Stopped"]


def test_a_key_that_cannot_be_kept_is_revoked(site, waits, capsys, monkeypatch) -> None:
    _save(OTHER)
    narrow = {**APPROVED, "key": {**APPROVED["key"], "scopes": ["read"]}}
    site.answers = [(200, DEVICE), (200, narrow), (200, {})]
    assert cli.main(["login"]) == 12
    assert "a key that can't be used for sandboxes" in capsys.readouterr().err

    def full(*_):
        raise OSError(28, "No space left on device")

    site.answers = [(200, DEVICE), (200, APPROVED), _refusal(500, "platform_error")]
    with monkeypatch.context() as disk:
        disk.setattr(credentials, "save_key", full)
        assert cli.main(["login"]) == 2
    out, err = capsys.readouterr()
    assert "No space left on device" in err and KEY not in out + err
    assert err.splitlines()[-2] == NOT_REVOKED
    for request in (site.requests[2], site.requests[5]):
        assert (request.method, request.url.path) == ("DELETE", "/api/v1/keys/current")
        assert request.headers["authorization"] == f"Bearer {KEY}"
    assert saved_key(SITE_API_URL)[0] == OTHER  # the earlier one stays
    site.answers = [(200, DEVICE), (200, narrow), httpx.ConnectError("no route")]
    assert cli.main(["login"]) == 12
    assert capsys.readouterr().err.splitlines()[-2] == NOT_REVOKED


def test_nothing_is_asked_when_no_key_could_be_kept(site, waits, capsys) -> None:
    credentials.folder().parent.mkdir(parents=True)
    credentials.folder().write_text("a file in the folder's place")
    assert cli.main(["login"]) == 2
    assert "~/.chutes/sandboxes on this computer can't be written" in capsys.readouterr().err
    assert site.requests == []


def test_a_variable_stands_before_the_key(site, waits, capsys, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_URL", SITE_API_URL + "/")
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.token")
    site.answers = [(200, DEVICE), (200, APPROVED)]
    assert cli.main(["login"]) == 0
    assert capsys.readouterr().err.splitlines()[-1] == (
        "CHUTES_SANDBOX_TOKEN is set and comes before this key"
    )
    monkeypatch.setenv("CHUTES_SANDBOX_URL", "https://other.example/api/sandbox")
    site.requests.clear()
    assert cli.main(["login"]) == 2
    assert capsys.readouterr().err == (
        "chutes-sandboxes login: login signs in to vms.chutes.ai, and CHUTES_SANDBOX_URL names "
        "another address. Unset it first\n"
    )
    assert site.requests == []


# ------------------------------------------------------------------------------------- logout


@pytest.mark.parametrize(
    "answer", [(200, {"kind": "api_key"}), _refusal(401, "key_expired")], ids=["200", "401"]
)
@pytest.mark.parametrize("expires", [ENDS, "2026-01-01T00:00:00Z"], ids=["alive", "ended"])
def test_logout_revokes_the_key_and_removes_it(site, capsys, answer, expires) -> None:
    _save(expires_at=expires)
    site.answers = [answer]
    assert cli.main(["logout"]) == 0
    assert capsys.readouterr() == ("", "Signed out. The key is revoked and removed\n")
    (request,) = site.requests
    assert request.url == "https://vms.chutes.ai/api/v1/keys/current"
    assert (request.method, request.headers["authorization"]) == ("DELETE", f"Bearer {KEY}")
    assert not (credentials.folder() / "key.json").exists()
    assert cli.main(["logout"]) == 0
    assert capsys.readouterr().err == "there is no saved key on this computer\n"
    assert len(site.requests) == 1


@pytest.mark.parametrize("answer", [httpx.ConnectError("no route"), (502, b"<html>")])
def test_the_file_stays_when_the_key_was_not_revoked(site, capsys, answer) -> None:
    _save()
    site.answers = [answer]
    assert cli.main(["logout"]) == 12
    out, err = capsys.readouterr()
    assert err.endswith("Try again\n") and KEY not in out + err
    assert saved_key(SITE_API_URL) is not None


def test_logout_of_a_file_that_is_no_key(site, capsys) -> None:
    _save()
    path = credentials.folder() / "key.json"
    path.chmod(0o644)  # one that others can read is revoked too
    site.answers = [(200, {})]
    assert cli.main(["logout"]) == 0 and len(site.requests) == 1
    capsys.readouterr()
    for damaged in ('{"api_key": "not one of the site\'s"}', f'{{"api_key": "{KEY}"'):
        path.write_text(damaged)
        assert cli.main(["logout"]) == 0 and len(site.requests) == 1
        assert capsys.readouterr().err == (
            f"The key in {path} can't be read, so its file is removed and the key is not revoked. "
            "Revoke it at https://vms.chutes.ai/account/#api-keys\n"
        )
        assert not path.exists()


def test_logout_leaves_the_key_of_a_login_that_ends_meanwhile(site, monkeypatch) -> None:
    _save()

    def another_login(request: httpx.Request) -> httpx.Response:
        _save(OTHER)
        return site(request)

    monkeypatch.setattr(client, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(another_login))
    site.answers = [(200, {})]
    assert cli.main(["logout"]) == 0
    assert site.requests[0].headers["authorization"] == f"Bearer {KEY}"
    assert saved_key(SITE_API_URL)[0] == OTHER
