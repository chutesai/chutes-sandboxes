"""What ``chutes-sandboxes`` and its MCP server do with sandboxes, and the record between two
commands, against the fake API."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import stat
from pathlib import Path

import httpx
import pytest

from chutes_sandboxes import client as client_mod
from chutes_sandboxes import commands, credentials, kept
from chutes_sandboxes.client import KNOWN_CODES, ApiError, SandboxClient, TransportFailure, new_key
from chutes_sandboxes.commands import EXIT_CODES, CommandError, command_error, connected
from chutes_sandboxes.credentials import SITE_API_URL, save_key
from chutes_sandboxes.errors import ChutesPlatformFault, ChutesRequestError, ChutesScoredFailure
from chutes_sandboxes.kept import Record

pytestmark = pytest.mark.anyio

IMAGE = "python:3.12-slim"
KEY = "cvk_0123456789abcdef_" + "k" * 43
CREATE = ("POST", "/v1/sandboxes")
DELETE = ("DELETE", "/v1/sandboxes/{id}")
EXEC = ("POST", "/v1/sandboxes/{id}/exec")
VIEW = ("GET", "/v1/sandboxes/{id}")
ATTESTATION = ("GET", "/v1/sandboxes/{id}/attestation")
OPERATIONS = ("POST", "PUT")


@pytest.fixture
async def api(chutes_env):
    async with connected() as client:
        client.backoff_base = 0.001
        yield client


@pytest.fixture
def site(chutes_env, monkeypatch):
    """vms.chutes.ai as the address, with a saved key."""
    for name in ("CHUTES_SANDBOX_URL", "CHUTES_SANDBOX_TOKEN", "CHUTES_VMS_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    chutes_env.site_keys = {KEY}
    ends = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30)
    save_key(
        {"api_key": KEY, "scopes": ["sandbox"], "expires_at": ends.isoformat(), "username": "me"}
    )
    return chutes_env


def _record(sandbox_id: str) -> list[dict]:
    path = Record(sandbox_id).path
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


async def _new(client, **options) -> str:
    return (await commands.create(client, IMAGE, **options)).document["id"]


async def _refused(work) -> CommandError:
    with pytest.raises(Exception) as info:
        await work
    return command_error(info.value)


def _one(stack):
    (sandbox,) = stack.sandboxes.values()
    return sandbox


# ------------------------------------------------------------------------------- the numbers


ROWS = {
    2: "usage invalid_request egress_policy_invalid secret_env_refused payload_too_large "
    "archive_refused path_refused confirmation_required image_not_allowed image_ambiguous",
    3: "unauthorized token_revoked key_invalid key_expired key_revoked",
    4: "forbidden key_scope_missing key_account_not_admitted run_owned_sandbox edge_blocked "
    "access_denied",
    5: "sandbox_not_found file_not_found process_not_found output_not_found not_found",
    6: "sandbox_not_running transcript_full evidence_not_final destination_exists",
    7: "chutes_balance_required",
    8: "wait_timeout expired_token",
    9: "capacity_unavailable sandbox_quota_exceeded account_sandbox_cap tee_not_offered",
    11: "rate_limited api_key_rate_limited too_many_operations",
    12: "price_unavailable delete_failed",
}


@pytest.mark.parametrize("number", ROWS)
async def test_a_code_has_its_number_whatever_error_carries_it(number) -> None:
    for code in ROWS[number].split():
        kinds = (ChutesRequestError, ChutesPlatformFault, ChutesScoredFailure)
        errors = [CommandError(code, ""), ApiError(418, code), *(kind(code) for kind in kinds)]
        assert {command_error(error).exit_code for error in errors} == {number}, code


@pytest.mark.parametrize(
    ("error", "number"),
    [
        (ChutesRequestError("image_import_failed", "arm64 only"), 2),
        (ChutesPlatformFault("image_import_failed", "busy"), 12),
        *((ChutesPlatformFault(code), 12) for code in ("transport_error", "attestation_failed")),
        *(
            (ChutesScoredFailure(code), 10)
            for code in (
                "transport_error",
                "attestation_failed",
                "tee_mismatch",
                "boundary_mismatch",
                "transcript_incomplete",
                "verdict_unbound",
                "record_unreadable",
            )
        ),
        # The name of an answer without the API's own code says nothing against the class.
        (ChutesScoredFailure("http_429"), 10),
        (ChutesPlatformFault("http_404"), 12),
        (ChutesRequestError("http_401"), 3),
        (ChutesRequestError("http_422"), 2),
        (TransportFailure("reply lost", sent=True), 12),
        *(
            (ApiError(status, f"http_{status}"), number)
            for status, number in {
                400: 2,
                401: 3,
                402: 7,
                403: 4,
                404: 5,
                409: 6,
                422: 2,
                429: 11,
                500: 12,
                502: 12,
            }.items()
        ),
        (ValueError("tee"), 2),
        (FileNotFoundError("no such file"), 2),
        (RuntimeError("a fault of the program"), 1),
    ],
)
async def test_any_other_error_goes_by_its_class_then_by_its_status(error, number) -> None:
    assert command_error(error).exit_code == number


async def test_every_known_code_has_a_number_the_table_allows() -> None:
    """Where the table has no row, the class gives it."""
    for code in KNOWN_CODES:
        assert command_error(ApiError(503, code)).exit_code == EXIT_CODES.get(code, 12)
        assert command_error(ChutesRequestError(code)).exit_code == EXIT_CODES.get(code, 2)
        assert command_error(ChutesScoredFailure(code)).exit_code == EXIT_CODES.get(code, 10)


async def test_an_error_document_names_the_request_and_the_sandbox() -> None:
    exc = ChutesRequestError(
        "too_many_operations", "wait", sandbox_id="sbx-1", request_id="r-1", details={"limit": 16}
    )
    assert command_error(exc).document("exec") == {
        "schema": "chutes.cli.v1",
        "ok": False,
        "command": "exec",
        "error": {
            "code": "too_many_operations",
            "message": "wait",
            "retryable": True,
            "exit_code": 11,
            "request_id": "r-1",
            "details": {"limit": 16, "sandbox_id": "sbx-1"},
        },
    }
    assert CommandError("usage", "x").document("ps")["error"]["details"] is None


# -------------------------------------------------------------------------------- the record


FIRST = {"session_sha256": "a" * 64, "tee": "any", "image": IMAGE, "made_here": True}


async def test_a_record_is_one_line_an_event_that_only_its_user_reads() -> None:
    record = Record("sandbox-1")
    assert record.lines() == []
    record.add({"op": "exec", "seq": 3})  # no file yet: nothing is written
    assert not record.path.exists()
    record.begin(FIRST)
    record.add({"op": "exec", "seq": 3}, {"failure": ["transport_error", "reply lost"]})
    record.begin({**FIRST, "image": "another"})
    assert record.lines() == [
        {"schema": "chutes.sandbox-record.v1", **FIRST},
        {"op": "exec", "seq": 3},
        {"failure": ["transport_error", "reply lost"]},
    ]
    assert stat.S_IMODE(record.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(record.path.parent.stat().st_mode) == 0o700
    record.forget()
    record.forget()
    assert record.lines() == []


@pytest.mark.parametrize(
    "damage",
    [
        b'{"op":"exec","se',
        b"\xff\xfe",
        b"[]",
        b'{"op": 1, "seq": 3}',
        b'{"op": "exec", "seq": "3"}',
        b'{"failure": ["transport_error"]}',
        b"[" * 5000,
    ],
)
async def test_a_line_that_cannot_be_read_is_a_failure(damage) -> None:
    record = Record("sandbox-1")
    record.begin(FIRST)
    with record.path.open("ab") as file:
        file.write(damage + b"\n")
    (_, line) = record.lines()
    assert line["failure"][0] == "record_unreadable"
    record.path.write_bytes(damage)
    assert record.lines()[0]["failure"][0] == "record_unreadable"


@pytest.mark.parametrize("what", ["a directory", "a pipe", "a link", "an empty file"])
async def test_what_is_no_record_is_a_failure(what) -> None:
    path = Record("sandbox-1").path
    path.parent.mkdir(parents=True)
    if what == "a directory":
        path.mkdir()
    elif what == "a pipe":
        os.mkfifo(path)
    elif what == "a link":
        path.symlink_to("nowhere")
    else:
        path.touch()
    (line,) = Record("sandbox-1").lines()
    assert line["failure"][0] == "record_unreadable"


async def test_a_record_that_another_command_begins_is_waited_for(monkeypatch) -> None:
    record = Record("sandbox-1")
    record.path.parent.mkdir(parents=True)
    record.path.touch()
    monkeypatch.setattr("time.sleep", lambda _: record.begin(FIRST))
    assert record.lines() == [{"schema": "chutes.sandbox-record.v1", **FIRST}]


async def test_two_first_lines_of_one_session_are_one() -> None:
    record = Record("sandbox-1")
    record.begin(FIRST)
    again = json.dumps({"schema": "chutes.sandbox-record.v1", **FIRST, "made_here": False})
    record.path.write_text(record.path.read_text() + again + "\n")
    assert len(record.lines()) == 1
    other = again.replace("a" * 64, "b" * 64)
    record.path.write_text(record.path.read_text() + other + "\n")
    assert record.lines()[1]["failure"][0] == "record_unreadable"


@pytest.mark.parametrize(
    "text", ["../key", "a/b", "", "short", "x" * 65, "-leading-dash", "a.b.c.d.e"]
)
async def test_only_an_id_becomes_part_of_an_address_or_a_file(api, chutes_env, text) -> None:
    works = (
        commands.exec_(api, text, ["true"]),
        commands.upload(api, text, Path(__file__), "/x"),
        commands.delete(api, ["sbx-0001-000000", text]),
        commands.evidence(api, text, Path("x")),
    )
    for work in works:
        assert (await _refused(work)).code == "invalid_request"
    assert chutes_env.requests == []


async def test_create_makes_nothing_when_no_record_can_be_written(api, chutes_env) -> None:
    credentials.folder().parent.mkdir(parents=True)
    credentials.folder().write_text("a file in the folder's place")
    error = await _refused(commands.create(api, IMAGE))
    assert error.exit_code == 2 and "~/.chutes/sandboxes on this computer can't be" in error.message
    assert chutes_env.requests == []
    ran = await commands.run(api, IMAGE, ["echo", "hi"])  # run needs none
    assert ran.stdout == b"hi\n" and _one(chutes_env).state == "closed"


# --------------------------------------------------------------------------------------- run


async def test_run_answers_once_the_deleted_sandbox_has_been_checked(api, chutes_env) -> None:
    said, made = [], []
    answer = await commands.run(
        api,
        IMAGE,
        ["sh", "-c", "echo $X; pwd; echo err >&2; exit 3"],
        env={"X": "1"},
        workdir="/new/dir",
        timeout=600,
        tee="sev-snp",
        say=said.append,
        made=made.append,
    )
    sandbox = _one(chutes_env)
    assert made == [sandbox.id] and sandbox.state == "closed"
    assert answer.document == {
        "schema": "chutes.cli.v1",
        "ok": False,
        "command": "run",
        "kind": "command",
        "id": sandbox.id,
        "exit_code": 3,
        "timed_out": False,
        "stdout": "1\n/new/dir\n",
        "stderr": "err\n",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "verified": True,
        "tee": "sev-snp",
        "hourly_usd": None,
        "cost_usd": None,
        "downloaded": [],
        "missing": [],
    }
    assert said == [
        f"Starting {IMAGE}",
        f"Started {sandbox.id} on AMD SEV-SNP, attestation verified",
    ]
    assert sandbox.create_body["lifetime_seconds"] == 600 + 900
    assert not Record(sandbox.id).path.exists()


async def test_the_longest_run_ends_before_its_sandbox(api, chutes_env) -> None:
    await commands.run(api, IMAGE, ["true"], timeout=commands.LONGEST_RUN)
    assert _one(chutes_env).create_body["lifetime_seconds"] == 86_400
    (request,) = chutes_env.calls(*EXEC)
    assert json.loads(request["body"])["timeout_seconds"] == 85_500


async def test_output_is_the_streams_own_bytes(api, chutes_env, monkeypatch) -> None:
    answer = await commands.run(api, IMAGE, ["printf", r"\377\000x"])
    assert answer.stdout == b"\xff\x00x" and answer.document["stdout"] == "\ufffd\x00x"
    monkeypatch.setattr("tests.fakes.fake_api.INLINE_LIMIT", 4)
    answer = await commands.run(api, IMAGE, ["printf", "0123456789"])
    assert answer.stdout == b"0123456789" and not answer.document["stdout_truncated"]


async def test_a_command_cut_at_its_timeout_says_so(api) -> None:
    answer = await commands.run(api, IMAGE, ["sleep", "30"], timeout=1)
    assert (answer.document["exit_code"], answer.document["timed_out"]) == (124, True)


@pytest.mark.parametrize("fault", ["incomplete", "open"])
async def test_a_failed_check_keeps_the_output_apart(api, chutes_env, monkeypatch, fault) -> None:
    monkeypatch.setattr("chutes_sandboxes.lifecycle.FINALIZE_POLL_SEC", 0.1)
    chutes_env.faults.close_transcript = fault
    target = Path("unwritten")
    error = await _refused(
        commands.run(api, IMAGE, ["sh", "-c", "echo hi > /x; echo hi"], download=[("/x", target)])
    )
    assert (error.code, error.exit_code) == ("transcript_incomplete", 10)
    assert error.message.endswith(". Do not use its results")
    assert error.unchecked.stdout == b"hi\n" and "hi" not in json.dumps(error.document("run"))
    assert not target.exists() and _one(chutes_env).state == "closed"


async def test_run_holds_the_end_to_the_session_of_the_start(api, chutes_env, monkeypatch) -> None:
    from tests.fakes import fake_api

    view = fake_api.FakeSandbox.view

    def changed(self):
        seen = view(self)
        if self.deleted:
            seen["attestation"]["session_sha256"] = "f" * 64
        return seen

    monkeypatch.setattr(fake_api.FakeSandbox, "view", changed)
    error = await _refused(commands.run(api, IMAGE, ["true"]))
    assert (error.code, error.exit_code) == ("verdict_unbound", 10)
    assert "another session than the one checked at its start" in error.message


async def test_a_sandbox_that_cannot_be_deleted_is_named(api, chutes_env) -> None:
    chutes_env.faults.sequence[DELETE] = ["503:edge_upstream_unavailable"] * 20
    error = await _refused(commands.run(api, IMAGE, ["echo", "hi"]))
    name = _one(chutes_env).id
    assert (error.code, error.exit_code, error.retryable) == ("delete_failed", 12, True)
    assert error.message == (
        f"{name} could not be deleted and may still run. Try again with: chutes-sandboxes rm {name}"
    )
    assert error.details == {"sandbox_id": name} and error.unchecked.stdout == b"hi\n"
    # Its record is still there, so that rm can check the command.
    chutes_env.faults.sequence.clear()
    (item,) = (await commands.delete(api, [name])).document["items"]
    assert item["ok"] and item["operations_checked"] == 1


@pytest.mark.parametrize(
    ("fault", "code", "number"),
    [
        ({"attestation": "failed"}, "attestation_failed", 12),
        ({"attestation_pending_polls": 10**6}, "verdict_unbound", 12),
        ({"session_tee": "sev-snp"}, "tee_mismatch", 10),
        ({"start_failure": "image_pull_failed"}, "image_pull_failed", 12),
    ],
)
async def test_no_command_runs_in_a_sandbox_that_fails_its_start(
    api, chutes_env, monkeypatch, fault, code, number
) -> None:
    monkeypatch.setattr("chutes_sandboxes.lifecycle.ATTESTATION_WAIT_SECONDS", 0.05)
    monkeypatch.setattr("chutes_sandboxes.lifecycle.ATTESTATION_POLL_SECONDS", 0.01)
    for name, value in fault.items():
        setattr(chutes_env.faults, name, value)
    for work in (commands.run(api, IMAGE, ["true"]), commands.create(api, IMAGE)):
        error = await _refused(work)
        assert (error.code, error.exit_code) == (code, number)
    assert chutes_env.calls(*EXEC) == []
    assert {sandbox.state for sandbox in chutes_env.sandboxes.values()} <= {"closed", "failed"}
    assert list(credentials.folder().iterdir()) == []


async def test_a_lost_connection_is_12_before_the_command_and_10_after(api, chutes_env) -> None:
    chutes_env.faults.sequence[("GET", "/v1/sets")] = ["connect"] * 20
    error = await _refused(commands.run(api, IMAGE, ["true"]))
    assert (error.code, error.exit_code) == ("transport_error", 12)
    chutes_env.faults.sequence.clear()
    chutes_env.faults.sequence[EXEC] = ["lost"] * 20
    error = await _refused(commands.run(api, IMAGE, ["true"]))
    assert (error.code, error.exit_code) == ("transport_error", 10)
    assert error.message == (
        "the command lost its connection (reply lost: ReadError), so its result is not known"
    )
    assert _one(chutes_env).state == "closed"


@pytest.mark.parametrize(
    ("option", "route", "step"),
    [
        ("workdir", EXEC, "lost"),
        ("workdir", EXEC, "unreadable:429:json"),
        ("upload", EXEC, "lost"),
        ("upload", ("GET", "/v1/sandboxes/{id}/stat"), "502:edge_upstream_timeout"),
        ("upload", ("PUT", "/v1/sandboxes/{id}/tar"), "lost"),
    ],
)
async def test_a_connection_lost_before_the_command_can_be_tried_again(
    api, chutes_env, tmp_path, option, route, step
) -> None:
    (tmp_path / "in").write_text("x")
    given = {"workdir": "/work", "upload": [(tmp_path / "in", "/in/in")]}[option]
    chutes_env.faults.sequence[route] = [step] * 20
    error = await _refused(commands.run(api, IMAGE, ["echo", "mine"], **{option: given}))
    assert (error.code, error.exit_code, error.retryable) == ("transport_error", 12, True)
    assert error.message.startswith("the sandbox could not be prepared (")
    assert error.message.endswith("), and the command did not run. Try again")
    assert _one(chutes_env).state == "closed"
    assert b"mine" not in b"".join(request["body"] for request in chutes_env.calls(*EXEC))


@pytest.mark.parametrize("command", ["run", "create"])
@pytest.mark.parametrize("then", ["connect", "429:rate_limited"])
async def test_a_create_with_an_unknown_outcome_is_not_tried_again(
    api, chutes_env, command, then
) -> None:
    chutes_env.faults.sequence[CREATE] = ["lost"] + [then] * 20
    work = commands.create(api, IMAGE) if command == "create" else commands.run(api, IMAGE, ["x"])
    error = await _refused(work)
    assert (error.exit_code, error.retryable) == (10, False)
    assert error.message == (
        "the site did not say whether a sandbox was made. Look with: chutes-sandboxes ps"
    )


async def test_the_sites_own_words_for_a_balance_and_a_full_account(
    api, chutes_env, monkeypatch
) -> None:
    api.capacity_wait_seconds = 0
    chutes_env.faults.status_once[CREATE] = [(402, "chutes_balance_required", False, {})]
    error = await _refused(commands.run(api, IMAGE, ["true"]))
    assert (error.exit_code, error.message) == (7, "scripted")
    chutes_env.faults.status_once[CREATE] = [(429, "account_sandbox_cap", True, {})] * 9
    error = await _refused(commands.create(api, IMAGE))
    assert (error.exit_code, error.message, error.retryable) == (9, "scripted", True)


async def test_a_wait_for_a_machine_is_told_once(api, chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(kept, "WAITING_SECONDS", 0.05)
    said = []
    chutes_env.faults.create_delay_once = 0.3
    await commands.run(api, IMAGE, ["true"], say=said.append)
    assert said.count(kept.WAITING) == 1 and said.index(kept.WAITING) == 1
    said.clear()
    monkeypatch.setattr(kept, "WAITING_SECONDS", 5)
    monkeypatch.setattr(commands, "SLOW_SECONDS", 0.05)
    await commands.run(api, IMAGE, ["sleep", "0.3"], say=said.append)
    assert said[2:] == ["Still running. The output comes when the command ends"]


async def test_a_folder_that_cannot_be_made_is_a_wrong_option(api, chutes_env) -> None:
    for workdir in ("relative", "/proc/none"):
        error = await _refused(commands.run(api, IMAGE, ["true"], workdir=workdir))
        assert (error.code, error.exit_code) == ("invalid_request", 2), workdir
    assert _one(chutes_env).state == "closed"  # the relative one made none


async def test_a_command_that_needs_a_shell_gets_the_form(api, chutes_env) -> None:
    from tests.fakes.executor import ExecOutcome

    async def missing(sandbox, argv, cwd, env, timeout):
        return ExecOutcome(127, None, False, b"", b"no such program", 1)

    chutes_env.exec_hook = missing
    said = []
    await commands.run(api, IMAGE, ["echo hi"], say=said.append)
    assert said[-1] == "The command runs without a shell. For one, write: -- sh -c '...'"
    said.clear()
    await commands.run(api, IMAGE, ["echo", "a b"], say=said.append)
    assert len(said) == 2


async def test_a_program_without_a_network_gets_the_form(api, chutes_env) -> None:
    from tests.fakes.executor import ExecOutcome

    async def no_name(sandbox, argv, cwd, env, timeout):
        text = b"Temporary failure in name resolution"
        return ExecOutcome(1, None, False, b"", text, 1)

    chutes_env.exec_hook = no_name
    said = []
    await commands.run(api, IMAGE, ["pip", "install", "six"], say=said.append)
    form = "for example --allow pypi.org --allow files.pythonhosted.org"
    assert "has no network access" in said[-1] and said[-1].endswith(form)
    name = await _new(api, allow=["pypi.org"])
    await commands.exec_(api, name, ["pip", "install", "six"], say=said.append)
    assert said[-1] == (
        "the program could not look up a host name: a sandbox reaches only the hosts named when it "
        f"was created. Create one with each host it needs, {form}"
    )


async def test_an_address_that_is_no_sandbox_api_is_named(api, chutes_env) -> None:
    chutes_env.faults.bare_status_once[("GET", "/v1/sandboxes")] = [404] * 9
    error = await _refused(commands.list_(api))
    assert error.message.startswith("status 404, and not from a sandbox API. If it stays, check")


# ----------------------------------------------------------------------------------- the price


async def test_the_price_is_told_before_the_start_and_the_cost_after_it(site) -> None:
    said = []
    site.faults.removal_seconds = 0
    async with connected() as client:
        answer = await commands.run(client, IMAGE, ["true"], say=said.append)
        assert said[0] == (
            f"Starting {IMAGE} at $0.1860 (AMD SEV-SNP) or $0.2225 (Intel TDX) an hour"
        )
        assert answer.document["cost_usd"] == pytest.approx(0, abs=0.002)
        assert commands.cost_text(answer.document).startswith(". It cost about $0.000")
        said.clear()
        made = (await commands.create(client, IMAGE, tee="tdx", say=said.append)).document
        assert said[0] == f"Starting {IMAGE} at $0.2225 (Intel TDX) an hour"
        assert said[2] == (
            "It ends by itself in 2 h and costs at most $0.45 until then. Delete it with: "
            f"chutes-sandboxes rm {made['id']}"
        )
        # Two hours, and a minute for the removal of its VM.
        assert made["hourly_usd"] == 0.2225
        assert made["at_most_usd"] == pytest.approx(0.2225 * (2 + 1 / 60), abs=0.0003)
        sandbox = site.sandboxes[made["id"]]
        began = datetime.datetime.fromisoformat(sandbox.created_at)
        sandbox.created_at = (began - datetime.timedelta(minutes=30)).isoformat()
        said.clear()
        (item,) = (await commands.delete(client, [made["id"]], say=said.append)).document["items"]
        assert item["cost_usd"] == pytest.approx(0.1113, abs=0.001)
        assert said == [
            f"Deleted {made['id']} and checked it. It cost about ${item['cost_usd']:.4f}"
        ]


async def test_no_cost_is_named_while_the_service_still_charges(site) -> None:
    """It charges until the VM is gone, half a minute after the transcript is complete."""
    later = ". In half a minute this shows what it cost: chutes-sandboxes ps --all"
    said = []
    async with connected() as client:
        ran = (await commands.run(client, IMAGE, ["true"])).document
        assert (ran["cost_usd"], ran["hourly_usd"]) == (None, 0.2225)
        assert commands.cost_text(ran) == later
        name = await _new(client)
        (item,) = (await commands.delete(client, [name], say=said.append)).document["items"]
        assert (item["verified"], item["cost_usd"], item["hourly_usd"]) == (True, None, 0.2225)
        assert said == [f"Deleted {name} and checked it{later}"]
        sandbox = site.sandboxes[name]
        began = datetime.datetime.fromisoformat(sandbox.created_at)
        sandbox.removed_at = 0
        sandbox.ended_at = (began + datetime.timedelta(seconds=35)).isoformat()
        items = (await commands.list_(client, ended=True)).document["items"]
        (listed,) = [item for item in items if item["id"] == name]
        assert (listed["state"], listed["cost_usd"]) == ("closed", 0.0022)


async def test_the_most_it_costs_counts_from_the_create(site) -> None:
    """The lifetime begins once the sandbox runs, the charge when its machine is bound."""
    begin = site.on_sandbox

    def minutes_ago(sandbox) -> None:
        began = datetime.datetime.now(datetime.UTC) - datetime.timedelta(seconds=195)
        sandbox.created_at = began.isoformat()

    assert begin is None
    site.on_sandbox = minutes_ago
    said = []
    made = (await _with_client(commands.create, IMAGE, tee="tdx", say=said.append)).document
    assert made["at_most_usd"] == pytest.approx(0.2225 * (7200 + 195 + 60) / 3600, abs=0.0003)
    assert "costs at most $0.47 until then" in said[-1]


@pytest.mark.parametrize("field", ["created_at", "ended_at", "lifetime_deadline_at"])
@pytest.mark.parametrize("value", ["2027-01-30T00:00:00", "soon", 5, None])
async def test_a_time_that_cannot_be_read_takes_no_result_away(site, monkeypatch, field, value):
    from tests.fakes import fake_api

    view = fake_api.FakeSandbox.view
    async with connected() as client:
        name = await _new(client)
        monkeypatch.setattr(fake_api.FakeSandbox, "view", lambda self: view(self) | {field: value})
        ran = await commands.run(client, IMAGE, ["echo", "42"])
        assert ran.stdout == b"42\n" and ran.document["cost_usd"] is None
        made = (await commands.create(client, IMAGE)).document
        assert made["ok"] and (made["at_most_usd"] is None) is (field != "ended_at")
        if field != "created_at":  # which the list's pages go by
            assert (await commands.list_(client)).document["running"] == 3
        (item,) = (await commands.delete(client, [name])).document["items"]
        assert item["ok"] and item["cost_usd"] is None


@pytest.mark.parametrize("fault", ["none", "of the other TEE", "status", "connection lost"])
async def test_nothing_starts_without_a_price(site, fault) -> None:
    if fault == "none":
        site.hourly = {"tdx": None, "sev-snp": None}
    elif fault == "of the other TEE":
        site.hourly = {"tdx": None, "sev-snp": 0.186}
    else:
        step = "502:upstream_unavailable" if fault == "status" else "lost"
        site.faults.sequence[("GET", "/usage")] = [step] * 20
    async with connected() as client:
        client.backoff_base = 0.001
        for work in (
            commands.run(client, IMAGE, ["true"], tee="tdx"),
            commands.create(client, IMAGE, tee="tdx"),
        ):
            error = await _refused(work)
            assert (error.code, error.exit_code) == ("price_unavailable", 12)
            assert error.message == (
                "the site did not say what a sandbox costs, so none was started. Try again"
            )
    assert site.calls(*CREATE) == []


async def test_without_a_network_the_price_is_not_blamed(site) -> None:
    site.faults.sequence[("GET", "/usage")] = ["connect"] * 20
    async with connected() as client:
        client.backoff_base = 0.001
        error = await _refused(commands.run(client, IMAGE, ["true"]))
    assert (error.code, error.exit_code, error.retryable) == ("transport_error", 12, True)
    assert "no usable answer (connect failed: ConnectError)" in error.message
    assert "this machine's network" in error.message and site.calls(*CREATE) == []


async def test_a_sandbox_starts_on_the_tee_that_has_a_price(site) -> None:
    site.hourly = {"tdx": None, "sev-snp": 0.186}
    said = []
    made = (await _with_client(commands.create, IMAGE, say=said.append)).document
    assert said[0] == f"Starting {IMAGE} at $0.1860 (AMD SEV-SNP) an hour"
    assert (made["tee"], made["hourly_usd"]) == ("sev-snp", 0.186)


@pytest.mark.parametrize("host", ["VMS.chutes.ai", "vms.chutes.ai:443"])
async def test_another_spelling_of_the_site_has_its_prices(site, monkeypatch, host) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_URL", f"https://{host}/api/sandbox")
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", KEY)
    made = (await _with_client(commands.create, IMAGE)).document
    assert made["hourly_usd"] == 0.2225


async def test_a_refused_key_is_not_called_a_missing_price(site) -> None:
    site.site_keys = set()
    error = await _refused(_with_client(commands.run, IMAGE, ["true"]))
    assert error.exit_code == 3
    assert error.message == (
        f"the key in {credentials.folder()}/key.json is expired or revoked. "
        "Run chutes-sandboxes login"
    )


async def _with_client(work, *args, **options):
    async with connected() as client:
        return await work(client, *args, **options)


# -------------------------------------------------------------------------- without a usable key


async def test_without_a_key_nothing_is_sent(site, monkeypatch) -> None:
    credentials.forget_key()
    error = await _refused(_with_client(commands.list_))
    assert (error.code, error.exit_code) == ("unauthorized", 3)
    assert error.message == credentials.no_key(SITE_API_URL)
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "another-sites-password")
    error = await _refused(_with_client(commands.list_))
    assert error.exit_code == 2 and "set CHUTES_SANDBOX_URL" in error.message
    assert "password" not in error.message and site.requests == []


@pytest.mark.parametrize("command", ["run", "exec", "start"])
async def test_a_secret_in_the_command_is_refused_by_its_name(
    api, chutes_env, monkeypatch, command
) -> None:
    from tests.fakes.fake_api import PASSWORD

    monkeypatch.setenv("SERVICE_API_KEY", "secret value 1")

    def work(argv, env=None):
        if command == "run":
            return commands.run(api, IMAGE, argv, env=env)
        call = commands.exec_ if command == "exec" else commands.start
        return call(api, "sbx-0001-000000", argv, env=env)

    keeps = "and the sandbox's signed transcript keeps every command"
    for argv in (["curl", "-Hx:secret value 1"], ["echo", "secret", "value", "1"]):
        error = await _refused(work(argv))
        assert (error.code, error.exit_code) == ("secret_env_refused", 2)
        assert error.message == (
            f"the command holds the value of SERVICE_API_KEY, {keeps}. Name the variable in "
            "CHUTES_SANDBOX_ENV_ALLOW to send it"
        )
    error = await _refused(work(["echo", PASSWORD]))
    assert error.message == f"the command holds this computer's key for sandboxes, {keeps}"
    error = await _refused(work(["true"], env={"X": "secret value 1"}))
    assert error.code == "secret_env_refused" and "secret value" not in error.message
    assert chutes_env.requests == []


async def test_a_secret_of_several_lines_is_refused_as_a_shell_splits_it(
    api, chutes_env, monkeypatch
) -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n hkiG9w\n-----END PRIVATE KEY-----\n"
    monkeypatch.setenv("DEPLOY_KEY", pem)
    for argv in (["echo", *pem.split()], ["sh", "-c", f"echo '{pem}'"], ["sh", "-c", pem]):
        error = await _refused(commands.run(api, IMAGE, argv))
        assert error.code == "secret_env_refused" and "value of DEPLOY_KEY" in error.message
        assert "MIIEvQ" not in error.message
    monkeypatch.setenv("CHUTES_SANDBOX_ENV_ALLOW", "DEPLOY_KEY")
    assert chutes_env.requests == []
    assert (await commands.run(api, IMAGE, ["echo", *pem.split()])).document["ok"]


async def test_a_saved_key_is_refused_beside_a_token_too(site, monkeypatch) -> None:
    site.site_keys.add("vsbx1.token")
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.token")
    error = await _refused(_with_client(commands.run, IMAGE, ["echo", KEY]))
    assert error.code == "secret_env_refused" and KEY not in json.dumps(error.document("run"))


# ---------------------------------------------------------------------------- several commands


async def test_create_writes_the_record_that_exec_needs(api, chutes_env) -> None:
    said = []
    made = (await commands.create(api, IMAGE, ttl=1800, say=said.append)).document
    sandbox = _one(chutes_env)
    assert made == {
        "schema": "chutes.cli.v1",
        "ok": True,
        "command": "create",
        "kind": "sandbox",
        "id": sandbox.id,
        "image": IMAGE,
        "tee": "tdx",
        "verified": True,
        "ends_at": sandbox.lifetime_deadline_at,
        "hourly_usd": None,
        "at_most_usd": None,
    }
    assert said[-1] == (
        f"It ends by itself in 30 min. Delete it with: chutes-sandboxes rm {sandbox.id}"
    )
    first = {"session_sha256": "0" * 64, "tee": "any", "image": IMAGE, "made_here": True}
    assert _record(sandbox.id) == [{"schema": "chutes.sandbox-record.v1", **first}]
    chutes_env.requests.clear()
    answer = await commands.exec_(api, sandbox.id, ["sh", "-c", "echo hi; exit 4"])
    assert answer.document == {
        "schema": "chutes.cli.v1",
        "ok": False,
        "command": "exec",
        "kind": "command",
        "id": sandbox.id,
        "exit_code": 4,
        "timed_out": False,
        "stdout": "hi\n",
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
    }
    assert [request["method"] for request in chutes_env.requests] == ["POST"]
    assert _record(sandbox.id)[1:] == [{"op": "exec", "seq": sandbox.head}]


async def test_a_sandbox_made_elsewhere_is_checked_first(api, chutes_env) -> None:
    view = await api.create_sandbox({"image": IMAGE}, idempotency_key=new_key())
    chutes_env.faults.running_after_polls = 1
    answer = await commands.exec_(api, view["id"], ["echo", "hi"])
    assert answer.stdout == b"hi\n" and len(chutes_env.calls(*ATTESTATION)) == 1
    first, _ = _record(view["id"])
    assert first["made_here"] is False and first["image"] == IMAGE
    await commands.exec_(api, view["id"], ["true"])
    assert len(chutes_env.calls(*ATTESTATION)) == 1


@pytest.mark.parametrize("fault", ["attestation", "tee"])
async def test_nothing_is_sent_to_a_sandbox_that_fails_that_check(api, chutes_env, fault) -> None:
    name = await _new(api)
    Record(name).forget()
    sandbox = _one(chutes_env)
    if fault == "attestation":
        sandbox.attestation_state = "failed"
    else:
        sandbox.signed_tee = "sev-snp"
    for work in (
        commands.exec_(api, name, ["true"]),
        commands.start(api, name, ["true"]),
        commands.wait(api, name, "proc-1"),
        commands.upload(api, name, Path(__file__), "/x"),
        commands.download(api, name, "/etc/hosts", Path("x")),
    ):
        error = await _refused(work)
        assert error.exit_code == 10
        assert "failed its check, and nothing was sent to it" in error.message
    assert not [r for r in chutes_env.requests if r["method"] in OPERATIONS and "exec" in r["path"]]
    assert _record(name) == []


async def test_a_shared_vms_sandbox_is_used_and_checked_by_its_own_boundary(site) -> None:
    async with connected() as client:
        await client.create_trust_domain("graders", tee="tdx", lifetime_seconds=86400)
        body = {"image": IMAGE, "boundary": "shared_vm", "trust_domain": "graders"}
        name = (await client.create_sandbox(body, idempotency_key=new_key()))["id"]
        assert (await commands.exec_(client, name, ["echo", "hi"])).stdout == b"hi\n"
        listed = (await commands.list_(client)).document
        assert listed["items"][0]["hourly_usd"] is None and listed["items"][0]["cost_usd"] is None
        assert (listed["running"], listed["hourly_usd"]) == (1, 0)
        (item,) = (await commands.delete(client, [name])).document["items"]
        assert item["verified"] and item["cost_usd"] is None
        other = (await client.create_sandbox(body, idempotency_key=new_key()))["id"]
        await client.get_sandbox(other)
        (item,) = (await commands.delete(client, [other])).document["items"]  # without a record
        assert item["verified"] and item["operations_checked"] == 0


@pytest.mark.parametrize(
    ("status", "code", "number"),
    [
        (400, "invalid_request", 2),
        (409, "exec_id_reused", 2),
        (409, "transcript_full", 6),
        (413, "payload_too_large", 2),
        (429, "too_many_operations", 11),
        (401, "key_expired", 3),
    ],
)
async def test_a_refused_command_leaves_the_sandbox_usable(
    api, chutes_env, status, code, number
) -> None:
    api.max_attempts = 2
    name = await _new(api)
    await commands.exec_(api, name, ["true"])
    chutes_env.faults.status_once[EXEC] = [(status, code, status == 429, {})] * 2
    error = await _refused(commands.exec_(api, name, ["true"]))
    assert (error.code, error.exit_code, error.retryable) == (code, number, status == 429)
    assert error.details["sandbox_id"] == name and len(_record(name)) == 2
    chutes_env.faults.status_once.clear()
    assert (await commands.exec_(api, name, ["true"])).document["ok"]
    (item,) = (await commands.delete(api, [name])).document["items"]
    assert item["ok"] and item["operations_checked"] == 2


async def test_a_sandbox_that_ended_by_itself_still_passes(api, chutes_env) -> None:
    name = await _new(api)
    await commands.exec_(api, name, ["true"])
    await api.delete_sandbox(name)
    error = await _refused(commands.exec_(api, name, ["true"]))
    assert (error.code, error.exit_code) == ("sandbox_not_running", 6)
    (item,) = (await commands.delete(api, [name])).document["items"]
    assert item["ok"] and item["operations_checked"] == 1
    error = await _refused(commands.exec_(api, name, ["true"]))  # and without its record
    assert (error.code, error.exit_code) == ("sandbox_not_running", 6)


@pytest.mark.parametrize(
    "steps",
    [
        ["lost", "lost"],
        ["502:transcript_unavailable"] * 2,
        ["unreadable:404:json"] * 2,  # as a proxy's page has it
        ["unreadable:429:json"] * 2,
        ["lost", "409:exec_id_reused"],
        ["lost", "429:rate_limited"],
    ],
    ids=" ".join,
)
async def test_an_unknown_outcome_is_kept_for_every_later_command(api, chutes_env, steps) -> None:
    api.max_attempts = 2
    name = await _new(api)
    chutes_env.faults.sequence[EXEC] = steps
    error = await _refused(commands.exec_(api, name, ["true"]))
    assert (error.code, error.exit_code, error.retryable) == ("transport_error", 10, False)
    assert error.message.endswith(
        "so its result is not known and this sandbox's results can't be checked. Delete it and "
        "create another"
    )
    chutes_env.faults.sequence.clear()
    chutes_env.requests.clear()
    for work in (commands.exec_(api, name, ["true"]), commands.wait(api, name, "proc-1")):
        error = await _refused(work)
        assert error.exit_code == 10 and error.message == (
            "an earlier command lost its connection, so this sandbox's results can't be checked. "
            "Delete it and create another"
        )
    assert chutes_env.requests == []
    for _ in range(2):  # the record stays, so the answer does too
        document = (await commands.delete(api, [name])).document
        (item,) = document["items"]
        assert not document["ok"] and item["deleted"] and item["error"]["exit_code"] == 10
        assert item["error"]["message"] == (
            f"{name} is deleted, but its check failed: an earlier command lost its connection. "
            "Do not use its results"
        )


async def test_a_record_holds_no_command_output_or_path(api, chutes_env, tmp_path) -> None:
    api.max_attempts = 2
    name = await _new(api)
    (tmp_path / "private.txt").write_text("content")
    await commands.upload(api, name, tmp_path / "private.txt", "/secret/place")
    chutes_env.faults.status_once[EXEC] = [(502, "transcript_unavailable", False, {})] * 9
    await _refused(commands.exec_(api, name, ["echo", "word"], env={"NAME": "value"}))
    text = Record(name).path.read_text()
    assert _record(name)[-1] == {"failure": ["transport_error", "status 502"]}
    for word in ("private", "content", "secret", "word", "NAME", "value", "scripted"):
        assert word not in text


async def test_commands_at_the_same_time_leave_a_whole_record(api, chutes_env) -> None:
    name = await _new(api)
    await asyncio.gather(*(commands.exec_(api, name, ["echo", str(n)]) for n in range(8)))
    lines = Record(name).lines()
    assert len(lines) == 9 and len({line["seq"] for line in lines[1:]}) == 8
    (item,) = (await commands.delete(api, [name])).document["items"]
    assert item["ok"] and item["operations_checked"] == 8


async def test_a_command_that_ends_after_rm_leaves_no_file(api, chutes_env) -> None:
    name = await _new(api)
    box = await kept.KeptSandbox.find(api, name)

    async def late():
        result = await box.execute(["true"], {})
        await commands.delete(api, [name])
        return result

    await box.kept(late())
    assert _record(name) == [] and list(credentials.folder().iterdir()) == []


async def test_a_record_of_another_user_is_not_believed(api, chutes_env, monkeypatch) -> None:
    """No command runs without a check because of a file that somebody else has put there."""
    name = await _new(api)
    chutes_env.requests.clear()
    with monkeypatch.context() as other:
        other.setattr(os, "getuid", lambda: Record(name).path.stat().st_uid + 1)
        error = await _refused(commands.exec_(api, name, ["true"]))
    assert error.code == "record_unreadable" and chutes_env.requests == []
    assert (await commands.exec_(api, name, ["true"])).document["ok"]


async def test_none_is_made_where_files_get_another_owner(api, chutes_env, monkeypatch) -> None:
    """Some network drives do so, and the next command would refuse the record."""
    owner = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: owner + 1)
    error = await _refused(commands.create(api, IMAGE))
    assert (error.code, error.exit_code, error.message) == (
        "invalid_request",
        2,
        "files made in ~/.chutes/sandboxes on this computer get another owner, so nothing can be "
        "kept there. Set HOME to a folder on another drive",
    )
    assert chutes_env.requests == []
    assert (await commands.run(api, IMAGE, ["echo", "hi"])).stdout == b"hi\n"  # it needs no record


async def test_a_result_whose_line_cannot_be_written_is_not_given(
    api, chutes_env, monkeypatch
) -> None:
    name = await _new(api)

    def full(*_):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as disk:
        disk.setattr(Record, "add", full)
        error = await _refused(commands.exec_(api, name, ["true"]))
        assert (error.code, error.exit_code) == ("record_unreadable", 10)
        assert (await commands.run(api, IMAGE, ["echo", "hi"])).stdout == b"hi\n"


async def test_a_cancelled_exec_ends_its_command_and_says_so(api, chutes_env) -> None:
    name = await _new(api)
    for kills in (True, False):
        chutes_env.calls().clear()
        task = asyncio.create_task(commands.exec_(api, name, ["sleep", "60"]))
        before = len(chutes_env.calls(*EXEC))
        while len(chutes_env.calls(*EXEC)) == before:
            await asyncio.sleep(0.01)
        if not kills:
            route = ("DELETE", "/v1/sandboxes/{id}/processes/{id}")
            chutes_env.faults.sequence[route] = ["503:edge_upstream_unavailable"] * 9
        task.cancel()
        error = await _refused(task)
        ended = "The command was ended and the sandbox still runs"
        assert (
            error.message
            == f"Stopped. {ended if kills else 'The command may still run in the sandbox'}"
        )
        assert error.details == {"sandbox_id": name}
    assert _one(chutes_env).state == "running"
    assert len(_record(name)) == 1  # neither gave a result


# ---------------------------------------------------------------------------------- background


@pytest.fixture
async def quick(api, monkeypatch):
    monkeypatch.setattr(kept, "PROCESS_POLL_SECONDS", 0.05)
    return api


async def test_a_detached_command_and_its_result(quick, chutes_env) -> None:
    name = await _new(quick)
    line = "echo out; printf '\\377' >&2; while [ ! -e /go ]; do sleep 0.05; done; exit 8"
    begun = (await commands.start(quick, name, ["sh", "-c", line])).document
    assert begun["kind"] == "process" and begun["log"].startswith("/tmp/chutes-")
    error = await _refused(commands.wait(quick, name, begun["process"], timeout=0.2))
    again = f"chutes-sandboxes wait {name} {begun['process']}"
    assert (error.code, error.exit_code, error.retryable) == ("wait_timeout", 8, True)
    assert error.message == f"{begun['process']} still runs. Wait again with: {again}"
    chutes_env.write_file(name, "/go", b"")
    answer = await commands.wait(quick, name, begun["process"])
    assert (answer.stdout, answer.stderr) == (b"out\n", b"\xff")
    document = answer.document
    assert (document["exit_code"], document["kind"], document["process"]) == (
        8,
        "command",
        begun["process"],
    )
    assert [line.get("op") for line in _record(name)[1:]] == ["process_start", "process_exit"]
    (item,) = (await commands.delete(quick, [name])).document["items"]
    assert item["ok"] and item["operations_checked"] == 2


async def test_wait_for_a_command_without_a_result(quick, chutes_env) -> None:
    name = await _new(quick)
    begun = (await commands.start(quick, name, ["true"])).document["process"]
    chutes_env.faults.process_outputs_unstored = 10**6
    error = await _refused(commands.wait(quick, name, begun, timeout=0.1))
    assert (error.code, error.exit_code, error.retryable) == ("wait_timeout", 8, True)
    assert error.message == (
        f"{begun} has ended, but its output can't be read yet. Wait again with: chutes-sandboxes "
        f"wait {name} {begun}"
    )
    runs = (await commands.start(quick, name, ["sleep", "60"])).document["process"]
    chutes_env.sandboxes[name].state = "closed"
    for process in (begun, runs):
        async with asyncio.timeout(20):
            error = await _refused(commands.wait(quick, name, process))
        assert (error.code, error.exit_code, error.retryable) == ("sandbox_not_running", 6, False)
        assert error.message == f"the sandbox has ended, and there is no result of {process}"
        assert error.details == {"sandbox_id": name}


async def test_a_command_that_ends_with_its_sandbox_has_its_result(
    quick, chutes_env, monkeypatch
) -> None:
    name = await _new(quick)
    line = "while [ ! -e /go ]; do sleep 0.05; done; exit 3"
    begun = (await commands.start(quick, name, ["sh", "-c", line])).document["process"]
    read = SandboxClient.get_sandbox

    async def ending(self, sandbox_id):
        """Both end between the read of the process and the read of the sandbox."""
        chutes_env.write_file(name, "/go", b"")
        while chutes_env.sandboxes[name].processes[begun]["exit_seq"] is None:
            await asyncio.sleep(0.01)
        chutes_env.sandboxes[name].state = "closed"
        return await read(self, sandbox_id)

    monkeypatch.setattr(SandboxClient, "get_sandbox", ending)
    async with asyncio.timeout(20):
        assert (await commands.wait(quick, name, begun)).document["exit_code"] == 3


async def test_a_long_stream_is_marked_as_cut(quick, chutes_env) -> None:
    chutes_env.faults.process_stream_cap = 4
    name = await _new(quick)
    begun = (await commands.start(quick, name, ["echo", "0123456789"])).document
    answer = await commands.wait(quick, name, begun["process"])
    assert answer.stdout == b"0123" and answer.document["stdout_truncated"]
    assert not answer.document["stderr_truncated"]


async def test_a_lost_connection_while_waiting_leaves_the_sandbox_usable(quick, chutes_env) -> None:
    quick.max_attempts = 2
    name = await _new(quick)
    begun = (await commands.start(quick, name, ["true"])).document["process"]
    chutes_env.faults.sequence[("GET", "/v1/sandboxes/{id}/processes/{id}")] = ["lost"] * 2
    error = await _refused(commands.wait(quick, name, begun))
    assert (error.code, error.exit_code) == ("transport_error", 12)
    assert (await commands.wait(quick, name, begun)).document["exit_code"] == 0
    for process, number in (("proc-none", 5), ("../exec/x", 2)):
        assert (await _refused(commands.wait(quick, name, process))).exit_code == number


async def test_a_refusal_names_the_sandbox_it_is_about(api) -> None:
    name = await _new(api)
    error = await _refused(commands.wait(api, name, "proc-none"))
    assert (error.exit_code, error.details) == (5, {"sandbox_id": name})
    error = await _refused(commands.exec_(api, "sbx-9999-000000", ["true"]))
    assert (error.exit_code, error.details) == (5, {"sandbox_id": "sbx-9999-000000"})


# --------------------------------------------------------------------------------------- files


@pytest.fixture
def tree(tmp_path) -> Path:
    tree = tmp_path / "tree"
    (tree / "a").mkdir(parents=True)
    (tree / "a/x.sh").write_text("#!/bin/sh\necho hi\n")
    (tree / "a/x.sh").chmod(0o755)
    (tree / "b.txt").write_text("b")
    (tree / "link").symlink_to("b.txt")
    return tree


async def test_a_directory_goes_both_ways_as_cp_does(api, chutes_env, tree, tmp_path) -> None:
    name = await _new(api)
    up = (await commands.upload(api, name, tree, "/new/place")).document  # a name of its own
    assert up["sandbox_path"] == "/new/place" and up["links_left_out"] == 1
    assert up["bytes"] == 19 and up["local_path"] == str(tree)
    up = (await commands.upload(api, name, tree, "/new/place")).document  # now a directory
    assert up["sandbox_path"] == "/new/place/tree"
    ran = await commands.exec_(api, name, ["/new/place/tree/a/x.sh"])
    assert ran.stdout == b"hi\n"
    root = chutes_env.sandboxes[name].root
    (root / "new/place/tree/link").symlink_to("b.txt")
    for local, lands in ((tmp_path / "parent/back", "parent/back"), (tmp_path, "tree-2")):
        remote = "/new/place/tree"
        if lands == "tree-2":
            (root / remote[1:]).rename(root / "new/tree-2")
            remote = "/new/tree-2"
        down = (await commands.download(api, name, remote, local)).document
        assert down["local_path"] == str(tmp_path / lands) and down["bytes"] == 19
        assert down["links_left_out"] == 1 and down["sandbox_path"] == remote
        assert os.access(tmp_path / lands / "a/x.sh", os.X_OK)
        assert not os.access(tmp_path / lands / "b.txt", os.X_OK)
        assert not (tmp_path / lands / "link").exists()


async def test_a_file_goes_both_ways_with_its_executable_bit(api, chutes_env, tree) -> None:
    name = await _new(api)
    for remote, lands in (
        ("/work/one.sh", "/work/one.sh"),
        ("/work", "/work/x.sh"),
        ("/other/", "/other/x.sh"),
        ("relative.sh", "/relative.sh"),
        ("./", "/x.sh"),
    ):
        up = await commands.upload(api, name, tree / "a/x.sh", remote)
        assert up.document["sandbox_path"] == lands
        assert (await commands.exec_(api, name, [lands])).stdout == b"hi\n"
    target = tree / "back/one.sh"
    await commands.download(api, name, "/work/one.sh", target)
    assert target.read_text().endswith("echo hi\n") and os.access(target, os.X_OK)
    target.write_text("old")
    await commands.download(api, name, "/work/one.sh", target)
    assert target.read_text() != "old"
    error = await _refused(
        commands.download(api, name, "/work/one.sh", tree / "back", overwrite=False)
    )
    assert (error.code, error.exit_code) == ("destination_exists", 6)
    assert error.message == f"{target} exists on this computer. Set overwrite to replace it"


async def test_the_contents_of_a_dot_go_without_a_name(api, chutes_env, tree, monkeypatch) -> None:
    monkeypatch.chdir(tree)
    name = await _new(api)
    up = await commands.upload(api, name, Path(), "/work/")
    assert up.document["sandbox_path"] == "/work"
    assert (await commands.exec_(api, name, ["ls", "/work"])).stdout == b"a\nb.txt\n"


async def test_an_empty_directory_is_made(api, tmp_path) -> None:
    (tmp_path / "empty").mkdir()
    name = await _new(api)
    await commands.upload(api, name, tmp_path / "empty", "/work/empty")
    assert (await commands.exec_(api, name, ["test", "-d", "/work/empty"])).document["ok"]
    error = await _refused(commands.upload(api, name, tmp_path / "empty", "/etc/hosts/x"))
    # What the image's mkdir prints is not in the message: an agent reads that first.
    assert (error.exit_code, error.message) == (2, "/etc/hosts/x can't be made in the sandbox")
    assert (await commands.exec_(api, name, ["true"])).document["ok"]


async def test_what_does_not_fit_or_is_not_there(api, chutes_env, monkeypatch, tmp_path) -> None:
    name = await _new(api)
    error = await _refused(commands.upload(api, name, tmp_path / "none", "/x"))
    assert (error.code, error.exit_code) == ("invalid_request", 2)
    big = tmp_path / "big"
    big.write_bytes(os.urandom(3000))
    monkeypatch.setattr("chutes_sandboxes.archives.UPLOAD_BODY_MAX_BYTES", 2048)
    for local in (big, tmp_path):
        error = await _refused(commands.upload(api, name, local, "/work/x"))
        assert (error.code, error.exit_code) == ("payload_too_large", 2)
    for number in range(4):
        (tmp_path / "parts").mkdir(exist_ok=True)
        (tmp_path / f"parts/{number}").write_bytes(os.urandom(600))
    await commands.upload(api, name, tmp_path / "parts", "/work/parts")  # in parts
    assert (await commands.exec_(api, name, ["ls", "/work/parts"])).stdout == b"0\n1\n2\n3\n"
    error = await _refused(commands.download(api, name, "/work/none", tmp_path / "y"))
    assert (error.code, error.exit_code) == ("file_not_found", 5)
    assert error.message == "there is no /work/none in the sandbox"
    assert (await commands.delete(api, [name])).document["ok"]


@pytest.mark.parametrize("what", ["folder", "key", "home", "link", "link to home", "parent"])
async def test_an_upload_never_takes_the_key_along(api, chutes_env, tmp_path, what) -> None:
    folder = credentials.folder()
    home = folder.parents[1]
    folder.mkdir(parents=True)
    (folder / "key.json").write_text("{}")
    (tmp_path / "link").symlink_to(folder.parent)
    (tmp_path / "home").symlink_to(home)
    path = {
        "folder": folder.parent,
        "key": folder / "key.json",
        "home": home,
        "link": tmp_path / "link/sandboxes/key.json",
        "link to home": tmp_path / "home",
        "parent": home.parent,
    }[what]
    for work in (
        commands.upload(api, "sbx-0001-000000", path, "/x"),
        commands.run(api, IMAGE, ["true"], upload=[(path, "/x")]),
    ):
        error = await _refused(work)
        assert (error.code, error.exit_code) == ("path_refused", 2)
        assert error.message == (
            f"{path} holds this computer's key for sandboxes. Name the files you need"
        )
    assert chutes_env.requests == []


@pytest.mark.parametrize("path", ["/proc/self/environ", "/proc", "/sys/kernel", "/dev", "link"])
async def test_an_upload_takes_nothing_of_the_running_programs(
    api, chutes_env, tmp_path, path
) -> None:
    """A program's environment can hold the key."""
    (tmp_path / "link").symlink_to("/proc/self/environ")
    local = tmp_path / "link" if path == "link" else Path(path)
    for work in (
        commands.upload(api, "sbx-0001-000000", local, "/x"),
        commands.run(api, IMAGE, ["true"], upload=[(local, "/x")]),
    ):
        error = await _refused(work)
        assert (error.code, error.exit_code) == ("path_refused", 2)
        assert error.message == f"nothing in /proc, /sys, /dev is copied: {local}"
    assert chutes_env.requests == []


async def test_a_folder_beside_the_key_can_be_uploaded(api, tree) -> None:
    beside = credentials.folder().parents[1] / "project"
    beside.parent.mkdir(parents=True, exist_ok=True)
    tree.rename(beside)
    answer = await commands.run(api, IMAGE, ["cat", "/p/b.txt"], upload=[(beside, "/p")])
    assert answer.stdout == b"b"


async def test_run_copies_in_before_the_command_and_out_after_it(api, tree, tmp_path) -> None:
    line = "cat /work/src/b.txt > /work/out.txt; mkdir /work/many; echo 1 > /work/many/1"
    answer = await commands.run(
        api,
        IMAGE,
        ["sh", "-c", line],
        upload=[(tree, "/work/src")],
        download=[("/work/out.txt", tmp_path / "got.txt"), ("/work/many", tmp_path)],
    )
    assert (tmp_path / "got.txt").read_text() == "b"
    assert (tmp_path / "many/1").read_text() == "1\n"
    assert answer.document["downloaded"] == [str(tmp_path / "got.txt"), str(tmp_path / "many")]
    assert answer.document["missing"] == []


async def test_a_download_that_is_not_there(api, chutes_env, tmp_path) -> None:
    download = [("/none", tmp_path / "none"), ("/etc/hosts", tmp_path / "hosts")]
    answer = await commands.run(api, IMAGE, ["sh", "-c", "exit 1"], download=download)
    assert answer.document["exit_code"] == 1 and answer.document["missing"] == ["/none"]
    assert answer.document["downloaded"] == [str(tmp_path / "hosts")]
    (tmp_path / "hosts").unlink()
    error = await _refused(commands.run(api, IMAGE, ["true"], download=download))
    assert (error.code, error.exit_code) == ("file_not_found", 5)
    assert error.message == "there is no /none in the sandbox" and (tmp_path / "hosts").exists()
    assert {sandbox.state for sandbox in chutes_env.sandboxes.values()} == {"closed"}


async def test_a_download_that_fails_leaves_the_commands_result(api, chutes_env, tmp_path) -> None:
    (tmp_path / "file").write_text("mine")
    first = ("/r/f", tmp_path / "first")
    line = "echo result; mkdir /r; echo x > /r/f"
    for last, code in (
        (("/none", tmp_path / "x"), "file_not_found"),
        (("/r", tmp_path / "file"), "invalid_request"),  # a directory in a file's place
    ):
        work = commands.run(api, IMAGE, ["sh", "-c", line], download=[first, last])
        error = await _refused(work)
        assert error.code == code and error.unchecked is None
        assert error.checked.stdout == b"result\n"
        details = error.document("run")["error"]["details"]
        assert details["sandbox_id"] == details["result"]["id"]
        assert (details["result"]["stdout"], details["result"]["exit_code"]) == ("result\n", 0)
        assert details["result"]["verified"]
        assert details["result"]["downloaded"] == [str(tmp_path / "first")]


async def test_run_asks_for_an_existing_file_before_the_start(api, chutes_env, tmp_path) -> None:
    (tmp_path / "hosts").write_text("mine")
    error = await _refused(
        commands.run(api, IMAGE, ["true"], download=[("/etc/hosts", tmp_path)], overwrite=False)
    )
    assert error.code == "destination_exists" and chutes_env.requests == []
    below = [("/etc/hosts", tmp_path / "hosts/sub/file")]
    error = await _refused(commands.run(api, IMAGE, ["true"], download=below))
    assert (error.exit_code, chutes_env.requests) == (2, [])
    assert error.message == f"{tmp_path / 'hosts'} on this computer is not a directory"


@pytest.mark.parametrize("remote", ["/r/file", "/r"])
async def test_what_appears_while_it_runs_is_not_replaced(
    api, chutes_env, tmp_path, remote
) -> None:
    from tests.fakes.executor import ExecOutcome

    target = tmp_path / "out"

    async def meanwhile(sandbox, argv, cwd, env, timeout):
        (sandbox.root / "r").mkdir()
        (sandbox.root / "r/file").write_text("theirs")
        if remote == "/r":
            target.mkdir()
        else:
            target.write_text("mine")
        return ExecOutcome(0, None, False, b"result\n", b"", 1)

    chutes_env.exec_hook = meanwhile
    work = commands.run(api, IMAGE, ["make"], download=[(remote, target)], overwrite=False)
    error = await _refused(work)
    assert (error.code, error.exit_code) == ("destination_exists", 6)
    assert error.message == f"{target} exists on this computer. Set overwrite to replace it"
    assert error.document("run")["error"]["details"]["result"]["stdout"] == "result\n"
    assert list(target.iterdir()) == [] if remote == "/r" else target.read_text() == "mine"


async def test_cp_out_does_not_replace_what_appears_meanwhile(
    api, chutes_env, tmp_path, monkeypatch
) -> None:
    name, target = await _new(api), tmp_path / "hosts"
    read = kept.KeptSandbox.download

    async def slow(self, remote):
        target.write_text("mine")
        return await read(self, remote)

    monkeypatch.setattr(kept.KeptSandbox, "download", slow)
    work = commands.download(api, name, "/etc/hosts", tmp_path, overwrite=False)
    assert (await _refused(work)).code == "destination_exists" and target.read_text() == "mine"
    answer = await commands.download(api, name, "/etc/hosts", tmp_path)
    assert answer.document["ok"] and target.read_text() != "mine"


async def test_two_downloads_to_one_place_are_refused(api, chutes_env, tmp_path) -> None:
    (tmp_path / "link").symlink_to(tmp_path)
    for first, second in (
        (tmp_path / "x", tmp_path / "x"),
        (tmp_path, tmp_path),
        (tmp_path / "hosts", tmp_path / "link"),
    ):
        download = [("/a/hosts", first), ("/b/hosts", second)]
        error = await _refused(commands.run(api, IMAGE, ["true"], download=download))
        assert error.exit_code == 2 and error.message.startswith("two downloads go to ")
    assert chutes_env.requests == []


@pytest.mark.parametrize("order", [1, -1])
async def test_a_download_inside_another_needs_overwrite(api, chutes_env, tmp_path, order) -> None:
    """The first one written can be in the second one's way, and by then the sandbox is gone."""
    (tmp_path / "link").symlink_to(tmp_path)
    inner, outer = tmp_path / "link/out/report.xml", tmp_path / "out"
    download = [("/r/report.xml", inner), ("/r/logs", outer)][::order]
    line = "mkdir -p /r/logs; echo report > /r/report.xml; echo log > /r/logs/log"

    def work(overwrite: bool):
        command = ["sh", "-c", line]
        return commands.run(api, IMAGE, command, download=download, overwrite=overwrite)

    error = await _refused(work(False))
    first, second = (place for _, place in download)
    assert (error.code, error.message) == (
        "invalid_request",
        f"one of the downloads to {first} and {second} lies inside the other. Give each a place "
        "of its own, or set overwrite",
    )
    assert chutes_env.requests == [] and not outer.exists()
    assert (await work(True)).document["downloaded"] == [str(first), str(second)]
    assert {path.name for path in outer.iterdir()} == {"report.xml", "log"}


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes everywhere")
async def test_run_asks_for_a_place_to_write_before_the_start(api, chutes_env, tmp_path) -> None:
    (tmp_path / "closed").mkdir(mode=0o500)
    (tmp_path / "read-only").touch(mode=0o400)
    for local in (tmp_path / "closed", tmp_path / "closed/a/b", tmp_path / "read-only"):
        download = [("/etc/hosts", local)]
        error = await _refused(commands.run(api, IMAGE, ["true"], download=download))
        assert error.exit_code == 2 and error.message.endswith("on this computer can't be written")
    assert chutes_env.requests == []


# ------------------------------------------------------------------------------ list and delete


async def test_the_delete_is_sent_whatever_cannot_be_read(site) -> None:
    async with connected() as client:
        client.backoff_base = 0.001
        name = await _new(client)
        with Record(name).path.open("a") as file:
            file.write('{"op":"exec","se')
        site.hourly = {"tdx": None}
        site.requests.clear()
        document = (await commands.delete(client, [name])).document
        assert (site.requests[0]["method"], site.requests[0]["route"]) == DELETE
        (item,) = document["items"]
        assert item["deleted"] and item["error"]["code"] == "record_unreadable"
        assert item["error"]["message"] == (
            f"{name} is deleted, but its check failed: this computer's record of {name} can't be "
            "read, so its commands can't be compared with the transcript. Do not use its results"
        )
        assert site.sandboxes[name].state == "closed"

        for route in (VIEW, ATTESTATION, ("GET", "/usage")):
            site.faults.sequence[route] = ["connect"] * 40
        other = "sbx-9999-000000"
        site.next_ids = [other]
        await client.create_sandbox({"image": IMAGE}, idempotency_key=new_key())
        (item,) = (await commands.delete(client, [other])).document["items"]
        assert item["deleted"] and item["error"]["exit_code"] == 10
        assert site.sandboxes[other].state == "closed"


async def test_several_are_deleted_at_once_each_with_its_own_outcome(api, chutes_env) -> None:
    good, bad = await _new(api), await _new(api)
    Record(bad).add({"op": "exec", "seq": 99})
    lines = Record(bad).path.read_text()
    chutes_env.requests.clear()
    said = []
    ids = [good, bad, "sbx-9999-000000", good]
    document = (await commands.delete(api, ids, say=said.append)).document
    sent = [r["method"] for r in chutes_env.requests]
    assert sent[:3] == ["DELETE"] * 3 and sent.count("DELETE") == 3
    items = document["items"]
    assert [item["id"] for item in items] == [good, bad, "sbx-9999-000000"]
    assert items[0] == {
        "kind": "sandbox",
        "id": good,
        "ok": True,
        "deleted": True,
        "verified": True,
        "operations_checked": 0,
        "hourly_usd": None,
        "cost_usd": None,
    }
    assert (items[1]["deleted"], items[1]["error"]["code"]) == (True, "transcript_incomplete")
    assert "does not hold every operation this client made" in items[1]["error"]["message"]
    assert (items[2]["deleted"], items[2]["error"]["exit_code"]) == (False, 5)
    assert not document["ok"] and said == [f"Deleted {good} and checked it"]
    assert _record(good) == [] and Record(bad).path.read_text() == lines


async def test_rm_holds_the_end_to_the_recorded_session(api) -> None:
    name = await _new(api)
    path = Record(name).path
    path.write_text(path.read_text().replace("0" * 64, "1" * 64))
    (item,) = (await commands.delete(api, [name])).document["items"]
    assert (item["error"]["code"], item["error"]["exit_code"]) == ("verdict_unbound", 10)


async def test_rm_without_a_record_says_what_it_checked(api) -> None:
    name, said = await _new(api), []
    Record(name).forget()
    (item,) = (await commands.delete(api, [name], say=said.append)).document["items"]
    assert item["verified"] and item["operations_checked"] == 0
    assert said == [
        f"Deleted {name} and checked its transcript and attestation. This computer has no record "
        "of commands in it"
    ]


@pytest.mark.parametrize("transcript", ["complete", "incomplete"])
async def test_rm_of_one_that_never_started_has_nothing_to_check(
    api, chutes_env, transcript
) -> None:
    chutes_env.faults.running_after_polls = 100
    chutes_env.faults.close_transcript = transcript
    view = await api.create_sandbox({"image": IMAGE}, idempotency_key=new_key())
    said = []
    document = (await commands.delete(api, [view["id"]], say=said.append)).document
    assert document["ok"] and document["items"][0]["verified"] is False
    assert said == [f"Deleted {view['id']}. No command ran in it"]


async def test_a_sandbox_that_runs_on_after_its_delete_is_not_called_deleted(
    api, chutes_env, monkeypatch
) -> None:
    """One wrong 404 says that there is no such sandbox. Its view then says that it runs."""
    monkeypatch.setattr("chutes_sandboxes.lifecycle.FINALIZE_POLL_SEC", 0.1)
    chutes_env.faults.sequence[DELETE] = ["404:sandbox_not_found"] * 9
    api.max_attempts = 1
    error = await _refused(commands.run(api, IMAGE, ["echo", "hi"]))
    name = _one(chutes_env).id
    text = f"{name} could not be deleted and may still run. Try again with: chutes-sandboxes rm "
    assert (error.code, error.message) == ("delete_failed", text + name)
    assert error.details == {"sandbox_id": name} and error.unchecked.stdout == b"hi\n"
    assert len(_record(name)) == 2
    chutes_env.faults.sequence.clear()
    with monkeypatch.context() as lost:
        lost.setattr(SandboxClient, "delete_sandbox", _accepted)
        (item,) = (await commands.delete(api, [name])).document["items"]
    assert (item["deleted"], item["error"]["code"]) == (False, "delete_failed")
    assert item["error"]["message"] == text + name and len(_record(name)) == 2
    (item,) = (await commands.delete(api, [name])).document["items"]
    assert item["ok"] and item["operations_checked"] == 1 and _record(name) == []


@pytest.mark.parametrize("wrong", [1, 2])
@pytest.mark.parametrize("when", ["the create's answer", "the start"])
async def test_a_wrong_404_is_no_delete_of_a_stopped_create(api, chutes_env, when, wrong) -> None:
    """The delete is tried once more, and the message says what came of it."""
    if when == "the start":
        chutes_env.faults.running_after_polls = 10**6
        chutes_env.faults.reply_delay[VIEW] = 0.02
    else:
        chutes_env.faults.sequence[CREATE] = ["hold"]
    chutes_env.faults.sequence[DELETE] = ["404:sandbox_not_found"] * wrong
    task = asyncio.create_task(commands.create(api, IMAGE))
    async with asyncio.timeout(20):
        while not (chutes_env.calls(*VIEW) if when == "the start" else chutes_env.sandboxes):
            await asyncio.sleep(0.01)
    task.cancel()
    error, name = await _refused(task), _one(chutes_env).id
    assert error.details == {"sandbox_id": name}
    if wrong == 1:
        assert (error.code, _one(chutes_env).state) == ("stopped", "closed")
    else:
        assert error.code == "delete_failed" and _one(chutes_env).state != "closed"
        assert error.message.endswith(f"Try again with: chutes-sandboxes rm {name}")


async def _accepted(self, sandbox_id: str) -> dict:
    return {"id": sandbox_id, "state": "running"}


async def test_a_delete_that_fails_and_one_that_is_refused(api, chutes_env) -> None:
    name = await _new(api)
    chutes_env.faults.sequence[DELETE] = ["503:edge_upstream_unavailable"]
    (item,) = (await commands.delete(api, [name])).document["items"]
    assert (item["deleted"], item["error"]["code"], item["error"]["exit_code"]) == (
        False,
        "delete_failed",
        12,
    )
    assert item["error"]["message"] == (
        f"{name} could not be deleted and may still run. Try again with: chutes-sandboxes rm {name}"
    )
    chutes_env.faults.bare_status_once[DELETE] = [404] * 9  # a proxy's page says nothing of it
    (item,) = (await commands.delete(api, [name])).document["items"]
    assert (item["deleted"], item["error"]["code"]) == (False, "delete_failed")
    chutes_env.faults.bare_status_once.clear()
    other = await _new(api)
    chutes_env.faults.sequence[DELETE] = ["403:run_owned_sandbox"]
    items = (await commands.delete(api, [name, other])).document["items"]
    refused = [item for item in items if "error" in item]
    assert [(item["deleted"], item["error"]["exit_code"]) for item in refused] == [(False, 4)]
    which = refused[0]["id"]
    assert refused[0]["error"]["message"].startswith(f"{which} was not deleted and may still run: ")
    name = which
    chutes_env.sandboxes = {name: chutes_env.sandboxes[name]}
    assert _record(name) != [] and _one(chutes_env).state == "running"


async def test_a_cancelled_rm_still_deletes(api, chutes_env) -> None:
    name = await _new(api)
    chutes_env.faults.reply_delay[DELETE] = 0.3
    task = asyncio.create_task(commands.delete(api, [name]))
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _one(chutes_env).state == "closed"


async def test_the_list_over_two_pages(site, monkeypatch) -> None:
    monkeypatch.setattr(client_mod, "LIST_PAGE", 2)
    async with connected() as client:
        here = [await _new(client) for _ in range(2)]
        view = await client.create_sandbox({"image": IMAGE}, idempotency_key=new_key())
        await commands.delete(client, [here[0]])
        Record(here[1]).path.write_text("damaged")
        document = (await commands.list_(client)).document
        made = {item["id"]: (item["state"], item["made_here"]) for item in document["items"]}
        # One whose VM is not gone yet still costs money. Its record is.
        assert made == {
            view["id"]: ("running", False),
            here[1]: ("running", False),
            here[0]: ("closing", None),
        }
        assert document["running"] == 3
        site.sandboxes[here[0]].removed_at = 0
        document = (await commands.list_(client)).document
        assert [item["id"] for item in document["items"]] == [view["id"], here[1]]
        assert (document["running"], document["hourly_usd"]) == (2, 0.445)
        assert document["hosted_run_sandboxes"] == 0
        sandbox = site.sandboxes[here[1]]
        assert document["items"][1] == {
            "kind": "sandbox",
            "id": here[1],
            "image": sandbox.image["reference"],  # the name is in the record
            "state": "running",
            "tee": "tdx",
            "attestation": "verified",
            "transcript": "open",
            "created_at": sandbox.created_at,
            "ends_at": sandbox.lifetime_deadline_at,
            "ended_at": None,
            "hourly_usd": 0.2225,
            "cost_usd": pytest.approx(0, abs=0.002),
            "made_here": False,
        }
        every = (await commands.list_(client, ended=True)).document
        assert [item["state"] for item in every["items"]] == ["running", "running", "closed"]
        assert every["items"][2]["made_here"] is None
        assert (every["running"], every["hourly_usd"]) == (2, 0.445)
        site.hourly = {"tdx": None}
        document = (await commands.list_(client)).document  # it never needs a price
        assert document["hourly_usd"] is None and document["items"][0]["cost_usd"] is None


async def test_the_list_does_not_call_a_starting_sandbox_another_computers(
    api, monkeypatch
) -> None:
    await api.create_sandbox({"image": IMAGE}, idempotency_key=new_key())
    views = await api.list_sandboxes()
    views[0]["state"] = "starting"

    async def listed(self):
        return views

    monkeypatch.setattr(SandboxClient, "list_sandboxes", listed)
    (item,) = (await commands.list_(api)).document["items"]
    assert (item["state"], item["made_here"]) == ("starting", None)


async def test_the_sandboxes_of_hosted_runs_are_counted(api, monkeypatch) -> None:
    names = [await _new(api) for _ in range(3)]
    views = await api.list_sandboxes()
    for view in views[:2]:
        view["owner"] = {"kind": "run", "run_id": "run-1", "trial_id": "t", "role": "agent"}
    views[0]["state"] = "closed"

    async def listed(self):
        return views

    monkeypatch.setattr(SandboxClient, "list_sandboxes", listed)
    document = (await commands.list_(api, ended=True)).document
    assert [item["id"] for item in document["items"]] == [names[0]]
    assert document["items"][0]["made_here"] and document["items"][0]["image"] == IMAGE
    assert (document["running"], document["hosted_run_sandboxes"]) == (1, 1)


# ------------------------------------------------------------------------------------ evidence


class _Exports(httpx.AsyncBaseTransport):
    """The fake API with the route of a sandbox's export, which it lacks: ``answers`` in turn."""

    def __init__(self, inner: httpx.AsyncBaseTransport, answers: list[httpx.Response]) -> None:
        self.inner, self.answers = inner, answers

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/evidence"):
            return self.answers.pop(0)
        return await self.inner.handle_async_request(request)


def _not_final(status: int = 409, code: str = "evidence_not_final") -> httpx.Response:
    return httpx.Response(status, json={"error_code": code, "message": "later", "retryable": False})


async def test_the_evidence_is_asked_for_until_it_is_ready(
    api, chutes_env, monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr(commands, "EVIDENCE_POLL_SECONDS", 0.01)
    name, said = await _new(api), []
    target = tmp_path / "evidence.tar"
    answers = [_not_final()]
    monkeypatch.setattr(
        api,
        "_http",
        httpx.AsyncClient(
            base_url=api.base_url, transport=_Exports(chutes_env.transport(), answers)
        ),
    )
    error = await _refused(commands.evidence(api, name, target, say=said.append))
    assert (error.code, error.exit_code) == ("evidence_not_final", 6)
    assert error.message == (
        f"the sandbox still runs. Delete it first with: chutes-sandboxes rm {name}"
    )
    answers.append(_not_final(404, "sandbox_not_found"))
    error = await _refused(commands.evidence(api, name, target))
    assert (error.exit_code, error.details) == (5, {"sandbox_id": name})
    await commands.delete(api, [name])
    answers += [_not_final(), _not_final(), httpx.Response(200, content=b"export")]
    document = (await commands.evidence(api, name, target, say=said.append)).document
    assert (document["bytes"], document["path"]) == (6, str(target))
    assert target.read_bytes() == b"export" and len(document["sha256"]) == 64
    assert said == ["Waiting for the evidence. It is ready about half a minute after the delete"]
    monkeypatch.setattr(commands, "EVIDENCE_SECONDS", 0.0)
    answers += [_not_final()] * 3
    error = await _refused(commands.evidence(api, name, target))
    assert (error.exit_code, error.retryable) == (6, True)
