"""``chutes_sandboxes.Sandbox`` against the fake API: its commands and files, its checks (the ones
``ChutesRuntime`` makes), its delete on every way out, and its refusals before any request."""

from __future__ import annotations

import _thread
import asyncio
import contextlib
import functools
import json
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
import warnings
from collections.abc import Iterator
from pathlib import Path

import pytest

import chutes_sandboxes
from chutes_sandboxes import Sandbox, lifecycle
from chutes_sandboxes import sandbox as sandbox_module
from chutes_sandboxes.credentials import HOLDER
from chutes_sandboxes.errors import (
    ChutesPlatformFault,
    ChutesRequestError,
    ChutesSandboxError,
    ChutesScoredFailure,
)
from tests.fakes.fake_api import INLINE_LIMIT, PASSWORD

REPO_ROOT = Path(__file__).resolve().parents[2]
IMAGE = "python:3.12-slim"
CREATE = ("POST", "/v1/sandboxes")
DELETE = ("DELETE", "/v1/sandboxes/{id}")


def _one(stack):
    (sandbox,) = stack.sandboxes.values()
    return sandbox


def _exec_bodies(stack) -> list[dict]:
    return [json.loads(r["body"]) for r in stack.calls("POST", "/v1/sandboxes/{id}/exec")]


def _nothing_left() -> bool:
    return not sandbox_module._OPEN and not any(
        thread.name == "chutes-sandbox" for thread in threading.enumerate()
    )


# ------------------------------------------------------------------------------ the example


def test_the_first_example(chutes_env) -> None:
    with Sandbox(IMAGE) as sandbox:
        result = sandbox.run("python3 -c 'print(6 * 7)'")
    assert (result.exit_code, result.stdout, result.stderr) == (0, "42\n", "")
    (body,) = chutes_env.sandbox_bodies()
    assert body["egress"]["agent"] == {"allow": []} and body["egress"]["setup"] is None
    assert "run" not in body and "env" not in body and "tee" not in body
    assert _one(chutes_env).state == "closed" and len(chutes_env.calls(*DELETE)) == 1
    assert _nothing_left() and sandbox._lifecycle._client._http.is_closed


def test_the_package_exports_it_without_an_adapters_packages() -> None:
    """``from chutes_sandboxes import Sandbox`` with verifiers, pydantic and Harbor missing."""
    code = """
        import sys

        class Missing:
            def find_spec(self, name, path=None, target=None):
                if name.split(".")[0] in ("verifiers", "pydantic", "harbor", "chutes_attest"):
                    raise ModuleNotFoundError(name)

        sys.meta_path.insert(0, Missing())
        from chutes_sandboxes import Sandbox
        import chutes_sandboxes
        assert chutes_sandboxes.__all__ == ["Sandbox"] and "Sandbox" in dir(chutes_sandboxes)
        assert Sandbox.__module__ == "chutes_sandboxes.sandbox"
    """
    subprocess.run([sys.executable, "-c", textwrap.dedent(code)], check=True, cwd=REPO_ROOT)
    with pytest.raises(AttributeError, match="no attribute 'Sandbax'"):
        chutes_sandboxes.Sandbax  # noqa: B018


# -------------------------------------------------------------------------- commands and files


def test_a_string_runs_in_a_shell_and_a_list_as_it_is(chutes_env) -> None:
    with Sandbox(IMAGE) as sandbox:
        assert sandbox.run("echo one; echo two >&2 && exit 3").__dict__ == {
            "exit_code": 3,
            "stdout": "one\n",
            "stderr": "two\n",
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        assert sandbox.run(["echo", "$HOME; exit 3"]).stdout == "$HOME; exit 3\n"
        assert sandbox.run("kill -9 $$").exit_code == 128 + 9
        assert sandbox.run("").exit_code == 0
    assert [body["argv"][:2] for body in _exec_bodies(chutes_env)][:2] == [
        ["sh", "-c"],
        ["echo", "$HOME; exit 3"],
    ]


def test_a_command_past_its_timeout_exits_124_and_the_sandbox_goes_on(chutes_env) -> None:
    with Sandbox(IMAGE) as sandbox:
        started = time.monotonic()
        assert sandbox.run("sleep 30", timeout=0.5).exit_code == 124
        assert time.monotonic() - started < 15
        assert sandbox.run("echo on").stdout == "on\n"
    assert _exec_bodies(chutes_env)[0]["timeout_seconds"] == 1  # whole seconds, rounded up


def test_files_are_written_and_read_where_commands_run(chutes_env) -> None:
    with Sandbox(IMAGE) as sandbox:
        sandbox.write("/work/data/in.bin", b"\x00\xff")
        assert sandbox.read("/work/data/in.bin") == b"\x00\xff"
        sandbox.write("notes/a.txt", "gr\u00fc\u00df dich\n")
        assert sandbox.run("cat notes/a.txt").stdout == "gr\u00fc\u00df dich\n"
        assert sandbox.run('cat "$(pwd)/notes/a.txt"').exit_code == 0
        assert sandbox.read("notes/a.txt") == "gr\u00fc\u00df dich\n".encode()
        with pytest.raises(ChutesSandboxError) as info:
            sandbox.read("/work/none")
        assert info.value.error_code == "file_not_found"
        assert "there is no file '/work/none' in the sandbox" in str(info.value)
        assert sandbox.run("true").exit_code == 0  # a missing file leaves the sandbox usable
    argvs = [body["argv"] for body in _exec_bodies(chutes_env)]
    assert argvs.count(["pwd"]) == 1  # asked once, at the first relative path


@pytest.mark.parametrize(
    ("use", "says"),
    [
        (lambda s: s.run(()), "command is a string, or a list of strings"),
        (lambda s: s.run(["sleep", 1]), "command is a string, or a list of strings"),
        (lambda s: s.run(b"true"), "command is a string, or a list of strings"),
        (lambda s: s.run(None), "command is a string, or a list of strings"),
        (lambda s: s.run("echo \udcff"), "command holds a character that UTF-8 cannot encode"),
        (lambda s: s.run("true", timeout=0), "timeout is a number of seconds above 0"),
        (lambda s: s.run("true", timeout=float("nan")), "timeout is a number of seconds above 0"),
        (lambda s: s.run("true", timeout="5"), "timeout is a number of seconds above 0"),
        (lambda s: s.write("/work/a", 5), "data is a string or bytes"),
        (lambda s: s.write("/work/a", None), "data is a string or bytes"),
        (lambda s: s.write("/work/a", [1, 2]), "data is a string or bytes"),
        (lambda s: s.write("/work/a", "\udcff"), "data holds a character that UTF-8 cannot encode"),
        (lambda s: s.write(Path("/work/a"), b""), "path is a string"),
        (lambda s: s.read(5), "path is a string"),
    ],
)
def test_a_wrong_argument_is_refused_and_the_sandbox_goes_on(chutes_env, use, says) -> None:
    with Sandbox(IMAGE) as sandbox:
        with pytest.raises(ChutesRequestError, match=says) as info:
            use(sandbox)
        assert info.value.error_code == "invalid_request"
        assert _exec_bodies(chutes_env) == []
        for data in (b"x", bytearray(b"x"), memoryview(b"x")):
            sandbox.write("/work/a", data)
            assert sandbox.read("/work/a") == b"x"


@pytest.mark.parametrize(("extra", "cut"), [(0, False), (1, True)])
def test_output_past_what_an_answer_holds_is_named_as_cut(chutes_env, extra, cut) -> None:
    size = INLINE_LIMIT
    command = f"head -c {size + extra} /dev/zero | tr '\\0' a; echo note >&2"
    with warnings.catch_warnings(record=True) as seen, Sandbox(IMAGE) as sandbox:
        warnings.simplefilter("always")
        result = sandbox.run(command)
    assert len(result.stdout) == size and result.stderr == "note\n"
    texts = [str(warning.message) for warning in seen]
    assert len(texts) == cut and all("stdout" in t and "read()" in t for t in texts)
    assert all(warning.filename == __file__ for warning in seen)
    assert result.stdout_truncated is cut and result.stderr_truncated is False


def test_the_sandbox_reaches_only_the_hosts_it_was_given(chutes_env, monkeypatch) -> None:
    with Sandbox(IMAGE, allow=["pypi.org", "*.example.org"]):
        pass
    (body,) = chutes_env.sandbox_bodies()
    hosts = [rule["host"] for rule in body["egress"]["agent"]["allow"]]
    assert hosts == ["pypi.org", "*.example.org", "example.org"]
    monkeypatch.setenv("CHUTES_SANDBOX_EGRESS", "pypi.org")  # the operator's own bound
    with pytest.raises(ChutesRequestError) as info:
        Sandbox(IMAGE, allow=["example.org"])
    assert info.value.error_code == "egress_not_narrowed" and len(chutes_env.sandboxes) == 1


# ---------------------------------------------------------------------------------- the checks


FINAL_FAILURES = [
    (
        {"close_transcript": "incomplete"},
        "transcript_incomplete",
        "transcript is not complete (its state: incomplete)",
    ),
    (
        {"close_transcript": "open"},
        "transcript_incomplete",
        "transcript is not complete (its state: open)",
    ),
    (
        {"attestation": "failed"},
        "verdict_unbound",
        "attestation is not verified (its state: failed)",
    ),
]


def _fail_the_final_check(stack, faults=FINAL_FAILURES[0][0]) -> None:
    """From here on the deleted sandboxes fail their final check."""
    for name, value in faults.items():
        setattr(stack.faults, name, value)
    if "attestation" in faults:
        for sandbox in stack.sandboxes.values():
            sandbox.attestation_state = faults["attestation"]


def _logged(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]


@pytest.fixture(autouse=True)
def _ctrl_c_interrupts() -> Iterator[None]:
    """SIGINT raises KeyboardInterrupt here and in the programs these tests start, also when the
    test run itself was started with SIGINT ignored, as a shell starts a background job."""
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, before)


@pytest.fixture(autouse=True)
def _short_final_poll(monkeypatch) -> None:
    monkeypatch.setattr(lifecycle, "FINALIZE_POLL_SEC", 0.2)


@pytest.mark.parametrize(("faults", "code", "says"), FINAL_FAILURES)
def test_the_end_of_the_block_checks_the_final_transcript(
    chutes_env, caplog, faults, code, says
) -> None:
    with pytest.raises(ChutesScoredFailure) as info:
        with Sandbox(IMAGE) as sandbox:
            assert sandbox.run("echo ran").stdout == "ran\n"
            _fail_the_final_check(chutes_env, faults)
    assert info.value.error_code == code
    assert says in info.value.message and "Do not use its results" in info.value.message
    assert _one(chutes_env).state == "closed" and _nothing_left()
    with pytest.raises(ChutesScoredFailure) as again:  # a failed check stays failed
        sandbox.close()
    assert again.value is info.value and len(chutes_env.calls(*DELETE)) == 1
    (line,) = _logged(caplog)
    assert code in line and sandbox.id in line


def test_nothing_runs_before_the_attestation_is_verified(chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(lifecycle, "ATTESTATION_POLL_SECONDS", 0.01)
    chutes_env.faults.attestation_pending_polls = 3
    with Sandbox(IMAGE) as sandbox:
        views = len(chutes_env.calls("GET", "/v1/sandboxes/{id}"))
        assert _one(chutes_env).attestation_state == "verified" and views >= 4
        assert sandbox.run("echo ran").stdout == "ran\n"


@pytest.mark.parametrize(
    ("faults", "code", "says"),
    [
        ({"attestation": "failed"}, "attestation_failed", "attestation failed"),
        (
            {"attestation_pending_polls": 10**6},
            "verdict_unbound",
            "not verified within 0.2 seconds",
        ),
    ],
)
def test_a_sandbox_without_a_verified_attestation_is_deleted_unused(
    chutes_env, monkeypatch, faults, code, says
) -> None:
    monkeypatch.setattr(lifecycle, "ATTESTATION_POLL_SECONDS", 0.01)
    monkeypatch.setattr(lifecycle, "ATTESTATION_WAIT_SECONDS", 0.2)
    for name, value in faults.items():
        setattr(chutes_env.faults, name, value)
    with pytest.raises(ChutesPlatformFault, match=says) as info:
        with Sandbox(IMAGE) as sandbox:
            sandbox.run("echo ran")
    assert info.value.error_code == code and info.value.retryable
    assert "Nothing has run in it" in info.value.message
    assert _exec_bodies(chutes_env) == [] and _one(chutes_env).state == "closed"
    assert _nothing_left()


@pytest.fixture
def no_backoff(monkeypatch) -> None:
    client = functools.partial(lifecycle.SandboxClient, backoff_base=0.0)
    monkeypatch.setattr(lifecycle, "SandboxClient", client)


def test_a_sandbox_whose_session_cannot_be_read_is_deleted_unused(chutes_env, no_backoff) -> None:
    route = ("GET", "/v1/sandboxes/{id}/attestation")
    chutes_env.faults.bare_status_once[route] = [500] * 9
    with pytest.raises(ChutesPlatformFault) as info:
        Sandbox(IMAGE)
    assert info.value.error_code == "verdict_unbound"
    assert _exec_bodies(chutes_env) == [] and _one(chutes_env).state == "closed"


@pytest.mark.parametrize("views", [0, 2])
@pytest.mark.parametrize("status", [404, 500, 502, 503])
def test_a_failed_read_while_the_start_waits_may_be_tried_again(
    chutes_env, monkeypatch, no_backoff, status, views
) -> None:
    """``views`` views answer first: 0 is the wait for the start, 2 the wait for the attestation."""
    monkeypatch.setattr(lifecycle, "ATTESTATION_POLL_SECONDS", 0.01)
    chutes_env.faults.attestation_pending_polls = 10**6
    get_sandbox = lifecycle.SandboxClient.func.get_sandbox
    seen = []

    async def scripted(self, *args, **kwargs):
        seen.append(args)
        if len(seen) == views + 1:
            chutes_env.faults.bare_status_once[VIEW] = [status] * 9
        return await get_sandbox(self, *args, **kwargs)

    monkeypatch.setattr(lifecycle.SandboxClient.func, "get_sandbox", scripted)
    with pytest.raises(
        ChutesPlatformFault, match=f"status {status}.*Nothing has run in it"
    ) as info:
        Sandbox(IMAGE)
    assert info.value.retryable and _exec_bodies(chutes_env) == []
    assert _one(chutes_env).state == "closed" and _nothing_left()


def test_a_sandbox_that_has_ended_says_what_to_do(chutes_env) -> None:
    with pytest.raises(ChutesSandboxError, match="has ended.*create another") as info:
        with Sandbox(IMAGE) as sandbox:
            _one(chutes_env).state = "failed"
            sandbox.run("true")
    assert info.value.error_code == "sandbox_not_running" and _nothing_left()


def test_a_session_of_another_tee_is_refused_before_the_first_command(
    chutes_env, monkeypatch
) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TEE", "tdx")
    chutes_env.faults.session_tee = "sev-snp"
    with pytest.raises(ChutesSandboxError) as info:
        Sandbox(IMAGE)
    assert info.value.error_code == "tee_mismatch"
    assert _exec_bodies(chutes_env) == [] and _one(chutes_env).state == "closed"
    assert _nothing_left()


def test_the_lifecycle_keeps_the_view_the_final_check_read(chutes_env) -> None:
    with Sandbox(IMAGE) as sandbox:
        assert sandbox._lifecycle.final_view == {}
    view = sandbox._lifecycle.final_view
    assert view["id"] == sandbox.id and view["transcript"]["state"] == "complete"


def test_a_recorded_operation_past_the_transcript_fails_the_check(chutes_env) -> None:
    sandbox = Sandbox(IMAGE)
    sandbox.run("true")
    sandbox._lifecycle._calls[-1]["seq"] = 10**6
    with pytest.raises(ChutesScoredFailure) as info:
        sandbox.close()
    assert info.value.error_code == "transcript_incomplete" and _nothing_left()


# ------------------------------------------------------------------------------ the way out


def test_the_sandbox_is_deleted_after_an_exception(chutes_env, caplog) -> None:
    with pytest.raises(ZeroDivisionError) as info:
        with Sandbox(IMAGE) as sandbox:
            sandbox.run("true")
            1 / 0  # noqa: B018
    assert not hasattr(info.value, "__notes__") and _logged(caplog) == []
    with pytest.raises(ZeroDivisionError) as info:
        with Sandbox(IMAGE) as sandbox:
            _fail_the_final_check(chutes_env)
            1 / 0  # noqa: B018
    (note,) = info.value.__notes__
    (line,) = _logged(caplog)
    assert "transcript_incomplete" in note and "transcript_incomplete" in line
    with pytest.raises(ChutesScoredFailure, match="transcript_incomplete"):
        sandbox.close()
    assert all(item.state == "closed" for item in chutes_env.sandboxes.values())
    assert len(chutes_env.sandboxes) == 2 and _nothing_left()


def test_a_failed_check_is_raised_from_an_exit_of_the_program(chutes_env, caplog) -> None:
    """``sys.exit(0)`` in the block: the program does not end with status 0."""
    with pytest.raises(ChutesScoredFailure) as info:
        with Sandbox(IMAGE):
            _fail_the_final_check(chutes_env)
            sys.exit(0)
    assert info.value.error_code == "transcript_incomplete"
    assert isinstance(info.value.__cause__, SystemExit) and len(_logged(caplog)) == 1
    chutes_env.faults.close_transcript = "complete"
    with pytest.raises(SystemExit):
        with Sandbox(IMAGE):
            sys.exit(0)
    assert len(_logged(caplog)) == 1 and _nothing_left()


def test_a_failed_check_is_raised_from_a_generator_closed_early(chutes_env, caplog) -> None:
    def lines():
        with Sandbox(IMAGE) as sandbox:
            yield sandbox.run("echo one").stdout
            yield sandbox.run("echo two").stdout

    generator = lines()
    assert next(generator) == "one\n"
    _fail_the_final_check(chutes_env)
    with pytest.raises(ChutesScoredFailure) as info:
        generator.close()
    assert isinstance(info.value.__cause__, GeneratorExit) and len(_logged(caplog)) == 1
    assert _one(chutes_env).state == "closed" and _nothing_left()


def _interrupt_when(condition) -> threading.Thread:
    """Ctrl-C in the main thread as soon as ``condition()`` holds."""

    def wait() -> None:
        deadline = time.monotonic() + 20
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.02)
        _thread.interrupt_main()

    thread = threading.Thread(target=wait)
    thread.start()
    return thread


KILL = ("DELETE", "/v1/sandboxes/{id}/processes/{id}")
VIEW = ("GET", "/v1/sandboxes/{id}")


def _refused_as_unchecked(sandbox: Sandbox) -> None:
    for _ in range(2):
        with pytest.raises(ChutesScoredFailure, match="was deleted.*were not checked") as info:
            sandbox.close()
        assert info.value.error_code == "verdict_unbound"


def test_ctrl_c_in_a_command_kills_it_and_deletes_the_sandbox(chutes_env) -> None:
    thread = _interrupt_when(lambda: bool(chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")))
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt) as info:
        with Sandbox(IMAGE) as sandbox:
            sandbox.run("sleep 60")
    thread.join()
    assert time.monotonic() - started < 30
    assert _one(chutes_env).state == "closed" and _nothing_left()
    routes = [(r["method"], r["route"]) for r in chutes_env.requests]
    assert len(chutes_env.calls(*KILL)) == 1 and routes.index(KILL) < routes.index(DELETE)
    # Nothing is asked after the delete: the final check is left out, and close() says so.
    assert routes[-1] == DELETE
    (note,) = info.value.__notes__
    assert "were not checked" in note
    _refused_as_unchecked(sandbox)


def test_ctrl_c_in_the_final_check_is_no_pass(chutes_env, monkeypatch) -> None:
    monkeypatch.setattr(lifecycle, "FINALIZE_POLL_SEC", 60)
    chutes_env.faults.close_transcript = "open"
    sandbox = Sandbox(IMAGE)
    views = len(chutes_env.calls(*VIEW))
    thread = _interrupt_when(lambda: len(chutes_env.calls(*VIEW)) > views)
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt) as info:
        sandbox.close()
    thread.join()
    assert time.monotonic() - started < 20 and "were not checked" in info.value.__notes__[0]
    assert _one(chutes_env).state == "closed" and _nothing_left()
    _refused_as_unchecked(sandbox)


def test_ctrl_c_in_the_delete_finishes_it(chutes_env) -> None:
    sandbox = Sandbox(IMAGE)
    chutes_env.faults.reply_delay[DELETE] = 1.0
    portal = sandbox._portal
    thread = _interrupt_when(lambda: portal.busy)
    with pytest.raises(KeyboardInterrupt):
        sandbox.close()
    thread.join()
    assert _one(chutes_env).state == "closed" and _nothing_left()
    _refused_as_unchecked(sandbox)


def test_a_signal_handler_that_exits_during_the_final_check_is_no_pass(
    chutes_env, monkeypatch
) -> None:
    monkeypatch.setattr(lifecycle, "FINALIZE_POLL_SEC", 60)
    chutes_env.faults.close_transcript = "open"
    before = signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    try:
        sandbox = Sandbox(IMAGE)
        views = len(chutes_env.calls(*VIEW))
        thread = _interrupt_when(lambda: len(chutes_env.calls(*VIEW)) > views)
        with pytest.raises(ChutesScoredFailure, match="were not checked") as info:
            sandbox.close()
        thread.join()
    finally:
        signal.signal(signal.SIGINT, before)
    assert isinstance(info.value.__cause__, SystemExit) and _nothing_left()


def test_a_failed_delete_is_tried_again(chutes_env, caplog) -> None:
    sandbox = Sandbox(IMAGE)
    chutes_env.faults.status_once[DELETE] = [(403, "forbidden", False, {})]
    with pytest.raises(ChutesScoredFailure, match="could not be deleted. close\\(\\) tries again"):
        sandbox.close()
    assert _one(chutes_env).state == "running" and not _nothing_left()
    assert len(_logged(caplog)) == 1
    sandbox.close()  # deleted and checked now
    sandbox.close()
    assert _one(chutes_env).state == "closed" and _nothing_left()
    assert len(chutes_env.calls(*DELETE)) == 2


def test_a_close_without_an_answer_in_time_is_no_pass_and_is_tried_again(
    chutes_env, monkeypatch
) -> None:
    sandbox = Sandbox(IMAGE)
    chutes_env.faults.reply_delay[DELETE] = 2.0
    monkeypatch.setattr(sandbox_module, "_CLOSE_SECONDS", 0.2)
    started = time.monotonic()
    with pytest.raises(ChutesScoredFailure, match="is not deleted yet.*were not checked"):
        sandbox.close()
    assert time.monotonic() - started < 1.9 and not _nothing_left()
    monkeypatch.setattr(sandbox_module, "_CLOSE_SECONDS", 20.0)
    _refused_as_unchecked(sandbox)
    assert _one(chutes_env).state == "closed" and _nothing_left()


def test_nothing_waits_for_a_loop_that_has_stopped(chutes_env) -> None:
    sandbox = Sandbox(IMAGE)
    sandbox._portal.close()
    started = time.monotonic()
    try:
        with pytest.raises(ChutesRequestError, match="was closed while this call"):
            sandbox.run("true")
        with pytest.raises(ChutesScoredFailure, match="is not deleted yet"):
            sandbox.close()
    finally:
        sandbox_module._OPEN.discard(sandbox)
    assert time.monotonic() - started < 5


def test_close_ends_what_another_thread_runs(chutes_env) -> None:
    sandbox = Sandbox(IMAGE)
    outcome: list[object] = []

    def run() -> None:
        try:
            outcome.append(sandbox.run("sleep 60"))
        except ChutesSandboxError as exc:
            outcome.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    while not _exec_bodies(chutes_env):
        time.sleep(0.02)
    started = time.monotonic()
    sandbox.close()
    thread.join(timeout=10)
    assert time.monotonic() - started < 20
    (error,) = outcome
    assert isinstance(error, ChutesRequestError) and "was closed while this call" in error.message
    assert len(chutes_env.calls(*KILL)) == 1
    assert _one(chutes_env).state == "closed" and _nothing_left()


def test_ctrl_c_during_the_create_deletes_what_it_made(chutes_env) -> None:
    chutes_env.faults.create_delay_once = 1.0
    thread = _interrupt_when(lambda: bool(chutes_env.calls(*CREATE)))
    with pytest.raises(KeyboardInterrupt):
        Sandbox(IMAGE)
    thread.join()
    assert _one(chutes_env).state == "closed" and _nothing_left()


def test_a_failed_start_leaves_no_sandbox(chutes_env) -> None:
    chutes_env.faults.start_failure = "attestation_failed"
    with pytest.raises(ChutesPlatformFault) as info:
        Sandbox(IMAGE)
    assert info.value.error_code == "attestation_failed" and not hasattr(info.value, "__notes__")
    assert _one(chutes_env).state == "closed" and _nothing_left()


def test_it_works_where_an_event_loop_already_runs(chutes_env) -> None:
    async def cell() -> str:
        with Sandbox(IMAGE) as sandbox:
            return sandbox.run("echo from a notebook").stdout

    assert asyncio.run(cell()) == "from a notebook\n"
    assert _one(chutes_env).state == "closed" and _nothing_left()


def test_a_closed_sandbox_is_not_used_again(chutes_env) -> None:
    sandbox = Sandbox(IMAGE)
    assert repr(sandbox) == f"<Sandbox {IMAGE} {_one(chutes_env).id} open>"
    assert sandbox.id == _one(chutes_env).id
    with pytest.raises(AttributeError):
        sandbox.id = "other"  # type: ignore[misc]
    sandbox.close()
    sandbox.close()
    assert repr(sandbox) == f"<Sandbox {IMAGE} {_one(chutes_env).id} closed>"
    for use in (
        lambda: sandbox.run("true"),
        lambda: sandbox.read("/a"),
        lambda: sandbox.write("/a", b""),
        sandbox.__enter__,
    ):
        with pytest.raises(ChutesRequestError, match="closed.*create another") as info:
            use()
        assert info.value.sandbox_id == _one(chutes_env).id
    assert len(chutes_env.calls(*DELETE)) == 1


# ------------------------------------------------------------- the end of the program, and forks


@pytest.fixture
def program(fake_stack, tmp_path, catalog_publisher_pem):
    """Run a program of its own against the fake API: ``run(code, during)`` gives it back once it
    has ended. ``during`` is called while it runs, once it has printed ``ready``."""
    from tests.fakes.serve import LoopbackFake

    with LoopbackFake(fake_stack) as served:
        environ = {
            **os.environ,
            "CHUTES_SANDBOX_URL": served.url.replace("127.0.0.1", "localhost"),
            "CHUTES_SANDBOX_TOKEN": PASSWORD,
            "XDG_CACHE_HOME": str(tmp_path / "cache"),
        }

        def run(code: str, during=None) -> subprocess.CompletedProcess[str]:
            lines = f"from chutes_sandboxes import Sandbox\nIMAGE = {IMAGE!r}\n"
            process = subprocess.Popen(
                [sys.executable, "-c", lines + textwrap.dedent(code)],
                env=environ,
                cwd=REPO_ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                seen = ""
                if during is not None:
                    while (line := process.stdout.readline()) not in ("ready\n", ""):
                        seen += line
                    during(process)
                out, err = process.communicate(timeout=60)
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)  # a forked child that hangs, too
            return subprocess.CompletedProcess(process.args, process.returncode, seen + out, err)

        yield run


def _until(condition) -> None:
    deadline = time.monotonic() + 30
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.02)


def _states(stack) -> list[str]:
    return [sandbox.state for sandbox in stack.sandboxes.values()]


def test_a_sandbox_left_open_is_deleted_when_the_program_ends(fake_stack, program) -> None:
    """The interpreter's own exit: its thread pools take no work then, name lookups included."""
    done = program("""
        sandbox = Sandbox(IMAGE)
        print(sandbox.run("echo hello").stdout, end="")
    """)
    assert done.returncode == 0 and done.stdout == "hello\n", done.stderr
    assert "still open when the program ended" in done.stderr
    assert _states(fake_stack) == ["closed"] and len(fake_stack.calls(*DELETE)) == 1


def test_ctrl_c_at_the_end_of_the_program_deletes_every_sandbox(fake_stack, program) -> None:
    fake_stack.faults.close_transcript = "open"  # each final check would poll for two minutes

    def interrupt(process) -> None:
        _until(lambda: "closed" in _states(fake_stack))
        for _ in range(3):
            process.send_signal(signal.SIGINT)
            time.sleep(0.2)

    started = time.monotonic()
    done = program(
        """
        left = [Sandbox(IMAGE) for _ in range(3)]
        print("ready", flush=True)
        """,
        interrupt,
    )
    assert time.monotonic() - started < 40
    assert _states(fake_stack) == ["closed"] * 3, done.stderr
    assert "Traceback" not in done.stderr
    assert done.stderr.count("were not checked") == 3


def test_ctrl_c_in_a_delete_at_the_end_of_the_program_finishes_it(fake_stack, program) -> None:
    def interrupt(process) -> None:
        for _ in range(3):
            time.sleep(0.3)
            process.send_signal(signal.SIGINT)

    done = program(
        """
        import asyncio
        from chutes_sandboxes.client import SandboxClient
        delete = SandboxClient.delete_sandbox
        async def slow(self, sandbox_id):
            print("ready", flush=True)
            await asyncio.sleep(2)
            return await delete(self, sandbox_id)
        SandboxClient.delete_sandbox = slow
        sandbox = Sandbox(IMAGE)
        """,
        interrupt,
    )
    assert _states(fake_stack) == ["closed"] and "Traceback" not in done.stderr
    assert done.stderr.count("was deleted, and its final transcript") == 1, done.stderr


def test_one_failed_delete_at_the_end_of_the_program_stops_no_other(fake_stack, program) -> None:
    fake_stack.faults.status_once[DELETE] = [(403, "forbidden", False, {})]
    done = program("left = [Sandbox(IMAGE) for _ in range(3)]")
    assert sorted(_states(fake_stack)) == ["closed", "closed", "running"], done.stderr
    assert done.stderr.count("could not be deleted: it ends by itself") == 1


LINES = """
    def lines():
        with Sandbox(IMAGE) as sandbox:
            yield sandbox.run("echo one").stdout
            yield sandbox.run("echo two").stdout
"""
NO_HOOK = (
    "import atexit\n" + "atexit.unregister(sys.modules['chutes_sandboxes.sandbox']._close_open)\n"
)


@pytest.mark.parametrize("transcript", ["complete", "incomplete"])
@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("generator = lines()\nnext(generator)", 0),
        ("generator = lines()\nfor line in generator:\n    raise ValueError(line)", 1),
        ("generator = lines()\nfor line in generator:\n    sys.exit(3)", 3),
        (
            "class Holder:\n"
            "    def __init__(self): self.sandbox = Sandbox(IMAGE)\n"
            "    def __del__(self): self.sandbox.close()\n"
            "holder = Holder()",
            0,
        ),
    ],
    ids=["generator", "uncaught exception", "sys.exit", "__del__"],
)
def test_a_sandbox_closed_after_the_programs_end_does_not_hang(
    fake_stack, program, code, status, transcript
) -> None:
    """The interpreter closes these once the loop's thread runs no more: the outcome recorded at
    the program's end answers."""
    fake_stack.faults.close_transcript = transcript
    started = time.monotonic()
    done = program("import sys\n" + textwrap.dedent(LINES) + code)
    assert time.monotonic() - started < 30 and done.returncode == status, done.stderr
    assert _states(fake_stack) == ["closed"] and len(fake_stack.calls(*DELETE)) == 1
    assert ("transcript_incomplete" in done.stderr) is (transcript == "incomplete")
    assert "were not checked" not in done.stderr


def test_a_sandbox_the_programs_end_did_not_handle_does_not_hang_either(program) -> None:
    started = time.monotonic()
    done = program(f"import sys\n{NO_HOOK}" + textwrap.dedent(LINES) + "g = lines()\nnext(g)")
    assert time.monotonic() - started < 30 and "is not deleted yet" in done.stderr


def test_close_after_the_programs_end_answers_from_the_record(fake_stack, program) -> None:
    """In an exit handler that runs after the sandboxes were closed."""
    fake_stack.faults.close_transcript = "incomplete"
    done = program("""
        import atexit, sys
        module = sys.modules["chutes_sandboxes.sandbox"]
        end = module._close_open
        atexit.unregister(end)
        sandbox = Sandbox(IMAGE)
        def late():
            print(len(module._OPEN))
            for use in (sandbox.close, sandbox.close, lambda: sandbox.run("true")):
                try:
                    use()
                except Exception as exc:
                    print(exc)
        atexit.register(late)
        atexit.register(end)
    """)
    still_open, first, again, use = done.stdout.splitlines()
    assert (
        still_open == "0"
        and first == again
        and "transcript_incomplete" in first
        and "is closed" in use
    )
    assert done.stderr.count("transcript_incomplete") == 1  # logged once, when it was found


def test_a_failed_check_at_the_end_of_the_program_is_logged(fake_stack, program) -> None:
    fake_stack.faults.close_transcript = "incomplete"
    done = program("left = [Sandbox(IMAGE) for _ in range(2)]")
    assert _states(fake_stack) == ["closed"] * 2
    assert done.stderr.count("transcript_incomplete") == 2


def test_a_delete_that_failed_before_is_tried_again_at_the_end_of_the_program(
    fake_stack, program
) -> None:
    fake_stack.faults.status_once[DELETE] = [(403, "forbidden", False, {})]
    done = program("""
        try:
            Sandbox(IMAGE).close()
        except Exception as exc:
            print(exc)
    """)
    assert "delete_failed" in done.stdout and "is not deleted yet: trying again" in done.stderr
    assert _states(fake_stack) == ["closed"] and len(fake_stack.calls(*DELETE)) == 2


def test_a_create_in_flight_at_the_end_of_the_program_is_settled(fake_stack, program) -> None:
    """Ctrl-C while the create runs sends it again to learn its sandbox's id. More of them, and
    the program waits for that no longer; its end does."""

    def interrupt(process) -> None:
        fake_stack.faults.create_delay_once = 2.0  # the second create's, too
        process.send_signal(signal.SIGINT)
        _until(lambda: len(fake_stack.calls(*CREATE)) == 2)
        for _ in range(3):
            process.send_signal(signal.SIGINT)
            time.sleep(0.2)
        assert _states(fake_stack) == []

    fake_stack.faults.create_delay_once = 8.0
    done = program(
        """
        import threading, time
        def tell():
            while not any(t.name == "chutes-sandbox" for t in threading.enumerate()):
                time.sleep(0.01)
            time.sleep(1)
            print("ready", flush=True)
        threading.Thread(target=tell).start()
        Sandbox(IMAGE)
        """,
        interrupt,
    )
    assert "KeyboardInterrupt" in done.stderr
    assert "is not deleted yet: trying again" in done.stderr
    assert _states(fake_stack) == ["closed"], done.stderr


def test_a_forked_child_neither_hangs_nor_deletes_its_parents_sandbox(fake_stack, program) -> None:
    done = program("""
        import os, sys, warnings
        warnings.simplefilter("ignore")
        with Sandbox(IMAGE) as sandbox:
            for way in range(3):
                pid = os.fork()
                if pid == 0:
                    uses = (lambda: sandbox.run("true"), lambda: sandbox.read("/a"), sandbox.close)
                    try:
                        uses[way]()
                    except Exception as exc:
                        print("child:", exc, flush=True)
                    sys.exit(0)
                assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
            print(sandbox.run("echo parent").stdout, end="")
    """)
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert lines[-1] == "parent" and len(lines) == 4
    assert all("belongs to process" in line for line in lines[:3])
    assert _states(fake_stack) == ["closed"] and len(fake_stack.calls(*DELETE)) == 1


def test_a_forked_child_that_leaves_the_block_is_told_too(fake_stack, program) -> None:
    done = program("""
        import os, warnings
        warnings.simplefilter("ignore")
        with Sandbox(IMAGE) as sandbox:
            pid = os.fork()
            if pid:
                print("child:", os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
                print(sandbox.run("echo parent").stdout, end="")
    """)
    assert done.stdout == "child: 1\nparent\n" and "belongs to process" in done.stderr
    assert done.returncode == 0 and _states(fake_stack) == ["closed"]


# -------------------------------------------------------------------- refusals and their texts


@pytest.mark.parametrize(
    ("environ", "arguments", "names"),
    [
        ({"CHUTES_SANDBOX_URL": None}, {}, "CHUTES_SANDBOX_URL"),
        ({"CHUTES_SANDBOX_URL": ""}, {}, "CHUTES_SANDBOX_URL"),
        ({}, {"url": ""}, "CHUTES_SANDBOX_URL"),
        ({}, {"url": "canary.test"}, "the address in url= is not an http"),
        ({}, {"url": "https://canary.test:port"}, "the address in url= is not an http"),
        ({}, {"url": "https://canary.test/api/v1/"}, "in url= ends in /v1: leave that off"),
        ({}, {"url": "https://canary.test/api?key=1"}, "in url= goes on after its path"),
        ({"CHUTES_SANDBOX_URL": "vsbx1.canary"}, {}, "in CHUTES_SANDBOX_URL holds a token"),
        ({"CHUTES_SANDBOX_URL": "https://vsbx1.canary/"}, {}, "CHUTES_SANDBOX_URL holds a token"),
        (
            {},
            {"url": "https://user:canary@sandbox.test"},
            "in url= holds a user name or a password",
        ),
        ({}, {"url": "user:canary@sandbox.test"}, "in url= holds a user name|is not an http"),
        ({}, {"url": 5}, "in url= is not an http"),
        ({"CHUTES_SANDBOX_TOKEN": None}, {}, "CHUTES_SANDBOX_TOKEN"),
        ({"CHUTES_SANDBOX_TOKEN": ""}, {}, "CHUTES_SANDBOX_TOKEN"),
        ({}, {"token": ""}, "token="),
        ({}, {"token": "canary with spaces"}, "not a token"),
        ({"CHUTES_SANDBOX_TOKEN": "canary\n"}, {}, "in CHUTES_SANDBOX_TOKEN is not a token"),
        ({}, {"token": 5}, "token= is not a token"),
        ({}, {"image": None}, "image is a name such as 'python:3.12-slim'"),
        ({"CHUTES_SANDBOX_TEE": "other"}, {}, "CHUTES_SANDBOX_TEE must be tdx"),
        ({"CHUTES_SANDBOX_CAPACITY_WAIT": "soon"}, {}, "CHUTES_SANDBOX_CAPACITY_WAIT must be"),
        ({}, {"allow": None}, "allow is a list of host names"),
        ({}, {"allow": [5]}, "allow is a list of host names"),
        ({}, {"allow": "pypi.org"}, r"allow=\['pypi.org'\]"),
        ({}, {"allow": ["https://pypi.org/simple"]}, "allow the whole host, 'pypi.org'"),
    ],
)
def test_a_missing_or_unusable_setting_is_refused_before_any_request(
    chutes_env, monkeypatch, environ, arguments, names
) -> None:
    monkeypatch.delenv("CHUTES_VMS_API_KEY", raising=False)
    for name, value in environ.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    with pytest.raises(ChutesRequestError, match=names) as info:
        Sandbox(**{"image": IMAGE, **arguments})
    assert not info.value.retryable and "canary" not in str(info.value)
    assert chutes_env.requests == [] and _nothing_left()


def test_the_missing_token_names_the_sites_token_page(chutes_env, monkeypatch) -> None:
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN")
    monkeypatch.delenv("CHUTES_VMS_API_KEY", raising=False)
    with pytest.raises(ChutesRequestError) as info:
        Sandbox(IMAGE, url="https://vms.chutes.ai/api/sandbox/")
    assert info.value.error_code == "unauthorized"
    assert info.value.message == (
        "no key for sandboxes on this computer. Run chutes-sandboxes login, or set "
        "CHUTES_SANDBOX_TOKEN to a token from https://vms.chutes.ai/sandboxes/token/, or pass "
        "token="
    )


def test_a_token_argument_is_used_for_this_sandbox_alone(chutes_env, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.not-a-valid-token")
    with Sandbox(IMAGE, token=PASSWORD) as sandbox:
        assert sandbox.run("true").exit_code == 0
        assert PASSWORD not in repr(sandbox) + repr(vars(sandbox))
    assert HOLDER.token() is None


def test_the_sandbox_is_deleted_with_the_token_it_was_created_with(chutes_env, monkeypatch) -> None:
    with Sandbox(IMAGE) as sandbox:
        monkeypatch.delenv("CHUTES_SANDBOX_TOKEN")
        monkeypatch.setenv("CHUTES_SANDBOX_URL", "https://other.test")
        assert sandbox.run("true").exit_code == 0
    assert _one(chutes_env).state == "closed" and _nothing_left()


@pytest.mark.parametrize("status", [403, 404, 409, 502])
def test_an_answer_that_is_not_the_apis_own_may_be_tried_again(
    chutes_env, no_backoff, status
) -> None:
    chutes_env.faults.bare_status_once[("GET", "/v1/sets")] = [status] * 9
    with pytest.raises(ChutesPlatformFault, match="check the sandbox API's address") as info:
        Sandbox(IMAGE)
    assert f"status {status}, and not from a sandbox API" in info.value.message
    assert "CHUTES_SANDBOX_URL" in info.value.message and info.value.retryable
    assert chutes_env.calls(*CREATE) == [] and _nothing_left()


def test_a_wrong_token_is_refused_and_not_retryable(chutes_env, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.canary")
    with pytest.raises(ChutesRequestError) as info:
        Sandbox(IMAGE)
    assert info.value.error_code == "unauthorized" and not info.value.retryable
    assert "CHUTES_SANDBOX_TOKEN" in info.value.message and "canary" not in str(info.value)
    assert chutes_env.calls(*CREATE) == [] and _nothing_left()


def test_an_unknown_image_names_the_upload_command_and_the_images_there_are(chutes_env) -> None:
    with pytest.raises(ChutesRequestError) as info:
        Sandbox("quay.io/example/tools:1.0")
    assert info.value.error_code == "image_not_allowed"
    command = "chutes-sandboxes images upload <archive>"
    assert command in info.value.message and IMAGE in info.value.message
    assert chutes_env.calls(*CREATE) == [] and _nothing_left()


def test_a_program_without_the_network_warns_once_with_what_to_write(chutes_env) -> None:
    lookup = "echo 'curl: (6) Could not resolve host: pypi.org' >&2; exit 6"
    with Sandbox(IMAGE) as sandbox:
        with pytest.warns(UserWarning, match=r"no network access.*allow=\['pypi.org'\]") as seen:
            result = sandbox.run(lookup)
        assert seen[0].filename == __file__
        assert result.exit_code == 6 and "Could not resolve" in result.stderr
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            sandbox.run(lookup)  # once per sandbox


def test_a_program_that_reached_its_hosts_warns_of_nothing(chutes_env) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with Sandbox(IMAGE) as sandbox:
            sandbox.run("echo 'Could not resolve host: x'")  # it exits 0
            sandbox.run("exit 6")
