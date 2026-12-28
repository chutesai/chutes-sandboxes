"""``chutes_sandboxes.Sandbox`` against the fake API: its commands and files, its checks (the ones
``ChutesRuntime`` makes), its delete on every way out, and its refusals before any request."""

from __future__ import annotations

import _thread
import asyncio
import json
import os
import subprocess
import sys
import textwrap
import threading
import time
import warnings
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
from tests.fakes.fake_api import PASSWORD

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
    assert _nothing_left()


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
        }
        assert sandbox.run(["echo", "$HOME; exit 3"]).stdout == "$HOME; exit 3\n"
        assert sandbox.run("kill -9 $$").exit_code == 128 + 9
        for command in ("", ()):
            if command == "":
                assert sandbox.run(command).exit_code == 0
            else:
                with pytest.raises(TypeError):
                    sandbox.run(command)
        with pytest.raises(TypeError):
            sandbox.run(["sleep", 1])  # type: ignore[list-item]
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
        for timeout in (0, -1):
            with pytest.raises(ValueError, match="above 0"):
                sandbox.run("true", timeout=timeout)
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


@pytest.mark.parametrize(
    ("close", "attestation", "code"),
    [
        ("incomplete", "verified", "transcript_incomplete"),
        ("open", "verified", "transcript_incomplete"),
        ("complete", "failed", "verdict_unbound"),
    ],
)
def test_the_end_of_the_block_checks_the_final_transcript(
    chutes_env, monkeypatch, close, attestation, code
) -> None:
    monkeypatch.setattr(lifecycle, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.close_transcript = close
    chutes_env.faults.attestation = attestation
    with pytest.raises(ChutesScoredFailure) as info:
        with Sandbox(IMAGE) as sandbox:
            assert sandbox.run("echo ran").stdout == "ran\n"
    assert info.value.error_code == code
    assert _one(chutes_env).state == "closed" and _nothing_left()
    sandbox.close()  # checked once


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


def test_a_recorded_operation_past_the_transcript_fails_the_check(chutes_env) -> None:
    sandbox = Sandbox(IMAGE)
    sandbox.run("true")
    sandbox._lifecycle._calls[-1]["seq"] = 10**6
    with pytest.raises(ChutesScoredFailure) as info:
        sandbox.close()
    assert info.value.error_code == "transcript_incomplete" and _nothing_left()


# ------------------------------------------------------------------------------ the way out


def test_the_sandbox_is_deleted_after_an_exception(chutes_env, monkeypatch) -> None:
    with pytest.raises(ZeroDivisionError) as info:
        with Sandbox(IMAGE) as sandbox:
            sandbox.run("true")
            1 / 0  # noqa: B018
    assert not hasattr(info.value, "__notes__")
    monkeypatch.setattr(lifecycle, "FINALIZE_POLL_SEC", 0.2)
    chutes_env.faults.close_transcript = "incomplete"
    with pytest.raises(ZeroDivisionError) as info:
        with Sandbox(IMAGE):
            1 / 0  # noqa: B018
    (note,) = info.value.__notes__
    assert "transcript_incomplete" in note
    assert all(item.state == "closed" for item in chutes_env.sandboxes.values())
    assert len(chutes_env.sandboxes) == 2 and _nothing_left()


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


def test_ctrl_c_in_a_command_kills_it_and_deletes_the_sandbox(chutes_env) -> None:
    thread = _interrupt_when(lambda: bool(chutes_env.calls("POST", "/v1/sandboxes/{id}/exec")))
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        with Sandbox(IMAGE) as sandbox:
            sandbox.run("sleep 60")
    thread.join()
    assert time.monotonic() - started < 30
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


def test_a_sandbox_left_open_is_deleted_when_the_program_ends(
    fake_stack, tmp_path, catalog_publisher_pem
) -> None:
    """The interpreter's own exit: its thread pools take no work then, name lookups included."""
    from tests.fakes.serve import LoopbackFake

    code = f"""
        from chutes_sandboxes import Sandbox
        sandbox = Sandbox({IMAGE!r})
        print(sandbox.run("echo hello").stdout, end="")
    """
    with LoopbackFake(fake_stack) as served:
        environ = {
            **os.environ,
            "CHUTES_SANDBOX_URL": served.url.replace("127.0.0.1", "localhost"),
            "CHUTES_SANDBOX_TOKEN": PASSWORD,
            "XDG_CACHE_HOME": str(tmp_path / "cache"),
        }
        done = subprocess.run(
            [sys.executable, "-c", textwrap.dedent(code)],
            env=environ,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert done.returncode == 0 and done.stdout == "hello\n", done.stderr
    assert "still open when the program ended" in done.stderr
    assert _one(fake_stack).state == "closed" and len(fake_stack.calls(*DELETE)) == 1


# -------------------------------------------------------------------- refusals and their texts


@pytest.mark.parametrize(
    ("environ", "arguments", "names"),
    [
        ({"CHUTES_SANDBOX_URL": None}, {}, "CHUTES_SANDBOX_URL"),
        ({"CHUTES_SANDBOX_URL": ""}, {}, "CHUTES_SANDBOX_URL"),
        ({}, {"url": ""}, "CHUTES_SANDBOX_URL"),
        ({}, {"url": "sandbox.test"}, "not an http"),
        ({}, {"url": "https://sandbox.test/api/v1/"}, "https://sandbox.test/api$"),
        ({"CHUTES_SANDBOX_TOKEN": None}, {}, "CHUTES_SANDBOX_TOKEN"),
        ({"CHUTES_SANDBOX_TOKEN": ""}, {}, "CHUTES_SANDBOX_TOKEN"),
        ({}, {"token": ""}, "token="),
        ({}, {"token": "canary with spaces"}, "not a token"),
        ({"CHUTES_SANDBOX_TOKEN": "canary\n"}, {}, "in CHUTES_SANDBOX_TOKEN is not a token"),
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
        Sandbox(IMAGE, **arguments)
    assert not info.value.retryable and "canary" not in str(info.value)
    assert chutes_env.requests == [] and _nothing_left()


def test_the_missing_token_names_the_sites_token_page(chutes_env, monkeypatch) -> None:
    monkeypatch.delenv("CHUTES_SANDBOX_TOKEN")
    monkeypatch.delenv("CHUTES_VMS_API_KEY", raising=False)
    with pytest.raises(ChutesRequestError) as info:
        Sandbox(IMAGE, url="https://vms.chutes.ai/api/sandbox/")
    assert info.value.error_code == "unauthorized"
    assert "create one at https://vms.chutes.ai/sandboxes/token/" in info.value.message


def test_a_token_argument_is_used_for_this_sandbox_alone(chutes_env, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.not-a-valid-token")
    with Sandbox(IMAGE, token=PASSWORD) as sandbox:
        assert sandbox.run("true").exit_code == 0
        assert PASSWORD not in repr(sandbox) + repr(vars(sandbox))
    assert HOLDER.token() is None


def test_a_wrong_token_is_refused_and_not_retryable(chutes_env, monkeypatch) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "vsbx1.canary")
    with pytest.raises(ChutesRequestError) as info:
        Sandbox(IMAGE)
    assert info.value.error_code == "unauthorized" and not info.value.retryable
    assert "CHUTES_SANDBOX_TOKEN" in info.value.message and "canary" not in str(info.value)
    assert chutes_env.calls(*CREATE) == [] and _nothing_left()


def test_an_unknown_image_names_the_import_command_and_the_images_there_are(chutes_env) -> None:
    with pytest.raises(ChutesRequestError) as info:
        Sandbox("python:3.13-slim")
    assert info.value.error_code == "image_not_allowed"
    command = "python -m chutes_sandboxes.images import docker.io/library/python:3.13-slim"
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
