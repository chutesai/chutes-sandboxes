"""The stack suites' harness without the stack: the configuration file (missing prerequisites fail,
never skip), password custody, the canary's finite forms (with hex), the repository check on
committed stack configurations, and every stack test failing without its configuration. Synthetic
passwords only."""

from __future__ import annotations

import base64
import html
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote, quote_plus

import pytest

from tests.conftest import REPO_ROOT, StackPrerequisiteMissing
from tests.stack import harness

sys.path.insert(0, str(REPO_ROOT / "tools"))

import check_repo  # noqa: E402

PASSWORD = 'Syn+the/tic "pass" wörd=1'  # synthetic: +, /, quote, space, non-ASCII


def _config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "stack.toml"
    path.write_text(text)
    return path


GOOD = """
site_url = "https://site.example"
worker_version = "w-1"
api_image = "api@sha256:00"
password_file = "{pw}"
wheel = "<path to the wheel>"
evidence_dir = "{root}"
max_members = 4
[tasks]
tb2 = ["regex-log"]
"""


def _good(tmp_path: Path) -> Path:
    (tmp_path / "pw").write_text(PASSWORD + "\n")
    return _config(tmp_path, GOOD.format(pw=tmp_path / "pw", root=tmp_path))


def test_a_filled_configuration_loads_with_its_route(tmp_path: Path) -> None:
    config = harness.load_stack_config(_good(tmp_path))
    assert (config.route, config.url, config.max_members) == ("worker", "https://site.example", 4)
    assert config.worker_version == "w-1" and config.task("tb2") == ["regex-log"]
    password = harness.read_password(config.path_value("password_file"))
    assert password.reveal() == PASSWORD
    assert PASSWORD not in repr(password) and PASSWORD not in f"{password}"
    origin = _config(tmp_path, GOOD.format(pw="x", root=tmp_path).replace("site_url", "api_url"))
    assert harness.load_stack_config(origin).route == "origin"
    assert harness.load_stack_config(origin).worker_version is None


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        (lambda t: t.replace('site_url = "https://site.example"\n', ""), "exactly one"),
        (lambda t: 'api_url = "https://api.example"\n' + t, "exactly one"),
        (lambda t: t.replace("https://site.example", "http://site.example"), "https"),
        (lambda t: t.replace("https://site.example", "https://site.example/v1"), "/v1"),
        (lambda t: t.replace("max_members = 4", "max_members = 5"), "max_members"),
        (lambda t: t.replace("max_members = 4\n", ""), "max_members"),
        (lambda t: t + "[[broken", "TOML"),
    ],
)
def test_a_bad_configuration_is_a_missing_prerequisite(tmp_path: Path, change, needle) -> None:
    text = _good(tmp_path).read_text()
    with pytest.raises(StackPrerequisiteMissing, match=re.escape(needle)):
        harness.load_stack_config(_config(tmp_path, change(text)))


def test_missing_placeholder_and_absent_values_fail(tmp_path: Path) -> None:
    config = harness.load_stack_config(_good(tmp_path))
    with pytest.raises(StackPrerequisiteMissing, match="not filled in"):
        config.path_value("wheel")  # still the placeholder
    with pytest.raises(StackPrerequisiteMissing, match="required"):
        config.task("swe")
    with pytest.raises(StackPrerequisiteMissing, match="does not exist"):
        harness.StackConfig(config.path, "worker", config.url, {"x": "/nonexistent/x"}).path_value(
            "x"
        )
    for missing in (None, "", tmp_path / "absent.toml"):
        with pytest.raises(StackPrerequisiteMissing):
            harness.load_stack_config(missing)
    with pytest.raises(StackPrerequisiteMissing, match="example"):
        harness.load_stack_config(harness.EXAMPLE)


def test_the_example_has_every_key_the_suites_read_and_only_placeholders(tmp_path) -> None:
    import tomllib

    data = tomllib.loads(harness.EXAMPLE.read_text())
    for key in ("site_url", "worker_version", "api_image", "password_file"):
        assert harness._placeholder(data[key]), key
    for key in ("wheel", "evidence_dir"):
        assert harness._placeholder(data[key]), key
    assert data["max_members"] == 4
    tasks = data["tasks"]
    for key in ("tb2_dataset", "swe_dataset", "egress_allowed"):
        assert harness._placeholder(tasks[key]), key
    assert "/home/" not in harness.EXAMPLE.read_text()
    used = set()
    for path in (REPO_ROOT / "tests/stack").glob("test_*.py"):
        text = path.read_text()
        used |= set(re.findall(r'(?:task|path_value|value)\("(\w+)"', text))
    assert used <= set(data) | set(tasks), used - (set(data) | set(tasks))


def test_the_catalog_trust_comes_from_the_configuration_and_is_checked_first(tmp_path) -> None:
    """Every direct ``catalog_set`` trial and listed-build lookup needs catalog trust for the
    client's origin. Route worker on the dev origin takes the built-in key; any other origin fails
    as a missing prerequisite (before any request) until the configuration names the stack's origin,
    and a built-in key never speaks for another origin."""
    from chutes_sandboxes.trust import catalog as trust_catalog

    def config(url_line: str, extra: str = "") -> harness.StackConfig:
        text = GOOD.format(pw=tmp_path / "pw", root=tmp_path)
        text = text.replace('site_url = "https://site.example"', url_line)
        return harness.load_stack_config(_config(tmp_path, extra + text))

    (tmp_path / "pw").write_text(PASSWORD + "\n")
    assert harness.catalog_env(config('site_url = "https://vms.chutes.ai"')) == {}
    origin = 'api_url = "https://10.0.0.5:8443"'
    with pytest.raises(StackPrerequisiteMissing, match="set catalog_audience"):
        harness.catalog_env(config(origin))
    vms = 'catalog_audience = "https://vms.chutes.ai"\n'
    env = harness.catalog_env(config(origin, vms))
    assert env == {trust_catalog.AUDIENCE_ENV: "https://vms.chutes.ai"}
    assert trust_catalog.catalog_trust("https://10.0.0.5:8443", env).key_source == "built-in vms"
    with pytest.raises(StackPrerequisiteMissing, match="not filled in"):
        harness.catalog_env(config(origin, 'catalog_audience = "<https://the stack origin>"\n'))
    with pytest.raises(StackPrerequisiteMissing, match="for https://vms.chutes.ai only"):
        harness.catalog_env(config(origin, 'catalog_environment = "vms"\n'))
    with pytest.raises(StackPrerequisiteMissing, match="does not exist"):
        harness.catalog_env(config(origin, f'catalog_key = "{tmp_path / "absent.pem"}"\n'))
    from tests.fakes.fake_api import write_catalog_publisher

    key = write_catalog_publisher(tmp_path / "publisher.pem")
    own = f'catalog_environment = "vms"\ncatalog_key = "{key}"\n'
    assert harness.catalog_env(config(origin, own)) == {
        trust_catalog.ENVIRONMENT_ENV: "vms",
        trust_catalog.KEY_ENV: str(key),
    }


def test_the_password_goes_to_a_child_only_as_the_token(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", "inherited-should-not-pass")
    monkeypatch.setenv("CHUTES_SANDBOX_EGRESS", "none")
    password = harness.StackPassword(PASSWORD)
    env = harness.child_env(password, "https://site.example", tmp_path / "created")
    assert env["CHUTES_SANDBOX_TOKEN"] == PASSWORD and env["CHUTES_SANDBOX_URL"] == (
        "https://site.example"
    )
    assert env[harness.CREATED_FILE_ENV] == str(tmp_path / "created")
    assert "CHUTES_SANDBOX_EGRESS" not in env
    assert [name for name, value in env.items() if PASSWORD in value] == ["CHUTES_SANDBOX_TOKEN"]
    token = harness.token_env(password)
    assert dict(token) == {"CHUTES_SANDBOX_TOKEN": PASSWORD}
    for mapping in (env, token):  # the mappings that carry it never print it
        assert PASSWORD not in repr(mapping) and PASSWORD not in f"{mapping}"


# A deliberately failing stack test, run in a copy of the stack harness. It fails in its
# body and again at the canary's end-of-test check, with the password passed through fixtures,
# a helper and a child environment. No request leaves the process: the end-of-test check finds
# one sandbox left open without asking the API.
FAILING_STACK_TEST = """
import pytest

import tests.stack.conftest as stack_conftest
from tests.stack.harness import child_env

pytestmark = pytest.mark.stack


@pytest.fixture(autouse=True)
def _no_requests(monkeypatch):
    async def finish_owned(client, canary):
        return ["sandbox-left-open"], []

    monkeypatch.setattr(stack_conftest, "finish_owned", finish_owned)


def _step(stack, password, env, canary):
    raise AssertionError("deliberate failure")


def test_a_deliberately_failing_stack_test(stack, stack_password, stack_env, canary):
    env = child_env(stack_password, stack.url, canary.created_file)
    _step(stack, stack_password, env, canary)
"""


def test_a_failing_stack_test_never_prints_the_password(tmp_path: Path) -> None:
    """pytest's default long traceback prints every frame's arguments, in its output and in the
    JUnit XML. A stack test that fails in its body and at the canary's teardown, run as the stack
    runs run the suites (default ``--tb``, ``-v -rA``, JUnit XML)
    with a synthetic password: no form ``password_forms`` defines appears in either."""
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "pyproject.toml", repo)
    for name in ("__init__.py", "conftest.py"):
        shutil.copy(REPO_ROOT / "tests" / name, repo / "tests")
    shutil.copytree(REPO_ROOT / "tests/stack", repo / "tests/stack")
    (repo / "tests/stack/test_failing.py").write_text(FAILING_STACK_TEST)
    (tmp_path / "pw").write_text(PASSWORD + "\n")
    config = _config(
        tmp_path,
        'site_url = "https://stack.invalid"\nworker_version = "w-1"\napi_image = "api@sha256:00"\n'
        f'password_file = "{tmp_path / "pw"}"\nevidence_dir = "{tmp_path}"\nmax_members = 1\n'
        'catalog_audience = "https://vms.chutes.ai"\n',
    )
    xml = tmp_path / "report.xml"
    env = {k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-m", "stack", f"--stack-config={config}", "-v", "-rA"]
        + ["-p", "no:cacheprovider", f"--basetemp={tmp_path / 'basetemp'}", f"--junitxml={xml}"]
        + ["tests/stack/test_failing.py"],
        cwd=repo,
        env=env,
        capture_output=True,
        timeout=300,
    )
    output = proc.stdout + proc.stderr
    report = xml.read_bytes()
    forms = harness.password_forms(harness.read_password(tmp_path / "pw"))
    canary = harness.Canary(forms)
    # It ran as intended: one failure and one teardown error, each frame's arguments printed.
    assert proc.returncode == 1 and b"1 failed, 1 error" in output, canary.safe(output)
    assert b"stack_password = " in output and b"left open" in output, canary.safe(output)
    assert b"<failure" in report and b"<error" in report, canary.safe(report)
    found = {
        "output": harness.scan_bytes(output, forms),
        "junit": harness.scan_bytes(report, forms),
        "junit, unescaped": harness.scan_bytes(html.unescape(report.decode()).encode(), forms),
    }
    assert found == {"output": [], "junit": [], "junit, unescaped": []}


@pytest.mark.anyio
async def test_the_end_of_test_checks_touch_only_the_sandboxes_the_test_created(
    chutes_env, tmp_path, monkeypatch
) -> None:
    """With the fake API, a test owns the sandboxes its creates returned or recovered, in this
    process and reported by its children (``REPORT_CREATED``). Another caller's console sandboxes
    under the same password, one created before the test and one while it runs, are neither deleted,
    nor checked, nor collected."""
    import httpx

    from chutes_sandboxes import client as client_mod
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD as FAKE_PASSWORD

    async def other_caller(key: str) -> str:
        """Concurrent unrelated console activity: another process's create."""
        async with httpx.AsyncClient(
            transport=chutes_env.transport(), base_url="https://sandbox.test"
        ) as raw:
            reply = await raw.post(
                "/v1/sandboxes",
                json={"image": "python:3.12-slim"},
                headers={"Authorization": f"Bearer {FAKE_PASSWORD}", "Idempotency-Key": key},
            )
        return str(reply.json()["id"])

    earlier = await other_caller("other-earlier")
    canary = harness.Canary(
        harness.password_forms(harness.StackPassword(FAKE_PASSWORD)),
        created_file=tmp_path / "created",
        created_from=len(client_mod.CREATED_SANDBOXES),
    )
    # A child's code starts with REPORT_CREATED: each id its creates return goes to the file.
    monkeypatch.setattr(client_mod, "record_created", client_mod.record_created)
    monkeypatch.setenv(harness.CREATED_FILE_ENV, str(canary.created_file))
    exec(harness.REPORT_CREATED, {})  # noqa: S102 - the children's own prefix
    monkeypatch.setattr(harness, "FINAL_WAIT_SECONDS", 0.0)
    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": FAKE_PASSWORD},
        transport=chutes_env.transport(),
    )
    try:
        mine = await client.create_sandbox({"image": "python:3.12-slim"}, idempotency_key="k")
        assert canary.created_file.read_text().split() == [mine["id"]]
        during = await other_caller("other-during")
        # A child process's own create, as its REPORT_CREATED prefix writes it.
        child = await other_caller("child")
        with canary.created_file.open("a") as out:
            out.write(child + "\n")
        assert canary.owned_ids() == [mine["id"], child]
        left_open, states = await harness.finish_owned(client, canary)
    finally:
        await client.aclose()
    assert left_open == [mine["id"], child]  # still open: deleted, and the test fails
    assert [state["sandbox_id"] for state in states] == [mine["id"], child]
    for owned in (mine["id"], child):
        assert chutes_env.sandboxes[owned].deleted
    for other in (earlier, during):
        assert not chutes_env.sandboxes[other].deleted
        assert chutes_env.sandboxes[other].state != "closed"
        assert not [r["url"] for r in chutes_env.requests if other in r["url"]]
        assert not [label for label, _ in canary.items if other in label]


def _embedded_b64(data: bytes, shift: int, urlsafe: bool) -> bytes:
    encoded = base64.b64encode(b"<" * shift + data + b">>")
    return encoded.replace(b"+", b"-").replace(b"/", b"_") if urlsafe else encoded


def test_the_canary_finds_each_finite_form_and_nothing_else(tmp_path: Path) -> None:
    forms = harness.password_forms(harness.StackPassword(PASSWORD))
    raw = PASSWORD.encode()
    samples = {
        "raw": b"before " + raw + b" after",
        "json": json.dumps({"k": PASSWORD}).encode(),
        "url": b"q=" + quote(PASSWORD, safe="").encode(),
        "base64": _embedded_b64(raw, 0, False),
        "hex": b"x" + raw.hex().encode() + b"y",
    }
    for name, data in samples.items():
        assert name in harness.scan_bytes(data, forms), name
    assert "url" in harness.scan_bytes(quote_plus(PASSWORD, safe="").encode(), forms)
    assert "hex" in harness.scan_bytes(raw.hex().upper().encode(), forms)
    for shift in range(3):
        for urlsafe in (False, True):
            assert "base64" in harness.scan_bytes(_embedded_b64(raw, shift, urlsafe), forms)
    assert harness.scan_bytes(b"nothing secret here " * 50, forms) == []

    canary = harness.Canary(forms)
    (tmp_path / "trial").mkdir()
    (tmp_path / "trial/clean.txt").write_text("clean")
    (tmp_path / "trial/leak.log").write_bytes(b"token " + raw.hex().upper().encode())
    (tmp_path / "trial/link").symlink_to(tmp_path / "trial/leak.log")
    canary.add_path(tmp_path / "trial")
    canary.add("argv", ["harbor", "run", "--ek", "x=1"])
    canary.add("stdout", b"ok")
    assert canary.hits() == [f"{tmp_path / 'trial/leak.log'}: hex"]
    canary.add("stderr", json.dumps(PASSWORD))
    assert "stderr: json" in canary.hits() and len(canary.hits()) == 2
    assert all(PASSWORD not in hit for hit in canary.hits())
    # Neither the forms nor the collected items (here one carries a form) are printable.
    assert harness.scan_bytes(f"{forms!r} {forms} {canary!r}".encode(), forms) == []


def test_a_failure_message_never_carries_a_password_form() -> None:
    canary = harness.Canary(harness.password_forms(harness.StackPassword(PASSWORD)))
    leaked = b"Traceback ... Authorization: Bearer " + base64.b64encode(PASSWORD.encode())
    message = canary.safe(leaked)
    assert message == "<redacted: password form(s) base64 in this output>"
    assert canary.safe({"stdout": "fine"}) == '{"stdout": "fine"}'
    assert canary.safe(b"x" * 5000, limit=10) == "x" * 10


def test_an_evidence_line_with_a_password_form_is_never_written(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(harness, "repo_commit", lambda: "0" * 40)  # also in an export
    config = harness.load_stack_config(_good(tmp_path))
    forms = harness.password_forms(harness.StackPassword(PASSWORD))
    harness.require_evidence_fields(config)
    line = harness.evidence_line(config, "t::x", sandboxes=[], canary_hits=0)
    assert {"commit", "route", "worker_version", "api_image", "environment"} <= set(line)
    harness.record_evidence(config, line, forms)
    with pytest.raises(AssertionError, match="password form"):
        harness.record_evidence(config, dict(line, note=PASSWORD.encode().hex()), forms)
    written = (tmp_path / harness.EVIDENCE_FILE).read_text().splitlines()
    assert len(written) == 1 and json.loads(written[0])["test"] == "t::x"
    missing = harness.StackConfig(config.path, "worker", config.url, {"evidence_dir": "<x>"})
    with pytest.raises(StackPrerequisiteMissing):
        harness.require_evidence_fields(missing)


def test_end_states_other_than_closed_complete_verified_proven_fail() -> None:
    good = dict(harness.END_STATE, sandbox_id="a")
    assert harness.ended_badly([good]) == []
    for key, other in [
        ("state", "closing"),
        ("transcript", "incomplete"),
        ("attestation", "failed"),
        ("verdict", "fail"),
        ("retirement", "failed"),
    ]:
        assert harness.ended_badly([good, dict(good, **{key: other})]) == [
            dict(good, **{key: other})
        ]


class _EndReads:
    """A client for the end-of-test reads only: fixed sandbox views, nothing to collect."""

    def __init__(self, views: dict[str, dict]) -> None:
        self.views, self.gets = views, 0

    async def get_sandbox(self, sandbox_id: str) -> dict:
        self.gets += 1
        return self.views[sandbox_id]

    async def attestation(self, sandbox_id: str) -> dict:
        return {"verdict": {"result": "pass"}}

    async def egress(self, sandbox_id: str) -> dict:
        return {}

    async def transcript(self, sandbox_id: str, from_seq: int) -> dict:
        return {"records": [], "next_from_seq": None}


@pytest.mark.anyio
async def test_a_failed_sandbox_is_terminal_for_the_end_state_wait(monkeypatch) -> None:
    """A sandbox that failed to start never reaches ``closed``; ``final_state`` takes
    ``failed`` (with a terminal transcript and retirement) as its end state at once, instead of
    waiting ``FINAL_WAIT_SECONDS``. The end-state check still fails it."""

    async def no_wait(seconds: float) -> None:
        raise AssertionError("final_state waited on a sandbox whose end state is reached")

    monkeypatch.setattr(harness, "asyncio", SimpleNamespace(sleep=no_wait))
    view = {
        "state": "failed",
        "transcript": {"state": "complete"},
        "attestation": {"state": "verified"},
        "retirement": {"state": "proven"},
    }
    client = _EndReads({"s-1": view})
    canary = harness.Canary(harness.password_forms(harness.StackPassword(PASSWORD)))
    state = await harness.final_state(client, "s-1", canary)
    assert client.gets == 1
    assert state == dict(harness.END_STATE, sandbox_id="s-1", state="failed")
    assert harness.ended_badly([state]) == [state]


@pytest.mark.anyio
async def test_a_failed_sandbox_is_not_left_open(fake_stack, fake_client) -> None:
    """A sandbox that failed to start is not "left open" (no teardown error, no DELETE: the
    sandbox API fenced it and requested its retirement when it failed). One still running is
    listed and deleted."""
    fake_stack.faults.start_failure = "sandbox_not_running"
    failed = await fake_client.create_sandbox({"image": "python:3.12-slim"}, idempotency_key="a")
    assert (await fake_client.get_sandbox(failed["id"]))["state"] == "failed"
    fake_stack.faults.start_failure = None
    running = await fake_client.create_sandbox({"image": "python:3.12-slim"}, idempotency_key="b")
    assert (await fake_client.get_sandbox(running["id"]))["state"] == "running"
    left = await harness.close_left_open(fake_client, [failed["id"], running["id"]])
    assert left == [running["id"]]
    deleted = [r["path"] for r in fake_stack.calls("DELETE", "/v1/sandboxes/{id}")]
    assert deleted == [f"/v1/sandboxes/{running['id']}"]


def test_requests_are_counted_per_attempt_and_per_step() -> None:
    lines = [
        "GET /v1/sandboxes -> 200",  # before the first mark: not in any step
        "scripted agent step 0",
        "POST /v1/sandboxes/{id}/exec -> 202",
        "GET /v1/sandboxes/{id}/exec/{id} -> 200",
        "POST /v1/sandboxes/{id}/exec connect failure (attempt 1)",
        "terminal poll for x reached its deadline",  # not a request line
        "scripted agent step 1",
        "POST /v1/sandboxes/{id}/exec lost reply (attempt 1)",
        "scripted agent step done",
        "GET /v1/sandboxes/{id} -> 200",
    ]
    assert harness.count_attempts(lines) == 6
    assert harness.per_step_requests(lines, "scripted agent step ", 2) == [3, 1]
    assert harness.per_step_requests(lines, "scripted agent step ", 50) == [3, 1, 1]


def test_the_start_budget_is_at_least_1800_seconds(tmp_path: Path) -> None:
    from tests.fakes.harbor_tasks import make_task

    slow = make_task(tmp_path, "slow")  # build_timeout_sec = 600.0
    fast = make_task(tmp_path, "fast")
    toml = fast / "task.toml"
    toml.write_text(
        toml.read_text().replace("build_timeout_sec = 600.0", "build_timeout_sec = 300")
    )
    assert harness.build_timeout_multiplier([slow]) == 3.0
    assert harness.build_timeout_multiplier([slow, fast]) == 6.0
    long = make_task(tmp_path, "long")
    toml = long / "task.toml"
    toml.write_text(
        toml.read_text().replace("build_timeout_sec = 600.0", "build_timeout_sec = 3600")
    )
    assert harness.build_timeout_multiplier([long]) == 1.0
    with pytest.raises(StackPrerequisiteMissing):
        harness.build_timeout_multiplier([tmp_path / "absent"])


def test_each_suite_fails_in_the_wrong_environment() -> None:
    """The Harbor suites need Harbor 0.25.0 (envs/harbor) and the ChutesRuntime suite needs
    verifiers (envs/verifiers): the other environment fails them, never skips."""
    import importlib.util

    if importlib.util.find_spec("verifiers") is None:  # envs/harbor
        assert harness.require_harbor() == "0.25.0"
        with pytest.raises(StackPrerequisiteMissing, match="envs/verifiers"):
            harness.require_verifiers()
    else:  # envs/verifiers (Harbor 0.24.0 under verifiers 0.4.0)
        assert harness.require_verifiers() == "0.4.0"
        with pytest.raises(StackPrerequisiteMissing, match="envs/harbor"):
            harness.require_harbor()


def test_committed_stack_configurations_are_refused(tmp_path: Path) -> None:
    assert check_repo.check_stack_configs(REPO_ROOT) == []
    root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "tests/stack", root / "tests/stack")
    (root / "tests/stack/local.toml").write_text('site_url = "https://x"\n')
    (root / "tests/stack/canary.json").write_text("{}")
    problems = check_repo.check_stack_configs(root)
    assert any("local.toml" in p and "never committed" in p for p in problems), problems
    assert any("canary.json" in p for p in problems), problems
    assert check_repo.main(["--root", str(root), "--only", "stackconfig"]) == 1


def test_an_operator_home_path_in_a_stack_toml_is_refused_and_only_there(tmp_path) -> None:
    """The stack-config rule reads only tests/stack/*.toml; the tree-wide home-path scan finds
    the planted path in every file."""
    home = "/home/" + "someone"  # built here, so this file names no home path itself
    root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "tests/stack", root / "tests/stack")
    example = root / "tests/stack/stack-config.example.toml"
    example.write_text(example.read_text() + f'password_file = "{home}/.secrets/pw"\n')
    (root / "tests/unit").mkdir(parents=True)
    (root / "tests/unit/test_x.py").write_text(f'ROOT = "{home}/inputs"\n')
    problems = check_repo.check_stack_configs(root)
    assert problems == [
        "tests/stack/stack-config.example.toml: names an operator home path (/home/)"
    ]
    scan = check_repo.check_home_paths(root)
    assert any(p.startswith("tests/unit/test_x.py:1: ") for p in scan), scan
    assert any(p.startswith("tests/stack/stack-config.example.toml:") for p in scan), scan


def test_every_stack_test_fails_without_its_configuration_never_skips() -> None:
    """Without --stack-config every stack test fails at setup with StackPrerequisiteMissing (pytest
    counts it as an error); none passes or is skipped, in either environment."""
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-m", "stack", "-p", "no:cacheprovider", "-q"]
        + ["-rf", "tests/stack"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    summary = out.strip().splitlines()[-1]
    assert re.fullmatch(r"\d+ errors? in [\d.]+s", summary), summary  # no pass, skip or other
    failed = int(summary.split()[0])
    collected = subprocess.run(
        [sys.executable, "-m", "pytest", "-m", "stack", "-p", "no:cacheprovider", "-q"]
        + ["--collect-only", "tests/stack"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    ).stdout
    selected = len([ln for ln in collected.splitlines() if "::" in ln])
    assert failed == selected >= 15, (failed, selected)
    reason = "StackPrerequisiteMissing: stack tests need --stack-config <file>"
    assert out.count(reason) == failed
