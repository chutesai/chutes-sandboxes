"""Shared pytest configuration.

- A socket guard fails any non-stack test that opens a non-loopback connection.
- Stack tests run only with ``-m stack --stack-config <file>``. Without the config they
  fail with ``StackPrerequisiteMissing``; they never skip. Without ``-m stack`` they are
  deselected, so unit runs never touch the stack.
"""

from __future__ import annotations

import ipaddress
import os
import socket
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
# An earlier served catalog, byte for byte (sha256 1223a43d…), from before a data change. The
# validator and source-resolution tests that need its shapes (a listed entry with a null image,
# a regex-log record with no upstream reference) use it.
EARLIER_TASK_LIST = REPO_ROOT / "tests/fixtures/catalog/x1/installed.json"
# LiteLLM otherwise fetches its model cost map from the internet at import.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")


class StackPrerequisiteMissing(Exception):
    """A stack test's prerequisite is missing. Reported as a failure, never a skip."""


class NonLoopbackConnection(AssertionError):
    """A unit test tried to open a connection that is not loopback."""


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--stack-config",
        action="store",
        default=None,
        help="Stack test configuration file (required for -m stack).",
    )


def _markexpr_selects_stack(config: pytest.Config) -> bool:
    expr = config.getoption("markexpr", default="") or ""
    return "stack" in expr and "not stack" not in expr


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if _markexpr_selects_stack(config):
        return
    kept, deselected = [], []
    for item in items:
        (deselected if item.get_closest_marker("stack") else kept).append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = kept


def pytest_runtest_setup(item: pytest.Item) -> None:
    if item.get_closest_marker("stack") is None:
        return
    path = item.config.getoption("--stack-config")
    if not path:
        raise StackPrerequisiteMissing("stack tests need --stack-config <file>")
    if not Path(path).is_file():
        raise StackPrerequisiteMissing(f"stack config not found: {path}")


def _is_loopback(address: object) -> bool:
    if isinstance(address, str):
        # AF_UNIX path, or a hostname.
        if address.startswith("/") or address == "":
            return True
        host = address
    elif isinstance(address, tuple) and address:
        host = address[0]
    else:
        return True
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex


@pytest.fixture(autouse=True)
def _socket_guard(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    if request.node.get_closest_marker("stack") is not None:
        yield
        return

    def guarded_connect(self: socket.socket, address: object) -> None:
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _is_loopback(address):
            raise NonLoopbackConnection(f"unit test opened a non-loopback connection: {address!r}")
        return _real_connect(self, address)  # type: ignore[arg-type]

    def guarded_connect_ex(self: socket.socket, address: object) -> int:
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _is_loopback(address):
            raise NonLoopbackConnection(f"unit test opened a non-loopback connection: {address!r}")
        return _real_connect_ex(self, address)  # type: ignore[arg-type]

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    yield


@pytest.fixture(autouse=True)
def _served_sets_forgotten():
    """``GET /v1/sets`` is read once per process and API URL; each test starts
    with nothing cached, as a fresh process would."""
    from chutes_sandboxes.catalog import forget_served_sets

    forget_served_sets()
    yield
    forget_served_sets()


@pytest.fixture(scope="session")
def catalog_publisher_pem(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The public half of the fake API's throwaway catalog publisher key."""
    from tests.fakes.fake_api import write_catalog_publisher

    return write_catalog_publisher(tmp_path_factory.mktemp("catalog") / "publisher.pem")


@pytest.fixture(autouse=True)
def _catalog_publisher(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path_factory: pytest.TempPathFactory,
):
    """Every non-stack test's client trusts the fake API's catalog publisher
    key for the ``vms`` environment at the API URL's own origin, and remembers statement
    sequences in a cache directory of the test's own, never the user's. Stack tests keep the
    real trust (the built-in keys or the operator's variables)."""
    if request.node.get_closest_marker("stack") is not None:
        yield None
        return
    import uuid

    from chutes_sandboxes import catalog
    from chutes_sandboxes.trust import catalog as trust_catalog

    pem = request.getfixturevalue("catalog_publisher_pem")
    # Made only when a test writes a sequence.
    cache = tmp_path_factory.getbasetemp() / "user-cache" / uuid.uuid4().hex
    monkeypatch.setenv(trust_catalog.KEY_ENV, str(pem))
    monkeypatch.setenv(trust_catalog.ENVIRONMENT_ENV, "vms")
    monkeypatch.delenv(trust_catalog.AUDIENCE_ENV, raising=False)
    monkeypatch.setattr(catalog, "user_cache_dir", lambda environ=None: cache)
    yield cache


@pytest.fixture(autouse=True)
def _own_folder(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Every test has a ``~/.chutes/sandboxes`` of its own, empty and not made yet, so that none
    reads the key of whoever runs it."""
    import uuid

    from chutes_sandboxes import credentials

    own = tmp_path_factory.getbasetemp() / "homes" / uuid.uuid4().hex / ".chutes" / "sandboxes"
    monkeypatch.setattr(credentials, "folder", lambda: own)
    return own


@pytest.fixture(autouse=True)
def _capacity_wait_unset(monkeypatch: pytest.MonkeyPatch):
    """Every test starts with no capacity-wait setting or variable: clients take
    the 600 s default unless a test sets one."""
    from chutes_sandboxes import client as client_mod
    from chutes_sandboxes.credentials import CAPACITY_WAIT_ENV

    monkeypatch.delenv(CAPACITY_WAIT_ENV, raising=False)
    client_mod.set_capacity_wait(None)
    yield
    client_mod.set_capacity_wait(None)


@pytest.fixture(autouse=True)
def _exact_retry_waits(monkeypatch: pytest.MonkeyPatch):
    """Every test's model gate waits exactly the retry wait it chose (no random jitter), so
    tests that count attempts against a deadline stay exact; the jitter's own tests set
    ``RETRY_JITTER`` back. An environment without the runner package has no gate."""
    try:
        from chutes_sandboxes_runner import gate
    except ImportError:
        return
    monkeypatch.setattr(gate, "RETRY_JITTER", 0.0)


@pytest.fixture(autouse=True)
def _evidence_minute_apart(monkeypatch: pytest.MonkeyPatch):
    """The runner's hold of its evidence requests for Chutes' one fetch a minute per caller and
    chute (``attest.EVIDENCE_INTERVAL_SECONDS``) is held apart, as the listing rate is in the
    attestation tests: most tests move no clock, and each tests another rule. Its own tests
    (tests/unit/test_runner_evidence_429.py) set it back. An environment without the runner package
    has no attestation."""
    try:
        from chutes_sandboxes_runner import attest
    except ImportError:
        return
    monkeypatch.setattr(attest, "EVIDENCE_INTERVAL_SECONDS", 0.0)


@pytest.fixture(autouse=True)
def _recorded_postures(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    """Every test but a stack test or one marked ``exact_posture`` admits the recorded session
    vectors' stand-in posture values beside the profiles' own (tests/fakes/recorded_postures.py)."""
    if any(request.node.get_closest_marker(name) for name in ("stack", "exact_posture")):
        return
    from chutes_sandboxes import sandbox_session
    from tests.fakes import recorded_postures

    recorded_postures.admit(monkeypatch, sandbox_session)
    try:
        from chutes_sandboxes_runner import sandbox_session as runner_copy
    except ImportError:
        return
    recorded_postures.admit(monkeypatch, runner_copy)


@pytest.fixture(autouse=True)
def _tee_unset(monkeypatch: pytest.MonkeyPatch):
    """Every test starts with no TEE choice in the environment: direct
    creates ask for ``any`` unless a test sets one."""
    from chutes_sandboxes.client import TEE_ENV

    monkeypatch.delenv(TEE_ENV, raising=False)


@pytest.fixture(autouse=True)
def _platform_endpoints_unconfigured(monkeypatch: pytest.MonkeyPatch):
    """Every test starts as a fresh direct user: no platform-endpoints document configured.
    Tests that need one take ``configured_platform``."""
    from chutes_sandboxes import plans

    monkeypatch.delenv(plans.PLATFORM_ENDPOINTS_ENV, raising=False)
    plans.set_platform_endpoints(None)
    yield
    plans.set_platform_endpoints(None)


@pytest.fixture
def configured_platform(tmp_path: Path) -> dict:
    """A client configured with the sandbox runtime's fixture platform-endpoints document (never
    the deploy asset); returns the document."""
    from chutes_sandboxes import plans
    from tests.fakes.fake_api import write_platform_endpoints

    document = plans.set_platform_endpoints(write_platform_endpoints(tmp_path / "platform.json"))
    assert document is not None
    return document


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def stack_config(request: pytest.FixtureRequest) -> Path:
    path = request.config.getoption("--stack-config")
    if not path:
        raise StackPrerequisiteMissing("stack tests need --stack-config <file>")
    return Path(path)


@pytest.fixture
def fake_stack(tmp_path: Path):
    """An in-memory fake of the sandbox API with bubblewrap-backed exec
    (tests/fakes/fake_api.py)."""
    from tests.fakes.fake_api import FakeStack

    stack = FakeStack(tmp_path / "fake-api")
    yield stack
    stack.close()


@pytest.fixture
def fake_client(fake_stack):
    """A SandboxClient bound to the fake API with the console password and no real sleeps."""
    from chutes_sandboxes.client import SandboxClient
    from tests.fakes.fake_api import PASSWORD

    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    client = SandboxClient(
        "https://sandbox.test",
        environ={"CHUTES_SANDBOX_TOKEN": PASSWORD},
        transport=fake_stack.transport(),
        sleep=fake_sleep,
    )
    client.sleeps = sleeps  # type: ignore[attr-defined]
    return client


@pytest.fixture
def runtime_selection(monkeypatch):
    """verifiers' runtime selection (``verifiers.v1.runtimes._runtime_cls``) and
    ``verifiers_provisioning``'s process flag, restored after the test; returns the module."""
    import verifiers.v1.runtimes as vr

    from chutes_sandboxes import runtime as rt

    monkeypatch.setattr(vr, "_runtime_cls", vr._runtime_cls)
    monkeypatch.setitem(rt._SELECTION, "installed", False)
    return vr


@pytest.fixture
def chutes_env(fake_stack, monkeypatch, _own_folder):
    """Route chutes_sandboxes clients to the fake API with the console password in the env. A
    process the test starts has the test's own ``~/.chutes/sandboxes`` too."""
    from chutes_sandboxes import client as client_mod
    from chutes_sandboxes.credentials import HOLDER
    from tests.fakes.fake_api import PASSWORD

    monkeypatch.setattr(client_mod, "_TRANSPORT_FACTORY", lambda: fake_stack.transport())
    monkeypatch.setenv("CHUTES_SANDBOX_URL", "https://sandbox.test")
    monkeypatch.setenv("CHUTES_SANDBOX_TOKEN", PASSWORD)
    home = _own_folder.parents[1]
    home.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CHUTES_SANDBOX_EGRESS", raising=False)
    monkeypatch.delenv("CHUTES_SANDBOX_ENV_ALLOW", raising=False)
    HOLDER.clear()
    yield fake_stack
    HOLDER.clear()
