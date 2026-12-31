"""Every test here has a ``ChutesBackend`` that reaches the fake API, and verifiers' own runtime
tests (``test_runtimes.py``, a byte copy of ``tests/unit/test_runtimes.py`` at v0.5.2, MIT) run
against it."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

UPSTREAM = Path(__file__).with_name("test_runtimes.py")
RUNTIME = {
    "type": "custom",
    "import_path": "chutes_sandboxes.verifiers.ChutesBackend",
    "allow": ["*"],
}


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--runtime", default=json.dumps(RUNTIME), help="The runtime config to test.")


@pytest.hookimpl(tryfirst=True)
def pytest_pycollect_makeitem(collector: pytest.Collector, obj: object) -> None:
    """Run the copy's coroutines as this repository's: verifiers has pytest-asyncio for them."""
    if collector.path == UPSTREAM and inspect.iscoroutinefunction(obj):
        pytest.mark.anyio(obj)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if item.path == UPSTREAM and item.name.startswith("test_network_policies"):
            item.add_marker(
                pytest.mark.xfail(
                    raises=AssertionError,
                    strict=True,
                    reason="it wants open egress in the setup and again after the agent; a sandbox "
                    "reaches the hosts declared for each phase",
                )
            )


@pytest.fixture(autouse=True)
def _fake_api(chutes_env, monkeypatch: pytest.MonkeyPatch) -> None:
    from chutes_sandboxes import first_use

    monkeypatch.setattr(first_use, "IMAGE_POLL_SECONDS", 0.01)
