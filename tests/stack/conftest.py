"""Fixtures for the direct-use stack tests; see ``tests/stack/harness.py``."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest

from tests.stack.harness import (
    TOKEN_ENV,
    URL_ENV,
    Canary,
    StackPassword,
    catalog_env,
    ended_badly,
    evidence_line,
    finish_owned,
    load_stack_config,
    password_forms,
    read_password,
    record_evidence,
    require_evidence_fields,
    require_harbor,
    require_verifiers,
    token_env,
)


@pytest.fixture(scope="session")
def stack(request: pytest.FixtureRequest):
    return load_stack_config(request.config.getoption("--stack-config"))


@pytest.fixture(scope="session")
def stack_password(stack) -> StackPassword:
    """The password as a ``StackPassword``: never printable."""
    return read_password(stack.path_value("password_file"))


@pytest.fixture
def harbor_env() -> str:
    """The Harbor suites fail outside envs/harbor and envs/harbor-current."""
    return require_harbor()


@pytest.fixture
def verifiers_env() -> str:
    """``ChutesRuntime`` suites fail outside envs/verifiers (verifiers)."""
    return require_verifiers()


@pytest.fixture
def stack_env(stack, stack_password, monkeypatch: pytest.MonkeyPatch):
    """The password as ``CHUTES_SANDBOX_TOKEN`` for this test only (removed after it), and the
    configuration's catalog trust variables (``catalog_env``, checked before any request) in
    place of any the shell set."""
    from chutes_sandboxes.credentials import HOLDER
    from chutes_sandboxes.trust import catalog as trust_catalog

    catalog = catalog_env(stack)
    monkeypatch.setenv(URL_ENV, stack.url)
    monkeypatch.setenv(TOKEN_ENV, stack_password.reveal())
    for name in (
        "CHUTES_SANDBOX_EGRESS",
        "CHUTES_SANDBOX_ENV_ALLOW",
        trust_catalog.AUDIENCE_ENV,
        trust_catalog.ENVIRONMENT_ENV,
        trust_catalog.KEY_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    for name, value in catalog.items():
        monkeypatch.setenv(name, value)
    HOLDER.clear()
    yield stack
    HOLDER.clear()


class _Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


@pytest.fixture
def client_log():
    """The ``chutes_sandboxes`` loggers at DEBUG: the client's per-attempt lines (method, route
    template, status), for the request counts and the canary scan."""
    handler = _Lines()
    logger = logging.getLogger("chutes_sandboxes")
    level = logger.level
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    yield handler
    logger.removeHandler(handler)
    logger.setLevel(level)


def _client(stack, password: StackPassword):
    from chutes_sandboxes.client import SandboxClient

    return SandboxClient(stack.url, environ=token_env(password))


async def _finish(
    stack, password: StackPassword, canary: Canary
) -> tuple[list[str], list[dict[str, Any]]]:
    async with _client(stack, password) as client:
        return await finish_owned(client, canary)


@pytest.fixture
def canary(request: pytest.FixtureRequest, stack_env, stack_password, client_log, tmp_path):
    """At the end of the test, for every console sandbox the test's creates returned or
    recovered (in this process, or reported by a child): one still open is
    deleted (and fails the test); each must end closed with transcript ``complete``, attestation
    ``verified`` (SL-10 verdict ``pass``) and retirement ``proven``. Another caller's sandboxes
    are never touched. Everything collected, the client log and those sandboxes' views,
    transcripts and outputs are scanned for the password first. Only then is the test's evidence
    line written (with ``canary.evidence`` and the end states), itself scanned before it is
    written."""
    from chutes_sandboxes import client as client_mod

    stack = stack_env
    require_evidence_fields(stack)
    collected = Canary(
        password_forms(stack_password),
        created_file=tmp_path / "created-sandboxes",
        created_from=len(client_mod.CREATED_SANDBOXES),
    )
    yield collected
    left_open, collected.states = asyncio.run(_finish(stack, stack_password, collected))
    collected.add("client log", "\n".join(client_log.lines))
    assert collected.hits() == []
    assert left_open == [], f"sandboxes the test left open (deleted now): {left_open}"
    assert ended_badly(collected.states) == [], collected.states
    line = evidence_line(
        stack,
        request.node.nodeid,
        sandboxes=collected.states,
        canary_hits=0,
        **collected.evidence,
    )
    record_evidence(stack, line, collected.forms)
