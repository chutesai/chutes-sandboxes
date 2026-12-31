"""A tagless or tagged image reference resolves only to a unique digest already
admitted (``GET /v1/images``; listed builds through ``GET /v1/sets`` as before); an ambiguous
match is refused before any sandbox exists, and an image without a match is imported first."""

from __future__ import annotations

import json

import pytest

from chutes_sandboxes import errors as core
from chutes_sandboxes import first_use
from chutes_sandboxes.runtime import ChutesConfig, ChutesPlatformFault, ChutesRuntime

pytestmark = pytest.mark.anyio

SWESMITH = "jyangballin/swesmith.x86_64.oauthlib_1776_oauthlib.1fd52536"
SWESMITH_REPO = "sandbox/docker.io/" + SWESMITH


def _digest(char: str) -> str:
    return "sha256:" + char * 64


def _import(stack, source: str, repository: str, digest: str) -> None:
    stack.images.append(
        {"source_reference": source, "repository": repository, "manifest_digest": digest}
    )


def _create_bodies(stack) -> list[dict]:
    return [json.loads(r["body"]) for r in stack.calls("POST", "/v1/sandboxes")]


def _routes(stack) -> set[tuple[str, str]]:
    return {(r["method"], r["route"]) for r in stack.requests}


async def test_a_tagless_reference_reaches_its_unique_digest_import(chutes_env) -> None:
    """A tagless reference names a digest import (``repo@sha256``), which an
    exact ``:latest`` match never reaches: it is sent as that import's repository@digest."""
    _import(chutes_env, f"docker.io/{SWESMITH}@{_digest('a')}", SWESMITH_REPO, _digest("a"))
    runtime = ChutesRuntime(ChutesConfig(allow=[], image=SWESMITH))
    await runtime.start()
    (body,) = _create_bodies(chutes_env)
    assert body["image"] == f"{SWESMITH_REPO}@{_digest('a')}" and "build_ref" not in body
    assert _routes(chutes_env) <= {
        ("GET", "/v1/sets"),
        ("GET", "/v1/sets/statement"),
        ("GET", "/v1/images"),
        ("POST", "/v1/sandboxes"),
        ("GET", "/v1/sandboxes/{id}"),
        # The signed session, read before the sandbox's first use.
        ("GET", "/v1/sandboxes/{id}/attestation"),
        ("POST", "/v1/sandboxes/{id}/exec"),
    }  # no pull and no import request
    await runtime.teardown()


async def test_two_admitted_digests_are_ambiguous_and_make_no_create(chutes_env) -> None:
    _import(chutes_env, f"docker.io/{SWESMITH}@{_digest('a')}", SWESMITH_REPO, _digest("a"))
    _import(chutes_env, f"docker.io/{SWESMITH}:v2", SWESMITH_REPO, _digest("b"))
    runtime = ChutesRuntime(ChutesConfig(allow=[], image=SWESMITH))
    with pytest.raises(core.ChutesRequestError) as info:
        await runtime.start()
    assert info.value.error_code == "image_ambiguous"
    assert _digest("a") in info.value.message and _digest("b") in info.value.message
    assert _create_bodies(chutes_env) == [] and runtime.sandbox_id is None


async def test_the_same_digest_imported_twice_is_one_match(chutes_env) -> None:
    _import(chutes_env, f"docker.io/{SWESMITH}@{_digest('a')}", SWESMITH_REPO, _digest("a"))
    _import(chutes_env, f"docker.io/{SWESMITH}:latest", SWESMITH_REPO, _digest("a"))
    runtime = ChutesRuntime(ChutesConfig(allow=[], image=SWESMITH))
    await runtime.start()
    (body,) = _create_bodies(chutes_env)
    assert body["image"] == f"{SWESMITH_REPO}@{_digest('a')}"
    await runtime.teardown()


async def test_a_tagged_reference_matches_only_its_tag(chutes_env) -> None:
    _import(chutes_env, "docker.io/library/python:3.11", "sandbox/library/python", _digest("3"))
    runtime = ChutesRuntime(ChutesConfig(allow=[], image="python:3.11"))
    await runtime.start()
    (body,) = _create_bodies(chutes_env)
    assert body["image"] == f"sandbox/library/python@{_digest('3')}"
    await runtime.teardown()


async def test_no_admitted_match_is_imported_before_the_create(
    chutes_env, caplog, monkeypatch
) -> None:
    """``python:3.10`` names a repository that is admitted only at other tags."""
    monkeypatch.setattr(first_use, "IMAGE_POLL_SECONDS", 0.0)
    runtime = ChutesRuntime(ChutesConfig(allow=[], image="python:3.10"))
    await runtime.start()
    (job,) = chutes_env.image_jobs.values()
    assert job["source_reference"] == "docker.io/library/python:3.10"
    (body,) = _create_bodies(chutes_env)
    assert body["image"] == job["reference"]
    assert "importing docker.io/library/python:3.10" in caplog.text
    await runtime.teardown()


async def test_a_digest_reference_goes_as_given(chutes_env) -> None:
    reference = f"sandbox/library/python@{_digest('1')}"
    runtime = ChutesRuntime(ChutesConfig(allow=[], image=reference))
    await runtime.start()
    (body,) = _create_bodies(chutes_env)
    assert body["image"] == reference
    assert chutes_env.calls("GET", "/v1/images") == []
    await runtime.teardown()


async def test_a_failed_images_read_is_a_retryable_pre_start_fault(chutes_env) -> None:
    chutes_env.faults.status_once[("GET", "/v1/images")] = [(500, "internal_error", False, {})] * 5
    runtime = ChutesRuntime(ChutesConfig(allow=[]))
    with pytest.raises(ChutesPlatformFault) as info:
        await runtime.start()
    assert info.value.retryable
    assert _create_bodies(chutes_env) == [] and runtime.sandbox_id is None
