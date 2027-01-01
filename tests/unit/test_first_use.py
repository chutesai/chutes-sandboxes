"""An image's import at its first use: ``Sandbox``, the lifecycle and ``usable_image`` against the
fake API."""

from __future__ import annotations

import _thread
import asyncio
import json
import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from chutes_sandboxes import Sandbox, first_use, hints, sandbox
from chutes_sandboxes.client import (
    IMAGE_WAIT_SECONDS,
    ImageJobFailed,
    requested_boundary,
)
from chutes_sandboxes.errors import ChutesPlatformFault, ChutesRequestError
from chutes_sandboxes.first_use import listed_image, usable_image
from tests.conftest import REPO_ROOT

IMPORT, CREATE = ("POST", "/v1/images"), ("POST", "/v1/sandboxes")
LIST, JOB = ("GET", "/v1/images"), ("GET", "/v1/images/jobs/{id}")
D = "sha256:" + "d" * 64


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(first_use, "IMAGE_POLL_SECONDS", 0.05)
    monkeypatch.setattr(first_use, "SLOT_POLL_SECONDS", 0.05)
    monkeypatch.setattr(first_use, "TURN_POLL_SECONDS", 0.02)
    first_use._IMPORTS.clear()


@pytest.fixture
def client(fake_client):
    """The fake API's client, with real sleeps: several tasks take turns here."""
    fake_client._sleep = asyncio.sleep
    return fake_client


def _created(stack) -> list[str]:
    return [json.loads(r["body"])["image"] for r in stack.calls(*CREATE)]


def _row(source, char, number, repository="sandbox/docker.io/library/python"):
    return {
        "import_id": number,
        "source_reference": source,
        "repository": repository,
        "manifest_digest": "sha256:" + char * 64,
    }


def test_a_missing_image_is_imported_once_and_named(chutes_env, caplog) -> None:
    for _ in range(2):
        with Sandbox("python:3.13") as box:
            assert box.run("echo hi").stdout == "hi\n"
    assert len(chutes_env.calls(*IMPORT)) == 1
    first, second = _created(chutes_env)
    assert first == second and "/docker.io/library/python@sha256:" in first
    name = "docker.io/library/python:3.13"
    assert [r.getMessage() for r in caplog.records] == [
        f"importing {name}: your account does not have it yet",
        f"imported {name}: {first.split('@')[1]}",
    ]


def test_a_digest_the_user_named_is_the_one_that_is_sent(chutes_env) -> None:
    for _ in range(2):
        with Sandbox(f"python@{D}"):
            pass
    assert _created(chutes_env) == [f"python@{D}"] * 2
    (sent,) = [json.loads(r["body"]) for r in chutes_env.calls(*IMPORT)]
    assert sent == {"source_reference": f"docker.io/library/python@{D}"}


def test_sixteen_sandboxes_in_threads_share_one_import(chutes_env) -> None:
    chutes_env.image_job_polls = 4

    def one(_):
        with Sandbox("alpine:3.22"):
            pass

    with ThreadPoolExecutor(16) as pool:
        list(pool.map(one, range(16)))
    assert len(chutes_env.calls(*IMPORT)) == 1 and len(set(_created(chutes_env))) == 1
    assert len(chutes_env.calls(*JOB)) == 5


@pytest.mark.anyio
async def test_an_import_that_ends_after_the_images_were_read_is_not_made_twice(
    client, fake_stack
) -> None:
    """The second sandbox read the account's images before the first one's import ended, and gets
    its turn after."""
    first_done = asyncio.Event()
    list_images = client.list_images

    async def slow():
        rows = await list_images()
        if len(fake_stack.calls(*LIST)) == 2:
            await first_done.wait()
        return rows

    client.list_images = slow
    first = asyncio.create_task(usable_image(client, "python:3.13"))
    await asyncio.sleep(0)
    second = asyncio.create_task(usable_image(client, "python:3.13"))
    reference = await first
    first_done.set()
    assert await second == reference and len(fake_stack.calls(*IMPORT)) == 1


def test_more_images_than_places_wait_their_turn(chutes_env) -> None:
    def one(n):
        with Sandbox(f"alpine:3.{n}"):
            pass

    with ThreadPoolExecutor(6) as pool:
        list(pool.map(one, range(6)))
    assert len(set(_created(chutes_env))) == 6


@pytest.mark.anyio
async def test_only_a_wait_for_the_two_running_imports_is_told_as_one(client, fake_stack) -> None:
    said: list[str] = []
    client.max_attempts = 1
    busy = {"reason": "quota_exceeded", "quota": "active_jobs", "limit": 2}
    fake_stack.faults.status_once[IMPORT] = [(429, "rate_limited", True, {})] * 2
    await usable_image(client, "python:3.13", say=said.append)
    assert len(said) == 2 and len(fake_stack.calls(*IMPORT)) == 3
    said.clear()
    fake_stack.faults.status_once[IMPORT] = [(429, "sandbox_quota_exceeded", True, {}, busy)] * 3
    await usable_image(client, "python:3.14", say=said.append)
    name = "docker.io/library/python:3.14"
    assert said[1] == f"{name} waits until one of your two running imports has ended"
    assert len(said) == 3


BUSY = {"reason": "quota_exceeded", "quota": "active_jobs", "limit": 2}


@pytest.mark.anyio
@pytest.mark.parametrize("image", ["python:3.13", f"python@{D}"])
async def test_an_image_another_process_imports_meanwhile_is_used(
    client, fake_stack, image
) -> None:
    """The refused import is not sent again before a look at the images. A look that is refused for
    its rate doesn't end the wait."""
    fake_stack.faults.status_once[IMPORT] = [(429, "sandbox_quota_exceeded", True, {}, BUSY)]
    limited = [(429, "rate_limited", True, {})] * client.max_attempts
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 1:
            fake_stack.images.append(_row("docker.io/library/python:3.13", "d", 7))
            fake_stack.faults.status_once[LIST] = limited

    client._sleep = sleep
    said: list[str] = []
    used = await usable_image(client, image, say=said.append)
    assert used == f"sandbox/docker.io/library/python@{D}"
    assert len(fake_stack.calls(*IMPORT)) == 1 and fake_stack.image_jobs == {}
    assert sleeps[0] == first_use.SLOT_POLL_SECONDS and sleeps.count(sleeps[0]) == 2
    assert said[-1].endswith(f": {D}")


@pytest.mark.anyio
async def test_one_that_waits_behind_another_image_looks_again_too(client, fake_stack) -> None:
    slot = first_use._SLOTS.setdefault(os.getpid(), threading.Lock())
    with slot:  # held for another image of this process
        waiting = asyncio.create_task(usable_image(client, "python:3.13"))
        while not fake_stack.calls(*LIST):
            await asyncio.sleep(0)
        await asyncio.sleep(0.1)
        fake_stack.images.append(_row("docker.io/library/python:3.13", "d", 7))
    assert await waiting == f"sandbox/docker.io/library/python@{D}"
    assert fake_stack.calls(*IMPORT) == []


@pytest.mark.anyio
async def test_the_wait_for_a_place_ends(client, fake_stack) -> None:
    client.max_attempts, now = 1, [0.0]
    client._clock = lambda: now[0]

    async def sleep(seconds: float) -> None:
        now[0] += IMAGE_WAIT_SECONDS / 2

    client._sleep = sleep
    busy = {"reason": "quota_exceeded", "quota": "active_jobs", "limit": 2}
    fake_stack.faults.status_once[IMPORT] = [(429, "sandbox_quota_exceeded", True, {}, busy)] * 9
    with pytest.raises(ChutesPlatformFault, match="sandbox_quota_exceeded"):
        await usable_image(client, "python:3.13")
    assert len(fake_stack.calls(*IMPORT)) == 3


@pytest.mark.parametrize(
    ("job", "message", "kind", "says"),
    [
        (
            "platform_not_amd64",
            "the index has no linux/amd64 manifest",
            ChutesRequestError,
            "can't be imported: it has no linux/amd64 version",
        ),
        (
            "reference_not_found",
            "manifest 9 not found upstream (401)",
            ChutesRequestError,
            "there is no public image of this name. .* images upload <archive>",
        ),
        ("too_large", "the image is over 4 GiB of layers", ChutesRequestError, "a smaller image"),
        ("quota_exceeded", "", ChutesRequestError, "images list. .* images delete <import id>"),
        (
            "reference_not_found",
            "manifest 9 not found upstream (429)",
            ChutesPlatformFault,
            r"was not imported \(manifest 9 not found upstream \(429\)\). Try again later",
        ),
        ("push_failed", "blob refused (500)", ChutesPlatformFault, "Try again later"),
        ("timeout", "", ChutesPlatformFault, r"was not imported \(timeout\). Try again later"),
    ],
)
def test_a_failed_import_says_what_to_do(chutes_env, job, message, kind, says) -> None:
    chutes_env.image_failures["docker.io/library/python:9"] = (job, message)
    with pytest.raises(kind, match=says) as info:
        Sandbox("python:9")
    assert info.value.error_code == "image_import_failed" and _created(chutes_env) == []
    (job_id,) = chutes_env.image_jobs
    assert info.value.details == {"import_error": job, "job_id": job_id}


@pytest.mark.parametrize("start", [False, True])
def test_a_failure_is_told_to_all_that_waited(chutes_env, start) -> None:
    """The job failed, or (``start``) the import was refused."""
    chutes_env.image_failures["docker.io/library/python:9"] = ("too_large", "x")
    chutes_env.image_job_polls = 40  # until all eight have read the images
    if start:
        chutes_env.faults.status_once[IMPORT] = [(402, "chutes_balance_required", False, {})]
    ready, failed = threading.Barrier(8), []

    def one(_):
        ready.wait()
        try:
            Sandbox("python:9")
        except ChutesRequestError as exc:
            failed.append(exc.error_code)

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(one, range(8)))
    assert len(failed) == 8 and len(chutes_env.calls(*IMPORT)) < (8 if start else 2)
    asked = len(chutes_env.calls(*IMPORT))
    with pytest.raises(ChutesRequestError):
        Sandbox("python:9")  # a later one asks again
    assert len(chutes_env.calls(*IMPORT)) == asked + 1


@pytest.mark.parametrize("where", [IMPORT, CREATE])
def test_a_balance_that_is_too_small_is_a_refusal(chutes_env, where) -> None:
    chutes_env.faults.status_once[where] = [(402, "chutes_balance_required", False, {})] * 5
    with pytest.raises(ChutesRequestError) as info:
        Sandbox("python:3.13" if where == IMPORT else "python:3.12-slim")
    assert info.value.error_code == "chutes_balance_required" and not info.value.retryable
    assert info.value.message == "scripted"  # the site's own


@pytest.mark.anyio
async def test_a_full_account_names_the_two_commands(fake_client, fake_stack) -> None:
    full = {"reason": "quota_exceeded", "quota": "private_images", "limit": 20}
    fake_stack.faults.status_once[IMPORT] = [(429, "sandbox_quota_exceeded", True, {}, full)] * 9
    with pytest.raises(ChutesRequestError) as info:
        await usable_image(fake_client, "python:3.13")
    assert (
        info.value.message
        == hints.IMAGES_FULL
        == (
            "your account has no place for another image. List yours: chutes-sandboxes images list. "
            "Delete one: chutes-sandboxes images delete <import id>"
        )
    )


def test_an_image_of_another_registry_is_refused(chutes_env) -> None:
    with pytest.raises(ChutesRequestError, match="only Docker Hub and GHCR images") as info:
        Sandbox("quay.io/example/tools:1.0")
    assert info.value.error_code == "image_not_allowed" and chutes_env.calls(*IMPORT) == []


@pytest.fixture
def interrupts():
    """SIGINT raises KeyboardInterrupt also when the test run was started with SIGINT ignored, as a
    shell starts a background job."""
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, before)


def test_ctrl_c_leaves_the_job_and_the_next_use_goes_on_with_it(
    chutes_env, caplog, interrupts
) -> None:
    chutes_env.image_job_polls = 40

    def interrupt() -> None:
        while len(chutes_env.calls(*JOB)) < 2:
            time.sleep(0.02)
        _thread.interrupt_main()

    threading.Thread(target=interrupt, daemon=True).start()
    with pytest.raises(KeyboardInterrupt):
        Sandbox("python:3.13")
    (job,) = chutes_env.image_jobs
    assert caplog.records[-1].getMessage() == (
        "the import of docker.io/library/python:3.13 goes on. Its state: chutes-sandboxes images "
        f"status {job}"
    )
    with Sandbox("python:3.13"):
        pass
    assert len(chutes_env.calls(*IMPORT)) == 1


@pytest.mark.anyio
async def test_the_next_one_goes_on_when_the_first_is_cancelled(client, fake_stack) -> None:
    fake_stack.image_job_polls = 20
    tasks = [asyncio.create_task(usable_image(client, "python:3.13")) for _ in range(5)]
    await asyncio.sleep(0.3)
    tasks[0].cancel()
    done = await asyncio.gather(*tasks, return_exceptions=True)
    assert isinstance(done[0], asyncio.CancelledError) and len(set(done[1:])) == 1
    assert len(fake_stack.calls(*IMPORT)) == 1


@pytest.mark.anyio
async def test_a_lost_connection_is_a_fault_and_the_job_is_followed_again(
    client, fake_stack
) -> None:
    client.max_attempts = 1
    fake_stack.faults.sequence[JOB] = ["pass", "lost"]
    fake_stack.image_job_polls = 3
    with pytest.raises(ChutesPlatformFault, match="finding or importing the image failed"):
        await usable_image(client, "python:3.13")
    await usable_image(client, "python:3.13")
    assert len(fake_stack.calls(*IMPORT)) == 1
    fake_stack.faults.sequence[JOB] = ["pass", "lost"]
    with pytest.raises(ChutesPlatformFault):
        await usable_image(client, "python:3.14")
    fake_stack.image_jobs.clear()  # the API has forgotten the job
    with pytest.raises(ChutesRequestError, match="not_found"):
        await usable_image(client, "python:3.14")
    await usable_image(client, "python:3.14")
    assert len(fake_stack.calls(*IMPORT)) == 3


def test_a_shared_vm_is_joined_only_once_the_image_is_there(chutes_env) -> None:
    config = sandbox._Config(
        image="python:3.13", allow=(), api_url="https://sandbox.test", tee="any"
    )
    box = sandbox._Lifecycle(config, boundary=requested_boundary("shared_vm", "team", None))

    async def life() -> None:
        try:
            await box.start()
        finally:
            await box.teardown()
            await box.release()

    asyncio.run(life())
    order = [(r["method"], r["route"]) for r in chutes_env.requests]
    joined = next(i for i, call in enumerate(order) if "trust-domains" in call[1])
    assert max(i for i, call in enumerate(order) if call == JOB) < joined < order.index(CREATE)


def test_six_processes_with_one_image_all_start(
    fake_stack, tmp_path, catalog_publisher_pem
) -> None:
    """Two import it, since only the API could join them. The others wait for a place and find the
    image there."""
    from tests.fakes.fake_api import PASSWORD
    from tests.fakes.serve import LoopbackFake

    fake_stack.image_job_polls = 10  # until all six have asked
    program = """
from chutes_sandboxes import Sandbox, first_use
first_use.IMAGE_POLL_SECONDS = first_use.SLOT_POLL_SECONDS = 0.3
input()
with Sandbox("alpine:3.22") as box:
    print(box.run("echo hi").stdout, end="")
"""
    with LoopbackFake(fake_stack) as served:
        environ = {
            **os.environ,
            "HOME": str(tmp_path),
            "CHUTES_SANDBOX_URL": served.url,
            "CHUTES_SANDBOX_TOKEN": PASSWORD,
        }
        processes = [
            subprocess.Popen(
                [sys.executable, "-c", program],
                env=environ,
                cwd=REPO_ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(6)
        ]
        for process in processes:
            process.stdin.write("\n")
            process.stdin.flush()
        ended = [process.communicate(timeout=60) for process in processes]
    assert [out for out, _ in ended] == ["hi\n"] * 6, ended
    assert len(set(_created(fake_stack))) == 1
    # One that looked before an import ended and asks after it starts an import of its own.
    assert 1 <= len(fake_stack.image_jobs) <= 6


def test_the_rows_a_name_reaches() -> None:
    old, new = _row("docker.io/library/python:3.13", "a", 3), _row("python:3.13", "b", 7)
    slim = _row("docker.io/library/python:3.12-slim", "c", 1)
    upload = _row("oci-archive:sha256:" + "f" * 64, "f", 9)
    for rows in ([old, slim, new, upload], [new, old]):
        assert listed_image("python:3.13", rows).endswith("b" * 64)  # the newest, as the API
    assert listed_image("python", [slim, upload]).endswith("c" * 64)
    latest = _row("docker.io/library/python:latest", "e", 9)
    assert listed_image("python", [old, slim, latest]).endswith("e" * 64)
    with pytest.raises(ChutesRequestError) as info:
        listed_image("python", [old, slim])
    assert info.value.error_code == "image_ambiguous"
    tagged = f"docker.io/library/python:3.12-slim@sha256:{'c' * 64}"
    assert info.value.message == (
        f"'python' names 2 of your images. Write the tag, as in {tagged} or "
        f"docker.io/library/python:3.13@sha256:{'a' * 64}"
    )
    assert listed_image(tagged, [old, slim]) == listed_image("python:3.12-slim", [slim])
    assert listed_image("python:latest", [slim]) is None
    assert listed_image("python:3.14", [old, slim, new]) is None
    assert listed_image("python@sha256:" + "a" * 64, [old]).endswith("a" * 64)
    pinned = [_row(f"docker.io/library/python:3.13@sha256:{c * 64}", c, 4) for c in "ab"]
    assert listed_image("python:3.13", [pinned[0], slim]).endswith("a" * 64)
    assert listed_image("python:3.13", [*pinned, new]).endswith("b" * 64)
    assert listed_image("python:3.13", pinned) is None  # neither says which: the tag is read
    assert listed_image("python:3.14", pinned) is None
    assert listed_image(f"python@{D}", [old, slim]) is None


def test_the_texts_of_a_failed_import() -> None:
    job = {"id": "j", "error_code": "platform_not_amd64", "error_message": "x"}
    assert hints.failed_import(ImageJobFailed(job), "ghcr.io/a/b:1").message == (
        "ghcr.io/a/b:1 can't be imported: it has no linux/amd64 version, and sandboxes run no "
        "other. Build it for linux/amd64. Upload it once as an OCI image-layout archive: "
        'chutes-sandboxes images upload <archive> (see "Bring your own image" in the Integrate '
        "guide)"
    )
