"""A billed batch end to end through the client. The run is the sandbox runtime's golden GT-02 (a
complete shared run, re-signed under test keys) as a run spec v5 billed to a Chutes account:
``billing.account`` is the ``c1:`` commitment. The fake API serves the batch manifest, the stored
export and, to the run's owner only, ``GET /v1/runs/{id}/billing-disclosure``.
* ``batch fetch`` with the owner's token writes the export byte for byte (it equals the manifest's
  ``export_sha256``) and the disclosure beside it as ``<export>.disclosure.json``; with another
  reader's token (a 404) it writes no sidecar.
* ``verify_batch``'s child verifier (the real reading path) verifies the run with R10 "billed to
  Chutes account <id>" from the sidecar; without the sidecar the same export verifies "billed
  account: committed, not disclosed"; a sidecar naming another run, or one that does not recompute,
  fails, named. ``verify`` reads the sidecar beside the export, or ``--disclosure``.

Synthetic ids, salts and keys only; no network."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest

if os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1":
    import chutes_attest.offline  # noqa: F401  (a missing extra fails, never skips)
else:
    pytest.importorskip("chutes_attest.offline", reason="the verify extra is not installed")
    pytest.importorskip("dcap_qvl", reason="the verify extra is not installed")

from chutes_sandboxes import batch, evidence, verify
from chutes_sandboxes import batch_rules as br
from chutes_sandboxes import verify_batch as vb
from chutes_sandboxes.client import SandboxClient
from tests.fakes import evidence_v2 as e2
from tests.fakes import evidence_v3 as e3
from tests.fakes import tee
from tests.fakes.runner_td import envelope

OWNER = {"CHUTES_SANDBOX_TOKEN": "tok_" + "o" * 40}
OTHER = {"CHUTES_SANDBOX_TOKEN": "tok_" + "x" * 40}
ACCOUNT = "0b1c2d3e-4f50-4617-8899-aabbccddeeff"
SALT = bytes(range(32))
RUN_ID = "run-gt-02"  # GT-02's run id (its runner session and records name it)


def _deny(*_args: Any, **_kwargs: Any) -> None:
    raise AssertionError("offline verification touched the network")


@pytest.fixture(autouse=True)
def synthetic(monkeypatch: pytest.MonkeyPatch) -> tee.SyntheticRoots:
    pinned = tee.SyntheticRoots()
    pinned.install(monkeypatch)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    return pinned


def _billed_v5(spec: dict[str, Any]) -> None:
    """GT-02's spec as a run spec v6 (v5's shape) Harbor run billed to ``ACCOUNT``'s
    commitment."""
    spec["schema"] = "chutes.sandbox-run-spec.v6"
    spec["set"].setdefault("qa", None)
    spec["qa"] = None
    spec["billing"] = {
        "provider": "chutes",
        "account": evidence.billing_commitment(SALT, ACCOUNT),
    }


def _disclosure(run_id: str = RUN_ID, salt: bytes = SALT) -> bytes:
    """The route's body: canonical JSON of the disclosure document."""
    document = {
        "schema": evidence.DISCLOSURE_SCHEMA,
        "run_id": run_id,
        "salt": salt.hex(),
        "account_id": ACCOUNT,
    }
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")


def _api(export: bytes, owner_disclosure: bytes) -> Any:
    """The batch's routes: the manifest (one billed child), the stored export (to any reader who
    may see the run) and the disclosure (to the owner's token only; another reader's 404 is the
    evidence route's own for a reader who may not see the run)."""
    manifest = {
        "schema": "chutes.sandbox-batch-manifest.v1",
        "batch_id": "b1",
        "children": [
            {
                "index": 0,
                "run_id": RUN_ID,
                "export_sha256": hashlib.sha256(export).hexdigest(),
                "run_state": "completed",
            }
        ],
    }
    asked: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "")
        asked.append((request.url.path, token))
        if request.url.path == "/v1/batches/b1/manifest":
            return httpx.Response(200, json=manifest)
        if request.url.path == f"/v1/runs/{RUN_ID}/evidence":
            return httpx.Response(
                200, content=export, headers={"content-type": "application/x-tar"}
            )
        if request.url.path == f"/v1/runs/{RUN_ID}/billing-disclosure":
            if token == f"Bearer {OWNER['CHUTES_SANDBOX_TOKEN']}":
                return httpx.Response(
                    200,
                    content=owner_disclosure,
                    headers={"content-type": "application/json", "cache-control": "no-store"},
                )
        return envelope(404, "run_not_found")

    return handler, manifest, asked


def _fetch(handler: Any, environ: dict[str, str], directory: Path) -> dict[str, Any]:
    async def no_sleep(_seconds: float) -> None:
        return None

    async def go() -> dict[str, Any]:
        async with SandboxClient(
            "https://sandbox.test",
            environ=environ,
            transport=httpx.MockTransport(handler),
            sleep=no_sleep,
        ) as client:
            return await batch.fetch_batch(client, "b1", directory)

    return asyncio.run(go())


def _child(path: Path) -> dict[str, Any]:
    job = vb.ChildJob(
        index=0,
        path=str(path),
        run_id=RUN_ID,
        child_nonce=None,  # the golden binds none
        trust=e2.keys().trust("vms"),
        allow_incomplete=True,  # the golden binds no catalog statement
        rerun_rule=br.RERUN_TWO,
        export_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        run_state="completed",
    )
    return vb.verify_child(job)


def test_a_billed_batch_fetched_by_its_owner_verifies_with_the_disclosed_account(
    tmp_path: Path, synthetic: tee.SyntheticRoots
) -> None:
    export = e2.tar(e3.shared_run_members(synthetic, spec_edit=_billed_v5))
    served = _disclosure()
    handler, manifest, asked = _api(export, served)
    done = _fetch(handler, OWNER, tmp_path / "owner")
    path = tmp_path / "owner" / "runs" / batch.export_name(0, RUN_ID)
    sidecar = evidence.disclosure_sidecar(path)
    assert (done["fetched"], done["disclosed"]) == ([0], [0])
    assert path.read_bytes() == export  # the stored export, byte for byte
    assert hashlib.sha256(path.read_bytes()).hexdigest() == manifest["children"][0]["export_sha256"]
    assert sidecar.name == f"{path.name}.disclosure.json" and sidecar.read_bytes() == served
    out = _child(path)
    assert out["status"] == "verified" and out["verified"], out["problems"]
    assert f"billed to Chutes account {ACCOUNT};" in out["line"]
    # A resumed fetch keeps both files and asks for neither again.
    asked.clear()
    again = _fetch(handler, OWNER, tmp_path / "owner")
    assert (again["kept"], again["disclosed"]) == ([0], [])
    assert not [path for path, _ in asked if "/runs/" in path]
    # The sidecar is written under a name of its own, never into a file that another fetch has.
    sidecar.unlink()
    unfinished = sidecar.with_name(f"{sidecar.name}.part")
    unfinished.write_bytes(b"another fetch's")
    assert _fetch(handler, OWNER, tmp_path / "owner")["disclosed"] == [0]
    assert sidecar.read_bytes() == served and unfinished.read_bytes() == b"another fetch's"
    unfinished.unlink()
    assert sorted(path.parent.iterdir()) == [path, sidecar]
    # Another reader (a share link's, the public's): the same export, no sidecar.
    other = _fetch(handler, OTHER, tmp_path / "other")
    shared = tmp_path / "other" / "runs" / batch.export_name(0, RUN_ID)
    assert other["disclosed"] == [] and shared.read_bytes() == export
    assert not evidence.disclosure_sidecar(shared).exists()
    out = _child(shared)
    assert out["status"] == "verified", out["problems"]
    assert f"{verify.BILLED_COMMITTED};" in out["line"]
    assert ACCOUNT not in out["line"] and SALT.hex() not in out["line"]


def test_a_sidecar_of_another_run_or_that_does_not_recompute_fails_named(
    tmp_path: Path, synthetic: tee.SyntheticRoots
) -> None:
    export = e2.tar(e3.shared_run_members(synthetic, spec_edit=_billed_v5))
    path = tmp_path / "run.tar"
    path.write_bytes(export)
    sidecar = evidence.disclosure_sidecar(path)
    for disclosure, named in (
        (_disclosure(run_id="run-other"), "the owner's disclosure names another run"),
        (
            _disclosure(salt=bytes(32)),
            "the owner's disclosure does not match the signed commitment",
        ),
        (b"not json", "the owner's disclosure is not chutes.sandbox-billing-disclosure.v1"),
    ):
        sidecar.write_bytes(disclosure)
        out = _child(path)
        assert out["status"] == "not_verified", named
        assert any(f"billed account: {named}" in problem for problem in out["problems"]), named


def test_verify_reads_the_sidecar_beside_the_export_or_the_disclosure_option(
    tmp_path: Path, synthetic: tee.SyntheticRoots, capsys: pytest.CaptureFixture[str]
) -> None:
    export = e2.tar(e3.shared_run_members(synthetic, spec_edit=_billed_v5))
    path = tmp_path / "run.tar"
    path.write_bytes(export)
    keys = e2.keys().argv(tmp_path / "keys")
    argv = [str(path), "--environment", "vms", *keys, "--allow-incomplete"]
    assert verify.main(argv) == 0
    assert f"{verify.BILLED_COMMITTED};" in capsys.readouterr().out
    elsewhere = tmp_path / "disclosure.json"
    elsewhere.write_bytes(_disclosure())
    assert verify.main([*argv, "--disclosure", str(elsewhere)]) == 0
    assert f"billed to Chutes account {ACCOUNT};" in capsys.readouterr().out
    evidence.disclosure_sidecar(path).write_bytes(_disclosure())
    assert verify.main(argv) == 0
    assert f"billed to Chutes account {ACCOUNT};" in capsys.readouterr().out


def test_the_sidecar_is_written_only_for_a_200_and_another_answer_is_a_warning(
    tmp_path: Path, synthetic: tee.SyntheticRoots
) -> None:
    """Only a 200 writes the sidecar; a 204, a 503 and a lost connection write nothing, add a
    warning naming the run and the status or cause (never the salt or the id) and the fetch goes on;
    the child then verifies as committed, not disclosed."""
    export = e2.tar(e3.shared_run_members(synthetic, spec_edit=_billed_v5))
    handler, _manifest, _asked = _api(export, _disclosure())
    disclosure = f"/v1/runs/{RUN_ID}/billing-disclosure"
    answers = {
        "HTTP 204": lambda: httpx.Response(204),
        "HTTP 503 service_unavailable": lambda: envelope(503, "service_unavailable"),
        "no answer": lambda: (_ for _ in ()).throw(httpx.ConnectError("synthetic")),
    }
    for n, (cause, answer) in enumerate(answers.items()):

        def with_answer(request: httpx.Request, answer: Any = answer) -> httpx.Response:
            if request.url.path == disclosure:
                return answer()
            return handler(request)

        directory = tmp_path / f"d{n}"
        done = _fetch(with_answer, OWNER, directory)
        path = directory / "runs" / batch.export_name(0, RUN_ID)
        assert path.read_bytes() == export and done["disclosed"] == []
        assert not evidence.disclosure_sidecar(path).exists(), cause
        (warning,) = done["warnings"]
        assert warning.startswith(f"run {RUN_ID}: its billing disclosure was not fetched ({cause}")
        assert ACCOUNT not in warning and SALT.hex() not in warning
        out = _child(path)
        assert out["status"] == "verified" and f"{verify.BILLED_COMMITTED};" in out["line"]
