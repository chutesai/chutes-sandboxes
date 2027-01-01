"""``python -m chutes_sandboxes.models check MODEL --e2ee --key-file PATH`` against a fake Chutes
API behind the client's transport seam
(``tests/fakes/chutes_e2ee_api.py``: synthetic TDX evidence, the chutes SDK's instance side for
``/e2e/invoke``, and NRAS answering with synthetic tokens that verify under the test anchor of
``tests/fakes/nras.py``); nothing reaches the network, and no Intel PCS, NVIDIA or real key is
used.

What is shown: the steps and their one-line outputs in order (model, measurements, instances, the
chute's evidence or each instance's own, per instance evidence, collateral and NVIDIA's answer,
NVIDIA's key set once, I1-I7 and the verdict, the encrypted call, I8, the summary); the exact URLs, headers and keyless routes; one
fresh nonce for the chute's evidence, or one per instance on their own routes; how the chute's
evidence maps to the listed instances (an entry, failed or excluded, named nowhere, unlisted); fail
closed (no instance passed: nothing is encrypted to any key, unless --allow-unattested-call,
labelled); I7 unproven without NVIDIA's answer or key set and failing for an answer that does
not verify; each failure path; the listing
fetched again before the call when its nonces are about to expire; --save writing every response
body and no key or Authorization header; --dry-run sending, writing and reading nothing; the key
read from a file only, refused on the command line, never printed, logged or saved; --probe's
informational lines."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768", reason="the E2EE tests need pqcrypto (dev group)")

from chutes_sandboxes import client as client_mod  # noqa: E402
from chutes_sandboxes import models, models_e2ee  # noqa: E402
from chutes_sandboxes.credentials import HOLDER  # noqa: E402
from chutes_sandboxes.e2ee import nras  # noqa: E402
from chutes_sandboxes.models_e2ee import Deps  # noqa: E402
from tests.fakes import e2ee  # noqa: E402
from tests.fakes import nras as fake_nras  # noqa: E402
from tests.fakes.chutes_e2ee_api import (  # noqa: E402
    API,
    CHUTE,
    KEY,
    LLM,
    MODEL,
    ROOT,
    FakeChutes,
    collateral,
    tee_instance,
)

IID1 = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9"
IID2 = "1c2d3e4f-5061-4728-93a4-b5c6d7e8f9a0"
OTHER_KEY = "cpk_" + "ff" * 16 + "." + "ee" * 16 + "." + "Dd" * 16


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float = 30.0) -> None:
        self.t += seconds


class Nonces:
    """Deterministic evidence nonces: 64 lowercase hex characters, a new one per call."""

    def __init__(self) -> None:
        self.drawn: list[str] = []

    def __call__(self) -> str:
        value = hashlib.sha256(f"nonce-{len(self.drawn)}".encode()).hexdigest()
        self.drawn.append(value)
        return value


class Env:
    def __init__(self, fake: FakeChutes, tmp_path: Path) -> None:
        self.fake = fake
        self.clock = Clock()
        self.nonces = Nonces()
        self.tmp = tmp_path
        self.key_file = tmp_path / "chutes-key"
        self.key_file.write_text(KEY + "\n")
        self.collateral_calls: list[tuple[bytes, str]] = []

    async def collateral(self, quote: bytes, source: str) -> tuple[Any, bytes]:
        self.collateral_calls.append((quote, source))
        return await collateral(quote, source)

    def deps(self) -> Deps:
        return Deps(
            verify_quote=self.fake.intel,
            fetch_collateral=self.collateral,
            nvidia_policy=fake_nras.test_policies(),
            now=lambda: e2ee.AT,
            monotonic=self.clock,
            new_nonce=self.nonces,
        )

    def argv(self, *extra: str, model: str = MODEL, route: str | None = None) -> list[str]:
        out = ["check", model, "--e2ee", "--key-file", str(self.key_file)]
        if route is not None:
            out += ["--evidence-route", route]
        return out + list(extra)

    def requests(self, method: str | None = None) -> list[httpx.Request]:
        return [r for r in self.fake.requests if method is None or r.method == method]

    def invokes(self) -> list[httpx.Request]:
        """The encrypted calls (``POST /e2e/invoke``): what fail closed keeps at none."""
        return [r for r in self.fake.requests if r.url.path == "/e2e/invoke"]

    def nras(self) -> list[httpx.Request]:
        return [r for r in self.fake.requests if r.url.host == "nras.attestation.nvidia.com"]


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = FakeChutes(instances=[tee_instance(IID1, "inst-1"), tee_instance(IID2, "inst-2")])
    made = Env(fake, tmp_path)
    monkeypatch.setattr(client_mod, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(fake.handle))
    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", made.deps)
    for name in (
        "CHUTES_SANDBOX_URL",
        "CHUTES_SANDBOX_TOKEN",
        "CHUTES_VMS_API_KEY",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    # The environment's key is never the E2EE check's: a different value here proves it.
    monkeypatch.setenv("CHUTES_API_KEY", OTHER_KEY)
    HOLDER.clear()
    yield made
    HOLDER.clear()


def _run(capsys, argv: list[str]) -> tuple[int, list[str], str]:
    code = models.main(argv)
    out, err = capsys.readouterr()
    return code, out.splitlines(), err


def _checks(lines: list[str]) -> list[str]:
    return [line.split(": ", 1)[0] for line in lines]


def _line(lines: list[str], check: str) -> str:
    found = [line for line in lines if line.split(": ", 1)[0] == check]
    assert len(found) == 1, (check, lines)
    return found[0]


# ------------------------------------------------------------------------------ the whole check


@pytest.mark.parametrize("route", [None, "chute", "instance"])
def test_an_attested_model_passes_every_step_in_order(env, capsys, route) -> None:
    code, lines, err = _run(capsys, env.argv(route=route))
    assert (code, err) == (0, ""), lines
    chute = route != "instance"  # the chute's evidence is the default
    gathered, checked = [], []
    for iid in (IID1, IID2):
        gathered += [f"evidence {iid}", f"collateral {iid}", f"gpu {iid}"]
        checked += [f"I{n} {iid}" for n in range(1, 8)] + [f"instance {iid}"]
    assert _checks(lines) == [
        "listing",
        "model",
        "measurements",
        "instances",
        *(["chute evidence"] if chute else []),
        *gathered,
        "gpu keys",
        *checked,
        "chat",
        "I8",
        "attested",
    ]
    assert lines[0] == (
        "listing: skipped: no key for sandboxes on this computer. Run chutes-sandboxes login, or "
        "set CHUTES_SANDBOX_TOKEN to a token from https://vms.chutes.ai/sandboxes/token/"
    )
    assert lines[1] == (
        f"model: ok: {MODEL} is chute {CHUTE} (confidential_compute true, root {ROOT!r}, context "
        "262144, $0.6 in / $2.5 out per million tokens): E2EE with attestation required"
    )
    assert lines[2].startswith("measurements: ok: 1 rows, sha256 ")
    assert f"via direct ({API}/servers/tee/measurements)" in lines[2]
    assert lines[3].startswith(
        f"instances: ok: 2 E2E-capable instances ({IID1}, {IID2}), 3 nonces each, valid 60 s"
    )
    if chute:
        assert _line(lines, "chute evidence").startswith("chute evidence: ok: HTTP 200 in ")
        assert _line(lines, "chute evidence").endswith(
            f", no key; 2 entries for chute {CHUTE} (0 failed, 0 excluded); 2 of the 2 listed "
            "instances checked are covered"
        )
    for number, iid in enumerate((IID1, IID2), start=1):
        said = (
            f"evidence {iid}: ok: entry {number} of the chute's evidence; "
            if chute
            else f"evidence {iid}: ok: HTTP 200 in "
        )
        assert _line(lines, f"evidence {iid}").startswith(said)
        assert _line(lines, f"evidence {iid}").endswith(
            "TDX quote v4, 8 GPUs (HOPPER), a signed attested body; the document names the instance"
        )
        assert _line(lines, f"I1 {iid}").endswith(
            "the model's; its evidence is the entry naming it in the model's chute's evidence"
            if chute
            else "the model's"
        )
        assert _line(lines, f"collateral {iid}").startswith(
            f"collateral {iid}: ok: from intel-pcs in "
        )
        assert "TCB info issued 2026-11-08T00:58:05Z, next update 2026-12-08T00:58:05Z" in _line(
            lines, f"collateral {iid}"
        )
        assert _line(lines, f"gpu {iid}").startswith(f"gpu {iid}: ok: NRAS answered HTTP 200 in ")
        assert " bytes for 8 GPUs under REPORTDATA[0:32] " in _line(lines, f"gpu {iid}")
        assert _line(lines, f"gpu {iid}").endswith("... (no key; checked in step 7)")
        assert _line(lines, f"I7 {iid}").startswith(
            f"I7 {iid}: pass: 8 GPUs (row 'tdx-h200x8' has 8); GPU verdict by NVIDIA (NRAS), its "
            "tokens checked against NVIDIA's key set: NRAS's verdict on 8 GPUs verifies"
        )
        for n in range(1, 8):
            assert _line(lines, f"I{n} {iid}").startswith(f"I{n} {iid}: pass: ")
        assert _line(lines, f"I6 {iid}").endswith(
            f"(sha256 {hashlib.sha256(env.fake.measurements()).hexdigest()[:16]}..., via direct)"
        )
        assert _line(lines, f"instance {iid}") == f"instance {iid}: pass: I1-I7 pass"
    keys = _line(lines, "gpu keys")
    assert keys.startswith("gpu keys: ok: NVIDIA's key set: 1 keys, ")
    assert f"({nras.NRAS_JWKS_URL}) in " in keys
    chat = _line(lines, "chat")
    assert chat.startswith("chat: ok: HTTP 200 in ") and f"from instance {IID1} (attested)" in chat
    assert "decrypted (AEAD ok) to " in chat
    assert chat.endswith(
        "; usage 9 prompt and 1 completion tokens, about $0.000008 at the listed price"
    )
    assert _line(lines, "I8") == f"I8: pass: a chat.completion naming the list's id {MODEL!r}"
    assert _line(lines, "attested") == (
        "attested: yes: Intel TDX (TCB UpToDate, debug off), the key bound to this check's nonce, "
        "measurement 'tdx-h200x8' version '1.2.0' in Chutes' list (sha256 "
        f"{hashlib.sha256(env.fake.measurements()).hexdigest()[:16]}..., via direct), 8 GPUs "
        "(GPU verdict by NVIDIA (NRAS), its tokens checked against NVIDIA's key set: pass); the "
        f"reply decrypted from instance {IID1}; the weights are not attested"
    )


def test_the_requests_are_the_designs_urls_headers_and_keys_on_the_chute_route(env, capsys) -> None:
    code, _lines, _ = _run(capsys, env.argv())
    assert code == 0
    sent = [(r.method, str(r.url)) for r in env.requests()]
    (n1,) = env.nonces.drawn  # one nonce for every instance's evidence
    assert sent == [
        ("GET", f"{LLM}/v1/models"),
        ("GET", f"{API}/servers/tee/measurements"),
        ("GET", f"{API}/e2e/instances/{CHUTE}"),
        ("GET", f"{API}/chutes/{CHUTE}/evidence?nonce={n1}"),
        ("POST", nras.NRAS_ATTEST_URL),
        ("POST", nras.NRAS_ATTEST_URL),
        ("GET", nras.NRAS_JWKS_URL),
        ("POST", f"{API}/e2e/invoke"),
    ]
    assert len(n1) == 64 and int(n1, 16) >= 0
    # The chute's evidence without a key (the fake asserts it too); the key from the file on the
    # listing and the call only.
    keyed = [r for r in env.requests() if "authorization" in r.headers]
    assert [str(r.url) for r in keyed] == [f"{API}/e2e/instances/{CHUTE}", f"{API}/e2e/invoke"]
    assert {r.headers["authorization"] for r in keyed} == {f"Bearer {KEY}"}
    # Intel's collateral for each instance's entry; NVIDIA asked about each instance's GPUs.
    assert [source for _quote, source in env.collateral_calls] == ["intel-pcs", "intel-pcs"]
    _assert_nras_requests(env)


def test_evidence_waits_longer_than_the_other_checks(env, capsys) -> None:
    _run(capsys, env.argv())
    waits = {
        request.url.path.rsplit("/", 1)[-1]: request.extensions["timeout"]["read"]
        for request in env.requests()
    }
    assert waits["evidence"] == models_e2ee.EVIDENCE_TIMEOUT_FLOOR
    assert waits["invoke"] == models_e2ee.CHAT_TIMEOUT_FLOOR
    assert waits["models"] == 30


def test_the_requests_are_the_designs_urls_headers_and_keys(env, capsys) -> None:
    code, _lines, _ = _run(capsys, env.argv(route="instance"))
    assert code == 0
    sent = [(r.method, str(r.url)) for r in env.requests()]
    n1, n2 = env.nonces.drawn
    assert sent == [
        ("GET", f"{LLM}/v1/models"),
        ("GET", f"{API}/servers/tee/measurements"),
        ("GET", f"{API}/e2e/instances/{CHUTE}"),
        ("GET", f"{API}/instances/{IID1}/evidence?nonce={n1}"),
        ("POST", nras.NRAS_ATTEST_URL),
        ("GET", f"{API}/instances/{IID2}/evidence?nonce={n2}"),
        ("POST", nras.NRAS_ATTEST_URL),
        ("GET", nras.NRAS_JWKS_URL),
        ("POST", f"{API}/e2e/invoke"),
    ]
    # A fresh 64-hex nonce per instance; the model list and the measurements without a key; the
    # key from the file (not CHUTES_API_KEY) on the keyed routes only.
    assert n1 != n2 and all(len(n) == 64 and int(n, 16) >= 0 for n in (n1, n2))
    keyed = [r for r in env.requests() if "authorization" in r.headers]
    assert [str(r.url).split("?")[0] for r in keyed] == [
        f"{API}/e2e/instances/{CHUTE}",
        f"{API}/instances/{IID1}/evidence",
        f"{API}/instances/{IID2}/evidence",
        f"{API}/e2e/invoke",
    ]
    assert {r.headers["authorization"] for r in keyed} == {f"Bearer {KEY}"}
    (invoke,) = env.invokes()
    assert {
        k: invoke.headers[k]
        for k in ("x-chute-id", "x-instance-id", "x-e2e-stream", "x-e2e-path", "content-type")
    } == {
        "x-chute-id": CHUTE,
        "x-instance-id": IID1,
        "x-e2e-stream": "false",
        "x-e2e-path": "/v1/chat/completions",
        "content-type": "application/octet-stream",
    }
    assert invoke.headers["x-e2e-nonce"] in env.fake.used
    # The instance decrypted exactly the plaintext request, one message "ok", one token.
    (seen,) = env.fake.invoked
    assert seen["body"] == {
        "model": MODEL,
        "messages": [{"role": "user", "content": "ok"}],
        "max_tokens": 1,
        "stream": False,
    }
    # Intel's collateral was asked for each instance's quote, from intel-pcs; NVIDIA about each
    # instance's GPUs under its REPORTDATA[0:32].
    assert [source for _quote, source in env.collateral_calls] == ["intel-pcs", "intel-pcs"]
    _assert_nras_requests(env)


def _assert_nras_requests(env) -> None:
    """One NRAS request per instance, without a key, its body exactly ``nras.gpu_request`` of
    the instance's GPU evidence under REPORTDATA[0:32]; then one key set GET."""
    sent = env.nras()
    assert [r.method for r in sent] == ["POST", "POST", "GET"]
    for request, inst in zip(sent[:2], env.fake.instances, strict=True):
        assert "authorization" not in request.headers
        assert request.headers["content-type"] == "application/json"
        body = json.loads(request.content)
        assert body["claims_version"] == "3.0" and body["arch"] == "HOPPER"
        assert request.content == nras.gpu_request(inst.gpu_evidence(), body["nonce"])
    assert [r["label"] for r in env.fake.nras_requests] == ["inst-1", "inst-2"]


@pytest.mark.parametrize("route", ["chute", "instance"])
def test_one_call_only_and_the_listing_is_read_once(env, capsys, route) -> None:
    _run(capsys, env.argv(route=route))
    assert len(env.invokes()) == 1 and env.fake.listings == 1


def test_no_call_attests_without_calling(env, capsys) -> None:
    code, lines, _ = _run(capsys, env.argv("--no-call"))
    assert code == 0
    assert _line(lines, "chat") == "chat: skipped: --no-call"
    assert "no call (--no-call)" in _line(lines, "attested") and "I8" not in _checks(lines)
    assert env.invokes() == []


@pytest.mark.parametrize(
    ("route", "evidence_url"),
    [("chute", f"{API}/chutes/{CHUTE}/evidence"), ("instance", f"{API}/instances/{IID1}/evidence")],
)
def test_max_instances_bounds_the_instances_checked(env, capsys, route, evidence_url) -> None:
    argv = env.argv("--max-instances", "1", route=route)
    code, lines, _ = _run(capsys, argv)
    assert code == 0
    assert [str(r.url).split("?")[0] for r in env.requests() if "/evidence" in str(r.url)] == [
        evidence_url
    ]
    assert [r["label"] for r in env.fake.nras_requests] == ["inst-1"]
    assert f"gpu {IID2}" not in _checks(lines) and f"evidence {IID2}" not in _checks(lines)


# ----------------------------------------------------------------------- fail closed and the GPUs


def test_without_nvidias_answer_the_gpus_are_unproven_and_nothing_is_encrypted(env, capsys) -> None:
    env.fake.status["nras"] = 503
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    for iid in (IID1, IID2):
        assert _line(lines, f"gpu {iid}") == (
            f"gpu {iid}: unavailable: HTTP 503 (NRAS is unavailable: fake nras answer 503) in "
            f"{_seconds(_line(lines, f'gpu {iid}'))} s; I7 stays unproven"
        )
        assert _line(lines, f"I7 {iid}") == (
            f"I7 {iid}: unproven: GPU verdict by NVIDIA (NRAS), its tokens checked against "
            "NVIDIA's key set: NRAS answered HTTP 503"
        )
        assert _line(lines, f"instance {iid}").startswith(f"instance {iid}: unavailable: I7: ")
    assert _line(lines, "gpu keys") == "gpu keys: skipped: no NRAS answer to verify"
    assert _line(lines, "chat") == (
        "chat: fail: no instance passed I1-I7, so nothing was encrypted to any key (fail closed; "
        "--allow-unattested-call sends the call anyway, labelled NOT ATTESTED)"
    )
    assert _line(lines, "attested") == (
        f"attested: no: no instance passed I1-I7 ({IID1}: unavailable; {IID2}: unavailable)"
    )
    assert env.invokes() == [] and len(env.fake.nras_requests) == 2
    assert nras.NRAS_JWKS_URL not in [str(r.url) for r in env.requests()]


def _seconds(line: str) -> str:
    return line.split(") in ", 1)[1].split(" s;", 1)[0]


def test_without_nvidias_key_set_the_gpus_are_unproven(env, capsys) -> None:
    env.fake.status["jwks"] = 404
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    assert _line(lines, "gpu keys").startswith("gpu keys: unavailable: HTTP 404 (not found: fake")
    assert _line(lines, "gpu keys").endswith("; I7 stays unproven")
    for iid in (IID1, IID2):
        assert _line(lines, f"I7 {iid}").endswith(
            "NVIDIA's key set: no NRAS key set is recorded to verify the answer with"
        )
        assert _line(lines, f"I7 {iid}").startswith(f"I7 {iid}: unproven: ")
    assert env.invokes() == []


def test_an_unreadable_key_set_leaves_the_gpus_unproven(env, capsys) -> None:
    env.fake.jwks = b'{"keys": []}'
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    assert _line(lines, "gpu keys") == (
        "gpu keys: unavailable: NRAS's key set is not an object with a non-empty keys list "
        "(gpu_verdict_refused); I7 stays unproven"
    )
    assert env.invokes() == []


def test_an_answer_that_fails_the_appraisal_fails_its_instance_and_the_other_is_used(
    env, capsys
) -> None:
    env.fake.nras_changes["inst-1"] = {"overall": {"x-nvidia-overall-att-result": False}}
    code, lines, _ = _run(capsys, env.argv())
    assert code == 0, lines
    assert _line(lines, f"I7 {IID1}").startswith(f"I7 {IID1}: fail: GPU verdict by NVIDIA (NRAS)")
    assert "x-nvidia-overall-att-result is not True" in _line(lines, f"I7 {IID1}")
    assert _line(lines, f"instance {IID2}") == f"instance {IID2}: pass: I1-I7 pass"
    assert f"from instance {IID2} (attested)" in _line(lines, "chat")


def test_an_answer_signed_by_a_key_nvidia_did_not_issue_fails_under_the_packaged_policy(
    env, capsys, monkeypatch
) -> None:
    """With the packaged policy (no test anchor) the fake's tokens reach no pinned anchor."""

    def deps() -> Deps:
        made = env.deps()
        made.nvidia_policy = None
        return made

    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", deps)
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    for iid in (IID1, IID2):
        assert "reaches no pinned anchor" in _line(lines, f"I7 {iid}")
        assert _line(lines, f"I7 {iid}").startswith(f"I7 {iid}: fail: ")
    assert env.invokes() == []


def test_allow_unattested_call_sends_one_call_labelled_and_still_fails(env, capsys) -> None:
    env.fake.status["nras"] = 503
    code, lines, _ = _run(capsys, env.argv("--allow-unattested-call"))
    assert code == 1
    chat = _line(lines, "chat")
    assert (
        chat.startswith("chat: ok: ")
        and f"from instance {IID1} (NOT ATTESTED: --allow-unattested-call)" in chat
    )
    assert _line(lines, "I8").startswith("I8: pass: ")
    assert _line(lines, "attested").startswith("attested: no: no instance passed I1-I7")
    assert len(env.invokes()) == 1


def test_allow_unattested_call_prefers_a_no_verdict_to_a_refusal(env, capsys) -> None:
    env.fake.status["nras"] = 503
    env.fake.evidence_for[IID1] = lambda inst, nonce: e2ee.evidence_document(
        inst, "f" * 64, intel=env.fake.intel, instance_id=inst.instance_id
    ).body
    code, lines, _ = _run(capsys, env.argv("--allow-unattested-call"))
    assert _line(lines, f"instance {IID1}").startswith(f"instance {IID1}: fail: ")
    assert _line(lines, f"instance {IID2}").startswith(f"instance {IID2}: unavailable: ")
    assert f"from instance {IID2} (NOT ATTESTED" in _line(lines, "chat")


# ------------------------------------------------------------------------------ the failures


def test_a_model_that_is_not_tee_stops_after_the_list(env, capsys) -> None:
    env.fake.confidential = False
    env.fake.model = "x/plain-model"
    code, lines, _ = _run(capsys, env.argv(model="x/plain-model"))
    assert code == 1
    assert _line(lines, "model") == (
        "model: fail: x/plain-model is not a Chutes TEE model (confidential_compute false): "
        "--e2ee checks TEE models only"
    )
    assert _line(lines, "attested") == "attested: no: not a Chutes TEE model"
    assert [str(r.url) for r in env.requests()] == [f"{LLM}/v1/models"]


@pytest.mark.parametrize(
    ("model", "status", "line"),
    [
        (
            "unlisted/model-TEE",
            None,
            "model: fail: the model list has no entry for 'unlisted/model-TEE' (model_unlisted)",
        ),
        (
            MODEL,
            503,
            "model: fail: HTTP 503 (the provider is unavailable: fake models answer 503) in ",
        ),
    ],
)
def test_an_unusable_model_list_stops_the_check(env, capsys, model, status, line) -> None:
    if status:
        env.fake.status["models"] = status
    code, lines, _ = _run(capsys, env.argv(model=model))
    assert code == 1 and _line(lines, "model").startswith(line)
    assert len(env.requests()) == 1


def test_a_tee_model_with_no_chute_id_stops(env, capsys) -> None:
    env.fake.chute_id = None  # type: ignore[assignment]
    env.fake.model_list = lambda: json.dumps(  # type: ignore[method-assign]
        {"data": [{"id": MODEL, "confidential_compute": True}]}
    ).encode()
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1 and "(model_chute_unknown)" in _line(lines, "model")


def test_no_measurement_list_leaves_i6_unproven_and_nothing_sent(env, capsys) -> None:
    env.fake.status["measurements"] = 500
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    assert _line(lines, "measurements").startswith("measurements: fail: HTTP 500 (provider error")
    assert _line(lines, f"I6 {IID1}") == (
        f"I6 {IID1}: unproven: no measurement list is recorded for this run"
    )
    assert env.invokes() == []


def test_an_empty_measurement_list_is_refused(env, capsys) -> None:
    env.fake.rows = []
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    assert _line(lines, "measurements") == (
        "measurements: fail: the measurement list is empty (measurements_empty); I6 cannot pass"
    )


def test_a_quote_off_the_list_fails_i6(env, capsys) -> None:
    env.fake.rows = [e2ee.measurement_row(e2ee.Instance(mrtd="C3" * 48))]
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    assert _line(lines, f"I6 {IID1}").startswith(f"I6 {IID1}: fail: MRTD A1A1A1A1A1A1A1A1... and")
    assert env.invokes() == []


@pytest.mark.parametrize(
    ("status", "line"),
    [
        (
            404,
            "instances: fail: HTTP 404 (chute not found, or no active E2E-capable instance: "
            "fake instances answer 404) in ",
        ),
        (401, "instances: fail: HTTP 401 (the key was refused: fake instances answer 401) in "),
    ],
)
def test_no_listing_stops_the_check(env, capsys, status, line) -> None:
    env.fake.status["instances"] = status
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1 and _line(lines, "instances").startswith(line)
    assert _line(lines, "attested") == "attested: no: no instance listing"
    assert not any("/evidence" in str(r.url) for r in env.requests())


def test_an_instance_whose_evidence_binds_another_key_fails_and_the_other_is_used(
    env, capsys
) -> None:
    other = tee_instance("2d3e4f50-6172-4839-a4b5-c6d7e8f9a0b1", "inst-other")
    env.fake.evidence_for[IID1] = lambda inst, nonce: e2ee.evidence_document(
        other,
        nonce,
        intel=env.fake.intel,
        instance_id=IID1,
        certificate=inst.certificate,
        signing_key=inst.key,
        report=e2ee.report_data(other, nonce, certificate=inst.certificate),
    ).body
    code, lines, _ = _run(capsys, env.argv())
    assert code == 0
    assert _line(lines, f"I4 {IID1}").startswith(f"I4 {IID1}: fail: REPORTDATA[0:32] ")
    assert _line(lines, f"instance {IID1}").startswith(f"instance {IID1}: fail: ")
    assert f"from instance {IID2} (attested)" in _line(lines, "chat")


@pytest.mark.parametrize(
    ("status", "said"),
    [
        (429, "rate limited (the evidence routes allow 60 a minute for all Chutes users together"),
        (502, "the instance's attestation service did not answer"),
        (400, "bad nonce, or not a TEE instance (evidence needs chutes >= 0.6.0)"),
    ],
)
def test_no_evidence_leaves_the_instance_unavailable(env, capsys, status, said) -> None:
    env.fake.status["evidence"] = status
    code, lines, _ = _run(capsys, env.argv(route="instance"))
    assert code == 1
    assert _line(lines, f"evidence {IID1}").startswith(
        f"evidence {IID1}: fail: HTTP {status} ({said}"
    )
    assert _line(lines, f"instance {IID1}") == (
        f"instance {IID1}: unavailable: no evidence, so no check ran"
    )
    assert env.fake.nras_requests == [] and env.collateral_calls == [] and env.invokes() == []


def test_unreadable_evidence_fails_every_check(env, capsys) -> None:
    env.fake.evidence_for[IID1] = lambda inst, nonce: b'{"quote": "bm90IGEgcXVvdGU="}'
    code, lines, _ = _run(capsys, env.argv(route="instance"))
    assert _line(lines, f"evidence {IID1}").startswith(f"evidence {IID1}: fail: HTTP 200 in ")
    assert "(quote_refused)" in _line(lines, f"evidence {IID1}")
    for n in range(2, 8):
        assert _line(lines, f"I{n} {IID1}").startswith(f"I{n} {IID1}: fail: the evidence document")
    assert code == 0 and f"from instance {IID2}" in _line(lines, "chat")


@pytest.mark.parametrize(
    ("status", "said"),
    [
        (429, "rate limited (the evidence routes allow 60 a minute for all Chutes users together"),
        (502, "Chutes' attestation proxy could not be reached"),
        (400, "bad nonce, or the chute is not TEE (evidence needs chutes >= 0.6.0)"),
        (404, "chute not found, or not public (the route is keyless only for a public chute)"),
    ],
)
def test_no_chute_evidence_leaves_every_instance_unavailable(env, capsys, status, said) -> None:
    env.fake.status["chute-evidence"] = status
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    assert _line(lines, "chute evidence").startswith(f"chute evidence: fail: HTTP {status} ({said}")
    for iid in (IID1, IID2):
        assert _line(lines, f"instance {iid}") == (
            f"instance {iid}: unavailable: no chute evidence, so no check ran"
        )
        assert f"evidence {iid}" not in _checks(lines)
    # No instance's own route is asked instead, and nothing is checked, fetched or sent.
    assert not any(r.url.path.startswith("/instances/") for r in env.requests())
    assert env.fake.nras_requests == [] and env.collateral_calls == [] and env.invokes() == []


def test_a_malformed_entry_refuses_the_whole_chute_evidence(env, capsys) -> None:
    env.fake.evidence_for[IID1] = lambda inst, nonce: b'{"quote": "bm90IGEgcXVvdGU="}'
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    chute = _line(lines, "chute evidence")
    assert chute.startswith("chute evidence: fail: HTTP 200 in ")
    assert chute.endswith(
        ", refused: chute evidence entry 0: the quote is 11 bytes, shorter than a quote header "
        "(quote_refused)"
    )
    for iid in (IID1, IID2):
        assert _line(lines, f"instance {iid}").startswith(f"instance {iid}: unavailable: ")
    assert env.invokes() == []


@pytest.mark.parametrize(
    ("where", "said"),
    [
        ("chute_failed", "Chutes could not fetch its evidence (failed_instance_ids)"),
        (
            "chute_excluded",
            "Chutes left it out of the chute's evidence (excluded_instance_ids)",
        ),
    ],
)
def test_an_instance_chutes_names_failed_or_excluded_is_unavailable(
    env, capsys, where, said
) -> None:
    getattr(env.fake, where).add(IID1)
    code, lines, _ = _run(capsys, env.argv())
    assert code == 0, lines  # IID2 passes and is called
    assert _line(lines, "chute evidence").endswith(
        "1 of the 2 listed instances checked are covered, 1 named failed or excluded (unavailable)"
    )
    assert _line(lines, f"evidence {IID1}") == f"evidence {IID1}: unavailable: {said}"
    assert (
        _line(lines, f"instance {IID1}") == f"instance {IID1}: unavailable: {said}, so no check ran"
    )
    assert f"I1 {IID1}" not in _checks(lines)
    assert f"from instance {IID2} (attested)" in _line(lines, "chat")
    assert not any(r.url.path.startswith("/instances/") for r in env.requests())


def test_a_listed_instance_the_chute_evidence_names_nowhere_gets_its_own_route(env, capsys) -> None:
    env.fake.chute_omit.add(IID2)
    code, lines, _ = _run(capsys, env.argv())
    assert code == 0, lines
    assert _line(lines, "chute evidence").endswith(
        "1 of the 2 listed instances checked are covered, 1 named nowhere (their own evidence "
        "follows)"
    )
    chute_nonce, own_nonce = env.nonces.drawn
    own = _line(lines, f"evidence {IID2}")
    assert own.startswith(f"evidence {IID2}: ok: HTTP 200 in ")
    assert "(not in the chute's evidence: its own route); TDX quote v4" in own
    assert _line(lines, f"instance {IID2}") == f"instance {IID2}: pass: I1-I7 pass"
    evidence_calls = [
        (str(r.url), "authorization" in r.headers)
        for r in env.requests()
        if "/evidence" in str(r.url)
    ]
    assert evidence_calls == [
        (f"{API}/chutes/{CHUTE}/evidence?nonce={chute_nonce}", False),
        (f"{API}/instances/{IID2}/evidence?nonce={own_nonce}", True),
    ]


def test_entries_for_instances_the_listing_does_not_name_are_not_used(env, capsys) -> None:
    env.fake.listing_ids = [IID2]
    code, lines, _ = _run(capsys, env.argv())
    assert code == 0, lines
    assert _line(lines, "chute evidence").endswith(
        "1 of the 1 listed instances checked are covered; 1 entries name instances the listing "
        "does not (not used)"
    )
    assert f"evidence {IID1}" not in _checks(lines) and f"from instance {IID2}" in _line(
        lines, "chat"
    )


def test_an_entry_binding_another_nonce_fails_i4_and_i5(env, capsys) -> None:
    """The chute's evidence answered for another nonce (a replay of an older answer): every
    listed instance fails, and nothing is encrypted to any key."""
    env.fake.evidence_for[IID1] = lambda inst, nonce: e2ee.evidence_document(
        inst, "e" * 64, intel=env.fake.intel, instance_id=inst.instance_id
    ).body
    code, lines, _ = _run(capsys, env.argv("--max-instances", "1"))
    assert code == 1
    assert _line(lines, f"I4 {IID1}").startswith(f"I4 {IID1}: fail: ")
    assert (
        _line(lines, f"I5 {IID1}")
        == f"I5 {IID1}: fail: the signed attested body names another nonce"
    )
    assert env.invokes() == []


def test_no_collateral_leaves_i3_unproven(env, capsys) -> None:
    async def broken(quote: bytes, source: str) -> tuple[Any, bytes]:
        raise RuntimeError("PCS said 503")

    env.collateral = broken  # type: ignore[method-assign]
    code, lines, _ = _run(capsys, env.argv("--collateral-source", "phala-pccs"))
    assert code == 1
    assert _line(lines, f"collateral {IID1}") == (
        f"collateral {IID1}: unavailable: no collateral from phala-pccs (RuntimeError: PCS said "
        "503); I3 stays unproven"
    )
    assert _line(lines, f"I3 {IID1}") == (
        f"I3 {IID1}: unproven: no DCAP collateral is stored for this quote"
    )


@pytest.mark.parametrize(
    ("status", "said"),
    [
        (403, "the invocation nonce was refused (invalid, expired or used)"),
        (410, "the instance is no longer active"),
        (429, "the instance is at capacity"),
        (502, "the instance failed or requires another key exchange"),
        (
            400,
            "refused by the API or the instance (decryption, instance not of the chute, or "
            "chutes < 0.5.27 for a non-streaming call): fake invoke answer 400",
        ),
    ],
)
def test_a_refused_call_is_reported_and_not_sent_again(env, capsys, status, said) -> None:
    env.fake.status["invoke"] = status
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    assert _line(lines, "chat").startswith(f"chat: fail: HTTP {status} ({said}")
    assert _line(lines, "attested").startswith("attested: no: Intel TDX")
    assert "the call did not pass (chat, I8)" in _line(lines, "attested")
    assert len(env.invokes()) == 1


def test_a_reply_sealed_to_another_key_fails_aead(env, capsys) -> None:
    env.fake.seal_to_other_key = True
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    chat = _line(lines, "chat")
    assert chat.startswith("chat: fail: HTTP 200 in ") and chat.endswith(
        "but the reply was refused: the reply does not authenticate under this request's "
        "response key (aead_failed)"
    )
    assert "I8" not in _checks(lines)


@pytest.mark.parametrize(
    ("reply_model", "outcome", "line"),
    [
        (
            ROOT,
            0,
            f"I8: pass: a chat.completion naming the list's root {ROOT!r}, not its id "
            f"{MODEL!r} (I8's comparand is the root)",
        ),
        ("another/model", 1, "I8: fail: the reply names 'another/model', not the run's model"),
    ],
)
def test_i8_names_the_comparand_the_reply_matches(env, capsys, reply_model, outcome, line) -> None:
    env.fake.reply_model = reply_model
    code, lines, _ = _run(capsys, env.argv())
    assert (code, _line(lines, "I8")) == (outcome, line)


def test_the_listing_is_fetched_again_when_its_nonces_are_about_to_expire(env, capsys) -> None:
    env.fake.on_nras = env.clock.advance  # each NRAS call takes 30 s: the 2 of them pass 50 s
    code, lines, _ = _run(capsys, env.argv())
    assert code == 0, lines
    assert _checks(lines).index("instances-again") == _checks(lines).index("chat") - 1
    assert env.fake.listings == 2
    (invoke,) = env.invokes()
    assert env.fake.issued[invoke.headers["x-e2e-nonce"]] == IID1
    assert "-l2-" in invoke.headers["x-e2e-nonce"]  # a nonce of the fresh listing


def test_a_fresh_listing_with_another_key_for_the_instance_sends_nothing(env, capsys) -> None:
    """The evidence bound the first listing's key; a fresh listing that names the same instance
    with another key is not used (the new key was never attested)."""

    def advance() -> None:
        env.clock.advance()
        env.fake.instances[0] = tee_instance(IID1, "inst-1-rotated")

    env.fake.on_nras = advance
    code, lines, _ = _run(capsys, env.argv())
    assert code == 1
    assert _line(lines, "instances-again").startswith("instances-again: ok: ")
    assert _line(lines, "chat") == (
        f"chat: fail: the listing's nonces expired and a fresh listing does not name instance "
        f"{IID1} with the key its evidence bound; nothing was sent"
    )
    assert env.invokes() == []


def test_the_chosen_instance_missing_from_a_fresh_listing_sends_nothing(env, capsys) -> None:
    def advance() -> None:
        env.clock.advance(60.0)  # the one NRAS call (IID2's evidence is unreadable) takes 60 s
        env.fake.listing_ids = [IID2]

    env.fake.on_nras = advance
    env.fake.evidence_for[IID2] = lambda inst, nonce: b"{}"
    code, lines, _ = _run(capsys, env.argv(route="instance"))
    assert code == 1
    assert _line(lines, "chat") == (
        f"chat: fail: the listing's nonces expired and a fresh listing does not name instance "
        f"{IID1} with the key its evidence bound; nothing was sent"
    )
    assert env.invokes() == []


# ---------------------------------------------------------------------------------- --save


def test_save_writes_every_response_body_and_no_key(env, capsys) -> None:
    out = env.tmp / "out" / "run-1"
    code, lines, _ = _run(capsys, env.argv("--save", str(out)))
    assert code == 0
    assert lines[-1].startswith("saved: ok: ") and str(out) in lines[-1]
    index = json.loads((out / "index.json").read_text())
    http = [c for c in index["calls"] if c["kind"] == "http"]
    assert [(c["method"], c["url"].split("?")[0]) for c in http] == [
        (r.method, str(r.url).split("?")[0]) for r in env.requests()
    ]
    for call in http:
        saved = call["response_body"]
        data = (out / saved["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == saved["sha256"] and len(data) == saved["bytes"]
        assert "authorization" not in {k.lower() for k in call["request_headers"]}
        assert call["auth"] in ("none", "key from --key-file")
    steps = {c["step"] for c in index["calls"]}
    assert {
        "model-list",
        "measurements",
        "instances",
        "chute-evidence",
        f"collateral-{IID1}",
        f"gpu-request-{IID1}",
        f"gpu-{IID1}",
        "gpu-keys",
        f"verdict-{IID1}",
        "chat-request-plaintext",
        "invoke",
        "chat-reply-decrypted",
    } <= steps
    reply = next(c for c in index["calls"] if c["step"] == "chat-reply-decrypted")
    assert json.loads((out / reply["body"]["file"]).read_bytes())["object"] == "chat.completion"
    request = next(c for c in index["calls"] if c["step"] == "chat-request-plaintext")
    plain = json.loads((out / request["body"]["file"]).read_bytes())
    assert "e2e_response_pk" not in plain and plain["max_tokens"] == 1
    assert index["verdicts"][IID1]["verdict"] == "pass" and index["attested"] is True
    assert index["measurements"]["via"] == "direct" and index["measurements"]["rows"] == 1
    assert set(index["nonces"]) == {"chute"}
    assert index["chute_evidence"]["entries"] == [IID1, IID2]
    assert index["chute_evidence"]["chute_id"] == CHUTE
    assert index["verdicts"][IID1]["evidence_route"] == "chute"
    assert index["verdicts"][IID1]["gpu"]["mode"] == "ppcie-per-gpu"
    assert index["verdicts"][IID1]["gpu"]["token_kid"] == fake_nras.KID
    assert index["gpu_keys"]["keys"] == 1 and index["gpu"][IID1]["status"] == 200
    keys = next(c for c in index["calls"] if c["step"] == "gpu-keys")
    assert (out / keys["response_body"]["file"]).read_bytes() == fake_nras.jwks_body()
    sent = next(c for c in index["calls"] if c["step"] == f"gpu-request-{IID1}")
    nras_call = next(c for c in index["calls"] if c["step"] == f"gpu-{IID1}")
    assert nras_call["request_body"]["sha256"] == sent["body"]["sha256"]
    assert index["model_entry"]["chute_id"] == CHUTE
    # Nothing in the directory carries the key.
    for path in out.iterdir():
        assert KEY.encode() not in path.read_bytes(), path


def test_save_refuses_a_directory_that_is_not_empty(env, capsys) -> None:
    out = env.tmp / "used"
    out.mkdir()
    (out / "old.json").write_text("{}")
    code, lines, err = _run(capsys, env.argv("--save", str(out)))
    assert (code, lines) == (2, [])
    assert err == f"{models.PROG}: --save: the directory is not empty\n"
    assert env.requests() == []


def test_a_body_carrying_the_key_is_withheld_from_the_save(env, capsys) -> None:
    env.fake.status["invoke"] = 400
    original = env.fake._status

    def echo(name: str) -> httpx.Response | None:
        if name == "invoke":
            return httpx.Response(400, json={"detail": f"bad key {KEY}"})
        return original(name)

    env.fake._status = echo  # type: ignore[method-assign]
    out = env.tmp / "withheld"
    code, lines, _ = _run(capsys, env.argv("--save", str(out)))
    assert code == 1
    assert _line(lines, "chat").startswith(
        "chat: fail: HTTP 400 (refused by the API or the instance"
    )
    assert "<detail withheld: it carries the API key>" in _line(lines, "chat")
    index = json.loads((out / "index.json").read_text())
    invoke = next(c for c in index["calls"] if c["step"] == "invoke")
    assert invoke["response_body"]["file"] is None
    assert invoke["response_body"]["withheld"] == "the body carries the API key"
    for path in out.iterdir():
        assert KEY.encode() not in path.read_bytes()


# --------------------------------------------------------------------------------- --dry-run


def test_the_dry_run_prints_the_exact_urls_and_does_nothing(env, capsys, monkeypatch) -> None:
    def boom() -> Deps:
        raise AssertionError("a dry run builds no dependency")

    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", boom)
    out = env.tmp / "never"
    missing_key = env.tmp / "absent-key"
    argv = [
        "check",
        MODEL,
        "--e2ee",
        "--key-file",
        str(missing_key),
        "--save",
        str(out),
        "--probe",
        "--allow-unattested-call",
        "--dry-run",
    ]
    code, lines, err = _run(capsys, argv)
    assert (code, err) == (0, "")
    assert lines[0] == "dry-run: nothing is sent, no file is written and the key file is not read"
    text = "\n".join(lines)
    for needle in (
        f"step 1 model: GET {LLM}/v1/models (no key)",
        f"step 2 measurements: GET {API}/servers/tee/measurements (no key)",
        f"step 3 instances: GET {API}/e2e/instances/<chute_id from step 1> (key)",
        f"step 4 evidence: GET {API}/chutes/<chute_id from step 1>/evidence?nonce=<64 hex, fresh> "
        "(no key): every instance's evidence in one call; a listed instance it names nowhere gets "
        f"GET {API}/instances/<instance_id>/evidence?nonce=<64 hex, fresh for each instance> "
        "(key); at most 5 listed instances are checked",
        "step 5 collateral: Intel DCAP collateral for each quote from intel-pcs",
        f"step 6 gpu: POST {nras.NRAS_ATTEST_URL} (no key, Content-Type: application/json) for "
        "each instance with evidence: every GPU's evidence and certificate under the GPU nonce "
        "(REPORTDATA[0:32] of its quote, or n for VM image 1.6.0's bound evidence), claims "
        "version 3.0 (NVIDIA SDK 2.7.3's request form), or 4.0 when their reports have NVIDIA's "
        "versioned layout; then GET "
        f"{nras.NRAS_JWKS_URL} (no key) once, after the last of them: NVIDIA's key set",
        "I7: NVIDIA's step-6 answer verified under its key set and appraised with chutes-api "
        "nv-attest's policy (sha256 52db81ae2eee2a4a..., or "
        f"{nras.VERSIONED_POLICY_SHA256[:16]}... for claims 4.0) under the rule for the GPUs' "
        "architecture (HOPPER: ppcie-per-gpu, BLACKWELL: nvle), the matched row's GPU count, "
        "switch evidence absent)",
        f"step 8 chat: POST {API}/e2e/invoke (key) with X-Chute-Id: <chute_id>, X-Instance-Id: "
        "<instance_id>, X-E2E-Nonce: <a listed nonce>, X-E2E-Stream: false, X-E2E-Path: "
        "/v1/chat/completions",
        '{"model": "moonshotai/Kimi-K2.6-TEE", "messages": [{"role": "user", "content": "ok"}], '
        '"max_tokens": 1, "stream": false}',
        "labelled NOT ATTESTED: --allow-unattested-call",
        f"step 10 probe: GET {LLM}/servers/tee/measurements (no key)",
        f"GET {LLM}/chutes/<chute_id>/evidence?nonce=<fresh> (no key)",
        f"GET {API}/instances/<instance_id>/evidence?nonce=<fresh>&schema=2 (key)",
        "save: every response body",
        f"key file: {missing_key} (missing; not read)",
    ):
        assert needle in text, needle
    # Step 4 asks the chute's evidence on the API host, so the probe does not ask it again.
    assert f"GET {API}/chutes/<chute_id>/evidence?nonce=<fresh> (no key)" not in text
    assert "nvattest" not in text
    assert env.requests() == [] and env.fake.nras_requests == [] and not out.exists()
    assert KEY not in text and OTHER_KEY not in text


def test_the_dry_run_on_the_instances_own_routes(env, capsys) -> None:
    code, lines, _ = _run(capsys, env.argv("--probe", "--dry-run", route="instance"))
    assert code == 0
    assert (
        f"step 4 evidence: GET {API}/instances/<instance_id>/evidence?nonce=<64 hex, fresh for "
        "each instance> (key), for each listed instance, at most 5" in lines
    )
    text = "\n".join(lines)
    assert f"GET {API}/chutes/<chute_id>/evidence?nonce=<fresh> (no key); " in text
    assert env.requests() == []


def test_the_dry_run_names_the_key_file_it_does_not_read(env, capsys) -> None:
    code, lines, _ = _run(capsys, env.argv("--dry-run"))
    assert code == 0
    assert f"key file: {env.key_file} (exists; not read)" in lines
    assert env.requests() == []


@pytest.mark.parametrize("option", ["--nvattest", "--gpu-mode"])
def test_the_chutes_nvattest_options_are_gone(env, capsys, option) -> None:
    """The GPU check runs in this process: no chutes-nvattest executable or mode."""
    with pytest.raises(SystemExit) as exc:
        models.main([*env.argv(), option, "x"])
    assert exc.value.code == 2
    assert env.requests() == []


# ---------------------------------------------------------------------------------- the key


@pytest.mark.parametrize(
    "argv",
    [
        ["check", MODEL, KEY],
        ["check", MODEL, "--e2ee", "--key-file", KEY],
        ["check", MODEL, "--e2ee", f"--key-file={KEY}"],
        ["check", MODEL, "--e2ee", "--key", "/some/file"],
        ["check", MODEL, "--api-key=x"],
        ["check", MODEL, "--token", "abc"],
        ["check", MODEL, "--e2ee", "--key-file", "/k", "cak_" + "a" * 40],
        ["check", MODEL, "0a" * 16 + "." + "1b" * 16 + ".rest"],
    ],
)
def test_a_key_on_the_command_line_is_refused_and_never_echoed(env, capsys, argv) -> None:
    code, lines, err = _run(capsys, argv)
    assert (code, lines) == (2, [])
    position = next(i for i, a in enumerate(argv, 1) if models_e2ee.key_on_command_line([a]))
    assert err == (
        f"{models.PROG}: refused: argument {position} looks like an API key or names a key "
        "option; a key is never taken from the command line: put it in a file and pass "
        "--e2ee --key-file PATH\n"
    )
    assert KEY not in err and "cak_" not in err and env.requests() == []


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "--key-file: no such file"),
        ("", "--key-file: empty"),
        ("\n\n", "--key-file: empty"),
        (KEY + "\n" + KEY, "--key-file: not one key (one line of printable ASCII without spaces)"),
        (KEY + " trailing", "--key-file: not one key (one line of printable ASCII without spaces)"),
        ("cpk_" + "é" * 4, "--key-file: not ASCII text"),
        ("x" * 5000, "--key-file: larger than 4096 bytes, not a key"),
        ("x" * 600, "--key-file: not one key (one line of printable ASCII without spaces)"),
        ("dir", "--key-file: not a regular file"),
    ],
)
def test_a_bad_key_file_is_a_configuration_error_that_never_shows_it(
    env, capsys, content, message
) -> None:
    path = env.tmp / "bad-key"
    if content == "dir":
        path.mkdir()
    elif content is not None:
        path.write_bytes(content.encode("utf-8"))
    argv = ["check", MODEL, "--e2ee", "--key-file", str(path)]
    code, lines, err = _run(capsys, argv)
    assert (code, lines, err) == (2, [], f"{models.PROG}: {message}\n")
    assert env.requests() == []
    if content not in (None, "dir") and content.strip():
        assert content.strip() not in err


def test_a_key_file_with_a_trailing_newline_is_the_key(env, capsys) -> None:
    env.key_file.write_text(f"  {KEY}\r\n")
    code, _lines, _ = _run(capsys, env.argv("--no-call"))
    assert code == 0
    keyed = [r for r in env.requests() if "authorization" in r.headers]
    assert keyed and {r.headers["authorization"] for r in keyed} == {f"Bearer {KEY}"}


def test_the_api_key_object_never_shows_the_key() -> None:
    import copy
    import pickle

    key = models_e2ee.ApiKey(KEY)
    assert KEY not in repr(key) and KEY not in str(key) and KEY not in f"{key}"
    with pytest.raises(TypeError):
        pickle.dumps(key)
    with pytest.raises(TypeError):
        copy.deepcopy(key)


def test_the_e2ee_extra_missing_is_a_configuration_error(env, capsys, monkeypatch) -> None:
    from chutes_sandboxes.trust import MissingExtra

    def missing() -> Deps:
        raise MissingExtra("chutes-attest is not installed (fake)")

    monkeypatch.setattr(models_e2ee, "_DEPS_FACTORY", missing)
    code, lines, err = _run(capsys, env.argv())
    assert (code, lines) == (2, [])
    assert err == (
        f"{models.PROG}: chutes-attest is not installed (fake). Install the command with the e2ee "
        "extra: uv tool install --python 3.12 'chutes-sandboxes[e2ee,verify] @ "
        "git+https://github.com/chutesai/chutes-sandboxes'\n"
    )
    assert env.requests() == []


def test_the_real_dependencies_need_the_extra(monkeypatch) -> None:
    """``default_deps`` refuses without pqcrypto, and without chutes-attest and dcap-qvl."""
    from chutes_sandboxes.e2ee import checks, crypto
    from chutes_sandboxes.trust import MissingExtra

    def no_pq() -> Any:
        raise crypto.CryptoError("pqcrypto missing (fake)", code="e2ee_extra_missing")

    monkeypatch.setattr(crypto, "_mlkem", no_pq)
    with pytest.raises(MissingExtra, match="pqcrypto missing"):
        models_e2ee.default_deps()
    monkeypatch.undo()

    def no_attest() -> Any:
        raise MissingExtra("no chutes-attest (fake)")

    monkeypatch.setattr(checks, "offline_quote_verifier", no_attest)
    with pytest.raises(MissingExtra, match="no chutes-attest"):
        models_e2ee.default_deps()
    monkeypatch.undo()
    monkeypatch.setattr(checks, "offline_quote_verifier", lambda: None)

    def no_jwt() -> Any:
        raise MissingExtra("the GPU check needs PyJWT (fake)")

    monkeypatch.setattr(nras, "_nvattest", no_jwt)
    nras.load_policy.cache_clear()
    try:
        with pytest.raises(MissingExtra, match="needs PyJWT"):
            models_e2ee.default_deps()
    finally:
        monkeypatch.undo()
        nras.load_policy.cache_clear()


def test_no_output_log_record_or_saved_file_carries_the_key(env, capsys, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    seen: list[str] = []
    runs = [
        env.argv(),
        env.argv("--allow-unattested-call"),
        env.argv("--probe"),
        env.argv("--dry-run"),
    ]
    for argv in runs:
        _code, lines, err = _run(capsys, argv)
        seen += [*lines, err]
    env.fake.status["nras"] = 503
    _code, lines, err = _run(capsys, env.argv("--allow-unattested-call"))
    seen += [*lines, err]
    del env.fake.status["nras"]
    for status in (401, 403, 429, 500):
        env.fake.status["invoke"] = status
        _code, lines, err = _run(capsys, env.argv())
        seen += [*lines, err]
    out = env.tmp / "scan"
    _code, lines, _err = _run(capsys, env.argv("--save", str(out), "--probe"))
    seen += lines
    records = [record.getMessage() for record in caplog.records]
    assert records, "httpx logs its requests at debug level"
    for text in seen + records:
        assert KEY not in text and OTHER_KEY not in text, text
    for path in out.iterdir():
        assert KEY.encode() not in path.read_bytes()


# --------------------------------------------------------------------------------- --probe


def test_the_probe_on_the_chute_route_does_not_ask_the_chute_evidence_again(env, capsys) -> None:
    code, lines, _ = _run(capsys, env.argv("--probe"))
    assert code == 0
    probes = [line for line in lines if line.startswith("probe ")]
    assert _checks(probes) == [
        "probe llm measurements",
        "probe llm instances",
        "probe llm evidence",
        "probe llm chute evidence",
        "probe evidence schema=2",
    ]
    chute_calls = [r for r in env.requests() if r.url.path == f"/chutes/{CHUTE}/evidence"]
    assert [r.url.host for r in chute_calls] == ["api.chutes.ai", "llm.chutes.ai"]
    # The chute's evidence, then three probe nonces: each fresh.
    assert len(set(env.nonces.drawn)) == len(env.nonces.drawn) == 1 + 3


def test_the_probe_asks_the_e0_questions_and_never_changes_the_verdict(env, capsys) -> None:
    env.fake.status["llm-instances"] = 404
    code, lines, _ = _run(capsys, env.argv("--probe", route="instance"))
    assert code == 0
    probes = [line for line in lines if line.startswith("probe ")]
    assert _checks(probes) == [
        "probe llm measurements",
        "probe llm instances",
        "probe llm evidence",
        "probe chute evidence",
        "probe llm chute evidence",
        "probe evidence schema=2",
    ]
    assert all(line.split(": ")[1] == "info" for line in probes)
    assert probes[0].endswith("(answered), the same bytes as the measurement list above")
    assert "HTTP 404" in probes[1] and "fake llm-instances answer 404" in probes[1]
    assert probes[2].endswith("REPORTDATA binds this nonce and the listed key: yes")
    assert (
        "v1 evidence (keys attested_body, certificate, gpu_evidence, instance_id, quote, "
        "signature)" in probes[2]
    )
    for line in probes[3:5]:
        assert line.endswith(
            "2 evidence entries (0 failed instances); 2 of the 2 listed instances covered, 2 bind "
            "this nonce and the listed key"
        )
    assert "HTTP 400" in probes[5] and "fake: schema 2 is not served" in probes[5]
    probed = [
        (r.method, str(r.url).split("?")[0], "authorization" in r.headers) for r in env.requests()
    ]
    assert probed[-6:] == [
        ("GET", f"{LLM}/servers/tee/measurements", False),
        ("GET", f"{LLM}/e2e/instances/{CHUTE}", True),
        ("GET", f"{LLM}/instances/{IID1}/evidence", True),
        ("GET", f"{API}/chutes/{CHUTE}/evidence", False),
        ("GET", f"{LLM}/chutes/{CHUTE}/evidence", False),
        ("GET", f"{API}/instances/{IID1}/evidence", True),
    ]
    schema = env.requests()[-1]
    assert schema.url.params["schema"] == "2" and len(schema.url.params["nonce"]) == 64
    # Every probe nonce is fresh.
    assert len(set(env.nonces.drawn)) == len(env.nonces.drawn) == 2 + 4


def test_the_probe_reports_other_measurement_bytes(env, capsys) -> None:
    original = env.fake.measurements
    calls = {"n": 0}

    def changing() -> bytes:
        calls["n"] += 1
        return original() if calls["n"] == 1 else original() + b" "

    env.fake.measurements = changing  # type: ignore[method-assign]
    code, lines, _ = _run(capsys, env.argv("--probe", "--no-call"))
    probe = _line(lines, "probe llm measurements")
    assert "other bytes than the list above (sha256 " in probe


# ------------------------------------------------------------------------- the collateral seam


def test_intel_collateral_goes_through_chutes_attests_seam(monkeypatch) -> None:
    import types

    calls: list[tuple[bytes, str]] = []

    class Collateral:
        def to_json(self) -> str:
            return json.dumps(e2ee.COLLATERAL)

    async def fetch(raw: bytes, source: str) -> Collateral:
        calls.append((raw, source))
        return Collateral()

    fake = types.ModuleType("chutes_attest.tdx_verify")
    fake._fetch_collateral = fetch  # type: ignore[attr-defined]
    fake.resolve_collateral_source = lambda s: {"intel-pcs": "intel-pcs"}.get(s, s)  # type: ignore[attr-defined]
    package = types.ModuleType("chutes_attest")
    package.tdx_verify = fake  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "chutes_attest", package)
    monkeypatch.setitem(sys.modules, "chutes_attest.tdx_verify", fake)
    document, data = asyncio.run(models_e2ee.intel_collateral(b"quote", "intel-pcs"))
    assert document == e2ee.COLLATERAL and json.loads(data) == e2ee.COLLATERAL
    assert calls == [(b"quote", "intel-pcs")]
