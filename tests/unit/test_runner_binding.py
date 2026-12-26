"""A sandbox's life from the runner TD's side on GT-01's run, with the sandbox API and sandboxd
faked. The pre-use check binds a sandbox only to the session the API verified for this run, trial
and role: an owner-kind swap is refused ``binding_mismatch`` before the sandbox is used, and with
the check disabled the record the runner writes is mutation M-06's, which the shared evaluator fails
on J5 and J2. Synthetic secrets only."""

from __future__ import annotations

import asyncio
import copy
import gzip
import json
import threading
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import binding
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.binding import (
    BindingRefused,
    Bindings,
    LoopBridge,
    RunnerClient,
    SecretRefused,
    api_refused_details,
    pre_use_problems,
)
from chutes_sandboxes_runner.results import detail

from chutes_sandboxes.archives import UPLOAD_BODY_MAX_BYTES, write_archive
from chutes_sandboxes.client import ApiError, new_key
from tests.conftest import REPO_ROOT
from tests.fakes.runner_td import (
    CREDENTIAL,
    KEY,
    RunnerApi,
    SyntheticSandboxd,
    envelope,
    opened,
    records_of,
)
from tests.unit.test_runner_corpus import apply_patch

pytestmark = pytest.mark.anyio
CORPUS = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3"
GT01 = json.loads((CORPUS / "golden/GT-01.json").read_text())
VIEW = GT01["view"]
SPEC = VIEW["spec"]
TASK = SPEC["tasks"][0]
AGENT_SID = next(iter(VIEW["sandboxes"]))
SESSION = VIEW["sandboxes"][AGENT_SID]["session"]
RUNNER_SID = VIEW["runner"]["sandbox_id"]
GOLDEN_RECORDS = [entry["record"] for entry in VIEW["runner"]["records"]]
BODY = {
    "build_ref": TASK["images"]["agent"]["build_record_sha256"],
    "run": {"run_id": SPEC["run_id"], "trial_id": "t1", "role": "agent"},
    "egress": SPEC["egress"]["plans"]["agent"],
    "lifetime_seconds": 7200,
}


def _golden(seq: int) -> dict[str, Any]:
    (record,) = [r for r in GOLDEN_RECORDS if r["seq"] == seq]
    return record


async def _client(
    sandbox_api: RunnerApi, *, pre_use_check: bool = True, metadata: bool = True
) -> tuple[RunnerClient, SyntheticSandboxd, Bindings]:
    """The run's client; ``metadata``: the task images' build records and import rows the
    runner image bakes (GT-01's ``builds`` and ``imports``), none otherwise."""
    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await opened(sink, recorder)
    bindings = Bindings(
        spec=SPEC,
        runner_sandbox_id=RUNNER_SID,
        secrets=(KEY.encode(), CREDENTIAL.encode()),
        pre_use_check=pre_use_check,
        builds=VIEW["builds"] if metadata else {},
        imports=VIEW["imports"] if metadata else {},
    )
    bindings.open_trial("t1", TASK)
    client = RunnerClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": "synthetic-run-token"},
        transport=sandbox_api.transport(),
        recorder=recorder,
        bindings=bindings,
        max_attempts=1,
    )
    return client, sink, bindings


def _runner_api(session: dict | None = SESSION) -> RunnerApi:
    sandbox_api = RunnerApi()
    sandbox_api.ids = [AGENT_SID]
    sandbox_api.session = lambda sid, body: copy.deepcopy(session) if session is not None else None
    return sandbox_api


def _after_open(sink: SyntheticSandboxd) -> list[tuple[str, str]]:
    return sink.kinds()[1:]


@pytest.mark.parametrize(
    ("value", "kept"),
    [
        ("session_failed", "session_failed"),
        ("openshell_release", "openshell_release"),
        ("sandbox_start_failed", "sandbox_start_failed"),
        ("Disk quota exceeded", None),
        ("session_failed: podman create failed", None),
        ("a" * 65, None),
        ("", None),
        (None, None),
        (7, None),
    ],
)
def test_a_view_code_is_kept_and_any_text_dropped(value, kept) -> None:
    """What the runner keeps of the API's view of a sandbox it did not admit is a short lowercase
    code (the error code, ``details.td_code``, ``details.reason``): never a message."""
    assert binding.view_code(value) == kept


def test_the_create_body_records_as_the_golden_record_does() -> None:
    """The fixture's create: the params the runner records for it are GT-01's (record 17)."""
    assert ss.create_view(BODY) == _golden(17)["data"]["params"]


async def test_a_bound_sandbox_is_recorded_like_the_golden_run_before_any_operation() -> None:
    """The session the API verified binds to the run, trial, role, image, plan,
    process and lifetime, so ``sandbox_bound`` (GT-01's record 19, byte for byte) is appended
    after the running wait and before the first operation."""
    sandbox_api = _runner_api()
    client, sink, bindings = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    assert sandbox_api.routes() == ["create"]
    await client.wait_running(AGENT_SID, budget_seconds=30)
    assert sandbox_api.routes() == ["create", "view", "attestation"]
    assert _after_open(sink) == [
        ("sandbox_call", "accept"),
        ("sandbox_call", "outcome"),
        ("sandbox_bound", "event"),
    ]
    (bound,) = records_of(sink.records, "sandbox_bound")
    assert bound == _golden(19)["data"]
    assert AGENT_SID in client.recorder.bound and bindings.sessions == {}
    await client.delete_sandbox(AGENT_SID)  # bound: no sandbox_unadmitted before the delete
    assert [k for k, _ in _after_open(sink)].count("sandbox_unadmitted") == 0


SWAPS = {
    "owner-kind": ({"caller_kind": "password"}, ["caller_kind"]),
    "role": ({"role": "grader"}, ["role"]),
    "run": ({"run_id": "run-other"}, ["run_id"]),
    "trial": ({"trial_id": "t2"}, ["trial_id"]),
    "lifetime": ({"lifetime_max_seconds": 86_400}, ["lifetime"]),
}


def _swapped(name: str) -> dict:
    session = copy.deepcopy(SESSION)
    if name in SWAPS:
        session.update(SWAPS[name][0])
    elif name == "plan":
        session["egress"]["plan_sha256"] = "0" * 64
    elif name == "process":
        session["process"]["requested"]["user"] = "root"
    elif name == "image-digest":
        session["task_image"]["manifest_digest"] = "sha256:" + "1" * 64
    elif name == "build-record":
        session["task_image"]["build_record_sha256"] = "2" * 64
    elif name == "runtime-policy":  # another runtime policy
        session["runtime"]["runtime_policy_sha256"] = "0" * 64
    elif name == "storage-mode":  # the scratch policy, whole and consistent, for a tmpfs image
        policy = ss.RUNTIME_POLICIES["scratch"]
        session["runtime"] = {
            "runtime_policy_sha256": ss.canonical_sha256(policy),
            "storage_mode": "scratch",
            "tmpfs_bytes": policy["storage"]["tmpfs_bytes"],
        }
    elif name == "tmpfs-size":
        session["runtime"]["tmpfs_bytes"] = 16 << 30
    return session


EXPECTED = {name: problems for name, (_, problems) in SWAPS.items()} | {
    "plan": ["plan_sha256", "spec plan"],
    "process": ["process"],
    "image-digest": ["image digest"],
    "build-record": ["build record"],
    "runtime-policy": ["runtime"],
    "storage-mode": ["runtime"],
    "tmpfs-size": ["runtime"],
}


@pytest.mark.parametrize("name", sorted(EXPECTED))
async def test_a_session_that_does_not_bind_is_refused_before_use(name) -> None:
    """A session whose owner kind, role, run, trial, plan, process, lifetime or image differs from
    what the runner created is refused pre-start: ``trial_latch {binding_mismatch, sandbox_id}``,
    then ``sandbox_unadmitted {binding_mismatch}``, no ``sandbox_bound``; the sandbox takes no
    operation and is then deleted."""
    sandbox_api = _runner_api(_swapped(name))
    client, sink, bindings = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    with pytest.raises(BindingRefused) as info:
        await client.wait_running(AGENT_SID, budget_seconds=30)
    assert info.value.problems == EXPECTED[name]
    assert info.value.error_code == "binding_mismatch" and info.value.sandbox_id == AGENT_SID
    assert _after_open(sink) == [
        ("sandbox_call", "accept"),
        ("sandbox_call", "outcome"),
        ("trial_latch", "event"),
        ("sandbox_unadmitted", "event"),
    ]
    (latch,) = records_of(sink.records, "trial_latch")
    assert latch == {
        "trial_id": "t1",
        "reason": "binding_mismatch",
        "logical_call_id": None,
        "sandbox_id": AGENT_SID,
    }
    (unadmitted,) = records_of(sink.records, "sandbox_unadmitted")
    assert (unadmitted["reason"], unadmitted["sandbox_id"]) == ("binding_mismatch", AGENT_SID)
    assert bindings.sessions == {AGENT_SID: ss.session_sha256(_swapped(name))}
    with pytest.raises(rec.RecordError):
        await client.exec(AGENT_SID, ["true"], timeout_seconds=60)
    await client.delete_sandbox(AGENT_SID)
    assert sandbox_api.routes() == ["create", "view", "attestation", "delete"]
    assert _after_open(sink)[-2:] == [("sandbox_call", "accept"), ("sandbox_call", "outcome")]


# --- v3 sessions and run spec v2 ---------------------------------------------------------------

CORPUS_V3 = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3"


def _v3(golden_id: str) -> dict[str, Any]:
    return json.loads((CORPUS_V3 / f"golden/{golden_id}.json").read_text())["view"]


def _v3_case(golden_id: str) -> tuple[dict, dict, str, dict, dict]:
    """A v3 golden's run spec v2, its first trial's task, agent sandbox id and session, and the
    create params the runner recorded for that sandbox."""
    view = _v3(golden_id)
    sid = next(iter(view["sandboxes"]))
    (accept,) = [
        e["record"]["data"]
        for e in view["runner"]["records"]
        if e["record"]["op"] == "sandbox_call"
        and e["record"]["stage"] == "accept"
        and e["record"]["data"]["op"] == "create"
        and e["record"]["data"]["trial_id"] == "t1"
    ]
    return view["spec"], view["spec"]["tasks"][0], sid, view["sandboxes"][sid]["session"], accept


def _v3_problems(golden_id: str, session: dict | None = None, spec: dict | None = None) -> list:
    view = _v3(golden_id)
    golden_spec, task, _, golden_session, accept = _v3_case(golden_id)
    return pre_use_problems(
        golden_session if session is None else session,
        params=accept["params"],
        spec=golden_spec if spec is None else spec,
        trial_id="t1",
        task=task,
        builds=view["builds"],
        imports=view["imports"],
    )


@pytest.mark.parametrize("golden_id, tee", [("GT-01", "tdx"), ("GR-08", "sev-snp")])
def test_a_v3_session_binds_with_runtime_policy_v2(golden_id, tee) -> None:
    """A v3 session's runtime names runtime policy v2, so the pre-use check derives the expected
    block with that policy set; the honest v3 session of each TEE binds under its run spec v2. The
    same block computed from the v1 policies would not."""
    spec, task, _, session, _ = _v3_case(golden_id)
    assert (session["schema"], session["tee_type"]) == (ss.SESSION_SCHEMA_V3, tee)
    assert (spec["schema"], spec["tee_type"]) == (ss.RUN_SPEC_SCHEMA_V8, tee)
    assert binding.runtime_schema(session) == ss.RUNTIME_SCHEMA_V2
    view = _v3(golden_id)
    identity = task["images"]["agent"]
    assert ss.expected_runtime(identity, view["builds"], view["imports"]) == session["runtime"]
    assert (
        ss.expected_runtime(identity, view["builds"], view["imports"], schema=ss.RUNTIME_SCHEMA)
        != session["runtime"]
    )
    assert _v3_problems(golden_id) == []


def _on(session: dict, mode: str) -> dict:
    """The session on the storage ``mode``'s static runtime policy v2."""
    policy = ss.RUNTIME_POLICIES_V2[mode]
    return dict(
        session,
        runtime={
            "runtime_policy_sha256": ss.canonical_sha256(policy),
            "storage_mode": mode,
            "tmpfs_bytes": policy["storage"]["tmpfs_bytes"],
        },
    )


@pytest.mark.parametrize("golden_id", ["GT-01", "GR-08"])
@pytest.mark.parametrize(
    ("storage", "mode", "problems"),
    [
        ({}, "tmpfs", []),  # by the image's size
        ({}, "scratch", ["runtime"]),
        ({"storage_class": "scratch"}, "scratch", []),
        ({"storage_class": "scratch"}, "tmpfs", ["runtime"]),
        ({"storage_class": "disk"}, "scratch", ["runtime"]),
        ({"storage_class": None}, "tmpfs", ["runtime"]),
    ],
)
def test_a_session_binds_on_the_storage_its_task_names(golden_id, storage, mode, problems) -> None:
    """The pre-use check derives the runtime as J5 does: the spec's task's storage class, else the
    image's size; a class the shared module does not know never binds."""
    view = _v3(golden_id)
    spec, task, _, session, accept = _v3_case(golden_id)
    assert session["runtime"]["storage_mode"] == "tmpfs"
    task = dict(task, **storage)
    found = pre_use_problems(
        _on(session, mode),
        params=accept["params"],
        spec=dict(spec, tasks=[task, *spec["tasks"][1:]]),
        trial_id="t1",
        task=task,
        builds=view["builds"],
        imports=view["imports"],
    )
    assert found == problems


def _v1_runtime(session: dict) -> dict:
    policy = ss.RUNTIME_POLICIES["tmpfs"]
    return dict(
        session, runtime=dict(session["runtime"], runtime_policy_sha256=ss.canonical_sha256(policy))
    )


@pytest.mark.parametrize(
    "golden_id, mutate, expected",
    [
        ("GT-01", lambda s, spec: (_v1_runtime(s), spec), ["runtime"]),
        ("GT-01", lambda s, spec: (dict(s, tee_type="sev-snp"), spec), ["tee_type"]),
        ("GR-08", lambda s, spec: (dict(s, tee_type="tdx"), spec), ["tee_type"]),
        ("GR-08", lambda s, spec: (s, dict(spec, tee_type="tdx")), ["tee_type"]),
    ],
    ids=["v1-policy", "tdx-run-snp-td", "snp-run-tdx-td", "snp-td-tdx-spec"],
)
def test_a_v3_session_that_does_not_bind_names_its_check(golden_id, mutate, expected) -> None:
    """Under a run spec v2 the pre-use check also holds J12's rule for the TD: a v3 session whose
    ``tee_type`` is the spec's. A TD in the other TEE, or a v1 session, is refused ``tee_type``
    before use; a v3 session whose runtime names a v1 policy is refused ``runtime``."""
    spec, _, _, session, _ = _v3_case(golden_id)
    session, spec = mutate(copy.deepcopy(session), copy.deepcopy(spec))
    assert _v3_problems(golden_id, session=session, spec=spec) == expected


async def test_a_v3_sandbox_is_bound_as_the_v3_golden_records_it() -> None:
    """On GR-08 (an SEV-SNP run, ``tee: any``): the runner's client binds the
    verified v3 session and appends the golden's ``sandbox_bound`` (record 19) byte for byte;
    the recorder keeps the chain's records in record v3 (the runner session's)."""
    view = _v3("GR-08")
    spec, task, sid, session, accept = _v3_case("GR-08")
    body = {
        "build_ref": task["images"]["agent"]["build_record_sha256"],
        "run": {"run_id": spec["run_id"], "trial_id": "t1", "role": "agent"},
        "egress": spec["egress"]["plans"]["agent"],
        "lifetime_seconds": 7200,
    }
    assert ss.create_view(body) == accept["params"]
    sandbox_api = RunnerApi()
    sandbox_api.ids = [sid]
    sandbox_api.session = lambda _sid, _body: copy.deepcopy(session)
    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink, record_schema=rec.record_schema(view["runner"]["session"]))
    assert recorder.record_schema == ss.RECORD_SCHEMA_V3
    await opened(sink, recorder)
    bindings = Bindings(
        spec=spec,
        runner_sandbox_id=view["runner"]["sandbox_id"],
        builds=view["builds"],
        imports=view["imports"],
    )
    bindings.open_trial("t1", task)
    client = RunnerClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": "synthetic-run-token"},
        transport=sandbox_api.transport(),
        recorder=recorder,
        bindings=bindings,
        max_attempts=1,
    )
    await client.create_sandbox(dict(body), idempotency_key=new_key())
    await client.wait_running(sid, budget_seconds=30)
    (bound,) = records_of(sink.records, "sandbox_bound")
    (golden,) = [e["record"] for e in view["runner"]["records"] if e["record"]["seq"] == 19]
    assert bound == golden["data"]
    assert {r["schema"] for r in recorder.records} == {ss.RECORD_SCHEMA_V3}


async def test_a_runtime_that_cannot_be_established_is_refused_before_use() -> None:
    """Without the task image's build record the expected runtime cannot be
    established, so even GT-01's honest session is refused ``binding_mismatch`` pre-start."""
    sandbox_api = _runner_api()
    client, sink, _ = await _client(sandbox_api, metadata=False)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    with pytest.raises(BindingRefused) as info:
        await client.wait_running(AGENT_SID, budget_seconds=30)
    assert info.value.problems == ["runtime"]
    assert not records_of(sink.records, "sandbox_bound")
    assert [r["reason"] for r in records_of(sink.records, "sandbox_unadmitted")] == [
        "binding_mismatch"
    ]


async def test_a_sandbox_without_a_verified_session_is_refused_before_use() -> None:
    sandbox_api = _runner_api(None)
    client, sink, bindings = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    with pytest.raises(BindingRefused) as info:
        await client.wait_running(AGENT_SID, budget_seconds=30)
    assert info.value.problems == ["no verified session"] and bindings.sessions == {}
    assert [r["reason"] for r in records_of(sink.records, "sandbox_unadmitted")] == [
        "binding_mismatch"
    ]


async def test_with_the_pre_use_check_disabled_the_record_is_m06s_and_j5_and_j2_fail() -> None:
    """Negative control: with the pre-use check disabled the runner binds the swapped
    session and writes exactly M-06's patched record 19; the shared evaluator on M-06's view
    fails J5 and J2 for the trial. With the check (above) that record is never written."""
    mutation = json.loads((CORPUS / "mutations/M-06.json").read_text())
    view = apply_patch(VIEW, mutation["patch"])
    swapped = view["sandboxes"][AGENT_SID]["session"]
    assert swapped["caller_kind"] == "password"
    sandbox_api = _runner_api(swapped)
    client, sink, _ = await _client(sandbox_api, pre_use_check=False)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    await client.wait_running(AGENT_SID, budget_seconds=30)
    (bound,) = records_of(sink.records, "sandbox_bound")
    (patched,) = [
        entry["record"] for entry in view["runner"]["records"] if entry["record"]["seq"] == 19
    ]
    assert bound == patched["data"] and bound != _golden(19)["data"]
    report = ss.crosscheck(view)
    failed = {(r["id"], r["trial_id"]) for r in report["rules"] if r["result"] == "fail"}
    assert {("J5", "t1"), ("J2", "t1")} <= failed and report["state"] == "fail"
    assert pre_use_problems(
        swapped,
        params=ss.create_view(BODY),
        spec=SPEC,
        trial_id="t1",
        task=TASK,
        builds=VIEW["builds"],
        imports=VIEW["imports"],
    ) == ["caller_kind"]


async def test_a_sandbox_that_does_not_reach_running_is_unadmitted_with_the_apis_state() -> None:
    """Right after the wait, ``sandbox_unadmitted {not_running}`` with the
    view's state and error code as received; no session is read."""
    sandbox_api = _runner_api()
    sandbox_api.states[AGENT_SID] = "failed"
    sandbox_api.errors[AGENT_SID] = {"error_code": "attestation_failed", "message": "m"}
    client, sink, _ = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    view = await client.wait_running(AGENT_SID, budget_seconds=30)
    assert view["state"] == "failed" and "attestation" not in sandbox_api.routes()
    (unadmitted,) = records_of(sink.records, "sandbox_unadmitted")
    assert unadmitted == {
        "trial_id": "t1",
        "sandbox_id": AGENT_SID,
        "reason": "not_running",
        "observed_state": "failed",
        "error_code": "attestation_failed",
    }
    await client.delete_sandbox(AGENT_SID)
    assert [r["reason"] for r in records_of(sink.records, "sandbox_unadmitted")] == ["not_running"]


async def test_an_allocated_sandbox_never_admitted_is_abandoned_before_its_delete() -> None:
    """A sandbox with neither ``sandbox_bound`` nor ``sandbox_unadmitted`` gets
    ``sandbox_unadmitted {abandoned}`` immediately before its first delete, once."""
    sandbox_api = _runner_api()
    client, sink, _ = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    await client.delete_sandbox(AGENT_SID)
    assert _after_open(sink)[2:] == [
        ("sandbox_unadmitted", "event"),
        ("sandbox_call", "accept"),
        ("sandbox_call", "outcome"),
    ]
    (unadmitted,) = records_of(sink.records, "sandbox_unadmitted")
    assert (unadmitted["reason"], unadmitted["observed_state"]) == ("abandoned", "starting")
    await client.delete_sandbox(AGENT_SID)
    assert len(records_of(sink.records, "sandbox_unadmitted")) == 1


@pytest.mark.parametrize("refused", ["sandbox_bound", "sandbox_unadmitted"])
async def test_a_sandbox_whose_admission_record_was_not_appended_is_abandoned_before_its_delete(
    refused,
) -> None:
    """sandboxd refuses the admission record (``sandbox_bound`` for a binding
    session, ``sandbox_unadmitted {binding_mismatch}`` for a swapped one), so the sandbox has
    neither record; its delete is still preceded by ``sandbox_unadmitted {abandoned}``."""
    sandbox_api = (
        _runner_api() if refused == "sandbox_bound" else _runner_api(_swapped("owner-kind"))
    )
    client, sink, _ = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    sink.refuse = lambda kind, stage, data: "socket_closed" if kind == refused else None
    with pytest.raises(rec.RecordError):
        await client.wait_running(AGENT_SID, budget_seconds=30)
    sink.refuse = None
    assert not records_of(sink.records, refused)
    await client.delete_sandbox(AGENT_SID)
    reasons = [r["reason"] for r in records_of(sink.records, "sandbox_unadmitted")]
    assert reasons == ["abandoned"]
    assert _after_open(sink)[-3:] == [
        ("sandbox_unadmitted", "event"),
        ("sandbox_call", "accept"),
        ("sandbox_call", "outcome"),
    ]


def _gzipped_archive(secret: str) -> tuple[str, bytes]:
    """A file that fits one plain ``PUT /files`` but whose archive the writer gzips,
    so the secret is not in the body sent."""
    data = secret.encode() + bytes(UPLOAD_BODY_MAX_BYTES - 1024 - len(secret))
    directory, body = write_archive("/app/a.bin", data)
    assert body[:2] == b"\x1f\x8b" and secret.encode() not in body
    return directory, body


SECRET_CALLS = {
    "exec-argv": lambda c, s: c.exec(AGENT_SID, ["echo", s], timeout_seconds=60),
    "exec-env": lambda c, s: c.exec(AGENT_SID, ["env"], timeout_seconds=60, env={"T": s}),
    "process-argv": lambda c, s: c.start_process(AGENT_SID, ["sh", "-c", s], idempotency_key="k"),
    "upload": lambda c, s: c.put_file(AGENT_SID, "/app/a", f"x={s}".encode()),
    "grader-upload": lambda c, s: c.file_put(AGENT_SID, "/tmp/chutes/patch.diff", s.encode()),
    "tar": lambda c, s: c.put_tar(AGENT_SID, "/app", s.encode()),
    "tar-gzip": lambda c, s: c.put_tar(AGENT_SID, "/app", gzip.compress(f"x={s}".encode())),
    "tar-written-gzip": lambda c, s: c.put_tar(AGENT_SID, *_gzipped_archive(s)),
}


@pytest.mark.parametrize("secret", ["key", "credential"])
@pytest.mark.parametrize("call", sorted(SECRET_CALLS))
async def test_a_sandbox_call_carrying_a_run_secret_is_never_sent(call, secret) -> None:
    """The provider key and the run credential never enter a sandbox. An upload,
    or an exec's or process's argv or env, carrying either is refused before its accept:
    ``trial_latch {secret_in_body, sandbox_id}`` and nothing sent."""
    value = {"key": KEY, "credential": CREDENTIAL}[secret]
    sandbox_api = _runner_api()
    client, sink, _ = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    await client.wait_running(AGENT_SID, budget_seconds=30)
    before = list(sink.records)
    with pytest.raises(SecretRefused):
        await SECRET_CALLS[call](client, value)
    assert sandbox_api.routes() == ["create", "view", "attestation"]
    (latch,) = [r for r in sink.records if r not in before]
    assert (latch["op"], latch["data"]["reason"], latch["data"]["sandbox_id"]) == (
        "trial_latch",
        "secret_in_body",
        AGENT_SID,
    )
    assert value not in json.dumps(sink.records)


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (gzip.compress(bytes(2048)), "payload_too_large"),
        (b"\x1f\x8bnot gzip", "invalid_request"),
        (gzip.compress(bytes(100))[:-8], "invalid_request"),
    ],
    ids=["past-the-cap", "not-gzip", "truncated"],
)
async def test_a_tar_body_the_scan_cannot_expand_is_refused_before_it_is_sent(
    monkeypatch, body, code
) -> None:
    """A gzip ``PUT /tar`` body that expands past sandboxd's cap (lowered here to
    1 KiB), or is not whole, valid gzip, is refused before its accept: the secret scan cannot
    read all of it, and sandboxd would refuse it."""
    monkeypatch.setattr(binding, "UPLOAD_EXPANDED_MAX_BYTES", 1024)
    sandbox_api = _runner_api()
    client, sink, _ = await _client(sandbox_api)
    await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    await client.wait_running(AGENT_SID, budget_seconds=30)
    with pytest.raises(ApiError) as info:
        await client.put_tar(AGENT_SID, "/app", body)
    assert info.value.error_code == code
    assert sandbox_api.routes() == ["create", "view", "attestation"]


async def test_api_refused_names_the_runner_td_and_the_refused_outcome() -> None:
    """J7: the sandbox API's refusal of a trial's call (before any TD record) gives the claim one
    ``api_refused`` detail naming the runner TD's sandbox and the refused outcome's seq."""
    sandbox_api = _runner_api()
    sandbox_api.answer("POST", "create", envelope(400, "image_not_allowed"))
    client, sink, _ = await _client(sandbox_api)
    with pytest.raises(ApiError):
        await client.create_sandbox(dict(BODY), idempotency_key=new_key())
    (outcome,) = [r for r in sink.records if r["op"] == "sandbox_call" and r["stage"] == "outcome"]
    assert outcome["data"]["status"] == "refused"
    records = client.recorder.records
    assert api_refused_details(records, "t1", RUNNER_SID) == [
        detail("api", "api_refused", sandbox_id=RUNNER_SID, seq=outcome["seq"])
    ]
    assert api_refused_details(records, "t2", RUNNER_SID) == []


async def test_a_session_threads_appends_reach_the_runs_one_recorder() -> None:
    """``LoopBridge``: a session's own event loop (another thread) appends through the
    run's recorder on the run's loop, in one order."""
    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink)
    await opened(sink, recorder)
    bridge = LoopBridge(recorder, asyncio.get_running_loop())
    loops: list[Any] = []

    async def from_the_session() -> None:
        loops.append(asyncio.get_running_loop())
        await bridge.append(rec.trial_latch(trial_id="t1", reason="budget"))
        assert bridge.records is recorder.records

    thread = threading.Thread(target=lambda: asyncio.run(from_the_session()))
    thread.start()
    while thread.is_alive():
        await asyncio.sleep(0.01)
    assert loops and loops[0] is not asyncio.get_running_loop()
    assert [r["op"] for r in recorder.records] == ["run_open", "trial_latch"]
    assert sink.kinds()[-1] == ("trial_latch", "event")


def test_a_runner_client_records_every_call() -> None:
    with pytest.raises(ValueError):
        RunnerClient(
            "https://sandbox-api.test",
            environ={"CHUTES_SANDBOX_TOKEN": "synthetic"},
            transport=httpx.MockTransport(lambda r: httpx.Response(500)),
            bindings=Bindings(spec=SPEC, runner_sandbox_id=RUNNER_SID),
        )


# --- v4 sessions and run spec v3: the boundary check -------------------------------------------

# The shared shape of each TEE (SHAPES_V4) and the platform of an SNP TD (GR-08's).
SHARED_SHAPE = {"tdx": "c3-standard-8", "sev-snp": "n2d-standard-32"}
SNP_PLATFORM = _v3("GR-08")["sandboxes"][next(iter(_v3("GR-08")["sandboxes"]))]["session"][
    "platform"
]
MEMBER_ID = "5d07508e-f270-4cbe-ab45-c8c5a9a9e766"
ISOLATED_RUN = {"mode": "isolated"}
SHARED_TRIAL = {
    "mode": "shared_vm",
    "scope": "trial",
    "slot_class": "medium",
    "agent_grader_opt_in": True,
}


def _gt02(role: str) -> tuple[dict, dict, str, dict, dict]:
    """GT-02 (a Harbor patch-transfer model run, TDX): its run spec v2, trial t1's task, the
    sandbox id and v3 session of ``role``, and the create params the runner recorded for it."""
    view = _v3("GT-02")
    ((sid, session),) = [
        (sid, entry["session"])
        for sid, entry in view["sandboxes"].items()
        if entry["session"]["role"] == role
    ]
    (params,) = [
        e["record"]["data"]["params"]
        for e in view["runner"]["records"]
        if e["record"]["op"] == "sandbox_call"
        and e["record"]["stage"] == "accept"
        and e["record"]["data"]["op"] == "create"
        and e["record"]["data"]["params"]["run"]["role"] == role
    ]
    return view["spec"], view["spec"]["tasks"][0], sid, session, params


def v4_session(session: dict, *, tee: str = "tdx", shared: dict | None = None) -> dict:
    """A v3 golden TD's session as a v4 image signs it in ``tee``: an isolated VM's on the TEE's
    4-vCPU shape, or with ``shared`` (``scope``, ``slot_class`` and ``index``) slot ``index`` of a
    shared member of the TEE's shared shape, in its run's or trial's trust domain. Every one
    validates as session v4 (``validate_session_v4``)."""
    v4 = copy.deepcopy(session)
    v4["schema"] = ss.SESSION_SCHEMA_V4
    v4["tee_type"] = tee
    if tee == "sev-snp":
        v4["platform"] = copy.deepcopy(SNP_PLATFORM)
    v4["resources"]["storage"]["quota_bytes"] = None
    v4["boundary"] = copy.deepcopy(ss.ISOLATED_BOUNDARY)
    if shared is None:
        return v4
    machine = SHARED_SHAPE[tee]
    row = ss.SHAPES_V4[(tee, machine)]
    slot_class, index, scope = shared["slot_class"], shared["index"], shared["scope"]
    v4["platform"].update(
        machine_type=machine, vcpus=row["vcpus"], mem_total_bytes=row["vcpus"] * 4 * 975 << 20
    )
    parts = (v4["run_id"],) if scope == "run" else (v4["run_id"], v4["trial_id"])
    v4["boundary"] = {
        "member": {
            "cotenants_at_start": index,
            "ledger_head_at_start": {"seq": index, "sha256": "e" * 64},
            "member_id": MEMBER_ID,
            "member_session_sha256": "d" * 64,
        },
        "mode": "shared_vm",
        "slot": ss.slot_block(index, slot_class),
        "trust_domain": {"id": ss.trust_domain_id(scope, *parts), "kind": scope},
    }
    v4["runtime"] = ss.slot_runtime(slot_class)
    first = min(ss.cpuset_cpus(row["app_cpus"])) + 3 * index
    cpus = range(first, first + ss.SLOT_CLASS_CPUS[slot_class])
    v4["resources"] = ss.slot_resources(
        tee,
        machine,
        slot_class,
        cpuset=ss.cpuset_text(cpus),
        scratch_total_bytes=row["scratch_min_bytes"],
    )
    v4["posture"]["uid_map"] = v4["posture"]["gid_map"] = ss.slot_id_map(index)
    return v4


def v3_spec(spec: dict, boundary: dict, *, tee: str = "tdx", agent: str | None = None) -> dict:
    """A golden's run spec v2 as a run spec v3 with ``boundary`` in ``tee``; ``agent`` makes it
    another agent's run (``oracle``: no model and no budget)."""
    v3 = copy.deepcopy(spec)
    v3.update(schema=ss.RUN_SPEC_SCHEMA_V9, boundary=copy.deepcopy(boundary), tee_type=tee)
    if agent is not None:
        v3["agent"] = agent
        if agent == "oracle":
            v3.update(model=None, budget=None)
    return v3


def _gt02_problems(role: str, session: dict, spec: dict, trial_id: str = "t1") -> list[str]:
    golden_spec, task, _, _, params = _gt02(role)
    view = _v3("GT-02")
    return pre_use_problems(
        session,
        params=params,
        spec=spec,
        trial_id=trial_id,
        task=task,
        builds=view["builds"],
        imports=view["imports"],
    )


SHARED_CASES = {
    # (tee, the spec's boundary, its agent (None: the golden's), the session's slot)
    "tdx-trial-model-opted-in": ("tdx", SHARED_TRIAL, None, "trial"),
    "snp-trial-model-opted-in": ("sev-snp", SHARED_TRIAL, None, "trial"),
    "tdx-trial-oracle": ("tdx", dict(SHARED_TRIAL, agent_grader_opt_in=False), "oracle", "trial"),
    "tdx-run-oracle": ("tdx", dict(SHARED_TRIAL, scope="run"), "oracle", "run"),
    "snp-run-oracle-large": (
        "sev-snp",
        dict(SHARED_TRIAL, scope="run", slot_class="large"),
        "oracle",
        "run",
    ),
}


@pytest.mark.parametrize("role", ["agent", "grader"])
@pytest.mark.parametrize("case", sorted(SHARED_CASES))
def test_a_shared_v4_session_binds_under_its_run_spec_v3(case, role) -> None:
    """A TD of a shared run, in a slot of a shared member of its TEE, binds
    when its signed boundary is the spec's: shared, the spec's slot class, a trust domain of the
    spec's scope over the spec's run (and the runner's trial). Its runtime is its slot class's
    runtime policy v3, as J5 derives it for a shared TD."""
    tee, boundary, agent, scope = SHARED_CASES[case]
    golden_spec, _, _, session, _ = _gt02(role)
    shared = {"scope": scope, "slot_class": boundary["slot_class"], "index": 1}
    v4 = v4_session(session, tee=tee, shared=shared)
    assert ss.validate_session_v4(v4) is v4
    spec = v3_spec(golden_spec, boundary, tee=tee, agent=agent)
    assert (
        ss.run_boundary_refusal(
            spec["boundary"], agent=spec["agent"], grading_mode=spec["set"]["grading_mode"]
        )
        is None
    )
    assert binding.session_runtime(v4, {}, spec=spec, builds={}, imports={}) == v4["runtime"]
    # The slot's storage is its class's, whatever storage class the task names.
    classed = {"storage_class": "scratch"}
    found = binding.session_runtime(v4, {}, spec=spec, task=classed, builds={}, imports={})
    assert found == v4["runtime"]
    # A class the shared module does not know, an explicit null included, binds no TD.
    for bad in (None, "disk"):
        task = {"storage_class": bad}
        assert binding.session_runtime(v4, {}, spec=spec, task=task, builds={}, imports={}) is None
    assert _gt02_problems(role, v4, spec) == []


@pytest.mark.parametrize("golden_id, tee", [("GT-01", "tdx"), ("GR-08", "sev-snp")])
def test_an_isolated_v4_session_binds_under_an_isolated_run_spec_v3(golden_id, tee) -> None:
    """An isolated v4 TD keeps runtime policy v2 (its image's storage mode), as a v3 TD does."""
    spec, _, _, session, _ = _v3_case(golden_id)
    v4 = v4_session(session, tee=tee)
    assert ss.validate_session_v4(v4) is v4
    assert binding.runtime_schema(v4) == ss.RUNTIME_SCHEMA_V2
    assert _v3_problems(golden_id, session=v4, spec=v3_spec(spec, ISOLATED_RUN, tee=tee)) == []


def _swap(session: dict, **changes: Any) -> dict:
    out = copy.deepcopy(session)
    for path, value in changes.items():
        node = out
        keys = path.split("__")
        for key in keys[:-1]:
            node = node[key]
        node[keys[-1]] = value
    return out


def _shared_v4(role: str = "agent", **shared: Any) -> dict:
    _, _, _, session, _ = _gt02(role)
    return v4_session(
        session, shared={"scope": "trial", "slot_class": "medium", "index": 1, **shared}
    )


def _isolated_v4(role: str = "agent") -> dict:
    _, _, _, session, _ = _gt02(role)
    return v4_session(session)


def _foreign_domain(*parts: str, kind: str = "trial") -> dict:
    return {"id": ss.trust_domain_id(kind, *parts), "kind": kind}


BOUNDARY_SWAPS = {
    # name: (session, the spec's boundary, the problems)
    "isolated-td-in-a-shared-run": (_isolated_v4, SHARED_TRIAL, ["boundary"]),
    "shared-td-in-an-isolated-run": (_shared_v4, ISOLATED_RUN, ["boundary", "runtime"]),
    "another-slot-class": (
        lambda: _shared_v4(slot_class="small"),
        SHARED_TRIAL,
        ["slot class", "runtime"],
    ),
    "run-domain-in-trial-scope": (lambda: _shared_v4(scope="run"), SHARED_TRIAL, ["trust domain"]),
    "trial-domain-in-run-scope": (
        _shared_v4,
        dict(SHARED_TRIAL, scope="run"),
        ["trust domain"],
    ),
    "another-trials-domain": (
        lambda: _swap(
            _shared_v4(), boundary__trust_domain=_foreign_domain(_gt02("agent")[0]["run_id"], "t2")
        ),
        SHARED_TRIAL,
        ["trust domain"],
    ),
    "another-runs-domain": (
        lambda: _swap(_shared_v4(), boundary__trust_domain=_foreign_domain("run-other", "t1")),
        SHARED_TRIAL,
        ["trust domain"],
    ),
    "a-direct-domain": (
        lambda: _swap(
            _shared_v4(),
            boundary__trust_domain=_foreign_domain(MEMBER_ID, kind="direct"),
        ),
        SHARED_TRIAL,
        ["trust domain"],
    ),
    "shared-label-on-an-isolated-shape": (
        lambda: _swap(_shared_v4(), platform=_isolated_v4()["platform"]),
        SHARED_TRIAL,
        ["boundary"],
    ),
    "isolated-label-on-a-shared-shape": (
        lambda: _swap(_isolated_v4(), platform=_shared_v4()["platform"]),
        ISOLATED_RUN,
        ["boundary"],
    ),
    "isolated-naming-a-slot": (
        lambda: _swap(_isolated_v4(), boundary__slot=ss.slot_block(1, "medium")),
        ISOLATED_RUN,
        ["boundary"],
    ),
    "no-boundary": (
        lambda: {k: v for k, v in _isolated_v4().items() if k != "boundary"},
        ISOLATED_RUN,
        ["boundary"],
    ),
    "v3-session": (lambda: _gt02("agent")[3], ISOLATED_RUN, ["tee_type", "boundary"]),
}


@pytest.mark.parametrize("name", sorted(BOUNDARY_SWAPS))
def test_a_v4_session_whose_boundary_is_not_the_specs_names_its_check(name) -> None:
    """J14 rules 3 and 4 before use: a TD whose signed boundary is not the run spec v3's (its
    mode, its shape's class, its slot class, its trust domain's kind or id) is refused, each
    named; a v3 session under a run spec v3 is refused ``tee_type`` (J12) too."""
    make, boundary, expected = BOUNDARY_SWAPS[name]
    spec = v3_spec(_gt02("agent")[0], boundary)
    assert _gt02_problems("agent", make(), spec) == expected


def test_a_v4_session_under_a_run_spec_v2_is_refused_tee_type() -> None:
    """J12 under a run spec v2: a v3 session; a v4 session is another version."""
    spec = _gt02("agent")[0]
    assert spec["schema"] == ss.RUN_SPEC_SCHEMA_V8
    assert _gt02_problems("agent", _gt02("agent")[3], spec) == []
    assert _gt02_problems("agent", _isolated_v4(), spec) == ["tee_type"]


def test_the_trial_domain_is_the_runners_own_trial() -> None:
    """In trial scope the domain is computed over the trial the runner opened, not the
    session's word for it: a TD bound for t1 whose session and domain name t2 is refused."""
    spec = v3_spec(_gt02("agent")[0], SHARED_TRIAL)
    other = _swap(_shared_v4(), trial_id="t2")
    other["boundary"]["trust_domain"] = _foreign_domain(spec["run_id"], "t2")
    assert _gt02_problems("agent", other, spec) == ["trial_id", "trust domain"]


async def _gt02_client(session: dict, spec: dict) -> tuple[RunnerClient, SyntheticSandboxd, dict]:
    view = _v3("GT-02")
    _, task, sid, _, _ = _gt02("agent")
    sandbox_api = RunnerApi()
    sandbox_api.ids = [sid]
    sandbox_api.session = lambda _sid, _body: copy.deepcopy(session)
    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink, record_schema=ss.RECORD_SCHEMA_V4)
    await opened(sink, recorder)
    bindings = Bindings(
        spec=spec,
        runner_sandbox_id=view["runner"]["sandbox_id"],
        builds=view["builds"],
        imports=view["imports"],
    )
    bindings.open_trial("t1", task)
    client = RunnerClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": "synthetic-run-token"},
        transport=sandbox_api.transport(),
        recorder=recorder,
        bindings=bindings,
        max_attempts=1,
    )
    body = {
        "build_ref": task["images"]["agent"]["build_record_sha256"],
        "run": {"run_id": spec["run_id"], "trial_id": "t1", "role": "agent"},
        "egress": spec["egress"]["plans"]["agent"],
        "lifetime_seconds": 7200,
    }
    assert ss.create_view(body) == _gt02("agent")[4]
    await client.create_sandbox(dict(body), idempotency_key=new_key())
    return client, sink, {"sid": sid, "sandbox_api": sandbox_api}


async def test_a_shared_sandbox_bound_by_its_runner_is_recorded_before_its_first_use() -> None:
    """In a shared run: the runner's client binds the verified shared session
    (``sandbox_bound`` with its session sha256) before any operation; records are record v4."""
    spec = v3_spec(_gt02("agent")[0], SHARED_TRIAL)
    session = _shared_v4()
    client, sink, ctx = await _gt02_client(session, spec)
    await client.wait_running(ctx["sid"], budget_seconds=30)
    (bound,) = records_of(sink.records, "sandbox_bound")
    assert (bound["sandbox_id"], bound["role"]) == (ctx["sid"], "agent")
    assert bound["session_sha256"] == ss.session_sha256(session)
    assert {r["schema"] for r in client.recorder.records} == {ss.RECORD_SCHEMA_V4}


@pytest.mark.parametrize(
    "name", ["another-trials-domain", "shared-td-in-an-isolated-run", "isolated-td-in-a-shared-run"]
)
async def test_a_sandbox_outside_the_specs_boundary_is_refused_before_use(name) -> None:
    """A mismatch is the existing ``binding_mismatch``: ``trial_latch``, then
    ``sandbox_unadmitted``, and the sandbox is refused before its start; it takes no operation
    and is deleted (its delete adds no ``abandoned``)."""
    make, boundary, expected = BOUNDARY_SWAPS[name]
    spec = v3_spec(_gt02("agent")[0], boundary)
    session = make()
    client, sink, ctx = await _gt02_client(session, spec)
    with pytest.raises(BindingRefused) as info:
        await client.wait_running(ctx["sid"], budget_seconds=30)
    assert info.value.problems == expected and info.value.error_code == "binding_mismatch"
    assert not records_of(sink.records, "sandbox_bound")
    (latch,) = records_of(sink.records, "trial_latch")
    assert (latch["reason"], latch["sandbox_id"]) == ("binding_mismatch", ctx["sid"])
    (unadmitted,) = records_of(sink.records, "sandbox_unadmitted")
    assert unadmitted["reason"] == "binding_mismatch"
    assert client.bindings.sessions == {ctx["sid"]: ss.session_sha256(session)}
    with pytest.raises(rec.RecordError):
        await client.exec(ctx["sid"], ["true"], timeout_seconds=60)
    await client.delete_sandbox(ctx["sid"])
    assert ctx["sandbox_api"].routes() == ["create", "view", "attestation", "delete"]
    assert len(records_of(sink.records, "sandbox_unadmitted")) == 1
