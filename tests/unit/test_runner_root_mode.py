"""The runner TD's side of installed-CLI root mode (``chutes_sandboxes_runner.root_mode``): the
spec and runner-session checks, the agent TD's pre-use check (each refusal), the trial's relay
token (minted at the agent TD's binding, joined to every secret scan, placed only in that agent's
Claude Code exec, refused after the trial), the relay's member-network bound, and the runner TD's
version and boundary checks for a root-mode spec. The run is ``tests.fakes.root_mode_run``'s
(GT-02 converted); the sandbox API is faked; every value is a dummy."""

from __future__ import annotations

import asyncio
import copy
import dataclasses
import hashlib
import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import agents, root_mode, td_main
from chutes_sandboxes_runner import records as rec
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.binding import (
    BindingRefused,
    Bindings,
    RunnerClient,
    SecretRefused,
    pre_use_problems,
)

from chutes_sandboxes.client import new_key
from chutes_sandboxes.credentials import HOLDER
from tests.fakes import root_mode_run as rm
from tests.fakes.runner_td import RunnerApi, SyntheticSandboxd, records_of, trial_result
from tests.unit import test_td_main as tdm

pytestmark = pytest.mark.anyio
VIEW = rm.root_mode_run()
SPEC = VIEW["spec"]
RUNNER_SESSION = VIEW["runner"]["session"]
TASK = SPEC["tasks"][0]
TRIAL = "t1"
BY_ROLE = {
    entry["session"]["role"]: (sid, entry["session"]) for sid, entry in VIEW["sandboxes"].items()
}
AGENT_SID, AGENT_SESSION = BY_ROLE["agent"]
GRADER_SID, GRADER_SESSION = BY_ROLE["grader"]


def _params(role: str) -> dict[str, Any]:
    (params,) = [
        e["record"]["data"]["params"]
        for e in VIEW["runner"]["records"]
        if e["record"]["op"] == "sandbox_call"
        and e["record"]["stage"] == "accept"
        and e["record"]["data"]["op"] == "create"
        and e["record"]["data"]["params"]["run"]["role"] == role
    ]
    return params


@pytest.fixture(autouse=True)
def _clear_holder():
    HOLDER.clear()
    yield
    HOLDER.clear()


@dataclasses.dataclass
class State:
    latched: bool = False
    sealed: bool = False


class Gate:
    """The trial's gate as the relay and the admission use it."""

    def __init__(self) -> None:
        self.state = State()
        self.provider = "openrouter"
        self.e2ee = None
        self.secrets: list[str] = []

    def add_secret(self, value: str) -> None:
        self.secrets.append(value)


class Redactor:
    def __init__(self) -> None:
        self.canaries: list[str] = []


def _relay(address: str | None = rm.RELAY["address"]) -> root_mode.RootModeRelay:
    return root_mode.RootModeRelay(
        relay=rl.Relay(model="m/x", source_networks=root_mode.PRIVATE_NETWORKS),
        spec=SPEC,
        session=RUNNER_SESSION,
        agent=agents.CLAUDE_CODE,
        address=address,
        redactor=Redactor(),
    )


def _problems(session: dict, *, spec: dict = SPEC, role: str = "agent", relay=None) -> list[str]:
    return pre_use_problems(
        session,
        params=_params(role),
        spec=spec,
        trial_id=TRIAL,
        task=TASK,
        builds=VIEW["builds"],
        imports=VIEW["imports"],
        variant=_relay() if relay is None else relay,
    )


# ------------------------------------------------------------------ the spec and the runner


def test_a_root_mode_spec_on_the_relays_runner_passes_the_runners_checks() -> None:
    assert root_mode.is_root_spec(SPEC) and root_mode.relay_run(SPEC)
    assert root_mode.spec_problems(SPEC, RUNNER_SESSION) == []
    assert td_main.tee_problems(SPEC, RUNNER_SESSION) == []
    assert td_main.boundary_problems(SPEC, RUNNER_SESSION) == []
    pem = RUNNER_SESSION["keys"]["relay_root_cert_pem"]
    assert root_mode.relay_root_pem(RUNNER_SESSION) == pem


def _spec(**changes: Any) -> dict[str, Any]:
    spec = copy.deepcopy(SPEC)
    for name, value in changes.items():
        if value is None:
            spec.pop(name, None)
        else:
            spec[name] = value
    return spec


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        (_spec(agent="codex"), ["agent"]),
        (_spec(boundary={"mode": "shared_vm"}), ["boundary"]),
        (_spec(tee_type="sev-snp"), ["tee_type"]),
        (_spec(model=None), ["model"]),
        (
            _spec(limits={k: v for k, v in SPEC["limits"].items() if k != "card_mode"}),
            ["card_mode"],
        ),
        (_spec(sandbox_variant="openshell"), ["sandbox_variant"]),
        (_spec(agent_mode="installed_cli"), ["agent_mode"]),
        (_spec(set={**SPEC["set"], "grading_mode": "separate_verifier"}), ["grading_mode"]),
    ],
    ids=["agent", "boundary", "tee", "model", "card-mode", "variant", "mode", "separate-verifier"],
)
def test_each_root_mode_spec_refusal(spec, expected) -> None:
    assert root_mode.spec_problems(spec, RUNNER_SESSION) == expected


def test_a_root_mode_run_graded_by_a_separate_verifier_stops_at_the_runners_checks() -> None:
    """Record v5's ``trial_open`` takes shared and patch-transfer grading only: such a run fails the
    shared rule and root mode's own check before any trial."""
    spec = _spec(set={**SPEC["set"], "grading_mode": "separate_verifier"})
    problems = td_main.boundary_problems(spec, RUNNER_SESSION)
    assert "run spec v5: agent_mode_mismatch" in problems
    assert "root mode: grading_mode" in problems


def test_a_root_mode_spec_needs_the_relays_runner_session() -> None:
    standard = {**RUNNER_SESSION, "schema": ss.SESSION_SCHEMA_V4}
    for name in ("sandbox_variant", "openshell", "oci_runtime"):
        standard.pop(name)
    assert root_mode.spec_problems(SPEC, standard) == ["runner relay"]
    assert td_main.tee_problems(SPEC, standard) == ["spec version"]
    no_root = copy.deepcopy(RUNNER_SESSION)
    del no_root["keys"]["relay_root_cert_pem"]
    assert root_mode.spec_problems(SPEC, no_root) == ["runner relay"]
    assert root_mode.relay_root_pem(no_root) is None


def test_the_relays_runner_runs_no_standard_run_of_v5s_shape() -> None:
    """A v5 runner session takes a run spec v4 (the variant) or a root-mode run only: a standard
    run of v5's shape, the same spec without ``agent_mode``, is refused (its agent is not a
    standard run's agent either)."""
    plain = _spec(agent_mode=None)
    assert not root_mode.is_root_spec(plain)
    assert td_main.tee_problems(plain, RUNNER_SESSION) == ["spec version"]
    assert "run spec v5: agent_not_for_harness" in td_main.boundary_problems(plain, RUNNER_SESSION)
    terminus = _spec(agent_mode=None, agent="terminus-2")
    assert td_main.tee_problems(terminus, RUNNER_SESSION) == ["spec version"]


# ------------------------------------------------------------------ the pre-use check


def test_the_root_mode_agent_td_binds_and_its_grader_binds_as_a_standard_one() -> None:
    assert _problems(AGENT_SESSION) == []
    assert _problems(GRADER_SESSION, role="grader") == []


def _replanned(plan: dict, **session_changes: Any) -> dict:
    session = copy.deepcopy(AGENT_SESSION)
    session["egress"]["plan"] = plan
    session["egress"]["plan_sha256"] = ss.canonical_sha256(plan)
    session.update(session_changes)
    return session


def _no_mode() -> dict:
    session = copy.deepcopy(AGENT_SESSION)
    del session[ss.AGENT_MODE_KEY]
    return session


def _root_plan(relay: dict | None = None, plan: dict | None = None) -> dict:
    return ss.root_mode_agent_plan(plan or rm.spec_plan("agent"), relay or rm.RELAY)


OTHER_RULES = {
    **rm.spec_plan("agent"),
    "agent": {"allow": [{"host": "example.org", "ports": [443]}]},
}
PRE_USE_REFUSALS = {
    "no-agent-mode": (_no_mode, ["agent_mode"]),
    "another-mode": (
        lambda: {**AGENT_SESSION, ss.AGENT_MODE_KEY: "installed_cli"},
        ["agent_mode"],
    ),
    "another-relay-address": (
        lambda: _replanned(_root_plan({**rm.RELAY, "address": "10.0.0.9"})),
        ["plan"],
    ),
    "another-relay-port": (lambda: _replanned(_root_plan({**rm.RELAY, "port": 443})), ["plan"]),
    "other-rules": (lambda: _replanned(_root_plan(plan=OTHER_RULES)), ["plan"]),
    "the-spec-plan-without-the-relay": (lambda: _replanned(rm.spec_plan("agent")), ["plan"]),
    "a-plan-digest-not-the-plans": (
        lambda: {**AGENT_SESSION, "egress": {**AGENT_SESSION["egress"], "plan_sha256": "0" * 64}},
        ["plan"],
    ),
}


@pytest.mark.parametrize("name", sorted(PRE_USE_REFUSALS))
def test_each_pre_use_refusal_of_a_root_mode_agent_td(name) -> None:
    make, expected = PRE_USE_REFUSALS[name]
    assert _problems(make()) == expected


def test_a_relay_without_its_vpc_address_or_a_create_of_another_plan_is_refused() -> None:
    assert _problems(AGENT_SESSION, relay=_relay(address=None)) == ["plan"]
    params = dict(_params("agent"), plan_sha256="0" * 64)
    assert _relay().problems(AGENT_SESSION, params) == ["create plan"]


def test_agent_mode_on_any_other_td_is_refused() -> None:
    """A grader TD of a root-mode run, and an agent TD of a standard run, naming ``agent_mode``."""
    grader = {**GRADER_SESSION, ss.AGENT_MODE_KEY: ss.INSTALLED_CLI_ROOT}
    assert _problems(grader, role="grader") == ["agent_mode"]
    standard = _spec(agent_mode=None, agent="terminus-2")
    plain_agent = _replanned(rm.spec_plan("agent"))
    assert _problems(plain_agent, spec=standard) == ["agent_mode"]
    del plain_agent[ss.AGENT_MODE_KEY]
    assert _problems(plain_agent, spec=standard) == []


def test_without_the_runs_relay_a_root_mode_agent_td_never_binds() -> None:
    problems = pre_use_problems(
        AGENT_SESSION,
        params=_params("agent"),
        spec=SPEC,
        trial_id=TRIAL,
        task=TASK,
        builds=VIEW["builds"],
        imports=VIEW["imports"],
        variant=None,
    )
    assert problems == ["relay"]


# ------------------------------------------------------------------ the trial's token


async def _admitted(relay: root_mode.RootModeRelay, gate: Any, bindings: Bindings) -> list[str]:
    return await relay.admit(
        None, trial_id=TRIAL, sandbox_id=AGENT_SID, view={}, gate=gate, bindings=bindings
    )


async def test_the_trials_token_is_minted_registered_and_served_at_admission() -> None:
    relay, gate, bindings = _relay(), Gate(), Bindings(spec=SPEC, runner_sandbox_id="r")
    assert await _admitted(relay, gate, bindings) == []
    ((trial, token),) = relay.tokens.values()
    assert trial == TRIAL and len(token) >= 43 and relay.relay.serves(TRIAL)
    # It joins every secret scan before anything else sees it.
    assert token in HOLDER.registered_secrets()
    assert relay.redactor.canaries == [token] and gate.secrets == [token]
    assert token.encode() in bindings.secrets
    # The relay admits it by x-api-key, where Claude Code sends ANTHROPIC_API_KEY.
    assert relay.relay.admits({"x-api-key": token})
    assert root_mode.TOKEN_ENV == "ANTHROPIC_API_KEY"
    # One token, one agent sandbox, per trial.
    again = await relay.admit(
        None, trial_id=TRIAL, sandbox_id="other", view={}, gate=gate, bindings=bindings
    )
    assert again == ["relay token"]


async def test_no_token_without_the_trials_gate_or_the_relays_address() -> None:
    bindings = Bindings(spec=SPEC, runner_sandbox_id="r")
    assert await _admitted(_relay(), None, bindings) == ["relay token"]
    assert await _admitted(_relay(address=None), Gate(), bindings) == ["relay token"]
    assert HOLDER.registered_secrets() == []


async def test_the_token_goes_only_into_its_agents_placeholder_while_the_trial_is_open() -> None:
    relay, gate = _relay(), Gate()
    await _admitted(relay, gate, Bindings(spec=SPEC, runner_sandbox_id="r"))
    ((_, token),) = relay.tokens.values()
    env = {root_mode.TOKEN_ENV: root_mode.TOKEN_PLACEHOLDER, "A": "b"}
    assert relay.place_token(AGENT_SID, env) == {root_mode.TOKEN_ENV: token, "A": "b"}
    # Another sandbox (the trial's grader), another value or no placeholder: unchanged.
    assert relay.place_token(GRADER_SID, env) == env
    assert relay.place_token(AGENT_SID, {root_mode.TOKEN_ENV: "x"}) == {root_mode.TOKEN_ENV: "x"}
    other = {"OTHER": root_mode.TOKEN_PLACEHOLDER}
    assert relay.place_token(AGENT_SID, other) == other
    assert relay.place_token(AGENT_SID, None) is None
    # The gate sealed (the agent phase ended) or latched: never placed again.
    gate.state.sealed = True
    assert relay.place_token(AGENT_SID, env) == env
    gate.state.sealed, gate.state.latched = False, True
    assert relay.place_token(AGENT_SID, env) == env
    gate.state.latched = False
    # The trial's end: the relay refuses its token and it is dropped.
    await relay.end_trial(TRIAL)
    assert relay.tokens == {} and relay.place_token(AGENT_SID, env) == env
    response = await relay.relay.handle(
        "POST", "/v1/messages", {"x-api-key": token}, b'{"model":"m","messages":[]}'
    )
    assert response.status == 403


def test_the_relay_takes_connections_from_the_member_network_only() -> None:
    relay = rl.Relay(model="m/x", source_networks=root_mode.PRIVATE_NETWORKS)
    for source in ("10.128.0.9", "192.168.4.2", "172.20.0.3"):
        assert relay.accept(source) is not None
    for source in ("8.8.8.8", "100.64.0.1", "127.0.0.1", None, "not-an-address", "::1"):
        assert relay.accept(source) is None
    # The variant's relay keeps taking any peer.
    assert rl.Relay(model="m/x").accept("8.8.8.8") is not None


# ------------------------------------------------------------------ through the run's client


def _exec_answer(seen: list[dict[str, Any]]):
    empty = hashlib.sha256(b"").hexdigest()

    def answer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        return httpx.Response(
            200,
            json={
                "exec_id": body["exec_id"],
                "exit_code": 0,
                "signal": None,
                "timed_out": False,
                "output_limit_exceeded": False,
                "stdout": "",
                "stderr": "",
                "stdout_sha256": empty,
                "stderr_sha256": empty,
                "stdout_bytes_total": 0,
                "stderr_bytes_total": 0,
                "stdout_truncated": False,
                "stderr_truncated": False,
                "records": {"accept_seq": 5, "outcome_seq": 6},
            },
        )

    return answer


async def _bound_client(*, session: dict = AGENT_SESSION):
    """The run's recording client with the root-mode relay and the agent TD's create (the spec's
    agent plan and ``agent_mode``), not yet bound."""
    sandbox_api = RunnerApi()
    sandbox_api.ids = [AGENT_SID]
    sandbox_api.session = lambda _sid, _body: copy.deepcopy(session)
    sink = SyntheticSandboxd()
    recorder = rec.Recorder(sink, record_schema=ss.RECORD_SCHEMA_V5)
    await recorder.append(
        rec.run_open(
            run_id=SPEC["run_id"],
            run_spec_sha256=ss.canonical_sha256(SPEC),
            version="0.0.0",
            commit="c" * 40,
            harness="harbor",
            agent="claude-code",
            provider=SPEC["model"]["provider"],
            model=SPEC["model"]["model"],
            claim_sent_ns=1_000,
            claim_received_ns=2_000,
        )
    )
    bindings = Bindings(
        spec=SPEC,
        runner_sandbox_id=VIEW["runner"]["sandbox_id"],
        builds=VIEW["builds"],
        imports=VIEW["imports"],
    )
    relay, gate = _relay(), Gate()
    bindings.variant = relay
    bindings.open_trial(TRIAL, TASK, gate=gate)
    client = RunnerClient(
        "https://sandbox-api.test",
        environ={"CHUTES_SANDBOX_TOKEN": "synthetic-run-token"},
        transport=sandbox_api.transport(),
        recorder=recorder,
        bindings=bindings,
        max_attempts=1,
    )
    body = {
        "build_ref": TASK["images"]["agent"]["build_record_sha256"],
        "run": {"run_id": SPEC["run_id"], "trial_id": TRIAL, "role": "agent"},
        "egress": SPEC["egress"]["plans"]["agent"],
        "lifetime_seconds": 7200,
        "agent_mode": ss.INSTALLED_CLI_ROOT,
    }
    assert ss.create_view(body) == _params("agent")
    await client.create_sandbox(body, idempotency_key=new_key())
    assert sandbox_api.creates[AGENT_SID]["agent_mode"] == ss.INSTALLED_CLI_ROOT
    return client, sink, sandbox_api, relay, gate


async def test_the_agent_td_binds_with_its_token_served_and_only_its_cli_exec_carries_it() -> None:
    client, sink, sandbox_api, relay, gate = await _bound_client()
    await client.wait_running(AGENT_SID, budget_seconds=30)
    (bound,) = records_of(sink.records, "sandbox_bound")
    assert bound["session_sha256"] == ss.session_sha256(AGENT_SESSION)
    assert bound["plan_sha256"] == AGENT_SESSION["egress"]["plan_sha256"]
    assert relay.relay.serves(TRIAL)
    ((_, token),) = relay.tokens.values()
    seen: list[dict[str, Any]] = []
    sandbox_api.answer("POST", "exec", _exec_answer(seen), _exec_answer(seen))
    placeholder = {root_mode.TOKEN_ENV: root_mode.TOKEN_PLACEHOLDER, "IS_SANDBOX": "1"}
    argv = ["bash", "-c", "claude"]
    await client.exec(AGENT_SID, argv, timeout_seconds=60, env=placeholder, user="root")
    # Sent: the token in the env of that exec, which the run's accept records by names and digest.
    (sent,) = seen
    assert sent["env"] == {root_mode.TOKEN_ENV: token, "IS_SANDBOX": "1"}
    assert sent["user"] == "root" and token not in json.dumps(sent["argv"])
    (accept,) = [r for r in records_of(sink.records, "sandbox_call", "accept") if r["op"] == "exec"]
    assert accept["params"]["env_names"] == ["ANTHROPIC_API_KEY", "IS_SANDBOX"]
    assert accept["params"]["env_sha256"] == ss.env_sha256(sent["env"])
    # Never in a record, nor in another exec of the same sandbox.
    assert token not in json.dumps(sink.records)
    await client.exec(AGENT_SID, ["true"], timeout_seconds=60, env={"A": "b"})
    assert seen[1]["env"] == {"A": "b"}
    # After the agent phase (the gate sealed) the placeholder stays a placeholder.
    gate.state.sealed = True
    sandbox_api.answer("POST", "exec", _exec_answer(seen))
    await client.exec(AGENT_SID, argv, timeout_seconds=60, env=placeholder)
    assert seen[2]["env"] == placeholder


TOKEN_CALLS = {
    "argv": lambda c, t: c.exec(AGENT_SID, ["echo", t], timeout_seconds=60),
    "env": lambda c, t: c.exec(AGENT_SID, ["env"], timeout_seconds=60, env={"T": t}),
    "env-as-the-key": lambda c, t: c.exec(
        AGENT_SID, ["env"], timeout_seconds=60, env={root_mode.TOKEN_ENV: t}
    ),
    "upload": lambda c, t: c.put_file(AGENT_SID, "/app/a", f"x={t}".encode()),
    "file-put": lambda c, t: c.file_put(AGENT_SID, "/tmp/chutes/patch.diff", t.encode()),
    "process": lambda c, t: c.start_process(AGENT_SID, ["sh", "-c", t], idempotency_key="k"),
}


@pytest.mark.parametrize("name", sorted(TOKEN_CALLS))
async def test_a_sandbox_call_carrying_the_trials_token_is_never_sent(name) -> None:
    """Anywhere but its placeholder the token is a run secret: refused before its accept with
    ``trial_latch {secret_in_body}``, nothing sent."""
    client, sink, sandbox_api, relay, _gate = await _bound_client()
    await client.wait_running(AGENT_SID, budget_seconds=30)
    ((_, token),) = relay.tokens.values()
    before = list(sink.records)
    with pytest.raises(SecretRefused):
        await TOKEN_CALLS[name](client, token)
    assert sandbox_api.routes() == ["create", "view", "attestation"]
    (latch,) = [r for r in sink.records if r not in before]
    assert (latch["op"], latch["data"]["reason"]) == ("trial_latch", "secret_in_body")
    assert token not in json.dumps(sink.records)


async def test_a_root_mode_agent_td_that_does_not_bind_gets_no_token() -> None:
    client, sink, _sandbox_api, relay, _gate = await _bound_client(session=_no_mode())
    with pytest.raises(BindingRefused) as info:
        await client.wait_running(AGENT_SID, budget_seconds=30)
    assert info.value.problems == ["agent_mode"]
    assert relay.tokens == {} and not relay.relay.serves(TRIAL)
    assert HOLDER.registered_secrets() == []
    assert not records_of(sink.records, "sandbox_bound")


# ------------------------------------------------------------------ the runner TD's life


def _root_spec(spec: dict) -> None:
    """``make_td``'s run spec v6 as the sandbox API signs a root-mode run: Claude Code, the
    agent mode, a card-mode run, on an OpenRouter model (these runs are about the relay)."""
    from chutes_sandboxes_runner.results import validate_run_spec

    spec.update(agent="claude-code", agent_mode=ss.INSTALLED_CLI_ROOT)
    spec["limits"].update(card_mode=True, call_deadline_seconds=1_800)
    spec["model"]["provider"] = "openrouter"
    validate_run_spec(spec)


async def _root_td(tmp_path, *, with_root: bool = True, runner=None):
    root, material = tdm._relay_material()
    td = await tdm.make_td(
        tmp_path,
        golden="GT-01",
        corpus="v5",
        spec_edit=_root_spec,
        session_edit=tdm._variant_runner(root if with_root else "no relay root"),
        runner=runner,
    )
    td.sink.handover_doc["relay"] = material
    td.env.relay_listen = ("127.0.0.1", 0)
    return td, root


async def test_the_relays_runner_serves_a_root_mode_run_through_its_relay(
    tmp_path, monkeypatch
) -> None:
    """A v5 runner session takes the root-mode run spec v6, starts the relay with the handover's
    material before any trial, with root mode's options (private addresses only, each token bound
    to its first address, a trial's own token redacted), and gives each trial the relay root to
    trust; the chain is record v5 and the relay is closed with the run."""
    made = tdm._spying_recorder(monkeypatch)
    held: dict[str, Any] = {}

    async def runner(ctx):
        held["relay"] = ctx.client.bindings.variant
        held["pem"] = ctx.config.get("relay_root_pem")
        held["card"] = (ctx.card_mode, ctx.call_deadline)
        return trial_result(ctx, "failed")

    td, root = await _root_td(tmp_path, runner=runner)
    result = await asyncio.wait_for(td.start(), 30)
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("completed", None)
    assert result.finish_status == "completed" and "trial_open" in td.kinds()
    relay = held["relay"]
    assert isinstance(relay, root_mode.RootModeRelay) and relay.issuer_spki_sha256 == root.spki
    assert relay.relay.source_networks == tuple(root_mode.PRIVATE_NETWORKS)
    assert relay.relay.bind_token_source and relay.relay.redact_own_token
    assert held["pem"] == root.pem and held["card"] == (True, 1800.0)
    assert not relay.server.is_serving()
    (recorder,) = made
    assert {r["schema"] for r in recorder.records} == {ss.RECORD_SCHEMA_V5}
    run_open = next(r for r in recorder.records if r["op"] == "run_open")
    assert run_open["data"]["agent"] == "claude-code"


async def test_a_root_mode_run_on_a_runner_naming_no_relay_root_stops_before_any_trial(
    tmp_path,
) -> None:
    """The relay's runner session names no relay root: the run stops ``spec_mismatch`` before any
    trial (``root_mode.spec_problems``' runner check); no relay starts."""
    td, _root = await _root_td(tmp_path, with_root=False)
    await asyncio.wait_for(td.start(), 30)
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")
    assert "trial_open" not in td.kinds()
