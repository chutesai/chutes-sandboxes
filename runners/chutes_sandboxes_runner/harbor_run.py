"""The hosted Harbor runner.

Per trial: copy the materialized task; refuse multi-step tasks, a separate verifier outside a
``separate_verifier`` set, and installed agents before any create; rewrite network fields only;
create the grader first for patch transfer; build the ``TrialConfig`` (Terminus-2 through the
gate, ``ChutesEnvironment`` with the hosted plan, ``PatchTransferVerifier`` for SWE-bench
Verified); run ``Trial`` directly (no job retry); delete every sandbox; build the SL-05 result.

**Harbor 0.25.0** (envs/harbor). The hosted sets' grading modes are ``shared``,
``patch_transfer`` and ``separate_verifier`` (run spec v5): a
single-step task with Harbor's separate verifier runs Harbor's own separate path. The agent
sandbox runs the agent and the task's ``[[verifier.collect]]`` hooks (Harbor's recorded execs),
Harbor collects the declared artifacts (``GET /stat`` checks, then the downloads) and the agent
sandbox is deleted; the grader starts from the task's ``grader_ready`` (its verifier image, which
holds the tests) with the spec's grader plan, receives exactly the downloaded bytes and runs the
tests. The trial result (v2) lists each artifact transfer and binds the verdict to the grader's
reward file. Multi-step tasks, which direct use runs, stay refused.

**The function-calling agent** (``tool_agent``, ``FUNCTION_AGENTS``): ``automationbench-api``
is given to Harbor by import path with the set's baked system prompt and tools, which are checked
against the task's metadata before any create (a mismatch refuses the trial); a set whose grading
mode is not ``shared`` is refused before any create.

**An installed agent CLI** (the OpenShell variant; ``installed_cli``): a variant run's trial
(``claude-code`` or ``codex``) gives Harbor the driver's class by import path, with the relay's
URL and the run's model (``installed_cli.agent_kwargs``), creates its agent sandbox with the run
spec's agent plan as the create's egress plan, and is graded in its agent's TD after the grade
handoff: a set whose grading mode is not ``shared`` is refused before any create.

**Installed-CLI root mode** (``root_mode``; ``HarborTrialSpec.agent_mode``): the trial is the
standard path (its plans, its grader for patch transfer, the set's grading mode) with Claude Code
as its agent, given to Harbor by import path (``installed_cli.ROOT_IMPORT_PATHS``), and its agent
sandbox's create names ``agent_mode`` and posts the spec's agent plan (the sandbox's plan is then
that plan with the relay, which the pre-use check holds it to). A grader's create never does. A set
graded by a separate verifier is refused before any create (``root_mode.GRADING_MODES``).

**In the runner TD** the trial's client is the run's recording client
(``binding.RunnerClient``): the agent environment is ``RunnerEnvironment``, which takes that client
from ``RUN_CLIENT`` instead of building its own, so every operation of the trial (the grader's
too) is recorded and bound; ``model_calls`` comes from the chain's records (J7) and a
refused operation adds ``api_refused`` naming the runner TD and the refused outcome's seq.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import re
import shutil
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from chutes_sandboxes import plans
from chutes_sandboxes.archives import ArchiveRefused, check_tree_links
from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.catalog import SEPARATE_VERIFIER, ImageSource, create_fields
from chutes_sandboxes.client import (
    ApiError,
    SandboxClient,
    TransportFailure,
    create_outcome_unknown,
    new_key,
)
from chutes_sandboxes.errors import UNSET, ChutesRequestError
from chutes_sandboxes.harbor import (
    ARTIFACTS_UNBOUND,
    DEFER_DELETE,
    ChutesEnvironment,
    deletes_deferred,
)
from chutes_sandboxes.harbor_install import (
    INSTALL_EVIDENCE_EXEMPT_SETS,
    InstallRefused,
    InstallStep,
    install_script,
    install_step,
)
from chutes_sandboxes.lifecycle import shielded
from chutes_sandboxes_runner import budgets
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner.results import (
    ClaimInputs,
    build_result,
    compute_claim,
    detail,
    model_calls_aggregate,
    unstarted_kind,
    utc_now,
)

FINALIZE_ALLOWANCE_SEC = 600
# Harbor records these during the agent phase and still runs the verifier; its own job
# statistics count the resulting reward, so the claim does too. Any other recorded
# exception (raised in or after verification, or ending the trial) fails the claim.
AGENT_PHASE_TOLERATED = frozenset({"AgentTimeoutError", "NonZeroAgentExitCodeError"})
START_BUDGET_SEC = 1200
LIFETIME_SLACK_SEC = 900
MAX_LIFETIME = 86400
TERMINUS_SETUP_SEC = 360  # hb:agents/base.py:59
ALLOWED_AGENTS = frozenset({"terminus-2", "automationbench-api"})
# Harbor agents of this runner a set may name (the set's ``agents``), given to Harbor by
# import path as the installed CLIs are (``installed_cli.IMPORT_PATHS``): the function-calling
# agent (``tool_agent``). Its trial grades in its agent's sandbox (``shared``).
FUNCTION_AGENTS = {"automationbench-api": "chutes_sandboxes_runner.tool_agent:AutomationBenchApi"}
# mini-swe-agent's own agent loop in the runner TD (``mini_agent``), by import path: Harbor's own
# ``mini-swe-agent`` agent (its name wins over an import path) installs the CLI in the task's
# sandbox and calls the model from there. Its trial is a patch transfer whose patch is the agent's
# submission (``PatchTransferVerifier(patch_source="submission")``).
MINI_AGENTS = {"mini-swe-agent": "chutes_sandboxes_runner.mini_agent:MiniSweAgent"}
PATCH_TRANSFER_SETS = frozenset({"swebench-verified"})
_SECTION = re.compile(r"^\s*\[\s*([A-Za-z0-9_.\-\"]+)\s*\]\s*(#.*)?$")
_NETWORK_KEYS = ("network_mode", "allowed_hosts", "allow_internet")
# The verifier's per-test reports the runner stores (``RunnerEnvironment``): Terminal-Bench's CTRF
# file and the SWE-bench harness's report, both written to the verifier directory; and the size
# the sandbox API stores a file_get body up to (chutes-api ``operations.STORED_FILE_GET_LIMIT``).
TEST_REPORTS = ("ctrf.json", "report.json")
TEST_REPORT_MAX_BYTES = 1024 * 1024


class TaskRefused(ChutesRequestError):
    pass


# The run's recording client for the trial running in this context.
RUN_CLIENT: contextvars.ContextVar[SandboxClient | None] = contextvars.ContextVar(
    "chutes_runner_client", default=None
)
RUNNER_ENVIRONMENT = "chutes_sandboxes_runner.harbor_run:RunnerEnvironment"


class RunnerEnvironment(ChutesEnvironment):
    """``ChutesEnvironment`` on the run's recording client (``RUN_CLIENT``).

    It also reads the verifier's per-test report files after the reward file is bound
    (``ChutesEnvironment.test_reports`` = ``TEST_REPORTS``: Terminal-Bench's ``ctrf.json``, the
    SWE-bench harness's ``report.json``), each by ``file_get`` only when it is a file of at most
    ``TEST_REPORT_MAX_BYTES``: the sandbox API stores a ``file_get`` body of that size, while the
    verifier directory's archive is kept as a digest only, so the run view's Grading tab can show
    per-test results. A patch
    transfer's grader environment takes the setting from this one. The files decide nothing:
    the reward stays the bound file's."""

    test_reports = TEST_REPORTS
    test_report_max_bytes = TEST_REPORT_MAX_BYTES

    def _client_or_new(self) -> SandboxClient:
        client = RUN_CLIENT.get()
        if client is None:
            return super()._client_or_new()
        self._client = client
        return client


def trial_model_calls(client: SandboxClient, gate: Any, trial_id: str) -> dict[str, Any]:
    """SL-05's ``model_calls`` from the runner chain's records (J7): the gate's (the run's one
    recorder), else the client's (an oracle run), else the empty aggregate of a console
    (seeding) trial."""
    if gate is not None:
        return gate.model_calls(trial_id)
    recorder = client.recorder
    if recorder is not None:
        return ss.model_calls_aggregate(recorder.records, trial_id)
    return model_calls_aggregate("none", "", [])


def refused_details(client: SandboxClient, trial_id: str) -> list[dict[str, Any]]:
    """The ``api_refused`` details of a trial in the runner TD (none in direct use)."""
    bindings = getattr(client, "bindings", None)
    recorder = client.recorder
    if bindings is None or recorder is None:
        return []
    from chutes_sandboxes_runner.binding import api_refused_details

    return api_refused_details(recorder.records, trial_id, bindings.runner_sandbox_id)


# ------------------------------------------------------------------------- network rewrite


def _section_bounds(lines: list[str], name: str) -> tuple[int, int] | None:
    start = None
    for index, line in enumerate(lines):
        match = _SECTION.match(line)
        if match:
            if start is not None:
                return start, index
            if match.group(1) == name:
                start = index
    return (start, len(lines)) if start is not None else None


def _strip_keys(lines: list[str], start: int, end: int) -> list[str]:
    body = lines[start + 1 : end]
    out: list[str] = []
    skipping_array = False
    for line in body:
        stripped = line.strip()
        if skipping_array:
            if "]" in stripped:
                skipping_array = False
            continue
        key = stripped.split("=", 1)[0].strip() if "=" in stripped else ""
        if key in _NETWORK_KEYS:
            value = stripped.split("=", 1)[1]
            if value.count("[") > value.count("]"):
                skipping_array = True
            continue
        out.append(line)
    return out


def _toml_list(hosts: list[str]) -> str:
    return "[" + ", ".join('"' + h.replace('"', "") + '"' for h in hosts) + "]"


def _network_lines(run_allow: list[dict[str, Any]]) -> list[str]:
    """``R`` as Harbor's network fields: ``public`` with a ``*`` rule, else ``allowlist`` of its
    hosts (``[]`` included)."""
    if any(rule["host"] == "*" for rule in run_allow):
        return ['network_mode = "public"\n']
    hosts = list(dict.fromkeys(rule["host"] for rule in run_allow))
    return ['network_mode = "allowlist"\n', f"allowed_hosts = {_toml_list(hosts)}\n"]


def rewrite_network(
    task_toml: str, run_allow: list[dict[str, Any]], *, separate_verifier: bool = False
) -> str:
    """Rewrite each complete network-policy pair. Only network
    fields change; everything else keeps its bytes.

    A separate verifier's task (``separate_verifier``) also gives Harbor's verifier phase the
    grader's test-run network (``plans.hosted_plan``: ``R``, or ``no-network`` for an empty
    ``R``) and its ``[verifier.environment]``, when the task has one, ``no-network``: Harbor then
    sets the verifier phase exactly once, around the test run, when the grader plan has a setup
    phase, and never when it has none (``ChutesEnvironment._compile_hosted_verifier``)."""
    agent_lines = _network_lines(run_allow)
    verifier_lines = ['network_mode = "no-network"\n']
    if separate_verifier and run_allow:
        verifier_lines = _network_lines(run_allow)
    wanted = {
        "environment": ['network_mode = "no-network"\n'],
        "agent": agent_lines,
        "verifier": verifier_lines,
    }
    lines = task_toml.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    for name, new in wanted.items():
        bounds = _section_bounds(lines, name)
        if bounds is None:
            lines += ["\n", f"[{name}]\n", *new]
            continue
        start, end = bounds
        lines = lines[: start + 1] + new + _strip_keys(lines, start, end) + lines[end:]
    if separate_verifier and (bounds := _section_bounds(lines, "verifier.environment")):
        start, end = bounds
        lines = (
            lines[: start + 1]
            + ['network_mode = "no-network"\n']
            + _strip_keys(lines, start, end)
            + lines[end:]
        )
    text = "".join(lines)
    parsed = tomllib.loads(text)
    expected_agent = "public" if agent_lines[0].endswith('"public"\n') else "allowlist"
    expected_verifier = verifier_lines[0].split('"')[1]
    verifier = parsed.get("verifier", {})
    if (
        parsed.get("environment", {}).get("network_mode") != "no-network"
        or parsed.get("agent", {}).get("network_mode") != expected_agent
        or verifier.get("network_mode") != expected_verifier
        or (
            separate_verifier
            and "environment" in verifier
            and verifier["environment"].get("network_mode") != "no-network"
        )
    ):
        raise TaskRefused("task_unsupported", "the task's network fields cannot be rewritten")
    return text


# ----------------------------------------------------------------------- budgets and lifetime


def grader_start_budget(
    create_seconds: float, phases: Mapping[str, Any] = budgets.PHASE_BUDGETS
) -> float:
    """A patch-transfer grader's running wait after a create that took ``create_seconds``:
    ``START_BUDGET_SEC`` (g), less what the create took past its own budget (the capacity wait c
    and the create request r), so the grader's create and start stay within c + r + g, the trial
    budget's share for them (``budgets.task_budget``). A card_mode run's longer capacity wait
    (``budgets.CARD_CAPACITY_WAIT_SECONDS``) takes what it waits past c from this running wait,
    never from the trial's other budgets; a create within c + r leaves it whole."""
    over = max(0.0, create_seconds - (phases["capacity_wait"] + phases["create_request"]))
    return float(START_BUDGET_SEC) - over


def build_timeout_multiplier(build_timeout_sec: float) -> float:
    """The start budget covers the sandbox API's create deadline, the 900 s TD start and
    upload."""
    return max(1.0, START_BUDGET_SEC / float(build_timeout_sec))


def lifetime_seconds(
    *,
    build_timeout_sec: float,
    agent_timeout_sec: float,
    verifier_timeout_sec: float,
    setup_timeout_sec: float = TERMINUS_SETUP_SEC,
) -> int:
    """The sandbox lifetime: min(86400, S + T_setup + T_agent + T_verifier + 900);
    S = max(1200, build); T_verifier is the overridden value (task + 600)."""
    start = max(START_BUDGET_SEC, build_timeout_sec * build_timeout_multiplier(build_timeout_sec))
    total = (
        start + setup_timeout_sec + agent_timeout_sec + verifier_timeout_sec + LIFETIME_SLACK_SEC
    )
    return int(min(MAX_LIFETIME, total))


def verifier_override_sec(task_verifier_timeout: float, *, install_check: bool) -> float:
    """The verifier override Harbor gets, from which the grader's lifetime follows: the task's
    verifier timeout + FINALIZE_ALLOWANCE_SEC, plus one more verifier timeout when the grader
    install exec runs, so test.sh keeps its whole timeout after it."""
    extra = task_verifier_timeout if install_check else 0.0
    return task_verifier_timeout + FINALIZE_ALLOWANCE_SEC + extra


def separate_grader_plan(run_allow: list[dict[str, Any]]) -> dict[str, Any]:
    """A separate verifier's grader plan for ``R`` (``plans.hosted_plan``), which the run spec's
    ``egress.plans.grader`` must be."""
    return plans.hosted_plan("harbor", "grader", SEPARATE_VERIFIER, run_allow)


def unsent_artifacts(env: Any, transfers: list[dict[str, Any]]) -> str | None:
    """Why a separate verifier's trial cannot be scored on its artifacts (the shared module's
    J16 holds a scored trial's grader to every artifact download of its agent sandbox, at least
    one), or None: no artifact reached the grader (the agent removed or replaced its artifacts,
    or a download failed), or one the agent sandbox downloaded during the collection was not sent.
    The message names ``artifacts_unbound``."""
    if not transfers:
        return f"{ARTIFACTS_UNBOUND}: no artifact reached the grader"
    sent = {(item["path"], item["sha256"], item["bytes"]) for item in transfers}
    collected = getattr(env, "_collected", None) or {}
    missing = sorted(
        path
        for path, kept in collected.items()
        if (path, kept["sha256"], kept["bytes"]) not in sent
    )
    if missing:
        return f"{ARTIFACTS_UNBOUND}: {missing[0]} did not reach the grader"
    return None


def separate_verifier_kwargs(
    spec: HarborTrialSpec, build_timeout_sec: float, verifier_timeout_sec: float
) -> dict[str, Any]:
    """The environment kwargs of a separate verifier's trial (Harbor builds the verifier's
    environment with the agent environment's kwargs): the grader's image, the task's
    ``grader_ready`` (``verifier_build_ref``, or ``verifier_image`` for an import), its plan
    (the spec's grader plan) and its lifetime (its start, uploads and tests: ``lifetime_seconds``
    without an agent phase or setup)."""
    grader = spec.images.get("grader")
    assert grader is not None
    fields = create_fields(grader)
    out: dict[str, Any] = {
        "verifier_egress_plan": copy.deepcopy(spec.grader_plan),
        "verifier_lifetime_seconds": lifetime_seconds(
            build_timeout_sec=build_timeout_sec,
            agent_timeout_sec=0,
            verifier_timeout_sec=verifier_timeout_sec,
            setup_timeout_sec=0,
        ),
    }
    if "build_ref" in fields:
        out["verifier_build_ref"] = fields["build_ref"]
    else:
        out["verifier_image"] = fields["image"]
    return out


def grader_install_check(work: Path, mode: str, agent_name: str, set_id: str) -> InstallStep | None:
    """The install step the grader runs as evidence, for the oracle on a
    patch-transfer task (hosted model runs are unchanged), except on a set of
    ``INSTALL_EVIDENCE_EXEMPT_SETS`` (SWE-bench Multilingual);
    ``None`` for a test.sh without an install line, and for an exempt set's task. Raises
    ``InstallRefused`` for a test.sh whose step cannot be extracted. A generated SWE-bench
    Verified tree's step is its eval script's (``install_script``)."""
    if mode != "patch_transfer" or agent_name != "oracle" or set_id in INSTALL_EVIDENCE_EXEMPT_SETS:
        return None
    script = install_script(work, set_id)
    return install_step(script.read_bytes()) if script.is_file() else None


# ------------------------------------------------------------------------------- the trial


@dataclass
class HarborTrialSpec:
    run_id: str
    trial_id: str
    task_id: str
    set_doc: dict[str, Any]
    task_dir: Path  # the materialized task (local copy at its pinned commit)
    run_allow: list[dict[str, Any]]
    attempt: int
    api_url: str
    ca_bundle: str | None
    trials_dir: Path
    # The exact image identities the creates send, filled by the caller (the VM
    # child from its installed catalog, the seeding tool from its catalog; after cutover the
    # runner TD from the run spec): ``("build_ref", <record sha>)`` or ``("image",
    # <repository@digest>)``; ``grader`` is None outside patch transfer. Never looked up here.
    images: dict[str, ImageSource | None]
    agent_name: str = "terminus-2"
    agent_kwargs: dict[str, Any] = field(default_factory=dict)
    model_name: str | None = None
    console: bool = False  # seeding tool: console sandboxes, no run binding
    # A variant run's trial (OpenShell): the agent create's egress plan is the run spec's
    # agent plan, as sandbox-api derives the hosted policy from it (None: ``plans.hosted_plan``).
    egress_plan: dict[str, Any] | None = None
    # The signed run spec's variant identity (v4's shape, run spec v7 as emitted:
    # ``sandbox_variant`` and ``openshell``):
    # with ``egress_plan``, the one hosted plan the agent environment compiles without a setup
    # phase (``ChutesEnvironment._signed_variant_plan``).
    variant: dict[str, Any] | None = None
    # A patch-transfer trial's grader plan: in the runner TD the signed spec's
    # ``egress.plans.grader`` (the ``none`` plan, or a task's grading network's),
    # checked by ``plans.grading_network_of`` before any create; the seeding tool's console
    # trials keep the ``none`` plan.
    grader_plan: Any = field(default_factory=lambda: plans.grader_plan({}))
    # The child's cancel event: once set, the adapters leave every DELETE to the child, which
    # posts `cancelled` first.
    cancel: asyncio.Event | None = None
    # The run's agent timeout (the spec's ``limits.agent_timeout_seconds``): Harbor's
    # ``override_timeout_sec`` for every task, in place of the task's own, and the agent timeout
    # the sandbox lifetime counts. None: the task's own.
    agent_timeout_sec: int | None = None
    # Installed-CLI root mode (the spec's ``agent_mode``): the agent sandbox's create names it and
    # the agent is the installed CLI's root driver. None: a standard or variant trial.
    agent_mode: str | None = None
    # The security profile the spec signs for the trial's task (its agent sandbox runs in it).
    # None: the standard one.
    security_profile: str | None = None


@dataclass
class HarborTrialOutcome:
    result: dict[str, Any]
    sandboxes: list[dict[str, str]]
    trial_dir: Path | None
    # The grader install exec's record for an oracle patch-transfer trial; kept
    # beside the result, whose schema is unchanged. None when no install exec ran.
    install_record: dict[str, Any] | None = None


def installed_import_path(agent_name: str, agent_mode: str | None = None) -> str | None:
    """The installed-CLI driver class of a variant run's agent (``installed_cli.IMPORT_PATHS``),
    or of a root-mode run's (``installed_cli.ROOT_IMPORT_PATHS``, with ``agent_mode``), or None
    for Harbor's own agents (terminus-2, the oracle). Imported where Harbor is."""
    from chutes_sandboxes_runner import installed_cli

    if agent_mode is not None:
        return installed_cli.ROOT_IMPORT_PATHS.get(agent_name)
    return installed_cli.IMPORT_PATHS.get(agent_name)


class FunctionAgentRefused(Exception):
    """The function-calling agent's files are missing or are not the task's: the trial is refused
    before any create; the reason (a fixed text of ``tool_agent``) is the detail's message."""


def function_agent_kwargs(task_cfg: dict[str, Any], kwargs: dict[str, Any]) -> dict[str, Any]:
    """The function-calling agent's kwargs with the set's baked files, checked against the task
    (``tool_agent.trial_kwargs``). Imported where Harbor is."""
    from chutes_sandboxes_runner import tool_agent

    try:
        return tool_agent.trial_kwargs(task_cfg, kwargs)
    except tool_agent.ToolAgentRefused as exc:
        raise FunctionAgentRefused(str(exc)) from None


def mini_exit_detail(exit_status: Any) -> dict[str, Any] | None:
    """mini-swe-agent's exit, in the trial result: an exit without a submission (the step limit,
    repeated format errors, the window, the agent timeout) is an ``agent_error`` detail naming it
    (its patch is empty and the trial is graded unresolved); none for ``Submitted``."""
    if not isinstance(exit_status, str) or exit_status == "Submitted":
        return None
    return detail(
        "runner", "agent_error", message=f"mini-swe-agent exit {exit_status[:64]}: no submission"
    )


def mini_agent_kwargs(work: Path, kwargs: dict[str, Any]) -> dict[str, Any]:
    """mini-swe-agent's kwargs with the task's ``problem_statement`` (tests/config.json of the
    runner's copy, the SWE-bench row), read before any create; a task without one is refused as
    the function-calling agent's is (``FunctionAgentRefused``)."""
    from chutes_sandboxes_runner import mini_agent

    try:
        statement = mini_agent.problem_statement(work)
    except (OSError, ValueError) as exc:
        raise FunctionAgentRefused(f"no problem statement: {type(exc).__name__}") from None
    return {**kwargs, "problem_statement": statement}


def separate_verifier_task(config: Mapping[str, Any]) -> bool:
    """Whether a parsed ``task.toml`` grades in Harbor's separate verifier (Harbor 0.25's
    ``resolve_task_verifier_mode``: an explicit ``environment_mode``, else separate when the
    verifier names an environment)."""
    verifier = config.get("verifier") or {}
    mode = verifier.get("environment_mode")
    if mode is not None:
        return mode == "separate"
    return verifier.get("environment") is not None


def refuse_unsupported(
    task_dir: Path,
    agent_name: str,
    allowed_agents: frozenset[str] = ALLOWED_AGENTS,
    grading_mode: str | None = None,
) -> dict[str, Any]:
    """Refuse before any create: an agent not allowed; a multi-step task; a task whose verifier
    is not its set's grading mode's (a separate verifier only in a ``separate_verifier`` set,
    whose every task has one, from its own image holding the tests)."""
    if agent_name not in allowed_agents:
        raise TaskRefused("harness_unsupported", f"agent {agent_name!r} is not allowed")
    config = tomllib.loads((task_dir / "task.toml").read_text())
    if config.get("steps"):
        raise TaskRefused("task_unsupported", "multi-step tasks are refused")
    verifier = config.get("verifier") or {}
    if grading_mode != SEPARATE_VERIFIER:
        if verifier.get("environment_mode") == "separate" or verifier.get("environment"):
            raise TaskRefused("task_unsupported", "separate verifiers are refused")
    elif not separate_verifier_task(config):
        raise TaskRefused(
            "task_unsupported", "a separate_verifier set's task has a separate verifier"
        )
    elif not bundled_verifier_tests(task_dir, config):
        raise TaskRefused(
            "task_unsupported",
            "a hosted separate verifier runs from its own verifier image, which holds the tests",
        )
    return config


def bundled_verifier_tests(task_dir: Path, config: Mapping[str, Any]) -> bool:
    """Whether a single-step task's separate verifier runs from its own image holding the tests
    (Harbor 0.25's ``resolve_verifier_environment_definition(...).bundled_tests``: a
    ``[verifier.environment] docker_image``, or a ``tests/Dockerfile``), as a hosted grader from
    the task's ``grader_ready`` does; checked before the agent sandbox exists."""
    environment = (config.get("verifier") or {}).get("environment") or {}
    return bool(environment.get("docker_image")) or (task_dir / "tests" / "Dockerfile").is_file()


class GraderAllocationFailed(RuntimeError):
    pass


async def _create_grader(
    client: SandboxClient,
    spec: HarborTrialSpec,
    lifetime: int,
    sandboxes: list[dict[str, str]],
    clock: Callable[[], float] | None = None,
) -> str:
    """Create the grader and wait until it is ``running``, the create and the wait together
    within their budget (``grader_start_budget``; ``clock`` the event loop's by default). Its id
    joins ``sandboxes`` as soon as a create (or a same-key replay) names it, so the caller deletes
    it on any failure.
    Its plan is the trial's grader plan exactly (``spec.grader_plan``, the
    signed spec's in the runner TD), which the caller checked; the run allowlist is the agent's
    network and does not bound it."""
    grader = spec.images.get("grader")
    if grader is None:
        raise GraderAllocationFailed("the task has no grader image identity")
    body: dict[str, Any] = {
        **create_fields(grader),
        "egress": copy.deepcopy(spec.grader_plan),
        "lifetime_seconds": lifetime,
    }
    if not spec.console:
        body["run"] = {"run_id": spec.run_id, "trial_id": spec.trial_id, "role": "grader"}
    key = new_key()

    def track(view: dict[str, Any]) -> str:
        grader_id = str(view["id"])
        if not any(item["sandbox_id"] == grader_id for item in sandboxes):
            sandboxes.append({"sandbox_id": grader_id, "role": "grader"})
        return grader_id

    def delete_now() -> bool:
        # Asked after the replay: under a hosted cancel, including one that lands during the
        # replay, the child posts `cancelled` first and then deletes.
        return not deletes_deferred()

    now = clock or asyncio.get_running_loop().time
    began = now()
    try:
        grader_id = track(await client.create_sandbox(body, idempotency_key=key))
    except asyncio.CancelledError:
        recovered = await shielded(
            client.recover_create(body, idempotency_key=key, delete=delete_now)
        )
        if recovered.view is not None:
            track(recovered.view)
        raise
    except (ApiError, TransportFailure) as exc:
        if create_outcome_unknown(exc):
            recovered = await shielded(
                client.recover_create(body, idempotency_key=key, delete=delete_now)
            )
            if recovered.view is not None:
                track(recovered.view)
        raise GraderAllocationFailed(f"grader create failed: {type(exc).__name__}") from None
    budget = grader_start_budget(now() - began)
    if budget <= 0:
        raise GraderAllocationFailed("the grader's create took its start budget")
    view = await client.wait_running(grader_id, budget_seconds=budget)
    if view.get("state") != "running":
        raise GraderAllocationFailed(f"grader did not reach running ({view.get('state')})")
    return grader_id


async def run_harbor_trial(
    spec: HarborTrialSpec,
    *,
    client: SandboxClient,
    gate: Any | None,
    allowed_agents: frozenset[str] = ALLOWED_AGENTS,
) -> HarborTrialOutcome:
    """Run one hosted (or console seeding) Harbor trial and build its SL-05 result."""
    token = DEFER_DELETE.set(spec.cancel)
    run_client = RUN_CLIENT.set(client if client.recorder is not None else None)
    try:
        return await _run_harbor_trial(
            spec, client=client, gate=gate, allowed_agents=allowed_agents
        )
    finally:
        RUN_CLIENT.reset(run_client)
        DEFER_DELETE.reset(token)


async def _run_harbor_trial(
    spec: HarborTrialSpec,
    *,
    client: SandboxClient,
    gate: Any | None,
    allowed_agents: frozenset[str],
) -> HarborTrialOutcome:
    from harbor.models.trial.config import (
        AgentConfig,
        EnvironmentConfig,
        TaskConfig,
        TrialConfig,
        VerifierConfig,
    )
    from harbor.trial.hooks import TrialEvent
    from harbor.trial.trial import Trial

    started_at = utc_now()
    if gate is not None:
        # Per-trial gate state first; the run's grant is untouched.
        gate.start_trial(spec.trial_id, spec.attempt)
    set_doc = spec.set_doc
    mode = set_doc["grading"]["mode"]
    harness = {"name": "harbor", "version": set_doc.get("harness_version", "0.25.0")}
    sandboxes: list[dict[str, str]] = []
    details: list[dict[str, Any]] = []
    # A separate verifier's trial lists its artifact transfers (trial result v2; none until its
    # grader received one).
    transfers: list[dict[str, Any]] = []

    def finish(claim_inputs: ClaimInputs, *, binding=None, patch=None) -> HarborTrialOutcome:
        claim_inputs.extra_detail = list(claim_inputs.extra_detail) + refused_details(
            client, spec.trial_id
        )
        claim = compute_claim(claim_inputs)
        result = build_result(
            run_id=spec.run_id,
            trial_id=spec.trial_id,
            task_id=spec.task_id,
            set_id=set_doc["set_id"],
            attempt=spec.attempt,
            harness=harness,
            grading=dict(set_doc["grading"]),
            sandboxes=sandboxes,
            claim=claim,
            binding=binding,
            parser=None,
            patch=patch if mode == "patch_transfer" else None,
            model_calls=trial_model_calls(client, gate, spec.trial_id),
            started_at=started_at,
            ended_at=utc_now(),
            artifacts=transfers if mode == SEPARATE_VERIFIER else None,
        )
        return HarborTrialOutcome(result, sandboxes, None)

    # 1-2. Copy and refuse before any create. Links are copied as links, never dereferenced,
    # and a link leading out of the task refuses it: no runner-host file can reach a TD.
    work = spec.trials_dir / f"task-{spec.trial_id}"
    if work.exists():
        shutil.rmtree(work)
    try:
        check_tree_links(spec.task_dir)
        shutil.copytree(spec.task_dir, work, symlinks=True)
        # The copy is what Harbor and this runner read: its links are checked where they are
        # resolved, before any task file is read, rewritten or uploaded.
        check_tree_links(work)
    except ArchiveRefused as exc:
        shutil.rmtree(work, ignore_errors=True)
        details.append(detail("runner", "harness_error", message=f"task_unsupported: {exc}"))
        return finish(ClaimInputs(harness="harbor", extra_detail=details))
    installed = installed_import_path(spec.agent_name, spec.agent_mode)
    function_agent = FUNCTION_AGENTS.get(spec.agent_name)
    mini_agent = MINI_AGENTS.get(spec.agent_name)
    agent_kwargs = dict(spec.agent_kwargs)
    try:
        task_cfg = refuse_unsupported(work, spec.agent_name, allowed_agents, mode)
        if spec.agent_mode is not None and installed is None:
            raise TaskRefused(
                "harness_unsupported", f"agent {spec.agent_name!r} has no root-mode driver"
            )
        if spec.agent_mode is not None and mode not in ("shared", "patch_transfer"):
            # Root mode's runner chain records a trial graded shared or by patch transfer only.
            raise TaskRefused(
                "task_unsupported", "a root-mode trial is graded shared or by patch transfer"
            )
        if installed is not None and spec.agent_mode is None and mode != "shared":
            # The variant grades in its agent's TD after the grade handoff; no grader sandbox.
            raise TaskRefused(
                "task_unsupported", "an installed agent CLI's trial grades in its agent's TD"
            )
        if function_agent is not None and mode != "shared":
            raise TaskRefused(
                "task_unsupported", "the function-calling agent's trial grades in its sandbox"
            )
        if mini_agent is not None and mode != "patch_transfer":
            raise TaskRefused(
                "task_unsupported", "mini-swe-agent's trial is graded by patch transfer"
            )
        # 3. Rewrite network fields only.
        toml_path = work / "task.toml"
        toml_path.write_text(
            rewrite_network(
                toml_path.read_text(),
                spec.run_allow,
                separate_verifier=mode == SEPARATE_VERIFIER,
            )
        )
        task_cfg = tomllib.loads(toml_path.read_text())
        if function_agent is not None:
            agent_kwargs = function_agent_kwargs(task_cfg, agent_kwargs)
        if mini_agent is not None:
            agent_kwargs = mini_agent_kwargs(work, agent_kwargs)
    except ChutesRequestError as exc:
        details.append(detail("runner", "harness_error", message=f"{exc.error_code}: refused"))
        return finish(ClaimInputs(harness="harbor", extra_detail=details))
    except FunctionAgentRefused as exc:
        details.append(detail("runner", "harness_error", message=f"task_unsupported: {exc}"))
        return finish(ClaimInputs(harness="harbor", extra_detail=details))

    try:
        # The task-reading function the runner build record's tasks[] come from.
        timeouts = budgets.harbor_timeouts(task_cfg)
    except budgets.BudgetError as exc:
        details.append(detail("runner", "harness_error", message=f"task_unsupported: {exc}"))
        return finish(ClaimInputs(harness="harbor", extra_detail=details))
    build_timeout = float(timeouts["build"])
    task_agent_timeout = (task_cfg.get("agent") or {}).get("timeout_sec")
    agent_timeout = float(timeouts["agent"])
    if spec.agent_timeout_sec is not None:
        # The run's agent timeout replaces every task's own (the spec's budgets are at it).
        agent_timeout = float(spec.agent_timeout_sec)
    task_verifier_timeout = float(timeouts["verifier"])
    try:
        install_check = grader_install_check(work, mode, spec.agent_name, set_doc["set_id"])
    except (OSError, InstallRefused) as exc:
        details.append(detail("runner", "harness_error", message=f"task_unsupported: {exc}"))
        return finish(ClaimInputs(harness="harbor", extra_detail=details))
    verifier_override = verifier_override_sec(
        task_verifier_timeout, install_check=install_check is not None
    )
    lifetime = lifetime_seconds(
        build_timeout_sec=build_timeout,
        agent_timeout_sec=agent_timeout,
        verifier_timeout_sec=verifier_override,
    )

    # No create without the exact identities the caller gave (never the dict form).
    needed = ("agent", "grader") if mode in ("patch_transfer", SEPARATE_VERIFIER) else ("agent",)
    missing = [role for role in needed if spec.images.get(role) is None]
    if missing:
        details.append(
            detail(
                "runner",
                "harness_error",
                message=f"image_build_required: no {' or '.join(missing)} image identity",
            )
        )
        return finish(ClaimInputs(harness="harbor", extra_detail=details))
    if mode == "patch_transfer":
        try:
            # The grader plan: the none plan or a grading network's, before any create.
            plans.grading_network_of(spec.grader_plan)
        except ChutesRequestError as exc:
            details.append(detail("runner", "harness_error", message=str(exc)))
            return finish(ClaimInputs(harness="harbor", extra_detail=details))
    if mode == SEPARATE_VERIFIER and spec.grader_plan != separate_grader_plan(spec.run_allow):
        # A separate verifier's grader is created with the signed spec's grader plan, which must
        # be the hosted grader plan for R (``plans.hosted_plan``), before any create.
        details.append(
            detail(
                "runner",
                "harness_error",
                message="grader_plan: the spec's grader plan is not the separate verifier's "
                "hosted grader plan for the run's allowlist",
            )
        )
        return finish(ClaimInputs(harness="harbor", extra_detail=details))

    grader_id: str | None = None
    if mode == "patch_transfer":
        try:
            # The grader gets the same lifetime as the agent sandbox.
            grader_id = await _create_grader(client, spec, lifetime, sandboxes)
        except (ApiError, TransportFailure, GraderAllocationFailed) as exc:
            # The grader is running before Trial.run; else no agent sandbox exists. Any
            # grader the create named is deleted before the result.
            await _delete_all(client, sandboxes)
            details.append(
                detail(
                    "runner",
                    "harness_error",
                    message=f"grader allocation failed: {type(exc).__name__}",
                )
            )
            return finish(ClaimInputs(harness="harbor", extra_detail=details))

    plan_kind = mode if mode in ("patch_transfer", SEPARATE_VERIFIER) else "shared"
    agent_source = spec.images["agent"]
    assert agent_source is not None
    env_kwargs: dict[str, Any] = {
        "api_url": spec.api_url,
        "ca_bundle": spec.ca_bundle,
        "egress_plan": spec.egress_plan
        if spec.egress_plan is not None
        else plans.hosted_plan("harbor", "agent", plan_kind, spec.run_allow),
        **create_fields(agent_source),
        "lifetime_seconds": lifetime,
        "grading_exec_timeout_sec": task_verifier_timeout,
    }
    if not spec.console:
        env_kwargs["run"] = {"run_id": spec.run_id, "trial_id": spec.trial_id, "role": "agent"}
    if spec.agent_mode is not None:
        # Root mode: the agent sandbox's create names it (a grader's never does).
        env_kwargs["agent_mode"] = spec.agent_mode
    if spec.security_profile == ss.TRACEME_PROFILE:
        # A process of this sandbox may outlive its reported end: a reward counts only after the
        # verifier's own exit.
        env_kwargs["verifier_exit_required"] = True
    if spec.variant is not None and spec.egress_plan is not None:
        env_kwargs["openshell_variant"] = {
            "sandbox_variant": spec.variant.get("sandbox_variant"),
            "openshell": spec.variant.get("openshell"),
            "agent_plan_sha256": canonical_sha256(spec.egress_plan),
        }
    if mode == SEPARATE_VERIFIER:
        # Harbor's own separate path, on the task's grader_ready
        # (its verifier image, which holds the tests), with the spec's grader plan; the grader
        # starts after the agent sandbox is deleted and lives for its start, uploads and tests.
        env_kwargs.update(separate_verifier_kwargs(spec, build_timeout, verifier_override))
    verifier = VerifierConfig(override_timeout_sec=verifier_override)
    if mode == "patch_transfer":
        # The agent environment records /testbed's baseline at start; the patch is
        # diffed from it.
        env_kwargs["patch_baseline"] = True
        verifier = VerifierConfig(
            override_timeout_sec=verifier_override,
            import_path="chutes_sandboxes.harbor:PatchTransferVerifier",
            kwargs={
                "grader_sandbox_id": grader_id,
                "api_url": spec.api_url,
                "ca_bundle": spec.ca_bundle,
                "grading_exec_timeout_sec": task_verifier_timeout,
                "install_check": install_check.as_dict() if install_check else None,
                # mini-swe-agent's patch is its submission, not the /testbed diff.
                "patch_source": "submission" if mini_agent is not None else "diff",
            },
        )
    import_path = installed or function_agent or mini_agent
    agent = AgentConfig(
        # An installed CLI by import path only: Harbor's own claude-code and codex agents (its
        # names win over an import path) would install the CLI and hand it a model key. The
        # function-calling agent is not a Harbor agent: by import path too.
        name=None if import_path is not None else spec.agent_name,
        import_path=import_path,
        model_name=spec.model_name,
        kwargs=agent_kwargs,
        # A task without an agent timeout would run unbounded under Harbor; it gets the value
        # the sandbox lifetime counts (each T is the timeout Harbor applies). The run's agent
        # timeout is every task's.
        override_timeout_sec=(
            agent_timeout if spec.agent_timeout_sec is not None or not task_agent_timeout else None
        ),
    )
    config = TrialConfig(
        task=TaskConfig(path=work),
        trial_name=f"{spec.task_id[:40]}__{spec.trial_id[:8]}",
        trials_dir=spec.trials_dir,
        agent=agent,
        environment=EnvironmentConfig(
            import_path=RUNNER_ENVIRONMENT
            if client.recorder is not None
            else "chutes_sandboxes.harbor:ChutesEnvironment",
            delete=True,
            kwargs=env_kwargs,
        ),
        verifier=verifier,
        environment_build_timeout_multiplier=build_timeout_multiplier(build_timeout),
    )

    harbor_error: str | None = None
    # The failure's kind only (its class, a ChutesRequestError's code): what a trial that ends
    # before its agent sandbox exists names in its claim.
    harbor_error_kind: str | None = None
    verifier_rewards: dict[str, Any] | None = None
    env = None
    trial_dir = None
    try:
        trial = await Trial.create(config)
        env = trial.agent_environment
        if gate is not None:
            # The agent phase ends at the first of the
            # adapter's agent-exit operation (Harbor's network-policy restoration, whose
            # egress/advance into grading is sealed before it is awaited), Harbor's AGENT_END
            # and trial finalization below. A gate call still open then was abandoned by the
            # agent: sealing latches it whatever its upstream does, and whenever it answers.
            env.on_agent_exit = gate.end_agent_phase

            async def end_agent_phase(_event: Any) -> None:
                gate.end_agent_phase()

            trial.add_hook(TrialEvent.AGENT_END, end_agent_phase)
        result = await trial.run()
        trial_dir = trial.paths.trial_dir
        if result.verifier_result is not None:
            verifier_rewards = dict(result.verifier_result.rewards or {})
        info = result.exception_info
        if info is not None and not (
            result.verifier_result is not None and info.exception_type in AGENT_PHASE_TOLERATED
        ):
            harbor_error = f"{info.exception_type}: {(info.exception_message or '')[:300]}"
            harbor_error_kind = str(info.exception_type)[:120]
    except ChutesRequestError as exc:
        harbor_error = f"{exc.error_code}: refused before any create"
        harbor_error_kind = f"{type(exc).__name__} {exc.error_code}"
    except Exception as exc:  # noqa: BLE001 - any harness failure is a failed claim
        harbor_error = f"{type(exc).__name__}: {str(exc)[:300]}"
        harbor_error_kind = type(exc).__name__
    if gate is not None:
        # Trial finalization: a gate call still without an outcome
        # (Harbor's agent timeout during a model call, say) is a failed sent call whose outcome
        # is unknown. It keeps its full reservation and latches the gate, so the trial ends
        # `failed` with model_provider_error; nothing queued for the trial is forwarded. The end
        # of the agent phase has already sealed the gate when Harbor reached it.
        await gate.finish_trial()

    agent_id = getattr(env, "sandbox_id", None) if env is not None else None
    if mini_agent is not None and env is not None:
        exit_detail = mini_exit_detail(getattr(env, "agent_exit_status", None))
        if exit_detail is not None:
            details.append(exit_detail)
    # A create whose outcome stayed unknown never establishes pre-start.
    unresolved = bool(getattr(env, "create_unresolved", False)) if env is not None else False
    if agent_id is not None:
        sandboxes.insert(0, {"sandbox_id": agent_id, "role": "agent"})
    # A separate verifier's grader: Harbor's verifier environment, built after the agent's (the
    # verdict is bound to its reward file and it lists the artifacts it received).
    graded = env
    if mode == SEPARATE_VERIFIER:
        graders = list(getattr(env, "verifier_environments", None) or []) if env else []
        graded = graders[-1] if graders else None
        for grader_env in graders:
            if grader_env.sandbox_id is not None:
                sandboxes.append({"sandbox_id": grader_env.sandbox_id, "role": "grader"})
        if graded is not None:
            transfers.extend(dict(item) for item in graded.artifact_transfers)
        problem = unsent_artifacts(env, transfers) if agent_id is not None or unresolved else None
        if problem is not None:
            # J16: a scored trial's grader received every artifact download, at least one; else
            # the claim fails (harness_error naming artifacts_unbound) and lists what was sent.
            harbor_error = harbor_error or problem
        if problem is not None or getattr(env, "_failure", None) is not None:
            # No verdict then, so the claim is unscored (a verdict makes a claim
            # scored): the grader's reward did not grade the agent's artifacts, or the agent
            # sandbox failed (a download it completed may never have reached the grader).
            graded = None
    # Delete every sandbox of the trial, then read the agent's final flag from its tombstone.
    all_deleted = True
    flag: Any = False if agent_id is None and not unresolved else UNSET
    for item in sandboxes:
        try:
            await client.delete_sandbox(item["sandbox_id"])
            view = await client.get_sandbox(item["sandbox_id"])
            if view.get("state") not in ("closing", "closed", "failed"):
                all_deleted = False
            if item["role"] == "agent":
                egress = view.get("egress") or {}
                flag = egress.get("candidate_started", UNSET)
        except (ApiError, TransportFailure):
            all_deleted = False
    binding = getattr(graded, "reward_binding", None) if graded is not None else None
    patch = getattr(env, "patch_record", None) if mode == "patch_transfer" else None
    unstarted = None
    if agent_id is not None and flag is False:
        # Why the created agent sandbox never started its candidate: the runner's admission record
        # for it (a recording client's bindings), then the environment's failure, class and code.
        failure = getattr(env, "_failure", None)
        seen = getattr(getattr(client, "bindings", None), "unadmitted", None) or {}
        unstarted = unstarted_kind(
            seen.get(agent_id),
            type(failure).__name__ if failure is not None else harbor_error_kind,
            getattr(failure, "error_code", None) if failure is not None else None,
        )
    latched = bool(gate is not None and gate.state.latched)
    inputs = ClaimInputs(
        harness="harbor",
        agent_created=agent_id is not None or unresolved,
        agent_candidate_started=flag,
        binding=binding,
        bound_name=getattr(graded, "bound_name", None),
        bound_bytes=getattr(graded, "bound_bytes", None),
        harbor_verifier_rewards=verifier_rewards,
        harbor_error=harbor_error,
        harbor_error_kind=harbor_error_kind,
        agent_unstarted_kind=unstarted,
        gate_latched=latched,
        gate_detail=gate.state.latch_detail if latched else None,
        gate_note=gate.state.latch_note if latched else None,
        gate_cause=gate.state.named_cause if latched else None,
        gate_refusals=gate.state.latch_refusals if latched else None,
        all_deleted=all_deleted,
        extra_detail=details,
    )
    outcome = finish(inputs, binding=binding, patch=patch)
    outcome.trial_dir = trial_dir
    if install_check is not None and env is not None:
        outcome.install_record = getattr(env, "install_record", None)
    return outcome


async def _delete_all(client: SandboxClient, sandboxes: list[dict[str, str]]) -> bool:
    """Delete every listed sandbox (shielded); True when each one reads back as closed. Under a
    hosted cancel the child posts `cancelled` first and then deletes them:
    nothing is deleted here."""
    if deletes_deferred():
        return False
    all_deleted = True
    for item in sandboxes:
        try:
            await shielded(client.delete_sandbox(item["sandbox_id"]))
            view = await client.get_sandbox(item["sandbox_id"])
            if view.get("state") not in ("closing", "closed", "failed"):
                all_deleted = False
        except (ApiError, TransportFailure):
            all_deleted = False
    return all_deleted


def run_sync(coro: Any) -> Any:
    return asyncio.get_event_loop().run_until_complete(coro)
