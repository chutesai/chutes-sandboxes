"""The runner enforces a set's ``agents`` at td_main's intake: a model run of a set that names
``agents`` takes only those agents and otherwise stops ``spec_mismatch`` before any trial, its
``stopped_detail`` naming the cause (``AgentNotAllowed``); an oracle run is unaffected. The set's
``agents`` is run spec v5's ``set.agents`` (shared module revision 5's, copied from the installed
list's set entry). Function-based tests on the golden runs of tests/unit/test_td_main.py."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner import td_main

from tests.unit.test_td_main import _process_state, hang, make_td  # noqa: F401 (an autouse fixture)

pytestmark = pytest.mark.anyio
AB = "automationbench-api"


def _spec(agent: str, agents: Any = None, *, named: bool = True) -> dict[str, Any]:
    item: dict[str, Any] = {"set_id": "automationbench-public", "harness": "harbor"}
    if named:
        item["agents"] = agents
    return {"agent": agent, "set": item}


@pytest.mark.parametrize(
    "spec, problems",
    [
        (_spec("terminus-2", named=False), []),  # no agents: no restriction
        (_spec(AB, named=False), [td_main.AGENT_NOT_ALLOWED]),  # a set's own agent needs it
        (_spec(AB, [AB]), []),
        (_spec(AB, ["terminus-2", AB]), []),
        (_spec("terminus-2", [AB]), [td_main.AGENT_NOT_ALLOWED]),
        (_spec("oracle", [AB]), []),  # oracle runs are unaffected
        (_spec("terminus-2", None), [td_main.AGENT_NOT_ALLOWED]),  # malformed: refused
        (_spec("terminus-2", "automationbench-api"), [td_main.AGENT_NOT_ALLOWED]),
        (_spec("oracle", []), [td_main.AGENT_NOT_ALLOWED]),  # malformed, whatever the agent
        (_spec(AB, [AB, AB]), [td_main.AGENT_NOT_ALLOWED]),
        (_spec(AB, [AB.upper()]), [td_main.AGENT_NOT_ALLOWED]),
        (_spec(AB, [f"a{i}" for i in range(9)]), [td_main.AGENT_NOT_ALLOWED]),
        ({"agent": "terminus-2", "set": None}, []),
    ],
    ids=[
        "absent",
        "absent-own-agent",
        "named",
        "one-of",
        "other",
        "oracle",
        "null",
        "string",
        "oracle-empty",
        "twice",
        "upper-case",
        "nine",
        "no-set",
    ],
)
def test_the_sets_agents_admit_only_their_model_agents(spec, problems) -> None:
    assert td_main.agent_problems(spec) == problems


async def test_a_model_run_of_another_agent_stops_before_any_trial_naming_the_cause(
    tmp_path,
) -> None:
    """A Terminus-2 model run of a set whose ``agents`` names only ``automationbench-api``: the
    run stops ``spec_mismatch`` at intake, before the model lookup and any trial, and its signed
    manifest names the cause (``AgentNotAllowed``), whatever else the spec gets wrong."""

    def edit(spec: dict[str, Any]) -> None:
        spec["set"]["agents"] = [AB]

    td = await make_td(tmp_path, runner=hang(), spec_edit=edit)
    result = await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and td.provider_seen == []
    body = td.finish_body()
    assert (body["state"], body["reason"]) == ("failed", "spec_mismatch")
    manifest = body["manifest"]
    assert (manifest["stopped"], manifest["stopped_detail"]) == ("spec_mismatch", "AgentNotAllowed")
    assert result.finish_status == "completed"


async def test_a_mismatch_without_the_agents_refusal_keeps_its_detail(tmp_path) -> None:
    td = await make_td(
        tmp_path, runner=hang(), record_edit=lambda r: r["tasks"][0]["timeouts"].update(agent=1)
    )
    await asyncio.wait_for(td.start(), 30)
    assert td.finish_body()["manifest"]["stopped_detail"] == "SpecMismatch"


# ------------------------ run spec v5 (shared module revision 5): the runner and J14 agree


def _v5(agent: str, agents: Any = None, *, named: bool = True) -> dict[str, Any]:
    """A run spec v5 that coheres in everything ``run_spec_v5_refusal`` reads but its agents."""
    spec: dict[str, Any] = {
        "schema": ss.RUN_SPEC_SCHEMA_V6,
        "agent": agent,
        "set": {
            "set_id": "automationbench-public",
            "harness": "harbor",
            "grading_mode": "shared",
            "qa": None,
        },
        "limits": {"max_sandbox_members": 6},
        "parallel_trials": 6,
        "qa": None,
    }
    if named:
        spec["set"]["agents"] = agents
    return spec


@pytest.mark.parametrize(
    "spec",
    [
        _v5("terminus-2", named=False),
        _v5(AB, named=False),
        _v5(AB, [AB]),
        _v5("terminus-2", [AB]),
        _v5("oracle", [AB]),
        _v5("oracle", []),
        _v5(AB, [AB, AB]),
        _v5(AB, [AB.upper()]),
        _v5(AB, [f"a{i}" for i in range(9)]),
        _v5("terminus-2", None),
    ],
)
def test_the_runners_intake_and_j14s_v5_rule_agree_on_the_sets_agents(spec) -> None:
    """Every agents refusal of J14's v5 rule is the runner's too; the runner adds one (as the
    API's ``runs.check_agent``): a set's own agent on a set that names no agents."""
    refusal = ss.run_spec_v5_refusal(spec)
    assert refusal in (None, td_main.AGENT_NOT_ALLOWED)
    own = spec["agent"] == AB and "agents" not in spec["set"]
    expected = [td_main.AGENT_NOT_ALLOWED] if refusal or own else []
    assert td_main.agent_problems(spec) == expected


async def test_a_v5_model_run_of_another_agent_stops_naming_the_cause(tmp_path) -> None:
    """A run spec v5 (shared module revision 5's schema) whose ``set.agents`` names only
    ``automationbench-api``, run by Terminus-2: the schema admits the field, J14's rule refuses the
    agent, and the runner stops at intake with ``AgentNotAllowed`` before any lookup or trial."""

    def edit(spec: dict[str, Any]) -> None:
        spec["schema"] = ss.RUN_SPEC_SCHEMA_V6
        spec["set"]["agents"] = [AB]
        spec["set"]["qa"] = None
        spec["qa"] = None
        spec["limits"]["max_sandbox_members"] = 1

    td = await make_td(tmp_path, corpus="v4", runner=hang(), spec_edit=edit)
    assert ss.run_spec_v5_refusal(td.spec) == td_main.AGENT_NOT_ALLOWED
    await asyncio.wait_for(td.start(), 30)
    assert td.seen("trial") == [] and td.provider_seen == []
    manifest = td.finish_body()["manifest"]
    assert (manifest["stopped"], manifest["stopped_detail"]) == ("spec_mismatch", "AgentNotAllowed")


# ------------------------------------------- the run's window and output cap; the set's CLI version


def test_claude_code_env_names_the_runs_window_and_cap_only_when_given() -> None:
    from chutes_sandboxes_runner import agents as ag

    base = ag.claude_code_env("https://relay:18443", "m")
    assert "CLAUDE_CODE_AUTO_COMPACT_WINDOW" not in base
    assert "CLAUDE_CODE_MAX_OUTPUT_TOKENS" not in base
    card = ag.claude_code_env(
        "https://relay:18443", "m", context_window=131072, max_output_tokens=32768
    )
    assert card["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] == "131072"
    assert card["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] == "32768"
    assert {
        k: v
        for k, v in card.items()
        if not k.startswith("CLAUDE_CODE_AUTO") and k != "CLAUDE_CODE_MAX_OUTPUT_TOKENS"
    } == base
    # The compaction point is a card-mode run's only: 45 percent of the CLI's own default window,
    # so a card-mode run sets no window.
    assert (
        "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE" not in base
        and "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE" not in card
    )
    carded = ag.claude_code_env(
        "https://relay:18443", "m", context_window=131072, max_output_tokens=32768, card_mode=True
    )
    window = {k: v for k, v in card.items() if k != "CLAUDE_CODE_AUTO_COMPACT_WINDOW"}
    assert carded == {**window, "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE": "45"}


def test_the_claude_code_version_is_the_sets_images() -> None:
    from chutes_sandboxes_builder.recipes import openshell
    from chutes_sandboxes_runner import agents as ag

    for set_id in openshell.SETS:
        (claude,) = [c for c in openshell.agent_clis(set_id) if c.name == "claude-code"]
        assert ag.cli_version("claude-code", set_id) == claude.version
        assert ag.CLAUDE_CODE_VERSIONS[set_id] == claude.version
    assert ag.cli_version("claude-code", "terminal-bench-2-1") == "2.1.126"
    assert ag.cli_version("codex", "terminal-bench-2-1") == "0.169.1"


def test_installed_claude_code_passes_the_window_and_cap(tmp_path) -> None:
    from chutes_sandboxes_runner import installed_cli as ic

    kw = ic.agent_kwargs(
        "claude-code",
        "m",
        context_window=131072,
        max_output_tokens=32768,
        set_id="terminal-bench-2-1",
    )
    cli = ic.ClaudeCodeCli(tmp_path, None, **kw)
    env = cli.environment()
    assert env["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] == "131072"
    assert env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] == "32768"
    assert cli.version() == "2.1.126"
