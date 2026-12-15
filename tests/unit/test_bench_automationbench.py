"""The AutomationBench public set as a generated task source (catalog/bench_automationbench.py).

- the generator: task ids, upstream rows as ``setup_state`` prepares them, the fixed clock, the task
  files (no environment file equals a tests file), the archive form of GENERATED-SPEC and its
  determinism, end to end on a small stand-in upstream;
- the committed inputs: the manifest, the requirements with hashes, the system prompt;
- the ``ab`` executor: upstream's argument handling and error strings (verifiers 0.2.1), world
  persistence and the call journal;
- the grader ``check.py``: reward.json numbers, assertion errors, executor faults;
- ``fetch_upstream.py``: its tree digest is ``chutes_sandboxes.tree``'s; ``domains/`` is never written.
"""

from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tarfile
import tomllib
import types
from pathlib import Path
from typing import Any

import pytest

from chutes_sandboxes.rewards import parse_reward_json
from chutes_sandboxes.tree import tree_sha256
from tests.conftest import REPO_ROOT

DATA = REPO_ROOT / "catalog/bench/automationbench-public"


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


gen = _load("bench_automationbench", REPO_ROOT / "catalog/bench_automationbench.py")
ab = _load("bench_ab_executor", DATA / "ab.py")
check = _load("bench_ab_check", DATA / "check.py")
fetch = _load("bench_ab_fetch_upstream", DATA / "fetch_upstream.py")

SYSTEM_PROMPT = (DATA / "system-prompt.txt").read_text(encoding="utf-8")


# ------------------------------------------------------------------------------ fixtures


def _record(task_name: str = "sales.multi_hop_lookup", **over: Any) -> dict[str, Any]:
    record = {
        "task_id": gen.task_id_for(task_name),
        "task_name": task_name,
        "domain": task_name.split(".")[0],
        "example_id": 501,
        "user_prompt": "Close the deal and tell the team.",
        "contract_sha256": "c" * 64,
        "initial_state": {
            "meta": {"current_time": gen.FIXED_CLOCK},
            "gmail": {"messages": [{"id": "m1", "subject": "Hello " * 80}]},
        },
        "assertions": [{"type": "gmail_message_sent_to", "to": "a@example.com"}],
        "allowed_services": ["gmail"],
        "clock": {"source": "fixed", "current_time": gen.FIXED_CLOCK},
    }
    record.update(over)
    return record


def _row(domain: str, task: str, *, state: dict[str, Any], prompt: str = SYSTEM_PROMPT) -> dict:
    info = {
        "task_name": f"{domain}.{task}",
        "initial_state": state,
        "assertions": [{"type": "gmail_message_sent_to", "to": "x@example.com", "cc": None}],
        "zapier_tools": ["slack_send_message"],
    }
    return {
        "example_id": 7,
        "prompt": [{"role": "system", "content": prompt}, {"role": "user", "content": "Go."}],
        "answer": "",
        "info": json.dumps(info),
    }


def _strip(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip(v) for k, v in obj.items() if v is not None}
    if isinstance(obj, list):
        return [_strip(v) for v in obj if v is not None]
    return obj


def _allowed(state: dict, assertions: list, tools: list) -> list[str]:
    names = {k for k in state if k != "meta"}
    names |= {a["type"].split("_")[0] for a in assertions}
    names |= {t.split("_")[0] for t in tools}
    return sorted(names)


def _contract(*, example_id: Any, prompt: list, info: dict) -> str:
    payload = json.dumps([example_id, prompt, info], sort_keys=True).encode()
    return hashlib.sha256(payload).hexdigest()


# ------------------------------------------------------------------------------ generator


def test_task_id_maps_dots_and_underscores_and_refuses_bad_ids():
    assert gen.task_id_for("sales.multi_hop_lookup") == "sales-multi-hop-lookup"
    assert gen.task_id_for("hr.notion_meeting_notes") == "hr-notion-meeting-notes"
    with pytest.raises(gen.GenerateError):
        gen.task_id_for("sales.bad name")
    with pytest.raises(gen.GenerateError):
        gen.task_id_for("x" * 129)


def test_task_record_follows_setup_state_and_fixes_the_clock_only_when_absent():
    no_clock = _row("sales", "one", state={"meta": {"current_time": None}, "gmail": {"a": None}})
    rec = gen.task_record("sales", no_clock, SYSTEM_PROMPT, _strip, _allowed, _contract)
    assert rec["task_id"] == "sales-one"
    assert rec["clock"] == {"source": "fixed", "current_time": gen.FIXED_CLOCK}
    assert rec["initial_state"] == {"meta": {"current_time": gen.FIXED_CLOCK}, "gmail": {}}
    assert rec["assertions"] == [{"type": "gmail_message_sent_to", "to": "x@example.com"}]
    assert rec["allowed_services"] == ["gmail", "slack"]
    info = json.loads(no_clock["info"])
    assert rec["contract_sha256"] == _contract(example_id=7, prompt=no_clock["prompt"], info=info)
    own = _row("hr", "two", state={"meta": {"current_time": "2026-02-10T09:00:00Z"}})
    rec = gen.task_record("hr", own, SYSTEM_PROMPT, _strip, _allowed, _contract)
    assert rec["clock"] == {"source": "task", "current_time": "2026-02-10T09:00:00Z"}
    assert rec["initial_state"]["meta"]["current_time"] == "2026-02-10T09:00:00Z"


def test_task_record_refuses_a_foreign_prompt_or_domain():
    with pytest.raises(gen.GenerateError, match="system prompt"):
        gen.task_record(
            "sales",
            _row("sales", "x", state={}, prompt="other"),
            SYSTEM_PROMPT,
            _strip,
            _allowed,
            _contract,
        )
    with pytest.raises(gen.GenerateError, match="not in domain"):
        gen.task_record(
            "hr", _row("sales", "x", state={}), SYSTEM_PROMPT, _strip, _allowed, _contract
        )
    row = _row("sales", "x", state={})
    row["prompt"] = row["prompt"][1:]
    with pytest.raises(gen.GenerateError, match="roles"):
        gen.task_record("sales", row, SYSTEM_PROMPT, _strip, _allowed, _contract)


def test_task_files_layout_and_no_environment_file_equals_a_tests_file():
    files = gen.task_files(_record())
    assert sorted(files) == [
        "environment/Dockerfile",
        "environment/ab",
        "environment/fetch_upstream.py",
        "environment/requirements.txt",
        "environment/world-init.json",
        "instruction.md",
        "solution/solve.sh",
        "task.toml",
        "tests/check.py",
        "tests/grading.json",
        "tests/test.sh",
    ]
    assert files["instruction.md"][0] == b"Close the deal and tell the team."
    env = {
        hashlib.sha256(d).hexdigest() for p, (d, _) in files.items() if p.startswith("environment/")
    }
    tests = {hashlib.sha256(d).hexdigest() for p, (d, _) in files.items() if p.startswith("tests/")}
    assert not env & tests
    init = json.loads(files["environment/world-init.json"][0])
    grading = json.loads(files["tests/grading.json"][0])
    assert init["schema"] == gen.INIT_SCHEMA and grading["schema"] == gen.GRADING_SCHEMA
    assert init["initial_state"] == grading["initial_state"]
    assert "assertions" not in init and grading["assertions"]
    modes = {p: m for p, (_, m) in files.items()}
    assert {p for p, m in modes.items() if m == 0o755} == {
        "environment/ab",
        "solution/solve.sh",
        "tests/test.sh",
    }


def test_world_files_keep_upstream_key_order():
    state = {"meta": {"current_time": gen.FIXED_CLOCK}, "google_sheets": {"z": 1, "a": 2}}
    files = gen.task_files(_record(initial_state=state))
    text = files["environment/world-init.json"][0].decode()
    assert text.index('"z"') < text.index('"a"')


def test_dockerfile_is_one_for_every_task_and_pins_its_inputs():
    text = gen.task_files(_record())["environment/Dockerfile"][0].decode()
    assert (
        text
        == gen.task_files(_record("hr.notion_meeting_notes"))["environment/Dockerfile"][0].decode()
    )
    froms = [line for line in text.splitlines() if line.startswith("FROM ")]
    assert froms == [f"FROM {gen.BASE_IMAGE}"]
    assert re.search(r"@sha256:[0-9a-f]{64}$", gen.BASE_IMAGE)
    assert "--require-hashes" in text and "--no-deps" in text
    assert f"--tree-sha256 {gen.UPSTREAM['tree_sha256']}" in text
    assert gen.UPSTREAM["commit"] in text
    assert text.rstrip().splitlines()[-1] == "COPY world-init.json /opt/ab/task/world-init.json"
    assert "OPENAI_API_KEY" not in text


def test_task_toml_values():
    doc = tomllib.loads(gen.task_files(_record())["task.toml"][0].decode())
    assert doc["task"]["name"] == "automationbench/sales-multi-hop-lookup"
    assert doc["environment"] == {
        "build_timeout_sec": 600.0,
        "cpus": 1,
        "memory_mb": 2048,
        "storage_mb": 1024,
        "network_mode": "no-network",
    }
    assert doc["agent"] == {"timeout_sec": 3600.0}
    assert doc["schema_version"] == "1.4"
    assert doc["verifier"] == {
        "environment_mode": "shared",
        "timeout_sec": 300.0,
        "network_mode": "no-network",
    }
    meta = doc["metadata"]
    assert meta["upstream_commit"] == gen.UPSTREAM["commit"]
    assert meta["system_prompt_sha256"] == gen.SYSTEM_PROMPT_SHA256
    assert meta["max_responses"] == 50 and meta["toolset"] == "api"
    assert meta["clock"] == "fixed" and meta["current_time"] == gen.FIXED_CLOCK


def _members(data: bytes) -> list[tarfile.TarInfo]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        return archive.getmembers()


def test_archive_form_is_the_generated_spec(tmp_path):
    long_name = "operations." + "x" * 110
    records = [_record(), _record("hr.notion_meeting_notes"), _record(long_name)]
    data, generated = gen.build_archive(records, tmp_path / "scratch")
    again, _ = gen.build_archive(list(reversed(records)), tmp_path / "scratch2")
    assert data == again
    members = _members(data)
    names = [m.name for m in members]
    assert names == sorted(names) and names[0] == "GENERATED.json"
    for member in members:
        assert (member.mtime, member.uid, member.gid, member.uname, member.gname) == (
            0,
            0,
            0,
            "",
            "",
        )
        assert member.isdir() or member.isfile()
        assert member.mode == 0o755 if member.isdir() else member.mode in (0o644, 0o755)
    raw = tarfile.open(fileobj=io.BytesIO(data)).extractfile("GENERATED.json").read()
    assert raw == gen.canonical_json(generated)
    assert json.loads(raw) == generated == gen.read_generated(data)
    assert generated["schema"] == "chutes.sandbox-generated-tree.v1"
    assert generated["set_id"] == "automationbench-public"
    assert generated["generator"] == {"module": "catalog/bench_automationbench.py", "version": 1}
    ids = [t["task_id"] for t in generated["tasks"]]
    assert ids == sorted(ids) and len(ids) == 3
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(tmp_path / "x", filter="data")
    for task in generated["tasks"]:
        assert tree_sha256(tmp_path / "x/tasks" / task["task_id"]) == task["tree_sha256"]
    manifest = gen.manifest_for(data, generated)
    assert manifest["archive_sha256"] == hashlib.sha256(data).hexdigest()
    assert manifest["archive_bytes"] == len(data)


def _fake_upstream(root: Path) -> None:
    """A stand-in for the pinned upstream: six domains of one task each, upstream's module
    layout, and a runner that imports verifiers (stubbed by the generator)."""
    pkg = root / "automationbench"
    (pkg / "domains").mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "runner.py").write_text(
        "import verifiers as vf\n"
        "from datasets import Dataset\n"
        "def strip_none_values(obj):\n"
        "    if isinstance(obj, dict):\n"
        "        return {k: strip_none_values(v) for k, v in obj.items() if v is not None}\n"
        "    if isinstance(obj, list):\n"
        "        return [strip_none_values(v) for v in obj if v is not None]\n"
        "    return obj\n"
        "def compute_allowed_services(initial_state, assertions, zapier_tools):\n"
        "    return sorted(k for k in initial_state if k != 'meta')\n"
        "class AutomationBenchEnv(vf.StatefulToolEnv):\n"
        "    pass\n"
    )
    (pkg / "task_contract.py").write_text(
        "import hashlib, json\n"
        "def task_contract_sha256(*, example_id, prompt, info):\n"
        "    return hashlib.sha256(json.dumps([example_id, prompt, info]).encode()).hexdigest()\n"
    )
    (pkg / "domains/__init__.py").write_text(
        "import json\n"
        "from datasets import Dataset\n"
        "PUBLIC_DOMAINS = ['sales', 'marketing', 'operations', 'support', 'finance', 'hr']\n"
        f"SP = {SYSTEM_PROMPT!r}\n"
        "def _make(domain):\n"
        "    def get():\n"
        "        clock = {'current_time': '2026-02-10T09:00:00Z'} if domain == 'hr' else {}\n"
        "        info = {'task_name': domain + '.first_task', 'zapier_tools': [],\n"
        "                'initial_state': {'meta': clock, 'gmail': {'messages': [], 'x': None}},\n"
        "                'assertions': [{'type': 'gmail_message_sent_to', 'to': 'a@b.c'}]}\n"
        "        rows = [{'example_id': 1, 'answer': '', 'info': json.dumps(info),\n"
        "                 'prompt': [{'role': 'system', 'content': SP},\n"
        "                            {'role': 'user', 'content': 'Do the ' + domain + ' task.'}]}]\n"
        "        return Dataset.from_list(rows)\n"
        "    return get\n"
        "DOMAINS = {d: _make(d) for d in PUBLIC_DOMAINS}\n"
    )
    (root / "LICENSE").write_text("MIT\n")


def _targz(root: Path, top: str) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        archive.add(root, arcname=top)
    return gzip.compress(raw.getvalue(), mtime=0)


def _forget_upstream_modules() -> None:
    for name in list(sys.modules):
        if name == "automationbench" or name.startswith("automationbench."):
            del sys.modules[name]


def test_generate_end_to_end_is_deterministic(tmp_path, monkeypatch):
    src = tmp_path / "upstream"
    _fake_upstream(src)
    blob = _targz(src, f"AutomationBench-{gen.UPSTREAM['commit']}")
    digest = fetch.tree_digest(fetch.read_tree(blob))
    assert digest == tree_sha256(src)
    inputs = tmp_path / "in"
    inputs.mkdir()
    (inputs / gen.INPUT_NAME).write_bytes(blob)
    monkeypatch.setitem(gen.UPSTREAM, "tree_sha256", digest)
    monkeypatch.setattr(gen, "TASKS_PER_DOMAIN", 1)
    monkeypatch.setattr(sys, "path", list(sys.path))
    stubbed = ("datasets", "verifiers", "verifiers.types")
    saved = {name: sys.modules.get(name) for name in stubbed}
    try:
        _forget_upstream_modules()
        first = gen.generate(inputs, tmp_path / "a.tar", tmp_path / "a.json")
        _forget_upstream_modules()
        second = gen.generate(inputs, tmp_path / "b.tar", None)
    finally:
        _forget_upstream_modules()
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
    assert (tmp_path / "a.tar").read_bytes() == (tmp_path / "b.tar").read_bytes()
    assert first == second == json.loads((tmp_path / "a.json").read_text())
    assert gen.verify(tmp_path / "a.tar", tmp_path / "a.json") == first
    ids = [t["task_id"] for t in first["generated"]["tasks"]]
    assert ids == sorted(f"{d}-first-task" for d in gen.PUBLIC_DOMAINS)
    with tarfile.open(tmp_path / "a.tar") as archive:
        hr = json.loads(
            archive.extractfile("tasks/hr-first-task/environment/world-init.json").read()
        )
        sales = json.loads(archive.extractfile("tasks/sales-first-task/tests/grading.json").read())
    assert hr["initial_state"]["meta"] == {"current_time": "2026-02-10T09:00:00Z"}
    assert hr["initial_state"]["gmail"] == {"messages": []}
    assert hr["allowed_services"] == ["gmail"]
    assert sales["initial_state"]["meta"] == {"current_time": gen.FIXED_CLOCK}


def test_generate_refuses_an_upstream_tree_that_is_not_the_pin(tmp_path):
    src = tmp_path / "upstream"
    _fake_upstream(src)
    inputs = tmp_path / "in"
    inputs.mkdir()
    (inputs / gen.INPUT_NAME).write_bytes(_targz(src, "AutomationBench-x"))
    with pytest.raises(gen.GenerateError, match="not the pinned"):
        gen.read_upstream(inputs)
    with pytest.raises(gen.GenerateError, match="missing input"):
        gen.read_upstream(tmp_path)


def test_verify_refuses_a_changed_archive(tmp_path):
    data, generated = gen.build_archive([_record()], tmp_path / "s")
    (tmp_path / "a.tar").write_bytes(data + b"\0" * 512)
    (tmp_path / "m.json").write_text(json.dumps(gen.manifest_for(data, generated)))
    with pytest.raises(gen.GenerateError, match="sha256"):
        gen.verify(tmp_path / "a.tar", tmp_path / "m.json")


def test_a_failed_self_check_fact_is_one_the_facts_loader_accepts(tmp_path):
    """The proposed fact loads through catalog/generate.py ``load_exclusions`` as is."""
    fact = gen.exclusion_fact("sales-one", "probe: api_search did not answer; no_objective: x")
    assert fact == {
        "set_id": "automationbench-public",
        "match": {"task_id": "sales-one"},
        "reason": "upstream_known_oracle_issue",
        "detail": "self-check: probe: api_search did not answer; no_objective: x",
        "source": "catalog/bench_automationbench.py selfcheck",
    }
    assert len(gen.exclusion_fact("sales-one", "y" * 600)["detail"]) == 500
    generate = _load("bench_ab_catalog_generate", REPO_ROOT / "catalog/generate.py")
    assert fact["reason"] in generate.FACT_REASONS
    path = tmp_path / "exclusions.json"
    path.write_text(json.dumps({"schema": generate.EXCLUSIONS_SCHEMA, "facts": [fact]}))
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    assert generate.load_exclusions(path, sha) == [fact]


# ------------------------------------------------------------------------------ committed inputs


def test_committed_manifest_matches_the_generator():
    doc = json.loads((DATA / "generated.json").read_text())
    assert re.fullmatch(r"[0-9a-f]{64}", doc["archive_sha256"])
    assert isinstance(doc["archive_bytes"], int) and doc["archive_bytes"] > 0
    generated = doc["generated"]
    assert generated["schema"] == gen.GENERATED_SCHEMA and generated["set_id"] == gen.SET_ID
    assert generated["generator"] == {
        "module": gen.GENERATOR_MODULE,
        "version": gen.GENERATOR_VERSION,
    }
    upstream = generated["upstream"]
    for key, value in gen.UPSTREAM.items():
        assert upstream[key] == value
    assert upstream["base_image"] == gen.BASE_IMAGE
    assert upstream["fixed_clock"] == gen.FIXED_CLOCK
    assert upstream["system_prompt_sha256"] == gen.SYSTEM_PROMPT_SHA256
    assert upstream["files_sha256"] == gen.copied_files_sha256()
    assert set(upstream["files_sha256"]) == {
        "ab.py",
        "check.py",
        "fetch_upstream.py",
        "requirements.txt",
        "solve.sh",
        "test.sh",
    }
    ids = [t["task_id"] for t in generated["tasks"]]
    assert len(ids) == 600 and ids == sorted(set(ids))
    assert all(
        gen.TASK_ID.match(i) and re.fullmatch(r"[0-9a-f]{64}", t["tree_sha256"])
        for i, t in zip(ids, generated["tasks"], strict=True)
    )
    per_domain = {d: sum(i.startswith(d + "-") for i in ids) for d in gen.PUBLIC_DOMAINS}
    assert per_domain == {d: 100 for d in gen.PUBLIC_DOMAINS}


def test_requirements_are_pinned_with_hashes():
    lines = [
        line
        for line in (DATA / "requirements.txt").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    assert len(lines) == 16
    for line in lines:
        assert re.fullmatch(r"[a-z0-9-]+==[0-9.]+ --hash=sha256:[0-9a-f]{64}", line), line
    pins = dict(line.split(" ")[0].split("==") for line in lines)
    assert pins["pydantic"] == "2.12.5" and pins["pydantic-core"] == "2.41.5"
    assert pins["openai"] == "2.53.0"


def test_tool_definitions_are_upstreams_three():
    tools = json.loads((DATA / "tools.json").read_text())
    assert tools["source"]["verifiers"] == "0.2.1"
    assert [t["function"]["name"] for t in tools["openai_chat_completions"]] == [
        "api_search",
        "api_fetch",
        "base64_encode",
    ]
    for tool in tools["openai_chat_completions"]:
        assert tool["type"] == "function" and tool["function"]["strict"] is True
        params = tool["function"]["parameters"]
        assert params["additionalProperties"] is False
        assert sorted(params["required"]) == sorted(params["properties"])
        assert "world" not in params["properties"]


def test_system_prompt_is_the_pinned_text():
    data = (DATA / "system-prompt.txt").read_bytes()
    assert hashlib.sha256(data).hexdigest() == gen.SYSTEM_PROMPT_SHA256
    assert data.startswith(b"You are a workflow automation agent.") and not data.endswith(b"\n")


def test_shell_scripts_parse():
    for name in ("test.sh", "solve.sh"):
        subprocess.run(["bash", "-n", str(DATA / name)], check=True)


# ------------------------------------------------------------------------------ ab executor


class _Meta:
    def __init__(self, allowed_services=None):
        self.allowed_services = allowed_services


class FakeWorld:
    """Stands in for upstream's WorldState: a dict of apps plus meta."""

    def __init__(self, **state):
        self.meta = _Meta(state.get("meta", {}).get("allowed_services"))
        self.apps = {k: v for k, v in state.items() if k != "meta"}

    def model_dump(self, mode="python"):
        return {"meta": {"allowed_services": self.meta.allowed_services}, **self.apps}

    @classmethod
    def model_validate(cls, data):
        return cls(**copy.deepcopy(data))


def api_search(query: str, top_k: int = 5) -> str:
    return json.dumps({"results": [{"q": query}] * top_k, "count": top_k})


def api_fetch(world, method: str, url: str, params=None, body=None) -> str:
    if url == "raw":  # an assignment without validation: the body string as the model sent it
        world.apps.setdefault("log", []).append(body)
        return f"stored {body}"
    if url == "boom":
        world.apps.setdefault("log", []).append("half")
        raise RuntimeError("router failed")
    if method == "POST":
        world.apps.setdefault("log", []).append(json.loads(body))
        return json.dumps({"ok": True})
    return json.dumps({"method": method, "url": url, "params": params, "body": body})


def base64_encode(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode()


@pytest.fixture
def fake_upstream(monkeypatch, tmp_path):
    pkg = types.ModuleType("automationbench")
    schema = types.ModuleType("automationbench.schema")
    world_mod = types.ModuleType("automationbench.schema.world")
    world_mod.WorldState = FakeWorld
    tools = types.ModuleType("automationbench.tools")
    api = types.ModuleType("automationbench.tools.api")
    api.API_TOOLS = [api_search, api_fetch, base64_encode]
    for name, module in {
        "automationbench": pkg,
        "automationbench.schema": schema,
        "automationbench.schema.world": world_mod,
        "automationbench.tools": tools,
        "automationbench.tools.api": api,
    }.items():
        monkeypatch.setitem(sys.modules, name, module)
    init = tmp_path / "world-init.json"
    init.write_text(
        json.dumps(
            {
                "schema": ab.INIT_SCHEMA,
                "task": "t",
                "allowed_services": ["gmail"],
                "initial_state": {"meta": {"current_time": "x"}, "gmail": {"n": 1}},
            }
        )
    )
    return tmp_path / "state", init


def test_parse_arguments_matches_verifiers_errors():
    assert ab.parse_arguments('{"a": 1}') == {"a": 1}
    with pytest.raises(
        ValueError, match=r"^Expected tool arguments to be a dict, got list: \[1\]$"
    ):
        ab.parse_arguments("[1]")
    with pytest.raises(json.JSONDecodeError):
        ab.parse_arguments("{bad")


def test_update_tool_args_drops_empty_objects_only_and_injects_the_world():
    world = object()
    args = {"a": {}, "b": 0, "c": False, "d": "", "e": [], "f": {"k": 1}}
    assert ab.update_tool_args(args, [], world) == {
        "b": 0,
        "c": False,
        "d": "",
        "e": [],
        "f": {"k": 1},
    }
    assert ab.update_tool_args({"world": 1}, ["world"], world)["world"] is world


def test_run_tool_messages_match_upstream():
    table = ab.tool_table([api_search, api_fetch, base64_encode])
    assert table["api_fetch"][1] == ["world"] and table["api_search"][1] == []
    world = FakeWorld()
    assert ab.run_tool(table, "nope", "{}", world) == ("'nope'", False)
    msg, ran = ab.run_tool(table, "api_search", '{"top_k": 1, "bogus": 2}', world)
    assert msg == "api_search() got an unexpected keyword argument 'bogus'" and ran
    msg, ran = ab.run_tool(table, "api_search", "{bad", world)
    assert msg == "Expecting property name enclosed in double quotes: line 1 column 2 (char 1)"
    assert not ran
    msg, _ = ab.run_tool(table, "api_fetch", '{"method": "GET", "url": "u", "params": {}}', world)
    assert json.loads(msg)["params"] is None
    assert ab.run_tool(table, "api_fetch", '{"method": "GET", "url": "boom"}', world) == (
        "router failed",
        True,
    )


def test_call_persists_the_world_and_journals_every_call(fake_upstream, monkeypatch):
    state_dir, init = fake_upstream
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-reach-tools")
    out = ab.call(
        "api_fetch", '{"method": "POST", "url": "u", "body": "{\\"n\\": 2}"}', state_dir, init
    )
    assert out == '{"ok": true}'
    assert "OPENAI_API_KEY" not in __import__("os").environ
    world = json.loads((state_dir / "world.json").read_text())
    assert world["meta"]["allowed_services"] == ["gmail"]
    assert world["log"] == [{"n": 2}] and world["gmail"] == {"n": 1}
    assert (
        ab.call("api_fetch", '{"method": "GET", "url": "boom"}', state_dir, init) == "router failed"
    )
    assert json.loads((state_dir / "world.json").read_text())["log"] == [{"n": 2}, "half"]
    assert ab.call("api_search", "[1]", state_dir, init).startswith("Expected tool arguments")
    lines = [json.loads(x) for x in (state_dir / "journal.jsonl").read_text().splitlines()]
    assert [x["seq"] for x in lines] == [1, 2, 3]
    assert [x["tool_ran"] for x in lines] == [True, True, False]
    assert lines[0]["arguments"] == '{"method": "POST", "url": "u", "body": "{\\"n\\": 2}"}'
    assert lines[1]["output"] == "router failed"
    final = (state_dir / "world.json").read_bytes().rstrip(b"\n")
    assert lines[2]["world_sha256"] == hashlib.sha256(final).hexdigest()
    assert all(x["schema"] == ab.JOURNAL_SCHEMA for x in lines)


def test_main_forms_and_faults(fake_upstream, monkeypatch, capsysbinary):
    state_dir, init = fake_upstream
    monkeypatch.setattr(ab, "STATE_DIR", state_dir)
    monkeypatch.setattr(ab, "INIT_FILE", init)
    monkeypatch.setattr(ab.call, "__defaults__", (state_dir, init))
    arg = base64.b64encode(b'{"text": "hi"}').decode()
    assert ab.main(["call", "--b64", "base64_encode", arg]) == 0
    assert capsysbinary.readouterr().out == b"aGk="
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(b'{"text": "yo"}')))
    assert ab.main(["call", "base64_encode", "-"]) == 0
    assert capsysbinary.readouterr().out == b"eW8="
    assert ab.main(["search", "x"]) == 2
    assert ab.main(["call", "--b64", "base64_encode", "***"]) == 2
    assert capsysbinary.readouterr().out == b""
    (state_dir / "world.json").write_text("{not json")
    assert ab.main(["call", "api_search", "{}"]) == 2
    captured = capsysbinary.readouterr()
    assert captured.out == b"" and b"executor fault" in captured.err


def test_missing_init_is_an_executor_fault(fake_upstream, tmp_path):
    state_dir, _ = fake_upstream
    with pytest.raises(ab.ExecutorFault):
        ab.call("api_search", "{}", state_dir, tmp_path / "absent.json")


def test_a_lone_surrogate_argument_reaches_the_world_and_is_kept(
    fake_upstream, monkeypatch, capsysbinary
):
    """``{"body": "\\ud83d"}`` is valid JSON whose string has no UTF-8 form. It reaches the
    world and is written, hashed, read back and graded, never an executor fault (exit 2)."""
    state_dir, init = fake_upstream
    monkeypatch.setattr(ab.call, "__defaults__", (state_dir, init))
    arguments = '{"method": "POST", "url": "raw", "body": "\\ud83d"}'
    assert json.loads(arguments)["body"] == "\ud83d"
    b64 = base64.b64encode(arguments.encode()).decode()
    assert ab.main(["call", "--b64", "api_fetch", b64]) == 0
    captured = capsysbinary.readouterr()
    # the tool message holds the string: stdout carries it as surrogatepass bytes
    assert captured.out == b"stored \xed\xa0\xbd" and captured.err == b""
    raw = (state_dir / "world.json").read_bytes()
    assert raw.isascii() and b"\\ud83d" in raw
    assert json.loads(raw)["log"] == ["\ud83d"]
    # the next call reads that world back and keeps the string
    assert ab.main(["call", "api_fetch", '{"method": "POST", "url": "raw", "body": "x"}']) == 0
    assert capsysbinary.readouterr().out == b"stored x"
    raw = (state_dir / "world.json").read_bytes()
    assert json.loads(raw)["log"] == ["\ud83d", "x"]
    journal = (state_dir / "journal.jsonl").read_bytes()
    assert journal.isascii()
    lines = [json.loads(line) for line in journal.decode("ascii").splitlines()]
    assert [x["seq"] for x in lines] == [1, 2] and lines[0]["arguments"] == arguments
    assert lines[0]["output"] == "stored \ud83d" and lines[0]["tool_ran"] is True
    assert lines[1]["world_sha256"] == hashlib.sha256(raw).hexdigest()
    assert ab.world_bytes(FakeWorld(x=["\udfff", "é"])) == (
        b'{"meta":{"allowed_services":null},"x":["\\udfff","\\u00e9"]}'
    )


def test_a_world_with_a_lone_surrogate_is_graded(fake_rubric, tmp_path):
    """check.py reads the executor's world file unchanged and writes a reward for it."""
    grading = tmp_path / "grading.json"
    grading.write_text(json.dumps(_grading([{"type": "t", "key": "\ud83d"}])))
    world = tmp_path / "world.json"
    world.write_bytes(ab.world_bytes(FakeWorld(meta={}, done=["\ud83d"])))
    out = tmp_path / "verifier"
    argv = ["--grading", str(grading), "--world", str(world), "--out-dir", str(out)]
    assert check.main([*argv, "--init", str(tmp_path / "absent.json")]) == 0
    assert parse_reward_json((out / "reward.json").read_bytes())["reward"] == 1_000_000


# ------------------------------------------------------------------------------ check.py


class Registry:
    """A rubric registry stand-in: an assertion passes when its key is in the world's set."""

    @staticmethod
    def check(world, assertion):
        if assertion["type"] == "raises":
            raise KeyError("missing")
        return assertion["key"] in world.apps.get("done", [])


def _partial_credit(state, **kwargs):
    """Upstream's partial_credit algorithm over the stand-in registry."""
    world = state["world"]
    initial = FakeWorld(**state["initial_state"]) if state["initial_state"] else None
    passed = total = 0
    for a in state["info"]["assertions"]:
        result = Registry.check(world, a)
        if a.get("scored") is False or a.get("excluded") is True:
            continue
        if initial is not None and Registry.check(initial, a) and a.get("excluded") is not False:
            if not result:
                total += 1
            continue
        total += 1
        passed += int(result)
    score = passed / total if total else 0.0
    state["partial_credit"] = score
    return score


@pytest.fixture
def fake_rubric(monkeypatch):
    rubric = types.ModuleType("automationbench.rubric")
    rubric.partial_credit = _partial_credit
    rubric.task_completed_correctly = lambda state, **k: float(
        state.get("partial_credit", 0.0) == 1.0
    )
    registry = types.ModuleType("automationbench.rubric.registry")
    registry.AssertionRegistry = Registry
    world_mod = types.ModuleType("automationbench.schema.world")
    world_mod.WorldState = FakeWorld
    for name, module in {
        "automationbench": types.ModuleType("automationbench"),
        "automationbench.rubric": rubric,
        "automationbench.rubric.registry": registry,
        "automationbench.schema": types.ModuleType("automationbench.schema"),
        "automationbench.schema.world": world_mod,
    }.items():
        monkeypatch.setitem(sys.modules, name, module)


def _grading(assertions, done=()):
    return {
        "schema": check.GRADING_SCHEMA,
        "task": "t",
        "assertions": assertions,
        "initial_state": {"meta": {}, "done": list(done)},
    }


def test_grade_numbers(fake_rubric):
    assertions = [
        {"type": "t", "key": "a"},
        {"type": "t", "key": "b"},
        {"type": "t", "key": "g"},
        {"type": "t", "key": "s", "scored": False},
    ]
    grading = _grading(assertions, done=["g"])
    reward, rows = check.grade(grading, FakeWorld(done=["a", "b", "g"]))
    assert reward == {
        "reward": 1.0,
        "partial_credit": 1.0,
        "aa_score": 1.0,
        "objectives": 2,
        "objectives_met": 2,
        "guardrails": 1,
        "guardrails_broken": 0,
        "assertion_error": 0,
        "classification_mismatch": 0,
    }
    assert [r.get("kind") for r in rows] == ["objective", "objective", "guardrail", None]
    reward, _ = check.grade(grading, FakeWorld(done=["a", "b"]))
    assert (reward["reward"], reward["partial_credit"], reward["aa_score"]) == (0.0, 2 / 3, 0.0)
    assert reward["guardrails_broken"] == 1
    reward, _ = check.grade(grading, FakeWorld(done=["a", "g"]))
    assert (reward["reward"], reward["partial_credit"], reward["aa_score"]) == (0.0, 0.5, 0.5)
    reward, _ = check.grade(
        _grading([{"type": "t", "key": "g"}], done=["g"]), FakeWorld(done=["g"])
    )
    assert (reward["reward"], reward["objectives"], reward["aa_score"]) == (0.0, 0, 0.0)


def test_grade_counts_a_handler_error_as_zero(fake_rubric):
    reward, rows = check.grade(_grading([{"type": "raises"}]), FakeWorld(done=[]))
    assert reward["assertion_error"] == 1 and reward["reward"] == 0.0 and rows == []
    assert parse_reward_json(json.dumps(reward).encode())["reward"] == 0


def test_check_main_writes_reward_or_refuses_without_a_world(fake_rubric, tmp_path):
    grading = tmp_path / "grading.json"
    grading.write_text(json.dumps(_grading([{"type": "t", "key": "a"}])))
    init = tmp_path / "init.json"
    init.write_text(
        json.dumps(
            {
                "schema": check.INIT_SCHEMA,
                "allowed_services": ["x"],
                "initial_state": {"meta": {}, "done": []},
            }
        )
    )
    out = tmp_path / "verifier"
    argv = ["--grading", str(grading), "--init", str(init), "--out-dir", str(out)]
    assert check.main([*argv, "--world", str(tmp_path / "absent.json")]) == 0
    reward = parse_reward_json((out / "reward.json").read_bytes())
    assert reward["reward"] == 0 and reward["objectives"] == 1_000_000
    world = tmp_path / "world.json"
    world.write_text(json.dumps({"meta": {}, "done": ["a"]}))
    assert check.main([*argv, "--world", str(world)]) == 0
    assert parse_reward_json((out / "reward.json").read_bytes())["reward"] == 1_000_000
    report = json.loads((out / "automationbench.json").read_text())
    assert report == {
        "task": "t",
        "assertions": [
            {"index": 0, "type": "t", "counted": True, "kind": "objective", "passed": True}
        ],
    }
    world.write_text("{broken")
    (out / "reward.json").unlink()
    assert check.main([*argv, "--world", str(world)]) == 1
    assert not (out / "reward.json").exists()


# ------------------------------------------------------------------------------ fetch_upstream


def test_fetch_upstream_digest_and_install(tmp_path):
    src = tmp_path / "repo"
    _fake_upstream(src)
    (src / "automationbench/domains/sales.py").write_text("ASSERTIONS = ['secret']\n")
    (src / "tool.sh").write_text("#!/bin/sh\n")
    (src / "tool.sh").chmod(0o755)
    entries = fetch.read_tree(_targz(src, "AutomationBench-abc"))
    assert fetch.tree_digest(entries) == tree_sha256(src)
    dest = tmp_path / "dest"
    written = fetch.install(entries, dest)
    files = sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file())
    assert files == [
        "LICENSE",
        "automationbench/__init__.py",
        "automationbench/runner.py",
        "automationbench/task_contract.py",
    ]
    assert written == 4


def test_fetch_upstream_refuses_unsafe_archives(tmp_path):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        info = tarfile.TarInfo("top/../evil")
        archive.addfile(info, io.BytesIO(b""))
    with pytest.raises(SystemExit):
        fetch.read_tree(gzip.compress(raw.getvalue()))
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        info = tarfile.TarInfo("top/automationbench/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        archive.addfile(info)
    entries = fetch.read_tree(gzip.compress(raw.getvalue()))
    with pytest.raises(SystemExit, match="link"):
        fetch.install(entries, tmp_path / "d")
