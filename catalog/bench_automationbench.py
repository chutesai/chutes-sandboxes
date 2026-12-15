"""AutomationBench public set (``automationbench-public``): the generated task source.

Upstream is zapier/AutomationBench 1.0.6 at its release commit (``UPSTREAM``), MIT with a scope
addendum: the 600 scored tasks of the six public domains, 100 each. Upstream defines each task as
a Python dict in ``automationbench/domains/<domain>/tasks.py`` and runs it in-process under
verifiers' ``StatefulToolEnv``; this module writes them as Harbor task directories, in the archive
form of the ``generated`` source kind (chutes.sandbox-generated-tree.v1).

    python3 catalog/bench_automationbench.py generate --inputs <dir> --out <archive.tar> \\
        [--manifest catalog/bench/automationbench-public/generated.json]
    python3 catalog/bench_automationbench.py verify --archive <archive.tar> --manifest <file>
    python3 catalog/bench_automationbench.py selfcheck --archive <archive.tar> --out <file.json>

``<dir>`` holds GitHub's source archive of the pinned commit, ``AutomationBench-<commit>.tar.gz``
(codeload). It is never fetched here: the whole repository tree is checked against
``UPSTREAM["tree_sha256"]`` (``chutes_sandboxes.tree`` digest) before anything is imported.
``generate`` runs under CPython 3.13 with upstream's runtime dependencies (``requirements.txt``)
and imports upstream with ``datasets`` and ``verifiers`` stubbed: neither is needed to build the
tasks (``datasets.Dataset.from_list`` only wraps the list each domain builds). For every task it
does what upstream's dataset builder and ``AutomationBenchEnv.setup_state`` do, with upstream's own
functions:

1. the domain's ``get_<domain>_dataset()`` (the task functions, then ``apply_noise`` seeded by the
   example id), and ``json.loads`` of each row's ``info``;
2. upstream's ``task_contract_sha256`` over the row as received (provenance);
3. ``strip_none_values`` on the initial state and on each assertion, and
   ``compute_allowed_services`` (seeded apps, apps named by assertion types and Zapier tools);
4. the clock: a task whose initial state has no ``meta.current_time`` gets ``FIXED_CLOCK``,
   the 1.0.6 release date of upstream's CHANGELOG.md, after the noise (upstream's noise reads the
   clock it finds, so the background records stay upstream's). Only the world's current time is
   fixed: upstream's tools read it in three places (date literals of google_ads, quickbooks and
   salesforce), and the records they create carry the time they are created
   (``datetime.now()``, as upstream's do); the rubric reads no clock.

Task directory ``tasks/<task_id>/`` (``task_id`` = upstream's task name with ``.`` and ``_`` mapped
to ``-``):

- ``instruction.md``: upstream's user message, verbatim. The system prompt is the same for every
  task (``system-prompt.txt`` here; each task's ``[metadata] system_prompt_sha256``); the hosted
  function-calling agent sends it as upstream's harness does, with the three tool definitions of
  ``tools.json`` here (written from verifiers 0.2.1's own conversion; neither file is in the task).
- ``environment/``: ``Dockerfile`` (``BASE_IMAGE``; the runtime dependencies from upstream's
  ``uv.lock`` with hashes; upstream at the pin from its GitHub source archive, tree-checked, with
  ``automationbench/domains/`` never written; the ``ab`` executor; the task's initial world as
  ``/opt/ab/task/world-init.json``), with ``requirements.txt``, ``fetch_upstream.py``, ``ab`` and
  ``world-init.json`` beside it. Every task's Dockerfile has the same bytes.
- ``tests/``: ``test.sh``, ``check.py`` (upstream's rubric, unchanged, from the image) and
  ``grading.json`` (the assertions and the grader's own copy of the initial state).
- ``solution/solve.sh``: a probe of the executor, not an oracle (no reference solutions).
- ``task.toml``: shared verifier, no network, agent 3600 s, verifier 300 s, 1 CPU / 2 GiB / 1 GiB.

The archive is an uncompressed PAX tar: entries sorted by path, ``mtime`` 0, owner 0/0 with
empty names, directories 0755, files 0644 or 0755; ``GENERATED.json`` (canonical JSON) lists each
task's ``tree_sha256``. The same inputs give the same bytes.

``selfcheck`` (the per-task self-check) runs in a built task image (the runtime is there; the
archive is mounted): for each task, the archive's tree digest; the initial world round-trips
through ``WorldState`` JSON; upstream's rubric runs on the initial world with no handler error;
at least one scored objective is unmet initially; the executor answers a probe (``api_search``,
and an ``api_fetch`` that changes nothing); ``check.py`` on the untouched initial world writes a
valid ``reward.json`` with ``reward`` 0. A failing task gets a proposed exclusion fact
(``exclusion_fact``: reason ``upstream_known_oracle_issue``, detail ``self-check: <failures>``).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import statistics
import sys
import tarfile
import tempfile
import time
import types
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "catalog/bench/automationbench-public"

SET_ID = "automationbench-public"
GENERATOR_MODULE = "catalog/bench_automationbench.py"
GENERATOR_VERSION = 1
GENERATED_SCHEMA = "chutes.sandbox-generated-tree.v1"
INIT_SCHEMA = "chutes.automationbench-world-init.v1"
GRADING_SCHEMA = "chutes.automationbench-grading.v1"

UPSTREAM: dict[str, Any] = {
    "repository": "https://github.com/zapier/AutomationBench",
    "commit": "6d210543b7a046f0f451c828cd2dadef774276eb",
    "version": "1.0.6",
    # chutes_sandboxes.tree.tree_sha256 of the repository at the commit (572 files).
    "tree_sha256": "bd6ab11a289ec4d091a58d817bbba8e4d8e70e378f2677f51b8eaac49f8d61fe",
}
SOURCE_ARCHIVE_URL = (
    "https://codeload.github.com/zapier/AutomationBench/tar.gz/" + UPSTREAM["commit"]
)
INPUT_NAME = f"AutomationBench-{UPSTREAM['commit']}.tar.gz"
# python:3.13-slim, linux/amd64 manifest (Docker Hub, read 2026-12-01).
BASE_IMAGE = (
    "docker.io/library/python:3.13-slim"
    "@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d"
)
# The fixed clock: upstream CHANGELOG.md "## 1.0.6 — 2026-07-31", at 09:00 UTC (the time of day most
# of the 297 tasks that set a clock use).
FIXED_CLOCK = "2026-07-31T09:00:00Z"
PUBLIC_DOMAINS = ("sales", "marketing", "operations", "support", "finance", "hr")
TASKS_PER_DOMAIN = 100
MAX_RESPONSES = 50
# The reason a failed self-check's proposed fact gives: a reviewed reason of catalog/generate.py
# (FACT_REASONS), as the catalog's contract for a set without reference solutions names it.
SELF_CHECK_REASON = "upstream_known_oracle_issue"
SYSTEM_PROMPT_SHA256 = "14339f5624a288c32f4647100b016b4f239cacef35ba9ea9df9a76d2eff11af5"
TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

# Files copied into every task directory: (path in the task, file here, mode).
COPIED = (
    ("environment/requirements.txt", "requirements.txt", 0o644),
    ("environment/fetch_upstream.py", "fetch_upstream.py", 0o644),
    ("environment/ab", "ab.py", 0o755),
    ("tests/test.sh", "test.sh", 0o755),
    ("tests/check.py", "check.py", 0o644),
    ("solution/solve.sh", "solve.sh", 0o755),
)


class GenerateError(ValueError):
    """An input or an upstream task that the generator refuses."""


# ------------------------------------------------------------------------------ helpers


def canonical_json(obj: Any) -> bytes:
    """The generated tree's canonical form (sorted keys, compact, UTF-8) plus a newline."""
    return (
        json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")


def ordered_json(obj: Any) -> bytes:
    """Upstream key order kept (a dict field's order is what the simulated apps iterate)."""
    return (json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def task_id_for(task_name: str) -> str:
    task_id = task_name.replace(".", "-").replace("_", "-")
    if not TASK_ID.match(task_id):
        raise GenerateError(f"task id {task_id!r} (from {task_name!r}) is not a catalog task id")
    return task_id


def _toml_str(value: str) -> str:
    # JSON string escapes are TOML basic-string escapes; the values here are ASCII.
    return json.dumps(value, ensure_ascii=True)


def _load(name: str, path: Path) -> Any:
    """A Python source file as a module, whatever its name (the executor is ``ab``)."""
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None:
        raise GenerateError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def read_upstream(inputs: Path) -> dict[str, dict[str, Any]]:
    """The pinned upstream tree from ``<inputs>/AutomationBench-<commit>.tar.gz``, checked."""
    path = Path(inputs) / INPUT_NAME
    if not path.is_file():
        raise GenerateError(f"missing input {path}")
    fetch = _load("ab_fetch_upstream", DATA / "fetch_upstream.py")
    entries: dict[str, dict[str, Any]] = fetch.read_tree(path.read_bytes())
    digest = fetch.tree_digest(entries)
    if digest != UPSTREAM["tree_sha256"]:
        raise GenerateError(f"upstream tree {digest} is not the pinned {UPSTREAM['tree_sha256']}")
    return entries


def write_tree(entries: dict[str, dict[str, Any]], dest: Path) -> None:
    for rel, entry in sorted(entries.items()):
        if entry["kind"] != "file":
            raise GenerateError(f"unexpected link in upstream: {rel}")
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(entry["data"])


def install_stubs() -> None:
    """``datasets`` and ``verifiers`` stand-ins: enough for upstream's domain and runner modules
    to import. ``Dataset.from_list`` returns the rows it is given (upstream's rows are dicts whose
    ``info`` is already a JSON string, so a real Dataset would change nothing that is used)."""
    datasets = types.ModuleType("datasets")

    class Dataset:
        @staticmethod
        def from_list(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return list(rows)

    def concatenate_datasets(parts: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
        return [row for part in parts for row in part]

    datasets.Dataset = Dataset  # type: ignore[attr-defined]
    datasets.concatenate_datasets = concatenate_datasets  # type: ignore[attr-defined]
    verifiers = types.ModuleType("verifiers")
    verifiers.StatefulToolEnv = type("StatefulToolEnv", (), {})  # type: ignore[attr-defined]
    vtypes = types.ModuleType("verifiers.types")
    vtypes.AssistantMessage = type("AssistantMessage", (), {})  # type: ignore[attr-defined]
    vtypes.ToolMessage = type("ToolMessage", (), {})  # type: ignore[attr-defined]
    verifiers.types = vtypes  # type: ignore[attr-defined]
    sys.modules["datasets"] = datasets
    sys.modules["verifiers"] = verifiers
    sys.modules["verifiers.types"] = vtypes


# ------------------------------------------------------------------------------ upstream tasks


def load_tasks(src: Path) -> list[dict[str, Any]]:
    """Every scored public task, as upstream's harness would set it up (module docstring)."""
    install_stubs()
    sys.path.insert(0, str(src))
    os.environ.pop("OPENAI_API_KEY", None)
    import automationbench.domains as domains
    from automationbench.runner import compute_allowed_services, strip_none_values
    from automationbench.task_contract import task_contract_sha256

    if list(domains.PUBLIC_DOMAINS) != list(PUBLIC_DOMAINS):
        raise GenerateError(f"upstream PUBLIC_DOMAINS is {domains.PUBLIC_DOMAINS}")
    system_prompt = (DATA / "system-prompt.txt").read_text(encoding="utf-8")
    if hashlib.sha256(system_prompt.encode("utf-8")).hexdigest() != SYSTEM_PROMPT_SHA256:
        raise GenerateError("system-prompt.txt is not the pinned system prompt")
    records: list[dict[str, Any]] = []
    for domain in PUBLIC_DOMAINS:
        rows = domains.DOMAINS[domain]()
        if len(rows) != TASKS_PER_DOMAIN:
            raise GenerateError(f"{domain}: {len(rows)} tasks, expected {TASKS_PER_DOMAIN}")
        for row in rows:
            records.append(
                task_record(
                    domain,
                    row,
                    system_prompt,
                    strip_none_values,
                    compute_allowed_services,
                    task_contract_sha256,
                )
            )
    names = [r["task_name"] for r in records]
    ids = [r["task_id"] for r in records]
    if len(set(names)) != len(names) or len(set(ids)) != len(ids):
        raise GenerateError("task names or task ids are not unique")
    return sorted(records, key=lambda r: r["task_id"])


def task_record(
    domain: str,
    row: dict[str, Any],
    system_prompt: str,
    strip_none_values: Any,
    compute_allowed_services: Any,
    task_contract_sha256: Any,
) -> dict[str, Any]:
    """One upstream dataset row as ``AutomationBenchEnv.setup_state`` prepares it, plus the fixed
    clock."""
    info = json.loads(row["info"])
    task_name = info["task_name"]
    if not task_name.startswith(domain + "."):
        raise GenerateError(f"{task_name}: not in domain {domain}")
    prompt = row["prompt"]
    roles = [message.get("role") for message in prompt]
    if roles != ["system", "user"]:
        raise GenerateError(f"{task_name}: prompt roles {roles}")
    if prompt[0]["content"] != system_prompt:
        raise GenerateError(f"{task_name}: the system prompt differs from the pinned one")
    contract = task_contract_sha256(example_id=row["example_id"], prompt=prompt, info=info)
    info = copy.deepcopy(info)
    initial_state = strip_none_values(info.get("initial_state", {}))
    assertions = [strip_none_values(a) for a in info["assertions"]]
    allowed = compute_allowed_services(initial_state, assertions, info.get("zapier_tools", []))
    meta = initial_state.setdefault("meta", {})
    if "current_time" in meta:
        clock = {"source": "task", "current_time": str(meta["current_time"])}
    else:
        meta["current_time"] = FIXED_CLOCK
        clock = {"source": "fixed", "current_time": FIXED_CLOCK}
    return {
        "task_id": task_id_for(task_name),
        "task_name": task_name,
        "domain": domain,
        "example_id": row["example_id"],
        "user_prompt": prompt[1]["content"],
        "contract_sha256": contract,
        "initial_state": initial_state,
        "assertions": assertions,
        "allowed_services": allowed,
        "clock": clock,
    }


# ------------------------------------------------------------------------------ task files


def dockerfile() -> str:
    """The same bytes for every task; only the build context's world-init.json differs."""
    return (
        f"# AutomationBench {UPSTREAM['version']} public set (generated by {GENERATOR_MODULE}\n"
        f"# version {GENERATOR_VERSION}). Every task has this Dockerfile; its world-init.json differs.\n"
        f"FROM {BASE_IMAGE}\n"
        "COPY requirements.txt /opt/ab/requirements.txt\n"
        "RUN SOURCE_DATE_EPOCH=0 pip install --no-cache-dir --disable-pip-version-check "
        "--no-deps --require-hashes --only-binary :all: -r /opt/ab/requirements.txt\n"
        "COPY fetch_upstream.py /opt/ab/fetch_upstream.py\n"
        "RUN python3 -I -B /opt/ab/fetch_upstream.py \\\n"
        f"        --url {SOURCE_ARCHIVE_URL} \\\n"
        f"        --tree-sha256 {UPSTREAM['tree_sha256']} \\\n"
        "        --dest /opt/ab/upstream \\\n"
        "    && python3 -I -m compileall -q -f --invalidation-mode checked-hash /opt/ab/upstream\n"
        "COPY ab /usr/local/bin/ab\n"
        "COPY world-init.json /opt/ab/task/world-init.json\n"
    )


def task_toml(record: dict[str, Any]) -> str:
    description = (
        f"AutomationBench {UPSTREAM['version']} public set, {record['domain']} domain, "
        f"upstream task {record['task_name']}"
    )
    return "\n".join(
        [
            'schema_version = "1.4"',
            "",
            "[task]",
            f"name = {_toml_str('automationbench/' + record['task_id'])}",
            f"description = {_toml_str(description)}",
            f'keywords = ["automationbench", {_toml_str(record["domain"])}]',
            "",
            "[metadata]",
            f"upstream_repository = {_toml_str(UPSTREAM['repository'])}",
            f"upstream_commit = {_toml_str(UPSTREAM['commit'])}",
            f"upstream_version = {_toml_str(UPSTREAM['version'])}",
            f"upstream_task_name = {_toml_str(record['task_name'])}",
            f"upstream_example_id = {int(record['example_id'])}",
            f"upstream_task_contract_sha256 = {_toml_str(record['contract_sha256'])}",
            f"system_prompt_sha256 = {_toml_str(SYSTEM_PROMPT_SHA256)}",
            'toolset = "api"',
            f"max_responses = {MAX_RESPONSES}",
            f"clock = {_toml_str(record['clock']['source'])}",
            f"current_time = {_toml_str(record['clock']['current_time'])}",
            "",
            "[environment]",
            "build_timeout_sec = 600.0",
            "cpus = 1",
            "memory_mb = 2048",
            "storage_mb = 1024",
            'network_mode = "no-network"',
            "",
            "[agent]",
            "timeout_sec = 3600.0",
            "",
            "[verifier]",
            'environment_mode = "shared"',
            "timeout_sec = 300.0",
            'network_mode = "no-network"',
            "",
        ]
    )


def task_files(record: dict[str, Any]) -> dict[str, tuple[bytes, int]]:
    """Path in the task directory -> (bytes, mode)."""
    init = {
        "schema": INIT_SCHEMA,
        "task": record["task_name"],
        "allowed_services": record["allowed_services"],
        "initial_state": record["initial_state"],
    }
    grading = {
        "schema": GRADING_SCHEMA,
        "task": record["task_name"],
        "assertions": record["assertions"],
        "initial_state": record["initial_state"],
    }
    files: dict[str, tuple[bytes, int]] = {
        "task.toml": (task_toml(record).encode("utf-8"), 0o644),
        "instruction.md": (record["user_prompt"].encode("utf-8"), 0o644),
        "environment/Dockerfile": (dockerfile().encode("utf-8"), 0o644),
        "environment/world-init.json": (ordered_json(init), 0o644),
        "tests/grading.json": (ordered_json(grading), 0o644),
    }
    for rel, name, mode in COPIED:
        files[rel] = ((DATA / name).read_bytes(), mode)
    return files


# ------------------------------------------------------------------------------ the archive


def tree_sha256_of(files: dict[str, tuple[bytes, int]], scratch: Path) -> str:
    """``chutes_sandboxes.tree.tree_sha256`` of the task directory these files make."""
    sys.path.insert(0, str(ROOT / "src"))
    from chutes_sandboxes.tree import tree_sha256

    if scratch.exists():
        shutil.rmtree(scratch)
    for rel, (data, mode) in files.items():
        path = scratch / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
    try:
        return tree_sha256(scratch)
    finally:
        shutil.rmtree(scratch)


def copied_files_sha256() -> dict[str, str]:
    return {
        name: hashlib.sha256((DATA / name).read_bytes()).hexdigest()
        for name in sorted({name for _, name, _ in COPIED})
    }


def _add(archive: tarfile.TarFile, name: str, data: bytes | None, mode: int) -> None:
    info = tarfile.TarInfo(name)
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mode = mode
    if data is None:
        info.type = tarfile.DIRTYPE
        archive.addfile(info)
    else:
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))


def build_archive(records: list[dict[str, Any]], scratch: Path) -> tuple[bytes, dict[str, Any]]:
    """The archive bytes and its GENERATED.json object."""
    entries: dict[str, tuple[bytes | None, int]] = {"tasks": (None, 0o755)}
    tasks = []
    for record in sorted(records, key=lambda r: r["task_id"]):
        files = task_files(record)
        tasks.append(
            {
                "task_id": record["task_id"],
                "tree_sha256": tree_sha256_of(files, scratch / record["task_id"]),
            }
        )
        base = f"tasks/{record['task_id']}"
        entries[base] = (None, 0o755)
        for rel, (data, mode) in files.items():
            parts = rel.split("/")
            for depth in range(1, len(parts)):
                entries[f"{base}/{'/'.join(parts[:depth])}"] = (None, 0o755)
            entries[f"{base}/{rel}"] = (data, mode)
    generated = {
        "schema": GENERATED_SCHEMA,
        "set_id": SET_ID,
        "generator": {"module": GENERATOR_MODULE, "version": GENERATOR_VERSION},
        "upstream": {
            **UPSTREAM,
            "source_archive": SOURCE_ARCHIVE_URL,
            "base_image": BASE_IMAGE,
            "domains": list(PUBLIC_DOMAINS),
            "fixed_clock": FIXED_CLOCK,
            "system_prompt_sha256": SYSTEM_PROMPT_SHA256,
            # The files every task carries from here (ours, at the generator's commit): a
            # manifest whose digests differ from the committed files is stale.
            "files_sha256": copied_files_sha256(),
        },
        "tasks": tasks,
    }
    entries["GENERATED.json"] = (canonical_json(generated), 0o644)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in sorted(entries):
            payload, mode = entries[name]
            _add(archive, name, payload, mode)
    return buffer.getvalue(), generated


def manifest_for(data: bytes, generated: dict[str, Any]) -> dict[str, Any]:
    return {
        "archive_sha256": hashlib.sha256(data).hexdigest(),
        "archive_bytes": len(data),
        "generated": generated,
    }


def read_generated(data: bytes) -> dict[str, Any]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        handle = archive.extractfile(archive.getmember("GENERATED.json"))
        if handle is None:
            raise GenerateError("GENERATED.json is not a file")
        raw = handle.read()
    generated = json.loads(raw)
    if raw != canonical_json(generated):
        raise GenerateError("GENERATED.json is not canonical")
    if generated.get("schema") != GENERATED_SCHEMA or generated.get("set_id") != SET_ID:
        raise GenerateError("GENERATED.json is not this set's generated tree")
    return generated


def generate(inputs: Path, out: Path, manifest: Path | None) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="bench-ab-gen-") as tmp:
        work = Path(tmp)
        write_tree(read_upstream(inputs), work / "upstream")
        records = load_tasks(work / "upstream")
        data, generated = build_archive(records, work / "scratch")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    doc = manifest_for(data, generated)
    if manifest is not None:
        manifest.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def verify(archive: Path, manifest: Path) -> dict[str, Any]:
    data = archive.read_bytes()
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    if hashlib.sha256(data).hexdigest() != doc["archive_sha256"]:
        raise GenerateError("the archive's sha256 is not the manifest's")
    if len(data) != doc["archive_bytes"]:
        raise GenerateError("the archive's size is not the manifest's")
    if read_generated(data) != doc["generated"]:
        raise GenerateError("GENERATED.json is not the manifest's")
    return doc


# ------------------------------------------------------------------------------ self-check


def exclusion_fact(task_id: str, failures: str) -> dict[str, Any]:
    """A proposed ``catalog/exclusions.json`` fact for a task that fails the self-check, in the
    form ``catalog/generate.py load_exclusions`` reads: reason ``upstream_known_oracle_issue`` (a
    reviewed reason; AutomationBench has no oracle, so the self-check stands in for it), detail
    ``self-check: <failures>``, matched by task id, with its source."""
    return {
        "set_id": SET_ID,
        "match": {"task_id": task_id},
        "reason": SELF_CHECK_REASON,
        "detail": f"self-check: {failures}"[:500],
        "source": f"{GENERATOR_MODULE} selfcheck",
    }


def check_task(task_dir: Path, expected_tree: str, work: Path) -> dict[str, Any]:
    """The per-task self-check (module docstring). Returns the task's result row."""
    sys.path.insert(0, str(ROOT / "src"))
    from automationbench.rubric import partial_credit
    from automationbench.rubric.registry import AssertionRegistry
    from automationbench.schema.world import WorldState

    from chutes_sandboxes.rewards import parse_reward_json
    from chutes_sandboxes.tree import tree_sha256

    row: dict[str, Any] = {"task_id": task_dir.name, "failures": []}
    fail = row["failures"].append
    if tree_sha256(task_dir) != expected_tree:
        fail("tree: the extracted tree is not GENERATED.json's")
    init_file = task_dir / "environment/world-init.json"
    init_bytes = init_file.read_bytes()
    init = json.loads(init_bytes)
    grading = json.loads((task_dir / "tests/grading.json").read_bytes())
    row["world_init_bytes"] = len(init_bytes)
    row["assertions"] = len(grading["assertions"])
    row["clock"] = init["initial_state"]["meta"]["current_time"]
    # 1. the initial world round-trips through WorldState JSON
    try:
        world = WorldState(**copy.deepcopy(init["initial_state"]))
        world.meta.allowed_services = init["allowed_services"]
        dump = world.model_dump(mode="json")
        again = WorldState.model_validate(json.loads(json.dumps(dump))).model_dump(mode="json")
        if again != dump:
            fail("round_trip: WorldState JSON does not round-trip")
        row["world_bytes"] = len(json.dumps(dump, ensure_ascii=True, separators=(",", ":")))
    except Exception as exc:
        fail(f"round_trip: {type(exc).__name__}: {str(exc)[:300]}")
        return row
    # 2. upstream's rubric on the initial world: no handler error; an objective unmet initially
    initial_world = WorldState(**copy.deepcopy(grading["initial_state"]))
    objectives = guardrails = 0
    for index, assertion in enumerate(grading["assertions"]):
        if assertion.get("scored") is False or assertion.get("excluded") is True:
            continue
        try:
            passed = bool(AssertionRegistry.check(initial_world, assertion))
            AssertionRegistry.check(world, assertion)
        except Exception as exc:
            fail(f"handler_error: assertion {index} {assertion['type']}: {type(exc).__name__}")
            continue
        if passed and assertion.get("excluded") is not False:
            guardrails += 1
        else:
            objectives += 1
    row["objectives"], row["guardrails"] = objectives, guardrails
    try:
        state = {
            "info": {"assertions": grading["assertions"]},
            "world": world,
            "initial_state": copy.deepcopy(grading["initial_state"]),
        }
        row["initial_partial_credit"] = partial_credit(state)
    except Exception as exc:
        fail(f"rubric: partial_credit raised {type(exc).__name__}")
    if objectives == 0:
        fail("no_objective: every scored assertion already passes initially (unwinnable)")
    # 3. the executor answers a probe; the api_fetch probe changes nothing
    ab = _load("ab_executor", task_dir / "environment/ab")
    state_dir = work / "state"
    shutil.rmtree(state_dir, ignore_errors=True)
    t0 = time.monotonic()
    search = ab.call("api_search", '{"query": "list messages", "top_k": 1}', state_dir, init_file)
    t1 = time.monotonic()
    before = (state_dir / "world.json").read_bytes()
    fetch = ab.call(
        "api_fetch",
        '{"method": "GET", "url": "https://api.example.invalid/probe"}',
        state_dir,
        init_file,
    )
    t2 = time.monotonic()
    after = (state_dir / "world.json").read_bytes()
    row["probe_ms"] = [round((t1 - t0) * 1000), round((t2 - t1) * 1000)]
    if not search.startswith('{"results": [') or json.loads(search)["count"] != 1:
        fail("probe: api_search did not answer")
    if '"code": 404' not in fetch:
        fail("probe: api_fetch did not answer")
    if before != after:
        fail("probe: the read-only api_fetch changed the world")
    journal = (state_dir / "journal.jsonl").read_text("utf-8").splitlines()
    if [json.loads(line)["seq"] for line in journal] != [1, 2]:
        fail("probe: the journal is not two calls")
    # 4. check.py on the untouched and on the probed initial world: reward.json, reward 0
    check = _load("ab_check", task_dir / "tests/check.py")
    worlds = (("untouched", work / "absent.json"), ("probed", state_dir / "world.json"))
    for label, world_file in worlds:
        out_dir = work / f"verifier-{label}"
        shutil.rmtree(out_dir, ignore_errors=True)
        argv = ["--grading", str(task_dir / "tests/grading.json"), "--world", str(world_file)]
        argv += ["--init", str(init_file), "--out-dir", str(out_dir)]
        status = check.main(argv)
        if status != 0:
            fail(f"check_{label}: exit {status}")
            continue
        raw = (out_dir / "reward.json").read_bytes()
        try:
            micros = parse_reward_json(raw)
        except Exception as exc:
            fail(f"check_{label}: reward.json invalid: {exc}")
            continue
        reward = json.loads(raw)
        if micros.get("reward") != 0:
            fail(f"check_{label}: reward {reward.get('reward')} on the initial world")
        if reward.get("assertion_error") or reward.get("classification_mismatch"):
            fail(f"check_{label}: {json.dumps(reward, sort_keys=True)}")
        row[f"check_{label}"] = reward
    return row


def selfcheck(archive: Path, out: Path, only: list[str] | None = None) -> dict[str, Any]:
    os.environ["AUTOMATIONBENCH_STRICT_ASSERTIONS"] = "1"
    os.environ.pop("OPENAI_API_KEY", None)
    data = archive.read_bytes()
    generated = read_generated(data)
    expected = {t["task_id"]: t["tree_sha256"] for t in generated["tasks"]}
    wanted = list(expected) if not only else only
    rows = []
    with tempfile.TemporaryDirectory(prefix="bench-ab-check-") as tmp:
        work = Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            members = [m for m in tar.getmembers() if m.name.startswith("tasks/")]
            tar.extractall(work / "x", members=members, filter="data")
        for task_id in wanted:
            row = check_task(work / "x/tasks" / task_id, expected[task_id], work / "run")
            row["passed"] = not row["failures"]
            rows.append(row)
    facts = [exclusion_fact(r["task_id"], "; ".join(r["failures"])) for r in rows if r["failures"]]
    sizes = [r["world_init_bytes"] for r in rows if "world_init_bytes" in r]
    probe = [ms for r in rows for ms in r.get("probe_ms", [])]
    summary: dict[str, Any] = {
        "archive_sha256": hashlib.sha256(data).hexdigest(),
        "tasks": len(rows),
        "passed": sum(r["passed"] for r in rows),
        "failed": [r["task_id"] for r in rows if not r["passed"]],
        "clock_fixed": sum(r.get("clock") == FIXED_CLOCK for r in rows),
    }
    if sizes:
        summary["world_init_bytes"] = {
            "min": min(sizes),
            "median": int(statistics.median(sizes)),
            "max": max(sizes),
            "total": sum(sizes),
        }
    if probe:
        summary["in_process_call_ms"] = {"median": statistics.median(probe), "max": max(probe)}
    result = {"summary": summary, "facts": facts, "tasks": rows}
    out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return result


# ------------------------------------------------------------------------------ CLI


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="AutomationBench public set generator")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--inputs", type=Path, required=True)
    gen.add_argument("--out", type=Path, required=True)
    gen.add_argument("--manifest", type=Path)
    ver = sub.add_parser("verify")
    ver.add_argument("--archive", type=Path, required=True)
    ver.add_argument("--manifest", type=Path, default=DATA / "generated.json")
    chk = sub.add_parser("selfcheck")
    chk.add_argument("--archive", type=Path, required=True)
    chk.add_argument("--out", type=Path, required=True)
    chk.add_argument("--tasks", help="comma-separated task ids (default: all)")
    args = parser.parse_args(argv)
    if args.command == "generate":
        doc = generate(args.inputs, args.out, args.manifest)
        summary = {
            "archive_sha256": doc["archive_sha256"],
            "archive_bytes": doc["archive_bytes"],
            "tasks": len(doc["generated"]["tasks"]),
        }
        print(json.dumps(summary))
    elif args.command == "verify":
        doc = verify(args.archive, args.manifest)
        print(f"ok {doc['archive_sha256']} {doc['archive_bytes']}")
    else:
        only = args.tasks.split(",") if args.tasks else None
        print(json.dumps(selfcheck(args.archive, args.out, only)["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
