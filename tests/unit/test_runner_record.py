"""The runner build record ``chutes.sandbox-runner-build-record.v2`` (v1 with ``session_start``, the
harnesses harbor and qa) and the runner image recipe.

- This package's validator agrees with every valid and invalid case of the sandbox API's offline
  ``runner_builds`` vector (``tests/fixtures/api/runner_builds_v2.json``, a byte copy of the sandbox
  API's ``tests/vectors/sandbox_runner/runner_build_record_v2.json``), refusal texts included.
- The same for the QA record vector this repository owns
  (``tests/fixtures/runner_build_record/qa_v2.json``, ``tests/fakes/runner_record_vectors.py``),
  which chutes-api copies and holds its own validator to.
- ``tasks[]`` come from the baked trees with ``evidence_tree`` and ``budgets``; a tree that
  differs from the reviewed one stops the build.
- The recipe, on a fake executor: stage image, closure check, probe, in-TD verifier check, record
  layer, final archive; the record validates, its baked view is the image's last layer, and a
  failed check, probe or verifier check, or a staged wheel other than the lock's, writes nothing.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from chutes_sandboxes_builder import oci
from chutes_sandboxes_builder import runner_record as rr
from chutes_sandboxes_builder.batch import CommandFailed
from chutes_sandboxes_builder.recipes import runner as recipe
from chutes_sandboxes_runner import budgets
from chutes_sandboxes_runner import sandbox_session as ss

from chutes_sandboxes.canonical import canonical_sha256
from chutes_sandboxes.catalog import evidence_tree
from tests.conftest import REPO_ROOT
from tests.fakes import runner_record_vectors as qa_vectors
from tests.fakes.oci_archive import make_oci_archive

API_VECTOR = REPO_ROOT / "tests/fixtures/api/runner_builds_v2.json"
VECTOR = json.loads(API_VECTOR.read_text())
# The QA record vector this repository owns (chutes-api holds a byte copy).
QA_VECTOR = json.loads(qa_vectors.VECTOR.read_text())
PIN_TREE = "8ccd94a2aa78c479a9a2016a6a3da6f7e051f1278aeb6b908d336b8dd0170983"
BASE = "docker.io/library/python:3.12-slim-bookworm@sha256:" + "5" * 64
UV_IMAGE = "ghcr.io/astral-sh/uv:0.7.13@sha256:" + "7" * 64
MIRROR = "198.51.100.10:5002"


# ------------------------------------------------------ the sandbox API's vector


def test_the_vector_is_the_apis_runner_record_vector() -> None:
    assert VECTOR["schema"] == "chutes.sandbox-runner-build-record-vectors.v1"
    assert [c["name"] for c in VECTOR["valid"]] == ["harbor", "qa"]
    assert len(VECTOR["invalid"]) == 20


@pytest.mark.parametrize("case", VECTOR["valid"], ids=lambda c: c["name"])
def test_every_valid_case_of_the_apis_vector_validates(case: dict) -> None:
    record = rr.validate_runner_record(case["record"])
    assert rr.runner_record_sha256(record) == case["build_record_sha256"]


@pytest.mark.parametrize("case", VECTOR["invalid"], ids=lambda c: c["name"])
def test_every_invalid_case_of_the_apis_vector_is_refused_for_its_reason(case: dict) -> None:
    with pytest.raises(rr.RunnerRecordError) as info:
        rr.validate_runner_record(case["record"])
    assert case["refusal_contains"] in str(info.value)


def _valid() -> dict:
    return json.loads(json.dumps(VECTOR["valid"][0]["record"]))


def test_files_sha256_is_the_canonical_sha256_of_the_files() -> None:
    record = _valid()
    record["closure"]["files"][0]["size"] += 1
    with pytest.raises(rr.RunnerRecordError, match="files_sha256"):
        rr.validate_runner_record(record)


def test_phase_budgets_are_budgets_py() -> None:
    assert _valid()["phase_budgets"] == budgets.phase_budgets()
    record = _valid()
    record["phase_budgets"]["session_start"] = 1649
    with pytest.raises(rr.RunnerRecordError, match="session_start is 1649, not 1650"):
        rr.validate_runner_record(record)


def test_the_schema_file_is_the_closed_schema() -> None:
    schema = json.loads(rr.SCHEMA_PATH.read_text())
    assert schema["$id"] == rr.SCHEMA_ID == "chutes.sandbox-runner-build-record.v2"
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(_valid())


def test_the_record_file_is_canonical_and_bounded(tmp_path: Path) -> None:
    record = _valid()
    path = tmp_path / "record.json"
    path.write_bytes(rr.record_file_bytes(record))
    assert rr.read_record_file(path) == record
    path.write_text(json.dumps(record, indent=1))
    with pytest.raises(rr.RunnerRecordError, match="canonical"):
        rr.read_record_file(path)


def test_the_baked_view_drops_only_the_post_build_fields() -> None:
    record = _valid()
    baked = rr.baked_view(record)
    assert set(record) - set(baked) == {"image", "checks", "builder"}
    rr.check_baked(record, baked)
    other = dict(baked, caches="baked")
    with pytest.raises(rr.RunnerRecordError, match="baked view"):
        rr.check_baked(record, other)


# --------------------------------------------------------------------------- tasks[]


def _harbor_task(root: Path, set_id: str, task_id: str, toml: str) -> Path:
    task = root / set_id / task_id
    (task / "tests").mkdir(parents=True)
    (task / "instruction.md").write_text(f"do {task_id}\n")
    (task / "task.toml").write_text(toml)
    (task / "tests/test.sh").write_text("#!/bin/bash\nexit 0\n")
    return task


def _candidate(*sets: dict) -> dict:
    return {"schema": "chutes.sandbox-candidate-catalog.v1", "sets": list(sets)}


def _harbor_set(set_id: str, tasks: Mapping[str, str]) -> dict:
    return {
        "set_id": set_id,
        "harness": "harbor",
        "grading_mode": "shared",
        "source": {
            "kind": "git",
            "repository": "https://example.org/harbor-datasets",
            "commit": "a" * 40,
            "path": set_id,
        },
        "tasks": [{"task_id": t, "tree_sha256": tree} for t, tree in tasks.items()],
    }


def test_harbor_entries_come_from_the_baked_trees_and_task_toml(tmp_path: Path) -> None:
    tasks_root = tmp_path / "tasks"
    a = _harbor_task(
        tasks_root,
        "terminal-bench-2",
        "a",
        "[environment]\nbuild_timeout_sec = 1800.0\n[agent]\ntimeout_sec = 900.0\n",
    )
    b = _harbor_task(tasks_root, "terminal-bench-2", "b", "[verifier]\ntimeout_sec = 3000\n")
    trees = {
        name: evidence_tree("harbor", "terminal-bench-2", task_dir=d)
        for name, d in (("a", a), ("b", b))
    }
    entries = rr.harbor_entries(
        _candidate(_harbor_set("terminal-bench-2", trees)), "terminal-bench-2", tasks_root
    )
    assert entries == [
        {
            "set_id": "terminal-bench-2",
            "task_id": "a",
            "path": "/opt/runner/tasks/terminal-bench-2/a",
            "tree_sha256": trees["a"],
            "build_tree_sha256": trees["a"],
            "timeouts": {"build": 1800, "setup": 360, "agent": 900, "verifier": 600},
            "attempts_allowed": 2,
        },
        {
            "set_id": "terminal-bench-2",
            "task_id": "b",
            "path": "/opt/runner/tasks/terminal-bench-2/b",
            "tree_sha256": trees["b"],
            "build_tree_sha256": trees["b"],
            "timeouts": {"build": 600, "setup": 360, "agent": 3600, "verifier": 3000},
            "attempts_allowed": 2,
        },
    ]
    # The record's timeouts are the ones budgets.py reads for the runner (harbor_run).
    import tomllib

    for entry, task in zip(entries, (a, b), strict=True):
        config = tomllib.loads((task / "task.toml").read_text())
        assert entry["timeouts"] == budgets.harbor_timeouts(config)


def test_a_baked_tree_that_differs_from_the_pin_stops_the_build(tmp_path: Path) -> None:
    tasks_root = tmp_path / "tasks"
    _harbor_task(tasks_root, "terminal-bench-2", "a", "")
    candidate = _candidate(_harbor_set("terminal-bench-2", {"a": "0" * 64}))
    with pytest.raises(rr.RunnerRecordError, match="differs from the pin"):
        rr.harbor_entries(candidate, "terminal-bench-2", tasks_root)


def test_a_fractional_timeout_stops_the_build(tmp_path: Path) -> None:
    tasks_root = tmp_path / "tasks"
    task = _harbor_task(tasks_root, "terminal-bench-2", "a", "[agent]\ntimeout_sec = 900.5\n")
    tree = evidence_tree("harbor", "terminal-bench-2", task_dir=task)
    candidate = _candidate(_harbor_set("terminal-bench-2", {"a": tree}))
    with pytest.raises(rr.RunnerRecordError, match="whole seconds"):
        rr.harbor_entries(candidate, "terminal-bench-2", tasks_root)


# ------------------------------------------------------------------ closure manifest


def test_the_closure_manifest_lists_files_and_links_and_leaves_out_the_baked_record(
    tmp_path: Path,
) -> None:
    rootfs = tmp_path / "rootfs"
    venv = rootfs / "opt/runner/.venv/bin"
    venv.mkdir(parents=True)
    (venv / "python").symlink_to("/usr/local/bin/python3.12")
    (rootfs / "opt/runner/tasks/s/t").mkdir(parents=True)
    (rootfs / "opt/runner/tasks/s/t/a.txt").write_text("a")
    (rootfs / "opt/runner/runner-build-record.json").write_text("{}")
    entry = rootfs / "usr/local/bin/chutes-runner-td"
    entry.parent.mkdir(parents=True)
    entry.write_text("#!/bin/sh\n")
    entry.chmod(0o755)
    closure = rr.closure_manifest(rootfs, ("/opt/runner", "/usr/local/bin/chutes-runner-td"))
    paths = [f["path"] for f in closure["files"]]
    assert paths == [
        "/opt/runner/.venv/bin/python",
        "/opt/runner/tasks/s/t/a.txt",
        "/usr/local/bin/chutes-runner-td",
    ]
    link, text, run = closure["files"]
    assert link["mode"] == 0o120777 and link["size"] == len("/usr/local/bin/python3.12")
    assert text["mode"] & 0o777 == (rootfs / "opt/runner/tasks/s/t/a.txt").stat().st_mode & 0o777
    assert run["mode"] == 0o755
    assert closure["file_count"] == 3 and closure["files_sha256"] == canonical_sha256(
        closure["files"]
    )


# ----------------------------------------------------------------- reading the stage


def test_extract_rootfs_applies_whiteouts_and_keeps_modes(tmp_path: Path) -> None:
    archive = tmp_path / "stage.oci.tar"
    make_oci_archive(
        archive,
        [
            {
                "etc/os-release": b"ID=debian\n",
                "opt/runner/a.py": b"a",
                "opt/runner/gone.py": b"x",
                "opt/runner/d/old.py": b"o",
            },
            {
                "opt/runner/.wh.gone.py": b"",
                "opt/runner/d/.wh..wh..opq": b"",
                "opt/runner/d/new.py": b"n",
                "usr/local/bin/chutes-runner-td": b"#!/bin/sh\n",
            },
        ],
        modes={"usr/local/bin/chutes-runner-td": 0o755},
        symlinks={"opt/runner/link": "a.py"},
    )
    rootfs = tmp_path / "rootfs"
    recipe.extract_rootfs(archive, rootfs)
    found = sorted(
        p.relative_to(rootfs).as_posix()
        for p in rootfs.rglob("*")
        if not p.is_dir() or p.is_symlink()
    )
    assert found == [
        "opt/runner/a.py",
        "opt/runner/d/new.py",
        "opt/runner/link",
        "usr/local/bin/chutes-runner-td",
    ]
    assert (rootfs / "usr/local/bin/chutes-runner-td").stat().st_mode & 0o777 == 0o755
    assert not (rootfs / "etc").exists()


def test_extract_rootfs_refuses_an_escaping_member(tmp_path: Path) -> None:
    archive = tmp_path / "stage.oci.tar"
    make_oci_archive(archive, [{"opt/runner/../../x": b"x"}])
    with pytest.raises(recipe.RunnerBuildFailed, match="unsafe member"):
        recipe.extract_rootfs(archive, tmp_path / "rootfs")


def test_extract_rootfs_skips_a_layers_root_directory_entry(tmp_path: Path) -> None:
    """The pinned Debian base's first layer begins with its root directory entry ``.``; it is the
    root itself, never under a selected prefix, and is skipped. A ``.`` that is not a directory, and
    ``..``, stay refused."""
    archive = tmp_path / "stage.oci.tar"
    make_oci_archive(archive, [{".": None, "./opt/runner/a.py": b"a"}])
    rootfs = tmp_path / "rootfs"
    recipe.extract_rootfs(archive, rootfs)
    assert (rootfs / "opt/runner/a.py").read_bytes() == b"a"
    for name in (".", ".."):
        bad = tmp_path / f"bad{len(name)}.oci.tar"
        make_oci_archive(bad, [{name: b"x"}])
        with pytest.raises(recipe.RunnerBuildFailed, match="unsafe member"):
            recipe.extract_rootfs(bad, tmp_path / f"r{len(name)}")


def test_a_layer_writing_through_a_link_is_refused(tmp_path: Path) -> None:
    archive = tmp_path / "stage.oci.tar"
    make_oci_archive(archive, [{"opt/runner/out/x": b"x"}])
    rootfs = tmp_path / "rootfs"
    (rootfs / "opt/runner").mkdir(parents=True)
    (rootfs / "opt/runner/out").symlink_to(tmp_path / "elsewhere")  # an earlier layer's link
    with pytest.raises(recipe.RunnerBuildFailed, match="through the link"):
        recipe.extract_rootfs(archive, rootfs)
    assert not (tmp_path / "elsewhere").exists()


# ------------------------------------------------------------------------ the recipe


PROBE_OK = {
    "schema": "chutes.sandbox-runner-cache-probe.v1",
    "passed": True,
    "cache_reads": [],
    "network_attempts": [],
    "sets": {},
}


VERIFIERS_OK = {
    "schema": "chutes.sandbox-runner-verifiers.v1",
    "passed": True,
    "modules": {"chutes_attest": True, "dcap_qvl": True, "jwt": True, "pqcrypto": True},
    "distributions": {
        "chutes-attest": "0.8.5",
        "dcap-qvl": "0.5.3",
        "pyjwt": "2.15.1",
        "pqcrypto": "0.4.0",
    },
    "policy_sha256": "0" * 64,
    "problems": [],
}


class FakeRunnerBuild:
    """``git`` and the closure tool run for real; buildah is simulated with OCI archives whose
    stage holds the environment (certifi's bundle, a venv link), the context's tasks and the
    entry with its mode; ``buildah run`` answers the probe's report, or the in-TD verifier
    check's (``verifiers``; exiting ``verifiers_exit``)."""

    def __init__(
        self,
        *,
        probe: dict | None = None,
        entry_mode: int = 0o755,
        probe_exit: int = 0,
        probe_stdout: str | None = None,
        verifiers: dict | None = None,
        verifiers_exit: int = 0,
    ) -> None:
        self.calls: list[list[str]] = []
        self.images: dict[str, list[dict[str, bytes | None]]] = {}
        self.probe = probe or PROBE_OK
        self.entry_mode = entry_mode
        # The real probe exits 1 when it fails, its report still on stdout.
        self.probe_exit = probe_exit
        self.probe_stdout = probe_stdout
        self.verifiers = verifiers or VERIFIERS_OK
        self.verifiers_exit = verifiers_exit

    def run(self, argv: Sequence[str], *, cwd=None, env=None) -> str:
        argv = list(argv)
        self.calls.append(argv)
        if argv[0] in ("git", sys.executable):
            proc = subprocess.run(
                argv,
                cwd=cwd,
                capture_output=True,
                text=True,
                env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"},
                check=False,
            )
            if proc.returncode:
                raise CommandFailed(argv, proc.returncode, proc.stderr)
            return proc.stdout
        if argv[:2] == ["buildah", "build"]:
            file = Path(argv[argv.index("--file") + 1])
            tag, context = argv[argv.index("--tag") + 1], Path(argv[-1])
            text = file.read_text()
            if text.startswith("FROM localhost/"):
                stage = text.split()[1]
                record = (context / "runner-build-record.json").read_bytes()
                self.images[tag] = [
                    *self.images[stage],
                    {"opt/runner/runner-build-record.json": record},
                ]
                return ""
            assert (
                "--timestamp" in argv and f"BASE={BASE}" in argv and f"UV_IMAGE={UV_IMAGE}" in argv
            )
            layer: dict[str, bytes | None] = {
                "opt/runner/.venv/lib/python3.12/site-packages/certifi/cacert.pem": b"CA\n",
                "opt/runner/.venv/lib/python3.12/site-packages/chutes_sandboxes_runner/td_main.py": b"#\n",
            }
            for sub in ("tasks",):
                for path in sorted((context / sub).rglob("*")):
                    if path.is_file():
                        layer[f"opt/runner/{sub}/{path.relative_to(context / sub).as_posix()}"] = (
                            path.read_bytes()
                        )
            layer["usr/local/bin/chutes-runner-td"] = (context / "chutes-runner-td").read_bytes()
            self.images[tag] = [{"etc/os-release": b"ID=debian\n"}, layer]
            return ""
        if argv[:2] == ["buildah", "push"]:
            target = Path(argv[3].split(":", 1)[1])
            make_oci_archive(
                target,
                self.images[argv[2]],
                modes={"usr/local/bin/chutes-runner-td": self.entry_mode},
                symlinks={"opt/runner/.venv/bin/python": "/usr/local/bin/python3.12"}
                if argv[2].endswith("-stage")
                else None,
                config_extra={"config": {"Env": ["PATH=/usr/local/bin", "PYTHON_VERSION=3.12.7"]}},
            )
            return ""
        if argv[:2] == ["buildah", "from"]:
            return "stage-working-container\n"
        if argv[:2] == ["buildah", "run"]:
            assert "--network=none" in argv
            if "/probe/check_runner_verifiers.py" in argv:
                out = json.dumps(self.verifiers) + "\n"
                if self.verifiers_exit:
                    raise CommandFailed(argv, self.verifiers_exit, "check stderr", stdout=out)
                return out
            out = json.dumps(self.probe) + "\n" if self.probe_stdout is None else self.probe_stdout
            if self.probe_exit:
                raise CommandFailed(argv, self.probe_exit, "probe stderr", stdout=out)
            return out
        if argv[:2] == ["buildah", "rm"]:
            return ""
        raise CommandFailed(argv, 127, f"unexpected command {argv[0]}")


WHEEL = "chutes_attest-0.8.5-py3-none-any.whl"


def _lock(wheel_path: str, sha256: str) -> str:
    """A lock that installs chutes-attest from ``wheel_path`` (relative to the env) by
    ``sha256``, as envs/<harness>/uv.lock does."""
    return (
        "version = 1\nrevision = 5\n\n[[package]]\n"
        'name = "chutes-attest"\nversion = "0.8.5"\n'
        f'source = {{ path = "{wheel_path}" }}\n'
        f'wheels = [\n    {{ filename = "{WHEEL}", hash = "sha256:{sha256}" }},\n]\n'
    )


def _source_repo(
    tmp_path: Path,
    *,
    wheel: bytes = b"a chutes-attest wheel\n",
    lock: str | None = None,
    harness: str = "harbor",
) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    (repo / f"envs/{harness}").mkdir(parents=True)
    (repo / "wheels").mkdir()
    (repo / "wheels" / WHEEL).write_bytes(wheel)
    sha = hashlib.sha256(b"a chutes-attest wheel\n").hexdigest()
    (repo / f"envs/{harness}/uv.lock").write_text(lock or _lock(f"../../wheels/{WHEEL}", sha))
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.org"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "source"], check=True)
    commit = subprocess.run(
        [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    return repo, commit


# The task images' metadata the image bakes for the TD's pre-use runtime check: a build record
# named by its canonical sha256 and an SL-18 import row.
TASK_BUILD = {
    "image": {"repository": "sandbox/tasks/terminal-bench-2/a/agent_ready", "uncompressed_bytes": 1}
}
TASK_BUILD_SHA = canonical_sha256(TASK_BUILD)
IMPORT_IDENTITY = {
    "kind": "import",
    "repository": "sandbox/library/python",
    "manifest_digest": "sha256:" + "7" * 64,
    "source_reference": "python:3.12-slim",
    "import_id": 7,
}
IMPORT_ROW = {
    "repository": "sandbox/library/python",
    "manifest_digest": "sha256:" + "7" * 64,
    "source_reference": "python:3.12-slim",
    "platform": "linux/amd64",
    "compressed_bytes": 50 << 20,
}


def _plan(
    tmp_path: Path, *, wheel: bytes = b"a chutes-attest wheel\n", lock: str | None = None
) -> recipe.RunnerPlan:
    tasks_root = tmp_path / "tasks"
    a = _harbor_task(tasks_root, "terminal-bench-2", "a", "[agent]\ntimeout_sec = 900.0\n")
    tree = evidence_tree("harbor", "terminal-bench-2", task_dir=a)
    repo, commit = _source_repo(tmp_path, wheel=wheel, lock=lock)
    candidate = _candidate(_harbor_set("terminal-bench-2", {"a": tree}))
    candidate["sets"][0]["tasks"][0]["images"] = {
        "agent_ready": {
            "kind": "build",
            "repository": "sandbox/tasks/terminal-bench-2/a/agent_ready",
            "manifest_digest": "sha256:" + "6" * 64,
            "build_record_sha256": TASK_BUILD_SHA,
        },
        "grader_ready": IMPORT_IDENTITY,
    }
    return recipe.RunnerPlan(
        harness="harbor",
        base=BASE,
        uv_image=UV_IMAGE,
        source_repository="https://example.org/chutes-sandboxes",
        source_commit=commit,
        repo=repo,
        candidate=candidate,
        task_images={"builds": {TASK_BUILD_SHA: TASK_BUILD}, "imports": {"7": IMPORT_ROW}},
        tasks_root=tasks_root,
        mirror=MIRROR,
        vm="sbx-tb-1",
        work_dir=tmp_path / "work",
        out_dir=tmp_path / "out",
        python=sys.executable,
        clock=lambda: "2026-10-13T00:00:00Z",
    )


def _qa_plan(tmp_path: Path) -> recipe.RunnerPlan:
    """The QA image's plan: the Harbor plan's candidate (which a QA build reads none
    of), an empty tasks root, no task images, the source tree's envs/qa lock."""
    plan = _plan(tmp_path / "harbor")
    repo, commit = _source_repo(tmp_path, harness="qa")
    tasks_root = tmp_path / "qa-tasks"
    tasks_root.mkdir()
    plan.harness, plan.repo, plan.source_commit = "qa", repo, commit
    plan.tasks_root, plan.task_images = tasks_root, {}
    plan.work_dir, plan.out_dir = tmp_path / "work", tmp_path / "out"
    return plan


def _last_layer(archive: Path) -> dict[str, bytes]:
    *_, last = list(_layers(archive))
    return last


def _layers(archive: Path):
    for layer in oci.iter_layers(archive):
        members = {}
        for member in layer:
            handle = layer.extractfile(member)
            members[member.name] = handle.read() if handle else b""
        yield members


def test_the_recipe_writes_a_record_the_client_and_the_api_accept(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    ex = FakeRunnerBuild()
    record, archive = recipe.build_runner_image(plan, ex)
    rr.validate_runner_record(record)
    written = rr.read_record_file(plan.out_dir / "runner-harbor.record.json")
    assert written == record
    image = oci.read_image(archive)
    assert record["image"] == {
        "mirror": MIRROR,
        "repository": "sandbox/runner/harbor",
        "manifest_digest": image.manifest_digest,
        "config_digest": image.config_digest,
        "platform": "linux/amd64",
        "uncompressed_bytes": oci.uncompressed_bytes(archive),
    }
    assert record["base"] == {"reference": BASE, "manifest_digest": "sha256:" + "5" * 64}
    assert record["interpreter"] == {"implementation": "cpython", "version": "3.12.7"}
    assert record["source"] == {
        "repository": "https://example.org/chutes-sandboxes",
        "commit": plan.source_commit,
    }
    assert record["phase_budgets"] == budgets.phase_budgets()
    assert record["tasks"] == rr.harbor_entries(plan.candidate, "terminal-bench-2", plan.tasks_root)
    assert record["checks"] == {name: True for name in (*rr.REQUIRED_CHECKS, "cache_probe")}
    assert record["caches"] == "none" and record["payloads"] == record["guard_exceptions"] == []
    paths = [f["path"] for f in record["closure"]["files"]]
    assert "/usr/local/bin/chutes-runner-td" in paths
    assert "/opt/runner/tasks/terminal-bench-2/a/task.toml" in paths
    assert rr.BAKED_RECORD_PATH not in paths
    ca = rr.closure_file(
        record["closure"], "/opt/runner/.venv/lib/python3.12/site-packages/certifi/cacert.pem"
    )
    assert record["ca_bundle_sha256"] == ca["sha256"]
    assert {i["name"]: i["redistribution"] for i in record["inputs"]} == {
        "terminal-bench-2": "unresolved",
        "Harbor 0.25.0, including the Terminus-2 agent": "permitted",
    }
    # The image's last layer is the baked view, the registered record's canonical subset.
    last = _last_layer(archive)
    baked = last["opt/runner/runner-build-record.json"]
    assert baked == rr.record_file_bytes(rr.baked_view(record))
    rr.check_baked(record, json.loads(baked))
    builds = [c for c in ex.calls if c[:2] == ["buildah", "build"]]
    assert len(builds) == 2 and all(c[c.index("--timestamp") + 1] == "0" for c in builds)


def test_the_image_bakes_the_verified_task_images_where_td_main_reads_them(tmp_path: Path) -> None:
    """The candidate's task images' build records and import rows, verified, are baked under the
    tasks root (in the closure the record measures), and the TD's loader reads them back into the
    maps the shared runtime rule takes."""
    from chutes_sandboxes_runner import td_main

    plan = _plan(tmp_path)
    record, archive = recipe.build_runner_image(plan, FakeRunnerBuild())
    path = f"{rr.IMAGE_TASKS_ROOT}/{recipe.TASK_IMAGES_FILE}"
    assert recipe.TASK_IMAGES_FILE == td_main.TASK_IMAGES_FILE
    assert path in [f["path"] for f in record["closure"]["files"]]
    baked = next(layer[path.lstrip("/")] for layer in _layers(archive) if path.lstrip("/") in layer)
    doc = json.loads(baked)
    assert doc == {"builds": {TASK_BUILD_SHA: TASK_BUILD}, "imports": {"7": IMPORT_ROW}}
    root = tmp_path / "baked"
    root.mkdir()
    (root / td_main.TASK_IMAGES_FILE).write_bytes(baked)
    builds, imports = td_main.load_task_images(root)
    identity = dict(IMPORT_IDENTITY, import_id="7")
    assert ss.expected_runtime(identity, builds, imports)["storage_mode"] == "tmpfs"
    assert td_main.load_task_images(tmp_path / "nowhere") == ({}, {})


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda t: t["builds"].update({"9" * 64: TASK_BUILD}), "not a candidate's"),
        (
            lambda t: t["builds"].update({TASK_BUILD_SHA: {"image": {"uncompressed_bytes": 2}}}),
            "not a candidate's",
        ),
        (
            lambda t: t["imports"].update(
                {"7": dict(IMPORT_ROW, manifest_digest="sha256:" + "8" * 64)}
            ),
            "not a candidate import",
        ),
        (lambda t: t["imports"].update({"8": IMPORT_ROW}), "not a candidate import"),
        (lambda t: t.update(rows=[]), "only builds and imports"),
    ],
)
def test_task_images_the_candidate_does_not_name_refuse_the_build(
    tmp_path: Path, change, reason: str
) -> None:
    plan = _plan(tmp_path)
    plan.task_images = json.loads(json.dumps(plan.task_images))
    change(plan.task_images)
    with pytest.raises(recipe.RunnerBuildFailed, match=reason):
        recipe.build_runner_image(plan, FakeRunnerBuild())
    assert not list(plan.out_dir.glob("*"))


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda t: None, None),
        (lambda t: t["builds"].clear(), "lacks the build record of candidate build"),
        (lambda t: t["imports"].clear(), "lacks an import row for candidate import"),
        (  # the identity names import 7; a row under another id is not its row
            lambda t: t.update(imports={"8": IMPORT_ROW}),
            "lacks an import row for candidate import",
        ),
    ],
    ids=["complete", "no-build-record", "no-import-row", "row-under-another-id"],
)
def test_task_images_must_cover_every_candidate_identity(
    tmp_path: Path, change, reason: str | None
) -> None:
    """The TD refuses an identity whose metadata the image did not bake, so the build refuses a plan
    that lacks a build record for any candidate build identity or an import row for any candidate
    import identity."""
    plan = _plan(tmp_path)
    plan.task_images = json.loads(json.dumps(plan.task_images))
    change(plan.task_images)
    if reason is None:
        assert recipe.task_images_doc(plan) == {
            "builds": {TASK_BUILD_SHA: TASK_BUILD},
            "imports": {"7": IMPORT_ROW},
        }
        return
    with pytest.raises(recipe.RunnerBuildFailed, match=reason):
        recipe.build_runner_image(plan, FakeRunnerBuild())
    assert not list(plan.out_dir.glob("*"))


def test_the_recipe_refuses_a_failed_closure_check_and_writes_nothing(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    with pytest.raises(recipe.RunnerBuildFailed, match="closure check failed"):
        recipe.build_runner_image(plan, FakeRunnerBuild(entry_mode=0o775))
    assert not list(plan.out_dir.glob("*.json"))


def test_the_recipe_refuses_a_failed_cache_probe_and_writes_nothing(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    failed = dict(PROBE_OK, passed=False, cache_reads=["/work/cache/hf/x"])
    with pytest.raises(recipe.RunnerBuildFailed, match="cache probe failed"):
        recipe.build_runner_image(plan, FakeRunnerBuild(probe=failed))
    assert not list(plan.out_dir.glob("*"))


def test_a_failed_probe_keeps_its_whole_report_in_the_build_failure(tmp_path: Path) -> None:
    """The probe exits 1 when it fails, its JSON report on stdout. The recipe keeps that
    report, whole, in the build failure (the build log, from which the step records its
    cache_probe evidence), still stops and writes nothing, and removes the probe's container."""
    plan = _plan(tmp_path)
    failed = dict(
        PROBE_OK,
        passed=False,
        cache_reads=[f"/work/cache/hf/datasets/shard-{n:04d}.arrow" for n in range(40)],
        network_attempts=["socket.getaddrinfo ('huggingface.co',)"],
    )
    ex = FakeRunnerBuild(probe=failed, probe_exit=1)
    with pytest.raises(recipe.RunnerBuildFailed, match="the cache probe failed") as info:
        recipe.build_runner_image(plan, ex)
    assert json.dumps(failed, sort_keys=True) in str(info.value)
    assert ex.calls[-1] == ["buildah", "rm", "stage-working-container"]
    assert not list(plan.out_dir.glob("*"))


@pytest.mark.parametrize(
    "stdout",
    ["", "Traceback (most recent call last):\n", json.dumps(PROBE_OK) + "\n"],
    ids=["no-output", "no-report", "a-passing-report"],
)
def test_a_probe_exiting_non_zero_without_a_failed_report_did_not_run(
    tmp_path: Path, stdout: str
) -> None:
    plan = _plan(tmp_path)
    with pytest.raises(recipe.RunnerBuildFailed, match="the cache probe did not run"):
        recipe.build_runner_image(plan, FakeRunnerBuild(probe_exit=1, probe_stdout=stdout))
    assert not list(plan.out_dir.glob("*"))


# ----------------------------------------------------------------- the QA runner image


def test_the_recipe_writes_a_qa_record_of_the_vectors_form(tmp_path: Path) -> None:
    """The QA image is the recipe over envs/qa: ``sandbox/runner/qa``, no task and no input in the
    record (the sandbox API's ``runner_builds``: a qa runner bakes no task), a baked
    ``task-images.json`` naming no image, and the closure check (run for real) and the probe told
    the harness. The record has the QA vector's form (the vector this package's and the sandbox
    API's validators are both held to)."""
    from chutes_sandboxes_runner import td_main

    plan = _qa_plan(tmp_path)
    ex = FakeRunnerBuild()
    record, archive = recipe.build_runner_image(plan, ex)
    assert rr.read_record_file(plan.out_dir / "runner-qa.record.json") == record
    assert archive == plan.out_dir / "runner-qa.oci.tar"
    assert record["harness"] == "qa" and record["image"]["repository"] == "sandbox/runner/qa"
    assert record["tasks"] == [] and record["inputs"] == []
    (case,) = QA_VECTOR["valid"]
    form = ("schema", "harness", "tasks", "inputs", "payloads", "guard_exceptions", "caches")
    assert {k: record[k] for k in form} == {k: case["record"][k] for k in form}
    assert record["image"]["repository"] == case["record"]["image"]["repository"]
    assert [lock["path"] for lock in record["locks"]] == [
        lock["path"] for lock in case["record"]["locks"]
    ]
    assert record["locks"] == [
        {
            "path": "envs/qa/uv.lock",
            "sha256": hashlib.sha256((plan.repo / "envs/qa/uv.lock").read_bytes()).hexdigest(),
        }
    ]
    assert record["checks"] == {name: True for name in (*rr.REQUIRED_CHECKS, "cache_probe")}
    assert record["caches"] == "none" and record["payloads"] == record["guard_exceptions"] == []
    assert record["phase_budgets"] == budgets.phase_budgets()
    path = f"{rr.IMAGE_TASKS_ROOT}/{recipe.TASK_IMAGES_FILE}"
    tasks = [
        f["path"] for f in record["closure"]["files"] if f["path"].startswith(rr.IMAGE_TASKS_ROOT)
    ]
    assert tasks == [path]
    baked = next(layer[path.lstrip("/")] for layer in _layers(archive) if path.lstrip("/") in layer)
    assert json.loads(baked) == {"builds": {}, "imports": {}}
    root = tmp_path / "baked"
    root.mkdir()
    (root / td_main.TASK_IMAGES_FILE).write_bytes(baked)
    assert td_main.load_task_images(root) == ({}, {})
    builds = [c for c in ex.calls if c[:2] == ["buildah", "build"]]
    assert "HARNESS=qa" in builds[0]
    (closure,) = [c for c in ex.calls if str(recipe.CLOSURE_TOOL) in c]
    assert closure[closure.index("--harness") + 1] == "qa"
    (probe,) = [c for c in ex.calls if "/probe/runner_cache_probe.py" in c]
    assert probe[probe.index("--harness") + 1] == "qa"
    last = _last_layer(archive)["opt/runner/runner-build-record.json"]
    rr.check_baked(record, json.loads(last))
    # The runner TD's QA spec check reads this record as its own (``qa_trials.spec_problems``).
    from chutes_sandboxes_runner import qa_trials

    assert "harness" not in qa_trials.spec_problems({}, json.loads(last))
    assert "record.phase_budgets" not in qa_trials.spec_problems({}, json.loads(last))


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda p: (p.tasks_root / "terminal-bench-2").mkdir(), "bakes no task: its tasks root"),
        (lambda p: setattr(p, "tasks_root", p.tasks_root / "missing"), "bakes no task"),
        (
            lambda p: setattr(p, "task_images", {"builds": {TASK_BUILD_SHA: TASK_BUILD}}),
            "bakes no task image",
        ),
        (lambda p: setattr(p, "task_images", {"rows": []}), "bakes no task image"),
    ],
    ids=["a-baked-task", "no-tasks-root", "a-task-image", "other-key"],
)
def test_a_qa_plan_that_would_bake_a_task_is_refused(tmp_path: Path, change, reason: str) -> None:
    plan = _qa_plan(tmp_path)
    change(plan)
    ex = FakeRunnerBuild()
    with pytest.raises(recipe.RunnerBuildFailed, match=reason):
        recipe.build_runner_image(plan, ex)
    assert ex.calls == [] and not plan.out_dir.exists()


def test_the_qa_vector_regenerates_byte_for_byte() -> None:
    """The QA record vector (owned here; chutes-api holds a byte copy and its validator to it)
    is its generator's output over the sandbox API's harbor case."""
    assert qa_vectors.VECTOR.read_text() == qa_vectors.vectors_text(), (
        f"stale; run {qa_vectors.GENERATOR}"
    )
    assert QA_VECTOR["schema"] == VECTOR["schema"]
    assert [c["name"] for c in QA_VECTOR["valid"]] == ["qa"]
    assert [c["name"] for c in QA_VECTOR["invalid"]] == [
        "qa_with_task",
        "qa_under_harbor_repository",
    ]


@pytest.mark.parametrize("case", QA_VECTOR["valid"], ids=lambda c: c["name"])
def test_every_valid_case_of_the_qa_vector_validates(case: dict) -> None:
    record = rr.validate_runner_record(case["record"])
    assert record["harness"] == "qa" and record["tasks"] == []
    assert rr.runner_record_sha256(record) == case["build_record_sha256"]


@pytest.mark.parametrize("case", QA_VECTOR["invalid"], ids=lambda c: c["name"])
def test_every_invalid_case_of_the_qa_vector_is_refused_for_its_reason(case: dict) -> None:
    with pytest.raises(rr.RunnerRecordError) as info:
        rr.validate_runner_record(case["record"])
    assert case["refusal_contains"] in str(info.value)


def test_a_qa_record_holds_no_task_and_every_other_record_at_least_one() -> None:
    """The record schema's rule, the sandbox API's (``runner_builds.validate_record``): a qa
    record's tasks are empty; a harbor record's are not (the sandbox API's ``no_tasks`` vector
    case)."""
    record = _valid()
    record["harness"], record["image"]["repository"] = "qa", "sandbox/runner/qa"
    with pytest.raises(rr.RunnerRecordError, match="tasks: maxItems"):
        rr.validate_runner_record(record)
    record["tasks"] = []
    assert rr.validate_runner_record(record)["harness"] == "qa"
    record["image"]["repository"] = "sandbox/runner/harbor"
    with pytest.raises(rr.RunnerRecordError, match="image.repository must be sandbox/runner/qa"):
        rr.validate_runner_record(record)
    harbor = _valid()
    harbor["tasks"] = []
    with pytest.raises(rr.RunnerRecordError, match="tasks: minItems"):
        rr.validate_runner_record(harbor)
    assert rr.task_entries({"sets": [{"set_id": "gpqa", "harness": "qa"}]}, "qa", Path("/")) == []


# ------------------------------------------------------------------ the in-TD verifiers


def test_the_recipe_checks_the_in_td_verifiers_in_the_stage_image(tmp_path: Path) -> None:
    """The runner's own loader of chutes-attest, dcap-qvl, PyJWT with the pinned policy and
    pqcrypto runs in a container of the stage image, networking disabled, the check mounted
    read-only, with the runner's interpreter; after the probe, before the record layer."""
    plan = _plan(tmp_path)
    ex = FakeRunnerBuild()
    recipe.build_runner_image(plan, ex)
    runs = [c for c in ex.calls if c[:2] == ["buildah", "run"]]
    assert len(runs) == 2 and "/probe/runner_cache_probe.py" in runs[0]
    check = runs[1]
    assert check == [
        "buildah",
        "run",
        "--network=none",
        "--volume",
        f"{recipe.VERIFIER_TOOL}:/probe/check_runner_verifiers.py:ro",
        "stage-working-container",
        "--",
        "/opt/runner/.venv/bin/python",
        "-I",
        "-B",
        "/probe/check_runner_verifiers.py",
    ]
    at = ex.calls.index(check)
    assert ex.calls[at - 1] == ["buildah", "from", "--pull=never", plan.stage_name]
    assert ex.calls[at + 1] == ["buildah", "rm", "stage-working-container"]
    builds = [i for i, c in enumerate(ex.calls) if c[:2] == ["buildah", "build"]]
    assert builds[0] < at < builds[1]  # the stage image, then the record layer
    assert recipe.VERIFIER_TOOL.is_file()


@pytest.mark.parametrize(
    ("verifiers", "exit_code", "reason"),
    [
        (
            dict(VERIFIERS_OK, passed=False, problems=["dcap_qvl does not import (ImportError)"]),
            1,
            "in-TD verifiers are missing: .*dcap_qvl does not import",
        ),
        (dict(VERIFIERS_OK, passed=False), 0, "in-TD verifiers are missing"),
        ({"schema": "other"}, 0, "printed no report"),
    ],
    ids=["exits-1", "not-passed", "no-report"],
)
def test_a_failed_verifier_check_stops_the_build_and_writes_nothing(
    tmp_path: Path, verifiers: dict, exit_code: int, reason: str
) -> None:
    plan = _plan(tmp_path)
    ex = FakeRunnerBuild(verifiers=verifiers, verifiers_exit=exit_code)
    with pytest.raises(recipe.RunnerBuildFailed, match=reason):
        recipe.build_runner_image(plan, ex)
    assert ex.calls[-1] == ["buildah", "rm", "stage-working-container"]
    assert not list(plan.out_dir.glob("*"))


def test_a_staged_wheel_other_than_the_locks_stops_the_build(tmp_path: Path) -> None:
    """The lock records the reviewed wheel's sha256; other bytes at its path stop the build
    before any image is built (``uv sync --frozen`` would refuse them too)."""
    plan = _plan(tmp_path, wheel=b"another wheel\n")
    ex = FakeRunnerBuild()
    with pytest.raises(recipe.RunnerBuildFailed, match="is not the wheel the lock records"):
        recipe.build_runner_image(plan, ex)
    assert not [c for c in ex.calls if c[0] == "buildah"]
    assert not list(plan.out_dir.glob("*"))


SHA = hashlib.sha256(b"a chutes-attest wheel\n").hexdigest()


@pytest.mark.parametrize(
    ("lock", "reason"),
    [
        ("version = 1\n", "installs no chutes-attest from the source tree"),
        (_lock("../../../outside.whl", SHA), "outside the source tree"),
        (_lock("../../wheels/missing.whl", SHA), "is not in the source tree"),
        (_lock(f"../../wheels/{WHEEL}", SHA).replace("sha256:", "md5:"), "no one sha256"),
        ("not toml [", "uv.lock unreadable"),
    ],
    ids=["no-chutes-attest", "outside", "missing", "no-sha256", "unreadable"],
)
def test_a_lock_without_the_trees_chutes_attest_stops_the_build(
    tmp_path: Path, lock: str, reason: str
) -> None:
    plan = _plan(tmp_path, lock=lock)
    ex = FakeRunnerBuild()
    with pytest.raises(recipe.RunnerBuildFailed, match=reason):
        recipe.build_runner_image(plan, ex)
    assert not [c for c in ex.calls if c[0] == "buildah"]


def test_the_executor_keeps_a_failed_commands_stdout() -> None:
    """``SubprocessExecutor`` keeps a failed command's stdout (the probe's report) beside
    the stderr its message carries."""
    from chutes_sandboxes_builder.batch import SubprocessExecutor

    code = "import sys; print('{\"passed\": false}'); sys.stderr.write('why'); sys.exit(1)"
    with pytest.raises(CommandFailed) as info:
        SubprocessExecutor().run([sys.executable, "-I", "-c", code])
    assert info.value.returncode == 1 and info.value.stdout == '{"passed": false}\n'
    assert str(info.value).endswith("exited 1: why")


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("base", "python:3.12-slim-bookworm", "base must be pinned"),
        ("uv_image", "ghcr.io/astral-sh/uv:latest", "uv_image must be pinned"),
        ("mirror", "", "mirror must be host:port"),
        ("vm", "builder", "vm must be"),
        ("source_commit", "abc", "full commit"),
    ],
)
def test_a_plan_without_its_pins_is_refused(
    tmp_path: Path, field: str, value: str, reason: str
) -> None:
    plan = _plan(tmp_path)
    setattr(plan, field, value)
    with pytest.raises(recipe.RunnerBuildFailed, match=reason):
        recipe.build_runner_image(plan, FakeRunnerBuild())


def test_the_record_layer_bakes_the_record_read_only_at_td_mains_path() -> None:
    from chutes_sandboxes_runner import td_main

    assert str(td_main.RECORD_PATH) == rr.BAKED_RECORD_PATH
    assert str(td_main.TASKS_ROOT) == rr.IMAGE_TASKS_ROOT
    layer = recipe.RECORD_LAYER.format(stage="s", path=rr.BAKED_RECORD_PATH)
    assert layer == f"FROM s\nCOPY --chmod=0444 runner-build-record.json {rr.BAKED_RECORD_PATH}\n"


def test_the_containerfile_installs_the_locked_environment_non_editably() -> None:
    text = recipe.CONTAINERFILE.read_text()
    assert 'cd "/build/src/envs/${HARNESS}" && uv sync --frozen --no-dev --no-editable' in text
    assert "COPY --chmod=0755 chutes-runner-td /usr/local/bin/chutes-runner-td" in text
    assert 'ENTRYPOINT ["/usr/local/bin/chutes-runner-td"]' in text
    for name in ("HF_HUB_OFFLINE=1", "HF_DATASETS_OFFLINE=1", "LITELLM_LOCAL_MODEL_COST_MAP=True"):
        assert name in text
    # uv stays in the install stage: the runner image never holds a package installer.
    final = text.split("FROM ${BASE}\n")[-1]
    assert "uv " not in final.replace("/opt/runner/.venv", "")


def _code(stage: str) -> str:
    """A Containerfile stage without comment lines, continuation lines joined."""
    return re.sub(r"(?m)^\s*#.*\n", "", stage).replace("\\\n", " ")


def test_the_install_stage_installs_no_package_and_the_runner_image_holds_no_git() -> None:
    """The locks install nothing from git (no lock has a git source), so the install stage runs
    no package manager before its ``uv sync``; the final stage installs nothing and takes only
    the environment from the install stage, so the runner image has no git."""
    text = recipe.CONTAINERFILE.read_text()
    install = _code(text.split("FROM ${BASE} AS install\n")[1].split("FROM ${BASE}\n")[0])
    final = _code(text.split("FROM ${BASE}\n")[-1])
    assert "apt-get" not in install and "uv sync" in install
    for env in ("harbor", "qa"):
        assert "source = { git" not in (REPO_ROOT / f"envs/{env}/uv.lock").read_text()
    # The final stage's only RUN writes the runner account (test below); it installs nothing.
    assert [" ".join(line.split()) for line in final.splitlines() if line.startswith("RUN ")] == [
        RUNNER_ACCOUNT_RUN
    ]
    assert not re.search(r"\bgit\b", final)
    assert re.findall(r"COPY --from=.*", final) == [
        "COPY --from=install /opt/runner/.venv /opt/runner/.venv"
    ]


RUNNER_ACCOUNT_RUN = (
    "RUN echo 'runner:x:1000:1000:runner:/work:/usr/sbin/nologin' >> /etc/passwd"
    " && echo 'runner:x:1000:' >> /etc/group"
)


def test_the_final_stage_defines_the_runner_account_the_runtime_starts_the_container_as() -> None:
    """The sandbox runtime creates the runner container with ``--user=runner`` and ``HOME=/work``
    (sek8s ``chutes_sandbox/container.py``, ``RUNNER_USER``), and podman resolves the name from
    the image's /etc/passwd; an image without the account fails ``begin`` with
    sandbox_not_running. The account is written as fixed lines (no useradd and its dated shadow
    entry), after the copies and before the entry, with a uid inside the container's map."""
    final = _code(recipe.CONTAINERFILE.read_text().split("FROM ${BASE}\n")[-1])
    lines = [" ".join(line.split()) for line in final.splitlines() if line.strip()]
    assert RUNNER_ACCOUNT_RUN in lines
    assert lines.index(RUNNER_ACCOUNT_RUN) < lines.index(
        'ENTRYPOINT ["/usr/local/bin/chutes-runner-td"]'
    )
    passwd = re.search(r"echo '([^']*)' >> /etc/passwd", RUNNER_ACCOUNT_RUN).group(1)
    name, _, uid, gid, _, home, shell = passwd.split(":")
    assert (name, home, shell) == ("runner", "/work", "/usr/sbin/nologin")
    assert uid == gid and 0 < int(uid) < 65536 and int(uid) >= 1000
    assert f"echo 'runner:x:{gid}:' >> /etc/group" in RUNNER_ACCOUNT_RUN
    assert "useradd" not in final and "adduser" not in final


def test_the_record_inputs_name_each_redistributed_input() -> None:
    assert {i["redistribution"] for v in recipe.PACKAGE_INPUTS.values() for i in v} == {"permitted"}
