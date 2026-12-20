"""The openshell_ready variant (recipes/openshell.py): a Terminal-Bench 2.0 task's agent_ready image
made fit for a hosted OpenShell agent sandbox, with the pinned agent CLIs, through the local build
executor; its record, the trusted side's check and the fit check's shell."""

from __future__ import annotations

import copy
import dataclasses
import gzip
import hashlib
import io
import json
import os
import posixpath
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_builder import oci, recipes
from chutes_sandboxes_builder.batch import (
    BASE_DIGEST_PLACEHOLDER,
    SET_VARIANTS,
    BatchSpec,
    batch_exit_code,
    run_batch,
)
from chutes_sandboxes_builder.build import BuildInputError, recipe_sha256
from chutes_sandboxes_builder.cli import main as cli_main
from chutes_sandboxes_builder.recipes import openshell
from chutes_sandboxes_builder.record import make_record, validate_record
from chutes_sandboxes_builder.trusted import ArtifactRefused, verify_artifact

from chutes_sandboxes import shared_openshell_policy as op
from chutes_sandboxes.catalog import load_catalog
from tests.conftest import REPO_ROOT
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.oci_archive import make_oci_archive
from tests.fakes.registry import FakeRegistry

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
SET_ID = "terminal-bench-2"
TASK = "fix-git"
TEST_SH = b"#!/bin/bash\n" + b"echo grading the candidate\n" * 20
DOCKERFILE = "FROM python:3.12-slim\nWORKDIR /app\nCOPY app.py /app/app.py\n"
VARIANTS = ("agent_ready", "openshell_ready")
AGENT = f"sandbox/tasks/{SET_ID}/{TASK}/agent_ready"
BINARY_BYTES = {
    "claude-code": b"\x7fELF native claude" + b"\0" * 64,
    "codex": b"\x7fELF native codex" + b"\0" * 64,
}


# ------------------------------------------------------------------------------- the inputs


def _tgz(members: dict[str, bytes]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith(("/claude", "/codex")) else 0o644
            tf.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def _tarball_bytes() -> dict[str, bytes]:
    """Stand-ins for the npm tarballs of both sets' pins, laid out as the registry's are (``package/``)."""
    return {
        "claude-code-2.1.327.tgz": _tgz(
            {
                "package/package.json": b'{"name": "@anthropic-ai/claude-code"}\n',
                "package/bin/claude.exe": b"placeholder\n",
                "package/install.cjs": b"// copies the platform executable\n",
            }
        ),
        "claude-code-linux-x64-2.1.327.tgz": _tgz(
            {
                "package/package.json": b'{"name": "@anthropic-ai/claude-code-linux-x64"}\n',
                "package/claude": BINARY_BYTES["claude-code"],
            }
        ),
        "claude-code-2.1.126.tgz": _tgz(
            {
                "package/package.json": b'{"name": "@anthropic-ai/claude-code"}\n',
                "package/bin/claude.exe": b"placeholder\n",
                "package/install.cjs": b"// copies the platform executable\n",
            }
        ),
        "claude-code-linux-x64-2.1.126.tgz": _tgz(
            {
                "package/package.json": b'{"name": "@anthropic-ai/claude-code-linux-x64"}\n',
                "package/claude": BINARY_BYTES["claude-code"],
            }
        ),
        "codex-0.169.1.tgz": _tgz(
            {
                "package/package.json": b'{"name": "@openai/codex"}\n',
                "package/bin/codex.js": b"// finds the platform package\n",
            }
        ),
        "codex-0.169.1-linux-x64.tgz": _tgz(
            {
                "package/package.json": b'{"name": "@openai/codex"}\n',
                "package/vendor/x86_64-unknown-linux-musl/bin/codex": BINARY_BYTES["codex"],
                "package/vendor/x86_64-unknown-linux-musl/path/rg": b"\x7fELF rg\n",
            }
        ),
    }


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def store(tmp_path, monkeypatch) -> Path:
    """The agent CLI store of the stand-in tarballs, the pins (``AGENT_CLIS``) moved to their bytes;
    names, versions, paths and destinations stay the real ones."""
    data = _tarball_bytes()
    clis = {
        set_id: tuple(
            dataclasses.replace(
                cli,
                binary_sha256=_sha(BINARY_BYTES[cli.name]),
                tarballs=tuple(
                    dataclasses.replace(t, sha256=_sha(data[t.name])) for t in cli.tarballs
                ),
            )
            for cli in set_clis
        )
        for set_id, set_clis in openshell.AGENT_CLIS.items()
    }
    monkeypatch.setattr(openshell, "AGENT_CLIS", clis)
    root = tmp_path / "agent-clis"
    root.mkdir()
    for raw in data.values():
        (root / f"{_sha(raw)}.tgz").write_bytes(raw)
    return root


def _upstream(tmp_path: Path, dockerfile: str = DOCKERFILE) -> tuple[str, str, Path]:
    repo = tmp_path / "upstream"
    task = repo / TASK
    (task / "environment").mkdir(parents=True)
    (task / "tests").mkdir()
    (task / "task.toml").write_text('schema_version = "1.4"\n[environment]\n')
    (task / "environment" / "Dockerfile").write_text(dockerfile)
    (task / "environment" / "app.py").write_text("print('app')\n")
    (task / "tests" / "test.sh").write_bytes(TEST_SH)
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "tasks"],
    ):
        subprocess.run(cmd, cwd=repo, env=env, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()
    return f"file://{repo}", commit, task


def _catalog(url: str, commit: str) -> dict:
    catalog = copy.deepcopy(load_catalog())
    for item in catalog["sets"]:
        if item["set_id"] == SET_ID:
            item["source"] = {"kind": "git", "name": url, "pin": commit, "path": ""}
    return catalog


def _spec(tmp_path: Path, catalog: dict, store: Path | None, variants=VARIANTS) -> BatchSpec:
    return BatchSpec(
        batch="b1",
        set_id=SET_ID,
        tasks=[TASK],
        variants=list(variants),
        catalog=catalog,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=FakeRegistry().fetch,
        mirror="198.51.100.10:5002",
        agent_cli_store=store,
        clock=lambda: "2026-12-13T00:00:00Z",
    )


def _run(tmp_path, store, dockerfile=DOCKERFILE, **fake):
    url, commit, task = _upstream(tmp_path, dockerfile)
    catalog = _catalog(url, commit)
    ex = FakeBuildExecutor(workdirs=True, **fake)
    outcomes = {o.variant: o for o in run_batch(_spec(tmp_path, catalog, store), ex)}
    return catalog, task, ex, outcomes


def _record(outcome) -> dict:
    return json.loads(Path(outcome.record).read_text())


# ------------------------------------------------------------------------------- the batch


def test_the_recipe_holds_the_shared_policy_and_the_runners_pins() -> None:
    """The builder carries its own copies (its VM has no PyYAML): each must equal the shared
    compiler's hosted-policy-v1 and the runner's agent CLIs."""
    template = op.POLICY_TEMPLATES["claude-code"]
    assert (openshell.AGENT_UID, openshell.AGENT_GID) == (op.AGENT_UID, op.AGENT_GID)
    assert template["process"] == {"run_as_user": "1000", "run_as_group": "1000"}
    assert list(openshell.POLICY_READ_ONLY) == template["filesystem_policy"]["read_only"]
    assert list(openshell.POLICY_READ_WRITE) == template["filesystem_policy"]["read_write"]
    for set_clis in openshell.AGENT_CLIS.values():
        assert {cli.name: cli.binary for cli in set_clis} == op.AGENT_BINARIES
    from chutes_sandboxes_runner import agents

    assert {cli.name: cli.version for cli in openshell.agent_clis(SET_ID)} == {
        name: agent.version for name, agent in agents.AGENTS.items()
    }
    for cli in (c for set_clis in openshell.AGENT_CLIS.values() for c in set_clis):
        assert all(t.package.split("@")[-1].startswith(cli.version) for t in cli.tarballs)
    assert openshell.IMAGE_PATHS == (
        "/bin",
        "/etc",
        "/lib",
        "/lib64",
        "/opt",
        "/sbin",
        "/tmp",
        "/usr",
    )


def test_a_batch_builds_openshell_ready_over_its_agent_ready(tmp_path, store) -> None:
    catalog, _, ex, outcomes = _run(tmp_path, store)
    agent, shell = outcomes["agent_ready"], outcomes["openshell_ready"]
    assert (agent.status, shell.status) == ("built", "built"), shell.message
    assert batch_exit_code(list(outcomes.values())) == 0
    builds = [c for c in ex.calls if c[:2] == ["buildah", "build"]]
    assert len(builds) == 3  # one base, its agent_ready, then openshell_ready over that
    agent_record, record = _record(agent), _record(shell)
    validate_record(record)
    digest = agent_record["image"]["manifest_digest"]
    text = ex.containerfiles[-1]
    assert text.startswith(f"FROM {AGENT}@{digest}\n")
    assert text.count("\n") == 2 and "USER" not in text  # the base runs as root
    assert f"RUN --mount=type=bind,target={openshell.CONTEXT_TARGET} " in text
    assert "chown -hR 1000:1000 /app" in text and "chmod 1777 /tmp" in text
    # loaded by digest as the base is, then built FROM it
    pulls = [c for c in ex.calls if c[:2] == ["buildah", "pull"]]
    assert pulls[-1][-1] == f"oci-archive:{agent.archive}"
    # the tarballs reach the build only bind-mounted, in no layer
    tag = f"sandbox/tasks/{SET_ID}/{TASK}/openshell_ready"
    assert sorted(ex.mounted[tag]) == sorted(t.name for t in openshell.tarballs(SET_ID))
    layer_names = [m.name for layer in oci.iter_layers(Path(shell.archive)) for m in layer]
    assert not [n for n in layer_names if n.endswith(".tgz")]
    # the fit check: as the identity, offline, over the WorkingDir and each executable
    (run,) = [c for c in ex.calls if c[:2] == ["buildah", "run"]]
    assert run[2:4] == ["--network=none", "--user=1000:1000"]
    # in a container of the written archive, whose digest the record names (never a local tag)
    assert ex.from_archives == [shell.archive]
    (fit,) = ex.fits
    assert fit == openshell.fit_argv("/app", SET_ID)
    assert fit[4] == "/app" and fit[-2:] == list(openshell.binaries(SET_ID))
    # the record: its statement, from the archive's bytes
    assert record["variant"] == "openshell_ready" and record["tests_included"] is False
    assert record["image"]["repository"] == tag
    assert record["openshell"] == {
        "agent_ready_digest": digest,
        "workdir": "/app",
        "identity": "1000:1000",
        "agent_clis": [
            {
                "name": cli.name,
                "version": cli.version,
                "binary": cli.binary,
                "binary_sha256": _sha(BINARY_BYTES[cli.name]),
                "tarballs": [{"name": t.name, "sha256": t.sha256} for t in cli.tarballs],
            }
            for cli in openshell.agent_clis(SET_ID)
        ],
    }
    assert "openshell" not in agent_record
    # the recipe: the base definition, the agent_ready overlay's bytes and its own
    (base_text,) = [f for f in ex.containerfiles if f.startswith("FROM python@sha256:")]
    files = tuple(
        (t.name, (store / f"{t.sha256}.tgz").read_bytes()) for t in openshell.tarballs(SET_ID)
    )
    under = recipes.agent_ready(
        SET_ID, f"sandbox/tasks/{SET_ID}/{TASK}/base@{BASE_DIGEST_PLACEHOLDER}", TASK, ""
    )
    over = recipes.openshell_ready(SET_ID, f"{AGENT}@{BASE_DIGEST_PLACEHOLDER}", "/app", files, "")
    assert record["recipe_sha256"] == recipe_sha256(
        recipe_id="openshell_ready.terminal_bench",
        recipe_version=1,
        dockerfile=base_text.encode(),
        overlay=under.bytes
        + b"# openshell_ready over agent_ready\n"
        + over.bytes
        + openshell.rules_bytes(SET_ID),
        build_args={},
    )
    assert record["recipe_sha256"] != agent_record["recipe_sha256"]


def test_the_recipe_covers_the_rules_the_image_is_built_and_checked_under(
    tmp_path, store, monkeypatch
) -> None:
    """A changed fit script, reserved list or pin is another recipe digest: a ledger hit never
    serves an image built under another rule."""
    _, _, _, outcomes = _run(tmp_path, store)
    first = _record(outcomes["openshell_ready"])["recipe_sha256"]
    rules = openshell.rules_bytes(SET_ID)
    for name, value in (
        ("FIT_SCRIPT", openshell.FIT_SCRIPT + "true\n"),
        ("CONTROL_ROOTS", (*openshell.CONTROL_ROOTS, "/run/another")),
        ("RESERVED_PATHS", (*openshell.RESERVED_PATHS, "/run/another")),
    ):
        with monkeypatch.context() as m:
            m.setattr(openshell, name, value)
            assert openshell.rules_bytes(SET_ID) != rules, name
    again = tmp_path / "again"
    again.mkdir()
    monkeypatch.setattr(openshell, "FIT_SCRIPT", openshell.FIT_SCRIPT + "true\n")
    _, _, ex, outcomes = _run(again, store)
    shell = outcomes["openshell_ready"]
    assert shell.status == "built", shell.message
    assert _record(shell)["recipe_sha256"] != first


def test_openshell_ready_is_built_once(tmp_path, store) -> None:
    """A re-run finds both variants in the ledger: openshell_ready is planned from the agent_ready
    archive served into the output, and nothing is built."""
    url, commit, _ = _upstream(tmp_path)
    catalog = _catalog(url, commit)
    first = {
        o.variant: o
        for o in run_batch(_spec(tmp_path, catalog, store), FakeBuildExecutor(workdirs=True))
    }
    assert {o.status for o in first.values()} == {"built"}
    again = FakeBuildExecutor(workdirs=True)
    spec = _spec(tmp_path, catalog, store)
    spec.out_dir = tmp_path / "out-2"
    outcomes = {o.variant: o for o in run_batch(spec, again)}
    assert {v: o.status for v, o in outcomes.items()} == {
        "agent_ready": "skipped",
        "openshell_ready": "skipped",
    }
    assert not [c for c in again.calls if c[:1] == ["buildah"]]
    assert outcomes["openshell_ready"].manifest_digest == first["openshell_ready"].manifest_digest
    assert (
        Path(outcomes["openshell_ready"].record).read_bytes()
        == Path(first["openshell_ready"].record).read_bytes()
    )


def test_a_failing_fit_check_refuses_openshell_ready_only(tmp_path, store) -> None:
    _, _, ex, outcomes = _run(tmp_path, store, fit_exit=1)
    assert outcomes["agent_ready"].status == "built"
    shell = outcomes["openshell_ready"]
    assert shell.status == "refused"
    assert shell.message.startswith("build_failed: the openshell_ready fit check exited 1: ")
    assert "/app is not writable" in shell.message
    out = tmp_path / "out"
    assert not (out / f"{TASK}.openshell_ready.oci.tar").exists()
    assert not (out / f"{TASK}.openshell_ready.record.json").exists()
    assert [c for c in ex.calls if c[:2] == ["buildah", "rm"] and len(c) == 3]  # container removed
    assert batch_exit_code(list(outcomes.values())) == 1


@pytest.mark.parametrize("damage", ["none", "missing", "tampered", "symlink"])
def test_the_store_must_hold_each_pinned_tarball(tmp_path, store, damage) -> None:
    first = openshell.tarballs(SET_ID)[1]
    path = store / f"{first.sha256}.tgz"
    given: Path | None = store
    if damage == "none":
        given = None
    elif damage == "missing":
        path.unlink()
    elif damage == "tampered":
        path.write_bytes(path.read_bytes() + b"\0")
    else:
        real = tmp_path / "elsewhere.tgz"
        real.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(real)
    url, commit, _ = _upstream(tmp_path)
    ex = FakeBuildExecutor(workdirs=True)
    outcomes = {o.variant: o for o in run_batch(_spec(tmp_path, _catalog(url, commit), given), ex)}
    assert outcomes["agent_ready"].status == "built"
    shell = outcomes["openshell_ready"]
    assert shell.status == "refused"
    assert shell.message.startswith("build_failed: agent CLIs: ")
    expected = {
        "none": "no agent CLI store",
        "missing": "is not in the store",
        "tampered": "not the pinned sha256",
        "symlink": first.name,
    }[damage]
    assert expected in shell.message
    assert not [f for f in ex.containerfiles if f.startswith(f"FROM {AGENT}@")]


def test_an_executable_that_is_not_its_pin_refuses_openshell_ready(
    tmp_path, store, monkeypatch
) -> None:
    clis = list(openshell.AGENT_CLIS[SET_ID])
    clis[1] = dataclasses.replace(clis[1], binary_sha256="0" * 64)
    monkeypatch.setitem(openshell.AGENT_CLIS, SET_ID, tuple(clis))
    _, _, _, outcomes = _run(tmp_path, store)
    shell = outcomes["openshell_ready"]
    assert shell.status == "refused"
    assert "codex: the image's" in shell.message and "not the pinned 000000000000" in shell.message
    assert not (tmp_path / "out" / f"{TASK}.openshell_ready.oci.tar").exists()


@pytest.mark.parametrize(
    ("dockerfile", "reason"),
    [
        ("FROM python:3.12-slim\nCOPY app.py /app/app.py\n", "names no WorkingDir"),
        ("FROM python:3.12-slim\nWORKDIR /\n", "names no WorkingDir"),
        ("FROM python:3.12-slim\nWORKDIR /sandbox\n", "overlaps OpenShell's /sandbox"),
        ("FROM python:3.12-slim\nWORKDIR /run\n", "overlaps OpenShell's /run/openshell"),
        ("FROM python:3.12-slim\nWORKDIR /opt\n", "overlaps OpenShell's /opt/openshell"),
        ("FROM python:3.12-slim\nWORKDIR /etc\n", "overlaps OpenShell's /etc/openshell"),
        ("FROM python:3.12-slim\nWORKDIR /proc/x\n", "overlaps OpenShell's /proc"),
        ("FROM python:3.12-slim\nWORKDIR /var/run\n", "overlaps OpenShell's /var/run/netns"),
        ("FROM python:3.12-slim\nWORKDIR /app/../x\n", "is not a normalized absolute path"),
    ],
)
def test_a_workdir_openshell_cannot_use_refuses_before_the_build(
    tmp_path, store, dockerfile, reason
) -> None:
    _, _, ex, outcomes = _run(tmp_path, store, dockerfile)
    assert outcomes["agent_ready"].status == "built"
    shell = outcomes["openshell_ready"]
    assert shell.status == "refused" and reason in shell.message, shell.message
    assert not [f for f in ex.containerfiles if f.startswith(f"FROM {AGENT}@")]


def test_over_an_agent_ready_that_runs_as_another_user_the_user_is_restored(
    tmp_path, store
) -> None:
    dockerfile = "FROM python:3.12-slim\nWORKDIR /srv/task/work\nUSER app\n"
    _, _, ex, outcomes = _run(tmp_path, store, dockerfile)
    assert outcomes["openshell_ready"].status == "built", outcomes["openshell_ready"].message
    text = ex.containerfiles[-1]
    head, user0, run, restore, end = text.split("\n")
    assert head.startswith(f"FROM {AGENT}@sha256:") and user0 == "USER 0"
    assert run.startswith("RUN --mount=type=bind,") and restore == "USER app" and end == ""
    assert "chmod o+x / /srv /srv/task;" in run
    assert ex.users[f"sandbox/tasks/{SET_ID}/{TASK}/openshell_ready"] == "app"
    assert _record(outcomes["openshell_ready"])["openshell"]["workdir"] == "/srv/task/work"


def test_openshell_ready_is_terminal_bench_2s_and_needs_agent_ready(tmp_path, store) -> None:
    assert [s for s, path in SET_VARIANTS.items() if "openshell_ready" in path] == [
        SET_ID,
        "terminal-bench-2-1",
    ]
    assert openshell.SETS == (SET_ID, "terminal-bench-2-1")
    assert set(openshell.AGENT_CLIS) == set(openshell.SETS)
    files = tuple((t.name, b"") for t in openshell.tarballs(SET_ID))
    with pytest.raises(ValueError, match="no openshell_ready recipe"):
        recipes.openshell_ready("terminal-bench-3", f"x@sha256:{'0' * 64}", "/app", files)
    url, commit, _ = _upstream(tmp_path)
    with pytest.raises(BuildInputError, match="list both"):
        run_batch(
            _spec(tmp_path, _catalog(url, commit), store, ["openshell_ready"]), FakeBuildExecutor()
        )


# ------------------------------------------------------------------------------- the record


def _shell_record(**over) -> dict:
    args = dict(
        set_id=SET_ID,
        task_id=TASK,
        variant="openshell_ready",
        source={"repository": "r", "commit": "c" * 40, "path": TASK, "tree_sha256": "d" * 64},
        recipe_sha256="e" * 64,
        manifest_digest="sha256:" + "1" * 64,
        config_digest="sha256:" + "2" * 64,
        uncompressed_bytes=1,
        vm="sbx-tb-1",
        started_at="t0",
        ended_at="t1",
        commit="a" * 40,
        mirror="198.51.100.10:5002",
        openshell=openshell.statement(
            "sha256:" + "3" * 64,
            "/app",
            {cli.binary: cli.binary_sha256 for cli in openshell.agent_clis(SET_ID)},
            SET_ID,
        ),
    )
    args.update(over)
    return make_record(**args)


def test_the_openshell_statement_is_exactly_an_openshell_ready_records() -> None:
    record = _shell_record()
    assert record["image"]["repository"] == f"sandbox/tasks/{SET_ID}/{TASK}/openshell_ready"
    overlap = [{"image_path": "/app/data.bin", "sha256": "4" * 64}]
    assert _shell_record(test_file_overlap=overlap)["test_file_overlap"] == overlap
    with pytest.raises(jsonschema.ValidationError, match="exactly an openshell_ready"):
        _shell_record(openshell=None)
    with pytest.raises(jsonschema.ValidationError, match="exactly an openshell_ready"):
        _shell_record(variant="agent_ready")
    for planted in (
        lambda d: d["openshell"].update(identity="0:0"),
        lambda d: d["openshell"].update(extra=1),
        lambda d: d["openshell"]["agent_clis"][0].update(binary_sha256="x"),
        lambda d: d["openshell"].update(agent_ready_digest="sha256:short"),
    ):
        doc = copy.deepcopy(record)
        planted(doc)
        with pytest.raises(jsonschema.ValidationError):
            validate_record(doc)


@pytest.fixture
def built(tmp_path, store):
    catalog, task, _, outcomes = _run(tmp_path, store)
    shell = outcomes["openshell_ready"]
    assert shell.status == "built", shell.message
    return catalog, Path(shell.archive), Path(shell.record), task / "tests"


def _verify(catalog, archive, record, tests):
    return verify_artifact(
        catalog=catalog,
        set_id=SET_ID,
        task_id=TASK,
        variant="openshell_ready",
        archive=archive,
        record_path=record,
        tests_dir=tests,
    )


def test_the_trusted_side_accepts_the_build(built) -> None:
    catalog, archive, record, tests = built
    rec = json.loads(record.read_text())
    result = _verify(catalog, archive, record, tests)
    assert result["destination"] == (
        f"sandbox/tasks/{SET_ID}/{TASK}/openshell_ready:r-{rec['recipe_sha256'][:12]}"
    )


@pytest.mark.parametrize("plant", ["binary", "workdir", "tarball"])
def test_the_trusted_side_reads_the_statement_from_the_archive(built, plant) -> None:
    catalog, archive, record, tests = built
    doc = json.loads(record.read_text())
    if plant == "binary":
        doc["openshell"]["agent_clis"][0]["binary_sha256"] = "5" * 64
    elif plant == "workdir":
        doc["openshell"]["workdir"] = "/srv"
    else:
        doc["openshell"]["agent_clis"][1]["tarballs"][0]["sha256"] = "6" * 64
    record.write_text(json.dumps(doc))
    with pytest.raises(ArtifactRefused, match="openshell_ready"):
        _verify(catalog, archive, record, tests)


def test_the_trusted_side_refuses_an_archive_without_the_executables(built, tmp_path) -> None:
    catalog, archive, record, tests = built
    other = tmp_path / "other.oci.tar"
    digest = make_oci_archive(
        other, [{"etc/os-release": b"ID=debian\n"}], config_extra={"config": {"WorkingDir": "/app"}}
    )
    image = oci.read_image(other)
    doc = json.loads(record.read_text())
    doc["image"].update(
        manifest_digest=digest,
        config_digest=image.config_digest,
        uncompressed_bytes=oci.uncompressed_bytes(other),
    )
    record.write_text(json.dumps(doc))
    with pytest.raises(ArtifactRefused, match="absent or not a regular file"):
        _verify(catalog, other, record, tests)


# ------------------------------------------------------------------------------- the image's files


def _layered(path: Path, layers: list[bytes]) -> None:
    """An OCI archive of raw tar layers (whiteouts, links)."""
    blobs = {}
    descs = []
    for raw in layers:
        gz = gzip.compress(raw, mtime=0)
        digest = "sha256:" + _sha(gz)
        blobs[digest] = gz
        descs.append(
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest,
                "size": len(gz),
            }
        )
    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    blobs["sha256:" + _sha(config)] = config
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + _sha(config),
                "size": len(config),
            },
            "layers": descs,
        }
    ).encode()
    blobs["sha256:" + _sha(manifest)] = manifest
    index = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + _sha(manifest),
                    "size": len(manifest),
                }
            ],
        }
    ).encode()
    files = {"oci-layout": b'{"imageLayoutVersion": "1.0.0"}', "index.json": index}
    for digest, data in blobs.items():
        files["blobs/sha256/" + digest.split(":", 1)[1]] = data
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def _layer(*entries: tuple[str, str, bytes | str]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for kind, name, data in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                assert isinstance(data, bytes)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                info.type = {
                    "dir": tarfile.DIRTYPE,
                    "sym": tarfile.SYMTYPE,
                    "hard": tarfile.LNKTYPE,
                }[kind]
                info.linkname = data if isinstance(data, str) else ""
                tf.addfile(info)
    return raw.getvalue()


def test_image_files_reads_each_path_after_every_layer(tmp_path) -> None:
    a, b, c, d, e = "/opt/a/bin/x", "/opt/b/bin/y", "/opt/c/z", "/opt/d/w", "/opt/e/v"
    archive = tmp_path / "img.oci.tar"
    _layered(
        archive,
        [
            _layer(
                ("file", "opt/a/bin/x", b"old"),
                ("file", "opt/b/bin/y", b"y"),
                ("file", "opt/c/z", b"z"),
                ("file", "opt/d/w", b"w"),
                ("file", "opt/e/v", b"v"),
            ),
            _layer(
                ("file", "opt/a/bin/x", b"new"),  # replaced
                ("file", "opt/b/.wh.bin", b""),  # its directory whited out
                ("file", "opt/c/.wh..wh..opq", b""),  # an opaque directory
                ("sym", "opt/d", "/elsewhere"),  # an ancestor replaced by a link
                ("hard", "opt/e/v", "opt/a/bin/x"),  # a hard link is not the bytes
            ),
        ],
    )
    found = openshell.image_files(archive, [a, b, c, d, e, "/missing"])
    assert found == {a: _sha(b"new"), b: None, c: None, d: None, e: None, "/missing": None}
    again = tmp_path / "again.oci.tar"
    _layered(again, [_layer(("file", "opt/c/.wh..wh..opq", b""), ("file", "opt/c/z", b"z2"))])
    assert openshell.image_files(again, [c]) == {c: _sha(b"z2")}  # same-layer entries stay


# ------------------------------------------------------------------------------- the shell


@pytest.mark.parametrize(
    "value",
    [
        "",
        "/",
        "app",
        "/app/",
        "/a//b",
        "/a/./b",
        "/a/../b",
        "/sandbox",
        "/sandbox/x",
        "/.openshell",
        "/run",
        "/run/openshell-supervisor-ca",
        "/a b",
        "/a'b",
        "/a:b",
        None,
        3,
    ],
)
def test_check_workdir_refuses_what_the_overlay_cannot_make_the_workspace(value) -> None:
    with pytest.raises(ValueError):
        openshell.check_workdir(value)


def test_check_workdir_and_volumes() -> None:
    for value in (
        "/app",
        "/srv/user/work",
        "/srv/task-1.2",
        "/opt/a@b+c",
        "/opt/openshellx",
        "/optx",
    ):
        assert openshell.check_workdir(value) == value
    # a volume below the WorkingDir is OpenShell's to mount; one elsewhere too
    openshell.check_volumes("/app", {"/data": {}, "/application": {}, "/app/cache": {}})
    for volume in ("/app", "/app/", "/"):
        with pytest.raises(ValueError, match="masks WorkingDir|not a path OpenShell mounts"):
            openshell.check_volumes("/app", {volume: {}})
    for volume in ("", " /data", "data", "/a//b", "/a/./b", "/a/../b", "/data\t"):
        with pytest.raises(ValueError, match="not a path OpenShell mounts"):
            openshell.check_volumes("/app", {volume: {}})
    with pytest.raises(ValueError, match="masks WorkingDir"):
        openshell.check_volumes("/srv/task/work", {"/srv": {}})


def _vector() -> dict:
    return json.loads((REPO_ROOT / "tests/fixtures/openshell_reserved_paths.json").read_text())


def test_the_reserved_lists_are_openshell_v0_1_10s() -> None:
    """The roots OpenShell v0.1.10 reserves, each list equal to the frozen vector of its source lines
    (tests/fixtures/openshell_reserved_paths.json: the commit, each file's sha256, the lines read);
    with OPENSHELL_SRC naming that source tree, the vector is held to the source too."""
    vector = _vector()
    assert vector["source"] == {
        "commit": "152c59d3178039e3fbb4a5595f9fff7216a6be92",
        "project": "OpenShell",
        "tag": "v0.1.10",
    }
    lists = {name: tuple(item["values"]) for name, item in vector["lists"].items()}
    assert lists["OCI_RUNTIME_MOUNT_ROOTS"] == openshell.OCI_RUNTIME_MOUNT_ROOTS
    assert lists["CONTROL_ROOTS"] == openshell.CONTROL_ROOTS
    assert lists["PODMAN_WORKLOAD_CONTROL_PATHS"] == openshell.PODMAN_WORKLOAD_CONTROL_PATHS
    assert lists["SUPERVISOR_CA_RUNTIME_ROOT"] == openshell.PODMAN_WORKLOAD_CONTROL_PATHS[1:]
    assert lists["DEFAULT_WORKSPACE_ROOT"] == (openshell.DEFAULT_WORKSPACE_ROOT,)
    assert lists["PODMAN_VOLUME_CONTROL_PATHS"] == openshell.PODMAN_VOLUME_CONTROL_PATHS
    # each value is in the source lines the vector records
    for name, item in vector["lists"].items():
        text = "\n".join(item["lines"].values())
        for value in item["values"]:
            assert f'"{value}"' in text or name == "PODMAN_WORKLOAD_CONTROL_PATHS", (name, value)
    assert set(openshell.RESERVED_PATHS) == {
        openshell.DEFAULT_WORKSPACE_ROOT,
        *openshell.OCI_RUNTIME_MOUNT_ROOTS,
        *openshell.CONTROL_ROOTS,
        *openshell.PODMAN_WORKLOAD_CONTROL_PATHS,
    }
    src = os.environ.get("OPENSHELL_SRC")
    if src:
        for rel, digest in vector["files"].items():
            data = (Path(src) / rel).read_bytes()
            assert hashlib.sha256(data).hexdigest() == digest, rel
        for item in vector["lists"].values():
            for where, line in item["lines"].items():
                rel, n = where.rsplit(":", 1)
                assert (Path(src) / rel).read_text().splitlines()[int(n) - 1] == line, where


def _overlapping(root: str) -> list[str]:
    """The root itself, a path below it and each parent but ``/``: the WorkingDirs that overlap it."""
    out = [root, root + "/x"]
    parent = posixpath.dirname(root)
    while parent != "/":
        out.append(parent)
        parent = posixpath.dirname(parent)
    return out


@pytest.mark.parametrize(
    ("root", "value"),
    sorted({(r, v) for r in openshell.RESERVED_PATHS for v in _overlapping(r)}),
)
def test_a_workdir_overlapping_an_openshell_root_either_way_is_refused(root, value) -> None:
    # a path with a dot-led component (/.openshell) is refused earlier, as a name the overlay
    # does not write
    dotted = any(part.startswith(".") for part in value.split("/") if part)
    reason = (
        "not a normalized absolute path the overlay names" if dotted else "overlaps OpenShell's"
    )
    with pytest.raises(ValueError, match=reason):
        openshell.check_workdir(value)


@pytest.mark.parametrize(
    ("root", "volume"),
    sorted(
        {
            (r, v)
            for r in (*openshell.CONTROL_ROOTS, *openshell.PODMAN_VOLUME_CONTROL_PATHS)
            for v in _overlapping(r)
        }
    ),
)
def test_a_volume_overlapping_a_control_root_either_way_is_refused(root, volume) -> None:
    with pytest.raises(ValueError, match="overlaps OpenShell's"):
        openshell.check_volumes("/srv/task", {volume: {}})


def test_the_step_is_one_shell_command_over_the_pinned_context() -> None:
    files = tuple((t.name, b"") for t in openshell.tarballs(SET_ID))
    for workdir in ("/app", "/srv/task/work"):
        step = openshell.steps(workdir, files, SET_ID)
        prefix = f"RUN --mount=type=bind,target={openshell.CONTEXT_TARGET} "
        assert step.startswith(prefix) and step.endswith("\n") and step.count("\n") == 1
        subprocess.run(["sh", "-n", "-c", step[len(prefix) :]], check=True)
    assert "agent:x:1000:1000:agent:/srv/task/work:/bin/sh" in step
    assert step.index(openshell.unlink_step("/srv/task/work")) < step.index("chown -hR 1000:1000")
    assert "s#^\\([^:]*:[^:]*:1000:[^:]*:[^:]*:\\)[^:]*:#\\1/srv/task/work:#" in step
    with pytest.raises(ValueError, match="pinned agent CLI tarballs"):
        openshell.steps("/app", files[:-1], SET_ID)
    with pytest.raises(ValueError, match="pinned agent CLI tarballs"):
        openshell.steps("/app", tuple(reversed(files)), SET_ID)


def test_the_hardlink_break_leaves_no_inode_outside_the_workdir_to_the_chown(tmp_path) -> None:
    """unlink_step run by a real /bin/sh: a file under the WorkingDir hard-linked from outside it
    becomes a copy of itself (bytes and mode kept), so the outside inode is no longer shared."""
    root = tmp_path.resolve()
    work = root / "w"
    (work / "d").mkdir(parents=True)
    outside = root / "outside.txt"
    outside.write_bytes(b"shared bytes\n")
    outside.chmod(0o640)
    inside = work / "d" / "inside.txt"
    os.link(outside, inside)
    single = work / "single.txt"
    single.write_bytes(b"alone\n")
    before = (outside.stat().st_ino, single.stat().st_ino)
    subprocess.run(["sh", "-c", openshell.unlink_step(str(work))], check=True)
    assert inside.read_bytes() == b"shared bytes\n" and (inside.stat().st_mode & 0o777) == 0o640
    assert inside.stat().st_nlink == 1 and outside.stat().st_nlink == 1
    assert inside.stat().st_ino != outside.stat().st_ino
    # the outside file and a lone file untouched
    assert (outside.stat().st_ino, single.stat().st_ino) == before
    assert sorted(p.name for p in work.rglob("*")) == ["d", "inside.txt", "single.txt"]


def _linked_from_outside(root: Path, name: str, data: bytes) -> tuple[Path, Path]:
    outside = root / f"outside-{len(name)}-{name[:8]}"
    outside.write_bytes(data)
    inside = root / "w" / name
    inside.parent.mkdir(parents=True, exist_ok=True)
    os.link(outside, inside)
    return outside, inside


def test_the_hardlink_break_stops_on_a_file_it_cannot_split(tmp_path) -> None:
    """A split that fails ends the loop non-zero even when a later file splits (the loop is not
    judged by its last file), and so ends the step (find exits non-zero)."""
    root = tmp_path.resolve()
    # a name whose copy's name is longer than a directory entry may be: cp fails, for root too
    _, long_inside = _linked_from_outside(root, "x" * 245, b"long\n")
    _, ok_inside = _linked_from_outside(root, "ok.txt", b"ok\n")
    assert shlex.split(openshell.unlink_step("/app"))[10] == openshell.UNLINK_LOOP
    loop = subprocess.run(
        ["sh", "-c", openshell.UNLINK_LOOP, "sh", str(long_inside), str(ok_inside)],
        capture_output=True,
        check=False,
    )
    assert loop.returncode != 0
    assert long_inside.stat().st_nlink == 2
    step = subprocess.run(
        ["sh", "-c", openshell.unlink_step(str(root / "w"))], capture_output=True, check=False
    )
    assert step.returncode != 0


def test_the_hardlink_break_never_copies_into_an_inode_that_exists(tmp_path) -> None:
    """A copy name that is already taken (here by a link to a file outside the WorkingDir) is
    refused, not written through: the outside file keeps its bytes and the step fails."""
    root = tmp_path.resolve()
    _, inside = _linked_from_outside(root, "a.txt", b"task bytes\n")
    victim = root / "victim.txt"
    victim.write_bytes(b"outside bytes\n")
    os.link(victim, root / "w" / "a.txt.chutes-unlink")
    loop = subprocess.run(
        ["sh", "-c", openshell.UNLINK_LOOP, "sh", str(inside)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert loop.returncode != 0 and "a.txt.chutes-unlink exists" in loop.stderr
    assert victim.read_bytes() == b"outside bytes\n" and inside.read_bytes() == b"task bytes\n"
    step = subprocess.run(
        ["sh", "-c", openshell.unlink_step(str(root / "w"))], capture_output=True, check=False
    )
    assert step.returncode != 0
    assert victim.read_bytes() == b"outside bytes\n"


def test_a_volume_with_any_control_character_is_refused_as_rust_refuses_it() -> None:
    """Rust's char::is_control is general category Cc (U+0000-U+001F, U+007F-U+009F); every other
    character inside a volume path is OpenShell's to accept."""
    for cp in range(0x3000):
        c = chr(cp)
        volume = f"/da{c}ta"
        if unicodedata.category(c) == "Cc":
            with pytest.raises(ValueError, match="not a path OpenShell mounts"):
                openshell.check_volumes("/app", {volume: {}})
        else:
            openshell.check_volumes("/app", {volume: {}})


def _fit_tree(root: Path) -> tuple[Path, list[str], list[str]]:
    root = root.resolve()
    work = root / "w" / "work"
    work.mkdir(parents=True)
    paths = []
    for name in ("p1", "p2"):
        (root / name).mkdir()
        paths.append(str(root / name))
    bins = []
    for name in ("one", "two"):
        exe = root / name
        exe.write_bytes(b"#!/bin/sh\n")
        exe.chmod(0o755)
        bins.append(str(exe))
    return work, paths, bins


def _fit(work: Path | str, paths: list[str], bins: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", "-c", openshell.FIT_SCRIPT, "fit", str(work), *paths, "--", *bins],
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_fit_scripts_write_probe_is_an_exclusive_create() -> None:
    """process.rs:1016's fallback: the probe's create is exclusive (noclobber: O_EXCL), its name
    checked absent first, and no redirect depends on the host's /dev/null."""
    script = openshell.FIT_SCRIPT
    assert '(set -C; : > "$f") || fail "$d is not writable"' in script
    assert '{ [ ! -e "$f" ] && [ ! -L "$f" ]; } || fail "$f exists"' in script
    assert "/dev/null" not in script


def test_the_fit_script_passes_a_fit_tree(tmp_path) -> None:
    work, paths, bins = _fit_tree(tmp_path)
    result = _fit(work, paths, bins)
    assert (result.returncode, result.stdout) == (0, "fit-ok\n"), result.stderr
    assert not list(work.iterdir())  # the probe is removed


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        ("symlink", "is a symlink"),
        ("missing", "is not a directory"),
        ("file", "is not a directory"),
        ("path", "is missing"),
        ("not-executable", "is not an executable file"),
        ("directory", "is not an executable file"),
        ("no-list", "no executable list"),
        ("owner", "is not owned by the identity"),
    ],
)
def test_the_fit_script_refuses_each_unfit_tree(tmp_path, damage, message) -> None:
    work, paths, bins = _fit_tree(tmp_path)
    target: Path | str = work
    args_bins: list[str] | None = bins
    if damage == "symlink":
        (work.parent.parent / "real").mkdir()
        os.rename(work.parent, work.parent.parent / "real" / "w")
        work.parent.symlink_to(work.parent.parent / "real" / "w")
    elif damage == "missing":
        target = work / "absent"
    elif damage == "file":
        target = work / "f"
        Path(target).write_text("x")
    elif damage == "path":
        paths = [*paths, str(tmp_path.resolve() / "absent")]
    elif damage == "not-executable":
        Path(bins[1]).chmod(0o644)
    elif damage == "directory":
        bins = [*bins, str(work)]
        args_bins = bins
    elif damage == "no-list":
        args_bins = None
    else:
        if os.geteuid() != 0:
            pytest.skip("needs root to give the WorkingDir to another owner")
        os.chown(work, 65534, 65534)
    if args_bins is None:
        result = subprocess.run(
            ["sh", "-c", openshell.FIT_SCRIPT, "fit", str(target), *paths],
            capture_output=True,
            text=True,
            check=False,
        )
    else:
        result = _fit(target, paths, args_bins)
    assert result.returncode == 1 and "fit-ok" not in result.stdout
    assert message in result.stderr, result.stderr


def _identity_run(argv: list[str]) -> subprocess.CompletedProcess:
    """argv as a user that is not root: as uid and gid 65534 (setpriv) when the tests run as root,
    else as the tests' own user."""
    if os.geteuid() == 0:
        argv = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", *argv]
    return subprocess.run(argv, capture_output=True, text=True, check=False)


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        ("none", None),
        ("parent", "is not traversable"),
        ("workdir", "is not writable"),
        ("probe-exists", "exists"),
    ],
)
def test_the_fit_script_as_a_user_that_is_not_root(damage, message) -> None:
    """The permission cases root cannot show: a parent the identity cannot traverse (0700, another
    owner when the tests run as root) and a WorkingDir it cannot write (0555)."""
    if os.geteuid() == 0 and shutil.which("setpriv") is None:
        pytest.fail("the tests run as root and setpriv is missing: the permission cases cannot run")
    base = Path(tempfile.mkdtemp(prefix="chutes-fit-", dir="/tmp"))
    try:
        base.chmod(0o755)
        parent = base / "p"
        work = parent / "work"
        work.mkdir(parents=True)
        parent.chmod(0o755)
        paths = []
        for name in ("i1", "i2"):
            (base / name).mkdir()
            paths.append(str(base / name))
        exe = base / "exe"
        exe.write_bytes(b"#!/bin/sh\n")
        exe.chmod(0o755)
        if os.geteuid() == 0:
            os.chown(work, 65534, 65534)
        if damage == "parent":
            parent.chmod(0o700 if os.geteuid() == 0 else 0o000)
        elif damage == "workdir":
            work.chmod(0o555)
        elif damage == "probe-exists":
            # the probe's name already there as a file the identity can write, in a WorkingDir it
            # cannot: only an exclusive create of a fresh name tells the directory is writable
            probe = work / ".chutes-fit-probe"
            probe.write_bytes(b"")
            probe.chmod(0o666)
            if os.geteuid() == 0:
                os.chown(probe, 65534, 65534)
            work.chmod(0o555)
        result = _identity_run(
            ["sh", "-c", openshell.FIT_SCRIPT, "fit", str(work), *paths, "--", str(exe)]
        )
        if message is None:
            assert (result.returncode, result.stdout) == (0, "fit-ok\n"), result.stderr
        else:
            assert result.returncode == 1 and "fit-ok" not in result.stdout
            assert message in result.stderr, result.stderr
    finally:
        for d in (base / "p", base / "p" / "work"):
            if d.exists():
                d.chmod(0o755)
        shutil.rmtree(base)


def test_the_overlay_command_prints_the_openshell_ready_definition(store, capsys) -> None:
    ref = f"{AGENT}@sha256:{'7' * 64}"
    argv = ["overlay", "--set", SET_ID, "--variant", "openshell_ready", "--base-ref", ref]
    assert cli_main([*argv, "--workdir", "/app", "--agent-cli-store", str(store)]) == 0
    files = tuple(
        (t.name, (store / f"{t.sha256}.tgz").read_bytes()) for t in openshell.tarballs(SET_ID)
    )
    assert capsys.readouterr().out == recipes.openshell_ready(SET_ID, ref, "/app", files).dockerfile
    assert cli_main(argv) == 3
    assert "openshell_ready needs --workdir and --agent-cli-store" in capsys.readouterr().err


# ------------------------------------------------------------------------ Terminal-Bench 2.1

TB21 = "terminal-bench-2-1"


def test_terminal_bench_2s_rules_bytes_are_unchanged_by_the_per_set_pins() -> None:
    """Terminal-Bench 2.0's openshell_ready rules (and so its recipe digests) are the 0.8.4 bytes:
    adding Terminal-Bench 2.1's pins rebuilds none of its images."""
    assert (
        _sha(openshell.rules_bytes(SET_ID))
        == "ed048c9c8eb9d5ca5affeffc2f9c80c1fbbfd77fe87518bad70d0c75ba818a80"
    )


def test_terminal_bench_2_1_pins_claude_code_2_1_126() -> None:
    claude, codex = openshell.agent_clis(TB21)
    assert (claude.name, claude.version) == ("claude-code", "2.1.126")
    assert claude.binary_sha256 == (
        "fce96968d275161ff65a4c19fc6434efc6973d9f6d35dc3992a2ba0553cac18e"
    )
    assert [(t.name, t.sha256) for t in claude.tarballs] == [
        (
            "claude-code-2.1.126.tgz",
            "2b773dc4d2f67cf41f84d3327199cbb9db2c291c1877f1c1835686062ffdd4a0",
        ),
        (
            "claude-code-linux-x64-2.1.126.tgz",
            "7e4a55bdc7a02c0f593a3fbf3cbd384420a0635171f9cdb3dacfb0cfe3ca591f",
        ),
    ]
    assert codex == openshell.agent_clis(SET_ID)[1]
    assert openshell.rules_bytes(TB21) != openshell.rules_bytes(SET_ID)
    with pytest.raises(ValueError, match="no openshell_ready recipe"):
        openshell.agent_clis("terminal-bench-3")


def test_terminal_bench_2_1_builds_openshell_ready_over_its_agent_ready(
    tmp_path, store, monkeypatch
) -> None:
    """The same build as Terminal-Bench 2.0's, under Terminal-Bench 2.1's set id: the context is
    its own pins' tarballs and the record states Claude Code 2.1.126."""
    here = sys.modules[__name__]
    static = here.load_catalog()

    def with_tb21() -> dict:
        catalog = copy.deepcopy(static)
        (tb2,) = [s for s in catalog["sets"] if s["set_id"] == "terminal-bench-2"]
        catalog["sets"].append({**copy.deepcopy(tb2), "set_id": TB21})
        return catalog

    monkeypatch.setattr(here, "load_catalog", with_tb21)
    monkeypatch.setattr(here, "SET_ID", TB21)
    monkeypatch.setattr(here, "AGENT", f"sandbox/tasks/{TB21}/{TASK}/agent_ready")
    _, _, ex, outcomes = _run(tmp_path, store)
    shell = outcomes["openshell_ready"]
    assert shell.status == "built", shell.message
    record = _record(shell)
    assert record["set_id"] == TB21
    assert [c["version"] for c in record["openshell"]["agent_clis"]] == ["2.1.126", "0.169.1"]
    tag = f"sandbox/tasks/{TB21}/{TASK}/openshell_ready"
    assert sorted(ex.mounted[tag]) == sorted(t.name for t in openshell.tarballs(TB21))
