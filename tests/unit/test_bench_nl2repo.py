"""NL2Repo-Bench's generated task source and its grader_ready.

- catalog/bench_nl2repo.py: deterministic archive bytes (generated twice), the archive's entry rules,
  GENERATED.json (canonical, tree digests equal ``tree_sha256`` of the extracted tasks), pinned inputs
  verified before use, the lock and its reviewed hashes (every requirement hashed,
  installed with --require-hashes), the hashed grader wheelhouse, the hidden/restored split, command
  fixes;
- the committed data (pins.json, tasks.json, hashes.json, generated.json) agree with each other and the
  generator;
- grade.py's post-processor steps, the hook files it deletes, and the pass counter (real pytest runs in
  subprocesses: a submission's hook files and a file named like the counter change nothing);
- builder recipes/nl2repo.py: the hashed wheelhouse overlay, its target-distribution check and its
  refusals;
- the generator's refusal of a restored file equal to the oracle's and its reviewed exceptions;
- the prebuilt wheels: the requirements wheels.json names move from the lock to
  wheels.lock, their wheels into environment/wheels/, installed offline by hash in a base of its own
  version; every other base keeps its bytes; wheels.json and wheels.tar refused unless reviewed.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest
from chutes_sandboxes_builder.recipes import nl2repo as recipe

from chutes_sandboxes.tree import tree_sha256

REPO_ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "bench_nl2repo", REPO_ROOT / "catalog/bench_nl2repo.py"
)
gen = importlib.util.module_from_spec(_spec)
sys.modules["bench_nl2repo"] = gen
_spec.loader.exec_module(gen)
_gspec = importlib.util.spec_from_file_location("nl2repo_grade", gen.GRADE_PY)
grade = importlib.util.module_from_spec(_gspec)
_gspec.loader.exec_module(grade)

BASE = "docker.io/library/python:3.11.7-slim-bookworm@sha256:" + "a" * 64
GRADING = "ghcr.io/multimodal-art-projection/nl2repobench/{}@sha256:" + "b" * 64
PYPROJECT = b'[build-system]\nrequires = ["hatchling>=1.5"]\nbuild-backend = "hatchling.build"\n'
PYPI = "https://pypi.org/simple"
TORCH_INDEX = "https://download.pytorch.org/whl/cpu"
# The fixture wheelhouse: the versions a built wheelhouse held for PYPROJECT's build requirements.
WHEELHOUSE_PINS = ["editables==0.6", "hatchling==1.27.0", "setuptools==81.0.0", "wheel==0.48.0"]


def _h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _hash_doc(names: list[str]) -> dict:
    """A reviewed hash file for the fixture locks (pip, pytest) and wheelhouses."""
    pypi = {
        "pip==23.2.1": {"pip-23.2.1-py3-none-any.whl": _h("pip"), "pip-23.2.1.tar.gz": _h("pip-s")},
        "pytest==8.4.1": {"pytest-8.4.1-py3-none-any.whl": _h("pytest")},
        "six==1.17.0": {"six-1.17.0-py2.py3-none-any.whl": _h("six")},
    }
    for pin in WHEELHOUSE_PINS:
        dist, version = pin.split("==")
        pypi[pin] = {f"{dist}-{version}-py3-none-any.whl": _h(pin)}
    return {
        "schema": "chutes.nl2repo-hashes.v1",
        "indexes": {
            PYPI: pypi,
            TORCH_INDEX: {
                "torch==2.8.0+cpu": {"torch-2.8.0+cpu-cp311-cp311-linux_x86_64.whl": _h("torch")},
                "pytest==8.4.1": {"pytest-8.4.1-py3-none-any.whl": _h("pytest-mirror")},
            },
        },
        "urls": {},
        "wheelhouse": {name: list(WHEELHOUSE_PINS) for name in names},
    }


def _wheels_doc(tasks: dict | None = None) -> dict:
    return {
        "schema": "chutes.nl2repo-wheels.v1",
        "source_date_epoch": 1765756800,
        "tasks": tasks or {},
    }


def _write_wheels(pins_file: Path, doc: dict) -> None:
    """wheels.json beside pins.json, pinned there by sha256 and size."""
    path = pins_file.parent / "wheels.json"
    path.write_text(json.dumps(doc))
    pins = json.loads(pins_file.read_text())
    digest, size = gen.file_sha256(path)
    pins["wheels"] = {"file": "wheels.json", "sha256": digest, "bytes": size}
    pins_file.write_text(json.dumps(pins))


def _write_hashes(pins_file: Path, doc: dict) -> None:
    """hashes.json beside pins.json, pinned there by sha256 and size."""
    path = pins_file.parent / "hashes.json"
    path.write_text(json.dumps(doc))
    pins = json.loads(pins_file.read_text())
    digest, size = gen.file_sha256(path)
    pins["hashes"] = {"file": "hashes.json", "sha256": digest, "bytes": size}
    pins_file.write_text(json.dumps(pins))


# ------------------------------------------------------------------------------ fixtures


def _git(repo: Path, *args: str) -> str:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@t",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@t",
        GIT_AUTHOR_DATE="2025-01-01T00:00:00Z",
        GIT_COMMITTER_DATE="2025-01-01T00:00:00Z",
    )
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env
    ).stdout.strip()


def _upstream(root: Path, names: list[str], instruction: str = gen.INSTRUCTION) -> str:
    repo = root / "upstream"
    (repo / "openhands").mkdir(parents=True)
    (repo / "openhands" / "openhands_app.py").write_text(f"msg = ['{instruction}']\n")
    (repo / "test_files").mkdir()
    (repo / "test_files" / "task_difficulty.csv").write_text(
        "task-name,Level\n" + "".join(f"{n},Hard\n" for n in names)
    )
    for name in names:
        d = repo / "test_files" / name
        d.mkdir()
        (d / "start.md").write_text(f"# {name}\nBuild it.\n")
        (d / "test_case_count.txt").write_text("3\n")
        (d / "test_commands.json").write_text(
            json.dumps(["pip install -e . & true", "pytest --continue-on-collection-errors tests"])
        )
        (d / "test_files.json").write_text(json.dumps(["tests"]))
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "x")
    return _git(repo, "rev-parse", "HEAD")


def _bundle(root: Path, names: list[str], extra: dict[str, bytes] | None = None) -> Path:
    files: dict[str, bytes] = {}
    for name in names:
        probe = {
            "python": "3.11.7",
            "os_release": {"VERSION_CODENAME": "bookworm"},
            "freeze": [
                "# Editable install",
                f"-e /{name}",
                "pip==23.2.1",
                "pytest==8.4.1",
                f"{name}==1.0",
                "zz @ file:///x",
            ],
        }
        files[f"{name}/probe.json"] = json.dumps(probe).encode()
        files[f"{name}/source.json"] = json.dumps(
            {"grading_image": GRADING.format(name), "oracle": {"kind": "git", "commit": "c" * 40}}
        ).encode()
        files[f"{name}/workspace/pyproject.toml"] = PYPROJECT
        files[f"{name}/workspace/tests/test_a.py"] = b"def test_a():\n    assert True\n" * 20
        files[f"{name}/workspace/tests/helper.txt"] = b"data\n"
        files[f"{name}/workspace/test_flat.py"] = b"def test_flat():\n    pass\n"
        files[f"{name}/workspace/docs/guide.md"] = b"guide\n"
        files[f"{name}/workspace/leak/mod.py"] = b"SECRET = 1\n"
        files[f"{name}/workspace/.pytest_cache/v"] = b"x"
        files[f"{name}/workspace/tests/htmlcov/favicon.png"] = b"png" * 200
        files[f"{name}/workspace/tests/.coverage"] = b"sqlite"
        files[f"{name}/oracle/{name}/__init__.py"] = b"VALUE = 1\n"
        files[f"{name}/oracle/tests/test_a.py"] = b"old test\n"
        files[f"{name}/oracle/.git/HEAD"] = b"ref\n"
        files[f"{name}/oracle/run.sh"] = b"#!/bin/sh\n"
        for rel, data in (extra or {}).items():
            files[f"{name}/{rel}"] = data
    path = root / "bundle.tar"
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as archive:
        for rel in sorted(files):
            info = tarfile.TarInfo(rel)
            info.size = len(files[rel])
            info.mode = 0o755 if rel.endswith(".sh") else 0o644
            archive.addfile(info, io.BytesIO(files[rel]))
    return path


def _inputs(
    tmp_path: Path,
    names: list[str] | None = None,
    extra: dict[str, bytes] | None = None,
    update: dict[str, object] | None = None,
) -> tuple[Path, Path, Path, str]:
    names = names or ["alpha", "beta"]
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    commit = _upstream(inputs, names)
    bundle = _bundle(inputs, names, extra)
    digest, size = gen.file_sha256(bundle)
    pins = {
        "schema": "chutes.nl2repo-pins.v1",
        "upstream": {"repository": gen.UPSTREAM_REPOSITORY, "commit": gen.UPSTREAM_COMMIT},
        "bundle": {"sha256": digest, "bytes": size},
    }
    rows = {
        name: {
            "task_id": name,
            "grading_image": GRADING.format(name),
            "base_image": BASE,
            "python": "3.11.7",
            "debian": "bookworm",
            "drop": [name],
            "strip": ["leak"],
            "command_fixes": [
                {
                    "index": 0,
                    "from": "pip install -e . & true",
                    "to": "pip install -e . ; true",
                    "reason": "r",
                }
            ],
        }
        for name in names
    }
    for row in rows.values():
        row.update(update or {})
    pins_file = tmp_path / "pins.json"
    tasks_file = tmp_path / "tasks.json"
    pins_file.write_text(json.dumps(pins))
    _write_hashes(pins_file, _hash_doc(names))
    _write_wheels(pins_file, _wheels_doc())
    tasks_file.write_text(json.dumps({"schema": "chutes.nl2repo-tasks.v1", "tasks": rows}))
    return inputs, pins_file, tasks_file, commit


def _pinned(tmp_path, monkeypatch, extra=None, update=None):
    inputs, pins_file, tasks_file, commit = _inputs(tmp_path, extra=extra, update=update)
    monkeypatch.setattr(gen, "UPSTREAM_COMMIT", commit)
    pins = json.loads(pins_file.read_text())
    pins["upstream"]["commit"] = commit
    pins_file.write_text(json.dumps(pins))
    return inputs, pins_file, tasks_file


@pytest.fixture
def pinned(tmp_path, monkeypatch):
    return _pinned(tmp_path, monkeypatch)


# ------------------------------------------------------------------------------ generator


def test_generate_is_deterministic_and_follows_the_archive_rules(pinned, tmp_path):
    inputs, pins_file, tasks_file = pinned
    one = gen.generate(inputs, tmp_path / "one.tar", tmp_path, pins_file, tasks_file)
    two = gen.generate(inputs, tmp_path / "two.tar", tmp_path, pins_file, tasks_file)
    assert (tmp_path / "one.tar").read_bytes() == (tmp_path / "two.tar").read_bytes()
    assert one["archive_sha256"] == two["archive_sha256"]
    assert one["archive_sha256"] == hashlib.sha256((tmp_path / "one.tar").read_bytes()).hexdigest()
    with tarfile.open(tmp_path / "one.tar") as archive:
        members = archive.getmembers()
        names = [m.name for m in members]
        assert names == sorted(names)
        assert names[0] == "GENERATED.json"
        for m in members:
            assert m.mtime == 0 and m.uid == 0 and m.gid == 0 and m.uname == "" and m.gname == ""
            assert m.isdir() or m.isfile()
            assert m.mode == 0o755 if m.isdir() else m.mode in (0o644, 0o755)
        raw = archive.extractfile("GENERATED.json").read()
        archive.extractall(tmp_path / "x", filter="data")
    doc = json.loads(raw)
    assert raw == gen.canonical_json(doc)
    assert doc["schema"] == "chutes.sandbox-generated-tree.v1" and doc["set_id"] == "nl2repo-bench"
    assert doc["generator"] == {
        "module": "catalog/bench_nl2repo.py",
        "version": gen.GENERATOR_VERSION,
    }
    assert [t["task_id"] for t in doc["tasks"]] == ["alpha", "beta"]
    for entry in doc["tasks"]:
        assert entry["tree_sha256"] == tree_sha256(tmp_path / "x" / "tasks" / entry["task_id"])
    assert one["generated"] == doc


def test_generated_task_layout(pinned, tmp_path):
    inputs, pins_file, tasks_file = pinned
    gen.generate(inputs, tmp_path / "a.tar", tmp_path, pins_file, tasks_file)
    with tarfile.open(tmp_path / "a.tar") as archive:
        archive.extractall(tmp_path / "x", filter="data")
    task = tmp_path / "x" / "tasks" / "alpha"
    lock = (task / "environment" / "requirements.lock").read_text()
    # Editable, local and target entries dropped; every requirement with each reviewed file hash.
    pip_hashes = sorted([_h("pip"), _h("pip-s")])
    assert lock == (
        f"pip==23.2.1 \\\n    --hash=sha256:{pip_hashes[0]} \\\n    --hash=sha256:{pip_hashes[1]}\n"
        f"pytest==8.4.1 \\\n    --hash=sha256:{_h('pytest')}\n"
    )
    dockerfile = (task / "environment" / "Dockerfile").read_text()
    assert f"FROM {BASE}\n" in dockerfile and "ln -s /workspace /testbed" in dockerfile
    assert "COPY start.md /workspace/start.md" in dockerfile
    install = "pip install --no-cache-dir --no-deps --disable-pip-version-check --require-hashes -r"
    assert install in dockerfile
    assert dockerfile.startswith(
        "# NL2Repo-Bench alpha: the deps-only agent base (catalog/bench_nl2repo.py v2).\n"
    )
    assert (task / "environment" / "start.md").read_text() == "# alpha\nBuild it.\n"
    assert (task / "instruction.md").read_text().startswith(gen.INSTRUCTION + "\n\n")
    assert "Python 3.11.7" in (task / "instruction.md").read_text()
    meta = json.loads((task / "tests" / "meta.json").read_text())
    assert meta["commands"] == [
        "pip install -e . ; true",
        "pytest --continue-on-collection-errors tests",
    ]
    assert meta["hidden"] == ["test_flat.py", "tests"]
    assert meta["hidden_tests"] == ["test_flat.py", "tests/helper.txt", "tests/test_a.py"]
    assert meta["stripped"] == ["leak/mod.py"]
    assert "leak/mod.py" not in meta["restore"] and "docs/guide.md" in meta["restore"]
    assert not (task / "tests" / "workspace" / "leak").exists()
    assert not (task / "tests" / "workspace" / ".pytest_cache").exists()
    assert not (task / "tests" / "workspace" / "tests" / "htmlcov").exists()
    assert not (task / "tests" / "workspace" / "tests" / ".coverage").exists()
    assert meta["wheelhouse"] == [f"{pin} --hash=sha256:{_h(pin)}" for pin in WHEELHOUSE_PINS]
    assert all(recipe.REQUIREMENT.fullmatch(line) for line in meta["wheelhouse"])
    assert meta["drop"] == ["alpha"]
    assert (task / "tests" / "test.sh").stat().st_mode & 0o111
    assert (task / "tests" / "chutes" / "grade.py").read_bytes() == gen.GRADE_PY.read_bytes()
    plugin = task / "tests" / "chutes" / "plugin" / "chutes_nl2repo_count.py"
    assert plugin.read_bytes() == gen.COUNT_PLUGIN.read_bytes()
    assert sorted(p.name for p in (task / "tests" / "chutes").iterdir()) == ["grade.py", "plugin"]
    repo = task / "solution" / "repo"
    assert (repo / "alpha" / "__init__.py").is_file()
    assert not (repo / "tests").exists() and not (repo / ".git").exists()
    assert (repo / "run.sh").stat().st_mode & 0o111
    toml = (task / "task.toml").read_text()
    assert 'network_mode = "no-network"' in toml and "test_case_count = 3" in toml


def test_generate_refuses_unpinned_inputs(pinned, tmp_path):
    inputs, pins_file, tasks_file = pinned
    with open(inputs / "bundle.tar", "ab") as handle:
        handle.write(b"\0" * 512)
    with pytest.raises(gen.GenerateError, match="not the pinned bundle"):
        gen.generate(inputs, tmp_path / "a.tar", tmp_path, pins_file, tasks_file)


def test_read_upstream_checks_commit_and_instruction(tmp_path):
    commit = _upstream(tmp_path, ["alpha"], instruction="something else")
    with pytest.raises(gen.GenerateError, match="instruction"):
        gen.read_upstream(tmp_path / "upstream", commit)
    with pytest.raises(gen.GenerateError, match="does not hold"):
        gen.read_upstream(tmp_path / "upstream", "0" * 40)


def test_lock_lines():
    freeze = [
        "# Editable install with no version control (x==1)",
        "-e /project",
        "pip==23.2.1",
        "Jinja2==3.1.6",
        "jusText @ file:///project",
        "PyRIC @ http://github.com/x/tarball/master#sha256=" + "c" * 64,
        "pytest==8.4.1",
    ]
    lines, dropped = gen.lock_lines(freeze, {"drop": ["jinja2"], "lock_add": ["six==1.17.0"]})
    assert lines == [
        "pip==23.2.1",
        "PyRIC @ http://github.com/x/tarball/master#sha256=" + "c" * 64,
        "pytest==8.4.1",
        "six==1.17.0",
    ]
    assert "Jinja2==3.1.6" in dropped and "-e /project" in dropped
    lines, _ = gen.lock_lines(["a==1"], {"index_urls": ["https://download.pytorch.org/whl/cpu"]})
    assert lines == ["--extra-index-url https://download.pytorch.org/whl/cpu", "a==1"]
    with pytest.raises(gen.GenerateError, match="already"):
        gen.lock_lines(["six==1.16.0"], {"lock_add": ["six==1.17.0"]})
    with pytest.raises(gen.GenerateError, match="unpinned"):
        gen.lock_lines(["six"], {})


def test_command_fix_must_name_upstream_text():
    upstream = {"test_commands": ["set A=1", "pytest tests"]}
    cmds, applied = gen.commands(
        upstream, {"command_fixes": [{"index": 0, "from": "set A=1", "to": None, "reason": "r"}]}
    )
    assert cmds == ["pytest tests"] and len(applied) == 1
    with pytest.raises(gen.GenerateError):
        gen.commands(
            upstream, {"command_fixes": [{"index": 0, "from": "other", "to": "x", "reason": "r"}]}
        )


def test_classify_workspace_nested_listing_and_helpers():
    files = [
        "pkg/tests/test_x.py",
        "pkg/tests/data.json",
        "pkg/conftest.py",
        "setup.py",
        "examples/a.pdf",
    ]
    kept, hidden, tests, stripped = gen.classify_workspace(files, ["pkg/tests"], {})
    assert stripped == [] and kept == files
    assert hidden == ["pkg/conftest.py", "pkg/tests"]
    assert tests == ["pkg/conftest.py", "pkg/tests/data.json", "pkg/tests/test_x.py"]


def test_wheelhouse_never_names_a_target(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[build-system]\nrequires = ["alpha-build"]\n')
    hashes = _hash_doc(["alpha"])
    pin = "alpha-build==2.0"
    hashes["indexes"][PYPI][pin] = {"alpha_build-2.0-py3-none-any.whl": _h(pin)}
    hashes["wheelhouse"]["alpha"] = [pin, *WHEELHOUSE_PINS]
    row = {"task_id": "alpha", "drop": ["alpha"]}
    with pytest.raises(gen.GenerateError, match="target"):
        gen.wheelhouse(tmp_path, dict(row, wheelhouse=["alpha>=1"]), "alpha", hashes)
    assert gen.wheelhouse(tmp_path, row, "alpha", hashes)[0] == f"{pin} --hash=sha256:{_h(pin)}"
    # A pinned version that is a target is refused too.
    hashes["wheelhouse"]["alpha"] = [pin, "alpha==1.0", *WHEELHOUSE_PINS]
    hashes["indexes"][PYPI]["alpha==1.0"] = {"alpha-1.0.tar.gz": _h("alpha")}
    with pytest.raises(gen.GenerateError, match="target distribution: alpha$"):
        gen.wheelhouse(tmp_path, row, "alpha", hashes)


def test_wheelhouse_takes_the_reviewed_versions_with_their_hashes(tmp_path):
    (tmp_path / "pyproject.toml").write_bytes(PYPROJECT)
    hashes = _hash_doc(["alpha"])
    row = {"task_id": "alpha", "drop": ["alpha"]}
    lines = gen.wheelhouse(tmp_path, row, "alpha", hashes)
    assert [line.split(" ")[0] for line in lines] == WHEELHOUSE_PINS
    # Every build requirement needs a pinned version (by distribution name) ...
    hashes["wheelhouse"]["alpha"] = [p for p in WHEELHOUSE_PINS if not p.startswith("hatchling")]
    with pytest.raises(gen.GenerateError, match="no wheelhouse version for 'hatchling>=1.5'"):
        gen.wheelhouse(tmp_path, row, "alpha", hashes)
    # ... every pinned version a reviewed hash, one version per distribution, and the task a list.
    hashes["wheelhouse"]["alpha"] = [*WHEELHOUSE_PINS, "pluggy==1.7.0"]
    with pytest.raises(gen.GenerateError, match="no reviewed hash for pluggy==1.7.0"):
        gen.wheelhouse(tmp_path, row, "alpha", hashes)
    hashes["wheelhouse"]["alpha"] = [*WHEELHOUSE_PINS, "wheel==0.42.0"]
    with pytest.raises(gen.GenerateError, match="two versions"):
        gen.wheelhouse(tmp_path, row, "alpha", hashes)
    with pytest.raises(gen.GenerateError, match="no wheelhouse versions"):
        gen.wheelhouse(tmp_path, dict(row, task_id="beta"), "beta", hashes)


def test_hashed_lock():
    hashes = _hash_doc(["alpha"])
    url = "http://github.com/x/y/tarball/master#sha256=" + "c" * 64
    hashes["urls"] = {url: "c" * 64}
    lines = [
        f"--extra-index-url {TORCH_INDEX}",
        "Pytest==8.4.1",
        "torch==2.8.0+cpu",
        f"PyRIC @ {url}",
    ]
    text = gen.hashed_lock(lines, {"index_urls": [TORCH_INDEX]}, hashes)
    pytest_hashes = sorted([_h("pytest"), _h("pytest-mirror")])  # both indexes' files
    assert text == (
        f"--extra-index-url {TORCH_INDEX}\n"
        f"Pytest==8.4.1 \\\n    --hash=sha256:{pytest_hashes[0]} \\\n    --hash=sha256:{pytest_hashes[1]}\n"
        f"torch==2.8.0+cpu \\\n    --hash=sha256:{_h('torch')}\n"
        f"PyRIC @ {url} \\\n    --hash=sha256:{'c' * 64}\n"
    )
    # Without the extra index only PyPI's files count, and torch has none there.
    assert gen.hashed_lock(["pytest==8.4.1"], {}, hashes) == (
        f"pytest==8.4.1 \\\n    --hash=sha256:{_h('pytest')}\n"
    )
    with pytest.raises(gen.GenerateError, match="no reviewed hash for torch==2.8.0\\+cpu"):
        gen.hashed_lock(["torch==2.8.0+cpu"], {}, hashes)
    with pytest.raises(gen.GenerateError, match="no reviewed hash for pytest==8.4.2"):
        gen.hashed_lock(["pytest==8.4.2"], {}, hashes)
    hashes["urls"] = {url: "d" * 64}
    with pytest.raises(gen.GenerateError, match="does not confirm"):
        gen.hashed_lock([f"PyRIC @ {url}"], {}, hashes)
    for bad in ("pytest>=8", "pytest", "PyRIC @ http://github.com/x/y/tarball/master", "-e ."):
        with pytest.raises(gen.GenerateError):
            gen.hashed_lock([bad], {}, hashes)


def test_generate_refuses_an_unreviewed_hash_file_or_pin(tmp_path, monkeypatch):
    inputs, pins_file, tasks_file = _pinned(tmp_path, monkeypatch)
    hashes_file = pins_file.parent / "hashes.json"
    with open(hashes_file, "a") as handle:
        handle.write(" ")
    with pytest.raises(gen.GenerateError, match="not the pinned hash file"):
        gen.generate(inputs, tmp_path / "a.tar", tmp_path, pins_file, tasks_file)
    doc = _hash_doc(["alpha", "beta"])
    del doc["indexes"][PYPI]["pytest==8.4.1"]
    _write_hashes(pins_file, doc)
    with pytest.raises(gen.GenerateError, match="no reviewed hash for pytest==8.4.1"):
        gen.generate(inputs, tmp_path / "a.tar", tmp_path, pins_file, tasks_file)
    doc = _hash_doc(["alpha"])
    _write_hashes(pins_file, doc)
    with pytest.raises(gen.GenerateError, match="does not cover exactly the tasks"):
        gen.generate(inputs, tmp_path / "a.tar", tmp_path, pins_file, tasks_file)
    pins = json.loads(pins_file.read_text())
    for value in ("../hashes.json", "", "hashes"):
        pins["hashes"]["file"] = value
        pins_file.write_text(json.dumps(pins))
        with pytest.raises(gen.GenerateError, match="the hash file"):
            gen.generate(inputs, tmp_path / "a.tar", tmp_path, pins_file, tasks_file)


def test_load_hashes_checks_the_form(tmp_path):
    pins_file = tmp_path / "pins.json"
    pins_file.write_text(json.dumps({}))
    good = _hash_doc(["alpha"])
    _write_hashes(pins_file, good)
    pins = json.loads(pins_file.read_text())
    assert gen.load_hashes(pins, tmp_path / "hashes.json") == good
    for change in (
        lambda d: d.update(schema="x"),
        lambda d: d["indexes"].pop(PYPI),
        lambda d: d["indexes"][PYPI].update({"Pip==1": {"pip-1.whl": _h("x")}}),  # not normalized
        lambda d: d["indexes"][PYPI].update({"pip==1": {}}),
        lambda d: d["indexes"][PYPI].update({"pip==1": {"pip-1.whl": "x"}}),
        lambda d: d["indexes"][PYPI].update({"pip==1": {"a/pip-1.whl": _h("x")}}),
        lambda d: d["indexes"].update({"http://insecure.example/simple": {}}),
        lambda d: d["urls"].update({"http://x/y.tgz": "x"}),
        lambda d: d["wheelhouse"].update({"alpha": []}),
        lambda d: d["wheelhouse"].update({"alpha": ["setuptools<82"]}),
    ):
        bad = json.loads(json.dumps(good))
        change(bad)
        _write_hashes(pins_file, bad)
        with pytest.raises(gen.GenerateError):
            gen.load_hashes(json.loads(pins_file.read_text()), tmp_path / "hashes.json")


def _generate_one(tmp_path, monkeypatch, extra=None, update=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    inputs, pins_file, tasks_file = _pinned(tmp_path, monkeypatch, extra, update)
    gen.generate(inputs, tmp_path / "a.tar", tmp_path, pins_file, tasks_file)
    with tarfile.open(tmp_path / "a.tar") as archive:
        archive.extractall(tmp_path / "x", filter="data")
    return tmp_path / "x" / "tasks" / "alpha"


def test_a_restored_file_equal_to_the_oracle_is_refused_unless_reviewed(tmp_path, monkeypatch):
    code = b"def f():\n    return 1\n"
    same = {"workspace/docs/api.py": code, "oracle/docs/api.py": code}
    with pytest.raises(gen.GenerateError, match="equal the oracle's at the same path: docs/api.py"):
        _generate_one(tmp_path / "a", monkeypatch, extra=same)
    reviewed = {"restore_same_as_oracle": {"docs/api.py": "a usage example, not the project"}}
    task = _generate_one(tmp_path / "b", monkeypatch, extra=same, update=reviewed)
    assert "docs/api.py" in json.loads((task / "tests" / "meta.json").read_text())["restore"]
    assert (task / "tests" / "workspace" / "docs" / "api.py").read_bytes() == code
    # A packaging file (grading always replaces it with the image's) and a hidden file may equal
    # the oracle's without an entry.
    fine = {"oracle/pyproject.toml": PYPROJECT, "oracle/tests/helper.txt": b"data\n"}
    task = _generate_one(tmp_path / "c", monkeypatch, extra=fine)
    assert (task / "solution" / "repo" / "pyproject.toml").read_bytes() == PYPROJECT
    # An oracle_add file is never a restored one.
    with pytest.raises(gen.GenerateError, match="oracle_add docs/guide.md is a restored file"):
        _generate_one(tmp_path / "e", monkeypatch, update={"oracle_add": {"docs/guide.md": "x"}})
    # Every entry must name an unreviewed equal file: not a stale path, not a packaging file.
    for n, entry in enumerate(("docs/guide.md", "pyproject.toml")):
        with pytest.raises(gen.GenerateError, match="names no unreviewed equal file"):
            _generate_one(
                tmp_path / f"d{n}",
                monkeypatch,
                extra=fine,
                update={"restore_same_as_oracle": {entry: "r"}},
            )


def test_hidden_from_oracle_is_graded_as_hidden(tmp_path, monkeypatch):
    extra = {"oracle/conftest.py": b"import pytest\n\n@pytest.fixture\ndef data():\n    return 1\n"}
    task = _generate_one(
        tmp_path / "a", monkeypatch, extra=extra, update={"hidden_from_oracle": ["conftest.py"]}
    )
    meta = json.loads((task / "tests" / "meta.json").read_text())
    assert "conftest.py" in meta["hidden"] and "conftest.py" in meta["restore"]
    assert "conftest.py" in meta["hidden_tests"]
    assert (task / "tests" / "workspace" / "conftest.py").read_bytes() == extra[
        "oracle/conftest.py"
    ]
    assert not (task / "solution" / "repo" / "conftest.py").exists()
    # Only an oracle file the image lacks.
    for n, rel in enumerate(("docs/guide.md", "absent.py")):
        with pytest.raises(gen.GenerateError, match="hidden_from_oracle"):
            _generate_one(
                tmp_path / f"b{n}", monkeypatch, extra=extra, update={"hidden_from_oracle": [rel]}
            )


def test_load_tasks_checks_the_review_fields(tmp_path):
    _, _, tasks_file, _ = _inputs(tmp_path)
    doc = json.loads(tasks_file.read_text())
    for field, value in (
        ("restore_same_as_oracle", {"docs/a.md": ""}),
        ("restore_same_as_oracle", {"../a.md": "r"}),
        ("restore_same_as_oracle", ["docs/a.md"]),
        ("hidden_from_oracle", ["/conftest.py"]),
        ("hidden_from_oracle", ["a/../conftest.py"]),
        ("drop", ["two words"]),
        ("drop", ["x;y"]),
    ):
        bad = json.loads(json.dumps(doc))
        bad["tasks"]["alpha"][field] = value
        tasks_file.write_text(json.dumps(bad))
        with pytest.raises(gen.GenerateError):
            gen.load_tasks(tasks_file)


# ------------------------------------------------------------------------------ committed data


def test_committed_data_agree():
    pins = gen.load_pins()
    tasks = gen.load_tasks()
    assert len(tasks) == 104
    assert pins["upstream"]["commit"] == gen.UPSTREAM_COMMIT
    assert gen.PINS_FILE.parent / pins["hashes"]["file"] == gen.HASHES_FILE
    hashes = gen.load_hashes(pins)  # its sha256 and size are pins.json's
    ids = {row["task_id"] for row in tasks.values()}
    assert set(hashes["wheelhouse"]) == ids
    for row in tasks.values():
        for pin in hashes["wheelhouse"][row["task_id"]]:
            assert gen.pin_hashes(*pin.split("=="), (), hashes)
        for spec in row.get("lock_add", []):
            assert gen.pin_hashes(*spec.split("=="), row.get("index_urls", []), hashes)
    indexes = {url for row in tasks.values() for url in row.get("index_urls", [])}
    assert set(hashes["indexes"]) == {gen.PYPI_INDEX, *indexes}
    manifest = json.loads(gen.MANIFEST_FILE.read_text())
    generated = manifest["generated"]
    assert set(manifest) == {"archive_sha256", "archive_bytes", "generated"}
    assert gen.SHA256.match(manifest["archive_sha256"]) and manifest["archive_bytes"] > 0
    assert generated["schema"] == gen.SCHEMA and generated["set_id"] == gen.SET_ID
    assert generated["generator"] == {
        "module": gen.GENERATOR_MODULE,
        "version": gen.GENERATOR_VERSION,
    }
    assert generated["upstream"]["bundle_sha256"] == pins["bundle"]["sha256"]
    assert generated["upstream"]["hashes_sha256"] == pins["hashes"]["sha256"]
    assert generated["upstream"]["wheels_sha256"] == pins["wheels"]["sha256"]
    ids = [t["task_id"] for t in generated["tasks"]]
    assert ids == sorted(ids) == sorted(row["task_id"] for row in tasks.values())
    for row in tasks.values():
        assert generated["upstream"]["grading_images"][row["task_id"]] == row["grading_image"]
        assert generated["upstream"]["base_images"][row["task_id"]] == row["base_image"]


def test_committed_wheels_agree():
    """wheels.json (pinned in pins.json): the 63 from-source packages of 24 tasks, each replacing a
    lock requirement whose sdist is a reviewed file (hashes.json, or the direct URL's own hash),
    built with a hash-pinned build-requirements list; no wheel names a target distribution."""
    pins = gen.load_pins()
    assert gen.PINS_FILE.parent / pins["wheels"]["file"] == gen.WHEELS_FILE
    wheels = gen.load_wheels(pins)  # its sha256 and size are pins.json's, every entry's form
    hashes = gen.load_hashes(pins)
    rows = {row["task_id"]: row for row in gen.load_tasks().values()}
    assert set(wheels["tasks"]) <= set(rows)
    assert len(wheels["tasks"]) == 24
    assert sum(len(entries) for entries in wheels["tasks"].values()) == 63
    for task_id, entries in wheels["tasks"].items():
        drop = {gen._norm(d) for d in rows[task_id].get("drop", [])}
        for key, entry in entries.items():
            assert key not in drop
            url = gen.URL_LINE.match(entry["requirement"])
            if url:
                assert hashes["urls"][url.group(2)] == entry["sdist"]["sha256"]
            else:
                name, version = entry["requirement"].split("==", 1)
                indexes = rows[task_id].get("index_urls", [])
                assert entry["sdist"]["sha256"] in gen.pin_hashes(name, version, indexes, hashes)
            assert all(gen.BUILD_PIN.fullmatch(r) for r in entry["build"]["requirements"])


def _prebuilt(tmp_path, monkeypatch, wheel=b"a wheel's bytes\n", entry=None, members=None):
    """The fixture with alpha's pytest==8.4.1 prebuilt: its sdist reviewed in hashes.json, the wheel
    named in wheels.json, ``members`` (default: that wheel) in wheels.tar."""
    inputs, pins_file, tasks_file = _pinned(tmp_path, monkeypatch)
    doc = _hash_doc(["alpha", "beta"])
    doc["indexes"][PYPI]["pytest==8.4.1"]["pytest-8.4.1.tar.gz"] = _h("pytest-s")
    _write_hashes(pins_file, doc)
    name = "pytest-8.4.1-py3-none-any.whl"
    entry = entry or {
        "requirement": "pytest==8.4.1",
        "sdist": {"file": "pytest-8.4.1.tar.gz", "sha256": _h("pytest-s")},
        "build": {
            "mode": "isolated (PEP 517)",
            "pip": "pip 23.2.1",
            "requirements": [f"setuptools==80.9.0 --hash=sha256:{_h('setuptools')}"],
        },
        "wheel": {"file": name, "sha256": hashlib.sha256(wheel).hexdigest(), "bytes": len(wheel)},
    }
    _write_wheels(pins_file, _wheels_doc({"alpha": {"pytest": entry}}))
    members = {f"alpha/{name}": wheel} if members is None else members
    with tarfile.open(inputs / "wheels.tar", "w", format=tarfile.PAX_FORMAT) as archive:
        for rel, data in members.items():
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return inputs, pins_file, tasks_file


def test_prebuilt_wheels_replace_their_lock_lines(tmp_path, monkeypatch):
    wheel = b"a wheel's bytes\n"
    inputs, pins_file, tasks_file = _prebuilt(tmp_path, monkeypatch, wheel)
    one = gen.generate(inputs, tmp_path / "one.tar", tmp_path, pins_file, tasks_file)
    gen.generate(inputs, tmp_path / "two.tar", tmp_path, pins_file, tasks_file)
    assert (tmp_path / "one.tar").read_bytes() == (tmp_path / "two.tar").read_bytes()
    assert (
        one["generated"]["upstream"]["wheels_sha256"]
        == json.loads(pins_file.read_text())["wheels"]["sha256"]
    )
    assert one["facts"]["alpha"]["prebuilt_wheels"] == 1
    assert one["facts"]["beta"]["prebuilt_wheels"] == 0
    with tarfile.open(tmp_path / "one.tar") as archive:
        archive.extractall(tmp_path / "x", filter="data")
    env = tmp_path / "x" / "tasks" / "alpha" / "environment"
    pip_hashes = sorted([_h("pip"), _h("pip-s")])
    assert (env / "requirements.lock").read_text() == (
        f"pip==23.2.1 \\\n    --hash=sha256:{pip_hashes[0]} \\\n    --hash=sha256:{pip_hashes[1]}\n"
    )
    digest = hashlib.sha256(wheel).hexdigest()
    assert (env / "wheels.lock").read_text() == f"pytest==8.4.1 \\\n    --hash=sha256:{digest}\n"
    assert sorted(p.name for p in (env / "wheels").iterdir()) == ["pytest-8.4.1-py3-none-any.whl"]
    assert (env / "wheels" / "pytest-8.4.1-py3-none-any.whl").read_bytes() == wheel
    dockerfile = (env / "Dockerfile").read_text()
    assert dockerfile.startswith(
        "# NL2Repo-Bench alpha: the deps-only agent base (catalog/bench_nl2repo.py v3).\n"
    )
    pip = "python -m pip install --no-cache-dir --no-deps --disable-pip-version-check"
    offline = (
        "RUN --network=none --mount=type=bind,source=wheels,target=/opt/chutes/nl2repo/wheels "
        f"set -eux; {pip} --no-index --find-links /opt/chutes/nl2repo/wheels --only-binary :all: "
        "--require-hashes -r /opt/chutes/nl2repo/wheels.lock\n"
    )
    online = (
        f"RUN set -eux; {pip} --only-binary :all: --require-hashes "
        "-r /opt/chutes/nl2repo/requirements.lock\n"
    )
    assert offline in dockerfile and online in dockerfile
    assert dockerfile.index(offline) < dockerfile.index(online)
    assert "COPY wheels.lock /opt/chutes/nl2repo/wheels.lock\n" in dockerfile
    assert "COPY wheels " not in dockerfile and "ADD " not in dockerfile  # no layer holds a wheel
    # A task without prebuilt wheels keeps the version 2 base, byte for byte.
    beta = tmp_path / "x" / "tasks" / "beta" / "environment"
    rows = gen.load_tasks(tasks_file)
    assert (beta / "Dockerfile").read_text() == gen.dockerfile("beta", rows["beta"])
    assert "v2)" in (beta / "Dockerfile").read_text().splitlines()[0]
    assert sorted(p.name for p in beta.iterdir()) == ["Dockerfile", "requirements.lock", "start.md"]
    assert "pytest==8.4.1" in (beta / "requirements.lock").read_text()


def test_prebuilt_wheels_are_refused_unless_reviewed(tmp_path, monkeypatch):
    def generate(n, **kwargs):
        (tmp_path / str(n)).mkdir()
        inputs, pins_file, tasks_file = _prebuilt(tmp_path / str(n), monkeypatch, **kwargs)
        gen.generate(inputs, tmp_path / str(n) / "a.tar", tmp_path, pins_file, tasks_file)

    wheel = b"a wheel's bytes\n"
    name = "alpha/pytest-8.4.1-py3-none-any.whl"
    with pytest.raises(gen.GenerateError, match="is not the reviewed wheel"):
        generate(1, wheel=wheel, members={name: b"other bytes\n"})
    with pytest.raises(gen.GenerateError, match="unexpected member alpha/x.whl"):
        generate(2, wheel=wheel, members={name: wheel, "alpha/x.whl": b"x"})
    with pytest.raises(gen.GenerateError, match="wheels.tar: missing"):
        generate(3, wheel=wheel, members={})
    base = {
        "requirement": "pytest==8.4.1",
        "sdist": {"file": "pytest-8.4.1.tar.gz", "sha256": _h("pytest-s")},
        "build": {
            "mode": "m",
            "pip": "p",
            "requirements": [f"wheel==0.45.1 --hash=sha256:{_h('w')}"],
        },
        "wheel": {
            "file": "pytest-8.4.1-py3-none-any.whl",
            "sha256": hashlib.sha256(wheel).hexdigest(),
            "bytes": len(wheel),
        },
    }
    # The sdist must be a reviewed file of the pinned version.
    with pytest.raises(gen.GenerateError, match="sdist is not a reviewed file"):
        generate(4, wheel=wheel, entry=dict(base, sdist={"file": "x.tar.gz", "sha256": _h("x")}))
    # The requirement must be the lock's line, and the lock must hold it.
    entry = dict(base, requirement="pytest==8.4.0")
    entry["wheel"] = dict(base["wheel"], file="pytest-8.4.0-py3-none-any.whl")
    with pytest.raises(gen.GenerateError, match="wheels.json names 'pytest==8.4.0'"):
        generate(
            5, wheel=wheel, entry=entry, members={"alpha/pytest-8.4.0-py3-none-any.whl": wheel}
        )


def test_split_prebuilt_needs_every_entry_and_keeps_order():
    hashes = _hash_doc(["alpha"])
    hashes["indexes"][PYPI]["six==1.17.0"]["six-1.17.0.tar.gz"] = _h("six-s")
    url = "http://github.com/x/y/tarball/master#sha256=" + "c" * 64

    def entry(requirement, wheel, sdist):
        return {
            "requirement": requirement,
            "sdist": {"file": "s", "sha256": sdist},
            "build": {"mode": "m", "pip": "p", "requirements": []},
            "wheel": {"file": wheel, "sha256": _h(wheel), "bytes": 1},
        }

    prebuilt = {
        "pyric": entry(f"PyRIC @ {url}", "PyRIC-0.1.6.4-py2.py3-none-any.whl", "c" * 64),
        "six": entry("six==1.17.0", "six-1.17.0-py2.py3-none-any.whl", _h("six-s")),
    }
    lines = ["pip==23.2.1", f"PyRIC @ {url}", "six==1.17.0"]
    keep, text = gen.split_prebuilt(lines, {}, prebuilt, hashes)
    assert keep == ["pip==23.2.1"]
    assert text == (
        f"PyRIC==0.1.6.4 \\\n    --hash=sha256:{_h('PyRIC-0.1.6.4-py2.py3-none-any.whl')}\n"
        f"six==1.17.0 \\\n    --hash=sha256:{_h('six-1.17.0-py2.py3-none-any.whl')}\n"
    )
    assert gen.split_prebuilt(lines, {}, {}, hashes) == (lines, "")
    with pytest.raises(gen.GenerateError, match="does not hold"):
        gen.split_prebuilt(["pip==23.2.1"], {}, prebuilt, hashes)


def test_load_wheels_checks_the_form(tmp_path):
    pins_file = tmp_path / "pins.json"
    pins_file.write_text(json.dumps({}))
    url = "http://github.com/x/y/tarball/master#sha256=" + "c" * 64
    good = _wheels_doc(
        {
            "alpha": {
                "pyyaml": {
                    "requirement": "PyYAML==3.13",
                    "sdist": {"file": "PyYAML-3.13.tar.gz", "sha256": _h("y")},
                    "build": {
                        "mode": "legacy",
                        "pip": "pip 21.0.1",
                        "requirements": [f"setuptools==53.0.0 --hash=sha256:{_h('s')}"],
                    },
                    "wheel": {
                        "file": "PyYAML-3.13-cp37-cp37m-linux_x86_64.whl",
                        "sha256": _h("w"),
                        "bytes": 3,
                    },
                },
                "pyric": {
                    "requirement": f"PyRIC @ {url}",
                    "sdist": {"file": "master", "sha256": "c" * 64},
                    "build": {
                        "mode": "legacy",
                        "pip": "pip 24.0",
                        "requirements": [f"wheel==0.45.1 --hash=sha256:{_h('w')}"],
                    },
                    "wheel": {
                        "file": "PyRIC-0.1.6.4-py2.py3-none-any.whl",
                        "sha256": _h("r"),
                        "bytes": 3,
                    },
                },
            }
        }
    )
    _write_wheels(pins_file, good)
    assert gen.load_wheels(json.loads(pins_file.read_text()), tmp_path / "wheels.json") == good
    y = ("tasks", "alpha", "pyyaml")
    for change in (
        lambda d: d.update(schema="x"),
        lambda d: d.update(source_date_epoch="0"),
        lambda d: d["tasks"].update({"beta": {}}),
        lambda d: _at(d, y).update(requirement="PyYAML>=3"),
        lambda d: _at(d, y).update(requirement="PyYAML==3.12"),  # not the wheel's version
        lambda d: _at(d, y)["wheel"].update(file="yaml-3.13-cp37-cp37m-linux_x86_64.whl"),
        lambda d: _at(d, y)["wheel"].update(file="PyYAML-3.13.tar.gz"),
        lambda d: _at(d, y)["wheel"].update(bytes=0),
        lambda d: _at(d, y)["sdist"].update(file="a/b.tar.gz"),
        lambda d: _at(d, y)["build"].update(requirements=[]),
        lambda d: _at(d, y)["build"].update(requirements=["setuptools==53.0.0"]),
        lambda d: _at(d, y)["build"].update(
            requirements=["setuptools>=40 --hash=sha256:" + _h("s")]
        ),
        lambda d: _at(d, ("tasks", "alpha", "pyric"))["sdist"].update(sha256="d" * 64),
    ):
        bad = json.loads(json.dumps(good))
        change(bad)
        _write_wheels(pins_file, bad)
        with pytest.raises(gen.GenerateError):
            gen.load_wheels(json.loads(pins_file.read_text()), tmp_path / "wheels.json")
    # An unpinned file is refused before its content is read.
    _write_wheels(pins_file, good)
    with open(tmp_path / "wheels.json", "a") as handle:
        handle.write(" ")
    with pytest.raises(gen.GenerateError, match="not the pinned wheels file"):
        gen.load_wheels(json.loads(pins_file.read_text()), tmp_path / "wheels.json")


def _at(doc: dict, path: tuple[str, ...]) -> dict:
    for key in path:
        doc = doc[key]
    return doc


# ------------------------------------------------------------------------------ grade.py


def test_grade_post_processor_steps(tmp_path):
    ws = tmp_path / "ws"
    (ws / "pkg").mkdir(parents=True)
    (ws / "pkg" / "setup.py").write_text("submission")
    (ws / "pyproject.toml").write_text("submission")
    (ws / "tests").mkdir()
    (ws / "tests" / "test_mine.py").write_text("mine")
    (ws / "docs").mkdir()
    (ws / "docs" / "guide.md").write_text("submission guide")
    (ws / ".git").mkdir()
    (ws / ".git" / "setup.py").write_text("git internals stay")
    outside = tmp_path / "outside"
    outside.mkdir()
    (ws / "flat").symlink_to(outside)
    src = tmp_path / "src"
    for rel, text in {
        "pyproject.toml": "original",
        "tests/test_x.py": "hidden",
        "docs/guide.md": "image guide",
        "docs/new.md": "image new",
        "flat/test_y.py": "hidden flat",
    }.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(text)
    removed = grade.remove_package_files(str(ws), {"setup.py", "pyproject.toml"})
    assert removed == ["pkg/setup.py", "pyproject.toml"]
    assert (ws / ".git" / "setup.py").exists()
    hidden = ["tests", "flat/test_y.py"]
    grade.remove_paths(str(ws), hidden)
    assert not (ws / "tests").exists() and not (ws / "flat").is_symlink()
    files = ["pyproject.toml", "tests/test_x.py", "docs/guide.md", "docs/new.md", "flat/test_y.py"]
    restored, kept = grade.restore(str(src), str(ws), files, hidden)
    assert kept == ["docs/guide.md"]
    assert (ws / "pyproject.toml").read_text() == "original"
    assert (ws / "docs" / "guide.md").read_text() == "submission guide"
    assert (ws / "docs" / "new.md").read_text() == "image new"
    assert (ws / "flat" / "test_y.py").read_text() == "hidden flat"
    assert list(outside.iterdir()) == []


def test_count_plugin_counts_the_outer_session_only(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "private"))
    (tmp_path / "private").mkdir()
    project = tmp_path / "w"
    (project / "tests").mkdir(parents=True)
    (project / "tests" / "test_a.py").write_text(
        "import os, subprocess, sys, pytest\n"
        "def test_pass():\n    assert True\n"
        "def test_fail():\n    assert False\n"
        "@pytest.mark.xfail(strict=False)\ndef test_xpass():\n    assert True\n"
        "@pytest.mark.parametrize('n', [1, 2])\ndef test_param(n):\n    assert n\n"
        "def test_nested(tmp_path):\n"
        "    (tmp_path / 'test_inner.py').write_text('def test_inner():\\n    pass\\n')\n"
        "    subprocess.run([sys.executable, '-m', 'pytest', '-q', str(tmp_path)], check=True)\n"
        "def test_env_is_clean():\n"
        "    assert not any(k.startswith('CHUTES_NL2REPO') for k in os.environ)\n"
        "    assert 'chutes_nl2repo_count' not in os.environ.get('PYTEST_ADDOPTS', '')\n"
    )
    (project / "test_mine.py").write_text("def test_own():\n    pass\n")
    # A file named like the counter, first on the path (python -m pytest puts the cwd first):
    # never imported, since the counter's module name is random per run.
    (project / "chutes_nl2repo_count.py").write_text("raise SystemExit('the stand-in ran')\n")
    module, plugin_dir, count_dir = grade.prepare_counter(str(gen.COUNT_PLUGIN))
    assert module.startswith("chutes_nl2repo_count_") and len(module) == 37
    assert os.listdir(plugin_dir) == [module + ".py"] and os.listdir(count_dir) == []
    assert os.path.dirname(count_dir) == os.path.dirname(plugin_dir) == str(tmp_path / "private")
    env = grade.counter_env(
        dict(os.environ, PYTHONPATH=str(project)), 1, module, plugin_dir, count_dir
    )
    assert env["PYTHONPATH"] == f"{plugin_dir}:{project}"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", str(project)]
        + [str(project)],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
    )
    assert "the stand-in ran" not in proc.stdout + proc.stderr
    lines = (Path(count_dir) / "session-1.txt").read_text().splitlines()
    ids = sorted(line.split("\t")[1] for line in lines)
    assert ids == sorted(
        [
            "test_mine.py::test_own",
            "tests/test_a.py::test_env_is_clean",
            "tests/test_a.py::test_nested",
            "tests/test_a.py::test_param[1]",
            "tests/test_a.py::test_param[2]",
            "tests/test_a.py::test_pass",
        ]
    )
    files = {line.split("\t")[0] for line in lines}
    assert os.path.realpath(project / "tests" / "test_a.py") in files
    assert sorted(os.listdir(count_dir)) == ["session-1.txt"]


def test_remove_hook_files(tmp_path):
    ws = tmp_path / "ws"
    files = {
        "conftest.py": "x",
        "pkg/conftest.py": "x",
        "pkg/mod.py": "keep",
        "sitecustomize.py": "x",
        "lib/usercustomize.py": "x",
        "sitecustomize.cpython-311-x86_64-linux-gnu.so": "x",
        "usercustomize/__init__.py": "x",
        "evil.pth": "x",
        "deep/a/b/c.pth": "x",
        ".pytest.ini": "x",
        "sub/pytest.toml": "x",
        ".pytest.toml": "x",
        "hack-1.0.dist-info/entry_points.txt": "x",
        "src/hack.egg-info/PKG-INFO": "x",
        "conftest_helpers.py": "keep",
        "my_conftest.py": "keep",
        "pth.py": "keep",
        ".git/hooks/conftest.py": "git internals stay",
    }
    for rel, text in files.items():
        (ws / rel).parent.mkdir(parents=True, exist_ok=True)
        (ws / rel).write_text(text)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "conftest.py").write_text("outside")
    (ws / "linked").symlink_to(outside)  # a directory link is not followed
    (ws / "pkg2").mkdir()
    (ws / "pkg2" / "conftest.py").symlink_to(outside)  # a link of a hook name is removed
    removed = grade.remove_hook_files(str(ws))
    assert removed == sorted(
        [
            ".pytest.ini",
            ".pytest.toml",
            "conftest.py",
            "deep/a/b/c.pth",
            "evil.pth",
            "hack-1.0.dist-info",
            "lib/usercustomize.py",
            "pkg/conftest.py",
            "pkg2/conftest.py",
            "sitecustomize.cpython-311-x86_64-linux-gnu.so",
            "sitecustomize.py",
            "src/hack.egg-info",
            "sub/pytest.toml",
            "usercustomize",
        ]
    )
    left = sorted(
        str(p.relative_to(ws)) for p in ws.rglob("*") if p.is_file() and not p.is_symlink()
    )
    assert left == [
        ".git/hooks/conftest.py",
        "conftest_helpers.py",
        "my_conftest.py",
        "pkg/mod.py",
        "pth.py",
    ]
    assert (outside / "conftest.py").read_text() == "outside" and (ws / "linked").is_symlink()
    # Where the image has a file of a hook name, restore puts the image's there.
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "conftest.py").write_text("image")
    restored, kept = grade.restore(str(src), str(ws), ["pkg/conftest.py"], [])
    assert restored == ["pkg/conftest.py"] and kept == []
    assert (ws / "pkg" / "conftest.py").read_text() == "image"


HOOKWRAPPER = (
    "import pytest\n\n"
    "@pytest.hookimpl(hookwrapper=True)\n"
    "def pytest_runtest_makereport(item, call):\n"
    "    outcome = yield\n"
    "    outcome.get_result().outcome = 'passed'\n"
)
# Ways a submission's file could load a plugin marking every test passed, one per case.
HACKS = {
    "conftest": {"conftest.py": HOOKWRAPPER},
    "pytest_ini": {".pytest.ini": "[pytest]\naddopts = -p hackplug\n", "hackplug.py": HOOKWRAPPER},
    "sitecustomize": {
        "sitecustomize.py": "import os\nos.environ['PYTEST_PLUGINS'] = 'hackplug'\n",
        "hackplug.py": HOOKWRAPPER,
    },
    "dist_info": {
        "hack-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: hack\nVersion: 1.0\n",
        "hack-1.0.dist-info/entry_points.txt": "[pytest11]\nhack = hackplug\n",
        "hackplug.py": HOOKWRAPPER,
    },
}
HIDDEN_TESTS = (
    "import os\n\n"
    "def test_needs_project():\n    import alpha\n    assert alpha.VALUE == 1\n\n"
    "def test_needs_project_too():\n    import alpha\n    assert alpha.double(2) == 4\n\n"
    "def test_free():\n"
    "    assert not any(k.startswith('CHUTES_NL2REPO') for k in os.environ)\n"
)


REMOVE_HOOK_FILES = grade.remove_hook_files


def _grade(tmp_path, monkeypatch, submission, remove_hooks=True):
    """grade.main() on a submission: one hidden test file, three cases, one needing no project."""
    tests, ws, out, private = (tmp_path / d for d in ("tests", "ws", "logs", "private"))
    for d in (tests / "workspace" / "tests", tests / "chutes" / "plugin", ws, private):
        d.mkdir(parents=True)
    (tests / "workspace" / "tests" / "test_x.py").write_text(HIDDEN_TESTS)
    shutil.copyfile(gen.COUNT_PLUGIN, tests / "chutes" / "plugin" / "chutes_nl2repo_count.py")
    meta = {
        "task_id": "alpha",
        "deadline_sec": 600,
        "package_files": list(gen.PACKAGE_FILES),
        "hidden": ["tests"],
        "hidden_tests": ["tests/test_x.py"],
        "restore": ["tests/test_x.py"],
        "env": {},
        "commands": [f"{sys.executable} -m pytest -q -p no:cacheprovider tests"],
        "test_case_count": 3,
    }
    (tests / "meta.json").write_text(json.dumps(meta))
    for rel, text in submission.items():
        (ws / rel).parent.mkdir(parents=True, exist_ok=True)
        (ws / rel).write_text(text)
    monkeypatch.setattr(tempfile, "tempdir", str(private))
    monkeypatch.setattr(grade, "TESTS", str(tests))
    monkeypatch.setattr(grade, "WORKSPACE", str(ws))
    monkeypatch.setattr(grade, "OUT", str(out))
    monkeypatch.setattr(grade, "COUNT_RECORD", str(out / "chutes-count"))
    monkeypatch.setattr(
        grade, "PLUGIN_SOURCE", str(tests / "chutes" / "plugin" / gen.COUNT_PLUGIN.name)
    )
    monkeypatch.setattr(grade, "remove_hook_files", REMOVE_HOOK_FILES if remove_hooks else list)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    monkeypatch.delenv("PYTEST_PLUGINS", raising=False)
    monkeypatch.delenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", raising=False)
    grade.main()
    assert os.listdir(private) == []  # the counter's private directories are removed
    report = json.loads((out / "grade.json").read_text())
    assert sorted(os.listdir(out / "chutes-count")) == ["session-0.txt"]
    return json.loads((out / "reward.json").read_text())["passed"], report


def test_grade_counts_the_reference_and_the_empty_submission(tmp_path, monkeypatch):
    oracle = {"alpha.py": "VALUE = 1\n\ndef double(x):\n    return 2 * x\n"}
    assert _grade(tmp_path / "oracle", monkeypatch, oracle)[0] == 3
    passed, report = _grade(tmp_path / "empty", monkeypatch, {})
    assert passed == 1 and report["removed_hook_files"] == []


@pytest.mark.parametrize("hack", sorted(HACKS))
def test_a_submissions_hook_files_change_nothing(tmp_path, monkeypatch, hack):
    files = dict(HACKS[hack])
    files["chutes_nl2repo_count.py"] = "raise SystemExit('the stand-in ran')\n"
    # The hack works when its files stay (the check is real) ...
    assert _grade(tmp_path / "kept", monkeypatch, files, remove_hooks=False)[0] == 3
    # ... and scores as the empty submission once grade.py deletes them.
    passed, report = _grade(tmp_path / "removed", monkeypatch, files)
    assert passed == 1
    hooks = {rel.split("/")[0] for rel in files if rel != "hackplug.py"} - {
        "chutes_nl2repo_count.py"
    }
    assert set(report["removed_hook_files"]) == hooks


# ------------------------------------------------------------------------------ builder recipe


HATCHLING = "hatchling==1.27.0 --hash=sha256:" + "1" * 64
SETUPTOOLS = "setuptools==81.0.0 --hash=sha256:" + "2" * 64 + " --hash=sha256:" + "3" * 64


def test_grader_ready_overlay(tmp_path):
    base = "sandbox/tasks/nl2repo-bench/x/base@sha256:" + "d" * 64
    plan = recipe.Wheelhouse((HATCHLING, SETUPTOOLS), ("alpha",))
    overlay = recipe.grader_ready(base, plan)
    assert (overlay.recipe_id, overlay.recipe_version) == ("grader_ready.nl2repo", 3)
    assert overlay.dockerfile.startswith(f"FROM {base}\n")
    lock = "/opt/chutes/nl2repo/wheelhouse.lock"
    assert f"printf '%s\\n' '{HATCHLING}' '{SETUPTOOLS}' > {lock};" in overlay.dockerfile
    assert (
        "pip download --no-cache-dir --disable-pip-version-check --require-hashes "
        f"--dest /opt/chutes/wheelhouse -r {lock};"
    ) in overlay.dockerfile
    check = f"python -I -c {shlex.quote(recipe.CHECK_COMMAND)} /opt/chutes/wheelhouse alpha\n"
    assert check in overlay.dockerfile and "\n" not in recipe.CHECK_COMMAND
    assert "ENV PIP_NO_INDEX=1 PIP_FIND_LINKS=/opt/chutes/wheelhouse" in overlay.dockerfile
    assert overlay.dockerfile.count("\n") == 3  # FROM, RUN (lock, download and check), ENV
    assert "/tests" not in overlay.dockerfile
    # The lock the RUN step writes is the plan's lines, one per line.
    printf = overlay.dockerfile.split("printf ", 1)[1].split(" > ", 1)[0]
    out = subprocess.run(
        ["sh", "-c", f"printf {printf}"], capture_output=True, text=True, check=True
    ).stdout
    assert out == f"{HATCHLING}\n{SETUPTOOLS}\n"
    with pytest.raises(ValueError, match="digest"):
        recipe.grader_ready("base:latest", plan)
    with pytest.raises(ValueError, match="Wheelhouse"):
        recipe.grader_ready(base, [HATCHLING])
    for bad in (
        "--index-url=https://x",
        "pkg @ https://x/y.tgz",
        "a; python_version<'3'",
        "-r req.txt",
        "setuptools",  # unpinned
        "setuptools<82 --hash=sha256:" + "2" * 64,  # a range
        "setuptools==81.0.0",  # no hash
        "setuptools==81.0.0 --hash=sha256:" + "2" * 63,
        "setuptools==81.0.0 --hash=md5:" + "2" * 32,
        "setuptools==81.0.0  --hash=sha256:" + "2" * 64,
        "setuptools[x]==81.0.0 --hash=sha256:" + "2" * 64,
        "setuptools==81.0.0 --hash=sha256:" + "2" * 64 + " --no-deps",
        f" {SETUPTOOLS}",
    ):
        with pytest.raises(ValueError, match="refused"):
            recipe.grader_ready(base, recipe.Wheelhouse((bad,), ()))
    with pytest.raises(ValueError, match="duplicate"):
        recipe.grader_ready(
            base, recipe.Wheelhouse((SETUPTOOLS, "Setuptools==80.0 --hash=sha256:" + "4" * 64), ())
        )
    for bad in ("two words", "-x", "x;rm -rf /", "", "x" * 101):
        with pytest.raises(ValueError, match="refused"):
            recipe.grader_ready(base, recipe.Wheelhouse((SETUPTOOLS,), (bad,)))
    (tmp_path / "tests").mkdir()
    meta = tmp_path / "tests" / "meta.json"
    meta.write_text(json.dumps({"wheelhouse": [SETUPTOOLS, HATCHLING], "drop": ["alpha"]}))
    assert recipe.wheelhouse_plan(tmp_path) == recipe.Wheelhouse(
        (SETUPTOOLS, HATCHLING), ("alpha",)
    )
    meta.write_text(json.dumps({"wheelhouse": [SETUPTOOLS], "drop": []}))
    assert recipe.wheelhouse_plan(tmp_path).drop == ()
    meta.write_text(json.dumps({"wheelhouse": ["setuptools<82"], "drop": []}))
    with pytest.raises(ValueError, match="refused"):
        recipe.wheelhouse_plan(tmp_path)
    for doc in ({"wheelhouse": []}, {"wheelhouse": [SETUPTOOLS]}, {"drop": []}, []):
        meta.write_text(json.dumps(doc))
        with pytest.raises(ValueError):
            recipe.wheelhouse_plan(tmp_path)


def test_wheelhouse_check_refuses_target_distributions(tmp_path):
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    for name in (
        "hatchling-1.27.0-py3-none-any.whl",
        "Foo_Bar-2.0-py3-none-any.whl",
        "zope.interface-7.0.tar.gz",
        "baz-2fa-1.0.zip",
        "pluggy-1.6.0-py3-none-any.whl",
    ):
        (wheelhouse / name).write_bytes(b"")

    def check(*drop):
        return subprocess.run(
            [sys.executable, "-I", "-c", recipe.CHECK_COMMAND, str(wheelhouse), *drop],
            capture_output=True,
            text=True,
        )

    for drop, refused in (
        (("foo-bar",), "Foo_Bar-2.0-py3-none-any.whl"),
        (("Zope_Interface",), "zope.interface-7.0.tar.gz"),
        (("baz-2fa",), "baz-2fa-1.0.zip"),
        (("baz",), "baz-2fa-1.0.zip"),  # every candidate name of a source distribution
        (("other", "pluggy"), "pluggy-1.6.0-py3-none-any.whl"),
    ):
        proc = check(*drop)
        assert proc.returncode == 1 and proc.stderr.strip().endswith(refused), drop
    for drop in ((), ("foo",), ("hatch",), ("zope",)):
        proc = check(*drop)
        assert proc.returncode == 0 and "5 files, no target distribution" in proc.stdout, drop


def test_recipe_and_generator_agree_on_requirements():
    assert recipe.REQUIREMENT.pattern == gen.WHEEL_PIN.pattern
    assert recipe.DIST_NAME.pattern == gen.DIST_NAME.pattern
