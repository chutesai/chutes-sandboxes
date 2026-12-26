"""The runner images' environments carry the runner TD's in-TD verifiers.

A Chutes TEE run needs, in the TD, chutes-attest and dcap-qvl (I3), PyJWT with the pinned nv-attest
policy (I7) and pqcrypto (the envelope): the ``e2ee`` extra. ``envs/harbor`` and the QA runner
image's ``envs/qa`` (the runner images' ``uv sync --frozen --no-dev``) depend on
``chutes-sandboxes[e2ee]``, so the extra is the one pin; chutes-attest, which no index serves, comes
from the reviewed wheel in ``wheels/`` by the sha256 the locks record. These tests read the
manifests, the locks and the wheel; ``scripts/check.sh`` installs each env as the Containerfile does
and runs ``tools/check_runner_verifiers.py`` with it, and the runner recipe runs that check in the
stage image (``tests/unit/test_runner_record.py``). Function-based tests.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path
from typing import Any

import pytest
from chutes_sandboxes_builder.recipes import runner as recipe

from chutes_sandboxes.e2ee import nras
from tests.conftest import REPO_ROOT

RUNNER_ENVS = ("harbor", "qa")
# Agent harness distributions the QA image never installs: a QA run grades in process.
HARNESS_PACKAGES = ("harbor", "verifiers", "litellm", "swesmith", "swebench", "datasets")
# The verifiers the e2ee extra pins, by distribution, and the import names the runner reads.
VERIFIERS = ("chutes-attest", "dcap-qvl", "pqcrypto", "pyjwt")
# The reviewed chutes-attest wheel (0.8.5, built from the public github.com/chutesai/chutes-attest
# at tag v0.8.5, 68b8c859, twice byte-equal; the bytes the vms client pins; one wheel for
# the vms site and the sandbox client, the one the site serves beside client 0.7.2): changing it
# is a reviewed change of this line, the extras' pin, the source and the locks together.
REVIEWED_WHEEL_SHA256 = "7c235fec4a619afd3641829a7a1132a647f8d16021180c752c1cd04db0925434"
TOOL = REPO_ROOT / "tools/check_runner_verifiers.py"


def _toml(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text())


def _name(requirement: str) -> str:
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
    assert match is not None, requirement
    return re.sub(r"[-_.]+", "-", match.group(1)).lower()


def _extra_pin(extra: str, name: str) -> str:
    project = _toml(REPO_ROOT / "pyproject.toml")["project"]
    (pin,) = [r for r in project["optional-dependencies"][extra] if _name(r) == name]
    version = pin.split("==", 1)[1]
    assert pin == f"{name}=={version}", pin
    return version


def _wheel() -> Path:
    source = _toml(REPO_ROOT / "pyproject.toml")["tool"]["uv"]["sources"]["chutes-attest"]
    assert set(source) == {"path"}
    return REPO_ROOT / source["path"]


def _closure(lock: dict[str, Any], root: str) -> dict[str, dict[str, Any]]:
    """The packages a ``--no-dev`` install of ``root`` takes from ``lock``: its dependencies and
    each one's, with the optional dependencies of every extra asked for (markers ignored)."""
    packages = {p["name"]: p for p in lock["package"]}
    found: dict[str, dict[str, Any]] = {}
    seen: set[tuple[str, str | None]] = set()
    todo: list[tuple[str, str | None]] = [(root, None)]
    while todo:
        name, extra = todo.pop()
        if (name, extra) in seen:
            continue
        seen.add((name, extra))
        package = packages[name]
        found[name] = package
        deps = (
            package.get("dependencies") or []
            if extra is None
            else (package.get("optional-dependencies") or {}).get(extra, [])
        )
        for dep in deps:
            todo.append((dep["name"], None))
            todo.extend((dep["name"], e) for e in dep.get("extra") or [])
    return found


@pytest.mark.parametrize("harness", RUNNER_ENVS)
def test_each_runner_env_installs_the_e2ee_extra_as_the_one_pin(harness: str) -> None:
    """The env depends on ``chutes-sandboxes[e2ee]``; no dependency or dependency group of it
    names a verifier again (pqcrypto was a dev dependency, which ``--no-dev`` leaves out)."""
    env = _toml(REPO_ROOT / f"envs/{harness}/pyproject.toml")
    deps = env["project"]["dependencies"]
    assert [d for d in deps if _name(d) == "chutes-sandboxes"] == ["chutes-sandboxes[e2ee]"]
    named = [_name(d) for d in deps] + [
        _name(d) for group in (env.get("dependency-groups") or {}).values() for d in group
    ]
    assert not set(named) & set(VERIFIERS)
    extra = _toml(REPO_ROOT / "pyproject.toml")["project"]["optional-dependencies"]["e2ee"]
    assert {_name(r) for r in extra} >= set(VERIFIERS)


@pytest.mark.parametrize("harness", RUNNER_ENVS)
def test_the_lock_installs_the_verifiers_without_the_dev_group(harness: str) -> None:
    lock = _toml(REPO_ROOT / f"envs/{harness}/uv.lock")
    packages = {p["name"]: p for p in lock["package"]}
    root = packages[f"chutes-sandboxes-env-{harness}"]
    (own,) = [d for d in root["dependencies"] if d["name"] == "chutes-sandboxes"]
    assert own == {"name": "chutes-sandboxes", "extra": ["e2ee"]}  # no marker
    e2ee = packages["chutes-sandboxes"]["optional-dependencies"]["e2ee"]
    assert {d["name"] for d in e2ee} >= set(VERIFIERS)
    assert all(set(d) == {"name"} for d in e2ee if d["name"] in VERIFIERS)  # no marker
    closure = _closure(lock, root["name"])
    assert set(VERIFIERS) <= set(closure)
    assert closure["dcap-qvl"]["version"] == _extra_pin("e2ee", "dcap-qvl")
    assert closure["pqcrypto"]["version"] == _extra_pin("e2ee", "pqcrypto")
    assert closure["chutes-attest"]["version"] == _extra_pin("e2ee", "chutes-attest")
    dev = {d["name"] for g in (root.get("dev-dependencies") or {}).values() for d in g}
    assert not dev & set(VERIFIERS)


def test_chutes_attest_is_the_reviewed_wheel_the_extras_pin_names() -> None:
    """uv does not check an extra's ``==`` pin against a path source, so this test does: the
    source names a wheel of the tree whose version is both extras' pin, whose sha256 is the
    reviewed one and the one each env's lock records for that path."""
    wheel = _wheel()
    assert wheel.is_file() and wheel.parent == REPO_ROOT / "wheels"
    data = wheel.read_bytes()
    assert hashlib.sha256(data).hexdigest() == REVIEWED_WHEEL_SHA256
    pin = _extra_pin("e2ee", "chutes-attest")
    assert _extra_pin("verify", "chutes-attest") == pin
    assert wheel.name == f"chutes_attest-{pin}-py3-none-any.whl"
    with zipfile.ZipFile(wheel) as archive:
        meta = archive.read(f"chutes_attest-{pin}.dist-info/METADATA").decode()
    assert "\nName: chutes-attest\n" in meta and f"\nVersion: {pin}\n" in meta
    for harness in (*RUNNER_ENVS, "verifiers"):
        lock = _toml(REPO_ROOT / f"envs/{harness}/uv.lock")
        found = [p for p in lock["package"] if p["name"] == "chutes-attest"]
        if harness == "verifiers":  # it installs no extra
            assert found == []
            continue
        (package,) = found
        assert package["version"] == pin
        env = REPO_ROOT / "envs" / harness
        assert (env / package["source"]["path"]).resolve() == wheel.resolve()
        assert package["wheels"] == [
            {"filename": wheel.name, "hash": f"sha256:{REVIEWED_WHEEL_SHA256}"}
        ]


def test_the_qa_env_installs_no_agent_harness_and_harbors_versions() -> None:
    """envs/qa depends on the project's e2ee extra only (its dev group: the QA tests'
    pytest and the fake API's starlette, which the image's ``--no-dev`` install leaves out); its
    lock (taken from envs/harbor's) holds no agent harness, and every package is at Harbor's
    version, source and wheels."""
    env = _toml(REPO_ROOT / "envs/qa/pyproject.toml")
    assert env["project"]["dependencies"] == ["chutes-sandboxes[e2ee]"]
    assert env["dependency-groups"] == {"dev": ["pytest==8.4.2", "starlette==1.7.0"]}
    lock = {p["name"]: p for p in _toml(REPO_ROOT / "envs/qa/uv.lock")["package"]}
    closure = _closure(_toml(REPO_ROOT / "envs/qa/uv.lock"), "chutes-sandboxes-env-qa")
    assert not {"pytest", "starlette"} & set(closure)  # the image installs no test package
    assert not set(lock) & set(HARNESS_PACKAGES)
    harbor = {p["name"]: p for p in _toml(REPO_ROOT / "envs/harbor/uv.lock")["package"]}
    shared = set(lock) - {"chutes-sandboxes-env-qa"}
    assert shared <= set(harbor)
    for name in shared:
        assert (lock[name]["version"], lock[name]["source"]) == (
            harbor[name]["version"],
            harbor[name]["source"],
        ), name
        assert lock[name].get("wheels") == harbor[name].get("wheels"), name


@pytest.mark.parametrize("harness", RUNNER_ENVS)
def test_the_recipe_stages_the_trees_wheel_by_the_locks_sha256(harness: str) -> None:
    assert recipe.staged_wheels(REPO_ROOT, harness) == [
        {
            "name": "chutes-attest",
            "path": _wheel().relative_to(REPO_ROOT).as_posix(),
            "sha256": REVIEWED_WHEEL_SHA256,
        }
    ]


# ------------------------------------------------------- tools/check_runner_verifiers.py


def _tool() -> Any:
    sys.path.insert(0, str(TOOL.parent))
    try:
        return importlib.import_module("check_runner_verifiers")
    finally:
        sys.path.pop(0)


def test_the_verifier_check_passes_in_an_env_with_the_extra() -> None:
    """The suites' envs are the runner envs with their dev group; the check runs the runner's
    own loader and names the pinned policy."""
    report = _tool().check()
    assert report["schema"] == "chutes.sandbox-runner-verifiers.v1" == recipe.VERIFIER_SCHEMA
    assert report["passed"] is True and report["problems"] == []
    assert report["modules"] == dict.fromkeys(
        ("chutes_attest", "dcap_qvl", "jwt", "pqcrypto"), True
    )
    assert report["distributions"]["chutes-attest"] == _extra_pin("e2ee", "chutes-attest")
    assert report["distributions"]["dcap-qvl"] == _extra_pin("e2ee", "dcap-qvl")
    assert report["distributions"]["pqcrypto"] == _extra_pin("e2ee", "pqcrypto")
    assert report["policy_sha256"] == nras.POLICY_SHA256
    assert report["policy_sha256s"] == nras.POLICY_SHA256S


def test_the_verifier_check_runs_isolated_as_the_image_runs_it() -> None:
    """``python -I -B`` (no script directory, no user site, no PYTHON* variables): one JSON
    line, exit 0."""
    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(TOOL)], capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    (line,) = proc.stdout.splitlines()
    assert json.loads(line)["passed"] is True


@pytest.mark.parametrize("missing", ["chutes_attest", "dcap_qvl", "jwt", "pqcrypto"])
def test_the_verifier_check_fails_naming_a_missing_verifier(monkeypatch, capsys, missing) -> None:
    tool = _tool()
    for name in [m for m in sys.modules if m == missing or m.startswith(missing + ".")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, missing, None)  # import refused
    nras.load_policy.cache_clear()  # the loader reads the policy again
    report = tool.check()
    assert report["passed"] is False and report["modules"][missing] is False
    assert any(p.startswith(f"{missing} does not import") for p in report["problems"])
    assert tool.main() == 1
    printed = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert printed["passed"] is False and printed["schema"] == recipe.VERIFIER_SCHEMA


def test_a_runner_loader_refusal_fails_the_check(monkeypatch) -> None:
    """The check is the runner's own loader: what makes ``attest.load_verifiers`` refuse (here
    a packaged policy whose sha256 is not the pinned one) fails it."""
    from chutes_sandboxes_runner import attest

    def refused(claims_version: str) -> Any:
        raise RuntimeError("the packaged GPU appraisal policy is not the pinned one")

    monkeypatch.setattr(attest.nras, "load_policy", refused)
    report = _tool().check()
    assert report["passed"] is False and report["policy_sha256"] is None
    assert report["problems"] == ["the runner lacks an in-TD verifier (RuntimeError)"]
