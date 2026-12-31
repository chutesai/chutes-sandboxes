"""Socket guard, failing stack marker, locks and environment separation."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT, NonLoopbackConnection


def test_non_loopback_socket_fails() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(NonLoopbackConnection):
            sock.connect(("192.0.2.1", 9))
        with pytest.raises(NonLoopbackConnection):
            sock.connect_ex(("198.51.100.7", 443))
    finally:
        sock.close()


def test_loopback_socket_is_allowed() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.connect(server.getsockname())
    finally:
        client.close()
        server.close()


def test_stack_marker_without_config_fails_never_skips() -> None:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-m",
            "stack",
            "-p",
            "no:cacheprovider",
            "-q",
            "tests/stack/test_marker_probe.py",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode != 0, out
    assert "StackPrerequisiteMissing" in out
    summary = out.strip().splitlines()[-1]
    assert "skipped" not in summary, summary


def test_stack_tests_are_deselected_in_unit_runs() -> None:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-q",
            "tests/stack/test_marker_probe.py",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    out = proc.stdout + proc.stderr
    assert "deselected" in out, out
    assert "StackPrerequisiteMissing" not in out


def _harbor_versions(lock: Path) -> set[str]:
    data = tomllib.loads(lock.read_text())
    return {p["version"] for p in data["package"] if p["name"] == "harbor"}


def test_no_environment_contains_both_harbor_versions() -> None:
    assert _harbor_versions(REPO_ROOT / "envs/harbor/uv.lock") == {"0.25.0"}
    assert _harbor_versions(REPO_ROOT / "envs/harbor-current/uv.lock") == {"0.32.0"}
    assert _harbor_versions(REPO_ROOT / "envs/verifiers/uv.lock") == {"0.24.0"}
    assert _harbor_versions(REPO_ROOT / "envs/verifiers-05/uv.lock") == {"0.24.0"}
    assert not _harbor_versions(REPO_ROOT / "envs/qa/uv.lock")
    data = tomllib.loads((REPO_ROOT / "envs/harbor/uv.lock").read_text())
    assert not [p for p in data["package"] if p["name"] == "verifiers"]
    envs = sorted(p.name for p in (REPO_ROOT / "envs").iterdir())
    assert envs == ["harbor", "harbor-current", "qa", "verifiers", "verifiers-05"]


@pytest.mark.parametrize(
    ("env", "packages", "suite"),
    [
        ("verifiers", {"verifiers": "0.4.0", "harbor": "0.24.0"}, "tests/verifiers_current"),
        ("verifiers-05", {"verifiers": "0.5.2", "harbor": "0.24.0"}, "tests/verifiers_05"),
        ("harbor-current", {"harbor": "0.32.0"}, "tests/harbor_pinned/test_env_version.py"),
    ],
)
def test_check_sh_runs_each_adapters_suite_in_its_own_environment(
    env: str, packages: dict[str, str], suite: str
) -> None:
    """scripts/check.sh checks the lock of each adapter's environment and runs that adapter's
    tests in it."""
    data = tomllib.loads((REPO_ROOT / f"envs/{env}/uv.lock").read_text())
    versions = {p["name"]: p["version"] for p in data["package"]}
    assert packages.items() <= versions.items()
    text = (REPO_ROOT / "scripts/check.sh").read_text()
    name = env.upper().replace("-", "_")
    assert f"{name}=(uv run --frozen --project envs/{env})" in text
    assert f'run "lock {env}" uv lock --check --project envs/{env}' in text
    (command,) = [
        " ".join(line.split())
        for line in text.replace("\\\n", " ").splitlines()
        if line.startswith(f'run "pytest {env} env"')
    ]
    assert command.startswith(
        f'run "pytest {env} env" "${{{name}[@]}}" pytest -p no:cacheprovider -q {suite}'
    )


def _copy_minimal_repo(dst: Path) -> None:
    shutil.copy(REPO_ROOT / "pyproject.toml", dst / "pyproject.toml")
    for pkg in (
        "src/chutes_sandboxes",
        "runners/chutes_sandboxes_runner",
        "builder/chutes_sandboxes_builder",
    ):
        (dst / pkg).mkdir(parents=True)
        shutil.copy(REPO_ROOT / pkg / "__init__.py", dst / pkg / "__init__.py")
    (dst / "envs/harbor").mkdir(parents=True)
    for name in ("pyproject.toml", "uv.lock"):
        shutil.copy(REPO_ROOT / "envs/harbor" / name, dst / "envs/harbor" / name)
    # The e2ee extra's chutes-attest, which the root pyproject's source names.
    shutil.copytree(REPO_ROOT / "wheels", dst / "wheels")


def test_lock_drift_fails(tmp_path: Path) -> None:
    _copy_minimal_repo(tmp_path)
    uv = shutil.which("uv")
    assert uv is not None, "uv is the pinned toolchain"
    cmd = [uv, "lock", "--check", "--offline", "--project", str(tmp_path / "envs/harbor")]
    clean = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    assert clean.returncode == 0, clean.stderr
    pyproject = tmp_path / "envs/harbor/pyproject.toml"
    pyproject.write_text(
        pyproject.read_text().replace('"harbor==0.25.0",', '"harbor==0.25.0",\n    "six",')
    )
    drift = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    assert drift.returncode != 0


# --------------------------------------------------------------------------------- MIT license


def _check_repo():
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    try:
        import check_repo
    finally:
        sys.path.pop(0)
    return check_repo


def test_the_license_is_mit_with_exactly_the_chutes_copyright_line() -> None:
    lines = (REPO_ROOT / "LICENSE").read_text().splitlines()
    assert lines[0] == "MIT License"
    assert [line for line in lines if line.lower().startswith("copyright")] == [
        "Copyright (c) 2026 Chutes Global Corp"
    ]
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]
    assert project["license"] == "MIT AND LicenseRef-PolyForm-Shield-1.0.0"
    assert project["license-files"] == ["LICENSE", "LICENSE-PolyForm-Shield-1.0.0"]
    assert _check_repo().check_license(REPO_ROOT) == []


# chutesai/chutes-sandbox-runtime's LICENSE at ecae6764, the commit tools/sync_shared.py compares
# the byte copies with: the PolyForm Shield License 1.0.0 under its Required Notice.
RUNTIME_LICENSE_SHA256 = "8201f7bca2c587cf51e4b3a79b0751bcc897a8676bc284da982ae39437f91fda"


def test_the_runtime_copies_keep_the_runtimes_polyform_shield_license() -> None:
    """The byte copies of the sandbox runtime's files are named in LICENSE as under the PolyForm
    Shield License 1.0.0, whose file is the runtime's LICENSE byte for byte."""
    import hashlib

    shield = (REPO_ROOT / "LICENSE-PolyForm-Shield-1.0.0").read_bytes()
    assert hashlib.sha256(shield).hexdigest() == RUNTIME_LICENSE_SHA256
    assert shield.startswith(b"Required Notice: Copyright Chutes Global Corp (https://chutes.ai)\n")
    copies = _check_repo().runtime_copies()
    assert len(copies) == 10 and "src/chutes_sandboxes/shared_openshell_policy.py" in copies
    text = " ".join((REPO_ROOT / "LICENSE").read_text().split())
    for rel in copies:
        assert rel in text, rel


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        ("remove", "LICENSE: missing"),
        ("year", "copyright line must be exactly"),
        ("holder", "copyright line must be exactly"),
        ("second", "copyright line must be exactly"),
        ("not-mit", "not the MIT license text"),
        ("no-license-field", "pyproject.toml: needs"),
        ("no-license-files", "pyproject.toml: needs"),
        ("mit-only", "pyproject.toml: needs"),
        ("no-shield", "LICENSE-PolyForm-Shield-1.0.0: missing"),
        ("no-notice", "the first line must be"),
        ("unnamed-copy", "does not name the runtime copies"),
    ],
)
def test_check_repo_requires_the_license(tmp_path: Path, change: str, needle: str) -> None:
    check_repo = _check_repo()
    shutil.copy(REPO_ROOT / "LICENSE", tmp_path / "LICENSE")
    shutil.copy(
        REPO_ROOT / "LICENSE-PolyForm-Shield-1.0.0", tmp_path / "LICENSE-PolyForm-Shield-1.0.0"
    )
    shutil.copy(REPO_ROOT / "pyproject.toml", tmp_path / "pyproject.toml")
    license_file, pyproject = tmp_path / "LICENSE", tmp_path / "pyproject.toml"
    shield = tmp_path / "LICENSE-PolyForm-Shield-1.0.0"
    text = license_file.read_text()
    if change == "remove":
        license_file.unlink()
    elif change == "year":
        license_file.write_text(text.replace("(c) 2026", "(c) 2025"))
    elif change == "holder":
        license_file.write_text(text.replace("Chutes Global Corp", "Someone Else"))
    elif change == "second":
        license_file.write_text(
            text.replace("\n\nPermission", "\nCopyright (c) 2026 X\n\nPermission")
        )
    elif change == "not-mit":
        license_file.write_text(text.replace("Permission is hereby granted", "Nothing is granted"))
    elif change == "no-license-field":
        pyproject.write_text(
            pyproject.read_text().replace(
                'license = "MIT AND LicenseRef-PolyForm-Shield-1.0.0"\n', ""
            )
        )
    elif change == "no-license-files":
        pyproject.write_text(
            pyproject.read_text().replace(
                'license-files = ["LICENSE", "LICENSE-PolyForm-Shield-1.0.0"]\n', ""
            )
        )
    elif change == "mit-only":
        pyproject.write_text(
            pyproject.read_text().replace(
                'license = "MIT AND LicenseRef-PolyForm-Shield-1.0.0"\n', 'license = "MIT"\n'
            )
        )
    elif change == "no-shield":
        shield.unlink()
    elif change == "no-notice":
        shield.write_text(shield.read_text().split("\n", 1)[1])
    else:
        license_file.write_text(
            text.replace("src/chutes_sandboxes/shared_openshell_policy.py, ", "")
        )
    problems = check_repo.check_license(tmp_path)
    assert any(needle in problem for problem in problems), problems
    assert check_repo.main(["--root", str(tmp_path), "--only", "license"]) == 1


# ------------------------------------------------------------------- no operator home path


def _tools(name: str):
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    try:
        return __import__(name)
    finally:
        sys.path.pop(0)


def test_no_file_of_the_tree_names_an_operator_home_path() -> None:
    """The tracked-source scan: every file of the tree outside the ignored directories."""
    assert _tools("check_repo").check_home_paths(REPO_ROOT) == []


def test_the_home_path_scan_finds_a_planted_path_and_allows_only_the_builder_account(
    tmp_path: Path,
) -> None:
    check_repo = _tools("check_repo")
    home = "/home/" + "operator"  # built here, so this file names no home path itself
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/x.py").write_text(f'ROOT = "{home}/inputs"\n')
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy/run.sh").write_text("cd /home/builder/out\n")
    for ignored in (".venv/lib", "__pycache__", "dist"):
        (tmp_path / ignored).mkdir(parents=True)
        (tmp_path / ignored / "f.txt").write_text(f"{home}/x\n")
    (tmp_path / ".git").write_text(f"gitdir: {home}/repo/.git/worktrees/x\n")
    assert check_repo.check_home_paths(tmp_path) == [
        f"tools/x.py:1: names an operator home path ({home})"
    ]
    assert check_repo.main(["--root", str(tmp_path), "--only", "homepaths"]) == 1


def test_check_sh_runs_the_verify_extras_tests_and_never_skips_them() -> None:
    """Client 0.3.9: the offline verifier's TEE tests need chutes-attest and dcap-qvl, which the
    Harbor env holds (its e2ee extra). The
    script runs them there with ``CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1`` (a missing extra
    then fails them), with or without ``--verify-overlay <dir>`` (that directory first on the
    path); they are never reported as not run. Client 0.4.0's shared-VM verifier tests
    (``test_verify_shared.py``) run with them."""
    text = (REPO_ROOT / "scripts/check.sh").read_text()
    assert '--verify-overlay) VERIFY_OVERLAY="$2"; shift 2 ;;' in text
    assert 'env PYTHONPATH="$VERIFY_OVERLAY"' in text
    assert text.count('CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA=1 "${HARBOR[@]}" pytest') == 2
    assert text.count('"${VERIFY_TESTS[@]}"') == 2
    assert "not run: the verify extra" not in text
    assert "tests/unit/test_verify_trust.py tests/unit/test_verify_bundle.py" in text
    assert "tests/unit/test_verify_bundle.py tests/unit/test_verify_shared.py" in text
    # The E2EE instance check I3 with Intel's real DCAP, and client 0.4.5's
    # R7 over an attested run's export, run with them.
    assert "tests/unit/test_e2ee_hardware.py tests/unit/test_verify_e2ee.py\n" in text
    for module in (
        "test_verify_trust.py",
        "test_verify_bundle.py",
        "test_verify_shared.py",
        "test_e2ee_hardware.py",
        "test_verify_e2ee.py",
    ):
        source = (REPO_ROOT / "tests/unit" / module).read_text()
        assert 'os.environ.get("CHUTES_SANDBOXES_REQUIRE_VERIFY_EXTRA") == "1"' in source
