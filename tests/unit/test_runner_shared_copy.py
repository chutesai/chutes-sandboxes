"""This package's byte copies of the sandbox runtime's shared module and runner corpus, and their
checks.

- ``runners/chutes_sandboxes_runner/sandbox_session.py`` is the runtime's
  ``chutes_sandbox_common/sandbox_session.py``; ``tests/fixtures/shared/sandbox_runner_v1/**`` is
  the runtime's ``tests/fixtures/sandbox_runner_v1/**`` and
  ``tests/fixtures/shared/sandbox_runner_v3/**`` its ``tests/fixtures/sandbox_runner_v3/**``.
  ``tools/sync_shared.py --check --sek8s <root>`` fails, never skips, on a missing, extra or
  differing copy (scripts/check.sh runs it).
- The sandbox API's runner build record vector is an optional copy until the sandbox API
  publishes it; once either side holds it, a missing or differing copy fails.
- The client package carries its own byte copy, ``src/chutes_sandboxes/sandbox_session.py``, for the
  evidence reader that ``python -m chutes_sandboxes.verify`` wraps. Only
  ``chutes_sandboxes.evidence`` imports it, nothing in the client imports
  ``chutes_sandboxes_runner``, and the wheel still holds only the client package.
"""

from __future__ import annotations

import ast
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

TOOL = [sys.executable, str(REPO_ROOT / "tools" / "sync_shared.py")]
MODULE = "runners/chutes_sandboxes_runner/sandbox_session.py"
CLIENT_MODULE = "src/chutes_sandboxes/sandbox_session.py"
OWNER_MODULE = "src/chutes-sandbox-common/chutes_sandbox_common/sandbox_session.py"
CORPUS = "tests/fixtures/shared/sandbox_runner_v1"
OWNER_CORPUS = "tests/fixtures/sandbox_runner_v1"
CORPUS_V3 = "tests/fixtures/shared/sandbox_runner_v3"
OWNER_CORPUS_V3 = "tests/fixtures/sandbox_runner_v3"
# Client 0.4.0: the shared-VM vectors, which the verifier's tests read.
MEMBER_VECTORS = "tests/fixtures/shared/sandbox_member_v1.json"
OWNER_MEMBER_VECTORS = "tests/fixtures/sandbox_member_v1.json"
# Shared module revision 2: the runtime's shared OpenShell compiler and its vectors.
COMPILER = "src/chutes_sandboxes/shared_openshell_policy.py"
OWNER_COMPILER = "src/chutes-sandbox-common/chutes_sandbox_common/openshell_policy.py"
COMPILER_VECTORS = "tests/fixtures/shared/sandbox_openshell_compiler_v1.json"
OWNER_COMPILER_VECTORS = "tests/fixtures/sandbox_openshell_compiler_v1.json"
# Shared module revision 4.1: the runtime's I7 vectors of the one-GPU Blackwell form.
GPU_SPT_VECTORS = "tests/fixtures/shared/sandbox_gpu_spt_v1.json"
OWNER_GPU_SPT_VECTORS = "tests/fixtures/sandbox_gpu_spt_v1.json"
API_VECTOR = "tests/fixtures/api/runner_builds_v2.json"
OWNER_API_VECTOR = "tests/vectors/sandbox_runner/runner_build_record_v2.json"


def _owner(tmp_path: Path) -> Path:
    """A sek8s root holding the owner files of every SEK8S entry (taken from our copies)."""
    owner = tmp_path / "sek8s"
    pairs = [
        (
            "src/chutes_sandboxes/egress_plan.py",
            "src/chutes-sandbox-common/chutes_sandbox_common/sandbox_egress_plan.py",
        ),
        (
            "tests/fixtures/shared/sandbox_egress_plan_v1.json",
            "tests/fixtures/sandbox_egress_plan_v1.json",
        ),
        (MODULE, OWNER_MODULE),
        (MEMBER_VECTORS, OWNER_MEMBER_VECTORS),
        (COMPILER, OWNER_COMPILER),
        (COMPILER_VECTORS, OWNER_COMPILER_VECTORS),
        (GPU_SPT_VECTORS, OWNER_GPU_SPT_VECTORS),
    ]
    for ours, theirs in pairs:
        (owner / theirs).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / ours, owner / theirs)
    shutil.copytree(REPO_ROOT / CORPUS, owner / OWNER_CORPUS)
    shutil.copytree(REPO_ROOT / CORPUS_V3, owner / OWNER_CORPUS_V3)
    return owner


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    for path in (
        "src/chutes_sandboxes",
        "runners/chutes_sandboxes_runner",
        "tests/fixtures/shared",
    ):
        (repo / path).mkdir(parents=True)
    return repo


def _check(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(TOOL + list(args), capture_output=True, text=True)


def test_the_copies_are_registered():
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    try:
        import sync_shared
    finally:
        sys.path.pop(0)
    assert (OWNER_MODULE, MODULE) in sync_shared.SEK8S_COPIES
    assert (OWNER_MODULE, CLIENT_MODULE) in sync_shared.SEK8S_COPIES
    assert (OWNER_MEMBER_VECTORS, MEMBER_VECTORS) in sync_shared.SEK8S_COPIES
    assert (OWNER_COMPILER, COMPILER) in sync_shared.SEK8S_COPIES
    assert (OWNER_COMPILER_VECTORS, COMPILER_VECTORS) in sync_shared.SEK8S_COPIES
    assert (OWNER_GPU_SPT_VECTORS, GPU_SPT_VECTORS) in sync_shared.SEK8S_COPIES
    assert (OWNER_CORPUS, CORPUS) in sync_shared.SEK8S_TREES
    assert (OWNER_CORPUS_V3, CORPUS_V3) in sync_shared.SEK8S_TREES
    assert (OWNER_API_VECTOR, API_VECTOR) in sync_shared.OPTIONAL_CHUTES_API_COPIES
    assert (REPO_ROOT / MODULE).is_file()
    assert (REPO_ROOT / CORPUS / "intake_lines.jsonl").is_file()
    assert (REPO_ROOT / CORPUS_V3 / "golden" / "GR-08.json").is_file()


def test_sek8s_check_fails_on_missing_extra_or_differing_copies(tmp_path):
    owner, repo = _owner(tmp_path), _repo(tmp_path)
    args = ["--sek8s", str(owner), "--repo-root", str(repo)]
    missing = _check("--check", *args)
    assert missing.returncode == 1 and "MISSING copy" in missing.stdout
    assert _check("--sync", *args).returncode == 0
    ok = _check("--check", *args)
    assert ok.returncode == 0, ok.stdout
    assert f"equal: {MODULE}" in ok.stdout and f"equal: {CORPUS}/" in ok.stdout
    assert f"equal: {CLIENT_MODULE}" in ok.stdout and f"equal: {CORPUS_V3}/" in ok.stdout
    assert f"equal: {MEMBER_VECTORS}" in ok.stdout
    assert f"equal: {COMPILER}" in ok.stdout and f"equal: {COMPILER_VECTORS}" in ok.stdout
    assert f"equal: {GPU_SPT_VECTORS}" in ok.stdout

    for copy in (MODULE, CLIENT_MODULE, COMPILER):
        module = repo / copy
        original = module.read_bytes()
        module.write_bytes(original[:-2] + b"#\n")
        differs = _check("--check", *args)
        assert differs.returncode == 1 and f"DIFFERS: {copy}" in differs.stdout
        module.write_bytes(original)
        assert _check("--check", *args).returncode == 0

    golden = repo / CORPUS_V3 / "golden" / "GT-01.json"
    text = golden.read_bytes()
    golden.write_bytes(text.replace(b'"J1"', b'"J0"', 1))
    differs = _check("--check", *args)
    assert differs.returncode == 1 and "DIFFERS" in differs.stdout
    golden.write_bytes(text)

    extra = repo / CORPUS / "GT-99.json"
    extra.write_text("{}\n")
    result = _check("--check", *args)
    assert result.returncode == 1 and "EXTRA copy" in result.stdout
    extra.unlink()

    removed = repo / CORPUS_V3 / "mutations" / "M-42.json"
    removed.unlink()
    result = _check("--check", *args)
    assert result.returncode == 1 and "MISSING copy" in result.stdout
    assert _check("--sync", *args).returncode == 0
    assert _check("--check", *args).returncode == 0

    golden_v3 = repo / CORPUS_V3 / "golden" / "GR-08.json"
    text = golden_v3.read_bytes()
    golden_v3.write_bytes(text.replace(b'"J12"', b'"J0"', 1))
    differs = _check("--check", *args)
    assert differs.returncode == 1 and f"DIFFERS: {CORPUS_V3}/golden/GR-08.json" in differs.stdout
    golden_v3.write_bytes(text)
    assert _check("--check", *args).returncode == 0

    shutil.rmtree(owner / OWNER_CORPUS_V3)
    result = _check("--check", *args)
    assert (
        result.returncode == 1 and f"MISSING at owner: {owner}/{OWNER_CORPUS_V3}/" in result.stdout
    )
    shutil.rmtree(owner / OWNER_CORPUS)
    result = _check("--check", *args)
    assert result.returncode == 1 and "MISSING at owner" in result.stdout


def _chutes_api(tmp_path: Path, with_vector: bool) -> Path:
    root = tmp_path / "chutes-api"
    contract = root / "api/sandbox/contract"
    contract.mkdir(parents=True)
    for name in ("openapi.json", "error-codes.json"):
        shutil.copyfile(REPO_ROOT / "tests/fixtures/api" / name, contract / name)
    shutil.copyfile(
        REPO_ROOT / "src/chutes_sandboxes/contracts/edge-retry-routes.json",
        contract / "edge-retry-routes.json",
    )
    if with_vector:
        (root / OWNER_API_VECTOR).parent.mkdir(parents=True)
        (root / OWNER_API_VECTOR).write_text('{"schema": "vector"}\n')
    _nvattest_owner(root)
    return root


NVATTEST_COPY = "src/chutes_sandboxes/e2ee/nvattest"


def _nvattest_owner(root: Path) -> None:
    """chutes-api's nv-attest files the copies come from: the copies with
    the package name put back, and an environment.py holding MisconfiguredError."""
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    try:
        import sync_shared
    finally:
        sys.path.pop(0)
    old, new = sync_shared.NVATTEST_RENAME
    for theirs, ours in sync_shared.CHUTES_API_NVATTEST_COPIES:
        (root / theirs).parent.mkdir(parents=True, exist_ok=True)
        (root / theirs).write_bytes((REPO_ROOT / ours).read_bytes().replace(new, old))
    ((theirs, _name, ours),) = sync_shared.CHUTES_API_NVATTEST_CLASSES
    copy = (REPO_ROOT / ours).read_text()
    (root / theirs).write_text(copy[copy.index("class ") :])


def _api_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo-p1"
    (repo / "tests/fixtures/api").mkdir(parents=True)
    (repo / "src/chutes_sandboxes/contracts").mkdir(parents=True)
    for name in ("openapi.json", "error-codes.json"):
        shutil.copyfile(REPO_ROOT / "tests/fixtures/api" / name, repo / "tests/fixtures/api" / name)
    shutil.copyfile(
        REPO_ROOT / "src/chutes_sandboxes/contracts/edge-retry-routes.json",
        repo / "src/chutes_sandboxes/contracts/edge-retry-routes.json",
    )
    shutil.copytree(REPO_ROOT / NVATTEST_COPY, repo / NVATTEST_COPY)
    return repo


def test_the_api_runner_builds_vector_is_optional_only_until_published(tmp_path):
    repo = _api_repo(tmp_path)
    unpublished = _chutes_api(tmp_path / "a", with_vector=False)
    result = _check("--check", "--chutes-api", str(unpublished), "--repo-root", str(repo))
    assert result.returncode == 0 and "not published yet" in result.stdout
    published = _chutes_api(tmp_path / "b", with_vector=True)
    args = ["--chutes-api", str(published), "--repo-root", str(repo)]
    result = _check("--check", *args)
    assert result.returncode == 1 and f"MISSING copy: {API_VECTOR}" in result.stdout
    assert _check("--sync", *args).returncode == 0
    assert _check("--check", *args).returncode == 0
    (repo / API_VECTOR).write_text('{"schema": "other"}\n')
    assert _check("--check", *args).returncode == 1
    # Our copy without the owner's file fails as well.
    result = _check("--check", "--chutes-api", str(unpublished), "--repo-root", str(repo))
    assert result.returncode == 1


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add("." * node.level + (node.module or ""))
            names |= {f"{node.module}.{alias.name}" for alias in node.names if node.module}
    return names


# Client 0.3.9: the modules that may import the client package's copy of the shared module: the
# evidence reader, the verify command and the trust package; from client 0.4.5, the verify command's
# offline re-check of attested model calls (R7, ``e2ee/recheck.py``) and the collateral assembly
# over the shared module's canonical collateral body (``e2ee/collateral.py``). The rest of ``e2ee``
# (the envelope, the checks, the model check's parsers) stays free of it. From client 0.5.0 (the
# OpenShell variant), the verify command's OpenShell checks (``verify_openshell.py``, OS1-OS9 over
# the v5 chain) and the seal (``openshell.py``: the shared module's ``seal_credential_release``, the
# one construction the TD opens); the policy compiler and the pin table stay free of it. From client
# 0.8.11, NVIDIA's verdict (``e2ee/nras.py``): the layout of a GPU's signed report is read by the
# shared module's one reader (``gpu_claims_version``, J13's), loaded when a verdict is asked for.
SHARED_MODULE_IMPORTERS = (
    "evidence.py",
    "verify.py",
    "e2ee/recheck.py",
    "e2ee/collateral.py",
    "e2ee/nras.py",
    # Client 0.6.0: the verify command's R9 (a QA run re-checked with the caller's own pack: the
    # shared J15 over the export's view), as e2ee/recheck.py is its R7.
    "qa/recheck.py",
    "verify_openshell.py",
    "openshell.py",
    "trust/",
)


def _may_import_the_shared_module(relative: str) -> bool:
    return relative in SHARED_MODULE_IMPORTERS[:-1] or (
        relative.startswith(SHARED_MODULE_IMPORTERS[-1]) and relative.count("/") == 1
    )


def test_the_client_imports_the_shared_module_only_for_the_evidence_reader():
    """The client package's own byte copy, equal to the runner's (both are the runtime's file),
    imported by the evidence reader and, from client 0.3.9, the verify command and the ``trust``
    package only; the adapters and the API client stay free of it, and nothing in the client imports
    the runner package."""
    package = REPO_ROOT / "src" / "chutes_sandboxes"
    assert (REPO_ROOT / CLIENT_MODULE).read_bytes() == (REPO_ROOT / MODULE).read_bytes()
    importers = set()
    for path in sorted(package.rglob("*.py")):
        for name in _imports(path):
            assert not name.startswith("chutes_sandboxes_runner"), (path, name)
            if "sandbox_session" in name:
                assert name.startswith("chutes_sandboxes.sandbox_session"), (path, name)
                importers.add(path.relative_to(package).as_posix())
    assert "evidence.py" in importers
    assert all(_may_import_the_shared_module(name) for name in importers), importers
    assert [p.name for p in package.glob("sandbox_session*")] == ["sandbox_session.py"]


@pytest.mark.parametrize(
    ("relative", "allowed"),
    [
        ("evidence.py", True),
        ("verify.py", True),
        ("trust/tdx.py", True),
        ("trust/roots.py", True),
        ("client.py", False),
        ("harbor.py", False),
        ("trust/nested/x.py", False),
        ("catalog.py", False),
        ("e2ee/recheck.py", True),
        ("e2ee/collateral.py", True),
        ("e2ee/checks.py", False),
        ("e2ee/nras.py", True),
        ("e2ee/stream.py", False),
        ("qa/recheck.py", True),
        ("qa/pack.py", False),
        ("models_e2ee.py", False),
        ("verify_openshell.py", True),
        ("openshell.py", True),
        ("openshell_policy.py", False),
        ("openshell_pins.py", False),
    ],
)
def test_the_importer_set_is_the_reader_the_command_and_the_trust_package(relative, allowed):
    assert _may_import_the_shared_module(relative) is allowed


def test_the_wheel_holds_only_the_client_package():
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    try:
        import build_site_artifacts
    finally:
        sys.path.pop(0)
    assert build_site_artifacts.WHEEL_PACKAGES == ["src/chutes_sandboxes"]


@pytest.mark.parametrize(
    "name",
    [
        "check_run_bundle",
        "established_cut",
        "crosscheck",
        "validate_runner_record",
        "classify_answer",
        "params_view",
        "create_view",
        "RunnerChainWalk",
        "check_bundle_v2",
    ],
)
def test_the_copy_exports_what_the_runner_uses(name):
    from chutes_sandboxes_runner import sandbox_session as ss

    assert callable(getattr(ss, name))
