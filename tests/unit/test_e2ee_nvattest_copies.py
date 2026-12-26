"""The copies of chutes-api nv-attest's GPU appraisal (``src/chutes_sandboxes/e2ee/nvattest``)
equal the owner's files at chutes-api ``f49d4de4``.

- **Equality, here.** Each copy, with the package name put back (``tools/sync_shared.py``'s one
  substitution, ``NVATTEST_RENAME``), has the sha256 of the owner's file at ``f49d4de4``
  (``OWNER_SHA256``); ``environment.py`` holds exactly the header and the owner's
  ``MisconfiguredError``. The substitution touches only the package name: 8 times in
  ``policy.py`` (its imports, docstring references and the policy's package-data lookup), once in
  ``topology.py``, nowhere else.
- **Equality, against a checkout.** ``tools/sync_shared.py --check --chutes-api <root>`` compares
  the copies with the owner's files (``scripts/check.sh`` runs it with ``--chutes-api``); these
  tests show it passes on the owner's bytes, fails on a differing or missing file, and that
  ``--sync`` writes the copies byte for byte.
- **What the copies are not.** Importing them loads neither ``requests`` nor NVIDIA's SDK, and
  nothing in ``chutes_sandboxes`` calls ``jwks.fetch_jwks`` (the caller fetches and records the
  key set).
"""

from __future__ import annotations

import ast
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from chutes_sandboxes.e2ee import nras
from tests.conftest import REPO_ROOT

sys.path.insert(0, str(REPO_ROOT / "tools"))
try:
    import sync_shared
finally:
    sys.path.pop(0)

OWNER_COMMIT = "f49d4de41f250e1a3eb7c3ef51cb1a7395c32ba8"
COPY = REPO_ROOT / "src/chutes_sandboxes/e2ee/nvattest"
# sha256 of each owner file at chutes-api f49d4de4 (nv-attest/chutes_nvattest/...); jwks.py,
# policy.py, spdm.py, chain.py and topology.py at later revisions, policy.py and spdm.py at the one
# that reads a GPU report's versioned layout, with the policy that judges it (its digest is
# ``nras``'s one pin).
OWNER_SHA256 = {
    "jwks.py": "574a118be0aa5785de49c5a6df1238e19648a99e0f2fe2027485ed9210f9f05a",
    "policy.py": "971e9bf140084a2a6291622f6fb0e2dc8b87d5667fbff60546c6f1e205d2f855",
    "policy/gpu_claims_v3.json": "52db81ae2eee2a4a35910d1e1b946b628a2ec4c3fdf827f3a06fae81e02cce1e",
    "policy/gpu_claims_v4.json": nras.VERSIONED_POLICY_SHA256,
    "spdm.py": "18aad883881631b0cfb163e94143a3085bddfd5a6b2f8d54b917b0cd3417a756",
    "chain.py": "92982c81b94fb20588c37e321cd975b96c3fc5b7ff631aa5925b3f2f56c55bd9",
    "topology.py": "5759886218548cb0d7ae54cbc8d3528de5f5109205d363b122300c6138ab74d6",
}
RENAMED = {"policy.py": 8, "topology.py": 1}
# sha256 of MisconfiguredError's source segment in the owner's environment.py at f49d4de4.
MISCONFIGURED_SOURCE = (
    "class MisconfiguredError(Exception):\n"
    '    """The verifier build or its environment is not the audited one (exit 2, '
    '``misconfigured:``)."""'
)
TOOL = [sys.executable, str(REPO_ROOT / "tools" / "sync_shared.py")]


def _owner_bytes(name: str) -> bytes:
    old, new = sync_shared.NVATTEST_RENAME
    return (COPY / name).read_bytes().replace(new, old)


def test_the_copies_are_registered() -> None:
    assert sync_shared.CHUTES_API_NVATTEST_COPIES == [
        (f"nv-attest/chutes_nvattest/{name}", f"src/chutes_sandboxes/e2ee/nvattest/{name}")
        for name in OWNER_SHA256
    ]
    assert sync_shared.CHUTES_API_NVATTEST_CLASSES == [
        (
            "nv-attest/chutes_nvattest/environment.py",
            "MisconfiguredError",
            "src/chutes_sandboxes/e2ee/nvattest/environment.py",
        )
    ]
    assert sync_shared.NVATTEST_RENAME == (b"chutes_nvattest", b"chutes_sandboxes.e2ee.nvattest")


@pytest.mark.parametrize("name", sorted(OWNER_SHA256))
def test_each_copy_is_the_owners_file_at_nv1(name) -> None:
    old, new = sync_shared.NVATTEST_RENAME
    copy = (COPY / name).read_bytes()
    assert hashlib.sha256(_owner_bytes(name)).hexdigest() == OWNER_SHA256[name]
    assert copy.count(new) == RENAMED.get(name, 0)
    # Every occurrence of the owner's package name was renamed (and, by the pinned digest of the
    # bytes with the name put back, nothing else changed).
    assert old not in copy
    assert sync_shared.renamed(_owner_bytes(name)) == copy


def test_the_environment_copy_is_misconfigured_error_only() -> None:
    text = (COPY / "environment.py").read_text()
    tree = ast.parse(text)
    assert [type(node).__name__ for node in tree.body] == ["Expr", "ClassDef"]
    (cls,) = [node for node in tree.body if isinstance(node, ast.ClassDef)]
    assert cls.name == "MisconfiguredError"
    assert ast.get_source_segment(text, cls) == MISCONFIGURED_SOURCE
    owner = (
        f'"""docstring"""\n\nimport os\n\n\n{MISCONFIGURED_SOURCE}\n\n\ndef other():\n    pass\n'
    )
    assert sync_shared.class_copy(owner.encode(), "x/environment.py", "MisconfiguredError") == (
        text.encode()
    )


def test_the_policy_document_is_nv1s_policy_v3() -> None:
    data = (COPY / "policy/gpu_claims_v3.json").read_bytes()
    assert hashlib.sha256(data).hexdigest() == OWNER_SHA256["policy/gpu_claims_v3.json"]
    from chutes_sandboxes.e2ee.nvattest import policy

    loaded = policy.load_policy()
    assert loaded.sha256 == OWNER_SHA256["policy/gpu_claims_v3.json"] and loaded.version == 3
    assert policy.POLICY_PACKAGE == "chutes_sandboxes.e2ee.nvattest"


def test_the_second_policy_document_is_the_owners_policy_v4() -> None:
    from chutes_sandboxes.e2ee.nvattest import policy

    loaded = policy.load_policy(claims_version="4.0")
    assert (loaded.version, loaded.claims_version) == (4, "4.0")
    assert loaded.sha256 == nras.VERSIONED_POLICY_SHA256 == nras.load_policy("4.0").sha256
    assert loaded.anchors == policy.load_policy().anchors


def test_rename_refuses_an_owner_file_that_names_the_copy_package() -> None:
    with pytest.raises(ValueError, match="already names the copy's package"):
        sync_shared.renamed(b"import chutes_sandboxes.e2ee.nvattest\n")
    with pytest.raises(ValueError, match="defines MisconfiguredError 0 times"):
        sync_shared.class_copy(b"x = 1\n", "x/environment.py", "MisconfiguredError")


def _owner_root(tmp_path: Path) -> Path:
    """A chutes-api root holding the owner files these copies came from (the copies with the
    package name put back), and the sandbox API's contract files from our copies."""
    owner = tmp_path / "chutes-api"
    for theirs, ours in sync_shared.CHUTES_API_NVATTEST_COPIES:
        target = owner / theirs
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(
            _owner_bytes(Path(ours).relative_to(COPY.relative_to(REPO_ROOT)).as_posix())
        )
    environment = owner / "nv-attest/chutes_nvattest/environment.py"
    environment.write_text(f'"""The owner\'s module."""\n\nimport os\n\n\n{MISCONFIGURED_SOURCE}\n')
    for theirs, ours in sync_shared.CHUTES_API_COPIES + sync_shared.OPTIONAL_CHUTES_API_COPIES:
        if (REPO_ROOT / ours).is_file():
            (owner / theirs).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / ours, owner / theirs)
    return owner


def _check(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(TOOL + list(args), capture_output=True, text=True)


def test_the_tool_checks_and_syncs_the_copies_against_a_chutes_api_root(tmp_path) -> None:
    owner = _owner_root(tmp_path)
    ok = _check("--check", "--chutes-api", str(owner))
    assert ok.returncode == 0, ok.stdout
    for _theirs, ours in sync_shared.CHUTES_API_NVATTEST_COPIES:
        assert f"equal: {ours} sha256 " in ok.stdout and "(the owner's, renamed)" in ok.stdout
    assert "(the owner's MisconfiguredError)" in ok.stdout

    repo = tmp_path / "repo"
    (repo / "src/chutes_sandboxes").mkdir(parents=True)
    missing = _check("--check", "--chutes-api", str(owner), "--repo-root", str(repo))
    assert (
        missing.returncode == 1
        and "MISSING copy: src/chutes_sandboxes/e2ee/nvattest/jwks.py" in (missing.stdout)
    )
    synced = _check("--sync", "--chutes-api", str(owner), "--repo-root", str(repo))
    assert synced.returncode == 0, synced.stdout
    for name in [*OWNER_SHA256, "environment.py"]:
        assert (repo / "src/chutes_sandboxes/e2ee/nvattest" / name).read_bytes() == (
            COPY / name
        ).read_bytes(), name

    policy = owner / "nv-attest/chutes_nvattest/policy.py"
    policy.write_bytes(policy.read_bytes() + b"# a change at the owner\n")
    differs = _check("--check", "--chutes-api", str(owner))
    assert differs.returncode == 1
    assert "DIFFERS: src/chutes_sandboxes/e2ee/nvattest/policy.py" in differs.stdout
    policy.unlink()
    gone = _check("--check", "--chutes-api", str(owner))
    assert gone.returncode == 1 and "MISSING at owner: " in gone.stdout


def test_importing_the_copies_loads_neither_requests_nor_nvidias_sdk() -> None:
    code = (
        "import sys\n"
        "from chutes_sandboxes.e2ee import nras\n"
        "nras.load_policy()\n"
        "from chutes_sandboxes.e2ee.nvattest import chain, jwks, policy, spdm, topology\n"
        "bad = sorted(m for m in sys.modules if m.split('.')[0] in "
        "('requests', 'nv_attestation_sdk', 'verifier'))\n"
        "print(bad)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "PATH": "/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        check=True,
    )
    assert done.stdout.strip() == "[]"


def test_nothing_calls_the_copies_fetch() -> None:
    package = REPO_ROOT / "src/chutes_sandboxes"
    callers = [
        path.relative_to(REPO_ROOT).as_posix()
        for path in package.rglob("*.py")
        if "fetch_jwks" in path.read_text() and path.parent != COPY
    ]
    assert callers == []
