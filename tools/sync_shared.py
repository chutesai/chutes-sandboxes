"""Byte copies of other packages' shared files.

    python tools/sync_shared.py --check --sek8s <sek8s root>       # compare (fails on any diff)
    python tools/sync_shared.py --sync  --sek8s <sek8s root>       # copy the owner's bytes in
    python tools/sync_shared.py --check --chutes-api <chutes-api root>

A copy that differs from, or is missing at, the owner's root FAILS; it never skips. The copies
are never edited here: when the sandbox runtime's module changes, re-sync and re-run the checks.

Tree copies (``SEK8S_TREES``) compare every file below the owner's directory with ours: a file
missing on either side, an extra file here, or a differing byte fails (the runner corpus
``tests/fixtures/shared/sandbox_runner_v1/**`` and its v3 form
``tests/fixtures/shared/sandbox_runner_v3/**``). ``--sync`` replaces our tree with the owner's.

chutes-api nv-attest's GPU appraisal (``CHUTES_API_NVATTEST_COPIES``) is the code of the in-TD
GPU check, ``chutes_sandboxes.e2ee.nras``.
Its copies live in the subpackage ``chutes_sandboxes.e2ee.nvattest``, so a copy is the owner's
bytes with exactly one substitution, the package name (``NVATTEST_RENAME``: its imports and the
policy's package-data lookup); ``jwks.py``, ``spdm.py``, ``chain.py`` and the policy documents name
no package and are equal byte for byte. Of ``environment.py`` only ``MisconfiguredError``, the one
name ``policy.py`` imports from it, is copied (``CHUTES_API_NVATTEST_CLASSES``): the copy holds a
fixed header and that class's source exactly.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (owner-relative glob or path, our path). A glob must match exactly one file.
SEK8S_COPIES = [
    ("src/*/chutes_sandbox_common/sandbox_egress_plan.py", "src/chutes_sandboxes/egress_plan.py"),
    (
        "tests/fixtures/sandbox_egress_plan_v1.json",
        "tests/fixtures/shared/sandbox_egress_plan_v1.json",
    ),
    # The sandbox runtime's shared module (session v2, records v2, validators, content functions,
    # j2_map, crosscheck, the release envelope, check_bundle) for the runner.
    (
        "src/chutes-sandbox-common/chutes_sandbox_common/sandbox_session.py",
        "runners/chutes_sandboxes_runner/sandbox_session.py",
    ),
    # The same module in the client package, for the evidence
    # reader that `python -m chutes_sandboxes.verify` wraps (chutes_sandboxes.evidence only).
    (
        "src/chutes-sandbox-common/chutes_sandbox_common/sandbox_session.py",
        "src/chutes_sandboxes/sandbox_session.py",
    ),
    # Since client 0.4.0: the shared-VM vectors (member sessions, the ledger
    # corpus, co-tenancy cases and the J14 run views over run spec v3), which the verifier's
    # tests read (tests/unit/test_verify_shared.py: the run bundles of R6).
    ("tests/fixtures/sandbox_member_v1.json", "tests/fixtures/shared/sandbox_member_v1.json"),
    # Shared module revision 2: the sandbox runtime's shared OpenShell compiler (the fence, plan v2,
    # hosted-policy-v1 and the run-relay profiles) beside our egress plan copy, which it imports as
    # ``egress_plan``; the package's one compiler (the client's earlier ``openshell_policy.py`` is
    # retired; the name stays as the copy's). Its shared vectors run against it.
    (
        "src/chutes-sandbox-common/chutes_sandbox_common/openshell_policy.py",
        "src/chutes_sandboxes/shared_openshell_policy.py",
    ),
    (
        "tests/fixtures/sandbox_openshell_compiler_v1.json",
        "tests/fixtures/shared/sandbox_openshell_compiler_v1.json",
    ),
    # Shared module revision 4.1: the sandbox runtime's I7 vectors of the one-GPU Blackwell
    # form (synthetic, one per model), which tests/unit/test_e2ee_spt.py runs against the module
    # copies and nras.
    ("tests/fixtures/sandbox_gpu_spt_v1.json", "tests/fixtures/shared/sandbox_gpu_spt_v1.json"),
]
# (owner-relative directory, our directory): every file below, compared as a set and byte for byte.
SEK8S_TREES = [
    # The SL-19 intake lines, release-envelope vectors, golden trials and runs and the mutation
    # corpus, run against the copy by scripts/check.sh.
    ("tests/fixtures/sandbox_runner_v1", "tests/fixtures/shared/sandbox_runner_v1"),
    # The same corpus with v3 sessions and records and run spec
    # v2, plus J12's goldens and mutations, run against the copy by tests/unit/test_runner_corpus.
    ("tests/fixtures/sandbox_runner_v3", "tests/fixtures/shared/sandbox_runner_v3"),
]
CHUTES_API_COPIES = [
    ("api/sandbox/contract/openapi.json", "tests/fixtures/api/openapi.json"),
    ("api/sandbox/contract/error-codes.json", "tests/fixtures/api/error-codes.json"),
    # The sandbox API's idempotent method/path list, beside its OpenAPI pair. The client reads this
    # copy at run time (package data), so it ships inside chutes_sandboxes.
    (
        "api/sandbox/contract/edge-retry-routes.json",
        "src/chutes_sandboxes/contracts/edge-retry-routes.json",
    ),
]
# chutes-api nv-attest's appraisal (module docstring), as of f49d4de4 (the SDK-free verify_token up
# to the pinned NRAS anchors, policy v3 52db81ae with its ppcie-per-gpu mode) and of its later
# revision with policy v4, which judges the versioned report layout in claims 4.0. Compared and
# synced with NVATTEST_RENAME applied to the owner's bytes.
NVATTEST_OWNER = "nv-attest/chutes_nvattest"
NVATTEST_COPY = "src/chutes_sandboxes/e2ee/nvattest"
NVATTEST_RENAME = (b"chutes_nvattest", b"chutes_sandboxes.e2ee.nvattest")
CHUTES_API_NVATTEST_COPIES = [
    (f"{NVATTEST_OWNER}/{name}", f"{NVATTEST_COPY}/{name}")
    for name in (
        "jwks.py",
        "policy.py",
        "policy/gpu_claims_v3.json",
        "policy/gpu_claims_v4.json",
        "spdm.py",
        "chain.py",
        "topology.py",
    )
]
# (owner file, class name, our file): the copy is NVATTEST_CLASS_HEADER and the class's source.
CHUTES_API_NVATTEST_CLASSES = [
    (f"{NVATTEST_OWNER}/environment.py", "MisconfiguredError", f"{NVATTEST_COPY}/environment.py"),
]
NVATTEST_CLASS_HEADER = (
    '"""chutes-api nv-attest ``{owner}``: ``{name}`` only, the one name ``policy.py``\n'
    "imports from it.\n\n"
    "A copy (``tools/sync_shared.py``, ``CHUTES_API_NVATTEST_CLASSES``): never edited here.\n"
    '"""\n\n\n'
)
# Copies whose owner file another package writes in the same batch: until the owner publishes
# it and we hold no copy, the check prints "not published yet" (a later change makes the entry
# required); once either side has it, a missing or differing copy fails.
OPTIONAL_CHUTES_API_COPIES: list[tuple[str, str]] = [
    # The sandbox API's runner build record vector (validated offline by its runner_builds CLI),
    # record v2 (this repository owns the record schema, the sandbox API the vector); the runner
    # record test reads this copy.
    (
        "tests/vectors/sandbox_runner/runner_build_record_v2.json",
        "tests/fixtures/api/runner_builds_v2.json",
    ),
]


def _resolve(owner_root: Path, pattern: str) -> Path | None:
    matches = sorted(owner_root.glob(pattern))
    if len(matches) != 1:
        return None
    return matches[0]


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(
    owner_root: Path,
    copies: list[tuple[str, str]],
    *,
    sync: bool,
    repo: Path,
    optional: bool = False,
) -> int:
    bad = 0
    for pattern, ours in copies:
        theirs = _resolve(owner_root, pattern)
        mine = repo / ours
        if theirs is None and optional and not mine.exists():
            print(f"not published yet at owner: {owner_root}/{pattern}")
            continue
        if theirs is None:
            print(f"MISSING at owner: {owner_root}/{pattern}")
            bad += 1
            continue
        if sync:
            mine.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(theirs, mine)
            print(f"synced {ours} <- {theirs} sha256 {_sha(theirs)}")
            continue
        if not mine.is_file():
            print(f"MISSING copy: {ours}")
            bad += 1
        elif mine.read_bytes() != theirs.read_bytes():
            print(f"DIFFERS: {ours} ({_sha(mine)}) != {theirs} ({_sha(theirs)})")
            bad += 1
        else:
            print(f"equal: {ours} sha256 {_sha(mine)}")
    return 1 if bad else 0


def renamed(owner_bytes: bytes) -> bytes:
    """The owner's bytes as the nv-attest copy holds them (``NVATTEST_RENAME``)."""
    old, new = NVATTEST_RENAME
    if new in owner_bytes:
        raise ValueError("the owner's file already names the copy's package")
    return owner_bytes.replace(old, new)


def class_copy(owner_bytes: bytes, owner: str, name: str) -> bytes:
    """The copy of one class of an owner module: the header and the class's source exactly."""
    text = owner_bytes.decode("utf-8")
    nodes = [
        node
        for node in ast.parse(text).body
        if isinstance(node, ast.ClassDef) and node.name == name
    ]
    if len(nodes) != 1:
        raise ValueError(f"{owner} defines {name} {len(nodes)} times, not once")
    source = ast.get_source_segment(text, nodes[0])
    if source is None:  # pragma: no cover - a parsed node always has its segment
        raise ValueError(f"{owner}: no source for {name}")
    header = NVATTEST_CLASS_HEADER.format(owner=Path(owner).name, name=name)
    return (header + source + "\n").encode("utf-8")


def run_nvattest(owner_root: Path, *, sync: bool, repo: Path) -> int:
    """CHUTES_API_NVATTEST_COPIES and CHUTES_API_NVATTEST_CLASSES (module docstring)."""
    expected: list[tuple[str, str, str, bytes | None]] = []
    for pattern, ours in CHUTES_API_NVATTEST_COPIES:
        theirs = owner_root / pattern
        want = renamed(theirs.read_bytes()) if theirs.is_file() else None
        expected.append((pattern, ours, "the owner's, renamed", want))
    for pattern, name, ours in CHUTES_API_NVATTEST_CLASSES:
        theirs = owner_root / pattern
        want = class_copy(theirs.read_bytes(), pattern, name) if theirs.is_file() else None
        expected.append((pattern, ours, f"the owner's {name}", want))
    bad = 0
    for pattern, ours, how, want in expected:
        mine = repo / ours
        if want is None:
            print(f"MISSING at owner: {owner_root}/{pattern}")
            bad += 1
            continue
        digest = hashlib.sha256(want).hexdigest()
        if sync:
            mine.parent.mkdir(parents=True, exist_ok=True)
            mine.write_bytes(want)
            print(f"synced {ours} <- {owner_root}/{pattern} ({how}) sha256 {digest}")
        elif not mine.is_file():
            print(f"MISSING copy: {ours}")
            bad += 1
        elif mine.read_bytes() != want:
            print(f"DIFFERS: {ours} ({_sha(mine)}) != {owner_root}/{pattern} ({how}, {digest})")
            bad += 1
        else:
            print(f"equal: {ours} sha256 {digest} ({how})")
    return 1 if bad else 0


def _files(directory: Path) -> dict[str, Path]:
    return {
        path.relative_to(directory).as_posix(): path
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def _tree_sha(files: dict[str, Path]) -> str:
    digest = hashlib.sha256()
    for rel, path in sorted(files.items()):
        digest.update(f"{rel}\0{_sha(path)}\n".encode())
    return digest.hexdigest()


def run_trees(owner_root: Path, trees: list[tuple[str, str]], *, sync: bool, repo: Path) -> int:
    bad = 0
    for theirs_dir, ours_dir in trees:
        source = owner_root / theirs_dir
        theirs = _files(source) if source.is_dir() else {}
        if not theirs:
            print(f"MISSING at owner: {owner_root}/{theirs_dir}/")
            bad += 1
            continue
        target = repo / ours_dir
        if sync:
            if target.exists():
                shutil.rmtree(target)
            for rel, path in theirs.items():
                (target / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target / rel)
            print(f"synced {ours_dir}/ <- {source}/ ({len(theirs)} files, {_tree_sha(theirs)})")
            continue
        mine = _files(target) if target.is_dir() else {}
        problems = 0
        for rel in sorted(set(theirs) | set(mine)):
            if rel not in mine:
                print(f"MISSING copy: {ours_dir}/{rel}")
                problems += 1
            elif rel not in theirs:
                print(f"EXTRA copy (not at owner): {ours_dir}/{rel}")
                problems += 1
            elif mine[rel].read_bytes() != theirs[rel].read_bytes():
                print(f"DIFFERS: {ours_dir}/{rel} ({_sha(mine[rel])}) != {theirs[rel]}")
                problems += 1
        if problems:
            bad += 1
        else:
            print(f"equal: {ours_dir}/ ({len(mine)} files, tree sha256 {_tree_sha(mine)})")
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--sync", action="store_true")
    ap.add_argument("--sek8s")
    ap.add_argument("--chutes-api")
    ap.add_argument("--repo-root", default=str(ROOT))
    args = ap.parse_args(argv)
    if not args.sek8s and not args.chutes_api:
        ap.error("give --sek8s and/or --chutes-api")
    repo = Path(args.repo_root)
    rc = 0
    if args.sek8s:
        rc |= run(Path(args.sek8s), SEK8S_COPIES, sync=args.sync, repo=repo)
        rc |= run_trees(Path(args.sek8s), SEK8S_TREES, sync=args.sync, repo=repo)
    if args.chutes_api:
        rc |= run(Path(args.chutes_api), CHUTES_API_COPIES, sync=args.sync, repo=repo)
        rc |= run(
            Path(args.chutes_api),
            OPTIONAL_CHUTES_API_COPIES,
            sync=args.sync,
            repo=repo,
            optional=True,
        )
        rc |= run_nvattest(Path(args.chutes_api), sync=args.sync, repo=repo)
    return rc


if __name__ == "__main__":
    sys.exit(main())
