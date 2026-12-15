"""Repository checks run by scripts/check.sh.

- catalog: catalog/sets.json validates (schema, labels, grading_hosts within
  recommended_allow, no "*"), against the platform-endpoints document inside the sandbox
  runtime's shared fixture ``tests/fixtures/shared/sandbox_egress_plan_v1.json``;
- scope: every "every allowed connection" in docs/INTEGRATE.md is scoped to egress broker
  connections, with step 1 first;
- stackconfig: the only stack-test configuration in ``tests/stack/`` is the placeholder
  ``stack-config.example.toml`` (the real one is an uncommitted local file), and no
  ``tests/stack/*.toml`` names an operator home path (``/home/``);
- license: ``LICENSE`` is the MIT text with exactly the line ``Copyright (c) 2026 Chutes Global
  Corp`` and names every byte copy of the sandbox runtime's files (``tools/sync_shared.py``'s
  lists), which are under the PolyForm Shield License 1.0.0; ``LICENSE-PolyForm-Shield-1.0.0`` is
  that licence's text with the runtime's Required Notice; and ``pyproject.toml`` declares
  ``license = "MIT AND LicenseRef-PolyForm-Shield-1.0.0"`` with both files;
- build: every ``[build-system] requires`` entry is an exact pin (``name==version``), and
  ``tools/build-constraints.txt`` pins each build requirement exactly, with hashes, at the same
  version;
- homepaths: no file of the tree names an operator home path ``/home/<name>``; only a builder
  VM's own account ``/home/builder`` is allowed. Ignored build and cache directories
  (``.gitignore``'s) are not read.

    python tools/check_repo.py [--root DIR] [--only catalog|scope|stackconfig|license|build|homepaths]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


# No operator home path in the tree. A builder VM's own account (``/home/builder``) is not an
# operator's home.
HOME_PATH = re.compile(rb"/home/([A-Za-z0-9_][A-Za-z0-9_.-]*)")
HOME_ALLOWED = {b"builder"}
# .gitignore's directories (never part of the tree), and the worktree's .git file.
IGNORED_NAMES = {
    ".git",
    ".venv",
    "__pycache__",
    ".ruff_cache",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
}


def tree_files(root: Path) -> list[Path]:
    """Every file of the tree under ``root`` outside the ignored directories."""
    found: list[Path] = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_NAMES and not d.endswith(".egg-info")
        )
        for name in sorted(filenames):
            if name not in IGNORED_NAMES and not name.endswith(".pyc"):
                found.append(Path(directory) / name)
    return found


def check_home_paths(root: Path) -> list[str]:
    problems: list[str] = []
    for path in tree_files(root):
        data = path.read_bytes()
        for match in HOME_PATH.finditer(data):
            if match.group(1) in HOME_ALLOWED:
                continue
            line = data.count(b"\n", 0, match.start()) + 1
            rel = path.relative_to(root).as_posix()
            name = match.group(1).decode("utf-8", errors="replace")
            problems.append(f"{rel}:{line}: names an operator home path (/home/{name})")
    return problems


# The catalog check's platform-endpoints document is the one inside the sandbox runtime's
# shared fixture (byte copy, tools/sync_shared.py).
PLATFORM_ENDPOINTS_FIXTURE = "tests/fixtures/shared/sandbox_egress_plan_v1.json"
UNSCOPED = re.compile(r"every allowed connection(?![^.\n]*egress broker connection)", re.I)


def check_integrate_scope(path: Path) -> list[str]:
    problems: list[str] = []
    text = path.read_text()
    for match in UNSCOPED.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        problems.append(
            f"{path.name}:{line}: 'every allowed connection' must be scoped to "
            "egress broker connections"
        )
    sections = re.split(r"^## ", text, flags=re.MULTILINE)[1:]
    if not sections:
        problems.append(f"{path.name}: no sections")
    if sections and not sections[0].lower().startswith("1. step 1"):
        problems.append(f"{path.name}: the first section must be step 1")
    return problems


def check_catalog(root: Path) -> list[str]:
    sys.path.insert(0, str(root / "src"))
    from chutes_sandboxes import egress_plan as ep
    from chutes_sandboxes.catalog import validate_catalog

    try:
        fixture = json.loads((root / PLATFORM_ENDPOINTS_FIXTURE).read_text())
        validate_catalog(
            json.loads((root / "catalog/sets.json").read_text()),
            platform=ep.validate_platform_endpoints(fixture["platform_endpoints"]),
        )
    except Exception as exc:  # noqa: BLE001 - reported, then the check fails
        return [f"catalog/sets.json: {type(exc).__name__}: {exc}"]
    return []


STACK_DIR = "tests/stack"
STACK_EXAMPLE = "stack-config.example.toml"
# Configuration formats a stack-test configuration could be committed in.
STACK_CONFIG_SUFFIXES = (".toml", ".json", ".yaml", ".yml", ".ini", ".cfg", ".env")


def check_stack_configs(root: Path) -> list[str]:
    """A stack configuration other than the example is refused, and so is ``/home/`` in any
    ``tests/stack/*.toml`` (only there)."""
    problems: list[str] = []
    directory = root / STACK_DIR
    if not directory.is_dir():
        return [f"{STACK_DIR}: missing"]
    if not (directory / STACK_EXAMPLE).is_file():
        problems.append(f"{STACK_DIR}/{STACK_EXAMPLE}: missing")
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() in STACK_CONFIG_SUFFIXES and path.name != STACK_EXAMPLE:
            problems.append(f"{rel}: a stack configuration is never committed (use a local file)")
        if path.parent == directory and path.suffix == ".toml" and "/home/" in path.read_text():
            problems.append(f"{rel}: names an operator home path (/home/)")
    return problems


COPYRIGHT = "Copyright (c) 2026 Chutes Global Corp"
MIT_GRANT = "Permission is hereby granted, free of charge, to any person obtaining a copy"


# The sandbox runtime's licence, which its byte copies here keep (chutesai/chutes-sandbox-runtime's
# LICENSE, whole): its first line is the Required Notice the licence asks every copy to carry.
POLYFORM = "LICENSE-PolyForm-Shield-1.0.0"
POLYFORM_NOTICE = "Required Notice: Copyright Chutes Global Corp (https://chutes.ai)"
POLYFORM_TITLE = "# PolyForm Shield License 1.0.0"
POLYFORM_URL = "<https://polyformproject.org/licenses/shield/1.0.0>"
LICENSE_EXPRESSION = "MIT AND LicenseRef-PolyForm-Shield-1.0.0"
LICENSE_FILES = ["LICENSE", POLYFORM]


def runtime_copies() -> list[str]:
    """The paths ``tools/sync_shared.py`` keeps equal to the sandbox runtime's files (a directory
    with a trailing ``/``)."""
    spec = importlib.util.spec_from_file_location(
        "_sync_shared", Path(__file__).resolve().parent / "sync_shared.py"
    )
    assert spec is not None and spec.loader is not None
    sync_shared = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sync_shared)
    return [ours for _owner, ours in sync_shared.SEK8S_COPIES] + [
        ours + "/" for _owner, ours in sync_shared.SEK8S_TREES
    ]


def check_license(root: Path) -> list[str]:
    """The MIT license file, with exactly one copyright line, naming each byte copy of the sandbox
    runtime's files as under the PolyForm Shield License 1.0.0; that licence's file with the
    runtime's Required Notice; and the package metadata that names both."""
    path = root / "LICENSE"
    if not path.is_file():
        return ["LICENSE: missing (the MIT license)"]
    problems: list[str] = []
    text = path.read_text()
    lines = text.splitlines()
    if not lines or lines[0] != "MIT License" or MIT_GRANT not in lines:
        problems.append("LICENSE: not the MIT license text")
    copyrights = [line for line in lines if line.lower().startswith("copyright")]
    if copyrights != [COPYRIGHT]:
        problems.append(f"LICENSE: the copyright line must be exactly {COPYRIGHT!r}")
    flat = " ".join(text.split())
    if f"under the PolyForm Shield License 1.0.0, whose text is in {POLYFORM}" not in flat:
        problems.append(f"LICENSE: does not name the runtime copies' licence ({POLYFORM})")
    named = {token.rstrip(".") for token in re.findall(r"[\w./-]+", flat)}
    missing = [rel for rel in runtime_copies() if rel not in named]
    if missing:
        problems.append(f"LICENSE: does not name the runtime copies {missing}")
    polyform = root / POLYFORM
    if not polyform.is_file():
        problems.append(f"{POLYFORM}: missing (the PolyForm Shield License 1.0.0)")
    else:
        shield = polyform.read_text().splitlines()
        if not shield or shield[0] != POLYFORM_NOTICE:
            problems.append(f"{POLYFORM}: the first line must be {POLYFORM_NOTICE!r}")
        if POLYFORM_TITLE not in shield or POLYFORM_URL not in shield:
            problems.append(f"{POLYFORM}: not the PolyForm Shield License 1.0.0 text")
    project = tomllib.loads((root / "pyproject.toml").read_text()).get("project", {})
    if project.get("license") != LICENSE_EXPRESSION or project.get("license-files") != (
        LICENSE_FILES
    ):
        problems.append(
            f"pyproject.toml: needs license = {LICENSE_EXPRESSION!r} and "
            f"license-files = {LICENSE_FILES!r}"
        )
    return problems


EXACT_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*)$")
BUILD_CONSTRAINTS = "tools/build-constraints.txt"


def _constraint_blocks(text: str) -> list[str]:
    """The requirement entries of a requirements file (continuation lines joined)."""
    joined = re.sub(r"\\\n", " ", text)
    return [line.strip() for line in joined.splitlines() if line.strip() and line[0] != "#"]


def check_build_pins(root: Path) -> list[str]:
    """The wheel's build backend is pinned exactly, and so is everything it pulls."""
    problems: list[str] = []
    requires = tomllib.loads((root / "pyproject.toml").read_text())
    requires = requires.get("build-system", {}).get("requires", [])
    if not requires:
        problems.append("pyproject.toml: [build-system] requires is empty")
    pins = {}
    for entry in requires:
        match = EXACT_PIN.match(entry.replace(" ", ""))
        if match is None:
            problems.append(f"pyproject.toml: build requirement {entry!r} is not an exact pin")
        else:
            pins[match.group(1).lower()] = match.group(2)
    path = root / BUILD_CONSTRAINTS
    if not path.is_file():
        return [*problems, f"{BUILD_CONSTRAINTS}: missing"]
    constrained = {}
    for block in _constraint_blocks(path.read_text()):
        requirement, *options = block.split()
        match = EXACT_PIN.match(requirement)
        if match is None:
            problems.append(f"{BUILD_CONSTRAINTS}: {requirement!r} is not an exact pin")
            continue
        if not any(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", o) for o in options):
            problems.append(f"{BUILD_CONSTRAINTS}: {requirement} has no sha256 hash")
        constrained[match.group(1).lower()] = match.group(2)
    for name, version in pins.items():
        if constrained.get(name) != version:
            problems.append(f"{BUILD_CONSTRAINTS}: {name} is not pinned at {version}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument(
        "--only",
        choices=[
            "catalog",
            "scope",
            "stackconfig",
            "license",
            "build",
            "homepaths",
        ],
    )
    args = ap.parse_args(argv)
    root = Path(args.root)
    problems: list[str] = []
    if args.only in (None, "scope"):
        problems += check_integrate_scope(root / "docs/INTEGRATE.md")
    if args.only in (None, "catalog"):
        problems += check_catalog(root)
    if args.only in (None, "stackconfig"):
        problems += check_stack_configs(root)
    if args.only in (None, "license"):
        problems += check_license(root)
    if args.only in (None, "build"):
        problems += check_build_pins(root)
    if args.only in (None, "homepaths"):
        problems += check_home_paths(root)
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
