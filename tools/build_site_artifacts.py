"""Write dist/site-artifacts/ (SL-15): MANIFEST.json, INTEGRATE.md and the ``chutes_sandboxes``
wheel. Two builds of one commit are byte-identical. ``--check DIR`` checks an artifact directory.
The task list is not an artifact: the site serves the signed catalog that ``catalog/generate.py``
generates, and ``catalog/sets.json`` is the earlier development stack's list (README).

The wheel (SL-15 as amended) holds only ``chutes_sandboxes``: the commit is exported
(``git archive``) into a temporary directory, the export's wheel target is narrowed to
``src/chutes_sandboxes`` (the only change made), and ``uv build --wheel`` runs with
``SOURCE_DATE_EPOCH`` = the commit time of the last commit touching the packaged paths and the
exactly pinned backend of ``tools/build-constraints.txt`` (hashes required), so builds of one
commit are byte-identical whenever they run. ``--find-links DIR`` builds offline from a local
wheelhouse of those pins.

    uv run --project envs/harbor python tools/build_site_artifacts.py --out dist/site-artifacts/
    uv run --project envs/harbor python tools/build_site_artifacts.py --check dist/site-artifacts/
"""

from __future__ import annotations

import argparse
import email.parser
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# v2: the artifacts are INTEGRATE.md and the wheel (v1 also carried a copy of catalog/sets.json).
SCHEMA = "chutes.sandbox-site-artifacts.v2"
ORDER = [
    "INTEGRATE.md",
]
# The wheel holds only the client package; these paths decide its bytes.
PACKAGE = "chutes_sandboxes"
WHEEL_PACKAGES = ["src/chutes_sandboxes"]
# README.md is the wheel's long description (pyproject's readme).
PACKAGED_PATHS = (
    "src/chutes_sandboxes",
    "pyproject.toml",
    "LICENSE",
    "LICENSE-PolyForm-Shield-1.0.0",
    "README.md",
)
CONSTRAINTS = "tools/build-constraints.txt"
_PACKAGES_LINE = re.compile(r"(?m)^(\[tool\.hatch\.build\.targets\.wheel\]\npackages = )\[[^\]]*\]")


def _commit(root: Path, allow_dirty: bool) -> str:
    head = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    dirty = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if dirty and not allow_dirty:
        raise SystemExit("refusing to build artifacts from a dirty tree (commit them first)")
    return head


def project(root: Path = ROOT) -> dict:
    return tomllib.loads((root / "pyproject.toml").read_text())["project"]


def wheel_path(version: str) -> str:
    """The wheel's artifact path, ``wheel/chutes_sandboxes-<version>-py3-none-any.whl``."""
    return f"wheel/{PACKAGE}-{version}-py3-none-any.whl"


def artifact_order(version: str) -> list[str]:
    return [*ORDER, wheel_path(version)]


def source_date_epoch(repo: Path, commit: str) -> int:
    """The commit time of the last commit (up to ``commit``) touching the packaged paths."""
    out = subprocess.run(
        ["git", "-C", str(repo), "log", "-1", "--format=%ct", commit, "--", *PACKAGED_PATHS],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if not out:
        raise SystemExit(f"refusing to build the wheel: no commit touches {PACKAGED_PATHS}")
    return int(out)


def wheel_only_pyproject(text: str) -> str:
    """``pyproject.toml`` with the wheel target narrowed to ``src/chutes_sandboxes``; refused
    unless that is the only change (the repository keeps all three packages for its envs)."""
    narrowed = _PACKAGES_LINE.sub(lambda m: m.group(1) + json.dumps(WHEEL_PACKAGES), text, 1)
    before, after = tomllib.loads(text), tomllib.loads(narrowed)
    try:
        before["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] = WHEEL_PACKAGES
    except (KeyError, TypeError):
        raise SystemExit("refusing to build the wheel: no wheel target in pyproject.toml") from None
    if before != after:
        raise SystemExit(
            "refusing to build the wheel: the export may differ only in the wheel's packages"
        )
    return narrowed


def build_wheel(
    repo: Path,
    commit: str,
    out_dir: Path,
    *,
    find_links: Path | None = None,
    cache_dir: Path | None = None,
) -> Path:
    """Build the ``chutes_sandboxes`` wheel of ``commit`` into ``out_dir``."""
    uv = shutil.which("uv")
    if uv is None:
        raise SystemExit("refusing to build the wheel: uv is not on PATH")
    epoch = source_date_epoch(repo, commit)
    archive = subprocess.run(
        ["git", "-C", str(repo), "archive", "--format=tar", commit],
        capture_output=True,
        check=True,
    ).stdout
    with tempfile.TemporaryDirectory(prefix="chutes-wheel-") as tmp:
        export, built = Path(tmp) / "export", Path(tmp) / "built"
        export.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(export, filter="data")
        pyproject = export / "pyproject.toml"
        pyproject.write_text(wheel_only_pyproject(pyproject.read_text()))
        version = project(export)["version"]
        argv = [uv, "build", "--wheel", "--no-config", "--out-dir", str(built)]
        argv += ["--build-constraints", str(export / CONSTRAINTS), "--require-hashes"]
        if find_links is not None:
            argv += ["--offline", "--no-index", "--find-links", str(find_links)]
        if cache_dir is not None:
            argv += ["--cache-dir", str(cache_dir)]
        argv.append(str(export))
        env = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch))
        proc = subprocess.run(argv, env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            raise SystemExit(f"uv build failed ({proc.returncode}): {proc.stderr[-2000:]}")
        name = Path(wheel_path(version)).name
        out_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(built / name, out_dir / name)
    return out_dir / name


_REQUIREMENT = re.compile(r"([A-Za-z0-9._-]+)(.*)")


def _backend_form(requirement: str) -> str:
    """A pyproject.toml requirement (a name and specifiers, no marker) as the pinned backend writes
    it: its specifiers sorted (``cryptography>=50.0.2,<51`` is ``cryptography<51,>=50.0.2``)."""
    match = _REQUIREMENT.fullmatch(requirement.replace(" ", ""))
    if match is None or any(c in requirement for c in "[;@"):
        return requirement  # extras, markers and URLs are written as given
    name, specifiers = match.groups()
    return name + ",".join(sorted(specifiers.split(",")))


def requires_dist(expected: dict) -> list[str]:
    """The ``Requires-Dist`` lines pyproject.toml's dependencies and extras give (client 0.3.9:
    the ``verify`` extra, chutes-attest, dcap-qvl and a cryptography range for ``python -m
    chutes_sandboxes.verify``), as the pinned backend writes them."""
    lines = [_backend_form(requirement) for requirement in expected["dependencies"]]
    for extra, requirements in sorted((expected.get("optional-dependencies") or {}).items()):
        lines += [
            f"{_backend_form(requirement)}; extra == '{extra}'" for requirement in requirements
        ]
    return lines


def check_wheel(data: bytes, expected: dict) -> list[str]:
    """The wheel holds only ``chutes_sandboxes/`` and its ``.dist-info``, names the package's
    metadata (name, version, Requires-Python, dependencies, license MIT and its file) and has no
    member that would unpack outside its directory."""
    problems: list[str] = []
    version = expected["version"]
    dist_info = f"{PACKAGE}-{version}.dist-info/"
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return ["wheel: not a zip archive"]
    names = archive.namelist()
    others = [n for n in names if not n.startswith((f"{PACKAGE}/", dist_info))]
    if others:
        problems.append(f"wheel: files outside {PACKAGE}/ and its .dist-info: {others[:5]}")
    try:
        metadata = email.parser.Parser().parsestr(archive.read(dist_info + "METADATA").decode())
    except KeyError:
        return [*problems, "wheel: no METADATA"]
    want = {
        "Name": expected["name"],
        "Version": version,
        "License-Expression": expected.get("license"),
    }
    for field, value in want.items():
        if metadata.get(field) != value:
            problems.append(f"wheel: METADATA {field} {metadata.get(field)!r} != {value!r}")
    specifier = metadata.get("Requires-Python") or ""
    if sorted(specifier.split(",")) != sorted(expected["requires-python"].split(",")):
        problems.append(f"wheel: Requires-Python {specifier!r} != {expected['requires-python']!r}")
    if sorted(metadata.get_all("Requires-Dist") or []) != sorted(requires_dist(expected)):
        problems.append(
            "wheel: Requires-Dist differs from pyproject.toml's dependencies and extras"
        )
    extras = sorted(expected.get("optional-dependencies") or {})
    if sorted(metadata.get_all("Provides-Extra") or []) != extras:
        problems.append(f"wheel: Provides-Extra differs from pyproject.toml's extras {extras}")
    files = expected.get("license-files") or []
    if sorted(metadata.get_all("License-File") or []) != sorted(files) or not all(
        f"{dist_info}licenses/{name}" in names for name in files
    ):
        problems.append("wheel: the license file is not carried")
    root = Path("/wheel-root")
    for name in names:
        if not (root / name).resolve().is_relative_to(root):
            return [*problems, f"wheel: member escapes: {name}"]
    return problems


def build(out: Path, *, commit: str, wheel: Path) -> dict:
    version = project()["version"]
    if wheel.name != Path(wheel_path(version)).name:
        raise SystemExit(f"refusing to build: {wheel.name} is not version {version}'s wheel")
    files = {
        "INTEGRATE.md": (ROOT / "docs/INTEGRATE.md").read_bytes(),
        wheel_path(version): wheel.read_bytes(),
    }
    if out.exists():
        shutil.rmtree(out)
    order = artifact_order(version)
    for rel in order:
        path = out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(files[rel])
    manifest = {
        "schema": SCHEMA,
        "commit": commit,
        "artifacts": [
            {"path": rel, "sha256": hashlib.sha256(files[rel]).hexdigest()} for rel in order
        ],
    }
    (out / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def check(directory: Path) -> list[str]:
    """The artifact check: hashes equal the manifest and INTEGRATE.md's first section is step 1; and
    the wheel is this checkout's version with only ``chutes_sandboxes``."""
    problems: list[str] = []
    manifest = json.loads((directory / "MANIFEST.json").read_text())
    if manifest.get("schema") != SCHEMA:
        problems.append("MANIFEST.json: wrong schema")
    expected = project()
    order = artifact_order(expected["version"])
    listed = {a["path"]: a["sha256"] for a in manifest.get("artifacts", [])}
    if set(listed) != set(order):
        problems.append(f"MANIFEST.json: artifact set {sorted(listed)} != {sorted(order)}")
    for rel, digest in listed.items():
        path = directory / rel
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            problems.append(f"{rel}: sha256 differs from MANIFEST.json")
    wheel = directory / wheel_path(expected["version"])
    if wheel.is_file():
        problems += check_wheel(wheel.read_bytes(), expected)
    text = (directory / "INTEGRATE.md").read_text()
    first = text.split("\n## ", 1)[1] if "\n## " in text else ""
    if not first.lower().startswith("1. step 1"):
        problems.append("INTEGRATE.md: the first section must be step 1")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--check")
    ap.add_argument("--commit")
    ap.add_argument("--allow-dirty", action="store_true")
    ap.add_argument("--find-links", help="build the wheel offline from this local wheelhouse")
    args = ap.parse_args(argv)
    if args.out:
        commit = args.commit or _commit(ROOT, args.allow_dirty)
        find_links = Path(args.find_links) if args.find_links else None
        with tempfile.TemporaryDirectory(prefix="chutes-wheel-out-") as tmp:
            wheel = build_wheel(ROOT, commit, Path(tmp), find_links=find_links)
            build(Path(args.out), commit=commit, wheel=wheel)
    if args.check:
        problems = check(Path(args.check))
        for problem in problems:
            print(problem)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
