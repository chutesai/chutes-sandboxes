# SPDX-License-Identifier: MIT
"""Install AutomationBench at the pin into an ``automationbench-public`` task image (one RUN of the
task's Dockerfile; catalog/bench_automationbench.py copies this file into every task's
``environment/``).

    python3 -I fetch_upstream.py --url <codeload tar.gz of the commit> --tree-sha256 <64 hex> \\
        --dest /opt/ab/upstream

1. Downloads the GitHub source archive of the pinned commit into memory.
2. Verifies the whole repository tree against the pinned digest: the sha256 of the canonical JSON
   list ``[{path, kind, sha256, executable} | {path, kind, target}]`` sorted by path, the same
   digest as ``chutes_sandboxes.tree.tree_sha256`` of a checkout of the commit (directories are
   implied; any other member type refuses).
3. Writes only ``automationbench/`` without ``automationbench/domains/`` (every task's prompt,
   initial state and assertions live there), plus ``LICENSE`` and ``pyproject.toml``, under
   ``--dest``. ``domains/`` is checked in memory and never written, so no layer holds it.
4. Makes the package importable (a ``.pth`` file in site-packages naming ``--dest``) and builds
   ``api_search``'s endpoint index (``automationbench/tools/api/schemas/index.txt``, which
   upstream generates on first use and does not commit) with upstream's own functions.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import sysconfig
import tarfile
import time
import urllib.request
from pathlib import Path, PurePosixPath

KEEP_FILES = ("LICENSE", "pyproject.toml")
PACKAGE = "automationbench/"
EXCLUDED = "automationbench/domains/"


def download(url: str, attempts: int = 4) -> bytes:
    last: Exception | None = None
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 (pinned https URL)
                return response.read()
        except Exception as exc:  # retried, then raised
            last = exc
            time.sleep(2 + 4 * attempt)
    raise SystemExit(f"download failed after {attempts} attempts: {last}")


def read_tree(data: bytes) -> dict[str, dict]:
    """Path (without the archive's top directory) -> entry with its bytes."""
    entries: dict[str, dict] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            parts = PurePosixPath(member.name).parts
            if len(parts) < 2:
                if member.isdir():
                    continue
                raise SystemExit(f"unexpected top-level member {member.name!r}")
            rel = "/".join(parts[1:])
            if ".." in parts or rel.startswith("/"):
                raise SystemExit(f"unsafe member {member.name!r}")
            if member.isdir():
                continue
            if member.issym():
                entries[rel] = {"path": rel, "kind": "symlink", "target": member.linkname}
            elif member.isreg():
                handle = archive.extractfile(member)
                body = handle.read() if handle is not None else b""
                entries[rel] = {
                    "path": rel,
                    "kind": "file",
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "executable": bool(member.mode & 0o111),
                    "data": body,
                }
            else:
                raise SystemExit(f"unsupported member type: {member.name!r}")
    return entries


def tree_digest(entries: dict[str, dict]) -> str:
    manifest = [
        {k: v for k, v in entry.items() if k != "data"} for _, entry in sorted(entries.items())
    ]
    text = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def install(entries: dict[str, dict], dest: Path) -> int:
    written = 0
    for rel, entry in sorted(entries.items()):
        if rel.startswith(EXCLUDED):
            continue
        if not (rel.startswith(PACKAGE) or rel in KEEP_FILES):
            continue
        if entry["kind"] != "file":
            raise SystemExit(f"unexpected link in the package: {rel}")
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(entry["data"])
        target.chmod(0o755 if entry["executable"] else 0o644)
        written += 1
    return written


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--tree-sha256", required=True)
    parser.add_argument("--dest", required=True, type=Path)
    args = parser.parse_args(argv)
    entries = read_tree(download(args.url))
    digest = tree_digest(entries)
    if digest != args.tree_sha256:
        raise SystemExit(f"upstream tree digest {digest} != pinned {args.tree_sha256}")
    if not any(rel.startswith(EXCLUDED) for rel in entries):
        raise SystemExit("the archive has no automationbench/domains/: not the pinned layout")
    written = install(entries, args.dest)
    (Path(sysconfig.get_paths()["purelib"]) / "automationbench_upstream.pth").write_text(
        f"{args.dest}\n"
    )
    sys.path.insert(0, str(args.dest))
    from automationbench.tools.api import search

    lines = search._regenerate_index(search._load_schemas())
    if not search.INDEX_FILE.is_file():
        raise SystemExit("the api_search index was not written")
    print(f"upstream tree {digest} verified; {written} files written; index {len(lines)} endpoints")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
