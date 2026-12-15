"""Source tree digests (SL-14 ``source.tree_sha256``; the materialized task source).

``tree_sha256`` = sha256 of the canonical JSON list ``[{path, kind, sha256|target, mode}]`` over
the tree, sorted by POSIX path. Regular files carry their content sha256 and whether they are
executable; symlinks carry their target text and must stay inside the tree; directories are
implied. Special files refuse.
"""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Any

from chutes_sandboxes.archives import ArchiveRefused, check_tree_links
from chutes_sandboxes.canonical import canonical_sha256


class TreeError(ValueError):
    pass


def tree_manifest(root: Path) -> list[dict[str, Any]]:
    root = Path(root)
    if not root.is_dir():
        raise TreeError(f"not a directory: {root}")
    try:
        check_tree_links(root)  # No link may lead out of a catalog task
    except ArchiveRefused as exc:
        raise TreeError(str(exc)) from None
    entries: list[dict[str, Any]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames + [d for d in dirnames if (Path(dirpath) / d).is_symlink()]):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode):
                entries.append({"path": rel, "kind": "symlink", "target": os.readlink(path)})
            elif stat.S_ISREG(st.st_mode):
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                entries.append(
                    {
                        "path": rel,
                        "kind": "file",
                        "sha256": digest,
                        "executable": bool(st.st_mode & 0o111),
                    }
                )
            else:
                raise TreeError(f"special file in source tree: {rel}")
    entries.sort(key=lambda e: e["path"])
    return entries


def tree_sha256(root: Path) -> str:
    return canonical_sha256(tree_manifest(root))
