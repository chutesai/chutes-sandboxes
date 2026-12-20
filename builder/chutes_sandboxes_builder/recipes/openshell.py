"""The ``openshell_ready`` variant (recipe ``openshell_ready.terminal_bench``, version 1): a task's
agent_ready image made fit for a hosted OpenShell agent sandbox (``hosted-policy-v1``), with the pinned
agent CLIs at their pinned paths. Terminal-Bench 2.0 and 2.1 (``SETS``), each with its own CLI
pins (``AGENT_CLIS``).

What OpenShell (v0.1.10) requires of the workload image:

- **The policy identity 1000:1000.** ``hosted-policy-v1`` runs the workload as uid and gid 1000
  (``chutes_sandboxes.shared_openshell_policy``: ``AGENT_UID``, ``AGENT_GID``,
  ``process.run_as_user``). The image gets a passwd and a group entry for them, named ``agent``,
  only when it has none (tools that look the user up find one); the uid's home is the WorkingDir
  (an existing entry keeps its name, group and shell), which OpenShell makes the identity's home
  anyway.
- **The WorkingDir usable by that identity.** Before the workload starts, the supervisor walks the
  image's configuration ``WorkingDir`` as 1000:1000: every component must exist, be a directory and
  not a symlink, and be traversable; the last must take a new file (``O_TMPFILE``, else an exclusive
  create). A failure exits 78 ("image workspace validation failed") and the sandbox never starts. So
  the overlay refuses a symlink anywhere in the path, creates the path if it is missing, makes each
  parent traversable (``o+x``) and gives the WorkingDir to 1000:1000 (``chown -hR``: a link inside
  is changed itself, never its target; a regular file under the WorkingDir with more than one link is
  first replaced by a copy of itself, so no inode outside the WorkingDir changes owner). A WorkingDir
  of ``""`` or ``/`` (OpenShell's managed ``/sandbox``, without the task's tree), ``/sandbox`` or
  below it, a path that is not normalized, or one that overlaps (either way) a root OpenShell
  reserves is refused before anything is built (``check_workdir``): the OCI runtime's mounts, its
  control roots and the Podman driver's workload control paths, each list as OpenShell v0.1.10
  (152c59d3) defines it.
- **Every policy path present.** Landlock is a hard requirement in ``hosted-policy-v1``: a path the
  policy names that does not exist fails the sandbox. The image paths among them (``IMAGE_PATHS``)
  are created as empty root-owned directories when absent (``/lib64`` or ``/opt`` on a small base);
  ``/proc`` and the devices are the runtime's mounts. ``/tmp`` is mode 1777 (read-write in the
  policy; Codex's ``CODEX_HOME`` is under it).
- **The CLIs.** The set's Claude Code and Codex from their npm tarballs (``AGENT_CLIS``:
  Terminal-Bench 2.0 Claude Code 2.1.327, Terminal-Bench 2.1 Claude Code 2.1.126, Codex 0.169.1
  for both),
  installed as ``npm install -g`` lays them out, without Node (the native executables run on their
  own): each package's tree under ``/usr/local/lib/node_modules``, Claude Code's native executable
  copied over its ``bin/claude.exe`` placeholder (what its ``install.cjs`` does), Codex's platform
  package under its own ``node_modules``. The tarballs come from the batch's agent CLI store
  (``<sha256>.tgz``, ``context_files``), each checked against its pin before the build, and reach the
  build only as a read-only bind-mounted context, in no layer; their names and sha256s are part of
  the recipe's bytes.

An image volume OpenShell's Podman driver refuses (not a normalized absolute path, the root, one
that overlaps a control root or /.openshell either way, or one that is or contains the WorkingDir)
refuses the variant before the build too (``check_volumes``). After the build, two checks refuse the variant
on any failure (``batch``): the **fit check** runs ``FIT_SCRIPT`` as 1000:1000 with networking
disabled in a throwaway container of the built image (the supervisor's walk of the WorkingDir, the
WorkingDir owned by the identity, its exclusive-create probe and the same probe in /tmp, each image
path present, each CLI an executable file), and the image's layers are read for each CLI
executable's final bytes (``image_files``), which must equal the pinned ``binary_sha256``. The build
record's ``openshell`` (``statement``) names the agent_ready digest it was built over, the
WorkingDir, the identity and each CLI with its executable's sha256 and its tarballs' sha256s; the
trusted side reads the same facts from the archive again (``verify_statement``).

The module returns plain text and data; ``recipes.openshell_ready`` builds the ``Overlay``.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shlex
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SETS = ("terminal-bench-2", "terminal-bench-2-1")
VARIANT = "openshell_ready"
RECIPE_ID = "openshell_ready.terminal_bench"
RECIPE_VERSION = 1
# hosted-policy-v1's identity (shared_openshell_policy.AGENT_UID and AGENT_GID; a test holds them equal).
AGENT_UID = 1000
AGENT_GID = 1000
IDENTITY = f"{AGENT_UID}:{AGENT_GID}"
AGENT_NAME = "agent"  # the passwd and group name added when the image has no uid or gid 1000
# hosted-policy-v1's filesystem paths (shared_openshell_policy's template; a test holds them equal).
POLICY_READ_ONLY = (
    "/bin",
    "/dev/urandom",
    "/dev/zero",
    "/etc",
    "/lib",
    "/lib64",
    "/opt",
    "/proc",
    "/sbin",
    "/usr",
)
POLICY_READ_WRITE = ("/dev/null", "/dev/tty", "/tmp")  # noqa: S108 - the image's own /tmp
# The ones the image provides: /proc and the devices are mounted by the runtime.
IMAGE_PATHS = tuple(
    sorted(
        p
        for p in POLICY_READ_ONLY + POLICY_READ_WRITE
        if p != "/proc" and not p.startswith("/dev/")
    )
)
# The roots OpenShell v0.1.10 (152c59d3) reserves, each list verbatim from its source; a WorkingDir that
# overlaps one either way (driver_mounts.rs:243-245 paths_overlap) is refused by
# resolve_oci_workspace_root (crates/openshell-core/src/driver_mounts.rs:108-121, called by the
# Podman driver, crates/openshell-driver-podman/src/container.rs:243-248, and by the supervisor,
# crates/openshell-sandbox/src/process.rs:1065-1078). A test holds them equal to a frozen vector of
# those lines (tests/fixtures/openshell_reserved_paths.json).
# crates/openshell-core/src/container_paths.rs:26 OCI_RUNTIME_MOUNT_ROOTS
OCI_RUNTIME_MOUNT_ROOTS = ("/proc", "/sys", "/dev")
# crates/openshell-core/src/container_paths.rs:11-17 and :32-41 CONTROL_ROOTS
CONTROL_ROOTS = (
    "/opt/openshell",
    "/etc/openshell",
    "/etc/openshell-tls",
    "/run/openshell",
    "/run/openshell-sidecar",
    "/run/netns",
    "/var/run/netns",
)
# crates/openshell-driver-podman/src/container.rs:57-60 PODMAN_WORKLOAD_CONTROL_PATHS (the second is
# SUPERVISOR_CA_RUNTIME_ROOT, crates/openshell-sandbox-backend/src/lib.rs:46)
PODMAN_WORKLOAD_CONTROL_PATHS = ("/.openshell", "/run/openshell-supervisor-ca")
# crates/openshell-core/src/driver_mounts.rs:32 DEFAULT_WORKSPACE_ROOT: refused as a WorkingDir
# (process.rs:1071-1073); the overlay refuses below it too
DEFAULT_WORKSPACE_ROOT = "/sandbox"
# crates/openshell-driver-podman/src/container.rs:1057-1060: an image volume's control paths besides
# CONTROL_ROOTS
PODMAN_VOLUME_CONTROL_PATHS = ("/.openshell",)
RESERVED_PATHS = (
    DEFAULT_WORKSPACE_ROOT,
    *OCI_RUNTIME_MOUNT_ROOTS,
    *CONTROL_ROOTS,
    *PODMAN_WORKLOAD_CONTROL_PATHS,
)
CONTEXT_TARGET = "/opt/chutes/agent-clis"
NODE_MODULES = "/usr/local/lib/node_modules"
MAX_TARBALL_BYTES = 512 * 1024**2
_SHA256 = re.compile(r"[0-9a-f]{64}")
# A normalized absolute path the overlay can name literally: no empty, ``.`` or ``..`` component
# and no character a shell or a passwd line would read otherwise.
_WORKDIR = re.compile(r"(/[A-Za-z0-9_@+-][A-Za-z0-9._@+-]{0,254}){1,32}")


@dataclass(frozen=True)
class Tarball:
    """One npm tarball: its context file name, its sha256, the package it is, and where it goes:
    ``member`` ``None`` extracts the package's tree (``package/`` stripped) into the directory
    ``dest``; otherwise that one member is written to the file ``dest``."""

    name: str
    sha256: str
    package: str
    dest: str
    member: str | None = None


@dataclass(frozen=True)
class AgentCli:
    name: str
    version: str
    binary: str  # shared_openshell_policy.AGENT_BINARIES[name]; a test holds them equal
    binary_sha256: str
    tarballs: tuple[Tarball, ...]


_CLAUDE = f"{NODE_MODULES}/@anthropic-ai/claude-code"
_CODEX = f"{NODE_MODULES}/@openai/codex"
# The runner's pinned versions (chutes_sandboxes_runner.agents). The tarballs are the registry's
# (registry.npmjs.org), each checked there against its sha512 integrity when it was pinned; the
# executables' sha256s are those tarballs' members, as an ``npm install -g`` of the same versions
# installed them.
CLAUDE_CODE_2_1_327 = AgentCli(
    name="claude-code",
    version="2.1.327",
    binary=f"{_CLAUDE}/bin/claude.exe",
    binary_sha256="343c744baa14bfd38286a7cb90871051f04379956da6c5b803a9e66019a76ac9",
    tarballs=(
        Tarball(
            "claude-code-2.1.327.tgz",
            "d8379a092ea36fd8654d78bd883957c1da984d671a30c89ad68b7a66cb650037",
            "@anthropic-ai/claude-code@2.1.327",
            _CLAUDE,
        ),
        Tarball(
            "claude-code-linux-x64-2.1.327.tgz",
            "689e2d16ad7beaeff567cb996b0046db47d33e25e3a3806b169080e6646437bc",
            "@anthropic-ai/claude-code-linux-x64@2.1.327",
            f"{_CLAUDE}/bin/claude.exe",
            "package/claude",
        ),
    ),
)
# Terminal-Bench 2.1's Claude Code: 2.1.126.
CLAUDE_CODE_2_1_126 = AgentCli(
    name="claude-code",
    version="2.1.126",
    binary=f"{_CLAUDE}/bin/claude.exe",
    binary_sha256="fce96968d275161ff65a4c19fc6434efc6973d9f6d35dc3992a2ba0553cac18e",
    tarballs=(
        Tarball(
            "claude-code-2.1.126.tgz",
            "2b773dc4d2f67cf41f84d3327199cbb9db2c291c1877f1c1835686062ffdd4a0",
            "@anthropic-ai/claude-code@2.1.126",
            _CLAUDE,
        ),
        Tarball(
            "claude-code-linux-x64-2.1.126.tgz",
            "7e4a55bdc7a02c0f593a3fbf3cbd384420a0635171f9cdb3dacfb0cfe3ca591f",
            "@anthropic-ai/claude-code-linux-x64@2.1.126",
            f"{_CLAUDE}/bin/claude.exe",
            "package/claude",
        ),
    ),
)
CODEX_0_169_1 = AgentCli(
    name="codex",
    version="0.169.1",
    binary=(
        f"{_CODEX}/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
    ),
    binary_sha256="105102da93472e8641b839554c7713849817943a09f76db3f4ea333fd67ce8b5",
    tarballs=(
        Tarball(
            "codex-0.169.1.tgz",
            "747ac070bea119ca93640055f996d9aacdfb91a5c586205fcbb49f0391019931",
            "@openai/codex@0.169.1",
            _CODEX,
        ),
        Tarball(
            "codex-0.169.1-linux-x64.tgz",
            "4bda4d718be83d1655c77bd73bba17a1e0db732bd5aa04a7095e9ba58115b8a4",
            "@openai/codex@0.169.1-linux-x64",
            f"{_CODEX}/node_modules/@openai/codex-linux-x64",
        ),
    ),
)
# Each set's CLIs, in context order. Terminal-Bench 2.0's are the 0.8.4 pins unchanged (its rules
# bytes and recipe digests stay what they were).
AGENT_CLIS: dict[str, tuple[AgentCli, ...]] = {
    "terminal-bench-2": (CLAUDE_CODE_2_1_327, CODEX_0_169_1),
    "terminal-bench-2-1": (CLAUDE_CODE_2_1_126, CODEX_0_169_1),
}


def agent_clis(set_id: str) -> tuple[AgentCli, ...]:
    """The set's pinned CLIs; ``ValueError`` for a set without an openshell_ready recipe."""
    if set_id not in SETS or set_id not in AGENT_CLIS:
        raise ValueError(f"no openshell_ready recipe for {set_id!r}")
    return AGENT_CLIS[set_id]


def tarballs(set_id: str) -> tuple[Tarball, ...]:
    """Every pinned tarball of the set, in ``AGENT_CLIS`` order (the context's order)."""
    return tuple(t for cli in agent_clis(set_id) for t in cli.tarballs)


def binaries(set_id: str) -> tuple[str, ...]:
    """Each of the set's CLI executable paths."""
    return tuple(cli.binary for cli in agent_clis(set_id))


def check_workdir(value: Any) -> str:
    """The image configuration's ``WorkingDir`` if the overlay can make it the workspace; otherwise
    ``ValueError`` (the variant is refused before anything is built)."""
    if not isinstance(value, str) or value in ("", "/"):
        raise ValueError(
            "the image names no WorkingDir (OpenShell would use its managed /sandbox, "
            "without the task's tree)"
        )
    if not _WORKDIR.fullmatch(value) or posixpath.normpath(value) != value:
        raise ValueError(
            f"WorkingDir {value!r} is not a normalized absolute path the overlay names"
        )
    for reserved in RESERVED_PATHS:
        if _overlap(value, reserved):
            raise ValueError(f"WorkingDir {value!r} overlaps OpenShell's {reserved}")
    return value


def _is_or_under(path: str, parent: str) -> bool:
    """driver_mounts.rs:238-240 path_is_or_under, on normalized absolute paths."""
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _overlap(left: str, right: str) -> bool:
    """driver_mounts.rs:243-245 paths_overlap: either path is the other or contains it."""
    return _is_or_under(left, right) or _is_or_under(right, left)


def _is_control(c: str) -> bool:
    """Rust's ``char::is_control`` (general category Cc)."""
    return ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F


def _normal_target(value: str) -> str | None:
    """driver_mounts.rs:123-153 normalize_absolute_container_path: the normalized path, or ``None``
    where OpenShell refuses it (empty, surrounding whitespace, a control character, not absolute, an
    empty, ``.`` or ``..`` segment before the last, the root). A control character is Rust's
    ``char::is_control``: U+0000-U+001F and U+007F-U+009F."""
    if not value or value != value.strip() or any(_is_control(c) for c in value):
        return None
    if not value.startswith("/"):
        return None
    segments = value.split("/")[1:]
    if any(seg == "" for seg in segments[:-1]) or "." in segments or ".." in segments:
        return None
    normalized = value.rstrip("/")
    return normalized or None


def check_volumes(workdir: str, volumes: Any) -> None:
    """The Podman driver's rule for each image-declared volume (container.rs:249-266 from_inspect;
    :1057-1060 validate_container_mount_target; driver_mounts.rs:86-99 and :183-208): a normalized
    absolute path other than the root, overlapping no control root and not /.openshell either way,
    and not the WorkingDir or a directory containing it (a volume below the WorkingDir is allowed).
    ``ValueError`` names the first that is not."""
    for volume in volumes or {}:
        v = _normal_target(str(volume))
        if v is None:
            raise ValueError(f"the image's volume {str(volume)!r} is not a path OpenShell mounts")
        for reserved in (*CONTROL_ROOTS, *PODMAN_VOLUME_CONTROL_PATHS):
            if _overlap(v, reserved):
                raise ValueError(
                    f"the image's volume {str(volume)!r} overlaps OpenShell's {reserved}"
                )
        if _is_or_under(workdir, v):
            raise ValueError(f"the image's volume {str(volume)!r} masks WorkingDir {workdir!r}")


def _parents(workdir: str) -> list[str]:
    """``/`` and each proper prefix of ``workdir``."""
    parts = workdir.strip("/").split("/")
    return ["/"] + ["/" + "/".join(parts[:i]) for i in range(1, len(parts))]


def context_files(store: Path | None, set_id: str) -> tuple[tuple[str, bytes], ...]:
    """Each of the set's pinned tarballs from the agent CLI store (``<sha256>.tgz``, a regular file read without
    following a link), checked against its pin; ``ValueError`` names the first that is missing or
    differs. The result is the overlay's bind-mounted context, in ``tarballs()`` order."""
    if store is None:
        raise ValueError("no agent CLI store was given")
    files = []
    for tarball in tarballs(set_id):
        path = Path(store) / f"{tarball.sha256}.tgz"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            raise ValueError(
                f"{tarball.name} ({tarball.sha256[:12]}) is not in the store"
            ) from None
        except OSError as exc:
            raise ValueError(f"{tarball.name}: {exc.strerror or exc}") from None
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"{tarball.name}: not a regular file")
            if info.st_size > MAX_TARBALL_BYTES:
                raise ValueError(f"{tarball.name}: over {MAX_TARBALL_BYTES} bytes")
            data = handle.read(MAX_TARBALL_BYTES + 1)
        if len(data) > MAX_TARBALL_BYTES or hashlib.sha256(data).hexdigest() != tarball.sha256:
            raise ValueError(f"{tarball.name}: its bytes are not the pinned sha256")
        files.append((tarball.name, data))
    return tuple(files)


def steps(workdir: str, context: tuple[tuple[str, bytes], ...], set_id: str) -> str:
    """The overlay's one step (a ``RUN`` with the tarballs bind-mounted at ``CONTEXT_TARGET``), run as
    root. ``context`` must hold exactly the pinned tarballs' names, in order (``context_files``)."""
    workdir = check_workdir(workdir)
    if tuple(name for name, _ in context) != tuple(t.name for t in tarballs(set_id)):
        raise ValueError("the openshell_ready context is not the pinned agent CLI tarballs")
    w = shlex.quote(workdir)
    cmds = ["set -eu", f"M={CONTEXT_TARGET}"]
    for cli in agent_clis(set_id):
        for t in cli.tarballs:
            dest = shlex.quote(t.dest)
            if t.member is None:
                cmds += [
                    f"rm -rf {dest}",
                    f"mkdir -p {dest}",
                    f'tar -xzf "$M/{t.name}" -C {dest} --strip-components=1 --no-same-owner',
                    f"chmod -R a+rX,go-w {dest}",
                ]
            else:
                cmds += [
                    f"mkdir -p {shlex.quote(posixpath.dirname(t.dest))}",
                    f'tar -xzOf "$M/{t.name}" {shlex.quote(t.member)} > {dest}',
                ]
        cmds.append(f"chmod 0755 {shlex.quote(cli.binary)}")
    # The identity: a group and a passwd entry for 1000 only when the image has none.
    entry = f"^[^:]*:[^:]*:{AGENT_UID}:"
    cmds += [
        f"if ! grep -q '^[^:]*:[^:]*:{AGENT_GID}:' /etc/group 2>/dev/null; then "
        f"if grep -q '^{AGENT_NAME}:' /etc/group 2>/dev/null; then "
        f"echo 'openshell_ready: the group name {AGENT_NAME} is taken' >&2; exit 1; fi; "
        f"echo '{AGENT_NAME}:x:{AGENT_GID}:' >> /etc/group; fi",
        f"if ! grep -q '{entry}' /etc/passwd 2>/dev/null; then "
        f"if grep -q '^{AGENT_NAME}:' /etc/passwd 2>/dev/null; then "
        f"echo 'openshell_ready: the user name {AGENT_NAME} is taken' >&2; exit 1; fi; "
        f"echo '{AGENT_NAME}:x:{AGENT_UID}:{AGENT_GID}:{AGENT_NAME}:{workdir}:/bin/sh' >> /etc/passwd; "
        "fi",
        # An existing uid 1000 keeps its name, group and shell; its home becomes the WorkingDir.
        "sed -i "
        + shlex.quote(f"s#^\\([^:]*:[^:]*:{AGENT_UID}:[^:]*:[^:]*:\\)[^:]*:#\\1{workdir}:#")
        + " /etc/passwd",
    ]
    # The WorkingDir: no symlink on the way, then created, its parents traversable, owned by 1000.
    for path in [*_parents(workdir)[1:], workdir]:
        p = shlex.quote(path)
        cmds.append(
            f"if [ -L {p} ]; then echo 'openshell_ready: {path} is a symlink' >&2; exit 1; fi"
        )
    cmds += [
        f"mkdir -p {w}",
        "chmod o+x " + " ".join(shlex.quote(p) for p in _parents(workdir)),
        unlink_step(workdir),
        f"chown -hR {IDENTITY} {w}",
        f"chmod u+rwx {w}",
    ]
    # The policy's image paths; /tmp writable by everyone, sticky.
    others = [p for p in IMAGE_PATHS if p != "/tmp"]  # noqa: S108 - the image's own /tmp
    cmds += [
        f'for p in {" ".join(others)}; do [ -e "$p" ] || [ -L "$p" ] || mkdir -m 0755 "$p"; done',
        "[ -e /tmp ] || [ -L /tmp ] || mkdir /tmp",
        "chmod 1777 /tmp",
    ]
    return f"RUN --mount=type=bind,target={CONTEXT_TARGET} " + "; ".join(cmds) + "\n"


def unlink_step(workdir: str) -> str:
    """The hardlink break before the chown: each regular file under the WorkingDir (one filesystem)
    with more than one link is replaced by a copy of itself (``cp -p``: mode, owner and times kept),
    so ``chown -hR`` changes no inode a path outside the WorkingDir shares. The copy's name is
    checked absent first, so ``cp`` never writes into an inode that already exists, and a file that
    cannot be split ends the loop non-zero, which ends find non-zero (POSIX, for ``-exec ... +``) and
    so the build."""
    w = shlex.quote(check_workdir(workdir))
    return f"find {w} -xdev -type f -links +1 -exec sh -c " + shlex.quote(UNLINK_LOOP) + " sh {} +"


# The loop unlink_step runs over each batch of files find names.
UNLINK_LOOP = (
    'for f; do t="$f.chutes-unlink"; '
    '{ [ ! -e "$t" ] && [ ! -L "$t" ]; } || { echo "openshell_ready: $t exists" >&2; exit 1; }; '
    'cp -p "$f" "$t" || exit 1; mv -f "$t" "$f" || exit 1; done'
)


# The fit check, run as 1000:1000 (``fit_argv``: ``sh -c FIT_SCRIPT fit <workdir> <path>... --
# <executable>...``): the supervisor's walk of the WorkingDir (each component a directory, not a
# symlink, traversable), the WorkingDir owned by the identity (user and group), an exclusive-create
# probe in it (process.rs:1016's fallback: a fresh name, checked absent first, created with noclobber,
# so O_EXCL, and removed) and the same probe in /tmp, each image path present, each CLI an executable
# file. Its last line is ``fit-ok``; any failure exits 1 naming the path. Nothing is redirected to
# /dev/null: a failed create's own message goes to stderr.
FIT_SCRIPT = (
    "set -u\n"
    'fail() { echo "fit: $*" >&2; exit 1; }\n'
    "w=$1\n"
    "shift\n"
    '[ -x / ] || fail "/ is not traversable"\n'
    "p=\n"
    "IFS=/\n"
    "set -f\n"
    "for c in ${w#/}; do\n"
    "  p=$p/$c\n"
    '  [ ! -L "$p" ] || fail "$p is a symlink"\n'
    '  [ -d "$p" ] || fail "$p is not a directory"\n'
    '  [ -x "$p" ] || fail "$p is not traversable"\n'
    "done\n"
    "unset IFS\n"
    "set +f\n"
    '{ [ -O "$w" ] && [ -G "$w" ]; } || fail "$w is not owned by the identity"\n'
    'for d in "$w" /tmp; do\n'
    "  f=$d/.chutes-fit-probe\n"
    '  { [ ! -e "$f" ] && [ ! -L "$f" ]; } || fail "$f exists"\n'
    '  (set -C; : > "$f") || fail "$d is not writable"\n'
    '  rm -f "$f" || fail "$f could not be removed"\n'
    "done\n"
    'while [ "$#" -gt 0 ] && [ "$1" != -- ]; do\n'
    '  [ -e "$1" ] || fail "$1 is missing"\n'
    "  shift\n"
    "done\n"
    '[ "$#" -gt 0 ] || fail "no executable list"\n'
    "shift\n"
    'for b in "$@"; do\n'
    '  { [ -f "$b" ] && [ -x "$b" ]; } || fail "$b is not an executable file"\n'
    "done\n"
    "echo fit-ok\n"
)


def fit_argv(workdir: str, set_id: str) -> list[str]:
    """The fit check's command in the container, after ``--``."""
    return [
        "/bin/sh",
        "-c",
        FIT_SCRIPT,
        "fit",
        check_workdir(workdir),
        *IMAGE_PATHS,
        "--",
        *binaries(set_id),
    ]


def rules_bytes(set_id: str) -> bytes:
    """The rules an openshell_ready image is built and checked under, as bytes the recipe covers
    (``batch``): the identity, the image paths, the reserved roots, the fit script and the CLI pins.
    A rule change is a new recipe digest, so a ledger hit never serves an image built under another."""
    rules = {
        "identity": IDENTITY,
        "image_paths": list(IMAGE_PATHS),
        "reserved_paths": list(RESERVED_PATHS),
        "volume_control_paths": [*CONTROL_ROOTS, *PODMAN_VOLUME_CONTROL_PATHS],
        "fit_script_sha256": hashlib.sha256(FIT_SCRIPT.encode()).hexdigest(),
        "agent_clis": [
            {
                "name": c.name,
                "version": c.version,
                "binary": c.binary,
                "binary_sha256": c.binary_sha256,
            }
            for c in agent_clis(set_id)
        ],
    }
    return ("# openshell_ready rules\n# " + json.dumps(rules, sort_keys=True) + "\n").encode()


def _normal(name: str) -> str:
    path = posixpath.normpath("/" + name.replace("\\", "/"))
    while path.startswith("//"):
        path = path[1:]
    return path


def image_files(archive: Path, paths: Iterable[str]) -> dict[str, str | None]:
    """Each path's sha256 in the image the archive holds, after every layer (``None``: absent, or
    not a regular file). A layer's whiteouts (``.wh.<name>``, ``.wh..wh..opq``) remove what the
    layers below put there; a member that is no directory at a path's ancestor removes it too."""
    from chutes_sandboxes_builder import oci  # the archive reader (capped, digest-checked)

    wanted = set(paths)
    state: dict[str, str | None] = dict.fromkeys(wanted)
    for layer in oci.iter_layers(archive):
        found: dict[str, str | None] = {}
        removed: set[str] = set()
        for member in layer:
            path = _normal(member.name)
            parent, base = posixpath.split(path)
            if base == ".wh..wh..opq":
                removed |= {p for p in wanted if p.startswith(parent.rstrip("/") + "/")}
                continue
            if base.startswith(".wh."):
                gone = posixpath.join(parent, base[4:])
                removed |= {p for p in wanted if p == gone or p.startswith(gone + "/")}
                continue
            if not member.isdir():
                for p in wanted:
                    if p.startswith(path + "/"):
                        found[p] = None
            if path in wanted:
                digest = None  # a link, a directory or a device is not the executable's bytes
                if member.isfile():
                    handle = layer.extractfile(member)
                    if handle is not None:
                        h = hashlib.sha256()
                        while chunk := handle.read(1 << 20):
                            h.update(chunk)
                        digest = h.hexdigest()
                found[path] = digest
        for p in removed:
            state[p] = None
        state.update(found)
    return state


def statement(
    agent_ready_digest: str, workdir: str, found: dict[str, str | None], set_id: str
) -> dict[str, Any]:
    """The build record's ``openshell``: ``ValueError`` unless each CLI executable in the image
    (``image_files``) is its pinned bytes."""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", agent_ready_digest or ""):
        raise ValueError("the agent_ready digest is not a sha256 digest")
    clis = []
    for cli in agent_clis(set_id):
        got = found.get(cli.binary)
        if got != cli.binary_sha256:
            raise ValueError(
                f"{cli.name}: the image's {cli.binary} is "
                f"{got[:12] if got else 'absent or not a regular file'}, "
                f"not the pinned {cli.binary_sha256[:12]}"
            )
        clis.append(
            {
                "name": cli.name,
                "version": cli.version,
                "binary": cli.binary,
                "binary_sha256": got,
                "tarballs": [{"name": t.name, "sha256": t.sha256} for t in cli.tarballs],
            }
        )
    return {
        "agent_ready_digest": agent_ready_digest,
        "workdir": check_workdir(workdir),
        "identity": IDENTITY,
        "agent_clis": clis,
    }


def verify_statement(record: dict[str, Any], archive: Path, config: dict[str, Any]) -> None:
    """The trusted side: the record's ``openshell`` must be what the archive shows (its WorkingDir
    from ``config``, each CLI executable's bytes, the pinned tarballs). The agent_ready digest is the
    builder's statement, checked for form only. ``ValueError`` on any difference."""
    set_id = record.get("set_id")
    if set_id not in SETS:
        raise ValueError(f"no openshell_ready image for {set_id!r}")
    stated = record.get("openshell")
    if not isinstance(stated, dict):
        raise ValueError("the record has no openshell statement")
    inner = config.get("config") if isinstance(config, dict) else None
    workdir = inner.get("WorkingDir", "") if isinstance(inner, dict) else ""
    expected = statement(
        str(stated.get("agent_ready_digest", "")),
        workdir,
        image_files(archive, binaries(set_id)),
        set_id,
    )
    if stated != expected:
        raise ValueError("the record's openshell statement is not what the archive holds")
