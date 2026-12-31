"""Executors for the fake API's exec route (test doubles only).

``BwrapExecutor`` runs argv for real, under bubblewrap, with the sandbox's own root directory
mounted at ``/`` (read-only host ``/usr`` on top), no network and a fake root user. It gives
Bash parity (``[[ ]]``, ``source``, ``set -o pipefail``) and lets pinned Harbor and verifiers
code drive real commands without touching the host's absolute paths.

``persistent = True`` keeps processes a command leaves behind alive across execs, as a
real sandbox does: no private pid namespace and no die-with-parent, so a tmux server started by
one exec serves the next ones (Terminus-2's session lifecycle) through its socket in the
sandbox's own ``/tmp``. ``stop_persistent(root)`` ends them.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import signal
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ExecOutcome:
    exit_code: int | None
    signal: int | None
    timed_out: bool
    stdout: bytes
    stderr: bytes
    duration_ms: int
    # sandboxd settled it ``outcome_unknown``: every answer of this exec is the API's 502.
    unknown: bool = False


BWRAP = shutil.which("bwrap")
_TOP_DIRS = (
    "app",
    "tmp",
    "logs",
    "tests",
    "solution",
    "testbed",
    "root",
    "home",
    "opt",
    "var",
    "srv",
    "workspace",
    "installed-agent",
    "etc",
)
# A fake sandbox has no network (bwrap unshares it), so its resolver file is fixed, never the
# host's: WSL replaces /etc/resolv.conf at runtime, and a create that read it mid-swap failed
# with FileNotFoundError. No test depends on the host's name resolution.
RESOLV_CONF = b"# fake sandbox: no network\nnameserver 127.0.0.1\n"


def prepare_root(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for name in _TOP_DIRS:
        (root / name).mkdir(exist_ok=True)
    (root / "tmp").chmod(0o1777)
    etc = root / "etc"
    if not (etc / "resolv.conf").exists():
        (etc / "resolv.conf").write_bytes(RESOLV_CONF)
    for name in ("passwd", "group", "hosts", "nsswitch.conf"):
        src = Path("/etc") / name
        if src.is_file() and not (etc / name).exists():
            # A host file replaced since the check is left out, as if it were never there.
            with contextlib.suppress(FileNotFoundError):
                (etc / name).write_bytes(src.read_bytes())


async def _logged(proc: asyncio.subprocess.Process, log: Path) -> tuple[bytes, bytes]:
    """``communicate``, with each piece copied to ``log`` as it comes."""

    async def copied(stream: asyncio.StreamReader) -> bytes:
        kept = []
        while chunk := await stream.read(1 << 16):
            kept.append(chunk)
            with log.open("ab") as handle:
                handle.write(chunk)
        return b"".join(kept)

    stdout, stderr = await asyncio.gather(copied(proc.stdout), copied(proc.stderr))
    await proc.wait()
    return stdout, stderr


class BwrapExecutor:
    def __init__(self, max_output: int = 16 * 1024 * 1024) -> None:
        if BWRAP is None:
            raise RuntimeError("bubblewrap is required by the fake executor")
        self.max_output = max_output
        # Host directories made visible read-only at the same path (e.g. a Python environment
        # that stands in for a uv script environment); empty by default.
        self.extra_ro_binds: list[str] = []
        self.persistent = False

    def _argv(self, root: Path, argv: list[str], cwd: str | None, env: dict[str, str]) -> list:
        cmd = [
            BWRAP,
            "--bind",
            str(root),
            "/",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/sbin",
            "/sbin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            *(
                ["--unshare-user", "--unshare-ipc", "--unshare-net", "--unshare-uts"]
                if self.persistent
                else ["--unshare-all", "--die-with-parent"]
            ),
            "--uid",
            "0",
            "--gid",
            "0",
            "--clearenv",
        ]
        if Path("/etc/alternatives").is_dir():
            cmd += ["--ro-bind", "/etc/alternatives", "/etc/alternatives"]
        for path in self.extra_ro_binds:
            cmd += ["--ro-bind", path, path]
        base_env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root",
            "LANG": "C.UTF-8",
            # The fake's user namespace maps uid 0 only, so GNU tar running as "root" cannot
            # restore an archive's owners; a real TD can. Test-double accommodation only.
            "TAR_OPTIONS": "--no-same-owner",
        }
        for name, value in {**base_env, **env}.items():
            cmd += ["--setenv", name, value]
        if cwd:
            (root / cwd.lstrip("/")).mkdir(parents=True, exist_ok=True)
            cmd += ["--chdir", cwd]
        else:
            cmd += ["--chdir", "/"]
        return cmd + ["--", *argv]

    def stop_persistent(self, root: Path) -> None:
        """End the long-lived processes of a persistent sandbox (its tmux servers)."""
        import subprocess

        if not self.persistent or not root.is_dir():
            return
        with contextlib.suppress(Exception):
            subprocess.run(
                self._argv(root, ["sh", "-c", "tmux kill-server 2>/dev/null; true"], None, {}),
                capture_output=True,
                timeout=10,
                check=False,
            )

    async def run(
        self,
        root: Path,
        argv: list[str],
        *,
        cwd: str | None,
        env: dict[str, str],
        timeout: float,
        log: Path | None = None,
    ) -> ExecOutcome:
        """``log``: a background process's log file, to which each piece of its output is copied as
        it is read, as sandboxd does."""
        loop = asyncio.get_running_loop()
        start = loop.time()
        proc = await asyncio.create_subprocess_exec(
            *self._argv(root, argv, cwd, env),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        timed_out = False
        reading = proc.communicate() if log is None else _logged(proc, log)
        try:
            stdout, stderr = await asyncio.wait_for(reading, timeout=timeout)
        except TimeoutError:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = await proc.communicate()
        except asyncio.CancelledError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            # Reap the killed process so its transport never outlives the test's loop.
            with contextlib.suppress(BaseException):
                await proc.communicate()
            raise
        code = proc.returncode
        sig = None
        if code is not None and code < 0:
            sig, code = -code, None
        return ExecOutcome(
            exit_code=None if timed_out else code,
            signal=signal.SIGKILL.value if timed_out else sig,
            timed_out=timed_out,
            stdout=stdout,
            stderr=stderr,
            duration_ms=int((loop.time() - start) * 1000),
        )
