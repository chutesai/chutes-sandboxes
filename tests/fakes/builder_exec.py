"""A local command executor for the build pipeline: git runs for real against a local
repository; buildah is simulated and writes synthetic OCI archives. Digests come from the
batch's registry fetch (tests/fakes/registry.py), never from a command: any other command,
``skopeo inspect`` included, fails.

The image's user is modelled as buildah keeps it: a stage
starts as its FROM image's user (an upstream image's from ``image_users``, a local image's from its
own build), a USER line sets it, and the archive's configuration carries the final one as
``config.User`` (only when it is not root, so a root image's archive is the bytes it always was). A
RUN that calls apt-get while the user is not root fails as buildah does there: exit 100 on apt's
lock.

openshell_ready (recipes/openshell.py): with ``workdirs`` the image's WorkingDir is modelled as its
user is (an upstream image's from ``image_workdirs``, a WORKDIR line sets it) and the archive's
configuration carries it as ``config.WorkingDir``; without it no archive changes. The overlay's
agent CLI step writes what the real step does from the bind-mounted tarballs (each package's files
at its destination, Claude Code's native executable over its placeholder), and the fit check
(``buildah run ... -- /bin/sh -c FIT_SCRIPT``, in a container ``buildah from oci-archive:<archive>``
made) reports ``fit-ok`` or exits ``fit_exit``."""

from __future__ import annotations

import io
import posixpath
import subprocess
import tarfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from chutes_sandboxes_builder.batch import CommandFailed
from chutes_sandboxes_builder.recipes import openshell

from tests.fakes.oci_archive import make_oci_archive


class FakeBuildExecutor:
    def __init__(
        self,
        *,
        leak: bool = False,
        buildah: bool = True,
        preflight_exit: int = 0,
        image_users: dict[str, str] | None = None,
        workdirs: bool = False,
        image_workdirs: dict[str, str] | None = None,
        fit_exit: int = 0,
    ) -> None:
        self.calls: list[list[str]] = []
        # An upstream image's configured user, by the reference a FROM line names (default root).
        self.image_users = dict(image_users or {})
        self.users: dict[str, str] = {}  # local image tag -> its configured user
        self.workdirs = workdirs  # model config.WorkingDir (openshell_ready)
        self.image_workdirs = dict(image_workdirs or {})  # by FROM reference, as image_users
        self.wds: dict[str, str] = {}  # local image tag -> its WorkingDir
        self.fit_exit = fit_exit  # the openshell_ready fit check's exit status
        self.fits: list[list[str]] = []  # each fit check's argv after ``--``
        self.from_archives: list[str] = []  # each archive a container was made from
        self.containerfiles: list[str] = []
        self.images: dict[str, list[dict[str, bytes | None]]] = {}
        self.containers: dict[str, str] = {}  # working container -> image (buildah from)
        self.leak = leak
        self.buildah = buildah
        self.preflight_exit = preflight_exit  # the exit status of `buildah run`
        # The build context an overlay reads only through `RUN --mount=type=bind` (never COPY):
        # tag -> {name: bytes}. Such files are mounted for the build and are in no layer
        # (SWE-bench Pro V2's prefetch patches, for example).
        self.mounted: dict[str, dict[str, bytes]] = {}
        # What a sanitize step prints (``recipes.swebench_sanitize``); a test may blank it.
        self.sanitize_line = (
            'SANITIZE {"base":"' + "8" * 40 + '","base_ts":1,"head":"' + "9" * 40 + '",'
            '"setup_commit":"' + "9" * 40 + '","setup_content":["tox.ini"],'
            '"tags_deleted":2,"refs_deleted":1,'
            '"commits_reachable":40,"package":{"removed":[{"path":"/x","version":"2"}],'
            '"kept":[],"vendored_removed":["/p/_vendor/requests"],"pip_checked":["/p/python"]},'
            '"pip_nonfunctional":[]}'
        )

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> str:
        argv = list(argv)
        self.calls.append(argv)
        if argv[0] == "git":
            proc = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)
            if proc.returncode:
                raise CommandFailed(argv, proc.returncode, proc.stderr)
            return proc.stdout
        if argv[0] == "buildah" and not self.buildah:
            raise CommandFailed(argv, 127, "buildah: command not found")
        if argv[:2] == ["buildah", "build"]:
            file = Path(argv[argv.index("--file") + 1])
            tag = argv[argv.index("--tag") + 1]
            text = file.read_text()
            self.containerfiles.append(text)
            self.users[tag] = self._user(argv, text)
            self.wds[tag] = self._workdir(text)
            context = Path(argv[-1])
            layer: dict[str, bytes | None] = {"etc/os-release": b"ID=debian\n"}
            files = {
                path.relative_to(context).as_posix(): path.read_bytes()
                for path in sorted(context.rglob("*"))
                if path.is_file()
            }
            if "RUN --mount=type=bind" in text and not any(
                line.split()[:1] in (["COPY"], ["ADD"]) for line in text.splitlines()
            ):
                self.mounted[tag] = files
            else:
                for name, data in files.items():
                    layer["app/" + name] = data
            if "tmux" in text:
                layer["usr/bin/tmux"] = b"\x7fELF fake tmux" + b"\0" * 300
            if f"target={openshell.CONTEXT_TARGET} " in text:
                layer.update(_agent_cli_step(files))
            if self.leak:
                layer["tests/test.sh"] = b"#!/bin/bash\necho leaked\n"
            self.images[tag] = [layer]
            if "sanitize.sh" in text:
                # the sanitize step's own summary line, as the real step prints it
                return "STEP 3/3: RUN --mount=type=bind,...\n" + self.sanitize_line + "\nCOMMIT\n"
            return ""
        if argv[:2] == ["buildah", "push"]:
            target = argv[3]
            assert target.startswith("oci-archive:")
            if argv[2] not in self.images:
                raise CommandFailed(argv, 125, f"{argv[2]}: image not known")
            user = self.users.get(argv[2], "")
            config = {"User": user} if user else {}
            if self.workdirs and self.wds.get(argv[2]):
                config["WorkingDir"] = self.wds[argv[2]]
            make_oci_archive(
                Path(target.split(":", 1)[1]),
                self.images[argv[2]],
                config_extra={"config": config} if config else None,
            )
            return ""
        if argv[:2] == ["buildah", "pull"]:
            return "0123456789ab\n"
        if argv[:2] == ["buildah", "tag"]:
            return ""
        if argv[:2] == ["buildah", "from"]:
            image = argv[-1]
            if image.startswith("oci-archive:"):
                # a container from the archive itself (the openshell_ready fit check)
                if not Path(image.split(":", 1)[1]).is_file():
                    raise CommandFailed(argv, 125, f"{image}: no such archive")
                self.from_archives.append(image.split(":", 1)[1])
            elif image not in self.images:
                raise CommandFailed(argv, 125, f"{image}: image not known")
            container = f"{image.rsplit('/', 1)[-1]}-working-container-{len(self.containers)}"
            self.containers[container] = image
            return container + "\n"
        if argv[:2] == ["buildah", "run"]:
            if argv[argv.index("--") - 1] not in self.containers:
                raise CommandFailed(argv, 125, "no such container")
            command = argv[argv.index("--") + 1 :]
            if command[:3] == ["/bin/sh", "-c", openshell.FIT_SCRIPT]:
                self.fits.append(command)
                if self.fit_exit:
                    raise CommandFailed(argv, self.fit_exit, f"fit: {command[4]} is not writable")
                return "fit-ok\n"
            if self.preflight_exit:
                raise CommandFailed(argv, self.preflight_exit, "install failed (fake)")
            return ""
        if argv == ["buildah", "rm", "--all"]:
            self.containers.clear()
            return ""
        if argv[:2] == ["buildah", "rm"] and len(argv) == 3:
            self.containers.pop(argv[2])
            return ""
        if argv == ["buildah", "rmi", "--all", "--force"]:
            self.images.clear()  # a later push of a pruned image fails, as on the VM
            return ""
        raise CommandFailed(argv, 127, f"unexpected command {argv[0]}")

    def _workdir(self, text: str) -> str:
        """The image's final WorkingDir, line by line (FROM, WORKDIR)."""
        wd = ""
        for line in text.splitlines():
            words = line.split()
            if words[:1] == ["FROM"] and len(words) > 1:
                ref = words[1]
                wd = self.image_workdirs.get(ref, self.wds.get(ref.split("@", 1)[0], ""))
            elif words[:1] == ["WORKDIR"] and len(words) > 1:
                wd = posixpath.join(wd or "/", words[1])
        return wd

    def _user(self, argv: list[str], text: str) -> str:
        """The image's final user, line by line (FROM, USER); apt-get as another user than root
        fails the build as on the VM."""
        user = ""
        for line in text.splitlines():
            words = line.split()
            if words[:1] == ["FROM"] and len(words) > 1:
                ref = words[1]
                user = self.image_users.get(ref, self.users.get(ref.split("@", 1)[0], ""))
            elif words[:1] == ["USER"] and len(words) > 1:
                user = words[1]
            elif (
                words[:1] == ["RUN"]
                and "apt-get" in line
                and user.split(":")[0] not in ("", "root", "0")
            ):
                raise CommandFailed(
                    argv,
                    100,
                    "E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)",
                )
        return user


def _agent_cli_step(files: dict[str, bytes]) -> dict[str, bytes | None]:
    """What the openshell_ready step writes from its bind-mounted tarballs (recipes.openshell.steps):
    each package's files under its destination, a ``member`` tarball's one file at its destination."""
    layer: dict[str, bytes | None] = {}
    seen: set[str] = set()
    every = [t for s in openshell.SETS for t in openshell.tarballs(s)]
    for t in (t for t in every if t.name in files and not (t.name in seen or seen.add(t.name))):
        with tarfile.open(fileobj=io.BytesIO(files[t.name]), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                handle = tf.extractfile(member)
                assert handle is not None
                data = handle.read()
                if t.member is not None:
                    if member.name == t.member:
                        layer[t.dest.lstrip("/")] = data
                elif member.name.startswith("package/"):
                    layer[f"{t.dest.lstrip('/')}/{member.name[len('package/') :]}"] = data
    return layer
