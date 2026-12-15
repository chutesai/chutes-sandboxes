"""Three builder fixes: the base's user, the FROM parser and the fedora short name.

1. The base's user: an agent_ready overlay over a base image whose configuration names a user other
   than root (risk-scorer-replay ``USER nobody``, rs-archive-clone ``USER agent``) ran its apt step as
   that user (apt-get exit 100). It now runs as root and restores the base's user last; the user is
   the base archive's configuration ``User``. A root base's overlay keeps its bytes.
2. The FROM parser: a ``from x import y`` line inside a RUN's continuation was read as a FROM
   (tumor-immune-interface: "no digest for 'huggingface_hub'"). Only Dockerfile instructions count
   now, read as the builders' buildah 1.33.7 reads them: only a leading ``# escape=``
   directive, comment and blank lines inside a continuation, and no heredocs: a Dockerfile written
   with a heredoc (vpp-loss-divergence) is refused with that reason.
3. The fedora short name: ``FROM fedora:42`` was pinned as ``fedora@sha256:...``, which buildah's
   short-name alias pulls from registry.fedoraproject.org. A short name whose alias leads elsewhere
   is written fully qualified, as the digest was resolved (docker.io/library/fedora).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest
from chutes_sandboxes_builder import batch as batch_mod
from chutes_sandboxes_builder import oci, recipes
from chutes_sandboxes_builder.batch import BASE_DIGEST_PLACEHOLDER, BatchSpec, run_batch
from chutes_sandboxes_builder.build import BuildInputError, pin_from_lines, recipe_sha256

from chutes_sandboxes.catalog import CANDIDATE_SCHEMA
from chutes_sandboxes.reference import parse
from chutes_sandboxes.tree import tree_sha256
from tests.fakes.builder_exec import FakeBuildExecutor
from tests.fakes.oci_archive import make_oci_archive
from tests.fakes.registry import FakeRegistry

D = "sha256:" + "a" * 64
# New names (build.dockerfile_instructions, the shortnames module, batch.base_user_of) are imported
# inside the tests that use them, after each test's check of the old entry points, so that on the
# base commit each test fails on its own behaviour rather than on one import.
PIN_BASE = "sandbox/tasks/terminal-bench-3/t/base@" + BASE_DIGEST_PLACEHOLDER
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
SEPARATE_TOML = (
    'schema_version = "1.4"\n[verifier]\ntimeout_sec = 600.0\nenvironment_mode = "separate"\n'
    "[agent]\ntimeout_sec = 3600.0\n"
    "[environment]\ncpus = 2\nmemory_mb = 4096\nstorage_mb = 10240\ngpus = 0\n"
)


def _resolver(*names: str):
    """A resolver that knows ``names`` only and records what it was asked."""
    asked: list[str] = []

    def resolve(ref: str) -> str:
        asked.append(ref)
        if ref not in names:
            raise KeyError(ref)
        return D

    return resolve, asked


# ------------------------------------------------------------------------- 2. the FROM parser

VPP_FORM = (  # vpp-loss-divergence's form: an indented Python import inside a RUN heredoc
    "FROM python:3.11-slim\n"
    "RUN python - <<'PYEOF'\n"
    "import torch\n"
    "def f():\n"
    "        try:\n"
    "            from megatron.core import parallel_state\n"
    "        except Exception:\n"
    "            pass\n"
    "FROM not-an-instruction:1\n"
    "PYEOF\n"
    "RUN echo done\n"
)
TBSCI_FORM = (  # tumor-immune-interface's and rolling-shutter-oma's form: a RUN continuation
    "FROM ubuntu:24.04\n"
    'RUN python3 -c "import hashlib, os; \\\n'
    "    from huggingface_hub import snapshot_download; \\\n"
    "    p = snapshot_download('x/y', revision='abc')\"\n"
    'RUN python -c "\\\n'
    "from transformers import AutoModel; \\\n"
    "from huggingface_hub import hf_hub_download; \\\n"
    'print(1)"\n'
)
NO_HEREDOCS = "heredoc: the builders' buildah 1.33.7 has no heredoc support"


def test_lines_inside_a_run_continuation_are_no_from() -> None:
    resolve, asked = _resolver("ubuntu:24.04")
    out = pin_from_lines(TBSCI_FORM, resolve)
    assert asked == ["ubuntu:24.04"]
    assert out == f"FROM ubuntu@{D}\n" + TBSCI_FORM.split("\n", 1)[1]  # every other byte kept
    from chutes_sandboxes_builder.build import dockerfile_instructions

    assert [i.keyword for i in dockerfile_instructions(TBSCI_FORM)] == ["FROM", "RUN", "RUN"]


def test_a_comment_or_blank_line_inside_a_continuation_keeps_it_open() -> None:
    """buildah 1.33.7 skips a comment (indented or not) or a blank line inside a continuation;
    the next line still continues the RUN, so a FROM there is RUN text, not an instruction."""
    text = (
        "FROM python:3\nRUN echo a \\\n# a note\n\n   # indented\n \t\n  FROM b:1\nFROM debian:12\n"
    )
    resolve, asked = _resolver("python:3", "debian:12")
    out = pin_from_lines(text, resolve)
    assert asked == ["python:3", "debian:12"]
    assert "  FROM b:1\n" in out and f"FROM debian@{D}\n" in out
    from chutes_sandboxes_builder.build import dockerfile_instructions

    assert [i.keyword for i in dockerfile_instructions(text)] == ["FROM", "RUN", "FROM"]


@pytest.mark.parametrize(
    "body",
    [
        VPP_FORM.split("\n", 1)[1],  # vpp-loss-divergence: RUN python - <<'PYEOF'
        "RUN <<-EOF\n\tFROM evil:latest\n\tEOF\n",
        'RUN cat <<"EOF" > /x\nFROM evil:latest\nEOF\n',
        "RUN cat <<A <<B\nFROM evil:latest\nA\nB\n",
        "COPY <<EOF /etc/x\nFROM evil:latest\nEOF\n",
        "ADD --chmod=644 <<EOF /etc/x\nFROM evil:latest\nEOF\n",
        "ONBUILD RUN <<EOF\nFROM evil:latest\nEOF\n",
        "RUN 3<<EOF cat <&3\nFROM evil:latest\nEOF\n",
        # a heredoc opened on a continuation line
        "RUN --mount=type=cache,target=/root/.cache \\\n    python - <<'EOF'\nFROM evil:latest\nEOF\n",
        # a quoted terminator that is itself an instruction
        'COPY <<"LABEL stage=second" /its\nFROM evil:latest AS second\nLABEL stage=second\n',
    ],
)
def test_a_heredoc_is_refused_with_the_builders_reason(body) -> None:
    """The builders' buildah reads a heredoc's body lines as instructions, so a
    FROM there would reach it unpinned: a Dockerfile written with a heredoc is refused."""
    resolve, asked = _resolver("python:3", "python:3.11-slim", "debian:12")
    with pytest.raises(BuildInputError, match=NO_HEREDOCS):
        pin_from_lines("FROM python:3\n" + body + "FROM debian:12\n", resolve)
    assert "evil:latest" not in asked


@pytest.mark.parametrize(
    "body",
    [
        # a quoted heredoc word or an accidental apostrophe: the line does not lex, which
        # BuildKit reads as no heredoc; refused all the same, so the FROM after it cannot hide
        'COPY <<"LABEL stage=second" /it\'s\nFROM evil:latest AS second\nLABEL stage=second\n',
        'COPY <<"LABEL stage=second" /x # it\'s\nFROM evil:latest AS second\nLABEL stage=second\n',
        "RUN cat <<EOF # it's\nFROM evil:latest\nEOF\n",
    ],
)
def test_an_unbalanced_quote_on_a_heredoc_line_cannot_hide_a_from(body) -> None:
    resolve, asked = _resolver("python:3", "debian:12")
    with pytest.raises(BuildInputError, match=NO_HEREDOCS):
        pin_from_lines("FROM python:3\n" + body + "FROM debian:12\n", resolve)


@pytest.mark.parametrize(
    "line",
    [
        "RUN cat <<< 'FROM x'\n",  # a here-string opens no heredoc
        "RUN cat << EOF\n",  # no word after <<: no heredoc
        'RUN ["sh", "-c", "cat <<EOF"]\n',  # the JSON (exec) form takes none
        "RUN echo 'a <<EOF'\n",  # quoted: not a heredoc word
        "RUN echo $((1<<3))\n",  # a shift, not a word opening a heredoc
        "ENV X=<<EOF\n",  # only RUN, COPY and ADD take heredocs
    ],
)
def test_lines_that_open_no_heredoc_are_kept_and_the_next_from_pinned(line) -> None:
    text = "FROM python:3\n" + line + "FROM debian:12\n"
    resolve, asked = _resolver("python:3", "debian:12")
    assert pin_from_lines(text, resolve) == f"FROM python@{D}\n{line}FROM debian@{D}\n"
    assert asked == ["python:3", "debian:12"]


def test_a_leading_escape_directive_sets_the_continuation_character() -> None:
    text = (
        "# escape=`\nFROM python:3\nRUN echo a `\n    from x import y\n"
        "RUN echo b \\\nFROM debian:12\n"
    )
    resolve, asked = _resolver("python:3", "debian:12")
    out = pin_from_lines(text, resolve)
    assert asked == ["python:3", "debian:12"]  # with ` as escape, a trailing \ continues nothing
    assert out.endswith(f"RUN echo b \\\nFROM debian@{D}\n")
    # buildah lower-cases the line and takes the first character after "="
    upper = "  #ESCAPE = ` anything\nFROM python:3\nRUN echo a `\n from x import y\n"
    resolve, asked = _resolver("python:3")
    assert pin_from_lines(upper, resolve).startswith(f"  #ESCAPE = ` anything\nFROM python@{D}\n")
    assert asked == ["python:3"]
    with pytest.raises(BuildInputError, match="escape"):
        pin_from_lines("# escape=x\nFROM a\n", lambda r: D)
    with pytest.raises(BuildInputError, match="only one escape"):
        pin_from_lines("# escape=`\n# escape=\\\nFROM a\n", lambda r: D)


@pytest.mark.parametrize("first", ["# syntax=docker/dockerfile:1\n", "# a comment\n", "\n"])
def test_an_escape_directive_after_any_other_line_is_a_comment(first) -> None:
    """buildah 1.33.7 reads ``# escape=`` only before any other line (after
    ``# syntax=`` it is a comment), so ``\\`` stays the escape character and a FROM after a
    backtick-ended line is an instruction, pinned."""
    text = first + "# escape=`\nFROM python:3\nRUN echo a `\nFROM evil:latest\n"
    resolve, asked = _resolver("python:3", "evil:latest")
    out = pin_from_lines(text, resolve)
    assert asked == ["python:3", "evil:latest"]
    assert out.endswith(f"RUN echo a `\nFROM evil@{D}\n")


def test_a_from_continued_over_lines_keeps_its_alias_and_needs_its_reference_first() -> None:
    text = "FROM python:3.12 \\\n    AS build\nRUN make\nFROM build\n"
    resolve, asked = _resolver("python:3.12")
    assert (
        pin_from_lines(text, resolve) == f"FROM python@{D} \\\n    AS build\nRUN make\nFROM build\n"
    )
    assert asked == ["python:3.12"]  # ``build`` is the stage, never resolved
    with pytest.raises(BuildInputError, match="first line"):
        pin_from_lines("FROM \\\n  python:3.12\n", lambda r: D)


def test_line_endings_and_a_byte_order_mark_are_kept() -> None:
    text = '\ufeffFROM python:3\r\nRUN python -c "\\\r\nfrom os import path"\r\nFROM debian:12\r\n'
    resolve, asked = _resolver("python:3", "debian:12")
    out = pin_from_lines(text, resolve)
    assert out == text.replace("python:3", f"python@{D}").replace("debian:12", f"debian@{D}")
    assert asked == ["python:3", "debian:12"]


def _deepswe_table(tmp_path: Path, tag: str, digest: str) -> Path:
    entry = {"docker_image": tag, "digest": digest, "reference": f"{tag}@{digest}"}
    doc = {"sets": {"deepswe-1-1": {"tasks": {"t": {"environment": entry}}}}}
    path = tmp_path / "upstream-images.json"
    path.write_text(json.dumps(doc))
    return path


def test_the_deepswe_one_from_check_counts_instructions_and_refuses_a_heredoc(tmp_path) -> None:
    tag, digest = "public.ecr.aws/example/tasks:t-v1.1", "sha256:" + "7" * 64
    task = tmp_path / "t"
    (task / "tests").mkdir(parents=True)
    table = _deepswe_table(tmp_path, tag, digest)
    dockerfile = task / "tests" / "Dockerfile"
    dockerfile.write_text(f'FROM {tag}\nRUN python -c "\\\nfrom pathlib import Path"\nCOPY a /b\n')
    text = batch_mod.deepswe_verifier_definition(task, "t", table)
    assert text.startswith(f"FROM public.ecr.aws/example/tasks@{digest}\n")
    dockerfile.write_text(f"FROM {tag}\nRUN cat <<EOF\nFROM evil:latest\nEOF\nCOPY a /b\n")
    with pytest.raises(batch_mod.BuildRefused, match=NO_HEREDOCS):
        batch_mod.deepswe_verifier_definition(task, "t", table)


# --------------------------------------------------------------------- 3. the short-name aliases


@pytest.mark.parametrize(
    ("source", "pinned"),
    [
        ("fedora:42", "docker.io/library/fedora"),
        ("centos:7", "docker.io/library/centos"),
        ("opensuse/leap:15.6", "docker.io/opensuse/leap"),
        ("gentoo", "docker.io/library/gentoo"),  # aliased to docker.io/gentoo/stage3
        (f"fedora@{'sha256:' + 'b' * 64}", "docker.io/library/fedora"),
        ("registry.fedoraproject.org/fedora:42", "registry.fedoraproject.org/fedora"),
        ("python:3.12-slim", "python"),  # aliased to its own Docker Hub name: unchanged
        ("ubuntu:24.04", "ubuntu"),
        ("debian:12", "debian"),
        ("mambaorg/micromamba:2", "mambaorg/micromamba"),  # no alias: unchanged
        ("library/fedora:42", "library/fedora"),  # not the alias's short name
    ],
)
def test_a_short_name_aliased_off_docker_hub_is_pinned_fully_qualified(source, pinned) -> None:
    digest = source.split("@", 1)[1] if "@" in source else D
    assert pin_from_lines(f"FROM {source}\n", lambda r: D) == f"FROM {pinned}@{digest}\n"


# The builders' alias table: Ubuntu noble's golang-github-containers-common 0.57.4+ds1-2ubuntu0.2,
# /etc/containers/registries.conf.d/shortnames.conf (sha256 d9d6b59c2b08c7e6038d4f4633b75515209b191c86c9b865be81616883d1915a),
# its 60 aliases entry for entry.
NOBLE_ALIASES = {
    "almalinux": "docker.io/library/almalinux",
    "almalinux-minimal": "docker.io/library/almalinux-minimal",
    "centos": "quay.io/centos/centos",
    "skopeo": "quay.io/skopeo/stable",
    "buildah": "quay.io/buildah/stable",
    "podman": "quay.io/podman/stable",
    "alpine": "docker.io/library/alpine",
    "docker": "docker.io/library/docker",
    "registry": "docker.io/library/registry",
    "hello-world": "docker.io/library/hello-world",
    "swarm": "docker.io/library/swarm",
    "fedora-minimal": "registry.fedoraproject.org/fedora-minimal",
    "fedora": "registry.fedoraproject.org/fedora",
    "opensuse/tumbleweed": "registry.opensuse.org/opensuse/tumbleweed",
    "opensuse/tumbleweed-dnf": "registry.opensuse.org/opensuse/tumbleweed-dnf",
    "opensuse/tumbleweed-microdnf": "registry.opensuse.org/opensuse/tumbleweed-microdnf",
    "opensuse/leap": "registry.opensuse.org/opensuse/leap",
    "opensuse/busybox": "registry.opensuse.org/opensuse/busybox",
    "tumbleweed": "registry.opensuse.org/opensuse/tumbleweed",
    "tumbleweed-dnf": "registry.opensuse.org/opensuse/tumbleweed-dnf",
    "tumbleweed-microdnf": "registry.opensuse.org/opensuse/tumbleweed-microdnf",
    "leap": "registry.opensuse.org/opensuse/leap",
    "leap-dnf": "registry.opensuse.org/opensuse/leap-dnf",
    "leap-microdnf": "registry.opensuse.org/opensuse/leap-microdnf",
    "tw-busybox": "registry.opensuse.org/opensuse/busybox",
    "suse/sle15": "registry.suse.com/suse/sle15",
    "suse/sles12sp5": "registry.suse.com/suse/sles12sp5",
    "suse/sles12sp4": "registry.suse.com/suse/sles12sp4",
    "suse/sles12sp3": "registry.suse.com/suse/sles12sp3",
    "sle15": "registry.suse.com/suse/sle15",
    "sles12sp5": "registry.suse.com/suse/sles12sp5",
    "sles12sp4": "registry.suse.com/suse/sles12sp4",
    "sles12sp3": "registry.suse.com/suse/sles12sp3",
    "rhel": "registry.access.redhat.com/rhel",
    "rhel6": "registry.access.redhat.com/rhel6",
    "rhel7": "registry.access.redhat.com/rhel7",
    "ubi7": "registry.access.redhat.com/ubi7",
    "ubi7-init": "registry.access.redhat.com/ubi7-init",
    "ubi7-minimal": "registry.access.redhat.com/ubi7-minimal",
    "ubi8": "registry.access.redhat.com/ubi8",
    "ubi8-minimal": "registry.access.redhat.com/ubi8-minimal",
    "ubi8-init": "registry.access.redhat.com/ubi8-init",
    "ubi8-micro": "registry.access.redhat.com/ubi8-micro",
    "ubi8/ubi": "registry.access.redhat.com/ubi8/ubi",
    "ubi8/ubi-minimal": "registry.access.redhat.com/ubi8-minimal",
    "ubi8/ubi-init": "registry.access.redhat.com/ubi8-init",
    "ubi8/ubi-micro": "registry.access.redhat.com/ubi8-micro",
    "rockylinux": "docker.io/library/rockylinux",
    "debian": "docker.io/library/debian",
    "kali-bleeding-edge": "docker.io/kalilinux/kali-bleeding-edge",
    "kali-dev": "docker.io/kalilinux/kali-dev",
    "kali-experimental": "docker.io/kalilinux/kali-experimental",
    "kali-last-release": "docker.io/kalilinux/kali-last-release",
    "kali-rolling": "docker.io/kalilinux/kali-rolling",
    "ubuntu": "docker.io/library/ubuntu",
    "oraclelinux": "container-registry.oracle.com/os/oraclelinux",
    "busybox": "docker.io/library/busybox",
    "php": "docker.io/library/php",
    "python": "docker.io/library/python",
    "node": "docker.io/library/node",
}


def test_every_alias_the_builders_read_off_docker_hub_is_qualified() -> None:
    from chutes_sandboxes_builder import shortnames

    off_hub = {n for n, t in NOBLE_ALIASES.items() if parse(n).repository != t}
    assert len(NOBLE_ALIASES) == 60 and len(off_hub) == 46
    for name in off_hub:
        assert shortnames.hub_name(name) == parse(name).repository, name
    for name in (
        set(NOBLE_ALIASES) - off_hub
    ):  # on Docker Hub there: any name written is docker.io's
        assert shortnames.hub_name(name) in (name, parse(name).repository)


def test_hub_name_qualifies_exactly_the_table_entries_that_leave_docker_hub() -> None:
    from chutes_sandboxes_builder import shortnames

    assert len(shortnames.ALIASES) == 135
    moved = {
        name for name, target in shortnames.ALIASES.items() if parse(name).repository != target
    }
    assert len(moved) == 97 and {"fedora", "centos", "rockylinux", "ubi9", "curl"} <= moved
    for name, target in shortnames.ALIASES.items():
        parse(target)
        expected = parse(name).repository if name in moved else name
        assert shortnames.hub_name(name) == expected
    assert shortnames.hub_name("python") == "python"
    assert shortnames.hub_name("docker.io/library/fedora") == "docker.io/library/fedora"


def test_a_declared_docker_image_short_name_is_pinned_fully_qualified() -> None:
    registry = FakeRegistry()
    resolve = batch_mod.DigestResolver(registry.fetch)
    pinned = batch_mod._pinned_reference(resolve, "fedora:42")
    assert pinned.startswith("docker.io/library/fedora@sha256:")
    assert set(registry.heads()) == {"https://registry-1.docker.io/v2/library/fedora/manifests/42"}


# ------------------------------------------------------------------------------ 1. the base's user


def test_the_overlay_runs_as_root_and_restores_the_bases_user() -> None:
    plain = recipes.agent_ready("terminal-bench-3", PIN_BASE)
    head = f"FROM {PIN_BASE}\n"
    for user in ("nobody", "agent", "1000:1000", "mambauser"):
        overlay = recipes.agent_ready("terminal-bench-3", PIN_BASE, "risk-scorer-replay", user)
        assert (overlay.recipe_id, overlay.recipe_version) == ("agent_ready.terminal_bench", 1)
        assert overlay.dockerfile == f"{head}USER 0\n{plain.dockerfile[len(head) :]}USER {user}\n"
    pinned = recipes.agent_ready("terminal-bench-3", PIN_BASE, "cad-model", "agent")
    v2 = recipes.agent_ready("terminal-bench-3", PIN_BASE, "cad-model")
    assert pinned.recipe_version == 2  # the drift-pin lines run as root too, before the restore
    assert pinned.dockerfile == f"{head}USER 0\n{v2.dockerfile[len(head) :]}USER agent\n"
    for set_id in ("terminal-bench-2", "terminal-bench-4", "terminal-bench-science", "deepswe-1-1"):
        overlay = recipes.agent_ready(set_id, PIN_BASE, None, "nobody")
        assert overlay.dockerfile.startswith(f"{head}USER 0\nRUN ")
        assert overlay.dockerfile.endswith("USER nobody\n")


@pytest.mark.parametrize("user", [None, "", "root", "0", "0:0", "root:root", "root:wheel"])
def test_a_base_that_runs_as_root_keeps_the_overlay_bytes(user) -> None:
    for set_id, task in (
        ("terminal-bench-3", "x"),
        ("terminal-bench-3", "cad-model"),
        ("deepswe-1-1", "x"),
    ):
        assert (
            recipes.agent_ready(set_id, PIN_BASE, task, user).bytes
            == recipes.agent_ready(set_id, PIN_BASE, task).bytes
        )
    assert "USER" not in recipes.agent_ready("terminal-bench-3", PIN_BASE, "x", user).dockerfile


@pytest.mark.parametrize("user", ["a b", "nobody\nRUN id", "$USER", "x;y", "-x", "a:b:c"])
def test_a_user_no_user_line_can_carry_is_refused(user) -> None:
    with pytest.raises(ValueError, match="cannot be restored"):
        recipes.agent_ready("terminal-bench-3", PIN_BASE, "x", user)


def test_an_overlay_not_starting_with_its_from_line_is_refused(monkeypatch) -> None:
    """The USER lines go right after the FROM line: an overlay that does not start with it
    cannot be sliced silently."""
    monkeypatch.setattr(
        recipes,
        "_agent_ready",
        lambda set_id, base_ref, task_id=None: recipes.Overlay(
            "agent_ready.terminal_bench", 1, "ARG X=1\n" + f"FROM {base_ref}\nRUN true\n"
        ),
    )
    with pytest.raises(ValueError, match="does not start with its FROM line"):
        recipes.agent_ready("terminal-bench-3", PIN_BASE, "x", "nobody")


def test_the_bases_user_is_read_from_its_archive_configuration(tmp_path) -> None:
    layer = {"etc/os-release": b"ID=debian\n"}
    make_oci_archive(tmp_path / "a.tar", [layer], config_extra={"config": {"User": "nobody"}})
    make_oci_archive(tmp_path / "b.tar", [layer])
    make_oci_archive(tmp_path / "c.tar", [layer], config_extra={"config": {"User": 7}})
    assert "User" not in oci.image_config(tmp_path / "b.tar").get("config", {})
    assert batch_mod.base_user_of(tmp_path / "a.tar") == "nobody"
    assert batch_mod.base_user_of(tmp_path / "b.tar") == ""
    with pytest.raises(oci.OciError, match="User"):
        batch_mod.base_user_of(tmp_path / "c.tar")


def _repo(tmp_path: Path, name: str, env_dockerfile: str) -> tuple[str, str, Path]:
    root = tmp_path / "upstream"
    task = root / "tasks" / name
    (task / "environment").mkdir(parents=True)
    (task / "tests").mkdir()
    (task / "task.toml").write_text(SEPARATE_TOML)
    (task / "environment" / "Dockerfile").write_text(env_dockerfile)
    (task / "tests" / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /tests/\n")
    (task / "tests" / "test.sh").write_text("#!/bin/bash\n" + "echo grading\n" * 30)
    env = dict(os.environ, **GIT_ENV)
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "uploadpack.allowFilter", "true"],
        ["git", "config", "uploadpack.allowAnySHA1InWant", "true"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "tasks"],
    ):
        subprocess.run(cmd, cwd=root, env=env, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()
    return f"file://{root}", commit, task


def _spec(
    tmp_path: Path, set_id: str, url: str, commit: str, task: Path, registry=None
) -> BatchSpec:
    candidate = {
        "schema": CANDIDATE_SCHEMA,
        "sets": [
            {
                "set_id": set_id,
                "harness": "harbor",
                "grading_mode": "separate_verifier",
                "source": {"kind": "git", "repository": url, "commit": commit, "path": "tasks"},
                "recommended_allow": [],
                "tasks": [
                    {
                        "task_id": task.name,
                        "path": f"tasks/{task.name}",
                        "tree_sha256": tree_sha256(task),
                        "tests_tree_sha256": tree_sha256(task / "tests"),
                        "docker_image": None,
                        "images": {"agent_ready": None, "grader_ready": None},
                    }
                ],
            }
        ],
    }
    return BatchSpec(
        batch="b1",
        set_id=set_id,
        tasks=[task.name],
        variants=["agent_ready", "grader_ready"],
        catalog=candidate,
        out_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        ledger_dir=tmp_path / "ledger",
        vm="sbx-tb-1",
        chutes_sandboxes_commit="a" * 40,
        registry=(registry or FakeRegistry()).fetch,
        mirror="198.51.100.10:5002",
        clock=lambda: "2026-12-09T00:00:00Z",
    )


RISK_SCORER_FORM = (  # risk-scorer-replay's shape: a build stage, then a final stage as nobody
    "FROM python:3.12-slim-bookworm AS legacy-builder\n"
    "RUN apt-get update && apt-get install -y gcc\n"
    "FROM python:3.12-slim-bookworm\n"
    "WORKDIR /app\n"
    "ENV PYTHONPATH=/app HOME=/tmp\n"
    "USER nobody\n"
)


def test_a_tb3_base_ending_as_nobody_builds_agent_ready_that_restores_it(tmp_path) -> None:
    url, commit, task = _repo(tmp_path, "risk-scorer-replay", RISK_SCORER_FORM)
    ex = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-3", url, commit, task), ex)
    assert [(o.variant, o.status) for o in outcomes] == [
        ("agent_ready", "built"),
        ("grader_ready", "built"),
    ], [o.message for o in outcomes]
    base_file, overlay_file, _verifier = ex.containerfiles
    expected = recipes.agent_ready(
        "terminal-bench-3",
        f"sandbox/tasks/terminal-bench-3/{task.name}/base@{BASE_DIGEST_PLACEHOLDER}",
        task.name,
        "nobody",
    )
    assert overlay_file.split("\n", 1)[1] == expected.dockerfile.split("\n", 1)[1]
    assert overlay_file.split("\n")[1] == "USER 0" and overlay_file.endswith("USER nobody\n")
    # the agent image's configuration keeps the task's user
    archive = Path(outcomes[0].archive)
    assert oci.image_config(archive)["config"]["User"] == "nobody"
    # the record's recipe covers the USER lines
    record = json.loads(Path(outcomes[0].record).read_text())
    assert record["recipe_sha256"] == recipe_sha256(
        recipe_id="agent_ready.terminal_bench",
        recipe_version=1,
        dockerfile=base_file.encode(),
        overlay=expected.bytes,
        build_args={},
    )
    # build once: the same task again is served from the ledger under that recipe
    again = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-3", url, commit, task), again)
    assert {o.variant: o.status for o in outcomes}["agent_ready"] == "skipped"
    assert not [f for f in again.containerfiles if f.startswith("FROM sandbox/tasks/")]


def test_a_rerun_over_a_non_root_base_prunes_the_base_it_built(tmp_path) -> None:
    """Build once over a base that does not run as root rebuilds the base to read its user; once
    every variant is served from the ledger, that base is pruned."""
    url, commit, task = _repo(tmp_path, "risk-scorer-replay", RISK_SCORER_FORM)
    run_batch(_spec(tmp_path, "terminal-bench-3", url, commit, task), FakeBuildExecutor())
    again = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-3", url, commit, task), again)
    assert [o.status for o in outcomes] == ["skipped", "skipped"]
    assert [c for c in again.calls if c[:2] == ["buildah", "build"]]  # the base, for its user
    assert ["buildah", "rmi", "--all", "--force"] in again.calls and not again.images


def test_a_tb4_upstream_image_running_as_agent_builds_agent_ready(tmp_path, monkeypatch) -> None:
    url, commit, task = _repo(tmp_path, "rs-archive-clone", "FROM ubuntu:24.04\nUSER agent\n")
    repo = "harborframework/terminal-bench"
    entry = {}
    for kind, digit in (("environment", "4"), ("verifier", "5")):
        digest = "sha256:" + digit * 64
        entry[kind] = {"reference": f"{repo}:{task.name}-{kind}@{digest}", "digest": digest}
    images = tmp_path / "upstream-images.json"
    images.write_text(json.dumps({"sets": {"terminal-bench-4": {"tasks": {task.name: entry}}}}))
    monkeypatch.setattr(batch_mod, "UPSTREAM_IMAGES_PATH", images)
    environment = f"{repo}@sha256:" + "4" * 64
    ex = FakeBuildExecutor(image_users={environment: "agent"})
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-4", url, commit, task), ex)
    assert [o.status for o in outcomes] == ["built", "built"], [o.message for o in outcomes]
    base_file, overlay_file = ex.containerfiles[:2]
    assert base_file == f"FROM {environment}\n"
    assert overlay_file.split("\n")[1] == "USER 0" and overlay_file.endswith("USER agent\n")


def test_a_root_base_builds_the_overlay_it_always_did(tmp_path) -> None:
    url, commit, task = _repo(tmp_path, "plain", "FROM python:3.12-slim\nWORKDIR /app\n")
    ex = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-3", url, commit, task), ex)
    assert [o.status for o in outcomes] == ["built", "built"]
    overlay_file = ex.containerfiles[1]
    assert "USER" not in overlay_file
    assert overlay_file.split("\n", 1)[1] == recipes._TMUX_KEEP_LISTS


def test_a_tb3_heredoc_task_is_refused_with_the_builders_reason(tmp_path) -> None:
    """vpp-loss-divergence's form through the batch: refused before any build or HEAD of a body line;
    building it needs a builder whose buildah reads heredocs."""
    url, commit, task = _repo(tmp_path, "vpp-loss-divergence", VPP_FORM)
    registry = FakeRegistry()
    ex = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-3", url, commit, task, registry), ex)
    assert [o.status for o in outcomes] == ["refused", "refused"]
    assert all(NO_HEREDOCS in o.message for o in outcomes), [o.message for o in outcomes]
    assert not [c for c in ex.calls if c[:2] == ["buildah", "build"]]
    assert not [u for u in registry.heads() if "megatron" in u or "not-an-instruction" in u]


def test_a_tbsci_continuation_task_builds_with_one_head(tmp_path) -> None:
    """tumor-immune-interface's form through the batch: the continuation's import lines are RUN
    text; only the real FROM is resolved."""
    url, commit, task = _repo(tmp_path, "tumor-immune-interface", TBSCI_FORM)
    registry = FakeRegistry()
    ex = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-3", url, commit, task, registry), ex)
    assert [o.status for o in outcomes] == ["built", "built"], [o.message for o in outcomes]
    assert ex.containerfiles[0].split("\n", 1)[1] == TBSCI_FORM.split("\n", 1)[1]
    assert not [u for u in registry.heads() if "huggingface" in u or "transformers" in u]


def test_a_base_user_no_user_line_can_carry_refuses_agent_ready_only(tmp_path, monkeypatch) -> None:
    """The base's configured user goes into a USER line; one that cannot (here "x y") refuses
    agent_ready with the reason, and the task's verifier image still builds."""
    url, commit, task = _repo(tmp_path, "odd-user", "FROM ubuntu:24.04\n")
    repo = "harborframework/terminal-bench"
    entry = {}
    for kind, digit in (("environment", "4"), ("verifier", "5")):
        digest = "sha256:" + digit * 64
        entry[kind] = {"reference": f"{repo}:{task.name}-{kind}@{digest}", "digest": digest}
    images = tmp_path / "upstream-images.json"
    images.write_text(json.dumps({"sets": {"terminal-bench-4": {"tasks": {task.name: entry}}}}))
    monkeypatch.setattr(batch_mod, "UPSTREAM_IMAGES_PATH", images)
    ex = FakeBuildExecutor(image_users={f"{repo}@sha256:" + "4" * 64: "x y"})
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-4", url, commit, task), ex)
    status = {o.variant: (o.status, o.message) for o in outcomes}
    assert (
        status["agent_ready"][0] == "refused" and "cannot be restored" in status["agent_ready"][1]
    )
    assert status["grader_ready"][0] == "built"


def test_a_tb3_fedora_base_is_pulled_from_docker_hub(tmp_path) -> None:
    """retro-console-soc's form: ``FROM fedora:42`` resolved and written as docker.io's."""
    url, commit, task = _repo(
        tmp_path, "retro-console-soc", "FROM fedora:42\nRUN dnf -y install make\n"
    )
    registry = FakeRegistry()
    ex = FakeBuildExecutor()
    outcomes = run_batch(_spec(tmp_path, "terminal-bench-3", url, commit, task, registry), ex)
    assert [o.status for o in outcomes] == ["built", "built"], [o.message for o in outcomes]
    url42 = "https://registry-1.docker.io/v2/library/fedora/manifests/42"
    digest = "sha256:" + hashlib.sha256(b"registry-1.docker.io/library/fedora:42").hexdigest()
    assert url42 in registry.heads()
    assert ex.containerfiles[0].startswith(f"FROM docker.io/library/fedora@{digest}\n")
