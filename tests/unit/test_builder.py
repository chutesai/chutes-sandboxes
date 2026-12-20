"""Builder core on synthetic images (no VM, no registry)."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import jsonschema
import pytest
from chutes_sandboxes_builder import oci
from chutes_sandboxes_builder.build import (
    BuildInputError,
    BuildKey,
    BuildLedger,
    catalog_input,
    pin_from_lines,
    recipe_sha256,
)
from chutes_sandboxes_builder.cli import main as cli_main
from chutes_sandboxes_builder.leakcheck import (
    LeakFound,
    TaskTestsIndex,
    check_archive,
    enforce,
    is_under_tests,
    normalise_member,
)
from chutes_sandboxes_builder.recipes import agent_ready, grader_ready
from chutes_sandboxes_builder.record import (
    build_record_sha256,
    make_record,
    repository_for,
    validate_record,
)

from chutes_sandboxes.catalog import load_catalog
from chutes_sandboxes.tree import tree_sha256
from tests.fakes.oci_archive import make_oci_archive

D = "sha256:" + "a" * 64


def test_build_once_key_is_stable() -> None:
    r1 = recipe_sha256(
        recipe_id="agent_ready.harbor",
        recipe_version=1,
        dockerfile=b"FROM x\n",
        overlay=b"RUN y\n",
        build_args={"B": "2", "A": "1"},
    )
    r2 = recipe_sha256(
        recipe_id="agent_ready.harbor",
        recipe_version=1,
        dockerfile=b"FROM x\n",
        overlay=b"RUN y\n",
        build_args={"A": "1", "B": "2"},
    )
    assert r1 == r2
    r3 = recipe_sha256(
        recipe_id="agent_ready.harbor",
        recipe_version=2,
        dockerfile=b"FROM x\n",
        overlay=b"RUN y\n",
        build_args={"A": "1", "B": "2"},
    )
    assert r3 != r1
    key = BuildKey("terminal-bench-2", "fix-git", "agent_ready", "1" * 64, r1)
    assert (
        key.sha256()
        == BuildKey("terminal-bench-2", "fix-git", "agent_ready", "1" * 64, r1).sha256()
    )
    assert key.sha256() != BuildKey("terminal-bench-2", "fix-git", "base", "1" * 64, r1).sha256()


def test_rebuild_is_skipped(tmp_path: Path) -> None:
    ledger = BuildLedger(tmp_path)
    key = BuildKey("s", "t", "base", "1" * 64, "2" * 64)
    assert not ledger.done(key)
    ledger.record(key, b"{}")
    assert ledger.done(key)


@pytest.mark.parametrize(
    ("name", "under"),
    [
        ("tests/test.sh", True),
        ("./tests/x", True),
        ("/tests", True),
        ("tests", True),
        ("a/../tests/x", True),
        ("../../tests/x", True),
        ("testsuite/x", False),
        ("x/tests/y", False),
        (".wh.tests", True),
        ("tests/.wh..wh..opq", True),
        ("usr/.wh.tests", False),
        ("tests\\evil", True),
    ],  # backslash: conservative
)
def test_path_sanitisation(name: str, under: bool) -> None:
    assert is_under_tests(name) is under
    assert normalise_member(name).startswith("/")


def _tests_dir(tmp_path: Path) -> Path:
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test.sh").write_bytes(b"#!/bin/bash\n" + b"echo check\n" * 40)
    (tests / "__init__.py").write_bytes(b"")
    (tests / "small.txt").write_bytes(b"x" * 100)
    return tests


def test_leak_check_positives_and_negatives(tmp_path: Path) -> None:
    tests = _tests_dir(tmp_path)
    index = TaskTestsIndex.from_dir(tests, "diff --git a/t.py b/t.py\n+assert secret\n")
    clean = tmp_path / "clean.tar"
    make_oci_archive(
        clean,
        [{"app/main.py": b"print(1)\n", "usr/lib/__init__.py": b"", "etc/small.txt": b"x" * 100}],
    )
    assert check_archive(clean, index) == []
    cases = {
        "path": [{"tests/test.sh": b"x"}],
        "content": [{"opt/copy.sh": (tests / "test.sh").read_bytes()}],
        "patch": [{"opt/notes.txt": b"blah diff --git a/t.py b/t.py\n+assert secret\n tail"}],
    }
    for label, layers in cases.items():
        archive = tmp_path / f"{label}.tar"
        make_oci_archive(archive, layers)
        with pytest.raises(LeakFound):
            enforce(archive, index)
    hard = tmp_path / "hard.tar"
    make_oci_archive(hard, [{"a/b": b"z"}], links={"opt/x": "tests/test.sh"})
    assert any("hardlink" in f for f in check_archive(hard, index))


def test_oci_digests_and_sizes(tmp_path: Path) -> None:
    archive = tmp_path / "img.tar"
    digest = make_oci_archive(archive, [{"a": b"12345"}, {"b": b"678"}])
    image = oci.read_image(archive)
    assert image.manifest_digest == digest
    assert oci.uncompressed_bytes(archive) > 8


def _record(**kw):
    args = dict(
        set_id="terminal-bench-2",
        task_id="fix-git",
        variant="agent_ready",
        source={
            "repository": "https://github.com/laude-institute/terminal-bench-2.git",
            "commit": "69671fbaac6d67a7ef0dfec016cc38a64ef7a77c",
            "path": "fix-git",
            "tree_sha256": "3" * 64,
        },
        recipe_sha256="4" * 64,
        manifest_digest=D,
        config_digest=D,
        uncompressed_bytes=1234,
        vm="sbx-tb-1",
        started_at="2026-10-09T00:00:00Z",
        ended_at="2026-10-09T00:10:00Z",
        commit="a5f8076a5f8076",
        mirror="198.51.100.10:5002",
    )
    args.update(kw)
    return make_record(**args)


def test_record_schema() -> None:
    record = _record()
    assert record["image"]["mirror"] == "198.51.100.10:5002"
    assert record["image"]["repository"] == "sandbox/tasks/terminal-bench-2/fix-git/agent_ready"
    assert len(build_record_sha256(record)) == 64
    for mutate in (
        lambda r: r.update(tests_included=True),
        lambda r: r["image"].update(repository="sandbox/other"),
        lambda r: r["image"].update(platform="linux/arm64"),
        lambda r: r["builder"].update(vm="builder-1"),
        lambda r: r.update(extra=1),
    ):
        broken = json.loads(json.dumps(record))
        mutate(broken)
        with pytest.raises(jsonschema.ValidationError):
            validate_record(broken)


def test_repository_for_refuses_unsafe_segments() -> None:
    assert repository_for("swebench-verified", "Django__django-1", "grader_ready") == (
        "sandbox/tasks/swebench-verified/django__django-1/grader_ready"
    )
    with pytest.raises(ValueError):
        repository_for("s", "../x", "base")
    with pytest.raises(ValueError):
        repository_for("s", "t", "other")


def test_non_catalog_input_is_refused() -> None:
    catalog = load_catalog()
    ok = catalog_input(catalog, "terminal-bench-2", "fix-git")
    assert ok["commit"] == "69671fbaac6d67a7ef0dfec016cc38a64ef7a77c"
    assert ok["path"] == "fix-git"
    for set_id, task_id in (("terminal-bench-2", "not-a-task"), ("other", "fix-git")):
        with pytest.raises(BuildInputError):
            catalog_input(catalog, set_id, task_id)
    import hashlib

    from tests.conftest import REPO_ROOT

    path = REPO_ROOT / "catalog/sets.json"
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    argv = ["input", "--catalog", str(path), "--catalog-sha256", sha]
    assert cli_main([*argv, "--set", "x", "--task", "y"]) == 3


def test_from_lines_are_pinned() -> None:
    resolved = {"python:3.12-slim": D, "ghcr.io/x/y:1": "sha256:" + "b" * 64}
    text = (
        "FROM --platform=linux/amd64 python:3.12-slim AS build\nRUN make\n"
        "FROM ghcr.io/x/y:1\nCOPY --from=build /a /a\nFROM build\nFROM scratch\n"
    )
    out = pin_from_lines(text, resolved.__getitem__)
    assert "FROM --platform=linux/amd64 python@" + D + " AS build" in out
    assert "FROM ghcr.io/x/y@sha256:" + "b" * 64 in out
    assert "FROM build\n" in out and "FROM scratch\n" in out
    assert "localhost:5000/img@" + D in pin_from_lines("FROM localhost:5000/img:2\n", lambda r: D)
    with pytest.raises(BuildInputError):
        pin_from_lines("FROM ${BASE}\n", lambda r: D)
    with pytest.raises(BuildInputError):
        pin_from_lines("FROM a:1\n", lambda r: "latest")


# ---------------------------------------------------------------- digests by registry HEAD

FOUR_TYPES = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
]


def test_head_digest_sends_the_four_media_types_with_an_anonymous_token() -> None:
    from chutes_sandboxes_builder.registry import DigestResolver

    from tests.fakes.registry import REALM, TOKEN, FakeRegistry, fake_digest

    registry = FakeRegistry()
    resolve = DigestResolver(registry.fetch)
    digest = resolve("python:3.12-slim")
    assert digest == fake_digest("registry-1.docker.io", "library/python", "3.12-slim")
    url = "https://registry-1.docker.io/v2/library/python/manifests/3.12-slim"
    (head1, token, head2) = registry.requests
    assert head1[:2] == ("HEAD", url) and "Authorization" not in head1[2]
    assert token[0] == "GET" and token[1].startswith(REALM + "?")
    assert "scope=repository%3Alibrary%2Fpython%3Apull" in token[1] and token[2] == {}
    assert head2[:2] == ("HEAD", url) and head2[2]["Authorization"] == f"Bearer {TOKEN}"
    for _, _, headers in (head1, head2):
        assert [m.strip() for m in headers["Accept"].split(",")] == FOUR_TYPES
    # cached per resolver (the batch makes one): the same reference costs nothing more
    assert resolve("docker.io/library/python:3.12-slim") == digest
    assert len(registry.requests) == 3
    # another registry, no challenge: a single HEAD to its own host
    open_registry = FakeRegistry(challenge=False)
    other = DigestResolver(open_registry.fetch)("ghcr.io/x/y:1")
    assert other == fake_digest("ghcr.io", "x/y", "1")
    assert [(m, u) for m, u, _ in open_registry.requests] == [
        ("HEAD", "https://ghcr.io/v2/x/y/manifests/1")
    ]
    # a reference that already names a digest is not resolved
    assert DigestResolver(open_registry.fetch)("ghcr.io/x/y@" + D) == D
    assert len(open_registry.requests) == 1


def test_a_head_reply_without_docker_content_digest_is_refused_with_no_get() -> None:
    from chutes_sandboxes_builder.registry import DigestResolver, RegistryError

    from tests.fakes.registry import FakeRegistry

    registry = FakeRegistry(digest_header=False)
    with pytest.raises(RegistryError, match="Docker-Content-Digest"):
        DigestResolver(registry.fetch)("python:3.12-slim")
    assert [m for m, u, _ in registry.requests if "/manifests/" in u] == ["HEAD", "HEAD"]


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        ({"status": 404, "headers": {}}, "returned 404"),
        ({"status": 401, "headers": {"www-authenticate": 'Basic realm="x"'}}, "bearer"),
        (
            {"status": 401, "headers": {"www-authenticate": 'Bearer realm="http://auth.test/t"'}},
            "not https",
        ),
        (
            {"status": 200, "headers": {"docker-content-digest": "sha256:short"}},
            "Docker-Content-Digest",
        ),
    ],
)
def test_head_digest_refusals(reply, message) -> None:
    from chutes_sandboxes_builder.registry import DigestResolver, RegistryError, Reply

    def fetch(method, url, headers):
        assert method == "HEAD"
        return Reply(**reply)

    with pytest.raises(RegistryError, match=message):
        DigestResolver(fetch)("python:3.12-slim")


def test_the_https_transport_sends_head_with_its_headers(monkeypatch) -> None:
    import email.message
    import urllib.error
    import urllib.request

    from chutes_sandboxes_builder import registry

    seen = []

    class Response:
        status = 200

        def __init__(self) -> None:
            self.headers = email.message.Message()
            self.headers["Docker-Content-Digest"] = D

        def read(self, n=-1):
            raise AssertionError("a HEAD reply has no body to read")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(request, timeout):
        seen.append(request)
        if request.headers.get("Authorization"):
            return Response()
        headers = email.message.Message()
        headers["WWW-Authenticate"] = 'Bearer realm="https://auth.test/token"'
        raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", headers, None)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    accept = {"Accept": registry.MANIFEST_ACCEPT}
    url = "https://registry-1.docker.io/v2/library/python/manifests/3"
    challenge = registry.https_fetch("HEAD", url, accept)
    assert challenge.status == 401
    assert challenge.headers["www-authenticate"].startswith("Bearer realm=")
    ok = registry.https_fetch("HEAD", url, {**accept, "Authorization": "Bearer t"})
    assert ok.status == 200 and ok.headers["docker-content-digest"] == D and ok.body == b""
    assert [r.get_method() for r in seen] == ["HEAD", "HEAD"]
    assert seen[0].get_header("Accept") == registry.MANIFEST_ACCEPT
    with pytest.raises(registry.RegistryError, match="https only"):
        registry.https_fetch("HEAD", "http://registry.test/v2/x/manifests/1", accept)


@pytest.mark.parametrize("variants", ["agent_ready,bogus", "agent_ready,agent_ready", ""])
def test_run_batch_cli_refuses_a_bad_variant_list(tmp_path: Path, variants: str, capsys) -> None:
    import hashlib

    from tests.conftest import REPO_ROOT

    path = REPO_ROOT / "catalog/sets.json"
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    argv = ["run-batch", "--catalog", str(path), "--catalog-sha256", sha, "--variants", variants]
    argv += ["--batch", "b1", "--set", "swebench-verified", "--tasks", "pytest-dev__pytest-5809"]
    argv += ["--out", str(tmp_path / "o"), "--work", str(tmp_path / "w")]
    argv += ["--ledger", str(tmp_path / "l"), "--vm", "sbx-tb-1", "--commit", "a" * 40]
    argv += ["--mirror", "198.51.100.10:5002"]
    assert cli_main(argv) == 3
    assert "variant" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_overlays_build_from_a_digest() -> None:
    base = "sandbox/tasks/terminal-bench-2/fix-git/base@" + D
    assert agent_ready("terminal-bench-2", base).dockerfile.startswith(f"FROM {base}\n")
    assert "tmux" in agent_ready("terminal-bench-2", base).dockerfile
    assert "UV_OFFLINE=1" in grader_ready("swebench-verified", base, identity=IDENTITY).dockerfile
    with pytest.raises(ValueError):
        grader_ready("terminal-bench-2", base, identity=IDENTITY)
    with pytest.raises(ValueError):
        agent_ready("terminal-bench-2", "python:3.12")


# ------------------------------------------------------------- grader_ready version 2


@pytest.mark.parametrize("target", [None, ".", ".[test]", ".[dev]"])
def test_grader_ready_v2_carries_the_wheelhouse_and_the_offline_variables(target) -> None:
    import base64

    from chutes_sandboxes_builder.recipes import WHEELHOUSE_SCRIPT

    base = "sandbox/tasks/swebench-verified/x/base@" + D
    overlay = grader_ready("swebench-verified", base, target, IDENTITY)
    text = overlay.dockerfile
    # version 3 keeps version 2's wheelhouse and offline variables
    assert (overlay.recipe_id, overlay.recipe_version) == ("grader_ready.swebench", 3)
    assert text.startswith(f"FROM {base}\n")
    assert "UV_OFFLINE=1" in text  # version 1's parser warm is kept
    assert "ENV PIP_NO_INDEX=1 PIP_FIND_LINKS=/opt/chutes/wheelhouse\n" in text
    assert "mkdir -p /opt/chutes/wheelhouse" in text
    if target is None:
        assert "wheelhouse.py" not in text  # a test.sh without an install line: no prefetch
    else:
        encoded = base64.b64encode(WHEELHOUSE_SCRIPT.encode()).decode()
        assert f"echo {encoded} | base64 -d > /opt/chutes/wheelhouse.py" in text
        assert f"wheelhouse.py '{target}'" in text and "cd /testbed" in text
    # test.sh is never copied into the image: nothing from tests/ is named or added
    assert "test.sh" not in text and "COPY" not in text and "ADD" not in text
    with pytest.raises(ValueError, match="unknown pip target"):
        grader_ready("swebench-verified", base, ". ; curl x", IDENTITY)


# ---------------------------------------------------------------- grader_ready version 3

IDENTITY = {
    "repo": "django/django",
    "version": "3.0",
    "environment_setup_commit": "419a78300f7cd27611196e1e464d50fd0385ff27",
}


def test_grader_ready_v3_records_the_parsers_fetches_in_its_own_environment() -> None:
    """The recorder runs as test.sh's /parser.py (``cd /``, ``uv run parser.py``, the parser's
    metadata), so it runs in, and creates, the uv environment the grading run reuses; its
    arguments are the task's identity; no global PYTHONPATH, nothing from tests/ but the
    identity; then version 2's wheelhouse and ``UV_OFFLINE=1``."""
    import base64

    from chutes_sandboxes_builder.recipes import SWEBENCH_OFFLINE_SCRIPT

    base = "sandbox/tasks/swebench-verified/x/base@" + D
    overlay = grader_ready("swebench-verified", base, None, IDENTITY)
    assert (overlay.recipe_id, overlay.recipe_version) == ("grader_ready.swebench", 3)
    encoded = base64.b64encode(SWEBENCH_OFFLINE_SCRIPT.read_bytes()).decode()
    assert overlay.dockerfile == (
        f"FROM {base}\n"
        "RUN set -eux; export PATH=/root/.local/bin:$PATH; "
        f"echo {encoded} | base64 -d > /parser.py; cd /; uv run parser.py record "
        "'django/django' '3.0' '419a78300f7cd27611196e1e464d50fd0385ff27'; rm -f /parser.py\n"
        "RUN set -eux; mkdir -p /opt/chutes/wheelhouse\n"
        "ENV PIP_NO_INDEX=1 PIP_FIND_LINKS=/opt/chutes/wheelhouse\n"
        "ENV UV_OFFLINE=1\n"
    )
    assert "PYTHONPATH" not in overlay.dockerfile
    with pytest.raises(ValueError, match="identity"):
        grader_ready("swebench-verified", base)
    with pytest.raises(ValueError):
        grader_ready("swebench-verified", base, None, {**IDENTITY, "version": "3.0'; curl x"})


def test_the_recorder_carries_the_parsers_metadata_byte_for_byte() -> None:
    """test.sh's ``# /// script`` block of parser.py (adapter template), so the build's run
    resolves exactly the parser's dependencies in the parser's environment."""
    from chutes_sandboxes_builder.recipes import SWEBENCH_OFFLINE_SCRIPT, swebench_parser_header

    header = (
        "# /// script\n"
        '# requires-python = ">=3.11"\n'
        '# dependencies = ["swebench==4.0.3", "datasets==2.16.1", "fastcore<1.11"]\n'
        "# ///\n"
    )
    assert swebench_parser_header() == header
    assert SWEBENCH_OFFLINE_SCRIPT.read_text().startswith(header)


def test_cli_overlay_gives_grader_ready_its_identity(tmp_path: Path, capsys) -> None:
    config = tmp_path / "config.json"
    config.write_text(json.dumps({**IDENTITY, "test_patch": "diff --git a/t b/t\n+secret\n"}))
    base = "sandbox/tasks/swebench-verified/x/base@" + D
    argv = ["overlay", "--set", "swebench-verified", "--variant", "grader_ready"]
    assert cli_main([*argv, "--base-ref", base, "--swebench-config", str(config)]) == 0
    out = capsys.readouterr().out
    assert "uv run parser.py record 'django/django' '3.0'" in out and "secret" not in out
    assert cli_main([*argv, "--base-ref", base]) == 3
    assert "--swebench-config" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("pyproject", "build_requires"),
    [
        (None, ["setuptools>=40.8.0", "wheel"]),
        (
            '[build-system]\nrequires = ["setuptools>=42", "setuptools_scm[toml]>=6.2",\n'
            '  \'wheel\', "extension-helpers"]\nbuild-backend = "setuptools.build_meta"\n'
            '[tool.x]\nrequires = ["not-this"]\n',
            ["setuptools>=42", "setuptools_scm[toml]>=6.2", "wheel", "extension-helpers"],
        ),
        ("[tool.black]\nline-length = 88\n", ["setuptools>=40.8.0", "wheel"]),
    ],
    ids=["setup-py-only", "build-system", "no-build-system"],
)
def test_the_wheelhouse_script_downloads_the_build_requirements(
    tmp_path: Path, monkeypatch, pyproject, build_requires
) -> None:
    import sys

    from chutes_sandboxes_builder.recipes import WHEELHOUSE_SCRIPT

    if pyproject is not None:
        (tmp_path / "pyproject.toml").write_text(pyproject)
    calls = []
    monkeypatch.setattr(subprocess, "call", lambda argv: calls.append(argv) or 0)
    monkeypatch.setattr(sys, "argv", ["wheelhouse.py", ".[test]"])
    monkeypatch.chdir(tmp_path)
    exec(compile(WHEELHOUSE_SCRIPT, "wheelhouse.py", "exec"), {"__name__": "__main__"})
    pip = [sys.executable, "-m", "pip", "download", "--dest", "/opt/chutes/wheelhouse"]
    assert calls == [pip + build_requires, pip + [".[test]"]]


def test_the_wheelhouse_script_fails_the_build_without_its_build_requirements(
    tmp_path: Path, monkeypatch
) -> None:
    import sys

    from chutes_sandboxes_builder.recipes import WHEELHOUSE_SCRIPT

    monkeypatch.setattr(subprocess, "call", lambda argv: 1)
    monkeypatch.setattr(sys, "argv", ["wheelhouse.py", "."])
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit, match="build requirements"):
        exec(compile(WHEELHOUSE_SCRIPT, "wheelhouse.py", "exec"), {"__name__": "__main__"})


def test_tree_sha256(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a/f").write_bytes(b"1")
    first = tree_sha256(tmp_path)
    assert first == tree_sha256(tmp_path)
    (tmp_path / "a/f").write_bytes(b"2")
    assert tree_sha256(tmp_path) != first


def test_tree_refuses_links_leaving_the_task(tmp_path: Path) -> None:
    """A catalog task may hold links only inside its own tree."""
    from chutes_sandboxes.tree import TreeError, tree_manifest

    task = tmp_path / "task"
    (task / "tests").mkdir(parents=True)
    (task / "tests" / "a.txt").write_text("a")
    (task / "tests" / "inside").symlink_to("a.txt")
    (task / "link-dir").symlink_to("tests")
    assert {e["path"] for e in tree_manifest(task)} >= {"tests/inside", "link-dir"}
    host = tmp_path / "host-secret"
    host.write_text("runner-token")
    for name, target in (("abs", str(host)), ("climb", "../../host-secret")):
        bad = task / "tests" / name
        bad.symlink_to(target)
        with pytest.raises(TreeError):
            tree_manifest(task)
        bad.unlink()


def test_tree_refuses_a_chained_link_leaving_the_task(tmp_path: Path) -> None:
    """tree_manifest resolves link chains (a builder task digest never covers a link
    that resolves out of the task)."""
    import os

    from chutes_sandboxes.tree import TreeError, tree_manifest

    task = tmp_path / "task"
    deep = "/".join(f"d{i}" for i in range(30))
    (task / deep).mkdir(parents=True)
    os.symlink("/".join([".."] * 30), task / deep / "sl")
    host = tmp_path / "host-secret"
    host.write_text("runner-token")
    os.symlink(f"{deep}/sl/" + "/".join([".."] * 30) + str(host), task / "chain")
    with pytest.raises(TreeError):
        tree_manifest(task)


# --------------------------------------------------------------------------- an incomplete index


def _nested_tests(tmp_path: Path) -> tuple[Path, Path]:
    tests = _tests_dir(tmp_path)
    nested = tests / "unit" / "deep"
    nested.mkdir(parents=True)
    (nested / "test_hidden.py").write_bytes(b"def test_hidden():\n" + b"    assert True\n" * 30)
    return tests, nested


def test_the_tests_index_covers_nested_directories(tmp_path: Path) -> None:
    """Negative: a readable tree is indexed whole, nested files included; small files and links
    stay out."""
    import hashlib

    tests, nested = _nested_tests(tmp_path)
    (tests / "link.sh").symlink_to(tests / "test.sh")
    index = TaskTestsIndex.from_dir(tests)
    expected = {
        hashlib.sha256((tests / "test.sh").read_bytes()).hexdigest(),
        hashlib.sha256((nested / "test_hidden.py").read_bytes()).hexdigest(),
    }
    assert index.digests == expected


@pytest.mark.skipif(__import__("os").geteuid() == 0, reason="root reads any directory")
@pytest.mark.parametrize(
    ("which", "mode"),
    [("root", 0o000), ("nested", 0o000), ("nested", 0o300), ("nested", 0o400)],
    ids=["tests-unreadable", "nested-unreadable", "nested-unlistable", "nested-untraversable"],
)
def test_an_unreadable_part_of_the_tests_tree_raises(tmp_path: Path, which: str, mode: int) -> None:
    """A tests/ directory, or one inside it, that cannot be listed or traversed raises rather
    than leaving the index empty or incomplete (Path.rglob would skip it silently)."""
    tests, nested = _nested_tests(tmp_path)
    target = tests if which == "root" else nested
    target.chmod(mode)
    try:
        with pytest.raises(PermissionError):
            TaskTestsIndex.from_dir(tests)
    finally:
        target.chmod(0o755)


# ----------------------------------------------------- dev identifiers in the builder and tools


MIRROR = "198.51.100.10:5002"


def test_a_build_record_needs_its_mirror() -> None:
    """No stack's mirror address is a default; the caller names it."""
    record = _record()
    args = {
        "set_id": "terminal-bench-2",
        "task_id": "fix-git",
        "variant": "agent_ready",
        "source": record["source"],
        "recipe_sha256": record["recipe_sha256"],
        "manifest_digest": D,
        "config_digest": D,
        "uncompressed_bytes": 1234,
        "vm": "sbx-tb-1",
        "started_at": "2026-10-09T00:00:00Z",
        "ended_at": "2026-10-09T00:10:00Z",
        "commit": "a5f8076a5f8076",
    }
    with pytest.raises(TypeError, match="mirror"):
        make_record(**args)
    assert make_record(**args, mirror=MIRROR)["image"]["mirror"] == MIRROR


def test_a_batch_needs_its_mirror(tmp_path: Path) -> None:
    from chutes_sandboxes_builder.batch import BatchSpec

    with pytest.raises(TypeError, match="mirror"):
        BatchSpec(  # type: ignore[call-arg]
            batch="b1",
            set_id="terminal-bench-2",
            tasks=["fix-git"],
            variants=["agent_ready"],
            catalog={},
            out_dir=tmp_path / "o",
            work_dir=tmp_path / "w",
            ledger_dir=tmp_path / "l",
            vm="sbx-tb-1",
            chutes_sandboxes_commit="a" * 40,
            registry=lambda *a, **k: None,
        )


def _cli_argv(command: str, tmp_path: Path) -> list[str]:
    if command == "record":
        argv = ["record", "--archive", str(tmp_path / "a.oci.tar"), "--set", "s", "--task", "t"]
        for name in ("variant", "repository", "commit", "path", "source-dir", "recipe-sha256"):
            argv += [f"--{name}", "x"]
        for name in ("vm", "started-at", "ended-at", "chutes-sandboxes-commit"):
            argv += [f"--{name}", "x"]
        return argv
    argv = ["run-batch", "--batch", "b1", "--set", "s", "--tasks", "t", "--variants", "base"]
    argv += ["--catalog", "c", "--catalog-sha256", "0" * 64, "--out", "o", "--work", "w"]
    return argv + ["--ledger", "l", "--vm", "sbx-tb-1", "--commit", "a" * 40]


@pytest.mark.parametrize("command", ["record", "run-batch"])
def test_the_cli_refuses_a_missing_mirror(tmp_path: Path, command: str, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        cli_main(_cli_argv(command, tmp_path))
    assert exc.value.code == 2
    assert "--mirror" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_the_builder_carries_no_mirror_address() -> None:
    from tests.conftest import REPO_ROOT

    for rel in (
        "builder/chutes_sandboxes_builder/cli.py",
        "builder/chutes_sandboxes_builder/record.py",
        "builder/chutes_sandboxes_builder/batch.py",
    ):
        text = (REPO_ROOT / rel).read_text()
        assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}:\d+", text), rel  # no address:port


def test_check_repo_finds_nothing() -> None:
    """The whole check."""
    import sys

    from tests.conftest import REPO_ROOT

    sys.path.insert(0, str(REPO_ROOT / "tools"))
    try:
        import check_repo
    finally:
        sys.path.pop(0)
    assert check_repo.main(["--root", str(REPO_ROOT)]) == 0


def test_a_generated_trees_grader_ready_makes_grade41s_parser_environment() -> None:
    """grader_ready.swebench41: the parser environment from grade41.py's header (no swebench,
    no recorded fetches; the identity decides only the owned build tree's step, which this
    repository's does not take); versions 1-3 follow grader_ready.swebench's 3-5."""
    import base64
    import re

    from chutes_sandboxes_builder.recipes import Grade41Parser, swebench41_parser_header

    base = "sandbox/tasks/swebench-verified/x/base@" + D
    plain = grader_ready("swebench-verified", base, ".", IDENTITY, prefetch=Grade41Parser())
    assert (plain.recipe_id, plain.recipe_version) == ("grader_ready.swebench41", 1)
    text = plain.dockerfile
    assert "parser.py record" not in text and "swebench_offline" not in text
    assert "cd /; uv run parser.py; rm -f /parser.py\n" in text
    encoded = re.search(r"echo (\S+) \| base64 -d > /parser.py", text).group(1)
    stub = base64.b64decode(encoded).decode()
    assert stub.startswith(swebench41_parser_header()) and "import" not in stub
    assert "swebench" not in stub
    assert "ENV PIP_NO_INDEX=1 PIP_FIND_LINKS=/opt/chutes/wheelhouse" in text
    assert "ENV UV_OFFLINE=1" in text and "wheelhouse.py '.'" in text
    ref = grader_ready(
        "swebench-verified",
        base,
        ".",
        IDENTITY,
        prefetch=Grade41Parser(),
        context=(("gold.patch", b"diff"),),
    )
    assert (ref.recipe_id, ref.recipe_version) == ("grader_ready.swebench41", 2)
    second = grader_ready(
        "swebench-verified", base, ".", IDENTITY, prefetch=Grade41Parser(), wheelhouse_2=True
    )
    assert (second.recipe_id, second.recipe_version) == ("grader_ready.swebench41", 3)
    # the pinned trees' form is unchanged
    old = grader_ready("swebench-verified", base, ".", IDENTITY)
    assert (old.recipe_id, old.recipe_version) == ("grader_ready.swebench", 3)
    with pytest.raises(ValueError):
        grader_ready(
            "swebench-verified", base, ".", IDENTITY, prefetch=Grade41Parser(header="# x\n")
        )
    with pytest.raises(ValueError, match="instance identity"):
        grader_ready("swebench-verified", base, ".", None, prefetch=Grade41Parser())
    with pytest.raises(ValueError):
        grader_ready("swebench-verified", base, ".", IDENTITY, prefetch=object())
