"""CWE-bench v2's generated task source, with synthetic fixtures only.

The dataset is gated (no task content in git): every fixture here is made up in the test's temporary directory.

- catalog/bench_cwebench.py: deterministic archive bytes (generated twice), the archive's entry rules,
  GENERATED.json (canonical, tree digests equal ``tree_sha256`` of the extracted tasks), files byte for byte
  except the two reviewed transformations (the compose file left out, image references pinned), the catalog's
  own reader accepts the archive;
- the pinned inputs: pins.json holds no path of the dataset, only the digest and count of the
  ``{path: {bytes, sha256}}`` map the generator builds from the mirror (regular files only, links refused, nothing
  outside tasks/, LICENSE and NOTICE read: the dataset's access/ directory never); task ids and each task's
  required files come from that map; errors name a task id at most;
- the generator's files: each file read for writing is checked against the map, the scratch tree sits
  beside --out by default, the archive is created 0600 and its partial file is removed on failure;
- the Dockerfile pins (FROM and COPY --from; stages, scratch and indexes kept; unknown references refused);
- the committed pins.json and generated.json agree with the generator.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import stat
import sys
import tarfile
from pathlib import Path

import pytest

from chutes_sandboxes.catalog import GeneratedRefused, extract_generated, read_generated
from chutes_sandboxes.tree import tree_sha256

REPO_ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "bench_cwebench", REPO_ROOT / "catalog/bench_cwebench.py"
)
gen = importlib.util.module_from_spec(_spec)
sys.modules["bench_cwebench"] = gen
_spec.loader.exec_module(gen)

BASE = "ghcr.io/example/base:v1"
PY = "public.ecr.aws/docker/library/python:3.12-slim"
IMAGES = {BASE: "sha256:" + "a" * 64, PY: "sha256:" + "b" * 64}
COMPOSE = (
    "services:\n  main:\n    build:\n      context: .\n    image: cwe-{task_id}:local\n"
    "    pull_policy: build\n    working_dir: /app\n"
    '    command: ["sh", "-c", "sleep infinity"]\n'
)
DOCKERFILE = (
    f"FROM {BASE}\n"
    f"COPY --from={PY} /usr/local/ /opt/py/\n"
    "COPY repo.tar.gz /tmp/repo.tar.gz\n"
    "RUN mkdir -p /app && tar -xzf /tmp/repo.tar.gz -C /app \\\n"
    "    && echo FROM-in-a-continuation-is-not-an-instruction\n"
    "WORKDIR /app\n"
    'CMD ["sleep", "infinity"]\n'
)
TASK_TOML = (
    'schema_version = "1.1"\n\n[task]\nname = "example/{task_id}"\n\n[agent]\ntimeout_sec = 3600.0\n'
    'network_mode = "no-network"\n\n[verifier]\ntimeout_sec = 3614.0\nnetwork_mode = "public"\n\n'
    '[environment]\nnetwork_mode = "public"\ncpus = 2\nmemory_mb = 2048\nstorage_mb = 4096\n'
)


# ------------------------------------------------------------------------------ fixtures


def _targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _mirror(root: Path, ids: tuple[str, ...] = ("c-cwe1-aaaa", "go-cwe2-bbbb")) -> Path:
    """A made-up mirror in the dataset's layout: tasks/<id>/..., LICENSE, NOTICE, README.md, and an access/
    directory the generator must never read."""
    mirror = root / "mirror"
    for task_id in ids:
        t = mirror / "tasks" / task_id
        files = {
            "task.toml": TASK_TOML.replace("{task_id}", task_id).encode(),
            "instruction.md": f"Fix the flaw in /app ({task_id}).\n".encode(),
            "environment/Dockerfile": DOCKERFILE.encode(),
            "environment/docker-compose.yaml": COMPOSE.replace("{task_id}", task_id).encode(),
            "environment/repo.tar.gz": _targz({"main.c": b"int main(void) { return 0; }\n" * 20}),
            "solution/solve.sh": b"#!/bin/bash\necho made-up\n",
            "tests/test.sh": b"#!/bin/bash\necho 1 > /logs/verifier/reward.txt\n",
            "tests/probes/p.txt": b"made-up probe input\n" * 30,
        }
        for rel, data in files.items():
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            (t / rel).write_bytes(data)
    (mirror / "LICENSE").write_text("made-up license\n")
    (mirror / "NOTICE").write_text("made-up notice\n")
    (mirror / "README.md").write_text("not a generator input\n")
    (mirror / "access").mkdir()
    (mirror / "access" / "bundle").write_text("never read\n")
    return mirror


def _file_map(mirror: Path) -> dict[str, dict[str, object]]:
    """The test's own ``{path: {bytes, sha256}}`` map of tasks/, LICENSE and NOTICE."""
    files = {}
    for p in sorted(mirror.rglob("*")):
        rel = p.relative_to(mirror).as_posix()
        if p.is_file() and (rel.startswith("tasks/") or rel in ("LICENSE", "NOTICE")):
            data = p.read_bytes()
            files[rel] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return files


def _pins(mirror: Path, path: Path) -> Path:
    files = _file_map(mirror)
    template = hashlib.sha256(COMPOSE.encode()).hexdigest()
    pins = {
        "schema": gen.PINS_SCHEMA,
        "upstream": {
            "repository": gen.UPSTREAM_REPOSITORY,
            "repo_id": gen.UPSTREAM_REPO_ID,
            "revision": gen.UPSTREAM_REVISION,
            "version": gen.UPSTREAM_VERSION,
        },
        "compose_template_sha256": template,
        "images": IMAGES,
        "files_sha256": hashlib.sha256(gen.canonical_json(files)).hexdigest(),
        "files_count": len(files),
        "license_sha256": files["LICENSE"]["sha256"],
        "notice_sha256": files["NOTICE"]["sha256"],
    }
    path.write_text(json.dumps(pins))
    return path


@pytest.fixture
def mirror(tmp_path):
    m = _mirror(tmp_path)
    return m, _pins(m, tmp_path / "pins.json")


def _extract(archive: Path, dest: Path) -> bytes:
    with tarfile.open(archive) as tf:
        raw = tf.extractfile("GENERATED.json").read()
        tf.extractall(dest, filter="data")
    return raw


# ------------------------------------------------------------------------------ generator


def test_generate_is_deterministic_and_follows_the_archive_rules(mirror, tmp_path):
    m, pins = mirror
    one = gen.generate(m, tmp_path / "one.tar", tmp_path, pins)
    two = gen.generate(m, tmp_path / "two.tar", tmp_path, pins)
    assert (tmp_path / "one.tar").read_bytes() == (tmp_path / "two.tar").read_bytes()
    assert one["archive_sha256"] == two["archive_sha256"]
    assert one["archive_sha256"] == hashlib.sha256((tmp_path / "one.tar").read_bytes()).hexdigest()
    assert one["archive_bytes"] == (tmp_path / "one.tar").stat().st_size
    with tarfile.open(tmp_path / "one.tar") as archive:
        members = archive.getmembers()
    names = [m.name for m in members]
    assert names == sorted(names) and names[0] == "GENERATED.json"
    for member in members:
        assert member.mtime == 0 and member.uid == 0 and member.gid == 0
        assert member.uname == "" and member.gname == ""
        assert member.isdir() or member.isfile()
        assert member.mode == (0o755 if member.isdir() else 0o644)
    raw = _extract(tmp_path / "one.tar", tmp_path / "x")
    doc = json.loads(raw)
    assert raw == gen.canonical_json(doc)
    assert doc["schema"] == "chutes.sandbox-generated-tree.v1" and doc["set_id"] == "cwe-bench-2"
    assert doc["generator"] == {
        "module": "catalog/bench_cwebench.py",
        "version": gen.GENERATOR_VERSION,
    }
    assert [t["task_id"] for t in doc["tasks"]] == ["c-cwe1-aaaa", "go-cwe2-bbbb"]
    for entry in doc["tasks"]:
        assert entry["tree_sha256"] == tree_sha256(tmp_path / "x" / "tasks" / entry["task_id"])
    up = doc["upstream"]
    assert up["revision"] == gen.UPSTREAM_REVISION and up["repo_id"] == "collinear-ai/cwe-bench"
    assert up["images"] == IMAGES
    assert up["license_sha256"] == hashlib.sha256(b"made-up license\n").hexdigest()
    assert up["notice_sha256"] == hashlib.sha256(b"made-up notice\n").hexdigest()
    assert up["files_sha256"] == hashlib.sha256(gen.canonical_json(_file_map(m))).hexdigest()
    assert up["transformations"]["compose_dropped"] == hashlib.sha256(COMPOSE.encode()).hexdigest()
    assert one["generated"] == doc
    assert one["facts"]["c-cwe1-aaaa"] == {
        "files": 7,
        "dropped": ["environment/docker-compose.yaml"],
        "images": sorted([BASE, PY]),
    }


def test_files_are_byte_for_byte_except_the_two_reviewed_transformations(mirror, tmp_path):
    m, pins = mirror
    gen.generate(m, tmp_path / "a.tar", tmp_path, pins)
    _extract(tmp_path / "a.tar", tmp_path / "x")
    for task_id in ("c-cwe1-aaaa", "go-cwe2-bbbb"):
        src, out = m / "tasks" / task_id, tmp_path / "x" / "tasks" / task_id
        src_files = {p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file()}
        out_files = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
        assert out_files == src_files - {"environment/docker-compose.yaml"}
        for rel in out_files - {"environment/Dockerfile"}:
            assert (out / rel).read_bytes() == (src / rel).read_bytes(), rel
        dockerfile = (out / "environment" / "Dockerfile").read_text()
        assert dockerfile == DOCKERFILE.replace(
            f"FROM {BASE}\n", f"FROM ghcr.io/example/base@{IMAGES[BASE]}\n"
        ).replace(f"--from={PY} ", f"--from=public.ecr.aws/docker/library/python@{IMAGES[PY]} ")
    # nothing outside tasks/ but GENERATED.json, and no README, access/ or LICENSE copy
    assert sorted(p.name for p in (tmp_path / "x").iterdir()) == ["GENERATED.json", "tasks"]


def test_the_catalog_reader_accepts_the_archive(mirror, tmp_path):
    m, pins = mirror
    store = tmp_path / "store"
    store.mkdir()
    result = gen.generate(m, tmp_path / "a.tar", tmp_path, pins)
    sha = result["archive_sha256"]
    os.replace(tmp_path / "a.tar", store / f"{sha}.tar")
    name = "chutes-sandboxes:catalog/bench_cwebench.py"
    tree = read_generated(store, sha, set_id="cwe-bench-2", name=name)
    assert tree.manifest == result["generated"]
    dest = extract_generated(
        store, sha, ["tasks/go-cwe2-bbbb"], tmp_path / "out", set_id="cwe-bench-2", name=name
    )
    assert (Path(dest) / "tasks" / "go-cwe2-bbbb" / "task.toml").is_file()
    with pytest.raises(GeneratedRefused):
        read_generated(store, sha, set_id="nl2repo-bench", name=name)


def test_the_access_directory_and_other_files_are_never_read(mirror, tmp_path, monkeypatch):
    m, pins = mirror
    opened: list[str] = []
    real_read_bytes, real_open = Path.read_bytes, open

    def read_bytes(self):
        opened.append(str(self))
        return real_read_bytes(self)

    def tracking_open(file, *args, **kwargs):
        opened.append(str(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(gen, "open", tracking_open, raising=False)
    gen.generate(m, tmp_path / "a.tar", tmp_path, pins)
    mirror_reads = {Path(p).relative_to(m).as_posix() for p in opened if Path(p).is_relative_to(m)}
    assert mirror_reads
    assert all(r.startswith("tasks/") or r in ("LICENSE", "NOTICE") for r in mirror_reads), (
        mirror_reads
    )


# ------------------------------------------------------------------------------ inputs


def test_the_mirror_map_is_the_pinned_digest_of_its_files(mirror):
    m, pins = mirror
    files = gen.mirror_files(m)
    assert files == _file_map(m) and list(files) == sorted(files)
    assert gen.files_sha256(files) == json.loads(pins.read_text())["files_sha256"]
    assert gen.verify_inputs(m, gen.load_pins(pins)) == files
    assert gen.task_ids(files) == ["c-cwe1-aaaa", "go-cwe2-bbbb"]


def _refused(m: Path, tmp_path: Path, pins: Path, message: str) -> str:
    with pytest.raises(gen.GenerateError, match=message) as caught:
        gen.generate(m, tmp_path / "a.tar", tmp_path, pins)
    text = str(caught.value)
    # an error names a task id at most, never a path of the dataset inside a task; the
    # Harbor layout's required files may be named
    tasks = m / "tasks"
    inner = {
        p.relative_to(task).as_posix()
        for task in (tasks.iterdir() if tasks.is_dir() and not tasks.is_symlink() else ())
        if task.is_dir() and not task.is_symlink()
        for p in task.rglob("*")
        if not p.is_dir()
    }
    named = [rel for rel in inner - set(gen.REQUIRED_TASK_FILES) if rel in text]
    assert not named and "solution" not in text, (named, text)
    return text


def test_a_changed_missing_extra_or_linked_file_is_refused(mirror, tmp_path):
    m, pins = mirror
    target = m / "tasks" / "c-cwe1-aaaa" / "tests" / "test.sh"
    original = target.read_bytes()
    target.write_bytes(original + b"#\n")
    _refused(m, tmp_path, pins, "not the pinned files: 18 files")
    target.write_bytes(original)
    (m / "tasks" / "c-cwe1-aaaa" / "tests" / "extra.txt").write_text("x\n")
    _refused(m, tmp_path, pins, "not the pinned files: 19 files")
    (m / "tasks" / "c-cwe1-aaaa" / "tests" / "extra.txt").unlink()
    target.unlink()
    _refused(m, tmp_path, pins, "not the pinned files: 17 files")
    target.symlink_to(m / "LICENSE")
    assert "c-cwe1-aaaa" in _refused(m, tmp_path, pins, "a link")
    target.unlink()
    target.write_bytes(original)
    (m / "LICENSE").write_text("changed\n")
    _refused(m, tmp_path, pins, "not the pinned files")
    (m / "LICENSE").write_text("made-up license\n")
    gen.generate(m, tmp_path / "ok.tar", tmp_path, pins)  # restored: accepted
    assert not (tmp_path / "a.tar").exists()


def test_links_and_other_entries_are_refused_anywhere(tmp_path):
    def fresh(label: str) -> tuple[Path, Path, Path]:
        root = tmp_path / label
        root.mkdir()
        m = _mirror(root)
        return root, m, _pins(m, root / "pins.json")

    root, m, pins = fresh("dir-link")
    (m / "tasks" / "c-cwe1-aaaa" / "extra").symlink_to(m / "tasks" / "go-cwe2-bbbb", True)
    _refused(m, root, pins, "c-cwe1-aaaa/…: a link")
    root, m, pins = fresh("tasks-link")
    os.replace(m / "tasks", root / "elsewhere")
    (m / "tasks").symlink_to(root / "elsewhere", True)
    _refused(m, root, pins, "no tasks/ directory")
    root, m, pins = fresh("fifo")
    os.mkfifo(m / "tasks" / "go-cwe2-bbbb" / "pipe")
    _refused(m, root, pins, "go-cwe2-bbbb/…: not a regular file")
    for name in ("LICENSE", "NOTICE"):
        root, m, pins = fresh(f"{name}-link")
        os.replace(m / name, root / name)
        (m / name).symlink_to(root / name)
        _refused(m, root, pins, f"{name} is not a regular file")
        root, m, pins = fresh(f"{name}-missing")
        (m / name).unlink()
        _refused(m, root, pins, f"{name} is not a regular file")


def test_pins_must_agree_on_license_and_notice(mirror, tmp_path):
    m, pins = mirror
    for key, rel in (("license_sha256", "LICENSE"), ("notice_sha256", "NOTICE")):
        edited = _edit(tmp_path / f"{key}.json", pins, lambda d, k=key: d.update({k: "e" * 64}))
        with pytest.raises(gen.GenerateError, match=f"{rel} is not the file pins.json's {key}"):
            gen.generate(m, tmp_path / "a.tar", tmp_path, edited)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (
            lambda m: (m / "tasks" / "c-cwe1-aaaa" / "tests" / "test.sh").unlink(),
            "has no tests/test.sh",
        ),
        (lambda m: (m / "tasks" / "go-cwe2-bbbb" / "task.toml").unlink(), "has no task.toml"),
        (lambda m: (m / "tasks" / "stray.txt").write_text("x\n"), "not tasks/<task_id>/<path>"),
        (
            lambda m: os.replace(m / "tasks" / "go-cwe2-bbbb", m / "tasks" / "bad id"),
            "an entry under tasks/: not tasks/<task_id>/<path>",
        ),
    ],
    ids=["no-test-sh", "no-task-toml", "file-in-tasks", "bad-task-id"],
)
def test_the_task_layout_comes_from_the_verified_map(tmp_path, change, message):
    m = _mirror(tmp_path)
    change(m)
    pins = _pins(m, tmp_path / "pins.json")  # the pins agree; the layout is still refused
    _refused(m, tmp_path, pins, message)


def test_a_file_changed_after_verification_is_refused(mirror, tmp_path, monkeypatch):
    m, pins = mirror
    real = gen.verify_inputs

    def verify_then_change(mirror_root, pinned):
        files = real(mirror_root, pinned)
        (mirror_root / "tasks" / "go-cwe2-bbbb" / "solution" / "solve.sh").write_text("changed\n")
        return files

    monkeypatch.setattr(gen, "verify_inputs", verify_then_change)
    text = _refused(
        m, tmp_path, pins, "go-cwe2-bbbb/…: a file changed since the mirror was verified"
    )
    assert "solve" not in text
    assert not (tmp_path / "a.tar").exists() and not (tmp_path / "a.tar.partial").exists()
    assert not [p for p in tmp_path.iterdir() if p.name.startswith("cwebench-gen-")]


def test_scratch_defaults_beside_out_and_the_archive_is_0600(mirror, tmp_path, monkeypatch):
    m, pins = mirror
    out_dir = tmp_path / "store"
    out_dir.mkdir()
    parents: list[str | None] = []
    real_mkdtemp = gen.tempfile.mkdtemp

    def mkdtemp(*args, **kwargs):
        parents.append(str(kwargs.get("dir")))
        return real_mkdtemp(*args, **kwargs)

    monkeypatch.setattr(gen.tempfile, "mkdtemp", mkdtemp)
    old_umask = os.umask(0o022)
    try:
        gen.generate(m, out_dir / "a.tar", None, pins)
    finally:
        os.umask(old_umask)
    assert parents == [str(out_dir)]
    assert stat.S_IMODE((out_dir / "a.tar").stat().st_mode) == 0o600
    assert sorted(p.name for p in out_dir.iterdir()) == ["a.tar"]  # scratch removed, no partial


def test_a_failed_archive_leaves_no_partial_file(mirror, tmp_path, monkeypatch):
    m, pins = mirror
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    real_entries = gen._entries

    def entries(root):
        yield from real_entries(root)
        yield "zz-not-a-file", fifo

    monkeypatch.setattr(gen, "_entries", entries)
    with pytest.raises(gen.GenerateError, match="not a file or directory"):
        gen.generate(m, tmp_path / "a.tar", tmp_path, pins)
    assert not (tmp_path / "a.tar.partial").exists() and not (tmp_path / "a.tar").exists()
    # a stale partial file (a link, say) is never followed and is removed too
    (tmp_path / "victim").write_text("keep\n")
    (tmp_path / "b.tar.partial").symlink_to(tmp_path / "victim")
    monkeypatch.setattr(gen, "_entries", real_entries)
    with pytest.raises(OSError):
        gen.generate(m, tmp_path / "b.tar", tmp_path, pins)
    assert not os.path.lexists(tmp_path / "b.tar.partial")
    assert (tmp_path / "victim").read_text() == "keep\n"


def test_a_compose_file_other_than_the_reviewed_template_is_refused(tmp_path):
    m = _mirror(tmp_path)
    compose = m / "tasks" / "go-cwe2-bbbb" / "environment" / "docker-compose.yaml"
    compose.write_text(compose.read_text() + "    privileged: true\n")
    pins = _pins(m, tmp_path / "pins.json")  # pinned, but not the reviewed template
    with pytest.raises(
        gen.GenerateError, match="go-cwe2-bbbb: its compose file is not the reviewed"
    ):
        gen.generate(m, tmp_path / "a.tar", tmp_path, pins)


def _edit(out: Path, pins_file: Path, change) -> Path:
    doc = json.loads(pins_file.read_text())
    change(doc)
    out.write_text(json.dumps(doc))
    return out


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d.update(schema="other"), "unknown schema"),
        (lambda d: d["upstream"].update(revision="0" * 40), "upstream pin"),
        (lambda d: d.update(compose_template_sha256="x"), "compose_template_sha256"),
        (lambda d: d["images"].update({"ghcr.io/x/y:1": "sha256:short"}), "is not <repository>"),
        (
            lambda d: d["images"].update({"ghcr.io/x/y@sha256:" + "c" * 64: "sha256:" + "c" * 64}),
            "is not <repository>",
        ),
        (
            lambda d: d.update(files={"LICENSE": {"bytes": 1, "sha256": "d" * 64}}),
            "files would put the gated dataset's paths in git",
        ),
        (lambda d: d.pop("files_sha256"), "files_sha256"),
        (lambda d: d.update(files_sha256="D" * 64), "files_sha256"),
        (lambda d: d.update(files_sha256="d" * 64 + "\n"), "files_sha256"),
        (lambda d: d.pop("license_sha256"), "license_sha256"),
        (lambda d: d.update(notice_sha256="d" * 63), "notice_sha256"),
        (lambda d: d.pop("files_count"), "files_count"),
        (lambda d: d.update(files_count="19"), "files_count"),
        (lambda d: d.update(files_count=True), "files_count"),
        (lambda d: d.update(files_count=6), "files_count"),
    ],
)
def test_pins_refusals(mirror, tmp_path, change, message):
    _m, pins = mirror
    with pytest.raises(gen.GenerateError, match=message):
        gen.load_pins(_edit(tmp_path / "edited.json", pins, change))


# ------------------------------------------------------------------------------ Dockerfile pins


def test_pin_dockerfile_pins_every_external_reference_and_keeps_the_rest():
    images = {
        "ghcr.io/a/b:1": "sha256:" + "1" * 64,
        "docker.io/library/golang:1.26": "sha256:" + "2" * 64,
        "registry.example:5000/x/y:z": "sha256:" + "3" * 64,
    }
    text = (
        "# FROM ghcr.io/not/an:instruction\n"
        "FROM --platform=linux/amd64 docker.io/library/golang:1.26 AS build\n"
        "RUN echo a \\\n"
        "  FROM ghcr.io/a/b:1 \\\n"
        "\n"
        "  && echo b\n"
        "FROM build AS again\n"
        "FROM scratch\n"
        "FROM ghcr.io/a/b:1\n"
        "COPY --from=build /out /out\n"
        "COPY --from=0 /x /x\n"
        "COPY --chown=1:1 --from=registry.example:5000/x/y:z /usr/local/ /usr/local/\r\n"
        "ADD --from=ghcr.io/a/b:1 /a /a\n"
    )
    out, used = gen.pin_dockerfile(text, images)
    assert out == (
        "# FROM ghcr.io/not/an:instruction\n"
        f"FROM --platform=linux/amd64 docker.io/library/golang@{images['docker.io/library/golang:1.26']} AS build\n"
        "RUN echo a \\\n"
        "  FROM ghcr.io/a/b:1 \\\n"
        "\n"
        "  && echo b\n"
        "FROM build AS again\n"
        "FROM scratch\n"
        f"FROM ghcr.io/a/b@{images['ghcr.io/a/b:1']}\n"
        "COPY --from=build /out /out\n"
        "COPY --from=0 /x /x\n"
        f"COPY --chown=1:1 --from=registry.example:5000/x/y@{images['registry.example:5000/x/y:z']} "
        "/usr/local/ /usr/local/\r\n"
        f"ADD --from=ghcr.io/a/b@{images['ghcr.io/a/b:1']} /a /a\n"
    )
    assert used == [
        "docker.io/library/golang:1.26",
        "ghcr.io/a/b:1",
        "registry.example:5000/x/y:z",
        "ghcr.io/a/b:1",
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("FROM ghcr.io/unknown/image:1\n", "has no reviewed digest"),
        ("COPY --from=ghcr.io/unknown/image:1 /a /a\n", "has no reviewed digest"),
        ("FROM ${BASE}\n", "not a plain reference"),
        ("FROM ghcr.io/a/b@sha256:" + "1" * 64 + "\n", "not a plain reference"),
        ("COPY --from=${STAGE} /a /a\n", "not a plain reference"),
    ],
)
def test_pin_dockerfile_refusals(text, message):
    with pytest.raises(gen.GenerateError, match=message):
        gen.pin_dockerfile(text, {"ghcr.io/a/b:1": "sha256:" + "1" * 64})


def test_a_dockerfile_without_an_image_is_refused(tmp_path):
    m = _mirror(tmp_path, ids=("c-cwe1-aaaa",))
    (m / "tasks" / "c-cwe1-aaaa" / "environment" / "Dockerfile").write_text("FROM scratch\n")
    pins = _pins(m, tmp_path / "pins.json")
    with pytest.raises(gen.GenerateError, match="names no image"):
        gen.generate(m, tmp_path / "a.tar", tmp_path, pins)


# ------------------------------------------------------------------------------ committed data


def test_the_committed_pins_and_manifest_agree_with_the_generator():
    pins = gen.load_pins()
    assert pins["upstream"]["license"] == "Apache-2.0"
    # pins only, and no path of the gated dataset: the file map's digest and count
    assert set(pins) == {
        "schema",
        "upstream",
        "compose_template_sha256",
        "images",
        "images_resolved_at",
        "reviewed",
        "files_sha256",
        "files_count",
        "license_sha256",
        "notice_sha256",
    }
    assert pins["files_count"] == 1439
    text = gen.PINS_FILE.read_text()
    for fragment in ("tasks/", "solution", "tests/", "access/", "-cwe"):
        assert fragment not in text, fragment
    manifest = json.loads(gen.MANIFEST_FILE.read_text())
    assert set(manifest) == {"archive_sha256", "archive_bytes", "generated"}
    assert gen.SHA256.match(manifest["archive_sha256"]) and manifest["archive_bytes"] > 0
    generated = manifest["generated"]
    assert generated["schema"] == gen.SCHEMA and generated["set_id"] == gen.SET_ID
    assert generated["generator"] == {
        "module": gen.GENERATOR_MODULE,
        "version": gen.GENERATOR_VERSION,
    }
    assert generated["upstream"] == gen.upstream_block(pins)
    assert generated["upstream"]["files_sha256"] == pins["files_sha256"]
    ids = [t["task_id"] for t in generated["tasks"]]
    assert len(ids) == 100 and ids == sorted(ids) and all(gen.TASK_ID.match(t) for t in ids)
    # the set's directory holds pins, reviewed decisions and the manifest only
    assert sorted(p.name for p in gen.DATA_DIR.iterdir()) == ["generated.json", "pins.json"]


def test_main_writes_the_manifest(mirror, tmp_path, capsys):
    m, pins = mirror
    out = tmp_path / "a.tar"
    assert (
        gen.main(
            [
                "generate",
                "--inputs",
                str(m),
                "--out",
                str(out),
                "--work",
                str(tmp_path),
                "--pins",
                str(pins),
                "--manifest-out",
                str(tmp_path / "m.json"),
            ]
        )
        == 0
    )
    manifest = json.loads((tmp_path / "m.json").read_text())
    assert manifest["archive_sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
    assert capsys.readouterr().out.split() == [
        manifest["archive_sha256"],
        str(out.stat().st_size),
        "2",
        "tasks",
    ]
