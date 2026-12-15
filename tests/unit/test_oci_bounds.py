"""The trusted side parses builder output on the API VM, so every OCI and transfer parse is streamed
and capped. Scaled limits stand in for real sizes; nothing here allocates a bomb's expanded size."""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
import tracemalloc
from pathlib import Path

import pytest
from chutes_sandboxes_builder import oci, trusted
from chutes_sandboxes_builder.leakcheck import TaskTestsIndex, check_archive
from chutes_sandboxes_builder.trusted import ArtifactRefused, receive

from tests.fakes.oci_archive import make_oci_archive


def _members(archive: Path) -> dict[str, bytes]:
    with tarfile.open(archive) as tf:
        return {m.name: tf.extractfile(m).read() for m in tf if m.isfile()}


def _write(archive: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(archive, "w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def _layer_blob(archive: Path) -> str:
    image = oci.read_image(archive)
    return "blobs/sha256/" + image.layers[0]["digest"].split(":", 1)[1]


def test_layers_are_streamed_not_inflated_in_memory(tmp_path: Path) -> None:
    """A highly compressible 48 MiB layer is sized, digest-checked and leak-scanned with a
    peak allocation of a few MiB; before the fix the whole blob and its expansion were
    held in memory."""
    archive = tmp_path / "zeros.oci.tar"
    make_oci_archive(archive, [{"opt/zeros.bin": b"\0" * (48 * 1024**2)}])
    tracemalloc.start()
    try:
        size = oci.uncompressed_bytes(archive)
        findings = check_archive(archive, TaskTestsIndex())
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert size > 48 * 1024**2 and findings == []
    assert peak < 12 * 1024**2, f"peak {peak} bytes"


def test_an_image_over_the_uncompressed_cap_is_refused(tmp_path: Path, monkeypatch) -> None:
    archive = tmp_path / "bomb.oci.tar"
    make_oci_archive(archive, [{"opt/a": b"\0" * (3 * 1024**2)}, {"opt/b": b"\0" * 1024**2}])
    monkeypatch.setattr(oci, "MAX_IMAGE_UNCOMPRESSED", 2 * 1024**2)
    with pytest.raises(oci.OciError, match="uncompressed-size cap"):
        oci.uncompressed_bytes(archive)
    with pytest.raises(oci.OciError, match="uncompressed-size cap"):
        check_archive(archive, TaskTestsIndex())
    # The cap is the image's, across layers: neither layer alone exceeds 3.1 MiB.
    monkeypatch.setattr(oci, "MAX_IMAGE_UNCOMPRESSED", int(3.5 * 1024**2))
    with pytest.raises(oci.OciError, match="uncompressed-size cap"):
        oci.uncompressed_bytes(archive)


def test_a_tampered_layer_is_caught_by_the_streamed_digest(tmp_path: Path) -> None:
    archive = tmp_path / "img.oci.tar"
    make_oci_archive(archive, [{"opt/a": b"original" * 64}])
    files = _members(archive)
    files[_layer_blob(archive)] = gzip.compress(_pax_tar("opt/a", b"tampered", 8), mtime=0)
    _write(archive, files)
    with pytest.raises(oci.OciError, match="digest mismatch"):
        oci.uncompressed_bytes(archive)
    with pytest.raises(oci.OciError, match="digest mismatch"):
        check_archive(archive, TaskTestsIndex())


def test_outer_archive_shape_is_capped(tmp_path: Path, monkeypatch) -> None:
    archive = tmp_path / "img.oci.tar"
    make_oci_archive(archive, [{"opt/a": b"x"}])
    files = _members(archive)
    # compressed outer archives are not what buildah writes; they are refused
    packed = tmp_path / "packed.oci.tar"
    packed.write_bytes(gzip.compress(archive.read_bytes()))
    with pytest.raises(oci.OciError):
        oci.read_image(packed)
    # too many members
    monkeypatch.setattr(oci, "MAX_OCI_MEMBERS", 3)
    with pytest.raises(oci.OciError, match="too many members"):
        oci.read_image(archive)
    monkeypatch.undo()
    # a metadata file over its cap is never read whole
    big = tmp_path / "big-index.oci.tar"
    _write(big, {**files, "index.json": b" " * (oci.MAX_METADATA + 1)})
    with pytest.raises(oci.OciError, match="metadata cap"):
        oci.read_image(big)
    # duplicate names are ambiguous
    dup = tmp_path / "dup.oci.tar"
    with tarfile.open(dup, "w") as tf:
        for name, data in [*files.items(), ("index.json", files["index.json"])]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    with pytest.raises(oci.OciError, match="duplicate"):
        oci.read_image(dup)


def _pax_tar(name: str, payload: bytes, header_bytes: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo(name)
        info.size = len(payload)
        info.pax_headers = {"comment": "c" * header_bytes}
        tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def test_extension_headers_over_the_cap_are_refused_in_layers(tmp_path: Path) -> None:
    archive = tmp_path / "img.oci.tar"
    make_oci_archive(archive, [{"opt/a": b"x"}])
    files = _members(archive)
    layer = gzip.compress(_pax_tar("opt/a", b"x", 2 * 1024**2), mtime=0)
    old = _layer_blob(archive)
    digest = hashlib.sha256(layer).hexdigest()
    # Re-point the manifest at the new layer, then re-point the index at the new manifest.
    manifest_name = "blobs/sha256/" + oci.read_image(archive).manifest_digest.split(":", 1)[1]
    manifest = files.pop(manifest_name).replace(old.rsplit("/", 1)[1].encode(), digest.encode())
    del files[old]
    files["blobs/sha256/" + digest] = layer
    new_manifest = hashlib.sha256(manifest).hexdigest()
    files["blobs/sha256/" + new_manifest] = manifest
    files["index.json"] = files["index.json"].replace(
        manifest_name.rsplit("/", 1)[1].encode(), new_manifest.encode()
    )
    _write(archive, files)
    assert oci.read_image(archive).layers[0]["digest"] == "sha256:" + digest
    with pytest.raises(oci.OciError, match="extension header"):
        check_archive(archive, TaskTestsIndex())


def _stream(files: list[tuple[str, bytes]], pax: int = 0) -> io.BytesIO:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            if pax:
                info.pax_headers = {"comment": "c" * pax}
            tf.addfile(info, io.BytesIO(data))
    buf.seek(0)
    return buf


def test_receive_caps_extension_headers(tmp_path: Path) -> None:
    out = tmp_path / "work"
    out.mkdir()
    with pytest.raises(ArtifactRefused, match="extension header"):
        receive(_stream([("t.base.oci.tar", b"x")], pax=2 * 1024**2), out)
    assert list(out.iterdir()) == []


def test_receive_refuses_over_its_size_and_free_space_limits(tmp_path: Path, monkeypatch) -> None:
    files = [("t.base.oci.tar", b"a" * 4096), ("t.base.record.json", b"{}")]
    out = tmp_path / "size"
    out.mkdir()
    monkeypatch.setattr(trusted, "MAX_RECEIVED", 4096)
    with pytest.raises(ArtifactRefused, match="size cap"):
        receive(_stream(files), out)
    assert list(out.iterdir()) == []  # the archive already written is removed again
    monkeypatch.undo()
    out = tmp_path / "space"
    out.mkdir()
    monkeypatch.setattr(trusted, "MIN_FREE_AFTER", 1 << 62)
    with pytest.raises(ArtifactRefused, match="free space"):
        receive(_stream(files), out)
    assert list(out.iterdir()) == []
    monkeypatch.undo()
    out = tmp_path / "ok"
    out.mkdir()
    assert receive(_stream(files), out) == ["t.base.oci.tar", "t.base.record.json"]
    assert trusted.MAX_RECEIVED < 200 * 1000**3  # below the API VM's 200 GB disk


def test_verify_artifact_refuses_an_over_cap_image(tmp_path: Path, monkeypatch) -> None:
    """The trusted check turns every parser refusal into ArtifactRefused (nothing pushed)."""
    import json

    from chutes_sandboxes_builder.batch import run_batch

    from tests.fakes.builder_exec import FakeBuildExecutor
    from tests.unit.test_build_batch import SET_ID, TASK, _catalog, _spec, _upstream

    url, commit, task = _upstream(tmp_path)
    catalog = _catalog(url, commit)
    (outcome,) = run_batch(_spec(tmp_path, catalog), FakeBuildExecutor())
    assert outcome.status == "built"
    record = json.loads(Path(outcome.record).read_text())
    monkeypatch.setattr(oci, "MAX_IMAGE_UNCOMPRESSED", 64)
    with pytest.raises(ArtifactRefused, match="unreadable archive"):
        trusted.verify_artifact(
            catalog=catalog,
            set_id=SET_ID,
            task_id=TASK,
            variant="agent_ready",
            archive=Path(outcome.archive),
            record_path=Path(outcome.record),
            tests_dir=task / "tests",
        )
    assert record["image"]["uncompressed_bytes"] > 64


# ------------------------------------------------------------------------ the artifact graph


def _config_blob(archive: Path) -> str:
    return "blobs/sha256/" + oci.read_image(archive).config_digest.split(":", 1)[1]


def _rewrite_manifest(files: dict[str, bytes], change) -> None:
    """Rewrite the manifest (and index) after ``change(manifest)``, keeping digests right."""
    import json

    index = json.loads(files["index.json"])
    old = index["manifests"][0]["digest"]
    manifest = json.loads(files.pop("blobs/sha256/" + old.split(":", 1)[1]))
    change(manifest)
    raw = json.dumps(manifest).encode()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    files["blobs/sha256/" + digest.split(":", 1)[1]] = raw
    index["manifests"][0].update(digest=digest, size=len(raw))
    files["index.json"] = json.dumps(index).encode()


def _damaged(tmp_path: Path, how: str) -> Path:
    import json

    archive = tmp_path / f"{how}.oci.tar"
    make_oci_archive(archive, [{"etc/hello": b"hi\n"}])
    files = _members(archive)
    config = _config_blob(archive)
    layer = _layer_blob(archive)
    if how == "missing-config":
        del files[config]
    elif how == "tampered-config":
        files[config] = files[config].replace(b"amd64", b"arm64")
    elif how == "over-cap-config":
        big = json.dumps({"architecture": "amd64", "os": "linux", "pad": "x" * oci.MAX_METADATA})
        blob = big.encode()
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        del files[config]
        files["blobs/sha256/" + digest.split(":", 1)[1]] = blob
        _rewrite_manifest(files, lambda m: m["config"].update(digest=digest, size=len(blob)))
    elif how == "other-platform":
        blob = json.dumps({"architecture": "arm64", "os": "linux"}).encode()
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        del files[config]
        files["blobs/sha256/" + digest.split(":", 1)[1]] = blob
        _rewrite_manifest(files, lambda m: m["config"].update(digest=digest, size=len(blob)))
    elif how == "config-size":
        _rewrite_manifest(files, lambda m: m["config"].update(size=m["config"]["size"] + 1))
    elif how == "missing-layer":
        del files[layer]
    elif how == "layer-size":
        _rewrite_manifest(files, lambda m: m["layers"][0].update(size=m["layers"][0]["size"] + 1))
    elif how == "manifest-size":
        index = json.loads(files["index.json"])
        index["manifests"][0]["size"] += 1
        files["index.json"] = json.dumps(index).encode()
    else:
        raise AssertionError(how)
    _write(archive, files)
    return archive


DAMAGE = [
    "missing-config",
    "tampered-config",
    "over-cap-config",
    "other-platform",
    "config-size",
    "missing-layer",
    "layer-size",
    "manifest-size",
]


@pytest.mark.parametrize("how", DAMAGE)
def test_verify_image_checks_the_whole_artifact_graph(tmp_path: Path, how: str) -> None:
    """The configuration blob must exist, be bounded, match its digest and descriptor size and
    claim linux/amd64; every layer and the manifest must match their descriptor sizes."""
    with pytest.raises(oci.OciError):
        oci.verify_image(_damaged(tmp_path, how))


def test_verify_image_accepts_a_complete_archive(tmp_path: Path) -> None:
    """Negative: the complete archive passes and reports what the record carries."""
    archive = tmp_path / "ok.oci.tar"
    make_oci_archive(archive, [{"etc/hello": b"hi\n"}, {"etc/more": b"x" * 100}])
    image, total = oci.verify_image(archive)
    assert image == oci.read_image(archive)
    assert total == oci.uncompressed_bytes(archive)


def _built(tmp_path: Path):
    import json

    from chutes_sandboxes_builder.batch import run_batch

    from tests.fakes.builder_exec import FakeBuildExecutor
    from tests.unit.test_build_batch import _catalog, _spec, _upstream

    url, commit, task = _upstream(tmp_path)
    catalog = _catalog(url, commit)
    (outcome,) = run_batch(_spec(tmp_path, catalog), FakeBuildExecutor())
    assert outcome.status == "built"
    return catalog, task, Path(outcome.archive), Path(outcome.record), json


@pytest.mark.parametrize("how", ["missing-config", "tampered-config"])
def test_verify_artifact_refuses_an_archive_without_its_configuration(
    tmp_path: Path, how: str
) -> None:
    """The builder's archive keeps its index, manifest and layers but its configuration blob is gone
    (or altered). The record's digests still match the manifest, and the trusted side refuses it
    before any push."""
    from tests.unit.test_build_batch import SET_ID, TASK

    catalog, task, archive, record, _ = _built(tmp_path)
    files = _members(archive)
    config = _config_blob(archive)
    if how == "missing-config":
        del files[config]
    else:
        files[config] = files[config] + b" "
    _write(archive, files)
    with pytest.raises(ArtifactRefused, match="unreadable archive"):
        trusted.verify_artifact(
            catalog=catalog,
            set_id=SET_ID,
            task_id=TASK,
            variant="agent_ready",
            archive=archive,
            record_path=record,
            tests_dir=task / "tests",
        )


def test_verify_artifact_accepts_the_complete_build(tmp_path: Path) -> None:
    """Negative: the unaltered build passes the trusted check."""
    from tests.unit.test_build_batch import SET_ID, TASK

    catalog, task, archive, record, _ = _built(tmp_path)
    out = trusted.verify_artifact(
        catalog=catalog,
        set_id=SET_ID,
        task_id=TASK,
        variant="agent_ready",
        archive=archive,
        record_path=record,
        tests_dir=task / "tests",
    )
    assert out["manifest_digest"] == oci.read_image(archive).manifest_digest


# ----------------------------------------------------------------- an unreadable tests/ tree


def test_an_unreadable_tests_tree_is_a_clear_refusal(tmp_path: Path, monkeypatch) -> None:
    """The verifier (nobody) cannot traverse the materialized tasks root, so reading tests/ raises
    PermissionError. That is an ArtifactRefused naming the cause, which the CLI prints, never an
    uncaught traceback."""
    from chutes_sandboxes_builder import cli
    from chutes_sandboxes_builder.leakcheck import TaskTestsIndex

    from tests.unit.test_build_batch import SET_ID, TASK

    catalog, task, archive, record, json = _built(tmp_path)

    def unreadable(cls, tests_dir, test_patch=None):
        raise PermissionError(13, "Permission denied", str(tests_dir))

    monkeypatch.setattr(TaskTestsIndex, "from_dir", classmethod(unreadable))
    with pytest.raises(ArtifactRefused, match="not readable by the verifier"):
        trusted.verify_artifact(
            catalog=catalog,
            set_id=SET_ID,
            task_id=TASK,
            variant="agent_ready",
            archive=archive,
            record_path=record,
            tests_dir=task / "tests",
        )
    catalog_file = tmp_path / "catalog.json"
    catalog_file.write_text(json.dumps(catalog))
    argv = [
        "verify-artifact",
        "--catalog",
        str(catalog_file),
        "--catalog-sha256",
        __import__("hashlib").sha256(catalog_file.read_bytes()).hexdigest(),
        "--set",
        SET_ID,
        "--task",
        TASK,
        "--variant",
        "agent_ready",
        "--archive",
        str(archive),
        "--record",
        str(record),
        "--tests",
        str(task / "tests"),
    ]
    assert cli.main(argv) == 4  # "refused: ..." on stderr, exit 4


@pytest.mark.skipif(__import__("os").geteuid() == 0, reason="root traverses any directory")
def test_an_untraversable_tasks_root_is_a_clear_refusal(tmp_path: Path) -> None:
    """The same with a real untraversable directory (the is_dir() PermissionError)."""
    from tests.unit.test_build_batch import SET_ID, TASK

    catalog, task, archive, record, _ = _built(tmp_path)
    task.chmod(0o000)
    try:
        with pytest.raises(ArtifactRefused, match="not readable by the verifier"):
            trusted.verify_artifact(
                catalog=catalog,
                set_id=SET_ID,
                task_id=TASK,
                variant="agent_ready",
                archive=archive,
                record_path=record,
                tests_dir=task / "tests",
            )
    finally:
        task.chmod(0o755)


# ----------------------------------------------------------------------- an incomplete index


@pytest.mark.skipif(__import__("os").geteuid() == 0, reason="root reads any directory")
@pytest.mark.parametrize("which", ["tests", "nested"])
def test_an_unreadable_tests_tree_never_lets_a_leak_through(tmp_path: Path, which: str) -> None:
    """An artifact carries a copy of a task test file outside /tests (re-recorded, so every other
    check passes). With tests/ readable the trusted re-check refuses the leak. With tests/ or a
    directory inside it unreadable by the verifier the re-check used to accept it (empty or partial
    index); now it is refused as unreadable."""
    import json

    from tests.unit.test_build_batch import SET_ID, TASK

    catalog, task, archive, record, _ = _built(tmp_path)
    tests = task / "tests"
    nested = tests / "deep"
    nested.mkdir()
    secret = b"assert solution() == 42  # a task test\n" * 16
    (nested / "test_secret.py").write_bytes(secret)
    make_oci_archive(archive, [{"opt/app/copied_test.py": secret}])
    image, total = oci.read_image(archive), oci.uncompressed_bytes(archive)
    data = json.loads(record.read_bytes())
    data["image"].update(
        manifest_digest=image.manifest_digest,
        config_digest=image.config_digest,
        uncompressed_bytes=total,
    )
    record.write_text(json.dumps(data))
    kwargs = dict(
        catalog=catalog,
        set_id=SET_ID,
        task_id=TASK,
        variant="agent_ready",
        archive=archive,
        record_path=record,
        tests_dir=tests,
    )
    with pytest.raises(ArtifactRefused, match="test file content"):
        trusted.verify_artifact(**kwargs)
    target = tests if which == "tests" else nested
    target.chmod(0o000)
    try:
        with pytest.raises(ArtifactRefused, match="not readable by the verifier"):
            trusted.verify_artifact(**kwargs)
    finally:
        target.chmod(0o755)
