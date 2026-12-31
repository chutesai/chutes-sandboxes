"""Safe archives: caps, traversal and link handling (unit level)."""

from __future__ import annotations

import gzip
import io
import os
import tarfile
from pathlib import Path

import pytest

from chutes_sandboxes import archives, evidence
from chutes_sandboxes.archives import ArchiveRefused, make_tar_gz, member_sizes, safe_extract


def _tar(files: dict[str, bytes], gz: bool = True) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue()) if gz else buf.getvalue()


def test_round_trip(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "a").mkdir(parents=True)
    (src / "a/f.txt").write_bytes(b"hello")
    (src / "run.sh").write_bytes(b"#!/bin/sh\n")
    (src / "run.sh").chmod(0o755)
    data = make_tar_gz(src)
    out = tmp_path / "out"
    assert sorted(safe_extract(data, out)) == ["a/f.txt", "run.sh"]
    assert (out / "a/f.txt").read_bytes() == b"hello"
    assert (out / "run.sh").stat().st_mode & 0o111


def test_oversized_member_refused(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(archives, "MAX_FILE", 10)
    with pytest.raises(ArchiveRefused):
        safe_extract(_tar({"big": b"x" * 11}), tmp_path / "o")


def test_too_many_members_refused(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(archives, "MAX_MEMBERS", 3)
    with pytest.raises(ArchiveRefused):
        safe_extract(_tar({f"f{i}": b"x" for i in range(5)}), tmp_path / "o")


def test_total_and_ratio_caps(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(archives, "MAX_TOTAL", 100)
    with pytest.raises(ArchiveRefused):
        safe_extract(_tar({"a": b"x" * 60, "b": b"y" * 60}), tmp_path / "o")
    monkeypatch.setattr(archives, "MAX_TOTAL", 2 * 1024**3)
    bomb = _tar({"z": b"\0" * (4 * 1024 * 1024)})
    with pytest.raises(ArchiveRefused):
        safe_extract(bomb, tmp_path / "p")
    small = _tar({"reward.txt": b"1\n"})  # tar padding of a tiny archive is not a bomb
    assert safe_extract(small, tmp_path / "q") == ["reward.txt"]


@pytest.mark.parametrize("name", ["../x", "/abs", "a/../../x", "C:/x"])
def test_escapes_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(ArchiveRefused):
        safe_extract(_tar({name: b"x"}), tmp_path / "o")
    assert not (tmp_path / "x").exists()


def test_links_and_devices_never_written(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, target in (
            ("s", tarfile.SYMTYPE, "/etc"),
            ("h", tarfile.LNKTYPE, "x"),
            ("d", tarfile.CHRTYPE, ""),
            ("p", tarfile.FIFOTYPE, ""),
        ):
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, target
            tf.addfile(info)
    assert safe_extract(gzip.compress(buf.getvalue()), tmp_path / "o") == []
    assert list((tmp_path / "o").iterdir()) == []


def test_preexisting_symlink_in_target_is_not_followed(tmp_path: Path) -> None:
    out = tmp_path / "o"
    out.mkdir()
    (tmp_path / "elsewhere").mkdir()
    (out / "dir").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ArchiveRefused):
        safe_extract(_tar({"dir/f": b"x"}), out)
    assert not (tmp_path / "elsewhere/f").exists()


def test_member_sizes_refuses_escape() -> None:
    assert member_sizes(_tar({"./a/b": b"1"})) == {"a/b": 1}
    with pytest.raises(ArchiveRefused):
        member_sizes(_tar({"../a": b"1"}))


# ----------------------------------------------------------------- extension-header bombs


def _pax_bomb(size: int = 4 * 1024 * 1024) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("reward.txt")
        info.pax_headers = {"comment": "a" * size}
        info.size = 2
        tf.addfile(info, io.BytesIO(b"1\n"))
    return gzip.compress(buf.getvalue(), compresslevel=9)


def _gnu_longname_bomb() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        info = tarfile.TarInfo("d/" * (1024 * 1024))
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    return gzip.compress(buf.getvalue(), compresslevel=9)


def _excluded_bomb() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in (("keep.txt", b"1"), ("skip.bin", b"\0" * (8 * 1024 * 1024))):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue(), compresslevel=9)


@pytest.mark.parametrize("make", [_pax_bomb, _gnu_longname_bomb], ids=["pax", "gnu-longname"])
def test_extension_header_bombs_are_refused(tmp_path: Path, make) -> None:
    data = make()
    assert len(data) < 64 * 1024  # small on the wire
    with pytest.raises(ArchiveRefused):
        safe_extract(data, tmp_path / "o")
    with pytest.raises(ArchiveRefused):
        member_sizes(data)
    assert not any((tmp_path / "o").rglob("*"))


def test_metadata_under_the_header_cap_still_counts_toward_the_ratio(tmp_path, monkeypatch):
    """PAX payloads below the per-header cap are expanded bytes too."""
    monkeypatch.setattr(archives, "MAX_EXT_HEADER", 64 * 1024 * 1024)
    with pytest.raises(ArchiveRefused) as info:
        safe_extract(_pax_bomb(), tmp_path / "o")
    assert "ratio" in str(info.value)


def test_filtered_out_member_still_counts_toward_the_caps(tmp_path: Path) -> None:
    """A member the download filter skips is decompressed while tar walks past it; the caps
    count it, so a bomb hidden in an excluded file is refused."""
    with pytest.raises(ArchiveRefused):
        safe_extract(_excluded_bomb(), tmp_path / "o", select=lambda name: name == "keep.txt")
    with pytest.raises(ArchiveRefused):
        member_sizes(_excluded_bomb())


def test_ordinary_archives_still_extract(tmp_path: Path) -> None:
    data = _tar({"logs/a.txt": b"x" * 5000, "reward.json": b'{"reward": 1}'})
    assert sorted(safe_extract(data, tmp_path / "o")) == ["logs/a.txt", "reward.json"]
    assert sorted(member_sizes(data)) == ["logs/a.txt", "reward.json"]
    assert sorted(safe_extract(_tar({"x": b"1"}, gz=False), tmp_path / "p")) == ["x"]


# ------------------------------------------------------------------------------ link chains

N = 30


def _deep_root_link(task: Path) -> str:
    """``d0/…/d29/sl`` -> 30 ``..``: the task root, lexically inside."""
    import os

    deep = "/".join(f"d{i}" for i in range(N))
    (task / deep).mkdir(parents=True)
    os.symlink("/".join([".."] * N), task / deep / "sl")
    return f"{deep}/sl"


@pytest.mark.parametrize("name", ["instruction.md", "task.toml", "tests/test.sh"])
def test_a_chained_link_out_of_the_tree_is_refused(tmp_path: Path, name: str) -> None:
    """Each link's text stays inside, but the chain resolves to a host file."""
    import os

    host = tmp_path / "host" / "runner-token"
    host.parent.mkdir()
    host.write_text("SECRET")
    task = tmp_path / "tasks" / "task1"
    (task / "tests").mkdir(parents=True)
    hop = _deep_root_link(task)
    depth = name.count("/")
    prefix = "../" * depth
    os.symlink(prefix + f"{hop}/" + "/".join([".."] * N) + str(host), task / name)
    with pytest.raises(ArchiveRefused, match="resolves outside|dangles"):
        archives.check_tree_links(task)


def test_a_chained_directory_link_out_of_the_tree_is_refused(tmp_path: Path) -> None:
    """A linked directory used as an upload root (``tests``) that resolves out."""
    import os

    outside = tmp_path / "host-dir"
    outside.mkdir()
    task = tmp_path / "tasks" / "task1"
    task.mkdir(parents=True)
    hop = _deep_root_link(task)
    os.symlink(f"{hop}/" + "/".join([".."] * N) + str(outside), task / "tests")
    with pytest.raises(ArchiveRefused):
        archives.check_tree_links(task)


@pytest.mark.parametrize("kind", ["dangling", "loop"])
def test_dangling_and_looping_links_are_refused(tmp_path: Path, kind: str) -> None:
    import os

    task = tmp_path / "task"
    task.mkdir()
    if kind == "dangling":
        os.symlink("missing.txt", task / "a")
    else:
        os.symlink("b", task / "a")
        os.symlink("a", task / "b")
    with pytest.raises(ArchiveRefused, match="dangles or loops"):
        archives.check_tree_links(task)


def test_in_tree_chains_and_linked_directories_are_allowed(tmp_path: Path) -> None:
    """Negative: links that resolve inside, through a chain or a linked directory, pass."""
    import os

    task = tmp_path / "task"
    (task / "real" / "sub").mkdir(parents=True)
    (task / "real" / "sub" / "f.txt").write_text("x")
    os.symlink("real", task / "dirlink")
    os.symlink("dirlink/sub/f.txt", task / "chain")
    os.symlink("../chain", task / "real" / "back")
    hop = _deep_root_link(task)
    os.symlink(f"{hop}/real/sub/f.txt", task / "via-root-hop")
    archives.check_tree_links(task)


def _ends_at_end_blocks(data: bytes) -> bool:
    """The gunzipped stream is the members, then exactly two zero blocks, and nothing after."""
    raw = gzip.decompress(data)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        tf.getmembers()
        end = tf.offset
    return raw[end:] == b"\0" * (2 * tarfile.BLOCKSIZE)


@pytest.mark.parametrize(
    "files",
    [
        {},
        # four agent-log layouts that podman cp under sandboxd fails on when bytes follow the end
        *(
            {"recording.cast": 10_121, "terminus_2.pane": 5_233, "trajectory.json": size}
            for size in (9_704, 11_240, 44_008, 72_168)
        ),
        {f"d{i}/f{j}.bin": 97_003 + i * 131 + j for i in range(4) for j in range(10)},
    ],
)
def test_make_tar_gz_ends_at_its_end_of_archive_blocks(tmp_path: Path, files) -> None:
    """tarfile pads to a 10,240 B record after the end-of-archive blocks, and podman 5.7.0's
    ``podman cp -`` exits non-zero after a complete extraction when bytes it never reads follow them
    in some layouts (sandboxd records ``file_not_found``). make_tar_gz ends at the second end block,
    and the archive still round-trips."""
    src = tmp_path / "src"
    src.mkdir()
    for name, size in files.items():
        (src / name).parent.mkdir(parents=True, exist_ok=True)
        (src / name).write_bytes(bytes(range(256)) * (size // 256) + b"x" * (size % 256))
    data = make_tar_gz(src)
    assert _ends_at_end_blocks(data)
    out = tmp_path / "out"
    assert sorted(safe_extract(data, out)) == sorted(files)
    for name in files:
        assert (out / name).read_bytes() == (src / name).read_bytes()


# ------------------------------- client 0.5.1: an archive upload in parts of at most 30 MiB
# The site takes at most 30 MiB per request, and the client splits larger uploads into tar
# parts.


def _raw(part: bytes) -> bytes:
    return gzip.decompress(part) if part[:2] == b"\x1f\x8b" else part


def _members(data: bytes) -> list[tuple[str, bytes, bytes | None, int]]:
    """Each member's name, type, content (regular files) and mode, in order."""
    out = []
    with tarfile.open(fileobj=io.BytesIO(_raw(data)), mode="r:") as tf:
        for member in tf.getmembers():
            source = tf.extractfile(member) if member.isreg() else None
            out.append((member.name, member.type, source.read() if source else None, member.mode))
    return out


def _ends_at_its_end_blocks(part: bytes) -> bool:
    raw = _raw(part)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        tf.getmembers()
        end = tf.offset
    return raw[end:] == b"\0" * (2 * tarfile.BLOCKSIZE)


def _tree(root: Path) -> dict[str, bytes]:
    files = {}
    for i in range(6):
        for j in range(5):
            name = f"d{i}/sub{j % 2}/f{j}.bin"
            data = os.urandom(3_000 + 997 * j) + bytes(4_000)  # half random, half zeros
            files[name] = data
    files["run.sh"] = b"#!/bin/sh\necho ok\n"
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    (root / "run.sh").chmod(0o755)
    (root / "empty").mkdir()
    return files


def test_an_archive_that_fits_is_its_own_one_part() -> None:
    data = _tar({"a.txt": b"x" * 100})
    (part,) = archives.tar_parts(data)
    assert part is data


@pytest.mark.parametrize("compressed", [True, False])
def test_a_larger_archive_goes_in_parts_that_extract_to_it(tmp_path, monkeypatch, compressed):
    """Client 0.5.1 (the limit 64 KiB here): an archive over the limit, gzip or plain, becomes
    tar parts, each at most the limit and ending at its end-of-archive blocks; their members, in
    order, are the archive's (each directory before what it holds, modes kept), and extracting
    them in order into one directory gives the archive's tree."""
    limit = 64 * 1024
    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", limit)
    src = tmp_path / "src"
    files = _tree(src)
    data = make_tar_gz(src)
    if not compressed:
        data = gzip.decompress(data)
    assert len(data) > limit
    parts = archives.tar_parts(data)
    assert len(parts) > 1 and all(len(part) <= limit for part in parts)
    assert all(_ends_at_its_end_blocks(part) for part in parts)
    assert [m for part in parts for m in _members(part)] == _members(data)
    out = tmp_path / "out"
    for part in parts:
        safe_extract(part, out)
    for name, content in files.items():
        assert (out / name).read_bytes() == content
    assert (out / "empty").is_dir()


def test_the_parts_are_at_most_30_mib(tmp_path) -> None:
    """At the site's limit: three files of 12 MiB of random bytes (36 MiB that do not compress)
    go in two parts, each at most 31,457,280 B, with their members in order."""
    files = {f"f{i}.bin": os.urandom(12 * 1024 * 1024) for i in range(3)}
    data = _tar(files, gz=False)
    parts = archives.tar_parts(data)
    assert archives.UPLOAD_BODY_MAX_BYTES == 31_457_280
    assert len(parts) == 2 and all(len(part) <= 31_457_280 for part in parts)
    assert [m for part in parts for m in _members(part)] == _members(data)


def test_a_part_is_within_sandboxds_expanded_cap(monkeypatch) -> None:
    """A part is at most what sandboxd expands (``UPLOAD_EXPANDED_MAX_BYTES``, 200 KiB here) as
    well as at most the limit (64 KiB): a gzip archive of 1.25 MiB that compresses well goes one
    160 KiB file to a part, though two would compress within the limit."""
    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    monkeypatch.setattr(archives, "UPLOAD_EXPANDED_MAX_BYTES", 200 * 1024)
    files = {f"z{i}.bin": bytes(150 * 1024) + os.urandom(10 * 1024) for i in range(8)}
    data = _tar(files)
    assert len(data) > 64 * 1024
    parts = archives.tar_parts(data)
    assert len(parts) == 8
    assert all(len(_raw(part)) <= 200 * 1024 and len(part) <= 64 * 1024 for part in parts)
    assert [m for part in parts for m in _members(part)] == _members(data)


def test_a_member_that_cannot_fit_a_part_is_refused_before_any_request(monkeypatch) -> None:
    """A file whose own archive is over the limit, compressed, is ``payload_too_large`` (named);
    bytes that are not an archive are ``invalid_request``."""
    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    data = _tar({"small.txt": b"x", "big.bin": os.urandom(80 * 1024)})
    with pytest.raises(archives.ChutesRequestError) as too_large:
        archives.tar_parts(data)
    assert too_large.value.error_code == "payload_too_large" and "big.bin" in str(too_large.value)
    with pytest.raises(archives.ChutesRequestError) as unreadable:
        archives.tar_parts(os.urandom(80 * 1024))
    assert unreadable.value.error_code == "invalid_request"


def test_a_member_over_sandboxds_expanded_cap_is_refused_however_well_it_compresses(monkeypatch):
    """With the limit at 64 KiB and sandboxd's expanded cap at 200 KiB here: in an archive over
    the limit, a member whose own plain archive is over the expanded cap is refused
    ``payload_too_large`` before any request, though it gzips well within the limit."""
    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    monkeypatch.setattr(archives, "UPLOAD_EXPANDED_MAX_BYTES", 200 * 1024)
    files = {f"r{i}.bin": os.urandom(30 * 1024) for i in range(3)}
    files["zeros.bin"] = bytes(300 * 1024)
    data = _tar(files)
    assert len(data) > 64 * 1024 and len(_tar({"zeros.bin": bytes(300 * 1024)})) < 64 * 1024
    with pytest.raises(archives.ChutesRequestError) as refused:
        archives.tar_parts(data)
    assert refused.value.error_code == "payload_too_large" and "zeros.bin" in str(refused.value)


def test_a_part_holds_at_most_sandboxds_member_cap(monkeypatch) -> None:
    """sandboxd refuses an upload of more than 65,536 members (``UPLOAD_MAX_MEMBERS``), so a part
    closes at that many members as well as at 30 MiB. Here the cap is 10 and the limit 64 KiB: 25
    small files go 10, 10 and 5 to a part, in order."""
    assert archives.UPLOAD_MAX_MEMBERS == 65_536
    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    monkeypatch.setattr(archives, "UPLOAD_MAX_MEMBERS", 10)
    files = {f"f{i:02d}.bin": os.urandom(3 * 1024) for i in range(25)}
    data = _tar(files, gz=False)
    parts = archives.tar_parts(data)
    assert [len(_members(part)) for part in parts] == [10, 10, 5]
    assert [m for part in parts for m in _members(part)] == _members(data)


def test_eighty_thousand_members_go_in_parts_within_the_member_cap() -> None:
    """At the real caps: 80,000 empty files and two files of 20 MiB of random bytes (about 42 MiB
    gzip). sandboxd refuses a part of more than 65,536 members ("more than 65536 members"), so no
    part holds more than 65,536 members, each is at most 30 MiB, and the members keep their
    order."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for i in range(80_000):
            info = tarfile.TarInfo(f"./e/{i:06d}")
            tf.addfile(info)
        for k in range(2):
            big = os.urandom(20 * 1024 * 1024)
            info = tarfile.TarInfo(f"./z_big{k}.bin")
            info.size = len(big)
            tf.addfile(info, io.BytesIO(big))
    data = gzip.compress(buffer.getvalue()[: tf.offset], compresslevel=6)
    assert len(data) > archives.UPLOAD_BODY_MAX_BYTES
    parts = archives.tar_parts(data)
    counts = [len(_members(part)) for part in parts]
    assert max(counts) <= 65_536 and sum(counts) == 80_002
    assert all(len(part) <= archives.UPLOAD_BODY_MAX_BYTES for part in parts)
    names = [name for part in parts for name, _type, _content, _mode in _members(part)]
    assert names == [f"./e/{i:06d}" for i in range(80_000)] + ["./z_big0.bin", "./z_big1.bin"]


def test_an_archive_over_the_limit_that_holds_no_member_is_refused(monkeypatch) -> None:
    """Bytes over the limit that read as an empty archive (zero blocks) are ``invalid_request``
    before any request, not an empty list of parts."""
    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    with pytest.raises(archives.ChutesRequestError) as refused:
        archives.tar_parts(bytes(80 * 1024))
    assert refused.value.error_code == "invalid_request"
    assert "holds no member" in str(refused.value)


# A sparse member. tarfile writes none, so these are built by hand as
# GNU tar writes them: GNU's old sparse type ``S`` (``--format=gnu --sparse``) and the PAX GNU
# sparse formats (``--format=pax --sparse --sparse-version=1.0``, 0.1, 0.0). Each holds ``DATA`` at
# the end of a file of ``REAL`` bytes (one map entry).
SPARSE_DATA = b"sparse tail\n" * 100
SPARSE_REAL = 1024 * 1024


def _old_gnu_sparse(name: str, real: int = SPARSE_REAL) -> bytes:
    """One old GNU sparse member (header and data blocks): the map entry at 386 (offset and
    numbytes, 12 octal digits each), ``isextended`` 0 at 482 and the real size ``real`` at 483."""
    info = tarfile.TarInfo(name)
    info.type = tarfile.GNUTYPE_SPARSE
    info.size = len(SPARSE_DATA)
    header = bytearray(info.tobuf(tarfile.GNU_FORMAT, tarfile.ENCODING, "surrogateescape"))
    assert len(header) == tarfile.BLOCKSIZE
    header[386:398] = tarfile.itn(real - len(SPARSE_DATA), 12, tarfile.GNU_FORMAT)
    header[398:410] = tarfile.itn(len(SPARSE_DATA), 12, tarfile.GNU_FORMAT)
    header[482] = 0
    header[483:495] = tarfile.itn(real, 12, tarfile.GNU_FORMAT)
    header[148:156] = b" " * 8
    header[148:155] = b"%06o\0" % sum(header)
    padding = bytes(-len(SPARSE_DATA) % tarfile.BLOCKSIZE)
    return bytes(header) + SPARSE_DATA + padding


def _pax_sparse(name: str, version: str, real: int = SPARSE_REAL) -> tuple[tarfile.TarInfo, bytes]:
    """A PAX GNU sparse member of ``version`` (``1.0``, ``0.1``, ``0.0``) of real size ``real``,
    or ``other``: a ``GNU.sparse.*`` record of a version tarfile does not read (major 2)."""
    hole = real - len(SPARSE_DATA)
    content = SPARSE_DATA
    if version == "1.0":
        sparse_map = f"1\n{hole}\n{len(SPARSE_DATA)}\n".encode()
        content = sparse_map + bytes(-len(sparse_map) % tarfile.BLOCKSIZE) + SPARSE_DATA
        info = tarfile.TarInfo(f"./GNUSparseFile.0/{name}")
        records = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": name}
        records["GNU.sparse.realsize"] = str(real)
    elif version == "0.1":
        info = tarfile.TarInfo(name)
        records = {"GNU.sparse.size": str(real), "GNU.sparse.numblocks": "1"}
        records["GNU.sparse.map"] = f"{hole},{len(SPARSE_DATA)}"
    elif version == "0.0":
        info = tarfile.TarInfo(name)
        records = {"GNU.sparse.size": str(real), "GNU.sparse.numblocks": "1"}
        records.update(
            {"GNU.sparse.offset": str(hole), "GNU.sparse.numbytes": str(len(SPARSE_DATA))}
        )
    else:
        info = tarfile.TarInfo(f"./GNUSparseFile.0/{name}")
        records = {"GNU.sparse.major": "2", "GNU.sparse.minor": "0", "GNU.sparse.name": name}
    info.size = len(content)
    info.pax_headers = records
    return info, content


def _with_sparse(form: str) -> bytes:
    """A plain archive over 64 KiB: 40 KiB of random bytes, the sparse member ``./sparse.bin``
    in ``form`` (``gnu``, or a PAX version), then another 40 KiB file."""
    head, tail = os.urandom(40 * 1024), os.urandom(40 * 1024)
    if form == "gnu":
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as tf:
            info = tarfile.TarInfo("./head.bin")
            info.size = len(head)
            tf.addfile(info, io.BytesIO(head))
            first = buffer.getvalue()[: tf.offset]
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as tf:
            info = tarfile.TarInfo("./tail.bin")
            info.size = len(tail)
            tf.addfile(info, io.BytesIO(tail))
            last = buffer.getvalue()[: tf.offset]
        return first + _old_gnu_sparse("./sparse.bin") + last + bytes(2 * tarfile.BLOCKSIZE)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("./head.bin")
        info.size = len(head)
        tf.addfile(info, io.BytesIO(head))
        sparse, content = _pax_sparse("./sparse.bin", form)
        tf.addfile(sparse, io.BytesIO(content))
        info = tarfile.TarInfo("./tail.bin")
        info.size = len(tail)
        tf.addfile(info, io.BytesIO(tail))
    return buffer.getvalue()[: tf.offset] + bytes(2 * tarfile.BLOCKSIZE)


@pytest.mark.parametrize("form", ["gnu", "1.0", "0.1", "0.0", "other"])
def test_an_archive_to_split_that_holds_a_sparse_member_is_refused(monkeypatch, form) -> None:
    """With the limit at 64 KiB here: a sparse member's header, written again over the content
    tarfile reads, would not describe it (sandboxd refuses the old GNU form's part, and a PAX 1.0
    part is corrupt). An archive over the limit holding a sparse member, in
    GNU's old form or any PAX GNU sparse form, is ``invalid_request`` naming the member, before
    any request; the same archive within the limit is its own one part, sent as it is."""
    data = _with_sparse(form)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
        names = tf.getnames()
        sparse = [m for m in tf.getmembers() if "sparse" in m.name]
    assert len(sparse) == 1 and names[0] == "./head.bin" and names[-1] == "./tail.bin"
    if form != "other":
        assert sparse[0].issparse() and sparse[0].name == "./sparse.bin"
    monkeypatch.setattr(archives, "UPLOAD_BODY_MAX_BYTES", 64 * 1024)
    assert len(data) > 64 * 1024
    with pytest.raises(archives.ChutesRequestError) as refused:
        archives.tar_parts(data)
    assert refused.value.error_code == "invalid_request"
    assert f"{sparse[0].name!r} is a sparse member" in str(refused.value)
    (part,) = archives.tar_parts(data, limit=len(data))
    assert part is data


# Client 0.7.1: a sparse member counts at its real size, not the bytes the archive stores
# for it. tarfile fills its holes with zero bytes; before 0.7.1 the extractor's expanded-size and
# ratio caps counted only the decompressed stream, and the export reader had no total, so a few
# KiB of headers could expand to many GiB. MiB is the unit of the real sizes below.
MiB = 1024 * 1024
SPARSE_FORMS = ["gnu", "1.0", "0.1", "0.0"]


def _sparse_archive(form: str, real: int, names: tuple[str, ...] = ("./sparse.bin",)) -> bytes:
    """A plain archive holding only sparse members of ``form``, each ``SPARSE_DATA`` at the end of
    ``real`` bytes: a few KiB, whatever ``real`` is."""
    if form == "gnu":
        members = b"".join(_old_gnu_sparse(name, real) for name in names)
        return members + bytes(2 * tarfile.BLOCKSIZE)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name in names:
            info, content = _pax_sparse(name, form, real)
            tf.addfile(info, io.BytesIO(content))
    return buffer.getvalue()[: tf.offset] + bytes(2 * tarfile.BLOCKSIZE)


def _expected_sparse(real: int) -> bytes:
    return bytes(real - len(SPARSE_DATA)) + SPARSE_DATA


@pytest.mark.parametrize("form", SPARSE_FORMS)
def test_a_sparse_member_counts_at_its_real_size_against_the_expanded_cap(
    tmp_path: Path, monkeypatch, form
) -> None:
    """The expanded-size cap alone (the ratio cap set out of reach): a sparse member of 8 MiB
    against a 4 MiB cap is refused by ``safe_extract`` before any of its bytes is written, and by
    ``member_sizes``, though the archive is a few KiB."""
    data = _sparse_archive(form, 8 * MiB)
    assert len(data) < 8 * 1024
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
        (member,) = tf.getmembers()
    assert member.issparse() and member.size == 8 * MiB == archives.real_size(member)
    monkeypatch.setattr(archives, "MAX_TOTAL", 4 * MiB)
    monkeypatch.setattr(archives, "MAX_RATIO", 10**9)
    out = tmp_path / "o"
    with pytest.raises(ArchiveRefused, match="expanded-size cap"):
        safe_extract(data, out)
    assert not (out / "sparse.bin").exists()
    with pytest.raises(ArchiveRefused, match="expanded-size cap"):
        member_sizes(data)


@pytest.mark.parametrize("form", SPARSE_FORMS)
def test_a_sparse_bomb_is_refused_by_the_ratio_cap(tmp_path: Path, form) -> None:
    """The default caps: a few KiB that expand to 8 MiB of holes are over 200:1 once more than
    1 MiB has expanded, so ``safe_extract`` and ``member_sizes`` refuse them, nothing written."""
    data = _sparse_archive(form, 8 * MiB)
    out = tmp_path / "o"
    with pytest.raises(ArchiveRefused, match="expansion-ratio cap"):
        safe_extract(data, out)
    assert not (out / "sparse.bin").exists()
    with pytest.raises(ArchiveRefused, match="expansion-ratio cap"):
        member_sizes(data)


@pytest.mark.parametrize("form", SPARSE_FORMS)
def test_a_sparse_member_within_the_caps_still_extracts_at_its_real_size(
    tmp_path: Path, monkeypatch, form
) -> None:
    """A sparse member of 1 MiB among 80 KiB of other files (13:1) extracts as before, its holes
    as zero bytes; the per-file cap holds its real size (as it did before 0.7.1)."""
    data = _with_sparse(form)
    out = tmp_path / "o"
    assert sorted(safe_extract(data, out)) == ["head.bin", "sparse.bin", "tail.bin"]
    assert (out / "sparse.bin").read_bytes() == _expected_sparse(SPARSE_REAL)
    sizes = member_sizes(data)
    assert sorted(sizes) == ["head.bin", "sparse.bin", "tail.bin"]
    assert sizes["sparse.bin"] == SPARSE_REAL
    monkeypatch.setattr(archives, "MAX_FILE", SPARSE_REAL - 1)
    with pytest.raises(ArchiveRefused, match="per-file cap: sparse.bin"):
        safe_extract(data, tmp_path / "p")


@pytest.mark.parametrize("form", SPARSE_FORMS)
def test_the_export_reader_counts_sparse_members_at_their_real_size(monkeypatch, form) -> None:
    """``evidence.read_export``: members count at their real size against ``MAX_EXPORT_BYTES``
    together (here 3 MiB; two sparse members of 2 MiB each, in an export of a few KiB) and
    against ``MAX_MEMBER_BYTES`` each (here 1 MiB; held before 0.7.1); one such member within
    the bounds reads at its real size, its holes as zero bytes."""
    two = _sparse_archive(form, 2 * MiB, names=("a.bin", "b.bin"))
    assert len(two) < 16 * 1024
    one = _sparse_archive(form, 2 * MiB, names=("a.bin",))
    assert evidence.read_export(one).members == {"a.bin": _expected_sparse(2 * MiB)}
    monkeypatch.setattr(evidence, "MAX_EXPORT_BYTES", 3 * MiB)
    with pytest.raises(evidence.EvidenceError, match="members are over the reader's bound"):
        evidence.read_export(two)
    assert evidence.read_export(one).members == {"a.bin": _expected_sparse(2 * MiB)}
    monkeypatch.setattr(evidence, "MAX_MEMBER_BYTES", 1 * MiB)
    with pytest.raises(evidence.EvidenceError, match="export member a.bin is over"):
        evidence.read_export(one)


def test_real_size_takes_the_larger_of_the_sparse_records() -> None:
    """``archives.real_size``: a PAX sparse member's ``GNU.sparse.realsize`` or ``GNU.sparse.size``
    when it is larger than the size tarfile reports; a member that is not sparse is its size."""
    info = tarfile.TarInfo("x")
    info.size = 10
    assert archives.real_size(info) == 10
    info.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.realsize": str(5 * MiB)}
    assert archives.real_size(info) == 5 * MiB
    info.pax_headers = {"GNU.sparse.size": str(6 * MiB), "GNU.sparse.realsize": "7"}
    assert archives.real_size(info) == 6 * MiB
