"""Safe archive extraction for Harbor downloads, the one-member archive of every
one-file upload (``write_archive``), and the parts of an archive
upload larger than the site takes in one request (``tar_parts``; client 0.5.1).

Harbor extracts with ``transfer_tar_filter`` (the data filter with devices skipped). This package
extracts only through ``safe_extract``, which adds the caps Harbor lacks and writes regular files
and directories only:

- at most 100,000 members;
- at most 2 GiB expanded, and 1 GiB per file;
- an expansion ratio of at most 200:1 (applied once more than 1 MiB has expanded, so a
  tiny archive's tar padding is never mistaken for a bomb);
- the expanded-size and ratio caps count **every** decompressed byte (headers, PAX/GNU
  extension data, and members skipped by a filter), because the stream is bounded before tar
  parses it; an extension header over 1 MiB refuses the archive;
- a sparse member (``_sparse``) counts at its real size (``real_size``), not at the bytes the
  archive stores for it: tarfile fills its holes with zero bytes, so the holes count toward the
  expanded-size and ratio caps as each member is reached, before any of its bytes is written,
  and the per-file cap holds its real size (client 0.7.1);
- absolute names and ``..`` traversal refuse the whole archive; links, devices and FIFOs are
  never written. Nothing is written outside the target.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import posixpath
import tarfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any

from chutes_sandboxes.errors import ChutesRequestError

MAX_MEMBERS = 100_000
MAX_TOTAL = 2 * 1024**3
MAX_FILE = 1 * 1024**3
MAX_RATIO = 200
RATIO_FLOOR = 1024**2
MAX_EXT_HEADER = 1024**2  # PAX, GNU long-name/link and Solaris extension payloads
_CHUNK = 1 << 20
_EXT_TYPES = frozenset(
    {tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE}
    | {tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK}
)


class ArchiveRefused(Exception):
    """The archive breaks a cap or tries to leave the target; nothing more is written."""


class _BoundedStream(io.RawIOBase):
    """The decompressed archive stream, read once from the front: every byte tar consumes
    (headers, extension data, skipped members, file data) counts against the expanded-size
    and ratio caps before it is handed over, and no single read exceeds the remaining
    allowance, so a decompression bomb never materialises. The holes of the sparse members a
    reader reaches (``add_holes``) count against the same caps."""

    def __init__(self, source: Any, compressed: int) -> None:
        super().__init__()
        self._source = source
        self._compressed = max(compressed, 1)
        self.total = 0
        self.holes = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer).cast("B")
        allowance = max(MAX_TOTAL - self.total - self.holes, 0) + 1
        chunk = self._source.read(min(len(view), allowance, _CHUNK))
        size = len(chunk)
        self.total += size
        self._check()
        view[:size] = chunk
        return size

    def add_holes(self, size: int) -> None:
        """Count ``size`` zero bytes tarfile will fill in for a sparse member (``_holes``)."""
        self.holes += size
        self._check()

    def _check(self) -> None:
        expanded = self.total + self.holes
        if expanded > MAX_TOTAL:
            raise ArchiveRefused("archive over the expanded-size cap")
        if expanded > RATIO_FLOOR and expanded / self._compressed > MAX_RATIO:
            raise ArchiveRefused("archive over the expansion-ratio cap")


class _CappedTarInfo(tarfile.TarInfo):
    """Refuses an extension header whose payload is over ``MAX_EXT_HEADER`` before tarfile
    reads that payload into memory."""

    def _proc_member(self, tar: tarfile.TarFile) -> Any:
        if self.type in _EXT_TYPES and self.size > MAX_EXT_HEADER:
            raise ArchiveRefused("archive extension header over the cap")
        return super()._proc_member(tar)  # type: ignore[misc]


# Public name for the builder's trusted side, which parses builder output with the same cap.
CappedTarInfo = _CappedTarInfo


def _decompressor(data: bytes) -> Any:
    raw = io.BytesIO(data)
    if data[:2] == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=raw)
    if data[:3] == b"BZh":
        return bz2.BZ2File(raw)
    if data[:6] == b"\xfd7zXZ\x00":
        return lzma.LZMAFile(raw)
    return raw


@contextmanager
def _open_counted(data: bytes) -> Iterator[tuple[tarfile.TarFile, _BoundedStream]]:
    """Open the archive as a forward-only stream behind the caps; also yield the stream, whose
    ``add_holes`` a reader that reads members' content calls for each member it reaches."""
    stream = _BoundedStream(_decompressor(data), len(data))
    reader = io.BufferedReader(stream, buffer_size=_CHUNK)
    try:
        with tarfile.open(fileobj=reader, mode="r|", tarinfo=_CappedTarInfo) as tf:
            yield tf, stream
    except (tarfile.TarError, EOFError, OSError, lzma.LZMAError) as exc:
        if isinstance(exc, ArchiveRefused):
            raise
        raise ArchiveRefused(f"unreadable archive: {type(exc).__name__}") from None


@contextmanager
def _open_bounded(data: bytes) -> Iterator[tarfile.TarFile]:
    """Open the archive as a forward-only stream behind the caps."""
    with _open_counted(data) as (tf, _stream):
        yield tf


def _clean_name(name: str) -> str | None:
    """Relative POSIX path of a member, ``None`` for the root itself; raises on escapes."""
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise ArchiveRefused(f"absolute member name: {name!r}")
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ArchiveRefused(f"member escapes the target: {name!r}")
    if not parts:
        return None
    return "/".join(parts)


def _inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve(strict=False).relative_to(root)
        return True
    except ValueError:
        return False


def safe_extract(
    data: bytes,
    target: Path | str,
    *,
    select: Callable[[str], bool] | None = None,
) -> list[str]:
    """Extract a (gzip) tar held in memory into ``target``; return the written file names.

    ``select(relative_name)`` filters regular files (directories are created as needed)."""
    root = Path(target)
    root.mkdir(parents=True, exist_ok=True)
    root = root.resolve()
    written: list[str] = []
    with _open_counted(data) as (tf, stream):
        for index, member in enumerate(tf):
            if index >= MAX_MEMBERS:
                raise ArchiveRefused("too many members")
            stream.add_holes(_holes(member))
            name = _clean_name(member.name)
            if name is None:
                continue
            dest = root / name
            if not _inside(root, dest):
                raise ArchiveRefused(f"member resolves outside the target: {member.name!r}")
            if member.isdir():
                _mkdirs(root, dest)
                continue
            if not member.isreg():
                continue  # links, devices and FIFOs are never written
            if real_size(member) > MAX_FILE:
                raise ArchiveRefused(f"member over the per-file cap: {name}")
            if select is not None and not select(name):
                continue
            _mkdirs(root, dest.parent)
            if dest.is_symlink() or (dest.exists() and not dest.is_file()):
                raise ArchiveRefused(f"refusing to overwrite a non-file at {name}")
            source = tf.extractfile(member)
            if source is None:
                continue
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(dest, flags, 0o644)
            size = 0
            with os.fdopen(fd, "wb") as out:
                while chunk := source.read(_CHUNK):
                    size += len(chunk)
                    if size > MAX_FILE:
                        raise ArchiveRefused(f"member over the per-file cap: {name}")
                    out.write(chunk)
            if member.mode & 0o111:
                dest.chmod(0o755)
            written.append(name)
    return written


def _mkdirs(root: Path, path: Path) -> None:
    if not _inside(root, path):
        raise ArchiveRefused("directory outside the target")
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if current.is_symlink():
            raise ArchiveRefused(f"refusing to traverse a symlink at {current}")
        if current.exists() and not current.is_dir():
            raise ArchiveRefused(f"refusing to replace a file with a directory at {current}")
        current.mkdir(exist_ok=True)


def member_sizes(data: bytes) -> dict[str, int]:
    """An archive's regular files with their sizes (for filtered downloads); raises on escapes. The
    same bounded stream and caps as ``safe_extract`` apply, sparse members at their real size."""
    sizes = {}
    with _open_counted(data) as (tf, stream):
        for index, member in enumerate(tf):
            if index >= MAX_MEMBERS:
                raise ArchiveRefused("too many members")
            stream.add_holes(_holes(member))
            name = _clean_name(member.name)
            if name is not None and member.isreg():
                sizes[name] = real_size(member)
    return sizes


def forward_problem(data: bytes) -> str | None:
    """Why an archive downloaded from an agent sandbox may not be sent on unchanged to a separate
    verifier's grader (the hosted ``separate_verifier`` mode forwards the downloaded bytes, so
    the grader's upload record carries the download's digest), or None. It holds what Harbor's
    ``data`` filter would let through unchanged in substance: regular files, directories, and
    links that stay inside the archive; no absolute or ``..`` name, no device or FIFO, no
    setuid or setgid bit. The same bounded stream and caps as ``safe_extract`` apply."""
    try:
        with _open_bounded(data) as tf:
            for index, member in enumerate(tf):
                if index >= MAX_MEMBERS:
                    return "too many members"
                name = _clean_name(member.name)
                if member.mode & 0o6000:
                    return f"a setuid or setgid bit on {member.name!r}"
                if member.isreg() or member.isdir():
                    continue
                if not (member.issym() or member.islnk()):
                    return f"a special file at {member.name!r}"
                target = member.linkname
                if member.issym():
                    base = PurePosixPath(name or ".").parent
                    target = posixpath.normpath(str(base / target))
                if (
                    target.startswith("/")
                    or target == ".."
                    or target.startswith("../")
                    or _clean_name(target) is None
                    and member.islnk()
                ):
                    return f"a link that leaves the archive at {member.name!r}"
    except ArchiveRefused as exc:
        return str(exc)
    return None


def upload_caps_problem(data: bytes) -> str | None:
    """Why sandboxd would refuse ``data`` as one ``PUT /tar`` body for its per-upload caps
    (``UPLOAD_EXPANDED_MAX_BYTES`` expanded, ``UPLOAD_MAX_MEMBERS`` members), or None. Read
    through ``safe_extract``'s bounded stream and caps (which refuse first)."""
    stream = _BoundedStream(_decompressor(data), len(data))
    reader = io.BufferedReader(stream, buffer_size=_CHUNK)
    members = 0
    try:
        with tarfile.open(fileobj=reader, mode="r|", tarinfo=_CappedTarInfo) as tf:
            for _member in tf:
                members += 1
                if members > UPLOAD_MAX_MEMBERS:
                    return f"more than {UPLOAD_MAX_MEMBERS:,} members in one upload"
        while reader.read(_CHUNK):
            pass
    except ArchiveRefused as exc:
        return str(exc)
    except (tarfile.TarError, EOFError, OSError, lzma.LZMAError) as exc:
        return f"unreadable archive: {type(exc).__name__}"
    if stream.total > UPLOAD_EXPANDED_MAX_BYTES:
        return (
            f"{stream.total:,} B expanded, over the {UPLOAD_EXPANDED_MAX_BYTES:,} B one upload "
            "takes"
        )
    return None


def has_members(data: bytes) -> bool:
    """Whether the archive holds any member (``make_tar_gz`` of an empty directory holds none)."""
    with _open_bounded(data) as tf:
        return tf.next() is not None


def check_tree_links(root: Path | str) -> None:
    """Refuse a tree holding a symlink that may lead out of it:
    an absolute target, a relative one that climbs above ``root`` as written, one that
    dangles or loops, or one whose **fully resolved** location (the kernel's resolution,
    following every link in the chain) is outside the resolved ``root``. Links that stay
    inside are allowed; the runner copies them as links (never dereferenced), checks the copy
    again, and uploads skip them."""
    base = Path(root)
    real_root = os.path.realpath(base)
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        for name in [*dirnames, *filenames]:
            path = Path(dirpath) / name
            if not path.is_symlink():
                continue
            rel = path.relative_to(base).as_posix()
            target = os.readlink(path)
            rel_dir = PurePosixPath(Path(dirpath).relative_to(base).as_posix())
            joined = os.path.normpath(str(rel_dir / target))
            if os.path.isabs(target) or joined == ".." or joined.startswith("../"):
                raise ArchiveRefused(f"symlink {rel!r} points outside the task tree")
            try:
                resolved = os.path.realpath(path, strict=True)
            except (OSError, RuntimeError):
                raise ArchiveRefused(f"symlink {rel!r} dangles or loops") from None
            if os.path.commonpath([real_root, resolved]) != real_root:
                raise ArchiveRefused(f"symlink {rel!r} resolves outside the task tree")


def make_tar_gz(source_dir: Path | str, *, arc_root: str = ".") -> bytes:
    """A gzip tar of ``source_dir`` (regular files and directories, executable bits kept).

    The tar ends at its two end-of-archive blocks: tarfile pads to a 10,240 B record after
    them, and sandboxd's ``podman cp -`` (podman 5.7.0) exits non-zero after a complete
    extraction when bytes it never reads follow those blocks in some layouts, which sandboxd
    records as ``file_not_found``."""
    source = Path(source_dir)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for path in sorted(source.rglob("*")):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                continue
            rel = path.relative_to(source).as_posix()
            tf.add(path, arcname=f"{arc_root}/{rel}", recursive=False)
    # after close(), offset is the end of the second end-of-archive block
    return gzip.compress(buf.getvalue()[: tf.offset], compresslevel=9)


# ------------------------------------------------------------------- one-file uploads

# sandboxd expands a PUT /tar body to at most this many tar bytes and refuses a larger archive
# (chutes-sandbox-runtime ``chutes_sandboxd/upload.py`` ``UPLOAD_EXPANDED_MAX_BYTES``).
UPLOAD_EXPANDED_MAX_BYTES = 256 * 1024**2
# sandboxd refuses a PUT /tar body with more than this many members and sparse runs together
# (chutes-sandbox-runtime ``chutes_sandboxd/upload.py`` ``UPLOAD_MAX_MEMBERS``); a tar part
# (``tar_parts``) holds at most this many members and no sparse run: ``tar_parts`` refuses an
# archive it would split that holds a sparse member (``_sparse``), so no part carries one.
UPLOAD_MAX_MEMBERS = 65_536

# The largest request body the client sends for an upload: the smallest body limit
# on the way to the sandbox API, the site's. The sandbox stack's edge passes at most 30 MiB from
# the site's backend (its nginx ``client_max_body_size 31457280``, equal to the stack's
# ``SANDBOX_UPLOAD_PART_BYTES``); the site's backend takes at most 32 MiB (its ``MAX_BODY_BYTES``,
# Cloud Run's HTTP/1 request limit); the API and sandboxd take 64 MiB - 1 B.
# A body is sent as is, with its ``Content-Length`` and no multipart encoding, and the edge counts
# the body alone, so the archive's own framing (header and end blocks, gzip) is inside this cap;
# Cloud Run, the one hop that also counts the headers, has 2 MiB above it.
UPLOAD_BODY_MAX_BYTES = 30 * 1024**2


def _sparse(member: tarfile.TarInfo) -> bool:
    """Whether ``member`` is a sparse file in any form: GNU's old sparse type ``S``, or a PAX GNU
    sparse member (formats 0.0, 0.1 and 1.0, or any other ``GNU.sparse.*`` record). Its header,
    written again over the content tarfile reads, would not describe that content."""
    return (
        member.issparse()
        or member.type == tarfile.GNUTYPE_SPARSE
        or any(key.startswith("GNU.sparse.") for key in member.pax_headers)
    )


def real_size(member: tarfile.TarInfo) -> int:
    """The bytes reading ``member`` gives. For a sparse member (``_sparse``) that is its real size
    from its sparse headers (old GNU's real-size field, which tarfile reports as ``size``, or the
    PAX ``GNU.sparse.realsize`` or ``GNU.sparse.size`` record, the larger when they differ), not
    the bytes the archive stores for it (client 0.7.1)."""
    size = member.size
    if not _sparse(member):
        return size
    for key in ("GNU.sparse.realsize", "GNU.sparse.size"):
        try:
            size = max(size, int(member.pax_headers.get(key, 0)))
        except ValueError:
            continue  # tarfile refuses such a record before it yields the member
    return size


def _holes(member: tarfile.TarInfo) -> int:
    """The zero bytes tarfile fills in when it reads ``member``: a sparse member's real size less
    the data its sparse map stores; 0 for any other member, whose every byte the bounded stream
    counts as tarfile reads it."""
    sparse: Any = member.sparse  # tarfile's (offset, numbytes) pairs; typeshed says bytes
    if sparse is None:
        return 0
    stored = sum(numbytes for _offset, numbytes in sparse)
    return max(real_size(member) - stored, 0)


def tar_parts(data: bytes, *, limit: int | None = None) -> list[bytes]:
    """The request bodies of one archive's upload through the site (client 0.5.1):
    ``[data]`` when it fits ``limit``
    (default ``UPLOAD_BODY_MAX_BYTES``, 30 MiB), else tar parts. The archive's members, in order,
    are split at member boundaries into archives each at most ``limit`` (plain while that fits,
    else gzip), at most ``UPLOAD_EXPANDED_MAX_BYTES`` expanded and with at most
    ``UPLOAD_MAX_MEMBERS`` members (sandboxd's caps per upload), each cut at its end-of-archive
    blocks as ``make_tar_gz``'s is. Extracting the parts in order
    to one directory gives what extracting the archive gives: a directory comes before what it
    holds, and a hard link after its target. The archive (plain tar, gzip, bzip2 or xz) is read
    through ``safe_extract``'s bounded stream and caps. Refused before any request:
    ``payload_too_large`` when one member alone cannot fit a part (its archive over ``limit``
    compressed, or over ``UPLOAD_EXPANDED_MAX_BYTES`` expanded), ``invalid_request`` when ``data``
    is not an archive that can be read, holds no member, or holds a sparse member (``_sparse``;
    an archive that fits ``limit`` is sent as it is, sparse members included)."""
    cap = UPLOAD_BODY_MAX_BYTES if limit is None else limit
    if len(data) <= cap:
        return [data]
    entries: list[tuple[tarfile.TarInfo, bytes | None, int]] = []
    try:
        with _open_bounded(data) as tf:
            for index, member in enumerate(tf):
                if index >= MAX_MEMBERS:
                    raise ArchiveRefused("too many members")
                if _sparse(member):
                    raise ArchiveRefused(
                        f"{member.name!r} is a sparse member, which an upload part does not carry"
                    )
                content = None
                if member.isreg():
                    source = tf.extractfile(member)
                    content = source.read() if source is not None else b""
                header = member.tobuf(tarfile.PAX_FORMAT, tarfile.ENCODING, "surrogateescape")
                size = len(content) if content is not None else 0
                blocks = len(header) + -(-size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
                entries.append((member, content, blocks))
    except (ArchiveRefused, ValueError) as exc:
        raise ChutesRequestError(
            "invalid_request", f"the archive cannot be split into upload parts: {exc}"
        ) from None
    if not entries:
        raise ChutesRequestError("invalid_request", "the archive holds no member")
    # The compressed share of the archive's bytes, which the first try of each part assumes.
    expanded = sum(blocks for _, _, blocks in entries) + 2 * tarfile.BLOCKSIZE
    ratio = min(max(len(data) / expanded, 0.01), 1.0)
    parts: list[bytes] = []
    start = 0
    while start < len(entries):
        budget = min(UPLOAD_EXPANDED_MAX_BYTES, int(cap / ratio * 0.95))
        while True:
            end, used = start, 2 * tarfile.BLOCKSIZE
            while (
                end < len(entries)
                and end - start < UPLOAD_MAX_MEMBERS
                and (end == start or used + entries[end][2] <= budget)
            ):
                used += entries[end][2]
                end += 1
            body = _part_body(entries[start:end], cap)
            if body is not None:
                break
            if end == start + 1:
                name = entries[start][0].name
                raise ChutesRequestError(
                    "payload_too_large",
                    f"{name!r} does not fit one upload part of at most {cap:,} B (30 MiB)",
                )
            budget = min(int(budget * 0.75), used - entries[end - 1][2])
        parts.append(body)
        start = end
    return parts


def _part_body(entries: list[tuple[tarfile.TarInfo, bytes | None, int]], cap: int) -> bytes | None:
    """One upload part of ``entries``: plain while it fits ``cap``, else gzip; None when neither
    fits, or the plain archive is over sandboxd's expanded cap."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for member, content, _blocks in entries:
            tf.addfile(member, io.BytesIO(content) if content is not None else None)
    # after close(), offset is the end of the second end-of-archive block
    body = buffer.getvalue()[: tf.offset]
    if len(body) > UPLOAD_EXPANDED_MAX_BYTES:
        return None
    if len(body) > cap:
        body = gzip.compress(body, compresslevel=6, mtime=0)
    return body if len(body) <= cap else None


def _member(name: str, size: int, mode: int = 0o644) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = mode & 0o7777
    info.mtime = 0
    return info


def _normalised(path: str) -> str:
    """sandboxd's ``normalise_path`` for an absolute path."""
    normalised = posixpath.normpath(path)
    if normalised.startswith("//"):
        normalised = "/" + normalised.lstrip("/")
    return normalised


# The longest path sandboxd takes (the shared module's ``normalise_path``).
SANDBOX_PATH_MAX = 4096


def sandbox_path(path: Any, *, root: bool = False) -> str:
    """The form in which the client's adapters send a sandbox path for a file, stat or archive
    request (the Harbor environment and the verifiers runtime): sandboxd's own, which sandboxd
    reports back and the service records (the shared module's ``normalise_path``, whose rules
    this applies; the adapters do not import that module). ``.`` and ``..`` are resolved on the
    path's text, repeated ``/`` collapsed and a trailing ``/`` dropped, so ``/app/evalbench/`` is
    sent as ``/app/evalbench``. A path that is not absolute, that names the root (unless ``root``: a
    folder's upload may go to ``/``), whose ``..`` would climb above the root, that sandboxd refuses
    (a NUL, more than 4,096 characters), or that is not text a request can carry (a lone surrogate,
    which has no UTF-8 form) is refused (``ChutesRequestError`` ``invalid_request``) before any
    request."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise ChutesRequestError("invalid_request", f"{path!r} is not an absolute path")
    if "\0" in path or len(path) > SANDBOX_PATH_MAX:
        raise ChutesRequestError("invalid_request", f"{path!r} is not a path a sandbox takes")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise ChutesRequestError(
            "invalid_request", f"{path!r} is not a path a sandbox takes"
        ) from None
    depth = 0
    for part in path.split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                raise ChutesRequestError("invalid_request", f"{path!r} leaves the root")
        elif part not in ("", "."):
            depth += 1
    normalised = _normalised(path)
    if normalised == "/" and not root:
        raise ChutesRequestError("invalid_request", f"{path!r} names the root")
    return normalised


def _split(path: str) -> tuple[str, str]:
    directory, name = posixpath.split(_normalised(path))
    if not name:
        raise ChutesRequestError("invalid_request", "path names a file")
    return directory or "/", name


def archive_size(path: str, size: int) -> int:
    """The length of ``write_archive``'s plain tar for ``size`` bytes at ``path``, without
    building it: the member's header blocks (a PAX header included), its data in whole blocks
    and the two end-of-archive blocks."""
    _directory, name = _split(path)
    header = _member(name, size).tobuf(tarfile.PAX_FORMAT, tarfile.ENCODING, "surrogateescape")
    return len(header) + (-(-size // tarfile.BLOCKSIZE) + 2) * tarfile.BLOCKSIZE


def check_expanded(path: str, size: int) -> None:
    """``payload_too_large`` when the plain archive of ``size`` bytes at ``path`` exceeds what
    sandboxd expands, whatever it would compress to."""
    expanded = archive_size(path, size)
    if expanded > UPLOAD_EXPANDED_MAX_BYTES:
        raise ChutesRequestError(
            "payload_too_large",
            f"{size} B make a {expanded} B archive; sandboxd expands at most 256 MiB",
        )


def write_archive(path: str, data: bytes, *, mode: int = 0o644) -> tuple[str, bytes]:
    """``(directory, body)`` for one file's ``PUT /tar`` to its directory: the one PAX member
    sandboxd's ``file_put`` builds for ``path`` (its basename, ``mode``, mtime 0), cut at its
    end-of-archive blocks (``tf.offset``, as ``make_tar_gz``), so no byte follows them. Every
    one-file upload goes through it: ``ChutesRuntime.write``, Harbor's
    ``upload_file`` and ``SandboxClient.put_file``. An archive over sandboxd's
    256 MiB expanded cap is ``payload_too_large`` before it is built. The body is
    plain while it fits ``UPLOAD_BODY_MAX_BYTES``, 30 MiB (30 MiB - 1,536 B of data for a short
    name), else gzip when that fits; otherwise ``payload_too_large``. Every refusal comes before
    any request."""
    directory, name = _split(path)
    check_expanded(path, len(data))
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tf:
        tf.addfile(_member(name, len(data), mode), io.BytesIO(data))
    # after close(), offset is the end of the second end-of-archive block
    body = buffer.getvalue()[: tf.offset]
    if len(body) > UPLOAD_BODY_MAX_BYTES:
        body = gzip.compress(body, compresslevel=6, mtime=0)
    if len(body) > UPLOAD_BODY_MAX_BYTES:
        raise ChutesRequestError(
            "payload_too_large",
            f"{len(data)} B do not fit one upload of at most {UPLOAD_BODY_MAX_BYTES:,} B (30 MiB)",
        )
    return directory, body
