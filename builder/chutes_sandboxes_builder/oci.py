"""Read an OCI image-layout archive (``oci-archive:``) produced by buildah.

Yields each layer's members as a stream, and computes the manifest digest, the config digest
and the sum of uncompressed layer sizes, all locally (no registry access).

The trusted side runs these parsers on builder output on the API VM, which hosts the API,
its database and the registry. So nothing is read whole into memory
except capped metadata:

- the outer archive is a plain tar (buildah writes ``oci-archive:`` uncompressed), with at most
  ``MAX_OCI_MEMBERS`` members, unique names and extension headers capped as in
  ``chutes_sandboxes.archives``;
- ``index.json`` and the manifest are read only up to ``MAX_METADATA``;
- each layer blob is hashed and decompressed as a forward-only stream in 1 MiB reads, and its
  digest is compared once the stream ends;
- an image's uncompressed layers stop at ``MAX_IMAGE_UNCOMPRESSED``: a TD runs the image from
  tmpfs (at most 4 GiB) or its 20480 MiB scratch partition (SL-07), so a larger image cannot
  start anyway;
- layer members are yielded one at a time without tarfile's growing member list.

``verify_image`` checks the whole artifact graph a push needs: the
manifest, the configuration blob (a regular member under ``MAX_METADATA``, its digest and
descriptor size, and the ``linux/amd64`` platform the build record claims) and every layer
blob (descriptor size, digest, uncompressed size under the cap). The trusted side and a
build-once cache hit both use it.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from chutes_sandboxes.archives import ArchiveRefused, CappedTarInfo

LAYER_TYPES = {
    "application/vnd.oci.image.layer.v1.tar": "tar",
    "application/vnd.oci.image.layer.v1.tar+gzip": "gzip",
    "application/vnd.docker.image.rootfs.diff.tar.gzip": "gzip",
}
MAX_OCI_MEMBERS = 10_000
MAX_METADATA = 4 * 1024**2
MAX_IMAGE_UNCOMPRESSED = 20480 * 1024**2
MAX_GLOBAL_PAX = 1_000
_CHUNK = 1 << 20


class OciError(ValueError):
    pass


@dataclass
class OciImage:
    manifest_digest: str
    config_digest: str
    layers: list[dict[str, Any]]


def _blob_name(digest: str) -> str:
    algo, _, hexpart = str(digest).partition(":")
    if algo != "sha256" or len(hexpart) != 64 or not all(c in "0123456789abcdef" for c in hexpart):
        raise OciError(f"bad digest {digest!r}")
    return f"blobs/sha256/{hexpart}"


class _Outer:
    """The outer archive, opened for random access with its members indexed by name."""

    def __init__(self, archive: Path) -> None:
        try:
            self.tf = tarfile.open(archive, "r:", tarinfo=CappedTarInfo)
        except ArchiveRefused as exc:
            raise OciError(str(exc)) from None
        except tarfile.TarError as exc:
            raise OciError(f"not a plain tar archive: {type(exc).__name__}") from None
        self.members: dict[str, tarfile.TarInfo] = {}
        try:
            for count, member in enumerate(self.tf):
                if count >= MAX_OCI_MEMBERS:
                    raise OciError("too many members in the archive")
                name = member.name[2:] if member.name.startswith("./") else member.name
                if name in self.members:
                    raise OciError(f"duplicate member {name!r}")
                self.members[name] = member
        except ArchiveRefused as exc:
            self.tf.close()
            raise OciError(str(exc)) from None
        except BaseException:
            self.tf.close()
            raise

    def __enter__(self) -> _Outer:
        return self

    def __exit__(self, *exc: object) -> None:
        self.tf.close()

    def member(self, name: str) -> tarfile.TarInfo:
        member = self.members.get(name)
        if member is None:
            raise OciError(f"missing {name}")
        if not member.isfile():
            raise OciError(f"{name} is not a regular file")
        return member

    def open(self, name: str) -> IO[bytes]:
        handle = self.tf.extractfile(self.member(name))
        assert handle is not None
        return handle

    def read_small(self, name: str) -> bytes:
        if self.member(name).size > MAX_METADATA:
            raise OciError(f"{name} is over the metadata cap")
        return self.open(name).read(MAX_METADATA + 1)


def _json(data: bytes, what: str) -> Any:
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        raise OciError(f"{what} is not JSON") from None


def read_image(archive: Path) -> OciImage:
    with _Outer(archive) as outer:
        index = _json(outer.read_small("index.json"), "index.json")
        manifests = index.get("manifests") if isinstance(index, dict) else None
        first = manifests[0] if isinstance(manifests, list) and len(manifests) == 1 else None
        if not isinstance(first, dict):
            raise OciError("the archive must hold exactly one manifest")
        manifest_digest = str(first.get("digest"))
        raw = outer.read_small(_blob_name(manifest_digest))
        if "sha256:" + hashlib.sha256(raw).hexdigest() != manifest_digest:
            raise OciError("manifest digest mismatch")
        manifest = _json(raw, "the manifest")
        try:
            config_digest = manifest["config"]["digest"]
            layers = manifest["layers"]
        except (KeyError, TypeError):
            raise OciError("malformed manifest") from None
        if not isinstance(layers, list) or not all(isinstance(layer, dict) for layer in layers):
            raise OciError("malformed manifest layers")
        _blob_name(config_digest)
        return OciImage(manifest_digest, str(config_digest), layers)


class _HashingReader(io.RawIOBase):
    """A layer blob read once from the front, hashed as it is read."""

    def __init__(self, source: IO[bytes]) -> None:
        super().__init__()
        self._source = source
        self.sha = hashlib.sha256()

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer).cast("B")
        chunk = self._source.read(min(len(view), _CHUNK))
        self.sha.update(chunk)
        view[: len(chunk)] = chunk
        return len(chunk)


class _CountingReader(io.RawIOBase):
    """Uncompressed layer bytes, counted against the image's remaining allowance before they
    are handed on; no read is larger than that allowance."""

    def __init__(self, source: Any, budget: int) -> None:
        super().__init__()
        self._source = source
        self._budget = budget
        self.total = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer).cast("B")
        allowance = max(self._budget - self.total, 0) + 1
        chunk = self._source.read(min(len(view), allowance, _CHUNK))
        self.total += len(chunk)
        if self.total > self._budget:
            raise OciError("image over the uncompressed-size cap")
        view[: len(chunk)] = chunk
        return len(chunk)


@dataclass
class _LayerStream:
    raw: _HashingReader
    counted: _CountingReader
    reader: io.BufferedReader
    digest: str

    def finish(self) -> int:
        """Read to the end, compare the blob's digest and return its uncompressed size."""
        while self.reader.read(_CHUNK):
            pass
        while self.raw.read(_CHUNK):
            pass
        if "sha256:" + self.raw.sha.hexdigest() != self.digest:
            raise OciError("layer digest mismatch")
        return self.counted.total


def _layer_stream(outer: _Outer, layer: dict[str, Any], budget: int) -> _LayerStream:
    kind = LAYER_TYPES.get(str(layer.get("mediaType", "")))
    if kind is None:
        raise OciError(f"unsupported layer media type {layer.get('mediaType')!r}")
    digest = str(layer.get("digest"))
    raw = _HashingReader(outer.open(_blob_name(digest)))
    source: Any = gzip.GzipFile(fileobj=raw) if kind == "gzip" else raw
    counted = _CountingReader(source, budget)
    return _LayerStream(raw, counted, io.BufferedReader(counted, buffer_size=_CHUNK), digest)


_READ_ERRORS = (tarfile.TarError, EOFError, OSError, zlib.error)


class Layer:
    """One layer's tar stream: iterate its members once, and read the current member."""

    def __init__(self, tf: tarfile.TarFile) -> None:
        self._tf = tf

    def __iter__(self) -> Iterator[tarfile.TarInfo]:
        while True:
            try:
                member = self._tf.next()
            except ArchiveRefused as exc:
                raise OciError(str(exc)) from None
            if member is None:
                return
            # Python 3.12 keeps every TarInfo even in stream mode; one member is enough here.
            self._tf.members.clear()  # type: ignore[attr-defined]
            if len(self._tf.pax_headers or {}) > MAX_GLOBAL_PAX:
                raise OciError("too many global extension headers")
            yield member

    def extractfile(self, member: tarfile.TarInfo) -> IO[bytes] | None:
        return self._tf.extractfile(member)


def iter_layers(archive: Path) -> Iterator[Layer]:
    """Open each layer as a forward-only tar stream, in order. Its digest is compared when the
    layer has been read (``OciError`` on a mismatch), so a caller's findings are discarded
    with the archive."""
    image = read_image(archive)
    remaining = MAX_IMAGE_UNCOMPRESSED
    with _Outer(archive) as outer:
        for layer in image.layers:
            stream = _layer_stream(outer, layer, remaining)
            try:
                with tarfile.open(
                    fileobj=stream.reader, mode="r|", tarinfo=CappedTarInfo
                ) as layer_tf:
                    yield Layer(layer_tf)
                remaining -= stream.finish()
            except ArchiveRefused as exc:
                raise OciError(str(exc)) from None
            except _READ_ERRORS as exc:
                raise OciError(f"unreadable layer: {type(exc).__name__}") from None


def image_config(archive: Path) -> dict[str, Any]:
    """The image's configuration blob (read capped, its digest checked), e.g. for the base
    interpreter's ``PYTHON_VERSION``."""
    image = read_image(archive)
    with _Outer(archive) as outer:
        raw = outer.read_small(_blob_name(image.config_digest))
    if "sha256:" + hashlib.sha256(raw).hexdigest() != image.config_digest:
        raise OciError("config digest mismatch")
    config = _json(raw, "the configuration")
    if not isinstance(config, dict):
        raise OciError("the configuration is not an object")
    return config


def _sized(descriptor: Any, actual: int, what: str) -> None:
    """A descriptor's ``size`` must be the blob's exact length (OCI requires it)."""
    size = descriptor.get("size") if isinstance(descriptor, dict) else None
    if isinstance(size, bool) or not isinstance(size, int) or size != actual:
        raise OciError(f"{what}'s descriptor size differs from its blob")


def verify_image(archive: Path, *, platform: str = "linux/amd64") -> tuple[OciImage, int]:
    """Check the complete artifact graph and return the image and its uncompressed size.
    Every read is capped or streamed, as in ``read_image`` and ``uncompressed_bytes``."""
    image = read_image(archive)
    total = 0
    with _Outer(archive) as outer:
        index = _json(outer.read_small("index.json"), "index.json")
        raw = outer.read_small(_blob_name(image.manifest_digest))
        _sized(index["manifests"][0], len(raw), "the manifest")
        manifest = _json(raw, "the manifest")
        config_raw = outer.read_small(_blob_name(image.config_digest))
        if "sha256:" + hashlib.sha256(config_raw).hexdigest() != image.config_digest:
            raise OciError("config digest mismatch")
        _sized(manifest["config"], len(config_raw), "the configuration")
        config = _json(config_raw, "the configuration")
        claimed = (
            f"{config.get('os')}/{config.get('architecture')}" if isinstance(config, dict) else ""
        )
        if claimed != platform:
            raise OciError(f"the configuration is not {platform}")
        for layer in image.layers:
            _sized(layer, outer.member(_blob_name(str(layer.get("digest")))).size, "a layer")
            stream = _layer_stream(outer, layer, MAX_IMAGE_UNCOMPRESSED - total)
            try:
                total += stream.finish()
            except _READ_ERRORS as exc:
                raise OciError(f"unreadable layer: {type(exc).__name__}") from None
    return image, total


def uncompressed_bytes(archive: Path) -> int:
    """The sum of the layers' uncompressed sizes, streamed and capped; each layer's digest is
    checked on the way."""
    image = read_image(archive)
    total = 0
    with _Outer(archive) as outer:
        for layer in image.layers:
            stream = _layer_stream(outer, layer, MAX_IMAGE_UNCOMPRESSED - total)
            try:
                total += stream.finish()
            except _READ_ERRORS as exc:
                raise OciError(f"unreadable layer: {type(exc).__name__}") from None
    return total
