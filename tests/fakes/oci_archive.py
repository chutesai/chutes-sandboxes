"""Synthetic OCI image-layout archives for builder tests (no registry, no buildah)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path


def _tar(
    members: dict[str, bytes | None],
    links: dict[str, str] | None = None,
    *,
    modes: dict[str, int] | None = None,
    symlinks: dict[str, str] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            if name in (modes or {}):
                info.mode = (modes or {})[name]
            if data is None:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.LNKTYPE
            info.linkname = target
            tf.addfile(info)
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)
    return buf.getvalue()


def make_oci_archive(
    path: Path,
    layers: list[dict[str, bytes | None]],
    links: dict[str, str] | None = None,
    *,
    modes: dict[str, int] | None = None,
    symlinks: dict[str, str] | None = None,
    config_extra: dict | None = None,
) -> str:
    """``links`` and ``symlinks`` go into the last layer; ``modes`` set member modes;
    ``config_extra`` adds keys to the image configuration (for example ``config.Env``)."""
    blobs: dict[str, bytes] = {}
    layer_descs = []
    for index, members in enumerate(layers):
        last = index == len(layers) - 1
        raw = _tar(
            members,
            links if last else None,
            modes=modes,
            symlinks=symlinks if last else None,
        )
        gz = gzip.compress(raw, mtime=0)
        digest = "sha256:" + hashlib.sha256(gz).hexdigest()
        blobs[digest] = gz
        layer_descs.append(
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest,
                "size": len(gz),
            }
        )
    config = json.dumps({"architecture": "amd64", "os": "linux", **(config_extra or {})}).encode()
    config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
    blobs[config_digest] = config
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": len(config),
            },
            "layers": layer_descs,
        }
    ).encode()
    manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    blobs[manifest_digest] = manifest
    index = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": manifest_digest,
                    "size": len(manifest),
                }
            ],
        }
    ).encode()
    files = {"oci-layout": b'{"imageLayoutVersion": "1.0.0"}', "index.json": index}
    for digest, data in blobs.items():
        files["blobs/sha256/" + digest.split(":", 1)[1]] = data
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return manifest_digest
