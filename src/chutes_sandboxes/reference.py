"""Docker-style image reference normalisation, as the sandbox API normalises references.

``python:3.12-slim`` -> ``docker.io/library/python:3.12-slim``; ``user/repo`` ->
``docker.io/user/repo:latest``; ``index.docker.io`` -> ``docker.io``; a digest reference keeps its
digest (and its tag, if both are given). The rules follow the API's ``api/sandbox/reference.py``,
and the tests run the cases of the API's ``test_docker_normalisation`` from this package's
fixture (``tests/fixtures/reference_normalisation.json``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_COMPONENT = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$")
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_DOMAIN = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)"
    r"(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?))*(?::[0-9]+)?$"
)


class InvalidReference(ValueError):
    """Not an image reference the sandbox API would accept."""


@dataclass(frozen=True)
class Reference:
    domain: str
    path: str
    tag: str | None
    digest: str | None

    @property
    def repository(self) -> str:
        return f"{self.domain}/{self.path}"

    def __str__(self) -> str:
        text = self.repository
        if self.tag:
            text += f":{self.tag}"
        if self.digest:
            text += f"@{self.digest}"
        return text


def parse(reference: str) -> Reference:
    if (
        not isinstance(reference, str)
        or not reference
        or len(reference) > 512
        or reference != reference.strip()
    ):
        raise InvalidReference("empty or malformed reference")
    name, digest = reference, None
    if "@" in reference:
        name, digest = reference.split("@", 1)
        if not _DIGEST.fullmatch(digest):
            raise InvalidReference("digest must be sha256:<64 hex>")
    tag = None
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
        if not _TAG.fullmatch(tag):
            raise InvalidReference("bad tag")
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        domain, rest = parts[0], parts[1:]
        if not _DOMAIN.fullmatch(domain):
            raise InvalidReference("bad registry host")
        domain = domain.lower()
    else:
        domain, rest = "docker.io", parts
    if domain == "index.docker.io":
        domain = "docker.io"
    if domain == "docker.io" and len(rest) == 1:
        rest = ["library", *rest]
    for component in rest:
        if not _COMPONENT.fullmatch(component):
            raise InvalidReference("bad repository component")
    if tag is None and digest is None:
        tag = "latest"
    return Reference(domain=domain, path="/".join(rest), tag=tag, digest=digest)


def normalize(reference: str) -> str:
    return str(parse(reference))
