"""Upstream digests by registry ``HEAD``.

A base image reference (a Dockerfile ``FROM`` or a task's ``docker_image``) is
pinned to the manifest digest it names now: one ``HEAD`` of ``/v2/<name>/manifests/<tag>`` with
an ``Accept`` header naming the four manifest media types, read from ``Docker-Content-Digest``.
A registry that asks for a token gets the anonymous bearer-token exchange its challenge names;
no credential is ever sent. A reply without the header is an error; there is no fall-back
``GET`` of the manifest, so no counted pull is spent on resolving. Digests are cached per
resolver, and the batch makes one resolver per batch, so each reference is resolved once per
batch. Every pull after that is by digest (``<ref>@<digest>``).

The HTTP transport is a ``Fetch`` callable: ``https_fetch`` on the builder, a fake registry in
the tests.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from chutes_sandboxes.reference import InvalidReference, parse

MANIFEST_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
    )
)
DOCKER_HUB_API = "registry-1.docker.io"
TIMEOUT_SEC = 60
MAX_TOKEN_REPLY = 1 << 20
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_PARAM = re.compile(r'([A-Za-z_]+)="([^"]*)"')


class RegistryError(Exception):
    """A base reference whose digest cannot be read by ``HEAD`` (the task is refused)."""


@dataclass(frozen=True)
class Reply:
    status: int
    headers: Mapping[str, str]  # names lower-cased
    body: bytes = b""


Fetch = Callable[[str, str, Mapping[str, str]], Reply]


def https_fetch(method: str, url: str, headers: Mapping[str, str]) -> Reply:
    """The builder's transport: one HTTPS request, its status, headers and (GET only) body."""
    if not url.startswith("https://"):
        raise RegistryError(f"registry requests are https only: {url[:80]!r}")
    # https only, checked above
    request = urllib.request.Request(url, method=method, headers=dict(headers))  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SEC) as response:  # noqa: S310
            body = response.read(MAX_TOKEN_REPLY + 1) if method == "GET" else b""
            names = {k.lower(): v for k, v in response.headers.items()}
            return Reply(response.status, names, body)
    except urllib.error.HTTPError as exc:
        return Reply(exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()})
    except (urllib.error.URLError, OSError) as exc:
        raise RegistryError(f"registry request failed: {type(exc).__name__}") from None


def _anonymous_token(fetch: Fetch, challenge: str, scope: str) -> str:
    """The anonymous bearer token a ``WWW-Authenticate: Bearer realm=...`` challenge names."""
    scheme, _, rest = challenge.partition(" ")
    if scheme.lower() != "bearer":
        raise RegistryError("the registry asks for an authentication other than a bearer token")
    params = dict(_PARAM.findall(rest))
    realm = params.get("realm", "")
    if not realm.startswith("https://"):
        raise RegistryError("the registry's token realm is not https")
    query = {"service": params["service"]} if "service" in params else {}
    query["scope"] = params.get("scope", scope)
    reply = fetch("GET", f"{realm}?{urllib.parse.urlencode(query)}", {})
    if reply.status != 200 or len(reply.body) > MAX_TOKEN_REPLY:
        raise RegistryError(f"anonymous token request returned {reply.status}")
    try:
        doc = json.loads(reply.body)
    except ValueError:
        raise RegistryError("anonymous token reply is not JSON") from None
    token = (doc.get("token") or doc.get("access_token")) if isinstance(doc, dict) else None
    if not isinstance(token, str) or not token:
        raise RegistryError("anonymous token reply carries no token")
    return token


class DigestResolver:
    """``reference -> sha256:<digest>`` by ``HEAD``, cached for this resolver's lifetime."""

    def __init__(self, fetch: Fetch) -> None:
        self.fetch = fetch
        self.cache: dict[str, str] = {}

    def __call__(self, reference: str) -> str:
        try:
            ref = parse(reference)
        except InvalidReference as exc:
            raise RegistryError(f"not an image reference: {reference!r} ({exc})") from None
        if ref.digest:
            return ref.digest
        key = str(ref)
        if key not in self.cache:
            self.cache[key] = self._head(ref.domain, ref.path, ref.tag or "latest", reference)
        return self.cache[key]

    def _head(self, domain: str, path: str, tag: str, reference: str) -> str:
        host = DOCKER_HUB_API if domain == "docker.io" else domain
        url = f"https://{host}/v2/{path}/manifests/{tag}"
        headers = {"Accept": MANIFEST_ACCEPT}
        reply = self.fetch("HEAD", url, headers)
        if reply.status == 401:
            challenge = reply.headers.get("www-authenticate", "")
            token = _anonymous_token(self.fetch, challenge, f"repository:{path}:pull")
            reply = self.fetch("HEAD", url, {**headers, "Authorization": f"Bearer {token}"})
        if reply.status != 200:
            raise RegistryError(f"HEAD of {reference!r} returned {reply.status}")
        digest = reply.headers.get("docker-content-digest", "")
        if not _DIGEST.match(digest):
            raise RegistryError(f"HEAD of {reference!r} carries no Docker-Content-Digest")
        return digest
