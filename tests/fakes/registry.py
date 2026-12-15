"""A fake container registry seen through the builder's ``Fetch``: the v2
manifest ``HEAD`` with an anonymous bearer-token challenge, answering ``Docker-Content-Digest``.
Every request is recorded (method, URL, headers)."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from urllib.parse import parse_qs, urlsplit

from chutes_sandboxes_builder.registry import Reply

REALM = "https://auth.registry.test/token"
TOKEN = "anonymous-test-token"


def fake_digest(host: str, path: str, tag: str) -> str:
    return "sha256:" + hashlib.sha256(f"{host}/{path}:{tag}".encode()).hexdigest()


class FakeRegistry:
    def __init__(
        self,
        *,
        digest_header: bool = True,
        challenge: bool = True,
        digests: Mapping[str, str] | None = None,
    ) -> None:
        self.digest_header = digest_header
        self.challenge = challenge
        self.digests = dict(digests or {})  # "<host>/<path>:<tag>" -> digest
        self.requests: list[tuple[str, str, dict[str, str]]] = []

    def heads(self) -> list[str]:
        return [url for method, url, _ in self.requests if method == "HEAD"]

    def fetch(self, method: str, url: str, headers: Mapping[str, str]) -> Reply:
        self.requests.append((method, url, dict(headers)))
        parts = urlsplit(url)
        if f"{parts.scheme}://{parts.netloc}{parts.path}" == REALM:
            if method != "GET" or not parse_qs(parts.query).get("scope"):
                return Reply(400, {})
            return Reply(
                200, {"content-type": "application/json"}, json.dumps({"token": TOKEN}).encode()
            )
        match = re.fullmatch(r"/v2/(.+)/manifests/([^/]+)", parts.path)
        if match is None:
            return Reply(404, {})
        if method != "HEAD":
            return Reply(405, {})  # the resolver never GETs a manifest
        path, tag = match.groups()
        if self.challenge and headers.get("Authorization") != f"Bearer {TOKEN}":
            challenge = (
                f'Bearer realm="{REALM}",service="registry.test",scope="repository:{path}:pull"'
            )
            return Reply(401, {"www-authenticate": challenge})
        key = f"{parts.netloc}/{path}:{tag}"
        digest = self.digests.get(key) or fake_digest(parts.netloc, path, tag)
        reply = {"content-type": "application/vnd.oci.image.index.v1+json"}
        if self.digest_header:
            reply["docker-content-digest"] = digest
        return Reply(200, reply)
