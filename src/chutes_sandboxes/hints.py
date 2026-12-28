"""What a refusal means and what to do next, in one or two sentences.

The adapters, ``Sandbox`` and ``python -m chutes_sandboxes.images`` raise or print these texts
beside the API's own code. They name variables, hosts, images and commands, never the value of a
credential. This module makes no request; ``plans.refusal_text`` has the texts for a refused
egress plan.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

from chutes_sandboxes import plans
from chutes_sandboxes.client import ApiError, SandboxClient, TransportFailure
from chutes_sandboxes.credentials import TOKEN_ENV, URL_ENV
from chutes_sandboxes.reference import InvalidReference, Reference
from chutes_sandboxes.reference import parse as parse_reference

# Where the vms site serves the sandbox API, and the page there that makes a personal token.
SITE_API_PATH = "/api/sandbox"
SITE_API_URL = "https://vms.chutes.ai" + SITE_API_PATH
TOKEN_PAGE = "/sandboxes/token/"  # noqa: S105 - a page's path, not a value
IMAGES = "python -m chutes_sandboxes.images"
# How the reference of an imported or uploaded image begins.
OWN_PREFIX = "sandbox/"
# The registries ``images import`` reads (the API's rule).
IMPORT_REGISTRIES = ("docker.io", "ghcr.io")
# The statuses with which the API refuses a request before a sandbox exists.
REQUEST_STATUSES = frozenset({400, 401, 403, 409, 413})
# How many image names one message lists.
IMAGES_NAMED = 8


def token_page(base_url: str) -> str:
    """The page of the site at ``base_url`` that makes a token."""
    parts = urlsplit(base_url)
    if parts.netloc and parts.path.rstrip("/") == SITE_API_PATH:
        return f"{parts.scheme}://{parts.netloc}{TOKEN_PAGE}"
    return "your site's token page"


def _short(reference: Reference) -> str:
    """The reference as ``image=`` takes it and Docker users write it: ``python:3.12-slim`` for
    ``docker.io/library/python:3.12-slim``, and the repository alone for an import by digest."""
    name = reference.repository.removeprefix("docker.io/").removeprefix("library/")
    return f"{name}:{reference.tag}" if reference.tag else name


def image_names(rows: Iterable[Mapping[str, Any]], wanted: Reference | None = None) -> list[str]:
    """The names ``image=`` takes for the rows of ``GET /v1/images``: an import's source
    reference, else its ``repository@digest``. Sorted, each once, the tags of ``wanted``'s own
    repository first."""
    names: dict[str, bool] = {}
    for row in rows:
        try:
            source = parse_reference(str(row.get("source_reference")))
        except InvalidReference:
            if row.get("repository") and row.get("manifest_digest"):
                names.setdefault(f"{row['repository']}@{row['manifest_digest']}", False)
            continue
        same = wanted is not None and source.repository == wanted.repository
        names.setdefault(_short(source), same)
    return sorted(names, key=lambda name: (not names[name], name))


def unknown_image(image: str, rows: Iterable[Mapping[str, Any]] = ()) -> str:
    """No image of this name is ready for a sandbox: the command that adds it and, from ``rows``
    (``GET /v1/images``), the names that are ready."""
    try:
        wanted = parse_reference(image)
    except InvalidReference:
        return f"{image!r} is not an image reference: write a name such as python:3.12-slim"
    if image.startswith(OWN_PREFIX):
        text = f"{image!r} is not one of your images. List them: {IMAGES} list"
    elif wanted.domain in IMPORT_REGISTRIES:
        text = f"{image!r} is not one of your images. Import it once: {IMAGES} import {wanted}"
    else:
        text = (
            f"{image!r} is not one of your images, and only Docker Hub and GHCR images can be "
            f"imported. Upload it once as an OCI image-layout archive: {IMAGES} upload <archive> "
            '(see "Bring your own image" in the Integrate guide)'
        )
    names = image_names(rows, wanted)
    if names:
        more = len(names) - IMAGES_NAMED
        text += f". Ready to use now: {', '.join(names[:IMAGES_NAMED])}"
        if more > 0:
            text += f" and {more} more"
    return text


def refused(exc: ApiError, client: SandboxClient, *, image: str | None = None) -> str:
    """The text for the API's refusal ``exc`` of a direct request before a sandbox exists;
    ``image``: the image a refused create named."""
    if exc.status == 401:
        name = client.bearer_name()
        given = f"the token in {name}" if name else "the token it was given"
        return (
            f"{client.base_url} does not accept {given}: it is mistyped, expired or revoked. "
            f"Create one at {token_page(client.base_url)} and set {name or TOKEN_ENV} to it"
        )
    if exc.error_code == "egress_policy_invalid" and exc.details.get("reason"):
        return plans.refusal_text(exc.details["reason"], exc.details.get("path"))
    if exc.error_code == "image_not_allowed" and image is not None:
        return unknown_image(image)
    return exc.message


def no_api(exc: ApiError, client: SandboxClient) -> str:
    """The text for a 404 to a route every sandbox API has: the base URL is another address."""
    return (
        f"{client.base_url} is not a sandbox API's address (it answered {exc.status}). Set "
        f"{URL_ENV} to your site's, without /v1; on vms.chutes.ai it is {SITE_API_URL}"
    )


def unreachable(reason: str, client: SandboxClient) -> str:
    """The text for a request that got no usable answer."""
    return (
        f"no usable answer from {client.base_url} ({reason}). Check the address in {URL_ENV} and "
        "this machine's network, then try again"
    )


def failed_read(
    exc: ApiError | TransportFailure, read: str, client: SandboxClient
) -> tuple[bool, str, str]:
    """A read before the create that failed: whether the site refused it, the error code and the
    text. The site's refusal (of the token, above all) and a base URL without the API (404) are
    refusals: sent again, they would answer the same. Anything else is a fault to try again."""
    if isinstance(exc, TransportFailure):
        text = f"{read} failed before the create: {unreachable(exc.reason, client)}"
        return False, "transport_error", text
    if exc.status in REQUEST_STATUSES:
        return True, exc.error_code, refused(exc, client)
    if exc.status == 404:
        return True, exc.error_code, no_api(exc, client)
    text = f"{read} failed before the create" + (f": {exc.message}" if exc.message else "")
    return False, exc.error_code, text


# What a program prints when the sandbox's resolver answers no name: glibc and musl, curl and
# git, wget, apt, BusyBox, Node.js and Go.
_NO_NAME = re.compile(
    r"Temporary failure in name resolution|Name or service not known|Name does not resolve"
    r"|Could not resolve host|unable to resolve host address|Temporary failure resolving"
    r"|bad address '|EAI_AGAIN|ENOTFOUND|no such host"
)


def no_network(output: str, plan: Mapping[str, Any] | None, phase: str, form: str) -> str | None:
    """The text when ``output`` shows that a program could not look up a host name: the hosts the
    sandbox may reach in ``phase`` and, in ``form``, where to add one. ``None`` for any other
    output, and where the plan allows every public host."""
    if not _NO_NAME.search(output):
        return None
    chosen = (plan or {}).get(phase) or (plan or {}).get("agent") or {}
    hosts = [str(rule.get("host")) for rule in chosen.get("allow") or []]
    if "*" in hosts:
        return None
    allowed = f"may reach only {', '.join(hosts)}" if hosts else "has no network access"
    return (
        f"the program could not look up a host name: this sandbox {allowed}. Name each host it "
        f"needs when you create the sandbox, for example {form}"
    )
