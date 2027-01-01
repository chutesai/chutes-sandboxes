"""What a refusal means and what to do next, in one or two sentences.

The adapters, ``Sandbox`` and the commands raise or print these texts beside the API's own code.
They name variables, hosts, images and commands, never the value of a credential, nor the sandbox
API's address, in which a token or a password may stand. This module makes no request;
``plans.refusal_text`` has the texts for a refused egress plan.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from chutes_sandboxes import plans
from chutes_sandboxes.client import (
    EDGE_BLOCKED,
    ApiError,
    ImageJobFailed,
    SandboxClient,
    TransportFailure,
)
from chutes_sandboxes.credentials import (
    COMMAND,
    KEY_FILE,
    SITE_API_URL,
    TOKEN_ENV,
    URL_ENV,
    token_page,
)
from chutes_sandboxes.credentials import TOKEN_PAGE as TOKEN_PAGE
from chutes_sandboxes.errors import ChutesPlatformFault, ChutesRequestError, ChutesSandboxError
from chutes_sandboxes.reference import InvalidReference, Reference
from chutes_sandboxes.reference import parse as parse_reference

IMAGES = f"{COMMAND} images"
# The command with both extras: an install drops the extras it does not name.
EXTRAS_INSTALL = (
    f"uv tool install --python 3.12 '{COMMAND}[e2ee,verify] @ "
    "git+https://github.com/chutesai/chutes-sandboxes'"
)
# How the reference of an imported or uploaded image begins.
OWN_PREFIX = "sandbox/"
# The registries ``images import`` reads (the API's rule).
IMPORT_REGISTRIES = ("docker.io", "ghcr.io")
# The statuses with which the API refuses a request before a sandbox exists.
REQUEST_STATUSES = frozenset({400, 401, 402, 403, 409, 413})
# How a message names the sandbox API's address.
ADDRESS = f"the sandbox API's address ({URL_ENV}, or the one given in its place)"
# How many image names one message lists.
IMAGES_NAMED = 8
_UPLOAD = (
    f"Upload it once as an OCI image-layout archive: {IMAGES} upload <archive> "
    '(see "Bring your own image" in the Integrate guide)'
)
IMAGES_FULL = (
    f"your account has no place for another image. List yours: {IMAGES} list. "
    f"Delete one: {IMAGES} delete <import id>"
)
# Why an image can't be imported, by the import job's code: another try ends the same way.
IMPORT_REFUSALS = {
    "platform_not_amd64": "it has no linux/amd64 version, and sandboxes run no other. Build it for "
    f"linux/amd64. {_UPLOAD}",
    "too_large": "it is over 4 GiB compressed or 8 GiB unpacked. Use a smaller image",
    "reference_not_found": "there is no public image of this name. Check the name and the tag. An "
    f"image that needs a login can't be imported. {_UPLOAD}",
    "unsupported_archive": f"it has a layer that is neither gzip nor plain tar. {_UPLOAD}",
    "quota_exceeded": IMAGES_FULL,
}
# The API gives every answer of a registry but 200 the code ``reference_not_found``, with the
# status at the end of the message. These pass.
_REGISTRY_BUSY = re.compile(r"\((?:429|5\d\d)\)$")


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
            f"imported. {_UPLOAD}"
        )
    names = image_names(rows, wanted)
    if names:
        more = len(names) - IMAGES_NAMED
        text += f". Ready to use now: {', '.join(names[:IMAGES_NAMED])}"
        if more > 0:
            text += f" and {more} more"
    return text


def failed_import(exc: ImageJobFailed, name: str) -> ChutesSandboxError:
    """The error of an import that ended without the image: a refusal, or a fault to try again."""
    details = {"import_error": exc.error_code, "job_id": exc.job_id}
    reason = IMPORT_REFUSALS.get(exc.error_code)
    if reason is None or _REGISTRY_BUSY.search(exc.message):
        text = f"{name} was not imported ({exc.message or exc.error_code}). Try again later"
        return ChutesPlatformFault("image_import_failed", text, details=details)
    return ChutesRequestError(
        "image_import_failed", f"{name} can't be imported: {reason}", details=details
    )


def refused(exc: ApiError, client: SandboxClient, *, image: str | None = None) -> str:
    """The text for the API's refusal ``exc`` of a direct request before a sandbox exists;
    ``image``: the image a refused create named."""
    if exc.status == 401:
        name = client.bearer_name()
        if name and name.endswith(KEY_FILE):
            return f"the key in {name} is expired or revoked. Run {COMMAND} login"
        given = f"the token in {name}" if name else "the token it was given"
        return (
            f"the sandbox API does not accept {given}: it is mistyped, expired or revoked, or "
            f"another site made it. Create one at {token_page(client.base_url)} and set "
            f"{name or TOKEN_ENV} to it"
        )
    if exc.error_code == "egress_policy_invalid" and exc.details.get("reason"):
        return plans.refusal_text(exc.details["reason"], exc.details.get("path"))
    if exc.error_code == "image_not_allowed" and image is not None:
        return unknown_image(image)
    return exc.message or f"the sandbox API refused the request with status {exc.status}"


def api_answered(exc: ApiError) -> bool:
    """Whether the error reply was the sandbox API's own: JSON with an ``error_code``. A proxy or
    another web server answers without one."""
    return exc.error_code not in (EDGE_BLOCKED, f"http_{exc.status}")


def another_server(status: int) -> str:
    """The text for an error reply that was not the sandbox API's own."""
    return (
        f"status {status}, and not from a sandbox API. If it stays, check {ADDRESS}: your site's, "
        f"without /v1; on vms.chutes.ai it is {SITE_API_URL}"
    )


def unreachable(reason: str) -> str:
    """The text for a request that got no usable answer."""
    return f"no usable answer ({reason}). Check {ADDRESS} and this machine's network, and try again"


def failed_read(
    exc: ApiError | TransportFailure, read: str, client: SandboxClient
) -> tuple[bool, str, str]:
    """A read before the create that failed: whether the sandbox API refused it, the error code and
    the text. A 401, and a refusal in the API's own form, answer the same when sent again.
    Anything else is a fault to try again: a proxy's 403 or 404 passes."""
    failed = f"{read} failed before the create"
    if isinstance(exc, TransportFailure):
        return False, "transport_error", f"{failed}: {unreachable(exc.reason)}"
    if exc.status == 401:
        return True, exc.error_code, refused(exc, client)
    if not api_answered(exc):
        text = exc.message or another_server(exc.status)
        return False, exc.error_code, f"{failed}: {text}"
    if exc.status in REQUEST_STATUSES or exc.status == 404:
        return True, exc.error_code, refused(exc, client)
    return False, exc.error_code, f"{failed}: {exc.message or f'status {exc.status}'}"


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
    output, and where the plan allows every public host. Without a ``plan`` the hosts are not
    known."""
    if not _NO_NAME.search(output):
        return None
    if plan is None:
        return (
            "the program could not look up a host name: a sandbox reaches only the hosts named when "
            f"it was created. Create one with each host it needs, for example {form}"
        )
    chosen = plan.get(phase) or plan.get("agent") or {}
    hosts = [str(rule.get("host")) for rule in chosen.get("allow") or []]
    if "*" in hosts:
        return None
    allowed = f"may reach only {', '.join(hosts)}" if hosts else "has no network access"
    return (
        f"the program could not look up a host name: this sandbox {allowed}. Name each host it "
        f"needs when you create the sandbox, for example {form}"
    )
