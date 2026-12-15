"""Intel's DCAP collateral for a Chutes instance's TDX quote: the four Intel PCS GETs the runner VM
makes and records, the body each answer is stored as, and the collateral document assembled from
those bodies (check I3).

One module for the runner VM, which fetches and records the collateral and decides I3 over it,
and for the offline verifier, which rebuilds the same document from an
export and decides I3 again (R7): both take the request list, the body form,
the document and its digest from here, so an honest runner's
``collateral_sha256`` is exactly what R7 recomputes.

The runner VM fetches the collateral for an instance's TDX quote from
Intel's Provisioning Certification Service (PCS) itself, one recorded ``collateral`` call per GET,
so each connection is its own witnessed call (J6(b)). dcap-qvl's
own fetcher (``get_collateral``) opens connections the runner cannot record one by one, so it is
never called. The four GETs (``collateral_urls``) are the ones dcap-qvl 0.5.3 makes of Intel PCS
for a TDX quote (its ``PcsEndpoints``, read from the library's strings: ``/certification/v4/``,
``pckcrl?ca=``, ``&encoding=der``, ``tcb?fmspc=``, ``qe/identity?update=standard``, and the root
certificate's CRL distribution point), in its order:

| Kind | URL | Issuer chain header |
|---|---|---|
| ``pck_crl`` | ``https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=<processor or platform>&encoding=der`` | ``SGX-PCK-CRL-Issuer-Chain`` |
| ``tcb_info`` | ``https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=<FMSPC>`` | ``TCB-Info-Issuer-Chain`` |
| ``qe_identity`` | ``https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity?update=standard`` | ``SGX-Enclave-Identity-Issuer-Chain`` |
| ``root_ca_crl`` | ``https://certificates.trustedservices.intel.com/IntelSGXRootCA.der`` (the CRL distribution point of Intel's SGX root CA) | none |

- ``ca`` and the FMSPC come from the quote's PCK certificate, read with dcap-qvl's own parser
  (``quote_identity``: ``dcap_qvl.Quote.parse(raw).ca()`` and ``.fmspc()``), as its fetcher reads
  them (for example ``platform`` and ``90C06F000000``).
- dcap-qvl takes the root CA CRL's URL from the CRL distribution point of the root certificate;
  Intel's SGX root names ``ROOT_CA_CRL_URL``. The runner code fixes every URL, so
  it fetches that URL rather than one a response names; Intel's verifier checks the CRL under the
  pinned root either way.

**The body**. Intel PCS sends each issuer chain in a response header, and the gate stores
response bodies only, so each answer is stored as one body in the shared module's canonical form
``chutes.sandbox-collateral-response.v1`` (``sandbox_session.collateral_response`` and
``parse_collateral_response``, which J13 reads): the URL, the HTTP status, the issuer chain
header's name and its value exactly as sent (percent-encoded PEM; both null for an answer without
one, as the root CA CRL's), and the response bytes in base64. ``collateral_body`` builds it from
an answer.

**The document** (``assemble``) is what chutes-attest's offline verifier reads: dcap-qvl's
``QuoteCollateralV3`` JSON, as its ``to_json`` writes a collateral without a PCK chain (the
verifier reads the PCK chain from the quote itself), built from the four bodies only:

- ``pck_crl`` and ``root_ca_crl``: the response bytes in lower-case hex;
- ``tcb_info`` and ``qe_identity``: the exact text of the ``tcbInfo`` and ``enclaveIdentity``
  members of Intel's answer (the bytes Intel signs), and ``tcb_info_signature`` and
  ``qe_identity_signature`` its ``signature`` member, decoded from hex and written in lower-case
  hex;
- each ``*_issuer_chain``: the header value percent-decoded (Intel sends the PEM chain
  URL-encoded), as dcap-qvl decodes it.

The document's digest (``Collateral.sha256``, the sha256 of its canonical JSON,
``sandbox_session.canonical``) is what an instance verdict records as ``collateral_sha256``. Bodies
that do not make exactly one answer of each kind, with HTTP 200, the kind's issuer chain header
and Intel's answer form, are refused (``CollateralError``): nothing is assembled from them.

Nothing here opens a connection or logs: the caller fetches and records the bytes. Only
``quote_identity`` needs dcap-qvl (the ``e2ee`` extra).
"""

from __future__ import annotations

import binascii
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.e2ee import E2EE_EXTRA, E2EEError, load_json

PCS_API_HOST = "api.trustedservices.intel.com"
PCS_CERTIFICATES_HOST = "certificates.trustedservices.intel.com"
ROOT_CA_CRL_URL = f"https://{PCS_CERTIFICATES_HOST}/IntelSGXRootCA.der"
KINDS = ("pck_crl", "tcb_info", "qe_identity", "root_ca_crl")
# Each kind's host, path and issuer chain header (the module docstring's table).
_ROUTES: dict[str, tuple[str, str, str | None]] = {
    "pck_crl": (PCS_API_HOST, "/sgx/certification/v4/pckcrl", "SGX-PCK-CRL-Issuer-Chain"),
    "tcb_info": (PCS_API_HOST, "/tdx/certification/v4/tcb", "TCB-Info-Issuer-Chain"),
    "qe_identity": (
        PCS_API_HOST,
        "/tdx/certification/v4/qe/identity",
        "SGX-Enclave-Identity-Issuer-Chain",
    ),
    "root_ca_crl": (PCS_CERTIFICATES_HOST, "/IntelSGXRootCA.der", None),
}
ISSUER_HEADERS: dict[str, str | None] = {kind: route[2] for kind, route in _ROUTES.items()}
# Intel's signed answers: the member that is signed, beside ``signature``.
_SIGNED_MEMBERS = {"tcb_info": "tcbInfo", "qe_identity": "enclaveIdentity"}
# dcap-qvl 0.5.3's QuoteCollateralV3 JSON, in its to_json order (a collateral without a PCK
# chain: the quote carries its own).
DOCUMENT_KEYS = (
    "pck_crl_issuer_chain",
    "root_ca_crl",
    "pck_crl",
    "tcb_info_issuer_chain",
    "tcb_info",
    "tcb_info_signature",
    "qe_identity_issuer_chain",
    "qe_identity",
    "qe_identity_signature",
)
CA_TYPES = ("processor", "platform")
FMSPC = re.compile(r"[0-9A-Fa-f]{12}")
PEM_CERTIFICATE = "-----BEGIN CERTIFICATE-----"
MAX_CHAIN_TEXT = 65536
MAX_SIGNED_ANSWER_BYTES = 1024 * 1024


class CollateralError(E2EEError):
    code = "collateral_refused"


def quote_identity(raw: bytes) -> tuple[str, str]:
    """``(fmspc, ca)`` of a TDX quote's PCK certificate, read with dcap-qvl's own parser (module
    docstring). Raises ``CollateralError`` for a quote it cannot read, one that is not TDX, or an
    FMSPC or CA of another form; ``chutes_sandboxes.trust.MissingExtra`` without dcap-qvl."""
    try:
        import dcap_qvl
    except ImportError as exc:
        from chutes_sandboxes.trust import MissingExtra

        raise MissingExtra(
            f"the collateral requests need dcap-qvl (install {E2EE_EXTRA}; "
            f"{type(exc).__name__}: {exc})"
        ) from None
    try:
        quote = dcap_qvl.Quote.parse(bytes(raw))
        tdx = quote.is_tdx()
        fmspc, ca = quote.fmspc(), quote.ca()
    except (ValueError, TypeError) as exc:
        raise CollateralError(
            f"the quote's PCK certificate cannot be read: {str(exc)[:200]}", code="quote_refused"
        ) from None
    if not tdx:
        raise CollateralError("the quote is not a TDX quote", code="quote_refused")
    if not isinstance(fmspc, str) or not FMSPC.fullmatch(fmspc):
        raise CollateralError("the quote's FMSPC is not 12 hex characters")
    if ca not in CA_TYPES:
        raise CollateralError(f"the quote's PCK CA is {str(ca)[:40]!r}, not one of {CA_TYPES}")
    return fmspc, ca


def collateral_urls(fmspc: str, ca: str) -> dict[str, str]:
    """The four Intel PCS GETs for a TDX quote whose PCK certificate names ``fmspc`` (12 hex
    characters) and was issued by the ``processor`` or ``platform`` PCK CA, by kind, in
    dcap-qvl's order (module docstring)."""
    if not isinstance(fmspc, str) or not FMSPC.fullmatch(fmspc):
        raise CollateralError("an FMSPC is 12 hex characters")
    if ca not in CA_TYPES:
        raise CollateralError(f"the PCK CA is one of {CA_TYPES}")
    api = f"https://{PCS_API_HOST}"
    return {
        "pck_crl": f"{api}/sgx/certification/v4/pckcrl?ca={ca}&encoding=der",
        "tcb_info": f"{api}/tdx/certification/v4/tcb?fmspc={fmspc.upper()}",
        "qe_identity": f"{api}/tdx/certification/v4/qe/identity?update=standard",
        "root_ca_crl": ROOT_CA_CRL_URL,
    }


def kind_of(url: str) -> str:
    """The kind of a collateral answer from its URL's host and path (the query is the caller's:
    Intel's verification refuses collateral for another FMSPC or CA). ``CollateralError`` for any
    other URL."""
    parts = urlsplit(url)
    for kind, (host, path, _header) in _ROUTES.items():
        if parts.scheme == "https" and parts.hostname == host and parts.path == path:
            return kind
    raise CollateralError(f"{url[:200]!r} is none of Intel PCS's four collateral routes")


def collateral_body(url: str, http_status: int, headers: Mapping[str, str], body: bytes) -> bytes:
    """The stored body of one collateral answer to ``url`` (one of ``collateral_urls``): the
    shared module's canonical form (module docstring). ``headers`` are the answer's headers, read
    case-insensitively; the URL's kind's issuer chain is recorded only for an answer that carries
    it. ``CollateralError`` for another URL or a value the canonical form cannot hold (a chain
    that is not ASCII or is over its bound, a body over 1 MiB)."""
    header = ISSUER_HEADERS[kind_of(url)]
    chain: str | None = None
    if header is not None:
        wanted = header.lower()
        chain = next((value for key, value in headers.items() if key.lower() == wanted), None)
    if len(body) > ss.MAX_COLLATERAL_BODY_BYTES:
        raise CollateralError("the collateral answer is over 1 MiB")
    try:
        return ss.collateral_response(
            url=url,
            http_status=http_status,
            issuer_chain_header=header if chain is not None else None,
            issuer_chain=chain,
            body=bytes(body),
        )
    except ss.SessionError as exc:
        raise CollateralError(f"the collateral answer cannot be recorded: {exc}") from None


def _skip(text: str, at: int) -> int:
    while at < len(text) and text[at] in " \t\n\r":
        at += 1
    return at


def raw_members(text: str, what: str) -> dict[str, str]:
    """The exact source text of each member's value of a top-level JSON object (the bytes a
    signature over a member covers). The text must already be strict JSON (``load_json``)."""
    decoder = json.JSONDecoder()
    at = _skip(text, 0)
    if text[at : at + 1] != "{":
        raise CollateralError(f"{what} is not a JSON object")
    at = _skip(text, at + 1)
    out: dict[str, str] = {}
    if text[at : at + 1] == "}":
        at = _skip(text, at + 1)
    else:
        while True:
            if text[at : at + 1] != '"':
                raise CollateralError(f"{what} is not a JSON object")
            key, at = json.decoder.scanstring(text, at + 1)  # type: ignore[attr-defined]
            at = _skip(text, at)
            if text[at : at + 1] != ":":
                raise CollateralError(f"{what} is not a JSON object")
            at = _skip(text, at + 1)
            _value, end = decoder.raw_decode(text, at)
            if key in out:
                raise CollateralError(f"{what} names {key[:40]!r} twice")
            out[key] = text[at:end]
            at = _skip(text, end)
            if text[at : at + 1] == ",":
                at = _skip(text, at + 1)
                continue
            if text[at : at + 1] == "}":
                at = _skip(text, at + 1)
                break
            raise CollateralError(f"{what} is not a JSON object")
    if at != len(text):
        raise CollateralError(f"{what} has text after its object")
    return out


def raw_member(text: str, name: str) -> str:
    """The exact text of the top-level member ``name`` of the JSON object ``text`` (already read
    as strict JSON)."""
    members = raw_members(text, "Intel's answer")
    if name not in members:
        raise CollateralError(f"Intel's answer has no {name} member")
    return members[name]


def _signed(kind: str, data: bytes) -> tuple[str, str]:
    """``(member text, signature hex)`` of Intel's signed TCB Info or QE Identity answer:
    exactly ``{<member>, "signature"}``, the member an object, the signature hex."""
    member = _SIGNED_MEMBERS[kind]
    value = load_json(data, f"Intel's {kind} answer", MAX_SIGNED_ANSWER_BYTES, CollateralError)
    if not isinstance(value, dict) or set(value) != {member, "signature"}:
        raise CollateralError(f"Intel's {kind} answer is not exactly {member} and signature")
    if not isinstance(value[member], dict):
        raise CollateralError(f"Intel's {kind} answer's {member} is not an object")
    signature = value["signature"]
    try:
        signed = bytes.fromhex(signature) if isinstance(signature, str) else b""
    except ValueError:
        signed = b""
    if not signed:
        raise CollateralError(f"Intel's {kind} answer's signature is not hex")
    raw = raw_member(data.decode("utf-8"), member)
    if json.loads(raw) != value[member]:  # pragma: no cover - the scanner reads what json read
        raise CollateralError(f"Intel's {kind} answer's {member} text is not its value")
    return raw, signed.hex()


def _chain(kind: str, header: Any, value: Any) -> str:
    expected = ISSUER_HEADERS[kind]
    if header != expected:
        raise CollateralError(
            f"the {kind} answer names issuer chain header {header!r}, not {expected!r}"
        )
    try:
        text = unquote(value, errors="strict") if isinstance(value, str) else ""
    except UnicodeDecodeError:
        text = ""
    if not text.isascii() or len(text) > MAX_CHAIN_TEXT or not text.startswith(PEM_CERTIFICATE):
        raise CollateralError(f"the {kind} answer's issuer chain is not a PEM certificate chain")
    return text


@dataclass(frozen=True)
class Collateral:
    """The assembled collateral document (``DOCUMENT_KEYS``), its canonical bytes and their
    sha256 (an instance verdict's ``collateral_sha256``), and the URL each kind came from."""

    document: dict[str, str]
    raw: bytes
    sha256: str
    urls: dict[str, str]


def assemble(bodies: Sequence[bytes]) -> Collateral:
    """The collateral document from the recorded ``collateral`` bodies of one quote (module
    docstring), in any order. Raises ``CollateralError`` unless there is exactly one answer of
    each kind, each HTTP 200 at its kind's route, with its issuer chain."""
    found: dict[str, dict[str, Any]] = {}
    for index, body in enumerate(bodies):
        try:
            answer = ss.parse_collateral_response(body)
        except ss.SessionError as exc:
            raise CollateralError(f"collateral body {index} is refused: {exc}") from None
        kind = kind_of(answer["url"])
        if kind in found:
            raise CollateralError(f"two collateral bodies answer {kind}")
        if answer["http_status"] != 200:
            raise CollateralError(f"Intel answered {kind} with HTTP {answer['http_status']}")
        found[kind] = answer
    missing = [kind for kind in KINDS if kind not in found]
    if missing:
        raise CollateralError(f"no collateral body answers {', '.join(missing)}")
    if found["root_ca_crl"]["issuer_chain_header"] is not None:
        raise CollateralError("the root CA CRL answer names an issuer chain")
    for kind in ("pck_crl", "root_ca_crl"):
        if not found[kind]["body"]:
            raise CollateralError(f"the {kind} answer is empty")
    try:
        tcb_info, tcb_signature = _signed("tcb_info", found["tcb_info"]["body"])
        qe_identity, qe_signature = _signed("qe_identity", found["qe_identity"]["body"])
    except UnicodeError as exc:
        raise CollateralError(f"an Intel answer is not UTF-8 text: {str(exc)[:200]}") from None
    document = {
        "pck_crl_issuer_chain": _chain(
            "pck_crl",
            found["pck_crl"]["issuer_chain_header"],
            found["pck_crl"]["issuer_chain"],
        ),
        "root_ca_crl": binascii.hexlify(found["root_ca_crl"]["body"]).decode("ascii"),
        "pck_crl": binascii.hexlify(found["pck_crl"]["body"]).decode("ascii"),
        "tcb_info_issuer_chain": _chain(
            "tcb_info",
            found["tcb_info"]["issuer_chain_header"],
            found["tcb_info"]["issuer_chain"],
        ),
        "tcb_info": tcb_info,
        "tcb_info_signature": tcb_signature,
        "qe_identity_issuer_chain": _chain(
            "qe_identity",
            found["qe_identity"]["issuer_chain_header"],
            found["qe_identity"]["issuer_chain"],
        ),
        "qe_identity": qe_identity,
        "qe_identity_signature": qe_signature,
    }
    if not all(text.isascii() for text in document.values()):
        raise CollateralError("the collateral document is not ASCII text")
    raw = ss.canonical(document)
    return Collateral(
        document=document,
        raw=raw,
        sha256=hashlib.sha256(raw).hexdigest(),
        urls={kind: found[kind]["url"] for kind in KINDS},
    )


__all__ = [
    "CA_TYPES",
    "DOCUMENT_KEYS",
    "ISSUER_HEADERS",
    "KINDS",
    "ROOT_CA_CRL_URL",
    "Collateral",
    "CollateralError",
    "assemble",
    "collateral_body",
    "collateral_urls",
    "kind_of",
    "quote_identity",
    "raw_member",
    "raw_members",
]
