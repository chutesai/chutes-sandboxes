"""Intel's DCAP collateral as the runner VM fetches and records it, and the document assembled from
it (``chutes_sandboxes.e2ee.collateral``, the prepare step's collateral): the four Intel PCS GETs,
dcap-qvl 0.5.3's for a TDX quote; each answer stored in the shared module's canonical collateral
form with its issuer chain header as sent; the collateral document chutes-attest's offline verifier
reads (dcap-qvl's ``QuoteCollateralV3`` JSON), assembled from those bodies only, and its digest,
which an instance verdict records and R7 recomputes. The runner and the offline verifier share this
one module.

Synthetic answers (``tests.fakes.intel_pcs``) test the runner's path. Intel's real DCAP over a
real collateral document is ``test_e2ee_hardware.py``'s (the verify extra).
Function-based tests.
"""

from __future__ import annotations

import builtins
import hashlib
import json
from typing import Any
from urllib.parse import quote

import httpx
import pytest

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.e2ee import collateral
from chutes_sandboxes.e2ee.collateral import CollateralError, assemble, collateral_urls
from chutes_sandboxes.trust import MissingExtra
from tests.fakes import e2ee as fake
from tests.fakes import intel_pcs

URLS = [
    "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der",
    "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=90C06F000000",
    "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity?update=standard",
    "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
]


def intel_answers(document: dict[str, Any]) -> dict[str, bytes]:
    return fake.pcs_answers(document)


def answers(pcs: intel_pcs.FakePcs | None = None) -> list[bytes]:
    """The stored body of each of the four collateral calls, as the runner makes them."""
    pcs = pcs or intel_pcs.FakePcs()
    out = []
    for url in collateral_urls(intel_pcs.FMSPC, intel_pcs.CA).values():
        reply = pcs.handle(httpx.Request("GET", url))
        out.append(collateral.collateral_body(url, reply.status_code, reply.headers, reply.content))
    return out


# ------------------------------------------------------------------------------- the requests


def test_the_urls_are_dcap_qvls_four_gets() -> None:
    assert list(collateral_urls("90C06F000000", "platform").values()) == URLS
    assert list(collateral_urls("90C06F000000", "platform")) == list(collateral.KINDS)
    assert collateral_urls("90c06f000000", "processor") == {
        "pck_crl": "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl"
        "?ca=processor&encoding=der",
        "tcb_info": "https://api.trustedservices.intel.com/tdx/certification/v4/tcb"
        "?fmspc=90C06F000000",
        "qe_identity": "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity"
        "?update=standard",
        "root_ca_crl": "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
    }
    assert collateral.ISSUER_HEADERS == {
        "pck_crl": "SGX-PCK-CRL-Issuer-Chain",
        "tcb_info": "TCB-Info-Issuer-Chain",
        "qe_identity": "SGX-Enclave-Identity-Issuer-Chain",
        "root_ca_crl": None,
    }
    # Every header the canonical form accepts, and every host the runner plan allows.
    assert set(collateral.ISSUER_HEADERS.values()) - {None} == set(ss.COLLATERAL_ISSUER_HEADERS)
    assert {u.split("/")[2] for u in URLS} == set(ss.INTEL_PCS_HOSTS)
    for fmspc, ca in (
        ("90C06F00000", "platform"),
        ("90C06F00000G", "platform"),
        ("90C06F000000&x=1", "platform"),
        ("90C06F000000", "x"),
        ("90C06F000000", "root"),
    ):
        with pytest.raises(CollateralError):
            collateral_urls(fmspc, ca)
    # Every URL each kind's: the four routes, and nothing else.
    for kind, url in collateral_urls("90C06F000000", "platform").items():
        assert collateral.kind_of(url) == kind
    for url in (
        "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=90C06F000000",
        "https://api.trustedservices.intel.com/sgx/certification/v4/pckcert",
        "http://api.trustedservices.intel.com/tdx/certification/v4/qe/identity",
        "https://certificates.trustedservices.intel.com/IntelSGXPCKProcessor.crl",
        "https://api.trustedservices.intel.com.evil/tdx/certification/v4/qe/identity",
        "https://example.com/tdx/certification/v4/tcb?fmspc=1",
    ):
        with pytest.raises(CollateralError, match="none of Intel PCS's four"):
            collateral.kind_of(url)


def test_quote_identity_without_dcap_qvl_is_a_missing_extra(monkeypatch) -> None:
    real = builtins.__import__

    def refuse(name, *args, **kwargs):
        if name == "dcap_qvl":
            raise ImportError("no dcap_qvl")
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse)
    with pytest.raises(MissingExtra):
        collateral.quote_identity(b"\x04\x00")


# ------------------------------------------------------------------------------- the bodies


def test_each_answer_is_stored_in_the_canonical_form_with_its_chain_as_sent() -> None:
    bodies = answers()
    parsed = [ss.parse_collateral_response(b) for b in bodies]
    assert [p["url"] for p in parsed] == URLS
    assert [p["http_status"] for p in parsed] == [200] * 4
    sent = quote(intel_pcs.CHAIN, safe="")
    assert [p["issuer_chain"] for p in parsed] == [sent, sent, sent, None]
    assert parsed[0]["body"] == intel_pcs.PCK_CRL and parsed[3]["body"] == intel_pcs.ROOT_CRL
    assert parsed[1]["body"] == intel_pcs.tcb_body() and parsed[2]["body"] == intel_pcs.qe_body()
    assert all(ss.canonical(json.loads(b)) == b for b in bodies)


def test_the_header_is_found_whatever_its_case() -> None:
    url = URLS[0]
    body = collateral.collateral_body(url, 200, {"sgx-pck-crl-issuer-chain": "abc"}, b"x")
    assert ss.parse_collateral_response(body)["issuer_chain"] == "abc"
    bare = collateral.collateral_body(url, 200, {}, b"x")
    assert ss.parse_collateral_response(bare)["issuer_chain_header"] is None


def test_an_answer_the_form_cannot_hold_is_refused() -> None:
    url = URLS[0]
    with pytest.raises(CollateralError, match="over 1 MiB"):
        collateral.collateral_body(url, 200, {}, b"x" * (ss.MAX_COLLATERAL_BODY_BYTES + 1))
    with pytest.raises(CollateralError, match="cannot be recorded"):
        collateral.collateral_body(url, 200, {"SGX-PCK-CRL-Issuer-Chain": "é"}, b"x")
    with pytest.raises(CollateralError, match="none of Intel PCS's four"):
        collateral.collateral_body("https://example.com/x", 200, {}, b"x")


def test_the_body_is_the_shared_modules_collateral_response() -> None:
    """The runner records each answer with the shared module's own form: every status, chain and
    body gives the bytes ``sandbox_session.collateral_response`` writes for them."""
    for url in URLS:
        header = collateral.ISSUER_HEADERS[collateral.kind_of(url)]
        for status, chain, body in (
            (200, "-----BEGIN%20CERTIFICATE-----%0Ax%0A", b"\x00\x01binary"),
            (404, None, b'{"detail":"no"}'),
            (200, None, b""),
        ):
            recorded = header if chain is not None and header is not None else None
            ours = collateral.collateral_body(
                url, status, {header: chain} if recorded else {}, body
            )
            assert ours == ss.collateral_response(
                url=url,
                http_status=status,
                issuer_chain_header=recorded,
                issuer_chain=chain if recorded else None,
                body=body,
            )


# ------------------------------------------------------------------------------- the document


def test_the_document_is_assembled_from_the_runners_bodies_only() -> None:
    pcs = intel_pcs.FakePcs()
    bodies = answers(pcs)
    assembled = assemble(bodies)
    assert assembled.document == pcs.document()
    assert assemble(list(reversed(bodies))) == assembled
    assert tuple(assembled.document) == collateral.DOCUMENT_KEYS
    # The signed members keep their exact text (key order and spacing: the bytes signed).
    assert assembled.document["tcb_info"] == intel_pcs.TCB_INFO
    assert assembled.document["qe_identity"] == intel_pcs.QE_IDENTITY
    assert ", " in assembled.document["qe_identity"]
    assert assembled.document["tcb_info_signature"] == intel_pcs.TCB_SIGNATURE.lower()
    assert assembled.document["pck_crl_issuer_chain"] == intel_pcs.CHAIN
    assert assembled.raw == json.dumps(
        assembled.document, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    assert assembled.sha256 == hashlib.sha256(assembled.raw).hexdigest()
    assert assembled.urls == dict(zip(collateral.KINDS, URLS, strict=True))


@pytest.mark.parametrize(
    "text, members",
    [
        ('{"a":{"b":[1, 2]},"c":"}{\\""}', {"a": '{"b":[1, 2]}', "c": '"}{\\""'}),
        (' { "a" : 1 , "b":"\\u00e9" } ', {"a": "1", "b": '"\\u00e9"'}),
        ("{}", {}),
    ],
)
def test_raw_members_keep_each_values_source_text(text, members) -> None:
    assert collateral.raw_members(text, "x") == members


@pytest.mark.parametrize("text", ["[1]", '{"a":1} x', '{"a":1,"a":2}', '{"a" 1}', '{"a":1,}'])
def test_raw_members_refuse_anything_but_one_object(text) -> None:
    with pytest.raises((CollateralError, ValueError)):
        collateral.raw_members(text, "x")


def _replace(recorded: dict[str, bytes], kind: str, **changes: Any) -> dict[str, bytes]:
    answer = ss.parse_collateral_response(recorded[kind])
    fields = {
        "url": answer["url"],
        "http_status": answer["http_status"],
        "issuer_chain_header": answer["issuer_chain_header"],
        "issuer_chain": answer["issuer_chain"],
        "body": answer["body"],
        **changes,
    }
    return {**recorded, kind: ss.collateral_response(**fields)}


def test_the_runners_answers_that_do_not_make_intels_collateral_are_refused() -> None:
    """The fake PCS's failures, as the runner records them: a refused kind (HTTP 404) and an
    answer without its issuer chain header."""
    with pytest.raises(CollateralError, match="Intel answered tcb_info with HTTP 404"):
        assemble(answers(intel_pcs.FakePcs(status={"tcb_info": 404})))
    with pytest.raises(CollateralError, match="names issuer chain header None"):
        assemble(answers(intel_pcs.FakePcs(drop={"pck_crl"})))


@pytest.mark.parametrize(
    "edit",
    [
        {"schema": "chutes.sandbox-collateral-response.v2"},
        {"url": "https://example.com/x"},
        {"http_status": 99},
        {"issuer_chain_header": "Other-Chain"},
        {"issuer_chain": None},
        {"body": "not base64!"},
        {"extra": 1},
    ],
)
def test_a_body_the_shared_module_refuses_is_refused(edit) -> None:
    value = json.loads(answers()[0])
    value.update(edit)
    raw = ss.canonical(value)
    with pytest.raises(ss.SessionError):
        ss.parse_collateral_response(raw)
    with pytest.raises(CollateralError, match="collateral body 0 is refused"):
        assemble([raw, *answers()[1:]])
