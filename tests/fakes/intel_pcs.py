"""A fake Intel PCS for the runner VM's own collateral calls (at prepare). Test-only: nothing
here is Intel's. Intel's real DCAP over a real collateral document is
``tests/unit/test_e2ee_hardware.py``'s.

- ``FakePcs.handle``: ``GET https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl``,
  ``.../tdx/certification/v4/tcb``, ``.../tdx/certification/v4/qe/identity`` (each with its issuer
  chain header, percent-encoded PEM as Intel sends it) and ``GET https://certificates.
  trustedservices.intel.com/IntelSGXRootCA.der``. ``status`` overrides a role's answer, ``drop``
  leaves a role's header out, ``requests`` keeps every request.
- ``FakePcs.document()``: the dcap-qvl collateral JSON those answers assemble to
  (``e2ee.collateral.assemble``), byte for byte as the module builds it.
- ``PcsIntel``: ``tests.fakes.e2ee.FakeIntel`` that accepts exactly the quotes the fake Chutes
  issued over exactly that document (anything else is unverifiable), as chutes-attest's offline
  DCAP would judge real ones.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

import httpx

from chutes_sandboxes.e2ee import checks
from tests.fakes.e2ee import FakeIntel

FMSPC = "90C06F000000"
CA = "platform"
PCS = "api.trustedservices.intel.com"
CERTS = "certificates.trustedservices.intel.com"
CHAIN = (
    "-----BEGIN CERTIFICATE-----\nU1lOVEhFVElDIFNHWCBQQ0sgUGxhdGZvcm0gQ0E=\n-----END CERTIFICATE-----\n"
    "-----BEGIN CERTIFICATE-----\nU1lOVEhFVElDIFNHWCBSb290IENB\n-----END CERTIFICATE-----\n"
)
PCK_CRL = bytes.fromhex("3082010a0201013003") + b"synthetic pck crl"
ROOT_CRL = bytes.fromhex("308201220201013003") + b"synthetic root ca crl"
# Intel's TCB Info and QE Identity answers: the signed member's text as served (key order and
# spacing kept: the bytes the signature covers), and the hex signature.
TCB_INFO = (
    '{"id":"TDX","version":3,"issueDate":"2026-11-08T00:58:05Z",'
    '"nextUpdate":"2026-12-08T00:58:05Z","fmspc":"90C06F000000","tcbEvaluationDataNumber":20}'
)
QE_IDENTITY = (
    '{"id":"TD_QE", "version":2, "issueDate":"2026-11-08T00:53:00Z",'
    ' "nextUpdate":"2026-12-08T00:53:00Z", "tcbEvaluationDataNumber":20}'
)
TCB_SIGNATURE = "AB" * 64
QE_SIGNATURE = "cd" * 64


def tcb_body() -> bytes:
    return ('{"tcbInfo":' + TCB_INFO + ',"signature":"' + TCB_SIGNATURE + '"}').encode()


def qe_body() -> bytes:
    return (
        '{"enclaveIdentity": ' + QE_IDENTITY + ', "signature": "' + QE_SIGNATURE + '"}'
    ).encode()


@dataclass
class FakePcs:
    status: dict[str, int] = field(default_factory=dict)
    drop: set[str] = field(default_factory=set)
    requests: list[httpx.Request] = field(default_factory=list)

    def document(self) -> dict[str, str]:
        return {
            "pck_crl_issuer_chain": CHAIN,
            "root_ca_crl": ROOT_CRL.hex(),
            "pck_crl": PCK_CRL.hex(),
            "tcb_info_issuer_chain": CHAIN,
            "tcb_info": TCB_INFO,
            "tcb_info_signature": TCB_SIGNATURE.lower(),
            "qe_identity_issuer_chain": CHAIN,
            "qe_identity": QE_IDENTITY,
            "qe_identity_signature": QE_SIGNATURE,
        }

    def _answer(self, role: str, body: bytes, header: str | None) -> httpx.Response:
        if role in self.status:
            return httpx.Response(self.status[role], json={"detail": f"fake PCS {role}"})
        headers = {}
        if header is not None and role not in self.drop:
            headers[header] = quote(CHAIN, safe="")
        return httpx.Response(200, content=body, headers=headers)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert "authorization" not in request.headers, "Intel PCS is asked without a key"
        host, path, params = request.url.host, request.url.path, request.url.params
        if request.method != "GET":
            return httpx.Response(405)
        if host == PCS and path == "/sgx/certification/v4/pckcrl":
            assert dict(params) == {"ca": CA, "encoding": "der"}
            return self._answer("pck_crl", PCK_CRL, "SGX-PCK-CRL-Issuer-Chain")
        if host == PCS and path == "/tdx/certification/v4/tcb":
            assert dict(params) == {"fmspc": FMSPC}
            return self._answer("tcb_info", tcb_body(), "TCB-Info-Issuer-Chain")
        if host == PCS and path == "/tdx/certification/v4/qe/identity":
            assert dict(params) == {"update": "standard"}
            return self._answer("qe_identity", qe_body(), "SGX-Enclave-Identity-Issuer-Chain")
        if host == CERTS and path == "/IntelSGXRootCA.der":
            return self._answer("root_ca_crl", ROOT_CRL, None)
        return httpx.Response(404, json={"detail": f"fake PCS: no route {host}{path}"})


def quote_identity(raw: bytes) -> tuple[str, str]:
    """Stands in for ``e2ee.collateral.quote_identity`` (the synthetic quotes carry no PCK
    chain): every quote is on the fake host's platform."""
    return FMSPC, CA


@dataclass
class PcsIntel(FakeIntel):
    """``FakeIntel`` over the fake PCS's document (module docstring)."""

    pcs: FakePcs = field(default_factory=FakePcs)
    seen: list[Any] = field(default_factory=list)

    def __call__(self, raw: bytes, collateral: Any, *, now: Any) -> Any:
        self.seen.append(collateral)
        if collateral != self.pcs.document():
            raise checks.QuoteUnverifiable("the supplied DCAP collateral is not the fake PCS's")
        import hashlib

        if hashlib.sha256(bytes(raw)).hexdigest() not in self.issued:
            raise checks.QuoteRejected("Intel DCAP verification failed: not issued by the fake")
        rows = [
            SimpleNamespace(
                name="tcb_status", passed=self.policy_passes, detail=f"TCB status={self.status}"
            )
        ]
        return SimpleNamespace(status=self.status, checks=rows, passed=self.policy_passes)


def document_text(document: dict[str, str]) -> str:
    return json.dumps(document, sort_keys=True)
