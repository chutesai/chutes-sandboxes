"""Trust checks the client applies itself, offline, with keys built into the wheel or given by
the caller. ``catalog`` verifies the signed catalog statement over
``GET /v1/sets``; ``roots`` holds the trust inputs per environment; ``provenance`` and
``releases`` the release provenance (D10) and the sandbox release statements (D11); ``tdx``,
``snp``, ``vtpm`` and ``gce`` the TEE checks, whose cryptography is chutes-attest's offline entry
(the ``verify`` extra): nothing here reimplements a quote, report or certificate verifier.

A check's result is one of ``pass``, ``fail``, ``unverifiable`` (the bundle or the trust inputs do
not let it be decided offline), ``service_asserted`` (it rests on sandbox-api's statement, as
the bundle labels it) and, from client 0.4.0, ``not_applicable`` (the check has nothing to decide
for this TD: D14, the member ledger, for a TD in an Isolated VM). A check a bundle v1 cannot carry
by its format is ``unverifiable`` with ``carried`` False; ``python -m chutes_sandboxes.verify``
names those checks and does not fail a bundle v1 the caller accepted (``--accept-bundle-v1``) on
them. ``evaluated_on`` says what a TD's check was decided over: ``sandbox`` (its own evidence) or
``member`` (the evidence of the shared VM it ran in, checked once for that VM: D4-D11 of a TD
in a Shared VM).
"""

from __future__ import annotations

from dataclasses import dataclass

PASS = "pass"  # noqa: S105 - a check result, not a password
FAIL = "fail"
UNVERIFIABLE = "unverifiable"
SERVICE_ASSERTED = "service_asserted"
NOT_APPLICABLE = "not_applicable"
RESULTS = (PASS, FAIL, UNVERIFIABLE, SERVICE_ASSERTED, NOT_APPLICABLE)
# What a TD's check was decided over (``Check.evaluated_on``).
EVALUATED_ON = ("sandbox", "member")
# What the verify extra installs.
VERIFY_EXTRA = "chutes-sandboxes[verify]"


@dataclass(frozen=True)
class Check:
    """One check's outcome: ``id`` (D1-D15, R0-R6), ``result`` (``RESULTS``) and a one-line
    ``detail``. ``carried`` is False for a check the bundle's format does not carry (bundle v1).
    ``names``, on an unverifiable check, is what the verdict line names beside its id when
    ``--allow-incomplete`` accepts it (R3: the trial tasks that leave it undecided).
    ``evaluated_on`` is ``member`` for a check of a shared VM's member evidence that a TD of that
    VM reports (``EVALUATED_ON``)."""

    id: str
    result: str
    detail: str
    carried: bool = True
    names: str | None = None
    evaluated_on: str = "sandbox"

    def __post_init__(self) -> None:
        if self.result not in RESULTS:
            raise ValueError(f"unknown check result {self.result!r}")
        if self.evaluated_on not in EVALUATED_ON:
            raise ValueError(f"unknown check basis {self.evaluated_on!r}")


def passed(id: str, detail: str) -> Check:
    return Check(id, PASS, detail)


def failed(id: str, detail: str) -> Check:
    return Check(id, FAIL, detail)


def unverifiable(id: str, detail: str, *, carried: bool = True, names: str | None = None) -> Check:
    return Check(id, UNVERIFIABLE, detail, carried, names)


def asserted(id: str, detail: str) -> Check:
    return Check(id, SERVICE_ASSERTED, detail)


def not_applicable(id: str, detail: str) -> Check:
    return Check(id, NOT_APPLICABLE, detail)


class MissingExtra(RuntimeError):
    """A check needs the ``verify`` extra (chutes-attest, and dcap-qvl for TDX) and it is not
    installed: an input error, never a verdict (exit 2)."""


def require_attest() -> None:
    """Raise ``MissingExtra`` unless chutes-attest's offline entry is importable."""
    import importlib

    try:
        importlib.import_module("chutes_attest.offline")
    except ImportError as exc:
        raise MissingExtra(
            "this bundle's TEE evidence needs chutes-attest's offline entry (the verify extra): "
            f"install {VERIFY_EXTRA} with the chutes-attest wheel served beside the client "
            f"({type(exc).__name__}: {exc})"
        ) from None
