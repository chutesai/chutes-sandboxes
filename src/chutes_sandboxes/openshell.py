"""The OpenShell variant from our client.

    python -m chutes_sandboxes.openshell create --policy FILE [--provider NAME=PROFILE.json]...
        [--image IMAGE] [--tee tdx|any] [--lifetime SECONDS] [--egress PLAN.json]
    python -m chutes_sandboxes.openshell policy --sandbox ID --policy FILE --if-revision N
        [--note TEXT]
    python -m chutes_sandboxes.openshell seal --sandbox ID --policy FILE
        [--provider NAME=PROFILE.json]... --seal NAME [--seal NAME]...
        (--from-env KEY[,KEY...] | --from-fd N) [--replace]
    python -m chutes_sandboxes.openshell show --sandbox ID

A variant sandbox is created with ``sandbox_variant: "openshell"`` and ``openshell: {policy,
providers: [{name, profile}]}`` (``OpenShellSpec``): an isolated VM on TDX, the workload's
identity from the policy's ``process`` section (``user`` is never sent), the outer fence derived
from the policy and the profiles (``derive_fence`` of the shared OpenShell compiler, our byte copy
``shared_openshell_policy``: the TD, sandbox-api, the runner and the verifier run the same bytes).
The client compiles the policy before it sends anything, so a policy the API would refuse is
refused here first with the same reason (``openshell_policy_invalid``).

**Sealing**. Provider credential values come from the environment (named keys
only) or from a file descriptor holding ``{"providers": {name: {KEY: value}}}``; never argv, never a
file the client opens by name. Each value is registered with the secret-env guard (``credentials.
HOLDER``), so no later env mapping this process sends can carry it, and no value is logged,
printed or put in an exception. Before it seals, the client reads the running sandbox's
attestation view **live** and refuses (``SealRefused``, naming the step) unless:

1. the session's boot-key signature, the serving leaf, the quote's binding of the session (D1-D3),
   Intel DCAP over collateral fetched from Intel PCS now (D4) and the TD policy (D5) pass with the
   verify extra (chutes-attest and dcap-qvl); the session's TEE and measurement name select a
   ``member_releases`` row of the client's own pin table for its OpenShell version
   (``openshell_pins``), the row accepts sealing (a row with ``sealing: false`` is listed for
   verification only and refused, naming the image: ``verify_only_reason``), and the quote's MRTD
   with an RTMR0 of that same firmware build, RTMR1-3 and the shape equal the row's: sandbox-api's
   pin set is never the anchor (the session's release id is bound by the signed pin set:
   ``openshell_pins``' docstring);
2. the session is v5 with ``sandbox_variant: "openshell"``, OpenShell's telemetry off and checked
   with the table's denied names, and the sandbox is running;
3. the release assets and binary digests are the table's row for ``openshell.version`` (OS1);
4. ``base_policy_sha256`` is the sha256 of the policy bytes this client sent, and its own compile
   and fence derivation of that policy and those profiles give ``compiled_policy_sha256`` and the
   plan whose sha256 is ``egress.plan_sha256`` (and ``openshell.fence.plan_sha256``);
5. every provider being sealed is in ``openshell.providers`` with the profile digest the client
   computes;
6. ``keys.key_release_x25519`` is 32 bytes of lowercase hex.

It then seals ``chutes.sandbox-credential-release.v1`` (the shared module's
``seal_credential_release``) to that key and sends the canonical envelope with ``PUT
/v1/sandboxes/{id}/openshell/credentials``. It prints the envelope digest and the installed names
only. The TD repeats every check and opens the envelope; sandbox-api sees ciphertext and the
header. The runner TD seals the per-trial relay token the same way
(``check_variant_session`` with the runner's own relay), D4 over the collateral sandbox-api
captured for the quote and serves in the same view (``view_collateral``; Intel's signatures and
D4 make its source irrelevant): the runner TD makes no connection outside its plan.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os
import re
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from chutes_sandboxes import openshell_pins, plans
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes import shared_openshell_policy as op
from chutes_sandboxes.credentials import HOLDER

PROG = "python -m chutes_sandboxes.openshell"
VARIANT = "openshell"
RELAY_PROVIDER = ss.OPENSHELL_RELAY_PROVIDER
PROVIDER_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
ENV_KEY = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
MAX_VALUES_BYTES = ss.MAX_CREDENTIAL_PLAINTEXT + 4096
DEFAULT_IMAGE = "python:3.12-slim"
DEFAULT_LIFETIME = 3600
INTEL_TIMEOUT = 30.0
SEAL_STEPS = (
    "attestation",
    "session",
    "release",
    "policy",
    "providers",
    "key",
    "values",
    "relay",
)


def verify_only_reason(measurement_name: str) -> str:
    """The refusal of a seal to a member the pin table lists for verification only (its row's
    ``sealing`` is false; ``openshell_pins``)."""
    return (
        f"the member image {measurement_name} is not accepted for sealing: the client's pin "
        "table lists it for verification only"
    )


class SealRefused(Exception):
    """The client refused to seal: ``step`` is one of SEAL_STEPS (the sealing steps 1-6, the
    values, a hosted relay), ``detail`` why. Never a value."""

    def __init__(self, step: str, detail: str) -> None:
        if step not in SEAL_STEPS:
            raise AssertionError(f"unknown step {step!r}")
        super().__init__(f"not sealed ({step}): {detail}")
        self.step = step
        self.detail = detail


# ------------------------------------------------------------------ the create


@dataclass(frozen=True)
class Provider:
    """One provider of a variant sandbox: its name and its OpenShell provider profile."""

    name: str
    profile: Mapping[str, Any]


@dataclass(frozen=True)
class OpenShellSpec:
    """A variant sandbox's ``openshell`` create field: the policy YAML exactly as sent and the
    providers. Construction compiles the policy with the profiles (``PolicyInvalid`` or
    ``OutsideFence`` before any request) and keeps the result."""

    policy: str
    providers: tuple[Provider, ...] = ()
    # A hosted agent sandbox's spec (the runner's): its one provider is the reserved run-relay.
    hosted: bool = False
    compiled: op.Compiled = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.policy, str):
            raise TypeError("OpenShellSpec.policy is the policy YAML as text")
        names = [provider.name for provider in self.providers]
        if len(names) > ss.OPENSHELL_MAX_PROVIDERS or len(set(names)) != len(names):
            raise ValueError(
                f"OpenShellSpec: at most {ss.OPENSHELL_MAX_PROVIDERS} providers, names unique"
            )
        for name in names:
            if not isinstance(name, str) or PROVIDER_NAME.fullmatch(name) is None:
                raise ValueError(f"OpenShellSpec: provider name {name!r} is not [a-z0-9-]")
            if (name == RELAY_PROVIDER) != self.hosted:
                raise ValueError(
                    f"OpenShellSpec: {RELAY_PROVIDER} is reserved for hosted runs, and is a "
                    "hosted agent sandbox's one provider"
                )
        object.__setattr__(
            self,
            "compiled",
            op.compile_policy(self.policy_bytes, self.provider_list, hosted=self.hosted),
        )

    @property
    def policy_bytes(self) -> bytes:
        return self.policy.encode("utf-8")

    @property
    def profiles(self) -> dict[str, Mapping[str, Any]]:
        return {provider.name: provider.profile for provider in self.providers}

    @property
    def provider_list(self) -> list[dict[str, Any]]:
        """The providers as the shared compiler takes them: ``[{name, profile}]``."""
        return [{"name": p.name, "profile": dict(p.profile)} for p in self.providers]

    def body(self) -> dict[str, Any]:
        """``{"sandbox_variant": "openshell", "openshell": {policy, providers}}``."""
        return {
            "sandbox_variant": VARIANT,
            "openshell": {
                "policy": self.policy,
                "providers": [
                    {"name": provider.name, "profile": dict(provider.profile)}
                    for provider in sorted(self.providers, key=lambda p: p.name)
                ],
            },
        }

    def fence(
        self,
        platform: Mapping[str, Any] | None = None,
        *,
        explicit: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """The direct sandbox's plan the fence derivation gives (``platform``: the platform
        endpoints document, the configured one by default; ``explicit``: an egress plan every
        derived rule must lie within, ``OutsideFence`` otherwise)."""
        document = plans.platform_endpoints() if platform is None else platform
        return op.derive_fence(self.compiled, document, explicit=explicit)


def seal_relay_token(
    attestation: Mapping[str, Any],
    spec: OpenShellSpec,
    token: str,
    *,
    env_var: str,
    collateral: Any,
    expect_relay: Mapping[str, Any],
    grading: Sequence[Mapping[str, Any]],
    table: Mapping[str, Any] | None = None,
    now: dt.datetime | None = None,
) -> bytes:
    """The runner TD's seal of a trial's relay token: the agent sandbox's session and quote checked by the runner itself
    (``check_variant_session`` with this runner's relay and the run's grading rules), then the
    token sealed as provider ``run-relay`` (its one key ``env_var``). Nothing is sealed when a
    check fails (``binding_mismatch`` for the trial)."""
    if not spec.hosted:
        raise ValueError("a relay token is sealed for a hosted agent sandbox's spec")
    verified = check_variant_session(
        attestation,
        spec,
        collateral=collateral,
        sealing=[RELAY_PROVIDER],
        table=table,
        now=now,
        expect_relay=expect_relay,
        grading=grading,
    )
    if verified.session["role"] != "agent":
        raise SealRefused("session", "a relay token is sealed to a hosted agent session only")
    return seal(verified, {RELAY_PROVIDER: {env_var: token}}, spec.profiles)


def create_body(
    spec: OpenShellSpec,
    *,
    image: str = DEFAULT_IMAGE,
    tee: str = "tdx",
    lifetime_seconds: int = DEFAULT_LIFETIME,
    workdir: str | None = None,
    env: Mapping[str, str] | None = None,
    egress: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """A ``POST /v1/sandboxes`` body for a variant sandbox. The variant is isolated and TDX in the
    first cut (``tee`` ``tdx`` or ``any``); ``egress``, when given, is an upper bound the derived
    fence must lie within, checked here first."""
    if tee not in ("tdx", "any"):
        raise ValueError("the variant runs on TDX in the first cut (tee tdx or any)")
    if egress is not None:
        spec.fence(explicit=egress_plan_of(egress))
    body: dict[str, Any] = {
        "image": image,
        "tee": tee,
        "lifetime_seconds": int(lifetime_seconds),
        **spec.body(),
    }
    if workdir is not None:
        body["workdir"] = workdir
    if env:
        body["env"] = dict(env)
    if egress is not None:
        body["egress"] = dict(egress)
    return body


def egress_plan_of(egress: Mapping[str, Any]) -> dict[str, Any]:
    from chutes_sandboxes import egress_plan

    plan = egress_plan.expand_shorthand(egress)
    if not isinstance(plan, Mapping) or not isinstance(plan.get("agent"), Mapping):
        raise ValueError("egress is an SL-12 plan")
    return dict(plan)


# ------------------------------------------------------------------ the pre-seal checks


@dataclass
class Verified:
    """A variant session the client checked live (``check_variant_session``): the session and
    its signature, the checks made (each ``pass``), the pin table's member release row, the
    compiled policy and the plan the client derived."""

    session: dict[str, Any]
    signature: str
    checks: list[Any]
    member: dict[str, Any]
    compiled: op.Compiled
    plan: dict[str, Any]


def _member_problem(
    session: Mapping[str, Any], parsed: Any, member: Mapping[str, Any]
) -> str | None:
    problem = openshell_pins.firmware_problem(member, parsed.mrtd, parsed.rtmr0)
    if problem is not None:
        return problem
    for name in ("rtmr1", "rtmr2", "rtmr3"):
        if str(getattr(parsed, name)).lower() != member[name]:
            return f"the quote's {name.upper()} is not the pinned variant release's"
    platform = session.get("platform") or {}
    if (platform.get("machine_type"), platform.get("vcpus")) != (
        member["machine_type"],
        member["vcpus"],
    ):
        return "the session's machine type or vCPUs are not the pinned variant release's"
    return None


def check_variant_session(
    attestation: Mapping[str, Any],
    spec: OpenShellSpec,
    *,
    collateral: Any,
    sealing: Sequence[str] = (),
    table: Mapping[str, Any] | None = None,
    now: dt.datetime | None = None,
    expect_relay: Mapping[str, Any] | None = None,
    grading: Sequence[Mapping[str, Any]] | None = None,
) -> Verified:
    """The sealing steps 1-6 over one live attestation view (``GET .../attestation``) and the
    Intel DCAP collateral document fetched for its quote; raises ``SealRefused``. ``sealing`` names
    the providers about to be sealed; ``expect_relay`` (the runner) the relay ``{name, address,
    port, issuer_spki_sha256}`` a hosted agent session must name (the issuer the SPKI of the relay
    root the runner session names, shared module revision 3.1); ``grading`` the run's grading
    rules (the session's own when None)."""
    from chutes_sandboxes import verify as vf
    from chutes_sandboxes.evidence import TdEvidence
    from chutes_sandboxes.trust import PASS, MissingExtra, require_attest, tdx

    moment = now or dt.datetime.now(dt.UTC)
    envelope = attestation.get("session") if isinstance(attestation, Mapping) else None
    if not isinstance(envelope, Mapping):
        raise SealRefused("attestation", "the attestation view carries no signed session")
    session = envelope.get("document")
    signature = envelope.get("signature")
    issuer = envelope.get("issuer_cert_pem")
    serving = envelope.get("serving_cert_pem")
    if not isinstance(session, dict) or not isinstance(signature, str):
        raise SealRefused("attestation", "the attestation view carries no signed session")
    if session.get("schema") != ss.SESSION_SCHEMA_V5:
        raise SealRefused("session", f"the session is {session.get('schema')!r}, not v5")
    if session.get("sandbox_variant") != VARIANT:
        raise SealRefused("session", "the session's sandbox_variant is not openshell")
    if session.get("tee_type") != "tdx":
        raise SealRefused("session", "the variant runs on TDX in the first cut")
    quote = attestation.get("quote")
    if not isinstance(quote, Mapping):
        raise SealRefused("attestation", "the attestation view carries no quote")
    try:
        require_attest()
        tdx.require_dcap()
    except MissingExtra as exc:
        raise SealRefused("attestation", str(exc)) from None
    td = TdEvidence(
        sandbox_id=str(session.get("sandbox_id")),
        session=session,
        signature=signature,
        issuer_pem=issuer.encode("ascii") if isinstance(issuer, str) else None,
        serving_pem=serving.encode("ascii") if isinstance(serving, str) else None,
        attestation={"quote": dict(quote)},
        enrollment=None,
        collateral=None,
        documents={"dcap": collateral},
        records=[],
    )
    ctx = vf.TdContext(td=td, quote=dict(quote), tee="tdx", at=moment, admitted=moment)
    checks = [vf._d1(ctx), vf._d2(ctx), vf._d3(None, ctx)]  # type: ignore[arg-type]
    if ctx.parsed is not None and ctx.raw is not None:
        checks += [tdx.hardware(ctx.raw, collateral, at=moment), vf._d5(ctx)]
    for check in checks:
        if check.result != PASS:
            raise SealRefused("attestation", f"{check.id}: {check.detail}")
    if len(checks) != 5:
        raise SealRefused("attestation", "the quote did not parse")
    member = openshell_pins.member_release(session, table)
    if member is None:
        raise SealRefused(
            "attestation",
            f"measurement {session.get('measurement_name')!r} is not a variant member the "
            "client's pin table admits for its OpenShell version",
        )
    # Only ``sealing: true`` seals: the schema refuses a row without the key, and a table given
    # without validation is read the same way (anything else is verification only).
    if member.get("sealing") is not True:
        raise SealRefused("attestation", verify_only_reason(member["measurement_name"]))
    problem = _member_problem(session, ctx.parsed, member)
    if problem is not None:
        raise SealRefused("attestation", problem)
    shell = session["openshell"]
    problem = openshell_pins.release_problem(shell, table)
    if problem is not None:
        raise SealRefused("release", problem)
    compiled = spec.compiled
    if shell["base_policy_sha256"] != compiled.received_sha256:
        raise SealRefused("policy", "the session's base policy is not the policy this client sent")
    if shell["compiled_policy_sha256"] != compiled.compiled_sha256:
        raise SealRefused("policy", "the session's compiled policy is not this client's compile")
    relay = shell.get("relay")
    platform = plans.platform_endpoints()
    try:
        if session["role"] == "agent":
            if not isinstance(relay, Mapping) or not spec.hosted:
                raise SealRefused("relay", "a hosted agent session names no relay")
            if expect_relay is not None and dict(relay) != dict(expect_relay):
                raise SealRefused("relay", "the session's relay is not this runner's")
            rules = grading
            if rules is None:
                rules = ((session["egress"]["plan"].get("grading") or {}).get("allow")) or []
            route = {name: relay.get(name) for name in ("address", "name", "port")}
            plan = op.derive_fence(compiled, platform, relay=route, grading=list(rules))
        else:
            if spec.hosted or relay is not None:
                raise SealRefused("relay", "a direct sandbox's session names no relay")
            plan = op.derive_fence(compiled, platform)
    except (op.PolicyInvalid, op.OutsideFence, ValueError) as exc:
        raise SealRefused("policy", f"the fence cannot be derived: {exc}") from None
    digest = op.fence_sha256(plan)
    if digest != session["egress"]["plan_sha256"] or digest != shell["fence"]["plan_sha256"]:
        raise SealRefused("policy", "the session's fence is not the one this policy derives")
    session_providers = {p["name"]: p["profile_sha256"] for p in shell["providers"]}
    for name in sealing:
        profile = spec.profiles.get(name)
        if profile is None or name not in session_providers:
            raise SealRefused("providers", f"provider {name!r} is not the session's")
        if op.profile_sha256(profile) != session_providers[name]:
            raise SealRefused("providers", f"provider {name!r}'s profile is not the session's")
    key = session["keys"].get("key_release_x25519")
    if not isinstance(key, str) or re.fullmatch(r"[0-9a-f]{64}", key) is None:
        raise SealRefused("key", "the session names no key-release key")
    return Verified(
        session=session,
        signature=signature,
        checks=checks,
        member=member,
        compiled=compiled,
        plan=plan,
    )


# ------------------------------------------------------------------ Intel's collateral, live


Fetch = Callable[[str], Awaitable[tuple[int, Mapping[str, str], bytes]]]


async def _fetch_intel(url: str) -> tuple[int, Mapping[str, str], bytes]:
    import httpx

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(INTEL_TIMEOUT), follow_redirects=False, trust_env=False
    ) as http:
        response = await http.get(url, headers={"Accept-Encoding": "identity"})
        return response.status_code, dict(response.headers.items()), response.content


async def intel_collateral(raw_quote: bytes, fetch: Fetch | None = None) -> dict[str, Any]:
    """The DCAP collateral document for a TDX quote, from Intel PCS now: the four GETs
    ``e2ee.collateral.collateral_urls`` names for the quote's FMSPC and CA, assembled as the
    runner assembles its recorded answers. Raises ``SealRefused('attestation')``, for a transport
    failure too (httpx's errors, as ``OSError``'s). Our client's seal only: the runner TD reads the
    collateral sandbox-api captured (``view_collateral``)."""
    import httpx

    from chutes_sandboxes.e2ee import E2EEError
    from chutes_sandboxes.e2ee import collateral as dcap

    fetch = fetch or _fetch_intel
    try:
        fmspc, ca = dcap.quote_identity(raw_quote)
        bodies = []
        for url in dcap.collateral_urls(fmspc, ca).values():
            status, headers, body = await fetch(url)
            bodies.append(dcap.collateral_body(url, status, headers, body))
        return dcap.assemble(bodies).document
    except E2EEError as exc:
        raise SealRefused("attestation", f"Intel's collateral: {exc}") from None
    except (OSError, httpx.HTTPError) as exc:
        raise SealRefused("attestation", f"Intel's collateral: {type(exc).__name__}") from None


def view_collateral(attestation: Mapping[str, Any]) -> Any:
    """The DCAP collateral document for an attestation view's TDX quote as sandbox-api captured it
    at admission (the view's ``collateral.documents``, whose canonical sha256 is the view's
    ``documents_sha256``: the documents the TD's export carries; the runner TD's seal).
    Its source needs no trust: ``check_variant_session``'s D4 checks that
    Intel's keys under the pinned Intel root signed it and judges the quote under it at the seal's
    moment. Raises ``SealRefused('attestation')`` when the view carries none, or other documents
    than it names, or another TEE's."""
    captured = attestation.get("collateral") if isinstance(attestation, Mapping) else None
    if not isinstance(captured, Mapping):
        raise SealRefused("attestation", "the attestation view carries no captured collateral")
    documents = captured.get("documents")
    if not isinstance(documents, Mapping):
        raise SealRefused("attestation", "the attestation view carries no collateral documents")
    try:
        digest = ss.canonical_sha256(documents)
    except (ss.SessionError, TypeError, ValueError):
        raise SealRefused(
            "attestation", "the view's collateral documents are not canonical JSON"
        ) from None
    if captured.get("documents_sha256") != digest:
        raise SealRefused(
            "attestation", "the view's collateral documents are not the ones it names (sha256)"
        )
    if documents.get("tee_type") != "tdx":
        raise SealRefused("attestation", "the view's collateral is not a TDX quote's")
    return documents.get("dcap")


# ------------------------------------------------------------------ provider values


def values_from_env(
    keys: Sequence[str],
    providers: Sequence[str],
    profiles: Mapping[str, Mapping[str, Any]],
    environ: Mapping[str, str] | None = None,
) -> dict[str, dict[str, str]]:
    """``{provider: {KEY: value}}`` from named environment keys: each key goes to every named
    provider whose profile lists it in a credential's ``env_vars``; a key none of them lists, or
    one that is unset, is refused (``SealRefused('values')``)."""
    source = os.environ if environ is None else environ
    out: dict[str, dict[str, str]] = {name: {} for name in providers}
    for key in keys:
        if not isinstance(key, str) or ENV_KEY.fullmatch(key) is None:
            raise SealRefused("values", "--from-env takes variable names only")
        owners = [name for name in providers if key in _env_vars(profiles.get(name))]
        if not owners:
            raise SealRefused("values", f"{key} is not a credential key of the named providers")
        value = source.get(key)
        if not value:
            raise SealRefused("values", f"{key} is not set in the environment")
        for name in owners:
            out[name][key] = value
    return out


def _env_vars(profile: Mapping[str, Any] | None) -> set[str]:
    names: set[str] = set()
    for credential in (profile or {}).get("credentials") or []:
        if isinstance(credential, Mapping):
            names.update(
                value for value in credential.get("env_vars") or [] if isinstance(value, str)
            )
    return names


def values_from_fd(fd: int) -> dict[str, dict[str, str]]:
    """``{provider: {KEY: value}}`` read from an inherited file descriptor holding
    ``{"providers": {...}}`` (at most 68 KiB), then closed."""
    chunks = []
    size = 0
    try:
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_VALUES_BYTES:
                raise SealRefused("values", "the descriptor holds more than the plaintext bound")
            chunks.append(chunk)
    except OSError as exc:
        raise SealRefused(
            "values", f"descriptor {fd} cannot be read ({type(exc).__name__})"
        ) from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        document = json.loads(b"".join(chunks).decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeDecodeError, ValueError):
        raise SealRefused("values", "the descriptor does not hold one JSON object") from None
    providers = document.get("providers") if isinstance(document, dict) else None
    if not isinstance(providers, dict) or set(document) != {"providers"}:
        raise SealRefused("values", 'the descriptor holds {"providers": {name: {KEY: value}}}')
    for name, entries in providers.items():
        if not isinstance(entries, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in entries.items()
        ):
            raise SealRefused("values", f"provider {name!r}'s values are KEY: string")
    return providers


def _unique(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("a duplicate key")
        out[key] = value
    return out


def register_values(values: Mapping[str, Mapping[str, str]]) -> None:
    """Every value joins the secret-env guard's registered secrets (``credentials.HOLDER``)."""
    for entries in values.values():
        for value in entries.values():
            HOLDER.register_secret(value)


# ------------------------------------------------------------------ the seal


def seal(
    verified: Verified,
    values: Mapping[str, Mapping[str, str]],
    profiles: Mapping[str, Mapping[str, Any]],
    *,
    replace: bool = False,
) -> bytes:
    """The canonical ``chutes.sandbox-credential-release.v1`` envelope for a verified session
    (the shared module's ``seal_credential_release``). Raises ``SealRefused('values')``; the
    reason never names a value."""
    register_values(values)
    try:
        envelope = ss.seal_credential_release(
            verified.session,
            values={name: dict(entries) for name, entries in values.items()},
            profiles={name: profiles[name] for name in values if name in profiles},
            replace=replace,
        )
    except ss.SessionError as exc:
        raise SealRefused("values", str(exc)) from None
    return ss.canonical(envelope)


async def seal_and_send(
    client: Any,
    sandbox_id: str,
    spec: OpenShellSpec,
    values: Mapping[str, Mapping[str, str]],
    *,
    replace: bool = False,
    table: Mapping[str, Any] | None = None,
    collateral: Callable[[bytes], Awaitable[Any]] | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Read the sandbox and its attestation live, check them (``check_variant_session``), seal
    and ``PUT`` the envelope. Returns ``{envelope_sha256, providers}`` as sandbox-api answered,
    its digest checked against the envelope sent."""
    view = await client.get_sandbox(sandbox_id)
    if view.get("state") != "running":
        raise SealRefused("session", f"the sandbox is {view.get('state')!r}, not running")
    attestation = await client.attestation(sandbox_id)
    quote = attestation.get("quote") if isinstance(attestation, Mapping) else None
    raw = _quote_bytes(quote)
    document = await (collateral or intel_collateral)(raw)
    verified = check_variant_session(
        attestation,
        spec,
        collateral=document,
        sealing=sorted(values),
        table=table,
        now=now,
    )
    if verified.session.get("sandbox_id") != sandbox_id:
        raise SealRefused("session", "the attestation view is another sandbox's")
    body = seal(verified, values, spec.profiles, replace=replace)
    answer = await client.openshell_credentials(sandbox_id, body)
    digest = ss.sha256_hex(body)
    if not isinstance(answer, Mapping) or answer.get("envelope_sha256") != digest:
        raise SealRefused("session", "sandbox-api's answer names another envelope")
    return {"envelope_sha256": digest, "providers": answer.get("providers")}


def _quote_bytes(quote: Any) -> bytes:
    import base64

    text = quote.get("quote_b64") if isinstance(quote, Mapping) else None
    if not isinstance(text, str):
        raise SealRefused("attestation", "the attestation view carries no TDX quote")
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        raise SealRefused("attestation", "the quote is not base64") from None


# ------------------------------------------------------------------ the command line


class UsageError(Exception):
    pass


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROG, description="The OpenShell sandbox variant")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="create a variant sandbox")
    create.add_argument("--policy", required=True, help="the policy YAML file")
    create.add_argument("--provider", action="append", default=[], help="NAME=PROFILE.json")
    create.add_argument("--image", default=DEFAULT_IMAGE)
    create.add_argument("--tee", default="tdx", choices=("tdx", "any"))
    create.add_argument("--lifetime", type=int, default=DEFAULT_LIFETIME)
    create.add_argument("--egress", help="an SL-12 plan file the fence must lie within")
    policy = sub.add_parser("policy", help="send a live network-policy revision")
    policy.add_argument("--sandbox", required=True)
    policy.add_argument("--policy", required=True)
    policy.add_argument("--if-revision", type=int, required=True)
    policy.add_argument("--note")
    seal_cmd = sub.add_parser("seal", help="seal provider credentials to the attested TD")
    seal_cmd.add_argument("--sandbox", required=True)
    seal_cmd.add_argument("--policy", required=True, help="the policy file sent at create")
    seal_cmd.add_argument("--provider", action="append", default=[], help="NAME=PROFILE.json")
    seal_cmd.add_argument("--seal", action="append", default=[], required=True, help="a NAME")
    source = seal_cmd.add_mutually_exclusive_group(required=True)
    source.add_argument("--from-env", help="KEY[,KEY...]: values from the environment")
    source.add_argument("--from-fd", type=int, help="an inherited descriptor holding the values")
    seal_cmd.add_argument("--replace", action="store_true")
    show = sub.add_parser("show", help="the sandbox's OpenShell view")
    show.add_argument("--sandbox", required=True)
    return parser


def _read_text(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _providers(items: Sequence[str]) -> tuple[Provider, ...]:
    out = []
    for item in items:
        name, sep, path = item.partition("=")
        if not sep or not path:
            raise UsageError(f"--provider takes NAME=PROFILE.json, not {item[:40]!r}")
        with open(path, encoding="utf-8") as handle:
            out.append(Provider(name, json.load(handle)))
    return tuple(out)


def _refuse_values_in_argv(argv: Sequence[str]) -> None:
    """A credential value never goes on the command line: ``--from-env`` takes names only."""
    for index, item in enumerate(argv):
        names = None
        if item == "--from-env" and index + 1 < len(argv):
            names = argv[index + 1]
        elif item.startswith("--from-env="):
            names = item.split("=", 1)[1]
        if names is None:
            continue
        for name in names.split(","):
            if ENV_KEY.fullmatch(name) is None:
                raise UsageError(
                    "--from-env takes variable names only (KEY[,KEY...]); a credential value "
                    "never goes on the command line"
                )


def _emit(document: Any) -> None:
    sys.stdout.write(json.dumps(document, sort_keys=True) + "\n")


async def _run(args: argparse.Namespace) -> int:
    from chutes_sandboxes.client import SandboxClient, new_key

    async with SandboxClient() as client:
        if args.command == "create":
            spec = OpenShellSpec(_read_text(args.policy), _providers(args.provider))
            egress = None
            if args.egress:
                with open(args.egress, encoding="utf-8") as handle:
                    egress = json.load(handle)
            body = create_body(
                spec, image=args.image, tee=args.tee, lifetime_seconds=args.lifetime, egress=egress
            )
            view = await client.create_sandbox(body, idempotency_key=new_key())
            _emit({"id": view["id"], "state": view.get("state"), "fence": spec.fence()})
            return 0
        if args.command == "policy":
            answer = await client.openshell_policy(
                args.sandbox,
                _read_text(args.policy),
                if_revision=args.if_revision,
                note=args.note,
                idempotency_key=new_key(),
            )
            _emit(answer)
            return 0
        if args.command == "show":
            _emit(await client.openshell_view(args.sandbox))
            return 0
        spec = OpenShellSpec(_read_text(args.policy), _providers(args.provider))
        names = sorted(set(args.seal))
        if args.from_env is not None:
            values = values_from_env(args.from_env.split(","), names, spec.profiles)
        else:
            values = values_from_fd(args.from_fd)
            if sorted(values) != names:
                raise SealRefused("values", "the descriptor's providers are not the --seal names")
        result = await seal_and_send(client, args.sandbox, spec, values, replace=args.replace)
        _emit(result)
        return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        _refuse_values_in_argv(argv)
    except UsageError as exc:
        sys.stderr.write(f"{PROG}: {exc}\n")
        return 2
    args = _parser().parse_args(argv)
    from chutes_sandboxes.client import ApiError, TransportFailure
    from chutes_sandboxes.trust import MissingExtra

    try:
        return asyncio.run(_run(args))
    except (op.PolicyInvalid, op.OutsideFence) as exc:
        sys.stderr.write(f"{PROG}: refused: {exc}\n")
        return 1
    except SealRefused as exc:
        sys.stderr.write(f"{PROG}: {exc}\n")
        return 1
    except ApiError as exc:
        # The API's error code and details; never a request body (the envelope is never echoed).
        sys.stderr.write(f"{PROG}: the API answered {exc.status} {exc.error_code}: {exc.details}\n")
        return 1
    except TransportFailure as exc:
        sys.stderr.write(f"{PROG}: {exc}\n")
        return 1
    except MissingExtra as exc:
        sys.stderr.write(f"{PROG}: {exc}\n")
        return 2
    except (UsageError, OSError, ValueError) as exc:
        sys.stderr.write(f"{PROG}: {type(exc).__name__}: {str(exc)[:300]}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
