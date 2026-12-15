"""The trust inputs of the offline verifier: per
environment, its stack's origin and the public halves of its keys, built into the wheel; the caller
chooses the environment, never the bundle.

**Environments** (``ENVIRONMENTS``): ``vms`` (the production/site trust set, the verifier's
default), with its stack's origin, the audience of its catalog statements. The retired development
stack's environment (``sandbox-dev``) has no built-in trust set: its keys, origin and release
channel are gone from the client, and a bundle v1 (every one came from that stack) is refused
under the ``vms`` trust set by R0. A caller may still name any environment with key files of its
own (``TrustInputs.with_key_files``).

**Keys per environment**, as public halves under ``publishers/``:

- the catalog publisher key (``PUBLISHER_FILES``): it signs the task-list statement;
- the release provenance key (``PROVENANCE_FILES``; D10): it signs each sandbox release's
  provenance (cosign blob signature, ECDSA P-256);
- the sandbox release keys (``RELEASE_KEY_FILES``; D11): a registry
  ``{<sha256 of the key's DER SubjectPublicKeyInfo>: <public PEM>}`` whose
  keys sign the sandbox release statements (``chutes.sandbox-release-statement.v1``).

The ``vms`` keys (client 0.3.10) are the site's public halves: ``vms.pem`` is the site catalog
publisher key (``catalog-publisher.pub``, file sha256
``58e4b109…``), ``vms-provenance.pem`` the site provenance key K_PROV (``provenance.pub``, file
sha256 ``1fb8d561…``) and ``vms-release.json`` the sandbox component's release key registry
(``sbx-release-keys.json``, key id ``e679a277…``), each a byte copy. Earlier clients carry no
``vms`` key: there a check that needs one is unverifiable unless the caller passes the key as a
file. ``RELEASE_CHANNELS`` is each environment's release stream, the channel its pin sets name.

**Hardware roots.** The TEE roots are chutes-attest's code pins (the ``verify`` extra): Intel's
SGX root CA (``intel_root``), the AMD ARKs per processor model (``snp_verify``), Google's EK/AK CA
root and its pinned intermediate SPKI set (``gcp_vtpm``) and Google's GCE confidential-computing
TCB root (``gce_endorsement``). ``root_digests`` reports them; ``TrustInputs.gce_tcb_root_der``
is the one root a caller may replace (chutes-attest's own seam for it).

This module imports nothing beyond the standard library at import time: ``trust.catalog`` reads
its tables in environments without ``cryptography``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from importlib import resources
from typing import Any

# The environments with a built-in trust set, each with its stack's origin.
ENVIRONMENTS: dict[str, str] = {
    "vms": "https://vms.chutes.ai",
}
# The verifier's default trust set: production/site.
DEFAULT_ENVIRONMENT = "vms"
# The environment a bundle v1 claims (R0): every bundle v1 came from the retired development
# stack, which has no built-in trust set, so R0 refuses it under the default.
V1_ENVIRONMENT = "sandbox-dev"
# Each environment's release stream: the channel of its pin sets (``releases.check_entry`` holds
# a release statement's pin set to it).
RELEASE_CHANNELS: dict[str, str] = {"vms": "vms-sbx"}

# The public halves built into the package (``publishers/<file>``), per environment.
PUBLISHER_FILES: dict[str, str] = {"vms": "vms.pem"}
PROVENANCE_FILES: dict[str, str] = {"vms": "vms-provenance.pem"}
RELEASE_KEY_FILES: dict[str, str] = {"vms": "vms-release.json"}

KINDS = ("provenance", "catalog", "release")
MAX_KEY_FILE = 64 * 1024
MAX_REGISTRY = 256 * 1024


class TrustError(ValueError):
    """Trust inputs that cannot be used (a key file that is not a public key, an unknown
    environment without key files); the message never carries key material."""


def _builtin(name: str) -> bytes:
    return (resources.files("chutes_sandboxes.trust") / "publishers" / name).read_bytes()


def builtin_catalog_key(environment: str) -> bytes | None:
    name = PUBLISHER_FILES.get(environment)
    return None if name is None else _builtin(name)


def builtin_provenance_key(environment: str) -> bytes | None:
    name = PROVENANCE_FILES.get(environment)
    return None if name is None else _builtin(name)


def builtin_release_keys(environment: str) -> dict[str, bytes]:
    name = RELEASE_KEY_FILES.get(environment)
    if name is None:
        return {}
    document = json.loads(_builtin(name))
    return {str(key_id): str(pem).encode("ascii") for key_id, pem in document.items()}


def spki_sha256(pem: bytes) -> str:
    """The sha256 of a public key's DER SubjectPublicKeyInfo (a release key's id)."""
    from cryptography.hazmat.primitives import serialization

    key = load_public_key(pem)
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def load_public_key(pem: bytes) -> Any:
    """A PEM public key (never a private one, which is refused before it is parsed)."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    if not isinstance(pem, bytes) or len(pem) > MAX_KEY_FILE or b"PRIVATE KEY" in pem:
        raise TrustError("a trust key is a PEM public key")
    try:
        return serialization.load_pem_public_key(pem)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise TrustError("a trust key is not a PEM public key") from None


def release_registry(raw: bytes) -> dict[str, bytes]:
    """A sandbox release key registry (``{key id: public PEM}``, chutes-api's
    ``SANDBOX_RELEASE_RECEIPT_KEYS_FILE`` format), each key under its own id."""
    if len(raw) > MAX_REGISTRY:
        raise TrustError("the release key registry exceeds its size bound")
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError):
        raise TrustError("the release key registry is not JSON") from None
    if not isinstance(document, dict) or not document:
        raise TrustError("the release key registry is a non-empty JSON object")
    keys: dict[str, bytes] = {}
    for key_id, pem in document.items():
        if not isinstance(pem, str):
            raise TrustError("the release key registry holds public key PEMs")
        data = pem.encode("ascii", "replace")
        if spki_sha256(data) != key_id:
            raise TrustError("the release key registry holds a key under another key's id")
        keys[key_id] = data
    return keys


@dataclass(frozen=True)
class TrustInputs:
    """What the verifier checks a bundle against. ``environment`` is the caller's choice (R0 and
    R3 compare the bundle's claims with it); the keys are its built-in public halves unless a key
    file replaced a kind (``custom``). ``gce_tcb_root_der`` replaces chutes-attest's pinned GCE
    TCB root (None: the pin)."""

    environment: str
    audience: str | None
    provenance_keys: tuple[bytes, ...] = ()
    catalog_keys: tuple[bytes, ...] = ()
    release_keys: Mapping[str, bytes] = field(default_factory=dict)
    custom: frozenset[str] = frozenset()
    gce_tcb_root_der: bytes | None = None

    @property
    def custom_keys(self) -> bool:
        return bool(self.custom)

    @property
    def known(self) -> bool:
        return self.environment in ENVIRONMENTS

    def with_key_files(
        self,
        *,
        provenance: Iterable[bytes] = (),
        catalog: Iterable[bytes] = (),
        release: Iterable[bytes] = (),
    ) -> TrustInputs:
        """These trust inputs with each kind given as files replacing the environment's keys of
        that kind (``--provenance-key``, ``--catalog-key``, ``--receipt-key``,
        each repeatable)."""
        changes: dict[str, Any] = {}
        custom = set(self.custom)
        provenance, catalog, release = tuple(provenance), tuple(catalog), tuple(release)
        for pem in provenance + catalog + release:
            load_public_key(pem)
        if provenance:
            changes["provenance_keys"] = provenance
            custom.add("provenance")
        if catalog:
            changes["catalog_keys"] = catalog
            custom.add("catalog")
        if release:
            changes["release_keys"] = {spki_sha256(pem): pem for pem in release}
            custom.add("release")
        return replace(self, custom=frozenset(custom), **changes)


def default_trust(environment: str = DEFAULT_ENVIRONMENT) -> TrustInputs:
    """The built-in trust set of ``environment`` (``vms`` by default). An unknown environment has
    no built-in keys: it is usable only with key files (``with_key_files``)."""
    catalog = builtin_catalog_key(environment)
    provenance = builtin_provenance_key(environment)
    return TrustInputs(
        environment=environment,
        audience=ENVIRONMENTS.get(environment),
        provenance_keys=(provenance,) if provenance is not None else (),
        catalog_keys=(catalog,) if catalog is not None else (),
        release_keys=builtin_release_keys(environment),
    )


def key_spki_sha256(pem: bytes) -> str | None:
    try:
        return spki_sha256(pem)
    except (TrustError, ImportError):
        return None


def root_digests() -> dict[str, Any]:
    """The hardware roots chutes-attest pins, by digest, for the verify report (empty values when
    the ``verify`` extra is not installed)."""
    out: dict[str, Any] = {
        "intel_root_sha256": None,
        "amd_ark_sha384": {},
        "google_ak_root_sha256": None,
        "gce_tcb_root_sha256": None,
    }
    try:
        from chutes_attest import gce_endorsement, gcp_vtpm, intel_root, snp_verify
    except ImportError:
        return out
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    out["intel_root_sha256"] = hashlib.sha256(intel_root.INTEL_SGX_ROOT_CA_DER).hexdigest()
    out["amd_ark_sha384"] = {
        str(model): str(value) for model, value in sorted(snp_verify.ARK_PUBKEY_SHA384.items())
    }
    root = x509.load_pem_x509_certificate(gcp_vtpm.GCE_EK_AK_CA_ROOT_PEM)
    out["google_ak_root_sha256"] = hashlib.sha256(
        root.public_bytes(serialization.Encoding.DER)
    ).hexdigest()
    out["gce_tcb_root_sha256"] = hashlib.sha256(gce_endorsement.GCE_CC_TCB_ROOT_DER).hexdigest()
    return out
