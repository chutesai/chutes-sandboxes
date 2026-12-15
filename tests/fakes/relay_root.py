"""A variant run's relay root and its leaf, as shared module revision 3.1 holds them
(``check_relay_root``, ``check_relay_leaf``): the runner TD makes a P-256 root
(CA, path length 0, keyCertSign only, name-constrained to ``RELAY_ROOT_NAME``, its key's
subjectKeyIdentifier, valid from the runner session's ``issued_at`` in whole seconds to the
session's end), names it in the session's ``keys`` and signs one relay leaf with it (P-256,
serverAuth, not a CA, the relay name its one DNS name, the root's authorityKeyIdentifier). The
synthetic form the runner, OS8 and the TLS probes take."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from chutes_sandboxes import sandbox_session as ss

WALL = "%Y-%m-%dT%H:%M:%S.%fZ"


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def key_pem(key: Any) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


@dataclass
class RelayRoot:
    """One runner session's relay root: ``issued`` the session's ``issued_at`` (default an hour
    ago) and ``lifetime`` its ``lifetime_max_seconds``; the root spans exactly that lifetime."""

    issued: dt.datetime = field(
        default_factory=lambda: dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)
    )
    lifetime: int = 86400
    key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )
    cert: x509.Certificate = field(init=False)

    def __post_init__(self) -> None:
        start = self.issued.replace(microsecond=0)
        end = self.issued + dt.timedelta(seconds=self.lifetime)
        public = self.key.public_key()
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(_name("chutes relay root"))
            .issuer_name(_name("chutes relay root"))
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(end.replace(microsecond=0))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.NameConstraints(
                    permitted_subtrees=[x509.DNSName(ss.RELAY_ROOT_NAME)], excluded_subtrees=None
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
            .sign(self.key, hashes.SHA256())
        )

    @property
    def pem(self) -> str:
        return pem(self.cert)

    @property
    def spki(self) -> str:
        return ss.spki_sha256(self.cert)

    def keys(self) -> dict[str, str]:
        """The runner session's ``RELAY_ROOT_KEYS``."""
        return {"relay_root_cert_pem": self.pem, "relay_root_spki_sha256": self.spki}

    def session(self, **keys: Any) -> dict[str, Any]:
        """The runner session's parts the relay rules read: its keys (the root's, and ``keys``),
        its ``issued_at`` and its lifetime."""
        return {
            "keys": {**self.keys(), **keys},
            "issued_at": self.issued.strftime(WALL),
            "lifetime_max_seconds": self.lifetime,
        }

    def leaf(
        self,
        *,
        names: tuple[str, ...] = (ss.RELAY_ROOT_NAME,),
        server: bool = True,
        key: Any = None,
        hours: float = 12,
        signer: Any = None,
    ) -> tuple[Any, x509.Certificate]:
        """A relay leaf this root signs (``signer``: another key, a forgery under its name)."""
        key = key or ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.UTC)
        usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name("model relay"))
            .issuer_name(self.cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(max(now - dt.timedelta(minutes=30), self.cert.not_valid_before_utc))
            .not_valid_after(now + dt.timedelta(hours=hours))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                critical=False,
            )
        )
        return key, builder.sign(signer or self.key, hashes.SHA256())

    def material(self, **edits: str) -> dict[str, str]:
        """The handover's TLS material: the leaf, then this root, and the leaf's key."""
        key, leaf = self.leaf()
        out = {"chain_pem": pem(leaf) + self.pem, "key_pem": key_pem(key)}
        out.update(edits)
        return out
