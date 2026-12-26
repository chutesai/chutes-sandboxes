"""Chutes' chute-wide evidence route: the evidence of every instance of a chute in one call,
which the runner VM fetches itself.

    GET https://api.chutes.ai/chutes/{chute_id}/evidence?nonce=<64 hex>

- **Keyless** for a public chute (chutes-api ``api/chute/router.py`` ``get_tee_chute_evidence``).
  The ``llm.chutes.ai`` host does not serve it (404).
- **One unit** of the evidence routes' global limit (60 a minute for all Chutes users together)
  for all instances, where the per-instance route (``GET /instances/{id}/evidence``, keyed) takes
  one unit per instance.
- **One nonce** for all instances: each instance binds ``sha256(nonce + its e2e_pubkey)`` into
  its quote (``nonce.key_binding``, in its evidence form), so I4 still binds each listed key. Hosted runs derive
  it from the run and the chute (``nonce.chute_evidence_nonce``); local checks draw one at random.

The answer (chutes-api ``TeeChuteEvidence``; production also sends ``excluded_instance_ids``)::

    {"evidence": [<an instance evidence document, as ``evidence.parse_evidence`` reads it, with
                   its "instance_id">],
     "failed_instance_ids": [<instances whose evidence Chutes could not fetch>],
     "excluded_instance_ids": [<instances Chutes left out>]}

Chutes asks every active, verified instance with a deployment of the chute (``get_chute_instances_
evidence``), which may be more than the at most five a ``/e2e/instances`` listing names.

``parse_chute_evidence`` reads it strictly: bounded size, strict JSON, every entry a v1 evidence
document naming its instance, no instance named twice (in the entries, or in an entry and a list
of ids). A malformed answer is refused whole (``ChuteEvidenceError``), and nothing of it is used.

**The I-check mapping.** For each instance of the recorded ``/e2e/instances`` listing
(``ChuteEvidence.status``):

| Status | Meaning | The instance's checks |
|---|---|---|
| ``entry`` | exactly one entry names the instance | I1-I7 over the entry (``checks.verify_instance`` with ``evidence=`` the entry and ``chute_id_asked=`` the answer's chute): I1 also requires that the answer was asked for the model's ``chute_id`` (the caller's own, from its recorded model list) and that the entry names the instance; I2 the call's nonce is the expected one (hosted: ``chute_evidence_nonce``); I3 the entry's quote with its collateral; I4 REPORTDATA[0:32] binds the call nonce and the listed key in the entry's form (``checks``); I5 the entry's signed body names the call's nonce and carries the entry's quote and GPU evidence (and in the bound form its NVSwitch evidence and workload); I6 and I7 the entry's quote and GPUs |
| ``failed``, ``excluded`` | Chutes names it in ``failed_instance_ids`` or ``excluded_instance_ids`` | none: the instance is ``unavailable`` (no evidence); it is not admitted |
| ``missing`` | named nowhere: it appeared after Chutes' answer | its own evidence (``GET /instances/{id}/evidence``, keyed; hosted: ``nonce.evidence_nonce``): per-instance evidence is fetched only for instances that appear later |

An entry naming an instance the listing does not name is not used: there is no listed key to bind
it to (I4) or to encrypt to (``ChuteEvidence.unlisted``).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes.e2ee import E2EEError, load_json
from chutes_sandboxes.e2ee.evidence import Evidence, EvidenceError, evidence_from_value
from chutes_sandboxes.e2ee.listing import CHUTE_ID, Listing
from chutes_sandboxes.e2ee.nonce import INSTANCE_ID

CHUTE_EVIDENCE_PATH = "/chutes/{chute_id}/evidence"
# About 246 KB per instance with 8 GPUs (an answer for 7 instances: 1,724,351 bytes).
MAX_CHUTE_EVIDENCE_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 128
MAX_IDS = 1024
STATUSES = ("entry", "failed", "excluded", "missing")


class ChuteEvidenceError(E2EEError):
    code = "chute_evidence_refused"


@dataclass(frozen=True)
class ChuteEvidence:
    """A parsed chute-wide evidence answer (module docstring), with the ``chute_id`` it was asked
    for (the caller's: the answer does not name its chute) and the sha256 of its exact bytes."""

    chute_id: str
    entries: tuple[Evidence, ...]
    failed_instance_ids: tuple[str, ...]
    excluded_instance_ids: tuple[str, ...]
    sha256: str
    size: int

    def entry(self, instance_id: str) -> Evidence | None:
        for item in self.entries:
            if item.instance_id == instance_id:
                return item
        return None

    def index(self, instance_id: str) -> int | None:
        """The 0-based position of the entry naming ``instance_id``."""
        for position, item in enumerate(self.entries):
            if item.instance_id == instance_id:
                return position
        return None

    def status(self, instance_id: str) -> str:
        """What the answer says of ``instance_id`` (``STATUSES``; module docstring)."""
        if self.entry(instance_id) is not None:
            return "entry"
        if instance_id in self.failed_instance_ids:
            return "failed"
        if instance_id in self.excluded_instance_ids:
            return "excluded"
        return "missing"

    def unlisted(self, listing: Listing) -> list[str]:
        """The instances the answer has an entry for and the listing does not name (not used)."""
        return [
            item.instance_id
            for item in self.entries
            if item.instance_id is not None and listing.instance(item.instance_id) is None
        ]

    def record(self) -> dict[str, Any]:
        return {
            "chute_id": self.chute_id,
            "sha256": self.sha256,
            "bytes": self.size,
            "entries": [item.instance_id for item in self.entries],
            "failed_instance_ids": list(self.failed_instance_ids),
            "excluded_instance_ids": list(self.excluded_instance_ids),
        }


def _ids(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > MAX_IDS:
        raise ChuteEvidenceError(f"{name} is not a list of at most {MAX_IDS} instance ids")
    for item in value:
        if not isinstance(item, str) or not INSTANCE_ID.fullmatch(item):
            raise ChuteEvidenceError(f"{name} names something that is not an instance id")
    if len(set(value)) != len(value):
        raise ChuteEvidenceError(f"{name} names an instance twice")
    return tuple(value)


def _canonical_sha256(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_chute_evidence(body: bytes, chute_id: str) -> ChuteEvidence:
    """A ``GET /chutes/{chute_id}/evidence`` answer (module docstring). ``chute_id`` is the chute
    the request named. Raises ``ChuteEvidenceError``."""
    if not isinstance(chute_id, str) or not CHUTE_ID.fullmatch(chute_id):
        raise ChuteEvidenceError("the chute evidence's chute_id is not a chute id")
    value = load_json(body, "the chute evidence", MAX_CHUTE_EVIDENCE_BYTES, ChuteEvidenceError)
    if not isinstance(value, dict) or not isinstance(value.get("evidence"), list):
        raise ChuteEvidenceError("the chute evidence is not an object with an evidence list")
    raw = value["evidence"]
    if len(raw) > MAX_ENTRIES:
        raise ChuteEvidenceError(f"the chute evidence has more than {MAX_ENTRIES} entries")
    entries = []
    for position, item in enumerate(raw):
        try:
            parsed = evidence_from_value(item, _canonical_sha256(item))
        except EvidenceError as exc:
            raise ChuteEvidenceError(
                f"chute evidence entry {position}: {exc}", code=exc.code
            ) from None
        if parsed.instance_id is None:
            raise ChuteEvidenceError(f"chute evidence entry {position} names no instance")
        entries.append(parsed)
    named = [item.instance_id for item in entries if item.instance_id is not None]
    if len(set(named)) != len(named):
        raise ChuteEvidenceError("the chute evidence has two entries for one instance")
    failed = _ids(value.get("failed_instance_ids"), "failed_instance_ids")
    excluded = _ids(value.get("excluded_instance_ids"), "excluded_instance_ids")
    seen = set(named)
    for name, ids in (("failed_instance_ids", failed), ("excluded_instance_ids", excluded)):
        both = seen & set(ids)
        if both:
            raise ChuteEvidenceError(
                f"{name} names an instance that has another status ({sorted(both)[0]})"
            )
        seen |= set(ids)
    return ChuteEvidence(
        chute_id=chute_id,
        entries=tuple(entries),
        failed_instance_ids=failed,
        excluded_instance_ids=excluded,
        sha256=hashlib.sha256(bytes(body)).hexdigest(),
        size=len(body),
    )


__all__ = [
    "CHUTE_EVIDENCE_PATH",
    "MAX_CHUTE_EVIDENCE_BYTES",
    "STATUSES",
    "ChuteEvidence",
    "ChuteEvidenceError",
    "parse_chute_evidence",
]
