"""Chutes' published TEE measurements, as fetched for a run (check I6): Chutes' live list, not a
list pinned in the runner image.

For each run the runner fetches ``GET /servers/tee/measurements`` (no authentication; chutes-api
``api/server/router.py`` ``get_tee_measurements``: the non-release-candidate rows of the
validator's accepted configurations) and records the exact bytes and their sha256. I6 checks each
instance's quote against that recorded list, and the offline verifier (R7) re-checks it against
the same recorded bytes. ``via`` names the path the bytes came by, for the record and the trust
text. The only path is ``direct``: the fetcher's own TLS to ``api.chutes.ai`` (the runner VM, or a
local client); a list said to come by any other path is refused.

A row (chutes-api ``TeeMeasurementResponse``)::

    {"version": str, "name": str, "mrtd": 96 hex, "boot_rtmrs": {"RTMR0".."RTMR3": 96 hex},
     "runtime_rtmrs": {"RTMR0".."RTMR3": 96 hex}, "expected_gpus": [str], "gpu_count": int,
     "fingerprint": str | null}

An instance's evidence quote is a runtime quote, so it matches a row when its MRTD and RTMR0-3
equal the row's ``mrtd`` and ``runtime_rtmrs`` (case-insensitive hex; chutes-api
``TdxQuote.matches_measurement`` for a runtime quote). A row's other fields are read as they are;
a member this module does not know is kept in the recorded bytes and ignored. A list that is not
JSON, not a list, empty, or has a malformed row is refused whole (``MeasurementListError``; code
``measurements_empty`` for an empty one): I6 then has no list to decide on, and the run stops as
unavailable before any trial. Chutes caches the list for an hour, so an instance on
a newly released measurement can be refused for that long (fail closed), and an instance on an
unpublished (release-candidate) measurement always is.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes.e2ee import E2EEError, load_json
from chutes_sandboxes.e2ee.evidence import TdxQuote

MEASUREMENTS_PATH = "/servers/tee/measurements"
MAX_MEASUREMENTS_BYTES = 1024 * 1024  # the answer's size bound
MAX_ROWS = 4096
VIA = ("direct",)
RTMR_NAMES = ("RTMR0", "RTMR1", "RTMR2", "RTMR3")
HEX48 = re.compile(r"[0-9A-Fa-f]{96}")


class MeasurementListError(E2EEError):
    code = "measurements_refused"


@dataclass(frozen=True)
class MeasurementRow:
    version: str
    name: str
    mrtd: str  # upper-case hex
    runtime_rtmrs: Mapping[str, str]  # RTMR0..RTMR3, upper-case hex
    expected_gpus: tuple[str, ...]
    gpu_count: int
    fingerprint: str | None

    def matches(self, quote: TdxQuote) -> bool:
        return quote.mrtd.upper() == self.mrtd and all(
            quote.rtmrs[name].upper() == self.runtime_rtmrs[name] for name in RTMR_NAMES
        )

    def identity(self) -> dict[str, Any]:
        """What a record names of the matched row."""
        return {"name": self.name, "version": self.version, "fingerprint": self.fingerprint}


@dataclass(frozen=True)
class MeasurementList:
    """The recorded list: its exact bytes, their sha256, the path they came by and the rows."""

    raw: bytes
    sha256: str
    via: str
    rows: tuple[MeasurementRow, ...]

    def matches(self, quote: TdxQuote) -> list[MeasurementRow]:
        """Every row the quote matches, in the list's order."""
        return [row for row in self.rows if row.matches(quote)]

    def record(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "bytes": len(self.raw),
            "via": self.via,
            "rows": len(self.rows),
        }


def _rtmrs(value: Any, what: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise MeasurementListError(f"{what} is not an object")
    out: dict[str, str] = {}
    for key, item in value.items():
        name = key.upper() if isinstance(key, str) else None
        if name not in RTMR_NAMES or name in out:
            raise MeasurementListError(f"{what} names {str(key)[:16]!r}")
        if not isinstance(item, str) or not HEX48.fullmatch(item):
            raise MeasurementListError(f"{what}.{name} is not 48 bytes of hex")
        out[name] = item.upper()
    if set(out) != set(RTMR_NAMES):
        raise MeasurementListError(f"{what} lacks {sorted(set(RTMR_NAMES) - set(out))}")
    return out


def _row(value: Any, index: int) -> MeasurementRow:
    what = f"measurement row {index}"
    if not isinstance(value, dict):
        raise MeasurementListError(f"{what} is not an object")
    version, name, mrtd = value.get("version"), value.get("name"), value.get("mrtd")
    if not isinstance(version, str) or not isinstance(name, str):
        raise MeasurementListError(f"{what}: version and name are text")
    if not isinstance(mrtd, str) or not HEX48.fullmatch(mrtd):
        raise MeasurementListError(f"{what}: mrtd is not 48 bytes of hex")
    _rtmrs(value.get("boot_rtmrs"), f"{what}.boot_rtmrs")
    runtime = _rtmrs(value.get("runtime_rtmrs"), f"{what}.runtime_rtmrs")
    gpus = value.get("expected_gpus")
    if not isinstance(gpus, list) or not all(isinstance(g, str) for g in gpus):
        raise MeasurementListError(f"{what}: expected_gpus is not a list of text")
    count = value.get("gpu_count")
    if type(count) is not int or count < 0:
        raise MeasurementListError(f"{what}: gpu_count is not a non-negative integer")
    fingerprint = value.get("fingerprint")
    if fingerprint is not None and not isinstance(fingerprint, str):
        raise MeasurementListError(f"{what}: fingerprint is not text")
    return MeasurementRow(version, name, mrtd.upper(), runtime, tuple(gpus), count, fingerprint)


def parse_measurements(body: bytes, *, via: str) -> MeasurementList:
    """The recorded measurement list (module docstring). Raises ``MeasurementListError``."""
    if via not in VIA:
        raise MeasurementListError(f"via must be one of {VIA}")
    value = load_json(body, "the measurement list", MAX_MEASUREMENTS_BYTES, MeasurementListError)
    if not isinstance(value, list):
        raise MeasurementListError("the measurement list is not a JSON list")
    if len(value) > MAX_ROWS:
        raise MeasurementListError(f"the measurement list has more than {MAX_ROWS} rows")
    if not value:
        raise MeasurementListError("the measurement list is empty", code="measurements_empty")
    rows = tuple(_row(item, index) for index, item in enumerate(value))
    return MeasurementList(
        raw=bytes(body), sha256=hashlib.sha256(bytes(body)).hexdigest(), via=via, rows=rows
    )
