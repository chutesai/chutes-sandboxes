"""The GCE vTPM of an SEV-SNP TD, offline (D3's vTPM half, D7, D8's Secure Boot and D9's
instance identity), over chutes-attest (the ``verify`` extra).

The stored quote is sandbox-api's ``/vtpm/quote`` answer, ``{ak_cert, quote_msg, quote_sig,
pcrs, event_log, event_log_sha256}`` (base64 DER, base64 TPMS_ATTEST, base64 TPMT_SIGNATURE, hex
PCRs by index, the base64 TCG event log and its sha256).

- **D3** (``binding``): the quote's ``extraData`` is ``sha256(report_data[0:32] ||
  report_data[32:64])``, over the session's report data.
- **D7** (``image``): ``chutes_attest.offline.verify_vtpm_quote_offline`` at the TD's instant:
  the AK chains to Google's pinned EK/AK CA Root through the stored intermediate (its SPKI
  pinned), the AK's Google constraints and signed security flags (the pin's), the RSASSA-SHA256
  quote signature, ``extraData`` and the ``pcrDigest`` over the PCRs; then PCR4, 7, 8 and 9 equal
  the pin. Revocation comes from the stored Google CRLs: a CRL from the certificate's issuer that
  covers it and is current is required to say ``pass``; without one the check is
  ``service_asserted`` ("revocation checked by sandbox-api at admission").
- **D8** (``secure_boot``): with the event log, its PCR7 events replay (SHA-256) to the quoted
  PCR7 and its one ``SecureBoot`` EFI variable event holds ``0x01``; without it, the pin's
  ``secure_boot: true`` with PCR7 equal to the pin (D7) is the statement relied on.
- **D9** (``identity``): the AK certificate's signed instance identity (project, zone, instance
  id; chutes-attest's Google AK constraints).
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import struct
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from chutes_sandboxes.trust import Check, asserted, failed, passed, unverifiable

PCRS = ("4", "7", "8", "9")
GOOD_REVOCATION = ("good", "revocation_not_advertised")
EV_NO_ACTION = 0x00000003
EV_EFI_VARIABLE_DRIVER_CONFIG = 0x80000001
TPM_ALG_SHA256 = 0x000B
EFI_GLOBAL_VARIABLE = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
MAX_EVENT_LOG = 4 * 1024 * 1024
MAX_EVENTS = 4096


class VtpmError(ValueError):
    """A stored vTPM quote that cannot be read."""


@dataclass(frozen=True)
class Stored:
    """The decoded ``/vtpm/quote`` answer."""

    ak_der: bytes
    quote_msg: bytes
    quote_sig: bytes
    pcrs: dict[int, bytes]
    event_log: bytes | None

    def pcr(self, index: str) -> str | None:
        value = self.pcrs.get(int(index))
        return None if value is None else value.hex().upper()


def _b64(value: Any, name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise VtpmError(f"the stored vTPM quote's {name} is missing")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise VtpmError(f"the stored vTPM quote's {name} is not base64") from None


def stored(answer: Any) -> Stored:
    """Decode the stored answer (``VtpmError`` when it is not one)."""
    if not isinstance(answer, Mapping):
        raise VtpmError("the bundle carries no vTPM quote")
    pcrs_in = answer.get("pcrs")
    if not isinstance(pcrs_in, Mapping) or not pcrs_in:
        raise VtpmError("the stored vTPM quote carries no PCRs")
    pcrs: dict[int, bytes] = {}
    for key, value in pcrs_in.items():
        try:
            index = int(key)
            pcrs[index] = bytes.fromhex(value)
        except (TypeError, ValueError):
            raise VtpmError("the stored vTPM quote's PCRs are not hex by index") from None
    log = None
    if answer.get("event_log"):
        log = _b64(answer["event_log"], "event_log")
        if hashlib.sha256(log).hexdigest() != answer.get("event_log_sha256"):
            raise VtpmError("the stored vTPM event log is not its event_log_sha256")
    return Stored(
        ak_der=_b64(answer.get("ak_cert"), "ak_cert"),
        quote_msg=_b64(answer.get("quote_msg"), "quote_msg"),
        quote_sig=_b64(answer.get("quote_sig"), "quote_sig"),
        pcrs=pcrs,
        event_log=log,
    )


def qualifying_data(expected: bytes) -> bytes:
    """``sha256(report_data[0:32] || report_data[32:64])``."""
    return hashlib.sha256(expected[:32] + expected[32:64]).digest()


def binding(quote: Stored, expected: bytes) -> tuple[bool, str]:
    from chutes_attest.gcp_vtpm import parse_tpms_attest

    try:
        extra, _digest, _selection = parse_tpms_attest(quote.quote_msg)
    except ValueError as exc:
        return False, f"the vTPM quote does not parse: {exc}"
    if extra == qualifying_data(expected):
        return True, "the vTPM quote's extraData binds the same bytes"
    return False, "the vTPM quote's extraData is not sha256 of this session's binding"


def image(
    quote: Stored,
    pin: dict[str, Any],
    qualifying: bytes,
    *,
    intermediate_der: bytes | None,
    crls: Sequence[bytes],
    at: dt.datetime,
) -> tuple[Check, Any]:
    """D7 (module docstring): the check and chutes-attest's ``GcpVtpmResult``. ``qualifying`` is
    the quote's expected ``extraData`` (``qualifying_data`` of the session's binding)."""
    from chutes_attest import offline

    flags = {int(tag): value for tag, value in pin["vtpm_security_flags"].items()}
    result = offline.verify_vtpm_quote_offline(
        quote.ak_der,
        quote.quote_msg,
        quote.quote_sig,
        quote.pcrs,
        qualifying,
        expected_security_flags=flags,
        intermediate_der=intermediate_der,
        crls=list(crls),
        at=at,
    )
    if result.status == offline.VTPM_UNVERIFIABLE:
        return unverifiable("D7", "; ".join(result.errors)), result
    if not result.is_valid:
        return failed("D7", "; ".join(result.errors) or "the vTPM quote does not verify"), result
    differing = [
        index
        for index in PCRS
        if quote.pcr(index) != str(pin["values"]["vtpm_pcrs"][index]).upper()
    ]
    if differing:
        return failed("D7", f"vTPM PCR {', '.join(differing)} differ from the pin"), result
    statuses = dict(result.revocation_status)
    image_text = (
        "the AK chains to Google's EK/AK root through the stored intermediate; the quote's "
        f"signature and pcrDigest verify at {_iso(at)}; PCR4, 7, 8 and 9 and the security flags "
        "equal the pin; image identity on SEV-SNP is Google-rooted (the GCE vTPM)"
    )
    if all(status in GOOD_REVOCATION for status in statuses.values()):
        return passed(
            "D7", f"{image_text}; the stored Google CRLs list neither the AK nor the intermediate"
        ), result
    return asserted(
        "D7",
        f"{image_text}; revocation checked by sandbox-api at admission (stored CRLs: "
        + ", ".join(f"{name} {status}" for name, status in sorted(statuses.items()))
        + ")",
    ), result


def identity(quote: Stored) -> dict[str, Any]:
    """The AK certificate's signed instance identity (``project_number``, ``zone``,
    ``instance_id`` and the rest; ``ValueError`` when it is not a Google AK)."""
    from chutes_attest import gcp_vtpm
    from cryptography import x509

    ak = x509.load_der_x509_certificate(quote.ak_der)
    return gcp_vtpm._check_google_ak_constraints(ak).to_dict()


# ------------------------------------------------------------------ the TCG event log (PCR7)


@dataclass(frozen=True)
class Event:
    pcr: int
    event_type: int
    sha256: bytes | None
    data: bytes


def parse_event_log(log: bytes) -> list[Event]:
    """A TCG PC Client crypto-agile event log (the Spec ID Event03 header in the SHA-1 format, then
    ``TCG_PCR_EVENT2`` entries); ``VtpmError`` when it is not one."""
    try:
        if not log or len(log) > MAX_EVENT_LOG:
            raise VtpmError("the vTPM event log is empty or too large")
        _pcr, event_type = struct.unpack_from("<II", log, 0)
        (size,) = struct.unpack_from("<I", log, 28)
        header = log[32 : 32 + size]
        if event_type != EV_NO_ACTION or not header.startswith(b"Spec ID Event03"):
            raise VtpmError("the vTPM event log does not start with a Spec ID Event03")
        (count,) = struct.unpack_from("<I", header, 24)
        sizes: dict[int, int] = {}
        for index in range(count):
            algorithm, digest_size = struct.unpack_from("<HH", header, 28 + 4 * index)
            sizes[algorithm] = digest_size
        cursor = 32 + size
        events: list[Event] = []
        while cursor < len(log):
            if all(byte in (0x00, 0xFF) for byte in log[cursor:]):
                break
            if len(events) >= MAX_EVENTS:
                raise VtpmError("the vTPM event log has too many events")
            pcr, event_type, digests = struct.unpack_from("<III", log, cursor)
            cursor += 12
            sha256 = None
            for _ in range(digests):
                (algorithm,) = struct.unpack_from("<H", log, cursor)
                cursor += 2
                if algorithm not in sizes:
                    raise VtpmError(
                        f"the vTPM event log uses an undeclared algorithm {algorithm:#x}"
                    )
                digest = log[cursor : cursor + sizes[algorithm]]
                if len(digest) != sizes[algorithm]:
                    raise VtpmError("the vTPM event log is truncated")
                cursor += sizes[algorithm]
                if algorithm == TPM_ALG_SHA256:
                    sha256 = digest
            (data_size,) = struct.unpack_from("<I", log, cursor)
            cursor += 4
            data = log[cursor : cursor + data_size]
            if len(data) != data_size:
                raise VtpmError("the vTPM event log is truncated")
            cursor += data_size
            events.append(Event(pcr, event_type, sha256, data))
        return events
    except struct.error:
        raise VtpmError("the vTPM event log is truncated") from None


def replay_sha256(events: Sequence[Event], pcr: int) -> str:
    value = bytes(32)
    for event in events:
        if event.pcr != pcr or event.event_type == EV_NO_ACTION:
            continue
        if event.sha256 is None:
            raise VtpmError(f"a PCR{pcr} event carries no SHA-256 digest")
        value = hashlib.sha256(value + event.sha256).digest()
    return value.hex().upper()


def _uefi_variable(data: bytes) -> tuple[uuid.UUID, str, bytes] | None:
    if len(data) < 32:
        return None
    guid = uuid.UUID(bytes_le=data[:16])
    name_chars, value_size = struct.unpack_from("<QQ", data, 16)
    end = 32 + 2 * name_chars
    if end + value_size != len(data):
        return None
    try:
        name = data[32:end].decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return guid, name, data[end:]


def secure_boot_from_log(log: bytes, pcr7: str | None) -> bool:
    """Whether the log replays to ``pcr7`` and its one ``SecureBoot`` variable event (whose
    SHA-256 digest is its data's) holds ``0x01`` (``VtpmError`` when it does not replay or carries
    no such single event)."""
    events = parse_event_log(log)
    if pcr7 is None or replay_sha256(events, 7) != pcr7.upper():
        raise VtpmError("the vTPM event log's PCR7 events do not replay to the quoted PCR7")
    settings = []
    for event in events:
        if event.pcr != 7 or event.event_type != EV_EFI_VARIABLE_DRIVER_CONFIG:
            continue
        variable = _uefi_variable(event.data)
        if variable is None or variable[:2] != (EFI_GLOBAL_VARIABLE, "SecureBoot"):
            continue
        if event.sha256 != hashlib.sha256(event.data).digest():
            raise VtpmError("the SecureBoot event's digest is not its data's")
        settings.append(variable[2])
    if len(settings) != 1 or len(settings[0]) != 1:
        raise VtpmError("the vTPM event log carries no single one-byte SecureBoot event")
    return settings[0] == b"\x01"


def secure_boot(quote: Stored, pin: dict[str, Any]) -> tuple[bool, str]:
    """D8's Secure Boot part (module docstring)."""
    if quote.event_log is None:
        if (
            pin.get("secure_boot") is True
            and quote.pcr("7") == str(pin["values"]["vtpm_pcrs"]["7"]).upper()
        ):
            return (
                True,
                "Secure Boot: the pin's statement, with PCR7 equal to the pin (no event log stored)",
            )
        return False, "Secure Boot: no event log, and PCR7 is not the pin's"
    try:
        on = secure_boot_from_log(quote.event_log, quote.pcr("7"))
    except VtpmError as exc:
        return False, f"Secure Boot: {exc}"
    if not on:
        return False, "Secure Boot is off (the PCR7 replay's SecureBoot variable is 0x00)"
    return True, "Secure Boot on: the stored event log replays to PCR7 and SecureBoot is 0x01"


def _iso(at: dt.datetime) -> str:
    return at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
