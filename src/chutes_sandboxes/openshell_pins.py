"""The client's OpenShell pin table (OS1, the sealing steps 1-3): ``data/openshell_releases.json``,
reviewed and changed per pinned OpenShell version.

Per version it names NVIDIA's release assets as published (the four x86_64 tarballs and the four
checksum files, by sha256), the sha256 of each binary as unpacked from them (NVIDIA publishes
tarball sums only), the telemetry names the variant image's egress service denies under every rule
(``OPENSHELL_DENIED_NAMES``), and ``member_releases``: the variant members this client knows,
each with the launch measurements a live quote must carry
(``{tee_type, measurement_name, machine_type, vcpus, firmware: [{build, mrtd, rtmr0: [..]}],
rtmr1, rtmr2, rtmr3, sealing}``). ``sealing`` (client 0.7.1, required in every row) says whether a
live seal may seal to that member: a row with ``sealing: false`` is listed for verification only,
and every seal (a credential seal and the runner's relay-token seal) refuses its members, naming
the image; offline verification reads the signed pin set, not these rows, and is unchanged. A
table whose row lacks the key is refused as a whole (the schema is closed), so no row is ever
read as sealable by default. ``firmware`` lists each Google firmware build the member may boot
on (its ``build``, the UEFI binary's sha384): that build's MRTD and the RTMR0 values the pin's
templates give at its CFV. A quote must carry one entry's MRTD with an RTMR0 of that same entry
(an MRTD of one build with another build's RTMR0 is refused), and RTMR1-3 of the row. The
``0.1.10`` row holds the 1.23.0-os1 variant member, on the two GCE TDX firmware builds of its
release's firmware index (``1b4710f6``) and listed for verification only (``sealing: false``), and
the 1.25.3-os1 variant member, sealable (``sealing: true``), on the five GCE TDX firmware builds of
its release's signed firmware index (``c2d4fbbf``) and on Google's later build ``867ee19c``, and the
1.25.6-os1 variant member, sealable, on the same six builds, the TDX builds of its release's index
(``754e6c32``). The list is this release's: a member on any other Google firmware build is refused
until a client with that build's entry ships, also one sandbox-api admits automatically under its
firmware floor (client 0.6.0's D6 admits such a build offline, ``trust.gce``; this live seal never
follows the service's index). A re-registration of the variant (a new release id for the same image)
does not affect this client, since its rows name no release id.

What is checked where. A live seal (``openshell.check_variant_session``, the client's and the
runner's) finds the row by the session's OpenShell version, TEE and measurement name
(``member_release``), never by release id: the release id is sandbox-api's name for the image,
which only its release registration assigns, so this table cannot carry it. The seal then holds
the session, signed by the VM's boot key (D1-D3: the quote binds that session), to the row: the
quote's MRTD and RTMR0 one firmware entry's pair, RTMR1-3 and the machine type and vCPUs the row's.
The row is the anchor: a live seal never trusts sandbox-api's pin set for those values, as
chutes-attest's roots are. The session's release id is bound by the signed pin set: sandbox-api
admits a TD only under its pin set's pin for the TD's measurement name, and the offline check
(``verify``) holds it there too (D8: the session's release is the pin set's release of that
measurement; D10 and D11: that release's signed provenance and its signed release statement).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from functools import cache
from typing import Any

SCHEMA = "chutes.sandbox-openshell-releases.v1"
BINARY_KEYS = ("gateway", "sandbox", "supervisor")
ROW_KEYS = frozenset(
    {
        "binaries",
        "checksum_files",
        "cli_binary",
        "denied_names",
        "member_releases",
        "tarballs",
    }
)
MEMBER_KEYS = frozenset(
    {
        "tee_type",
        "measurement_name",
        "machine_type",
        "vcpus",
        "firmware",
        "rtmr1",
        "rtmr2",
        "rtmr3",
        "sealing",
    }
)
FIRMWARE_KEYS = frozenset({"build", "mrtd", "rtmr0"})
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX96 = re.compile(r"[0-9a-f]{96}")
_VERSION = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})")


class PinTableError(ValueError):
    """The pin table (packaged or given) does not have its schema."""


def _assets(value: Any, where: str) -> dict[str, str]:
    if not isinstance(value, Mapping) or not value:
        raise PinTableError(f"{where} names release assets")
    for name, digest in value.items():
        if not isinstance(name, str) or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise PinTableError(f"{where}[{name!r}] is a sha256")
    return dict(value)


def _hex96(value: Any) -> bool:
    return isinstance(value, str) and _HEX96.fullmatch(value) is not None


def _firmware(value: Any, where: str) -> dict[str, Any]:
    """One firmware build of a member: ``{build, mrtd, rtmr0: [..]}``, each 48 bytes of
    lowercase hex (``build`` the UEFI binary's sha384), ``rtmr0`` a non-empty list of distinct
    values."""
    if not isinstance(value, Mapping) or set(value) != FIRMWARE_KEYS:
        raise PinTableError(f"{where} has the keys build, mrtd and rtmr0")
    for name in ("build", "mrtd"):
        if not _hex96(value[name]):
            raise PinTableError(f"{where}.{name} is 48 bytes of lowercase hex")
    rtmr0 = value["rtmr0"]
    if (
        not isinstance(rtmr0, list)
        or not rtmr0
        or not all(_hex96(item) for item in rtmr0)
        or len(set(rtmr0)) != len(rtmr0)
    ):
        raise PinTableError(f"{where}.rtmr0 lists distinct 48-byte values")
    return dict(value)


def _member(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != MEMBER_KEYS:
        raise PinTableError(f"{where} has the member release keys")
    if value["tee_type"] != "tdx":
        raise PinTableError(f"{where}.tee_type: the variant is TDX only")
    for name in ("measurement_name", "machine_type"):
        if not isinstance(value[name], str) or not value[name]:
            raise PinTableError(f"{where}.{name}")
    if type(value["vcpus"]) is not int or value["vcpus"] < 1:
        raise PinTableError(f"{where}.vcpus")
    for name in ("rtmr1", "rtmr2", "rtmr3"):
        if not _hex96(value[name]):
            raise PinTableError(f"{where}.{name} is 48 bytes of lowercase hex")
    if type(value["sealing"]) is not bool:
        raise PinTableError(f"{where}.sealing is true or false")
    firmware = value["firmware"]
    if not isinstance(firmware, list) or not firmware:
        raise PinTableError(f"{where}.firmware lists the member's firmware builds")
    for index, entry in enumerate(firmware):
        _firmware(entry, f"{where}.firmware[{index}]")
    if len({entry["build"] for entry in firmware}) != len(firmware):
        raise PinTableError(f"{where}.firmware names each build once")
    return dict(value)


def validate(document: Any) -> dict[str, Any]:
    """The table's closed schema; raises ``PinTableError``."""
    if not isinstance(document, Mapping) or set(document) != {"releases", "schema", "source"}:
        raise PinTableError("the pin table has keys releases, schema and source")
    if document["schema"] != SCHEMA:
        raise PinTableError(f"the pin table is not {SCHEMA}")
    releases = document["releases"]
    if not isinstance(releases, Mapping) or not releases:
        raise PinTableError("the pin table names releases")
    for version, row in releases.items():
        where = f"releases[{version!r}]"
        if not isinstance(version, str) or not _VERSION.fullmatch(version):
            raise PinTableError(f"{where}: a release version")
        if not isinstance(row, Mapping) or set(row) != ROW_KEYS:
            raise PinTableError(f"{where} has the row keys")
        _assets(row["tarballs"], f"{where}.tarballs")
        _assets(row["checksum_files"], f"{where}.checksum_files")
        binaries = row["binaries"]
        if not isinstance(binaries, Mapping) or set(binaries) != set(BINARY_KEYS):
            raise PinTableError(f"{where}.binaries names {', '.join(BINARY_KEYS)}")
        _assets(binaries, f"{where}.binaries")
        if not isinstance(row["cli_binary"], str) or not _HEX64.fullmatch(row["cli_binary"]):
            raise PinTableError(f"{where}.cli_binary is a sha256")
        denied = row["denied_names"]
        if (
            not isinstance(denied, list)
            or not denied
            or denied != sorted(set(denied))
            or not all(isinstance(name, str) for name in denied)
        ):
            raise PinTableError(f"{where}.denied_names is a sorted list of names")
        members = row["member_releases"]
        if not isinstance(members, list):
            raise PinTableError(f"{where}.member_releases is a list")
        for index, member in enumerate(members):
            _member(member, f"{where}.member_releases[{index}]")
        keys = [(member["tee_type"], member["measurement_name"]) for member in members]
        if len(set(keys)) != len(keys):
            raise PinTableError(f"{where}.member_releases names each TEE and measurement once")
    return dict(document)


@cache
def packaged() -> dict[str, Any]:
    """The table this client ships (``data/openshell_releases.json``), validated."""
    from importlib import resources

    text = (
        resources.files("chutes_sandboxes")
        .joinpath("data/openshell_releases.json")
        .read_text(encoding="utf-8")
    )
    return validate(json.loads(text))


def row(version: Any, table: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
    """The table's row for an OpenShell version, or None."""
    releases = (table or packaged())["releases"]
    found = releases.get(version) if isinstance(version, str) else None
    return dict(found) if isinstance(found, Mapping) else None


def release_problem(
    shell: Any,
    table: Mapping[str, Any] | None = None,
    *,
    platform_names: Sequence[str] | None = None,
) -> str | None:
    """OS1 over a session's ``openshell`` block (and sealing step 3): why its release
    assets, binaries or telemetry are not the table's row for its version, else None. With
    ``platform_names`` (the variant release's in a v12 pin set, client 0.7.0) the denied
    telemetry names must be exactly those (the same list, not a subset: ``platform_names`` is the
    variant's added names, which are its denied names) instead of the row's."""
    if not isinstance(shell, Mapping):
        return "the session carries no openshell block"
    version = shell.get("version")
    found = row(version, table)
    if found is None:
        return f"OpenShell {version!r} is not in the client's pin table"
    release = shell.get("release")
    if not isinstance(release, Mapping):
        return "the session names no release assets"
    if release.get("tarballs") != found["tarballs"]:
        return f"the release tarballs are not NVIDIA's {version} tarballs the table pins"
    if release.get("checksum_files") != found["checksum_files"]:
        return f"the release checksum files are not NVIDIA's {version} files the table pins"
    if shell.get("binaries") != found["binaries"]:
        differ = sorted(
            name
            for name in BINARY_KEYS
            if (shell.get("binaries") or {}).get(name) != found["binaries"][name]
        )
        return f"the binaries {', '.join(differ) or 'named'} are not the table's for {version}"
    telemetry = shell.get("telemetry")
    if not isinstance(telemetry, Mapping):
        return "the session states no telemetry setting"
    if telemetry.get("enabled") is not False or telemetry.get("checked") is not True:
        return "OpenShell's telemetry is not off and checked"
    if platform_names is not None:
        if telemetry.get("denied_names") != list(platform_names):
            return (
                "the denied telemetry names are not the platform names the pin set's variant "
                "release names"
            )
    elif telemetry.get("denied_names") != found["denied_names"]:
        return "the denied telemetry names are not the table's"
    return None


def member_release(
    session: Mapping[str, Any], table: Mapping[str, Any] | None = None
) -> dict[str, Any] | None:
    """The table's member release row for a session: in its OpenShell version's row, the one of
    the session's TEE and measurement name (each pair at most once), or None: a live seal refuses
    then. The session's release id is not read: the signed pin set binds it (module docstring)."""
    shell = session.get("openshell")
    found = row(shell.get("version") if isinstance(shell, Mapping) else None, table)
    if found is None:
        return None
    for member in found["member_releases"]:
        if member["tee_type"] == session.get("tee_type") and member[
            "measurement_name"
        ] == session.get("measurement_name"):
            return dict(member)
    return None


def firmware_problem(member: Mapping[str, Any], mrtd: Any, rtmr0: Any) -> str | None:
    """Why a quote's MRTD and RTMR0 (hex, any case) are not one of ``member``'s firmware
    entries' pairs, else None: the MRTD must be an entry's, and the RTMR0 one that same entry
    names (another build's RTMR0 is refused)."""
    measured, register = str(mrtd).lower(), str(rtmr0).lower()
    builds = [entry for entry in member["firmware"] if entry["mrtd"] == measured]
    if not builds:
        return "the quote's MRTD is not a firmware build the pinned variant release names"
    if not any(register in entry["rtmr0"] for entry in builds):
        return "the quote's RTMR0 is not one the pinned variant release names for its MRTD's build"
    return None
