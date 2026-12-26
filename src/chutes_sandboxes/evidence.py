"""A hosted run's or a sandbox's evidence export (SL-20): the reader, and its acceptance only through
the shared evaluator. ``python -m chutes_sandboxes.verify`` wraps it.

**Bundles.** ``chutes.sandbox-evidence-bundle.v1`` (runs exported by earlier API versions, holding
v1 and v2 sessions) and ``.v2``: ``bundle.json`` gains ``kind``
(``run`` or ``sandbox``), ``environment`` (a claim the verifier checks, never a key selector) and
``tee_types``; the release evidence ``release/<release_id>/{statement.json, provenance.json,
provenance.sig}``, or, when a release's TDs took more than one statement (each TD's is the one
in force at its admission), each under
``release/<release_id>/<tee_type>/<sequence>/`` and none under ``release/<release_id>/`` (the
verifier's D10 and D11 choose the TD's: ``verify.release_directory``);
``firmware/<uefi_sha384>.{binarypb,fd}`` and ``firmware/index.json``; for runs
``catalog/sets.json`` and ``catalog/sets.statement.json``; for a sandbox ``sandbox/view.json``.
``bundle_document`` reads ``bundle.json`` of any of these versions and checks its ``files`` list
against every member (R1) and each TD's (and each member's) ``collateral/documents.json`` against
the ``documents_sha256`` its ``collateral.json`` names: bundle v2 names a launch endorsement by
``file`` and ``sha256`` without its ``body_b64``, so ``restored_documents`` gives each such
endorsement its bytes back from ``firmware/<file>`` (which must hash to its ``sha256``) before the
canonical digest is compared.

**Bundle v3** (``chutes.sandbox-evidence-bundle.v3``; client 0.4.0) is bundle v2 holding v4
sessions, with the shared VMs its TDs ran in: for each
member a shared TD names, ``members/<member_id>/`` with ``session.json`` and ``session.sig`` (the
member session v1, signed by the VM's boot key), ``issuer.crt``, ``serving.crt`` (memberd's leaf),
``attestation.json`` (the member quote object and the member verdict), ``enrollment.json``,
``collateral/{collateral.json, documents.json}`` as a v2 TD's, ``ledger.jsonl`` (the member
records, one ``{record, signature}`` per line, from seq 0) and ``trust_domain.json`` (the
trust-domain document, service-asserted except its id). A shared TD's ``tds/<id>/attestation.json``
carries ``quote: null`` and its ``member_id``: its quote-stage checks are its member's.
``bundle.json`` gains ``boundaries`` (the sorted distinct boundary modes of its TDs) and
``members`` (the member ids). Co-tenants are carried only as the ledger's signed ``slot_open``
records, never their sessions or transcripts. ``member_evidence`` reads one member's files.

**Bundle v4** (``chutes.sandbox-evidence-bundle.v4``; client 0.5.0, the OpenShell variant) is bundle v3 that may hold v5 sessions (a variant
sandbox, and a hosted run's variant agent sandboxes beside v4 runner and grader TDs), with each
variant TD's OpenShell blobs at ``tds/<id>/openshell/<sha256>``, every file named by the sha256 of
its bytes (``verify_openshell``). A v5 session comes only in bundle v4.

**Runs.** The reader reads an export's members (``read_export``), rebuilds the
``chutes.sandbox-crosscheck-view.v1`` view from them (``crosscheck_view``) and accepts the run only
through the shared ``check_run_bundle`` (the runtime's shared module; this package's byte copy is
``chutes_sandboxes.sandbox_session``): the runner chain's walk and every sandbox chain's
signatures (v1, v2 and v3 sessions), the cross-check report (J1-J12) and the per-trial flags are
the shared evaluator's, computed here from the export's bytes. The API's statements
(``run/crosscheck.json``; ``bundle.json``'s completeness, missing and per-trial flags) only narrow
them: the reader takes the more conservative of each, and a statement the export does not make
counts as failed or incomplete (``conservative``:
a runner TD's latched evidence failure reaches the export only there).
Deadline cuts are the shared ``established_cut`` over the verified runner records (the frozen
signed-record envelope: ``op``). ``VerifiedRun`` exposes only what that verification covers:
trials from the signed ``trial_open`` records, their signed results and claims, sandboxes and roles
from the manifest the chain commits to, sessions that verified, records in a verified chain.

**The runner TD's admission** is the caller's: ``python -m chutes_sandboxes.verify`` passes the
result of the runner TD's checks D1-D13 (``runner_admitted``), never the API's verdict. Without
it (the seeding tool, the catalog generator and ``tools/b1_driver.py``, which read exports of the
stack they operate) the reader takes the runner TD's ``attestation.json`` verdict, sandbox-api's
statement, as 0.3.8 did.

**Sandboxes** (``kind: "sandbox"``, ``verify_sandbox_export``): one TD's chain, walked with the
shared ``check_any_bundle`` (v1, v2, v3 and v4 sessions; a runner chain by ``RunnerChainWalk``).
A run's view also carries, from bundle v3, each member's session and ledger (``members``), which
the shared evaluator's J14 reads, and (client 0.4.1) its collateral label, which the completeness
flags take as each of its TDs' collateral: a TD in a Shared VM has none of its own, so 0.4.0
named every shared TD of a hosted run ``collateral_not_captured``.

The TD attestation views in the export (``tds/<id>/attestation.json``: the quote object, the API's
verdict and the pin set) are read here, not verified: ``chutes_sandboxes.trust`` verifies the TEE
evidence.

The reader lived in ``chutes_sandboxes_runner.evidence`` until client 0.3.8, which
still re-exports it for the seeding tool, the generator and ``tools/b1_driver.py``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import os
import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.archives import real_size

FULL_REWARD = 1_000_000


# The SL-20 export as this reader accepts it: held in memory, bounded.
MAX_EXPORT_BYTES = 2 * 1024**3
MAX_MEMBER_BYTES = 256 * 1024**2
BUNDLE_SCHEMA_V1 = "chutes.sandbox-evidence-bundle.v1"
BUNDLE_SCHEMA_V2 = "chutes.sandbox-evidence-bundle.v2"
BUNDLE_SCHEMA_V3 = "chutes.sandbox-evidence-bundle.v3"
BUNDLE_SCHEMA_V4 = "chutes.sandbox-evidence-bundle.v4"
BUNDLE_SCHEMAS = (BUNDLE_SCHEMA_V1, BUNDLE_SCHEMA_V2, BUNDLE_SCHEMA_V3, BUNDLE_SCHEMA_V4)
# 0.3.8's name (re-exported by ``chutes_sandboxes_runner.evidence``): the bundle it reads, v1.
BUNDLE_SCHEMA = BUNDLE_SCHEMA_V1
RUN = "run"
SANDBOX = "sandbox"
KINDS = (RUN, SANDBOX)
# A firmware member's name: Google's launch endorsement or a TDX build binary, by the build's UEFI
# SHA-384 (chutes-api ``bundle.FIRMWARE_FILE``).
FIRMWARE_FILE = re.compile(r"[0-9a-f]{96}\.(binarypb|fd)")


class EvidenceError(ValueError):
    """An export, an evidence line or a record that cannot be used; nothing is concluded."""


class NotAnExport(EvidenceError):
    """The bytes cannot be read as an SL-20 export at all: over the reader's bound, not an
    uncompressed tar archive, without the evidence bundle's ``bundle.json``, or with a
    ``bundle.json`` this reader cannot read (not JSON, not an object, or a schema other than
    bundle v1, v2 and v3, such as a later bundle version). ``python -m chutes_sandboxes.verify``
    reports it as an input error (exit 2, "not an evidence export"), not a failed check. This
    replaces the earlier exit 1 for a ``bundle.json`` that is there but unreadable, so that a later bundle version asks for a later
    client instead of reading as "not verified"."""


# ------------------------------------------------------------------ the SL-20 export reader


@dataclass(frozen=True)
class Export:
    """An SL-20 export (``application/x-tar``) as received: its members by path and the sha256
    of its bytes, the key's ``bundle_sha256``."""

    sha256: str
    members: dict[str, bytes]

    def json(self, path: str) -> Any:
        data = self.members.get(path)
        if data is None:
            raise EvidenceError(f"export member {path} is missing")
        try:
            return json.loads(data)
        except ValueError:
            raise EvidenceError(f"export member {path} is not JSON") from None

    def optional_json(self, path: str) -> Any:
        return self.json(path) if path in self.members else None


def read_export(data: bytes) -> Export:
    """The members of an SL-20 export (an uncompressed tar archive), bounded. chutes-api writes
    POSIX ustar headers, with a pax extended header for a member whose name does not fit ustar's
    fields (``firmware/<uefi_sha384>.binarypb`` has a 105-byte basename); the reader
    takes ustar, pax and GNU headers alike, and judges each member by its name after the pax
    header applied. A link, a device, an absolute or ``..`` path or a duplicate member refuses
    the export. Each member counts at the bytes reading it gives, a sparse member at its real
    size (``archives.real_size``): at most ``MAX_MEMBER_BYTES`` each and ``MAX_EXPORT_BYTES``
    together, checked before the member is read (client 0.7.1)."""
    if len(data) > MAX_EXPORT_BYTES:
        raise NotAnExport("the export is over the reader's bound")
    members: dict[str, bytes] = {}
    expanded = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for info in archive:
                if info.isdir():
                    continue
                if not info.isfile():
                    raise EvidenceError(f"export member {info.name} is not a regular file")
                if (
                    info.name in members
                    or info.name.startswith("/")
                    or ".." in info.name.split("/")
                ):
                    raise EvidenceError(f"export member {info.name} is refused")
                size = real_size(info)
                if size > MAX_MEMBER_BYTES:
                    raise EvidenceError(f"export member {info.name} is over the reader's bound")
                expanded += size
                if expanded > MAX_EXPORT_BYTES:
                    raise EvidenceError("the export's members are over the reader's bound")
                handle = archive.extractfile(info)
                assert handle is not None
                members[info.name] = handle.read()
    except tarfile.TarError as exc:
        raise NotAnExport(f"the export is not a tar archive ({type(exc).__name__})") from None
    return Export(hashlib.sha256(data).hexdigest(), members)


def file_member(path: str | os.PathLike[str], name: str) -> bytes | None:
    """One member of an export on disk, read without the rest of it (an export can be larger than
    memory should hold); None when it has none. Of the archive only the headers up to that member
    are read, so this says nothing of the export as a whole (``read_export``)."""
    try:
        with tarfile.open(path, mode="r:") as archive:
            for info in archive:
                if info.name != name:
                    continue
                if not info.isfile() or real_size(info) > MAX_MEMBER_BYTES:
                    raise EvidenceError(f"export member {name} is refused")
                handle = archive.extractfile(info)
                assert handle is not None
                return handle.read()
    except tarfile.TarError as exc:
        raise NotAnExport(f"the export is not a tar archive ({type(exc).__name__})") from None
    return None


def _check_files(export: Export, bundle: dict[str, Any]) -> None:
    """``bundle.json.files`` lists every other member with its sha256 and size, and nothing
    else; ``required`` names members that are present."""
    listed: dict[str, dict[str, Any]] = {}
    for item in bundle.get("files") or []:
        if not isinstance(item, dict) or item.get("path") in listed:
            raise EvidenceError("bundle.json files: a bad or repeated entry")
        listed[str(item.get("path"))] = item
    others = set(export.members) - {"bundle.json"}
    if set(listed) != others:
        extra = sorted(others - set(listed))[:3] or sorted(set(listed) - others)[:3]
        raise EvidenceError(f"bundle.json files do not list the members exactly: {extra}")
    for path, item in listed.items():
        data = export.members[path]
        if item.get("sha256") != hashlib.sha256(data).hexdigest() or item.get("bytes") != len(data):
            raise EvidenceError(f"export member {path} differs from bundle.json's digest")
    for path in bundle.get("required") or []:
        if path not in export.members:
            raise EvidenceError(f"a required member is missing: {path}")


def _signed_entries(export: Export, path: str) -> list[dict[str, Any]]:
    """``records.jsonl``: one ``{record, signature}`` per line (SL-10's signed record)."""
    out = []
    for line in export.members.get(path, b"").decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            raise EvidenceError(f"{path}: a line that is not JSON") from None
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("record"), dict)
            or not isinstance(entry.get("signature"), str)
        ):
            raise EvidenceError(f"{path}: a line that is not a signed record")
        out.append({"record": entry["record"], "signature": entry["signature"]})
    return out


def _decision(export: Export, path: str) -> dict[str, Any]:
    """The API's decision for a trial (``run/trials/<id>/result.json``) with its ``detail_codes``
    (given, or the codes of its ``detail``); anything else refuses the export."""
    doc = export.json(path)
    if not isinstance(doc, dict):
        raise EvidenceError(f"export member {path} is not an object")
    codes = doc.get("detail_codes")
    if codes is None:
        detail = doc.get("detail") or []
        if not isinstance(detail, list) or not all(isinstance(d, dict) for d in detail):
            raise EvidenceError(f"export member {path} has a malformed detail")
        codes = [d.get("code") for d in detail]
    if not isinstance(codes, list):
        raise EvidenceError(f"export member {path} has a malformed detail")
    return dict(doc, detail_codes=list(codes))


def restored_documents(export: Export, documents: Any, where: str) -> Any:
    """A TD's collateral ``documents`` as sandbox-api captured them: bundle v2 names each launch
    endorsement by ``file`` and ``sha256`` without its ``body_b64``; its bytes come back from
    ``firmware/<file>``, which must hash to that ``sha256`` (chutes-api ``bundle._with_firmware``).
    Anything else stays as written."""
    if not isinstance(documents, dict) or not isinstance(
        documents.get("gcp_launch_endorsements"), list
    ):
        return documents
    endorsements = []
    for item in documents["gcp_launch_endorsements"]:
        if isinstance(item, dict) and "body_b64" not in item and "file" in item:
            name = item["file"]
            if not isinstance(name, str) or not FIRMWARE_FILE.fullmatch(name):
                raise EvidenceError(f"{where} names an endorsement file that is not a build's")
            path = f"firmware/{name}"
            body = export.members.get(path)
            if body is None:
                raise EvidenceError(f"export member {path} that {where} names is missing")
            if hashlib.sha256(body).hexdigest() != item.get("sha256"):
                raise EvidenceError(f"export member {path} differs from {where}")
            item = {**item, "body_b64": base64.b64encode(body).decode("ascii")}
        endorsements.append(item)
    return {**documents, "gcp_launch_endorsements": endorsements}


def _documents_at(export: Export, prefix: str) -> Any:
    """``<prefix>collateral/documents.json``'s ``documents``, restored (``restored_documents``),
    or None when the export carries none."""
    path = f"{prefix}collateral/documents.json"
    held = export.optional_json(path)
    if held is None:
        return None
    documents = held.get("documents") if isinstance(held, dict) else None
    return restored_documents(export, documents, path)


def td_documents(export: Export, sandbox_id: str) -> Any:
    """The TD's ``collateral/documents.json`` ``documents``, restored (``restored_documents``), or
    None when the export carries none."""
    return _documents_at(export, f"tds/{sandbox_id}/")


def _check_documents(export: Export) -> None:
    """As chutes-api's ``bundle._check_documents``: every TD (and,
    in bundle v3, every member) whose ``collateral/collateral.json`` names ``documents_sha256``
    carries ``collateral/documents.json``, whose restored ``documents`` hash (canonical sha256) to
    it."""
    for path in sorted(export.members):
        parts = path.split("/")
        if (
            len(parts) != 4
            or parts[0] not in ("tds", "members")
            or parts[2:] != ["collateral", "collateral.json"]
        ):
            continue
        label = export.json(path)
        named = label.get("documents_sha256") if isinstance(label, dict) else None
        if named is None:
            continue
        prefix = f"{parts[0]}/{parts[1]}/"
        held = f"{prefix}collateral/documents.json"
        if held not in export.members:
            raise EvidenceError(f"export member {held} is missing")
        try:
            digest = ss.canonical_sha256(_documents_at(export, prefix))
        except (TypeError, ValueError):
            digest = None
        if digest != named:
            raise EvidenceError(f"export member {held} differs from collateral.json's digest")


def bundle_json(export: Export) -> dict[str, Any]:
    """``bundle.json`` as this reader knows it: an object whose ``schema`` is bundle v1-v4.
    ``NotAnExport`` (``python -m chutes_sandboxes.verify``: exit 2) when it is missing, not JSON,
    not an object, or names another schema (a later bundle version needs a later client)."""
    data = export.members.get("bundle.json")
    if data is None:
        raise NotAnExport("export member bundle.json is missing")
    try:
        bundle = json.loads(data)
    except (ValueError, RecursionError):
        raise NotAnExport("export member bundle.json is not JSON") from None
    if not isinstance(bundle, dict):
        raise NotAnExport("export member bundle.json is not an object")
    schema = bundle.get("schema")
    if schema not in BUNDLE_SCHEMAS:
        if isinstance(schema, str):
            stated = f"its schema is {schema[:100]}"
        elif schema is None:
            stated = "it names none"
        else:  # present but not a string
            stated = "its schema is not a string"
        raise NotAnExport(
            f"bundle.json is not {BUNDLE_SCHEMA_V1}, {BUNDLE_SCHEMA_V2}, {BUNDLE_SCHEMA_V3} or "
            f"{BUNDLE_SCHEMA_V4} ({stated}); this client reads those four, and a later bundle "
            "version needs a later client"
        )
    return bundle


def bundle_document(export: Export) -> dict[str, Any]:
    """``bundle.json`` of a bundle v1-v4 (``bundle_json``), with its ``files`` checked
    against every member (R1) and each TD's (and member's) documents against their digest.
    ``NotAnExport`` when there is
    no ``bundle.json`` this reader can read; an ``EvidenceError`` when its kind is not one or a
    member differs."""
    bundle = bundle_json(export)
    if bundle_kind(bundle) not in KINDS:
        raise EvidenceError("bundle.json's kind is not run or sandbox")
    _check_files(export, bundle)
    _check_documents(export)
    return bundle


def bundle_kind(bundle: dict[str, Any]) -> Any:
    """``run`` or ``sandbox`` (a bundle v1 is a run's)."""
    if bundle.get("schema") in (BUNDLE_SCHEMA_V2, BUNDLE_SCHEMA_V3, BUNDLE_SCHEMA_V4):
        return bundle.get("kind")
    return RUN


def td_ids(export: Export) -> list[str]:
    """Every TD the export carries a ``tds/<id>/`` member of."""
    return sorted({path.split("/")[1] for path in export.members if path.startswith("tds/")})


def member_ids(export: Export) -> list[str]:
    """Every shared VM the export carries a ``members/<member_id>/`` member of (bundle v3)."""
    return sorted({path.split("/")[1] for path in export.members if path.startswith("members/")})


@dataclass(frozen=True)
class TdEvidence:
    """One TD's members: its session and signature, the certificates beside them, sandbox-api's
    attestation view (the quote object and its verdict), its enrollment statement, its collateral
    label and restored documents, and its records."""

    sandbox_id: str
    session: Any
    signature: str | None
    issuer_pem: bytes | None
    serving_pem: bytes | None
    attestation: Any
    enrollment: Any
    collateral: Any
    documents: Any
    records: list[dict[str, Any]]


def td_evidence(export: Export, sandbox_id: str) -> TdEvidence:
    prefix = f"tds/{sandbox_id}/"
    signature = export.members.get(prefix + "session.sig")
    return TdEvidence(
        sandbox_id=sandbox_id,
        session=export.optional_json(prefix + "session.json"),
        signature=None if signature is None else signature.decode("ascii", "replace").strip(),
        issuer_pem=export.members.get(prefix + "issuer.crt"),
        serving_pem=export.members.get(prefix + "serving.crt"),
        attestation=export.optional_json(prefix + "attestation.json"),
        enrollment=export.optional_json(prefix + "enrollment.json"),
        collateral=export.optional_json(prefix + "collateral/collateral.json"),
        documents=td_documents(export, sandbox_id),
        records=_signed_entries(export, prefix + "records.jsonl"),
    )


@dataclass(frozen=True)
class MemberEvidence:
    """One shared VM's members (bundle v3, ``members/<member_id>/``): its member session v1 and
    signature, the certificates beside them (the boot certificate and memberd's serving leaf),
    sandbox-api's attestation view of the member (the member quote object and its verdict), its
    enrollment statement, collateral label and restored documents, the member ledger's records
    as exported (``{record, signature}`` from seq 0) and the trust-domain document."""

    member_id: str
    session: Any
    signature: str | None
    issuer_pem: bytes | None
    serving_pem: bytes | None
    attestation: Any
    enrollment: Any
    collateral: Any
    documents: Any
    ledger: list[dict[str, Any]]
    trust_domain: Any

    def as_td(self) -> TdEvidence:
        """The member as the quote-stage checks read a TD: its session (the member session
        names the TEE, platform, measurement, release and server a TD session names), the quote
        and collateral of the VM; it has no transcript of its own."""
        return TdEvidence(
            sandbox_id=self.member_id,
            session=self.session,
            signature=self.signature,
            issuer_pem=self.issuer_pem,
            serving_pem=self.serving_pem,
            attestation=self.attestation,
            enrollment=self.enrollment,
            collateral=self.collateral,
            documents=self.documents,
            records=[],
        )


def member_evidence(export: Export, member_id: str) -> MemberEvidence:
    """``members/<member_id>/``'s files (``MemberEvidence``); a missing file is None (an empty
    ledger when ``ledger.jsonl`` is absent). Raises ``EvidenceError`` for a file that is not
    JSON or a ledger line that is not a signed record."""
    prefix = f"members/{member_id}/"
    signature = export.members.get(prefix + "session.sig")
    return MemberEvidence(
        member_id=member_id,
        session=export.optional_json(prefix + "session.json"),
        signature=None if signature is None else signature.decode("ascii", "replace").strip(),
        issuer_pem=export.members.get(prefix + "issuer.crt"),
        serving_pem=export.members.get(prefix + "serving.crt"),
        attestation=export.optional_json(prefix + "attestation.json"),
        enrollment=export.optional_json(prefix + "enrollment.json"),
        collateral=export.optional_json(prefix + "collateral/collateral.json"),
        documents=_documents_at(export, prefix),
        ledger=_signed_entries(export, prefix + "ledger.jsonl"),
        trust_domain=export.optional_json(prefix + "trust_domain.json"),
    )


def b64_member(value: Any) -> bytes | None:
    """Base64 text as bytes, or None when it is absent or not base64."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def _td_entry(export: Export, sandbox_id: str) -> dict[str, Any]:
    prefix = f"tds/{sandbox_id}/"
    session = export.json(prefix + "session.json")
    signature = export.members.get(prefix + "session.sig")
    if signature is None:
        raise EvidenceError(f"export member {prefix}session.sig is missing")
    return {
        "session": session,
        "session_signature": signature.decode("ascii", "replace").strip(),
        "records": _signed_entries(export, prefix + "records.jsonl"),
        "collateral": export.optional_json(prefix + "collateral/collateral.json"),
    }


def _row(session: Any) -> dict[str, Any]:
    """The API's row for a TD with a transcript, as its session states it (role, run, trial); the
    shared evaluator reads it only for a session that does not verify."""
    if not isinstance(session, dict):
        return {}
    return {name: session.get(name) for name in ("role", "run_id", "trial_id")}


def crosscheck_view(export: Export, *, runner_admitted: bool | None = None) -> dict[str, Any]:
    """The ``chutes.sandbox-crosscheck-view.v1`` view an SL-20 export carries, with the
    ``bundle.json`` additions: ``request/spec.json``, ``run/manifest.json``,
    ``run/trials/<id>/claim.json`` (the posted claim) and ``result.json`` (the API's decision:
    ``class``, ``detail_codes`` or ``detail``, ``source``), the runner TD and every sandbox TD
    with a transcript under ``tds/<id>/`` (``session.json``, ``session.sig``, ``records.jsonl``
    of ``{record, signature}`` lines, ``collateral/collateral.json``, ``attestation.json``),
    ``tds_without_transcript``, ``body_refs``, ``bodies/<sha256>``, ``builds/<sha256>.json``,
    ``imports/<import_id>.json``, ``bundle.json``'s ``qa_withheld`` (a QA run's bodies
    withheld by rule, as is), a QA export's ``qa/index.json`` (the view's ``qa`` ``index``, as the
    API's reader takes it) and (bundle v3) each shared VM's member session, ledger and
    collateral label (``members/<member_id>/``: the view's ``members``, J14's input; client
    0.4.1: the label is each of the member's TDs' collateral in the completeness flags, as a TD
    in a Shared VM has no quote or collateral of its own). The runner is
    ``terminal.runner_sandbox_id``; it is
    admitted when ``runner_admitted`` says so (the verify command's checks D1-D13 of the runner
    TD), or, without it, when its attestation view's verdict passed (sandbox-api's statement).
    Raises ``EvidenceError`` when the export is not one: a ``bundle.json`` that is not a run's
    bundle (v1 or v2), an unlisted or altered member, a TD's documents that differ from their
    digest, a missing session or signature, a decision that is not an object (``NotAnExport``
    without the evidence bundle's ``bundle.json``)."""
    bundle = bundle_document(export)
    if bundle_kind(bundle) != RUN:
        raise EvidenceError("bundle.json is not a run's bundle")
    runner_sid = str((bundle.get("terminal") or {}).get("runner_sandbox_id") or "")
    if not runner_sid:
        raise EvidenceError("the export names no runner TD")
    tds = sorted(
        {path.split("/")[1] for path in export.members if path.startswith("tds/")} - {runner_sid}
    )
    runner = _td_entry(export, runner_sid)
    attestation = export.optional_json(f"tds/{runner_sid}/attestation.json") or {}
    runner["sandbox_id"] = runner_sid
    if runner_admitted is None:
        runner["admitted"] = (attestation.get("verdict") or {}).get("result") == "pass"
    else:
        runner["admitted"] = runner_admitted is True
    sandboxes: dict[str, dict[str, Any]] = {}
    for sid in tds:
        entry = _td_entry(export, sid)
        sandboxes[sid] = {"row": _row(entry["session"]), **entry}
    without = []
    for item in bundle.get("tds_without_transcript") or []:
        sid = str(item.get("sandbox_id")) if isinstance(item, dict) else ""
        if not sid or sid in sandboxes:
            raise EvidenceError("tds_without_transcript: a bad or transcribed entry")
        without.append(sid)
        sandboxes[sid] = {
            "row": {name: item.get(name) for name in ("role", "run_id", "trial_id")},
            "session": None,
            "session_signature": None,
            "records": [],
            "collateral": None,
        }
    claims: dict[str, Any] = {}
    results: dict[str, Any] = {}
    for path in export.members:
        parts = path.split("/")
        if len(parts) != 4 or parts[:2] != ["run", "trials"]:
            continue
        if parts[3] == "claim.json":
            claims[parts[2]] = export.json(path)
        elif parts[3] == "result.json":
            decided = _decision(export, path)
            results[parts[2]] = {
                "class": decided.get("class"),
                "detail_codes": decided["detail_codes"],
                "source": decided.get("source"),
            }
    members = {}
    for member_id in member_ids(export):
        member = member_evidence(export, member_id)
        members[member_id] = {
            "session": member.session,
            "session_signature": member.signature,
            "records": member.ledger,
            # Client 0.4.1: a shared TD's collateral is its member's (it has no quote of its
            # own); the shared evaluator reads it here, never under the TD's own sandbox id.
            "collateral": member.collateral,
        }
    bodies, builds, imports = {}, {}, {}
    for path, data in export.members.items():
        name = path.split("/", 1)[-1]
        if path.startswith("bodies/"):
            bodies[name] = base64.b64encode(data).decode("ascii")
        elif path.startswith("builds/") and path.endswith(".json"):
            builds[name[: -len(".json")]] = export.json(path)
        elif path.startswith("imports/") and path.endswith(".json"):
            imports[name[: -len(".json")]] = export.json(path)
    view = {
        "schema": ss.VIEW_SCHEMA,
        "run_id": bundle.get("run_id"),
        "spec": export.optional_json("request/spec.json"),
        "manifest": export.optional_json("run/manifest.json"),
        "claims": dict(sorted(claims.items())),
        "results": dict(sorted(results.items())),
        "runner": runner,
        "sandboxes": dict(sorted(sandboxes.items())),
        "tds_without_transcript": sorted(without),
        "body_refs": list(bundle.get("body_refs") or []),
        "bodies": dict(sorted(bodies.items())),
        "builds": dict(sorted(builds.items())),
        "imports": dict(sorted(imports.items())),
    }
    if members:
        # Bundle v3's shared VMs (the view's optional ``members``, which J14 reads).
        view["members"] = members
    if "qa_withheld" in bundle:
        # A QA run's bodies withheld by rule, copied as is (the shared check reads them).
        view["qa_withheld"] = bundle["qa_withheld"]
    index = _qa_index(export)
    if index is not None:
        # A QA export's ``qa/index.json`` is the view's ``qa`` ``index``, as
        # the API's reader takes it; J15 keeps it only when its canonical sha256 is the spec's
        # ``index_sha256``. Never a scan: no export carries one.
        view["qa"] = {"index": index}
    return view


def _qa_index(export: Export) -> dict[str, Any] | None:
    """A QA export's ``qa/index.json`` member as a JSON object, else None (absent or not one)."""
    raw = export.members.get("qa/index.json")
    try:
        index = json.loads(raw) if raw is not None else None
    except ValueError:
        return None
    return index if isinstance(index, dict) else None


@dataclass
class TrialEvidence:
    """One trial as the verified export shows it."""

    trial_id: str
    task_id: str
    attempt: int
    signed: dict[str, Any] | None  # the runner's signed trial_result data, if any
    claim: dict[str, Any] | None  # the posted claim, when its sha256 is the signed one's
    decided: dict[str, Any]  # the API's decision (result.json), {} when absent
    flags: dict[str, Any]  # the shared evaluator's per-trial flags
    deadline_cut: bool  # ss.established_cut over the verified runner records
    sandboxes: list[dict[str, Any]] = field(default_factory=list)  # the manifest's

    @property
    def decided_class(self) -> str | None:
        value = self.decided.get("class")
        return None if value is None else str(value)

    @property
    def reward_micros(self) -> int | None:
        """The reward the runner signed in its ``trial_result`` record. The API's decision may
        carry another: under SL-06 rule 3a it decides a claim the runner signed as ``failed``
        by the verifier's reward (``decided`` and its published result); otherwise it changes
        only the class."""
        value = (self.signed or {}).get("reward_micros")
        return value if isinstance(value, int) else None

    @property
    def detail_codes(self) -> list[str]:
        codes = list((self.signed or {}).get("detail_codes") or [])
        codes += [c for c in self.decided.get("detail_codes") or [] if c not in codes]
        return [str(c) for c in codes]

    @property
    def complete(self) -> bool:
        """The trial's own execution evidence is complete."""
        return (
            self.flags.get("execution_evidence_complete") is True
            and not self.flags.get("input_unverified")
            and not self.flags.get("allocation_unverified")
        )

    @property
    def j10(self) -> str | None:
        value = self.flags.get("j10")
        return None if value is None else str(value)

    @property
    def scored_completed(self) -> bool:
        """Signed ``completed`` at 1,000,000 with its claim, and the API decided ``completed``
        without a downgrade."""
        return (
            self.signed is not None
            and self.signed.get("class") == "completed"
            and self.reward_micros == FULL_REWARD
            and self.claim is not None
            and self.decided_class == "completed"
            and self.decided.get("source") in (None, "runner")
            and not self.decided.get("downgraded_from")
        )


@dataclass
class VerifiedRun:
    """An SL-20 export the shared evaluator accepted: the view rebuilt from its members,
    ``check_run_bundle``'s walk and sandbox checks over it, and its report and flags as the API's
    statements narrow them (``conservative``)."""

    export: Export
    bundle: dict[str, Any]
    view: dict[str, Any]
    walk: dict[str, Any]
    checks: dict[str, dict[str, Any]]  # sandbox id -> check_bundle's result
    report: dict[str, Any]
    flags: dict[str, Any]
    decided: dict[str, dict[str, Any]]  # trial id -> the API's result.json
    evaluated_flags: dict[str, Any]  # check_run_bundle's own flags, before the API's statements
    # The owner's billing disclosure, the sidecar's bytes (``<export>``
    # ``.disclosure.json``, ``DISCLOSURE_SIDECAR``), or None; never part of the export.
    disclosure: bytes | None = None

    @property
    def sha256(self) -> str:
        return self.export.sha256

    @property
    def run_id(self) -> str:
        return str(self.view["run_id"])

    @property
    def spec(self) -> dict[str, Any]:
        return dict(self.view.get("spec") or {})

    @property
    def billed(self) -> bool:
        """Whether the run's model calls billed a Chutes account (client 0.6.1): the signed
        run spec v5's ``billing`` in its form (``sandbox_session.billing_ok``); False for an
        OpenRouter run, an oracle run, a spec before the field."""
        billing = self.spec.get("billing")
        return billing is not None and ss.billing_ok(billing, self.spec)

    @property
    def billing_commitment(self) -> str | None:
        """The signed spec's ``billing.account`` when it is a ``c1:`` commitment
        (``BILLING_COMMITMENT``),
        else None."""
        if not self.billed:
            return None
        account = str(self.spec["billing"]["account"])
        return account if BILLING_COMMITMENT.fullmatch(account) else None

    @property
    def billing_disclosure(self) -> Any:
        """The owner's disclosure of the billed account (the sidecar's bytes, ``disclosure``), as
        parsed, or None without one (a public share has none)."""
        return parse_disclosure(self.disclosure)

    def billing_state(self) -> tuple[str, str | None]:
        """Client 0.6.1: ``("none", None)`` without ``billing``; ``("refused", why)``
        when ``billing.account`` is not a ``c1:`` commitment or the export's disclosure is malformed
        or does not recompute to it; ``("disclosed", account_id)`` when the owner's disclosure
        recomputes to it; else ``("committed", None)`` (the account is committed, not disclosed).
        ``why`` never carries the account, the salt or a credential."""
        if not self.billed:
            return "none", None
        commitment = self.billing_commitment
        if commitment is None:
            return "refused", "billing.account is not a c1: commitment"
        if DISCLOSURE_MEMBER in self.export.members:
            return "refused", (
                f"the export carries a {DISCLOSURE_MEMBER} member (a disclosure is the owner's "
                "sidecar, never part of an export)"
            )
        disclosure = self.billing_disclosure
        if disclosure is None:
            return "committed", None
        problem = disclosure_problem(disclosure, commitment, self.spec.get("run_id"))
        if problem is not None:
            return "refused", problem
        return "disclosed", str(disclosure["account_id"])

    @property
    def billed_account(self) -> str | None:
        """The billed Chutes account's id when the owner's disclosure recomputes to the signed
        commitment, else None. An account id, never a credential."""
        state, value = self.billing_state()
        return value if state == "disclosed" else None

    @property
    def manifest(self) -> dict[str, Any]:
        return dict(self.view.get("manifest") or {})

    @property
    def records(self) -> list[dict[str, Any]]:
        """The runner records the walk verified (its prefix, without content failures)."""
        entries = self.view["runner"]["records"][: self.walk["records"]]
        failed = {failure["seq"] for failure in self.walk["content_failures"]}
        return [e["record"] for e in entries if e["record"]["seq"] not in failed]

    @property
    def runner_record_sha256(self) -> str | None:
        image = (self.view["runner"].get("session") or {}).get("task_image") or {}
        value = image.get("build_record_sha256")
        return None if value is None else str(value)

    def runner_record(self) -> dict[str, Any] | None:
        """The runner build record the verified runner session names, as the export carries it
        (``builds/<sha256>.json``), only when its canonical sha256 is that
        name; otherwise ``None``."""
        sha = self.runner_record_sha256
        record = (self.view.get("builds") or {}).get(sha) if sha else None
        try:
            if isinstance(record, dict) and ss.canonical_sha256(record) == sha:
                return record
        except (TypeError, ValueError):
            pass
        return None

    def rule(self, rule: str, trial_id: str | None = None) -> str | None:
        for item in self.report.get("rules") or []:
            if item["id"] == rule and item["trial_id"] == trial_id:
                return str(item["result"])
        return None

    @property
    def chain_complete(self) -> bool:
        return (
            self.walk.get("state") == "complete"
            and not self.walk.get("content_failures")
            and self.flags.get("runner_chain_complete") is True
        )

    def failed_rules(self) -> list[dict[str, Any]]:
        return [item for item in self.report.get("rules") or [] if item["result"] == "fail"]

    def run_checks_pass(self) -> bool:
        """J8 and the run-owned-sandbox rule (J11) pass, the
        runner chain is complete to its signed close and no rule fails (a J1-J10 failure is
        the API's ``runner_unbound``), nor does the report's state say so (``fail``, or ``pending``
        for an open runner chain)."""
        return (
            self.rule("J8") == "pass"
            and self.rule("J11") == "pass"
            and self.chain_complete
            and not self.failed_rules()
            and self.report.get("state") in ("pass", "incomplete")
        )

    def deadline_record(self) -> dict[str, Any] | None:
        found = [r for r in self.records if r["observer"] == "runner" and r["op"] == "run_deadline"]
        return found[0] if len(found) == 1 else None

    def trials(self) -> dict[str, TrialEvidence]:
        """Every trial the verified runner chain opened, in its order."""
        attempts = {
            str(a["trial_id"]): list(a.get("sandboxes") or [])
            for task in self.manifest.get("tasks") or []
            for a in task.get("attempts") or []
        }
        signed: dict[str, dict[str, Any]] = {}
        for record in self.records:
            if record["observer"] == "runner" and record["op"] == "trial_result":
                signed.setdefault(str(record["data"]["trial_id"]), dict(record["data"]))
        flags = self.flags.get("trials") or {}
        out: dict[str, TrialEvidence] = {}
        for record in self.records:
            if record["observer"] != "runner" or record["op"] != "trial_open":
                continue
            data = record["data"]
            tid = str(data["trial_id"])
            if tid in out:
                continue
            result = signed.get(tid)
            claim = (self.view.get("claims") or {}).get(tid)
            if (
                claim is None
                or result is None
                or ss.canonical_sha256(claim) != result.get("result_sha256")
            ):
                claim = None
            out[tid] = TrialEvidence(
                trial_id=tid,
                task_id=str(data["task_id"]),
                attempt=int(data["attempt"]),
                signed=result,
                claim=claim,
                decided=dict(self.decided.get(tid) or {}),
                flags=dict(flags.get(tid) or {}),
                deadline_cut=ss.established_cut(self.records, tid),
                sandboxes=attempts.get(tid, []),
            )
        return out

    @property
    def trial_rerun_rule(self) -> str | None:
        """The in-run re-run rule the run spec signs (shared module revision 6,
        ``in_run_provider_v1``: a single run's; a batch run's spec never carries it), or None."""
        rule: str | None = ss.trial_rerun_rule(self.spec)
        return rule

    def final_attempts(self) -> dict[str, int]:
        """Each task's final attempt in the run (shared module revision 6,
        ``ss.trial_final_attempt``) over its finished attempts, as the service counts them: an
        attempt the runner signed a result for, by its signed class, and one the run deadline cut
        (``deadline_cut``: established from the verified runner records) with no signed result, as
        ``platform_fault``. Under the in-run re-run rule the highest; otherwise attempt 1 unless it
        is ``platform_fault``, else the highest. A task with no finished attempt has none."""
        classes: dict[str, dict[int, Any]] = {}
        for trial in self.trials().values():
            if trial.signed is not None:
                classes.setdefault(trial.task_id, {})[trial.attempt] = trial.signed.get("class")
            elif trial.deadline_cut:
                classes.setdefault(trial.task_id, {})[trial.attempt] = "platform_fault"
        out: dict[str, int] = {}
        for task_id, by_attempt in sorted(classes.items()):
            final = ss.trial_final_attempt(self.spec, by_attempt)
            if final is not None:
                out[task_id] = final
        return out

    # -- sandbox TDs

    def attestation(self, sandbox_id: str) -> dict[str, Any] | None:
        doc = self.export.optional_json(f"tds/{sandbox_id}/attestation.json")
        return doc if isinstance(doc, dict) else None

    def session(self, sandbox_id: str) -> dict[str, Any] | None:
        """The TD's session when its chain check accepted it (signature and schema) and the API's
        attestation view passed for that same session; otherwise ``None``."""
        check = self.checks.get(sandbox_id)
        entry = (self.view.get("sandboxes") or {}).get(sandbox_id) or {}
        session = entry.get("session")
        if check is None or not isinstance(session, dict):
            return None
        if check["state"] == "invalid" and check["seq"] is None:
            return None
        view = self.attestation(sandbox_id) or {}
        verdict = view.get("verdict")
        served = (view.get("session") or {}).get("document")
        if not isinstance(verdict, dict) or verdict.get("result") != "pass":
            return None
        if served is not None and served != session:
            return None
        return session

    def td_records(self, sandbox_id: str) -> tuple[str, list[dict[str, Any]]] | None:
        """``(state, records)``: the TD's records its chain check verified (all of them for a
        ``complete`` or ``incomplete`` chain, the prefix before the first failure otherwise);
        ``None`` without a check."""
        check = self.checks.get(sandbox_id)
        if check is None:
            return None
        entries = ((self.view.get("sandboxes") or {}).get(sandbox_id) or {}).get("records") or []
        if check["state"] == "invalid":
            if check["seq"] is None:
                return None
            entries = entries[: check["seq"]]
        return str(check["state"]), [e["record"] for e in entries]

    def imports(self) -> dict[tuple[str, str], dict[str, Any]]:
        out = {}
        for import_id, row in (self.view.get("imports") or {}).items():
            if isinstance(row, dict) and row.get("repository") and row.get("manifest_digest"):
                out[(str(row["repository"]), str(row["manifest_digest"]))] = {
                    "source_reference": row.get("source_reference"),
                    "import_id": int(import_id) if str(import_id).isdigit() else import_id,
                }
        return out

    def api_flags_differ(self) -> list[str]:
        """Trials whose ``bundle.json.trials`` entry (the API's statement) differs from the shared
        evaluation; this reader uses the more conservative of the two."""
        stated = self.bundle.get("trials") or {}
        computed = self.evaluated_flags.get("trials") or {}
        return sorted(t for t in set(stated) | set(computed) if stated.get(t) != computed.get(t))


# The billed account:
# the signed run spec v5's ``billing.account`` is a salted commitment, ``c1:`` + the lowercase hex
# sha256 of a run's 32-byte salt followed by the Chutes user id (the canonical lowercase UUID,
# UTF-8). Only the owner's export discloses ``{salt, account_id}``; a public share export shows
# that a Chutes account was billed, not which.
BILLING_COMMITMENT = re.compile(r"c1:[0-9a-f]{64}")
CHUTES_USER_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The owner's disclosure (the commitment vectors ``chutes.sandbox-billing-commitment-
# vectors.v1``): served to the run's owner only by ``GET /v1/runs/{run_id}``
# ``/billing-disclosure`` (``DISCLOSURE_ROUTE``) and written by the client beside the export as
# ``<export>.disclosure.json`` (``DISCLOSURE_SIDECAR``); every export (owner, share, operator) is
# the stored export, byte for byte. An export member of the old name is refused.
DISCLOSURE_ROUTE = "/v1/runs/{run_id}/billing-disclosure"
DISCLOSURE_SIDECAR = ".disclosure.json"
MAX_DISCLOSURE_BYTES = 4096
DISCLOSURE_MEMBER = "billing/disclosure.json"
DISCLOSURE_SCHEMA = "chutes.sandbox-billing-disclosure.v1"
DISCLOSURE_KEYS = ("schema", "run_id", "salt", "account_id")
_SALT = re.compile(r"[0-9a-f]{64}")


def billing_commitment(salt: bytes, account_id: str) -> str:
    """``c1:`` + hex(sha256(salt || account_id as UTF-8)), the signed ``billing.account``."""
    return "c1:" + hashlib.sha256(salt + account_id.encode("utf-8")).hexdigest()


def disclosure_problem(disclosure: Any, commitment: str, run_id: Any) -> str | None:
    """Why the owner's ``disclosure`` (``DISCLOSURE_KEYS``: its schema, the run's id, the salt as
    64 lowercase hex and the Chutes user id) is not the signed ``commitment``'s, or None when it
    recomputes to it. Names no value."""
    if not (
        isinstance(disclosure, dict)
        and set(disclosure) == set(DISCLOSURE_KEYS)
        and disclosure["schema"] == DISCLOSURE_SCHEMA
        and isinstance(disclosure["salt"], str)
        and _SALT.fullmatch(disclosure["salt"])
        and isinstance(disclosure["account_id"], str)
    ):
        return f"the owner's disclosure is not {DISCLOSURE_SCHEMA}"
    if disclosure["run_id"] != run_id:
        return "the owner's disclosure names another run"
    if not CHUTES_USER_ID.fullmatch(disclosure["account_id"]):
        return "the disclosed account id is not a Chutes user id"
    if (
        billing_commitment(bytes.fromhex(disclosure["salt"]), disclosure["account_id"])
        != commitment
    ):
        return "the owner's disclosure does not match the signed commitment"
    return None


def parse_disclosure(data: bytes | None) -> Any:
    """The owner's disclosure document from its sidecar bytes, parsed; None without them; bytes
    that are not JSON, or more than ``MAX_DISCLOSURE_BYTES``, read as a string
    (``disclosure_problem`` refuses it)."""
    if data is None:
        return None
    if len(data) > MAX_DISCLOSURE_BYTES:
        return "too large"
    try:
        return json.loads(data)
    except ValueError:
        return "not json"


def disclosure_sidecar(export_path: os.PathLike[str] | str) -> Path:
    """``<export>.disclosure.json`` beside an export file (``DISCLOSURE_SIDECAR``)."""
    path = Path(export_path)
    return path.with_name(path.name + DISCLOSURE_SIDECAR)


def read_disclosure(export_path: os.PathLike[str] | str) -> bytes | None:
    """The sidecar beside ``export_path``, at most ``MAX_DISCLOSURE_BYTES`` + 1 bytes, or None
    when there is none."""
    sidecar = disclosure_sidecar(export_path)
    if not sidecar.is_file():
        return None
    with sidecar.open("rb") as handle:
        return handle.read(MAX_DISCLOSURE_BYTES + 1)


# The cross-check states from least to most conservative, and how much each rule result
# withholds (``j10``'s null is ``not_applicable``; ``withheld``, a QA export's body
# withheld by rule, between ``not_applicable`` and ``unproven``).
STATES = ("pass", "incomplete", "pending", "fail")
_WITHHOLDS = {"pass": 0, "not_applicable": 0, "withheld": 1, "unproven": 2, "fail": 3}


def _worse(evaluated: str, stated: Any) -> str:
    """The result that withholds more; a statement that is not a known result is ``fail``."""
    if not (isinstance(stated, str) and stated in _WITHHOLDS):
        stated = "fail"
    return stated if _WITHHOLDS[stated] > _WITHHOLDS[evaluated] else evaluated


def _union(evaluated: list[Any], stated: Any) -> list[Any]:
    extra = stated if isinstance(stated, list) else []
    return list(evaluated) + [item for item in extra if item not in evaluated]


def _rules(evaluated: list[dict[str, Any]], stated: list[Any]) -> list[dict[str, Any]]:
    """Each evaluated rule at the worse of its result and the API's for the same rule and trial
    (one the API does not state fails), then the rules the API states failed or unproven that
    the evaluation does not have."""
    said: dict[tuple[str, str | None], dict[str, Any]] = {}
    for item in stated:
        if (
            isinstance(item, dict)
            and isinstance(item.get("id"), str)
            and isinstance(item.get("trial_id"), (str, type(None)))
        ):
            said.setdefault((item["id"], item["trial_id"]), item)
    out = []
    for item in evaluated:
        other = said.pop((item["id"], item["trial_id"]), {})
        result = _worse(item["result"], other.get("result"))
        if result != item["result"]:
            item = dict(item, result=result, first_mismatch=other.get("first_mismatch"))
        out.append(item)
    for (rule, trial_id), other in said.items():
        result = _worse("pass", other.get("result"))
        if result != "pass":
            mismatch = other.get("first_mismatch")
            out.append(
                {"id": rule, "result": result, "trial_id": trial_id, "first_mismatch": mismatch}
            )
    return out


def _trial_flags(evaluated: dict[str, Any], stated: Any) -> dict[str, Any]:
    stated = stated if isinstance(stated, dict) else {}
    j10 = stated.get("j10", "fail")
    j10 = _worse(evaluated["j10"] or "not_applicable", "not_applicable" if j10 is None else j10)
    return dict(
        evaluated,
        execution_evidence_complete=evaluated["execution_evidence_complete"] is True
        and stated.get("execution_evidence_complete") is True,
        j10=None if j10 == "not_applicable" else j10,
        input_unverified=_union(evaluated["input_unverified"], stated.get("input_unverified")),
        allocation_unverified=_union(
            evaluated["allocation_unverified"], stated.get("allocation_unverified")
        ),
    )


def conservative(
    evaluated: dict[str, Any], stated: Any, bundle: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The report and flags this reader uses:
    the more conservative of the shared evaluation over the export's bytes
    (``check_run_bundle``'s ``crosscheck`` and ``flags``) and the API's statements in it
    (``stated``: ``run/crosscheck.json``; ``bundle.json``'s ``completeness``, ``missing`` and
    ``trials``). The API evaluates its stored state, which carries a runner TD's latched evidence
    failure the export's bytes do not, so the API's fail, unproven, incomplete or missing
    statements are never upgraded and its better ones never replace the evaluation. A report
    without a known ``state`` and a ``rules`` list states nothing: its state and every rule
    count as ``fail``.
    A rule, completeness flag or trial entry the export does not state counts as failed or
    incomplete. A failing rule makes the state ``fail``, as the evaluator's own does."""
    report, flags = dict(evaluated["crosscheck"]), dict(evaluated["flags"])
    if not (
        isinstance(stated, dict)
        and stated.get("state") in STATES
        and isinstance(stated.get("rules"), list)
    ):
        stated = {"state": "fail", "rules": []}
    report["rules"] = _rules(report["rules"], stated["rules"])
    failing = "fail" if any(r["result"] == "fail" for r in report["rules"]) else "pass"
    worst = max(STATES.index(s) for s in (report["state"], stated["state"], failing))
    report["state"] = STATES[worst]
    report["unproven_retries"] = [
        r["trial_id"] for r in report["rules"] if r["id"] == "J10" and r["result"] == "unproven"
    ]
    for name in ("input_unverified", "allocation_unverified"):
        report[name] = _union(report[name], stated.get(name))
    completeness = bundle.get("completeness")
    completeness = completeness if isinstance(completeness, dict) else {}
    trials = bundle.get("trials")
    trials = trials if isinstance(trials, dict) else {}
    flags["missing"] = _union(flags["missing"], bundle.get("missing"))
    flags["execution_evidence_complete"] = (
        flags["execution_evidence_complete"] is True
        and completeness.get("execution_evidence_complete") is True
        and completeness.get("complete") is True
        and not flags["missing"]
    )
    flags["trials"] = {
        trial_id: _trial_flags(trial, trials.get(trial_id))
        for trial_id, trial in flags["trials"].items()
    }
    return report, flags


def verify_export(export: Export, *, runner_admitted: bool | None = None) -> VerifiedRun:
    """The export, accepted only through the shared ``check_run_bundle``, its report and flags
    narrowed by the API's statements (``conservative``). ``runner_admitted`` is the runner TD's
    admission (``crosscheck_view``). Raises ``EvidenceError`` when it is not an SL-20 export of a
    run or the evaluator cannot read it."""
    view = crosscheck_view(export, runner_admitted=runner_admitted)
    try:
        checked = ss.check_run_bundle(view)
    except (ss.SessionError, ss.BundleFailure, KeyError, TypeError, ValueError) as exc:
        raise EvidenceError(
            f"the shared evaluator refused the export ({type(exc).__name__})"
        ) from None
    decided = {}
    for path in export.members:
        parts = path.split("/")
        if len(parts) == 4 and parts[:2] == ["run", "trials"] and parts[3] == "result.json":
            decided[parts[2]] = _decision(export, path)
    bundle = dict(export.json("bundle.json"))
    report, flags = conservative(checked, export.optional_json("run/crosscheck.json"), bundle)
    return VerifiedRun(
        export=export,
        bundle=bundle,
        view=view,
        walk=dict(checked["runner"]),
        checks=dict(checked["sandboxes"]),
        report=report,
        flags=flags,
        decided=decided,
        evaluated_flags=dict(checked["flags"]),
    )


# ------------------------------------------------------------------ the sandbox kind (bundle v2)


@dataclass
class VerifiedSandbox:
    """A sandbox bundle (``kind: "sandbox"``): its one TD's members and its chain as the shared
    ``check_any_bundle`` walked it."""

    export: Export
    bundle: dict[str, Any]
    td: TdEvidence
    chain: dict[str, Any]

    @property
    def sha256(self) -> str:
        return self.export.sha256

    @property
    def sandbox_id(self) -> str:
        return self.td.sandbox_id


def chain_of(td: TdEvidence) -> dict[str, Any]:
    """The TD's chain walked by the shared ``check_any_bundle``: v1 sandbox chains by
    ``check_bundle``, v3 ones by ``check_bundle_v3``, runner chains (v2, or v3 with role
    ``runner``) by ``RunnerChainWalk``. Raises ``EvidenceError`` without a session."""
    if not isinstance(td.session, dict) or td.signature is None:
        raise EvidenceError(f"TD {td.sandbox_id} carries no session and signature")
    try:
        return dict(ss.check_any_bundle(td.session, td.signature, td.records))
    except (ss.SessionError, KeyError, TypeError, ValueError) as exc:
        raise EvidenceError(
            f"the shared evaluator refused TD {td.sandbox_id}'s chain ({type(exc).__name__})"
        ) from None


def verify_sandbox_export(export: Export) -> VerifiedSandbox:
    """A sandbox bundle: ``bundle_document`` (R1), the one TD it names (``sandbox_id``, which is
    ``terminal.sandbox_id``), and its chain (``chain_of``). Raises ``EvidenceError`` when it is not
    a sandbox's bundle, or the sandbox has no transcript (its start was never acknowledged)."""
    bundle = bundle_document(export)
    if bundle_kind(bundle) != SANDBOX:
        raise EvidenceError("bundle.json is not a sandbox's bundle")
    sandbox_id = bundle.get("sandbox_id")
    if not isinstance(sandbox_id, str) or not sandbox_id:
        raise EvidenceError("bundle.json names no sandbox")
    if (bundle.get("terminal") or {}).get("sandbox_id") not in (None, sandbox_id):
        raise EvidenceError("bundle.json's terminal names another sandbox")
    others = set(td_ids(export)) - {sandbox_id}
    if others:
        raise EvidenceError(f"a sandbox bundle carries another TD: {sorted(others)[0]}")
    if f"tds/{sandbox_id}/session.json" not in export.members:
        raise EvidenceError(
            f"sandbox {sandbox_id} has no transcript (sandbox-api states its start was never "
            "acknowledged)"
        )
    td = td_evidence(export, sandbox_id)
    if not isinstance(td.session, dict) or td.session.get("sandbox_id") != sandbox_id:
        raise EvidenceError(f"tds/{sandbox_id}/session.json is not the sandbox's session")
    return VerifiedSandbox(export=export, bundle=bundle, td=td, chain=chain_of(td))
