"""SL-20 evidence exports written from a ``chutes.sandbox-crosscheck-view.v1`` view: the member
layout the client's reader (``evidence.crosscheck_view``) reads, as the sandbox API's export is
to write it. The views are signed runs (the shared runner corpus, ``tests/fixtures/seed_runs/``),
so every signature in an export written here is real; what this writer adds is the sandbox API's
statements: ``bundle.json`` (its ``trials`` and ``missing`` from
the shared evaluator unless a test states others), ``run/crosscheck.json``, each TD's
``attestation.json`` (the SL-10 attestation view: the session envelope, the verdict, the pin
set's sha256) and ``collateral/collateral.json``."""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from chutes_sandboxes_runner import sandbox_session as ss

from tests.conftest import REPO_ROOT

SEED_RUNS = REPO_ROOT / "tests/fixtures/seed_runs"
GOLDENS = REPO_ROOT / "tests/fixtures/shared/sandbox_runner_v3/golden"
# The pin set member the sandbox API exports: pin set v2, one TDX release.
PIN_SET = (
    b'{"releases":[{"release_id":"fixture","tee_type":"tdx"}],'
    b'"schema":"chutes.sandbox-pin-set.v2"}\n'
)


# A pin set v1 (``chutes.sandbox-pin-set.v1``, as bundles v1 carry it) naming the measurement and
# release every seed run's sessions name, so the offline verifier's D8 reads it (client 0.3.9).
# Its RTMR values are placeholders: the seed runs carry no quotes.
V1_PIN_SET = (
    json.dumps(
        {
            "firmware": {
                "provider": "gcp",
                "statement": "RTMR1–3 equal the published pin; MRTD and RTMR0 are checked "
                "against Google's endorsed firmware under the pin's firmware policy.",
            },
            "image_sha256": "a" * 64,
            "pins": [
                {
                    "firmware_policy": {
                        "acceptance": "endorsed",
                        "min_svn": 2,
                        "reference_mrtd": "B" * 96,
                        "rtmr0_template": {"after_cfv": [], "before_cfv": "C" * 96},
                    },
                    "machine_type": "c3-standard-4",
                    "measurement_name": "cpu-gcp-tdx-1.14.0-4vcpu",
                    "pin_version": "1.14.0-tdx-4vcpu",
                    "td_identity": None,
                    "tee_type": "tdx",
                    "values": {"rtmr1": "1" * 96, "rtmr2": "2" * 96, "rtmr3": "3" * 96},
                }
            ],
            "provenance_sha256": "d" * 64,
            "release_id": "5a4d0b1e-2f6c-4e8a-9b3d-7c1e0f2a4b6d",
            "schema": "chutes.sandbox-pin-set.v1",
            "td_identity_statement": "MRCONFIGID and MROWNERCONFIG are zero; MROWNER equals the "
            "value bound at first enrollment.",
            "trust_set_fingerprint": "e" * 64,
        },
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
    )
    + "\n"
).encode()

# A TD's collateral documents as this writer exports them (placeholders: no TEE check reads the
# seed runs' collateral), and the label naming their canonical sha256 (``written_collateral``).
DOCUMENTS = {"tee_type": "tdx", "dcap": None, "gcp_launch_endorsements": []}


def written_collateral(collateral: dict[str, Any]) -> dict[str, Any]:
    return dict(collateral, documents_sha256=ss.canonical_sha256(DOCUMENTS))


def as_written(view: dict[str, Any]) -> dict[str, Any]:
    """``view`` as an export of it reads back: each TD's collateral label names the documents
    this writer exports."""
    out = copy.deepcopy(view)
    for entry in [out["runner"], *(out.get("sandboxes") or {}).values()]:
        if entry.get("collateral") is not None:
            entry["collateral"] = written_collateral(entry["collateral"])
    return out


def load(fixture_id: str) -> dict[str, Any]:
    """A seed-run fixture's view (a fresh copy)."""
    return copy.deepcopy(json.loads((SEED_RUNS / f"{fixture_id}.json").read_text())["view"])


def golden(golden_id: str) -> dict[str, Any]:
    return copy.deepcopy(json.loads((GOLDENS / f"{golden_id}.json").read_text())["view"])


def _json(value: Any) -> bytes:
    return ss.canonical(value)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def attestation_view(
    sandbox_id: str, session: dict[str, Any], signature: str, *, verdict: str, pin_set: bytes
) -> dict[str, Any]:
    """The sandbox API's SL-10 attestation view of a TD (its statement, labelled as the API's
    in the export)."""
    return {
        "sandbox_id": sandbox_id,
        "session": {"document": session, "signature": signature},
        "quote": None,
        "verdict": {
            "result": verdict,
            "verified_at": "2026-10-08T12:00:00Z",
            "measurement_name": session.get("measurement_name"),
            "pin_version": "fixture",
            "tcb_status": "UpToDate",
            "advisories": [],
            "checks": [{"id": "session_signature", "result": verdict, "detail": "fixture"}],
        },
        "pin_set_sha256": sha256(pin_set),
    }


def _td(
    out: dict[str, bytes],
    sandbox_id: str,
    entry: dict[str, Any],
    *,
    verdict: str,
    pin_set: bytes,
) -> None:
    prefix = f"tds/{sandbox_id}/"
    session, signature = entry["session"], entry["session_signature"]
    out[prefix + "session.json"] = _json(session)
    out[prefix + "session.sig"] = str(signature).encode()
    out[prefix + "records.jsonl"] = b"".join(
        _json({"record": e["record"], "signature": e["signature"]}) + b"\n"
        for e in entry["records"]
    )
    if entry.get("collateral") is not None:
        # The documents the sandbox API captured: the label names their canonical sha256, which
        # the reader checks (client 0.3.9, R1). The fixtures' documents are placeholders.
        out[prefix + "collateral/collateral.json"] = _json(written_collateral(entry["collateral"]))
        out[prefix + "collateral/documents.json"] = _json(
            {"label": "fetched by sandbox-api at admission", "documents": DOCUMENTS}
        )
    out[prefix + "attestation.json"] = _json(
        attestation_view(sandbox_id, session, signature, verdict=verdict, pin_set=pin_set)
    )


def members(
    view: dict[str, Any],
    *,
    pin_set: bytes = PIN_SET,
    verdicts: dict[str, str] | None = None,
    stated: Callable[[dict[str, Any]], None] | None = None,
    edit: Callable[[dict[str, bytes]], None] | None = None,
    latched: bool = False,
) -> dict[str, bytes]:
    """The export's members for ``view``. ``verdicts`` overrides a TD's attestation verdict
    (default ``pass``; the runner's follows ``admitted``); ``stated`` edits ``bundle.json``
    before it is written; ``edit`` changes members before ``bundle.json`` lists them (the
    sandbox API writing something else); a test that alters a member after that is tampering.
    ``latched`` writes the run as the sandbox API exports it after latching an evidence failure
    on its runner TD (the API's ``crosscheck.view_of`` admits the runner only without one, and
    its ``bundle.build_members`` states the evaluation of that view): the report and flags are
    the shared evaluator's with the runner not admitted, while the runner's attestation view
    keeps the verdict it was admitted with and no signed member changes."""
    verdicts = verdicts or {}
    stated_view = dict(view, runner=dict(view["runner"], admitted=False)) if latched else view
    out: dict[str, bytes] = {}
    if view.get("spec") is not None:
        out["request/spec.json"] = _json(view["spec"])
    manifest = view.get("manifest")
    if manifest is not None:
        out["run/manifest.json"] = _json(manifest)
    out["run/view.json"] = _json({"id": view["run_id"], "stopped": (manifest or {}).get("stopped")})
    for trial_id, claim in (view.get("claims") or {}).items():
        out[f"run/trials/{trial_id}/claim.json"] = _json(claim)
    for trial_id, result in (view.get("results") or {}).items():
        out[f"run/trials/{trial_id}/result.json"] = _json(result)
    report = ss.crosscheck(stated_view)
    flags = ss.evidence_flags(stated_view)
    out["run/crosscheck.json"] = _json(report)
    runner = view["runner"]
    _td(
        out,
        runner["sandbox_id"],
        runner,
        verdict=verdicts.get(runner["sandbox_id"], "pass" if runner.get("admitted") else "fail"),
        pin_set=pin_set,
    )
    without = []
    for sandbox_id, entry in (view.get("sandboxes") or {}).items():
        if entry.get("session") is None:
            without.append({"sandbox_id": sandbox_id, "reason": "start_not_acknowledged"})
            without[-1].update(entry.get("row") or {})
            continue
        _td(out, sandbox_id, entry, verdict=verdicts.get(sandbox_id, "pass"), pin_set=pin_set)
    # The sandbox API's ``pins/pin-set.json``: the pin set the TDs were admitted under.
    out["pins/pin-set.json"] = pin_set
    for digest, text in (view.get("bodies") or {}).items():
        out[f"bodies/{digest}"] = base64.b64decode(text)
    for digest, record in (view.get("builds") or {}).items():
        out[f"builds/{digest}.json"] = _json(record)
    for import_id, row in (view.get("imports") or {}).items():
        out[f"imports/{import_id}.json"] = _json(row)
    if edit is not None:
        edit(out)
    entries = runner["records"]
    last = entries[-1] if entries else None
    bundle = {
        "schema": "chutes.sandbox-evidence-bundle.v1",
        "run_id": view["run_id"],
        "client_nonce": (view.get("spec") or {}).get("client_nonce"),
        "created_at": "2026-10-08T13:00:00Z",
        "producer": {"component": "sandbox-api", "commit": "f" * 40},
        "files": [
            {"path": path, "sha256": sha256(data), "bytes": len(data)}
            for path, data in sorted(out.items())
        ],
        "required": sorted(p for p in out if p.startswith(("request/", "run/manifest"))),
        "digest_only": [],
        "missing": flags["missing"],
        "tds_without_transcript": without,
        "body_refs": list(view.get("body_refs") or []),
        "completeness": {
            "execution_evidence_complete": flags["execution_evidence_complete"],
            "complete": flags["execution_evidence_complete"] and not flags["missing"],
            "public_artifacts_available": False,
            "redacted": False,
        },
        "trials": flags["trials"],
        "terminal": {
            "runner_sandbox_id": runner["sandbox_id"],
            "close_seq": last["record"]["seq"] if last else None,
            "chain_sha256": ss.record_link(last["record"], last["signature"]) if last else None,
        },
    }
    if stated is not None:
        stated(bundle)
    out["bundle.json"] = _json(bundle)
    return out


def tar(files: dict[str, bytes]) -> bytes:
    """POSIX ustar: sorted members, mtime 0, uid and gid 0, no compression."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path in sorted(files):
            info = tarfile.TarInfo(path)
            info.size = len(files[path])
            info.mtime = 0
            archive.addfile(info, io.BytesIO(files[path]))
    return buffer.getvalue()


def export(view: dict[str, Any], **options: Any) -> bytes:
    return tar(members(view, **options))


def write(directory: Path, data: bytes) -> str:
    """``<directory>/<sha256>.tar`` (the generator's ``--bundles`` layout); returns the sha."""
    digest = sha256(data)
    (directory / f"{digest}.tar").write_bytes(data)
    return digest


def runner_record(fixture_id: str) -> dict[str, Any]:
    """The runner build record (the fields the seeding tool reads) whose canonical sha256 the
    fixture's runner session, spec and manifest name."""
    return copy.deepcopy(
        json.loads((SEED_RUNS / f"{fixture_id}.json").read_text())["runner_record"]
    )
