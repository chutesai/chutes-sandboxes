"""Your own images from the command line.

    python -m chutes_sandboxes.images upload ARCHIVE [--resume UPLOAD_ID]
    python -m chutes_sandboxes.images import REFERENCE
    python -m chutes_sandboxes.images status JOB_ID
    python -m chutes_sandboxes.images list
    python -m chutes_sandboxes.images delete IMPORT_ID

``upload`` sends an OCI image-layout archive (for the format and how to write one, see "Bring
your own image" in the Integrate guide); ``import`` names a public Docker Hub or GHCR image. Both
follow the import job until it ends and print the usable reference,
``sandbox/<repository>@sha256:<digest>``, alone on standard output. ``status`` prints a job's
reference once it is admitted. ``list`` prints one image per line: import id, visibility,
reference and the name it was imported by. Progress and errors go to standard error; an interrupted
upload names the command that resumes it in its session (only the parts the session has not received
are sent). The URL and bearer come from ``CHUTES_SANDBOX_URL`` and ``CHUTES_SANDBOX_TOKEN`` (else
``CHUTES_VMS_API_KEY``), else from vms.chutes.ai and the key saved on this computer.

Exit status: 0 done, 1 refused or failed, 2 a usage or configuration error.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from typing import Any

from chutes_sandboxes import hints
from chutes_sandboxes.client import (
    IMAGE_POLL_SECONDS,
    ApiError,
    ImageJobFailed,
    SandboxClient,
    TransportFailure,
    UploadInterrupted,
)
from chutes_sandboxes.credentials import BearerUnavailable

PROG = "python -m chutes_sandboxes.images"
# Where the archive's format and the ways to write one are described.
GUIDE = 'see "Bring your own image" in the Integrate guide'
# How often a waiting command reads its job (tests set it to 0).
POLL_SECONDS = IMAGE_POLL_SECONDS


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=PROG,
        description="Bring your own image: upload an OCI image-layout archive, or import a public "
        "Docker Hub or GHCR image, and print the reference a sandbox can use. For the archive's "
        f"format and how to write one, {GUIDE}.",
    )
    sub = ap.add_subparsers(dest="command", required=True)
    upload = sub.add_parser(
        "upload",
        help="upload an OCI image-layout archive",
        description=f"Upload an OCI image-layout archive and print its reference ({GUIDE}).",
    )
    upload.add_argument("archive")
    upload.add_argument("--resume", metavar="UPLOAD_ID", help="continue this upload session")
    sub.add_parser("import", help="import a public Docker Hub or GHCR image").add_argument(
        "reference"
    )
    sub.add_parser("status", help="an import job's state").add_argument("job_id")
    sub.add_parser("list", help="the images you can use")
    sub.add_parser("delete", help="delete one of your images").add_argument("import_id")
    return ap


def _say(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def _progress(job: dict[str, Any]) -> str:
    progress = job.get("progress")
    if not isinstance(progress, dict):
        progress = {}
    done, total = progress.get("bytes_done"), progress.get("bytes_total")
    if isinstance(done, int) and isinstance(total, int) and total > 0:
        return f"{job['state']} ({done}/{total} bytes)"
    return str(job["state"])


async def _follow(client: SandboxClient, job: dict[str, Any]) -> str:
    """Wait for the job, reporting each change of state or progress; return its reference."""
    _say(f"import job {job['id']}: {_progress(job)}")
    last = [_progress(job)]

    def update(view: dict[str, Any]) -> None:
        line = _progress(view)
        if line != last[0]:
            last[0] = line
            _say(f"import job {view['id']}: {line}")

    admitted = await client.wait_image(job["id"], poll_seconds=POLL_SECONDS, on_update=update)
    return str(admitted["reference"])


async def _run(args: argparse.Namespace) -> int:
    async with SandboxClient() as client:
        try:
            await _command(args, client)
        except ApiError as exc:
            if exc.status == 401:
                exc.message = hints.refused(exc, client)
            raise
    return 0


async def _command(args: argparse.Namespace, client: SandboxClient) -> None:
    if args.command == "upload":
        job = await client.upload_image(args.archive, upload_id=args.resume)
        print(await _follow(client, job))
    elif args.command == "import":
        print(await _follow(client, await client.import_image(args.reference)))
    elif args.command == "status":
        job = await client.image_job(args.job_id)
        _say(f"import job {job['id']}: {_progress(job)}")
        if job["state"] == "failed":
            raise ImageJobFailed(job)
        if job["state"] == "admitted":
            print(job.get("reference") or "")
    elif args.command == "list":
        for row in await client.list_images():
            reference = f"{row.get('repository')}@{row.get('manifest_digest')}"
            cells = (row.get("visibility"), reference, row.get("source_reference"))
            print(row.get("import_id", "-"), *(cell or "-" for cell in cells), sep="\t")
    else:
        await client.delete_image(args.import_id)
        _say(f"deleted {args.import_id}")


def main(argv: list[str] | None = None) -> int:
    ap = _parser()
    args = ap.parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except UploadInterrupted as exc:
        _say(str(exc))
        _say(f"resume with: {PROG} upload {args.archive} --resume {exc.upload_id}")
    except ImageJobFailed as exc:
        _say(f"import failed: {exc.error_code}" + (f": {exc.message}" if exc.message else ""))
    except ApiError as exc:
        _say(f"refused: {exc.error_code}" + (f": {exc.message}" if exc.message else ""))
    except (TransportFailure, TimeoutError, OSError) as exc:
        _say(f"failed: {exc}")
    except (BearerUnavailable, ValueError) as exc:
        _say(f"{PROG}: {exc}")
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
