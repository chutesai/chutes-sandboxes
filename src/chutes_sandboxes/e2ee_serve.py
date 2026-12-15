"""``python -m chutes_sandboxes.e2ee serve``: the local E2EE gateway for one Chutes TEE model
(``chutes_sandboxes.e2ee_gateway``'s docstring says what it checks and records). The
``chutes_sandboxes.e2ee`` package's ``__main__`` hands over to ``main`` here: that package opens no
connection, logs nothing and prints nothing, and the gateway does all three.

    python -m chutes_sandboxes.e2ee serve --model MODEL --key-file PATH [--record DIR]
        [--host 127.0.0.1] [--port 0] [--max-instances N] [--collateral-source SOURCE]
        [--api-base URL] [--e2e-base URL] [--timeout SECONDS] [--dry-run]

It prepares (the model's TEE flag and ``chute_id``, Chutes' measurement list, the chute's
evidence, the instance listing, Intel's collateral and NVIDIA's verdict on each instance's GPUs,
I1-I7), printing one line per step, then prints ``serving: <base URL>`` and answers OpenAI chat
completions on loopback until it is interrupted (SIGINT or SIGTERM). Point an agent at the base
URL (for example Harbor's Terminus-2 with ``--ak api_base=<base URL>`` and the model
``openai/MODEL``), or let ``chutes_sandboxes.harbor:ChutesE2EEPlugin`` start a gateway itself.

The key comes from the file ``--key-file`` names, never from the command line or the
environment; it is sent only as the ``Authorization`` header of Chutes' keyed routes (the
instance listing, an instance's own evidence, ``/e2e/invoke``) and is never printed, logged or
recorded. ``--record DIR`` (a new or empty directory; default ``./chutes-e2ee-<UTC time>``) holds
``chutes-model-attestation.jsonl`` and ``bodies/``. ``--dry-run`` prints the steps and URLs and
sends, writes and reads nothing.

Exit status: 0 after a clean stop, 1 when prepare admitted no instance (nothing was served), 2 for
a usage or configuration error (among them a key on the command line, a host that is not
loopback, or the e2ee extra missing).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import signal
import sys
from collections.abc import Callable
from pathlib import Path

from chutes_sandboxes import e2ee_gateway as gw
from chutes_sandboxes import models, models_e2ee
from chutes_sandboxes.e2ee import nras

PROG = "python -m chutes_sandboxes.e2ee"


def _port(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a port: {text!r}") from None
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError(f"must be 0 to 65535: {text!r}")
    return value


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=PROG,
        allow_abbrev=False,
        description="The local E2EE gateway: OpenAI chat completions on loopback, each call "
        "end-to-end encrypted to a Chutes TEE instance this process attested, with your key.",
    )
    sub = ap.add_subparsers(dest="command", required=True)
    serve = sub.add_parser(
        "serve",
        allow_abbrev=False,
        help="serve one Chutes TEE model on loopback",
        description="Prepare (attest the model's instances), then serve OpenAI chat completions "
        "on loopback until interrupted. The key is read from --key-file only.",
    )
    serve.add_argument("--model", required=True, help="the Chutes TEE model id")
    serve.add_argument(
        "--key-file",
        metavar="PATH",
        help="the file holding your Chutes API key (required; never printed)",
    )
    serve.add_argument(
        "--record",
        metavar="DIR",
        help="the record directory (new or empty; default ./chutes-e2ee-<UTC time>)",
    )
    serve.add_argument(
        "--host", default="127.0.0.1", help="a loopback address to listen on (default 127.0.0.1)"
    )
    serve.add_argument(
        "--port", type=_port, default=0, help="the port (default 0: any free port, printed)"
    )
    serve.add_argument(
        "--max-instances",
        type=models._instances,
        default=gw.DEFAULT_MAX_INSTANCES,
        help=f"instances checked at prepare (default {gw.DEFAULT_MAX_INSTANCES}, as the hosted "
        "runner)",
    )
    serve.add_argument(
        "--collateral-source",
        type=models._collateral_source,
        default=gw.DEFAULT_COLLATERAL_SOURCE,
        help="Intel DCAP collateral: intel-pcs (default), phala-pccs or an https:// PCCS URL",
    )
    serve.add_argument(
        "--api-base",
        type=models._api_base,
        default=gw.DEFAULT_API_BASE,
        help=f"the inference API whose /models is Chutes' model list (default "
        f"{gw.DEFAULT_API_BASE})",
    )
    serve.add_argument(
        "--e2e-base",
        type=models._api_base,
        default=gw.DEFAULT_E2E_BASE,
        help=f"the Chutes API for the measurements, evidence, listing and invoke (default "
        f"{gw.DEFAULT_E2E_BASE})",
    )
    serve.add_argument(
        "--timeout",
        type=models._seconds,
        default=gw.DEFAULT_TIMEOUT,
        help=f"seconds each attestation call waits (default {gw.DEFAULT_TIMEOUT:g})",
    )
    serve.add_argument(
        "--dry-run",
        action="store_true",
        help="print the steps and URLs; send nothing, write nothing, read no key",
    )
    return ap


def _record_dir(args: argparse.Namespace, now: dt.datetime) -> Path:
    if args.record:
        return Path(args.record)
    return Path(f"chutes-e2ee-{now.strftime('%Y%m%dT%H%M%SZ')}")


def dry_run_lines(args: argparse.Namespace) -> list[str]:
    """The steps and URLs of ``serve``, with nothing sent, written or read."""
    e2e = args.e2e_base
    return [
        "dry-run: nothing is sent, no file is written and the key file is not read",
        f"step 1 model: GET {args.api_base}/models (no key): {args.model}'s chute_id and "
        "confidential_compute (a model that is not a Chutes TEE model stops here)",
        f"step 2 measurements: GET {e2e}/servers/tee/measurements (no key): Chutes' list, "
        "recorded with its sha256",
        f"step 3 evidence: GET {e2e}/chutes/<chute_id>/evidence?nonce=<64 hex, random> (no key)",
        f"step 4 instances: GET {e2e}/e2e/instances/<chute_id> (key)",
        f"step 5 collateral and gpu: for up to {args.max_instances} listed instances, Intel DCAP "
        f"collateral from {args.collateral_source}, and POST {nras.NRAS_ATTEST_URL} (no key)",
        f"step 6 gpu keys: GET {nras.NRAS_JWKS_URL} (no key), after the answers",
        "step 7 checks: I1-I7 for each instance; none passing stops here (nothing is served)",
        f"serve: http://{args.host}:<port>/g/<token>/v1 on loopback; each call POST "
        f"{e2e}/e2e/invoke (key), encrypted to an admitted instance, its reply decrypted (I8)",
        f"record: {args.record or './chutes-e2ee-<UTC time>'} (chutes-model-attestation.jsonl, "
        "bodies/; never the key)",
        f"key file: {args.key_file} (not read)",
    ]


async def serve(
    options: gw.GatewayOptions,
    key: models_e2ee.ApiKey,
    dependencies: models_e2ee.Deps,
    host: str,
    port: int,
    *,
    stop: asyncio.Event | None = None,
    out: Callable[[str], None] = print,
) -> int:
    """Prepare, serve until ``stop`` is set (or SIGINT or SIGTERM), close. 1 when prepare
    admitted no instance."""
    gateway = gw.Gateway(options, key, dependencies, emit=lambda line: out(str(line)))
    try:
        try:
            await gateway.prepare()
        except gw.GatewayRefused as exc:
            out(f"serving: no: {exc.code}: {exc.message}")
            return 1
        url = await gateway.start(host, port)
        out(f"serving: {url} (model {options.model}; record {gateway.record.directory})")
        event = stop or asyncio.Event()
        if stop is None:
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                with contextlib.suppress(NotImplementedError, RuntimeError):
                    loop.add_signal_handler(sig, event.set)
        await event.wait()
    finally:
        await gateway.close()
    out(
        f"stopped: {gateway.calls} calls, {len(gateway.latched)} trials latched; record "
        f"{gateway.record.path}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    position = models_e2ee.key_on_command_line(raw)
    if position is not None:
        print(
            f"{PROG}: refused: argument {position} looks like an API key or names a key option; "
            "a key is never taken from the command line: put it in a file and pass --key-file",
            file=sys.stderr,
            flush=True,
        )
        return 2
    ap = _parser()
    args = ap.parse_args(raw)
    if not args.model.strip():
        ap.error("the model id is empty")
    if not args.key_file:
        ap.error("serve needs --key-file PATH (the key is never taken from the command line)")
    try:
        gw.check_loopback(args.host)
    except gw.GatewayConfigError as exc:
        ap.error(str(exc))
    if args.dry_run:
        for line in dry_run_lines(args):
            print(line, flush=True)
        return 0
    try:
        from chutes_sandboxes.trust import MissingExtra

        key = models_e2ee.read_key_file(args.key_file)
        try:
            dependencies = models_e2ee.deps()
        except MissingExtra as exc:
            raise gw.GatewayConfigError(
                f"the gateway needs the e2ee extra ({models_e2ee.E2EE_EXTRA}, with the "
                f"chutes-attest wheel your site serves): {exc}"
            ) from None
        options = gw.GatewayOptions(
            model=args.model,
            record_dir=_record_dir(args, dt.datetime.now(dt.UTC)),
            api_base=args.api_base,
            e2e_base=args.e2e_base,
            collateral_source=args.collateral_source,
            max_instances=args.max_instances,
            timeout=args.timeout,
        )

        def out(text: str) -> None:
            print(text, flush=True)

        return asyncio.run(serve(options, key, dependencies, args.host, args.port, out=out))
    except (models_e2ee.E2EECheckError, gw.GatewayConfigError) as exc:
        print(f"{PROG}: {exc}", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
