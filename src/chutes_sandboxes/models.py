"""Check a Chutes model before a Harbor or verifiers run uses it.

    python -m chutes_sandboxes.models check MODEL [--api-base URL] [--timeout SECONDS] [--no-call]
    python -m chutes_sandboxes.models check MODEL --e2ee --key-file PATH [--save DIR]
        [--evidence-route chute|instance] [--collateral-source SOURCE] [--max-instances N]
        [--probe] [--allow-unattested-call] [--e2e-base URL] [--no-call]
    ... [--dry-run]

Two checks, one line each on standard output, in seconds rather than after an agent's retries:

- ``listing``: the site's ``GET /v1/models`` lists MODEL (the models a hosted run can name);
  otherwise the line says it is not listed and names close matches. The URL and bearer come from
  ``CHUTES_SANDBOX_URL`` and ``CHUTES_SANDBOX_TOKEN`` (else ``CHUTES_VMS_API_KEY``), else from
  vms.chutes.ai and the key saved on this computer, as ``SandboxClient`` reads them; without a
  bearer the check is skipped.
- ``endpoint``: one chat completion (the message "ok", ``max_tokens`` 1) sent to
  ``--api-base`` (default ``https://llm.chutes.ai/v1``) with the key litellm 1.103.4 reads for
  that API base: ``CHUTES_API_KEY``, else ``OPENAI_API_KEY``. The line gives the HTTP status, its
  meaning and the latency, and names the variable the key came from. With neither set it reports
  "no key". ``--no-call`` skips it. It is sent once, never again.

  For a Chutes API base (a ``chutes.ai`` host) the call is plaintext only for a model that is not
  a Chutes TEE model, and its line says "not attested". Before sending, the check reads Chutes'
  model list (``GET <api base>/models``, no key). A TEE model (``confidential_compute`` true, or an
  id ending in ``-TEE``), a model the list does not carry, or a list that cannot be read is
  refused in plaintext: check a TEE model with ``--e2ee``. ``CHUTES_SANDBOX_MODEL_E2EE=off`` sends
  the plaintext call anyway, labelled "not attested".

``--e2ee`` replaces the endpoint check by the attested, end-to-end encrypted check of
``chutes_sandboxes.models_e2ee`` (its docstring lists the steps): the model's TEE flag and
``chute_id``, Chutes' measurement list, the instance listing, the instances' evidence (the
chute's, one keyless call under a fresh nonce, by default), NVIDIA's verdict on each instance's
GPUs (asked of NVIDIA's NRAS and checked in this process) and checks I1-I7, one encrypted call
and its decrypted reply (I8). Its key comes from
the file ``--key-file`` names; a key on the command line is refused and the environment's key
variables are not read for it. ``--save DIR`` writes every response body for fixtures.

``--dry-run`` prints the exact URLs and steps and sends nothing and writes nothing.

``--timeout`` (default 30 s) bounds each check. No key or token is ever printed or logged.

Exit status: 0 when every check that ran passed, 1 when one failed, 2 a usage or configuration
error.
"""

from __future__ import annotations

import argparse
import asyncio
import difflib
import math
import os
import re
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from chutes_sandboxes import models_e2ee
from chutes_sandboxes.client import (
    ApiError,
    SandboxClient,
    TransportFailure,
    default_transport,
)
from chutes_sandboxes.credentials import (
    HOLDER,
    SITE_API_URL,
    URL_ENV,
    default_address,
    environ_bearer,
    no_key,
    saved_key,
)
from chutes_sandboxes.e2ee import E2EEError
from chutes_sandboxes.e2ee.listing import TEE_SUFFIX, attestation_required, model_entry
from chutes_sandboxes.models_e2ee import Line

PROG = "python -m chutes_sandboxes.models"
DEFAULT_API_BASE = "https://llm.chutes.ai/v1"
DEFAULT_TIMEOUT = 30.0
# litellm 1.103.4 for api_base https://llm.chutes.ai/v1: the "chutes" provider's key
# (CHUTES_API_KEY), else OPENAI_API_KEY; an empty value counts as unset.
KEY_ENVS = ("CHUTES_API_KEY", "OPENAI_API_KEY")
# A key goes in an Authorization header: printable ASCII without spaces. Checked before sending,
# so no header error can quote it.
KEY_GRAMMAR = re.compile(r"^[\x21-\x7E]+$")
PROBE_MESSAGE = "ok"
OK, FAIL, SKIPPED = "ok", "fail", "skipped"
# The explicit opt-out that lets a Chutes TEE model be called in plaintext, labelled
# "not attested".
E2EE_ENV = "CHUTES_SANDBOX_MODEL_E2EE"
E2EE_OFF = "off"
MAX_MODEL_LIST_BYTES = 16 * 1024 * 1024
# Options that only the E2EE check reads.
E2EE_ONLY = (
    "key_file",
    "save",
    "evidence_route",
    "probe",
    "allow_unattested_call",
    "e2e_base",
    "max_instances",
    "collateral_source",
)

__all__ = ["DEFAULT_API_BASE", "KEY_ENVS", "Line", "PROG", "main"]


def _seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number of seconds: {text!r}") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"must be more than 0 seconds: {text!r}")
    return value


def _api_base(text: str) -> str:
    try:
        url: httpx.URL | None = httpx.URL(text)
    except httpx.InvalidURL:
        url = None
    if url is None or url.scheme not in ("https", "http") or not url.host:
        raise argparse.ArgumentTypeError(f"not an http(s) URL: {text!r}")
    return text.rstrip("/")


def _instances(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {text!r}") from None
    if not 1 <= value <= 64:
        raise argparse.ArgumentTypeError(f"must be 1 to 64: {text!r}")
    return value


def _collateral_source(text: str) -> str:
    if text in ("intel-pcs", "phala-pccs"):
        return text
    try:
        url = httpx.URL(text)
    except httpx.InvalidURL:
        url = None
    if url is None or url.scheme != "https" or not url.host or url.query or url.userinfo:
        raise argparse.ArgumentTypeError(f"intel-pcs, phala-pccs or an https:// PCCS URL: {text!r}")
    return text


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=PROG,
        allow_abbrev=False,
        description="Check a Chutes model before a run uses it: whether the site lists it, and "
        "whether one minimal call with your key answers (for a Chutes TEE model: end-to-end "
        "encrypted to an instance whose attestation this client checked, with --e2ee).",
    )
    sub = ap.add_subparsers(dest="command", required=True)
    check = sub.add_parser(
        "check",
        allow_abbrev=False,
        help="check one model id",
        description="Check that the site lists MODEL (with CHUTES_SANDBOX_TOKEN, "
        "CHUTES_VMS_API_KEY or your saved key; skipped without one), then send one chat "
        "completion of one output token with CHUTES_API_KEY, else OPENAI_API_KEY (a Chutes TEE "
        f"model is refused in plaintext unless {E2EE_ENV}={E2EE_OFF}; use --e2ee). One line per "
        "check; exit 0 "
        "only when every check that ran passed.",
    )
    check.add_argument("model", help="the model id, as a run names it")
    check.add_argument(
        "--api-base",
        type=_api_base,
        default=DEFAULT_API_BASE,
        help=f"the inference API base (default {DEFAULT_API_BASE}); its /models is Chutes' "
        "model list",
    )
    check.add_argument(
        "--timeout",
        type=_seconds,
        default=DEFAULT_TIMEOUT,
        help=f"seconds each check waits for its answer (default {DEFAULT_TIMEOUT:g}; with "
        f"--e2ee, evidence waits at least {models_e2ee.EVIDENCE_TIMEOUT_FLOOR:g} s and the "
        f"encrypted call at least {models_e2ee.CHAT_TIMEOUT_FLOOR:g} s)",
    )
    check.add_argument(
        "--no-call", action="store_true", help="skip the endpoint check (with --e2ee: the call)"
    )
    check.add_argument(
        "--dry-run",
        action="store_true",
        help="print the exact URLs and steps; send nothing, write nothing",
    )
    e2ee = check.add_argument_group(
        "attested end-to-end encryption (Chutes TEE models)",
        "The key is read from --key-file only; a key on the command line is refused.",
    )
    e2ee.add_argument(
        "--e2ee",
        action="store_true",
        help="check the model's instance attestation (I1-I7) and send the call end-to-end "
        "encrypted to an instance that passed, decrypting its reply (I8)",
    )
    e2ee.add_argument(
        "--key-file",
        metavar="PATH",
        help="the file holding your Chutes API key (required with --e2ee; never printed)",
    )
    e2ee.add_argument(
        "--save",
        metavar="DIR",
        help="write every response body, the decrypted reply and the verdicts to DIR (a new "
        "or empty directory) with index.json; never the key or an Authorization header",
    )
    e2ee.add_argument(
        "--evidence-route",
        choices=models_e2ee.EVIDENCE_ROUTES,
        default=models_e2ee.DEFAULT_EVIDENCE_ROUTE,
        help="chute (default): the chute's evidence, every instance's in one call without a key; "
        "instance: each instance's own evidence route (the key, one call per instance)",
    )
    e2ee.add_argument(
        "--collateral-source",
        type=_collateral_source,
        default=models_e2ee.DEFAULT_COLLATERAL_SOURCE,
        help="where Intel's DCAP collateral comes from: intel-pcs (default), phala-pccs or an "
        "https:// PCCS URL",
    )
    e2ee.add_argument(
        "--max-instances",
        type=_instances,
        default=models_e2ee.DEFAULT_MAX_INSTANCES,
        help="check at most N listed instances (default "
        f"{models_e2ee.DEFAULT_MAX_INSTANCES}, all that Chutes lists)",
    )
    e2ee.add_argument(
        "--e2e-base",
        type=_api_base,
        default=models_e2ee.DEFAULT_E2E_BASE,
        help=f"the Chutes API for listings, evidence and invoke (default "
        f"{models_e2ee.DEFAULT_E2E_BASE})",
    )
    e2ee.add_argument(
        "--probe",
        action="store_true",
        help="after the check, ask the questions the E2EE probe settles (llm.chutes.ai routes, "
        "chute-wide evidence, evidence schema=2); informational lines only",
    )
    e2ee.add_argument(
        "--allow-unattested-call",
        action="store_true",
        help="when no instance passes, still send the one encrypted call to a listed instance, "
        "labelled NOT ATTESTED (the exit status stays 1)",
    )
    return ap


def close_matches(model: str, ids: Sequence[str], limit: int = 3) -> list[str]:
    """Listed ids that ``model`` may have meant: the same id in another case, the same name under
    another owner, then the nearest spellings."""
    folded = model.casefold()
    name = folded.rsplit("/", 1)[-1]
    by_folded: dict[str, str] = {}
    for listed in ids:
        by_folded.setdefault(listed.casefold(), listed)
    found = [i for i in ids if i.casefold() == folded]
    found += [i for i in ids if i.casefold().rsplit("/", 1)[-1] == name and i not in found]
    for near in difflib.get_close_matches(folded, list(by_folded), n=limit, cutoff=0.6):
        if by_folded[near] not in found:
            found.append(by_folded[near])
    return found[:limit]


def _listed_ids(listing: Any) -> list[str] | None:
    models = listing.get("models") if isinstance(listing, dict) else None
    if not isinstance(models, list):
        return None
    ids = [m.get("id") for m in models if isinstance(m, dict)]
    return [i for i in ids if isinstance(i, str)]


async def check_listing(model: str, timeout: float, environ: Mapping[str, str]) -> Line:
    """``GET /v1/models`` through ``SandboxClient``. A malformed token, or another setting the
    client refuses, raises (a configuration error)."""
    async with SandboxClient(timeout=timeout, environ=environ) as client:
        if not _has_bearer(client.base_url, environ):
            return Line("listing", SKIPPED, no_key(client.base_url))
        try:
            async with asyncio.timeout(timeout):
                listing = await client.models()
        except ApiError as exc:
            message = f": {exc.message}" if exc.message else ""
            return Line("listing", FAIL, f"refused ({exc.status} {exc.error_code}{message})")
        except TimeoutError:
            return Line("listing", FAIL, f"the site did not answer within {timeout:g} s")
        except (TransportFailure, OSError) as exc:
            return Line("listing", FAIL, f"no usable answer from the site ({exc})")
    ids = _listed_ids(listing)
    if ids is None:
        return Line("listing", FAIL, "the site's model list could not be read")
    if model in ids:
        return Line("listing", OK, f"{model} is one of the site's {len(ids)} models")
    near = close_matches(model, ids)
    hint = f"; close matches: {', '.join(near)}" if near else "; no close match"
    return Line("listing", FAIL, f"{model} is not listed{hint}")


def model_key(environ: Mapping[str, str]) -> tuple[str, str] | None:
    """The variable the key comes from and its value, in litellm's order; ``None`` without one."""
    for name in KEY_ENVS:
        value = environ.get(name)
        if value:
            return name, value
    return None


def status_meaning(status: int) -> str:
    """One line on what an inference API status means for a run."""
    if 200 <= status < 300:
        return "the key and the model work"
    if status in (401, 403):
        return "the key was refused"
    if status in (400, 404):
        return "the model was refused; check its name"
    if status == 429:
        return "rate limited"
    if status >= 500:
        return "provider error"
    return "unexpected status"


def is_chutes_base(api_base: str) -> bool:
    """Whether ``api_base`` is a Chutes inference API (a ``chutes.ai`` host)."""
    host = httpx.URL(api_base).host.lower()
    return host == "chutes.ai" or host.endswith(".chutes.ai")


def e2ee_opted_out(environ: Mapping[str, str]) -> bool:
    return environ.get(E2EE_ENV) == E2EE_OFF


async def plaintext_allowed(
    http: httpx.AsyncClient, model: str, api_base: str, timeout: float
) -> tuple[bool, str]:
    """Whether a plaintext call to ``model`` at the Chutes API base may go: only
    for a model Chutes' list carries without confidential compute. The reason, either way."""
    refuse_tee = (
        f"; a plaintext call is refused: check it with --e2ee --key-file PATH (attested), or set "
        f"{E2EE_ENV}={E2EE_OFF} to send it in plaintext (not attested)"
    )
    if model.endswith(TEE_SUFFIX):
        return False, f"{model} ends in {TEE_SUFFIX}, a Chutes TEE model{refuse_tee}"
    url = f"{api_base}/models"
    refuse_unknown = (
        f"; no call was sent ({E2EE_ENV}={E2EE_OFF} sends it in plaintext anyway, not attested)"
    )
    try:
        async with asyncio.timeout(timeout):
            response = await http.get(url, headers={"Accept": "application/json"})
            body = response.content
    except (TimeoutError, httpx.TimeoutException):
        return False, (
            f"Chutes' model list ({url}) did not answer within {timeout:g} s, so whether {model} "
            f"is a TEE model is unknown{refuse_unknown}"
        )
    except httpx.HTTPError as exc:
        return False, (
            f"Chutes' model list ({url}) gave no answer ({type(exc).__name__}), so whether "
            f"{model} is a TEE model is unknown{refuse_unknown}"
        )
    if response.status_code != 200 or len(body) > MAX_MODEL_LIST_BYTES:
        return False, (
            f"Chutes' model list ({url}) answered HTTP {response.status_code}, so whether "
            f"{model} is a TEE model is unknown{refuse_unknown}"
        )
    try:
        entry = model_entry(body, model)
    except E2EEError as exc:
        if exc.code != "model_unlisted":
            return False, f"Chutes' model list ({url}) was refused ({exc.code}){refuse_unknown}"
        ids = _chutes_ids(body)
        near = close_matches(model, ids)
        hint = f"; close matches: {', '.join(near)}" if near else ""
        return False, f"{model} is not in Chutes' model list ({url}){hint}{refuse_unknown}"
    try:
        tee = attestation_required(entry)
    except E2EEError as exc:
        return False, f"{model}: {exc} ({exc.code}){refuse_tee}"
    if tee:
        return False, f"{model} is a Chutes TEE model (confidential_compute true){refuse_tee}"
    return True, "not attested (Chutes lists it without confidential compute)"


def _chutes_ids(body: bytes) -> list[str]:
    import json

    try:
        data = json.loads(body.decode("utf-8")).get("data")
    except (UnicodeDecodeError, ValueError, AttributeError, RecursionError):
        return []
    if not isinstance(data, list):
        return []
    return [e["id"] for e in data if isinstance(e, dict) and isinstance(e.get("id"), str)]


async def check_endpoint(
    model: str, api_base: str, timeout: float, environ: Mapping[str, str]
) -> Line:
    """One ``POST <api_base>/chat/completions`` of one output token, never sent again. For a
    Chutes API base, only for a model that may be called in plaintext (``plaintext_allowed``)."""
    found = model_key(environ)
    if found is None:
        return Line("endpoint", FAIL, f"no key (set {' or '.join(KEY_ENVS)})")
    name, key = found
    source = f"key from {name}"
    if not KEY_GRAMMAR.match(key):
        return Line("endpoint", FAIL, f"the key in {name} has spaces or non-ASCII characters")
    body = {
        "model": model,
        "messages": [{"role": "user", "content": PROBE_MESSAGE}],
        "max_tokens": 1,
    }
    headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    async with httpx.AsyncClient(
        transport=default_transport(), timeout=httpx.Timeout(timeout), follow_redirects=False
    ) as http:
        label = ""
        if is_chutes_base(api_base):
            if e2ee_opted_out(environ):
                label = f"; not attested ({E2EE_ENV}={E2EE_OFF})"
            else:
                allowed, reason = await plaintext_allowed(http, model, api_base, timeout)
                if not allowed:
                    return Line("endpoint", FAIL, reason)
                label = f"; {reason}"
        started = time.monotonic()
        try:
            async with asyncio.timeout(timeout):
                response = await http.post(
                    f"{api_base}/chat/completions", json=body, headers=headers
                )
        except (TimeoutError, httpx.TimeoutException):
            return Line("endpoint", FAIL, f"no answer within {timeout:g} s, {source}{label}")
        except httpx.HTTPError as exc:
            return Line("endpoint", FAIL, f"no answer ({type(exc).__name__}), {source}{label}")
        latency = time.monotonic() - started
    status = response.status_code
    outcome = OK if 200 <= status < 300 else FAIL
    detail = f"HTTP {status} ({status_meaning(status)}) in {latency:.2f} s, {source}{label}"
    return Line("endpoint", outcome, detail)


def _has_bearer(site: str, environ: Mapping[str, str]) -> bool:
    return bool(HOLDER.token() or environ_bearer(environ) or saved_key(site))


def _site(environ: Mapping[str, str]) -> str | None:
    """The address ``check_listing`` asks; ``None`` without a bearer for it. Another site's
    credential without an address raises, as the check does."""
    site = environ.get(URL_ENV) or default_address(HOLDER.token() or environ_bearer(environ))
    if not site:
        raise ValueError(f"set {URL_ENV} or pass base_url")
    return site.rstrip("/") if _has_bearer(site, environ) else None


def dry_run_plaintext(args: argparse.Namespace, environ: Mapping[str, str]) -> list[str]:
    """The exact URLs and steps of the plaintext check, with nothing sent."""
    site = _site(environ)
    found = model_key(environ)
    key = f"the key from {found[0]}" if found else f"no key ({' and '.join(KEY_ENVS)} unset)"
    lines = [
        "dry-run: nothing is sent",
        "step 0 listing: "
        + (
            f"GET {site}/v1/models (CHUTES_SANDBOX_TOKEN, CHUTES_VMS_API_KEY or your saved key): "
            "the site lists the model"
            if site
            else f"skipped ({no_key(environ.get(URL_ENV) or SITE_API_URL)})"
        ),
    ]
    if args.no_call:
        lines.append("step 1 endpoint: skipped (--no-call)")
        return lines
    if is_chutes_base(args.api_base):
        if e2ee_opted_out(environ):
            lines.append(f"step 1 model list: skipped ({E2EE_ENV}={E2EE_OFF})")
        else:
            lines.append(
                f"step 1 model list: GET {args.api_base}/models (no key): a Chutes TEE model, an "
                "unlisted model or an unreadable list stops here (use --e2ee)"
            )
    post = (
        f'{{"model": "{args.model}", "messages": [{{"role": "user", "content": '
        f'"{PROBE_MESSAGE}"}}], "max_tokens": 1}}'
    )
    lines.append(
        f"step 2 endpoint: POST {args.api_base}/chat/completions ({key}), body {post}, sent once"
    )
    return lines


async def run_check(args: argparse.Namespace, environ: Mapping[str, str]) -> list[Line]:
    lines = [await check_listing(args.model, args.timeout, environ)]
    print(lines[-1], flush=True)
    if args.no_call:
        lines.append(Line("endpoint", SKIPPED, "--no-call"))
    else:
        lines.append(await check_endpoint(args.model, args.api_base, args.timeout, environ))
    print(lines[-1], flush=True)
    return lines


def e2ee_options(args: argparse.Namespace) -> models_e2ee.Options:
    return models_e2ee.Options(
        model=args.model,
        api_base=args.api_base,
        e2e_base=args.e2e_base,
        timeout=args.timeout,
        no_call=args.no_call,
        evidence_route=args.evidence_route,
        collateral_source=args.collateral_source,
        max_instances=args.max_instances,
        probe=args.probe,
        allow_unattested_call=args.allow_unattested_call,
        save=args.save,
        key_file=args.key_file,
    )


async def run_e2ee_check(
    args: argparse.Namespace,
    environ: Mapping[str, str],
    key: models_e2ee.ApiKey,
    dependencies: models_e2ee.Deps,
) -> int:
    listing = await check_listing(args.model, args.timeout, environ)
    print(listing, flush=True)

    def emit(line: Line) -> None:
        print(line, flush=True)

    _lines, passed = await models_e2ee.run_check(e2ee_options(args), key, dependencies, emit)
    return 0 if passed and listing.outcome != FAIL else 1


def _validate(ap: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if not args.model.strip():
        ap.error("the model id is empty")
    defaults = {
        "collateral_source": models_e2ee.DEFAULT_COLLATERAL_SOURCE,
        "max_instances": models_e2ee.DEFAULT_MAX_INSTANCES,
        "e2e_base": models_e2ee.DEFAULT_E2E_BASE,
        "evidence_route": models_e2ee.DEFAULT_EVIDENCE_ROUTE,
    }
    if not args.e2ee:
        given = [
            "--" + name.replace("_", "-")
            for name in E2EE_ONLY
            if getattr(args, name) not in (None, False, defaults.get(name))
        ]
        if given:
            ap.error(f"{', '.join(given)} need --e2ee")
        return
    if not args.key_file:
        ap.error("--e2ee needs --key-file PATH (the key is never taken from the command line)")


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    position = models_e2ee.key_on_command_line(raw)
    if position is not None:
        print(
            f"{PROG}: refused: argument {position} looks like an API key or names a key option; "
            "a key is never taken from the command line: put it in a file and pass "
            "--e2ee --key-file PATH",
            file=sys.stderr,
            flush=True,
        )
        return 2
    ap = _parser()
    args = ap.parse_args(raw)
    _validate(ap, args)
    environ = os.environ
    try:
        if args.dry_run:
            if args.e2ee:
                steps = models_e2ee.dry_run_lines(e2ee_options(args), _site(environ))
            else:
                steps = dry_run_plaintext(args, environ)
            for text in steps:
                print(text, flush=True)
            return 0
        if args.e2ee:
            from chutes_sandboxes.trust import MissingExtra

            key = models_e2ee.read_key_file(args.key_file)
            try:
                dependencies = models_e2ee.deps()
            except MissingExtra as exc:
                raise models_e2ee.E2EECheckError(
                    f"--e2ee needs the e2ee extra ({models_e2ee.E2EE_EXTRA}, with the "
                    f"chutes-attest wheel your site serves): {exc}"
                ) from None
            if args.save:
                models_e2ee.prepare_save_dir(args.save)
            return asyncio.run(run_e2ee_check(args, environ, key, dependencies))
        lines = asyncio.run(run_check(args, environ))
    except (ValueError, models_e2ee.E2EECheckError) as exc:
        print(f"{PROG}: {exc}", file=sys.stderr, flush=True)
        return 2
    return 1 if any(line.outcome == FAIL for line in lines) else 0


if __name__ == "__main__":
    raise SystemExit(main())
