# chutes-sandboxes

`chutes_sandboxes` is the Python client for attested CPU sandboxes. Each sandbox is a single-use
container in its own confidential VM (Intel TDX, or AMD SEV-SNP where the site offers it). Its
session and every operation on it are recorded in a signed transcript, and its egress is an
allowlist fixed when you create it.

The package holds:

- `SandboxClient`, the client for the sandbox API;
- adapters: Harbor's `ChutesEnvironment` and verifiers' `ChutesRuntime`;
- command-line tools: `images` (your own images), `models check` (a model pre-flight) and
  `verify` (a hosted run's or a sandbox's evidence export, checked offline, its TEE evidence
  included).

This repository also holds the hosted runner and the task-image builder (`runners/`,
`builder/`). The wheel your site serves holds only the client package, `chutes_sandboxes`. A wheel
built from a checkout with the default build holds all three packages: `chutes_sandboxes`,
`chutes_sandboxes_runner` and `chutes_sandboxes_builder`.

`catalog/` holds the tools that generate and sign the benchmark catalog. The catalog a site serves
is not committed here: `catalog/generate.py` generates it from the set definitions in
`catalog/sets.vms-base.json`, and `GET /v1/sets` serves it with its signed statement, which the
client checks before it uses any of it. `catalog/sets.json` is the task list of the earlier
development stack (SWE-bench Verified and Terminal-Bench 2, reviewed 2026-10-18), kept as an input
of the catalog tools and as the tests' task list; `catalog/sets.vms.json` is an early vms site task
list, written by `catalog/site_list.py` on 2026-11-01.

## Install

The wheel is served behind your site's sign-in. It needs Python 3.12. Install it into the
environment that runs Harbor or verifiers:

1. Sign in to your site with your Chutes account and download the wheel. The site shows its file
   name and sha256 next to the download.
2. Compare the sha256, and install only if it matches:

```sh
echo "<the sha256 the site shows>  chutes_sandboxes-<version>-py3-none-any.whl" | sha256sum -c &&
  python -m pip install ./chutes_sandboxes-<version>-py3-none-any.whl
```

[`docs/INTEGRATE.md`](docs/INTEGRATE.md), section 2, has a download that keeps the token out of
the command line, and the Harbor and verifiers versions the adapters are built against.

To build from a checkout instead, with [uv](https://docs.astral.sh/uv/) and Python 3.12:

```sh
# The default build: an sdist and a wheel with all three packages, in dist/.
uv build --build-constraints tools/build-constraints.txt --require-hashes .
# The site's artifacts, the client-only wheel among them, from HEAD of a clean tree. The build
# packages come from PyPI, checked by hash; --find-links tests/fixtures/wheelhouse takes the
# committed ones instead.
uv run --frozen --project envs/harbor \
  python tools/build_site_artifacts.py --out dist/site-artifacts/
# The development environment (Harbor, the e2ee extra, pytest, ruff, mypy) and the checks.
uv sync --frozen --project envs/harbor
scripts/check.sh
```

The `verify` and `e2ee` extras need chutes-attest 0.8.5, which is not on PyPI: uv takes it from
`wheels/` (`[tool.uv.sources]` in `pyproject.toml`), and the site serves the same wheel beside
this one.

## Configure

```sh
export CHUTES_SANDBOX_URL='https://<your site>'          # your site's API base URL, without /v1
export CHUTES_SANDBOX_TOKEN='<your personal API token>'  # from your site's account page
```

Every tool and adapter reads these two variables. `CHUTES_SANDBOX_URL` is the site origin, or the
origin followed by the path prefix the site serves the sandbox API under (for example
`https://<your site>/<prefix>`); the client keeps the prefix and appends `/v1/...`. The optional
ones (egress narrowing, host routes, capacity wait and others) are in section 5 of the
integration guide.

## Read failures first

`ChutesPlatformFault` means the candidate never started: the sample may be retried.
`ChutesScoredFailure`, or any exception once the candidate may have started, is a failed sample
and is never retried. A hosted run's trial classes follow the same line: `platform_fault` (the
candidate never started, or the run deadline cut the trial) is never scored, and `completed` and
`failed` are. Section 1 of the integration guide has the full rule, including how a hosted
Harbor trial that Harbor's agent timeout cut is scored.

## Quickstarts

### A sandbox, directly

```python
import asyncio

from chutes_sandboxes.runtime import ChutesConfig, ChutesRuntime


async def main() -> None:
    # allow has no default: allow=[] means no egress; name hosts to allow them.
    runtime = ChutesRuntime(ChutesConfig(image="python:3.12-slim", allow=[]))
    await runtime.start()
    try:
        result = await runtime.run(["python", "-c", "print(6 * 7)"], {})
        print(result.exit_code, result.stdout)
    finally:
        await runtime.teardown()  # deletes the sandbox and checks its final transcript


asyncio.run(main())
```

### Harbor

```sh
harbor run -p <tasks> -i <task> -a oracle \
  -e chutes_sandboxes.harbor:ChutesEnvironment --ek catalog_set=terminal-bench-2 \
  --environment-build-timeout-multiplier 3 --verifier-timeout-multiplier 2 -n 1
```

`--ek catalog_set=<set>` takes each task's image from the site's catalog. `--ek build_ref=...`,
`--ek image=...` or the task's own image work too, and `--ek egress_allow=...` narrows egress.
Section 4 of the integration guide has the timeouts and the retry settings.

### verifiers

```python
from chutes_sandboxes.runtime import ChutesConfig, ChutesRuntime

config = ChutesConfig(
    image="python:3.12-slim",
    allow=[],  # the agent phase's egress
    setup_allow=["pypi.org", "files.pythonhosted.org"],  # the harness's install
    host_routes=["evals.example.com"],  # your interception server's public host
)
runtime = ChutesRuntime(config)
# Start it, then give it to verifiers' Rollout as runtime=runtime, runtime_config=config.
```

Section 3 of the integration guide shows how to drive a `Rollout` with it and how to declare
the tunnel's host.

### Your own image

```sh
docker build --platform linux/amd64 -t my-tools .
docker save -o my-tools.tar my-tools                # Docker 25 or later
python -m chutes_sandboxes.images upload my-tools.tar   # prints sandbox/<repository>@sha256:<digest>
python -m chutes_sandboxes.images import docker.io/library/alpine:3.22  # or import a public image
```

Use the printed reference wherever an image goes: `ChutesConfig(image=...)`, Harbor's
`--ek image=...` or the task's image. The image is private to your account.

### Check a model before a run

```sh
export CHUTES_API_KEY='<your Chutes API key>'
python -m chutes_sandboxes.models check <model id>
```

It checks that the site lists the model, then sends one call of one output token with your key.
`--no-call` skips the call.

A Chutes TEE model (such as `moonshotai/Kimi-K2.6-TEE`) is not called in plaintext. Check it
with the `e2ee` extra and your key in a file:

```sh
python -m chutes_sandboxes.models check moonshotai/Kimi-K2.6-TEE --e2ee --key-file <file>
```

This checks the attestation of the model's instances, sends the one call end-to-end encrypted to
an instance that passed, and decrypts the reply. `--dry-run` prints the exact URLs first; see
[`docs/INTEGRATE.md`](docs/INTEGRATE.md), "Model check".

A Harbor run that uses a Chutes TEE model goes through the local E2EE gateway, which encrypts
every call end to end to an instance it checked:

```sh
harbor run ... -e chutes_sandboxes.harbor:ChutesEnvironment -m chutes/moonshotai/Kimi-K2.6-TEE \
  --plugin chutes_sandboxes.harbor:ChutesE2EEPlugin --plugin-kwarg key_file=<file>
```

Without it, such a trial is refused before any sandbox, unless `CHUTES_SANDBOX_MODEL_E2EE=off`
(then it runs in plaintext, recorded as not attested). `python -m chutes_sandboxes.e2ee serve
--model <model> --key-file <file>` runs the gateway on its own for any OpenAI client; see
[`docs/INTEGRATE.md`](docs/INTEGRATE.md), "Chutes TEE models" and "Local E2EE gateway".

### Verify an evidence export

Download a run's or a sandbox's evidence export from your site (the run's page, or the API's
`GET /v1/runs/{id}/evidence` or `GET /v1/sandboxes/{id}/evidence` with your token). Install the
`verify` extra (the chutes-attest wheel your site serves beside this one; see
[`docs/INTEGRATE.md`](docs/INTEGRATE.md), section 2), then:

```sh
python -m chutes_sandboxes.verify run-evidence.tar --client-nonce <the nonce you sent> --details
```

The first line says `verified: ...` or `not verified: ...` and names the trust environment the
export was checked against: `--environment vms` (the default). You choose it; the export never does,
and an export of another environment is not verified. The `vms` trust set's public keys are built
into the package, so an export from the vms service is checked with no key files. The exit status is
0 when verified, 1 when not, and 2 for a usage or input error, including an export in a later format
than this version reads. The command has verified real exports from the vms service, Intel TDX and
AMD SEV-SNP alike, since 2026-11-01. Offline, the command checks every member against the export's
own digest list; for each confidential VM, its signed session, the TEE quote that binds it (Intel
TDX, or AMD SEV-SNP with Google's vTPM quote), the measurements against the published pins, Google's
firmware endorsement, the pins against their signed release provenance and release statement, and
its signed chain; and for a run the cross-check (J1–J12, and J13 to J16 for the specification
versions that carry them), the signed catalog statement and the run's TEE. It counts the trials by
the class the runner signed. A trial the API decided more conservatively (`failed`) is counted as
"API downgraded N"; a trial the API decided better than the runner signed it is named and not
verified, unless it is the agent-timeout decision and re-derives from the runner's signed records.
[`docs/EVIDENCE.md`](docs/EVIDENCE.md) has the full procedure.

## Documentation

- [`docs/INTEGRATE.md`](docs/INTEGRATE.md): the integration guide (failure classes, install,
  verifiers, Harbor, variables, differences from Docker, hosted runs, your own images).
- [`docs/EVIDENCE.md`](docs/EVIDENCE.md): a hosted run's evidence export, its members and how to
  check it.

## License

MIT (`LICENSE`), except `wheels/`, which holds the chutes-attest wheel under the PolyForm Shield
License 1.0.0, and the third-party files `THIRD_PARTY_NOTICES` lists, which are under their own
licences. `THIRD_PARTY_NOTICES` names each with its source and licence. The byte copies of the
sandbox runtime's shared module and vectors that `LICENSE` names are under the PolyForm Shield
License 1.0.0 (`LICENSE-PolyForm-Shield-1.0.0`), as chutesai/chutes-sandbox-runtime publishes
them; the client wheel holds three of them and carries both licence files.
