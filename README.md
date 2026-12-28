# chutes-sandboxes

`chutes_sandboxes` is the Python client for attested CPU sandboxes: each is a single-use container
in its own confidential VM (Intel TDX, or AMD SEV-SNP where the site offers it). Its session and
every operation on it are recorded in a signed transcript, and it reaches only the hosts you allow
when you create it.

## Install

You need Python 3.12. The wheel is served behind your site's sign-in:

1. Sign in with your Chutes account at https://vms.chutes.ai/sandboxes/token/, download the wheel
   and create a token. The page shows the wheel's file name and sha256.
2. Compare the sha256, and install only if it matches:

```sh
echo "<the sha256 the site shows>  chutes_sandboxes-<version>-py3-none-any.whl" | sha256sum -c &&
  python -m pip install ./chutes_sandboxes-<version>-py3-none-any.whl
```

3. Set the address of the sandbox API and your token. Every tool and adapter reads these two
   variables:

```sh
export CHUTES_SANDBOX_URL='https://vms.chutes.ai/api/sandbox'
export CHUTES_SANDBOX_TOKEN='<your token>'
```

On another site, use the token page and the API address that site gives, without `/v1`.

## Your first sandbox

```python
from chutes_sandboxes import Sandbox

with Sandbox("python:3.12-slim") as sandbox:
    print(sandbox.run("python -c 'print(6 * 7)'").stdout)
```

It prints `42`. Nothing runs in the sandbox before its attestation is verified. At the end of the
block the sandbox is deleted, then its final transcript and attestation are checked. A check that
fails raises an exception: do not use what that sandbox gave you.

- `run(command, timeout=None)` takes a string, which a shell runs, or a list of arguments. The
  result has `exit_code`, `stdout` and `stderr`. A non-zero exit code is a result, not an
  exception; a command stopped after `timeout` seconds exits 124. `stdout` and `stderr` hold the
  first 16 MiB each, and `stdout_truncated` and `stderr_truncated` say when there was more.
- `write(path, data)` and `read(path)` move files. A relative path is in the directory commands
  run in.
- `close()` deletes and checks the sandbox where a `with` block does not fit. It returns only when
  the check passed.
- An exception of yours in the block deletes and checks the sandbox too. It stays the one raised,
  and a failed check is a note on it and a line in the log. `sys.exit()` does not hide a failed
  check: the check is raised in its place.
- Ctrl-C deletes the sandbox and leaves the check out. A later `close()` raises, because nothing
  was checked.
- A sandbox you leave open is deleted and checked when the program ends, but a failed check is only
  logged by then: the exit status stays.
- Use `with` or `close()` in a `multiprocessing` worker started by `fork` or `forkserver`, a
  `ProcessPoolExecutor`'s among them: one it leaves open is neither deleted nor logged. A program
  that a signal ends, such as SIGTERM, deletes nothing either. Such a sandbox ends by itself two
  hours after its start, which is its limit in any case.
- It starts in a few seconds when a machine is ready. Otherwise it waits for one, which takes a
  minute or two; after ten minutes without one it raises `ChutesPlatformFault`.
- It works in a notebook as in a script; for each `asyncio.run(...)` on this page, write `await ...`
  there. It belongs to the process that created it: a forked process creates its own.
- `id` names the sandbox. Its evidence is ready once its machine is deleted, about half a minute
  after `close()`; until then the download is refused with 409 `evidence_not_final`.
  `asyncio.run(SandboxClient().download_evidence(f"/v1/sandboxes/{sandbox.id}/evidence",
  "evidence.tar"))` downloads it, with `SandboxClient` from `chutes_sandboxes.client`, and
  `python -m chutes_sandboxes.verify evidence.tar` checks it on your machine (see
  [Verify an evidence export](#verify-an-evidence-export)).

## Allow the network

A sandbox reaches no host until you name it:

```python
from chutes_sandboxes import Sandbox

with Sandbox("python:3.12-slim", allow=["pypi.org", "files.pythonhosted.org"]) as sandbox:
    sandbox.run("pip install six")
    print(sandbox.run("python -c 'import six; print(six.__name__)'").stdout)
```

`allow` takes host names, reached on ports 80 and 443. `*.example.org` covers `example.org` and
every subdomain of it.

## Your own image

Import a public image from Docker Hub or GHCR once, then use its name:

```sh
python -m chutes_sandboxes.images import alpine:3.22
```

```python
from chutes_sandboxes import Sandbox

with Sandbox("alpine:3.22") as sandbox:
    print(sandbox.run("cat /etc/alpine-release").stdout)
```

An image you built is uploaded as an archive:

```sh
docker build --platform linux/amd64 -t my-tools .
docker save -o my-tools.tar my-tools                # Docker 25 or later
python -m chutes_sandboxes.images upload my-tools.tar   # prints sandbox/<repository>@sha256:<digest>
```

Use the printed reference wherever an image goes: `Sandbox(...)`, `ChutesConfig(image=...)`,
Harbor's `--ek image=...` or the task's image. The image is private to your account.
`python -m chutes_sandboxes.images list` lists the images you can use.

## Run a benchmark

[Harbor](https://pypi.org/project/harbor/) runs the benchmark on your machine and each
task in a sandbox. This runs one task of Terminal-Bench 2.0 with its reference solution, which
scores 1.0:

```sh
python -m pip install harbor==0.25.0
```

```sh
harbor run -d terminal-bench@2.0 -i regex-log -a oracle \
  -e chutes_sandboxes.harbor:ChutesEnvironment --ek catalog_set=terminal-bench-2 \
  --environment-build-timeout-multiplier 3 --verifier-timeout-multiplier 2 -n 1
```

For a model, use an agent that calls it from your machine, such as `-a terminus-2 -m
<provider>/<model>`. An installed agent, such as `claude-code`, runs inside the sandbox and would
take your model key with it: such a trial is refused before its sandbox exists, unless you let the
key in by naming its variable in `CHUTES_SANDBOX_ENV_ALLOW`.

The site also runs benchmarks for you, in attested runners: https://vms.chutes.ai/sandboxes/. This
lists the models such a run can name:

```python
import asyncio

from chutes_sandboxes.client import SandboxClient


async def main() -> None:
    async with SandboxClient() as client:
        for model in (await client.models())["models"]:
            print(model["id"])


asyncio.run(main())
```

## Adapters

The wheel installs neither framework. Install the one you use into the same environment.

### verifiers

```sh
python -m pip install verifiers==0.4.0
```

`ChutesRuntime` is a runtime for verifiers 0.4.0 (0.3.1 works too):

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

A `Rollout` takes the started runtime as `runtime=runtime, runtime_config=config`.
`ChutesConfig(setup_allow=[...])` names the hosts the harness's install reaches, and
`host_routes=[...]` your interception server's public host. Section 3 of the
[integration guide](docs/INTEGRATE.md) shows how to drive a `Rollout` and how to declare the
tunnel's host.

### Harbor

```sh
python -m pip install harbor==0.25.0
```

`-e chutes_sandboxes.harbor:ChutesEnvironment` runs each trial in a sandbox. `--ek
catalog_set=<set>` takes each task's image from the site's catalog. `--ek build_ref=...`,
`--ek image=...` or the task's own image work too, and `--ek egress_allow=...` narrows egress.
Section 4 of the [integration guide](docs/INTEGRATE.md) has the timeouts, the retry settings and
the tasks Harbor 0.24.0 also runs.

### Failures and retries

Every failure is an exception of `chutes_sandboxes.errors` whose message says what to do next.
`ChutesPlatformFault` means the candidate never started: the sample may be retried.
`ChutesScoredFailure`, or any exception once the candidate may have started, is a failed sample
and is never retried. A hosted run's trial classes follow the same line: `platform_fault` (the
candidate never started, or the run deadline cut the trial) is never scored, and `completed` and
`failed` are. Section 1 of the
integration guide has the full rule, including how a hosted
Harbor trial that Harbor's agent timeout cut is scored.

## Check a model before a run

```sh
export CHUTES_API_KEY='<your Chutes API key>'
python -m chutes_sandboxes.models check <model id>
```

It checks that the site lists the model, then sends one call of one output token with your key.
`--no-call` skips the call.

A Chutes TEE model (its id ends in `-TEE`) is not called in plaintext. Check it with the `e2ee`
extra and your key in a file:

```sh
python -m chutes_sandboxes.models check <model id> --e2ee --key-file <file>
```

This checks the attestation of the model's instances, sends the one call end-to-end encrypted to
an instance that passed, and decrypts the reply. `--dry-run` prints the exact URLs first; see
[`docs/INTEGRATE.md`](docs/INTEGRATE.md), "Model check".

A Harbor run that uses a Chutes TEE model goes through the local E2EE gateway, which encrypts
every call end to end to an instance it checked:

```sh
harbor run ... -e chutes_sandboxes.harbor:ChutesEnvironment -a terminus-2 -m chutes/<model id> \
  --plugin chutes_sandboxes.harbor:ChutesE2EEPlugin --plugin-kwarg key_file=<file>
```

Without it, such a trial is refused before any sandbox, unless `CHUTES_SANDBOX_MODEL_E2EE=off`
(then it runs in plaintext, recorded as not attested). `python -m chutes_sandboxes.e2ee serve
--model <model> --key-file <file>` runs the gateway on its own for any OpenAI client; see
[`docs/INTEGRATE.md`](docs/INTEGRATE.md), "Chutes TEE models" and "Local E2EE gateway".

## Verify an evidence export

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

## What this repository holds

The package holds:

- `Sandbox`, and `SandboxClient`, the asynchronous client for every route of the sandbox API;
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
client checks before it uses any of it. `catalog/sets.json` is a task list of SWE-bench Verified and
Terminal-Bench 2, an input of the catalog tools and the tests' task list; `catalog/sets.vms.json` is
a vms site task list that `catalog/site_list.py` wrote.

## Build from a checkout

With [uv](https://docs.astral.sh/uv/) and Python 3.12:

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
