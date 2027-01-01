# chutes-sandboxes

`chutes-sandboxes` runs commands in attested CPU sandboxes, from a terminal, a coding agent or
Python. Each sandbox is a single-use container in its own confidential VM (Intel TDX, or AMD
SEV-SNP where the site offers it). Its session and every operation on it are recorded in a signed
transcript, and it reaches only the hosts you allow when you create it.

## Install

```sh
uv tool install git+https://github.com/chutesai/chutes-sandboxes
chutes-sandboxes login
```

You need [uv](https://docs.astral.sh/uv/getting-started/installation/) and git. uv brings a Python
of its own. If the shell does not find `chutes-sandboxes` afterwards, run `uv tool update-shell` and
open a new one.

`login` prints a link and a code. Approve the code in a browser that is signed in to vms.chutes.ai
with your Chutes account. The key it saves works for sandboxes only and lasts 30 days.

A sandbox is charged to your Chutes balance by the second. A start needs at least $5 available, plus
one hour of what your account already runs. With less it is refused, and the message has the link to
add credits.

For Python, Harbor or verifiers, install the package into a virtual environment too:

```sh
uv venv --python 3.12 && . .venv/bin/activate
uv pip install git+https://github.com/chutesai/chutes-sandboxes
```

It runs on Python 3.12, 3.13 and 3.14. The `verify` and `e2ee` extras need Python 3.12 and uv,
because one of their packages is not on PyPI:

```sh
uv pip install 'chutes-sandboxes[e2ee] @ git+https://github.com/chutesai/chutes-sandboxes'
```

On a server, set `CHUTES_SANDBOX_TOKEN` to a token from https://vms.chutes.ai/sandboxes/token/
instead. For another site, set `CHUTES_SANDBOX_URL` to its sandbox API, without `/v1`.

## Run a command

```sh
chutes-sandboxes run python:3.12-slim -- python -c 'print(6 * 7)'
```

It prints `42`. The sandbox is deleted afterwards, and its transcript and attestation are checked
before the output is printed. The price is shown before the start. A sandbox is charged until its VM
is gone, about half a minute after the delete, and `chutes-sandboxes ps --all` then shows what it
cost. The first start may wait up to 3.5 minutes for a machine.

`run` exits with your command's exit code, or with 124 when `--timeout` stopped it. 125 means that
there is no result to use: the command did not run, the check failed or a `--download` is missing.

`--upload` copies files in first and `--download` copies files out afterwards. `chutes-sandboxes run
--help` lists the options.

## Several commands

With a program in `./src/main.py` that writes its results to `out/`:

```sh
ID=$(chutes-sandboxes create python:3.12-slim --ttl 1h)
chutes-sandboxes cp ./src "$ID":/work/src
chutes-sandboxes exec "$ID" --workdir /work -- python src/main.py
chutes-sandboxes cp "$ID":/work/out ./out
chutes-sandboxes ps
chutes-sandboxes rm "$ID"
chutes-sandboxes evidence "$ID" evidence.tar
```

`ps` lists your running sandboxes and what each costs. `rm` deletes the sandbox and checks it as
`run` does. Use what the sandbox gave you only when `rm` exited 0. A sandbox that is not deleted ends
by itself after `--ttl`, two hours by default. `evidence` saves the signed records and the
attestation, which you can [check on your own machine](#verify-an-evidence-export).

## Coding agents

```sh
chutes-sandboxes skill install
claude mcp add --scope user chutes-sandboxes -- chutes-sandboxes mcp
codex mcp add chutes-sandboxes -- chutes-sandboxes mcp
```

`skill install` gives Claude Code and Codex a guide to the command. The other two lines add sandbox
tools to Claude Code and to Codex over MCP. A sandbox that an agent makes with them is deleted when
its session ends.

`codex exec` can't ask you before it uses a tool. To allow these tools there, add
`default_tools_approval_mode = "approve"` under `[mcp_servers.chutes-sandboxes]` in
`~/.codex/config.toml`.

## From Python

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
- It starts in a few seconds when a machine is ready. Otherwise it waits for one, which takes about
  2.5 to 3.5 minutes. After ten minutes without one it raises `ChutesPlatformFault`.
- It works in a notebook as in a script; for each `asyncio.run(...)` on this page, write `await ...`
  there. It belongs to the process that created it: a forked process creates its own.
- `id` names the sandbox. After `close()`, `chutes-sandboxes evidence ID evidence.tar` saves its
  evidence. In Python, `SandboxClient` from `chutes_sandboxes.client` has `download_evidence`.

## Allow the network

A sandbox reaches no host until you name it:

```python
from chutes_sandboxes import Sandbox

with Sandbox("python:3.12-slim", allow=["pypi.org", "files.pythonhosted.org"]) as sandbox:
    sandbox.run("pip install six")
    print(sandbox.run("python -c 'import six; print(six.__name__)'").stdout)
```

`allow` takes host names, reached on ports 80 and 443. `*.example.org` covers `example.org` and
every subdomain of it. On the command line, write `--allow` once for each host:

```sh
chutes-sandboxes run python:3.12-slim --allow pypi.org --allow files.pythonhosted.org \
  -- sh -c 'pip install -q six && python -c "import six; print(six.__name__)"'
```

## Your own image

A public image from Docker Hub or GHCR is imported the first time you name it:

```sh
chutes-sandboxes run alpine:3.22 -- cat /etc/alpine-release
```

The import reads the tag once and keeps its digest, so later sandboxes start from the same image.
`chutes-sandboxes images import alpine:3.22` reads the tag again. An import needs at least $5
available too. Your account holds up to 20 images: `chutes-sandboxes images list` shows them, and
`chutes-sandboxes images delete <import id>` removes one.

An image you built is uploaded as an archive:

```sh
docker build --platform linux/amd64 -t my-tools .
docker save -o my-tools.tar my-tools                # Docker 25 or later
chutes-sandboxes images upload my-tools.tar         # prints sandbox/<repository>@sha256:<digest>
```

Use the printed reference wherever an image goes: `chutes-sandboxes run`, `Sandbox(...)`, Harbor's
`--ek image=...`, `image` in verifiers' configuration or a task's image. The image is private to
your account.

## Run a benchmark

[Harbor](https://pypi.org/project/harbor/) runs the benchmark on your machine and each
task in a sandbox. This runs one task of Terminal-Bench 2.0 with its reference solution, which
scores 1.0:

```sh
uv pip install harbor==0.32.0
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

The package installs neither framework. Install the one you use into the same environment.

### verifiers

```sh
uv pip install verifiers==0.5.2 'renderers<0.5'
```

verifiers installs renderers and does not load with renderers 0.5.

`ChutesBackend` is the runtime for verifiers 0.5. Name it in a file, here `chutes.toml`:

```toml
[env.agent.runtime]
type = "custom"
import_path = "chutes_sandboxes.verifiers.ChutesBackend"
image = "python:3.12-slim"
allow = []                                # hosts the agent may reach
host_routes = ["*.tunnel.pinfra.io"]      # verifiers' default tunnel to your computer
```

This runs two tasks of `reverse-text`, one of verifiers' examples:

```sh
uv pip install \
  'reverse-text @ git+https://github.com/PrimeIntellect-ai/verifiers@v0.5.2#subdirectory=environments/reverse_text'
vf-run reverse-text -n 2 -c 16 -m <model> @ chutes.toml
```

An account runs up to 16 sandboxes at a time, and verifiers starts 128 episodes at once without
`-c 16`. verifiers' tunnel and its default model endpoint need a Prime Intellect key in
`PRIME_API_KEY`. To use a Chutes model and a public https host of your own in front of port 8000
instead, set `host_routes = ["evals.example.com"]` and add:

```toml
[env.interception]
type = "server"

[env.interception.tunnel]
type = "custom"
url = "https://evals.example.com"
port = 8000

[env.agent.client]
type = "eval"
base_url = "https://llm.chutes.ai/v1"
api_key_var = "CHUTES_API_KEY"
```

verifiers listens at that port on all interfaces of your computer, over plain HTTP, and refuses
requests without the rollout's secret.

`https://llm.chutes.ai/v1` serves chat completions, which the `bash` harness uses. The
`claude-code` harness needs an endpoint with Anthropic's Messages API, and `codex` one with OpenAI's
Responses API.

The saved trace of each episode has the result of the sandbox's final check, in
`agent.runtime.chutes.final_check`. verifiers keeps the reward beside a failed one. Call
`require_final_check(trace)` from `chutes_sandboxes.verifiers` in your environment's `finalize` to
fail such an episode instead.

One sandbox without an agent, from Python:

```python
import asyncio

from chutes_sandboxes.verifiers import ChutesBackendConfig
from verifiers.v1.runtimes import provision_runtime


async def main() -> None:
    async with provision_runtime(ChutesBackendConfig(allow=[], setup_allow=None)) as box:
        print((await box.run(["python", "-c", "print(6 * 7)"], {})).stdout)


asyncio.run(main())
```

Section 3 of the [integration guide](docs/INTEGRATE.md) has the options, the phases and grading, and
`ChutesRuntime` for verifiers 0.4.0.

### Harbor

```sh
uv pip install harbor==0.32.0
```

`-e chutes_sandboxes.harbor:ChutesEnvironment` runs each trial in a sandbox. `--ek
catalog_set=<set>` takes each task's image from the site's catalog. `--ek build_ref=...`,
`--ek image=...` or the task's own image work too, and `--ek egress_allow=...` narrows egress.
Section 4 of the [integration guide](docs/INTEGRATE.md) has the Harbor versions, the timeouts and
the retry settings.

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
chutes-sandboxes models check <model id>
```

It checks that the site lists the model, then sends one call of one output token with your key.
`--no-call` skips the call.

A Chutes TEE model (its id ends in `-TEE`) is not called in plaintext. Check it with the `e2ee`
extra and your key in a file. The first line installs the command with both extras, because an
install drops the extras it does not name:

```sh
uv tool install --python 3.12 \
  'chutes-sandboxes[e2ee,verify] @ git+https://github.com/chutesai/chutes-sandboxes'
chutes-sandboxes models check <model id> --e2ee --key-file <file>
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
(then it runs in plaintext, recorded as not attested). `chutes-sandboxes e2ee serve --model <model>
--key-file <file>` runs the gateway on its own for any OpenAI client; see
[`docs/INTEGRATE.md`](docs/INTEGRATE.md), "Chutes TEE models" and "Local E2EE gateway".

## Verify an evidence export

Save a sandbox's evidence with `chutes-sandboxes evidence ID FILE`, and download a hosted run's
from its page. The check needs the `verify` extra:

```sh
uv tool install --python 3.12 \
  'chutes-sandboxes[e2ee,verify] @ git+https://github.com/chutesai/chutes-sandboxes'
chutes-sandboxes verify run-evidence.tar --client-nonce <the nonce you sent> --details
```

A sandbox's export takes no `--client-nonce`.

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

- the command `chutes-sandboxes` with its MCP server;
- `Sandbox`, and `SandboxClient`, the asynchronous client for every route of the sandbox API;
- adapters: `ChutesEnvironment` for Harbor, `ChutesBackend` for verifiers 0.5 and `ChutesRuntime`
  for verifiers 0.4.0.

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
- [`docs/openapi.json`](docs/openapi.json): the sandbox API in OpenAPI 3.1, for calls without this
  client.

## License

MIT (`LICENSE`), except `wheels/`, which holds the chutes-attest wheel under the PolyForm Shield
License 1.0.0, and the third-party files `THIRD_PARTY_NOTICES` lists, which are under their own
licences. `THIRD_PARTY_NOTICES` names each with its source and licence. The byte copies of the
sandbox runtime's shared module and vectors that `LICENSE` names are under the PolyForm Shield
License 1.0.0 (`LICENSE-PolyForm-Shield-1.0.0`), as chutesai/chutes-sandbox-runtime publishes
them; the client wheel holds three of them and carries both licence files.
