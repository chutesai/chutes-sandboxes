# Integrating attested CPU sandboxes (chutes-sandboxes)

This is the integration guide for verifiers (0.5.0 to 0.5.2, and 0.4.0) and Harbor (0.25.0 to
0.32.0). Direct use of `ChutesRuntime` and `ChutesEnvironment` and the hosted runner have passed
live tests in real TDs; where a part has not, its section says so.

### First steps

`Sandbox` runs commands in one sandbox. It needs the package and a key ([section 2](#2-install)),
and no harness:

```python
from chutes_sandboxes import Sandbox

with Sandbox("python:3.12-slim") as sandbox:
    print(sandbox.run("python -c 'print(6 * 7)'").stdout)
```

It prints `42`, deletes the sandbox and checks its final transcript and attestation, by the same
code as `ChutesRuntime`. Nothing runs in it before its attestation is verified, and the block ends
without an exception only when that check passed. The [README](../README.md) shows the command line,
the tools for coding agents, the network (`allow=["pypi.org"]`), your own image and a benchmark. The
rest of this guide is for a harness.

### Quickstart

1. **Install the package** into the environment your harness runs in, and sign this computer in with
   `chutes-sandboxes login` ([section 2](#2-install)). On a server, set `CHUTES_SANDBOX_TOKEN` to a
   token from your site's account page instead ([section 5](#5-variables)).
2. **Your harness's sandboxes.** Harbor takes `-e chutes_sandboxes.harbor:ChutesEnvironment`
   ([section 4](#4-harbor)). verifiers 0.5 takes `chutes_sandboxes.verifiers.ChutesBackend` in its
   configuration ([section 3](#3-verifiers)).
3. **Run, and read the outcome types.** Run your evaluation as usual. `ChutesPlatformFault`: the
   candidate never started, and the sample may be retried. `ChutesScoredFailure`, or any other
   exception once the candidate may have started: count a failed sample and never retry it
   ([section 1](#1-step-1-classify-every-failure-before-anything-else)). A create waits for a
   sandbox within the capacity wait, 600 s by default ([section 3](#3-verifiers)).

## 1. Step 1: classify every failure before anything else

- **The two outcome types.** `ChutesPlatformFault` (retryable) is raised only when the
  agent-role sandbox's `egress.candidate_started` is known `false`: the candidate never started.
  `ChutesScoredFailure` (never retryable) covers every other failure during or after the agent
  sandbox's life, including an unknown `candidate_started`.
- **Why it matters.** A harness that retries a sample on an exception it does not recognize
  would otherwise turn a candidate's failure into a free retry.
- **This holds for the sandbox's whole life**: setup, every command after the start, and the
  teardown. Exceptions raised outside `ChutesRuntime` count too, such as your harness's own
  budget errors, its timeouts and its scorer's errors.
- **The rule.** Once `runtime.candidate_started` is not `False` (true or unknown), map any
  exception to a failed sample. Only `ChutesPlatformFault`, and errors raised before any sandbox
  exists, may be retried. You decide the exact handling in your harness.
- **The terminal check at close.** `ChutesRuntime.teardown` deletes the sandbox, then waits up to
  120 s for its transcript to be terminal and requires a `complete` transcript, a `verified`
  attestation and every recorded operation at or below the transcript head. For a sandbox it
  created directly, it also requires the sandbox's view and its signed session to name the same
  TEE, the one asked for when a TEE was named ([section 12](#12-choosing-a-tee)). Otherwise it
  raises (`ChutesScoredFailure` with `transcript_incomplete`, `verdict_unbound` or
  `tee_mismatch`, or `ChutesPlatformFault` with the same code if the candidate never started).
  An attestation view that cannot be read for the TEE check is `verdict_unbound`. The start checks
  the signed session when the attestation is verified by then, and it is not read again. A sandbox
  in a shared VM is never used before that. One in an Isolated VM whose attestation is not verified
  by then is used all the same: this check reads its session, and fails unless the attestation is
  verified by the end. Stop the runtime before you accept a sample: its exception then replaces a
  success, so no sample is accepted without terminal evidence.
- **Where the start falls.** A `ChutesConfig` without `setup_allow` has no setup phase: the
  candidate counts as started at `begin`. With `setup_allow`, call `advance("agent")` after
  setup, so a task-setup failure stays pre-start. `ChutesBackend` does both by itself. In Harbor,
  the start is the agent phase when the task's agent policy differs from its environment policy, and
  otherwise `begin`.
- **Hosted runs.** The API decides each trial's class with the same line: `platform_fault` (the
  candidate never started, or the run deadline cut the trial; section 9) is not scored, and
  `completed` and `failed` are, except a `failed` trial that the benchmark's verifier did not grade
  and that ended on a cause outside the model's work (its provider, your Chutes account's billing,
  the instance check): it is not scored either, with its cause
  (`model_unavailable`, `provider_overloaded`, `provider_error`, `billing`, `attestation_failed` or
  `platform_fault`; section 15 names each). A run's pass rate counts only scored trials, and
  a run with any trial not scored is marked incomplete and is not leaderboard-eligible.
- **A container that exits by itself ends its sandbox, and the trial fails.** When the sandbox
  container's main process ends by itself, for example when the workload is killed for using more
  memory than the sandbox has, sandboxd closes the sandbox with the signed reason
  `container_exited`. The API fails the sandbox as it fails one closed `monitor_lost`: its view is
  `failed` with the close reason in its error's details, and every later operation is refused with
  409 `sandbox_not_running`. By the rule above that is `ChutesScoredFailure` once the candidate
  started (`ChutesPlatformFault` only before). In a hosted run such a trial is `failed`, not a
  platform fault, and a batch's re-run rule (`one_rerun_v1` or `one_rerun_v2`, section 15) never
  runs it again.
- **A full transcript.** An operation the sandbox's transcript has no room left to record is
  refused, before anything is recorded, with 409 `transcript_full` (not retryable: the client
  sends it once). By the rule above it is `ChutesScoredFailure` once the candidate started and
  `ChutesPlatformFault` before. In a hosted run such a trial is `failed` after the start, and a
  batch never runs it again; before the start it is a platform fault, which `one_rerun_v1` and
  `one_rerun_v2` run again once (section 15).
- **A request the site's web firewall refuses.** A 403 whose body is not JSON and that carries a
  `cf-ray` header (Cloudflare's block page) is the error `edge_blocked`, not retryable: its
  message says that the site's web firewall (Cloudflare) refused the request and names the ray
  id, and the client sends it once (the OpenShell credentials route too). Such a firewall can
  refuse a command by its text; quote the ray id when you report it. By the rule above it is
  `ChutesScoredFailure` once the candidate started.
- **A directory download while two are running.** An isolated sandbox serves at most two
  directory downloads (`download_dir`) at once and refuses another with 429
  `too_many_operations`. The client sends a refused download again with its usual backoff,
  waiting at least the answer's `Retry-After`, for up to 120 seconds in all; then it raises the
  refusal, which is retryable.
- **Harbor's agent timeout in a hosted run is scored by the verifier.** When Harbor's agent
  timeout ends a trial's agent phase while a model call is still in flight, the verifier still
  runs, as it does in Harbor after an `AgentTimeoutError`. The runner records the call's outcome
  as unknown and claims `failed` with the detail `model_provider_error`. The API then decides the
  trial by the verifier's reward: `completed` with that reward, 0 included, and the API's own
  detail `agent_timeout` (naming the runner TD and the record where the agent phase ended) in
  place of `model_provider_error`. It does so only when the runner's signed records show that
  cut, every other model call of the trial was answered (or sent again after an answer of 429 or
  500 to 599, or because it could not be sent), the verdict is bound as for any `completed`
  trial, and the run deadline did not cut the trial. Any other model failure keeps `failed` with
  `model_provider_error`. A trial cut this way in which a call was sent again for any other reason
  below also keeps `failed`. This path has run live: on 2026-11-14 four Terminal-Bench 2.0 trials
  of hosted Kimi K3 TEE runs were decided this way, and those runs' exports verified offline.
  The offline check (section 9)
  re-derives this decision from the runner's signed records with the same rule: when they show the cut and the API states that cut and the claim's
  own reward, the export verifies and the line counts the trial as an API upgrade, re-derived;
  otherwise the trial is named and the export is not verified.
- **A model call's deadline.** A model call of a hosted agent run has 540 s from the moment the
  runner VM receives it, every resend and wait included. In a card-mode run
  ([section 18](#18-installed-cli-root-mode)) it has the deadline the run's signed specification
  names in `limits.call_deadline_seconds`, 540 to 1,800 s.
- **A model call Chutes keeps answering 529 ("overloaded") ends the trial.** The runner VM
  sends it again, as it does a 429 or 503, until the call's deadline; a 529 is charged no
  tokens. If Chutes still answers 529 then, or the trial ends while the call waits to be sent
  again, the trial is `failed` with `model_provider_error`, and the detail's message names the
  529 (for example `the model gate latched: upstream 529 after 12`). For a Chutes TEE model the
  same holds when the instance listing a call needs still answers 529 after its own resends
  (`the model gate latched: model_attestation_unavailable; the instance listing could not be
  refreshed: upstream 529`). A call still answered 429, 502, 503 or 504 at its deadline ends the
  trial the same way, and its message names that answer in the same form (for example `the
  model gate latched: upstream 503 after 12`).
- **A rate limit holds the whole run's new model calls.** When a chat call to the model is
  answered 429 (rate limited) or 529 (overloaded) with a `Retry-After`, the runner VM sends no new
  chat call, or resend, for any trial of the run until that wait ends, at most 30 seconds. A call
  already sent is never cut, and no call waits past its own deadline: a call the wait would
  take past it ends as at that deadline. The same holds for OpenRouter, whose rate limits are
  those of your own key.
- **A Chutes TEE model's call is sent again when its answer is lost.** The runner VM sends the call
  again, encrypted anew and with a fresh nonce, when the connection ended before an answer or in
  the middle of one; when what came is not HTTP; when a reply ended before its sealed end, or
  carried the model server's own error with a 5xx code or none; when Chutes answered 403 (the
  nonce refused), 404, 409, 410 or 500 to 599; and when the call could not be sent. It goes on
  until the call's deadline, for up to 40 failures of one call; answers of 429, 503 and 529 do not
  count towards the 40. After a failure that names an instance the call goes out again at once,
  after a refused nonce as soon as the run may list the instances again (below), together up to 6
  times. After any other failure it waits first, and once it has waited out a failure that counts
  towards the 40, it waits after every later one: 2, 4, 8 and 16 s after attempts 1 to 4, then
  30 s, each up to a quarter longer and at most 30 s. The `Retry-After` of a 429, 502, 503, 504 or
  529 counts when it is longer, at most 30 s. So a short outage of the route to the model delays a
  call and does not end its trial. A reply that opens but is not in the expected form is asked for
  again once. The agent gets one complete reply, and nothing of a lost one.
- **A call that is sent again can be processed and billed more than once.** Chutes may have
  processed a call whose answer was lost. In a run billed to your own Chutes account you can then be
  billed for each time. Each failed attempt also counts against the trial's and the run's budget
  as one request with the call's whole token reservation; an attempt answered 429, 503 or 529 is
  charged no tokens.
- **An instance that fails a Chutes TEE model's call is avoided, and the trial says so.** An
  instance failure is an answer of 500 to 599 other than 502, 503, 504 and 529 (Chutes relays the
  instance's own status), a reply that carries the model server's error with a 5xx code or none, a
  reply that ends in order but before its sealed end, or no reply by the call's deadline. The
  runner VM keeps every new call away from that instance for 15 minutes, and then until a new
  instance listing names it, while another checked instance is listed. The failed call goes to
  another checked instance. When every one listed has failed the call or is avoided, the call waits
  and all of them are allowed again, first the one whose 15 minutes end first. A connection that
  breaks is not counted as the instance's failure: the call's next attempt prefers another
  instance, and none is avoided.
  When the call cannot be sent again, because its next wait would pass its deadline or its 40
  failures are used up, the trial is `failed` with `model_provider_error`, and the message names
  what the call stood on. An answer of 500 to 599 other than 502, 503, 504 and 529, no reply by the
  deadline and a connection that ended before a reply have a fixed form opening
  `instance failure: ` (for example `the model gate latched: instance failure: upstream 500 after
  2; no other attested instance`, `the model gate latched: instance failure: no reply by the call's
  deadline` or `the model gate latched: instance failure: the connection ended before a reply`).
  Other ends have their own names: `the model gate
  latched: reply cut after headers (RemoteProtocolError)`, with `(StreamIncomplete)` for a reply
  that ended before its sealed end, `the model gate latched: upstream 200: the stream carried an
  error`, `the model gate latched: malformed reply (RemoteProtocolError)` and `the model gate
  latched: the request could not be sent after 3`. When the instance check is what stopped the
  call, or a 403, 404, 409 or 410 left no room for another attempt, `model_attestation_unavailable`
  or `model_attestation_failed` comes first. The trial stays `failed`; the message lets a campaign
  tell this provider fault from any other end and run such a trial again by its own rule (a batch's
  default `provider_rerun_v3`; `one_rerun_v2` takes only the forms section 15 names). A wrong
  answer, a budget cap and an attestation failure never open with `instance failure: `. When the
  agent's time runs out while a call waits to be sent again, the message names what the call stood
  on, so it can open with it.
- **What ends a trial at once.** A reply that does not open under the call's key, a changed, added
  or repeated chunk, a reply that fails its checks, a reply that carries a secret of the run, the
  model server's error with a 4xx code and the connection's own timeout (`the model gate latched:
  no complete reply (ReadTimeout)`) end the trial `failed` with `model_provider_error`, and the
  call is not sent again. A Claude Code or Codex call that a Chutes TEE model's own server refuses
  with 400 is answered to the agent with that 400, and the trial goes on; a 400 whose content the
  runner VM cannot open is passed on at most 3 times in a trial. The runner VM also names the
  refusals it stops on (`the model gate latched: upstream 400`, `the model gate latched: the reply
  was withheld (secret_in_body)`), so a trial the verifier did not grade whose message names no
  cause (`the model gate latched` alone) is not counted against the model: it is `provider_error`
  (section 15).
- **Another model's call is sent again when it was not sent or the server failed.** For a model
  that is not a Chutes TEE model (Chutes' other models, and OpenRouter), a call that could not be
  sent (the connection could not be made, or writing the call failed) and an answer of 500 to 599
  other than 502, 503, 504 and 529 are sent again after a wait (2, 4, 8 and 16 s, then 30 s; the
  answer's `Retry-After` counts when it is longer, at most 30 s), within the call's deadline and at
  most 6 times for the call. A call whose connection ended after the whole call was written is not
  sent again: the provider may have received it. When the call still stands on such an end at its
  deadline or after the 6 resends, the trial is `failed` with `model_provider_error`, and the
  message names it in a fixed form (for example `the model gate latched: upstream 500 after 7` or
  `the model gate latched: the request could not be sent after 7`); a batch's `one_rerun_v2` runs
  such a trial again once (section 15). A call without a reply by its deadline ends the trial the
  same way (`the model gate latched: no reply by the call's deadline`).
- **A Chutes TEE model's call waits for an instance it can use.** An answer of 404, 409 or 410 that
  names the instance (Chutes' `Instance not found`, for example) takes that instance out of the
  run's calls until a later instance listing names it again, and out of this call until the call's
  next wait. The call goes at once to another checked instance. The same answer without an instance
  named takes none out: the call waits and is sent again. When no checked instance can take a call,
  or the instance listing cannot be read, the call waits and reads the listing again (after 20
  seconds, or longer when the run's listing rate holds it: one listing a minute, three for a run
  billed to your own Chutes account) until its deadline; only then does the trial end `failed` with
  `model_provider_error`, the message naming what the call stood on (for example `the model gate
  latched: model_attestation_unavailable; no listed instance is attested with an unused nonce`,
  after the answer the call stood on when it had one). When the agent's time runs out while a call
  waits, the message names the wait (`the model gate latched: model_attestation_unavailable; the
  trial ended while the call waited 312 s for an instance`). A listing that names only instances
  refused at the instance check ends the call at once.
- **New trials wait while the model is unavailable.** When as many trials of a run in a row as
  half its parallel trials (at least two) end on a model provider failure with no model call
  answered between, the runner VM starts no new trial for 1 minute, then starts one. When a model
  call is answered, the others start; when that trial also ends on such a failure, the wait doubles,
  up to 10 minutes. After an hour of such waits the run stops holding trials until a model call is
  answered again. A trial already running is never held or cut.
- **A Chutes TEE model's newly listed instances are checked when a call needs them.** Each
  instance listing names 5 of the chute's instances. When a fresh listing names no checked
  instance with an unused nonce, the runner VM checks up to 2 of its newly listed instances (the
  chute's evidence, Intel's collateral and NVIDIA's verdict, as before the first trial) and sends
  the call to one that passed. A run makes at most 24 evidence requests, each resend included. After
  an answered one the next waits a minute, for Chutes gives a caller a chute's evidence once a
  minute. After a request refused with 429 the next waits as long as the `Retry-After` says and up
  to 5 s more, at most 120 s, and the refused one does not count towards the 24; a run takes at most
  24 such refusals. Each run sends at most 3 requests in any minute, so that all runs at once stay
  below Chutes' 60 a minute. A check waits for its turn within the call's deadline. When the run's
  evidence requests are spent, or the call's deadline comes first, before
  the call has a checked instance, the trial is `failed` with `model_provider_error` and the
  message names which (`the model gate latched: model_attestation_unavailable;
  attestation_budget_exhausted: 24 evidence requests` or `the model gate latched:
  model_attestation_unavailable; the call's deadline passed before an instance`, after the answer
  the call stood on when it had one); a batch's `one_rerun_v2` runs such a trial again once
  (section 15). Every trial that ends on `model_attestation_unavailable` or
  `model_attestation_failed` names its cause after it.
- **Hosted runs of a Chutes TEE model are end-to-end encrypted to an instance the runner VM
  checked itself.** Every hosted Chutes run first reads Chutes' model list (without a key). When
  it marks the model TEE, the runner VM, before any trial, fetches Chutes' published measurement
  list and the chute's evidence (both without a key), the instance listing, Intel's DCAP
  collateral and NVIDIA's verdict on the GPUs, all directly over its own TLS, and checks I1-I7.
  Every model call then goes encrypted to an instance that passed, and each reply is decrypted and
  checked in the runner VM. A streamed reply arrives in chunks that the instance sealed one by one.
  The runner refuses a changed, added or repeated chunk and a reply that ends early; which chunks
  arrive, and in what order, rests on the route that relays them. Nothing is ever sent to such a
  model in plaintext: when no instance passes, the run stops `model_attestation_failed` (an
  instance was refused) or
  `model_attestation_unavailable` (nothing could be decided) before any trial; when no checked
  instance can take a call later, or a reply fails its checks, the trial ends `failed` with
  `model_provider_error` and the message names `model_attestation_failed` or
  `model_attestation_unavailable`. Non-TEE Chutes models and OpenRouter models are called
  without these checks and are not attested.

## 2. Install

```sh
uv venv --python 3.12 && . .venv/bin/activate
uv pip install git+https://github.com/chutesai/chutes-sandboxes
chutes-sandboxes login
```

The package needs Python 3.12, 3.13 or 3.14 and installs into the same environment as verifiers
(0.5.0 to 0.5.2, or 0.4.0) or Harbor (0.25.0 to 0.32.0). `login` prints a link and a code to approve
in a browser, and saves a key for this computer (section 5).

Every command has two forms: `chutes-sandboxes images` is `python -m chutes_sandboxes.images`, and
the same goes for `verify`, `verify-batch` (`verify_batch`), `models`, `batch`, `openshell` and
`e2ee`.

**The wheel from your site.** Your site serves the package as a wheel too
(`chutes_sandboxes-0.9.0-py3-none-any.whl` at this version), behind its sign-in; the site shows its
file name and sha256 next to the download. The site serves the wheel, and the chutes-attest wheel
below, to a signed-in session only: download them while signed in, from the site's token and client
page or at `$CHUTES_SANDBOX_URL` followed by `/client/download` (the client) and
`/client/download/chutes-attest` (on vms.chutes.ai,
https://vms.chutes.ai/api/sandbox/client/download and
https://vms.chutes.ai/api/sandbox/client/download/chutes-attest). Your personal sandbox token is
refused on these routes, and the site serves no wheel under `/dl/`. Compare the sha256 the site
shows, and install it only if the check passes:

```sh
echo "<sha256 shown on the site>  chutes_sandboxes-0.9.0-py3-none-any.whl" | sha256sum -c &&
  uv pip install ./chutes_sandboxes-0.9.0-py3-none-any.whl
```

**The verify extra.** Checking an evidence export's TEE evidence offline (section 9, "Verifying an
export offline") needs the `verify` extra with chutes-attest and the dcap-qvl version it pins
(0.5.3, from PyPI). The extra also holds cryptography to a tested range, `cryptography>=50.0.2,<51`
(from PyPI): the AMD SEV-SNP certificate chain carries a certificate whose serial number is not
positive, which cryptography 50.0.2 accepts with a warning and a later release may refuse, which
would fail the hardware check of every SEV-SNP TD. The range moves only after the SEV-SNP checks
pass under a newer release. The hardware check silences that one warning while it reads the chain
(no check uses that serial), so the command does not print it. The extra also installs PyJWT
(`pyjwt>=2.7.0,<3`, from PyPI), which reads NVIDIA's signed GPU verdicts when the command re-checks
a Chutes TEE model run's model calls. chutes-attest is not on PyPI: this repository holds its wheel
in `wheels/`, the site serves the same one beside the client, with its file name and sha256, and the
extra pins that exact build (`chutes-attest==0.8.5`, built from its public repository
https://github.com/chutesai/chutes-attest at tag `v0.8.5`, commit
`68b8c85979fdb11b3ae6ed6123fee9a864116ed2`; poetry-core 2.4.1's `build_wheel` run in that tag's tree
with `SOURCE_DATE_EPOCH=1795554900`, the commit's time, rebuilds the same bytes; another poetry-core
or no epoch gives other bytes). The extra needs Python 3.12. From this repository, uv installs both
wheels:

```sh
uv pip install 'chutes-sandboxes[verify] @ git+https://github.com/chutesai/chutes-sandboxes'
```

From your site, download it the same way, compare its sha256, then install both files together:

```sh
echo "<sha256 shown on the site>  chutes_attest-0.8.5-py3-none-any.whl" | sha256sum -c &&
  uv pip install './chutes_sandboxes-0.9.0-py3-none-any.whl[verify]' \
    ./chutes_attest-0.8.5-py3-none-any.whl
```

The rest of the package does not need the extra. Without it, the verify command still checks an
export whose TDs carry no quote, and refuses one that carries a quote (exit 2), saying what to
install.

## 3. verifiers

`ChutesBackend` is the runtime for verifiers 0.5.0 to 0.5.2, and `ChutesRuntime` the one for
verifiers 0.4.0. With both, each rollout has a sandbox of its own, and its egress is declared before
the sandbox exists. verifiers installs renderers and does not load with renderers 0.5, so name
`'renderers<0.5'` in the same install, as the README does for verifiers 0.5.2.

### verifiers 0.5

`ChutesBackend` (in `chutes_sandboxes.verifiers`) is a custom runtime, which verifiers builds from
its configuration:

```toml
[env.agent.runtime]
type = "custom"
import_path = "chutes_sandboxes.verifiers.ChutesBackend"
image = "python:3.12-slim"
allow = []
host_routes = ["*.tunnel.pinfra.io"]
```

The [README](../README.md) has a whole run with it, and a sandbox without an agent from Python.

- **Egress.** `allow` names the hosts the agent may reach. Without it the task's own network policy
  applies, and a start with neither is refused before any request (`egress_policy_required`).
  `allow = []` means no egress. `setup_allow` names the hosts of the setup phase, which ends before
  the agent starts. Its default is `["pypi.org", "files.pythonhosted.org"]`, because verifiers
  installs a relay from PyPI in every rollout. Harnesses on Node, Claude Code's and Codex's among
  them, also need `nodejs.org` and `registry.npmjs.org`, and on `python:3.12-slim`, which has no
  curl, `deb.debian.org`. Another image without curl, pip or Python 3.10 needs the hosts those come
  from. A sandbox you provision yourself reaches `setup_allow` until an agent starts in it. With
  `setup_allow=None` in Python, `allow` holds from the start.
- **The route to your computer.** The agent's model calls leave the sandbox through verifiers'
  tunnel to the interception server on your computer. `host_routes`, or
  `CHUTES_SANDBOX_HOST_ROUTES` (section 5), names the tunnel's host, exactly or as `*.suffix`. The
  agent phase alone reaches it, over https on port 443. A route to any other host is refused before
  the agent starts (`host_route_refused`), and the message names the host to declare. The
  suffix `*.tunnel.pinfra.io` is Prime's. It lets the agent reach every Prime tunnel, a host of your
  own only yourself. With a tunnel of type `custom`, verifiers listens at its port on all interfaces
  of your computer, over plain HTTP, and refuses requests without the rollout's secret.
- **Grading.** `[env.agent.scoring]` with `mode = "isolated"` grades in a second sandbox, which
  needs no setting here. To grade in the agent's sandbox, declare the hosts the grading reaches in
  `grading_allow`, each also in `allow`, or `[]` for none: egress never widens once the agent may
  have run. Without it such a grading is refused (`grading_policy_required`), and no reward stands.
  With `allow = ["*"]` nothing has to be declared.
- **The final check.** verifiers deletes the sandbox after the scoring and only logs what the delete
  raises. The result is therefore in the trace: `agent.runtime.chutes` has `sandbox_id` and
  `final_check`, which is `passed`, `pending`, `no sandbox` or `failed: <code>`. A reward beside a
  failed check stays. `require_final_check(trace)` raises `ChutesScoredFailure` for anything but
  `passed`, and in your environment's `finalize` it fails the episode:

  ```python
  import verifiers.v1 as vf

  from chutes_sandboxes.verifiers import require_final_check


  class CheckedEnv(vf.SingleAgentEnv):
      async def finalize(self, task, episode) -> None:
          for trace in episode.traces:
              require_final_check(trace)
  ```

  The second sandbox of an isolated grading is not in the trace: its failed check is only in the
  log. A sandbox you provision yourself (`provision_runtime`, `agent.provision`) raises a failed
  check when it ends.
- **Retries.** A rule for `ChutesPlatformFault` retries only rollouts whose agent never started:

  ```toml
  [[env.agent.retries.rules]]
  type = "ChutesPlatformFault"
  max_retries = 2
  ```

- **Concurrency.** Pass `-c 16` to `vf-run`: it starts 128 episodes at once by default, and an
  account runs up to 16 sandboxes. A create past them waits for the capacity wait (below) and then
  fails. The start counts in verifiers' setup limit (`timeout.setup`), and so do the boot of a new
  machine, that wait and the first import of an image.
- **Harnesses with a live process.** Claude Code, Codex and the other harnesses that verifiers talks
  to over standard input and output run as a background process of the sandbox. Each write to it and
  each read of its output is a recorded command. While it is quiet, the reads are about 12 an hour.
  `terminate` stops the process tree at once, as `kill` does. Where `sh` is dash, as in Debian's
  images, such a process gets only the environment variables whose names are letters, digits and
  underscores.
- **Other settings.** `image`, `workdir` (the task's, else `/app`), `build_ref`, `lifetime_seconds`
  (60 to 86400, 7200 by default), `tee`, `boundary`, `trust_domain`, `slot_class`, `api_url` and
  `ca_bundle`. verifiers refuses a name it does not know.
- **Refused:** a GPU, a `block` list, `agent_user`, Compose, tool servers in a sandbox of their own
  and memory snapshots.

### verifiers 0.4.0

```sh
uv pip install verifiers==0.4.0 'renderers<0.5'
```

`ChutesRuntime` (in `chutes_sandboxes.runtime`) runs in code of yours:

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

- **`ChutesConfig`.** With no `allow`, the start refuses before any create
  (`egress_policy_required`). `setup_allow` adds a setup phase; call `advance("agent")` after setup.
  `grading_allow` adds a grading phase within the agent's.
- **`Rollout`.** Start a `ChutesRuntime` yourself and give it to `Rollout` as `runtime=`, with its
  config as `runtime_config=` and your interception server as `interception=`. Open, step and close
  the rollout as `Agent.run` does, then stop the runtime: its stop raises a failed terminal check. A
  `Rollout` that makes its own runtime only logs a failed teardown, so the sample would stand
  without terminal evidence: once `verifiers_provisioning()` (below) has been used, such a rollout
  is refused before any sandbox exists. One rollout per sandbox: `prepare_setup` runs once. Give it
  `setup_allow`: without a setup phase the harness's install runs with the agent phase's egress, and
  the candidate counts as started at `begin`.
- **Never hand verifiers a `ChutesConfig` to build.** On verifiers 0.3.1, until
  `verifiers_provisioning()` is first used, `make_runtime` turns a `ChutesConfig` into its
  `SubprocessRuntime`, which runs the commands on your own host, not in a sandbox (0.4.0 refuses the
  type).
- **Host routes.** `ChutesConfig(host_routes=[...])`, or `CHUTES_SANDBOX_HOST_ROUTES` (section 5),
  declares the hosts of your interception server's tunnel: exact hosts or `*.suffix` entries, on
  port 443, in the agent phase only, never `*`. A `*.suffix` entry does not cover its apex, and
  `CHUTES_SANDBOX_EGRESS` still narrows them. `Rollout` passes the tunnel's routes to
  `prepare_execution` after setup. One whose host the agent phase does not declare, or that is not
  https on port 443, is refused with `ChutesRequestError` (`host_route_refused`), which names each
  host: with a setup phase the candidate never started, so fix the setting and run the sample again.
  - The tightest is a `CustomTunnelConfig(url="https://evals.example.com", port=8000)` as the tunnel
    of `InterceptionServerConfig`, with `host_routes=["evals.example.com"]`. verifiers binds the
    server on all interfaces at that port and serves plain HTTP, authenticated by a per-rollout
    secret. Your TLS reverse proxy or tunnel at that hostname, on 443, fronts it. This has run live
    with verifiers' `bash` harness.
  - verifiers' default Prime tunnel needs `host_routes=["*.tunnel.pinfra.io"]`, which lets the agent
    reach every Prime tunnel. It is not tested live.
- **The harness's setup egress** goes in `setup_allow`, with the task's own setup hosts. The default
  `bash` harness installs uv and the program's packages from PyPI:
  `setup_allow=["pypi.org", "files.pythonhosted.org"]` on an image with pip and Python 3.10 or
  later, such as `python:3.12-slim`. Without pip it runs astral.sh's uv installer, and without a
  suitable Python uv downloads one: add `astral.sh`, `releases.astral.sh`, `github.com` and
  `release-assets.githubusercontent.com`, and the image's package mirror when it has neither curl
  nor wget.
- **On 0.4.0 only:**
  - `read(path, max_bytes=...)` reads the file's size first and refuses a larger file with
    `payload_too_large` before any transfer. The sandbox stays usable.
  - A tool server in the sandbox is reached only from inside it: `expose` is refused
    (`harness_unsupported`). So is `with_user`, and a task that sets `agent_user` fails at harness
    setup.
  - **Harbor grading in the agent's sandbox.** verifiers' Harbor taskset calls
    `prepare_execution(None)` before it grades there, to restore unrestricted egress. Egress never
    widens once the agent may have run, so declare the grading's hosts in
    `ChutesConfig(grading_allow=[...])`, each also in `allow` or, for https on 443, in
    `host_routes`. The call then advances the sandbox to a grading phase with exactly those hosts.
    `*` or an entry outside the agent phase is refused before the create (`egress_policy_invalid`),
    and `grading_allow=[]` grades with no egress. Without it the call is refused with
    `ChutesScoredFailure` (`grading_policy_required`): nothing widens, and no reward stands.
  - **Harbor's separate verifier** (`[verifier].environment_mode = "separate"`) gets a fresh box
    from verifiers' own `provision_runtime`. Subclass `HarborEnv`
    (`verifiers.v1.tasksets.harbor.env`) so that `verifier_config(task)` returns
    `resolve_runtime_config(grader, HarborTask(verifier_box_data(task.data)))`, where `grader` is
    your `ChutesConfig` with `allow` and `setup_allow`, and so that `finalize` runs its parent
    inside `verifiers_provisioning()` from `chutes_sandboxes.runtime`:
    `with verifiers_provisioning(): await super().finalize(task, episode)`. Inside that block, and
    only in the task that entered it and the tasks it starts, verifiers builds a `ChutesRuntime` for
    a `ChutesConfig`. A failed terminal check of the box fails that grading attempt, and
    `verifier.retries` (default 2) grades again in a fresh box after any failure.
  - `grading_allow` and `verifiers_provisioning()` are not tested live.
- **Retries.** Leave whole-rollout retries off (`max_retries: 0`, the default): any retryable
  captured error retries the whole trace.

### Images, files and capacity

This holds for `ChutesBackend` and `ChutesRuntime`.

- **Images.** A name is resolved before any sandbox exists:
  - When the configured `image` (normalised as the API normalises references) equals the
    `upstream_reference` of a build listed in `GET /v1/sets`, the create sends that build's record
    sha as `build_ref`. Two listed builds with that reference and different record shas are refused
    with `image_ambiguous`.
  - Otherwise it is one of the images that `GET /v1/images` lists, and the create sends it as
    `repository@digest`. A name without a tag is `:latest`, else the repository's one digest. With
    several digests it is refused (`image_ambiguous`): write the tag. A tag your account has only
    with a digest (`name:tag@sha256:...`) starts from that digest, and is imported when there are
    several. A digest reference is never replaced.
  - A public Docker Hub or GHCR image your account does not have is imported first, and the log says
    so. The import reads the tag once: later sandboxes start from the same digest until
    `chutes-sandboxes images import <name>` reads the tag again. It waits while two imports of your
    account run. An image that can't be imported is a `ChutesRequestError` whose message says why. A
    registry that is busy and an import that takes over 35 minutes are a `ChutesPlatformFault`. If
    the start is cut, the import goes on, and a later start finds the image.
  - `build_ref` (a record sha, or `{set_id, task_id, variant}`, which the API resolves to the newest
    registration) skips the lookup. A lookup the site refuses, for a token it does not accept or an
    address without the API, is a `ChutesRequestError`; one that fails is a retryable
    `ChutesPlatformFault`. No sandbox exists in either case.
- **Writes.** A file write creates the parent with `mkdir -p`, then sends
  `PUT /v1/sandboxes/{id}/tar` with the same one-member archive (mode 0644) that the sandbox's file
  upload builds, cut at its end-of-archive blocks. The archive, header and end blocks included, may
  expand to at most 256 MiB, the sandbox's own limit, whatever it compresses to. The body sent is at
  most 30 MiB, the site's limit (section 5): a plain body carries up to 30 MiB − 1,536 B of file
  data for a short file name. Above that the body is gzipped if it then fits. Anything else is
  refused locally with `payload_too_large` before any request. The one new refusal is a rare 503
  `transcript_unavailable`, before anything is recorded, when the upload cannot finish within the
  sandbox's own memory or process budget. A relative path for `write`, `read` or a background
  process's log resolves against the workdir. Every path is sent in the sandbox's own form: `.` and
  `..` resolved on the path's text, and repeated and trailing `/` dropped. A path that names `/`, or
  whose `..` climbs above `/`, is refused with `invalid_request` before any request, and the sandbox
  stays usable.
- **Background processes.** `run_background` starts a process with its log path. The sandbox
  captures the process's standard output and standard error outside the container, records
  their digests when the process ends, and also appends them to the log file in the container,
  which the workload can write. It stores at most 64 MiB of each stream, while the log file
  receives every byte. Once the process has ended and the service has stored both streams,
  `read` of that log path returns the captured bytes (standard output, then standard error),
  each checked against its recorded digest.
  - `read` returns the log file while the process runs, while its streams are not
    stored yet, when either stream was cut at 64 MiB (the file then holds more), or when two
    processes share the log path.
  - Once the service has refused the process's view or a stream for good (a 4xx other than
    429, such as 405 from an API without the route, or 502 `transcript_unavailable` from a
    sandboxd before background capture), or a stream was cut, later reads of that path read the
    file without asking again. A 429 or another 5xx, left after the client's own resends, sends
    only that read to the file. After the streams stayed unstored over one read's re-reads, a
    later read asks once more, without waiting.
  - In Python, `SandboxClient.process` reads a process's state, exit and stream digests
    (`GET /v1/sandboxes/{id}/processes/{process_id}`). `stored_process` returns them once both
    streams can be read by digest (`GET /v1/sandboxes/{id}/outputs/{sha256}`), and
    `poll_process` returns the last view it read.
  - A start refused because too many processes or operations are live in the sandbox (429
    `too_many_operations`) is sent again under the same key.
- **Capacity and supported concurrency.** Capacity is on demand, up to the stack's maximum:
  `capacity.sandbox_role_max` in `GET /v1/auth/whoami`
  (`await SandboxClient().whoami()`), 69 on 2026-10-18.
  `capacity.sandbox_role_free` there is the warm sandboxes free right now. A create past them
  waits for a new sandbox, which takes about 2.5 to 3.5 minutes to boot,
  within the capacity wait. An account runs up to 16 sandboxes at a time, and
  a create past them waits for one to end. Meanwhile the runtime's `start` queues: its create,
  refused for capacity (429 `account_sandbox_cap` or `sandbox_quota_exceeded`, or 503
  `capacity_unavailable`), is retried every 10 s until a sandbox is ready for it or the capacity
  wait runs out (default 600 s;
  `set_capacity_wait(seconds)` or `CHUTES_SANDBOX_CAPACITY_WAIT`, 0 to 3600); then `start`
  raises a retryable, pre-start `ChutesPlatformFault` with the last refusal's code, the runtime
  has no sandbox, and nothing is left open. Whether the sample is retried is your harness's
  rule.
- **Terminal-Bench's own tests** (`tests/test.sh`, from Harbor's task template) install their tools
  when they grade: curl from the image's package mirror, uv by astral.sh's installer, then pytest
  and its report plugin from PyPI through `uvx`, and a Python when the script asks for one the image
  lacks. To grade such a task in the agent's sandbox, declare the hosts measured for it in both
  `allow` and `grading_allow`, so that the grading phase drops the model's route. The agent can
  reach them too. Tests whose hosts the agent must not reach are graded in a second sandbox instead.
  On verifiers 0.4.0 the same names are arguments of `ChutesConfig`:

  ```toml
  [env.agent.runtime]
  type = "custom"
  import_path = "chutes_sandboxes.verifiers.ChutesBackend"
  host_routes = ["evals.example.com"]
  setup_allow = ["pypi.org", "files.pythonhosted.org"]
  allow = [
    "http://deb.debian.org", "http://archive.ubuntu.com", "http://security.ubuntu.com",
    "https://astral.sh", "https://releases.astral.sh", "https://github.com",
    "https://release-assets.githubusercontent.com", "https://pypi.org",
    "https://files.pythonhosted.org",
  ]
  grading_allow = [
    "http://deb.debian.org", "http://archive.ubuntu.com", "http://security.ubuntu.com",
    "https://astral.sh", "https://releases.astral.sh", "https://github.com",
    "https://release-assets.githubusercontent.com", "https://pypi.org",
    "https://files.pythonhosted.org",
  ]
  ```

- **The TEE.** `tee` chooses Intel TDX (`tdx`), AMD SEV-SNP (`sev-snp`) or either (`any`, the
  default); see [section 12](#12-choosing-a-tee).

## 4. Harbor

- **Loading.** `-e chutes_sandboxes.harbor:ChutesEnvironment`.
- **Images.** `--ek catalog_set=<set_id>` (for example `terminal-bench-2`) takes each trial's
  image from that set in the signed task list: the adapter reads `GET /v1/sets` once per process,
  and the task id is Harbor's environment name (the task's short name). A task the set does not
  list is refused
  with `task_not_listed`, and a listed task without an image with `image_build_required`, both
  before any sandbox exists. Without `catalog_set`: `--ek build_ref=<record sha>` (or
  `{set_id, task_id, variant}`, which the API resolves to the newest registration),
  `--ek image=<name or repository@digest>`, or the task's own `docker_image`. An image your account
  does not have is imported first (section 3, "Images, files and capacity").
  `catalog_set` with `build_ref` or `image`, or `build_ref` with `image`, is refused. A separate
  verifier with an image of its own takes `--ek verifier_build_ref=<record sha>` or
  `--ek verifier_image=<name or repository@digest>`, else its environment's `docker_image`; the
  agent's settings never apply to it. That image too is looked up, and imported when your account
  does not have it, before the agent's sandbox is made.
- **Sources.** A Harbor set's source field in `GET /v1/sets` is a git repository at a commit
  (`kind: "git"`: `name` the repository, `pin` the commit, `path` the set's directory) or a
  generated tree (`kind: "generated"`): task directories Chutes writes with a pinned generator from
  pinned upstream inputs, for a benchmark that does not ship Harbor tasks. Its `name` is the
  generator (`chutes-sandboxes:catalog/bench_<name>.py`), its `pin` the sha256 of the one archive
  the generator wrote, and its `path` `tasks`. Every task's tree digest is checked against that
  archive before a build or a trial uses it, as a git task's is against its commit.
- **The TEE.** `--ek tee=tdx`, `--ek tee=sev-snp` or `--ek tee=any` (the default) chooses the TEE
  of every sandbox the trial creates, a separate verifier's included; see
  [section 12](#12-choosing-a-tee).
- **Capacity and concurrency.** Sandboxes start on demand up to `capacity.sandbox_role_max`
  (section 3): a trial past the free warm sandboxes waits about 2.5 to 3.5 minutes for a new one,
  so `-n` above the warm count is fine. A create refused for capacity is retried until the
  capacity wait runs out (`--ek capacity_wait_seconds=<0-3600>`; otherwise
  `CHUTES_SANDBOX_CAPACITY_WAIT`, default 600 s); then the trial fails with a pre-start
  `ChutesPlatformFault`, which Harbor retries only under `--max-retries`
  (default 0); `--max-retries 1` with the retry settings below is a reasonable choice. A trial
  with a separate verifier uses a second sandbox for grading, and a multi-step task one per step.
  A grader starts after the agent has run, so a grader that cannot be created (a refused create,
  the capacity wait run out, or a connection failure before the request was sent) raises
  `ChutesScoredFailure`, which is never retried, and the trial has no reward. In a task
  without steps it is the trial's exception. In a task with steps, at any
  step, an earlier one included, Harbor records it on that step's result and ends the task
  there: the trial has no reward and no trial-level exception. It is a `ChutesPlatformFault`
  only when the agent sandbox's `candidate_started` is known `false`.
- **Versions.** Harbor 0.25.0 to 0.32.0: the adapter's tests run on both. On a version outside 0.24
  to 0.32 a sandbox has no setup phase: it starts with the agent phase's hosts, and the candidate
  counts as started at `begin`. Command strings run under Bash (`["bash", "-c", command]`).
- **When the agent fails.** From Harbor 0.26 the verifier still runs after an error of the agent,
  and Harbor counts its reward unless `reward_valid` in the trial's `result.json` is false. Harbor
  0.25 ends such a trial without a reward. A trial whose sandbox failed has no reward on either.
- **Options.** An `--ek` name the adapter does not know is refused before any sandbox
  (`invalid_request`), and so is one that Harbor sets itself: `network_policy`,
  `phase_network_policies`, `mounts` and `auto_mounts`.
- **Supported:** single-step tasks with a shared verifier, and single- or multi-step tasks with a
  separate verifier, Harbor's default for new tasks. A task of more than one step must set
  `multi_step_reward_strategy = "final"`. **Refused:** a multi-step task with a shared verifier
  on any step; a task of more than one step under `mean` (Harbor's default when the task sets no
  strategy) or with `min_reward` on a step before the last; compose; IP or CIDR allowlist
  entries; regrading a finished trial; and a separate verifier whose image needs a build
  (`harbor init`'s `tests/Dockerfile` without a `docker_image`), refused before the agent's sandbox
  unless `verifier_build_ref` or `verifier_image` names a built one. Terminal-Bench 3.0 to 4.1 and
  DeepSWE v1.1 have such verifiers: run them as hosted runs.
  Hosted runs take single-step tasks with a separate verifier (a set graded `separate_verifier`;
  "Hosted separate verifiers" below) and no multi-step tasks. **Installed agents:** refused when
  they would call a Chutes TEE model ("Chutes TEE models" below) or take a key of your shell along
  ("Installed agents take their key along" below). Any other one runs inside the sandbox.
- **Separate verifiers.** For a single-step task, and for a multi-step task's last step, Harbor
  stops the agent environment, and the adapter deletes its sandbox, before the verifier's
  environment starts. At an earlier step of a multi-step task the agent sandbox stays live, with
  any process the agent left running, while that step's grader runs, and the next step continues
  in it. The verifier's environment is a new grader sandbox, from the verifier's own image or,
  when the verifier runs on the task's environment, from the agent's image. Only what Harbor
  hands the verifier crosses into it:
  - the task's declared artifacts, which Harbor copies through a tar with Python's `data`
    filter (no link that leaves the artifact, no special files, no setuid or setgid bit) before
    the adapter sends them as an archive of regular files and directories;
  - the tests, unless the verifier image holds them;
  - the task's environment directory, when the verifier runs on the task's environment.

  The tests never enter the agent sandbox: Harbor uploads them to the grader only, and the
  adapter refuses an upload under `/tests` into the agent sandbox of such a trial
  (`task_unsupported`). Describe such a result as graded in a clean grader sandbox that received
  only the task's declared artifacts.
- **Hosted separate verifiers** (a set graded `separate_verifier`: Terminal-Bench 3.0 to 4.1,
  DeepSWE v1.1, TB-Science; run spec v5). The runner runs Harbor's own separate path, single-step
  tasks only:
  - the agent sandbox, from the task's `agent_ready`, runs the agent; then the task's
    `[[verifier.collect]]` hooks (DeepSWE's writes `git diff --binary <base> HEAD` to
    `/logs/artifacts/model.patch`), each a recorded exec in the agent sandbox; then one recorded
    exec (`true`) that marks the start of the artifact collection, so that the artifacts are
    exactly the agent sandbox's downloads after its last exec. Harbor's checks of each artifact's
    kind are `GET /v1/sandboxes/{id}/stat`, never a command, and nothing is put into the agent
    sandbox after its agent phase (Harbor's copy of the agent's logs back into it is not sent);
  - the agent sandbox is deleted, and the grader starts from the task's `grader_ready` (the
    verifier image, which holds the tests) on the run's grader plan: no egress while the
    artifacts are uploaded, then the set's grading hosts (the run's allowlist R) for the test run,
    or no egress at all when R is empty;
  - the grader receives exactly the bytes the agent sandbox's downloads returned, at the path each
    came from: an artifact directory's archive as `GET /v1/sandboxes/{id}/tar` returned it,
    through `PUT /v1/sandboxes/{id}/tar`, and an artifact file's bytes as
    `GET /v1/sandboxes/{id}/files` returned them, through `PUT /v1/sandboxes/{id}/files`. An
    archive holding a setuid or setgid bit, a device or FIFO, or a link that leaves it (what
    Harbor's `data` filter would change), or one over one upload (30 MiB, or what the sandbox
    takes in one upload: 256 MiB expanded, 65,536 members), fails the trial before any upload.
    A trial whose grader received no artifact, or not every artifact its agent sandbox
    downloaded (the agent removed its artifacts directory, or a download failed), is `failed`,
    never scored;
  - the trial result (`chutes.sandbox-trial-result.v2`) lists each transfer in `artifacts`
    (`path`, `agent_download_seq`, `grader_upload_seq`, `sha256`, `bytes`), and its verdict is the
    grader's reward file. The cross-check's J16 binds them: see section 9.
- **Paths.** In a trial with a separate verifier, Harbor's checks of whether a path is a directory
  or a file (`is_dir`, `is_file`) are `GET /v1/sandboxes/{id}/stat` reads, never commands in the
  sandbox; other trials keep Harbor's own check. Every path a check, download or upload names is
  sent in the sandbox's own form: `.` and `..` resolved on the path's text, and repeated and
  trailing `/` dropped, so an artifact a task declares as `/app/evalbench/` is sent as
  `/app/evalbench`. A path that is not absolute, that names `/`, or whose `..` climbs above `/`
  is refused with `invalid_request` before any request, and the sandbox stays usable. Only a
  directory's upload may name `/`: Harbor puts a prebuilt-image task's `environment/` there when
  neither the task nor its image names a workdir.
- **Multi-step tasks.** One agent sandbox runs every step, and each step's verifier gets its own
  grader. The trial's reward is the last step's: a task of more than one step must set
  `multi_step_reward_strategy = "final"`, and only its last step may set `min_reward`. Under
  `mean`, Harbor leaves a step without a reward out of the average, so a failed barrier at a
  later step would leave the earlier steps' rewards standing. Every step's agent phase must allow
  the same hosts. A task whose environment baseline is narrower than its agent phase is refused:
  after a step the sandbox cannot return to the wider agent phase.
- **Uploads.** `upload_file` creates the target's directory with `mkdir -p`, then sends the
  one-member archive of section 3 (mode 0755 for an executable source, else 0644) through
  `PUT /v1/sandboxes/{id}/tar`, with the same caps and refusals.
- **Egress.** `public`, Harbor's default, gives public egress (`*` on ports 80 and 443); an explicit
  allowlist (`--ek egress_allow=...` or `CHUTES_SANDBOX_EGRESS`) narrows it and never widens it.
  It narrows every sandbox of the trial, graders included.
- **Egress per phase.** Each sandbox's plan follows Harbor's phases. A pair of phases neither of
  which lies within the other, a separate verifier's among them, is refused before the agent's
  sandbox (`harbor_policy_unsupported`).
  - **Agent sandbox:** `setup` is the environment baseline until the agent phase, and `agent` is
    the agent phase. `grading` is the shared verifier's phase or, with a separate verifier, the
    baseline when it lies within the agent phase: Harbor restores the baseline after the agent and
    collects the artifacts in it.
  - **Grader:** the verifier environment's baseline while Harbor uploads the artifacts, then the
    verifier phase for the tests. A narrower verifier phase is the grader's `grading` phase; a
    wider one follows a `setup` phase that holds the baseline.
  - **Harbor's additions:** run-specific hosts (`--allow-agent-host`, `--allow-environment-host`,
    the verifier's) and Harbor's inference host, which it adds to the agent phase for an
    installed agent, arrive in Harbor's phase policies and are mapped as given. The inference
    host is reachable in the agent phase only. An explicit allowlist without it refuses the trial
    (`egress_not_narrowed`).
- **The finalization barrier.** A reward is returned only after the sandbox is deleted and its
  transcript is complete, with a `verified` attestation; in the verifier-directory download the
  adapter waits up to 120 s for that, and otherwise Harbor records no `verifier_result`. After
  the barrier, Harbor's policy restore is a local no-op that never masks the verdict. A grader's
  barrier also covers
  the agent sandbox:
  - the agent environment must have no recorded failure;
  - once Harbor has stopped it (a single-step task, or the last step), its transcript must be
    `complete` and its attestation `verified`;
  - at an earlier step it is still running, so its attestation must be `verified` and its
    transcript not `incomplete`.

  A failed barrier at any step of a multi-step task withholds the whole trial's reward: that
  step gets no reward, Harbor ends the task there, and the trial takes that step's reward, so it
  has none. A multi-step trial therefore has a reward only when its last step's barrier passed,
  after the agent sandbox's transcript was final.
- **Timeouts.** Finalization runs on top of the benchmark's grading budget. For direct use, raise
  Harbor's verifier budget by at least 600 s (`--verifier-timeout-multiplier`, or the job's
  `verifier.override_timeout_sec`), pass
  `--ek grading_exec_timeout_sec=<the task's verifier timeout>`, and set
  `--environment-build-timeout-multiplier` so that the start budget is at least 1,800 s (a 600 s
  capacity wait, up to 960 s of start wait, and the task's setup). Otherwise a grading run that
  ends near its limit can lose a pass it earned to `VerifierTimeoutError`. The first import of an
  image counts in the start budget too. When the start is cut, the import goes on, and a later trial
  finds the image.
  `--ek lifetime_seconds=<n>` sets the sandbox lifetime
  (default 7200). A grader starts within the same environment start budget, and
  `grading_exec_timeout_sec` bounds each of its commands.
- **Retry settings.** Use the job's `RetryConfig` with
  `include_exceptions={"ChutesPlatformFault"}` and `exclude_exceptions` containing
  `"ChutesScoredFailure"`; Harbor checks exclusions first.

```yaml
environment:
  import_path: chutes_sandboxes.harbor:ChutesEnvironment
  kwargs:
    grading_exec_timeout_sec: 3000
    lifetime_seconds: 9660
verifier:
  override_timeout_sec: 3600
retry:
  max_retries: 1
  include_exceptions: [ChutesPlatformFault]
  exclude_exceptions: [ChutesScoredFailure, AgentTimeoutError, VerifierTimeoutError]
```
- **Binding.** For hosted results that the API validated, the verdict is bound to a TD record. For
  direct use, the adapter matched the service's content digest and record sequence for the reward
  file it returned: the grader's with a separate verifier, one per step.
- **Evidence plugin.** `harbor run ... --plugin chutes_sandboxes.harbor:ChutesEvidencePlugin`
  writes `artifacts/chutes-evidence.json` in each trial's directory. It lists:
  - each sandbox of the trial, with its role (`agent`, `verifier` or patch transfer's `grader`),
    Harbor's session handle and its egress plan digest;
  - each sandbox's attestation state, session digest and transcript state, record count and head
    digest, as the adapter last read them at a barrier;
  - the reward bindings, and the patch-transfer record;
  - each sandbox's boundary, and the trial's grading placement and `leaderboard_eligible`
    ([section 13](#13-trust-boundary)). That flag covers the boundary only: the plugin reads no
    signed task list, so it does not apply the online-grading exception (a grader that can reach
    a host serving the project's own later source, section 7) or judge the trial's egress. For a
    hosted run, `python -m chutes_sandboxes.verify` and `verify_batch` apply both.

  - the trial's model route: its agent and model, where its calls went, and its label:
    "E2EE · attested TEE instance (verified by your client)", or "not attested" and why (next
    item);
  - for a trial whose calls went through the local E2EE gateway, the gateway's record as of the
    trial's end, copied to `artifacts/chutes-model-attestation.jsonl`, with its sha256, its
    number of records and the trial's own calls in it.

  Harbor's trial archive includes `artifacts/`, so a Harbor Hub upload carries the file. It holds
  references; the evidence itself is each sandbox's export.
- **Chutes TEE models.** A Chutes TEE model (Chutes' model list marks it `confidential_compute`,
  or its id ends in `-TEE`) is called only end-to-end encrypted to an instance whose attestation
  your client checked, through the local E2EE gateway ("Local E2EE gateway" below).
  - `--plugin chutes_sandboxes.harbor:ChutesE2EEPlugin --plugin-kwarg key_file=<file>`, the file
    holding your Chutes key, starts one gateway on loopback for each Chutes TEE model the job's
    agents call, checks that model's instances before the first trial (the job does not start
    if none passes), and points each such trial's agent at its own path of the gateway
    (Harbor's `base_url`, which takes precedence over the agent's `api_base` and environment).
    With a second plugin in the same command, name this one:
    `--plugin-kwarg chutes_sandboxes.harbor:ChutesE2EEPlugin.key_file=<file>`.
    Its other options are `max_instances` (default 2), `collateral_source` (`intel-pcs` by
    default), `timeout` (seconds, default 30) and `host` (a loopback address, default
    `127.0.0.1`). Each gateway's record is in the job directory, under
    `chutes-model-attestation/<model>/`. Harbor still checks, before the job, that the model's key
    variable is set (`CHUTES_API_KEY` for `chutes/<model>`); the agent sends that key only to the
    gateway on loopback, which does not use it. An agent with `n_concurrent` keeps one pool.
  - Without the plugin, point the agent at a gateway you started yourself, for Terminus-2 with
    `--ak api_base=<the gateway's URL>` and the model `openai/<model>`.
  - Before any sandbox, the adapter reads each trial's agent from the trial's `config.json` and
    refuses (`model_e2ee_required`, a request error) a trial whose agent would reach a Chutes TEE
    model any other way: a `chutes/<model>` model, a `--base-url` or `api_base` under
    `chutes.ai`, or a base URL set only in the agent's environment or yours (`OPENAI_BASE_URL`
    and `OPENAI_API_BASE`; for a `chutes/` model also `CHUTES_BASE_URL` and `CHUTES_API_BASE`).
    An installed agent calls the model from inside the sandbox, where a gateway on your machine
    cannot be reached, so it is refused when its calls would go to a Chutes TEE model, and so is one
    whose `--allow-agent-host` names a `chutes.ai` host. An agent whose base URL is another
    address (such as `ANTHROPIC_BASE_URL` in your shell, for `claude-code`) is not on a Chutes
    route; the next item applies to it. A simulated user's model (`--user-agent`,
    `--user-model`) is checked the same way, and so is a trial that runs in an attached sandbox. A model that Chutes' list carries without
    confidential compute is called as configured, labelled "not attested"; a model the list does
    not carry, or a list that cannot be read, is refused. A loopback base URL that is a gateway of
    another model is refused; any other local server is labelled "not attested".
  - `CHUTES_SANDBOX_MODEL_E2EE=off` runs such a trial anyway, in plaintext, and the evidence
    plugin records it as "not attested (CHUTES_SANDBOX_MODEL_E2EE=off)". With it the plugin starts
    no gateway.
  - Limits: code inside a sandbox with public egress can still reach `llm.chutes.ai` in
    plaintext, and a local proxy that forwards to Chutes looks like any other local server.
  - No live Harbor job has called a Chutes TEE model this way.

- **Installed agents take their key along.** An installed agent (`claude-code`, `codex`,
  `mini-swe-agent` and Harbor's others) runs inside the sandbox, and Harbor puts the model key it
  finds in the agent's env or in yours on the agent's commands. The secret-env guard (section 5)
  keeps a secret of your shell out of the sandbox, so the adapter refuses such a trial with
  `secret_env_refused`, a request error, before any request, and names the variable. The same goes
  for an `--ae` value that holds such a secret, whatever the agent. An agent that calls the model
  from your machine, such as `-a terminus-2`, needs no key in the sandbox. To let the key in, name
  its variable: `CHUTES_SANDBOX_ENV_ALLOW=ANTHROPIC_API_KEY`. The adapter reads the key with
  Harbor's own resolution. For `claude-code` it also reads `CLAUDE_CODE_OAUTH_TOKEN` and, for
  a model on Bedrock, `AWS_BEARER_TOKEN_BEDROCK`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
  `AWS_SESSION_TOKEN`. An agent that reads another key itself (such as `cursor-cli`) is refused at
  its first command that carries the key, in the sandbox.

### Model check

Check a Chutes model before a Harbor or verifiers run with
`python -m chutes_sandboxes.models check <model>`: a wrong name, a missing or refused key or a
rate limit shows in seconds, not as an agent timeout minutes later.

- **Listing.** The site's `GET /v1/models` must list the model id (the models a hosted run can
  name, section 9); otherwise the line says it is not listed and names close matches. It reads
  the address and the key that every command reads (section 5); without a key this check is
  skipped.
- **Endpoint.** One chat completion of one output token (the message "ok") to the Chutes
  inference API, https://llm.chutes.ai/v1, with your model key: `CHUTES_API_KEY`, else
  `OPENAI_API_KEY`, the order litellm uses for that API base. The line gives the HTTP status and
  its meaning (200 the key and the model work; 401 or 403 the key; 400 or 404 the model; 429 rate
  limited; 5xx the provider) and the latency. Without either variable it reports no key.
  `--no-call` skips this check.
- **Chutes TEE models.** For the Chutes inference API the plaintext call goes only for a model
  that Chutes' model list (https://llm.chutes.ai/v1/models, read without a key) carries without
  confidential compute, and its line ends "not attested". A TEE model (`confidential_compute`
  true, or an id ending in `-TEE`), a model the list does not carry, or a list that cannot be read
  is refused without a call: check a TEE model with `--e2ee` (next item).
  `CHUTES_SANDBOX_MODEL_E2EE=off` sends the plaintext call anyway, labelled "not attested".
- **Attested end-to-end encryption.** `--e2ee --key-file <file>`, the file holding your Chutes
  key, checks a Chutes TEE model end to end: the model's `chute_id`, Chutes' published TEE
  measurement list, the model's E2E-capable instances, their evidence fetched with a fresh nonce
  (by default one call for all instances, which Chutes answers without a key for a public chute;
  `--evidence-route instance` asks each instance separately, with your key) and checked here
  (Intel TDX quote and collateral, debug off, the instance key bound to the nonce, the
  attestation key's signature, a measurement in Chutes' list, NVIDIA's verdict on its GPUs),
  then one call of one output token encrypted end to end to an instance that passed,
  and its decrypted reply. Each step prints one line, and the last line says `attested: yes` or
  `attested: no`. The key is read only from that file; a key on the command line is refused, and
  `CHUTES_API_KEY` is not used for this check. It needs the `e2ee` extra. NVIDIA's verdict on
  each instance's GPUs is asked of NVIDIA's attestation service directly, without a key, and its
  signed answer is checked here against NVIDIA's key set, under the rule for the GPUs'
  architecture: Hopper GPUs must all run in NVIDIA's Protected-PCIe mode, and Blackwell GPUs must
  all sign NVIDIA's multi-GPU passthrough mode (MPT); either way the evidence must cover exactly
  the GPU count of the matched measurement, each GPU with its own device certificate, and any
  other architecture, or a mix, is refused. NVIDIA is asked in the claims version for the layout of
  the GPUs' signed reports: 3.0, or 4.0 for the layout newer NVIDIA drivers write (client 0.8.11). An instance whose evidence names exactly one
  Blackwell GPU passes when that GPU signs NVIDIA's single-GPU passthrough mode (SPT),
  and the check states: "This instance runs as a pod on 1 of its TDX VM's GPUs. The VM (Intel
  TDX, measured image) and this pod's GPU (NVIDIA's verdict, SPT) are attested. The VM's other
  GPUs and the other chutes' pods that share the VM are not checked." Its instance line names the
  shared VM from the matched measurement's GPU count ("I1-I7 pass; I7 nvle, shared VM: 1 of 8 GPUs
  attested (SPT)"). Any other count or mode is refused. For Hopper the NVSwitches and the
  Protected-PCIe setup between the GPUs are not checked; for Blackwell the NVLink encryption
  between the GPUs, the NVSwitches and the host's NVLink fabric management are not checked.
  Without that answer no
  instance passes and nothing is encrypted to any key. `--save <dir>`
  writes every answer to a new directory, and `--dry-run` prints the exact URLs and steps without
  sending anything. No live run of this check has ended `attested: yes`.
- **Result.** One line per check. The exit status is 0 only when every check that ran passed, 1
  when one failed, and 2 for a usage error. `--timeout` limits each check (30 s by default), and
  `--help` lists the options, among them another inference API base. The command has run against
  Chutes' live service (first on 2026-11-08).

### Local E2EE gateway

`python -m chutes_sandboxes.e2ee serve --model <Chutes TEE model> --key-file <file>` runs an
OpenAI-compatible chat-completions endpoint on loopback. It sends each call end-to-end encrypted
to a Chutes TEE instance whose attestation it checked itself, with your key, and hands back the
decrypted reply. It needs the `e2ee` extra. `ChutesE2EEPlugin` (section 4) starts the same gateway
for a Harbor job.

- **Before it serves**, it makes the checks of the model check's `--e2ee` (above), in the order the
  hosted runner makes them: Chutes' model list, Chutes' published measurement list, the chute's
  evidence (one call without a key, under a random nonce), the instance listing (your key), and
  for each listed instance (2 by default; `--max-instances`) Intel's collateral and NVIDIA's
  verdict on its GPUs, then the instance checks. Each step prints one line. When no instance
  passes, it serves nothing and exits 1.
- **Each call.** The request must name the model and must not contain your key. It is encrypted
  to an instance that passed, sent to Chutes with your key, and its decrypted reply must be a chat
  completion naming the model. Otherwise the agent gets a 502 with an OpenAI-shaped error, and
  nothing is ever sent in plaintext. A request with `stream: true` is sent whole, and its reply
  comes back as one server-sent event. When the listing's single-use nonces run out, it is
  fetched again, and an instance it names for the first time is checked before any call is
  encrypted to it. A refused nonce fetches the listing again, an instance that is gone or failing
  is left for another, and a busy one is retried within the call's 540 s. Each call waits for its
  reply within those 540 s; `--timeout` (30 s by default) bounds the attestation calls and only
  the connect of a call. A call whose request was sent is never sent again: when its reply does
  not come within the 540 s, or the connection ends before a reply, the agent gets a 502 naming
  the instance failure. Only a request that could not be sent (the connect failed) is sent again,
  after a short wait. A reply that does not decrypt, a reply naming another
  model, or a refusal of the encrypted request stops the later calls of that trial.
- **Where.** It prints `serving:` and its base URL, http://127.0.0.1:PORT/g/TOKEN/v1, and
  listens on loopback only, under that random path. The URL http://127.0.0.1:PORT/g/TOKEN/t/NAME/v1
  records the calls under NAME. `<base URL>/models` lists the model. Ctrl-C stops it.
- **The record.** `--record <dir>` (a new or empty directory; by default `chutes-e2ee-<time>` in
  the current directory) holds `chutes-model-attestation.jsonl` and `bodies/`. The file has one
  line per record, each naming the sha256 of the line before it, in the hosted runner's record
  form: every call to Chutes, Intel and NVIDIA with the digests of its request and answer, each
  instance's checks, and each encrypted call with its instance and the digest of what was sent.
  `bodies/` holds every answer and every plaintext request and reply, by sha256. The evidence
  re-verifies offline from these files; which instance answered each call is your client's own
  account, so it is labelled "verified by your client". Your key is never printed or recorded,
  and no request is stored as encrypted.
- **What is checked** is what the model check states: a genuine Intel TDX VM (debug off, its TCB
  status shown), the instance's key bound to the nonce, a measurement in Chutes' published list as
  fetched, and NVIDIA's verdict on each of its GPUs under the rule for their architecture (for
  Hopper, Protected-PCIe mode, the NVSwitches and the Protected-PCIe setup between the GPUs not
  checked; for Blackwell, multi-GPU passthrough mode, the NVLink encryption between the GPUs,
  the NVSwitches and the host's NVLink fabric management not checked; for one Blackwell GPU,
  single-GPU passthrough mode: the instance runs as a pod on 1 of its TDX VM's
  GPUs, and the VM's other GPUs and the other chutes' pods that share the VM are not checked).
  Which
  Chutes deployment
  answers is Chutes' choice, the model name is the one it reports, and the weights are not
  attested.
- `--dry-run` prints the steps and URLs and sends nothing. The gateway has carried live calls:
  on 2026-12-09, 480 calls to Kimi K3 TEE, each encrypted end to end to one of 3 instances it had
  checked. The `serve` command itself is not tested live.

## 5. Variables

- **The saved key.** `chutes-sandboxes login` signs this computer in to vms.chutes.ai and saves an
  API key in `~/.chutes/sandboxes/key.json`. The key works for sandboxes only and lasts 30 days. The
  commands, `Sandbox` and the adapters use it when neither variable below holds a key, and only for
  https://vms.chutes.ai/api/sandbox. `chutes-sandboxes logout` revokes it and removes the file.
- `CHUTES_SANDBOX_URL`: the sandbox API base URL your site gives, without `/v1`: the address the
  site serves the API at, with its path prefix (on vms.chutes.ai, https://vms.chutes.ai/api/sandbox;
  the site's origin alone is its web pages). The client keeps the prefix and appends `/v1/...`. For
  vms.chutes.ai it is optional. A key that is not of that site's form (`vsbx1.` or `cvk_`) needs it.
- `CHUTES_SANDBOX_TOKEN`: your personal API token, made on your site's account page after you
  sign in with your Chutes account (on vms.chutes.ai, https://vms.chutes.ai/sandboxes/token/).
- `CHUTES_VMS_API_KEY` (optional): a vms API key (`cvk_...`) with the `sandbox` scope, read when
  `CHUTES_SANDBOX_TOKEN` is unset or empty; `CHUTES_SANDBOX_TOKEN` may hold such a key too. The
  site answers a key's own refusals itself, before anything reaches the sandbox API:
  `key_invalid`, `key_expired` and `key_revoked` (401), `key_scope_missing`,
  `key_account_not_admitted` and `chutes_billing_not_granted` (403), and
  `api_key_rate_limited` (429). The secret-env guard refuses an environment value carrying the
  key, as it refuses one carrying the token.
- `CHUTES_SANDBOX_EGRESS` (optional): narrows egress, as `none` or a comma-separated list of hosts
  and `*.suffix` entries (ports 80 and 443). Without it, Harbor's `public` gives public egress,
  which is SNI-checked, platform-excluded and recorded for each egress broker connection.
  verifiers' runtimes have no default: with no `allow` they refuse before any create, so pass
  `allow=[]` or the hosts. Harbor's `-e` path is unchanged. Narrowing through this variable is
  not yet tested live.
- `CHUTES_SANDBOX_HOST_ROUTES` (optional): the default for `host_routes` of verifiers' runtimes, a
  comma-separated list of hosts and `*.suffix` entries that a rollout's routes reach
  (port 443, the agent phase only, never `*`; section 3).
- `CHUTES_SANDBOX_ENV_ALLOW` (optional): host-variable names the secret-env guard lets through.
- `CHUTES_SANDBOX_MODEL_E2EE` (optional): `off` lets a Chutes TEE model be called without
  end-to-end encryption to an attested instance, in plaintext: the model check's plaintext call,
  and a Harbor trial that reaches the model directly (section 4, "Chutes TEE models"). Such a call
  is labelled "not attested". Any other value has no effect.
- `CHUTES_SANDBOX_TEE` (optional): the TEE a sandbox you create asks for when nothing else names
  one, `tdx`, `sev-snp` or `any` (the default; section 12). `--tee`, `tee` in verifiers and
  Harbor's `--ek tee` take precedence. Any other value is refused before any request.
- `CHUTES_SANDBOX_CAPACITY_WAIT` (optional): seconds a create refused for capacity keeps being sent
  again under its key, 0 to 3600 (default 600). A create of an account that already runs its 16
  sandboxes (429 `account_sandbox_cap`) waits the same way. A create refused at the request rate
  limit (429 `rate_limited`) is sent again the same way, after its `Retry-After`. It is read when a
  client is created; `chutes_sandboxes.client.set_capacity_wait()` and Harbor's
  `--ek capacity_wait_seconds` take precedence. A value outside that range is refused before any
  request.
- `CHUTES_SANDBOX_PLATFORM_ENDPOINTS` (optional): the path of a
  `chutes.sandbox-platform-endpoints.v1` document (or `chutes_sandboxes.plans.set_platform_endpoints(<path>)`,
  which takes precedence). With it, an allowlist rule that names one of the platform's own
  endpoints is refused locally (`egress_policy_invalid`, reason `platform_endpoint`) before any
  request; an invalid document is refused. Without it the package names no platform endpoint and
  the API's own check at create refuses such a rule before any sandbox is allocated.
- **The signed task list.** Before Harbor's `catalog_set` or the listed-build lookup of section 3
  uses anything from `GET /v1/sets`, the client checks the reply's exact bytes against the signed
  catalog statement the API serves beside it: the publisher's signature, the stack's environment and
  origin, the statement's validity window, and the task list's sha256, length and sets. By default
  the origin is `CHUTES_SANDBOX_URL`'s (without any path prefix) and the key is the one the package
  has built in for that origin. Three optional variables replace them:
  `CHUTES_SANDBOX_CATALOG_AUDIENCE` (the stack's origin, when you reach the stack by another one),
  `CHUTES_SANDBOX_CATALOG_KEY` (the path of the publisher's public key, PEM; required for any origin
  without a built-in key) and `CHUTES_SANDBOX_CATALOG_ENVIRONMENT` (`vms`, for such
  an origin). The highest statement sequence accepted for each origin is kept in
  `<user cache dir>/chutes-sandboxes/catalog-sequence.json`, and a lower one is refused; a file that
  cannot be read or written is skipped with a warning. Any failure is `catalog_unsigned`, a
  retryable `ChutesPlatformFault` before any sandbox exists. This check has passed live against
  the vms stack's signed task list (first on 2026-11-09).
- **Transfers through the site:** a request body is at most 30 MiB (31,457,280 B); a larger body
  is refused before it reaches the sandbox. The client keeps every upload within it.
  `ChutesRuntime.write`, Harbor's `upload_file` and `SandboxClient.put_file` (section 3) send one
  archive of at most 30 MiB, and the parts of an image upload (section 11) are at most 30 MiB.
  Harbor's `upload_dir` and `SandboxClient.put_tar` send an archive larger than 30 MiB as tar
  parts (`SandboxClient.put_tar_parts` returns every part's answer). A single file over 30 MiB
  compressed is refused with `payload_too_large` before any request, and so is a
  `SandboxClient.file_put` body over 30 MiB. An archive over 30 MiB that holds a sparse file (GNU
  tar's `--sparse`, in any of its formats) is refused with `invalid_request` before any request;
  send such a file as a regular member.
- **Uploads.** `ChutesRuntime.write`, Harbor's `upload_file` and `SandboxClient.put_file` send a
  one-member archive through `PUT /v1/sandboxes/{id}/tar`, with the caps and refusals of
  section 3. The hosted SWE patch transfer's grader upload uses the sandbox's file upload
  (`SandboxClient.file_put`, `PUT /v1/sandboxes/{id}/files`), because the hosted evidence binds
  it as one. Hosted Harbor's other uploads use the archive path.
- **The secret-env guard.** Before any create or exec, the adapters refuse env values that equal or
  contain the value of a host variable whose name matches `*KEY*`, `*TOKEN*`, `*SECRET*` or
  `*PASSWORD*` (8 characters or more; names in `CHUTES_SANDBOX_ENV_ALLOW` are exempt). **Env values
  containing the token are always refused**, at any length, and `CHUTES_SANDBOX_ENV_ALLOW` does not
  exempt them. In Harbor the guard also reads what the trial's agent would carry, before the
  sandbox is created (section 4, "Installed agents take their key along").
- **A sandbox create's `env`** (`POST /v1/sandboxes`; a verifiers runtime's `env`, Harbor's
  startup environment) holds at most 256 variables, each name `[A-Za-z_][A-Za-z0-9_]*` of at most
  128 bytes, each value at most 32 KiB, and all names and values together at most 256 KiB, values
  counted in UTF-8 bytes. A create past a bound is refused with 400 `invalid_request` naming
  `env`. A command's or a process's `env` has the same bounds.

## 6. Differences from Docker

- The workload seccomp profile of ordinary chute containers applies. It denies `mount`,
  `umount`/`umount2`, `pivot_root`, `chroot`, `add_key`/`keyctl`/`request_key`, `bpf`, the kexec
  and module calls, `process_vm_readv`/`process_vm_writev`, `ptrace`, `io_uring_*`,
  `userfaultfd`, `perf_event_open` and `socketcall`, so gdb, strace, chroot and io_uring fail.
  Only the socket families `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` exist.
- Capabilities are `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `NET_BIND_SERVICE`,
  `SETFCAP`, `SETGID`, `SETPCAP` and `SETUID`: there is no `SYS_CHROOT`, `SYS_PTRACE` or
  `NET_RAW`, and `no-new-privileges` stops setuid elevation (sudo). Unlike Docker, a non-root
  `process.user` also holds these ten as ambient capabilities (measured with podman 5.7). A
  benchmark task whose signed entry names a security profile has that one thing more in a hosted
  run ([section 7](#7-grading-wording), "A task in a named security profile"); a sandbox you create
  yourself has the standard profile always.
- The image's ENTRYPOINT and CMD never run: the container runs `sleep infinity`, so `sleep`
  must exist in the image, and a process started with `log_path` needs `sh`. `VOLUME` and
  `HEALTHCHECK` are ignored.
- Core dumps: `RLIMIT_CORE` is soft 0 and hard unlimited, so `ulimit -c unlimited` succeeds. No
  core file is ever written, at any limit, and `ptrace` is denied, so neither a core file nor gdb
  is available for crash analysis.
- Host device paths are masked: `/sys/{bus/pci,block,class/block,dev,bus/virtio,class/rtc,
  devices/pnp0,bus/pnp,bus/acpi,firmware}` and `/proc/{bus/pci,partitions,driver/rtc}`.
- The network: no IPv6; `127.0.0.0/8` stays inside the container except the reserved
  `127.0.0.53:53` (the TD resolver) and `127.0.0.1:15001` (the broker); any DNS (UDP or TCP 53,
  any address) goes to the TD resolver; other UDP is rejected; ICMP is dropped; the hostname is
  `sandbox`; unprivileged processes may bind low ports.
- Egress is allowlist-only, per phase. A `*` rule (Harbor's `public`, verifiers' `["*"]`) still
  goes through every check and never reaches a platform endpoint.
- Broker protocols: TCP egress needs a TLS ClientHello with SNI or an HTTP/1.x request with
  `Host`, equal to the name the container resolved. SSH (including `git@…`), `git://`, database
  and SMTP protocols, h2c with prior knowledge and ECH-only clients are refused; a
  server-speaks-first protocol waits out the 10 s peek and is refused `authority_required`.
  Only the first SNI or `Host` of a connection is checked (a `CONNECT` or absolute-form target
  must name the same host); later requests on the connection are not, so an allowed CDN name
  can front other tenants of that CDN (stated under "Not claimed").
- A connection's `egress_end` is recorded up to 120 s after its last byte, once buffered data is
  delivered; a side that does not read it in that time is reset and the end recorded as `error`.
  A connection still draining when the phase advances, the sandbox closes or egress is fenced is
  cut and recorded `cut`, like any open connection.
- Synthetic DNS: an allowed name always gets a synthetic `198.18.0.0/15` answer, so a name that
  does not exist upstream fails at connect rather than with NXDOMAIN; AAAA and other query
  types for allowed names come back empty. A sandbox process can shadow its own UDP resolver
  binding; that breaks only its own lookups, because the broker still admits only names the TD
  resolver bound, with a matching SNI or Host.
- Output caps: 16 MiB inline and 64 MiB stored per exec stream; past the stored cap, or the
  timeout, the exec's process tree is killed. As with docker exec, a process that
  double-forks out of that tree (reparented to the container's PID 1) survives the kill;
  it stays inside the single-use sandbox and ends with
  it. File and tar reads and request bodies are capped
  at 64 MiB, and the stored transcript and output per sandbox is bounded (1 GiB with a terminal
  reserve).
- No user namespaces inside the container: the sandbox class sets
  `kernel.unprivileged_userns_clone = 0` (a sandbox-only sysctl drop-in,
  `/etc/sysctl.d/60-chutes-sandbox-userns.conf`), so `unshare -U` (and `unshare -Urn`) fails
  for uid 0 and for any other user. This is parity with Docker: Docker's default seccomp
  profile allows `unshare` and namespace-creating `clone` only with `CAP_SYS_ADMIN`, which a
  default container lacks (moby's profile; not measured here). The workload profile is derived
  from podman's `/usr/share/containers/seccomp.json`, under which a capable nested
  namespace was measured for uid 0 and uid 1000 without the sysctl;
  podman, running as root, still creates the container's own `--uidmap` namespace. The
  agent refuses a start while the key reads anything but 0 (`readback_mismatch`).

## 7. Grading wording

- **Shared mode** is "graded in the agent's sandbox" and claims no more.
- **Patch transfer** is "patch graded in a clean grader TD by the benchmark's own evaluation".
  Only the candidate's patch crosses into a clean grader TD. The candidate's processes, files
  outside the diff and session state cannot affect grading. The patch itself runs under the
  benchmark's own evaluation in that TD, as root, before the verdict is read there: a patch can
  game weak tests, as with the official harness, and its code can act on the TD it is graded in.
  SWE-bench Verified's grading files are copied, made read-only and their digest checked before
  and after the patch's code runs. For
  a task with online grading (next bullet) this holds with one difference: the grader TD can
  reach the task's hosts, and so can the patch's own code while it is graded, so what the patch
  runs can include what it fetches from those hosts, which is not in the exported diff.
- **Online grading** (a patch-transfer task whose own tests call third-party hosts while they
  grade) is "online grading: <host:ports, ...>"; the hosts and the reason come from the task's
  entry in the signed task list (`grading_network`:
  `{"label": "online_grading", "hosts": [...], "reason": "..."}`), never from the run. Its grader
  TD, and the patch's own code while it is graded, can reach those hosts and no others. What it
  fetches from them is not in the exported diff, so its grade can depend on what they answer at
  grading time. The grader TD of every other patch-transfer task reaches no host. The run's
  allowlist (`egress.allow`) applies to the agent, not the grader. All tasks of one run must have
  the same grader hosts, or the run is refused (`400 invalid_request`, `details.reason`
  `grading_network_mixed`). No request can name grader hosts (a request whose task entry carries
  `grading_network` is refused). A task the list does not list yet but excludes with the reason
  `grading_needs_network`
  can carry `grading_network` on that excluded entry: an oracle run of it grades online through
  those signed hosts, and a later list can list it on that evidence. Any other task the list does
  not give hosts grades offline. The label is on the task's catalog entry, on the run's page and
  in its export (`grading_network`: `{label, hosts, reason, plan_sha256, leaderboard_eligible,
  ineligible_reason}`, `plan_sha256` the digest of the grader's plan, or `null` for offline
  grading, in the run view `GET /v1/runs/{id}`, in each trial row and in each trial's
  `result.json`), and in the offline check's line (section 9).
- **An address left unanswered while grading.** Some tests need a connection that times out, and
  inside a sandbox every address is answered: the egress service accepts each connection and then
  closes the ones the plan does not allow. A patch-transfer task whose entry carries
  `grading_unanswered`: `{"address": "10.255.255.1", "port": 80, "reason": "..."}` is graded with
  one rule more in its grader TD's firewall, which drops every packet to that address and port. Its
  grader reaches no host, as any offline grader. The grader's plan is
  `chutes.sandbox-egress-plan.v3`, the offline plan with `unanswered: {address, port}`, and its
  signed close counts the dropped packets (`unanswered` in `egress_summary`). No request can ask for
  such a plan, for a sandbox or a run (`400 egress_policy_invalid`): it comes from the signed task
  list alone. All tasks of one run must have the same grader plan (`grading_network_mixed`), so a
  batch puts such tasks in runs of their own. Every trial of such a task has a grader TD of its own:
  a run or batch of it on the OpenShell variant or in a shared VM is refused (`400
  invalid_request`, `details.reason` `grading_unanswered_scope`), naming those tasks
  (`details.tasks`, the first ten, and `details.count`). The trial view shows the address, the
  port and the reason (`grading_unanswered`, else `null`).
- **Not leaderboard-eligible: a grading host that can serve the project's source.** Egress rules
  are a host and its ports, not a path. Some hosts can serve a task project's own later source, so
  a grader that reaches one while it runs the agent's patch could fetch the fix: code hosts
  (`github.com`, `githubusercontent.com` and others), package registries (`pypi.org`,
  `pythonhosted.org`, `npmjs.org` and others), distributions' archives, documentation sites that
  publish their project's modules (`matplotlib.org`, `sphinx-doc.org`), and archives of these. The
  whole list is `chutes_sandboxes.plans.SOURCE_SERVING_HOSTS`; from client 0.8.11 on each name
  stands for every host below it too (`codeload.github.com`). A task whose `grading_network.hosts`
  names any of them still runs, but its trials are not leaderboard-eligible: their label's
  `leaderboard_eligible` is `false` with `ineligible_reason` `grading_host_can_serve_source`, the
  run's `leaderboard_eligible` is `false`, and the wording is "online grading, not
  leaderboard-eligible (a grading host can serve the project's own later source): <host:ports,
  ...>". A batch with such a task is "not counted for leaderboard claims", as a shared_vm batch
  is. Every other online-graded trial is leaderboard-eligible.
- **Why a task is not listed.** `GET /v1/sets` names each task of a set that it does not list,
  with a reason (`excluded_tasks[].reason`). Three of them name the cause exactly:
  `sandbox_restriction`, the task needs something the hosted sandbox does not allow (running
  `chroot`, or `ptrace`); `upstream_drift`, the task fails at its pinned version because an
  input it fetches without a pin (a package version, an archive, a repository) has changed
  upstream; and `grading_needs_network`, the task's own tests call third-party hosts while they
  grade and the task has no online grading. The other reasons are the build, image, start,
  install and oracle outcomes their names give.
- **Headline and labels.** A set's `headline` names what its results lead with: `pass_rate` (also
  when the field is absent), or `mean_reward` for a set whose reward is the fraction of a task's
  tests that pass, shown beside the pass rate. A set's `labels` are disclosures, each with its
  text: `fixed_clock`, the world's current time of every task without a time of its own is the one
  fixed time the text gives (records the task's tools create carry the time they are created). A
  set's `agents`, when present, are the only agents a model run of the set takes (AutomationBench:
  the agent automationbench-api, which calls the benchmark's tools as functions and has no shell); a
  run with another agent is refused.
- **Public egress for the agent.** A task whose entry carries `agent_network`:
  `{"label": "public_internet", "reason": "..."}` runs its agent phase with public egress (`*` on
  ports 80 and 443); the reason says why the task needs it. Only a Harbor set's task carries it.
- **A task on disk storage.** A task whose entry carries `storage_class`: `"scratch"` runs each of
  its Isolated VM sandboxes, agent and grader, on the VM's encrypted scratch disk (about 30 GiB for
  the image and everything written) whatever its image's size. Without the field an image of up to
  4 GiB unpacked shares 8 GiB of the VM's memory with everything written
  ([section 13](#13-trust-boundary)). Only a Harbor set's task carries it, listed or excluded; it
  comes from the signed task list for model and oracle runs alike, and no request can set it (a
  request that carries it is refused). The run specification signs it in the task's entry
  (`tasks[].storage_class`), each sandbox's signed session names the storage it ran on, and the
  offline check compares the three (section 9). It applies to hosted runs: a sandbox you create
  yourself for such a task takes the rule by image size. Clients before 0.8.11 refuse the
  evidence export of a run with such a task (rule J5).
- **A task in a named security profile.** A task whose entry carries `security_profile`:
  `{"name": "chroot-v1", "reason": "..."}` runs its agent sandbox in that profile instead of the
  standard one ([section 6](#6-differences-from-docker)); the reason says why the task needs it.
  - `chroot-v1` is the standard profile with the capability `SYS_CHROOT` and the `chroot` system
    call: a process of the sandbox that holds the capability (root, or a non-root default user) may
    change its own root directory to one inside the sandbox. Mounts, namespaces, device nodes,
    `ptrace` and the rest stay refused.
  - `traceme-v1` is the standard profile with one request of the `ptrace` system call,
    `PTRACE_TRACEME`: a process may ask its own parent to trace it. Every other request stays
    refused, so no process can attach to another or resume a traced one; a process can read the
    memory of one it started, as in every profile. `clone` with `CLONE_PARENT` or `CLONE_PTRACE` is
    refused as well. In this profile a command whose own process stops under its parent outside the
    sandbox is killed and reported with signal 9; when another process of the sandbox ended it
    first, its outcome is unknown (`outcome_unknown`). The offline check asks of a trial's signed
    records that its reward was read from a reward file after the sandbox's last exec, and that this
    exec ended by its own exit (R11). That this exec was the verifier's rests on the runner build,
    which you pin with `--runner-digest`.

  In both, `no-new-privileges` stays on and nothing outside the sandbox changes. Only a task graded
  in the agent's sandbox carries the field, listed or excluded. It comes from the signed task list
  for model and oracle runs alike, and no request can set it (a request that carries it is refused).
  Such a task runs in a standard Isolated VM on TDX: a run or batch with one on SEV-SNP, in a Shared
  VM or on the OpenShell variant is refused with `invalid_request`, `details.reason`
  `security_profile_scope`, naming every such task at once (`details.tasks`, the first ten, and
  `details.count`; `details.field` names the field to change, for a batch as in its body:
  `run.tee`). With `tee: any` the run binds TDX and is held to TDX's capacity. The run specification
  signs the name (`tasks[].security_profile`), and the views show it with its reason: a run's
  `security_profiles` by task id, each trial's, and each task row's of a batch
  (`security_profile`, `null` for the standard profile). Each sandbox's signed session names the
  profile it ran in with its capabilities and seccomp digest, and the offline check compares them
  all (section 9). Clients before 0.8.13 refuse the evidence export of a run with such a task.
- **The image of an OpenShell variant run.** A task whose entry carries `openshell_image` (an
  image object as `image` is, never null) has its own build for the variant, made over its agent
  image: a hosted OpenShell variant run ([section 14](#14-the-openshell-sandbox-variant)) runs its
  agent from that image, and a standard run from `image`. Only a Harbor set's task carries it, and
  never a task of a set graded `separate_verifier`. A variant run naming a task whose entry has no
  `openshell_image`, or a set the variant does not run, is refused before anything is created:
  400 `invalid_request` with `details` `{"field": "tasks", "reason": "variant_not_available",
  "task_id": "..."}` and the message "The OpenShell variant is not available for this set". That
  is not `variant_not_offered`, which names the TEE (`details.field` `tee`): the stack does not
  offer the variant there.
- **Sets without reference solutions** (AutomationBench): AutomationBench lists a task on its
  images ready by digest and its passed per-task self-check, with the set `in_progress` until the
  set's hosted pass lists it. The set's note says so.
- **Separate verifier** (Harbor's separate verifier environment, section 4, and verifiers'
  grading in a second sandbox, section 3) is "graded in a clean grader sandbox that received only the
  task's declared artifacts" and claims no more. From the candidate, only those artifacts cross
  into the grader; the tests and the task's own files come from the task. The benchmark's own
  tests grade whatever the candidate left in the artifacts, so the verdict is as strong as those
  tests. At an earlier step of a multi-step task the agent sandbox is still running while that
  step is graded. A hosted trial of a set graded `separate_verifier` is "artifacts graded in a
  separate grader TD from the benchmark's own verifier image" and claims no more: the grader TD
  starts from the task's verifier image after the agent TD is deleted, and from the candidate it
  receives exactly the bytes of the artifacts the agent TD's downloads returned (section 4, "Hosted
  separate verifiers"; J16 in section 9). Its grader reaches the run's allowlist, hosts its agent already had, so such a run carries no
  online-grading label and no grading-host exception: it is labelled as a shared-mode run with
  the same allowlist.
- **A reward of -1** (DeepSWE's value for grading that could not run) is a verifier failure: the
  trial is `failed` with `harness_error`, never scored.
- **A grader in a shared VM** (a separate verifier in the trial's shared VM, or a hosted trial
  graded in its agent's VM; [section 13](#13-trust-boundary)) is "Grader shared a VM with the
  agent", always with "not counted for leaderboard claims". It is protected from the agent by the
  container boundary only.
- **A gVisor trust domain** ([section 13](#13-trust-boundary), "Container runtime") changes none of
  these labels: a grader in a Shared VM of such a domain is still "Grader shared a VM with the
  agent", with "not counted for leaderboard claims". Hosted runs use runc.
- **A hosted OpenShell variant trial** ([section 14](#14-the-openshell-sandbox-variant)) is "Graded
  in the agent's TD, in a fresh container from its final filesystem; protected from the agent by
  container boundaries only": its grader runs in a fresh root container started from the agent's
  final filesystem after every OpenShell process has stopped, and everything the agent left in
  that filesystem crosses. Such runs are kept on their own board, `leaderboard_eligible: false`
  against standard runs.

## 8. Verification

`python -m chutes_sandboxes.verify` checks a hosted run's or a sandbox's evidence export on your
machine, its Intel TDX and AMD SEV-SNP evidence included (with the verify extra of section 2): see
section 9, "Verifying an export offline". It also re-checks, for a run of a Chutes TEE model,
every check the runner VM made before it encrypted a model call to a Chutes instance, from the
bytes the export carries (section 9, "Attested model calls"). Nothing here verifies an
attestation in a browser.

## 9. What a hosted run proves (attested runner)

- **Applies to:** runs created with `POST /v1/runs`. Not to direct use, where your process runs
  the loop and only the sandbox TDs are attested; such a sandbox is labelled "You ran this
  sandbox directly. Its attestation covers the sandbox, not the commands sent to it."
- **Runner:** one fresh TD per run (`role: "runner"` in its signed `chutes.sandbox-session.v3`
  session), with the same sandbox class and pins as `GET /v1/pins`. Its session names `run_id`,
  `run_spec_sha256`, the runner image digest and build record, and the one API endpoint the
  runner may reach. See
  `GET /v1/runs/{id}` → `runner`. Send `client_nonce` with the run and keep it: it is inside the
  specification the session binds. The specification (`chutes.sandbox-run-spec.v2`) also names
  the TEE you asked for and the one the run ran on (`tee_requested`, `tee_type`), and the signed
  catalog statement in force (`set.catalog_statement_sha256`).
- **What every TD's session states (v3).** Each TD of the run, the runner and every agent and
  grader sandbox, signs one `chutes.sandbox-session.v3` document with its boot key, and the
  hardware quote binds it. Beside v2's fields it states:
  - the TEE (`tee_type`: `tdx` or `sev-snp`) and the platform the TD read back: machine type,
    vCPUs, memory, clock source and whether the TEE protects the clock (`platform`);
  - the resources it enforces, read back from its cgroups and mounts: CPU, memory, swap, process
    limit, scratch or tmpfs storage, output and upload bounds (`resources`);
  - one digest of its network policy, over the egress plan, the platform endpoints, the CA bundle,
    the DNS upstreams, the API endpoint and the egress service (`egress.policy_sha256`).

  Its records (`chutes.sandbox-record.v3`) add: the TD's own isolation self-check in its first,
  signed record (the boot key, configfs, the TEE device nodes and the TDX measurement registers
  hidden from the sandbox service or absent); the output of every background process, captured by
  the TD outside the container and closed by a signed `process_exit` record (no process may be
  left without one at the close); and a clock rule, every record's monotonic time at or after the
  previous one's. Records are numbered without gaps and hash-chained, and the close record seals
  the chain.
- **Model choice:** `GET /v1/models` lists the Chutes models a run can name: every model in
  Chutes' current model list (https://llm.chutes.ai/v1/models) whose `supported_features`
  include `tools`, with its context length, maximum output and `confidential_compute` flag.
  Send its `id` as `model.name` with `model.provider: "chutes"`; another name is refused
  `400 invalid_request` (`field: "model"`). The run's maximum output is the lower of the set's
  limit and the model's own.
- **Model I/O:** `GET /v1/runs/{id}/model-calls` (narrowed to one trial with the query parameter
  `trial_id`) lists every wire attempt, failed ones included, and the run's model-limit lookup,
  from the runner TD's signed records. `GET /v1/runs/{id}/bodies/{kind}/{sha256}` returns the
  exact bodies. They are recorded before use and sent only to the run's provider host, one TLS
  connection per attempt, witnessed by the TD's measured egress records.
- **Attested model calls (Chutes TEE models).** A model whose entry in Chutes' model list says
  `confidential_compute: true`, or whose id ends in `-TEE`, runs on Chutes instances inside Intel
  TDX VMs with NVIDIA GPUs. For such a model the runner VM fetches everything it checks itself,
  each fetch a recorded call on its own TLS connection from inside the runner VM: Chutes' model
  list, Chutes' published TEE measurement list (one per run, its exact bytes kept), the chute's
  instances and their evidence under a nonce derived from the run, Intel's DCAP collateral for
  each quote, NVIDIA's verdict on each instance's GPUs and NVIDIA's key set. Before it encrypts a
  byte to an instance's key it checks: a genuine Intel TDX VM (Intel's DCAP over that collateral,
  debug off, the TCB status recorded), the instance's key bound to this run's nonce, the evidence
  signed by the key the quote names, a measurement in Chutes' list as fetched for this run, and
  NVIDIA's verdict on each of its GPUs, under the rule for their architecture (any other
  architecture, or a mix, is refused):
  - Hopper GPUs: "The GPUs run in NVIDIA's Protected-PCIe multi-GPU mode; the NVSwitches and the
    Protected-PCIe setup between the GPUs were not checked." On Chutes VM image 1.6.0 and later an
    8-GPU H200 host passes its NVSwitches through to the VM and the evidence names them; such
    instances are refused (below).
  - Blackwell GPUs: "The GPUs are Blackwell GPUs whose signed reports name NVIDIA's multi-GPU
    passthrough mode (MPT), exactly the matched measurement's GPU count, each with its own device
    certificate; the NVLink encryption between the GPUs, the NVSwitches and the host's NVLink
    fabric management were not checked."
  - One Blackwell GPU signing NVIDIA's single-GPU passthrough mode, SPT: "This instance runs as a
    pod on 1 of its TDX VM's GPUs. The VM (Intel TDX, measured image) and this pod's GPU
    (NVIDIA's verdict, SPT) are attested. The VM's other GPUs and the other chutes' pods that
    share the VM are not checked." The run's model
    attestation labels such an instance with the matched measurement's GPU count (`shared_vm`:
    "Shared VM: 1 of 8 GPUs attested"), and its recorded verdict detail names it ("I1-I7 pass; I7
    nvle, shared VM: 1 of 8 GPUs attested (SPT)"); the mode stays `nvle`. Any other count or mode
    is refused.
  - Newer NVIDIA drivers write a GPU's signed report in a new layout. The runner VM reads the layout
    from the report itself and asks NVIDIA in the claims version for it: 3.0 for the earlier layout,
    4.0 for the new one. An instance with a layout it does not know, or with GPUs in
    different layouts, is refused. If NVIDIA cannot confirm that a certificate behind its verdict is
    still valid, the instance is not used in that run, and the next run asks again.
  - **What binds the key, by VM image.** The instance asks its VM for a quote over
    `n = sha256(nonce + key)`, and the runner VM checks the quote against its own `n` for the
    listed key.
    - Before Chutes VM image 1.6.0 the quote's report data holds `n` itself. The evidence shows
      that a genuine, measured VM quoted this key; it shows neither who asked for the quote nor
      which chute.
    - From VM image 1.6.0 the report data holds `sha256(n ‖ image digest ‖ sha256(chute_id) ‖
      sha256(config_id) ‖ sha256(GPU evidence) ‖ sha256(NVSwitch evidence))`. The measured guest
      makes this binding: its attestation service reads the image digest of the pod that asked
      from the container runtime and the pod's chute and launch config from its labels, and
      hashes them with the value the pod asked for and the evidence it returns with the quote.
      The runner VM checks that the chute is the one it called and that the launch config is the
      one Chutes' instance listing gives (not compared when the listing gives none); the quote
      must match a measurement whose VM image writes this form (1.6.0 or later, compared as
      numbers), and evidence of the earlier form must match an earlier image. The image digest is
      recorded in the stored evidence, not compared with any list of published digests. Which
      key a pod asks a quote for is up to its chute's image.
    - NVIDIA is asked about the GPUs under `n`, which their reports carry. On VM image 1.6.0 and
      later, an instance whose NVSwitch evidence names any switch is refused, because switch
      evidence is not appraised: an instance whose VM is given NVSwitches does not pass. Among
      the published 1.6.0 classes those are the 8-GPU H200 hosts; B200 and B300 hosts manage
      their NVSwitches themselves and the VM sees none.

  Each call is then
  encrypted end to end to that instance (Chutes' E2EE: ML-KEM-768 and ChaCha20-Poly1305) and its
  reply decrypted inside the runner VM, where it must be a chat completion naming the run's
  model. It fails closed: a run whose model needs this and for which no instance passes stops
  before any trial (`model_attestation_failed` or `model_attestation_unavailable`), a call made
  without a checked instance fails like any provider failure, and nothing is ever sent in
  plaintext instead. `GET /v1/runs/{id}/model-calls` names each call's instance and its
  ciphertexts, and `GET /v1/runs/{id}/model-attestation` each instance's checks and the bodies
  they rest on. OpenRouter models and Chutes models without confidential compute are called
  without these checks and marked "not attested". Hosted runs of Kimi K3 TEE on Terminal-Bench
  2.0 ran this way on 2026-11-13 and 2026-11-14: every model call was encrypted end to end to an
  instance the runner VM had checked, none in plaintext.
  - **What this means, as the run's page says it.** "Model calls were encrypted end to end to a
    Chutes TEE instance that the runner VM checked itself. The runner VM (runner build shown
    below) fetched everything it checked directly from Chutes' inference API, Intel and NVIDIA
    over its own TLS; this site's sandbox service supplied none of it. Checked: a genuine Intel
    TDX VM (debug off, TCB status shown), its key bound to this run, a measurement in Chutes'
    published list as fetched for this run, and NVIDIA's verdict on each of its GPUs. [The GPU
    sentence of the GPUs' architecture, as above.] Which Chutes deployment answered was chosen
    by Chutes; the model name is the one it reports; the weights are not attested. The prompts
    and replies on this page come through this site's sandbox service, which cannot change what
    this runner build checked." Chutes runs both this site and the
    inference API. These checks separate the two services; they do not separate either from
    Chutes.
  - **Limits.** Chutes caches its measurement list for an hour, so an instance on a newly
    published measurement can be refused for up to an hour, and an instance on an unpublished
    one always is.
- **Sandbox operations:** each operation is recorded by the runner TD before sending and by the
  sandbox TD before it takes effect, and matched one for one (the request whatever its answer,
  upload and output digests included), in order within each sandbox where one depended on
  another. Across TDs, patch transfer is bound by the patch digest, not by a proven order between
  TDs. A separate verifier's artifacts are bound the same way, by their archive and file digests
  (next item).
  An upload whose sandbox outcome carries no digest is `input_unverified`, and its trial
  cannot be `completed`. An added, altered or causally reordered operation gives the trial class
  `failed` with `runner_unbound`. A failure the sandbox recorded reaches the runner with the
  sandbox's record numbers and error code (`details.operation` in the error envelope), and is
  matched like any other answer. An operation refused before the sandbox recorded it appears as
  refused (`api_refused` when the trial failed because of it); one whose answer was lost or
  unverified appears as unknown.
- **Separate verifier (J16).** In a run graded `separate_verifier`, the trial's agent TD and its
  grader TD are distinct TDs of the run. Every upload into the grader TD completed and carries the
  path, sha256 and size of a download the agent TD recorded after its last exec (after the agent
  and its `[[verifier.collect]]` hooks); nothing was put into the agent TD after that exec; a
  scored trial's grader received every such download, at least one, before an exec of the grader;
  the trial result lists exactly these transfers, and a scored verdict is read from the grader TD
  after its last upload. The check orders the grader's uploads before its test run; it does not
  tell the test run from another exec of the grader.
- **Results:** each trial result's sha256 and the run manifest's sha256 are in the runner TD's
  signed record. Harbor scores are re-derived by the API from verdict bytes. A second attempt whose first attempt
  rests on the API's statement that a TD never acknowledged its start is listed in
  `crosscheck.unproven_retries`, not attested. A trial cut by the run deadline is
  `platform_fault` with detail `run_deadline` and is not scored; the run ends `failed` with
  `run_deadline`, and the manifest's `deadline` (the signal's source and `elapsed_seconds`) shows
  which signal stopped it and when. An attempt 2 whose first attempt holds a create whose absence
  rests only on the API's answer is also listed in `crosscheck.unproven_retries`, and that create
  is in `crosscheck.allocation_unverified`. A deadline cut counts only with the runner's signed
  `run_deadline` record (the manifest's `deadline`: the signal's source and `elapsed_seconds`).
- **In-run re-runs.** A hosted run started on its own whose run specification is v5, other than
  an OpenShell variant run (claude-code or codex), names the in-run re-run rule in its signed
  specification (`trial_rerun_rule` `in_run_provider_v1`); a run of a batch, a variant run and a
  run on an earlier specification keep the earlier rule (at most one attempt 2, after a platform
  fault with no model call and no started candidate). Under the rule a task's trial runs again
  inside the run when it ends without a verdict for a cause outside the model's work: a platform
  fault, the run's attempt deadline, or a model provider cause (`model_unavailable`,
  `provider_overloaded`, `provider_error`), up to 3 times, after waits of 1, 5 and 15 minutes;
  and once, without a wait, when a graded trial's agent time ran out while a model call was open
  or waiting for the model provider and that call had waited 300 s or more, or the trial's waits
  were 10 % or more of the agent's time (the latency re-run, `provider_rerun_v3`'s rule in
  section 15, counting a call only while the runner still held it). A billing refusal, an
  attestation failure and a trial the run deadline cut are not run again. Each re-run is a new
  attempt of the trial (at most 5 in all) in fresh sandboxes, recorded and signed as the first
  was, and it starts only while the run's deadline leaves its wait and the task's attempt time;
  re-runs share the run's limits. The offline check's J10 holds every attempt after the first to
  the ones before it: each earlier attempt exists once, its signed result came before the re-run
  opened, each earlier claim is bound to its signed result, and the shared re-run decision over
  those claims and the runner's verified records allows it; a second trial of the same task and
  attempt fails J10. The task's result is its final attempt: its highest finished attempt, one
  with a signed result or one the run deadline cut, which the runner's signed records establish
  and which counts as a platform fault, as the service counts it (`verify --json`
  `final_attempts`; the details mark the attempts it supersedes, and an attempt that did not
  finish). A batch runs a task again in a later run under its own `rerun_rule` (section 15), and
  `verify_batch` refuses a batch run whose specification carries the in-run rule.
- **The runner's network plan (J8).** The runner VM's session names the hosts it may reach; J8
  holds that plan to the one the run's specification calls for: the run model's provider's hosts,
  both providers' for a QA run whose judge is on the other provider (section 16), and none beyond
  them.
- **Holds against:**
  - candidate code: prevented;
  - the host and cloud: prevented for TD memory and for what a sandbox reads back from the
    scratch disk (a replayed, moved or unwritten block is refused; the host can still make reads
    fail; [section 13](#13-trust-boundary), "The scratch disk"); the endpoint is fixed by the
    identified runner code and the session plan (detectable); otherwise the same as Chutes' API,
    because the API runs on an ordinary VM;
  - Chutes' API, the site and the member controller: added, altered or causally reordered sandbox
    operations, a TD-recorded failure shown as a refusal or with a changed error code, and
    altered bodies, images (checked by digest when they are pulled) and results, are detected,
    not prevented.
    The model endpoint is fixed by the identified runner code and the session plan, which
    Chutes' API chooses: detectable, by comparing the runner digest with the publication and the
    plan with the specification;
  - model keys rest on Chutes' API (custody) and the host it runs on.
- **Does not prove:** which model answered (not attested; for a Chutes TEE model, what the
  runner VM checked is the item above: the weights are not attested and the model name is the
  one the instance reports); that the run was the only one
  (best-of-N); availability, including when the run deadline is signalled; the first-enrollment
  binding of each TD, which is exported as a service assertion; the bytes of archives, uploads
  and large reads no check needs (listed by digest); the order of operations on different TDs
  beyond the patch digest and a separate verifier's artifact digests; that a TD with no
  transcript never started; that the secret scans find a secret in an arbitrary encoding; that
  the API created no TD beyond those it lists (an absence resting only on its answer is
  `allocation_unverified`).
- **Who checks, now:** Chutes' API runs the match. `GET /v1/runs/{id}/evidence` exports a
  secret-free bundle so that it can be repeated independently; see `docs/EVIDENCE.md`.
  `python -m chutes_sandboxes.verify` repeats the checks on your machine, the TEE evidence
  included (below). Code and pins are identified by digest. The 1.25.6 guest images are built
  from public sources: chutesai/chutes-vm-images at e74027d6, whose sandbox runtime submodule is
  chutesai/chutes-sandbox-runtime at 61b747a1.

### Verifying an export offline

`python -m chutes_sandboxes.verify <export.tar>` checks an evidence export offline, on your
machine: a hosted run's (`GET /v1/runs/{id}/evidence`) or a sandbox's
(`GET /v1/sandboxes/{id}/evidence`, once the sandbox is closed; `chutes-sandboxes evidence ID FILE`
saves it). The API builds an export at its
first request and keeps it; while that build is not done it answers 503 `evidence_building` with a
`Retry-After`, and the client sends the request again after it. The API states an export's size and
sha256 in the headers `X-Sandbox-Export-Bytes` and `X-Sandbox-Export-Sha256`. A download through
the client (`batch fetch`, or a request of either route) that is not exactly those bytes, cut
short or changed, counts as a failed transfer: it is sent again, at most 5 attempts in all, then
fails with "the evidence export was not received whole", and `batch fetch` leaves no file for it.
`batch fetch` writes each export to disk as it comes in, so its size takes no memory; in your own
code `SandboxClient.download_evidence(path, to)` does the same, while `request` returns the bytes.
Both write to a new file of their own beside the target, which takes the target's place only once
the export is whole, so a failed download leaves an export already there as it was.
A download refused at the request rate limit (429 `rate_limited`) waits as long as its
`Retry-After` says and is sent again, for up to 15 minutes in all. An API that states neither
header is read as it answers; compare such a download with the batch manifest's
`export_sha256`. The check prints one line,
`verified: ...` or `not verified: ...`, which always names the trust environment it checked
against, for example
`verified: run <id> (environment vms; tdx; Isolated VM; your client_nonce): 41 checks pass (6 service-asserted); runner build sandbox/runner/harbor@sha256:<digest> (build record <digest>), not pinned by you; runner chain complete to its signed close, no J1-J12 rule fails, evidence complete; 13 trials (signed by the runner: completed 9, failed 4)`.
A verified line also names each sandbox's trust boundary (section 13), "Isolated VM", or
"Shared VM (trust domain `<name>`)" with how many other sandboxes ran in its VM, and a run's
boundary, with "grader shared a VM with the agent, not for leaderboard claims" where that
applies.
The line of an OpenShell variant run (section 14) adds "OpenShell variant run, kept on its own
board, not for leaderboard claims" after its boundary, and `--json` gives the run
`leaderboard_eligible: false` (section 7), as an online-grading label (`grading_network`) of
its trials does, with `ineligible_reason` `sandbox_variant`.
The line of a run whose specification names its boundary and a model says "no J1-J14 rule
fails" (the attested-model-call rule, J13, has rows only for such runs), and every run that
names a model says what its model calls were: "model calls: E2EE · attested TEE instance (R7:
...)" with what was re-checked, or "model calls: not attested (...)" with why (an OpenRouter
model, or a Chutes model without confidential compute), or "model calls: none made".
A verified run's line also names the run's runner build after the check counts, "runner build
<repository>@<manifest digest> (build record <digest>)", then "not pinned by you", or "pinned by
you" when you pass `--runner-digest` (the runner build, below).
Install the verify extra first (section 2).

An export's `run/view.json` is the run view as the API served it when the export was built, with
its `summary`, which is the API's statement, not a signed one. An export built since the API counts
not-scored trials (its summary has `n_not_scored`) states the run's pass rate and mean reward over
the trials the benchmark's verifier graded, and counts the trials not scored by cause
(`not_scored_causes`); an export built before counts every completed or failed trial in them.

- **Whose trust.** You choose it; the export never does. `--environment vms` (the default) checks
  against the production trust set. An environment's trust set is the public halves of its keys
  for release provenance, release statements and the catalog statement; the vms keys are built
  into the wheel. The export states which environment it came from; a different one is not
  verified, and an export of the retired development stack under the default trust says that
  this client carries no keys for it.
  `--provenance-key`, `--receipt-key` and `--catalog-key` (each a PEM
  file of a public key, repeatable) replace the environment's keys of that kind, and the line then
  says `custom keys`. The TEE roots (Intel's SGX root CA, AMD's root keys per processor model,
  Google's vTPM root and Google's firmware signing root) are those chutes-attest pins: AMD's root
  keys for Milan, Genoa, Turin and Siena (Siena's are Genoa's), a vTPM key may chain to Google's
  root through its EK/AK intermediate of us-central1, europe-west4, europe-west3 or
  asia-southeast1, and an SEV-SNP report's signed CPUID must name the processor model the pin
  names. The hardware signature check makes that CPUID test too, so a Genoa report never passes
  under a Siena pin, nor a Siena one under a Genoa pin (the two share AMD's root key
  and the VCEK's product name); and on Intel TDX, where chutes-attest's audited fallback decides
  the TCB status, the platform's security versions come from the PCK certificate chain Intel's
  verifier checked (the collateral's own, when it carries one), never from the quote's unchecked
  copy.
- **What it checks, for each TD.** The session's signature by the boot key and the serving
  certificate; that the TEE quote binds this session and its signature (on SEV-SNP, the report
  and the vTPM quote both do); the hardware signature (TDX: Intel's DCAP over the collateral the
  export carries; SEV-SNP: the chip's AMD key chain to the root pinned for its processor model,
  none of it revoked); the TEE policy (TDX: no owner configuration, not debug; SEV-SNP: the guest
  policy, VMPL and TCB of the published pin); Google's endorsement of the firmware (TDX: the
  MRTD, the firmware binary and RTMR0 over it; SEV-SNP: the launch measurement for the vCPU count
  and PCR0), for a firmware build no older than Google's build of May 2026 (changelist 919307640)
  and not denied by the firmware policy the export states, and for a build the service admitted
  automatically under that policy, at or above its changelist and SVN floors; the image (TDX: RTMR1-3; SEV-SNP: Google's vTPM quote over PCR4, 7, 8 and 9 and
  Secure Boot); the platform (TEE, machine type, vCPUs, release and measurement of the pin set);
  the instance's identity (the value bound at its first enrollment is the service's statement,
  and is counted as service-asserted); that the published pins are the ones the release's
  provenance signs; that the sandbox release statement, signed by the environment's release key,
  names that release, its provenance and the pin set, and was in force when the TD was admitted
  (the admission time is sandbox-api's statement: a statement that had expired by then fails,
  and one issued only after it, a later re-signing, leaves the check undecided; a statement that
  has expired since is reported, not failed); the signed chain, complete to its close; and the
  isolation self-check in its first record. Each result is pass, fail, unverifiable (the export
  or your trust inputs leave it undecided) or service-asserted. A check that compares the TD with
  the published pins (the firmware, the image and the platform; on SEV-SNP also the hardware
  chain's processor model and the TEE policy) passes only when those pins are shown to be the
  ones the release provenance signs; otherwise it is unverifiable and says why.
- **A sandbox in a Shared VM.** Its VM's
  quote binds the VM's own signed session (there is no quote per container), and this sandbox's
  session is signed by the same key inside that VM and names it; the hardware, firmware, image,
  platform, identity and release checks are made once for the VM and say so. The VM's signed
  ledger must open this sandbox's slot, as its session states it, and must show every slot's
  control processes, its sandbox service and egress broker, on the VM's control CPUs only, as the
  VM read them when the slot opened. The ledger's first record also states how the VM held its
  sandboxes' images: read-only image layers shared between its sandboxes, or a copy of the image
  in each sandbox's own storage; a VM that states neither is not verified. A slot prepared ahead
  is named with the time it was prepared and the image of the container it held from then, if
  any. The command then lists every
  sandbox that ran in that VM before or during this one's life, including any that ended before
  it started (the VM is never wiped) and any whose cleanup failed, all of one trust domain, and
  checks the export's trust-domain document against that domain (its name comes from there; an
  export that leaves the document out leaves the check unverifiable).
  Pass `--expect-cotenants <file>`, a JSON list of your own sandbox ids, to require every one of
  them to be yours: an unlisted one fails the check. Without it, that they are your account's
  rests on the service's statement. When the sandbox's stop was not recorded, or the export's
  copy of the ledger ends early, the list is not proven complete: the check is unverifiable,
  never a pass, and the line says "co-tenants up to <seq> (the sandbox's stop was not recorded)".
  A sandbox in an Isolated VM is checked to have run on a shape that takes one sandbox per boot.
  For either boundary, the shape counts only once the VM's quote binds the session, its hardware
  signature verifies and its firmware measurement is the endorsed one for that shape; until then
  the boundary check is unverifiable.
- **For a run, as well.** Every member against the digests in the export's `bundle.json`; the
  cross-check rules over the signed chains (J1–J12, with J13 and J14 from run spec v3 and J15 and
  J16 from run spec v5), the runner TD admitted only on its own checks above; the catalog check
  (R3, below); that the run ran on the TEE it asked for and every TD's session names it; and, for
  a run that names its boundary, that every TD ran the boundary the signed
  specification asked for and that every sandbox that shared a VM with one of its TDs is a TD of
  this run, and of the same trial when the run shares per trial (R6). A TD in a Shared VM has no
  quote of its own, so its VM's collateral (`members/<member_id>/collateral/`) is the one its
  evidence needs. Where the API's own statements in the export (its report and evidence flags)
  are more cautious than the evaluation, the more cautious one counts.
- **Attested model calls (R7).** For a run of a Chutes TEE model, the command
  makes again, from the export's bytes and with no network, every check the runner VM made
  (section 9, "Attested model calls"), beside the cross-check's own rule for them (J13). From
  the runner's signed records and the bodies they name: the model list's chute; the one
  measurement list the run recorded, as recorded; and for every instance the runner VM passed,
  each instance check again: Intel's DCAP over the collateral rebuilt from Intel's recorded
  answers and their issuer chains, at the time the runner VM recorded its verdict (the same
  verifier and policy as each TD's hardware check); the instance key bound to the run's nonce,
  derived from the runner's session; the signature over the evidence; the measurement in the
  recorded list; and NVIDIA's recorded verdict on its GPUs, its tokens verified under NVIDIA's
  recorded key set at the time NVIDIA answered and appraised under this command's own GPU policy
  (a runner VM that applied another is named), under the rule for the GPUs' architecture (every
  Hopper GPU in Protected-PCIe mode, every Blackwell GPU signing multi-GPU passthrough mode) and
  exactly the matched measurement's GPU count; the GPU verdict must name that rule. Then
  each field the runner VM recorded for the instance must be what those checks give (the key,
  the quote, the TCB status, the collateral and its dates, the measurement, the GPU count and
  the GPU verdict), and every chat call must be encrypted at Chutes' invoke URL to the model's
  chute, to an instance passed before the call, under its key, and when completed its stored
  reply must be a chat completion naming the model. Any of these that does not hold fails the
  check, and so does a chat call sent in plaintext; a body the export does not carry, or
  collateral Intel's verifier cannot judge at that time, leaves it unverifiable. It judges at
  the recorded times: `--at` does not move it. The check is not applicable to a run without a
  model, an OpenRouter model, a Chutes model without confidential compute, or a run that made no
  model call. An export of a run on instances that run as pods on 1 of their TDX VM's Blackwell
  GPUs (one GPU signing single-GPU passthrough mode, SPT, such as one RTX PRO 6000) verifies, and
  its details name the shared VM ("shared VM: 1 of 8 GPUs attested").
- **Today's state, online, only when you ask.** `--online-measurements` fetches Chutes'
  measurement list now (no key) and says, for each measurement the run's instances matched,
  whether it is still published or no longer published (it may have been retired).
  `--online-gpu` sends NVIDIA's attestation service (no key) each instance's recorded GPU request
  again and checks today's answer under today's key set. Both report today's state, never proof
  for the run's time, and never change the verdict or the exit status.
- **The catalog check (R3).** The catalog statement the run's specification binds is signed by
  the environment's catalog key and was in force when the run was created; the served task list
  the export carries is the one it signs; every trial's task is in that list; and the agent and
  grader images the specification pins for that task are the ones the list's entry for it signs.
  For an OpenShell variant run, the agent image it compares is the entry's `openshell_image`.
  A model run used the served task list, and its specification names it: a trial task outside
  the list fails the check, and so does a listed task pinned to images its entry does not sign,
  or to none. An oracle run is planned from a candidate catalog, which nothing signs: its
  specification names the candidate instead and pins the candidate's images. Its trials are
  checked against the signed served list in the same way, except that a trial task only the
  candidate lists leaves the check unverifiable instead of failing it, as does a listed task the
  candidate pins to images the signed entry does not name. The line names each task that fails
  the check or leaves it unverifiable. For a patch-transfer set the check also covers the
  grader's network: the grader plan the specification signs, which each grader
  TD's own signed session states, must be the one the signed list gives the trial's task: its
  listed entry's, or its excluded `grading_needs_network` entry's (no host, or exactly its
  online-grading hosts, section 7); no host for a task the list gives none. Model and oracle runs
  are checked alike, since an oracle run's grader hosts come from the signed list too. Another
  plan fails the check, naming the task and `grader_plan_mismatch`. A run with online grading has
  "online grading: <host:ports, ...>" in its line and in each trial's `--details` line, and
  `--json` gives each patch-transfer trial's `grading_network`: `{label, hosts, reason,
  plan_sha256, leaderboard_eligible, ineligible_reason}` (the hosts the grader plan reaches, its
  digest, the reason of the signed entry the check verified, `null` where no such entry gives the
  plan, and the eligibility of section 7), or `null` for offline grading. A run whose grader can
  reach a host that can serve the project's own source (section 7) reads "online grading, not
  leaderboard-eligible (a grading host can serve the project's own later source): <host:ports,
  ...>", its label has `leaderboard_eligible: false` and `ineligible_reason`
  `grading_host_can_serve_source`, and the report's `leaderboard_eligible` is `false`. A signed
  entry, listed or excluded, whose `grading_network` the list's own rules refuse fails the
  check. The run of a task with an address left unanswered (section 7) says "offline grading with
  10.255.255.1:80 left unanswered" in its line and in each trial's `--details` line, and `--json`
  gives each of its trials `{address, port, reason, packets}` (`grading_unanswered`, a key no other
  run's report has): `packets` is the count its grader TD's signed close gives.
- **The API's decisions.** The line counts each trial by the class the runner signed, and
  compares it with the class the API decided (`result.json`, which nothing signs: its `class`
  and its published result's). A decision more conservative than the signed class is a
  downgrade: `failed` where the runner signed `completed` or `platform_fault` (the API's
  `verdict_unbound`, `transcript_incomplete`, `post_start` or `runner_unbound`), or where the
  runner signed no result because it restarted or was lost and the API finalized the trial. The
  export still verifies, and the line ends "API downgraded N". A decision better than the signed
  class (an upgrade: any other class, such as `completed` or `platform_fault` where the runner
  signed `failed`) is not verified, and the line names the trial and both classes, with one
  exception: the agent-timeout rule of section 1, which the command re-derives from the runner's
  signed records. When the records show the cut the API names and the reward is the claim's own,
  the export verifies and the line says "API upgraded N (agent_timeout, re-derived)". A decision
  for a trial the runner never opened is not verified either. A reward follows the same rule:
  where the API states the class the runner signed, or `failed` over it, with a reward that is
  not the one the runner signed, a lower reward is counted as a downgrade and a higher one is
  not verified, and the line names both rewards. That covers each entry of the rewards map
  (`rewards_micros`) the API states as well: it is compared with the same entry of the runner's
  signed claim, and with the agent-timeout rule the map must be the claim's own. Take a trial's
  score from the signed value the command reports, not from the API's result.
- **Your request.** `--client-nonce <nonce>` also requires the nonce you sent with the run in the
  request specification and in the signed manifest, so an authentic export of another run cannot
  stand in for yours. Without it, compare the run id and nonce the line prints. It applies to a
  run's export only: with a sandbox's export it is a usage error.
- **The runner build (R8).** The service chooses a run's runner image, and the record checks
  above are checks of what that build recorded, so a verified line covers a runner build that
  nothing you hold has pinned unless you pin it. Every verified run line names it: the image's
  repository and manifest digest and its build record's digest, as the runner's signed session
  states them. `--runner-digest sha256:<hex>` (repeatable) names the manifest digests you
  accept, from the operator's publication or your own review of the build; a run's export on
  any other runner image is not verified. It applies to a run's export only:
  with a sandbox's export it is a usage error.
- **Your floors.** The time a TD was admitted is the service's statement, and a release
  statement is valid for its whole lifetime, so an export can show an earlier release, with the
  collateral saved then, at a time it states inside that lifetime. Two options, off by default,
  bound that in the release statement check: `--min-release-sequence <n>` fails a TD whose
  release statement has a sequence below `<n>`, and `--admitted-after <time>` fails a TD whose
  stated admission (for a sandbox in a Shared VM, its VM's) is before that time, so everything
  it is judged with must be valid no earlier than you accept.
- **What it accepts as not checked.** A check the export or your trust inputs leave unverifiable
  fails the verdict unless you pass `--allow-incomplete`; the line then names those checks, and
  beside the catalog check (R3) the trial tasks it could not decide, for example
  `unverifiable, accepted by --allow-incomplete: R3 (trial task new-task not in the signed set terminal-bench-2)`.
  An export made before sessions v3 (`chutes.sandbox-evidence-bundle.v1`) carries no firmware
  binary, release provenance, release statement, isolation record or catalog statement, and its
  pins are the export's own, which nothing signs. Anyone can write an export in that format, so
  the command verifies one only when you ask for it with `--accept-bundle-v1`: without the
  option the line says that the export is in that format and names the option, exit status 1,
  and nothing else is checked (`--allow-incomplete` does not change that). With it, those checks
  are accepted for the export and named, and so are the comparisons with its pins (the image and
  the platform). Such an export is the retired development stack's: check it with
  `--environment sandbox-dev` and that stack's key files (this client carries none).
- **What has run for real.** The command has verified a real export made before sessions v3
  (Intel TDX, with Intel's DCAP over the collateral it carries), and real exports of the vms
  service in each later format, Intel TDX and AMD SEV-SNP alike:
  `chutes.sandbox-evidence-bundle.v2` from 2026-11-01, the format with shared VMs
  (`chutes.sandbox-evidence-bundle.v3`) from 2026-11-08, and `chutes.sandbox-evidence-bundle.v4`
  (gVisor sandboxes, OpenShell variant sandboxes and the shared VMs whose members name their
  container runtime) from 2026-11-24, an OpenShell variant run's from 2026-12-12. The attested-model-call check has passed on the
  exports of hosted Kimi K3 TEE runs made on 2026-11-13 and 2026-11-14. It was first run on a
  synthetic test export, honest and with parts of what the runner VM records tampered or missing,
  and its instance checks on real bodies from Chutes' production service (Intel's real DCAP over
  Intel's collateral for those instances, put back into the form of Intel's answers and rebuilt
  as this command rebuilds it, and NVIDIA's real verdicts).
- **Output.** `--details` prints the lines behind the verdict: each TD's chain with the API's
  attestation verdict (labelled as the API's), the rules that did not pass, the evidence flags,
  each trial, and every check with its result and detail. For a run that names
  its boundary, they also state the boundary its specification signs, its agent and whether you
  opted in to the grader sharing a VM with the agent. For an attested run they print the
  measurement list as recorded, each instance the runner VM passed with every check, its TCB
  status, collateral, measurement and NVIDIA's verdict, and each chat call. `--json` prints the
  whole report instead (with `run_boundary`, `agent`, `model_attestation` and, when asked,
  `online`). `--at <time>` judges every certificate, revocation list and
  collateral at that instant instead of the time sandbox-api fetched the TD's quote (for a
  sandbox in a Shared VM, which has no quote of its own, the time sandbox-api admitted it).
- **Exit status.** 0 verified, 1 not verified, 2 a usage or input error (a file that cannot be
  read, or is not an evidence export this version reads: not an uncompressed tar archive,
  without its `bundle.json`, or with a `bundle.json` that is not JSON or names a later export
  format, which needs a later version of this command; an unknown environment without key files;
  `--client-nonce` with a sandbox's export; `--runner-digest` with a sandbox's export, or one
  that is not `sha256:` and 64 hex digits; an `--admitted-after` that is not a time with a zone;
  an `--expect-cotenants` file that is not a JSON list
  of sandbox ids; an export with TEE evidence, or an attested run's model calls, without the
  verify extra).

## 10. Custody facts

- **Model keys** enter only the run's verified runner TD, sealed to it by sandbox-api, and never
  a sandbox or grader TD. This rests on sandbox-api's custody and on the host sandbox-api runs on.
- **An OpenRouter key** (per run) travels only in the `POST /v1/runs` JSON body, from the
  browser's Run page in one request or from a workstation process through a non-echoing pipe. It
  is stored nowhere: sandbox-api holds it in memory until it seals it to the run's verified runner
  TD, where sandboxd holds it until the handover and then only the model gate.
- **The program Chutes key** is loaded by the operator into sandbox-api's memory through its admin
  socket, and sealed to the runner TD of each run that uses it. It is never in the runner image,
  a file, the environment or argv. In the runner VM it goes only to Chutes' inference API: for a
  Chutes TEE model, on the instance listing and the encrypted calls to api.chutes.ai, the runner
  VM's own TLS connections; the measurement list, the chute's evidence, Intel's collateral and
  NVIDIA's verdicts and key set are fetched without it. It is never in a stored body, a record
  or a log (the runner's secret scan applies to every body it stores).
- **End-to-end keys** (Chutes TEE models): each encrypted call's response key, and the secrets
  derived for it, exist only in the runner process for that call, inside the runner VM. They are
  never recorded or stored; nor is the request as encrypted, which carries the response key. The
  stored request and reply are the plaintext the run's pages show, and the records name the
  ciphertexts by digest.
- **The key-release key** is generated inside each runner TD at start and never leaves it;
  sandbox-api holds only its public half, in the session.
- **Runner authority** is a per-run credential, minted when the run's runner TD is admitted and
  sealed into its `begin`; sandbox-api keeps only its sha256. It is scoped to that run, accepted
  only on the VPC listener, narrowed to the finish route once the run's manifest is stored, and
  revoked when the runner TD's close is stored or the finishing bound passes. No runner authority
  reaches a candidate container.
- **Where confidentiality rests.** sandbox-api is the custodian of every model key and runs on an
  ordinary VM. The confidentiality of model keys, including "never in a sandbox or grader TD",
  therefore rests on sandbox-api and on the host it runs on; either could read a key or place it
  anywhere. Sealing protects delivery after sandbox-api; it does not hide a credential from
  sandbox-api or its host.
- **Release records** may name the provider, the recipient public key, the run and session, the
  key generation, the release outcome and the digest of the sealed envelope. They never contain a
  plaintext model credential, the runner credential, an authentication header, or the hash of a
  secret value.
- **Restarts.** A sandbox-api restart loses the program key until the operator loads it again,
  and any OpenRouter key not yet sealed; that run fails at dispatch. A runner TD that ends takes
  its keys with it. Nothing is recovered.
- **User provider credentials** of an OpenShell variant sandbox (section 14) are sealed by your
  client to the variant TD; held by sandboxd briefly, then by the TD-local OpenShell gateway and
  supervisor; never by the workload, sandbox-api or a record. They are usable by the agent, and by
  the processes its allowed binaries start, only through endpoints the policy allowed, while
  OpenShell's enforcement holds, and never beyond the fence while the gateway holds. OpenShell
  does not scrub responses: a service that echoes a credential returns it to the agent. The
  gateway keeps them on the TD's memory-backed storage, never on a host-visible disk.
- **A variant sandbox's key-release key** is generated by sandboxd inside the TD at start, and
  its private half never leaves sandboxd; the session carries the public half.
- **The relay token** of a hosted variant run exists in the runner TD and in the agent TD's
  OpenShell gateway and supervisor only; the agent sees a placeholder. It is not a model key:
  model keys stay in the runner TD's model gate, never in a sandbox TD, variant or not.
- **The relay root and the relay's TLS key** (hosted variant runs). When the run's runner starts,
  the runner TD's guest agent makes a relay root in TD memory: a P-256 certificate authority that
  can sign certificates for the relay name only (a name constraint), with no authority below it,
  valid from the runner session's start to no later than its end. The runner's signed session
  names the root (its certificate and its SPKI), so the boot key's signature over the session
  binds it; the boot key itself signs only the serving certificate and the session. The root key
  signs exactly one certificate, for a P-256 relay key also made in TD memory: the relay name as
  its only name, server authentication only, not a CA, within the root's validity, carrying
  neither the serving certificate's nor a member's claims. The root key is then dropped: it is
  never staged, recorded, logged or exported. Inside the TD the relay key has three holders
  besides the guest agent that made it: the guest agent hands it to the runner process over the
  runner socket; sandboxd receives it as a memory-only credential file on /run, deleted once the
  runner is ready; and systemd keeps its own copy of the unit's credential in
  /run/credentials/<unit>/ for the unit's life. All three are TD memory. The runner loads the key
  from an anonymous memory file and adds it to its log redaction and secret scans. The relay key never leaves the TD and is
  never written to a host-visible disk, a record, a log or an export; sandbox-api never sees it;
  it lives as long as the runner sandbox. Each agent TD's supervisor trusts that root, and only
  it, for the relay, after checking it against the runner's signed session (the session's
  signature under the runner's boot certificate, its run, the root it names), and the offline
  check compares the agent's relay and the exported bundle with the root the runner session names
  (OS8).
- A hosted run's model calls are in its runner TD's signed records (section 9). In direct use,
  your own process makes them and nothing here records them.
- "Every allowed connection" always means every egress broker connection.
- The full holder table is the platform's credential custody table.

## 11. Bring your own image

- **What it is.** Build a linux/amd64 image with your own tools, upload it or import it, and use
  the reference it gets, `sandbox/<repository>@sha256:<digest>`, wherever an image goes:
  `chutes-sandboxes run`, `Sandbox(...)`, Harbor's `--ek image=<reference>` or `image` in verifiers.
  The image is private to your account. It runs as the
  workload container in the same attested sandbox; the measured VM, its pins and its attestation
  do not change. Uploads made by both commands below and imports from Docker Hub are tested live,
  and so is the isolation between two accounts.
- **Two ways in.**
  - **Upload** an OCI image-layout archive: the regular files `oci-layout`, `index.json` and
    `blobs/sha256/<hex>`, and the directories `blobs/` and `blobs/sha256/`. Docker's two
    compatibility files, `manifest.json` and `repositories`, are tolerated and ignored.
    `docker buildx build --platform linux/amd64 --output type=oci,dest=<file> .` or
    `docker save` (Docker 25 or later) writes one. The older docker-archive format is refused,
    with a message naming the accepted format.
  - **Import** a public image from Docker Hub or GHCR by reference (`docker.io` or `ghcr.io`,
    anonymous pulls only). Naming one your account does not have imports it too (section 3).
- **The tool.** `chutes-sandboxes images upload <archive>` or
  `chutes-sandboxes images import <reference>` follows the import until it is admitted and prints
  the reference on standard output; progress and errors go to standard error. The other commands are
  `status <job id>`, `list` and `delete <import id>`. `list` prints the import id, the visibility,
  the reference and the name each image was imported by. In Python, `SandboxClient` has
  `upload_image`, `import_image`, `image_job`, `wait_image`, `list_images` and `delete_image`.
- **Uploads** go in one session, in parts of the size the upload session names, at most 30 MiB
  (the site's limit, section 5). A part whose reply is lost is sent again; if an upload stops,
  the tool prints the command that resumes it in the same session (`--resume <upload id>`),
  which sends only the parts the session has not received.
- **Errors.** A failed import names its code: `unsupported_archive`, `platform_not_amd64`,
  `too_large`, `digest_mismatch`, `registry_not_supported`, `reference_not_found`,
  `quota_exceeded`, `timeout` or `push_failed`.
- **Limits.** linux/amd64 only. At most 4 GiB compressed and 8 GiB uncompressed per image, with an
  image configuration of at most 1 MiB. 30 minutes per import. 2 imports at a time and 20 images
  per account. An upload session and its staged archive are deleted 24 hours after it opens, or
  when its import ends. Deleting an image removes it and its registry tag; a sandbox already
  running from it keeps its copy. No Dockerfile builds, private registries or sharing between
  accounts; your images are never added to hosted scored sets.
- **Egress** is exactly what the create declares: `allow=[]` for none, and nothing defaults to
  `*`.
- **The minimal example.** Build, save and upload, then run a command in a sandbox from the
  reference:

```sh
docker build --platform linux/amd64 -t my-tools .
docker save -o my-tools.tar my-tools  # Docker 25 or later; or: docker buildx build --platform linux/amd64 --output type=oci,dest=my-tools.tar .
REFERENCE=$(chutes-sandboxes images upload my-tools.tar)
chutes-sandboxes run "$REFERENCE" -- my-tool --version
```

## 12. Choosing a TEE

- **Two TEEs.** A sandbox runs in a confidential VM on Google Cloud, in one of two TEEs: Intel
  TDX (`tdx`, machine type c3-standard-4) or AMD SEV-SNP (`sev-snp`, n2d-standard-4, AMD Milan
  CPUs), with the same sandbox software, egress rules and limits on both. What each TEE's
  attestation rests on differs (below).
- **Asking for one.** `tee` is `tdx`, `sev-snp` or `any`, the default. With `any` the stack
  chooses: it binds a sandbox from the first of its TEEs, in its own order of preference, that
  has one ready. A named TEE binds only that TEE's sandboxes; when none is free, the create
  waits for capacity as usual. A stack that does not offer the named TEE refuses it with 400
  `tee_not_offered`, a `ChutesRequestError` before any sandbox exists.
  - The command line: `--tee` of `chutes-sandboxes run` and `create`.
  - verifiers: `tee` in `ChutesBackend`'s settings or in `ChutesConfig` ([section 3](#3-verifiers)).
    `configure(tee=...)` from `chutes_sandboxes.runtime` sets it for every `ChutesConfig` of the
    process.
  - Harbor: `--ek tee=...` ([section 4](#4-harbor)).
  - Otherwise `CHUTES_SANDBOX_TEE` ([section 5](#5-variables)), else `any`.
  - In Python, a create's body carries `tee` (`SandboxClient.create_sandbox`), and
    `SandboxClient.start_run(body, idempotency_key=..., tee=...)` creates a hosted run.
    `any` is sent as no `tee` at all.
- **Hosted runs** (`POST /v1/runs`) take `tee` too. A run uses one TEE for all of its trials:
  its runner's, bound when the runner starts. `GET /v1/runs/{id}` shows `tee_requested` and
  `tee_type`. The run's signed specification carries both, so a run asked for in one TEE and
  run in another fails its export's check, whatever the service says.
- **What the client checks** for each sandbox it creates directly, not in a hosted run:
  - right after the create, that the sandbox's `tee_type` is the TEE asked for. Otherwise the
    sandbox is deleted before anything runs in it, and the start fails with `tee_mismatch`, a
    retryable `ChutesPlatformFault` while the candidate has not started;
  - where it reads the attestation, that the TEE the sandbox's signed session names
    (`GET /v1/sandboxes/{id}/attestation`) is the one its view names. It reads it once, before
    the sandbox's first use, when its attestation is verified by then, and deletes the sandbox
    before anything runs in it on a mismatch; otherwise at Harbor's finalization barrier or the
    terminal check of `ChutesRuntime.teardown`, where it fails as a failed attestation does.
    Either way it fails with `tee_mismatch`, and no result stands.

  With `any` and a stack that names no TEE in its views, there is nothing to compare. Both
  checks compare the values the service reports: the client does not verify the signed
  session's signature, so they are no proof of the TEE. Only an offline check of the evidence
  verifies the signatures. For a hosted run, that is the export check of
  [section 9](#9-what-a-hosted-run-proves-attested-runner); for a sandbox you create directly,
  the same check of the sandbox's own export (`GET /v1/sandboxes/{id}/evidence`, once it is
  closed).
- **What each TEE's attestation rests on.**
  - **TDX.** The CPU signs the quote (Intel's attestation chain). The quote itself measures the
    sandbox's image and Google's firmware, which is checked against Google's signed list of
    endorsed firmware. The instance's identity is its MROWNER, a value the host sets and the
    quote carries, checked against the one bound at the instance's first enrollment.
  - **SEV-SNP.** The CPU signs the report with its AMD key (VCEK, ASK, ARK, none revoked), and
    the report measures Google's firmware, checked against Google's signed list of endorsed
    firmware for the VM's vCPU count. The rest differs from TDX:
    - **The image's identity is rooted in Google, not in AMD.** The sandbox image's measurements
      come from the VM's virtual TPM, which Google provides, and Google's attestation key signs
      them. The AMD report proves the confidential VM and its firmware, not the image.
    - **The instance's identity is Google's word.** It is Google's attestation key certificate
      for that instance (project, zone and instance id), the one recorded at its first
      enrollment.
    - **Time is not protected.** AMD Milan CPUs on N2D have no protected time stamp counter, so
      the times in a SEV-SNP sandbox's records come from a guest clock the host can influence.
      The records' order is still proven by their sequence numbers and hash chain.
- **Tested live.** SEV-SNP sandboxes and hosted runs, created with the TEE named, have run on the
  vms stack since 2026-11-01, and their exports verify offline.

## 13. Trust boundary

- **Two labels.** Every sandbox is an **Isolated VM** unless you ask otherwise: a confidential VM
  of its own, which no other sandbox ever runs in. A **Shared VM** (trust domain `<name>`) holds
  several sandboxes of one trust domain, each in its own container with its own sandbox id,
  signed session, transcript, egress policy and resources. Isolated VM is the default everywhere,
  and no environment variable changes it.
- **What sharing means.** Inside a shared VM the container boundary is the only barrier between
  the sandboxes of the domain; the VM is the barrier to every other domain. Every shared sandbox's
  view, verdict and export carries this sentence: "This sandbox shared one VM with other
  sandboxes of its trust domain: N others ran in that VM before or during its life. If any of
  them escaped its container, it could reach all of them, including later ones; the VM's
  attestation shows what booted, not that no escape happened."
- **What may share.** Only code you trust as one domain: your own graders, helpers and samples,
  and reference solutions (oracle runs). Never miner agents or code from others. A trust domain
  is your account's alone, has one TEE, fixed when it is created, and a VM claimed for it never
  serves another domain, even after its sandboxes have ended.
- **The scratch disk.** A sandbox in `scratch` storage mode keeps its image, writable layer and
  pull staging on the VM's scratch disk, a host-provided disk: a data disk in a Shared VM, a
  partition of the boot disk in an Isolated VM. Every sandbox in a Shared VM uses this mode, and
  so does a sandbox in an Isolated VM whose image unpacks to more than 4 GiB, or whose hosted task
  the signed task list gives the storage class `scratch` (section 7); otherwise (`tmpfs` mode) all
  three stay in the VM's memory. The signed session names the mode and the VM's image
  version. Each boot formats the scratch disk under a new key held only in the VM's memory, so
  the host can neither read it nor write content of its own, and nothing on it outlives a reboot.
  - **A replayed, moved or unwritten block is refused:** the VM keeps a SHA-256 tag for every
    4 KiB block in its own memory, and such a block reads as an error, never as data. The tags
    take up to 1/128 of the scratch disk's size in VM memory; on a fast local disk, reads
    measured 7-12% slower (not measured on the cloud's disks).
  - **Availability is not claimed** on any image: the host can still make reads fail or lose
    writes. A failed read of filesystem data makes the VM's scratch filesystem read-only and fails
    every sandbox on that VM; a failed read of file content returns `EIO` to that process, and a
    program that takes it for a missing file can produce a different result. No record,
    transcript or export notes such an error.
- **Where it is set**, and the defaults:

| Where | Setting | Default |
|---|---|---|
| A direct create (`POST /v1/sandboxes`) | `boundary` (`isolated` or `shared_vm`), with `trust_domain` and `slot_class` for `shared_vm` | `isolated` |
| A hosted run (`POST /v1/runs`) | `boundary`: `{"mode": "isolated"}`, or `{"mode": "shared_vm", "scope": "trial" or "run", "slot_class": ..., "agent_grader_opt_in": true or false}` | isolated; `agent_grader_opt_in` false |
| Harbor (`--ek`) | `boundary=isolated` or `shared_vm`, `share=trial` or `job`, `slot_class=...`, `agent_grader=opt_in`, `trust_domain=<name>` | isolated; `share=job` for the oracle agent only; any other agent shares only with `agent_grader=opt_in` |
| verifiers (`ChutesBackend`, `ChutesConfig`) | `boundary`, `trust_domain`, `slot_class` | isolated |
| Environment variables | none | `CHUTES_SANDBOX_TEE` stays the only variable for placement |

- **Slot classes.** A shared sandbox takes one of three static classes, with nothing
  oversubscribed: `small` (a quarter of one CPU, 1 GiB of memory, 2 GiB of disk), `medium` (one
  CPU, 4 GiB, 8 GiB; the default) and `large` (three CPUs, 10 GiB, 24 GiB). A small sandbox's CPU
  is shared with at most three other small sandboxes of its trust domain; medium and large CPUs
  are exclusive.
- **Trust domains.** `SandboxClient.create_trust_domain(name, ...)` creates one
  (`POST /v1/trust-domains`) with the parameters given, among them `tee`, `max_members`,
  `max_per_vm`, `idle_release_seconds`, `lifetime_seconds` and `warm`, and the service's defaults
  for the others; a name is 1 to 64 characters of `a-z`, `0-9` and `-`, starting with a letter or
  digit. `warm` (`{"class": ..., "count": 0..8, "images": [<sandbox/<repo>@sha256:...>]}`) keeps
  `count` slots of that class prepared ahead on the VMs the domain already holds, with the images
  in place: a create of that class into the domain takes one, and only its container, session and
  credentials are made at the create. Prepared slots hold their share of those VMs (no VM is
  started for them), are never used by another domain, and go when the domain closes or its VM
  is released; each VM's signed member ledger records every prepared slot (`slot_prepare`, with
  its time) and the create that took it. The same name with the same parameters returns the open
  domain, and other parameters are refused with 409 `trust_domain_exists`. A create refused at the request rate
  limit (429 `rate_limited`) is sent again after its `Retry-After`, within the capacity wait, as
  a sandbox create is. `trust_domain(name)` reads it (`GET /v1/trust-domains/{name}`), and
  `close_trust_domain(name)` closes it (`DELETE /v1/trust-domains/{name}`): no new creates, its
  live sandboxes run to their lifetime, and its VMs are released when empty. The client checks
  that the domain's id is the one its uuid gives. A direct create into it names it:
  `{"boundary": "shared_vm", "trust_domain": "<name>", "slot_class": "small"}` in the body
  (`Boundary.body_fields()`).
- **Domain lifetimes.** A domain expires `lifetime_seconds` after its creation (the service's
  default is a default sandbox's 7200 s plus 600 s), and a shared create whose own
  `lifetime_seconds`, counted from the create, would end after that is refused (400
  `boundary_refused`, `lifetime_exceeds_domain`). `join_trust_domain(name, ...)` returns your
  account's open domain of that name, or creates one: a domain that is closing, closed or
  expired counts as none, and the new domain under that name has a new id, so no VM carries
  over. Every domain the adapters create asks for the longest lifetime, 86400 s
  (`DOMAIN_LIFETIME_SECONDS`), so that later sandboxes fit in it. A domain an adapter derives
  (Harbor's job domain) is closed and replaced by a new one of the same
  name once its remaining life no longer covers a sandbox's lifetime plus 600 s; its live
  sandboxes run on. A domain you name is never closed by an adapter: one that ends too soon for a
  sandbox is the service's refusal. A shared create refused because its domain has closed or
  expired since it was joined joins again and is sent once more. Replacements are made one at a
  time only within one event loop. A create names its domain by name, so one sent after another
  event loop or process replaced the domain it joined lands in the new domain: the adapters
  delete that sandbox before anything runs in it, join again and send the create once more.
- **Container runtime.** A trust domain's containers run under runc, the default, or under
  gVisor: `create_trust_domain(name, container_runtime="gvisor")` sends `container_runtime` in the
  body, and the domain's view names it (`container_runtime`, and `container_runtime_release` for
  gVisor). The runtime is fixed for the domain's life, and every container in the domain's VMs runs
  under it: a VM claimed for a gVisor domain never runs a runc container, and the reverse. The same
  name with another runtime is refused with 409 `trust_domain_exists`, and so is
  `join_trust_domain(name, container_runtime=...)` on an open domain of another runtime. A stack that
  offers no gVisor for the domain's TEE answers 400 `runtime_not_offered` (details
  `{field: "container_runtime", tee}`). When a stack stops offering gVisor for a TEE, a sandbox
  create into an existing gVisor domain of that TEE is refused with 400 `runtime_not_offered`
  (details `{field: "trust_domain", tee}`); the domain's VMs already claimed keep serving the
  sandboxes they hold. A domain an adapter creates is runc's; a domain you name
  (Harbor's `trust_domain=<name>`, verifiers' `trust_domain`) runs its own runtime. The
  domain's runtime is shown as "Container runtime: gVisor (runsc), for every container in this
  domain's VMs." or "Container runtime: runc."

  gVisor (runsc) is a user-space kernel. A container under gVisor makes its system calls to
  gVisor's kernel, which makes a narrower set of calls to the VM's kernel. Choosing gVisor for a
  trust domain runs every container in the domain's VMs under it; you choose it when you create
  the domain, and it does not change afterwards. Hosted runs use runc.

  What changes: a container escape needs a flaw in gVisor or in the VM-kernel calls gVisor makes
  for it. What does not change: a Shared VM is still not a boundary against untrusted code, and an
  escape reaches every container in the VM; network connections are made by the VM's kernel and
  go through the sandbox's egress allowlist; the VM's attestation shows what booted, not that no
  escape happened.

  Known limit, signals to PID 1: under gVisor, `SIGKILL`, `SIGSTOP` and signals 32 and 33 sent from
  inside the container to its PID 1 (the container's `sleep infinity`) end or freeze that
  container; runc ignores them. Only the sandbox's own container is affected.

  A gVisor sandbox's view and verdict carry, above the sentence every shared view carries: "Each
  container in this VM ran under gVisor (runsc <release>), a user-space kernel between the
  container's processes and the VM's kernel. It narrows what a container can reach in the VM's
  kernel. A Shared VM is still not a boundary against untrusted code." and "The offline verifier
  checks the runtime of every container in this VM from the VM's signed records." The offline check
  (section 9) reads the runtime from the VM's signed member session, the sandbox's signed session
  and every co-tenant's signed `slot_open` record, checks it against the release's signed
  provenance, and checks the begin probe the sandbox's signed chain records; its verdict line for
  a gVisor sandbox ends the co-tenant count with "all under gVisor runsc <release>".
- **Refusals before any sandbox exists.** 400 `boundary_refused`, with `details.reason`: a shared
  create without a domain (`trust_domain_required`), a domain or slot class with `isolated`
  (`trust_domain_without_shared`), a TEE other than the domain's (`tee_differs_from_domain`), and
  boundary settings on a hosted sandbox, whose run decides them (`set_by_run`). The client and
  the adapters refuse these themselves before any request. 400 `boundary_not_offered` when the
  stack offers no shared VMs, 404 `trust_domain_not_found` for a name your account holds no
  domain of, 409 `trust_domain_closed` for a closing, closed or expired domain. 429
  `trust_domain_full` (the domain is at its member limit and none of its VMs has a slot that
  fits) is retryable: a create waits for a slot within the capacity wait, as for any capacity
  refusal.
- **Harbor.** `--ek boundary=shared_vm` puts a trial's sandboxes in a shared VM:
  - `share=trial` (the default): the trial's agent sandbox and its separate verifier's sandbox
    join the trial's own domain, `harbor-<sha256(job id, NUL, trial name, NUL, trial id)[:16]>`
    (a trial outside a job has an empty job id). The trial id is Harbor's id of this attempt of
    the trial, so a retry never joins the domain, or the VM, an earlier attempt's agent ran in.
    The domain is closed when the trial's last sandbox has stopped; a trial that ends early
    leaves it to its idle release.
  - `share=job`: every trial of the job joins the job's domain, `harbor-<sha256(job id)[:16]>`,
    which stays open for the job and is replaced when it ends too soon for a trial's sandbox.
    `trust_domain=<name>` names a domain of your own instead, which every trial naming it
    joins.
  - **The agent rule.** Before any request, each environment reads its trial's agent from the
    trial's `config.json`, which Harbor writes before it starts the environment, with Harbor's
    own model: a file without `agent` is the oracle's, since the oracle is Harbor's default.
    A domain shared across trials (`share=job`, or `trust_domain`) is for the `oracle` agent
    only (`share_job_needs_oracle`), so a job that mixes agents refuses its other trials before
    their creates. Any other agent shares its trial's VM only with `agent_grader=opt_in`
    (`agent_grader_needs_opt_in`). An agent given only by its import path, and a config that
    cannot be read, count as not the oracle.
  - Hosted Harbor runs take their run's boundary and refuse these kwargs (`set_by_run`).
- **Grading placement.** A trial is graded with the "Verifier in the agent's sandbox", by an
  "Isolated grader" (a separate verifier or patch transfer's grader in a VM of its own), or with the
  "Grader shared a VM with the agent", which always comes with "not counted for leaderboard claims".
  In a Harbor run of your own, a trial whose separate verifier never got a sandbox, or that ran
  without verification, is "Not graded" (`not_graded`). With `agent_grader=opt_in`, and in a hosted
  run with `agent_grader_opt_in: true`, a model agent's trial is labelled that way and carries
  `leaderboard_eligible: false`, and so does every trial with any sandbox in a shared VM. Only
  trials with `leaderboard_eligible: true` count for leaderboard-style claims. Harbor's evidence
  plugin writes each sandbox's boundary, the agent it checked, the trial's grading placement and
  `leaderboard_eligible` into the trial's `artifacts/chutes-evidence.json`; the plugin's flag covers
  the boundary only, not egress or the online-grading exception (section 7), which the offline
  checks of a hosted run apply.
- **verifiers.** `boundary = "shared_vm"` with `trust_domain = "<name>"` and `slot_class = "small"`,
  as settings of `ChutesBackend` or arguments of `ChutesConfig`, joins that domain before the
  create, or creates it when your account holds no open domain of that name. `configure(...)` from
  `chutes_sandboxes.runtime` may set `boundary`, `trust_domain` and `slot_class` for every
  `ChutesConfig` of the process, in code only.
- **What the client checks** for each sandbox it creates directly, in either kind of VM:
  - right after the create, that the sandbox's view names the boundary asked for: the mode, and
    for a shared VM the domain's name and id, the slot class asked for and the domain's container
    runtime;
  - in a shared VM, and in an Isolated VM whose attestation is verified at the start, before
    anything runs in it, that its signed session names the boundary asked for (for a shared VM,
    the view's domain, VM, slot class and container runtime) and the view's TEE, from one read of
    the attestation view, which is not repeated later. Any other sandbox gets this check at the
    end, as said below.

  On a mismatch before the first use the sandbox is deleted before anything runs in it, and the
  start fails with `boundary_mismatch`, a retryable `ChutesPlatformFault` whatever the candidate
  flag says: nothing has run in the sandbox, and nothing a candidate does can cause it. A Harbor
  separate verifier's sandbox starts after its agent's candidate, so its `boundary_mismatch` is
  classified as its other pre-start faults are. A mismatch of the container runtime is a trust
  failure, not a placement one: there the start fails with `boundary_mismatch` as a
  `ChutesScoredFailure`, which is never retried, whatever the candidate flag says and in either
  kind of environment, and so does `create_trust_domain` when the domain's view names another
  runtime than the one asked for. A shared sandbox whose attestation view cannot be read then is
  deleted too. For a sandbox asked for in an Isolated VM whose attestation is not verified yet, or
  cannot be read then, the check is made where the attestation is read later (Harbor's
  finalization barrier and `ChutesRuntime.teardown`'s terminal check): a mismatch there fails with
  `boundary_mismatch`, and no result stands.

  Like the TEE checks, these compare the values the service reports: the client does not verify
  the signatures. Only an offline check of the evidence does. `python -m chutes_sandboxes.verify`
  (section 9) checks a sandbox's boundary from its signed evidence, lists every sandbox that ran
  in its VM, and with `--expect-cotenants` requires each to be yours.
- **Tested live.** Shared VMs and trust domains have run on the vms stack since 2026-11-08, on
  Intel TDX and AMD SEV-SNP, and gVisor domains passed live on both TEEs on 2026-11-26; their
  sandbox exports verify offline. A stack offers shared VMs only once it says so: until then a
  shared create is refused with `boundary_not_offered`. The same holds for the gVisor runtime: a
  stack offers it for a TEE only once that TEE's release carries it, and until then a gVisor
  domain is refused with `runtime_not_offered`.

## 14. The OpenShell sandbox variant

A sandbox created with `sandbox_variant: "openshell"` runs its workload under OpenShell v0.1.10,
NVIDIA's agent sandbox, inside an Isolated VM on Intel TDX, behind the sandbox API and its egress
fence. Its signed records carry OpenShell's binary digests, its network policy with every live
revision, and OpenShell's allow, deny and audit decisions. A stack offers the variant only once
it says so: until then a create with it is refused with `variant_not_offered`. Sealing and the
offline check need the client's `verify` extra.

```python
from chutes_sandboxes.openshell import OpenShellSpec, Provider, create_body

spec = OpenShellSpec(policy_yaml, (Provider("github", github_profile),))
body = create_body(spec, image="python:3.12-slim")   # sandbox_variant and openshell set
```

- **Creating one.** Send that body as a direct create, or run
  `python -m chutes_sandboxes.openshell create --policy POLICY.yaml --provider NAME=PROFILE.json`.
  The variant is an Isolated VM on Intel TDX only (`tee` `tdx` or `any`): a Shared VM is refused
  with `variant_isolated_only`, AMD SEV-SNP with `variant_not_offered`. The workload's identity is
  the policy's `process` section (`run_as_user` and `run_as_group`, never root), so a create names
  no `user`.
- **The policy compiler runs before anything is sent**, the same code the service and the VM run,
  so all three reach the same result: YAML 1.2 (core schema; duplicate keys, anchors, tags, floats
  and the forms YAML 1.1 reads another way are refused), OpenShell v0.1.10's policy schema (unknown
  fields refused), `version: 1`, a non-root identity, hosts the egress fence can carry (exact
  names, or `*.suffix` and `**.suffix` with at least two labels in the suffix; no IP literal and
  no endpoint without a host), `allowed_ips` only as the compiler sets it, at most 16 ports per
  host and 64 fence rules, built-in middleware only, no gateway-side credential refresh or token
  grant, no `tls: skip` where a credential can resolve, and no two endpoints that can match one
  request with two enforcement modes. A refusal is `openshell_policy_invalid`, with its `reason`
  and `path`. A provider credential's `env_vars` may use only names of the form
  `<WORD>(_<WORD>)*_<SUFFIX>` (each word an uppercase letter, then uppercase letters or digits; the
  suffix one of `API_KEY`, `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `ACCESS_KEY`, `SECRET_KEY`,
  `ACCESS_TOKEN`, `AUTH_TOKEN`, `KEY_ID`, `ACCESS_KEY_ID` or `PAT`), never one starting `LD_`,
  `GCONV`, `GLIBC_`, `MALLOC_`, `OPENSHELL_`, `SSL_`, `XDG_`, `PYTHON`, `NODE_` or `RUST`, ending
  `_PROXY` or equal to `PATH`, `HOME`, `LANG` or `NO_COLOR` (reason
  `credential_env_name_not_allowed`).
- **The compiled policy** the VM's OpenShell gateway receives is your policy with every inspected
  endpoint's `enforcement` written out (`audit` where you left it out, OpenShell's default) and
  `allowed_ips: ["198.18.0.0/16"]` on every wildcard endpoint and every endpoint a wildcard can
  match on a shared port, as canonical JSON.
- **The outer fence** is derived from the policy's endpoints and the providers' profile endpoints:
  one egress rule per host, its ports merged, sorted by host. It is fixed at the create and never
  widens; an `egress` given at the create is only an upper bound the derived fence must lie
  within (`openshell_outside_fence`). NVIDIA's telemetry names (`telemetry.data.nvidia.com` and
  every name under it) are refused in any rule, and the egress service denies them under every
  rule; OpenShell's own telemetry is switched off and checked before its gateway starts.
- **Live revisions** of the network policy (`POST /v1/sandboxes/{id}/openshell/policy`, keyed):
  `SandboxClient.openshell_policy(sandbox_id, policy, if_revision=N, idempotency_key=key)`, or
  `python -m chutes_sandboxes.openshell policy`. A revision may add, narrow or remove endpoints
  anywhere inside the fence. The filesystem, Landlock and process sections cannot change
  (`static_section_changed`), and a provider's reach is its own rule, which a revision cannot
  narrow. A stale `if_revision`, or a revision sent while another is in flight, is
  `openshell_revision_conflict`. A revision's `note` (at most 256 characters) becomes the
  gateway's annotation, its digest is recorded and its bytes are exported, so it must carry no
  secret: a note holding your token or a provider value you sealed is refused before any request.
- **Audit endpoints** are allowed and labelled "Audit, not enforced" in every record, view and
  export, from the base policy on. An audit decision is never counted as an enforcement result;
  only an allow on an `enforce` endpoint is an enforced allow.
- **Sealing provider credentials to the VM.** Values come from named environment variables
  (`--from-env`) or an inherited file descriptor holding `{"providers": {name: {KEY: value}}}`
  (`--from-fd`); never from the command line (a `KEY=value` argument is refused) and never from a
  file the client opens by name. Every value joins the client's secret guard, so no environment
  mapping the process sends afterwards can carry it.

```
python -m chutes_sandboxes.openshell seal --sandbox ID --policy POLICY.yaml \
    --provider github=PROFILE.json --seal github --from-env GITHUB_TOKEN
```

  Before it seals, the client reads the running sandbox's attestation view and checks, itself:
  1. the session's signature by the VM's boot key, the serving certificate, the quote's binding
     of the session, Intel's DCAP over collateral fetched from Intel at that moment, and the TD
     policy; then, against the variant member the client's own pin table names for the
     session's measurement name, the quote's measurements (its MRTD with an RTMR0 of that same
     firmware build, and RTMR1-3) and the shape (the service's pins are never the anchor; the
     session's release is the one the signed pin set names for that measurement, which the
     offline check verifies);
  2. a session of the variant, OpenShell's telemetry off and checked with the pin table's denied
     names, and the sandbox running;
  3. the release tarballs, checksum files and binary digests the pin table holds for its
     OpenShell version;
  4. that the base policy's digest is that of the policy you send now, and that its compile and
     fence are the session's;
  5. that every provider you seal is the session's, with the profile digest you hold;
  6. a key-release key in the session.

  It then seals the values to the VM's key-release key (X25519, HKDF-SHA256, AES-256-GCM, the
  header as associated data), sends the envelope with `PUT /v1/sandboxes/{id}/openshell/credentials`
  and prints the envelope's digest and the names installed, nothing else.
  `python -m chutes_sandboxes.openshell show` reads `GET /v1/sandboxes/{id}/openshell`: the
  version, binaries, revisions, providers and the decision summary, from verified records. The VM
  repeats every check, opens the envelope in a short-lived helper process and installs the values
  into its own OpenShell gateway. The workload sees `openshell:resolve:env:<KEY>` placeholders
  only; OpenShell substitutes a value only on the endpoints, binaries and placements its profile
  binds it to. The client seals to the variant's members of images 1.25.6-os1
  (`cpu-gcp-tdx-1.25.6-os1-4vcpu`) and 1.25.3-os1 (`cpu-gcp-tdx-1.25.3-os1-4vcpu`), both with
  OpenShell v0.1.10, on six GCE TDX firmware builds, Google's build `867ee19c` of 2026-12-07 the
  latest: its pin table lists each build's MRTD with the RTMR0 values of that build. The table also
  lists the members of image 1.23.0-os1 (`cpu-gcp-tdx-1.23.0-os1-4vcpu`) on two of those builds
  (`624ac419` and `53c558fe`, of index `1b4710f6`) for verification only: their exports still
  verify, but they do not accept new credentials, and a seal to one (provider credentials, or a
  hosted run's relay token) is refused at the first check with a reason naming the image. A member
  of any other image is refused at the first check, and so is a member on any other Google firmware
  build, including one the service admits automatically under its firmware floor, until a client
  with that build's entry ships. The pin table names no release id, so a re-registration of the
  variant (a new release id for the same image) does not affect this client.
- **Verifying a variant export offline.** `python -m chutes_sandboxes.verify` (section 9) reads
  the format with sessions v5 (`chutes.sandbox-evidence-bundle.v4`), with each variant VM's
  OpenShell files named by their sha256. For a variant sandbox it adds nine checks to those every
  sandbox takes:

| Check | Passes when |
|---|---|
| OS1 | the release assets and binary digests are the client's pin table row for the OpenShell version; telemetry off and checked with the denied names: the `platform_names` of the pin set's variant release, or the row's in a pin set without them |
| OS2 | the base policy hashes to the session's digest, compiles to its compiled policy and derives the session's fence; the audit endpoints are the policy's |
| OS3 | every revision in sequence with one outcome, its bytes hashing to its digest and compiling to its compiled digest, its static sections the base's, within the fence |
| OS4 | every decision under the revision in force at its time, every allow inside the fence, each labelled as the endpoint it matched; audit counted apart |
| OS5 | credential records carry names, the envelope digest and the recipient only; with `--openshell-values-fd` (or `--openshell-values-env`), your scan of every file finds none of your values, raw, base64, base64url or percent-encoded |
| OS6 | the workload with no capabilities, non-root, without a network of its own, at the session's resources, and OpenShell's supervisor with no capabilities in the egress namespace |
| OS7 | each capture file hashes to its recorded digest, and every decision is backed by a captured line that maps to its fields; gaps are listed |
| OS8 | hosted runs: the relay is the trial's runner's, and the agent VM's relay calls equal the runner's records of them, a difference only where the agent VM reports a gap in OpenShell's log |
| OS9 | hosted runs: the grade handoff completed before grading, the grader a fresh root container |

  The signed pin set's variant release names `platform_names`: exactly the host names the
  variant's image adds to the stack's platform endpoints, which are the names its sessions deny,
  and OS1 requires the session's denied names to be that set. Under such a pin set OS1 never falls
  back to the pin table: a variant VM whose release names no `platform_names` is unverifiable.
  Earlier pin sets carry no `platform_names` (OS1 then reads the pin table row's names) and an
  earlier wording of the TDX identity statement; client 0.7.0 reads both forms. A client before
  0.7.0 refuses every pin set of the newer form (its identity text, and `platform_names`), so check
  such exports with 0.7.0 or later.

  `--openshell` prints the version and binaries, the revisions, the decisions by binary, host,
  method and path (audit marked "Audit, not enforced"), the log gaps and what the export does and
  does not show:
  - OpenShell ran inside the attested variant VM with these binaries: this attests code identity,
    not behaviour. Per-binary rules and the binding of a credential to its endpoints hold only
    while OpenShell's enforcement holds; the bound that does not depend on OpenShell is the fence.
  - A binary rule matches the executable or any ancestor, so the processes an allowed binary
    starts match it too: for a hosted run, the agent CLI's tool commands reach the relay.
  - OpenShell does not scrub responses: a service that echoes a credential returns it to the
    agent.
  - OpenShell's decision log is best effort (its gaps are listed); the egress broker's connection
    records are complete.
  - The VM's OpenShell gateway drives the sandbox's root Podman service, so it is part of the
    variant VM's trusted base: the records and the fence rely on it as they rely on sandboxd.
- **Hosted Claude Code and Codex.** A hosted run with `agent` `claude-code` or `codex` runs on the
  variant, with a Chutes TEE model (called end to end encrypted to an attested instance) or an
  OpenRouter model (labelled "not attested"). The run's runner VM serves each trial's agent VM a
  model relay: Anthropic Messages (Claude Code), OpenAI Responses (Codex) and Chat Completions,
  streaming or not, each turned into one call through the run's model gate. The runner VM reads a
  Chutes TEE model's reply as a stream and hands the agent the complete one: a streaming request
  gets its head at once and a keep-alive every 15 s until then, within the call's deadline
  (section 1).
  - **The relay's address and certificate.** The relay listens on the runner VM's VPC address,
    on the relay port (18443), over TLS with a certificate for the relay name signed by the run's
    relay root, a certificate authority limited to the relay name that the runner VM makes in its
    memory and names in its signed session (section 10). Each agent VM's OpenShell supervisor
    trusts that root for the relay after checking it against the runner's signed session, so a
    standard TLS client verifies the relay. Without a valid address and certificate the run stops
    before any trial.
  - **The relay's bounds.** A connection counts from the moment it is accepted, its TLS
    handshake included. Any request carrying a trial's token ties its connection to that trial
    (a HEAD request to /api/hello too), when its head is read and before its body. Until then the
    connection must reach such a request within 30 s of being accepted, or it is closed, and a
    body it sends is at most 1 MiB (413, the connection closed, nothing recorded). A trial holds
    at most 32 connections at once: a request that would tie one more is answered 429 and closed,
    its body read only up to 1 MiB, and a request on another trial's connection is 403. A
    connection tied to its trial stays open for its next request up to 600 s. Across the run,
    while more than 64 connections are not yet tied to a trial, a request carrying no trial's
    token on such a connection is answered 503 and closed, nothing of it read or recorded: only a
    token-free connection meets that answer. Past 128 such connections, or past 16 from the new
    connection's own address (one agent VM's), a newly accepted connection is closed at once,
    before its TLS handshake, so one trial's tools cannot fill the 128 for every trial. A request is admitted with the trial's
    token in exactly one of the Authorization: Bearer and x-api-key headers (401 otherwise) while
    the trial runs and its gate is not latched (403), at most 16 MiB (413), JSON (400), and at
    most 500 requests per trial, refused ones included (403 past it). A refusal that latches the
    trial's gate is 403, so the CLI stops instead of retrying.
  - **The runner's check of each agent VM** before use: a variant session whose policy and
    compiled policy are the runner's own build of the hosted policy for the trial, whose one
    provider is the relay's with the run's profile digest, whose fence is the one that build
    derives, whose OpenShell release and binaries are a row of the runner's own pin table with
    telemetry off, and whose relay names this runner. Any difference refuses the sandbox before
    use.
  - **The relay token** is minted for each trial by the runner VM and sealed by it to the agent
    VM, after its own check of the agent's session and quote, then installed before the trial is
    served. The service never sees it, and no record holds it or its digest. (In installed-CLI
    root mode, section 18, the token instead passes through the service in the agent's exec
    request and sits in the workload's environment.)
  - **Records.** Each request on a model path is a recorded call in the runner's signed records,
    with the agent's request bytes and the bytes it received. A request whose record cannot be
    written is never sent upstream, and a reply whose record cannot be written is never
    delivered.
  - **The trial.** Harbor runs the CLI the task's image holds at its pinned path (Claude Code
    2.1.327 or Codex 0.169.1); nothing is installed at the trial. The CLI runs one
    non-interactive turn with the task's instruction, under the policy's identity, configured to
    use the relay and given no key: OpenShell hands it a placeholder and puts the trial's token on
    its requests to the relay. A non-zero exit is recorded, and the trial is still graded.
  - **Grading** is in the agent's VM: at the end of the agent phase the VM stops every OpenShell
    process, commits the workload's filesystem and starts a fresh root container from it, and the
    task's verifier runs there. The placement is "Graded in the agent's TD, in a fresh container
    from its final filesystem; protected from the agent by container boundaries only"
    ([section 7](#7-grading-wording)).
  - **The trial driver's limits.** A task set that does not grade in shared mode (one graded by
    patch transfer, such as SWE-bench Verified) is refused for these agents before any create. A
    task whose environment names a default user is refused, since the policy fixes the identity.
    Codex keeps its configuration in `/tmp/chutes-codex` in the agent's container. Claude Code
    takes the run's context window as its compaction window; in a card-mode run it compacts as
    [section 18](#18-installed-cli-root-mode) says. Each run is labelled
    `harness=claude-code+openshell` or `harness=codex+openshell` and kept on its own board, not
    compared with standard runs.
- **Tested live.** The vms stack has offered the variant on Intel TDX, for direct sandboxes and
  hosted runs, since 2026-12-14. Direct variant sandboxes and credential sealing passed live tests
  from 2026-12-01. On 2026-12-14 a hosted run of Claude Code with an OpenRouter model ran a
  Terminal-Bench 2.0 trial through the relay (15 model calls); its grade handoff completed and its
  export verified offline. Codex has not run a trial through the relay, and policy revisions and
  the offline check of a direct variant sandbox's export are not tested live.

## 15. Batches (whole-benchmark runs)

A hosted run takes at most 20 tasks, and its runner VM lives at most 24 hours. A **batch** runs a
whole benchmark set, or any part of one, by splitting it into ordinary hosted runs that each fit
those limits. Each run of a batch is a run like any other: its own runner VM, its own checks of the
model's instances, its own signed record and its own evidence export.

- **Choosing the tasks.** A batch names one set of the catalog and one of four selections:
  - `{"kind": "all"}`: every listed task of the set;
  - `{"kind": "filter", "repos": [...]}`: the tasks of the named repositories. A SWE-bench task
    names its repository in its id (`owner__repo-123`, `instance_owner__repo-<commit>-v...`), so
    the SWE-bench sets have this filter and the Terminal-Bench sets do not;
  - `{"kind": "sample", "n": N, "seed": "<hex>"}`: N tasks ranked by the sha256 of the seed, a new
    line and the task id, the first N taken, listed in catalog order. Add a `within` filter, for
    example `"within": {"repos": [...]}`, to sample from those repositories only. Without a seed
    the service makes one and shows it; reuse it to run the same tasks with another model. The
    site's task picker uses the same rule, so a seed shown there selects the same tasks here;
  - `{"kind": "list", "tasks": [...]}`: the task ids you paste, each listed in the set and named
    once, in your order.

  The selection pins the catalog it was made against: `catalog` holds the catalog statement's
  `sequence` and `task_list_sha256`, the sha256 of the task list's exact bytes. When the catalog in
  force is another one, the batch is refused with `409 catalog_changed`, whose details name the
  catalog in force. `python -m chutes_sandboxes.batch pin <set>` prints the pin (after checking the
  catalog's signed statement) and the set's repositories with their task counts, and
  `python -m chutes_sandboxes.batch resolve <selection.json>` lists the tasks a selection names, on
  your machine, by the same code the service runs (`chutes_sandboxes.batch_rules`).
- **QA batches.** A batch can run a QA set (section 16) past one run's item bound: its selection
  names item ids of one configuration instead of tasks (`all`, a `sample` without `within`, or a
  `list`; a `filter` is refused with `filter_not_for_qa`), at most 5,000 items, and `run` takes a
  QA run's fields (agent `direct`, the model, the `qa` block with its configuration, samples,
  sampling and judge). Every run of the batch is a QA run that signs the same configuration, pack,
  samples, sampling and judge, which the batch's descriptor records as `settings.qa`; a QA batch
  takes `provider_rerun_v3` (the default) or `none`, and its not-scored causes read a QA trial's
  messages. `python -m chutes_sandboxes.batch resolve SELECTION.json --qa-pack DIR` lists the
  items a selection names from your own pack of the configuration, and
  `python -m chutes_sandboxes.verify_batch DIR --qa-pack DIR` checks the batch with it: the
  selection re-resolved over your pack's item ids (the pack the signed catalog pins), each run's
  R9 (section 16) and each run's signed QA settings against `settings.qa`. Without `--qa-pack` the
  selection check and every run's R9 are unverifiable.
- **Starting one.** Estimate first, then create:

  ```python
  from chutes_sandboxes import batch
  from chutes_sandboxes.client import SandboxClient

  async with SandboxClient() as client:
      pin, _ = await batch.catalog_pin(client)
      body = {
          "selection": {"set_id": "terminal-bench-2", "catalog": pin,
                        "select": {"kind": "sample", "n": 24}},
          "run": {"model": {"provider": "chutes", "name": "<model id>"}},
      }
      estimate = await batch.estimate_batch(client, body)
      body["selection"] = estimate["selection"]          # the seed the service made
      created = await client.create_batch(
          body, idempotency_key="my-batch-1",
          confirm=estimate["estimate_sha256"] if estimate["confirmation_required"] else None,
      )
  ```

  `run` takes what `POST /v1/runs` takes except `set_id`, `tasks` and `client_nonce`: the agent,
  the model (an OpenRouter model with its `model_key`), egress, the TEE, the boundary, the
  variant and `parallel_trials`, the trials each run holds at once (1 to 20; default 6 for a model
  batch; each run takes at most its own task count). Every run the batch will create is checked as a run is checked, at creation, so a batch
  a run would refuse is refused at once with that run's error.

  The estimate is quantities only: tasks, runs, the expected time at your share of the runner
  slots, the TD time it is expected to use by role and its ceiling, and the model calls and tokens
  (expected once this set and model have 20 finished trials on the stack; the ceiling always). With
  `one_rerun_v1` or `one_rerun_v2` the ceilings include one re-run of every task, with
  `provider_rerun_v3` four (three provider re-runs and one latency re-run). The site prices them. A batch of more than 100 tasks, or of more than $25 of expected VM time, needs
  `confirm` with the `estimate_sha256` of a current estimate (30 minutes) of the same body; without
  one it is refused with `409 confirmation_required`, whose details carry a fresh estimate.
  `POST /v1/batches` needs an `Idempotency-Key`: a resend under the same key after a lost reply
  finds the same batch.
- **How it runs.** The service splits the selection into the fewest runs of balanced work that each
  fit one run's limits at the batch's `parallel_trials` (at the default 6, 20 SWE-bench or
  Terminal-Bench tasks per run), and starts them as runner slots and sandbox capacity free up: a
  run starts only while the service has room for all the sandboxes its trials can hold at once (3
  per trial for a set graded by patch transfer, 2 otherwise, one of them for the sandbox of a
  finished trial while it is removed). One slot is always left for single runs. Your batches may use every
  other free slot; when other accounts' batches wait, the account with the fewest running batch
  runs goes next, and a running run is never stopped for another. Batch runs on one Chutes model
  start while that model's trials at once across the service stay within 15; a batch run of more
  trials than that starts only when none of that model's trials is running. An account has at most
  2 batches not yet ended.
- **Re-runs.** A batch's `rerun_rule` decides which tasks run once more in a later run of the
  batch, and the batch keeps the rule it was created with. `provider_rerun_v3` is the service's
  rule for a body that names none (and the rule the client sends for such a body). A trial counts
  against the model only when the benchmark's verifier graded the model's work: a graded trial is
  scored, whatever its model calls met. One that ended without a verdict on a cause outside the
  model's work is *not scored*, with its cause: `model_unavailable` (no attested Chutes instance
  could take the call, an invocation nonce refused, an instance gone), `provider_overloaded` (a 429
  or 529), `provider_error` (another 5xx, an instance failure, no reply, a reply cut after its
  headers, a malformed reply or a 200 that is not a completion, a call that could not be sent, or a
  latch whose message names no cause), `billing`, `attestation_failed`, or `platform_fault` (a
  platform fault, a lost runner VM, the run's attempt deadline, an attestation record or an
  encryption the runner VM
  could not make). Under `provider_rerun_v3` a task whose trial is a platform fault or not scored
  for one of the three model provider causes runs again, up to 3 times, 1, 5 and 15 minutes later;
  a graded trial whose agent's time ran out while a model call was open or waiting for the model
  runs again once, when that call had waited 300 s or more or the trial's waits were 10 % or more of
  the agent's time. Otherwise a graded trial is final, a wrong answer included (a graded trial whose
  call ended on a 529, which `one_rerun_v2` re-runs, is final under `provider_rerun_v3` unless those
  waits re-run it), and a billing refusal and an attestation failure are never re-run. A task still
  not scored after its re-runs is left out of the score and counted by cause, and the batch is then
  incomplete; so it is with a task that never ran or was cancelled, which the score counts as not
  resolved. A run of
  the batch whose finished trials are at least half (and at least 5) on a model provider cause
  pauses the batch `model_unavailable` for 15 minutes, doubling up to 2 hours while it repeats; it
  resumes by itself. With `one_rerun_v2` a task whose trial
  ended in a platform fault (a trial cut short because its run's runner VM was lost or restarted
  included) runs once more, and so does one whose trial's signed result names a provider fault
  in the runner VM's fixed forms (section 1): a 529, a 429, 502, 503 or 504 still standing at the
  call's deadline, an instance failure whose message opens `instance failure: `, a call that could
  not be sent, for a model that is not a Chutes TEE model an answer of 500 to 599 other than 502,
  503, 504 and 529, or, for a Chutes TEE model, a call left without a checked instance when the
  run's evidence requests were spent or the call's deadline came first. `one_rerun_v1` re-runs the
  same, except that of the 429, 502, 503 and 504 standing at the deadline it takes only the form in
  which the instance listing then also answered 529, and a connection ended before a reply, a call
  that could not be sent, the other models' 500 to 599 and a call left without a checked instance
  stay final under it. A trial whose message names no cause (`the model gate latched` alone) is
  final under both. A wrong answer, an agent timeout, a budget cap and an attestation failure are
  final, but for one case: `one_rerun_v2` re-runs a trial whose agent's time ran out while a call
  waited to be sent again after a connection that ended before a reply. `"none"` is strict one-shot.
  A task that never started because its run's runner failed first runs again in a later run; that is
  not its re-run.
- **Following it.** `GET /v1/batches/{id}` (`python -m chutes_sandboxes.batch status <id>`) shows
  the runs pending, running and done, the score over the whole selection (resolved tasks over all
  of its tasks; a task not run, faulted twice or stopped counts as not resolved and is listed by
  cause; under `provider_rerun_v3` over the tasks that are scored, with `n_not_scored`,
  `not_scored_causes` and `incomplete`), the score over the finished tasks, and the metered use. Until the batch ends the scores
  are marked provisional. Under `provider_rerun_v3` the score names `summary.leaderboard_eligible`:
  `true` only once the batch has ended with every task scored, run and not cancelled, under a
  label that counts (`leaderboard_eligible` beside it says whether the batch's label counts at
  all). `python -m chutes_sandboxes.verify_batch` gives the score over the same tasks and names
  how many of them were not run or cancelled. `GET /v1/batches/{id}/tasks` pages the per-task
  rows, and
  `GET /v1/runs?batch_id=` with the batch's id lists its runs, each an ordinary run (`batch_id` and
  `batch_index` in its view). A batch on shared VMs is not counted for leaderboard claims, and an
  oracle batch shows reference solutions, not a model score.
- **Pausing and stopping.** `pause` stops new runs and lets running runs finish; `resume` starts
  them again. `stop` with `drain` (the default) starts no new run and ends the batch when its
  running runs end; `now` cancels its running runs as `DELETE /v1/runs/{id}` does. Runs not yet
  started are never started. The service also pauses a batch by itself and says why
  (`pause_reason`): the daily limit of batch VM time (until 00:00 UTC), a 30-day cap of a beta
  account, a run of at least 5 finished trials of which 15 % or more were provider faults (15
  minutes) or platform faults, an attestation failure of the model, the program key not loaded,
  the catalog changed, or metered VM time at 1.5 times the confirmed estimate (resume with a fresh
  confirmation). After a catalog change, resume with `catalog` set to the catalog in force
  (`python -m chutes_sandboxes.batch resume <id> --repin`): its remaining runs then use that
  catalog, and the manifest lists the re-pin. An OpenRouter key is held in the
  service's memory only, for the batch's life; after a restart of the service the batch waits for
  `PUT /v1/batches/{id}/model-key`.
- **Checking it offline.** `python -m chutes_sandboxes.batch fetch <id> <dir>` saves the batch's
  manifest and each run's evidence export (an export already saved is kept; one not received whole
  is fetched again, section 9; a manifest whose run
  index or run id would not make one file name inside the directory's runs folder is refused
  before anything is saved), and
  `python -m chutes_sandboxes.verify_batch <dir>` checks them on your machine, the runs in parallel
  (`--workers`, default your CPU count, at most 8):
  - every run passes the same strict check as `python -m chutes_sandboxes.verify`. There are two
    exceptions: a run the manifest says failed after its runner VM was lost, and a run that never
    started. Either needs the manifest to list no stored export for it. A lost run's signed
    record, nonce, catalog and settings must still check out up to where its record ends, and
    its tasks count as not resolved. Every saved export must be the one the manifest names;
    anything else fails the batch;
  - each run's signed `client_nonce` is the sha256 of the batch's descriptor and the run's index,
    so the selection, the catalog, the settings and each run's place are in data the runner VMs
    signed: the check shows that no run is missing from the middle, and that a re-run follows
    only a trial whose result, as its runner VM signed it, the rule re-runs;
  - the selection resolves from the catalog a run signed to exactly the batch's tasks;
  - each task's scored trial and the score over the selection are recomputed, from each trial's
    result as its runner VM signed it, and compared with the service's results. The service may
    only lower a result there;
  - each task's result carries the online grading of the trial that scored it (`grading_network`
    in `--json`'s `outcomes`: the label the offline check gives that trial, or `null`) and its
    `leaderboard_eligible` (`false` for a task graded, or to be graded, through a host that can
    serve the project's own source, section 7: its entry in the signed catalog decides it, whether
    or not a run scored the task), and the text names each set of online-grading hosts with its
    tasks. A batch with such a task is "not counted for leaderboard claims", as the service
    labels it.

  Which runs make up the batch, that each of its places ran once, and that a run never started or
  lost its runner VM, rest on the service's manifest; `python -m chutes_sandboxes.batch fetch`
  reads it from the service. A batch says nothing about other batches the same account ran.

  `docs/EVIDENCE.md` section 8 says what a batch proves.
- **Tested live.** Batches have run on the vms stack since 2026-11-24 and verified offline with
  `python -m chutes_sandboxes.verify_batch`. A stack runs batch runs only while it has more runner
  slots than the one it keeps for single runs; otherwise `POST /v1/batches` is refused with
  `503 runner_unavailable` (`no_batch_slots`).

## 16. QA runs

A **QA set** is a question-and-answer benchmark: the model answers each item in one call, with no
sandbox. Its runner VM sends each item to the model, grades the reply in the runner VM against the
set's answer key, and signs each grade. The answer key never reaches the model: the request is
built from the item's prompt only, and before each call the runner VM checks the request for the
set's key strings and sends nothing when one is there (the trial ends `failed` with
`answer_key_in_prompt`). A judged set (HLE, HealthBench Professional) asks a judge model to grade
each reply; its requests go through a gate of their own that takes only the judge model, and
only after every sample of the item has its final answer.

- **A run.** One configuration of the set (`qa.configs[].id` in the catalog), its items (every
  item by default), `samples` (k answers per item; the set's default and maximum are in the
  catalog), an optional `sampling` (numbers only: `temperature`, `top_p`, `top_k`, `min_p`,
  `max_tokens`, `seed` and the penalties, and `reasoning_effort` by name), the judge (the set's
  default, named or not, or `{"provider": "openrouter", "model": ...}` on your own OpenRouter key,
  where the set allows it) and `parallel_calls` (1 to 32, 16 by default):

  ```python
  from chutes_sandboxes.client import qa_run_block

  qa = qa_run_block("diamond", samples=4, parallel_calls=16)
  view = await client.start_run(
      {"set_id": "gpqa", "agent": "direct", "model": model, "tasks": items, "qa": qa},
      idempotency_key=key,
  )
  ```

  `tasks` holds the item ids (1 to 2,500), or is empty for every item of the configuration.
  `qa_run_block` refuses a malformed block before anything is sent. Each call may take up to
  1,800 s. The service gives each QA run a share of its QA call rate, and every call of the run on
  Chutes waits for its turn. A QA run takes no `parallel_trials` (400 `invalid_request`, reason
  `qa_no_parallel_trials`: its calls in flight are `parallel_calls`), and a configuration whose
  pack the service does not hold is refused with 503 `qa_pack_unavailable` (not retryable).
- **A judge on the other provider.** The judge may be on another provider than the run's model:
  an OpenRouter model judged by the set's default Chutes judge, or a Chutes model judged by an
  OpenRouter model. The run then calls both providers: it needs your OpenRouter key and your
  Chutes credential (its Chutes calls bill your account, section 17), its runner VM's network plan
  names both providers' hosts (Chutes' two API hosts, OpenRouter's, Intel's two certificate hosts
  and NVIDIA's attestation service), and verify's J8 checks that the runner's plan is that one
  (section 9). A judge on the run model's own provider changes nothing.
- **Items run again.** In a QA run started on its own, an item whose trial ended without a
  verdict for a provider or platform cause runs again inside the run (section 9, "In-run
  re-runs"), and its score is its final attempt's: R9's score reads only the final attempts'
  grades. More items than one run takes, or a whole configuration, run as a QA batch (section
  15), whose runs leave re-runs to the batch's rule.
- **What the record holds.** One trial per item, its samples inside it. For each sample a
  `qa_grade` record: the digest of the request's messages (the item's signed prompt digest), the
  model call and the digest of its reply, the method, the score, the judge calls that graded it,
  and a keyed digest of the item's key. No item text, key or judge text is in the record or the
  export. The model's replies are in the export only where the set allows: never for HLE,
  HLE-Diamond and GPQA Diamond, to the signed-in owner for HealthBench Professional, to everyone
  for GraphWalks.
- **The trial's result** is `chutes.sandbox-trial-result.v2`: grading `qa_runner`, no sandboxes,
  the reward the mean of the samples' scores, and a verdict of kind `qa_grade` bound to the
  trial's `qa_grade` records in the runner VM's chain.
- **Verifying it.** `python -m chutes_sandboxes.verify EXPORT --qa-pack DIR` re-checks a QA run with
  your own copy of the configuration's pack, which you build with
  `python -m chutes_sandboxes.qa pack` from your own download of the pinned dataset (the
  dataset's terms apply to your copy). R9 checks that your pack is the one the run signed, rebuilds
  each request from its envelope in the export and your pack's messages (and each judge request
  where the export carries the reply it judged) and compares it with the recorded digest, runs the
  shared J15 check (the
  requests carried the signed prompts and no key string, the judge calls came after the answers,
  each grade is bound to its reply and key), re-grades the replies the export carries, and
  recomputes the run's score from the signed grades. Without `--qa-pack`, R9 is unverifiable and
  says so. R3 checks that the signed catalog's configuration has the pack digests the run signs.
  The verified line and R9 name the method ("graded by <method>") and a judged run's judge:
  "judge: <model> (<provider>), attested" when every judge call went end to end encrypted to
  attested instances (R7 checks the run model's calls, not the judge's), "judge: <model>
  (openrouter), not attested" for an OpenRouter judge, and "self-judged" when the judge is the run's
  own model. A Chutes judge is a TEE model: the runner refuses another before any call.
- **What the export withholds.** A QA export leaves out, by rule, every request body (chat and
  judge), every judge reply, and the model's replies unless the set shows them to everyone. It
  lists each in `bundle.json`'s `qa_withheld` (digest, size, kind, call), a request with its
  envelope: the request without its messages, bound to the digest the runner signed. These bodies
  count as accounted for, not missing: the evidence can be complete, and a check that needs their
  bytes (the messages digest and key scan, the decrypted reply's model check) reads `withheld`,
  not a failure; verify's details and verified line say how many. Any other body left out is
  missing, and the run fails verification. With `--qa-pack`, R9 rebuilds each withheld request
  from its envelope and your messages and completes those checks; a judge request over a reply
  the export withholds cannot be rebuilt by anyone outside the runner, so R9 checks its envelope
  and counts it, and the verified line says how many judge requests were checked on their
  envelopes. The export also carries the pack's index (`qa/index.json`: item digests and tags, no
  text), which the check reads to bind each request to its item's signed prompt.

## 17. Billing

Hosted runs on Chutes models bill your Chutes account at the model's price. When you start a
hosted run or batch on a Chutes model from the site, the site uses your Chutes sign-in: the run's
model calls go to Chutes with your own credential, so they count against your Chutes balance,
quota and rate limits. Runs on OpenRouter models use your OpenRouter key.

- **Before the run starts.** The site asks once for the permission to invoke Chutes models on your
  behalf ("Allow hosted runs to bill your Chutes account"). A run is refused before it starts, with
  the reason, when your account cannot pay for the model (`chutes_balance_required`, 402), when
  your sign-in lacks that permission (`chutes_scope_required`, 403: consent again), when your
  credential expired (`credential_expired`, 401: sign in again), or when the run could not carry
  the billed account in its signed specification (`billing_needs_spec_v5`, 400).
- **A caller that may not bill Chutes models.** A vms API key minted without Chutes models
  (section 5) cannot bill them. The site refuses such a key on the creates it sees
  (`chutes_billing_not_granted`, 403), and the API refuses every request that would bill Chutes
  models from a caller the site says may not, before anything is created or stored: 403
  `forbidden` with `details` `{"field": "model_credential", "reason":
  "chutes_billing_not_granted"}` for a run, batch or estimate carrying `model_credential`, the
  resume of a billed batch and a billed batch's model key, and `{"field": "credential", ...}` for
  storing a Chutes credential; the message is "This caller may not bill Chutes models to the
  account".
- **During the run.** Your credential reaches only the run's attested runner VM, sealed to it as an
  OpenRouter key is (section 10). The runner VM receives renewed credentials for the run's life in
  the same sealed form, keeps them in memory only and never writes them to a log, a record or the
  export. A trial whose credential expired or was withdrawn ends `failed` with
  `model_provider_error` and the message "the model gate latched: credential_expired"; a batch
  then pauses with "Sign in again to continue", and the trial can run again once you sign in. A
  trial Chutes refused to bill ends with "the model gate latched: billing_refused"; a batch then
  pauses for you. Neither is re-run on its own. After the first such trial, the run's later
  trials end at once with the same reason and "an earlier call of the run was refused", without a
  sandbox or a model call; after `credential_expired` they run again once you have signed in.
- **In the evidence.** The run's signed specification commits to the billed account without naming
  it: `billing.account` is `c1:` followed by the hex SHA-256 of a random 32-byte salt, made for the
  run, and your Chutes user id. Every export of the run is the same stored file, yours and a share
  alike. The salt and your user id reach only you, from `GET /v1/runs/{id}/billing-disclosure`;
  your `python -m chutes_sandboxes.batch fetch` writes that answer beside each billed run's export
  as `<export>.disclosure.json`, and `verify` (or `verify_batch`) reads it there, or from
  `--disclosure FILE`, recomputes the commitment and shows "billed to Chutes account <id>". Without
  that file, as for a public share, verification shows "billed account: committed, not
  disclosed": that a Chutes account was billed, not which. A public share verifies fully without
  the disclosure: R10 passes as "committed, not disclosed". You can disclose the account by sharing
  the file with the export. Verification fails (R10) when the account is not a `c1:` commitment,
  or the file names another run or does not recompute to it. No export carries a credential.

## 18. Installed-CLI root mode

A Harbor model run can ask for **installed-CLI root mode**: its agent is Claude Code, the pinned
CLI each task's `openshell_ready` image holds, running as root in each trial's own standard agent
VM (no OpenShell sandbox around it) and calling the run's model through the runner VM's model
relay, the relay of the OpenShell variant (section 14). Grading is the set's own: in the agent's VM
(`shared`) or in a clean grader VM (`patch_transfer`).

- **Asking for it.** `run.agent_mode` is `installed_cli_root` on a run, a batch or an estimate,
  with `card_mode` true: `SandboxClient.start_run(..., card_mode=True,
  agent_mode="installed_cli_root")`, the same keywords on `estimate_batch` and `create_batch`, or
  `python -m chutes_sandboxes.batch estimate|create BODY --card-mode --agent-mode
  installed_cli_root`. The run's agent is `claude-code`; its model is a Chutes TEE model, or an
  OpenRouter model with your OpenRouter key; the boundary is an isolated VM; the TEE is TDX (`any`
  is taken as TDX); the run takes no `sandbox_variant`.
- **Refusals.** Outside that scope the service answers 422 `agent_mode_scope` (not retryable) with
  `details` `{field, reason}`; a batch or an estimate names `run.<field>`, or `selection` for its
  set. The reasons, with their fields: `variant_not_standard` (`sandbox_variant`),
  `harness_not_harbor`, `task_no_cli_image` and `grading_not_relay` (`set_id`),
  `agent_not_root_mode` (`agent`), `model_run_only` and `model_not_tee` (`model`),
  `boundary_not_isolated` (`boundary`), `tee_not_relay` (`tee`), `card_mode_required`
  (`card_mode`), `spec_v6_only` (`agent_mode`) and `relay_plan_refused` (`egress`).
  `chutes_sandboxes.errors.AGENT_MODE_SCOPE_REASONS` holds each reason's field and message.
- **Card mode.** Root mode runs in card mode only. Each model call then has the run's longer
  deadline (section 1), and the relay answers as a vLLM 0.35 server with the run's context window
  does: a prompt over the window gets that server's 400, and a reply that runs past the window is
  asked for once more with the tokens that are left. Both calls count against the budget,
  and both can be billed. Claude Code is not told the window: version 2.1.126 takes its own default
  of 200,000 tokens and compacts at 81,000, which is 45 percent
  (`CLAUDE_AUTOCOMPACT_PCT_OVERRIDE=45`) of 180,000, the default less 20,000. Its WebFetch fetches a
  page without asking api.anthropic.com about it first (`skipWebFetchPreflight`).
- **The trial.** The agent VM starts from the task's `openshell_ready` image. Before the agent's
  time starts, the runner VM adds `[safe] directory = *` to `/etc/gitconfig` in the agent's
  container, so that root's git takes the working directory, which belongs to uid 1000. Claude Code
  runs one non-interactive turn as root with the relay's address, the run's model, its output cap
  and the relay's CA file (`NODE_EXTRA_CA_CERTS`). Its egress is the set's agent allowlist plus the
  relay, which it reaches in the agent phase only.
- **The relay token.** The runner VM mints a token for each trial once it has checked the trial's
  agent VM, and places it in the environment of that agent's Claude Code exec only. The token
  passes through the service in that exec request, and it sits in the workload's environment, so
  the agent's own processes can read it. Its reach is bounded: the relay admits it for that trial
  only, from a private address, bound to the first address that presents it, within the trial's
  request and token caps, until the trial ends. If a second address presents it, the relay ends
  the trial, which is then not scored ("the model gate latched"), and records the event. The
  relay replaces the trial's own token in any request body before storing or forwarding it, so a
  tool output that carries it does not end the trial. Any other run secret in a request still
  does.
- **Evidence.** The run's signed specification names `agent_mode`. The offline check holds the
  run's VMs to it (J5, J12 and J14): the runner VM hosts the relay, and each agent VM names
  `agent_mode` and has the specification's agent network with the relay. `verify` names the mode
  in its line and in its report's `agent_mode`.
