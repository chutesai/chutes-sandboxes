# The OpenShell sandbox variant (client side)

OpenShell v0.1.10, NVIDIA’s agent sandbox, in our attested isolated VMs: a sandbox created with
`sandbox_variant: "openshell"` runs its workload under OpenShell inside the variant's TDX member,
behind our sandbox API and our egress fence, and its signed records carry OpenShell's
binary digests, its policy and every live revision, and its allow, deny and audit decisions.

This file describes the client's side of the variant. `INTEGRATE.md` carries it as section 14
(15 through client 0.7.2), with the custody facts in section 10 (the relay's TLS key included) and
the grading placement in section 7; this file adds the details of the design. The published API
contract this package holds (`tests/fixtures/api/openapi.json`, `error-codes.json`, the client's
`edge-retry-routes.json`) carries the variant's three routes and seven error codes; the policy
route is keyed, so the client may resend it. A stack that does not serve the variant refuses a
create with it with `variant_not_offered`.

## Creating a variant sandbox

```python
from chutes_sandboxes.openshell import OpenShellSpec, Provider, create_body

spec = OpenShellSpec(policy_yaml, (Provider("github", github_profile),))
body = create_body(spec, image="python:3.12-slim")   # sandbox_variant and openshell set
```

or `python -m chutes_sandboxes.openshell create --policy POLICY.yaml --provider NAME=PROFILE.json`.

- The variant is an Isolated VM on TDX only (`tee` `tdx` or `any`); a shared VM is
  `variant_isolated_only`, SEV-SNP `variant_not_offered`.
- The workload's identity is the policy's `process` section (`run_as_user`, `run_as_group`,
  never root); a create names no `user`.
- **The policy compiler runs before anything is sent**: the shared OpenShell compiler, the same
  bytes sandbox-api and the TD run (`chutes_sandboxes.shared_openshell_policy`, a byte copy held
  equal to its owner, its results pinned by the shared vectors
  `tests/fixtures/shared/sandbox_openshell_compiler_v1.json`): YAML 1.2 (core schema; duplicate
  keys, anchors, tags, floats and the forms YAML 1.1 reads another way refused), OpenShell
  v0.1.10's policy schema (unknown fields refused),
  `version: 1`, a non-root identity, hosts our fence can carry (exact names, or `*.suffix` and
  `**.suffix` with at least two labels in the suffix; no IP literal, no hostless endpoint),
  `allowed_ips` only as the compiler sets it, at most 16 ports per host and 64 fence rules,
  built-in middleware only, no gateway-side credential refresh or token grant, no `tls: skip`
  where a credential can resolve, and no two endpoints that can match one request with two
  enforcement modes. A refusal is `openshell_policy_invalid` with its `reason` and `path`.
  A provider credential's `env_vars` may use only names of the form `<WORD>(_<WORD>)*_<SUFFIX>`
  (each word an uppercase letter, then uppercase letters or digits; the suffix one of `API_KEY`,
  `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `ACCESS_KEY`, `SECRET_KEY`, `ACCESS_TOKEN`, `AUTH_TOKEN`,
  `KEY_ID`, `ACCESS_KEY_ID` or `PAT`), never one starting `LD_`, `GCONV`, `GLIBC_`, `MALLOC_`,
  `OPENSHELL_`, `SSL_`, `XDG_`, `PYTHON`, `NODE_` or `RUST`, ending `_PROXY` or equal to `PATH`,
  `HOME`, `LANG` or `NO_COLOR` (reason `credential_env_name_not_allowed`).
- **The compiled policy** the gateway receives is the policy with every inspected endpoint's
  `enforcement` written out (`audit` where omitted, OpenShell's default) and
  `allowed_ips: ["198.18.0.0/16"]` on every wildcard endpoint and every endpoint a wildcard can
  match on a shared port, as canonical JSON.
- **The outer fence** (`openshell-endpoints-v1`) is derived from the policy's endpoints and the
  providers' profile endpoints: one egress rule per host, ports merged, sorted by host. It is
  fixed at create and never widens; an explicit `egress` given at create is only an upper bound
  the derived fence must lie within (`openshell_outside_fence`). NVIDIA's telemetry names
  (`telemetry.data.nvidia.com` and below) are refused in any rule and denied by the egress
  service under every rule.
- **Live revisions** of the network policy (`POST /v1/sandboxes/{id}/openshell/policy`, keyed):
  `SandboxClient.openshell_policy(id, policy, if_revision=N, idempotency_key=...)`, or
  `python -m chutes_sandboxes.openshell policy`. A
  revision may add, narrow or remove endpoints anywhere inside the fence; the filesystem,
  Landlock and process sections cannot change (`static_section_changed`), and a provider's reach
  is its own rule a revision cannot narrow. A stale `if_revision`, or one while another is in
  flight, is `openshell_revision_conflict`. A revision's `note` (at most 256 characters) becomes
  the gateway's annotation, its digest is recorded and its bytes exported, so it carries no
  secret: a note holding your token or a provider value the client sealed is refused before any
  request.
- **Audit endpoints** are allowed and labelled "Audit, not enforced" in every record, view and
  export, from the base policy on. An audit decision is never counted as an enforcement result;
  only an allow on an `enforce` endpoint is an enforced allow.
- **File operations** (reading or writing a file or an archive, and a file's status) on an
  OpenShell sandbox pause nothing: they run alongside its processes, its commands and each other.
  Links resolve inside the sandbox as the workload sees them (a link into `/sandbox` reaches
  `/sandbox`, an absolute link starts at the sandbox's root, and `..` stops there); `..` in the
  path you give is resolved on its text first, so `/a/link/..` names `/a`. `/.openshell` is
  refused, by its path and through any link or name that reaches it, and left out of every archive
  read. A refused operation names its reason. A read stops at 120 s, and an archive read of a tree
  of more than 65,536 entries is refused rather than sent incomplete.

## Sealing provider credentials to the TD

```
python -m chutes_sandboxes.openshell seal --sandbox ID --policy POLICY.yaml \
    --provider github=PROFILE.json --seal github --from-env GITHUB_TOKEN
```

Values come from named environment variables (`--from-env`) or an inherited file descriptor
holding `{"providers": {name: {KEY: value}}}` (`--from-fd`); never argv (a `KEY=value` on the
command line is refused) and never a file the client opens by name. Every value joins the
secret-env guard, so no env mapping this process sends afterwards can carry it. The command
needs the `verify` extra.

Before it seals, the client reads the running sandbox's attestation view and checks, itself:

1. the session's boot-key signature, the serving leaf, the quote's binding of the session, Intel
   DCAP over collateral fetched from Intel PCS at that moment, and the TD policy; then the
   session's TEE and measurement name select a member row of the client's own pin table for its
   OpenShell version (`data/openshell_releases.json`, `member_releases`; sandbox-api's pin set is
   never the anchor), the row accepts sealing (`sealing: true`; a row listed for verification
   only is refused with a reason naming the image), and the quote's MRTD with an RTMR0 of that
   same firmware build (a `firmware` entry: `{build, mrtd, rtmr0}`; another build's RTMR0 is
   refused), RTMR1-3 and the shape are the row's. The row names no release id: the session's
   release is bound by the signed pin set (sandbox-api admits the TD under its pin for that
   measurement name; the offline check's D8, D10 and D11 verify it);
2. a v5 session with `sandbox_variant: "openshell"`, telemetry off and checked with the table's
   denied names, the sandbox running;
3. the release tarballs, checksum files and binary digests the table pins for its OpenShell
   version;
4. the base policy's digest is that of the policy you send now, and its compile and fence are
   the session's;
5. every provider sealed is the session's, with the profile digest you hold;
6. a key-release key in the session.

It then seals `chutes.sandbox-credential-release.v1` (X25519 to the TD's key-release key,
HKDF-SHA256, AES-256-GCM, the header as associated data) and sends the canonical envelope with
`PUT /v1/sandboxes/{id}/openshell/credentials`; it prints the envelope digest and the installed
names only. `python -m chutes_sandboxes.openshell show` reads `GET /v1/sandboxes/{id}/openshell`
(the version, binaries, revisions, providers and the decision summary, from verified records). The TD repeats every check, opens the
envelope in a short-lived helper process and installs the values into its own OpenShell gateway.
The workload sees `openshell:resolve:env:<KEY>` placeholders only; OpenShell substitutes the value
only on the endpoints, binaries and placements the profile binds it to.

The table names three members, in its v0.1.10 row: the 1.25.6-os1 variant member
`cpu-gcp-tdx-1.25.6-os1-4vcpu`, the 1.25.3-os1 variant member `cpu-gcp-tdx-1.25.3-os1-4vcpu` and the
1.23.0-os1 variant member `cpu-gcp-tdx-1.23.0-os1-4vcpu` (each c3-standard-4, 4 vCPUs, with its own
RTMR1-3), each on the GCE TDX firmware builds its pin's firmware policy admits (endorsed, SVN at
least 2) in its release's GCE firmware index, each build with the RTMR0 of each of its pin's
templates at that build's CFV. The 1.25.3-os1 member is listed on the five builds of index
`c2d4fbbf…`: `624ac419…` (MRTD `f21e6b48…`), `0ab78da0…` (MRTD `8fd75eca…`), `3cf4e1fe…` (MRTD
`7f1769ec…`), `53c558fe…` (MRTD `c1ee9c16…`) and `abd40f8b…` (MRTD `85aefc5d…`), and on Google's
later build `867ee19c…` (MRTD `730a97ed…`), each with its pin's three templates
(`tdx-c3-standard-4`, `-acpi3` and `-acpi4`). Google signed that build on 2026-12-07 (changelist
1038478049, SVN 2). Its MRTD is the one in Google's signed launch endorsement, and its RTMR0 values
are computed as the others' are, from the pin's templates and the digest of the configuration volume
(CFV) in Google's published firmware binary; no capture has quoted them. The 1.25.6-os1 member is
listed on the same six builds, all of them in its release's index `754e6c32…`, with its image's
templates of the same three names. The 1.23.0-os1 member is listed on the two builds of index
`1b4710f6…`, `624ac419…` and `53c558fe…`, with its pin's two templates (`tdx-c3-standard-4` and
`-acpi3`).
The 1.25.6-os1 and 1.25.3-os1 members accept sealing (`sealing: true` in their rows). The 1.23.0-os1
member is listed for verification only (`sealing: false`): its exports still verify, but it does not
accept new credentials, and a seal to it (provider credentials, or a hosted run's relay token) is
refused at step 1 with a reason naming the image. A member of any other image, or on another
firmware build, is refused at step 1.
The policy admits later Google firmware builds as Google endorses them, but this table does not.
A member on such a build is refused until a client with that build's entry ships. A
re-registration of the variant (a new release id for the same image) does not affect this client,
since the table names no release id.

## Verifying a variant export offline

`python -m chutes_sandboxes.verify` reads `chutes.sandbox-evidence-bundle.v4`, which is bundle v3
that may hold v5 sessions, with each variant TD's OpenShell blobs at
`tds/<sandbox_id>/openshell/<sha256>` (every file named by the sha256 of its bytes). A v5 session
in a bundle v1-v3 is refused. For every variant TD (a v5 session with
`sandbox_variant: "openshell"`, not a runner's) it adds OS1-OS9 to D1-D15; a variant run's runner
TD and a gVisor sandbox's TD (a v5 session with `sandbox_variant: "standard"`) take D1-D15 alone:

| Check | Passes when |
|---|---|
| OS1 | the release assets and binary digests are the pin table's row for the OpenShell version; telemetry off and checked with the row's denied names |
| OS2 | the base policy blob hashes to the session's digest, compiles to its compiled policy, and derives the session's fence; the ready record's audit endpoints are the policy's |
| OS3 | every revision in sequence with one outcome, its bytes hashing to its digest, compiling to its compiled digest, its static sections the base's, within the fence, its added, removed and audit endpoints its own |
| OS4 | every decision under the revision in force at its time, every allow inside the fence, each labelled as the endpoint it matched; audit counted apart |
| OS5 | credential records carry names, the envelope digest and the recipient only; with `--openshell-values-fd` (or `--openshell-values-env`), the owner's scan of every member finds none of the values, raw, base64, base64url or percent-encoded |
| OS6 | the read-backs show the workload with no capabilities, non-root, without a network of its own, at the runtime policy's resources, and the supervisor with no capabilities in the egress netns; both projections exported |
| OS7 | each capture file hashes to the decision summary's entry; every decision is backed by a line that maps to its fields; gaps are listed |
| OS8 | hosted agent sandboxes: the relay is the plan's relay rule and the trial's runner's (its issuer SPKI, the exported CA bundle); the agent TD's relay calls equal the `relay_call` records of the run's runner chain (verified as its own TD), a difference only where the agent TD reports an OpenShell log gap and only for calls that log lacks (a gap does not bound how many lines it lost, so the excuse is unbounded, and the detail says so) |
| OS9 | hosted agent sandboxes: a completed grade handoff before grading, the grader root with the standard capabilities |

`--openshell` prints the version and binaries, the revisions, the decisions by binary, host, method
and path (audit marked "Audit, not enforced"), the log gaps and these claims:

- OpenShell ran inside the attested variant TD with these binaries: we attest code identity, not
  behaviour. Per-binary rules and the credential-to-endpoint binding hold only while OpenShell's
  enforcement holds; the bound that does not depend on OpenShell is the fence.
- A binary rule matches the executable or any ancestor: the processes an allowed binary starts
  match it too, so for a hosted run the agent CLI's tool commands reach the relay. This rests on
  OpenShell's own rule (`sandbox-policy.rego` `binary_allowed`) and its process-tree resolver,
  the same in v0.1.9 and v0.1.10, whose unit tests (built from the checksum-verified v0.1.9 tag
  source) pass; the release binaries in the variant's placement are exercised by the variant
  image's qualification.
- OpenShell does not scrub responses: a service that echoes a credential returns it to the agent.
- OpenShell's decision log is best effort (gaps are listed); the broker's connection records are
  complete.
- The TD-local gateway drives the per-sandbox rootful Podman API: it is part of the variant TD's
  trusted base.

OS2 to OS4 run the shared compiler (`derive_fence`, `check_revision`, `fence_admits`,
`decision_enforcement`), so a verifier recomputes exactly what the TD computed. OS8's parity reads
the runner's own chain: a variant run's runner is a v5 session whose records (record v5) carry
one `relay_call` pair per request the relay received on a model path, admitted or refused.

## Hosted Claude Code and Codex (the runner's model relay)

`chutes_sandboxes_runner.relay` serves the trial's agent TD on the runner's VPC address: Anthropic
Messages (Claude Code), OpenAI Responses (Codex) and Chat Completions, each streaming or not,
translated to one chat-completions call through the run's model gate (end to end encrypted to an
attested Chutes TEE instance, or OpenRouter, labelled "not attested"). A Chutes run reaches the gate
only with its E2EE attestation in place: the runner attests the TEE model before any trial as it
does for a run spec v3, and every relay call is then encrypted to an attested instance. The gate reads
that call's reply as a stream and gives the relay the complete one: a streaming request gets its
head at once and a keep-alive every 15 s until then (up to the call's deadline: 540 s, or a
card-mode run's own, at most 1,800 s).

- **The run**: a variant run is signed as run spec v4 (`sandbox_variant: "openshell"`, a model,
  TDX, a Harbor set, the installed CLI, and the digests of its `hosted-policy-v1` template and
  `run-relay` profile, which the runner image pins and checks at its start). Its runner TD is a v5 session and keeps its
  chain in record v5. The relay listens on the runner role's relay port (18443), reached on the
  runner TD's VPC address, over TLS with a leaf for the relay name under the run's relay root
  (a P-256 CA of path length 0 name-constrained to the relay name, made in the
  runner TD's memory, named by the runner session's `keys.relay_root_cert_pem` and
  `keys.relay_root_spki_sha256`, its key dropped once it signed the leaf; the certificate each agent
  TD's supervisor trusts for the relay); the runner's handover names that address and gives it the
  leaf, then the root, and the leaf's key, which joins every secret scan of the run. The handover
  and the chain meet the shared rules the runner TD's agent made them by (`check_relay_handover`,
  `check_relay_leaf(chain_pem, session=..., name=RELAY_ROOT_NAME)`): the address in RFC 1918
  space; the root the session's; a P-256 leaf naming only the relay, signed by the root, within
  its validity and the runner session, carrying no other leaf's claims. The listener binds the relay port on every
  address of the runner's own network namespace, the one port the runner TD forwards into it from
  its VPC address. Without them the run stops before any trial.
- **The listener's bounds**: a connection counts from its accept, its TLS handshake included. Any
  request carrying a trial's token, a `HEAD /api/hello` too, ties its connection to that trial
  when its head is read, before its body. Until then the connection must
  reach such a request within 30 s of its accept, or it is closed, and a body it sends is at most
  1 MiB (413, the connection closed, nothing recorded). A trial holds at most 32 connections at
  once: a request that would tie one more is answered 429 and closed, its body read only up to
  1 MiB (a model call then recorded as a refused call), and a request on another trial's
  connection is 403. A tied connection keeps keep-alive, waiting up to 600 s for its next request
  (above the gate's 540 s deadline). Run-wide, while more than 64 connections are untied, a request
  carrying no trial's token on an untied connection is answered 503 and closed, unread and
  unrecorded, so only a token-free connection meets it; past 128 untied connections, or past 16
  from one source address (one agent TD's), a newly accepted connection is closed before its TLS
  handshake. OpenShell's supervisor (v0.1.10) opens its upstream relay connection when the agent's
  CONNECT is allowed, before any request (which then carries the injected token), so a trial's own
  tools can hold untied connections, up to the per-source bound. Bodies held at once: at most
  1 MiB per untied connection (128 MiB in all) and 16 MiB per tied connection (512 MiB per running
  trial).
- **The runner's pre-use check** of each trial's agent TD: a v5 session of the variant, its
  policy and compiled policy the runner's own `hosted-policy-v1` build over the run's agent plan,
  its one provider `run-relay` with the run's profile digest, its plan v2 the one that build
  derives, its OpenShell release and binaries a row of the runner's own pin table with telemetry
  off, and its relay naming this runner (the relay name, the runner TD's VPC address, the
  relay port and the runner's issuer). Any difference refuses the sandbox before use.
- **The relay token** is minted per trial by the runner TD (`relay.mint_token`) and sealed by it
  to the agent TD as provider `run-relay` after its own live check of the agent session and quote
  (`openshell.seal_relay_token`: the session, Intel DCAP over Intel's collateral for the quote,
  and the variant release in the runner's own pin table, with the runner's own relay and the
  run's grading rules), then installed through the credentials route before the trial is served;
  sandbox-api never sees it, and no record holds it or its digest. (In installed-CLI root mode,
  INTEGRATE.md section 18, the token instead passes through sandbox-api in the agent's exec
  request and sits in the workload's environment.) It joins every secret scan of the run. The collateral is the one sandbox-api captured for the quote at admission and serves in
  the same attestation view (`collateral.documents`, the documents the agent TD's export carries):
  D4 checks Intel's signatures on it under the pinned Intel root and judges the quote under it at
  that moment, so its source needs no trust, and the runner TD makes no connection for it (a
  runner reaches only its provider's hosts). A view without the documents seals nothing.
- **Admission**: the token in exactly one of `Authorization: Bearer` and `x-api-key` (401), the
  trial running and its gate not latched (403), at most 16 MiB (413), JSON (400); at most 500
  requests per trial, refused ones included (403 past it). A refusal the gate latches the trial on
  is 403, so a CLI stops instead of retrying.
- **Records**: each request on a model path is a `relay_call` accept and outcome in the runner's
  chain, the agent's request bytes (`relay_request`) stored before the accept and the bytes it
  received (`model_delivered`) before a delivered outcome; the gate's wire attempts carry
  `via: "relay"`. A request whose record cannot be written is never sent upstream, and a reply
  whose record cannot be written is never delivered. When a trial ends its gate is sealed and the
  relay waits for each of its calls' outcomes.
- **The trial** (`chutes_sandboxes_runner.installed_cli`): Harbor runs the driver of the run's CLI,
  given by import path (never Harbor's own agents of those names, which would install the CLI and
  hand it a key). The CLI is the one the task's image holds at its pinned path; nothing is
  installed at the trial. It runs one non-interactive turn with the task's instruction, under the
  policy's identity (no exec names a user), with the configuration below and no key: OpenShell
  gives it the placeholder and injects the trial's token on the way to the relay. The agent
  sandbox is created with the run spec's agent plan. A non-zero exit is recorded and the trial is
  still graded.
- **Grading** is in the agent's TD: Harbor's end of the agent phase advances the agent sandbox to
  grading, sandboxd performs the grade handoff at that advance, and the verifier runs in the fresh
  container; a set must grade in shared mode (another is refused before any create). The grading
  placement is `agent_td_fresh_container`, "Graded in the agent's TD, in a fresh container from its
  final filesystem; protected from the agent by container boundaries only".
- **Agent configuration** (`chutes_sandboxes_runner.agents`): Claude Code 2.1.327 with
  `ANTHROPIC_BASE_URL` at the relay and `API_TIMEOUT_MS=600000`; Codex 0.169.1 with a Responses
  provider at the relay, `stream_idle_timeout_ms = 600000`, pinned retries and `--sandbox
  danger-full-access` (OpenShell is the sandbox). Each run's label is `harness=claude-code+openshell`
  or `codex+openshell`, kept off the boards where standard runs are compared.

## Custody facts (INTEGRATE section 10)

- **User provider credentials** are sealed by your client to the variant TD; held by sandboxd
  briefly, then by the TD-local OpenShell gateway and supervisor; never by the workload,
  sandbox-api or a record. OpenShell does not scrub responses: a service that echoes a credential
  returns it to the agent.
- **The relay root** of a hosted run (INTEGRATE section 10): made in the runner TD's memory,
  named by the runner's signed session, its key dropped after it signs the one relay leaf; the
  relay key stays in the runner TD.
- **The relay token** of a hosted run exists in the runner TD and in the agent TD's gateway and
  supervisor only; the agent sees a placeholder. It is not a model key: model keys stay in the
  runner TD's model gate, never in a sandbox TD, variant or not.
