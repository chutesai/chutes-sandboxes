# Checking a hosted run's evidence (chutes-sandboxes)

sandbox-api exports the bundle (`GET /v1/runs/{id}/evidence` for a hosted run,
`GET /v1/sandboxes/{id}/evidence` for a sandbox); this file is the checking procedure. Chutes' API
runs the checks, and `python -m chutes_sandboxes.verify` repeats them offline (section 7): the
signed chains and the cross-check, the TEE evidence of both TEEs, Intel TDX and AMD SEV-SNP, and the
trust boundary: the member ledger of a Shared VM and every sandbox that ran in it (D14, D15), each
sandbox's container runtime and every co-tenant's, and a hosted run's boundary (R6). For a Chutes
TEE model run, R7 re-checks the attested, end-to-end encrypted model calls: every check the runner
VM made before it encrypted a call to an instance, Intel's DCAP over the collateral rebuilt from
Intel's recorded answers and nv-attest's whole appraisal of NVIDIA's recorded verdict included, and
each reply; its verified line names J13 ("no J1-J14 rule fails").

Earlier clients do not verify the later export formats. Bundle v1 and v2 with their TEE evidence
need client 0.3.9 or later, bundle v3 0.4.0, the members of guest images TDX r7 and SEV-SNP r4 and
later 0.4.3, a Chutes TEE model run's attested calls (R7) 0.4.5, and bundle v4 (member v2, the
gVisor runtime and the OpenShell variant) 0.5.0; section 1 lists the bundle versions.

The labels `SL-01` to `SL-20` in this repository's code comments number the items of the sandbox
platform's interface specification between its components (the API, the sandbox runtime, the hosted
runner, this client and the site), for example the sandbox operations (SL-08), the session format
(SL-09), the build records (SL-14), the runner socket (SL-19) and the evidence bundle (SL-20). That
specification is not part of this repository.

What you get is identified code and exportable evidence: the runner and guest images, their source
commits and the pins are named by digest. The guest images' sources are public: the 1.25.6 images
are built from chutesai/chutes-vm-images at e74027d6, with the sandbox runtime
chutesai/chutes-sandbox-runtime at 61b747a1 as its submodule.

## 1. The export

- **Route.** `GET /v1/runs/{id}/evidence`, with your personal API token. Every hosted run and
  every sandbox belongs to the account that created it, and a run's sandboxes to the run's
  account. Another account's run or sandbox answers exactly as an unknown one (404, such as
  `run_not_found` or `sandbox_not_found`), the evidence export included. The platform operator's
  own access to the API reads every run's and every sandbox's evidence export, except that of a
  sandbox created from another account's private image.
- **Format.** `application/x-tar`, built on the fly as POSIX ustar: sorted members, `mtime` 0,
  uid and gid 0, no compression. `Content-Length` is computed in advance from the member sizes.
- **Size and digest.** The reply states the archive's size and sha256 in `X-Sandbox-Export-Bytes`
  and `X-Sandbox-Export-Sha256`, whatever a proxy on the way does with `Content-Length`. Compare
  them before you check the export; client 0.8.11 does, and fetches again a download that is not
  those bytes. They say the transfer was whole, nothing about the evidence: section 7's checks do
  that. An export that is already stored keeps its sha256 (a batch's manifest names it as
  `export_sha256`); one of a run that has not ended is built for each request.
- **Refusal.** A hit of the export guard (section 4) refuses the export with 500
  `bundle_secret_hit`.

- **Bundle v2** (`chutes.sandbox-evidence-bundle.v2`): the same route for a
  run, and `GET /v1/sandboxes/{id}/evidence` for one sandbox once it is final (`kind: "sandbox"`;
  409 `evidence_not_final` before). Exports stored before bundle v2 stay bundle v1 and are served
  as stored.
- **Bundle v3** (`chutes.sandbox-evidence-bundle.v3`, shared-VM mode): bundle v2 holding sessions
  v4, with the shared VMs its TDs ran in.
  A v2 reader cannot verify a v4 session, so the schema string changes: clients 0.3.9 and 0.3.10
  exit 2 on it ("a later bundle version needs a later client"); client 0.4.0 reads v1, v2 and v3.
- **Bundle v4** (`chutes.sandbox-evidence-bundle.v4`, client 0.5.0): bundle v3 holding sessions v5,
  an OpenShell variant sandbox's (with its OpenShell blobs) or a gVisor sandbox's, or members v2. A
  member from image 1.22.0 on carries member session v2 and member record v2, of either runtime, and
  comes only in a bundle v4: client 0.5.0 refuses a bundle v3 holding a member v2 or a slot of
  one. Client 0.4.8 and earlier do not verify those exports (their member session check is v1's):
  check them with 0.5.0.
- **Egress records.** An `egress_end` can follow its connection's last byte by up to 120 s (the
  egress service waits for each peer to take what the kernel still holds for it). An end recorded
  `error` after such a wait is a connection the egress service reset.

## 2. Members

In this list "the service" is sandbox-api, Chutes' API. It is bundle v1's; bundle v2's additions
follow it.

```
bundle.json                        chutes.sandbox-evidence-bundle.v1:
                                   {run_id, client_nonce, created_at, producer {component, commit},
                                    files [{path, sha256, bytes}], required [paths],
                                    digest_only [{sha256, bytes, kind (tar_put|tar_get|file_put|file_get|exec_stream),
                                                  sandbox_id, seq}],
                                    missing [{what, sandbox_id | null, call_id | null, request_id | null,
                                              trial_id | null, reason}],
                                    tds_without_transcript [{sandbox_id, reason: "start_not_acknowledged"}],
                                    body_refs [{kind, sha256, bytes}],
                                    completeness {execution_evidence_complete, complete, public_artifacts_available,
                                                  redacted},
                                    trials {<trial_id>: {execution_evidence_complete, j10, input_unverified [call_id],
                                                         allocation_unverified [call_id], deadline_cut}},
                                    terminal {runner_sandbox_id, close_seq, chain_sha256}}
request/spec.json                  canonical run spec; sha256 = the runner session's run_spec_sha256
run/view.json                      the service's run view and summary (classes, rewards, downgrades)
run/manifest.json                  the runner's manifest; sha256 = run_finish.manifest_sha256
run/trials/<trial_id>/claim.json   the runner's posted claim; sha256 = trial_result.result_sha256
run/trials/<trial_id>/result.json  the service's decided result (class, downgraded_from, reason, detail)
run/crosscheck.json                the service's J1–J11 report (J8, J11, early_signal and deadline included):
                                   a convenience result, not a trust root
pins/                              the pin set in force at each admission, signed provenance, firmware-policy inputs
tds/<sandbox_id>/session.json      the session (v2 for the runner, carrying egress.api_endpoint); session.sig,
                                   serving.crt and issuer.crt beside it
tds/<sandbox_id>/attestation.json  quote (base64), nonce, and the service's verdict and checks, labelled as its own
tds/<sandbox_id>/collateral/       DCAP collateral labelled as fetched by the service at admission, with its fetch
                                   time and origin, and the matching endorsement from the mounted firmware bundle
tds/<sandbox_id>/enrollment.json   the first-enrollment binding, labelled "service-asserted"
tds/<sandbox_id>/records.jsonl     every record with its signature, seq 0 to close
tds/<sandbox_id>/egress.json       the egress view
tds/<sandbox_id>/outputs/<sha256>  stored exec_stream outputs and file_get bodies (at most 1 MiB)
bodies/<sha256>                    each distinct body blob once (model request, response and delivered bodies;
                                   scoring inputs); bundle.json.body_refs lists every (kind, sha256) reference
builds/<sha256>.json               the task build records and runner build records the sessions name (the runner
                                   record, chutes.sandbox-runner-build-record.v2, carries its closure manifest,
                                   its baked tasks with their trees and its input list)
imports/<import_id>.json           the import evidence for every imported image the sessions name
release-kit.json                   references to the guest image, provenance, predictor, runner image digests and
                                   the commits they were built from, each with its availability ("published" or
                                   "not yet published")
README.md                          the checking procedure and its limits
```

Bundle v2 adds:

```
bundle.json                        + kind ("run" | "sandbox"), environment ("sandbox-dev" | "vms": the stack's
                                   claim, never a key selector), tee_types, unavailable [{what, name, reason}];
                                   for a sandbox, sandbox_id and terminal {sandbox_id, close_seq, chain_sha256}
pins/pin-set.json                  pin set v2 (chutes.sandbox-pin-set.v2): one release per TEE, each with its pins,
                                   and beside a TEE's release the OpenShell variant's (sandbox_variant
                                   "openshell", TDX: its own release id and statement, the isolated shape only)
release/<release_id>/statement.json the sandbox release statement (chutes.sandbox-release-statement.v1, {payload,
                                   signature}), provenance.json (the release's canonical provenance payload) and
                                   provenance.sig (its cosign signature): for each TD, the statement in force at its
                                   admission
release/<release_id>/<tee_type>/<sequence>/
                                   the same three, one directory per statement, when the release's TDs took more
                                   than one (a re-signing between their admissions, or a TDX and an SEV-SNP release
                                   sharing the id); then nothing is directly under release/<release_id>/
firmware/<uefi_sha384>.binarypb    each Google launch endorsement a TD's collateral names, once; documents.json
                                   names it by file and sha256 (no body_b64)
firmware/<uefi_sha384>.fd          each TDX build binary, read from the mounted firmware bundle
firmware/index.json                the firmware index the stack admits against: the mounted firmware bundle's
                                   index, or, while the stack runs a firmware floor (client 0.6.0),
                                   chutes.gce-firmware-merged-index.v1: the floor policy, the mounted index and
                                   the index of the builds it admitted automatically, each with its sha256; each
                                   such build's endorsement is then carried as firmware/<uefi_sha384>.binarypb
catalog/sets.json                  (runs) the task list and the catalog statement (sets.statement.json) the run
                                   spec names by sha256; for a run planned from a candidate catalog (an oracle
                                   run: the spec's catalog_sha256 null), the served task list that statement
                                   signs
sandbox/view.json                  (sandboxes) the sandbox view
tds/<sandbox_id>/attestation.json  verdict v2 and the quote object of the TD's TEE (TDX quote, or SEV-SNP report,
                                   GHCB table and vTPM quote)
tds/<sandbox_id>/enrollment.json   + binding: TDX {td_mr_owner}; SEV-SNP {instance_id, project_number, zone,
                                   ak_cert_sha256}
```

Bundle v3 adds (the layout client 0.4.0 reads):

```
bundle.json                        + boundaries (the sorted distinct boundary modes of its TDs: isolated,
                                   shared_vm), members (the member ids its shared TDs name)
members/<member_id>/session.json   the member session v1 (chutes.sandbox-member-session.v1), signed by the
                                   VM's boot key: session.sig, issuer.crt and serving.crt (memberd's leaf)
                                   beside it
members/<member_id>/attestation.json the member quote object (as a v2 TD's) and the member verdict v3
members/<member_id>/enrollment.json, collateral/{collateral.json, documents.json}
                                   as a v2 TD's, for the member
members/<member_id>/ledger.jsonl   the member ledger: every member record with its signature, one
                                   {record, signature} per line, from seq 0 to the highest cotenancy head
                                   among the bundle's TDs or to the export head
members/<member_id>/trust_domain.json
                                   chutes.sandbox-trust-domain.v1 {schema, id, kind, uuid, name, run_id,
                                   trial_id, tee_type, created_at}: service-asserted except its id, which the
                                   verifier recomputes from uuid (direct) or run_id and trial_id
tds/<sandbox_id>/attestation.json  of a shared TD: verdict v3, quote null and its member_id (its quote-stage
                                   checks are its member's)
```

A run of a Chutes TEE model adds (client 0.4.5's R7):

```
bodies/<sha256>                    + the attestation calls' answers, each under its kind in body_refs:
                                   model_measurements (Chutes' measurement list as fetched for the
                                   run), model_listing (an E2E instance listing), model_evidence (the
                                   chute's or an instance's evidence), model_collateral (one Intel
                                   PCS answer, chutes.sandbox-collateral-response.v1: the URL, the
                                   HTTP status, the response bytes and the issuer chain header as
                                   Intel sent it), model_gpu_result (NVIDIA's answer; its request is
                                   a model_request) and model_gpu_keys (NVIDIA's key set); an
                                   encrypted chat call's model_request and model_response are the
                                   plaintext, its records name the ciphertexts by digest
run/model-attestation.json         the service's attestation view (its model attestation route) over
                                   the export's own state: a statement, like run/crosscheck.json, never
                                   an input of the checks
```

The runner's records (`model_call`, signed in its chain) carry the rest: each call's purpose,
URL, request and response digests, an encrypted call's instance, key digest, evidence call and
ciphertext digests, each evidence outcome's verdict per instance (I1-I7, the TCB status, the
collateral's dates and the digest of the collateral document assembled from the recorded Intel
answers, the matched measurement, the GPU count and NVIDIA's appraised verdict with the policy
applied), and `run_limits.model_attestation` (the one measurement list of the run: its call,
digest and size).

Co-tenants are carried only as the ledger's signed `slot_open` records (sandbox id, role, run and
trial ids, trust-domain id, image digest, session sha256): never another sandbox's session,
transcript, egress plan or environment names. A ledger past the export's size cap is named in
`unavailable` (`member_ledger`).

The member's own readings are in its signed records too (guest images after TDX r5 and SEV-SNP
r2): `member_open` names the VM's lower-layer mode (`lower_layers`, from the guest images TDX r7
and SEV-SNP r4 on, as the agent read podman's shifting support at the claim; D13 names it and
checks it against the mode the VM's release declares from client 0.4.3); each `slot_open` names
the slot's inode limit (`inode_limit`, its class's share of the VM's scratch) and the CPUs the
control and egress slices ran on (`control_cpus_effective`, which D14
checks from client 0.4.2); each `slot_close` and the `member_close` name the egress slice's
OOM counters (`egress_slice_oom`: `oom` and `oom_kill` of its `memory.events`, with every slot's
egress broker below it, and `local_oom`, the `oom` of its `memory.events.local`, the slice's own;
null when the VM could not read them). A `local_oom` above zero means the slice itself reached its
memory limit, which its sizing rules out. The slice's own `oom_kill` is not a counter of the record:
the kernel counts a kill in the killed process's cgroup, a broker's service below the slice, and the
slice holds no process, so it would always read 0.

The `tds/` entries cover the runner TD and every run-owned sandbox TD of the run that has a
transcript, unused and unadmitted ones included. A run-owned sandbox whose TD never acknowledged
its start has no session and no records: it has no `tds/` entry and is listed in
`tds_without_transcript`, which is the API's unsigned statement.

`missing` reasons: `input_unverified` (`what: "upload_td_digest"`: an upload whose TD outcome
carries no digest), `allocation_unverified` (`what: "allocation"`, keyed by `call_id` and
`request_id` `create:<key>`: a create whose absence rests only on the API's answer),
`collateral_not_captured`, `response_withheld` and `runner_chain_incomplete`.

## 3. Complete

A trial's `execution_evidence_complete` (in `bundle.json.trials`) is true only when:

- the runner chain is verified through every record of the trial;
- every TD the trial allocated, or that names the trial, has a complete chain to a signed close
  (none is only in `tds_without_transcript`);
- every model body of the trial's wire attempts is present (request, every received response
  whatever its status, every delivered body), and none was withheld;
- the bytes its checks and re-derivations need are present (verdict files, patch bytes, stored
  exec streams), and its TDs' collateral is present (a TD in a Shared VM
  has no quote of its own: its collateral is its VM's, `members/<member_id>/collateral/`, which
  sandbox-api and client 0.4.1 read for it; 0.4.0 looked under the TD's own id and named every
  such TD `collateral_not_captured`);
- it has no `input_unverified` upload and no `allocation_unverified` create class;
- its `j10` is `pass` or null (null for attempt 1).

The run's `execution_evidence_complete` is true only when every trial's flag is true, the runner
chain is complete to a signed close, the run-level documents (spec, manifest, runner session and
collateral) are present, `tds_without_transcript` is empty and no `allocation_unverified` entry
exists. `complete` is that and an empty `missing`.

Bytes no check needs are listed in `digest_only` and not retained: tar archives (`tar_put`,
`tar_get`), uploads (`file_put`), `file_get` bodies over 1 MiB that no scorer consumed, and exec
streams over the stored limit. Image bytes are named by digest; `release-kit.json` says whether
each is available.

## 4. Secret-free, and the bound of that

- **Never a member:** keys, credentials or their digests, the password, cookies, client keys,
  sealed release envelopes, raw service logs and workstation paths. Exec environment values
  appear only as their names and a digest.
- **The export guard** searches every member for every model key the API holds in memory, as
  exact substrings, and hashes every 43-character window inside every base64url run of length 43
  or more, comparing each digest with the stored run-credential digests.
- **Its assurance is bounded.** It finds a model key only as an exact plaintext substring and a
  run credential only as a 43-character window of a base64url run. It does not find a secret in
  another encoding (base64 or hex of a key, a key split across members, compressed or escaped
  bytes). Keys never reach the code that produces these bytes, so the guard is a backstop, not
  proof of absence.
- **Redaction.** Signed fields cannot be scrubbed after signing. If anything must be withheld,
  the export says `redacted: true` and `execution_evidence_complete: false`.
- **Time.** Unsigned times such as `fetched_at` are not trusted historical time. A TD's
  certificates, CRLs, collateral and release statement are judged at that stated time, so old
  evidence can be shown at an instant inside its validity. The offline verifier lets the relying
  party bound it (section 7, "The relying party's floors"): `--admitted-after` refuses a TD that
  states an admission before an instant the relying party names, and `--min-release-sequence`
  refuses a release statement below a sequence it names. Both are off by default.

## 5. Checking procedure

1. Choose the trust inputs independently, from the operator's publication rather than the
   bundle's copies: the pins, the firmware policy, the runner digests and the source commits.
2. For each TD: DCAP-verify the quote with the included collateral (or freshly fetched
   collateral; the included copy is the API's fetch, not necessarily what its verifier used);
   check that RTMR1–3 equal the pin and that MRTD and RTMR0 fall under the firmware policy; check
   that `report_data` binds sha256(session) and the boot key; verify the session signature and the
   serving chain. The first-enrollment binding is the API's assertion.
3. Verify each chain: signatures under T, `prev_sha256` links, the runner's legal record order,
   completeness (a signed close). A sandbox listed in `tds_without_transcript` must appear in the
   runner chain as `sandbox_unadmitted` or not at all, never as `sandbox_bound` and never as the
   target of a `sandbox_call` other than `create` and `delete` (J2, J4). Its listing is the API's
   unsigned statement: a retry that rests on it is `unproven`, never `pass` (J10), and the bundle
   is not complete. A create whose absence rests only on the API's answer
   (`allocation_unverified`, listed in `missing`) leaves the bundle incomplete, and an attempt 2
   that depends on it is `unproven`.
4. Runner TD: its role is `runner` (session v2); its image digest equals the published runner
   digest, and the runner build record's closure manifest matches the published source;
   `run_spec_sha256` equals sha256(`request/spec.json`), and the spec matches your retained
   request and nonce; relay records go only to its session's `egress.api_endpoint`. If the
   manifest says `stopped: "deadline"`, the runner chain must hold one signed `run_deadline`
   record whose signal source and `elapsed_seconds` equal the manifest's `deadline`; check J8: its
   ordering, `elapsed_seconds` against `claim.sent_ns` and `cut_ns`, the wall-time bound, and for
   `runner_clock` `elapsed_seconds ≥ limits.run_deadline_seconds + 60`. An `api_signal` cut more
   than 60 s before `limits.run_deadline_seconds` was the API's choice, visible here
   (`early_signal`). A cut trial without that record is decided by the pinned rules, never as a
   deadline cut.
5. Run J1–J11 with the published `crosscheck` function and its inputs (`accept_data`,
   `params_view`, `create_view`, `outcome_view`, `classify_answer`, `SL02_FROM_TD` and `j2_map`).
   J2 checks request equality for every mapped TD accept, whatever the runner's outcome, and
   compares a runner `failed` record's `td` fields with the signed TD outcome it names; an upload
   whose TD outcome carries no digest is `input_unverified`. J9 works within each sandbox: `a(E)`
   is the accept of E's first invocation that is not refused and `o(E)` its first `completed` or
   `failed` outcome, so a refused invocation never positions an effect and a replay never adds an
   edge; across TDs only the patch digest binds. J11: every run-owned sandbox whose session names
   the run is the runner TD, named by one trial's disposition record, or unused with no
   operations.
6. Check each `bodies/<sha256>` blob's digest, that every `body_refs` entry and every body digest
   in the runner chain names a present blob (one blob may serve several kinds), the usage
   aggregates, and `run_limits` against the stored metadata response.
7. Re-derive each class with the pinned rules; then the summary score.
8. For a Chutes TEE model run (J13, and client 0.4.5's R7): from the recorded model list, the
   model's chute; the one measurement list `run_limits.model_attestation` names, as recorded;
   for every instance the runner passed, I1-I7 again from the stored bodies: the listing names
   the instance and its key; the evidence was asked at its fixed URL under the nonce derived from
   the runner session and the chute; Intel's DCAP over the collateral document rebuilt from the
   recorded Intel PCS answers and their issuer chains, at the verdict's recorded time;
   REPORTDATA binds the nonce and the key (from Chutes VM image 1.6.0 hashed with the pod's
   workload and the evidence returned with the quote, the workload naming the model's chute and,
   when the listing gives one, the listed launch config, the image digest recorded and not
   compared), and the certificate
   whose RSA key signed the attested body; the quote matches a row of the recorded list whose VM
   image writes the evidence's form; NVIDIA's recorded answer verifies under
   the recorded key set up to the pinned intermediates at its recorded time and passes nv-attest's
   appraisal with exactly the row's GPU count under the rule for the GPUs' architecture
   (Protected-PCIe mode for Hopper, multi-GPU passthrough mode for Blackwell), or, from client
   0.5.2, exactly one Blackwell GPU signing single-GPU passthrough mode (SPT), and from VM image
   1.6.0 NVSwitch evidence naming no switch (an instance whose VM is given NVSwitches, among the
   published 1.6.0 classes an 8-GPU H200 host, is refused); then each recorded
   field
   against that recomputation; and every chat call encrypted to an instance passed before it,
   under its key, its stored reply a chat completion naming the model.

## 6. What the bundle does not prove

See `docs/INTEGRATE.md`, section 9 ("Does not prove"): among others, which model answered, that
the run was the only one, availability, the order of operations on different TDs beyond the patch
digest, that a TD with no transcript never started, that the API created no TD beyond those it
lists, that the secret scans find a secret in an arbitrary encoding, and, on a VM of an image
older than 1.21.0, what a sandbox reads back from the scratch disk after the pull within one
boot, its image included (INTEGRATE.md, section 13, "The scratch disk": on such a VM, within one
boot the host can replay a scratch-disk sector's earlier content until reboot, and the pull-time
digest check of task images does not cover reads made after the pull; on a VM of image 1.21.0 a
replayed, moved or unwritten block is refused, and the host can still make reads fail). For a Chutes TEE model
run, what the bundle shows is section 9's "Attested model calls" and no more: each call went
encrypted end to end to a Chutes instance in a genuine, non-debug Intel TDX VM running a
measurement in Chutes' list as fetched for the run, its key bound to the run, with NVIDIA's
verdict on each of its GPUs under the rule for their architecture (for Hopper, the NVSwitches and
the Protected-PCIe setup between them were not checked; for Blackwell, the NVLink encryption
between them, the NVSwitches and the host's NVLink fabric management were not checked; for one
Blackwell GPU signing single-GPU passthrough mode, the instance runs as a pod on 1 of its TDX
VM's GPUs: the VM and that GPU were attested, and the VM's other GPUs and the other chutes' pods
that share the VM were not checked). Evidence of a VM image before 1.6.0 shows
that a genuine, measured VM quoted the key; it shows neither who asked for the quote nor which
chute.
From VM image 1.6.0 the measured guest names the chute and launch config of the pod that asked;
the runner checks the chute, and the launch config when the listing gives one, and records the
image digest without comparing it. Which key a pod asks a quote for is up to its chute's image.
On VM image 1.6.0 and later an instance whose NVSwitch evidence names a switch is
refused (switch evidence is not appraised), so an instance whose VM is given NVSwitches does not
pass; among the published 1.6.0 classes those are the 8-GPU H200 hosts (B200 and B300 hosts
manage their NVSwitches themselves and the VM sees none). A streamed reply arrives in chunks that
the instance sealed one by one. The runner refuses a changed, added or repeated chunk and a reply
that ends early; which chunks arrive, and in what order, rests on the route that relays them. Which
Chutes deployment answered was chosen by Chutes, the model name is the one it reports, and the weights are not attested. Chutes runs both the site and the inference API: these
checks separate the two services, not either from Chutes; and the runner build that made the
checks is the operator's choice, named by its build record's digest. The offline verifier names
it in every verified run line and, with `--runner-digest`, refuses a run whose runner image is
not one the relying party names (section 7, R8).

A trial with online grading (INTEGRATE.md section 7) shows that its grader TD could reach exactly
the hosts the signed task list gives its task, and that the grade is the one the benchmark's
tests gave while they could reach them. The agent's patch runs with the same access: its code can
fetch from or send to those hosts while it is graded, and what it fetches is not part of the
exported diff. The export does not show what those third-party hosts answered, or that they
answered as they did when the task was admitted: the grade can depend on them, and the label says
so. Egress rules are a host and its ports, not a path, so a grader that can reach a
host that serves the task project's source could fetch the project's own later source, the fix included, while it runs the agent's patch. These hosts are
`chutes_sandboxes.plans.SOURCE_SERVING_HOSTS`: code hosts, package registries, distributions'
archives, documentation sites that publish their project's modules, and archives of these, each
name with every host below it. Such a trial is
graded and labelled but is not leaderboard-eligible: its label carries `leaderboard_eligible:
false` and `ineligible_reason: "grading_host_can_serve_source"`, and its line reads "online
grading, not leaderboard-eligible (a grading host can serve the project's own later source):
<host:ports, ...>". Every other online-graded trial is leaderboard-eligible.

A trial graded with an address left unanswered (INTEGRATE.md section 7) shows that its grader TD's
firewall dropped every packet to that one address and port, that nothing else in its network
differed from any offline grader's, and how many packets it dropped. The session signs the plan, and
the runtime compares the loaded firewall with the one the plan gives before the grading starts.

## 7. Offline verification with the client

```
python -m chutes_sandboxes.verify EXPORT [--environment vms]
    [--provenance-key PEM]... [--catalog-key PEM]... [--receipt-key PEM]...
    [--client-nonce <nonce>] [--at <RFC 3339 time>] [--allow-incomplete] [--details | --json]
    [--expect-cotenants <file>] [--online-measurements] [--online-gpu]
    [--runner-digest sha256:<hex>]... [--min-release-sequence <n>] [--admitted-after <RFC 3339 time>]
    [--accept-bundle-v1]
```

Client 0.3.9, with the `vms` keys built in from client 0.3.10. EXPORT is a run's export (bundle
v1 or v2) or a
sandbox's (bundle v2, `kind: "sandbox"`). A bundle v1 is read only with `--accept-bundle-v1`
("A bundle v1 is the caller's choice", below).
The TEE checks need the `verify` extra: chutes-attest's
offline entry (from client 0.7.0, 0.8.5 built from its public repository
github.com/chutesai/chutes-attest at tag `v0.8.5`, `68b8c859`, the one wheel the vms site and the
sandbox client share; from client 0.4.8, 0.8.3; from client 0.4.7, 0.8.2;
from client 0.4.5, 0.3.1; before it, 0.3.0; served
beside the client) and dcap-qvl 0.5.3. Without
it, an export that carries a quote is an input error (exit 2). The extra also pins a tested
cryptography range, `>=50.0.2,<51`: the AMD SEV-SNP chain carries a certificate
whose serial is not positive, which cryptography 50.0.2 accepts with a deprecation warning when
chutes-attest parses it; a later release is to raise instead, which would fail every SEV-SNP
TD's D4. The range holds the version the test suites ran and its patch releases; the bound moves only after the SEV-SNP vectors pass under a newer release. From client
0.7.0, D4 filters that one warning (cryptography's `CryptographyDeprecationWarning` for that
serial, raised in chutes-attest's certificate table parse) around its call, so the command's
output no longer starts with it; no check reads that serial, and every other warning still shows.

- **Both TEEs.** Intel TDX (c3-standard-4) and AMD SEV-SNP (n2d-standard-4, Milan) TDs, each with
  its session (v1, v2 or v3) and its TEE's evidence in `tds/<id>/attestation.json`: the TDX quote,
  or the SEV-SNP report with its GHCB certificate table and the GCE vTPM quote
  (`{ak_cert, quote_msg, quote_sig, pcrs, event_log, event_log_sha256}`).
- **What SEV-SNP rests on, beside TDX.** The two TEEs' D checks are listed side by
  side below, but they are not equal assurance:
  - **Image identity is Google-rooted.** On SEV-SNP the image's measurements (PCR4, 7, 8 and 9,
    and Secure Boot) come from the GCE vTPM, and Google's attestation key (AK) signs them (D7,
    D8). The AMD report roots the confidential VM and Google's firmware (D4 to D6), not the
    image. On TDX, RTMR1-3 are in the CPU-signed quote.
  - **No protected TSC.** N2D (AMD Milan) has no protected time stamp counter: the records'
    times rest on a guest clock the host can influence. Their order still rests on the sequence
    numbers and the hash chain (D12).
  - **Instance identity is Google's AK certificate** (project number, zone, instance id; D9),
    checked against `server_id` and the binding sandbox-api recorded at the first enrollment,
    whose AK equality is service-asserted. On TDX it is MROWNER, a value the host sets, against
    the bound one.

  `--details` and `--json` state the three in D7, D8 and D9's details for an SEV-SNP TD.
- **The trust inputs.** The caller's, never the bundle's:
  - `--environment` names the built-in trust set: `vms`, the production/site set and the default
    (client 0.8.0 carries no other; the retired development stack's `sandbox-dev` keys are gone). It
    holds, as public halves in `chutes_sandboxes/trust/publishers/`, the
    release provenance key (D10), the sandbox release keys (D11; a `{key id: PEM}` registry) and
    the catalog publisher key (R3), and its stack's origin (R3's audience) and release channel
    (D11). **The default `vms` trust now has keys**
    (client 0.3.10), the site's public halves, each a byte copy: the site catalog publisher key
    (`vms.pem`, the site's `catalog-publisher.pub`, file sha256 `58e4b109…`), the site provenance
    key K_PROV (`vms-provenance.pem`, `provenance.pub`, file sha256 `1fb8d561…`) and the sandbox
    component's release key registry (`vms-release.json`, `sbx-release-keys.json`, key id
    `e679a277…`). A vms bundle is checked under the default trust with no key files; a
    development bundle fails R0. Client 0.3.9 carried no
    `vms` key: under its default trust any other bundle left D10, D11 and R3, and the checks
    resting on its pins (below), unverifiable unless key files were given, and
    `--allow-incomplete` would have accepted them with no key checked at all.
  - `--provenance-key`, `--receipt-key` and `--catalog-key` (repeatable public PEMs) replace the
    environment's keys of that kind; the line says `custom keys`. An unknown environment is a
    usage error unless key files are given.
  - The hardware roots are chutes-attest's pins: Intel's SGX root CA (dcap-qvl), the AMD ARKs per
    processor model (`snp_verify.ARK_PUBKEY_SHA384`), Google's EK/AK CA root and its pinned
    intermediate SPKI set (`gcp_vtpm`), and Google's GCE confidential-computing TCB root
    (`gce_endorsement`). `--json` reports their digests.
  - Time: each TD is judged at its quote's `fetched_at` (sandbox-api's statement), or at `--at`.
    A TD in a Shared VM has no quote of its own: its own checks (D2) are judged at its verdict's
    `verified_at` (sandbox-api's statement of its container's admission), never at the verifier's
    clock while that is stated. One whose verdict names no `verified_at` is judged at the
    verifier's clock, as an isolated TD without a `fetched_at` is, never at its member quote's
    `fetched_at`: a slot opens after its member's claim, and its serving leaf need not be valid
    yet at the claim.
  - **The relying party's floors** (off by default). The
    admission time is the service's statement, and a release statement is valid for its whole
    lifetime (30 days), so an export can show members of a superseded release, or of a host whose
    TCB or certificates have since been withdrawn, at an admission it states inside the old
    statement's lifetime, with the collateral saved then; `--at` moves the DCAP and CRL instant
    but never D11's. Two options bound that, both decided in D11.
    `--min-release-sequence <n>`: a TD whose verified release statement has a sequence below
    `<n>` fails D11 ("is below your floor"); the sequence counts per environment and TEE (each
    new statement of a TEE takes the previous one's plus one; an OpenShell variant release's
    statements count on their own), and an export's TDs are of one TEE, so the floor is the
    lowest statement of that TEE the relying party still accepts, taken from the operator's
    publication. `--admitted-after <RFC 3339 time>`: a TD whose
    stated admission is before that instant fails D11 ("admitted at ..., before your floor");
    the admission is the instant D11 judges at, the quote's `fetched_at`, and for a TD in a
    Shared VM its VM's (the member quote's), so the floor is on when the VM's evidence was
    taken. To pass it an export must state an admission at or after the floor, and then every
    certificate, CRL, collateral document and statement must be valid at that later instant. A
    floor that cannot be decided is unverifiable and is not excused as a format gap: a TD that
    states no admission time under `--admitted-after`, and a bundle v1 (no release statement)
    under `--min-release-sequence`. An undecided `--admitted-after` never stands in for D11's
    own checks: they run first, a failure they decide (a forged or mismatched release statement,
    say) fails D11 as it does without the floor, and only a D11 that would otherwise be
    unverifiable names the undecided floor, so adding a floor never weakens a verdict. A passing
    D11's detail names each floor it met, and `--json` reports them under `trust`
    (`min_release_sequence`, `admitted_after`).
- **The environment rule (R0).** `bundle.json`'s `environment` must be the chosen environment;
  a bundle v1 is `sandbox-dev`'s. Otherwise the export is not verified (exit 1), nothing else is
  reported as passing, and a bundle v1 under the default trust says
  `this bundle is from the retired development environment sandbox-dev; it is not verified under
  the vms trust set, and this client carries no keys for it`. A bundle
  that claims `vms` but was signed with development keys fails D10, D11 and R3 under the vms keys.
- **A bundle v1 is the caller's choice** (`--accept-bundle-v1`).
  A bundle v1 brings its own pins, which nothing signs, and its format cannot carry the firmware
  binary, release provenance, release statement, isolation record or catalog statement, so D6's
  RTMR0 half, D10, D11, D13 and R3 cannot be made on it, nor D7 and D8, which rest on its pins.
  The schema is a string in `bundle.json` that anyone can write, so it must not select those
  weaker rules by itself. Without `--accept-bundle-v1` a bundle v1 that passes R0 is not verified
  (exit 1), with or without `--allow-incomplete`; nothing after R0 is checked or reported, and
  the line says `this export is a bundle v1 (chutes.sandbox-evidence-bundle.v1): its pins are its
  own, signed by nothing, and its format cannot carry the firmware binary, release provenance,
  release statement, isolation record or catalog statement, so the checks that need them cannot
  be made; it is not verified unless you accept that (pass --accept-bundle-v1)`. With the option
  the bundle is checked as this section describes (those checks accepted as not carried and
  named on the line), and `--json` reports the choice under `trust` (`accept_bundle_v1`). The
  option reads a bundle v1 and nothing else: a bundle v2 or v3 is checked the same with it, and
  it chooses no trust (under the default `vms` trust a bundle v1 still fails R0). Clients up to
  0.4.7 read a bundle v1 without being asked.
- **Per bundle.** R0, then R1: `bundle.json`'s `files` lists every other member with its sha256
  and size, and each TD's `collateral/documents.json`, its endorsements given back their bytes
  from `firmware/<file>`, hashes to the `documents_sha256` its `collateral.json` names.
- **Per TD (D1-D13)**, each `pass`, `fail`, `unverifiable` or `service_asserted`:
  - D1 session: it validates for its schema version, the boot-key signature verifies, and the
    issuer SPKI is the boot certificate's (`issuer.crt`, when present, is that certificate).
  - D2 serving chain: `serving.crt` is a serverAuth leaf of the boot key for this sandbox and its
    start request, valid at the TD's instant, the leaf the session names.
  - D3 binding: TDX REPORTDATA, or the SNP REPORT_DATA and the vTPM quote's `extraData`
    (`sha256(report_data[0:32] || report_data[32:64])`), equal the session's binding.
  - D4 hardware: TDX, DCAP over the stored collateral (chutes-attest's TCB policy), after the
    collateral's signers are checked (`trust.tdx.collateral_signers`): the TCB Info's and the QE Identity's issuer chain must each be exactly two
    PEM certificates, a certificate whose subject common name is `Intel SGX TCB Signing` and
    whose signature verifies under the Intel SGX root CA chutes-attest pins, then that root,
    byte for byte. dcap-qvl 0.5.3 asks only that the signer chains to the root, which every
    platform's PCK certificate does, and it takes the first PEM block of the chain text as the
    signer whatever its label; the chain text must therefore be exactly two `CERTIFICATE` blocks
    of canonical base64 with only whitespace around them, and the verifier is handed the
    document whose chains were checked. The rule is the one chutes-attest's later source applies
    itself (`tdx_verify.check_collateral_signers`); it reads no validity dates: dcap-qvl refuses
    a signer that has expired or is not yet valid at the TD's instant, and the pinned root's own
    validity period is not judged. Collateral under any other signer fails D4; a document
    without the two chains is unverifiable, as collateral dcap-qvl cannot read was before.
    SEV-SNP, the
    VCEK, ASK and the ARK pinned for the pin's processor model, the report signature, the VCEK
    TCB, debug off, and the stored AMD CRL current and listing neither the ASK nor the VCEK.
  - D5 policy: TDX, MRCONFIGID and MROWNERCONFIG zero, MROWNER set, TD attributes not debug;
    SEV-SNP, chutes-attest's `evaluate_snp_policy` for the pin's guest policy, VMPL and TCB floor
    (at least the code baseline).
  - D6 firmware: an endorsement verified to Google's GCE root lists the MRTD (TDX) or the
    MEASUREMENT under the pin's vCPU count (SEV-SNP) at an SVN of at least max(2, `min_svn`);
    TDX: `firmware/<uefi_sha384>.fd` hashes to the endorsed digest and RTMR0 is the pin's template
    or an alternative over its CFV; SEV-SNP: the vTPM PCR0 states that SVN. From client 0.6.0
    the endorsed build also clears the firmware floor (`trust.gce.Floor`):
    - the client's code floor, for every build: changelist at least 919307640, signed no earlier
      than 2026-05-21 (Google's build 53c558fe, the oldest any stack has run);
    - when `firmware/index.json` is a merged index: no build in its policy's `denied_builds`,
      whatever part lists it; and a build its `auto` part names (admitted automatically, not
      mounted) has the same endorsement's sha256 there and a changelist and SVN at least the
      policy's for the TD's TEE (never below the code floor). A build in neither part (pruned from
      the mounted index after its TD's admission, say) is judged by the code floor and the deny
      list only. A merged index that does not have its schema (each part's sha256 is its index's
      canonical digest) refuses every build.

    What this trusts: Google's endorsement under the GCE root chutes-attest pins, the signed pin
    (D10) and the client's own code floor; the merged index and its policy are sandbox-api's
    statements, which can only refuse more. An export without a merged index is judged on the
    client's rules alone.

    Where D6 differs from sandbox-api's own admission, all three on purpose:
    - **Mounted builds.** sandbox-api applies the policy's floors to mounted builds at every
      lookup; D6 applies them only to the builds the export names as admitted automatically. The
      deny list applies to every build on both sides.
    - **No policy.** With no policy configured sandbox-api holds no changelist or signing-date
      floor, only the pin's SVN; D6 always holds the code floor. Every stack from this release
      runs a firmware policy, so this case is one of older exports only, not a live configuration.
    - **When.** sandbox-api judges a build at the TD's admission; D6 judges an automatically
      admitted build against the policy its export carries, the one in force when the export was
      built (on its first request). A floor raised or a build denied between the two fails that
      TD's D6.
  - D7 image: TDX RTMR1-3 equal the pin; SEV-SNP, the vTPM quote verifies (AK chain to Google's
    root, security flags, signature, `pcrDigest`) and PCR4/7/8/9 equal the pin. Revocation from
    the stored Google CRLs gives `pass`; without a covering current CRL it is
    `service_asserted` (sandbox-api checked revocation at admission).
  - D8 platform: the session's TEE, machine type and vCPUs (v3), release and measurement are the
    pin set's; SEV-SNP Secure Boot from the PCR7 replay of the stored event log (else the pin's
    statement with PCR7 equal).
  - D9 identity: TDX, MROWNER against `enrollment.json`'s binding (service-asserted); SEV-SNP,
    the AK's instance identity against the binding and `server_id` (`gcp-<instance id>`), the AK's
    equality with the bound one service-asserted.
  - D10 pins signed: the release's `provenance.json` verifies under the provenance key with
    `provenance.sig`, is the document `provenance_sha256` names, and the pin equals its row
    (the provenance's field map; an SEV-SNP row must sign `snp_platform_policy` equal to the pin's
    `platform_policy`). D10 reads the two from the directory of the statement D11 checks.
  - D11 release statement: the TD's statement is `release/<id>/statement.json`, or, in the keyed
    layout (`release/<id>/<tee_type>/<sequence>/`, nothing at `release/<id>/`), the one under the
    TD's TEE with the highest sequence of those in force at its admission (`issued_at <=
    admission < expires_at`), each payload decoded for that choice only. The path only locates a
    statement: one whose payload names another sequence, TEE or release than its path fails D11.
    None in force: D10 and D11 are unverifiable when `unavailable` names the release
    (`statement_not_in_force_at_admission`), failed otherwise; keyed statements and no admission
    time leave D11 unverifiable. The statement verifies under a sandbox release key for the
    chosen environment and binds the release, its provenance and the pin set (chutes-api
    `release_statement.verify_statement` and `check_entry`); it must activate the TD's own release
    (the one its measurement is a pin of): an OpenShell variant release's statement names its
    `sandbox_variant` and activates only that release, a TEE's standard statement only the
    standard one. It is judged at the TD's admission
    (its quote's `fetched_at`, sandbox-api's statement; `--at` does not move it) and at the
    verifier's clock: a TD admitted at or after `expires_at` fails (an expired statement admits
    no new member); one admitted before `issued_at` is unverifiable (an earlier bundle writer
    exported the highest sequence, which may be a later re-signing than the statement in force at
    admission); no admission time is unverifiable; `issued_at` after the verifier's clock fails; expiry by the
    verifier's clock is reported, not failed. `--json` gives each TD's statement in
    `release_statements` (sequence, key id, `issued_at`, `expires_at`, the admission, and whether
    it has expired by this clock). With `--admitted-after` a TD admitted before that instant
    fails D11 before anything else is read, and with `--min-release-sequence` a verified
    statement below that sequence fails it ("The relying party's floors", above).
  - D12 transcript: `check_any_bundle`; an incomplete chain is unverifiable, an invalid one fails.
  - D13 isolation: the v3 or v4 `open` record states every listed path absent or hidden; for a
    TD in a Shared VM, its member's signed `member_open` (the member ledger's seq 0) too, with
    KSM off and (client 0.4.3) the VM's lower-layer mode, which D13's detail names:
    `idmapped_shared` (the VM's sandboxes shared its read-only image layers) or `per_slot_copy`
    (each had a copy of the image in its own storage). A `member_open` without one of the two
    does not meet member record v1, so D14 fails (`schema` at seq 0). The mode must be the one
    the VM's release declares for its shape: the release's shared pin names it (`lower_layers`),
    and its signed provenance names it with how the build measured it from the image's own
    podman (`sandbox_lower_layers`: the mode, podman's shifting answer and version; D10 checks
    the pin against it). A VM whose signed mode is not its release's fails D13, naming both
    (sandbox-api refuses such a VM at its claim). From client 0.8.13 D13 also compares the
    session's signed posture with its security profile's exact values (`ss.posture_problem`): a
    workload container has the ten standard capabilities and one of the released standard seccomp
    profiles, or exactly those of the named profile its posture (`sandbox-posture-v2`) signs, and
    a runner has no capability and the standard seccomp profile. One capability more or less, or
    another seccomp digest, fails it. D13's detail names a named profile. A posture version the
    client does not know fails it too. Check D10 holds a gVisor sandbox's seccomp digests to its
    release; its capabilities are signed as read back and held to nothing. OS6 compares the
    OpenShell variant's values.
  - D14 member ledger (client 0.4.0): `not_applicable` for a TD in an Isolated VM. For a TD in a
    Shared VM, `check_member_ledger` over `members/<id>/` is not invalid (the member session
    validates and verifies under the boot key; every record verifies under the ledger key L it
    names, gapless and linked; the walk's slot, capacity and trust-domain rules and, from client
    0.4.2, its control CPU rule: every `slot_open` signs `control_cpus_effective`, the
    `cpuset.cpus.effective` of `chutes-control.slice` (every sandboxd and memberd) and
    `chutes-sandbox-egress.slice` (every slot's egress broker) as the VM read them at that slot's
    open, and both must lie within the shape's control CPUs, else the ledger is invalid,
    `control_cpus`), and `cotenants_of` binds the TD to it: the ledger opens this session's slot once, with the
    session's slot block, CPU group, session sha256, start request, role, run, trial, image and
    trust domain, chained on its `ledger_head_at_start`, with `cotenants_at_start` slots live
    then, and the chain's `open` names that `slot_open`'s link. A ledger prefix that stops
    before the TD's slot, or a ledger `unavailable` names, is unverifiable. Client 0.4.2 also
    walks a VM's prepared (warm) slots: a `slot_prepare` record (the slot's token
    `slot-<i>-<g>`, class, CPU group and images, signed by L with its time) holds its index and
    capacity until that index's `slot_open` takes it (with the same class and CPU group) or a
    `slot_discard` ends it; every one names the VM's trust domain. A TD started in a prepared
    slot is told so in D14's detail, with the `slot_prepare` seq and time. A prepared slot is
    never a co-tenant: no container ran in it before its `slot_open`. Client 0.4.1 and earlier
    refuse a ledger that holds these records (a closed record kind set): D14 fails on such an
    export, so check it with 0.4.2. Client 0.4.3 reads `slot_prepare`'s
    `container_image`: the manifest digest of the container the slot held from that record on,
    created (never started) with the image's default process, one of the slot's `images`, or
    null when it held none; any other value makes the ledger invalid (`schema`). With it,
    `container_reference` names that container's image reference as the
    agent created it, `<mirror>/<repository>@<container_image>` (null exactly when
    `container_image` is). The VM's agent gives a start into the slot that container exactly when
    the start's `podman create` is the container's own: the same image reference and a process
    that names no user, workdir or environment (the session's `process.requested`); that TD's
    container was then created before the `slot_prepare`. Every other TD's container is created at
    its start, after its slot was taken, a start of the same digest under another repository of
    the mirror included. D14's detail names the container, and says whether this TD's container is
    that one, from the session's `task_image` (its mirror, repository and digest) and
    `process.requested` (the agent's rule above; the container's rename is not recorded). Client
    0.4.2 and earlier refuse a `slot_prepare` with these fields: check such an export with 0.4.3.
  - D15 boundary (client 0.4.0), every TD: the session's boundary mode is the class of the
    shape its pin names (`SHAPES_V4`), the shape the measurement identifies: on SEV-SNP the vCPU
    count the signed provenance row carries, on TDX RTMR0's platform profile (`tdx-c3-standard-4`;
    `tdx-c3-standard-8-pd1`, the shared shape booted with its data disk, and each RTMR0
    alternative an ACPI host variant of it). An isolated shape is single-use by the image's
    measured rule. The shape is a measured one only when a genuine quote binding the session (or
    its member's) measures it, so D15 is unverifiable while any of D3 (binding), D4 (hardware),
    D6 (firmware: TDX RTMR0 over the profile, SEV-SNP the per-vCPU launch measurement) and D8
    does not pass, on the TD's evidence or its member's; it is not carried only when each of those
    that does not pass is not (a bundle v1's own pins). For a TD in a Shared VM it reports the
    co-tenant set: every sandbox whose `slot_open` seq is at most the seq of `b`, the ledger head its
    `cotenancy` record read after its container was killed, so predecessors that closed before
    it opened and quarantined (`teardown_failed`) slots are included, each `before` or `during`
    its life; all of one trust domain (signed); and `trust_domain.json`, whose id must recompute
    to the member session's (else `fail`), which names the domain; a document `unavailable`
    names (`trust_domain`) leaves that id unrecomputed, so D15 is unverifiable, never
    service-asserted (only the ledger may be named). A set `cotenants_of` does not
    prove whole (`complete` false: no recorded stop, so `b` falls back to the TD's `slot_close`
    or the export head; or a ledger prefix short of `b`) is unverifiable, never a pass, labelled
    "co-tenants up to <seq> (the sandbox's stop was not recorded)". With `--expect-cotenants
    FILE` (a JSON list of your own sandbox ids) every co-tenant, `before` and `during` alike,
    must be listed, else `fail`; without it, that they are your account's is
    `service_asserted`, except for a run or trial domain in a run's export, where R6 checks each
    against the runner's dispositions.

  **A TD in a Shared VM** (client 0.4.0): its D3 is the member quote's binding of the member
  session v1 (`quote_nonce` and `report_data` as for a v3 session; memberd's leaf, when carried,
  the boot key's leaf for that member), and this TD's session signed by the same boot key (its
  `issuer_spki_sha256` is the member session's), naming that member session's sha256 and its
  member's TEE, shape (machine type and vCPUs; the clocksource and MemTotal are each session's
  own readings, which the agent takes again at every slot's start), server, enrollment, release
  and measurement. D4-D11 are evaluated once
  on the member's evidence and reported for each of its TDs, `evaluated_on: member` in `--json`,
  their details ending "(checked once for its VM at <time>)". There is no quote per container.

  A TD admitted under another pin set than the exported one (a `pins-reload`) leaves D8, D10 and
  D11 unverifiable.

  **Member v2 and the gVisor runtime** (client 0.5.0). A member from image 1.22.0 on
  carries member session v2 (`chutes.sandbox-member-session.v2`: v1's keys plus `oci_runtime`,
  `{config_sha256, name, release}`, gVisor's release and measured runtime file, or runc with
  both null) and member record v2 (`member_open`, every `slot_open` and every `slot_prepare` name
  that runtime); D3 validates either member session version. A member v2 comes only in a bundle
  v4: a bundle v3 holding one, or a slot of one (a gVisor session, or a v4 session with member
  v2's control reserve), is refused before any check. A gVisor sandbox's session is v5
  with `sandbox_variant: "standard"`, the posture `sandbox-posture-gvisor-v1` and an
  `oci_runtime` block (systrap, host network, no overlay, `--oci-seccomp`, tmpfs masks, the
  runtime file, binaries and seccomp digests), its chain record v5 whose `begin` outcome carries
  `runtime_probe`; it comes in a bundle v4 and takes no OpenShell check. D10: the member
  session's runtime, and a sandbox session's runtime block, are the release provenance's signed
  `sandbox_oci_runtimes` entry (`check_member_oci_runtime`, `check_session_oci_runtime`), and the
  shared pin offers the runtime (its `oci_runtimes`, absent meaning runc only, may name gVisor only
  when the provenance signs it). D13: the gVisor posture, and a begin probe whose every value
  passes (the Sentry's seccomp mode 2, no-new-privileges, the slot's uid, cgroup and fenced
  netns; inside, seccomp mode 2, a refused `unshare -U`, every masked directory empty, the three
  `/proc` mask paths absent); its seccomp profile gave runc's verdict on 19 of 20 measured probes,
  `clone3` ENOSYS by design. A chain with no probe recorded leaves D13 unverifiable. D14: member
  record v2's runtime rule, and `cotenants_of` binds a gVisor sandbox only to a gVisor member of
  its release and runtime file and a runc sandbox only to a runc member. D15: the runtime of the
  TD and of every co-tenant, from the member session and each co-tenant's own signed
  `slot_open`. The line of a gVisor sandbox adds ", all under gVisor runsc <release>" after its
  co-tenants, and `--json` gives each TD's `container_runtime` and `container_runtime_release` and
  each co-tenant's `container_runtime`. A runc sandbox's line names no runtime. Client 0.4.8 and
  earlier do not verify a member v2 or a gVisor sandbox.

  **OS8 and the relay's answers before a read** (client 0.5.0; the OpenShell variant's hosted
  runs). OS8 holds every model call the agent TD's OpenShell let through
  to the relay to the runner's `relay_call` records. A request the relay answers before reading
  it leaves no `relay_call`: the run-wide 503, which only a request carrying no trial's token can
  meet (on a connection not yet tied to a trial, while more than 64 are untied), and the close at
  accept past 128 untied connections, or past 16 from one source address (one agent TD's),
  before any TLS handshake. The agent TD's OpenShell supervisor (v0.1.10) opens its relay
  connection, TCP and TLS, when the agent's CONNECT is allowed, before any request (measured: the
  handshake ends about 1.3 ms after the connect), so every CONNECT is an untied connection
  until its first request; a trial's own tools can hold at most 16 of its TD's untied connections,
  each for at most 30 s, which delays only that TD's new connections. A connection tied to its
  trial counts toward that trial's cap of 32, not toward these bounds: any request carrying the
  trial's token ties it, and an untied connection is closed 30 s after its accept, handshake
  included. A trial's new connection is
  untied until its first request, so it can meet the close at accept while those bounds are full
  (the per-source bound keeps one agent TD from filling the 128 for every trial); it never meets
  the 503. A token-free request is no call of any trial either way (it is recorded with no trial,
  or not at all). A connection closed at its accept fails the supervisor's CONNECT before any
  request, so OpenShell logs no request on it and OS8 has no call to name. Where the agent TD's
  OpenShell logged an allow for a request the relay answered unread (the run-wide 503), OS8 names
  that call and the export is not verified.

  **Checks resting on unsigned pins.** A check that compares the TD's evidence with a value of
  its pin entry passes only when D10 shows that entry signed by the release provenance. These
  are, for TDX, D6 (firmware policy and RTMR0 template), D7 (RTMR1-3) and D8 (shape, release,
  measurement). For SEV-SNP they are D4 (the pin's processor model chooses the ARK), D5 (guest
  policy, VMPL, TCB floor), D6, D7 and D8 (`verify.PIN_DEPENDENT`). When D10 is anything but
  `pass` (a bundle v1's own pins, no provenance key, another pin set, a failed provenance), such
  a check's `pass` or `service_asserted` becomes `unverifiable`, its detail ending with D10's
  result and reason, and it is carried as D10 is (for a bundle v1: not carried). A `fail` stays
  a `fail`. TDX D4 and D5 read no pin value and keep their result.
- **Per run.** R2: the chains and J1-J16 (the rules of the run specification's version: J1-J12,
  J13 and J14 from run spec v3, J15 and J16 from run spec v5) with the client's copy of the
  shared evaluator, the runner TD admitted on its own D1-D13 (never the API's verdict), the API's
  statements narrowing the result as before, and the departure rule (below). R3: the catalog
  statement under the environment's catalog key, for its environment and audience, in force at
  `spec.created_at`, with a sequence in range, its bytes the spec's `set.catalog_statement_sha256`;
  `catalog/sets.json` exactly the task list it signs (for a model run, also the spec's
  `set.catalog_sha256`); every trial's task in the spec's set of that signed list, with the
  images the spec pins for it (`tasks[].images.agent` and `.grader`, every spec task of that id)
  the signed entry's `image` and `grader_image`: the same repository and manifest digest, and a
  build pin with the entry's `build_record_sha256` for a build entry, an import pin for an import
  entry, no pin where the entry has none. For an OpenShell variant run (run spec v4's shape) the
  agent pin is compared with the entry's `openshell_image` instead of `image` (client
  0.8.1); a variant run of a task whose entry has none fails. A model run's spec binds that signed
  list, so a trial task outside it, or a listed one pinned to other images or to none, fails R3
  (the spec claims the signed list, so such a task contradicts it), and its detail names the
  tasks; the report states its `sequence`. A run planned
  from a candidate catalog (every hosted oracle run: the spec's `catalog_sha256` is null and
  `candidate_catalog_sha256` names the candidate, which no statement signs, and the spec pins the
  candidate's images for every task) takes the same path over the served task list its export
  carries, except that such a task leaves R3 unverifiable: a trial task that only the candidate
  lists (it is not in the signed list), or a listed one the candidate pins to images the signed
  entry does not name. The detail names the task (at most three, then a count) and the candidate
  catalog. With `--allow-incomplete`, the verified line names the tasks beside an accepted R3
  ("R3 (trial task new-task not in the signed set terminal-bench-2)"). A spec naming neither a
  task list nor a candidate catalog fails. **Online grading** (client 0.5.1): for a
  patch-transfer set, R3 also requires the spec's
  grader plan (`egress.plans.grader`, to which J5 binds every grader TD's own signed plan) to be
  the one the signed list gives each trial task (`plans.grader_plan` of `catalog.grader_entry`:
  the task's listed entry, else its excluded entry whose reason is `grading_needs_network`; the
  `none` plan without one or without `grading_network`, else `{setup: null, agent: {allow:
  grading_network.hosts}, grading: null}`; the field is `{label: "online_grading", hosts,
  reason}`). Model and oracle runs alike: an oracle run's grader hosts come from the signed list,
  never from its candidate or its request. A task whose plan is not that one fails R3, naming it
  and `grader_plan_mismatch` (a run mixing tasks of different grader plans names every task whose
  plan is not the spec's). An export without `grading_network` anywhere verifies exactly as
  before. The label is what the grader could reach: `grading_network` in `--json` (per
  patch-transfer trial: `{label, hosts, reason, plan_sha256, leaderboard_eligible,
  ineligible_reason}` built from known fields, the hosts the spec's grader plan reaches and its
  digest, the `reason` of the entry R3's statement check verified when it gives the plan, else
  null, never text from an unverified list, and the eligibility exception: `leaderboard_eligible`
  false with `ineligible_reason` `grading_host_can_serve_source` when a host is one of
  `plans.SOURCE_SERVING_HOSTS` or below one, else true and null; a signed entry, listed or excluded, whose
  `grading_network` the list's rules (`catalog.grading_network_entry_problem`) refuse fails R3;
  null for offline grading; `{}` for a run without patch transfer), "online grading:
  <host:ports, ...>" in the verified line and each trial's `--details` line ("online grading, not
  leaderboard-eligible (a grading host can serve the project's own later source): <host:ports,
  ...>" for such a trial, whose report's `leaderboard_eligible` is false); the hosts of every
  phase of a plan of another shape, so a label never reads offline for a grader that could reach
  a host. **A destination left unanswered** (client 0.8.13): the entry's `grading_unanswered`
  (`{address, port, reason}`, on a listed or an excluded entry, never beside `grading_network`)
  gives the plan `chutes.sandbox-egress-plan.v3`: the `none` plan with `unanswered: {address,
  port}`, one of the shared module's destinations. The same R3 rule holds the spec to it, J5 the
  grader TD, and a signed value the list's rules (`catalog.grading_unanswered_problem`) refuse
  fails R3. `--json` then carries `grading_unanswered`, per trial `{address, port, reason,
  packets}`: the `reason` of the entry R3 verified when it gives the plan, else null, and the
  packets the verified `egress_summary` records of the trial's grader TD count, null when they
  count none. **Storage class** (client 0.8.11): R3 also requires each trial task's `storage_class` in
  the spec to be the one the signed list's entry of the task gives, listed or excluded, whatever
  its reason (`catalog.storage_class_of`; none for a task without one), for model and oracle runs
  alike; another fails R3, naming the task and `storage_class_mismatch`. J5 then holds the
  `runtime` of every isolated TD of the task to it: runtime policy `scratch` for `"scratch"`, the
  policy the image's size selects without one, and none for a class the client does not know.
  **Security profile** (client 0.8.13): R3 holds each trial task's `security_profile` in the spec to
  the name the signed entry gives by the same rule (`catalog.security_profile_of`; another fails R3
  with `security_profile_mismatch`), J5 holds every agent TD of the task to the spec's, and D13 the
  TD's posture to the profile. The verified line names the profile and its tasks ("security profile
  chroot-v1 (task a, b)"), `--json` gives each such task's `{name, reason}` (`security_profiles`;
  the reason from the entry R3 verified, else null) and each such TD's profile
  (`tds[].security_profile`). The report of a run in the standard profile has neither key. In
  `traceme-v1` a process can be reported as ended while it still runs; its exec then has no exit
  code. R11, asked only of a run with a task in that profile, requires of each trial the API decided
  `completed` that the record its signed claim names is a completed read of a reward file
  (`reward.json` or `reward.txt`) in the trial's own sandbox, with the claim's path, sha256 and
  size, that no exec comes after it, and that the last exec before it ended by its own exit (an
  integer `exit_code`, whatever it is). A claim that names no such record fails R11; a trial whose
  signed claim the export lacks is unverifiable. That the exec was the verifier's rests on the
  runner build (R8). R4: J12 recomputed (`tee_type` allowed by `tee_requested`, every TD's session
  on it). R5 with `--client-nonce`: the spec and the signed manifest carry the nonce. R6 (client
  0.4.0): J14 recomputed offline by the shared evaluator over the export's bytes, the members'
  ledgers included (run spec v3: its signed `boundary` passes R9, R10 and R13; the runner TD is
  isolated; every agent and grader TD runs the spec's boundary; every co-tenant of each shared TD,
  predecessors and quarantined slots included, is a TD of this run, of its trial in trial scope,
  named by the runner's dispositions); an unproven J14 is unverifiable; `not_applicable` before
  run spec v3, while a run spec v3 whose cross-check has no applicable J14 fails R6. R2 also
  covers J14 (a failing J14 is a failing rule), and J13 (client 0.4.5: the shared module's
  attested-model-call rule, rows only for run spec v3 model runs). R7 (client 0.4.5,
  `chutes_sandboxes.e2ee.recheck`), below. R8 with `--runner-digest` (repeatable): the runner
  build. The service chooses a run's runner image (only its
  own allow-list restricts it), the genuine guest signs a runner session naming it, and R2 and
  R7 are checks of what that build recorded, so a runner build of the service's own could record
  a self-consistent run. Every verified run line therefore names the build from the runner
  session's `task_image`, "runner build <repository>@<manifest digest> (build record <sha256>)",
  then "not pinned by you" or "pinned by you". With `--runner-digest sha256:<hex>` the relying
  party names the image manifest digests it accepts (from the operator's publication, section 5
  step 1, or its own review of the build record): R8 passes when the runner session's
  `manifest_digest` is one of them and fails otherwise, and the run is not verified ("the run's
  runner build ... is none of the N you accept"). Without the option there is no R8 and the
  verdict is unchanged. The session R8 reads is the one the runner TD's D1-D15 are made on.
  **Per sandbox:** R0, R1 and D1-D15 for its one TD; `--runner-digest` with a sandbox's export
  is a usage error.
- **R7: attested model calls** (client 0.4.5). A Chutes TEE model run's calls re-checked offline from the verified runner records
  and the export's bodies, with the package's own checks (`chutes_sandboxes.e2ee`), beside J13:
  - **the model list:** the run's completed run-level `models` call, the model's entry
    (`confidential_compute` true or an id ending in `-TEE`) and its `chute_id`;
  - **the measurement list, as recorded:** the one completed run-level GET of
    https://api.chutes.ai/servers/tee/measurements that `run_limits.model_attestation` names,
    whose answer has the digest and size it names, parsed with Chutes' row shape;
  - **every instance the runner passed** (each `pass` verdict of an evidence outcome), I1-I7 by
    `checks.verify_instance`: I1 the listing the verdict names (a completed listing of the
    model's chute before the verdict); I2 the evidence call at its fixed URL under the nonce
    derived from the runner session and the chute (or the instance); **I3** Intel's DCAP by
    chutes-attest's offline verifier, the shared TDX policy, over the collateral document
    `e2ee.collateral.assemble` rebuilds from the verdict's recorded Intel PCS answers and their
    issuer chains (the four answers, each HTTP 200 with its kind's issuer chain header; the
    digest the verdict records must be the rebuilt document's), judged at the verdict's recorded
    time, after D4's signer rule on the rebuilt document (the TCB Info and the QE Identity each
    under Intel's TCB signing certificate and the pinned root; the runner VM's own I3 applies
    the same rule once its image carries this client); I4 and I5 (the key binding, the
    certificate's key hash and its RSA signature over the
    signed attested body); I6 against the recorded list; **I7** nv-attest's whole appraisal of
    NVIDIA's recorded answer (the recorded request must be exactly these GPUs' evidence under the
    nonce their reports carry: REPORTDATA[0:32], or `n` for VM image 1.6.0's bound evidence,
    whose NVSwitch evidence must name no switch) under the recorded key set at the answer's
    recorded time, every token up to
    a pinned NRAS intermediate, in the claims version the GPUs' own signed reports are judged in
    (below), with the rule for the GPUs' architecture (`ppcie-per-gpu` for
    Hopper, `nvle` for Blackwell, any other refused) and the matched row's GPU count; then the
    verdict's recorded key digest, quote digest, TCB status, collateral dates,
    measurement, GPU count and GPU verdict against the recomputation (a GPU policy other than
    this client's is named, not failed: the client appraises under its own);

    **GPU report layouts** (client 0.8.11). Newer NVIDIA drivers write part of a GPU's signed
    report in a new layout, which NVIDIA's service judges only in its claims version 4.0. The
    signed bytes say which layout a report has (the new one's data begins `NVDAOD`), never a driver
    version, and each layout has one claims version: 3.0 for the earlier one, and 4.0
    for the new one. I7 and J13 require it of the recorded request, NVIDIA's tokens and the
    recorded verdict (`gpu.claims_version`). In 4.0 every condition of 3.0 holds, and on every GPU
    also: its token names 4.0; the revocation answers behind its certificates are signed and fresh;
    and NVIDIA lists no signed value below its minimum. I7's detail names four refusals:
    `gpu_layout_unknown` (a layout version this client does not read), `gpu_layout_mixed` (GPUs of
    one instance with different layouts), `gpu_below_minimum`, and NVIDIA's error 4024 (a report
    that NVIDIA wants asked in a newer claims version than its layout's). The runner VM refuses the
    first two without asking NVIDIA. The last two are added to the refusal that NVIDIA's own
    verdict gives, from GPU tokens whose signatures verify. When only a revocation answer is unconfirmed the runner VM has
    no verdict: the instance is `unavailable` for that run, as after an error of NVIDIA's service;
    an export whose runner passed such an instance fails R7. Clients before 0.8.11 refuse the
    new layout and the export of a run that used it;
  - **every chat call:** encrypted at Chutes' invoke URL to the model's chute, to an instance
    passed before the call, under its verified key; a completed one decrypted (`aead` `ok`), its
    recorded model the run's, and its stored reply a `chat.completion` naming the model list's
    `id` (I8).

  `pass`; `fail` for any check or recorded field that does not recompute, a plaintext chat
  call, or a call to an instance not passed before it; `unverifiable` for a body the export does
  not carry or collateral Intel's verifier cannot judge at the recorded time; `not_applicable`
  for a run spec before v3, a run without a model, an OpenRouter model, a Chutes model the
  recorded list does not mark TEE, or a run that made no model call. R7 judges at the recorded
  times; `--at` does not move it. Without the verify extra (PyJWT for NVIDIA's tokens, from
  0.4.5) an export whose R7 must re-check an instance is an input error.
  `--online-measurements` fetches Chutes' list today and reports, for each row the run's
  instances matched, "still published" or "no longer published (may be retired)";
  `--online-gpu` posts each re-checked instance's recorded request to NRAS again and appraises
  today's answer under today's key set. Both are online, only when asked, labelled as today's
  state ("not proof for the run's time"), and never change the verdict or the exit status.
- **The service's decisions.** As in 0.3.8, the line counts each trial by the class the runner
  signed: a downgrade is counted ("API downgraded N"), an upgrade is not verified, and a decision
  for a trial the runner never opened is not verified. Rule 3a's `agent_timeout` upgrade is
  re-derived with the shared module's `agent_timeout_cut`: the claim bound to the signed
  result is rule 3a's, the trial has one agent sandbox and no deadline cut, the cut holds over the
  verified runner records, every `agent_timeout` detail the service states names that cut, and the
  reward it states is the claim's own. Then it verifies and is counted ("API upgraded N
  (agent_timeout, re-derived)"); otherwise the line says which condition fails. A reward follows
  the same rule: outside rule 3a the service changes only the
  class, so a reward it states (`reward_micros` of `result.json` or of its published `result`;
  null states none) must be the one the runner signed. Where it states the signed class, or
  `failed` over it, with another reward, a lower one is a downgrade, counted as above, and a
  higher one, or one that is not an integer, is an upgrade and not verified; the line names both
  ("the API decided completed with reward 2, the runner signed completed with reward 1"). Where
  the runner signed no reward (a trial it does not score), zero is the lower one. From client
  0.4.8 each entry of a rewards map the service states there (`rewards_micros`; its published
  `result` carries the claim's own) is compared the same way with that entry of the claim bound
  to the signed result, the runner's signed map of every reward its verdict parsed: an entry the
  claim lacks counts as none signed, a map that is not an object is an upgrade, the line names
  the entry ("the API decided completed with rewards_micros["reward"] 2000000, the runner signed
  completed with rewards_micros["reward"] 1000000"), and rule 3a's upgrade re-derives only when
  every entry it states is the claim's own. Clients up to 0.4.7 compare `reward_micros` only, so
  for them a raised map entry beside the signed `reward_micros` went unnoticed.
- **Verified** means every check (R0-R8, D1-D15) `pass`, `service_asserted` or
  `not_applicable`. `unverifiable`
  is accepted with
  `--allow-incomplete`, and in a bundle v1 the caller accepted (`--accept-bundle-v1`) for what
  its format cannot carry: D6's RTMR0 half, D10,
  D11, D13 and R3 (no firmware binary, provenance, release statement, isolation record or catalog
  statement), and D7 and D8, which rest on the bundle's own unsigned pins. The line names both
  groups, and D15 when only those leave it unverifiable (a TD whose quote the bundle carries). A
  bundle v1 holding a v3 or v4 session, a bundle v2 holding a v4 session, and a bundle v3
  holding a v5 session or a member v2, are refused; a bundle v3's `bundle.json` must state the boundaries and
  members it carries, and carry no member none of its TDs ran in.
- **Output.** One line, `verified: <kind> <id> (environment <env>[, custom keys]; <TEEs>;
  <boundary>[; <nonce>]): <n> checks pass (<k> service-asserted)...`, or `not verified: <kind>
  <id> (environment <env>[, custom keys]): <reasons>`. From client 0.4.0 the boundary is in every
  verified line: for a sandbox `Isolated VM`, or
  ``Shared VM (trust domain `<name>`): N other sandboxes ran in its VM before or during its
  life`` (a run or trial domain: ``Shared VM per trial (trust domain `<id>...`)``), and then the
  sentence "This sandbox shared one VM with other sandboxes of its trust domain: N others ran in
  that VM before or during its life. If any of them escaped its container, it could reach all of
  them, including later ones; the VM's attestation shows what booted, not that no escape
  happened." Every verified Shared VM line carries it: with "an unknown number of others" when
  no co-tenant set is established (the member or its ledger not exported, accepted by
  `--allow-incomplete`). For a run the boundary is `Isolated VM`, or `Shared VM per trial` (or
  `per run`) with `grader shared a VM with the agent, not for leaderboard claims`. From client
  0.4.5 a run spec v3 model run's line says `no J1-J14 rule fails` (an oracle run's keeps
  `J1-J12 or J14`), and every run naming a model says `model calls: E2EE · attested TEE instance
  (R7: <what was re-checked>)`, `model calls: not attested (<OpenRouter | a Chutes model without
  confidential compute | a run spec before v3>)` or `model calls: none made`. After the check
  counts, every verified run line names the runner build (R8): "runner build
  <repository>@<manifest digest> (build record <sha256>), not pinned by you", or "pinned by
  you" with `--runner-digest`; `--json` gives it as `runner_build`, with the digests given under
  `trust.runner_digests`. `--details`
  adds 0.3.8's lines, the run's signed boundary (its scope, slot class and whether the caller
  opted in to the grader sharing a VM with the agent, `agent_grader_opt_in`) and agent, each
  shared TD's member, co-tenants (relation, role, slot status, image) and that sentence, and
  every check. `--json`
  prints `chutes.sandbox-verify-report.v1` (checks, transcripts, the cross-check, flags, the
  trust inputs by digest and the disclosure mapping; no schema is published for it); from 0.4.0
  it adds `boundaries`, `members`, per TD `tds.<id>` (`boundary`, `member_id`,
  `trust_domain {id, kind, name}`, `cotenants [{sandbox_id, role,
  image_manifest_digest, open_seq, close_seq, status, relation}]`, `cotenant_set {a, b,
  b_source, complete, incomplete}`), each check's `evaluated_on` and, for a run,
  `leaderboard_eligible` (false in every shared_vm run), `run_boundary` (the run spec's signed
  `boundary`; `{"mode": "isolated"}` before run spec v3) and `agent`; from 0.4.5,
  `model_attestation` (R7's result and reason, the measurement list as recorded, each re-checked
  instance with its checks, mismatches and notes, each chat call, and the failing and unproven
  lines) and `online` (what `--online-measurements` and `--online-gpu` found, with `trust.online`
  true). `--details` adds R7's lines (the list, each instance's checks, TCB status, collateral
  document and dates, measurement, NVIDIA's verdict with the GPU rule's sentence (what it checked
  and what it did not), each chat call). Every printed string from the export is escaped.
- **Exit status.** 0 verified; 1 not verified (R0 included); 2 a usage or input error (a file
  that cannot be read; not an evidence export, which includes a `bundle.json` that is not JSON,
  not an object, or of a schema other than bundle v1, v2 and v3, so a later bundle version asks
  for a later client; an unknown environment without key files; `--client-nonce` with a
  sandbox's export, where R5 does not apply; an `--expect-cotenants` file that is not a JSON list
  of sandbox ids; the verify extra missing for an export with a quote, or, from 0.4.5, for an
  export whose R7 must re-check an instance).
- **Read as tar.** The reader takes ustar headers and the pax extended headers chutes-api writes
  for names that do not fit them (`firmware/<uefi_sha384>.binarypb` has a 105-byte basename), and judges each member by its name after the pax header.
- **What has run for real.** The bundle v1 path verified a real export of the development stack,
  a run on TDX (real Intel DCAP). Bundle v2 (both kinds) and SEV-SNP
  verification first ran on synthetic fixtures. Their per-check code ran on real
  vectors (GCP Milan reports and chains, AMD KDS's Genoa chain and CRL, a GCE vTPM quote and event
  logs, Google's endorsements). On the retired development stack (client wheel `984d9ecf…`), the
  first real bundle v2 exports were checked: a TDX and an SEV-SNP sandbox export verified under
  `--environment sandbox-dev`; the two run exports, both of oracle runs, failed R3 only, because
  0.3.9 compared `catalog/sets.json` with the spec's null `catalog_sha256` and the export carried
  no task list. The R3 path above is unit-tested; those run exports still fail it (no task list).
  On 2026-11-01 client 0.3.10 verified the vms stack's real bundle v2 exports under the default
  trust: a sandbox and runs of each TEE, R3 included.
- **Bundle v3 and Shared VMs** (client 0.4.0) first ran on synthetic fixtures: sandbox
  bundles of each TEE with a console sandbox in an Isolated VM and one in a Shared VM (its member
  ledger with a predecessor, a quarantined slot, a concurrent and a later slot), tampered copies,
  the J14 run views over run spec v3 on both TEEs, and the shared golden run GT-02 converted to a
  shared trial-scope run (`tests/unit/test_verify_shared.py`). The vms stack has exported bundle v3
  since 2026-11-08, when client 0.4.4 verified its Shared VM sandbox exports of both TEEs.
- **R7** (client 0.4.5) first ran on a synthetic export (`tests/unit/test_verify_e2ee.py`:
  the shared golden run GT-02 with its Chutes TEE model kept and the runner VM's records,
  honest, then with parts of what the runner records tampered, missing or out of date), and
  its instance checks on real evidence recorded from Chutes TEE model instances: Intel's real
  DCAP over collateral rebuilt from Intel PCS answers by `e2ee.collateral.assemble`, and
  NVIDIA's real answers. Live exports have carried attested
  calls since the hosted Kimi K3 TEE runs of 2026-11-13 and 2026-11-14, and R7 and J13 passed on
  each of them (client 0.4.6).
- **Client 0.3.8** verifies v1/v2 exports only: bundle `chutes.sandbox-evidence-bundle.v1` holding
  v1 and v2 sessions, its chains and J1-J11, not the TEE evidence. Its copy of the shared module
  has no v3 validators and its reader refuses bundle v2, so it never prints a verdict for a
  bundle v2 export.

## 8. What a batch proves

A batch (INTEGRATE.md section 15) is a queue of ordinary hosted runs. The API serves its manifest,
`chutes.sandbox-batch-manifest.v1`, beside each run's export: the batch's descriptor
(`chutes.sandbox-batch.v1`: the selection with its catalog pin, the catalog statement's sha256,
the resolved tasks' sha256 and count, the run settings, the re-run rule and the caller's
`client_nonce`), the resolved tasks, every run of the batch by index with its kind (`first`,
`rerun`, `resubmit`), tasks, state and export sha256, and the API's per-task results. The
manifest itself is unsigned.

What binds it: each run's `client_nonce` is the sha256 of the text
`chutes.sandbox-batch-child.v1`, a new line, the descriptor's sha256, a new line and the run's
index. The run spec carries `client_nonce` and the runner TD's signed session binds the spec's
sha256, and the spec also names the signed task list and the catalog statement. So for every run
that started, the batch's selection, catalog, settings and the run's place in the batch are in data
its runner TD signed.

The descriptor names the batch by an id the API draws at random when it creates the batch, so
no run can carry a child's `client_nonce` before the batch exists. The API stores every child
nonce the batch can use at creation and refuses a single run (`POST /v1/runs`) that carries one.

`python -m chutes_sandboxes.verify_batch` gives each run a verdict, then checks the batch. A run
is `verified`, `lost`, `not_started` or `not_verified`, and a `not_verified` run fails the batch.

- A run is `lost` when its runner chain verifies up to where it ends, with no signed close. Every
  record's signature, the nonce (R5), the catalog (R3), every TD check other than D12 and its
  signed spec (B3) must still pass. Its cross-check fails as a matter of course, since a cut
  chain breaks its rules. No decision of the API may be better than what the runner signed.
- A run is `not_started` when its export has no runner TD and no trial.
- Either verdict also needs the manifest's word: no stored export, and the run state `failed`
  (or, for `not_started`, `cancelled`).
- Every export must be the one whose sha256 the manifest gives, when it gives one. The API
  stores an export only for a run whose runner chain is complete, so such a run is never `lost`
  or `not_started`.
- A `lost` run's tasks count as not resolved, a lower bound.

- **B1** the descriptor's form and sha256; the selection, resolved again from a verified run's
  `catalog/sets.json` (whose sha256 is the pin and whose statement that run's R3 verified at the
  pinned sequence), is the manifest's task list;
- **B2** the runs are indices 0 to n-1 with no gap, the runs created are a prefix, every created
  run's export is present and no other, and none is `not_verified`; that a run never started or
  lost its runner rests on the API's record;
- **B3** each started run's signed spec carries its `client_nonce`, its tasks, the set and the
  descriptor's settings, and its pin's catalog statement and task list (the descriptor's, or a
  re-pin the manifest lists from that run on); runs on different runner builds are reported, not
  failed;
- **B4** every run's tasks are in the selection, each task in one `first` run, a `resubmit` only
  after a run where no signed `trial_open` opened the task, at most one `rerun`;
- **B5** each `rerun` follows a trial the batch's rule re-runs, read from what the runner signed
  only: its `trial_result`, the claim that result binds and its verified records
  (`chutes_sandboxes.batch_rules`, the rule the API applies, byte for byte), never the API's
  `result.json`; a trial the runner opened and never finished is a runner loss, which the rule
  re-runs once. The rule is the descriptor's own (`one_rerun_v1`, `one_rerun_v2` or `none`), so
  a batch is always checked under the rule its runs' nonces bind;
- **B6** each task's scored trial (the last one it has) and the score over the whole selection, and
  the API's per-task results equal them, except for tasks a lost run scores. Each trial scores as
  the runner signed it. The API's decision counts only where the run check accepts it: a
  downgrade (`failed` over a signed `completed`, or a lower reward), or a rule 3a upgrade
  re-derived from the signed records. A runner loss scores only for a trial with no signed
  result, or in a lost run;
- **B7** the label (isolated standard runs leaderboard eligible; shared VMs and the OpenShell
  variant not counted for leaderboard claims; an oracle batch reference solutions, not a model
  score): each run's signed boundary against the settings' label. A leaderboard-eligible batch
  with a task graded through a host that can serve the project's own later source is labelled
  not counted for leaderboard claims, as a shared_vm batch is;
- **B8** with `--client-nonce`, the descriptor carries yours.

Each task's outcome carries the online-grading label of the trial that scored it
(`grading_network` in `--json`'s `outcomes`: the run check's label, `{label, hosts, reason,
plan_sha256, leaderboard_eligible, ineligible_reason}`, whose hosts that run's R3 checked against
the signed task list, or null for offline grading or a task no run scored) and its
`leaderboard_eligible` (false when the label is), and the text names each label's tasks in a
note. Such a task's grade could depend on those third-party hosts at grading time: the label says
so, it does not change the score.

What it does not prove: which runs make up the batch and that each index ran once rest on the
manifest, the API's record, with the same trust as the run list of any report. A manifest you
did not fetch from the API yourself proves neither. So do a re-pin, that a run never started, and
that a lost run's chain ended where its runner was lost rather than being cut short. A run
missing from the middle shows, because its index is missing and the runs after it carry their
own indices in signed data. A batch proves nothing about other batches its owner ran: an account
can run the same selection as several batches, each with its own id and nonces, and show only
the best. Every trial's own evidence is its run's, with everything section 6 says a run's bundle
does not prove.
