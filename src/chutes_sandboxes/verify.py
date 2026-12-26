"""Verify a hosted run's or a sandbox's evidence export offline (client 0.4.0 adds the trust
boundary).

    python -m chutes_sandboxes.verify EXPORT [--environment vms]
        [--provenance-key PEM]... [--catalog-key PEM]... [--receipt-key PEM]...
        [--client-nonce NONCE] [--at RFC3339] [--expect-cotenants FILE] [--allow-incomplete]
        [--runner-digest sha256:HEX]... [--min-release-sequence N] [--admitted-after RFC3339]
        [--accept-bundle-v1] [--online-measurements] [--online-gpu] [--details | --json]

EXPORT is the tar file ``GET /v1/runs/{id}/evidence`` or ``GET /v1/sandboxes/{id}/evidence``
returns: ``chutes.sandbox-evidence-bundle.v3`` (v4 sessions, with the shared VMs its TDs ran in),
``chutes.sandbox-evidence-bundle.v2`` (kind ``run`` or ``sandbox``), or a run's
``chutes.sandbox-evidence-bundle.v1``, the earliest export format. ``verify_bundle`` checks it and
the command prints one line, ``verified: ...`` or ``not verified: ...``, which always names the
trust environment and, when verified, the boundary: "Isolated VM", or "Shared VM (trust domain
`<name>`): N other sandboxes ran in its VM before or during its life" followed by the shared-VM
sentence ("This sandbox shared one VM with other sandboxes of its trust domain: ..."); for a run,
"Isolated VM" or "Shared VM per trial" / "per run" with "grader shared a VM with the agent, not
for leaderboard claims". Every printed line has its non-printable characters escaped
(``\\x1b``), so the export's own strings cannot rewrite or hide what the terminal shows.

**Trust is the caller's**. ``--environment`` names the built-in trust set:
``vms``, the production/site set and the default. Another name is taken only with key files, and
with them it fully verifies a bundle v1 only (with ``--accept-bundle-v1``): a release statement
(D11) and a catalog statement (R3) must name a built-in environment, so neither passes under
another name. Key files replace that environment's keys of a kind: ``--provenance-key`` (the
release provenance key, D10), ``--catalog-key`` (the catalog publisher key, R3) and
``--receipt-key`` (a sandbox release key, D11), each repeatable; the line then says
``custom keys``. The bundle's ``environment`` is a
claim (R0), never a key selector. The TEE roots are chutes-attest's pins (the ``verify`` extra).
From client 0.3.10 the ``vms`` set carries the site's public halves (``trust.roots``), so a
``vms`` bundle verifies under the default trust with no key files. The retired development stack
(``sandbox-dev``) has no built-in trust set (client 0.8.0): its bundles fail R0 under the default.
Client 0.3.9 carried no ``vms`` key: there every bundle checked under the default trust was not
verified unless the caller passed the keys as files.

**Per bundle.** R0: ``bundle.json``'s ``environment`` is the chosen one (a bundle v1 is
``sandbox-dev``'s, the retired development stack's); on a mismatch nothing else is reported as
passing, and a bundle v1 under the default trust says that the client no longer verifies the
development stack's bundles. R1: every member equals its
``bundle.json`` entry, and each TD's collateral documents (their endorsements restored from
``firmware/``) hash to the digest its ``collateral.json`` names.

**A bundle v1 is the caller's choice** (``--accept-bundle-v1``). Its pins are its own, signed by
nothing, and its format cannot carry what D6's RTMR0 half, D10, D11, D13 and R3 read, so a
self-made bundle with pins of its own can pass every check it does carry. The export's schema
must not choose those weaker rules: without the option a bundle v1 that passes R0 is not
verified, nothing after R0 is checked, and the line says why and names the option. With it the
bundle is checked as below.

**Per TD** (D1-D15; ``chutes_sandboxes.trust``): D1 the session (its schema, the boot-key
signature, the issuer SPKI); D2 the serving leaf; D3 the quote's (TDX) or report's and vTPM
quote's (SEV-SNP) binding of this session; D4 the hardware signature (Intel DCAP; the AMD chain to
the pinned ARK and its CRL); D5 the TEE policy; D6 Google's firmware endorsement (TDX: MRTD, the
binary and RTMR0 over its CFV; SEV-SNP: MEASUREMENT under the vCPU count and PCR0), the build at
or above the firmware floor (``trust.gce.Floor``, client 0.6.0: the client's code floor, and the
export's merged ``firmware/index.json`` floor for a build sandbox-api admitted automatically,
``firmware_floor``); D7 the image
(RTMR1-3; the GCE vTPM quote and PCR4/7/8/9); D8 the platform (TEE, shape, release and
measurement of the pin set; SEV-SNP Secure Boot); D9 the instance identity (service-asserted
where it rests on the enrollment binding); D10 the pin entry equals its release's provenance row,
signed by the provenance key; D11 the sandbox release statement, signed by a sandbox release key,
binds the release, its provenance and the pin set, and was in force at the TD's admission; D12
the chain (``check_any_bundle``); D13 the v3 or v4 ``open`` record's isolation self-check and the
container's signed posture (exactly its profile's, **Security profile** below); D14 the member
ledger; D15 the boundary. Each is ``pass``, ``fail``, ``unverifiable``,
``service_asserted`` or (D14 and R6) ``not_applicable``.

**Shared VMs**. A TD whose v4 session states a ``shared_vm``
boundary ran in a member VM that bundle v3 carries under ``members/<member_id>/``. Its D3 is the
member quote's binding of the member session v1 (``ss.quote_nonce`` and ``ss.report_data``, as for
a v3 session; the member session validates and verifies under the VM's boot key, and memberd's
leaf, when carried, is that key's for the member), and this TD's session signed by the same boot
key, naming that member session's sha256 and the member's TEE, shape (machine type and vCPUs;
its clocksource and MemTotal are its own readings), server, release and measurement. Its own
D2 is judged at its admission: sandbox-api's verdict ``verified_at``, else the verifier's
clock. D4-D11 are evaluated once on the member's evidence and reported for each of its
TDs with ``evaluated_on: member`` and "(checked once for its VM at <time>)". D13 adds the member
ledger's signed ``member_open`` (KSM off, and from client 0.4.3 its lower-layer mode,
``idmapped_shared`` or ``per_slot_copy``: a ``member_open`` without one of them does not verify). D14: ``ss.check_member_ledger`` is not invalid, and the
ledger binds this TD (``ss.cotenants_of``: one ``slot_open`` of this session, chained on its
``ledger_head_at_start``, with its slot, CPU group and ``cotenants_at_start``); a ledger prefix
that stops before the TD's slot, or one ``unavailable`` names (``member_ledger``), is unverifiable;
``not_applicable`` for an Isolated VM. D15, every TD: the session's boundary mode is the class of
the shape its pin names, the shape the measurement identifies (SEV-SNP: the vCPU count the signed
provenance row carries; TDX: RTMR0's platform profile, ``tdx-<machine>[-pd1]`` and its ACPI host
variants); unverifiable while any of D3, D4, D6 and D8 does not pass (a genuine quote binding
the session, or its VM's, must measure that shape). For a shared TD, D15 reports its co-tenant
set: every sandbox whose ``slot_open`` seq is at most b's (the ledger head its ``cotenancy``
record read after its container was killed), predecessors that closed before it opened and
quarantined (``teardown_failed``) slots included, each ``before`` or ``during`` its life, all of
one trust domain; the bundle's ``trust_domain.json`` must recompute to that domain's id, and
gives its name (one ``unavailable`` names, ``trust_domain``, leaves D15 unverifiable). A set
``cotenants_of`` does not prove whole (``complete`` false: the stop was not recorded, b falling
back to the TD's ``slot_close`` or the export head, or the ledger prefix stops before b) is
unverifiable, never a pass ("co-tenants up to <seq> (the sandbox's stop was not recorded)").
``--expect-cotenants FILE`` (a JSON list of your own sandbox ids) requires every co-tenant to be
listed, else D15 fails; without it, that the co-tenants are your account's is service-asserted,
except for a run or trial domain in a run's export, which R6 checks. Every verified Shared VM
line carries the shared-VM sentence, with "an unknown number of others" when no co-tenant set is
established (accepted by ``--allow-incomplete``).

**D11's instants** (a release statement's expiry refuses only new member creation). The
statement is judged at the TD's own instant, its admission (the quote's ``fetched_at``,
sandbox-api's statement; ``--at`` does not move it), and at the verifier's clock: admitted at or
after ``expires_at`` fails; admitted before ``issued_at`` (the export carries a later re-signing,
not the statement in force then) is unverifiable; no admission time is unverifiable;
``issued_at`` after the verifier's clock fails; expiry by the verifier's clock is reported, not
failed. ``--json`` gives each TD's statement (``release_statements``: sequence, key, issued_at,
expires_at, the admission, expired by this clock).

**Your floors** (off by default). The admission is sandbox-api's statement and a release
statement stays valid for its whole lifetime, so an export can show an old release, with the
collateral saved then, at an admission it states inside that statement's lifetime. Two floors let
the caller refuse that, both in D11. ``--min-release-sequence N``: a TD whose verified release
statement has a sequence below N fails (the sequence counts per environment and TEE, and an
export's TDs are of one TEE). ``--admitted-after RFC3339``: a TD whose stated admission
(the instant D11 judges at: its quote's ``fetched_at``; for a TD in a Shared VM, its VM's) is
before that instant fails, so the certificates, CRLs, collateral and statement it is judged with
must be valid no earlier than the caller accepts. A floor that cannot be checked (no admission
time stated; a bundle v1, which carries no statement, under a sequence floor) leaves D11
unverifiable, not excused as a format gap.

**D10's and D11's directory** (each TD's release evidence is the statement in
force at its admission). D10 reads ``provenance.json`` and ``provenance.sig`` from the directory
whose ``statement.json`` D11 verifies (``release_directory``): ``release/<release_id>/`` when it
holds one (the release's TDs took one statement). Otherwise the release's TDs took several (a
re-signing between their admissions, or a TDX and an SEV-SNP release sharing the id), each at
``release/<release_id>/<tee_type>/<sequence>/``: of those under the TD's TEE whose payload,
decoded for this choice only, names that sequence, TEE and release and was in force at the TD's
admission (``issued_at <= admission < expires_at``), the highest sequence. The path only locates a
statement: one whose payload names another sequence, TEE or release fails D11. None in force:
D10 and D11 are unverifiable when ``unavailable`` names the release
(``statement_not_in_force_at_admission``), failed otherwise; keyed statements and no admission
time: D11 is unverifiable.

**Unsigned pins.** A check that compares the TD's evidence with a value of its pin entry
(``PIN_DEPENDENT``: TDX D6, D7 and D8; SEV-SNP D4, whose ARK the pin's processor model chooses,
D5, D6, D7 and D8) passes only when D10 shows that entry signed. When D10 is not ``pass`` (a
bundle v1's own pins, no provenance key, a TD admitted under another pin set, a failed
provenance), such a check's ``pass`` or ``service_asserted`` is ``unverifiable``, its detail
naming D10's result and reason, carried as D10 is. TDX D4 and D5 read no pin value.

**Per run.** R2: the chains and J1-J12 (and J13 and J14 for run spec v3; J15 and J16 for run
spec v5) with this package's copy of the shared evaluator (``chutes_sandboxes.evidence``), the
runner TD admitted on its own D1-D15 (never the API's verdict), and each trial's class as the
runner signed it (below). A separate verifier's trial (``separate_verifier``) passes J16 only
when its grader TD, a TD of the run checked like every other, received exactly the artifact
bytes its agent TD's downloads carry, and its verdict is read from that grader; a Harbor trial
scored ``completed`` on a reward of exactly -1 (the verifier's failure value) fails R2. In-run
re-runs (shared module revision 6): a single run whose spec signs ``trial_rerun_rule``
``in_run_provider_v1`` may hold up to 5 attempts of a task (3 provider re-runs and 1 latency
re-run); J10 holds every attempt n >= 2 to its earlier attempts (each once, attempt n-1's signed
result before attempt n opens, each earlier claim bound to its result, and the shared re-run
decision over those claims and the verified runner records allowing it), and a second trial of
one task and attempt fails J10; J8 holds the runner session's egress plan to the plan its spec
names (one provider's, or both for a QA run judged on the other provider). A task's final attempt
(``--json`` ``final_attempts``) is its highest finished attempt under the rule, else attempt 1
unless it is ``platform_fault``; an attempt finished with a signed result, or with a run-deadline
cut established from the verified runner records (a ``platform_fault``, as the service counts
it). The details mark a superseded attempt, and one that did not finish. R3:
the catalog statement
(``catalog/sets.statement.json``) verifies under the environment's catalog key for its environment
and audience, ``issued_at <= spec.created_at < expires_at``, with a sequence in range; its bytes
are the spec's ``set.catalog_statement_sha256``; ``catalog/sets.json`` is exactly the task list it
signs (and, for a model run, the spec's ``set.catalog_sha256``); every trial's task is in the
spec's set of that signed list; and every spec task of a trial task's id pins the signed entry's
``image`` as its agent image (an OpenShell variant run's, and one's in installed-CLI root mode:
its ``openshell_image``) and its
``grader_image`` as its grader image (the same repository
and manifest digest; for a build entry a build pin with its record sha, for an import entry an
import pin; no pin where the entry has no image). A model run's spec binds that signed list, so a
trial task outside it, or a listed one pinned to other images or to none, fails R3, naming the
tasks; the line's report states its ``sequence``. An oracle run is planned from a candidate
catalog: its spec's ``catalog_sha256`` is null and ``candidate_catalog_sha256`` names the
candidate, which nothing signs, its spec pins the candidate's images, and its export carries the
served task list the statement signs. It takes the same path, except
that such a task (one outside the signed list, which only its candidate catalog lists, or a
listed one on images the signed entry does not name) leaves R3 unverifiable, naming the task and
why. A spec naming neither fails. **Online grading** (client 0.5.1):
for a patch-transfer set, R3 also requires the spec's grader plan (``egress.plans.grader``, to which
J5 binds every grader TD's own) to be the one the signed list gives each trial task
(``plans.grader_plan`` of ``catalog.grader_entry``: its listed entry, else its excluded entry whose
reason is ``grading_needs_network``; the ``none`` plan without one, or for an entry without
``grading_network``). Model and oracle runs alike (grader hosts
come only from the signed list, never from the caller or the candidate): a task whose plan is not
that one fails R3 (``grader_plan_mismatch``). For a separate verifier's set the grader plan is
the hosted one for the spec's R (``plans.hosted_plan``), and another fails R3 the same way. A
signed entry, listed or excluded, whose
``grading_network`` the list's own rules refuse fails R3. **Storage class** (client 0.8.11): each
trial task's ``storage_class`` in the spec must be the one the signed list's entry of the task
gives (``catalog.storage_class_of``, listed or excluded; none for a task without one), for model
and oracle runs alike, else R3 fails (``storage_class_mismatch``); J5 (R2) holds every isolated
TD of the task to it. **Security profile** (client 0.8.13): a workload container runs in the
standard profile, or an agent sandbox in the named one its task's signed entry gives
(``catalog.security_profile_of``). R3 holds the spec's ``security_profile`` to that entry as it
does the storage class (``security_profile_mismatch``), J5 (R2) each agent TD's session to the
spec's, and D13 the session's capabilities and seccomp digest to exactly the profile's, the
standard one's included (``ss.posture_problem``). The verified line names the profile and its
tasks, ``--json`` each such task's ``{name, reason}`` (``security_profiles``; the reason from the
entry R3 verified, else null) and each such TD's name (``tds``); a run and a TD in the standard
profile have neither key. **A destination left unanswered** (client 0.8.13): the task whose signed
entry carries ``grading_unanswered`` is graded offline behind a firewall that leaves that one
destination unanswered (a plan v3, held to the entry by the same R3 rule; a signed value the
list's rules refuse fails R3). The verified line and each trial's ``--details`` line name the
destination, and ``--json`` gives each such trial's ``{address, port, reason, packets}``
(``grading_unanswered``; ``packets`` is what its grader TD's signed close counted). No other run's
report has the key. A separate verifier's grader reaches the
run's R, hosts its agent already had: its run carries no online-grading label or exception, as a
shared-mode run with that R (``online_grader_plan``). Each patch-transfer trial is labelled:
``grading_network`` in ``--json``, ``{label: "online_grading", hosts, reason, plan_sha256,
leaderboard_eligible, ineligible_reason}`` built from known fields (the hosts the spec's grader
plan reaches, its digest, the reason of the entry R3's statement check verified when that entry
gives the plan, else null, and the eligibility below) or null for offline grading; "online
grading: <host:ports, ...>" in the verified line and the trial's ``--details`` line. **The
eligibility exception**: a trial whose grader plan reaches a host that can serve
the task project's own later source (``plans.SOURCE_SERVING_HOSTS``: egress rules are host and
port only, so a grader running the agent's patch could fetch the fix) is graded and labelled but
is not leaderboard-eligible: its label's ``leaderboard_eligible`` is false with
``ineligible_reason`` ``grading_host_can_serve_source``, the report's ``leaderboard_eligible`` is
false, and the text reads "online grading, not leaderboard-eligible (a grading host can serve the
project's own later source): <host:ports, ...>". Every other online-graded trial stays eligible.
R4: J12 recomputed (the spec's ``tee_type`` is allowed by its ``tee_requested`` and
every TD's session names it). R3 and R4 hold every run spec of v2's shape or later, the OpenShell
variant's (v4's shape: v4, v7) included, to its signed catalog statement and TEE. R5 (``--client-nonce``): the request specification and the signed
manifest carry the nonce you sent. R6: J14 recomputed offline (run spec v3: the signed boundary
passes the shared boundary rules, the runner TD is isolated, every agent and grader TD runs the
spec's boundary and every co-tenant of each shared TD is a TD of this run, and of its trial in
trial scope, named by the runner's dispositions; an unproven J14 is unverifiable; ``not_applicable``
before run spec v3, and a run spec v3 without an applicable J14 fails). Every shared_vm run is
``leaderboard_eligible: false``, as is a run whose grader plan reaches a source-serving host (R3's
eligibility exception) and every OpenShell variant run (run spec v4: kept on its own board; its
line adds "OpenShell variant run, kept on its own board, not for leaderboard claims" after the
boundary, and a label of its trials has ``ineligible_reason`` ``sandbox_variant``);
``--json`` gives the signed ``run_boundary`` (scope, slot class,
``agent_grader_opt_in``) and the ``agent``, and ``--details`` states both.
R7 (client 0.4.5; ``chutes_sandboxes.e2ee.recheck``): a Chutes TEE model run's attested,
end-to-end encrypted model calls re-checked offline from the export's bodies with this package's
own checks, beside J13. From the runner's records: the model list's chute, the one measurement
list ``run_limits`` names (as recorded), and for every instance the runner VM passed I1-I7 again:
I3 by chutes-attest's offline Intel DCAP over the collateral document rebuilt from the recorded
Intel PCS answers and their issuer chains (``e2ee.collateral``) at the recorded time of the
verdict, I7 by nv-attest's whole appraisal of NVIDIA's recorded answer under the recorded key set
at the recorded time of the answer with the rule for the GPUs' architecture (``ppcie-per-gpu``
for Hopper, ``nvle`` for Blackwell, any other refused; from client 0.5.2 ``nvle`` also takes one
GPU signing SPT, the one-GPU form, which 0.5.1 refuses: a pod on 1 of its TDX VM's GPUs, its
details naming "shared VM: 1 of N GPUs attested"); the verdict's recorded
fields against the recomputation; and every chat call encrypted to an instance passed before it,
under its key, a completed one's stored reply passing I8 (a QA run's decrypted reply
the export withholds by rule is counted as withheld, I8 not re-derived, and does not fail or
withhold R7). ``pass``, ``fail``, ``unverifiable`` (a body the export lacks, collateral Intel's
verifier cannot judge then) or ``not_applicable`` (no model, OpenRouter, a Chutes model the
recorded list does not mark TEE, or no model call made). R7 judges at the recorded times; ``--at``
does not move it. ``--online-measurements`` fetches Chutes' list today and reports for each
matched row whether it is still published; ``--online-gpu`` asks NVIDIA again on each re-checked
instance's recorded request and appraises today's answer. Both are online, run only when asked,
are labelled as checks of today's state, and never change the verdict.
R8 (``--runner-digest``, repeatable): the runner build. The service chooses the runner image of a
run; its runner session names it (``task_image``), and every record check is a check of what that
build recorded. Every verified run line names it: "runner build <repository>@<manifest digest>
(build record <sha256>)", then "not pinned by you" or "pinned by you". With ``--runner-digest``
the manifest digest must be one of those given, else R8 fails and the run is not verified;
without it there is no R8 and the verdict is as before.
R9 (client 0.6.0; a QA run's only, ``chutes_sandboxes.qa.recheck``): a QA run's
prompts, keys and judge requests are never exported (digests and grades only; the run model's
replies as the set's ``replies_visible`` allows), so R9 re-checks the run with your own copy of the
configuration's pack, ``--qa-pack DIR`` (built by ``python -m chutes_sandboxes.qa pack`` from your
download of the pinned dataset): the pack must be the one the run signed (its header, index, keys
and scan digests); the export withholds every request by rule and carries its envelope
(``qa_withheld``), so each chat request is rebuilt from its envelope and your messages,
and each judge request where the export carries the reply it judged, with the shared
``qa_rebuild_request``, and kept when its sha256 and size are the recorded ones; then the shared
module's J15 runs with your pack's index and scan (every request the signed prompt, no key string
in it, every judge call after its item's chat outcomes, every grade bound to its reply and the
keyed key digest); a code method's grade is re-derived where the reply is exported; the run's score
is recomputed from the signed grades. ``pass`` (a judge request over a reply the export withholds by
rule is checked on its envelope and counted as withheld; the verified line names how many),
``fail`` (J15 fails or a grade re-derives otherwise), ``unverifiable`` (named: no ``--qa-pack``,
another pack, J15 unproven or without a row for a trial, or a withheld request your pack does not
rebuild to the signed bytes). A run of another harness has no R9 row. Every body a QA export
withholds by rule is accounted for, not missing: the shared J6 and completeness count it, a rule
that needs its bytes reads ``withheld`` (between ``not_applicable`` and ``unproven``; never a
failure), and the details' evidence line and the verified line name how many
(``withheld_by_rule``).
R10 (client 0.6.1; a billed run's only): a hosted run on a Chutes model bills the signed-in user's
Chutes account at the model's price, and its signed run spec v5's ``billing.account`` is a salted
commitment to that account, ``c1:`` + hex(sha256(salt || Chutes user id)).
Every export is the stored export, byte for byte; the
run's owner alone gets the disclosure ``{schema, run_id, salt, account_id}`` from ``GET
/v1/runs/{id}/billing-disclosure``, which the owner's ``batch fetch`` writes beside each export as
``<export>.disclosure.json``; verify reads that sidecar beside the export, or ``--disclosure FILE``.
A public share has no sidecar and verifies fully. With the disclosure R10 recomputes the
commitment and the verified line, the details' run line and ``--json``
(``billing``) say "billed to Chutes account <id>"; without it they say "billed account: committed,
not disclosed". ``fail`` (named) for an account that is not a ``c1:`` commitment, a malformed
disclosure, another run's or one that does not recompute to the commitment, and an export that
carries a ``billing/disclosure.json`` member (a disclosure is never part of an export);
``not_applicable`` for a run without
``billing`` (OpenRouter, oracle, a spec before the field). No credential is ever in an export.
R11 (client 0.8.13; only a run whose spec signs a task in ``traceme-v1``): each of its trials the
API decided ``completed`` in that profile names, in its signed claim, the record of its reward's
read: a completed ``file_get`` of a Harbor reward file in one of the trial's own sandboxes, with the
claim's path, sha256 and size, as sandbox-api requires, and with no exec after it. The last exec
before that read ended by its own exit (``ss.reward_exit_problem``). In that profile a process can
be reported as ended while it still runs; its exec then has no exit code, and a reward read after
such an exec fails R11. A claim that names no such record fails too. That the exec was the
verifier's rests on the runner build (R8). ``unverifiable`` for a trial without its signed claim, or
whose sandbox has no verified records; ``not_applicable`` when no such trial is ``completed``.
**Per sandbox:** R0, R1 and D1-D15 for its one TD.

**The OpenShell variant** (client 0.5.0; ``verify_openshell``).
A TD whose session is ``chutes.sandbox-session.v5`` comes only in a bundle v4
(``chutes.sandbox-evidence-bundle.v4``: bundle v3 with each variant TD's OpenShell blobs at
``tds/<id>/openshell/<sha256>``); a bundle v1-v3 holding one is refused. Its checks add OS1-OS9 to
D1-D15: OS1 the release and binary digests and telemetry against the client's pin table
(``openshell_pins``); OS2 the base policy, its compile and the fence it derives; OS3 every live
revision (in sequence, hashing, within the fence, its diff); OS4 every decision under its revision,
inside the fence, labelled as its endpoint (audit counted apart, "Audit, not enforced"); OS5 the
credential records' closed shape, and the owner's scan of every member for the values given with
``--openshell-values-fd`` or ``--openshell-values-env``; OS6 the posture read-backs and their
exported projections; OS7 the capture files and every decision's source line; OS8 (hosted) the
relay bound to the trial's runner, and parity with the ``relay_call`` records of the runner chain
D12 verified (record v5 of a v5 runner session; runner calls the agent TD's log lacks pass only
where its chain reports an OpenShell log gap, which bounds no number of lines, and are reported);
OS9 (hosted) the grade handoff. The compiler, fence, revision
check and decision labels are the shared OpenShell compiler's (``shared_openshell_policy``).
``--openshell`` prints each variant TD's view and the trust claims. OS1-OS9 apply to a variant
sandbox's session only (``ss.is_openshell_session``): a variant run's v5 runner session and a
gVisor sandbox's v5 session take D1-D15 alone.

**The gVisor runtime** (client 0.5.0; shared module revision 3). A Shared VM's
member session may be v2 (``chutes.sandbox-member-session.v2``, every member from member image release 1.22.0 on,
gVisor or runc), its ledger member record v2. D3 validates either member session version. A
member v2 comes only in a bundle v4: a bundle v3 holding one, or a slot of one, is refused. A
gVisor sandbox's session is v5 with ``sandbox_variant: "standard"`` and an ``oci_runtime``
block, its chain record v5 with the ``begin`` outcome's ``runtime_probe``; it comes in a bundle
v4. D10: the session's runtime (a TD's, or the member's) is bound to the release provenance's
signed ``sandbox_oci_runtimes`` (``ss.check_session_oci_runtime``, ``ss.check_member_oci_runtime``)
and the pin offers it (its ``oci_runtimes``); a shared TD's own runtime block is bound to its
member's signed entry too. D13: the gVisor posture (``sandbox-posture-gvisor-v1``; systrap, host
network, no overlay, ``--oci-seccomp``, tmpfs masks) and a passing begin probe (seccomp mode 2
and no-new-privileges for the Sentry in the slot's uid, cgroup and netns; inside, seccomp mode 2,
a refused ``unshare -U``, the masks empty). D14: member record v2's runtime in ``member_open``,
every ``slot_open`` and ``slot_prepare``, and ``cotenants_of``'s rule that a gVisor sandbox runs
only on a gVisor member and a runc one only on a runc member. D15: the runtime of this TD and of
every co-tenant, from the member session and each co-tenant's own signed ``slot_open``. The line
of a gVisor sandbox adds ", all under gVisor runsc <release>" after its co-tenants; ``--json``
gives each TD's ``container_runtime`` and ``container_runtime_release`` and each co-tenant's
``container_runtime``. A runc sandbox on a member v1 gets no runtime words: its line is 0.4.8's.

**The API's decisions** (the departure rule). The line counts trials by the class
the runner signed. A trial the API decided more conservatively (``failed`` where the runner signed
``completed`` or ``platform_fault``, or signed no result) is a downgrade: reported ("API
downgraded N"), the export can verify. A better class is an upgrade, not verified, unless it is
SL-06 rule 3a's ``agent_timeout`` decision and it re-derives offline: the claim is rule 3a's
(Harbor, a verdict, every runner detail ``model_provider_error``), no run-deadline cut holds, and
the shared ``agent_timeout_cut`` over the verified runner records gives the cut the API states,
with the claim's own reward; the line then says "API upgraded N (agent_timeout, re-derived)". A
decision for a trial the runner never opened is not verified. A reward follows the same rule: the
API's statement may only narrow a result. Where the API states the class the runner signed, or
``failed`` over it, with a reward (``reward_micros`` of ``result.json`` or of its published
``result``) that is not the reward the runner signed, a lower one is a downgrade, counted as
above, and a higher one, or one that is no integer, is an upgrade, not verified; the line names
both rewards. From client 0.4.8 each entry of a ``rewards_micros`` map the API states there (the
published result carries the claim's own) is compared the same way with the entry of the claim
bound to the signed result (an entry the claim lacks counts as none signed; a map that is no
object is an upgrade), and rule 3a's upgrade re-derives only when every such entry is the
claim's own.

**Verified** means R0-R11 and D1-D15 of every TD are ``pass``, ``service_asserted`` or
``not_applicable``. An ``unverifiable`` check is accepted only with ``--allow-incomplete``, or, in
a bundle v1 the caller accepted (``--accept-bundle-v1``), when the
bundle v1 format cannot carry it (D6's RTMR0 half, D10, D11, D13 and R3: no firmware binary,
provenance, release statement, isolation record or catalog statement; its pins are the bundle's
own, so the checks resting on them, TDX D6 to D8, are unverifiable too); the line names those
checks, and beside an accepted R3 the trial tasks it could not decide. Exit status: 0 verified,
1 not verified, 2 a usage or input error (a file that cannot be read or is not an evidence export
this client reads: not a tar archive, no ``bundle.json``, a ``bundle.json`` that is not JSON or
names another schema than bundle v1, v2 and v3; an unknown ``--environment`` without key files;
``--client-nonce`` or ``--runner-digest`` with a sandbox's export; a ``--runner-digest`` that is
not ``sha256:`` and 64 hex digits; an ``--admitted-after`` that is not an RFC 3339 time; an
``--expect-cotenants`` file that is not a JSON list of sandbox ids; or a TDX or SEV-SNP bundle,
or a Chutes TEE model run's R7, without the ``verify`` extra). A bundle v1 holding a v3
or v4 session, or a bundle v2 holding a v4 session, is refused (no stack exports that), and a
bundle v3's ``bundle.json`` must state the boundaries and members it carries.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import dataclasses
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeGuard

import httpx

from chutes_sandboxes import catalog, plans, rewards
from chutes_sandboxes import egress_plan as ep
from chutes_sandboxes import evidence as ev
from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.client import (
    BOUNDARY_LABELS,
    ESCAPE_SENTENCE,
    GVISOR,
    GVISOR_VIEW_SENTENCES,
    container_runtime_fact,
    default_transport,
)
from chutes_sandboxes.e2ee.recheck import Recheck
from chutes_sandboxes.errors import ChutesRequestError
from chutes_sandboxes.evidence import (
    MAX_EXPORT_BYTES,
    EvidenceError,
    Export,
    MemberEvidence,
    NotAnExport,
    TdEvidence,
    TrialEvidence,
    VerifiedRun,
    read_export,
    verify_export,
)
from chutes_sandboxes.trust import (
    FAIL,
    NOT_APPLICABLE,
    PASS,
    SERVICE_ASSERTED,
    UNVERIFIABLE,
    Check,
    MissingExtra,
    asserted,
    failed,
    not_applicable,
    passed,
    require_attest,
    roots,
    unverifiable,
)
from chutes_sandboxes.trust.roots import TrustError, TrustInputs

PROG = "python -m chutes_sandboxes.verify"
REPORT_SCHEMA = "chutes.sandbox-verify-report.v1"
# What an export crafted to break the reader may raise beyond EvidenceError: it is not verified.
# OverflowError: date arithmetic on a time out of datetime's range.
MALFORMED = (
    AttributeError,
    KeyError,
    IndexError,
    TypeError,
    ValueError,
    RecursionError,
    OverflowError,
)
# The most one read of the export asks for (read_bounded).
READ_CHUNK = 1024 * 1024
TD_CHECKS = tuple(f"D{n}" for n in range(1, 16))
ISOLATION_STATES = ("absent", "hidden")
ISOLATED, SHARED_VM = "isolated", "shared_vm"
# A shared TD's quote-stage checks, evaluated once on its VM's member evidence and reported for
# the TD with ``evaluated_on: member``.
MEMBER_CHECKS = ("D4", "D5", "D6", "D7", "D8", "D9", "D10", "D11")
# The run line's label for a run whose agent and grader TDs shared VMs (every shared_vm run is
# ``leaderboard_eligible: false``).
GRADER_SHARED = "grader shared a VM with the agent, not for leaderboard claims"
# --expect-cotenants: the most a list file may hold (bytes).
MAX_COTENANTS_FILE = 4 * 1024 * 1024
# GCP TDX platform profiles (the API's ``api.releases.provenance``): an ACPI host variant of a
# profile, with a disk topology suffix kept last (``tdx-c3-standard-8-acpi3-pd1``).
_ACPI_VARIANT = re.compile(r"(.*)-acpi[0-9]{1,3}")
_TDX_TOPOLOGY_SUFFIXES = ("-pd1",)
SNP_TSC = "N2D (AMD Milan) has no protected TSC: the records' times rest on the guest clock"
SNP_IDENTITY = "instance identity is Google's AK certificate"
# The run view's marks for a run's model calls (never "attested model").
E2EE_MARK = "E2EE · attested TEE instance"
NOT_ATTESTED = "not attested"
# --online-measurements and --online-gpu: each request's bound, in seconds.
ONLINE_TIMEOUT = 30.0
# --runner-digest: an image manifest digest as a session's ``task_image`` names it.
RUNNER_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


# Why a bundle v1 the caller did not accept (``--accept-bundle-v1``) is not verified.
BUNDLE_V1_NOT_ACCEPTED = (
    f"this export is a bundle v1 ({ev.BUNDLE_SCHEMA_V1}): its pins are its own, signed by "
    "nothing, and its format cannot carry the firmware binary, release provenance, release "
    "statement, isolation record or catalog statement, so the checks that need them cannot be "
    "made; it is not verified unless you accept that (pass --accept-bundle-v1)"
)


class UsageError(Exception):
    """Arguments that do not apply to the export given (``--client-nonce`` with a sandbox's
    export): a usage error, exit 2, never a verdict."""


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=PROG,
        description="Verify a hosted run's or a sandbox's evidence export offline: the bundle's "
        "environment against the trust you choose (R0), every member against bundle.json (R1), "
        "each TD's session, binding, hardware signature, policy, firmware, image, platform, "
        "identity, signed pins, release statement, chain, isolation and boundary (D1-D13, D15; "
        "for a Shared VM also the member ledger, D14, and every sandbox that ran in its VM), and "
        "for a run the J1-J14 cross-check with the classes the runner signed (R2), the catalog "
        "statement (R3), the run's one TEE (R4), your nonce (R5), its boundary (R6, J14) and, "
        "for a Chutes TEE model, its attested end-to-end encrypted model calls re-checked "
        "offline (R7: Intel DCAP over the recorded collateral, NVIDIA's recorded verdict, "
        "I1-I8), with --runner-digest its runner build (R8), and for a QA run its requests, key "
        "scan and grades with your own pack (R9, --qa-pack). Exit 0 verified, 1 not verified, 2 "
        "a usage or input error.",
    )
    ap.add_argument("export", help="the evidence export (an uncompressed tar file)")
    ap.add_argument(
        "--environment",
        default=roots.DEFAULT_ENVIRONMENT,
        help="the trust set to check against: vms (the default; production/site, its keys "
        "built in), or another name with key files. The bundle never chooses it.",
    )
    for flag, what in (
        (
            "--provenance-key",
            "the release provenance key (PEM, public): replaces the environment's",
        ),
        ("--catalog-key", "the catalog publisher key (PEM, public): replaces the environment's"),
        ("--receipt-key", "a sandbox release key (PEM, public): replaces the environment's"),
    ):
        ap.add_argument(
            flag, action="append", default=[], metavar="PEM", help=f"{what}; repeatable"
        )
    ap.add_argument(
        "--client-nonce",
        help="the client_nonce you sent when you created the run: the request specification "
        "and the signed manifest must carry it (R5; a run's export only)",
    )
    ap.add_argument(
        "--at",
        help="evaluate every TD's certificates, CRLs and collateral at this RFC 3339 instant "
        "(default: each TD at its quote's fetched_at; a TD in a Shared VM, which has no quote of "
        "its own, at its verdict's verified_at; a TD that states neither, at the verifier's clock)",
    )
    ap.add_argument(
        "--expect-cotenants",
        metavar="FILE",
        help="a JSON list of your own sandbox ids: every sandbox that ran in a Shared VM before or "
        "during a TD's life must be listed (D15), else the export is not verified",
    )
    ap.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="accept checks the export or the trust inputs leave unverifiable",
    )
    ap.add_argument(
        "--accept-bundle-v1",
        action="store_true",
        help=f"accept an export in the earlier format ({ev.BUNDLE_SCHEMA_V1}). Its pins "
        "are its own, signed by nothing, and it cannot carry the firmware binary, release "
        "provenance, release statement, isolation record or catalog statement: with this option "
        "those checks are accepted as not carried and the line names them; without it a bundle "
        "v1 is not verified",
    )
    ap.add_argument(
        "--runner-digest",
        action="append",
        default=[],
        metavar="sha256:HEX",
        help="a runner image manifest digest you accept; repeatable (a run's export only). The "
        "service chooses a run's runner build and the verified line names it; with this option "
        "a run whose runner build is none of the digests given is not verified (R8)",
    )
    ap.add_argument(
        "--qa-pack",
        metavar="DIR",
        help="a QA run's configuration pack, your own (built by `python -m chutes_sandboxes.qa "
        "pack` from your download of the pinned dataset): R9 re-checks the run's requests, key "
        "scan and grades with it. Without it a QA run's R9 is unverifiable (a QA export carries "
        "no prompt, key or judge request)",
    )
    ap.add_argument(
        "--disclosure",
        metavar="FILE",
        help="a billed run's owner disclosure (GET /v1/runs/{id}/billing-disclosure, as your batch "
        "fetch writes it): R10 recomputes the billed account's commitment with it. Default: "
        "<export>.disclosure.json beside the export, when there is one",
    )
    ap.add_argument(
        "--min-release-sequence",
        type=int,
        metavar="N",
        help="refuse a TD whose release statement's sequence is below N (D11): your floor "
        "against a superseded release. Off by default",
    )
    ap.add_argument(
        "--admitted-after",
        metavar="RFC3339",
        help="refuse a TD whose stated admission (its quote's fetched_at; for a TD in a Shared "
        "VM, its VM's) is before this RFC 3339 instant (D11): your floor against evidence older "
        "than you accept. Off by default",
    )
    ap.add_argument(
        "--online-measurements",
        action="store_true",
        help="online: fetch Chutes' TEE measurement list today (no key) and report, for each row "
        "an attested model run's instances matched, whether it is still published. A check "
        "against today's list, not proof for the run's time; it never changes the verdict",
    )
    ap.add_argument(
        "--online-gpu",
        action="store_true",
        help="online: ask NVIDIA's attestation service again (no key) on each re-checked "
        "instance's recorded GPU request, and appraise today's answer under today's key set. A "
        "check of today's answer, not proof for the run's time; it never changes the verdict",
    )
    ap.add_argument(
        "--openshell",
        action="store_true",
        help="for an OpenShell variant TD (session v5): print its OpenShell view as well: the "
        "version and binaries, the revisions, the decisions by binary, host, method and path "
        '(audit marked "Audit, not enforced"), the log gaps and the trust claims',
    )
    values = ap.add_mutually_exclusive_group()
    values.add_argument(
        "--openshell-values-fd",
        type=int,
        metavar="N",
        help='OS5, the owner\'s scan: an inherited descriptor holding {"providers": {name: {KEY: '
        "value}}}, the provider values you sealed; every member of the export is scanned for each "
        "value and its base64, base64url and percent-encoded forms. Never argv",
    )
    values.add_argument(
        "--openshell-values-env",
        metavar="KEY[,KEY...]",
        help="OS5, the owner's scan with values from these environment variables",
    )
    output = ap.add_mutually_exclusive_group()
    output.add_argument(
        "--details", action="store_true", help="print the lines behind the verdict as well"
    )
    output.add_argument(
        "--json", action="store_true", help=f"print the report ({REPORT_SCHEMA}) instead"
    )
    return ap


def printable(text: str) -> str:
    """``text`` with every character that is not printable escaped (``\\r``, ``\\x1b``,
    ``\\u202e``, a lone surrogate), so that no string from the export (its run id, member names,
    ids) can move the cursor, clear or hide a line, or stop the output."""
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text
    )


def _reward(micros: Any) -> str:
    return f"{micros / 1_000_000:g}" if isinstance(micros, int) else "none"


def _counts(values: list[str]) -> str:
    return ", ".join(f"{name} {n}" for name, n in sorted(Counter(values).items()))


def _time(value: Any) -> dt.datetime | None:
    """An RFC 3339 time (``Z`` or an offset) as an aware datetime, or None. A time whose UTC
    instant falls outside datetime's years 1 to 9999 (``0001-01-01T00:00:00+01:00``) is None as
    well: every instant is reported in UTC (``_iso``), and its conversion would overflow."""
    if not isinstance(value, str) or not value:
        return None
    try:
        moment = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    try:
        moment.astimezone(dt.UTC)
    except OverflowError:
        return None
    return moment


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ the API's decisions


def signed_class(trial: TrialEvidence) -> str | None:
    """The class the runner signed in the trial's ``trial_result`` record (``None``: no result
    in the verified runner chain)."""
    value = (trial.signed or {}).get("class")
    return None if value is None else str(value)


def stated_classes(decided: Any) -> list[str]:
    """Every class the API states for a trial in its ``result.json`` (unsigned): the decision's
    ``class`` and its published result's ``class``."""
    if not isinstance(decided, dict):
        return []
    values = [decided.get("class")]
    published = decided.get("result")
    if isinstance(published, dict):
        values.append(published.get("class"))
    return [str(v) for v in dict.fromkeys(values) if v is not None]


def stated_rewards(decided: Any) -> list[Any]:
    """Every reward the API states for a trial in its ``result.json`` (unsigned): the decision's
    ``reward_micros`` and its published result's. A null states none."""
    if not isinstance(decided, dict):
        return []
    values = [decided.get("reward_micros")]
    published = decided.get("result")
    if isinstance(published, dict):
        values.append(published.get("reward_micros"))
    return [value for value in values if value is not None]


def stated_reward_maps(decided: Any) -> list[Any]:
    """Every rewards map the API states for a trial in its ``result.json`` (unsigned): the
    decision's ``rewards_micros`` and its published result's (sandbox-api publishes the claim's
    own map there). A null states none."""
    if not isinstance(decided, dict):
        return []
    values = [decided.get("rewards_micros")]
    published = decided.get("result")
    if isinstance(published, dict):
        values.append(published.get("rewards_micros"))
    return [value for value in values if value is not None]


def signed_rewards(trial: TrialEvidence) -> dict[str, int]:
    """The rewards map the runner signed for ``trial``: the ``rewards_micros`` of the claim bound
    to its signed ``trial_result`` (by the claim's sha256), every reward its verdict parsed, the
    primary one under ``reward`` (a ``failed`` claim keeps them, with a null ``reward_micros``).
    ``{}`` without such a claim."""
    claim = trial.claim
    rewards = claim.get("rewards_micros") if isinstance(claim, dict) else None
    if not isinstance(rewards, dict):
        return {}
    return {str(name): value for name, value in rewards.items() if type(value) is int}


def stated_codes(decided: Any) -> list[str]:
    """The detail codes the API states for a trial: its ``result.json``'s ``detail_codes`` (the
    reader derives them from ``detail`` when absent) and those of its published result."""
    if not isinstance(decided, dict):
        return []
    codes = list(decided.get("detail_codes") or [])
    published = decided.get("result")
    if isinstance(published, dict) and isinstance(published.get("detail"), list):
        codes += [d.get("code") for d in published["detail"] if isinstance(d, dict)]
    return [str(c) for c in dict.fromkeys(codes) if c is not None]


def stated_details(decided: Any, code: str) -> list[dict[str, Any]]:
    """The API detail entries with ``code`` that ``result.json`` states (its own ``detail`` and
    its published result's)."""
    if not isinstance(decided, dict):
        return []
    out = []
    for holder in (decided, decided.get("result")):
        items = holder.get("detail") if isinstance(holder, dict) else None
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and item.get("code") == code:
                out.append(item)
    return out


# The most conservative class: scored, with no reward. The API decides a trial ``failed`` where
# the runner signed ``completed`` (``verdict_unbound``, ``transcript_incomplete``,
# ``reward_missing``, ``patch_chain``, ``runner_unbound``) or ``platform_fault`` (``post_start``),
# and where the runner signed no result (it restarted or was lost: ``runner_restarted``,
# ``runner_lost``). Every other class gives more than that: a reward, or no score at all.
DOWNGRADED_CLASS = "failed"
DOWNGRADE, UPGRADE, AGENT_TIMEOUT, UNOPENED = "downgrade", "upgrade", "agent_timeout", "unopened"
REDERIVED = "rederived"
# How ``--details`` labels a trial line that departs.
DEPARTURE_LABELS = {
    DOWNGRADE: "an API downgrade",
    UPGRADE: "an API upgrade, not verified",
    AGENT_TIMEOUT: "an agent_timeout upgrade that does not re-derive, not verified",
    REDERIVED: "an API upgrade (agent_timeout), re-derived from the signed runner records",
}


@dataclass(frozen=True)
class Departure:
    """A trial whose class as the API states it is not the class the runner signed (``signed``
    ``None``: the runner signed no result), or whose reward as the API states it is not the
    reward the runner signed (``reward_micros``, or an entry of ``rewards_micros`` against the
    signed claim's; ``stated`` and ``signed`` then name the rewards beside the classes), and how
    it departs (``kind``):

    - ``downgrade``: every class the API states that differs is ``failed``, more conservative
      than the signed one (or than no signed result), or the API states the signed class with a
      lower reward. Reported, and the export can verify.
    - ``upgrade``: the API states a better class than the runner signed, other than rule 3a's,
      or, with the signed class or ``failed`` over it, a higher reward or one that is no
      integer. The command re-derives no such decision, so the export is not verified.
    - ``rederived``: SL-06 rule 3a's upgrade, ``completed`` with the API detail ``agent_timeout``
      where the runner signed ``failed``, re-derived offline (``rederive_agent_timeout``). The
      export can verify; the line counts it.
    - ``agent_timeout``: that upgrade, not re-derived (``why`` says which condition fails).
    - ``unopened``: a decision for a trial the verified runner chain never opened."""

    trial_id: str
    stated: str
    signed: str | None
    kind: str
    why: str = ""

    @property
    def verified(self) -> bool:
        return self.kind in (DOWNGRADE, REDERIVED)

    def line(self) -> str:
        if self.kind == UNOPENED:
            return (
                f"trial {self.trial_id}: the API decided {self.stated}, the runner opened no such "
                "trial"
            )
        label = ""
        if self.kind == AGENT_TIMEOUT:
            label = f"the agent_timeout upgrade does not re-derive ({self.why}): "
        return (
            f"trial {self.trial_id}: {label}the API decided {self.stated}, the runner signed "
            + (self.signed or "no result")
        )


def _agent_timeout_claim(claim: Any) -> bool:
    """Rule 3a's claim (the API's ``outcome.agent_timeout_candidate``): a Harbor ``failed``
    claim with a verdict whose every runner detail is ``model_provider_error`` (at least one)."""
    if not isinstance(claim, dict):
        return False
    runner = [
        item.get("code")
        for item in claim.get("detail") or []
        if isinstance(item, dict) and item.get("source") == "runner"
    ]
    return (
        claim.get("class") == "failed"
        and (claim.get("harness") or {}).get("name") == "harbor"
        and claim.get("verdict") is not None
        and bool(runner)
        and all(code == "model_provider_error" for code in runner)
    )


def rederive_agent_timeout(run: VerifiedRun, trial: TrialEvidence) -> tuple[bool, str]:
    """Whether SL-06 rule 3a's ``agent_timeout`` upgrade of ``trial`` re-derives offline (the
    shared ``agent_timeout_cut``), and why not: the claim bound to the signed result is rule
    3a's, the trial has one agent sandbox, no run-deadline cut holds, the cut holds over the
    verified runner records, every ``agent_timeout`` detail the API states names that cut (the
    runner TD and the seq), the reward the API states is the claim's own ``rewards_micros.reward``
    and every ``rewards_micros`` entry it states is the claim's own (client 0.4.8)."""
    claim = trial.claim
    if claim is None or not _agent_timeout_claim(claim):
        return False, "the signed claim is not rule 3a's"
    agents = [s for s in trial.sandboxes if isinstance(s, dict) and s.get("role") == "agent"]
    if len(agents) != 1:
        return False, "the trial has no single agent sandbox"
    if trial.deadline_cut:
        return False, "a run-deadline cut holds for the trial"
    runner_sid = str(run.view["runner"]["sandbox_id"])
    cut = ss.agent_timeout_cut(run.records, trial.trial_id, agents[0].get("sandbox_id"), runner_sid)
    if cut is None:
        return False, "the signed runner records show no agent-timeout cut"
    for item in stated_details(trial.decided, "agent_timeout"):
        if (item.get("sandbox_id"), item.get("seq")) != (cut["sandbox_id"], cut["seq"]):
            return False, f"the API's agent_timeout detail names another cut than seq {cut['seq']}"
    reward = (claim.get("rewards_micros") or {}).get("reward")
    stated = [trial.decided.get("reward_micros")]
    published = trial.decided.get("result")
    if isinstance(published, dict):
        stated.append(published.get("reward_micros"))
    if any(value is not None and value != reward for value in stated):
        return False, "the API's reward is not the claim's own"
    if _departing_entry(trial) is not None:
        return False, "the API's rewards_micros is not the claim's own"
    return True, f"cut at runner seq {cut['seq']}"


def _departing_reward(trial: TrialEvidence) -> tuple[Any, bool] | None:
    """A reward the API states for ``trial`` that is not the reward the runner signed, and
    whether it narrows the result: an integer below the signed reward (where the runner signed
    none, as it does for a trial it does not score, zero or below: scored, with no reward). One
    that does not narrow comes first. None when every reward the API states is the signed one."""
    signed = trial.reward_micros
    differing = [v for v in stated_rewards(trial.decided) if type(v) is not int or v != signed]
    if not differing:
        return None
    ceiling = 0 if signed is None else signed
    raising = [v for v in differing if type(v) is not int or v > ceiling]
    return (raising[0], False) if raising else (differing[0], True)


def _departing_entry(trial: TrialEvidence) -> tuple[str | None, Any, bool] | None:
    """An entry of a ``rewards_micros`` map the API states for ``trial`` (``stated_reward_maps``)
    that is not the one the runner signed in its claim (``signed_rewards``; an entry the claim
    lacks counts as none signed), judged as ``_departing_reward`` judges ``reward_micros``:
    ``(name, value, narrows)``, where it narrows the result when it is an integer below the signed
    one (zero or below where none is signed). A map that is no object cannot be ordered:
    ``(None, map, False)``. One that does not narrow comes first. None when every entry the API
    states is the signed one; a null entry, or one left out, states none."""
    signed = signed_rewards(trial)
    differing: list[tuple[str | None, Any]] = []
    for stated in stated_reward_maps(trial.decided):
        if not isinstance(stated, dict):
            differing.append((None, stated))
            continue
        for name, value in stated.items():
            if value is not None and (type(value) is not int or value != signed.get(str(name))):
                differing.append((str(name), value))
    if not differing:
        return None

    def narrows(name: str | None, value: Any) -> bool:
        if name is None or type(value) is not int:
            return False
        ceiling = signed.get(name)
        return value <= (0 if ceiling is None else ceiling)

    raising = [(name, value) for name, value in differing if not narrows(name, value)]
    name, value = (raising or differing)[0]
    return name, value, not raising


@dataclass(frozen=True)
class RewardDeparture:
    """A reward the API states for a trial that is not the one the runner signed: in
    ``reward_micros`` (``entry`` False; signed in the ``trial_result`` record) or in an entry of
    ``rewards_micros`` (``entry`` True; signed in the claim; ``name`` None for a map that is no
    object, ``signed`` then the claim's whole map), the stated ``value``, the ``signed`` reward
    and whether the statement ``narrows`` the result."""

    entry: bool
    name: str | None
    value: Any
    signed: Any
    narrows: bool

    def label(self, klass: str, micros: Any) -> str:
        if not self.entry:
            if micros is None or type(micros) is int:
                return f"{klass} with reward {_reward(micros)}"
            return f"{klass} with reward {json.dumps(micros)[:32]} (not an integer)"
        if self.name is None:
            if isinstance(micros, dict):
                return f"{klass} with rewards_micros {json.dumps(micros, sort_keys=True)[:64]}"
            return f"{klass} with rewards_micros {json.dumps(micros)[:32]} (not an object)"
        where = f"{klass} with rewards_micros[{json.dumps(self.name)[:32]}]"
        if micros is None:
            return f"{where} none"
        if type(micros) is int:
            return f"{where} {micros}"
        return f"{where} {json.dumps(micros)[:32]} (not an integer)"


def _departing_rewards(trial: TrialEvidence) -> RewardDeparture | None:
    """The reward departure of ``trial``: ``reward_micros`` (``_departing_reward``) and each
    ``rewards_micros`` entry (``_departing_entry``) the API states against the ones the runner
    signed. One that does not narrow the result comes first, ``reward_micros`` before the map."""
    found: list[RewardDeparture] = []
    reward = _departing_reward(trial)
    if reward is not None:
        found.append(RewardDeparture(False, None, reward[0], trial.reward_micros, reward[1]))
    entry = _departing_entry(trial)
    if entry is not None:
        name, value, narrows = entry
        rewards = signed_rewards(trial)
        signed = rewards if name is None else rewards.get(name)
        found.append(RewardDeparture(True, name, value, signed, narrows))
    raising = [item for item in found if not item.narrows]
    chosen = raising or found
    return chosen[0] if chosen else None


def _reward_departure(
    trial: TrialEvidence, stated: str | None, signed: str | None, reward: RewardDeparture
) -> Departure:
    """The departure of a trial whose class the API states as the runner signed it (``stated``
    None), or as ``failed`` over it, with the departing reward ``reward`` (``_departing_rewards``):
    an API statement may only narrow a result, so a reward that narrows it is a downgrade and any
    other an upgrade, each naming the stated and the signed reward."""
    return Departure(
        trial.trial_id,
        reward.label(stated or signed or "no class", reward.value),
        None if signed is None else reward.label(signed, reward.signed),
        DOWNGRADE if reward.narrows else UPGRADE,
    )


def _departure(run: VerifiedRun, trial: TrialEvidence) -> Departure | None:
    signed = signed_class(trial)
    decided = trial.decided
    differing = [stated for stated in stated_classes(decided) if stated != signed]
    reward = _departing_rewards(trial)
    if not differing:
        return None if reward is None else _reward_departure(trial, None, signed, reward)
    better = [stated for stated in differing if stated != DOWNGRADED_CLASS]
    if not better:
        if reward is not None and not reward.narrows:
            return _reward_departure(trial, DOWNGRADED_CLASS, signed, reward)
        return Departure(trial.trial_id, DOWNGRADED_CLASS, signed, DOWNGRADE)
    stated = better[0]
    if signed == "failed" and stated == "completed" and "agent_timeout" in stated_codes(decided):
        ok, why = rederive_agent_timeout(run, trial)
        return Departure(trial.trial_id, stated, signed, REDERIVED if ok else AGENT_TIMEOUT, why)
    return Departure(trial.trial_id, stated, signed, UPGRADE)


def departures(run: VerifiedRun) -> list[Departure]:
    """Each trial whose class, or reward, as the API states it departs from the one the runner
    signed (the departure rule, with ``agent_timeout_cut``): a downgrade
    (reported, verifiable), rule 3a's upgrade (verifiable when it re-derives), any other upgrade
    (not verified), or a decision for a trial the verified runner chain never opened (not verified).
    A trial the API finalized after the runner restarted or was lost (signed no result) follows
    the same rule: ``failed`` is a downgrade, any other class an upgrade."""
    out: list[Departure] = []
    trials = run.trials()
    for trial in trials.values():
        found = _departure(run, trial)
        if found is not None:
            out.append(found)
    for trial_id in sorted(set(run.decided) - set(trials)):
        for stated in stated_classes(run.decided[trial_id])[:1]:
            out.append(Departure(trial_id, stated, None, UNOPENED))
    return out


def run_failures(run: VerifiedRun) -> list[str]:
    """Why R2 fails, or ``[]``: ``run_checks_pass`` and every departure from the
    class or the reward the runner signed that does not verify (``departures``)."""
    out: list[str] = []
    walk = run.walk
    if not run.chain_complete:
        why = f"the runner chain is {walk.get('state')}"
        if walk.get("failure"):
            why += f" ({walk['failure']} at seq {walk.get('seq')})"
        if walk.get("content_failures"):
            why += f", {len(walk['content_failures'])} records fail their content checks"
        out.append(why + ", not complete to its signed close")
    failed_rules = [
        r["id"] + (f" {r['trial_id']}" if r["trial_id"] else "") for r in run.failed_rules()
    ]
    if failed_rules:
        out.append(f"failing rules: {', '.join(failed_rules)}")
    for rule in ("J8", "J11"):
        result = run.rule(rule)
        if result not in ("pass", "fail"):
            out.append(f"{rule} is {result or 'not evaluated'}")
    if run.report.get("state") not in ("pass", "incomplete"):
        out.append(f"the cross-check state is {run.report.get('state')}")
    if not run.run_checks_pass() and not out:
        out.append("the run's checks do not pass")
    out += verifier_failures_scored(run)
    return out + [d.line() for d in departures(run) if not d.verified]


def verifier_failures_scored(run: VerifiedRun) -> list[str]:
    """A Harbor trial scored on its verifier's failure value (a primary reward of
    exactly -1, DeepSWE's value for grading that could not run; ``rewards.verifier_failure``):
    the runner's signed claim, or the API's statement, ``completed`` with that reward. Such a
    trial is a verifier failure, never a score."""
    if (run.spec.get("set") or {}).get("harness") != "harbor":
        return []
    out = []
    for trial_id, trial in sorted(run.trials().items()):
        signed = signed_class(trial) == "completed" and rewards.verifier_failure(
            trial.reward_micros
        )
        stated = "completed" in stated_classes(trial.decided) and any(
            rewards.verifier_failure(value) for value in stated_rewards(trial.decided)
        )
        if signed or stated:
            out.append(
                f"trial {trial_id} is scored on its verifier's failure value (reward -1), "
                "which is never a score"
            )
    return out


# ------------------------------------------------------------------ per TD: D1-D15


@dataclass
class Bundle:
    """The bundle as the checks read it: its export and ``bundle.json``, its version, the chosen
    trust, the pin set (or why it cannot be read), the instants and ``unavailable``; the caller's
    own sandbox ids (``--expect-cotenants``) and each shared VM's member checks, made once
    (``member_state``)."""

    export: Export
    document: dict[str, Any]
    trust: TrustInputs
    at: dt.datetime | None
    now: dt.datetime
    pin_set: Any = None
    pin_set_error: str | None = None
    expect_cotenants: frozenset[str] | None = None
    members: dict[str, MemberState] = field(default_factory=dict)
    # The caller's floors (``--min-release-sequence``, ``--admitted-after``), which D11 applies.
    min_release_sequence: int | None = None
    admitted_after: dt.datetime | None = None
    # OS5's owner scan: the provider values the owner gives (``--openshell-values-fd``).
    openshell_values: Any = None
    # What the checks read once per export (the runner chain OS8 reads).
    cache: dict[str, Any] = field(default_factory=dict)

    @property
    def v1(self) -> bool:
        return self.document.get("schema") == ev.BUNDLE_SCHEMA_V1

    @property
    def kind(self) -> Any:
        return ev.bundle_kind(self.document)

    @property
    def unavailable(self) -> list[dict[str, Any]]:
        items = self.document.get("unavailable")
        return [item for item in items or [] if isinstance(item, dict)]

    def why_unavailable(self, what: str, name: Any) -> str | None:
        for item in self.unavailable:
            if item.get("what") == what and item.get("name") == name:
                return str(item.get("reason"))
        return None


TEE_SESSION_SCHEMAS = (
    ss.SESSION_SCHEMA_V3,
    ss.SESSION_SCHEMA_V4,
    ss.SESSION_SCHEMA_V5,
    ss.MEMBER_SESSION_SCHEMA_V1,
    ss.MEMBER_SESSION_SCHEMA_V2,
)
# A shared VM's member session, of either version (member v2 from member image release 1.22.0 on:
# shared module revision 3).
MEMBER_SESSION_SCHEMAS = (ss.MEMBER_SESSION_SCHEMA_V1, ss.MEMBER_SESSION_SCHEMA_V2)


def session_tee(session: Any) -> str:
    """A session's TEE: the ``tee_type`` of a v3 or v4 session (and of a member session); a session
    before v3 is TDX's."""
    if isinstance(session, dict) and session.get("schema") in TEE_SESSION_SCHEMAS:
        return str(session.get("tee_type"))
    return "tdx"


def stated_member_id(session: Any) -> str | None:
    """The member a v4 session, or a gVisor sandbox's v5 session (client 0.5.0), states it ran in
    (``boundary.member.member_id`` of a ``shared_vm`` session; the shared module's
    ``shared_member_id``), or None: a session before v4, an isolated one, or one that states no
    member id. What the session states, before D1 decides whether it is the TD's."""
    member_id = ss.shared_member_id(session)
    return member_id if isinstance(member_id, str) and member_id else None


def session_runtime(session: Any) -> str | None:
    """The container runtime a session runs (client 0.5.0): ``gvisor`` for a gVisor sandbox's
    session (``ss.is_gvisor_session``), ``runc`` for every other session (v1-v4, the OpenShell
    variant and its runner: runc is the image's own runtime), None for no session."""
    if not isinstance(session, dict):
        return None
    return ss.GVISOR_RUNTIME if ss.is_gvisor_session(session) else ss.RUNC_RUNTIME


def session_runtime_release(session: Any) -> str | None:
    """A gVisor session's runsc release (its ``oci_runtime.release``), else None."""
    if session_runtime(session) != ss.GVISOR_RUNTIME:
        return None
    runtime = session.get("oci_runtime")
    release = runtime.get("release") if isinstance(runtime, dict) else None
    return release if isinstance(release, str) else None


def stated_mode(session: Any) -> str | None:
    """A session's boundary mode as it states it (``isolated`` for every session before v4), or
    None when a v4 session names none."""
    try:
        return ss.boundary_mode(session)
    except ss.SessionError:
        return None


@dataclass
class TdContext:
    """What the checks of one TD share: its members, its quote object, the instant it is judged
    at, its pin entry, and the parsed evidence (filled as the checks run)."""

    td: TdEvidence
    quote: dict[str, Any] | None
    tee: str
    at: dt.datetime
    # The TD's admission: its quote's ``fetched_at`` (sandbox-api's statement), whatever ``--at``;
    # for a shared TD, which carries no quote, ``shared_admission``.
    admitted: dt.datetime | None = None
    release: dict[str, Any] | None = None
    # D11's verified release statement, for the report (``release_statements``).
    statement: dict[str, Any] | None = None
    # The directory of the TD's release evidence D10 and D11 read (``release_directory``).
    directory: ReleaseDirectory | None = None
    pin: dict[str, Any] | None = None
    issuer: Any = None
    expected: bytes | None = None
    raw: bytes | None = None
    parsed: Any = None
    vtpm: Any = None
    snp_result: Any = None
    vtpm_result: Any = None
    notes: dict[str, str] = field(default_factory=dict)
    # D12's walk of the TD's chain (``ev.chain_of``), which D14 reads.
    chain: dict[str, Any] | None = None
    # D14's co-tenant set (``ss.cotenants_of``) of a shared TD, which D15 reads and reports.
    cotenancy: dict[str, Any] | None = None
    # D10's signed ``sandbox_oci_runtimes`` block of the TD's (or the member's) release
    # provenance, and the runtime its session is bound to there (client 0.5.0).
    oci_block: Any = None
    oci_runtime: str | None = None


def _context(bundle: Bundle, td: TdEvidence) -> TdContext:
    attestation = td.attestation if isinstance(td.attestation, dict) else {}
    quote = attestation.get("quote") if isinstance(attestation.get("quote"), dict) else None
    tee = session_tee(td.session)
    admitted = _time((quote or {}).get("fetched_at"))
    at = bundle.at or admitted or bundle.now
    ctx = TdContext(td=td, quote=quote, tee=tee, at=at, admitted=admitted)
    session = td.session if isinstance(td.session, dict) else {}
    if bundle.pin_set is not None:
        entry = bundle.pin_set.entry(str(session.get("measurement_name")))
        if entry is not None:
            ctx.release, ctx.pin = entry
    return ctx


def _d1(ctx: TdContext) -> Check:
    from cryptography import x509

    td = ctx.td
    session = td.session
    if not isinstance(session, dict) or td.signature is None:
        return failed("D1", "the bundle carries no session and signature for this TD")
    try:
        ss.validate_any_session(session)
    except ss.SessionError as exc:
        return failed("D1", f"the session does not validate: {exc}")
    keys = session["keys"]
    if not ss.verify_session_signature(session, td.signature, keys["issuer_cert_pem"]):
        return failed("D1", "the session signature does not verify under the boot key")
    issuer = x509.load_pem_x509_certificate(keys["issuer_cert_pem"].encode("ascii"))
    if ss.spki_sha256(issuer) != keys["issuer_spki_sha256"]:
        return failed("D1", "the session's issuer_spki_sha256 is not its boot certificate's")
    if td.issuer_pem is not None:
        try:
            member = x509.load_pem_x509_certificate(td.issuer_pem)
        except ValueError:
            return failed("D1", "issuer.crt is not a PEM certificate")
        if member != issuer:
            return failed("D1", "issuer.crt is not the session's boot certificate")
    ctx.issuer = issuer
    ctx.expected = ss.report_data(
        ss.quote_nonce(session, td.signature), ss.spki_der(issuer.public_key())
    )
    return passed(
        "D1",
        f"session {session['schema']} ({session.get('role')}), signed by its boot key "
        f"(SPKI {keys['issuer_spki_sha256'][:12]})",
    )


def _d2(ctx: TdContext) -> Check:
    from cryptography import x509

    td, session = ctx.td, ctx.td.session
    if ctx.issuer is None:
        return failed("D2", "no verified session names the boot certificate (D1)")
    if td.serving_pem is None:
        return unverifiable("D2", "the bundle carries no serving.crt for this TD")
    try:
        ss.verify_serving_leaf(
            td.serving_pem,
            session["keys"]["issuer_cert_pem"],
            sandbox_id=session["sandbox_id"],
            start_request_sha256=session["start_request_sha256"],
            now=ctx.at,
        )
        leaf = x509.load_pem_x509_certificate(td.serving_pem)
    except (ss.SessionError, ValueError) as exc:
        return failed("D2", f"the serving leaf does not verify at {_iso(ctx.at)}: {exc}")
    if ss.spki_sha256(leaf) != session["keys"].get("serving_leaf_spki_sha256"):
        return failed("D2", "serving.crt is not the leaf the session names")
    return passed(
        "D2",
        f"serving.crt is a serverAuth leaf of the boot key binding this sandbox and its start "
        f"request, valid at {_iso(ctx.at)}",
    )


def _d3(bundle: Bundle, ctx: TdContext) -> Check:
    from chutes_sandboxes.trust import snp, tdx, vtpm

    quote = ctx.quote
    if quote is None:
        return unverifiable("D3", "the bundle carries no quote for this TD (attestation.json)")
    if ctx.expected is None:
        return failed("D3", "no verified session to bind (D1)")
    quote_tee = quote.get("tee_type", "tdx")
    if quote_tee != ctx.tee:
        return failed("D3", f"the quote is {quote_tee}'s, the session {ctx.tee}'s")
    raw = ev.b64_member(quote.get("quote_b64") if ctx.tee == "tdx" else quote.get("report_b64"))
    if raw is None:
        return failed("D3", "attestation.json's quote is not base64")
    if quote.get("sha256") not in (None, hashlib.sha256(raw).hexdigest()):
        return failed("D3", "the quote bytes are not the ones attestation.json names (sha256)")
    ctx.raw = raw
    if ctx.td.signature is None:
        return failed("D3", "the TD carries no session signature")
    nonce = ss.quote_nonce(ctx.td.session, ctx.td.signature)
    if quote.get("nonce_hex") not in (None, nonce):
        ctx.notes["nonce"] = "attestation.json's nonce_hex is not this session's quote nonce"
    try:
        ctx.parsed = tdx.parse(raw) if ctx.tee == "tdx" else snp.parse(raw)
    except ValueError as exc:
        return failed("D3", f"the {ctx.tee} quote does not parse: {exc}")
    ok, detail = (tdx if ctx.tee == "tdx" else snp).binding(ctx.parsed, ctx.expected)
    if not ok:
        return failed("D3", detail)
    if ctx.tee == "sev-snp":
        try:
            ctx.vtpm = vtpm.stored(quote.get("vtpm"))
        except vtpm.VtpmError as exc:
            return failed("D3", f"{detail}; {exc}")
        ok, vdetail = vtpm.binding(ctx.vtpm, ctx.expected)
        if not ok:
            return failed("D3", vdetail)
        detail = f"{detail}; {vdetail}"
    return passed("D3", detail)


def _documents(ctx: TdContext) -> dict[str, Any] | None:
    documents = ctx.td.documents
    return documents if isinstance(documents, dict) else None


def _no_parse(check_id: str) -> Check:
    return unverifiable(check_id, "no quote of this TD parsed (D3)")


def _d4(ctx: TdContext) -> Check:
    from chutes_sandboxes.trust import snp, tdx

    if ctx.parsed is None or ctx.raw is None:
        return _no_parse("D4")
    documents = _documents(ctx)
    if ctx.tee == "tdx":
        if documents is None:
            return unverifiable("D4", "the bundle carries no collateral for this TD")
        return tdx.hardware(ctx.raw, documents.get("dcap"), at=ctx.at)
    if ctx.pin is None:
        return unverifiable("D4", "no pin of the bundle's pin set names this TD's measurement")
    amd = (documents or {}).get("amd") if documents else None
    crl = ev.b64_member(((amd or {}).get("crl") or {}).get("der_b64"))
    chain = ev.b64_member((ctx.quote or {}).get("cert_chain_b64"))
    check, ctx.snp_result = snp.hardware(
        ctx.raw,
        chain,
        model=ctx.pin["platform_policy"]["processor_model"],
        crl_der=crl,
        at=ctx.at,
    )
    return check


def _d5(ctx: TdContext) -> Check:
    from chutes_sandboxes.trust import snp, tdx

    if ctx.parsed is None or ctx.raw is None:
        return _no_parse("D5")
    if ctx.tee == "tdx":
        return tdx.policy(ctx.parsed, ctx.raw)
    if ctx.pin is None:
        return unverifiable("D5", "no pin of the bundle's pin set names this TD's measurement")
    return snp.policy(ctx.parsed, ctx.pin, ctx.snp_result)


def _endorsements(ctx: TdContext) -> list[bytes]:
    items = (_documents(ctx) or {}).get("gcp_launch_endorsements")
    out = []
    for item in items if isinstance(items, list) else []:
        body = ev.b64_member(item.get("body_b64")) if isinstance(item, dict) else None
        if body is not None:
            out.append(body)
    return out


def firmware_floor(bundle: Bundle) -> Any:
    """The firmware floor D6 holds each admitting build to (``trust.gce.export_floor`` of the
    export's ``firmware/index.json``: the client's code floor, and with a merged index the
    export's floor for the builds sandbox-api admitted automatically), read once per export."""
    from chutes_sandboxes.trust import gce

    if "firmware_floor" not in bundle.cache:
        bundle.cache["firmware_floor"] = gce.export_floor(
            bundle.export.members.get("firmware/index.json")
        )
    return bundle.cache["firmware_floor"]


def _d6(bundle: Bundle, ctx: TdContext) -> Check:
    from chutes_sandboxes.trust import snp, tdx

    if ctx.parsed is None or ctx.raw is None:
        return _no_parse("D6")
    if ctx.pin is None:
        return unverifiable("D6", "no pin of the bundle's pin set names this TD's measurement")
    if _documents(ctx) is None:
        return unverifiable("D6", "the bundle carries no collateral for this TD")
    root = bundle.trust.gce_tcb_root_der
    floor = firmware_floor(bundle)
    if ctx.tee == "tdx":

        def binary(uefi_sha384: str) -> bytes | None:
            return bundle.export.members.get(f"firmware/{uefi_sha384}.fd")

        return tdx.firmware(
            ctx.parsed,
            ctx.pin,
            _endorsements(ctx),
            binary,
            at=ctx.at,
            root_der=root,
            binaries_carried=not bundle.v1,
            firmware_floor=floor,
        )
    pcr0 = ctx.vtpm.pcr("0") if ctx.vtpm is not None else None
    return snp.firmware(
        ctx.parsed,
        ctx.pin,
        _endorsements(ctx),
        pcr0,
        at=ctx.at,
        root_der=root,
        firmware_floor=floor,
    )


def _d7(ctx: TdContext) -> Check:
    from chutes_sandboxes.trust import tdx, vtpm

    if ctx.parsed is None or ctx.raw is None:
        return _no_parse("D7")
    if ctx.pin is None:
        return unverifiable("D7", "no pin of the bundle's pin set names this TD's measurement")
    if ctx.tee == "tdx":
        return tdx.image(ctx.parsed, ctx.pin)
    if ctx.vtpm is None or ctx.expected is None:
        return failed("D7", "the bundle carries no vTPM quote for this TD")
    google = (_documents(ctx) or {}).get("google") or {}
    intermediate = ev.b64_member((google.get("ak_intermediate") or {}).get("der_b64"))
    crls = [
        body
        for body in (
            ev.b64_member(item.get("der_b64"))
            for item in google.get("crls") or []
            if isinstance(item, dict)
        )
        if body is not None
    ]
    check, ctx.vtpm_result = vtpm.image(
        ctx.vtpm,
        ctx.pin,
        vtpm.qualifying_data(ctx.expected),
        intermediate_der=intermediate,
        crls=crls,
        at=ctx.at,
    )
    return check


def _admitted_elsewhere(bundle: Bundle, ctx: TdContext) -> str | None:
    """Why the TD's pin checks are unverifiable: it was admitted under another pin set (a
    ``pins-reload`` during the run), or None."""
    attestation = ctx.td.attestation if isinstance(ctx.td.attestation, dict) else {}
    named = attestation.get("pin_set_sha256")
    if bundle.pin_set is not None and named not in (None, bundle.pin_set.sha256):
        return (
            f"the TD was admitted under pin set {str(named)[:12]}, the bundle carries "
            f"{bundle.pin_set.sha256[:12]} (a pin set reload)"
        )
    return None


def _d8(bundle: Bundle, ctx: TdContext) -> Check:
    from chutes_sandboxes.trust import vtpm

    session = ctx.td.session if isinstance(ctx.td.session, dict) else None
    if session is None:
        return failed("D8", "no session")
    if bundle.pin_set is None:
        return failed("D8", f"the bundle's pin set cannot be read: {bundle.pin_set_error}")
    elsewhere = _admitted_elsewhere(bundle, ctx)
    if elsewhere:
        return unverifiable("D8", elsewhere)
    name = session.get("measurement_name")
    if ctx.pin is None or ctx.release is None:
        return failed("D8", f"the pin set names no measurement {name}")
    problems = []
    if ctx.quote is not None and ctx.quote.get("tee_type", "tdx") != ctx.tee:
        problems.append("the quote's TEE is not the session's")
    if ctx.pin["tee_type"] != ctx.tee:
        problems.append(f"pin {name} is {ctx.pin['tee_type']}'s, the session {ctx.tee}'s")
    if session.get("release_id") != ctx.release["release_id"]:
        problems.append(f"the session's release is not the pin set's {ctx.release['release_id']}")
    platform = session.get("platform")
    shape = "a session before v3 states no platform"
    if isinstance(platform, dict):
        if (platform.get("machine_type"), platform.get("vcpus")) != (
            ctx.pin.get("machine_type"),
            ctx.pin.get("vcpus"),
        ):
            problems.append("the session's machine type or vCPUs are not the pin's")
        shape = f"{platform.get('machine_type')} with {platform.get('vcpus')} vCPUs"
    extra = ""
    if ctx.tee == "sev-snp":
        if ctx.vtpm is None:
            problems.append("no vTPM quote states Secure Boot")
        else:
            ok, detail = vtpm.secure_boot(ctx.vtpm, ctx.pin)
            if not ok:
                problems.append(detail)
            extra = f"; {detail}; {SNP_TSC}"
    if problems:
        return failed("D8", "; ".join(problems))
    return passed(
        "D8",
        f"TEE {ctx.tee}, {shape}; release {ctx.release['release_id']} and measurement {name} are "
        f"the pin set's{extra}",
    )


def _enrollment_checks(td: TdEvidence) -> list[dict[str, Any]]:
    enrollment = td.enrollment if isinstance(td.enrollment, dict) else {}
    return [c for c in enrollment.get("checks") or [] if isinstance(c, dict)]


def _d9(ctx: TdContext) -> Check:
    from chutes_sandboxes.trust import vtpm

    td = ctx.td
    session = td.session if isinstance(td.session, dict) else {}
    enrollment = td.enrollment if isinstance(td.enrollment, dict) else None
    binding = (enrollment or {}).get("binding")
    binding = binding if isinstance(binding, dict) else None
    if ctx.tee == "tdx":
        if ctx.parsed is None:
            return _no_parse("D9")
        mr_owner = ctx.parsed.mr_owner.upper()
        if binding is not None and binding.get("td_mr_owner") is not None:
            if str(binding["td_mr_owner"]).upper() != mr_owner:
                return failed("D9", "MROWNER is not the value enrollment.json states was bound")
            return asserted(
                "D9",
                f"MROWNER {mr_owner[:16]}... equals the value bound at the first enrollment "
                "(enrollment.json, service-asserted)",
            )
        if enrollment is None:
            return unverifiable("D9", "the bundle carries no enrollment.json for this TD")
        stated = [
            c for c in _enrollment_checks(td) if c.get("id") in ("instance_identity", "td_identity")
        ]
        if not stated:
            return unverifiable("D9", "enrollment.json states no binding and no identity check")
        if any(c.get("result") != "pass" for c in stated):
            return failed("D9", "sandbox-api's identity check in enrollment.json did not pass")
        return asserted(
            "D9",
            f"MROWNER {mr_owner[:16]}...: sandbox-api states it equals the value bound at the "
            "first enrollment (enrollment.json, service-asserted)",
        )
    if ctx.vtpm is None:
        return _no_parse("D9")
    try:
        identity = vtpm.identity(ctx.vtpm)
    except ValueError as exc:
        return failed("D9", f"the vTPM key is not a Google AK: {exc}")
    instance = identity.get("instance_id")
    if session.get("server_id") != f"gcp-{instance}":
        return failed("D9", f"the session's server_id is not gcp-{instance}, the AK's instance")
    if binding is None:
        return unverifiable(
            "D9",
            f"the AK is Google's for instance {instance} (= server_id); enrollment.json carries "
            "no binding to compare",
        )
    for key in ("project_number", "zone", "instance_id"):
        if binding.get(key) != identity.get(key):
            return failed("D9", f"the AK's {key} is not the one enrollment.json binds")
    if binding.get("ak_cert_sha256") != hashlib.sha256(ctx.vtpm.ak_der).hexdigest():
        return failed("D9", "the AK is not the one bound at the first enrollment (enrollment.json)")
    return asserted(
        "D9",
        f"the AK is Google's for project {identity.get('project_number')}, zone "
        f"{identity.get('zone')}, instance {instance} (= server_id); its equality with the AK "
        f"bound at the first enrollment is service-asserted; {SNP_IDENTITY}",
    )


# The keyed layout: below ``release/<release_id>/<tee_type>/``, a statement's directory is
# its sequence, a positive integer (at most the ten digits of a statement's largest sequence).
KEYED_STATEMENT = re.compile(r"([1-9][0-9]{0,9})/statement\.json")
IN_FORCE = " in force at the TD's admission"


@dataclass(frozen=True)
class ReleaseDirectory:
    """The one directory of a TD's release evidence, which D10 and D11 both read
    (``release_directory``): ``prefix`` is ``release/<release_id>/`` or the chosen
    ``release/<release_id>/<tee_type>/<sequence>/``, None when none is chosen. ``keyed`` counts
    the TD's TEE's keyed statements whose payload names their path; ``mislabelled`` says which
    keyed statement's payload does not (D11 fails)."""

    prefix: str | None
    keyed: int = 0
    mislabelled: str | None = None

    def what(self, name: str) -> str:
        """``name`` (``provenance`` or ``release statement``) as ``_missing_release`` names it
        when no directory is chosen: with keyed statements, the one in force is missing."""
        if not self.keyed:
            return name
        if name == "release statement":
            return name + IN_FORCE
        return f"{name} beside a release statement{IN_FORCE}"


def _int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _statement_claims(raw: bytes) -> dict[str, Any] | None:
    """A keyed ``statement.json``'s payload, decoded only to choose among the statements (D11
    verifies the chosen one), or None when it does not decode to an object."""
    from chutes_sandboxes.trust import releases

    try:
        envelope = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    value = envelope.get("payload") if isinstance(envelope, dict) else None
    if not isinstance(value, str) or len(value) > 2 * releases.MAX_PAYLOAD:
        return None
    payload = ev.b64_member(value)
    if payload is None:
        return None
    try:
        document = json.loads(payload)
    except (ValueError, RecursionError):
        return None
    return document if isinstance(document, dict) else None


def _keyed_directory(bundle: Bundle, ctx: TdContext, release_id: str) -> ReleaseDirectory:
    base = f"release/{release_id}/{ctx.tee}/"
    admitted = ctx.admitted.timestamp() if ctx.admitted is not None else None
    keyed = 0
    in_force: list[int] = []
    mislabelled: str | None = None
    for name in sorted(n for n in bundle.export.members if n.startswith(base)):
        located = KEYED_STATEMENT.fullmatch(name[len(base) :])
        if located is None:
            continue
        sequence = int(located.group(1))
        claims = _statement_claims(bundle.export.members[name])
        if claims is None:
            mislabelled = mislabelled or (
                f"{name} is not the statement its path names: its payload does not decode to an "
                "object"
            )
            continue
        differing = [
            f"{key} is not {expected}"
            for key, expected in (
                ("sequence", sequence),
                ("tee_type", ctx.tee),
                ("release_id", release_id),
            )
            if not (claims.get(key) == expected and type(claims.get(key)) is type(expected))
        ]
        if differing:
            mislabelled = mislabelled or (
                f"{name} is not the statement its path names: its payload's {', '.join(differing)}"
            )
            continue
        keyed += 1
        issued, expires = claims.get("issued_at"), claims.get("expires_at")
        if admitted is not None and _int(issued) and _int(expires) and issued <= admitted < expires:
            in_force.append(sequence)
    prefix = f"{base}{max(in_force)}/" if in_force else None
    return ReleaseDirectory(prefix, keyed, mislabelled)


def release_directory(bundle: Bundle, ctx: TdContext) -> ReleaseDirectory:
    """The directory of the TD's release evidence that D10 and D11 read:
    ``release/<release_id>/`` when it holds ``statement.json`` (the release's TDs took one
    statement). Otherwise, of the statements ``release/<release_id>/<tee_type>/<n>/statement.json``
    under the TD's TEE (``n`` a positive integer), decoded for this choice only, those whose
    payload names sequence ``n``, that TEE and that release and was in force at the TD's admission
    (``issued_at <= admitted < expires_at``): the highest ``n``. The path only locates a
    statement; one whose payload names another sequence, TEE or release is ``mislabelled``."""
    if ctx.directory is None:
        release_id = str((ctx.release or {}).get("release_id"))
        plain = f"release/{release_id}/"
        if bundle.export.members.get(plain + "statement.json") is not None:
            ctx.directory = ReleaseDirectory(plain)
        else:
            ctx.directory = _keyed_directory(bundle, ctx, release_id)
    return ctx.directory


def _missing_release(bundle: Bundle, check_id: str, release_id: str, what: str) -> Check:
    reason = bundle.why_unavailable("release", release_id)
    if reason is not None:
        return unverifiable(
            check_id, f"sandbox-api did not export release {release_id}'s {what} ({reason})"
        )
    return failed(check_id, f"the bundle carries no {what} for release {release_id}")


def _d10(bundle: Bundle, ctx: TdContext) -> Check:
    from chutes_sandboxes.trust import provenance

    if bundle.v1:
        return unverifiable(
            "D10",
            "bundle v1 carries no release provenance: its pins are the bundle's own",
            carried=False,
        )
    if bundle.pin_set is None:
        return failed("D10", f"the bundle's pin set cannot be read: {bundle.pin_set_error}")
    elsewhere = _admitted_elsewhere(bundle, ctx)
    if elsewhere:
        return unverifiable("D10", elsewhere)
    if ctx.pin is None or ctx.release is None:
        return failed("D10", "the pin set names no measurement of this TD")
    release_id = ctx.release["release_id"]
    directory = release_directory(bundle, ctx)
    if directory.prefix is None:
        return _missing_release(bundle, "D10", release_id, directory.what("provenance"))
    payload = bundle.export.members.get(directory.prefix + "provenance.json")
    signature = bundle.export.members.get(directory.prefix + "provenance.sig")
    if payload is None or signature is None:
        return _missing_release(bundle, "D10", release_id, "provenance")
    keys = bundle.trust.provenance_keys
    if not keys:
        return unverifiable(
            "D10",
            f"no release provenance key is built in for environment {bundle.trust.environment}; "
            "pass --provenance-key",
        )
    try:
        index = provenance.verify_signature(payload, signature, keys)
        document = provenance.check_release(ctx.release, payload)
        row = provenance.row(document, ctx.pin)
    except provenance.ProvenanceError as exc:
        return failed("D10", str(exc))
    differing = provenance.pin_mismatches(ctx.pin, row["values"])
    if differing:
        return failed(
            "D10",
            f"pin {ctx.pin['measurement_name']} differs from its signed provenance row in "
            f"{', '.join(differing)}",
        )
    try:
        runtime_words = _d10_runtime(ctx, document)
    except ss.SessionError as exc:
        return failed("D10", f"the container runtime is not its release's signed one: {exc}")
    spki = roots.key_spki_sha256(keys[index]) or "?"
    extra = " and its snp_platform_policy" if ctx.tee == "sev-snp" else ""
    return passed(
        "D10",
        f"pin {ctx.pin['measurement_name']} equals its row{extra} of release {release_id}'s "
        f"provenance, signed by the {bundle.trust.environment} provenance key (SPKI {spki[:12]})"
        f"{runtime_words}",
    )


def _d10_runtime(ctx: TdContext, document: dict[str, Any]) -> str:
    """D10's container runtime (client 0.5.0, the shared module's
    ``check_session_oci_runtime`` and ``check_member_oci_runtime``): the session's (a
    TD's, or a shared VM's member session's) runtime is bound to its release provenance's signed
    ``sandbox_oci_runtimes`` (a gVisor runtime's release, runtime file and, for a sandbox
    session, binaries and both seccomp digests are the signed entry's), and the pin offers it
    (``check_pin_oci_runtimes``: a shared pin's ``oci_runtimes``, absent meaning ``["runc"]``).
    Sets ``ctx.oci_block`` and ``ctx.oci_runtime``; returns D10's words for a gVisor runtime or a
    member v2 (nothing for every other session, whose detail is 0.4.8's). Raises SessionError."""
    from chutes_sandboxes.trust import provenance

    session = ctx.td.session
    block = document.get(provenance.OCI_RUNTIMES_KEY)
    assert ctx.pin is not None
    if isinstance(session, dict) and session.get("schema") in MEMBER_SESSION_SCHEMAS:
        name = ss.check_member_oci_runtime(session, block)
        what = "the member session's"
    else:
        name = ss.check_session_oci_runtime(session, block)
        what = "the session's"
    offered = ss.check_pin_oci_runtimes(
        ctx.pin.get("oci_runtimes"), block, shared="lower_layers" in ctx.pin
    )
    if name not in offered:
        raise ss.SessionError(f"pin {ctx.pin['measurement_name']} does not offer {name}")
    ctx.oci_block, ctx.oci_runtime = block, name
    if name == ss.GVISOR_RUNTIME:
        runtime = session["oci_runtime"]
        return (
            f"; {what} runtime gVisor (runsc {runtime['release']}, runtime file "
            f"{runtime['config_sha256'][:12]}) is that provenance's signed sandbox_oci_runtimes "
            "entry, and the pin offers it"
        )
    if isinstance(session, dict) and session.get("schema") == ss.MEMBER_SESSION_SCHEMA_V2:
        return "; the member session names runc, the image's own runtime"
    return ""


def _d10_sandbox_runtime(state: MemberState, td: TdEvidence, check: Check) -> Check:
    """A shared TD's D10 (its VM's, checked once, ``check``) with the TD's own runtime bound to
    the member's signed ``sandbox_oci_runtimes`` (``check_session_oci_runtime``): a gVisor
    session's release, runtime file, binaries and seccomp digests are the signed entry's; a
    runc session's runtime block is absent or null. A refusal fails D10 for this TD."""
    if check.result != PASS or state.ctx is None:
        return check
    try:
        name = ss.check_session_oci_runtime(td.session, state.ctx.oci_block)
    except ss.SessionError as exc:
        return failed("D10", f"this sandbox's container runtime is not its release's: {exc}")
    if name != ss.GVISOR_RUNTIME:
        return check
    return dataclasses.replace(
        check,
        detail=f"{check.detail}; this sandbox's runtime block (release, runtime file, binaries "
        "and both seccomp digests) is that entry's",
    )


def _admission_floor(bundle: Bundle, ctx: TdContext) -> Check | None:
    """``--admitted-after`` (module docstring, "Your floors"): D11's failure for a TD whose stated
    admission is before the caller's floor, else None. A TD that states no admission leaves the
    floor undecided; that is reported after D11's own checks (``_floor_undecided``), never in
    their place."""
    floor = bundle.admitted_after
    if floor is None or ctx.admitted is None or ctx.admitted >= floor:
        return None
    return failed(
        "D11",
        f"the TD was admitted at {_iso(ctx.admitted)}, before your floor (--admitted-after "
        f"{_iso(floor)})",
    )


def _floor_undecided(bundle: Bundle, ctx: TdContext, check: Check) -> Check:
    """D11's ``check`` under an ``--admitted-after`` floor that the TD's admission cannot decide
    (it states none): a failure D11 decided stands; any other
    result (unverifiable: D11 passes only at a stated admission) is unverifiable and names the
    undecided floor, counted even for a bundle v1, since the caller's floor is not a format gap."""
    floor = bundle.admitted_after
    if floor is None or ctx.admitted is not None or check.result == FAIL:
        return check
    return unverifiable(
        "D11",
        f"{check.detail}; your floor (--admitted-after {_iso(floor)}) is not decided: the TD "
        "states no admission time",
    )


def _d11(bundle: Bundle, ctx: TdContext) -> Check:
    early = _admission_floor(bundle, ctx)
    if early is not None:
        return early
    return _floor_undecided(bundle, ctx, _d11_statement(bundle, ctx))


def _d11_statement(bundle: Bundle, ctx: TdContext) -> Check:
    """D11 without the ``--admitted-after`` floor: the release statement in force at the TD's
    admission, and the ``--min-release-sequence`` floor on it."""
    from chutes_sandboxes.trust import releases

    if bundle.v1:
        if bundle.min_release_sequence is not None:
            return unverifiable(
                "D11",
                "bundle v1 carries no release statement, so your floor (--min-release-sequence "
                f"{bundle.min_release_sequence}) is not decided",
            )
        return unverifiable("D11", "bundle v1 carries no release statement", carried=False)
    if bundle.pin_set is None:
        return failed("D11", f"the bundle's pin set cannot be read: {bundle.pin_set_error}")
    elsewhere = _admitted_elsewhere(bundle, ctx)
    if elsewhere:
        return unverifiable("D11", elsewhere)
    if ctx.release is None:
        return failed("D11", "the pin set names no measurement of this TD")
    release_id = ctx.release["release_id"]
    directory = release_directory(bundle, ctx)
    if directory.mislabelled is not None:
        return failed("D11", directory.mislabelled)
    if directory.prefix is None and directory.keyed and ctx.admitted is None:
        return unverifiable(
            "D11",
            f"release {release_id}'s statements are keyed by sequence "
            f"(release/{release_id}/{ctx.tee}/<sequence>/) and the TD's admission time is unknown "
            "(attestation.json's quote names no fetched_at), so which was in force then is not "
            "decided",
        )
    if directory.prefix is None:
        return _missing_release(bundle, "D11", release_id, directory.what("release statement"))
    raw = bundle.export.members.get(directory.prefix + "statement.json")
    payload = bundle.export.members.get(directory.prefix + "provenance.json")
    if raw is None or payload is None:
        return _missing_release(bundle, "D11", release_id, "release statement")
    keys = bundle.trust.release_keys
    if not keys:
        return unverifiable(
            "D11",
            f"no sandbox release key is built in for environment {bundle.trust.environment}; "
            "pass --receipt-key",
        )
    try:
        envelope = json.loads(raw)
    except (ValueError, RecursionError):
        return failed("D11", f"{directory.prefix}statement.json is not JSON")
    try:
        statement = releases.verify_statement(
            envelope, keys=keys, environment=bundle.trust.environment, now=bundle.now.timestamp()
        )
        activated = releases.check_entry(statement, payload, bundle.pin_set)
    except releases.StatementError as exc:
        return failed("D11", str(exc))
    if statement.tee_type != ctx.tee:
        return failed("D11", f"the release statement is {statement.tee_type}'s, the TD {ctx.tee}'s")
    # With a variant release in the pin set, a TEE has two releases; the statement must
    # activate the TD's own (its measurement's release), not its TEE's other one.
    if activated is not ctx.release:
        return failed(
            "D11",
            f"the release statement activates the {statement.label} release "
            f"{activated['release_id']}, not this TD's release {release_id}",
        )
    issued = dt.datetime.fromtimestamp(statement.issued_at, dt.UTC)
    expiry = dt.datetime.fromtimestamp(statement.expires_at, dt.UTC)
    expired_now = statement.expired(bundle.now.timestamp())
    ctx.statement = {
        "release_id": release_id,
        "sequence": statement.sequence,
        "key_id": statement.key_id,
        "issued_at": _iso(issued),
        "expires_at": _iso(expiry),
        "admitted_at": _iso(ctx.admitted) if ctx.admitted is not None else None,
        "expired_now": expired_now,
    }
    named = (
        f"release statement sequence {statement.sequence} for release {release_id} and this pin "
        f"set, signed by sandbox release key {statement.key_id[:12]}"
    )
    floor = bundle.min_release_sequence
    if floor is not None and statement.sequence < floor:
        return failed("D11", f"the {named}, is below your floor (--min-release-sequence {floor})")
    # A release statement's expiry refuses new member creation. The TD's own instant, its
    # admission, must fall in the statement's lifetime; the verifier's clock only reports expiry.
    if ctx.admitted is None:
        return unverifiable(
            "D11",
            f"{named}; the TD's admission time is unknown (attestation.json's quote names no "
            "fetched_at), so whether the statement was in force then is not decided",
        )
    admitted = ctx.admitted.timestamp()
    if admitted >= statement.expires_at:
        return failed(
            "D11",
            f"the TD was admitted at {_iso(ctx.admitted)}, after the {named} expired at "
            f"{_iso(expiry)}: an expired statement admits no new member",
        )
    if admitted < statement.issued_at:
        return unverifiable(
            "D11",
            f"the TD was admitted at {_iso(ctx.admitted)}, before the {named} was issued at "
            f"{_iso(issued)} (a later re-signing): the statement in force at its admission is not "
            "in the bundle",
        )
    now = (
        f"; expired {_iso(expiry)} by this clock, so it admits no new member now"
        if expired_now
        else f"; expires {_iso(expiry)}"
    )
    floors = "" if floor is None else f"; at or above your floor (--min-release-sequence {floor})"
    if bundle.admitted_after is not None:
        floors += (
            f"; admitted at or after your floor (--admitted-after {_iso(bundle.admitted_after)})"
        )
    return passed(
        "D11",
        f"{named}, in force at the TD's admission at {_iso(ctx.admitted)} (issued "
        f"{_iso(issued)}){now}{floors}",
    )


def _d12(ctx: TdContext) -> Check:
    try:
        chain = ev.chain_of(ctx.td)
    except EvidenceError as exc:
        return failed("D12", str(exc))
    ctx.chain = chain
    ctx.notes["chain_state"] = str(chain["state"])
    if chain["state"] == "complete":
        reason = chain.get("close_reason")
        return passed(
            "D12",
            f"{chain.get('records')} records, linked and signed under the session's transcript key, "
            f"complete to the signed close" + (f" ({reason})" if reason else ""),
        )
    if chain["state"] == "incomplete":
        return unverifiable(
            "D12",
            f"{chain.get('records')} records verify; no signed close: the chain is incomplete",
        )
    return failed(
        "D12",
        f"the chain is invalid: {chain.get('failure')} at seq {chain.get('seq')} ({chain.get('detail')})",
    )


def _d13(bundle: Bundle, ctx: TdContext, member: MemberState | None = None) -> Check:
    """D13: the open record's isolation self-check, a shared TD's VM's ``member_open``, the
    container's signed posture (``_d13_posture``) and, for a gVisor sandbox (client 0.5.0), its
    runtime posture and begin probe (``_d13_gvisor``)."""
    check = _d13_posture(ctx, _d13_isolation(bundle, ctx, member))
    if check.result != PASS or not ss.is_gvisor_session(ctx.td.session):
        return check
    return _d13_gvisor(ctx, check)


# What a named security profile gives a workload container beside the standard one, for D13 and the
# details.
SECURITY_PROFILE_WORDS = {
    ss.CHROOT_PROFILE: "the standard profile with the chroot system call (CAP_SYS_CHROOT)",
    ss.TRACEME_PROFILE: "the standard profile with one ptrace request (PTRACE_TRACEME)",
}


def _d13_posture(ctx: TdContext, check: Check) -> Check:
    """The session's signed posture against its security profile's exact values
    (``ss.posture_problem``: the capabilities and the seccomp digest, for the standard profile
    too), once the isolation self-check did not fail. Check D10 holds a gVisor slot's seccomp
    digests to its release, and nothing its capabilities; OS6 compares the OpenShell variant's."""
    if check.result == FAIL:
        return check
    session = ctx.td.session
    named = ss.session_security_profile(session)
    problem = ss.posture_problem(session, named)
    if problem is not None:
        return failed("D13", f"{check.detail}; the signed posture: {problem}")
    if named is None or check.result != PASS:
        return check
    return passed(
        "D13",
        f"{check.detail}; the container ran in security profile {named}, "
        f"{SECURITY_PROFILE_WORDS[named]}, with exactly its capabilities and seccomp profile",
    )


# D13's words for a gVisor sandbox (the gVisor profile's 20-probe matrix against runc's, which
# this check does not establish, so the line names it as a measurement not checked here).
GVISOR_D13 = (
    "container runtime gVisor (runsc {release}, {platform}, {network} network, overlay "
    "{overlay}): the measured profile is enforced by gVisor (--oci-seccomp), device paths are "
    "masked by empty read-only tmpfs mounts, and the begin probe read seccomp mode 2 and a "
    "refused unshare (per the gVisor profile's measurement, not checked here, that profile "
    "gives runc's verdict on 19 of its 20 probes, clone3 ENOSYS by design)"
)


def _d13_gvisor(ctx: TdContext, check: Check) -> Check:
    """A gVisor sandbox's D13: the session's posture is ``sandbox-posture-gvisor-v1`` and
    its runtime block gVisor's fixed posture (systrap, host network, no overlay, ``--oci-seccomp``,
    tmpfs masks; D1 validated it), and the ``begin`` outcome's ``runtime_probe`` in the chain D12
    verified holds every passing value (``ss.runtime_probe_passes``): the Sentry's seccomp mode 2,
    no-new-privileges, the slot's uid, cgroup and fenced netns; inside, seccomp mode 2, a refused
    ``unshare -U``, every mask empty and the three ``/proc`` mask paths absent. A probe that failed
    fails D13; a chain with no probe recorded (no begin outcome yet, or a begin that failed before
    it ran) leaves it unverifiable."""
    session = ctx.td.session
    runtime = session["oci_runtime"]
    if (session.get("posture") or {}).get("version") != ss.GVISOR_POSTURE_VERSION:
        return failed("D13", f"{check.detail}; the gVisor session's posture is not gVisor's")
    walked = (ctx.chain or {}).get("oci_runtime")
    probe = walked.get("runtime_probe") if isinstance(walked, dict) else None
    if probe is None:
        return unverifiable(
            "D13",
            f"{check.detail}; the verified chain records no gVisor begin probe (the sandbox's "
            "begin did not complete)",
        )
    if not ss.runtime_probe_passes(probe):
        return failed("D13", f"{check.detail}; the gVisor begin probe did not pass")
    words = GVISOR_D13.format(
        release=runtime["release"],
        platform=runtime["platform"],
        network=runtime["network"],
        overlay=runtime["overlay"],
    )
    return passed("D13", f"{check.detail}; {words}")


def _d13_isolation(bundle: Bundle, ctx: TdContext, member: MemberState | None = None) -> Check:
    session = ctx.td.session if isinstance(ctx.td.session, dict) else {}
    if session.get("schema") not in (
        ss.SESSION_SCHEMA_V3,
        ss.SESSION_SCHEMA_V4,
        ss.SESSION_SCHEMA_V5,
    ):
        return unverifiable(
            "D13",
            "a session before v3 has no isolation self-check in its open record",
            carried=not bundle.v1,
        )
    if ctx.notes.get("chain_state") not in ("complete", "incomplete"):
        return failed("D13", "the open record is not in a verified chain (D12)")
    first = ctx.td.records[0]["record"] if ctx.td.records else None
    data = first.get("data") if isinstance(first, dict) and first.get("op") == "open" else None
    isolation = data.get("isolation") if isinstance(data, dict) else None
    if not isinstance(isolation, dict):
        return failed("D13", "the open record carries no isolation self-check")
    values = [isolation.get(k) for k in ("boot_key", "configfs", "tdx_measurements")]
    devices = isolation.get("devices")
    values += list(devices.values()) if isinstance(devices, dict) else [None]
    if not all(value in ISOLATION_STATES for value in values):
        return failed("D13", "the open record states a device or secret path visible")
    detail = (
        "the signed open record states the boot key, configfs, /dev/sev-guest, /dev/tdx_guest, "
        "/dev/tpm0, /dev/tpmrm0 and the TDX measurements absent or hidden"
    )
    if member is None:
        return passed("D13", detail)
    # A shared TD: its VM's member_open, the ledger's seq 0 signed by
    # the ledger key the attested member session names, states the same for the VM, KSM off and
    # (client 0.4.3) the VM's lower-layer mode, idmapped_shared or
    # per_slot_copy (validate_member_record_v1 admits no other member_open).
    if member.problem is not None:
        return Check("D13", member.problem.result, f"{detail}; {member.problem.detail}")
    if member.ledger is None:
        return unverifiable(
            "D13",
            f"{detail}; sandbox-api did not export member {member.member_id}'s ledger "
            f"({member.ledger_unavailable}), so its member_open is not checked",
        )
    ledger = member.ledger
    if ledger["records"] == 0:
        failure = f": {ledger['failure']} at seq {ledger['seq']}" if ledger["failure"] else ""
        return failed(
            "D13",
            f"{detail}; member {member.member_id}'s member_open is not in a verified ledger{failure}",
        )
    mode = ledger.get("lower_layers")
    lower = _lower_layer_words(mode)
    # Client 0.4.3: the mode its release declares for its shape (the pin's
    # ``lower_layers``, which the release provenance signs, D10); sandbox-api refuses a member
    # whose signed mode differs at its claim, so a differing one never ran a sandbox it admitted.
    pin = member.ctx.pin if member.ctx is not None else None
    declared = pin.get("lower_layers") if isinstance(pin, dict) else None
    if declared is not None and mode != declared:
        return failed(
            "D13",
            f"{detail}; member {member.member_id}'s signed member_open states "
            f"{lower}, but its release declares {_lower_layer_words(declared)} for its shape",
        )
    release = (
        ", the mode its release declares for its shape"
        if declared is not None
        else "; the bundle carries no mode its release declares"
    )
    return passed(
        "D13",
        f"{detail}; member {member.member_id}'s signed member_open states the same for its VM, "
        f"with KSM off and {lower}{release}",
    )


def _lower_layer_words(mode: Any) -> str:
    if isinstance(mode, str) and mode in LOWER_LAYER_WORDS:
        return LOWER_LAYER_WORDS[mode]
    return "an unstated lower-layer mode"


# D13's words for the lower-layer mode a member_open signs (client 0.4.3):
# whether the VM's sandboxes shared its read-only image layers or each had its own copy.
LOWER_LAYER_WORDS = {
    "idmapped_shared": "image layers shared read-only between its sandboxes (idmapped_shared)",
    "per_slot_copy": "a copy of the image in each sandbox's own storage (per_slot_copy)",
}


# The checks that compare a TD's evidence with a value of its pin entry, per TEE (the unsigned
# pins rule, module docstring): TDX D6 (the firmware policy and RTMR0 template), D7 (RTMR1-3) and
# D8 (shape, release, measurement); SEV-SNP D4 too (the pin's processor model chooses the ARK)
# and D5 (the guest policy, VMPL and TCB floor). TDX D4 and D5 read no pin value.
PIN_DEPENDENT: dict[str, tuple[str, ...]] = {
    "tdx": ("D6", "D7", "D8"),
    "sev-snp": ("D4", "D5", "D6", "D7", "D8"),
}


def unsigned_pins(checks: list[Check], tee: str) -> list[Check]:
    """``checks`` with the unsigned pins rule applied: unless D10 passes, each ``PIN_DEPENDENT``
    check of the TD's TEE that passed (or is service-asserted) is ``unverifiable``, its detail
    naming D10's result and reason, and carried as D10 is (a bundle v1's own pins are what its
    format cannot carry). A failed or unverifiable check keeps its result."""
    d10 = next((c for c in checks if c.id == "D10"), None)
    if d10 is None or d10.result == PASS:
        return checks
    dependent = PIN_DEPENDENT.get(tee, PIN_DEPENDENT["sev-snp"])
    return [
        dataclasses.replace(
            check,
            result=UNVERIFIABLE,
            detail=f"{check.detail}; it rests on a pin no verified provenance signs "
            f"(D10 {d10.result}: {d10.detail})",
            carried=d10.carried,
        )
        if check.id in dependent and check.result in (PASS, SERVICE_ASSERTED)
        else check
        for check in checks
    ]


# ------------------------------------------------------------------ shared VMs: the member

# What a shared TD's member-level checks need from the bundle.
MEMBER_WHAT = "member"
LEDGER_WHAT = "member_ledger"
DOCUMENT_WHAT = "trust_domain"


@dataclass
class MemberState:
    """One shared VM's member checks, made once for every TD of the bundle that ran in it
    (``member_state``): ``problem`` when the bundle carries no member evidence to check (failed,
    or unverifiable when ``unavailable`` names it); otherwise ``binding`` (the member session, v1
    or v2, validates and verifies under its boot key, memberd's leaf when carried, and the member quote
    binds that session: D3's member half), ``checks`` (D4-D11 over the member's quote, collateral,
    enrollment and pins, the unsigned pins rule applied), the member ledger walked
    (``ss.check_member_ledger``; None when ``unavailable`` names it) and its admission."""

    member_id: str
    evidence: MemberEvidence | None = None
    ctx: TdContext | None = None
    problem: Check | None = None
    binding: Check | None = None
    checks: list[Check] = field(default_factory=list)
    ledger: dict[str, Any] | None = None
    ledger_unavailable: str | None = None

    def checked_at(self) -> str:
        """``(checked once for its VM at <time>)``: the member's admission,
        its quote's ``fetched_at`` (sandbox-api's statement)."""
        admitted = self.ctx.admitted if self.ctx is not None else None
        when = _iso(admitted) if admitted is not None else "an unstated time"
        return f"(checked once for its VM at {when})"


def _member_problem(bundle: Bundle, member_id: str, why: str) -> Check:
    reason = bundle.why_unavailable(MEMBER_WHAT, member_id)
    if reason is not None:
        return unverifiable(
            "D3", f"sandbox-api did not export member {member_id} ({reason}): {why}"
        )
    return failed("D3", f"the bundle carries no member {member_id}: {why}")


def _member_binding(bundle: Bundle, state: MemberState) -> Check:
    """D3's member half: the member session (v1, or from client 0.5.0 v2:
    ``ss.validate_any_member_session``) validates and its boot-key signature verifies with an
    issuer whose SPKI is the session's ``issuer_spki_sha256`` (``issuer.crt``, when
    carried, is that certificate); memberd's serving leaf, when carried, is the boot key's leaf
    for this member and the one the session names; and the member quote binds the member session
    exactly as a v3 session's quote binds it (``ss.quote_nonce``, ``ss.report_data``; on SEV-SNP
    the vTPM ``extraData`` too)."""
    from cryptography import x509

    assert state.ctx is not None and state.evidence is not None
    ctx, member = state.ctx, state.evidence
    session = member.session
    where = f"member {state.member_id}"
    if not isinstance(session, dict) or member.signature is None:
        return failed("D3", f"the bundle carries no member session and signature for {where}")
    try:
        ss.validate_any_member_session(session)
    except ss.SessionError as exc:
        return failed("D3", f"{where}'s session does not validate: {exc}")
    if session["member_id"] != state.member_id:
        return failed("D3", f"members/{state.member_id}/session.json names another member")
    keys = session["keys"]
    if not ss.verify_member_session_signature(session, member.signature, keys["issuer_cert_pem"]):
        return failed("D3", f"{where}'s session signature does not verify under the boot key")
    try:
        issuer = x509.load_pem_x509_certificate(keys["issuer_cert_pem"].encode("ascii"))
    except ValueError:
        return failed("D3", f"{where}'s issuer certificate does not parse")
    if ss.spki_sha256(issuer) != keys["issuer_spki_sha256"]:
        return failed("D3", f"{where}'s issuer_spki_sha256 is not its boot certificate's")
    if member.issuer_pem is not None:
        try:
            carried = x509.load_pem_x509_certificate(member.issuer_pem)
        except ValueError:
            return failed("D3", f"members/{state.member_id}/issuer.crt is not a PEM certificate")
        if carried != issuer:
            return failed("D3", f"members/{state.member_id}/issuer.crt is not the boot certificate")
    leaf = "memberd's serving leaf is not carried"
    if member.serving_pem is not None:
        try:
            ss.verify_member_leaf(
                member.serving_pem,
                keys["issuer_cert_pem"],
                member_id=state.member_id,
                claim_request_sha256=session["claim_request_sha256"],
                now=ctx.at,
            )
            served = x509.load_pem_x509_certificate(member.serving_pem)
        except (ss.SessionError, ValueError) as exc:
            return failed("D3", f"memberd's serving leaf does not verify at {_iso(ctx.at)}: {exc}")
        if ss.spki_sha256(served) != keys["serving_leaf_spki_sha256"]:
            return failed("D3", "memberd's serving.crt is not the leaf the member session names")
        leaf = "memberd's serving leaf is the boot key's leaf for this member"
    ctx.issuer = issuer
    ctx.expected = ss.report_data(
        ss.quote_nonce(session, member.signature), ss.spki_der(issuer.public_key())
    )
    quote = _d3(bundle, ctx)
    if quote.result != PASS:
        return Check("D3", quote.result, f"{where}'s quote: {quote.detail}", quote.carried)
    return passed(
        "D3",
        f"{where}'s quote binds its member session ({quote.detail}); the session validates and "
        f"is signed by the VM's boot key (SPKI {keys['issuer_spki_sha256'][:12]}); {leaf}",
    )


def member_state(bundle: Bundle, member_id: str) -> MemberState:
    """The member checks of one shared VM (``MemberState``), made once per bundle: its binding,
    D4-D11 over its own evidence (sandbox-api's member attestation view, enrollment statement,
    collateral and the pin of its measurement) and its ledger."""
    if member_id in bundle.members:
        return bundle.members[member_id]
    state = MemberState(member_id)
    bundle.members[member_id] = state
    if member_id not in ev.member_ids(bundle.export):
        state.problem = _member_problem(bundle, member_id, "its session, quote and ledger")
        return state
    try:
        state.evidence = ev.member_evidence(bundle.export, member_id)
    except EvidenceError as exc:
        state.problem = failed("D3", f"member {member_id}: {exc}")
        return state
    state.ctx = _context(bundle, state.evidence.as_td())
    state.binding = _member_binding(bundle, state)
    ctx = state.ctx
    checks = [_d4(ctx), _d5(ctx), _d6(bundle, ctx), _d7(ctx), _d8(bundle, ctx), _d9(ctx)]
    checks += [_d10(bundle, ctx), _d11(bundle, ctx)]
    if "nonce" in ctx.notes:
        state.binding = dataclasses.replace(
            state.binding, detail=f"{state.binding.detail} ({ctx.notes['nonce']})"
        )
    state.checks = unsigned_pins(checks, ctx.tee)
    reason = bundle.why_unavailable(LEDGER_WHAT, member_id)
    if reason is not None:
        state.ledger_unavailable = reason
        return state
    try:
        state.ledger = ss.check_member_ledger(
            state.evidence.session, str(state.evidence.signature), state.evidence.ledger
        )
    except (ss.SessionError, KeyError, TypeError, ValueError, AttributeError) as exc:
        state.ledger = {
            "state": "invalid",
            "failure": "schema",
            "detail": f"the ledger cannot be read ({type(exc).__name__})",
            "seq": None,
            "records": 0,
        }
    return state


def _as_member_check(state: MemberState, check: Check) -> Check:
    """A member check as a TD of that VM reports it: ``evaluated_on: member``, its detail saying
    it was checked once for the VM."""
    return dataclasses.replace(
        check, detail=f"{check.detail} {state.checked_at()}", evaluated_on="member"
    )


# The platform fields a shared TD's session must share with its member session: the shape. The
# agent reads ``clocksource`` and ``MemTotal`` again at the claim and at every slot start, so a
# long-lived member's later sessions may state others (a clocksource switched after the claim):
# those are the session's own readings, which D1's v4 validation bounds.
SHARED_PLATFORM_FIELDS = ("machine_type", "vcpus")


def _d3_shared(ctx: TdContext, state: MemberState) -> Check:
    """D3 for a shared TD: the member quote binds the member session (D3's member
    half, ``_member_binding``), this TD's session is signed by the same boot key (its
    ``issuer_spki_sha256`` is the member session's) and names that member session's sha256 and
    member id, and it states the member's TEE, shape (``SHARED_PLATFORM_FIELDS``), provider,
    server, enrollment, release and measurement: the session was made inside the VM that quote
    attests."""
    if ctx.expected is None:
        return failed("D3", "no verified session to bind (D1)")
    if state.problem is not None:
        return state.problem
    assert state.binding is not None and state.evidence is not None
    if state.binding.result != PASS:
        return state.binding
    session, member = ctx.td.session, state.evidence.session
    problems = []
    if session["keys"]["issuer_spki_sha256"] != member["keys"]["issuer_spki_sha256"]:
        problems.append("this session is not signed by its VM's boot key (another issuer)")
    named = session["boundary"]["member"]
    if named["member_session_sha256"] != ss.session_sha256(member):
        problems.append("this session names another member session")
    if named["member_id"] != member["member_id"]:
        problems.append("this session names another member")
    for name in (
        "tee_type",
        "provider",
        "server_id",
        "enrollment_generation",
        "release_id",
        "measurement_name",
    ):
        if session.get(name) != member.get(name):
            problems.append(f"its {name} is not its member session's")
    platform, member_platform = session.get("platform") or {}, member.get("platform") or {}
    for name in SHARED_PLATFORM_FIELDS:
        if platform.get(name) != member_platform.get(name):
            problems.append(f"its platform.{name} is not its member session's")
    if problems:
        return failed("D3", "; ".join(problems))
    return passed(
        "D3",
        f"{state.binding.detail}; this session is signed by the same boot key and names member "
        f"session {ss.session_sha256(member)[:12]} {state.checked_at()}",
    )


def _verified_records(ctx: TdContext) -> list[dict[str, Any]]:
    """The TD's records its chain walk verified (D12): all of a ``complete`` or ``incomplete``
    chain, the prefix before the first failure of an ``invalid`` one."""
    chain = ctx.chain or {}
    entries = ctx.td.records
    if chain.get("state") == "invalid":
        entries = entries[: chain.get("seq") or 0]
    elif chain.get("state") not in ("complete", "incomplete"):
        entries = []
    return [entry["record"] for entry in entries]


def _d14(ctx: TdContext, state: MemberState | None) -> Check:
    """D14, the member ledger: ``ss.check_member_ledger`` is not ``invalid``, and
    the ledger binds this TD (``ss.cotenants_of``): it opened this session's slot once, with the
    session's slot block, CPU group, session sha256, start request, role, run, trial, image and
    trust domain, chained on its ``ledger_head_at_start``, with ``cotenants_at_start`` slots live
    then, and the chain's ``open`` names that ``slot_open``'s link. ``not_applicable`` for an
    Isolated VM; unverifiable when the bundle's ledger prefix stops before the TD's slot."""
    if state is None:
        return not_applicable("D14", "Isolated VM: no member ledger")
    if ctx.issuer is None:
        return failed("D14", "no verified session names the member ledger (D1)")
    if state.problem is not None:
        return Check("D14", state.problem.result, state.problem.detail)
    assert state.evidence is not None
    if state.ledger is None:
        return unverifiable(
            "D14",
            f"sandbox-api did not export member {state.member_id}'s ledger "
            f"({state.ledger_unavailable})",
        )
    ledger, session = state.ledger, ctx.td.session
    if ledger["state"] == "invalid":
        return failed(
            "D14",
            f"member {state.member_id}'s ledger is invalid: {ledger['failure']} at seq "
            f"{ledger['seq']} ({ledger['detail']})",
        )
    start = session["boundary"]["member"]["ledger_head_at_start"]
    if ledger["state"] == "open" and ledger["records"] <= start["seq"] + 1:
        return unverifiable(
            "D14",
            f"the bundle's ledger of member {state.member_id} stops at seq "
            f"{ledger['records'] - 1}, before this sandbox's slot_open (seq {start['seq'] + 1})",
        )
    try:
        found = ss.cotenants_of(ledger, session, _verified_records(ctx))
    except ss.SessionError as exc:
        return failed("D14", f"member {state.member_id}'s ledger does not bind this sandbox: {exc}")
    ctx.cotenancy = found
    slot = session["boundary"]["slot"]
    prepared = prepared_slot_of(ledger, session["sandbox_id"])
    warm = ""
    if prepared is not None:
        warm = (
            f"; the slot was prepared ahead as {prepared['token']} (slot_prepare seq "
            f"{prepared['prepare_seq']}, {prepared['prepared_at']}), "
            f"{prepared_container_detail(prepared, session)}"
        )
    runtime = ""
    member_runtime = ledger.get("oci_runtime")
    if isinstance(member_runtime, dict):
        # Member record v2 (client 0.5.0): the walk held member_open, every slot_open and every
        # slot_prepare to the runtime the member session signs, this session's slot_open
        # included (cotenants_of binds a gVisor session to a gVisor member only, a runc one to a
        # runc member only).
        runtime = (
            "; member record v2: its member_open and every slot_open and slot_prepare name the "
            f"runtime its member session signs, {_runtime_words(member_runtime)}"
        )
    return passed(
        "D14",
        f"member {state.member_id}'s ledger ({ledger['records']} records, {ledger['state']}) "
        "verifies under the ledger key its attested member session names; it opened slot "
        f"{slot['index']} ({slot['class']}) for this session at seq {found['a']['seq']}, chained "
        f"on its ledger_head_at_start (seq {start['seq']}), with {found['cotenants_at_start']} "
        f"other slots live then{warm}{runtime}",
    )


def _runtime_words(runtime: dict[str, Any]) -> str:
    """A signed runtime block's words: "gVisor (runsc <release>)" or "runc"."""
    if runtime.get("name") == ss.GVISOR_RUNTIME:
        return f"gVisor (runsc {runtime.get('release')})"
    return ss.RUNC_RUNTIME


def prepared_slot_of(ledger: dict[str, Any], sandbox_id: str) -> dict[str, Any] | None:
    """Client 0.4.2: the prepared slot this sandbox's ``slot_open`` took, as the member's
    signed ``slot_prepare`` records it (``check_member_ledger``'s ``prepared``), or None (a slot
    started cold). Client 0.4.3: with the image of the container it held from then
    (``container_image``), or null."""
    for entry in ledger.get("prepared") or []:
        if entry.get("state") == "taken" and entry.get("sandbox_id") == sandbox_id:
            return entry
    return None


# The ``process.requested`` of a start that names no user, workdir or environment: the image's
# default process, which a prepared slot's container is created with.
DEFAULT_PROCESS_REQUESTED = ss.process_summary(None, None, {})


def prepared_container_detail(prepared: dict[str, Any], session: dict[str, Any]) -> str:
    """D14's words on a prepared slot's container and this session's (client 0.4.3).
    The VM's agent gives a start into the slot the container its
    ``slot_prepare`` names exactly when the start's ``podman create`` is that container's: the
    same image reference (``slot_prepare.container_reference``, ``<mirror>/<repository>@<digest>``
    as the agent created it; the session's ``task_image`` names its own) and a process that names
    no user, workdir or environment (``process.requested``). Every other start's container is
    created at the start, after the take: a start of the same digest under another repository
    too. This states which of the two the signed session and ``slot_prepare`` show."""
    container = prepared.get("container_image")
    took = "and this session's slot_open took it"
    if container is None:
        return (
            f"holding no container, {took}; this session's container was created at its start, "
            "after the take"
        )
    reference = prepared.get("container_reference")
    held = f"holding a created container of image {reference or container}, {took}"
    image = session["task_image"]
    own = f"{image['mirror']}/{image['repository']}@{image['manifest_digest']}"
    if image["manifest_digest"] != container:
        return (
            f"{held}; this session's container is not that one: its image is "
            f"{image['manifest_digest']}, so it was created at its start, after the take"
        )
    if reference != own:
        return (
            f"{held}; this session's container is not that one: its image is the same digest "
            f"under another reference ({own}), so it was created at its start, after the take"
        )
    if session["process"]["requested"] != DEFAULT_PROCESS_REQUESTED:
        return (
            f"{held}; this session's container is not that one: its process names its own "
            "user, workdir or environment, so it was created at its start, after the take"
        )
    return (
        f"{held}; this session's container is that one (its image reference, with the image's "
        "default process), created before the slot_prepare"
    )


def tdx_profile(machine_type: str, topology: str | None) -> str:
    """The GCP TDX platform profile a TDX shape's RTMR0 is predicted over (the API's
    ``shapes.tdx_platform_profile``): ``tdx-<machine type>``, then ``-<topology>``."""
    return f"tdx-{machine_type}" + (f"-{topology}" if topology else "")


def acpi_base_profile(profile_id: Any) -> str | None:
    """The profile an ACPI host variant varies (``tdx-c3-standard-8-acpi3-pd1``:
    ``tdx-c3-standard-8-pd1``), or None (the API's ``gcp_tdx_acpi_base_profile_id``)."""
    if not isinstance(profile_id, str):
        return None
    suffix = next((item for item in _TDX_TOPOLOGY_SUFFIXES if profile_id.endswith(item)), "")
    match = _ACPI_VARIANT.fullmatch(profile_id[: len(profile_id) - len(suffix)])
    return match.group(1) + suffix if match else None


def pin_shape(tee: str, pin: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """``(row, problem)``: the ``SHAPES_V4`` row of the shape the pin names, and what in the pin
    does not identify that shape. The measurement identifies the shape: on SEV-SNP
    the launch measurement is per vCPU count, which the signed provenance row carries (the pin's
    ``vcpus``, D10); on TDX RTMR0 is the platform profile of the machine type and its disk
    topology, so the pin's RTMR0 template must be that profile's and each alternative one of its
    ACPI host variants."""
    machine = pin.get("machine_type")
    row = ss.SHAPES_V4.get((tee, machine)) if isinstance(machine, str) else None
    name = pin.get("measurement_name")
    if row is None or not isinstance(machine, str):
        return None, f"pin {name} names {machine}, no {tee} shape (SHAPES_V4)"
    if pin.get("vcpus") != row["vcpus"]:
        return row, f"pin {name}'s vCPUs are not shape {machine}'s {row['vcpus']}"
    if tee == "tdx":
        firmware = pin.get("firmware_policy") or {}
        profile = tdx_profile(machine, row["topology"])
        template = firmware.get("rtmr0_template")
        if not isinstance(template, dict) or template.get("profile_id") != profile:
            return row, f"pin {name}'s RTMR0 template is not platform profile {profile}'s"
        for item in firmware.get("rtmr0_alternatives") or []:
            if acpi_base_profile(item.get("profile_id") if isinstance(item, dict) else None) != (
                profile
            ):
                return row, f"pin {name}'s RTMR0 alternatives are not ACPI variants of {profile}"
    return row, None


def cotenant_set_label(found: dict[str, Any]) -> str:
    """A co-tenant set bounded by the fallback ``b`` (the stop was not recorded) is
    "co-tenants up to <seq> (the sandbox's stop was not recorded)"; one bounded by a ledger prefix
    that stops early says so."""
    b = found["b"]["seq"]
    if "stop_not_recorded" in found["incomplete"]:
        return f"co-tenants up to {b} (the sandbox's stop was not recorded)"
    return f"co-tenants up to {b} (the bundle's member ledger stops before that head)"


# What D15's shape rests on, on the TD's own evidence or, for a shared TD, its
# VM's member evidence: D3 (the quote binds this session, or the member session that this one's
# boot key and member names tie it to), D4 (the quote is the hardware's), D6 (the quote's
# measurement is the endorsed firmware's for the shape: TDX RTMR0 over the platform profile's
# CFV, SEV-SNP the launch measurement under the vCPU count) and D8 (the session's shape, release
# and measurement are the pin's). Until all four pass, the shape is only the session's claim.
D15_BASES = ("D3", "D4", "D6", "D8")


def _d15(
    bundle: Bundle, ctx: TdContext, state: MemberState | None, bases: list[Check], d14: Check
) -> Check:
    """D15, the boundary: the session's boundary mode is the class of the shape the
    pin matched (``pin_shape``; D8 shows the session's shape is the pin's, D10 that the pin is
    signed, D3, D4 and D6 that a genuine quote binding this session measures that shape): an
    isolated shape is single-use by the image's measured rule. For a shared TD, the co-tenant
    set D14 established (every sandbox that ran in its VM before or during its life,
    predecessors and quarantined slots included), all of one trust domain (signed ``slot_open``
    records), and the trust-domain document, whose id must recompute to the member session's.
    With ``--expect-cotenants`` every co-tenant must be listed (else ``fail``, whatever else is
    undecided); without it, that they are the caller's own is ``service_asserted``, except in a
    run's export, where R6 (J14 rule 5) checks every co-tenant against the runner's
    dispositions. A set that is not proven whole (``complete`` false: the stop was not recorded,
    or the ledger stops before ``b``), or a trust-domain document that was not exported, is
    ``unverifiable``, never a pass. While any of ``D15_BASES`` does not pass the shape is not
    established: D15 is then ``unverifiable``, carried unless every such check is not (a bundle
    v1's own pins)."""
    mode = stated_mode(ctx.td.session)
    if mode is None:
        return failed("D15", "the session names no boundary mode")
    shared = _d15_shared(bundle, ctx, state, d14) if mode == SHARED_VM else None
    if shared is not None and shared.result == FAIL:
        return shared
    label = BOUNDARY_LABELS.get(mode, mode)
    pending = [check for check in bases if check.result != PASS]
    if pending:
        stated = shared.detail if shared is not None else f"the session states an {label}"
        # Each named by its result only: its own line gives its detail.
        why = ", ".join(f"{check.id} {check.result}" for check in pending)
        return unverifiable(
            "D15",
            f"{stated}; the shape it ran on rests on D3, D4, D6 and D8: {why}",
            carried=any(check.carried for check in pending),
        )
    holder = state.ctx if state is not None and state.ctx is not None else ctx
    pin = holder.pin
    if pin is None:
        return failed("D15", "no pin of the bundle's pin set names this TD's measurement")
    row, problem = pin_shape(holder.tee, pin)
    if problem is not None or row is None:
        return failed("D15", str(problem))
    machine = pin["machine_type"]
    if mode != row["class"]:
        return failed(
            "D15",
            f"the session states a {label}, but its measured shape {machine} ({row['vcpus']} "
            f"vCPUs) is a {BOUNDARY_LABELS[row['class']]} shape",
        )
    if shared is not None:
        return shared
    return passed(
        "D15",
        f"{label}: shape {machine} ({row['vcpus']} vCPUs, the pin's) is single-use by the "
        "image's measured rule, so no other sandbox ran in this VM",
    )


def _d15_shared(bundle: Bundle, ctx: TdContext, state: MemberState | None, d14: Check) -> Check:
    found = ctx.cotenancy
    if state is None or found is None or state.evidence is None:
        return Check(
            "D15",
            FAIL if d14.result == FAIL else UNVERIFIABLE,
            f"no co-tenant set is established (D14 {d14.result}: {d14.detail})",
        )
    member, domain = state.evidence.session, ctx.td.session["boundary"]["trust_domain"]
    document = state.evidence.trust_domain
    # The verifier recomputes the document's id; only the ledger may be named in
    # ``unavailable``. A document sandbox-api says it did not export leaves the id unrecomputed,
    # so D15 is unverifiable (below), never service-asserted.
    unexported = None
    if document is None:
        unexported = bundle.why_unavailable(DOCUMENT_WHAT, state.member_id)
        if unexported is None:
            return failed(
                "D15", f"the bundle carries no trust_domain.json for member {state.member_id}"
            )
        name = None
        named = f"trust domain {domain['id'][:12]}... (its document was not exported: {unexported})"
    else:
        try:
            ss.check_trust_domain_document(document, member)
        except ss.SessionError as exc:
            return failed("D15", f"members/{state.member_id}/trust_domain.json: {exc}")
        name = document.get("name")
        named = (
            f"trust domain {name} ({domain['id'][:12]}...)"
            if isinstance(name, str)
            else f"{domain['kind']} trust domain {domain['id'][:12]}..."
        )
    cotenants = found["cotenants"]
    relations = Counter(item["relation"] for item in cotenants)
    others = (
        f"{len(cotenants)} other sandboxes ({relations['before']} before, {relations['during']} "
        f"during its life, {sum(1 for c in cotenants if c['status'] == 'teardown_failed')} of "
        "them quarantined)"
    )
    detail = (
        f"{BOUNDARY_LABELS[SHARED_VM]}: shape {member['platform']['machine_type']} is a shared "
        f"shape, claimed by {named}; the ledger's signed slot_open records name {others}, every "
        "one of that trust domain, that ran in its VM up to ledger seq "
        f"{found['b']['seq']} ({found['b_source']})"
    )
    member_runtime = found.get("oci_runtime")
    if isinstance(member_runtime, dict):
        # Client 0.5.0: the runtime of this TD and of every co-tenant, from the member
        # session and each co-tenant's own signed slot_open (member record v2). A member v1
        # names none (runc) and its line is 0.4.8's.
        name = member_runtime.get("name")
        own = session_runtime(ctx.td.session)
        if own != name or any(item.get("oci_runtime") != name for item in cotenants):
            return failed(
                "D15",
                "the member session, this sandbox's session and the co-tenants' slot_open "
                "records do not name one container runtime",
            )
        detail += (
            f"; this sandbox and every one of them ran under {_runtime_words(member_runtime)}, as "
            "the member session and each slot_open record sign"
        )
    expected = bundle.expect_cotenants
    if expected is not None:
        unlisted = [item for item in cotenants if item["sandbox_id"] not in expected]
        if unlisted:
            listed = ", ".join(
                f"{item['sandbox_id']} ({item['relation']})" for item in unlisted[:3]
            )
            more = f" and {len(unlisted) - 3} more" if len(unlisted) > 3 else ""
            return failed(
                "D15",
                f"--expect-cotenants does not list {len(unlisted)} of the sandboxes that ran in "
                f"this sandbox's VM: {listed}{more}",
            )
    if not found["complete"]:
        return unverifiable("D15", f"{cotenant_set_label(found)}: {detail}")
    if unexported is not None:
        return unverifiable(
            "D15",
            f"{detail}; the trust-domain document was not exported, so its id is not recomputed "
            "against the member session's",
        )
    if expected is not None:
        return passed("D15", f"{detail}; every one is listed by --expect-cotenants")
    if bundle.kind == ev.RUN and domain["kind"] in ("run", "trial"):
        return passed(
            "D15",
            f"{detail}; each is signed as a sandbox of this run's {domain['kind']} domain, and R6 "
            "(J14 rule 5) checks each against the runner's dispositions",
        )
    return asserted(
        "D15",
        f"{detail}; that they are your account's own is service-asserted (pass "
        "--expect-cotenants FILE with your sandbox ids to check it)",
    )


def shared_admission(td: TdEvidence) -> dt.datetime | None:
    """A shared TD's admission, the instant its own checks (D2, the slot's serving leaf) are made
    at when ``--at`` is not given: it carries no quote, so not a ``fetched_at``,
    but sandbox-api's verdict v3 of its container admission (``verdict.verified_at``, its
    statement as ``fetched_at`` is). Without one its admission is unknown (None), and D2 is made
    at the verifier's clock, as an isolated TD's without a ``fetched_at`` is; never at its
    member's admission, which is earlier than the slot's start (sek8s's slot
    leaf begins 5 minutes before the slot's issue time, so it need not be valid at the claim)."""
    attestation = td.attestation if isinstance(td.attestation, dict) else {}
    verdict = attestation.get("verdict")
    return _time(verdict.get("verified_at")) if isinstance(verdict, dict) else None


def td_context_checks(bundle: Bundle, td: TdEvidence) -> tuple[TdContext, list[Check]]:
    """D1-D15 of one TD (module docstring), in order, with the context they filled. A TD whose
    session states a Shared VM takes D3-D11 from its member (``member_state``), D13 adds the
    member's ``member_open`` and D14 the member ledger; D15 is every TD's boundary."""
    ctx = _context(bundle, td)
    member_id = stated_member_id(td.session)
    state = member_state(bundle, member_id) if member_id is not None else None
    if state is not None:
        ctx.admitted = shared_admission(td)
        ctx.at = bundle.at or ctx.admitted or bundle.now
    out = [_d1(ctx), _d2(ctx)]
    if state is None:
        out.append(_d3(bundle, ctx))
        out += [_d4(ctx), _d5(ctx), _d6(bundle, ctx), _d7(ctx), _d8(bundle, ctx), _d9(ctx)]
        out += [_d10(bundle, ctx), _d11(bundle, ctx)]
        if "nonce" in ctx.notes:
            out[2] = dataclasses.replace(out[2], detail=f"{out[2].detail} ({ctx.notes['nonce']})")
    else:
        out.append(_d3_shared(ctx, state))
        if state.problem is not None:
            out += [
                dataclasses.replace(state.problem, id=check_id, evaluated_on="member")
                for check_id in MEMBER_CHECKS
            ]
        else:
            for check in state.checks:
                if check.id != "D10":
                    out.append(_as_member_check(state, check))
                    continue
                bound = _d10_sandbox_runtime(state, td, check)
                # A refusal is this TD's own runtime block's, not its VM's: reported as its own.
                out.append(
                    bound if bound.result != check.result else _as_member_check(state, bound)
                )
    out += [_d12(ctx), _d13(bundle, ctx, state)]
    out = unsigned_pins(out, ctx.tee)
    d14 = _d14(ctx, state)
    bases = [check for check in out if check.id in D15_BASES]
    return ctx, [*out, d14, _d15(bundle, ctx, state, bases, d14)]


def td_checks(bundle: Bundle, td: TdEvidence) -> list[Check]:
    """D1-D15 of one TD (module docstring), in order."""
    return td_context_checks(bundle, td)[1]


# ------------------------------------------------------------------ per run: R2-R5


def _r3(bundle: Bundle, run: VerifiedRun) -> Check:
    from chutes_sandboxes.trust import catalog as tc

    if bundle.v1:
        return unverifiable("R3", "bundle v1 carries no catalog statement", carried=False)
    spec = run.spec
    chosen_set = spec.get("set")
    named: dict[str, Any] = chosen_set if isinstance(chosen_set, dict) else {}
    if ss.run_spec_shape(spec) not in RUN_SPECS_WITH_TEE:
        return unverifiable("R3", "a run spec before v2 binds no catalog statement")
    statement_sha = named.get("catalog_statement_sha256")
    if statement_sha is None:
        return unverifiable("R3", "the run spec names no catalog statement")
    # A model run's spec names the served task list; an oracle run's the candidate catalog it was
    # planned from instead (catalog_sha256 null), which nothing signs.
    listed_sha, candidate_sha = named.get("catalog_sha256"), named.get("candidate_catalog_sha256")
    envelope = bundle.export.members.get("catalog/sets.statement.json")
    task_list = bundle.export.members.get("catalog/sets.json")
    if envelope is None or task_list is None:
        reason = bundle.why_unavailable(
            "catalog_statement", "sets.statement.json"
        ) or bundle.why_unavailable("catalog", "sets.json")
        if reason is not None:
            return unverifiable(
                "R3", f"sandbox-api did not export the catalog the run names ({reason})"
            )
        return failed("R3", "the bundle carries no catalog statement or task list")
    if hashlib.sha256(envelope).hexdigest() != statement_sha:
        return failed("R3", "catalog/sets.statement.json is not the statement the run spec binds")
    if listed_sha is None and candidate_sha is None:
        return failed("R3", "the run spec names neither its task list nor a candidate catalog")
    if listed_sha is not None and hashlib.sha256(task_list).hexdigest() != listed_sha:
        return failed("R3", "catalog/sets.json is not the task list the run spec binds")
    keys, trust = bundle.trust.catalog_keys, bundle.trust
    if not keys or trust.audience is None:
        return unverifiable(
            "R3",
            f"no catalog publisher key or audience is built in for environment {trust.environment}; "
            "pass --catalog-key",
        )
    created = _time(spec.get("created_at"))
    if created is None:
        return failed("R3", "the run spec has no created_at")
    verified, error = None, "no catalog key"
    for key in keys:
        try:
            verified = tc.verify_statement(
                envelope,
                task_list,
                key_pem=key,
                environment=trust.environment,
                audience=trust.audience,
                now=created.timestamp(),
            )
            break
        except tc.StatementError as exc:
            error = str(exc)
            if "signature does not verify" not in error and "publisher key" not in error:
                break
    if verified is None:
        return failed("R3", error)
    document = verified.task_list if isinstance(verified.task_list, dict) else {}
    listed_sets = document.get("sets")
    sets = {
        item.get("set_id"): item
        for item in (listed_sets if isinstance(listed_sets, list) else [])
        if isinstance(item, dict)
    }
    chosen = sets.get(named.get("set_id"))
    if chosen is None:
        return failed("R3", f"the signed task list has no set {named.get('set_id')}")
    if named.get("harness") == ss.QA_HARNESS or chosen.get("harness") == ss.QA_HARNESS:
        return _r3_qa(verified.sequence, trust, named, chosen, listed_sha, candidate_sha)
    listed_tasks = chosen.get("tasks")
    entries = {
        t.get("task_id"): t
        for t in (listed_tasks if isinstance(listed_tasks, list) else [])
        if isinstance(t, dict)
    }
    trial_tasks = {t.task_id for t in run.trials().values()}
    outside = sorted(trial_tasks - set(entries))
    # The entry that gives each trial task's grader plan, its
    # listed entry or its excluded grading_needs_network one (``catalog.grader_entry``). The
    # statement verified these bytes: the online-grading label takes its reason from these
    # entries only (``grading_label``), never from an unverified catalog/sets.json.
    graders = {
        task: given
        for task in trial_tasks
        if (given := catalog.grader_entry(chosen, task)) is not None
    }
    bundle.cache[SIGNED_ENTRIES] = graders
    # Defence in depth: each trial task's signed grading_network, on its
    # listed entry or an excluded one, is one the list's own rules accept
    # (``catalog.grading_network_entry_problem``; the publisher's validate_catalog ran them before
    # signing). The shape only: no platform-endpoint document.
    malformed = {
        task: problem
        for task in sorted(trial_tasks)
        if (problem := _signed_network_problem(chosen, entries.get(task), task)) is not None
    }
    if malformed:
        tasks, many = _task_names(sorted(malformed))
        first = next(iter(malformed.values()))
        return failed(
            "R3",
            f"{tasks} {'carry' if many else 'carries'} a signed {plans.GRADING_NETWORK} the list's "
            f"rules refuse ({first})",
        )
    for task in sorted(trial_tasks):  # the same for its grading_unanswered
        problem = _signed_unanswered_problem(chosen, task)
        if problem is not None:
            return failed(
                "R3",
                f"trial task {task} carries a signed {plans.GRADING_UNANSWERED} the list's rules "
                f"refuse ({problem})",
            )
    # Each trial task's storage class: the spec's is the signed entry's (listed or excluded), for
    # model and oracle runs alike; it never comes from a request or the candidate. J5 binds every
    # TD's runtime to the spec's (R2).
    storage, refused = _signed_storage_classes(chosen, trial_tasks)
    if refused is not None:
        return failed("R3", refused)
    storage_clause = storage_class_clause(spec, storage, set_id=named.get("set_id"))
    # Each trial task's security profile, by the same rule. The label takes its reason from these
    # entries only.
    profiles, refused = _signed_security_profiles(chosen, trial_tasks)
    if refused is not None:
        return failed("R3", refused)
    bundle.cache[SIGNED_PROFILES] = profiles
    profile_clause = security_profile_clause(spec, profiles, set_id=named.get("set_id"))
    # A patch-transfer trial task whose grader plan, as
    # the signed list gives it (``plans.grader_plan`` of its ``catalog.grader_entry``; the ``none``
    # plan without one), is not the plan the spec signs, to which J5 binds every grader TD's own
    # (R2). Model and oracle runs alike: the hosts never come from the candidate.
    other_plans = grader_plan_mismatches(spec, chosen, graders, trial_tasks)
    plans_clause = None
    if other_plans:
        tasks, many = _task_names(other_plans)
        plans_clause = (
            f"{tasks} {'have' if many else 'has'} a grader plan the spec signs that is not the one "
            f"the signed set {named.get('set_id')} gives {'them' if many else 'it'} "
            f"({GRADER_PLAN_MISMATCH})"
        )
    # A run's spec pins each task's images (a candidate run's, the candidate's, listed tasks
    # included): a listed trial task whose pins are not its signed entry's images, or that pins
    # none, did not run the images the statement signs (model
    # runs too).
    unsigned_images = sorted(
        task for task in trial_tasks & set(entries) if not _pins_signed_images(spec, entries[task])
    )
    set_id = named.get("set_id")
    images_clause = None
    if unsigned_images:
        tasks, many = _task_names(unsigned_images)
        entry = "entries'" if many else "entry's"
        agent_field = catalog.OPENSHELL_IMAGE if cli_image_run(spec) else "image"
        images_clause = (
            f"{tasks} {'are' if many else 'is'} in the signed set {set_id} with images the "
            f"spec pins that are not the signed {entry} {agent_field} and grader_image"
        )
    statement = (
        f"catalog statement sequence {verified.sequence} for {trust.environment} "
        f"({trust.audience}) verifies under the catalog key and was in force at the run's "
        f"creation"
    )
    if listed_sha is not None:
        # A model run's spec binds the signed served list, from which the API pins its listed
        # tasks' images (runner_td._listed_images): a trial task outside that list, or a listed
        # one whose pins are not its entry's images (or none), contradicts the list the spec
        # claims. R3 fails, naming the tasks.
        problems = []
        if outside:
            problems.append(f"trial tasks outside set {set_id}: {', '.join(outside[:3])}")
        if images_clause is not None:
            problems.append(images_clause)
        if plans_clause is not None:
            problems.append(plans_clause)
        if storage_clause is not None:
            problems.append(storage_clause)
        if profile_clause is not None:
            problems.append(profile_clause)
        if problems:
            return failed("R3", "; and ".join(problems))
        return passed(
            "R3",
            f"{statement}; it signs the task list the spec binds, which lists every trial's task "
            f"with the images the spec pins{_online_clause(spec)}{_storage_text(storage)}"
            f"{_profile_text(profiles)}",
        )
    signed_clauses = [
        clause for clause in (plans_clause, storage_clause, profile_clause) if clause is not None
    ]
    if signed_clauses:
        # The signed list gives the run's grader plan, storage classes and security profiles
        # whatever the candidate says.
        return failed("R3", "; and ".join(signed_clauses))
    planned = (
        f"the run was planned from candidate catalog {candidate_sha}, which no catalog statement "
        "signs"
    )
    clauses, names = [], []
    if outside:
        tasks, many = _task_names(outside)
        clauses.append(f"{tasks} {'are' if many else 'is'} not in the signed set {set_id}")
        names.append(f"{tasks} not in the signed set {set_id}")
    if images_clause is not None:
        tasks, many = _task_names(unsigned_images)
        clauses.append(f"{images_clause} (they are only the candidate's)")
        signer = "their signed entries do" if many else "its signed entry does"
        names.append(f"{tasks} on images {signer} not name")
    if clauses:
        # Unverifiable, never a pass: such a task or its images only the unsigned candidate gives.
        return unverifiable(
            "R3", f"{statement}, but {'; and '.join(clauses)}: {planned}", names="; ".join(names)
        )
    return passed(
        "R3",
        f"{statement}; it signs catalog/sets.json, which lists every trial's task with the images "
        f"the spec pins{_online_clause(spec)}{_storage_text(storage)}{_profile_text(profiles)} "
        f"({planned})",
    )


QA_PINS = ("pack_sha256", "index_sha256", "keys_sha256", "scan_sha256")


def _r3_qa(
    sequence: Any,
    trust: TrustInputs,
    named: dict[str, Any],
    chosen: dict[str, Any],
    listed_sha: Any,
    candidate_sha: Any,
) -> Check:
    """R3 for a QA run: the signed set is a ``qa`` set whose
    configuration the spec names has the spec's pack, index, keys and scan digests and method.
    A QA run's items are the pack index's, not catalog tasks: R9 checks them with your pack."""
    statement = (
        f"catalog statement sequence {sequence} for {trust.environment} ({trust.audience}) "
        f"verifies under the catalog key and was in force at the run's creation"
    )
    pins: dict[str, Any] = named["qa"] if isinstance(named.get("qa"), dict) else {}
    qa: dict[str, Any] = chosen["qa"] if isinstance(chosen.get("qa"), dict) else {}
    configs = {c.get("id"): c for c in qa.get("configs") or [] if isinstance(c, dict)}
    config = configs.get(pins.get("config_id"))
    set_id = named.get("set_id")
    problems = []
    if chosen.get("harness") != ss.QA_HARNESS or named.get("harness") != ss.QA_HARNESS:
        problems.append(f"the signed set {set_id} is not the QA set the spec names")
    elif config is None:
        problems.append(f"the signed set {set_id} has no configuration {pins.get('config_id')!r}")
    else:
        differing = [name for name in QA_PINS if config.get(name) != pins.get(name)]
        if differing:
            problems.append(
                f"the spec's {', '.join(differing)} for {pins.get('config_id')} are not the "
                f"signed set's"
            )
        if (qa.get("grading") or {}).get("method") != pins.get("method"):
            problems.append("the spec's grading method is not the signed set's")
    if problems:
        detail = "; and ".join(problems)
        if listed_sha is None:
            return unverifiable(
                "R3",
                f"{statement}, but {detail}: the run was planned from candidate catalog "
                f"{candidate_sha}, which no catalog statement signs",
                names=detail,
            )
        return failed("R3", detail)
    return passed(
        "R3",
        f"{statement}; it signs QA set {set_id}, whose configuration {pins.get('config_id')} has "
        f"the pack, index, keys and scan digests and the grading method the spec signs",
    )


def _task_names(tasks: list[str]) -> tuple[str, bool]:
    """``trial task a`` or ``trial tasks a, b, c and N more`` (at most three named), and whether
    more than one task is named."""
    more = f" and {len(tasks) - 3} more" if len(tasks) > 3 else ""
    noun = "trial task" if len(tasks) == 1 else "trial tasks"
    return f"{noun} {', '.join(tasks[:3])}{more}", len(tasks) > 1


def _signed_network_problem(chosen: dict[str, Any], listed: Any, task: str) -> str | None:
    """Why the signed set's ``grading_network`` for ``task`` is one the list's rules refuse: on
    its listed entry, or on any excluded entry of the task (only a ``grading_needs_network`` one
    may carry it), or None."""
    endpoints = plans.unconfigured_platform_endpoints()
    problem = catalog.grading_network_entry_problem(chosen, listed, endpoints)
    if problem is not None:
        return problem
    excluded = chosen.get("excluded_tasks")
    for entry in excluded if isinstance(excluded, list) else []:
        if isinstance(entry, dict) and entry.get("task_id") == task:
            problem = catalog.grading_network_entry_problem(chosen, entry, endpoints, excluded=True)
            if problem is not None:
                return problem
    return None


def _signed_unanswered_problem(chosen: dict[str, Any], task: str) -> str | None:
    """Why the signed set's ``grading_unanswered`` for ``task`` is one the list's rules refuse, on
    any entry of the task (``catalog.grading_unanswered_problem``), or None."""
    for key in ("tasks", "excluded_tasks"):
        entries = chosen.get(key)
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, dict) and entry.get("task_id") == task:
                problem = catalog.grading_unanswered_problem(chosen, entry)
                if problem is not None:
                    return problem
    return None


def _signed_storage_classes(
    chosen: dict[str, Any], tasks: set[str]
) -> tuple[dict[str, str | None], str | None]:
    """``({task: its signed storage class or None}, None)`` for ``tasks``, as the signed set gives
    them (``catalog.storage_class_of``: the listed entry's, else the excluded one's), or ``({},
    why)`` when an entry's ``storage_class`` is one the list's rules refuse."""
    found: dict[str, str | None] = {}
    for task in sorted(tasks):
        try:
            found[task] = catalog.storage_class_of(chosen, task)
        except catalog.CatalogError as exc:
            return {}, (
                f"trial task {task} carries a signed {catalog.STORAGE_CLASS} the list's rules "
                f"refuse ({exc})"
            )
    return found, None


def storage_class_clause(
    spec: dict[str, Any], signed: dict[str, str | None], *, set_id: Any
) -> str | None:
    """R3's failure for the trial tasks (``signed``: each one's signed class) whose storage class in
    the run spec (``ss.task_storage_class`` of its ``tasks`` entry) is not the signed entry's, or
    None. A class the shared module does not know is not the signed one."""
    other = []
    for task, wanted in signed.items():
        for item in spec.get("tasks") or []:
            if not isinstance(item, dict) or item.get("task_id") != task:
                continue
            try:
                same = ss.task_storage_class(item) == wanted
            except ss.SessionError:
                same = False
            if not same:
                other.append(task)
                break
    if not other:
        return None
    tasks, many = _task_names(sorted(other))
    return (
        f"{tasks} {'have' if many else 'has'} a storage class the spec signs that is not the one "
        f"the signed set {set_id} gives {'them' if many else 'it'} ({STORAGE_CLASS_MISMATCH})"
    )


def _storage_text(signed: dict[str, str | None]) -> str:
    """R3's pass detail for a run with storage-class tasks; nothing for any other run."""
    classed = sorted(task for task, value in signed.items() if value is not None)
    if not classed:
        return ""
    more = f" and {len(classed) - 3} more" if len(classed) > 3 else ""
    return (
        f", and the storage class their entries give ({signed[classed[0]]}: "
        f"{', '.join(classed[:3])}{more})"
    )


def _signed_security_profiles(
    chosen: dict[str, Any], tasks: set[str]
) -> tuple[dict[str, dict[str, str] | None], str | None]:
    """``({task: its signed security profile, {name, reason}, or None}, None)`` for ``tasks``, as
    the signed set gives them (``catalog.security_profile_of``), or ``({}, why)`` when an entry's
    ``security_profile`` is one the list's rules refuse."""
    found: dict[str, dict[str, str] | None] = {}
    for task in sorted(tasks):
        try:
            found[task] = catalog.security_profile_of(chosen, task)
        except catalog.CatalogError as exc:
            return {}, (
                f"trial task {task} carries a signed {catalog.SECURITY_PROFILE} the list's rules "
                f"refuse ({exc})"
            )
    return found, None


def spec_security_profile(spec: dict[str, Any], task: str) -> str | None:
    """The security profile the run spec's entry of ``task`` names (``ss.task_security_profile``),
    or None. ``ss.SessionError`` for a name the shared module does not know."""
    for item in spec.get("tasks") or []:
        if isinstance(item, dict) and item.get("task_id") == task:
            return ss.task_security_profile(item)
    return None


def security_profile_clause(
    spec: dict[str, Any], signed: dict[str, dict[str, str] | None], *, set_id: Any
) -> str | None:
    """R3's failure for the trial tasks (``signed``: each one's signed profile) whose security
    profile in the run spec is not the signed entry's, or None. A name the shared module does not
    know is not the signed one."""
    other = []
    for task, entry in signed.items():
        try:
            same = spec_security_profile(spec, task) == (entry["name"] if entry else None)
        except ss.SessionError:
            same = False
        if not same:
            other.append(task)
    if not other:
        return None
    tasks, many = _task_names(sorted(other))
    return (
        f"{tasks} {'have' if many else 'has'} a security profile the spec signs that is not the "
        f"one the signed set {set_id} gives {'them' if many else 'it'} "
        f"({SECURITY_PROFILE_MISMATCH})"
    )


def _profile_text(signed: dict[str, dict[str, str] | None]) -> str:
    """R3's pass detail for a run with security-profile tasks; nothing for any other run."""
    named = {task: entry["name"] for task, entry in signed.items() if entry is not None}
    if not named:
        return ""
    return f", and the {security_profile_text(named)} their entries give"


def security_profile_text(named: dict[str, str]) -> str:
    """``security profile chroot-v1 (task a, b, c and 2 more)`` for ``{task: name}``, one clause per
    profile, at most three tasks named in each."""
    clauses = []
    for name in sorted(set(named.values())):
        tasks = sorted(task for task, value in named.items() if value == name)
        more = f" and {len(tasks) - 3} more" if len(tasks) > 3 else ""
        noun = "task" if len(tasks) == 1 else "tasks"
        clauses.append(f"security profile {name} ({noun} {', '.join(tasks[:3])}{more})")
    return "; ".join(clauses)


def run_security_profiles(
    run: VerifiedRun, signed: dict[Any, Any] | None = None
) -> dict[str, dict[str, str | None]]:
    """``{task: {name, reason}}`` for the trial tasks whose spec entry names a security profile. The
    reason is the signed entry's R3 verified (``signed``) when it gives the same profile, else
    null."""
    entries = signed if isinstance(signed, dict) else {}
    out: dict[str, dict[str, str | None]] = {}
    for task in sorted({t.task_id for t in run.trials().values()}):
        try:
            name = spec_security_profile(run.spec, task)
        except ss.SessionError:
            continue
        if name is not None:
            entry = entries.get(task) or {}
            reason = entry.get("reason") if entry.get("name") == name else None
            out[task] = {"name": name, "reason": reason}
    return out


def _same_image(signed: Any, pinned: Any) -> bool:
    """Whether a run spec v2 image pin names a signed task list entry's image (the API's
    ``tasklist._same_identity``): the same ``repository`` and ``manifest_digest``, and for a build
    entry a ``build`` pin with its record sha, for an import entry an ``import`` pin. No signed
    image matches only no pin."""
    if signed is None or pinned is None:
        return signed is None and pinned is None
    if not isinstance(signed, dict) or not isinstance(pinned, dict):
        return False
    where = (signed.get("repository"), signed.get("manifest_digest"))
    if not all(isinstance(value, str) for value in where):
        return False
    if where != (pinned.get("repository"), pinned.get("manifest_digest")):
        return False
    record = signed.get("build_record_sha256")
    if record is not None:
        return pinned.get("kind") == "build" and pinned.get("build_record_sha256") == record
    return pinned.get("kind") == "import"


def _pins_signed_images(spec: dict[str, Any], entry: dict[str, Any]) -> bool:
    """Whether every run spec task of the entry's ``task_id`` pins the signed entry's agent image
    (its ``image``; for an OpenShell variant run or one in installed-CLI root mode its
    ``openshell_image``, ``catalog.run_agent_image``, ``cli_image_run``) as its agent image and its
    ``grader_image`` as its grader image (a task the spec pins no images for pins none)."""
    agent = catalog.run_agent_image(entry, variant=cli_image_run(spec))
    pins: list[dict[str, Any]] = []
    for item in spec.get("tasks") or []:
        if isinstance(item, dict) and item.get("task_id") == entry.get("task_id"):
            images = item.get("images")
            pins.append(images if isinstance(images, dict) else {})
    return all(
        _same_image(agent, images.get("agent"))
        and _same_image(entry.get("grader_image"), images.get("grader"))
        for images in pins or [{}]
    )


# ------------------------------------------------------------ online grading (the label)

# A patch-transfer trial's grader plan is its task's, as the signed list gives it
# (``plans.grader_plan`` of ``catalog.grader_entry``: the ``none`` plan, or the listed or
# excluded grading_needs_network entry's ``grading_network``'s); R3 names a trial task whose spec
# signs another (``GRADER_PLAN_MISMATCH``). The label is
# ``{label, hosts, reason, plan_sha256, leaderboard_eligible, ineligible_reason}`` for a trial
# whose grader could reach a host (``--json``'s ``grading_network``; "online grading:
# <host:ports, ...>" in the text, or ``ONLINE_GRADING_INELIGIBLE_TEXT``'s line for a trial the
# eligibility exception leaves out), null for offline grading. The names are provisional: each is
# one constant.
GRADER_PLAN_MISMATCH = "grader_plan_mismatch"
# R3's name for a trial task whose storage class in the spec is not the signed entry's.
STORAGE_CLASS_MISMATCH = "storage_class_mismatch"
SECURITY_PROFILE_MISMATCH = "security_profile_mismatch"
ONLINE_GRADING_TEXT = "online grading"
ONLINE_GRADING_INELIGIBLE_TEXT = (
    "online grading, not leaderboard-eligible (a grading host can serve the project's own later "
    "source)"
)
# An OpenShell variant run (run spec v4, ``sandbox_variant: "openshell"``) is kept on its own
# board: ``leaderboard_eligible`` false against standard runs, as verify-batch's B7 labels an
# OpenShell batch "not counted for leaderboard claims". Its line says ``VARIANT_RUN_TEXT``; a
# label of its trials has ``ineligible_reason`` ``INELIGIBLE_VARIANT``.
INELIGIBLE_VARIANT = "sandbox_variant"
VARIANT_RUN_TEXT = "OpenShell variant run, kept on its own board, not for leaderboard claims"
ONLINE_GRADING_VARIANT_TEXT = "online grading, not leaderboard-eligible (an OpenShell variant run)"
# A run in installed-CLI root mode (a run spec of v5's shape naming ``agent_mode``, the shared
# module's ``spec_root_mode``; client 0.8.6): its line says ``ROOT_MODE_RUN_TEXT`` and the
# report names its ``agent_mode``. J5, J12 and J14 hold its TDs to the mode.
ROOT_MODE_RUN_TEXT = (
    "installed-CLI root mode: the agent CLI ran as root in each trial's own agent sandbox, "
    "through the runner's model relay"
)


def run_agent_mode(spec: Any) -> str | None:
    """The run spec's ``agent_mode`` when it asks for installed-CLI root mode, else None."""
    return spec.get(ss.AGENT_MODE_KEY) if ss.spec_root_mode(spec) else None


def cli_image_run(spec: Any) -> bool:
    """Whether a run's agent image is its tasks' ``openshell_image`` (the ``openshell_ready``
    build holding the pinned agent CLIs): an OpenShell variant run's, and a run's in installed-CLI
    root mode."""
    return variant_ineligible_reason(spec) is not None or run_agent_mode(spec) is not None


def spec_grader_plan(spec: dict[str, Any]) -> Any:
    """The run spec's ``egress.plans.grader`` (null for a run without patch transfer)."""
    egress = spec.get("egress")
    found = egress.get("plans") if isinstance(egress, dict) else None
    return found.get("grader") if isinstance(found, dict) else None


def _plan_digest(plan: Any) -> str | None:
    try:
        return ss.canonical_sha256(plan)
    except (TypeError, ValueError, RecursionError):
        return None


def entry_grader_digest(entry: Any) -> str | None:
    """The canonical sha256 of a signed entry's grader plan (``plans.grader_plan``), or None
    for an entry whose ``grading_network`` names no hosts (it gives no plan)."""
    try:
        return _plan_digest(plans.grader_plan(entry if isinstance(entry, dict) else {}))
    except ValueError:
        return None


def grader_plan_mismatches(
    spec: dict[str, Any],
    chosen: dict[str, Any],
    entries: dict[Any, dict[str, Any]],
    tasks: set[str],
) -> list[str]:
    """The trial tasks of a patch-transfer set (``tasks``) whose grader plan, ``plans.grader_plan``
    of the entry ``entries`` gives the task (its ``catalog.grader_entry``; the ``none`` plan for a
    task without one), is not the spec's ``egress.plans.grader`` (sorted). One plan per run: a run
    whose tasks' grader plans differ names every task whose plan is not the spec's.

    A separate verifier's set (``separate_verifier``): its grader plan is the hosted one
    for the spec's R (``plans.hosted_plan``: no egress while the artifacts are uploaded, then the
    test run on R), whatever its entries say; every trial task is named when the spec signs
    another."""
    grading = chosen.get("grading")
    mode = grading.get("mode") if isinstance(grading, dict) else None
    signed = _plan_digest(spec_grader_plan(spec))
    if mode == catalog.SEPARATE_VERIFIER:
        return sorted(tasks) if signed is None or signed != separate_grader_digest(spec) else []
    if mode != "patch_transfer":
        return []
    return sorted(
        task
        for task in tasks
        if signed is None or entry_grader_digest(entries.get(task) or {}) != signed
    )


def separate_grader_digest(spec: dict[str, Any]) -> str | None:
    """The canonical sha256 of a separate verifier's hosted grader plan for the spec's
    ``egress.allow`` (``plans.hosted_plan``), or None when R is not a list of rules the plan
    validator takes."""
    egress = spec.get("egress")
    allow = egress.get("allow") if isinstance(egress, dict) else None
    if not isinstance(allow, list):
        return None
    try:
        return _plan_digest(plans.hosted_plan("harbor", "grader", catalog.SEPARATE_VERIFIER, allow))
    except (ChutesRequestError, KeyError, TypeError, ValueError):
        return None


def plan_hosts(plan: Any) -> list[dict[str, Any]] | None:
    """The hosts a grader plan lets its grader reach, each rule once in plan order (every phase's;
    for an online-grading plan its ``agent.allow``, the task's ``grading_network.hosts``), or
    None when it reaches none (the ``none`` plan: offline grading)."""
    return plans.plan_rules(plan) or None


def grading_label(
    plan: Any, entry: Any = None, run_reason: str | None = None
) -> dict[str, Any] | None:
    """A patch-transfer trial's label: None when its grader plan reaches no host; else
    ``{label: "online_grading", hosts, reason, plan_sha256, leaderboard_eligible,
    ineligible_reason}``, built from known fields only: the constant label, the hosts the plan
    lets the grader reach (``plan_hosts``), the plan's canonical sha256, ``reason``: the
    ``grading_network.reason`` of ``entry``, a signed entry R3's statement check verified (listed,
    or excluded ``grading_needs_network``), when it gives exactly this plan, else null (no verified
    entry gives the plan: a list R3 could not verify, or a plan R3 refuses); and the eligibility
    exception: ``leaderboard_eligible`` false with ``ineligible_reason``
    ``grading_host_can_serve_source`` when a host is in ``plans.SOURCE_SERVING_HOSTS``; else false
    with ``run_reason`` when given (``variant_ineligible_reason``: ``sandbox_variant`` for an
    OpenShell variant run's trial); else true and null (the grading network's part and the
    variant's; the run's boundary is the report's ``leaderboard_eligible``). A label never reads
    offline for a grader that could reach a host."""
    hosts = plan_hosts(plan)
    if hosts is None:
        return None
    digest = _plan_digest(plan)
    network = entry.get(plans.GRADING_NETWORK) if isinstance(entry, dict) else None
    reason = network.get("reason") if isinstance(network, dict) else None
    if not isinstance(reason, str) or digest is None or entry_grader_digest(entry) != digest:
        reason = None
    ineligible = (
        plans.INELIGIBLE_SOURCE_SERVING if plans.source_serving_hosts(hosts) else run_reason
    )
    return {
        "label": plans.ONLINE_GRADING,
        "hosts": copy.deepcopy(hosts),
        "reason": reason,
        "plan_sha256": digest,
        "leaderboard_eligible": ineligible is None,
        "ineligible_reason": ineligible,
    }


def grading_network_text(value: Any) -> str:
    """``online grading: <host:ports, ...>`` for a label (its ``hosts``) or a list of rules (ports
    joined by ``/``; a rule without ports is 443's); ``ONLINE_GRADING_INELIGIBLE_TEXT: <host:ports,
    ...>`` when a host can serve the project's own later source (``plans.SOURCE_SERVING_HOSTS``,
    the eligibility exception); ``ONLINE_GRADING_VARIANT_TEXT: <host:ports, ...>`` for a label
    whose ``ineligible_reason`` is ``INELIGIBLE_VARIANT`` (an OpenShell variant run's trial)."""
    rules = value.get("hosts") if isinstance(value, dict) else value

    def one(rule: Any) -> str:
        if not isinstance(rule, dict):
            return str(rule)
        ports = rule.get("ports", [443])
        ports = ports if isinstance(ports, list) else [ports]
        return f"{rule.get('host')}:{'/'.join(str(port) for port in ports)}"

    listed = rules if isinstance(rules, list) else []
    if plans.source_serving_hosts(listed):
        text = ONLINE_GRADING_INELIGIBLE_TEXT
    elif isinstance(value, dict) and value.get("ineligible_reason") == INELIGIBLE_VARIANT:
        text = ONLINE_GRADING_VARIANT_TEXT
    else:
        text = ONLINE_GRADING_TEXT
    return f"{text}: {', '.join(one(rule) for rule in listed)}"


# Where R3 keeps, by trial task, the signed entries of the spec's set that its statement check
# verified and that give the task's grader plan (``catalog.grader_entry``: listed, or excluded
# ``grading_needs_network``; ``Bundle.cache``); ``VerifyReport.signed_entries`` carries them to
# the label.
SIGNED_ENTRIES = "r3_signed_entries"
# The same for each trial task's signed security profile (``VerifyReport.signed_profiles``).
SIGNED_PROFILES = "r3_signed_profiles"


def online_grader_plan(spec: dict[str, Any]) -> Any:
    """The spec's grader plan where it is the run's online grading (its label and its
    eligibility exception): a patch-transfer grader's. A separate verifier's grader reaches the
    run's allowlist R (``plans.hosted_plan``), hosts its agent already had, so it adds no path the
    agent lacked and such a run is labelled as a shared-mode run with that R: None, unless its
    hosts lie outside R (then its plan, labelled as online grading). None for every other run."""
    plan = spec_grader_plan(spec)
    item = spec.get("set")
    mode = item.get("grading_mode") if isinstance(item, dict) else None
    if mode != catalog.SEPARATE_VERIFIER:
        return plan
    egress = spec.get("egress")
    allow = egress.get("allow") if isinstance(egress, dict) else None
    hosts = plan_hosts(plan)
    try:
        within = isinstance(allow, list) and plans.rules_within(hosts or [], allow)
    except (KeyError, TypeError, ValueError):
        within = False
    return None if within else plan


def run_grading_networks(
    run: VerifiedRun, entries: dict[Any, Any] | None = None
) -> dict[str, dict[str, Any] | None]:
    """Each patch-transfer trial's label (``grading_label`` of the spec's grader plan and, from
    ``entries``, the trial task's signed entry R3 verified, none without them; with the run's
    ``variant_ineligible_reason``); ``{}`` for a run without patch transfer (no grader plan) and
    for a separate verifier's whose grader reaches only R (``online_grader_plan``)."""
    plan = online_grader_plan(run.spec)
    if plan is None:
        return {}
    signed = entries if isinstance(entries, dict) else {}
    variant = variant_ineligible_reason(run.spec)
    return {
        trial_id: grading_label(plan, signed.get(trial.task_id), variant)
        for trial_id, trial in run.trials().items()
    }


def _online_clause(spec: dict[str, Any]) -> str:
    """R3's pass detail for a run with online grading or a destination left unanswered: the plan
    its entries give."""
    hosts = plan_hosts(online_grader_plan(spec))
    unanswered = ep.unanswered_of(spec_grader_plan(spec))
    if hosts is not None:
        return f", and the grader plan their entries give ({grading_network_text(hosts)})"
    if unanswered is not None:
        return f", and the grader plan their entries give ({grading_unanswered_text(unanswered)})"
    return ""


def grading_unanswered_text(value: dict[str, Any]) -> str:
    """``offline grading with 10.255.255.1:80 left unanswered`` for a plan's ``unanswered``."""
    return f"offline grading with {value['address']}:{value['port']} left unanswered"


def run_grading_unanswered(
    run: VerifiedRun, entries: dict[Any, Any] | None = None
) -> dict[str, dict[str, Any]]:
    """``{trial: {address, port, reason, packets}}`` for the trials of a run whose grader plan
    leaves a destination unanswered; ``{}`` for any other run. ``reason`` is the one of the trial
    task's signed entry R3 verified (``entries``) when that entry gives this plan, else null.
    ``packets`` is what the verified closes of the trial's grader TDs count, null when none does."""
    plan = spec_grader_plan(run.spec)
    unanswered = ep.unanswered_of(plan)
    if unanswered is None:
        return {}
    signed = entries if isinstance(entries, dict) else {}
    out: dict[str, dict[str, Any]] = {}
    for trial_id, trial in run.trials().items():
        entry = signed.get(trial.task_id) or {}
        same = entry_grader_digest(entry) == _plan_digest(plan)
        out[trial_id] = {
            **unanswered,
            "reason": entry[plans.GRADING_UNANSWERED]["reason"] if same else None,
            "packets": _unanswered_packets(run, trial),
        }
    return out


def _unanswered_mark(value: dict[str, Any] | None) -> str:
    """A trial's ``--details`` words for a destination its grader left unanswered; none without."""
    if value is None:
        return ""
    packets = "no count" if value["packets"] is None else f"{value['packets']} packets counted"
    reason = f": {value['reason']}" if value["reason"] else ""
    return f"; {grading_unanswered_text(value)} ({packets}){reason}"


def _unanswered_packets(run: VerifiedRun, trial: TrialEvidence) -> int | None:
    counts = [
        record["data"].get("unanswered")
        for item in trial.sandboxes
        for record in (run.td_records(str(item.get("sandbox_id"))) or ("", []))[1]
        if record["op"] == "egress_summary"
    ]
    known = [value for value in counts if value is not None]
    return sum(known) if known else None


# Run spec v2 signs the TEE and the catalog statement; v3 is v2 plus the signed ``boundary``; v4
# (the OpenShell variant) is v3 plus ``sandbox_variant`` and ``openshell``, its boundary isolated
# and its TEE TDX; v5 is v3 with parallel_trials up to 20 and the QA fields. Read by a
# spec's shape (``ss.run_spec_shape``: v6 carries v5's, v7 v4's, v8 v2's and v9 v3's), so
# R3 and R4 hold a variant run to its signed catalog statement and TEE as any other.
RUN_SPECS_WITH_TEE = (
    ss.RUN_SPEC_SCHEMA_V2,
    ss.RUN_SPEC_SCHEMA_V3,
    ss.RUN_SPEC_SCHEMA_V4,
    ss.RUN_SPEC_SCHEMA_V5,
)
RUN_SPECS_WITH_BOUNDARY = (ss.RUN_SPEC_SCHEMA_V3, ss.RUN_SPEC_SCHEMA_V4, ss.RUN_SPEC_SCHEMA_V5)


def _r4(run: VerifiedRun, tees: dict[str, str]) -> Check:
    spec = run.spec
    if ss.run_spec_shape(spec) not in RUN_SPECS_WITH_TEE:
        others = sorted({tee for tee in tees.values() if tee != "tdx"})
        if others:
            return failed("R4", f"a run spec v1 run with a {others[0]} TD")
        return passed("R4", "run spec v1: every TD is TDX (sessions before v3)")
    requested, tee = spec.get("tee_requested"), spec.get("tee_type")
    if requested not in ss.TEE_REQUESTS or tee not in ss.TEE_TYPES_V3:
        return failed("R4", "the run spec's tee_requested or tee_type is not a TEE")
    if requested != "any" and requested != tee:
        return failed("R4", f"the run asked for {requested} and was placed on {tee}")
    differing = sorted(sid for sid, value in tees.items() if value != tee)
    if differing:
        return failed("R4", f"TD {differing[0]}'s session is not on the run's {tee}")
    return passed(
        "R4", f"the run asked for {requested}, ran on {tee}, and every TD's session names {tee}"
    )


def run_boundary(spec: dict[str, Any]) -> dict[str, Any]:
    """The boundary a run spec signs: the ``boundary`` of a run spec of v3's, v4's or v5's shape;
    ``{"mode": "isolated"}`` for a run spec before v3 (every TD of those runs had a VM of its
    own)."""
    if ss.run_spec_shape(spec) in RUN_SPECS_WITH_BOUNDARY and isinstance(
        spec.get("boundary"), dict
    ):
        return dict(spec["boundary"])
    return {"mode": ISOLATED}


def run_boundary_label(spec: dict[str, Any]) -> str:
    """The run line's boundary: "Isolated VM", or "Shared VM per
    trial" / "Shared VM per run" with "grader shared a VM with the agent, not for leaderboard
    claims" (every shared_vm run's trials are ``leaderboard_eligible: false``)."""
    boundary = run_boundary(spec)
    if boundary.get("mode") != SHARED_VM:
        return BOUNDARY_LABELS[ISOLATED]
    return f"{BOUNDARY_LABELS[SHARED_VM]} per {boundary.get('scope')}; {GRADER_SHARED}"


def boundary_leaderboard_eligible(spec: dict[str, Any]) -> bool:
    """False in every shared_vm run (its graders shared a VM with their agents)."""
    return run_boundary(spec).get("mode") != SHARED_VM


def grading_ineligible_reason(spec: dict[str, Any]) -> str | None:
    """``grading_host_can_serve_source`` when the spec's grader
    plan (one per run) reaches a ``plans.SOURCE_SERVING_HOSTS`` host, else None; a separate
    verifier's grader reaching only R is not online grading (``online_grader_plan``)."""
    hosts = plan_hosts(online_grader_plan(spec)) or []
    return plans.INELIGIBLE_SOURCE_SERVING if plans.source_serving_hosts(hosts) else None


def variant_ineligible_reason(spec: dict[str, Any]) -> str | None:
    """``INELIGIBLE_VARIANT`` for an OpenShell variant run's spec (run spec v4, or a spec whose
    ``sandbox_variant`` names a variant other than ``standard``): such runs are kept on their own
    board. None for every other spec."""
    variant = spec.get("sandbox_variant")
    if ss.run_spec_shape(spec) == ss.RUN_SPEC_SCHEMA_V4 or variant not in (
        None,
        ss.STANDARD_VARIANT,
    ):
        return INELIGIBLE_VARIANT
    return None


def leaderboard_eligible(spec: dict[str, Any]) -> bool:
    """False in every shared_vm run (its
    graders shared a VM with their agents), in every OpenShell variant run (kept on its own board,
    ``variant_ineligible_reason``) and in a run whose grader plan reaches a host that can serve
    the task project's own later source (``grading_ineligible_reason``)."""
    return (
        boundary_leaderboard_eligible(spec)
        and variant_ineligible_reason(spec) is None
        and grading_ineligible_reason(spec) is None
    )


def _r6(run: VerifiedRun) -> Check:
    """R6: J14 recomputed offline by the shared evaluator over the export's bytes
    (``check_run_bundle``, the API's statement narrowing it as for every rule): the spec's
    boundary passes the shared boundary rules, the runner TD is isolated, every agent and grader
    TD runs the spec's boundary, and every co-tenant of each shared TD (``cotenants_of``,
    predecessors and quarantined slots included) is a TD of this run, of the same trial in trial
    scope, named by the runner's dispositions. A run spec before v3 has no J14
    (``not_applicable``); an ``unproven`` J14 (a co-tenant set not proven whole, a member ledger
    not exported or short) is ``unverifiable``, its gaps named. A run spec v3 (or any later or
    unknown schema) signs a boundary, so for it a missing or ``not_applicable`` J14 fails."""
    result = run.rule("J14")
    if ss.run_spec_shape(run.spec) in (ss.RUN_SPEC_SCHEMA, ss.RUN_SPEC_SCHEMA_V2):
        if result in (None, "not_applicable"):
            return not_applicable(
                "R6", "a run spec before v3 signs no boundary: J14 does not apply"
            )
    elif result in (None, "not_applicable"):
        return failed(
            "R6",
            f"run spec {run.spec.get('schema')} signs a boundary, but the cross-check "
            + ("has no J14 row" if result is None else "found J14 not applicable"),
        )
    label = run_boundary_label(run.spec)
    if result == "pass":
        scope = run_boundary(run.spec).get("scope")
        trial = ", of the same trial" if scope == "trial" else ""
        return passed(
            "R6",
            f"J14 recomputed offline: {label}; the runner TD is isolated, every agent and grader "
            f"TD runs the spec's boundary, and every co-tenant of each is a TD of this run{trial}, "
            "named by the runner's dispositions",
        )
    first = next(
        (r.get("first_mismatch") for r in run.report.get("rules") or [] if r["id"] == "J14"), None
    )
    where = f" (first at {json.dumps(first, sort_keys=True, default=str)})" if first else ""
    if result == "unproven":
        gaps = sorted(
            {
                f"{item.get('reason')} ({item.get('sandbox_id')})"
                for item in run.flags.get("missing") or []
                if isinstance(item, dict) and item.get("what") in ("member_ledger", "cotenancy")
            }
        )
        named = f": {', '.join(gaps[:3])}" if gaps else ""
        return unverifiable(
            "R6", f"J14 is unproven{where}: a co-tenant set is not proven whole{named}"
        )
    if result == "fail":
        return failed("R6", f"J14 fails{where}: {label}")
    return failed("R6", f"J14's result {result} is not one the shared evaluator gives")


def run_body_reader(run: VerifiedRun) -> Callable[[str], bytes | None]:
    """``body(sha256)``: a stored body the export carries (``bodies/<sha256>``) whose bytes hash
    to that name, else None."""
    bodies = run.view.get("bodies") or {}
    cache: dict[str, bytes | None] = {}

    def body(sha: str) -> bytes | None:
        if not isinstance(sha, str):
            return None
        if sha not in cache:
            text = bodies.get(sha) if isinstance(bodies, dict) else None
            raw = None
            if isinstance(text, str):
                try:
                    raw = base64.b64decode(text, validate=True)
                except ValueError:
                    raw = None
            cache[sha] = raw if raw is not None and hashlib.sha256(raw).hexdigest() == sha else None
        return cache[sha]

    return body


def model_recheck(run: VerifiedRun) -> Recheck:
    """R7's recomputation of a run (``chutes_sandboxes.e2ee.recheck``): ``not_applicable`` for a
    run spec before v3 (J13 has no row there: its model calls were not end-to-end encrypted, and
    no rule asks them to be) and for a run without a model. Raises ``MissingExtra`` when an
    instance must be re-checked without the ``verify`` extra."""
    from chutes_sandboxes.e2ee import recheck as rc

    spec = run.spec
    if ss.run_spec_shape(spec) in (ss.RUN_SPEC_SCHEMA, ss.RUN_SPEC_SCHEMA_V2):
        return rc.Recheck(
            result="not_applicable",
            reason="a run spec before v3: no rule asks its model calls to be attested",
            model=(spec.get("model") or {}).get("model"),
        )
    try:
        session: str | None = ss.session_sha256(run.view["runner"]["session"])
    except (ss.SessionError, KeyError, TypeError, ValueError):
        session = None
    model = spec.get("model")
    withheld = None
    if (spec.get("set") or {}).get("harness") == ss.QA_HARNESS:
        from chutes_sandboxes.qa.recheck import withheld_by_rule

        # The replies a QA export withholds by rule (R7 counts them, I8 not re-derived).
        replies = {
            sha for kind, sha in withheld_by_rule(run.view, run.records) if kind == "model_response"
        }
        withheld = replies.__contains__
    return rc.recheck_run(
        run.records,
        run_body_reader(run),
        model=model if isinstance(model, dict) else None,
        session_sha256=session,
        withheld=withheld,
    )


def _r7(recheck: Recheck) -> Check:
    """R7 (module docstring) from ``model_recheck``'s result."""
    if recheck.result == "not_applicable":
        return not_applicable("R7", recheck.reason)
    if recheck.result == "pass":
        return passed(
            "R7",
            "the run's model calls were end-to-end encrypted to Chutes TEE instances the runner VM "
            f"checked, re-checked offline: {recheck.reason}",
        )
    failing, open_ = recheck.failing(), recheck.unproven()
    if recheck.result == "fail":
        named = failing[:3] or [recheck.reason]
        more = f" and {len(failing) - 3} more" if len(failing) > 3 else ""
        return failed("R7", "attested model calls: " + "; ".join(named) + more)
    named = open_[:3] or [recheck.reason]
    more = f" and {len(open_) - 3} more" if len(open_) > 3 else ""
    return unverifiable("R7", "attested model calls: " + "; ".join(named) + more)


BILLED_COMMITTED = "billed account: committed, not disclosed"


def billed_text(run: VerifiedRun) -> str:
    """Client 0.6.1 (R10): "billed to Chutes account <id>" when the owner's disclosure recomputes to
    the signed commitment, "billed account: committed, not disclosed" without one, else "billed
    account: refused (<why>)"; never the salt, a refused value or a credential."""
    state, value = run.billing_state()
    if state == "disclosed":
        return f"billed to Chutes account {value}"
    if state == "committed":
        return BILLED_COMMITTED
    return f"billed account: refused ({value})"


def _r10(run: VerifiedRun) -> Check:
    """R10 (module docstring) from ``VerifiedRun.billing_state``."""
    state, value = run.billing_state()
    if state == "none":
        return not_applicable("R10", "the run names no billed account (no billing)")
    if state == "refused":
        return failed("R10", f"billed account: {value}")
    if state == "committed":
        return passed("R10", f"{BILLED_COMMITTED} (a signed c1: commitment)")
    return passed(
        "R10",
        f"billed to Chutes account {value}: the owner's disclosure recomputes to the signed "
        "commitment",
    )


def traceme_tasks(spec: dict[str, Any]) -> set[str]:
    """The tasks a run spec signs in the profile whose execs R11 asks."""
    return {
        str(task.get("task_id"))
        for task in spec.get("tasks") or []
        if isinstance(task, dict) and task.get(ss.SECURITY_PROFILE_KEY) == ss.TRACEME_PROFILE
    }


def _reward_read_problem(records: list[dict[str, Any]], binding: dict[str, Any]) -> str | None:
    """Why the record that a signed claim names for its reward is not a completed read of a Harbor
    reward file with the claim's path, sha256 and size, or None. sandbox-api holds a claim to the
    same (a Harbor set's reward is a reward file, never an exec's output). Nor may an exec come
    after that read: a runner reads the reward once the sandbox's last exec, the verifier's, has
    ended, so a read with an exec behind it is an earlier one."""
    record = next((r for r in records if r["seq"] == binding.get("seq")), None)
    if record is None:
        return "its claim names no record of its sandbox"
    if (record["stage"], record["op"], binding.get("op")) != ("outcome", "file_get", "file_get"):
        return "the record its claim names is not the outcome of a file's read"
    data = record["data"]
    if data.get("status") != "completed":
        return "the read its claim names did not complete"
    try:
        path = ss.normalise_path(binding.get("path"))
    except ss.SessionError:
        path = ""
    if path.rsplit("/", 1)[-1] not in rewards.REWARD_NAMES or binding.get("stream") is not None:
        return "its claim names no reward file"
    if data.get("path") != path:
        return "the read its claim names is of another file"
    if (data.get("sha256"), data.get("size")) != (binding.get("sha256"), binding.get("bytes")):
        return "the read its claim names has another sha256 or size"
    if any(
        (r["stage"], r["op"]) == ("accept", "exec") for r in records if r["seq"] > record["seq"]
    ):
        return "an exec came after the read its claim names"
    return None


def _r11(run: VerifiedRun) -> Check:
    """R11 (module docstring): each reward's read, and the end of the exec before it."""
    tasks = traceme_tasks(run.spec)
    rewarded = [
        trial
        for trial in run.trials().values()
        if trial.task_id in tasks
        and "completed" in (stated_classes(trial.decided) or (signed_class(trial),))
    ]
    unknown: list[str] = []
    for trial in rewarded:
        where = f"trial {trial.trial_id}"
        if trial.claim is None:
            unknown.append(f"{where} has no signed claim in the export")
            continue
        verdict = trial.claim.get("verdict")
        binding = verdict.get("binding") if isinstance(verdict, dict) else None
        if not isinstance(binding, dict) or type(binding.get("seq")) is not int:
            return failed("R11", f"{where}: its claim does not say where its reward was read")
        sandbox_id = str(binding.get("sandbox_id"))
        if sandbox_id not in {str(s.get("sandbox_id")) for s in trial.sandboxes}:
            return failed("R11", f"{where}: its reward is bound to a sandbox of another trial")
        session, records = run.session(sandbox_id), run.td_records(sandbox_id)
        if session is None or records is None:
            unknown.append(f"{where}'s sandbox has no verified records")
            continue
        problem = _reward_read_problem(records[1], binding)
        if problem is None:
            problem = ss.reward_exit_problem(session, records[1], binding["seq"])
        if problem is not None:
            return failed("R11", f"{where} (security profile {ss.TRACEME_PROFILE}): {problem}")
    if unknown:
        return unverifiable("R11", "; ".join(unknown))
    if not rewarded:
        return not_applicable("R11", f"no trial in {ss.TRACEME_PROFILE} has a reward")
    return passed(
        "R11",
        f"each reward in security profile {ss.TRACEME_PROFILE} was read from a reward file after the "
        f"sandbox's last exec, which ended by its own exit "
        f"({', '.join(t.trial_id for t in rewarded)})",
    )


def model_calls_label(recheck: Recheck | None, spec: dict[str, Any]) -> str | None:
    """The verified line's model-call clause for a run whose spec names a model (None for one
    that names none, an oracle run): the run view's marks, "E2EE · attested TEE instance" with
    what R7 re-checked, or "not attested" with why (OpenRouter, a Chutes model without
    confidential compute, a run spec before v3), or "none made"."""
    model = spec.get("model")
    if recheck is None or not isinstance(model, dict):
        return None
    if recheck.result == "pass":
        return f"model calls: {E2EE_MARK} (R7: {recheck.reason})"
    if recheck.result == "unverifiable":
        return f"model calls: {E2EE_MARK}, not fully re-checked (R7 unverifiable)"
    if recheck.result == "fail":
        return "model calls: attestation does not re-check (R7 fails)"
    if model.get("provider") != "chutes":
        return f"model calls: {NOT_ATTESTED} ({model.get('provider')})"
    if ss.run_spec_shape(spec) in (ss.RUN_SPEC_SCHEMA, ss.RUN_SPEC_SCHEMA_V2):
        return f"model calls: {NOT_ATTESTED} (a run spec before v3)"
    if recheck.required is False:
        return f"model calls: {NOT_ATTESTED} (a Chutes model without confidential compute)"
    return "model calls: none made"


def _r5(run: VerifiedRun, client_nonce: str) -> Check:
    problems = []
    if run.spec.get("client_nonce") != client_nonce:
        problems.append("the request specification does not carry your client_nonce")
    if run.manifest.get("client_nonce") != client_nonce:
        problems.append("the signed manifest does not carry your client_nonce")
    if problems:
        return failed("R5", "; ".join(problems))
    return passed("R5", "the request specification and the signed manifest carry your client_nonce")


def runner_build(run: VerifiedRun) -> dict[str, Any]:
    """A run's runner build as its runner session names it (``task_image``; the session the runner
    TD's own D1-D15 are made on): the image's ``repository`` and ``manifest_digest`` and its
    ``build_record_sha256``, each None where the session names none."""
    session = run.view["runner"].get("session")
    image = session.get("task_image") if isinstance(session, dict) else None
    named = image if isinstance(image, dict) else {}
    return {key: named.get(key) for key in ("repository", "manifest_digest", "build_record_sha256")}


def runner_build_label(build: dict[str, Any]) -> str:
    return (
        f"{build['repository']}@{build['manifest_digest']} (build record "
        f"{build['build_record_sha256']})"
    )


def _r8(run: VerifiedRun, accepted: frozenset[str]) -> Check:
    """R8 (``--runner-digest``; module docstring): the runner session's image manifest digest is
    one of those the caller accepts."""
    build = runner_build(run)
    label = runner_build_label(build)
    digest = build["manifest_digest"]
    if not isinstance(digest, str) or digest not in accepted:
        return failed(
            "R8",
            f"the run's runner build {label} is none of the {len(accepted)} you accept "
            "(--runner-digest)",
        )
    return passed("R8", f"the run's runner build {label} is one you accept (--runner-digest)")


# ------------------------------------------------------------------ the report


def rules_label(spec: dict[str, Any], report: dict[str, Any]) -> str:
    """The rules the verified run line names, by the spec's shape: J1-J11 (run spec v1), J1-J12
    (v2), "J1-J12 or J14" (v3), "J1-J12, J14, J15 and J16" (v5), J1-J14 when the report has a J13 row (a run spec v3
    model run), and J1-J16 when it has J15 or J16 rows (a run spec v5 report, shared module
    revision 5)."""
    rules = {
        ss.RUN_SPEC_SCHEMA_V2: "J1-J12",
        ss.RUN_SPEC_SCHEMA_V3: "J1-J12 or J14",
        ss.RUN_SPEC_SCHEMA_V5: "J1-J12, J14, J15 and J16",
    }.get(str(ss.run_spec_shape(spec)), "J1-J11")
    rows = report.get("rules") or []
    if any(r.get("id") == "J13" for r in rows):
        rules = "J1-J14"
    if any(r.get("id") in ss.V5_RULES for r in rows):
        rules = "J1-J16"
    return rules


@dataclass
class VerifyReport:
    """What ``verify_bundle`` found: the bundle's kind and id, the trust it was checked under,
    every check with its scope (``run``, ``sandbox`` or ``td:<sandbox_id>``), the verdict and its
    reasons, and the verified run or sandbox (when the reader accepted it)."""

    kind: str
    id: str
    trust: TrustInputs
    bundle_environment: str | None
    bundle_schema: str | None
    tee_types: list[str] = field(default_factory=list)
    checks: list[tuple[str, Check]] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    run: VerifiedRun | None = None
    sandbox: ev.VerifiedSandbox | None = None
    catalog_sequence: int | None = None
    # D11's verified release statement per TD scope: release, sequence, key id, issued_at,
    # expires_at, the TD's admission and whether it has expired by this clock.
    release_statements: dict[str, dict[str, Any]] = field(default_factory=dict)
    allow_incomplete: bool = False
    client_nonce: str | None = None
    at: dt.datetime | None = None
    export: Export | None = None
    # Each TD's boundary as its checks found it (``td_boundary``): mode, member, trust domain,
    # co-tenants and the co-tenant set's bound.
    tds: dict[str, dict[str, Any]] = field(default_factory=dict)
    expect_cotenants: bool = False
    # R7's recomputation of a run's attested model calls (``model_recheck``), and what
    # ``--online-measurements`` and ``--online-gpu`` found today (``online_checks``).
    model_attestation: Recheck | None = None
    online: dict[str, Any] | None = None
    # R9 (client 0.6.0): a QA run's re-check with the caller's own pack (``qa.recheck``).
    qa: Any = None
    # The caller's own bounds, for the report: ``--runner-digest`` (R8), and D11's floors
    # (``--min-release-sequence``, ``--admitted-after``).
    runner_digests: frozenset[str] | None = None
    min_release_sequence: int | None = None
    admitted_after: dt.datetime | None = None
    # ``--accept-bundle-v1``: the caller's choice to read a bundle v1, whose format gaps are
    # accepted only then (never because the export's schema says so).
    accept_bundle_v1: bool = False
    # Each OpenShell variant TD's evidence as OS1-OS9 read it (``--openshell``).
    openshell: dict[str, Any] = field(default_factory=dict)
    # The signed entries of the spec's set that R3's statement check verified (the online-grading
    # label's reason comes from these only); None when R3 verified no list.
    signed_entries: dict[Any, Any] | None = None
    # Each trial task's signed security profile, ``{name, reason}`` or None, likewise.
    signed_profiles: dict[Any, Any] | None = None

    @property
    def v1(self) -> bool:
        return self.bundle_schema == ev.BUNDLE_SCHEMA_V1

    def accepted(self, check: Check) -> bool:
        if check.result in (PASS, SERVICE_ASSERTED, NOT_APPLICABLE):
            return True
        if check.result != UNVERIFIABLE:
            return False
        return self.allow_incomplete or (self.v1 and self.accept_bundle_v1 and not check.carried)

    @property
    def verified(self) -> bool:
        return (
            not self.reasons
            and bool(self.checks)
            and all(self.accepted(c) for _s, c in self.checks)
        )

    def problems(self) -> list[str]:
        out = list(self.reasons)
        for scope, check in self.checks:
            if self.accepted(check):
                continue
            state = "" if check.result == FAIL else " unverifiable"
            if scope.startswith("td:"):
                out.append(f"TD {scope[3:]} {check.id}{state}: {check.detail}")
            else:
                # A bundle or run check's detail is its reason (0.3.8's wording for R2).
                out.append(
                    check.detail if check.result == FAIL else f"{check.id}{state}: {check.detail}"
                )
        if any(c.result == UNVERIFIABLE and not self.accepted(c) for _s, c in self.checks):
            out.append("--allow-incomplete accepts unverifiable checks")
        return list(dict.fromkeys(out))

    def environment_label(self) -> str:
        label = f"environment {self.trust.environment}"
        return label + (", custom keys" if self.trust.custom_keys else "")

    def counts(self) -> str:
        good = [c for _s, c in self.checks if c.result in (PASS, SERVICE_ASSERTED)]
        asserted_n = sum(1 for c in good if c.result == SERVICE_ASSERTED)
        text = f"{len(good)} checks pass ({asserted_n} service-asserted)"
        not_carried = sorted(
            {
                c.id
                for _s, c in self.checks
                if c.result == UNVERIFIABLE and self.v1 and not c.carried
            },
            key=_order,
        )
        # Each accepted check's id, with what it names (R3: the trial tasks it could not decide).
        allowed: dict[str, list[str]] = {}
        for _s, c in self.checks:
            if c.result == UNVERIFIABLE and not (self.v1 and not c.carried):
                names = allowed.setdefault(c.id, [])
                if c.names and c.names not in names:
                    names.append(c.names)
        if not_carried:
            text += f"; not carried by bundle v1: {', '.join(not_carried)}"
        if allowed:
            text += "; unverifiable, accepted by --allow-incomplete: " + ", ".join(
                f"{check_id} ({'; '.join(allowed[check_id])})" if allowed[check_id] else check_id
                for check_id in sorted(allowed, key=_order)
            )
        return text

    def boundaries(self) -> list[str]:
        """The sorted distinct boundary modes of the bundle's TDs (``bundle.json``'s
        ``boundaries`` as this verifier found them)."""
        return sorted({str(info["boundary"]) for info in self.tds.values() if info["boundary"]})

    def members(self) -> list[str]:
        return sorted({info["member_id"] for info in self.tds.values() if info["member_id"]})

    def line(self) -> str:
        if not self.verified:
            return (
                f"not verified: {self.kind} {self.id} ({self.environment_label()}): "
                + "; ".join(self.problems())
            )
        tees = ", ".join(self.tee_types) or "no TEE"
        head = f"verified: {self.kind} {self.id} ({self.environment_label()}; {tees}"
        if self.run is None:
            info = self.tds.get(self.id) or td_boundary_unknown()
            text = f"{head}; {td_label(info)}): {self.counts()}"
            if info["boundary"] == SHARED_VM:
                text += ". " + escape_sentence(info)
            return text
        run = self.run
        nonce = (
            "your client_nonce"
            if self.client_nonce is not None
            else f"client_nonce {run.spec.get('client_nonce')}"
        )
        trials = run.trials()
        classes = [signed_class(t) or "no signed result" for t in trials.values()]
        found = departures(run)
        downgraded = sum(1 for d in found if d.kind == DOWNGRADE)
        rederived = sum(1 for d in found if d.kind == REDERIVED)
        summary = (
            f"{len(trials)} trials"
            + (f" (signed by the runner: {_counts(classes)})" if classes else "")
            + (f"; API downgraded {downgraded}" if downgraded else "")
            + (f"; API upgraded {rederived} (agent_timeout, re-derived)" if rederived else "")
        )
        complete = run.flags.get("execution_evidence_complete") is True and not run.flags.get(
            "missing"
        )
        # A QA export's bodies withheld by rule (accounted for, so evidence can be complete).
        held = run.report.get("withheld_by_rule")
        rules = rules_label(run.spec, run.report)
        calls = model_calls_label(self.model_attestation, run.spec)
        # R8 is in the checks only with --runner-digest, and passed: this line is a verified one.
        pinned = any(c.id == "R8" for _s, c in self.checks)
        build = (
            f"runner build {runner_build_label(runner_build(run))}, "
            f"{'pinned' if pinned else 'not pinned'} by you"
        )
        # The online-grading label: one grader plan per run, so one label for its patch-transfer
        # trials.
        online = plan_hosts(online_grader_plan(run.spec))
        variant = f"; {VARIANT_RUN_TEXT}" if variant_ineligible_reason(run.spec) else ""
        if run_agent_mode(run.spec) is not None:
            variant += f"; {ROOT_MODE_RUN_TEXT}"
        profiles = run_security_profiles(run, self.signed_profiles)
        if profiles:
            named = {task: str(entry["name"]) for task, entry in profiles.items()}
            variant += f"; {security_profile_text(named)}"
        unanswered = ep.unanswered_of(spec_grader_plan(run.spec))
        if unanswered is not None:
            variant += f"; {grading_unanswered_text(unanswered)}"
        return (
            f"{head}; {run_boundary_label(run.spec)}{variant}; {nonce}): {self.counts()}; "
            f"{build}; runner chain complete to its signed close, no {rules} rule fails, evidence "
            f"{'complete' if complete else 'incomplete'}"
            + (f" ({held} bodies withheld by rule)" if held else "")
            + "; "
            + (f"{calls}; " if calls else "")
            # Client 0.6.1: the Chutes account the run's model calls billed.
            + (f"{billed_text(run)}; " if run.billed else "")
            # A QA run's method and judge (R9's labels): attested or not, and self-judged.
            + (f"{self.qa.grading}; " if self.qa is not None and self.qa.grading else "")
            + (f"{self.qa.judge}; " if self.qa is not None and self.qa.judge else "")
            # The judge requests over replies withheld by rule, checked on their envelopes.
            + (
                f"{self.qa.envelope_label()}; "
                if self.qa is not None and self.qa.envelope_label()
                else ""
            )
            + (f"{grading_network_text(online)}; " if online else "")
            + summary
        )

    def to_json(self) -> dict[str, Any]:
        """The ``--json`` report, ``chutes.sandbox-verify-report.v1``. Client 0.8.13 adds
        ``security_profiles``, each task whose agent sandbox ran in a named security profile with its
        ``{name, reason}``, and ``grading_unanswered``, each trial graded with a destination left
        unanswered (``run_grading_unanswered``), each for a run with such a task only."""
        trust = self.trust
        transcripts: dict[str, Any] = {}
        if self.run is not None:
            transcripts = {**self.run.checks, self.run.view["runner"]["sandbox_id"]: self.run.walk}
        elif self.sandbox is not None:
            transcripts = {self.sandbox.sandbox_id: self.sandbox.chain}
        profiles = run_security_profiles(self.run, self.signed_profiles) if self.run else {}
        unanswered = run_grading_unanswered(self.run, self.signed_entries) if self.run else {}
        return {
            "schema": REPORT_SCHEMA,
            "result": "verified" if self.verified else "not_verified",
            "kind": self.kind,
            "id": self.id,
            "environment": trust.environment,
            "bundle_environment": self.bundle_environment,
            "bundle_schema": self.bundle_schema,
            "tee_types": list(self.tee_types),
            "catalog_sequence": self.catalog_sequence,
            "release_statements": dict(self.release_statements),
            "line": self.line(),
            "reasons": [] if self.verified else self.problems(),
            "boundaries": self.boundaries(),
            "members": self.members(),
            "tds": {sid: dict(info) for sid, info in sorted(self.tds.items())},
            "leaderboard_eligible": (
                leaderboard_eligible(self.run.spec) if self.run is not None else None
            ),
            # The boundary the run spec signs (its scope, slot class and whether the
            # caller opted in to the grader sharing a VM with the agent) and the agent it names.
            "run_boundary": run_boundary(self.run.spec) if self.run is not None else None,
            # Client 0.6.1 (R10): the billed account's commitment, and the account id when the
            # owner's disclosure recomputes to it; never the salt.
            "billing": (
                {
                    "provider": "chutes",
                    "commitment": self.run.billing_commitment,
                    "state": self.run.billing_state()[0],
                    "account": self.run.billed_account,
                }
                if self.run is not None and self.run.billed
                else None
            ),
            "agent": self.run.spec.get("agent") if self.run is not None else None,
            # Client 0.8.6: installed-CLI root mode's ``agent_mode`` the spec signs, or null.
            "agent_mode": run_agent_mode(self.run.spec) if self.run is not None else None,
            **({"security_profiles": profiles} if profiles else {}),
            **({plans.GRADING_UNANSWERED: unanswered} if unanswered else {}),
            # Shared module revision 6: the in-run re-run rule the spec signs (or null), and each
            # task's final attempt (``ss.trial_final_attempt`` over the signed results).
            "trial_rerun_rule": self.run.trial_rerun_rule if self.run is not None else None,
            "final_attempts": self.run.final_attempts() if self.run is not None else None,
            # R8: the runner build the runner session names (the verified line's).
            "runner_build": runner_build(self.run) if self.run is not None else None,
            # The online-grading label (client 0.5.1): each patch-transfer trial's online
            # grading, {label, hosts, reason, plan_sha256, leaderboard_eligible,
            # ineligible_reason}, or null (offline grading); {} without patch transfer.
            plans.GRADING_NETWORK: (
                run_grading_networks(self.run, self.signed_entries)
                if self.run is not None
                else None
            ),
            "expect_cotenants": self.expect_cotenants,
            # R7 (client 0.4.5): the attested model calls as re-checked, and today's checks.
            "model_attestation": (
                self.model_attestation.to_json() if self.model_attestation is not None else None
            ),
            "online": self.online,
            # R9 (client 0.6.0): a QA run's re-check with the caller's own pack; null otherwise.
            "qa": self.qa.to_json() if self.qa is not None else None,
            "checks": [
                {
                    "scope": scope,
                    "id": c.id,
                    "result": c.result,
                    "detail": c.detail,
                    "carried": c.carried,
                    "evaluated_on": c.evaluated_on,
                }
                for scope, c in self.checks
            ],
            "transcripts": transcripts,
            "crosscheck": self.run.report if self.run is not None else None,
            "flags": self.run.flags if self.run is not None else None,
            "trust": {
                "roots": roots.root_digests(),
                "provenance_key_spki_sha256": [
                    roots.key_spki_sha256(k) for k in trust.provenance_keys
                ],
                "catalog_key_spki_sha256": [roots.key_spki_sha256(k) for k in trust.catalog_keys],
                "receipt_key_ids": sorted(trust.release_keys),
                "custom_keys": trust.custom_keys,
                "at": _iso(self.at) if self.at is not None else None,
                "online": self.online is not None,
                "runner_digests": (
                    sorted(self.runner_digests) if self.runner_digests is not None else None
                ),
                "min_release_sequence": self.min_release_sequence,
                "admitted_after": (
                    _iso(self.admitted_after) if self.admitted_after is not None else None
                ),
                "accept_bundle_v1": self.accept_bundle_v1,
            },
            "disclosure": self.disclosure(),
        }

    def disclosure(self) -> dict[str, Any]:
        """The verified fields mapped onto a benchmark disclosure's fields."""
        sessions = {}
        if self.export is not None:
            for sid in ev.td_ids(self.export):
                session = self.export.optional_json(f"tds/{sid}/session.json")
                if isinstance(session, dict):
                    sessions[sid] = session
        spec = self.run.spec if self.run is not None else {}
        runner = (self.run.view["runner"].get("session") or {}) if self.run is not None else {}
        return {
            "system": {"model": spec.get("model")},
            "harness": {"runner_image": runner.get("task_image"), "agent": spec.get("agent")},
            "tool_access": {
                sid: {"plan_sha256": (s.get("egress") or {}).get("plan_sha256")}
                for sid, s in sessions.items()
            },
            "model_endpoint": (runner.get("egress") or {}).get("api_endpoint"),
            "resources": {sid: s.get("resources") for sid, s in sessions.items()},
            "network_policy": {
                sid: (s.get("egress") or {}).get("policy_sha256") for sid, s in sessions.items()
            },
            "timeouts": {
                "limits": spec.get("limits"),
                "lifetime_max_seconds": {
                    sid: s.get("lifetime_max_seconds") for sid, s in sessions.items()
                },
            },
            "validity_checks": (self.run.report.get("rules") if self.run is not None else []),
        }


COTENANT_FIELDS = (
    "sandbox_id",
    "role",
    "image_manifest_digest",
    "open_seq",
    "close_seq",
    "status",
    "relation",
)


def td_boundary_unknown() -> dict[str, Any]:
    return {
        "boundary": None,
        "member_id": None,
        "trust_domain": None,
        "cotenants": None,
        "cotenant_set": None,
        "container_runtime": None,
        "container_runtime_release": None,
    }


def cotenant_runtime(item: dict[str, Any]) -> str:
    """A co-tenant's container runtime (client 0.5.0): its own signed ``slot_open``'s
    ``oci_runtime`` over a member record v2 ledger; a member v1 runs runc only."""
    runtime = item.get("oci_runtime")
    return runtime if isinstance(runtime, str) else ss.RUNC_RUNTIME


def td_boundary(ctx: TdContext, state: MemberState | None) -> dict[str, Any]:
    """A TD's boundary as ``--json`` reports it: ``boundary`` (the mode its session
    states), ``member_id``, ``trust_domain {id, kind, name}`` (the name from a trust-domain
    document whose id recomputes), ``cotenants`` (each ``{sandbox_id, role,
    image_manifest_digest, open_seq, close_seq, status, relation}``, D14's set) and
    ``cotenant_set {a, b, b_source, complete, incomplete}``; null where not established. Client
    0.5.0: ``container_runtime`` (the runtime the TD's session runs: ``gvisor`` or ``runc``) and
    ``container_runtime_release`` (a gVisor session's runsc release, else null), and each
    co-tenant's ``container_runtime`` (from its own signed ``slot_open``). Client 0.8.13:
    ``security_profile``, the named profile the TD's session signs; no key for the standard one."""
    info = td_boundary_unknown()
    session = ctx.td.session
    info["boundary"] = stated_mode(session)
    info["container_runtime"] = session_runtime(session)
    info["container_runtime_release"] = session_runtime_release(session)
    profile = ss.session_security_profile(session)
    if profile is not None:
        info["security_profile"] = profile
    if info["boundary"] != SHARED_VM or not isinstance(session, dict):
        return info
    info["member_id"] = stated_member_id(session)
    domain = (session.get("boundary") or {}).get("trust_domain")
    if isinstance(domain, dict):
        name = None
        if state is not None and state.evidence is not None:
            document = state.evidence.trust_domain
            try:
                ss.check_trust_domain_document(document, state.evidence.session)
                name = document.get("name")
            except (ss.SessionError, AttributeError):
                name = None
        info["trust_domain"] = {"id": domain.get("id"), "kind": domain.get("kind"), "name": name}
    found = ctx.cotenancy
    if found is not None:
        info["cotenants"] = [
            {
                **{name: item[name] for name in COTENANT_FIELDS},
                "container_runtime": cotenant_runtime(item),
            }
            for item in found["cotenants"]
        ]
        info["cotenant_set"] = {
            name: found[name] for name in ("a", "b", "b_source", "complete", "incomplete")
        }
    return info


def td_label(info: dict[str, Any]) -> str:
    """The verdict line's boundary for a sandbox: "Isolated VM", or
    "Shared VM (trust domain `<name>`): N other sandboxes ran in its VM before or during its
    life" (a run or trial domain: "Shared VM per trial (trust domain `<id>...`)"); a set not
    proven whole names its bound ("co-tenants up to <seq> (the sandbox's stop was not
    recorded)"). A gVisor sandbox's (client 0.5.0) adds the runtime: ", all under gVisor runsc
    <release>" after its co-tenants; a runc
    sandbox's line is 0.4.8's. An isolated sandbox in a named security profile (client 0.8.13) adds
    it: "Isolated VM, security profile <name>"."""
    if info["boundary"] != SHARED_VM:
        profile = info.get("security_profile")
        named = f", security profile {profile}" if profile else ""
        return f"{BOUNDARY_LABELS[ISOLATED]}{named}"
    label = _td_label_shared(info)
    if info.get("container_runtime") != ss.GVISOR_RUNTIME:
        return label
    runsc = f"gVisor runsc {info.get('container_runtime_release')}"
    if info.get("cotenants") is None:
        return f"{label}, under {runsc}"
    if not info["cotenants"]:
        return f"{label}; it ran under {runsc}"
    return f"{label}, all under {runsc}"


def _td_label_shared(info: dict[str, Any]) -> str:
    domain = info.get("trust_domain") or {}
    kind, name = domain.get("kind"), domain.get("name")
    ident = f"{str(domain.get('id'))[:12]}..."
    if kind == "direct":
        head = f"{BOUNDARY_LABELS[SHARED_VM]} (trust domain `{name or ident}`)"
    else:
        head = f"{BOUNDARY_LABELS[SHARED_VM]} per {kind} (trust domain `{ident}`)"
    cotenants = info.get("cotenants")
    if cotenants is None:
        return head
    count = len(cotenants)
    others = (
        f"{count} other sandbox{'' if count == 1 else 'es'} ran in its VM before or during its life"
    )
    bound = info.get("cotenant_set") or {}
    if not bound.get("complete"):
        others = f"{cotenant_set_label(bound)}: {others}"
    return f"{head}: {others}"


UNKNOWN_COTENANTS = "an unknown number of"


def escape_sentence(info: dict[str, Any]) -> str:
    """The shared-VM sentence for a shared TD: carried by every Shared VM verdict, with
    the number of others its co-tenant set holds, or "an unknown number of others" when no set is
    established (the member or its ledger not exported, accepted by ``--allow-incomplete``)."""
    cotenants = info.get("cotenants")
    others = UNKNOWN_COTENANTS if cotenants is None else len(cotenants)
    return ESCAPE_SENTENCE.format(others=others)


def _order(check_id: str) -> tuple[int, int]:
    if check_id.startswith("OS"):
        return (2, int(check_id[2:]) if check_id[2:].isdigit() else 99)
    return (
        0 if check_id.startswith("R") else 1,
        int(check_id[1:]) if check_id[1:].isdigit() else 99,
    )


def _bundle_id(document: Any) -> tuple[str, str]:
    if not isinstance(document, dict):
        return "bundle", "?"
    kind = (
        str(ev.bundle_kind(document)) if document.get("schema") in ev.BUNDLE_SCHEMAS else "bundle"
    )
    ident = document.get("sandbox_id") if kind == ev.SANDBOX else document.get("run_id")
    return kind, str(ident if ident is not None else "?")


def r0_message(chosen: str, claimed: str | None) -> str:
    """R0's reason on a mismatch."""
    if claimed == roots.V1_ENVIRONMENT and chosen == roots.DEFAULT_ENVIRONMENT:
        return (
            "this bundle is from the retired development environment sandbox-dev; it is not "
            "verified under the vms trust set, and this client carries no keys for it"
        )
    return (
        f"this bundle is from environment {claimed}; it is not verified under the {chosen} trust "
        f"set (pass --environment {claimed} to check it against that environment's keys)"
    )


def verify_bundle(
    bundle: bytes | os.PathLike[str],
    *,
    trust: TrustInputs | None = None,
    client_nonce: str | None = None,
    at: dt.datetime | None = None,
    allow_incomplete: bool = False,
    now: dt.datetime | None = None,
    expect_cotenants: frozenset[str] | None = None,
    runner_digests: frozenset[str] | None = None,
    min_release_sequence: int | None = None,
    admitted_after: dt.datetime | None = None,
    accept_bundle_v1: bool = False,
    openshell_values: Any = None,
    qa_pack: Path | None = None,
    disclosure: bytes | None = None,
) -> VerifyReport:
    """Check an evidence export (module docstring) and return the report. ``trust`` defaults to
    ``roots.default_trust("vms")``, the production/site set, and is never taken from the bundle;
    ``at`` evaluates every TD at that instant (default: each at its quote's ``fetched_at``);
    ``now`` is the verifier's clock a release statement is also judged at (default: now);
    ``expect_cotenants`` is the caller's own sandbox ids (``--expect-cotenants``, D15);
    ``runner_digests`` the runner image manifest digests the caller accepts (``--runner-digest``,
    R8; None: no R8); ``min_release_sequence`` and ``admitted_after`` (timezone-aware) the
    caller's floors for D11 (``--min-release-sequence``, ``--admitted-after``; None: none);
    ``accept_bundle_v1`` the caller's choice to read a bundle v1 (``--accept-bundle-v1``; False:
    a bundle v1 that passes R0 is not verified and nothing after R0 is checked);
    ``openshell_values`` the owner's provider values ``{provider: {KEY: value}}`` OS5 scans the
    export for (``--openshell-values-fd``; None: the structural check only); ``qa_pack`` the
    caller's own pack directory for a QA run's R9 (``--qa-pack``; None: R9 unverifiable);
    ``disclosure`` the owner's billing disclosure, a sidecar's bytes (``--disclosure``, or the
    ``<export>.disclosure.json`` beside the export; None: R10 reads "committed, not disclosed").
    Raises ``NotAnExport`` for bytes that are no evidence export this client reads (``bundle.json``
    missing, not JSON or of another schema included), ``UsageError`` for a ``client_nonce`` or
    ``runner_digests`` with a sandbox's export, ``MissingExtra`` when the TEE evidence needs the
    ``verify`` extra, and ``OSError`` for a path that cannot be read."""
    trust = trust or roots.default_trust()
    data = bundle if isinstance(bundle, bytes) else read_bounded(Path(bundle))
    try:
        export = read_export(data)
    except NotAnExport:
        raise
    except EvidenceError as exc:
        # A tar archive with a member the reader refuses (a link, a device, an escaping path):
        # an export whose check fails.
        refused = VerifyReport(
            kind="bundle", id="?", trust=trust, bundle_environment=None, bundle_schema=None
        )
        refused.checks.append(("bundle", failed("R1", str(exc))))
        return refused
    clock = now or dt.datetime.now(dt.UTC)
    # A bundle.json this client cannot read (missing, not JSON, another schema) is no export of
    # its: NotAnExport, exit 2.
    document = ev.bundle_json(export)
    kind, ident = _bundle_id(document)
    if kind == ev.SANDBOX and client_nonce is not None:
        raise UsageError(
            f"--client-nonce applies to a run's export (R5: the run's request and manifest carry "
            f"the nonce); this is sandbox {ident}'s export, which has neither"
        )
    if kind == ev.SANDBOX and runner_digests is not None:
        raise UsageError(
            f"--runner-digest applies to a run's export (R8: the run's runner build); this is "
            f"sandbox {ident}'s export, which has no runner"
        )
    schema = document["schema"]
    claimed = roots.V1_ENVIRONMENT if schema == ev.BUNDLE_SCHEMA_V1 else document.get("environment")
    report = VerifyReport(
        kind=kind,
        id=ident,
        trust=trust,
        bundle_environment=claimed if isinstance(claimed, str) else None,
        bundle_schema=schema,
        allow_incomplete=allow_incomplete,
        client_nonce=client_nonce,
        at=at,
        export=export,
        expect_cotenants=expect_cotenants is not None,
        runner_digests=runner_digests,
        min_release_sequence=min_release_sequence,
        admitted_after=admitted_after,
        accept_bundle_v1=accept_bundle_v1,
    )
    scope = kind if kind in ev.KINDS else "run"
    # R0 first: a bundle of another environment is not verified, and nothing else is reported.
    if claimed != trust.environment:
        report.checks.append((scope, failed("R0", r0_message(trust.environment, claimed))))
        return report
    report.checks.append(
        (scope, passed("R0", f"the bundle's environment is {claimed}, the one chosen"))
    )
    if report.v1 and not accept_bundle_v1:
        # The export's schema never selects the bundle v1 rules (its own pins, its format gaps
        # accepted): only the caller does, so nothing after R0 is judged here.
        report.reasons.append(BUNDLE_V1_NOT_ACCEPTED)
        return report
    try:
        document = ev.bundle_document(export)
    except EvidenceError as exc:
        report.checks.append((scope, failed("R1", str(exc))))
        return report
    report.checks.append(
        (
            scope,
            passed(
                "R1", f"every member equals bundle.json's entry ({len(export.members) - 1} members)"
            ),
        )
    )
    state = Bundle(
        export=export,
        document=document,
        trust=trust,
        at=at,
        now=clock,
        expect_cotenants=expect_cotenants,
        min_release_sequence=min_release_sequence,
        admitted_after=admitted_after,
        openshell_values=openshell_values,
    )
    raw_pins = export.members.get("pins/pin-set.json")
    if raw_pins is None:
        state.pin_set_error = "the bundle carries no pins/pin-set.json"
    else:
        from chutes_sandboxes.trust import releases

        try:
            state.pin_set = releases.parse_pin_set(raw_pins)
        except releases.PinSetError as exc:
            state.pin_set_error = str(exc)
    if kind == ev.SANDBOX:
        return _verify_sandbox(report, state)
    return _verify_run(report, state, client_nonce, runner_digests, qa_pack, disclosure)


def _require_extras(tds: list[TdEvidence], export: Export | None = None) -> None:
    """``MissingExtra`` when a TD's quote, or a member's (bundle v3), needs chutes-attest (and a
    TDX quote dcap-qvl)."""
    from chutes_sandboxes.trust import tdx

    attestations = [td.attestation for td in tds]
    if export is not None:
        attestations += [
            export.optional_json(f"members/{member_id}/attestation.json")
            for member_id in ev.member_ids(export)
        ]
    tees = set()
    for attestation in attestations:
        attestation = attestation if isinstance(attestation, dict) else {}
        quote = attestation.get("quote")
        if isinstance(quote, dict):
            tees.add(quote.get("tee_type", "tdx"))
    if tees:
        require_attest()
    if "tdx" in tees:
        tdx.require_dcap()


def _td_scope(report: VerifyReport, state: Bundle, td: TdEvidence) -> list[Check]:
    ctx, checks = td_context_checks(state, td)
    # OS1-OS9 for an OpenShell variant TD only (a v5 session, not a runner's, not a
    # gVisor sandbox's): a gVisor TD's v5 session takes D1-D15 alone.
    if ss.is_openshell_session(td.session):
        checks = checks + _openshell_checks(report, state, td, ctx)
    report.checks += [(f"td:{td.sandbox_id}", check) for check in checks]
    member_id = stated_member_id(td.session)
    holder = ctx
    if member_id is not None and state.members[member_id].ctx is not None:
        holder = state.members[member_id].ctx  # type: ignore[assignment]
    if holder is not None and holder.statement is not None:
        report.release_statements[f"td:{td.sandbox_id}"] = holder.statement
        if holder is not ctx:
            report.release_statements[f"member:{member_id}"] = holder.statement
    report.tds[td.sandbox_id] = td_boundary(
        ctx, state.members.get(member_id) if member_id is not None else None
    )
    return checks


def _session_schema(td: TdEvidence) -> Any:
    return td.session.get("schema") if isinstance(td.session, dict) else None


def _openshell_checks(
    report: VerifyReport, state: Bundle, td: TdEvidence, ctx: TdContext
) -> list[Check]:
    """OS1-OS9 of a variant TD (``verify_openshell``), over what D1 and D12 verified: each
    unverifiable when the session or the chain did not verify."""
    from chutes_sandboxes import verify_openshell as vo
    from chutes_sandboxes.trust import releases

    session = td.session
    if not isinstance(session, dict) or ctx.issuer is None:
        return [unverifiable(check_id, "the session did not verify (D1)") for check_id in vo.CHECKS]
    evidence = vo.VariantEvidence(
        sandbox_id=td.sandbox_id,
        session=session,
        records=[entry["record"] for entry in td.records],
        chain=ctx.chain,
        members=state.export.members,
        # Client 0.7.0: OS1 holds the denied names to the TD's v12 variant release's names, and
        # under a v12 pin set never to the table's.
        platform_names=releases.platform_names(ctx.release),
        v12_pin_set=state.pin_set is not None and state.pin_set.v12,
        runner_session=vo.runner_session_of(state.export.members, state.document),
        runner_records=_runner_records(state) if session.get("role") == "agent" else None,
        owner_values=state.openshell_values,
    )
    report.openshell[td.sandbox_id] = evidence
    return vo.checks(evidence)


def _runner_records(state: Bundle) -> list[dict[str, Any]] | None:
    """The run's runner chain as the shared walk verifies it (D12's ``chain_of``): the records
    of its verified prefix in chain order, or None when the export names no runner TD or its
    chain does not verify (OS8's parity then reads nothing). Walked once per export."""
    if "runner_records" in state.cache:
        return state.cache["runner_records"]
    records: list[dict[str, Any]] | None = None
    runner_sid = (state.document.get("terminal") or {}).get("runner_sandbox_id")
    if isinstance(runner_sid, str) and runner_sid in ev.td_ids(state.export):
        try:
            runner = ev.td_evidence(state.export, runner_sid)
            chain = ev.chain_of(runner)
        except (EvidenceError, KeyError, TypeError, ValueError):
            chain = None
        if chain is not None and chain.get("state") in ("complete", "incomplete"):
            count = chain.get("records")
            entries = runner.records[:count] if isinstance(count, int) else []
            records = [entry["record"] for entry in entries]
    state.cache["runner_records"] = records
    return records


def bundle_problems(state: Bundle, tds: list[TdEvidence]) -> tuple[str | None, list[str]]:
    """What the bundle states against what it carries: a bundle v1 holds sessions
    before v3, a bundle v2 sessions before v4 and a bundle v3 sessions before v5 and members v1
    only (no stack exports anything else: a v2 reader cannot verify a v4 session, so a v4 session
    comes only in bundle v3 or v4, and a v5 session or a member v2 only in bundle v4); a bundle
    v3's or v4's ``boundaries`` are its TDs' sorted distinct boundary modes, its ``members`` the
    members its shared TDs name, and it carries no member none of its TDs ran in. Returns
    ``(refusal, problems)``: a refusal (a session or member the bundle's version cannot hold)
    stops the checks."""
    schema = state.document.get("schema")
    refused = {
        ev.BUNDLE_SCHEMA_V1: (ss.SESSION_SCHEMA_V3, ss.SESSION_SCHEMA_V4, ss.SESSION_SCHEMA_V5),
        ev.BUNDLE_SCHEMA_V2: (ss.SESSION_SCHEMA_V4, ss.SESSION_SCHEMA_V5),
        ev.BUNDLE_SCHEMA_V3: (ss.SESSION_SCHEMA_V5,),
    }.get(str(schema), ())
    for td in tds:
        late = _session_schema(td)
        if late in refused:
            version = str(late).rsplit(".", 1)[-1]
            bundle = str(schema).rsplit(".", 1)[-1]
            return (
                f"bundle {bundle} holds a {version} session (TD {td.sandbox_id}): no stack "
                "exports that",
                [],
            )
    carried = ev.member_ids(state.export)
    if schema == ev.BUNDLE_SCHEMA_V3 and (refusal := _member_v2_in_bundle_v3(state, tds, carried)):
        return refusal, []
    if schema not in (ev.BUNDLE_SCHEMA_V3, ev.BUNDLE_SCHEMA_V4):
        if carried:
            return None, [f"a bundle before v3 carries member {carried[0]}"]
        return None, []
    problems = []
    modes = sorted({stated_mode(td.session) or "none" for td in tds})
    if state.document.get("boundaries") != modes:
        problems.append(f"bundle.json's boundaries are not its sessions' ({', '.join(modes)})")
    named = sorted({m for m in (stated_member_id(td.session) for td in tds) if m is not None})
    if state.document.get("members") != named:
        problems.append("bundle.json's members are not the members its sessions name")
    extra = sorted(set(carried) - set(named))
    if extra:
        problems.append(f"the bundle carries member {extra[0]}, which none of its TDs ran in")
    return None, problems


def _member_v2_in_bundle_v3(state: Bundle, tds: list[TdEvidence], carried: list[str]) -> str | None:
    """A member v2 comes only in a bundle v4:
    a bundle v3 is refused when a shared TD's
    session runs on a member v2 (``ss.session_member_version``: a gVisor session, or a v4 session
    with member v2's control reserve) or a member it carries has a member session v2. What the
    bundle states, before any check decides whether it is so: a refusal stops the checks. A
    member session that is not JSON is left to D3."""
    for td in tds:
        if stated_member_id(td.session) is not None and ss.session_member_version(td.session) == 2:
            return (
                f"bundle v3 holds a slot of a member v2 (TD {td.sandbox_id}): no stack exports that"
            )
    for member_id in carried:
        try:
            session = state.export.optional_json(f"members/{member_id}/session.json")
        except EvidenceError:
            continue
        if isinstance(session, dict) and session.get("schema") == ss.MEMBER_SESSION_SCHEMA_V2:
            return (
                f"bundle v3 holds a member session v2 (member {member_id}): no stack exports that"
            )
    return None


def _verify_sandbox(report: VerifyReport, state: Bundle) -> VerifyReport:
    try:
        sandbox = ev.verify_sandbox_export(state.export)
    except EvidenceError as exc:
        report.reasons.append(str(exc))
        return report
    report.sandbox = sandbox
    _require_extras([sandbox.td], state.export)
    report.tee_types = [session_tee(sandbox.td.session)]
    if state.document.get("tee_types") not in (None, report.tee_types):
        report.reasons.append("bundle.json's tee_types are not its session's TEE")
    refusal, problems = bundle_problems(state, [sandbox.td])
    if refusal is not None:
        report.reasons.append(refusal)
        return report
    report.reasons += problems
    _td_scope(report, state, sandbox.td)
    return report


def _verify_run(
    report: VerifyReport,
    state: Bundle,
    client_nonce: str | None,
    runner_digests: frozenset[str] | None = None,
    qa_pack: Path | None = None,
    disclosure: bytes | None = None,
) -> VerifyReport:
    export = state.export
    tds = [ev.td_evidence(export, sid) for sid in ev.td_ids(export)]
    refusal, problems = bundle_problems(state, tds)
    if refusal is not None:
        report.reasons.append(refusal)
        return report
    report.reasons += problems
    _require_extras(tds, export)
    runner_sid = str((state.document.get("terminal") or {}).get("runner_sandbox_id") or "")
    admitted = False
    tees: dict[str, str] = {}
    for td in tds:
        checks = _td_scope(report, state, td)
        tees[td.sandbox_id] = session_tee(td.session)
        if td.sandbox_id == runner_sid:
            admitted = all(report.accepted(check) for check in checks)
    report.tee_types = sorted(set(tees.values()))
    try:
        run = verify_export(export, runner_admitted=admitted)
    except EvidenceError as exc:
        report.reasons.append(str(exc))
        return report
    run.disclosure = disclosure
    report.run = run
    report.id = run.run_id
    why = run_failures(run)
    if why:
        report.checks.append(("run", failed("R2", "; ".join(why))))
    else:
        report.checks.append(
            (
                "run",
                passed(
                    "R2",
                    "the runner chain is complete to its signed close; J8 and J11 pass and no rule fails; every trial's class and reward are the runner's or a verified departure",
                ),
            )
        )
    r3 = _r3(state, run)
    report.checks.append(("run", r3))
    report.signed_entries = state.cache.get(SIGNED_ENTRIES)
    report.signed_profiles = state.cache.get(SIGNED_PROFILES)
    if r3.result == PASS:
        report.catalog_sequence = _sequence(r3.detail)
    report.checks.append(("run", _r4(run, tees)))
    if client_nonce is not None:
        report.checks.append(("run", _r5(run, client_nonce)))
    report.checks.append(("run", _r6(run)))
    report.model_attestation = model_recheck(run)
    report.checks.append(("run", _r7(report.model_attestation)))
    if runner_digests is not None:
        report.checks.append(("run", _r8(run, runner_digests)))
    if (run.spec.get("set") or {}).get("harness") == ss.QA_HARNESS:
        from chutes_sandboxes.qa.recheck import recheck_qa

        report.qa = recheck_qa(run.view, qa_pack, records=run.records)
        report.checks.append(("run", _r9(report.qa)))
    if run.billed:
        report.checks.append(("run", _r10(run)))
    if traceme_tasks(run.spec):
        report.checks.append(("run", _r11(run)))
    return report


def _r9(recheck: Any) -> Check:
    """R9 (module docstring) from ``qa.recheck.recheck_qa``'s result."""
    if recheck.result == "pass":
        return passed("R9", recheck.reason)
    if recheck.result == "fail":
        return failed("R9", recheck.reason)
    return unverifiable("R9", recheck.reason)


def _sequence(detail: str) -> int | None:
    words = detail.split()
    try:
        return int(words[words.index("sequence") + 1])
    except (ValueError, IndexError):
        return None


# ------------------------------------------------------------------ the lines behind the verdict


def details(report: VerifyReport, path: Path) -> list[str]:
    """The lines behind the verdict: the run's chains, rules, evidence and trials (0.3.8's lines;
    the API's statements labelled as its own), then every check with its scope and detail."""
    lines: list[str] = []
    if report.export is not None:
        lines.append(
            f"export: {path} sha256 {report.export.sha256}, {len(report.export.members)} members, "
            f"{report.bundle_schema}, bundle environment {report.bundle_environment}"
        )
    run = report.run
    if run is not None:
        lines += _run_details(run, report.signed_entries, report.signed_profiles)
    if report.model_attestation is not None:
        lines += model_details(report.model_attestation)
    if report.qa is not None:
        summary = report.qa.summary or {}
        lines.append(
            f"QA (R9): {report.qa.result}: {report.qa.reason}; run score from the signed grades: "
            f"{summary.get('score_micros')} micros over {summary.get('trials_graded', 0)} trials"
        )
    for sandbox_id, info in sorted(report.tds.items()):
        lines += _boundary_details(sandbox_id, info)
    for scope, check in report.checks:
        carried = "" if check.carried else " (not carried by bundle v1)"
        basis = " (its VM's member evidence)" if check.evaluated_on == "member" else ""
        lines.append(f"{scope} {check.id} {check.result}{carried}{basis}: {check.detail}")
    return lines


def _collateral_dates(dates: Any) -> str:
    if not isinstance(dates, dict):
        return "no dates"
    tcb = dates.get("tcb_info") or {}
    qe = dates.get("qe_identity") or {}
    return (
        f"TCB Info issued {tcb.get('issue_date')}, next update {tcb.get('next_update')}; "
        f"QE Identity issued {qe.get('issue_date')}, next update {qe.get('next_update')}"
    )


def model_details(recheck: Recheck) -> list[str]:
    """``--details``' lines for R7: the result and what was re-checked, the measurement list as
    recorded, each re-checked instance (each check, its TCB status and collateral, its row and
    NVIDIA's verdict on its GPUs, any recorded field that does not recompute) and each chat
    call."""
    from chutes_sandboxes.e2ee import nras

    lines = [f"model attestation (R7): {recheck.result}: {recheck.reason}"]
    listed = recheck.measurements
    if listed:
        lines.append(
            f"model measurement list: {listed.get('url')} as fetched by the runner VM itself at "
            f"{listed.get('fetched_at')}, sha256 {listed.get('sha256')}, {listed.get('bytes')} "
            f"bytes, {listed.get('rows')} rows"
        )
    for item in recheck.instances:
        checks_text = ", ".join(f"{name} {result}" for name, (result, _d) in item.checks.items())
        row = item.measurement or {}
        lines.append(
            f"model instance {item.instance_id} (evidence call {item.evidence_call_id}, verdict "
            f"recorded at {item.at.strftime('%Y-%m-%dT%H:%M:%SZ') if item.at else None}): "
            f"{item.result}; {checks_text}"
        )
        lines.append(
            f"model instance {item.instance_id}: Intel TDX, TCB status {item.tcb_status}, "
            f"collateral document {item.collateral_sha256} ({_collateral_dates(item.collateral)})"
            f"; measurement {row.get('name')!r} version {row.get('version')!r}; "
            f"{item.gpu_count} GPUs"
        )
        if item.gpu is not None:
            # The sentence of the rule the recomputation applied (the one-GPU form's for one
            # Blackwell GPU signing SPT that passed, whose verdict names mode nvle as the 8-GPU
            # rule's does, and whose detail names the shared VM: "shared VM: 1 of 8 GPUs attested").
            sentence = item.gpu_page_text or ""
            lines.append(
                f"model instance {item.instance_id}: {nras.LABEL}: {item.gpu_detail}"
                + (f". {sentence}" if sentence else "")
            )
        for name, (result, detail) in item.checks.items():
            if result != "pass":
                lines.append(f"model instance {item.instance_id}: {name} {result}: {detail}")
        for text in item.mismatches:
            lines.append(f"model instance {item.instance_id}: does not recompute: {text}")
        for text in item.notes:
            lines.append(f"model instance {item.instance_id}: {text}")
    for chat in recheck.chats:
        lines.append(
            f"model chat call {chat.call_id} (trial {chat.trial_id}, {chat.status}): "
            f"{chat.result}: {chat.detail}"
        )
    for result, text in recheck.problems:
        lines.append(f"model attestation: {result}: {text}")
    return lines


def online_lines(online: dict[str, Any]) -> list[str]:
    """The lines ``--online-measurements`` and ``--online-gpu`` print: checks of today's state,
    never of the run's time."""
    lines: list[str] = []
    if online.get("note"):
        lines.append(f"online: {online['note']}")
    listed = online.get("measurements")
    if isinstance(listed, dict):
        if listed.get("error"):
            lines.append(
                f"online (today's list, not proof for the run's time): Chutes' measurement list "
                f"could not be fetched: {listed['error']}"
            )
        for row in listed.get("rows") or []:
            name = (row.get("row") or {}).get("name")
            version = (row.get("row") or {}).get("version")
            lines.append(
                f"online (today's list, not proof for the run's time): measurement {name!r} "
                f"version {version!r}: {row.get('status')}"
            )
    for item in online.get("gpu") or []:
        lines.append(
            f"online (today's NVIDIA answer, not proof for the run's time): instance "
            f"{item.get('instance_id')}: {item.get('result')}: {item.get('detail')}"
        )
    return lines


async def _bounded(response_stream: Any, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in response_stream.aiter_bytes():
        total += len(chunk)
        if total > limit:
            raise ValueError(f"the answer is over {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


async def _fetch(
    client: httpx.AsyncClient, method: str, url: str, *, body: bytes | None, limit: int
) -> tuple[int | None, bytes, str | None]:
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        async with client.stream(method, url, content=body, headers=headers) as response:
            data = await _bounded(response, limit)
            return response.status_code, data, None
    except (httpx.HTTPError, ValueError) as exc:
        return None, b"", f"{type(exc).__name__}: {str(exc)[:200]}"


async def _online(
    recheck: Recheck, *, measurements: bool, gpu: bool, now: dt.datetime
) -> dict[str, Any]:
    from chutes_sandboxes.e2ee import nras
    from chutes_sandboxes.e2ee import recheck as rc
    from chutes_sandboxes.e2ee.measurements import MAX_MEASUREMENTS_BYTES, MeasurementListError

    out: dict[str, Any] = {"at": _iso(now), "measurements": None, "gpu": None}
    async with httpx.AsyncClient(
        transport=default_transport(),
        timeout=httpx.Timeout(ONLINE_TIMEOUT),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        if measurements:
            status, data, error = await _fetch(
                client, "GET", ss.MEASUREMENTS_URL, body=None, limit=MAX_MEASUREMENTS_BYTES
            )
            entry: dict[str, Any] = {"url": ss.MEASUREMENTS_URL, "rows": [], "error": error}
            if error is None and status != 200:
                entry["error"] = f"HTTP {status}"
            elif error is None:
                try:
                    entry["rows"] = rc.online_measurements(data, recheck)
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                except MeasurementListError as exc:
                    entry["error"] = f"today's list is refused: {exc}"
            out["measurements"] = entry
        if gpu:
            asked: list[tuple[Any, int | None, bytes, str | None]] = []
            for item in recheck.instances:
                if item.gpu_request is None:
                    asked.append((item, None, b"", "the run recorded no request to ask again"))
                    continue
                status, data, error = await _fetch(
                    client,
                    "POST",
                    nras.NRAS_ATTEST_URL,
                    body=item.gpu_request,
                    limit=nras.MAX_ANSWER_BYTES,
                )
                asked.append((item, status, data, error))
            keys_status, keys, keys_error = await _fetch(
                client, "GET", nras.NRAS_JWKS_URL, body=None, limit=nras.MAX_KEYS_BYTES
            )
            found = []
            for item, status, data, error in asked:
                verdict = rc.online_gpu(
                    item,
                    status=status,
                    answer=data,
                    keys=keys if keys_status == 200 and keys_error is None else None,
                    now=int(now.timestamp()),
                    error=error,
                )
                found.append(
                    {
                        "instance_id": item.instance_id,
                        "result": verdict.result if verdict is not None else "unavailable",
                        "detail": (
                            verdict.detail
                            if verdict is not None
                            else error or "no recorded request or row"
                        ),
                    }
                )
            out["gpu"] = found
    return out


def online_checks(
    report: VerifyReport, *, measurements: bool, gpu: bool, now: dt.datetime | None = None
) -> dict[str, Any] | None:
    """``--online-measurements`` and ``--online-gpu`` over the report's re-checked instances
    (``model_attestation``): None when neither is asked. Online, through the client's transport
    (``client.set_transport_factory``); they never change the verdict."""
    if not (measurements or gpu):
        return None
    recheck = report.model_attestation
    if recheck is None or not recheck.instances:
        return {"note": "the export has no attested instance to check online"}
    return asyncio.run(
        _online(recheck, measurements=measurements, gpu=gpu, now=now or dt.datetime.now(dt.UTC))
    )


def _boundary_details(sandbox_id: str, info: dict[str, Any]) -> list[str]:
    """A TD's boundary: its label, and for a Shared VM its member, its co-tenants (each with its
    relation, role and slot status) and the shared-VM sentence; a gVisor sandbox's (client
    0.5.0) also its runtime and, above that sentence, the sandbox page's two gVisor sentences."""
    if info["boundary"] is None:
        return []
    lines = [f"TD {sandbox_id}: {td_label(info)}"]
    if info["boundary"] != SHARED_VM:
        return lines
    domain = info.get("trust_domain") or {}
    lines.append(
        f"TD {sandbox_id}: member {info['member_id']}, trust domain {domain.get('id')} "
        f"({domain.get('kind')}" + (f", name {domain['name']}" if domain.get("name") else "") + ")"
    )
    bound = info.get("cotenant_set")
    if bound is not None:
        lines.append(
            f"TD {sandbox_id}: co-tenants up to ledger seq {bound['b']['seq']} "
            f"({bound['b_source']}; slot_open at seq {bound['a']['seq']})"
            + ("" if bound["complete"] else f", not proven whole: {', '.join(bound['incomplete'])}")
        )
    for item in info.get("cotenants") or []:
        lines.append(
            f"TD {sandbox_id}: co-tenant {item['sandbox_id']} ({item['relation']} its life; "
            f"{item['role']}, slot opened at seq {item['open_seq']}, "
            + (
                f"closed at seq {item['close_seq']} {item['status']}"
                if item["close_seq"] is not None
                else "live"
            )
            + f", image {item['image_manifest_digest']})"
        )
    if info.get("container_runtime") == ss.GVISOR_RUNTIME:
        release = info.get("container_runtime_release")
        lines.append(
            f"TD {sandbox_id}: container runtime {container_runtime_fact(GVISOR, release)}"
        )
        lines += [
            f"TD {sandbox_id}: {sentence.format(release=release)}"
            for sentence in GVISOR_VIEW_SENTENCES
        ]
    lines.append(f"TD {sandbox_id}: {escape_sentence(info)}")
    return lines


def run_boundary_details(spec: dict[str, Any]) -> str:
    """The run's signed boundary as ``--details`` states it: its label, the agent
    the spec names, and for a Shared VM run its scope, slot class and whether the caller opted in
    to the grader sharing a VM with the agent (``agent_grader_opt_in``), so an oracle run and an
    opted-in model run read apart."""
    boundary = run_boundary(spec)
    agent = f"agent {spec.get('agent')}"
    if ss.run_spec_shape(spec) not in RUN_SPECS_WITH_BOUNDARY:
        return f"run boundary: {BOUNDARY_LABELS[ISOLATED]} (a run spec before v3); {agent}"
    if boundary.get("mode") != SHARED_VM:
        return f"run boundary: {BOUNDARY_LABELS[ISOLATED]} (signed by the run spec); {agent}"
    opt_in = boundary.get("agent_grader_opt_in")
    signed = f"(agent_grader_opt_in {json.dumps(opt_in)})"
    consent = (
        f"the caller opted in to the grader sharing a VM with the agent {signed}"
        if opt_in is True
        else f"no opt-in for the grader to share a VM with the agent {signed}"
    )
    return (
        f"run boundary: {BOUNDARY_LABELS[SHARED_VM]} per {boundary.get('scope')}, slot class "
        f"{boundary.get('slot_class')} (signed by the run spec); {agent}; {consent}"
    )


def _final_mark(trial: TrialEvidence, finals: dict[str, int]) -> str:
    """The details' mark of an attempt that is not its task's final attempt (shared module
    revision 6): one a later finished attempt supersedes, or one that did not finish (no signed
    result and no run-deadline cut), which counts for nothing."""
    final = finals.get(trial.task_id)
    if final == trial.attempt:
        return ""
    if trial.signed is None and not trial.deadline_cut:
        return "; no signed result: not counted for its task"
    return f"; not its task's final attempt (attempt {final} is)" if final is not None else ""


def _run_details(
    run: VerifiedRun,
    signed_entries: dict[Any, Any] | None = None,
    signed_profiles: dict[Any, Any] | None = None,
) -> list[str]:
    stopped = run.manifest.get("stopped")
    lines = [
        f"run: {run.run_id}, client_nonce {run.spec.get('client_nonce')}"
        + (f", stopped {stopped}" if stopped else "")
        + (f", {billed_text(run)}" if run.billed else ""),
        run_boundary_details(run.spec),
    ]

    def stated(sandbox_id: str) -> str:
        view = run.attestation(sandbox_id) or {}
        result = (view.get("verdict") or {}).get("result")
        return f"the API's attestation verdict {result}, pin set {view.get('pin_set_sha256')}"

    runner = run.view["runner"]
    walk = run.walk
    lines.append(
        f"runner TD {runner['sandbox_id']}: chain {walk.get('state')}, {walk.get('records')} "
        f"records, {len(walk.get('content_failures') or [])} content failures; "
        f"{stated(runner['sandbox_id'])}"
    )
    roles = {
        str(s.get("sandbox_id")): f"{s.get('role')}, trial {t.trial_id}"
        for t in run.trials().values()
        for s in t.sandboxes
    }
    for sandbox_id, check in sorted(run.checks.items()):
        failure = f" ({check['failure']} at seq {check['seq']})" if check.get("failure") else ""
        lines.append(
            f"sandbox TD {sandbox_id} ({roles.get(sandbox_id, 'not in the manifest')}): chain "
            f"{check['state']}{failure}; {stated(sandbox_id)}"
        )
    for sandbox_id in run.view.get("tds_without_transcript") or []:
        lines.append(
            f"sandbox TD {sandbox_id} ({roles.get(sandbox_id, 'not in the manifest')}): no "
            "transcript (the API's statement: its start was never acknowledged)"
        )
    rules = run.report.get("rules") or []
    others = [r for r in rules if r["result"] not in ("pass", "not_applicable")]
    lines.append(
        f"cross-check: state {run.report.get('state')}, {len(rules) - len(others)} rules pass"
        + "".join(
            f"; {r['id']}{' ' + r['trial_id'] if r['trial_id'] else ''} {r['result']}"
            + (
                f" (first {'withheld call' if r['result'] == 'withheld' else 'mismatch'} "
                f"{json.dumps(r['first_mismatch'], sort_keys=True, default=str)})"
                if r.get("first_mismatch")
                else ""
            )
            for r in others
        )
    )
    missing = run.flags.get("missing") or []
    reasons = [str(m.get("reason") if isinstance(m, dict) else m) for m in missing]
    complete = run.flags.get("execution_evidence_complete") is True and not missing
    lines.append(
        f"evidence: {'complete' if complete else 'incomplete'}, missing {len(missing)}"
        + (f" ({_counts(reasons)})" if missing else "")
        + f", input_unverified {len(run.report.get('input_unverified') or [])}, "
        f"allocation_unverified {len(run.report.get('allocation_unverified') or [])}, "
        f"unproven retries {len(run.report.get('unproven_retries') or [])}"
        + (
            f", withheld by rule {run.report['withheld_by_rule']} (a QA export's bodies)"
            if "withheld_by_rule" in run.report
            else ""
        )
    )
    departed = {d.trial_id: d for d in departures(run)}
    online = run_grading_networks(run, signed_entries)
    unanswered = run_grading_unanswered(run, signed_entries)
    for task, entry in run_security_profiles(run, signed_profiles).items():
        reason = f": {entry['reason']}" if entry["reason"] else ""
        lines.append(
            f"task {task}: its agent sandboxes ran in security profile {entry['name']}, "
            f"{SECURITY_PROFILE_WORDS[str(entry['name'])]}{reason}"
        )
    finals = run.final_attempts()
    if run.trial_rerun_rule is not None:
        reruns = sum(1 for t in run.trials().values() if t.attempt > 1)
        lines.append(
            f"in-run re-runs ({run.trial_rerun_rule}): {reruns} re-run attempt(s); J10 holds each "
            "to its task's earlier attempts; a task's final attempt is its highest signed one"
        )
    for trial in run.trials().values():
        label = online.get(trial.trial_id)
        decided = trial.decided
        reward = next(iter(stated_rewards(decided)), None)
        codes = ", ".join(str(c) for c in decided.get("detail_codes") or []) or "none"
        signed = trial.signed or {}
        departure = departed.get(trial.trial_id)
        lines.append(
            f"trial {trial.trial_id}: task {trial.task_id}, attempt {trial.attempt}; the API "
            f"decided {trial.decided_class}"
            + (f", reward {_reward(reward)}" if isinstance(reward, int) else "")
            + f", detail {codes}; the runner signed {signed.get('class')}, reward "
            f"{_reward(trial.reward_micros)}; evidence "
            + ("complete" if trial.complete else "incomplete")
            + ("; cut by the run deadline" if trial.deadline_cut else "")
            + _final_mark(trial, finals)
            + (f"; {DEPARTURE_LABELS[departure.kind]}" if departure else "")
            + (f"; {grading_network_text(label)}" if label else "")
            + _unanswered_mark(unanswered.get(trial.trial_id))
        )
    differ = run.api_flags_differ()
    if differ:
        lines.append(
            f"the API's per-trial statements differ from the evaluation for {', '.join(differ)}; "
            "the more conservative of each is used"
        )
    return lines


# ------------------------------------------------------------------ the command


def read_bounded(path: Path) -> bytes:
    """The export's bytes, never more than the reader's bound: a regular
    file over it is refused before any read; anything else (a pipe, a FIFO such as
    ``<(curl ...)``, a device) reports no size, so it is read until the bound plus one byte and
    refused when that byte arrives. Each read asks for at most ``READ_CHUNK`` bytes, with a
    running total against the bound, so the memory the command takes follows what the export
    holds, never the bound (a single ``read(bound + 1)`` allocates 2 GiB up front)."""
    with open(path, "rb") as handle:
        info = os.fstat(handle.fileno())
        if stat.S_ISREG(info.st_mode) and info.st_size > MAX_EXPORT_BYTES:
            raise NotAnExport("the export is over the reader's bound")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_EXPORT_BYTES:
            chunk = handle.read(min(READ_CHUNK, MAX_EXPORT_BYTES + 1 - total))
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
    raise NotAnExport("the export is over the reader's bound")


def _read_key(path: str) -> bytes:
    with open(path, "rb") as handle:
        data = handle.read(roots.MAX_KEY_FILE + 1)
    if len(data) > roots.MAX_KEY_FILE:
        raise TrustError(f"{path} is not a public key file")
    return data


def trust_from_args(args: argparse.Namespace) -> TrustInputs:
    """The trust the arguments choose (``TrustError`` for an unusable choice)."""
    keyed = bool(args.provenance_key or args.catalog_key or args.receipt_key)
    if args.environment not in roots.ENVIRONMENTS and not keyed:
        raise TrustError(f"unknown environment {args.environment!r} (vms), and no key files")
    return roots.default_trust(args.environment).with_key_files(
        provenance=[_read_key(p) for p in args.provenance_key],
        catalog=[_read_key(p) for p in args.catalog_key],
        release=[_read_key(p) for p in args.receipt_key],
    )


def read_cotenants(path: str) -> frozenset[str]:
    """``--expect-cotenants FILE``: a JSON list of sandbox ids (strings), at most
    ``MAX_COTENANTS_FILE`` bytes. ``ValueError`` for anything else; ``OSError`` for a file that
    cannot be read."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_COTENANTS_FILE + 1)
    if len(data) > MAX_COTENANTS_FILE:
        raise ValueError(f"{path} is over {MAX_COTENANTS_FILE} bytes")
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        raise ValueError(f"{path} is not JSON") from None
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"{path} is not a JSON list of sandbox ids")
    return frozenset(value)


def _error(text: str) -> int:
    print(printable(f"{PROG}: {text}"), file=sys.stderr, flush=True)
    return 2


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    path = Path(args.export)
    at = None
    if args.at is not None:
        at = _time(args.at)
        if at is None:
            return _error(f"--at {args.at!r} is not an RFC 3339 time with a zone")
    try:
        trust = trust_from_args(args)
    except (TrustError, OSError) as exc:
        return _error(
            str(exc) if isinstance(exc, TrustError) else f"{exc.filename}: {exc.strerror}"
        )
    admitted_after = None
    if args.admitted_after is not None:
        admitted_after = _time(args.admitted_after)
        if admitted_after is None:
            return _error(
                f"--admitted-after {args.admitted_after!r} is not an RFC 3339 time with a zone"
            )
    for digest in args.runner_digest:
        if RUNNER_DIGEST.fullmatch(digest) is None:
            return _error(
                f"--runner-digest {digest!r} is not sha256: and 64 lowercase hex digits (an image "
                "manifest digest)"
            )
    expected = None
    if args.expect_cotenants is not None:
        try:
            expected = read_cotenants(args.expect_cotenants)
        except OSError as exc:
            return _error(f"--expect-cotenants: {exc.filename}: {exc.strerror}")
        except ValueError as exc:
            return _error(f"--expect-cotenants: {exc}")
    try:
        owner = openshell_owner_values(args)
    except ValueError as exc:
        return _error(str(exc))
    # The owner's billing disclosure, the file given or the sidecar beside the export.
    disclosure: bytes | None
    try:
        if args.disclosure is not None:
            with open(args.disclosure, "rb") as handle:
                disclosure = handle.read(ev.MAX_DISCLOSURE_BYTES + 1)
        else:
            disclosure = ev.read_disclosure(path)
    except OSError as exc:
        return _error(f"--disclosure: {exc.filename}: {exc.strerror}")
    report: VerifyReport | None = None
    try:
        report = verify_bundle(
            path,
            trust=trust,
            client_nonce=args.client_nonce,
            at=at,
            allow_incomplete=args.allow_incomplete,
            expect_cotenants=expected,
            runner_digests=frozenset(args.runner_digest) if args.runner_digest else None,
            min_release_sequence=args.min_release_sequence,
            admitted_after=admitted_after,
            accept_bundle_v1=args.accept_bundle_v1,
            openshell_values=owner,
            qa_pack=Path(args.qa_pack) if args.qa_pack else None,
            disclosure=disclosure,
        )
        ok, line = report.verified, report.line()
    except OSError as exc:
        return _error(f"{path}: {exc.strerror or exc}")
    except NotAnExport as exc:
        return _error(f"{path}: not an evidence export: {exc}")
    except (MissingExtra, UsageError) as exc:
        return _error(f"{path}: {exc}")
    except MALFORMED as exc:
        ok, line = False, f"not verified: the export is malformed ({type(exc).__name__})"
        report = None
    if report is not None and (args.online_measurements or args.online_gpu):
        try:
            report.online = online_checks(
                report, measurements=args.online_measurements, gpu=args.online_gpu
            )
        except MissingExtra as exc:
            return _error(f"{path}: {exc}")
        except MALFORMED as exc:
            report.online = {"note": f"today's checks failed ({type(exc).__name__})"}
    if args.json and report is not None:
        try:
            print(json.dumps(report.to_json(), indent=2, sort_keys=True, default=str), flush=True)
        except MALFORMED as exc:
            print(printable(f"{line} (no report: {type(exc).__name__})"), flush=True)
        return 0 if ok else 1
    print(printable(line), flush=True)
    if report is not None and report.online is not None:
        for text in online_lines(report.online):
            print(printable(f"  {text}"), flush=True)
    if args.details and report is not None:
        try:
            extra = details(report, path)
        except MALFORMED as exc:
            # The verdict stands; only the lines behind it cannot be listed.
            extra = [f"no details: the export is malformed ({type(exc).__name__})"]
        for text in extra:
            print(printable(f"  {text}"), flush=True)
    if args.openshell and report is not None:
        from chutes_sandboxes import verify_openshell as vo

        for sandbox_id in sorted(report.openshell):
            try:
                view = vo.view_lines(report.openshell[sandbox_id])
            except MALFORMED as exc:
                view = [f"no OpenShell view for {sandbox_id} ({type(exc).__name__})"]
            for text in view:
                print(printable(f"  {text}"), flush=True)
    return 0 if ok else 1


def openshell_owner_values(args: argparse.Namespace) -> Any:
    """OS5's owner values from ``--openshell-values-fd`` (``{"providers": {...}}``) or
    ``--openshell-values-env`` (named variables), or None; ``ValueError`` never names a value."""
    from chutes_sandboxes import verify_openshell as vo

    if args.openshell_values_fd is not None:
        from chutes_sandboxes.openshell import SealRefused, values_from_fd

        try:
            return vo.owner_values({"providers": values_from_fd(args.openshell_values_fd)})
        except SealRefused as exc:
            raise ValueError(f"--openshell-values-fd: {exc.detail}") from None
    if args.openshell_values_env is not None:
        out = {}
        for name in args.openshell_values_env.split(","):
            if re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", name) is None:
                raise ValueError("--openshell-values-env takes variable names only")
            value = os.environ.get(name)
            if not value:
                raise ValueError(f"--openshell-values-env: {name} is not set")
            out[name] = value
        return {"env": out}
    return None


if __name__ == "__main__":
    raise SystemExit(main())
