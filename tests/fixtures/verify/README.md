# Offline verifier vectors

Real evidence for the per-check tests of `python -m chutes_sandboxes.verify`:
`tests/unit/test_verify_trust.py` (D3-D7 for both TEEs, the vTPM checks),
`tests/unit/test_verify_keys.py` (provenance, pin sets) and the tests named below. Everything here
is public: sessions, quotes, reports, certificates, CRLs, endorsements, event logs, a pin set and a
signed provenance document. No private key is stored. The whole-bundle tests use synthetic evidence
instead (`tests/fakes/tee.py`, `tests/fakes/evidence_v2.py`); none of these files is regenerated.

## real_v1_td

One TD of a real bundle v1 export (`kind: run`) of a run on the retired development stack, TD
`e94ff6a3-f56f-4e0f-ace3-9eed14e5b8e6`: its v1 session and signature, serving and issuer
certificates, records, `attestation.json` (the TDX quote), `enrollment.json`, the stored DCAP
collateral (`collateral/collateral.json`, `collateral/documents.json`) and the export's pin set v1
(`pin-set.json`). Copied byte for byte from the export's `tds/<id>/` and `pins/` members.
`tests/unit/test_e2ee_hardware.py` also runs the E2EE instance check I3 (Intel's DCAP) on its quote
and stored collateral.

## provenance

`sandbox-gcp-tdx-1.14.0-r2.provenance.json` and its cosign blob signature `.sig`: the canonical
provenance of the development TDX image release `sandbox-gcp-tdx-1.14.0-r2`, signed with the
retired development stack's provenance key. Copied byte for byte from the release build outputs
(`1.14.0.provenance.json` and `.sig`). The key's public half (file sha256 `20ff3b13…`) is
`DEV_PROVENANCE_PEM` in `tests/unit/test_verify_keys.py`, which checks that the signature verifies
under it and not under the built-in vms provenance key; this package carries no development
key.

## snp, gce, vtpm_logs

Byte copies of sek8s `tests/` at `08af742dae97b90155370c3976bba45db7153517` (chutes-attest's own
vectors; their provenance is in sek8s `tests/assets/snp/README.md` and
`tests/assets/gce/README.md`):

- `snp/`: `assets/snp/` (GCP Milan reports with their GHCB certificate tables, a Genoa report and
  VCEK with AMD KDS's Genoa chain and CRL, and Google's EK/AK intermediate);
- `gce/`: `assets/gce/` (three Google `VMLaunchEndorsement` documents and the GCE TCB root);
- `vtpm_logs/sbon`, `vtpm_logs/sboff`: `fixtures/gcp_vtpm_logs/gcpred-snp-dbg-sbon` and
  `-sboff` (GCE SEV-SNP TCG event logs with Secure Boot on and off, and their PCR values).

Google's firmware binaries (`.fd`) are not committed, so the RTMR0 half of D6 runs on synthetic
firmware only (`tests/fakes/tee.py`).

## gce-floor

`2279d213….binarypb`: Google's `VMLaunchEndorsement` of GCE firmware build `3cf4e1fe…` (changelist
1001116247, SEV-SNP SVN 2, signed 2026-10-16T22:14:59Z), the SEV-SNP build GCE served from the
2026-11-07/08 roll, named by its 4-vCPU object in Google's `gce_tcb_integrity` bucket. The file is
that object's bytes (sha256 `32861e0a…`), as is chutes-api's copy in `tests/assets/gce/`.
`tests/unit/test_verify_firmware_floor.py` uses it as a build the stack's mounted index did not
list, admitted above the firmware floor. It is kept apart from `gce/` (sek8s's three, which
`test_verify_trust.py` reads as a set).

`merged-index.json`: the `chutes.gce-firmware-merged-index.v1` document chutes-api's
`Platform.firmware_index` writes as an export's `firmware/index.json` for: the mounted bundle with
Google's May (53c558fe) and June (a315a017) endorsements, the auto-admitted bundle with
`2279d213….binarypb` (build 3cf4e1fe) and the vms site's policy (`ad58240d…`: SEV-SNP changelist at
least 972529506, TDX 957008435, SVN 2). Written by chutes-api's
`api.sandbox.platform.merged_index_document` over those files; public data only.

## pin-set-v10

The live pin set v10 and its release statements, the bytes the stack serves (`pin-set.json` sha256
`ca247e5c…`, `release-statements.json` `b78fa4e9…`: the staged
`sandbox/config/pin-set.json` and `release-statements.json`, `chutes.sandbox-release-statements.v1`):
the TDX, SEV-SNP and TDX OpenShell releases of images 1.23.0 and 1.23.0-os1, each with its signed
release statement at sequence 10 and its signed provenance. Public: pins, statements and signatures
only. `tests/unit/test_verify_firmware_floor.py` checks they still verify under this client's
built-in vms keys and that the pins' firmware policies admit the builds the stack runs under the
firmware floor.

## openshell

The inputs of the client pin table's OpenShell variant member rows (`data/openshell_releases.json`,
v0.1.10 `member_releases`), from which `tests/unit/test_openshell_pins.py` derives their firmware
entries and registers:

- `gce-firmware-index.json`: the GCE firmware index `1b4710f6…` (`chutes.gce-firmware-index.v1`,
  public: Google's endorsed builds, each build's MRTDs, SVN and CFV) that the stack serves and the
  variant's signed captures read;
- `variant-pin-release.json`: the variant release 1.23.0-os1 as `render_pin_set.py` renders it
  into pin set v10 (`3af47454…`; its `release_id` the render's placeholder, the only value the
  release's own render changes): its
  pin's firmware policy (endorsed, `min_svn`, the RTMR0 templates) and RTMR1-3;
- `gce-firmware-index-1.25.2.json`: the signed GCE firmware index `c2d4fbbf…` of the 1.25.2 and
  1.25.3 releases (`chutes.gce-firmware-index.v1`, public), the index the 1.25.3-os1 image's signed
  provenance's prediction names and its signed captures read. Its five TDX builds are the 1.25.3-os1
  row's.
- `gce-firmware-index-7-builds.json`: the builds of index `c2d4fbbf…` and Google's later build
  `867ee19c…` (`754e6c32…`, `chutes.gce-firmware-index.v1`, public). That build's CFV digest,
  `21d0f53e…`, is the one of the configuration volume in Google's published firmware binary
  (`ovmf_x64_csm/867ee19c….fd` of the `gce_tcb_integrity` bucket, whose sha384 is the build id).
- `730a97ed….binarypb`: Google's `VMLaunchEndorsement` of build `867ee19c…` (changelist 1038478049,
  TDX SVN 2, signed 2026-12-07T23:04:00Z), named by its MRTD in the same bucket; the object's bytes.
- `prediction-1.25.3-os1.json`: the measurement prediction of the 1.25.3-os1 variant image, byte for
  byte (`2d8b8201…`, `chutes.gcp-measurement-prediction.v1`): RTMR1-3 and the three RTMR0 templates
  with their values on the reference build. The trust pin below gives the same registers.
- `prediction-1.25.6-os1.json`: the measurement prediction of the 1.25.6-os1 variant image, byte for
  byte (`b50ef067…`), made with the seven-build index `754e6c32…`.
- `trust-pins-1.25.3-os1.yaml`: the trust pin of the 1.25.3-os1 variant image, byte for byte
  (`f90c13f6…`). Its one row, `1.25.3-os1-tdx-4vcpu`, gives the measurement name, the reference
  MRTD, RTMR1, RTMR2 and the runtime RTMR3, and the firmware policy with its three RTMR0
  templates. Those values equal the image's signed provenance and its three signed captures.

## sessions_v3.json

Extracted from sek8s `tests/fixtures/sandbox_session_v3.json` at `08af742d` (sha256
`e6ea8e0f…`, recorded in the file's `source`): the console sessions `console_tdx` and
`console_sev-snp` with the transcripts `valid_processes_killed_at_the_close` and
`valid_process_stopped` (session, signature, serving certificate, quote nonce and records). The
whole-bundle tests bind synthetic quotes to them.

## sha256

```
9319e8098b1553040ca25889825037c168d3cc413912dfc243dcf7b6f73b173b  gce/0e017d2fba7c4964575fdd8c770061abf07f0753148d030f94e969a2d1fa5a5747ba0ced9174f2d44b5f6663fa2de00f.binarypb
0fd1fd5ab5bcafa793884e25d23ed4f76777c4e8d8e5973c28e6dcc1e99a3051  gce/2d24cf9624ee36449e50c6c84042540b05898f6559f02741b7b354e0cc2ed18d108352ade7dfc4cecce4fa974e51c773.binarypb
e876bc6978bf4f3da445f98a0a82363c8c0bae5a1fc033c6df65846a6cb0f18c  gce/GCE-cc-tcb-root_1.crt
32861e0af774d1787859f9739f012f93fdc5834892bb939bcba00826efdbcb04  gce-floor/2279d213af547f03377a189d6e0c949eef1c2d1796eb276f2f75d3cbd97979a97d3884e01d9596b1c9303528c0de9f3b.binarypb
a0ecbcbba92c7550cd9a1a0767fecc875c923777474a2ae44208e7d81686549b  gce-floor/merged-index.json
9bb40f84dd373261baba826c05a3fa2f3f88471f713bdebb2f537764d1c96471  gce/c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5.binarypb
4bc7810e554d0cc542d459590ddc98c1cb6e1baa270c7529f70b0097d259b207  openshell/730a97edae7d9192d70571e239f3b05a836243ab7b7e7c7fc4b8013518b4abd1651ef8b9908c2f5bb9ab6a226541e56c.binarypb
754e6c321210b1d3e0c039017ec42fee284ca4e4b77c39930c752cf89c8159ae  openshell/gce-firmware-index-7-builds.json
1b4710f64d547ae66a3295c3b4814b605fb20e642ffd54bc5712e26026037cbb  openshell/gce-firmware-index.json
c2d4fbbf0cace4a1fcbcf66bd5ebd1b9ad8661f72709a60d73094726fc516a5c  openshell/gce-firmware-index-1.25.2.json
2d8b82018cf8ac9b59e9d638bc01125120802e4853c110690ad1318dcae4dbbf  openshell/prediction-1.25.3-os1.json
b50ef06725cffd7bd2276db317f52367fb3db60bce08eacf5bf49f915486f392  openshell/prediction-1.25.6-os1.json
f90c13f6aa855fd2d1f5255b881d3ad0c68c358432fef25c81f60768192b0750  openshell/trust-pins-1.25.3-os1.yaml
3af47454457b0f10dee9ec38f41fb3464f88fce89ac9537656b59a36b5497e53  openshell/variant-pin-release.json
ca247e5cafa7f64c3c4cfece8386de92eced712bdfc8294e581e324d12346867  pin-set-v10/pin-set.json
b78fa4e9f623dd379a0a474d19128e4596cee7eaa372247d9cb5067959c09607  pin-set-v10/release-statements.json
41254600a52c260346601672ddb057efd4b8c4d47e3892ca533b2e310c42add9  provenance/sandbox-gcp-tdx-1.14.0-r2.provenance.json
d80d759c50899a58b0ea9a7e9be5a8b7dbd9a44b27083f05ce19b6b474423c07  provenance/sandbox-gcp-tdx-1.14.0-r2.provenance.json.sig
b7f6333280ab5ae59ad1756e93689904e213d1eff082063289eb6cdee6eca7c8  real_v1_td/attestation.json
3e498e40ef713c88bebad5535ce19a356eb9722f3c58fe7b62af9311679f3ef8  real_v1_td/collateral/collateral.json
6af370d12c5b4fb353f03d1c4e3590a65c525a3b85bb5a29ee80fd67a3047de8  real_v1_td/collateral/documents.json
10cd814da1a8ae82725716aa848514aa06d43a1859c77832ad34aa2d33e4216e  real_v1_td/enrollment.json
b9b4098ac1f57370c6ed75199793fa2bf8c849d2d2e9339957a854edf3c19d2c  real_v1_td/issuer.crt
63325a82d0789f5a1e4e1d76063cb1aed4b1a60746d71a6fdd5326da4c4efa17  real_v1_td/pin-set.json
2656a47763c18c802d476a06e189e58db5cd3220f88c0f38511361048acc4464  real_v1_td/records.jsonl
f56c0b52813c94125be0471dfe9e6202a84c10185bbb7fd2963f25e82fdf48d6  real_v1_td/serving.crt
79eda4ef7b8a891685f5a2984faf1d6ad853224e6b91052db7604773f85f91c2  real_v1_td/session.json
0e9fb4b2f72a3f1295481954c185794568d4edc0a29b4bc4cb29273e19863475  real_v1_td/session.sig
17708a228207d95b4e82a404af2abe876d422964732b79635e1427482517ea5a  sessions_v3.json
3dfb1343bbea9d842163d6a1d15d5d6309a0353d0570f2febc93bb89c4955689  snp/gcp-ak-intermediate.pem
4094a779c9531a3942a938ffb96dfe1a86c26dfbf81fee0a81e99059ec143447  snp/gcp-aux-20261003.bin
6b1583ef23d002cfe9cf8f3d49a7323dc104b52bda9dff0b54a0591d8990c6cc  snp/gcp-aux.bin
5ceb76821c2538aaf6de2bd638f1efa9e610b968e8813f7300d87bc63d9c87d0  snp/gcp-report-20261003.bin
fd111efa7e06832b94bd7414fdb400ebb4030751fbe66363278437d349e19bd6  snp/gcp-report.bin
e6ecc853fa56d3170a624d40851f98a1036f974b50204ea69e6aec91d777aca3  snp/kds-genoa/cert_chain.pem
f242adeb201bd20fc6bf2cd5b77646619ac4a55983e53bbe34a29ae58ba0cc16  snp/kds-genoa/crl.der
b5432ff1b0460a0e0efe67a0997c903cd615dc066bbe4f19e6d49deede400005  snp/report.bin
4bd5caccb2b793fbfc3c6fcd05ba171e2a2221ab423d5a439bd07171f54629d6  snp/vcek.der
064d14bd008ceda1354bbf7092569e186b45e7fbeaff411988954aac3f177aec  vtpm_logs/sboff/pcr256.json
044fef1889f570c66fd8e5b8186b8054fd3e4da77a3d3a3945e7d35de9250c0f  vtpm_logs/sboff/tpmlog.bin
5b710b4d020f55b3c650ee2f324da97e275a0fab163dacc1d1ee3c73288c3b24  vtpm_logs/sbon/pcr256.json
1062a70018bcfb6446bc20269d8731e1cf09e242df7b4436ac8c64e110d7a915  vtpm_logs/sbon/tpmlog.bin
```
