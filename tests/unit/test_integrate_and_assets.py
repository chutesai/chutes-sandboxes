"""INTEGRATE.md's scope and texts, the other documents' claims and the site artifacts."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_site_artifacts as bsa  # noqa: E402
import check_repo  # noqa: E402

INTEGRATE = REPO_ROOT / "docs/INTEGRATE.md"
EVIDENCE = REPO_ROOT / "docs/EVIDENCE.md"
OPENSHELL = REPO_ROOT / "docs/OPENSHELL.md"


# -------------------------------------------------------------- INTEGRATE.md scope and status


def test_integrate_passes_scope_check() -> None:
    """Every "every allowed connection" in INTEGRATE.md is scoped, and step 1 comes first."""
    assert check_repo.check_integrate_scope(INTEGRATE) == []
    assert check_repo.main(["--only", "scope"]) == 0


def test_sections_in_order_without_status_lines() -> None:
    text = INTEGRATE.read_text()
    titles = re.findall(r"^## (\d+)\. (.+)$", text, flags=re.MULTILINE)
    assert [int(n) for n, _ in titles] == list(range(1, 19))
    assert titles[0][1].lower().startswith("step 1")
    assert [t for _, t in titles][1:] == [
        "Install",
        "verifiers",
        "Harbor",
        "Variables",
        "Differences from Docker",
        "Grading wording",
        "Verification",
        "What a hosted run proves (attested runner)",
        "Custody facts",
        "Bring your own image",
        "Choosing a TEE",
        "Trust boundary",
        "The OpenShell sandbox variant",
        "Batches (whole-benchmark runs)",
        "QA runs",
        "Billing",
        "Installed-CLI root mode",
    ]
    assert not re.search(r"^(Status|Evidence): ", text, re.MULTILINE)


def test_scope_check_fails_on_unscoped_phrase(tmp_path: Path) -> None:
    bad = tmp_path / "INTEGRATE.md"
    bad.write_text(INTEGRATE.read_text() + "\nWe record every allowed connection.\n")
    assert check_repo.check_integrate_scope(bad)
    wrong_first = tmp_path / "y.md"
    wrong_first.write_text("## 1. Install\n\nbody\n")
    assert any("step 1" in p for p in check_repo.check_integrate_scope(wrong_first))


def test_integrate_names_required_items() -> None:
    text = INTEGRATE.read_text()
    for needle in (
        "ChutesScoredFailure",
        "ChutesPlatformFault",
        "CHUTES_SANDBOX_URL",
        "CHUTES_SANDBOX_TOKEN",
        "CHUTES_SANDBOX_EGRESS",
        "CHUTES_SANDBOX_ENV_ALLOW",
        "grading_exec_timeout_sec",
        "lifetime_seconds",
        "--environment-build-timeout-multiplier",
        "always refused",
        "graded in the agent's sandbox",
        "patch graded in a clean grader TD by the benchmark's own evaluation",
        "-e chutes_sandboxes.harbor:ChutesEnvironment",
        "teardown",
        # the capacity wait, the platform endpoints and the catalog sets
        "CHUTES_SANDBOX_CAPACITY_WAIT",
        "CHUTES_SANDBOX_PLATFORM_ENDPOINTS",
        "set_capacity_wait",
        "set_platform_endpoints",
        "--ek catalog_set=",
        "--ek capacity_wait_seconds=",
        "task_not_listed",
        "image_build_required",
        "image_ambiguous",
        "upstream_reference",
        # `-n 2` above the warm count; the `-n 2` run is in the record.
        "so `-n` above the warm count is fine",
        "--max-retries",
        "at least 1,800 s",
        "uv pip install",
        UPLOADS_TEXT,
        # The model check, its key variables and the skip.
        "`python -m chutes_sandboxes.models check <model>`",
        "`CHUTES_API_KEY`, else `OPENAI_API_KEY`",
        "`--no-call` skips this check",
        "The command has run against Chutes' live service",
    ):
        assert needle in " ".join(text.split()), needle


def test_section_3_states_the_supported_concurrency() -> None:
    """Capacity on demand up to the stack's maximum, the free warm sandboxes from whoami, a create
    past them waiting for a new sandbox's boot within the capacity wait, the account's 16 sandboxes,
    the queueing at the runtime's start and the pre-start refusal past the wait."""
    section = " ".join(_sections()[3].split())
    for needle in (
        "Capacity is on demand, up to the stack's maximum:",
        "capacity.sandbox_role_max",
        "69 on 2026-10-18",
        "capacity.sandbox_role_free",
        "GET /v1/auth/whoami",
        "about 2.5 to 3.5 minutes to boot, within the capacity wait",
        "An account runs up to 16 sandboxes at a time, and a create past them waits for one to end.",
        "the runtime's `start` queues",
        "pre-start `ChutesPlatformFault` with the last refusal's code",
    ):
        assert needle in section, needle
    for old in ("6 sandbox slots", "8 to 12", "more than it can start", "free sandbox slots"):
        assert old not in section, old


# ---------------------------------------------------------------- section states and their evidence

# The uploads text, word for word: the vms site's limit, the sandbox stack's edge (listener 7443,
# 30 MiB) under the site's backend (32 MiB); from client 0.5.1 every upload is within it, a larger
# archive as tar parts.
UPLOADS_TEXT = (
    "a request body is at most 30 MiB (31,457,280 B); a larger body is refused before it reaches"
    " the sandbox. The client keeps every upload within it. `ChutesRuntime.write`, Harbor's"
    " `upload_file` and `SandboxClient.put_file` (section 3) send one archive of at most 30 MiB,"
    " and the parts of an image upload (section 11) are at most 30 MiB. Harbor's `upload_dir` and"
    " `SandboxClient.put_tar` send an archive larger than 30 MiB as tar parts"
    " (`SandboxClient.put_tar_parts` returns every part's answer). A single file over 30 MiB"
    " compressed is refused with `payload_too_large` before any request, and so is a"
    " `SandboxClient.file_put` body over 30 MiB."
)
# The earlier texts: the old site's limits, the 64 MiB - 2,048 B plain write and 32 MiB parts.
OLD_TRANSFER_TEXTS = (
    "64 MiB − 1 B pass through the site",
    "chunked bodies may still fail with 1102",
    "exactly 64 MiB is refused until the next sandbox image",
    "A plain body carries up to 64 MiB − 2,048 B",
    "parts of 32 MiB",
    "sends a directory as one gzip archive without a local check",
)


def _sections() -> dict[int, str]:
    parts = re.split(r"^## ", INTEGRATE.read_text(), flags=re.MULTILINE)[1:]
    return {int(part.split(".", 1)[0]): part for part in parts}


def test_section_5_carries_the_uploads_text() -> None:
    """Section 5 carries the uploads text (the vms site's limit) word for word, and none of the
    older texts is left."""
    variables = " ".join(_sections()[5].split())
    assert UPLOADS_TEXT in variables
    old_texts = ("may end in Cloudflare error 1102", "keep transfers small", "minus 1 byte")
    for old in old_texts + OLD_TRANSFER_TEXTS:
        assert old not in " ".join(INTEGRATE.read_text().split()), old


def test_the_documented_body_limit_is_the_clients() -> None:
    """The site passes a request body of at most 30 MiB (the sandbox stack's edge, listener 7443,
    ``client_max_body_size 31457280``, under the site backend's 32 MiB). INTEGRATE.md states that
    limit (its exact bytes once, in section 5), and every number it gives for it is the client's:
    the upload body cap, the image part bound (never above the cap) and the largest plain write at a
    short file name."""
    from chutes_sandboxes import archives, client

    text = _flat(INTEGRATE.read_text())
    mib = 1024 * 1024
    ((cap_mib, cap_bytes),) = re.findall(r"request body is at most (\d+) MiB \(([\d,]+) B\)", text)
    documented = int(cap_bytes.replace(",", ""))
    assert documented == int(cap_mib) * mib == archives.UPLOAD_BODY_MAX_BYTES == 31_457_280
    (part_mib,) = re.findall(r"parts of the size the upload session names, at most (\d+) MiB", text)
    assert int(part_mib) * mib == client.PART_BYTES <= documented
    (write_mib,) = re.findall(r"The body sent is at most (\d+) MiB, the site's limit", text)
    assert int(write_mib) * mib == documented
    ((plain_mib, plain_less),) = re.findall(
        r"a plain body carries up to (\d+) MiB − ([\d,]+) B of file data for a short file name",
        text,
    )
    plain = int(plain_mib) * mib - int(plain_less.replace(",", ""))
    path = "/workspace/db.sqlite"
    assert archives.archive_size(path, plain) <= documented < archives.archive_size(path, plain + 1)
    _directory, body = archives.write_archive(path, bytes(plain))
    assert body[:2] != b"\x1f\x8b" and len(body) <= documented
    _directory, body = archives.write_archive(path, bytes(plain + 1))
    assert body[:2] == b"\x1f\x8b" and len(body) <= documented


# The quickstart's steps, in order: each step's bold lead, what it must name, and the numbered
# sections it links to.
QUICKSTART_STEPS = (
    ("Install the package", ("`chutes-sandboxes login`", "`CHUTES_SANDBOX_TOKEN`"), [2, 5]),
    (
        "Your harness's sandboxes.",
        (
            "`-e chutes_sandboxes.harbor:ChutesEnvironment`",
            "`chutes_sandboxes.verifiers.ChutesBackend`",
        ),
        [3, 4],
    ),
    (
        "Run, and read the outcome types.",
        ("`ChutesPlatformFault`", "`ChutesScoredFailure`", "never retry it", "600 s"),
        [1, 3],
    ),
)


def _slug(title: str) -> str:
    """The heading anchor GitHub and the site's Markdown (github-slugger) give an ASCII title."""
    return re.sub(r"[^\w\- ]", "", title.strip().lower()).replace(" ", "-")


def test_the_quickstarts_steps_link_to_the_sections_that_detail_them() -> None:
    """The quickstart stands before section 1, and every in-page link of the guide names a section
    that exists."""
    text = INTEGRATE.read_text()
    preamble = text.split("\n## ", 1)[0]
    assert "\n### Quickstart\n" in preamble
    quickstart = preamble.split("\n### Quickstart\n", 1)[1]
    steps = re.findall(r"^(\d)\. (.*?)(?=^\d\. |\Z)", quickstart, flags=re.M | re.S)
    assert [int(n) for n, _ in steps] == [1, 2, 3]
    sections = {_slug(t): int(t.split(".", 1)[0]) for t in re.findall(r"^## (.+)$", text, re.M)}
    links = re.findall(r"\]\(#([^)\s]+)\)", text)
    assert links and set(links) <= set(sections), sorted(set(links) - set(sections))
    for (_, body), (lead, needles, linked) in zip(steps, QUICKSTART_STEPS, strict=True):
        body = " ".join(body.split())
        assert body.startswith(f"**{lead}"), body
        for needle in needles:
            assert needle in body, (lead, needle)
        assert sorted({sections[link] for link in re.findall(r"\]\(#([^)\s]+)\)", body)}) == (
            linked
        ), lead


def test_section_5_names_the_upload_paths_and_no_band_defect() -> None:
    """Section 5: every image has the sandbox's own file upload fix, so INTEGRATE.md names no band
    defect and keeps the upload paths."""
    variables = " ".join(_sections()[5].split())
    for needle in (
        "send a one-member archive through `PUT /v1/sandboxes/{id}/tar`, with the caps and"
        " refusals of section 3",
        "The hosted SWE patch transfer's grader upload uses the sandbox's file upload"
        " (`SandboxClient.file_put`, `PUT /v1/sandboxes/{id}/files`), because the hosted evidence"
        " binds it as one.",
        "Hosted Harbor's other uploads use the archive path.",
    ):
        assert needle in variables, needle
    for old in (
        "stays affected until the next sandbox image",
        "29 KiB up fail with",
        "avoid this",
        "band defect",
        "Sandbox image r3",
    ):
        assert old not in " ".join(INTEGRATE.read_text().split()), old


# Section 6's list: the sandbox runtime's "Differences from Docker" list (its
# docs/sandbox-class.md) of the 1.21.0 image line on, as this package shows it, without the
# egress record's bullet below. This copy leaves out the runtime list's references to its
# measurement records, shortens the bullet "Core dumps" as the vms site's docs have it, says that a
# benchmark task's signed entry may name a security profile (section 7), and shows the one inline
# code span that names exec as plain text: the site's snippet grammar refuses any code unit naming
# exec.
DIFFERENCES_SHA256 = "25c4b2692fa3275e913aacf34f147a14535da73099a41d2ef90b7b43f45638c0"
EXEC_TEXT = "As with docker exec, a process"
# The texts this copy shows in place of the runtime list's.
SHOWN_TEXTS = (
    "(measured with podman 5.7)",
    "survives the kill;\n  it stays",
    "under which a capable nested\n  namespace was measured for uid 0 and uid 1000 without the"
    " sysctl;\n  podman",
    "- Core dumps: `RLIMIT_CORE` is soft 0 and hard unlimited, so `ulimit -c unlimited` succeeds."
    " No\n"
    "  core file is ever written, at any limit, and `ptrace` is denied, so neither a core file"
    " nor gdb\n"
    "  is available for crash analysis.\n",
)


# Client 0.5.0: the egress record's bullet, word for word, which is not in the runtime's
# docs/sandbox-class.md list (sek8s states it in the broker's docstring and sandboxd's API.md);
# taken out by its exact text before the comparison. Its first two sentences are shortened as the
# vms site's docs have them.
EGRESS_END_BULLET = (
    "- A connection's `egress_end` is recorded up to 120 s after its last byte, once buffered data is\n"
    "  delivered; a side that does not read it in that time is reset and the end recorded as `error`.\n"
    "  A connection still draining when the phase advances, the sandbox closes or egress is fenced is\n"
    "  cut and recorded `cut`, like any open connection.\n"
)
EGRESS_END_SENTENCES = (
    "A connection's `egress_end` is recorded up to 120 s after its last byte, once buffered data is "
    "delivered; a side that does not read it in that time is reset and the end recorded as "
    "`error`. A connection still draining when the phase advances, the sandbox closes or egress is "
    "fenced is cut and recorded `cut`, like any open connection."
)


def test_section_6_is_the_runtimes_differences_list() -> None:
    import hashlib

    body = _sections()[6]
    assert body.count(EGRESS_END_BULLET) == 1
    assert EGRESS_END_SENTENCES in _flat(body)
    body = body.replace(EGRESS_END_BULLET, "")
    bullets = body[body.index("\n- ") + 1 :]
    assert bullets.count(EXEC_TEXT) == 1 and "`docker exec`" not in bullets
    for shown in SHOWN_TEXTS:
        assert bullets.count(shown) == 1, shown
    assert hashlib.sha256(bullets.rstrip("\n").encode() + b"\n").hexdigest() == DIFFERENCES_SHA256


def test_the_install_snippets_keep_the_password_out_of_argv() -> None:
    """The install from GitHub comes first. For the site's wheel, the check and the install are one
    block, and pip runs only when the check passes (as the site's own snippet). No block names a
    credential or downloads with one: the site serves the wheels to a signed-in session only."""
    blocks = re.findall(r"```sh\n(.*?)```", _sections()[2], flags=re.DOTALL)
    source, install, extra_source, extra = blocks
    assert source.splitlines() == [
        "uv venv --python 3.12 && . .venv/bin/activate",
        f"uv pip install git+{SOURCE}",
        "chutes-sandboxes login",
    ]
    assert extra_source == f"uv pip install 'chutes-sandboxes[verify] @ git+{SOURCE}'\n"
    check, pip = install.splitlines()
    assert "sha256sum -c" in check and check.endswith(" &&")
    assert pip.strip().startswith("uv pip install ")
    assert not [block for block in blocks if "CHUTES_SANDBOX_TOKEN" in block or "curl" in block]
    # The verify extra installs with the chutes-attest wheel the site serves beside the client, after
    # its own sha256 check.
    check, pip, attest = extra.splitlines()
    assert "sha256sum -c" in check and check.endswith(" &&")
    assert "chutes_attest-0.8.5-py3-none-any.whl" in check
    assert pip.strip() == "uv pip install './chutes_sandboxes-0.9.0-py3-none-any.whl[verify]' \\"
    assert attest.strip() == "./chutes_attest-0.8.5-py3-none-any.whl"
    assert "CHUTES_SANDBOX_TOKEN" not in extra


# The import job's error codes.
BYOI_JOB_ERRORS = (
    "unsupported_archive",
    "platform_not_amd64",
    "too_large",
    "digest_mismatch",
    "registry_not_supported",
    "reference_not_found",
    "quota_exceeded",
    "timeout",
    "push_failed",
)


def test_the_bring_your_own_image_section_states_the_example_and_the_limits() -> None:
    """A short plain section with the minimal example (build; save as an OCI layout; upload; run a
    command from the reference) and the limits stated plainly; and in
    words what is tested live (both upload recipes, Docker Hub imports and the isolation between two
    accounts)."""
    section = _flat(_sections()[11])
    for needle in (
        "`sandbox/<repository>@sha256:<digest>`",
        "`chutes-sandboxes run`, `Sandbox(...)`, Harbor's `--ek image=<reference>` or `image` in"
        " verifiers",
        "The image is private to your account",
        "the measured VM, its pins and its attestation do not change",
        "Uploads made by both commands below and imports from Docker Hub are tested live, and so"
        " is the isolation between two accounts.",
        # The format is the OCI image layout, Docker's two compatibility files
        # are tolerated, and only the two recipes the deploy's live check exercises are named.
        "**Upload** an OCI image-layout archive: the regular files `oci-layout`, `index.json` and"
        " `blobs/sha256/<hex>`",
        "Docker's two compatibility files, `manifest.json` and `repositories`, are tolerated",
        "`docker buildx build --platform linux/amd64 --output type=oci,dest=<file> .` or"
        " `docker save` (Docker 25 or later)",
        "The older docker-archive format is refused, with a message naming the accepted format",
        "Docker Hub or GHCR",
        "`chutes-sandboxes images upload <archive>`",
        "`chutes-sandboxes images import <reference>`",
        "prints the reference on standard output",
        "`status <job id>`, `list` and `delete <import id>`",
        "`upload_image`, `import_image`, `image_job`, `wait_image`, `list_images` and"
        " `delete_image`",
        "in one session, in parts of the size the upload session names, at most 30 MiB (the"
        " site's limit, section 5)",
        "(`--resume <upload id>`), which sends only the parts the session has not received",
        "linux/amd64 only",
        "At most 4 GiB compressed and 8 GiB uncompressed per image",
        "an image configuration of at most 1 MiB",
        "30 minutes per import",
        "2 imports at a time and 20 images per account",
        "deleted 24 hours after it opens, or when its import ends",
        "a sandbox already running from it keeps its copy",
        "No Dockerfile builds, private registries or sharing between accounts",
        "never added to hosted scored sets",
        "`allow=[]` for none, and nothing defaults to `*`",
    ):
        assert needle in section, needle
    for code in BYOI_JOB_ERRORS:
        assert f"`{code}`" in section, code
    for unexercised in ("podman", "skopeo", "oci-archive"):
        assert unexercised not in section, unexercised
    (steps,) = re.findall(r"```sh\n(.*?)```", _sections()[11], flags=re.DOTALL)
    build, save, upload, run = steps.splitlines()
    assert build.startswith("docker build --platform linux/amd64 ")
    assert save.startswith("docker save -o my-tools.tar my-tools  # Docker 25 or later")
    assert "docker buildx build --platform linux/amd64 --output type=oci," in save
    assert upload == "REFERENCE=$(chutes-sandboxes images upload my-tools.tar)"
    assert run == 'chutes-sandboxes run "$REFERENCE" -- my-tool --version'


def test_no_section_orders_operations_across_sandboxes() -> None:
    """The order claims are the hosted run section's (within each sandbox; across TDs only the
    patch digest binds); no other section states one."""
    text = " ".join(INTEGRATE.read_text().split()).lower()
    for phrase in ("causal order", "happens before", "happened before", "across sandboxes"):
        assert phrase not in text, phrase


# ----------------------------------------------------------- claim texts, custody, EVIDENCE.md

NOTICES = REPO_ROOT / "THIRD_PARTY_NOTICES"


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_the_hosted_run_section_states_its_claims() -> None:
    """The hosted run section's claims and the direct-use label."""
    body = _flat(_sections()[9])
    for sentence in (
        "An attempt 2 whose first attempt holds a create whose absence rests only on the API's "
        "answer is also listed in `crosscheck.unproven_retries`, and that create is in "
        "`crosscheck.allocation_unverified`.",
        # The deadline text with ``deadline {source, elapsed_seconds}`` written outside a code span:
        # the site's snippet grammar refuses a span naming ``source`` (a shell builtin).
        "A deadline cut counts only with the runner's signed `run_deadline` record (the "
        "manifest's `deadline`: the signal's source and `elapsed_seconds`).",
        "that a TD with no transcript never started; that the secret scans find a secret in an "
        "arbitrary encoding; that the API created no TD beyond those it lists (an absence "
        "resting only on its answer is `allocation_unverified`).",
        "A trial cut by the run deadline is `platform_fault` with detail `run_deadline` and is "
        "not scored",
        "Across TDs, patch transfer is bound by the patch digest, not by a proven order between "
        "TDs.",
        # The site's direct-use label.
        "You ran this sandbox directly. Its attestation covers the sandbox, not the commands sent "
        "to it.",
        "`GET /v1/runs/{id}/evidence` exports a secret-free bundle so that it can be repeated "
        "independently; see `docs/EVIDENCE.md`.",
        "Code and pins are identified by digest. The 1.25.6 guest images are built from public "
        "sources: chutesai/chutes-vm-images at e74027d6, whose sandbox runtime submodule is "
        "chutesai/chutes-sandbox-runtime at 61b747a1.",
    ):
        assert sentence in body, sentence


def test_no_text_claims_public_verification_today() -> None:
    """The wording rule: never "anyone can verify from public sources today"."""
    for path in (INTEGRATE, EVIDENCE):
        assert "anyone can verify from public sources today" not in _flat(path.read_text()).lower()
    assert (
        "identified code and exportable evidence: the runner and guest images, their source "
        "commits and the pins are named by digest. The guest images' sources are public"
        in _flat(EVIDENCE.read_text())
    )


def test_the_checking_procedure_states_its_steps_and_rules() -> None:
    """EVIDENCE.md's checking procedure with its steps 3, 4 and 5, J1-J11, and the per-trial flags
    and missing reasons."""
    text = _flat(EVIDENCE.read_text())
    for sentence in (
        "A create whose absence rests only on the API's answer (`allocation_unverified`, listed "
        "in `missing`) leaves the bundle incomplete, and an attempt 2 that depends on it is "
        "`unproven`.",
        'If the manifest says `stopped: "deadline"`, the runner chain must hold one signed '
        "`run_deadline` record whose signal source and `elapsed_seconds` equal the manifest's "
        "`deadline`; check J8:",
        "for `runner_clock` `elapsed_seconds ≥ limits.run_deadline_seconds + 60`.",
        "A cut trial without that record is decided by the pinned rules, never as a deadline cut.",
        "Run J1–J11 with the published `crosscheck` function and its inputs",
        "J11: every run-owned sandbox whose session names the run is the runner TD, named by one "
        "trial's disposition record, or unused with no operations.",
        "it has no `input_unverified` upload and no `allocation_unverified` create class;",
        "allocation_unverified [call_id], deadline_cut",
        "`collateral_not_captured`, `response_withheld` and `runner_chain_incomplete`",
        "It does not find a secret in another encoding",
    ):
        assert sentence in text, sentence
    assert "J1–J10" not in text and "J1-J10" not in text
    steps = re.findall(r"^(\d)\. ", EVIDENCE.read_text().split("## 5. Checking procedure")[1], re.M)
    # Client 0.4.5 adds step 8: a Chutes TEE model run's attested model calls (J13, R7).
    assert steps == [str(n) for n in range(1, 9)]


def test_custody_facts_state_where_keys_go() -> None:
    """Keys enter only the verified runner TD, sealed; confidentiality rests on sandbox-api and its
    host; the earlier sentences ("No key enters a TD", runner-side events) are gone."""
    body = _flat(_sections()[10])
    for needle in (
        "enter only the run's verified runner TD, sealed to it by sandbox-api, and never a "
        "sandbox or grader TD. This rests on sandbox-api's custody and on the host sandbox-api "
        "runs on.",
        "sandbox-api keeps only its sha256",
        "Sealing protects delivery after sandbox-api; it does not hide a credential from "
        "sandbox-api or its host.",
        "never contain a plaintext model credential, the runner credential, an authentication "
        "header, or the hash of a secret value",
        "The full holder table is the platform's credential custody table.",
    ):
        assert needle in body, needle
    assert "No key enters a TD" not in body and "not TD-signed" not in body
    # The cutover's history (the retired static runner token) is gone.
    assert "static runner token" not in body


def test_custody_facts_carry_the_openshell_variants() -> None:
    """Section 10 carries the custody wording for user provider credentials with the
    response caveat, the key-release key, the relay token and the relay's TLS key paragraph."""
    body = _flat(_sections()[10])
    for needle in (
        "are sealed by your client to the variant TD; held by sandboxd briefly, then by the "
        "TD-local OpenShell gateway and supervisor; never by the workload, sandbox-api or a "
        "record.",
        "only through endpoints the policy allowed, while OpenShell's enforcement holds, and "
        "never beyond the fence while the gateway holds.",
        "OpenShell does not scrub responses: a service that echoes a credential returns it to "
        "the agent.",
        "never on a host-visible disk",
        "**A variant sandbox's key-release key** is generated by sandboxd inside the TD at start",
        "It is not a model key: model keys stay in the runner TD's model gate, never in a sandbox "
        "TD, variant or not.",
        # The run's relay root replaces the boot key's relay certificate.
        "the runner TD's guest agent makes a relay root in TD memory: a P-256 certificate "
        "authority that can sign certificates for the relay name only (a name constraint), with no "
        "authority below it, valid from the runner session's start to no later than its end.",
        "The runner's signed session names the root (its certificate and its SPKI), so the boot "
        "key's signature over the session binds it; the boot key itself signs only the serving "
        "certificate and the session.",
        "The root key is then dropped: it is never staged, recorded, logged or exported.",
        # The relay key's in-TD holders.
        "Inside the TD the relay key has three holders besides the guest agent that made it: the "
        "guest agent hands it to the runner process over the runner socket; sandboxd receives it "
        "as a memory-only credential file on /run, deleted once the runner is ready; and systemd "
        "keeps its own copy of the unit's credential in /run/credentials/<unit>/ for the unit's "
        "life. All three are TD memory.",
        "The relay key never leaves the TD and is never written to a host-visible disk, a record, "
        "a log or an export; sandbox-api never sees it; it lives as long as the runner sandbox.",
        "Each agent TD's supervisor trusts that root, and only it, for the relay, after checking it "
        "against the runner's signed session",
    ):
        assert needle in body, needle
    # The boot key's relay certificate is gone everywhere in the guide.
    flat = _flat(INTEGRATE.read_text())
    for gone in (
        "signs one certificate with the boot key",
        "pins the runner's boot issuer",
        "that the runner VM's boot key signed",
    ):
        assert gone not in flat, gone


def test_section_14_is_the_openshell_variant_with_its_limits() -> None:
    """Section 14 is the variant's text, its three routes, its claims and what it does not claim,
    the relay's bounds and the trial driver's limits; section 7 names its grading placement."""
    body = _flat(_sections()[14])
    for needle in (
        '`sandbox_variant: "openshell"`',
        "`variant_not_offered`",
        "`variant_isolated_only`",
        "`openshell_policy_invalid`",
        "`openshell_outside_fence`",
        "`static_section_changed`",
        "`openshell_revision_conflict`",
        "`POST /v1/sandboxes/{id}/openshell/policy`",
        "`PUT /v1/sandboxes/{id}/openshell/credentials`",
        "`GET /v1/sandboxes/{id}/openshell`",
        '"Audit, not enforced"',
        "this attests code identity, not behaviour",
        "OpenShell does not scrub responses",
        "OpenShell's decision log is best effort",
        "part of the variant VM's trusted base",
        # The relay's bounds.
        "A connection counts from the moment it is accepted, its TLS handshake included. Any "
        "request carrying a trial's token ties its connection to that trial (a HEAD request to "
        "/api/hello too), when its head is read and before its body. Until then the connection "
        "must reach such a request within 30 s of being accepted, or it is closed",
        "A trial holds at most 32 connections at once: a request that would tie one more is "
        "answered 429 and closed, its body read only up to 1 MiB",
        "while more than 64 connections are not yet tied to a trial, a request carrying no "
        "trial's token on such a connection is answered 503 and closed, nothing of it read or "
        "recorded: only a token-free connection meets that answer. Past 128 such connections, or "
        "past 16 from the new connection's own address (one agent VM's), a newly accepted "
        "connection is closed at once, before its TLS handshake, so one trial's tools cannot fill "
        "the 128 for every trial.",
        "**The trial driver's limits.** A task set that does not grade in shared mode (one graded "
        "by patch transfer, such as SWE-bench Verified) is refused for these agents before any "
        "create. A task whose environment names a default user is refused, since the policy fixes "
        "the identity.",
        "`/tmp/chutes-codex`",
        "Claude Code takes the run's context window as its compaction window",
        "`harness=claude-code+openshell`",
        "a hosted run of Claude Code with an OpenRouter model ran a Terminal-Bench 2.0 trial "
        "through the relay",
        "Codex has not run a trial through the relay",
    ):
        assert needle in body, needle
    for check in range(1, 10):
        assert f"| OS{check} |" in body, check
    # EVIDENCE.md says which answers before a read OS8 can
    # meet, and plainly that a tied connection counts toward its trial's cap.
    evidence = _flat(EVIDENCE.read_text())
    assert "the run-wide 503, which only a request carrying no trial's token can meet" in evidence
    assert (
        "A connection tied to its trial counts toward that trial's cap of 32, not toward these "
        "bounds" in evidence
    )
    assert "A trial's own connections hold neither bound" not in evidence
    assert (
        "Graded in the agent's TD, in a fresh container from its final filesystem; protected "
        "from the agent by container boundaries only" in _flat(_sections()[7])
    )


def test_every_wheel_name_in_integrate_is_the_build_tools_wheel() -> None:
    """Every ``chutes_sandboxes-*.whl`` that INTEGRATE.md names is the wheel
    ``build_site_artifacts`` builds for the package version."""
    import tomllib

    version = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]["version"]
    names = re.findall(r"chutes_sandboxes-[^\s\"'`/)]*\.whl", INTEGRATE.read_text())
    assert len(names) >= 3
    assert set(names) == {Path(bsa.wheel_path(version)).name}


# The site's mention form for a route in an inline code span (the site's docs check,
# MENTIONS): a query may use only letters, digits, ``_``, ``=`` and ``&``.
ROUTE_MENTION = re.compile(
    r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD) (?:\$CHUTES_SANDBOX_URL)?/v1"
    r"(?:/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\{[A-Za-z0-9_]+\}))*(?:\?[A-Za-z0-9_=&]*)?$"
)


@pytest.mark.parametrize("path", [INTEGRATE, EVIDENCE, OPENSHELL], ids=lambda p: p.name)
def test_every_route_the_docs_name_is_an_api_route_in_the_sites_mention_form(path: Path) -> None:
    """Every route the docs name is in the sandbox API's OpenAPI copy
    (``tests/fixtures/api/openapi.json``, re-synced from chutes-api by ``tools/sync_shared.py``);
    none is held pending: the copy carries the hosted-run, shared-VM, E2EE and OpenShell variant
    routes the docs name (the variant's guide, ``docs/OPENSHELL.md``, included)."""
    openapi = json.loads((REPO_ROOT / "tests/fixtures/api/openapi.json").read_text())
    known = {(m.upper(), route) for route, item in openapi["paths"].items() for m in item}
    spans = re.findall(r"`([^`\n]+)`", path.read_text())
    named = set()
    for span in spans:
        if "/v1" in span and span not in ("/v1", "/v1/...", "/v1/…"):
            assert ROUTE_MENTION.match(span), span
            method, route = span.split(" ", 1)
            named.add((method, route.split("?", 1)[0]))
    assert named and named <= known, sorted(named - known)
    assert not any(re.search(r"\bexec\b", span) for span in spans if "docker" not in span)


# The site's snippet grammar (the site's docs check, SENSITIVE_WORD and the MENTIONS forms): a
# code unit naming curl, a helper, a shell builtin, the credential or the API is refused unless it
# is a pinned form. This package's docs keep every inline span out of that, apart from
# the route and ``/v1`` mentions, and EVIDENCE.md's code block too (it has no grammar call).
SENSITIVE_WORD = re.compile(
    r"(?<![A-Za-z0-9_])(?:curl|api|get|auth|printf|CHUTES_SANDBOX_URL|CHUTES_SANDBOX_TOKEN|"
    r"SANDBOX_PASSWORD|alias|enable|function|eval|source|exec|xargs|curlrc|CURL_HOME)"
    r"(?![A-Za-z0-9_])|/v1(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
PLAIN_MENTIONS = re.compile(
    r"^(?:\$?(?:CHUTES_SANDBOX_URL|CHUTES_SANDBOX_TOKEN)|/v1(?:/(?:\.\.\.|…))?|"
    r"Authorization: Bearer \$CHUTES_SANDBOX_TOKEN)$"
)


@pytest.mark.parametrize("path", [INTEGRATE, EVIDENCE], ids=lambda p: p.name)
def test_no_code_unit_the_sites_snippet_grammar_refuses(path: Path) -> None:
    text = path.read_text()
    prose = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    for span in re.findall(r"`([^`\n]+)`", prose):
        if SENSITIVE_WORD.search(span) or "$" in span:
            assert ROUTE_MENTION.match(span) or PLAIN_MENTIONS.match(span), span
    if path == EVIDENCE:
        for block in re.findall(r"```[a-z]*\n(.*?)```", text, flags=re.DOTALL):
            assert not SENSITIVE_WORD.search(block) and "$" not in block, block[:200]


def test_the_snippet_rule_port_refuses_what_the_site_refuses() -> None:
    for span in ("deadline {source, elapsed_seconds}", "GET /v1/runs/{id}/model-calls?trial_id=…"):
        assert SENSITIVE_WORD.search(span)
        assert not (ROUTE_MENTION.match(span) or PLAIN_MENTIONS.match(span))
    assert not SENSITIVE_WORD.search("egress.api_endpoint api_refused exec_stream file_get")


# The MIT notices THIRD_PARTY_NOTICES reproduces, by label, and the repository's top-level
# directories, by which an entry's head line names its paths.
NOTICE_COPYRIGHTS = {
    "A": "Copyright (c) 2024 Jon Durbin",
    "B": "Copyright (c) 2025 Chutes AI",
    "C": "Copyright (c) 2026 Zapier, Inc.",
    "D": "Copyright (c) 2025 centerforaisafety",
    "E": "Copyright (c) 2024 OpenAI",
    "G": "Copyright (c) 2026 Prime Intellect",
}
# The notices reproduced whole from their source repositories' LICENSE files at the pinned
# commits, by the sha256 of those files: AutomationBench's (MIT with its scope section), HLE's,
# simple-evals' and OpenShell's (Apache License 2.0).
NOTICE_SOURCES_SHA256 = {
    "C": "c6f9d87aff6d627d5cd78cb09364dafed7d6f1c4bb7a91183d57377157e96ba4",
    "D": "f402878026b8008bd53f2f038b5c9e3e6b7c1a690e05e2ca6ddbc9019aa3c08e",
    "E": "d831db55645e47ca8e491c5a0e37f1ee744d7b10bf5aa8d50146c795ac0176c0",
    "F": "d07c0367e2861e7fe70fa1b679f879f4fa2f9138ade4457d44ecf8b2e135bb45",
}
_REPO_PATH = re.compile(
    r"(?<![\w/.-])((?:builder|catalog|runners|src|tests|tools|wheels)/[\w./*-]*)"
)


def test_third_party_notices_cover_the_repositorys_files() -> None:
    """THIRD_PARTY_NOTICES covers what this repository holds: each entry's head line names paths
    that exist, each MIT notice an entry refers to is reproduced whole (the permission notice
    LICENSE carries, under the entry's copyright line), and it states no publication status. The
    licence review of what the runner images bake is a private record, not a repository notice."""
    text = NOTICES.read_text()
    for word in ("Status:", "unresolved", "not reviewed", "operator", "runner image"):
        assert word not in text, word
    heads = [line for line in text.splitlines() if _REPO_PATH.match(line)]
    assert len(heads) >= 15
    for line in heads:
        for path in _REPO_PATH.findall(line):
            path = path.rstrip(".,")
            assert list(REPO_ROOT.glob(path)), path
    mit = _flat(
        (REPO_ROOT / "LICENSE").read_text().split("Copyright (c) 2026 Chutes Global Corp\n", 1)[1]
    ).split(" ---", 1)[0]
    assert mit.startswith("Permission is hereby granted")
    assert mit.endswith("DEALINGS IN THE SOFTWARE.")
    labels = set(NOTICE_COPYRIGHTS) | set(NOTICE_SOURCES_SHA256)
    assert set(re.findall(r"\bnotices? ([A-G])\b", text)) == labels
    blocks = dict(re.findall(r"^Notice ([A-Z])\n(.*?)(?=^Notice |\Z)", text, flags=re.M | re.S))
    assert set(blocks) == labels
    for label, copyright_line in NOTICE_COPYRIGHTS.items():
        block = _flat(blocks[label])
        assert block.startswith(f"MIT License {copyright_line} {mit}"), label
        if label != "C":
            assert block == f"MIT License {copyright_line} {mit}", label
    assert "SCOPE OF LICENSE" in blocks["C"] and "DERIVED API SCHEMA REPRESENTATIONS" in blocks["C"]
    for label, digest in NOTICE_SOURCES_SHA256.items():
        lines = blocks[label].strip("\n").split("\n")
        assert all(line == "" or line.startswith("    ") for line in lines), label
        source = "\n".join(line[4:] for line in lines) + "\n"
        assert hashlib.sha256(source.encode()).hexdigest() == digest, label
    assert "Apache License" in blocks["F"] and "NVIDIA CORPORATION" in blocks["F"]


def test_third_party_notices_list_every_committed_wheel_with_its_license() -> None:
    """Every committed wheel is listed with its licence: the build backend wheels of the offline
    reproducibility test, and the chutes-attest wheel under the PolyForm Shield License 1.0.0."""
    text = NOTICES.read_text()
    wheels = sorted((REPO_ROOT / "tests/fixtures/wheelhouse").glob("*.whl"))
    assert len(wheels) == 6
    lines = text.splitlines()
    for wheel in wheels:
        name, version = wheel.name.split("-")[:2]
        (line,) = [x for x in lines if x.strip().startswith(f"{name.replace('_', '-')} {version} ")]
        assert re.search(r"  License: \S", line), line
    (attest,) = sorted((REPO_ROOT / "wheels").glob("*.whl"))
    assert f"wheels/{attest.name}" in text
    entry = text.split(f"wheels/{attest.name}", 1)[1].split("tests/fixtures/wheelhouse/", 1)[0]
    entry = _flat(entry)
    assert "PolyForm Shield License 1.0.0, Copyright Chutes Global Corp." in entry


def test_the_readme_and_license_carve_out_wheels_and_the_third_party_files() -> None:
    """README and LICENSE say the same: MIT except ``wheels/`` (PolyForm Shield 1.0.0) and the
    third-party files THIRD_PARTY_NOTICES lists. LICENSE also carries the notice of the chutes-api
    copies the client wheel holds."""
    readme = _flat(README.read_text().split("\n## License\n", 1)[1])
    assert (
        "MIT (`LICENSE`), except `wheels/`, which holds the chutes-attest wheel under the PolyForm "
        "Shield License 1.0.0, and the third-party files `THIRD_PARTY_NOTICES` lists, which are "
        "under their own licences." in readme
    )
    license_text = _flat((REPO_ROOT / "LICENSE").read_text())
    assert (
        "This license covers this repository except wheels/, which holds the chutes-attest wheel "
        "under the PolyForm Shield License 1.0.0" in license_text
    )
    assert 'with the notice "Copyright (c) 2024 Jon Durbin"' in license_text
    # The sandbox runtime's byte copies keep its PolyForm Shield License 1.0.0.
    assert (
        "The byte copies of the sandbox runtime's shared module and vectors that `LICENSE` names "
        "are under the PolyForm Shield License 1.0.0 (`LICENSE-PolyForm-Shield-1.0.0`)" in readme
    )
    assert (
        "under the PolyForm Shield License 1.0.0, whose text is in LICENSE-PolyForm-Shield-1.0.0, "
        'with its Required Notice "Copyright Chutes Global Corp (https://chutes.ai)"'
        in license_text
    )
    # The client wheel's templates (HLE, simple-evals) travel with their MIT notices in LICENSE.
    assert (
        'with the notices "Copyright (c) 2025 centerforaisafety" and "Copyright (c) 2024 OpenAI"'
        in license_text
    )


def test_evidence_states_that_runs_and_sandboxes_are_their_accounts_own() -> None:
    """Every run and sandbox is its creating account's, and another account's answers as an
    unknown one's 404 (the sandbox API's ownership rule, its evidence routes included). No doc
    says that signed-in users share one identity."""
    text = _flat(EVIDENCE.read_text())
    assert "Every hosted run and every sandbox belongs to the account that created it" in text
    assert (
        "Another account's run or sandbox answers exactly as an unknown one (404, such as "
        "`run_not_found` or `sandbox_not_found`), the evidence export included." in text
    )
    for path in (README, INTEGRATE, EVIDENCE, OPENSHELL):
        flat = _flat(path.read_text()).lower()
        for stale in ("one caller identity", "per-person isolation", "users share"):
            assert stale not in flat, (path.name, stale)


def _snippet(lang: str) -> str:
    blocks = re.findall(rf"```{lang}\n(.*?)```", INTEGRATE.read_text(), flags=re.DOTALL)
    assert len(blocks) == 1
    return blocks[0]


def test_harbor_snippet_parses_with_pinned_config_classes() -> None:
    import yaml
    from harbor.models.job.config import RetryConfig
    from harbor.models.trial.config import EnvironmentConfig, VerifierConfig

    doc = yaml.safe_load(_snippet("yaml"))
    env = EnvironmentConfig.model_validate(doc["environment"])
    assert env.import_path == "chutes_sandboxes.harbor:ChutesEnvironment"
    VerifierConfig.model_validate(doc["verifier"])
    retry = RetryConfig.model_validate(doc["retry"])
    assert retry.include_exceptions == {"ChutesPlatformFault"}
    assert "ChutesScoredFailure" in retry.exclude_exceptions


# ---------------------------------------------------------------------------- README, docs, verify

README = REPO_ROOT / "README.md"
SOURCE = "https://github.com/chutesai/chutes-sandboxes"
# The sandbox site's own pages and paths, which the client's docs do not name: they describe
# any site that serves the sandbox API (the vms beta site included).
SITE_SPECIFIC = ("/__account", "Integrate page", "sandbox.chutes.ai", "/__")


def test_the_client_docs_name_no_site_paths() -> None:
    """README.md, and INTEGRATE.md outside sections 3 and 4, refer to "your site's account page"
    and "the site" rather than the sandbox site's paths; the wheels are downloaded while signed in
    (client 0.5.2: the site serves them to a session only, and nothing under ``/dl/``)."""
    sections = _sections()
    owned = INTEGRATE.read_text().split("\n## ", 1)[0] + "".join(
        body for number, body in sections.items() if number not in (3, 4)
    )
    for text, where in ((owned, "INTEGRATE.md"), (README.read_text(), "README.md")):
        for needle in SITE_SPECIFIC:
            assert needle not in text, (where, needle)
    assert "your site's account page" in _flat(sections[5])
    install = _flat(sections[2])
    assert "the site shows its file name and sha256 next to the download" in install
    assert (
        "The site serves the wheel, and the chutes-attest wheel below, to a signed-in session "
        "only: download them while signed in" in install
    )
    assert "bearer helper" not in install and "/dl/chutes_sandboxes" not in install


def test_step_1_states_how_a_hosted_agent_timeout_is_scored() -> None:
    """The API's rule for Harbor's agent-timeout cut (rule 3a): decided by the verifier's
    reward, with the API detail ``agent_timeout`` in place of the runner's ``model_provider_error``;
    any other model failure stays failed."""
    body = _flat(_sections()[1])
    for needle in (
        "**Harbor's agent timeout in a hosted run is scored by the verifier.**",
        "as it does in Harbor after an `AgentTimeoutError`",
        "claims `failed` with the detail `model_provider_error`",
        "The API then decides the trial by the verifier's reward: `completed` with that reward, 0 "
        "included, and the API's own detail `agent_timeout` (naming the runner TD and the record "
        "where the agent phase ended) in place of `model_provider_error`.",
        "the run deadline did not cut the trial",
        "Any other model failure keeps `failed` with `model_provider_error`.",
        "This path has run live: on 2026-11-14 four Terminal-Bench 2.0 trials of hosted Kimi K3 "
        "TEE runs were decided this way",
        "The offline check (section 9) re-derives this decision from the runner's signed records "
        "with the same rule",
        # ``sandbox_session.agent_timeout_cut``: a 429 or any 5xx, or a request not sent.
        "every other model call of the trial was answered (or sent again after an answer of 429 "
        "or 500 to 599, or because it could not be sent)",
        "**An instance that fails a Chutes TEE model's call is avoided, and the trial says so.**",
        "the message names what the call stood on. An answer of 500 to 599 other than 502, 503, "
        "504 and 529, no reply by the deadline and a connection that ended before a reply have a "
        "fixed form opening `instance failure: `",
        "**A Chutes TEE model's call is sent again when its answer is lost.**",
        "**A call that is sent again can be processed and billed more than once.**",
        "The runner refuses a changed, added or repeated chunk and a reply that ends early; which "
        "chunks arrive, and in what order, rests on the route that relays them.",
        "A call still answered 429, 502, 503 or 504 at its deadline ends the trial the same way, "
        "and its message names that answer in the same form",
        '**A model call Chutes keeps answering 529 ("overloaded") ends the trial.**',
        "the detail's message names the 529 (for example `the model gate latched: upstream 529 "
        "after 12`)",
        "`platform_fault` (the candidate never started, or the run deadline cut the trial; "
        "section 9) is not scored",
    ):
        assert needle in body, needle
    assert "429 or 5xx" not in body
    assert "it names such a trial with both classes" not in body
    # No older client's behaviour (0.4.6's 529, 0.4.7's resent instance
    # failure) is named.
    assert not re.search(r"version 0\.|client 0\.|0\.4\.\d or later", body)


def test_step_1_lists_the_terminal_checks_tee_mismatch() -> None:
    """``ChutesRuntime.teardown``'s terminal check also raises ``tee_mismatch`` for a direct
    sandbox, and ``verdict_unbound`` when the attestation view cannot be read for that check
    (``runtime._tee_failure``)."""
    body = _flat(_sections()[1])
    for needle in (
        "For a sandbox it created directly, it also requires the sandbox's view and its signed "
        "session to name the same TEE, the one asked for when a TEE was named ([section 12]"
        "(#12-choosing-a-tee)).",
        "(`ChutesScoredFailure` with `transcript_incomplete`, `verdict_unbound` or "
        "`tee_mismatch`, or `ChutesPlatformFault` with the same code if the candidate never "
        "started).",
        "An attestation view that cannot be read for the TEE check is `verdict_unbound`.",
    ):
        assert needle in body, needle
    assert "with `transcript_incomplete` or `verdict_unbound`, or" not in body


def test_section_3_reads_a_cut_or_refused_background_log_from_the_file() -> None:
    """A stream sandboxd cut at 64 MiB is read from the file, which holds every byte, and a view or
    stream refused for good is not asked for again; a refusal that can pass sends only that read to
    the file."""
    body = _flat(_sections()[3])
    for needle in (
        "It stores at most 64 MiB of each stream, while the log file receives every byte.",
        "when either stream was cut at 64 MiB (the file then holds more)",
        "Once the service has refused the process's view or a stream for good (a 4xx other than "
        "429, such as 405 from an API without the route, or 502 `transcript_unavailable` from a "
        "sandboxd before background capture), or a stream was cut, later reads of that path "
        "read the file without asking again.",
        "A 429 or another 5xx, left after the client's own resends, sends only that read to the "
        "file.",
        "After the streams stayed unstored over one read's re-reads, a later read asks once "
        "more, without waiting.",
        "`poll_process` returns the last view it read.",
    ):
        assert needle in body, needle


def test_section_12_states_what_the_client_check_proves_and_what_each_tee_rests_on() -> None:
    """The client's checks compare reported values and verify no signature; on TDX the CPU and
    Intel cover the image's identity only, the instance's being MROWNER bound at first enrollment;
    the offline check it points to is section 9's for a hosted run's export, and the same check of
    the sandbox's own export for a sandbox created directly."""
    body = _flat(_sections()[12])
    assert "the evidence ([section 8](#8-verification)) verifies" not in body
    for needle in (
        "Both checks compare the values the service reports: the client does not verify the "
        "signed session's signature, so they are no proof of the TEE. Only an offline check of "
        "the evidence verifies the signatures. For a hosted run, that is the export check of "
        "[section 9](#9-what-a-hosted-run-proves-attested-runner); for a sandbox you create "
        "directly, the same check of the sandbox's own export (`GET /v1/sandboxes/{id}/evidence`, "
        "once it is closed).",
        "The instance's identity is its MROWNER, a value the host sets and the quote carries, "
        "checked against the one bound at the instance's first enrollment.",
        "**The instance's identity is Google's word.** It is Google's attestation key certificate "
        "for that instance (project, zone and instance id), the one recorded at its first "
        "enrollment.",
    ):
        assert needle in body, needle
    assert "the CPU and Intel cover both" not in body
    # The summary that restated the two lists, and the stack from before TEE choice, are gone (as
    # in the vms site's docs).
    assert "therefore also trust Google" not in body and "before TEE choice" not in body


def test_section_13_is_the_trust_boundary_with_its_labels_sentence_and_defaults() -> None:
    """Client 0.4.0: INTEGRATE.md's trust-boundary section uses the two labels, carries the escape
    sentence word for word (the client's own constant), the defaults table and the grading
    placements, never qualifies a shared-VM sandbox as
    isolated, and says what has run live."""
    from chutes_sandboxes.client import ESCAPE_SENTENCE, GRADING_PLACEMENTS, NOT_FOR_LEADERBOARD

    raw = _sections()[13]
    body = _flat(raw)
    assert raw.startswith("13. Trust boundary\n")
    assert "**Isolated VM**" in body and "**Shared VM** (trust domain `<name>`)" in body
    assert f'"{ESCAPE_SENTENCE.format(others="N")}"' in body
    for row in (
        "| A direct create (`POST /v1/sandboxes`) |",
        "| A hosted run (`POST /v1/runs`) |",
        "| Harbor (`--ek`) | `boundary=isolated` or `shared_vm`, `share=trial` or `job`, "
        "`slot_class=...`, `agent_grader=opt_in`, `trust_domain=<name>` | isolated; `share=job` "
        "for the oracle agent only; any other agent shares only with `agent_grader=opt_in` |",
        "| verifiers (`ChutesBackend`, `ChutesConfig`) | `boundary`, `trust_domain`, `slot_class` | isolated |",
        "| Environment variables | none | `CHUTES_SANDBOX_TEE` stays the only variable for "
        "placement |",
    ):
        assert row in raw.replace("\n", " ") or row in body, row
    for label in GRADING_PLACEMENTS.values():
        assert f'"{label}"' in body, label
    assert (
        f'"Grader shared a VM with the agent", which always comes with "{NOT_FOR_LEADERBOARD}"'
        in body
    )
    for needle in (
        "a file without `agent` is the oracle's, since the oracle is Harbor's default",
        "An agent given only by its import path, and a config that cannot be read, count as not "
        "the oracle.",
        "and no environment variable changes it",
        "the client does not verify the signatures. Only an offline check of the evidence does.",
        "**Tested live.** Shared VMs and trust domains have run on the vms stack since 2026-11-08",
    ):
        assert needle in body, needle
    lowered = body.lower()
    for phrase in ("isolated container", "vm-isolated", "fully isolated", "isolated sandbox"):
        assert phrase not in lowered, phrase
    assert "65,000" not in body


# The words never used for gVisor, checked in every sentence that names gVisor.
GVISOR_NEVER = (
    "isolated",
    "isolation",
    "cannot escape",
    "escape-proof",
    "kernel-isolated",
    "isolates the network",
    "the same posture",
    "the same seccomp",
    "attested gvisor",
    "verified gvisor",
    "no performance cost",
    "hardened",
    "docker-in-docker",
    "safe for untrusted",
    "equals an isolated",
    "approaches an isolated",
)


def test_section_13_carries_the_gvisor_wording_and_none_of_the_words_it_never_uses() -> None:
    """Client 0.5.0: section 13's "Container runtime" bullet carries the gVisor docs text word for
    word (its first two paragraphs, as on the vms site), the domain's runtime texts, the sandbox
    page's two sentences (the client's constants) and the escape sentence unchanged; no sentence
    naming gVisor uses a word the wording never uses; and section 7 says a gVisor domain changes no
    grading label."""
    from chutes_sandboxes.client import (
        DOMAIN_RUNTIME_TEXTS,
        ESCAPE_SENTENCE,
        GVISOR_VIEW_SENTENCES,
    )

    body = _flat(_sections()[13])
    for needle in (
        '`create_trust_domain(name, container_runtime="gvisor")`',
        "400 `runtime_not_offered`",
        # The rollback form chutes-api answers.
        "When a stack stops offering gVisor for a TEE, a sandbox create into an existing gVisor "
        "domain of that TEE is refused with 400 `runtime_not_offered` (details "
        '`{field: "trust_domain", tee}`); the domain\'s VMs already claimed keep serving the '
        "sandboxes they hold.",
        "gVisor (runsc) is a user-space kernel. A container under gVisor makes its system calls to "
        "gVisor's kernel, which makes a narrower set of calls to the VM's kernel. Choosing gVisor "
        "for a trust domain runs every container in the domain's VMs under it; you choose it when "
        "you create the domain, and it does not change afterwards. Hosted runs use runc.",
        "What changes: a container escape needs a flaw in gVisor or in the VM-kernel calls gVisor "
        "makes for it. What does not change: a Shared VM is still not a boundary against untrusted "
        "code, and an escape reaches every container in the VM; network connections are made by "
        "the VM's kernel and go through the sandbox's egress allowlist; the VM's attestation shows "
        "what booted, not that no escape happened.",
        *DOMAIN_RUNTIME_TEXTS.values(),
        *(f'"{s.format(release="<release>")}"' for s in GVISOR_VIEW_SENTENCES[:1]),
        f'"{GVISOR_VIEW_SENTENCES[1]}"',
        f'"{ESCAPE_SENTENCE.format(others="N")}"',
        '"all under gVisor runsc <release>"',
    ):
        assert needle in body, needle
    # The spike's figures and the unmeasured SIGILL claim are gone, and, as on the vms site, the
    # performance and compatibility paragraphs.
    for gone in (
        "SIGILL",
        "11 MB",
        "0.6-0.8 MB",
        "SWE-bench Verified task",
        "What your software may notice",
        "4.19.0-gvisor",
        "AMX",
        "Speed, measured",
        "gVisor against runc",
    ):
        assert gone not in body, gone
    for text in (_flat(_sections()[n]) for n in (7, 13)):
        for sentence in re.split(r'(?<=[.!?])\s+|(?<=[.!?]")\s+', text):
            if "gvisor" not in sentence.lower():
                continue
            lowered = sentence.lower()
            for phrase in GVISOR_NEVER:
                assert phrase not in lowered, (phrase, sentence)
    assert (
        'A gVisor trust domain** ([section 13](#13-trust-boundary), "Container runtime") changes '
        "none of these labels" in _flat(_sections()[7])
    )


# What a sentence may say about the scratch disk only for a VM of image 1.21.0 (client 0.4.8).
SCRATCH_PROTECTION_PHRASES = (
    "replay-protected",
    "replay protected",
    "protected against replay",
    "replay protection",
    "freshness",
    "verified on every read",
    "re-verified",
    "verified reads",
)
SCRATCH_REPLAY_REFUSED = re.compile(
    r"\breplay\w*\b.*\b(refused|rejected|detected|prevented|caught|closed|impossible)\b"
    r"|\b(cannot|can no longer|can't|never) replay"
)


def _sentences(flat: str) -> list[str]:
    return re.split(r"(?<=[.!?])\s+(?=[A-Z*`(\"])", flat)


# A scratch claim is judged per clause: the text is cut
# at list items (a "-", "*" or "+" bullet, or "1." and the like, starting a line), each item into
# sentences, and each sentence at ";", so a clause that names 1.21.0 never covers a claim beside it.
SCRATCH_LIST_ITEM = re.compile(r"^[ \t]*(?:[-*+]|\d+\.)[ \t]+", re.MULTILINE)
# Naming 1.21.0 scopes a claim only as the image a VM runs: a clause that puts its claim on images
# older than (earlier than, before, below, prior to, up to) 1.21.0 is refused too.
SCRATCH_OLDER_SCOPE = re.compile(
    r"\b(?:older than|earlier than|before|below|prior to|up to|pre-)\s*(?:image\s+)?1\.21\.0"
)


def _claim_clauses(text: str) -> list[str]:
    return [
        clause
        for item in SCRATCH_LIST_ITEM.split(text)
        for sentence in _sentences(_flat(item))
        for clause in re.split(r";\s*", sentence)
        if clause.strip()
    ]


def _unscoped_scratch_claims(text: str) -> list[str]:
    """The clauses of ``text`` that claim replay protection, freshness or verified reads, or a
    refused scratch replay, without scoping the claim to a VM of image 1.21.0."""
    unscoped = []
    for clause in _claim_clauses(text):
        lowered = clause.lower()
        claims = any(phrase in lowered for phrase in SCRATCH_PROTECTION_PHRASES) or (
            SCRATCH_REPLAY_REFUSED.search(lowered) is not None
            and any(word in lowered for word in ("scratch", "sector", "block", "disk"))
        )
        if claims and ("1.21.0" not in clause or SCRATCH_OLDER_SCOPE.search(lowered)):
            unscoped.append(clause)
    return unscoped


def test_the_scratch_disk_replay_is_stated_plainly_and_nothing_claims_otherwise() -> None:
    """Section 13 says that a replayed, moved or unwritten block is refused (tags in VM memory) and
    that availability is not claimed on any image (a metadata error fails every sandbox on the VM,
    a data error is an EIO a program may misread, nothing records either); section 9 scopes it the
    same way. INTEGRATE.md, as the vms site's docs, states the refusal for every image, without
    older images' within-boot replay or the pull-time sentence. The guard below holds EVIDENCE.md
    and README.md to the 1.21.0 scope: no sentence there claims replay protection, freshness or
    verified reads, or a refused scratch replay, without naming image 1.21.0."""
    body = _flat(_sections()[13])
    for sentence in (
        "**A replayed, moved or unwritten block is refused:** the VM keeps a SHA-256 tag for every "
        "4 KiB block in its own memory, and such a block reads as an error, never as data.",
        "**Availability is not claimed** on any image: the host can still make reads fail or lose "
        "writes.",
        "A failed read of filesystem data makes the VM's scratch filesystem read-only and fails "
        "every sandbox on that VM; a failed read of file content returns `EIO` to that process, "
        "and a program that takes it for a missing file can produce a different result.",
        "No record, transcript or export notes such an error.",
        "The signed session names the mode and the VM's image version.",
        "Every sandbox in a Shared VM uses this mode",
    ):
        assert sentence in body, sentence
    nine = _flat(_sections()[9])
    assert nine.count('"The scratch disk"') == 1
    assert (
        "prevented for TD memory and for what a sandbox reads back from the scratch disk (a "
        "replayed, moved or unwritten block is refused; the host can still make reads fail;" in nine
    )
    assert "images (checked by digest when they are pulled)" in nine
    flat = _flat(INTEGRATE.read_text())
    for older in ("older image", "older than 1.21.0", "image 1.21.0", "within one boot"):
        assert older not in flat, older
    assert (
        "and, on a VM of an image older than 1.21.0, what a sandbox reads back from the scratch "
        'disk after the pull within one boot, its image included (INTEGRATE.md, section 13, "The '
        "scratch disk\": on such a VM, within one boot the host can replay a scratch-disk sector's "
        "earlier content until reboot, and the pull-time digest check of task images does not "
        "cover reads made after the pull; on a VM of image 1.21.0 a replayed, moved or unwritten "
        "block is refused, and the host can still make reads fail)" in _flat(EVIDENCE.read_text())
    )
    for path in (EVIDENCE, README):
        assert _unscoped_scratch_claims(path.read_text()) == [], path.name


def test_the_scratch_guard_refuses_an_unscoped_claim() -> None:
    """The guard's clause rule on planted text: each claim below, which names no image, is
    refused; the same claim naming image 1.21.0, and the older images' replay statement, pass.
    A claim beside a clause that names 1.21.0 (after a ";" or in another list item), and a
    claim scoped to images older than 1.21.0, are refused too."""

    def refused(text: str) -> bool:
        return _unscoped_scratch_claims(text) != []

    for claim in (
        "The scratch disk is replay-protected.",
        "A replayed scratch block is refused.",
        "The host cannot replay a sector of the scratch disk.",
        "Reads from the scratch disk are re-verified against tags in memory.",
        "The scratch disk has freshness within a boot.",
        "Scratch replay is closed.",
    ):
        assert refused(f"Intro. {claim} Outro."), claim
        assert not refused(f"Intro. On a VM of image 1.21.0, {claim[0].lower()}{claim[1:]} Outro.")
    assert not refused(
        "On a VM of an older image, within one boot, the host can replay a scratch-disk sector's "
        "earlier content until reboot: a read can return what that sector held earlier, or fail."
    )
    # Two mutant forms of the rule, and the EVIDENCE.md pin's form.
    assert refused(
        "Intro. On a VM of an image older than 1.21.0 a replayed scratch block is refused too. Outro."
    )
    assert refused(
        "- the host and cloud: prevented for TD memory, and on a VM of image 1.21.0 for what a "
        "sandbox reads back from the scratch disk; candidate code: prevented; a replayed scratch "
        "sector is refused;"
    )
    assert refused(
        "- on a VM of image 1.21.0 the scratch disk keeps its tags in memory\n"
        "- a replayed scratch block is refused\n"
    )
    for older in ("earlier than", "before", "below", "prior to", "up to"):
        assert refused(f"On a VM of an image {older} 1.21.0 scratch replay is closed."), older
    assert not refused(
        "On a VM of image 1.21.0 a replayed, moved or unwritten block is refused; on a VM of an "
        "image older than 1.21.0 the host can replay a sector until reboot."
    )
    assert not refused(
        "1. On a VM of image 1.21.0 a replayed scratch block is refused.\n"
        "2. On a VM of an older image the host can replay a scratch-disk sector.\n"
    )


def test_the_capacity_wait_covers_the_request_rate_limit() -> None:
    """chutes-api's 429 ``rate_limited``: the create's capacity loop sends it again
    under its key after its ``Retry-After``, within the same wait."""
    assert (
        "A create refused at the request rate limit (429 `rate_limited`) is sent again the same "
        "way, after its `Retry-After`." in _flat(_sections()[5])
    )


def test_section_8_points_to_the_offline_check() -> None:
    """Section 8 points to section 9's subsection on the offline check the wheel ships; from client
    0.3.9 the check covers both TEEs' evidence."""
    body = _flat(_sections()[8])
    assert body == (
        "8. Verification `python -m chutes_sandboxes.verify` checks a hosted run's or a sandbox's "
        "evidence export on your machine, its Intel TDX and AMD SEV-SNP evidence included (with "
        'the verify extra of section 2): see section 9, "Verifying an export offline". It also '
        "re-checks, for a run of a Chutes TEE model, every check the runner "
        "VM made before it encrypted a model call to a Chutes instance, from the bytes the export "
        'carries (section 9, "Attested model calls"). Nothing here verifies an attestation in a '
        "browser."
    )
    assert "\n### Verifying an export offline\n" in _sections()[9]


def test_the_hosted_run_section_describes_the_verify_command() -> None:
    body = _flat(_sections()[9])
    assert "\n### Verifying an export offline\n" in _sections()[9]
    for needle in (
        "`python -m chutes_sandboxes.verify` repeats the checks on your machine, the TEE evidence "
        "included (below).",
        "`python -m chutes_sandboxes.verify <export.tar>` checks an evidence export offline, on "
        "your machine: a hosted run's (`GET /v1/runs/{id}/evidence`) or a sandbox's "
        "(`GET /v1/sandboxes/{id}/evidence`",
        # chutes-api builds an export at its first request (client 0.4.4).
        "while that build is not done it answers 503 `evidence_building` with a `Retry-After`, "
        "and the client sends the request again after it",
        "`--client-nonce <nonce>` also requires the nonce you sent with the run",
        # The caller's trust, named on the line.
        "**Whose trust.** You choose it; the export never does. `--environment vms` (the default)",
        "an export of the retired development stack under the default trust says that this client "
        "carries no keys for it.",
        "`--provenance-key`, `--receipt-key` and `--catalog-key`",
        "which always names the trust environment it checked against",
        "0 verified, 1 not verified, 2 a usage or input error",
        # The departure rule: downgrades verify and are counted, upgrades are not verified, rule
        # 3a's is named.
        "The line counts each trial by the class the runner signed, and compares it with the "
        "class the API decided (`result.json`, which nothing signs: its `class` and its "
        "published result's).",
        "`failed` where the runner signed `completed` or `platform_fault` (the API's "
        "`verdict_unbound`, `transcript_incomplete`, `post_start` or `runner_unbound`), or where "
        "the runner signed no result because it restarted or was lost and the API finalized the "
        'trial. The export still verifies, and the line ends "API downgraded N".',
        "A decision better than the signed class (an upgrade: any other class, such as "
        "`completed` or `platform_fault` where the runner signed `failed`) is not verified",
        "the line names the trial and both classes, with one exception: the agent-timeout rule "
        "of section 1, which the command re-derives from the runner's signed records.",
        '"API upgraded N (agent_timeout, re-derived)"',
        "A decision for a trial the runner never opened is not verified either.",
        # Client 0.3.10: the default vms trust has keys.
        "the vms keys are built into the wheel.",
        # What has run for real.
        "**What has run for real.** The command has verified a real export made before sessions "
        "v3 (Intel TDX, with Intel's DCAP over the collateral it carries), and real exports of the "
        "vms service in each later format, Intel TDX and AMD SEV-SNP alike",
        "The attested-model-call check has passed on the exports of hosted Kimi K3 TEE runs",
        # The admission rule, unsigned pins, R5 and later export formats.
        "and was in force when the TD was admitted",
        "passes only when those pins are shown to be the ones the release provenance signs; "
        "otherwise it is unverifiable and says why.",
        "It applies to a run's export only: with a sandbox's export it is a usage error.",
        "or with a `bundle.json` that is not JSON or names a later export format, which needs a "
        "later version of this command;",
        "`--client-nonce` with a sandbox's export;",
    ):
        assert needle in body, needle
    assert "the public halves of its keys, built into the wheel" not in body
    assert "has no keys yet" not in body and "The development stack's keys are built" not in body
    assert "(environment vms; tdx; your client_nonce)" not in body
    assert "counts the trials by class." not in body
    assert "must be the class the runner signed" not in body
    # The current client only; no older client's verdict, no trust box lists.
    assert not re.search(r"[Vv]ersions? (0\.|before|up to)|[Cc]lients? (0\.|before)", body)
    assert "can still do through it" not in body and "What stays trusted" not in body
    from chutes_sandboxes import verify

    assert verify.PROG == "python -m chutes_sandboxes.verify"


def test_evidence_md_names_the_shipped_verifier() -> None:
    text = _flat(EVIDENCE.read_text())
    assert "not a shipped tool" not in text
    assert (
        "Chutes' API runs the checks, and `python -m chutes_sandboxes.verify` repeats them offline "
        "(section 7): the signed chains and the cross-check, the TEE evidence of both TEEs, Intel "
        "TDX and AMD SEV-SNP" in text
    )
    # Which client versions verify which export formats, in one place.
    assert (
        "Earlier clients do not verify the later export formats. Bundle v1 and v2 with their TEE "
        "evidence need client 0.3.9 or later, bundle v3 0.4.0" in text
    )
    seven = _flat(EVIDENCE.read_text().split("\n## 7. Offline verification with the client\n")[1])
    seven = seven.split("## Appendix")[0]
    for needle in (
        "python -m chutes_sandboxes.verify EXPORT [--environment vms]",
        "[--client-nonce <nonce>] [--at <RFC 3339 time>] [--allow-incomplete] [--details | --json]",
        # Both TEEs, the trust inputs, the environment rule, and that 0.3.8 verifies v1/v2
        # exports only.
        "**Both TEEs.** Intel TDX (c3-standard-4) and AMD SEV-SNP (n2d-standard-4, Milan)",
        "**The trust inputs.** The caller's, never the bundle's:",
        "**The environment rule (R0).** `bundle.json`'s `environment` must be the chosen "
        "environment; a bundle v1 is `sandbox-dev`'s.",
        "**Client 0.3.8** verifies v1/v2 exports only",
        "D1 session:",
        "D13 isolation:",
        "**Exit status.** 0 verified; 1 not verified (R0 included)",
        "the line counts each trial by the class the runner signed",
        'a downgrade is counted ("API downgraded N"), an upgrade is not verified',
        "Rule 3a's `agent_timeout` upgrade is re-derived with the shared module's "
        "`agent_timeout_cut`: the claim",
        # The SEV-SNP differences, the default trust set's keys, what has run for real, and the
        # admission rule.
        "**What SEV-SNP rests on, beside TDX.**",
        "**Image identity is Google-rooted.** On SEV-SNP the image's measurements (PCR4, 7, 8 "
        "and 9, and Secure Boot) come from the GCE vTPM, and Google's attestation key (AK) signs "
        "them",
        "**No protected TSC.** N2D (AMD Milan) has no protected time stamp counter",
        "**Instance identity is Google's AK certificate** (project number, zone, instance id; D9)",
        # Client 0.3.10: the default vms trust now has keys, by file sha256 and key id.
        "**The default `vms` trust now has keys** (client 0.3.10), the site's public halves, each "
        "a byte copy: the site catalog publisher key (`vms.pem`, the site's "
        "`catalog-publisher.pub`, file sha256 `58e4b109…`), the site provenance key K_PROV "
        "(`vms-provenance.pem`, `provenance.pub`, file sha256 `1fb8d561…`) and the sandbox "
        "component's release key registry (`vms-release.json`, `sbx-release-keys.json`, key id "
        "`e679a277…`).",
        "A vms bundle is checked under the default trust with no key files; a development bundle "
        "fails R0.",
        "A bundle that claims `vms` but was signed with development keys fails D10, D11 and R3 "
        "under the vms keys.",
        "**What has run for real.** The bundle v1 path verified a real export of the development "
        "stack",
        "On 2026-11-01 client 0.3.10 verified the vms stack's real bundle v2 exports under the "
        "default trust",
        "It is judged at the TD's admission (its quote's `fetched_at`, sandbox-api's statement; "
        "`--at` does not move it) and at the verifier's clock: a TD admitted at or after "
        "`expires_at` fails",
        "**Checks resting on unsigned pins.**",
        "so a later bundle version asks for a later client",
        "`--client-nonce` with a sandbox's export, where R5 does not apply",
        "**Read as tar.**",
    ):
        assert needle in seven, needle
    assert "added at Step 2 (until then a check that needs one is unverifiable" not in seven
    assert "has no built-in keys yet" not in seven
    assert "by the service's decided class" not in seven
    assert "a decided class that is not the signed one" not in seven


def test_the_readme_covers_install_variables_and_each_quickstart() -> None:
    text = README.read_text()
    flat = _flat(text)
    headings = re.findall(r"^#{2,3} (.+)$", text, flags=re.MULTILINE)
    assert headings == [
        "Install",
        "Run a command",
        "Several commands",
        "Coding agents",
        "From Python",
        "Allow the network",
        "Your own image",
        "Run a benchmark",
        "Adapters",
        "verifiers",
        "Harbor",
        "Failures and retries",
        "Check a model before a run",
        "Verify an evidence export",
        "What this repository holds",
        "Build from a checkout",
        "Documentation",
        "License",
    ]
    for needle in (
        f"uv tool install git+{SOURCE} chutes-sandboxes login",
        f"uv venv --python 3.12 && . .venv/bin/activate uv pip install git+{SOURCE}",
        "It runs on Python 3.12, 3.13 and 3.14. The `verify` and `e2ee` extras need Python 3.12",
        "A start needs at least $5 available, plus one hour of what your account already runs.",
        "An import needs at least $5 available too.",
        "CHUTES_SANDBOX_URL",
        "CHUTES_SANDBOX_TOKEN",
        "claude mcp add --scope user chutes-sandboxes -- chutes-sandboxes mcp",
        "codex mcp add chutes-sandboxes -- chutes-sandboxes mcp",
        "-e chutes_sandboxes.harbor:ChutesEnvironment",
        'import_path = "chutes_sandboxes.verifiers.ChutesBackend"',
        "require_final_check(trace)",
        "chutes-sandboxes images upload",
        "chutes-sandboxes models check",
        "chutes-sandboxes verify run-evidence.tar --client-nonce",
        "names the trust environment the export was checked against: `--environment vms` (the "
        "default). You choose it; the export never does",
        "the TEE quote that binds it (Intel TDX, or AMD SEV-SNP with Google's vTPM quote)",
        "`verify` extra",
        "It counts the trials by the class the runner signed. A trial the API decided more "
        'conservatively (`failed`) is counted as "API downgraded N"; a trial the API decided '
        "better than the runner signed it is named and not verified, unless it is the "
        "agent-timeout decision and re-derives from the runner's signed records.",
        "[`docs/INTEGRATE.md`](docs/INTEGRATE.md)",
        "[`docs/EVIDENCE.md`](docs/EVIDENCE.md)",
        "[`docs/openapi.json`](docs/openapi.json)",
        # The vms trust set's keys are built in; what has run for real.
        "The `vms` trust set's public keys are built into the package, so an export from the vms "
        "service is checked with no key files.",
        "including an export in a later format than this version reads.",
        "The command has verified real exports from the vms service, Intel TDX and AMD SEV-SNP "
        "alike, since 2026-11-01.",
        # Which wheel holds what, and a build from a checkout.
        "The wheel your site serves holds only the client package, `chutes_sandboxes`. A wheel "
        "built from a checkout with the default build holds all three packages",
        "uv build --build-constraints tools/build-constraints.txt --require-hashes .",
        "python tools/build_site_artifacts.py --out dist/site-artifacts/",
        # What the committed task lists are.
        "The catalog a site serves is not committed here",
        # The cross-check rules the verifier runs.
        "the cross-check (J1–J12, and J13 to J16 for the specification versions that carry them)",
    ):
        assert needle in flat, needle
    assert "The wheel ships only the client package" not in flat
    assert "now has its keys built in" not in flat
    assert "no built-in keys yet" not in flat


def _readme_blocks(lang: str) -> list[str]:
    return re.findall(rf"```{lang}\n(.*?)```", README.read_text(), flags=re.DOTALL)


def test_the_readmes_python_runs_as_it_is_written(chutes_env, monkeypatch, capsys) -> None:
    """Every Python example of README.md, as it stands, against the fake API: the first sandbox,
    the network, the models of a hosted run; the verifiers example needs its adapter and runs in
    tests/verifiers_05."""
    from chutes_sandboxes.client import SandboxClient

    blocks = _readme_blocks("python")
    assert len(blocks) == 4
    first, network, models, verifiers = blocks
    assert first in INTEGRATE.read_text()  # the guide's first steps show the same lines
    exec(compile(first.replace("python -c", "python3 -c"), "first", "exec"), {})  # noqa: S102
    assert capsys.readouterr().out == "42\n\n"

    async def offered(self) -> dict:
        return {"models": [{"id": "example/model"}]}  # the API's ModelList

    monkeypatch.setattr(SandboxClient, "models", offered)
    for block in (network, models):
        exec(compile(block, "readme", "exec"), {"__name__": "__main__"})  # noqa: S102
    assert capsys.readouterr().out.endswith("example/model\n")
    bodies = chutes_env.sandbox_bodies()
    hosts = [[rule["host"] for rule in b["egress"]["agent"]["allow"]] for b in bodies]
    assert hosts == [[], ["pypi.org", "files.pythonhosted.org"]]
    assert all(sandbox.state == "closed" for sandbox in chutes_env.sandboxes.values())
    assert "from chutes_sandboxes.verifiers import" in verifiers


def _run_commands(block: str, capsys) -> dict[str, str]:
    """Run the ``chutes-sandboxes`` lines of a README block, ``NAME=$(...)`` and ``"$NAME"`` as the
    shell reads them, and return the variables."""
    from chutes_sandboxes import cli

    variables: dict[str, str] = {}
    for line in block.replace("\\\n", " ").splitlines():
        name, substitution, command = re.fullmatch(r"(?:(\w+)=(\$\())?(.*?)\)?", line).groups()
        if substitution is None:
            command = line
        for key, value in variables.items():
            command = command.replace(f'"${key}"', value)
        # The fake runs commands on this machine, where the interpreter is named python3.
        program, *argv = shlex.split(command.replace("-- python ", "-- python3 "))
        assert program == "chutes-sandboxes", line
        capsys.readouterr()
        assert cli.main(argv) == 0, line
        if name:
            variables[name] = capsys.readouterr().out.strip()
    return variables


def test_the_readmes_commands_run_as_they_are_written(
    chutes_env, tmp_path, monkeypatch, capsys
) -> None:
    from chutes_sandboxes.client import (
        EVIDENCE_ROUTES,
        SandboxClient,
        SavedExport,
        _route_template,
    )

    asked = []

    async def download_evidence(self, path: str, to: Path) -> SavedExport:  # the fake has none
        asked.append(path)
        Path(to).write_bytes(b"tar")
        return SavedExport(3, hashlib.sha256(b"tar").hexdigest())

    monkeypatch.setattr(SandboxClient, "download_evidence", download_evidence)
    monkeypatch.chdir(tmp_path)
    one, several = (
        next(block for block in _readme_blocks("sh") if marker in block)
        for marker in ("chutes-sandboxes run", "chutes-sandboxes create")
    )
    _run_commands(one, capsys)
    assert capsys.readouterr().out == "42\n"
    (tmp_path / "src").mkdir()
    (tmp_path / "src/main.py").write_text("open('out', 'w').write('done')\n")
    variables = _run_commands(several, capsys)
    assert (tmp_path / "out").read_text() == "done"
    assert asked == [f"/v1/sandboxes/{variables['ID']}/evidence"]
    assert _route_template(asked[0]) in EVIDENCE_ROUTES
    assert (tmp_path / "evidence.tar").read_bytes() == b"tar"
    assert all(sandbox.deleted for sandbox in chutes_env.sandboxes.values())


@pytest.mark.parametrize("path", [README, INTEGRATE], ids=lambda p: p.name)
def test_every_command_the_docs_name_is_one(path: Path, capsys) -> None:
    """Each ``chutes-sandboxes <word>`` of the docs answers ``--help``. ``mcp`` is left out: it
    serves until its input ends."""
    from chutes_sandboxes import cli

    words = set(
        re.findall(r"(?<![/\w.-])chutes-sandboxes ([a-z][a-z0-9-]*)", _flat(path.read_text()))
    )
    assert len(words) > 4
    for word in sorted(words - {"mcp"}):
        with pytest.raises(SystemExit) as end:
            cli.main([word, "--help"])
        assert end.value.code == 0, word


def test_the_readme_installs_the_versions_the_adapters_are_built_for() -> None:
    """The install line right above each adapter's example pins what the suites run."""
    from chutes_sandboxes.harbor import TESTED_HARBOR

    text = README.read_text()
    envs = (REPO_ROOT / "envs/verifiers-05/pyproject.toml").read_text()
    assert text.count(f"pip install harbor=={TESTED_HARBOR[1]}\n") == 2
    (pinned,) = re.findall(r"pip install (verifiers==[0-9.]+) ", text)
    assert f'"{pinned.replace("==", "[harbor]==")}"' in envs
    assert text.index(pinned) < text.index("chutes_sandboxes.verifiers.ChutesBackend")


def test_verifiers_is_installed_with_the_renderers_it_loads_with() -> None:
    """verifiers 0.4.0 to 0.5.2 take any later renderers and fail to import with 0.5."""
    for path, version in ((README, "0.5.2"), (INTEGRATE, "0.4.0")):
        lines = re.findall(r"^uv pip install (verifiers==.*)$", path.read_text(), re.M)
        assert lines == [f"verifiers=={version} 'renderers<0.5'"], path.name


def test_every_install_of_the_command_with_an_extra_names_both() -> None:
    """``uv tool install`` replaces the extras of the install before it."""
    extras = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]
    named = re.findall(
        r"uv tool install [^'\n]*'chutes-sandboxes\[([^\]]*)\]",
        README.read_text().replace("\\\n", ""),
    )
    assert named == [",".join(sorted(extras["optional-dependencies"]))] * 2


@pytest.mark.parametrize(
    "path", [README, INTEGRATE, REPO_ROOT / "docs/openapi.json"], ids=lambda p: p.name
)
def test_no_document_names_a_model_that_can_leave_the_offer(path: Path) -> None:
    """The examples name ``<model id>`` and README.md shows how to list the offered models."""
    assert not re.search(r"[A-Za-z0-9.-]+/[A-Za-z0-9.-]+-TEE\b", path.read_text())
    assert "await client.models()" in README.read_text()


def test_the_url_may_carry_the_path_prefix_the_site_serves_the_api_under() -> None:
    """On vms the client's URL is the site origin with a path prefix. README.md, INTEGRATE.md's
    section 5 and ``client.py``'s docstring say the URL is the API base URL, with the path prefix,
    which the client keeps; none says "the site origin" alone. Section 2
    names the signed-in download routes under the same base URL."""
    from chutes_sandboxes import client, hints

    readme = _flat(README.read_text())
    assert "For another site, set `CHUTES_SANDBOX_URL` to its sandbox API, without `/v1`." in readme
    assert f"https://vms.chutes.ai{hints.TOKEN_PAGE}" in readme
    variables = _flat(_sections()[5])
    assert (
        "- `CHUTES_SANDBOX_URL`: the sandbox API base URL your site gives, without `/v1`: the "
        "address the site serves the API at, with its path prefix (on vms.chutes.ai, "
        f"{hints.SITE_API_URL}; the site's origin alone is its web pages). The client keeps the "
        "prefix and appends `/v1/...`." in variables
    )
    assert "By default the origin is `CHUTES_SANDBOX_URL`'s (without any path prefix)" in variables
    install = _flat(_sections()[2])
    # Client 0.5.2: the signed-in routes, under the same base URL, and no bearer download (the
    # site serves no wheel under `/dl/`).
    assert (
        "at `$CHUTES_SANDBOX_URL` followed by `/client/download` (the client) and "
        "`/client/download/chutes-attest` (on vms.chutes.ai, "
        "https://vms.chutes.ai/api/sandbox/client/download and "
        "https://vms.chutes.ai/api/sandbox/client/download/chutes-attest). Your personal sandbox "
        "token is refused on these routes, and the site serves no wheel under `/dl/`." in install
    )
    assert "$CHUTES_SANDBOX_TOKEN" not in install
    docstring = _flat(client.__doc__ or "")
    assert (
        "**Base URL**: explicit, else ``CHUTES_SANDBOX_URL``, without ``/v1``: the address the "
        f"site serves the API at, with its path prefix (``{hints.SITE_API_URL}``" in docstring
    )
    for where, text in (
        ("README.md", readme),
        ("INTEGRATE.md", _flat(INTEGRATE.read_text())),
        ("client.py", docstring),
    ):
        assert "the site origin, without" not in text, where
        assert "site origin, no /v1" not in text, where
    assert not check_repo.HOME_PATH.search(text.encode())


# ---------------------------------------------------------- supported verifiers and Harbor versions


def test_section_3_warns_that_verifiers_0_3_1_runs_a_chutes_config_on_the_host() -> None:
    """Section 3's Driving-it bullet warns that on verifiers 0.3.1, before
    ``verifiers_provisioning()`` is first used, ``make_runtime`` turns a ``ChutesConfig`` into its
    ``SubprocessRuntime`` on the caller's host."""
    body = _flat(_sections()[3])
    assert (
        "**Never hand verifiers a `ChutesConfig` to build.** On verifiers 0.3.1, until "
        "`verifiers_provisioning()` is first used, `make_runtime` turns a `ChutesConfig` into its "
        "`SubprocessRuntime`, which runs the commands on your own host, not in a sandbox (0.4.0 "
        "refuses the type)." in body
    )


def test_section_3_names_every_host_a_node_harness_needs_on_the_default_image() -> None:
    assert (
        "Harnesses on Node, Claude Code's and Codex's among them, also need `nodejs.org` and "
        "`registry.npmjs.org`, and on `python:3.12-slim`, which has no curl, `deb.debian.org`."
        in _flat(_sections()[3])
    )


def test_the_guide_names_the_supported_versions() -> None:
    """The preamble, section 1's start bullet and sections 2, 3 and 4 name both generations of
    verifiers and both ends of the adapter's tested Harbor range."""
    from chutes_sandboxes.harbor import TESTED_HARBOR

    text = INTEGRATE.read_text()
    harbor = " to ".join(TESTED_HARBOR)
    sections = _sections()
    assert f"for verifiers (0.5.0 to 0.5.2, and 0.4.0) and Harbor ({harbor})." in _flat(
        text.split("\n## ", 1)[0]
    )
    assert (
        "In Harbor, the start is the agent phase when the task's agent policy differs from its "
        "environment policy, and otherwise `begin`." in _flat(sections[1])
    )
    assert f"as verifiers (0.5.0 to 0.5.2, or 0.4.0) or Harbor ({harbor})" in _flat(sections[2])
    assert (
        "`ChutesBackend` is the runtime for verifiers 0.5.0 to 0.5.2, and `ChutesRuntime` the one "
        "for verifiers 0.4.0." in _flat(sections[3])
    )
    assert re.findall(r"verifiers 0\.3\.\S+", text) == ["verifiers 0.3.1,"]  # the warning alone
    assert f"**Versions.** Harbor {harbor}:" in _flat(sections[4])


def test_a_graders_create_failure_in_a_task_with_steps_fails_that_step() -> None:
    """Section 4's capacity bullet: a grader that cannot be created raises ``ChutesScoredFailure``,
    the trial's exception in a task without steps; in a task with steps Harbor puts the exception
    on that step's result (``test_harbor_separate.py``
    ``test_a_grader_that_cannot_be_created_at_a_step_fails_that_step``)."""
    body = _flat(_sections()[4])
    assert (
        "raises `ChutesScoredFailure`, which is never retried, and the trial has no reward. In a "
        "task without steps it is the trial's exception. In a task with steps, at any step, an "
        "earlier one included, Harbor records it on that step's result and ends the task there: "
        "the trial has no reward and no trial-level exception." in body
    )
    assert "the trial fails with `ChutesScoredFailure`" not in body


def test_grading_wording_covers_separate_verifiers() -> None:
    """Section 7 has wording for separate verifiers, beside shared mode and patch transfer."""
    body = _flat(_sections()[7])
    assert (
        "**Separate verifier** (Harbor's separate verifier environment, section 4, and verifiers' "
        'grading in a second sandbox, section 3) is "graded in a clean grader sandbox that received '
        "only the task's declared artifacts\" and claims no more." in body
    )
    for needle in (
        "From the candidate, only those artifacts cross into the grader",
        "At an earlier step of a multi-step task the agent sandbox is still running",
        "Hosted runs with a separate verifier have passed live tests since 2026-12-28; a separate "
        "verifier in your own Harbor or verifiers run has not passed one.",
        # Hosted runs take them (the set's label), and DeepSWE's -1 is never a score.
        'A hosted trial of a set graded `separate_verifier` is "artifacts graded in a separate '
        "grader TD from the benchmark's own verifier image\" and claims no more",
        "**A reward of -1** (DeepSWE's value for grading that could not run) is a verifier "
        "failure: the trial is `failed` with `harness_error`, never scored.",
    ):
        assert needle in body, needle
    assert "hosted runs do not take them" not in body
    assert "Hosted runs take neither separate verifiers" not in _flat(_sections()[4])
    # Section 4 recommends the same description.
    assert (
        "Describe such a result as graded in a clean grader sandbox that received only the "
        "task's declared artifacts." in _flat(_sections()[4])
    )


# ---------------------------------------------------------------------------------- asset greps


def test_the_catalog_check_uses_the_shared_fixtures_platform_document(tmp_path) -> None:
    """The dev endpoints document lives in the operator overlay, not in the repository, so the
    catalog check validates rules against the platform-endpoints document inside the sandbox
    runtime's shared fixture (a test document; validated strictly). It refuses a
    platform name in recommended_allow against it; without the fixture the check fails."""
    from chutes_sandboxes import egress_plan as ep

    fixture = REPO_ROOT / check_repo.PLATFORM_ENDPOINTS_FIXTURE
    document = ep.validate_platform_endpoints(json.loads(fixture.read_text())["platform_endpoints"])
    assert document["names"] and document["cidrs"]
    assert check_repo.check_catalog(REPO_ROOT) == []
    root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "catalog", root / "catalog")
    (root / check_repo.PLATFORM_ENDPOINTS_FIXTURE).parent.mkdir(parents=True)
    shutil.copyfile(fixture, root / check_repo.PLATFORM_ENDPOINTS_FIXTURE)
    assert check_repo.check_catalog(root) == []
    catalog = json.loads((root / "catalog/sets.json").read_text())
    tb2 = next(s for s in catalog["sets"] if s["set_id"] == "terminal-bench-2")
    tb2["recommended_allow"] = [{"host": "metadata.google.internal", "ports": [443]}]
    (root / "catalog/sets.json").write_text(json.dumps(catalog, indent=2) + "\n")
    problems = check_repo.check_catalog(root)
    assert problems and "platform_endpoint" in problems[0], problems
    (root / check_repo.PLATFORM_ENDPOINTS_FIXTURE).unlink()
    assert check_repo.check_catalog(root)


def test_no_vm_runner_asset_remains() -> None:
    """The VM runner's supervisor, unit, installer, key loader, configuration example and the dev
    endpoints document are gone with the supervisor's tests; no VM asset is kept for tests. The
    seeding tool stays."""
    for rel in (
        "runners/chutes_sandboxes_runner/service.py",
        "deploy/runner",
        "tests/unit/test_runner_service.py",
    ):
        assert not (REPO_ROOT / rel).exists(), rel
    assert (REPO_ROOT / "runners/chutes_sandboxes_runner/seed.py").is_file()


def test_child_keeps_no_vm_runner_remnant() -> None:
    """``child.py`` keeps nothing of the VM runner: no ``python -m`` entry (``main``, ``__main__``)
    and no ``configure_platform_endpoints``, whose only caller was ``service.py``. What td_main uses
    from it stays."""
    import ast

    from chutes_sandboxes_runner import child

    source = (REPO_ROOT / "runners/chutes_sandboxes_runner/child.py").read_text()
    defined = {node.name for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)}
    assert not defined & {"main", "configure_platform_endpoints"}, defined
    assert "__main__" not in source and "service.py" not in source
    for name in (
        "run_trials",
        "install_redaction",
        "install_stream_redaction",
        "check_environment",
    ):
        assert callable(getattr(child, name)), name


RUNNER_SESSION_GOLDEN = "tests/fixtures/shared/sandbox_runner_v3/golden/GR-01.json"


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        pytest.param("posture", "no_new_privileges", False, id="NoNewPrivileges=yes"),
        pytest.param("posture", "read_only_root", False, id="ProtectSystem=strict"),
        # A storage assertion: the only writable store is TD memory (tmpfs), never a disk.
        pytest.param("runtime", "storage_mode", "scratch", id="storage_mode=tmpfs"),
    ],
)
def test_the_vm_units_hardening_that_still_applies_is_runner_td_posture(
    section: str, field: str, value: object
) -> None:
    """The retired VM unit's hardening that still applies is asserted on the runner TD's signed
    posture (the shared module's ``validate_session_v3`` for the corpus's v3 runner session, which
    J1's runner-chain walk applies first): a runner session without it is refused. LimitCORE=0 is
    asserted on the sandbox runtime's measured guest recipe instead
    (tools/check_runner_td_no_core.py; tests/unit/test_runner_td_no_core.py). LoadCredential (the
    VM's runner token) and UMask (other accounts on the VM) have no runner-TD counterpart: the TD
    runs one runner process and holds no runner token."""
    from chutes_sandboxes_runner import sandbox_session as ss

    golden = REPO_ROOT / RUNNER_SESSION_GOLDEN
    ss.validate_session_v3(json.loads(golden.read_text())["view"]["runner"]["session"])
    session = json.loads(golden.read_text())["view"]["runner"]["session"]
    session[section][field] = value
    with pytest.raises(ss.SessionError, match=f"session.{section}.{field}"):
        ss.validate_session_v3(session)


# ------------------------------------------------------------------------------- site artifacts


WHEELHOUSE = REPO_ROOT / "tests/fixtures/wheelhouse"
# What decides the wheel's bytes, copied into a throwaway git repository so the wheel tests run
# anywhere, offline, from the committed wheelhouse.
WHEEL_INPUTS = (
    "pyproject.toml",
    "LICENSE",
    "LICENSE-PolyForm-Shield-1.0.0",
    "README.md",
    "src/chutes_sandboxes",
    "tools/build-constraints.txt",
)
GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}


def _git(repo: Path, *args: str, date: str | None = None) -> str:
    import os

    env = dict(os.environ, **GIT_ENV)
    if date is not None:
        env.update(GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    return subprocess.run(
        ["git", "-C", str(repo), *identity, "-c", "commit.gpgsign=false", *args],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    ).stdout.strip()


def _packaged_repo(root: Path) -> Path:
    """A git repository holding this checkout's wheel inputs, committed at a fixed time."""
    root.mkdir(parents=True)
    for rel in WHEEL_INPUTS:
        source = REPO_ROOT / rel
        if source.is_dir():
            shutil.copytree(source, root / rel, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, root / rel)
    (root / "docs").mkdir()
    (root / "docs/INTEGRATE.md").write_text("docs\n")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "packaged", date="2026-10-01T00:00:00+00:00")
    return root


def _wheel(repo: Path, out: Path, cache: Path, commit: str = "HEAD") -> Path:
    return bsa.build_wheel(repo, commit, out, find_links=WHEELHOUSE, cache_dir=cache)


@pytest.fixture(scope="module")
def site_wheel(tmp_path_factory) -> Path:
    base = tmp_path_factory.mktemp("site-wheel")
    return _wheel(_packaged_repo(base / "repo"), base / "out", base / "cache")


def _build(out: Path, wheel: Path):
    return bsa.build(out, commit="a" * 40, wheel=wheel)


def _sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_early_set_passes_and_builds_are_identical(tmp_path: Path, site_wheel: Path) -> None:
    one, two = tmp_path / "one", tmp_path / "two"
    _build(one, site_wheel)
    _build(two, site_wheel)
    for path in sorted(p for p in one.rglob("*") if p.is_file()):
        assert path.read_bytes() == (two / path.relative_to(one)).read_bytes()
    assert bsa.check(one) == []
    # The task list is not an artifact (the site serves the signed generated catalog).
    assert not (one / "sets.json").exists()
    # The site gets INTEGRATE.md as committed, and never docs/EVIDENCE.md.
    assert (one / "INTEGRATE.md").read_bytes() == INTEGRATE.read_bytes()
    built = sorted(p.relative_to(one).as_posix() for p in one.rglob("*") if p.is_file())
    assert built == sorted(["MANIFEST.json", *bsa.artifact_order(bsa.project()["version"])])
    assert not any("EVIDENCE" in rel for rel in built)
    assert EVIDENCE.read_bytes() not in {path.read_bytes() for path in one.rglob("*.md")}


def test_manifest_mismatch_fails(tmp_path: Path, site_wheel: Path) -> None:
    out = tmp_path / "a"
    _build(out, site_wheel)
    (out / "INTEGRATE.md").write_text((out / "INTEGRATE.md").read_text() + "x")
    assert any("MANIFEST" in p for p in bsa.check(out))


# ------------------------------------------------------------------------------- the site wheel


def _zip_times(wheel: Path) -> set[tuple[int, ...]]:
    import zipfile

    with zipfile.ZipFile(wheel) as archive:
        return {info.date_time for info in archive.infolist()}


def test_two_builds_at_different_times_are_byte_identical(tmp_path: Path) -> None:
    """Every packaged file's mtime is touched and a fresh uv cache is used between
    the builds; every archive time is the packaged paths' last commit time, not the clock."""
    import calendar
    import os
    import time

    repo = _packaged_repo(tmp_path / "repo")
    one = _wheel(repo, tmp_path / "one", tmp_path / "cache-one")
    time.sleep(2.1)  # past the zip format's two-second time resolution
    later = time.time()
    for path in (p for rel in WHEEL_INPUTS for p in [repo / rel, *(repo / rel).rglob("*")]):
        if path.is_file():
            os.utime(path, (later, later))
    two = _wheel(repo, tmp_path / "two", tmp_path / "cache-two")
    assert one.name == two.name == "chutes_sandboxes-0.9.0-py3-none-any.whl"
    assert one.read_bytes() == two.read_bytes()
    epoch = bsa.source_date_epoch(repo, "HEAD")
    assert epoch == calendar.timegm((2026, 10, 1, 0, 0, 0))
    assert _zip_times(one) == {time.gmtime(epoch)[:6]}


def test_a_commit_touching_only_docs_gives_the_same_wheel(tmp_path, site_wheel) -> None:
    repo = _packaged_repo(tmp_path / "repo")
    first = _git(repo, "rev-parse", "HEAD")
    (repo / "docs/INTEGRATE.md").write_text("docs, later\n")
    _git(repo, "commit", "-q", "-am", "docs only", date="2026-10-05T00:00:00+00:00")
    assert bsa.source_date_epoch(repo, "HEAD") == bsa.source_date_epoch(repo, first)
    again = _wheel(repo, tmp_path / "out", tmp_path / "cache")
    assert again.read_bytes() == site_wheel.read_bytes()
    # A packaged path moves the time (and so the bytes): the version is bumped then.
    (repo / "LICENSE").write_text((repo / "LICENSE").read_text() + "\n")
    _git(repo, "commit", "-q", "-am", "packaged", date="2026-10-06T00:00:00+00:00")
    assert bsa.source_date_epoch(repo, "HEAD") > bsa.source_date_epoch(repo, first)


def test_the_wheel_holds_only_the_client_package_with_mit_metadata(site_wheel: Path) -> None:
    import zipfile

    import chutes_sandboxes

    expected = bsa.project(REPO_ROOT)
    assert expected["version"] == chutes_sandboxes.__version__ == "0.9.0"
    assert bsa.check_wheel(site_wheel.read_bytes(), expected) == []
    with zipfile.ZipFile(site_wheel) as archive:
        names = archive.namelist()
        metadata = archive.read("chutes_sandboxes-0.9.0.dist-info/METADATA").decode()
        entry_points = archive.read("chutes_sandboxes-0.9.0.dist-info/entry_points.txt").decode()
        carried = archive.read("chutes_sandboxes-0.9.0.dist-info/licenses/LICENSE")
        shield = archive.read(
            "chutes_sandboxes-0.9.0.dist-info/licenses/LICENSE-PolyForm-Shield-1.0.0"
        )
    assert all(
        n.startswith(("chutes_sandboxes/", "chutes_sandboxes-0.9.0.dist-info/")) for n in names
    )
    assert not [n for n in names if "runner" in n or "builder" in n]
    assert {"chutes_sandboxes/client.py", "chutes_sandboxes/data/SKILL.md"} <= set(names)
    assert entry_points == "[console_scripts]\nchutes-sandboxes = chutes_sandboxes.cli:main\n"
    # The metadata names MIT and, for the sandbox runtime's byte copies it holds, the PolyForm
    # Shield License 1.0.0 (PEP 639), and carries both licence files.
    assert "License-Expression: MIT AND LicenseRef-PolyForm-Shield-1.0.0\n" in metadata
    assert "License-File: LICENSE\n" in metadata
    assert "License-File: LICENSE-PolyForm-Shield-1.0.0\n" in metadata
    assert shield == (REPO_ROOT / "LICENSE-PolyForm-Shield-1.0.0").read_bytes()
    # Client 0.3.9: the verify extra pins chutes-attest (the public chutesai/chutes-attest v0.8.5,
    # 68b8c859, from client 0.7.0) and the dcap-qvl it pins; the base install keeps cryptography for
    # the signatures.
    assert "Requires-Dist: cryptography>=42\n" in metadata
    assert "Provides-Extra: verify\n" in metadata
    assert "Requires-Dist: chutes-attest==0.8.5; extra == 'verify'\n" in metadata
    assert "Requires-Dist: dcap-qvl==0.5.3; extra == 'verify'\n" in metadata
    # And the tested cryptography range (test below).
    assert "Requires-Dist: cryptography<51,>=50.0.2; extra == 'verify'\n" in metadata
    # Client 0.8.0: the retired development stack's keys are not in the wheel.
    assert not any("/publishers/sandbox-dev" in n for n in names)
    # Client 0.3.10: the vms trust built-ins, byte for byte the tree's.
    publishers = REPO_ROOT / "src/chutes_sandboxes/trust/publishers"
    with zipfile.ZipFile(site_wheel) as archive:
        for name in ("vms.pem", "vms-provenance.pem", "vms-release.json"):
            member = f"chutes_sandboxes/trust/publishers/{name}"
            assert archive.read(member) == (publishers / name).read_bytes(), name
    assert carried == (REPO_ROOT / "LICENSE").read_bytes()


def test_the_verify_extra_pins_the_cryptography_these_tests_run() -> None:
    """The verify extra pins a tested cryptography range. The AMD chain carries a certificate whose
    serial is not positive; cryptography 50.0.2 only warns when chutes-attest parses it, and says a
    future release will raise, which would fail every SEV-SNP TD's D4. The range holds the version
    these suites and the staging verifier ran (50.0.2) and stops before the next feature release
    (51). A new cryptography needs this test and the SEV-SNP vectors run again before the bound
    moves."""
    import importlib.metadata
    import tomllib

    from packaging.requirements import Requirement
    from packaging.version import Version

    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]
    pins = [r for r in project["optional-dependencies"]["verify"] if r.startswith("cryptography")]
    assert pins == ["cryptography>=50.0.2,<51"]
    # PEP 440's comparison: a post or local release such as 50.0.3.post1 or 50.0.3+local parses
    # and is in range; 51.0.0rc1 is not.
    installed = Version(importlib.metadata.version("cryptography"))
    assert installed in Requirement(pins[0]).specifier, installed


def test_integrate_states_the_cryptography_range_and_r3_for_both_kinds_of_run() -> None:
    """INTEGRATE.md, which ships to the site, names the verify extra's cryptography range, describes
    R3 for a run planned from an unsigned candidate catalog, and says what the --allow-incomplete
    line names beside R3; a model run's listed task on images its signed entry does not
    name, or on none, fails R3."""
    import tomllib

    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]
    (pin,) = [r for r in project["optional-dependencies"]["verify"] if r.startswith("cryptography")]
    install = _flat(_sections()[2])
    assert f"The extra also holds cryptography to a tested range, `{pin}` (from PyPI)" in install
    body = _flat(_sections()[9])
    for needle in (
        "**The catalog check (R3).** The catalog statement the run's specification binds is "
        "signed by the environment's catalog key and was in force when the run was created; the "
        "served task list the export carries is the one it signs; every trial's task is in that "
        "list; and the agent and grader images the specification pins for that task are the ones "
        "the list's entry for it signs.",
        "An oracle run is planned from a candidate catalog, which nothing signs: its "
        "specification names the candidate instead and pins the candidate's images.",
        "a trial task only the candidate lists leaves the check unverifiable instead of failing "
        "it, as does a listed task the candidate pins to images the signed entry does not name.",
        "A model run used the served task list, and its specification names it: a trial task "
        "outside the list fails the check, and so does a listed task pinned to images its entry "
        "does not sign, or to none.",
        "The line names each task that fails the check or leaves it unverifiable.",
        "`unverifiable, accepted by --allow-incomplete: R3 (trial task new-task not in the signed "
        "set terminal-bench-2)`",
    ):
        assert needle in body, needle
    assert "the task list it signs being the one the run used" not in body
    assert "a listed task pinned to images its entry does not sign leaves it unverifiable" not in (
        body
    )


def test_the_wheel_carries_the_readme_as_its_description(tmp_path, site_wheel) -> None:
    """README.md is the wheel's long description, so it is a packaged path: a commit
    that touches only it moves the build time (and the bytes)."""
    import email.parser
    import zipfile

    version = bsa.project(REPO_ROOT)["version"]
    with zipfile.ZipFile(site_wheel) as archive:
        text = archive.read(f"chutes_sandboxes-{version}.dist-info/METADATA").decode()
    metadata = email.parser.Parser().parsestr(text)
    assert metadata["Description-Content-Type"] == "text/markdown"
    assert metadata.get_payload().strip() == (REPO_ROOT / "README.md").read_text().strip()
    assert "README.md" in bsa.PACKAGED_PATHS
    repo = _packaged_repo(tmp_path / "repo")
    first = _git(repo, "rev-parse", "HEAD")
    (repo / "README.md").write_text((repo / "README.md").read_text() + "\nMore.\n")
    _git(repo, "commit", "-q", "-am", "readme", date="2026-10-07T00:00:00+00:00")
    assert bsa.source_date_epoch(repo, "HEAD") > bsa.source_date_epoch(repo, first)


# Run with ``-I -S``: no site, so the checkout's editable install (a .pth naming src/, builder/
# and runners/) is not on the path; only the unpacked wheel and the third-party packages are.
WHEEL_ONLY = """
import importlib.util, json, sys
wheel, purelib, task = sys.argv[1:4]
sys.path[:0] = [wheel, purelib]
import chutes_sandboxes
from chutes_sandboxes.catalog import evidence_tree
tree = evidence_tree("harbor", "terminal-bench-2", task_dir=task)
print(json.dumps({
    "builder_findable": importlib.util.find_spec("chutes_sandboxes_builder") is not None,
    "builder_loaded": sorted(m for m in sys.modules if m.startswith("chutes_sandboxes_builder")),
    "package": chutes_sandboxes.__file__,
    "tree": tree,
}))
"""


def test_the_wheels_evidence_tree_runs_without_the_builder_package(
    site_wheel: Path, tmp_path: Path
) -> None:
    """``chutes_sandboxes.catalog.evidence_tree`` imported from the built client
    wheel, in an interpreter where only the unpacked wheel and the third-party packages are
    importable, computes a Harbor task's tree (the value the checkout computes) and imports
    nothing from ``chutes_sandboxes_builder``."""
    import sysconfig
    import zipfile

    from chutes_sandboxes.catalog import evidence_tree

    unpacked = tmp_path / "wheel"
    with zipfile.ZipFile(site_wheel) as archive:
        archive.extractall(unpacked)
    task = tmp_path / "task"
    (task / "tests").mkdir(parents=True)
    (task / "task.toml").write_text("[verifier]\ntimeout_sec = 60.0\n")
    (task / "tests/test.sh").write_text("#!/bin/bash\necho ok\n")
    (task / "tests/test.sh").chmod(0o755)
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", WHEEL_ONLY, str(unpacked)]
        + [sysconfig.get_paths()["purelib"], str(task)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    report = json.loads(proc.stdout.splitlines()[-1])
    assert report["builder_findable"] is False and report["builder_loaded"] == []
    assert report["package"].startswith(str(unpacked))
    assert report["tree"] == evidence_tree("harbor", "terminal-bench-2", task_dir=task)


# ``python -m chutes_sandboxes.verify`` from the unpacked wheel, under ``-I -S`` as above.
WHEEL_VERIFY = """
import importlib.util, runpy, sys
wheel, purelib, export, roots = sys.argv[1:5]
keys = sys.argv[5:]
sys.path[:0] = [wheel, purelib]
exec(open(roots + ".py", encoding="utf-8").read())  # tee.CHILD_ROOTS and the postures
install_synthetic_roots(roots)
sys.argv = ["chutes_sandboxes.verify", export, "--environment", "vms", "--allow-incomplete"]
sys.argv += keys  # the test keys the export's releases are signed by
try:
    runpy.run_module("chutes_sandboxes.verify", run_name="__main__")
except SystemExit as exc:
    code = exc.code
print("runner_findable", importlib.util.find_spec("chutes_sandboxes_runner") is not None)
print("runner_loaded", sorted(m for m in sys.modules if m.startswith("chutes_sandboxes_runner")))
print("verify", importlib.util.find_spec("chutes_sandboxes.verify").origin.startswith(wheel))
print("reader", sys.modules["chutes_sandboxes.evidence"].__file__.startswith(wheel))
sys.exit(code)
"""


def test_the_wheels_verify_command_runs_without_the_runner_package(
    site_wheel: Path, tmp_path: Path
) -> None:
    """The built client wheel alone (with its third-party dependencies) verifies an
    evidence export: ``python -m chutes_sandboxes.verify`` reads it with the wheel's own reader
    and copy of the shared module, and imports nothing from ``chutes_sandboxes_runner``. The
    export is SR-01 as a run bundle v2 (``evidence_v2.view_members``): its TDs' synthetic quotes
    verify under the synthetic roots the child pins (``tee.CHILD_ROOTS``)."""
    import sysconfig
    import zipfile

    from tests.fakes import bundle, recorded_postures, tee
    from tests.fakes import evidence_v2 as e2

    unpacked = tmp_path / "wheel"
    with zipfile.ZipFile(site_wheel) as archive:
        archive.extractall(unpacked)
        names = archive.namelist()
    assert {"chutes_sandboxes/verify.py", "chutes_sandboxes/evidence.py"} <= set(names)
    assert "chutes_sandboxes/sandbox_session.py" in names
    export = tmp_path / "export.tar"
    synthetic = tee.SyntheticRoots()
    export.write_bytes(e2.tar(e2.view_members(synthetic, bundle.load("SR-01"))))
    roots = tmp_path / "synthetic-roots"
    roots.write_text(json.dumps(synthetic.pinned()))
    child = tee.CHILD_ROOTS + recorded_postures.CHILD_POSTURES
    (tmp_path / "synthetic-roots.py").write_text(child)
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", WHEEL_VERIFY, str(unpacked)]
        + [sysconfig.get_paths()["purelib"], str(export), str(roots)]
        + e2.keys().argv(tmp_path / "keys"),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr[-2000:]
    lines = proc.stdout.splitlines()
    assert lines[0].startswith(
        "verified: run run-sr-01 (environment vms, custom keys; tdx; Isolated VM; client_nonce "
    )
    assert lines[1:] == [
        "runner_findable False",
        "runner_loaded []",
        "verify True",
        "reader True",
    ]


def _rewritten(wheel: Path, change) -> bytes:
    import io
    import zipfile

    out = io.BytesIO()
    with zipfile.ZipFile(wheel) as source, zipfile.ZipFile(out, "w") as target:
        files = {name: source.read(name) for name in source.namelist()}
        for name, data in change(files).items():
            target.writestr(name, data)
    return out.getvalue()


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        (lambda f: {**f, "chutes_sandboxes_runner/seed.py": b"x"}, "outside chutes_sandboxes/"),
        (
            lambda f: {
                k: v.replace(b"License-Expression: MIT", b"License-Expression: GPL-3.0")
                for k, v in f.items()
            },
            "License-Expression",
        ),
        (
            lambda f: {k: v.replace(b"Version: 0.9.0", b"Version: 0.1.0") for k, v in f.items()},
            "METADATA Version",
        ),
        (
            lambda f: {k: v for k, v in f.items() if not k.endswith("licenses/LICENSE")},
            "license file",
        ),
        (
            lambda f: {
                k: v
                for k, v in f.items()
                if not k.endswith("licenses/LICENSE-PolyForm-Shield-1.0.0")
            },
            "license file",
        ),
        (
            lambda f: {k: v.replace(b"Requires-Dist: httpx>=0.27\n", b"") for k, v in f.items()},
            "Requires-Dist",
        ),
        (
            lambda f: {k: v.replace(b"==0.8.5", b"==0.3.1+cr2") for k, v in f.items()},
            "Requires-Dist",
        ),
        (
            lambda f: {k: v.replace(b"Provides-Extra: verify\n", b"") for k, v in f.items()},
            "Provides-Extra",
        ),
    ],
)
def test_check_refuses_a_wheel_that_is_not_the_client_package(site_wheel, change, needle) -> None:
    problems = bsa.check_wheel(_rewritten(site_wheel, change), bsa.project(REPO_ROOT))
    assert any(needle in problem for problem in problems), problems


def test_the_manifest_lists_the_wheel_and_check_verifies_it(tmp_path, site_wheel) -> None:
    out = tmp_path / "a"
    manifest = _build(out, site_wheel)
    rel = "wheel/chutes_sandboxes-0.9.0-py3-none-any.whl"
    listed = {item["path"]: item["sha256"] for item in manifest["artifacts"]}
    assert listed[rel] == _sha256(site_wheel) == _sha256(out / rel)
    assert bsa.check(out) == []
    (out / rel).write_bytes(_rewritten(site_wheel, lambda f: {**f, "extra.txt": b"x"}))
    problems = bsa.check(out)
    assert any("sha256 differs" in p for p in problems)
    assert any("outside chutes_sandboxes/" in p for p in problems)
    with pytest.raises(SystemExit, match="not version 0.9.0"):
        _build(tmp_path / "b", tmp_path / "chutes_sandboxes-0.1.0-py3-none-any.whl")


def test_the_export_differs_only_in_the_wheel_packages() -> None:
    import tomllib

    text = (REPO_ROOT / "pyproject.toml").read_text()
    narrowed = bsa.wheel_only_pyproject(text)
    before, after = tomllib.loads(text), tomllib.loads(narrowed)
    packages = before["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
    assert packages == [
        "src/chutes_sandboxes",
        "runners/chutes_sandboxes_runner",
        "builder/chutes_sandboxes_builder",
    ]  # the repository keeps all three for its locked environments
    assert after["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == [
        "src/chutes_sandboxes"
    ]
    after["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] = packages
    assert after == before
    for broken in (
        text.replace("[tool.hatch.build.targets.wheel]\n", "[tool.hatch.build.targets.sdist]\n"),
        text.replace("packages = [", "packages=["),  # not narrowed: refused, never guessed
    ):
        with pytest.raises(SystemExit, match="refusing to build the wheel"):
            bsa.wheel_only_pyproject(broken)


def test_a_dirty_tree_is_still_refused(tmp_path: Path) -> None:
    repo = _packaged_repo(tmp_path / "repo")
    assert bsa._commit(repo, False) == _git(repo, "rev-parse", "HEAD")
    (repo / "LICENSE").write_text("changed\n")
    with pytest.raises(SystemExit, match="dirty tree"):
        bsa._commit(repo, False)
    assert bsa._commit(repo, True) == _git(repo, "rev-parse", "HEAD")


@pytest.mark.parametrize(
    ("where", "old", "new", "needle"),
    [
        ("pyproject.toml", '"hatchling==1.32.4"', '"hatchling>=1.25"', "not an exact pin"),
        ("pyproject.toml", '"hatchling==1.32.4"', '"hatchling"', "not an exact pin"),
        ("pyproject.toml", '"hatchling==1.32.4"', '"hatchling==1.32.3"', "not pinned at 1.32.3"),
        ("tools/build-constraints.txt", "packaging==26.3", "packaging>=26", "not an exact pin"),
        ("tools/build-constraints.txt", "\nhatchling==1.32.4", "\nhatchling==1.27.0", "not pinned"),
        ("tools/build-constraints.txt", "pluggy==1.6.0 \\\n", "pluggy==1.6.0\n#", "no sha256"),
    ],
)
def test_a_build_requirement_that_is_not_an_exact_pin_fails_the_check(
    tmp_path: Path, where: str, old: str, new: str, needle: str
) -> None:
    assert check_repo.check_build_pins(REPO_ROOT) == []
    for rel in ("pyproject.toml", "tools/build-constraints.txt"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / rel, tmp_path / rel)
    target = tmp_path / where
    assert old in target.read_text()
    target.write_text(target.read_text().replace(old, new, 1))
    problems = check_repo.check_build_pins(tmp_path)
    assert any(needle in problem for problem in problems), problems
    assert check_repo.main(["--root", str(tmp_path), "--only", "build"]) == 1


def test_section_13_states_domain_lifetimes_retries_and_the_checks_before_use() -> None:
    """The domains the adapters create live 86400 s; a shared create that would outlive its domain
    is refused, and a closed, expired or too-short derived domain is replaced; a Harbor retry's own
    domain and the domain create's rate-limit wait; the signed session read before first use in
    either kind of VM, and ``boundary_mismatch`` a pre-start fault; a create that lands in a domain
    another event loop or process replaced is sent once more."""
    body = _flat(_sections()[13])
    for needle in (
        "a shared create whose own `lifetime_seconds`, counted from the create, would end after "
        "that is refused (400 `boundary_refused`, `lifetime_exceeds_domain`)",
        "a domain that is closing, closed or expired counts as none, and the new domain under "
        "that name has a new id, so no VM carries over.",
        "Every domain the adapters create asks for the longest lifetime, 86400 s "
        "(`DOMAIN_LIFETIME_SECONDS`)",
        "is closed and replaced by a new one of the same name once its remaining life no longer "
        "covers a sandbox's lifetime plus 600 s",
        "A domain you name is never closed by an adapter",
        "`harbor-<sha256(job id, NUL, trial name, NUL, trial id)[:16]>`",
        "so a retry never joins the domain, or the VM, an earlier attempt's agent ran in.",
        "A create refused at the request rate limit (429 `rate_limited`) is sent again after its "
        "`Retry-After`, within the capacity wait",
        "before anything runs in it, that its signed session names the boundary asked for",
        "a retryable `ChutesPlatformFault` whatever the candidate flag says",
        "Replacements are made one at a time only within one event loop.",
        "so one sent after another event loop or process replaced the domain it joined lands in "
        "the new domain: the adapters delete that sandbox before anything runs in it, join again "
        "and send the create once more.",
    ):
        assert needle in body, needle
    assert "with the defaults" not in body
