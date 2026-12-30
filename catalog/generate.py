"""Catalog generation: the private candidate catalog and the task lists built from it, catalog
X1 and X2.

``candidate`` writes ``chutes.sandbox-candidate-catalog.v1`` (``catalog/candidate.schema.json``).
It is never installed in the sandbox API (its task-list model refuses this schema), never
vendored to the site and never copied to a runner as ``sets.json``. ``sets --mode x1|x2`` builds
``sets.json`` from it (below; there is no default mode).

    python catalog/generate.py candidate --task-list catalog/sets.json --task-list-sha256 <sha> \\
        --work <dir> --out <candidate.json> [--records <file|dir> ...] \\
        [--allow-file <json>] [--generated-store <dir>]

- **Harbor sets** (every Harbor set of the task list): one fetch of the set's source at its
  pin (``materialize.fetch_source``: a repository by ``fetch_paths``, networked for a remote; a
  ``generated`` set's archive ``<--generated-store>/<sha256>.tar``, checked by
  ``catalog.extract_generated``), then **every** task directory at the pin (one with a
  ``task.toml``; for a set of ``materialize.NESTED_TASK_SETS`` each one at the set's depth, its
  leaf the task id, unique, and its path still ``<set path>/<task_id>``): its ``tree_sha256``,
  its ``tests/`` tree, its declared ``docker_image`` and its images per variant
  (``agent_ready``, and ``grader_ready`` on a patch-transfer or separate-verifier set: a separate
  verifier's grader_ready is the task's own verifier image, catalog.GRADER_IMAGE_MODES), null
  until a registered build record is given (``--records``: SL-14 record files, or directories
  of ``*.record.json``). A task with a registered ``openshell_ready``
  record (the image for an OpenShell variant run's agent, built over its ``agent_ready``) also
  carries that build as ``images.openshell_ready``; without one the key is absent. The record's
  ``openshell.agent_ready_digest`` must be the digest of the task's listed agent_ready, else
  nothing is written. A patch-transfer task also carries ``has_install_step``: whether its test.sh
  at the pin has an install line (``install_step``; one the extraction refuses counts), except
  false on a set of ``INSTALL_EVIDENCE_EXEMPT_SETS`` (SWE-bench Multilingual). A record must
  name the set's pin and
  the task's path, and its ``source.tree_sha256`` must equal the candidate tree; otherwise nothing
  is written. Two different records for one task and variant are refused.
- ``recommended_allow`` is the task list's R, or the reviewed R per set from ``--allow-file``
  (``{"<set_id>": [rules]}``).

Identical inputs give identical bytes (sorted keys, two-space indent, one final newline). The
document passes ``validate_candidate`` before it is written; its sha256 is printed, and every
consumer pins it.

    python catalog/generate.py sets --mode x1|x2 --candidate <json> --candidate-sha256 <sha> \\
        --task-list <installed sets.json> --task-list-sha256 <sha> \\
        --reviewed-at <UTC> --source-commit <sha> --out <sets.json> [--records ...] \\
        [--allow-file <json>] [--pins <pin set> [--pins <carried pin set> ...] \\
        [--carry <carried pin set>=<carry record> ...]] [--evidence <accepting.jsonl> ...] \\
        [--seeding-records <jsonl> ...] [--bundles <dir>] [--runner-record-sha256 <sha> ...] \\
        [--hosted-pass <json>] [--build-ledger <set_id>=<jsonl> ...] \\
        [--exclusions catalog/exclusions.json --exclusions-sha256 <sha>] \\
        [--generation-record <json>] [--named-set <set_id> ...] \\
        [--qa-packs <packs summary> --qa-packs-sha256 <sha>] \\
        [--qa-admission <json> --qa-admission-sha256 <sha> [--qa-pack-dir <dir>]]

Every task of each set's candidate entry appears exactly once, in ``tasks`` or in
``excluded_tasks`` with the first reason by precedence (``EXCLUSION_REASONS``); ``excluded.other``
is the length of ``excluded_tasks``. Output sets are in the installed task list's order. A set's
note is its pin, mode and counts, then the facts file's reviewed ``set_notes`` text for the set, if
any (``load_set_notes``: the drift pins, the Go module-graph limit); a note for a set outside
the task list is not read, as facts for such a set are not. A noted set's note is
at most ``set_note_max(set_id)`` characters: ``SET_NOTE_MAX`` for a set id of up to
``NOTED_SET_ID_MAX`` characters, less for a longer id or a set whose no-reference note comes first.

The same reviewed facts file gives, in x2, the new sets' fields (the sandbox API reads them):
``set_fields`` (``{"<set_id>": {"headline": "pass_rate"|"mean_reward",
"labels": [{"label": "fixed_clock", "text": ...}]}}``, ``load_set_fields``) set on the set, and
``agent_network`` (``[{set_id, task_id, reason, source}]``, ``load_agent_network``) set on that
listed Harbor task as ``{"label": "public_internet", "reason"}``. Neither is ever inferred; an
entry for a set outside the task list is not read; in x2 the installed list's own values of these
fields are not carried over (the facts file is their one source). The same file gives, in x2, four
more reviewed values per task (client 0.8.11; the last two 0.8.13):

- ``grading_network`` (``[{set_id, task_id, hosts, reason, source}]``, ``load_grading_network``):
  the exact hosts a patch-transfer task's grader may reach. The task needs a
  ``grading_needs_network`` fact beside it. The task's expected key then has the grader plan of
  those hosts, so only a run graded through them lists it. The task's entry carries the network
  whether it is listed or excluded: excluded ``grading_needs_network`` until such evidence is
  given, which lets the API grade its re-admission oracle run through the signed hosts. A list
  that excludes the task with its hosts and a later one that lists it come from the same facts
  file; only the evidence differs. Once a run through the hosts did not list the task, its detail
  says that instead of the fact's own text (whose reference runs passed). A hard reason (a refused build, another hard fact) still
  excludes the task under that reason, without the hosts.
- ``storage_class`` (``[{set_id, task_id, storage_class, source}]``, ``load_storage_class``): the
  storage a Harbor task's isolated sandboxes run on (``scratch``) whatever their image's size. The
  task's entry carries it, listed or excluded. Oracle-run evidence lists a task only when its
  export's run spec names the same storage class for the task (none for a task without one), and
  console evidence never lists a storage-class task (a console create takes the rule by size).
- ``security_profile`` (``[{set_id, task_id, name, reason, source}]``, ``load_security_profile``):
  the named profile the agent sandbox of a shared-mode Harbor task runs in, and why it needs it.
  The task's entry carries ``{name, reason}``, listed or excluded. Evidence lists it by the storage
  class's rule: an oracle run whose export's run spec names the same profile, never a console run.
- ``grading_unanswered`` (``[{set_id, task_id, address, port, reason, source}]``,
  ``load_grading_unanswered``): the one address a patch-transfer task's grader leaves unanswered,
  because its tests need a connection that times out. The task's entry carries ``{address, port,
  reason}``, listed or excluded, and its expected key has that grader plan, so only a run graded
  with it lists the task.

In x2 a listed task whose
candidate entry has an ``openshell_ready`` build carries it as ``openshell_image`` (the image
of an OpenShell variant run's agent; absent otherwise). The output passes this package's
schema and ``validate_catalog`` (the sandbox API's start rules) before it is written; identical
inputs give identical bytes.

- **X1** (interim): each Harbor set copies its installed entries byte for byte and its R
  and status, and excludes every other candidate task as ``not_seeded`` ("X1 interim; listed at
  X2").
- **X2**: a task is listed from an accepting evidence line whose key equals the expected key
  field by field (tree, images, plans from R, and a runtime in the current cohort or a carried
  one, below), at reward
  1,000,000, with the grader install exec exiting 0 without a timeout where the candidate
  entry has an install step (``has_install_step``; a missing record is not support). An
  oracle-run line also needs its export (``--bundles``, ``<bundle_sha256>.tar``) accepted by
  the shared evaluator (``evidence.verify_export``: ``check_run_bundle`` over the export's
  bytes), in a run whose J8 and J11 pass, whose runner chain is complete and in which no rule
  fails; the trial's own complete evidence (the shared evaluation's flags), an attempt 2's own
  J10 pass and no ``allocation_unverified`` attempt 1, no deadline cut (the shared
  ``established_cut``), a signed ``completed`` claim at 1,000,000 that the sandbox API decided
  ``completed``; its runner record among ``--runner-record-sha256`` and named by the export's
  runner session; and a key equal to the one re-derived from the verified export. Exclusion
  reasons come from the build ledger, the seeding records, the candidate and the reviewed facts
  file (``catalog/exclusions.json``: monai's ``image_too_large``, Harbor's known oracle issues and
  the tasks whose grading still needs the network after the build-time prefetch,
  ``grading_host_denied``). A reviewed ``image_too_large`` or ``grading_host_denied`` fact
  excludes its task whatever the evidence: that the reference solution grades offline does not
  show that another patch would. A ``finished`` trial record whose class is ``platform_fault``,
  or that has neither a reward nor an install record, decides nothing: it holds no oracle result,
  so it is neither an oracle failure nor an install failure. A task without a reason is
  ``not_seeded``; one whose records decided nothing is recorded as untested, its detail
  ``untested: ...`` naming the cause, unless one of them is a ``failed`` run and a reviewed fact
  (``FACT_ORACLE``) names the task: then the fact gives the reason. Other record outcomes
  (``start_failed``, a second requeue) decide as before. The sets without reference
  solutions (``NO_REFERENCE_SETS``): such a set (``automationbench-public``) lists its ready
  tasks before its hosted pass (``--hosted-pass``), the set ``in_progress`` (its hosted run can
  only name listed tasks), and the pass lists the set at any reward (the pass proves the hosted
  path, not the model; its task listed); every reviewed fact of such a set is hard (there is no
  oracle to pass: a failed per-task self-check is a reviewed fact, which excludes its task), and
  oracle lines are neither required nor decide; each such set's note says so.

**Cohorts** (x2). The first ``--pins`` is the current pin set, the bytes ``GET /v1/pins`` serves.
Each further ``--pins`` is a carried pin set, and needs exactly one ``--carry <that pin set
file>=<carry record file>``; a ``--carry`` whose pin set is not a further ``--pins`` is refused.
The carry record (``chutes.sandbox-cohort-carry.v1``, ``CARRY_SCHEMA``: the targeted re-check's
machine-readable result) is read, and the run is refused unless its
``carried_pin_set_sha256`` is that pin set file's sha256, its ``current_pin_set_sha256`` the first
``--pins``' sha256, and its ``verdict`` exactly ``pass``. A line lists when its runtime is in the
current cohort or in a carried one. A listed line keeps its own key, runtime included, so a
carried line still names the pin set its evidence came from. Which cohort admitted a line never
changes the task list's bytes: with one ``--pins`` and nothing carried, the output is the same as
without cohorts.

**Exceptions**. A carry record may name per-task exceptions, ``"exceptions":
["<set_id>/<task_id>", ...]``: tasks whose outcome on the current cohort differs from the carried
one, which the carry does not cover. An excepted task is decided by the current cohort only: no
carried line lists it (from any carried pin set), and of its trial records only those whose
observed SL-10 summaries show the current pin set (``Cohort.observed``) are read. Among those, a
``failed`` record without a reward or an install record is the task's oracle failure on the
current cohort, not a record that decides nothing: the exception is the reviewed statement that the
task's own outcome changed. A ``platform_fault`` record still decides nothing. Every exception must
name a task of the candidate in a set of the task list.

**Hosted passes** (``--hosted-pass``, x2): ``{"<set_id>": {"task_id", "evidence",
"bundle_sha256"}}``. Each pass's export (``--bundles``, ``<bundle_sha256>.tar``) must be accepted by
the shared evaluator (``verify_export``) in a model run of that set whose run checks hold and whose
runner record is among ``--runner-record-sha256``; ``evidence`` is ``model`` evidence whose ``ref``
names a trial of the pass's task that the sandbox API decided ``completed`` as the runner signed
it, complete, not cut, with the evidence's reward; the runner TD and every TD of the trial have a
runtime in the current cohort (not a carried one); and the run's model calls were attested and
end-to-end encrypted, as the verified export's E2EE fields say (``_Decider.hosted_pass_ok``): the
runner's one ``run_limits`` record carries ``model_attestation`` with ``required`` true (the
runner's statement that the run's model needs attestation), and the trial's J13 is ``pass`` in
the report as the sandbox API's statements narrow it. A pass that fails any of these refuses the
run. So a run of a model that needs no attestation (OpenRouter, a Chutes model that is not TEE: no
``model_attestation``, J13 ``not_applicable``) and a run before E2EE (run spec v1 or v2: no J13 row)
give no hosted pass.

**The generation record** (``--generation-record``; ``GENERATION_SCHEMA``), required with a
``--carry`` or a ``--hosted-pass``: the list's sha256, every pin set (the current one and each
carried one with its carry record's sha256 and its exceptions) with the tasks listed from its
lines, and each hosted pass with its export. It is written after the list, and its sha256 printed
on a second line. With ``--named-set`` or ``--qa-packs`` it also names those sets and the packs
summary's sha256.

**Named sets** (``--named-set <set_id>``, x2): a set of the task list that the list
names ``in_progress`` before any of its tasks is built or admitted (the separate-verifier sets in
sequence 9: their verifier images register only against a list that names them). It has no
candidate entry (one that has is refused: its tasks are decided as any set's), no task is decided,
listed or excluded, and its shell is the task list's (R from ``--allow-file`` or the task list,
grading hosts by the shared-Harbor rule, the reviewed note and fields). Without the option a set
with no candidate entry is refused as before.

**QA sets** (``--qa-packs <packs summary> --qa-packs-sha256 <sha>``, x2): one ``harness: qa`` set
per hosted set of ``chutes_sandboxes.qa``'s ``sources.json`` (its key is the set id the packs'
headers name), after the task list's sets, in that file's order, ``in_progress`` (``QA_STATUS``).
Its ``qa`` object is written from the pins
(source, licence, terms, canary, harness, converter, method, samples, ``replies_visible``), the
packs summary (per configuration its pack header's sha256 and the index, keys and scan files'
sha256s and item count: digests and counts only, never a pack's contents), the runner's QA
constants (the judge default, its settings and the call deadline) and the pinned judge templates'
digests. Every hosted configuration needs its pack, each pack's items and ``replies_visible`` must
equal the pins', and a pack of a configuration that is not hosted is refused. A set whose
configurations come from more than one dataset repository names the first one's as its source and
lists every file, a file of another repository as ``<repository>@<revision>/<path>``; its note
names each configuration's source. A task list that already holds a qa set is refused: its qa sets
come from the packs summary only.

**QA admission** (``--qa-admission <json> --qa-admission-sha256 <sha>``, x2 with ``--qa-packs``
and ``--generation-record``): the input that lists a QA set. It changes only a
QA set's ``status`` (``in_progress`` to ``listed``): a listed QA set has no tasks, as the client's
``validate_catalog`` and the API's start check accept. The input (``chutes.qa-admission.v1``,
``load_qa_admission``) names, per QA set and configuration, the oracle run's export and the hosted
pass's export, each by its bundle sha256 in ``--bundles``, and for a judged set (``hle_judge``,
``healthbench_rubric``) its calibration record (``chutes.qa-calibration.v1``) by path, relative to
the input's directory, and sha256. A set is ``listed`` only when every configuration of its entry
has an accepted oracle and an accepted pass and, for a judged set, its calibration record passed
over a sample of at least ``QA_CALIBRATION_MIN_ITEMS`` (200) items (summed over its configurations);
otherwise it stays ``in_progress``, and the generator's log (standard error) says why, one line per
QA set, ids, digests and counts only (``qa-admission <set_id>: ...``). A set the input names with
only some of its configurations stays ``in_progress`` (graphwalks until gt128k is admitted). Every
export and record the input names is checked whether or not its set can list, and one that fails a
check refuses the run, naming why, as a refused hosted pass does:

- **the oracle** (``_Decider.qa_oracle_ok``): accepted by the shared evaluator (``verify_export``)
  with its run checks (J8, J11, the runner chain, no rule failing), the signed manifest
  ``completed`` and not stopped; an ``oracle`` run with no model and no ``model_call`` record; a run
  of the set's configuration whose pack, index, keys and scan digests, method, ``replies_visible``
  and call deadline are the set entry's; its spec naming each of the configuration's items once
  (the entry's item count), each item's final attempt decided ``completed`` at 1,000,000 (complete,
  not cut), every ``qa_grade`` of those attempts at 1,000,000, and their J15 ``pass`` (with the
  export's ``qa/index.json``: no model call, every grade bound to the signed key digest); its
  runner record among ``--runner-record-sha256`` and its runner TD in the current cohort.
- **the pass** (``_Decider.qa_pass_ok``): the same export, run, manifest, configuration and runner
  checks; a model run whose judge is the set's default judge as the API signs it (``qa_spec_judge``;
  none for a method graded by code); the runner's ``run_limits.model_attestation.required`` true
  and, for each decided item, J13 ``pass`` (its calls attested and end-to-end encrypted, as
  ``hosted_pass_ok`` requires of a Harbor pass) or, for a set whose replies are withheld by rule
  (``replies_visible`` none or owner: hle, gpqa, healthbench), J13 ``withheld`` (every check holds
  and the decrypted reply is withheld from the export), whose count is recorded; at
  least ``qa_pass_min_items`` items decided ``completed`` as the runner signed them in their final
  attempts (complete, not cut): 50, and 5 for graphwalks-gt128k; R9
  ``pass``: the client's ``qa.recheck.recheck_qa`` over the verified export with the configuration's
  pack from ``--qa-pack-dir <dir>/<configuration>`` (the shared J15 with the pack's index and scan,
  every withheld request rebuilt to the signed bytes; a judge request over a reply the export
  withholds by rule counts as withheld, not failed); and for a judged set its judge's calls
  attested as the run model's (``judge_attestation_problem``: R9's judge label attested, and the
  judge's own recorded prepare). The pack is read in process; only digests and counts
  are printed. The run's score is recorded, not required.
- **the calibration record** (``check_qa_calibration``): its sha256
  the input's; the producer's canonical bytes (``canonical_bytes``; one final newline allowed);
  exactly the record's fields, digests, counts and grades only; ``set_id`` the set's; ``judge`` the
  set entry's default judge (provider, model, settings exactly the entry's) and
  ``template_sha256``; ``configs`` exactly the set's configurations, each with the entry's
  ``pack_sha256`` and a positive sample; each case kind once and graded at most once per sampled
  item; ``agreement_micros`` recomputed from ``cases`` (floor(1e6 x sum(agree) / sum(n))),
  ``unparseable`` within the disagreements, ``threshold_micros`` 980,000, and ``passed`` true only
  at an agreement of at least the threshold, with a case kind graded for every sampled item and both
  expected verdicts each under 98% of the cases (so a judge answering one verdict to every case
  cannot pass). A record with ``passed`` false is consistent with any agreement (the tool's
  partial record at its spend cap) and keeps its set ``in_progress``, as does a passed record over a
  sample under 200 items. The split of HLE's sample across its two configurations is the producer's
  (not checked here). A refusal names the field, never a value or key of the record.

A calibration record for a set graded by code, a set or configuration the list does not hold, a
pass without ``--qa-pack-dir`` and a malformed input refuse the run. The generation record names
the input's sha256 and, per QA set, its status and why, each configuration's oracle and pass
exports (items decided, the pass's model, judge label and score, its J13 ``withheld`` count) and the
calibration record's sha256 and agreement (``qa_admission``). Without ``--qa-admission`` nothing
changes: every QA set is ``in_progress`` and the generation record has no ``qa_admission``.

**No carry**: a QA set's status is derived anew in every generation from that generation's own
``--qa-admission``; nothing is carried from an earlier list or generation record. Each later catalog
step (sequence 11 and on) re-supplies every QA admission it keeps listed (the earlier entries with
their exports and calibration records), and fresh oracle and pass exports for a configuration whose
runner TD is no longer in the then-current cohort (a pin set move, such as the move to v13): such an
export refuses the generation, and a QA set left out of the input goes back to ``in_progress``.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import sys
import tempfile
import tomllib
from collections.abc import Callable, Iterable
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "builder"))
sys.path.insert(0, str(ROOT / "runners"))

import jsonschema  # noqa: E402
from chutes_sandboxes_builder.record import build_record_sha256  # noqa: E402
from chutes_sandboxes_runner.evidence import (  # noqa: E402
    EVIDENCE_SCHEMA,
    FULL_REWARD,
    MODES,
    RECORD_SCHEMA,
    REQUEUE_REASONS,
    EvidenceError,
    VerifiedRun,
    install_record,
    oracle_key,
    read_export,
    runtime_from,
    task_tree,
    verify_export,
)
from chutes_sandboxes_runner.qa_run import CALL_DEADLINE_SECONDS, DEFAULT_JUDGE  # noqa: E402
from chutes_sandboxes_runner.qa_trials import QA_HARNESS_VERSION  # noqa: E402

from chutes_sandboxes import plans  # noqa: E402
from chutes_sandboxes import sandbox_session as ss  # noqa: E402
from chutes_sandboxes.canonical import NonCanonicalValue, canonical_bytes  # noqa: E402
from chutes_sandboxes.catalog import (  # noqa: E402
    AGENT_NETWORK,
    CANDIDATE_SCHEMA,
    EXCLUSION_REASONS,
    GPU_REQUIRED,
    GRADER_IMAGE_MODES,
    GRADING_NEEDS_NETWORK,
    HF_DATASET,
    LABEL_TEXT_MAX,
    MULTI_CONTAINER,
    OPENSHELL_IMAGE,
    OPENSHELL_READY,
    PUBLIC_INTERNET,
    QA_HARNESS,
    QA_RUNNER,
    QA_RUNNER_LABEL,
    SANDBOX_RESTRICTION,
    SECURITY_PROFILE,
    SEPARATE_VERIFIER,
    SETS_WITHOUT_REFERENCES,
    STORAGE_CLASS,
    STORAGE_CLASSES,
    TASK_LIST_SCHEMA,
    UPSTREAM_DRIFT,
    CatalogError,
    check_set_fields,
    expected_plans,
    harbor_task_path,
    install_required,
    load_catalog_file,
    security_profile_problem,
    validate_candidate,
    validate_catalog,
)
from chutes_sandboxes.harbor_install import (  # noqa: E402
    INSTALL_EVIDENCE_EXEMPT_SETS,
    InstallRefused,
    install_script,
    install_step,
)
from chutes_sandboxes.qa import CONVERTER_VERSION  # noqa: E402
from chutes_sandboxes.qa.convert import sources as qa_sources  # noqa: E402
from chutes_sandboxes.qa.recheck import ATTESTED_JUDGE, recheck_qa  # noqa: E402
from chutes_sandboxes.qa.templates import TEMPLATE_SHA256  # noqa: E402
from chutes_sandboxes.reference import InvalidReference, normalize  # noqa: E402
from chutes_sandboxes.tree import TreeError, tree_sha256  # noqa: E402
from chutes_sandboxes.trust.releases import VARIANT_TEE_TYPES  # noqa: E402


class GenerateError(ValueError):
    """The inputs cannot give a candidate catalog; nothing is written."""


def _materialize() -> Any:
    spec = importlib.util.spec_from_file_location(
        "chutes_sandboxes_catalog_materialize", ROOT / "catalog/materialize.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ------------------------------------------------------------------------------ the inputs


def load_records(paths: Iterable[str | Path]) -> dict[tuple[str, str, str], tuple[dict, str]]:
    """``(set, task, variant) -> (record, build_record_sha256)`` from SL-14 record files (a
    directory contributes its ``*.record.json``). Two different records for one key refuse."""
    files: list[Path] = []
    for item in paths:
        path = Path(item)
        files += sorted(path.glob("*.record.json")) if path.is_dir() else [path]
    out: dict[tuple[str, str, str], tuple[dict, str]] = {}
    for path in files:
        try:
            record = json.loads(path.read_bytes())
            sha = build_record_sha256(record)
        except (OSError, ValueError, jsonschema.ValidationError) as exc:
            raise GenerateError(f"record {path}: {str(exc)[:200]}") from None
        key = (record["set_id"], record["task_id"], record["variant"])
        if key in out and out[key][1] != sha:
            raise GenerateError(
                f"two records for {'/'.join(key)}: {out[key][1]} and {sha}; give the one to list"
            )
        out[key] = (record, sha)
    return out


# ---------------------------------------------------------------------------- the sets


def _has_install_step(task_dir: Path, set_id: str) -> bool:
    """Whether the task's install script at the pin (``install_script``: test.sh, or the eval
    script a generated SWE-bench Verified tree carries) has an install line, by ``install_step``;
    one the extraction refuses still counts (fail closed)."""
    script = install_script(task_dir, set_id)
    if not script.is_file():
        return False
    try:
        return install_step(script.read_bytes()) is not None
    except InstallRefused:
        return True


def _candidate_install_step(set_id: str, task_dir: Path) -> bool:
    """A patch-transfer candidate entry's ``has_install_step``: ``_has_install_step``, except false
    on a set of ``INSTALL_EVIDENCE_EXEMPT_SETS`` (SWE-bench Multilingual; an exemption list, so a
    new set keeps the rule fail closed)."""
    return set_id not in INSTALL_EVIDENCE_EXEMPT_SETS and _has_install_step(task_dir, set_id)


def _harbor_set(
    set_doc: dict[str, Any],
    work: Path,
    records: dict[tuple[str, str, str], tuple[dict, str]],
    fetch: Callable[[str, str, list[str], Path], Path],
    store: Path | None = None,
) -> dict[str, Any]:
    materialize = _materialize()
    set_id = set_doc["set_id"]
    repository, commit, set_path = materialize.set_source(set_doc)
    try:
        checkout = materialize.fetch_source(
            set_doc, [set_path], work / set_id, store=store, fetch=fetch
        )
    except CatalogError as exc:  # a generated set's archive (catalog.GeneratedRefused)
        raise GenerateError(f"{set_id}: {exc}") from None
    set_dir = checkout / set_path if set_path else checkout
    mode = set_doc["grading"]["mode"]
    variants = ("agent_ready", "grader_ready") if mode in GRADER_IMAGE_MODES else ("agent_ready",)
    variants += (OPENSHELL_READY,)
    tasks = []
    try:
        # A nested set (Terminal-Bench-Science): its tasks sit at its depth below the set path; the
        # task id is the leaf and the entry's path stays <set path>/<task_id> (materialize.py).
        found = materialize.harbor_task_dirs(set_dir, materialize.task_depth(set_id))
    except ValueError as exc:
        raise GenerateError(f"{set_id}: {exc}") from None
    for task_id, relative in found.items():
        task_dir = set_dir / relative
        try:
            tree = tree_sha256(task_dir)
            tests = task_dir / "tests"
            tests_tree = tree_sha256(tests) if tests.is_dir() and not tests.is_symlink() else None
        except TreeError as exc:
            raise GenerateError(f"{set_id}/{task_id}: {exc}") from None
        config = tomllib.loads((task_dir / "task.toml").read_text())
        declared = (config.get("environment") or {}).get("docker_image") or None
        path = harbor_task_path(set_path, task_id)
        images: dict[str, Any] = {"agent_ready": None, "grader_ready": None}
        for variant in variants:
            hit = records.pop((set_id, task_id, variant), None)
            if hit is None:
                continue
            record, sha = hit
            source = record["source"]
            if (source["repository"], source["commit"], source["path"]) != (
                repository,
                commit,
                path,
            ):
                raise GenerateError(f"record {sha}: its source is not {set_id}'s pin of {task_id}")
            if source["tree_sha256"] != tree:
                raise GenerateError(
                    f"record {sha}: source.tree_sha256 {source['tree_sha256']} differs from the "
                    f"candidate tree {tree} of {set_id}/{task_id}"
                )
            if variant == OPENSHELL_READY and images["agent_ready"] is not None:
                # Its record names the agent_ready digest it was built over (``openshell``): a
                # record built over another agent_ready than the one listed is never paired with it.
                base = (record.get("openshell") or {}).get("agent_ready_digest")
                if base != images["agent_ready"]["manifest_digest"]:
                    raise GenerateError(
                        f"record {sha}: the {OPENSHELL_READY} image of {set_id}/{task_id} was built "
                        f"over agent_ready {base}, not the listed "
                        f"{images['agent_ready']['manifest_digest']}"
                    )
            images[variant] = {
                "kind": "build",
                "repository": record["image"]["repository"],
                "manifest_digest": record["image"]["manifest_digest"],
                "build_record_sha256": sha,
            }
        entry = {
            "task_id": task_id,
            "path": path,
            "tree_sha256": tree,
            "tests_tree_sha256": tests_tree,
            "docker_image": declared,
            "images": images,
        }
        if mode == "patch_transfer":
            entry["has_install_step"] = _candidate_install_step(set_id, task_dir)
        tasks.append(entry)
    kind = set_doc["source"]["kind"]  # git, or generated
    return {
        "set_id": set_id,
        "harness": "harbor",
        "grading_mode": mode,
        "source": {"kind": kind, "repository": repository, "commit": commit, "path": set_path},
        "tasks": tasks,
    }


def generate_candidate(
    task_list: dict[str, Any],
    *,
    work: Path,
    records: dict[tuple[str, str, str], tuple[dict, str]] | None = None,
    allow: dict[str, list[dict[str, Any]]] | None = None,
    fetch: Callable[[str, str, list[str], Path], Path] | None = None,
    generated_store: Path | None = None,
) -> dict[str, Any]:
    """The candidate catalog document for ``task_list`` (see the module docstring).
    ``generated_store``: the local store of generated sets' archives (``<sha256>.tar``)."""
    if task_list.get("schema") != TASK_LIST_SCHEMA:
        raise GenerateError("--task-list must be a task list (chutes.sandbox-task-list.v1)")
    records = dict(records or {})
    allow = dict(allow or {})
    fetch = fetch or _materialize().fetch_paths
    known = {item["set_id"]: item for item in task_list["sets"]}
    unknown = sorted(set(allow) - set(known))
    if unknown:
        raise GenerateError(f"--allow-file names sets that are not in the task list: {unknown}")
    harbor = {
        item["set_id"]: _harbor_set(item, Path(work), records, fetch, generated_store)
        for item in task_list["sets"]
        if item["harness"] == "harbor"
    }
    if records:
        names = ", ".join("/".join(key) for key in sorted(records))
        raise GenerateError(f"records for no candidate task and variant: {names}")
    sets = []
    for item in task_list["sets"]:
        built = harbor.get(item["set_id"])
        if built is None:
            continue
        built["recommended_allow"] = allow.get(item["set_id"], item["recommended_allow"])
        sets.append(built)
    doc = {"schema": CANDIDATE_SCHEMA, "sets": sets}
    try:
        validate_candidate(doc)
    except (CatalogError, jsonschema.ValidationError) as exc:
        raise GenerateError(f"the generated candidate catalog is invalid: {exc}") from None
    return doc


def candidate_bytes(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _cmd_candidate(args: argparse.Namespace) -> int:
    try:
        task_list = load_catalog_file(Path(args.task_list), args.task_list_sha256)
    except CatalogError as exc:
        raise GenerateError(str(exc)) from None
    allow = json.loads(Path(args.allow_file).read_text()) if args.allow_file else None
    doc = generate_candidate(
        task_list,
        work=Path(args.work),
        records=load_records(args.records),
        allow=allow,
        generated_store=Path(args.generated_store) if args.generated_store else None,
    )
    data = candidate_bytes(doc)
    write_atomic(Path(args.out), data)
    print(f"ok {hashlib.sha256(data).hexdigest()} {args.out}")
    return 0


# ------------------------------------------------------------------- sets --mode x1|x2

X1_HELD = "X1 interim; listed at X2"
# A start failure the sandbox API reports for image staging or scratch (pending_image_roll).
STAGING_CODES = frozenset({"image_pull_failed"})
EXCLUSIONS_SCHEMA = "chutes.sandbox-catalog-exclusions.v1"
_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


def _jsonl(paths: Iterable[str | Path]) -> list[tuple[str, int, dict[str, Any]]]:
    out = []
    for item in paths:
        for number, line in enumerate(Path(item).read_text().splitlines(), start=1):
            if not line.strip():
                continue
            try:
                doc = json.loads(line)
            except ValueError:
                raise GenerateError(f"{item}:{number}: not JSON") from None
            if not isinstance(doc, dict):
                raise GenerateError(f"{item}:{number}: not a JSON object")
            out.append((str(item), number, doc))
    return out


def load_evidence(paths: Iterable[str | Path]) -> list[dict[str, Any]]:
    """The seeding tool's evidence lines (``chutes.sandbox-seeding-evidence.v1``). Any line
    from a discovery sweep, or without ``sweep``, refuses the whole run before anything is
    written: only accepting-sweep files are given."""
    lines = []
    for where, number, doc in _jsonl(paths):
        if doc.get("schema") != EVIDENCE_SCHEMA:
            raise GenerateError(f"{where}:{number}: not a seeding evidence line")
        if doc.get("sweep") != "accepting":
            raise GenerateError(
                f"{where}:{number}: sweep {doc.get('sweep')!r} is not accepting; discovery "
                "evidence never lists a task"
            )
        if doc.get("mode") not in MODES or not isinstance(doc.get("evidence"), dict):
            raise GenerateError(f"{where}:{number}: a bad seeding evidence line")
        lines.append(dict(doc, _where=f"{where}:{number}"))
    return lines


def load_seeding_records(paths: Iterable[str | Path]) -> list[dict[str, Any]]:
    """The seeding tool's trial records; as for evidence, accepting sweeps only."""
    records = []
    for where, number, doc in _jsonl(paths):
        if doc.get("schema") != RECORD_SCHEMA:
            raise GenerateError(f"{where}:{number}: not a seeding record")
        if doc.get("sweep") != "accepting":
            raise GenerateError(
                f"{where}:{number}: sweep {doc.get('sweep')!r} is not accepting; discovery "
                "records never decide a task"
            )
        records.append(doc)
    return records


def load_build_outcomes(specs: Iterable[str]) -> dict[tuple[str, str], list[str]]:
    """``<set_id>=<ledger.jsonl>``: the batch driver's ledger for that set; each
    ``task_refused`` line gives an outcome-derived reason: the builder's leak check, a
    size refusal (the planner's or the uncompressed-size cap), or any other build failure."""
    out: dict[tuple[str, str], list[str]] = {}
    for spec in specs:
        set_id, sep, path = spec.partition("=")
        if not sep or not set_id or not path:
            raise GenerateError(f"--build-ledger {spec!r}: give <set_id>=<path>")
        for _where, _number, doc in _jsonl([path]):
            if doc.get("event") != "task_refused":
                continue
            message = str(doc.get("reason") or "")
            if message.startswith("leak check"):
                reason = "leak_check_refused"
            elif message.startswith("image_too_large") or "uncompressed-size cap" in message:
                reason = "image_too_large"
            else:
                reason = "build_failed"
            out.setdefault((set_id, str(doc["task_id"])), []).append(reason)
    return out


# Reasons a reviewed fact may give (catalog/exclusions.json); every other reason is derived from
# build, import, start and seeding outcomes. grading_host_denied: a task whose grading still needs
# the network after the build-time prefetch, by task id, with its cited reason. Those two exclude
# whatever the evidence (FACT_HARD): the prefetch holds what the reference solution's grading
# fetches, so an accepting oracle line shows only that the reference grades offline, not that
# another patch does. A known oracle issue only names an oracle failure.
# The three precise reasons come from reviewed facts only, never from records.
# ``grading_needs_network`` (the task's own tests call live hosts at grading) is hard, as
# ``grading_host_denied`` is, and names its task, unless the facts file also gives the task its
# reviewed hosts (``grading_network``): then it excludes the task only until a run graded through
# those hosts passes; ``sandbox_restriction`` and ``upstream_drift``,
# like a known oracle issue, give their reason only when the oracle did not pass (``FACT_ORACLE``),
# so a later passing run lists the task without editing the fact.
# Terminal-Bench 3.0/4.0/4.1: ``multi_container`` and ``gpu_required``, the tasks the sandbox cannot
# host by their shape, are hard and name their task (catalog/tb34_data.py writes them from the
# pinned trees).
FACT_REASONS = (
    "image_too_large",
    MULTI_CONTAINER,
    GPU_REQUIRED,
    "upstream_known_oracle_issue",
    "grading_host_denied",
    GRADING_NEEDS_NETWORK,
    SANDBOX_RESTRICTION,
    UPSTREAM_DRIFT,
)
FACT_HARD = (
    "image_too_large",
    MULTI_CONTAINER,
    GPU_REQUIRED,
    "grading_host_denied",
    GRADING_NEEDS_NETWORK,
)
FACT_ORACLE = ("upstream_known_oracle_issue", SANDBOX_RESTRICTION, UPSTREAM_DRIFT)
# The facts that name their task (``match`` by ``task_id``, never a prefix).
FACT_BY_TASK = ("grading_host_denied", GRADING_NEEDS_NETWORK, MULTI_CONTAINER, GPU_REQUIRED)


def load_exclusions(path: str | Path, sha256: str) -> list[dict[str, Any]]:
    """The reviewed facts (``catalog/exclusions.json``), pinned by sha256: the monai entry,
    Harbor's recorded known oracle issues and the tasks whose grading still needs the network.
    Nothing else may come from it."""
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise GenerateError("exclusions sha256 mismatch")
    doc = json.loads(data)
    if doc.get("schema") != EXCLUSIONS_SCHEMA:
        raise GenerateError("--exclusions is not the reviewed exclusions file")
    facts = []
    for fact in doc["facts"]:
        if fact["reason"] not in FACT_REASONS:
            raise GenerateError(f"exclusions: {fact['reason']} is derived from outcomes only")
        if set(fact["match"]) - {"task_id", "docker_image_prefix"} or len(fact["match"]) != 1:
            raise GenerateError("exclusions: match by task_id or docker_image_prefix")
        if fact["reason"] in FACT_BY_TASK and "task_id" not in fact["match"]:
            raise GenerateError(f"exclusions: a {fact['reason']} fact names its task")
        if not fact.get("source"):
            raise GenerateError("exclusions: every fact cites its source")
        facts.append(fact)
    return facts


# ``listed_notes`` (``{"<set_id>": {"<task_id>": "<text>"}}``) is what a set's note says of one task
# only in a list that lists it, such as a repair of its grader image: a list that still excludes the
# task carries no repaired image. A set's note and its listed notes share one cap.
#
# The reviewed disclosure a set's note carries after its counts (the widened Terminal-Bench host
# lists, the upstream-drift pins and the Go module-graph limit), the facts file's
# optional ``set_notes`` (``{"<set_id>": "<text>"}``), pinned with it. Its cap, ``SET_NOTE_MAX``,
# is derived from ``EXCLUSION_REASONS`` (``_note_room``, after ``_set_note``).


def _facts_doc(path: str | Path, sha256: str) -> dict[str, Any]:
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise GenerateError("exclusions sha256 mismatch")
    doc = json.loads(data)
    if not isinstance(doc, dict):
        raise GenerateError("--exclusions is not the reviewed exclusions file")
    return doc


def load_set_notes(path: str | Path, sha256: str) -> dict[str, str]:
    """The facts file's ``set_notes``, pinned by its sha256 (``load_exclusions``'s file); each
    note at most ``set_note_max`` characters for its set."""
    notes = _facts_doc(path, sha256).get("set_notes", {})
    if not isinstance(notes, dict):
        raise GenerateError("exclusions: set_notes is {set_id: text}")
    for set_id, text in notes.items():
        cap = set_note_max(str(set_id))
        if not isinstance(text, str) or not text.strip() or len(text) > cap:
            raise GenerateError(f"exclusions: set_notes[{set_id!r}] is 1 to {cap} characters")
    return dict(notes)


def load_listed_notes(path: str | Path, sha256: str) -> dict[str, dict[str, str]]:
    """The facts file's ``listed_notes``, pinned with it: per set and task a text the set's note
    carries only when the list lists the task. With all of them the note is within its cap."""
    notes = _facts_doc(path, sha256).get("listed_notes", {})
    whole = load_set_notes(path, sha256)
    if not isinstance(notes, dict):
        raise GenerateError("exclusions: listed_notes is {set_id: {task_id: text}}")
    for set_id, tasks in notes.items():
        texts = list(tasks.values()) if isinstance(tasks, dict) else []
        if not texts or not all(isinstance(text, str) and text.strip() for text in texts):
            raise GenerateError(f"exclusions: listed_notes[{set_id!r}] is {{task_id: text}}")
        cap, base = set_note_max(str(set_id)), whole.get(set_id)
        length = len(" ".join([*([base] if base else []), *texts]))
        if length > cap:
            raise GenerateError(
                f"exclusions: the notes of {set_id!r} together are over {cap} characters ({length})"
            )
    return copy.deepcopy(notes)


SET_FIELD_KEYS = ("headline", "labels", "agents")
AGENT_NETWORK_KEYS = ("reason", "set_id", "source", "task_id")


def load_set_fields(path: str | Path, sha256: str) -> dict[str, dict[str, Any]]:
    """The facts file's ``set_fields``, pinned with it:
    ``{"<set_id>": {"headline"?: "pass_rate"|"mean_reward", "labels"?: [{label, text}]}}``,
    each checked as the task list checks it (``catalog.check_set_fields``)."""
    fields = _facts_doc(path, sha256).get("set_fields", {})
    if not isinstance(fields, dict):
        raise GenerateError("exclusions: set_fields is {set_id: {headline, labels}}")
    for set_id, entry in fields.items():
        if not isinstance(entry, dict) or not entry or set(entry) - set(SET_FIELD_KEYS):
            raise GenerateError(
                f"exclusions: set_fields[{set_id!r}] holds headline, labels or agents"
            )
        try:
            check_set_fields(f"exclusions: set_fields[{set_id!r}]", entry)
        except CatalogError as exc:
            raise GenerateError(str(exc)) from None
    return {set_id: copy.deepcopy(entry) for set_id, entry in fields.items()}


def load_agent_network(path: str | Path, sha256: str) -> dict[tuple[str, str], str]:
    """The facts file's ``agent_network``, pinned with it: one entry per
    task, ``{set_id, task_id, reason, source}`` (the reason 1 to 256 characters, the source
    cited), as ``(set_id, task_id) -> reason``. Never inferred: only these entries put
    ``agent_network`` on a task."""
    entries = _facts_doc(path, sha256).get(AGENT_NETWORK, [])
    if not isinstance(entries, list):
        raise GenerateError(f"exclusions: {AGENT_NETWORK} is a list of entries")
    out: dict[tuple[str, str], str] = {}
    for entry in entries:
        if not isinstance(entry, dict) or tuple(sorted(entry)) != AGENT_NETWORK_KEYS:
            raise GenerateError(
                f"exclusions: an {AGENT_NETWORK} entry is {{set_id, task_id, reason, source}}"
            )
        set_id, task_id, reason = entry["set_id"], entry["task_id"], entry["reason"]
        if not all(isinstance(entry[key], str) and entry[key] for key in AGENT_NETWORK_KEYS):
            raise GenerateError(f"exclusions: an {AGENT_NETWORK} entry has an empty field")
        if len(reason) > LABEL_TEXT_MAX:
            raise GenerateError(
                f"exclusions: {AGENT_NETWORK} {set_id}/{task_id}: the reason is over "
                f"{LABEL_TEXT_MAX} characters"
            )
        if (set_id, task_id) in out:
            raise GenerateError(f"exclusions: {AGENT_NETWORK} names {set_id}/{task_id} twice")
        out[(set_id, task_id)] = reason
    return out


def _task_entries(path: str | Path, sha256: str, name: str, keys: tuple[str, ...]) -> list[dict]:
    """The facts file's list ``name``, pinned with it: objects of exactly ``keys``, each naming a
    set, a task and its cited source, no task twice."""
    entries = _facts_doc(path, sha256).get(name, [])
    if not isinstance(entries, list):
        raise GenerateError(f"exclusions: {name} is a list of entries")
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        if not isinstance(entry, dict) or tuple(sorted(entry)) != keys:
            raise GenerateError(f"exclusions: a {name} entry is {{{', '.join(keys)}}}")
        if not all(isinstance(entry[k], str) and entry[k] for k in ("set_id", "task_id", "source")):
            raise GenerateError(f"exclusions: a {name} entry has an empty field")
        where = (entry["set_id"], entry["task_id"])
        if where in seen:
            raise GenerateError(f"exclusions: {name} names {'/'.join(where)} twice")
        seen.add(where)
    return entries


GRADING_NETWORK_FACT_KEYS = ("hosts", "reason", "set_id", "source", "task_id")
STORAGE_CLASS_FACT_KEYS = ("set_id", "source", STORAGE_CLASS, "task_id")
SECURITY_PROFILE_FACT_KEYS = ("name", "reason", "set_id", "source", "task_id")
GRADING_UNANSWERED_FACT_KEYS = ("address", "port", "reason", "set_id", "source", "task_id")


def load_grading_network(path: str | Path, sha256: str) -> dict[tuple[str, str], dict[str, Any]]:
    """The facts file's ``grading_network``: ``(set_id, task_id) -> {label, hosts, reason}``, the
    task list's object, each checked as the list checks it (``plans.grading_network_problem``).
    Never inferred: only these entries put a grading network on a task."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in _task_entries(path, sha256, plans.GRADING_NETWORK, GRADING_NETWORK_FACT_KEYS):
        network = {
            "label": plans.ONLINE_GRADING,
            "hosts": copy.deepcopy(entry["hosts"]),
            "reason": entry["reason"],
        }
        problem = plans.grading_network_problem(network)
        if problem is not None:
            raise GenerateError(
                f"exclusions: {plans.GRADING_NETWORK} {entry['set_id']}/{entry['task_id']}: "
                f"{problem}"
            )
        out[(entry["set_id"], entry["task_id"])] = network
    return out


def load_storage_class(path: str | Path, sha256: str) -> dict[tuple[str, str], str]:
    """The facts file's ``storage_class``: ``(set_id, task_id) -> class``, one of the task list's
    (``catalog.STORAGE_CLASSES``). Never inferred: only these entries put one on a task."""
    out: dict[tuple[str, str], str] = {}
    for entry in _task_entries(path, sha256, STORAGE_CLASS, STORAGE_CLASS_FACT_KEYS):
        value = entry[STORAGE_CLASS]
        if not isinstance(value, str) or value not in STORAGE_CLASSES:
            raise GenerateError(
                f"exclusions: {STORAGE_CLASS} {entry['set_id']}/{entry['task_id']} is one of "
                f"{', '.join(STORAGE_CLASSES)}"
            )
        out[(entry["set_id"], entry["task_id"])] = value
    return out


def load_grading_unanswered(path: str | Path, sha256: str) -> dict[tuple[str, str], dict[str, Any]]:
    """The facts file's ``grading_unanswered``: ``(set_id, task_id) -> {address, port, reason}``,
    each checked as the task list checks it (``plans.grading_unanswered_problem``). Never
    inferred."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in _task_entries(
        path, sha256, plans.GRADING_UNANSWERED, GRADING_UNANSWERED_FACT_KEYS
    ):
        value = {name: entry[name] for name in ("address", "port", "reason")}
        problem = plans.grading_unanswered_problem(value)
        if problem is not None:
            raise GenerateError(
                f"exclusions: {plans.GRADING_UNANSWERED} {entry['set_id']}/{entry['task_id']}: "
                f"{problem}"
            )
        out[(entry["set_id"], entry["task_id"])] = value
    return out


def load_security_profile(path: str | Path, sha256: str) -> dict[tuple[str, str], dict[str, str]]:
    """The facts file's ``security_profile``: ``(set_id, task_id) -> {name, reason}``, a name of
    the task list's (``catalog.SECURITY_PROFILES``) and a reason of 1 to 256 characters. Never
    inferred: only these entries put a profile on a task."""
    out: dict[tuple[str, str], dict[str, str]] = {}
    for entry in _task_entries(path, sha256, SECURITY_PROFILE, SECURITY_PROFILE_FACT_KEYS):
        value = {"name": entry["name"], "reason": entry["reason"]}
        shared_mode = {"harness": "harbor", "grading": {"mode": "shared"}}
        problem = security_profile_problem(
            shared_mode, {"task_id": entry["task_id"], SECURITY_PROFILE: value}
        )
        if problem is not None:
            raise GenerateError(
                f"exclusions: {SECURITY_PROFILE} {entry['set_id']}/{entry['task_id']}: {problem}"
            )
        out[(entry["set_id"], entry["task_id"])] = value
    return out


PIN_SET_SCHEMA = "chutes.sandbox-pin-set.v2"
TEE_TYPES = ("tdx", "sev-snp")  # pin set v2's and the key's runtime.tee_type (sets.schema.json)


class Cohort:
    """The current runtime cohort: the pin set v2 bytes ``GET /v1/pins`` served, one
    release per TEE (its standard release: an OpenShell variant release listed beside
    it is not in the cohort). A key's runtime is in it when it names the pin set's sha256, a
    TEE the pin set has a release for, that release and one of that release's measurement
    names (``runtime.tee_type``)."""

    def __init__(self, releases: dict[str, tuple[str, frozenset[str]]], sha256: str) -> None:
        self.releases, self.sha256 = releases, sha256

    @classmethod
    def from_bytes(cls, raw: bytes, what: str = "--pins") -> Cohort:
        """The cohort of pin set v2 bytes; anything else (another schema, not JSON, or a document
        without the fields read here: at least one release, each with a known ``tee_type``, a
        ``release_id`` and ``pins[].measurement_name``) is a ``GenerateError``. ``what`` names the
        input in the message (a carried pin set's ``--carry``)."""

        def malformed(why: str) -> GenerateError:
            return GenerateError(f"{what} is not a pin set v2: {why}")

        try:
            doc = json.loads(raw)
        except ValueError:
            raise malformed("not JSON") from None
        if not isinstance(doc, dict) or doc.get("schema") != PIN_SET_SCHEMA:
            raise GenerateError(f"{what} is not a pin set v2")
        listed = doc.get("releases")
        if not isinstance(listed, list) or not listed:
            raise malformed("no releases")
        releases: dict[str, tuple[str, frozenset[str]]] = {}
        for release in listed:
            if not isinstance(release, dict):
                raise malformed("a release is not an object")
            tee, release_id, pins = (release.get(k) for k in ("tee_type", "release_id", "pins"))
            if not isinstance(tee, str) or tee not in TEE_TYPES:
                raise malformed("a release has no known tee_type")
            if not isinstance(release_id, str) or not release_id or not isinstance(pins, list):
                raise malformed(f"the {tee} release has no release_id or pins")
            names = [pin.get("measurement_name") if isinstance(pin, dict) else None for pin in pins]
            if not all(isinstance(name, str) and name for name in names):
                raise malformed(f"a {tee} pin has no measurement_name")
            # A TEE's OpenShell variant release (``sandbox_variant``) is
            # listed beside its standard one; the cohort is the standard release (a variant run
            # is no leaderboard evidence, chutes-api ``batch_schemas``). An unknown variant value,
            # or a variant release of a TEE the variant has none of, is refused, as
            # ``trust.releases.parse_pin_set`` refuses it.
            variant = release.get("sandbox_variant", "standard")
            if variant not in ("standard", *VARIANT_TEE_TYPES):
                raise malformed(f"a {tee} release has no known sandbox_variant")
            if variant != "standard" and tee not in VARIANT_TEE_TYPES[variant]:
                raise malformed(f"the {variant} variant has no {tee} release")
            if variant != "standard":
                continue
            if tee in releases:
                raise GenerateError(f"{what} has two {tee} releases")
            releases[tee] = (release_id, frozenset(names))
        return cls(releases, hashlib.sha256(raw).hexdigest())

    def admits(self, runtime: Any) -> bool:
        """Whether a key's runtime is in the cohort; a malformed runtime never is."""
        if not isinstance(runtime, dict):
            return False
        tee, name = runtime.get("tee_type"), runtime.get("measurement_name")
        release = self.releases.get(tee) if isinstance(tee, str) else None
        return (
            release is not None
            and runtime.get("release_id") == release[0]
            and runtime.get("pin_set_sha256") == self.sha256
            and isinstance(name, str)
            and name in release[1]
        )

    def observed(self, record: dict[str, Any]) -> bool:
        """Whether a trial record's trial ran in the cohort, as its observations show (the seeding
        tool's per-role SL-10 summary of the sandbox API's attestation view): every sandbox role's
        summary has ``result`` ``pass``, this pin set's sha256 and one of its measurement names. The
        summary carries no release id or TEE type. A record without observations, or with a role
        whose summary is unavailable, shows no cohort."""
        observations = record.get("observations")
        if not isinstance(observations, dict) or not observations:
            return False
        names = frozenset(name for _, pinned in self.releases.values() for name in pinned)
        for observed in observations.values():
            sl10 = observed.get("sl10") if isinstance(observed, dict) else None
            name = sl10.get("measurement_name") if isinstance(sl10, dict) else None
            if not (
                isinstance(sl10, dict)
                and sl10.get("result") == "pass"
                and sl10.get("pin_set_sha256") == self.sha256
                and isinstance(name, str)
                and name in names
            ):
                return False
        return True


# The targeted re-check's machine-readable result: the fields the generator reads (``exceptions`` is
# optional). Other fields (heads, the basis, the static and live results) are the record's own.
CARRY_SCHEMA = "chutes.sandbox-cohort-carry.v1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# A carry record's exception: "<set_id>/<task_id>", in the task list's id forms (sets.schema.json).
_EXCEPTION = re.compile(r"^([a-z0-9][a-z0-9_-]{0,63})/([A-Za-z0-9][A-Za-z0-9_.-]{0,127})$")


class Carry:
    """A carried cohort: an older pin set whose lines still list, under a carry record that names
    it, the current pin set and the verdict ``pass``; except the tasks the record names in
    ``exceptions``, which the current cohort alone decides."""

    def __init__(
        self,
        cohort: Cohort,
        record_sha256: str,
        current_sha256: str,
        exceptions: frozenset[tuple[str, str]] = frozenset(),
    ) -> None:
        self.cohort, self.record_sha256, self.current_sha256 = cohort, record_sha256, current_sha256
        self.exceptions = exceptions  # (set_id, task_id)

    @classmethod
    def load(cls, pins: bytes, record: bytes, current: Cohort, where: str) -> Carry:
        """The carried cohort of ``pins`` (a pin set v2) under ``record`` (the carry record's
        bytes), checked against ``current``: the record's ``carried_pin_set_sha256`` is the pin
        set's sha256, its ``current_pin_set_sha256`` the current one's and its ``verdict`` exactly
        ``pass``; the carried pin set is not the current one. ``exceptions``, when present, is a
        list of distinct ``"<set_id>/<task_id>"``. Anything else is a ``GenerateError`` naming
        ``where``."""
        cohort = Cohort.from_bytes(pins, what=f"--carry {where}: the pin set")
        if cohort.sha256 == current.sha256:
            raise GenerateError(
                f"--carry {where}: the pin set is the current one, not a carried one"
            )
        try:
            doc = json.loads(record)
        except ValueError:
            raise GenerateError(f"--carry {where}: the carry record is not JSON") from None
        if not isinstance(doc, dict) or doc.get("schema") != CARRY_SCHEMA:
            raise GenerateError(
                f"--carry {where}: the record is not a carry record ({CARRY_SCHEMA})"
            )
        for name in ("carried_pin_set_sha256", "current_pin_set_sha256"):
            if not isinstance(doc.get(name), str) or not _HEX64.fullmatch(doc[name]):
                raise GenerateError(f"--carry {where}: the record has no {name}")
        if doc["carried_pin_set_sha256"] != cohort.sha256:
            raise GenerateError(
                f"--carry {where}: the record carries pin set {doc['carried_pin_set_sha256']}, "
                f"not this one ({cohort.sha256})"
            )
        if doc["current_pin_set_sha256"] != current.sha256:
            raise GenerateError(
                f"--carry {where}: the record's current pin set is "
                f"{doc['current_pin_set_sha256']}, not the first --pins ({current.sha256})"
            )
        if doc.get("verdict") != "pass":
            raise GenerateError(
                f"--carry {where}: the record's verdict is {doc.get('verdict')!r}, not 'pass'"
            )
        listed = doc.get("exceptions", [])
        if not isinstance(listed, list):
            raise GenerateError(
                f"--carry {where}: the record's exceptions are not a list of <set_id>/<task_id>"
            )
        exceptions: set[tuple[str, str]] = set()
        for item in listed:
            match = _EXCEPTION.fullmatch(item) if isinstance(item, str) else None
            if match is None:
                raise GenerateError(
                    f"--carry {where}: the record's exception {item!r} is not <set_id>/<task_id>"
                )
            if (match[1], match[2]) in exceptions:
                raise GenerateError(f"--carry {where}: the record names the exception {item} twice")
            exceptions.add((match[1], match[2]))
        return cls(
            cohort, hashlib.sha256(record).hexdigest(), current.sha256, frozenset(exceptions)
        )


def load_carries(
    specs: Iterable[str], carried_pins: list[bytes], current: Cohort | None
) -> list[Carry]:
    """``--carry <pin set file>=<record file>`` against the further ``--pins`` (their bytes, in
    order): one carry per further pin set and one further pin set per carry, matched by sha256;
    each carry checked by ``Carry.load``. Paths contain no ``=``."""
    specs = list(specs)
    if not specs and not carried_pins:
        return []
    if current is None:
        raise GenerateError("--carry and a further --pins need the current --pins first")
    carries: list[Carry] = []
    for spec in specs:
        parts = spec.split("=")
        if len(parts) != 2 or not all(parts):
            raise GenerateError(f"--carry {spec!r}: give <pin set file>=<carry record file>")
        pins_path, record_path = parts
        carries.append(
            Carry.load(Path(pins_path).read_bytes(), Path(record_path).read_bytes(), current, spec)
        )
    by_sha: dict[str, Carry] = {}
    for carry in carries:
        if carry.cohort.sha256 in by_sha:
            raise GenerateError(f"two --carry for pin set {carry.cohort.sha256}")
        by_sha[carry.cohort.sha256] = carry
    further = [hashlib.sha256(raw).hexdigest() for raw in carried_pins]
    if len(set(further)) != len(further):
        raise GenerateError("a further --pins is given twice")
    for sha in further:
        if sha == current.sha256:
            raise GenerateError("a further --pins is the current pin set")
        if sha not in by_sha:
            raise GenerateError(f"the further --pins {sha} has no --carry record")
    for sha in by_sha:
        if sha not in further:
            raise GenerateError(f"--carry names pin set {sha}, which is not a further --pins")
    return [by_sha[sha] for sha in further]


class SetsInputs:
    """Everything ``sets`` reads, loaded (``_cmd_sets``) or given directly (tests)."""

    def __init__(
        self,
        *,
        mode: str,
        candidate: dict[str, Any],
        task_list: dict[str, Any],
        reviewed_at: str,
        source_commit: str,
        records: dict[str, dict[str, Any]] | None = None,
        allow: dict[str, list[dict[str, Any]]] | None = None,
        evidence: list[dict[str, Any]] | None = None,
        seeding: list[dict[str, Any]] | None = None,
        bundles: Path | None = None,
        hosted_pass: dict[str, dict[str, Any]] | None = None,
        build_outcomes: dict[tuple[str, str], list[str]] | None = None,
        exclusions: list[dict[str, Any]] | None = None,
        cohort: Cohort | None = None,
        runner_records: Iterable[str] = (),
        carried: Iterable[Carry] = (),
        set_notes: dict[str, str] | None = None,
        set_fields: dict[str, dict[str, Any]] | None = None,
        agent_network: dict[tuple[str, str], str] | None = None,
        grading_network: dict[tuple[str, str], dict[str, Any]] | None = None,
        storage_class: dict[tuple[str, str], str] | None = None,
        security_profile: dict[tuple[str, str], dict[str, str]] | None = None,
        grading_unanswered: dict[tuple[str, str], dict[str, Any]] | None = None,
        listed_notes: dict[str, dict[str, str]] | None = None,
        named_sets: Iterable[str] = (),
        qa_packs: dict[str, dict[str, Any]] | None = None,
        qa_packs_sha256: str | None = None,
        qa_admission: dict[str, Any] | None = None,
        qa_pack_dir: Path | None = None,
    ) -> None:
        self.mode, self.candidate, self.task_list = mode, candidate, task_list
        self.reviewed_at, self.source_commit = reviewed_at, source_commit
        self.records = records or {}  # record sha256 -> record
        self.allow = allow or {}
        self.evidence = evidence or []
        self.seeding = seeding or []
        self.bundles = bundles
        self.hosted_pass = hosted_pass or {}
        self.build_outcomes = build_outcomes or {}
        self.exclusions = exclusions or []
        self.cohort = cohort  # the current cohort (the first --pins)
        self.runner_records = frozenset(runner_records)
        self.carried = tuple(carried)  # the carried cohorts (--carry), in --pins order
        self.set_notes = set_notes or {}  # the facts file's set_notes (load_set_notes)
        # x2: the facts file's set_fields, agent_network, grading_network, storage_class,
        # security_profile and grading_unanswered
        self.set_fields = set_fields or {}
        self.agent_network = agent_network or {}
        self.grading_network = grading_network or {}
        self.storage_class = storage_class or {}
        self.security_profile = security_profile or {}
        self.grading_unanswered = grading_unanswered or {}
        self.listed_notes = listed_notes or {}  # the facts file's listed_notes
        # x2: the sets named in_progress with no candidate entry (--named-set), and the QA packs
        # summary's configurations (load_qa_packs) and its sha256 (--qa-packs)
        self.named_sets = tuple(named_sets)
        self.qa_packs = qa_packs
        self.qa_packs_sha256 = qa_packs_sha256
        # x2: the QA admission input (load_qa_admission), the directory of the configurations'
        # packs R9 reads (--qa-pack-dir), and, once generate_sets ran, its decision per QA set
        # (admit_qa_sets), which the generation record and the log name.
        self.qa_admission = qa_admission
        self.qa_pack_dir = qa_pack_dir
        self.qa_admitted: list[dict[str, Any]] | None = None


def _image_entry(identity: dict[str, Any] | None, declared: str | None) -> dict[str, Any] | None:
    """SL-13's ``TaskImage`` for a candidate identity: a build by its record sha (with the
    declared image it was built FROM as ``upstream_reference``), an import by its digest."""
    if identity is None:
        return None
    if identity["kind"] == "build":
        upstream = None
        if declared:
            try:
                upstream = normalize(declared)
            except InvalidReference as exc:
                raise GenerateError(f"declared image {declared!r}: {exc}") from None
        return {
            "repository": identity["repository"],
            "manifest_digest": identity["manifest_digest"],
            "build_record_sha256": identity["build_record_sha256"],
            "upstream_reference": upstream,
        }
    return {
        "repository": identity["repository"],
        "manifest_digest": identity["manifest_digest"],
        "build_record_sha256": None,
        "upstream_reference": identity["source_reference"],
    }


def _openshell_image_entry(identity: dict[str, Any] | None) -> dict[str, Any] | None:
    """A listed task's ``openshell_image`` for its candidate ``openshell_ready`` build: the
    build by its record sha, ``upstream_reference`` null (its base is the task's agent_ready, which
    the record names); None without one."""
    if identity is None:
        return None
    if identity.get("kind") != "build":
        raise GenerateError(f"an {OPENSHELL_READY} image is a build, not {identity.get('kind')!r}")
    return {
        "repository": identity["repository"],
        "manifest_digest": identity["manifest_digest"],
        "build_record_sha256": identity["build_record_sha256"],
        "upstream_reference": None,
    }


def _excluded(
    task_id: str,
    reason: str,
    detail: str,
    *,
    network: dict[str, Any] | None = None,
    storage_class: str | None = None,
    security_profile: dict[str, str] | None = None,
    unanswered: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """An excluded entry. ``network``, the task's reviewed grading network, goes with the reason
    ``grading_needs_network`` only (the list's rule); ``storage_class``, ``security_profile`` and
    ``unanswered`` (its ``grading_unanswered``) with any."""
    if reason not in EXCLUSION_REASONS:
        raise GenerateError(f"unknown exclusion reason {reason!r}")
    entry: dict[str, Any] = {
        "task_id": task_id,
        "upstream_reference": None,
        "reason": reason,
        "detail": detail[:256],
    }
    if network is not None and reason == GRADING_NEEDS_NETWORK:
        entry[plans.GRADING_NETWORK] = copy.deepcopy(network)
    if storage_class is not None:
        entry[STORAGE_CLASS] = storage_class
    if security_profile is not None:
        entry[SECURITY_PROFILE] = dict(security_profile)
    if unanswered is not None:
        entry[plans.GRADING_UNANSWERED] = dict(unanswered)
    return entry


def _first(reasons: Iterable[str]) -> str | None:
    found = set(reasons)
    return next((reason for reason in EXCLUSION_REASONS if reason in found), None)


# The detail of a task no accepting evidence line names.
NO_EVIDENCE = "no accepting-sweep evidence"


def _undecided(record: dict[str, Any]) -> str | None:
    """Why a ``finished`` trial record decides nothing, or ``None`` when it decides: its class is
    ``platform_fault`` (the platform, not the oracle, failed the trial), or it carries neither a
    reward nor an install record. Such a record holds no oracle result, so it is neither an
    oracle failure nor an install failure."""
    if record.get("class") == "platform_fault":
        return "platform_fault"
    if record.get("reward_micros") is None and not record.get("install_record"):
        return f"class {record.get('class')} with no reward and no install record"
    return None


def _untested(records: list[dict[str, Any]]) -> str:
    """The detail of a task whose trial records decided nothing (``_undecided``): it stays
    untested. Names the causes and the records' detail codes (``facts``; text only)."""
    causes = sorted({str(_undecided(record)) for record in records})
    codes: set[str] = set()
    for record in records:
        found = (record.get("facts") or {}).get("detail_codes")
        if isinstance(found, list):
            codes.update(str(code) for code in found if code)
    plural = "s" if len(records) != 1 else ""
    named = "; ".join(causes) + (f"; codes {', '.join(sorted(codes))}" if codes else "")
    return f"untested: {len(records)} trial record{plural} decided nothing ({named})"


def _also_denied(detail: str, hosts: list[str]) -> str:
    """A reviewed cause's detail with the hosts the failed run was denied, at most 256 characters:
    the cause is cut before the hosts are."""
    if not hosts:
        return detail
    denied = f"; this run was also denied {', '.join(hosts[:4])}"[:160]
    return detail[: 256 - len(denied)] + denied


def _host_text(hosts: list[dict[str, Any]]) -> str:
    """``host:port/port, ...`` of a grading network's hosts."""
    return ", ".join(f"{h['host']}:{'/'.join(str(p) for p in h['ports'])}" for h in hosts)


def _denied_outside(names: Iterable[Any], allow: list[dict[str, Any]]) -> list[str]:
    """The denied names (``{host, port}``, as the seeding record holds them) that R (or a grading
    network's ``hosts``) does not admit, matched as the sandbox API's egress plan matches them."""
    plan = plans.make_plan([], allow, allow)
    outside = []
    for name in names or []:
        host, port = str(name["host"]), int(name["port"])
        if not plans.match(plan, "agent", host, port):
            outside.append(f"{host}:{port}")
    return outside


def _model_attestation(run: VerifiedRun) -> Any:
    """``model_attestation`` of the run's one verified runner ``run_limits`` record (its form:
    ``{required, measurements_call_id, measurements_sha256, measurements_bytes}``,
    which the shared module's record check admits only with ``required`` true), or ``None``
    without exactly one such record or without the field: a run whose model needs no attestation
    (OpenRouter, a Chutes model that is not TEE) or a run before E2EE. J13 reads the first such
    record; a second one is refused here (fail closed)."""
    found = [r for r in run.records if r["observer"] == "runner" and r["op"] == "run_limits"]
    if len(found) != 1 or not isinstance(found[0].get("data"), dict):
        return None
    return found[0]["data"].get("model_attestation")


def _j13(run: VerifiedRun, trial_id: str) -> str | None:
    """The trial's J13 result in the verified report as the sandbox API's statements narrow it (a
    trial rule), or ``None`` when the report has no J13 row for the trial: J13 is a rule of
    run spec v3 model runs only (the shared module's ``_Check.j13_applies``)."""
    return run.rule("J13", trial_id)


class _Decider:
    """Per-task listing and exclusion for X2."""

    def __init__(self, inputs: SetsInputs) -> None:
        self.inputs = inputs
        self._runs: dict[str, VerifiedRun | None] = {}

    def verified_run(self, sha256: str) -> VerifiedRun | None:
        """The export ``<bundles>/<sha256>.tar`` accepted by the shared evaluator, or ``None``
        (absent, another digest, or not verifiable)."""
        if sha256 not in self._runs:
            found = None
            path = self.inputs.bundles / f"{sha256}.tar" if self.inputs.bundles else None
            if path is not None and path.is_file():
                try:
                    found = verify_export(read_export(path.read_bytes()))
                except EvidenceError:
                    found = None
                if found is not None and found.sha256 != sha256:
                    found = None
            self._runs[sha256] = found
        return self._runs[sha256]

    def oracle_run_ok(self, line: dict[str, Any], set_id: str, task_id: str) -> tuple[bool, str]:
        """An oracle-run line lists only from that trial's own complete evidence and, for an
        attempt 2, its own J10 pass, in a verified run whose J8, J11 and runner chain hold and
        no rule fails; never from a deadline cut; only with the key the verified export
        gives; and only from a run whose spec names the task's storage class as the list will
        (none for a task without one)."""
        evidence, key = line["evidence"], line["evidence"]["key"]
        runner, digest = key.get("runner"), key.get("bundle_sha256")
        ref = str(evidence["ref"])
        if runner is None or digest is None or not ref.startswith("trial:"):
            return False, "an oracle-run line without its runner record, bundle or trial ref"
        runner_sha = runner.get("build_record_sha256")
        if runner_sha not in self.inputs.runner_records:
            return False, "the runner record is not a registered runner build record"
        run = self.verified_run(str(digest))
        if run is None:
            return False, "the bundle is not given or not verifiable"
        if run.runner_record_sha256 != runner_sha:
            return False, "the export's runner session names another runner record"
        spec = run.spec
        if spec.get("agent") != "oracle" or (spec.get("set") or {}).get("set_id") != set_id:
            return False, "the export is not an oracle run of the set"
        if not run.run_checks_pass():
            return False, "the run's J8, J11, runner chain or a rule did not hold"
        try:
            ran = {
                ss.task_storage_class(item)
                for item in spec.get("tasks") or []
                if isinstance(item, dict) and item.get("task_id") == task_id
            }
        except ss.SessionError:
            return False, "the export's run spec names an unknown storage class"
        if ran != {self.inputs.storage_class.get((set_id, task_id))}:
            return False, "the run's storage class for the task is not the reviewed one"
        try:
            profiles = {
                ss.task_security_profile(item)
                for item in spec.get("tasks") or []
                if isinstance(item, dict) and item.get("task_id") == task_id
            }
        except ss.SessionError:
            return False, "the export's run spec names an unknown security profile"
        reviewed = self.inputs.security_profile.get((set_id, task_id)) or {}
        if profiles != {reviewed.get("name")}:
            return False, "the run's security profile for the task is not the reviewed one"
        trials = run.trials()
        trial = trials.get(ref[len("trial:") :])
        if trial is None or trial.task_id != task_id:
            return False, "the trial is not in the export"
        if trial.deadline_cut:
            return False, "a deadline cut is neither evidence nor an oracle failure"
        if not trial.complete:
            return False, "the trial's own execution evidence is incomplete"
        if trial.attempt == 2:
            if trial.j10 != "pass":
                return False, f"an attempt 2 whose J10 is {trial.j10}"
            if any(
                t.task_id == task_id and t.attempt == 1 and t.flags.get("allocation_unverified")
                for t in trials.values()
            ):
                return False, "an attempt 2 whose attempt 1 holds an allocation_unverified create"
        if not trial.scored_completed:
            return False, "the trial was not decided completed at 1,000,000"
        try:
            # The tree from the verified export, never the line's.
            derived = oracle_key(
                run,
                trial,
                tree_sha256=task_tree(run, trial),
                runner_record_sha256=str(runner_sha),
            )
        except EvidenceError as exc:
            return False, f"the export gives no key ({exc})"
        if derived != key:
            return False, "the line's key is not the one the verified export gives"
        return True, ""

    def excepted(self, set_id: str, task_id: str) -> bool:
        """Whether a carry record names the task as an exception: the current cohort
        alone decides it."""
        return any((set_id, task_id) in carry.exceptions for carry in self.inputs.carried)

    def records_for(self, set_id: str, task_id: str) -> list[dict[str, Any]]:
        """The task's trial records; for an excepted task only those whose observations show the
        current cohort (its carried records are not used)."""
        found = [
            r
            for r in self.inputs.seeding
            if r.get("set_id") == set_id and r.get("task_id") == task_id and not r.get("stop27")
        ]
        if self.excepted(set_id, task_id):
            cohort = self.inputs.cohort
            found = [r for r in found if cohort is not None and cohort.observed(r)]
        return found

    def record_for_ref(self, ref: str) -> dict[str, Any] | None:
        hits = [r for r in self.inputs.seeding if r.get("ref") == ref]
        return hits[-1] if hits else None

    def expected_key(
        self, cset: dict[str, Any], task: dict[str, Any], allow: list[dict[str, Any]]
    ) -> dict[str, Any]:
        name = (cset["set_id"], task["task_id"])
        values = {
            field: given[name]
            for field, given in (
                (plans.GRADING_NETWORK, self.inputs.grading_network),
                (plans.GRADING_UNANSWERED, self.inputs.grading_unanswered),
            )
            if name in given
        }
        harness, mode = cset["harness"], cset["grading_mode"]
        return {
            "task_id": task["task_id"],
            "tree_sha256": task["tree_sha256"],
            "agent_image": task["images"]["agent_ready"],
            "grader_image": task["images"]["grader_ready"],
            "plans": expected_plans(harness, mode, allow, values)
            if values
            else expected_plans(harness, mode, allow),
        }

    def key_matches(self, key: dict[str, Any], expected: dict[str, Any], set_id: str) -> bool:
        """The key equals the expected fields and its runtime is in the current cohort or, unless
        a carry record excepts the set's task, in a carried one."""
        cohort = self.inputs.cohort
        runtime = key.get("runtime") or {}
        return (
            cohort is not None
            and all(key.get(name) == value for name, value in expected.items())
            and (
                cohort.admits(runtime)
                or (
                    not self.excepted(set_id, expected["task_id"])
                    and any(carry.cohort.admits(runtime) for carry in self.inputs.carried)
                )
            )
        )

    def hosted_pass_ok(self, set_id: str, entry: Any) -> tuple[bool, str]:
        """A hosted pass: its export accepted by the shared evaluator in a model run of the set
        whose run checks hold, from a registered runner build; its ``model`` evidence naming a trial
        of its task that the sandbox API decided ``completed`` as the runner signed it (complete,
        not cut, the evidence's reward); the runner TD and the trial's TDs in the current cohort;
        and the E2EE fields: ``run_limits.model_attestation.required`` true and the trial's J13
        ``pass`` (every model call of the trial end-to-end encrypted to a Chutes TEE instance the
        runner VM passed, recomputed by the shared evaluator from the stored bodies). Intel DCAP
        over the instances' quotes (I3) and nv-attest's per-device appraisal are R7's, the client's
        offline re-check, not J13's."""
        if not isinstance(entry, dict) or set(entry) != {"task_id", "evidence", "bundle_sha256"}:
            return False, "a pass is {task_id, evidence, bundle_sha256}"
        task_id, evidence, digest = entry["task_id"], entry["evidence"], entry["bundle_sha256"]
        if not isinstance(evidence, dict) or evidence.get("kind") != "model":
            return False, "its evidence is not model evidence"
        ref, reward = evidence.get("ref"), evidence.get("reward_micros")
        if not isinstance(ref, str) or not ref.startswith("trial:"):
            return False, "its evidence ref names no trial (trial:<id>)"
        if type(reward) is not int:
            return False, "its evidence has no integer reward_micros"
        if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            return False, "bundle_sha256 is not a sha256"
        run = self.verified_run(digest)
        if run is None:
            return False, f"the export {digest} is not given or not verifiable"
        if run.runner_record_sha256 not in self.inputs.runner_records:
            return False, "the export's runner record is not a registered runner build record"
        spec = run.spec
        if (spec.get("set") or {}).get("set_id") != set_id:
            return False, "the export is not a run of the set"
        if spec.get("agent") == "oracle" or not spec.get("model"):
            return False, "the export is not a model run"
        if not run.run_checks_pass():
            return False, "the run's J8, J11, runner chain or a rule did not hold"
        trials = run.trials()
        trial = trials.get(ref[len("trial:") :])
        if trial is None or trial.task_id != task_id:
            return False, "the trial is not in the export, or is another task's"
        if trial.deadline_cut:
            return False, "the trial was cut by the deadline"
        if not trial.complete:
            return False, "the trial's own execution evidence is incomplete"
        if trial.attempt == 2 and (
            trial.j10 != "pass"
            or any(
                t.task_id == task_id and t.attempt == 1 and t.flags.get("allocation_unverified")
                for t in trials.values()
            )
        ):
            return False, "an attempt 2 without its J10 pass, or after an unverified allocation"
        if not (
            trial.signed is not None
            and trial.signed.get("class") == "completed"
            and trial.claim is not None
            and trial.decided_class == "completed"
            and trial.decided.get("source") in (None, "runner")
            and not trial.decided.get("downgraded_from")
        ):
            return False, "the trial was not decided completed as the runner signed it"
        if trial.reward_micros != reward:
            return False, "the evidence's reward is not the trial's signed reward"
        problem = self.cohort_problem(run, trial.sandboxes)
        if problem is not None:
            return False, problem
        # The E2EE fields, as this package's copy of the shared module (sek8s's) reads them:
        # the runner recorded a model attestation, and J13 found the trial's model calls attested
        # and encrypted.
        attestation = _model_attestation(run)
        if not (isinstance(attestation, dict) and attestation.get("required") is True):
            return False, (
                "run_limits.model_attestation.required is not true: the runner recorded no model "
                "attestation (a model that needs none, or a run before E2EE)"
            )
        j13 = _j13(run, trial.trial_id)
        if j13 is None:
            return False, "the report has no J13 row for the trial (not a run spec v3 model run)"
        if j13 != "pass":
            return False, f"J13 is {j13!r} for the trial, not 'pass'"
        return True, ""

    def cohort_problem(
        self, run: VerifiedRun, sandboxes: Iterable[dict[str, Any]] = ()
    ) -> str | None:
        """Why the run's runner TD, or a TD of ``sandboxes`` (a trial's, as the manifest names
        them), has no runtime in the current cohort (not a carried one), or ``None``: each TD's
        runtime from its verified session and the sandbox API's attestation view
        (``runtime_from``)."""
        cohort = self.inputs.cohort
        assert cohort is not None  # x2
        runner_id = str(run.view["runner"]["sandbox_id"])
        runner_session = run.view["runner"].get("session")
        served = (run.attestation(runner_id) or {}).get("session")
        if isinstance(served, dict) and served.get("document") not in (None, runner_session):
            runner_session = None  # the API's view attests another session (as VerifiedRun.session)
        tds = [("runner", runner_id, runner_session)] + [
            (str(s.get("role")), str(s["sandbox_id"]), run.session(str(s["sandbox_id"])))
            for s in sandboxes
        ]
        for role, sandbox_id, session in tds:
            try:
                runtime = runtime_from(session or {}, run.attestation(sandbox_id) or {})
            except (EvidenceError, KeyError, TypeError):
                return f"the {role} TD {sandbox_id} has no verified runtime"
            if not cohort.admits(runtime):
                return f"the {role} TD {sandbox_id} is not in the current cohort"
        return None

    def _qa_run(
        self, digest: str, set_id: str, item: dict[str, Any], config_id: str
    ) -> tuple[VerifiedRun | None, str]:
        """A QA admission export's common checks (module docstring, "QA admission"): the export
        accepted by the shared evaluator from a registered runner build; a QA run of the set's
        configuration whose signed ``set.qa`` names the set entry's pack, index, keys and scan
        digests, method, ``replies_visible`` and call deadline; its run checks hold; its signed
        manifest ``completed`` and not stopped (J8 binds the manifest to ``run_finish``); its
        runner TD in the current cohort. ``(run, "")`` or ``(None, why)``."""
        if not _HEX64.fullmatch(digest):
            return None, "its bundle sha256 is not a sha256"
        run = self.verified_run(digest)
        if run is None:
            return None, f"the export {digest} is not given or not verifiable"
        if run.runner_record_sha256 not in self.inputs.runner_records:
            return None, "the export's runner record is not a registered runner build record"
        signed = run.spec.get("set") or {}
        if signed.get("set_id") != set_id or signed.get("harness") != QA_HARNESS:
            return None, "the export is not a QA run of the set"
        config = next(c for c in item["qa"]["configs"] if c["id"] == config_id)
        want = {
            "config_id": config_id,
            "method": item["qa"]["grading"]["method"],
            "pack_sha256": config["pack_sha256"],
            "index_sha256": config["index_sha256"],
            "keys_sha256": config["keys_sha256"],
            "scan_sha256": config["scan_sha256"],
            "replies_visible": item["qa"]["replies_visible"],
            "call_deadline_seconds": item["qa"]["call_deadline_seconds"],
        }
        qa = signed.get("qa") or {}
        for name, value in want.items():
            if qa.get(name) != value:
                return None, f"the run's set.qa.{name} is not the set entry's"
        if not run.run_checks_pass():
            return None, "the run's J8, J11, runner chain or a rule did not hold"
        finish = [r for r in run.records if r["observer"] == "runner" and r["op"] == "run_finish"]
        manifest = run.manifest
        if not (
            len(finish) == 1
            and finish[0]["data"].get("status") == "completed"
            and manifest.get("status") == "completed"
            and manifest.get("stopped") is None
        ):
            return (
                None,
                "the run did not complete (its signed manifest is not completed, or it stopped)",
            )
        problem = self.cohort_problem(run)
        if problem is not None:
            return None, problem
        return run, ""

    def qa_oracle_ok(
        self, digest: str, set_id: str, item: dict[str, Any], config_id: str
    ) -> tuple[bool, str, dict[str, Any]]:
        """A QA admission oracle (module docstring): ``_qa_run``'s checks; an ``oracle`` run with
        no model and no ``model_call`` record; every item of the configuration named once; each
        item's final attempt signed and decided ``completed`` at 1,000,000 (complete, not cut),
        every ``qa_grade`` of those attempts at 1,000,000 and their J15 ``pass``. ``(ok, why,
        facts)``: the facts the generation record names."""
        run, why = self._qa_run(digest, set_id, item, config_id)
        if run is None:
            return False, why, {}
        spec = run.spec
        if spec.get("agent") != ss.ORACLE_AGENT or spec.get("model") is not None:
            return False, "the export is not an oracle run (agent oracle, no model)", {}
        if any(r["op"] == "model_call" for r in run.records):
            return False, "the oracle run made a model call", {}
        tasks = [str(t.get("task_id")) for t in spec.get("tasks") or []]
        config = next(c for c in item["qa"]["configs"] if c["id"] == config_id)
        if len(set(tasks)) != len(tasks) or len(tasks) != config["items"]:
            return (
                False,
                (
                    f"the oracle run names {len(set(tasks))} distinct items of {len(tasks)}, not each "
                    f"of the configuration's {config['items']:,} once"
                ),
                {},
            )
        finals = _final_trials(run)
        for task_id in tasks:
            trial = finals.get(task_id)
            if trial is None:
                return False, f"item {task_id} has no finished attempt", {}
            if not (trial.scored_completed and trial.complete and not trial.deadline_cut):
                return (
                    False,
                    (
                        f"item {task_id}'s final attempt is not decided completed at 1,000,000 with "
                        "its complete evidence"
                    ),
                    {},
                )
            j15 = run.rule("J15", trial.trial_id)
            if j15 != "pass":
                return False, f"J15 is {j15!r} for item {task_id}, not 'pass'", {}
        final_ids = {trial.trial_id for trial in finals.values()}
        below = [
            r
            for r in run.records
            if r["observer"] == "runner"
            and r["op"] == ss.QA_GRADE_KIND
            and r["data"].get("trial_id") in final_ids
            and r["data"].get("score_micros") != FULL_REWARD
        ]
        if below:
            return False, f"{len(below)} qa_grade record(s) of the oracle run below 1,000,000", {}
        return True, "", {"bundle_sha256": digest, "items": len(tasks)}

    def qa_pass_ok(
        self, digest: str, set_id: str, item: dict[str, Any], config_id: str
    ) -> tuple[bool, str, dict[str, Any]]:
        """A QA admission pass (module docstring): ``_qa_run``'s checks; a model run whose judge is
        the set's default judge as the API signs it (``qa_spec_judge``); the runner's
        ``run_limits.model_attestation.required`` true; at least ``qa_pass_min_items`` items whose
        final attempt the runner signed and the sandbox API decided ``completed`` (complete, not
        cut), each with J13 ``pass`` (or ``withheld`` where the set's replies are withheld by rule)
        and J15 ``pass`` or ``withheld`` (a body withheld by rule); R9 ``pass`` with the
        configuration's pack (``--qa-pack-dir``); and for a judged set the judge's calls attested as
        the run model's are (``judge_attestation_problem``). The reward is recorded, not required.
        ``(ok, why, facts)``."""
        run, why = self._qa_run(digest, set_id, item, config_id)
        if run is None:
            return False, why, {}
        spec = run.spec
        model = spec.get("model")
        if spec.get("agent") == ss.ORACLE_AGENT or not (
            isinstance(model, dict) and model.get("provider") and model.get("model")
        ):
            return False, "the export is not a model run", {}
        judge = (spec.get("qa") or {}).get("judge")
        expected = qa_spec_judge(item["qa"]["grading"]["judge"])
        if expected is None and judge is not None:
            return False, "the run names a judge, and the set is graded by code", {}
        if expected is not None and not _same_json(judge, expected):
            return False, "the run's judge is not the set's default judge", {}
        attestation = _model_attestation(run)
        if not (isinstance(attestation, dict) and attestation.get("required") is True):
            return (
                False,
                (
                    "run_limits.model_attestation.required is not true: the runner recorded no model "
                    "attestation (a model that needs none, or a run before E2EE)"
                ),
                {},
            )
        # J13 states ``withheld`` when every attestation and E2EE check holds and
        # the decrypted chat reply is withheld by rule from the export, which is so for every
        # chat call of a set whose replies are not public (``ss.QA_REPLIES_WITHHELD``: the export
        # is one document for every reader). A public set's export carries its replies, so J13
        # must be ``pass`` there.
        replies = item["qa"]["replies_visible"]
        withheld_ok = replies in ss.QA_REPLIES_WITHHELD
        decided = [t for t in _final_trials(run).values() if _decided_completed(t)]
        j13_withheld = 0
        for trial in decided:
            j13 = _j13(run, trial.trial_id)
            if j13 == "withheld" and withheld_ok:
                j13_withheld += 1
            elif j13 == "withheld":
                return (
                    False,
                    (
                        f"J13 is 'withheld' for item {trial.task_id}: the set's replies are {replies}, "
                        "so its export carries them"
                    ),
                    {},
                )
            elif j13 != "pass":
                return False, f"J13 is {j13!r} for item {trial.task_id}, not 'pass'", {}
            j15 = run.rule("J15", trial.trial_id)
            if j15 not in ("pass", "withheld"):
                return False, f"J15 is {j15!r} for item {trial.task_id}", {}
        minimum = qa_pass_min_items(config_id)
        if len(decided) < minimum:
            why = f"{len(decided)} items decided completed, under the pass's {minimum}"
            return False, why, {}
        pack_dir = self.inputs.qa_pack_dir
        if pack_dir is None:
            return False, "R9 needs the configuration's pack: give --qa-pack-dir", {}
        recheck = recheck_qa(run.view, pack_dir / config_id, records=run.records)
        if recheck.result != "pass":
            return False, f"R9 is {recheck.result}: {recheck.reason[:400]}", {}
        if expected is not None:
            problem = judge_attestation_problem(run.records, recheck.judge)
            if problem is not None:
                return False, problem, {}
        summary = recheck.summary or {}
        return (
            True,
            "",
            {
                "bundle_sha256": digest,
                "items": len(spec.get("tasks") or []),
                "decided": len(decided),
                "j13_withheld": j13_withheld,
                "model": {"provider": model["provider"], "model": model["model"]},
                "judge": recheck.judge,
                "score_micros": summary.get("score_micros"),
                "r9": {
                    "requests": recheck.requests,
                    "rebuilt": recheck.rebuilt,
                    "withheld": recheck.withheld,
                    "regraded": recheck.regraded,
                },
            },
        )

    def install_ok(self, line: dict[str, Any], required: bool) -> bool | None:
        """Where the pinned candidate entry has an install step (``install_required``),
        ``True``/``False`` from the grader install record of the line's trial: a
        missing, failed or timed-out install is never support. ``None`` when the trial's record
        is absent. An oracle-run trial's record is the one its verified export's grader chain
        gives (``evidence.install_record``)."""
        if not required:
            return True
        ref = str(line["evidence"]["ref"])
        if line["mode"] == "oracle-run":
            # From the grader's chain in the verified export, never the operator's JSONL.
            run = self.verified_run(str(line["evidence"]["key"].get("bundle_sha256")))
            trial = run.trials().get(ref[len("trial:") :]) if run is not None else None
            found = install_record(run, trial) if run is not None and trial is not None else None
            if found is None:
                return None
            return found.get("exit_code") == 0 and not found.get("timed_out")
        record = self.record_for_ref(ref)
        if record is None:
            return None
        install = record.get("install_record") or {}
        return install.get("exit_code") == 0 and not install.get("timed_out")

    def decide(
        self,
        cset: dict[str, Any],
        task: dict[str, Any],
        allow: list[dict[str, Any]],
    ) -> tuple[dict[str, Any] | None, tuple[str, str] | None]:
        """``(evidence, None)`` to list the task, or ``(None, (reason, detail))``. A task with a
        reviewed grading network that is not listed keeps the reason ``grading_needs_network``
        (the one its entry carries the hosts with), unless a hard reason excludes it. Its detail is
        the reviewed fact's until something else keeps the task out: then it names the hosts and
        that cause, not the fact's text, whose reference runs passed. An offline run's failure is
        the fact's own finding and no such cause.

        A reviewed fact that names the task gives the cause of a failed oracle before a denied
        host does: the denial is what one run met, the fact is what was found to decide. The
        detail then ends with the denial (``_also_denied``). A fact that matches by image prefix
        is about the image and not this task, so there the denied host stays the reason."""
        set_id, task_id = cset["set_id"], task["task_id"]
        network = self.inputs.grading_network.get((set_id, task_id))
        hosted_only = (set_id, task_id) in {
            *self.inputs.storage_class,
            *self.inputs.security_profile,
        }
        needs: str | None = None  # the grading_needs_network fact of a task with its hosts

        def refused(reason: str, detail: str) -> tuple[None, tuple[str, str]]:
            if needs is None:
                return None, (reason, detail)
            assert network is not None
            if reason == "not_seeded" and detail == NO_EVIDENCE:
                return None, (GRADING_NEEDS_NETWORK, _also_denied(needs, offline_denied))
            why = {
                "oracle_failed": "the reference solution did not pass with them reachable",
                "grading_host_denied": f"with them reachable, {detail}",
                "not_seeded": detail,
            }.get(reason, reason)
            text = f"the tests call live hosts at grading ({_host_text(network['hosts'])})"
            return None, (GRADING_NEEDS_NETWORK, f"{text}; not listed: {why}"[:256])

        grader_needed = cset["grading_mode"] in GRADER_IMAGE_MODES
        install_needed = install_required(cset, task)
        # A Harbor set without reference solutions has no oracle to pass, so every reviewed
        # fact (a failed self-check among them) excludes its task whatever else.
        facts_hard = set_id in NO_REFERENCE_SETS and cset["harness"] == "harbor"
        reasons: dict[str, str] = {}

        def add(reason: str, detail: str) -> None:
            reasons.setdefault(reason, detail)

        for reason in self.inputs.build_outcomes.get((set_id, task_id), []):
            add(reason, "from the build outcome")
        oracle_failed = False
        oracle_facts: dict[str, str] = {}  # FACT_ORACLE reasons, given if the oracle did not pass
        reviewed: set[str] = set()  # FACT_HARD reasons a reviewed fact gives this task
        named_cause = False  # a FACT_ORACLE fact names the task itself, not an image prefix
        denied_hosts: list[str] = []  # outside the reviewed hosts, by a failed run through them
        offline_denied: list[str] = []  # the same, by a networked task's offline run
        for fact in self.inputs.exclusions:
            if fact["set_id"] != set_id:
                continue
            match = fact["match"]
            declared = task.get("docker_image")
            hit = match.get("task_id") == task_id
            if "docker_image_prefix" in match and declared:
                try:
                    hit = normalize(declared).startswith(match["docker_image_prefix"])
                except InvalidReference:
                    hit = False
            if not hit:
                continue
            if fact["reason"] == GRADING_NEEDS_NETWORK and network is not None and not facts_hard:
                needs = fact["detail"]
            elif fact["reason"] in FACT_HARD or facts_hard:
                add(fact["reason"], fact["detail"])
                reviewed.add(fact["reason"])
            else:
                oracle_facts.setdefault(fact["reason"], fact["detail"])
                named_cause = named_cause or "task_id" in match
        requeued = 0
        undecided: list[dict[str, Any]] = []  # finished records that decide nothing
        tested = False  # a finished record decided: the task is not untested, even if it passed
        excepted = self.excepted(set_id, task_id)
        for record in self.records_for(set_id, task_id):
            outcome = record.get("outcome")
            if record.get("requeue_reason") in REQUEUE_REASONS:
                requeued += 1
            if outcome == "start_failed":
                code = record.get("start_error_code")
                if code in STAGING_CODES:
                    add("pending_image_roll", f"start failed with {code} (image staging)")
                else:
                    add("start_failed", str(record.get("detail") or code or "start failed")[:200])
            elif outcome == "finished":
                # An excepted task's current-cohort failed record without a reward or an
                # install record is its oracle failure; it still holds no install result.
                without_result = _undecided(record) is not None
                if without_result and not (excepted and record.get("class") == "failed"):
                    undecided.append(record)
                    continue
                tested = True
                install = record.get("install_record") or {}
                if (
                    install_needed
                    and not without_result
                    and (install.get("exit_code") != 0 or install.get("timed_out"))
                ):
                    add("install_offline_failed", "the grader install exec did not exit 0")
                if record.get("class") != "completed" or record.get("reward_micros") != FULL_REWARD:
                    denied = record.get("grading_denied") or []
                    hosts = allow if network is None else network["hosts"]
                    graded = _denied_outside(denied, hosts)
                    agent = _denied_outside(record.get("agent_denied") or [], allow)
                    # Denied one of the task's own reviewed hosts: the run graded without them.
                    offline = network is not None and len(graded) < len(_denied_outside(denied, []))
                    oracle_failed = oracle_failed or not offline
                    if offline:  # ``graded`` leaves out the task's own hosts
                        offline_denied += [h for h in graded if h not in offline_denied]
                    if graded and not offline:
                        denied_hosts += [h for h in graded if h not in denied_hosts]
                        add("grading_host_denied", "grading denied " + ", ".join(graded[:4]))
                    if agent:
                        add("oracle_host_not_folded", "agent phase denied " + ", ".join(agent[:4]))
        if requeued >= 2:
            add("start_failed", "requeued once; incomplete, unproven or never started again")
        if oracle_failed:
            also: list[str] = []
            if named_cause and "grading_host_denied" not in reviewed:
                if reasons.pop("grading_host_denied", None) is not None:
                    also = denied_hosts
            for reason, detail in oracle_facts.items():
                # The first by EXCLUSION_REASONS wins (``_first``).
                add(reason, _also_denied(detail, also))
            add("oracle_failed", "the oracle did not complete at 1,000,000")

        needed = ("agent_ready", "grader_ready") if grader_needed else ("agent_ready",)
        images_ready = all(task["images"][variant] is not None for variant in needed)
        hard = _first(r for r in reasons if r in EXCLUSION_REASONS[:5] or r in reviewed)
        if hard is not None:
            return None, (hard, reasons[hard])
        if not images_ready:
            reason = _first(reasons) or "not_seeded"
            return refused(reason, reasons.get(reason, "no registered image"))
        if set_id in NO_REFERENCE_SETS:  # the sets without references
            # Its ready tasks list before the pass (the set stays in_progress until the pass lists
            # it), since the set's hosted run can only name listed tasks.
            if set_id in self.inputs.hosted_pass or cset["harness"] == "harbor":
                return {}, None
            reason = _first(reasons) or "not_seeded"
            return None, (reason, reasons.get(reason, "awaiting the set's hosted pass"))
        expected = self.expected_key(cset, task, allow)
        matched: list[dict[str, Any]] = []
        mismatched = False
        install_failed = False
        for line in self.inputs.evidence:
            evidence = line["evidence"]
            key = evidence.get("key")
            if evidence.get("kind") != "oracle" or not isinstance(key, dict):
                continue
            if key.get("task_id") != task_id:
                continue
            if not self.key_matches(key, expected, set_id):
                mismatched = True
                continue
            if evidence.get("reward_micros") != FULL_REWARD:
                continue
            if line["mode"] == "oracle-run":
                ok, _why = self.oracle_run_ok(line, set_id, task_id)
                if not ok:
                    continue
            elif hosted_only:
                continue  # a console create takes no storage class and no security profile
            elif key.get("runner") is not None or key.get("bundle_sha256") is not None:
                continue
            elif not str(evidence["ref"]).startswith("sandbox:"):
                continue
            install = self.install_ok(line, install_needed)
            if install is not True:
                install_failed = install_failed or install is False
                continue
            matched.append(evidence)
        if matched:
            best = max(matched, key=lambda e: (e["observed_at"], e["ref"]))
            return {
                name: best[name] for name in ("kind", "ref", "reward_micros", "observed_at", "key")
            }, None
        if install_failed:
            add("install_offline_failed", "the grader install exec did not exit 0")
        reason = _first(reasons)
        if reason is not None:
            return refused(reason, reasons[reason])
        detail = (
            "no accepting evidence whose key matches the listed entry"
            if mismatched
            else NO_EVIDENCE
        )
        # A task whose finished records all decided nothing stays untested, with the
        # cause. One with a record that decided (only a pass gives no reason) keeps the detail
        # above: it was tested, and its line did not list.
        # Unless the reference solution ran and a reviewed fact names the task: then the fact says why
        # its runs ended without a reward.
        if undecided and not tested:
            if named_cause and any(record.get("class") == "failed" for record in undecided):
                cause = _first(oracle_facts)
                assert cause is not None
                return refused(cause, oracle_facts[cause])
            detail = _untested(undecided) + ("; " + detail if mismatched else "")
        return refused("not_seeded", detail)


def _set_note(base: str, listed: int, excluded: list[dict[str, Any]], extra: str = "") -> str:
    counts: dict[str, int] = {}
    for entry in excluded:
        counts[entry["reason"]] = counts.get(entry["reason"], 0) + 1
    by_reason = ", ".join(
        f"{reason} {counts[reason]}" for reason in EXCLUSION_REASONS if reason in counts
    )
    note = f"{base} Listed {listed}; excluded {len(excluded)}"
    note += f" ({by_reason}; see excluded_tasks)." if by_reason else "."
    if extra:
        note += " " + extra
    if len(note) > NOTE_MAX:
        raise GenerateError(f"the set note is over 1,024 characters ({len(note)})")
    return note


AUTOMATIONBENCH = "automationbench-public"
AUTOMATIONBENCH_NOTE = (
    "AutomationBench carries no reference solutions: a task is listed on its images ready by "
    "digest and a passed per-task self-check, and the set is listed on its hosted pass."
)
# The sets without reference solutions and the note each set's note carries. Such a set's task lists
# on its images ready by digest before the set's hosted pass (``--hosted-pass``), the set
# ``in_progress`` until the pass lists it (the set's hosted run needs listed tasks). No oracle line
# is required, and none decides. Every reviewed fact of such a set is hard: there is no oracle to
# pass, and a task whose per-task self-check failed is excluded by its reviewed fact (the
# generator's proposed facts, reviewed; reason ``upstream_known_oracle_issue``, detail
# ``self-check: ...``).
NO_REFERENCE_SETS: dict[str, str] = {
    AUTOMATIONBENCH: AUTOMATIONBENCH_NOTE,
}
assert tuple(NO_REFERENCE_SETS) == SETS_WITHOUT_REFERENCES  # what the check before signing exempts


def _extra_note(set_id: str, set_notes: dict[str, str]) -> str:
    """The text after a set's counts: a no-reference set's note, then its reviewed set note if
    any; any other set's reviewed set note."""
    return " ".join(text for text in (NO_REFERENCE_SETS.get(set_id), set_notes.get(set_id)) if text)


def _set_shell(
    listed_set: dict[str, Any], cset: dict[str, Any], allow: list[dict[str, Any]], status: str
) -> dict[str, Any]:
    """A task-list set from the installed entry's metadata, with the given R and status. Its grading
    hosts: R on a shared Harbor set; on a separate-verifier Harbor set the task list's own (grading
    hosts = R, as for Terminal-Bench 2 and 2.1), the given R where the task list's are its R
    (non-empty), so an allow file's R carries to them, and validate_catalog keeps them within R;
    else none."""
    out = {
        key: copy.deepcopy(listed_set[key])
        for key in listed_set
        if key not in ("tasks", "excluded", "excluded_tasks")
    }
    out["status"] = status
    out["recommended_allow"] = copy.deepcopy(allow)
    harbor, mode = cset["harness"] == "harbor", cset["grading_mode"]
    if harbor and mode == "shared":
        hosts = allow
    elif harbor and mode == SEPARATE_VERIFIER:
        hosts = listed_set.get("grading_hosts") or []
        if hosts and hosts == listed_set.get("recommended_allow"):
            hosts = allow
    else:
        hosts = []
    out["grading_hosts"] = copy.deepcopy(hosts)
    return out


def _finish_set(
    shell: dict[str, Any],
    tasks: list[dict[str, Any]],
    excluded: list[dict[str, Any]],
    listed_set: dict[str, Any],
    note_base: str,
    extra: str = "",
) -> dict[str, Any]:
    out = dict(shell)
    out["source"] = dict(shell["source"])
    out["source"]["note"] = _set_note(note_base, len(tasks), excluded, extra)
    out["tasks"] = tasks
    out["excluded"] = {
        "multi_step": listed_set["excluded"]["multi_step"],
        "separate_verifier": listed_set["excluded"]["separate_verifier"],
        "other": len(excluded),
    }
    out["excluded_tasks"] = excluded
    return out


def _check_sources(
    task_list: dict[str, Any], candidate: dict[str, Any], named: frozenset[str] = frozenset()
) -> dict[str, Any]:
    by_id = {item["set_id"]: item for item in candidate["sets"]}
    for item in task_list["sets"]:
        cset = by_id.get(item["set_id"])
        if item["set_id"] in named:
            if cset is not None:
                raise GenerateError(
                    f"{item['set_id']}: a named set has no candidate entry (its tasks are decided)"
                )
            continue
        if cset is None:
            raise GenerateError(f"{item['set_id']}: no candidate entry; every task must be decided")
        if cset["harness"] != item["harness"] or cset["grading_mode"] != item["grading"]["mode"]:
            raise GenerateError(f"{item['set_id']}: the candidate's harness or grading differs")
        if item["harness"] == "harbor":
            source, pinned = item["source"], cset["source"]
            if (pinned["kind"], pinned["repository"], pinned["commit"], pinned["path"]) != (
                source["kind"],
                source["name"],
                source["pin"],
                source.get("path") or "",
            ):
                raise GenerateError(
                    f"{item['set_id']}: the candidate is not at the task list's pin"
                )
    return by_id


def _note_base(item: dict[str, Any], mode: str) -> str:
    what = f"Harbor {item['set_id']} at {item['source']['pin'][:12]}"
    return f"{what}; catalog {mode.upper()} (generate.py sets --mode {mode})."


# A set's note is at most NOTE_MAX characters (sets.schema.json ``source.note``). The longest Harbor
# set id a noted set has: the vms list's terminal-bench-2-1 and terminal-bench-4-1.
NOTE_MAX = 1024
NOTED_SET_ID_MAX = 18


def _note_room(set_id_length: int = NOTED_SET_ID_MAX) -> int:
    """The characters a reviewed set note may take: the note limit less
    the longest note before it, a Harbor set id of ``set_id_length`` characters (by default
    ``NOTED_SET_ID_MAX``) with 99 listed and every reason of ``EXCLUSION_REASONS`` at a two-digit
    count (99), and the space before it. Derived from the reasons, so a reason added later shortens
    the cap instead of letting a note pass that its counts would take over the limit (560 fitted
    line 2's 13 reasons, not 16)."""
    item = {"harness": "harbor", "set_id": "x" * set_id_length, "source": {"pin": "0" * 40}}
    excluded = [{"reason": reason} for reason in EXCLUSION_REASONS for _ in range(99)]
    return NOTE_MAX - len(_set_note(_note_base(item, "x2"), 99, excluded)) - 1


SET_NOTE_MAX = _note_room()


def set_note_max(set_id: str) -> int:
    """The cap on ``set_id``'s reviewed note: ``SET_NOTE_MAX``, less the characters by which its
    id passes ``NOTED_SET_ID_MAX`` (the new sets' longer ids: terminal-bench-science,
    automationbench-public), and less a Harbor no-reference set's own note and its space, which
    come first (``_extra_note``)."""
    cap = min(SET_NOTE_MAX, _note_room(len(set_id)))
    if set_id in NO_REFERENCE_SETS:
        cap -= len(NO_REFERENCE_SETS[set_id]) + 1
    return cap


# ------------------------------------------------------------------------------- QA sets

# A QA set is named in_progress until its admission (the oracle run and the judge's calibration over
# its stored packs) lists it in a later sequence.
QA_STATUS = "in_progress"
# An item passes when every one of its samples scored 1 (the item's reward is their mean).
QA_PASS_THRESHOLD = FULL_REWARD
QA_PACK_FILES = ("index.json", "keys.jsonl", "scan.json")
QA_REPLIES = ("none", "owner", "public")
QA_EXPOSURE = "digest_only"
# The template each judged method sends to its judge (its digest pinned in qa.templates).
QA_JUDGE_TEMPLATES = {
    "hle_judge": "HLE_JUDGE_PROMPT",
    "healthbench_rubric": "HEALTHBENCH_GRADER_TEMPLATE",
}
# A run may name an OpenRouter judge on the user's own key instead.
QA_OPENROUTER_ALLOWED = True
QA_GRADING_LABELS = {
    "mcq_letter": (
        "simple-evals' GPQA prompt and answer rule: a sample scores 1 when its first "
        "'Answer: X' names the correct letter; an item scores the mean of its samples"
    ),
    "graphwalks_f1": (
        "the dataset card's grading: the F1 of the reply's final answer list against the answer "
        "nodes; an item scores the mean of its samples"
    ),
    "hle_judge": (
        "HLE's judge prompt: the judge model decides whether the reply's final answer matches the "
        "correct answer; an item scores the mean of its samples"
    ),
    "healthbench_rubric": (
        "simple-evals' HealthBench grader: the judge model checks each rubric criterion; a sample "
        "scores its points met over the positive points; the set's score is clipped to [0, 1]"
    ),
}
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_QA_CONFIG_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def load_qa_packs(path: str | Path, sha256: str) -> dict[str, dict[str, Any]]:
    """The QA packs summary (``--qa-packs``), pinned by its sha256: ``{"packs": {"<configuration>":
    {"pack_sha256", "items", "replies_visible", "files": {"index.json", "keys.jsonl", "scan.json",
    ...}}}}``, the digests and counts ``python -m chutes_sandboxes.qa pack`` prints (other keys are
    not read). Never a pack's contents. Returns ``{configuration: {pack_sha256, items,
    index_sha256, keys_sha256, scan_sha256, replies_visible}}``."""
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise GenerateError("--qa-packs sha256 mismatch")
    try:
        doc = json.loads(data)
    except ValueError:
        raise GenerateError("--qa-packs is not JSON") from None
    packs = doc.get("packs") if isinstance(doc, dict) else None
    if not isinstance(packs, dict) or not packs:
        raise GenerateError('--qa-packs is {"packs": {"<configuration>": {...}}}')
    out: dict[str, dict[str, Any]] = {}
    for config_id, entry in packs.items():
        where = f"--qa-packs {config_id!r}"
        if not _QA_CONFIG_ID.fullmatch(config_id) or not isinstance(entry, dict):
            raise GenerateError(f"{where}: a configuration id and its pack's digests")
        files, items = entry.get("files"), entry.get("items")
        if not isinstance(files, dict) or not all(
            isinstance(files.get(name), str) and _SHA256_HEX.fullmatch(files[name])
            for name in QA_PACK_FILES
        ):
            raise GenerateError(f"{where}: files names the sha256 of {', '.join(QA_PACK_FILES)}")
        pack_sha256 = entry.get("pack_sha256")
        if not isinstance(pack_sha256, str) or not _SHA256_HEX.fullmatch(pack_sha256):
            raise GenerateError(f"{where}: pack_sha256 is 64 lower-case hex")
        if isinstance(items, bool) or not isinstance(items, int) or not 1 <= items <= 5000:
            raise GenerateError(f"{where}: items is 1 to 5,000")
        if entry.get("replies_visible") not in QA_REPLIES:
            raise GenerateError(f"{where}: replies_visible is one of {', '.join(QA_REPLIES)}")
        out[config_id] = {
            "pack_sha256": pack_sha256,
            "items": items,
            "index_sha256": files["index.json"],
            "keys_sha256": files["keys.jsonl"],
            "scan_sha256": files["scan.json"],
            "replies_visible": entry["replies_visible"],
        }
    return out


def _qa_judge(method: str) -> dict[str, Any] | None:
    """A judged method's catalog judge: the runner's default (``qa_run.DEFAULT_JUDGE``), its
    template's pinned digest, and the OpenRouter choice; null for a method graded by code."""
    template = QA_JUDGE_TEMPLATES.get(method)
    if template is None:
        return None
    return {
        "default": {
            "provider": DEFAULT_JUDGE.provider,
            "model": DEFAULT_JUDGE.model,
            "settings": dict(DEFAULT_JUDGE.settings),
        },
        "template_sha256": TEMPLATE_SHA256[template],
        "openrouter_allowed": QA_OPENROUTER_ALLOWED,
    }


def _harness_pin(repo: str, commit: str) -> str:
    """``<repository>@<commit>``, a parenthesised remark of the pins' repository after it."""
    name, _, remark = repo.partition(" (")
    return f"{name}@{commit}" + (f" ({remark}" if remark else "")


def _qa_note(
    title: str, qa: dict[str, Any], sources: list[dict[str, Any]], extra: str | None
) -> str:
    """A QA set's note: its dataset and pin, then each configuration's item count (and its own
    dataset when it is not the set's), then the reviewed set note (``set_notes``), if any."""
    source = qa["source"]
    parts = []
    for config, pinned in zip(qa["configs"], sources, strict=True):
        text = f"{config['id']} {config['items']:,} items"
        if (pinned["repo"], pinned["revision"]) != (source["name"], source["revision"]):
            text += f" from {pinned['repo']} at {pinned['revision'][:12]}"
        parts.append(text)
    note = (
        f"{title}: {source['name']} at {source['revision'][:12]}; catalog X2 (generate.py sets "
        f"--mode x2). Configurations: {'; '.join(parts)}."
    )
    if extra:
        note += " " + extra
    if len(note) > NOTE_MAX:
        raise GenerateError(f"the set note is over 1,024 characters ({len(note)})")
    return note


def _qa_set(
    set_id: str,
    pins: dict[str, Any],
    packs: dict[str, dict[str, Any]],
    extra: str | None,
    fields: dict[str, Any] | None,
) -> dict[str, Any]:
    """One hosted QA set's task-list entry (``sets.schema.json`` ``qa_set``), from its pins in
    ``sources.json`` and its configurations' packs."""
    configs, sources, converters = [], [], set()
    for config_id, config in pins["configs"].items():
        pack = packs.get(config_id)
        if pack is None:
            raise GenerateError(f"{set_id}: --qa-packs has no pack for {config_id}")
        if pack["items"] != config["items"]:
            raise GenerateError(
                f"{set_id}: {config_id}'s pack holds {pack['items']} items, the pins say "
                f"{config['items']}"
            )
        if pack["replies_visible"] != pins["replies_visible"]:
            raise GenerateError(
                f"{set_id}: {config_id}'s pack states replies_visible {pack['replies_visible']}, "
                f"the pins say {pins['replies_visible']}"
            )
        if config["source"].get("kind") != HF_DATASET:
            raise GenerateError(f"{set_id}: {config_id}'s source is not an {HF_DATASET}")
        configs.append(
            {
                "id": config_id,
                "items": pack["items"],
                "pack_sha256": pack["pack_sha256"],
                "index_sha256": pack["index_sha256"],
                "keys_sha256": pack["keys_sha256"],
                "scan_sha256": pack["scan_sha256"],
            }
        )
        sources.append(config["source"])
        converters.add(config["converter"])
    if len(converters) != 1:
        raise GenerateError(f"{set_id}: its configurations name more than one converter")
    repo, revision = sources[0]["repo"], sources[0]["revision"]
    files = [
        {
            "path": source["path"]
            if (source["repo"], source["revision"]) == (repo, revision)
            else f"{source['repo']}@{source['revision']}/{source['path']}",
            "sha256": source["sha256"],
        }
        for source in sources
    ]
    method, harness = pins["grading"], pins["harness"]
    if method not in QA_GRADING_LABELS:
        raise GenerateError(f"{set_id}: no grading label for the method {method!r}")
    qa = {
        "configs": configs,
        "source": {
            "kind": HF_DATASET,
            "name": repo,
            "revision": revision,
            "files": files,
            "licence": pins["licence"],
            "terms": " ".join(pins["terms"]),
            "canary": pins["canary"],
            "harness_pin": _harness_pin(harness["repo"], harness["commit"]),
        },
        "converter": {"name": converters.pop(), "version": CONVERTER_VERSION},
        "samples": {"default": pins["samples"]["default"], "max": pins["samples"]["max"]},
        "grading": {
            "method": method,
            "label": QA_GRADING_LABELS[method],
            "judge": _qa_judge(method),
        },
        "exposure": QA_EXPOSURE,
        "call_deadline_seconds": CALL_DEADLINE_SECONDS,
        "replies_visible": pins["replies_visible"],
    }
    out: dict[str, Any] = {
        "set_id": set_id,
        "harness": QA_HARNESS,
        "harness_version": QA_HARNESS_VERSION,
        "status": QA_STATUS,
        "grading": {"mode": QA_RUNNER, "label": QA_RUNNER_LABEL},
        "pass_threshold_micros": QA_PASS_THRESHOLD,
        "recommended_allow": [],
        "grading_hosts": [],
        "source": {
            "kind": HF_DATASET,
            "name": repo,
            "pin": revision,
            "note": _qa_note(pins["title"], qa, sources, extra),
        },
        "tasks": [],
        "excluded": {"multi_step": None, "separate_verifier": None, "other": 0},
        "excluded_tasks": [],
    }
    for key, value in sorted((fields or {}).items()):  # from the reviewed facts file
        out[key] = copy.deepcopy(value)
    out["qa"] = qa
    return out


def qa_sets(
    packs: dict[str, dict[str, Any]],
    *,
    set_notes: dict[str, str] | None = None,
    set_fields: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """The hosted QA sets of ``sources.json``, in its order, from the packs summary
    (``load_qa_packs``); a pack of a configuration that is not hosted is refused."""
    pins = qa_sources()["sets"]
    hosted = {set_id: entry for set_id, entry in pins.items() if entry.get("hosted") is True}
    known = {config for entry in hosted.values() for config in entry["configs"]}
    stray = sorted(set(packs) - known)
    if stray:
        raise GenerateError(f"--qa-packs names configurations that are not hosted: {stray}")
    notes, fields = set_notes or {}, set_fields or {}
    return [
        _qa_set(set_id, entry, packs, notes.get(set_id), fields.get(set_id))
        for set_id, entry in hosted.items()
    ]


def _named_set(
    item: dict[str, Any], allow: list[dict[str, Any]], note_base: str, extra: str
) -> dict[str, Any]:
    """A named set (``--named-set``): the task list's shell, ``in_progress``, no task decided."""
    cset = {"harness": item["harness"], "grading_mode": item["grading"]["mode"]}
    shell = _set_shell(item, cset, allow, "in_progress")
    return _finish_set(shell, [], [], item, note_base, extra)


# -------------------------------------------------------------------------- QA admission

QA_ADMISSION_SCHEMA = "chutes.qa-admission.v1"
QA_LISTED = "listed"
# A hosted pass decides at least this many items of its configuration (one 50-item pass per
# configuration), except GraphWalks gt128k, whose pass is 5-10 items on Kimi-K3-TEE.
QA_PASS_MIN_ITEMS = 50
QA_PASS_MIN_ITEMS_BY_CONFIG = {"graphwalks-gt128k": 5}
# The calibration record (the calibration tool produces it, this generator consumes it).
QA_CALIBRATION_SCHEMA = "chutes.qa-calibration.v1"
QA_CALIBRATION_THRESHOLD = 980_000
QA_CALIBRATION_MIN_ITEMS = 200
QA_CALIBRATION_TOOL = ("chutes-sandboxes", "tools/qa_calibrate.py")
_QA_CALIBRATION_KEYS = frozenset(
    {
        "schema",
        "set_id",
        "judge",
        "configs",
        "cases",
        "unparseable",
        "agreement_micros",
        "threshold_micros",
        "passed",
        "usage",
        "started_at",
        "ended_at",
        "tool",
    }
)
_QA_CALIBRATION_JUDGE = frozenset({"provider", "model", "settings", "template_sha256"})
_QA_CALIBRATION_CONFIG = frozenset({"id", "pack_sha256", "items", "item_ids_sha256"})
_QA_CALIBRATION_CASE = frozenset({"kind", "expected", "n", "agree"})
_QA_CALIBRATION_USAGE = frozenset({"calls", "prompt_tokens", "completion_tokens", "cost_usd"})
_QA_CALIBRATION_TOOL_KEYS = frozenset({"repository", "commit", "path", "sha256"})
_QA_CASE_KIND = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_QA_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$")
_QA_DECIMAL = re.compile(r"^[0-9]+(\.[0-9]+)?$")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")


def _same_json(a: Any, b: Any) -> bool:
    """``a`` and ``b`` are the same JSON value (so 0, 0.0 and false differ)."""
    try:
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    except (TypeError, ValueError):
        return False


def _count(value: Any) -> bool:
    return type(value) is int and value >= 0


def qa_pass_min_items(config_id: str) -> int:
    """The items a configuration's hosted pass decides at least (``QA_PASS_MIN_ITEMS``, or the
    configuration's ruled minimum in ``QA_PASS_MIN_ITEMS_BY_CONFIG``)."""
    return QA_PASS_MIN_ITEMS_BY_CONFIG.get(config_id, QA_PASS_MIN_ITEMS)


def judge_attestation_problem(records: Iterable[dict[str, Any]], label: Any) -> str | None:
    """Why a judged pass's judge calls are not attested as the run model's are, or None.
    J13 reads the run model's calls only (a QA judge's are not its), so the offline
    evidence is the runner's own record of the judge: R9's judge label states every judge call
    end-to-end encrypted to an attested instance (``qa.recheck.ATTESTED_JUDGE``: a Chutes judge,
    each judge accept in the E2EE form), and the runner recorded the judge's own prepare, a
    completed run-level call with ``model_role`` ``judge`` for each attestation purpose
    (``ATTESTATION_PURPOSES``), as it records the run model's."""
    if not (isinstance(label, str) and ATTESTED_JUDGE in label):
        return "the judge's calls are not all end-to-end encrypted to attested instances (R9)"
    records = list(records)
    completed = {
        r["data"].get("call_id")
        for r in records
        if r.get("observer") == "runner"
        and r.get("op") == "model_call"
        and r.get("stage") == "outcome"
        and r["data"].get("status") == "completed"
    }
    prepared = {
        r["data"].get("purpose")
        for r in records
        if r.get("observer") == "runner"
        and r.get("op") == "model_call"
        and r.get("stage") == "accept"
        and r["data"].get("trial_id") is None
        and r["data"].get("model_role") == "judge"
        and r["data"].get("call_id") in completed
    }
    missing = [purpose for purpose in ss.ATTESTATION_PURPOSES if purpose not in prepared]
    if missing:
        return f"the runner recorded no completed judge prepare call for {', '.join(missing)}"
    return None


def load_qa_admission(path: str | Path, sha256: str) -> dict[str, Any]:
    """The QA admission input (``--qa-admission``), pinned by its sha256::

        {"schema": "chutes.qa-admission.v1",
         "sets": {"<set_id>": {"configs": {"<config_id>": {"oracle": "<bundle sha256>",
                                                           "pass": "<bundle sha256>"}},
                               "calibration": {"path": "<file>", "sha256": "<sha256>"}}}}

    A configuration names its oracle, its pass or both (one may await the other); ``calibration``
    (a judged set's, optional) is read here, its path relative to the input's directory, and
    pinned by its sha256; ``check_qa_calibration`` checks it against the set entry. An export named
    twice is refused. Returns ``{"sha256", "sets": {set_id: {"configs": {config_id: {"oracle",
    "pass"}}, "calibration": {"sha256", "data"} or None}}}``."""
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise GenerateError("--qa-admission sha256 mismatch")
    try:
        doc = json.loads(data)
    except ValueError:
        raise GenerateError("--qa-admission is not JSON") from None
    shape = f'{{"schema": "{QA_ADMISSION_SCHEMA}", "sets": {{"<set_id>": {{"configs": ...}}}}}}'
    if not (
        isinstance(doc, dict)
        and set(doc) == {"schema", "sets"}
        and doc["schema"] == QA_ADMISSION_SCHEMA
        and isinstance(doc["sets"], dict)
        and doc["sets"]
    ):
        raise GenerateError(f"--qa-admission is {shape}")
    seen: set[str] = set()
    out: dict[str, dict[str, Any]] = {}
    for set_id, entry in doc["sets"].items():
        # An id is printed only once it is an id; a malformed file's keys and values
        # are never echoed, only the field named.
        if not _QA_CONFIG_ID.fullmatch(set_id):
            raise GenerateError("--qa-admission names a set id that is not an id")
        where = f"--qa-admission {set_id}"
        if not (
            isinstance(entry, dict)
            and set(entry) <= {"configs", "calibration"}
            and isinstance(entry.get("configs"), dict)
            and entry["configs"]
        ):
            raise GenerateError(f"{where}: a set id and its {{configs, calibration}}")
        configs: dict[str, dict[str, str | None]] = {}
        for config_id, named in entry["configs"].items():
            if not _QA_CONFIG_ID.fullmatch(config_id):
                raise GenerateError(f"{where}: a configuration id that is not an id")
            here = f"{where} {config_id}"
            if not (isinstance(named, dict) and named and set(named) <= {"oracle", "pass"}):
                raise GenerateError(f"{here}: a configuration id and its oracle, its pass or both")
            for role, digest in sorted(named.items()):
                if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
                    raise GenerateError(f"{here}: its {role} is a bundle sha256")
                if digest in seen:
                    raise GenerateError(f"{here}: the export {digest} is named twice")
                seen.add(digest)
            configs[config_id] = {"oracle": named.get("oracle"), "pass": named.get("pass")}
        calibration = None
        if "calibration" in entry:
            named = entry["calibration"]
            if not (
                isinstance(named, dict)
                and set(named) == {"path", "sha256"}
                and isinstance(named["path"], str)
                and named["path"]
                and isinstance(named["sha256"], str)
                and _HEX64.fullmatch(named["sha256"])
            ):
                raise GenerateError(f"{where}: calibration is {{path, sha256}}")
            record = (Path(path).parent / named["path"]).read_bytes()
            if hashlib.sha256(record).hexdigest() != named["sha256"]:
                raise GenerateError(
                    f"{where}: the calibration record's sha256 is not {named['sha256']}"
                )
            calibration = {"sha256": named["sha256"], "data": record}
        out[set_id] = {"configs": configs, "calibration": calibration}
    return {"sha256": sha256, "sets": out}


def check_qa_calibration(data: bytes, item: dict[str, Any]) -> dict[str, Any]:
    """A judged QA set's calibration record (``chutes.qa-calibration.v1``) checked by the consumer's
    rules against the set entry ``item``, or a ``GenerateError`` naming the field (never a value or
    key of the record): the producer's canonical bytes (``canonical_bytes``; one final newline
    allowed); exactly the record's fields, digests, counts and grades only; ``set_id`` the set's;
    ``judge`` the entry's default judge (provider, model and settings exactly) with the entry's
    ``template_sha256``; ``configs`` exactly the set's configurations, each with the entry's
    ``pack_sha256``; each case kind once, graded at most once per sampled item (``n`` at most the
    sample); ``agreement_micros`` recomputed from ``cases`` (floor(1e6 x sum(agree) / sum(n)), 0
    without a case), ``unparseable`` within the disagreements, ``threshold_micros`` 980,000, and
    ``passed`` true only at an agreement of at least the threshold, with the producer's complete
    shape: a case kind graded for every sampled item, and both expected verdicts each under 98% of
    the cases, so a judge answering one verdict to every case cannot pass. (``passed`` false is the
    tool's verdict, or its partial record at its spend cap.) Returns ``{"agreement_micros",
    "passed", "items"}`` (``items``: the sample, summed over the configurations)."""

    def bad(why: str) -> GenerateError:
        return GenerateError(f"--qa-admission {item['set_id']}: the calibration record {why}")

    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise bad("is not UTF-8 JSON") from None
    if not isinstance(doc, dict):
        raise bad("is not a JSON object")
    # The producer's bytes (the calibration tool's ``write_record``: ``canonical_bytes``, ASCII with
    # escapes, integers only), with one final newline allowed.
    try:
        form = canonical_bytes(doc)
    except NonCanonicalValue:
        form = b""
    if not form or data not in (form, form + b"\n"):
        raise bad("is not canonical JSON (canonical_bytes: sorted keys, compact, ASCII, integers)")
    if set(doc) != _QA_CALIBRATION_KEYS:  # counts, never the keys themselves
        extra, missing = len(set(doc) - _QA_CALIBRATION_KEYS), len(_QA_CALIBRATION_KEYS - set(doc))
        raise bad(f"has {extra} unexpected and {missing} missing top-level fields")
    if doc["schema"] != QA_CALIBRATION_SCHEMA:
        raise bad(f"is not {QA_CALIBRATION_SCHEMA}")
    if doc["set_id"] != item["set_id"]:
        raise bad("calibrates another set")
    entry_judge = item["qa"]["grading"]["judge"]
    default, judge = entry_judge["default"], doc["judge"]
    if not (isinstance(judge, dict) and set(judge) == _QA_CALIBRATION_JUDGE):
        raise bad("judge is not {provider, model, settings, template_sha256}")
    if not all(
        _same_json(judge[name], default[name]) for name in ("provider", "model", "settings")
    ):
        raise bad("judge is not the set entry's default judge (its provider, model and settings)")
    if judge["template_sha256"] != entry_judge["template_sha256"]:
        raise bad("judge template is not the set entry's")
    entry_configs = {config["id"]: config for config in item["qa"]["configs"]}
    configs = doc["configs"]
    if not (
        isinstance(configs, list)
        and all(isinstance(c, dict) and set(c) == _QA_CALIBRATION_CONFIG for c in configs)
    ):
        raise bad("configs are not [{id, pack_sha256, items, item_ids_sha256}]")
    ids = [c["id"] for c in configs]
    if not all(isinstance(i, str) for i in ids) or sorted(ids) != sorted(entry_configs):
        raise bad(f"configs are not the set's configurations ({', '.join(entry_configs)})")
    items = 0
    for config in configs:
        if config["pack_sha256"] != entry_configs[config["id"]]["pack_sha256"]:
            raise bad(f"names another pack for {config['id']} than the set entry's")
        if not (_count(config["items"]) and config["items"] >= 1):
            raise bad(f"names no sample for {config['id']} (items is a positive count)")
        if not (
            isinstance(config["item_ids_sha256"], str)
            and _HEX64.fullmatch(config["item_ids_sha256"])
        ):
            raise bad(f"names no item_ids_sha256 for {config['id']}")
        items += config["items"]
    cases = doc["cases"]
    if not (
        isinstance(cases, list)
        and all(isinstance(c, dict) and set(c) == _QA_CALIBRATION_CASE for c in cases)
    ):
        raise bad("cases are not [{kind, expected, n, agree}]")
    total = agreed = 0
    by_verdict = {"correct": 0, "incorrect": 0}
    kinds: set[str] = set()
    for case in cases:
        if not (isinstance(case["kind"], str) and _QA_CASE_KIND.fullmatch(case["kind"])):
            raise bad("names a case kind that is not a name")
        if case["kind"] in kinds:
            raise bad("names a case kind twice")
        kinds.add(case["kind"])
        if case["expected"] not in by_verdict:
            raise bad("names a case whose expected verdict is not correct or incorrect")
        if not (_count(case["n"]) and _count(case["agree"]) and case["agree"] <= case["n"]):
            raise bad("names a case whose n and agree are not counts with agree at most n")
        if case["n"] > items:  # at most one case of a kind per sampled item
            raise bad("names a case kind graded more times than its sample has items")
        by_verdict[case["expected"]] += case["n"]
        total += case["n"]
        agreed += case["agree"]
    if not (_count(doc["unparseable"]) and doc["unparseable"] <= total - agreed):
        raise bad("counts more unparseable replies than disagreements")
    agreement = (10**6 * agreed) // total if total else 0
    if not (type(doc["agreement_micros"]) is int and doc["agreement_micros"] == agreement):
        raise bad("states an agreement_micros its cases do not give")
    if not (
        type(doc["threshold_micros"]) is int and doc["threshold_micros"] == QA_CALIBRATION_THRESHOLD
    ):
        raise bad("states a threshold_micros other than 980,000")
    if not isinstance(doc["passed"], bool):
        raise bad("states passed as neither true nor false")
    if doc["passed"] and agreement < QA_CALIBRATION_THRESHOLD:
        raise bad("states passed with an agreement under the 980,000 threshold")
    if doc["passed"]:
        # A passed record has the producer's complete shape. (a) Its sample is
        # backed by its cases: some case kind was graded for every sampled item (the producer
        # grades each of HLE's three kinds, and HealthBench's content_free, on every item). (b)
        # Both expected verdicts, each under the threshold's share of all cases: a judge giving
        # one verdict to every case then agrees on at most that share, under 980,000, and cannot
        # pass (with HealthBench's content_free on all 200 items, criterion_performed needs 5).
        if not any(case["n"] == items for case in cases):
            raise bad("states passed, and no case kind was graded for every sampled item")
        if not all(
            0 < n and n * 10**6 < QA_CALIBRATION_THRESHOLD * total for n in by_verdict.values()
        ):
            raise bad(
                "states passed without both expected verdicts each under 98% of its cases "
                "(a judge giving one verdict to every case would pass)"
            )
    usage = doc["usage"]
    if not (
        isinstance(usage, dict)
        and set(usage) == _QA_CALIBRATION_USAGE
        and all(_count(usage[name]) for name in ("calls", "prompt_tokens", "completion_tokens"))
        and isinstance(usage["cost_usd"], str)
        and _QA_DECIMAL.fullmatch(usage["cost_usd"])
    ):
        raise bad("usage is not {calls, prompt_tokens, completion_tokens, cost_usd}")
    for name in ("started_at", "ended_at"):
        if not (isinstance(doc[name], str) and _QA_UTC.fullmatch(doc[name])):
            raise bad(f"{name} is not a UTC time ending in Z")
    tool = doc["tool"]
    if not (
        isinstance(tool, dict)
        and set(tool) == _QA_CALIBRATION_TOOL_KEYS
        and (tool["repository"], tool["path"]) == QA_CALIBRATION_TOOL
        and isinstance(tool["commit"], str)
        and _HEX40.fullmatch(tool["commit"])
        and isinstance(tool["sha256"], str)
        and _HEX64.fullmatch(tool["sha256"])
    ):
        raise bad(
            "tool is not chutes-sandboxes' tools/qa_calibrate.py at a commit, with its sha256"
        )
    return {"agreement_micros": agreement, "passed": doc["passed"], "items": items}


def _sampling_micros(settings: dict[str, Any]) -> dict[str, Any]:
    """A catalog judge's settings in run spec v5's form, as the API's ``qa_runs.sampling_micros``
    converts them: ``reasoning_effort`` and the integer parameters (``QA_SAMPLING_INTEGERS``)
    unchanged, every other parameter as ``<name>_micros`` (exactly the value x 10^6)."""
    out: dict[str, Any] = {}
    for name, value in settings.items():
        if name == "reasoning_effort" or name in ss.QA_SAMPLING_INTEGERS:
            out[name] = value
            continue
        try:
            scaled = Decimal(repr(value) if isinstance(value, float) else value) * 10**6
        except (InvalidOperation, TypeError, ValueError):
            raise GenerateError(f"the set's judge setting {name} is not a number") from None
        if isinstance(value, bool) or scaled != scaled.to_integral_value():
            raise GenerateError(f"the set's judge setting {name} has no micros form")
        out[f"{name}_micros"] = int(scaled)
    if not ss.qa_sampling_ok(out):
        raise GenerateError("the set's judge settings have no run spec v5 form")
    return out


def qa_spec_judge(judge: dict[str, Any] | None) -> dict[str, Any] | None:
    """The judge a QA run's spec signs when its request names none or the catalog's own: the set
    entry's default judge as the API's ``qa_runs._judge`` builds it (r9 bc071a5e): provider, model,
    the settings in run spec v5's form (kept when already in it, ``qa_sampling_ok``) and the
    template's sha256; None for a method graded by code."""
    if judge is None:
        return None
    default = judge["default"]
    settings = copy.deepcopy(default["settings"])
    if not ss.qa_sampling_ok(settings):
        settings = _sampling_micros(settings)
    return {
        "provider": default["provider"],
        "model": default["model"],
        "settings": settings,
        "template_sha256": judge["template_sha256"],
    }


def _final_trials(run: VerifiedRun) -> dict[str, Any]:
    """Each item's final attempt (``VerifiedRun.final_attempts``: the shared module revision 6 rule
    over its finished attempts) as its trial, by task id."""
    finals = run.final_attempts()
    out: dict[str, Any] = {}
    for trial in run.trials().values():
        if finals.get(trial.task_id) == trial.attempt:
            out.setdefault(trial.task_id, trial)
    return out


def _decided_completed(trial: Any) -> bool:
    """The runner signed the trial ``completed`` with its claim, the sandbox API decided it so
    without a downgrade, and its own evidence is complete and not cut by the deadline: a decided
    item."""
    return (
        trial.signed is not None
        and trial.signed.get("class") == "completed"
        and trial.claim is not None
        and trial.decided_class == "completed"
        and trial.decided.get("source") in (None, "runner")
        and not trial.decided.get("downgraded_from")
        and trial.complete
        and not trial.deadline_cut
    )


def admit_qa_sets(
    inputs: SetsInputs, decider: _Decider, qa_items: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Each QA set's admission decision (module docstring, "QA admission"), in the list's order:
    ``{set_id, status, why, configs: [{id, oracle, pass}], calibration}``. Every export and
    record the input names is checked; one that fails refuses the run. A set lists only when each
    configuration of its entry has an accepted oracle and pass and, for a judged set, its
    calibration record passed over a sample of at least ``QA_CALIBRATION_MIN_ITEMS``."""
    admission = inputs.qa_admission
    assert admission is not None
    by_id = {item["set_id"]: item for item in qa_items}
    for set_id, named in sorted(admission["sets"].items()):
        item = by_id.get(set_id)
        if item is None:
            raise GenerateError(f"--qa-admission names {set_id!r}, not a QA set of the list")
        stray = sorted(set(named["configs"]) - {c["id"] for c in item["qa"]["configs"]})
        if stray:
            raise GenerateError(f"--qa-admission {set_id}: {stray} are not its configurations")
        if named["calibration"] is not None and item["qa"]["grading"]["judge"] is None:
            raise GenerateError(
                f"--qa-admission {set_id}: a calibration record for a set graded by code"
            )
    out: list[dict[str, Any]] = []
    for item in qa_items:
        set_id = item["set_id"]
        named = admission["sets"].get(set_id)
        judged = item["qa"]["grading"]["judge"] is not None
        rows: list[dict[str, Any]] = []
        missing: list[str] = []
        for config in item["qa"]["configs"]:
            config_id = config["id"]
            entry = (named or {"configs": {}})["configs"].get(config_id)
            row: dict[str, Any] = {"id": config_id, "oracle": None, "pass": None}
            rows.append(row)
            if entry is None:
                missing.append(f"{config_id} is not admitted")
                continue
            for role, check in (("oracle", decider.qa_oracle_ok), ("pass", decider.qa_pass_ok)):
                digest = entry[role]
                if digest is None:
                    missing.append(f"{config_id} has no {role}")
                    continue
                ok, why, facts = check(digest, set_id, item, config_id)
                if not ok:
                    raise GenerateError(f"--qa-admission {set_id}/{config_id} {role}: {why}")
                row[role] = facts
        calibration = None
        if judged:
            record = (named or {}).get("calibration")
            if record is None:
                missing.append("no calibration record")
            else:
                facts = check_qa_calibration(record["data"], item)
                calibration = {"sha256": record["sha256"], **facts}
                if not facts["passed"]:
                    missing.append(
                        f"the calibration did not pass ({facts['agreement_micros']:,} micros "
                        f"agreement, threshold {QA_CALIBRATION_THRESHOLD:,})"
                    )
                elif facts["items"] < QA_CALIBRATION_MIN_ITEMS:
                    missing.append(
                        f"the calibration sampled {facts['items']} items, under "
                        f"{QA_CALIBRATION_MIN_ITEMS}"
                    )
        if named is None:
            status, why = QA_STATUS, "not in the admission input"
        elif missing:
            status, why = QA_STATUS, "; ".join(missing)
        else:
            status = QA_LISTED
            why = "every configuration has its accepted oracle and pass" + (
                "; the calibration passed" if judged else ""
            )
        out.append(
            {
                "set_id": set_id,
                "status": status,
                "why": why,
                "configs": rows,
                "calibration": calibration,
            }
        )
    return out


def qa_admission_lines(decisions: Iterable[dict[str, Any]]) -> list[str]:
    """The generator's log of the admission: one line per QA set, ids, digests and counts only."""
    return [f"qa-admission {d['set_id']}: {d['status']} ({d['why']})" for d in decisions]


def generate_sets(inputs: SetsInputs) -> dict[str, Any]:
    """The task list for ``inputs.mode`` (``x1`` or ``x2``); see the module docstring."""
    if inputs.mode not in ("x1", "x2"):
        raise GenerateError("--mode is x1 or x2")
    if inputs.task_list.get("schema") != TASK_LIST_SCHEMA:
        raise GenerateError("--task-list must be the installed task list")
    if not _TIMESTAMP.fullmatch(inputs.reviewed_at):
        raise GenerateError("--reviewed-at is a UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    if inputs.mode == "x2" and inputs.cohort is None:
        raise GenerateError("--pins (the pin set v2 bytes) is required in x2 mode")
    if inputs.carried:
        if inputs.mode != "x2" or inputs.cohort is None:
            raise GenerateError("a carried cohort (--carry) is for x2, after the current --pins")
        seen = {inputs.cohort.sha256}
        for carry in inputs.carried:
            if carry.current_sha256 != inputs.cohort.sha256:
                raise GenerateError(
                    f"the carry record for {carry.cohort.sha256} names another current pin set"
                )
            if carry.cohort.sha256 in seen:
                raise GenerateError(f"pin set {carry.cohort.sha256} is given twice")
            seen.add(carry.cohort.sha256)
    named = frozenset(inputs.named_sets)
    if inputs.mode != "x2" and (named or inputs.qa_packs is not None):
        raise GenerateError("--named-set and --qa-packs are for x2 only")
    inputs.qa_admitted = None
    if inputs.qa_admission is not None:
        if inputs.mode != "x2":
            raise GenerateError("--qa-admission is for x2 only")
        if inputs.qa_packs is None:
            raise GenerateError("--qa-admission needs --qa-packs (the QA sets it lists)")
    if len(named) != len(inputs.named_sets):
        raise GenerateError("--named-set names a set twice")
    listed_by_id = {item["set_id"]: item for item in inputs.task_list["sets"]}
    for item in inputs.task_list["sets"]:
        if item["harness"] == QA_HARNESS:
            raise GenerateError(
                f"{item['set_id']}: a task list's qa sets come from --qa-packs only (give the base)"
            )
    for set_id in sorted(named):
        if set_id not in listed_by_id:
            raise GenerateError(f"--named-set {set_id!r} is not a set of the task list")
        if listed_by_id[set_id]["harness"] != "harbor":
            raise GenerateError(f"--named-set {set_id!r}: a named set is a Harbor set")
        if set_id in inputs.hosted_pass:
            raise GenerateError(f"--named-set {set_id!r}: a named set has no hosted pass")
    try:
        validate_candidate(inputs.candidate)
    except (CatalogError, jsonschema.ValidationError) as exc:
        message = exc.message if isinstance(exc, jsonschema.ValidationError) else str(exc)
        raise GenerateError(f"the candidate catalog is invalid: {message}") from None
    by_id = _check_sources(inputs.task_list, inputs.candidate, named)
    for carry in inputs.carried:
        for set_id, task_id in sorted(carry.exceptions):
            tasks = by_id.get(set_id, {}).get("tasks", []) if set_id in listed_by_id else []
            if not any(task["task_id"] == task_id for task in tasks):
                raise GenerateError(
                    f"the carry record for {carry.cohort.sha256} excepts {set_id}/{task_id}, "
                    "which is no candidate task of a set of the task list"
                )
    if inputs.mode != "x2" and (inputs.set_fields or inputs.agent_network):
        raise GenerateError("set_fields and agent_network are read in x2 only")
    _check_task_values(inputs, listed_by_id, by_id, named)
    for set_id, task_id in sorted(inputs.agent_network):
        if set_id not in listed_by_id or set_id in named:
            continue  # a set outside the task list is not read, as its facts are not; nor is a
            # named set's (no task of it is decided)
        if listed_by_id[set_id]["harness"] != "harbor":
            raise GenerateError(f"{AGENT_NETWORK} {set_id}/{task_id}: a Harbor set's task only")
        if not any(task["task_id"] == task_id for task in by_id[set_id]["tasks"]):
            raise GenerateError(f"{AGENT_NETWORK} {set_id}/{task_id}: no candidate task")

    def allow_for(set_id: str) -> list[dict[str, Any]]:
        if inputs.mode == "x1" and listed_by_id[set_id]["harness"] == "harbor":
            return copy.deepcopy(listed_by_id[set_id]["recommended_allow"])
        if set_id in named:  # no candidate entry: the allow file's R, else the task list's
            return copy.deepcopy(
                inputs.allow.get(set_id, listed_by_id[set_id]["recommended_allow"])
            )
        return copy.deepcopy(inputs.allow.get(set_id, by_id[set_id]["recommended_allow"]))

    decider = _Decider(inputs)
    if inputs.mode == "x2" and inputs.hosted_pass:
        if not isinstance(inputs.hosted_pass, dict):
            raise GenerateError('--hosted-pass is {"<set_id>": {task_id, evidence, bundle_sha256}}')
        for set_id, entry in sorted(inputs.hosted_pass.items()):
            if set_id not in listed_by_id:
                raise GenerateError(f"--hosted-pass names {set_id!r}, not a set of the task list")
            ok, why = decider.hosted_pass_ok(set_id, entry)
            if not ok:
                raise GenerateError(f"--hosted-pass {set_id}: {why}")
    sets_out: list[dict[str, Any]] = []
    for item in inputs.task_list["sets"]:
        set_id = item["set_id"]
        allow = allow_for(set_id)
        base = _note_base(item, inputs.mode)
        extra = _extra_note(set_id, inputs.set_notes)
        if set_id in named:  # in_progress, no task decided (x2 only)
            out = _named_set(item, allow, base, extra)
            for key in SET_FIELD_KEYS:  # the reviewed facts file is their one source
                out.pop(key, None)
            for key, value in sorted((inputs.set_fields.get(set_id) or {}).items()):
                out[key] = copy.deepcopy(value)
            sets_out.append(out)
            continue
        cset = by_id[set_id]
        tasks: list[dict[str, Any]] = []
        excluded: list[dict[str, Any]] = []
        if inputs.mode == "x1":
            status = item["status"]
            installed = {task["task_id"]: task for task in item["tasks"]}
            candidate_ids = {task["task_id"] for task in cset["tasks"]}
            stray = sorted(set(installed) - candidate_ids)
            if stray:
                raise GenerateError(f"{set_id}: installed tasks outside the candidate: {stray}")
            tasks = [copy.deepcopy(task) for task in item["tasks"]]  # in the installed order
            for task in cset["tasks"]:
                if task["task_id"] not in installed:
                    excluded.append(_excluded(task["task_id"], "not_seeded", X1_HELD))
        else:
            status = "in_progress"
            passed = inputs.hosted_pass.get(set_id)
            for task in cset["tasks"]:
                task_id = task["task_id"]
                evidence, why = decider.decide(cset, task, allow)
                network = inputs.grading_network.get((set_id, task_id))
                storage = inputs.storage_class.get((set_id, task_id))
                profile = inputs.security_profile.get((set_id, task_id))
                unanswered = inputs.grading_unanswered.get((set_id, task_id))
                if why is not None:
                    excluded.append(
                        _excluded(
                            task_id,
                            *why,
                            network=network,
                            storage_class=storage,
                            security_profile=profile,
                            unanswered=unanswered,
                        )
                    )
                    continue
                assert evidence is not None
                if passed is not None and passed.get("task_id") == task_id and not evidence:
                    evidence = copy.deepcopy(passed["evidence"])
                entry = {
                    "task_id": task_id,
                    "image": _image_entry(task["images"]["agent_ready"], task["docker_image"]),
                    "grader_image": _image_entry(task["images"]["grader_ready"], None),
                    "evidence": evidence or None,
                }
                reason = inputs.agent_network.get((set_id, task_id))
                if reason is not None:  # from the reviewed facts file only
                    entry[AGENT_NETWORK] = {"label": PUBLIC_INTERNET, "reason": reason}
                if network is not None:
                    entry[plans.GRADING_NETWORK] = copy.deepcopy(network)
                if storage is not None:
                    entry[STORAGE_CLASS] = storage
                if profile is not None:
                    entry[SECURITY_PROFILE] = dict(profile)
                if unanswered is not None:
                    entry[plans.GRADING_UNANSWERED] = dict(unanswered)
                openshell_image = _openshell_image_entry(task["images"].get(OPENSHELL_READY))
                if openshell_image is not None and entry["image"] is not None:
                    entry[OPENSHELL_IMAGE] = openshell_image
                tasks.append(entry)
            # A set with references lists on its pass and a task's oracle evidence at its threshold.
            # A Harbor set without reference solutions lists on its pass alone, whatever the pass's
            # reward: the pass proves the hosted path, not the model;
            # its task must be listed (a pass on an excluded task lists nothing).
            no_reference = set_id in NO_REFERENCE_SETS and cset["harness"] == "harbor"
            if passed is not None and (
                any(
                    t["evidence"] is not None
                    and t["evidence"]["reward_micros"] >= item["pass_threshold_micros"]
                    for t in tasks
                )
                or (no_reference and any(t["task_id"] == passed.get("task_id") for t in tasks))
            ):
                status = "listed"
        carried = inputs.listed_notes.get(set_id) or {}
        said = [carried[t["task_id"]] for t in tasks if t["task_id"] in carried]
        extra = " ".join([*([extra] if extra else []), *said])
        shell = _set_shell(item, cset, allow, status)
        out = _finish_set(shell, tasks, excluded, item, base, extra)
        if inputs.mode == "x2":  # the reviewed facts file is their one source
            for key in SET_FIELD_KEYS:
                out.pop(key, None)
            for key, value in sorted((inputs.set_fields.get(set_id) or {}).items()):
                out[key] = copy.deepcopy(value)
        sets_out.append(out)
    uncandidated = set(named)
    if inputs.qa_packs is not None:  # after the task list's sets, in sources.json's order
        qa_items = qa_sets(
            inputs.qa_packs, set_notes=inputs.set_notes, set_fields=inputs.set_fields
        )
        for qa_item in qa_items:
            if qa_item["set_id"] in listed_by_id:
                raise GenerateError(f"{qa_item['set_id']}: a qa set's id is a task list set's")
        if inputs.qa_admission is not None:  # only a set's status changes
            inputs.qa_admitted = admit_qa_sets(inputs, decider, qa_items)
            admitted = {d["set_id"] for d in inputs.qa_admitted if d["status"] == QA_LISTED}
            for qa_item in qa_items:
                if qa_item["set_id"] in admitted:
                    qa_item["status"] = QA_LISTED
        for qa_item in qa_items:
            uncandidated.add(qa_item["set_id"])
            sets_out.append(qa_item)
    doc = {
        "schema": TASK_LIST_SCHEMA,
        "reviewed_at": inputs.reviewed_at,
        "source_commit": inputs.source_commit,
        "sets": sets_out,
    }
    check_sets(doc, inputs.candidate, frozenset(uncandidated))
    return doc


def _check_task_values(
    inputs: SetsInputs,
    listed_by_id: dict[str, Any],
    by_id: dict[str, Any],
    named: frozenset[str],
) -> None:
    """The reviewed ``grading_network``, ``storage_class`` and ``security_profile`` entries against
    the lists: x2 only; each names a candidate task of a Harbor set (an entry for a set outside the
    task list, or for a named set, is not read, as its facts are not); so does each
    ``listed_notes`` entry; a grading network only on a patch-transfer set's task that has a
    ``grading_needs_network`` fact and no ``grading_host_denied`` one; a security profile only on
    a shared-mode set's task; an unanswered destination only on a patch-transfer set's task without
    a grading network."""
    if inputs.mode != "x2" and (
        inputs.grading_network
        or inputs.storage_class
        or inputs.security_profile
        or inputs.grading_unanswered
        or inputs.listed_notes
    ):
        raise GenerateError(
            f"{plans.GRADING_NETWORK}, {STORAGE_CLASS}, {SECURITY_PROFILE}, "
            f"{plans.GRADING_UNANSWERED} and listed_notes are read in x2 only"
        )
    facts: dict[tuple[str, Any], set[str]] = {}
    for fact in inputs.exclusions:
        where = (fact["set_id"], fact["match"].get("task_id"))
        facts.setdefault(where, set()).add(fact["reason"])
    noted = {(set_id, task) for set_id, tasks in inputs.listed_notes.items() for task in tasks}
    entries: Iterable[tuple[str, str]]
    for name, entries in (
        (plans.GRADING_NETWORK, inputs.grading_network),
        (STORAGE_CLASS, inputs.storage_class),
        (SECURITY_PROFILE, inputs.security_profile),
        (plans.GRADING_UNANSWERED, inputs.grading_unanswered),
        ("listed_notes", noted),
    ):
        for set_id, task_id in sorted(entries):
            if set_id not in listed_by_id or set_id in named:
                continue
            item = listed_by_id[set_id]
            if item["harness"] != "harbor":
                raise GenerateError(f"{name} {set_id}/{task_id}: a Harbor set's task only")
            if not any(task["task_id"] == task_id for task in by_id[set_id]["tasks"]):
                raise GenerateError(f"{name} {set_id}/{task_id}: no candidate task")
            if name == SECURITY_PROFILE and item["grading"]["mode"] != "shared":
                raise GenerateError(f"{name} {set_id}/{task_id}: a shared-mode set's task only")
            if name not in (plans.GRADING_NETWORK, plans.GRADING_UNANSWERED):
                continue
            if item["grading"]["mode"] != "patch_transfer":
                raise GenerateError(f"{name} {set_id}/{task_id}: a patch-transfer set's task only")
            if name != plans.GRADING_NETWORK:
                if (set_id, task_id) in inputs.grading_network:
                    raise GenerateError(
                        f"{name} {set_id}/{task_id}: the task has a {plans.GRADING_NETWORK}"
                    )
                continue
            reasons = facts.get((set_id, task_id), set())
            if GRADING_NEEDS_NETWORK not in reasons or "grading_host_denied" in reasons:
                raise GenerateError(
                    f"{name} {set_id}/{task_id}: the task's reviewed fact is "
                    f"{GRADING_NEEDS_NETWORK}, not grading_host_denied"
                )


def check_sets(
    doc: dict[str, Any],
    candidate: dict[str, Any],
    uncandidated: frozenset[str] = frozenset(),
) -> None:
    """The output's checks before it is written: this package's schema and the sandbox API's start
    rules (``validate_catalog``), and every task of each set's candidate entry exactly once in
    ``tasks`` or ``excluded_tasks``. A set of ``uncandidated`` (a named set, a qa set)
    has no candidate entry and lists and excludes nothing."""
    try:
        validate_catalog(doc)
    except (CatalogError, jsonschema.ValidationError) as exc:
        message = exc.message if isinstance(exc, jsonschema.ValidationError) else str(exc)
        raise GenerateError(f"the generated task list is invalid: {message}") from None
    by_id = {item["set_id"]: item for item in candidate["sets"]}
    for item in doc["sets"]:
        if item["set_id"] in uncandidated:
            if item["set_id"] in by_id or item["tasks"] or item["excluded_tasks"]:
                raise GenerateError(f"{item['set_id']}: a named or qa set decides no task")
            continue
        want = [task["task_id"] for task in by_id[item["set_id"]]["tasks"]]
        have = [task["task_id"] for task in item["tasks"]] + [
            entry["task_id"] for entry in item["excluded_tasks"]
        ]
        if sorted(want) != sorted(have) or len(set(have)) != len(have):
            raise GenerateError(f"{item['set_id']}: not every candidate task appears exactly once")


def sets_bytes(doc: dict[str, Any]) -> bytes:
    """The task list's file form: two-space indent and a final newline (as catalog/sets.json)."""
    return (json.dumps(doc, indent=2) + "\n").encode("utf-8")


GENERATION_SCHEMA = "chutes.sandbox-catalog-generation.v1"


def generation_record(inputs: SetsInputs, doc: dict[str, Any], data: bytes) -> dict[str, Any]:
    """The generation record of the task list ``doc`` whose file bytes are ``data``: its sha256,
    every pin set (the current one, then each carried one with its carry record's sha256 and the
    tasks it excepts) with its releases and the tasks listed from its lines (by the listed key's
    ``runtime.pin_set_sha256``), and each hosted pass with its export."""
    listed: dict[str, list[str]] = {}
    for item in doc["sets"]:
        for task in item["tasks"]:
            key = (task.get("evidence") or {}).get("key")
            if isinstance(key, dict):
                sha = str((key.get("runtime") or {}).get("pin_set_sha256"))
                listed.setdefault(sha, []).append(f"{item['set_id']}/{task['task_id']}")

    def pin_set(role: str, cohort: Cohort, **extra: Any) -> dict[str, Any]:
        return {
            "role": role,
            "pin_set_sha256": cohort.sha256,
            "releases": {tee: release[0] for tee, release in sorted(cohort.releases.items())},
            "listed": sorted(listed.get(cohort.sha256, [])),
            **extra,
        }

    pin_sets = [pin_set("current", inputs.cohort)] if inputs.cohort is not None else []
    pin_sets += [
        pin_set(
            "carried",
            carry.cohort,
            carry_record_sha256=carry.record_sha256,
            exceptions=[f"{set_id}/{task_id}" for set_id, task_id in sorted(carry.exceptions)],
        )
        for carry in inputs.carried
    ]
    passes = []
    if inputs.mode == "x2":
        for set_id, entry in sorted(inputs.hosted_pass.items()):
            passes.append(
                {
                    "set_id": set_id,
                    "task_id": entry["task_id"],
                    "bundle_sha256": entry["bundle_sha256"],
                    "trial_id": entry["evidence"]["ref"][len("trial:") :],
                    "reward_micros": entry["evidence"]["reward_micros"],
                }
            )
    record: dict[str, Any] = {
        "schema": GENERATION_SCHEMA,
        "mode": inputs.mode,
        "sets_sha256": hashlib.sha256(data).hexdigest(),
        "reviewed_at": inputs.reviewed_at,
        "source_commit": inputs.source_commit,
        "pin_sets": pin_sets,
        "hosted_passes": passes,
    }
    # Only when given, so a record without them keeps its earlier form.
    if inputs.named_sets:
        record["named_sets"] = sorted(inputs.named_sets)
    if inputs.qa_packs is not None:
        record["qa_packs_sha256"] = inputs.qa_packs_sha256
        record["qa_sets"] = [
            item["set_id"] for item in doc["sets"] if item["harness"] == QA_HARNESS
        ]
    if inputs.qa_admission is not None and inputs.qa_admitted is not None:
        # The admission input's sha256 and, per QA set, its status and why, each
        # configuration's oracle and pass exports and the calibration record's sha256.
        record["qa_admission"] = {
            "sha256": inputs.qa_admission["sha256"],
            "sets": copy.deepcopy(inputs.qa_admitted),
        }
    return record


def _cmd_sets(args: argparse.Namespace) -> int:
    try:
        candidate = load_catalog_file(Path(args.candidate), args.candidate_sha256)
        task_list = load_catalog_file(Path(args.task_list), args.task_list_sha256)
    except CatalogError as exc:
        raise GenerateError(str(exc)) from None
    if candidate.get("schema") != CANDIDATE_SCHEMA:
        raise GenerateError("--candidate must be the candidate catalog")
    if args.mode == "x2" and (args.exclusions is None or args.exclusions_sha256 is None):
        raise GenerateError("--exclusions and --exclusions-sha256 are required in x2 mode")
    records = {sha: record for record, sha in load_records(args.records).values()}
    hosted = json.loads(Path(args.hosted_pass).read_text()) if args.hosted_pass else {}
    pins = [Path(path).read_bytes() for path in args.pins]
    cohort = Cohort.from_bytes(pins[0]) if pins else None
    if args.mode != "x2" and (args.carry or len(pins) > 1):
        raise GenerateError("--carry and a further --pins are for x2 only")
    carried = load_carries(args.carry, pins[1:], cohort)
    if (carried or (args.mode == "x2" and args.hosted_pass)) and not args.generation_record:
        raise GenerateError("--generation-record is required with --carry or --hosted-pass")
    if (args.qa_packs is None) != (args.qa_packs_sha256 is None):
        raise GenerateError("--qa-packs and --qa-packs-sha256 go together")
    qa_packs = (
        load_qa_packs(args.qa_packs, args.qa_packs_sha256) if args.qa_packs is not None else None
    )
    if (args.qa_admission is None) != (args.qa_admission_sha256 is None):
        raise GenerateError("--qa-admission and --qa-admission-sha256 go together")
    if args.qa_pack_dir is not None and args.qa_admission is None:
        raise GenerateError("--qa-pack-dir is read with --qa-admission only")
    if args.qa_admission is not None and not args.generation_record:
        raise GenerateError("--generation-record is required with --qa-admission")
    qa_admission = (
        load_qa_admission(args.qa_admission, args.qa_admission_sha256)
        if args.qa_admission is not None
        else None
    )
    inputs = SetsInputs(
        mode=args.mode,
        candidate=candidate,
        task_list=task_list,
        reviewed_at=args.reviewed_at,
        source_commit=args.source_commit,
        records=records,
        allow=json.loads(Path(args.allow_file).read_text()) if args.allow_file else {},
        evidence=load_evidence(args.evidence),
        seeding=load_seeding_records(args.seeding_records),
        bundles=Path(args.bundles) if args.bundles else None,
        hosted_pass=hosted,
        build_outcomes=load_build_outcomes(args.build_ledger),
        exclusions=load_exclusions(args.exclusions, args.exclusions_sha256)
        if args.exclusions
        else [],
        cohort=cohort,
        runner_records=args.runner_record_sha256,
        carried=carried,
        set_notes=load_set_notes(args.exclusions, args.exclusions_sha256)
        if args.exclusions
        else {},
        set_fields=load_set_fields(args.exclusions, args.exclusions_sha256)
        if args.exclusions and args.mode == "x2"
        else {},
        agent_network=load_agent_network(args.exclusions, args.exclusions_sha256)
        if args.exclusions and args.mode == "x2"
        else {},
        grading_network=load_grading_network(args.exclusions, args.exclusions_sha256)
        if args.exclusions and args.mode == "x2"
        else {},
        storage_class=load_storage_class(args.exclusions, args.exclusions_sha256)
        if args.exclusions and args.mode == "x2"
        else {},
        security_profile=load_security_profile(args.exclusions, args.exclusions_sha256)
        if args.exclusions and args.mode == "x2"
        else {},
        grading_unanswered=load_grading_unanswered(args.exclusions, args.exclusions_sha256)
        if args.exclusions and args.mode == "x2"
        else {},
        listed_notes=load_listed_notes(args.exclusions, args.exclusions_sha256)
        if args.exclusions and args.mode == "x2"
        else {},
        named_sets=args.named_set,
        qa_packs=qa_packs,
        qa_packs_sha256=args.qa_packs_sha256,
        qa_admission=qa_admission,
        qa_pack_dir=Path(args.qa_pack_dir) if args.qa_pack_dir is not None else None,
    )
    doc = generate_sets(inputs)
    data = sets_bytes(doc)
    record = (
        candidate_bytes(generation_record(inputs, doc, data)) if args.generation_record else None
    )
    write_atomic(Path(args.out), data)
    for line in qa_admission_lines(inputs.qa_admitted or []):
        print(line, file=sys.stderr)
    print(f"ok {hashlib.sha256(data).hexdigest()} {args.out}")
    if record is not None:
        write_atomic(Path(args.generation_record), record)
        print(f"record {hashlib.sha256(record).hexdigest()} {args.generation_record}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="generate.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("sets", help="a task list, catalog X1 or X2")
    p.add_argument("--mode", required=True, choices=("x1", "x2"))
    p.add_argument("--candidate", required=True)
    p.add_argument("--candidate-sha256", required=True)
    p.add_argument("--task-list", required=True, help="the installed task list")
    p.add_argument("--task-list-sha256", required=True)
    p.add_argument("--reviewed-at", required=True)
    p.add_argument("--source-commit", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--records", action="append", default=[], help="record file or directory")
    p.add_argument("--allow-file", help='final reviewed R per set: {"<set_id>": [rules]}')
    p.add_argument(
        "--pins",
        action="append",
        default=[],
        help="pin set v2 bytes (x2): first the current set from GET /v1/pins, then each carried set",
    )
    p.add_argument(
        "--carry",
        action="append",
        default=[],
        help="<carried pin set file>=<carry record file>, one per further --pins (x2)",
    )
    p.add_argument("--evidence", action="append", default=[], help="accepting evidence lines")
    p.add_argument("--seeding-records", action="append", default=[])
    p.add_argument("--bundles", help="directory of SL-20 exports, <bundle_sha256>.tar")
    p.add_argument("--runner-record-sha256", action="append", default=[])
    p.add_argument(
        "--hosted-pass",
        help='{"<set_id>": {"task_id", "evidence", "bundle_sha256"}}, verified',
    )
    p.add_argument("--build-ledger", action="append", default=[], help="<set_id>=<ledger.jsonl>")
    p.add_argument("--exclusions")
    p.add_argument("--exclusions-sha256")
    p.add_argument(
        "--generation-record", help="the generation record (JSON); required with --carry or a pass"
    )
    p.add_argument(
        "--named-set",
        action="append",
        default=[],
        help="x2: a Harbor set of the task list named in_progress with no candidate entry",
    )
    p.add_argument("--qa-packs", help="x2: the QA packs summary (digests and counts only)")
    p.add_argument("--qa-packs-sha256")
    p.add_argument(
        "--qa-admission", help="x2: the QA admission input (chutes.qa-admission.v1); lists QA sets"
    )
    p.add_argument("--qa-admission-sha256")
    p.add_argument(
        "--qa-pack-dir",
        help="with --qa-admission: the packs, <dir>/<configuration>/, R9 reads (in process)",
    )
    p = sub.add_parser("candidate", help="the private candidate catalog")
    p.add_argument("--task-list", required=True)
    p.add_argument("--task-list-sha256", required=True)
    p.add_argument("--work", required=True, help="fetch directory (one checkout per set)")
    p.add_argument("--out", required=True)
    p.add_argument("--records", action="append", default=[], help="record file or directory")
    p.add_argument("--allow-file", help='reviewed R per set: {"<set_id>": [rules]}')
    p.add_argument(
        "--generated-store", help="generated sets: the local store of <sha256>.tar archives"
    )
    args = ap.parse_args(argv)
    try:
        return {"candidate": _cmd_candidate, "sets": _cmd_sets}[args.cmd](args)
    except (GenerateError, OSError, ValueError, KeyError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
