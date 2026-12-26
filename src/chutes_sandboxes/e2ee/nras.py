"""NVIDIA's verdict on an instance's GPUs, asked of NVIDIA and checked in this process: check I7's
input. The GPU rule is chosen by the GPUs' architecture (``GPU_MODE_BY_ARCHITECTURE``):
Hopper sets take ``ppcie-per-gpu`` (NVIDIA's per-GPU verdict),
Blackwell sets the policy's audited ``nvle`` mode,
and any other architecture or a mix none.

The runner VM, and a local client (``models check --e2ee``), asks NVIDIA's Remote Attestation
Service (NRAS) itself and checks the answer itself: nothing it trusts comes from the sandbox API.
The caller makes the two calls and records every byte; this module opens no connection:

- ``gpu_verdict``: ``POST NRAS_ATTEST_URL`` with ``Content-Type: application/json`` and the body
  ``gpu_request(gpu_evidence, nonce)``, every GPU of the instance in one request. The body is
  NVIDIA SDK 2.7.3's remote attester's (``gpu/attest_gpu_remote.py`` ``build_payload``)::

      {"nonce": <the GPU nonce, hex>, "evidence_list": [{"evidence", "certificate"}, ...],
       "arch": <the entries' architecture>, "claims_version": <"3.0" or "4.0">}

  as ``json.dumps`` writes it (the bytes chutes-api's nv-attest sends). The nonce is the one each
  GPU report's SPDM request carries, the key binding n (``checks.gpu_nonce``): REPORTDATA[0:32]
  of the instance's quote before VM image 1.6.0, n itself from 1.6.0 (where REPORTDATA[0:32]
  hashes n with the workload and this evidence), so the GPU evidence is bound to the same value
  as the instance's key (I4). ``/v4``: NRAS answers claims
  versions 3.0 and 4.0 only there; ``/v3`` answers 2.0 whatever is asked, which the policy
  refuses. The claims version is the one the GPUs' own signed reports are judged in ("Two report
  layouts" below).
  NRAS needs no key.
- ``gpu_keys``: ``GET NRAS_JWKS_URL``, once per run, AFTER the ``gpu_verdict`` answers it is to
  verify. NRAS rotates its signing key every few minutes and keeps about two days of keys, so a
  set fetched after the answers names every key they were signed with, and only the recorded set
  lets a later re-check verify them: the caller stores it with the run.

**Two report layouts** (client 0.8.11): a newer NVIDIA driver writes the opaque data of a GPU's
signed report in a versioned layout, which NRAS gives a good verdict on only in claims version
4.0. The report's own bytes decide (the shared module's ``gpu_claims_version``, J13's, by the
signed block's first six; never a driver version), and nothing is tried twice: 3.0 for the legacy
layout, 4.0 for the versioned one. A layout version
this client does not read (``gpu_layout_unknown``) and GPUs of one instance with different layouts
(``gpu_layout_mixed``) are refused before NVIDIA is asked. Under 4.0 the second packaged policy
(version 4) applies: every condition of version 3, and on every GPU token its claims version and
that the revocation answers behind its three certificate chains are signed and fresh. A miss of
those revocation claims only says that NVIDIA could not confirm them, so it is no verdict
(``unavailable``, as when NRAS fails), never a pass; any other miss beside it stays a refusal.

``appraise`` then decides from those bytes and the recorded time of the answer, with no network,
what chutes-api's ``chutes-nvattest --multi-gpu-mode ppcie-per-gpu --expected-gpu-count N``
(Hopper) or ``--multi-gpu-mode nvle`` (Blackwell, plus step 6's count and certificate checks)
decides after NRAS (its ``verifier.py`` without the SDK), with nv-attest's own code (the
``nvattest`` copies; ``tools/sync_shared.py``):

1. the GPU evidence in canonical form: 1-64 entries of exactly ``certificate``, ``evidence`` and
   ``arch`` (one architecture), canonical base64, each certificate a PEM chain naming a device
   identity (``chain.chain_identity``), no certificate or identity twice;
2. the recorded request is ``gpu_request`` of this evidence under the GPU nonce, byte for byte,
   so NVIDIA judged exactly these reports under this nonce;
3. NRAS answered HTTP 200 with ``[["JWT", <overall token>], {"GPU-<i>": <token>, ...}]``;
4. ``policy.appraise_eat`` under the claims version's packaged policy (``POLICY_SHA256S``) with the
   recorded key set at the recorded time: every token verified through its key's ``x5c`` up to a
   pinned NRAS intermediate (004 or 005), that claims version, NVIDIA's overall verdict true, the
   nonce on every token, every per-GPU claim the policy requires, no NRAS warning;
5. beyond the policy, what J13 recomputes from the stored bodies (the shared module's
   ``model_attestation_detail``), so that this check is never weaker than J13: the overall token and
   every GPU token are NRAS's (``iss`` is ``NRAS_ISSUER``), and the overall token's ``submods``
   name each GPU's token by the sha256 of its text; in claims 4.0 no GPU token lists a signed value
   below NVIDIA's minimum (``gpu_below_minimum``; NVIDIA fails its own verdict for one too, and
   step 4's refusal then names it);
6. the rule for the GPUs' one architecture (step 1 refuses a mix; an architecture without a
   rule is refused here, before NVIDIA's answer is read), with ``expected_gpu_count`` the matched
   measurement row's ``gpu_count`` and the GPUs' device identity certificates:

   - HOPPER: ``policy.apply_gpu_mode_rules`` in mode ``ppcie-per-gpu``: exactly that many GPUs,
     distinct identities, and every GPU HOPPER and signing FEATURE_FLAG PPCIE
     (OPAQUE_DATA_VERSION >= 1) and PROTECTED_PCIE_STATUS 0xaa;
   - BLACKWELL: the same count and distinct-identity rules (the policy's own, as
     ``ppcie-per-gpu``'s ``gpu_count: "expected"`` and ``distinct_device_certificates`` apply
     them), then ``policy.apply_gpu_mode_rules`` in mode ``nvle`` as audited: every GPU BLACKWELL
     and signing FEATURE_FLAG MPT (OPAQUE_DATA_VERSION >= 1) and no PROTECTED_PCIE_STATUS 0xaa;
     or the one-GPU form (client 0.5.2;
     ``SINGLE_GPU_RULES``, in
     the policy's own terms and applied by its own functions): exactly one GPU, BLACKWELL and
     signing FEATURE_FLAG SPT (OPAQUE_DATA_VERSION >= 1) and no PROTECTED_PCIE_STATUS 0xaa. Such
     an instance is a pod on 1 of its TDX VM's GPUs:
     the VM and that GPU are attested, the VM's other GPUs and the other
     chutes' pods that share the VM are not checked. One GPU where the row's count is not 1 is
     read as the one-GPU form, and so is one GPU signing SPT where it is 1; every other count or
     mode is refused;

   then ``apply_switch_mode_rules`` with no switch evidence (every mode here forbids it, and none
   is sent). The verdict names mode ``nvle`` for both Blackwell forms, with the row's count as
   ``expected_gpu_count`` (the shared module's ``GPU_MODES`` and record form are unchanged).

The verdict is ``pass``, ``fail`` (a decided negative, NVIDIA's own false verdict included) or
``unavailable`` (no verdict: no answer, an answer other than HTTP 200, no key set, or an expected
GPU count the mode cannot take). Only ``pass`` passes I7. What each rule does not check is its
page sentence (``PAGE_TEXTS``): for Hopper the NVSwitches and the Protected-PCIe setup between the
GPUs, for Blackwell the NVLink encryption between the GPUs, the NVSwitches and the host's NVLink
fabric management; for the one-GPU form (``NVLE_ONE_GPU``) the VM's other GPUs and the other
chutes' pods that share the VM. The one-GPU form's pass detail names the shared VM with the row's
count (``shared_vm``: "shared VM: 1 of 8 GPUs attested" for a row of 8).
``GpuVerdict.record()`` is the shared module's instance-verdict ``gpu`` form
(``GPU_VERDICT_KEYS``), naming the mode applied (``nvle`` for both Blackwell forms).

The ``nvattest`` copies need PyJWT (the ``e2ee`` extra): they are imported by ``appraise`` and
``load_policy`` only, so this module imports without them.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import ModuleType
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from chutes_sandboxes.e2ee import E2EE_EXTRA, E2EEError, load_json

NRAS_HOST = "nras.attestation.nvidia.com"
NRAS_ORIGIN = f"https://{NRAS_HOST}"
NRAS_ATTEST_URL = f"{NRAS_ORIGIN}/v4/attest/gpu"
NRAS_JWKS_URL = f"{NRAS_ORIGIN}/.well-known/jwks.json"
NRAS_ISSUER = NRAS_ORIGIN
CLAIMS_VERSION = "3.0"
# The claims version of a report in the versioned layout (module docstring, "Two report layouts").
VERSIONED_CLAIMS_VERSION = "4.0"
# The GPU rule by the GPUs' architecture (nv-attest's modes of these names; the shared module's
# ``GPU_MODE_BY_ARCHITECTURE``): any other architecture has none, and is refused.
PPCIE_PER_GPU_MODE = "ppcie-per-gpu"
NVLE_MODE = "nvle"
GPU_MODE_BY_ARCHITECTURE = {"HOPPER": PPCIE_PER_GPU_MODE, "BLACKWELL": NVLE_MODE}
# The count and certificate rules ``ppcie-per-gpu`` carries in the policy, applied as they are to
# ``nvle`` too (the policy's ``nvle`` takes no count of its own).
COUNT_RULES = {"gpu_count": "expected", "distinct_device_certificates": True}
VERIFIER = "nras"
SWITCH_EVIDENCE = "absent"
# The packaged appraisal policy (nv-attest ``policy/gpu_claims_v3.json``, version 3):
# its digest is pinned here, beside chutes-api's ``NVATTEST_POLICY_SHA256`` and sek8s
# chutes-attest's, and moves with them.
POLICY_SHA256 = "52db81ae2eee2a4a35910d1e1b946b628a2ec4c3fdf827f3a06fae81e02cce1e"
# The policy for claims 4.0 (nv-attest ``policy/gpu_claims_v4.json``, version 4). This line is the
# one place that names its digest.
VERSIONED_POLICY_SHA256 = "ad727a357b0d417c9f6e109636b30e074b714cbc22e125e5d1258d2d829a4db1"
# Claims version -> the packaged policy's digest.
POLICY_SHA256S = {
    CLAIMS_VERSION: POLICY_SHA256,
    VERSIONED_CLAIMS_VERSION: VERSIONED_POLICY_SHA256,
}
# NRAS's error for a report or a reference file that needs a newer claims version than was asked.
NEWER_CLAIMS_ERROR = 4024
GPU_ITEM_KEYS = frozenset({"certificate", "evidence", "arch"})
MAX_GPUS = 64
MAX_ARCHITECTURE = 64
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_ANSWER_BYTES = 4 * 1024 * 1024
MAX_KEYS_BYTES = 4 * 1024 * 1024
MAX_DETAIL = 1500
NONCE_HEX = re.compile(r"[0-9a-f]{64}")
RESULTS = ("pass", "fail", "unavailable")
LABEL = "GPU verdict by NVIDIA (NRAS), its tokens checked against NVIDIA's key set"
# The one-GPU Blackwell form (module docstring, step 6), in the policy's own terms: exactly one
# GPU, BLACKWELL, FEATURE_FLAG SPT read with OPAQUE_DATA_VERSION >= 1, no PROTECTED_PCIE_STATUS
# 0xaa, no switch evidence. Applied by nv-attest's ``apply_gpu_mode_rules`` and
# ``apply_switch_mode_rules`` (``_OneGpuRules``); its refusals name ``ONE_GPU_LABEL``.
SPT = "SPT"
SINGLE_GPU_RULES: dict[str, Any] = {
    "architecture": "BLACKWELL",
    "min_opaque_data_version": 1,
    "feature_flag": SPT,
    "refuse_protected_pcie_status": ["aa"],
    "switch_evidence": "forbidden",
    "gpu_count": "expected",
    "distinct_device_certificates": True,
}
ONE_GPU_LABEL = f"{NVLE_MODE} (one GPU, {SPT})"
# ``PAGE_TEXTS``' key for the one-GPU form's sentence: a sentence key, not a mode (the verdict's
# mode stays ``nvle``).
NVLE_ONE_GPU = "nvle-one-gpu"
# The page's GPU sentence per rule: what was checked and what was not. Hopper's states the
# per-GPU verdict. Blackwell's states what ``nvle`` and the count and certificate rules check (each
# GPU's NVIDIA verdict; BLACKWELL; FEATURE_FLAG MPT; the row's count; distinct device
# certificates) and what nothing here checks: no per-link NVLink attestation exists (only each
# GPU's signed mode flag), no switch evidence is admitted, and the host's Fabric Manager is
# outside every check. The one-GPU form's (``NVLE_ONE_GPU``) states that
# the instance is a pod on 1 of its
# TDX VM's GPUs; the VM and that GPU are attested, the VM's other GPUs and the other chutes' pods
# that share the VM are not checked. chutes-api's model-attestation view carries the same
# sentences.
PAGE_TEXTS = {
    PPCIE_PER_GPU_MODE: (
        "NVIDIA's verdict on each of its GPUs. The GPUs run in NVIDIA's Protected-PCIe multi-GPU "
        "mode; the NVSwitches and the Protected-PCIe setup between the GPUs were not checked."
    ),
    NVLE_MODE: (
        "NVIDIA's verdict on each of its GPUs. The GPUs are Blackwell GPUs whose signed reports "
        "name NVIDIA's multi-GPU passthrough mode (MPT), exactly the matched measurement's GPU "
        "count, each with its own device certificate; the NVLink encryption between the GPUs, "
        "the NVSwitches and the host's NVLink fabric management were not checked."
    ),
    NVLE_ONE_GPU: (
        "This instance runs as a pod on 1 of its TDX VM's GPUs. The VM (Intel TDX, measured "
        "image) and this pod's GPU (NVIDIA's verdict, SPT) are attested. The VM's other GPUs and "
        "the other chutes' pods that share the VM are not checked."
    ),
}


def shared_vm(gpu_count: Any, expected_gpu_count: Any) -> str | None:
    """The shared VM a one-GPU form's verdict names, from its counts: "shared VM: 1 of N GPUs
    attested" for one GPU where the row's count N is more (None otherwise: the row's count is
    the instance's)."""
    if (
        gpu_count == 1
        and isinstance(expected_gpu_count, int)
        and not isinstance(expected_gpu_count, bool)
        and expected_gpu_count > 1
    ):
        return f"shared VM: 1 of {expected_gpu_count} GPUs attested"
    return None


class GpuVerdictError(E2EEError):
    code = "gpu_verdict_refused"


# ------------------------------------------------------------------------------ the inputs


@dataclass(frozen=True)
class GpuKeys:
    """NRAS's key set as recorded (the ``gpu_keys`` answer): its exact bytes, their sha256 and the
    parsed set."""

    raw: bytes
    sha256: str
    document: dict[str, Any]

    @property
    def count(self) -> int:
        return len(self.document["keys"])


def parse_gpu_keys(body: bytes) -> GpuKeys:
    """The ``gpu_keys`` answer: strict JSON, at most ``MAX_KEYS_BYTES``, an object whose ``keys``
    is a non-empty list. Which keys verify which token is ``appraise``'s. Raises
    ``GpuVerdictError``."""
    value = load_json(body, "NRAS's key set", MAX_KEYS_BYTES, GpuVerdictError)
    if not isinstance(value, dict) or not isinstance(value.get("keys"), list) or not value["keys"]:
        raise GpuVerdictError("NRAS's key set is not an object with a non-empty keys list")
    return GpuKeys(raw=bytes(body), sha256=hashlib.sha256(bytes(body)).hexdigest(), document=value)


@dataclass(frozen=True)
class GpuAnswer:
    """One ``gpu_verdict`` call as recorded, and the run's ``gpu_keys`` answer: what ``appraise``
    reads. ``request`` the body sent; ``status`` NRAS's HTTP status (None: no answer, ``error``
    says why); ``body`` its answer; ``answered_at`` the recorded time of the answer in Unix
    seconds (a token must not have expired by then); ``keys`` the run's key set (None: none was
    recorded)."""

    request: bytes
    status: int | None
    body: bytes
    answered_at: int
    keys: GpuKeys | None
    error: str | None = None


def _canonical_base64(value: Any, what: str) -> bytes:
    if not isinstance(value, str) or not value or not value.isascii():
        raise GpuVerdictError(f"{what} is not base64 text")
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise GpuVerdictError(f"{what} is not base64") from None
    if not data or base64.b64encode(data).decode("ascii") != value:
        raise GpuVerdictError(f"{what} is not canonical base64")
    return data


def _entries(gpu_evidence: Any) -> list[Mapping[str, Any]]:
    """The GPU entries in canonical form (step 1, without the certificate chains)."""
    if not isinstance(gpu_evidence, (list, tuple)) or not 1 <= len(gpu_evidence) <= MAX_GPUS:
        raise GpuVerdictError(f"the GPU evidence is not a list of 1..{MAX_GPUS} entries")
    architecture: str | None = None
    for index, entry in enumerate(gpu_evidence):
        if not isinstance(entry, Mapping) or set(entry) != GPU_ITEM_KEYS:
            raise GpuVerdictError(
                f"GPU {index}'s entry is not exactly certificate, evidence and arch"
            )
        _canonical_base64(entry["certificate"], f"GPU {index}'s certificate")
        _canonical_base64(entry["evidence"], f"GPU {index}'s report")
        arch = entry["arch"]
        if not isinstance(arch, str) or not 1 <= len(arch) <= MAX_ARCHITECTURE:
            raise GpuVerdictError(f"GPU {index} names no architecture")
        if architecture is None:
            architecture = arch
        elif arch != architecture:
            raise GpuVerdictError("the GPU entries name different architectures")
    return list(gpu_evidence)


def _shared() -> ModuleType:
    """The shared module's copy, whose layout reader J13 uses (imported when first needed)."""
    from chutes_sandboxes import sandbox_session

    return sandbox_session


def claims_version_of(gpu_evidence: Sequence[Mapping[str, Any]]) -> str:
    """The claims version these GPU entries are asked and judged in, by their signed reports' one
    layout (module docstring, "Two report layouts"). Raises ``GpuVerdictError`` with the code
    ``gpu_layout_unknown`` or ``gpu_layout_mixed``, which the message names too."""
    shared = _shared()
    try:
        return str(shared.gpu_claims_version(gpu_evidence))
    except shared.SessionError as exc:
        text = str(exc)
        codes = (shared.GPU_LAYOUT_MIXED, shared.GPU_LAYOUT_UNKNOWN)
        raise GpuVerdictError(text, code=next(c for c in codes if c in text)) from None


def gpu_request(gpu_evidence: Sequence[Mapping[str, Any]], nonce: str) -> bytes:
    """The ``gpu_verdict`` request body (module docstring) for these GPU entries under ``nonce``
    (the GPU nonce, ``checks.gpu_nonce``, in lower-case hex), in the claims version
    their reports' layout takes. Raises
    ``GpuVerdictError`` for entries that are not in canonical form, and for a layout that has no
    claims version (``claims_version_of``)."""
    if not isinstance(nonce, str) or not NONCE_HEX.fullmatch(nonce):
        raise GpuVerdictError("the GPU nonce is not 64 lower-case hex characters")
    entries = _entries(gpu_evidence)
    payload = {
        "nonce": nonce,
        "evidence_list": [
            {"evidence": entry["evidence"], "certificate": entry["certificate"]}
            for entry in entries
        ],
        "arch": entries[0]["arch"],
        "claims_version": claims_version_of(entries),
    }
    return json.dumps(payload).encode("utf-8")


# ------------------------------------------------------------------------------ the policy


def _nvattest() -> tuple[ModuleType, ModuleType, ModuleType, ModuleType, ModuleType]:
    """``(policy, jwks, chain, spdm, environment)`` of the copies; ``trust.MissingExtra`` when
    PyJWT is missing."""
    try:
        from chutes_sandboxes.e2ee.nvattest import chain, environment, jwks, policy, spdm
    except ImportError as exc:
        from chutes_sandboxes.trust import MissingExtra

        raise MissingExtra(
            f"the GPU check needs PyJWT (install {E2EE_EXTRA}; {type(exc).__name__}: {exc})"
        ) from None
    return policy, jwks, chain, spdm, environment


@functools.cache
def load_policy(claims_version: str = CLAIMS_VERSION) -> Any:
    """The packaged appraisal policy for a claims version (nv-attest's ``Policy``); its sha256
    must be the pinned one (``POLICY_SHA256S``; a packaging defect raises, never a verdict)."""
    policy = _nvattest()[0].load_policy(claims_version=claims_version)
    pinned = POLICY_SHA256S[claims_version]
    if policy.sha256 != pinned:
        raise RuntimeError(
            f"the packaged GPU appraisal policy is {policy.sha256}, not the pinned {pinned}"
        )
    return policy


def load_policies() -> dict[str, Any]:
    """Every packaged policy by its claims version, each checked against its pin."""
    return {version: load_policy(version) for version in POLICY_SHA256S}


def _policy_for(policy: Any, claims_version: str) -> Any:
    """The policy for a claims version: the packaged one for None, else the caller's (one by claims
    version, or a single one, whose own claims version every token must then name)."""
    if policy is None:
        return load_policy(claims_version)
    return policy[claims_version] if isinstance(policy, Mapping) else policy


# ------------------------------------------------------------------------------ the verdict


@dataclass(frozen=True)
class GpuVerdict:
    """``appraise``'s verdict on one instance's GPUs. ``result`` (``RESULTS``) and a one-line
    ``detail``; ``nonce`` REPORTDATA[0:32]; ``gpu_count`` the GPU entries; ``evidence_sha256s`` the
    sha256 of each report appraised, in the evidence's order; ``expected_gpu_count`` the row's
    count the rule took; ``policy_sha256`` the policy applied and ``token_kid`` the overall
    token's key (None when no appraisal ran, or the overall token did not verify);
    ``answer_sha256`` and ``keys_sha256`` the bytes appraised; ``appraised`` whether NVIDIA's
    answer was appraised at all (False: no answer, no key set, or input refused before);
    ``mode`` the rule the GPUs' architecture takes (None: evidence refused before the rule was
    chosen, or an architecture without a rule); ``one_gpu`` whether step 6 applied ``nvle``'s
    one-GPU form (``SINGLE_GPU_RULES``); ``claims_version`` the one the reports' layout takes; ``unconfirmed`` whether NVIDIA answered and
    left nothing open but a revocation answer (claims 4.0; ``unavailable``)."""

    result: str
    detail: str
    nonce: str
    gpu_count: int
    evidence_sha256s: tuple[str, ...]
    expected_gpu_count: int | None
    policy_sha256: str | None
    token_kid: str | None
    answer_sha256: str | None
    keys_sha256: str | None
    appraised: bool
    mode: str | None = None
    one_gpu: bool = False
    claims_version: str = CLAIMS_VERSION
    unconfirmed: bool = False

    @property
    def label(self) -> str:
        return LABEL

    @property
    def shared_vm(self) -> str | None:
        """For a passed one-GPU form on a row of more GPUs, the shared VM it names (``shared_vm``,
        module function); None otherwise."""
        if self.result != "pass" or not self.one_gpu:
            return None
        return shared_vm(self.gpu_count, self.expected_gpu_count)

    @property
    def page_text(self) -> str | None:
        """The page's GPU sentence for the rule applied (``PAGE_TEXTS``; None without a rule).
        The one-GPU form's (``NVLE_ONE_GPU``) states that the pod's GPU is attested, so only a
        passed one-GPU form has it (None for a refused one)."""
        if self.mode is None:
            return None
        if self.one_gpu:
            return PAGE_TEXTS[NVLE_ONE_GPU] if self.result == "pass" else None
        return PAGE_TEXTS.get(self.mode)

    def record(self) -> dict[str, Any] | None:
        """The instance verdict's ``gpu`` (the shared module's ``GPU_VERDICT_KEYS``): None when
        NVIDIA's answer was not appraised."""
        if not self.appraised or self.mode is None:
            return None
        return {
            "verifier": VERIFIER,
            "mode": self.mode,
            "expected_gpu_count": self.expected_gpu_count,
            "switch_evidence": SWITCH_EVIDENCE,
            "claims_version": self.claims_version,
            "policy_sha256": self.policy_sha256,
            "token_kid": self.token_kid,
        }


class _Refused(Exception):
    def __init__(self, result: str, detail: str) -> None:
        super().__init__(detail)
        self.result = result
        self.detail = detail


# What nv-attest's code may raise on bytes it cannot read, besides its own refusals.
# ``cryptography`` raises ``DuplicateExtension`` (a certificate naming one extension twice) and
# ``UnsupportedGeneralNameType`` outside ``ValueError``, when a certificate's extensions are read:
# a GPU entry's chain (``chain.chain_identity``) or a key's ``x5c`` (``jwks.verify_token``).
_UNREADABLE = (
    ValueError,
    TypeError,
    KeyError,
    UnsupportedAlgorithm,
    x509.DuplicateExtension,
    x509.UnsupportedGeneralNameType,
)


def _digest_of(token: str) -> list[Any]:
    return ["DIGEST", ["SHA-256", hashlib.sha256(token.encode("ascii")).hexdigest()]]


class _OneGpuRules:
    """``SINGLE_GPU_RULES`` as a policy of one mode, for nv-attest's rule functions (which read a
    mode's rules through ``policy.mode``)."""

    def mode(self, name: str) -> dict[str, Any]:
        return SINGLE_GPU_RULES


def one_gpu_form(mode: str | None, gpu_reports: Sequence[Any], expected_gpu_count: Any) -> bool:
    """Whether step 6 reads these parsed GPU reports (nv-attest ``spdm.parse_gpu_report``) as
    ``nvle``'s one-GPU form: one GPU where the row's count is not 1, or one GPU signing SPT
    where it is (module docstring)."""
    return (
        mode == NVLE_MODE
        and len(gpu_reports) == 1
        and (expected_gpu_count != 1 or gpu_reports[0].feature_flag == SPT)
    )


def apply_gpu_rule(
    mode: str,
    *,
    architectures: Sequence[str],
    gpu_reports: Sequence[Any],
    expected_gpu_count: int,
    device_certificate_sha256s: Sequence[str],
    switch_reports: Sequence[Any] = (),
    policy: Any = None,
) -> bool:
    """Step 6 (module docstring): the rule for the GPUs' one architecture over the parsed GPU
    reports, with the row's ``expected_gpu_count`` and the GPUs' device identity certificate
    digests. Returns whether it applied ``nvle``'s one-GPU form. Raises nv-attest's
    ``PolicyError`` with the refusal (``MisconfiguredError`` for a count the mode cannot take)."""
    policy_module = _nvattest()[0]
    policy = load_policy() if policy is None else policy
    reports = list(gpu_reports)
    architectures = list(architectures)
    certificates = list(device_certificate_sha256s)
    if one_gpu_form(mode, reports, expected_gpu_count):
        rules = _OneGpuRules()
        policy_module.apply_gpu_mode_rules(
            rules,
            ONE_GPU_LABEL,
            architectures=architectures,
            gpu_reports=reports,
            expected_gpu_count=1,
            device_certificate_sha256s=certificates,
        )
        policy_module.apply_switch_mode_rules(
            rules, ONE_GPU_LABEL, gpu_reports=reports, switch_reports=list(switch_reports)
        )
        return True
    if mode == NVLE_MODE:
        # The count and certificate rules exactly as ``ppcie-per-gpu``'s policy entry has them
        # applied (nv-attest's own code), before the mode's per-GPU rules, as there.
        policy_module._apply_count_rules(
            COUNT_RULES,
            mode,
            gpu_reports=reports,
            expected_gpu_count=expected_gpu_count,
            device_certificate_sha256s=certificates,
        )
    policy_module.apply_gpu_mode_rules(
        policy,
        mode,
        architectures=architectures,
        gpu_reports=reports,
        expected_gpu_count=(
            expected_gpu_count if policy.requires_expected_gpu_count(mode) else None
        ),
        device_certificate_sha256s=certificates,
    )
    policy_module.apply_switch_mode_rules(
        policy, mode, gpu_reports=reports, switch_reports=list(switch_reports)
    )
    return False


def _token_claims(token: str) -> dict[str, Any]:
    """The claims of a token ``appraise_eat`` has verified (read again, never trusted unverified)."""
    payload = token.split(".")[1]
    value = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return value if isinstance(value, dict) else {}


def _named_causes(
    detached: Mapping[str, str],
    answer: GpuAnswer,
    policy: Any,
    jwks_module: ModuleType,
    *,
    versioned: bool,
    false: bool,
) -> str:
    """What the refusal of NRAS's answer adds from its GPU tokens, else ""; for the text only. A
    token is read here only once its signature verifies.

    - claims 4.0: the GPUs with signed values below NVIDIA's minimum (the shared module's
      ``opaque_minimum_text``). NVIDIA fails their ``measres`` too, which the policy meets first.
    - NVIDIA's verdict is ``false`` and its tokens say that the evidence needs a newer claims
      version (``NEWER_CLAIMS_ERROR``): a layout is asked in its one version, so a reference file
      NVIDIA changed can refuse GPUs that passed before."""
    tokens: dict[str, dict[str, Any]] = {}
    for name, token in sorted(detached.items()):
        try:
            tokens[name] = jwks_module.verify_token(
                token,
                answer.keys.document if answer.keys is not None else {},
                anchors=policy.anchors,
                now=answer.answered_at,
            ).claims
        except _UNREADABLE:
            continue
    text = str(_shared().opaque_minimum_text(tokens)) if versioned else ""
    named = []
    for name, claims in tokens.items():
        details = claims.get("x-nvidia-error-details")
        if isinstance(details, Mapping) and details.get("code") == NEWER_CLAIMS_ERROR:
            named.append(name)
    if false and named:
        version, layout = (
            (VERSIONED_CLAIMS_VERSION, "versioned") if versioned else (CLAIMS_VERSION, "legacy")
        )
        text += (
            f"; NVIDIA's error {NEWER_CLAIMS_ERROR} for {', '.join(named)}: this evidence needs a "
            f"newer claims version than {version}, which reports in the {layout} layout are asked in"
        )
    return text


def appraise(
    gpu_evidence: Sequence[Mapping[str, Any]],
    nonce: str,
    answer: GpuAnswer,
    *,
    expected_gpu_count: int,
    policy: Any = None,
) -> GpuVerdict:
    """NVIDIA's verdict on these GPU entries under ``nonce`` (the GPU nonce, hex), checked
    (module docstring, steps 1-6). ``expected_gpu_count`` is the matched measurement row's
    ``gpu_count``; ``policy`` defaults to the packaged one of the claims version
    (``load_policies``); tests pass policies with a test anchor (``_policy_for``). Never raises for what NVIDIA, Chutes or the record supplied: every outcome
    is a verdict."""
    policy_module, jwks_module, chain_module, spdm_module, environment = _nvattest()
    try:
        claims_version = claims_version_of(_entries(gpu_evidence))
    except GpuVerdictError:
        claims_version = CLAIMS_VERSION  # step 1 refuses the evidence, saying why
    versioned = claims_version == VERSIONED_CLAIMS_VERSION
    policy = _policy_for(policy, claims_version)
    reports: list[bytes] = []
    if isinstance(gpu_evidence, (list, tuple)):
        for entry in gpu_evidence:
            try:
                reports.append(base64.b64decode(entry["evidence"], validate=True))
            except (binascii.Error, ValueError, TypeError, KeyError):
                reports = []
                break
    digests = tuple(hashlib.sha256(report).hexdigest() for report in reports)
    count = len(gpu_evidence) if isinstance(gpu_evidence, (list, tuple)) else 0
    state: dict[str, Any] = {
        "kid": None,
        "appraised": False,
        "mode": None,
        "one_gpu": False,
        "unconfirmed": False,
    }

    def verdict(result: str, detail: str) -> GpuVerdict:
        return GpuVerdict(
            result=result,
            detail=detail[:MAX_DETAIL],
            nonce=nonce,
            gpu_count=count,
            evidence_sha256s=digests,
            expected_gpu_count=expected_gpu_count,
            policy_sha256=policy.sha256,
            token_kid=state["kid"],
            answer_sha256=(
                hashlib.sha256(answer.body).hexdigest() if answer.status is not None else None
            ),
            keys_sha256=answer.keys.sha256 if answer.keys is not None else None,
            appraised=state["appraised"],
            mode=state["mode"],
            one_gpu=state["one_gpu"],
            claims_version=claims_version,
            unconfirmed=state["unconfirmed"],
        )

    try:
        # 1-2. The evidence in canonical form, and the request NVIDIA judged.
        try:
            expected = gpu_request(gpu_evidence, nonce)
        except GpuVerdictError as exc:
            raise _Refused("fail", f"the GPU evidence is refused: {exc}") from None
        identities = []
        certificates = []
        for index, entry in enumerate(gpu_evidence):
            pem = base64.b64decode(entry["certificate"], validate=True)
            certificates.append(pem)
            try:
                identities.append(chain_module.chain_identity(pem))
            except _UNREADABLE as exc:
                raise _Refused(
                    "fail", f"GPU {index}'s certificate chain names no device identity: {exc}"
                ) from None
        if len(set(certificates)) != len(certificates):
            raise _Refused("fail", "the GPU evidence repeats a device certificate")
        if bytes(answer.request) != expected:
            raise _Refused(
                "fail",
                "the recorded NRAS request is not these GPUs' evidence under the GPU nonce "
                "(REPORTDATA[0:32], or n for VM image 1.6.0's bound evidence; nv-attest's request "
                f"form, claims version {claims_version})",
            )
        # The rule for the GPUs' one architecture (step 1 refused a mix).
        architecture = gpu_evidence[0]["arch"]
        mode = GPU_MODE_BY_ARCHITECTURE.get(architecture)
        if mode is None:
            raise _Refused(
                "fail",
                f"no GPU rule takes architecture {ascii(architecture)[:40]} (HOPPER: "
                f"{PPCIE_PER_GPU_MODE}, BLACKWELL: {NVLE_MODE})",
            )
        state["mode"] = mode
        # 3. NVIDIA's answer and the key set.
        if answer.status is None:
            raise _Refused("unavailable", f"NRAS gave no answer ({answer.error or 'no detail'})")
        if answer.status != 200:
            raise _Refused("unavailable", f"NRAS answered HTTP {answer.status}")
        if answer.keys is None:
            raise _Refused("unavailable", "no NRAS key set is recorded to verify the answer with")
        if not policy_module.valid_expected_gpu_count(expected_gpu_count):
            raise _Refused(
                "unavailable",
                f"the row's GPU count {expected_gpu_count!r} is not one mode {mode} can take",
            )
        try:
            value = load_json(answer.body, "NRAS's answer", MAX_ANSWER_BYTES, GpuVerdictError)
        except GpuVerdictError as exc:
            raise _Refused("fail", str(exc)) from None
        state["appraised"] = True
        leg = policy_module.GPU_LEG
        eat = json.dumps([["JWT", ""], {leg.verifier_name: value}])
        try:
            overall, detached = policy_module.parse_eat(eat, leg.verifier_name)
        except policy_module.PolicyError as exc:
            raise _Refused("fail", f"NRAS's answer is not its token list: {exc}") from None
        try:
            state["kid"] = jwks_module.verify_token(
                overall, answer.keys.document, anchors=policy.anchors, now=answer.answered_at
            ).kid
        except _UNREADABLE:
            pass  # appraise_eat names the reason
        # 4. nv-attest's appraisal of every token at the recorded time. In claims 4.0 NVIDIA's own
        # verdict is false too when only a revocation answer is unconfirmed: the appraisal then
        # says whether anything else is missed (a refusal) or not (``unconfirmed``: no verdict).
        unconfirmed: str | None = None
        false = _token_claims(overall).get(policy_module.OVERALL_CLAIM) is False
        try:
            appraisal = policy_module.appraise_eat(
                eat,
                leg=leg,
                nonce=nonce,
                identities=identities,
                policy=policy,
                jwks=answer.keys.document,
                jwks_origin=NRAS_ORIGIN,
                now=answer.answered_at,
                overall_result=not (versioned and false),
            )
        except jwks_module.VerifierUnavailable as exc:
            appraisal, unconfirmed = None, exc.reason
        except policy_module.PolicyError as exc:
            causes = _named_causes(
                detached, answer, policy, jwks_module, versioned=versioned, false=false
            )
            raise _Refused("fail", f"NVIDIA's answer fails the appraisal: {exc}{causes}") from None
        except _UNREADABLE as exc:
            # A key set or token ``cryptography`` cannot read (a malformed extension, say) is a
            # decided negative like any token that does not verify, never an exception.
            raise _Refused(
                "fail", f"NVIDIA's answer cannot be verified: {type(exc).__name__}: {exc}"
            ) from None
        # 5. What J13 recomputes beyond the policy.
        top = _token_claims(overall)
        if top.get("iss") != NRAS_ISSUER or (
            appraisal is not None and appraisal.iss != NRAS_ISSUER
        ):
            raise _Refused("fail", f"the overall token's issuer is not {NRAS_ISSUER}")
        submods = top.get("submods")
        for name, token in sorted(detached.items()):
            if not isinstance(submods, dict) or submods.get(name) != _digest_of(token):
                raise _Refused("fail", f"the overall token's digest of {name} is not its token's")
            below = _shared().opaque_minimum_problem(_token_claims(token)) if versioned else None
            if below is not None:
                raise _Refused("fail", f"{name}: {below}")
        # 6. The rule for the GPUs' architecture.
        try:
            parsed = [spdm_module.parse_gpu_report(report) for report in reports]
        except spdm_module.SpdmError as exc:
            raise _Refused("fail", f"a GPU report is refused: {exc}") from None
        certificate_sha256s = [i.device_certificate_sha256 for i in identities]
        state["one_gpu"] = one_gpu_form(mode, parsed, expected_gpu_count)
        try:
            apply_gpu_rule(
                mode,
                architectures=[entry["arch"] for entry in gpu_evidence],
                gpu_reports=parsed,
                expected_gpu_count=expected_gpu_count,
                device_certificate_sha256s=certificate_sha256s,
                policy=policy,
            )
        except policy_module.PolicyError as exc:
            raise _Refused("fail", str(exc)) from None
        except environment.MisconfiguredError as exc:  # pragma: no cover - checked above
            raise _Refused("unavailable", str(exc)) from None
        if appraisal is None:
            # Nothing but NVIDIA's confirmation of a revocation answer is missing: no verdict, as
            # when NRAS answers with an error.
            state["appraised"], state["unconfirmed"] = False, True
            raise _Refused("unavailable", f"NVIDIA's verdict is open: {unconfirmed}")
    except _Refused as refused:
        return verdict(refused.result, refused.detail)
    claims = [device.claims for device in appraisal.devices]
    drivers = sorted({str(c.get("driver_version")) for c in claims})
    vbioses = sorted({str(c.get("vbios_version")) for c in claims})
    verified = (
        f"NRAS's verdict on {count} GPUs verifies (claims {claims_version}, overall true, "
        f"{len(appraisal.eat['kids'])} signing key(s), each up to a pinned anchor, measres "
        f"success, driver {', '.join(drivers)}, VBIOS {', '.join(vbioses)}); mode {mode}: "
    )
    if state["one_gpu"]:
        # A pod on 1 of its TDX VM's GPUs: a row of more names the shared VM, a row of 1 its own
        # count (module docstring).
        shared = shared_vm(count, expected_gpu_count)
        head = f"{verified[:-2]}, {shared} (SPT): " if shared else verified
        counted = "" if shared else f"the row's {expected_gpu_count}, "
        return verdict(
            "pass",
            f"{head}1 BLACKWELL GPU signing single-GPU passthrough mode SPT (not 0xaa), "
            f"{counted}its own device certificate, switch evidence absent",
        )
    signed = (
        f"{count} HOPPER GPUs signing PPCIE and 0xaa"
        if mode == PPCIE_PER_GPU_MODE
        else f"{count} BLACKWELL GPUs signing MPT (not 0xaa)"
    )
    return verdict(
        "pass",
        f"{verified}{signed}, the row's {expected_gpu_count}, distinct device certificates, "
        "switch evidence absent",
    )


__all__ = [
    "CLAIMS_VERSION",
    "GPU_MODE_BY_ARCHITECTURE",
    "LABEL",
    "NRAS_ATTEST_URL",
    "NRAS_ISSUER",
    "NRAS_JWKS_URL",
    "NVLE_MODE",
    "NVLE_ONE_GPU",
    "ONE_GPU_LABEL",
    "PAGE_TEXTS",
    "POLICY_SHA256",
    "PPCIE_PER_GPU_MODE",
    "POLICY_SHA256S",
    "SINGLE_GPU_RULES",
    "SPT",
    "VERSIONED_CLAIMS_VERSION",
    "VERSIONED_POLICY_SHA256",
    "GpuAnswer",
    "GpuKeys",
    "GpuVerdict",
    "GpuVerdictError",
    "apply_gpu_rule",
    "appraise",
    "claims_version_of",
    "gpu_request",
    "load_policies",
    "load_policy",
    "one_gpu_form",
    "parse_gpu_keys",
    "shared_vm",
]
