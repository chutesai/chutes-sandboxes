"""A hosted run whose model calls are a Chutes TEE model's attested, end-to-end encrypted calls,
exported as bundle v3: client 0.4.5's R7 tests (``tests/unit/test_verify_e2ee.py``). Test-only:
nothing here is Chutes', Intel's or NVIDIA's.

The run is ``evidence_v3.shared_run`` (the sandbox runtime's golden run GT-02, complete and
passing, converted to run spec v3 and sessions v4 under test keys) with GT-02's own Chutes TEE
model, ``moonshotai/Kimi-K2.6-TEE``, kept: its runner records are edited before they are signed
(``evidence_v3.RunnerEdit``) into what an honest runner VM records when it attests the model's
instances and encrypts the model calls end to end:

- the models answer marks the model TEE and names its chute;
- after it, at prepare, each a recorded ``model_call`` with its own egress connection: Chutes'
  measurement list, the chute's evidence (its outcome last, carrying one verdict per instance),
  the instance listing, Intel's four collateral answers (``chutes.sandbox-collateral-response.v1``
  bodies), NVIDIA's answer on each instance's GPUs and NVIDIA's key set;
- ``run_limits`` names the measurement list (``model_attestation``);
- GT-02's two chat calls go to Chutes' invoke URL, encrypted to the first instance, and their
  stored replies are chat completions naming the model.

The bodies are built here (``Material``): synthetic instances, quotes and attested bodies
(``tests/fakes/e2ee.py``), GPU evidence and NVIDIA answers signed by the test NRAS key
(``tests/fakes/nras.py``), and Intel PCS answers whose collateral document only ``E2eeIntel``
accepts (its TCB Info and QE Identity under the synthetic Intel root's TCB signing certificate,
``tee.intel_pki``). Each verdict is what ``checks.verify_instance`` gives on the honest material (with
``E2eeIntel`` and the test NRAS policy), as the runner VM would record it. A test's ``tamper``
then changes the material (a body, a verdict field, a chat) before the records are written: what a
faulty or lying runner build would sign.

Tests install ``Pinned`` (``pinned``): ``E2eeIntel`` in place of chutes-attest's offline TDX
verifier (beside ``tee.SyntheticIntel`` for the TDs' own quotes), the test NRAS policy in place of
the packaged one, and the test NRAS intermediate as the shared module's pinned anchor (J13).
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from chutes_sandboxes import sandbox_session as ss
from chutes_sandboxes.e2ee import checks, collateral, nonce, nras
from chutes_sandboxes.e2ee.evidence import evidence_from_value
from chutes_sandboxes.e2ee.listing import model_entry, parse_listing
from chutes_sandboxes.e2ee.measurements import parse_measurements
from tests.fakes import e2ee as fake
from tests.fakes import evidence_v3 as e3
from tests.fakes import nras as fake_nras
from tests.fakes import tee

MODEL = "moonshotai/Kimi-K2.6-TEE"
ROOT = "moonshotai/Kimi-K2.6"
CHUTE = fake.CHUTE
UTC = dt.UTC
# GT-02's runner records from seq 6 on: wall time 12:00:00.081 + seq ms, monotonic
# 1,081,000,000 + seq ms (ns), each record 500 ns long.
RUN_DAY = dt.datetime(2026, 10, 8, 12, 0, tzinfo=UTC)
TIMED_FROM = 6
NRAS_IAT = int((RUN_DAY - dt.timedelta(minutes=1)).timestamp())
FMSPC = "90C06F000000"
URLS = collateral.collateral_urls(FMSPC, "platform")
CHAIN = (
    "-----BEGIN CERTIFICATE-----\nMIIBc3ludGhldGljIEludGVsIFBDUyBpc3N1ZXIgKG5vdCBJbnRlbCk=\n"
    "-----END CERTIFICATE-----\n"
)
HEADERS = {
    "pck_crl": "SGX-PCK-CRL-Issuer-Chain",
    "tcb_info": "TCB-Info-Issuer-Chain",
    "qe_identity": "SGX-Enclave-Identity-Issuer-Chain",
    "root_ca_crl": None,
}
# The issuer chain each answer comes with: the TCB Info's and the QE Identity's are the synthetic
# Intel root's TCB signing chain (``tee.intel_pki``), which R7's I3 checks before the verifier
# (``trust.tdx.collateral_signers``).
CHAINS = {
    "pck_crl": CHAIN,
    "tcb_info": tee.intel_pki().signer_chain,
    "qe_identity": tee.intel_pki().signer_chain,
}
ISSUED = "2026-10-08T00:00:00Z"
NEXT_UPDATE = "2026-11-07T00:00:00Z"
TLS_PEER = "f298232fd6dba627414a3305f7a50d4c86449f0d345140528ca8980d7ba4cdd4"
# The runner session's plan (its five model-attestation hosts, sorted): each host's rule index.
RULES = {
    "api.chutes.ai": 0,
    "api.trustedservices.intel.com": 1,
    "certificates.trustedservices.intel.com": 2,
    "llm.chutes.ai": 3,
    "nras.attestation.nvidia.com": 4,
}


def record_time(seq: int) -> tuple[str, int]:
    """``(wall_time, mono_start_ns)`` of a runner record at ``seq`` (GT-02's clock)."""
    wall = RUN_DAY + dt.timedelta(milliseconds=81 + seq)
    return wall.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), 1_081_000_000 + seq * 1_000_000


def get_request(path: str) -> bytes:
    return ss.canonical({"method": "GET", "path": path})


def tcb_info_body(issued: str = ISSUED, next_update: str = NEXT_UPDATE) -> bytes:
    return (
        '{"tcbInfo":{"id":"TDX","version":3,"issueDate":"'
        + issued
        + '","nextUpdate":"'
        + next_update
        + '","fmspc":"'
        + FMSPC
        + '","pceId":"0000","tcbType":0,'
        '"tcbEvaluationDataNumber":20,"tdxModule":{"mrsigner":"' + "0" * 96 + '"}},'
        '"signature":"' + "ab" * 64 + '"}'
    ).encode()


def qe_identity_body(issued: str = ISSUED, next_update: str = NEXT_UPDATE) -> bytes:
    return (
        '{"enclaveIdentity":{"id":"TD_QE","version":2,"issueDate":"'
        + issued
        + '","nextUpdate":"'
        + next_update
        + '","tcbEvaluationDataNumber":20,'
        '"miscselect":"00000000"},"signature":"' + "cd" * 64 + '"}'
    ).encode()


def collateral_bodies(*, issued: str = ISSUED, next_update: str = NEXT_UPDATE) -> dict[str, bytes]:
    """Intel PCS's four answers, each as the runner records it (``collateral_response``)."""
    answers = {
        "pck_crl": b"\x30\x82synthetic PCK CRL (not Intel's)",
        "tcb_info": tcb_info_body(issued, next_update),
        "qe_identity": qe_identity_body(issued, next_update),
        "root_ca_crl": b"\x30\x82synthetic root CA CRL (not Intel's)",
    }
    return {
        kind: ss.collateral_response(
            url=URLS[kind],
            http_status=200,
            issuer_chain_header=HEADERS[kind],
            issuer_chain=quote(CHAINS[kind], safe="-") if HEADERS[kind] else None,
            body=answer,
        )
        for kind, answer in answers.items()
    }


@dataclass
class E2eeIntel:
    """chutes-attest's ``offline.verify_tdx_quote_offline`` for the instances' synthetic quotes:
    the collateral must be a document Intel "signed" (``genuine``, by canonical sha256) and fresh
    at ``now`` (else no verdict, as chutes-attest's freshness check), and the quote one it
    issued."""

    issued: set[str] = field(default_factory=set)
    genuine: set[str] = field(default_factory=set)

    def issue(self, quote_bytes: bytes) -> bytes:
        self.issued.add(hashlib.sha256(quote_bytes).hexdigest())
        return quote_bytes

    def sign(self, document: dict[str, Any]) -> None:
        self.genuine.add(ss.canonical_sha256(document))

    def verify(self, raw: bytes, document: Any, *, now: Any, **_kwargs: Any) -> Any:
        from chutes_attest import tdx_policy
        from chutes_attest.tdx_verify import TdxQuoteRejected, TdxVerdict, VerifierUnavailable

        moment = now if isinstance(now, dt.datetime) else dt.datetime.fromtimestamp(now, UTC)
        try:
            tcb = json.loads(document["tcb_info"])
            start = dt.datetime.fromisoformat(tcb["issueDate"].replace("Z", "+00:00"))
            end = dt.datetime.fromisoformat(tcb["nextUpdate"].replace("Z", "+00:00"))
        except (KeyError, TypeError, ValueError) as exc:
            raise VerifierUnavailable("the supplied DCAP collateral is malformed") from exc
        if not start <= moment < end:
            raise VerifierUnavailable(f"stale TDX collateral at {moment.isoformat()}")
        if ss.canonical_sha256(dict(document)) not in self.genuine:
            raise TdxQuoteRejected("Intel DCAP verification failed: the collateral is not Intel's")
        if hashlib.sha256(bytes(raw)).hexdigest() not in self.issued:
            raise TdxQuoteRejected("Intel DCAP verification failed: Intel did not sign the quote")
        return TdxVerdict(
            verified={"status": "UpToDate", "advisory_ids": [], "report": {"TD10": {}}},
            checks=[tdx_policy.PolicyCheck("tcb_status", True, "UpToDate (synthetic)")],
        )


@dataclass
class Pinned:
    """What a test installs: the TDs' synthetic roots, ``E2eeIntel`` for the instances' quotes,
    the test NRAS policy and the test anchor."""

    roots: tee.SyntheticRoots
    intel: E2eeIntel


def pinned(monkeypatch: Any) -> Pinned:
    from chutes_attest import offline

    roots = tee.SyntheticRoots()
    roots.install(monkeypatch)
    intel = E2eeIntel()

    def verify(raw: bytes, document: Any, *, now: Any, **kwargs: Any) -> Any:
        if document == tee.SYNTHETIC_COLLATERAL:
            return roots.intel.verify(raw, document, now=now, **kwargs)
        return intel.verify(raw, document, now=now, **kwargs)

    monkeypatch.setattr(offline, "verify_tdx_quote_offline", verify)
    policies = fake_nras.test_policies()  # built from the packaged ones, before they are replaced
    monkeypatch.setattr(
        nras, "load_policy", lambda claims_version=nras.CLAIMS_VERSION: policies[claims_version]
    )
    monkeypatch.setattr(ss, "NRAS_X5C_ANCHOR_SHA256S", (fake_nras.anchor(),))
    return Pinned(roots=roots, intel=intel)


# ------------------------------------------------------------------------- the material


@dataclass
class Chat:
    """One of GT-02's chat calls: the instance it is encrypted to (index), its stored reply, and
    edits to its records' ``e2ee`` (or ``plaintext``: left on the plaintext route)."""

    instance: int = 0
    reply: bytes | None = None
    plaintext: bool = False
    accept_e2ee: dict[str, Any] = field(default_factory=dict)
    outcome_e2ee: dict[str, Any] = field(default_factory=dict)
    # No reply: the call was sent and its outcome is ``outcome_unknown``, with the runner's
    # chat form for no blob opened (``unopened``); ``unopened`` False is the form an earlier
    # runner recorded, without ``e2ee``. The claim's model_calls then count the call failed,
    # and every digest of the claim follows.
    no_reply: bool = False
    unopened: bool = True


@dataclass
class Material:
    """Every body and verdict the runner records (module docstring). ``build`` fills it from the
    session; a test's ``tamper`` edits it before the records are written."""

    session_sha256: str
    intel: E2eeIntel
    instances: list[fake.Instance]
    evidence_nonce: str = ""
    models: bytes = b""
    measurements: bytes = b""
    listing: bytes = b""
    evidence: bytes = b""
    documents: list[dict[str, Any]] = field(default_factory=list)
    collateral: dict[str, bytes] = field(default_factory=dict)
    gpu_requests: list[bytes] = field(default_factory=list)
    gpu_answers: list[bytes] = field(default_factory=list)
    gpu_status: list[int] = field(default_factory=list)
    # Changes to the first instance's NRAS call's ``e2ee`` (what the call names).
    gpu_accept_e2ee: dict[str, Any] = field(default_factory=dict)
    # The evidence call's URL instead of the fixed one with its nonce; a second measurement list.
    evidence_url: str | None = None
    measurements_twice: bool = False
    keys: bytes = b""
    verdicts: list[dict[str, Any]] = field(default_factory=list)
    chats: list[Chat] = field(default_factory=lambda: [Chat(), Chat()])
    run_limits: dict[str, Any] = field(default_factory=dict)
    # Bodies a test drops from the export (by name: "evidence", "keys", "collateral:<kind>"...).
    dropped: set[str] = field(default_factory=set)
    # Called with the verdicts after they are computed (a lying runner's fields).
    edit_verdicts: Callable[[list[dict[str, Any]]], None] | None = None
    # True: the verdicts are the checks of the tampered material (the runner saw it as recorded);
    # False (default): of the material before the tamper (a runner that records other bytes than
    # it checked, or passes what it should not).
    honest: bool = False


def material(
    session_sha256: str,
    intel: E2eeIntel,
    *,
    instances: int = 1,
    arch: str = "HOPPER",
    one_gpu: bool = False,
    bound: bool = False,
    layout: tuple[int, int, int] | None = None,
) -> Material:
    """The honest bodies for a run whose runner session's sha256 is ``session_sha256``; ``arch``
    the instances' GPUs (``BLACKWELL``: B300s signing MPT, on an ``8xb300`` row); ``one_gpu``
    (client 0.5.2, with ``BLACKWELL``): each instance one RTX PRO 6000 signing SPT, on an
    ``8xpro_6000`` row of 8 GPUs (the one-GPU form); ``bound``: VM image 1.6.0's evidence form on
    a 1.6.1 row, the listing giving each instance its launch config; ``layout``: the GPU reports in
    NVIDIA's versioned opaque-data layout, asked and answered in claims 4.0."""
    out = Material(
        session_sha256=session_sha256,
        intel=intel,
        instances=[
            fake.Instance(
                instance_id=e3.uuid4(f"e2ee instance {n}"),
                label=f"e2ee-run-instance-{n}",
                arch=arch,
                layout=layout,
                **({"gpus": 1} if one_gpu else {}),
            )
            for n in range(instances)
        ],
    )
    if one_gpu:
        for inst in out.instances:
            inst.report = inst.spt_report
    out.evidence_nonce = nonce.chute_evidence_nonce(session_sha256, CHUTE)
    out.models = json.dumps(
        {
            "object": "list",
            "data": [
                {"id": "deepseek-ai/DeepSeek-V3.2-TEE", "context_length": 163840},
                {
                    "id": MODEL,
                    "root": ROOT,
                    "chute_id": CHUTE,
                    "confidential_compute": True,
                    "context_length": 262144,
                },
            ],
        }
    ).encode()
    other = fake.Instance(mrtd="C1" * 48, rtmrs=["D0" * 48, "D1" * 48, "D2" * 48, "D3" * 48])
    out.measurements = fake.measurements_body(
        fake.measurement_row(
            other, name="8xh100 [other]", expected_gpus=("h100",), version="1.4.1"
        ),
        fake.measurement_row(
            out.instances[0],
            name=(
                "8xpro_6000 [synthetic]"
                if one_gpu
                else "8xb300 [synthetic]"
                if arch == "BLACKWELL"
                else "8xh200 [synthetic]"
            ),
            version=fake.BOUND_VERSION if bound else "1.5.0",
            expected_gpus=(
                ("pro_6000",) if one_gpu else ("b300",) if arch == "BLACKWELL" else ("h200",)
            ),
        ),
    )
    if bound:
        for inst in out.instances:
            inst.config_id = fake.CONFIG_ID
    out.listing = fake.listing_body(*out.instances)
    out.documents = []
    for inst in out.instances:
        built = fake.evidence_document(
            inst,
            out.evidence_nonce,
            intel=intel,  # type: ignore[arg-type]
            instance_id=inst.instance_id,
            tee_type="tdx",
            bound=bound,
        )
        out.documents.append(json.loads(built.body))
        rd0 = built.gpu_nonce
        request = nras.gpu_request(built.gpu_evidence, rd0)
        out.gpu_requests.append(request)
        out.gpu_answers.append(fake_nras.answer_body(request, iat=NRAS_IAT))
        out.gpu_status.append(200)
    out.evidence = evidence_answer(out.documents)
    out.collateral = collateral_bodies()
    intel.sign(collateral.assemble(list(out.collateral.values())).document)
    out.keys = fake_nras.jwks_body()
    return out


def evidence_answer(documents: list[dict[str, Any]]) -> bytes:
    return json.dumps(
        {"evidence": documents, "failed_instance_ids": [], "excluded_instance_ids": []}
    ).encode()


def chat_reply(content: str, model: str = MODEL) -> bytes:
    return json.dumps(
        {
            "id": f"chatcmpl-{content}",
            "object": "chat.completion",
            "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 1200, "completion_tokens": 300, "total_tokens": 1500},
        }
    ).encode()


def verdicts(item: Material, ids: dict[str, Any], times: dict[str, dt.datetime]) -> list[dict]:
    """Each instance's verdict as ``checks.verify_instance`` gives it on the honest material at
    the evidence outcome's time (``E2eeIntel``, the test NRAS policy), with the call ids and the
    collateral document's digest the runner adds."""
    entry = model_entry(item.models, MODEL)
    listing = parse_listing(item.listing, CHUTE)
    listed = parse_measurements(item.measurements, via="direct")
    assembled = collateral.assemble(list(item.collateral.values()))
    keys = nras.parse_gpu_keys(item.keys)
    out = []
    for index, inst in enumerate(item.instances):
        document = item.documents[index]
        evidence = evidence_from_value(document, ss.canonical_sha256(document))
        answer = nras.GpuAnswer(
            request=item.gpu_requests[index],
            status=item.gpu_status[index],
            body=item.gpu_answers[index],
            answered_at=int(times[f"gpu:{index}"].timestamp()),
            keys=keys,
        )
        verdict = checks.verify_instance(
            model=entry,
            listing=listing,
            instance_id=inst.instance_id,
            evidence=evidence,
            chute_id_asked=CHUTE,
            requested_nonce=item.evidence_nonce,
            expected_nonce=item.evidence_nonce,
            collateral=assembled.document,
            measurements=listed,
            gpu=answer,
            at=times["evidence"],
            verify_quote=_verifier(item.intel),
            nvidia_policy=fake_nras.test_policies(),
        )
        recorded = verdict.outcome()
        recorded.update(
            instance_id=inst.instance_id,
            e2e_pubkey_sha256=listing.instance(inst.instance_id).e2e_pubkey_sha256,  # type: ignore[union-attr]
            listing_call_id=ids["listing"],
            collateral_sha256=assembled.sha256 if verdict.verdict == "pass" else None,
            collateral_call_ids=list(ids["collateral"]),
            measurements_call_id=ids["measurements"],
            gpu_call_id=ids[f"gpu:{index}"],
            gpu_keys_call_id=ids["keys"],
        )
        out.append({name: recorded[name] for name in ss.INSTANCE_VERDICT_KEYS})
    return out


def _verifier(intel: E2eeIntel) -> checks.QuoteVerifier:
    from chutes_attest.tdx_verify import TdxQuoteRejected, VerifierUnavailable

    def verify(raw: bytes, document: Any, *, now: dt.datetime) -> Any:
        try:
            return intel.verify(raw, document, now=now)
        except VerifierUnavailable as exc:
            raise checks.QuoteUnverifiable(str(exc)) from None
        except TdxQuoteRejected as exc:
            raise checks.QuoteRejected(str(exc)) from None

    return verify


# ------------------------------------------------------------------------- the records


def _envelope(template: dict[str, Any], observer: str, op: str, stage: str) -> dict[str, Any]:
    record = copy.deepcopy(template)
    record.update(observer=observer, op=op, stage=stage, request_id=None)
    return record


class _Writer:
    """Builds the runner's new records and the bodies they name."""

    def __init__(self, template: dict[str, Any], view: dict[str, Any], item: Material) -> None:
        self.template = template
        self.view = view
        self.item = item
        self.calls = 0

    def store(self, kind: str, data: bytes, name: str | None = None) -> tuple[str, int]:
        digest = hashlib.sha256(data).hexdigest()
        if name is None or name not in self.item.dropped:
            self.view["bodies"][digest] = base64.b64encode(data).decode("ascii")
        self.view["blobs"][digest] = len(data)
        ref = {"kind": kind, "sha256": digest, "bytes": len(data)}
        if ref not in self.view["body_refs"]:
            self.view["body_refs"].append(ref)
        return digest, len(data)

    def call_id(self) -> str:
        self.calls += 1
        return f"m-{self.calls:04d}"

    def egress(self, host: str) -> list[dict[str, Any]]:
        accept = _envelope(self.template, "egress", "egress_accept", "accept")
        accept["data"] = {
            "authority": host,
            "conn_id": 0,
            "dialled_address": "203.0.113.7",
            "name": host,
            "phase": "agent",
            "port": 443,
            "rule_index": RULES[host],
        }
        end = _envelope(self.template, "egress", "egress_end", "outcome")
        end["data"] = {"bytes_down": 4096, "bytes_up": 517, "conn_id": 0, "outcome": "closed"}
        return [accept, end]

    def accept(
        self, purpose: str, url: str, request: bytes, *, e2ee: dict[str, Any] | None = None
    ) -> tuple[str, list[dict[str, Any]]]:
        call_id = self.call_id()
        digest, size = self.store("model_request", request)
        record = _envelope(self.template, "runner", "model_call", "accept")
        record["data"] = {
            "attempt": None,
            "call_id": call_id,
            "logical_call_id": call_id,
            "method": ss.MODEL_CALL_METHODS[purpose],
            "provider": "chutes",
            "purpose": purpose,
            "request_bytes": size,
            "request_sha256": digest,
            "reserved": {"requests": 0, "tokens": 0},
            "trial_id": None,
            "url": url,
            "wire_attempt": 1,
        }
        if e2ee is not None:
            record["data"]["e2ee"] = {**dict.fromkeys(ss.ACCEPT_E2EE_KEYS), **e2ee}
        host = url.split("/")[2]
        return call_id, [record, *self.egress(host)]

    def outcome(
        self,
        call_id: str,
        purpose: str,
        response: bytes,
        *,
        status: int = 200,
        name: str | None = None,
        e2ee: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        digest, size = self.store(ss.MODEL_RESPONSE_KINDS[purpose], response, name)
        record = _envelope(self.template, "runner", "model_call", "outcome")
        record["data"] = {
            "call_id": call_id,
            "delivered": None,
            "error_code": None if status == 200 else f"upstream_{status}",
            "http_status": status,
            "response_bytes": size,
            "response_received": True,
            "response_sha256": digest,
            "status": "completed" if status == 200 else "failed",
            "tls_peer_spki_sha256": TLS_PEER,
            "usage": None,
            "withheld": None,
        }
        if e2ee is not None:
            record["data"]["e2ee"] = e2ee
        return record

    def call(
        self, purpose: str, url: str, request: bytes, response: bytes, **options: Any
    ) -> tuple[str, list[dict[str, Any]]]:
        e2ee = options.pop("e2ee", None)
        call_id, records = self.accept(purpose, url, request, e2ee=e2ee)
        return call_id, [*records, self.outcome(call_id, purpose, response, **options)]


def _drop(view: dict[str, Any], digest: str) -> None:
    """Remove a body no record names any more."""
    view["bodies"].pop(digest, None)
    view["blobs"].pop(digest, None)
    view["body_refs"] = [ref for ref in view["body_refs"] if ref["sha256"] != digest]


Tamper = Callable[[Material], None]


def runner_edit(
    intel: E2eeIntel,
    *,
    instances: int = 1,
    tamper: Tamper | None = None,
    arch: str = "HOPPER",
    one_gpu: bool = False,
    bound: bool = False,
    layout: tuple[int, int, int] | None = None,
) -> e3.RunnerEdit:
    """The ``evidence_v3.RunnerEdit`` that turns GT-02's plaintext model calls into the attested
    ones (module docstring), with ``tamper`` applied to the material."""

    def edit(
        records: list[dict[str, Any]],
        view: dict[str, Any],
        manifest: dict[str, Any],
        runner_session: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], dict[int, int]]:
        item = material(
            ss.session_sha256(runner_session),
            intel,
            instances=instances,
            arch=arch,
            one_gpu=one_gpu,
            bound=bound,
            layout=layout,
        )
        return _write(records, view, manifest, item, tamper)

    return edit


def _write(
    records: list[dict[str, Any]],
    view: dict[str, Any],
    manifest: dict[str, Any],
    item: Material,
    tamper: Tamper | None,
) -> tuple[list[dict[str, Any]], dict[int, int]]:
    def find(op: str, stage: str, purpose: str | None = None) -> list[int]:
        return [
            index
            for index, record in enumerate(records)
            if record["observer"] == "runner"
            and record["op"] == op
            and record["stage"] == stage
            and (purpose is None or record["data"].get("purpose") == purpose)
        ]

    (models_at,) = find("model_call", "accept", "models")
    models_call = records[models_at]["data"]["call_id"]
    (models_out,) = [
        i for i in find("model_call", "outcome") if records[i]["data"]["call_id"] == models_call
    ]
    (limits_at,) = find("run_limits", "event")
    template = records[models_at]
    originals = {id(record): record["seq"] for record in records}
    writer = _Writer(template, view, item)
    # The runner's verdicts are its checks of the material as it was fetched, with Intel as it
    # was then; a tamper changes what is recorded, or Intel, after that (``Material.honest``
    # instead re-checks the tampered material).
    pristine = copy.deepcopy(item)
    if tamper is not None:
        tamper(item)
    # The models answer marks the model TEE and names its chute.
    old = records[models_out]["data"]["response_sha256"]
    digest, size = writer.store("model_response", item.models, "models")
    records[models_out]["data"].update(response_sha256=digest, response_bytes=size)
    if old != digest:
        _drop(view, old)
    # Prepare: the attestation calls, in the runner's order.
    ids: dict[str, Any] = {}
    new: list[dict[str, Any]] = []
    ids["measurements"], part = writer.call(
        "measurements",
        ss.MEASUREMENTS_URL,
        get_request("/servers/tee/measurements"),
        item.measurements,
        name="measurements",
    )
    new += part
    if item.measurements_twice:
        _again, part = writer.call(
            "measurements",
            ss.MEASUREMENTS_URL,
            get_request("/servers/tee/measurements"),
            item.measurements,
        )
        new += part
    evidence_url = item.evidence_url or ss.chute_evidence_url(CHUTE, item.evidence_nonce)
    ids["evidence"], part = writer.accept(
        "evidence",
        evidence_url,
        get_request(evidence_url.split("api.chutes.ai", 1)[1]),
        e2ee={"chute_id": CHUTE, "nonce": item.evidence_nonce},
    )
    new += part
    ids["listing"], part = writer.call(
        "e2e_instances",
        ss.e2e_instances_url(CHUTE),
        get_request(f"/e2e/instances/{CHUTE}"),
        item.listing,
        name="listing",
        e2ee={"chute_id": CHUTE},
    )
    new += part
    ids["collateral"] = []
    for kind, body in item.collateral.items():
        answer = ss.parse_collateral_response(body)
        call_id, part = writer.call(
            "collateral",
            answer["url"],
            get_request(answer["url"].split("trustedservices.intel.com", 1)[1]),
            body,
            name=f"collateral:{kind}",
        )
        ids["collateral"].append(call_id)
        new += part
    for index, inst in enumerate(item.instances):
        sent = json.loads(item.gpu_requests[index])
        ids[f"gpu:{index}"], part = writer.call(
            "gpu_verdict",
            ss.NRAS_ATTEST_URL,
            item.gpu_requests[index],
            item.gpu_answers[index],
            status=item.gpu_status[index],
            name=f"gpu:{index}",
            e2ee={
                "chute_id": CHUTE,
                "instance_id": inst.instance_id,
                "evidence_call_id": ids["evidence"],
                "nonce": sent.get("nonce"),
                **(item.gpu_accept_e2ee if index == 0 else {}),
            },
        )
        new += part
    ids["keys"], part = writer.call(
        "gpu_keys",
        ss.NRAS_JWKS_URL,
        get_request("/.well-known/jwks.json"),
        item.keys,
        name="keys",
    )
    new += part
    evidence_outcome = writer.outcome(
        ids["evidence"], "evidence", item.evidence, name="evidence", e2ee={"instances": []}
    )
    new.append(evidence_outcome)
    records[models_out + 1 : models_out + 1] = new
    shift = len(new)
    limits = records[limits_at + shift]
    measured = hashlib.sha256(item.measurements).hexdigest()
    limits["data"]["model_attestation"] = {
        "required": True,
        "measurements_call_id": ids["measurements"],
        "measurements_sha256": measured,
        "measurements_bytes": len(item.measurements),
        **item.run_limits,
    }
    # The chats: encrypted at the invoke URL to the instance passed at prepare.
    chat_accepts = [i for i in find("model_call", "accept", "chat")]
    listing = json.loads(item.listing)
    for number, (at, chat) in enumerate(zip(chat_accepts, item.chats, strict=True)):
        accept = records[at]
        call_id = accept["data"]["call_id"]
        (out_at,) = [
            i for i in find("model_call", "outcome") if records[i]["data"]["call_id"] == call_id
        ]
        reply = chat.reply if chat.reply is not None else chat_reply(f"reply-{number}")
        old = records[out_at]["data"]["response_sha256"]
        if chat.no_reply:
            _drop(view, old)
            records[out_at]["data"].update(
                status="outcome_unknown",
                http_status=None,
                response_received=False,
                response_sha256=None,
                response_bytes=None,
                withheld=None,
                delivered=None,
                usage=None,
                tls_peer_spki_sha256=None,
                error_code="model_provider_error",
            )
        else:
            digest, size = writer.store("model_response", reply, f"chat:{number}")
            records[out_at]["data"].update(response_sha256=digest, response_bytes=size)
            if old != digest:
                _drop(view, old)
        if chat.plaintext:
            continue
        inst = item.instances[chat.instance]
        listed = next(i for i in listing["instances"] if i["instance_id"] == inst.instance_id)
        accept["data"]["url"] = ss.E2EE_INVOKE_URL
        accept["data"]["e2ee"] = {
            "chute_id": CHUTE,
            "instance_id": inst.instance_id,
            "e2e_pubkey_sha256": hashlib.sha256(inst.public_key).hexdigest(),
            "evidence_call_id": ids["evidence"],
            "nonce": listed["nonces"][number],
            "ciphertext_sha256": hashlib.sha256(b"sent " + reply).hexdigest(),
            "ciphertext_bytes": 2048 + number,
            "e2e_path": ss.E2EE_PATH,
            **chat.accept_e2ee,
        }
        if chat.no_reply:
            records[out_at]["data"].pop("e2ee", None)
            if chat.unopened:
                records[out_at]["data"]["e2ee"] = {
                    "aead": None,
                    "ciphertext_sha256": None,
                    "ciphertext_bytes": None,
                    "response_model": None,
                }
        else:
            records[out_at]["data"]["e2ee"] = {
                "aead": "ok",
                "ciphertext_sha256": hashlib.sha256(b"received " + reply).hexdigest(),
                "ciphertext_bytes": 4096 + number,
                "response_model": json.loads(reply).get("model"),
                **chat.outcome_e2ee,
            }
        for egress_at in (at + 1,):
            if records[egress_at]["op"] == "egress_accept":
                records[egress_at]["data"].update(
                    authority="api.chutes.ai", name="api.chutes.ai", rule_index=0
                )
    if any(chat.no_reply for chat in item.chats):
        _reclaim(records, view, manifest)
    # Renumber, re-time and re-count.
    moved: dict[int, int] = {}
    conn = 0
    for seq, record in enumerate(records):
        if id(record) in originals:
            moved[originals[id(record)]] = seq
        record["seq"] = seq
        if seq >= TIMED_FROM:
            wall, mono = record_time(seq)
            record.update(wall_time=wall, mono_start_ns=mono, mono_end_ns=mono + 500)
        if record["op"] in ("egress_accept", "egress_end") and "conn_id" in record["data"]:
            if record["op"] == "egress_accept":
                conn += 1
            record["data"]["conn_id"] = conn
    accepted = sum(1 for r in records if r["op"] == "egress_accept")
    for record in records:
        if record["op"] == "egress_summary":
            record["data"]["accepted"] = accepted
        if record["op"] == "close" and record["stage"] == "outcome":
            record["data"]["records"] = record["seq"]
            record["data"]["egress"]["accepted"] = accepted
    # The verdicts, at the recorded times.
    by_call = {
        r["data"]["call_id"]: r
        for r in records
        if r["op"] == "model_call" and r["stage"] == "outcome"
    }
    times = {"evidence": ss_time(evidence_outcome)}
    for index in range(len(item.instances)):
        times[f"gpu:{index}"] = ss_time(by_call[ids[f"gpu:{index}"]])
    item.verdicts = verdicts(item if item.honest else pristine, ids, times)
    if item.edit_verdicts is not None:
        item.edit_verdicts(item.verdicts)
    evidence_outcome["data"]["e2ee"] = {"instances": item.verdicts}
    manifest["bodies"] = {
        "count": len(view["body_refs"]),
        "bytes": sum(ref["bytes"] for ref in view["body_refs"]),
    }
    view["body_refs"] = sorted(view["body_refs"], key=lambda r: (r["kind"], r["sha256"]))
    return records, moved


def _reclaim(records: list[dict[str, Any]], view: dict[str, Any], manifest: dict[str, Any]) -> None:
    """Each claim's ``model_calls`` as the edited chat records give them (J7: a call without a
    reply is a failed call), and the claim's new digest wherever the old one was named: the
    ``trial_result`` record, the result post's ``run_call`` accept and the manifest's attempts."""
    names: dict[str, str] = {}
    for trial_id, claim in list(view["claims"].items()):
        changed = {**claim, "model_calls": ss.model_calls_aggregate(records, trial_id)}
        names[ss.canonical_sha256(claim)] = ss.canonical_sha256(changed)
        view["claims"][trial_id] = changed
    for record in records:
        data = record["data"]
        for key in ("result_sha256", "body_sha256"):
            if data.get(key) in names:
                data[key] = names[data[key]]
    for task in manifest.get("tasks") or []:
        for attempt in task.get("attempts") or []:
            if attempt.get("result_sha256") in names:
                attempt["result_sha256"] = names[attempt["result_sha256"]]


def ss_time(record: dict[str, Any]) -> dt.datetime:
    return dt.datetime.strptime(record["wall_time"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def members(
    pins: Pinned,
    *,
    instances: int = 1,
    tamper: Tamper | None = None,
    tee_type: str = "tdx",
    edit: Callable[[dict[str, bytes]], None] | None = None,
    arch: str = "HOPPER",
    one_gpu: bool = False,
    bound: bool = False,
    layout: tuple[int, int, int] | None = None,
) -> dict[str, bytes]:
    """The run bundle v3 of the attested run (module docstring); ``arch`` its instances' GPUs,
    ``one_gpu`` one RTX PRO 6000 signing SPT each, ``bound`` VM image 1.6.0's evidence form,
    ``layout`` the GPU reports' versioned layout (``material``)."""
    return e3.shared_run_members(
        pins.roots,
        tee_type=tee_type,
        plain_model=False,
        runner_edit=runner_edit(
            pins.intel,
            instances=instances,
            tamper=tamper,
            arch=arch,
            one_gpu=one_gpu,
            bound=bound,
            layout=layout,
        ),
        edit=edit,
    )


__all__ = [
    "CHUTE",
    "MODEL",
    "Chat",
    "E2eeIntel",
    "Material",
    "Pinned",
    "chat_reply",
    "collateral_bodies",
    "evidence_answer",
    "members",
    "pinned",
    "runner_edit",
]
